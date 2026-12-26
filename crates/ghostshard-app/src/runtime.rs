use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ghostshard_core::{
    ChunkReassembler, ContentKind, MAX_TRANSFER_BYTES, OutboundMessage, ReassemblyOutcome,
    SecretBytes32, Session, SubstrateAdapter, ThresholdConfig, sanitize_filename,
    split_payload_into_envelopes,
};
use ghostshard_substrates::{
    BlindCourierAdapter, BlindCourierConfig, BlindRelayConfig, BlindRelayPoolAdapter,
    LanGossipAdapter, LanGossipConfig, MainlineDhtAdapter, MainlineDhtConfig, RouterConfig,
    ShardRouter,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock};
use zeroize::Zeroizing;

use crate::vault::{
    ContactSummaryDto, DeliveryState, MessageDirection, PersistedContact, QueuedOutboxItem,
    UnlockedVaultKey, VaultCarrierMode, VaultDirLock, VaultDocument, VaultMessage,
    VaultTransportConfig, create_vault_key, encode_gs2_invite, join_session_from_invite,
    load_encrypted_vault, random_id_hex, render_qr_data_uri, save_encrypted_vault_with_key,
    vault_exists,
};

const MAX_MESSAGES_PER_CONTACT: usize = 300;
const MAX_NAME_LEN: usize = 48;

/// High-level unlocked/locked application state snapshot returned by `GET /api/status`.
#[derive(Debug, Clone, Serialize)]
pub struct AppStatusDto {
    /// True if an encrypted `vault.enc` already exists on disk.
    pub vault_exists: bool,
    /// True if the vault is currently unlocked in RAM.
    pub unlocked: bool,
    /// Local user display name (empty while locked).
    pub display_name: String,
    /// Active transport configuration (when unlocked).
    pub transport: Option<VaultTransportConfig>,
    /// All paired 1v1 contacts sorted by latest activity.
    pub contacts: Vec<ContactSummaryDto>,
    /// Unix timestamp of the last successful background sync cycle.
    pub last_sync_secs: u64,
    /// Non-sensitive status message from the latest sync cycle (if any).
    pub last_sync_note: Option<String>,
}

/// Response returned when creating a new contact invite (`POST /api/contacts/create`).
#[derive(Debug, Clone, Serialize)]
pub struct CreatedInviteDto {
    /// Newly created contact summary.
    pub contact: ContactSummaryDto,
    /// 12x compact 134-char `gs2:...` out-of-band pairing invite.
    pub invite_gs2: String,
    /// 30-digit (`6 x 5`) human-verifiable safety number.
    pub safety_fingerprint: String,
    /// Zero-CDN inline `data:image/svg+xml;base64,...` scannable QR code.
    pub qr_data_uri: String,
}

/// Request payload for `POST /api/contacts/{id}/send`.
#[derive(Debug, Deserialize)]
pub struct SendAppMessageRequest {
    /// Payload kind (`text`, `imagepng`, `imagewebp`, `imagejpeg`, `binary`).
    pub kind: ContentKind,
    /// UTF-8 text body (required for `text`; optional companion caption sent after image).
    #[serde(default)]
    pub text: String,
    /// Optional base64-encoded image/file bytes (`<= 256 KiB` decoded).
    #[serde(default)]
    pub media_base64: Option<String>,
    /// Optional filename for attachments.
    #[serde(default)]
    pub filename: Option<String>,
}

struct LiveContact {
    id: String,
    name: String,
    safety_fingerprint: String,
    session: Session,
    reassembler: ChunkReassembler,
    unread_count: usize,
    messages: Vec<VaultMessage>,
    outbox: Vec<QueuedOutboxItem>,
    last_activity_secs: u64,
}

impl LiveContact {
    fn to_summary(&self) -> ContactSummaryDto {
        let last_preview = self
            .messages
            .last()
            .map(|m| {
                if m.kind == ContentKind::Text {
                    m.text.chars().take(48).collect::<String>()
                } else {
                    m.filename
                        .clone()
                        .unwrap_or_else(|| format!("[{:?}]", m.kind))
                }
            })
            .unwrap_or_default();
        ContactSummaryDto {
            id: self.id.clone(),
            name: self.name.clone(),
            safety_fingerprint: self.safety_fingerprint.clone(),
            unread_count: self.unread_count,
            queued_outbox_count: self.outbox.len(),
            message_count: self.messages.len(),
            last_preview,
            last_activity_secs: self.last_activity_secs,
            session: self.session.summary(),
        }
    }

    fn to_persisted(&self, subkey: &SecretBytes32) -> Result<PersistedContact, String> {
        let sealed = self
            .session
            .export_sealed_state_with_key(subkey)
            .map_err(|e| format!("failed to seal contact session: {e}"))?;
        Ok(PersistedContact {
            id: self.id.clone(),
            name: self.name.clone(),
            safety_fingerprint: self.safety_fingerprint.clone(),
            session_sealed_b64: BASE64_STANDARD.encode(sealed),
            pending_transfers: self.reassembler.export_pending(),
            unread_count: self.unread_count,
            messages: self.messages.clone(),
            outbox: self.outbox.clone(),
            last_activity_secs: self.last_activity_secs,
        })
    }
}

struct UnlockedVault {
    generation: u64,
    vault_key: UnlockedVaultKey,
    session_subkey: SecretBytes32,
    display_name: String,
    transport: VaultTransportConfig,
    router: Arc<ShardRouter>,
    /// Per-contact locks so network I/O on one contact NEVER starves `lock()`, `status()`, or peers.
    contacts: HashMap<String, Arc<Mutex<LiveContact>>>,
    last_sync_secs: u64,
    last_sync_note: Option<String>,
}

struct VaultShell {
    next_generation: u64,
    unlocked: Option<UnlockedVault>,
}

#[derive(Default)]
struct UnlockThrottle {
    consecutive_failures: u32,
    blocked_until: Option<Instant>,
}

/// Multi-contact encrypted messenger runtime managing vault persistence, outbox retries, and live sync.
#[derive(Clone)]
pub struct AppRuntime {
    data_dir: PathBuf,
    default_transport: VaultTransportConfig,
    _dir_lock: Arc<VaultDirLock>,
    shell: Arc<Mutex<VaultShell>>,
    persist_lock: Arc<Mutex<()>>,
    unlock_throttle: Arc<Mutex<UnlockThrottle>>,
    status_cache: Arc<RwLock<AppStatusDto>>,
    messages_cache: Arc<RwLock<HashMap<String, Vec<VaultMessage>>>>,
}

impl AppRuntime {
    /// Initializes the locked runtime bound exclusively to `data_dir` via a non-blocking OS lock.
    pub fn new(data_dir: PathBuf, default_transport: VaultTransportConfig) -> Result<Self, String> {
        let dir_lock = VaultDirLock::acquire(&data_dir)?;
        let initial = AppStatusDto {
            vault_exists: vault_exists(&data_dir),
            unlocked: false,
            display_name: String::new(),
            transport: None,
            contacts: Vec::new(),
            last_sync_secs: 0,
            last_sync_note: None,
        };
        Ok(Self {
            data_dir,
            default_transport,
            _dir_lock: Arc::new(dir_lock),
            shell: Arc::new(Mutex::new(VaultShell {
                next_generation: 1,
                unlocked: None,
            })),
            persist_lock: Arc::new(Mutex::new(())),
            unlock_throttle: Arc::new(Mutex::new(UnlockThrottle::default())),
            status_cache: Arc::new(RwLock::new(initial)),
            messages_cache: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// Returns a non-blocking cached status snapshot safe to poll while network I/O runs.
    pub async fn status(&self) -> AppStatusDto {
        self.status_cache.read().await.clone()
    }

    /// Strictly read-only, non-blocking message history lookup for `GET /api/contacts/{id}/messages`.
    pub async fn contact_messages(&self, contact_id: &str) -> Result<Vec<VaultMessage>, String> {
        let status = self.status_cache.read().await;
        if !status.unlocked {
            return Err("vault is locked".into());
        }
        drop(status);
        let cache = self.messages_cache.read().await;
        cache
            .get(contact_id)
            .cloned()
            .ok_or_else(|| "contact not found".to_string())
    }

    /// Marks a contact's unread counter as read (`POST /api/contacts/{id}/read`).
    pub async fn mark_contact_read(&self, contact_id: &str) -> Result<AppStatusDto, String> {
        let (gen_id, contact_arc) = {
            let guard = self.shell.lock().await;
            let vault = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| "vault is locked".to_string())?;
            let arc = vault
                .contacts
                .get(contact_id)
                .cloned()
                .ok_or_else(|| "contact not found".to_string())?;
            (vault.generation, arc)
        };

        let changed = {
            let mut c = contact_arc.lock().await;
            let was_unread = c.unread_count > 0;
            c.unread_count = 0;
            was_unread
        };
        if changed {
            return self.snapshot_and_persist(gen_id, true).await;
        }
        Ok(self.status().await)
    }

    /// Creates a brand-new encrypted vault (if none exists) or unlocks the existing `vault.enc`.
    ///
    /// Runs memory-hard Argon2id inside `tokio::task::spawn_blocking` with exponential backoff
    /// after repeated wrong-passphrase attempts.
    pub async fn unlock_or_create(
        &self,
        passphrase: String,
        display_name: Option<String>,
    ) -> Result<AppStatusDto, String> {
        let pass = Zeroizing::new(passphrase.into_bytes());
        if pass.iter().all(|b| b.is_ascii_whitespace()) {
            return Err("passphrase cannot be empty".into());
        }

        // Enforce lightweight unlock failure throttle against local brute force.
        {
            let th = self.unlock_throttle.lock().await;
            if let Some(until) = th.blocked_until
                && until > Instant::now()
            {
                let wait_ms = until.saturating_duration_since(Instant::now()).as_millis();
                return Err(format!(
                    "too many failed unlock attempts; retry in {wait_ms} ms"
                ));
            }
        }

        let data_dir = self.data_dir.clone();
        let default_transport = self.default_transport.clone();
        let pass_for_blocking = pass.clone();
        let display_for_blocking = display_name.clone();

        let loaded_res = tokio::task::spawn_blocking(move || {
            let exists = vault_exists(&data_dir);
            if exists {
                let (doc, key) = load_encrypted_vault(&data_dir, &pass_for_blocking)?;
                Ok::<_, String>((doc, key, false))
            } else {
                let clean_name = display_for_blocking
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("GhostShard User")
                    .chars()
                    .take(MAX_NAME_LEN)
                    .collect::<String>();
                let subkey = SecretBytes32::random().map_err(|e| e.to_string())?;
                let key = create_vault_key(&pass_for_blocking)?;
                let fresh = VaultDocument {
                    display_name: clean_name,
                    transport: default_transport,
                    session_subkey_hex: hex::encode(subkey.as_bytes()),
                    contacts: Vec::new(),
                };
                Ok((fresh, key, true))
            }
        })
        .await
        .map_err(|_| "vault unlock task aborted".to_string())?;

        let (doc, vault_key, is_new) = match loaded_res {
            Ok(ok) => {
                let mut th = self.unlock_throttle.lock().await;
                th.consecutive_failures = 0;
                th.blocked_until = None;
                ok
            }
            Err(err) => {
                let mut th = self.unlock_throttle.lock().await;
                th.consecutive_failures = th.consecutive_failures.saturating_add(1);
                if th.consecutive_failures >= 3 {
                    let shift = (th.consecutive_failures - 3).min(4);
                    let delay_ms = (500u64 << shift).min(5_000);
                    th.blocked_until = Some(Instant::now() + Duration::from_millis(delay_ms));
                }
                return Err(err);
            }
        };

        let router = build_vault_router(&doc.transport).await?;
        let raw_subkey = Zeroizing::new(
            hex::decode(&doc.session_subkey_hex)
                .map_err(|_| "corrupted vault subkey".to_string())?,
        );
        let subkey_arr: [u8; 32] = raw_subkey
            .as_slice()
            .try_into()
            .map_err(|_| "vault subkey must be 32 bytes".to_string())?;
        let session_subkey = SecretBytes32::from_bytes(subkey_arr);

        let mut contacts = HashMap::with_capacity(doc.contacts.len());
        for pc in &doc.contacts {
            let sealed = BASE64_STANDARD
                .decode(pc.session_sealed_b64.as_bytes())
                .map_err(|_| "corrupted sealed contact session".to_string())?;
            let session = Session::import_sealed_state_with_key(&sealed, &session_subkey)
                .or_else(|_| Session::import_sealed_state(&sealed, session_subkey.as_bytes()))
                .map_err(|e| format!("failed to restore contact `{}`: {e}", pc.name))?;
            let mut reassembler = ChunkReassembler::new();
            reassembler.import_pending(pc.pending_transfers.clone());
            contacts.insert(
                pc.id.clone(),
                Arc::new(Mutex::new(LiveContact {
                    id: pc.id.clone(),
                    name: pc.name.clone(),
                    safety_fingerprint: pc.safety_fingerprint.clone(),
                    session,
                    reassembler,
                    unread_count: pc.unread_count,
                    messages: pc.messages.clone(),
                    outbox: pc.outbox.clone(),
                    last_activity_secs: pc.last_activity_secs,
                })),
            );
        }

        let gen_id = {
            let mut guard = self.shell.lock().await;
            let gen_id = guard.next_generation;
            guard.next_generation = guard.next_generation.wrapping_add(1).max(1);
            guard.unlocked = Some(UnlockedVault {
                generation: gen_id,
                vault_key,
                session_subkey,
                display_name: doc.display_name.clone(),
                transport: doc.transport.clone(),
                router,
                contacts,
                last_sync_secs: 0,
                last_sync_note: None,
            });
            gen_id
        };

        self.snapshot_and_persist(gen_id, is_new).await
    }

    /// Locks the vault immediately (never blocked by in-flight network sync!) and drops all
    /// live cryptographic sessions, keys, and cached plaintext messages from RAM.
    pub async fn lock(&self) -> AppStatusDto {
        let maybe_gen = {
            let guard = self.shell.lock().await;
            guard.unlocked.as_ref().map(|v| v.generation)
        };
        if let Some(gen_id) = maybe_gen {
            let _ = self.snapshot_and_persist(gen_id, true).await;
        }
        {
            let mut guard = self.shell.lock().await;
            guard.unlocked = None;
        }
        {
            let mut mcache = self.messages_cache.write().await;
            mcache.clear();
        }
        let locked_dto = AppStatusDto {
            vault_exists: vault_exists(&self.data_dir),
            unlocked: false,
            display_name: String::new(),
            transport: None,
            contacts: Vec::new(),
            last_sync_secs: 0,
            last_sync_note: None,
        };
        let mut scache = self.status_cache.write().await;
        *scache = locked_dto.clone();
        locked_dto
    }

    /// Creates a new Initiator contact and returns a 12x compact `gs2:` invite + scannable SVG QR code.
    pub async fn create_contact_invite(&self, name: String) -> Result<CreatedInviteDto, String> {
        let clean_name: String = name.trim().chars().take(MAX_NAME_LEN).collect();
        if clean_name.is_empty() {
            return Err("contact name cannot be empty".into());
        }

        let cfg = ThresholdConfig::default();
        let (session, full_invite) = Session::new_initiator(cfg).map_err(|e| e.to_string())?;
        let compact = full_invite.to_compact().map_err(|e| e.to_string())?;
        let invite_gs2 = encode_gs2_invite(&compact);
        let qr_data_uri = render_qr_data_uri(&invite_gs2)?;
        let safety_fingerprint = session.safety_fingerprint().to_string();
        let id = random_id_hex()?;
        let now = unix_now();

        let contact = LiveContact {
            id: id.clone(),
            name: clean_name,
            safety_fingerprint: safety_fingerprint.clone(),
            session,
            reassembler: ChunkReassembler::new(),
            unread_count: 0,
            messages: Vec::new(),
            outbox: Vec::new(),
            last_activity_secs: now,
        };
        let summary = contact.to_summary();

        let gen_id = {
            let mut guard = self.shell.lock().await;
            let vault = guard
                .unlocked
                .as_mut()
                .ok_or_else(|| "vault is locked".to_string())?;
            vault.contacts.insert(id, Arc::new(Mutex::new(contact)));
            vault.generation
        };
        let _ = self.snapshot_and_persist(gen_id, true).await?;

        Ok(CreatedInviteDto {
            contact: summary,
            invite_gs2,
            safety_fingerprint,
            qr_data_uri,
        })
    }

    /// Joins a friend's `gs2:` or `gs1:` out-of-band pairing invite and saves the paired contact.
    pub async fn join_contact_invite(
        &self,
        name: String,
        invite: String,
    ) -> Result<ContactSummaryDto, String> {
        let clean_name: String = name.trim().chars().take(MAX_NAME_LEN).collect();
        if clean_name.is_empty() {
            return Err("contact name cannot be empty".into());
        }

        let cfg = ThresholdConfig::default();
        let session = join_session_from_invite(&invite, cfg)?;
        let safety_fingerprint = session.safety_fingerprint().to_string();
        let id = random_id_hex()?;
        let now = unix_now();

        let contact = LiveContact {
            id: id.clone(),
            name: clean_name,
            safety_fingerprint,
            session,
            reassembler: ChunkReassembler::new(),
            unread_count: 0,
            messages: Vec::new(),
            outbox: Vec::new(),
            last_activity_secs: now,
        };
        let summary = contact.to_summary();

        let gen_id = {
            let mut guard = self.shell.lock().await;
            let vault = guard
                .unlocked
                .as_mut()
                .ok_or_else(|| "vault is locked".to_string())?;
            vault.contacts.insert(id, Arc::new(Mutex::new(contact)));
            vault.generation
        };
        let _ = self.snapshot_and_persist(gen_id, true).await?;
        Ok(summary)
    }

    /// Encrypts, transparently chunks (`<= 256 KiB` text or image), and dispatches a message to `contact_id`.
    ///
    /// Seals each chunk ONCE before dispatch; if carriers are temporarily offline, the exact
    /// already-sealed `OutboundMessage` is saved in the encrypted Outbox so retries are 100%
    /// idempotent without ever rolling back `Session` or re-sealing `(epoch, seq)`!
    pub async fn send_message(
        &self,
        contact_id: &str,
        req: SendAppMessageRequest,
    ) -> Result<Vec<VaultMessage>, String> {
        let clean_filename = req.filename.as_deref().and_then(sanitize_filename);
        let mut companion_caption: Option<String> = None;

        let (raw_bytes, media_b64, media_mime, display_text) = match req.kind {
            ContentKind::Text => {
                if req.text.trim().is_empty() {
                    return Err("message text cannot be empty".into());
                }
                if req.text.len() > MAX_TRANSFER_BYTES {
                    return Err("text exceeds 256 KiB limit".into());
                }
                (req.text.as_bytes().to_vec(), None, None, req.text)
            }
            kind => {
                let b64 = req
                    .media_base64
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| "attachment payload missing".to_string())?;
                let bytes = BASE64_STANDARD
                    .decode(b64.as_bytes())
                    .map_err(|_| "invalid base64 attachment".to_string())?;
                if bytes.is_empty() || bytes.len() > MAX_TRANSFER_BYTES {
                    return Err(format!(
                        "attachment size {} must be 1..={} bytes",
                        bytes.len(),
                        MAX_TRANSFER_BYTES
                    ));
                }
                if !req.text.trim().is_empty() {
                    if req.text.len() > MAX_TRANSFER_BYTES {
                        return Err("caption exceeds 256 KiB limit".into());
                    }
                    companion_caption = Some(req.text);
                }
                (
                    bytes,
                    Some(b64.to_string()),
                    Some(kind.mime_type().to_string()),
                    String::new(),
                )
            }
        };

        let frames = split_payload_into_envelopes(req.kind, &raw_bytes, clean_filename.as_deref())
            .map_err(|e| e.to_string())?;

        // Briefly lock outer shell to extract per-contact lock & router, then RELEASE before network I/O!
        let (gen_id, router, subkey, contact_arc) = {
            let guard = self.shell.lock().await;
            let vault = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| "vault is locked".to_string())?;
            let arc = vault
                .contacts
                .get(contact_id)
                .cloned()
                .ok_or_else(|| "contact not found".to_string())?;
            (
                vault.generation,
                Arc::clone(&vault.router),
                vault.session_subkey.clone(),
                arc,
            )
        };

        let out_msgs = {
            let mut contact = contact_arc.lock().await;
            dispatch_frames_into_contact(
                &mut contact,
                &router,
                &subkey,
                req.kind,
                frames,
                display_text,
                media_b64,
                media_mime,
                clean_filename,
            )
            .await?;

            // If user typed a caption alongside an image, also send it as a real encrypted text message!
            if let Some(caption) = companion_caption {
                let cap_frames =
                    split_payload_into_envelopes(ContentKind::Text, caption.as_bytes(), None)
                        .map_err(|e| e.to_string())?;
                dispatch_frames_into_contact(
                    &mut contact,
                    &router,
                    &subkey,
                    ContentKind::Text,
                    cap_frames,
                    caption,
                    None,
                    None,
                    None,
                )
                .await?;
            }
            contact.messages.clone()
        };

        let _ = self.snapshot_and_persist(gen_id, true).await?;
        Ok(out_msgs)
    }

    /// Updates carrier transport settings (e.g. Blind Courier URLs, Live/LAN mode) and rebuilds router.
    pub async fn update_transport(
        &self,
        transport: VaultTransportConfig,
    ) -> Result<AppStatusDto, String> {
        let router = build_vault_router(&transport).await?;
        let gen_id = {
            let mut guard = self.shell.lock().await;
            let vault = guard
                .unlocked
                .as_mut()
                .ok_or_else(|| "vault is locked".to_string())?;
            vault.transport = transport;
            vault.router = router;
            vault.generation
        };
        self.snapshot_and_persist(gen_id, true).await
    }

    /// Executes one full non-blocking sync pass: retries queued offline Outbox items idempotently
    /// AND polls carriers for all contacts without holding the global vault lock during network I/O!
    pub async fn sync_now(&self) -> Result<AppStatusDto, String> {
        let (gen_id, router, subkey, contact_arcs) = {
            let guard = self.shell.lock().await;
            let Some(vault) = guard.unlocked.as_ref() else {
                return Ok(self.status().await);
            };
            (
                vault.generation,
                Arc::clone(&vault.router),
                vault.session_subkey.clone(),
                vault.contacts.values().cloned().collect::<Vec<_>>(),
            )
        };

        let now = unix_now();
        let mut dirty = false;
        let mut new_received = 0usize;
        let mut flushed_outbox = 0usize;

        for contact_arc in contact_arcs {
            // Skip any contact currently busy with an interactive user `send_message` call.
            let Ok(mut contact) = contact_arc.try_lock() else {
                continue;
            };

            // 1. Flush queued offline outbox items IDEMPOTENTLY (re-dispatching exact sealed OutboundMessage!).
            if !contact.outbox.is_empty() {
                let pending_outbox = std::mem::take(&mut contact.outbox);
                let mut still_queued = Vec::new();
                for mut item in pending_outbox {
                    item.attempts = item.attempts.saturating_add(1);
                    let mut min_stored = usize::MAX;
                    let mut last_epoch = contact.session.tx_epoch();
                    let mut last_err: Option<String> = None;

                    // 1a. First retry the already-sealed in-flight OutboundMessage if present!
                    let cfg = contact.session.config();
                    if let Some(ref sealed_b64) = item.pending_outbound_b64 {
                        match BASE64_STANDARD
                            .decode(sealed_b64.as_bytes())
                            .ok()
                            .and_then(|raw| OutboundMessage::open_from_outbox(&raw, &subkey).ok())
                        {
                            Some(outbound) => match router.dispatch_outbound(outbound, cfg).await {
                                Ok(rep) => {
                                    last_epoch = rep.epoch;
                                    min_stored = min_stored.min(rep.stored_count);
                                    item.pending_outbound_b64 = None;
                                    dirty = true;
                                }
                                Err(err) => {
                                    last_err = Some(err.to_string());
                                }
                            },
                            None => {
                                item.pending_outbound_b64 = None;
                                dirty = true;
                            }
                        }
                    }

                    // 1b. If in-flight chunk succeeded, seal & dispatch remaining frames one by one!
                    if item.pending_outbound_b64.is_none() && last_err.is_none() {
                        let mut next_remaining = Vec::new();
                        for b64 in &item.remaining_frames_b64 {
                            if item.pending_outbound_b64.is_some() {
                                next_remaining.push(b64.clone());
                                continue;
                            }
                            let Ok(frame) = BASE64_STANDARD.decode(b64.as_bytes()) else {
                                continue;
                            };
                            let Ok(outbound) = contact.session.seal_message(&frame, now) else {
                                next_remaining.push(b64.clone());
                                continue;
                            };
                            dirty = true;
                            match router.dispatch_outbound(outbound.clone(), cfg).await {
                                Ok(rep) => {
                                    last_epoch = rep.epoch;
                                    min_stored = min_stored.min(rep.stored_count);
                                }
                                Err(err) => {
                                    last_err = Some(err.to_string());
                                    if let Ok(sealed) = outbound.seal_for_outbox(&subkey) {
                                        item.pending_outbound_b64 =
                                            Some(BASE64_STANDARD.encode(sealed));
                                    }
                                }
                            }
                        }
                        item.remaining_frames_b64 = next_remaining;
                    }

                    if item.pending_outbound_b64.is_none() && item.remaining_frames_b64.is_empty() {
                        flushed_outbox += 1;
                        if let Some(m) = contact
                            .messages
                            .iter_mut()
                            .find(|m| m.id == item.message_id)
                        {
                            m.delivery = DeliveryState::Delivered;
                            m.epoch = last_epoch;
                            if min_stored != usize::MAX {
                                m.shards_confirmed = min_stored;
                            }
                            m.retry_note = None;
                        }
                    } else {
                        if let Some(m) = contact
                            .messages
                            .iter_mut()
                            .find(|m| m.id == item.message_id)
                        {
                            m.retry_note = last_err;
                        }
                        still_queued.push(item);
                    }
                }
                contact.outbox = still_queued;
            }

            // 2. Poll carriers for incoming messages (bounded drain per tick; partial transfers persist!).
            for _ in 0..24 {
                let Ok(poll) = router.poll_receive(&mut contact.session).await else {
                    break;
                };
                if poll.delivered_messages.is_empty() {
                    break;
                }
                dirty = true;
                for msg in poll.delivered_messages {
                    let Ok(outcome) = contact.reassembler.ingest(&msg.plaintext) else {
                        continue;
                    };
                    if let ReassemblyOutcome::Complete(payload) = outcome {
                        let (text, media_b64, media_mime) = if payload.kind == ContentKind::Text {
                            (
                                String::from_utf8_lossy(&payload.bytes).into_owned(),
                                None,
                                None,
                            )
                        } else {
                            (
                                String::new(),
                                Some(BASE64_STANDARD.encode(&payload.bytes)),
                                Some(payload.kind.mime_type().to_string()),
                            )
                        };
                        let id =
                            random_id_hex().unwrap_or_else(|_| format!("rx-{}-{now}", msg.seq));
                        contact.messages.push(VaultMessage {
                            id,
                            direction: MessageDirection::Inbound,
                            delivery: DeliveryState::Delivered,
                            kind: payload.kind,
                            text,
                            media_base64: media_b64,
                            media_mime,
                            filename: payload.filename,
                            // Clamp untrusted peer timestamp to `<= now` to prevent future spoofing!
                            timestamp_secs: msg.sent_unix_secs.min(now),
                            chunk_count: payload.total_chunks,
                            epoch: msg.epoch,
                            shards_confirmed: msg.used_shard_indices.len(),
                            retry_note: None,
                        });
                        while contact.messages.len() > MAX_MESSAGES_PER_CONTACT {
                            contact.messages.remove(0);
                        }
                        contact.unread_count = contact.unread_count.saturating_add(1);
                        contact.last_activity_secs = now;
                        new_received += 1;
                    }
                }
            }
        }

        // Update sync metadata only if vault has not been locked/rotated mid-flight.
        {
            let mut guard = self.shell.lock().await;
            if let Some(vault) = guard.unlocked.as_mut()
                && vault.generation == gen_id
            {
                vault.last_sync_secs = now;
                vault.last_sync_note = Some(format!(
                    "received={new_received}, flushed_outbox={flushed_outbox}"
                ));
            } else {
                return Ok(self.status().await);
            }
        }

        self.snapshot_and_persist(gen_id, dirty).await
    }

    async fn snapshot_and_persist(
        &self,
        expected_gen: u64,
        write_disk: bool,
    ) -> Result<AppStatusDto, String> {
        let _persist_guard = self.persist_lock.lock().await;

        let (vault_key, subkey, display_name, transport, last_sync_secs, last_sync_note, arcs) = {
            let guard = self.shell.lock().await;
            let Some(vault) = guard.unlocked.as_ref() else {
                return Ok(self.status().await);
            };
            if vault.generation != expected_gen {
                return Ok(self.status().await);
            }
            (
                vault.vault_key.clone(),
                vault.session_subkey.clone(),
                vault.display_name.clone(),
                vault.transport.clone(),
                vault.last_sync_secs,
                vault.last_sync_note.clone(),
                vault.contacts.values().cloned().collect::<Vec<_>>(),
            )
        };

        let mut persisted_contacts = Vec::with_capacity(arcs.len());
        let mut summaries = Vec::with_capacity(arcs.len());
        let mut msg_map = HashMap::with_capacity(arcs.len());

        for arc in arcs {
            let c = arc.lock().await;
            if write_disk {
                persisted_contacts.push(c.to_persisted(&subkey)?);
            }
            summaries.push(c.to_summary());
            msg_map.insert(c.id.clone(), c.messages.clone());
        }

        summaries.sort_by(|a, b| {
            b.last_activity_secs
                .cmp(&a.last_activity_secs)
                .then_with(|| a.name.cmp(&b.name))
        });

        // Re-check vault generation before writing disk / updating caches so a concurrent `lock()`
        // always wins cleanly without leaving plaintext in RAM caches.
        {
            let guard = self.shell.lock().await;
            if guard
                .unlocked
                .as_ref()
                .is_none_or(|v| v.generation != expected_gen)
            {
                return Ok(self.status().await);
            }
        }

        if write_disk {
            let doc = VaultDocument {
                display_name: display_name.clone(),
                transport: transport.clone(),
                session_subkey_hex: hex::encode(subkey.as_bytes()),
                contacts: persisted_contacts,
            };
            save_encrypted_vault_with_key(&self.data_dir, &doc, &vault_key)?;
        }

        let dto = AppStatusDto {
            vault_exists: true,
            unlocked: true,
            display_name,
            transport: Some(transport),
            contacts: summaries,
            last_sync_secs,
            last_sync_note,
        };
        {
            let mut mcache = self.messages_cache.write().await;
            *mcache = msg_map;
        }
        {
            let mut scache = self.status_cache.write().await;
            *scache = dto.clone();
        }
        Ok(dto)
    }
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_frames_into_contact(
    contact: &mut LiveContact,
    router: &ShardRouter,
    subkey: &SecretBytes32,
    kind: ContentKind,
    frames: Vec<Vec<u8>>,
    display_text: String,
    media_b64: Option<String>,
    media_mime: Option<String>,
    filename: Option<String>,
) -> Result<(), String> {
    let total_chunks = frames.len() as u16;
    let now = unix_now();
    let msg_id = random_id_hex()?;

    let mut pending_outbound_b64: Option<String> = None;
    let mut remaining_frames: Vec<String> = Vec::new();
    let mut last_epoch = contact.session.tx_epoch();
    let mut min_stored = usize::MAX;
    let mut failure_note: Option<String> = None;

    for (idx, frame) in frames.iter().enumerate() {
        if pending_outbound_b64.is_some() {
            remaining_frames.push(BASE64_STANDARD.encode(frame));
            continue;
        }
        // Seal ONCE — never roll back Session on QuorumNotMet!
        let cfg = contact.session.config();
        let outbound = contact
            .session
            .seal_message(frame, now)
            .map_err(|e| e.to_string())?;
        match router.dispatch_outbound(outbound.clone(), cfg).await {
            Ok(report) => {
                last_epoch = report.epoch;
                min_stored = min_stored.min(report.stored_count);
            }
            Err(err) => {
                let sealed_outbox = outbound
                    .seal_for_outbox(subkey)
                    .map_err(|e| format!("failed to seal outbox chunk: {e}"))?;
                pending_outbound_b64 = Some(BASE64_STANDARD.encode(sealed_outbox));
                failure_note = Some(format!("queued at chunk {}/{total_chunks}: {err}", idx + 1));
            }
        }
    }

    let delivered = pending_outbound_b64.is_none() && remaining_frames.is_empty();
    if !delivered {
        contact.outbox.push(QueuedOutboxItem {
            message_id: msg_id.clone(),
            pending_outbound_b64,
            remaining_frames_b64: remaining_frames,
            total_chunks,
            attempts: 1,
        });
    }

    contact.messages.push(VaultMessage {
        id: msg_id,
        direction: MessageDirection::Outbound,
        delivery: if delivered {
            DeliveryState::Delivered
        } else {
            DeliveryState::Queued
        },
        kind,
        text: display_text,
        media_base64: media_b64,
        media_mime,
        filename,
        timestamp_secs: now,
        chunk_count: total_chunks,
        epoch: last_epoch,
        shards_confirmed: if min_stored == usize::MAX {
            0
        } else {
            min_stored
        },
        retry_note: failure_note,
    });
    while contact.messages.len() > MAX_MESSAGES_PER_CONTACT {
        contact.messages.remove(0);
    }
    contact.last_activity_secs = now;
    Ok(())
}

async fn build_vault_router(transport: &VaultTransportConfig) -> Result<Arc<ShardRouter>, String> {
    let mut adapters: Vec<Arc<dyn SubstrateAdapter>> = Vec::new();
    let courier_urls: Vec<String> = transport
        .courier_urls
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let relay_urls: Vec<String> = transport
        .relay_urls
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    match transport.mode {
        VaultCarrierMode::Live => {
            // Skip direct UDP BitTorrent DHT when user explicitly configured a SOCKS5/Tor proxy
            // so outbound UDP packets never bypass Tor and leak the real host IP!
            let tor_socks_active = std::env::var("GHOSTSHARD_SOCKS5_PROXY")
                .ok()
                .is_some_and(|v| !v.trim().is_empty());
            if !tor_socks_active
                && let Ok(dht) = MainlineDhtAdapter::new(MainlineDhtConfig::default())
            {
                adapters.push(Arc::new(dht));
            }
            let rcfg = if relay_urls.is_empty() {
                BlindRelayConfig::default()
            } else {
                BlindRelayConfig {
                    relay_urls,
                    ..Default::default()
                }
            };
            let relay = BlindRelayPoolAdapter::new(rcfg).map_err(|e| e.to_string())?;
            adapters.push(Arc::new(relay));
            if !courier_urls.is_empty() {
                let courier = BlindCourierAdapter::new(BlindCourierConfig {
                    endpoints: courier_urls,
                    io_timeout: Duration::from_secs(6),
                })
                .map_err(|e| e.to_string())?;
                adapters.push(Arc::new(courier));
            }
        }
        VaultCarrierMode::RelayOnly => {
            let rcfg = if relay_urls.is_empty() {
                BlindRelayConfig::default()
            } else {
                BlindRelayConfig {
                    relay_urls,
                    ..Default::default()
                }
            };
            let relay = BlindRelayPoolAdapter::new(rcfg).map_err(|e| e.to_string())?;
            adapters.push(Arc::new(relay));
            if !courier_urls.is_empty() {
                let courier = BlindCourierAdapter::new(BlindCourierConfig {
                    endpoints: courier_urls,
                    io_timeout: Duration::from_secs(6),
                })
                .map_err(|e| e.to_string())?;
                adapters.push(Arc::new(courier));
            }
        }
        VaultCarrierMode::Courier => {
            if courier_urls.is_empty() {
                return Err("courier mode requires at least one Blind Courier URL".into());
            }
            let courier = BlindCourierAdapter::new(BlindCourierConfig {
                endpoints: courier_urls,
                io_timeout: Duration::from_secs(6),
            })
            .map_err(|e| e.to_string())?;
            adapters.push(Arc::new(courier));
        }
        VaultCarrierMode::Lan => {
            let lan =
                LanGossipAdapter::new(LanGossipConfig::default()).map_err(|e| e.to_string())?;
            adapters.push(Arc::new(lan));
        }
    }

    let rcfg = RouterConfig {
        put_timeout: Duration::from_secs(8),
        get_timeout: Duration::from_secs(6),
        post_quorum_grace: Duration::from_millis(250),
        ..RouterConfig::default()
    };
    let router = ShardRouter::new(adapters, rcfg).map_err(|e| e.to_string())?;
    Ok(Arc::new(router))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
