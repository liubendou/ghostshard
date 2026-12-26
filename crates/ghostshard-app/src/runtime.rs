use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ghostshard_core::{
    ChunkReassembler, ContentKind, MAX_TRANSFER_BYTES, ReassemblyOutcome, SecretBytes32, Session,
    SubstrateAdapter, ThresholdConfig, split_payload_into_envelopes,
};
use ghostshard_substrates::{
    BlindCourierAdapter, BlindCourierConfig, BlindRelayConfig, BlindRelayPoolAdapter,
    LanGossipAdapter, LanGossipConfig, MainlineDhtAdapter, MainlineDhtConfig, PlacementStrategy,
    RouterConfig, ShardRouter,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock};
use zeroize::Zeroizing;

use crate::vault::{
    ContactSummaryDto, DeliveryState, MessageDirection, PersistedContact, QueuedOutboxItem,
    VaultCarrierMode, VaultDirLock, VaultDocument, VaultMessage, VaultTransportConfig,
    encode_gs2_invite, join_session_from_invite, load_encrypted_vault, random_id_hex,
    render_qr_data_uri, save_encrypted_vault, vault_exists,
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
    /// UTF-8 text body (required for `text`; optional caption for images).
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
}

struct UnlockedVault {
    passphrase: Zeroizing<Vec<u8>>,
    session_subkey: Zeroizing<Vec<u8>>,
    display_name: String,
    transport: VaultTransportConfig,
    router: Arc<ShardRouter>,
    contacts: HashMap<String, LiveContact>,
    last_sync_secs: u64,
    last_sync_note: Option<String>,
}

/// Multi-contact encrypted messenger runtime managing vault persistence, outbox retries, and live sync.
#[derive(Clone)]
pub struct AppRuntime {
    data_dir: PathBuf,
    default_transport: VaultTransportConfig,
    _dir_lock: Arc<VaultDirLock>,
    inner: Arc<Mutex<Option<UnlockedVault>>>,
    status_cache: Arc<RwLock<AppStatusDto>>,
}

impl AppRuntime {
    /// Initializes the locked runtime bound exclusively to `data_dir` via an OS advisory lock.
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
            inner: Arc::new(Mutex::new(None)),
            status_cache: Arc::new(RwLock::new(initial)),
        })
    }

    /// Returns a non-blocking cached status snapshot safe to poll while network I/O runs.
    pub async fn status(&self) -> AppStatusDto {
        self.status_cache.read().await.clone()
    }

    async fn refresh_cache_locked(&self, guard: &Option<UnlockedVault>) -> AppStatusDto {
        let dto = match guard {
            Some(v) => {
                let mut contacts: Vec<ContactSummaryDto> =
                    v.contacts.values().map(LiveContact::to_summary).collect();
                contacts.sort_by(|a, b| {
                    b.last_activity_secs
                        .cmp(&a.last_activity_secs)
                        .then_with(|| a.name.cmp(&b.name))
                });
                AppStatusDto {
                    vault_exists: true,
                    unlocked: true,
                    display_name: v.display_name.clone(),
                    transport: Some(v.transport.clone()),
                    contacts,
                    last_sync_secs: v.last_sync_secs,
                    last_sync_note: v.last_sync_note.clone(),
                }
            }
            None => AppStatusDto {
                vault_exists: vault_exists(&self.data_dir),
                unlocked: false,
                display_name: String::new(),
                transport: None,
                contacts: Vec::new(),
                last_sync_secs: 0,
                last_sync_note: None,
            },
        };
        let mut w = self.status_cache.write().await;
        *w = dto.clone();
        dto
    }

    /// Creates a brand-new encrypted vault (if none exists) or unlocks the existing `vault.enc`.
    pub async fn unlock_or_create(
        &self,
        passphrase: String,
        display_name: Option<String>,
    ) -> Result<AppStatusDto, String> {
        if passphrase.trim().is_empty() {
            return Err("passphrase cannot be empty".into());
        }

        let exists = vault_exists(&self.data_dir);
        let (doc, is_new) = if exists {
            let loaded = load_encrypted_vault(&self.data_dir, passphrase.as_bytes())?;
            (loaded, false)
        } else {
            let clean_name = display_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("GhostShard User")
                .chars()
                .take(MAX_NAME_LEN)
                .collect::<String>();
            let subkey = SecretBytes32::random().map_err(|e| e.to_string())?;
            let fresh = VaultDocument {
                display_name: clean_name,
                transport: self.default_transport.clone(),
                session_subkey_hex: hex::encode(subkey.as_bytes()),
                contacts: Vec::new(),
            };
            (fresh, true)
        };

        let router = build_vault_router(&doc.transport).await?;
        let subkey_bytes = Zeroizing::new(
            hex::decode(&doc.session_subkey_hex)
                .map_err(|_| "corrupted vault subkey".to_string())?,
        );

        let mut contacts = HashMap::with_capacity(doc.contacts.len());
        for pc in doc.contacts {
            let sealed = BASE64_STANDARD
                .decode(pc.session_sealed_b64.as_bytes())
                .map_err(|_| "corrupted sealed contact session".to_string())?;
            let session = Session::import_sealed_state(&sealed, &subkey_bytes)
                .map_err(|e| format!("failed to restore contact `{}`: {e}", pc.name))?;
            contacts.insert(
                pc.id.clone(),
                LiveContact {
                    id: pc.id,
                    name: pc.name,
                    safety_fingerprint: pc.safety_fingerprint,
                    session,
                    reassembler: ChunkReassembler::new(),
                    unread_count: pc.unread_count,
                    messages: pc.messages,
                    outbox: pc.outbox,
                    last_activity_secs: pc.last_activity_secs,
                },
            );
        }

        let unlocked = UnlockedVault {
            passphrase: Zeroizing::new(passphrase.into_bytes()),
            session_subkey: subkey_bytes,
            display_name: doc.display_name,
            transport: doc.transport,
            router,
            contacts,
            last_sync_secs: 0,
            last_sync_note: None,
        };

        if is_new {
            persist_unlocked(&self.data_dir, &unlocked)?;
        }

        let mut guard = self.inner.lock().await;
        *guard = Some(unlocked);
        Ok(self.refresh_cache_locked(&guard).await)
    }

    /// Locks the vault and drops all live cryptographic sessions from RAM immediately.
    pub async fn lock(&self) -> AppStatusDto {
        let mut guard = self.inner.lock().await;
        if let Some(ref v) = *guard {
            let _ = persist_unlocked(&self.data_dir, v);
        }
        *guard = None;
        self.refresh_cache_locked(&guard).await
    }

    /// Creates a new Initiator contact and returns a 12x compact `gs2:` invite + scannable SVG QR code.
    pub async fn create_contact_invite(&self, name: String) -> Result<CreatedInviteDto, String> {
        let clean_name: String = name.trim().chars().take(MAX_NAME_LEN).collect();
        if clean_name.is_empty() {
            return Err("contact name cannot be empty".into());
        }

        let mut guard = self.inner.lock().await;
        let vault = guard
            .as_mut()
            .ok_or_else(|| "vault is locked".to_string())?;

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
        vault.contacts.insert(id, contact);
        persist_unlocked(&self.data_dir, vault)?;
        let _ = self.refresh_cache_locked(&guard).await;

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

        let mut guard = self.inner.lock().await;
        let vault = guard
            .as_mut()
            .ok_or_else(|| "vault is locked".to_string())?;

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
        vault.contacts.insert(id, contact);
        persist_unlocked(&self.data_dir, vault)?;
        let _ = self.refresh_cache_locked(&guard).await;
        Ok(summary)
    }

    /// Returns a contact's message history and clears its unread badge.
    pub async fn contact_messages(&self, contact_id: &str) -> Result<Vec<VaultMessage>, String> {
        let mut guard = self.inner.lock().await;
        let vault = guard
            .as_mut()
            .ok_or_else(|| "vault is locked".to_string())?;
        let contact = vault
            .contacts
            .get_mut(contact_id)
            .ok_or_else(|| "contact not found".to_string())?;
        let changed = contact.unread_count > 0;
        contact.unread_count = 0;
        let msgs = contact.messages.clone();
        if changed {
            persist_unlocked(&self.data_dir, vault)?;
            let _ = self.refresh_cache_locked(&guard).await;
        }
        Ok(msgs)
    }

    /// Encrypts, transparently chunks (`<= 256 KiB` text or image), and dispatches a message to `contact_id`.
    ///
    /// If carriers are temporarily offline, the remaining chunks are persisted into the contact's
    /// encrypted offline Outbox for automatic background retry without losing user input.
    pub async fn send_message(
        &self,
        contact_id: &str,
        req: SendAppMessageRequest,
    ) -> Result<Vec<VaultMessage>, String> {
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
                (
                    bytes,
                    Some(b64.to_string()),
                    Some(kind.mime_type().to_string()),
                    req.text,
                )
            }
        };

        let frames = split_payload_into_envelopes(req.kind, &raw_bytes, req.filename.as_deref())
            .map_err(|e| e.to_string())?;
        let total_chunks = frames.len() as u16;
        let now = unix_now();
        let msg_id = random_id_hex()?;

        let mut guard = self.inner.lock().await;
        let vault = guard
            .as_mut()
            .ok_or_else(|| "vault is locked".to_string())?;
        let router = Arc::clone(&vault.router);
        let contact = vault
            .contacts
            .get_mut(contact_id)
            .ok_or_else(|| "contact not found".to_string())?;

        let mut remaining_frames = Vec::new();
        let mut last_epoch = contact.session.tx_epoch();
        let mut min_stored = usize::MAX;
        let mut failure_note: Option<String> = None;

        for (idx, frame) in frames.iter().enumerate() {
            if !remaining_frames.is_empty() {
                remaining_frames.push(BASE64_STANDARD.encode(frame));
                continue;
            }
            // Snapshot before attempting send so a failed dispatch never burns a sequence slot!
            let backup_session = contact
                .session
                .clone_in_memory()
                .map_err(|e| e.to_string())?;
            match router.send_message(&mut contact.session, frame, now).await {
                Ok(report) => {
                    last_epoch = report.epoch;
                    min_stored = min_stored.min(report.stored_count);
                }
                Err(err) => {
                    contact.session = backup_session;
                    failure_note =
                        Some(format!("queued at chunk {}/{total_chunks}: {err}", idx + 1));
                    remaining_frames.push(BASE64_STANDARD.encode(frame));
                }
            }
        }

        let delivered = remaining_frames.is_empty();
        if !delivered {
            contact.outbox.push(QueuedOutboxItem {
                message_id: msg_id.clone(),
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
            kind: req.kind,
            text: display_text,
            media_base64: media_b64,
            media_mime,
            filename: req.filename,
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

        let out_msgs = contact.messages.clone();
        persist_unlocked(&self.data_dir, vault)?;
        let _ = self.refresh_cache_locked(&guard).await;
        Ok(out_msgs)
    }

    /// Updates carrier transport settings (e.g. Blind Courier URLs, Live/LAN mode) and rebuilds router.
    pub async fn update_transport(
        &self,
        transport: VaultTransportConfig,
    ) -> Result<AppStatusDto, String> {
        let router = build_vault_router(&transport).await?;
        let mut guard = self.inner.lock().await;
        let vault = guard
            .as_mut()
            .ok_or_else(|| "vault is locked".to_string())?;
        vault.transport = transport;
        vault.router = router;
        persist_unlocked(&self.data_dir, vault)?;
        Ok(self.refresh_cache_locked(&guard).await)
    }

    /// Executes one full sync pass: retries queued offline Outbox items AND polls carriers for all contacts.
    pub async fn sync_now(&self) -> Result<AppStatusDto, String> {
        let mut guard = self.inner.lock().await;
        let Some(vault) = guard.as_mut() else {
            return Ok(self.refresh_cache_locked(&guard).await);
        };

        let router = Arc::clone(&vault.router);
        let now = unix_now();
        let mut dirty = false;
        let mut new_received = 0usize;
        let mut flushed_outbox = 0usize;

        for contact in vault.contacts.values_mut() {
            // 1. Flush any queued offline outbox items automatically.
            if !contact.outbox.is_empty() {
                let mut still_queued = Vec::new();
                for mut item in contact.outbox.drain(..) {
                    item.attempts = item.attempts.saturating_add(1);
                    let mut remaining = Vec::new();
                    let mut min_stored = usize::MAX;
                    let mut last_epoch = contact.session.tx_epoch();
                    let mut last_err = None;

                    for b64 in &item.remaining_frames_b64 {
                        if !remaining.is_empty() {
                            remaining.push(b64.clone());
                            continue;
                        }
                        let Ok(frame) = BASE64_STANDARD.decode(b64.as_bytes()) else {
                            continue;
                        };
                        let Ok(backup) = contact.session.clone_in_memory() else {
                            remaining.push(b64.clone());
                            continue;
                        };
                        match router.send_message(&mut contact.session, &frame, now).await {
                            Ok(rep) => {
                                last_epoch = rep.epoch;
                                min_stored = min_stored.min(rep.stored_count);
                                dirty = true;
                            }
                            Err(err) => {
                                contact.session = backup;
                                last_err = Some(err.to_string());
                                remaining.push(b64.clone());
                            }
                        }
                    }

                    if remaining.is_empty() {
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
                        item.remaining_frames_b64 = remaining;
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

            // 2. Poll carriers for incoming messages (loop while messages arrive to drain multi-chunk bursts!).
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
                            timestamp_secs: msg.sent_unix_secs.max(now),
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

        vault.last_sync_secs = now;
        vault.last_sync_note = Some(format!(
            "received={new_received}, flushed_outbox={flushed_outbox}"
        ));
        if dirty {
            persist_unlocked(&self.data_dir, vault)?;
        }
        Ok(self.refresh_cache_locked(&guard).await)
    }
}

fn persist_unlocked(data_dir: &Path, vault: &UnlockedVault) -> Result<(), String> {
    let mut contacts = Vec::with_capacity(vault.contacts.len());
    for c in vault.contacts.values() {
        let sealed = c
            .session
            .export_sealed_state(&vault.session_subkey)
            .map_err(|e| format!("failed to seal contact session: {e}"))?;
        contacts.push(PersistedContact {
            id: c.id.clone(),
            name: c.name.clone(),
            safety_fingerprint: c.safety_fingerprint.clone(),
            session_sealed_b64: BASE64_STANDARD.encode(sealed),
            unread_count: c.unread_count,
            messages: c.messages.clone(),
            outbox: c.outbox.clone(),
            last_activity_secs: c.last_activity_secs,
        });
    }
    let doc = VaultDocument {
        display_name: vault.display_name.clone(),
        transport: vault.transport.clone(),
        session_subkey_hex: hex::encode(vault.session_subkey.as_slice()),
        contacts,
    };
    save_encrypted_vault(data_dir, &doc, &vault.passphrase)
}

async fn build_vault_router(cfg: &VaultTransportConfig) -> Result<Arc<ShardRouter>, String> {
    let mut substrates: Vec<Arc<dyn SubstrateAdapter>> = Vec::new();
    match cfg.mode {
        VaultCarrierMode::Live => {
            let dht = Arc::new(
                MainlineDhtAdapter::new(MainlineDhtConfig {
                    bootstrap_nodes: None,
                    bind_address: None,
                    put_timeout: Duration::from_secs(6),
                    get_timeout: Duration::from_secs(6),
                    max_candidates: 8,
                })
                .map_err(|e| e.to_string())?,
            );
            let _ = dht.wait_bootstrapped(Duration::from_secs(3)).await;
            substrates.push(dht);
            if !cfg.relay_urls.is_empty() {
                let relays = Arc::new(
                    BlindRelayPoolAdapter::new(BlindRelayConfig {
                        relay_urls: cfg.relay_urls.clone(),
                        ..Default::default()
                    })
                    .map_err(|e| e.to_string())?,
                );
                substrates.push(relays);
            }
        }
        VaultCarrierMode::RelayOnly => {
            let relays = Arc::new(
                BlindRelayPoolAdapter::new(BlindRelayConfig {
                    relay_urls: cfg.relay_urls.clone(),
                    ..Default::default()
                })
                .map_err(|e| e.to_string())?,
            );
            substrates.push(relays);
        }
        VaultCarrierMode::Lan => {
            let lan = Arc::new(
                LanGossipAdapter::new(LanGossipConfig::default()).map_err(|e| e.to_string())?,
            );
            substrates.push(lan);
        }
        VaultCarrierMode::Courier => {}
    }

    if !cfg.courier_urls.is_empty() {
        let courier = Arc::new(
            BlindCourierAdapter::new(BlindCourierConfig {
                endpoints: cfg.courier_urls.clone(),
                io_timeout: Duration::from_secs(6),
            })
            .map_err(|e| e.to_string())?,
        );
        substrates.push(courier);
    }

    if substrates.is_empty() {
        return Err(
            "at least one active carrier (courier URL, relay URL, or LAN) is required".into(),
        );
    }

    let router = ShardRouter::new(
        substrates,
        RouterConfig {
            put_timeout: Duration::from_secs(8),
            get_timeout: Duration::from_secs(6),
            post_quorum_grace: Duration::from_millis(200),
            placement: PlacementStrategy::BalancedHeterogeneous,
        },
    )
    .map_err(|e| e.to_string())?;
    Ok(Arc::new(router))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
