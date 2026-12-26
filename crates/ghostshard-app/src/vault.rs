use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ghostshard_core::{
    CompactPairingInvite, ContentKind, PairingInvite, SecretBytes32, Session, SessionSummary,
};
use ghostshard_substrates::DEFAULT_PUBLIC_BLIND_RELAYS;
use qrcode::QrCode;
use qrcode::render::svg;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const VAULT_MAGIC: &[u8; 8] = b"GSVAULT1";
const VAULT_VERSION: u8 = 1;
const VAULT_ARGON2_M_KIB: u32 = 19 * 1024;
const VAULT_ARGON2_T_COST: u32 = 2;
const VAULT_ARGON2_P_COST: u32 = 1;
const VAULT_HEADER_BYTES: usize = 8 + 1 + 4 + 4 + 4 + 32 + 24; // 77 bytes

/// Transport mode persisted inside a user's local encrypted vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultCarrierMode {
    /// Global BitTorrent Mainline DHT + public blind relays (+ optional blind couriers).
    Live,
    /// Rotating public blind relays (+ optional blind couriers).
    RelayOnly,
    /// Self-hosted TCP/HTTP(S) Blind Courier node(s) only (ideal for LAN/VPS/private mesh).
    Courier,
    /// Zero-internet local Wi-Fi/LAN UDP multicast gossip.
    Lan,
}

/// Persistent transport settings saved inside `vault.enc`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultTransportConfig {
    /// Active carrier routing mode.
    pub mode: VaultCarrierMode,
    /// Optional self-hosted Blind Courier HTTP(S) base URLs.
    pub courier_urls: Vec<String>,
    /// Curated or user-customized public NIP-01 blind relay WSS URLs.
    pub relay_urls: Vec<String>,
}

impl Default for VaultTransportConfig {
    fn default() -> Self {
        Self {
            mode: VaultCarrierMode::Live,
            courier_urls: Vec::new(),
            relay_urls: DEFAULT_PUBLIC_BLIND_RELAYS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        }
    }
}

/// Message direction inside a contact's chat history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MessageDirection {
    /// Sent by local user.
    Outbound,
    /// Received from remote peer.
    Inbound,
}

/// Delivery lifecycle state of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeliveryState {
    /// Waiting in encrypted offline outbox for automatic retry when carriers recover.
    Queued,
    /// Scattered across carriers meeting `>= k` quorum (or received cleanly).
    Delivered,
}

/// One decrypted chat message or media attachment stored in the encrypted vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultMessage {
    /// Unique local message identifier.
    pub id: String,
    /// Direction (`outbound` or `inbound`).
    pub direction: MessageDirection,
    /// Delivery state (`queued` or `delivered`).
    pub delivery: DeliveryState,
    /// Payload content type (`text`, `imagepng`, `imagewebp`, `imagejpeg`, `binary`).
    pub kind: ContentKind,
    /// UTF-8 message body (for text messages or attachment caption).
    pub text: String,
    /// Optional base64-encoded image/file attachment bytes (served via `data:` URI in UI).
    pub media_base64: Option<String>,
    /// Optional MIME type for `media_base64`.
    pub media_mime: Option<String>,
    /// Optional sanitized filename.
    pub filename: Option<String>,
    /// Unix timestamp in seconds.
    pub timestamp_secs: u64,
    /// Number of 2,208 B envelopes used to carry this message.
    pub chunk_count: u16,
    /// Last ratchet epoch observed on this message.
    pub epoch: u32,
    /// Number of shards stored on dispatch (or used on receive).
    pub shards_confirmed: usize,
    /// Optional human-readable retry note while queued.
    pub retry_note: Option<String>,
}

/// Persistent offline outbox item awaiting automatic carrier retry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueuedOutboxItem {
    /// Matching `VaultMessage.id` to mark `Delivered` once all chunks succeed.
    pub message_id: String,
    /// Pre-framed envelope payloads (each `<= 895 B`) remaining to send.
    pub remaining_frames_b64: Vec<String>,
    /// Total chunk count for progress reporting.
    pub total_chunks: u16,
    /// Retry attempt counter.
    pub attempts: u32,
}

/// Persisted on-disk representation of one paired 1v1 contact.
#[derive(Clone, Serialize, Deserialize)]
pub struct PersistedContact {
    /// Unique local contact ID.
    pub id: String,
    /// Friendly display name chosen locally.
    pub name: String,
    /// Non-secret 30-digit (`6 x 5`) safety fingerprint shared with peer.
    pub safety_fingerprint: String,
    /// Base64-encoded Argon2id+AEAD sealed `ghostshard_core::Session` bytes (protected by an
    /// internal vault subkey so the outer vault only runs Argon2id once on unlock!).
    pub session_sealed_b64: String,
    /// Unread incoming message counter.
    pub unread_count: usize,
    /// Chronological encrypted message transcript.
    pub messages: Vec<VaultMessage>,
    /// Pending offline outbox items awaiting retry.
    pub outbox: Vec<QueuedOutboxItem>,
    /// Last activity Unix timestamp.
    pub last_activity_secs: u64,
}

/// Complete plaintext structure serialized inside `vault.enc` before outer AEAD encryption.
#[derive(Clone, Serialize, Deserialize)]
pub struct VaultDocument {
    /// Local user display name.
    pub display_name: String,
    /// Active carrier configuration.
    pub transport: VaultTransportConfig,
    /// Random 32-byte hex subkey sealing individual `Session` blobs inside this vault.
    pub session_subkey_hex: String,
    /// All paired 1v1 contacts.
    pub contacts: Vec<PersistedContact>,
}

/// Non-secret contact summary sent to the frontend UI.
#[derive(Debug, Clone, Serialize)]
pub struct ContactSummaryDto {
    /// Contact identifier.
    pub id: String,
    /// Local contact nickname.
    pub name: String,
    /// 30-digit safety number.
    pub safety_fingerprint: String,
    /// Unread incoming count.
    pub unread_count: usize,
    /// Queued offline outbox count.
    pub queued_outbox_count: usize,
    /// Total stored messages.
    pub message_count: usize,
    /// Last message preview text.
    pub last_preview: String,
    /// Last activity Unix timestamp.
    pub last_activity_secs: u64,
    /// Live ratchet & coordinate summary.
    pub session: SessionSummary,
}

/// Exclusive OS advisory lock protecting `vault.enc` across processes.
pub struct VaultDirLock {
    _file: File,
}

impl VaultDirLock {
    /// Acquires an exclusive advisory lock inside `data_dir/.vault.lock`.
    pub fn acquire(data_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(data_dir)
            .map_err(|e| format!("failed to create vault dir `{}`: {e}", data_dir.display()))?;
        let lock_path = data_dir.join(".vault.lock");
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(&lock_path)
            .map_err(|e| format!("failed to open vault lock `{}`: {e}", lock_path.display()))?;
        file.lock().map_err(|e| {
            format!(
                "vault directory `{}` is locked by another process: {e}",
                data_dir.display()
            )
        })?;
        Ok(Self { _file: file })
    }
}

/// Returns the canonical encrypted vault path inside `data_dir`.
pub fn vault_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join("vault.enc")
}

/// Returns true if an encrypted vault already exists in `data_dir`.
pub fn vault_exists(data_dir: &Path) -> bool {
    vault_file_path(data_dir).exists()
}

/// Encrypts `doc` with Argon2id (19 MiB, 2 iterations) + `XChaCha20-Poly1305` and writes atomically (`0600`).
pub fn save_encrypted_vault(
    data_dir: &Path,
    doc: &VaultDocument,
    passphrase: &[u8],
) -> Result<(), String> {
    fs::create_dir_all(data_dir)
        .map_err(|e| format!("failed to create vault dir `{}`: {e}", data_dir.display()))?;
    let plaintext = Zeroizing::new(
        serde_json::to_vec(doc).map_err(|e| format!("failed to serialize vault: {e}"))?,
    );

    let mut salt = [0u8; 32];
    let mut nonce_bytes = [0u8; 24];
    let rand_a = SecretBytes32::random().map_err(|e| e.to_string())?;
    let rand_b = SecretBytes32::random().map_err(|e| e.to_string())?;
    salt.copy_from_slice(rand_a.as_bytes());
    nonce_bytes.copy_from_slice(&rand_b.as_bytes()[..24]);

    let key = derive_vault_key(
        passphrase,
        &salt,
        VAULT_ARGON2_M_KIB,
        VAULT_ARGON2_T_COST,
        VAULT_ARGON2_P_COST,
    )?;

    let mut header = Vec::with_capacity(VAULT_HEADER_BYTES);
    header.extend_from_slice(VAULT_MAGIC);
    header.push(VAULT_VERSION);
    header.extend_from_slice(&VAULT_ARGON2_M_KIB.to_be_bytes());
    header.extend_from_slice(&VAULT_ARGON2_T_COST.to_be_bytes());
    header.extend_from_slice(&VAULT_ARGON2_P_COST.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce_bytes);

    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce_bytes),
            Payload {
                msg: plaintext.as_slice(),
                aad: &header,
            },
        )
        .map_err(|_| "vault AEAD encryption failed".to_string())?;

    let mut out = Vec::with_capacity(header.len() + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    write_atomic_private(&vault_file_path(data_dir), &out)
}

/// Loads, authenticates, and decrypts `vault.enc` with `passphrase`.
pub fn load_encrypted_vault(data_dir: &Path, passphrase: &[u8]) -> Result<VaultDocument, String> {
    let path = vault_file_path(data_dir);
    let sealed = fs::read(&path)
        .map_err(|e| format!("failed to read encrypted vault `{}`: {e}", path.display()))?;
    if sealed.len() <= VAULT_HEADER_BYTES + 16 {
        return Err("corrupted vault file".into());
    }
    let (header, ciphertext) = sealed.split_at(VAULT_HEADER_BYTES);
    if &header[0..8] != VAULT_MAGIC || header[8] != VAULT_VERSION {
        return Err("unsupported vault header version".into());
    }
    let m_kib = u32::from_be_bytes([header[9], header[10], header[11], header[12]]);
    let t_cost = u32::from_be_bytes([header[13], header[14], header[15], header[16]]);
    let p_cost = u32::from_be_bytes([header[17], header[18], header[19], header[20]]);
    if !(4_096..=262_144).contains(&m_kib)
        || !(1..=16).contains(&t_cost)
        || !(1..=8).contains(&p_cost)
    {
        return Err("vault Argon2id parameters out of safe bounds".into());
    }
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&header[21..53]);
    let mut nonce_bytes = [0u8; 24];
    nonce_bytes.copy_from_slice(&header[53..77]);

    let key = derive_vault_key(passphrase, &salt, m_kib, t_cost, p_cost)?;
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::from(nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad: header,
                },
            )
            .map_err(|_| "wrong vault passphrase or tampered vault file".to_string())?,
    );
    serde_json::from_slice(&plaintext).map_err(|e| format!("corrupted vault json: {e}"))
}

/// Encodes a 97-byte `CompactPairingInvite` into a 134-char `gs2:...` invite string.
pub fn encode_gs2_invite(invite: &CompactPairingInvite) -> String {
    format!("gs2:{}", URL_SAFE_NO_PAD.encode(invite.to_bytes()))
}

/// Parses either a `gs2:` compact invite or legacy `gs1:` full invite and builds a Responder [`Session`].
pub fn join_session_from_invite(
    encoded: &str,
    cfg: ghostshard_core::ThresholdConfig,
) -> Result<Session, String> {
    let trimmed = encoded.trim();
    if let Some(payload) = trimmed.strip_prefix("gs2:") {
        let raw = URL_SAFE_NO_PAD
            .decode(payload.as_bytes())
            .map_err(|e| format!("invalid base64url gs2 invite: {e}"))?;
        let compact = CompactPairingInvite::from_bytes(&raw).map_err(|e| e.to_string())?;
        return Session::from_compact_invite(&compact, cfg).map_err(|e| e.to_string());
    }
    if let Some(payload) = trimmed.strip_prefix("gs1:") {
        let raw = URL_SAFE_NO_PAD
            .decode(payload.as_bytes())
            .map_err(|e| format!("invalid base64url gs1 invite: {e}"))?;
        let full = PairingInvite::from_bytes(&raw).map_err(|e| e.to_string())?;
        return Session::from_invite(&full, cfg).map_err(|e| e.to_string());
    }
    Err("invite string must start with `gs2:` or `gs1:`".into())
}

/// Renders a crisp, zero-CDN, CSP-safe `data:image/svg+xml;base64,...` QR code for a `gs2:` invite.
pub fn render_qr_data_uri(payload: &str) -> Result<String, String> {
    let code = QrCode::new(payload.as_bytes()).map_err(|e| format!("qr encode failed: {e}"))?;
    let svg_xml = code
        .render::<svg::Color<'_>>()
        .min_dimensions(220, 220)
        .dark_color(svg::Color("#14191f"))
        .light_color(svg::Color("#ffffff"))
        .quiet_zone(true)
        .build();
    Ok(format!(
        "data:image/svg+xml;base64,{}",
        BASE64_STANDARD.encode(svg_xml.as_bytes())
    ))
}

/// Generates a random 16-hex-char identifier.
pub fn random_id_hex() -> Result<String, String> {
    let r = SecretBytes32::random().map_err(|e| e.to_string())?;
    Ok(hex::encode(&r.as_bytes()[..8]))
}

fn derive_vault_key(
    passphrase: &[u8],
    salt: &[u8; 32],
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<SecretBytes32, String> {
    let params = Params::new(m_kib, t_cost, p_cost, Some(32))
        .map_err(|_| "invalid argon2id vault params".to_string())?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, out.as_mut())
        .map_err(|_| "argon2id vault key derivation failed".to_string())?;
    Ok(SecretBytes32::from_bytes(*out))
}

fn write_atomic_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent_dir = path.parent().filter(|p| !p.as_os_str().is_empty());
    let rand_bytes = SecretBytes32::random().map_err(|e| e.to_string())?;
    let suffix = hex::encode(&rand_bytes.as_bytes()[..8]);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.enc");
    let tmp_name = format!(".{file_name}.{suffix}.tmp");
    let tmp_path = match parent_dir {
        Some(p) => p.join(tmp_name),
        None => Path::new(&tmp_name).to_path_buf(),
    };

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("failed to create temp vault `{}`: {e}", tmp_path.display()))?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to write temp vault: {err}"));
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to replace vault file: {err}"));
    }
    #[cfg(unix)]
    if let Some(parent) = parent_dir
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}
