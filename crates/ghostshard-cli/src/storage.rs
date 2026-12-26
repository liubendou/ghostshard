use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ghostshard_core::{CompactPairingInvite, PairingInvite, SecretBytes32, Session};
use zeroize::Zeroizing;

const INVITE_V1_PREFIX: &str = "gs1:";
const INVITE_V2_PREFIX: &str = "gs2:";

/// Decoded out-of-band pairing invite supporting both full (`gs1:`) and 12x compact (`gs2:`) formats.
pub enum DecodedInvite {
    /// Legacy full 1,249-byte invite (`gs1:`).
    Full(PairingInvite),
    /// 12x shorter 97-byte QR-friendly invite (`gs2:`).
    Compact(CompactPairingInvite),
}

/// Exclusive OS-level advisory lock guarding read-modify-write access to a `.gs` state file.
pub struct StateFileLock {
    _file: File,
}

impl StateFileLock {
    /// Acquires an exclusive advisory lock on a sibling `.lock` file before reading/mutating state.
    pub fn acquire(state_path: &Path) -> Result<Self, String> {
        let parent_dir = state_path.parent().filter(|p| !p.as_os_str().is_empty());
        if let Some(parent) = parent_dir {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory `{}`: {e}", parent.display()))?;
        }
        let file_name = state_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("state.gs");
        let lock_name = format!(".{file_name}.lock");
        let lock_path = match parent_dir {
            Some(p) => p.join(lock_name),
            None => Path::new(&lock_name).to_path_buf(),
        };

        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(&lock_path)
            .map_err(|e| format!("failed to open lock file `{}`: {e}", lock_path.display()))?;
        file.lock()
            .map_err(|e| format!("failed to lock state file `{}`: {e}", state_path.display()))?;
        Ok(Self { _file: file })
    }
}

/// Encodes a binary `PairingInvite` into a full `gs1:...` string (1,670 chars).
pub fn encode_full_invite(invite: &PairingInvite) -> Result<String, String> {
    let raw = Zeroizing::new(
        invite
            .to_bytes()
            .map_err(|e| format!("failed to serialize pairing invite: {e}"))?,
    );
    Ok(format!(
        "{INVITE_V1_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(&*raw)
    ))
}

/// Encodes a 97-byte `CompactPairingInvite` into a 12x shorter `gs2:...` string (~134 chars).
pub fn encode_compact_invite(invite: &CompactPairingInvite) -> String {
    let raw = Zeroizing::new(invite.to_bytes());
    format!("{INVITE_V2_PREFIX}{}", URL_SAFE_NO_PAD.encode(*raw))
}

/// Decodes either a compact `gs2:...` or full `gs1:...` out-of-band pairing invite string.
pub fn decode_invite(encoded: &str) -> Result<DecodedInvite, String> {
    let trimmed = encoded.trim();
    if let Some(payload) = trimmed.strip_prefix(INVITE_V2_PREFIX) {
        let raw = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(payload.as_bytes())
                .map_err(|e| format!("invalid base64url gs2 invite encoding: {e}"))?,
        );
        let compact = CompactPairingInvite::from_bytes(&raw)
            .map_err(|e| format!("invalid compact pairing invite: {e}"))?;
        return Ok(DecodedInvite::Compact(compact));
    }
    if let Some(payload) = trimmed.strip_prefix(INVITE_V1_PREFIX) {
        let raw = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(payload.as_bytes())
                .map_err(|e| format!("invalid base64url gs1 invite encoding: {e}"))?,
        );
        let full =
            PairingInvite::from_bytes(&raw).map_err(|e| format!("invalid pairing invite: {e}"))?;
        return Ok(DecodedInvite::Full(full));
    }
    Err("invite string must begin with `gs2:` or `gs1:`".into())
}

/// Atomically writes an AEAD-sealed session state file with restrictive `0600` permissions on Unix.
pub fn save_sealed_session(
    session: &Session,
    path: &Path,
    passphrase: &[u8],
) -> Result<(), String> {
    let sealed = session
        .export_sealed_state(passphrase)
        .map_err(|e| format!("failed to encrypt session state: {e}"))?;
    write_atomic_private(path, &sealed)
}

/// Loads and authenticates an AEAD-sealed session state file from disk.
pub fn load_sealed_session(path: &Path, passphrase: &[u8]) -> Result<Session, String> {
    let sealed = fs::read(path)
        .map_err(|e| format!("failed to read state file `{}`: {e}", path.display()))?;
    Session::import_sealed_state(&sealed, passphrase).map_err(|e| {
        format!(
            "failed to unlock state file `{}` (wrong passphrase or tampered): {e}",
            path.display()
        )
    })
}

/// Writes `bytes` atomically via a random-suffixed `create_new` sibling temp file with `0600` perms.
pub fn write_atomic_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent_dir = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent_dir {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory `{}`: {e}", parent.display()))?;
    }

    let rand_bytes = SecretBytes32::random()
        .map_err(|e| format!("failed to generate temp suffix entropy: {e}"))?;
    let suffix = hex::encode(&rand_bytes.as_bytes()[..8]);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state.gs");
    let tmp_name = format!(".{file_name}.{suffix}.tmp");
    let tmp_path = match parent_dir {
        Some(parent) => parent.join(tmp_name),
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
        .map_err(|e| format!("failed to create temp file `{}`: {e}", tmp_path.display()))?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to write temp file `{}`: {err}",
            tmp_path.display()
        ));
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to atomically replace `{}`: {err}",
            path.display()
        ));
    }

    #[cfg(unix)]
    if let Some(parent) = parent_dir
        && let Ok(dir) = fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}
