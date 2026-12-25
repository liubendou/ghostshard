use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ghostshard_core::{PairingInvite, Session};

const INVITE_PREFIX: &str = "gs1:";

/// Encodes a binary `PairingInvite` into a compact copy-pasteable `gs1:...` invite string.
pub fn encode_invite(invite: &PairingInvite) -> Result<String, String> {
    let raw = invite
        .to_bytes()
        .map_err(|e| format!("failed to serialize pairing invite: {e}"))?;
    Ok(format!("{INVITE_PREFIX}{}", URL_SAFE_NO_PAD.encode(raw)))
}

/// Decodes and validates a `gs1:...` out-of-band pairing invite string.
pub fn decode_invite(encoded: &str) -> Result<PairingInvite, String> {
    let trimmed = encoded.trim();
    let payload = trimmed
        .strip_prefix(INVITE_PREFIX)
        .ok_or_else(|| format!("invite string must begin with `{INVITE_PREFIX}`"))?;
    let raw = URL_SAFE_NO_PAD
        .decode(payload.as_bytes())
        .map_err(|e| format!("invalid base64url invite encoding: {e}"))?;
    PairingInvite::from_bytes(&raw).map_err(|e| format!("invalid pairing invite: {e}"))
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

/// Writes `bytes` atomically via a sibling temp file with owner-only `0600` permissions on Unix.
pub fn write_atomic_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory `{}`: {e}", parent.display()))?;
    }

    let tmp_path = path.with_extension("gs.tmp");
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("failed to open temp file `{}`: {e}", tmp_path.display()))?;
    file.write_all(bytes)
        .map_err(|e| format!("failed to write temp file `{}`: {e}", tmp_path.display()))?;
    file.sync_all()
        .map_err(|e| format!("failed to flush temp file `{}`: {e}", tmp_path.display()))?;
    drop(file);

    fs::rename(&tmp_path, path)
        .map_err(|e| format!("failed to atomically replace `{}`: {e}", path.display()))?;
    Ok(())
}
