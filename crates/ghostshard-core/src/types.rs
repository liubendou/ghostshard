use std::borrow::Cow;
use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CoreError;

/// Current GhostShard wire protocol version.
pub const PROTOCOL_VERSION: u8 = 0x01;

/// Fixed Reed-Solomon data/parity chunk length per shard (64-byte aligned for SIMD).
pub const RS_CHUNK_BYTES: usize = 736;

/// Per-shard unencrypted metadata bytes before the RS chunk:
/// version(1) + k(1) + n(1) + shard_idx(1) + envelope_len(2) + shamir_share(32) + envelope_digest(32).
pub const SHARD_META_BYTES: usize = 70;

/// Unencrypted shard plaintext size (`SHARD_META_BYTES + RS_CHUNK_BYTES`).
pub const SHARD_PLAINTEXT_BYTES: usize = SHARD_META_BYTES + RS_CHUNK_BYTES; // 806

/// Per-shard random XChaCha20-Poly1305 nonce size.
pub const SHARD_NONCE_BYTES: usize = 24;

/// Per-shard Poly1305 authentication tag size.
pub const SHARD_TAG_BYTES: usize = 16;

/// Exact constant wire size of every sealed GhostShard blob (`24 + 806 + 16 = 846` bytes).
/// Fits cleanly within BitTorrent Mainline DHT BEP-44's 1,000-byte limit with zero length leakage.
pub const SHARD_WIRE_BYTES: usize = SHARD_NONCE_BYTES + SHARD_PLAINTEXT_BYTES + SHARD_TAG_BYTES; // 846

/// Hard upper bound enforced at the `RawShardBlob` boundary.
pub const MAX_RAW_SHARD_BYTES: usize = 960;

/// Minimum allowed threshold `k`.
pub const MIN_THRESHOLD_K: u8 = 2;

/// Maximum allowed total shard count `n`.
pub const MAX_TOTAL_SHARDS_N: u8 = 32;

/// Default threshold `k` (any 3 shards reconstruct the full message).
pub const DEFAULT_THRESHOLD_K: u8 = 3;

/// Default total shard count `n` (up to 6 shards may be lost or blocked).
pub const DEFAULT_TOTAL_SHARDS_N: u8 = 9;

/// Validated `(k, n)` threshold erasure-coding configuration (`2 <= k < n <= 32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawThresholdConfig")]
pub struct ThresholdConfig {
    k: u8,
    n: u8,
}

#[derive(Deserialize)]
struct RawThresholdConfig {
    k: u8,
    n: u8,
}

impl TryFrom<RawThresholdConfig> for ThresholdConfig {
    type Error = CoreError;

    fn try_from(raw: RawThresholdConfig) -> Result<Self, Self::Error> {
        Self::new(raw.k, raw.n)
    }
}

impl ThresholdConfig {
    /// Creates a validated threshold configuration enforcing `2 <= k < n <= 32`.
    pub fn new(k: u8, n: u8) -> Result<Self, CoreError> {
        if k < MIN_THRESHOLD_K {
            return Err(CoreError::InvalidParameters("threshold k must be >= 2"));
        }
        if n > MAX_TOTAL_SHARDS_N {
            return Err(CoreError::InvalidParameters("total shards n must be <= 32"));
        }
        if k >= n {
            return Err(CoreError::InvalidParameters(
                "threshold k must be strictly less than total shards n",
            ));
        }
        Ok(Self { k, n })
    }

    /// Returns the minimum number of shards required for reconstruction.
    pub const fn threshold_k(self) -> u8 {
        self.k
    }

    /// Returns the total number of shards generated per message.
    pub const fn total_n(self) -> u8 {
        self.n
    }

    /// Returns the number of parity shards (`n - k`).
    pub const fn parity_count(self) -> u8 {
        self.n - self.k
    }

    /// Returns the exact fixed encrypted envelope byte length (`k * RS_CHUNK_BYTES`).
    pub const fn envelope_bytes(self) -> usize {
        (self.k as usize) * RS_CHUNK_BYTES
    }
}

impl Default for ThresholdConfig {
    fn default() -> Self {
        Self {
            k: DEFAULT_THRESHOLD_K,
            n: DEFAULT_TOTAL_SHARDS_N,
        }
    }
}

/// Role assigned to each participant during out-of-band pairing to guarantee zero directional collision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PeerRole {
    /// Party that created the initial pairing invite.
    Initiator,
    /// Party that accepted the initial pairing invite.
    Responder,
}

impl PeerRole {
    /// Returns the opposite role.
    pub const fn opposite(self) -> Self {
        match self {
            Self::Initiator => Self::Responder,
            Self::Responder => Self::Initiator,
        }
    }
}

/// Ephemeral, one-time 256-bit dead-drop coordinate derived by the Coordinate Hopping Ratchet.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ShardCoordinate([u8; 32]);

impl ShardCoordinate {
    /// Wraps a raw 32-byte derived coordinate.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the underlying 32-byte coordinate slice.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Returns the 16-byte BEP-44 salt derived from the first half of the coordinate.
    pub fn bep44_salt(&self) -> [u8; 16] {
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&self.0[..16]);
        salt
    }

    /// Returns a short non-sensitive hex prefix (first 4 bytes) safe for visualization labels.
    pub fn short_label(&self) -> String {
        format!(
            "{:02x}{:02x}{:02x}{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

impl fmt::Debug for ShardCoordinate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ShardCoordinate({}..)", self.short_label())
    }
}

/// Identifier of a pluggable public-network substrate (e.g., `"bt-dht-bep44"`, `"blind-relay"`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SubstrateId(pub Cow<'static, str>);

impl SubstrateId {
    /// Creates a zero-allocation substrate identifier from a static string literal.
    pub const fn from_static(id: &'static str) -> Self {
        Self(Cow::Borrowed(id))
    }

    /// Borrows the substrate identifier as `&str`.
    pub fn as_str(&self) -> &str {
        self.0.as_ref()
    }
}

/// Bounded, untrusted or sealed wire shard bytes crossing the `SubstrateAdapter` boundary.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<u8>")]
pub struct RawShardBlob(Vec<u8>);

impl TryFrom<Vec<u8>> for RawShardBlob {
    type Error = CoreError;

    fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
        Self::new(bytes)
    }
}

impl RawShardBlob {
    /// Validates boundary length (`1..=MAX_RAW_SHARD_BYTES`) and wraps raw wire bytes.
    pub fn new(bytes: Vec<u8>) -> Result<Self, CoreError> {
        if bytes.is_empty() {
            return Err(CoreError::InvalidParameters(
                "raw shard blob cannot be empty",
            ));
        }
        if bytes.len() > MAX_RAW_SHARD_BYTES {
            return Err(CoreError::PayloadTooLarge {
                actual: bytes.len(),
                max: MAX_RAW_SHARD_BYTES,
            });
        }
        Ok(Self(bytes))
    }

    /// Borrows the raw wire bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Returns the exact byte length of the blob.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Always false because empty blobs are rejected at construction.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Consumes the wrapper and returns the inner vector.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl fmt::Debug for RawShardBlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RawShardBlob({} bytes)", self.0.len())
    }
}

/// Zeroize-on-drop 32-byte secret key material with redacted `Debug` formatting.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes32([u8; 32]);

impl SecretBytes32 {
    /// Wraps raw 32-byte key material.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Generates 32 cryptographically secure random bytes from the OS CSPRNG.
    pub fn random() -> Result<Self, CoreError> {
        let mut buf = [0u8; 32];
        getrandom::fill(&mut buf).map_err(|_| CoreError::CryptoFailure("os csprng unavailable"))?;
        Ok(Self(buf))
    }

    /// Borrows the underlying secret bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SecretBytes32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes32([REDACTED])")
    }
}

/// Machine-readable reason why an untrusted candidate shard was rejected at the protocol boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShardRejectReason {
    /// Wire length did not equal `SHARD_WIRE_BYTES`.
    InvalidLength,
    /// AEAD tag or AAD binding failed (tampered, forged, or cross-coordinate replay).
    AuthenticationFailed,
    /// Inner shard metadata disagreed with expected shard index or threshold bounds.
    MetadataMismatch,
    /// Shard digest conflicted with already-accepted shards or failed envelope BLAKE3 check.
    DigestConflict,
    /// Message sequence was already delivered and accepted earlier.
    Replay,
}

/// Computes empirical Shannon entropy in bits per byte (`0.0..=8.0`) for telemetry and randomness checks.
pub fn shannon_entropy_bits_per_byte(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[usize::from(b)] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0f64;
    for &count in &counts {
        if count > 0 {
            let p = (count as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Sanitized, secret-free protocol telemetry event stream for `probe-cli` and `live-visualizer`.
/// Strictly forbidden from ever containing plaintext, secret keys, or private signing material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtocolEvent {
    /// Outgoing message was encrypted and split into `total_n` uniform 846-byte shards.
    ShardsSealed {
        /// Ratchet epoch used for this message.
        epoch: u32,
        /// Monotonic message sequence number.
        seq: u64,
        /// Threshold `k`.
        threshold_k: u8,
        /// Total shards `n`.
        total_n: u8,
        /// Whether this turn carried a post-quantum ML-KEM-768 ratchet step.
        carried_pq_ratchet: bool,
        /// Short non-sensitive hex labels of generated ephemeral coordinates.
        coordinate_labels: Vec<String>,
    },
    /// Incoming candidate shard passed boundary authentication.
    ShardVerified {
        /// Ratchet epoch of the matched slot.
        epoch: u32,
        /// Message sequence of the matched slot.
        seq: u64,
        /// Shard index (`0..n`).
        shard_index: u8,
        /// Short label of the matched coordinate.
        coordinate_label: String,
    },
    /// Incoming candidate shard was dropped at the boundary as untrusted/poisoned.
    ShardRejected {
        /// Ratchet epoch attempted.
        epoch: u32,
        /// Message sequence attempted.
        seq: u64,
        /// Shard index attempted.
        shard_index: u8,
        /// Structured reason for rejection.
        reason: ShardRejectReason,
    },
    /// At least `k` verified shards reconstructed and authenticated the complete message.
    MessageReconstructed {
        /// Ratchet epoch of the delivered message.
        epoch: u32,
        /// Message sequence of the delivered message.
        seq: u64,
        /// Which `k` shard indices participated in reconstruction.
        used_indices: Vec<u8>,
        /// Whether the message advanced the hybrid post-quantum ratchet.
        advanced_pq_ratchet: bool,
    },
    /// Hybrid X25519 + ML-KEM-768 ratchet stepped to a new epoch and rotated coordinates.
    RatchetAdvanced {
        /// New active ratchet epoch.
        new_epoch: u32,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn threshold_config_accepts_valid_bounds_and_computes_envelope_size() {
        let default_cfg = ThresholdConfig::default();
        assert_eq!(default_cfg.threshold_k(), 3);
        assert_eq!(default_cfg.total_n(), 9);
        assert_eq!(default_cfg.parity_count(), 6);
        assert_eq!(default_cfg.envelope_bytes(), 2_208);

        let min_cfg = ThresholdConfig::new(2, 3);
        assert!(min_cfg.is_ok());

        let max_cfg = ThresholdConfig::new(31, 32);
        assert!(max_cfg.is_ok());
    }

    #[test]
    fn threshold_config_rejects_invalid_k_and_n_combinations() {
        assert_eq!(
            ThresholdConfig::new(1, 9),
            Err(CoreError::InvalidParameters("threshold k must be >= 2"))
        );
        assert_eq!(
            ThresholdConfig::new(3, 3),
            Err(CoreError::InvalidParameters(
                "threshold k must be strictly less than total shards n"
            ))
        );
        assert_eq!(
            ThresholdConfig::new(5, 4),
            Err(CoreError::InvalidParameters(
                "threshold k must be strictly less than total shards n"
            ))
        );
        assert_eq!(
            ThresholdConfig::new(3, 33),
            Err(CoreError::InvalidParameters("total shards n must be <= 32"))
        );
    }

    #[test]
    fn raw_shard_blob_enforces_boundary_length_and_redacts_debug() {
        assert!(matches!(
            RawShardBlob::new(vec![]),
            Err(CoreError::InvalidParameters(_))
        ));
        assert!(matches!(
            RawShardBlob::new(vec![0u8; MAX_RAW_SHARD_BYTES + 1]),
            Err(CoreError::PayloadTooLarge {
                actual: 961,
                max: 960
            })
        ));

        let ok_blob = RawShardBlob::new(vec![0xAB; SHARD_WIRE_BYTES]);
        assert!(ok_blob.is_ok());
        if let Ok(blob) = ok_blob {
            assert_eq!(blob.len(), 846);
            let dbg = format!("{blob:?}");
            assert!(!dbg.contains("171"));
            assert!(!dbg.contains("ab"));
            assert!(dbg.contains("846 bytes"));
        }
    }

    #[test]
    fn secret_bytes_debug_output_never_leaks_secret_material() {
        let secret = SecretBytes32::from_bytes([0xDE; 32]);
        let dbg = format!("{secret:?}");
        assert_eq!(dbg, "SecretBytes32([REDACTED])");
        assert!(!dbg.contains("222"));
        assert!(!dbg.contains("de"));
    }

    #[test]
    fn shard_wire_size_stays_under_bep44_limit() {
        assert_eq!(SHARD_PLAINTEXT_BYTES, 806);
        assert_eq!(SHARD_WIRE_BYTES, 846);
        const { assert!(SHARD_WIRE_BYTES <= 900) };
    }
}
