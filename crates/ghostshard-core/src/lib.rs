#![deny(missing_docs)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
//! `ghostshard-core`: Zero-server, post-quantum, erasure-coded coordinate-hopping messaging kernel.
//!
//! This crate is strictly pure-Rust with zero network I/O dependencies. Pluggable public-network
//! carriers live in downstream crates and implement the `SubstrateAdapter` boundary contract.

/// Transparent multi-envelope chunking and reassembly for long text, images, and attachments.
pub mod chunking;
/// Threshold Shamir + Reed-Solomon 846-byte authenticated shard codec.
pub mod erasure;
/// Unified error enums for protocol core and substrate boundaries.
pub mod error;
/// Clock-drift-free coordinate hopping ratchet and lookahead receive tracker.
pub mod hopping;
/// Domain-separated BLAKE3 key derivation helpers.
pub mod kdf;
/// Full (`gs1:`) and 12x compact (`gs2:`) out-of-band pairing bundles and safety fingerprints.
pub mod pairing;
/// Hybrid X25519 + FIPS 203 ML-KEM-768 bidirectional content ratchet.
pub mod ratchet;
/// Top-level pure-memory 1v1 session state machine combining ratchets, hopping, and erasure coding.
pub mod session;
/// Constant-time GF(256) Shamir `(k, n)` threshold secret sharing.
pub mod shamir;
/// Pluggable async `SubstrateAdapter` boundary contract and ephemeral write authorization.
pub mod substrate;
/// Protocol constants, branded newtypes, threshold configuration, and sanitized telemetry events.
pub mod types;

pub use chunking::{
    AssembledPayload, CHUNK_FRAME_MAGIC, ChunkReassembler, ContentKind, DEFAULT_CHUNK_DATA_BYTES,
    MAX_TRANSFER_BYTES, PendingTransferSnapshot, ReassemblyOutcome, sanitize_filename,
    split_payload_into_envelopes,
};
pub use error::{CoreError, SubstrateError};
pub use hopping::{CoordinateRxTracker, CoordinateTxChain, DEFAULT_LOOKAHEAD_WINDOW, ShardTarget};
pub use pairing::{
    COMPACT_PAIRING_INVITE_BYTES, COMPACT_PAIRING_VERSION, CompactPairingInvite, MLKEM768_CT_BYTES,
    MLKEM768_EK_BYTES, PAIRING_INVITE_BYTES, PairingInvite, compute_ek_commitment,
    compute_safety_fingerprint,
};
pub use ratchet::HybridRatchet;
pub use session::{
    OutboundMessage, OutboundShard, ProbeSlot, ReceivedMessage, Session, SessionSummary,
};
pub use substrate::{
    EphemeralWriteAuth, FetchedShard, GetShardRequest, PutReceipt, PutShardRequest,
    SubstrateAdapter,
};
pub use types::{
    DEFAULT_THRESHOLD_K, DEFAULT_TOTAL_SHARDS_N, MAX_RAW_SHARD_BYTES, MAX_TOTAL_SHARDS_N,
    MIN_THRESHOLD_K, PROTOCOL_VERSION, PeerRole, ProtocolEvent, RS_CHUNK_BYTES, RawShardBlob,
    SHARD_META_BYTES, SHARD_NONCE_BYTES, SHARD_PLAINTEXT_BYTES, SHARD_TAG_BYTES, SHARD_WIRE_BYTES,
    SecretBytes32, ShardCoordinate, ShardRejectReason, SubstrateId, ThresholdConfig,
    shannon_entropy_bits_per_byte,
};
