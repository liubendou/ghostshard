//! Typed data-transfer objects (DTOs) exposed by the `ghostshard-viz` local HTTP API.

use ghostshard_core::SessionSummary;
use ghostshard_substrates::{CarrierHealthEntry, FaultProfile, MemoryStats};
use serde::{Deserialize, Serialize};

/// Operating transport mode for the live workbench.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportMode {
    /// Deterministic local dual-carrier fault-injection simulator (`sim-bt-dht` + `sim-blind-relay`).
    Sandbox,
    /// Real public internet zero-server carriers (BitTorrent Mainline DHT + rotating NIP-01/78 relays).
    Live,
}

/// Message sender selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SenderPeer {
    /// Session initiator (`Alice`).
    Alice,
    /// Session responder (`Bob`).
    Bob,
}

/// Carrier selector for sandbox fault injection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CarrierSlot {
    /// Carrier A (`sim-bt-dht`, shards `0..4`).
    A,
    /// Carrier B (`sim-blind-relay`, shards `4..9`).
    B,
}

/// Carrier telemetry snapshot exposed to the UI.
#[derive(Debug, Clone, Serialize)]
pub struct CarrierSnapshot {
    /// Carrier identifier (`a` or `b`).
    pub slot: CarrierSlot,
    /// Human-readable carrier name.
    pub label: String,
    /// Substrate adapter identifier.
    pub substrate_id: String,
    /// Shard index range owned by this carrier (e.g., `"#0-#3"`).
    pub shard_range: String,
    /// Current fault injection configuration.
    pub fault_profile: FaultProfile,
    /// Runtime storage/fault counters.
    pub stats: MemoryStats,
}

/// Complete forensic metadata for one 846-byte IND$-CPA wire shard.
#[derive(Debug, Clone, Serialize)]
pub struct ShardTraceItem {
    /// Shard index (`0..n`).
    pub shard_index: u8,
    /// Whether this shard is a Reed-Solomon data shard (`0..k`) or parity shard (`k..n`).
    pub kind: String,
    /// Carrier slot (`a` or `b`).
    pub carrier_slot: CarrierSlot,
    /// Substrate adapter ID.
    pub substrate_id: String,
    /// Truncated 8-hex-char one-time hopping coordinate label.
    pub coordinate_label: String,
    /// Full 64-hex-char one-time dead-drop coordinate.
    pub coordinate_hex: String,
    /// Ephemeral one-time Ed25519 verifying key prefix (16 hex chars).
    pub ephemeral_vk_prefix: String,
    /// Exact constant wire length (always 846 bytes).
    pub wire_bytes: usize,
    /// Measured Shannon entropy of the 846-byte wire blob (0.0..=8.0 bits/byte).
    pub shannon_entropy: f64,
    /// Full lowercase hex encoding of the 846-byte public wire blob.
    pub blob_hex: String,
    /// Dispatch outcome (`stored`, `failed`, `timeout`).
    pub dispatch_state: String,
    /// Carrier-confirmed replica count when stored.
    pub replicas_confirmed: u32,
    /// Dispatch latency in milliseconds.
    pub latency_ms: u64,
    /// Non-sensitive failure detail when failed.
    pub error_detail: Option<String>,
    /// True if this shard was one of the `k` shards used to reconstruct the message.
    pub used_in_quorum: bool,
}

/// Detailed cryptographic trace of the most recent message transmission.
#[derive(Debug, Clone, Serialize)]
pub struct MessageTrace {
    /// Monotonic trace ID.
    pub trace_id: u64,
    /// Peer who sent the message.
    pub sender: SenderPeer,
    /// Peer who received the message.
    pub receiver: SenderPeer,
    /// Active transport mode during dispatch.
    pub mode: TransportMode,
    /// Ratchet epoch of this message.
    pub epoch: u32,
    /// Monotonic message sequence inside `epoch`.
    pub seq: u64,
    /// Threshold `k`.
    pub threshold_k: u8,
    /// Total shards `n`.
    pub total_n: u8,
    /// Whether this turn carried a post-quantum ML-KEM-768 ratchet extension.
    pub carried_pq_ratchet: bool,
    /// Number of shards successfully stored across all carriers.
    pub stored_count: usize,
    /// Whether dispatch met quorum (`>= k`).
    pub quorum_met: bool,
    /// Whether the recipient reconstructed and decrypted the message.
    pub delivered: bool,
    /// Shard indices used for reconstruction (empty if undelivered).
    pub used_shard_indices: Vec<u8>,
    /// Number of tampered/poisoned candidate blobs rejected during receive.
    pub rejected_poison_blobs: usize,
    /// Dispatch latency in milliseconds.
    pub dispatch_latency_ms: u64,
    /// Receive poll latency in milliseconds.
    pub receive_latency_ms: u64,
    /// Average Shannon entropy across all `n` wire shards.
    pub mean_entropy: f64,
    /// BLAKE3 hex digest (first 16 hex chars) of the decrypted plaintext for verification.
    pub plaintext_digest_prefix: String,
    /// Failure explanation if dispatch or receive failed.
    pub failure_reason: Option<String>,
    /// All `n` constant-size wire shards.
    pub shards: Vec<ShardTraceItem>,
}

/// Chat transcript entry displayed in the peer channel.
#[derive(Debug, Clone, Serialize)]
pub struct ChatRecord {
    /// Monotonic record ID matching `trace_id`.
    pub id: u64,
    /// Sender peer.
    pub sender: SenderPeer,
    /// Plaintext UTF-8 message content.
    pub text: String,
    /// Active transport mode.
    pub mode: TransportMode,
    /// Ratchet epoch.
    pub epoch: u32,
    /// Sequence number.
    pub seq: u64,
    /// Whether the message reached the recipient.
    pub delivered: bool,
    /// Whether this turn carried or advanced a hybrid ML-KEM-768 ratchet.
    pub pq_ratchet: bool,
    /// Number of shards stored out of `n`.
    pub stored_count: usize,
    /// Total shards `n`.
    pub total_n: u8,
    /// Threshold `k`.
    pub threshold_k: u8,
    /// Shard indices used to reconstruct.
    pub used_shard_indices: Vec<u8>,
    /// Rejected tampered/poisoned blobs observed during delivery.
    pub rejected_poison_blobs: usize,
    /// Combined round-trip milliseconds (dispatch + receive).
    pub total_rtt_ms: u64,
    /// Failure reason when undelivered.
    pub failure_reason: Option<String>,
}

/// Sanitized protocol audit event entry (zero plaintext or key material).
#[derive(Debug, Clone, Serialize)]
pub struct AuditEventRecord {
    /// Monotonic event sequence number.
    pub id: u64,
    /// Peer emitting the event (`Alice` or `Bob`).
    pub peer: SenderPeer,
    /// Structured event kind.
    pub kind: String,
    /// Concise human-readable telemetry detail.
    pub detail: String,
}

/// Full workbench snapshot returned by `GET /api/state`.
#[derive(Debug, Clone, Serialize)]
pub struct WorkbenchSnapshot {
    /// Active transport mode (`sandbox` or `live`).
    pub mode: TransportMode,
    /// Protocol threshold `k`.
    pub threshold_k: u8,
    /// Protocol shard total `n`.
    pub total_n: u8,
    /// Constant wire shard size in bytes (`846`).
    pub shard_wire_bytes: usize,
    /// Alice (`Initiator`) non-secret session summary.
    pub alice: SessionSummary,
    /// Bob (`Responder`) non-secret session summary.
    pub bob: SessionSummary,
    /// Sandbox dual carrier state and counters.
    pub carriers: Vec<CarrierSnapshot>,
    /// Chronological chat transcript.
    pub messages: Vec<ChatRecord>,
    /// Latest 9-shard cryptographic trace (if any message has been sent).
    pub latest_trace: Option<MessageTrace>,
    /// Recent sanitized protocol audit events (newest first).
    pub audit_events: Vec<AuditEventRecord>,
    /// Most recent live public carrier health probe results.
    pub live_health: Vec<CarrierHealthEntry>,
}

/// Request payload for `POST /api/send`.
#[derive(Debug, Deserialize)]
pub struct SendMessageRequest {
    /// Peer initiating the message (`alice` or `bob`).
    pub sender: SenderPeer,
    /// UTF-8 plaintext message (`1..=2000` bytes).
    pub text: String,
}

/// Request payload for `POST /api/faults`.
#[derive(Debug, Deserialize)]
pub struct UpdateFaultsRequest {
    /// Target simulated carrier (`a` or `b`).
    pub carrier: CarrierSlot,
    /// Whether to take the carrier completely offline.
    pub offline: bool,
    /// Drop probability `[0.0, 1.0]`.
    pub drop_rate: f64,
    /// Active poison probability `[0.0, 1.0]`.
    pub poison_rate: f64,
    /// Artificial extra latency in milliseconds (`0..=5000`).
    #[serde(default)]
    pub extra_latency_ms: u64,
}

/// Request payload for `POST /api/prove-threshold`.
#[derive(Debug, Deserialize)]
pub struct ProveThresholdRequest {
    /// User-selected shard indices (`0..n`) to feed into real `ghostshard-core` reconstruction.
    pub shard_indices: Vec<u8>,
    /// Optional index of a shard to deliberately flip 1 bit in, proving AEAD tamper rejection.
    #[serde(default)]
    pub tamper_shard_index: Option<u8>,
}

/// Real cryptographic reconstruction proof returned by `POST /api/prove-threshold`.
#[derive(Debug, Clone, Serialize)]
pub struct ThresholdProofResult {
    /// Whether the selected subset successfully reconstructed and decrypted the message.
    pub reconstructed: bool,
    /// Required threshold `k`.
    pub threshold_k: u8,
    /// Total shards submitted.
    pub submitted_count: usize,
    /// Number of submitted shards that passed XChaCha20-Poly1305 AEAD verification.
    pub verified_count: usize,
    /// Number of submitted shards rejected for tampering or authentication failure.
    pub rejected_count: usize,
    /// Shard indices verified.
    pub verified_indices: Vec<u8>,
    /// Shard indices rejected.
    pub rejected_indices: Vec<u8>,
    /// Recovered plaintext preview when reconstructed (`None` when `< k`, 0 bits recovered).
    pub recovered_text: Option<String>,
    /// Truncated BLAKE3 digest of recovered plaintext when reconstructed.
    pub recovered_digest_prefix: Option<String>,
    /// Plain-language mathematical verdict explaining the cryptographic outcome.
    pub verdict: String,
}

/// Request payload for `POST /api/mode`.
#[derive(Debug, Deserialize)]
pub struct SwitchModeRequest {
    /// Desired transport mode (`sandbox` or `live`).
    pub mode: TransportMode,
}
