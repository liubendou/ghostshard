use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ghostshard_core::{
    ProtocolEvent, RawShardBlob, SHARD_WIRE_BYTES, Session, SessionSummary, SubstrateAdapter,
    SubstrateId, ThresholdConfig, shannon_entropy_bits_per_byte,
};
use ghostshard_substrates::{
    BlindRelayConfig, BlindRelayPoolAdapter, CarrierHealthEntry, DEFAULT_PUBLIC_BLIND_RELAYS,
    FaultProfile, MainlineDhtAdapter, MainlineDhtConfig, MemoryFaultySubstrate, MemoryStats,
    PlacementStrategy, RouterConfig, RouterError, ShardDispatchOutcome, ShardDispatchStatus,
    ShardRouter, probe_bittorrent_dht, probe_blind_relays,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock};

const MAX_HISTORY_MESSAGES: usize = 80;
const MAX_AUDIT_EVENTS: usize = 120;
const MAX_TEXT_BYTES: usize = 2_000;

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

struct ProofContext {
    epoch: u32,
    seq: u64,
    receiver_baseline: Session,
    blobs: Vec<(u8, RawShardBlob)>,
}

struct InnerWorkbench {
    mode: TransportMode,
    config: ThresholdConfig,
    alice: Session,
    bob: Session,
    sim_a: Arc<MemoryFaultySubstrate>,
    sim_b: Arc<MemoryFaultySubstrate>,
    sandbox_router: Arc<ShardRouter>,
    live_router: Option<Arc<ShardRouter>>,
    next_trace_id: u64,
    next_event_id: u64,
    messages: VecDeque<ChatRecord>,
    latest_trace: Option<MessageTrace>,
    proof_context: Option<ProofContext>,
    audit_events: VecDeque<AuditEventRecord>,
    live_health: Vec<CarrierHealthEntry>,
}

/// Thread-safe shared application state for `ghostshard-viz`.
#[derive(Clone)]
pub struct WorkbenchState {
    inner: Arc<Mutex<InnerWorkbench>>,
    snapshot_cache: Arc<RwLock<WorkbenchSnapshot>>,
}

impl WorkbenchState {
    /// Initializes a clean Alice/Bob post-quantum pairing session and deterministic sandbox carriers.
    pub fn new() -> Result<Self, String> {
        let inner = build_fresh_workbench(TransportMode::Sandbox, Vec::new())?;
        let snap = build_snapshot(&inner);
        Ok(Self {
            inner: Arc::new(Mutex::new(inner)),
            snapshot_cache: Arc::new(RwLock::new(snap)),
        })
    }

    async fn publish_snapshot(&self, snap: WorkbenchSnapshot) -> WorkbenchSnapshot {
        let mut cache = self.snapshot_cache.write().await;
        *cache = snap.clone();
        snap
    }

    /// Seeds one real introductory Bob-to-Alice exchange over Sandbox carriers so the UI opens live.
    pub async fn seed_demo_message(&self) -> Result<(), String> {
        let _ = self
            .send_message(SendMessageRequest {
                sender: SenderPeer::Bob,
                text: "GhostShard zero-server channel ready. Cut Carrier A offline or inject poisoning to test 3-of-9 recovery.".into(),
            })
            .await?;
        Ok(())
    }

    /// Returns a complete sanitized UI snapshot without blocking on active network I/O.
    pub async fn snapshot(&self) -> WorkbenchSnapshot {
        self.snapshot_cache.read().await.clone()
    }

    /// Resets the paired session and clears simulated carrier storage while keeping active mode & health data.
    pub async fn reset(&self) -> Result<WorkbenchSnapshot, String> {
        let snap = {
            let mut guard = self.inner.lock().await;
            let mode = guard.mode;
            let health = guard.live_health.clone();
            let existing_live = guard.live_router.clone();
            let mut fresh = build_fresh_workbench(mode, health)?;
            fresh.live_router = existing_live;
            *guard = fresh;
            build_snapshot(&guard)
        };
        Ok(self.publish_snapshot(snap).await)
    }

    /// Hot-updates one simulated carrier's fault injection profile.
    pub async fn update_faults(
        &self,
        req: UpdateFaultsRequest,
    ) -> Result<WorkbenchSnapshot, String> {
        if !(0.0..=1.0).contains(&req.drop_rate) || req.drop_rate.is_nan() {
            return Err("drop_rate must be between 0.0 and 1.0".into());
        }
        if !(0.0..=1.0).contains(&req.poison_rate) || req.poison_rate.is_nan() {
            return Err("poison_rate must be between 0.0 and 1.0".into());
        }
        if req.extra_latency_ms > 5_000 {
            return Err("extra_latency_ms must be <= 5000".into());
        }

        let snap = {
            let guard = self.inner.lock().await;
            let target = match req.carrier {
                CarrierSlot::A => &guard.sim_a,
                CarrierSlot::B => &guard.sim_b,
            };
            let mut profile = target.fault_profile();
            profile.offline = req.offline;
            profile.drop_rate = req.drop_rate;
            profile.poison_rate = req.poison_rate;
            profile.extra_latency_ms = req.extra_latency_ms;
            profile.seed = profile.seed.wrapping_add(0x101);
            target.set_fault_profile(profile);
            build_snapshot(&guard)
        };
        Ok(self.publish_snapshot(snap).await)
    }

    /// Switches between Sandbox simulator and real Live public internet carriers.
    pub async fn switch_mode(&self, mode: TransportMode) -> Result<WorkbenchSnapshot, String> {
        let need_live = {
            let guard = self.inner.lock().await;
            mode == TransportMode::Live && guard.live_router.is_none()
        };
        let built_live = if need_live {
            Some(build_live_router_async().await?)
        } else {
            None
        };

        let snap = {
            let mut guard = self.inner.lock().await;
            if let Some(router) = built_live
                && guard.live_router.is_none()
            {
                guard.live_router = Some(router);
            }
            guard.mode = mode;
            build_snapshot(&guard)
        };
        Ok(self.publish_snapshot(snap).await)
    }

    /// Probes real public blind relays and global BitTorrent DHT bootstrap reachability.
    pub async fn run_health_probe(&self) -> WorkbenchSnapshot {
        let relays: Vec<String> = DEFAULT_PUBLIC_BLIND_RELAYS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let (dht_entry, mut relay_entries) = tokio::join!(
            probe_bittorrent_dht(Duration::from_secs(4)),
            probe_blind_relays(&relays, Duration::from_secs(7))
        );
        let mut entries = Vec::with_capacity(1 + relay_entries.len());
        entries.push(dht_entry);
        entries.append(&mut relay_entries);

        let snap = {
            let mut guard = self.inner.lock().await;
            guard.live_health = entries;
            build_snapshot(&guard)
        };
        self.publish_snapshot(snap).await
    }

    /// Encrypts, shreds, dispatches across carriers, polls recipient, and records full telemetry.
    pub async fn send_message(&self, req: SendMessageRequest) -> Result<WorkbenchSnapshot, String> {
        let trimmed = req.text.trim();
        if trimmed.is_empty() {
            return Err("message text cannot be empty".into());
        }
        if req.text.len() > MAX_TEXT_BYTES {
            return Err(format!(
                "message length {} exceeds maximum {} bytes",
                req.text.len(),
                MAX_TEXT_BYTES
            ));
        }

        let need_live = {
            let guard = self.inner.lock().await;
            guard.mode == TransportMode::Live && guard.live_router.is_none()
        };
        if need_live {
            let live_r = build_live_router_async().await?;
            let mut guard = self.inner.lock().await;
            if guard.live_router.is_none() {
                guard.live_router = Some(live_r);
            }
        }

        let mut guard = self.inner.lock().await;
        let mode = guard.mode;
        let cfg = guard.config;
        let router = match mode {
            TransportMode::Sandbox => Arc::clone(&guard.sandbox_router),
            TransportMode::Live => match guard.live_router.as_ref() {
                Some(r) => Arc::clone(r),
                None => return Err("live router unavailable".into()),
            },
        };

        let receiver_peer = match req.sender {
            SenderPeer::Alice => SenderPeer::Bob,
            SenderPeer::Bob => SenderPeer::Alice,
        };

        // Fast zero-KDF in-memory clone BEFORE delivery so the Interactive < k Threshold Proof Lab
        // executes genuine `ghostshard-core` reconstruction without running Argon2id on Tokio workers.
        let receiver_baseline = match receiver_peer {
            SenderPeer::Alice => guard.alice.clone_in_memory(),
            SenderPeer::Bob => guard.bob.clone_in_memory(),
        }
        .map_err(|e| format!("failed to clone proof baseline: {e}"))?;

        let now = unix_now();
        let outbound = match req.sender {
            SenderPeer::Alice => guard.alice.seal_message(req.text.as_bytes(), now),
            SenderPeer::Bob => guard.bob.seal_message(req.text.as_bytes(), now),
        }
        .map_err(|e| format!("seal_message failed: {e}"))?;

        let epoch = outbound.epoch;
        let seq = outbound.seq;
        let carried_pq_ratchet = outbound.carried_pq_ratchet;

        // Capture full public wire metadata before consuming `outbound` in `dispatch_outbound`.
        let mut wire_meta: Vec<(u8, String, String, String, f64, String, RawShardBlob)> =
            Vec::with_capacity(outbound.shards.len());
        for shard in &outbound.shards {
            let coord_bytes = shard.put_request.coordinate.as_bytes();
            let coord_hex = hex::encode(coord_bytes);
            let coord_label = shard.put_request.coordinate.short_label();
            let vk_prefix = hex::encode(&shard.put_request.write_auth.verifying_key()[..8]);
            let entropy = shannon_entropy_bits_per_byte(shard.put_request.blob.as_bytes());
            let blob_hex = hex::encode(shard.put_request.blob.as_bytes());
            wire_meta.push((
                shard.shard_index,
                coord_label,
                coord_hex,
                vk_prefix,
                entropy,
                blob_hex,
                shard.put_request.blob.clone(),
            ));
        }

        let dispatch_res = router.dispatch_outbound(outbound, cfg).await;
        let (report, dispatch_err) = match dispatch_res {
            Ok(rep) => (rep, None),
            Err(RouterError::QuorumNotMet { report, .. }) => (
                *report,
                Some(
                    "Dispatch quorum not met: fewer than k=3 shards stored across active carriers."
                        .into(),
                ),
            ),
            Err(err) => return Err(format!("dispatch error: {err}")),
        };

        let mut delivered = false;
        let mut used_shard_indices = Vec::new();
        let mut rejected_poison_blobs = 0usize;
        let mut receive_latency_ms = 0u64;
        let mut receive_err: Option<String> = None;

        if report.quorum_met {
            // In Sandbox mode under heavy active poisoning, allow up to 3 poll passes so honest shards win.
            // In Live mode, wait briefly for relay propagation if the first pass hasn't caught up yet.
            let max_attempts = match mode {
                TransportMode::Sandbox => 3,
                TransportMode::Live => 2,
            };
            for attempt in 0..max_attempts {
                if mode == TransportMode::Live && attempt > 0 {
                    tokio::time::sleep(Duration::from_millis(600)).await;
                }
                let poll_res = match receiver_peer {
                    SenderPeer::Alice => router.poll_receive(&mut guard.alice).await,
                    SenderPeer::Bob => router.poll_receive(&mut guard.bob).await,
                };
                match poll_res {
                    Ok(poll) => {
                        receive_latency_ms = receive_latency_ms.saturating_add(poll.latency_ms);
                        rejected_poison_blobs =
                            rejected_poison_blobs.saturating_add(poll.rejected_candidates);
                        if let Some(msg) = poll
                            .delivered_messages
                            .into_iter()
                            .find(|m| m.epoch == epoch && m.seq == seq)
                        {
                            delivered = true;
                            used_shard_indices = msg.used_shard_indices;
                            break;
                        }
                    }
                    Err(err) => {
                        receive_err = Some(format!("receive poll failed: {err}"));
                        break;
                    }
                }
            }
            if !delivered && receive_err.is_none() {
                receive_err = Some(
                    "Stored quorum shards were dropped or poisoned during readback before k=3 verified.".into(),
                );
            }
        }

        // Drain sanitized protocol events from both peers.
        let alice_events = guard.alice.drain_events();
        let bob_events = guard.bob.drain_events();
        for ev in alice_events {
            push_audit_event(&mut guard, SenderPeer::Alice, ev);
        }
        for ev in bob_events {
            push_audit_event(&mut guard, SenderPeer::Bob, ev);
        }

        let trace_id = guard.next_trace_id;
        guard.next_trace_id = guard.next_trace_id.saturating_add(1);

        let k_usize = usize::from(cfg.threshold_k());
        let mut shards_trace = Vec::with_capacity(wire_meta.len());
        let mut proof_blobs = Vec::with_capacity(wire_meta.len());
        let mut entropy_sum = 0.0f64;

        for (idx, coord_label, coord_hex, vk_prefix, entropy, blob_hex, raw_blob) in wire_meta {
            entropy_sum += entropy;
            proof_blobs.push((idx, raw_blob));
            let outcome = report.outcomes.iter().find(|o| o.shard_index == idx);
            let carrier_idx = router.substrate_index_for(idx, cfg.total_n());
            let carrier_slot = if carrier_idx == 0 {
                CarrierSlot::A
            } else {
                CarrierSlot::B
            };
            let (substrate_id, dispatch_state, replicas_confirmed, latency_ms, error_detail) =
                match outcome {
                    Some(ShardDispatchOutcome {
                        substrate_id,
                        status:
                            ShardDispatchStatus::Stored {
                                replicas_confirmed,
                                latency_ms,
                            },
                        ..
                    }) => (
                        substrate_id.as_str().to_string(),
                        "stored".to_string(),
                        *replicas_confirmed,
                        *latency_ms,
                        None,
                    ),
                    Some(ShardDispatchOutcome {
                        substrate_id,
                        status: ShardDispatchStatus::Failed { error, latency_ms },
                        ..
                    }) => (
                        substrate_id.as_str().to_string(),
                        "failed".to_string(),
                        0,
                        *latency_ms,
                        Some(error.clone()),
                    ),
                    Some(ShardDispatchOutcome {
                        substrate_id,
                        status: ShardDispatchStatus::TimedOut { latency_ms },
                        ..
                    }) => (
                        substrate_id.as_str().to_string(),
                        "timeout".to_string(),
                        0,
                        *latency_ms,
                        Some("write timed out".to_string()),
                    ),
                    None => (
                        "unknown".to_string(),
                        "failed".to_string(),
                        0,
                        0,
                        Some("missing outcome".to_string()),
                    ),
                };

            shards_trace.push(ShardTraceItem {
                shard_index: idx,
                kind: if usize::from(idx) < k_usize {
                    "Data".into()
                } else {
                    "Parity".into()
                },
                carrier_slot,
                substrate_id,
                coordinate_label: coord_label,
                coordinate_hex: coord_hex,
                ephemeral_vk_prefix: vk_prefix,
                wire_bytes: SHARD_WIRE_BYTES,
                shannon_entropy: (entropy * 1000.0).round() / 1000.0,
                blob_hex,
                dispatch_state,
                replicas_confirmed,
                latency_ms,
                error_detail,
                used_in_quorum: used_shard_indices.contains(&idx),
            });
        }

        let mean_entropy = if shards_trace.is_empty() {
            0.0
        } else {
            ((entropy_sum / shards_trace.len() as f64) * 1000.0).round() / 1000.0
        };
        let digest = blake3::hash(req.text.as_bytes());
        let plaintext_digest_prefix = hex::encode(&digest.as_bytes()[..8]);
        let failure_reason = dispatch_err.or(receive_err);

        let trace = MessageTrace {
            trace_id,
            sender: req.sender,
            receiver: receiver_peer,
            mode,
            epoch,
            seq,
            threshold_k: cfg.threshold_k(),
            total_n: cfg.total_n(),
            carried_pq_ratchet,
            stored_count: report.stored_count,
            quorum_met: report.quorum_met,
            delivered,
            used_shard_indices: used_shard_indices.clone(),
            rejected_poison_blobs,
            dispatch_latency_ms: report.total_latency_ms,
            receive_latency_ms,
            mean_entropy,
            plaintext_digest_prefix,
            failure_reason: failure_reason.clone(),
            shards: shards_trace,
        };

        let chat_rec = ChatRecord {
            id: trace_id,
            sender: req.sender,
            text: req.text,
            mode,
            epoch,
            seq,
            delivered,
            pq_ratchet: carried_pq_ratchet,
            stored_count: report.stored_count,
            total_n: cfg.total_n(),
            threshold_k: cfg.threshold_k(),
            used_shard_indices,
            rejected_poison_blobs,
            total_rtt_ms: report.total_latency_ms.saturating_add(receive_latency_ms),
            failure_reason,
        };

        guard.messages.push_back(chat_rec);
        while guard.messages.len() > MAX_HISTORY_MESSAGES {
            let _ = guard.messages.pop_front();
        }
        guard.latest_trace = Some(trace);
        guard.proof_context = Some(ProofContext {
            epoch,
            seq,
            receiver_baseline,
            blobs: proof_blobs,
        });

        let snap = build_snapshot(&guard);
        drop(guard);
        Ok(self.publish_snapshot(snap).await)
    }

    /// Runs a real `ghostshard-core` cryptographic reconstruction proof against the latest message's
    /// actual 846-byte wire shards for an arbitrary user-selected subset (with optional 1-bit tamper test).
    pub async fn prove_threshold(
        &self,
        req: ProveThresholdRequest,
    ) -> Result<ThresholdProofResult, String> {
        let guard = self.inner.lock().await;
        let cfg = guard.config;
        let Some(ctx) = guard.proof_context.as_ref() else {
            return Err("send at least one message before running a threshold proof".into());
        };

        // Deduplicate & validate indices strictly within 0..n.
        let mut unique_indices: Vec<u8> = Vec::new();
        for idx in req.shard_indices {
            if idx >= cfg.total_n() {
                return Err(format!(
                    "shard index {idx} out of range 0..{}",
                    cfg.total_n()
                ));
            }
            if !unique_indices.contains(&idx) {
                unique_indices.push(idx);
            }
        }
        unique_indices.sort_unstable();

        let mut temp_session = ctx
            .receiver_baseline
            .clone_in_memory()
            .map_err(|e| format!("proof session clone failed: {e}"))?;

        let mut verified_indices = Vec::new();
        let mut rejected_indices = Vec::new();
        let mut recovered_text: Option<String> = None;
        let mut recovered_digest_prefix: Option<String> = None;

        for &idx in &unique_indices {
            let Some((_, raw_blob)) = ctx.blobs.iter().find(|(i, _)| *i == idx) else {
                continue;
            };
            let candidate = if req.tamper_shard_index == Some(idx) {
                let mut mutated = raw_blob.as_bytes().to_vec();
                if let Some(first) = mutated.get_mut(42) {
                    *first ^= 0x01;
                }
                RawShardBlob::new(mutated)
                    .map_err(|e| format!("tamper blob construction failed: {e}"))?
            } else {
                raw_blob.clone()
            };

            if recovered_text.is_some() {
                // Once k shards already reconstructed the message, verify each surplus shard
                // independently against a fresh baseline so intact surplus shards are never mislabeled!
                let mut surplus_check = ctx
                    .receiver_baseline
                    .clone_in_memory()
                    .map_err(|e| format!("surplus proof clone failed: {e}"))?;
                match surplus_check.ingest_candidate_shard(ctx.epoch, ctx.seq, idx, &candidate) {
                    Ok(_) => verified_indices.push(idx),
                    Err(_) => rejected_indices.push(idx),
                }
                continue;
            }

            match temp_session.ingest_candidate_shard(ctx.epoch, ctx.seq, idx, &candidate) {
                Ok(Some(msg)) => {
                    verified_indices.push(idx);
                    let digest = blake3::hash(&msg.plaintext);
                    recovered_digest_prefix = Some(hex::encode(&digest.as_bytes()[..8]));
                    recovered_text = Some(String::from_utf8_lossy(&msg.plaintext).into_owned());
                }
                Ok(None) => {
                    verified_indices.push(idx);
                }
                Err(_) => {
                    rejected_indices.push(idx);
                }
            }
        }

        let reconstructed = recovered_text.is_some();
        let k = cfg.threshold_k();
        let verdict = if reconstructed {
            if rejected_indices.is_empty() {
                format!(
                    "Verified reconstruction succeeded with {} valid shards (threshold k={k}). GF(256) Shamir secret + SIMD Reed-Solomon + XChaCha20-Poly1305 authenticated cleanly.",
                    verified_indices.len()
                )
            } else {
                format!(
                    "Tampered shard {:?} rejected by AEAD authentication tag; remaining {} intact shards still satisfied k={k} and recovered the exact plaintext.",
                    rejected_indices,
                    verified_indices.len()
                )
            }
        } else if !rejected_indices.is_empty() {
            format!(
                "Reconstruction blocked: tampered shard {:?} failed XChaCha20-Poly1305 AEAD verification, leaving only {} valid shards (< k={k}). Zero plaintext bits recovered.",
                rejected_indices,
                verified_indices.len()
            )
        } else {
            format!(
                "Reconstruction impossible: {} verified shards supplied (< k={k}). Under GF(256) Shamir secret sharing, fewer than k shares yield exactly 0 bits of information about the envelope key.",
                verified_indices.len()
            )
        };

        Ok(ThresholdProofResult {
            reconstructed,
            threshold_k: k,
            submitted_count: unique_indices.len(),
            verified_count: verified_indices.len(),
            rejected_count: rejected_indices.len(),
            verified_indices,
            rejected_indices,
            recovered_text,
            recovered_digest_prefix,
            verdict,
        })
    }
}

fn build_fresh_workbench(
    mode: TransportMode,
    live_health: Vec<CarrierHealthEntry>,
) -> Result<InnerWorkbench, String> {
    let config = ThresholdConfig::default();
    let (alice, invite) = Session::new_initiator(config).map_err(|e| e.to_string())?;
    let bob = Session::from_invite(&invite, config).map_err(|e| e.to_string())?;

    let sim_a = Arc::new(MemoryFaultySubstrate::new(
        SubstrateId::from_static("sim-bt-dht"),
        FaultProfile {
            seed: 0xA11C_E001,
            ..Default::default()
        },
    ));
    let sim_b = Arc::new(MemoryFaultySubstrate::new(
        SubstrateId::from_static("sim-blind-relay"),
        FaultProfile {
            seed: 0xB0B0_0002,
            ..Default::default()
        },
    ));

    let sandbox_router = Arc::new(
        ShardRouter::new(
            vec![
                Arc::clone(&sim_a) as Arc<dyn SubstrateAdapter>,
                Arc::clone(&sim_b) as Arc<dyn SubstrateAdapter>,
            ],
            RouterConfig {
                put_timeout: Duration::from_secs(3),
                get_timeout: Duration::from_secs(3),
                post_quorum_grace: Duration::from_millis(80),
                placement: PlacementStrategy::BalancedHeterogeneous,
            },
        )
        .map_err(|e| e.to_string())?,
    );

    Ok(InnerWorkbench {
        mode,
        config,
        alice,
        bob,
        sim_a,
        sim_b,
        sandbox_router,
        live_router: None,
        next_trace_id: 1,
        next_event_id: 1,
        messages: VecDeque::new(),
        latest_trace: None,
        proof_context: None,
        audit_events: VecDeque::new(),
        live_health,
    })
}

async fn build_live_router_async() -> Result<Arc<ShardRouter>, String> {
    let dht = Arc::new(
        MainlineDhtAdapter::new(MainlineDhtConfig {
            bootstrap_nodes: None,
            bind_address: None,
            put_timeout: Duration::from_secs(6),
            get_timeout: Duration::from_secs(6),
            max_candidates: 8,
        })
        .map_err(|e| format!("failed to initialize Mainline DHT adapter: {e}"))?,
    );
    // Allow brief non-blocking DHT bootstrap before returning so public UDP DHT is ready if reachable.
    let _ = dht.wait_bootstrapped(Duration::from_secs(3)).await;
    let relays = Arc::new(
        BlindRelayPoolAdapter::new(BlindRelayConfig::default())
            .map_err(|e| format!("failed to initialize blind relay pool: {e}"))?,
    );
    let router = ShardRouter::new(
        vec![
            dht as Arc<dyn SubstrateAdapter>,
            relays as Arc<dyn SubstrateAdapter>,
        ],
        RouterConfig {
            put_timeout: Duration::from_secs(10),
            get_timeout: Duration::from_secs(8),
            post_quorum_grace: Duration::from_secs(2),
            placement: PlacementStrategy::BalancedHeterogeneous,
        },
    )
    .map_err(|e| format!("failed to build live router: {e}"))?;
    Ok(Arc::new(router))
}

fn build_snapshot(inner: &InnerWorkbench) -> WorkbenchSnapshot {
    let carriers = vec![
        CarrierSnapshot {
            slot: CarrierSlot::A,
            label: "BitTorrent Mainline DHT (BEP-44)".into(),
            substrate_id: inner.sim_a.id().as_str().to_string(),
            shard_range: "#0 to #3 (4 shards)".into(),
            fault_profile: inner.sim_a.fault_profile(),
            stats: inner.sim_a.stats(),
        },
        CarrierSnapshot {
            slot: CarrierSlot::B,
            label: "Public Blind Relays (NIP-01/78)".into(),
            substrate_id: inner.sim_b.id().as_str().to_string(),
            shard_range: "#4 to #8 (5 shards)".into(),
            fault_profile: inner.sim_b.fault_profile(),
            stats: inner.sim_b.stats(),
        },
    ];

    WorkbenchSnapshot {
        mode: inner.mode,
        threshold_k: inner.config.threshold_k(),
        total_n: inner.config.total_n(),
        shard_wire_bytes: SHARD_WIRE_BYTES,
        alice: inner.alice.summary(),
        bob: inner.bob.summary(),
        carriers,
        messages: inner.messages.iter().cloned().collect(),
        latest_trace: inner.latest_trace.clone(),
        audit_events: inner.audit_events.iter().cloned().collect(),
        live_health: inner.live_health.clone(),
    }
}

fn push_audit_event(inner: &mut InnerWorkbench, peer: SenderPeer, event: ProtocolEvent) {
    let id = inner.next_event_id;
    inner.next_event_id = inner.next_event_id.saturating_add(1);
    let (kind, detail) = match event {
        ProtocolEvent::ShardsSealed {
            epoch,
            seq,
            threshold_k,
            total_n,
            carried_pq_ratchet,
            coordinate_labels: _,
        } => (
            "ShardsSealed".to_string(),
            format!(
                "epoch={epoch} seq={seq} scheme={threshold_k}-of-{total_n} pq_extension={carried_pq_ratchet}"
            ),
        ),
        ProtocolEvent::ShardVerified {
            epoch,
            seq,
            shard_index,
            coordinate_label,
        } => (
            "ShardVerified".to_string(),
            format!("epoch={epoch} seq={seq} shard=#{shard_index} coord={coordinate_label}"),
        ),
        ProtocolEvent::ShardRejected {
            epoch,
            seq,
            shard_index,
            reason,
        } => (
            "ShardRejected".to_string(),
            format!("epoch={epoch} seq={seq} shard=#{shard_index} reason={reason:?}"),
        ),
        ProtocolEvent::MessageReconstructed {
            epoch,
            seq,
            used_indices,
            advanced_pq_ratchet,
        } => (
            "Reconstructed".to_string(),
            format!(
                "epoch={epoch} seq={seq} used_shards={used_indices:?} pq_advanced={advanced_pq_ratchet}"
            ),
        ),
        ProtocolEvent::RatchetAdvanced { new_epoch } => (
            "RatchetAdvanced".to_string(),
            format!("new_epoch={new_epoch} (ML-KEM-768 + X25519)"),
        ),
    };

    inner.audit_events.push_front(AuditEventRecord {
        id,
        peer,
        kind,
        detail,
    });
    while inner.audit_events.len() > MAX_AUDIT_EVENTS {
        let _ = inner.audit_events.pop_back();
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
