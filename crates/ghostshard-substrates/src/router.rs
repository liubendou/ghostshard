use std::sync::Arc;
use std::time::{Duration, Instant};

use ghostshard_core::{
    CoreError, FetchedShard, OutboundMessage, ProbeSlot, ReceivedMessage, Session,
    SubstrateAdapter, SubstrateError, SubstrateId, ThresholdConfig,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::task::JoinSet;

/// Strategy deciding how `n` shards of a single message are mapped across active carriers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlacementStrategy {
    /// Splits `n` shards into balanced contiguous blocks across carriers (e.g., `4 + 5` for 2 carriers, `n=9`).
    BalancedHeterogeneous,
    /// Alternates shards across carriers modulo carrier count.
    RoundRobin,
}

/// Configuration for [`ShardRouter`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterConfig {
    /// Maximum wait per individual shard write.
    pub put_timeout: Duration,
    /// Maximum wait per individual shard probe.
    pub get_timeout: Duration,
    /// Grace period after `>= k` writes succeed to let remaining redundant writes settle.
    pub post_quorum_grace: Duration,
    /// Strategy for assigning shard indices `0..n` across configured substrates.
    pub placement: PlacementStrategy,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            put_timeout: Duration::from_secs(12),
            get_timeout: Duration::from_secs(8),
            post_quorum_grace: Duration::from_secs(2),
            placement: PlacementStrategy::BalancedHeterogeneous,
        }
    }
}

/// Outcome of dispatching one sealed shard to its assigned carrier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShardDispatchStatus {
    /// Carrier acknowledged storing the shard.
    Stored {
        /// Carrier-reported replica count.
        replicas_confirmed: u32,
        /// Write latency in milliseconds.
        latency_ms: u64,
    },
    /// Carrier returned an explicit error.
    Failed {
        /// Non-sensitive error description.
        error: String,
        /// Elapsed milliseconds before failure.
        latency_ms: u64,
    },
    /// Write exceeded timeout or post-quorum grace window.
    TimedOut {
        /// Elapsed milliseconds before cancellation.
        latency_ms: u64,
    },
}

/// Per-shard telemetry record inside [`DispatchReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardDispatchOutcome {
    /// Shard index (`0..n`).
    pub shard_index: u8,
    /// Non-sensitive 4-byte hex prefix of the one-time coordinate.
    pub coordinate_label: String,
    /// Carrier that handled this shard.
    pub substrate_id: SubstrateId,
    /// Result of the write attempt.
    pub status: ShardDispatchStatus,
}

/// Aggregated report returned by [`ShardRouter::send_message`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchReport {
    /// Active ratchet epoch of the sealed message.
    pub epoch: u32,
    /// Monotonic sequence number within `epoch`.
    pub seq: u64,
    /// Minimum threshold `k` required for reconstruction.
    pub threshold_k: u8,
    /// Total shards `n` generated.
    pub total_n: u8,
    /// Number of shards successfully stored across all carriers.
    pub stored_count: usize,
    /// True when `stored_count >= threshold_k`.
    pub quorum_met: bool,
    /// True if this message carried an ML-KEM-768 post-quantum ratchet turn.
    pub carried_pq_ratchet: bool,
    /// End-to-end wall time of the dispatch in milliseconds.
    pub total_latency_ms: u64,
    /// Individual outcomes for every shard `0..n`.
    pub outcomes: Vec<ShardDispatchOutcome>,
}

/// Per-shard fetch record inside [`PollReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardFetchOutcome {
    /// Ratchet epoch probed.
    pub epoch: u32,
    /// Message sequence probed.
    pub seq: u64,
    /// Shard index probed.
    pub shard_index: u8,
    /// Carrier probed.
    pub substrate_id: SubstrateId,
    /// Number of untrusted candidates returned.
    pub candidates_returned: usize,
    /// Whether an authenticated shard was accepted into the session buffer.
    pub accepted: bool,
    /// Probe latency in milliseconds.
    pub latency_ms: u64,
}

/// Aggregated report returned by [`ShardRouter::poll_receive`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PollReport {
    /// Number of active sliding-window slots probed.
    pub probed_slots: usize,
    /// Total untrusted candidate blobs inspected at the protocol boundary.
    pub fetched_candidates: usize,
    /// Number of candidate blobs rejected as tampered/forged/replayed.
    pub rejected_candidates: usize,
    /// Messages reconstructed and decrypted during this poll cycle.
    #[serde(skip)]
    pub delivered_messages: Vec<ReceivedMessage>,
    /// End-to-end wall time of the poll cycle in milliseconds.
    pub latency_ms: u64,
    /// Detailed per-shard fetch telemetry (for CLI/visualizer).
    pub shard_fetches: Vec<ShardFetchOutcome>,
}

/// Errors produced by [`ShardRouter`].
#[derive(Debug, Error)]
pub enum RouterError {
    /// Router was constructed with zero substrates.
    #[error("shard router requires at least one substrate adapter")]
    NoSubstrates,

    /// Underlying protocol-core error.
    #[error(transparent)]
    Core(#[from] CoreError),

    /// Fewer than `k` shards succeeded across all configured substrates.
    #[error("dispatch quorum not met: stored {stored}, need at least {need}")]
    QuorumNotMet {
        /// Number of shards that succeeded.
        stored: usize,
        /// Minimum threshold `k` needed.
        need: usize,
        /// Full diagnostic dispatch report.
        report: Box<DispatchReport>,
    },
}

/// Concurrent multi-substrate dispatcher implementing balanced fan-out and early-termination receive.
pub struct ShardRouter {
    substrates: Vec<Arc<dyn SubstrateAdapter>>,
    config: RouterConfig,
}

struct PutTaskResult {
    shard_index: u8,
    coordinate_label: String,
    substrate_id: SubstrateId,
    status: ShardDispatchStatus,
}

struct GetTaskResult {
    epoch: u32,
    seq: u64,
    shard_index: u8,
    substrate_id: SubstrateId,
    latency_ms: u64,
    outcome: Result<Vec<FetchedShard>, SubstrateError>,
}

impl ShardRouter {
    /// Creates a new router over one or more pluggable `SubstrateAdapter` carriers.
    pub fn new(
        substrates: Vec<Arc<dyn SubstrateAdapter>>,
        config: RouterConfig,
    ) -> Result<Self, RouterError> {
        if substrates.is_empty() {
            return Err(RouterError::NoSubstrates);
        }
        Ok(Self { substrates, config })
    }

    /// Computes which carrier index (`0..substrates.len()`) owns `shard_index` out of `total_n`.
    ///
    /// Under `BalancedHeterogeneous` with 2 carriers and `n = 9`, assigns shards `0..4` to carrier 0
    /// and shards `4..9` to carrier 1, guaranteeing total single-carrier outage survival (`min(4, 5) >= 3`).
    pub fn substrate_index_for(&self, shard_index: u8, total_n: u8) -> usize {
        let m = self.substrates.len();
        if m <= 1 {
            return 0;
        }
        match self.config.placement {
            PlacementStrategy::RoundRobin => usize::from(shard_index) % m,
            PlacementStrategy::BalancedHeterogeneous => {
                let n = usize::from(total_n).max(1);
                let idx = usize::from(shard_index);
                let base = n / m;
                let rem = n % m;
                let first_extra_carrier = m - rem;
                let mut cursor = 0usize;
                for carrier in 0..m {
                    let quota = if carrier >= first_extra_carrier {
                        base + 1
                    } else {
                        base
                    };
                    if idx < cursor + quota {
                        return carrier;
                    }
                    cursor += quota;
                }
                m - 1
            }
        }
    }

    /// Returns the active router configuration.
    pub const fn config(&self) -> &RouterConfig {
        &self.config
    }

    /// Returns the configured substrate adapters.
    pub fn substrates(&self) -> &[Arc<dyn SubstrateAdapter>] {
        &self.substrates
    }

    /// Encrypts, shreds, and concurrently fans out `plaintext` across all active substrates.
    pub async fn send_message(
        &self,
        session: &mut Session,
        plaintext: &[u8],
        now_secs: u64,
    ) -> Result<DispatchReport, RouterError> {
        let cfg = session.config();
        let outbound = session.seal_message(plaintext, now_secs)?;
        self.dispatch_outbound(outbound, cfg).await
    }

    /// Concurrently fans out an already-sealed [`OutboundMessage`] across all active substrates.
    pub async fn dispatch_outbound(
        &self,
        outbound: OutboundMessage,
        cfg: ThresholdConfig,
    ) -> Result<DispatchReport, RouterError> {
        let wall_start = Instant::now();
        let threshold_k = cfg.threshold_k();
        let total_n = cfg.total_n();

        let mut join_set: JoinSet<PutTaskResult> = JoinSet::new();
        let mut expected_meta: Vec<(u8, String, SubstrateId)> =
            Vec::with_capacity(outbound.shards.len());

        for shard in outbound.shards {
            let carrier_idx = self.substrate_index_for(shard.shard_index, total_n);
            let adapter = Arc::clone(&self.substrates[carrier_idx]);
            let substrate_id = adapter.id();
            let coordinate_label = shard.put_request.coordinate.short_label();
            let shard_index = shard.shard_index;
            let put_timeout = self.config.put_timeout;
            expected_meta.push((shard_index, coordinate_label.clone(), substrate_id.clone()));

            join_set.spawn(async move {
                let t0 = Instant::now();
                let status =
                    match tokio::time::timeout(put_timeout, adapter.put_shard(shard.put_request))
                        .await
                    {
                        Ok(Ok(receipt)) => ShardDispatchStatus::Stored {
                            replicas_confirmed: receipt.replicas_confirmed,
                            latency_ms: receipt.latency_ms,
                        },
                        Ok(Err(err)) => ShardDispatchStatus::Failed {
                            error: err.to_string(),
                            latency_ms: t0.elapsed().as_millis() as u64,
                        },
                        Err(_) => ShardDispatchStatus::TimedOut {
                            latency_ms: t0.elapsed().as_millis() as u64,
                        },
                    };
                PutTaskResult {
                    shard_index,
                    coordinate_label,
                    substrate_id,
                    status,
                }
            });
        }

        let mut outcomes: Vec<ShardDispatchOutcome> = Vec::with_capacity(usize::from(total_n));
        let mut stored_count = 0usize;
        let mut grace_deadline: Option<tokio::time::Instant> = None;
        let need_k = usize::from(threshold_k);

        loop {
            let next_res = if let Some(deadline) = grace_deadline {
                match tokio::time::timeout_at(deadline, join_set.join_next()).await {
                    Ok(opt) => opt,
                    Err(_) => {
                        join_set.abort_all();
                        break;
                    }
                }
            } else {
                join_set.join_next().await
            };

            let Some(joined) = next_res else {
                break;
            };
            if let Ok(res) = joined {
                if matches!(res.status, ShardDispatchStatus::Stored { .. }) {
                    stored_count += 1;
                    if stored_count >= need_k && grace_deadline.is_none() {
                        grace_deadline =
                            Some(tokio::time::Instant::now() + self.config.post_quorum_grace);
                    }
                }
                outcomes.push(ShardDispatchOutcome {
                    shard_index: res.shard_index,
                    coordinate_label: res.coordinate_label,
                    substrate_id: res.substrate_id,
                    status: res.status,
                });
            }
        }

        // Fill in TimedOut status for any shards cancelled after post-quorum grace expired.
        let elapsed_ms = wall_start.elapsed().as_millis() as u64;
        for (shard_index, coordinate_label, substrate_id) in expected_meta {
            if !outcomes.iter().any(|o| o.shard_index == shard_index) {
                outcomes.push(ShardDispatchOutcome {
                    shard_index,
                    coordinate_label,
                    substrate_id,
                    status: ShardDispatchStatus::TimedOut {
                        latency_ms: elapsed_ms,
                    },
                });
            }
        }
        outcomes.sort_by_key(|o| o.shard_index);

        let quorum_met = stored_count >= need_k;
        let report = DispatchReport {
            epoch: outbound.epoch,
            seq: outbound.seq,
            threshold_k,
            total_n,
            stored_count,
            quorum_met,
            carried_pq_ratchet: outbound.carried_pq_ratchet,
            total_latency_ms: elapsed_ms,
            outcomes,
        };

        if !quorum_met {
            return Err(RouterError::QuorumNotMet {
                stored: stored_count,
                need: need_k,
                report: Box::new(report),
            });
        }
        Ok(report)
    }

    /// Probes active receive slots using two-stage adaptive probing and per-slot early termination.
    ///
    /// Stage 1 probes the primary expected slot first so normal in-order chat avoids unnecessary
    /// lookahead traffic and terminates immediately once `k` verified shards arrive.
    /// Stage 2 probes lookahead/skipped/history slots whenever Stage 1 yields no completed message.
    pub async fn poll_receive(&self, session: &mut Session) -> Result<PollReport, RouterError> {
        let wall_start = Instant::now();
        let slots = session.probe_requests();
        let mut report = PollReport {
            probed_slots: 0,
            fetched_candidates: 0,
            rejected_candidates: 0,
            delivered_messages: Vec::new(),
            latency_ms: 0,
            shard_fetches: Vec::new(),
        };

        if slots.is_empty() {
            report.latency_ms = wall_start.elapsed().as_millis() as u64;
            return Ok(report);
        }

        // Stage 1: Probe primary slot (index 0) with early termination.
        let mut iter = slots.into_iter();
        if let Some(primary) = iter.next() {
            report.probed_slots += 1;
            self.probe_single_slot(session, primary, &mut report).await;
        }

        // Stage 2: If Stage 1 didn't deliver a message, probe remaining lookahead & straggler slots
        // in bounded concurrent batches of 4, stopping immediately once any message reconstructs.
        if report.delivered_messages.is_empty() {
            const STAGE2_BATCH_SLOTS: usize = 4;
            let remaining: Vec<ProbeSlot> = iter.collect();
            for chunk in remaining.chunks(STAGE2_BATCH_SLOTS) {
                report.probed_slots += chunk.len();
                self.probe_slot_batch(session, chunk, &mut report).await;
                if !report.delivered_messages.is_empty() {
                    break;
                }
            }
        }

        report.latency_ms = wall_start.elapsed().as_millis() as u64;
        Ok(report)
    }

    async fn probe_slot_batch(
        &self,
        session: &mut Session,
        slots: &[ProbeSlot],
        report: &mut PollReport,
    ) {
        let total_n = session.config().total_n();
        let mut join_set: JoinSet<GetTaskResult> = JoinSet::new();

        for slot in slots {
            for req in &slot.requests {
                let carrier_idx = self.substrate_index_for(req.shard_index, total_n);
                let adapter = Arc::clone(&self.substrates[carrier_idx]);
                let substrate_id = adapter.id();
                let epoch = req.ratchet_epoch;
                let seq = req.msg_seq;
                let shard_index = req.shard_index;
                let get_timeout = self.config.get_timeout;
                let req_owned = req.clone();

                join_set.spawn(async move {
                    let t0 = Instant::now();
                    let outcome =
                        match tokio::time::timeout(get_timeout, adapter.get_shard(req_owned)).await
                        {
                            Ok(res) => res,
                            Err(_) => Err(SubstrateError::Timeout),
                        };
                    GetTaskResult {
                        epoch,
                        seq,
                        shard_index,
                        substrate_id,
                        latency_ms: t0.elapsed().as_millis() as u64,
                        outcome,
                    }
                });
            }
        }

        while let Some(joined) = join_set.join_next().await {
            let Ok(task_res) = joined else {
                continue;
            };
            if let Ok(candidates) = task_res.outcome {
                let candidates_returned = candidates.len();
                let mut accepted_any = false;
                let mut delivered_now = false;

                for fetched in candidates {
                    report.fetched_candidates += 1;
                    match session.ingest_candidate_shard(
                        task_res.epoch,
                        task_res.seq,
                        task_res.shard_index,
                        &fetched.blob,
                    ) {
                        Ok(Some(msg)) => {
                            accepted_any = true;
                            delivered_now = true;
                            report.delivered_messages.push(msg);
                            break;
                        }
                        Ok(None) => {
                            accepted_any = true;
                        }
                        Err(_) => {
                            report.rejected_candidates += 1;
                        }
                    }
                }

                report.shard_fetches.push(ShardFetchOutcome {
                    epoch: task_res.epoch,
                    seq: task_res.seq,
                    shard_index: task_res.shard_index,
                    substrate_id: task_res.substrate_id,
                    candidates_returned,
                    accepted: accepted_any,
                    latency_ms: task_res.latency_ms,
                });

                if delivered_now {
                    join_set.abort_all();
                    break;
                }
            }
        }
    }

    async fn probe_single_slot(
        &self,
        session: &mut Session,
        slot: ProbeSlot,
        report: &mut PollReport,
    ) {
        let total_n = session.config().total_n();
        let mut join_set: JoinSet<GetTaskResult> = JoinSet::new();

        for req in slot.requests {
            let carrier_idx = self.substrate_index_for(req.shard_index, total_n);
            let adapter = Arc::clone(&self.substrates[carrier_idx]);
            let substrate_id = adapter.id();
            let epoch = req.ratchet_epoch;
            let seq = req.msg_seq;
            let shard_index = req.shard_index;
            let get_timeout = self.config.get_timeout;

            join_set.spawn(async move {
                let t0 = Instant::now();
                let outcome = match tokio::time::timeout(get_timeout, adapter.get_shard(req)).await
                {
                    Ok(res) => res,
                    Err(_) => Err(SubstrateError::Timeout),
                };
                GetTaskResult {
                    epoch,
                    seq,
                    shard_index,
                    substrate_id,
                    latency_ms: t0.elapsed().as_millis() as u64,
                    outcome,
                }
            });
        }

        while let Some(joined) = join_set.join_next().await {
            let Ok(task_res) = joined else {
                continue;
            };
            match task_res.outcome {
                Ok(candidates) => {
                    let candidates_returned = candidates.len();
                    let mut accepted_any = false;
                    let mut delivered_now = false;

                    for fetched in candidates {
                        report.fetched_candidates += 1;
                        match session.ingest_candidate_shard(
                            task_res.epoch,
                            task_res.seq,
                            task_res.shard_index,
                            &fetched.blob,
                        ) {
                            Ok(Some(msg)) => {
                                accepted_any = true;
                                delivered_now = true;
                                report.delivered_messages.push(msg);
                                break;
                            }
                            Ok(None) => {
                                accepted_any = true;
                            }
                            Err(_) => {
                                report.rejected_candidates += 1;
                            }
                        }
                    }

                    report.shard_fetches.push(ShardFetchOutcome {
                        epoch: task_res.epoch,
                        seq: task_res.seq,
                        shard_index: task_res.shard_index,
                        substrate_id: task_res.substrate_id,
                        candidates_returned,
                        accepted: accepted_any,
                        latency_ms: task_res.latency_ms,
                    });

                    // Early termination: abort all remaining slow/in-flight probes for this slot!
                    if delivered_now {
                        join_set.abort_all();
                        break;
                    }
                }
                Err(_) => {
                    report.shard_fetches.push(ShardFetchOutcome {
                        epoch: task_res.epoch,
                        seq: task_res.seq,
                        shard_index: task_res.shard_index,
                        substrate_id: task_res.substrate_id,
                        candidates_returned: 0,
                        accepted: false,
                        latency_ms: task_res.latency_ms,
                    });
                }
            }
        }
    }
}
