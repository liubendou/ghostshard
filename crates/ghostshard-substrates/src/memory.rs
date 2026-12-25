use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ghostshard_core::{
    FetchedShard, GetShardRequest, MAX_RAW_SHARD_BYTES, PutReceipt, PutShardRequest, RawShardBlob,
    SHARD_WIRE_BYTES, ShardCoordinate, SubstrateAdapter, SubstrateError, SubstrateId,
};
use serde::{Deserialize, Serialize};

/// Runtime-tunable fault and adversary injection profile for [`MemoryFaultySubstrate`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FaultProfile {
    /// When true, all reads and writes immediately fail with `TransportUnavailable`.
    pub offline: bool,
    /// Probability `[0.0, 1.0]` that a write or read silently drops/fails.
    pub drop_rate: f64,
    /// Probability `[0.0, 1.0]` that a read returns a bit-flipped or forged 846-byte poisoned blob.
    pub poison_rate: f64,
    /// Probability `[0.0, 1.0]` that a read returns a truncated blob.
    pub truncate_rate: f64,
    /// Artificial extra latency in milliseconds injected into every operation.
    pub extra_latency_ms: u64,
    /// Deterministic PRNG seed for reproducible CI fault injection.
    pub seed: u64,
}

impl Default for FaultProfile {
    fn default() -> Self {
        Self {
            offline: false,
            drop_rate: 0.0,
            poison_rate: 0.0,
            truncate_rate: 0.0,
            extra_latency_ms: 0,
            seed: 0x5EED_CAFE_1234_5678,
        }
    }
}

/// Runtime telemetry counters for [`MemoryFaultySubstrate`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryStats {
    /// Successful shard writes stored.
    pub puts_ok: u64,
    /// Writes dropped or blocked by fault injection.
    pub puts_failed: u64,
    /// Honest shard reads returned.
    pub gets_honest: u64,
    /// Poisoned candidate blobs injected during reads.
    pub gets_poisoned: u64,
    /// Truncated candidate blobs injected during reads.
    pub gets_truncated: u64,
    /// Reads dropped or blocked by fault injection.
    pub gets_failed: u64,
}

struct InnerState {
    profile: FaultProfile,
    rng_state: u64,
    store: HashMap<ShardCoordinate, Vec<RawShardBlob>>,
    stats: MemoryStats,
}

impl InnerState {
    fn next_u64(&mut self) -> u64 {
        // SplitMix64 deterministic PRNG (non-cryptographic, solely for reproducible fault simulation).
        self.rng_state = self.rng_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.rng_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_unit_f64(&mut self) -> f64 {
        // Top 53 bits mapped to [0.0, 1.0).
        let bits = self.next_u64() >> 11;
        (bits as f64) / ((1u64 << 53) as f64)
    }
}

/// Deterministic in-memory carrier supporting hot-toggleable outage, drop, latency, and poisoning.
pub struct MemoryFaultySubstrate {
    id: SubstrateId,
    state: Arc<RwLock<InnerState>>,
}

impl MemoryFaultySubstrate {
    /// Creates a new in-memory carrier with the given identifier and initial fault profile.
    pub fn new(id: SubstrateId, profile: FaultProfile) -> Self {
        let seed = profile.seed;
        Self {
            id,
            state: Arc::new(RwLock::new(InnerState {
                profile,
                rng_state: seed,
                store: HashMap::new(),
                stats: MemoryStats::default(),
            })),
        }
    }

    /// Hot-swaps the fault injection profile at runtime.
    pub fn set_fault_profile(&self, profile: FaultProfile) {
        if let Ok(mut guard) = self.state.write() {
            guard.rng_state = profile.seed;
            guard.profile = profile;
        }
    }

    /// Returns a snapshot of the active fault profile.
    pub fn fault_profile(&self) -> FaultProfile {
        self.state
            .read()
            .map(|g| g.profile.clone())
            .unwrap_or_default()
    }

    /// Returns a snapshot of runtime read/write/fault counters.
    pub fn stats(&self) -> MemoryStats {
        self.state
            .read()
            .map(|g| g.stats.clone())
            .unwrap_or_default()
    }

    /// Returns the number of distinct coordinates currently stored in memory.
    pub fn stored_coordinate_count(&self) -> usize {
        self.state.read().map(|g| g.store.len()).unwrap_or(0)
    }
}

#[async_trait]
impl SubstrateAdapter for MemoryFaultySubstrate {
    fn id(&self) -> SubstrateId {
        self.id.clone()
    }

    fn max_payload_bytes(&self) -> usize {
        MAX_RAW_SHARD_BYTES
    }

    async fn put_shard(&self, req: PutShardRequest) -> Result<PutReceipt, SubstrateError> {
        let start = Instant::now();
        if req.blob.len() > MAX_RAW_SHARD_BYTES {
            return Err(SubstrateError::PayloadTooLarge {
                size: req.blob.len(),
                max: MAX_RAW_SHARD_BYTES,
            });
        }

        let delay_ms = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| SubstrateError::TransportUnavailable("lock poisoned".into()))?;
            if guard.profile.offline {
                guard.stats.puts_failed += 1;
                return Err(SubstrateError::TransportUnavailable(format!(
                    "{} is offline",
                    self.id.as_str()
                )));
            }
            if guard.profile.drop_rate > 0.0 && guard.next_unit_f64() < guard.profile.drop_rate {
                guard.stats.puts_failed += 1;
                return Err(SubstrateError::Timeout);
            }
            guard.profile.extra_latency_ms
        };

        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }

        {
            let mut guard = self
                .state
                .write()
                .map_err(|_| SubstrateError::TransportUnavailable("lock poisoned".into()))?;
            let entry = guard.store.entry(req.coordinate).or_default();
            if !entry.iter().any(|existing| existing == &req.blob) {
                entry.push(req.blob);
            }
            guard.stats.puts_ok += 1;
        }

        Ok(PutReceipt {
            substrate_id: self.id.clone(),
            coordinate: req.coordinate,
            replicas_confirmed: 1,
            latency_ms: start.elapsed().as_millis() as u64,
        })
    }

    async fn get_shard(&self, req: GetShardRequest) -> Result<Vec<FetchedShard>, SubstrateError> {
        let (delay_ms, offline, dropped) = {
            let mut guard = self
                .state
                .write()
                .map_err(|_| SubstrateError::TransportUnavailable("lock poisoned".into()))?;
            if guard.profile.offline {
                guard.stats.gets_failed += 1;
                (0, true, false)
            } else if guard.profile.drop_rate > 0.0
                && guard.next_unit_f64() < guard.profile.drop_rate
            {
                guard.stats.gets_failed += 1;
                (0, false, true)
            } else {
                (guard.profile.extra_latency_ms, false, false)
            }
        };

        if offline {
            return Err(SubstrateError::TransportUnavailable(format!(
                "{} is offline",
                self.id.as_str()
            )));
        }
        if dropped {
            return Err(SubstrateError::Timeout);
        }
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }

        let mut guard = self
            .state
            .write()
            .map_err(|_| SubstrateError::TransportUnavailable("lock poisoned".into()))?;

        let stored = guard
            .store
            .get(&req.coordinate)
            .cloned()
            .unwrap_or_default();
        if stored.is_empty() {
            return Err(SubstrateError::NotFound);
        }

        let mut out = Vec::with_capacity(stored.len() + 2);
        let poison_rate = guard.profile.poison_rate;
        let truncate_rate = guard.profile.truncate_rate;

        for blob in stored {
            // Optional active poisoning: inject a tampered blob ALONGSIDE or replacing depending on roll.
            if poison_rate > 0.0 && guard.next_unit_f64() < poison_rate {
                let mut mutated = blob.as_bytes().to_vec();
                if mutated.len() == SHARD_WIRE_BYTES {
                    let flip_pos = (guard.next_u64() as usize) % mutated.len();
                    mutated[flip_pos] ^= 0x5A;
                }
                if let Ok(poisoned) = RawShardBlob::new(mutated) {
                    guard.stats.gets_poisoned += 1;
                    out.push(FetchedShard {
                        substrate_id: self.id.clone(),
                        blob: poisoned,
                        source_hint: Some("sim-poisoned".into()),
                    });
                }
            }

            if truncate_rate > 0.0 && guard.next_unit_f64() < truncate_rate {
                let cut = (blob.len() / 2).max(1);
                if let Ok(trunc) = RawShardBlob::new(blob.as_bytes()[..cut].to_vec()) {
                    guard.stats.gets_truncated += 1;
                    out.push(FetchedShard {
                        substrate_id: self.id.clone(),
                        blob: trunc,
                        source_hint: Some("sim-truncated".into()),
                    });
                }
            }

            guard.stats.gets_honest += 1;
            out.push(FetchedShard {
                substrate_id: self.id.clone(),
                blob,
                source_hint: Some("sim-honest".into()),
            });
        }

        Ok(out)
    }
}
