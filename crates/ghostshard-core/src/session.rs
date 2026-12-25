use std::collections::BTreeMap;
use std::fmt;

use crate::erasure::{self, ShardSealContext, VerifiedShard};
use crate::error::CoreError;
use crate::hopping::{CoordinateRxTracker, CoordinateTxChain, DEFAULT_LOOKAHEAD_WINDOW};
use crate::ratchet::{HybridRatchet, PairingInvite};
use crate::substrate::{GetShardRequest, PutShardRequest};
use crate::types::{
    PeerRole, ProtocolEvent, RawShardBlob, SHARD_WIRE_BYTES, ShardRejectReason, ThresholdConfig,
};

const MAX_PARTIAL_BUFFERS: usize = 48;
const MAX_BUFFERED_EVENTS: usize = 1024;

/// One sealed outgoing shard ready to be dispatched to a `SubstrateAdapter`.
#[derive(Debug, Clone)]
pub struct OutboundShard {
    /// Shard index (`0..n`).
    pub shard_index: u8,
    /// Carrier write request containing the 846-byte sealed blob and one-time Ed25519 signer.
    pub put_request: PutShardRequest,
}

/// Complete outgoing message sealed into `n` uniform 846-byte shards.
#[derive(Debug, Clone)]
pub struct OutboundMessage {
    /// Active ratchet epoch of this message.
    pub epoch: u32,
    /// Monotonic sequence number within `epoch`.
    pub seq: u64,
    /// Whether this message carried a post-quantum ML-KEM-768 ratchet turn.
    pub carried_pq_ratchet: bool,
    /// All `n` sealed shards ready to fan out across heterogeneous public substrates.
    pub shards: Vec<OutboundShard>,
}

/// One pending receive slot and its uncollected `GetShardRequest` probes.
#[derive(Debug, Clone)]
pub struct ProbeSlot {
    /// Ratchet epoch to probe.
    pub epoch: u32,
    /// Message sequence number to probe.
    pub seq: u64,
    /// Uncollected shard probe requests (`<= n` requests).
    pub requests: Vec<GetShardRequest>,
}

/// Successfully reconstructed, authenticated, and decrypted incoming message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedMessage {
    /// Decrypted plaintext bytes.
    pub plaintext: Vec<u8>,
    /// Sender ratchet epoch.
    pub epoch: u32,
    /// Sender sequence number within `epoch`.
    pub seq: u64,
    /// Sender timestamp hint (seconds since Unix epoch).
    pub sent_unix_secs: u64,
    /// Which `k` shard indices participated in reconstruction.
    pub used_shard_indices: Vec<u8>,
    /// Whether this message advanced the hybrid post-quantum ratchet.
    pub advanced_pq_ratchet: bool,
}

/// Top-level zero-server, pure-memory GhostShard 1v1 protocol session state machine.
pub struct Session {
    config: ThresholdConfig,
    ratchet: HybridRatchet,
    tx_coords: CoordinateTxChain,
    rx_coords: CoordinateRxTracker,
    partial_buffers: BTreeMap<(u32, u64), Vec<VerifiedShard>>,
    events: Vec<ProtocolEvent>,
}

impl Session {
    /// Creates a new `Initiator` session together with a serializable out-of-band `PairingInvite`.
    pub fn new_initiator(config: ThresholdConfig) -> Result<(Self, PairingInvite), CoreError> {
        let (ratchet, invite) = HybridRatchet::new_initiator(config)?;
        let tx_coords =
            CoordinateTxChain::from_root(ratchet.root_secret(), PeerRole::Initiator, config);
        let rx_coords = CoordinateRxTracker::from_root(
            ratchet.root_secret(),
            PeerRole::Initiator,
            config,
            DEFAULT_LOOKAHEAD_WINDOW,
        );
        Ok((
            Self {
                config,
                ratchet,
                tx_coords,
                rx_coords,
                partial_buffers: BTreeMap::new(),
                events: Vec::new(),
            },
            invite,
        ))
    }

    /// Creates the matching `Responder` session from an out-of-band `PairingInvite`.
    pub fn from_invite(invite: &PairingInvite, config: ThresholdConfig) -> Result<Self, CoreError> {
        let ratchet = HybridRatchet::from_invite(invite, config)?;
        let tx_coords =
            CoordinateTxChain::from_root(ratchet.root_secret(), PeerRole::Responder, config);
        let rx_coords = CoordinateRxTracker::from_root(
            ratchet.root_secret(),
            PeerRole::Responder,
            config,
            DEFAULT_LOOKAHEAD_WINDOW,
        );
        Ok(Self {
            config,
            ratchet,
            tx_coords,
            rx_coords,
            partial_buffers: BTreeMap::new(),
            events: Vec::new(),
        })
    }

    /// Returns this session's pairing role.
    pub const fn role(&self) -> PeerRole {
        self.ratchet.role()
    }

    /// Returns the active threshold configuration.
    pub const fn config(&self) -> ThresholdConfig {
        self.config
    }

    /// Returns the current TX ratchet epoch.
    pub const fn tx_epoch(&self) -> u32 {
        self.ratchet.tx_epoch()
    }

    /// Returns the current RX ratchet epoch.
    pub const fn rx_epoch(&self) -> u32 {
        self.ratchet.rx_epoch()
    }

    /// Encrypts, pads, and shreds `plaintext` into `n` uniform 846-byte hopping shards.
    pub fn seal_message(
        &mut self,
        plaintext: &[u8],
        sent_unix_secs: u64,
    ) -> Result<OutboundMessage, CoreError> {
        let sealed = self.ratchet.encrypt_message(plaintext, sent_unix_secs)?;
        let (coord_epoch, coord_seq, targets) = self.tx_coords.next_message_targets();
        if coord_epoch != sealed.epoch || coord_seq != sealed.seq {
            return Err(CoreError::CryptoFailure(
                "tx coordinate and content ratchet sequence desync",
            ));
        }

        let seal_contexts: Vec<ShardSealContext> =
            targets.iter().map(|t| t.to_seal_context()).collect();
        let blobs = erasure::shred_envelope(&sealed.bytes, self.config, &seal_contexts)?;

        let mut coordinate_labels = Vec::with_capacity(targets.len());
        let mut shards = Vec::with_capacity(targets.len());
        for (target, blob) in targets.into_iter().zip(blobs) {
            coordinate_labels.push(target.coordinate.short_label());
            let write_auth = target.to_write_auth()?;
            let put_request = PutShardRequest {
                coordinate: target.coordinate,
                ratchet_epoch: sealed.epoch,
                msg_seq: sealed.seq,
                shard_index: target.shard_index,
                substrate_route_seed: target.substrate_route_seed,
                blob,
                write_auth,
            };
            shards.push(OutboundShard {
                shard_index: target.shard_index,
                put_request,
            });
        }

        self.push_event(ProtocolEvent::ShardsSealed {
            epoch: sealed.epoch,
            seq: sealed.seq,
            threshold_k: self.config.threshold_k(),
            total_n: self.config.total_n(),
            carried_pq_ratchet: sealed.carried_pq_ratchet,
            coordinate_labels,
        });

        Ok(OutboundMessage {
            epoch: sealed.epoch,
            seq: sealed.seq,
            carried_pq_ratchet: sealed.carried_pq_ratchet,
            shards,
        })
    }

    /// Returns the active probe slots and remaining uncollected shard read requests.
    pub fn probe_requests(&self) -> Vec<ProbeSlot> {
        let mut slots = Vec::new();
        for (epoch, seq) in self.rx_coords.active_probe_slots() {
            if self.rx_coords.is_delivered(epoch, seq) {
                continue;
            }
            let Some(targets) = self.rx_coords.targets_for_slot(epoch, seq) else {
                continue;
            };
            let existing = self.partial_buffers.get(&(epoch, seq));
            let requests: Vec<GetShardRequest> = targets
                .into_iter()
                .filter(|t| {
                    existing.is_none_or(|buf| !buf.iter().any(|v| v.shard_index() == t.shard_index))
                })
                .map(|t| GetShardRequest {
                    coordinate: t.coordinate,
                    ephemeral_verifying_key: t.ephemeral_verifying_key,
                    ratchet_epoch: t.ratchet_epoch,
                    msg_seq: t.msg_seq,
                    shard_index: t.shard_index,
                    substrate_route_seed: t.substrate_route_seed,
                })
                .collect();

            if !requests.is_empty() {
                slots.push(ProbeSlot {
                    epoch,
                    seq,
                    requests,
                });
            }
        }
        slots
    }

    /// Authenticates one untrusted candidate shard at the boundary; returns `Ok(Some(msg))`
    /// the instant `k` distinct verified shards are collected and reconstructed.
    pub fn ingest_candidate_shard(
        &mut self,
        epoch: u32,
        seq: u64,
        shard_index: u8,
        candidate: &RawShardBlob,
    ) -> Result<Option<ReceivedMessage>, CoreError> {
        if self.rx_coords.is_delivered(epoch, seq) {
            self.push_event(ProtocolEvent::ShardRejected {
                epoch,
                seq,
                shard_index,
                reason: ShardRejectReason::Replay,
            });
            return Err(CoreError::ReplayDetected { epoch, seq });
        }

        let Some(targets) = self.rx_coords.targets_for_slot(epoch, seq) else {
            self.push_event(ProtocolEvent::ShardRejected {
                epoch,
                seq,
                shard_index,
                reason: ShardRejectReason::MetadataMismatch,
            });
            return Err(CoreError::AuthenticationFailed);
        };
        let Some(target) = targets.get(usize::from(shard_index)) else {
            self.push_event(ProtocolEvent::ShardRejected {
                epoch,
                seq,
                shard_index,
                reason: ShardRejectReason::MetadataMismatch,
            });
            return Err(CoreError::AuthenticationFailed);
        };

        if candidate.len() != SHARD_WIRE_BYTES {
            self.push_event(ProtocolEvent::ShardRejected {
                epoch,
                seq,
                shard_index,
                reason: ShardRejectReason::InvalidLength,
            });
            return Err(CoreError::AuthenticationFailed);
        }

        let seal_ctx = target.to_seal_context();
        let verified = match erasure::unseal_shard(&seal_ctx, candidate) {
            Ok(v) => v,
            Err(_) => {
                self.push_event(ProtocolEvent::ShardRejected {
                    epoch,
                    seq,
                    shard_index,
                    reason: ShardRejectReason::AuthenticationFailed,
                });
                return Err(CoreError::AuthenticationFailed);
            }
        };

        if verified.config() != self.config {
            self.push_event(ProtocolEvent::ShardRejected {
                epoch,
                seq,
                shard_index,
                reason: ShardRejectReason::MetadataMismatch,
            });
            return Err(CoreError::AuthenticationFailed);
        }

        let coord_label = target.coordinate.short_label();
        self.push_event(ProtocolEvent::ShardVerified {
            epoch,
            seq,
            shard_index,
            coordinate_label: coord_label,
        });

        let key = (epoch, seq);
        if !self.partial_buffers.contains_key(&key)
            && self.partial_buffers.len() >= MAX_PARTIAL_BUFFERS
        {
            let _ = self.partial_buffers.pop_first();
        }
        let buf = self.partial_buffers.entry(key).or_default();
        if !buf.iter().any(|s| s.shard_index() == shard_index) {
            buf.push(verified);
        }

        let k = usize::from(self.config.threshold_k());
        if buf.len() < k {
            return Ok(None);
        }

        let used_shard_indices = select_winning_indices(buf, k);
        let envelope = match erasure::reconstruct_envelope(buf, self.config) {
            Ok(env) => env,
            Err(CoreError::InsufficientShards { .. }) => return Ok(None),
            Err(CoreError::DigestMismatch) => {
                self.push_event(ProtocolEvent::ShardRejected {
                    epoch,
                    seq,
                    shard_index,
                    reason: ShardRejectReason::DigestConflict,
                });
                return Err(CoreError::DigestMismatch);
            }
            Err(other) => return Err(other),
        };

        let decrypted = self.ratchet.decrypt_message(epoch, seq, &envelope)?;
        self.rx_coords.mark_delivered(epoch, seq)?;
        self.partial_buffers.remove(&key);

        let mut advanced_pq_ratchet = false;
        if let Some(rx_mix) = decrypted.advance_rx_coord_mix {
            self.rx_coords.advance_epoch(&rx_mix);
            advanced_pq_ratchet = true;
            self.push_event(ProtocolEvent::RatchetAdvanced {
                new_epoch: self.rx_coords.active_epoch(),
            });
        }
        if let Some(tx_mix) = decrypted.advance_tx_coord_mix {
            self.tx_coords.advance_epoch(&tx_mix);
            advanced_pq_ratchet = true;
            self.push_event(ProtocolEvent::RatchetAdvanced {
                new_epoch: self.tx_coords.ratchet_epoch(),
            });
        }

        self.push_event(ProtocolEvent::MessageReconstructed {
            epoch,
            seq,
            used_indices: used_shard_indices.clone(),
            advanced_pq_ratchet,
        });

        Ok(Some(ReceivedMessage {
            plaintext: decrypted.plaintext,
            epoch: decrypted.sender_epoch,
            seq: decrypted.msg_seq,
            sent_unix_secs: decrypted.sent_unix_secs,
            used_shard_indices,
            advanced_pq_ratchet,
        }))
    }

    /// Drains accumulated secret-free telemetry events for `probe-cli` / `live-visualizer`.
    pub fn drain_events(&mut self) -> Vec<ProtocolEvent> {
        std::mem::take(&mut self.events)
    }

    fn push_event(&mut self, event: ProtocolEvent) {
        if self.events.len() >= MAX_BUFFERED_EVENTS {
            self.events.remove(0);
        }
        self.events.push(event);
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("role", &self.role())
            .field("config", &self.config)
            .field("tx_epoch", &self.tx_epoch())
            .field("rx_epoch", &self.rx_epoch())
            .field("partial_slots", &self.partial_buffers.len())
            .finish()
    }
}

fn select_winning_indices(shards: &[VerifiedShard], k: usize) -> Vec<u8> {
    let mut groups: Vec<([u8; 32], Vec<u8>)> = Vec::new();
    for s in shards {
        if let Some((_, indices)) = groups.iter_mut().find(|(d, _)| d == s.envelope_digest()) {
            if !indices.contains(&s.shard_index()) {
                indices.push(s.shard_index());
            }
        } else {
            groups.push((*s.envelope_digest(), vec![s.shard_index()]));
        }
    }
    if let Some((_, mut winner)) = groups.into_iter().find(|(_, idxs)| idxs.len() >= k) {
        winner.sort_unstable();
        winner.truncate(k);
        winner
    } else {
        Vec::new()
    }
}
