use std::collections::{BTreeMap, VecDeque};
use std::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::erasure::{self, ShardSealContext, VerifiedShard};
use crate::error::CoreError;
use crate::hopping::{
    CoordinateRxSnapshot, CoordinateRxTracker, CoordinateTxChain, CoordinateTxSnapshot,
    DEFAULT_LOOKAHEAD_WINDOW,
};
use crate::pairing::{CompactPairingInvite, PairingInvite};
use crate::ratchet::{HybridRatchet, HybridRatchetSnapshot};
use crate::substrate::{EphemeralWriteAuth, GetShardRequest, PutShardRequest};
use crate::types::{
    PeerRole, ProtocolEvent, RawShardBlob, SHARD_WIRE_BYTES, SecretBytes32, ShardCoordinate,
    ShardRejectReason, ThresholdConfig,
};

const MAX_PARTIAL_BUFFERS: usize = 48;
const MAX_BUFFERED_EVENTS: usize = 1024;
const STATE_MAGIC: &[u8; 8] = b"GSSTATE2";
const STATE_FORMAT_VERSION: u8 = 2;
const STATE_RAWKEY_MAGIC: &[u8; 8] = b"GSRAWK01";
const OUTBOX_SEAL_MAGIC: &[u8; 8] = b"GSOUTBX1";
/// OWASP 2025 minimum memory-hard Argon2id parameters: 19 MiB RAM, 2 iterations, 1 lane.
const STATE_ARGON2_M_KIB: u32 = 19 * 1024;
const STATE_ARGON2_T_COST: u32 = 2;
const STATE_ARGON2_P_COST: u32 = 1;
const STATE_HEADER_BYTES: usize = 8 + 1 + 4 + 4 + 4 + 32 + 24; // magic + ver + m + t + p + salt + nonce = 77B

/// Sanitized, secret-free status snapshot of a [`Session`] safe for CLI inspection and UI display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    /// Local pairing role (`Initiator` or `Responder`).
    pub role: PeerRole,
    /// Active `(k, n)` threshold configuration.
    pub threshold_k: u8,
    /// Total shards `n` per message.
    pub total_n: u8,
    /// Current outgoing ratchet epoch.
    pub tx_epoch: u32,
    /// Next outgoing message sequence number inside `tx_epoch`.
    pub tx_next_seq: u64,
    /// Current incoming ratchet epoch.
    pub rx_epoch: u32,
    /// Next expected incoming message sequence inside `rx_epoch`.
    pub rx_next_expected_seq: u64,
    /// Number of active sliding-window slots currently probed.
    pub active_probe_slots: usize,
    /// Number of partially accumulated message buffers waiting for `k` shards.
    pub pending_partial_slots: usize,
    /// Non-secret 30-digit (`6 x 5`) safety number shared identically by both peers for MITM check.
    #[serde(default)]
    pub safety_fingerprint: String,
}

#[derive(Serialize, Deserialize)]
struct SessionSnapshot {
    config: ThresholdConfig,
    ratchet: HybridRatchetSnapshot,
    tx_coords: CoordinateTxSnapshot,
    rx_coords: CoordinateRxSnapshot,
    #[serde(default)]
    safety_fingerprint: String,
}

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

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct OutboxShardSnapshot {
    #[zeroize(skip)]
    shard_index: u8,
    #[zeroize(skip)]
    coordinate: [u8; 32],
    #[zeroize(skip)]
    ratchet_epoch: u32,
    #[zeroize(skip)]
    msg_seq: u64,
    #[zeroize(skip)]
    substrate_route_seed: [u8; 32],
    blob: Vec<u8>,
    ed25519_seed: [u8; 32],
    bip340_seed: [u8; 32],
    #[zeroize(skip)]
    bip340_xonly: [u8; 32],
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct OutboxMessageSnapshot {
    #[zeroize(skip)]
    epoch: u32,
    #[zeroize(skip)]
    seq: u64,
    #[zeroize(skip)]
    carried_pq_ratchet: bool,
    shards: Vec<OutboxShardSnapshot>,
}

impl OutboundMessage {
    /// Encrypts this already-sealed [`OutboundMessage`] under a 256-bit vault key so offline
    /// outbox retries can re-dispatch the exact same shards idempotently without ever rolling
    /// back [`Session`] or re-sealing `(epoch, seq)` with a conflicting `envelope_digest`.
    pub fn seal_for_outbox(&self, key: &SecretBytes32) -> Result<Vec<u8>, CoreError> {
        let snap = OutboxMessageSnapshot {
            epoch: self.epoch,
            seq: self.seq,
            carried_pq_ratchet: self.carried_pq_ratchet,
            shards: self
                .shards
                .iter()
                .map(|s| {
                    let (ed25519_seed, bip340_seed, bip340_xonly) =
                        s.put_request.write_auth.export_seeds();
                    OutboxShardSnapshot {
                        shard_index: s.shard_index,
                        coordinate: *s.put_request.coordinate.as_bytes(),
                        ratchet_epoch: s.put_request.ratchet_epoch,
                        msg_seq: s.put_request.msg_seq,
                        substrate_route_seed: s.put_request.substrate_route_seed,
                        blob: s.put_request.blob.as_bytes().to_vec(),
                        ed25519_seed,
                        bip340_seed,
                        bip340_xonly,
                    }
                })
                .collect(),
        };
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&snap)
                .map_err(|_| CoreError::CryptoFailure("outbox snapshot serialization failed"))?,
        );
        seal_with_raw_key(OUTBOX_SEAL_MAGIC, key, &plaintext)
    }

    /// Authenticates and restores a previously sealed [`OutboundMessage`] for idempotent retry.
    pub fn open_from_outbox(sealed: &[u8], key: &SecretBytes32) -> Result<Self, CoreError> {
        let plaintext = open_with_raw_key(OUTBOX_SEAL_MAGIC, key, sealed)?;
        let snap: OutboxMessageSnapshot =
            serde_json::from_slice(&plaintext).map_err(|_| CoreError::AuthenticationFailed)?;
        drop(plaintext);

        let mut shards = Vec::with_capacity(snap.shards.len());
        for s in &snap.shards {
            let blob = RawShardBlob::new(s.blob.clone())?;
            let write_auth = EphemeralWriteAuth::from_seeds(
                SecretBytes32::from_bytes(s.ed25519_seed),
                SecretBytes32::from_bytes(s.bip340_seed),
                s.bip340_xonly,
            );
            shards.push(OutboundShard {
                shard_index: s.shard_index,
                put_request: PutShardRequest {
                    coordinate: ShardCoordinate::from_bytes(s.coordinate),
                    ratchet_epoch: s.ratchet_epoch,
                    msg_seq: s.msg_seq,
                    shard_index: s.shard_index,
                    substrate_route_seed: s.substrate_route_seed,
                    blob,
                    write_auth,
                },
            });
        }
        Ok(Self {
            epoch: snap.epoch,
            seq: snap.seq,
            carried_pq_ratchet: snap.carried_pq_ratchet,
            shards,
        })
    }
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
    safety_fingerprint: String,
    partial_buffers: BTreeMap<(u32, u64), Vec<VerifiedShard>>,
    events: VecDeque<ProtocolEvent>,
}

impl Session {
    /// Creates a new `Initiator` session together with a serializable out-of-band `PairingInvite`.
    ///
    /// Call `invite.to_compact()` to produce a 97-byte QR-friendly `gs2:` invite interoperable
    /// with [`Self::from_compact_invite`].
    pub fn new_initiator(config: ThresholdConfig) -> Result<(Self, PairingInvite), CoreError> {
        let (ratchet, invite) = HybridRatchet::new_initiator(config)?;
        let tx_coords =
            CoordinateTxChain::from_root(&invite.root_secret, PeerRole::Initiator, config);
        let rx_coords = CoordinateRxTracker::from_root(
            &invite.root_secret,
            PeerRole::Initiator,
            config,
            DEFAULT_LOOKAHEAD_WINDOW,
        );
        let safety_fingerprint = invite.safety_fingerprint();
        Ok((
            Self {
                config,
                ratchet,
                tx_coords,
                rx_coords,
                safety_fingerprint,
                partial_buffers: BTreeMap::new(),
                events: VecDeque::new(),
            },
            invite,
        ))
    }

    /// Creates the matching `Responder` session from a full `PairingInvite` (`gs1:`).
    pub fn from_invite(invite: &PairingInvite, config: ThresholdConfig) -> Result<Self, CoreError> {
        let ratchet = HybridRatchet::from_invite(invite, config)?;
        let tx_coords =
            CoordinateTxChain::from_root(&invite.root_secret, PeerRole::Responder, config);
        let rx_coords = CoordinateRxTracker::from_root(
            &invite.root_secret,
            PeerRole::Responder,
            config,
            DEFAULT_LOOKAHEAD_WINDOW,
        );
        Ok(Self {
            config,
            ratchet,
            tx_coords,
            rx_coords,
            safety_fingerprint: invite.safety_fingerprint(),
            partial_buffers: BTreeMap::new(),
            events: VecDeque::new(),
        })
    }

    /// Creates the matching `Responder` session from a 97-byte `CompactPairingInvite` (`gs2:`).
    pub fn from_compact_invite(
        invite: &CompactPairingInvite,
        config: ThresholdConfig,
    ) -> Result<Self, CoreError> {
        let ratchet = HybridRatchet::from_compact_invite(invite, config)?;
        let tx_coords =
            CoordinateTxChain::from_root(&invite.root_secret, PeerRole::Responder, config);
        let rx_coords = CoordinateRxTracker::from_root(
            &invite.root_secret,
            PeerRole::Responder,
            config,
            DEFAULT_LOOKAHEAD_WINDOW,
        );
        Ok(Self {
            config,
            ratchet,
            tx_coords,
            rx_coords,
            safety_fingerprint: invite.safety_fingerprint(),
            partial_buffers: BTreeMap::new(),
            events: VecDeque::new(),
        })
    }

    /// Returns the non-secret 30-digit (`6 x 5`) safety number shared identically by both peers.
    pub fn safety_fingerprint(&self) -> &str {
        &self.safety_fingerprint
    }

    /// Produces an exact in-memory clone of the cryptographic session state without running
    /// Argon2id passphrase stretching (useful for isolated read-only verification sandboxes).
    pub fn clone_in_memory(&self) -> Result<Self, CoreError> {
        let ratchet_snap = self.ratchet.export_snapshot();
        let ratchet = HybridRatchet::from_snapshot(&ratchet_snap, self.config)?;
        let tx_coords =
            CoordinateTxChain::from_snapshot(self.tx_coords.export_snapshot(), self.config);
        let rx_coords =
            CoordinateRxTracker::from_snapshot(self.rx_coords.export_snapshot(), self.config);
        Ok(Self {
            config: self.config,
            ratchet,
            tx_coords,
            rx_coords,
            safety_fingerprint: self.safety_fingerprint.clone(),
            partial_buffers: BTreeMap::new(),
            events: VecDeque::new(),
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
                    ephemeral_schnorr_xonly_key: t.ephemeral_schnorr_xonly_key,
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

        let Some(seal_ctx) = self
            .rx_coords
            .seal_context_for_shard(epoch, seq, shard_index)
        else {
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

        let coord_label = seal_ctx.coordinate.short_label();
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
        self.events.drain(..).collect()
    }

    /// Returns a sanitized, secret-free summary of the current session state.
    pub fn summary(&self) -> SessionSummary {
        SessionSummary {
            role: self.role(),
            threshold_k: self.config.threshold_k(),
            total_n: self.config.total_n(),
            tx_epoch: self.tx_epoch(),
            tx_next_seq: self.tx_coords.next_seq(),
            rx_epoch: self.rx_epoch(),
            rx_next_expected_seq: self.rx_coords.next_expected_seq(),
            active_probe_slots: self.rx_coords.active_probe_slots().len(),
            pending_partial_slots: self.partial_buffers.len(),
            safety_fingerprint: self.safety_fingerprint.clone(),
        }
    }

    /// Exports the full session ratchet & coordinate state encrypted at rest with `passphrase`.
    ///
    /// Uses memory-hard Argon2id (19 MiB RAM, 2 iterations, 1 lane) over a fresh 32-byte CSPRNG
    /// salt and `XChaCha20-Poly1305` authenticated encryption so state files resist offline
    /// GPU brute-forcing across 24h+ overnight persistence.
    pub fn export_sealed_state(&self, passphrase: &[u8]) -> Result<Vec<u8>, CoreError> {
        let snapshot = SessionSnapshot {
            config: self.config,
            ratchet: self.ratchet.export_snapshot(),
            tx_coords: self.tx_coords.export_snapshot(),
            rx_coords: self.rx_coords.export_snapshot(),
            safety_fingerprint: self.safety_fingerprint.clone(),
        };
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&snapshot)
                .map_err(|_| CoreError::CryptoFailure("session snapshot serialization failed"))?,
        );

        let mut salt = [0u8; 32];
        let mut nonce_bytes = [0u8; 24];
        getrandom::fill(&mut salt)
            .map_err(|_| CoreError::CryptoFailure("os csprng unavailable for state salt"))?;
        getrandom::fill(&mut nonce_bytes)
            .map_err(|_| CoreError::CryptoFailure("os csprng unavailable for state nonce"))?;

        let key = derive_state_key_argon2id(
            passphrase,
            &salt,
            STATE_ARGON2_M_KIB,
            STATE_ARGON2_T_COST,
            STATE_ARGON2_P_COST,
        )?;
        let mut header = Vec::with_capacity(STATE_HEADER_BYTES);
        header.extend_from_slice(STATE_MAGIC);
        header.push(STATE_FORMAT_VERSION);
        header.extend_from_slice(&STATE_ARGON2_M_KIB.to_be_bytes());
        header.extend_from_slice(&STATE_ARGON2_T_COST.to_be_bytes());
        header.extend_from_slice(&STATE_ARGON2_P_COST.to_be_bytes());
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
            .map_err(|_| CoreError::CryptoFailure("state seal encryption failed"))?;
        drop(plaintext);

        let mut out = Vec::with_capacity(header.len() + ciphertext.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Authenticates and restores a [`Session`] previously exported by [`Self::export_sealed_state`].
    pub fn import_sealed_state(sealed: &[u8], passphrase: &[u8]) -> Result<Self, CoreError> {
        if sealed.len() <= STATE_HEADER_BYTES + 16 {
            return Err(CoreError::AuthenticationFailed);
        }
        let (header, ciphertext) = sealed.split_at(STATE_HEADER_BYTES);
        if &header[0..8] != STATE_MAGIC || header[8] != STATE_FORMAT_VERSION {
            return Err(CoreError::AuthenticationFailed);
        }
        let m_kib = u32::from_be_bytes([header[9], header[10], header[11], header[12]]);
        let t_cost = u32::from_be_bytes([header[13], header[14], header[15], header[16]]);
        let p_cost = u32::from_be_bytes([header[17], header[18], header[19], header[20]]);
        // Enforce strict resource ceilings against untrusted state file OOM/CPU DoS.
        if !(4_096..=262_144).contains(&m_kib)
            || !(1..=16).contains(&t_cost)
            || !(1..=8).contains(&p_cost)
        {
            return Err(CoreError::AuthenticationFailed);
        }
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&header[21..53]);
        let mut nonce_bytes = [0u8; 24];
        nonce_bytes.copy_from_slice(&header[53..77]);

        let key = derive_state_key_argon2id(passphrase, &salt, m_kib, t_cost, p_cost)?;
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
                .map_err(|_| CoreError::AuthenticationFailed)?,
        );

        let snapshot: SessionSnapshot =
            serde_json::from_slice(&plaintext).map_err(|_| CoreError::AuthenticationFailed)?;
        drop(plaintext);

        let ratchet = HybridRatchet::from_snapshot(&snapshot.ratchet, snapshot.config)?;
        let tx_coords = CoordinateTxChain::from_snapshot(snapshot.tx_coords, snapshot.config);
        let rx_coords = CoordinateRxTracker::from_snapshot(snapshot.rx_coords, snapshot.config);
        Ok(Self {
            config: snapshot.config,
            ratchet,
            tx_coords,
            rx_coords,
            safety_fingerprint: snapshot.safety_fingerprint,
            partial_buffers: BTreeMap::new(),
            events: VecDeque::new(),
        })
    }

    /// Exports the full session state encrypted directly with a high-entropy 256-bit key
    /// (`XChaCha20-Poly1305` with fresh 24B CSPRNG nonce, skipping inner Argon2id).
    ///
    /// Intended for multi-contact encrypted vaults whose outer container already performs
    /// memory-hard Argon2id key derivation once on unlock.
    pub fn export_sealed_state_with_key(&self, key: &SecretBytes32) -> Result<Vec<u8>, CoreError> {
        let snapshot = SessionSnapshot {
            config: self.config,
            ratchet: self.ratchet.export_snapshot(),
            tx_coords: self.tx_coords.export_snapshot(),
            rx_coords: self.rx_coords.export_snapshot(),
            safety_fingerprint: self.safety_fingerprint.clone(),
        };
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&snapshot)
                .map_err(|_| CoreError::CryptoFailure("session snapshot serialization failed"))?,
        );
        seal_with_raw_key(STATE_RAWKEY_MAGIC, key, &plaintext)
    }

    /// Authenticates and restores a [`Session`] sealed with [`Self::export_sealed_state_with_key`].
    pub fn import_sealed_state_with_key(
        sealed: &[u8],
        key: &SecretBytes32,
    ) -> Result<Self, CoreError> {
        let plaintext = open_with_raw_key(STATE_RAWKEY_MAGIC, key, sealed)?;
        let snapshot: SessionSnapshot =
            serde_json::from_slice(&plaintext).map_err(|_| CoreError::AuthenticationFailed)?;
        drop(plaintext);
        let ratchet = HybridRatchet::from_snapshot(&snapshot.ratchet, snapshot.config)?;
        let tx_coords = CoordinateTxChain::from_snapshot(snapshot.tx_coords, snapshot.config);
        let rx_coords = CoordinateRxTracker::from_snapshot(snapshot.rx_coords, snapshot.config);
        Ok(Self {
            config: snapshot.config,
            ratchet,
            tx_coords,
            rx_coords,
            safety_fingerprint: snapshot.safety_fingerprint,
            partial_buffers: BTreeMap::new(),
            events: VecDeque::new(),
        })
    }

    fn push_event(&mut self, event: ProtocolEvent) {
        if self.events.len() >= MAX_BUFFERED_EVENTS {
            let _ = self.events.pop_front();
        }
        self.events.push_back(event);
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

fn seal_with_raw_key(
    magic: &[u8; 8],
    key: &SecretBytes32,
    plaintext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let mut nonce_bytes = [0u8; 24];
    getrandom::fill(&mut nonce_bytes)
        .map_err(|_| CoreError::CryptoFailure("os csprng unavailable for raw-key nonce"))?;
    let mut header = [0u8; 32];
    header[0..8].copy_from_slice(magic);
    header[8..32].copy_from_slice(&nonce_bytes);
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &header,
            },
        )
        .map_err(|_| CoreError::CryptoFailure("raw-key aead encryption failed"))?;
    let mut out = Vec::with_capacity(header.len() + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn open_with_raw_key(
    magic: &[u8; 8],
    key: &SecretBytes32,
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if sealed.len() <= 32 + 16 {
        return Err(CoreError::AuthenticationFailed);
    }
    let (header, ciphertext) = sealed.split_at(32);
    if &header[0..8] != magic {
        return Err(CoreError::AuthenticationFailed);
    }
    let mut nonce_bytes = [0u8; 24];
    nonce_bytes.copy_from_slice(&header[8..32]);
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let plain = cipher
        .decrypt(
            &XNonce::from(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: header,
            },
        )
        .map_err(|_| CoreError::AuthenticationFailed)?;
    Ok(Zeroizing::new(plain))
}

fn derive_state_key_argon2id(
    passphrase: &[u8],
    salt: &[u8; 32],
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<SecretBytes32, CoreError> {
    let params = Params::new(m_kib, t_cost, p_cost, Some(32))
        .map_err(|_| CoreError::CryptoFailure("invalid argon2id parameters"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, out.as_mut())
        .map_err(|_| CoreError::CryptoFailure("argon2id key derivation failed"))?;
    Ok(SecretBytes32::from_bytes(*out))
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
