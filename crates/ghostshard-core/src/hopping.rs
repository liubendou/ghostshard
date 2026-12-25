use std::collections::{BTreeSet, VecDeque};
use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use k256::schnorr::SigningKey as Bip340SigningKey;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::erasure::ShardSealContext;
use crate::error::CoreError;
use crate::kdf::{derive_key32, derive_public32};
use crate::substrate::EphemeralWriteAuth;
use crate::types::{PeerRole, SecretBytes32, ShardCoordinate, ThresholdConfig};

/// Default lookahead probe window for skipped/lost messages without clock sync.
pub const DEFAULT_LOOKAHEAD_WINDOW: u64 = 8;

/// Maximum number of skipped out-of-order message slots retained per epoch.
pub const MAX_SKIPPED_SLOTS: usize = 32;

/// Maximum number of previous ratchet epochs kept open for late-arriving stragglers.
pub const MAX_HISTORY_EPOCHS: usize = 2;

const DOMAIN_INIT_I2R_COORD: &str = "ghostshard.v1.init.i2r.coord";
const DOMAIN_INIT_R2I_COORD: &str = "ghostshard.v1.init.r2i.coord";
const DOMAIN_ADVANCE_EPOCH: &str = "ghostshard.v1.coord.advance_epoch";
const DOMAIN_COORD_DERIVE: &str = "ghostshard.v1.coord.derive";
const DOMAIN_ED25519_SEED: &str = "ghostshard.v1.coord.ed25519_seed";
const DOMAIN_BIP340_SEED: &str = "ghostshard.v1.coord.bip340_seed";
const DOMAIN_SHARD_AEAD: &str = "ghostshard.v1.coord.shard_aead";
const DOMAIN_SUBSTRATE_SEED: &str = "ghostshard.v1.coord.substrate_seed";

/// One-time cryptographic target for a single shard slot `(ratchet_epoch, msg_seq, shard_index)`.
#[derive(Clone)]
pub struct ShardTarget {
    /// Active ratchet epoch.
    pub ratchet_epoch: u32,
    /// Monotonic per-epoch message sequence number.
    pub msg_seq: u64,
    /// Shard index (`0..n`).
    pub shard_index: u8,
    /// Ephemeral 256-bit dead-drop coordinate.
    pub coordinate: ShardCoordinate,
    /// Ephemeral one-time Ed25519 verifying key bytes (32B).
    pub ephemeral_verifying_key: [u8; 32],
    /// Ephemeral one-time BIP-340 x-only public key bytes (32B) pinning blind-relay authors.
    pub ephemeral_schnorr_xonly_key: [u8; 32],
    /// Present only on TX targets; stripped on RX targets.
    ephemeral_signing_seed: Option<SecretBytes32>,
    /// Present only on TX targets; stripped on RX targets.
    ephemeral_bip340_seed: Option<SecretBytes32>,
    /// Per-coordinate XChaCha20-Poly1305 key.
    shard_aead_key: SecretBytes32,
    /// Deterministic seed used by `substrate-adapters` to map shard index to rotating carriers.
    pub substrate_route_seed: [u8; 32],
}

impl ShardTarget {
    /// Builds the `ShardSealContext` required by `erasure::shred_envelope` / `unseal_shard`.
    pub fn to_seal_context(&self) -> ShardSealContext {
        ShardSealContext {
            coordinate: self.coordinate,
            ratchet_epoch: self.ratchet_epoch,
            msg_seq: self.msg_seq,
            shard_index: self.shard_index,
            shard_aead_key: self.shard_aead_key.clone(),
        }
    }

    /// Returns whether this target carries private signing material (TX only).
    pub const fn can_sign(&self) -> bool {
        self.ephemeral_signing_seed.is_some()
    }

    /// Creates an opaque `EphemeralWriteAuth` handle for passing to a `SubstrateAdapter`.
    pub fn to_write_auth(&self) -> Result<EphemeralWriteAuth, CoreError> {
        let ed_seed = self
            .ephemeral_signing_seed
            .as_ref()
            .ok_or(CoreError::InvalidParameters(
                "cannot create write auth from a receive-only shard target",
            ))?;
        let bip_seed = self
            .ephemeral_bip340_seed
            .as_ref()
            .ok_or(CoreError::InvalidParameters(
                "cannot create write auth from a receive-only shard target",
            ))?;
        Ok(EphemeralWriteAuth::from_seeds(
            ed_seed.clone(),
            bip_seed.clone(),
            self.ephemeral_schnorr_xonly_key,
        ))
    }

    /// Signs `message` with this coordinate's one-time Ed25519 signing key.
    pub fn sign_payload(&self, message: &[u8]) -> Result<[u8; 64], CoreError> {
        let seed = self
            .ephemeral_signing_seed
            .as_ref()
            .ok_or(CoreError::InvalidParameters(
                "cannot sign using a receive-only shard target",
            ))?;
        let signing_key = SigningKey::from_bytes(seed.as_bytes());
        let sig = signing_key.sign(message);
        Ok(sig.to_bytes())
    }

    /// Verifies an Ed25519 `signature` against this coordinate's one-time verifying key.
    pub fn verify_payload(&self, message: &[u8], signature: &[u8; 64]) -> Result<(), CoreError> {
        let verifying_key = VerifyingKey::from_bytes(&self.ephemeral_verifying_key)
            .map_err(|_| CoreError::AuthenticationFailed)?;
        let sig = Signature::from_bytes(signature);
        verifying_key
            .verify(message, &sig)
            .map_err(|_| CoreError::AuthenticationFailed)
    }
}

impl fmt::Debug for ShardTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShardTarget")
            .field("ratchet_epoch", &self.ratchet_epoch)
            .field("msg_seq", &self.msg_seq)
            .field("shard_index", &self.shard_index)
            .field("coordinate", &self.coordinate)
            .field("can_sign", &self.can_sign())
            .finish()
    }
}

/// Outgoing coordinate hopping chain (strictly monotonic per epoch, zero wall-clock reliance).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct CoordinateTxChain {
    coord_chain_key: SecretBytes32,
    ratchet_epoch: u32,
    next_seq: u64,
    #[zeroize(skip)]
    config: ThresholdConfig,
}

impl CoordinateTxChain {
    /// Initializes an outgoing coordinate chain from the pairing root secret and local role.
    pub fn from_root(
        root_secret: &SecretBytes32,
        local_role: PeerRole,
        config: ThresholdConfig,
    ) -> Self {
        let domain = match local_role {
            PeerRole::Initiator => DOMAIN_INIT_I2R_COORD,
            PeerRole::Responder => DOMAIN_INIT_R2I_COORD,
        };
        let coord_chain_key = derive_key32(domain, root_secret.as_bytes(), &[]);
        Self {
            coord_chain_key,
            ratchet_epoch: 0,
            next_seq: 0,
            config,
        }
    }

    /// Returns the current active ratchet epoch.
    pub const fn ratchet_epoch(&self) -> u32 {
        self.ratchet_epoch
    }

    /// Returns the next monotonic message sequence number in the active epoch.
    pub const fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Allocates `(epoch, seq)` and derives all `n` TX shard targets (with one-time signing keys).
    pub fn next_message_targets(&mut self) -> (u32, u64, Vec<ShardTarget>) {
        let epoch = self.ratchet_epoch;
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let targets = derive_slot_targets(
            &self.coord_chain_key,
            epoch,
            seq,
            self.config.total_n(),
            true,
        );
        (epoch, seq, targets)
    }

    /// Advances the coordinate chain to `ratchet_epoch + 1` using fresh hybrid ratchet entropy.
    pub fn advance_epoch(&mut self, ratchet_mix_secret: &SecretBytes32) {
        let next_epoch = self.ratchet_epoch.saturating_add(1);
        self.coord_chain_key = derive_key32(
            DOMAIN_ADVANCE_EPOCH,
            self.coord_chain_key.as_bytes(),
            &[&next_epoch.to_be_bytes(), ratchet_mix_secret.as_bytes()],
        );
        self.ratchet_epoch = next_epoch;
        self.next_seq = 0;
    }

    pub(crate) fn export_snapshot(&self) -> CoordinateTxSnapshot {
        CoordinateTxSnapshot {
            coord_chain_key: *self.coord_chain_key.as_bytes(),
            ratchet_epoch: self.ratchet_epoch,
            next_seq: self.next_seq,
        }
    }

    pub(crate) fn from_snapshot(snap: CoordinateTxSnapshot, config: ThresholdConfig) -> Self {
        Self {
            coord_chain_key: SecretBytes32::from_bytes(snap.coord_chain_key),
            ratchet_epoch: snap.ratchet_epoch,
            next_seq: snap.next_seq,
            config,
        }
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct CoordinateTxSnapshot {
    pub(crate) coord_chain_key: [u8; 32],
    pub(crate) ratchet_epoch: u32,
    pub(crate) next_seq: u64,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct EpochRxSnapshot {
    pub(crate) epoch: u32,
    pub(crate) coord_chain_key: [u8; 32],
    pub(crate) next_expected_seq: u64,
    #[zeroize(skip)]
    pub(crate) skipped_seqs: Vec<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct CoordinateRxSnapshot {
    pub(crate) active: EpochRxSnapshot,
    pub(crate) history: Vec<EpochRxSnapshot>,
    pub(crate) lookahead_window: u64,
}

impl fmt::Debug for CoordinateTxChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoordinateTxChain")
            .field("ratchet_epoch", &self.ratchet_epoch)
            .field("next_seq", &self.next_seq)
            .field("config", &self.config)
            .field("coord_chain_key", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct EpochRxState {
    epoch: u32,
    coord_chain_key: SecretBytes32,
    next_expected_seq: u64,
    #[zeroize(skip)]
    skipped_seqs: BTreeSet<u64>,
}

impl EpochRxState {
    fn new(epoch: u32, coord_chain_key: SecretBytes32) -> Self {
        Self {
            epoch,
            coord_chain_key,
            next_expected_seq: 0,
            skipped_seqs: BTreeSet::new(),
        }
    }

    fn is_already_delivered(&self, seq: u64) -> bool {
        seq < self.next_expected_seq && !self.skipped_seqs.contains(&seq)
    }

    fn mark_delivered(&mut self, seq: u64) -> Result<(), CoreError> {
        if self.is_already_delivered(seq) {
            return Err(CoreError::ReplayDetected {
                epoch: self.epoch,
                seq,
            });
        }
        if seq < self.next_expected_seq {
            // Was a tracked skipped hole; remove so future replays are rejected.
            self.skipped_seqs.remove(&seq);
            return Ok(());
        }

        // Record any skipped gaps between `next_expected_seq` and `seq`, bounded to MAX_SKIPPED_SLOTS.
        let gap_start = if seq.saturating_sub(self.next_expected_seq) > MAX_SKIPPED_SLOTS as u64 {
            seq.saturating_sub(MAX_SKIPPED_SLOTS as u64)
        } else {
            self.next_expected_seq
        };
        for missing in gap_start..seq {
            self.skipped_seqs.insert(missing);
        }
        while self.skipped_seqs.len() > MAX_SKIPPED_SLOTS {
            let _ = self.skipped_seqs.pop_first();
        }
        self.next_expected_seq = seq.saturating_add(1);
        Ok(())
    }
}

/// Incoming coordinate hopping tracker supporting lookahead, out-of-order recovery, and replay rejection.
#[derive(Clone)]
pub struct CoordinateRxTracker {
    active: EpochRxState,
    history: VecDeque<EpochRxState>,
    config: ThresholdConfig,
    lookahead_window: u64,
}

impl CoordinateRxTracker {
    /// Initializes an incoming coordinate tracker for messages arriving from `local_role.opposite()`.
    pub fn from_root(
        root_secret: &SecretBytes32,
        local_role: PeerRole,
        config: ThresholdConfig,
        lookahead_window: u64,
    ) -> Self {
        let sender_role = local_role.opposite();
        let domain = match sender_role {
            PeerRole::Initiator => DOMAIN_INIT_I2R_COORD,
            PeerRole::Responder => DOMAIN_INIT_R2I_COORD,
        };
        let coord_chain_key = derive_key32(domain, root_secret.as_bytes(), &[]);
        Self {
            active: EpochRxState::new(0, coord_chain_key),
            history: VecDeque::with_capacity(MAX_HISTORY_EPOCHS),
            config,
            lookahead_window: lookahead_window.max(1),
        }
    }

    /// Returns the active ratchet epoch.
    pub const fn active_epoch(&self) -> u32 {
        self.active.epoch
    }

    /// Returns the next expected message sequence number in the active epoch.
    pub const fn next_expected_seq(&self) -> u64 {
        self.active.next_expected_seq
    }

    pub(crate) fn export_snapshot(&self) -> CoordinateRxSnapshot {
        let to_snap = |s: &EpochRxState| EpochRxSnapshot {
            epoch: s.epoch,
            coord_chain_key: *s.coord_chain_key.as_bytes(),
            next_expected_seq: s.next_expected_seq,
            skipped_seqs: s.skipped_seqs.iter().copied().collect(),
        };
        CoordinateRxSnapshot {
            active: to_snap(&self.active),
            history: self.history.iter().map(to_snap).collect(),
            lookahead_window: self.lookahead_window,
        }
    }

    pub(crate) fn from_snapshot(snap: CoordinateRxSnapshot, config: ThresholdConfig) -> Self {
        let from_snap = |s: EpochRxSnapshot| EpochRxState {
            epoch: s.epoch,
            coord_chain_key: SecretBytes32::from_bytes(s.coord_chain_key),
            next_expected_seq: s.next_expected_seq,
            skipped_seqs: s.skipped_seqs.iter().copied().collect(),
        };
        let mut history = VecDeque::with_capacity(MAX_HISTORY_EPOCHS);
        for old in snap.history.into_iter().take(MAX_HISTORY_EPOCHS) {
            history.push_back(from_snap(old));
        }
        Self {
            active: from_snap(snap.active),
            history,
            config,
            lookahead_window: snap.lookahead_window.max(1),
        }
    }

    /// Returns `(epoch, seq)` slots that the receiver should probe across substrates.
    ///
    /// Places the active epoch's immediate `next_expected_seq` first so normal in-order chat hits
    /// Stage-1 early termination in a single probe even if older skipped holes remain open.
    pub fn active_probe_slots(&self) -> Vec<(u32, u64)> {
        let mut slots = Vec::new();
        for offset in 0..self.lookahead_window {
            slots.push((
                self.active.epoch,
                self.active.next_expected_seq.saturating_add(offset),
            ));
        }
        for &seq in &self.active.skipped_seqs {
            slots.push((self.active.epoch, seq));
        }
        for old in &self.history {
            for offset in 0..4u64 {
                slots.push((old.epoch, old.next_expected_seq.saturating_add(offset)));
            }
            for &seq in &old.skipped_seqs {
                slots.push((old.epoch, seq));
            }
        }
        slots
    }

    /// Returns true if `(epoch, seq)` was already delivered or falls in an expired epoch.
    pub fn is_delivered(&self, epoch: u32, seq: u64) -> bool {
        if let Some(state) = self.find_epoch(epoch) {
            state.is_already_delivered(seq)
        } else {
            epoch < self.active.epoch
        }
    }

    /// Derives all `n` RX-only shard targets (private signing seeds stripped) for a tracked slot.
    pub fn targets_for_slot(&self, epoch: u32, seq: u64) -> Option<Vec<ShardTarget>> {
        let state = self.find_epoch(epoch)?;
        Some(derive_slot_targets(
            &state.coord_chain_key,
            epoch,
            seq,
            self.config.total_n(),
            false,
        ))
    }

    /// Derives ONLY the `ShardSealContext` for one `(epoch, seq, shard_index)` without computing
    /// Ed25519 or secp256k1 elliptic-curve keys (fast path for candidate shard authentication).
    pub fn seal_context_for_shard(
        &self,
        epoch: u32,
        seq: u64,
        shard_index: u8,
    ) -> Option<ShardSealContext> {
        if shard_index >= self.config.total_n() {
            return None;
        }
        let state = self.find_epoch(epoch)?;
        let epoch_be = epoch.to_be_bytes();
        let seq_be = seq.to_be_bytes();
        let idx_slice = [shard_index];
        let ctx: [&[u8]; 3] = [&epoch_be, &seq_be, &idx_slice];
        let ikm = state.coord_chain_key.as_bytes();
        let coordinate =
            ShardCoordinate::from_bytes(derive_public32(DOMAIN_COORD_DERIVE, ikm, &ctx));
        let shard_aead_key = derive_key32(DOMAIN_SHARD_AEAD, ikm, &ctx);
        Some(ShardSealContext {
            coordinate,
            ratchet_epoch: epoch,
            msg_seq: seq,
            shard_index,
            shard_aead_key,
        })
    }

    /// Marks `(epoch, seq)` as delivered, rejecting replays and recording skipped holes.
    pub fn mark_delivered(&mut self, epoch: u32, seq: u64) -> Result<(), CoreError> {
        if let Some(state) = self.find_epoch_mut(epoch) {
            state.mark_delivered(seq)
        } else if epoch < self.active.epoch {
            Err(CoreError::ReplayDetected { epoch, seq })
        } else {
            Err(CoreError::InvalidParameters(
                "cannot deliver message for future unknown ratchet epoch",
            ))
        }
    }

    /// Advances to a new ratchet epoch while retaining up to `MAX_HISTORY_EPOCHS` previous epochs.
    pub fn advance_epoch(&mut self, ratchet_mix_secret: &SecretBytes32) {
        let next_epoch = self.active.epoch.saturating_add(1);
        let next_key = derive_key32(
            DOMAIN_ADVANCE_EPOCH,
            self.active.coord_chain_key.as_bytes(),
            &[&next_epoch.to_be_bytes(), ratchet_mix_secret.as_bytes()],
        );
        let prev = std::mem::replace(&mut self.active, EpochRxState::new(next_epoch, next_key));
        if self.history.len() == MAX_HISTORY_EPOCHS {
            let _ = self.history.pop_front();
        }
        self.history.push_back(prev);
    }

    fn find_epoch(&self, epoch: u32) -> Option<&EpochRxState> {
        if self.active.epoch == epoch {
            return Some(&self.active);
        }
        self.history.iter().find(|s| s.epoch == epoch)
    }

    fn find_epoch_mut(&mut self, epoch: u32) -> Option<&mut EpochRxState> {
        if self.active.epoch == epoch {
            return Some(&mut self.active);
        }
        self.history.iter_mut().find(|s| s.epoch == epoch)
    }
}

impl fmt::Debug for CoordinateRxTracker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoordinateRxTracker")
            .field("active_epoch", &self.active.epoch)
            .field("next_expected_seq", &self.active.next_expected_seq)
            .field("history_epochs", &self.history.len())
            .field("lookahead_window", &self.lookahead_window)
            .finish()
    }
}

fn derive_bip340_ephemeral(ikm: &[u8], ctx: &[&[u8]; 3]) -> (SecretBytes32, [u8; 32]) {
    for counter in 0u32..256 {
        let ctr = counter.to_be_bytes();
        let seed = derive_key32(DOMAIN_BIP340_SEED, ikm, &[ctx[0], ctx[1], ctx[2], &ctr]);
        if let Ok(sk) = Bip340SigningKey::from_slice(seed.as_bytes()) {
            let mut xonly = [0u8; 32];
            xonly.copy_from_slice(&sk.verifying_key().to_bytes());
            return (seed, xonly);
        }
    }
    // Statistically unreachable (probability < 2^-32768); fallback to valid scalar 1.
    let mut fallback = [0u8; 32];
    fallback[31] = 1;
    let seed = SecretBytes32::from_bytes(fallback);
    let xonly = Bip340SigningKey::from_slice(&fallback)
        .map(|sk| {
            let mut out = [0u8; 32];
            out.copy_from_slice(&sk.verifying_key().to_bytes());
            out
        })
        .unwrap_or([0u8; 32]);
    (seed, xonly)
}

fn derive_slot_targets(
    coord_chain_key: &SecretBytes32,
    epoch: u32,
    seq: u64,
    total_n: u8,
    include_signing_seed: bool,
) -> Vec<ShardTarget> {
    let epoch_be = epoch.to_be_bytes();
    let seq_be = seq.to_be_bytes();
    let ikm = coord_chain_key.as_bytes();

    (0..total_n)
        .map(|shard_index| {
            let idx_slice = [shard_index];
            let ctx: [&[u8]; 3] = [&epoch_be, &seq_be, &idx_slice];

            let coordinate =
                ShardCoordinate::from_bytes(derive_public32(DOMAIN_COORD_DERIVE, ikm, &ctx));
            let signing_seed = derive_key32(DOMAIN_ED25519_SEED, ikm, &ctx);
            let verifying_key = SigningKey::from_bytes(signing_seed.as_bytes())
                .verifying_key()
                .to_bytes();
            let (bip340_seed, bip340_xonly) = derive_bip340_ephemeral(ikm, &ctx);
            let shard_aead_key = derive_key32(DOMAIN_SHARD_AEAD, ikm, &ctx);
            let substrate_route_seed = derive_public32(DOMAIN_SUBSTRATE_SEED, ikm, &ctx);

            ShardTarget {
                ratchet_epoch: epoch,
                msg_seq: seq,
                shard_index,
                coordinate,
                ephemeral_verifying_key: verifying_key,
                ephemeral_schnorr_xonly_key: bip340_xonly,
                ephemeral_signing_seed: include_signing_seed.then_some(signing_seed),
                ephemeral_bip340_seed: include_signing_seed.then_some(bip340_seed),
                shard_aead_key,
                substrate_route_seed,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tx_and_rx_derive_matching_coordinates_with_directional_isolation() {
        let root = SecretBytes32::from_bytes([0x55; 32]);
        let cfg = ThresholdConfig::default();

        let mut alice_tx = CoordinateTxChain::from_root(&root, PeerRole::Initiator, cfg);
        let bob_rx = CoordinateRxTracker::from_root(
            &root,
            PeerRole::Responder,
            cfg,
            DEFAULT_LOOKAHEAD_WINDOW,
        );
        let mut bob_tx = CoordinateTxChain::from_root(&root, PeerRole::Responder, cfg);

        let (a_epoch, a_seq, a_targets) = alice_tx.next_message_targets();
        let (b_epoch, b_seq, b_targets) = bob_tx.next_message_targets();
        assert_eq!((a_epoch, a_seq), (0, 0));
        assert_eq!((b_epoch, b_seq), (0, 0));
        assert_eq!(a_targets.len(), 9);

        let bob_expected = bob_rx.targets_for_slot(0, 0).unwrap();
        assert_eq!(bob_expected.len(), 9);

        for i in 0..9 {
            assert_eq!(a_targets[i].coordinate, bob_expected[i].coordinate);
            assert_eq!(
                a_targets[i].ephemeral_verifying_key,
                bob_expected[i].ephemeral_verifying_key
            );
            assert_eq!(
                a_targets[i].substrate_route_seed,
                bob_expected[i].substrate_route_seed
            );
            assert!(a_targets[i].can_sign());
            assert!(!bob_expected[i].can_sign());

            let sig = a_targets[i].sign_payload(b"shard-write").unwrap();
            assert!(bob_expected[i].verify_payload(b"shard-write", &sig).is_ok());
            assert!(bob_expected[i].verify_payload(b"tampered", &sig).is_err());

            assert_ne!(a_targets[i].coordinate, b_targets[i].coordinate);
            assert_ne!(
                a_targets[i].ephemeral_verifying_key,
                b_targets[i].ephemeral_verifying_key
            );
        }
    }

    #[test]
    fn sliding_window_handles_7_lost_messages_late_arrival_and_rejects_replays() {
        let root = SecretBytes32::from_bytes([0xA1; 32]);
        let cfg = ThresholdConfig::default();
        let mut rx = CoordinateRxTracker::from_root(
            &root,
            PeerRole::Responder,
            cfg,
            DEFAULT_LOOKAHEAD_WINDOW,
        );

        let initial_slots = rx.active_probe_slots();
        assert!(initial_slots.contains(&(0, 0)));
        assert!(initial_slots.contains(&(0, 7)));

        // Messages 0..=6 lost! Message 7 arrives first.
        rx.mark_delivered(0, 7).unwrap();

        assert_eq!(
            rx.mark_delivered(0, 7),
            Err(CoreError::ReplayDetected { epoch: 0, seq: 7 })
        );

        assert!(rx.active_probe_slots().contains(&(0, 3)));
        rx.mark_delivered(0, 3).unwrap();
        assert_eq!(
            rx.mark_delivered(0, 3),
            Err(CoreError::ReplayDetected { epoch: 0, seq: 3 })
        );
    }

    #[test]
    fn advancing_epoch_rotates_all_coordinates_while_keeping_prior_epoch_readable() {
        let root = SecretBytes32::from_bytes([0x33; 32]);
        let cfg = ThresholdConfig::default();
        let mut tx = CoordinateTxChain::from_root(&root, PeerRole::Initiator, cfg);
        let mut rx = CoordinateRxTracker::from_root(
            &root,
            PeerRole::Responder,
            cfg,
            DEFAULT_LOOKAHEAD_WINDOW,
        );

        let (_, _, epoch0_targets) = tx.next_message_targets();
        let mix = SecretBytes32::from_bytes([0x99; 32]);
        tx.advance_epoch(&mix);
        rx.advance_epoch(&mix);

        assert_eq!(tx.ratchet_epoch(), 1);
        assert_eq!(rx.active_epoch(), 1);

        let (ep1, seq1, epoch1_targets) = tx.next_message_targets();
        assert_eq!((ep1, seq1), (1, 0));
        assert_ne!(epoch0_targets[0].coordinate, epoch1_targets[0].coordinate);

        let rx_ep1 = rx.targets_for_slot(1, 0).unwrap();
        assert_eq!(rx_ep1[0].coordinate, epoch1_targets[0].coordinate);
        let rx_ep0 = rx.targets_for_slot(0, 0).unwrap();
        assert_eq!(rx_ep0[0].coordinate, epoch0_targets[0].coordinate);
    }
}
