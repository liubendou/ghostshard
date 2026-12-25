use std::collections::{BTreeMap, VecDeque};
use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ml_kem::array::Array;
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport};
use ml_kem::{Ciphertext, DecapsulationKey, EncapsulationKey, MlKem768, Seed};
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CoreError;
use crate::hopping::{MAX_HISTORY_EPOCHS, MAX_SKIPPED_SLOTS};
use crate::kdf::derive_key32;
use crate::types::{PROTOCOL_VERSION, PeerRole, SecretBytes32, ThresholdConfig};

/// Fixed inner header length inside every decrypted envelope body.
pub const ENVELOPE_HEADER_BYTES: usize = 66;

/// Outer nonce (24B) + Poly1305 tag (16B) framing every fixed-size encrypted envelope.
pub const ENVELOPE_AEAD_OVERHEAD_BYTES: usize = 40;

/// FIPS 203 ML-KEM-768 ciphertext byte length.
pub const MLKEM768_CT_BYTES: usize = 1088;

/// FIPS 203 ML-KEM-768 encapsulation key byte length.
pub const MLKEM768_EK_BYTES: usize = 1184;

/// Serialized `PairingInvite` exact byte length: version(1) + root(32) + x25519_pk(32) + mlkem_ek(1184).
pub const PAIRING_INVITE_BYTES: usize = 1 + 32 + 32 + MLKEM768_EK_BYTES; // 1249

const FLAG_NONE: u8 = 0x00;
const FLAG_KEM_CIPHERTEXT: u8 = 0x01;
const FLAG_ADVERTISE_EK: u8 = 0x02;

const DOMAIN_INIT_I2R_CONTENT: &str = "ghostshard.v1.init.i2r.content";
const DOMAIN_INIT_R2I_CONTENT: &str = "ghostshard.v1.init.r2i.content";
const DOMAIN_EPOCH_CHAIN_INIT: &str = "ghostshard.v1.epoch.chain_init";
const DOMAIN_EPOCH_NEXT_SEED: &str = "ghostshard.v1.epoch.next_seed";
const DOMAIN_RATCHET_HYBRID_MIX: &str = "ghostshard.v1.ratchet.hybrid_mix";
const DOMAIN_CONTENT_ADVANCE: &str = "ghostshard.v1.content.advance_epoch";
const DOMAIN_MSG_KEY: &str = "ghostshard.v1.msg.key";
const DOMAIN_MSG_NEXT_CHAIN: &str = "ghostshard.v1.msg.next_chain";
const ENVELOPE_AAD_PREFIX: &[u8] = b"ghostshard.v1.env";

/// Out-of-band pairing invite created by the `Initiator` and imported by the `Responder`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PairingInvite {
    /// 256-bit pre-shared root entropy (post-quantum symmetric bootstrap).
    pub root_secret: SecretBytes32,
    /// Initiator's initial X25519 public key.
    #[zeroize(skip)]
    pub initiator_x25519_pk: [u8; 32],
    /// Initiator's initial ML-KEM-768 encapsulation key (1,184 bytes).
    #[zeroize(skip)]
    pub initiator_mlkem768_ek: Vec<u8>,
}

impl PairingInvite {
    /// Serializes the pairing invite into a compact 1,249-byte versioned binary bundle.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CoreError> {
        if self.initiator_mlkem768_ek.len() != MLKEM768_EK_BYTES {
            return Err(CoreError::InvalidPairingBundle(
                "initiator ml-kem-768 encapsulation key must be 1184 bytes",
            ));
        }
        let mut out = Vec::with_capacity(PAIRING_INVITE_BYTES);
        out.push(PROTOCOL_VERSION);
        out.extend_from_slice(self.root_secret.as_bytes());
        out.extend_from_slice(&self.initiator_x25519_pk);
        out.extend_from_slice(&self.initiator_mlkem768_ek);
        Ok(out)
    }

    /// Parses and validates a versioned 1,249-byte pairing invite bundle.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() != PAIRING_INVITE_BYTES {
            return Err(CoreError::InvalidPairingBundle(
                "pairing invite length must be 1249 bytes",
            ));
        }
        if bytes[0] != PROTOCOL_VERSION {
            return Err(CoreError::InvalidPairingBundle(
                "unsupported pairing invite version",
            ));
        }
        let mut root = [0u8; 32];
        root.copy_from_slice(&bytes[1..33]);
        let mut x_pk = [0u8; 32];
        x_pk.copy_from_slice(&bytes[33..65]);
        let ek_slice = &bytes[65..PAIRING_INVITE_BYTES];
        // Validate ML-KEM-768 encapsulation key encoding at the boundary.
        let _ = parse_mlkem_ek(ek_slice)?;

        let invite = Self {
            root_secret: SecretBytes32::from_bytes(root),
            initiator_x25519_pk: x_pk,
            initiator_mlkem768_ek: ek_slice.to_vec(),
        };
        root.zeroize();
        Ok(invite)
    }
}

impl fmt::Debug for PairingInvite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingInvite")
            .field("root_secret", &"[REDACTED]")
            .field("mlkem_ek_bytes", &self.initiator_mlkem768_ek.len())
            .finish()
    }
}

/// Output of encrypting one fixed-size envelope.
pub struct SealedEnvelope {
    /// Fixed-size encrypted envelope (`cfg.envelope_bytes()`, e.g. 2,208B).
    pub bytes: Vec<u8>,
    /// Epoch used to encrypt this envelope.
    pub epoch: u32,
    /// Monotonic sequence number inside `epoch`.
    pub seq: u64,
    /// Whether this envelope carried a post-quantum ML-KEM-768 ciphertext or fresh key rotation.
    pub carried_pq_ratchet: bool,
}

/// Output of decrypting a received fixed-size envelope.
#[derive(Debug, Clone)]
pub struct DecryptedEnvelope {
    /// Decrypted UTF-8/raw plaintext payload.
    pub plaintext: Vec<u8>,
    /// Sender's ratchet epoch for this message.
    pub sender_epoch: u32,
    /// Sender's monotonic message sequence inside `sender_epoch`.
    pub msg_seq: u64,
    /// Sender's Unix timestamp hint (for UX ordering only; never trusted for coordinate derivation).
    pub sent_unix_secs: u64,
    /// If `Some(mix)`, the receiver's RX coordinate chain must advance to the next epoch using `mix`.
    pub advance_rx_coord_mix: Option<SecretBytes32>,
    /// If `Some(mix)`, the peer ACKed our proposed upgrade and our TX coordinate chain must advance.
    pub advance_tx_coord_mix: Option<SecretBytes32>,
}

struct ReceiverKeySlot {
    ek_id: u32,
    x25519_sk: X25519StaticSecret,
    x25519_pk: [u8; 32],
    mlkem_seed: Vec<u8>,
    mlkem_dk: DecapsulationKey<MlKem768>,
    mlkem_ek_bytes: Vec<u8>,
}

impl Drop for ReceiverKeySlot {
    fn drop(&mut self) {
        self.mlkem_seed.zeroize();
    }
}

impl ReceiverKeySlot {
    fn generate(ek_id: u32) -> Result<Self, CoreError> {
        let x25519_sk = X25519StaticSecret::random();
        let mut seed_raw = [0u8; 64];
        getrandom::fill(&mut seed_raw)
            .map_err(|_| CoreError::CryptoFailure("os csprng unavailable for ml-kem seed"))?;
        let slot = Self::from_parts(ek_id, x25519_sk, &seed_raw)?;
        seed_raw.zeroize();
        Ok(slot)
    }

    fn from_parts(
        ek_id: u32,
        x25519_sk: X25519StaticSecret,
        mlkem_seed_bytes: &[u8],
    ) -> Result<Self, CoreError> {
        if mlkem_seed_bytes.len() != 64 {
            return Err(CoreError::InvalidParameters("ml-kem seed must be 64 bytes"));
        }
        let seed_arr = Seed::try_from(mlkem_seed_bytes)
            .map_err(|_| CoreError::InvalidParameters("malformed ml-kem seed"))?;
        let mlkem_dk = DecapsulationKey::<MlKem768>::from_seed(seed_arr);
        let mlkem_ek_bytes = mlkem_dk.encapsulation_key().to_bytes().as_slice().to_vec();
        let x25519_pk = X25519PublicKey::from(&x25519_sk).to_bytes();
        Ok(Self {
            ek_id,
            x25519_sk,
            x25519_pk,
            mlkem_seed: mlkem_seed_bytes.to_vec(),
            mlkem_dk,
            mlkem_ek_bytes,
        })
    }

    fn export_snapshot(&self) -> ReceiverSlotSnapshot {
        ReceiverSlotSnapshot {
            ek_id: self.ek_id,
            x25519_sk: self.x25519_sk.to_bytes(),
            mlkem_seed: self.mlkem_seed.clone(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct ReceiverSlotSnapshot {
    ek_id: u32,
    x25519_sk: [u8; 32],
    mlkem_seed: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PeerReceiverSnapshot {
    ek_id: u32,
    x25519_pk: [u8; 32],
    mlkem_ek_bytes: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct PendingUpgradeSnapshot {
    target_epoch: u32,
    peer_ek_id: u32,
    eph_x25519_pk: [u8; 32],
    mlkem_ct: Vec<u8>,
    mix_secret: [u8; 32],
    #[serde(default)]
    stale_ack_strikes: u8,
    #[serde(default)]
    need_retransmit: bool,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct ContentTxSnapshot {
    next_epoch_seed: [u8; 32],
    chain_key: [u8; 32],
    epoch: u32,
    next_seq: u64,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct ContentRxEpochSnapshot {
    epoch: u32,
    next_epoch_seed: [u8; 32],
    chain_key: [u8; 32],
    next_chain_seq: u64,
    skipped_keys: Vec<(u64, [u8; 32])>,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct HybridRatchetSnapshot {
    #[zeroize(skip)]
    role: PeerRole,
    tx: ContentTxSnapshot,
    rx_active: ContentRxEpochSnapshot,
    rx_history: Vec<ContentRxEpochSnapshot>,
    my_receiver: ReceiverSlotSnapshot,
    prev_receiver: Option<ReceiverSlotSnapshot>,
    #[zeroize(skip)]
    peer_receiver: Option<PeerReceiverSnapshot>,
    #[zeroize(skip)]
    last_kem_peer_ek_id: Option<u32>,
    pending_tx_upgrade: Option<PendingUpgradeSnapshot>,
    #[zeroize(skip)]
    need_advertise_ek: bool,
    #[zeroize(skip)]
    last_sent_was_kem: bool,
}

struct PeerReceiverKey {
    ek_id: u32,
    x25519_pk: [u8; 32],
    mlkem_ek: EncapsulationKey<MlKem768>,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct PendingTxUpgrade {
    target_epoch: u32,
    peer_ek_id: u32,
    eph_x25519_pk: [u8; 32],
    mlkem_ct: Vec<u8>,
    mix_secret: SecretBytes32,
    stale_ack_strikes: u8,
    need_retransmit: bool,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct ContentTxChain {
    /// One-way domain-separated seed strictly for advancing to `epoch + 1` on PQ mix;
    /// cryptographically independent of `chain_key`, preserving strict per-message forward secrecy.
    next_epoch_seed: SecretBytes32,
    chain_key: SecretBytes32,
    epoch: u32,
    next_seq: u64,
}

impl ContentTxChain {
    fn from_root(root_secret: &SecretBytes32, local_role: PeerRole) -> Self {
        let domain = match local_role {
            PeerRole::Initiator => DOMAIN_INIT_I2R_CONTENT,
            PeerRole::Responder => DOMAIN_INIT_R2I_CONTENT,
        };
        let epoch_root = derive_key32(domain, root_secret.as_bytes(), &[]);
        let (chain_key, next_epoch_seed) = split_epoch_root(&epoch_root, 0);
        Self {
            next_epoch_seed,
            chain_key,
            epoch: 0,
            next_seq: 0,
        }
    }

    fn next_message_key(&mut self) -> (u32, u64, SecretBytes32) {
        let epoch = self.epoch;
        let seq = self.next_seq;
        let (msg_key, next_chain) = ratchet_chain_step(&self.chain_key, epoch, seq);
        self.chain_key = next_chain;
        self.next_seq = self.next_seq.saturating_add(1);
        (epoch, seq, msg_key)
    }

    fn advance_epoch(&mut self, mix_secret: &SecretBytes32) {
        let next_epoch = self.epoch.saturating_add(1);
        let next_root = derive_key32(
            DOMAIN_CONTENT_ADVANCE,
            self.next_epoch_seed.as_bytes(),
            &[&next_epoch.to_be_bytes(), mix_secret.as_bytes()],
        );
        let (next_chain, next_seed) = split_epoch_root(&next_root, next_epoch);
        self.next_epoch_seed = next_seed;
        self.chain_key = next_chain;
        self.epoch = next_epoch;
        self.next_seq = 0;
    }
}

struct ContentRxEpoch {
    epoch: u32,
    next_epoch_seed: SecretBytes32,
    chain_key: SecretBytes32,
    next_chain_seq: u64,
    skipped_keys: BTreeMap<u64, SecretBytes32>,
}

impl ContentRxEpoch {
    fn from_epoch_root(epoch: u32, epoch_root: &SecretBytes32) -> Self {
        let (chain_key, next_epoch_seed) = split_epoch_root(epoch_root, epoch);
        Self {
            epoch,
            next_epoch_seed,
            chain_key,
            next_chain_seq: 0,
            skipped_keys: BTreeMap::new(),
        }
    }

    /// Takes (consuming once for forward secrecy) the per-message key for `seq`.
    fn take_message_key(&mut self, seq: u64) -> Result<SecretBytes32, CoreError> {
        if let Some(key) = self.skipped_keys.remove(&seq) {
            return Ok(key);
        }
        if seq < self.next_chain_seq {
            return Err(CoreError::ReplayDetected {
                epoch: self.epoch,
                seq,
            });
        }
        let gap = seq.saturating_sub(self.next_chain_seq);
        if gap > MAX_SKIPPED_SLOTS as u64 {
            return Err(CoreError::InvalidParameters(
                "message sequence jump exceeds maximum skipped key window",
            ));
        }

        while self.next_chain_seq < seq {
            let cur = self.next_chain_seq;
            let (msg_key, next_chain) = ratchet_chain_step(&self.chain_key, self.epoch, cur);
            self.chain_key = next_chain;
            self.skipped_keys.insert(cur, msg_key);
            while self.skipped_keys.len() > MAX_SKIPPED_SLOTS {
                let _ = self.skipped_keys.pop_first();
            }
            self.next_chain_seq = cur.saturating_add(1);
        }

        let (msg_key, next_chain) = ratchet_chain_step(&self.chain_key, self.epoch, seq);
        self.chain_key = next_chain;
        self.next_chain_seq = seq.saturating_add(1);
        Ok(msg_key)
    }

    /// Re-inserts a key if decryption failed before acceptance so an invalid blob cannot burn a slot.
    fn restore_skipped_key(&mut self, seq: u64, key: SecretBytes32) {
        if self.skipped_keys.len() < MAX_SKIPPED_SLOTS {
            self.skipped_keys.insert(seq, key);
        }
    }
}

/// Hybrid `X25519 + ML-KEM-768` bidirectional content ratchet state machine.
pub struct HybridRatchet {
    role: PeerRole,
    config: ThresholdConfig,
    tx: ContentTxChain,
    rx_active: ContentRxEpoch,
    rx_history: VecDeque<ContentRxEpoch>,
    my_receiver: ReceiverKeySlot,
    prev_receiver: Option<ReceiverKeySlot>,
    peer_receiver: Option<PeerReceiverKey>,
    last_kem_peer_ek_id: Option<u32>,
    pending_tx_upgrade: Option<PendingTxUpgrade>,
    need_advertise_ek: bool,
    last_sent_was_kem: bool,
}

impl HybridRatchet {
    /// Generates a new `Initiator` ratchet together with an out-of-band `PairingInvite`.
    pub fn new_initiator(config: ThresholdConfig) -> Result<(Self, PairingInvite), CoreError> {
        let root_secret = SecretBytes32::random()?;
        let my_receiver = ReceiverKeySlot::generate(0)?;
        let invite = PairingInvite {
            root_secret: root_secret.clone(),
            initiator_x25519_pk: my_receiver.x25519_pk,
            initiator_mlkem768_ek: my_receiver.mlkem_ek_bytes.clone(),
        };
        let ratchet = Self::init_internal(
            PeerRole::Initiator,
            config,
            &root_secret,
            my_receiver,
            None,
            false,
        );
        drop(root_secret);
        Ok((ratchet, invite))
    }

    /// Creates the matching `Responder` ratchet by consuming an out-of-band `PairingInvite`.
    pub fn from_invite(invite: &PairingInvite, config: ThresholdConfig) -> Result<Self, CoreError> {
        let peer_ek = parse_mlkem_ek(&invite.initiator_mlkem768_ek)?;
        let my_receiver = ReceiverKeySlot::generate(0)?;
        let peer_receiver = PeerReceiverKey {
            ek_id: 0,
            x25519_pk: invite.initiator_x25519_pk,
            mlkem_ek: peer_ek,
        };
        Ok(Self::init_internal(
            PeerRole::Responder,
            config,
            &invite.root_secret,
            my_receiver,
            Some(peer_receiver),
            true,
        ))
    }

    fn init_internal(
        role: PeerRole,
        config: ThresholdConfig,
        root_secret: &SecretBytes32,
        my_receiver: ReceiverKeySlot,
        peer_receiver: Option<PeerReceiverKey>,
        need_advertise_ek: bool,
    ) -> Self {
        let tx = ContentTxChain::from_root(root_secret, role);
        let rx_domain = match role.opposite() {
            PeerRole::Initiator => DOMAIN_INIT_I2R_CONTENT,
            PeerRole::Responder => DOMAIN_INIT_R2I_CONTENT,
        };
        let rx_root = derive_key32(rx_domain, root_secret.as_bytes(), &[]);
        Self {
            role,
            config,
            tx,
            rx_active: ContentRxEpoch::from_epoch_root(0, &rx_root),
            rx_history: VecDeque::with_capacity(MAX_HISTORY_EPOCHS),
            my_receiver,
            prev_receiver: None,
            peer_receiver,
            last_kem_peer_ek_id: None,
            pending_tx_upgrade: None,
            need_advertise_ek,
            last_sent_was_kem: false,
        }
    }

    /// Returns this peer's assigned pairing role.
    pub const fn role(&self) -> PeerRole {
        self.role
    }

    /// Returns the current TX ratchet epoch.
    pub const fn tx_epoch(&self) -> u32 {
        self.tx.epoch
    }

    /// Returns the current RX ratchet epoch.
    pub const fn rx_epoch(&self) -> u32 {
        self.rx_active.epoch
    }

    /// Returns maximum plaintext byte length for a non-extension message under the active threshold.
    pub const fn max_plaintext_bytes(&self) -> usize {
        self.config
            .envelope_bytes()
            .saturating_sub(ENVELOPE_AEAD_OVERHEAD_BYTES + ENVELOPE_HEADER_BYTES)
    }

    /// Encrypts `plaintext` into an exact `cfg.envelope_bytes()` fixed-size envelope.
    ///
    /// Automatically interleaves `ML-KEM-768` encapsulation and fresh public-key advertisements
    /// across conversational turns while keeping total wire length strictly constant.
    pub fn encrypt_message(
        &mut self,
        plaintext: &[u8],
        sent_unix_secs: u64,
    ) -> Result<SealedEnvelope, CoreError> {
        let body_len = self
            .config
            .envelope_bytes()
            .checked_sub(ENVELOPE_AEAD_OVERHEAD_BYTES)
            .ok_or(CoreError::InvalidParameters("envelope size too small"))?;
        let max_plain = body_len.saturating_sub(ENVELOPE_HEADER_BYTES);
        if plaintext.len() > max_plain {
            return Err(CoreError::PayloadTooLarge {
                actual: plaintext.len(),
                max: max_plain,
            });
        }

        // Decide which PQ ratchet extension (if any) fits alongside `plaintext` in the fixed body.
        let fits_kem = ENVELOPE_HEADER_BYTES + MLKEM768_CT_BYTES + plaintext.len() <= body_len;
        let can_retransmit_kem = self
            .pending_tx_upgrade
            .as_ref()
            .is_some_and(|p| p.need_retransmit)
            && fits_kem;
        let can_new_kem = self.pending_tx_upgrade.is_none()
            && self
                .peer_receiver
                .as_ref()
                .is_some_and(|p| self.last_kem_peer_ek_id != Some(p.ek_id))
            && fits_kem;
        let can_kem = can_retransmit_kem || can_new_kem;

        let can_advertise = self.need_advertise_ek
            && ENVELOPE_HEADER_BYTES + MLKEM768_EK_BYTES + plaintext.len() <= body_len;

        // Fair interleaving: if our previous turn was a KEM encapsulation and peer still needs our EK,
        // advertise our EK next so both directions advance hybrid PQ epochs symmetrically.
        let (flag, header_x25519_pk, ext_id, ext_bytes, carried_pq) = if can_advertise
            && (!can_kem || self.last_sent_was_kem)
        {
            self.need_advertise_ek = false;
            self.last_sent_was_kem = false;
            (
                FLAG_ADVERTISE_EK,
                self.my_receiver.x25519_pk,
                self.my_receiver.ek_id,
                self.my_receiver.mlkem_ek_bytes.clone(),
                true,
            )
        } else if can_retransmit_kem {
            if let Some(pending) = self.pending_tx_upgrade.as_mut() {
                pending.need_retransmit = false;
                pending.stale_ack_strikes = 0;
                self.last_sent_was_kem = true;
                (
                    FLAG_KEM_CIPHERTEXT,
                    pending.eph_x25519_pk,
                    pending.peer_ek_id,
                    pending.mlkem_ct.clone(),
                    true,
                )
            } else {
                (FLAG_NONE, self.my_receiver.x25519_pk, 0, Vec::new(), false)
            }
        } else if can_new_kem {
            if let Some(peer) = self.peer_receiver.as_ref() {
                let eph_sk = X25519StaticSecret::random();
                let eph_pk = X25519PublicKey::from(&eph_sk).to_bytes();
                let peer_x_pk = X25519PublicKey::from(peer.x25519_pk);
                let dh_ss = eph_sk.diffie_hellman(&peer_x_pk);
                if !dh_ss.was_contributory() {
                    return Err(CoreError::CryptoFailure(
                        "non-contributory x25519 peer public key",
                    ));
                }
                let (mlkem_ct, pq_ss) = peer.mlkem_ek.encapsulate();
                let mlkem_ct_vec = mlkem_ct.as_slice().to_vec();

                let target_epoch = self.tx.epoch.saturating_add(1);
                let mix_secret =
                    derive_hybrid_mix(dh_ss.as_bytes(), pq_ss.as_slice(), peer.ek_id, target_epoch);
                self.pending_tx_upgrade = Some(PendingTxUpgrade {
                    target_epoch,
                    peer_ek_id: peer.ek_id,
                    eph_x25519_pk: eph_pk,
                    mlkem_ct: mlkem_ct_vec.clone(),
                    mix_secret,
                    stale_ack_strikes: 0,
                    need_retransmit: false,
                });
                self.last_kem_peer_ek_id = Some(peer.ek_id);
                self.last_sent_was_kem = true;

                (FLAG_KEM_CIPHERTEXT, eph_pk, peer.ek_id, mlkem_ct_vec, true)
            } else {
                (FLAG_NONE, self.my_receiver.x25519_pk, 0, Vec::new(), false)
            }
        } else {
            (FLAG_NONE, self.my_receiver.x25519_pk, 0, Vec::new(), false)
        };

        let (epoch, seq, msg_key) = self.tx.next_message_key();
        let ack_peer_epoch = self.rx_active.epoch;

        // Fill body with CSPRNG padding first so trailing padding bytes carry zero leakage.
        let mut body = Zeroizing::new(vec![0u8; body_len]);
        getrandom::fill(&mut body)
            .map_err(|_| CoreError::CryptoFailure("os csprng unavailable for envelope padding"))?;

        let ext_len_u16 = u16::try_from(ext_bytes.len())
            .map_err(|_| CoreError::InvalidParameters("extension length exceeds u16"))?;
        let pt_len_u16 = u16::try_from(plaintext.len())
            .map_err(|_| CoreError::InvalidParameters("plaintext length exceeds u16"))?;

        body[0] = PROTOCOL_VERSION;
        body[1] = flag;
        body[2..6].copy_from_slice(&epoch.to_be_bytes());
        body[6..10].copy_from_slice(&ack_peer_epoch.to_be_bytes());
        body[10..18].copy_from_slice(&seq.to_be_bytes());
        body[18..26].copy_from_slice(&sent_unix_secs.to_be_bytes());
        body[26..58].copy_from_slice(&header_x25519_pk);
        body[58..62].copy_from_slice(&ext_id.to_be_bytes());
        body[62..64].copy_from_slice(&ext_len_u16.to_be_bytes());
        body[64..ENVELOPE_HEADER_BYTES].copy_from_slice(&pt_len_u16.to_be_bytes());

        let ext_end = ENVELOPE_HEADER_BYTES + ext_bytes.len();
        body[ENVELOPE_HEADER_BYTES..ext_end].copy_from_slice(&ext_bytes);
        body[ext_end..ext_end + plaintext.len()].copy_from_slice(plaintext);

        let mut nonce_bytes = [0u8; 24];
        getrandom::fill(&mut nonce_bytes)
            .map_err(|_| CoreError::CryptoFailure("os csprng unavailable for envelope nonce"))?;

        let cipher = XChaCha20Poly1305::new(msg_key.as_bytes().into());
        let aad = build_envelope_aad(epoch, seq);
        let encrypted = cipher
            .encrypt(
                &XNonce::from(nonce_bytes),
                Payload {
                    msg: body.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| CoreError::CryptoFailure("envelope aead encryption failed"))?;
        drop(body);

        let mut wire = Vec::with_capacity(self.config.envelope_bytes());
        wire.extend_from_slice(&nonce_bytes);
        wire.extend_from_slice(&encrypted);
        if wire.len() != self.config.envelope_bytes() {
            return Err(CoreError::CryptoFailure("sealed envelope size mismatch"));
        }

        Ok(SealedEnvelope {
            bytes: wire,
            epoch,
            seq,
            carried_pq_ratchet: carried_pq,
        })
    }

    /// Decrypts a reconstructed fixed-size envelope for `(expected_epoch, expected_seq)`.
    pub fn decrypt_message(
        &mut self,
        expected_epoch: u32,
        expected_seq: u64,
        envelope_bytes: &[u8],
    ) -> Result<DecryptedEnvelope, CoreError> {
        if envelope_bytes.len() != self.config.envelope_bytes() {
            return Err(CoreError::AuthenticationFailed);
        }

        let rx_epoch_state = self
            .find_rx_epoch_mut(expected_epoch)
            .ok_or(CoreError::AuthenticationFailed)?;
        let msg_key = rx_epoch_state.take_message_key(expected_seq)?;

        let (nonce_slice, ciphertext) = envelope_bytes.split_at(24);
        let mut nonce_bytes = [0u8; 24];
        nonce_bytes.copy_from_slice(nonce_slice);

        let cipher = XChaCha20Poly1305::new(msg_key.as_bytes().into());
        let aad = build_envelope_aad(expected_epoch, expected_seq);
        let body = Zeroizing::new(
            match cipher.decrypt(
                &XNonce::from(nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            ) {
                Ok(plain) => plain,
                Err(_) => {
                    // Restore key so an unauthenticated envelope cannot burn a legitimate sequence slot.
                    if let Some(state) = self.find_rx_epoch_mut(expected_epoch) {
                        state.restore_skipped_key(expected_seq, msg_key);
                    }
                    return Err(CoreError::AuthenticationFailed);
                }
            },
        );

        if body.len() < ENVELOPE_HEADER_BYTES {
            return Err(CoreError::AuthenticationFailed);
        }

        let version = body[0];
        let flag = body[1];
        let sender_epoch = u32::from_be_bytes([body[2], body[3], body[4], body[5]]);
        let ack_peer_epoch = u32::from_be_bytes([body[6], body[7], body[8], body[9]]);
        let msg_seq = u64::from_be_bytes([
            body[10], body[11], body[12], body[13], body[14], body[15], body[16], body[17],
        ]);
        let sent_unix_secs = u64::from_be_bytes([
            body[18], body[19], body[20], body[21], body[22], body[23], body[24], body[25],
        ]);
        let mut sender_x25519_pk = [0u8; 32];
        sender_x25519_pk.copy_from_slice(&body[26..58]);
        let ext_id = u32::from_be_bytes([body[58], body[59], body[60], body[61]]);
        let ext_len = usize::from(u16::from_be_bytes([body[62], body[63]]));
        let pt_len = usize::from(u16::from_be_bytes([body[64], body[65]]));

        if version != PROTOCOL_VERSION
            || sender_epoch != expected_epoch
            || msg_seq != expected_seq
            || ENVELOPE_HEADER_BYTES + ext_len + pt_len > body.len()
        {
            return Err(CoreError::AuthenticationFailed);
        }

        let ext_slice = &body[ENVELOPE_HEADER_BYTES..ENVELOPE_HEADER_BYTES + ext_len];

        // Phase 1 (fallible validation & crypto ONLY — zero state mutation yet so errors never desync):
        enum PreparedExtension {
            None,
            AdvanceRx {
                mix_secret: SecretBytes32,
                new_receiver_slot: ReceiverKeySlot,
            },
            UpdatePeerEk(PeerReceiverKey),
        }

        let prepared_ext = match flag {
            FLAG_NONE => {
                if ext_len != 0 {
                    return Err(CoreError::AuthenticationFailed);
                }
                PreparedExtension::None
            }
            FLAG_KEM_CIPHERTEXT => {
                if ext_len != MLKEM768_CT_BYTES {
                    return Err(CoreError::AuthenticationFailed);
                }
                let target_epoch = sender_epoch.saturating_add(1);
                if target_epoch > self.rx_active.epoch {
                    let slot = self
                        .find_receiver_slot(ext_id)
                        .ok_or(CoreError::AuthenticationFailed)?;
                    let ct = Ciphertext::<MlKem768>::try_from(ext_slice)
                        .map_err(|_| CoreError::AuthenticationFailed)?;
                    let pq_ss = slot.mlkem_dk.decapsulate(&ct);
                    let sender_x = X25519PublicKey::from(sender_x25519_pk);
                    let dh_ss = slot.x25519_sk.diffie_hellman(&sender_x);
                    if !dh_ss.was_contributory() {
                        return Err(CoreError::AuthenticationFailed);
                    }
                    let mix_secret =
                        derive_hybrid_mix(dh_ss.as_bytes(), pq_ss.as_slice(), ext_id, target_epoch);
                    let next_ek_id = self.my_receiver.ek_id.saturating_add(1);
                    let new_receiver_slot = ReceiverKeySlot::generate(next_ek_id)?;
                    PreparedExtension::AdvanceRx {
                        mix_secret,
                        new_receiver_slot,
                    }
                } else {
                    PreparedExtension::None
                }
            }
            FLAG_ADVERTISE_EK => {
                if ext_len != MLKEM768_EK_BYTES {
                    return Err(CoreError::AuthenticationFailed);
                }
                let parsed_ek = parse_mlkem_ek(ext_slice)?;
                let is_newer = self
                    .peer_receiver
                    .as_ref()
                    .is_none_or(|existing| ext_id > existing.ek_id);
                if is_newer {
                    PreparedExtension::UpdatePeerEk(PeerReceiverKey {
                        ek_id: ext_id,
                        x25519_pk: sender_x25519_pk,
                        mlkem_ek: parsed_ek,
                    })
                } else {
                    PreparedExtension::None
                }
            }
            _ => return Err(CoreError::AuthenticationFailed),
        };

        let plaintext = body
            [ENVELOPE_HEADER_BYTES + ext_len..ENVELOPE_HEADER_BYTES + ext_len + pt_len]
            .to_vec();
        drop(body);

        // Phase 2 (infallible atomic state commit):
        // 2a. Confirm pending TX hybrid PQ upgrade, or schedule an idempotent retry of the EXACT SAME
        //     KEM ciphertext if 2+ stale ACKs arrive (eliminating concurrent burst split-brain!).
        let mut advance_tx_coord_mix = None;
        if let Some(pending) = &mut self.pending_tx_upgrade {
            if ack_peer_epoch >= pending.target_epoch {
                if let Some(done) = self.pending_tx_upgrade.take() {
                    self.tx.advance_epoch(&done.mix_secret);
                    advance_tx_coord_mix = Some(done.mix_secret.clone());
                }
            } else {
                pending.stale_ack_strikes = pending.stale_ack_strikes.saturating_add(1);
                if pending.stale_ack_strikes >= 2 {
                    pending.need_retransmit = true;
                }
            }
        }

        // If peer is still sending on an older epoch than our active RX epoch, re-advertise our EK.
        if sender_epoch < self.rx_active.epoch {
            self.need_advertise_ek = true;
        }

        // 2b. Commit prepared RX extension.
        let mut advance_rx_coord_mix = None;
        match prepared_ext {
            PreparedExtension::None => {}
            PreparedExtension::AdvanceRx {
                mix_secret,
                new_receiver_slot,
            } => {
                self.advance_rx_epoch(&mix_secret);
                advance_rx_coord_mix = Some(mix_secret);
                let old_slot = std::mem::replace(&mut self.my_receiver, new_receiver_slot);
                self.prev_receiver = Some(old_slot);
                self.need_advertise_ek = true;
            }
            PreparedExtension::UpdatePeerEk(peer_key) => {
                self.peer_receiver = Some(peer_key);
            }
        }

        Ok(DecryptedEnvelope {
            plaintext,
            sender_epoch,
            msg_seq,
            sent_unix_secs,
            advance_rx_coord_mix,
            advance_tx_coord_mix,
        })
    }

    fn find_rx_epoch_mut(&mut self, epoch: u32) -> Option<&mut ContentRxEpoch> {
        if self.rx_active.epoch == epoch {
            return Some(&mut self.rx_active);
        }
        self.rx_history.iter_mut().find(|s| s.epoch == epoch)
    }

    fn find_receiver_slot(&self, ek_id: u32) -> Option<&ReceiverKeySlot> {
        if self.my_receiver.ek_id == ek_id {
            return Some(&self.my_receiver);
        }
        self.prev_receiver.as_ref().filter(|s| s.ek_id == ek_id)
    }

    fn advance_rx_epoch(&mut self, mix_secret: &SecretBytes32) {
        let next_epoch = self.rx_active.epoch.saturating_add(1);
        let next_root = derive_key32(
            DOMAIN_CONTENT_ADVANCE,
            self.rx_active.next_epoch_seed.as_bytes(),
            &[&next_epoch.to_be_bytes(), mix_secret.as_bytes()],
        );
        let mut prev = std::mem::replace(
            &mut self.rx_active,
            ContentRxEpoch::from_epoch_root(next_epoch, &next_root),
        );
        // Historical epochs will never advance again; wipe their forward epoch seed immediately.
        prev.next_epoch_seed = SecretBytes32::from_bytes([0u8; 32]);
        if self.rx_history.len() == MAX_HISTORY_EPOCHS {
            let _ = self.rx_history.pop_front();
        }
        self.rx_history.push_back(prev);
    }

    pub(crate) fn export_snapshot(&self) -> HybridRatchetSnapshot {
        let rx_snap = |e: &ContentRxEpoch| ContentRxEpochSnapshot {
            epoch: e.epoch,
            next_epoch_seed: *e.next_epoch_seed.as_bytes(),
            chain_key: *e.chain_key.as_bytes(),
            next_chain_seq: e.next_chain_seq,
            skipped_keys: e
                .skipped_keys
                .iter()
                .map(|(&seq, k)| (seq, *k.as_bytes()))
                .collect(),
        };
        HybridRatchetSnapshot {
            role: self.role,
            tx: ContentTxSnapshot {
                next_epoch_seed: *self.tx.next_epoch_seed.as_bytes(),
                chain_key: *self.tx.chain_key.as_bytes(),
                epoch: self.tx.epoch,
                next_seq: self.tx.next_seq,
            },
            rx_active: rx_snap(&self.rx_active),
            rx_history: self.rx_history.iter().map(rx_snap).collect(),
            my_receiver: self.my_receiver.export_snapshot(),
            prev_receiver: self
                .prev_receiver
                .as_ref()
                .map(ReceiverKeySlot::export_snapshot),
            peer_receiver: self.peer_receiver.as_ref().map(|p| PeerReceiverSnapshot {
                ek_id: p.ek_id,
                x25519_pk: p.x25519_pk,
                mlkem_ek_bytes: p.mlkem_ek.to_bytes().as_slice().to_vec(),
            }),
            last_kem_peer_ek_id: self.last_kem_peer_ek_id,
            pending_tx_upgrade: self
                .pending_tx_upgrade
                .as_ref()
                .map(|p| PendingUpgradeSnapshot {
                    target_epoch: p.target_epoch,
                    peer_ek_id: p.peer_ek_id,
                    eph_x25519_pk: p.eph_x25519_pk,
                    mlkem_ct: p.mlkem_ct.clone(),
                    mix_secret: *p.mix_secret.as_bytes(),
                    stale_ack_strikes: p.stale_ack_strikes,
                    need_retransmit: p.need_retransmit,
                }),
            need_advertise_ek: self.need_advertise_ek,
            last_sent_was_kem: self.last_sent_was_kem,
        }
    }

    pub(crate) fn from_snapshot(
        snap: &HybridRatchetSnapshot,
        config: ThresholdConfig,
    ) -> Result<Self, CoreError> {
        let restore_rx = |s: &ContentRxEpochSnapshot| ContentRxEpoch {
            epoch: s.epoch,
            next_epoch_seed: SecretBytes32::from_bytes(s.next_epoch_seed),
            chain_key: SecretBytes32::from_bytes(s.chain_key),
            next_chain_seq: s.next_chain_seq,
            skipped_keys: s
                .skipped_keys
                .iter()
                .take(MAX_SKIPPED_SLOTS)
                .map(|&(seq, k)| (seq, SecretBytes32::from_bytes(k)))
                .collect(),
        };
        let my_receiver = ReceiverKeySlot::from_parts(
            snap.my_receiver.ek_id,
            X25519StaticSecret::from(snap.my_receiver.x25519_sk),
            &snap.my_receiver.mlkem_seed,
        )?;
        let prev_receiver = match snap.prev_receiver {
            Some(ref prev) => Some(ReceiverKeySlot::from_parts(
                prev.ek_id,
                X25519StaticSecret::from(prev.x25519_sk),
                &prev.mlkem_seed,
            )?),
            None => None,
        };
        let peer_receiver = match snap.peer_receiver {
            Some(ref peer) => Some(PeerReceiverKey {
                ek_id: peer.ek_id,
                x25519_pk: peer.x25519_pk,
                mlkem_ek: parse_mlkem_ek(&peer.mlkem_ek_bytes)?,
            }),
            None => None,
        };
        let mut rx_history = VecDeque::with_capacity(MAX_HISTORY_EPOCHS);
        for old in snap.rx_history.iter().take(MAX_HISTORY_EPOCHS) {
            rx_history.push_back(restore_rx(old));
        }

        Ok(Self {
            role: snap.role,
            config,
            tx: ContentTxChain {
                next_epoch_seed: SecretBytes32::from_bytes(snap.tx.next_epoch_seed),
                chain_key: SecretBytes32::from_bytes(snap.tx.chain_key),
                epoch: snap.tx.epoch,
                next_seq: snap.tx.next_seq,
            },
            rx_active: restore_rx(&snap.rx_active),
            rx_history,
            my_receiver,
            prev_receiver,
            peer_receiver,
            last_kem_peer_ek_id: snap.last_kem_peer_ek_id,
            pending_tx_upgrade: snap.pending_tx_upgrade.as_ref().map(|p| PendingTxUpgrade {
                target_epoch: p.target_epoch,
                peer_ek_id: p.peer_ek_id,
                eph_x25519_pk: p.eph_x25519_pk,
                mlkem_ct: p.mlkem_ct.clone(),
                mix_secret: SecretBytes32::from_bytes(p.mix_secret),
                stale_ack_strikes: p.stale_ack_strikes,
                need_retransmit: p.need_retransmit,
            }),
            need_advertise_ek: snap.need_advertise_ek,
            last_sent_was_kem: snap.last_sent_was_kem,
        })
    }
}

impl fmt::Debug for HybridRatchet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridRatchet")
            .field("role", &self.role)
            .field("tx_epoch", &self.tx.epoch)
            .field("tx_next_seq", &self.tx.next_seq)
            .field("rx_epoch", &self.rx_active.epoch)
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

fn parse_mlkem_ek(bytes: &[u8]) -> Result<EncapsulationKey<MlKem768>, CoreError> {
    if bytes.len() != MLKEM768_EK_BYTES {
        return Err(CoreError::InvalidPairingBundle(
            "invalid ml-kem-768 encapsulation key length",
        ));
    }
    let arr = Array::try_from(bytes)
        .map_err(|_| CoreError::InvalidPairingBundle("malformed ml-kem-768 key array"))?;
    EncapsulationKey::<MlKem768>::new(&arr)
        .map_err(|_| CoreError::InvalidPairingBundle("ml-kem-768 encapsulation key failed check"))
}

fn split_epoch_root(epoch_root: &SecretBytes32, epoch: u32) -> (SecretBytes32, SecretBytes32) {
    let ep = epoch.to_be_bytes();
    let chain_init = derive_key32(DOMAIN_EPOCH_CHAIN_INIT, epoch_root.as_bytes(), &[&ep]);
    let next_seed = derive_key32(DOMAIN_EPOCH_NEXT_SEED, epoch_root.as_bytes(), &[&ep]);
    (chain_init, next_seed)
}

fn ratchet_chain_step(
    chain_key: &SecretBytes32,
    epoch: u32,
    seq: u64,
) -> (SecretBytes32, SecretBytes32) {
    let ep = epoch.to_be_bytes();
    let sq = seq.to_be_bytes();
    let msg_key = derive_key32(DOMAIN_MSG_KEY, chain_key.as_bytes(), &[&ep, &sq]);
    let next_chain = derive_key32(DOMAIN_MSG_NEXT_CHAIN, chain_key.as_bytes(), &[&ep, &sq]);
    (msg_key, next_chain)
}

fn derive_hybrid_mix(dh_ss: &[u8], pq_ss: &[u8], ek_id: u32, target_epoch: u32) -> SecretBytes32 {
    let mut combined = Vec::with_capacity(dh_ss.len() + pq_ss.len());
    combined.extend_from_slice(dh_ss);
    combined.extend_from_slice(pq_ss);
    let mix = derive_key32(
        DOMAIN_RATCHET_HYBRID_MIX,
        &combined,
        &[&ek_id.to_be_bytes(), &target_epoch.to_be_bytes()],
    );
    combined.zeroize();
    mix
}

fn build_envelope_aad(epoch: u32, seq: u64) -> [u8; 29] {
    let mut aad = [0u8; 29];
    aad[0..17].copy_from_slice(ENVELOPE_AAD_PREFIX);
    aad[17..21].copy_from_slice(&epoch.to_be_bytes());
    aad[21..29].copy_from_slice(&seq.to_be_bytes());
    aad
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_invite_roundtrip_and_version_rejection() {
        let cfg = ThresholdConfig::default();
        let (_alice, invite) = HybridRatchet::new_initiator(cfg).unwrap();
        let encoded = invite.to_bytes().unwrap();
        assert_eq!(encoded.len(), PAIRING_INVITE_BYTES);

        let decoded = PairingInvite::from_bytes(&encoded).unwrap();
        assert_eq!(
            decoded.root_secret.as_bytes(),
            invite.root_secret.as_bytes()
        );
        assert_eq!(decoded.initiator_x25519_pk, invite.initiator_x25519_pk);
        assert_eq!(decoded.initiator_mlkem768_ek, invite.initiator_mlkem768_ek);

        let mut bad_ver = encoded.clone();
        bad_ver[0] = 0xFF;
        assert!(matches!(
            PairingInvite::from_bytes(&bad_ver),
            Err(CoreError::InvalidPairingBundle(_))
        ));
    }

    #[test]
    fn ordinary_and_pq_ratchet_messages_produce_identical_2208_byte_envelopes() {
        let cfg = ThresholdConfig::default();
        let (mut alice, invite) = HybridRatchet::new_initiator(cfg).unwrap();
        let mut bob = HybridRatchet::from_invite(&invite, cfg).unwrap();

        let m1 = bob.encrypt_message(b"a", 1_700_000_001).unwrap();
        assert_eq!(m1.bytes.len(), 2_208);
        assert!(m1.carried_pq_ratchet);

        let dec1 = alice.decrypt_message(m1.epoch, m1.seq, &m1.bytes).unwrap();
        assert_eq!(dec1.plaintext, b"a");
        assert!(dec1.advance_rx_coord_mix.is_some());

        let big = vec![b'X'; 900];
        let m2 = alice.encrypt_message(&big, 1_700_000_002).unwrap();
        assert_eq!(m2.bytes.len(), 2_208);
        assert!(m2.carried_pq_ratchet);

        let dec2 = bob.decrypt_message(m2.epoch, m2.seq, &m2.bytes).unwrap();
        assert_eq!(dec2.plaintext, big);
        assert!(dec2.advance_tx_coord_mix.is_some());
        assert_eq!(bob.tx_epoch(), 1);
    }

    #[test]
    fn multi_turn_alternating_chat_advances_pq_epochs_on_both_directions() {
        let cfg = ThresholdConfig::default();
        let (mut alice, invite) = HybridRatchet::new_initiator(cfg).unwrap();
        let mut bob = HybridRatchet::from_invite(&invite, cfg).unwrap();

        for round in 0..8u64 {
            let msg_b = format!("bob-round-{round}");
            let sb = bob.encrypt_message(msg_b.as_bytes(), 1000 + round).unwrap();
            assert_eq!(sb.bytes.len(), cfg.envelope_bytes());
            let db = alice.decrypt_message(sb.epoch, sb.seq, &sb.bytes).unwrap();
            assert_eq!(db.plaintext, msg_b.as_bytes());

            let msg_a = format!("alice-round-{round}");
            let sa = alice
                .encrypt_message(msg_a.as_bytes(), 2000 + round)
                .unwrap();
            assert_eq!(sa.bytes.len(), cfg.envelope_bytes());
            let da = bob.decrypt_message(sa.epoch, sa.seq, &sa.bytes).unwrap();
            assert_eq!(da.plaintext, msg_a.as_bytes());
        }

        assert!(bob.tx_epoch() >= 2, "bob tx_epoch was {}", bob.tx_epoch());
        assert!(
            alice.tx_epoch() >= 2,
            "alice tx_epoch was {}",
            alice.tx_epoch()
        );
    }

    #[test]
    fn oversized_plaintext_is_rejected_before_encryption() {
        let cfg = ThresholdConfig::default();
        let (mut alice, _invite) = HybridRatchet::new_initiator(cfg).unwrap();
        let too_big = vec![0x41u8; alice.max_plaintext_bytes() + 1];
        assert!(matches!(
            alice.encrypt_message(&too_big, 100),
            Err(CoreError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn out_of_order_and_dropped_messages_within_epoch_still_decrypt() {
        let cfg = ThresholdConfig::default();
        let (mut alice, invite) = HybridRatchet::new_initiator(cfg).unwrap();
        let mut bob = HybridRatchet::from_invite(&invite, cfg).unwrap();

        let m0 = alice.encrypt_message(b"msg0", 1).unwrap();
        let _m1_lost = alice.encrypt_message(b"msg1-lost", 2).unwrap();
        let m2 = alice.encrypt_message(b"msg2", 3).unwrap();
        let m3 = alice.encrypt_message(b"msg3", 4).unwrap();

        assert_eq!(
            bob.decrypt_message(m3.epoch, m3.seq, &m3.bytes)
                .unwrap()
                .plaintext,
            b"msg3"
        );
        assert_eq!(
            bob.decrypt_message(m0.epoch, m0.seq, &m0.bytes)
                .unwrap()
                .plaintext,
            b"msg0"
        );
        assert_eq!(
            bob.decrypt_message(m2.epoch, m2.seq, &m2.bytes)
                .unwrap()
                .plaintext,
            b"msg2"
        );
    }
}
