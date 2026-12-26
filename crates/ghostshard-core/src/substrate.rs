use std::fmt;

use async_trait::async_trait;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use k256::schnorr::SigningKey as Bip340SigningKey;
use k256::schnorr::signature::hazmat::PrehashSigner;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{CoreError, SubstrateError};
use crate::types::{RawShardBlob, SecretBytes32, ShardCoordinate, SubstrateId};

/// Opaque, zeroizing one-time signing handle passed to a `SubstrateAdapter` on writes.
///
/// Supports both Ed25519 (BitTorrent BEP-44 mutable items) and BIP-340 secp256k1 Schnorr
/// (NIP-01/78 blind relays) with strictly one-time per-slot keys and zero static user identity.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EphemeralWriteAuth {
    signing_seed: SecretBytes32,
    #[zeroize(skip)]
    verifying_key: [u8; 32],
    bip340_signing_seed: SecretBytes32,
    #[zeroize(skip)]
    bip340_xonly_key: [u8; 32],
}

impl EphemeralWriteAuth {
    /// Creates a new one-time write authorization handle from derived Ed25519 and BIP-340 seeds.
    pub fn from_seeds(
        signing_seed: SecretBytes32,
        bip340_signing_seed: SecretBytes32,
        bip340_xonly_key: [u8; 32],
    ) -> Self {
        let verifying_key = SigningKey::from_bytes(signing_seed.as_bytes())
            .verifying_key()
            .to_bytes();
        Self {
            signing_seed,
            verifying_key,
            bip340_signing_seed,
            bip340_xonly_key,
        }
    }

    /// Returns the public 32-byte Ed25519 verifying key for this ephemeral coordinate.
    pub const fn verifying_key(&self) -> [u8; 32] {
        self.verifying_key
    }

    /// Returns the public 32-byte BIP-340 x-only secp256k1 key for this ephemeral coordinate.
    pub const fn schnorr_xonly_key(&self) -> [u8; 32] {
        self.bip340_xonly_key
    }

    pub(crate) fn export_seeds(&self) -> ([u8; 32], [u8; 32], [u8; 32]) {
        (
            *self.signing_seed.as_bytes(),
            *self.bip340_signing_seed.as_bytes(),
            self.bip340_xonly_key,
        )
    }

    /// Signs arbitrary substrate-specific signable bytes (e.g., BEP-44 mutable item buffer) with Ed25519.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let signing_key = SigningKey::from_bytes(self.signing_seed.as_bytes());
        signing_key.sign(message).to_bytes()
    }

    /// Signs a 32-byte prehashed event digest with this coordinate's one-time BIP-340 Schnorr key.
    pub fn sign_bip340_prehash(&self, digest32: &[u8; 32]) -> Result<[u8; 64], CoreError> {
        let sk = Bip340SigningKey::from_slice(self.bip340_signing_seed.as_bytes())
            .map_err(|_| CoreError::CryptoFailure("invalid ephemeral bip340 signing key"))?;
        let sig = sk
            .sign_prehash(digest32)
            .map_err(|_| CoreError::CryptoFailure("bip340 schnorr signing failed"))?;
        let mut out = [0u8; 64];
        out.copy_from_slice(&sig.to_bytes());
        Ok(out)
    }

    /// Verifies a 64-byte Ed25519 signature against `verifying_key`.
    pub fn verify_with_key(
        verifying_key: &[u8; 32],
        message: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), CoreError> {
        let vk =
            VerifyingKey::from_bytes(verifying_key).map_err(|_| CoreError::AuthenticationFailed)?;
        let sig = Signature::from_bytes(signature);
        vk.verify(message, &sig)
            .map_err(|_| CoreError::AuthenticationFailed)
    }
}

impl fmt::Debug for EphemeralWriteAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralWriteAuth")
            .field(
                "verifying_key_prefix",
                &format!(
                    "{:02x}{:02x}{:02x}{:02x}..",
                    self.verifying_key[0],
                    self.verifying_key[1],
                    self.verifying_key[2],
                    self.verifying_key[3]
                ),
            )
            .field("signing_seed", &"[REDACTED]")
            .finish()
    }
}

/// Idempotent write request for storing one 846-byte sealed shard on a public substrate.
#[derive(Clone, Debug)]
pub struct PutShardRequest {
    /// Ephemeral one-time dead-drop coordinate.
    pub coordinate: ShardCoordinate,
    /// Ratchet epoch (metadata for local tracing; never placed in cleartext on wire unless needed).
    pub ratchet_epoch: u32,
    /// Monotonic sequence number within `ratchet_epoch`.
    pub msg_seq: u64,
    /// Shard index (`0..n`).
    pub shard_index: u8,
    /// Deterministic routing seed for carrier selection / relay rotation.
    pub substrate_route_seed: [u8; 32],
    /// Sealed 846-byte uniform random wire shard.
    pub blob: RawShardBlob,
    /// One-time Ed25519 write signer preventing third-party poisoning/overwrites at this coordinate.
    pub write_auth: EphemeralWriteAuth,
}

/// Receipt returned by a `SubstrateAdapter` after confirming a shard write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutReceipt {
    /// Carrier identifier that stored this shard.
    pub substrate_id: SubstrateId,
    /// Target coordinate written.
    pub coordinate: ShardCoordinate,
    /// Number of remote replicas/nodes confirming storage (carrier-reported best effort).
    pub replicas_confirmed: u32,
    /// End-to-end write latency in milliseconds.
    pub latency_ms: u64,
}

/// Read request for probing one ephemeral shard coordinate on a public substrate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetShardRequest {
    /// Ephemeral one-time dead-drop coordinate.
    pub coordinate: ShardCoordinate,
    /// Expected one-time Ed25519 verifying key (required e.g. by BEP-44 target hash).
    pub ephemeral_verifying_key: [u8; 32],
    /// Expected one-time BIP-340 x-only public key (pins relay `authors` filter against `#d` eclipsing).
    pub ephemeral_schnorr_xonly_key: [u8; 32],
    /// Ratchet epoch being probed.
    pub ratchet_epoch: u32,
    /// Monotonic message sequence being probed.
    pub msg_seq: u64,
    /// Shard index (`0..n`).
    pub shard_index: u8,
    /// Deterministic routing seed matching the sender's carrier placement.
    pub substrate_route_seed: [u8; 32],
}

/// Untrusted candidate shard blob fetched from a public substrate.
///
/// Must always be authenticated through `Session::ingest_candidate_shard` before use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedShard {
    /// Carrier identifier that returned this candidate.
    pub substrate_id: SubstrateId,
    /// Untrusted raw wire bytes returned by the carrier.
    pub blob: RawShardBlob,
    /// Optional non-sensitive diagnostic label (e.g., `"bep44-node"` or `"relay#3"`).
    pub source_hint: Option<String>,
}

/// Pluggable async carrier contract implemented by downstream crates (`ghostshard-substrates`).
///
/// `ghostshard-core` never depends on concrete transports; carriers may run over BitTorrent DHT,
/// rotating public blind relays, IPFS/libp2p, local memory fault simulators, or future BLE/LoRa.
#[async_trait]
pub trait SubstrateAdapter: Send + Sync {
    /// Stable identifier for this carrier implementation.
    fn id(&self) -> SubstrateId;

    /// Maximum single-shard wire payload size supported by this carrier.
    fn max_payload_bytes(&self) -> usize;

    /// Stores one sealed shard idempotently for identical `(coordinate, blob)`.
    async fn put_shard(&self, req: PutShardRequest) -> Result<PutReceipt, SubstrateError>;

    /// Fetches `0..N` untrusted candidate blobs stored at `req.coordinate`.
    async fn get_shard(&self, req: GetShardRequest) -> Result<Vec<FetchedShard>, SubstrateError>;
}
