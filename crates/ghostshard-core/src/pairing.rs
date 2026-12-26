use std::fmt;

use ml_kem::array::Array;
use ml_kem::{EncapsulationKey, MlKem768};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CoreError;
use crate::kdf::derive_public32;
use crate::types::{PROTOCOL_VERSION, SecretBytes32};

/// FIPS 203 ML-KEM-768 ciphertext byte length.
pub const MLKEM768_CT_BYTES: usize = 1088;

/// FIPS 203 ML-KEM-768 encapsulation key byte length.
pub const MLKEM768_EK_BYTES: usize = 1184;

/// Serialized full `PairingInvite` exact byte length (`gs1:`):
/// `version(1) + root(32) + x25519_pk(32) + mlkem_ek(1184) = 1,249 bytes`.
pub const PAIRING_INVITE_BYTES: usize = 1 + 32 + 32 + MLKEM768_EK_BYTES;

/// Compact V2 pairing bundle version byte (`gs2:`).
pub const COMPACT_PAIRING_VERSION: u8 = 0x02;

/// Serialized `CompactPairingInvite` exact byte length (`gs2:`):
/// `version(1) + root(32) + x25519_pk(32) + blake3_ek_commitment(32) = 97 bytes`
/// (~133 Base64URL chars — 12x shorter than `gs1:` for low-density QR codes!).
pub const COMPACT_PAIRING_INVITE_BYTES: usize = 1 + 32 + 32 + 32;

const DOMAIN_EK_COMMITMENT: &str = "ghostshard.v2.ek_commitment";
const DOMAIN_SAFETY_FINGERPRINT: &str = "ghostshard.v1.safety_fingerprint";

/// Computes the 32-byte BLAKE3 commitment pinning an Initiator's initial ML-KEM-768 key.
pub fn compute_ek_commitment(mlkem768_ek: &[u8]) -> [u8; 32] {
    derive_public32(DOMAIN_EK_COMMITMENT, mlkem768_ek, &[])
}

/// Computes a human-readable 30-digit (`6 x 5`) safety number shared identically by both peers.
///
/// One-way derived via BLAKE3 so persisting or displaying the safety number never leaks `root_secret`.
pub fn compute_safety_fingerprint(
    root_secret: &SecretBytes32,
    initiator_x25519_pk: &[u8; 32],
    ek_commitment: &[u8; 32],
) -> String {
    let digest = derive_public32(
        DOMAIN_SAFETY_FINGERPRINT,
        root_secret.as_bytes(),
        &[initiator_x25519_pk, ek_commitment],
    );
    let mut groups = Vec::with_capacity(6);
    for i in 0..6 {
        let base = i * 4;
        let val = u32::from_be_bytes([
            digest[base],
            digest[base + 1],
            digest[base + 2],
            digest[base + 3],
        ]) % 100_000;
        groups.push(format!("{val:05}"));
    }
    groups.join("-")
}

/// Validates and parses a 1,184-byte FIPS 203 ML-KEM-768 encapsulation key.
pub(crate) fn parse_mlkem_ek(bytes: &[u8]) -> Result<EncapsulationKey<MlKem768>, CoreError> {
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

/// Full out-of-band pairing invite (`gs1:`, 1,249 bytes) carrying the full ML-KEM-768 public key.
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
    /// Serializes the pairing invite into a 1,249-byte versioned binary bundle (`gs1:`).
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

    /// Parses and validates a versioned 1,249-byte full pairing invite bundle.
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
        let _ = parse_mlkem_ek(ek_slice)?;

        let invite = Self {
            root_secret: SecretBytes32::from_bytes(root),
            initiator_x25519_pk: x_pk,
            initiator_mlkem768_ek: ek_slice.to_vec(),
        };
        root.zeroize();
        Ok(invite)
    }

    /// Compresses this 1,249-byte invite into a 97-byte QR-friendly `CompactPairingInvite` (`gs2:`)
    /// by replacing the 1,184-byte ML-KEM-768 key with its 32-byte BLAKE3 commitment.
    pub fn to_compact(&self) -> Result<CompactPairingInvite, CoreError> {
        if self.initiator_mlkem768_ek.len() != MLKEM768_EK_BYTES {
            return Err(CoreError::InvalidPairingBundle(
                "initiator ml-kem-768 encapsulation key must be 1184 bytes",
            ));
        }
        Ok(CompactPairingInvite {
            root_secret: self.root_secret.clone(),
            initiator_x25519_pk: self.initiator_x25519_pk,
            initiator_mlkem768_ek_commitment: compute_ek_commitment(&self.initiator_mlkem768_ek),
        })
    }

    /// Returns the human-verifiable 30-digit (`6 x 5`) safety number shared with the peer.
    pub fn safety_fingerprint(&self) -> String {
        let ek_commit = compute_ek_commitment(&self.initiator_mlkem768_ek);
        compute_safety_fingerprint(&self.root_secret, &self.initiator_x25519_pk, &ek_commit)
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

/// 12x shorter QR-friendly pairing invite (`gs2:`, 97 bytes exact) using a BLAKE3 commitment
/// to the Initiator's ML-KEM-768 encapsulation key, verified upon first in-band key exchange.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct CompactPairingInvite {
    /// 256-bit pre-shared root entropy (post-quantum symmetric bootstrap).
    pub root_secret: SecretBytes32,
    /// Initiator's initial X25519 public key.
    #[zeroize(skip)]
    pub initiator_x25519_pk: [u8; 32],
    /// 32-byte BLAKE3 commitment to the Initiator's initial 1,184-byte ML-KEM-768 public key.
    #[zeroize(skip)]
    pub initiator_mlkem768_ek_commitment: [u8; 32],
}

impl CompactPairingInvite {
    /// Serializes the compact invite into an exact 97-byte binary bundle.
    pub fn to_bytes(&self) -> [u8; COMPACT_PAIRING_INVITE_BYTES] {
        let mut out = [0u8; COMPACT_PAIRING_INVITE_BYTES];
        out[0] = COMPACT_PAIRING_VERSION;
        out[1..33].copy_from_slice(self.root_secret.as_bytes());
        out[33..65].copy_from_slice(&self.initiator_x25519_pk);
        out[65..97].copy_from_slice(&self.initiator_mlkem768_ek_commitment);
        out
    }

    /// Parses and validates a 97-byte compact pairing invite bundle (`gs2:`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() != COMPACT_PAIRING_INVITE_BYTES {
            return Err(CoreError::InvalidPairingBundle(
                "compact pairing invite length must be 97 bytes",
            ));
        }
        if bytes[0] != COMPACT_PAIRING_VERSION {
            return Err(CoreError::InvalidPairingBundle(
                "unsupported compact pairing invite version",
            ));
        }
        let mut root = [0u8; 32];
        root.copy_from_slice(&bytes[1..33]);
        let mut x_pk = [0u8; 32];
        x_pk.copy_from_slice(&bytes[33..65]);
        let mut commit = [0u8; 32];
        commit.copy_from_slice(&bytes[65..97]);

        let invite = Self {
            root_secret: SecretBytes32::from_bytes(root),
            initiator_x25519_pk: x_pk,
            initiator_mlkem768_ek_commitment: commit,
        };
        root.zeroize();
        Ok(invite)
    }

    /// Returns the exact same 30-digit (`6 x 5`) safety number as [`PairingInvite::safety_fingerprint`].
    pub fn safety_fingerprint(&self) -> String {
        compute_safety_fingerprint(
            &self.root_secret,
            &self.initiator_x25519_pk,
            &self.initiator_mlkem768_ek_commitment,
        )
    }
}

impl fmt::Debug for CompactPairingInvite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompactPairingInvite")
            .field("root_secret", &"[REDACTED]")
            .field("wire_bytes", &COMPACT_PAIRING_INVITE_BYTES)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ratchet::HybridRatchet;
    use crate::types::ThresholdConfig;

    #[test]
    fn full_and_compact_invites_roundtrip_and_share_identical_safety_fingerprint() {
        let cfg = ThresholdConfig::default();
        let (_alice, invite) = HybridRatchet::new_initiator(cfg).unwrap();
        let full_bytes = invite.to_bytes().unwrap();
        assert_eq!(full_bytes.len(), PAIRING_INVITE_BYTES);

        let decoded_full = PairingInvite::from_bytes(&full_bytes).unwrap();
        assert_eq!(
            decoded_full.root_secret.as_bytes(),
            invite.root_secret.as_bytes()
        );
        assert_eq!(decoded_full.initiator_x25519_pk, invite.initiator_x25519_pk);
        assert_eq!(
            decoded_full.initiator_mlkem768_ek,
            invite.initiator_mlkem768_ek
        );

        let compact = invite.to_compact().unwrap();
        let compact_bytes = compact.to_bytes();
        assert_eq!(compact_bytes.len(), COMPACT_PAIRING_INVITE_BYTES);
        assert_eq!(invite.safety_fingerprint(), compact.safety_fingerprint());

        let decoded_compact = CompactPairingInvite::from_bytes(&compact_bytes).unwrap();
        assert_eq!(
            decoded_compact.safety_fingerprint(),
            invite.safety_fingerprint()
        );
        assert_eq!(
            decoded_compact.initiator_mlkem768_ek_commitment,
            compute_ek_commitment(&invite.initiator_mlkem768_ek)
        );

        let mut bad_ver = full_bytes;
        bad_ver[0] = 0xFF;
        assert!(matches!(
            PairingInvite::from_bytes(&bad_ver),
            Err(CoreError::InvalidPairingBundle(_))
        ));

        let mut bad_compact = compact_bytes;
        bad_compact[0] = 0xFF;
        assert!(matches!(
            CompactPairingInvite::from_bytes(&bad_compact),
            Err(CoreError::InvalidPairingBundle(_))
        ));
    }
}
