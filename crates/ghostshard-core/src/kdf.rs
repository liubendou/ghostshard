use zeroize::Zeroize;

use crate::types::SecretBytes32;

/// Uniform domain separation prefix shared by all GhostShard V1 key derivations.
pub const KDF_DOMAIN_PREFIX: &str = "ghostshard.v1.";

/// Derives a 32-byte domain-separated subkey using BLAKE3 `derive_key` mode with length-prefixed inputs.
pub fn derive_key32(domain: &str, ikm: &[u8], context_parts: &[&[u8]]) -> SecretBytes32 {
    let mut out = derive_raw32(domain, ikm, context_parts);
    let secret = SecretBytes32::from_bytes(out);
    out.zeroize();
    secret
}

/// Derives a 32-byte non-secret public identifier (e.g., ephemeral coordinate or routing seed).
pub fn derive_public32(domain: &str, ikm: &[u8], context_parts: &[&[u8]]) -> [u8; 32] {
    derive_raw32(domain, ikm, context_parts)
}

/// Computes an unkeyed 32-byte BLAKE3 digest of `data`.
pub fn hash32(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

fn derive_raw32(domain: &str, ikm: &[u8], context_parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(domain);
    hasher.update(&(ikm.len() as u64).to_be_bytes());
    hasher.update(ikm);
    hasher.update(&(context_parts.len() as u64).to_be_bytes());
    for part in context_parts {
        hasher.update(&(part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    let out = *hasher.finalize().as_bytes();
    hasher.reset();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_key32_is_deterministic_and_domain_separated() {
        let ikm = [0x42u8; 32];
        let a1 = derive_key32("ghostshard.v1.init.i2r.content", &ikm, &[b"epoch0"]);
        let a2 = derive_key32("ghostshard.v1.init.i2r.content", &ikm, &[b"epoch0"]);
        let b = derive_key32("ghostshard.v1.init.r2i.content", &ikm, &[b"epoch0"]);
        let c = derive_key32("ghostshard.v1.init.i2r.content", &ikm, &[b"epoch1"]);

        assert_eq!(a1.as_bytes(), a2.as_bytes());
        assert_ne!(a1.as_bytes(), &[0u8; 32]);
        assert_ne!(a1.as_bytes(), b.as_bytes());
        assert_ne!(a1.as_bytes(), c.as_bytes());
    }

    #[test]
    fn derive_public32_prevents_boundary_concatenation_ambiguity() {
        let ikm = [0x11u8; 32];
        let x = derive_public32("ghostshard.v1.coord.derive", &ikm, &[b"ab", b"c"]);
        let y = derive_public32("ghostshard.v1.coord.derive", &ikm, &[b"a", b"bc"]);
        assert_ne!(x, y);
    }

    #[test]
    fn hash32_matches_blake3_reference() {
        let digest = hash32(b"ghostshard");
        assert_eq!(digest, *blake3::hash(b"ghostshard").as_bytes());
    }
}
