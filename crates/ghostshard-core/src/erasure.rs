use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CoreError;
use crate::kdf;
use crate::shamir::{self, ShamirShare};
use crate::types::{
    PROTOCOL_VERSION, RS_CHUNK_BYTES, RawShardBlob, SHARD_META_BYTES, SHARD_NONCE_BYTES,
    SHARD_PLAINTEXT_BYTES, SHARD_WIRE_BYTES, SecretBytes32, ShardCoordinate, ThresholdConfig,
};

const AAD_PREFIX: &[u8] = b"ghostshard.v1.shard";
const ENVELOPE_MASK_DOMAIN: &str = "ghostshard.v1.envelope_mask";

/// Cryptographic context binding one shard to its exact one-time hopping slot.
#[derive(Clone)]
pub struct ShardSealContext {
    /// Derived one-time 256-bit dead-drop coordinate.
    pub coordinate: ShardCoordinate,
    /// Active ratchet epoch.
    pub ratchet_epoch: u32,
    /// Monotonic message sequence number.
    pub msg_seq: u64,
    /// Shard index (`0..n`).
    pub shard_index: u8,
    /// Per-coordinate 32-byte XChaCha20-Poly1305 key.
    pub shard_aead_key: SecretBytes32,
}

impl fmt::Debug for ShardSealContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShardSealContext")
            .field("coordinate", &self.coordinate)
            .field("ratchet_epoch", &self.ratchet_epoch)
            .field("msg_seq", &self.msg_seq)
            .field("shard_index", &self.shard_index)
            .field("shard_aead_key", &"[REDACTED]")
            .finish()
    }
}

/// Authenticated shard verified at the `protocol-core` boundary.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VerifiedShard {
    #[zeroize(skip)]
    config: ThresholdConfig,
    shard_index: u8,
    shamir_share: ShamirShare,
    envelope_digest: [u8; 32],
    rs_chunk: [u8; RS_CHUNK_BYTES],
}

impl VerifiedShard {
    /// Returns the validated threshold configuration encoded inside this shard.
    pub const fn config(&self) -> ThresholdConfig {
        self.config
    }

    /// Returns this shard's index (`0..n`).
    pub const fn shard_index(&self) -> u8 {
        self.shard_index
    }

    /// Returns the 32-byte BLAKE3 commitment to the full masked envelope.
    pub const fn envelope_digest(&self) -> &[u8; 32] {
        &self.envelope_digest
    }
}

impl fmt::Debug for VerifiedShard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedShard")
            .field("config", &self.config)
            .field("shard_index", &self.shard_index)
            .field("shamir_share", &self.shamir_share)
            .finish()
    }
}

/// Splits a fixed-size encrypted envelope (`k * 736` bytes) into `n` uniform 846-byte AEAD shards.
///
/// Every output shard is IND$-CPA indistinguishable from uniform random bytes (no magic prefix,
/// no cleartext length, no static identity), carries one GF(256) Shamir share of the one-time
/// envelope mask key, and binds its exact coordinate/epoch/seq/index via AEAD AAD.
pub fn shred_envelope(
    envelope: &[u8],
    cfg: ThresholdConfig,
    contexts: &[ShardSealContext],
) -> Result<Vec<RawShardBlob>, CoreError> {
    let expected_len = cfg.envelope_bytes();
    if envelope.len() != expected_len {
        return Err(CoreError::InvalidParameters(
            "envelope length must equal k * RS_CHUNK_BYTES",
        ));
    }
    let n = cfg.total_n() as usize;
    let k = cfg.threshold_k() as usize;
    if contexts.len() != n {
        return Err(CoreError::InvalidParameters(
            "contexts length must equal total shards n",
        ));
    }
    for (idx, ctx) in contexts.iter().enumerate() {
        if usize::from(ctx.shard_index) != idx {
            return Err(CoreError::InvalidParameters(
                "shard seal contexts must be ordered 0..n",
            ));
        }
    }

    // 1. Apply one-time BLAKE3-XOF mask keyed by a fresh CSPRNG 32-byte secret `k_msg`.
    let k_msg = SecretBytes32::random()?;
    let mut masked_envelope = apply_envelope_mask(envelope, &k_msg);
    let envelope_digest = kdf::hash32(&masked_envelope);

    // 2. Threshold-split `k_msg` via constant-time GF(256) Shamir (k, n).
    let shamir_shares = shamir::split_secret(&k_msg, cfg)?;

    // 3. Reed-Solomon (k, n - k) encode the masked envelope into k data + (n - k) parity chunks.
    let (chunk_arrays, remainder) = masked_envelope.as_chunks::<RS_CHUNK_BYTES>();
    if !remainder.is_empty() || chunk_arrays.len() != k {
        masked_envelope.zeroize();
        return Err(CoreError::CryptoFailure(
            "envelope chunk partition mismatch",
        ));
    }
    let original_chunks: Vec<&[u8]> = chunk_arrays.iter().map(|c| c.as_slice()).collect();
    let recovery_chunks = reed_solomon_simd::encode(k, n - k, original_chunks.iter().copied())
        .map_err(|_| CoreError::CryptoFailure("reed-solomon encoding failed"))?;

    // 4. Assemble and AEAD-seal each 806-byte shard plaintext into an exact 846-byte wire blob.
    let envelope_len_u16 = u16::try_from(expected_len)
        .map_err(|_| CoreError::InvalidParameters("envelope length exceeds u16"))?;
    let mut blobs = Vec::with_capacity(n);

    for idx in 0..n {
        let chunk_slice: &[u8] = if idx < k {
            original_chunks[idx]
        } else {
            &recovery_chunks[idx - k]
        };
        if chunk_slice.len() != RS_CHUNK_BYTES {
            masked_envelope.zeroize();
            return Err(CoreError::CryptoFailure("unexpected rs chunk length"));
        }

        let mut plain = [0u8; SHARD_PLAINTEXT_BYTES];
        plain[0] = PROTOCOL_VERSION;
        plain[1] = cfg.threshold_k();
        plain[2] = cfg.total_n();
        plain[3] = idx as u8;
        plain[4..6].copy_from_slice(&envelope_len_u16.to_be_bytes());
        plain[6..38].copy_from_slice(&shamir_shares[idx].y);
        plain[38..SHARD_META_BYTES].copy_from_slice(&envelope_digest);
        plain[SHARD_META_BYTES..].copy_from_slice(chunk_slice);

        let mut nonce_bytes = [0u8; SHARD_NONCE_BYTES];
        getrandom::fill(&mut nonce_bytes)
            .map_err(|_| CoreError::CryptoFailure("os csprng unavailable for shard nonce"))?;

        let cipher = XChaCha20Poly1305::new(contexts[idx].shard_aead_key.as_bytes().into());
        let nonce = XNonce::from(nonce_bytes);
        let aad = build_shard_aad(&contexts[idx]);
        let encrypted = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &plain,
                    aad: &aad,
                },
            )
            .map_err(|_| CoreError::CryptoFailure("shard aead encryption failed"))?;
        plain.zeroize();

        let mut wire = Vec::with_capacity(SHARD_WIRE_BYTES);
        wire.extend_from_slice(&nonce_bytes);
        wire.extend_from_slice(&encrypted);
        if wire.len() != SHARD_WIRE_BYTES {
            masked_envelope.zeroize();
            return Err(CoreError::CryptoFailure("sealed shard wire size mismatch"));
        }
        blobs.push(RawShardBlob::new(wire)?);
    }

    masked_envelope.zeroize();
    Ok(blobs)
}

/// Authenticates and unseals a single untrusted wire shard at the protocol boundary.
pub fn unseal_shard(
    ctx: &ShardSealContext,
    raw: &RawShardBlob,
) -> Result<VerifiedShard, CoreError> {
    if raw.len() != SHARD_WIRE_BYTES {
        return Err(CoreError::AuthenticationFailed);
    }

    let (nonce_slice, ciphertext) = raw.as_bytes().split_at(SHARD_NONCE_BYTES);
    let mut nonce_bytes = [0u8; SHARD_NONCE_BYTES];
    nonce_bytes.copy_from_slice(nonce_slice);

    let cipher = XChaCha20Poly1305::new(ctx.shard_aead_key.as_bytes().into());
    let nonce = XNonce::from(nonce_bytes);
    let aad = build_shard_aad(ctx);
    let mut plain = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::AuthenticationFailed)?;

    if plain.len() != SHARD_PLAINTEXT_BYTES {
        plain.zeroize();
        return Err(CoreError::AuthenticationFailed);
    }

    let version = plain[0];
    let k = plain[1];
    let n = plain[2];
    let shard_index = plain[3];
    let envelope_len = usize::from(u16::from_be_bytes([plain[4], plain[5]]));

    if version != PROTOCOL_VERSION || shard_index != ctx.shard_index {
        plain.zeroize();
        return Err(CoreError::AuthenticationFailed);
    }
    let config = ThresholdConfig::new(k, n).map_err(|_| {
        plain.zeroize();
        CoreError::AuthenticationFailed
    })?;
    if shard_index >= n || envelope_len != config.envelope_bytes() {
        plain.zeroize();
        return Err(CoreError::AuthenticationFailed);
    }

    let mut share_y = [0u8; 32];
    share_y.copy_from_slice(&plain[6..38]);
    let mut envelope_digest = [0u8; 32];
    envelope_digest.copy_from_slice(&plain[38..SHARD_META_BYTES]);
    let mut rs_chunk = [0u8; RS_CHUNK_BYTES];
    rs_chunk.copy_from_slice(&plain[SHARD_META_BYTES..]);
    plain.zeroize();

    Ok(VerifiedShard {
        config,
        shard_index,
        shamir_share: ShamirShare {
            x: shard_index + 1,
            y: share_y,
        },
        envelope_digest,
        rs_chunk,
    })
}

/// Reconstructs the original fixed-size envelope from at least `k` distinct verified shards.
pub fn reconstruct_envelope(
    shards: &[VerifiedShard],
    expected_cfg: ThresholdConfig,
) -> Result<Vec<u8>, CoreError> {
    let k = expected_cfg.threshold_k() as usize;
    let n = expected_cfg.total_n() as usize;

    // Group verified shards by envelope_digest, deduplicating shard_index per group.
    let mut groups: Vec<([u8; 32], Vec<&VerifiedShard>)> = Vec::new();
    let mut total_distinct_indices = [false; 32];
    let mut total_distinct_count = 0usize;

    for shard in shards {
        if shard.config != expected_cfg || usize::from(shard.shard_index) >= n {
            continue;
        }
        let idx = usize::from(shard.shard_index);
        if !total_distinct_indices[idx] {
            total_distinct_indices[idx] = true;
            total_distinct_count += 1;
        }

        if let Some((_, group)) = groups
            .iter_mut()
            .find(|(digest, _)| *digest == shard.envelope_digest)
        {
            if !group.iter().any(|s| s.shard_index == shard.shard_index) {
                group.push(shard);
            }
        } else {
            groups.push((shard.envelope_digest, vec![shard]));
        }
    }

    let chosen = groups.into_iter().find(|(_, group)| group.len() >= k);
    let Some((expected_digest, mut group)) = chosen else {
        if total_distinct_count >= k {
            return Err(CoreError::DigestMismatch);
        }
        return Err(CoreError::InsufficientShards {
            have: total_distinct_count,
            need: k,
        });
    };

    group.sort_by_key(|s| s.shard_index);
    let selected = &group[..k];

    // Partition selected shards into original data chunks (0..k) and recovery parity chunks (k..n).
    let mut original_map: Vec<Option<&[u8]>> = vec![None; k];
    let mut originals_for_rs: Vec<(usize, &[u8])> = Vec::new();
    let mut recoveries_for_rs: Vec<(usize, &[u8])> = Vec::new();

    for shard in selected {
        let idx = usize::from(shard.shard_index);
        if idx < k {
            original_map[idx] = Some(&shard.rs_chunk);
            originals_for_rs.push((idx, &shard.rs_chunk));
        } else {
            recoveries_for_rs.push((idx - k, &shard.rs_chunk));
        }
    }

    let mut masked_envelope = vec![0u8; expected_cfg.envelope_bytes()];
    if originals_for_rs.len() == k {
        for (idx, maybe_chunk) in original_map.iter().enumerate() {
            let chunk = maybe_chunk.ok_or(CoreError::CryptoFailure(
                "missing original shard during assembly",
            ))?;
            let start = idx * RS_CHUNK_BYTES;
            masked_envelope[start..start + RS_CHUNK_BYTES].copy_from_slice(chunk);
        }
    } else {
        let restored = reed_solomon_simd::decode(k, n - k, originals_for_rs, recoveries_for_rs)
            .map_err(|_| CoreError::CryptoFailure("reed-solomon decoding failed"))?;
        for (idx, maybe_chunk) in original_map.iter().enumerate().take(k) {
            let start = idx * RS_CHUNK_BYTES;
            if let Some(chunk) = maybe_chunk {
                masked_envelope[start..start + RS_CHUNK_BYTES].copy_from_slice(chunk);
            } else if let Some(chunk) = restored.get(&idx) {
                if chunk.len() != RS_CHUNK_BYTES {
                    masked_envelope.zeroize();
                    return Err(CoreError::CryptoFailure("restored rs chunk size mismatch"));
                }
                masked_envelope[start..start + RS_CHUNK_BYTES].copy_from_slice(chunk);
            } else {
                masked_envelope.zeroize();
                return Err(CoreError::CryptoFailure(
                    "reed-solomon did not restore required original shard",
                ));
            }
        }
    }

    // Verify full masked envelope commitment before unmasking.
    if kdf::hash32(&masked_envelope) != expected_digest {
        masked_envelope.zeroize();
        return Err(CoreError::DigestMismatch);
    }

    // Reconstruct the one-time mask key `k_msg` via constant-time Shamir interpolation.
    let shamir_shares: Vec<ShamirShare> = selected.iter().map(|s| s.shamir_share.clone()).collect();
    let k_msg = shamir::combine_shares(&shamir_shares, expected_cfg.threshold_k())?;
    let envelope = apply_envelope_mask(&masked_envelope, &k_msg);
    masked_envelope.zeroize();
    Ok(envelope)
}

fn build_shard_aad(ctx: &ShardSealContext) -> [u8; 64] {
    // 19 (prefix) + 32 (coordinate) + 4 (epoch) + 8 (seq) + 1 (shard_index) = 64 bytes exact.
    let mut aad = [0u8; 64];
    aad[0..19].copy_from_slice(AAD_PREFIX);
    aad[19..51].copy_from_slice(ctx.coordinate.as_bytes());
    aad[51..55].copy_from_slice(&ctx.ratchet_epoch.to_be_bytes());
    aad[55..63].copy_from_slice(&ctx.msg_seq.to_be_bytes());
    aad[63] = ctx.shard_index;
    aad
}

fn apply_envelope_mask(input: &[u8], k_msg: &SecretBytes32) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new_derive_key(ENVELOPE_MASK_DOMAIN);
    hasher.update(k_msg.as_bytes());
    let mut xof = hasher.finalize_xof();
    let mut mask = vec![0u8; input.len()];
    xof.fill(&mut mask);
    let out: Vec<u8> = input.iter().zip(mask.iter()).map(|(a, b)| a ^ b).collect();
    mask.zeroize();
    hasher.reset();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf::{derive_key32, derive_public32};
    use crate::types::SHARD_WIRE_BYTES;

    fn make_contexts(cfg: ThresholdConfig, epoch: u32, seq: u64) -> Vec<ShardSealContext> {
        let root = [0x9Au8; 32];
        (0..cfg.total_n())
            .map(|idx| {
                let coord = ShardCoordinate::from_bytes(derive_public32(
                    "ghostshard.v1.test.coord",
                    &root,
                    &[&epoch.to_be_bytes(), &seq.to_be_bytes(), &[idx]],
                ));
                let key = derive_key32(
                    "ghostshard.v1.test.aead",
                    &root,
                    &[&epoch.to_be_bytes(), &seq.to_be_bytes(), &[idx]],
                );
                ShardSealContext {
                    coordinate: coord,
                    ratchet_epoch: epoch,
                    msg_seq: seq,
                    shard_index: idx,
                    shard_aead_key: key,
                }
            })
            .collect()
    }

    #[test]
    fn shred_and_reconstruct_recovers_all_84_subsets_with_constant_846_byte_shards() {
        let cfg = ThresholdConfig::default();
        let contexts = make_contexts(cfg, 0, 1);
        let envelope: Vec<u8> = (0..cfg.envelope_bytes())
            .map(|i| ((i * 37 + 13) % 251) as u8)
            .collect();

        let blobs = shred_envelope(&envelope, cfg, &contexts).unwrap();
        assert_eq!(blobs.len(), 9);
        for blob in &blobs {
            assert_eq!(blob.len(), SHARD_WIRE_BYTES);
            assert_eq!(blob.len(), 846);
        }

        let verified: Vec<VerifiedShard> = contexts
            .iter()
            .zip(blobs.iter())
            .map(|(ctx, blob)| unseal_shard(ctx, blob).unwrap())
            .collect();

        let mut subset_count = 0usize;
        for i in 0..9 {
            for j in (i + 1)..9 {
                for l in (j + 1)..9 {
                    let subset = [
                        verified[i].clone(),
                        verified[j].clone(),
                        verified[l].clone(),
                    ];
                    let recovered = reconstruct_envelope(&subset, cfg).unwrap();
                    assert_eq!(recovered, envelope);
                    subset_count += 1;
                }
            }
        }
        assert_eq!(subsets_check(subset_count), 84);
    }

    fn subsets_check(v: usize) -> usize {
        v
    }

    #[test]
    fn unseal_rejects_bit_flip_truncation_and_cross_coordinate_swap() {
        let cfg = ThresholdConfig::default();
        let contexts = make_contexts(cfg, 1, 7);
        let envelope = vec![0x5Au8; cfg.envelope_bytes()];
        let blobs = shred_envelope(&envelope, cfg, &contexts).unwrap();

        let mut flipped = blobs[0].as_bytes().to_vec();
        flipped[100] ^= 0x01;
        let flipped_blob = RawShardBlob::new(flipped).unwrap();
        assert_eq!(
            unseal_shard(&contexts[0], &flipped_blob).unwrap_err(),
            CoreError::AuthenticationFailed
        );

        let truncated = RawShardBlob::new(blobs[0].as_bytes()[..500].to_vec()).unwrap();
        assert_eq!(
            unseal_shard(&contexts[0], &truncated).unwrap_err(),
            CoreError::AuthenticationFailed
        );

        assert_eq!(
            unseal_shard(&contexts[1], &blobs[0]).unwrap_err(),
            CoreError::AuthenticationFailed
        );
    }

    #[test]
    fn reconstruct_rejects_fewer_than_k_and_deduplicates_duplicate_indices() {
        let cfg = ThresholdConfig::default();
        let contexts = make_contexts(cfg, 0, 2);
        let envelope = vec![0xC3u8; cfg.envelope_bytes()];
        let blobs = shred_envelope(&envelope, cfg, &contexts).unwrap();

        let s0 = unseal_shard(&contexts[0], &blobs[0]).unwrap();
        let s1 = unseal_shard(&contexts[1], &blobs[1]).unwrap();
        let s7 = unseal_shard(&contexts[7], &blobs[7]).unwrap();

        assert_eq!(
            reconstruct_envelope(&[s0.clone(), s0.clone(), s1.clone()], cfg).unwrap_err(),
            CoreError::InsufficientShards { have: 2, need: 3 }
        );

        let recovered = reconstruct_envelope(&[s0.clone(), s0, s1, s7], cfg).unwrap();
        assert_eq!(recovered, envelope);
    }

    #[test]
    fn custom_threshold_2_of_5_and_4_of_10_work_identically() {
        for (k, n) in [(2u8, 5u8), (4u8, 10u8)] {
            let cfg = ThresholdConfig::new(k, n).unwrap();
            let contexts = make_contexts(cfg, 3, 9);
            let envelope = vec![0x3Cu8; cfg.envelope_bytes()];
            let blobs = shred_envelope(&envelope, cfg, &contexts).unwrap();
            assert_eq!(blobs.len(), n as usize);
            assert!(blobs.iter().all(|b| b.len() == SHARD_WIRE_BYTES));

            let parity_only: Vec<VerifiedShard> = ((n - k) as usize..n as usize)
                .map(|i| unseal_shard(&contexts[i], &blobs[i]).unwrap())
                .collect();
            let recovered = reconstruct_envelope(&parity_only, cfg).unwrap();
            assert_eq!(recovered, envelope);
        }
    }
}
