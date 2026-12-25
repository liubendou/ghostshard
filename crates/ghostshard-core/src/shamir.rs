use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CoreError;
use crate::types::{MIN_THRESHOLD_K, SecretBytes32, ThresholdConfig};

/// One GF(256) Shamir secret share of a 32-byte key at non-zero evaluation point `x = index + 1`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ShamirShare {
    /// Non-zero x-coordinate in GF(256) (`1..=n`).
    pub x: u8,
    /// Evaluated y-values for each of the 32 secret bytes.
    pub y: [u8; 32],
}

impl std::fmt::Debug for ShamirShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ShamirShare(x={}, y=[REDACTED])", self.x)
    }
}

/// Splits a 32-byte secret into `n` shares over GF(256) with threshold `k`.
///
/// Uses branchless, table-free constant-time GF(256) arithmetic (irreducible polynomial `0x11B`).
/// Any `k` distinct shares reconstruct `secret` exactly; any `< k` shares leak 0 bits of information.
pub fn split_secret(
    secret: &SecretBytes32,
    cfg: ThresholdConfig,
) -> Result<Vec<ShamirShare>, CoreError> {
    let k = cfg.threshold_k() as usize;
    let n = cfg.total_n() as usize;

    // Random coefficients c_1 .. c_{k-1} for each of the 32 secret byte lanes.
    let mut coeffs = vec![0u8; 32 * (k - 1)];
    getrandom::fill(&mut coeffs)
        .map_err(|_| CoreError::CryptoFailure("os csprng unavailable for shamir split"))?;

    let mut shares = Vec::with_capacity(n);
    for idx in 0..n {
        let x = (idx as u8) + 1;
        let mut y = [0u8; 32];
        for (byte_pos, y_slot) in y.iter_mut().enumerate() {
            // Evaluate f(x) = c_0 + c_1*x + ... + c_{k-1}*x^{k-1} via Horner's method.
            let lane_offset = byte_pos * (k - 1);
            let mut acc = 0u8;
            for deg in (0..(k - 1)).rev() {
                acc = gf_mul(acc, x) ^ coeffs[lane_offset + deg];
            }
            acc = gf_mul(acc, x) ^ secret.as_bytes()[byte_pos];
            *y_slot = acc;
        }
        shares.push(ShamirShare { x, y });
    }

    coeffs.zeroize();
    Ok(shares)
}

/// Reconstructs the 32-byte secret from at least `k` distinct shares via Lagrange interpolation at `x = 0`.
pub fn combine_shares(shares: &[ShamirShare], threshold_k: u8) -> Result<SecretBytes32, CoreError> {
    if threshold_k < MIN_THRESHOLD_K {
        return Err(CoreError::InvalidParameters("threshold k must be >= 2"));
    }
    let k = threshold_k as usize;
    if shares.len() < k {
        return Err(CoreError::InsufficientShards {
            have: shares.len(),
            need: k,
        });
    }

    // Use the first `k` shares and validate non-zero, pairwise distinct x-coordinates.
    let active = &shares[..k];
    let mut seen = [false; 256];
    for share in active {
        if share.x == 0 {
            return Err(CoreError::InvalidParameters(
                "shamir share x-coordinate must be non-zero",
            ));
        }
        let slot = usize::from(share.x);
        if seen[slot] {
            return Err(CoreError::InvalidParameters(
                "duplicate shamir share x-coordinate",
            ));
        }
        seen[slot] = true;
    }

    // Precompute Lagrange basis coefficients lambda_j(0) = prod_{m != j} (x_m / (x_j ^ x_m)).
    let mut lambdas = vec![0u8; k];
    for j in 0..k {
        let xj = active[j].x;
        let mut num = 1u8;
        let mut den = 1u8;
        for (m, other) in active.iter().enumerate() {
            if m != j {
                num = gf_mul(num, other.x);
                den = gf_mul(den, xj ^ other.x);
            }
        }
        lambdas[j] = gf_mul(num, gf_inv(den));
    }

    let mut out = [0u8; 32];
    for (byte_pos, out_byte) in out.iter_mut().enumerate() {
        let mut acc = 0u8;
        for (j, share) in active.iter().enumerate() {
            acc ^= gf_mul(share.y[byte_pos], lambdas[j]);
        }
        *out_byte = acc;
    }

    lambdas.zeroize();
    let secret = SecretBytes32::from_bytes(out);
    out.zeroize();
    Ok(secret)
}

/// Branchless, table-free multiplication in GF(2^8) modulo `x^8 + x^4 + x^3 + x + 1` (`0x11B`).
#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc = 0u8;
    for _ in 0..8 {
        let lsb_mask = 0u8.wrapping_sub(b & 1);
        acc ^= a & lsb_mask;
        let hi_mask = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1B & hi_mask);
        b >>= 1;
    }
    acc
}

/// Constant-time multiplicative inverse in GF(2^8) via Fermat's Little Theorem: `a^-1 = a^254`.
/// Returns 0 for `a == 0`.
#[inline]
fn gf_inv(a: u8) -> u8 {
    let x2 = gf_mul(a, a);
    let x3 = gf_mul(x2, a);
    let x6 = gf_mul(x3, x3);
    let x7 = gf_mul(x6, a);
    let x14 = gf_mul(x7, x7);
    let x15 = gf_mul(x14, a);
    let x30 = gf_mul(x15, x15);
    let x60 = gf_mul(x30, x30);
    let x120 = gf_mul(x60, x60);
    let x127 = gf_mul(x120, x7);
    gf_mul(x127, x127)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn gf256_inverse_identity_holds_for_all_255_nonzero_elements() {
        assert_eq!(gf_inv(0), 0);
        for a in 1u8..=255u8 {
            assert_eq!(gf_mul(a, gf_inv(a)), 1, "inverse failed for {a}");
        }
    }

    #[test]
    fn split_and_combine_recovers_secret_for_all_84_subsets_of_3_of_9() {
        let secret = SecretBytes32::from_bytes([
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54,
            0x32, 0x10, 0x00, 0xFF, 0xAA, 0x55, 0x13, 0x37, 0x42, 0x99, 0xDE, 0xAD, 0xBE, 0xEF,
            0xCA, 0xFE, 0xBA, 0xBE,
        ]);
        let cfg = ThresholdConfig::default();
        let shares = split_secret(&secret, cfg).unwrap();
        assert_eq!(shares.len(), 9);

        let mut subsets = 0usize;
        for i in 0..9 {
            for j in (i + 1)..9 {
                for l in (j + 1)..9 {
                    let subset = [shares[i].clone(), shares[j].clone(), shares[l].clone()];
                    let recovered = combine_shares(&subset, 3).unwrap();
                    assert_eq!(recovered.as_bytes(), secret.as_bytes());
                    subsets += 1;
                }
            }
        }
        assert_eq!(subsets, 84);
    }

    #[test]
    fn combine_rejects_insufficient_duplicate_and_zero_x_shares() {
        let secret = SecretBytes32::from_bytes([0x77; 32]);
        let cfg = ThresholdConfig::default();
        let shares = split_secret(&secret, cfg).unwrap();

        assert_eq!(
            combine_shares(&shares[..2], 3).unwrap_err(),
            CoreError::InsufficientShards { have: 2, need: 3 }
        );

        let dup = [shares[0].clone(), shares[0].clone(), shares[1].clone()];
        assert!(matches!(
            combine_shares(&dup, 3),
            Err(CoreError::InvalidParameters(_))
        ));

        let mut zero_share = shares[0].clone();
        zero_share.x = 0;
        let with_zero = [zero_share, shares[1].clone(), shares[2].clone()];
        assert!(matches!(
            combine_shares(&with_zero, 3),
            Err(CoreError::InvalidParameters(_))
        ));
    }

    #[test]
    fn share_debug_is_redacted() {
        let share = ShamirShare {
            x: 1,
            y: [0xAB; 32],
        };
        let dbg = format!("{share:?}");
        assert_eq!(dbg, "ShamirShare(x=1, y=[REDACTED])");
    }

    proptest! {
        #[test]
        fn prop_random_secret_recovers_across_thresholds(
            secret_bytes in any::<[u8; 32]>(),
            k in 2u8..=5u8,
            extra in 1u8..=5u8,
        ) {
            let n = k + extra;
            let cfg = ThresholdConfig::new(k, n).map_err(|e| TestCaseError::fail(e.to_string()))?;
            let secret = SecretBytes32::from_bytes(secret_bytes);
            let shares = split_secret(&secret, cfg).map_err(|e| TestCaseError::fail(e.to_string()))?;
            let tail = &shares[(n - k) as usize..];
            let recovered = combine_shares(tail, k).map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert_eq!(recovered.as_bytes(), secret.as_bytes());
        }
    }
}
