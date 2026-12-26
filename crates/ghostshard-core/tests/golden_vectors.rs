#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use ghostshard_core::erasure::{reconstruct_envelope, shred_envelope, unseal_shard};
use ghostshard_core::shamir::{ShamirShare, combine_shares};
use ghostshard_core::{
    CHUNK_FRAME_MAGIC, COMPACT_PAIRING_INVITE_BYTES, ChunkReassembler, CompactPairingInvite,
    ContentKind, CoordinateRxTracker, CoordinateTxChain, CoreError, PeerRole, RawShardBlob,
    ReassemblyOutcome, SHARD_WIRE_BYTES, SecretBytes32, ShardCoordinate, ThresholdConfig,
    compute_ek_commitment, kdf,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
struct GoldenVectorSuite {
    spec_version: String,
    description: String,
    kdf: KdfVectors,
    shamir_gf256: ShamirVector,
    coordinate_hopping: HoppingVector,
    compact_pairing_gs2: CompactPairingVector,
    shard_unseal_and_reconstruct: ShardReconstructionVector,
    gsf1_chunking: Gsf1ChunkingVector,
    blind_courier_put: CourierSignatureVector,
}

#[derive(Debug, Serialize, Deserialize)]
struct KdfVectors {
    ikm_hex: String,
    derive_key_domain: String,
    derive_key_out_hex: String,
    derive_public_domain: String,
    derive_public_epoch: u32,
    derive_public_seq: u64,
    derive_public_shard_index: u8,
    derive_public_out_hex: String,
    boundary_ab_c_hex: String,
    boundary_a_bc_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct ShamirShareHex {
    x: u8,
    y_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct ShamirVector {
    threshold_k: u8,
    total_n: u8,
    secret_hex: String,
    shares: Vec<ShamirShareHex>,
    test_subset_x: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
struct HoppingShardVector {
    shard_index: u8,
    coordinate_hex: String,
    bep44_salt_hex: String,
    ed25519_vk_hex: String,
    bip340_xonly_hex: String,
    substrate_route_seed_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct HoppingVector {
    root_secret_hex: String,
    role: String,
    threshold_k: u8,
    total_n: u8,
    epoch0_seq0_shards: Vec<HoppingShardVector>,
    advance_mix_secret_hex: String,
    epoch1_seq0_shard0: HoppingShardVector,
}

#[derive(Debug, Serialize, Deserialize)]
struct CompactPairingVector {
    root_secret_hex: String,
    initiator_x25519_pk_hex: String,
    synthetic_ek_bytes_len: usize,
    ek_commitment_hex: String,
    compact_wire_97b_hex: String,
    safety_fingerprint: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct SealedShardVector {
    shard_index: u8,
    wire_846b_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct ShardReconstructionVector {
    root_secret_hex: String,
    epoch: u32,
    seq: u64,
    threshold_k: u8,
    total_n: u8,
    envelope_2208b_blake3_hex: String,
    envelope_2208b_hex: String,
    sealed_shards: Vec<SealedShardVector>,
    reconstruct_indices: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Gsf1ChunkingVector {
    content_kind: String,
    filename: String,
    transfer_id_hex: String,
    payload_utf8: String,
    payload_blake3_hex: String,
    chunk_frames_hex: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct CourierSignatureVector {
    coordinate_hex: String,
    blob_blake3_hex: String,
    signable_89b_hex: String,
    ed25519_vk_hex: String,
    ed25519_sig_hex: String,
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn from_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "hex length must be even");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex byte"))
        .collect()
}

fn from_hex_32(s: &str) -> [u8; 32] {
    from_hex(s).try_into().expect("32-byte hex")
}

fn from_hex_64(s: &str) -> [u8; 64] {
    from_hex(s).try_into().expect("64-byte hex")
}

fn vector_file_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("test-vectors")
        .join("ghostshard-v1.json")
}

fn gf_mul_ref(mut a: u8, mut b: u8) -> u8 {
    let mut acc = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            acc ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1B;
        }
        b >>= 1;
    }
    acc
}

fn generate_suite() -> GoldenVectorSuite {
    // 1. KDF vectors
    let ikm = [0x42u8; 32];
    let dk = kdf::derive_key32("ghostshard.v1.init.i2r.coord", &ikm, &[]);
    let dp = kdf::derive_public32(
        "ghostshard.v1.coord.derive",
        &ikm,
        &[&0u32.to_be_bytes(), &0u64.to_be_bytes(), &[0u8]],
    );
    let b1 = kdf::derive_public32("ghostshard.v1.coord.derive", &ikm, &[b"ab", b"c"]);
    let b2 = kdf::derive_public32("ghostshard.v1.coord.derive", &ikm, &[b"a", b"bc"]);

    // 2. Deterministic GF(256) Shamir (3, 9) polynomial vector:
    //    f_i(x) = secret[i] + c1[i]*x + c2[i]*x^2 over GF(2^8) mod 0x11B.
    let mut shamir_secret = [0u8; 32];
    for (i, slot) in shamir_secret.iter_mut().enumerate() {
        *slot = (i as u8).wrapping_mul(7).wrapping_add(0x11);
    }
    let c1: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(13).wrapping_add(0x3D));
    let c2: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(0xA5));
    let mut shamir_shares = Vec::new();
    for x in 1u8..=9u8 {
        let mut y = [0u8; 32];
        for i in 0..32 {
            // Horner: ((c2 * x) ^ c1) * x ^ secret
            let t1 = gf_mul_ref(c2[i], x) ^ c1[i];
            y[i] = gf_mul_ref(t1, x) ^ shamir_secret[i];
        }
        shamir_shares.push(ShamirShareHex {
            x,
            y_hex: to_hex(&y),
        });
    }

    // 3. Coordinate Hopping vectors
    let root_bytes: [u8; 32] = core::array::from_fn(|i| i as u8);
    let root_secret = SecretBytes32::from_bytes(root_bytes);
    let cfg = ThresholdConfig::default();
    let mut tx = CoordinateTxChain::from_root(&root_secret, PeerRole::Initiator, cfg);
    let (ep0, seq0, targets0) = tx.next_message_targets();
    assert_eq!((ep0, seq0), (0, 0));

    let epoch0_seq0_shards: Vec<HoppingShardVector> = targets0
        .iter()
        .map(|t| HoppingShardVector {
            shard_index: t.shard_index,
            coordinate_hex: to_hex(t.coordinate.as_bytes()),
            bep44_salt_hex: to_hex(&t.coordinate.bep44_salt()),
            ed25519_vk_hex: to_hex(&t.ephemeral_verifying_key),
            bip340_xonly_hex: to_hex(&t.ephemeral_schnorr_xonly_key),
            substrate_route_seed_hex: to_hex(&t.substrate_route_seed),
        })
        .collect();

    let mix_bytes = [0xAAu8; 32];
    let mix_secret = SecretBytes32::from_bytes(mix_bytes);
    tx.advance_epoch(&mix_secret);
    let (ep1, seq1, targets1) = tx.next_message_targets();
    assert_eq!((ep1, seq1), (1, 0));
    let t1_0 = &targets1[0];
    let epoch1_seq0_shard0 = HoppingShardVector {
        shard_index: t1_0.shard_index,
        coordinate_hex: to_hex(t1_0.coordinate.as_bytes()),
        bep44_salt_hex: to_hex(&t1_0.coordinate.bep44_salt()),
        ed25519_vk_hex: to_hex(&t1_0.ephemeral_verifying_key),
        bip340_xonly_hex: to_hex(&t1_0.ephemeral_schnorr_xonly_key),
        substrate_route_seed_hex: to_hex(&t1_0.substrate_route_seed),
    };

    // 4. Compact Pairing (`gs2:`) + Safety Fingerprint vector
    let init_x_pk: [u8; 32] = core::array::from_fn(|i| 0x80u8.wrapping_add(i as u8));
    let synthetic_ek: Vec<u8> = (0..1184usize).map(|i| ((i * 31 + 7) % 256) as u8).collect();
    let ek_commit = compute_ek_commitment(&synthetic_ek);
    let compact = CompactPairingInvite {
        root_secret: root_secret.clone(),
        initiator_x25519_pk: init_x_pk,
        initiator_mlkem768_ek_commitment: ek_commit,
    };
    let compact_wire = compact.to_bytes();
    let safety_fp = compact.safety_fingerprint();

    // 5. Shard Seal / Unseal & 3-of-9 Reconstruction vector
    let envelope: Vec<u8> = (0..cfg.envelope_bytes())
        .map(|i| ((i * 17 + 3) % 251) as u8)
        .collect();
    let contexts: Vec<_> = targets0.iter().map(|t| t.to_seal_context()).collect();
    let blobs = shred_envelope(&envelope, cfg, &contexts).unwrap();
    let sealed_shards: Vec<SealedShardVector> = blobs
        .iter()
        .enumerate()
        .map(|(idx, blob)| SealedShardVector {
            shard_index: idx as u8,
            wire_846b_hex: to_hex(blob.as_bytes()),
        })
        .collect();

    // 6. GSF1 multi-envelope chunking vector (2 deterministic chunks)
    let gsf1_payload = "GhostShard V1.5 open protocol golden chunking test payload — deterministic cross-language verification!".repeat(10);
    let payload_bytes = gsf1_payload.as_bytes();
    let transfer_id: [u8; 16] = core::array::from_fn(|i| 0x10u8 + i as u8);
    let payload_digest = kdf::hash32(payload_bytes);
    let fname = "hello.txt";
    let chunks: Vec<&[u8]> = payload_bytes.chunks(768).collect();
    assert_eq!(chunks.len(), 2);
    let mut chunk_frames_hex = Vec::new();
    for (idx, slice) in chunks.iter().enumerate() {
        let mut frame = Vec::new();
        frame.extend_from_slice(CHUNK_FRAME_MAGIC);
        frame.push(0x01); // ContentKind::Text
        frame.extend_from_slice(&transfer_id);
        frame.extend_from_slice(&(idx as u16).to_be_bytes());
        frame.extend_from_slice(&(chunks.len() as u16).to_be_bytes());
        frame.extend_from_slice(&(payload_bytes.len() as u32).to_be_bytes());
        frame.extend_from_slice(&payload_digest);
        frame.extend_from_slice(&(fname.len() as u16).to_be_bytes());
        frame.extend_from_slice(fname.as_bytes());
        frame.extend_from_slice(slice);
        chunk_frames_hex.push(to_hex(&frame));
    }

    // 7. Blind Courier PUT 89-byte signable + Ed25519 signature vector
    let blob0_bytes = blobs[0].as_bytes();
    let blob0_hash = kdf::hash32(blob0_bytes);
    let mut signable = [0u8; 89];
    signable[0..25].copy_from_slice(b"ghostshard.v1.courier.put");
    signable[25..57].copy_from_slice(targets0[0].coordinate.as_bytes());
    signable[57..89].copy_from_slice(&blob0_hash);
    let sig = targets0[0].sign_payload(&signable).unwrap();

    GoldenVectorSuite {
        spec_version: "ghostshard-v1.5".into(),
        description: "Deterministic cross-language golden test vectors for PROTOCOL.md".into(),
        kdf: KdfVectors {
            ikm_hex: to_hex(&ikm),
            derive_key_domain: "ghostshard.v1.init.i2r.coord".into(),
            derive_key_out_hex: to_hex(dk.as_bytes()),
            derive_public_domain: "ghostshard.v1.coord.derive".into(),
            derive_public_epoch: 0,
            derive_public_seq: 0,
            derive_public_shard_index: 0,
            derive_public_out_hex: to_hex(&dp),
            boundary_ab_c_hex: to_hex(&b1),
            boundary_a_bc_hex: to_hex(&b2),
        },
        shamir_gf256: ShamirVector {
            threshold_k: 3,
            total_n: 9,
            secret_hex: to_hex(&shamir_secret),
            shares: shamir_shares,
            test_subset_x: vec![2, 5, 9],
        },
        coordinate_hopping: HoppingVector {
            root_secret_hex: to_hex(&root_bytes),
            role: "Initiator".into(),
            threshold_k: 3,
            total_n: 9,
            epoch0_seq0_shards,
            advance_mix_secret_hex: to_hex(&mix_bytes),
            epoch1_seq0_shard0,
        },
        compact_pairing_gs2: CompactPairingVector {
            root_secret_hex: to_hex(&root_bytes),
            initiator_x25519_pk_hex: to_hex(&init_x_pk),
            synthetic_ek_bytes_len: synthetic_ek.len(),
            ek_commitment_hex: to_hex(&ek_commit),
            compact_wire_97b_hex: to_hex(&compact_wire),
            safety_fingerprint: safety_fp,
        },
        shard_unseal_and_reconstruct: ShardReconstructionVector {
            root_secret_hex: to_hex(&root_bytes),
            epoch: 0,
            seq: 0,
            threshold_k: 3,
            total_n: 9,
            envelope_2208b_blake3_hex: to_hex(&kdf::hash32(&envelope)),
            envelope_2208b_hex: to_hex(&envelope),
            sealed_shards,
            reconstruct_indices: vec![1, 4, 8],
        },
        gsf1_chunking: Gsf1ChunkingVector {
            content_kind: "text".into(),
            filename: fname.into(),
            transfer_id_hex: to_hex(&transfer_id),
            payload_utf8: gsf1_payload,
            payload_blake3_hex: to_hex(&payload_digest),
            chunk_frames_hex,
        },
        blind_courier_put: CourierSignatureVector {
            coordinate_hex: to_hex(targets0[0].coordinate.as_bytes()),
            blob_blake3_hex: to_hex(&blob0_hash),
            signable_89b_hex: to_hex(&signable),
            ed25519_vk_hex: to_hex(&targets0[0].ephemeral_verifying_key),
            ed25519_sig_hex: to_hex(&sig),
        },
    }
}

#[test]
fn verify_cross_language_golden_test_vectors() {
    let path = vector_file_path();
    if std::env::var("GHOSTSHARD_REGEN_VECTORS").ok().as_deref() == Some("1") {
        let suite = generate_suite();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let json = serde_json::to_string_pretty(&suite).unwrap();
        std::fs::write(&path, format!("{json}\n")).unwrap();
    }

    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("missing golden vector file {}: {e}", path.display()));
    let v: GoldenVectorSuite = serde_json::from_str(&raw).expect("valid golden vector JSON");

    // 1. Verify KDF vectors
    let ikm = from_hex(&v.kdf.ikm_hex);
    let dk = kdf::derive_key32(&v.kdf.derive_key_domain, &ikm, &[]);
    assert_eq!(to_hex(dk.as_bytes()), v.kdf.derive_key_out_hex);
    let dp = kdf::derive_public32(
        &v.kdf.derive_public_domain,
        &ikm,
        &[
            &v.kdf.derive_public_epoch.to_be_bytes(),
            &v.kdf.derive_public_seq.to_be_bytes(),
            &[v.kdf.derive_public_shard_index],
        ],
    );
    assert_eq!(to_hex(&dp), v.kdf.derive_public_out_hex);
    let b1 = kdf::derive_public32(&v.kdf.derive_public_domain, &ikm, &[b"ab", b"c"]);
    let b2 = kdf::derive_public32(&v.kdf.derive_public_domain, &ikm, &[b"a", b"bc"]);
    assert_eq!(to_hex(&b1), v.kdf.boundary_ab_c_hex);
    assert_eq!(to_hex(&b2), v.kdf.boundary_a_bc_hex);
    assert_ne!(b1, b2);

    // 2. Verify GF(256) Shamir Lagrange reconstruction from arbitrary 3-of-9 subset
    let subset: Vec<ShamirShare> = v
        .shamir_gf256
        .test_subset_x
        .iter()
        .map(|&x| {
            let entry = v
                .shamir_gf256
                .shares
                .iter()
                .find(|s| s.x == x)
                .expect("share x exists");
            ShamirShare {
                x: entry.x,
                y: from_hex_32(&entry.y_hex),
            }
        })
        .collect();
    let recovered_secret = combine_shares(&subset, v.shamir_gf256.threshold_k).unwrap();
    assert_eq!(
        to_hex(recovered_secret.as_bytes()),
        v.shamir_gf256.secret_hex
    );

    // 3. Verify Coordinate Hopping vectors (Epoch 0 + Epoch 1 advance)
    let root = SecretBytes32::from_bytes(from_hex_32(&v.coordinate_hopping.root_secret_hex));
    let cfg = ThresholdConfig::new(
        v.coordinate_hopping.threshold_k,
        v.coordinate_hopping.total_n,
    )
    .unwrap();
    let mut tx = CoordinateTxChain::from_root(&root, PeerRole::Initiator, cfg);
    let (_, _, targets0) = tx.next_message_targets();
    assert_eq!(
        targets0.len(),
        v.coordinate_hopping.epoch0_seq0_shards.len()
    );
    for (t, exp) in targets0
        .iter()
        .zip(v.coordinate_hopping.epoch0_seq0_shards.iter())
    {
        assert_eq!(t.shard_index, exp.shard_index);
        assert_eq!(to_hex(t.coordinate.as_bytes()), exp.coordinate_hex);
        assert_eq!(to_hex(&t.coordinate.bep44_salt()), exp.bep44_salt_hex);
        assert_eq!(to_hex(&t.ephemeral_verifying_key), exp.ed25519_vk_hex);
        assert_eq!(to_hex(&t.ephemeral_schnorr_xonly_key), exp.bip340_xonly_hex);
        assert_eq!(
            to_hex(&t.substrate_route_seed),
            exp.substrate_route_seed_hex
        );
    }

    let mix = SecretBytes32::from_bytes(from_hex_32(&v.coordinate_hopping.advance_mix_secret_hex));
    tx.advance_epoch(&mix);
    let (_, _, targets1) = tx.next_message_targets();
    let exp1 = &v.coordinate_hopping.epoch1_seq0_shard0;
    assert_eq!(
        to_hex(targets1[0].coordinate.as_bytes()),
        exp1.coordinate_hex
    );
    assert_eq!(
        to_hex(&targets1[0].ephemeral_verifying_key),
        exp1.ed25519_vk_hex
    );
    assert_eq!(
        to_hex(&targets1[0].ephemeral_schnorr_xonly_key),
        exp1.bip340_xonly_hex
    );

    // 4. Verify Compact Pairing (`gs2:`) 97-byte wire layout + 30-digit safety fingerprint
    let wire_97 = from_hex(&v.compact_pairing_gs2.compact_wire_97b_hex);
    assert_eq!(wire_97.len(), COMPACT_PAIRING_INVITE_BYTES);
    let parsed_compact = CompactPairingInvite::from_bytes(&wire_97).unwrap();
    assert_eq!(
        to_hex(parsed_compact.root_secret.as_bytes()),
        v.compact_pairing_gs2.root_secret_hex
    );
    assert_eq!(
        to_hex(&parsed_compact.initiator_x25519_pk),
        v.compact_pairing_gs2.initiator_x25519_pk_hex
    );
    assert_eq!(
        to_hex(&parsed_compact.initiator_mlkem768_ek_commitment),
        v.compact_pairing_gs2.ek_commitment_hex
    );
    assert_eq!(
        parsed_compact.safety_fingerprint(),
        v.compact_pairing_gs2.safety_fingerprint
    );

    // 5. Verify 846-byte shard unseal + mixed data/parity 3-of-9 reconstruction + tamper rejection
    let rx = CoordinateRxTracker::from_root(&root, PeerRole::Responder, cfg, 8);
    let mut verified = Vec::new();
    for &idx in &v.shard_unseal_and_reconstruct.reconstruct_indices {
        let raw_hex = &v.shard_unseal_and_reconstruct.sealed_shards[usize::from(idx)].wire_846b_hex;
        let raw_bytes = from_hex(raw_hex);
        assert_eq!(raw_bytes.len(), SHARD_WIRE_BYTES);
        let ctx = rx
            .seal_context_for_shard(
                v.shard_unseal_and_reconstruct.epoch,
                v.shard_unseal_and_reconstruct.seq,
                idx,
            )
            .unwrap();
        let shard = unseal_shard(&ctx, &RawShardBlob::new(raw_bytes.clone()).unwrap()).unwrap();
        verified.push(shard);

        // 1-bit flip must fail AEAD authentication immediately!
        let mut tampered = raw_bytes;
        tampered[400] ^= 0x01;
        assert_eq!(
            unseal_shard(&ctx, &RawShardBlob::new(tampered).unwrap()).unwrap_err(),
            CoreError::AuthenticationFailed
        );
    }
    let reconstructed = reconstruct_envelope(&verified, cfg).unwrap();
    assert_eq!(
        to_hex(&reconstructed),
        v.shard_unseal_and_reconstruct.envelope_2208b_hex
    );
    assert_eq!(
        to_hex(&kdf::hash32(&reconstructed)),
        v.shard_unseal_and_reconstruct.envelope_2208b_blake3_hex
    );

    // 6. Verify GSF1 multi-envelope out-of-order reassembly
    let mut reassembler = ChunkReassembler::new();
    let mut assembled = None;
    for hex_frame in v.gsf1_chunking.chunk_frames_hex.iter().rev() {
        let frame = from_hex(hex_frame);
        match reassembler.ingest(&frame).unwrap() {
            ReassemblyOutcome::Partial { .. } => {}
            ReassemblyOutcome::Complete(done) => assembled = Some(done),
        }
    }
    let done = assembled.expect("GSF1 transfer must complete");
    assert_eq!(done.kind, ContentKind::Text);
    assert_eq!(
        done.filename.as_deref(),
        Some(v.gsf1_chunking.filename.as_str())
    );
    assert_eq!(
        std::str::from_utf8(&done.bytes).unwrap(),
        v.gsf1_chunking.payload_utf8
    );
    assert_eq!(
        to_hex(&kdf::hash32(&done.bytes)),
        v.gsf1_chunking.payload_blake3_hex
    );

    // 7. Verify Blind Courier 89-byte Ed25519 write signature (re-deriving signable from blob 0!)
    let coord0 = ShardCoordinate::from_bytes(from_hex_32(&v.blind_courier_put.coordinate_hex));
    assert_eq!(coord0, targets0[0].coordinate);
    let blob0_raw = from_hex(&v.shard_unseal_and_reconstruct.sealed_shards[0].wire_846b_hex);
    let blob0_hash = kdf::hash32(&blob0_raw);
    assert_eq!(to_hex(&blob0_hash), v.blind_courier_put.blob_blake3_hex);
    let mut recomputed_signable = [0u8; 89];
    recomputed_signable[0..25].copy_from_slice(b"ghostshard.v1.courier.put");
    recomputed_signable[25..57].copy_from_slice(coord0.as_bytes());
    recomputed_signable[57..89].copy_from_slice(&blob0_hash);
    assert_eq!(
        to_hex(&recomputed_signable),
        v.blind_courier_put.signable_89b_hex
    );
    let sig = from_hex_64(&v.blind_courier_put.ed25519_sig_hex);
    targets0[0]
        .verify_payload(&recomputed_signable, &sig)
        .unwrap();
}
