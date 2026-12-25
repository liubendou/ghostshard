#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ghostshard_core::{
    CoreError, ProtocolEvent, RawShardBlob, SHARD_WIRE_BYTES, Session, ShardRejectReason,
    ThresholdConfig,
};

#[test]
fn drop_6_shards_and_inject_poisoned_swapped_truncated_blobs_still_reconstructs_cleanly() {
    let cfg = ThresholdConfig::default();
    let (mut alice, invite) = Session::new_initiator(cfg).unwrap();
    let mut bob = Session::from_invite(&invite, cfg).unwrap();

    let secret_msg = b"top-secret zero-server message under active byzantine poisoning";
    let out = alice.seal_message(secret_msg, 1_766_701_000).unwrap();

    // 1. Inject 6 distinct malicious / poisoned blobs at indices 0, 1, 2, 3, 4, 5:
    //    - random garbage of exact 846 bytes
    let garbage = RawShardBlob::new(vec![0xFFu8; SHARD_WIRE_BYTES]).unwrap();
    assert_eq!(
        bob.ingest_candidate_shard(out.epoch, out.seq, 0, &garbage),
        Err(CoreError::AuthenticationFailed)
    );

    //    - 1-bit flipped valid shard 1
    let mut bit_flipped = out.shards[1].put_request.blob.as_bytes().to_vec();
    bit_flipped[400] ^= 0x80;
    let flipped_blob = RawShardBlob::new(bit_flipped).unwrap();
    assert_eq!(
        bob.ingest_candidate_shard(out.epoch, out.seq, 1, &flipped_blob),
        Err(CoreError::AuthenticationFailed)
    );

    //    - truncated valid shard 2
    let truncated =
        RawShardBlob::new(out.shards[2].put_request.blob.as_bytes()[..200].to_vec()).unwrap();
    assert_eq!(
        bob.ingest_candidate_shard(out.epoch, out.seq, 2, &truncated),
        Err(CoreError::AuthenticationFailed)
    );

    //    - cross-index smuggled valid shard (shard 8 placed into shard 3's slot)
    assert_eq!(
        bob.ingest_candidate_shard(out.epoch, out.seq, 3, &out.shards[8].put_request.blob),
        Err(CoreError::AuthenticationFailed)
    );

    //    - cross-message valid shard (message #1's shard 4 placed into message #0's slot)
    let out2 = alice
        .seal_message(b"second-message", 1_766_701_001)
        .unwrap();
    assert_eq!(
        bob.ingest_candidate_shard(out.epoch, out.seq, 4, &out2.shards[4].put_request.blob),
        Err(CoreError::AuthenticationFailed)
    );

    // 2. Now deliver ONLY 3 surviving honest parity shards (6, 7, 8) — shards 0..=5 were lost/poisoned!
    assert!(
        bob.ingest_candidate_shard(out.epoch, out.seq, 6, &out.shards[6].put_request.blob)
            .unwrap()
            .is_none()
    );
    // Only 1 shard so far -> probe_requests should skip already-verified shard 6!
    let slot0 = bob
        .probe_requests()
        .into_iter()
        .find(|p| p.epoch == out.epoch && p.seq == out.seq)
        .unwrap();
    assert!(!slot0.requests.iter().any(|r| r.shard_index == 6));

    // 2nd honest shard -> still < k (need 3).
    assert!(
        bob.ingest_candidate_shard(out.epoch, out.seq, 7, &out.shards[7].put_request.blob)
            .unwrap()
            .is_none()
    );

    // 3rd honest shard -> instant 100% lossless reconstruction!
    let delivered = bob
        .ingest_candidate_shard(out.epoch, out.seq, 8, &out.shards[8].put_request.blob)
        .unwrap()
        .expect("3rd surviving shard must reconstruct despite 5 poisoned attempts");
    assert_eq!(delivered.plaintext, secret_msg);
    assert_eq!(delivered.used_shard_indices, vec![6, 7, 8]);

    // 3. Replaying any shard of the already-delivered message must return ReplayDetected.
    assert_eq!(
        bob.ingest_candidate_shard(out.epoch, out.seq, 0, &out.shards[0].put_request.blob),
        Err(CoreError::ReplayDetected {
            epoch: out.epoch,
            seq: out.seq
        })
    );

    // 4. Verify telemetry recorded rejections cleanly without leaking secrets or plaintext.
    let events = bob.drain_events();
    let reject_count = events
        .iter()
        .filter(|e| matches!(e, ProtocolEvent::ShardRejected { .. }))
        .count();
    assert!(reject_count >= 6);
    assert!(events.iter().any(|e| matches!(
        e,
        ProtocolEvent::ShardRejected {
            reason: ShardRejectReason::Replay,
            ..
        }
    )));
    let dbg = format!("{events:?}");
    assert!(!dbg.contains("top-secret"));
}

#[test]
fn fewer_than_k_shards_never_reconstructs_and_repeated_plaintext_has_no_pattern_leakage() {
    let cfg = ThresholdConfig::default();
    let (mut alice, invite) = Session::new_initiator(cfg).unwrap();
    let mut bob = Session::from_invite(&invite, cfg).unwrap();

    let m1 = alice.seal_message(b"identical message", 1000).unwrap();
    let m2 = alice.seal_message(b"identical message", 1000).unwrap();

    // Only 2 shards (< k=3) fed -> must NEVER yield a message.
    assert!(
        bob.ingest_candidate_shard(m1.epoch, m1.seq, 0, &m1.shards[0].put_request.blob)
            .unwrap()
            .is_none()
    );
    assert!(
        bob.ingest_candidate_shard(m1.epoch, m1.seq, 1, &m1.shards[1].put_request.blob)
            .unwrap()
            .is_none()
    );

    // Compare wire bytes of two encryptions of identical plaintext: coordinates and ciphertexts differ
    // completely, with Hamming distance near 50% (statistical indistinguishability check).
    let mut differing_bits = 0usize;
    let total_bits = SHARD_WIRE_BYTES * 8;
    for (&a, &b) in m1.shards[0]
        .put_request
        .blob
        .as_bytes()
        .iter()
        .zip(m2.shards[0].put_request.blob.as_bytes().iter())
    {
        differing_bits += (a ^ b).count_ones() as usize;
    }
    let diff_ratio = differing_bits as f64 / total_bits as f64;
    assert!(
        (0.45..=0.55).contains(&diff_ratio),
        "expected ~50% bit difference between identical plaintexts, got {:.3}",
        diff_ratio
    );
    assert_ne!(
        m1.shards[0].put_request.coordinate,
        m2.shards[0].put_request.coordinate
    );
}

#[test]
fn deserializing_invalid_threshold_config_or_raw_shard_blob_never_bypasses_invariants() {
    assert!(serde_json::from_str::<ThresholdConfig>(r#"{"k":1,"n":9}"#).is_err());
    assert!(serde_json::from_str::<ThresholdConfig>(r#"{"k":9,"n":9}"#).is_err());
    assert!(serde_json::from_str::<ThresholdConfig>(r#"{"k":3,"n":40}"#).is_err());
    assert!(serde_json::from_str::<ThresholdConfig>(r#"{"k":3,"n":9}"#).is_ok());

    assert!(serde_json::from_str::<RawShardBlob>("[]").is_err());
    let oversized = vec![0u8; 2_000];
    let oversized_json = serde_json::to_string(&oversized).unwrap();
    assert!(serde_json::from_str::<RawShardBlob>(&oversized_json).is_err());
}
