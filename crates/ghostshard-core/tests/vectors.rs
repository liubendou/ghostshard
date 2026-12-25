#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ghostshard_core::{SHARD_WIRE_BYTES, Session, ThresholdConfig};

#[test]
fn wire_shard_length_is_strictly_invariant_across_empty_tiny_large_and_pq_messages() {
    let cfg = ThresholdConfig::default();
    let (mut alice, invite) = Session::new_initiator(cfg).unwrap();
    let mut bob = Session::from_invite(&invite, cfg).unwrap();

    // Bob's first message carries ML-KEM-768 ciphertext (1088B).
    let pq_turn = bob.seal_message(b"", 1).unwrap();
    assert!(pq_turn.carried_pq_ratchet);
    assert!(
        pq_turn
            .shards
            .iter()
            .all(|s| s.put_request.blob.len() == SHARD_WIRE_BYTES)
    );

    // Tiny 1-byte message without PQ extension.
    let tiny = alice.seal_message(b"x", 2).unwrap();
    assert!(
        tiny.shards
            .iter()
            .all(|s| s.put_request.blob.len() == SHARD_WIRE_BYTES)
    );

    // Large 2,000-byte message near capacity ceiling.
    let large_payload = vec![b'Z'; 2_000];
    let large = alice.seal_message(&large_payload, 3).unwrap();
    assert!(
        large
            .shards
            .iter()
            .all(|s| s.put_request.blob.len() == SHARD_WIRE_BYTES)
    );

    // Verify zero fixed magic-byte prefix across independent sealed shards.
    let prefix_a = &tiny.shards[0].put_request.blob.as_bytes()[..4];
    let prefix_b = &large.shards[0].put_request.blob.as_bytes()[..4];
    let prefix_c = &pq_turn.shards[0].put_request.blob.as_bytes()[..4];
    assert_ne!(prefix_a, prefix_b);
    assert_ne!(prefix_a, prefix_c);
}

#[test]
fn custom_threshold_2_of_6_end_to_end_session_works() {
    let cfg = ThresholdConfig::new(2, 6).unwrap();
    let (mut alice, invite) = Session::new_initiator(cfg).unwrap();
    let mut bob = Session::from_invite(&invite, cfg).unwrap();

    let out = bob.seal_message(b"custom-2-of-6-pq", 42).unwrap();
    assert_eq!(out.shards.len(), 6);
    assert!(
        out.shards
            .iter()
            .all(|s| s.put_request.blob.len() == SHARD_WIRE_BYTES)
    );

    // Any 2 parity shards (indices 4 and 5) reconstruct cleanly!
    assert!(
        alice
            .ingest_candidate_shard(out.epoch, out.seq, 4, &out.shards[4].put_request.blob)
            .unwrap()
            .is_none()
    );
    let rec = alice
        .ingest_candidate_shard(out.epoch, out.seq, 5, &out.shards[5].put_request.blob)
        .unwrap()
        .unwrap();
    assert_eq!(rec.plaintext, b"custom-2-of-6-pq");
    assert_eq!(rec.used_shard_indices, vec![4, 5]);
}
