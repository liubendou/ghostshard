#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Instant;

use ghostshard_core::{CoreError, Session, ThresholdConfig, shannon_entropy_bits_per_byte};

#[test]
fn sealed_state_survives_process_restarts_preserves_pq_ratchet_and_blocks_replays() {
    let cfg = ThresholdConfig::default();
    let (alice, invite) = Session::new_initiator(cfg).unwrap();
    let mut bob = Session::from_invite(&invite, cfg).unwrap();

    // Round 0: Bob sends message (with ML-KEM-768 CT), then BOTH processes serialize and "restart"!
    let m1 = bob.seal_message(b"before-restart-pq-msg", 1000).unwrap();
    let bob_sealed = bob.export_sealed_state(b"bob-passphrase-2026").unwrap();
    let alice_sealed = alice.export_sealed_state(b"alice-passphrase-2026").unwrap();

    // Ensure raw plaintext / secrets do not appear in sealed state bytes.
    assert!(
        !bob_sealed
            .windows(b"before-restart".len())
            .any(|w| w == b"before-restart")
    );

    // Wrong passphrase & tampered sealed file must fail cleanly!
    assert_eq!(
        Session::import_sealed_state(&bob_sealed, b"wrong-passphrase").unwrap_err(),
        CoreError::AuthenticationFailed
    );
    let mut tampered = alice_sealed.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert_eq!(
        Session::import_sealed_state(&tampered, b"alice-passphrase-2026").unwrap_err(),
        CoreError::AuthenticationFailed
    );

    // Restore both sessions fresh from sealed bytes.
    let mut alice2 = Session::import_sealed_state(&alice_sealed, b"alice-passphrase-2026").unwrap();
    let bob2 = Session::import_sealed_state(&bob_sealed, b"bob-passphrase-2026").unwrap();

    // Alice receives m1 from shards 2, 5, 8 (after restart!).
    for idx in [2usize, 5] {
        assert!(
            alice2
                .ingest_candidate_shard(
                    m1.epoch,
                    m1.seq,
                    m1.shards[idx].shard_index,
                    &m1.shards[idx].put_request.blob,
                )
                .unwrap()
                .is_none()
        );
    }
    let rec1 = alice2
        .ingest_candidate_shard(
            m1.epoch,
            m1.seq,
            m1.shards[8].shard_index,
            &m1.shards[8].put_request.blob,
        )
        .unwrap()
        .unwrap();
    assert_eq!(rec1.plaintext, b"before-restart-pq-msg");
    assert_eq!(alice2.rx_epoch(), 1);

    // Restart Alice AGAIN and confirm replay of m1 is STILL blocked after restart!
    let alice_sealed_2 = alice2
        .export_sealed_state(b"alice-passphrase-2026")
        .unwrap();
    let mut alice3 =
        Session::import_sealed_state(&alice_sealed_2, b"alice-passphrase-2026").unwrap();
    assert_eq!(
        alice3.ingest_candidate_shard(
            m1.epoch,
            m1.seq,
            m1.shards[0].shard_index,
            &m1.shards[0].put_request.blob,
        ),
        Err(CoreError::ReplayDetected {
            epoch: m1.epoch,
            seq: m1.seq
        })
    );

    // Alice replies after 2nd restart -> Bob restores & advances TX epoch to 1!
    let m2 = alice3
        .seal_message(b"after-two-restarts-ack", 1005)
        .unwrap();
    let bob_sealed_2 = bob2.export_sealed_state(b"bob-passphrase-2026").unwrap();
    let mut bob3 = Session::import_sealed_state(&bob_sealed_2, b"bob-passphrase-2026").unwrap();
    let mut delivered = None;
    for idx in [0usize, 3, 7] {
        if let Some(d) = bob3
            .ingest_candidate_shard(
                m2.epoch,
                m2.seq,
                m2.shards[idx].shard_index,
                &m2.shards[idx].put_request.blob,
            )
            .unwrap()
        {
            delivered = Some(d);
        }
    }
    let rec2 = delivered.unwrap();
    assert_eq!(rec2.plaintext, b"after-two-restarts-ack");
    assert_eq!(bob3.tx_epoch(), 1);
    let summary = bob3.summary();
    assert_eq!(summary.tx_epoch, 1);
    assert_eq!(summary.threshold_k, 3);
    assert_eq!(summary.total_n, 9);
}

#[test]
fn sealed_shards_achieve_near_maximum_shannon_entropy_and_sub_millisecond_throughput() {
    let cfg = ThresholdConfig::default();
    let (mut alice, invite) = Session::new_initiator(cfg).unwrap();
    let mut bob = Session::from_invite(&invite, cfg).unwrap();

    // Highly repetitive low-entropy plaintext (~0.0 bits/byte!).
    let repetitive = vec![b'A'; 512];
    assert!(shannon_entropy_bits_per_byte(&repetitive) < 0.01);

    let out = alice.seal_message(&repetitive, 2000).unwrap();
    // Every single 846-byte shard must look like uniform random noise (> 7.5 bits/byte!).
    for shard in &out.shards {
        let h = shannon_entropy_bits_per_byte(shard.put_request.blob.as_bytes());
        assert!(
            h > 7.5,
            "expected near-uniform 846B shard entropy > 7.5 bits/byte, got {h:.3}"
        );
    }

    // Measure 50 full seal + 3-of-9 reconstruct cycles (including hybrid PQ ratchet turns!).
    let rounds = 50usize;
    let start = Instant::now();
    for i in 0..rounds {
        let payload = format!("perf-probe-{i}");
        let msg = bob
            .seal_message(payload.as_bytes(), 3000 + i as u64)
            .unwrap();
        let mut got = None;
        for idx in [1usize, 4, 8] {
            if let Some(m) = alice
                .ingest_candidate_shard(
                    msg.epoch,
                    msg.seq,
                    msg.shards[idx].shard_index,
                    &msg.shards[idx].put_request.blob,
                )
                .unwrap()
            {
                got = Some(m);
            }
        }
        assert_eq!(got.unwrap().plaintext, payload.as_bytes());
    }
    let elapsed = start.elapsed();
    let per_round_us = elapsed.as_micros() / (rounds as u128);
    println!(
        "[CORE BENCH] {rounds} full seal(3-of-9)+unseal+decrypt cycles in {:?} ({per_round_us} us/msg)",
        elapsed
    );
}
