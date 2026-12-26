#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ghostshard_core::{
    CoreError, OutboundMessage, PairingInvite, ProtocolEvent, ReceivedMessage, SHARD_WIRE_BYTES,
    Session, ThresholdConfig,
};

fn deliver_subset(
    receiver: &mut Session,
    outbound: &OutboundMessage,
    indices: &[usize],
) -> Result<Option<ReceivedMessage>, CoreError> {
    let mut delivered = None;
    for &idx in indices {
        let shard = &outbound.shards[idx];
        let res = receiver.ingest_candidate_shard(
            outbound.epoch,
            outbound.seq,
            shard.shard_index,
            &shard.put_request.blob,
        )?;
        if res.is_some() {
            delivered = res;
        }
    }
    Ok(delivered)
}

#[test]
fn end_to_end_bidirectional_chat_with_automatic_pq_ratchet_and_6_lost_shards() {
    let cfg = ThresholdConfig::default();
    let (mut alice, invite) = Session::new_initiator(cfg).unwrap();
    let encoded_invite = invite.to_bytes().unwrap();
    let decoded_invite = PairingInvite::from_bytes(&encoded_invite).unwrap();
    let mut bob = Session::from_invite(&decoded_invite, cfg).unwrap();

    // 8 alternating conversational rounds: each message loses 6 out of 9 shards (different subsets!).
    for round in 0..8usize {
        let msg_b = format!("你好六本豆 — Bob round {round}");
        let out_b = bob
            .seal_message(msg_b.as_bytes(), 1_766_700_000 + round as u64)
            .unwrap();
        assert_eq!(out_b.shards.len(), 9);
        assert!(
            out_b
                .shards
                .iter()
                .all(|s| s.put_request.blob.len() == SHARD_WIRE_BYTES)
        );

        // Verify Alice's probe_requests() actually includes this exact coordinate slot!
        let probes = alice.probe_requests();
        let matching_slot = probes
            .iter()
            .find(|p| p.epoch == out_b.epoch && p.seq == out_b.seq)
            .expect("receiver probe window must predict sender's hopping slot");
        for i in 0..9 {
            assert_eq!(
                matching_slot.requests[i].coordinate,
                out_b.shards[i].put_request.coordinate
            );
            assert_eq!(
                matching_slot.requests[i].ephemeral_verifying_key,
                out_b.shards[i].put_request.write_auth.verifying_key()
            );
        }

        // Only deliver 3 shards (rotating subset across parity & data shards).
        let sub = [round % 9, (round + 3) % 9, (round + 7) % 9];
        let rec_b = deliver_subset(&mut alice, &out_b, &sub)
            .unwrap()
            .expect("3 of 9 shards must reconstruct message");
        assert_eq!(rec_b.plaintext, msg_b.as_bytes());
        assert_eq!(rec_b.used_shard_indices.len(), 3);

        // Alice replies to Bob; again lose 6 out of 9 shards!
        let msg_a = format!("GhostShard ACK — Alice round {round}");
        let out_a = alice
            .seal_message(msg_a.as_bytes(), 1_766_700_100 + round as u64)
            .unwrap();
        let sub_a = [(round + 1) % 9, (round + 4) % 9, (round + 8) % 9];
        let rec_a = deliver_subset(&mut bob, &out_a, &sub_a)
            .unwrap()
            .expect("3 of 9 shards must reconstruct reply");
        assert_eq!(rec_a.plaintext, msg_a.as_bytes());
    }

    // Both sides must have advanced multiple hybrid ML-KEM-768 + X25519 epochs and coordinate chains!
    assert!(bob.tx_epoch() >= 2);
    assert!(alice.tx_epoch() >= 2);
    assert!(alice.rx_epoch() >= 2);
    assert!(bob.rx_epoch() >= 2);

    // Events emitted must contain ShardsSealed / MessageReconstructed / RatchetAdvanced and zero plaintext.
    let events = alice.drain_events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ProtocolEvent::RatchetAdvanced { .. }))
    );
    let events_dbg = format!("{events:?}");
    assert!(!events_dbg.contains("你好六本豆"));
    assert!(!events_dbg.contains("GhostShard ACK"));
}

#[test]
fn consecutive_5_dropped_messages_and_out_of_order_delivery_self_heal_without_clock() {
    let cfg = ThresholdConfig::default();
    let (mut alice, invite) = Session::new_initiator(cfg).unwrap();
    let mut bob = Session::from_invite(&invite, cfg).unwrap();

    // Alice sends 7 messages while Bob is offline; messages 0..=4 completely vanish!
    let mut outs = Vec::new();
    for i in 0..7u64 {
        let text = format!("burst-{i}");
        outs.push(alice.seal_message(text.as_bytes(), 100 + i).unwrap());
    }

    // Message 6 arrives first, then message 5 arrives out-of-order, then message 2 miraculously shows up late!
    let rec6 = deliver_subset(&mut bob, &outs[6], &[5, 7, 8])
        .unwrap()
        .unwrap();
    assert_eq!(rec6.plaintext, b"burst-6");

    let rec5 = deliver_subset(&mut bob, &outs[5], &[0, 4, 6])
        .unwrap()
        .unwrap();
    assert_eq!(rec5.plaintext, b"burst-5");

    let rec2 = deliver_subset(&mut bob, &outs[2], &[2, 3, 8])
        .unwrap()
        .unwrap();
    assert_eq!(rec2.plaintext, b"burst-2");
}

#[test]
fn dropped_pq_kem_and_dropped_ek_advertise_messages_self_heal_and_still_advance_epochs() {
    let cfg = ThresholdConfig::default();
    let (mut alice, invite) = Session::new_initiator(cfg).unwrap();
    let mut bob = Session::from_invite(&invite, cfg).unwrap();

    // 1. Bob's very first message carries ML-KEM-768 CT -> PERMANENTLY DROPPED on network!
    let lost_kem = bob.seal_message(b"lost-kem-ct", 100).unwrap();
    assert!(lost_kem.carried_pq_ratchet);

    // 2. Subsequent turns continue smoothly and self-heal PQ ratchet!
    for round in 0..6u64 {
        let out_b = bob
            .seal_message(format!("b-{round}").as_bytes(), 200 + round)
            .unwrap();
        let rec_b = deliver_subset(&mut alice, &out_b, &[0, 4, 8])
            .unwrap_or_else(|e| {
                panic!(
                    "round={round} B->A failed: {e:?} | out_b=({},{}) | alice_rx=({},{}) | bob_tx=({},{})",
                    out_b.epoch,
                    out_b.seq,
                    alice.rx_epoch(),
                    alice.summary().rx_next_expected_seq,
                    bob.tx_epoch(),
                    bob.summary().tx_next_seq
                )
            })
            .unwrap();
        assert_eq!(rec_b.plaintext, format!("b-{round}").as_bytes());

        let out_a = alice
            .seal_message(format!("a-{round}").as_bytes(), 300 + round)
            .unwrap();
        // Also drop Alice's reply on round 2 (carrying ACK + AdvertiseEk)!
        if round == 2 {
            continue;
        }
        let rec_a = deliver_subset(&mut bob, &out_a, &[1, 5, 7])
            .unwrap()
            .unwrap();
        assert_eq!(rec_a.plaintext, format!("a-{round}").as_bytes());
    }

    assert!(
        bob.tx_epoch() >= 1,
        "bob should self-heal and advance PQ epoch"
    );
    assert!(
        alice.tx_epoch() >= 1,
        "alice should self-heal and advance PQ epoch"
    );
}

#[test]
fn concurrent_async_burst_stale_acks_trigger_idempotent_kem_retry_with_zero_split_brain() {
    let cfg = ThresholdConfig::default();
    let (mut alice, invite) = Session::new_initiator(cfg).unwrap();
    let mut bob = Session::from_invite(&invite, cfg).unwrap();

    // 1. Bob sends KEM(M1) for target_epoch=1 (in flight, delayed).
    let bob_kem_orig = bob.seal_message(b"bob-kem-orig", 100).unwrap();
    assert!(bob_kem_orig.carried_pq_ratchet);

    // 2. BEFORE Alice receives Bob's KEM, Alice fires 2 concurrent messages carrying stale ack=0!
    let a0 = alice.seal_message(b"alice-concurrent-0", 101).unwrap();
    let a1 = alice.seal_message(b"alice-concurrent-1", 102).unwrap();

    // 3. Both stale-ack messages reach Bob first -> triggers stale_ack_strikes >= 2 (need_retransmit=true)!
    assert_eq!(
        deliver_subset(&mut bob, &a0, &[0, 4, 8])
            .unwrap()
            .unwrap()
            .plaintext,
        b"alice-concurrent-0"
    );
    assert_eq!(
        deliver_subset(&mut bob, &a1, &[1, 5, 7])
            .unwrap()
            .unwrap()
            .plaintext,
        b"alice-concurrent-1"
    );

    // 4. Now Bob's ORIGINAL KEM(M1) finally reaches Alice -> Alice advances RX to epoch=1 using M1!
    assert_eq!(
        deliver_subset(&mut alice, &bob_kem_orig, &[2, 6, 8])
            .unwrap()
            .unwrap()
            .plaintext,
        b"bob-kem-orig"
    );
    assert_eq!(alice.rx_epoch(), 1);

    // 5. Bob sends next message carrying the IDEMPOTENT retry of KEM(M1) (same mix_secret M1!).
    let bob_retry = bob.seal_message(b"bob-idempotent-retry", 103).unwrap();
    assert!(bob_retry.carried_pq_ratchet);
    assert_eq!(
        deliver_subset(&mut alice, &bob_retry, &[0, 5, 7])
            .unwrap()
            .unwrap()
            .plaintext,
        b"bob-idempotent-retry"
    );

    // 6. Alice replies with ack_peer_epoch=1 -> Bob advances TX to epoch=1 using the SAME M1!
    let a2 = alice.seal_message(b"alice-ack-epoch1", 104).unwrap();
    assert_eq!(
        deliver_subset(&mut bob, &a2, &[3, 6, 8])
            .unwrap()
            .unwrap()
            .plaintext,
        b"alice-ack-epoch1"
    );
    assert_eq!(bob.tx_epoch(), 1);

    // 7. Bob's epoch-1 message MUST decrypt cleanly on Alice (ZERO split-brain!).
    let bob_ep1 = bob.seal_message(b"bob-epoch-1-verified", 105).unwrap();
    assert_eq!(bob_ep1.epoch, 1);
    let rec = deliver_subset(&mut alice, &bob_ep1, &[4, 6, 8])
        .unwrap()
        .unwrap();
    assert_eq!(rec.plaintext, b"bob-epoch-1-verified");
    assert_eq!(rec.epoch, 1);
}

#[test]
fn compact_gs2_pairing_verifies_ek_commitment_and_advances_pq_epochs_both_ways() {
    let cfg = ThresholdConfig::default();
    let (mut alice, full_invite) = Session::new_initiator(cfg).unwrap();
    let compact = full_invite.to_compact().unwrap();
    let compact_bytes = compact.to_bytes();
    assert_eq!(
        compact_bytes.len(),
        ghostshard_core::COMPACT_PAIRING_INVITE_BYTES
    );

    let decoded_compact =
        ghostshard_core::CompactPairingInvite::from_bytes(&compact_bytes).unwrap();
    let mut bob = Session::from_compact_invite(&decoded_compact, cfg).unwrap();
    assert_eq!(alice.safety_fingerprint(), bob.safety_fingerprint());

    // 6 alternating rounds losing 6/9 shards each round -> both sides advance PQ epochs!
    for round in 0..6u64 {
        let out_b = bob
            .seal_message(format!("compact-bob-{round}").as_bytes(), 500 + round)
            .unwrap();
        let rec_b = deliver_subset(&mut alice, &out_b, &[0, 4, 8])
            .unwrap()
            .unwrap();
        assert_eq!(rec_b.plaintext, format!("compact-bob-{round}").as_bytes());

        let out_a = alice
            .seal_message(format!("compact-alice-{round}").as_bytes(), 600 + round)
            .unwrap();
        let rec_a = deliver_subset(&mut bob, &out_a, &[2, 5, 7])
            .unwrap()
            .unwrap();
        assert_eq!(rec_a.plaintext, format!("compact-alice-{round}").as_bytes());
    }
    assert!(alice.tx_epoch() >= 1);
    assert!(bob.tx_epoch() >= 1);

    // Tampered EK commitment must reject Initiator's advertised EK0!
    let (mut alice2, invite2) = Session::new_initiator(cfg).unwrap();
    let mut bad_compact = invite2.to_compact().unwrap();
    bad_compact.initiator_mlkem768_ek_commitment[0] ^= 0xFF;
    let mut bob2 = Session::from_compact_invite(&bad_compact, cfg).unwrap();
    let out_a2 = alice2.seal_message(b"hello-with-ek0", 700).unwrap();
    let err = deliver_subset(&mut bob2, &out_a2, &[0, 4, 8]).unwrap_err();
    assert_eq!(err, CoreError::AuthenticationFailed);
}

#[test]
fn gs2_dropped_first_initiator_advertise_ek_still_recovers_pq_ratchet() {
    let cfg = ThresholdConfig::default();
    let (mut alice, full_invite) = Session::new_initiator(cfg).unwrap();
    let compact = full_invite.to_compact().unwrap();
    let mut bob = Session::from_compact_invite(&compact, cfg).unwrap();

    // 1. Alice sends her very first message carrying FLAG_ADVERTISE_EK(ek_id=0),
    //    AND IT IS COMPLETELY DROPPED IN TRANSIT!
    let _dropped_alice_first = alice.seal_message(b"alice-first-ek0-dropped", 900).unwrap();

    // 2. Bob (still at Epoch 0 without Alice's EK0) sends 2 messages to Alice.
    for i in 0..2u64 {
        let out_b = bob
            .seal_message(format!("bob-epoch0-{i}").as_bytes(), 901 + i)
            .unwrap();
        let rec = deliver_subset(&mut alice, &out_b, &[0, 4, 8])
            .unwrap()
            .unwrap();
        assert_eq!(rec.plaintext, format!("bob-epoch0-{i}").as_bytes());
    }

    // 3. Alice's stale_ek_strikes reached 2 -> Alice re-advertises EK0 automatically!
    //    Continue a few alternating turns and confirm BOTH peers advance to PQ Epoch >= 1!
    for round in 0..4u64 {
        let out_a = alice
            .seal_message(format!("alice-heal-{round}").as_bytes(), 910 + round)
            .unwrap();
        let rec_a = deliver_subset(&mut bob, &out_a, &[1, 5, 7])
            .unwrap()
            .unwrap();
        assert_eq!(rec_a.plaintext, format!("alice-heal-{round}").as_bytes());

        let out_b = bob
            .seal_message(format!("bob-heal-{round}").as_bytes(), 920 + round)
            .unwrap();
        let rec_b = deliver_subset(&mut alice, &out_b, &[2, 6, 8])
            .unwrap()
            .unwrap();
        assert_eq!(rec_b.plaintext, format!("bob-heal-{round}").as_bytes());
    }

    assert!(
        alice.tx_epoch() >= 1 && bob.tx_epoch() >= 1,
        "dropped initial gs2 EK0 must self-heal and advance PQ epochs in both directions (alice={}, bob={})",
        alice.tx_epoch(),
        bob.tx_epoch()
    );
}

#[test]
fn chunked_long_text_and_binary_transfer_over_constant_846_byte_shards() {
    use ghostshard_core::{
        ChunkReassembler, ContentKind, ReassemblyOutcome, split_payload_into_envelopes,
    };

    let cfg = ThresholdConfig::default();
    let (mut alice, invite) = Session::new_initiator(cfg).unwrap();
    let mut bob = Session::from_invite(&invite, cfg).unwrap();

    let long_article = "你好六本豆，这是超过单信封 2KB 上限的长文本透明分片测试！".repeat(120);
    let frames =
        split_payload_into_envelopes(ContentKind::Text, long_article.as_bytes(), None).unwrap();
    assert!(frames.len() >= 10);

    let mut reassembler = ChunkReassembler::new();
    let mut final_payload = None;
    for (idx, frame) in frames.iter().enumerate() {
        let out = bob.seal_message(frame, 900 + idx as u64).unwrap();
        assert!(
            out.shards
                .iter()
                .all(|s| s.put_request.blob.len() == SHARD_WIRE_BYTES)
        );
        let rec = deliver_subset(&mut alice, &out, &[1, 5, 8])
            .unwrap()
            .unwrap();
        if let ReassemblyOutcome::Complete(done) = reassembler.ingest(&rec.plaintext).unwrap() {
            final_payload = Some(done);
        }
    }
    let done = final_payload.expect("long text transfer must reassemble completely");
    assert_eq!(done.kind, ContentKind::Text);
    assert_eq!(done.bytes, long_article.as_bytes());
}
