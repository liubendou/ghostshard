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
