#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use ghostshard_core::{Session, SubstrateId, ThresholdConfig};
use ghostshard_substrates::{
    FaultProfile, MemoryFaultySubstrate, PlacementStrategy, RouterConfig, ShardRouter,
};

fn build_dual_sim_router() -> (
    Arc<MemoryFaultySubstrate>,
    Arc<MemoryFaultySubstrate>,
    ShardRouter,
) {
    let dht_sim = Arc::new(MemoryFaultySubstrate::new(
        SubstrateId::from_static("sim-bt-dht"),
        FaultProfile::default(),
    ));
    let relay_sim = Arc::new(MemoryFaultySubstrate::new(
        SubstrateId::from_static("sim-blind-relay"),
        FaultProfile::default(),
    ));
    let cfg = RouterConfig {
        put_timeout: Duration::from_secs(2),
        get_timeout: Duration::from_secs(2),
        post_quorum_grace: Duration::from_millis(100),
        placement: PlacementStrategy::BalancedHeterogeneous,
    };
    let router = ShardRouter::new(vec![dht_sim.clone(), relay_sim.clone()], cfg).unwrap();
    (dht_sim, relay_sim, router)
}

#[tokio::test]
async fn balanced_placement_splits_9_shards_as_4_plus_5_for_total_single_carrier_outage_survival() {
    let (dht_sim, relay_sim, router) = build_dual_sim_router();
    let cfg = ThresholdConfig::default();
    let (mut alice, invite) = Session::new_initiator(cfg).unwrap();
    let mut bob = Session::from_invite(&invite, cfg).unwrap();

    // Check exact 4 + 5 split.
    let dht_count = (0..9u8)
        .filter(|&i| router.substrate_index_for(i, 9) == 0)
        .count();
    let relay_count = (0..9u8)
        .filter(|&i| router.substrate_index_for(i, 9) == 1)
        .count();
    assert_eq!((dht_count, relay_count), (4, 5));

    // Scenario 1: Entire BT DHT carrier goes 100% offline -> 5 shards on relay carrier (>= 3) deliver 100%!
    dht_sim.set_fault_profile(FaultProfile {
        offline: true,
        ..Default::default()
    });
    let report1 = router
        .send_message(&mut alice, b"survives-full-dht-blackout", 1001)
        .await
        .unwrap();
    assert!(report1.quorum_met);
    assert_eq!(report1.stored_count, 5);

    let poll1 = router.poll_receive(&mut bob).await.unwrap();
    assert_eq!(poll1.delivered_messages.len(), 1);
    assert_eq!(
        poll1.delivered_messages[0].plaintext,
        b"survives-full-dht-blackout"
    );

    // Scenario 2: Restore DHT, kill ENTIRE blind relay pool -> 4 shards on DHT (>= 3) deliver 100%!
    dht_sim.set_fault_profile(FaultProfile::default());
    relay_sim.set_fault_profile(FaultProfile {
        offline: true,
        ..Default::default()
    });
    let report2 = router
        .send_message(&mut bob, b"survives-full-relay-blackout", 1002)
        .await
        .unwrap();
    assert!(report2.quorum_met);
    assert_eq!(report2.stored_count, 4);

    let poll2 = router.poll_receive(&mut alice).await.unwrap();
    assert_eq!(poll2.delivered_messages.len(), 1);
    assert_eq!(
        poll2.delivered_messages[0].plaintext,
        b"survives-full-relay-blackout"
    );
}

#[tokio::test]
async fn simultaneous_heavy_drop_and_active_poisoning_still_delivers_10_pq_ratchet_rounds() {
    let (dht_sim, relay_sim, router) = build_dual_sim_router();
    let cfg = ThresholdConfig::default();
    let (mut alice, invite) = Session::new_initiator(cfg).unwrap();
    let mut bob = Session::from_invite(&invite, cfg).unwrap();

    // Inject simultaneous packet loss + active byzantine poisoning + truncation on BOTH carriers!
    dht_sim.set_fault_profile(FaultProfile {
        drop_rate: 0.25,
        poison_rate: 0.35,
        truncate_rate: 0.10,
        seed: 1111,
        ..Default::default()
    });
    relay_sim.set_fault_profile(FaultProfile {
        drop_rate: 0.20,
        poison_rate: 0.30,
        truncate_rate: 0.10,
        seed: 2222,
        ..Default::default()
    });

    let mut total_rejected = 0usize;
    for round in 0..10u64 {
        let msg_b = format!("bob-hostile-round-{round}");
        router
            .send_message(&mut bob, msg_b.as_bytes(), 2000 + round)
            .await
            .unwrap();
        let mut received = Vec::new();
        for _ in 0..3 {
            let p = router.poll_receive(&mut alice).await.unwrap();
            total_rejected += p.rejected_candidates;
            received.extend(p.delivered_messages);
            if !received.is_empty() {
                break;
            }
        }
        assert_eq!(received.len(), 1, "alice failed to recover round {round}");
        assert_eq!(received[0].plaintext, msg_b.as_bytes());

        let msg_a = format!("alice-hostile-round-{round}");
        router
            .send_message(&mut alice, msg_a.as_bytes(), 3000 + round)
            .await
            .unwrap();
        let mut received_a = Vec::new();
        for _ in 0..3 {
            let p = router.poll_receive(&mut bob).await.unwrap();
            total_rejected += p.rejected_candidates;
            received_a.extend(p.delivered_messages);
            if !received_a.is_empty() {
                break;
            }
        }
        assert_eq!(received_a.len(), 1, "bob failed to recover round {round}");
        assert_eq!(received_a[0].plaintext, msg_a.as_bytes());
    }

    // Confirm hostile poisoning actually happened and was 100% rejected without corrupting a single message!
    assert!(total_rejected > 0, "expected poisoned blobs to be rejected");
    assert!(alice.tx_epoch() >= 3);
    assert!(bob.tx_epoch() >= 3);
}

#[tokio::test]
async fn early_termination_stops_probing_slow_carrier_once_fast_carrier_reaches_quorum() {
    let (slow_sim, fast_sim, router) = build_dual_sim_router();
    let cfg = ThresholdConfig::default();
    let (mut alice, invite) = Session::new_initiator(cfg).unwrap();
    let mut bob = Session::from_invite(&invite, cfg).unwrap();

    // Write cleanly with zero delay first.
    router
        .send_message(&mut alice, b"early-termination-check", 5000)
        .await
        .unwrap();

    // Now make carrier 0 extremely slow (1,500ms) while carrier 1 is instant (0ms) with 5 shards (>= k=3).
    slow_sim.set_fault_profile(FaultProfile {
        extra_latency_ms: 1_500,
        ..Default::default()
    });
    fast_sim.set_fault_profile(FaultProfile::default());

    let poll = router.poll_receive(&mut bob).await.unwrap();
    assert_eq!(poll.delivered_messages.len(), 1);
    assert_eq!(
        poll.delivered_messages[0].plaintext,
        b"early-termination-check"
    );
    // Must return well under 1,000ms because early termination aborts slow probes once k=3 verify!
    assert!(
        poll.latency_ms < 800,
        "expected early termination < 800ms, got {}ms",
        poll.latency_ms
    );
}

#[tokio::test]
async fn single_carrier_blackout_plus_drop_and_poison_never_deadlocks() {
    let sim_a = Arc::new(MemoryFaultySubstrate::new(
        SubstrateId::from_static("sim-bt-dht"),
        FaultProfile {
            offline: true,
            drop_rate: 0.20,
            poison_rate: 0.40,
            seed: 0xA11C_E001,
            ..Default::default()
        },
    ));
    let sim_b = Arc::new(MemoryFaultySubstrate::new(
        SubstrateId::from_static("sim-blind-relay"),
        FaultProfile {
            offline: false,
            drop_rate: 0.20,
            poison_rate: 0.40,
            seed: 0xB0B0_0002,
            ..Default::default()
        },
    ));
    let rcfg = RouterConfig {
        put_timeout: Duration::from_secs(2),
        get_timeout: Duration::from_secs(2),
        post_quorum_grace: Duration::from_millis(50),
        placement: PlacementStrategy::BalancedHeterogeneous,
    };
    let router = ShardRouter::new(vec![sim_a, sim_b], rcfg).unwrap();
    let cfg = ThresholdConfig::default();
    let (mut alice, invite) = Session::new_initiator(cfg).unwrap();
    let mut bob = Session::from_invite(&invite, cfg).unwrap();

    let mut delivered = 0usize;
    let mut quorum_fails = 0usize;
    for r in 0..10u64 {
        let mb = format!("bob-{r}");
        match router.send_message(&mut bob, mb.as_bytes(), 1000 + r).await {
            Ok(_) => {
                for _ in 0..3 {
                    let p = router.poll_receive(&mut alice).await.unwrap();
                    if p.delivered_messages
                        .iter()
                        .any(|m| m.plaintext == mb.as_bytes())
                    {
                        delivered += 1;
                        break;
                    }
                }
            }
            Err(_) => {
                quorum_fails += 1;
            }
        }

        let ma = format!("alice-{r}");
        match router
            .send_message(&mut alice, ma.as_bytes(), 2000 + r)
            .await
        {
            Ok(_) => {
                for _ in 0..3 {
                    let p = router.poll_receive(&mut bob).await.unwrap();
                    if p.delivered_messages
                        .iter()
                        .any(|m| m.plaintext == ma.as_bytes())
                    {
                        delivered += 1;
                        break;
                    }
                }
            }
            Err(_) => {
                quorum_fails += 1;
            }
        }
    }
    assert_eq!(delivered + quorum_fails, 20);
    assert!(
        delivered >= 16,
        "expected >=16/20 delivered, got {delivered}"
    );
    assert!(alice.tx_epoch() >= 1 && bob.tx_epoch() >= 1);
}
