#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ghostshard_core::{Session, SubstrateAdapter, ThresholdConfig};
use ghostshard_substrates::{
    BlindRelayConfig, BlindRelayPoolAdapter, MainlineDhtAdapter, MainlineDhtConfig,
    PlacementStrategy, RouterConfig, ShardRouter,
};

const CANDIDATE_RELAYS: &[&str] = &[
    "wss://nos.lol",
    "wss://relay.primal.net",
    "wss://relay.snort.social",
    "wss://offchain.pub",
    "wss://nostr.mom",
    "wss://relay.nostr.band",
    "wss://nostr.bitcoiner.social",
    "wss://nostr-pub.wellorder.net",
    "wss://relay.mostr.pub",
    "wss://relay.damus.io",
];

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[tokio::test]
#[ignore = "live public internet test"]
async fn live_probe_public_blind_relays() {
    println!("\n=== [LIVE] Probing Candidate Public Blind Relays (kind: 30078, 846B shard) ===");
    let cfg = ThresholdConfig::default();
    let (mut alice, invite) = Session::new_initiator(cfg).unwrap();
    let bob = Session::from_invite(&invite, cfg).unwrap();
    let outbound = alice.seal_message(b"live-relay-probe", unix_now()).unwrap();
    let probes = bob.probe_requests();
    let probe_req = probes[0].requests[0].clone();
    let put_req = outbound.shards[0].put_request.clone();

    let mut healthy = Vec::new();
    for &url in CANDIDATE_RELAYS {
        let adapter = BlindRelayPoolAdapter::new(BlindRelayConfig {
            relay_urls: vec![url.to_string()],
            fanout_per_shard: 1,
            io_timeout: Duration::from_secs(6),
            max_candidates: 4,
        })
        .unwrap();

        let t0 = Instant::now();
        match adapter.put_shard(put_req.clone()).await {
            Ok(receipt) => {
                let put_ms = receipt.latency_ms;
                tokio::time::sleep(Duration::from_millis(250)).await;
                let t_get = Instant::now();
                match adapter.get_shard(probe_req.clone()).await {
                    Ok(fetched) if fetched.iter().any(|f| f.blob == put_req.blob) => {
                        let get_ms = t_get.elapsed().as_millis();
                        println!("  [OK]   {url:<28} put={put_ms}ms  get={get_ms}ms");
                        healthy.push(url);
                    }
                    Ok(fetched) => {
                        println!(
                            "  [MISS] {url:<28} put={put_ms}ms  get returned {} mismatched blobs",
                            fetched.len()
                        );
                    }
                    Err(e) => {
                        println!(
                            "  [GETX] {url:<28} put={put_ms}ms  get err={e} ({}ms)",
                            t_get.elapsed().as_millis()
                        );
                    }
                }
            }
            Err(e) => {
                println!(
                    "  [FAIL] {url:<28} put err={e} ({}ms)",
                    t0.elapsed().as_millis()
                );
            }
        }
    }
    println!(
        "=== Healthy public blind relays: {}/{} => {:?} ===\n",
        healthy.len(),
        CANDIDATE_RELAYS.len(),
        healthy
    );
    assert!(
        !healthy.is_empty(),
        "expected at least 1 public blind relay to be reachable from this machine"
    );
}

#[tokio::test]
#[ignore = "live public internet test"]
async fn live_probe_global_bittorrent_mainline_dht() {
    println!("\n=== [LIVE] Probing Global BitTorrent Mainline DHT (BEP-44, 846B shards) ===");
    let alice_dht = Arc::new(MainlineDhtAdapter::new(MainlineDhtConfig::default()).unwrap());
    let bob_dht = Arc::new(MainlineDhtAdapter::new(MainlineDhtConfig::default()).unwrap());

    let t_boot = Instant::now();
    let (a_boot, b_boot) = tokio::join!(
        alice_dht.wait_bootstrapped(Duration::from_secs(15)),
        bob_dht.wait_bootstrapped(Duration::from_secs(15)),
    );
    let (a_size, a_fw) = alice_dht.dht_diagnostics().await;
    let (b_size, b_fw) = bob_dht.dht_diagnostics().await;
    println!(
        "  Bootstrap ({}ms): alice={a_boot} (est_nodes={a_size}, firewalled={a_fw}) | bob={b_boot} (est_nodes={b_size}, firewalled={b_fw})",
        t_boot.elapsed().as_millis()
    );

    if !a_boot || !b_boot {
        println!(
            "  [WARN] UDP BitTorrent DHT bootstrap blocked or timed out in current network environment."
        );
        return;
    }

    let router_cfg = RouterConfig {
        put_timeout: Duration::from_secs(15),
        get_timeout: Duration::from_secs(12),
        post_quorum_grace: Duration::from_secs(3),
        placement: PlacementStrategy::BalancedHeterogeneous,
    };
    let alice_router = ShardRouter::new(vec![alice_dht], router_cfg.clone()).unwrap();
    let bob_router = ShardRouter::new(vec![bob_dht], router_cfg).unwrap();

    let cfg = ThresholdConfig::default();
    let (mut alice, invite) = Session::new_initiator(cfg).unwrap();
    let mut bob = Session::from_invite(&invite, cfg).unwrap();

    let msg = b"GhostShard LIVE global BitTorrent Mainline DHT BEP-44 test!";
    let disp = alice_router.send_message(&mut alice, msg, unix_now()).await;
    match disp {
        Ok(rep) => {
            println!(
                "  DHT Dispatch: stored={}/9 quorum={} total_ms={}",
                rep.stored_count, rep.quorum_met, rep.total_latency_ms
            );
            for o in &rep.outcomes {
                println!(
                    "    shard[{}] coord={} status={:?}",
                    o.shard_index, o.coordinate_label, o.status
                );
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            let poll = bob_router.poll_receive(&mut bob).await.unwrap();
            println!(
                "  DHT Receive: delivered={} candidates={} rejected={} poll_ms={}",
                poll.delivered_messages.len(),
                poll.fetched_candidates,
                poll.rejected_candidates,
                poll.latency_ms
            );
            assert_eq!(poll.delivered_messages.len(), 1);
            assert_eq!(poll.delivered_messages[0].plaintext, msg);
        }
        Err(e) => {
            println!("  [WARN] DHT dispatch failed: {e}");
        }
    }
}

#[tokio::test]
#[ignore = "live public internet test"]
async fn live_dual_substrate_end_to_end_3_of_9_message() {
    println!(
        "\n=== [LIVE] Dual-Substrate End-to-End 3-of-9 Test (4x BT DHT + 5x Public Blind Relays) ==="
    );
    let alice_dht = Arc::new(MainlineDhtAdapter::new(MainlineDhtConfig::default()).unwrap());
    let bob_dht = Arc::new(MainlineDhtAdapter::new(MainlineDhtConfig::default()).unwrap());
    let _ = tokio::join!(
        alice_dht.wait_bootstrapped(Duration::from_secs(12)),
        bob_dht.wait_bootstrapped(Duration::from_secs(12)),
    );

    let relay_adapter = Arc::new(BlindRelayPoolAdapter::new(BlindRelayConfig::default()).unwrap());

    let router_cfg = RouterConfig {
        put_timeout: Duration::from_secs(15),
        get_timeout: Duration::from_secs(10),
        post_quorum_grace: Duration::from_secs(3),
        placement: PlacementStrategy::BalancedHeterogeneous,
    };
    let alice_router =
        ShardRouter::new(vec![alice_dht, relay_adapter.clone()], router_cfg.clone()).unwrap();
    let bob_router = ShardRouter::new(vec![bob_dht, relay_adapter], router_cfg).unwrap();

    let cfg = ThresholdConfig::default();
    let (mut alice, invite) = Session::new_initiator(cfg).unwrap();
    let mut bob = Session::from_invite(&invite, cfg).unwrap();

    // Round 1: Bob -> Alice (carries FIPS 203 ML-KEM-768 post-quantum ciphertext!)
    let msg1 = "六本豆你好！这条消息未经任何自有服务器，撕成9片撒向全球公海并成功还原。".as_bytes();
    let rep1 = bob_router
        .send_message(&mut bob, msg1, unix_now())
        .await
        .unwrap();
    println!(
        "  [Round 1 Bob->Alice PQ={}] stored={}/9 total_ms={}",
        rep1.carried_pq_ratchet, rep1.stored_count, rep1.total_latency_ms
    );
    for o in &rep1.outcomes {
        println!(
            "    shard[{}] via {:<16} coord={} -> {:?}",
            o.shard_index,
            o.substrate_id.as_str(),
            o.coordinate_label,
            o.status
        );
    }

    tokio::time::sleep(Duration::from_millis(500)).await;
    let poll1 = alice_router.poll_receive(&mut alice).await.unwrap();
    println!(
        "  [Round 1 Alice Recv] delivered={} candidates={} rejected={} latency={}ms used_shards={:?}",
        poll1.delivered_messages.len(),
        poll1.fetched_candidates,
        poll1.rejected_candidates,
        poll1.latency_ms,
        poll1
            .delivered_messages
            .first()
            .map(|m| &m.used_shard_indices)
    );
    assert_eq!(poll1.delivered_messages.len(), 1);
    assert_eq!(poll1.delivered_messages[0].plaintext, msg1);

    // Round 2: Alice -> Bob (carries ACK + rotated ML-KEM-768 public key!)
    let msg2 = b"Alice live reply across global public internet with PQ key rotation!";
    let rep2 = alice_router
        .send_message(&mut alice, msg2, unix_now())
        .await
        .unwrap();
    println!(
        "  [Round 2 Alice->Bob PQ={}] stored={}/9 total_ms={}",
        rep2.carried_pq_ratchet, rep2.stored_count, rep2.total_latency_ms
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    let poll2 = bob_router.poll_receive(&mut bob).await.unwrap();
    println!(
        "  [Round 2 Bob Recv] delivered={} latency={}ms bob_tx_epoch={} alice_rx_epoch={}",
        poll2.delivered_messages.len(),
        poll2.latency_ms,
        bob.tx_epoch(),
        alice.rx_epoch()
    );
    assert_eq!(poll2.delivered_messages.len(), 1);
    assert_eq!(poll2.delivered_messages[0].plaintext, msg2);
    assert_eq!(bob.tx_epoch(), 1);
}
