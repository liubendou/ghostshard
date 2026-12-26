#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use ghostshard_core::{Session, SubstrateAdapter, SubstrateId, ThresholdConfig};
use ghostshard_courier::{CourierServerConfig, CourierStore, build_courier_router};
use ghostshard_substrates::{
    BlindCourierAdapter, BlindCourierConfig, FaultProfile, MemoryFaultySubstrate,
    PlacementStrategy, RouterConfig, ShardRouter,
};

#[tokio::test]
async fn blind_courier_end_to_end_3_way_heterogeneous_delivery_and_forged_sig_rejection() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let store = CourierStore::new(CourierServerConfig::default());
    let app = build_courier_router(store);

    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let base_url = format!("http://{addr}");
    let courier = Arc::new(
        BlindCourierAdapter::new(BlindCourierConfig {
            endpoints: vec![base_url.clone()],
            io_timeout: Duration::from_secs(3),
        })
        .unwrap(),
    );

    // 3-way heterogeneous router: Dead Carrier A + Dead Carrier B + LIVE Blind Courier C (3 shards)!
    let dead_a = Arc::new(MemoryFaultySubstrate::new(
        SubstrateId::from_static("dead-dht"),
        FaultProfile {
            offline: true,
            ..Default::default()
        },
    ));
    let dead_b = Arc::new(MemoryFaultySubstrate::new(
        SubstrateId::from_static("dead-relay"),
        FaultProfile {
            offline: true,
            ..Default::default()
        },
    ));

    let router = ShardRouter::new(
        vec![
            dead_a as Arc<dyn SubstrateAdapter>,
            dead_b as Arc<dyn SubstrateAdapter>,
            courier.clone() as Arc<dyn SubstrateAdapter>,
        ],
        RouterConfig {
            put_timeout: Duration::from_secs(3),
            get_timeout: Duration::from_secs(3),
            post_quorum_grace: Duration::from_millis(50),
            placement: PlacementStrategy::BalancedHeterogeneous,
        },
    )
    .unwrap();

    let cfg = ThresholdConfig::default();
    let (mut alice, invite) = Session::new_initiator(cfg).unwrap();
    let compact = invite.to_compact().unwrap();
    let mut bob = Session::from_compact_invite(&compact, cfg).unwrap();

    // Even with BOTH DHT and Relays 100% dead, the 3 shards placed on Blind Courier survive and reconstruct!
    let dispatch = router
        .send_message(
            &mut bob,
            "通过熟人盲人邮差 TCP 节点送达！".as_bytes(),
            1_700_000_000,
        )
        .await
        .unwrap();
    assert_eq!(dispatch.stored_count, 3);

    let poll = router.poll_receive(&mut alice).await.unwrap();
    assert_eq!(poll.delivered_messages.len(), 1);
    assert_eq!(
        poll.delivered_messages[0].plaintext,
        "通过熟人盲人邮差 TCP 节点送达！".as_bytes()
    );

    // Verify forged signature is rejected with HTTP 403 by the courier node!
    let mut raw_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let fake_coord = "aa".repeat(32);
    let fake_vk = "bb".repeat(32);
    let fake_sig = "cc".repeat(64);
    let body = vec![0x42u8; 846];
    let req = format!(
        "PUT /v1/shards/{fake_coord} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: 846\r\nX-GS-VK: {fake_vk}\r\nX-GS-Sig: {fake_sig}\r\n\r\n"
    );
    raw_stream.write_all(req.as_bytes()).await.unwrap();
    raw_stream.write_all(&body).await.unwrap();
    let mut resp = Vec::new();
    raw_stream.read_to_end(&mut resp).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(
        resp_str.starts_with("HTTP/1.1 403"),
        "forged signature must be rejected with 403, got: {resp_str}"
    );

    srv.abort();
}
