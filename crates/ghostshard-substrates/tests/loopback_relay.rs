#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use ghostshard_core::{Session, ThresholdConfig};
use ghostshard_substrates::{
    BLIND_RELAY_EVENT_KIND, BlindRelayConfig, BlindRelayPoolAdapter, RouterConfig, ShardRouter,
};
use k256::schnorr::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::Message;

#[derive(Clone)]
struct StoredEvent {
    raw: Value,
    d_tag: String,
    kind: u64,
}

struct MockRelayHandle {
    url: String,
    shutdown: Option<oneshot::Sender<()>>,
    stored_count: Arc<RwLock<usize>>,
}

impl MockRelayHandle {
    fn stop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

type RelayStore = Arc<RwLock<HashMap<(String, u64, String), StoredEvent>>>;

/// Spawns a strict NIP-01/78 loopback WebSocket relay that verifies SHA-256 event IDs AND BIP-340 Schnorr signatures!
async fn spawn_strict_nip01_relay() -> MockRelayHandle {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("ws://{addr}");
    let store: RelayStore = Arc::new(RwLock::new(HashMap::new()));
    let stored_count = Arc::new(RwLock::new(0usize));
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    let count_clone = Arc::clone(&stored_count);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let store = Arc::clone(&store);
                    let count_clone = Arc::clone(&count_clone);
                    tokio::spawn(async move {
                        let Ok(ws) = tokio_tungstenite::accept_async(stream).await else { return };
                        let (mut tx, mut rx) = ws.split();
                        while let Some(Ok(Message::Text(text))) = rx.next().await {
                            let Ok(frame) = serde_json::from_str::<Value>(&text) else { continue };
                            let Some(arr) = frame.as_array() else { continue };
                            let Some(cmd) = arr.first().and_then(Value::as_str) else { continue };

                            if cmd == "EVENT" && arr.len() >= 2 {
                                let ev = &arr[1];
                                let id_hex = ev["id"].as_str().unwrap_or_default();
                                let pubkey_hex = ev["pubkey"].as_str().unwrap_or_default();
                                let created_at = ev["created_at"].as_u64().unwrap_or(0);
                                let kind = ev["kind"].as_u64().unwrap_or(0);
                                let tags = ev["tags"].clone();
                                let content = ev["content"].as_str().unwrap_or_default();
                                let sig_hex = ev["sig"].as_str().unwrap_or_default();

                                // Strictly verify NIP-01 canonical SHA-256 ID and BIP-340 Schnorr signature!
                                let canonical = serde_json::to_string(&json!([
                                    0, pubkey_hex, created_at, kind, tags, content
                                ])).unwrap();
                                let expected_id = Sha256::digest(canonical.as_bytes());
                                let expected_id_hex = hex::encode(expected_id);

                                let sig_ok = if expected_id_hex == id_hex {
                                    if let (Ok(pk_bytes), Ok(sig_bytes)) =
                                        (hex::decode(pubkey_hex), hex::decode(sig_hex))
                                    {
                                        if let (Ok(vk), Ok(sig)) = (
                                            VerifyingKey::from_slice(&pk_bytes),
                                            Signature::try_from(sig_bytes.as_slice()),
                                        ) {
                                            vk.verify_prehash(&expected_id, &sig).is_ok()
                                        } else {
                                            false
                                        }
                                    } else {
                                        false
                                    }
                                } else {
                                    false
                                };

                                if !sig_ok {
                                    let _ = tx.send(Message::Text(json!(["OK", id_hex, false, "invalid sig"]).to_string().into())).await;
                                    continue;
                                }

                                let d_tag = ev["tags"]
                                    .as_array()
                                    .and_then(|ts| {
                                        ts.iter().find_map(|t| {
                                            let a = t.as_array()?;
                                            if a.first()?.as_str()? == "d" {
                                                Some(a.get(1)?.as_str()?.to_string())
                                            } else {
                                                None
                                            }
                                        })
                                    })
                                    .unwrap_or_default();

                                {
                                    let mut guard = store.write().unwrap();
                                    guard.insert(
                                        (pubkey_hex.to_string(), kind, d_tag.clone()),
                                        StoredEvent {
                                            raw: ev.clone(),
                                            d_tag,
                                            kind,
                                        },
                                    );
                                    *count_clone.write().unwrap() = guard.len();
                                }
                                let _ = tx.send(Message::Text(json!(["OK", id_hex, true, ""]).to_string().into())).await;
                            } else if cmd == "REQ" && arr.len() >= 3 {
                                let sub_id = arr[1].as_str().unwrap_or("s");
                                let filter = &arr[2];
                                let want_d: Vec<String> = filter["#d"]
                                    .as_array()
                                    .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                                    .unwrap_or_default();
                                let want_kinds: Vec<u64> = filter["kinds"]
                                    .as_array()
                                    .map(|a| a.iter().filter_map(Value::as_u64).collect())
                                    .unwrap_or_default();
                                let want_authors: Vec<String> = filter["authors"]
                                    .as_array()
                                    .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                                    .unwrap_or_default();

                                let matches: Vec<Value> = {
                                    let guard = store.read().unwrap();
                                    guard
                                        .iter()
                                        .filter(|((pubkey, _, _), e)| {
                                            (want_kinds.is_empty() || want_kinds.contains(&e.kind))
                                                && (want_d.is_empty() || want_d.contains(&e.d_tag))
                                                && (want_authors.is_empty()
                                                    || want_authors.contains(pubkey))
                                        })
                                        .map(|(_, e)| e.raw.clone())
                                        .collect()
                                };
                                for ev in matches {
                                    let _ = tx.send(Message::Text(json!(["EVENT", sub_id, ev]).to_string().into())).await;
                                }
                                let _ = tx.send(Message::Text(json!(["EOSE", sub_id]).to_string().into())).await;
                            }
                        }
                    });
                }
            }
        }
    });

    MockRelayHandle {
        url,
        shutdown: Some(shutdown_tx),
        stored_count,
    }
}

#[tokio::test]
async fn blind_relay_pool_delivers_over_strict_nip01_websocket_and_survives_relay_shutdown() {
    let mut r1 = spawn_strict_nip01_relay().await;
    let mut r2 = spawn_strict_nip01_relay().await;
    let mut r3 = spawn_strict_nip01_relay().await;

    let adapter = Arc::new(
        BlindRelayPoolAdapter::new(BlindRelayConfig {
            relay_urls: vec![r1.url.clone(), r2.url.clone(), r3.url.clone()],
            fanout_per_shard: 2,
            io_timeout: Duration::from_secs(3),
            max_candidates: 8,
        })
        .unwrap(),
    );
    assert_eq!(BLIND_RELAY_EVENT_KIND, 30078);

    // Verify rendezvous hashing picks 2 distinct relays deterministically.
    let picked = adapter.select_relays(&[0x42; 32]);
    assert_eq!(picked.len(), 2);
    assert_ne!(picked[0], picked[1]);

    let router = ShardRouter::new(vec![adapter.clone()], RouterConfig::default()).unwrap();
    let cfg = ThresholdConfig::default();
    let (mut alice, invite) = Session::new_initiator(cfg).unwrap();
    let mut bob = Session::from_invite(&invite, cfg).unwrap();

    // Round 1: All 3 strict BIP-340 NIP-01 relays online.
    let rep1 = router
        .send_message(
            &mut alice,
            b"hello-over-strict-nip01-blind-wall",
            1_766_710_000,
        )
        .await
        .unwrap();
    assert_eq!(rep1.stored_count, 9);

    let poll1 = router.poll_receive(&mut bob).await.unwrap();
    assert_eq!(poll1.delivered_messages.len(), 1);
    assert_eq!(
        poll1.delivered_messages[0].plaintext,
        b"hello-over-strict-nip01-blind-wall"
    );

    // Round 2: Kill relay #1 completely -> remaining 2 relays still deliver 100%!
    r1.stop();
    let rep2 = router
        .send_message(
            &mut bob,
            b"survives-relay-death-with-pq-ratchet",
            1_766_710_005,
        )
        .await
        .unwrap();
    assert!(rep2.quorum_met);

    let poll2 = router.poll_receive(&mut alice).await.unwrap();
    assert_eq!(poll2.delivered_messages.len(), 1);
    assert_eq!(
        poll2.delivered_messages[0].plaintext,
        b"survives-relay-death-with-pq-ratchet"
    );

    // Ensure events were actually distributed across multiple relays (not dumped onto 1).
    let c2 = *r2.stored_count.read().unwrap();
    let c3 = *r3.stored_count.read().unwrap();
    assert!(
        c2 > 0 && c3 > 0,
        "expected spread across relays: r2={c2}, r3={c3}"
    );

    r2.stop();
    r3.stop();
}
