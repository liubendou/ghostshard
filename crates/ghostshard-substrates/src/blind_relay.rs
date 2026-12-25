use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use futures_util::{SinkExt, StreamExt};
use ghostshard_core::{
    FetchedShard, GetShardRequest, MAX_RAW_SHARD_BYTES, PutReceipt, PutShardRequest, RawShardBlob,
    SubstrateAdapter, SubstrateError, SubstrateId,
};
use k256::elliptic_curve::Generate;
use k256::schnorr::{SigningKey, signature::hazmat::PrehashSigner};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::task::JoinSet;
use tokio_tungstenite::tungstenite::Message;

/// NIP-78 parameterized replaceable event kind used for overwrite-immune blind shard drops.
pub const BLIND_RELAY_EVENT_KIND: u16 = 30078;

const RENDEZVOUS_DOMAIN: &str = "ghostshard.v1.blind_relay.rank";

/// Configuration for [`BlindRelayPoolAdapter`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlindRelayConfig {
    /// List of independent public (or local loopback) NIP-01 WebSocket relay URLs (`wss://` or `ws://`).
    pub relay_urls: Vec<String>,
    /// Number of distinct relays selected per shard via rendezvous hashing (`>= 1`).
    pub fanout_per_shard: usize,
    /// Per-relay connect + I/O timeout.
    pub io_timeout: Duration,
    /// Maximum candidate events requested per coordinate query.
    pub max_candidates: usize,
}

impl Default for BlindRelayConfig {
    fn default() -> Self {
        Self {
            relay_urls: crate::DEFAULT_PUBLIC_BLIND_RELAYS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            fanout_per_shard: 2,
            io_timeout: Duration::from_secs(6),
            max_candidates: 8,
        }
    }
}

/// Zero-registration, rotating public NIP-01 WebSocket blind-wall pool adapter.
///
/// Every shard write uses a fresh disposable BIP-340 Schnorr keypair (`kind: 30078`, `#d` tag set to
/// the one-time hopping coordinate hex) so no static identity appears on any relay and strangers
/// cannot overwrite honest shards via `d`-tag collision.
pub struct BlindRelayPoolAdapter {
    config: BlindRelayConfig,
}

impl BlindRelayPoolAdapter {
    /// Creates a new blind relay pool adapter after validating non-empty relay configuration.
    pub fn new(config: BlindRelayConfig) -> Result<Self, SubstrateError> {
        if config.relay_urls.is_empty() {
            return Err(SubstrateError::TransportUnavailable(
                "blind relay pool requires at least one relay url".into(),
            ));
        }
        Ok(Self { config })
    }

    /// Deterministically picks up to `fanout_per_shard` relays via BLAKE3 rendezvous hashing.
    pub fn select_relays(&self, route_seed: &[u8; 32]) -> Vec<String> {
        let mut ranked: Vec<([u8; 32], &String)> = self
            .config
            .relay_urls
            .iter()
            .map(|url| {
                let mut hasher = blake3::Hasher::new_derive_key(RENDEZVOUS_DOMAIN);
                hasher.update(route_seed);
                hasher.update(url.as_bytes());
                (*hasher.finalize().as_bytes(), url)
            })
            .collect();
        ranked.sort_by(|a, b| a.0.cmp(&b.0));

        let take_n = self.config.fanout_per_shard.max(1).min(ranked.len());
        ranked
            .into_iter()
            .take(take_n)
            .map(|(_, url)| url.clone())
            .collect()
    }

    /// Returns the configured relay pool URLs.
    pub fn relay_urls(&self) -> &[String] {
        &self.config.relay_urls
    }
}

#[async_trait]
impl SubstrateAdapter for BlindRelayPoolAdapter {
    fn id(&self) -> SubstrateId {
        SubstrateId::from_static("blind-relay-pool")
    }

    fn max_payload_bytes(&self) -> usize {
        MAX_RAW_SHARD_BYTES
    }

    async fn put_shard(&self, req: PutShardRequest) -> Result<PutReceipt, SubstrateError> {
        let start = Instant::now();
        if req.blob.len() > MAX_RAW_SHARD_BYTES {
            return Err(SubstrateError::PayloadTooLarge {
                size: req.blob.len(),
                max: MAX_RAW_SHARD_BYTES,
            });
        }

        let coord_hex = hex::encode(req.coordinate.as_bytes());
        let content_b64 = BASE64_STANDARD.encode(req.blob.as_bytes());
        let (event_id, event_frame) = build_signed_blind_event(&coord_hex, &content_b64)?;

        let targets = self.select_relays(&req.substrate_route_seed);
        let io_timeout = self.config.io_timeout;
        let mut join_set: JoinSet<Result<(), SubstrateError>> = JoinSet::new();

        for url in targets {
            let frame = event_frame.clone();
            let ev_id = event_id.clone();
            join_set.spawn(async move {
                publish_event_to_relay(&url, &ev_id, &frame, io_timeout).await
            });
        }

        let mut replicas_confirmed = 0u32;
        let mut last_err: Option<SubstrateError> = None;

        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok(Ok(())) => replicas_confirmed += 1,
                Ok(Err(err)) => last_err = Some(err),
                Err(_) => {
                    last_err = Some(SubstrateError::TransportUnavailable(
                        "relay publish task aborted".into(),
                    ))
                }
            }
        }

        if replicas_confirmed == 0 {
            return Err(last_err.unwrap_or_else(|| {
                SubstrateError::TransportUnavailable("no blind relay accepted shard".into())
            }));
        }

        Ok(PutReceipt {
            substrate_id: self.id(),
            coordinate: req.coordinate,
            replicas_confirmed,
            latency_ms: start.elapsed().as_millis() as u64,
        })
    }

    async fn get_shard(&self, req: GetShardRequest) -> Result<Vec<FetchedShard>, SubstrateError> {
        let coord_hex = hex::encode(req.coordinate.as_bytes());
        let targets = self.select_relays(&req.substrate_route_seed);
        let io_timeout = self.config.io_timeout;
        let max_candidates = self.config.max_candidates;
        let substrate_id = self.id();

        let mut join_set: JoinSet<Result<Vec<FetchedShard>, SubstrateError>> = JoinSet::new();
        for url in targets {
            let coord = coord_hex.clone();
            let sid = substrate_id.clone();
            join_set.spawn(async move {
                query_relay_for_coord(&url, &coord, max_candidates, io_timeout, sid).await
            });
        }

        let mut all_blobs: Vec<FetchedShard> = Vec::new();
        let mut any_relay_reachable = false;
        let mut last_err: Option<SubstrateError> = None;

        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok(Ok(items)) => {
                    any_relay_reachable = true;
                    for item in items {
                        if !all_blobs.iter().any(|existing| existing.blob == item.blob) {
                            all_blobs.push(item);
                        }
                    }
                }
                Ok(Err(err)) => last_err = Some(err),
                Err(_) => {
                    last_err = Some(SubstrateError::TransportUnavailable(
                        "relay query task aborted".into(),
                    ))
                }
            }
        }

        if !all_blobs.is_empty() {
            return Ok(all_blobs);
        }
        if any_relay_reachable {
            return Err(SubstrateError::NotFound);
        }
        Err(last_err.unwrap_or_else(|| {
            SubstrateError::TransportUnavailable("all selected blind relays unreachable".into())
        }))
    }
}

/// Builds a NIP-01/78 `["EVENT", ...]` JSON frame signed with a fresh disposable BIP-340 keypair.
fn build_signed_blind_event(
    coord_hex: &str,
    content_b64: &str,
) -> Result<(String, String), SubstrateError> {
    // Disposable one-time Schnorr signing key; automatically zeroized on Drop inside k256.
    let signing_key = SigningKey::generate();
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Subtract deterministic small jitter (0..29s) so created_at stays slightly in the past
    // (avoids timing correlation without tripping strict relay future-clock rejection).
    let jitter = u64::from(signing_key.verifying_key().to_bytes()[0] % 30);
    let created_at = now_secs.saturating_sub(jitter);

    let tags = json!([["d", coord_hex]]);
    let canonical = serde_json::to_string(&json!([
        0,
        pubkey_hex,
        created_at,
        BLIND_RELAY_EVENT_KIND,
        tags,
        content_b64
    ]))
    .map_err(|e| SubstrateError::ProtocolError(format!("json encode failed: {e}")))?;

    let id_digest = Sha256::digest(canonical.as_bytes());
    let id_hex = hex::encode(id_digest);
    let signature = signing_key
        .sign_prehash(&id_digest)
        .map_err(|_| SubstrateError::ProtocolError("bip340 schnorr signing failed".into()))?;
    let sig_hex = hex::encode(signature.to_bytes());

    let frame = serde_json::to_string(&json!([
        "EVENT",
        {
            "id": id_hex,
            "pubkey": pubkey_hex,
            "created_at": created_at,
            "kind": BLIND_RELAY_EVENT_KIND,
            "tags": tags,
            "content": content_b64,
            "sig": sig_hex
        }
    ]))
    .map_err(|e| SubstrateError::ProtocolError(format!("event frame encode failed: {e}")))?;

    Ok((id_hex, frame))
}

async fn publish_event_to_relay(
    url: &str,
    event_id: &str,
    event_frame: &str,
    timeout: Duration,
) -> Result<(), SubstrateError> {
    let fut = async {
        let (ws, _) = tokio_tungstenite::connect_async(url)
            .await
            .map_err(|e| SubstrateError::TransportUnavailable(format!("{url}: {e}")))?;
        let (mut tx, mut rx) = ws.split();
        tx.send(Message::Text(event_frame.to_string().into()))
            .await
            .map_err(|e| SubstrateError::TransportUnavailable(format!("{url} send: {e}")))?;

        while let Some(msg_res) = rx.next().await {
            let msg = msg_res
                .map_err(|e| SubstrateError::TransportUnavailable(format!("{url} recv: {e}")))?;
            if let Message::Text(text) = msg
                && let Ok(val) = serde_json::from_str::<Value>(&text)
                && let Some(arr) = val.as_array()
                && arr.first().and_then(Value::as_str) == Some("OK")
                && arr.get(1).and_then(Value::as_str) == Some(event_id)
            {
                let accepted = arr.get(2).and_then(Value::as_bool).unwrap_or(false);
                let _ = tx.close().await;
                if accepted {
                    return Ok(());
                }
                let reason = arr
                    .get(3)
                    .and_then(Value::as_str)
                    .unwrap_or("rejected")
                    .to_string();
                return Err(SubstrateError::ProtocolError(format!("{url}: {reason}")));
            }
        }
        Err(SubstrateError::TransportUnavailable(format!(
            "{url}: closed before OK"
        )))
    };

    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| SubstrateError::Timeout)?
}

async fn query_relay_for_coord(
    url: &str,
    coord_hex: &str,
    max_candidates: usize,
    timeout: Duration,
    substrate_id: SubstrateId,
) -> Result<Vec<FetchedShard>, SubstrateError> {
    let sub_id = format!("gs-{}", &coord_hex[..coord_hex.len().min(12)]);
    let req_frame = serde_json::to_string(&json!([
        "REQ",
        sub_id,
        {
            "kinds": [BLIND_RELAY_EVENT_KIND],
            "#d": [coord_hex],
            "limit": max_candidates
        }
    ]))
    .map_err(|e| SubstrateError::ProtocolError(format!("req encode failed: {e}")))?;

    let close_frame = serde_json::to_string(&json!(["CLOSE", sub_id]))
        .map_err(|e| SubstrateError::ProtocolError(format!("close encode failed: {e}")))?;

    let fut = async {
        let (ws, _) = tokio_tungstenite::connect_async(url)
            .await
            .map_err(|e| SubstrateError::TransportUnavailable(format!("{url}: {e}")))?;
        let (mut tx, mut rx) = ws.split();
        tx.send(Message::Text(req_frame.into()))
            .await
            .map_err(|e| SubstrateError::TransportUnavailable(format!("{url} req send: {e}")))?;

        let mut results = Vec::new();
        while let Some(msg_res) = rx.next().await {
            let msg = match msg_res {
                Ok(m) => m,
                Err(_) => break,
            };
            let Message::Text(text) = msg else { continue };
            let Ok(val) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            let Some(arr) = val.as_array() else {
                continue;
            };
            let Some(cmd) = arr.first().and_then(Value::as_str) else {
                continue;
            };

            if cmd == "EVENT" && arr.len() >= 3 && arr[1].as_str() == Some(sub_id.as_str()) {
                if let Some(content) = arr[2].get("content").and_then(Value::as_str)
                    && content.len() <= 2048
                    && let Ok(raw_bytes) = BASE64_STANDARD.decode(content.as_bytes())
                    && let Ok(blob) = RawShardBlob::new(raw_bytes)
                {
                    results.push(FetchedShard {
                        substrate_id: substrate_id.clone(),
                        blob,
                        source_hint: Some(url.to_string()),
                    });
                    if results.len() >= max_candidates {
                        break;
                    }
                }
            } else if cmd == "EOSE" && arr.get(1).and_then(Value::as_str) == Some(sub_id.as_str()) {
                break;
            }
        }
        let _ = tx.send(Message::Text(close_frame.into())).await;
        let _ = tx.close().await;
        Ok(results)
    };

    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| SubstrateError::Timeout)?
}
