use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use futures_util::{SinkExt, StreamExt};
use ghostshard_core::{
    EphemeralWriteAuth, FetchedShard, GetShardRequest, MAX_RAW_SHARD_BYTES, PutReceipt,
    PutShardRequest, RawShardBlob, SubstrateAdapter, SubstrateError, SubstrateId,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use crate::proxy::{AllowedSchemes, connect_tcp_through_env_proxy, parse_endpoint_url};

/// NIP-78 parameterized replaceable event kind used for overwrite-immune blind shard drops.
pub const BLIND_RELAY_EVENT_KIND: u16 = 30078;

const RENDEZVOUS_DOMAIN: &str = "ghostshard.v1.blind_relay.rank";
const FIRST_HIT_SETTLE_GRACE: Duration = Duration::from_millis(300);
const MAX_WS_FRAME_BYTES: usize = 64 * 1024;
const RELAY_DEMOTION_COOLDOWN: Duration = Duration::from_secs(60);

/// Configuration for [`BlindRelayPoolAdapter`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlindRelayConfig {
    /// List of independent public (or local loopback) NIP-01 WebSocket relay URLs (`wss://` or `ws://`).
    pub relay_urls: Vec<String>,
    /// Number of distinct relays selected per shard in primary tier via rendezvous hashing (`>= 1`).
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
            io_timeout: Duration::from_secs(8),
            max_candidates: 8,
        }
    }
}

#[derive(Default)]
struct RelayHealthEntry {
    consecutive_failures: u32,
    demoted_until: Option<Instant>,
}

type RelayHealthMap = Arc<RwLock<HashMap<String, RelayHealthEntry>>>;

/// Zero-registration, rotating public NIP-01/78 WebSocket blind-wall pool adapter.
///
/// Every shard write uses a fresh disposable BIP-340 Schnorr keypair (`kind: 30078`, `#d` tag set to
/// the one-time hopping coordinate hex) so no static identity appears on any relay and strangers
/// cannot overwrite honest shards via `d`-tag collision. Supports two-tier deterministic rendezvous
/// failover, intra-set health demotion, and SOCKS5/Tor + HTTP CONNECT proxy traversal.
pub struct BlindRelayPoolAdapter {
    config: BlindRelayConfig,
    health: RelayHealthMap,
}

impl BlindRelayPoolAdapter {
    /// Creates a new blind relay pool adapter after validating non-empty `ws://`/`wss://` URLs.
    pub fn new(config: BlindRelayConfig) -> Result<Self, SubstrateError> {
        if config.relay_urls.is_empty() {
            return Err(SubstrateError::TransportUnavailable(
                "blind relay pool requires at least one relay url".into(),
            ));
        }
        for url in &config.relay_urls {
            let _ = parse_endpoint_url(url, AllowedSchemes::WsOnly)?;
        }
        // Install pure-Rust `ring` provider once for outer TLS transport.
        // Inner GhostShard payloads already enforce FIPS 203 ML-KEM-768 + X25519 end-to-end.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        Ok(Self {
            config,
            health: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// Deterministically picks the `2 * fanout` rendezvous candidate set via BLAKE3 hashing
    /// (guaranteeing sender/receiver convergence regardless of local health state!), then orders
    /// healthy candidates ahead of locally demoted ones *within* that rendezvous window.
    pub fn rank_relays(&self, route_seed: &[u8; 32]) -> Vec<String> {
        let mut deterministic: Vec<([u8; 32], &String)> = self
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
        deterministic.sort_by_key(|a| a.0);

        let fanout = self.config.fanout_per_shard.max(1);
        let window_end = (fanout * 2).min(deterministic.len());
        let now = Instant::now();
        let health_guard = self.health.read().ok();
        let is_demoted = |url: &String| -> u8 {
            u8::from(
                health_guard
                    .as_ref()
                    .and_then(|map| map.get(url))
                    .and_then(|h| h.demoted_until)
                    .is_some_and(|until| until > now),
            )
        };

        let mut window: Vec<(u8, usize, String)> = deterministic[..window_end]
            .iter()
            .enumerate()
            .map(|(rank, (_, url))| (is_demoted(url), rank, (*url).clone()))
            .collect();
        window.sort_by_key(|(demoted, rank, _)| (*demoted, *rank));

        let mut out: Vec<String> = window.into_iter().map(|(_, _, url)| url).collect();
        out.extend(
            deterministic[window_end..]
                .iter()
                .map(|(_, u)| (*u).clone()),
        );
        out
    }

    /// Deterministically picks up to `fanout_per_shard` primary relays via BLAKE3 rendezvous hashing.
    pub fn select_relays(&self, route_seed: &[u8; 32]) -> Vec<String> {
        let ranked = self.rank_relays(route_seed);
        let take_n = self.config.fanout_per_shard.max(1).min(ranked.len());
        ranked.into_iter().take(take_n).collect()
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
        let (event_id, event_frame) =
            build_signed_blind_event(&coord_hex, &content_b64, &req.write_auth)?;

        let ranked = self.rank_relays(&req.substrate_route_seed);
        let fanout = self.config.fanout_per_shard.max(1).min(ranked.len());
        let primary = &ranked[..fanout];
        let fallback_end = (fanout * 2).min(ranked.len());
        let fallback = &ranked[fanout..fallback_end];

        let (mut replicas_confirmed, mut last_err) = publish_batch(
            primary,
            &event_id,
            &event_frame,
            self.config.io_timeout,
            &self.health,
        )
        .await;

        // Tier-2 automatic failover if all primary relays failed or were temporarily down.
        if replicas_confirmed == 0 && !fallback.is_empty() {
            let (fb_ok, fb_err) = publish_batch(
                fallback,
                &event_id,
                &event_frame,
                self.config.io_timeout,
                &self.health,
            )
            .await;
            replicas_confirmed += fb_ok;
            if fb_err.is_some() {
                last_err = fb_err;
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
        let author_hex = hex::encode(req.ephemeral_schnorr_xonly_key);
        let ranked = self.rank_relays(&req.substrate_route_seed);
        let fanout = self.config.fanout_per_shard.max(1).min(ranked.len());
        let primary = &ranked[..fanout];
        let fallback_end = (fanout * 2).min(ranked.len());
        let fallback = &ranked[fanout..fallback_end];

        let (mut all_blobs, mut any_reachable, mut last_err) = query_batch(
            primary,
            &coord_hex,
            &author_hex,
            self.config.max_candidates,
            self.config.io_timeout,
            self.id(),
            &self.health,
        )
        .await;

        // Tier-2 automatic failover if primary tier had no hit (matches sender's failover tier).
        if all_blobs.is_empty() && !fallback.is_empty() {
            let (fb_blobs, fb_reachable, fb_err) = query_batch(
                fallback,
                &coord_hex,
                &author_hex,
                self.config.max_candidates,
                self.config.io_timeout,
                self.id(),
                &self.health,
            )
            .await;
            any_reachable |= fb_reachable;
            if fb_err.is_some() {
                last_err = fb_err;
            }
            for item in fb_blobs {
                if !all_blobs.iter().any(|existing| existing.blob == item.blob) {
                    all_blobs.push(item);
                }
            }
        }

        if !all_blobs.is_empty() {
            return Ok(all_blobs);
        }
        if any_reachable {
            return Err(SubstrateError::NotFound);
        }
        Err(last_err.unwrap_or_else(|| {
            SubstrateError::TransportUnavailable("all selected blind relays unreachable".into())
        }))
    }
}

fn record_relay_outcome(health: &RelayHealthMap, url: &str, ok: bool) {
    if let Ok(mut guard) = health.write() {
        let entry = guard.entry(url.to_string()).or_default();
        if ok {
            entry.consecutive_failures = 0;
            entry.demoted_until = None;
        } else {
            entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
            if entry.consecutive_failures >= 2 {
                entry.demoted_until = Some(Instant::now() + RELAY_DEMOTION_COOLDOWN);
            }
        }
    }
}

async fn publish_batch(
    urls: &[String],
    event_id: &str,
    event_frame: &str,
    io_timeout: Duration,
    health: &RelayHealthMap,
) -> (u32, Option<SubstrateError>) {
    let mut join_set: JoinSet<(String, Result<(), SubstrateError>)> = JoinSet::new();
    for url in urls {
        let u = url.clone();
        let ev_id = event_id.to_string();
        let frame = event_frame.to_string();
        join_set.spawn(async move {
            let res = publish_event_to_relay(&u, &ev_id, &frame, io_timeout).await;
            (u, res)
        });
    }

    let mut replicas_confirmed = 0u32;
    let mut last_err = None;
    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok((u, Ok(()))) => {
                record_relay_outcome(health, &u, true);
                replicas_confirmed += 1;
            }
            Ok((u, Err(err))) => {
                record_relay_outcome(health, &u, false);
                last_err = Some(err);
            }
            Err(_) => {
                last_err = Some(SubstrateError::TransportUnavailable(
                    "relay publish task aborted".into(),
                ))
            }
        }
    }
    (replicas_confirmed, last_err)
}

async fn query_batch(
    urls: &[String],
    coord_hex: &str,
    author_hex: &str,
    max_candidates: usize,
    io_timeout: Duration,
    substrate_id: SubstrateId,
    health: &RelayHealthMap,
) -> (Vec<FetchedShard>, bool, Option<SubstrateError>) {
    let mut join_set: JoinSet<(String, Result<Vec<FetchedShard>, SubstrateError>)> = JoinSet::new();
    for url in urls {
        let u = url.clone();
        let coord = coord_hex.to_string();
        let author = author_hex.to_string();
        let sid = substrate_id.clone();
        join_set.spawn(async move {
            let res =
                query_relay_for_coord(&u, &coord, &author, max_candidates, io_timeout, sid).await;
            (u, res)
        });
    }

    let mut all_blobs: Vec<FetchedShard> = Vec::new();
    let mut any_reachable = false;
    let mut last_err = None;

    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok((u, Ok(items))) => {
                record_relay_outcome(health, &u, true);
                any_reachable = true;
                for item in items {
                    if !all_blobs.iter().any(|existing| existing.blob == item.blob) {
                        all_blobs.push(item);
                    }
                }
            }
            Ok((u, Err(err))) => {
                record_relay_outcome(health, &u, false);
                last_err = Some(err);
            }
            Err(_) => {
                last_err = Some(SubstrateError::TransportUnavailable(
                    "relay query task aborted".into(),
                ))
            }
        }
    }
    (all_blobs, any_reachable, last_err)
}

/// Builds a NIP-01/78 `["EVENT", ...]` JSON frame signed with the slot's deterministic one-time
/// BIP-340 Schnorr key (zero static identity, and pins `authors` against `#d`-tag eclipsing).
fn build_signed_blind_event(
    coord_hex: &str,
    content_b64: &str,
    write_auth: &EphemeralWriteAuth,
) -> Result<(String, String), SubstrateError> {
    let xonly_bytes = write_auth.schnorr_xonly_key();
    let pubkey_hex = hex::encode(xonly_bytes);

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let jitter = u64::from(xonly_bytes[0] % 30);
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
    let mut id_arr = [0u8; 32];
    id_arr.copy_from_slice(&id_digest);
    let id_hex = hex::encode(id_arr);
    let sig_bytes = write_auth
        .sign_bip340_prehash(&id_arr)
        .map_err(|_| SubstrateError::ProtocolError("bip340 schnorr signing failed".into()))?;
    let sig_hex = hex::encode(sig_bytes);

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

fn bounded_ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_WS_FRAME_BYTES))
        .max_frame_size(Some(MAX_WS_FRAME_BYTES))
}

async fn connect_ws(
    url: &str,
) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>, SubstrateError> {
    let ws_cfg = bounded_ws_config();
    let ep = parse_endpoint_url(url, AllowedSchemes::WsOnly)?;
    let tcp = connect_tcp_through_env_proxy(&ep.host, ep.port).await?;
    let (ws, _) = tokio_tungstenite::client_async_tls_with_config(url, tcp, Some(ws_cfg), None)
        .await
        .map_err(|e| SubstrateError::TransportUnavailable(format!("{url}: {e}")))?;
    Ok(ws)
}

async fn publish_event_to_relay(
    url: &str,
    event_id: &str,
    event_frame: &str,
    timeout: Duration,
) -> Result<(), SubstrateError> {
    let fut = async {
        let ws = connect_ws(url).await?;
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
    author_hex: &str,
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
            "authors": [author_hex],
            "#d": [coord_hex],
            "limit": max_candidates
        }
    ]))
    .map_err(|e| SubstrateError::ProtocolError(format!("req encode failed: {e}")))?;

    let close_frame = serde_json::to_string(&json!(["CLOSE", sub_id]))
        .map_err(|e| SubstrateError::ProtocolError(format!("close encode failed: {e}")))?;

    let overall_deadline = tokio::time::Instant::now() + timeout;
    let ws = tokio::time::timeout_at(overall_deadline, connect_ws(url))
        .await
        .map_err(|_| SubstrateError::Timeout)??;

    let (mut tx, mut rx) = ws.split();
    tokio::time::timeout_at(overall_deadline, tx.send(Message::Text(req_frame.into())))
        .await
        .map_err(|_| SubstrateError::Timeout)?
        .map_err(|e| SubstrateError::TransportUnavailable(format!("{url} req send: {e}")))?;

    let mut results = Vec::new();
    let mut active_deadline = overall_deadline;
    let mut read_error: Option<String> = None;

    loop {
        let next_msg = match tokio::time::timeout_at(active_deadline, rx.next()).await {
            Ok(opt) => opt,
            Err(_) => {
                // If we already got >= 1 valid shard and only the post-hit settle grace expired, succeed!
                if !results.is_empty() {
                    break;
                }
                return Err(SubstrateError::Timeout);
            }
        };
        let Some(msg_res) = next_msg else { break };
        let msg = match msg_res {
            Ok(m) => m,
            Err(e) => {
                read_error = Some(e.to_string());
                break;
            }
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
                let settle = tokio::time::Instant::now() + FIRST_HIT_SETTLE_GRACE;
                if settle < active_deadline {
                    active_deadline = settle;
                }
            }
        } else if (cmd == "EOSE" || cmd == "CLOSED")
            && arr.get(1).and_then(Value::as_str) == Some(sub_id.as_str())
        {
            break;
        }
    }
    let _ = tx.send(Message::Text(close_frame.into())).await;
    let _ = tx.close().await;
    if results.is_empty()
        && let Some(err) = read_error
    {
        return Err(SubstrateError::TransportUnavailable(format!(
            "{url} recv: {err}"
        )));
    }
    Ok(results)
}
