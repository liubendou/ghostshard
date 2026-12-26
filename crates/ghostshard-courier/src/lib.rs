#![deny(missing_docs)]
//! Self-hostable, zero-knowledge, zero-account HTTP blind dead-drop courier node for GhostShard.
//!
//! Stores strictly uniform 846-byte IND$-CPA wire shards keyed by ephemeral one-time coordinates.
//! Every write must present a valid one-time Ed25519 signature over `(coordinate, blake3(blob))`,
//! preventing third-party overwrite poisoning while revealing zero user identity or plaintext.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use ghostshard_core::{EphemeralWriteAuth, SHARD_WIRE_BYTES, ShardCoordinate};
use ghostshard_substrates::courier_put_signable;
use serde::Deserialize;
use serde_json::json;

/// Configuration for a zero-knowledge blind courier node.
#[derive(Debug, Clone)]
pub struct CourierServerConfig {
    /// Maximum number of 846-byte shards retained in memory (default: 50,000 ~= 45 MiB).
    pub max_shards: usize,
    /// Retention time-to-live for stored shards before automatic eviction (default: 72 hours).
    pub ttl: Duration,
}

impl Default for CourierServerConfig {
    fn default() -> Self {
        Self {
            max_shards: 50_000,
            ttl: Duration::from_secs(72 * 3600),
        }
    }
}

struct StoredEntry {
    generation: u64,
    verifying_key: [u8; 32],
    blob: Vec<u8>,
    expires_at: Instant,
}

struct StoreInner {
    entries: HashMap<[u8; 32], StoredEntry>,
    /// Generation-tagged FIFO queue eliminating stale duplicate eviction and TTL head-of-line blocking.
    order: VecDeque<(u64, [u8; 32])>,
    next_generation: u64,
}

/// Thread-safe bounded in-memory dead-drop store for `ghostshard-courier`.
#[derive(Clone)]
pub struct CourierStore {
    inner: Arc<RwLock<StoreInner>>,
    puts_accepted: Arc<AtomicU64>,
    puts_rejected: Arc<AtomicU64>,
    gets_hit: Arc<AtomicU64>,
    config: CourierServerConfig,
}

impl CourierStore {
    /// Creates a new bounded zero-knowledge courier store (clamping `max_shards >= 1`).
    pub fn new(mut config: CourierServerConfig) -> Self {
        config.max_shards = config.max_shards.max(1);
        Self {
            inner: Arc::new(RwLock::new(StoreInner {
                entries: HashMap::new(),
                order: VecDeque::new(),
                next_generation: 1,
            })),
            puts_accepted: Arc::new(AtomicU64::new(0)),
            puts_rejected: Arc::new(AtomicU64::new(0)),
            gets_hit: Arc::new(AtomicU64::new(0)),
            config,
        }
    }

    fn evict_expired(inner: &mut StoreInner, now: Instant) {
        while let Some(&(gen_id, key)) = inner.order.front() {
            match inner.entries.get(&key) {
                None => {
                    let _ = inner.order.pop_front();
                }
                Some(entry) if entry.generation != gen_id => {
                    // Superseded queue entry from an earlier same-key refresh; drop cleanly.
                    let _ = inner.order.pop_front();
                }
                Some(entry) if entry.expires_at <= now => {
                    let _ = inner.order.pop_front();
                    inner.entries.remove(&key);
                }
                Some(_) => break,
            }
        }
    }

    fn evict_oldest_live(inner: &mut StoreInner) {
        while let Some((gen_id, key)) = inner.order.pop_front() {
            let matches = inner
                .entries
                .get(&key)
                .is_some_and(|e| e.generation == gen_id);
            if matches {
                inner.entries.remove(&key);
                break;
            }
        }
    }
}

#[derive(Deserialize)]
struct GetShardQuery {
    vk: Option<String>,
}

/// Builds the Axum router for `ghostshard-courier`.
pub fn build_courier_router(store: CourierStore) -> Router {
    Router::new()
        .route("/health", get(get_health))
        .route("/v1/shards/{coord}", put(put_shard).get(get_shard))
        .layer(DefaultBodyLimit::max(SHARD_WIRE_BYTES + 64))
        .with_state(store)
}

async fn get_health(State(store): State<CourierStore>) -> impl IntoResponse {
    let stored = store.inner.read().map(|g| g.entries.len()).unwrap_or(0);
    Json(json!({
        "status": "ok",
        "protocol": "ghostshard-blind-courier-v1",
        "stored_shards": stored,
        "max_shards": store.config.max_shards,
        "ttl_hours": store.config.ttl.as_secs() / 3600,
        "puts_accepted": store.puts_accepted.load(Ordering::Relaxed),
        "puts_rejected": store.puts_rejected.load(Ordering::Relaxed),
        "gets_hit": store.gets_hit.load(Ordering::Relaxed),
    }))
}

async fn put_shard(
    State(store): State<CourierStore>,
    Path(coord_hex): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if body.len() != SHARD_WIRE_BYTES {
        store.puts_rejected.fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "shard payload must be exact 846 bytes" })),
        )
            .into_response();
    }

    let Some(coord_arr) = decode_hex_32(&coord_hex) else {
        store.puts_rejected.fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "coordinate must be 64 hex chars" })),
        )
            .into_response();
    };
    let Some(vk_arr) = headers
        .get("x-gs-vk")
        .and_then(|v| v.to_str().ok())
        .and_then(decode_hex_32)
    else {
        store.puts_rejected.fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "missing or invalid X-GS-VK header" })),
        )
            .into_response();
    };
    let Some(sig_arr) = headers
        .get("x-gs-sig")
        .and_then(|v| v.to_str().ok())
        .and_then(decode_hex_64)
    else {
        store.puts_rejected.fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "missing or invalid X-GS-Sig header" })),
        )
            .into_response();
    };

    let coord = ShardCoordinate::from_bytes(coord_arr);
    let signable = courier_put_signable(&coord, &body);
    if EphemeralWriteAuth::verify_with_key(&vk_arr, &signable, &sig_arr).is_err() {
        store.puts_rejected.fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "ed25519 write signature verification failed" })),
        )
            .into_response();
    }

    let now = Instant::now();
    let Ok(mut guard) = store.inner.write() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "courier store lock unavailable" })),
        )
            .into_response();
    };
    CourierStore::evict_expired(&mut guard, now);

    // Prevent third-party overwrite of an already-occupied slot by a different key!
    if let Some(existing) = guard.entries.get(&coord_arr)
        && existing.expires_at > now
        && existing.verifying_key != vk_arr
    {
        store.puts_rejected.fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::CONFLICT,
            Json(json!({ "error": "coordinate already claimed by another key" })),
        )
            .into_response();
    }

    if !guard.entries.contains_key(&coord_arr) {
        while guard.entries.len() >= store.config.max_shards {
            CourierStore::evict_oldest_live(&mut guard);
        }
    }

    let gen_id = guard.next_generation;
    guard.next_generation = guard.next_generation.wrapping_add(1).max(1);
    guard.order.push_back((gen_id, coord_arr));
    guard.entries.insert(
        coord_arr,
        StoredEntry {
            generation: gen_id,
            verifying_key: vk_arr,
            blob: body.to_vec(),
            expires_at: now + store.config.ttl,
        },
    );
    store.puts_accepted.fetch_add(1, Ordering::Relaxed);

    (StatusCode::CREATED, Json(json!({ "stored": true }))).into_response()
}

async fn get_shard(
    State(store): State<CourierStore>,
    Path(coord_hex): Path<String>,
    Query(query): Query<GetShardQuery>,
) -> Response {
    let Some(coord_arr) = decode_hex_32(&coord_hex) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let expected_vk = match query.vk.as_deref() {
        Some(vk_hex) => match decode_hex_32(vk_hex) {
            Some(arr) => Some(arr),
            None => return StatusCode::BAD_REQUEST.into_response(),
        },
        None => None,
    };

    let now = Instant::now();
    // Concurrent lock-free read hot path (expired entries are ignored and reclaimed on writes).
    let found = {
        let Ok(guard) = store.inner.read() else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        guard.entries.get(&coord_arr).and_then(|entry| {
            if entry.expires_at <= now {
                return None;
            }
            if let Some(req_vk) = expected_vk
                && entry.verifying_key != req_vk
            {
                return None;
            }
            Some((entry.blob.clone(), hex::encode(entry.verifying_key)))
        })
    };

    match found {
        Some((blob, vk_hex)) => {
            store.gets_hit.fetch_add(1, Ordering::Relaxed);
            let mut resp = (StatusCode::OK, blob).into_response();
            let headers = resp.headers_mut();
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            if let Ok(vk_val) = HeaderValue::from_str(&vk_hex) {
                headers.insert(HeaderName::from_static("x-gs-vk"), vk_val);
            }
            resp
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let bytes = hex::decode(s).ok()?;
    bytes.try_into().ok()
}

fn decode_hex_64(s: &str) -> Option<[u8; 64]> {
    if s.len() != 128 {
        return None;
    }
    let bytes = hex::decode(s).ok()?;
    bytes.try_into().ok()
}
