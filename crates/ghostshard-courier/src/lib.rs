#![deny(missing_docs)]
//! Self-hostable, zero-knowledge, zero-account HTTP blind dead-drop courier node for GhostShard.
//!
//! Stores strictly uniform 846-byte IND$-CPA wire shards keyed by ephemeral one-time coordinates.
//! Every write must present a valid one-time Ed25519 signature over `(coordinate, blake3(blob))`,
//! preventing third-party overwrite poisoning while revealing zero user identity or plaintext.

use std::collections::{HashMap, VecDeque};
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
    verifying_key: [u8; 32],
    blob: Vec<u8>,
    expires_at: Instant,
}

struct StoreInner {
    entries: HashMap<[u8; 32], StoredEntry>,
    order: VecDeque<[u8; 32]>,
    puts_accepted: u64,
    puts_rejected: u64,
    gets_hit: u64,
}

/// Thread-safe bounded in-memory dead-drop store for `ghostshard-courier`.
#[derive(Clone)]
pub struct CourierStore {
    inner: Arc<RwLock<StoreInner>>,
    config: CourierServerConfig,
}

impl CourierStore {
    /// Creates a new bounded zero-knowledge courier store.
    pub fn new(config: CourierServerConfig) -> Self {
        Self {
            inner: Arc::new(RwLock::new(StoreInner {
                entries: HashMap::new(),
                order: VecDeque::new(),
                puts_accepted: 0,
                puts_rejected: 0,
                gets_hit: 0,
            })),
            config,
        }
    }

    fn evict_expired(inner: &mut StoreInner, now: Instant) {
        while let Some(&front) = inner.order.front() {
            let expired = inner
                .entries
                .get(&front)
                .is_none_or(|entry| entry.expires_at <= now);
            if expired {
                let _ = inner.order.pop_front();
                inner.entries.remove(&front);
            } else {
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
    let (stored, puts_ok, puts_rej, gets_hit) = store
        .inner
        .read()
        .map(|g| {
            (
                g.entries.len(),
                g.puts_accepted,
                g.puts_rejected,
                g.gets_hit,
            )
        })
        .unwrap_or((0, 0, 0, 0));
    Json(json!({
        "status": "ok",
        "protocol": "ghostshard-blind-courier-v1",
        "stored_shards": stored,
        "max_shards": store.config.max_shards,
        "ttl_hours": store.config.ttl.as_secs() / 3600,
        "puts_accepted": puts_ok,
        "puts_rejected": puts_rej,
        "gets_hit": gets_hit,
    }))
}

async fn put_shard(
    State(store): State<CourierStore>,
    Path(coord_hex): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if body.len() != SHARD_WIRE_BYTES {
        record_reject(&store);
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "shard payload must be exact 846 bytes" })),
        )
            .into_response();
    }

    let Some(coord_arr) = decode_hex_32(&coord_hex) else {
        record_reject(&store);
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
        record_reject(&store);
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
        record_reject(&store);
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "missing or invalid X-GS-Sig header" })),
        )
            .into_response();
    };

    let coord = ShardCoordinate::from_bytes(coord_arr);
    let signable = courier_put_signable(&coord, &body);
    if EphemeralWriteAuth::verify_with_key(&vk_arr, &signable, &sig_arr).is_err() {
        record_reject(&store);
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "ed25519 write signature verification failed" })),
        )
            .into_response();
    }

    let now = Instant::now();
    if let Ok(mut guard) = store.inner.write() {
        CourierStore::evict_expired(&mut guard, now);

        // Prevent third-party overwrite of an already-occupied slot by a different key!
        if let Some(existing) = guard.entries.get(&coord_arr)
            && existing.expires_at > now
            && existing.verifying_key != vk_arr
        {
            guard.puts_rejected = guard.puts_rejected.saturating_add(1);
            return (
                StatusCode::CONFLICT,
                Json(json!({ "error": "coordinate already claimed by another key" })),
            )
                .into_response();
        }

        if !guard.entries.contains_key(&coord_arr) {
            while guard.entries.len() >= store.config.max_shards {
                if let Some(oldest) = guard.order.pop_front() {
                    guard.entries.remove(&oldest);
                } else {
                    break;
                }
            }
            guard.order.push_back(coord_arr);
        }

        guard.entries.insert(
            coord_arr,
            StoredEntry {
                verifying_key: vk_arr,
                blob: body.to_vec(),
                expires_at: now + store.config.ttl,
            },
        );
        guard.puts_accepted = guard.puts_accepted.saturating_add(1);
    }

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
    let found = store.inner.write().ok().and_then(|mut guard| {
        let entry = guard.entries.get(&coord_arr)?;
        if entry.expires_at <= now {
            guard.entries.remove(&coord_arr);
            return None;
        }
        if let Some(req_vk) = expected_vk
            && entry.verifying_key != req_vk
        {
            return None;
        }
        let blob = entry.blob.clone();
        let vk_hex = hex::encode(entry.verifying_key);
        guard.gets_hit = guard.gets_hit.saturating_add(1);
        Some((blob, vk_hex))
    });

    match found {
        Some((blob, vk_hex)) => {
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

fn record_reject(store: &CourierStore) {
    if let Ok(mut guard) = store.inner.write() {
        guard.puts_rejected = guard.puts_rejected.saturating_add(1);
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
