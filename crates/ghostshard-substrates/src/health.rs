use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ghostshard_core::{Session, SubstrateAdapter, ThresholdConfig};
use serde::{Deserialize, Serialize};

use crate::{BlindRelayConfig, BlindRelayPoolAdapter, MainlineDhtAdapter, MainlineDhtConfig};

/// Live health diagnostic result for a single carrier or relay endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CarrierHealthEntry {
    /// Carrier category (e.g., `"bt-dht-bep44"`, `"blind-relay"`, `"lan-udp-gossip"`).
    pub carrier: String,
    /// Specific endpoint or identifier.
    pub endpoint: String,
    /// Whether this endpoint passed real read/write or bootstrap verification.
    pub healthy: bool,
    /// Round-trip latency in milliseconds.
    pub latency_ms: u64,
    /// Human-readable status detail.
    pub detail: String,
}

/// Probes each configured public blind relay with a real 846-byte disposable shard write + readback.
pub async fn probe_blind_relays(
    relay_urls: &[String],
    timeout: Duration,
) -> Vec<CarrierHealthEntry> {
    let cfg = ThresholdConfig::default();
    let Ok((mut alice, invite)) = Session::new_initiator(cfg) else {
        return Vec::new();
    };
    let Ok(bob) = Session::from_invite(&invite, cfg) else {
        return Vec::new();
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let Ok(outbound) = alice.seal_message(b"gs-health-probe", now) else {
        return Vec::new();
    };
    let probes = bob.probe_requests();
    let Some(put_req) = outbound.shards.first().map(|s| s.put_request.clone()) else {
        return Vec::new();
    };
    let Some(get_req) = probes.first().and_then(|p| p.requests.first()).cloned() else {
        return Vec::new();
    };

    let mut handles = Vec::with_capacity(relay_urls.len());
    for url in relay_urls {
        let url_owned = url.clone();
        let put_c = put_req.clone();
        let get_c = get_req.clone();
        handles.push(tokio::spawn(async move {
            let start = Instant::now();
            let adapter = match BlindRelayPoolAdapter::new(BlindRelayConfig {
                relay_urls: vec![url_owned.clone()],
                fanout_per_shard: 1,
                io_timeout: timeout,
                max_candidates: 4,
            }) {
                Ok(a) => a,
                Err(e) => {
                    return CarrierHealthEntry {
                        carrier: "blind-relay".into(),
                        endpoint: url_owned,
                        healthy: false,
                        latency_ms: start.elapsed().as_millis() as u64,
                        detail: e.to_string(),
                    };
                }
            };

            match adapter.put_shard(put_c.clone()).await {
                Ok(receipt) => {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    match adapter.get_shard(get_c).await {
                        Ok(blobs) if blobs.iter().any(|b| b.blob == put_c.blob) => {
                            CarrierHealthEntry {
                                carrier: "blind-relay".into(),
                                endpoint: url_owned,
                                healthy: true,
                                latency_ms: start.elapsed().as_millis() as u64,
                                detail: format!("put={}ms readback=ok", receipt.latency_ms),
                            }
                        }
                        Ok(blobs) => CarrierHealthEntry {
                            carrier: "blind-relay".into(),
                            endpoint: url_owned,
                            healthy: false,
                            latency_ms: start.elapsed().as_millis() as u64,
                            detail: format!("put ok, readback mismatched ({} blobs)", blobs.len()),
                        },
                        Err(e) => CarrierHealthEntry {
                            carrier: "blind-relay".into(),
                            endpoint: url_owned,
                            healthy: false,
                            latency_ms: start.elapsed().as_millis() as u64,
                            detail: format!("put={}ms, get failed: {e}", receipt.latency_ms),
                        },
                    }
                }
                Err(e) => CarrierHealthEntry {
                    carrier: "blind-relay".into(),
                    endpoint: url_owned,
                    healthy: false,
                    latency_ms: start.elapsed().as_millis() as u64,
                    detail: format!("put failed: {e}"),
                },
            }
        }));
    }

    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(entry) = h.await {
            out.push(entry);
        }
    }
    out
}

/// Probes global BitTorrent Mainline DHT UDP bootstrap reachability from the current host.
pub async fn probe_bittorrent_dht(timeout: Duration) -> CarrierHealthEntry {
    let start = Instant::now();
    match MainlineDhtAdapter::new(MainlineDhtConfig::default()) {
        Ok(dht) => {
            let ok = dht.wait_bootstrapped(timeout).await;
            let (est_nodes, firewalled) = dht.dht_diagnostics().await;
            CarrierHealthEntry {
                carrier: "bt-dht-bep44".into(),
                endpoint: "global-mainline-dht (UDP 6881)".into(),
                healthy: ok,
                latency_ms: start.elapsed().as_millis() as u64,
                detail: if ok {
                    format!("bootstrapped (est_nodes={est_nodes}, firewalled={firewalled})")
                } else {
                    format!("UDP bootstrap unreachable/firewalled (est_nodes={est_nodes})")
                },
            }
        }
        Err(e) => CarrierHealthEntry {
            carrier: "bt-dht-bep44".into(),
            endpoint: "global-mainline-dht (UDP 6881)".into(),
            healthy: false,
            latency_ms: start.elapsed().as_millis() as u64,
            detail: e.to_string(),
        },
    }
}
