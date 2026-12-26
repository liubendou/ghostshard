use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ghostshard_core::{
    FetchedShard, GetShardRequest, MAX_RAW_SHARD_BYTES, PutReceipt, PutShardRequest, RawShardBlob,
    ShardCoordinate, SubstrateAdapter, SubstrateError, SubstrateId,
};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::Notify;

/// Default IPv4 multicast address for zero-internet local Wi-Fi / LAN shard gossip.
pub const DEFAULT_LAN_MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 71, 83);

/// Default UDP port for local Wi-Fi / LAN shard gossip.
pub const DEFAULT_LAN_MULTICAST_PORT: u16 = 47_183;

const PKT_SHARD_DROP: u8 = 0x01;
const PKT_SHARD_QUERY: u8 = 0x02;
const MAX_CACHE_COORDS: usize = 256;
const FIRST_HIT_SETTLE: Duration = Duration::from_millis(80);

/// Configuration for [`LanGossipAdapter`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanGossipConfig {
    /// IPv4 multicast group address (must be in `224.0.0.0/4`, e.g., `239.255.71.83`).
    pub multicast_addr: Ipv4Addr,
    /// UDP port shared by LAN gossip peers.
    pub port: u16,
    /// Timeout waiting for a LAN peer to answer a shard query.
    pub get_timeout: Duration,
    /// Enable IPv4 multicast loopback (allows multiple processes on the same host to communicate).
    pub loopback: bool,
    /// Optional explicit IPv4 interface address for multicast send/join (e.g., `127.0.0.1` for local-only tests).
    pub interface_addr: Ipv4Addr,
}

impl Default for LanGossipConfig {
    fn default() -> Self {
        Self {
            multicast_addr: DEFAULT_LAN_MULTICAST_ADDR,
            port: DEFAULT_LAN_MULTICAST_PORT,
            get_timeout: Duration::from_millis(900),
            loopback: true,
            interface_addr: Ipv4Addr::UNSPECIFIED,
        }
    }
}

struct GossipCache {
    order: VecDeque<ShardCoordinate>,
    map: HashMap<ShardCoordinate, Vec<RawShardBlob>>,
}

impl GossipCache {
    fn new() -> Self {
        Self {
            order: VecDeque::with_capacity(MAX_CACHE_COORDS),
            map: HashMap::with_capacity(MAX_CACHE_COORDS),
        }
    }

    fn insert(&mut self, coord: ShardCoordinate, blob: RawShardBlob) {
        if !self.map.contains_key(&coord) {
            if self.order.len() >= MAX_CACHE_COORDS
                && let Some(oldest) = self.order.pop_front()
            {
                self.map.remove(&oldest);
            }
            self.order.push_back(coord);
        }
        let entry = self.map.entry(coord).or_default();
        if !entry.iter().any(|existing| existing == &blob) && entry.len() < 8 {
            entry.push(blob);
        }
    }

    fn get(&self, coord: &ShardCoordinate) -> Vec<RawShardBlob> {
        self.map.get(coord).cloned().unwrap_or_default()
    }
}

/// Zero-internet local Wi-Fi / LAN UDP multicast shard gossip carrier (`id = "lan-udp-gossip"`).
///
/// Allows devices sharing a local network or hotspot to exchange uniform 846-byte GhostShard
/// shards with zero servers and zero upstream internet connectivity. Passive Wi-Fi observers see
/// only ephemeral random coordinates and IND$-CPA noise blobs.
pub struct LanGossipAdapter {
    socket: Arc<UdpSocket>,
    group_addr: SocketAddr,
    cache: Arc<RwLock<GossipCache>>,
    notify: Arc<Notify>,
    get_timeout: Duration,
    _listener_task: tokio::task::JoinHandle<()>,
}

impl Drop for LanGossipAdapter {
    fn drop(&mut self) {
        self._listener_task.abort();
    }
}

impl LanGossipAdapter {
    /// Binds a reusable multicast UDP socket and spawns the background LAN gossip listener.
    pub fn new(config: LanGossipConfig) -> Result<Self, SubstrateError> {
        let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .map_err(|e| SubstrateError::TransportUnavailable(format!("lan socket create: {e}")))?;
        // Linux fans out multicast with SO_REUSEADDR alone (SO_REUSEPORT load-balances on Linux),
        // whereas macOS/BSD requires SO_REUSEPORT to allow multiple local multicast peers to bind
        // the same UDP port and receive every multicast datagram.
        sock.set_reuse_address(true)
            .map_err(|e| SubstrateError::TransportUnavailable(format!("SO_REUSEADDR: {e}")))?;
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        ))]
        sock.set_reuse_port(true)
            .map_err(|e| SubstrateError::TransportUnavailable(format!("SO_REUSEPORT: {e}")))?;

        let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, config.port);
        sock.bind(&bind_addr.into())
            .map_err(|e| SubstrateError::TransportUnavailable(format!("lan socket bind: {e}")))?;
        sock.set_nonblocking(true)
            .map_err(|e| SubstrateError::TransportUnavailable(format!("nonblocking: {e}")))?;
        sock.set_multicast_loop_v4(config.loopback)
            .map_err(|e| SubstrateError::TransportUnavailable(format!("multicast loop: {e}")))?;
        sock.set_multicast_ttl_v4(1)
            .map_err(|e| SubstrateError::TransportUnavailable(format!("multicast ttl: {e}")))?;
        if config.interface_addr != Ipv4Addr::UNSPECIFIED {
            let _ = sock.set_multicast_if_v4(&config.interface_addr);
        }
        sock.join_multicast_v4(&config.multicast_addr, &config.interface_addr)
            .or_else(|_| sock.join_multicast_v4(&config.multicast_addr, &Ipv4Addr::LOCALHOST))
            .map_err(|e| {
                SubstrateError::TransportUnavailable(format!(
                    "failed to join LAN IPv4 multicast group: {e}"
                ))
            })?;

        let std_udp: std::net::UdpSocket = sock.into();
        let socket = Arc::new(UdpSocket::from_std(std_udp).map_err(|e| {
            SubstrateError::TransportUnavailable(format!("tokio udp wrap failed: {e}"))
        })?);

        let group_addr = SocketAddr::V4(SocketAddrV4::new(config.multicast_addr, config.port));
        let cache = Arc::new(RwLock::new(GossipCache::new()));
        let notify = Arc::new(Notify::new());

        let bg_sock = Arc::clone(&socket);
        let bg_cache = Arc::clone(&cache);
        let bg_notify = Arc::clone(&notify);
        let listener_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 1_500];
            let mut query_cooldown: HashMap<ShardCoordinate, Instant> = HashMap::new();
            loop {
                let (len, src) = match bg_sock.recv_from(&mut buf).await {
                    Ok(pair) => pair,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        continue;
                    }
                };
                if len < 33 {
                    continue;
                }
                let kind = buf[0];
                let mut coord_bytes = [0u8; 32];
                coord_bytes.copy_from_slice(&buf[1..33]);
                let coord = ShardCoordinate::from_bytes(coord_bytes);

                if kind == PKT_SHARD_DROP && len >= 35 {
                    let blob_len = usize::from(u16::from_be_bytes([buf[33], buf[34]]));
                    if 35 + blob_len == len
                        && let Ok(blob) = RawShardBlob::new(buf[35..35 + blob_len].to_vec())
                    {
                        if let Ok(mut guard) = bg_cache.write() {
                            guard.insert(coord, blob);
                        }
                        bg_notify.notify_waiters();
                    }
                } else if kind == PKT_SHARD_QUERY {
                    let now = Instant::now();
                    if query_cooldown
                        .get(&coord)
                        .is_some_and(|last| now.duration_since(*last) < Duration::from_millis(200))
                    {
                        continue;
                    }
                    if query_cooldown.len() >= 256 {
                        query_cooldown
                            .retain(|_, t| now.duration_since(*t) < Duration::from_millis(200));
                    }
                    query_cooldown.insert(coord, now);

                    let blobs = bg_cache.read().map(|g| g.get(&coord)).unwrap_or_default();
                    let dest = if src.ip().is_loopback() {
                        group_addr
                    } else {
                        src
                    };
                    for blob in blobs.into_iter().take(2) {
                        if let Some(pkt) = encode_drop_packet(&coord, &blob) {
                            let _ = bg_sock.send_to(&pkt, dest).await;
                        }
                    }
                }
            }
        });

        Ok(Self {
            socket,
            group_addr,
            cache,
            notify,
            get_timeout: config.get_timeout,
            _listener_task: listener_task,
        })
    }
}

fn encode_drop_packet(coord: &ShardCoordinate, blob: &RawShardBlob) -> Option<Vec<u8>> {
    let len_u16 = u16::try_from(blob.len()).ok()?;
    let mut pkt = Vec::with_capacity(35 + blob.len());
    pkt.push(PKT_SHARD_DROP);
    pkt.extend_from_slice(coord.as_bytes());
    pkt.extend_from_slice(&len_u16.to_be_bytes());
    pkt.extend_from_slice(blob.as_bytes());
    Some(pkt)
}

fn encode_query_packet(coord: &ShardCoordinate) -> [u8; 33] {
    let mut pkt = [0u8; 33];
    pkt[0] = PKT_SHARD_QUERY;
    pkt[1..33].copy_from_slice(coord.as_bytes());
    pkt
}

#[async_trait]
impl SubstrateAdapter for LanGossipAdapter {
    fn id(&self) -> SubstrateId {
        SubstrateId::from_static("lan-udp-gossip")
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
        let pkt = encode_drop_packet(&req.coordinate, &req.blob)
            .ok_or_else(|| SubstrateError::ProtocolError("lan packet encode failed".into()))?;

        if let Ok(mut guard) = self.cache.write() {
            guard.insert(req.coordinate, req.blob);
        }

        // Send two rapid UDP multicast frames 15ms apart for lossy Wi-Fi resilience.
        self.socket
            .send_to(&pkt, self.group_addr)
            .await
            .map_err(|e| SubstrateError::TransportUnavailable(format!("lan multicast put: {e}")))?;
        tokio::time::sleep(Duration::from_millis(15)).await;
        let _ = self.socket.send_to(&pkt, self.group_addr).await;

        Ok(PutReceipt {
            substrate_id: self.id(),
            coordinate: req.coordinate,
            replicas_confirmed: 1,
            latency_ms: start.elapsed().as_millis() as u64,
        })
    }

    async fn get_shard(&self, req: GetShardRequest) -> Result<Vec<FetchedShard>, SubstrateError> {
        // 1. Check local LAN gossip cache immediately.
        let cached = self
            .cache
            .read()
            .map(|g| g.get(&req.coordinate))
            .unwrap_or_default();
        if !cached.is_empty() {
            return Ok(cached
                .into_iter()
                .map(|blob| FetchedShard {
                    substrate_id: self.id(),
                    blob,
                    source_hint: Some("lan-cache".into()),
                })
                .collect());
        }

        // 2. Register and enable wakeup BEFORE sending SHARD_QUERY / re-checking cache to eliminate
        //    lost-wakeup races when a LAN peer responds faster than task yield.
        let deadline = tokio::time::Instant::now() + self.get_timeout;
        let query_pkt = encode_query_packet(&req.coordinate);
        let mut queried = false;

        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if !queried {
                let _ = self.socket.send_to(&query_pkt, self.group_addr).await;
                queried = true;
            }

            let found = self
                .cache
                .read()
                .map(|g| g.get(&req.coordinate))
                .unwrap_or_default();
            if !found.is_empty() {
                tokio::time::sleep(FIRST_HIT_SETTLE).await;
                let final_blobs = self
                    .cache
                    .read()
                    .map(|g| g.get(&req.coordinate))
                    .unwrap_or_default();
                return Ok(final_blobs
                    .into_iter()
                    .map(|blob| FetchedShard {
                        substrate_id: self.id(),
                        blob,
                        source_hint: Some("lan-peer".into()),
                    })
                    .collect());
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                break;
            }
        }

        Err(SubstrateError::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ghostshard_core::{Session, ThresholdConfig};

    use super::*;
    use crate::{RouterConfig, ShardRouter};

    #[tokio::test]
    async fn two_independent_lan_gossip_nodes_exchange_ghostshard_message_with_zero_internet() {
        let port = 47_291;
        let cfg_lan = LanGossipConfig {
            multicast_addr: DEFAULT_LAN_MULTICAST_ADDR,
            port,
            get_timeout: Duration::from_millis(600),
            loopback: true,
            interface_addr: Ipv4Addr::LOCALHOST,
        };

        let alice_lan = Arc::new(LanGossipAdapter::new(cfg_lan.clone()).unwrap());
        let bob_lan = Arc::new(LanGossipAdapter::new(cfg_lan).unwrap());

        let alice_router = ShardRouter::new(vec![alice_lan], RouterConfig::default()).unwrap();
        let bob_router = ShardRouter::new(vec![bob_lan], RouterConfig::default()).unwrap();

        let cfg = ThresholdConfig::default();
        let (mut alice, invite) = Session::new_initiator(cfg).unwrap();
        let mut bob = Session::from_invite(&invite, cfg).unwrap();

        let rep = alice_router
            .send_message(
                &mut alice,
                b"zero-internet-lan-multicast-works",
                1_766_730_000,
            )
            .await
            .unwrap();
        assert_eq!(rep.stored_count, 9);

        let poll = bob_router.poll_receive(&mut bob).await.unwrap();
        assert_eq!(poll.delivered_messages.len(), 1);
        assert_eq!(
            poll.delivered_messages[0].plaintext,
            b"zero-internet-lan-multicast-works"
        );
    }
}
