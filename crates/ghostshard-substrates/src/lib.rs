#![deny(missing_docs)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
//! `ghostshard-substrates`: Pluggable zero-server public-network carriers and concurrent shard router.

/// Rotating zero-registration public NIP-01 WebSocket blind-wall pool adapter.
pub mod blind_relay;
/// Self-hostable TCP/HTTP(S) zero-knowledge Blind Courier dead-drop adapter.
pub mod courier;
/// BitTorrent Mainline DHT (BEP-44 Mutable Items) zero-server carrier adapter.
pub mod dht;
/// Live carrier and relay health diagnostics.
pub mod health;
/// Zero-internet local Wi-Fi / LAN UDP multicast shard gossip carrier.
pub mod lan_gossip;
/// Deterministic fault- and adversary-injecting in-memory carrier.
pub mod memory;
/// Pure-Rust SOCKS5 (Tor) and HTTP CONNECT proxy tunnel helpers.
pub mod proxy;
/// Concurrent multi-substrate shard router with balanced placement and early-termination receive.
pub mod router;

pub use blind_relay::{BLIND_RELAY_EVENT_KIND, BlindRelayConfig, BlindRelayPoolAdapter};
pub use courier::{BlindCourierAdapter, BlindCourierConfig, courier_put_signable};
pub use dht::{BEP44_MAX_VALUE_BYTES, MainlineDhtAdapter, MainlineDhtConfig};
pub use health::{CarrierHealthEntry, probe_bittorrent_dht, probe_blind_relays};
pub use lan_gossip::{
    DEFAULT_LAN_MULTICAST_ADDR, DEFAULT_LAN_MULTICAST_PORT, LanGossipAdapter, LanGossipConfig,
};
pub use memory::{FaultProfile, MemoryFaultySubstrate, MemoryStats};
pub use router::{
    DispatchReport, PlacementStrategy, PollReport, RouterConfig, RouterError, ShardDispatchOutcome,
    ShardDispatchStatus, ShardFetchOutcome, ShardRouter,
};

/// Default curated pool of live-verified independent, zero-registration public NIP-01 relays
/// used as stateless blind walls (users may override or disable via `--pure-p2p`).
pub const DEFAULT_PUBLIC_BLIND_RELAYS: &[&str] = &[
    "wss://nos.lol",
    "wss://relay.primal.net",
    "wss://relay.snort.social",
    "wss://nostr.bitcoiner.social",
];
