#![deny(missing_docs)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
//! `ghostshard-substrates`: Pluggable zero-server public-network carriers and concurrent shard router.

/// Rotating zero-registration public NIP-01 WebSocket blind-wall pool adapter.
pub mod blind_relay;
/// BitTorrent Mainline DHT (BEP-44 Mutable Items) zero-server carrier adapter.
pub mod dht;
/// Deterministic fault- and adversary-injecting in-memory carrier.
pub mod memory;
/// Concurrent multi-substrate shard router with balanced placement and early-termination receive.
pub mod router;

pub use blind_relay::{BLIND_RELAY_EVENT_KIND, BlindRelayConfig, BlindRelayPoolAdapter};
pub use dht::{BEP44_MAX_VALUE_BYTES, MainlineDhtAdapter, MainlineDhtConfig};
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
