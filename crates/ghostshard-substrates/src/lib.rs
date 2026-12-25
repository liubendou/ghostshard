#![deny(missing_docs)]
#![cfg_attr(
    test,
    allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
//! `ghostshard-substrates`: Pluggable zero-server public-network carriers and concurrent shard router.

/// Default curated pool of independent, zero-registration public NIP-01 relays used as stateless blind walls.
pub const DEFAULT_PUBLIC_BLIND_RELAYS: &[&str] = &[
    "wss://relay.damus.io",
    "wss://nos.lol",
    "wss://relay.primal.net",
    "wss://relay.snort.social",
    "wss://offchain.pub",
    "wss://nostr.mom",
];
