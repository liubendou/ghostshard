use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures_util::StreamExt;
use ghostshard_core::{
    FetchedShard, GetShardRequest, MAX_RAW_SHARD_BYTES, PutReceipt, PutShardRequest, RawShardBlob,
    SubstrateAdapter, SubstrateError, SubstrateId,
};
use mainline::async_dht::AsyncDht;
use mainline::{Dht, MutableItem};
use serde::{Deserialize, Serialize};

/// BEP-44 mutable item hard maximum value size in bytes (`v` field limit is 1,000 bytes).
pub const BEP44_MAX_VALUE_BYTES: usize = 960;

const FIRST_HIT_GRACE: Duration = Duration::from_millis(150);

/// Configuration for [`MainlineDhtAdapter`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MainlineDhtConfig {
    /// Optional custom bootstrap nodes (`host:port`). `None` uses the global public BitTorrent DHT bootstrap nodes.
    pub bootstrap_nodes: Option<Vec<String>>,
    /// Optional explicit IPv4 bind address (e.g., `127.0.0.1` for isolated local testnet).
    pub bind_address: Option<Ipv4Addr>,
    /// Timeout for individual BEP-44 `put_mutable` calls.
    pub put_timeout: Duration,
    /// Timeout for individual BEP-44 `get_mutable` calls.
    pub get_timeout: Duration,
    /// Maximum candidate items collected per `get_shard` lookup.
    pub max_candidates: usize,
}

impl Default for MainlineDhtConfig {
    fn default() -> Self {
        Self {
            bootstrap_nodes: None,
            bind_address: None,
            put_timeout: Duration::from_secs(15),
            get_timeout: Duration::from_secs(10),
            max_candidates: 8,
        }
    }
}

/// BitTorrent Mainline DHT (BEP-44 Mutable Items) zero-server carrier adapter.
///
/// Publishes each 846-byte uniform noise shard as a BEP-44 mutable item signed by the one-time
/// ephemeral Ed25519 key derived from the Coordinate Hopping Ratchet, preventing third-party
/// overwrite poisoning without exposing any static user identity.
pub struct MainlineDhtAdapter {
    dht: AsyncDht,
    config: MainlineDhtConfig,
}

impl MainlineDhtAdapter {
    /// Creates and starts a BitTorrent Mainline DHT client node.
    pub fn new(config: MainlineDhtConfig) -> Result<Self, SubstrateError> {
        let mut builder = Dht::builder();
        if let Some(ref nodes) = config.bootstrap_nodes {
            builder.bootstrap(nodes);
        }
        if let Some(addr) = config.bind_address {
            builder.bind_address(addr);
        }
        let dht = builder
            .build()
            .map_err(|e| SubstrateError::TransportUnavailable(format!("dht init failed: {e}")))?
            .as_async();

        Ok(Self { dht, config })
    }

    /// Waits up to `timeout` for initial DHT routing table bootstrapping.
    pub async fn wait_bootstrapped(&self, timeout: Duration) -> bool {
        tokio::time::timeout(timeout, self.dht.bootstrapped())
            .await
            .unwrap_or(false)
    }

    /// Returns `(estimated_dht_nodes, firewalled)` diagnostic snapshot from the local DHT node.
    pub async fn dht_diagnostics(&self) -> (usize, bool) {
        let info = self.dht.info().await;
        (info.dht_size_estimate().0, info.firewalled())
    }

    /// Encodes the exact BEP-44 signable byte buffer (`4:salt<len>:<salt>3:seqi<seq>e1:v<len>:<v>`).
    pub fn encode_bep44_signable(seq: i64, value: &[u8], salt: Option<&[u8]>) -> Vec<u8> {
        let mut signable = Vec::with_capacity(value.len() + 64);
        if let Some(salt_bytes) = salt {
            signable.extend_from_slice(format!("4:salt{}:", salt_bytes.len()).as_bytes());
            signable.extend_from_slice(salt_bytes);
        }
        signable.extend_from_slice(format!("3:seqi{seq}e1:v{}:", value.len()).as_bytes());
        signable.extend_from_slice(value);
        signable
    }
}

#[async_trait]
impl SubstrateAdapter for MainlineDhtAdapter {
    fn id(&self) -> SubstrateId {
        SubstrateId::from_static("bt-dht-bep44")
    }

    fn max_payload_bytes(&self) -> usize {
        BEP44_MAX_VALUE_BYTES.min(MAX_RAW_SHARD_BYTES)
    }

    async fn put_shard(&self, req: PutShardRequest) -> Result<PutReceipt, SubstrateError> {
        let start = Instant::now();
        let max_len = self.max_payload_bytes();
        if req.blob.len() > max_len {
            return Err(SubstrateError::PayloadTooLarge {
                size: req.blob.len(),
                max: max_len,
            });
        }

        let salt = req.coordinate.bep44_salt();
        let seq = 1i64;
        let signable = Self::encode_bep44_signable(seq, req.blob.as_bytes(), Some(&salt));
        let signature = req.write_auth.sign(&signable);
        let item = MutableItem::new_signed_unchecked(
            req.write_auth.verifying_key(),
            signature,
            req.blob.as_bytes(),
            seq,
            Some(&salt),
        );

        let outcome =
            tokio::time::timeout(self.config.put_timeout, self.dht.put_mutable(item, None))
                .await
                .map_err(|_| SubstrateError::Timeout)?
                .map_err(|e| {
                    SubstrateError::TransportUnavailable(format!("dht put_mutable: {e}"))
                })?;

        Ok(PutReceipt {
            substrate_id: self.id(),
            coordinate: req.coordinate,
            replicas_confirmed: outcome.stored_at,
            latency_ms: start.elapsed().as_millis() as u64,
        })
    }

    async fn get_shard(&self, req: GetShardRequest) -> Result<Vec<FetchedShard>, SubstrateError> {
        let salt = req.coordinate.bep44_salt();
        let mut stream = self
            .dht
            .get_mutable(&req.ephemeral_verifying_key, Some(&salt), None);
        let mut results: Vec<FetchedShard> = Vec::new();
        let overall_deadline = tokio::time::Instant::now() + self.config.get_timeout;
        let mut active_deadline = overall_deadline;
        let substrate_id = self.id();

        while results.len() < self.config.max_candidates {
            match tokio::time::timeout_at(active_deadline, stream.next()).await {
                Ok(Some(item)) => {
                    if let Ok(blob) = RawShardBlob::new(item.value().to_vec())
                        && !results.iter().any(|existing| existing.blob == blob)
                    {
                        results.push(FetchedShard {
                            substrate_id: substrate_id.clone(),
                            blob,
                            source_hint: Some(format!("bep44-target:{}", item.target())),
                        });
                        // Once we receive a valid signed item, cap remaining wait to a brief settle grace.
                        let grace_deadline = tokio::time::Instant::now() + FIRST_HIT_GRACE;
                        if grace_deadline < active_deadline {
                            active_deadline = grace_deadline;
                        }
                    }
                }
                Ok(None) | Err(_) => break,
            }
        }

        if results.is_empty() {
            return Err(SubstrateError::NotFound);
        }
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ghostshard_core::{Session, ThresholdConfig};
    use mainline::Testnet;

    use super::*;
    use crate::{RouterConfig, ShardRouter};

    #[test]
    fn encode_bep44_signable_matches_bep44_canonical_specification() {
        let signable = MainlineDhtAdapter::encode_bep44_signable(1, b"hello", Some(b"s1"));
        assert_eq!(signable, b"4:salt2:s13:seqi1e1:v5:hello");

        let no_salt = MainlineDhtAdapter::encode_bep44_signable(1, b"hello", None);
        assert_eq!(no_salt, b"3:seqi1e1:v5:hello");
    }

    #[tokio::test]
    async fn real_udp_bep44_testnet_transfers_846_byte_ghostshard_messages_between_two_nodes() {
        let testnet = Testnet::builder(8).build().unwrap();

        let make_node = || {
            Arc::new(
                MainlineDhtAdapter::new(MainlineDhtConfig {
                    bootstrap_nodes: Some(testnet.bootstrap.clone()),
                    bind_address: Some(Ipv4Addr::LOCALHOST),
                    put_timeout: Duration::from_secs(10),
                    get_timeout: Duration::from_secs(8),
                    max_candidates: 8,
                })
                .unwrap(),
            )
        };

        let alice_dht = make_node();
        let bob_dht = make_node();
        assert!(alice_dht.wait_bootstrapped(Duration::from_secs(5)).await);
        assert!(bob_dht.wait_bootstrapped(Duration::from_secs(5)).await);

        let alice_router = ShardRouter::new(vec![alice_dht], RouterConfig::default()).unwrap();
        let bob_router = ShardRouter::new(vec![bob_dht], RouterConfig::default()).unwrap();

        let cfg = ThresholdConfig::default();
        let (mut alice, invite) = Session::new_initiator(cfg).unwrap();
        let mut bob = Session::from_invite(&invite, cfg).unwrap();

        let rep = alice_router
            .send_message(
                &mut alice,
                b"zero-server-bep44-udp-dht-works",
                1_766_720_000,
            )
            .await
            .unwrap();
        assert!(rep.quorum_met);
        assert!(rep.stored_count >= 3);

        let poll = bob_router.poll_receive(&mut bob).await.unwrap();
        assert_eq!(poll.delivered_messages.len(), 1);
        assert_eq!(
            poll.delivered_messages[0].plaintext,
            b"zero-server-bep44-udp-dht-works"
        );
    }
}
