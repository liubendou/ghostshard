use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ghostshard_core::{
    FetchedShard, GetShardRequest, MAX_RAW_SHARD_BYTES, PutReceipt, PutShardRequest, RawShardBlob,
    SHARD_WIRE_BYTES, ShardCoordinate, SubstrateAdapter, SubstrateError, SubstrateId, kdf,
};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;

use crate::proxy::{ParsedEndpoint, connect_tcp_through_env_proxy, parse_endpoint_url};

const COURIER_SIGN_PREFIX: &[u8] = b"ghostshard.v1.courier.put";
const MAX_HTTP_RESPONSE_BYTES: usize = 64 * 1024;

/// Builds the canonical 89-byte signable buffer authenticated by `EphemeralWriteAuth` on courier PUTs.
pub fn courier_put_signable(coordinate: &ShardCoordinate, blob_bytes: &[u8]) -> [u8; 89] {
    let blob_hash = kdf::hash32(blob_bytes);
    let mut out = [0u8; 89];
    out[0..25].copy_from_slice(COURIER_SIGN_PREFIX);
    out[25..57].copy_from_slice(coordinate.as_bytes());
    out[57..89].copy_from_slice(&blob_hash);
    out
}

/// Configuration for [`BlindCourierAdapter`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlindCourierConfig {
    /// One or more HTTP(S) base URLs of zero-knowledge `ghostshard-courier` dead-drop nodes
    /// (e.g., `["https://courier.friend.example", "http://127.0.0.1:8799"]`).
    pub endpoints: Vec<String>,
    /// Per-request I/O timeout.
    pub io_timeout: Duration,
}

impl Default for BlindCourierConfig {
    fn default() -> Self {
        Self {
            endpoints: Vec::new(),
            io_timeout: Duration::from_secs(6),
        }
    }
}

/// TCP/HTTP(S) zero-knowledge Blind Courier substrate adapter (3rd heterogeneous carrier).
///
/// Works seamlessly across UDP-firewalled networks (port 443 TCP), Tor/SOCKS5 proxies, and
/// self-hosted friend nodes without ever revealing user identity or plaintext.
pub struct BlindCourierAdapter {
    endpoints: Vec<(String, ParsedEndpoint)>,
    io_timeout: Duration,
    tls_connector: TlsConnector,
}

impl BlindCourierAdapter {
    /// Creates a new adapter validated against one or more courier base URLs.
    pub fn new(config: BlindCourierConfig) -> Result<Self, SubstrateError> {
        if config.endpoints.is_empty() {
            return Err(SubstrateError::ProtocolError(
                "blind courier adapter requires at least one endpoint URL".into(),
            ));
        }
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();

        let mut parsed = Vec::with_capacity(config.endpoints.len());
        for url in config.endpoints {
            let ep = parse_endpoint_url(&url, false)?;
            parsed.push((url, ep));
        }

        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| SubstrateError::ProtocolError(format!("tls config failed: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();

        Ok(Self {
            endpoints: parsed,
            io_timeout: config.io_timeout,
            tls_connector: TlsConnector::from(Arc::new(tls_cfg)),
        })
    }
}

#[async_trait]
impl SubstrateAdapter for BlindCourierAdapter {
    fn id(&self) -> SubstrateId {
        SubstrateId::from_static("blind-courier-http")
    }

    fn max_payload_bytes(&self) -> usize {
        SHARD_WIRE_BYTES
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
        let vk_hex = hex::encode(req.write_auth.verifying_key());
        let signable = courier_put_signable(&req.coordinate, req.blob.as_bytes());
        let sig_hex = hex::encode(req.write_auth.sign(&signable));
        let body = req.blob.into_bytes();

        let mut join_set: JoinSet<Result<(), SubstrateError>> = JoinSet::new();
        for (_, ep) in &self.endpoints {
            let ep_c = ep.clone();
            let tls = self.tls_connector.clone();
            let coord_c = coord_hex.clone();
            let vk_c = vk_hex.clone();
            let sig_c = sig_hex.clone();
            let body_c = body.clone();
            let timeout = self.io_timeout;
            join_set.spawn(async move {
                let path = format!("{}/v1/shards/{coord_c}", ep_c.path_prefix);
                let req_head = format!(
                    "PUT {path} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nX-GS-VK: {vk_c}\r\nX-GS-Sig: {sig_c}\r\n\r\n",
                    ep_c.host,
                    ep_c.port,
                    body_c.len()
                );
                let (status, _) =
                    tokio::time::timeout(timeout, execute_http(&ep_c, &tls, req_head.as_bytes(), &body_c))
                        .await
                        .map_err(|_| SubstrateError::Timeout)??;
                if status == 200 || status == 201 || status == 204 {
                    Ok(())
                } else {
                    Err(SubstrateError::ProtocolError(format!(
                        "courier PUT returned HTTP {status}"
                    )))
                }
            });
        }

        let mut replicas_confirmed = 0u32;
        let mut last_err = None;
        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok(Ok(())) => replicas_confirmed += 1,
                Ok(Err(e)) => last_err = Some(e),
                Err(_) => {
                    last_err = Some(SubstrateError::TransportUnavailable(
                        "courier put task aborted".into(),
                    ))
                }
            }
        }
        if replicas_confirmed == 0 {
            return Err(last_err.unwrap_or_else(|| {
                SubstrateError::TransportUnavailable("no blind courier accepted shard".into())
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
        let vk_hex = hex::encode(req.ephemeral_verifying_key);

        let mut join_set: JoinSet<(String, Result<Option<RawShardBlob>, SubstrateError>)> =
            JoinSet::new();
        for (url, ep) in &self.endpoints {
            let url_c = url.clone();
            let ep_c = ep.clone();
            let tls = self.tls_connector.clone();
            let coord_c = coord_hex.clone();
            let vk_c = vk_hex.clone();
            let timeout = self.io_timeout;
            join_set.spawn(async move {
                let path = format!("{}/v1/shards/{coord_c}?vk={vk_c}", ep_c.path_prefix);
                let req_head = format!(
                    "GET {path} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\r\n",
                    ep_c.host, ep_c.port
                );
                let res = match tokio::time::timeout(
                    timeout,
                    execute_http(&ep_c, &tls, req_head.as_bytes(), &[]),
                )
                .await
                {
                    Ok(Ok((200, body))) => match RawShardBlob::new(body) {
                        Ok(blob) => Ok(Some(blob)),
                        Err(_) => Ok(None),
                    },
                    Ok(Ok((404, _))) => Ok(None),
                    Ok(Ok((status, _))) => Err(SubstrateError::ProtocolError(format!(
                        "courier GET returned HTTP {status}"
                    ))),
                    Ok(Err(e)) => Err(e),
                    Err(_) => Err(SubstrateError::Timeout),
                };
                (url_c, res)
            });
        }

        let mut blobs = Vec::new();
        let mut any_reachable = false;
        let mut last_err = None;
        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok((url, Ok(Some(blob)))) => {
                    any_reachable = true;
                    if !blobs
                        .iter()
                        .any(|existing: &FetchedShard| existing.blob == blob)
                    {
                        blobs.push(FetchedShard {
                            substrate_id: self.id(),
                            blob,
                            source_hint: Some(url),
                        });
                    }
                }
                Ok((_, Ok(None))) => any_reachable = true,
                Ok((_, Err(e))) => last_err = Some(e),
                Err(_) => {
                    last_err = Some(SubstrateError::TransportUnavailable(
                        "courier get task aborted".into(),
                    ))
                }
            }
        }

        if !blobs.is_empty() {
            return Ok(blobs);
        }
        if any_reachable {
            return Err(SubstrateError::NotFound);
        }
        Err(last_err.unwrap_or_else(|| {
            SubstrateError::TransportUnavailable("all blind couriers unreachable".into())
        }))
    }
}

async fn execute_http(
    ep: &ParsedEndpoint,
    tls_connector: &TlsConnector,
    head: &[u8],
    body: &[u8],
) -> Result<(u16, Vec<u8>), SubstrateError> {
    let tcp = connect_tcp_through_env_proxy(&ep.host, ep.port).await?;
    if ep.use_tls {
        let server_name = ServerName::try_from(ep.host.clone())
            .map_err(|_| SubstrateError::ProtocolError("invalid TLS server name".into()))?;
        let mut tls_stream = tls_connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| SubstrateError::TransportUnavailable(format!("courier TLS: {e}")))?;
        roundtrip_http_stream(&mut tls_stream, head, body).await
    } else {
        let mut plain = tcp;
        roundtrip_http_stream(&mut plain, head, body).await
    }
}

async fn roundtrip_http_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    head: &[u8],
    body: &[u8],
) -> Result<(u16, Vec<u8>), SubstrateError> {
    stream
        .write_all(head)
        .await
        .map_err(|e| SubstrateError::TransportUnavailable(format!("courier write head: {e}")))?;
    if !body.is_empty() {
        stream.write_all(body).await.map_err(|e| {
            SubstrateError::TransportUnavailable(format!("courier write body: {e}"))
        })?;
    }
    stream
        .flush()
        .await
        .map_err(|e| SubstrateError::TransportUnavailable(format!("courier flush: {e}")))?;

    let mut raw = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    while raw.len() < MAX_HTTP_RESPONSE_BYTES {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| SubstrateError::TransportUnavailable(format!("courier read: {e}")))?;
        if n == 0 {
            break;
        }
        let take = n.min(MAX_HTTP_RESPONSE_BYTES - raw.len());
        raw.extend_from_slice(&chunk[..take]);
    }

    let Some(header_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(SubstrateError::ProtocolError(
            "malformed HTTP response from courier".into(),
        ));
    };
    let header_str = String::from_utf8_lossy(&raw[..header_end]);
    let status_line = header_str.lines().next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| SubstrateError::ProtocolError("invalid HTTP status line".into()))?;

    let body_bytes = raw[header_end + 4..].to_vec();
    Ok((status, body_bytes))
}
