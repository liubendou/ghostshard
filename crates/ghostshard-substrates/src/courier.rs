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

use crate::proxy::{
    AllowedSchemes, ParsedEndpoint, connect_tcp_through_env_proxy, parse_endpoint_url,
};

const COURIER_SIGN_PREFIX: &[u8] = b"ghostshard.v1.courier.put";
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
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
/// Works seamlessly across UDP-firewalled networks (port 443 TCP), TLS reverse proxies
/// (Caddy/Nginx with `Content-Length` or `Transfer-Encoding: chunked`), Tor/SOCKS5 proxies,
/// and self-hosted friend nodes without ever revealing user identity or plaintext.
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
            let ep = parse_endpoint_url(&url, AllowedSchemes::HttpOnly)?;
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
                let host_hdr = ep_c.http_host_header();
                let req_head = format!(
                    "PUT {path} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nX-GS-VK: {vk_c}\r\nX-GS-Sig: {sig_c}\r\n\r\n",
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
                let host_hdr = ep_c.http_host_header();
                let req_head =
                    format!("GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n");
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

enum BodyFraming {
    Chunked,
    ContentLength(usize),
    UntilEof,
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
    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if raw.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(SubstrateError::ProtocolError(
                "HTTP response headers exceeded 16 KiB".into(),
            ));
        }
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| SubstrateError::TransportUnavailable(format!("courier read: {e}")))?;
        if n == 0 {
            return Err(SubstrateError::ProtocolError(
                "malformed HTTP response from courier (EOF before headers)".into(),
            ));
        }
        let take = n.min(MAX_HTTP_RESPONSE_BYTES.saturating_sub(raw.len()));
        raw.extend_from_slice(&chunk[..take]);
    };

    let header_str = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = header_str.lines();
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| SubstrateError::ProtocolError("invalid HTTP status line".into()))?;

    let mut is_chunked = false;
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let lname = name.trim().to_ascii_lowercase();
            let lval = val.trim().to_ascii_lowercase();
            if lname == "transfer-encoding" && lval.contains("chunked") {
                is_chunked = true;
            } else if lname == "content-length"
                && let Ok(n) = lval.parse::<usize>()
            {
                content_len = Some(n);
            }
        }
    }

    let framing = if status == 204 || status == 304 {
        BodyFraming::ContentLength(0)
    } else if is_chunked {
        BodyFraming::Chunked
    } else if let Some(n) = content_len {
        if n > MAX_HTTP_RESPONSE_BYTES {
            return Err(SubstrateError::ProtocolError(
                "courier Content-Length exceeded maximum".into(),
            ));
        }
        BodyFraming::ContentLength(n)
    } else {
        BodyFraming::UntilEof
    };

    let mut body_buf = raw[header_end + 4..].to_vec();
    match framing {
        BodyFraming::ContentLength(expected) => {
            while body_buf.len() < expected {
                let need = expected - body_buf.len();
                let to_read = need.min(chunk.len());
                let n = stream.read(&mut chunk[..to_read]).await.map_err(|e| {
                    SubstrateError::TransportUnavailable(format!("courier body read: {e}"))
                })?;
                if n == 0 {
                    return Err(SubstrateError::ProtocolError(
                        "courier closed before Content-Length completed".into(),
                    ));
                }
                body_buf.extend_from_slice(&chunk[..n]);
            }
            body_buf.truncate(expected);
            Ok((status, body_buf))
        }
        BodyFraming::Chunked => loop {
            match try_decode_chunked(&body_buf)? {
                Some(decoded) => return Ok((status, decoded)),
                None => {
                    if body_buf.len() >= MAX_HTTP_RESPONSE_BYTES {
                        return Err(SubstrateError::ProtocolError(
                            "chunked HTTP response exceeded maximum".into(),
                        ));
                    }
                    let n = stream.read(&mut chunk).await.map_err(|e| {
                        SubstrateError::TransportUnavailable(format!("courier chunked read: {e}"))
                    })?;
                    if n == 0 {
                        return Err(SubstrateError::ProtocolError(
                            "truncated chunked HTTP response".into(),
                        ));
                    }
                    let take = n.min(MAX_HTTP_RESPONSE_BYTES - body_buf.len());
                    body_buf.extend_from_slice(&chunk[..take]);
                }
            }
        },
        BodyFraming::UntilEof => {
            while body_buf.len() < MAX_HTTP_RESPONSE_BYTES {
                let n = stream.read(&mut chunk).await.map_err(|e| {
                    SubstrateError::TransportUnavailable(format!("courier eof read: {e}"))
                })?;
                if n == 0 {
                    break;
                }
                let take = n.min(MAX_HTTP_RESPONSE_BYTES - body_buf.len());
                body_buf.extend_from_slice(&chunk[..take]);
            }
            Ok((status, body_buf))
        }
    }
}

/// Attempts to decode an HTTP/1.1 `Transfer-Encoding: chunked` body.
/// Returns `Ok(None)` when more bytes are still needed from the wire.
fn try_decode_chunked(buf: &[u8]) -> Result<Option<Vec<u8>>, SubstrateError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(rel_crlf) = buf[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let size_line = std::str::from_utf8(&buf[pos..pos + rel_crlf])
            .map_err(|_| SubstrateError::ProtocolError("invalid chunk size UTF-8".into()))?;
        let hex_part = size_line.split(';').next().unwrap_or_default().trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| SubstrateError::ProtocolError("invalid chunk size hex".into()))?;
        pos += rel_crlf + 2;

        if chunk_len == 0 {
            // Wait until terminating empty trailer line (`\r\n` or `...\r\n\r\n`).
            if buf[pos..].starts_with(b"\r\n") || buf[pos..].windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(Some(out));
            }
            return Ok(None);
        }

        if out.len().saturating_add(chunk_len) > MAX_HTTP_RESPONSE_BYTES {
            return Err(SubstrateError::ProtocolError(
                "decoded chunked body exceeded maximum".into(),
            ));
        }
        if buf.len() < pos + chunk_len + 2 {
            return Ok(None);
        }
        out.extend_from_slice(&buf[pos..pos + chunk_len]);
        if &buf[pos + chunk_len..pos + chunk_len + 2] != b"\r\n" {
            return Err(SubstrateError::ProtocolError(
                "missing CRLF after chunk data".into(),
            ));
        }
        pos += chunk_len + 2;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn courier_http_client_handles_chunked_encoding_and_keepalive_content_length() {
        // 1. Mock reverse proxy returning Transfer-Encoding: chunked WITHOUT closing socket!
        let listener_chunked = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_chunked = listener_chunked.local_addr().unwrap();
        let payload = vec![0x5Au8; SHARD_WIRE_BYTES];
        let payload_c = payload.clone();

        let srv_chunked = tokio::spawn(async move {
            let (mut sock, _) = listener_chunked.accept().await.unwrap();
            let mut req_buf = [0u8; 512];
            let _ = sock.read(&mut req_buf).await;
            let part1 = &payload_c[..400];
            let part2 = &payload_c[400..];
            let mut resp = Vec::new();
            resp.extend_from_slice(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
            resp.extend_from_slice(format!("{:x}\r\n", part1.len()).as_bytes());
            resp.extend_from_slice(part1);
            resp.extend_from_slice(b"\r\n");
            resp.extend_from_slice(format!("{:x}\r\n", part2.len()).as_bytes());
            resp.extend_from_slice(part2);
            resp.extend_from_slice(b"\r\n0\r\n\r\n");
            sock.write_all(&resp).await.unwrap();
            // Intentionally keep socket open to prove client stops immediately after 0\r\n\r\n!
            tokio::time::sleep(Duration::from_secs(10)).await;
        });

        let ep = parse_endpoint_url(&format!("http://{addr_chunked}"), AllowedSchemes::HttpOnly)
            .unwrap();
        let mut tcp = TcpStream::connect((ep.host.as_str(), ep.port))
            .await
            .unwrap();
        let (status, body) = tokio::time::timeout(
            Duration::from_secs(2),
            roundtrip_http_stream(
                &mut tcp,
                b"GET /test HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                &[],
            ),
        )
        .await
        .expect("chunked proxy must not wait for EOF")
        .unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, payload);
        srv_chunked.abort();

        // 2. Mock proxy returning Content-Length: 846 while keeping socket open!
        let listener_cl = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_cl = listener_cl.local_addr().unwrap();
        let payload_cl = vec![0xA5u8; SHARD_WIRE_BYTES];
        let payload_cl2 = payload_cl.clone();

        let srv_cl = tokio::spawn(async move {
            let (mut sock, _) = listener_cl.accept().await.unwrap();
            let mut req_buf = [0u8; 512];
            let _ = sock.read(&mut req_buf).await;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                payload_cl2.len()
            );
            sock.write_all(head.as_bytes()).await.unwrap();
            sock.write_all(&payload_cl2).await.unwrap();
            tokio::time::sleep(Duration::from_secs(10)).await;
        });

        let mut tcp2 = TcpStream::connect(addr_cl).await.unwrap();
        let (status2, body2) = tokio::time::timeout(
            Duration::from_secs(2),
            roundtrip_http_stream(
                &mut tcp2,
                b"GET /test HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                &[],
            ),
        )
        .await
        .expect("Content-Length proxy must not wait for EOF")
        .unwrap();
        assert_eq!(status2, 200);
        assert_eq!(body2, payload_cl);
        srv_cl.abort();
    }
}
