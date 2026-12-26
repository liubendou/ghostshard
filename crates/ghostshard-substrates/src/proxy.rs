use ghostshard_core::SubstrateError;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Parsed network endpoint validated against header-injection and control characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEndpoint {
    /// True for `https://` or `wss://`.
    pub use_tls: bool,
    /// Validated hostname or IP literal (brackets stripped for IPv6 if needed).
    pub host: String,
    /// Explicit or scheme-default TCP port.
    pub port: u16,
    /// Path prefix without trailing slash (empty or starting with `/`).
    pub path_prefix: String,
}

/// Validates that a host or host:port string contains no CRLF, whitespace, control bytes, or `@`.
pub fn is_safe_host_port(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && !s
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\r' || b == b'\n' || b == b'@')
}

/// Parses an HTTP(S) or WS(S) URL cleanly with strict boundary validation.
pub fn parse_endpoint_url(url: &str, allow_ws: bool) -> Result<ParsedEndpoint, SubstrateError> {
    let trimmed = url.trim();
    let (use_tls, default_port, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, 443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, 80u16, r)
    } else if allow_ws && let Some(r) = trimmed.strip_prefix("wss://") {
        (true, 443u16, r)
    } else if allow_ws && let Some(r) = trimmed.strip_prefix("ws://") {
        (false, 80u16, r)
    } else {
        return Err(SubstrateError::ProtocolError(format!(
            "unsupported endpoint scheme: {trimmed}"
        )));
    };

    let (authority, raw_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if !is_safe_host_port(authority) {
        return Err(SubstrateError::ProtocolError(
            "invalid characters in endpoint authority".into(),
        ));
    }
    if raw_path
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'\r' || b == b'\n')
    {
        return Err(SubstrateError::ProtocolError(
            "invalid characters in endpoint path".into(),
        ));
    }

    let (host, port) = if let Some(bracket_end) = authority.find(']') {
        let host_part = &authority[..=bracket_end];
        let tail = &authority[bracket_end + 1..];
        let port = if let Some(p_str) = tail.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| SubstrateError::ProtocolError("invalid endpoint port".into()))?
        } else if tail.is_empty() {
            default_port
        } else {
            return Err(SubstrateError::ProtocolError(
                "malformed ipv6 authority".into(),
            ));
        };
        (host_part.to_string(), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .map_err(|_| SubstrateError::ProtocolError("invalid endpoint port".into()))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), default_port)
    };

    let path_prefix = raw_path.trim_end_matches('/').to_string();
    Ok(ParsedEndpoint {
        use_tls,
        host,
        port,
        path_prefix,
    })
}

/// Returns true if `host` points to local loopback (bypasses proxy tunnels automatically).
pub fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host == "[::1]"
        || host == "::1"
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProxyTarget {
    Socks5(String),
    HttpConnect(String),
}

fn strip_proxy_userinfo_and_scheme(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let no_scheme = trimmed.split_once("://").map_or(trimmed, |(_, rest)| rest);
    let authority = no_scheme.split('/').next().unwrap_or_default();
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, hp)| hp)
        .to_string();
    is_safe_host_port(&host_port).then_some(host_port)
}

fn resolve_env_proxy(target_host: &str) -> Option<ProxyTarget> {
    if is_loopback_host(target_host) {
        return None;
    }

    // 1. Explicit Tor / SOCKS5 override (`GHOSTSHARD_SOCKS5_PROXY=socks5h://127.0.0.1:9050`).
    if let Ok(socks) = std::env::var("GHOSTSHARD_SOCKS5_PROXY")
        && let Some(addr) = strip_proxy_userinfo_and_scheme(&socks)
    {
        return Some(ProxyTarget::Socks5(addr));
    }

    // 2. Standard HTTP CONNECT proxy (`HTTPS_PROXY` / `HTTP_PROXY`).
    let http_proxy = std::env::var("HTTPS_PROXY")
        .or_else(|_| std::env::var("https_proxy"))
        .or_else(|_| std::env::var("HTTP_PROXY"))
        .or_else(|_| std::env::var("http_proxy"))
        .ok();
    if let Some(raw) = http_proxy
        && let Some(addr) = strip_proxy_userinfo_and_scheme(&raw)
    {
        if raw.trim().starts_with("socks5") {
            return Some(ProxyTarget::Socks5(addr));
        }
        return Some(ProxyTarget::HttpConnect(addr));
    }

    // 3. Fallback to `ALL_PROXY` when configured for SOCKS5 (`socks5://` / `socks5h://`).
    let all_proxy = std::env::var("ALL_PROXY")
        .or_else(|_| std::env::var("all_proxy"))
        .ok();
    if let Some(raw) = all_proxy
        && raw.trim().starts_with("socks5")
        && let Some(addr) = strip_proxy_userinfo_and_scheme(&raw)
    {
        return Some(ProxyTarget::Socks5(addr));
    }

    None
}

/// Connects a TCP stream to `(host, port)`, transparently tunneling through SOCKS5/Tor
/// (`GHOSTSHARD_SOCKS5_PROXY` / `ALL_PROXY`) or HTTP CONNECT (`HTTPS_PROXY` / `HTTP_PROXY`)
/// whenever configured in the environment.
pub async fn connect_tcp_through_env_proxy(
    host: &str,
    port: u16,
) -> Result<TcpStream, SubstrateError> {
    if !is_safe_host_port(host) {
        return Err(SubstrateError::ProtocolError("unsafe target host".into()));
    }

    match resolve_env_proxy(host) {
        Some(ProxyTarget::Socks5(proxy_addr)) => connect_via_socks5(&proxy_addr, host, port).await,
        Some(ProxyTarget::HttpConnect(proxy_addr)) => {
            connect_via_http_connect(&proxy_addr, host, port).await
        }
        None => TcpStream::connect((host, port))
            .await
            .map_err(|e| SubstrateError::TransportUnavailable(format!("{host}:{port}: {e}"))),
    }
}

/// Establishes an RFC 1928 SOCKS5 TCP tunnel using remote DNS resolution (`ATYP = 0x03`),
/// preventing local DNS leaks when routed through Tor (`127.0.0.1:9050`).
pub async fn connect_via_socks5(
    proxy_addr: &str,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, SubstrateError> {
    let host_bytes = target_host.as_bytes();
    if host_bytes.is_empty() || host_bytes.len() > 255 {
        return Err(SubstrateError::ProtocolError(
            "socks5 target hostname length invalid".into(),
        ));
    }

    let mut tcp = TcpStream::connect(proxy_addr)
        .await
        .map_err(|e| SubstrateError::TransportUnavailable(format!("socks5 {proxy_addr}: {e}")))?;

    // Greeting: VER=5, NMETHODS=1, METHOD=0x00 (No Auth).
    tcp.write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|e| SubstrateError::TransportUnavailable(format!("socks5 greeting write: {e}")))?;
    let mut greet_resp = [0u8; 2];
    tcp.read_exact(&mut greet_resp)
        .await
        .map_err(|e| SubstrateError::TransportUnavailable(format!("socks5 greeting read: {e}")))?;
    if greet_resp[0] != 0x05 || greet_resp[1] != 0x00 {
        return Err(SubstrateError::TransportUnavailable(
            "socks5 proxy rejected no-auth method".into(),
        ));
    }

    // CONNECT request: VER=5, CMD=1 (CONNECT), RSV=0, ATYP=3 (DOMAINNAME).
    let mut req = Vec::with_capacity(7 + host_bytes.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&target_port.to_be_bytes());
    tcp.write_all(&req)
        .await
        .map_err(|e| SubstrateError::TransportUnavailable(format!("socks5 connect write: {e}")))?;

    let mut head = [0u8; 4];
    tcp.read_exact(&mut head)
        .await
        .map_err(|e| SubstrateError::TransportUnavailable(format!("socks5 connect read: {e}")))?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(SubstrateError::TransportUnavailable(format!(
            "socks5 proxy connect failed (reply=0x{:02x})",
            head[1]
        )));
    }

    // Drain BND.ADDR + BND.PORT cleanly.
    let addr_len: usize = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut l = [0u8; 1];
            tcp.read_exact(&mut l).await.map_err(|e| {
                SubstrateError::TransportUnavailable(format!("socks5 bnd len read: {e}"))
            })?;
            usize::from(l[0])
        }
        _ => {
            return Err(SubstrateError::TransportUnavailable(
                "socks5 proxy returned unknown address type".into(),
            ));
        }
    };
    let mut discard = vec![0u8; addr_len + 2];
    tcp.read_exact(&mut discard)
        .await
        .map_err(|e| SubstrateError::TransportUnavailable(format!("socks5 bnd drain: {e}")))?;

    Ok(tcp)
}

/// Establishes an RFC 7231 HTTP CONNECT tunnel with strict header framing & status validation.
pub async fn connect_via_http_connect(
    proxy_addr: &str,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, SubstrateError> {
    let target_host_port = format!("{target_host}:{target_port}");
    if !is_safe_host_port(&target_host_port) {
        return Err(SubstrateError::ProtocolError(
            "unsafe CONNECT target".into(),
        ));
    }
    let mut tcp = TcpStream::connect(proxy_addr)
        .await
        .map_err(|e| SubstrateError::TransportUnavailable(format!("proxy {proxy_addr}: {e}")))?;

    let req = format!(
        "CONNECT {target_host_port} HTTP/1.1\r\nHost: {target_host_port}\r\nProxy-Connection: Keep-Alive\r\n\r\n"
    );
    tcp.write_all(req.as_bytes())
        .await
        .map_err(|e| SubstrateError::TransportUnavailable(format!("proxy CONNECT write: {e}")))?;

    let mut resp = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    let mut header_complete = false;
    while resp.len() < 4096 {
        let n = tcp.read(&mut byte).await.map_err(|e| {
            SubstrateError::TransportUnavailable(format!("proxy CONNECT read: {e}"))
        })?;
        if n == 0 {
            return Err(SubstrateError::TransportUnavailable(
                "proxy closed during CONNECT handshake".into(),
            ));
        }
        resp.push(byte[0]);
        if resp.ends_with(b"\r\n\r\n") {
            header_complete = true;
            break;
        }
    }
    if !header_complete {
        return Err(SubstrateError::TransportUnavailable(
            "proxy CONNECT response header exceeded 4096 bytes".into(),
        ));
    }
    let header_str = String::from_utf8_lossy(&resp);
    let first_line = header_str.lines().next().unwrap_or_default();
    let mut status_parts = first_line.split_whitespace();
    let http_ok = status_parts
        .next()
        .is_some_and(|v| v.starts_with("HTTP/1."));
    let code_ok = status_parts.next() == Some("200");
    if !(http_ok && code_ok) {
        return Err(SubstrateError::TransportUnavailable(format!(
            "proxy CONNECT rejected {target_host_port}: {first_line}"
        )));
    }
    Ok(tcp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn socks5_rfc1928_domain_tunnel_handshake_succeeds_against_loopback_proxy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap().to_string();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut g = [0u8; 3];
            sock.read_exact(&mut g).await.unwrap();
            assert_eq!(g, [0x05, 0x01, 0x00]);
            sock.write_all(&[0x05, 0x00]).await.unwrap();

            let mut hdr = [0u8; 5];
            sock.read_exact(&mut hdr).await.unwrap();
            assert_eq!(&hdr[..4], &[0x05, 0x01, 0x00, 0x03]);
            let dlen = usize::from(hdr[4]);
            let mut domain_port = vec![0u8; dlen + 2];
            sock.read_exact(&mut domain_port).await.unwrap();
            assert_eq!(&domain_port[..dlen], b"relay.example.onion");
            assert_eq!(
                u16::from_be_bytes([domain_port[dlen], domain_port[dlen + 1]]),
                443
            );

            // Success reply with IPv4 0.0.0.0:0
            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            sock.write_all(b"TUNNEL_OK").await.unwrap();
        });

        let mut stream = connect_via_socks5(&proxy_addr, "relay.example.onion", 443)
            .await
            .unwrap();
        let mut buf = [0u8; 9];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"TUNNEL_OK");
        srv.await.unwrap();
    }

    #[test]
    fn url_parser_rejects_crlf_and_strips_userinfo() {
        assert!(parse_endpoint_url("https://evil.com\r\nX-Inject: 1/path", false).is_err());
        assert_eq!(
            strip_proxy_userinfo_and_scheme("http://user:secretpass@127.0.0.1:20171/"),
            Some("127.0.0.1:20171".to_string())
        );
    }
}
