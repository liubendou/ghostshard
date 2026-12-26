use ghostshard_core::SubstrateError;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Allowed URL schemes when validating untrusted endpoint strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowedSchemes {
    /// Strictly `http://` or `https://` (used by Blind Courier HTTP nodes).
    HttpOnly,
    /// Strictly `ws://` or `wss://` (used by NIP-01/78 blind relays).
    WsOnly,
}

/// Parsed network endpoint validated against header-injection, SSRF scheme confusion, and control characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEndpoint {
    /// True for `https://` or `wss://`.
    pub use_tls: bool,
    /// Validated hostname or bare IP literal (brackets stripped for IPv6).
    pub host: String,
    /// Explicit or scheme-default TCP port.
    pub port: u16,
    /// Path prefix without trailing slash (empty or starting with `/`).
    pub path_prefix: String,
}

impl ParsedEndpoint {
    /// Formats the RFC 9110 `Host` header value, bracketing IPv6 literals and omitting default ports.
    pub fn http_host_header(&self) -> String {
        let host_fmt = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default_port = if self.use_tls { 443 } else { 80 };
        if self.port == default_port {
            host_fmt
        } else {
            format!("{host_fmt}:{}", self.port)
        }
    }
}

/// Validates that a host or host:port string contains no CRLF, whitespace, control bytes, `@`, `?`, or `#`.
pub fn is_safe_host_port(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && !s.bytes().any(|b| {
            b <= 0x20
                || b == 0x7f
                || b == b'\r'
                || b == b'\n'
                || b == b'@'
                || b == b'?'
                || b == b'#'
        })
}

/// Parses an HTTP(S) or WS(S) URL cleanly with strict scheme, IPv6 bracket, and boundary validation.
pub fn parse_endpoint_url(
    url: &str,
    schemes: AllowedSchemes,
) -> Result<ParsedEndpoint, SubstrateError> {
    let trimmed = url.trim();
    let (use_tls, default_port, rest) = match schemes {
        AllowedSchemes::HttpOnly => {
            if let Some(r) = trimmed.strip_prefix("https://") {
                (true, 443u16, r)
            } else if let Some(r) = trimmed.strip_prefix("http://") {
                (false, 80u16, r)
            } else {
                return Err(SubstrateError::ProtocolError(format!(
                    "expected http:// or https:// endpoint: {trimmed}"
                )));
            }
        }
        AllowedSchemes::WsOnly => {
            if let Some(r) = trimmed.strip_prefix("wss://") {
                (true, 443u16, r)
            } else if let Some(r) = trimmed.strip_prefix("ws://") {
                (false, 80u16, r)
            } else {
                return Err(SubstrateError::ProtocolError(format!(
                    "expected ws:// or wss:// endpoint: {trimmed}"
                )));
            }
        }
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
        .any(|b| b <= 0x20 || b == 0x7f || b == b'\r' || b == b'\n' || b == b'?' || b == b'#')
    {
        return Err(SubstrateError::ProtocolError(
            "invalid characters in endpoint path".into(),
        ));
    }

    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some(bracket_end) = after_open.find(']') else {
            return Err(SubstrateError::ProtocolError(
                "unclosed ipv6 bracket in authority".into(),
            ));
        };
        let bare_ipv6 = &after_open[..bracket_end];
        if bare_ipv6.is_empty() || bare_ipv6.contains('[') || bare_ipv6.contains(']') {
            return Err(SubstrateError::ProtocolError(
                "malformed ipv6 literal in authority".into(),
            ));
        }
        let tail = &after_open[bracket_end + 1..];
        let port = if let Some(p_str) = tail.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| SubstrateError::ProtocolError("invalid endpoint port".into()))?
        } else if tail.is_empty() {
            default_port
        } else {
            return Err(SubstrateError::ProtocolError(
                "malformed ipv6 authority suffix".into(),
            ));
        };
        (bare_ipv6.to_string(), port)
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err(SubstrateError::ProtocolError(
                "unexpected bracket in endpoint authority".into(),
            ));
        }
        if let Some((h, p_str)) = authority.rsplit_once(':') {
            if h.is_empty() || h.contains(':') {
                return Err(SubstrateError::ProtocolError(
                    "malformed host:port authority (wrap ipv6 in brackets)".into(),
                ));
            }
            let port = p_str
                .parse::<u16>()
                .map_err(|_| SubstrateError::ProtocolError("invalid endpoint port".into()))?;
            (h.to_string(), port)
        } else {
            (authority.to_string(), default_port)
        }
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

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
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
    if !is_safe_host_port(&host_port) || !host_port.contains(':') {
        return None;
    }
    Some(host_port)
}

fn is_socks5_scheme(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    lower.starts_with("socks5://") || lower.starts_with("socks5h://")
}

fn resolve_env_proxy(target_host: &str) -> Result<Option<ProxyTarget>, SubstrateError> {
    if is_loopback_host(target_host) {
        return Ok(None);
    }

    // 1. Explicit Tor / SOCKS5 override (`GHOSTSHARD_SOCKS5_PROXY=socks5h://127.0.0.1:9050`).
    //    SECURITY: Fail CLOSED if set but unparseable so users never leak clearnet IP/DNS!
    if let Ok(socks) = std::env::var("GHOSTSHARD_SOCKS5_PROXY") {
        let trimmed = socks.trim();
        if !trimmed.is_empty() {
            let addr = strip_proxy_userinfo_and_scheme(trimmed).ok_or_else(|| {
                SubstrateError::ProtocolError(
                    "GHOSTSHARD_SOCKS5_PROXY is set but invalid (failing closed to prevent IP/DNS leak)".into(),
                )
            })?;
            return Ok(Some(ProxyTarget::Socks5(addr)));
        }
    }

    // 2. Standard HTTP CONNECT or SOCKS5 proxy (`HTTPS_PROXY` / `HTTP_PROXY`).
    let http_proxy = std::env::var("HTTPS_PROXY")
        .or_else(|_| std::env::var("https_proxy"))
        .or_else(|_| std::env::var("HTTP_PROXY"))
        .or_else(|_| std::env::var("http_proxy"))
        .ok();
    if let Some(raw) = http_proxy
        && let Some(addr) = strip_proxy_userinfo_and_scheme(&raw)
    {
        if is_socks5_scheme(&raw) {
            return Ok(Some(ProxyTarget::Socks5(addr)));
        }
        return Ok(Some(ProxyTarget::HttpConnect(addr)));
    }

    // 3. Fallback to `ALL_PROXY` when configured for SOCKS5 (`socks5://` / `socks5h://`).
    let all_proxy = std::env::var("ALL_PROXY")
        .or_else(|_| std::env::var("all_proxy"))
        .ok();
    if let Some(raw) = all_proxy
        && is_socks5_scheme(&raw)
        && let Some(addr) = strip_proxy_userinfo_and_scheme(&raw)
    {
        return Ok(Some(ProxyTarget::Socks5(addr)));
    }

    Ok(None)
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

    match resolve_env_proxy(host)? {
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
    let target_host_port = format_host_port(target_host, target_port);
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

    // Read response header cleanly (still 1 byte at a time after peek? No: HTTP CONNECT has no
    // response body before TLS ClientHello, so we MUST NOT over-read past `\r\n\r\n`!).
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
    let status_line = header_str.lines().next().unwrap_or_default();
    let status_ok = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .is_some_and(|code| (200..300).contains(&code));
    if !status_ok {
        return Err(SubstrateError::TransportUnavailable(format!(
            "proxy CONNECT rejected: {status_line}"
        )));
    }
    Ok(tcp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn parse_endpoint_url_enforces_schemes_ipv6_brackets_and_blocks_query_or_crlf() {
        let ep = parse_endpoint_url("https://courier.example.com/sub/", AllowedSchemes::HttpOnly)
            .unwrap();
        assert!(ep.use_tls);
        assert_eq!(ep.host, "courier.example.com");
        assert_eq!(ep.port, 443);
        assert_eq!(ep.path_prefix, "/sub");
        assert_eq!(ep.http_host_header(), "courier.example.com");

        let v6 = parse_endpoint_url("http://[::1]:8799/gs", AllowedSchemes::HttpOnly).unwrap();
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.port, 8799);
        assert_eq!(v6.http_host_header(), "[::1]:8799");
        assert!(is_loopback_host(&v6.host));

        // Scheme separation blocks HTTP URLs in WS-only mode and WS URLs in HTTP-only mode.
        assert!(parse_endpoint_url("https://relay.example.com", AllowedSchemes::WsOnly).is_err());
        assert!(parse_endpoint_url("wss://relay.example.com", AllowedSchemes::HttpOnly).is_err());

        // Malformed IPv6, query strings, fragments, and CRLF are strictly rejected.
        assert!(parse_endpoint_url("http://::1:8799", AllowedSchemes::HttpOnly).is_err());
        assert!(parse_endpoint_url("http://[::1/bad", AllowedSchemes::HttpOnly).is_err());
        assert!(
            parse_endpoint_url("http://127.0.0.1:8799/?x=1", AllowedSchemes::HttpOnly).is_err()
        );
        assert!(
            parse_endpoint_url("http://127.0.0.1:8799#frag", AllowedSchemes::HttpOnly).is_err()
        );
        assert!(
            parse_endpoint_url(
                "https://evil.example\r\nX-Inject: 1",
                AllowedSchemes::HttpOnly
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn socks5_client_tunnels_remote_domain_cleanly_over_rfc1928() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            sock.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [0x05, 0x01, 0x00]);
            sock.write_all(&[0x05, 0x00]).await.unwrap();

            let mut head = [0u8; 5];
            sock.read_exact(&mut head).await.unwrap();
            assert_eq!(&head[..4], &[0x05, 0x01, 0x00, 0x03]);
            let dlen = usize::from(head[4]);
            let mut domain = vec![0u8; dlen];
            sock.read_exact(&mut domain).await.unwrap();
            assert_eq!(domain, b"nos.lol");
            let mut port_bytes = [0u8; 2];
            sock.read_exact(&mut port_bytes).await.unwrap();
            assert_eq!(u16::from_be_bytes(port_bytes), 443);

            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1F, 0x90])
                .await
                .unwrap();
            sock.write_all(b"OK_TUNNEL").await.unwrap();
        });

        let mut stream = connect_via_socks5(&addr.to_string(), "nos.lol", 443)
            .await
            .unwrap();
        let mut buf = [0u8; 9];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"OK_TUNNEL");
        srv.await.unwrap();
    }
}
