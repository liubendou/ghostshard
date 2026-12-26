# Security Policy & Threat Model

> **IMPORTANT — Experimental / Unaudited Cryptography:**  
> GhostShard is an open-source research and engineering prototype. While it uses standard primitives (`XChaCha20-Poly1305`, `BLAKE3`, `X25519`, `FIPS 203 ML-KEM-768`, `Ed25519`, `BIP-340`, `Argon2id`) and `#![forbid(unsafe_code)]`, **the combined protocol and codebase have NOT undergone a formal third-party cryptographic audit**. Do not rely on GhostShard as your sole protection in life-or-death or high-risk operational scenarios until independent audits are completed.

---

## 1. Honest Threat Model Matrix

| Threat / Adversary Capability | Defended by GhostShard? | Mechanism & Caveats |
| :--- | :--- | :--- |
| Compromised / coerced messaging server | **Yes** | Zero central server exists. Blind carriers see only 846-byte IND$-CPA random shards at one-time coordinates. |
| Single or partial substrate takedown (up to $n - k$ carriers blocked) | **Yes** | Systematic Reed-Solomon $(3, 9)$ + heterogeneous carriers (BT DHT + NIP-01 relays + self-hosted Blind Couriers + LAN). |
| Collusion of $< k$ blind carriers / relays | **Yes** | GF(256) Shamir secret sharing reveals mathematically 0 bits of the one-time envelope mask key `k_msg` below threshold $k$. |
| Active carrier shard tampering, poisoning, or cross-slot replay | **Yes** | Per-shard `XChaCha20-Poly1305` AEAD bound to `(coordinate, epoch, seq, shard_index)` AAD + full masked-envelope BLAKE3 commitment + per-carrier Ed25519 / BIP-340 author pinning. |
| Traffic size analysis (short text vs. PQ key exchange) | **Yes** | Constant `2,208 B` envelopes and exact `846 B` wire shards. |
| Harvest-Now, Decrypt-Later (quantum adversary) | **Yes** | 256-bit symmetric PQ bootstrap secret + continuous hybrid `X25519 + ML-KEM-768` bidirectional ratcheting. |
| Local browser / cross-origin attacks against `ghostshard-app` or `ghostshard-viz` | **Yes** | Loopback-only binding, strict `Content-Security-Policy` (`default-src 'none'; frame-ancestors 'none'`), `Host` DNS-rebinding rejection, `Sec-Fetch-Site` + `Origin` CSRF guard, zero CDN, zero `innerHTML`. |
| Local disk theft of locked vault (`vault.enc` / `state.enc`) | **Mitigated** | Encrypted at rest with `Argon2id` (19 MiB, t=2, p=1) + `XChaCha20-Poly1305`, `0600` file permissions, exclusive OS file lock, `ZeroizeOnDrop` in RAM. Strength depends on user passphrase entropy. |
| Global passive ISP / IP-level network correlation | **Only with Tor/SOCKS5** | GhostShard itself does not implement onion routing. Set `GHOSTSHARD_SOCKS5_PROXY=socks5h://127.0.0.1:9050` (Tor) to route Blind Relay and Blind Courier TCP traffic anonymously with remote DNS (`ATYP=0x03`). |
| Compromised endpoint OS (malware / keylogger / screen scraper) | **No** | Endpoint compromise bypasses all end-to-end encryption. |
| Out-of-band invite interception (`gs1:` / `gs2:`) | **User-verified** | Always transfer pairing invites out-of-band (in-person QR scan or trusted channel) and verify the 30-digit (`6 × 5`) **Safety Number** matches on both devices. |

---

## 2. Reporting a Vulnerability

If you discover a cryptographic flaw, protocol desync, memory/DoS issue, or local web UI vulnerability:

1. **Do NOT open a public GitHub issue** for unpatched security vulnerabilities.
2. Use **GitHub Private Vulnerability Reporting** (Security Advisories) on this repository if enabled, or contact the repository maintainers privately with:
   - Affected crate(s) and commit hash,
   - Minimal reproduction steps or failing Rust test case,
   - Impact assessment and suggested remediation (if known).
3. We aim to acknowledge reports within **72 hours** and coordinate a fix + regression test before public disclosure.

---

## 3. Hardening Recommendations for Operators

- **Always run `ghostshard-app` and `ghostshard-viz` on `127.0.0.1` only.** Never expose their local HTTP ports directly to the public internet.
- **When self-hosting `ghostshard-courier`**, place it behind a TLS reverse proxy (Caddy / Nginx / Cloudflare Tunnel) so clients connect over HTTPS (`https://...`) and configure rate limits at the proxy layer.
- **Keep `cargo audit` green** before releasing binaries.
