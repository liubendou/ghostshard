# GhostShard

[![CI](https://github.com/liubendou/ghostshard/actions/workflows/ci.yml/badge.svg)](https://github.com/liubendou/ghostshard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-0c6b53.svg)](LICENSE)
[![Protocol Spec](https://img.shields.io/badge/Protocol-v1.5%20Open%20Spec-224c9b.svg)](PROTOCOL.md)
[![Rust 1.89+](https://img.shields.io/badge/Rust-1.89%2B%20%7C%20forbid(unsafe)-14191f.svg)](Cargo.toml)

**Zero-Server, Post-Quantum, Erasure-Coded Coordinate-Hopping Private Messaging.**

> **Experimental / Unaudited Cryptography Notice:** GhostShard builds on standard primitives (`FIPS 203 ML-KEM-768`, `X25519`, `XChaCha20-Poly1305`, `BLAKE3`, `Ed25519`, `BIP-340`, `Argon2id`) under `#![forbid(unsafe_code)]`, but the combined protocol and implementation have **not yet undergone a formal third-party cryptographic audit**. Review [`SECURITY.md`](SECURITY.md) before operational use.

GhostShard eliminates proprietary messaging servers, phone numbers, static accounts, and centralized metadata graphs. Every message is encrypted with a hybrid post-quantum double ratchet (**FIPS 203 ML-KEM-768 + X25519 + XChaCha20-Poly1305**), padded to a strictly constant envelope size (`2,208 B`), threshold-shredded via **constant-time GF(256) Shamir $(k, n)$ + SIMD Reed-Solomon $(k, n)$** into **$n$ strictly uniform 846-byte IND\$-CPA shards**, and scattered across **heterogeneous untrusted carriers** (BitTorrent Mainline DHT, rotating NIP-01/78 blind relays, self-hosted zero-knowledge HTTP/HTTPS Blind Couriers, and zero-internet LAN multicast) using clock-drift-free **Coordinate Hopping**.

- **Zero proprietary servers**: No company infrastructure to seize, log, subpoena, or shut down.
- **Survives total carrier blackouts & UDP firewalls**: Default `3-of-9` balanced placement across heterogeneous carriers (`BT DHT` + `Public Blind Relays` + optional TCP/HTTPS `Blind Couriers`) ensures any `3` verified shards reconstruct the full message while `< 3` shards reveal mathematically **0 bits** of the envelope mask key.
- **Real cross-device encrypted messenger (`ghostshard-app`)**: Multi-contact Argon2id vault (`0600`, exclusive OS file lock), 12× shorter 134-char `gs2:` QR pairing with 30-digit (`6 × 5`) safety numbers, transparent multi-envelope chunking (`GSF1`) for long texts & PNG/WebP/JPEG images (`<= 256 KiB`), persistent idempotent offline Outbox auto-retry, and zero-CDN multilingual (`简体中文` / `English` / `日本語`) UI.
- **Open specification & cross-language test vectors**: Complete byte-level wire spec in [`PROTOCOL.md`](PROTOCOL.md) paired with CI-verified golden vectors in [`test-vectors/ghostshard-v1.json`](test-vectors/ghostshard-v1.json).

---

## Visual Previews

### Cross-Device Encrypted Messenger (`ghostshard-app`, Zero-CDN Multilingual UI)

![GhostShard Messenger Preview](docs/assets/messenger-preview.png)

### Interactive Cryptographic War-Room & Adversarial Fault Workbench (`ghostshard-viz`)

![GhostShard Cryptographic Workbench Preview](docs/assets/workbench-preview.png)

---

## Architecture

```mermaid
flowchart LR
    P["Text / Long Article / Image (<= 256 KiB)"] --> C["GSF1 Multi-Envelope Chunking<br/>(<= 768 B/chunk, BLAKE3 integrity)"]
    C --> R["Hybrid PQ Ratchet<br/>ML-KEM-768 + X25519<br/>XChaCha20-Poly1305"]
    R --> E["Constant 2,208 B Envelope"]
    E --> S["GF(256) Shamir (3,9)<br/>+ SIMD Reed-Solomon (3,9)<br/>+ Per-Slot AEAD (846 B)"]
    S --> H["Coordinate Hopping Ratchet<br/>One-Time Coord + Ed25519 + BIP-340"]
    H --> CA["Carrier A: BitTorrent Mainline DHT (BEP-44)"]
    H --> CB["Carrier B: Rotating Public Blind Relays (WSS)"]
    H --> CC["Carrier C: Self-Hosted Blind Courier (HTTPS/Tor)"]
    CA --> Q["Early-Termination Quorum<br/>Any k=3 Verified Shards"]
    CB --> Q
    CC --> Q
    Q --> D["AEAD Unseal + BLAKE3 Verify<br/>+ PQ Epoch Advance"]
```

### Workspace Crates (6 Crates, Strictly Acyclic)

| Crate | Purpose | Key Invariants |
| :--- | :--- | :--- |
| [`crates/ghostshard-core`](crates/ghostshard-core) | Pure cryptography & protocol kernel (`ml-kem`, `x25519-dalek`, `chacha20poly1305`, `blake3`, `ed25519-dalek`, `k256`, `reed-solomon-simd`, `argon2`, `zeroize`) | **Zero network/FS/tokio I/O deps**, `unsafe_code = "forbid"`, zero `unwrap`/`expect`/`panic`, constant 846B shards, `gs2:` 97B compact invites, `GSF1` chunking |
| [`crates/ghostshard-substrates`](crates/ghostshard-substrates) | Pluggable carrier adapters, proxy tunneling & `ShardRouter` | `MainlineDhtAdapter` (BEP-44), `BlindRelayPoolAdapter` (BIP-340 author-pinned NIP-01/78), `BlindCourierAdapter` (HTTP/1.1 `Content-Length` + chunked proxy support), `LanGossipAdapter` (UDP multicast), RFC 1928 SOCKS5/Tor (fail-closed) & HTTP CONNECT |
| [`crates/ghostshard-courier`](crates/ghostshard-courier) | Self-hostable, zero-knowledge, zero-account HTTP blind dead-drop node | Exact 846B cap, mandatory one-time Ed25519 write signatures, 72h TTL eviction, bounded RAM, non-root [`Dockerfile`](Dockerfile) |
| [`crates/ghostshard-app`](crates/ghostshard-app) | Real cross-device multi-contact encrypted messenger (`127.0.0.1:8790`) | Argon2id vault (`0600`), non-blocking exclusive `.vault.lock`, inline SVG `gs2:` QR codes, 30-digit safety numbers, idempotent offline Outbox auto-retry, strict CSP/Host/Origin guards, `zh-CN`/`en`/`ja` UI |
| [`crates/ghostshard-viz`](crates/ghostshard-viz) | Local zero-CDN cryptographic war-room & fault-injection workbench (`127.0.0.1:8787`) | Live carrier blackout & poison sliders, 846B hex/entropy forensics, real Rust `< k` threshold proof runner, `zh-CN`/`en`/`ja` UI |
| [`crates/ghostshard-cli`](crates/ghostshard-cli) | Scriptable terminal client, health prober, benchmark & retention suite | Exclusive OS state file locks, `gs2:` default pairing, `--couriers` / `--mode courier`, `--json` automation |

---

## Quickstart

Requires Rust 1.89+ (edition 2024).

### 1. Launch the Cross-Device Encrypted Messenger (`ghostshard-app`)

```bash
# Default mode (global BitTorrent DHT + rotating public NIP-01/78 relays)
cargo run --release -p ghostshard-app -- --port 8790 --data-dir ./alice-vault

# Or include your own zero-knowledge Blind Courier node over HTTPS/TCP:
cargo run --release -p ghostshard-app -- --port 8790 --data-dir ./alice-vault \
  --mode live --couriers https://courier.friend.example

# Route all Blind Relay & Blind Courier TCP traffic anonymously through Tor (remote DNS, skips UDP DHT):
GHOSTSHARD_SOCKS5_PROXY=socks5h://127.0.0.1:9050 \
  cargo run --release -p ghostshard-app -- --port 8790 --data-dir ./alice-vault
```

Open `http://127.0.0.1:8790` to unlock/create your Argon2id vault, scan/share 134-char `gs2:` QR invites, verify matching 30-digit safety numbers, and exchange encrypted text, long articles, and images.

### 2. Self-Host a Zero-Knowledge Blind Courier (`ghostshard-courier` / Docker)

Any friend or VPS can run a blind dead-drop node in seconds (stores only 846-byte IND\$-CPA random blobs in RAM, zero accounts, zero logs, 72h TTL):

```bash
# Via Docker (non-root minimal runtime container):
docker build -t ghostshard-courier .
docker run -d --name ghostshard-courier -p 127.0.0.1:8799:8799 ghostshard-courier
# Place behind Caddy / Nginx TLS reverse proxy for https://courier.yourdomain.example

# Or directly via Cargo:
cargo run --release -p ghostshard-courier -- --bind 127.0.0.1 --port 8799
```

### 3. Launch the Local Zero-CDN Cryptographic Workbench (`ghostshard-viz`)

```bash
cargo run --release -p ghostshard-viz -- --bind 127.0.0.1 --port 8787
```

Open `http://127.0.0.1:8787` to cut carriers offline, inject up to 100% active shard poisoning, inspect 846-byte Shannon entropy & hex dumps, and run real Rust `< k` threshold proofs.

### 4. Scriptable Terminal Client (`ghostshard-cli`)

```bash
# Alice initializes a pairing session (emits 134-char gs2: invite + 30-digit safety number)
cargo run --release -p ghostshard-cli -- pair init --out alice.gs --passphrase "alice-secret"

# Bob joins Alice's gs2: invite
cargo run --release -p ghostshard-cli -- pair join --invite "gs2:..." --out bob.gs --passphrase "bob-secret"

# Send & receive across live public carriers (or add --mode courier --couriers http://127.0.0.1:8799)
cargo run --release -p ghostshard-cli -- send --state bob.gs --passphrase "bob-secret" --mode live \
  --message "Zero-server post-quantum message"
cargo run --release -p ghostshard-cli -- recv --state alice.gs --passphrase "alice-secret" --mode live

# Probe carrier reachability or run hostile chaos benchmark
cargo run --release -p ghostshard-cli -- health
cargo run --release -p ghostshard-cli -- bench --mode sim --rounds 10 --drop 0.20 --poison 0.40 --kill-carrier a
```

---

## Verified Benchmarks & Empirical Measurements

All numbers below were measured directly on this codebase (no projected or synthetic figures):

| Test / Benchmark | Observed Result | Conditions |
| :--- | :--- | :--- |
| **Core Crypto Throughput** (`cargo test --release -p ghostshard-core --test persistence`) | **~0.88 ms/msg (~1,141 msg/s)** (50 full 3-of-9 cycles in ~43.8 ms) | Single-threaded CPU, `--release`, full ML-KEM-768 + X25519 + GF(256) Shamir + SIMD RS |
| **Wire Shard Randomness** | **> 7.50 bits/byte** (typical `7.76 / 8.00 bits/byte`) | Strictly constant `846 B` wire blobs, zero magic bytes |
| **Hostile Chaos Simulation** (`--kill-carrier a --drop 0.20 --poison 0.40`, 10 rounds / 20 msgs) | **19/20 delivered (95.0%)**, 21 poisoned blobs rejected, `alice_tx_epoch=3, bob_tx_epoch=6` | Carrier A 100% dead (5 shards left), matching binomial ceiling `94.2%` with zero desync |
| **Dual-Node Browser Messenger E2E** (`ghostshard-app` `:8790` ↔ `:8791` via `ghostshard-courier` `:8799`) | **100% delivery across restarts**, `0` console errors, `0` failed requests, exact safety fingerprint match, `tx_epoch` advanced live to Epoch 1 | Verified on desktop `1440×900` & mobile `390×844` across `zh-CN` / `en` / `ja`, including 4-envelope multi-chunk long text & post-restart recovery |
| **3-Way Heterogeneous Courier E2E** (`courier_e2e.rs`) | **100% delivery** with 2 dead carriers + 1 live Blind Courier; forged Ed25519 PUT rejected with HTTP `403` | Verified against live loopback `ghostshard-courier` + chunked/keep-alive proxy tests |
| **Local UDP BEP-44 Testnet & Zero-Internet LAN Multicast** | **100% roundtrip delivery** (~120 ms on LAN multicast) | 8-node `mainline::Testnet` + local UDP multicast gossip |
| **Live Public Internet E2E** (`live_dual_substrate_end_to_end_3_of_9_message`) | **Round 1 recv `1.28 s`**, **Round 2 reply recv `1.68 s`** (`bob_tx_epoch=1, alice_rx_epoch=1`) | Verified live across 4 public NIP-01/78 relays with one-time BIP-340 `authors` pinning even while host UDP 6881 BT DHT was firewalled (`0/4` DHT, `5/5` relays) |

---

## Documentation & Community

- [`PROTOCOL.md`](PROTOCOL.md) — Open byte-level wire & cryptographic specification (v1 / v1.5)
- [`test-vectors/ghostshard-v1.json`](test-vectors/ghostshard-v1.json) — Deterministic cross-language golden conformance vectors
- [`SECURITY.md`](SECURITY.md) — Honest threat model matrix, unaudited-crypto notice, and vulnerability disclosure
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Workspace invariants, lint gates, and PR checklist
- [`CHANGELOG.md`](CHANGELOG.md) — Version history

---

## Known Limitations & Honest Scope Boundaries

- **Experimental / Unaudited Cryptography**: No external formal audit has been conducted yet.
- **UDP Firewalling on BitTorrent DHT**: In networks that block outbound UDP 6881, `bt-dht-bep44` stores `0/4` shards; GhostShard stays operational via public blind relays (`5/5 >= 3`) and any configured TCP/HTTPS `BlindCourierAdapter` nodes.
- **24-Hour Overnight Retention**: `ghostshard retention drop` / `retention check` is implemented for empirical 2h/8h/24h TTL measurement, though a full 24-hour wall-clock public soak test has not yet been run to completion.
- **1v1 Messaging Scope**: Group chats (MLS / TreeKEM) and native mobile apps (Android/iOS) are future roadmap milestones; all wire formats are specified in [`PROTOCOL.md`](PROTOCOL.md) to enable cross-platform clients.
- **IP-Layer Timing Metadata**: GhostShard hides accounts, identities, and message sizes, but an ISP monitoring your home IP can still observe connection timing unless you route TCP carriers through Tor (`GHOSTSHARD_SOCKS5_PROXY=socks5h://127.0.0.1:9050`, which automatically skips direct UDP DHT to avoid clearnet UDP leaks).

---

## Verification Suite

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

# Opt-in live public internet verification
cargo test -p ghostshard-substrates --test live_network -- --ignored --nocapture
```

## License

Licensed under the [MIT License](LICENSE).
