# Changelog

All notable changes to **GhostShard** are documented in this file.

## [0.2.0] - 2026-12-26 (Real-World Usability & Open-Source Release)

### Added
- **Cross-Device Encrypted Messenger (`ghostshard-app`)**:
  - Multi-contact local encrypted vault (`vault.enc`, `Argon2id` + `XChaCha20-Poly1305`, `0600` permissions, exclusive `.vault.lock`).
  - Persistent **Offline Outbox** queue with automatic background sync and retry when carriers recover.
  - Inline zero-CDN SVG QR code generator for 12× compact `gs2:` invites and shared 30-digit (`6 × 5`) **Safety Numbers**.
  - Multilingual (`简体中文` default / `English` / `日本語`) zero-CDN web UI with strict CSP, DNS-rebinding rejection, and CSRF guards.
- **12× Compact QR Pairing (`gs2:`) & Transparent Multi-Envelope Chunking (`GSF1`)** in `ghostshard-core`:
  - `CompactPairingInvite` compresses `gs1:` (`1,249 B` / ~1,670 chars) to `gs2:` (`97 B` / 134 chars) using a BLAKE3 commitment to the Initiator's ML-KEM-768 EK verified upon first key advertisement.
  - `split_payload_into_envelopes` & `ChunkReassembler` (`GSF1`, 768 B/chunk, up to 256 KiB) transparently transport long texts and PNG/WebP/JPEG/binary attachments while keeping 100% constant `2,208 B` envelopes and full ML-KEM-768 rotation headroom.
- **3rd Heterogeneous Carrier — Zero-Knowledge Blind Courier (`ghostshard-courier` & `BlindCourierAdapter`)**:
  - Self-hostable, zero-account, RAM-bounded HTTP/HTTPS blind dead-drop (`PUT/GET /v1/shards/{coord}`) requiring one-time Ed25519 write signatures, exact `846 B` blobs, and 72-hour automatic TTL eviction.
  - Production multi-stage `Dockerfile` running as non-root user.
- **Native Tor / SOCKS5 & HTTP CONNECT Proxy Tunneling (`proxy.rs`)**:
  - Pure-Rust RFC 1928 SOCKS5 with remote DNS (`ATYP=0x03`, preventing DNS leaks) and RFC 7231 HTTP CONNECT for both `BlindRelayPoolAdapter` and `BlindCourierAdapter`.
  - Dynamic per-relay health scoring with 60-second automatic failure demotion.
- **Exclusive OS State File Locking (`StateFileLock`)** in `ghostshard-cli` preventing concurrent send/recv ratchet corruption, plus `--couriers` / `--mode courier` and `gs2:` default pairing.
- **Open Protocol Specification & Cross-Language Golden Test Vectors**:
  - [`PROTOCOL.md`](PROTOCOL.md) documenting exact wire layouts, BLAKE3 KDF domain registry, GF(256) Shamir, Reed-Solomon, Hybrid PQ Ratchet, `GSF1`, and carrier bindings.
  - [`test-vectors/ghostshard-v1.json`](test-vectors/ghostshard-v1.json) continuously verified by `crates/ghostshard-core/tests/golden_vectors.rs`.
- **Open-Source Community Infrastructure**: `.github/workflows/ci.yml` (Linux/macOS/Windows + RustSec audit + Docker build), `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`.

### Changed
- Decomposed `ghostshard-core/src/pairing.rs` out of `ratchet.rs` and `ghostshard-viz/src/dto.rs` out of `state.rs` for cleaner module boundaries.

## [0.1.0] - 2026-12-25 (Protocol V1, CLI, Live Visualizer & Security Hardening)

### Added
- `ghostshard-core`: Constant-time GF(256) Shamir $(k, n)$, SIMD Reed-Solomon erasure coding, IND$-CPA 846 B wire shards, Coordinate Hopping Ratchet without clock sync, Hybrid `X25519 + FIPS 203 ML-KEM-768` bidirectional ratchet with Epoch-0 forward secrecy separation (`next_epoch_seed`), idempotent KEM retry, and atomic receive transitions.
- `ghostshard-substrates`: `MainlineDhtAdapter` (BEP-44), `BlindRelayPoolAdapter` (BIP-340 author-pinned NIP-01), `LanGossipAdapter` (UDP multicast), `MemoryFaultySubstrate`, and heterogeneous `ShardRouter`.
- `ghostshard-cli`: Full CLI (`pair init/join`, `inspect`, `send`, `recv`, `health`, `bench`, `retention drop/check`) with Argon2id encrypted state files.
- `ghostshard-viz`: Zero-CDN multilingual (`简体中文` / `English` / `日本語`) interactive cryptographic war-room and adversarial fault workbench.
