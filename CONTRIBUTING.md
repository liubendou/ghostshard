# Contributing to GhostShard

Thank you for helping advance zero-server, post-quantum, censorship-resistant communication!

## 1. Workspace Architecture (Strictly Acyclic)

GhostShard is organized into 6 cleanly separated crates:

1. `crates/ghostshard-core` — Pure cryptographic & protocol kernel (**zero** network, filesystem, or Tokio runtime dependencies).
2. `crates/ghostshard-substrates` — Pluggable untrusted carriers (`MainlineDhtAdapter`, `BlindRelayPoolAdapter`, `BlindCourierAdapter`, `LanGossipAdapter`, `MemoryFaultySubstrate`, RFC 1928 SOCKS5/Tor & HTTP CONNECT proxy) + `ShardRouter`.
3. `crates/ghostshard-courier` — Self-hostable, zero-knowledge, zero-account HTTP blind dead-drop node.
4. `crates/ghostshard-cli` — Scriptable terminal client & live/adversarial benchmark harness.
5. `crates/ghostshard-viz` — Zero-CDN multilingual cryptographic war-room & adversarial fault workbench.
6. `crates/ghostshard-app` — Cross-device multi-contact Argon2id encrypted vault messenger with QR pairing, chunked long-text/image transfers, and offline outbox auto-retry.

## 2. Non-Negotiable Code Quality Gates

Every pull request MUST satisfy the workspace lint contract enforced in `Cargo.toml` and CI:

- `#![forbid(unsafe_code)]` across the entire workspace.
- `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, `clippy::panic = "deny"` in all non-test production code.
- `#![deny(missing_docs)]` on every library crate.
- `ghostshard-core` MUST remain strictly I/O-free (`cargo tree -p ghostshard-core --depth 1` must never pull `tokio`, `reqwest`, or OS sockets).
- Zero external CDN assets in `ghostshard-viz` and `ghostshard-app`; all DOM updates MUST avoid `innerHTML` on untrusted strings.

## 3. Local Verification Commands

Before opening a pull request, run the full gate locally:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```

If you touch wire formats, KDF domains, or framing rules:
1. Update [`PROTOCOL.md`](PROTOCOL.md) in the same PR.
2. Verify [`test-vectors/ghostshard-v1.json`](test-vectors/ghostshard-v1.json) passes `cargo test -p ghostshard-core --test golden_vectors` (only regenerate vectors for intentional versioned protocol upgrades).

## 4. Commit Convention

Use Conventional Commits: `feat(scope): ...`, `fix(scope): ...`, `docs(scope): ...`, `refactor(scope): ...`, `test(scope): ...`.
