#![deny(missing_docs)]
//! `ghostshard-app`: Real cross-device zero-server post-quantum messenger backed by an
//! Argon2id + XChaCha20-Poly1305 multi-contact vault, persistent offline outbox, QR pairing,
//! transparent long-text/image chunking, and a local zero-CDN multilingual web client.

/// Background sync engine, chunked dispatch/reassembly, and multi-contact runtime state.
pub mod runtime;
/// Local-only Axum HTTP server with strict CSP, DNS-rebinding, and CSRF defenses.
pub mod server;
/// Encrypted at-rest multi-contact vault, exclusive advisory file lock, and inline SVG QR codec.
pub mod vault;
