#![deny(missing_docs)]
//! Local zero-CDN cryptographic war-room and interactive fault-injection visualizer for GhostShard.

/// Axum HTTP server, security headers middleware, and API handlers.
pub mod server;
/// Thread-safe workbench state coordinating Alice, Bob, dual carriers, and cryptographic proofs.
pub mod state;
