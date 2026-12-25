use thiserror::Error;

/// Errors produced by pure protocol-core cryptography, encoding, and state-machine operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CoreError {
    /// Invalid threshold, key, or protocol configuration parameter.
    #[error("invalid protocol parameter: {0}")]
    InvalidParameters(&'static str),

    /// Input plaintext or extension exceeds the fixed envelope capacity for the active threshold.
    #[error("payload length {actual} exceeds maximum capacity {max} bytes")]
    PayloadTooLarge {
        /// Actual byte length supplied.
        actual: usize,
        /// Maximum supported byte length.
        max: usize,
    },

    /// AEAD tag verification, signature verification, or framing check failed.
    #[error("cryptographic authentication failed")]
    AuthenticationFailed,

    /// Fewer than `k` verified shards are available for reconstruction.
    #[error("insufficient verified shards: have {have}, need {need}")]
    InsufficientShards {
        /// Number of verified distinct shards collected so far.
        have: usize,
        /// Minimum threshold `k` required.
        need: usize,
    },

    /// Reconstructed envelope digest did not match the per-shard BLAKE3 commitment.
    #[error("reconstructed envelope digest mismatch")]
    DigestMismatch,

    /// Message sequence was already accepted and cannot be replayed.
    #[error("replay detected for epoch={epoch}, seq={seq}")]
    ReplayDetected {
        /// Ratchet epoch of the replayed message.
        epoch: u32,
        /// Monotonic message sequence number.
        seq: u64,
    },

    /// Out-of-band pairing bundle failed format or version validation.
    #[error("invalid pairing bundle: {0}")]
    InvalidPairingBundle(&'static str),

    /// Underlying cryptographic or erasure-coding primitive failed.
    #[error("cryptographic operation failed: {0}")]
    CryptoFailure(&'static str),
}

/// Errors returned across the `SubstrateAdapter` boundary by pluggable public-network carriers.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SubstrateError {
    /// Coordinate has no stored shard currently visible on this substrate.
    #[error("shard not found at coordinate")]
    NotFound,

    /// Operation exceeded the substrate's timeout budget.
    #[error("substrate operation timed out")]
    Timeout,

    /// Shard exceeded the substrate's maximum payload size.
    #[error("shard size {size} exceeds substrate max {max}")]
    PayloadTooLarge {
        /// Attempted payload size in bytes.
        size: usize,
        /// Maximum accepted payload size in bytes.
        max: usize,
    },

    /// Substrate rate-limited the write or read request.
    #[error("substrate rate limited request")]
    RateLimited,

    /// Underlying transport is unreachable or disconnected.
    #[error("substrate transport unavailable: {0}")]
    TransportUnavailable(String),

    /// Remote peer returned a malformed substrate-level protocol response.
    #[error("substrate protocol error: {0}")]
    ProtocolError(String),
}
