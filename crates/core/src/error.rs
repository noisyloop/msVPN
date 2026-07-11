//! Error types for the mixnet core.
//!
//! Library crates in this workspace return `Result` and never `unwrap()`/`expect()`
//! outside of tests (see the quality bar in the project brief).

use thiserror::Error;

/// Errors that can arise while building or processing Sphinx-style packets.
#[derive(Debug, Error)]
pub enum CoreError {
    /// The header MAC (gamma) did not match — the header was tampered with,
    /// or this node is not the intended recipient.
    #[error("header integrity check (MAC) failed")]
    MacMismatch,

    /// The AEAD payload layer failed to authenticate/decrypt.
    #[error("payload AEAD authentication failed")]
    PayloadAuthFailed,

    /// A packet whose tag has already been seen was replayed.
    #[error("replayed packet dropped (tag already seen)")]
    Replay,

    /// A routing block referenced an unknown flag / personality.
    #[error("unknown routing flag byte: {0}")]
    UnknownFlag(u8),

    /// A slice or buffer did not have the expected length.
    #[error("malformed buffer: expected {expected} bytes, got {got}")]
    BadLength {
        /// The number of bytes that were expected.
        expected: usize,
        /// The number of bytes that were actually provided.
        got: usize,
    },

    /// The requested route was empty or longer than [`crate::MAX_HOPS`].
    #[error("invalid route length: {0} (must be 1..=MAX_HOPS)")]
    BadRouteLen(usize),

    /// A curve point failed to decode.
    #[error("invalid curve point encoding")]
    BadPoint,

    /// Serialization / deserialization failure.
    #[error("codec error: {0}")]
    Codec(String),
}

/// Convenience alias used throughout the core crate.
pub type Result<T> = std::result::Result<T, CoreError>;
