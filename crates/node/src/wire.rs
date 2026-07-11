//! The application-level request the client onion-wraps for the exit.
//!
//! This travels *inside* the onion payload, so only the exit ever sees it. It
//! carries the real destination, the request bytes, and a single-use reply block
//! (SURB) the exit uses to route the response back without learning the client.

use mixnet_core::error::{CoreError, Result};
use mixnet_core::Surb;

/// Sentinel destination marking a Loopix loop *cover* packet. The exit silently
/// drops these — they exist only to keep every link busy with constant-size
/// traffic, so a passive observer can't tell an idle client from an active one.
pub const COVER_DEST: &str = "loop.cover";

/// A request destined for the exit to forward to `dest`.
pub struct RequestEnvelope {
    /// Destination `host:port` the exit should connect to.
    pub dest: String,
    /// The reply block for the response.
    pub surb: Surb,
    /// The raw request bytes (e.g. an HTTP GET).
    pub request: Vec<u8>,
}

impl RequestEnvelope {
    /// Encode: `dest_len(u16) || dest || surb(fixed) || request`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(self.dest.len() as u16).to_be_bytes());
        out.extend_from_slice(self.dest.as_bytes());
        out.extend_from_slice(&self.surb.to_bytes());
        out.extend_from_slice(&self.request);
        out
    }

    /// Decode the layout produced by [`RequestEnvelope::to_bytes`].
    pub fn from_bytes(buf: &[u8]) -> Result<Self> {
        if buf.len() < 2 {
            return Err(CoreError::BadLength {
                expected: 2,
                got: buf.len(),
            });
        }
        let dest_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        let mut off = 2;
        if buf.len() < off + dest_len + Surb::WIRE_LEN {
            return Err(CoreError::BadLength {
                expected: off + dest_len + Surb::WIRE_LEN,
                got: buf.len(),
            });
        }
        let dest = String::from_utf8(buf[off..off + dest_len].to_vec())
            .map_err(|_| CoreError::Codec("dest is not valid UTF-8".into()))?;
        off += dest_len;
        let surb = Surb::from_bytes(&buf[off..off + Surb::WIRE_LEN])?;
        off += Surb::WIRE_LEN;
        let request = buf[off..].to_vec();
        Ok(RequestEnvelope {
            dest,
            surb,
            request,
        })
    }
}
