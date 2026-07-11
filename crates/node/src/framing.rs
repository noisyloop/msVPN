//! UDP datagram framing: a one-byte kind prefix distinguishes mixnet packets
//! from fast-mode tunnel traffic on the same socket.

/// A 5-hop onion (mixnet) packet follows.
pub const KIND_MIXNET: u8 = 0x00;
/// A fast-mode tunnel datagram follows: `[KIND_FAST][session_id u64 BE][noise]`.
pub const KIND_FAST: u8 = 0x01;

/// Prefix `bytes` with the mixnet kind byte.
pub fn frame_mixnet(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 1);
    out.push(KIND_MIXNET);
    out.extend_from_slice(bytes);
    out
}

/// Build a fast-mode frame for `session` carrying `noise`.
pub fn frame_fast(session: u64, noise: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + noise.len());
    out.push(KIND_FAST);
    out.extend_from_slice(&session.to_be_bytes());
    out.extend_from_slice(noise);
    out
}

/// Parse a fast-mode frame body (everything after `KIND_FAST`) into
/// `(session_id, noise_message)`.
pub fn parse_fast(body: &[u8]) -> Option<(u64, &[u8])> {
    if body.len() < 8 {
        return None;
    }
    let mut id = [0u8; 8];
    id.copy_from_slice(&body[..8]);
    Some((u64::from_be_bytes(id), &body[8..]))
}
