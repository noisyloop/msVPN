//! The Sphinx-style onion **header**: encrypted routing info + per-hop MAC.
//!
//! Design references:
//! * Sphinx: A Compact and Provably Secure Mix Format — Danezis & Goldberg, 2009.
//! * Onion routing header construction as popularised by the Lightning BOLT-4
//!   onion (same Sphinx lineage) for the concrete filler/shift arithmetic.
//!
//! The header is a fixed size ([`crate::BETA_LEN`] + 32 + 16 bytes) regardless
//! of route length, and carries a single blinded group element `alpha`, so an
//! observer cannot link a packet across hops by its header.
//!
//! Each hop, on peeling, learns ONLY:
//! * the next routing address (or an EXIT marker), and
//! * the MAC the next hop must present.
//!
//! It never learns the full path.

use serde::{Deserialize, Serialize};

use crate::crypto::{
    blind, blinding_factor, ct_eq16, keystream, mac16, node_shared_secret, public_from_bytes,
    random_scalar, scalar_base_mul, HopKeys, NodeKeypair, SharedSecret,
};
use crate::error::{CoreError, Result};
use crate::route::{Route, RoutingAddress};
use crate::{ADDR_LEN, BETA_LEN, GAMMA_LEN, PER_HOP};

use rand::{CryptoRng, RngCore};

/// Routing flag: forward to the next mix (peel one AEAD payload layer).
pub const FLAG_FORWARD: u8 = 1;
/// Routing flag: this is the exit; deliver the payload to the destination.
pub const FLAG_EXIT: u8 = 2;
/// Routing flag: forward a *reply* packet (re-randomise payload, don't AEAD-peel).
pub const FLAG_REPLY_FORWARD: u8 = 3;
/// Routing flag: deliver a *reply* packet to the client's return listener.
pub const FLAG_REPLY_DELIVER: u8 = 4;

/// Which kind of header to build: a forward request or a return SURB.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum HeaderMode {
    /// Forward path: intermediate hops peel AEAD payload layers; exit delivers.
    Forward,
    /// Reply path (SURB): intermediate hops re-randomise the payload; the final
    /// hop is the client's own return listener.
    Reply,
}

/// Length of the ChaCha20 header stream used per hop. We need [`BETA_LEN`] bytes
/// for the routing info plus one extra hop block ([`PER_HOP`]) that a mix
/// appends as fresh padding when it shifts the header — keeping the size
/// constant. The client's `filler` accounts for exactly these appended bytes.
const STREAM_LEN: usize = BETA_LEN + PER_HOP;

/// A Sphinx-style onion header.
#[derive(Clone, Serialize, Deserialize)]
pub struct SphinxHeader {
    /// The blinded ephemeral group element for this hop.
    pub alpha: [u8; 32],
    /// The encrypted routing information (constant size).
    #[serde(with = "serde_beta")]
    pub beta: [u8; BETA_LEN],
    /// The integrity MAC over `beta` (keyed BLAKE2, truncated).
    pub gamma: [u8; GAMMA_LEN],
}

impl SphinxHeader {
    /// Serialized on-wire length of a header.
    pub const WIRE_LEN: usize = 32 + BETA_LEN + GAMMA_LEN;

    /// Serialize to the fixed `alpha || beta || gamma` layout.
    pub fn to_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut out = [0u8; Self::WIRE_LEN];
        out[..32].copy_from_slice(&self.alpha);
        out[32..32 + BETA_LEN].copy_from_slice(&self.beta);
        out[32 + BETA_LEN..].copy_from_slice(&self.gamma);
        out
    }

    /// Parse from the fixed layout produced by [`SphinxHeader::to_bytes`].
    pub fn from_bytes(buf: &[u8]) -> Result<Self> {
        if buf.len() != Self::WIRE_LEN {
            return Err(CoreError::BadLength {
                expected: Self::WIRE_LEN,
                got: buf.len(),
            });
        }
        let mut alpha = [0u8; 32];
        alpha.copy_from_slice(&buf[..32]);
        let mut beta = [0u8; BETA_LEN];
        beta.copy_from_slice(&buf[32..32 + BETA_LEN]);
        let mut gamma = [0u8; GAMMA_LEN];
        gamma.copy_from_slice(&buf[32 + BETA_LEN..]);
        Ok(SphinxHeader { alpha, beta, gamma })
    }
}

/// The result of a node peeling one header layer.
pub struct Peeled {
    /// Routing flag ([`FLAG_FORWARD`] or [`FLAG_EXIT`]).
    pub flags: u8,
    /// The next routing address (meaningless for an EXIT hop).
    pub next_address: RoutingAddress,
    /// The shared secret this hop derived (used to peel the payload layer and
    /// to form the replay tag).
    pub shared_secret: SharedSecret,
    /// The header to forward to the next hop (constant size).
    pub next_header: SphinxHeader,
}

/// Build a forward-path header for `route`, returning it plus the per-hop shared
/// secrets (the caller uses those to onion-wrap the payload).
pub fn build_header<R: RngCore + CryptoRng>(
    route: &Route,
    rng: &mut R,
) -> Result<(SphinxHeader, Vec<SharedSecret>)> {
    build_header_mode(route, HeaderMode::Forward, rng)
}

/// Build a header in the given [`HeaderMode`].
pub fn build_header_mode<R: RngCore + CryptoRng>(
    route: &Route,
    mode: HeaderMode,
    rng: &mut R,
) -> Result<(SphinxHeader, Vec<SharedSecret>)> {
    let n = route.len();
    let (forward_flag, terminal_flag) = match mode {
        HeaderMode::Forward => (FLAG_FORWARD, FLAG_EXIT),
        HeaderMode::Reply => (FLAG_REPLY_FORWARD, FLAG_REPLY_DELIVER),
    };

    // 1. Sphinx blinding chain — one ephemeral element, blinded per hop.
    let x = random_scalar(rng);
    let alpha0 = scalar_base_mul(&x);
    let mut shared_secrets = Vec::with_capacity(n);
    let mut acc = x;
    let mut alpha = alpha0;
    for hop in route.hops() {
        let node_pub = public_from_bytes(&hop.public_key);
        let s = (node_pub * acc).to_bytes();
        let b = blinding_factor(&alpha.to_bytes(), &s);
        shared_secrets.push(s);
        alpha = blind(&alpha, &b);
        acc *= b;
    }

    // 2. Per-hop symmetric keys.
    let hop_keys: Vec<HopKeys> = shared_secrets.iter().map(HopKeys::derive).collect();

    // 3. Filler: the pseudo-random padding hops 0..n-2 will append as they shift
    //    the header. Placed in the exit hop's beta tail so downstream MACs match.
    let filler = generate_filler(&hop_keys, n);

    // 4. Build beta backward, from exit hop down to entry hop.
    let mut beta = [0u8; BETA_LEN];
    let mut next_mac = [0u8; GAMMA_LEN];
    for i in (0..n).rev() {
        let (flags, addr) = if i == n - 1 {
            (terminal_flag, RoutingAddress::DEST)
        } else {
            (forward_flag, route.hops()[i + 1].address)
        };

        // Shift the existing routing info right by one hop block…
        beta.copy_within(0..BETA_LEN - PER_HOP, PER_HOP);
        // …and write this hop's routing block at the front.
        beta[0] = flags;
        beta[1..1 + ADDR_LEN].copy_from_slice(addr.as_bytes());
        beta[1 + ADDR_LEN..PER_HOP].copy_from_slice(&next_mac);

        // Encrypt this layer with the hop's stream cipher.
        let mut stream = [0u8; BETA_LEN];
        keystream(&hop_keys[i].rho, &mut stream);
        for (b, s) in beta.iter_mut().zip(stream.iter()) {
            *b ^= *s;
        }

        // The exit hop's tail carries the filler verbatim (not XORed again).
        if i == n - 1 && !filler.is_empty() {
            let start = BETA_LEN - filler.len();
            beta[start..].copy_from_slice(&filler);
        }

        next_mac = mac16(&hop_keys[i].mu, &beta);
    }

    let header = SphinxHeader {
        alpha: alpha0.to_bytes(),
        beta,
        gamma: next_mac,
    };
    Ok((header, shared_secrets))
}

/// Peel one header layer at a node.
pub fn peel_header(header: &SphinxHeader, kp: &NodeKeypair) -> Result<Peeled> {
    let alpha = public_from_bytes(&header.alpha);
    let shared_secret = node_shared_secret(&alpha, kp);
    let keys = HopKeys::derive(&shared_secret);

    // Integrity: verify gamma over beta before doing anything else.
    let expect = mac16(&keys.mu, &header.beta);
    if !ct_eq16(&expect, &header.gamma) {
        return Err(CoreError::MacMismatch);
    }

    // Decrypt: pad beta with a zero hop-block, then XOR the whole thing with the
    // hop's stream. The first PER_HOP bytes are this hop's routing block; the
    // rest is the header to forward.
    let mut buf = [0u8; STREAM_LEN];
    buf[..BETA_LEN].copy_from_slice(&header.beta);
    let mut stream = [0u8; STREAM_LEN];
    keystream(&keys.rho, &mut stream);
    for (b, s) in buf.iter_mut().zip(stream.iter()) {
        *b ^= *s;
    }

    let flags = buf[0];
    let mut addr = [0u8; ADDR_LEN];
    addr.copy_from_slice(&buf[1..1 + ADDR_LEN]);
    let mut next_gamma = [0u8; GAMMA_LEN];
    next_gamma.copy_from_slice(&buf[1 + ADDR_LEN..PER_HOP]);
    let mut next_beta = [0u8; BETA_LEN];
    next_beta.copy_from_slice(&buf[PER_HOP..STREAM_LEN]);

    // Advance the blinded element for the next hop.
    let b = blinding_factor(&header.alpha, &shared_secret);
    let next_alpha = blind(&alpha, &b).to_bytes();

    Ok(Peeled {
        flags,
        next_address: RoutingAddress(addr),
        shared_secret,
        next_header: SphinxHeader {
            alpha: next_alpha,
            beta: next_beta,
            gamma: next_gamma,
        },
    })
}

/// Generate the Sphinx filler: the accumulated pseudo-random padding that hops
/// `0..n-2` append (and re-encrypt) as the header shifts. Its length is
/// `(n-1) * PER_HOP`. The exit hop's beta tail is set to this so that, at every
/// intermediate hop, peeling reproduces exactly the header the client built for
/// the next hop (and thus that hop's MAC verifies).
fn generate_filler(hop_keys: &[HopKeys], n: usize) -> Vec<u8> {
    let mut filler: Vec<u8> = Vec::new();
    for keys in hop_keys.iter().take(n.saturating_sub(1)) {
        let mut stream = [0u8; STREAM_LEN];
        keystream(&keys.rho, &mut stream);

        // Grow the filler by one hop block, then XOR with the tail window of the
        // hop's stream that overlaps the (now longer) filler. Mirrors the
        // `filler = (filler || 0) XOR rho[tail]` recurrence from the Sphinx paper.
        let new_len = filler.len() + PER_HOP;
        filler.resize(new_len, 0);
        let start = STREAM_LEN - new_len;
        for (j, byte) in filler.iter_mut().enumerate() {
            *byte ^= stream[start + j];
        }
    }
    filler
}

/// (De)serialize the fixed-size `beta` array as a byte sequence for serde/JSON
/// (serde has no built-in impl for arrays longer than 32).
mod serde_beta {
    use super::BETA_LEN;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; BETA_LEN], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; BETA_LEN], D::Error> {
        let v: super::serde_bytes_compat::ByteBuf =
            super::serde_bytes_compat::ByteBuf::deserialize(d)?;
        let mut out = [0u8; BETA_LEN];
        if v.0.len() != BETA_LEN {
            return Err(serde::de::Error::invalid_length(
                v.0.len(),
                &"BETA_LEN bytes",
            ));
        }
        out.copy_from_slice(&v.0);
        Ok(out)
    }
}

/// Minimal byte-buffer helper so we don't add a dependency just for `beta`.
mod serde_bytes_compat {
    use serde::de::{Deserialize, Deserializer, SeqAccess, Visitor};
    use std::fmt;

    pub struct ByteBuf(pub Vec<u8>);

    impl<'de> Deserialize<'de> for ByteBuf {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = ByteBuf;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("a byte array")
                }
                fn visit_bytes<E>(self, v: &[u8]) -> Result<ByteBuf, E> {
                    Ok(ByteBuf(v.to_vec()))
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<ByteBuf, A::Error> {
                    let mut out = Vec::new();
                    while let Some(b) = seq.next_element::<u8>()? {
                        out.push(b);
                    }
                    Ok(ByteBuf(out))
                }
            }
            d.deserialize_bytes(V)
        }
    }
}
