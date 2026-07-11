//! The full Sphinx-style packet: onion **header** + onion **payload**, and the
//! node-side processing that peels one layer of each.
//!
//! ## Payload construction and its simplification
//!
//! We wrap the payload in one ChaCha20-Poly1305 (AEAD) layer per hop. This is a
//! deliberate divergence from real Sphinx:
//!
//! ```text
//! // SIMPLIFICATION: Real Sphinx encrypts the payload with a *wide-block*
//! // cipher (Lioness, built from a stream cipher + hash) so the payload is a
//! // single constant-size block that does not expand per layer and supports
//! // single-use reply blocks (SURBs) cleanly. We instead nest AEAD layers,
//! // which (a) grows the payload by one 16-byte tag per hop and (b) means the
//! // payload shrinks as it is peeled, leaking a packet's remaining hop count to
//! // an on-path observer. We accept this for clarity; see docs/SECURITY-CAVEATS.md.
//! // Ref: Danezis & Goldberg, 2009, §4 (payload / Lioness).
//! ```
//!
//! To satisfy the "length leaks nothing about payload content" property, the
//! plaintext is always padded to a fixed [`crate::PAYLOAD_BODY_LEN`] before
//! layering, so a 1-byte and a max-size payload produce identical ciphertext
//! sizes.

use chacha20poly1305::aead::Aead;
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce};
use rand::{CryptoRng, RngCore};

use crate::crypto::{replay_tag, HopKeys, NodeKeypair, SharedSecret};
use crate::error::{CoreError, Result};
use crate::header::{build_header, peel_header, SphinxHeader, FLAG_EXIT, FLAG_FORWARD};
use crate::replay::ReplayCache;
use crate::route::{Route, RoutingAddress};
use crate::{BETA_LEN, GAMMA_LEN, PAYLOAD_BODY_LEN};

/// A complete onion packet.
#[derive(Clone)]
pub struct Packet {
    /// The onion header.
    pub header: SphinxHeader,
    /// The onion payload (length shrinks by one AEAD tag at each hop).
    pub payload: Vec<u8>,
}

/// The outcome of a node processing a packet.
pub enum Processed {
    /// Forward the (re-wrapped) packet to `next_address`.
    Forward {
        /// Where to send the packet next.
        next_address: RoutingAddress,
        /// The packet to forward (boxed to keep the enum small).
        packet: Box<Packet>,
    },
    /// This node is the exit; deliver `body` to the real destination.
    Deliver {
        /// The recovered application payload.
        body: Vec<u8>,
    },
}

impl Packet {
    /// Build a packet routing `body` along `route`.
    pub fn wrap<R: RngCore + CryptoRng>(route: &Route, body: &[u8], rng: &mut R) -> Result<Self> {
        let (header, shared) = build_header(route, rng)?;
        let payload = wrap_payload(body, &shared)?;
        Ok(Self { header, payload })
    }

    /// Process this packet at `kp`, dropping replays via `replay`.
    pub fn process(self, kp: &NodeKeypair, replay: &mut ReplayCache) -> Result<Processed> {
        let peeled = peel_header(&self.header, kp)?;

        // Replay protection: a derived tag, so we never store key material.
        let tag = replay_tag(&peeled.shared_secret);
        if !replay.check_and_insert(tag) {
            return Err(CoreError::Replay);
        }

        let inner = peel_payload(&self.payload, &peeled.shared_secret)?;

        match peeled.flags {
            FLAG_FORWARD => Ok(Processed::Forward {
                next_address: peeled.next_address,
                packet: Box::new(Packet {
                    header: peeled.next_header,
                    payload: inner,
                }),
            }),
            FLAG_EXIT => Ok(Processed::Deliver {
                body: unpad_body(&inner)?,
            }),
            other => Err(CoreError::UnknownFlag(other)),
        }
    }
}

/// Pad `body` to a fixed block and wrap it in one AEAD layer per hop.
fn wrap_payload(body: &[u8], shared: &[SharedSecret]) -> Result<Vec<u8>> {
    if body.len() + 2 > PAYLOAD_BODY_LEN {
        return Err(CoreError::BadLength {
            expected: PAYLOAD_BODY_LEN - 2,
            got: body.len(),
        });
    }

    // Fixed-size plaintext block: [len: u16 BE][body][zero padding].
    let mut block = vec![0u8; PAYLOAD_BODY_LEN];
    let len = body.len() as u16;
    block[0..2].copy_from_slice(&len.to_be_bytes());
    block[2..2 + body.len()].copy_from_slice(body);

    // Wrap from the innermost (exit) layer outward.
    let mut payload = block;
    for s in shared.iter().rev() {
        let keys = HopKeys::derive(s);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&keys.payload_key));
        let nonce = Nonce::from_slice(&keys.payload_nonce);
        payload = cipher
            .encrypt(nonce, payload.as_ref())
            .map_err(|_| CoreError::PayloadAuthFailed)?;
    }
    Ok(payload)
}

/// Peel one AEAD layer of the payload.
fn peel_payload(payload: &[u8], shared: &SharedSecret) -> Result<Vec<u8>> {
    let keys = HopKeys::derive(shared);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&keys.payload_key));
    let nonce = Nonce::from_slice(&keys.payload_nonce);
    cipher
        .decrypt(nonce, payload)
        .map_err(|_| CoreError::PayloadAuthFailed)
}

/// Recover the application body from the fixed-size plaintext block.
fn unpad_body(block: &[u8]) -> Result<Vec<u8>> {
    if block.len() != PAYLOAD_BODY_LEN {
        return Err(CoreError::BadLength {
            expected: PAYLOAD_BODY_LEN,
            got: block.len(),
        });
    }
    let len = u16::from_be_bytes([block[0], block[1]]) as usize;
    if 2 + len > PAYLOAD_BODY_LEN {
        return Err(CoreError::Codec(
            "payload length prefix out of range".into(),
        ));
    }
    Ok(block[2..2 + len].to_vec())
}

// --- minimal fixed-ish wire codec (used by the node/testbed over UDP) --------

impl Packet {
    /// Serialize to bytes: `alpha(32) || beta(BETA_LEN) || gamma(16) ||
    /// payload_len(u16 BE) || payload`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + BETA_LEN + GAMMA_LEN + 2 + self.payload.len());
        out.extend_from_slice(&self.header.alpha);
        out.extend_from_slice(&self.header.beta);
        out.extend_from_slice(&self.header.gamma);
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Parse a packet from [`Packet::to_bytes`] output.
    pub fn from_bytes(buf: &[u8]) -> Result<Self> {
        let head = 32 + BETA_LEN + GAMMA_LEN + 2;
        if buf.len() < head {
            return Err(CoreError::BadLength {
                expected: head,
                got: buf.len(),
            });
        }
        let mut alpha = [0u8; 32];
        alpha.copy_from_slice(&buf[0..32]);
        let mut beta = [0u8; BETA_LEN];
        beta.copy_from_slice(&buf[32..32 + BETA_LEN]);
        let mut gamma = [0u8; GAMMA_LEN];
        gamma.copy_from_slice(&buf[32 + BETA_LEN..32 + BETA_LEN + GAMMA_LEN]);
        let plen_off = 32 + BETA_LEN + GAMMA_LEN;
        let plen = u16::from_be_bytes([buf[plen_off], buf[plen_off + 1]]) as usize;
        if buf.len() != head + plen {
            return Err(CoreError::BadLength {
                expected: head + plen,
                got: buf.len(),
            });
        }
        let payload = buf[head..].to_vec();
        Ok(Self {
            header: SphinxHeader { alpha, beta, gamma },
            payload,
        })
    }
}
