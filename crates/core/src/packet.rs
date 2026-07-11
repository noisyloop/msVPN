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

use crate::crypto::{payload_keystream, replay_tag, HopKeys, NodeKeypair, SharedSecret};
use crate::error::{CoreError, Result};
use crate::header::{
    build_header, build_header_mode, peel_header, HeaderMode, SphinxHeader, FLAG_EXIT,
    FLAG_FORWARD, FLAG_REPLY_DELIVER, FLAG_REPLY_FORWARD,
};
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
    /// This node is the client's return listener; `blob` is the re-randomised
    /// reply payload, to be decoded with [`decode_reply`].
    DeliverReply {
        /// The opaque reply payload (still masked by the return hops' streams).
        blob: Vec<u8>,
    },
}

/// A single-use reply block (SURB): everything the exit needs to route a reply
/// back to the client without learning the client's location or the full return
/// path. The client keeps the matching return shared secrets to decode the reply.
#[derive(Clone)]
pub struct Surb {
    /// The first return hop the exit should send the reply packet to.
    pub first_hop: RoutingAddress,
    /// The pre-built return onion header.
    pub header: SphinxHeader,
    /// The end-to-end reply key the exit encrypts the response under.
    pub reply_key: [u8; 32],
}

impl Surb {
    /// Serialized length: first_hop(16) + header + reply_key(32).
    pub const WIRE_LEN: usize = crate::ADDR_LEN + SphinxHeader::WIRE_LEN + 32;

    /// Serialize to a fixed-size byte layout.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::WIRE_LEN);
        out.extend_from_slice(self.first_hop.as_bytes());
        out.extend_from_slice(&self.header.to_bytes());
        out.extend_from_slice(&self.reply_key);
        out
    }

    /// Parse from [`Surb::to_bytes`] output.
    pub fn from_bytes(buf: &[u8]) -> Result<Self> {
        if buf.len() != Self::WIRE_LEN {
            return Err(CoreError::BadLength {
                expected: Self::WIRE_LEN,
                got: buf.len(),
            });
        }
        let mut addr = [0u8; crate::ADDR_LEN];
        addr.copy_from_slice(&buf[..crate::ADDR_LEN]);
        let header = SphinxHeader::from_bytes(
            &buf[crate::ADDR_LEN..crate::ADDR_LEN + SphinxHeader::WIRE_LEN],
        )?;
        let mut reply_key = [0u8; 32];
        reply_key.copy_from_slice(&buf[crate::ADDR_LEN + SphinxHeader::WIRE_LEN..]);
        Ok(Surb {
            first_hop: RoutingAddress(addr),
            header,
            reply_key,
        })
    }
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

        match peeled.flags {
            FLAG_FORWARD => {
                let inner = peel_payload(&self.payload, &peeled.shared_secret)?;
                Ok(Processed::Forward {
                    next_address: peeled.next_address,
                    packet: Box::new(Packet {
                        header: peeled.next_header,
                        payload: inner,
                    }),
                })
            }
            FLAG_EXIT => {
                let inner = peel_payload(&self.payload, &peeled.shared_secret)?;
                Ok(Processed::Deliver {
                    body: unpad_body(&inner)?,
                })
            }
            FLAG_REPLY_FORWARD => {
                // Reply path: re-randomise the payload with a per-hop stream so it
                // is unlinkable across return hops, then forward it unchanged in
                // size. No AEAD peel (the exit produced it, not this node).
                let mut payload = self.payload;
                let keys = HopKeys::derive(&peeled.shared_secret);
                let mut mask = vec![0u8; payload.len()];
                payload_keystream(&keys.reply_key, &mut mask);
                for (p, m) in payload.iter_mut().zip(mask.iter()) {
                    *p ^= *m;
                }
                Ok(Processed::Forward {
                    next_address: peeled.next_address,
                    packet: Box::new(Packet {
                        header: peeled.next_header,
                        payload,
                    }),
                })
            }
            FLAG_REPLY_DELIVER => Ok(Processed::DeliverReply { blob: self.payload }),
            other => Err(CoreError::UnknownFlag(other)),
        }
    }
}

/// Build a single-use reply block for `return_route` (which must end at the
/// client's own return listener). Returns the SURB plus the per-hop return
/// shared secrets, which the client keeps to [`decode_reply`].
///
/// ```text
/// // SIMPLIFICATION: Real Sphinx SURBs give per-hop authenticated payload
/// // transforms via the Lioness wide-block cipher, so a reply is
/// // indistinguishable from a forward packet and tamper-evident at every hop.
/// // Our reply payload is protected end-to-end by one AEAD key and merely
/// // *re-randomised* (unauthenticated stream XOR) at each return hop, so a
/// // return mix could corrupt (not read) the reply undetectably until the
/// // client's final AEAD check. See docs/SECURITY-CAVEATS.md.
/// // Ref: Danezis & Goldberg, 2009, §5 (SURBs).
/// ```
pub fn build_surb<R: RngCore + CryptoRng>(
    return_route: &Route,
    rng: &mut R,
) -> Result<(Surb, Vec<SharedSecret>)> {
    let (header, shared) = build_header_mode(return_route, HeaderMode::Reply, rng)?;
    let mut reply_key = [0u8; 32];
    rng.fill_bytes(&mut reply_key);
    let first_hop = return_route.hops()[0].address;
    Ok((
        Surb {
            first_hop,
            header,
            reply_key,
        },
        shared,
    ))
}

impl Packet {
    /// Build a reply packet from a SURB and a response body (called by the exit).
    pub fn wrap_reply(surb: &Surb, response: &[u8]) -> Result<Self> {
        if response.len() + 2 > PAYLOAD_BODY_LEN {
            return Err(CoreError::BadLength {
                expected: PAYLOAD_BODY_LEN - 2,
                got: response.len(),
            });
        }
        let mut block = vec![0u8; PAYLOAD_BODY_LEN];
        block[0..2].copy_from_slice(&(response.len() as u16).to_be_bytes());
        block[2..2 + response.len()].copy_from_slice(response);

        // End-to-end AEAD under the reply key (single-use → fixed nonce is safe).
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&surb.reply_key));
        let nonce = Nonce::from_slice(&[0u8; 12]);
        let payload = cipher
            .encrypt(nonce, block.as_ref())
            .map_err(|_| CoreError::PayloadAuthFailed)?;
        Ok(Packet {
            header: surb.header.clone(),
            payload,
        })
    }
}

/// Decode a reply `blob` delivered to the client's return listener, using the
/// return shared secrets (from [`build_surb`]) and the reply key.
pub fn decode_reply(
    blob: &[u8],
    return_shared: &[SharedSecret],
    reply_key: &[u8; 32],
) -> Result<Vec<u8>> {
    // Undo the per-hop re-randomisation. Every return hop except the final
    // delivering one applied its reply stream, so reverse all but the last.
    let mut buf = blob.to_vec();
    let forwarding = return_shared.len().saturating_sub(1);
    for shared in return_shared.iter().take(forwarding) {
        let keys = HopKeys::derive(shared);
        let mut mask = vec![0u8; buf.len()];
        payload_keystream(&keys.reply_key, &mut mask);
        for (b, m) in buf.iter_mut().zip(mask.iter()) {
            *b ^= *m;
        }
    }
    // End-to-end AEAD decrypt.
    let cipher = ChaCha20Poly1305::new(Key::from_slice(reply_key));
    let nonce = Nonce::from_slice(&[0u8; 12]);
    let block = cipher
        .decrypt(nonce, buf.as_ref())
        .map_err(|_| CoreError::PayloadAuthFailed)?;
    unpad_body(&block)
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
