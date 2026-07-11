//! Cryptographic primitives for the mixnet core.
//!
//! We use only vetted, third-party implementations of the underlying primitives
//! (X25519, ChaCha20, ChaCha20-Poly1305, BLAKE2, HKDF). We do NOT roll our own
//! primitives — this module only *composes* them following published designs:
//!
//! * Sphinx (Danezis & Goldberg, 2009) for the blinding chain and per-hop key
//!   derivation.
//! * The Nym whitepaper / Loopix (Piotrowska et al., 2017) for the overall
//!   packet-processing shape.
//!
//! # Key-agreement note
//!
//! The Sphinx blinding chain needs raw scalar/point multiplication with
//! *non-clamped* scalars so that `g^(x·b0·b1·…)` composes correctly. The
//! `x25519-dalek` DH API clamps scalars, which breaks multiplicativity, so we
//! drop down to `curve25519-dalek`'s `MontgomeryPoint`/`Scalar` arithmetic
//! directly. Both the client and the node use identical reduced scalars, so the
//! shared secrets agree.

use blake2::digest::{consts::U64, Mac};
use blake2::{Blake2b512, Blake2bMac};
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use curve25519_dalek::constants::X25519_BASEPOINT;
use curve25519_dalek::montgomery::MontgomeryPoint;
use curve25519_dalek::scalar::Scalar;
use rand::{CryptoRng, RngCore};
use zeroize::Zeroize;

use crate::error::{CoreError, Result};

/// A 32-byte X25519 group element (serialized Montgomery-u coordinate).
pub type GroupElementBytes = [u8; 32];

/// A per-hop shared secret (raw ECDH output, before KDF expansion).
pub type SharedSecret = [u8; 32];

/// Domain-separation labels for HKDF-BLAKE2 expansion. Distinct labels ensure
/// the rho (header stream), mu (header MAC), and payload keys are independent.
const LABEL_BLIND: &[u8] = b"mixnet/sphinx/blind/v1";
const LABEL_RHO: &[u8] = b"mixnet/sphinx/rho/v1";
const LABEL_MU: &[u8] = b"mixnet/sphinx/mu/v1";
const LABEL_PAYLOAD: &[u8] = b"mixnet/sphinx/payload/v1";
const LABEL_REPLY_STREAM: &[u8] = b"mixnet/sphinx/reply-stream/v1";
const LABEL_REPLAY: &[u8] = b"mixnet/sphinx/replay-tag/v1";

/// A node's long-term X25519 keypair.
///
/// We store the secret as a reduced `Scalar` (not the clamped `x25519-dalek`
/// representation) so the same scalar works for both plain ECDH and the Sphinx
/// blinding chain (see the module docs).
#[derive(Clone)]
pub struct NodeKeypair {
    secret: Scalar,
    public: MontgomeryPoint,
}

impl NodeKeypair {
    /// Generate a fresh keypair from a cryptographic RNG.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut wide = [0u8; 64];
        rng.fill_bytes(&mut wide);
        let secret = Scalar::from_bytes_mod_order_wide(&wide);
        wide.zeroize();
        let public = X25519_BASEPOINT * secret;
        Self { secret, public }
    }

    /// Reconstruct a keypair from a 32-byte secret seed (deterministic; used by
    /// the testbed so node identities are stable across restarts).
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        // Expand the seed to 64 bytes and reduce, so any 32-byte seed is valid.
        let h = blake2b_512(&[b"mixnet/node-seed/v1", seed]);
        let secret = Scalar::from_bytes_mod_order_wide(&h);
        let public = X25519_BASEPOINT * secret;
        Self { secret, public }
    }

    /// This node's public key, as 32 serialized bytes.
    pub fn public_bytes(&self) -> GroupElementBytes {
        self.public.to_bytes()
    }

    /// The secret scalar (kept crate-internal; nodes use it to peel headers).
    pub(crate) fn secret(&self) -> &Scalar {
        &self.secret
    }
}

/// Decode a 32-byte serialized public key into a curve point.
pub fn public_from_bytes(bytes: &GroupElementBytes) -> MontgomeryPoint {
    MontgomeryPoint(*bytes)
}

/// A random ephemeral scalar for the client's Sphinx header.
pub fn random_scalar<R: RngCore + CryptoRng>(rng: &mut R) -> Scalar {
    let mut wide = [0u8; 64];
    rng.fill_bytes(&mut wide);
    let s = Scalar::from_bytes_mod_order_wide(&wide);
    wide.zeroize();
    s
}

/// Multiply the basepoint by a scalar (produce a public group element).
pub fn scalar_base_mul(s: &Scalar) -> MontgomeryPoint {
    X25519_BASEPOINT * s
}

/// The node side of key agreement: `shared = alpha^{secret}`.
pub fn node_shared_secret(alpha: &MontgomeryPoint, kp: &NodeKeypair) -> SharedSecret {
    (alpha * kp.secret()).to_bytes()
}

/// Compute the Sphinx blinding factor `b = H(alpha, shared)` as a scalar.
///
/// Both client and node derive this identically, so the ephemeral element
/// `alpha` can be blinded once per hop (a single group element travels in the
/// header, giving header unlinkability). — Danezis & Goldberg, 2009, §3.
pub fn blinding_factor(alpha: &GroupElementBytes, shared: &SharedSecret) -> Scalar {
    let mut okm = [0u8; 64];
    hkdf_blake2(shared, LABEL_BLIND, alpha, &mut okm);
    let s = Scalar::from_bytes_mod_order_wide(&okm);
    okm.zeroize();
    s
}

/// Blind a group element by a scalar (advance the ephemeral element one hop).
pub fn blind(point: &MontgomeryPoint, factor: &Scalar) -> MontgomeryPoint {
    point * factor
}

/// Per-hop symmetric keys derived from a shared secret via HKDF-BLAKE2.
pub struct HopKeys {
    /// Stream-cipher key for the header (Sphinx "rho").
    pub rho: [u8; 32],
    /// MAC key for the header integrity tag (Sphinx "mu").
    pub mu: [u8; 32],
    /// AEAD key for this (forward) payload layer.
    pub payload_key: [u8; 32],
    /// AEAD nonce for this payload layer (deterministic; the key is single-use
    /// per shared secret, so a fixed nonce is safe here).
    pub payload_nonce: [u8; 12],
    /// Stream-cipher key used to re-randomise the payload on the *reply* path
    /// (see the SURB simplification note in [`crate::packet`]).
    pub reply_key: [u8; 32],
}

impl Drop for HopKeys {
    fn drop(&mut self) {
        self.rho.zeroize();
        self.mu.zeroize();
        self.payload_key.zeroize();
        self.payload_nonce.zeroize();
        self.reply_key.zeroize();
    }
}

impl HopKeys {
    /// Derive all per-hop keys from a shared secret.
    pub fn derive(shared: &SharedSecret) -> Self {
        let mut rho = [0u8; 32];
        let mut mu = [0u8; 32];
        let mut payload_key = [0u8; 32];
        let mut reply_key = [0u8; 32];
        let mut nonce_wide = [0u8; 32];
        hkdf_blake2(shared, LABEL_RHO, b"", &mut rho);
        hkdf_blake2(shared, LABEL_MU, b"", &mut mu);
        hkdf_blake2(shared, LABEL_PAYLOAD, b"", &mut payload_key);
        hkdf_blake2(shared, LABEL_REPLY_STREAM, b"", &mut reply_key);
        hkdf_blake2(shared, LABEL_PAYLOAD, b"nonce", &mut nonce_wide);
        let mut payload_nonce = [0u8; 12];
        payload_nonce.copy_from_slice(&nonce_wide[..12]);
        nonce_wide.zeroize();
        Self {
            rho,
            mu,
            payload_key,
            payload_nonce,
            reply_key,
        }
    }
}

/// Produce a ChaCha20 keystream of arbitrary length keyed by `key` (used to
/// re-randomise the reply payload at each return hop). The key is single-use per
/// shared secret, so the fixed nonce is safe.
pub fn payload_keystream(key: &[u8; 32], out: &mut [u8]) {
    keystream(key, out);
}

/// A short, unlinkable replay tag derived from a shared secret. Nodes cache
/// these to drop replays (Loopix §4; Nym whitepaper). Using a derived tag
/// (rather than the raw secret) avoids storing key material in the cache.
pub fn replay_tag(shared: &SharedSecret) -> [u8; 16] {
    let mut okm = [0u8; 16];
    hkdf_blake2(shared, LABEL_REPLAY, b"", &mut okm);
    okm
}

/// Fill `out` with a ChaCha20 keystream under `key` (Sphinx header stream "rho").
///
/// The keystream is generated by encrypting zeros with an all-zero nonce; the
/// key is single-use per shared secret, so nonce reuse across packets never
/// happens for the same key.
pub fn keystream(key: &[u8; 32], out: &mut [u8]) {
    let nonce = [0u8; 12];
    let mut cipher = ChaCha20::new(key.into(), (&nonce).into());
    for b in out.iter_mut() {
        *b = 0;
    }
    cipher.apply_keystream(out);
}

/// Keyed BLAKE2b MAC truncated to 16 bytes (Sphinx header integrity "gamma").
pub fn mac16(key: &[u8; 32], data: &[u8]) -> [u8; 16] {
    use blake2::digest::consts::U16;
    type Blake2bMac128 = Blake2bMac<U16>;
    // `new_from_slice` only fails for an out-of-range key length; 32 bytes is in
    // range for BLAKE2b, so this cannot fail here.
    let mut m = <Blake2bMac128 as Mac>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("32-byte key is valid for BLAKE2b"));
    m.update(data);
    let tag = m.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&tag);
    out
}

/// Constant-time comparison of two 16-byte MACs.
pub fn ct_eq16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    use subtle::ConstantTimeEq;
    a.ct_eq(b).into()
}

/// XOR `src` into `dst` (byte-wise), up to the shorter length.
pub fn xor_in_place(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= *s;
    }
}

// --- internal helpers -------------------------------------------------------

/// BLAKE2b-512 over a sequence of byte slices.
fn blake2b_512(parts: &[&[u8]]) -> [u8; 64] {
    use blake2::Digest;
    let mut h = Blake2b512::new();
    for p in parts {
        h.update(p);
    }
    let out = h.finalize();
    let mut buf = [0u8; 64];
    buf.copy_from_slice(&out);
    buf
}

/// A BLAKE2b-512 keyed PRF (BLAKE2's native keyed mode). BLAKE2's keyed hashing
/// is a PRF by design (Aumasson et al., *BLAKE2*, 2013), so we use it directly
/// as HKDF's underlying PRF instead of HMAC — the RustCrypto `hmac` crate cannot
/// wrap BLAKE2's variable core, and HMAC-over-BLAKE2 would be redundant anyway.
fn blake2_prf(key: &[u8], data: &[u8]) -> [u8; 64] {
    type Mac64 = Blake2bMac<U64>;
    let mut m = <Mac64 as Mac>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("PRF key length within BLAKE2b bounds (<=64)"));
    m.update(data);
    let tag = m.finalize().into_bytes();
    let mut out = [0u8; 64];
    out.copy_from_slice(&tag);
    out
}

/// HKDF-Extract-then-Expand (RFC 5869 structure) instantiated with the BLAKE2b
/// keyed PRF above. Domain separation comes from a distinct `salt` label per
/// use, plus the `info` string.
fn hkdf_blake2(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) {
    // Extract: PRK = PRF(salt, ikm).
    let prk = blake2_prf(salt, ikm);
    // Expand: T(i) = PRF(PRK, T(i-1) || info || i).
    let mut prev: Vec<u8> = Vec::new();
    let mut produced = 0usize;
    let mut counter: u8 = 1;
    while produced < out.len() {
        let mut data = Vec::with_capacity(prev.len() + info.len() + 1);
        data.extend_from_slice(&prev);
        data.extend_from_slice(info);
        data.push(counter);
        let block = blake2_prf(&prk, &data);
        let take = core::cmp::min(block.len(), out.len() - produced);
        out[produced..produced + take].copy_from_slice(&block[..take]);
        produced += take;
        prev = block.to_vec();
        counter = counter.wrapping_add(1);
    }
}

/// Validate that a slice has an exact expected length.
pub fn check_len(got: usize, expected: usize) -> Result<()> {
    if got == expected {
        Ok(())
    } else {
        Err(CoreError::BadLength { expected, got })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn dh_agrees_between_client_and_node() {
        let mut rng = OsRng;
        let node = NodeKeypair::generate(&mut rng);
        let x = random_scalar(&mut rng);
        let alpha = scalar_base_mul(&x);
        // client: shared = node_pub^x
        let client_shared = (public_from_bytes(&node.public_bytes()) * x).to_bytes();
        // node: shared = alpha^secret
        let node_shared = node_shared_secret(&alpha, &node);
        assert_eq!(client_shared, node_shared);
    }

    #[test]
    fn blinding_chain_composes() {
        // Verify g^(x·b0·b1) computed as a chain equals the node's alpha^secret.
        let mut rng = OsRng;
        let n0 = NodeKeypair::generate(&mut rng);
        let n1 = NodeKeypair::generate(&mut rng);
        let x = random_scalar(&mut rng);

        // Client side.
        let alpha0 = scalar_base_mul(&x);
        let s0 = (public_from_bytes(&n0.public_bytes()) * x).to_bytes();
        let b0 = blinding_factor(&alpha0.to_bytes(), &s0);
        let acc1 = x * b0;
        let alpha1 = blind(&alpha0, &b0);
        let s1 = (public_from_bytes(&n1.public_bytes()) * acc1).to_bytes();

        // Node side.
        let node_s0 = node_shared_secret(&alpha0, &n0);
        assert_eq!(s0, node_s0);
        let node_b0 = blinding_factor(&alpha0.to_bytes(), &node_s0);
        let node_alpha1 = blind(&alpha0, &node_b0);
        assert_eq!(alpha1.to_bytes(), node_alpha1.to_bytes());
        let node_s1 = node_shared_secret(&node_alpha1, &n1);
        assert_eq!(s1, node_s1);
    }

    #[test]
    fn mac_detects_tamper() {
        let key = [7u8; 32];
        let a = mac16(&key, b"hello world");
        let b = mac16(&key, b"hello worlx");
        assert!(!ct_eq16(&a, &b));
        assert!(ct_eq16(&a, &a));
    }

    #[test]
    fn keystream_is_deterministic_and_keyed() {
        let mut a = [0u8; 64];
        let mut b = [0u8; 64];
        keystream(&[1u8; 32], &mut a);
        keystream(&[1u8; 32], &mut b);
        assert_eq!(a, b);
        let mut c = [0u8; 64];
        keystream(&[2u8; 32], &mut c);
        assert_ne!(a, c);
    }
}
