//! # mixnet-tunnel
//!
//! Fast-mode transport: a low-latency **2-hop encrypted tunnel** with no mixing,
//! for contrast against the metadata-protecting mixnet mode.
//!
//! ## Why Noise (snow) and not boringtun
//!
//! The brief suggests `boringtun` (Cloudflare's Rust WireGuard) *or* `snow` (the
//! Noise protocol framework). WireGuard's handshake **is** Noise (`Noise_IKpsk2`),
//! so we implement the tunnel directly on `snow` with the `Noise_XX` pattern.
//! This keeps the tunnel self-contained (no TUN device, no `CAP_NET_ADMIN`, runs
//! in CI) while still being real, audited Noise crypto — X25519 + ChaCha20-Poly1305
//! + BLAKE2s, the same primitives WireGuard uses.
//!
//! ```text
//! // SIMPLIFICATION: boringtun would give a genuine WireGuard-compatible tunnel
//! // with a kernel TUN interface and cookie/anti-DoS handling. We run Noise_XX
//! // over UDP datagrams in userspace and omit WireGuard's timers, cookies, and
//! // rekeying. The handshake and transport crypto are real; the surrounding
//! // WireGuard machinery is not. See docs/SECURITY-CAVEATS.md.
//! // Ref: WireGuard (Donenfeld, 2017) uses Noise_IKpsk2.
//! ```

#![forbid(unsafe_code)]

use thiserror::Error;

/// The Noise handshake pattern used for the fast-mode tunnel: mutual static-key
/// authentication with X25519, ChaCha20-Poly1305 AEAD, and BLAKE2s hashing.
pub const NOISE_PARAMS: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";

/// Maximum Noise message size (snow's transport limit).
pub const MAX_MSG: usize = 65535;

/// Tunnel errors.
#[derive(Debug, Error)]
pub enum TunnelError {
    /// The Noise layer reported an error.
    #[error("noise error: {0}")]
    Noise(String),
    /// A handshake step happened out of order.
    #[error("handshake not complete")]
    HandshakeIncomplete,
}

impl From<snow::Error> for TunnelError {
    fn from(e: snow::Error) -> Self {
        TunnelError::Noise(format!("{e:?}"))
    }
}

/// Result alias.
pub type Result<T> = std::result::Result<T, TunnelError>;

/// A long-term static keypair for a tunnel endpoint (X25519).
pub struct StaticKeypair {
    /// Private key bytes.
    pub private: Vec<u8>,
    /// Public key bytes.
    pub public: Vec<u8>,
}

impl StaticKeypair {
    /// Generate a fresh static keypair.
    pub fn generate() -> Result<Self> {
        let builder = snow::Builder::new(NOISE_PARAMS.parse()?);
        let kp = builder.generate_keypair()?;
        Ok(Self {
            private: kp.private,
            public: kp.public,
        })
    }
}

/// The role an endpoint plays in the handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The side that sends the first handshake message (the client).
    Initiator,
    /// The side that responds (the gateway/exit).
    Responder,
}

/// A Noise tunnel endpoint: drives the handshake message-by-message, then moves
/// into transport mode for encrypt/decrypt. The caller is responsible for moving
/// bytes over the wire (UDP), so this type is transport-agnostic and testable.
pub struct NoiseTunnel {
    state: TunnelState,
}

enum TunnelState {
    Handshake(Box<snow::HandshakeState>),
    Transport(Box<snow::TransportState>),
    /// Transient placeholder used only while swapping states in `maybe_promote`.
    Poisoned,
}

impl NoiseTunnel {
    /// Start a tunnel endpoint with the given role and static private key.
    pub fn new(role: Role, static_private: &[u8]) -> Result<Self> {
        let builder = snow::Builder::new(NOISE_PARAMS.parse()?).local_private_key(static_private);
        let hs = match role {
            Role::Initiator => builder.build_initiator()?,
            Role::Responder => builder.build_responder()?,
        };
        Ok(Self {
            state: TunnelState::Handshake(Box::new(hs)),
        })
    }

    /// Whether the handshake has completed and transport mode is active.
    pub fn is_transport(&self) -> bool {
        matches!(self.state, TunnelState::Transport(_))
    }

    /// Whether it is this endpoint's turn to write the next handshake message.
    pub fn is_my_turn(&self) -> bool {
        match &self.state {
            TunnelState::Handshake(hs) => hs.is_my_turn(),
            _ => false,
        }
    }

    /// Write the next handshake message (optionally carrying a payload) into a
    /// fresh buffer. Advances to transport mode when the handshake finishes.
    pub fn write_handshake(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; MAX_MSG];
        let len = match &mut self.state {
            TunnelState::Handshake(hs) => hs.write_message(payload, &mut buf)?,
            _ => return Err(TunnelError::HandshakeIncomplete),
        };
        buf.truncate(len);
        self.maybe_promote()?;
        Ok(buf)
    }

    /// Read a handshake message, returning any carried payload. Advances to
    /// transport mode when the handshake finishes.
    pub fn read_handshake(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; MAX_MSG];
        let len = match &mut self.state {
            TunnelState::Handshake(hs) => hs.read_message(message, &mut buf)?,
            _ => return Err(TunnelError::HandshakeIncomplete),
        };
        buf.truncate(len);
        self.maybe_promote()?;
        Ok(buf)
    }

    /// Encrypt an application message (transport mode only).
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; plaintext.len() + 16];
        let len = match &mut self.state {
            TunnelState::Transport(ts) => ts.write_message(plaintext, &mut buf)?,
            _ => return Err(TunnelError::HandshakeIncomplete),
        };
        buf.truncate(len);
        Ok(buf)
    }

    /// Decrypt an application message (transport mode only).
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; ciphertext.len()];
        let len = match &mut self.state {
            TunnelState::Transport(ts) => ts.read_message(ciphertext, &mut buf)?,
            _ => return Err(TunnelError::HandshakeIncomplete),
        };
        buf.truncate(len);
        Ok(buf)
    }

    /// If the handshake is finished, transition into transport mode.
    fn maybe_promote(&mut self) -> Result<()> {
        let finished =
            matches!(&self.state, TunnelState::Handshake(hs) if hs.is_handshake_finished());
        if finished {
            let old = std::mem::replace(&mut self.state, TunnelState::Poisoned);
            if let TunnelState::Handshake(hs) = old {
                let ts = hs.into_transport_mode()?;
                self.state = TunnelState::Transport(Box::new(ts));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xx_handshake_then_transport_roundtrip() {
        let ik = StaticKeypair::generate().unwrap();
        let rk = StaticKeypair::generate().unwrap();
        let mut initiator = NoiseTunnel::new(Role::Initiator, &ik.private).unwrap();
        let mut responder = NoiseTunnel::new(Role::Responder, &rk.private).unwrap();

        // Noise_XX: 3 handshake messages (-> e, <- e ee s es, -> s se).
        let m1 = initiator.write_handshake(&[]).unwrap();
        responder.read_handshake(&m1).unwrap();
        let m2 = responder.write_handshake(&[]).unwrap();
        initiator.read_handshake(&m2).unwrap();
        let m3 = initiator.write_handshake(&[]).unwrap();
        responder.read_handshake(&m3).unwrap();

        assert!(initiator.is_transport());
        assert!(responder.is_transport());

        // Application data both ways.
        let ct = initiator.encrypt(b"GET / HTTP/1.0").unwrap();
        assert_ne!(&ct[..], b"GET / HTTP/1.0");
        let pt = responder.decrypt(&ct).unwrap();
        assert_eq!(pt, b"GET / HTTP/1.0");

        let ct2 = responder.encrypt(b"HTTP/1.0 200 OK").unwrap();
        let pt2 = initiator.decrypt(&ct2).unwrap();
        assert_eq!(pt2, b"HTTP/1.0 200 OK");
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let ik = StaticKeypair::generate().unwrap();
        let rk = StaticKeypair::generate().unwrap();
        let mut i = NoiseTunnel::new(Role::Initiator, &ik.private).unwrap();
        let mut r = NoiseTunnel::new(Role::Responder, &rk.private).unwrap();
        let m1 = i.write_handshake(&[]).unwrap();
        r.read_handshake(&m1).unwrap();
        let m2 = r.write_handshake(&[]).unwrap();
        i.read_handshake(&m2).unwrap();
        let m3 = i.write_handshake(&[]).unwrap();
        r.read_handshake(&m3).unwrap();

        let mut ct = i.encrypt(b"secret").unwrap();
        ct[0] ^= 0x01;
        assert!(r.decrypt(&ct).is_err());
    }
}
