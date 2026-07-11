//! Fast-mode 2-hop tunnel handling for nodes.
//!
//! Topology: `client → entry (blind relay) → exit (Noise tunnel server)`.
//!
//! * The **entry** relays fast-mode datagrams between the client and the exit,
//!   keyed by a session id — it never sees plaintext (the Noise tunnel is
//!   end-to-end client↔exit). This is the "2 hops, no mixing" contrast to the
//!   mixnet's 5 onion hops.
//! * The **exit** terminates the Noise (`Noise_XX`) tunnel, decrypts the inner
//!   request, contacts the destination, and returns the encrypted response.
//!
//! There is deliberately no per-packet delay, reordering, or cover traffic here
//! — that is what makes fast mode fast (and metadata-leaky). See the threat model.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;

use tokio::net::UdpSocket;
use tracing::{debug, warn};

use mixnet_tunnel::{NoiseTunnel, Role};

use crate::framing::{frame_fast, parse_fast};

/// Encodes the inner request the client sends through the fast tunnel.
pub struct FastRequest {
    /// Destination `host:port`.
    pub dest: String,
    /// Raw request bytes.
    pub request: Vec<u8>,
}

impl FastRequest {
    /// Encode as `dest_len(u16) || dest || request`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(self.dest.len() as u16).to_be_bytes());
        out.extend_from_slice(self.dest.as_bytes());
        out.extend_from_slice(&self.request);
        out
    }

    /// Decode the layout produced by [`FastRequest::to_bytes`].
    pub fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < 2 {
            return None;
        }
        let dlen = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        if buf.len() < 2 + dlen {
            return None;
        }
        let dest = String::from_utf8(buf[2..2 + dlen].to_vec()).ok()?;
        Some(FastRequest {
            dest,
            request: buf[2 + dlen..].to_vec(),
        })
    }
}

/// The entry-node blind relay: maps session ids to client endpoints so replies
/// from the exit can be routed back.
pub struct FastRelay {
    exit_udp: SocketAddr,
    sessions: Mutex<HashMap<u64, SocketAddr>>,
}

impl FastRelay {
    /// Create a relay that forwards toward `exit_udp`.
    pub fn new(exit_udp: SocketAddr) -> Self {
        Self {
            exit_udp,
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Handle one fast frame body arriving from `src`.
    pub async fn handle(&self, body: &[u8], src: SocketAddr, socket: &UdpSocket) {
        let Some((session, noise)) = parse_fast(body) else {
            return;
        };
        if src == self.exit_udp {
            // Reply from the exit: forward to the client we recorded.
            let client = self
                .sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&session)
                .copied();
            if let Some(client) = client {
                let _ = socket.send_to(&frame_fast(session, noise), client).await;
            } else {
                debug!(session, "relay: no client for exit reply");
            }
        } else {
            // From a client: remember it, forward to the exit.
            self.sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(session, src);
            let _ = socket
                .send_to(&frame_fast(session, noise), self.exit_udp)
                .await;
        }
    }
}

/// The exit-node Noise tunnel server: one [`NoiseTunnel`] responder per session.
pub struct FastServer {
    static_private: Vec<u8>,
    sessions: Mutex<HashMap<u64, NoiseTunnel>>,
}

impl FastServer {
    /// Create a server with a fresh static keypair.
    pub fn new() -> anyhow::Result<Self> {
        let kp = mixnet_tunnel::StaticKeypair::generate()
            .map_err(|e| anyhow::anyhow!("tunnel keygen: {e}"))?;
        Ok(Self {
            static_private: kp.private,
            sessions: Mutex::new(HashMap::new()),
        })
    }

    /// Handle one fast frame body arriving from the relay at `via`.
    pub async fn handle(&self, body: &[u8], via: SocketAddr, socket: &UdpSocket) {
        let Some((session, noise)) = parse_fast(body) else {
            return;
        };

        // Determine whether this session is already in transport mode.
        let is_transport = {
            let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            sessions
                .get(&session)
                .map(|t| t.is_transport())
                .unwrap_or(false)
        };

        if !is_transport {
            self.drive_handshake(session, noise, via, socket).await;
        } else {
            self.handle_transport(session, noise, via, socket).await;
        }
    }

    /// Advance the Noise handshake for a session.
    async fn drive_handshake(
        &self,
        session: u64,
        noise: &[u8],
        via: SocketAddr,
        socket: &UdpSocket,
    ) {
        let mut response: Option<Vec<u8>> = None;
        {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let tunnel = sessions.entry(session).or_insert_with(|| {
                NoiseTunnel::new(Role::Responder, &self.static_private)
                    .expect("responder tunnel with a valid static key")
            });
            if tunnel.read_handshake(noise).is_err() {
                warn!(session, "fast: handshake read failed");
                return;
            }
            if tunnel.is_my_turn() {
                match tunnel.write_handshake(&[]) {
                    Ok(msg) => response = Some(msg),
                    Err(e) => warn!(session, error = %e, "fast: handshake write failed"),
                }
            }
        }
        if let Some(msg) = response {
            let _ = socket.send_to(&frame_fast(session, &msg), via).await;
        }
    }

    /// Decrypt a transport message (the request), fetch, and reply encrypted.
    async fn handle_transport(
        &self,
        session: u64,
        noise: &[u8],
        via: SocketAddr,
        socket: &UdpSocket,
    ) {
        let plaintext = {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let Some(tunnel) = sessions.get_mut(&session) else {
                return;
            };
            match tunnel.decrypt(noise) {
                Ok(p) => p,
                Err(e) => {
                    warn!(session, error = %e, "fast: transport decrypt failed");
                    return;
                }
            }
        };

        let Some(req) = FastRequest::from_bytes(&plaintext) else {
            warn!(session, "fast: malformed inner request");
            return;
        };
        debug!(session, dest = %req.dest, "fast: exit fetching");
        let response = crate::runtime::fetch(&req.dest, &req.request)
            .await
            .unwrap_or_else(|e| {
                format!("HTTP/1.0 502 Bad Gateway\r\n\r\nfast exit error: {e}").into_bytes()
            });

        let ciphertext = {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let Some(tunnel) = sessions.get_mut(&session) else {
                return;
            };
            match tunnel.encrypt(&response) {
                Ok(c) => c,
                Err(e) => {
                    warn!(session, error = %e, "fast: transport encrypt failed");
                    return;
                }
            }
        };
        let _ = socket.send_to(&frame_fast(session, &ciphertext), via).await;
    }
}
