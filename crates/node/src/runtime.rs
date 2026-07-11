//! The async node runtime: receive packets over UDP, peel one layer, and either
//! forward to the next hop or (at the exit) contact the real destination and
//! send a reply back through the SURB.
//!
//! The same runtime serves all three personalities; only the exit's `Deliver`
//! branch differs. A node only ever learns its immediate predecessor (the UDP
//! source) and successor (the next routing address) — never the full path. We
//! log exactly that to make the property auditable (Phase 2 acceptance).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tracing::{debug, info, warn};

use mixnet_core::replay::ReplayCache;
use mixnet_core::{Packet, Processed, PACKET_LEN, PAYLOAD_BODY_LEN};

use crate::mixstrategy::MixConfig;
use crate::topology::{NodeDescriptor, Personality, Resolver};
use crate::wire::RequestEnvelope;
use mixnet_core::crypto::NodeKeypair;

/// A running node.
pub struct NodeRuntime {
    descriptor: NodeDescriptor,
    keypair: NodeKeypair,
    resolver: Arc<Resolver>,
    replay: Arc<Mutex<ReplayCache>>,
    socket: Arc<UdpSocket>,
    mix: MixConfig,
    /// Optional hook fired for every processed packet, for the visualizer.
    observer: Option<Arc<dyn PacketObserver>>,
}

/// A callback invoked as packets flow through the node (used by the TUI/tests).
pub trait PacketObserver: Send + Sync {
    /// Called after a packet is processed. `event` describes what happened.
    fn on_event(&self, node_id: &str, event: NodeEvent);
}

/// What a node did with a packet.
#[derive(Debug, Clone)]
pub enum NodeEvent {
    /// Forwarded to the next hop (resolved endpoint shown).
    Forwarded {
        /// Where it went next.
        next: String,
        /// Delay applied before forwarding, in milliseconds.
        delay_ms: u64,
    },
    /// Exit delivered a request to a destination.
    Delivered {
        /// The destination contacted.
        dest: String,
    },
    /// A reply was routed onward or delivered.
    Reply,
    /// A packet was dropped (replay or malformed).
    Dropped {
        /// Why it was dropped.
        reason: String,
    },
}

impl NodeRuntime {
    /// Bind the node's UDP socket and construct the runtime.
    pub async fn bind(
        descriptor: NodeDescriptor,
        keypair: NodeKeypair,
        resolver: Arc<Resolver>,
        mix: MixConfig,
    ) -> anyhow::Result<Self> {
        let socket = UdpSocket::bind(descriptor.udp).await?;
        Ok(Self {
            descriptor,
            keypair,
            resolver,
            replay: Arc::new(Mutex::new(ReplayCache::new())),
            socket: Arc::new(socket),
            mix,
            observer: None,
        })
    }

    /// Attach a packet observer (for the visualizer).
    pub fn set_observer(&mut self, observer: Arc<dyn PacketObserver>) {
        self.observer = Some(observer);
    }

    /// The node's own UDP endpoint.
    pub fn local_addr(&self) -> anyhow::Result<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }

    /// Run the receive loop forever.
    pub async fn run(self: Arc<Self>) -> anyhow::Result<()> {
        info!(
            id = %self.descriptor.id,
            role = ?self.descriptor.role,
            addr = %self.descriptor.udp,
            "node listening"
        );
        // A generous buffer: the largest packet is the client-injected one.
        let mut buf = vec![0u8; PACKET_LEN + 512];
        loop {
            let (len, src) = match self.socket.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    warn!(error = %e, "recv_from failed");
                    continue;
                }
            };
            let datagram = buf[..len].to_vec();
            let this = Arc::clone(&self);
            tokio::spawn(async move {
                if let Err(e) = this.handle(datagram, src).await {
                    debug!(error = %e, "packet handling error");
                }
            });
        }
    }

    /// Handle one received datagram.
    async fn handle(&self, datagram: Vec<u8>, src: SocketAddr) -> anyhow::Result<()> {
        let packet = match Packet::from_bytes(&datagram) {
            Ok(p) => p,
            Err(e) => {
                self.emit(NodeEvent::Dropped {
                    reason: format!("parse: {e}"),
                });
                return Ok(());
            }
        };

        // Process (peel one layer). Hold the replay lock only for this sync step.
        let processed = {
            let mut replay = self
                .replay
                .lock()
                .map_err(|_| anyhow::anyhow!("replay cache poisoned"))?;
            packet.process(&self.keypair, &mut replay)
        };

        let processed = match processed {
            Ok(p) => p,
            Err(e) => {
                // A node learns nothing from a bad packet beyond "drop it".
                debug!(id = %self.descriptor.id, src = %src, error = %e, "dropped");
                self.emit(NodeEvent::Dropped {
                    reason: e.to_string(),
                });
                return Ok(());
            }
        };

        match processed {
            Processed::Forward {
                next_address,
                packet,
            } => {
                let next = self
                    .resolver
                    .resolve(&next_address)
                    .ok_or_else(|| anyhow::anyhow!("cannot resolve next hop {next_address:?}"))?;
                // Privacy-preserving log: only predecessor and successor.
                info!(
                    id = %self.descriptor.id,
                    from = %src,
                    to = %next,
                    "forward (knows only immediate neighbours)"
                );
                let delay = self.mix.sample_delay();
                let socket = Arc::clone(&self.socket);
                let bytes = packet.to_bytes();
                let delay_ms = delay.as_millis() as u64;
                self.emit(NodeEvent::Forwarded {
                    next: next.to_string(),
                    delay_ms,
                });
                // Delay + forward (the mix strategy). In Phase 2 the mean is 0.
                tokio::spawn(async move {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    if let Err(e) = socket.send_to(&bytes, next).await {
                        warn!(error = %e, "forward send failed");
                    }
                });
            }
            Processed::Deliver { body } => {
                if self.descriptor.role != Personality::Exit {
                    warn!(id = %self.descriptor.id, "non-exit node reached a Deliver; dropping");
                    return Ok(());
                }
                self.handle_exit(body).await?;
            }
            Processed::DeliverReply { .. } => {
                // Only a client's return listener should terminate a reply.
                warn!(id = %self.descriptor.id, "unexpected reply delivery at a mix node");
                self.emit(NodeEvent::Reply);
            }
        }
        Ok(())
    }

    /// Exit behaviour: parse the request, contact the destination, reply via SURB.
    async fn handle_exit(&self, body: Vec<u8>) -> anyhow::Result<()> {
        let env = match RequestEnvelope::from_bytes(&body) {
            Ok(e) => e,
            Err(e) => {
                warn!(error = %e, "exit could not parse request envelope");
                return Ok(());
            }
        };
        info!(id = %self.descriptor.id, dest = %env.dest, "exit contacting destination");
        self.emit(NodeEvent::Delivered {
            dest: env.dest.clone(),
        });

        let response = match fetch(&env.dest, &env.request).await {
            Ok(r) => r,
            Err(e) => format!("HTTP/1.1 502 Bad Gateway\r\n\r\nexit fetch error: {e}").into_bytes(),
        };

        // Truncate to fit the fixed payload block.
        // SIMPLIFICATION: a real dVPN fragments large responses across many
        // packets; here a response must fit one payload block (see caveats).
        let mut response = response;
        if response.len() > PAYLOAD_BODY_LEN - 2 {
            response.truncate(PAYLOAD_BODY_LEN - 2);
        }

        let reply = Packet::wrap_reply(&env.surb, &response)?;
        let first = self
            .resolver
            .resolve(&env.surb.first_hop)
            .ok_or_else(|| anyhow::anyhow!("cannot resolve reply first hop"))?;
        info!(id = %self.descriptor.id, to = %first, "exit sending reply into return path");
        self.socket.send_to(&reply.to_bytes(), first).await?;
        self.emit(NodeEvent::Reply);
        Ok(())
    }

    fn emit(&self, event: NodeEvent) {
        if let Some(obs) = &self.observer {
            obs.on_event(&self.descriptor.id, event);
        }
    }
}

/// Minimal request/response over TCP: connect, write the request bytes, read the
/// response until EOF or a small cap. Works for HTTP/1.0-style requests and for
/// the testbed's echo destination.
async fn fetch(dest: &str, request: &[u8]) -> anyhow::Result<Vec<u8>> {
    let fut = async {
        let mut stream = TcpStream::connect(dest).await?;
        stream.write_all(request).await?;
        stream.flush().await?;
        let mut out = Vec::new();
        let mut chunk = [0u8; 2048];
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n]);
            if out.len() >= PAYLOAD_BODY_LEN {
                break;
            }
        }
        Ok::<Vec<u8>, anyhow::Error>(out)
    };
    // Bound the exit's wait so a hung destination can't stall the node.
    match tokio::time::timeout(Duration::from_secs(5), fut).await {
        Ok(r) => r,
        Err(_) => anyhow::bail!("destination timed out"),
    }
}
