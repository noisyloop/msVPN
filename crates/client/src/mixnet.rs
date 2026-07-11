//! Mixnet-mode client: build a 5-hop onion packet, inject it at the entry node,
//! and receive the reply back through a SURB return path.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use anyhow::Context;
use rand::rngs::OsRng;
use tokio::net::UdpSocket;
use tracing::{debug, info};

use mixnet_core::crypto::NodeKeypair;
use mixnet_core::replay::ReplayCache;
use mixnet_core::{build_surb, decode_reply, Packet, Processed, PACKET_LEN};
use mixnet_node::topology::Topology;
use mixnet_node::wire::RequestEnvelope;

use crate::route_select::{select_forward_route, select_return_route};

/// Options for a mixnet request.
pub struct MixnetRequestOptions {
    /// Destination `host:port` the exit will contact.
    pub dest: String,
    /// The raw request bytes (e.g. an HTTP GET).
    pub request: Vec<u8>,
    /// How long to wait for the reply before giving up.
    pub timeout: Duration,
}

/// A mixnet-mode client bound to a local return listener.
pub struct MixnetClient {
    topology: Topology,
    keypair: NodeKeypair,
    listener: UdpSocket,
    listener_addr: SocketAddrV4,
}

impl MixnetClient {
    /// Bind the client's return listener on loopback and generate its ephemeral
    /// return keypair.
    pub async fn bind(topology: Topology) -> anyhow::Result<Self> {
        let keypair = NodeKeypair::generate(&mut OsRng);
        let listener = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = match listener.local_addr()? {
            std::net::SocketAddr::V4(v4) => v4,
            other => anyhow::bail!("expected an IPv4 listener, got {other}"),
        };
        Ok(Self {
            topology,
            keypair,
            listener,
            listener_addr: addr,
        })
    }

    /// The routing hops chosen for the most recent request are returned so the
    /// caller (e.g. the visualizer) can display the path.
    pub fn listener_addr(&self) -> SocketAddrV4 {
        self.listener_addr
    }

    /// Send one request through the mixnet and await the reply.
    pub async fn request(&self, opts: &MixnetRequestOptions) -> anyhow::Result<Vec<u8>> {
        let mut rng = OsRng;

        // 1. Build forward + return routes.
        let forward = select_forward_route(&self.topology, &mut rng)?;
        let return_route = select_return_route(
            &self.topology,
            self.keypair.public_bytes(),
            self.listener_addr,
            &mut rng,
        )?;

        // 2. Build the SURB; keep the reply key + return shared secrets to decode.
        let (surb, return_shared) = build_surb(&return_route, &mut rng)?;
        let reply_key = surb.reply_key;

        // 3. Onion-wrap the request envelope for the exit.
        let envelope = RequestEnvelope {
            dest: opts.dest.clone(),
            surb,
            request: opts.request.clone(),
        };
        let body = envelope.to_bytes();
        let packet = Packet::wrap(&forward.route, &body, &mut rng)?;

        info!(
            hops = forward.route.len(),
            entry = %forward.entry_udp,
            dest = %opts.dest,
            "injecting mixnet packet"
        );

        // 4. Inject at the entry node (framed as a mixnet datagram).
        let send_sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
        send_sock
            .send_to(
                &mixnet_node::framing::frame_mixnet(&packet.to_bytes()),
                forward.entry_udp,
            )
            .await
            .context("sending to entry node")?;

        // 5. Await the reply on our return listener.
        let mut buf = vec![0u8; PACKET_LEN + 512];
        let (len, src) = tokio::time::timeout(opts.timeout, self.listener.recv_from(&mut buf))
            .await
            .map_err(|_| anyhow::anyhow!("timed out waiting for mixnet reply"))?
            .context("receiving reply")?;
        debug!(from = %src, bytes = len, "received reply packet");

        // 6. Strip the framing byte, peel our return-listener layer, decode.
        let framed = &buf[..len];
        let body = framed
            .split_first()
            .map(|(_, rest)| rest)
            .ok_or_else(|| anyhow::anyhow!("empty reply datagram"))?;
        let packet = Packet::from_bytes(body)?;
        let mut replay = ReplayCache::new();
        match packet.process(&self.keypair, &mut replay)? {
            Processed::DeliverReply { blob } => {
                decode_reply(&blob, &return_shared, &reply_key).context("decoding reply payload")
            }
            other => anyhow::bail!("expected a reply delivery, got {}", variant_name(&other)),
        }
    }
}

fn variant_name(p: &Processed) -> &'static str {
    match p {
        Processed::Forward { .. } => "Forward",
        Processed::Deliver { .. } => "Deliver",
        Processed::DeliverReply { .. } => "DeliverReply",
    }
}
