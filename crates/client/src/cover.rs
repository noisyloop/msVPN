//! Client cover traffic: Loopix-style "loop" packets.
//!
//! The client emits dummy packets on a Poisson schedule that are *byte-for-byte
//! identical* to real request packets: same 5-hop route through the entry, same
//! constant size. The exit silently drops them (they carry the [`COVER_DEST`]
//! sentinel). Because every packet on the entry link is the same size and the
//! schedule is memoryless, a passive observer there cannot tell whether the
//! client is idle or sending real traffic — the gaps between real packets are
//! filled indistinguishably by cover.
//!
//! Ref: Piotrowska et al., *The Loopix Anonymity System*, 2017, §4 (loop cover).

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use rand::rngs::OsRng;
use rand::Rng;
use tokio::net::UdpSocket;
use tracing::debug;

use mixnet_core::crypto::NodeKeypair;
use mixnet_core::{build_surb, Packet};
use mixnet_node::framing::frame_mixnet;
use mixnet_node::topology::Topology;
use mixnet_node::wire::{RequestEnvelope, COVER_DEST};

use crate::route_select::{select_forward_route, select_return_route};

/// Run cover traffic for `duration`, emitting loop packets with mean gap
/// `mean_gap_ms`. Returns the number of cover packets sent.
pub async fn run_cover_traffic(
    topology: &Topology,
    mean_gap_ms: f64,
    duration: Duration,
) -> anyhow::Result<u64> {
    // A self-contained loopback identity for the SURB the cover packet carries
    // (never used — the exit drops the packet — but keeps it structurally real).
    let keypair = NodeKeypair::generate(&mut OsRng);
    let listener_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1); // placeholder
    let send_sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;

    let deadline = tokio::time::Instant::now() + duration;
    let mut sent = 0u64;

    loop {
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(sample_gap(mean_gap_ms)).await;

        let mut rng = OsRng;
        // Same forward route + envelope shape as a real request, so the packet is
        // indistinguishable in size and structure on the entry link.
        let forward = select_forward_route(topology, &mut rng)?;
        let return_route =
            select_return_route(topology, keypair.public_bytes(), listener_addr, &mut rng)?;
        let (surb, _shared) = build_surb(&return_route, &mut rng)?;
        let envelope = RequestEnvelope {
            dest: COVER_DEST.to_string(),
            surb,
            request: b"loop-cover".to_vec(),
        };
        let packet = Packet::wrap(&forward.route, &envelope.to_bytes(), &mut rng)?;
        let _ = send_sock
            .send_to(&frame_mixnet(&packet.to_bytes()), forward.entry_udp)
            .await;
        sent += 1;
    }
    debug!(sent, "cover traffic finished");
    Ok(sent)
}

/// Send a single loop cover packet (used by the visualizer's traffic driver).
pub async fn send_one_cover(topology: &Topology) -> anyhow::Result<()> {
    let keypair = NodeKeypair::generate(&mut OsRng);
    let listener_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1);
    let send_sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
    let mut rng = OsRng;
    let forward = select_forward_route(topology, &mut rng)?;
    let return_route =
        select_return_route(topology, keypair.public_bytes(), listener_addr, &mut rng)?;
    let (surb, _shared) = build_surb(&return_route, &mut rng)?;
    let envelope = RequestEnvelope {
        dest: COVER_DEST.to_string(),
        surb,
        request: b"loop-cover".to_vec(),
    };
    let packet = Packet::wrap(&forward.route, &envelope.to_bytes(), &mut rng)?;
    send_sock
        .send_to(&frame_mixnet(&packet.to_bytes()), forward.entry_udp)
        .await?;
    Ok(())
}

/// Sample a memoryless (exponential) gap with the given mean in milliseconds.
fn sample_gap(mean_ms: f64) -> Duration {
    if mean_ms <= 0.0 {
        return Duration::from_millis(50);
    }
    let u: f64 = OsRng.gen_range(0.0..1.0);
    let ms = -mean_ms * (1.0 - u).ln();
    Duration::from_secs_f64(ms / 1000.0)
}
