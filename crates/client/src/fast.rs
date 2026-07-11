//! Fast-mode client: establish a Noise tunnel to the exit through the entry
//! relay (2 hops, no mixing), send the request, and read the response.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use anyhow::Context;
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::net::UdpSocket;
use tracing::{debug, info};

use mixnet_node::fast::FastRequest;
use mixnet_node::framing::{frame_fast, parse_fast, KIND_FAST};
use mixnet_node::topology::{Personality, Topology};
use mixnet_tunnel::{NoiseTunnel, Role, StaticKeypair};

/// Options for a fast-mode request.
pub struct FastRequestOptions {
    /// Destination `host:port` the exit will contact.
    pub dest: String,
    /// The raw request bytes.
    pub request: Vec<u8>,
    /// Overall timeout.
    pub timeout: Duration,
}

/// Run a single fast-mode request: `client → entry(relay) → exit(tunnel)`.
pub async fn run_fast_request(
    topology: &Topology,
    opts: &FastRequestOptions,
) -> anyhow::Result<Vec<u8>> {
    let entry = topology
        .by_role(Personality::Entry)
        .into_iter()
        .next()
        .context("no entry node")?;
    let entry_udp = entry.udp;

    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
    let session = OsRng.next_u64();
    let mut rng = OsRng;
    let static_kp =
        StaticKeypair::generate().map_err(|e| anyhow::anyhow!("client tunnel keygen: {e}"))?;
    let mut tunnel = NoiseTunnel::new(Role::Initiator, &static_kp.private)
        .map_err(|e| anyhow::anyhow!("tunnel init: {e}"))?;
    let _ = &mut rng;

    info!(entry = %entry_udp, dest = %opts.dest, session, "fast: starting Noise handshake");

    // Message 1 (-> e).
    let m1 = tunnel
        .write_handshake(&[])
        .map_err(|e| anyhow::anyhow!("handshake m1: {e}"))?;
    sock.send_to(&frame_fast(session, &m1), entry_udp).await?;

    // Await message 2 (<- e, ee, s, es).
    let m2 = recv_fast(&sock, session, opts.timeout).await?;
    tunnel
        .read_handshake(&m2)
        .map_err(|e| anyhow::anyhow!("handshake m2: {e}"))?;

    // Message 3 (-> s, se) completes the handshake and enters transport mode.
    let m3 = tunnel
        .write_handshake(&[])
        .map_err(|e| anyhow::anyhow!("handshake m3: {e}"))?;
    sock.send_to(&frame_fast(session, &m3), entry_udp).await?;
    debug!(session, "fast: handshake complete, sending request");

    // Send the request over the transport channel.
    let inner = FastRequest {
        dest: opts.dest.clone(),
        request: opts.request.clone(),
    };
    let ct = tunnel
        .encrypt(&inner.to_bytes())
        .map_err(|e| anyhow::anyhow!("encrypt request: {e}"))?;
    sock.send_to(&frame_fast(session, &ct), entry_udp).await?;

    // Await and decrypt the response.
    let resp_ct = recv_fast(&sock, session, opts.timeout).await?;
    let response = tunnel
        .decrypt(&resp_ct)
        .map_err(|e| anyhow::anyhow!("decrypt response: {e}"))?;
    Ok(response)
}

/// Receive one fast frame for `session`, ignoring anything else.
async fn recv_fast(sock: &UdpSocket, session: u64, timeout: Duration) -> anyhow::Result<Vec<u8>> {
    let mut buf = vec![0u8; 65_535];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            anyhow::bail!("timed out waiting for fast-mode reply");
        }
        let (len, _src) = tokio::time::timeout(remaining, sock.recv_from(&mut buf))
            .await
            .map_err(|_| anyhow::anyhow!("timed out waiting for fast-mode reply"))??;
        let Some((&kind, body)) = buf[..len].split_first() else {
            continue;
        };
        if kind != KIND_FAST {
            continue;
        }
        if let Some((sid, noise)) = parse_fast(body) {
            if sid == session {
                return Ok(noise.to_vec());
            }
        }
    }
}
