//! # mixnet-viz
//!
//! A self-contained visualizer: it spins up a local 5-node mixnet in-process,
//! drives real + cover traffic through it, and renders the live hop path and
//! per-node state. Nodes report activity through the [`mixnet_node::PacketObserver`]
//! hook into [`VizState`].

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};

use mixnet_node::runtime::{NodeEvent, PacketObserver};
use mixnet_node::topology::{hex_encode, NodeDescriptor, Personality, Topology};

/// Per-node live statistics.
#[derive(Clone, Default)]
pub struct NodeStat {
    /// Node id.
    pub id: String,
    /// Node role label.
    pub role: String,
    /// Packets forwarded so far.
    pub forwarded: u64,
    /// Packets delivered (exit).
    pub delivered: u64,
    /// Reply packets handled.
    pub replies: u64,
    /// Packets dropped.
    pub dropped: u64,
    /// Last delay applied before forwarding, in ms.
    pub last_delay_ms: u64,
    /// A small activity gauge that decays each frame (for the "pulse").
    pub activity: u8,
}

/// One line in the scrolling event log.
#[derive(Clone)]
pub struct LogLine {
    /// A glyph classifying the event.
    pub glyph: char,
    /// The message.
    pub text: String,
}

/// Shared visualizer state.
#[derive(Default)]
pub struct VizState {
    /// Ordered node stats (entry → exit).
    pub nodes: Vec<NodeStat>,
    /// Recent events (bounded ring buffer).
    pub log: VecDeque<LogLine>,
    /// Total real request packets injected.
    pub real_sent: u64,
    /// Total cover packets injected.
    pub cover_sent: u64,
    /// Total replies received by the client.
    pub replies_received: u64,
}

impl VizState {
    /// New state seeded from a topology's node list.
    pub fn from_topology(topo: &Topology) -> Self {
        let nodes = topo
            .nodes
            .iter()
            .map(|n| NodeStat {
                id: n.id.clone(),
                role: format!("{:?}", n.role).to_lowercase(),
                ..Default::default()
            })
            .collect();
        Self {
            nodes,
            ..Default::default()
        }
    }

    /// Push a log line, bounding the buffer.
    pub fn push_log(&mut self, glyph: char, text: impl Into<String>) {
        self.log.push_front(LogLine {
            glyph,
            text: text.into(),
        });
        while self.log.len() > 200 {
            self.log.pop_back();
        }
    }

    /// Find a node stat by id.
    pub fn node_mut(&mut self, id: &str) -> Option<&mut NodeStat> {
        self.nodes.iter_mut().find(|n| n.id == id)
    }

    /// Decay activity gauges (called once per render frame).
    pub fn decay(&mut self) {
        for n in &mut self.nodes {
            n.activity = n.activity.saturating_sub(40);
        }
    }
}

/// A [`PacketObserver`] that funnels node events into the shared [`VizState`].
pub struct VizObserver {
    state: Arc<Mutex<VizState>>,
}

impl VizObserver {
    /// Wrap shared state.
    pub fn new(state: Arc<Mutex<VizState>>) -> Self {
        Self { state }
    }
}

impl PacketObserver for VizObserver {
    fn on_event(&self, node_id: &str, event: NodeEvent) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = st.node_mut(node_id) {
            n.activity = 255;
            match &event {
                NodeEvent::Forwarded { delay_ms, .. } => {
                    n.forwarded += 1;
                    n.last_delay_ms = *delay_ms;
                }
                NodeEvent::Delivered { .. } => n.delivered += 1,
                NodeEvent::Reply => n.replies += 1,
                NodeEvent::Dropped { .. } => n.dropped += 1,
            }
        }
        let id = node_id.to_string();
        match event {
            NodeEvent::Forwarded { next, delay_ms } => {
                st.push_log('→', format!("{id} forwarded → {next} (+{delay_ms}ms)"))
            }
            NodeEvent::Delivered { dest } => st.push_log('◎', format!("{id} exit → {dest}")),
            NodeEvent::Reply => st.push_log('↩', format!("{id} reply")),
            NodeEvent::Dropped { reason } => st.push_log('✕', format!("{id} dropped: {reason}")),
        }
    }
}

/// Spin up an in-process 5-node mixnet with `mean_delay_ms` mixing, wiring every
/// node's observer into `state`. Returns the topology and the destination addr.
pub async fn spawn_visual_mixnet(
    state: Arc<Mutex<VizState>>,
    mean_delay_ms: f64,
) -> anyhow::Result<(Topology, SocketAddr)> {
    let dest = spawn_destination().await?;

    let nodes = vec![
        descriptor("entry-1", Personality::Entry),
        descriptor("mix-1", Personality::Mix),
        descriptor("mix-2", Personality::Mix),
        descriptor("mix-3", Personality::Mix),
        descriptor("exit-1", Personality::Exit),
    ];
    let topology = Topology {
        nodes: nodes.clone(),
    };
    {
        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        *st = VizState::from_topology(&topology);
    }

    for desc in &nodes {
        let kp = mixnet_node::keypair_for_id(&desc.id);
        let mix = mixnet_node::MixConfig::new(mean_delay_ms, 0.0);
        let mut rt =
            mixnet_node::runtime::NodeRuntime::bind(desc.clone(), kp, &topology, mix).await?;
        rt.set_observer(Arc::new(VizObserver::new(Arc::clone(&state))));
        tokio::spawn(Arc::new(rt).run());
    }
    Ok((topology, dest))
}

fn descriptor(id: &str, role: Personality) -> NodeDescriptor {
    let kp = mixnet_node::keypair_for_id(id);
    let port = free_udp_port();
    NodeDescriptor {
        id: id.to_string(),
        role,
        public_key: hex_encode(&kp.public_bytes()),
        udp: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)),
    }
}

fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|s| s.local_addr())
        .map(|a| a.port())
        .unwrap_or(0)
}

async fn spawn_destination() -> anyhow::Result<SocketAddr> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let body = "Hello from the visualizer destination!\n";
                let resp = format!(
                    "HTTP/1.0 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    Ok(addr)
}
