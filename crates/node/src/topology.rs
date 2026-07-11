//! The published network topology — a "poor man's directory service".
//!
//! In a real mixnet this is a signed, gossiped directory of nodes and their
//! keys (the Nym whitepaper describes a blockchain-backed directory). Here it is
//! a plain JSON file the testbed writes and the client/nodes read.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};

use mixnet_core::crypto::GroupElementBytes;
use mixnet_core::route::RoutingAddress;

/// A node's role in the mixnet. All roles share the same packet-processing core;
/// they differ only in what they do on `Deliver` and how the client selects them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Personality {
    /// First hop: where clients inject packets.
    Entry,
    /// Middle hop: pure mixing/forwarding.
    Mix,
    /// Last hop: decrypts and contacts the real destination.
    Exit,
}

/// One node's public directory entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeDescriptor {
    /// Human-readable id, e.g. `"mix-1"`.
    pub id: String,
    /// This node's role.
    pub role: Personality,
    /// Hex-encoded X25519 public key (32 bytes).
    pub public_key: String,
    /// UDP endpoint the node listens on.
    pub udp: SocketAddr,
}

impl NodeDescriptor {
    /// Decode the hex public key into raw bytes.
    pub fn public_key_bytes(&self) -> anyhow::Result<GroupElementBytes> {
        let raw = hex_decode(&self.public_key)?;
        if raw.len() != 32 {
            anyhow::bail!("public key for {} is not 32 bytes", self.id);
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw);
        Ok(out)
    }

    /// The routing address other nodes use to reach this node.
    pub fn routing_address(&self) -> anyhow::Result<RoutingAddress> {
        Ok(RoutingAddress::from_public(&self.public_key_bytes()?))
    }
}

/// The full published topology.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Topology {
    /// All nodes in the network.
    pub nodes: Vec<NodeDescriptor>,
}

impl Topology {
    /// Load and parse a topology JSON file.
    pub fn load(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path.as_ref())
            .map_err(|e| anyhow::anyhow!("reading topology {}: {e}", path.as_ref().display()))?;
        let topo: Topology = serde_json::from_str(&text)?;
        Ok(topo)
    }

    /// Serialize to pretty JSON.
    pub fn to_json(&self) -> anyhow::Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// All nodes with a given role.
    pub fn by_role(&self, role: Personality) -> Vec<&NodeDescriptor> {
        self.nodes.iter().filter(|n| n.role == role).collect()
    }

    /// Find a node by its id.
    pub fn find(&self, id: &str) -> Option<&NodeDescriptor> {
        self.nodes.iter().find(|n| n.id == id)
    }

    /// Build a resolver mapping routing addresses to UDP endpoints.
    pub fn resolver(&self) -> anyhow::Result<Resolver> {
        let mut map = HashMap::new();
        for n in &self.nodes {
            map.insert(n.routing_address()?, n.udp);
        }
        Ok(Resolver { map })
    }
}

/// Resolves a [`RoutingAddress`] to a concrete UDP endpoint.
pub struct Resolver {
    map: HashMap<RoutingAddress, SocketAddr>,
}

impl Resolver {
    /// Resolve an address: a literal endpoint address decodes directly;
    /// otherwise it is looked up in the topology.
    pub fn resolve(&self, addr: &RoutingAddress) -> Option<SocketAddr> {
        if let Some(v4) = addr.as_endpoint() {
            return Some(SocketAddr::V4(v4));
        }
        self.map.get(addr).copied()
    }
}

/// Minimal lowercase-hex decoder (avoids adding a dependency).
pub fn hex_decode(s: &str) -> anyhow::Result<Vec<u8>> {
    if s.len() % 2 != 0 {
        anyhow::bail!("hex string has odd length");
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for pair in bytes.chunks(2) {
        let hi = hex_val(pair[0])?;
        let lo = hex_val(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Minimal lowercase-hex encoder.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn hex_val(c: u8) -> anyhow::Result<u8> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => anyhow::bail!("invalid hex character: {}", c as char),
    }
}
