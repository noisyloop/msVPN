//! Routing types: node addresses and the ordered route a packet follows.

use std::net::{Ipv4Addr, SocketAddrV4};

use serde::{Deserialize, Serialize};

use crate::crypto::GroupElementBytes;
use crate::error::{CoreError, Result};
use crate::{ADDR_LEN, MAX_HOPS};

/// Address type tag (first byte of a [`RoutingAddress`]).
const TAG_NODE: u8 = 0;
/// Address type tag: the remaining bytes are a literal IPv4 socket endpoint.
const TAG_ENDPOINT: u8 = 1;

/// A compact, fixed-size routing address used *inside* the onion header.
///
/// The header only ever carries this opaque 16-byte token, and the node layer
/// maps it to a UDP endpoint. Two encodings share the space, distinguished by a
/// leading tag byte:
///
/// * `TAG_NODE`: a node identity (15 bytes of the node's public key), resolved
///   via the published topology (a "poor man's directory service").
/// * `TAG_ENDPOINT`: a literal IPv4 `ip:port`, so the last return hop can reach
///   a client's listener that isn't in the topology.
///
/// This keeps the header a constant size and leaks no network-level structure to
/// intermediate hops.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RoutingAddress(pub [u8; ADDR_LEN]);

impl RoutingAddress {
    /// The all-zero address, used as the "destination" marker in the exit hop's
    /// routing block (the real destination travels in the payload, not the
    /// header).
    pub const DEST: RoutingAddress = RoutingAddress([0u8; ADDR_LEN]);

    /// Derive a stable node routing address from a public key (tag + 15 key
    /// bytes). Public keys are unique per node, so this is collision-resistant
    /// enough for a testbed directory.
    pub fn from_public(pk: &GroupElementBytes) -> Self {
        let mut a = [0u8; ADDR_LEN];
        a[0] = TAG_NODE;
        a[1..ADDR_LEN].copy_from_slice(&pk[..ADDR_LEN - 1]);
        RoutingAddress(a)
    }

    /// Encode a literal IPv4 endpoint (used for a client's return listener).
    pub fn from_endpoint(addr: SocketAddrV4) -> Self {
        let mut a = [0u8; ADDR_LEN];
        a[0] = TAG_ENDPOINT;
        a[1..5].copy_from_slice(&addr.ip().octets());
        a[5..7].copy_from_slice(&addr.port().to_be_bytes());
        RoutingAddress(a)
    }

    /// If this address is a literal endpoint, decode it.
    pub fn as_endpoint(&self) -> Option<SocketAddrV4> {
        if self.0[0] != TAG_ENDPOINT {
            return None;
        }
        let ip = Ipv4Addr::new(self.0[1], self.0[2], self.0[3], self.0[4]);
        let port = u16::from_be_bytes([self.0[5], self.0[6]]);
        Some(SocketAddrV4::new(ip, port))
    }

    /// Raw bytes.
    pub fn as_bytes(&self) -> &[u8; ADDR_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for RoutingAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "addr:{}", hex8(&self.0))
    }
}

/// A single hop the client will route through: the node's public key plus the
/// routing address it is reachable at.
#[derive(Clone)]
pub struct Hop {
    /// The node's long-term X25519 public key.
    pub public_key: GroupElementBytes,
    /// The routing address the *previous* hop uses to reach this node.
    pub address: RoutingAddress,
}

impl Hop {
    /// Construct a hop, deriving its routing address from its public key.
    pub fn new(public_key: GroupElementBytes) -> Self {
        let address = RoutingAddress::from_public(&public_key);
        Self {
            public_key,
            address,
        }
    }

    /// Construct a hop with an explicit routing address (e.g. a client's return
    /// listener reached via a literal endpoint address).
    pub fn with_address(public_key: GroupElementBytes, address: RoutingAddress) -> Self {
        Self {
            public_key,
            address,
        }
    }
}

/// An ordered route: `entry, mix…, exit`. Length must be in `1..=MAX_HOPS`.
#[derive(Clone)]
pub struct Route {
    hops: Vec<Hop>,
}

impl Route {
    /// Build a route, validating its length.
    pub fn new(hops: Vec<Hop>) -> Result<Self> {
        if hops.is_empty() || hops.len() > MAX_HOPS {
            return Err(CoreError::BadRouteLen(hops.len()));
        }
        Ok(Self { hops })
    }

    /// The hops, in order.
    pub fn hops(&self) -> &[Hop] {
        &self.hops
    }

    /// Number of hops.
    pub fn len(&self) -> usize {
        self.hops.len()
    }

    /// Whether the route is empty (never true for a constructed `Route`).
    pub fn is_empty(&self) -> bool {
        self.hops.is_empty()
    }
}

/// Short hex of the first 8 bytes, for debug output.
pub(crate) fn hex8(b: &[u8]) -> String {
    b.iter().take(8).map(|x| format!("{x:02x}")).collect()
}
