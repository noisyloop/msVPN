//! # mixnet-node
//!
//! A mixnet node (entry / mix / exit personalities) that talks over UDP, plus
//! the testbed topology ("poor man's directory service") and the request
//! envelope the client onion-wraps for the exit.
//!
//! Clean-room, educational — see the workspace `README.md` and
//! `docs/SECURITY-CAVEATS.md`.

#![forbid(unsafe_code)]

pub mod fast;
pub mod framing;
pub mod mixstrategy;
pub mod runtime;
pub mod topology;
pub mod wire;

pub use mixstrategy::MixConfig;
pub use runtime::{NodeEvent, NodeRuntime, PacketObserver};
pub use topology::{NodeDescriptor, Personality, Resolver, Topology};
pub use wire::RequestEnvelope;

use mixnet_core::crypto::NodeKeypair;

/// Derive a node's (non-secret, testbed-only) keypair deterministically from its
/// id, so the topology generator and the node itself agree on the public key
/// without shipping a secret-key file.
///
/// SIMPLIFICATION: real nodes hold a genuinely secret, rotating key; here keys
/// are reproducible from the public id purely so the testbed is easy to run.
pub fn keypair_for_id(id: &str) -> NodeKeypair {
    let mut seed = [0u8; 32];
    let bytes = id.as_bytes();
    let n = bytes.len().min(32);
    seed[..n].copy_from_slice(&bytes[..n]);
    NodeKeypair::from_seed(&seed)
}
