//! Route selection from the published topology.
//!
//! The client picks an entry, a shuffled set of mixes, and an exit for the
//! forward path, and an independent set of mixes for the return path. A real
//! client would weight this selection by node reputation/stake and layer
//! constraints (Nym whitepaper); here selection is uniform over the testbed.

use anyhow::Context;
use rand::seq::SliceRandom;
use rand::Rng;

use mixnet_core::route::{Hop, Route, RoutingAddress};
use mixnet_core::MAX_HOPS;
use mixnet_node::topology::{Personality, Topology};

/// The forward route plus the entry node's UDP endpoint (where to inject).
pub struct ForwardRoute {
    /// The onion route: entry, mixes, exit.
    pub route: Route,
    /// The UDP endpoint of the entry node (packet injection point).
    pub entry_udp: std::net::SocketAddr,
}

/// Select a forward route: 1 entry + up to 3 mixes + 1 exit.
pub fn select_forward_route<R: Rng>(topo: &Topology, rng: &mut R) -> anyhow::Result<ForwardRoute> {
    let entry = topo
        .by_role(Personality::Entry)
        .into_iter()
        .next()
        .context("no entry node in topology")?;
    let exit = topo
        .by_role(Personality::Exit)
        .into_iter()
        .next()
        .context("no exit node in topology")?;
    let mut mixes = topo.by_role(Personality::Mix);
    mixes.shuffle(rng);

    // Total hops capped at MAX_HOPS (entry + exit already take 2).
    let max_mixes = MAX_HOPS.saturating_sub(2);
    let chosen_mixes = &mixes[..mixes.len().min(max_mixes)];

    let mut hops = Vec::new();
    hops.push(Hop::new(entry.public_key_bytes()?));
    for m in chosen_mixes {
        hops.push(Hop::new(m.public_key_bytes()?));
    }
    hops.push(Hop::new(exit.public_key_bytes()?));

    let route = Route::new(hops)?;
    Ok(ForwardRoute {
        route,
        entry_udp: entry.udp,
    })
}

/// Select a return route (mixes only) ending at the client's own listener,
/// whose literal endpoint is encoded so the last return mix can reach it.
pub fn select_return_route<R: Rng>(
    topo: &Topology,
    client_public: mixnet_core::crypto::GroupElementBytes,
    client_listener: std::net::SocketAddrV4,
    rng: &mut R,
) -> anyhow::Result<Route> {
    let mut mixes = topo.by_role(Personality::Mix);
    mixes.shuffle(rng);
    let max_mixes = MAX_HOPS.saturating_sub(1); // leave room for the client hop
    let chosen = &mixes[..mixes.len().min(max_mixes)];

    let mut hops = Vec::new();
    for m in chosen {
        hops.push(Hop::new(m.public_key_bytes()?));
    }
    // Terminal hop: the client's return listener, addressed by literal endpoint.
    hops.push(Hop::with_address(
        client_public,
        RoutingAddress::from_endpoint(client_listener),
    ));
    Ok(Route::new(hops)?)
}
