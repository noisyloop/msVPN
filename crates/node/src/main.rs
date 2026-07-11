//! The `node` binary: run one mixnet node given the topology and its id.
//!
//! Usage:
//! ```text
//! node --topology testbed/run/topology.json --id mix-1 [--mean-delay-ms 50] [--cover-mean-ms 0]
//! ```

use std::sync::Arc;

use clap::Parser;
use tracing_subscriber::EnvFilter;

use mixnet_node::mixstrategy::MixConfig;
use mixnet_node::runtime::NodeRuntime;
use mixnet_node::topology::Topology;

#[derive(Parser, Debug)]
#[command(about = "A clean-room educational mixnet node (entry/mix/exit).")]
struct Args {
    /// Path to the published topology JSON.
    #[arg(long)]
    topology: String,
    /// This node's id (must exist in the topology).
    #[arg(long)]
    id: String,
    /// Mean per-hop exponential delay in ms (0 = forward immediately).
    #[arg(long, default_value_t = 0.0)]
    mean_delay_ms: f64,
    /// Mean cover-traffic interval in ms (0 = no cover). Reserved for Phase 3.
    #[arg(long, default_value_t = 0.0)]
    cover_mean_ms: f64,
    /// If set, append `(recv_time_ns, size, kind)` for every datagram to this
    /// CSV — the trace a passive on-link observer would collect.
    #[arg(long)]
    observe_log: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let args = Args::parse();
    let topology = Topology::load(&args.topology)?;
    let descriptor = topology
        .find(&args.id)
        .ok_or_else(|| anyhow::anyhow!("node id {} not found in topology", args.id))?
        .clone();

    // Derive our keypair and sanity-check it matches the published key.
    let keypair = mixnet_node::keypair_for_id(&descriptor.id);
    let published = descriptor.public_key_bytes()?;
    if keypair.public_bytes() != published {
        anyhow::bail!(
            "derived public key for {} does not match the topology; regenerate the testbed",
            descriptor.id
        );
    }

    let mix = MixConfig::new(args.mean_delay_ms, args.cover_mean_ms);
    let mut runtime = NodeRuntime::bind(descriptor, keypair, &topology, mix).await?;
    if let Some(path) = &args.observe_log {
        runtime.set_observe_log(path)?;
    }
    Arc::new(runtime).run().await
}
