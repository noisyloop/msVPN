//! Emit Loopix-style loop cover traffic for a fixed duration (for the passive
//! observer experiment).

use std::time::Duration;

use clap::Parser;

use mixnet_client::run_cover_traffic;
use mixnet_node::topology::Topology;

#[derive(Parser, Debug)]
#[command(about = "Emit mixnet loop cover traffic.")]
struct Args {
    #[arg(long)]
    topology: String,
    #[arg(long, default_value_t = 40.0)]
    mean_ms: f64,
    #[arg(long, default_value_t = 5)]
    secs: u64,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let topology = Topology::load(&args.topology)?;
    let sent = run_cover_traffic(&topology, args.mean_ms, Duration::from_secs(args.secs)).await?;
    eprintln!("cover-gen: sent {sent} loop packets over {}s", args.secs);
    Ok(())
}
