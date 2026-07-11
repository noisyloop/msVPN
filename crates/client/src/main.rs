//! The `client` binary: run a request through the mixnet (Phase 2/3).
//!
//! ```text
//! client --topology testbed/run/topology.json --mode mixnet --dest 127.0.0.1:9000
//! ```

use std::time::Duration;

use clap::{Parser, ValueEnum};
use tracing_subscriber::EnvFilter;

use mixnet_client::fast::{run_fast_request, FastRequestOptions};
use mixnet_client::mixnet::{MixnetClient, MixnetRequestOptions};
use mixnet_killswitch::{DryRunFirewall, KillSwitch};
use mixnet_node::topology::{Personality, Topology};

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum Mode {
    /// 5-hop onion-routed mixnet mode (metadata protection).
    Mixnet,
    /// 2-hop low-latency tunnel (Phase 3).
    Fast,
}

#[derive(Parser, Debug)]
#[command(about = "Clean-room educational mixnet dVPN client.")]
struct Args {
    /// Path to the published topology JSON.
    #[arg(long)]
    topology: String,
    /// Routing mode.
    #[arg(long, value_enum, default_value_t = Mode::Mixnet)]
    mode: Mode,
    /// Destination `host:port` for the exit to contact.
    #[arg(long, default_value = "127.0.0.1:9000")]
    dest: String,
    /// Raw request to send (defaults to a minimal HTTP GET).
    #[arg(long)]
    request: Option<String>,
    /// Reply timeout in seconds.
    #[arg(long, default_value_t = 10)]
    timeout_secs: u64,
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

    let request = args.request.map(String::into_bytes).unwrap_or_else(|| {
        format!(
            "GET / HTTP/1.0\r\nHost: {}\r\nConnection: close\r\n\r\n",
            args.dest
        )
        .into_bytes()
    });

    match args.mode {
        Mode::Mixnet => {
            let client = MixnetClient::bind(topology).await?;
            let opts = MixnetRequestOptions {
                dest: args.dest.clone(),
                request,
                timeout: Duration::from_secs(args.timeout_secs),
            };
            let response = client.request(&opts).await?;
            println!("--- mixnet reply ({} bytes) ---", response.len());
            println!("{}", String::from_utf8_lossy(&response));
        }
        Mode::Fast => {
            // Engage a fail-closed kill switch scoped to the entry relay endpoint
            // before any traffic leaves: if the tunnel drops, nothing leaks.
            let entry = topology
                .by_role(Personality::Entry)
                .into_iter()
                .next()
                .ok_or_else(|| anyhow::anyhow!("no entry node"))?;
            let killswitch = KillSwitch::new(DryRunFirewall::new());
            killswitch.protect(&[entry.udp])?;

            let opts = FastRequestOptions {
                dest: args.dest.clone(),
                request,
                timeout: Duration::from_secs(args.timeout_secs),
            };
            let result = run_fast_request(&topology, &opts).await;
            killswitch.disconnect()?;
            let response = result?;
            println!("--- fast reply ({} bytes) ---", response.len());
            println!("{}", String::from_utf8_lossy(&response));
        }
    }
    Ok(())
}
