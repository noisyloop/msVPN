//! Latency benchmark: fast mode vs mixnet mode against a running testbed.
//! Prints a Markdown table (paste-able into docs/BENCHMARKS.md).

use std::time::{Duration, Instant};

use clap::Parser;

use mixnet_client::fast::{run_fast_request, FastRequestOptions};
use mixnet_client::mixnet::{MixnetClient, MixnetRequestOptions};
use mixnet_node::topology::Topology;

#[derive(Parser, Debug)]
#[command(about = "Benchmark fast vs mixnet latency.")]
struct Args {
    #[arg(long)]
    topology: String,
    #[arg(long, default_value = "127.0.0.1:9000")]
    dest: String,
    #[arg(long, default_value_t = 20)]
    iters: usize,
}

fn request_bytes(dest: &str) -> Vec<u8> {
    format!("GET / HTTP/1.0\r\nHost: {dest}\r\nConnection: close\r\n\r\n").into_bytes()
}

fn stats(mut xs: Vec<f64>) -> (f64, f64, f64) {
    xs.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = xs[xs.len() / 2];
    let p90_idx = ((xs.len() as f64 * 0.9) as usize).min(xs.len() - 1);
    let p90 = xs[p90_idx];
    let mean = xs.iter().sum::<f64>() / xs.len() as f64;
    (median, mean, p90)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let topology = Topology::load(&args.topology)?;

    // Fast mode.
    let mut fast_ms = Vec::new();
    for _ in 0..args.iters {
        let opts = FastRequestOptions {
            dest: args.dest.clone(),
            request: request_bytes(&args.dest),
            timeout: Duration::from_secs(10),
        };
        let t0 = Instant::now();
        let _ = run_fast_request(&topology, &opts).await?;
        fast_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    // Mixnet mode.
    let client = MixnetClient::bind(topology.clone()).await?;
    let mut mix_ms = Vec::new();
    for _ in 0..args.iters {
        let opts = MixnetRequestOptions {
            dest: args.dest.clone(),
            request: request_bytes(&args.dest),
            timeout: Duration::from_secs(10),
        };
        let t0 = Instant::now();
        let _ = client.request(&opts).await?;
        mix_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    let (fm, fmean, f90) = stats(fast_ms);
    let (mm, mmean, m90) = stats(mix_ms);

    println!("| Mode | Hops | Mixing | Median (ms) | Mean (ms) | p90 (ms) |");
    println!("|------|------|--------|-------------|-----------|----------|");
    println!("| Fast | 2 | none | {fm:.2} | {fmean:.2} | {f90:.2} |");
    println!("| Mixnet | 5 | Poisson delay + reorder | {mm:.2} | {mmean:.2} | {m90:.2} |");
    println!();
    println!(
        "_Measured over {} iterations on a local loopback testbed._",
        args.iters
    );
    Ok(())
}
