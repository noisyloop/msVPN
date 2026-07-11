//! Passive-observer analysis.
//!
//! Plays the role of a global passive adversary watching one link. It is given
//! two packet traces captured at the same node — one while the client was
//! "idle" (cover traffic only) and one while it was "active" (cover + a real
//! request) — and runs a naive classifier that tries to tell them apart.
//!
//! With constant-size packets and Poisson loop cover, the two traces look alike:
//! the classifier's separation collapses. This makes the point that mixing +
//! cover targets *traffic analysis*, which link tunnels alone do not.

use std::path::Path;

use clap::Parser;

#[derive(Parser, Debug)]
#[command(about = "Analyse packet traces for idle-vs-active distinguishability.")]
struct Args {
    /// Trace captured while the client was idle (cover only).
    #[arg(long)]
    idle: String,
    /// Trace captured while the client was active (cover + real request).
    #[arg(long)]
    active: String,
}

struct Trace {
    count: usize,
    duration_s: f64,
    sizes: Vec<usize>,
    gaps_ms: Vec<f64>,
}

fn load(path: &Path) -> anyhow::Result<Trace> {
    let text = std::fs::read_to_string(path)?;
    let mut ts_ns = Vec::new();
    let mut sizes = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split(',').collect();
        if parts.len() < 2 {
            continue;
        }
        if let (Ok(ts), Ok(sz)) = (parts[0].parse::<u128>(), parts[1].parse::<usize>()) {
            ts_ns.push(ts);
            sizes.push(sz);
        }
    }
    ts_ns.sort_unstable();
    let duration_s = if ts_ns.len() >= 2 {
        (ts_ns[ts_ns.len() - 1] - ts_ns[0]) as f64 / 1e9
    } else {
        0.0
    };
    let gaps_ms = ts_ns
        .windows(2)
        .map(|w| (w[1] - w[0]) as f64 / 1e6)
        .collect();
    Ok(Trace {
        count: ts_ns.len(),
        duration_s,
        sizes,
        gaps_ms,
    })
}

fn rate(t: &Trace) -> f64 {
    if t.duration_s > 0.0 {
        t.count as f64 / t.duration_s
    } else {
        0.0
    }
}

fn mean(xs: &[f64]) -> f64 {
    if xs.is_empty() {
        0.0
    } else {
        xs.iter().sum::<f64>() / xs.len() as f64
    }
}

fn distinct_sizes(t: &Trace) -> Vec<usize> {
    let mut s: Vec<usize> = t.sizes.clone();
    s.sort_unstable();
    s.dedup();
    s
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let idle = load(Path::new(&args.idle))?;
    let active = load(Path::new(&args.active))?;

    println!("Passive-observer trace comparison");
    println!("=================================\n");
    for (name, t) in [("idle  ", &idle), ("active", &active)] {
        println!(
            "{name}: {:>4} pkts over {:>5.1}s  →  {:>5.1} pkts/s | mean gap {:>5.1}ms | sizes {:?}",
            t.count,
            t.duration_s,
            rate(t),
            mean(&t.gaps_ms),
            distinct_sizes(t)
        );
    }

    // Naive classifier: guess "active" if the packet rate is meaningfully higher.
    let ri = rate(&idle);
    let ra = rate(&active);
    let rel = if ri > 0.0 { (ra - ri).abs() / ri } else { 1.0 };

    // Constant-size check: do both traces share the same packet sizes?
    let same_sizes = distinct_sizes(&idle) == distinct_sizes(&active);

    println!(
        "\nNaive rate classifier: relative rate difference = {:.1}%",
        rel * 100.0
    );
    println!("Constant-size property holds across traces: {same_sizes}");

    if rel < 0.20 && same_sizes {
        println!(
            "\nVERDICT: the classifier CANNOT reliably separate idle from active.\n\
             Poisson loop cover fills the gaps and every packet is the same size,\n\
             so timing/size analysis on this link is defeated (on the testbed)."
        );
    } else {
        println!(
            "\nVERDICT: the classifier finds a gap ({:.1}% rate difference).\n\
             Increase cover rate / lower its variance to close it.",
            rel * 100.0
        );
    }
    Ok(())
}
