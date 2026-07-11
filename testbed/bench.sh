#!/usr/bin/env bash
# Benchmark fast vs mixnet latency. Brings up a mixing-enabled testbed, runs the
# `bench` binary, and tears down. Prints a Markdown table.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

MEAN_DELAY_MS="${1:-30}"
ITERS="${2:-20}"

cleanup() { ./testbed/down.sh >/dev/null 2>&1 || true; }
trap cleanup EXIT

./testbed/up.sh --mean-delay-ms "$MEAN_DELAY_MS"
cargo build --release --bin bench >/dev/null
./target/release/bench --topology testbed/run/topology.json --dest 127.0.0.1:9000 --iters "$ITERS"
