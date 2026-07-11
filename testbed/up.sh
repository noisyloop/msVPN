#!/usr/bin/env bash
# Launch a local mixnet testbed: destination server + 1 entry + N mixes + 1 exit.
#
# Usage: testbed/up.sh [--mean-delay-ms 0] [--cover-mean-ms 0]
#
# Writes PIDs to testbed/run/pids and logs to testbed/run/*.log so testbed/down.sh
# can tear it all down. The topology is generated fresh each time.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

RUN_DIR="testbed/run"
TOPO="$RUN_DIR/topology.json"
MEAN_DELAY_MS=0
COVER_MEAN_MS=0
BASE_PORT=8100
DEST_ADDR="127.0.0.1:9000"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mean-delay-ms) MEAN_DELAY_MS="$2"; shift 2;;
    --cover-mean-ms) COVER_MEAN_MS="$2"; shift 2;;
    --base-port) BASE_PORT="$2"; shift 2;;
    *) echo "unknown arg: $1"; exit 1;;
  esac
done

mkdir -p "$RUN_DIR"
: > "$RUN_DIR/pids"

echo "==> building workspace (release)"
cargo build --release --bin node --bin gen-topology --bin dest-server >/dev/null

echo "==> generating topology"
./target/release/gen-topology --mixes 3 --base-port "$BASE_PORT" --out "$TOPO"

start() { # id
  local id="$1"
  ./target/release/node \
    --topology "$TOPO" --id "$id" \
    --mean-delay-ms "$MEAN_DELAY_MS" --cover-mean-ms "$COVER_MEAN_MS" \
    >"$RUN_DIR/$id.log" 2>&1 &
  echo "$!" >> "$RUN_DIR/pids"
  echo "   started $id (pid $!)"
}

echo "==> starting destination server on $DEST_ADDR"
./target/release/dest-server --listen "$DEST_ADDR" >"$RUN_DIR/dest.log" 2>&1 &
echo "$!" >> "$RUN_DIR/pids"

echo "==> starting nodes"
start entry-1
start mix-1
start mix-2
start mix-3
start exit-1

sleep 1
echo "==> testbed up. topology: $TOPO"
echo "    logs: $RUN_DIR/*.log   |   tear down: testbed/down.sh"
