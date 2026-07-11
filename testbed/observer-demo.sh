#!/usr/bin/env bash
# Passive-observer experiment: capture a packet trace at the entry node while the
# client is (a) idle-but-covered and (b) actively browsing, then run the observer
# classifier to show it cannot tell the two apart.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

RUN="testbed/run"
IDLE="$RUN/idle.csv"
ACTIVE="$RUN/active.csv"
ENTRY_LOG="$RUN/entry-observe.csv"
SECS="${1:-6}"
COVER_MEAN_MS="${2:-40}"

cleanup() { ./testbed/down.sh >/dev/null 2>&1 || true; }
trap cleanup EXIT

cargo build --release --bin node --bin gen-topology --bin dest-server \
    --bin client --bin cover-gen --bin observer >/dev/null

mkdir -p "$RUN"; : > "$RUN/pids"
./target/release/gen-topology --mixes 3 --base-port 8500 --out "$RUN/topology.json" >/dev/null
./target/release/dest-server --listen 127.0.0.1:9000 >"$RUN/dest.log" 2>&1 &
echo $! >> "$RUN/pids"
./target/release/node --topology "$RUN/topology.json" --id entry-1 \
    --mean-delay-ms 30 --observe-log "$ENTRY_LOG" >"$RUN/entry-1.log" 2>&1 &
echo $! >> "$RUN/pids"
for id in mix-1 mix-2 mix-3 exit-1; do
  ./target/release/node --topology "$RUN/topology.json" --id "$id" \
      --mean-delay-ms 30 >"$RUN/$id.log" 2>&1 &
  echo $! >> "$RUN/pids"
done
sleep 1

echo "==> IDLE phase (cover traffic only, ${SECS}s)"
: > "$ENTRY_LOG"
./target/release/cover-gen --topology "$RUN/topology.json" --mean-ms "$COVER_MEAN_MS" --secs "$SECS"
cp "$ENTRY_LOG" "$IDLE"

echo "==> ACTIVE phase (cover + real requests, ${SECS}s)"
: > "$ENTRY_LOG"
./target/release/cover-gen --topology "$RUN/topology.json" --mean-ms "$COVER_MEAN_MS" --secs "$SECS" &
COVER=$!
END=$((SECONDS+SECS))
while [ $SECONDS -lt $END ]; do
  ./target/release/client --topology "$RUN/topology.json" --mode mixnet --dest 127.0.0.1:9000 \
      --timeout-secs 5 >/dev/null 2>&1 || true
done
wait $COVER 2>/dev/null || true
cp "$ENTRY_LOG" "$ACTIVE"

echo "==> OBSERVER ANALYSIS"
./target/release/observer --idle "$IDLE" --active "$ACTIVE"
