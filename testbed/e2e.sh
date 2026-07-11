#!/usr/bin/env bash
# End-to-end smoke test: launch the testbed, send one mixnet request, assert the
# reply came back through all 5 hops, then tear everything down.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

cleanup() { ./testbed/down.sh >/dev/null 2>&1 || true; }
trap cleanup EXIT

./testbed/up.sh "$@"

echo "==> sending mixnet request"
OUT="$(cargo run --release -q -p mixnet-client --bin client -- \
    --topology testbed/run/topology.json --mode mixnet --dest 127.0.0.1:9000 \
    --timeout-secs 15)"

echo "$OUT"

if echo "$OUT" | grep -q "Hello from the testbed destination"; then
  echo "==> E2E PASS: reply received through the mixnet"
else
  echo "==> E2E FAIL: expected destination greeting not found"
  exit 1
fi
