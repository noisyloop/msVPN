#!/usr/bin/env bash
# Tear down the local mixnet testbed started by testbed/up.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN_DIR="$ROOT/testbed/run"

if [[ -f "$RUN_DIR/pids" ]]; then
  while read -r pid; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      echo "killed pid $pid"
    fi
  done < "$RUN_DIR/pids"
  rm -f "$RUN_DIR/pids"
else
  echo "no pids file; nothing to tear down"
fi
