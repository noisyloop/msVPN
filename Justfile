# Clean-room educational mixnet dVPN — task runner.
# `just` (https://github.com/casey/just). A Makefile mirror is provided too.

# List available recipes.
default:
    @just --list

# Build the whole workspace.
build:
    cargo build --workspace

# Run all tests.
test:
    cargo test --workspace

# Lint + format check (the CI quality bar).
lint:
    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings

# Format the code.
fmt:
    cargo fmt --all

# Bring up the local 5-node testbed (+ destination server).
testbed-up *ARGS:
    ./testbed/up.sh {{ARGS}}

# Bring up the testbed with mixing enabled (Loopix-style delays).
testbed-up-mixing:
    ./testbed/up.sh --mean-delay-ms 80 --cover-mean-ms 500

# Tear the testbed down.
testbed-down:
    ./testbed/down.sh

# Send one request through the mixnet (requires a running testbed).
demo-mixnet:
    cargo run --release -q -p mixnet-client --bin client -- \
        --topology testbed/run/topology.json --mode mixnet --dest 127.0.0.1:9000

# End-to-end smoke test: up -> request -> down.
e2e:
    ./testbed/e2e.sh

# Send one request through the 2-hop fast tunnel (requires a running testbed).
demo-fast:
    cargo run --release -q -p mixnet-client --bin client -- \
        --topology testbed/run/topology.json --mode fast --dest 127.0.0.1:9000

# Latency benchmark: fast vs mixnet (brings its own testbed up/down).
bench:
    ./testbed/bench.sh

# Passive-observer experiment: idle vs active with cover traffic.
observer-demo:
    ./testbed/observer-demo.sh

# Live TUI visualizer of the 5-hop path + cover traffic (requires a testbed).
viz:
    cargo run --release -q -p mixnet-viz --bin viz -- \
        --topology testbed/run/topology.json
