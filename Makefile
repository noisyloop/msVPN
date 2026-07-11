# Makefile mirror of the Justfile, for environments without `just`.
.PHONY: build test lint fmt testbed-up testbed-up-mixing testbed-down demo-mixnet e2e

build:
	cargo build --workspace

test:
	cargo test --workspace

lint:
	cargo fmt --all --check
	cargo clippy --workspace --all-targets -- -D warnings

fmt:
	cargo fmt --all

testbed-up:
	./testbed/up.sh

testbed-up-mixing:
	./testbed/up.sh --mean-delay-ms 80 --cover-mean-ms 500

testbed-down:
	./testbed/down.sh

demo-mixnet:
	cargo run --release -q -p mixnet-client --bin client -- \
		--topology testbed/run/topology.json --mode mixnet --dest 127.0.0.1:9000

e2e:
	./testbed/e2e.sh

demo-fast:
	cargo run --release -q -p mixnet-client --bin client -- \
		--topology testbed/run/topology.json --mode fast --dest 127.0.0.1:9000

bench:
	./testbed/bench.sh

observer-demo:
	./testbed/observer-demo.sh

viz:
	cargo run --release -q -p mixnet-viz --bin viz -- \
		--topology testbed/run/topology.json
