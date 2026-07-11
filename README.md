# Educational Mixnet dVPN (clean-room, Rust)

> **This is not a real anonymity tool.** It is a clean-room, educational
> reimplementation of a Nym-style decentralized VPN / mixnet, built for learning
> and as a portfolio piece. The anonymity set is a five-node laptop testbed; the
> cryptographic primitives are simplified in specific, documented ways; there is
> no real credential or directory system. **Do not use it to protect anyone.**
> For real anonymity use [Nym](https://nymtech.net), [Tor](https://torproject.org),
> or a production Loopix system. See [`docs/SECURITY-CAVEATS.md`](docs/SECURITY-CAVEATS.md).

_Educational reimplementation inspired by NymVPN (GPL-3.0). Not affiliated with
Nym Technologies._ No code is copied from `nymtech/nym-vpn-client` or the `nym`
monorepo; everything is reimplemented from public papers (Sphinx — Danezis &
Goldberg 2009; Loopix — Piotrowska et al. 2017; the Nym whitepaper).

## What it is

A Rust workspace implementing a mixnet dVPN with **two routing modes**, so the
latency ↔ metadata-protection trade-off is visible and measurable:

- **Mixnet mode** — a 5-hop, onion-encrypted, Sphinx-style route with per-hop
  Poisson mixing (delay + reorder) and Poisson cover traffic. Protects *metadata
  / traffic patterns*, not just content.
- **Fast mode** — a 2-hop encrypted Noise tunnel (low latency, no mixing) for
  contrast.

Plus a **fail-closed kill switch** and a **ratatui hop-path visualizer** so the
whole thing is legible and demoable.

```
             mixnet mode (metadata protection, ~500ms)
 client ──► entry ──► mix ──► mix ──► mix ──► exit ──► destination
   ▲  onion pkt   each hop: verify MAC · peel 1 layer · Poisson delay · forward │
   └──────────────── reply via single-use reply block (SURB) ◄─────────────────┘

             fast mode (low latency, ~2ms, no mixing)
 client ══► entry (blind relay) ══► exit (Noise tunnel) ══► destination
```

## 30-second quickstart

Requires a stable Rust toolchain. [`just`](https://github.com/casey/just) is
optional (a `Makefile` mirrors every recipe).

```bash
# 1. Run the whole test suite (proves the crypto + round-trips).
just test          # or: cargo test --workspace

# 2. Bring up a local 5-node mixnet + a destination server.
just testbed-up    # or: ./testbed/up.sh

# 3. Send a real HTTP GET through all 5 onion hops and get the reply back.
just demo-mixnet
#   ...or the 2-hop fast tunnel for contrast:
just demo-fast

# 4. Tear it down.
just testbed-down
```

One-shot end-to-end smoke test (up → request → assert → down):

```bash
just e2e           # or: ./testbed/e2e.sh
```

## See it

Live TUI visualizer (spins up its own in-process mixnet and drives traffic):

```bash
cargo run -p mixnet-viz --bin viz          # interactive; press q to quit
cargo run -p mixnet-viz --bin viz -- --headless --secs 6   # text snapshot
```

```
mixnet visualizer — headless snapshot after 6s

path:
  [entry-1 entry]  ─→  [mix-1 mix]  ─→  [mix-2 mix]  ─→  [mix-3 mix]  ─→  [exit-1 exit]

node          fwd  deliver    reply     drop  lastDelay
entry-1        33        0        0        0       81ms
mix-1          39        0        0        0        6ms
mix-2          39        0        0        0       68ms
mix-3          39        0        0        0       26ms
exit-1          0        7        7        0        0ms

totals: real_sent=7  cover_sent=26  replies_received=7
(● real  ○ cover  → forward  ◎ exit  ★ reply  ✕ drop)
```

The interactive TUI shows the same data live: the 5-hop path with the active hop
highlighted, per-node forward/delay state, and a glyph-coded event log
distinguishing real (●) from cover (○) packets.

## Measure it

```bash
just bench            # median latency: fast (~2ms) vs mixnet (~500ms)
just observer-demo    # a passive observer that CANNOT tell idle from active
```

See [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) for captured numbers.

## How it works

| Crate | Responsibility |
|-------|----------------|
| `core` | Sphinx-style packet: blinding-chain header, constant-size filler, onion payload, SURBs, replay cache. Pure library. |
| `node` | entry/mix/exit runtime over UDP; Poisson mixing; the testbed directory; fast-mode relay/server. |
| `client` | route selection, both modes, cover traffic, bench + observer tools. |
| `tunnel` | fast-mode 2-hop `Noise_XX` tunnel (`snow`). |
| `killswitch` | fail-closed `Firewall` trait: `dryrun` (default) + `nftables` backends. |
| `viz` | ratatui TUI of the live hop path and cover traffic. |

Read [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full design and
[`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) for what each mode does and does
**not** defend against.

## Honesty first

Every place a primitive is simplified relative to the real design is flagged in
the source with a `// SIMPLIFICATION:` comment and collected, with the real
primitive and a paper reference, in
[`docs/SECURITY-CAVEATS.md`](docs/SECURITY-CAVEATS.md). Highlights:

- The Sphinx **blinding chain is real** (single ephemeral element, blinded per
  hop, constant-size header). ✅
- The onion **payload uses nested AEAD**, not Sphinx's Lioness wide-block cipher,
  so it expands/shrinks per hop and leaks remaining hop count. ⚠️
- **SURB replies** are end-to-end AEAD + per-hop stream re-randomisation, not the
  authenticated wide-block transform. ⚠️
- Node keys, the directory, and route selection are all **testbed-grade**. ⚠️
- The kill switch defaults to a **dry-run** backend so CI runs unprivileged; a
  real `nftables` backend is included. ✅ (mechanism)

## Papers

- George Danezis and Ian Goldberg. *Sphinx: A Compact and Provably Secure Mix
  Format.* IEEE S&P, 2009. <https://cypherpunks.ca/~iang/pubs/Sphinx_Oakland09.pdf>
- Ania Piotrowska et al. *The Loopix Anonymity System.* USENIX Security, 2017.
  <https://arxiv.org/abs/1703.00536>
- Nym. *Nym: A next-generation privacy platform (whitepaper).*
  <https://nymtech.net/nym-whitepaper.pdf>
- Jason Donenfeld. *WireGuard: Next Generation Kernel Network Tunnel.* NDSS, 2017.
  <https://www.wireguard.com/papers/wireguard.pdf>

## License

GPL-3.0-or-later. See [`LICENSE`](LICENSE).

## Quality bar

`cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and
`cargo test --workspace` are all clean; library crates contain no
`unwrap()`/`expect()` outside tests and return `Result`. CI
([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs build + clippy +
fmt + tests on the `dryrun` firewall backend.
