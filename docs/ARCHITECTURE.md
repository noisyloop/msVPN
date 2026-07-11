# Architecture

A clean-room, educational reimplementation of a Nym-style decentralized VPN /
mixnet, in Rust, running entirely on a local testbed.

## Workspace layout

```
crates/
├─ core/        # Sphinx-style packet format + crypto (no I/O). The heart.
├─ node/        # entry/mix/exit node runtime over UDP; testbed directory
├─ client/      # route selection, both modes, cover traffic, bench/observer
├─ tunnel/      # fast-mode 2-hop Noise (snow) tunnel
├─ killswitch/  # fail-closed Firewall trait: dryrun + nftables backends
└─ viz/         # ratatui TUI: live hop path, cover traffic, per-node state
testbed/        # launch scripts (up/down/e2e/bench/observer-demo)
docs/           # this file, THREAT-MODEL, SECURITY-CAVEATS, BENCHMARKS
```

Dependency direction (no cycles):

```
core ─┬─────────────► node ──► client ──► viz
      └──► tunnel ────┘          ▲
           killswitch ───────────┘
```

## The packet (crate `core`)

Every mixnet packet is a fixed-size **onion**: a Sphinx-style header plus a
layered payload.

```
Packet on the wire (client injection, 5-hop route):
┌───────────┬───────────────────────┬──────────┬─────────────────────────────┐
│ alpha(32) │ beta = enc routing(165)│ gamma(16)│ onion payload (1024 + 5·16)  │
└───────────┴───────────────────────┴──────────┴─────────────────────────────┘
  ephemeral   per-hop routing blocks   header MAC   nested ChaCha20-Poly1305
  group elt   (flag+addr+next-MAC)×5   (BLAKE2)      one layer per hop
```

### Header: the Sphinx blinding chain

The header carries **one** ephemeral group element `alpha`. At hop *i*:

1. The node computes the shared secret `s_i = alpha_i^{x_i}` (its private key).
2. It verifies the header MAC `gamma` over `beta` (keyed BLAKE2). Tamper → drop.
3. It decrypts one layer of `beta` with a ChaCha20 stream keyed from `s_i`,
   learning **only** `(flag, next_address, next_MAC)` and re-padding `beta` to a
   constant size using precomputed *filler*.
4. It blinds the element for the next hop: `alpha_{i+1} = alpha_i^{b_i}` where
   `b_i = H(alpha_i, s_i)`.

Because a single element is blinded per hop (rather than carrying a fresh
ephemeral key per hop), the header is unlinkable across hops. This is implemented
with real `curve25519-dalek` scalar/point arithmetic (see the module docs in
`crates/core/src/crypto.rs` for why we drop below the clamped `x25519` API).

### Payload

The payload is padded to a fixed size and wrapped in one ChaCha20-Poly1305 layer
per hop; each hop peels one. See caveat #1 in `docs/SECURITY-CAVEATS.md` — real
Sphinx uses a Lioness wide-block cipher instead, which we flag explicitly.

### Reply path (SURBs)

The client builds a **single-use reply block**: a pre-computed return header
addressed back to its own listener (reached via a literal-endpoint routing
address so the last return hop can find it), plus a reply key. The exit wraps the
response with the SURB; each return hop re-randomises the payload; the client
reverses the transforms and decrypts. See `build_surb` / `decode_reply`.

## Nodes (crate `node`)

One binary, three personalities selected by the topology `role`. All share the
same packet-processing core; only the exit's delivery step differs (it contacts
the real destination). Nodes speak UDP with a one-byte frame prefix so mixnet
packets and fast-mode datagrams share a socket.

**Privacy-preserving logging:** each node logs only its immediate predecessor
(UDP source) and successor (next routing address) — never the path — which you
can audit in the testbed logs.

**Mixing** (`mixstrategy`): each hop draws an independent exponential delay
before forwarding (a Loopix "exponential mix"), which both delays and reorders.
Mean delay is a launch parameter; `0` disables it (fast, deterministic).

## Client (crate `client`)

- **Route selection**: entry + up to 3 mixes + exit for the forward path; mixes
  + the client's own listener for the return path.
- **Mixnet mode**: build SURB → onion-wrap request → inject at entry → await and
  decode the reply.
- **Fast mode**: Noise_XX handshake with the exit through the entry relay, then
  an encrypted request/response (see crate `tunnel`).
- **Cover traffic**: Poisson-scheduled loop packets, byte-identical to real
  requests, that the exit drops. This is what makes the entry link look the same
  whether or not you're browsing.

## Fast mode (crate `tunnel`)

A 2-hop path `client → entry(blind relay) → exit(Noise server)`. The tunnel is
`Noise_XX_25519_ChaChaPoly_BLAKE2s` — the same primitives WireGuard uses — run
over UDP in userspace. No mixing, no cover: minimal latency, maximal metadata
exposure. This is the deliberate contrast to mixnet mode.

## Kill switch (crate `killswitch`)

A `Firewall` trait with a fail-closed contract: engage default-deny *before* any
traffic, and **stay** default-deny if the tunnel drops. The `dryrun` backend
models this in memory (default, unprivileged, CI-friendly); the `nftables`
backend emits a real `policy drop` ruleset.

## Visualizer (crate `viz`)

A self-contained ratatui TUI that spins up an in-process 5-node mixnet, drives
real + cover traffic, and renders the live hop path, per-node forward/delay
state, and a glyph-coded event log (● real, ○ cover, → forward, ◎ exit, ★ reply,
✕ drop). `--headless --secs N` prints a text snapshot for CI.

## Data flow, end to end (mixnet mode)

```
client ──[onion pkt]──► entry ──► mix ──► mix ──► mix ──► exit ──► destination
   ▲                     (each hop: verify MAC, peel one layer, delay, forward)   │
   │                                                                              │
   └──────────────[reply via SURB return path]◄────────────────────────────────┘
```
