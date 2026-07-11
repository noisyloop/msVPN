# Benchmarks

Measured on the local loopback testbed (5 nodes + destination + client, all on
`127.0.0.1`). Reproduce with `just bench` and `just observer-demo`. Absolute
numbers depend on the machine; the **ratio** is the point.

## Latency: fast vs mixnet

`testbed/bench.sh 80 15` (mixing at 80 ms mean per-hop delay, 15 iterations):

| Mode | Hops | Mixing | Median (ms) | Mean (ms) | p90 (ms) |
|------|------|--------|-------------|-----------|----------|
| Fast | 2 | none | 2.11 | 2.18 | 2.54 |
| Mixnet | 5 | Poisson delay + reorder | 487.62 | 536.13 | 839.43 |

_Measured over 15 iterations on a local loopback testbed with `--mean-delay-ms 80`._

**Reading it:** fast mode is ~2 ms — essentially raw loopback plus a Noise
handshake. Mixnet mode is ~230× slower, and almost all of that is *deliberate*:
each of the ~6 hops on the round trip holds the packet for an exponential delay
(here mean 80 ms), because that per-hop delay is exactly what decorrelates timing
for the global-adversary defence. **Latency is the price of metadata protection**,
and this table makes the price explicit. Lowering `--mean-delay-ms` trades
anonymity for speed on a continuum.

## Traffic analysis: does cover traffic defeat a naive observer?

`just observer-demo` captures a packet trace at the entry node in two phases —
**idle** (Poisson loop cover only) and **active** (cover + real requests) — then
runs the `observer` classifier. Representative run:

```
idle  :  151 pkts over   5.9s  →   25.6 pkts/s | mean gap  39.3ms | sizes [1320]
active:  178 pkts over   6.0s  →   29.6 pkts/s | mean gap  34.0ms | sizes [1320]

Naive rate classifier: relative rate difference = 15.5%
Constant-size property holds across traces: true

VERDICT: the classifier CANNOT reliably separate idle from active.
```

**Reading it:** every packet on the entry link is the same size (1320 bytes on
the wire, regardless of payload), and the Poisson loop cover keeps the link busy
even when the client is idle, so a classifier keyed on packet rate and size sees
two nearly identical distributions (15.5 % apart, below a naive 20 % threshold).

**Honesty check:** this defeats a *naive* classifier on a *testbed*. It is a
demonstration of the mechanism (constant size + Poisson cover), not a claim of
real-world unlinkability — the anonymity set here is a single client. A
determined global adversary with statistical tests and a real (non-uniform) cover
model is a different fight; see `docs/THREAT-MODEL.md` (c).

## Kill switch

Not a latency benchmark but a correctness one: the `fail_closed_on_tunnel_drop`
unit test asserts that after the tunnel drops, egress to a clearnet host is still
denied (zero packets escape) — the firewall never fails open. Run with
`cargo test -p mixnet-killswitch`.
