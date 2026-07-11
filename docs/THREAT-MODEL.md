# Threat model

This maps the design to four adversaries and states honestly which are actually
defeated **on a local testbed** versus which would need a real deployment. The
two modes defend very different things.

Legend: ✅ addressed · ⚠️ partially / mechanism-only · ❌ out of scope.

## (a) Local / ISP snooping (a passive eavesdropper on your access link)

*Goal:* read your traffic content and see which sites you visit.

| Mode | Result | Why |
|------|--------|-----|
| Fast | ✅ content, ✅ destination | The Noise tunnel encrypts everything client→exit; the ISP sees only UDP to the entry relay. |
| Mixnet | ✅ content, ✅ destination | Onion encryption hides content; the ISP sees only fixed-size packets to the entry. |

This is the easy case — **any** tunnel handles it. It is the *floor*, not the
selling point.

## (b) A single malicious provider / node (don't-trust-one-hop)

*Goal:* one node operator deanonymizes users by correlating who talks to whom.

| Mode | Result | Why |
|------|--------|-----|
| Fast | ⚠️ | 2 hops means the entry sees the client but not the destination, and the exit sees the destination but not the client — *unless* the two collude. Only one non-colluding hop separates them. |
| Mixnet | ✅ (structurally) | 5 hops, each learning only its immediate neighbours (verifiable in the node logs and the `each_hop_learns_only_its_neighbor` test). No single node sees both ends; several independent nodes must collude to bridge the path. |

This is handled by construction: the Sphinx header gives each hop only
`(previous, next)`. See `docs/ARCHITECTURE.md`.

## (c) Global passive adversary / traffic correlation (the hard one)

*Goal:* watch **all** links and correlate timing/volume to link sender↔receiver
even though content is encrypted.

| Mode | Result | Why |
|------|--------|-----|
| Fast | ❌ | No mixing: a packet in at the entry produces a packet out at the exit almost immediately, same size, same count. Trivial to correlate by timing. This is the price of low latency. |
| Mixnet | ⚠️ (mechanism demonstrated) | Two defences target exactly this: **(1) exponential (Poisson) mixing** at each hop decorrelates output timing from input timing, and **(2) constant-size packets + Poisson loop cover** hide *whether a client is even active*. The `observer` experiment shows a naive timing/size classifier cannot separate an idle client from an active one. |

**The honest limit:** on a five-node testbed with one client, the anonymity set
is one. Mixing and cover *demonstrate the mechanism* that defeats correlation at
scale, but real resistance needs a large, busy, independently-operated network.
See caveat #0 in `docs/SECURITY-CAVEATS.md`. Run `just observer-demo` to see the
classifier fail on the testbed; that is a statement about the *mechanism*, not a
claim of real-world unlinkability.

## (d) Endpoint / host deanonymization (leaks around the tunnel)

*Goal:* forget the network — deanonymize via traffic that escapes the tunnel, or
via the host itself.

| Vector | Result | Why |
|--------|--------|-----|
| Traffic leaking if the tunnel drops | ✅ (mechanism) | The **fail-closed kill switch** (`crates/killswitch`) enters default-deny *before* any traffic flows and **stays** default-deny if the tunnel drops — it never fails open. Verified by the `fail_closed_on_tunnel_drop` test. The `nftables` backend installs a real `policy drop` ruleset. |
| DNS leaking to your ISP's resolver | ⚠️ | In this design the **exit** resolves destinations, so lookups already traverse the tunnel and never touch the client's resolver. A production client would additionally bind a resolver inside the tunnel and block port 53 elsewhere — the natural slot for **`dnscrypt-proxy`** pointed at a resolver reachable only through the tunnel. |
| Browser fingerprint, cookies, WebRTC, app telemetry | ❌ | Entirely out of scope. The network layer cannot fix an application that identifies you. This is why real anonymity systems ship a hardened browser. |
| Compromised host / malware | ❌ | Out of scope. |

## Summary

| Adversary | Fast mode | Mixnet mode |
|-----------|-----------|-------------|
| (a) local/ISP snooping | ✅ | ✅ |
| (b) single-provider trust | ⚠️ (2 hops) | ✅ (5 hops) |
| (c) global correlation | ❌ | ⚠️ mechanism only (anonymity-set-of-one on a testbed) |
| (d) endpoint leaks | ✅ kill switch, ⚠️ DNS | ✅ kill switch, ⚠️ DNS; ❌ fingerprint |

The design deliberately offers **two modes** so the trade-off is visible and
measurable: fast mode buys low latency by giving up (c); mixnet mode spends
latency (see `docs/BENCHMARKS.md`) to target it.
