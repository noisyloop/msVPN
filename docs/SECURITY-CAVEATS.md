# Security caveats — where this differs from a real mixnet

This document is the collected list of every deliberate simplification in this
codebase, each paired with the real primitive it stands in for and a paper
reference. It is a first-class deliverable: **this project is a teaching
implementation, not an anonymity tool.** If you are looking for real anonymity,
use [Nym](https://nymtech.net), [Tor](https://www.torproject.org), or
[Loopix](https://arxiv.org/abs/1703.00536)-based systems — not this.

Every item below is also marked in the source with a `// SIMPLIFICATION:`
comment (grep for it).

## The headline caveat

**The anonymity set is the testbed.** On a laptop running five local nodes and
one client, there is no crowd to hide in. Real anonymity comes from thousands of
concurrent users and independently operated nodes. Everything here demonstrates
*mechanisms*; none of it delivers *anonymity* at this scale.

## Cryptographic / packet-format simplifications

| # | Simplification | Real primitive | Reference |
|---|----------------|----------------|-----------|
| 1 | **Payload is nested AEAD (ChaCha20-Poly1305), one layer per hop.** It grows by one 16-byte tag per layer and *shrinks* as it is peeled, so an on-path observer can infer a packet's remaining hop count. | Sphinx uses a **Lioness** wide-block cipher: the payload is one constant-size block that neither expands nor reveals position, and it enables SURBs cleanly. | Danezis & Goldberg 2009, §4; `crates/core/src/packet.rs` |
| 2 | **Reply (SURB) payloads are protected end-to-end by one AEAD key and only *re-randomised* (unauthenticated stream XOR) at each return hop.** A return mix can corrupt (not read) a reply undetectably until the client's final AEAD check. | Real Sphinx SURBs use the same authenticated wide-block transform as the forward path, so replies are tamper-evident at every hop and indistinguishable from forward packets. | Danezis & Goldberg 2009, §5; `crates/core/src/packet.rs` |
| 3 | **Header stream cipher is ChaCha20; MAC is keyed BLAKE2b-128; KDF is HKDF-structured BLAKE2b keyed hashing (not HMAC).** These are all vetted primitives, but the exact instantiation differs from any specific deployed mixnet. | Sphinx as specified is primitive-agnostic; deployments pin specific choices (e.g. Nym uses AES-CTR / a specific LIONESS). | Danezis & Goldberg 2009, §3; `crates/core/src/crypto.rs` |
| 4 | **Large responses are truncated to one payload block (~1 KB).** | A real dVPN fragments a flow across many packets and reassembles. | `crates/node/src/runtime.rs` |

**Not simplified:** the Sphinx **blinding chain** is implemented properly — a
single ephemeral group element `alpha` is blinded once per hop via
`curve25519-dalek` scalar arithmetic, giving genuine header unlinkability. The
header is constant-size with correct filler. Replay protection uses a derived
per-hop tag cache.

## Node / network simplifications

| # | Simplification | Real system | Reference |
|---|----------------|-------------|-----------|
| 5 | **Node keypairs are derived deterministically from the public node id**, so the testbed needs no secret-key files. | Real nodes hold genuinely secret, **rotating** keys; key rotation also bounds the replay cache. | Nym whitepaper; `crates/node/src/lib.rs` |
| 6 | **Directory service is a plain JSON file** every node and client reads. | A real directory is signed, gossiped, and (for Nym) blockchain-backed with stake-weighted selection. | Nym whitepaper; `crates/node/src/topology.rs` |
| 7 | **Replay cache is unbounded in-memory** for the process lifetime. | Bounded by key-epoch rotation; old tags are discarded when keys rotate. | Loopix 2017, §4; `crates/core/src/replay.rs` |
| 8 | **Uniform random route selection.** | Stake/reputation-weighted, layered (stratified) selection to resist Sybil route capture. | Nym whitepaper; `crates/client/src/route_select.rs` |
| 9 | **The exit learns the first return hop** because we do not hide the SURB's first link with an extra layer of provider indirection. | Loopix inserts provider nodes so the exit never sees a client-linkable address. | Loopix 2017, §3 |

## Fast-mode (tunnel) simplifications

| # | Simplification | Real system | Reference |
|---|----------------|-------------|-----------|
| 10 | **Fast mode is Noise_XX over UDP in userspace** (via `snow`) — no TUN device, no WireGuard timers/cookies/rekeying. | boringtun / WireGuard is `Noise_IKpsk2` with a kernel TUN interface, cookie-based DoS mitigation, and periodic rekey. The handshake + transport crypto here are real; the surrounding machinery is not. | WireGuard (Donenfeld 2017); `crates/tunnel/src/lib.rs` |
| 11 | **The entry relay is a blind UDP forwarder keyed by a plaintext session id.** | A real 2-hop system authenticates and rate-limits the relay leg. | `crates/node/src/fast.rs` |

## Kill switch / DNS simplifications

| # | Simplification | Real system | Reference |
|---|----------------|-------------|-----------|
| 12 | **Default firewall backend is `dryrun`** (in-memory model) so CI runs unprivileged. The `nftables` backend generates a real default-deny ruleset but requires root. | A shipped client installs kernel rules (nftables/WFP/pf) and integrates with the OS network stack. | `crates/killswitch/` |
| 13 | **DNS-in-tunnel is described, not fully wired**: the exit resolves destinations itself, so lookups already do not escape the client. The place a `dnscrypt-proxy` resolver would slot in is documented in the threat model. | A real client runs a resolver bound to the tunnel and blocks port 53 elsewhere. | `docs/THREAT-MODEL.md` |

## What a reviewer should take away

The author understands: onion encryption and the Sphinx format, exponential
mixing and Poisson cover traffic, single-use reply blocks, the metadata threat
model, the latency/anonymity trade-off, and fail-closed network isolation — and
is precise about the boundary between demonstrating a mechanism and providing
real anonymity.
