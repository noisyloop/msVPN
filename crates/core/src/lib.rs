//! # mixnet-core
//!
//! Clean-room, **educational** reimplementation of a Sphinx-style onion packet
//! format and the crypto core of a Nym-style mixnet dVPN. Pure library, no I/O.
//!
//! This crate is a teaching artifact reconstructed from public papers — it is
//! **not** a real anonymity system. See `docs/SECURITY-CAVEATS.md` and the
//! `// SIMPLIFICATION:` comments throughout for every place a primitive is
//! simplified relative to the real design.
//!
//! References:
//! * Danezis & Goldberg, *Sphinx: A Compact and Provably Secure Mix Format*, 2009.
//! * Piotrowska et al., *The Loopix Anonymity System*, 2017.
//! * The Nym whitepaper.
//!
//! Clean-room notice: none of this code is copied from `nymtech/nym-vpn-client`
//! or the `nym` monorepo; it is reimplemented from the concepts in those papers.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod crypto;
pub mod error;
pub mod header;
pub mod packet;
pub mod replay;
pub mod route;

pub use error::{CoreError, Result};
pub use packet::{build_surb, decode_reply, Packet, Processed, Surb};
pub use route::{Hop, Route, RoutingAddress};

use crypto::GroupElementBytes;

/// Maximum number of hops in a route. Mixnet mode always uses exactly this many.
pub const MAX_HOPS: usize = 5;

/// Length of a compact routing address carried inside the header.
pub const ADDR_LEN: usize = 16;

/// Length of the per-hop routing MAC embedded in `beta`.
pub const MAC_LEN: usize = 16;

/// Length of the header integrity MAC (`gamma`).
pub const GAMMA_LEN: usize = 16;

/// Length of the routing flag byte.
pub const FLAG_LEN: usize = 1;

/// Size of one hop's routing block inside `beta`: flag + address + next MAC.
pub const PER_HOP: usize = FLAG_LEN + ADDR_LEN + MAC_LEN;

/// Total size of the encrypted routing info `beta` (constant regardless of the
/// actual route length — this is what gives header-length unlinkability).
pub const BETA_LEN: usize = MAX_HOPS * PER_HOP;

/// Fixed size of the (padded) plaintext payload block before onion-wrapping.
pub const PAYLOAD_BODY_LEN: usize = 1024;

/// AEAD tag length added per payload layer.
pub const TAG_LEN: usize = 16;

/// Size of the onion payload as injected by the client (before any hop peels a
/// layer), for a full [`MAX_HOPS`]-hop route.
pub const PAYLOAD_ONION_LEN: usize = PAYLOAD_BODY_LEN + MAX_HOPS * TAG_LEN;

/// The canonical fixed packet length at injection for a full-length mixnet
/// route. Every packet is padded to this size so length leaks nothing about the
/// payload. (The payload then shrinks by one [`TAG_LEN`] per hop — see the
/// simplification note in [`packet`].)
pub const PACKET_LEN: usize = 32 + BETA_LEN + GAMMA_LEN + PAYLOAD_ONION_LEN;

/// A convenient re-export for building routes from raw public keys.
pub fn hop_from_public(pk: GroupElementBytes) -> Hop {
    Hop::new(pk)
}
