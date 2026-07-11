//! # mixnet-client
//!
//! Builds routes, wraps packets, and runs the two routing modes:
//! * [`mixnet`] — the 5-hop onion-routed mode (Phase 2/3).
//! * fast mode — a 2-hop tunnel (Phase 3, see the `mixnet-tunnel` crate).
//!
//! Clean-room, educational.

#![forbid(unsafe_code)]

pub mod mixnet;
pub mod route_select;

pub use mixnet::{MixnetClient, MixnetRequestOptions};
