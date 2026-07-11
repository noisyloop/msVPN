//! # mixnet-killswitch
//!
//! A fail-closed kill switch. When the tunnel is up, only traffic to the tunnel
//! endpoint(s) is allowed to egress; if the tunnel drops, the firewall stays in
//! **default-deny**, so no application traffic can leak onto the clearnet.
//!
//! The policy is abstracted behind the [`Firewall`] trait with two backends:
//! * [`DryRunFirewall`] — the default. Keeps the rules in memory and models
//!   egress decisions, so it runs unprivileged (e.g. in CI) and is unit-testable.
//! * [`NftablesFirewall`] — shells out to `nft` to install real Linux rules.
//!
//! Design note: "fail closed" means the *safe* state is deny. We engage the
//! deny policy first and only then punch holes for the tunnel — never the other
//! way around — so there is no window where traffic can escape.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::Mutex;

use thiserror::Error;
use tracing::{info, warn};

pub mod nftables;

pub use nftables::NftablesFirewall;

/// Errors from firewall operations.
#[derive(Debug, Error)]
pub enum FirewallError {
    /// A backend command failed.
    #[error("firewall backend error: {0}")]
    Backend(String),
}

/// Result alias.
pub type Result<T> = std::result::Result<T, FirewallError>;

/// A network egress policy backend.
pub trait Firewall: Send + Sync {
    /// Enter default-deny, allowing egress **only** to the given endpoints
    /// (the tunnel). Idempotent: re-engaging replaces the allow-list.
    fn engage(&self, allow: &[SocketAddr]) -> Result<()>;

    /// Remove the policy entirely (allow everything again). Called on a clean,
    /// user-initiated disconnect — never on an unexpected tunnel drop.
    fn disengage(&self) -> Result<()>;

    /// Whether the deny policy is currently engaged.
    fn is_engaged(&self) -> bool;

    /// Model whether a packet to `dst` would be allowed to egress right now.
    /// (Real backends defer to the kernel; the dry-run backend computes it.)
    fn would_allow(&self, dst: SocketAddr) -> bool;
}

/// The in-memory, unprivileged default backend.
#[derive(Default)]
pub struct DryRunFirewall {
    state: Mutex<Policy>,
}

#[derive(Default, Clone)]
struct Policy {
    engaged: bool,
    allow: Vec<SocketAddr>,
}

impl DryRunFirewall {
    /// Create a dry-run firewall in the "not engaged" (allow-all) state.
    pub fn new() -> Self {
        Self::default()
    }
}

impl Firewall for DryRunFirewall {
    fn engage(&self, allow: &[SocketAddr]) -> Result<()> {
        let mut p = self.state.lock().unwrap_or_else(|e| e.into_inner());
        p.engaged = true;
        p.allow = allow.to_vec();
        info!(?allow, "kill switch ENGAGED (default-deny; dry-run)");
        Ok(())
    }

    fn disengage(&self) -> Result<()> {
        let mut p = self.state.lock().unwrap_or_else(|e| e.into_inner());
        p.engaged = false;
        p.allow.clear();
        info!("kill switch disengaged (allow-all; dry-run)");
        Ok(())
    }

    fn is_engaged(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).engaged
    }

    fn would_allow(&self, dst: SocketAddr) -> bool {
        let p = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !p.engaged {
            return true; // no policy: everything egresses
        }
        p.allow.contains(&dst)
    }
}

/// A kill switch that guards egress behind a [`Firewall`] and enforces the
/// fail-closed invariant.
pub struct KillSwitch<F: Firewall> {
    firewall: F,
    tunnel_endpoints: Mutex<Vec<SocketAddr>>,
}

impl<F: Firewall> KillSwitch<F> {
    /// Wrap a firewall backend.
    pub fn new(firewall: F) -> Self {
        Self {
            firewall,
            tunnel_endpoints: Mutex::new(Vec::new()),
        }
    }

    /// Protect the connection: engage default-deny allowing only the tunnel
    /// endpoints. Call this *before* sending any application traffic.
    pub fn protect(&self, tunnel_endpoints: &[SocketAddr]) -> Result<()> {
        {
            let mut e = self
                .tunnel_endpoints
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *e = tunnel_endpoints.to_vec();
        }
        self.firewall.engage(tunnel_endpoints)
    }

    /// Signal that the tunnel dropped unexpectedly. This is the critical path:
    /// we do NOT disengage — the firewall stays default-deny so nothing leaks.
    pub fn on_tunnel_down(&self) {
        warn!("tunnel down — kill switch holding default-deny (fail closed)");
        // Deliberately no disengage(). Optionally re-assert the policy.
        if !self.firewall.is_engaged() {
            let endpoints = self
                .tunnel_endpoints
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let _ = self.firewall.engage(&endpoints);
        }
    }

    /// A clean, user-initiated disconnect: it is now safe to allow traffic.
    pub fn disconnect(&self) -> Result<()> {
        self.firewall.disengage()
    }

    /// Whether a packet to `dst` is permitted to egress right now.
    pub fn egress_allowed(&self, dst: SocketAddr) -> bool {
        self.firewall.would_allow(dst)
    }

    /// Borrow the underlying firewall (e.g. to inspect state in tests).
    pub fn firewall(&self) -> &F {
        &self.firewall
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn fail_closed_on_tunnel_drop() {
        let ks = KillSwitch::new(DryRunFirewall::new());
        let tunnel = addr("10.0.0.1:51820");
        let leak = addr("93.184.216.34:443"); // some clearnet host

        // Before protection, everything egresses.
        assert!(ks.egress_allowed(leak));

        // Protect: only the tunnel endpoint is allowed.
        ks.protect(&[tunnel]).unwrap();
        assert!(ks.egress_allowed(tunnel));
        assert!(!ks.egress_allowed(leak));

        // Tunnel drops: we must STILL block the leak (fail closed).
        ks.on_tunnel_down();
        assert!(!ks.egress_allowed(leak));
        assert!(ks.firewall().is_engaged());
    }

    #[test]
    fn clean_disconnect_allows_again() {
        let ks = KillSwitch::new(DryRunFirewall::new());
        ks.protect(&[addr("10.0.0.1:51820")]).unwrap();
        assert!(!ks.egress_allowed(addr("1.2.3.4:80")));
        ks.disconnect().unwrap();
        assert!(ks.egress_allowed(addr("1.2.3.4:80")));
    }
}
