//! The `nftables` firewall backend: installs real Linux egress rules via `nft`.
//!
//! This backend is documented and available but NOT the default — the workspace
//! ships [`crate::DryRunFirewall`] so everything (including CI) runs unprivileged.
//! Installing real rules needs `CAP_NET_ADMIN` (root).
//!
//! The generated ruleset creates a dedicated `inet mixnet_killswitch` table with
//! an `output` chain whose policy is `drop`, plus accept rules for loopback and
//! for each tunnel endpoint. Because the chain policy itself is `drop`, the
//! failure mode is closed: if rule installation is interrupted, nothing egresses.

use std::net::SocketAddr;
use std::process::Command;
use std::sync::Mutex;

use tracing::info;

use crate::{Firewall, FirewallError, Result};

/// nftables-backed firewall. Set `dry_run` to print the ruleset instead of
/// applying it (useful to inspect what would be installed).
pub struct NftablesFirewall {
    dry_run: bool,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    engaged: bool,
    allow: Vec<SocketAddr>,
}

impl NftablesFirewall {
    /// Create an nftables backend. `dry_run = true` only prints the ruleset.
    pub fn new(dry_run: bool) -> Self {
        Self {
            dry_run,
            state: Mutex::new(State::default()),
        }
    }

    /// The table name we own and can flush without touching other rules.
    const TABLE: &'static str = "mixnet_killswitch";

    /// Render the ruleset that `engage` would apply.
    pub fn render_ruleset(&self, allow: &[SocketAddr]) -> String {
        let mut s = String::new();
        s.push_str(&format!("add table inet {}\n", Self::TABLE));
        s.push_str(&format!("flush table inet {}\n", Self::TABLE));
        s.push_str(&format!(
            "add chain inet {} output {{ type filter hook output priority 0; policy drop; }}\n",
            Self::TABLE
        ));
        // Always allow loopback so local services and the tunnel process work.
        s.push_str(&format!(
            "add rule inet {} output oifname \"lo\" accept\n",
            Self::TABLE
        ));
        // Allow established/related so replies to permitted flows return.
        s.push_str(&format!(
            "add rule inet {} output ct state established,related accept\n",
            Self::TABLE
        ));
        // Punch a hole for each tunnel endpoint.
        for ep in allow {
            let proto = "udp"; // the fast-mode tunnel is UDP (WireGuard/Noise)
            s.push_str(&format!(
                "add rule inet {} output ip daddr {} {} dport {} accept\n",
                Self::TABLE,
                ep.ip(),
                proto,
                ep.port()
            ));
        }
        s
    }

    fn apply(&self, ruleset: &str) -> Result<()> {
        if self.dry_run {
            info!("nftables dry-run ruleset:\n{ruleset}");
            return Ok(());
        }
        // Feed the ruleset to `nft -f -`.
        use std::io::Write;
        let mut child = Command::new("nft")
            .arg("-f")
            .arg("-")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| FirewallError::Backend(format!("spawning nft: {e}")))?;
        if let Some(stdin) = child.stdin.as_mut() {
            stdin
                .write_all(ruleset.as_bytes())
                .map_err(|e| FirewallError::Backend(format!("writing nft rules: {e}")))?;
        }
        let status = child
            .wait()
            .map_err(|e| FirewallError::Backend(format!("waiting for nft: {e}")))?;
        if !status.success() {
            return Err(FirewallError::Backend(format!("nft exited with {status}")));
        }
        Ok(())
    }
}

impl Firewall for NftablesFirewall {
    fn engage(&self, allow: &[SocketAddr]) -> Result<()> {
        let ruleset = self.render_ruleset(allow);
        self.apply(&ruleset)?;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.engaged = true;
        st.allow = allow.to_vec();
        Ok(())
    }

    fn disengage(&self) -> Result<()> {
        let ruleset = format!("delete table inet {}\n", Self::TABLE);
        self.apply(&ruleset)?;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.engaged = false;
        st.allow.clear();
        Ok(())
    }

    fn is_engaged(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).engaged
    }

    fn would_allow(&self, dst: SocketAddr) -> bool {
        // Mirrors the kernel policy we install, so tests can reason about it
        // without root.
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !st.engaged {
            return true;
        }
        dst.ip().is_loopback() || st.allow.contains(&dst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ruleset_is_default_deny_with_holes() {
        let fw = NftablesFirewall::new(true);
        let rules = fw.render_ruleset(&["10.0.0.1:51820".parse().unwrap()]);
        assert!(rules.contains("policy drop"));
        assert!(rules.contains("udp dport 51820 accept"));
        assert!(rules.contains("oifname \"lo\" accept"));
    }
}
