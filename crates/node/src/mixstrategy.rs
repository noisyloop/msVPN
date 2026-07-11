//! Mixing strategy: per-packet delay and (Phase 3) cover traffic parameters.
//!
//! Loopix (Piotrowska et al., 2017) models each mix as an "exponential mix": a
//! packet is held for an independent delay drawn from an exponential
//! distribution, so the order and timing of outgoing packets is decorrelated
//! from the incoming stream. Cover ("loop") traffic on a Poisson schedule then
//! hides whether a client is active at all.
//!
//! In Phase 2 the mean delay defaults to zero (pure forwarding) so the HTTP
//! round-trip is fast and deterministic; Phase 3 turns mixing on.

use std::sync::Mutex;
use std::time::Duration;

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

/// Parameters controlling a node's mixing behaviour.
#[derive(Clone)]
pub struct MixConfig {
    /// Mean of the per-hop exponential delay, in milliseconds. `0.0` disables
    /// delaying (packets are forwarded immediately).
    pub mean_delay_ms: f64,
    /// Mean gap between this node's own cover (loop) packets, in milliseconds.
    /// `0.0` disables cover traffic. (Used in Phase 3.)
    pub cover_mean_ms: f64,
    shared_rng: std::sync::Arc<Mutex<StdRng>>,
}

impl MixConfig {
    /// A config with the given mean delay and cover interval.
    pub fn new(mean_delay_ms: f64, cover_mean_ms: f64) -> Self {
        Self {
            mean_delay_ms,
            cover_mean_ms,
            shared_rng: std::sync::Arc::new(Mutex::new(StdRng::from_entropy())),
        }
    }

    /// A no-mixing config (Phase 2 default): forward immediately, no cover.
    pub fn immediate() -> Self {
        Self::new(0.0, 0.0)
    }

    /// Sample an exponential delay with mean [`Self::mean_delay_ms`]. Returns
    /// zero when delaying is disabled.
    pub fn sample_delay(&self) -> Duration {
        if self.mean_delay_ms <= 0.0 {
            return Duration::ZERO;
        }
        let ms = sample_exponential(&self.shared_rng, self.mean_delay_ms);
        Duration::from_secs_f64(ms / 1000.0)
    }

    /// Sample the gap until this node's next cover packet.
    pub fn sample_cover_gap(&self) -> Option<Duration> {
        if self.cover_mean_ms <= 0.0 {
            return None;
        }
        let ms = sample_exponential(&self.shared_rng, self.cover_mean_ms);
        Some(Duration::from_secs_f64(ms / 1000.0))
    }
}

/// Inverse-CDF sampling of an exponential distribution with the given mean:
/// `X = -mean * ln(1 - U)`, `U ~ Uniform[0,1)`.
fn sample_exponential(rng: &Mutex<StdRng>, mean: f64) -> f64 {
    let u: f64 = {
        let mut r = rng.lock().unwrap_or_else(|e| e.into_inner());
        r.gen_range(0.0..1.0)
    };
    -mean * (1.0 - u).ln()
}
