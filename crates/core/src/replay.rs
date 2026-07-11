//! Replay protection: each node caches the tags it has seen and drops repeats.
//!
//! In a real mixnet the cache is bounded by rotating the node's key epoch (so
//! the seen-set can be discarded when keys rotate — see the Nym whitepaper).
//! Here we keep an in-memory set for the lifetime of the process.

use std::collections::HashSet;

/// A bounded-in-spirit set of seen replay tags.
#[derive(Default)]
pub struct ReplayCache {
    seen: HashSet<[u8; 16]>,
}

impl ReplayCache {
    /// Create an empty cache.
    pub fn new() -> Self {
        Self {
            seen: HashSet::new(),
        }
    }

    /// Record a tag. Returns `true` if it was new, `false` if it is a replay.
    pub fn check_and_insert(&mut self, tag: [u8; 16]) -> bool {
        self.seen.insert(tag)
    }

    /// Number of tags currently remembered.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Whether the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_replays() {
        let mut c = ReplayCache::new();
        let tag = [9u8; 16];
        assert!(c.check_and_insert(tag)); // first time: new
        assert!(!c.check_and_insert(tag)); // second time: replay
        assert_eq!(c.len(), 1);
    }
}
