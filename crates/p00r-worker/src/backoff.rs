// The LP role that uses this runs only in the wallet builds (`zwallet`).
#![cfg_attr(not(feature = "zwallet"), allow(dead_code))]
//! Retry backoff for a request that keeps failing the same way.
//!
//! The LP tries one reservation per round, walking its offers in order. A reservation that
//! reverts every time (local-fast run 20261123-190452: a premium offer's remainder whose gross
//! exceeded what was left, `BadAmount`, 156 rounds in a row) used to be retried first in every
//! round, so the offers after it waited behind it. Now a failed `(offer, amount)` waits
//! `base`, then twice that, up to `max`, while the other offers go first. A different amount for
//! the same offer (its liquidity changed) is a new request and is tried at once.

use std::collections::BTreeMap;

pub struct Backoff<K> {
    base: u64,
    max: u64,
    /// key -> (failures in a row, not before this time)
    failed: BTreeMap<K, (u32, u64)>,
}

impl<K: Ord> Backoff<K> {
    pub fn new(base: u64, max: u64) -> Self {
        Self { base: base.max(1), max: max.max(base.max(1)), failed: BTreeMap::new() }
    }

    /// May `k` be tried at `now`?
    pub fn ready(&self, k: &K, now: u64) -> bool {
        self.failed.get(k).is_none_or(|(_, until)| now >= *until)
    }

    /// `k` failed at `now`: the seconds it now waits.
    pub fn failed(&mut self, k: K, now: u64) -> u64 {
        let e = self.failed.entry(k).or_insert((0, 0));
        e.0 = e.0.saturating_add(1);
        let wait = self.base.saturating_mul(1u64 << (e.0 - 1).min(16)).min(self.max);
        e.1 = now.saturating_add(wait);
        wait
    }

    /// `k` went through: forget it.
    pub fn succeeded(&mut self, k: &K) {
        self.failed.remove(k);
    }

    /// Drops the keys `keep` rejects (closed or filled offers), so the map stays small.
    pub fn retain(&mut self, mut keep: impl FnMut(&K) -> bool) {
        self.failed.retain(|k, _| keep(k));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failing_request_waits_longer_each_time_up_to_the_cap() {
        let mut b = Backoff::new(5, 60);
        assert!(b.ready(&"a", 0));
        assert_eq!(b.failed("a", 100), 5);
        assert!(!b.ready(&"a", 104));
        assert!(b.ready(&"a", 105));
        assert_eq!(b.failed("a", 105), 10);
        assert_eq!(b.failed("a", 115), 20);
        assert_eq!(b.failed("a", 135), 40);
        assert_eq!(b.failed("a", 175), 60, "capped");
        for i in 0..100 {
            assert_eq!(b.failed("a", 1_000 + i), 60, "never overflows");
        }
        // another request is not held back by it
        assert!(b.ready(&"b", 1_000));
        b.succeeded(&"a");
        assert!(b.ready(&"a", 1_000), "a success forgets the failures");
        assert_eq!(b.failed("a", 2_000), 5, "and the next failure starts over");
        b.retain(|k| *k != "a");
        assert!(b.ready(&"a", 2_000));
    }
}
