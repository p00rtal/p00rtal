//! The LP's summary line, every LP_PERIOD (60 s at least): `lp: N open exits seen, M filled,
//! K skipped (reasons)`, so an LP is never silent for minutes (2026-12-08: a box LP logged
//! nothing for 1,060 s, and another one only an error, for hours). The boxes' `lp-alive` gate
//! (infra/private-testnet/boxgates.py) reads that the LP log has a line newer than 3 × LP_PERIOD.
//!
//! It reads only what the LP already holds: the order book, its live fills, and the reasons
//! `reserve` logged once (`Lp::noted`: `skip-<order>` per offer; `hpay`, `drain`, `lease` for
//! every offer). No RPC.

use alloy_primitives::{Address, B256, U256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

/// One exit offer of the book (direction 0).
pub struct Exit {
    pub id: B256,
    pub locker: Address,
    pub taker: Address,
    pub expiry: u64,
}

/// Notes that stop every reservation while they stand (removed from `noted` once cleared).
const BLOCKERS: [(&str, &str); 3] = [("hpay", "light client behind the zcash head (hPay)"), ("drain", "draining"), ("lease", "float key locked")];

pub struct Tally {
    every: Duration,
    last: Instant,
    /// Our live fill ids at the last line (None before it: the first line counts none filled).
    known: Option<BTreeSet<U256>>,
}

impl Tally {
    pub fn new(lp_period: u64) -> Self {
        Self { every: Duration::from_secs(lp_period.max(60)), last: Instant::now(), known: None }
    }

    pub fn due(&self) -> bool {
        self.last.elapsed() >= self.every
    }

    /// The line, and the clock restarted. `held`: offers we hold a live fill on; `fills`: our
    /// live fill ids; `period_wait`: LP_PERIOD since our last reservation hasn't passed.
    pub fn line(&mut self, now: u64, me: Address, exits: &[Exit], held: &BTreeSet<B256>, fills: &BTreeSet<U256>, noted: &BTreeMap<String, String>, period_wait: bool) -> String {
        self.last = Instant::now();
        let filled = self.known.as_ref().map_or(0, |k| fills.difference(k).count());
        self.known = Some(fills.clone());
        summarize(now, me, exits, held, filled, noted, period_wait)
    }
}

/// The reason text of a `skip offer 0x…: why (details)` note: `why` without its details.
fn skip_reason(shape: &str) -> String {
    let why = shape.split_once(": ").map_or(shape, |(_, w)| w);
    let why = why.split(" (").next().unwrap_or(why);
    let why = why.split(": ").next().unwrap_or(why);
    let why: String = why.split_whitespace().collect::<Vec<_>>().join(" ");
    why.chars().take(48).collect()
}

pub fn summarize(now: u64, me: Address, exits: &[Exit], held: &BTreeSet<B256>, filled: usize, noted: &BTreeMap<String, String>, period_wait: bool) -> String {
    let blocker = BLOCKERS.iter().find(|(k, _)| noted.contains_key(*k)).map(|(_, r)| r.to_string());
    let mut seen = 0;
    let mut holding = 0;
    let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
    for e in exits.iter().filter(|e| e.expiry >= now) {
        seen += 1;
        if held.contains(&e.id) {
            holding += 1;
            continue;
        }
        let why = if e.locker == me {
            "our own offer".to_string()
        } else if e.taker != Address::ZERO && e.taker != me {
            "reserved for another taker".to_string()
        } else if let Some(b) = &blocker {
            b.clone()
        } else if let Some(n) = noted.get(&format!("skip-{}", e.id)) {
            skip_reason(n)
        } else if period_wait {
            "LP_PERIOD wait".to_string()
        } else {
            "not tried yet".to_string()
        };
        *reasons.entry(why).or_default() += 1;
    }
    let skipped: usize = reasons.values().sum();
    let list = if reasons.is_empty() { "none".to_string() } else { reasons.iter().map(|(r, n)| format!("{r}: {n}")).collect::<Vec<_>>().join(", ") };
    format!("lp: {seen} open exits seen, {filled} filled, {skipped} skipped ({list}); {holding} held")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exit(b: u8, locker: Address, taker: Address, expiry: u64) -> Exit {
        Exit { id: B256::repeat_byte(b), locker, taker, expiry }
    }

    #[test]
    fn the_summary_counts_and_says_why() {
        let me = Address::repeat_byte(0xee);
        let other = Address::repeat_byte(0x11);
        let exits = vec![
            exit(1, other, Address::ZERO, 1_000), // skipped: the reason reserve() noted
            exit(2, other, Address::ZERO, 1_000), // held
            exit(3, me, Address::ZERO, 1_000),    // our own
            exit(4, other, other, 1_000),         // another taker's
            exit(5, other, Address::ZERO, 10),    // expired: not seen
            exit(6, other, Address::ZERO, 1_000), // not tried yet
        ];
        let held = BTreeSet::from([B256::repeat_byte(2)]);
        let mut noted = BTreeMap::new();
        // As note_once stores it: digits stripped.
        noted.insert(format!("skip-{}", B256::repeat_byte(1)), "skip offer xb: nothing left to fill".to_string());
        let l = summarize(100, me, &exits, &held, 1, &noted, false);
        assert_eq!(l, "lp: 5 open exits seen, 1 filled, 4 skipped (not tried yet: 1, nothing left to fill: 1, our own offer: 1, reserved for another taker: 1); 1 held");
        // A blocker names every offer without a closer reason; LP_PERIOD otherwise.
        noted.insert("hpay".into(), "no reservations: …".into());
        assert!(summarize(100, me, &exits, &held, 0, &noted, false).contains("light client behind the zcash head (hPay): 2"));
        noted.remove("hpay");
        assert!(summarize(100, me, &exits, &held, 0, &noted, true).contains("LP_PERIOD wait: 1"));
        // An empty book still says so.
        assert_eq!(summarize(100, me, &[], &held, 0, &noted, false), "lp: 0 open exits seen, 0 filled, 0 skipped (none); 0 held");
    }

    #[test]
    fn skip_reasons_drop_their_details() {
        assert_eq!(skip_reason("skip offer xab: it expires within a minute"), "it expires within a minute");
        assert_eq!(skip_reason("skip offer xab: no receivers file x.json in RECEIVERS (/data/receivers) nor"), "no receivers file x.json in RECEIVERS");
        assert_eq!(skip_reason("skip offer xab:  tzat is BelowMin"), "tzat is BelowMin");
        assert_eq!(skip_reason("skip offer xab: TooLow (premium  bps)"), "TooLow");
    }

    #[test]
    fn the_first_line_counts_no_fill_and_later_ones_count_new_fills() {
        let mut t = Tally::new(0);
        assert!(!t.due(), "60 s at least");
        let me = Address::ZERO;
        let f1 = BTreeSet::from([U256::from(1)]);
        assert!(t.line(0, me, &[], &BTreeSet::new(), &f1, &BTreeMap::new(), false).contains(" 0 filled"));
        let f2 = BTreeSet::from([U256::from(1), U256::from(2), U256::from(3)]);
        assert!(t.line(0, me, &[], &BTreeSet::new(), &f2, &BTreeMap::new(), false).contains(" 2 filled"));
    }
}
