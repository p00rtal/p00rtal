//! The house LP's entry keeper (private testnet only; DECISIONS 2026-12-08, "entry keeper"):
//! one entry order (direction 1) kept open with at least `floor` test zZEC available, so a
//! visitor's bridge back always finds an order to reserve from.
//!
//! Why: before it, nothing on the private testnet opened an entry order on purpose. The house
//! users open exits (direction 0) of 0.001 to 0.01 tzZEC, one every 10 min each; the web app's
//! bridge back reserves from any open order with room, so a 0.008 bridge back needed an exit of
//! 0.008 or more (22% of them) still unreserved and open for 10 more minutes. The LP role
//! never reserves an entry order (`Lp::reserve` skips every direction but 0), so an order
//! opened here is for visitors only.
//!
//! The rule, every `check` seconds: an order of ours *serves* when it is not cancelled, stays
//! open for `RENEW_S` more (the tab needs 600 s of it, app.js `entryOrders`), and has at least
//! `floor` available. None serves: open a fresh order of `size` (at most once per `SETTLE_S`, the
//! time the book takes to show it). One serves: cancel the others with stock left (their
//! unreserved zZEC comes back to us at once; a live fill on them carries on), so the stock tied
//! up stays one order. The LP's zZEC pays it; ZEC comes back to the LP's own key (Lane P
//! receivers from ZCASH_KEY_FILE), the float its exit fills spend.
//!
//! Numbers (env, `plan`): `ENTRY_KEEP_ZAT` the order's size (0: off; box C 0.1 tzZEC),
//! `ENTRY_KEEP_FLOOR_ZAT` the floor (default 0.04 = K 4 x the largest bridge back 0.01),
//! `ENTRY_KEEP_MIN_FILL` (default 0.001, the house exits' smallest), `ENTRY_KEEP_TTL` (default
//! 6 h), `ENTRY_KEEP_CHECK_S` (default 60). Pure: the LP round reads the chain and sends.

use alloy_primitives::B256;
use anyhow::{Result, ensure};

/// The chains the keeper may run on: Base Sepolia (the private testnet's EVM side) and the
/// local anvil chains (the rehearsal's id and anvil's default). Every other chain is refused.
pub const CHAINS: [u64; 3] = [84_532, 1_882_206_322, 31_337];
/// An order that ends within this many seconds no longer serves: the tab skips an order that
/// ends within 600 s (app.js `entryOrders`), so the next one is opened 5 minutes before that.
pub const RENEW_S: u64 = 900;
/// After an open, the keeper waits this long for the order to show in its book before it opens
/// another (one Base block is 2 s; the LP's log scan is one round behind at most).
pub const SETTLE_S: u64 = 120;
/// The largest bridge back the guided flow takes (a guided bridge out brings 0.01, the house
/// exits' largest, app.js BACK_ORDER.max), and K, how many of them the floor holds.
pub const MAX_BACK_ZAT: u64 = 1_000_000;
pub const K: u64 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    /// The size of each order opened (tzat).
    pub size: u64,
    /// An order serves while it has at least this much available.
    pub floor: u64,
    /// Each order's minimum fill.
    pub min_fill: u64,
    /// Each order's lifetime (s).
    pub ttl: u64,
    /// Seconds between checks.
    pub check: u64,
}

/// The keeper's plan from its settings, or None when `size` is 0 (off). Refused on every chain
/// but `CHAINS`, and on any Zcash network but the private one or regtest (`private_zcash`): the
/// keeper gives test zZEC away for test ZEC, never anything of value.
pub fn plan(size: u64, floor: u64, min_fill: u64, ttl: u64, check: u64, chain: u64, private_zcash: bool) -> Result<Option<Plan>> {
    if size == 0 {
        return Ok(None);
    }
    ensure!(
        CHAINS.contains(&chain) && private_zcash,
        "ENTRY_KEEP_ZAT is for the private testnet only (EVM chain 84532 or a local anvil, Zcash p00rpriv or regtest); chain {chain} refused: unset it"
    );
    ensure!(floor > 0 && floor < size, "ENTRY_KEEP_FLOOR_ZAT {floor} must be above 0 and below ENTRY_KEEP_ZAT {size}");
    ensure!(min_fill > 0 && min_fill <= floor, "ENTRY_KEEP_MIN_FILL {min_fill} must be above 0 and at most the floor {floor}");
    // `open` checks that 256 fills of minFill cover the order.
    ensure!(min_fill.saturating_mul(256) >= size, "ENTRY_KEEP_ZAT {size} is more than 256 fills of ENTRY_KEEP_MIN_FILL {min_fill}");
    ensure!(ttl > 2 * RENEW_S, "ENTRY_KEEP_TTL {ttl} s must be above {} s", 2 * RENEW_S);
    ensure!(check > 0 && check <= 600, "ENTRY_KEEP_CHECK_S {check} must be 1 to 600");
    Ok(Some(Plan { size, floor, min_fill, ttl, check }))
}

/// One of our entry orders as the chain shows it (getOrder).
#[derive(Clone, Copy, Debug)]
pub struct Seen {
    pub id: B256,
    pub expiry: u64,
    pub cancelled: bool,
    pub available: u64,
}

impl Seen {
    pub fn serves(&self, plan: &Plan, now: u64) -> bool {
        !self.cancelled && self.expiry > now + RENEW_S && self.available >= plan.floor
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Decision {
    /// Open a fresh order of `plan.size`.
    pub open: bool,
    /// Our orders to cancel (stock left, no longer serving, while another serves).
    pub cancel: Vec<B256>,
    /// The order that serves (the most available), if any.
    pub best: Option<B256>,
}

/// What to do now, from our entry orders (`seen`) and when we last opened one.
pub fn decide(plan: &Plan, seen: &[Seen], now: u64, last_open: Option<u64>) -> Decision {
    let best = seen.iter().filter(|o| o.serves(plan, now)).max_by_key(|o| (o.available, o.expiry)).map(|o| o.id);
    match best {
        Some(b) => Decision {
            open: false,
            cancel: seen.iter().filter(|o| o.id != b && !o.cancelled && o.available > 0 && !o.serves(plan, now)).map(|o| o.id).collect(),
            best,
        },
        None => Decision { open: last_open.is_none_or(|t| now >= t + SETTLE_S), cancel: vec![], best: None },
    }
}

pub fn tz(v: u64) -> String {
    format!("{}.{:08}", v / 100_000_000, v % 100_000_000).trim_end_matches('0').trim_end_matches('.').to_string()
}

/// The stock line the keeper logs every 10 minutes and after each change.
pub fn stock_line(plan: &Plan, seen: &[Seen], now: u64, wallet: u64) -> String {
    let live: Vec<&Seen> = seen.iter().filter(|o| !o.cancelled && o.expiry > now).collect();
    let offered: u64 = live.iter().map(|o| o.available).sum();
    let best = seen.iter().filter(|o| o.serves(plan, now)).max_by_key(|o| (o.available, o.expiry));
    let head = match best {
        Some(o) => format!("entry order {} holds {} tzZEC (floor {}, ends in {} min)", &o.id.to_string()[..10], tz(o.available), tz(plan.floor), (o.expiry - now) / 60),
        None => format!("no entry order of ours has the floor of {} tzZEC open", tz(plan.floor)),
    };
    format!(
        "entry keeper: {head}; {} open of ours, {} tzZEC on offer; wallet {} tzZEC (one more order takes {})",
        live.len(),
        tz(offered),
        tz(wallet),
        tz(plan.size)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p() -> Plan {
        plan(10_000_000, 4_000_000, 100_000, 21_600, 60, 84_532, true).unwrap().unwrap()
    }

    fn o(n: u8, expiry: u64, cancelled: bool, available: u64) -> Seen {
        Seen { id: B256::repeat_byte(n), expiry, cancelled, available }
    }

    #[test]
    fn private_testnet_only() {
        assert_eq!(plan(0, 0, 0, 0, 0, 8453, false).unwrap(), None, "off unless set, on any chain");
        for chain in [1u64, 10, 8453, 42161, 11_155_111] {
            let e = plan(10_000_000, 4_000_000, 100_000, 21_600, 60, chain, true).unwrap_err().to_string();
            assert!(e.contains("private testnet only") && e.contains(&format!("chain {chain} refused")), "{e}");
        }
        // The public Zcash testnet (or mainnet) is refused on an allowed EVM chain too.
        assert!(plan(10_000_000, 4_000_000, 100_000, 21_600, 60, 84_532, false).is_err());
        for chain in CHAINS {
            assert!(plan(10_000_000, 4_000_000, 100_000, 21_600, 60, chain, true).unwrap().is_some());
        }
    }

    #[test]
    fn the_settings_are_checked() {
        let e = |s, f, m, t, c| plan(s, f, m, t, c, 84_532, true).unwrap_err().to_string();
        assert!(e(4_000_000, 4_000_000, 100_000, 21_600, 60).contains("below ENTRY_KEEP_ZAT"));
        assert!(e(10_000_000, 4_000_000, 5_000_000, 21_600, 60).contains("at most the floor"));
        assert!(e(100_000_000, 4_000_000, 100_000, 21_600, 60).contains("256 fills"));
        assert!(e(10_000_000, 4_000_000, 100_000, 1_800, 60).contains("above 1800 s"));
        assert!(e(10_000_000, 4_000_000, 100_000, 21_600, 0).contains("1 to 600"));
        // The defaults: K x the largest bridge back.
        assert_eq!(K * MAX_BACK_ZAT, 4_000_000);
    }

    #[test]
    fn opens_when_nothing_serves_once_per_settle() {
        let pl = p();
        let now = 100_000;
        // No order at all: open.
        assert_eq!(decide(&pl, &[], now, None), Decision { open: true, cancel: vec![], best: None });
        // Just opened one that the book does not show yet: wait SETTLE_S.
        assert!(!decide(&pl, &[], now, Some(now - 30)).open);
        assert!(decide(&pl, &[], now, Some(now - SETTLE_S)).open);
        // Below the floor (the founder's 2026-12-08 order: 0.00907702 left): open; keep the
        // remnant for smaller amounts until the new one shows.
        let rem = o(1, now + 3_000, false, 907_702);
        assert_eq!(decide(&pl, &[rem], now, None), Decision { open: true, cancel: vec![], best: None });
        // Ends within RENEW_S: open the next.
        assert!(decide(&pl, &[o(2, now + RENEW_S, false, 9_000_000)], now, None).open);
        // Cancelled: open.
        assert!(decide(&pl, &[o(3, now + 9_000, true, 9_000_000)], now, None).open);
    }

    #[test]
    fn one_serving_order_and_the_rest_cancelled() {
        let pl = p();
        let now = 100_000;
        let full = o(1, now + 20_000, false, 10_000_000);
        let at_floor = o(2, now + 20_000, false, 4_000_000);
        let rem = o(3, now + 3_000, false, 907_702);
        let ending = o(4, now + 600, false, 9_000_000);
        let done = o(5, now + 3_000, true, 0);
        let empty = o(6, now + 3_000, false, 0);
        let d = decide(&pl, &[at_floor, rem, full, ending, done, empty], now, None);
        assert!(!d.open);
        assert_eq!(d.best, Some(full.id), "the most available serves");
        assert_eq!(d.cancel, vec![rem.id, ending.id], "remnants with stock go back; the other serving one stays; done and empty ones are left");
        // The floor itself serves.
        assert_eq!(decide(&pl, &[at_floor], now, None).best, Some(at_floor.id));
    }

    #[test]
    fn the_stock_line() {
        let pl = p();
        let now = 100_000;
        let full = o(1, now + 21_600, false, 10_000_000);
        let rem = o(3, now + 3_000, false, 907_702);
        assert_eq!(
            stock_line(&pl, &[full, rem], now, 52_000_000),
            format!("entry keeper: entry order {} holds 0.1 tzZEC (floor 0.04, ends in 360 min); 2 open of ours, 0.10907702 tzZEC on offer; wallet 0.52 tzZEC (one more order takes 0.1)", &full.id.to_string()[..10])
        );
        assert!(stock_line(&pl, &[rem], now, 0).starts_with("entry keeper: no entry order of ours has the floor of 0.04 tzZEC open; 1 open of ours, 0.00907702 tzZEC"));
    }
}
