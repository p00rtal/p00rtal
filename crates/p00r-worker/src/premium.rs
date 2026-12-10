// The LP role that uses these runs only in the wallet builds (`zwallet`).
#![cfg_attr(not(feature = "zwallet"), allow(dead_code))]
//! Order premiums (escrow v0.05+, `contracts/README.md` "Premiums and speed tiers"; the v0.10
//! premium-cap split).
//!
//! **Two caps (escrow v0.10).** Cap A, `rewardPremiumCapBps` (default 5%): only the premium up
//! to A is shared with the protocol and counted for fill points, and it bounds the front spread.
//! Cap B, `maxPremiumBps` (default 25% on test chains): the most an order may set at all. Above A
//! the LP keeps 100% of the premium. Before v0.10 there was one cap (A = B = `maxPremiumBps`).
//!
//! - **Users** open with `openWithPremium(order, bps)` (`ORDER_PREMIUM_BPS` in the `user` role,
//!   or the `open` one-shot). The app warns at 1% (`WARN_BPS`) and needs an explicit
//!   confirmation at 3% (`CONFIRM_BPS`; `--yes` or `PREMIUM_CONFIRM=1`, or typing `yes` at a
//!   terminal). Above the wallet's default ceiling it needs a **manual override**
//!   (`--override` or `PREMIUM_OVERRIDE=1`); above Cap B it refuses. The default ceiling is
//!   **market-aware**: `min(B, max(D, market + 0.5%))`, where D is the static wallet default
//!   (`WALLET_DEFAULT_BPS`, 5%) and `market` the premium the live LP quotes ask for the amount
//!   ([`market_bps`], quotes from `LP_QUOTES`). `ORDER_PREMIUM_BPS=market` opens at that default.
//!   Every quote shows the protocol's share (`premiumShareBps`, 15% by default, of the premium up
//!   to A) next to the LP's part.
//! - **LPs** fill premium orders by policy: `LP_MIN_PREMIUM_BPS` (skip orders paying less;
//!   default 0), `LP_MAX_EXPOSURE` (zat; the most ZEC they have in live fills at once; default
//!   unlimited) and `LP_ABOVE_REWARD_CAP` (default 0: skip orders priced above Cap A,
//!   `AboveRewardCap`; 1: fill them up to Cap B), on top of `LP_MAX_FILL` and the escrow's
//!   `fillCap`. With `LP_QUOTES` set, the LP publishes its quote there every round ([`LpQuote`]).
//!
//! The arithmetic mirrors `P00rtalEscrowBase._payout` (without the optional exit discount):
//! `premium = amount × bps / 10⁴` and `share = (amount × min(bps, A) / 10⁴) × shareBps / 10⁴`,
//! each step rounded down.

use alloy_primitives::U256;

pub const WARN_BPS: u16 = 100;
pub const CONFIRM_BPS: u16 = 300;
/// D: the wallet's static default ceiling (`WALLET_DEFAULT_BPS` overrides it).
pub const WALLET_DEFAULT_BPS: u16 = 500;
/// The market-aware default offers the market premium plus this much (`LAUNCH-PLAN` §6.5).
pub const MARKET_MARGIN_BPS: u16 = 50;
/// LP quotes older than this (seconds) are ignored (`QUOTE_MAX_AGE` overrides it).
pub const QUOTE_MAX_AGE: u64 = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Ok,
    /// ≥ 1%: shown with a warning.
    Warn,
    /// ≥ 3%: needs an explicit confirmation.
    Confirm,
    /// Above the wallet's (market-aware) default ceiling: needs a manual override.
    Override,
    /// Above Cap B, the escrow's `maxPremiumBps`: the escrow would revert (`BadPremium`).
    Refuse,
}

/// The warning level of `bps` for a wallet whose default ceiling is `default_bps`, on an escrow
/// whose Cap B is `max_bps`.
pub fn level(bps: u16, default_bps: u16, max_bps: u16) -> Level {
    match bps {
        b if b > max_bps => Level::Refuse,
        b if b > default_bps => Level::Override,
        b if b >= CONFIRM_BPS => Level::Confirm,
        b if b >= WARN_BPS => Level::Warn,
        _ => Level::Ok,
    }
}

/// One fill's premium split.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quote {
    pub amount: u128,
    pub bps: u16,
    pub premium: u128,
    pub to_lp: u128,
    pub share: u128,
    pub protocol_fee: u128,
    /// What the fill takes from the offer (`amount + premium` when the locker pays).
    pub gross: u128,
    /// The filler side's payout (`toHolder` before intent fees and fronts).
    pub payout: u128,
}

/// One fill's split at `bps`, with the protocol share taken on the premium up to Cap A
/// (`reward_cap_bps`; pass `u16::MAX` for a pre-v0.10 escrow, where the whole premium is shared).
pub fn quote(amount: u128, bps: u16, share_bps: u16, fee_bps: u16, locker_pays: bool, reward_cap_bps: u16) -> Quote {
    let premium = amount * bps as u128 / 10_000;
    let share = (amount * bps.min(reward_cap_bps) as u128 / 10_000) * share_bps as u128 / 10_000;
    let to_lp = premium - share;
    let protocol_fee = amount * fee_bps as u128 / 10_000;
    let (gross, payout) = if locker_pays { (amount + premium, amount - protocol_fee + to_lp) } else { (amount, amount - protocol_fee - premium) };
    Quote { amount, bps, premium, to_lp, share, protocol_fee, gross, payout }
}

pub fn zec(z: u128) -> String {
    crate::tzzec(z.min(u64::MAX as u128) as u64)
}

/// A one-line description for the user: the premium, the LP's part and the protocol's share.
pub fn describe(q: &Quote, share_bps: u16) -> String {
    format!(
        "premium {}.{:02}% on {} ZEC = {} ZEC: {} to the LP, {} protocol share ({}.{:02}% of the premium up to Cap A); protocol fee {} ZEC",
        q.bps / 100,
        q.bps % 100,
        zec(q.amount),
        zec(q.premium),
        zec(q.to_lp),
        zec(q.share),
        share_bps / 100,
        share_bps % 100,
        zec(q.protocol_fee)
    )
}

/// The user-side gate for opening with `bps`: Ok(note to print) or Err(why not). `default_bps`
/// is the wallet's (market-aware) default ceiling, `max_bps` Cap B. A manual override
/// (`overridden`) also counts as the 3% confirmation.
pub fn gate(bps: u16, default_bps: u16, max_bps: u16, confirmed: bool, overridden: bool) -> Result<Option<String>, String> {
    let pct = |b: u16| format!("{}.{:02}%", b / 100, b % 100);
    match level(bps, default_bps, max_bps) {
        Level::Ok => Ok(None),
        Level::Warn => Ok(Some(format!("WARNING premium {} is at least 1% above 1:1", pct(bps)))),
        Level::Confirm if confirmed || overridden => Ok(Some(format!("WARNING premium {} is at least 3% above 1:1 (confirmed)", pct(bps)))),
        Level::Confirm => Err(format!("premium {} is at least 3%: confirm it (--yes or PREMIUM_CONFIRM=1)", pct(bps))),
        Level::Override if overridden => Ok(Some(format!("WARNING premium {} is above the wallet default {}: manual override", pct(bps), pct(default_bps)))),
        Level::Override => Err(format!("premium {} is above the wallet default {}: it needs a manual override (--override or PREMIUM_OVERRIDE=1)", pct(bps), pct(default_bps))),
        Level::Refuse => Err(format!("premium {bps} bps is above the escrow's maxPremiumBps (Cap B) {max_bps}")),
    }
}

/// The static wallet default D (`WALLET_DEFAULT_BPS`, default 5%).
pub fn wallet_default() -> anyhow::Result<u16> {
    Ok(crate::env("WALLET_DEFAULT_BPS", &WALLET_DEFAULT_BPS.to_string()).parse()?)
}

/// The market-aware default ceiling: the market premium + 0.5%, at least D, at most Cap B.
/// With no market reading it is D (capped at B).
pub fn market_default(market: Option<u16>, d: u16, max_bps: u16) -> u16 {
    market.map_or(d, |m| d.max(m.saturating_add(MARKET_MARGIN_BPS))).min(max_bps)
}

// ------------------------------------------------------------------ LP quotes

/// An LP's live quote, published as `<LP_QUOTES>/<lp>.json`: it fills direction-0 orders paying
/// `min_bps..=max_bps`, up to `zat` ZEC now; `at` is the unix time it was written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LpQuote {
    pub lp: String,
    pub min_bps: u16,
    pub max_bps: u16,
    pub zat: u128,
    pub at: u64,
}

impl LpQuote {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({"lp": self.lp, "min_bps": self.min_bps, "max_bps": self.max_bps, "zat": self.zat.to_string(), "at": self.at})
    }

    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        let zat = match &v["zat"] {
            serde_json::Value::String(s) => s.parse().ok()?,
            n => n.as_u64()? as u128,
        };
        Some(Self {
            lp: v["lp"].as_str()?.to_string(),
            min_bps: u16::try_from(v["min_bps"].as_u64()?).ok()?,
            max_bps: u16::try_from(v["max_bps"].as_u64()?).ok()?,
            zat,
            at: v["at"].as_u64()?,
        })
    }

    /// Write atomically (tmp + rename) into `dir`.
    pub fn publish(&self, dir: &std::path::Path) -> anyhow::Result<()> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join(format!("{}.json", self.lp.to_lowercase()));
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, self.to_json().to_string())?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }
}

/// Every well-formed quote in `dir` (none if it doesn't exist).
pub fn read_quotes(dir: &std::path::Path) -> Vec<LpQuote> {
    let Ok(rd) = std::fs::read_dir(dir) else { return vec![] };
    rd.filter_map(|e| {
        let p = e.ok()?.path();
        if p.extension()? != "json" {
            return None;
        }
        LpQuote::from_json(&serde_json::from_str(&std::fs::read_to_string(p).ok()?).ok()?)
    })
    .collect()
}

/// The market premium for an exit of `amount`: among the quotes at most `max_age` old (with
/// liquidity, and `min_bps <= max_bps`), cheapest first, the `min_bps` at which the cumulative
/// quoted ZEC covers `amount`; if all of it doesn't, the dearest one's (the marginal LP).
/// Returns `(bps, fresh quotes used)`, or None with no fresh quote.
pub fn market_bps(quotes: &[LpQuote], amount: u128, now: u64, max_age: u64) -> Option<(u16, usize)> {
    let mut live: Vec<&LpQuote> = quotes.iter().filter(|q| q.zat > 0 && q.min_bps <= q.max_bps && q.at <= now + 5 && now.saturating_sub(q.at) <= max_age).collect();
    live.sort_by_key(|q| q.min_bps);
    let mut have = 0u128;
    for (i, q) in live.iter().enumerate() {
        have = have.saturating_add(q.zat);
        if have >= amount {
            return Some((q.min_bps, i + 1));
        }
    }
    live.last().map(|q| (q.min_bps, live.len()))
}

/// An LP's premium policy.
#[derive(Clone, Copy, Debug)]
pub struct LpPolicy {
    pub min_bps: u16,
    /// zat in live fills at once (u128::MAX = unlimited).
    pub max_exposure: u128,
    /// `LP_ABOVE_REWARD_CAP=1`: fill orders priced above Cap A (up to Cap B).
    pub above_reward_cap: bool,
    /// Cap A of the escrow (`rewardPremiumCapBps`; u16::MAX until read).
    pub reward_cap_bps: u16,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Skip {
    PremiumTooLow,
    /// The order's premium is above Cap A and `LP_ABOVE_REWARD_CAP` is off.
    AboveRewardCap,
    ExposureFull,
    BelowMinFill,
}

impl LpPolicy {
    pub fn from_env() -> anyhow::Result<Self> {
        Ok(Self {
            min_bps: crate::env("LP_MIN_PREMIUM_BPS", "0").parse()?,
            max_exposure: match std::env::var("LP_MAX_EXPOSURE") {
                Ok(v) => v.parse()?,
                Err(_) => u128::MAX,
            },
            above_reward_cap: crate::env("LP_ABOVE_REWARD_CAP", "0") == "1",
            reward_cap_bps: u16::MAX,
        })
    }

    /// The largest premium we fill: Cap B with `LP_ABOVE_REWARD_CAP=1`, else Cap A.
    pub fn max_bps(&self, max_premium_bps: u16) -> u16 {
        if self.above_reward_cap { max_premium_bps } else { self.reward_cap_bps.min(max_premium_bps) }
    }

    /// The amount to reserve on an order paying `bps` (`locker_pays`: direction 0), with
    /// `available` left, `min_fill`, the largest amount whose gross fits (`reservable`), our
    /// per-fill cap and our live `exposure`.
    pub fn fill_amount(&self, bps: u16, locker_pays: bool, available: U256, min_fill: U256, reservable: U256, max_fill: U256, exposure: u128) -> Result<U256, Skip> {
        if bps < self.min_bps {
            return Err(Skip::PremiumTooLow);
        }
        if !self.above_reward_cap && bps > self.reward_cap_bps {
            return Err(Skip::AboveRewardCap);
        }
        let room = self.max_exposure.saturating_sub(exposure);
        if room == 0 {
            return Err(Skip::ExposureFull);
        }
        let cap = max_fill.min(U256::from(room));
        let largest = if locker_pays && bps > 0 { reservable.min(available) } else { available };
        if largest.is_zero() {
            return Err(Skip::BelowMinFill);
        }
        if largest < min_fill {
            // a remainder below minFill may only be taken whole
            return if largest <= cap { Ok(largest) } else { Err(Skip::ExposureFull) };
        }
        let amount = largest.min(cap);
        if amount < min_fill {
            return Err(Skip::BelowMinFill);
        }
        Ok(amount)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_warn_at_1_and_confirm_at_3() {
        // Pre-v0.10 shape: the default ceiling at Cap B (5%).
        assert_eq!(level(0, 500, 500), Level::Ok);
        assert_eq!(level(99, 500, 500), Level::Ok);
        assert_eq!(level(100, 500, 500), Level::Warn);
        assert_eq!(level(299, 500, 500), Level::Warn);
        assert_eq!(level(300, 500, 500), Level::Confirm);
        assert_eq!(level(500, 500, 500), Level::Confirm);
        assert_eq!(level(501, 500, 500), Level::Refuse);
        assert!(gate(50, 500, 500, false, false).unwrap().is_none());
        assert!(gate(150, 500, 500, false, false).unwrap().unwrap().contains("1%"));
        assert!(gate(300, 500, 500, false, false).is_err(), "3% needs a confirmation");
        assert!(gate(300, 500, 500, true, false).is_ok());
        assert!(gate(600, 500, 500, true, true).is_err(), "never above the cap");
    }

    #[test]
    fn above_the_wallet_default_needs_a_manual_override() {
        // v0.10: D = 5%, Cap B = 25%.
        assert_eq!(level(500, 500, 2500), Level::Confirm);
        assert_eq!(level(501, 500, 2500), Level::Override);
        assert_eq!(level(2500, 500, 2500), Level::Override);
        assert_eq!(level(2501, 500, 2500), Level::Refuse);
        let e = gate(1500, 500, 2500, true, false).unwrap_err();
        assert!(e.contains("needs a manual override"), "{e}");
        let ok = gate(1500, 500, 2500, false, true).unwrap().unwrap();
        assert!(ok.contains("manual override"), "{ok}");
        assert!(gate(2600, 500, 2500, true, true).unwrap_err().contains("Cap B"));
        // The override also stands for the 3% confirmation.
        assert!(gate(400, 500, 2500, false, true).is_ok());
    }

    #[test]
    fn market_aware_default() {
        assert_eq!(market_default(None, 500, 2500), 500, "no quotes: D");
        assert_eq!(market_default(Some(100), 500, 2500), 500, "a calm market never lowers D");
        assert_eq!(market_default(Some(800), 500, 2500), 850, "market + 0.5%");
        assert_eq!(market_default(Some(2490), 500, 2500), 2500, "at most Cap B");
        assert_eq!(market_default(Some(u16::MAX), 500, 2500), 2500, "no overflow");
        assert_eq!(market_default(None, 500, 300), 300, "D is capped at B too");
        // The market-aware default never needs an override.
        let d = market_default(Some(1200), 500, 2500);
        assert_ne!(level(d, d, 2500), Level::Override);
    }

    fn q(lp: &str, min_bps: u16, zat: u128, at: u64) -> LpQuote {
        LpQuote { lp: lp.into(), min_bps, max_bps: 2500, zat, at }
    }

    #[test]
    fn market_premium_from_lp_quotes() {
        let now = 1_000;
        let qs = vec![q("a", 800, 5_000_000, now - 2), q("b", 300, 2_000_000, now - 1), q("c", 1200, 50_000_000, now)];
        // cheapest first: b covers 2M, a + b 7M, then c
        assert_eq!(market_bps(&qs, 1_000_000, now, 30), Some((300, 1)));
        assert_eq!(market_bps(&qs, 2_000_000, now, 30), Some((300, 1)));
        assert_eq!(market_bps(&qs, 2_000_001, now, 30), Some((800, 2)));
        assert_eq!(market_bps(&qs, 10_000_000, now, 30), Some((1200, 3)));
        // more than all the quoted liquidity: the marginal (dearest) LP
        assert_eq!(market_bps(&qs, 1_000_000_000, now, 30), Some((1200, 3)));
        // stale, empty and inconsistent quotes don't count
        let stale = vec![q("a", 100, 5_000_000, now - 31), q("b", 200, 0, now), LpQuote { lp: "c".into(), min_bps: 900, max_bps: 100, zat: 1, at: now }];
        assert_eq!(market_bps(&stale, 1, now, 30), None);
        assert_eq!(market_bps(&[], 1, now, 30), None);
    }

    #[test]
    fn lp_quote_json_and_files() {
        let a = LpQuote { lp: "0xAbC".into(), min_bps: 800, max_bps: 2500, zat: 123_456_789_000_000_000_000u128, at: 42 };
        assert_eq!(LpQuote::from_json(&a.to_json()), Some(a.clone()));
        assert_eq!(LpQuote::from_json(&serde_json::json!({"lp": "x", "min_bps": 1, "max_bps": 2, "zat": 3, "at": 4})).map(|q| q.zat), Some(3));
        assert_eq!(LpQuote::from_json(&serde_json::json!({"lp": "x", "min_bps": 70000, "max_bps": 2, "zat": 3, "at": 4})), None);
        let dir = std::env::temp_dir().join(format!("p00r-quotes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(read_quotes(&dir).is_empty());
        a.publish(&dir).unwrap();
        let mut b = a.clone();
        b.lp = "0xdef".into();
        b.min_bps = 300;
        b.publish(&dir).unwrap();
        b.min_bps = 400; // republish replaces
        b.publish(&dir).unwrap();
        std::fs::write(dir.join("junk.json"), "not json").unwrap();
        let mut got = read_quotes(&dir);
        got.sort_by_key(|q| q.min_bps);
        assert_eq!(got.iter().map(|q| q.min_bps).collect::<Vec<_>>(), vec![400, 800]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn share_counts_the_premium_only_up_to_cap_a() {
        // 1 ZEC at 20%, Cap A 5%, share 15%: the share is 15% of the 5% part.
        let q = quote(100_000_000, 2000, 1500, 25, true, 500);
        assert_eq!(q.premium, 20_000_000);
        assert_eq!(q.share, 750_000);
        assert_eq!(q.to_lp, 20_000_000 - 750_000, "above A the LP keeps everything");
        assert_eq!(q.share, quote(100_000_000, 500, 1500, 25, true, 500).share, "same share as at A");
        // at or below A: unchanged from the single cap
        for bps in [0u16, 1, 250, 499, 500] {
            assert_eq!(quote(100_000_000, bps, 1500, 25, true, 500), quote(100_000_000, bps, 1500, 25, true, u16::MAX));
        }
        // the escrow's two floors: premiumFor(amount, min(bps, A)) first, then shareOf
        let q = quote(333, 2000, 1500, 0, true, 500);
        assert_eq!(q.share, (333 * 500 / 10_000) * 1500 / 10_000);
        // direction 1 at Cap B: the payout still covers premium + fee
        let q = quote(100_000_000, 2500, 1500, 25, false, 500);
        assert_eq!(q.payout, 100_000_000 - 250_000 - 25_000_000);
        // the split is exact for every bps up to Cap B
        for bps in (0u16..=2500).step_by(37) {
            let q = quote(987_654_321, bps, 1500, 25, true, 500);
            assert_eq!(q.premium, q.share + q.to_lp);
            assert!(q.share <= 987_654_321 * 500 / 10_000 * 1500 / 10_000);
        }
    }

    #[test]
    fn lp_skips_above_cap_a_unless_flagged() {
        let u = U256::from;
        let off = LpPolicy { min_bps: 0, max_exposure: u128::MAX, above_reward_cap: false, reward_cap_bps: 500 };
        assert_eq!(off.fill_amount(500, true, u(10_000_000), u(1_000_000), u(9_523_809), u(5_000_000), 0), Ok(u(5_000_000)));
        assert_eq!(off.fill_amount(501, true, u(10_000_000), u(1_000_000), u(9_523_355), u(5_000_000), 0), Err(Skip::AboveRewardCap));
        assert_eq!(off.max_bps(2500), 500);
        let on = LpPolicy { above_reward_cap: true, ..off };
        assert_eq!(on.fill_amount(2000, true, u(10_000_000), u(1_000_000), u(8_333_333), u(5_000_000), 0), Ok(u(5_000_000)));
        assert_eq!(on.max_bps(2500), 2500);
        // the min premium still applies first
        let picky = LpPolicy { min_bps: 800, ..on };
        assert_eq!(picky.fill_amount(700, true, u(10_000_000), u(1_000_000), u(9_000_000), u(5_000_000), 0), Err(Skip::PremiumTooLow));
        // a pre-v0.10 escrow (cap unknown): never AboveRewardCap
        let old = LpPolicy { reward_cap_bps: u16::MAX, ..off };
        assert!(old.fill_amount(1000, true, u(10_000_000), u(1_000_000), u(9_090_909), u(5_000_000), 0).is_ok());
    }

    #[test]
    fn quote_matches_the_escrow_split() {
        // the README's example: a 1% premium pays 15 bps to the protocol and 85 bps to the LP
        let q = quote(1_000_000_000, 100, 1500, 25, true, 500);
        assert_eq!(q.premium, 10_000_000);
        assert_eq!(q.share, 1_500_000);
        assert_eq!(q.to_lp, 8_500_000);
        assert_eq!(q.premium, q.share + q.to_lp, "nothing lost");
        assert_eq!(q.gross, 1_010_000_000);
        assert_eq!(q.payout, 1_000_000_000 - 2_500_000 + 8_500_000);
        // direction 1: the filler side pays, the locker (LP) gets its part
        let q = quote(1_000_000_000, 100, 1500, 25, false, 500);
        assert_eq!((q.gross, q.payout), (1_000_000_000, 1_000_000_000 - 2_500_000 - 10_000_000));
        // rounding down, both steps
        let q = quote(333, 333, 1500, 0, true, 500);
        assert_eq!((q.premium, q.share, q.to_lp), (11, 1, 10));
        assert!(describe(&quote(10_000_000, 150, 1500, 25, true, 500), 1500).contains("protocol share (15.00% of the premium up to Cap A)"));
    }

    #[test]
    fn lp_policy_min_premium_and_exposure() {
        let p = LpPolicy { min_bps: 50, max_exposure: 6_000_000, above_reward_cap: false, reward_cap_bps: 500 };
        let u = U256::from;
        assert_eq!(p.fill_amount(40, true, u(10_000_000), u(1_000_000), u(9_960_000), u(5_000_000), 0), Err(Skip::PremiumTooLow));
        // a locker-paid premium: the gross must fit, so the largest amount is `reservable`
        assert_eq!(p.fill_amount(100, true, u(4_000_000), u(1_000_000), u(3_960_396), u(5_000_000), 0), Ok(u(3_960_396)));
        // capped by the remaining exposure
        assert_eq!(p.fill_amount(100, true, u(10_000_000), u(1_000_000), u(9_900_990), u(5_000_000), 4_000_000), Ok(u(2_000_000)));
        assert_eq!(p.fill_amount(100, true, u(10_000_000), u(1_000_000), u(9_900_990), u(5_000_000), 6_000_000), Err(Skip::ExposureFull));
        // room below minFill: skip, unless it is the whole remainder
        assert_eq!(p.fill_amount(100, true, u(10_000_000), u(3_000_000), u(9_900_990), u(5_000_000), 4_000_000), Err(Skip::BelowMinFill));
        assert_eq!(p.fill_amount(100, true, u(800_000), u(3_000_000), u(792_079), u(5_000_000), 4_000_000), Ok(u(792_079)));
        // no premium: available is the limit
        let p0 = LpPolicy { min_bps: 0, max_exposure: u128::MAX, above_reward_cap: false, reward_cap_bps: 500 };
        assert_eq!(p0.fill_amount(0, true, u(7_000_000), u(1_000_000), u(7_000_000), u(5_000_000), 0), Ok(u(5_000_000)));
    }

    /// `P00rtalEscrowBase._gross` for a locker-paid premium.
    fn gross(a: u128, bps: u16) -> u128 {
        a + a * bps as u128 / 10_000
    }

    /// `P00rtalEscrowExt.reservable`: the largest amount whose gross fits in `avail`.
    fn reservable(avail: u128, bps: u16) -> u128 {
        let a = avail * 10_000 / (10_000 + bps as u128);
        if gross(a + 1, bps) <= avail { a + 1 } else { a }
    }

    /// `P00rtalEscrowBase._reserve`'s amount check: false where the escrow reverts `BadAmount`.
    fn escrow_takes(a: u128, bps: u16, avail: u128, min_fill: u128, fill_cap: u128) -> bool {
        !(a == 0 || gross(a, bps) > avail || a > fill_cap || (a < min_fill && gross(a + 1, bps) <= avail))
    }

    #[test]
    fn lp_never_asks_for_an_amount_the_escrow_refuses() {
        // Local-fast run 20261123-190452: a 0.1 tzZEC order at 2%, 5,000,000 of it reserved
        // (gross 5,100,000), 4,900,000 left. The LP of then asked min(available, LP_MAX_FILL) =
        // 4,900,000, whose gross is 4,998,000: BadAmount, 156 rounds in a row.
        let (avail, min_fill, cap) = (4_900_000u128, 2_500_000u128, 5_000_000u128);
        assert!(!escrow_takes(avail, 200, avail, min_fill, cap), "the old ask reverts");
        let p = LpPolicy { min_bps: 0, max_exposure: u128::MAX, above_reward_cap: true, reward_cap_bps: 500 };
        let u = U256::from;
        let a = p.fill_amount(200, true, u(avail), u(min_fill), u(reservable(avail, 200)), u(cap), 0).unwrap().to::<u128>();
        assert_eq!(a, 4_803_922);
        assert!(escrow_takes(a, 200, avail, min_fill, cap));

        // Every offer state on a small scale: what the LP asks, the escrow takes; and the LP skips
        // only offers that no amount within its cap could fill.
        for bps in [0u16, 1, 99, 200, 333, 500, 1_000] {
            for avail in (1u128..=700).step_by(7) {
                for min_fill in [1u128, 50, 200, 699] {
                    for cap in [30u128, 100, 1_000] {
                        let r = p.fill_amount(bps, true, u(avail), u(min_fill), u(reservable(avail, bps)), u(cap), 0);
                        match r {
                            Ok(a) => assert!(escrow_takes(a.to(), bps, avail, min_fill, cap), "bps {bps} avail {avail} minFill {min_fill} cap {cap}: asks {a}"),
                            Err(_) => assert!(
                                !(1..=cap).any(|a| escrow_takes(a, bps, avail, min_fill, cap)),
                                "bps {bps} avail {avail} minFill {min_fill} cap {cap}: skipped a fillable offer"
                            ),
                        }
                    }
                }
            }
        }
    }
}
