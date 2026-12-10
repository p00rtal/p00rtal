//! The LP's decisions about money, as functions of what it read: no chain, no wallet, so each
//! rule has a test.
//!
//! - [`unmined`]: when a paid fill whose payment is not mined may be given up. An RPC error is
//!   never "the transaction does not exist".
//! - [`IntentBook`] and [`sponsored_fill`]: which fills reserved *for* us (LP_SPONSOR) we pay.
//!   `reserveFor` is open to any caller and any beneficiary, so being named is not a reason;
//!   only the `reserveWithSig` that executed our intent is (A9a). Signed, unused intents count
//!   toward exposure ([`IntentBook::outstanding`]).
//! - [`reserve_plan`]: what to do with an offer we could fill. The float and the budget come
//!   before a reserve intent is signed: an executor that reserves for an LP that can't pay
//!   loses its bond.

use alloy_primitives::{Address, B256, U256};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;

// ------------------------------------------------------------------ unmined payments

/// What our node says about a paid fill's transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TxSeen {
    /// In a block at this height.
    Mined(u32),
    /// The node holds it, unmined (its mempool).
    Pending,
    /// The node's own "no such transaction" (JSON-RPC code -5): a definite answer.
    Missing,
    /// No answer, or any other error: we know nothing.
    Unknown(String),
}

/// Reads `Zcash::lookup_tx`'s result (`Ok(None)` is the node's "not found").
pub fn tx_seen<E: std::fmt::Display>(r: std::result::Result<Option<Value>, E>) -> TxSeen {
    match r {
        Ok(Some(tx)) => match tx["height"].as_u64().and_then(|h| u32::try_from(h).ok()) {
            Some(h) => TxSeen::Mined(h),
            None => TxSeen::Pending,
        },
        Ok(None) => TxSeen::Missing,
        Err(e) => TxSeen::Unknown(e.to_string()),
    }
}

/// What to do with a paid fill whose payment is not mined.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unmined {
    /// Keep the fill and look again next round.
    Keep,
    /// Keep the fill; the node gave no usable answer: tell the operator.
    KeepAndAlert(String),
    /// Past its expiry and definitely unknown to the node on two rounds: it can't be mined.
    Drop,
}

/// The rule (the same as src/payrec.rs for the stored payment): a fill is dropped only on a
/// definite "not found" past `expiry`, seen on two rounds; `misses` counts them. Anything else
/// keeps it. Not called for a mined payment.
pub fn unmined(seen: &TxSeen, z_tip: u32, expiry: u32, misses: &mut u32) -> Unmined {
    match seen {
        TxSeen::Unknown(e) => Unmined::KeepAndAlert(e.clone()),
        TxSeen::Missing if z_tip > expiry => {
            *misses += 1;
            if *misses >= 2 { Unmined::Drop } else { Unmined::Keep }
        }
        TxSeen::Missing | TxSeen::Pending | TxSeen::Mined(_) => {
            *misses = 0;
            Unmined::Keep
        }
    }
}

// ------------------------------------------------------------------ sponsored fills

/// One reserve intent we signed.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Signed {
    /// The intent's deadline (unix seconds): `reserveWithSig` refuses it after this.
    deadline: u64,
    /// The fill it was used for.
    fill: Option<U256>,
    /// The intent's `executor` (LP_SPONSOR; zero for `any`). None in a record written before
    /// A9a: then only the filler is checked.
    executor: Option<Address>,
    /// The intent's nonce: the one `IntentExecuted` names when an executor uses it.
    nonce: Option<U256>,
}

/// The reserve intents we signed, by (order, amount): `LP_DATA/reserve-intents.json`, so a
/// restart still knows them. One intent admits one fill: the one whose reserving transaction
/// executed it (A9a), not any fill of the same order and amount that names us.
pub struct IntentBook {
    path: Option<PathBuf>,
    signed: BTreeMap<(B256, U256), Signed>,
}

/// How long after its deadline a signed intent is remembered: a fill reserved at the deadline
/// is still ours to pay until its `hPay`.
const INTENT_KEEP_SECS: u64 = 2 * 86_400;

/// How a fill that names us as beneficiary was reserved, from the escrow's logs: its filler,
/// and the intent of ours (`IntentExecuted` with us as signer: executor, nonce) that its
/// reserving transaction executed, if any. A direct `reserveFor` executes none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reservation {
    pub filler: Address,
    pub executed: Option<(Address, U256)>,
}

impl IntentBook {
    /// `None`: memory only (tests, dry runs). A file that exists but does not parse is an
    /// error: starting empty would refuse fills we did sign for.
    pub fn at(path: Option<PathBuf>) -> Result<Self> {
        let mut signed = BTreeMap::new();
        if let Some(p) = &path {
            match std::fs::read_to_string(p) {
                Ok(text) => {
                    let v: Value = serde_json::from_str(&text).with_context(|| format!("{} does not parse", p.display()))?;
                    for e in v.as_array().with_context(|| format!("{}: not a list", p.display()))? {
                        let get = || -> Option<((B256, U256), Signed)> {
                            let opt = |k: &str| -> Option<Option<String>> {
                                match &e[k] {
                                    Value::Null => Some(None),
                                    f => Some(Some(f.as_str()?.to_string())),
                                }
                            };
                            let fill = match opt("fill")? {
                                None => None,
                                Some(f) => Some(f.parse().ok()?),
                            };
                            let executor = match opt("executor")? {
                                None => None,
                                Some(a) => Some(a.parse().ok()?),
                            };
                            let nonce = match opt("nonce")? {
                                None => None,
                                Some(n) => Some(n.parse().ok()?),
                            };
                            Some(((e["order"].as_str()?.parse().ok()?, e["amount"].as_str()?.parse().ok()?), Signed { deadline: e["deadline"].as_u64()?, fill, executor, nonce }))
                        };
                        let (k, v) = get().with_context(|| format!("{}: a record does not parse", p.display()))?;
                        signed.insert(k, v);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).with_context(|| p.display().to_string()),
            }
        }
        Ok(Self { path, signed })
    }

    fn save(&self) -> Result<()> {
        let Some(p) = &self.path else { return Ok(()) };
        let list: Vec<Value> = self
            .signed
            .iter()
            .map(|((o, a), s)| {
                json!({"order": o.to_string(), "amount": a.to_string(), "deadline": s.deadline, "fill": s.fill.map(|f| f.to_string()),
                    "executor": s.executor.map(|e| e.to_string()), "nonce": s.nonce.map(|n| n.to_string())})
            })
            .collect();
        crate::payrec::write_durable(p, Value::Array(list).to_string().as_bytes())
    }

    /// Records an intent for `amount` of `order`, executable by `executor` (zero: anyone) with
    /// `nonce`, before it is published. A failed write is an error: an intent we would not
    /// recognise later must not go out.
    pub fn sign(&mut self, order: B256, amount: U256, deadline: u64, now: u64, executor: Address, nonce: U256) -> Result<()> {
        self.signed.retain(|_, s| now <= s.deadline.saturating_add(INTENT_KEEP_SECS));
        self.signed.insert((order, amount), Signed { deadline, fill: None, executor: Some(executor), nonce: Some(nonce) });
        self.save()
    }

    /// Whether `fill` (of `amount` on `order`, reserved as `how`) is the one fill an intent of
    /// ours admits: the same fill ever after once bound; before that, a fill whose reserving
    /// transaction executed this intent's nonce, by the executor it names (A9a: a direct
    /// `reserveFor` of the same order and amount by anyone else does not consume it).
    pub fn admits(&self, order: B256, amount: U256, fill: U256, how: &Reservation) -> bool {
        let Some(s) = self.signed.get(&(order, amount)) else { return false };
        if let Some(f) = s.fill {
            return f == fill;
        }
        let by_executor = |e: Address| e == Address::ZERO || how.filler == e;
        match (s.executor, s.nonce) {
            (Some(e), Some(n)) => by_executor(e) && how.executed.is_some_and(|(x, used)| used == n && x == how.filler),
            // A record from before A9a: the filler check the worker made then.
            (e, _) => e.is_none_or(by_executor),
        }
    }

    /// Binds the intent to `fill`, so no second fill is paid on it.
    pub fn bind(&mut self, order: B256, amount: U256, fill: U256) -> Result<()> {
        if let Some(s) = self.signed.get_mut(&(order, amount)) {
            s.fill = Some(fill);
        }
        self.save()
    }

    /// The ZEC our signed intents can still make us owe (A9a): those not yet used for a fill
    /// and not past their deadline, which any executor may turn into a fill we must pay. Counted
    /// toward LP_MAX_EXPOSURE with the live fills; `except` is the intent being decided on.
    pub fn outstanding(&self, now: u64, except: Option<(B256, U256)>) -> u128 {
        self.signed
            .iter()
            .filter(|(k, s)| s.fill.is_none() && now <= s.deadline && Some(**k) != except)
            .map(|((_, a), _)| a.saturating_to::<u128>())
            .fold(0u128, u128::saturating_add)
    }
}

/// Whether we pay a fill someone else reserved for us.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sponsored {
    Pay,
    /// Not now (our live fills are at LP_MAX_EXPOSURE): looked at again next round.
    Wait(String),
    /// Never: nothing we signed asked for it, or it is outside our limits.
    Refuse(String),
}

/// The rule for a fill that names us as beneficiary with another filler: pay only what an
/// intent of ours asked for and its executor reserved, inside LP_MIN_FILL..LP_MAX_FILL, and
/// within LP_MAX_EXPOSURE (`exposure`: our other live fills and our other unused intents).
#[allow(clippy::too_many_arguments)]
pub fn sponsored_fill(book: &IntentBook, order: B256, amount: U256, fill: U256, how: &Reservation, min_fill: u64, max_fill: U256, exposure: u128, max_exposure: u128) -> Sponsored {
    if !book.admits(order, amount, fill, how) {
        return Sponsored::Refuse("no reserve intent of ours was executed for this fill (anyone can reserve a fill for anyone, with any amount of any offer)".into());
    }
    if let Err(why) = crate::limits::fill_within(amount, min_fill, max_fill) {
        return Sponsored::Refuse(format!("{amount} tzat is {why:?}"));
    }
    match u128::try_from(amount) {
        Ok(a) if exposure.saturating_add(a) <= max_exposure => Sponsored::Pay,
        _ => Sponsored::Wait(format!("{amount} tzat more would pass LP_MAX_EXPOSURE ({exposure} tzat live or promised)")),
    }
}

// ------------------------------------------------------------------ reserving

/// What to do with an offer we chose an amount for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReservePlan {
    /// The float can't pay it.
    FloatShort,
    /// The ZEC budget can't pay it.
    OverBudget,
    /// LP_SPONSOR: sign a reserve intent.
    SignIntent,
    /// Reserve it ourselves (the caller checks its own bond first).
    Reserve,
}

/// The order of the checks: the float and the budget first, for a sponsored LP too. `need` is
/// the amount plus the fee margin.
pub fn reserve_plan(sponsored: bool, float: u64, need: u64, budget_ok: bool) -> ReservePlan {
    if float < need {
        ReservePlan::FloatShort
    } else if !budget_ok {
        ReservePlan::OverBudget
    } else if sponsored {
        ReservePlan::SignIntent
    } else {
        ReservePlan::Reserve
    }
}

// ------------------------------------------------------------------ pacing and the exit watch

/// `LP_PACED_LOCKERS` (DECISIONS 2026-12-09): the lockers whose exit orders `LP_PERIOD` paces,
/// comma-separated addresses (the house's own load: its `user` keys). None (unset or empty): every
/// order is paced, as before. An order from any other locker, a visitor's, is reserved as soon as
/// the LP sees it.
pub fn paced_lockers(v: Option<&str>) -> Result<Option<std::collections::BTreeSet<Address>>> {
    let Some(v) = v.map(str::trim).filter(|v| !v.is_empty()) else { return Ok(None) };
    let set = v.split(',').map(str::trim).filter(|a| !a.is_empty()).map(|a| a.parse::<Address>().with_context(|| format!("LP_PACED_LOCKERS: {a:?} is not an address"))).collect::<Result<std::collections::BTreeSet<_>>>()?;
    Ok(Some(set))
}

/// Whether `LP_PERIOD` paces an order of `locker`.
pub fn is_paced(paced: Option<&std::collections::BTreeSet<Address>>, locker: Address) -> bool {
    paced.is_none_or(|s| s.contains(&locker))
}

/// The LP's watch between rounds (`LP_WATCH_MS`): run a round now when the book shows an exit
/// order it had not seen at the watch's start that the LP may reserve now: not its own, open to
/// it, and not held back by `LP_PERIOD` (`pace_wait`: the period has not passed).
pub fn wake_for(new_exits: &[(Address, Address)], me: Address, paced: Option<&std::collections::BTreeSet<Address>>, pace_wait: bool) -> bool {
    new_exits.iter().any(|(locker, taker)| *locker != me && (*taker == Address::ZERO || *taker == me) && !(pace_wait && is_paced(paced, *locker)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DECISIONS 2026-12-09: LP_PERIOD paces the house's own lockers only when they are listed;
    /// a visitor's exit wakes the LP at once.
    #[test]
    fn pacing_and_the_exit_watch() {
        let (house, visitor, me) = (Address::repeat_byte(1), Address::repeat_byte(2), Address::repeat_byte(3));
        assert_eq!(paced_lockers(None).unwrap(), None);
        assert_eq!(paced_lockers(Some("  ")).unwrap(), None);
        let set = paced_lockers(Some(&format!("{house}, {}", Address::repeat_byte(4)))).unwrap().unwrap();
        assert_eq!(set.len(), 2);
        assert!(paced_lockers(Some("0x12,nope")).is_err());
        assert!(is_paced(None, visitor), "unset: every order is paced, as before");
        assert!(is_paced(Some(&set), house) && !is_paced(Some(&set), visitor));
        // A visitor's exit wakes the LP even inside the period; the house's waits for it.
        assert!(wake_for(&[(visitor, Address::ZERO)], me, Some(&set), true));
        assert!(!wake_for(&[(house, Address::ZERO)], me, Some(&set), true));
        assert!(wake_for(&[(house, Address::ZERO)], me, Some(&set), false));
        assert!(!wake_for(&[(visitor, Address::ZERO)], me, None, true), "unset: the period holds every order");
        // Never our own order, nor one reserved for another taker.
        assert!(!wake_for(&[(me, Address::ZERO)], me, Some(&set), false));
        assert!(!wake_for(&[(visitor, house)], me, Some(&set), false));
        assert!(wake_for(&[(visitor, me)], me, Some(&set), false));
        assert!(!wake_for(&[], me, Some(&set), false));
    }

    fn o(b: u8) -> B256 {
        B256::repeat_byte(b)
    }
    fn u(n: u64) -> U256 {
        U256::from(n)
    }
    /// The sponsor (LP_SPONSOR) our test intents name as executor.
    fn ex() -> Address {
        Address::repeat_byte(0xe)
    }
    /// A fill the sponsor reserved by executing our intent with nonce 0.
    fn ok() -> Reservation {
        Reservation { filler: ex(), executed: Some((ex(), u(0))) }
    }

    /// A9a (1): an intent is consumed only by the fill whose reserving transaction executed it.
    /// A direct `reserveFor` of the same (order, amount) naming us, by someone else or by the
    /// sponsor itself without the intent, neither is paid nor uses the intent up: the sponsor's
    /// reservation that follows is still paid.
    #[test]
    fn a_direct_reserve_for_does_not_consume_a_sponsor_intent() {
        let (max, cap) = (u(5_000_000), u128::MAX);
        let griefer = Address::repeat_byte(0x66);
        for executor in [ex(), Address::ZERO] {
            // LP_SPONSOR=0x… and LP_SPONSOR=any.
            let mut book = IntentBook::at(None).unwrap();
            book.sign(o(1), u(1_000_000), 600, 0, executor, u(5)).unwrap();
            let direct = Reservation { filler: griefer, executed: None };
            let r = sponsored_fill(&book, o(1), u(1_000_000), u(7), &direct, 10_000, max, 0, cap);
            assert!(matches!(r, Sponsored::Refuse(_)), "{executor}: a reserveFor by another address, no intent executed: {r:?}");
            let by_sponsor_directly = Reservation { filler: ex(), executed: None };
            assert!(!book.admits(o(1), u(1_000_000), u(8), &by_sponsor_directly), "{executor}: no intent of ours in that transaction");
            let other_nonce = Reservation { filler: ex(), executed: Some((ex(), u(6))) };
            assert!(!book.admits(o(1), u(1_000_000), u(8), &other_nonce), "{executor}: another intent of ours");
            // The sponsor executes our intent: that fill is ours, and binds the intent.
            let used = Reservation { filler: ex(), executed: Some((ex(), u(5))) };
            assert_eq!(sponsored_fill(&book, o(1), u(1_000_000), u(9), &used, 10_000, max, 0, cap), Sponsored::Pay, "{executor}");
            book.bind(o(1), u(1_000_000), u(9)).unwrap();
            assert!(!book.admits(o(1), u(1_000_000), u(7), &used), "{executor}: one intent, one fill");
        }
        // A named sponsor's intent is not someone else's to execute (the escrow refuses it too).
        let mut book = IntentBook::at(None).unwrap();
        book.sign(o(1), u(1_000_000), 600, 0, ex(), u(5)).unwrap();
        assert!(!book.admits(o(1), u(1_000_000), u(9), &Reservation { filler: griefer, executed: Some((griefer, u(5))) }));
    }

    /// A9a (2): intents we signed and nobody has used yet count toward LP_MAX_EXPOSURE, until
    /// they are used (then the fill counts) or past their deadline.
    #[test]
    fn signed_unreserved_intents_count_toward_exposure() {
        let mut book = IntentBook::at(None).unwrap();
        book.sign(o(1), u(1_000_000), 600, 0, ex(), u(0)).unwrap();
        book.sign(o(2), u(2_000_000), 900, 0, ex(), u(1)).unwrap();
        assert_eq!(book.outstanding(100, None), 3_000_000);
        assert_eq!(book.outstanding(100, Some((o(2), u(2_000_000)))), 1_000_000, "the intent being decided on is the fill itself");
        // With 3.5 ZEC of room, a third intent's fill for 1 ZEC would pass it.
        let r = sponsored_fill(&book, o(1), u(1_000_000), u(7), &ok(), 10_000, u(5_000_000), 1_000_000 + book.outstanding(100, Some((o(1), u(1_000_000)))), 3_500_000);
        assert!(matches!(r, Sponsored::Wait(_)), "1 live + 2 promised + 1 = 4 > 3.5: {r:?}");
        book.bind(o(1), u(1_000_000), u(7)).unwrap();
        assert_eq!(book.outstanding(100, None), 2_000_000, "a used intent is a fill now, counted once");
        assert_eq!(book.outstanding(601, None), 2_000_000);
        assert_eq!(book.outstanding(901, None), 0, "past its deadline nobody can execute it");
    }

    /// B2: an RPC error about a paid fill's transaction is not "unmined": the fill is kept and
    /// the operator told, however far past the expiry the chain is.
    #[test]
    fn an_rpc_error_never_drops_a_paid_fill() {
        let err: std::result::Result<Option<Value>, String> = Err("getrawtransaction: timed out".into());
        let seen = tx_seen(err);
        assert!(matches!(seen, TxSeen::Unknown(_)));
        let mut misses = 0;
        for tip in [100, 121, 500, 10_000] {
            assert!(matches!(unmined(&seen, tip, 120, &mut misses), Unmined::KeepAndAlert(_)), "tip {tip}");
        }
        assert_eq!(misses, 0, "an error is not a miss");
        // The node comes back and the payment is mined: it is claimed as usual.
        let ok: std::result::Result<Option<Value>, String> = Ok(Some(json!({"height": 118})));
        assert_eq!(tx_seen(ok), TxSeen::Mined(118));
    }

    /// Dropped only on the node's own "not found", past the expiry, on two rounds.
    #[test]
    fn a_fill_is_dropped_only_after_two_definite_misses_past_expiry() {
        let missing = tx_seen::<String>(Ok(None));
        assert_eq!(missing, TxSeen::Missing);
        let mut m = 0;
        assert_eq!(unmined(&missing, 120, 120, &mut m), Unmined::Keep, "not past the expiry yet");
        assert_eq!(m, 0);
        assert_eq!(unmined(&missing, 121, 120, &mut m), Unmined::Keep, "one miss is not enough");
        // An error between the two rounds neither counts nor forgets.
        assert!(matches!(unmined(&TxSeen::Unknown("busy".into()), 122, 120, &mut m), Unmined::KeepAndAlert(_)));
        assert_eq!(unmined(&missing, 122, 120, &mut m), Unmined::Drop);
        // A payment the node holds (mempool: no height, or zebrad's -1) is never dropped.
        let mut m = 1;
        for tx in [json!({"hex": "00"}), json!({"height": -1})] {
            let pending = tx_seen::<String>(Ok(Some(tx)));
            assert_eq!(pending, TxSeen::Pending);
            assert_eq!(unmined(&pending, 500, 120, &mut m), Unmined::Keep);
            assert_eq!(m, 0);
        }
    }

    /// B4: `reserveFor` naming us, with no intent of ours behind it, is not paid.
    #[test]
    fn a_fill_reserved_for_us_without_our_intent_is_not_paid() {
        let mut book = IntentBook::at(None).unwrap();
        let (max, cap) = (u(5_000_000), u128::MAX);
        assert!(matches!(sponsored_fill(&book, o(1), u(1_000_000), u(7), &ok(), 10_000, max, 0, cap), Sponsored::Refuse(_)));
        // We sign for 1_000_000 of offer 1: that fill is paid; another amount or offer is not.
        book.sign(o(1), u(1_000_000), 600, 0, ex(), u(0)).unwrap();
        assert_eq!(sponsored_fill(&book, o(1), u(1_000_000), u(7), &ok(), 10_000, max, 0, cap), Sponsored::Pay);
        assert!(matches!(sponsored_fill(&book, o(1), u(2_000_000), u(8), &ok(), 10_000, max, 0, cap), Sponsored::Refuse(_)));
        assert!(matches!(sponsored_fill(&book, o(2), u(1_000_000), u(9), &ok(), 10_000, max, 0, cap), Sponsored::Refuse(_)));
        // One intent, one fill: a second reservation of the same amount is not paid.
        book.bind(o(1), u(1_000_000), u(7)).unwrap();
        assert_eq!(sponsored_fill(&book, o(1), u(1_000_000), u(7), &ok(), 10_000, max, 0, cap), Sponsored::Pay, "the same fill, next round");
        assert!(matches!(sponsored_fill(&book, o(1), u(1_000_000), u(10), &ok(), 10_000, max, 0, cap), Sponsored::Refuse(_)));
    }

    /// B4: a sponsored fill above LP_MAX_FILL is not paid, intent or not; nor one past the
    /// exposure cap while the other fills are live.
    #[test]
    fn a_sponsored_fill_outside_our_limits_is_not_paid() {
        let mut book = IntentBook::at(None).unwrap();
        book.sign(o(1), u(9_000_000), 600, 0, ex(), u(0)).unwrap();
        book.sign(o(2), u(5_000), 600, 0, ex(), u(0)).unwrap();
        book.sign(o(3), u(1_000_000), 600, 0, ex(), u(0)).unwrap();
        let max = u(5_000_000);
        let r = sponsored_fill(&book, o(1), u(9_000_000), u(1), &ok(), 10_000, max, 0, u128::MAX);
        assert!(matches!(&r, Sponsored::Refuse(w) if w.contains("AboveMaxFill")), "{r:?}");
        let r = sponsored_fill(&book, o(2), u(5_000), u(2), &ok(), 10_000, max, 0, u128::MAX);
        assert!(matches!(&r, Sponsored::Refuse(w) if w.contains("BelowMinFill")), "{r:?}");
        assert!(matches!(sponsored_fill(&book, o(3), u(1_000_000), u(3), &ok(), 10_000, max, 4_500_000, 5_000_000), Sponsored::Wait(_)));
        assert_eq!(sponsored_fill(&book, o(3), u(1_000_000), u(3), &ok(), 10_000, max, 4_000_000, 5_000_000), Sponsored::Pay);
    }

    #[test]
    fn the_intent_book_survives_a_restart_and_forgets_old_intents() {
        let dir = std::env::temp_dir().join(format!("p00r-lpguard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("reserve-intents.json");
        let mut book = IntentBook::at(Some(path.clone())).unwrap();
        book.sign(o(1), u(1_000_000), 600, 0, ex(), u(0)).unwrap();
        book.sign(o(2), u(2_000_000), 700, 0, ex(), u(0)).unwrap();
        book.bind(o(1), u(1_000_000), u(7)).unwrap();
        let book2 = IntentBook::at(Some(path.clone())).unwrap();
        assert!(book2.admits(o(1), u(1_000_000), u(7), &ok()) && !book2.admits(o(1), u(1_000_000), u(8), &ok()));
        assert!(book2.admits(o(2), u(2_000_000), u(9), &ok()));
        // Long after their deadlines the next signature prunes them.
        let mut book2 = book2;
        book2.sign(o(3), u(3), 1_000_000, 900_000, ex(), u(0)).unwrap();
        assert!(!book2.admits(o(2), u(2_000_000), u(9), &ok()) && book2.admits(o(3), u(3), u(1), &ok()));
        // A damaged file is refused, not read as empty.
        std::fs::write(&path, "{").unwrap();
        assert!(IntentBook::at(Some(path)).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// B24: with LP_SPONSOR an empty or locked float signs nothing.
    #[test]
    fn an_lp_without_float_signs_no_reserve_intent() {
        assert_eq!(reserve_plan(true, 0, 1_100_000, true), ReservePlan::FloatShort);
        assert_eq!(reserve_plan(true, 1_099_999, 1_100_000, true), ReservePlan::FloatShort);
        assert_eq!(reserve_plan(true, 1_100_000, 1_100_000, false), ReservePlan::OverBudget);
        assert_eq!(reserve_plan(true, 1_100_000, 1_100_000, true), ReservePlan::SignIntent);
        assert_eq!(reserve_plan(false, 0, 1_100_000, true), ReservePlan::FloatShort);
        assert_eq!(reserve_plan(false, 2_000_000, 1_100_000, true), ReservePlan::Reserve);
    }
}
