//! The house's S0 swap desk from the command line (pools.js `desk`, `quote`, `settle`, `swap`
//! and `bSwap`; the desk is crates/p00r-worker/src/swapdesk.rs). A demo swap of test assets with
//! no value, on a test network: the desk quotes a pair from its price feeds, the visitor pays the
//! house's p00l address by an ordinary private transfer, and the house sends the other asset back
//! the same way. Two transfers, not one atomic swap: the visitor trusts the house for the second.
//!
//! `POST /swapdesk/v1/swap` (Caddy strips `/swapdesk`) with `{"v":1,"code",op:"quote",from,to,
//! amountIn,payTo}` (`payTo` the visitor's full p00l address: the desk refuses a short one), then
//! `{"v":1,"code",op:"settle",quote,tx}` with the payment's transaction (part 2's on the split
//! p00l, where its new leaves are). The bodies and the typed quote are the SDK's
//! (`p00r_sdk::swapdesk`); this file adds the network, the wallet and the words.
//!
//! Quote first (the founder's decision of 2026-12-09): [`quote`] asks the desk and holds its
//! quote, [`describe`] says it (the price, the spread, the sources' ages, the seconds left by the
//! chain's clock), and [`pay`] pays that very quote, never a second one, and refuses it once its
//! time has passed on the chain.

use crate::pool::{Done, Kind, PAsset, Wallet};
use crate::site::{clean, fmt_units};
use crate::transport::Transport;
pub use p00r_sdk::swapdesk::{DESK_PATH, Quote, quote_body, settle_body};
use serde_json::{Value, json};

/// The waits between settle requests while the desk has not read the payment (pools.js `settle`).
pub const SETTLE_WAITS: [u64; 7] = [3, 5, 8, 10, 10, 10, 10];
/// The refusals after which settle is asked again.
const AGAIN: [&str; 4] = ["desk_down", "chain_unavailable", "tx_not_found", "payment_not_found"];

/// A refusal of the desk: its code (or `desk_down`), its detail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub code: String,
    pub detail: String,
    pub message: String,
}

/// The desk's answer (pools.js `desk`): the JSON, or the refusal with its code.
pub fn desk_reply(status: u16, body: &[u8]) -> Result<Value, Refused> {
    let j: Value = serde_json::from_slice(body).unwrap_or(json!({}));
    if status == 200 && j["ok"] == json!(true) {
        return Ok(j);
    }
    let err = j["error"].as_str().map(clean);
    let detail = j["detail"].as_str().map(clean).unwrap_or_default();
    let message = format!("the swap desk refused: {}{}", err.clone().unwrap_or_else(|| status.to_string()), if detail.is_empty() { String::new() } else { format!(" ({detail})") });
    // No answer of its own (the site's route answered for it: 502, 504): the desk is down.
    let code = err.unwrap_or_else(|| if status >= 500 { "desk_down".into() } else { status.to_string() });
    Err(Refused { code, detail, message })
}

pub fn ask(t: &dyn Transport, body: &str) -> Result<Value, Refused> {
    match t.post(DESK_PATH, "application/json", body.as_bytes()) {
        Ok(r) => desk_reply(r.status, &r.body),
        Err(e) => Err(Refused { code: "desk_down".into(), detail: String::new(), message: format!("the swap desk did not answer ({e})") }),
    }
}

/// What a refusal means, in words (pools.js `REFUSED`).
pub fn says(code: &str) -> Option<&'static str> {
    Some(match code {
        "stale_price" => "A price feed is older than its limit: the desk does not quote on an old price. Try again in a few minutes.",
        "no_price" => "A price feed did not answer: no quote without a price. Try again in a minute.",
        "bad_price" => "A price feed answered something impossible: no quote. Try again later, or tell the project.",
        "sources_disagree" => "The desk's two price sources disagree by more than its spread: no quote. Try again in a few minutes.",
        "too_small" => "Under 1 USD of value: a swap that small would be eaten by fees. Swap a larger amount.",
        "too_large" => "Over 1,000 USD of value in one swap. Swap less, or in several swaps.",
        "day_limit" => "Over 2,000 USD of value today for your code. Swap less, or again tomorrow (UTC).",
        "swaps_limit" => "Ten swaps today for your code already. Swap again tomorrow (UTC).",
        "quote_rate" => "One quote every 5 seconds, 200 a day: wait a few seconds and try again.",
        "visitor_out_limit" => "Over what the desk pays your code of that asset in a day. Ask for less of it, another asset, or again tomorrow (UTC).",
        "desk_out_limit" => "The desk has paid out its day's share of that asset. Pick another asset, or again tomorrow (UTC).",
        "house_short" => "The house cannot pay that much of the asset right now. Ask for less, or another asset.",
        "not_accepted" => "The desk does not take that pair right now. Pick another pair.",
        "bad_pay_to" => "The desk could not read your p00l address (it takes the full address, version 4).",
        "chain_unavailable" => "The desk could not read the chain just now. Try again in a minute.",
        "desk_down" => "The house's swap desk does not answer right now. Try again in a minute; deposit, send and withdraw work without it.",
        "rate_limited" => "Too many requests from this code just now: wait a minute and try again.",
        "bad_code" => "The swap desk did not accept that code: use the invite code from your invitation.",
        _ => return None,
    })
}

/// A refusal before anything left the wallet, in the tab's words (pools.js `bSwap`).
pub fn refusal_text(e: &Refused) -> String {
    match says(&e.code) {
        Some(w) => format!("the swap desk said no: {w} ({}{}) Nothing was sent.", e.code, if e.detail.is_empty() { String::new() } else { format!(": {}", e.detail) }),
        None => format!("the swap desk said no: {}. Try again in a minute, or tell the project. Nothing was sent.", e.message),
    }
}

/// The quote as the visitor reads it before paying: the price, the spread, the sources and their
/// ages, and the seconds it holds by the chain's clock (`left`; `None` when the chain was not read).
pub fn describe(q: &Quote, left: Option<u64>) -> String {
    let price = q.price_text().map(|p| format!(" ({p})")).unwrap_or_default();
    let holds = match left {
        Some(0) => format!("expired (block time {} has passed)", q.expires),
        Some(n) => format!("holds {n} s more (until block time {}, by the chain's clock)", q.expires),
        None => format!("holds until block time {}", q.expires),
    };
    let attribution = q.attribution.as_ref().map(|a| format!("\n  {a}")).unwrap_or_default();
    format!("the desk's quote: {} {} for {} {}{price}, about {} USD\n  spread {}\n  sources: {}\n  {holds}{attribution}", q.in_text, q.from, q.out_text, q.to, q.usd, q.spread_text(), q.sources())
}

/// A quote held to be paid: the typed quote, the desk's own JSON of it, and the fee note made
/// before it (when the payment leaves change).
#[derive(Clone, Debug)]
pub struct Held {
    pub quote: Quote,
    pub raw: Value,
    pub pre: Option<Done>,
}

/// What a swap did.
#[derive(Clone, Debug)]
pub struct SwapOut {
    pub quote: Value,
    pub paid: Done,
    pub settle: Value,
    pub fees: u128,
}

/// The press of "get a quote" (pools.js `bQuote` and `quoteFirst`): checked as a send, the fee
/// note first when the payment needs one and `fee_note` is set (so the quote's time is the
/// payment's; `p00r swap quote` sets it off and moves nothing), then the desk's quote, checked to
/// be for what was asked. Nothing is paid.
#[allow(clippy::too_many_arguments)]
pub fn quote(w: &mut Wallet, t: &dyn Transport, code: &str, a: &PAsset, b: &PAsset, amount: u128, fee_note: bool) -> Result<Held, String> {
    if w.p.withdraw_only {
        return Err("previous p00l (withdraw only): deposits, sends and swaps go to the current p00l".into());
    }
    if !w.p.swap {
        return Err("no swap desk in this build".into());
    }
    if a.id == b.id {
        return Err(format!("pick two different assets: you pay {} and get {}", a.symbol, b.symbol));
    }
    // Checked before any quote or proving, as a send is: the payment is a send to the house.
    w.can_spend(a, amount, Kind::Transfer)?;
    let fa = w.p.fee().clone();
    // The fee note (when the leg needs one) before the quote, so the quote's time is the leg's.
    let pre = if fee_note {
        let f0 = w.relay_fee(&fa, Kind::Transfer)?;
        if f0 > 0 && a.id != fa.id { w.fee_note_for(a, amount, f0, Kind::Transfer)? } else { None }
    } else {
        None
    };
    let nothing = |m: String| if pre.is_some() { m + " (The fee note to yourself landed first; it stays in your p00l wallet.)" } else { m };
    let raw = match ask(t, &quote_body(code, &a.symbol, &b.symbol, amount, &w.address)) {
        Ok(j) => j["quote"].clone(),
        Err(e) => return Err(nothing(refusal_text(&e))),
    };
    let q = Quote::parse(&raw).map_err(|e| nothing(format!("the desk's quote could not be read ({e}): nothing was sent")))?;
    if !q.is_for(&a.symbol, &b.symbol, amount) {
        return Err(nothing("the desk's quote is not for what was asked: nothing was sent".into()));
    }
    Ok(Held { quote: q, raw, pre })
}

/// The press of "swap at this price" (pools.js `bSwap`): pays the quote held, never a second
/// one, when it is still live at the chain's time `chain_now`; then the settle (asked again while
/// the desk has not read the payment) and the house's payout read back into the wallet.
#[allow(clippy::too_many_arguments)]
pub fn pay(w: &mut Wallet, t: &dyn Transport, code: &str, a: &PAsset, b: &PAsset, h: &Held, chain_now: u64, out: &dyn Fn(&str), waits: &[u64]) -> Result<SwapOut, String> {
    let q = &h.quote;
    if !q.is_live(chain_now) {
        return Err(expired(q, chain_now));
    }
    let sent = w.transact(a, q.amount_in, &json!({"to": q.house}), Kind::Transfer).map_err(|e| format!("{e}. The quote was not paid."))?;
    out(&format!("paid the house; waiting for its payout of {} {}{}", q.out_text, b.symbol, if w.p.split { " (two parts on the split p00l)" } else { "" }));
    let s = settle(t, code, q, a, &sent.tx, out, waits)?;
    let rc1 = match s["tx1"].as_str() {
        Some(h) => Some(w.rpc.receipt(h)?),
        None => None,
    };
    let rc = w.rpc.receipt(s["tx"].as_str().unwrap_or(""))?;
    if rc["status"] != json!("0x1") || rc1.as_ref().is_some_and(|r| r["status"] != json!("0x1")) {
        return Err(format!("the house's payment reverted ({}{})", s["tx1"].as_str().map(|x| format!("{x}, ")).unwrap_or_default(), s["tx"].as_str().unwrap_or("")));
    }
    let blk = |r: &Value| crate::site::quantity(&r["blockNumber"]).unwrap_or(0);
    let wher = match &rc1 {
        Some(r1) => format!("in two parts, blocks {} and {}", blk(r1), blk(&rc)),
        None => format!("block {}", blk(&rc)),
    };
    let late = s["late"] == json!(true);
    let got = w.p.asset(s["asset"].as_str().unwrap_or("")).map(|x| x.decimals).unwrap_or(b.decimals);
    out(&format!("the house sent {} {} back by a private transfer{}, {wher}", fmt_units(s["amount"].as_str().and_then(|x| x.parse().ok()).unwrap_or(0), got), clean(s["asset"].as_str().unwrap_or("")), if late { " (your payment landed after the quote expired: paid back in the asset you sent)" } else { "" }));
    w.folded()?;
    let fees = sent.fees + h.pre.as_ref().map(|p| p.fees).unwrap_or(0);
    Ok(SwapOut { quote: h.raw.clone(), paid: sent, settle: s, fees })
}

/// The refusal of a quote whose time passed on the chain before the answer.
pub fn expired(q: &Quote, chain_now: u64) -> String {
    format!("the quote expired before you answered (the chain's time {chain_now} is past its end, block time {}): nothing was sent. Run it again for a new quote.", q.expires)
}

/// The whole swap, quote first: [`quote`] (with the fee note), the quote said, `confirm(quote,
/// seconds left)` (the question "swap at this price?", or --yes), the chain's time read again
/// (`chain_now`) and [`pay`], which refuses a quote that expired while the question was open.
#[allow(clippy::too_many_arguments)]
pub fn swap(w: &mut Wallet, t: &dyn Transport, code: &str, a: &PAsset, b: &PAsset, amount: u128, confirm: &dyn Fn(&Quote, Option<u64>) -> bool, chain_now: &dyn Fn() -> Result<u64, String>, out: &dyn Fn(&str), waits: &[u64]) -> Result<SwapOut, String> {
    let h = quote(w, t, code, a, b, amount, true)?;
    out(&h.quote.line());
    let left = chain_now().ok().map(|n| h.quote.secs_left(n));
    if !confirm(&h.quote, left) {
        return Err(format!("not confirmed. Nothing was sent.{}", if h.pre.is_some() { " (The fee note to yourself landed first; it stays in your p00l wallet.)" } else { "" }));
    }
    let now = chain_now().map_err(|e| format!("the chain's time could not be read to check the quote ({e}): nothing was sent. Run it again for a new quote."))?;
    pay(w, t, code, a, b, &h, now, out, waits)
}

/// Asks the desk to pay for the payment `tx` (pools.js `settle`): again after each of `waits`
/// seconds while it has not read the payment; past that, the stop says what went where.
pub fn settle(t: &dyn Transport, code: &str, q: &Quote, a: &PAsset, tx: &str, out: &dyn Fn(&str), waits: &[u64]) -> Result<Value, String> {
    for i in 0.. {
        match ask(t, &settle_body(code, &q.id, tx)) {
            Ok(j) => return Ok(j),
            Err(e) => {
                if !AGAIN.contains(&e.code.as_str()) || i >= waits.len() {
                    let why = match says(&e.code) {
                        Some(w) => format!("{w} ({})", e.code),
                        None => e.code.clone(),
                    };
                    return Err(format!(
                        "your {} {} reached the house (transaction {tx}), but the desk has not confirmed its payout of {} {}: {why} The {} shows in your p00l wallet once it lands (p00r pool balance). If it has not within a few minutes, tell the project with that transaction; a payment the desk could not settle is paid back by hand.",
                        q.in_text, a.symbol, q.out_text, q.to, q.to
                    ));
                }
                out(&format!("the desk has not confirmed your payment yet ({}): asking again in {} s", e.code, waits[i]));
                std::thread::sleep(std::time::Duration::from_secs(waits[i]));
            }
        }
    }
    unreachable!()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::Reply;
    use std::cell::RefCell;

    /// A quote as swapdesk.rs `quote_json` writes it (the worker's format, 2026-12-07).
    fn quote() -> Value {
        json!({
            "id": "0123456789abcdef01234567", "from": "tzZEC", "to": "pUSD", "amountIn": "10000000", "amountOut": "4512345",
            "in": "0.1", "out": "4.512345", "usd": "4.55", "spreadBps": 150, "expires": 1765000300,
            "house": "p00rpool1house", "prices": [
                {"asset": "tzZEC", "usd": "45.5", "source": "Chainlink ZEC/USD (Base mainnet)", "ageSecs": 812, "check": null},
                {"asset": "pUSD", "usd": "1", "source": "usd:1", "ageSecs": null, "check": null}
            ],
            "attribution": null, "demo": "a demo swap of test assets with no value, on a test network"
        })
    }

    fn typed() -> Quote {
        Quote::parse(&quote()).unwrap()
    }

    #[test]
    fn desk_bodies_as_the_tab() {
        // The SDK's bodies, byte for byte what the tab and the desk expect.
        assert_eq!(quote_body("p00r-0123456789abcdef0123456789abcdef", "tzZEC", "pUSD", 10_000_000, "p00rpool1full"), r#"{"v":1,"code":"p00r-0123456789abcdef0123456789abcdef","op":"quote","from":"tzZEC","to":"pUSD","amountIn":"10000000","payTo":"p00rpool1full"}"#);
        assert_eq!(settle_body("c0de", "0123", "0xab"), r#"{"v":1,"code":"c0de","op":"settle","quote":"0123","tx":"0xab"}"#);
    }

    /// What `p00r swap` shows before its question: the price, the spread, the sources' ages,
    /// the seconds left by the chain's clock.
    #[test]
    fn the_quote_said_before_the_question() {
        let d = describe(&typed(), Some(28));
        assert_eq!(
            d,
            "the desk's quote: 0.1 tzZEC for 4.512345 pUSD (1 tzZEC = 45.1234 pUSD), about 4.55 USD\n  spread 1.50%\n  sources: tzZEC 45.5 USD from Chainlink ZEC/USD (Base mainnet), 812 s old; pUSD 1 USD from usd:1\n  holds 28 s more (until block time 1765000300, by the chain's clock)"
        );
        assert!(describe(&typed(), Some(0)).ends_with("expired (block time 1765000300 has passed)"));
        assert!(describe(&typed(), None).ends_with("holds until block time 1765000300"));
    }

    /// A quote that expired while the question was open is refused, and says to run it again.
    #[test]
    fn an_expired_quote_is_not_paid() {
        let q = typed();
        assert!(q.is_live(1_765_000_299) && !q.is_live(1_765_000_300));
        let e = expired(&q, 1_765_000_301);
        assert!(e.contains("nothing was sent") && e.contains("Run it again for a new quote"), "{e}");
    }

    /// Refusals in swapdesk.rs `refuse`'s format, and what the visitor reads.
    #[test]
    fn refusals() {
        let e = desk_reply(400, br#"{"ok":false,"error":"stale_price","detail":"pETH 1600 s","tag":"t"}"#).unwrap_err();
        assert_eq!(e.code, "stale_price");
        assert_eq!(refusal_text(&e), "the swap desk said no: A price feed is older than its limit: the desk does not quote on an old price. Try again in a few minutes. (stale_price: pETH 1600 s) Nothing was sent.");
        let e = desk_reply(502, b"bad gateway").unwrap_err();
        assert_eq!(e.code, "desk_down");
        assert!(refusal_text(&e).ends_with("Nothing was sent."));
        let e = desk_reply(400, br#"{"ok":false,"error":"bad_pair","detail":"","tag":"t"}"#).unwrap_err();
        assert_eq!(refusal_text(&e), "the swap desk said no: the swap desk refused: bad_pair. Try again in a minute, or tell the project. Nothing was sent.");
        assert_eq!(desk_reply(429, br#"{"ok":false,"error":"quote_rate","detail":"","tag":"t"}"#).unwrap_err().code, "quote_rate");
        assert!(desk_reply(200, br#"{"ok":true,"quote":{}}"#).is_ok());
    }

    /// A desk stand-in that answers settle from a script and records the bodies.
    struct Script(RefCell<Vec<(u16, String)>>, RefCell<Vec<String>>);
    impl Transport for Script {
        fn get(&self, _: &str) -> Result<Reply, String> {
            unreachable!()
        }
        fn post(&self, path: &str, _: &str, body: &[u8]) -> Result<Reply, String> {
            assert_eq!(path, DESK_PATH);
            self.1.borrow_mut().push(String::from_utf8(body.to_vec()).unwrap());
            let (status, b) = self.0.borrow_mut().remove(0);
            if status == 0 {
                return Err("connection reset".into());
            }
            Ok(Reply { status, body: b.into_bytes() })
        }
        fn describe(&self) -> String {
            "script".into()
        }
    }

    fn tz() -> PAsset {
        PAsset { id: 1, symbol: "tzZEC".into(), name: "t".into(), decimals: 8, token: "0x01".into() }
    }

    #[test]
    fn settle_is_asked_again_while_the_payment_is_unread() {
        let ok = r#"{"ok":true,"tx":"0x22","tx1":"0x11","late":false,"asset":"pUSD","amount":"4512345","tag":"t"}"#;
        let t = Script(RefCell::new(vec![(400, r#"{"ok":false,"error":"tx_not_found","detail":"","tag":"t"}"#.into()), (0, String::new()), (502, "x".into()), (200, ok.into())]), RefCell::new(vec![]));
        let lines = RefCell::new(vec![]);
        let s = settle(&t, "c0de", &typed(), &tz(), "0xpay", &|l| lines.borrow_mut().push(l.to_string()), &[0, 0, 0, 0]).unwrap();
        assert_eq!(s["tx1"], "0x11");
        assert_eq!(t.1.borrow().len(), 4);
        assert_eq!(t.1.borrow()[0], r#"{"v":1,"code":"c0de","op":"settle","quote":"0123456789abcdef01234567","tx":"0xpay"}"#);
        assert!(lines.borrow()[0].contains("(tx_not_found)"), "{:?}", lines.borrow());
    }

    #[test]
    fn settle_stops_and_says_where_the_payment_went() {
        let t = Script(RefCell::new(vec![(400, r#"{"ok":false,"error":"unknown_quote","detail":"","tag":"t"}"#.into())]), RefCell::new(vec![]));
        let e = settle(&t, "c0de", &typed(), &tz(), "0xpay", &|_| {}, &SETTLE_WAITS).unwrap_err();
        assert!(e.starts_with("your 0.1 tzZEC reached the house (transaction 0xpay), but the desk has not confirmed its payout of 4.512345 pUSD: unknown_quote"), "{e}");
        let t = Script(RefCell::new(vec![(502, "x".into()), (502, "x".into())]), RefCell::new(vec![]));
        let e = settle(&t, "c0de", &typed(), &tz(), "0xpay", &|_| {}, &[0]).unwrap_err();
        assert!(e.contains("does not answer right now") && e.contains("(desk_down)"), "{e}");
    }
}
