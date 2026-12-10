//! The house's S0 swap desk, its pure parts: the request bodies, the quote read into a typed
//! [`Quote`], its time left by the chain's clock, and its one-line description. The desk itself is
//! `crates/p00r-worker/src/swapdesk.rs` (`quote_json` writes what [`Quote::parse`] reads); the
//! tab's twin is `web/app/pools.js` (`desk`, `quote`); the CLI's is `crates/p00r-cli/src/desk.rs`.
//!
//! A demo swap of test assets with no value, on a test network. Quote first (the founder's
//! decision of 2026-12-09): a client shows the quote (the price, the spread, the sources' ages and
//! the seconds it holds) and pays that very quote only on a second, explicit step, never a second
//! quote; a quote whose time has passed on the chain is not paid.
//!
//! No network and no clock, as everywhere in this crate: the caller posts the bodies to
//! `POST /swapdesk/v1/swap` and passes the latest block's time in as `chain_now`.

use crate::error::{Error, Result};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use serde_json::Value;

/// Where the desk answers, behind the site (Caddy strips `/swapdesk`).
pub const DESK_PATH: &str = "/swapdesk/v1/swap";

/// A JSON string, escaped.
fn js(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| String::from("\"\""))
}

/// The quote request, keys in the tab's order: `{"v":1,"code","op":"quote","from","to","amountIn","payTo"}`
/// (`payTo` the visitor's full p00l address: the desk refuses a short one).
pub fn quote_body(code: &str, from: &str, to: &str, amount_in: u128, pay_to: &str) -> String {
    format!(r#"{{"v":1,"code":{},"op":"quote","from":{},"to":{},"amountIn":"{amount_in}","payTo":{}}}"#, js(code), js(from), js(to), js(pay_to))
}

/// The settle request for quote `quote` with the payment's transaction `tx` (part 2's on the
/// split p00l, where its new leaves are).
pub fn settle_body(code: &str, quote: &str, tx: &str) -> String {
    format!(r#"{{"v":1,"code":{},"op":"settle","quote":{},"tx":{}}}"#, js(code), js(quote), js(tx))
}

/// Text the desk wrote, made safe to print: no control characters, at most 200 characters.
pub fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(200).collect()
}

/// The second source a price was checked against (B5f).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Check {
    /// No second source for this asset.
    None,
    /// The desk's words when the check could not run ("unchecked: the second source is down or stale").
    Unchecked(String),
    /// Agreed with `source`, whose price was `age_secs` old (never its number).
    Against { source: String, age_secs: u64 },
}

/// One leg's price: the asset, its USD price as the desk wrote it, its source and the price's age.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Price {
    pub asset: String,
    pub usd: String,
    pub source: String,
    /// `None` for a fixed price (pUSD's "fixed 1 USD").
    pub age_secs: Option<u64>,
    pub check: Check,
}

/// The desk's quote, as its `quote_json` writes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Quote {
    pub id: String,
    pub from: String,
    pub to: String,
    /// Base units of `from` the visitor pays.
    pub amount_in: u128,
    /// Base units of `to` the house pays back.
    pub amount_out: u128,
    /// The same amounts in decimal text, as the desk wrote them.
    pub in_text: String,
    pub out_text: String,
    /// The value in USD, decimal text.
    pub usd: String,
    pub spread_bps: u32,
    /// The quote's end, in chain time (the block timestamp, seconds).
    pub expires: u64,
    /// The house's full p00l address, which the payment goes to.
    pub house: String,
    pub prices: Vec<Price>,
    pub attribution: Option<String>,
}

fn text(v: &Value, field: &'static str) -> Result<String> {
    v.as_str().map(clean).ok_or(Error::Malformed { field, why: "not a string" })
}

fn units(v: &Value, field: &'static str) -> Result<u128> {
    v.as_str().and_then(|s| if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) { None } else { s.parse().ok() }).ok_or(Error::Malformed { field, why: "not a decimal integer string" })
}

impl Quote {
    /// Reads the desk's quote (the `quote` member of its answer). Refuses one without an id, a
    /// house address, its amounts or its expiry.
    pub fn parse(q: &Value) -> Result<Quote> {
        let id = text(&q["id"], "quote.id")?;
        // The house's p00l address is ~2 KB (its ML-KEM key inside): read whole, never through
        // `clean` (display text, cut at 200 characters), and only as the address alphabet.
        let house: String = q["house"].as_str().ok_or(Error::Malformed { field: "quote.house", why: "not a string" })?.into();
        if !house.is_empty() && !(house.starts_with("p00rpool1") && house.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())) {
            return Err(Error::Malformed { field: "quote.house", why: "not a p00l address" });
        }
        if id.is_empty() || house.is_empty() {
            return Err(Error::Malformed { field: "quote", why: "no id or no house address" });
        }
        let prices = q["prices"].as_array().ok_or(Error::Malformed { field: "quote.prices", why: "not a list" })?;
        let prices = prices
            .iter()
            .map(|p| {
                let check = match &p["check"] {
                    Value::Null => Check::None,
                    Value::String(s) => Check::Unchecked(clean(s)),
                    c => Check::Against { source: text(&c["source"], "quote.prices.check.source")?, age_secs: c["ageSecs"].as_u64().ok_or(Error::Malformed { field: "quote.prices.check.ageSecs", why: "not a number" })? },
                };
                Ok(Price { asset: text(&p["asset"], "quote.prices.asset")?, usd: text(&p["usd"], "quote.prices.usd")?, source: text(&p["source"], "quote.prices.source")?, age_secs: p["ageSecs"].as_u64(), check })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Quote {
            id,
            from: text(&q["from"], "quote.from")?,
            to: text(&q["to"], "quote.to")?,
            amount_in: units(&q["amountIn"], "quote.amountIn")?,
            amount_out: units(&q["amountOut"], "quote.amountOut")?,
            in_text: text(&q["in"], "quote.in")?,
            out_text: text(&q["out"], "quote.out")?,
            usd: text(&q["usd"], "quote.usd")?,
            spread_bps: q["spreadBps"].as_u64().and_then(|x| u32::try_from(x).ok()).ok_or(Error::Malformed { field: "quote.spreadBps", why: "not a number" })?,
            expires: q["expires"].as_u64().ok_or(Error::Malformed { field: "quote.expires", why: "not a number" })?,
            house,
            prices,
            attribution: q["attribution"].as_str().map(clean),
        })
    }

    /// Whether the quote is for what was asked: the pair and the amount paid.
    pub fn is_for(&self, from: &str, to: &str, amount_in: u128) -> bool {
        self.from == from && self.to == to && self.amount_in == amount_in
    }

    /// The seconds the quote still holds at the chain's time `chain_now` (the latest block's
    /// timestamp, never the machine's clock); 0 once expired.
    pub fn secs_left(&self, chain_now: u64) -> u64 {
        self.expires.saturating_sub(chain_now)
    }

    /// Whether the quote may still be paid at the chain's time `chain_now`.
    pub fn is_live(&self, chain_now: u64) -> bool {
        self.secs_left(chain_now) > 0
    }

    /// The spread in percent, two decimals ("1.50%").
    pub fn spread_text(&self) -> String {
        format!("{}.{:02}%", self.spread_bps / 100, self.spread_bps % 100)
    }

    /// The sources and their ages: "tzZEC 45.5 USD from …, 812 s old (checked against …); pUSD 1 USD from …".
    pub fn sources(&self) -> String {
        let legs: Vec<String> = self
            .prices
            .iter()
            .map(|p| {
                let age = p.age_secs.map(|s| format!(", {s} s old")).unwrap_or_default();
                let chk = match &p.check {
                    Check::None => String::new(),
                    Check::Unchecked(w) => format!(" ({w})"),
                    Check::Against { source, age_secs } => format!(" (checked against {source}, {age_secs} s old)"),
                };
                format!("{} {} USD from {}{age}{chk}", p.asset, p.usd, p.source)
            })
            .collect();
        legs.join("; ")
    }

    /// The quote in one line, as the tab's log writes it (pools.js `quote`): the amounts, the
    /// spread, the value, the sources and their ages, the expiry in chain time.
    pub fn line(&self) -> String {
        let attribution = self.attribution.as_ref().map(|a| format!(". {a}")).unwrap_or_default();
        format!("quote: {} {} for {} {} (spread {}, about {} USD); {}; valid until block time {}{attribution}", self.in_text, self.from, self.out_text, self.to, self.spread_text(), self.usd, self.sources(), self.expires)
    }

    /// The price, said once ("1 tzZEC = 45.0450 pUSD"), from the amounts in their decimal text;
    /// `None` when an amount is zero or not a plain decimal.
    pub fn price_text(&self) -> Option<String> {
        let num = |s: &str| -> Option<(u128, u32)> {
            let (i, f) = s.split_once('.').unwrap_or((s, ""));
            if i.is_empty() || f.len() > 30 || !i.bytes().chain(f.bytes()).all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some((format!("{i}{f}").parse().ok()?, f.len() as u32))
        };
        let ((a, da), (b, db)) = (num(&self.in_text)?, num(&self.out_text)?);
        if a == 0 || b == 0 {
            return None;
        }
        // out / in with 4 decimals: b·10^da·10^4 / (a·10^db), in u128 while it fits.
        let n = b.checked_mul(10u128.checked_pow(da + 4)?)?;
        let d = a.checked_mul(10u128.checked_pow(db)?)?;
        let r = n / d;
        Some(format!("1 {} = {}.{:04} {}", self.from, r / 10_000, r % 10_000, self.to))
    }
}

#[cfg(test)]
mod tests_house_len {
    use super::*;
    #[test]
    fn a_full_length_house_address_is_kept_whole() {
        let long = format!("p00rpool1{}", "q".repeat(2005));
        let q = serde_json::json!({"id": "0123456789abcdef01234567", "from": "tzZEC", "to": "pUSD", "amountIn": "10000000", "amountOut": "4512345",
            "in": "0.1", "out": "4.512345", "usd": "4.58", "spreadBps": 150, "expires": 1, "house": long, "prices": []});
        assert_eq!(Quote::parse(&q).unwrap().house.len(), 2014);
        let bad = serde_json::json!({"id": "x", "from": "a", "to": "b", "amountIn": "1", "amountOut": "1", "in": "1", "out": "1", "usd": "1", "spreadBps": 1, "expires": 1, "house": "p00rpool1 <b>", "prices": []});
        assert!(Quote::parse(&bad).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use serde_json::json;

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

    #[test]
    fn bodies_as_the_tab() {
        assert_eq!(quote_body("p00r-0123456789abcdef0123456789abcdef", "tzZEC", "pUSD", 10_000_000, "p00rpool1full"), r#"{"v":1,"code":"p00r-0123456789abcdef0123456789abcdef","op":"quote","from":"tzZEC","to":"pUSD","amountIn":"10000000","payTo":"p00rpool1full"}"#);
        assert_eq!(settle_body("c0de", "0123", "0xab"), r#"{"v":1,"code":"c0de","op":"settle","quote":"0123","tx":"0xab"}"#);
        // Escaped, never spliced: a quote in a field stays inside its string.
        assert_eq!(settle_body("a\"b", "q", "t"), r#"{"v":1,"code":"a\"b","op":"settle","quote":"q","tx":"t"}"#);
        let v: Value = serde_json::from_str(&quote_body("c\"x", "a", "b", 1, "p")).unwrap();
        assert_eq!(v["code"], "c\"x");
    }

    #[test]
    fn parses_the_desks_quote() {
        let q = Quote::parse(&quote()).unwrap();
        assert_eq!((q.amount_in, q.amount_out, q.spread_bps, q.expires), (10_000_000, 4_512_345, 150, 1_765_000_300));
        assert_eq!((q.from.as_str(), q.to.as_str(), q.house.as_str()), ("tzZEC", "pUSD", "p00rpool1house"));
        assert_eq!(q.prices.len(), 2);
        assert_eq!(q.prices[0].age_secs, Some(812));
        assert_eq!(q.prices[1].age_secs, None);
        assert_eq!(q.prices[0].check, Check::None);
        assert!(q.is_for("tzZEC", "pUSD", 10_000_000));
        assert!(!q.is_for("tzZEC", "pUSD", 10_000_001) && !q.is_for("pUSD", "tzZEC", 10_000_000));
        assert_eq!(q.spread_text(), "1.50%");
        assert_eq!(q.price_text().unwrap(), "1 tzZEC = 45.1234 pUSD");
    }

    #[test]
    fn refuses_a_quote_without_its_parts() {
        for k in ["id", "house", "amountIn", "amountOut", "expires", "spreadBps", "prices"] {
            let mut q = quote();
            q.as_object_mut().unwrap().remove(k);
            assert!(Quote::parse(&q).is_err(), "{k}");
        }
        let mut q = quote();
        q["amountIn"] = json!("-1");
        assert!(Quote::parse(&q).is_err());
        q["amountIn"] = json!(10);
        assert!(Quote::parse(&q).is_err());
        let mut q = quote();
        q["house"] = json!("");
        assert!(Quote::parse(&q).is_err());
    }

    #[test]
    fn time_left_by_the_chains_clock() {
        let q = Quote::parse(&quote()).unwrap();
        assert_eq!(q.secs_left(1_765_000_270), 30);
        assert!(q.is_live(1_765_000_299));
        assert_eq!(q.secs_left(1_765_000_300), 0);
        assert!(!q.is_live(1_765_000_300));
        assert!(!q.is_live(1_765_009_999));
        assert_eq!(q.secs_left(0), 1_765_000_300);
    }

    #[test]
    fn one_line_as_the_tab() {
        let q = Quote::parse(&quote()).unwrap();
        assert_eq!(q.line(), "quote: 0.1 tzZEC for 4.512345 pUSD (spread 1.50%, about 4.55 USD); tzZEC 45.5 USD from Chainlink ZEC/USD (Base mainnet), 812 s old; pUSD 1 USD from usd:1; valid until block time 1765000300");
        let mut v = quote();
        v["prices"][0]["check"] = json!({"source": "CoinGecko", "ageSecs": 40});
        v["prices"][1]["check"] = json!("unchecked: the second source is down or stale");
        v["attribution"] = json!("Powered by CoinGecko");
        v["prices"][0]["source"] = json!("feed\u{7}\nX");
        let q = Quote::parse(&v).unwrap();
        assert_eq!(q.prices[0].check, Check::Against { source: "CoinGecko".to_string(), age_secs: 40 });
        let l = q.line();
        assert!(l.contains("from feedX, 812 s old (checked against CoinGecko, 40 s old)") && l.contains("(unchecked: the second source is down or stale)") && l.ends_with(". Powered by CoinGecko"), "{l}");
    }
}
