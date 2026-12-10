//! The **reference price** (`an internal record` §6; DECISIONS 2026-12-05 "p00l
//! liquidity design accepted", item 4). **Test networks only**, like the swap desk that reads it;
//! mainnet keeps no off-chain price oracle and no contract reads this. Stage: local testing.
//!
//! **The rule.** N sources: the asset's on-chain feed (the swap desk's `SWAPDESK_PRICES` source,
//! the **anchor**) and up to five exchange or aggregator sources. Drop a source with no answer, or
//! one older than its freshness limit (exchange prices [`EXCHANGE_MAX_AGE`] = 60 s; the feed its
//! own heartbeat plus a margin, checked where it is read). Take the median of the fresh ones (the
//! lower middle for an even count, as the model). Count the sources within the bound of it (the
//! pair's spread, `|x - m| / min(x, m)`). Give a price only if at least `k` agree, they are a
//! majority of the fresh sources, and the anchor is fresh and agrees. Otherwise **fail closed**:
//! [`evaluate`] returns a [`Halt`] with its reason, the desk and automatic makers stop quoting.
//! With no exchange source configured the rule is 1 of 1 plus the anchor, which is the desk's
//! behaviour before this module (the feed alone prices).
//!
//! **Sources are off by default.** Each exchange API votes only once the founder has accepted its
//! terms, named in `REFPRICE_TERMS_ACCEPTED` (DECISIONS 2026-12-05; Binance Vision stays history
//! only and is not a source here). `REFPRICE_SOURCES` lists the voters: `coinbase`, `kraken`,
//! `binance` (its USDT pair taken as USD; a stablecoin dislocation then makes it disagree and the
//! rule halts rather than misprices), `coingecko`; and `loopback-N`, a fake server in Coinbase's
//! shape, accepted on the local chains only (the tests' and `web/app/run-makers.sh`'s); and
//! **on-chain voters** `chainlink-<chain>` ([`ChainFeed`]): Chainlink feeds of the same assets on
//! another chain, `REFPRICE_CHAIN_<NAME>` (its id), `REFPRICE_FEEDS_<NAME>` (`ZEC=0xADDR:MAXAGE,…`,
//! each address from Chainlink's own directory, the age limit its heartbeat plus a margin),
//! `REFPRICE_RPCS_<NAME>` (two keyless RPCs at least, `REFPRICE_RPC_AGREE_<NAME>` = 2 agreeing at
//! one block); they vote once `chainlink` is in `REFPRICE_TERMS_ACCEPTED` (DECISIONS 2026-12-05,
//! the test stages only). One feed contract is one voter: a contract named twice, or an asset's
//! own feed (the anchor), is refused. Chainlink feeds share an operator network, so their errors
//! are correlated: they add fresh voters, not independence. On 84532
//! every source is read over the worker's private read route (embedded Tor or SOCKS_PROXY), https
//! only; on a local chain only loopback URLs (`REFPRICE_URL_<NAME>`); nowhere else.
//!
//! **What is kept.** The parsed price and its time of each source's latest good read, in memory;
//! the raw bodies are dropped once parsed; nothing of them is logged or stored (CoinGecko's and
//! the exchanges' terms forbid republishing). Logs name a source and a reason, never a price.

use crate::swapdesk::{agree, check_feed, PriceCheck, Price, Refusal, RemoteFeeds, DEMO_CHAIN, LOCAL_CHAINS};
use alloy_primitives::{Address, U256};
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::collections::HashMap;

/// An exchange or aggregator price older than this is not fresh (model §6).
pub const EXCHANGE_MAX_AGE: u64 = 60;
/// How often a source is read, at most (one request per base asset).
pub const POLL_SECS: u64 = 20;
/// The refusal code a halt gives a quote.
pub const HALT: Refusal = "reference_halt";
/// The voters the code knows. Each needs the founder's acceptance of its terms.
pub const KNOWN: [&str; 4] = ["coinbase", "kraken", "binance", "coingecko"];

/// One source's reading for one asset.
#[derive(Clone, Debug, PartialEq)]
pub struct Obs {
    pub source: String,
    /// The on-chain feed (the anchor).
    pub anchor: bool,
    /// USD at 18 decimals; `None`: no answer (down, missing, malformed).
    pub usd_e18: Option<U256>,
    /// Seconds since the source's own timestamp (or since the read, when it gives none).
    pub age: u64,
    pub max_age: u64,
}

impl Obs {
    fn fresh(&self) -> Option<U256> {
        self.usd_e18.filter(|p| !p.is_zero() && self.age <= self.max_age)
    }
}

/// `k` and the bound; the anchor is always required (model §7, "3 of 5 + A").
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rule {
    pub min_agree: usize,
    pub bound_bps: u32,
    pub anchor: bool,
}

/// A price the rule accepts: the median, and how many of how many fresh sources agree.
#[derive(Clone, Debug, PartialEq)]
pub struct Reference {
    pub usd_e18: U256,
    pub agree: usize,
    pub fresh: usize,
    pub of: usize,
}

/// Why the rule refuses a price (fail closed).
#[derive(Clone, Debug, PartialEq)]
pub enum Halt {
    /// No source answered with a fresh price.
    NoFreshSource,
    /// Fewer than `need` sources agree with the median.
    TooFewAgree { agree: usize, need: usize, fresh: usize, of: usize },
    /// The agreeing sources are not a majority of the fresh ones.
    NoMajority { agree: usize, fresh: usize },
    /// The on-chain feed is down, missing or past its age limit.
    AnchorStale,
    /// The on-chain feed is fresh but outside the bound of the median.
    AnchorDisagrees,
}

impl Halt {
    /// One line for the refusal's detail and the log: counts and kinds, never a price.
    pub fn reason(&self) -> String {
        match self {
            Halt::NoFreshSource => "no source fresh".into(),
            Halt::TooFewAgree { agree, need, fresh, of } => format!("{agree} of {of} sources agree ({fresh} fresh), {need} needed"),
            Halt::NoMajority { agree, fresh } => format!("{agree} agreeing is no majority of {fresh} fresh sources"),
            Halt::AnchorStale => "the on-chain feed is stale or missing".into(),
            Halt::AnchorDisagrees => "the on-chain feed disagrees with the median".into(),
        }
    }
    /// A short code per kind, for counts in the log.
    pub fn kind(&self) -> &'static str {
        match self {
            Halt::NoFreshSource => "no_fresh",
            Halt::TooFewAgree { .. } => "too_few_agree",
            Halt::NoMajority { .. } => "no_majority",
            Halt::AnchorStale => "anchor_stale",
            Halt::AnchorDisagrees => "anchor_disagrees",
        }
    }
}

/// The rule (module docs). Pure: no clock, no network.
pub fn evaluate(obs: &[Obs], rule: &Rule) -> std::result::Result<Reference, Halt> {
    let mut v: Vec<U256> = obs.iter().filter_map(Obs::fresh).collect();
    if v.is_empty() {
        return Err(if rule.anchor { Halt::AnchorStale } else { Halt::NoFreshSource });
    }
    v.sort();
    let med = v[(v.len() - 1) / 2];
    let n_agree = v.iter().filter(|x| agree(**x, med, rule.bound_bps)).count();
    if n_agree < rule.min_agree {
        return Err(Halt::TooFewAgree { agree: n_agree, need: rule.min_agree, fresh: v.len(), of: obs.len() });
    }
    if 2 * n_agree <= v.len() {
        return Err(Halt::NoMajority { agree: n_agree, fresh: v.len() });
    }
    if rule.anchor {
        match obs.iter().find(|o| o.anchor).and_then(Obs::fresh) {
            None => return Err(Halt::AnchorStale),
            Some(a) if !agree(a, med, rule.bound_bps) => return Err(Halt::AnchorDisagrees),
            Some(_) => {}
        }
    }
    Ok(Reference { usd_e18: med, agree: n_agree, fresh: v.len(), of: obs.len() })
}

// ------------------------------------------------------------------ sources

/// How a source's body reads.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Shape {
    /// `{"price":"…","time":"2026-12-05T10:00:00.123Z",…}` (Coinbase Exchange's ticker; also the
    /// `loopback-N` fakes).
    Coinbase,
    /// `{"error":[],"result":{"XZECZUSD":{"c":["…","…"],…}}}` (Kraken's Ticker; no time: the read's).
    Kraken,
    /// `{"symbol":"ZECUSDT","price":"…"}` (Binance's ticker/price; no time: the read's).
    Binance,
}

/// Parses one body to (USD at 18 decimals, the source's own unix time if it gives one).
pub fn parse(shape: Shape, body: &str) -> Result<(U256, Option<u64>)> {
    let v: Value = serde_json::from_str(body).context("not JSON")?;
    let dec = |x: &Value| -> Result<U256> {
        let s = x.as_str().context("a price as text")?;
        let p = crate::budget::parse_units(s, 18)?;
        anyhow::ensure!(p > 0, "a price above 0");
        Ok(U256::from(p))
    };
    match shape {
        Shape::Coinbase => Ok((dec(&v["price"])?, Some(rfc3339(v["time"].as_str().context("time")?)?))),
        Shape::Kraken => {
            anyhow::ensure!(v["error"].as_array().is_some_and(|e| e.is_empty()), "kraken: an error");
            let r = v["result"].as_object().context("result")?;
            anyhow::ensure!(r.len() == 1, "kraken: one pair");
            let (_, t) = r.iter().next().expect("one");
            Ok((dec(&t["c"][0])?, None))
        }
        Shape::Binance => Ok((dec(&v["price"])?, None)),
    }
}

/// `YYYY-MM-DDTHH:MM:SS[.fff]Z` to unix seconds (UTC only).
pub fn rfc3339(s: &str) -> Result<u64> {
    let b = s.as_bytes();
    anyhow::ensure!(b.len() >= 20 && b[4] == b'-' && b[7] == b'-' && b[10] == b'T' && b[13] == b':' && b[16] == b':' && s.ends_with('Z'), "time: {s:?}");
    let n = |a: usize, z: usize| -> Result<i64> { s[a..z].parse::<i64>().map_err(|_| anyhow::anyhow!("time: {s:?}")) };
    let (y, m, d, hh, mm, ss) = (n(0, 4)?, n(5, 7)?, n(8, 10)?, n(11, 13)?, n(14, 16)?, n(17, 19)?);
    anyhow::ensure!((1..=12).contains(&m) && (1..=31).contains(&d) && hh < 24 && mm < 60 && ss < 61, "time: {s:?}");
    // Howard Hinnant's days_from_civil.
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400 + hh * 3600 + mm * 60 + ss).context("time before 1970")
}

/// One polled HTTP source: per base asset ("ZEC") a URL; the latest good read of each.
pub struct Ticker {
    name: &'static str,
    shape: Shape,
    urls: HashMap<String, String>,
    last: HashMap<String, (U256, u64)>,
    next: HashMap<String, u64>,
    pub calls: u32,
}

impl Ticker {
    pub fn new(name: &'static str, shape: Shape, urls: HashMap<String, String>) -> Self {
        Ticker { name, shape, urls, last: HashMap::new(), next: HashMap::new(), calls: 0 }
    }
}

impl PriceCheck for Ticker {
    fn name(&self) -> &'static str {
        self.name
    }
    fn usd(&mut self, base: &str, unix_now: u64) -> Option<(U256, u64)> {
        let url = self.urls.get(base)?.clone();
        if unix_now >= self.next.get(base).copied().unwrap_or(0) {
            self.calls += 1;
            self.next.insert(base.to_string(), unix_now + POLL_SECS);
            let got = crate::net::agent_for(&url)
                .get(&url)
                .call()
                .map_err(anyhow::Error::from)
                .and_then(|mut r| Ok(r.body_mut().with_config().limit(64 * 1024).read_to_string()?))
                .and_then(|body| parse(self.shape, &body));
            match got {
                Ok((p, t)) => {
                    self.last.insert(base.to_string(), (p, t.unwrap_or(unix_now)));
                }
                Err(_) => {
                    self.last.remove(base);
                }
            }
        }
        let (p, t) = *self.last.get(base)?;
        if t > unix_now + crate::swapdesk::FUTURE_SKEW {
            return None;
        }
        Some((p, unix_now.saturating_sub(t)))
    }
}

/// The default URL of a known source for base asset `b` ("ZEC").
pub fn default_url(name: &str, b: &str) -> Option<String> {
    Some(match name {
        "coinbase" => format!("https://api.exchange.coinbase.com/products/{b}-USD/ticker"),
        "kraken" => format!("https://api.kraken.com/0/public/Ticker?pair={b}USD"),
        "binance" => format!("https://api.binance.com/api/v3/ticker/price?symbol={b}USDT"),
        _ => return None,
    })
}

/// CoinGecko's ids for the base assets the demo prices.
pub fn coingecko_id(b: &str) -> Option<&'static str> {
    Some(match b {
        "ZEC" => "zcash",
        "ETH" => "ethereum",
        "BTC" => "bitcoin",
        _ => return None,
    })
}

/// Adapts CoinGecko (ids) to base assets.
struct ByBase {
    inner: crate::swapdesk::CoinGecko,
}

impl PriceCheck for ByBase {
    fn name(&self) -> &'static str {
        "coingecko"
    }
    fn usd(&mut self, base: &str, unix_now: u64) -> Option<(U256, u64)> {
        self.inner.usd(coingecko_id(base)?, unix_now)
    }
}

/// One Chainlink feed a [`ChainFeed`] reads for a base asset.
#[derive(Clone, Debug, PartialEq)]
pub struct FeedVoter {
    pub addr: Address,
    /// Its heartbeat plus a margin, from its row in Chainlink's directory.
    pub max_age: u64,
}

/// Opens the reader of a [`ChainFeed`]: the real one checks each RPC's chain id
/// ([`crate::swapdesk::MainnetRpc::connect_chain`]); the tests give a fake.
pub type Connect = Box<dyn FnMut() -> Result<Box<dyn RemoteFeeds>>>;

/// An on-chain voter: Chainlink feeds of the base assets on one chain other than the anchor's
/// (`chainlink-eth`, `chainlink-arb`, ...), read with `eth_call` from distinct keyless RPCs that
/// must agree at one block (src/rpc.rs `call_agreed`). Each feed contract is one voter; feeds on
/// several chains share Chainlink's operator network and its data providers, so their errors are
/// correlated (the record counts them so). Before a feed votes its `description()` must be
/// `{base} / USD`; a feed that answers otherwise never votes. Read at most every [`POLL_SECS`];
/// the feed rules of [`check_feed`] apply, with the feed's own age limit.
pub struct ChainFeed {
    name: &'static str,
    pub chain: u64,
    pub feeds: HashMap<String, FeedVoter>,
    connect: Connect,
    reader: Option<Box<dyn RemoteFeeds>>,
    retry: u64,
    checked: HashMap<String, bool>,
    last: HashMap<String, (U256, u64)>,
    next: HashMap<String, u64>,
    pub calls: u32,
}

/// After a failed connect, the next try waits this long.
pub const CONNECT_RETRY_SECS: u64 = 60;

impl ChainFeed {
    pub fn new(name: &'static str, chain: u64, feeds: HashMap<String, FeedVoter>, connect: Connect) -> Self {
        ChainFeed { name, chain, feeds, connect, reader: None, retry: 0, checked: HashMap::new(), last: HashMap::new(), next: HashMap::new(), calls: 0 }
    }

    fn read(&mut self, base: &str, f: &FeedVoter, unix_now: u64) -> Option<(U256, u64)> {
        if self.reader.is_none() {
            if unix_now < self.retry {
                return None;
            }
            match (self.connect)() {
                Ok(r) => self.reader = Some(r),
                Err(_) => {
                    self.retry = unix_now + CONNECT_RETRY_SECS;
                    return None;
                }
            }
        }
        let r = self.reader.as_mut().expect("connected");
        if !self.checked.contains_key(base) {
            let ok = r.description(f.addr).ok()? == format!("{base} / USD");
            self.checked.insert(base.to_string(), ok);
        }
        if !self.checked[base] {
            return None;
        }
        let rd = r.read(f.addr).ok()?;
        let (p, _) = check_feed(&rd, unix_now, f.max_age).ok()?;
        Some((p, rd.updated_at.saturating_to::<u64>()))
    }
}

impl PriceCheck for ChainFeed {
    fn name(&self) -> &'static str {
        self.name
    }
    fn usd(&mut self, base: &str, unix_now: u64) -> Option<(U256, u64)> {
        let f = self.feeds.get(base)?.clone();
        if unix_now >= self.next.get(base).copied().unwrap_or(0) {
            self.calls += 1;
            self.next.insert(base.to_string(), unix_now + POLL_SECS);
            match self.read(base, &f, unix_now) {
                Some(x) => {
                    self.last.insert(base.to_string(), x);
                }
                None => {
                    self.last.remove(base);
                }
            }
        }
        let (p, t) = *self.last.get(base)?;
        Some((p, unix_now.saturating_sub(t)))
    }
    fn max_age(&self, base: &str) -> u64 {
        self.feeds.get(base).map_or(0, |f| f.max_age)
    }
    fn feeds(&self) -> Vec<(u64, Address)> {
        self.feeds.values().map(|f| (self.chain, f.addr)).collect()
    }
}

/// `ZEC=0xADDR:MAXAGE,…` (`REFPRICE_FEEDS_<NAME>`): the feed of each base asset and its age limit.
pub fn parse_feeds(s: &str, what: &str) -> Result<HashMap<String, FeedVoter>> {
    let mut out = HashMap::new();
    for item in s.split(',').map(str::trim).filter(|i| !i.is_empty()) {
        let (b, rest) = item.split_once('=').with_context(|| format!("{what}: BASE=0xADDR:MAXAGE"))?;
        let (a, age) = rest.split_once(':').with_context(|| format!("{what}: BASE=0xADDR:MAXAGE"))?;
        let b = b.trim();
        anyhow::ensure!(!b.is_empty() && b.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()), "{what}: {item}: the base asset in capitals");
        let addr: Address = a.trim().parse().with_context(|| format!("{what}: {item}: an address"))?;
        anyhow::ensure!(addr != Address::ZERO, "{what}: {item}: an address");
        let max_age: u64 = age.trim().parse().with_context(|| format!("{what}: {item}: the age limit in whole seconds"))?;
        anyhow::ensure!((1..=7 * 86_400).contains(&max_age), "{what}: {item}: an age limit of 1 s to 7 days");
        anyhow::ensure!(out.insert(b.to_string(), FeedVoter { addr, max_age }).is_none(), "{what}: {b} twice");
    }
    anyhow::ensure!(!out.is_empty(), "{what}: at least one feed");
    Ok(out)
}

// ------------------------------------------------------------------ the panel

/// The configured voters and the asset map; [`Panel::price`] runs the rule for one leg.
pub struct Panel {
    pub sources: Vec<Box<dyn PriceCheck>>,
    /// Asset symbol ("tzZEC") to base asset ("ZEC"). An asset not here is priced as before
    /// (its feed alone, 1 of 1 + anchor).
    pub bases: HashMap<String, String>,
    pub min_agree: usize,
    /// Halts by kind, since start (logged as counts).
    pub halts: HashMap<&'static str, u64>,
    /// Gives a price, by asset.
    pub given: u64,
}

impl Panel {
    pub fn covers(&self, symbol: &str) -> bool {
        !self.sources.is_empty() && self.bases.contains_key(symbol)
    }

    /// The rule for one leg: the anchor (the leg's feed price, `None` when stale or missing) and
    /// every source's reading of the leg's base asset; `bound_bps` is the pair's spread.
    pub fn price(&mut self, symbol: &str, anchor: Option<&Price>, unix_now: u64, bound_bps: u32) -> std::result::Result<Price, Halt> {
        let base = self.bases.get(symbol).cloned().unwrap_or_default();
        let mut obs = vec![Obs { source: "feed".into(), anchor: true, usd_e18: anchor.map(|p| p.usd_e18), age: anchor.and_then(|p| p.age).unwrap_or(0), max_age: u64::MAX }];
        for s in self.sources.iter_mut() {
            let r = s.usd(&base, unix_now);
            obs.push(Obs { source: s.name().into(), anchor: false, usd_e18: r.map(|x| x.0), age: r.map_or(0, |x| x.1), max_age: s.max_age(&base) });
        }
        let rule = Rule { min_agree: self.min_agree, bound_bps, anchor: true };
        match evaluate(&obs, &rule) {
            Ok(r) => {
                self.given += 1;
                Ok(Price {
                    usd_e18: r.usd_e18,
                    source: format!("reference: median of {} fresh of {} sources, {} agreeing within {bound_bps} bps, the on-chain feed among them", r.fresh, r.of, r.agree),
                    age: Some(obs.iter().filter(|o| o.fresh().is_some()).map(|o| o.age).max().unwrap_or(0)),
                    check: None,
                })
            }
            Err(h) => {
                *self.halts.entry(h.kind()).or_default() += 1;
                Err(h)
            }
        }
    }

    /// Refuses a voter that reads the same feed contract as an anchor (`(chain id, address)` of
    /// each leg's feed): one contract is one voter.
    pub fn check_distinct(&self, anchors: &[(u64, Address)]) -> Result<()> {
        for s in &self.sources {
            for f in s.feeds() {
                anyhow::ensure!(!anchors.contains(&f), "{}: the feed {} on chain {} is also an asset's own feed (the anchor); one feed contract votes once", s.name(), f.1, f.0);
            }
        }
        Ok(())
    }

    pub fn describe(&self) -> Value {
        json!({
            "rule": format!("{} agreeing and a majority of the fresh sources, the on-chain feed fresh and agreeing; exchange prices fresh {EXCHANGE_MAX_AGE} s, on-chain voters within their heartbeat and margin; bound = the pair's spread; fail closed", self.min_agree),
            "sources": std::iter::once("feed".to_string()).chain(self.sources.iter().map(|s| s.name().to_string())).collect::<Vec<_>>(),
            "assets": self.bases.keys().collect::<Vec<_>>(),
        })
    }
}

/// `REFPRICE_*` (module docs). `None` when no source is configured: the desk prices as before.
pub fn from_env(chain_id: u64, get: &dyn Fn(&str) -> Option<String>, private_reads: bool) -> Result<Option<Panel>> {
    let names: Vec<String> = get("REFPRICE_SOURCES").unwrap_or_default().split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    if names.is_empty() {
        return Ok(None);
    }
    let accepted: Vec<String> = get("REFPRICE_TERMS_ACCEPTED").unwrap_or_default().split(',').map(|s| s.trim().to_string()).collect();
    let local = LOCAL_CHAINS.contains(&chain_id);
    anyhow::ensure!(local || chain_id == DEMO_CHAIN, "REFPRICE_SOURCES: the reference price is read on the test networks only (84532, and loopback fakes on a local chain), not on chain {chain_id}");
    anyhow::ensure!(local || private_reads, "REFPRICE_SOURCES: read over the private route only: run with PRIVACY=tor (or SOCKS_PROXY)");
    let mut bases = HashMap::new();
    for item in get("REFPRICE_BASES").unwrap_or_else(|| "tzZEC=ZEC,pETH=ETH,pBTC=BTC".into()).split(',').map(str::trim).filter(|i| !i.is_empty()) {
        let (sym, b) = item.split_once('=').context("REFPRICE_BASES: SYM=BASE")?;
        anyhow::ensure!(!b.is_empty() && b.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()), "REFPRICE_BASES: {item}: the base asset in capitals");
        bases.insert(sym.trim().to_string(), b.trim().to_string());
    }
    let loopback = |u: &str| u.parse::<ureq::http::Uri>().ok().and_then(|u| u.host().map(crate::net::is_loopback)).unwrap_or(false);
    let url_ok = |n: &str, u: &str| -> Result<()> {
        if local {
            anyhow::ensure!(loopback(u), "REFPRICE_URL_{}: on a local chain only a loopback (fake) server", n.to_uppercase());
        } else {
            anyhow::ensure!(u.starts_with("https://") && !loopback(u), "REFPRICE_URL_{}: https on 84532", n.to_uppercase());
        }
        Ok(())
    };
    let mut sources: Vec<Box<dyn PriceCheck>> = vec![];
    let mut seen = std::collections::HashSet::new();
    let mut feed_seen = std::collections::HashSet::new();
    for n in &names {
        anyhow::ensure!(seen.insert(n.clone()), "REFPRICE_SOURCES: {n} twice");
        let set = get(&format!("REFPRICE_URL_{}", n.to_uppercase().replace('-', "_")));
        if let Some(i) = n.strip_prefix("loopback-") {
            anyhow::ensure!(local && i.parse::<u8>().is_ok(), "REFPRICE_SOURCES: {n}: a loopback fake source is for the local chains only");
            let u = set.with_context(|| format!("REFPRICE_URL_{}: the fake server's URL, with {{base}}", n.to_uppercase().replace('-', "_")))?;
            url_ok(n, &u)?;
            let urls = bases.values().map(|b| (b.clone(), u.replace("{base}", b))).collect();
            sources.push(Box::new(Ticker::new(Box::leak(n.clone().into_boxed_str()), Shape::Coinbase, urls)));
            continue;
        }
        if let Some(tag) = n.strip_prefix("chainlink-") {
            anyhow::ensure!(!tag.is_empty() && tag.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()), "REFPRICE_SOURCES: {n}: chainlink-<chain>, lowercase");
            anyhow::ensure!(
                accepted.iter().any(|a| a == "chainlink"),
                "REFPRICE_SOURCES: {n} votes only after the founder accepts Chainlink's terms (add chainlink to REFPRICE_TERMS_ACCEPTED with that acceptance on record)"
            );
            let key = n.to_uppercase().replace('-', "_");
            let chain: u64 = get(&format!("REFPRICE_CHAIN_{key}")).with_context(|| format!("REFPRICE_CHAIN_{key}: the feeds' chain id"))?.trim().parse().with_context(|| format!("REFPRICE_CHAIN_{key}: a chain id"))?;
            anyhow::ensure!(local || (chain != DEMO_CHAIN && !LOCAL_CHAINS.contains(&chain)), "REFPRICE_CHAIN_{key}: a chain with real Chainlink feeds, not {chain}");
            let feeds = parse_feeds(&get(&format!("REFPRICE_FEEDS_{key}")).unwrap_or_default(), &format!("REFPRICE_FEEDS_{key}"))?;
            anyhow::ensure!(feeds.keys().any(|b| bases.values().any(|x| x == b)), "REFPRICE_FEEDS_{key}: no feed of a priced base asset ({})", bases.values().cloned().collect::<Vec<_>>().join(","));
            for f in feeds.values() {
                anyhow::ensure!(feed_seen.insert((chain, f.addr)), "REFPRICE_FEEDS_{key}: the feed {} on chain {chain} is already a voter; one feed contract votes once", f.addr);
            }
            let rpcs: Vec<String> = get(&format!("REFPRICE_RPCS_{key}")).unwrap_or_default().split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            let agree_n: usize = get(&format!("REFPRICE_RPC_AGREE_{key}")).map(|v| v.trim().parse()).transpose().with_context(|| format!("REFPRICE_RPC_AGREE_{key}: a whole number"))?.unwrap_or(2);
            anyhow::ensure!(rpcs.iter().collect::<std::collections::HashSet<_>>().len() == rpcs.len(), "REFPRICE_RPCS_{key}: each RPC once");
            anyhow::ensure!(rpcs.len() >= 2 && (2..=rpcs.len()).contains(&agree_n), "REFPRICE_RPCS_{key}: two RPCs at least, REFPRICE_RPC_AGREE_{key} (2) of them agreeing");
            for u in &rpcs {
                if local {
                    anyhow::ensure!(loopback(u), "REFPRICE_RPCS_{key}: on a local chain only loopback (fake) RPCs");
                } else {
                    anyhow::ensure!(u.starts_with("https://") && !loopback(u), "REFPRICE_RPCS_{key}: https RPCs on 84532");
                }
            }
            let what = format!("REFPRICE_RPCS_{key}");
            let connect: Connect = Box::new(move || Ok(Box::new(crate::swapdesk::MainnetRpc::connect_chain(&rpcs, agree_n, chain, &what)?) as Box<dyn RemoteFeeds>));
            sources.push(Box::new(ChainFeed::new(Box::leak(n.clone().into_boxed_str()), chain, feeds, connect)));
            continue;
        }
        anyhow::ensure!(KNOWN.contains(&n.as_str()), "REFPRICE_SOURCES: unknown source {n} (known: {}, chainlink-<chain>, loopback-N)", KNOWN.join(", "));
        anyhow::ensure!(
            accepted.iter().any(|a| a == n),
            "REFPRICE_SOURCES: {n} votes only after the founder accepts its terms (add it to REFPRICE_TERMS_ACCEPTED with that acceptance on record)"
        );
        let name: &'static str = KNOWN.iter().find(|k| **k == n.as_str()).expect("known");
        if name == "coingecko" {
            let u = set.unwrap_or_else(|| crate::swapdesk::COINGECKO_URL.to_string());
            url_ok(n, &u)?;
            let ids: Vec<String> = bases.values().filter_map(|b| coingecko_id(b).map(str::to_string)).collect();
            sources.push(Box::new(ByBase { inner: crate::swapdesk::CoinGecko::new(&u, &ids) }));
            continue;
        }
        let shape = match name {
            "coinbase" => Shape::Coinbase,
            "kraken" => Shape::Kraken,
            _ => Shape::Binance,
        };
        let mut urls = HashMap::new();
        for b in bases.values() {
            let u = match &set {
                Some(t) => t.replace("{base}", b),
                None => default_url(name, b).expect("known"),
            };
            url_ok(n, &u)?;
            urls.insert(b.clone(), u);
        }
        sources.push(Box::new(Ticker::new(name, shape, urls)));
    }
    let min_agree: usize = get("REFPRICE_MIN_AGREE").map(|v| v.trim().parse()).transpose().context("REFPRICE_MIN_AGREE: a whole number")?.unwrap_or(3);
    anyhow::ensure!(min_agree >= 2, "REFPRICE_MIN_AGREE: at least 2 when sources vote (1 of 1 is the feed alone: leave REFPRICE_SOURCES unset)");
    anyhow::ensure!(sources.len() + 1 >= min_agree, "REFPRICE_MIN_AGREE {min_agree} needs at least {min_agree} voters (the feed and {} sources); {} configured", min_agree - 1, sources.len());
    Ok(Some(Panel { sources, bases, min_agree, halts: HashMap::new(), given: 0 }))
}

#[cfg(test)]
mod tests;
