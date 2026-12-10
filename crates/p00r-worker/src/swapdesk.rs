//! The demo's **S0 swap desk** (`swap-desk` role; roadmap B5b and B5c, stage gate L-22,
//! `an internal record`). **Test networks only**: it reads prices from feeds or a
//! configured test price, which is an off-chain decision about on-chain value; it refuses every
//! mainnet chain id, and mainnet keeps the rule of no off-chain price oracle (DECISIONS
//! 2026-11-30). The demo assets (test zZEC, pUSD, pBTC, pETH) have no value.
//!
//! **Flow.** Two ordinary private transfers in the demo pool, no contract change:
//! 1. `quote`: the visitor names a pair, an amount of A and its pool address. The desk prices
//!    both legs in USD, refuses on a stale, missing or malformed price, applies the pair's spread
//!    and the limits, reserves the house's notes of B, and answers the amount of B, the expiry
//!    and the house's pool address.
//! 2. The visitor sends A to the house's pool address by a private transfer (through the pool
//!    relayer, as any transfer).
//! 3. `settle`: the visitor names the quote and the transaction. The desk reads its receipt,
//!    finds the house's new note of A at one of that transaction's two leaves (by trial
//!    decryption in its own pool wallet), checks the block's time against the expiry, and sends
//!    B back by a private transfer it proves itself (`pool-house`, the tab's wallet built
//!    natively) and sends from its own key. A payment that lands after the expiry is paid back
//!    in A, the same amount (design Q5): a visitor never gets B at a stale rate.
//!
//! **The P2 split pool** (`PrivatePoolV2Split`, DECISIONS 2026-12-07; `SWAPDESK_SPLIT`, read from
//! the pool's `LOCK_BLOCKS()` when unset): the pool takes a spend only in two transactions, so
//! the payout is part 1 then part 2 from the desk's key ([`send_split`]), proved by a P2 build of
//! `pool-house` (the desk refuses another at start). The visitor's payment is read from part 2's
//! receipt, where its `Transacted` (the new leaves) is.
//!
//! **Prices** (`SWAPDESK_PRICES`, one source per asset; design §3): `feed:0xADDR:MAXAGE` is an
//! aggregator with Chainlink's read side (`decimals`, `latestRoundData`), refused unless the
//! answer is above 0, `updatedAt` is set, not ahead of the chain by more than 60 s and at most
//! MAXAGE seconds old (per feed: the feed's heartbeat plus a margin, 1,500 s for the Base test
//! network's ETH/USD and BTC/USD), and `answeredInRound >= roundId`; the decimals are read, never
//! assumed. `usd:1` is pUSD's definition. `test:828.34` is a **configured test price**, labelled
//! as such in every quote, never a market price, and accepted on the local chains only.
//!
//! **ZEC** (roadmap B5g; DECISIONS 2026-12-02): the Base test network has no ZEC/USD feed, so
//! `mainnet-feed:0xADDR:MAXAGE:ZEC` reads Chainlink's ZEC/USD on **Base mainnet** (chain 8453),
//! read-only, from the RPCs in `SWAPDESK_FEED_RPCS` (two at least, https, over the worker's private
//! read route on 84532) of which `SWAPDESK_FEED_MIN_AGREE` (2) must give the same answer at one
//! block (src/rpc.rs `call_agreed`). At start every RPC must answer `eth_chainId` = 8453 and the
//! feed's `description()` must be `ZEC / USD`, or the desk does not start. The same feed rules as
//! above, the age against this host's clock (MAXAGE: the feed's 24 h heartbeat plus a margin); one
//! read serves quotes for [`REMOTE_POLL_SECS`]. The quote labels the leg "Chainlink ZEC/USD (Base
//! mainnet)" with its age. Nothing is signed or sent there; the desk itself still refuses every
//! mainnet chain id. On a local chain only loopback RPCs (the tests' fake) are accepted.
//!
//! **The second source** (roadmap B5f; design §3 and §4): on the Base test network (84532) every
//! feed-priced asset named in `SWAPDESK_CHECK_IDS` (`pETH=ethereum,pBTC=bitcoin`) is cross-checked
//! against CoinGecko's keyless public API (`SWAPDESK_CHECK_URL`, its `simple/price`), read over
//! the worker's read route (embedded Tor with `PRIVACY=tor`, or SOCKS_PROXY; src/net.rs), at most
//! once every 60 s for all ids in one call, backing off on errors. A read counts while it was
//! fetched at most 120 s ago and CoinGecko's `last_updated_at` is at most 300 s old. **The bound
//! is the pair's spread** (by default 50 bps, 100 with tzZEC; see Quote): when the two sources differ by more,
//! `|a - b| / min(a, b)`, the desk refuses (`sources_disagree`). When the second source is down
//! or stale the feed alone prices (design §3 rule 1), and the quote says the leg is unchecked.
//! The quoted mid is always the feed's. CoinGecko's terms forbid storing, republishing or
//! redistributing its data: the parsed numbers stay in this process's memory, the raw body is
//! dropped once parsed, nothing of it is logged, stored or shown; a quote names the source, its
//! age and "Powered by CoinGecko". Off on every other chain id; on a local one (31337, 31338)
//! only with a loopback `SWAPDESK_CHECK_URL` (the tests' fake server).
//!
//! **The house's pool seed** (B5f): `SWAPDESK_SEED_KEYSTORE`, the 64-byte seed encrypted like a
//! hot key (`p00r-worker swap-seed PATH`: keystore v3, scrypt; src/evmkey.rs), opened with the
//! hot key's password (`KEYSTORE_PASSWORD_FILE`, systemd's credential, or the key agent with
//! `KEYSTORE_PASSWORD_FROM=agent`). A plain `SWAPDESK_SEED_FILE` (0x hex) is refused on every
//! chain id but the local ones (31337, 31338).
//!
//! **At rest** (B5f): the open quotes, the payments already used, the per-visitor and per-desk day
//! counts and the recent demo swaps are one sealed blob, `swapdesk.p00rs` in the data directory
//! (LP_DATA), under the desk's hot key (src/journal.rs; the anvil dev accounts get the sim's
//! public fixture key), bound to the chain id and the pool. Written atomically on every change;
//! each write drops what is past retention (4 days after a quote's expiry or a used payment's
//! block time; the visitors' counts of earlier UTC days). So a payment that lands across a
//! restart still settles. A store that does not open (another key, or altered) stops the desk.
//! A payment whose quote is gone is paid back by hand (`SWAPDESK_REFUND`, the worker README).
//!
//! **Quote.** `out = floor(in x P_A x 10^dec_B x (10000 - s) / (P_B x 10^dec_A x 10000))`, prices
//! scaled to 18 decimals; `s` is the pair's spread: the larger of the two assets' spreads, each
//! asset's from `SWAPDESK_ASSET_SPREADS` (`SYM=BPS,…`, unset by default), else
//! `SWAPDESK_WIDE_SPREAD_BPS` (100) when it is in `SWAPDESK_WIDE` (tzZEC), else
//! `SWAPDESK_SPREAD_BPS` (50). The 84532 settings (`config/swapdesk/basetest.env`) set ZEC 150, ETH
//! 70 and BTC 80 from the backfilled week (DECISIONS 2026-12-05). Rounding favours the house. ZEC's 100 bps is
//! measured (B5g, `tools/econ/zecmoves-2026-12-02.json`): 30 days of 5-minute moves give a p95
//! 300 s move of 0.82% (the design's rule: 0.9%), and a quote priced from a feed that moves only
//! past 0.5% misses the market by 0.93% at p95 over 300 s, so 1.0%.
//!
//! **Limits** (design §6), keyed on the visitor's code (never an address or a note), reset at
//! 00:00 UTC, kept in the sealed store: value of one swap 1 to 1,000 USD, 2,000 USD and 10
//! swaps a visitor a day, one quote every 5 s and 200 a day, one open quote (a new one replaces
//! it), test zZEC paid to a visitor a day (0.1), and what the desk pays out a day per asset.
//!
//! **Endpoint** (loopback or unix socket only; the web box proxies it): `POST /v1/swap` with
//! `{"v":1,"op":"quote"|"settle",…}`; `GET /v1/swap/desk` (pairs, sources, spreads, limits, the
//! house's pool address) and `GET /v1/swap/recent` (the explorer's demo swaps: pair, amounts,
//! spread, the house's payout transaction; no code, no visitor address). Logs carry a request
//! tag, the operation and the outcome, never a code, an address or an amount.

use crate::rpc::Evm;
use alloy_primitives::{Address, B256, I256, U256};
use alloy_sol_types::SolCall;
use anyhow::{Context, Result};
use k256::elliptic_curve::zeroize::Zeroizing;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;
use std::path::PathBuf;

alloy_sol_types::sol! {
    /// The read side of Chainlink's AggregatorV3Interface.
    interface IAggregatorV3 {
        function description() external view returns (string);
        function decimals() external view returns (uint8);
        function latestRoundData() external view returns (uint80 roundId, int256 answer, uint256 startedAt, uint256 updatedAt, uint80 answeredInRound);
    }
}

use crate::poolrelay::{IPrivatePool, IPrivatePoolV2Split};

alloy_sol_types::sol! {
    /// What the desk reads and calls on the P2 split pool (`PrivatePoolV2Split`) besides its two
    /// parts (src/poolrelay.rs `IPrivatePoolV2Split`).
    interface ISplitPool {
        function LOCK_BLOCKS() external view returns (uint256);
        function nullifierSpent(uint256 nullifier) external view returns (bool);
        function clearExpired(bytes32 key, bytes32 stateHash, uint256 nf0, uint256 nf1, uint256 until) external;
        event TransactBegun(bytes32 indexed key, uint256 nullifier0, uint256 nullifier1, uint256 until, bytes32 stateHash);
    }
}

/// `Transacted(uint256,uint256,uint256,uint256,uint256,uint256,bytes,bytes)`: topic 0.
pub fn transacted_topic() -> B256 {
    alloy_primitives::keccak256("Transacted(uint256,uint256,uint256,uint256,uint256,uint256,bytes,bytes)")
}

/// The request path.
pub const PATH: &str = "/v1/swap";
/// A feed's `updatedAt` may run ahead of the latest block by at most this (clock skew).
pub const FUTURE_SKEW: u64 = 60;
/// Demo swaps kept for the explorer.
pub const RECENT: usize = 200;
const E18: u128 = 1_000_000_000_000_000_000;
/// The local (anvil) chain ids: the only ones where a plain seed file or a loopback second
/// source is accepted (KnownChains.isLocal).
pub const LOCAL_CHAINS: [u64; 2] = [31337, 31338];
/// The Base test network: the only public chain where the desk reads its second source.
pub const DEMO_CHAIN: u64 = 84532;
/// CoinGecko's keyless public price endpoint (design §2).
pub const COINGECKO_URL: &str = "https://api.coingecko.com/api/v3/simple/price";
/// Second-source rules (design §3): one call a minute; a read counts while it was fetched at most
/// 120 s ago and the API's own `last_updated_at` is at most 300 s old.
pub const CHECK_POLL_SECS: u64 = 60;
pub const CHECK_FETCH_AGE: u64 = 120;
pub const CHECK_PRICE_AGE: u64 = 300;
/// What the store keeps past a quote's expiry, or a used payment's block time (BD1p's buffer).
pub const RETAIN_SECS: u64 = 4 * 86_400;
/// The only chain a `mainnet-feed` is read on: Base mainnet (B5g), read-only.
pub const REMOTE_CHAIN: u64 = 8453;
/// One agreed read of a mainnet feed serves quotes for this long.
pub const REMOTE_POLL_SECS: u64 = 30;
/// After a failed read of a mainnet feed, the next try waits this long.
pub const REMOTE_RETRY_SECS: u64 = 5;

/// A refusal code (`[a-z_]`).
pub type Refusal = &'static str;

// ------------------------------------------------------------------ settings

#[derive(Clone, Debug, PartialEq)]
pub enum Source {
    /// An aggregator with Chainlink's read side, and its age limit in seconds.
    Feed { addr: Address, max_age: u64 },
    /// A fixed USD price, 18 decimals: pUSD's definition (`usd`) or a configured test price.
    Fixed { usd_e18: U256, test: bool },
    /// A Chainlink feed on Base mainnet ([`REMOTE_CHAIN`]), read-only from `SWAPDESK_FEED_RPCS`;
    /// its `description()` must be `{base} / USD`.
    Mainnet { addr: Address, max_age: u64, base: String },
}

impl Source {
    /// The quote's label for a mainnet feed: "Chainlink ZEC/USD (Base mainnet)".
    pub fn mainnet_label(base: &str) -> String {
        format!("Chainlink {base}/USD (Base mainnet)")
    }
}

#[derive(Clone, Debug)]
pub struct Asset {
    pub symbol: String,
    pub id: u32,
    pub decimals: u32,
    pub source: Source,
}

#[derive(Clone, Debug)]
pub struct Limits {
    /// USD (18 decimals) of one swap: at least, at most.
    pub swap_min: U256,
    pub swap_max: U256,
    pub day_usd: U256,
    pub swaps_day: u32,
    pub quote_every: u64,
    pub quotes_day: u32,
    /// Base units of an asset paid to one visitor a day (absent: no limit beyond the others).
    pub visitor_out_day: HashMap<String, u128>,
    /// Base units of an asset the desk pays out a day.
    pub desk_out_day: HashMap<String, u128>,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub pool: Address,
    pub from_block: u64,
    pub assets: Vec<Asset>,
    pub spread_bps: u32,
    pub wide_bps: u32,
    pub wide: HashSet<String>,
    /// Per-asset spreads (`SWAPDESK_ASSET_SPREADS`, `SYM=BPS,…`): an asset listed here takes its
    /// own spread instead of the two tiers above; a pair takes the larger of its two legs'.
    pub asset_spreads: HashMap<String, u32>,
    pub quote_secs: u64,
    pub limits: Limits,
    /// Asset symbol to the second source's id (`SWAPDESK_CHECK_IDS`); feed-priced assets only.
    pub check_ids: HashMap<String, String>,
    /// Base mainnet RPCs for `mainnet-feed` sources (`SWAPDESK_FEED_RPCS`), and how many must
    /// give the same answer (`SWAPDESK_FEED_MIN_AGREE`, 2).
    pub feed_rpcs: Vec<String>,
    pub feed_min_agree: usize,
}

impl Config {
    /// One asset's spread: its own (`SWAPDESK_ASSET_SPREADS`), else the wide one if it is in
    /// `SWAPDESK_WIDE`, else the default.
    pub fn asset_spread(&self, symbol: &str) -> u32 {
        match self.asset_spreads.get(symbol) {
            Some(s) => *s,
            None if self.wide.contains(symbol) => self.wide_bps,
            None => self.spread_bps,
        }
    }

    /// A pair's spread: the larger of its legs' (DECISIONS 2026-12-05 "Spreads, the feed bound and
    /// Chainlink for the test stages"). It is also the bound of the leg's price checks (design §4).
    pub fn pair_spread(&self, a: &str, b: &str) -> u32 {
        self.asset_spread(a).max(self.asset_spread(b))
    }
}

/// `SYM=BPS,…` over configured assets, each below 10,000 bps.
pub fn parse_asset_spreads(s: &str, assets: &[Asset]) -> Result<HashMap<String, u32>> {
    let mut out = HashMap::new();
    for item in s.split(',').map(str::trim).filter(|i| !i.is_empty()) {
        let (sym, v) = item.split_once('=').context("SWAPDESK_ASSET_SPREADS: SYM=BPS")?;
        let sym = sym.trim();
        anyhow::ensure!(assets.iter().any(|a| a.symbol == sym), "SWAPDESK_ASSET_SPREADS: {sym} is not a configured asset");
        let v: u32 = v.trim().parse().context("SWAPDESK_ASSET_SPREADS: whole bps")?;
        anyhow::ensure!(v < 10_000, "SWAPDESK_ASSET_SPREADS: {sym}: below 10,000 bps");
        anyhow::ensure!(out.insert(sym.to_string(), v).is_none(), "SWAPDESK_ASSET_SPREADS: {sym} twice");
    }
    Ok(out)
}

impl Limits {
    /// Design §6.
    pub fn demo() -> Self {
        Limits {
            swap_min: U256::from(E18),
            swap_max: U256::from(1_000u128 * E18),
            day_usd: U256::from(2_000u128 * E18),
            swaps_day: 10,
            quote_every: 5,
            quotes_day: 200,
            visitor_out_day: HashMap::from([("tzZEC".to_string(), 10_000_000)]),
            desk_out_day: HashMap::from([
                ("tzZEC".to_string(), 2_000_000_000),
                ("pBTC".to_string(), 200_000_000),
                ("pETH".to_string(), 120 * E18),
            ]),
        }
    }
}

/// `SWAPDESK_PRICES`: `SYM=feed:0xADDR:MAXAGE`, `SYM=mainnet-feed:0xADDR:MAXAGE:BASE`, `SYM=usd:1`
/// or `SYM=test:828.34`, comma-separated.
pub fn parse_sources(s: &str) -> Result<HashMap<String, Source>> {
    let mut m = HashMap::new();
    for item in s.split(',').map(str::trim).filter(|i| !i.is_empty()) {
        let (sym, spec) = item.split_once('=').with_context(|| format!("SWAPDESK_PRICES: {item}: SYM=feed:0xADDR:MAXAGE, SYM=mainnet-feed:0xADDR:MAXAGE:BASE, SYM=usd:1 or SYM=test:PRICE"))?;
        let parts: Vec<&str> = spec.split(':').collect();
        let age = |age: &str| -> Result<u64> {
            let max_age: u64 = age.parse().with_context(|| format!("SWAPDESK_PRICES: {sym}: the age limit in seconds"))?;
            anyhow::ensure!(max_age > 0, "SWAPDESK_PRICES: {sym}: the age limit must be above 0");
            Ok(max_age)
        };
        let addr = |a: &str| -> Result<Address> { a.parse().with_context(|| format!("SWAPDESK_PRICES: {sym}: not an address")) };
        let src = match parts.as_slice() {
            ["feed", a, max_age] => Source::Feed { addr: addr(a)?, max_age: age(max_age)? },
            ["mainnet-feed", a, max_age, base] => {
                anyhow::ensure!(!base.is_empty() && base.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()), "SWAPDESK_PRICES: {sym}: the feed's base asset in capitals (ZEC)");
                Source::Mainnet { addr: addr(a)?, max_age: age(max_age)?, base: base.to_string() }
            }
            ["usd", p] | ["test", p] => {
                let v = crate::budget::parse_units(p, 18).with_context(|| format!("SWAPDESK_PRICES: {sym}: a USD price"))?;
                anyhow::ensure!(v > 0, "SWAPDESK_PRICES: {sym}: a price above 0");
                Source::Fixed { usd_e18: U256::from(v), test: parts[0] == "test" }
            }
            _ => anyhow::bail!("SWAPDESK_PRICES: {item}: SYM=feed:0xADDR:MAXAGE, SYM=mainnet-feed:0xADDR:MAXAGE:BASE, SYM=usd:1 or SYM=test:PRICE"),
        };
        m.insert(sym.trim().to_string(), src);
    }
    Ok(m)
}

/// `SWAPDESK_CHECK_IDS`: `SYM=apiid,…` (CoinGecko's ids: lowercase letters, digits, `-`).
pub fn parse_check_ids(s: &str) -> Result<HashMap<String, String>> {
    let mut m = HashMap::new();
    for item in s.split(',').map(str::trim).filter(|i| !i.is_empty()) {
        let (sym, id) = item.split_once('=').with_context(|| format!("SWAPDESK_CHECK_IDS: {item}: SYM=apiid"))?;
        let id = id.trim();
        anyhow::ensure!(
            !id.is_empty() && id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
            "SWAPDESK_CHECK_IDS: {item}: an id of a-z, 0-9 and -"
        );
        m.insert(sym.trim().to_string(), id.to_string());
    }
    Ok(m)
}

/// `SWAPDESK_ASSETS`: `SYM:ID:DECIMALS,…` (the pool's asset ids).
pub fn parse_assets(s: &str, sources: &HashMap<String, Source>) -> Result<Vec<Asset>> {
    let mut out = vec![];
    for item in s.split(',').map(str::trim).filter(|i| !i.is_empty()) {
        let p: Vec<&str> = item.split(':').collect();
        anyhow::ensure!(p.len() == 3, "SWAPDESK_ASSETS: {item}: SYM:ID:DECIMALS");
        let decimals: u32 = p[2].parse().context("SWAPDESK_ASSETS: decimals")?;
        anyhow::ensure!(decimals <= 18, "SWAPDESK_ASSETS: {item}: at most 18 decimals");
        let source = sources.get(p[0]).cloned().with_context(|| format!("SWAPDESK_PRICES has no source for {}", p[0]))?;
        out.push(Asset { symbol: p[0].to_string(), id: p[1].parse().context("SWAPDESK_ASSETS: id")?, decimals, source });
    }
    anyhow::ensure!(out.len() >= 2, "SWAPDESK_ASSETS: at least two assets");
    Ok(out)
}

/// `SYM=AMOUNT,…` in each asset's units (decimal), to base units.
pub fn parse_amounts(s: &str, assets: &[Asset], what: &str) -> Result<HashMap<String, u128>> {
    let mut m = HashMap::new();
    for item in s.split(',').map(str::trim).filter(|i| !i.is_empty()) {
        let (sym, v) = item.split_once('=').with_context(|| format!("{what}: SYM=AMOUNT"))?;
        let a = assets.iter().find(|a| a.symbol == sym.trim()).with_context(|| format!("{what}: unknown asset {sym}"))?;
        m.insert(a.symbol.clone(), crate::budget::parse_units(v, a.decimals).with_context(|| format!("{what}: {sym}"))?);
    }
    Ok(m)
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let get = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let num = |k: &str, d: u64| -> Result<u64> { get(k).map(|v| v.trim().parse().with_context(|| format!("{k} must be a whole number"))).unwrap_or(Ok(d)) };
        let usd = |k: &str, d: &str| -> Result<U256> { Ok(U256::from(crate::budget::parse_units(&get(k).unwrap_or_else(|| d.into()), 18).with_context(|| format!("{k}: USD"))?)) };
        let sources = parse_sources(&get("SWAPDESK_PRICES").context("set SWAPDESK_PRICES (one source per asset)")?)?;
        let assets = parse_assets(&get("SWAPDESK_ASSETS").unwrap_or_else(|| "tzZEC:1:8,pUSD:2:6,pBTC:3:8,pETH:4:18".into()), &sources)?;
        let mut limits = Limits::demo();
        let (lo, hi) = get("SWAPDESK_SWAP_USD").unwrap_or_else(|| "1:1000".into()).split_once(':').map(|(a, b)| (a.to_string(), b.to_string())).context("SWAPDESK_SWAP_USD: MIN:MAX")?;
        limits.swap_min = U256::from(crate::budget::parse_units(&lo, 18)?);
        limits.swap_max = U256::from(crate::budget::parse_units(&hi, 18)?);
        anyhow::ensure!(limits.swap_min > U256::ZERO && limits.swap_min <= limits.swap_max, "SWAPDESK_SWAP_USD: 0 < MIN <= MAX");
        limits.day_usd = usd("SWAPDESK_DAY_USD", "2000")?;
        limits.swaps_day = num("SWAPDESK_SWAPS_DAY", 10)? as u32;
        limits.quote_every = num("SWAPDESK_QUOTE_EVERY", 5)?;
        limits.quotes_day = num("SWAPDESK_QUOTES_DAY", 200)? as u32;
        if let Some(v) = get("SWAPDESK_VISITOR_OUT_DAY") {
            limits.visitor_out_day = parse_amounts(&v, &assets, "SWAPDESK_VISITOR_OUT_DAY")?;
        }
        if let Some(v) = get("SWAPDESK_DESK_OUT_DAY") {
            limits.desk_out_day = parse_amounts(&v, &assets, "SWAPDESK_DESK_OUT_DAY")?;
        }
        let spread_bps = num("SWAPDESK_SPREAD_BPS", 50)? as u32;
        let wide_bps = num("SWAPDESK_WIDE_SPREAD_BPS", 100)? as u32;
        anyhow::ensure!(spread_bps < 10_000 && wide_bps < 10_000, "spreads are below 10,000 bps");
        let asset_spreads = parse_asset_spreads(&get("SWAPDESK_ASSET_SPREADS").unwrap_or_default(), &assets)?;
        Ok(Config {
            pool: get("SWAPDESK_POOL").context("set SWAPDESK_POOL (the demo pool)")?.trim().parse().context("SWAPDESK_POOL: not an address")?,
            from_block: num("SWAPDESK_POOL_FROM", 0)?,
            assets,
            spread_bps,
            wide_bps,
            wide: get("SWAPDESK_WIDE").unwrap_or_else(|| "tzZEC".into()).split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
            asset_spreads,
            quote_secs: num("SWAPDESK_QUOTE_SECS", 120)?,
            limits,
            check_ids: parse_check_ids(&get("SWAPDESK_CHECK_IDS").unwrap_or_else(|| "pETH=ethereum,pBTC=bitcoin".into()))?,
            feed_rpcs: get("SWAPDESK_FEED_RPCS").unwrap_or_default().split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
            feed_min_agree: num("SWAPDESK_FEED_MIN_AGREE", 2)? as usize,
        })
    }
}

// ------------------------------------------------------------------ the chain and the wallet

/// One `latestRoundData()` read and the feed's `decimals()`.
#[derive(Clone, Copy, Debug)]
pub struct FeedRead {
    pub decimals: u8,
    pub round: u128,
    pub answer: I256,
    pub updated_at: U256,
    pub answered_in: u128,
}

/// A mined transaction: status, block, its time, and the pool's logs in it.
#[derive(Clone, Debug)]
pub struct Mined {
    pub ok: bool,
    pub block: u64,
    pub time: u64,
    /// `(address, topics, data)` of each log.
    pub logs: Vec<(Address, Vec<B256>, Vec<u8>)>,
}

/// What the desk reads from and sends to the chain; [`EvmDesk`] is the real one.
pub trait DeskChain {
    fn me(&self) -> Address;
    /// The latest block's timestamp.
    fn now(&self) -> Result<u64>;
    fn feed(&self, addr: Address) -> Result<FeedRead>;
    /// `None` while unknown.
    fn mined(&self, tx: B256) -> Result<Option<Mined>>;
    fn head(&self) -> Result<u64>;
    /// The pool's logs in `[from, to]` as `eth_getLogs` JSON (`blockNumber`, `topics`, `data`).
    fn pool_logs(&self, pool: Address, from: u64, to: u64) -> Result<Vec<Value>>;
    /// Sends and waits for the receipt.
    fn send(&self, to: Address, data: Vec<u8>) -> Result<B256>;
    /// An `eth_call` from the desk's address at the latest block.
    fn call(&self, to: Address, data: Vec<u8>) -> Result<Vec<u8>>;
    /// Waits a moment before the next look at the head (the split pool's lock; the tests' fake
    /// returns at once, its head moving a block a read).
    fn pause(&self) {
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

/// The house's pool wallet (`pool-house`; the tests use a fake).
pub trait HouseWallet {
    fn address(&self) -> String;
    /// Takes logs in chain order, each once; returns the wallet's state.
    fn ingest(&mut self, logs: Vec<Value>) -> Result<Value>;
    /// A proven transfer (`request` as the tab's) with 96 bytes of entropy.
    fn transact(&mut self, request: Value, entropy: [u8; 96]) -> Result<Value>;
}

pub struct EvmDesk<'a> {
    pub evm: &'a Evm,
}

impl DeskChain for EvmDesk<'_> {
    fn me(&self) -> Address {
        self.evm.from
    }
    fn now(&self) -> Result<u64> {
        self.evm.timestamp()
    }
    fn feed(&self, addr: Address) -> Result<FeedRead> {
        let d = IAggregatorV3::decimalsCall::abi_decode_returns(&self.evm.call(addr, IAggregatorV3::decimalsCall {}.abi_encode())?)?;
        let r = IAggregatorV3::latestRoundDataCall::abi_decode_returns(&self.evm.call(addr, IAggregatorV3::latestRoundDataCall {}.abi_encode())?)?;
        Ok(FeedRead { decimals: d, round: r.roundId.to::<u128>(), answer: r.answer, updated_at: r.updatedAt, answered_in: r.answeredInRound.to::<u128>() })
    }
    fn mined(&self, tx: B256) -> Result<Option<Mined>> {
        let r = self.evm.receipt(tx)?;
        if r.is_null() {
            return Ok(None);
        }
        let hx = |v: &Value| -> Result<u64> { Ok(u64::from_str_radix(v.as_str().context("hex")?.trim_start_matches("0x"), 16)?) };
        let block = hx(&r["blockNumber"])?;
        let mut logs = vec![];
        for l in r["logs"].as_array().cloned().unwrap_or_default() {
            let a: Address = l["address"].as_str().context("log address")?.parse()?;
            let topics = l["topics"].as_array().cloned().unwrap_or_default().iter().map(|t| t.as_str().unwrap_or("").parse::<B256>()).collect::<std::result::Result<Vec<_>, _>>()?;
            let data = alloy_primitives::hex::decode(l["data"].as_str().unwrap_or("0x"))?;
            logs.push((a, topics, data));
        }
        Ok(Some(Mined { ok: r["status"].as_str() == Some("0x1"), block, time: self.evm.block_timestamp(block)?, logs }))
    }
    fn head(&self) -> Result<u64> {
        self.evm.block_number()
    }
    fn pool_logs(&self, pool: Address, from: u64, to: u64) -> Result<Vec<Value>> {
        let mut out = vec![];
        let mut a = from;
        while a <= to {
            let b = to.min(a.saturating_add(crate::log_chunk() - 1));
            for l in self.evm.logs(pool, a, b)? {
                out.push(json!({"blockNumber": l.block, "topics": l.topics.iter().map(|t| t.to_string()).collect::<Vec<_>>(), "data": format!("0x{}", alloy_primitives::hex::encode(&l.data))}));
            }
            a = b + 1;
        }
        Ok(out)
    }
    fn send(&self, to: Address, data: Vec<u8>) -> Result<B256> {
        self.evm.send(to, data, U256::ZERO)
    }
    fn call(&self, to: Address, data: Vec<u8>) -> Result<Vec<u8>> {
        self.evm.call(to, data)
    }
}

/// The `pool-house` helper process (crates/p00r-pool-wasm/src/bin/pool-house.rs).
pub struct Helper {
    child: std::process::Child,
    out: std::io::BufReader<std::process::ChildStdout>,
    seq: u64,
    address: String,
    /// The proof parameters the helper was built with: `default` or `p2` (an older helper that
    /// does not say: `default`).
    pub params: String,
}

impl Helper {
    /// Starts `bin` and opens the house's wallet from the 64-byte seed (0x hex, [`house_seed`]).
    pub fn start(bin: &str, seed: &str, chain_id: u64, pool: Address, birthday: u64) -> Result<Self> {
        anyhow::ensure!(seed.len() == 130 && seed.starts_with("0x"), "the house's pool seed: 64 bytes as 0x hex");
        let mut child = std::process::Command::new(bin)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .with_context(|| format!("SWAPDESK_HELPER: can't start {bin} (build crates/p00r-pool-wasm: cargo build --release --bin pool-house)"))?;
        let out = std::io::BufReader::new(child.stdout.take().context("helper stdout")?);
        let mut h = Helper { child, out, seq: 0, address: String::new(), params: String::new() };
        let r = h.ask(json!({"cmd": "open", "seed": seed, "account": 0, "chainId": chain_id, "pool": pool.to_string(), "birthday": birthday}))?;
        h.address = r["address"].as_str().context("helper: no address")?.to_string();
        h.params = r["params"].as_str().unwrap_or("default").to_string();
        Ok(h)
    }

    fn ask(&mut self, mut req: Value) -> Result<Value> {
        use std::io::BufRead;
        self.seq += 1;
        req["id"] = json!(self.seq);
        let stdin = self.child.stdin.as_mut().context("helper stdin")?;
        writeln!(stdin, "{req}")?;
        stdin.flush()?;
        let mut line = String::new();
        anyhow::ensure!(self.out.read_line(&mut line)? > 0, "the pool-house helper stopped");
        let v: Value = serde_json::from_str(&line).context("helper: bad answer")?;
        anyhow::ensure!(v["id"] == json!(self.seq), "helper: answer out of order");
        if v["ok"] != json!(true) {
            anyhow::bail!("helper: {}", v["error"].as_str().unwrap_or("failed"));
        }
        Ok(v)
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl HouseWallet for Helper {
    fn address(&self) -> String {
        self.address.clone()
    }
    fn ingest(&mut self, logs: Vec<Value>) -> Result<Value> {
        Ok(self.ask(json!({"cmd": "ingest", "logs": logs}))?["state"].take())
    }
    fn transact(&mut self, request: Value, entropy: [u8; 96]) -> Result<Value> {
        self.ask(json!({"cmd": "transact", "request": request, "entropy": format!("0x{}", alloy_primitives::hex::encode(entropy))}))
    }
}

/// The house's pool seed as 0x hex (B5f). `SWAPDESK_SEED_KEYSTORE`: the seed encrypted like a hot
/// key (`p00r-worker swap-seed PATH`), opened with the keystore password (`KEYSTORE_PASSWORD_FILE`,
/// `$CREDENTIALS_DIRECTORY/keystore-password`, or the key agent with
/// `KEYSTORE_PASSWORD_FROM=agent`). `SWAPDESK_SEED_FILE`: a plain 0x hex seed, local chains only.
pub fn house_seed(chain_id: u64, get: &dyn Fn(&str) -> Option<String>) -> Result<Zeroizing<String>> {
    let hex64 = |b: &[u8]| -> Result<Zeroizing<String>> {
        anyhow::ensure!(b.len() == 64, "the house's pool seed is 64 bytes");
        Ok(Zeroizing::new(format!("0x{}", alloy_primitives::hex::encode(b))))
    };
    match (get("SWAPDESK_SEED_KEYSTORE"), get("SWAPDESK_SEED_FILE")) {
        (Some(_), Some(_)) => anyhow::bail!("set SWAPDESK_SEED_KEYSTORE or SWAPDESK_SEED_FILE, not both"),
        (Some(path), None) => {
            let v: Value = serde_json::from_str(&std::fs::read_to_string(&path).context("SWAPDESK_SEED_KEYSTORE: can't read")?).context("SWAPDESK_SEED_KEYSTORE: not JSON")?;
            let seed = if get("KEYSTORE_PASSWORD_FROM").as_deref() == Some("agent") {
                crate::evmkey::decrypt_secret_with(&v, &crate::keyd::claim_password(&crate::keyd::socket_path())?)
            } else {
                let pw = match (get("KEYSTORE_PASSWORD_FILE"), get("CREDENTIALS_DIRECTORY")) {
                    (Some(f), _) => PathBuf::from(f),
                    (None, Some(d)) => PathBuf::from(d).join("keystore-password"),
                    (None, None) => anyhow::bail!("SWAPDESK_SEED_KEYSTORE: set KEYSTORE_PASSWORD_FILE (or LoadCredential=keystore-password, or KEYSTORE_PASSWORD_FROM=agent)"),
                };
                crate::evmkey::decrypt_secret(&v, &pw)
            }
            .context("SWAPDESK_SEED_KEYSTORE")?;
            hex64(&seed)
        }
        (None, Some(path)) => {
            anyhow::ensure!(
                LOCAL_CHAINS.contains(&chain_id),
                "SWAPDESK_SEED_FILE (a plain seed) is for the local chains 31337 and 31338 only: on chain {chain_id} use SWAPDESK_SEED_KEYSTORE (p00r-worker swap-seed PATH)"
            );
            let t = Zeroizing::new(std::fs::read_to_string(path).context("SWAPDESK_SEED_FILE: can't read")?);
            let h = t.trim().strip_prefix("0x").context("SWAPDESK_SEED_FILE: a 64-byte seed as 0x hex")?;
            hex64(&Zeroizing::new(alloy_primitives::hex::decode(h).map_err(|_| anyhow::anyhow!("SWAPDESK_SEED_FILE: a 64-byte seed as 0x hex"))?))
        }
        (None, None) => anyhow::bail!("set SWAPDESK_SEED_KEYSTORE (the house's pool wallet seed, encrypted: p00r-worker swap-seed PATH)"),
    }
}

// ------------------------------------------------------------------ the second source

/// The second price source (design §3, §4): a keyless API's USD price of `id` (18 decimals) and
/// its age in seconds at host time `unix_now`; `None` while it is down, stale or lacks the id.
pub trait PriceCheck {
    fn name(&self) -> &'static str;
    fn usd(&mut self, id: &str, unix_now: u64) -> Option<(U256, u64)>;
    /// How old a reading of `id` may be and still vote in the reference price (src/refprice.rs):
    /// an exchange's 60 s by default; an on-chain feed its heartbeat plus a margin.
    fn max_age(&self, _id: &str) -> u64 {
        crate::refprice::EXCHANGE_MAX_AGE
    }
    /// The feed contracts it reads, `(chain id, address)`; none for an off-chain source.
    fn feeds(&self) -> Vec<(u64, Address)> {
        vec![]
    }
}

/// CoinGecko's keyless `simple/price`, every id in one call, at most once every
/// [`CHECK_POLL_SECS`], over the worker's read route. Its terms forbid storing or republishing
/// the data: only the parsed prices and times of the latest good read are kept, in memory.
pub struct CoinGecko {
    url: String,
    /// When the latest good read was fetched; per id its price and `last_updated_at`.
    last: Option<(u64, HashMap<String, (U256, u64)>)>,
    next_try: u64,
    fails: u32,
    /// Requests made.
    pub calls: u32,
}

impl CoinGecko {
    pub fn new(base: &str, ids: &[String]) -> Self {
        let mut ids = ids.to_vec();
        ids.sort();
        ids.dedup();
        let url = format!("{}?ids={}&vs_currencies=usd&include_last_updated_at=true", base.trim_end_matches('/'), ids.join(","));
        CoinGecko { url, last: None, next_try: 0, fails: 0, calls: 0 }
    }

    fn poll(&mut self, unix_now: u64) {
        let due = self.last.as_ref().is_none_or(|(t, _)| unix_now >= t + CHECK_POLL_SECS);
        if !due || unix_now < self.next_try {
            return;
        }
        self.calls += 1;
        let got = crate::net::agent_for(&self.url)
            .get(&self.url)
            .call()
            .map_err(anyhow::Error::from)
            .and_then(|mut r| Ok(r.body_mut().with_config().limit(64 * 1024).read_to_string()?))
            .and_then(|body| parse_coingecko(&body));
        match got {
            Ok(m) => {
                self.last = Some((unix_now, m));
                self.fails = 0;
                self.next_try = 0;
            }
            // CoinGecko's advice on errors and 429s: back off exponentially (60 s .. 16 min).
            Err(_) => {
                self.fails += 1;
                self.next_try = unix_now + (CHECK_POLL_SECS << self.fails.min(4));
            }
        }
    }
}

impl PriceCheck for CoinGecko {
    fn name(&self) -> &'static str {
        "CoinGecko"
    }
    fn usd(&mut self, id: &str, unix_now: u64) -> Option<(U256, u64)> {
        self.poll(unix_now);
        let (fetched, m) = self.last.as_ref()?;
        if unix_now.saturating_sub(*fetched) > CHECK_FETCH_AGE {
            return None;
        }
        let (p, t) = *m.get(id)?;
        if t > unix_now + FUTURE_SKEW {
            return None;
        }
        let age = unix_now.saturating_sub(t);
        (age <= CHECK_PRICE_AGE).then_some((p, age))
    }
}

/// `{"ethereum":{"usd":1657.5,"last_updated_at":1764548580},…}`: each id's price, parsed exactly
/// from its decimal text to 18 decimals, and its time. An id with a malformed entry is left out.
pub fn parse_coingecko(body: &str) -> Result<HashMap<String, (U256, u64)>> {
    let v: Value = serde_json::from_str(body).context("not JSON")?;
    let o = v.as_object().context("not an object")?;
    let mut m = HashMap::new();
    for (id, e) in o {
        let (Some(Value::Number(n)), Some(t)) = (e.get("usd"), e.get("last_updated_at").and_then(Value::as_u64)) else { continue };
        if let Ok(p) = crate::budget::parse_units(&n.to_string(), 18)
            && p > 0
        {
            m.insert(id.clone(), (U256::from(p), t));
        }
    }
    Ok(m)
}

/// Where the second source is read (B5f): on 84532 always (`SWAPDESK_CHECK_URL`, https, default
/// CoinGecko's); on a local chain only a loopback fake server, when set; nowhere else.
pub fn check_url(chain_id: u64, set: Option<&str>) -> Result<Option<String>> {
    let loopback = |u: &str| u.parse::<ureq::http::Uri>().ok().and_then(|u| u.host().map(crate::net::is_loopback)).unwrap_or(false);
    match set {
        _ if chain_id == DEMO_CHAIN => {
            let u = set.unwrap_or(COINGECKO_URL);
            anyhow::ensure!(u.starts_with("https://") && !loopback(u), "SWAPDESK_CHECK_URL: an https URL on 84532");
            Ok(Some(u.to_string()))
        }
        Some(u) if LOCAL_CHAINS.contains(&chain_id) => {
            anyhow::ensure!(loopback(u), "SWAPDESK_CHECK_URL: on a local chain only a loopback (fake) server");
            Ok(Some(u.to_string()))
        }
        Some(_) => anyhow::bail!("SWAPDESK_CHECK_URL: the second price source is read on 84532 only (and a loopback fake server on a local chain)"),
        None => Ok(None),
    }
}

// ------------------------------------------------------------------ the mainnet feed (B5g)

/// A feed on Base mainnet, read-only; [`MainnetRpc`] is the real one, the tests use a fake.
pub trait RemoteFeeds {
    /// The feed's `description()` ("ZEC / USD").
    fn description(&mut self, addr: Address) -> Result<String>;
    /// `decimals()` and `latestRoundData()`.
    fn read(&mut self, addr: Address) -> Result<FeedRead>;
}

/// The Base mainnet RPCs of `SWAPDESK_FEED_RPCS`: every read is an `eth_call` that
/// `SWAPDESK_FEED_MIN_AGREE` of them answer alike at one block (src/rpc.rs `call_agreed`), over
/// the worker's read route. No key, no transaction.
pub struct MainnetRpc {
    evm: Evm,
}

impl MainnetRpc {
    /// Checks each RPC's `eth_chainId`: any other chain refuses; at least `min_agree` must answer 8453.
    pub fn connect(urls: &[String], min_agree: usize) -> Result<Self> {
        Self::connect_chain(urls, min_agree, REMOTE_CHAIN, "SWAPDESK_FEED_RPCS")
    }

    /// The same reader for Chainlink feeds on chain `chain` (src/refprice.rs's on-chain voters);
    /// `what` names the setting in errors.
    pub fn connect_chain(urls: &[String], min_agree: usize, chain: u64, what: &str) -> Result<Self> {
        anyhow::ensure!(urls.len() >= 2 && min_agree >= 2, "{what}: two RPCs of chain {chain} at least, two agreeing");
        let mut evm = Evm::new(urls[0].clone(), crate::rpc::Signer::ReadOnly(Address::ZERO))?;
        evm.set_sources(urls[1..].to_vec(), min_agree);
        let ids = evm.chain_id_each();
        let wrong = ids.iter().flatten().filter(|c| **c != chain).count();
        anyhow::ensure!(wrong == 0, "{what}: {wrong} RPC(s) answered another chain id than {chain}");
        let ok = ids.iter().filter(|c| **c == Some(chain)).count();
        anyhow::ensure!(ok >= min_agree, "{what}: {ok} of {} RPCs answered eth_chainId = {chain}; {min_agree} must", ids.len());
        Ok(MainnetRpc { evm })
    }
}

impl RemoteFeeds for MainnetRpc {
    fn description(&mut self, addr: Address) -> Result<String> {
        Ok(IAggregatorV3::descriptionCall::abi_decode_returns(&self.evm.call_agreed(addr, IAggregatorV3::descriptionCall {}.abi_encode())?)?)
    }
    fn read(&mut self, addr: Address) -> Result<FeedRead> {
        let d = IAggregatorV3::decimalsCall::abi_decode_returns(&self.evm.call_agreed(addr, IAggregatorV3::decimalsCall {}.abi_encode())?)?;
        let r = IAggregatorV3::latestRoundDataCall::abi_decode_returns(&self.evm.call_agreed(addr, IAggregatorV3::latestRoundDataCall {}.abi_encode())?)?;
        Ok(FeedRead { decimals: d, round: r.roundId.to::<u128>(), answer: r.answer, updated_at: r.updatedAt, answered_in: r.answeredInRound.to::<u128>() })
    }
}

/// Where each kind of price is accepted (B5g). A configured test price: the local chains only. A
/// mainnet feed: on 84532 from distinct https RPCs over the private read route, or on a local chain
/// from loopback RPCs (the tests' fake); nowhere else; two RPCs at least, two agreeing.
pub fn check_sources(chain_id: u64, cfg: &Config, private_reads: bool) -> Result<()> {
    let local = LOCAL_CHAINS.contains(&chain_id);
    for a in &cfg.assets {
        if matches!(a.source, Source::Fixed { test: true, .. }) {
            anyhow::ensure!(local, "SWAPDESK_PRICES: {}: a configured test price is for the local chains only; on chain {chain_id} price it from a feed", a.symbol);
        }
    }
    if !cfg.assets.iter().any(|a| matches!(a.source, Source::Mainnet { .. })) {
        return Ok(());
    }
    anyhow::ensure!(chain_id == DEMO_CHAIN || local, "a mainnet-feed is read on 84532 only (and from a loopback fake on a local chain), not on chain {chain_id}");
    let n = cfg.feed_rpcs.len();
    anyhow::ensure!(n >= 2, "SWAPDESK_FEED_RPCS: two Base mainnet RPCs at least");
    anyhow::ensure!(cfg.feed_rpcs.iter().collect::<HashSet<_>>().len() == n, "SWAPDESK_FEED_RPCS: each RPC once");
    anyhow::ensure!((2..=n).contains(&cfg.feed_min_agree), "SWAPDESK_FEED_MIN_AGREE: at least 2, at most the number of RPCs ({n})");
    let loopback = |u: &str| u.parse::<ureq::http::Uri>().ok().and_then(|u| u.host().map(crate::net::is_loopback)).unwrap_or(false);
    for u in &cfg.feed_rpcs {
        if local {
            anyhow::ensure!(loopback(u), "SWAPDESK_FEED_RPCS: on a local chain only loopback (fake) RPCs");
        } else {
            anyhow::ensure!(u.starts_with("https://") && !loopback(u), "SWAPDESK_FEED_RPCS: https RPCs on 84532");
        }
    }
    anyhow::ensure!(local || private_reads, "the mainnet feed is read over the private route only: run the desk with PRIVACY=tor (or SOCKS_PROXY)");
    Ok(())
}

/// Each asset's own feed (the reference price's anchor) as `(chain id, address)`: a `feed` on the
/// desk's chain, a `mainnet-feed` on Base mainnet.
pub fn anchor_feeds(chain_id: u64, cfg: &Config) -> Vec<(u64, Address)> {
    cfg.assets
        .iter()
        .filter_map(|a| match &a.source {
            Source::Feed { addr, .. } => Some((chain_id, *addr)),
            Source::Mainnet { addr, .. } => Some((REMOTE_CHAIN, *addr)),
            Source::Fixed { .. } => None,
        })
        .collect()
}

/// At start: each mainnet feed's `description()` must be `{base} / USD` and its decimals at most
/// 18. Returns one line per feed for the log (its label and the latest round's age at `unix_now`).
pub fn verify_remote(cfg: &Config, r: &mut dyn RemoteFeeds, unix_now: u64) -> Result<Vec<String>> {
    let mut out = vec![];
    for a in &cfg.assets {
        let Source::Mainnet { addr, base, .. } = &a.source else { continue };
        let want = format!("{base} / USD");
        let got = r.description(*addr).with_context(|| format!("{}: the mainnet feed's description()", a.symbol))?;
        anyhow::ensure!(got == want, "{}: the feed at {addr} on Base mainnet describes itself as {got:?}, not {want:?}", a.symbol);
        let f = r.read(*addr).with_context(|| format!("{}: the mainnet feed's latestRoundData()", a.symbol))?;
        anyhow::ensure!(f.decimals <= 18, "{}: the mainnet feed has {} decimals", a.symbol, f.decimals);
        let age = unix_now.saturating_sub(f.updated_at.saturating_to::<u64>());
        out.push(format!("{} {} ({} decimals, latest round {age} s old)", a.symbol, Source::mainnet_label(base), f.decimals));
    }
    Ok(out)
}

/// Whether two prices of one leg agree within `bound_bps`: `|a - b| / min(a, b) <= bound`.
pub fn agree(a: U256, b: U256, bound_bps: u32) -> bool {
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    (hi - lo) * U256::from(10_000u64) <= lo * U256::from(bound_bps)
}

/// `transact(TxArgs, ExtData)` calldata from the wallet's JSON (`Session::transact`).
pub fn transact_calldata(r: &Value) -> Result<Vec<u8>> {
    let u = |v: &Value| -> Result<U256> {
        match v {
            Value::String(s) => s.parse::<U256>().map_err(|e| anyhow::anyhow!("{s}: {e}")),
            Value::Number(n) => Ok(U256::from(n.as_u64().context("number")?)),
            _ => anyhow::bail!("not a number: {v}"),
        }
    };
    // The hash-based pool (PQ13): `pool-house` returns the exact `PrivatePoolV2.transact` calldata.
    if let Some(cd) = r.get("calldata").and_then(Value::as_str) {
        let b: alloy_primitives::Bytes = cd.parse().map_err(|e| anyhow::anyhow!("calldata: {e}"))?;
        anyhow::ensure!(b.get(..4) == Some(&crate::poolrelay::IPrivatePoolV2::transactCall::SELECTOR[..]), "calldata: not PrivatePoolV2.transact");
        return Ok(b.to_vec());
    }
    let a = &r["args"];
    let e = &r["ext"];
    let words =|v: &Value, n: usize| -> Result<Vec<U256>> {
        let arr = v.as_array().context("array")?;
        anyhow::ensure!(arr.len() == n, "expected {n} words");
        arr.iter().map(u).collect()
    };
    let proof: [U256; 8] = words(&a["proof"], 8)?.try_into().unwrap();
    let nf: [U256; 2] = words(&a["nullifiers"], 2)?.try_into().unwrap();
    let cm: [U256; 2] = words(&a["commitments"], 2)?.try_into().unwrap();
    let sa = a["slotAssets"].as_array().context("slotAssets")?;
    let slot = |i: usize| -> Result<u32> { Ok(sa.get(i).and_then(Value::as_u64).context("slotAssets")? as u32) };
    let u96 = |v: &Value| -> Result<alloy_primitives::Uint<96, 2>> { Ok(alloy_primitives::Uint::<96, 2>::from(u(v)?.to::<u128>())) };
    let bytes = |v: &Value| -> Result<alloy_primitives::Bytes> { Ok(v.as_str().context("hex")?.parse()?) };
    let call = IPrivatePool::transactCall {
        t: IPrivatePool::TxArgs { proof, root: u(&a["root"])?, rootIndex: u(&a["rootIndex"])?, nullifiers: nf, commitments: cm, slotAssets: [slot(0)?, slot(1)?] },
        e: IPrivatePool::ExtData {
            recipient: e["recipient"].as_str().context("recipient")?.parse()?,
            executor: e["executor"].as_str().context("executor")?.parse()?,
            withdraw0: u96(&e["withdraw0"])?,
            withdraw1: u96(&e["withdraw1"])?,
            fee: u96(&e["fee"])?,
            feeSlot: e["feeSlot"].as_u64().unwrap_or(0) as u8,
            gasDrop: u96(&e["gasDrop"])?,
            foldTip: u96(&e["foldTip"])?,
            validAfter: u(&e["validAfter"])?.to::<u64>(),
            deadline: u(&e["deadline"])?.to::<u64>(),
            ciphertext0: bytes(&e["ciphertext0"])?,
            ciphertext1: bytes(&e["ciphertext1"])?,
        },
    };
    Ok(call.abi_encode())
}

// ------------------------------------------------------------------ the P2 split pool

/// How the desk sends on the P2 split pool (`SWAPDESK_SPLIT`: `1`, `0`, or unset to read the
/// pool): `lock_blocks` is the pool's `LOCK_BLOCKS()` when it answers one (a split pool), `None`
/// otherwise. Returns the lock in blocks when the desk must send in two parts.
pub fn split_mode(set: Option<&str>, lock_blocks: Option<u64>) -> Result<Option<u64>> {
    match set.map(str::trim) {
        None | Some("") => Ok(lock_blocks),
        Some("1") => lock_blocks.map(Some).context("SWAPDESK_SPLIT=1 but the pool answers no LOCK_BLOCKS(): not a PrivatePoolV2Split"),
        Some("0") => {
            anyhow::ensure!(lock_blocks.is_none(), "SWAPDESK_SPLIT=0 but the pool is a PrivatePoolV2Split (it refuses one-transaction transact: SplitOnly)");
            Ok(None)
        }
        Some(v) => anyhow::bail!("SWAPDESK_SPLIT: 1, 0 or unset (read from the pool), not {v:?}"),
    }
}

/// The pool's `LOCK_BLOCKS()`: `Some` on a split pool, `None` when the call fails or answers no
/// word (a `PrivatePoolV2`).
pub fn read_lock_blocks(chain: &dyn DeskChain, pool: Address) -> Option<u64> {
    let r = chain.call(pool, ISplitPool::LOCK_BLOCKSCall {}.abi_encode()).ok()?;
    let n = ISplitPool::LOCK_BLOCKSCall::abi_decode_returns(&r).ok()?;
    (n > U256::ZERO && n < U256::from(1_000_000u64)).then(|| n.to::<u64>())
}

/// A payout on the split pool: part 1 and part 2, and whether the first proof missed the lock
/// and a fresh one was sent.
#[derive(Clone, Debug, PartialEq)]
pub struct SplitSent {
    pub tx1: B256,
    pub tx2: B256,
    pub retried: bool,
}

/// Why a payout did not complete.
#[derive(Debug, PartialEq)]
pub enum PayError {
    /// Nothing was paid: the payment may be used again.
    Failed(String),
    /// Part 2 may have landed (the nullifiers read spent) though its send gave no hash: the payment
    /// stays used, so nothing is paid twice; the operator reads the pool's `Transacted` events.
    Unconfirmed,
}

/// The `TransactBegun` of part 1 `tx1`: (key, nf0, nf1, until, stateHash).
fn begun(chain: &dyn DeskChain, pool: Address, tx1: B256) -> Option<(B256, U256, U256, U256, B256)> {
    use alloy_sol_types::SolEvent;
    let m = chain.mined(tx1).ok()??;
    m.logs.iter().find_map(|(a, topics, data)| {
        if *a != pool || topics.first() != Some(&ISplitPool::TransactBegun::SIGNATURE_HASH) || topics.len() < 2 {
            return None;
        }
        let e = ISplitPool::TransactBegun::decode_raw_log(topics.iter().copied(), data).ok()?;
        Some((e.key, e.nullifier0, e.nullifier1, e.until, e.stateHash))
    })
}

/// Sends a payout on the P2 split pool (`PrivatePoolV2Split`) from the desk's own key: the
/// wallet proves with `"split": true` (`pool-house`), the desk reads part 1's state
/// (`part1State`, an `eth_call` that also verifies part 1), sends part 1, and on its receipt sends
/// part 2 at once (tried twice within the lock: 30 blocks, about 6 s at 200 ms blocks). If the
/// lock passed first, it waits for its last block to pass, calls the permissionless
/// `clearExpired` (a refund of the locks' storage; its failure is no matter, as an expired lock
/// no longer holds) and tries once more with a fresh proof (a new transcript, so a new key; the
/// same notes). Before that retry, and after it, the nullifiers are read: spent means part 2
/// landed though its reply was lost ([`PayError::Unconfirmed`]), and nothing is sent again.
pub fn send_split(chain: &dyn DeskChain, w: &mut dyn HouseWallet, pool: Address, lock_blocks: u64, req: &Value, entropy: [u8; 96], fresh: &mut dyn FnMut() -> [u8; 96]) -> std::result::Result<SplitSent, PayError> {
    let fail = |m: &str| PayError::Failed(m.to_string());
    let mut req = req.clone();
    req["split"] = json!(true);
    for attempt in 0..2 {
        let ent = if attempt == 0 { entropy } else { fresh() };
        let out = w.transact(req.clone(), ent).map_err(|e| PayError::Failed(format!("prove: {e:#}")))?;
        let hexb = |k: &str| -> std::result::Result<alloy_primitives::Bytes, PayError> {
            out["split"][k].as_str().and_then(|s| s.parse().ok()).ok_or_else(|| fail(&format!("the wallet gave no split.{k} (a pool-house built for P2?)")))
        };
        let (cd1, cd2) = (hexb("calldata1")?, hexb("calldata2")?);
        let c1 = IPrivatePoolV2Split::transactPart1Call::abi_decode(&cd1).map_err(|_| fail("calldata1: not transactPart1"))?;
        let c2 = IPrivatePoolV2Split::transactPart2Call::abi_decode(&cd2).map_err(|_| fail("calldata2: not transactPart2"))?;
        let st = IPrivatePoolV2Split::part1StateCall { t: c1.t.clone(), h: c1.h.clone() }.abi_encode();
        let state = chain.call(pool, st).map_err(|e| PayError::Failed(format!("part1State: {e:#}")))?;
        let state = IPrivatePoolV2Split::part1StateCall::abi_decode_returns(&state).map_err(|_| fail("part1State: not bytes"))?;
        let nf = c2.t.nullifiers;
        let data1 = c1.abi_encode();
        let data2 = IPrivatePoolV2Split::transactPart2Call { t: c2.t, e: c2.e, state }.abi_encode();
        let tx1 = chain.send(pool, data1).map_err(|e| PayError::Failed(format!("part 1: {e:#}")))?;
        let (key, nf0, nf1, until, state_hash) = begun(chain, pool, tx1).ok_or_else(|| fail("part 1 mined without TransactBegun"))?;
        let until_n = until.saturating_to::<u64>();
        // Part 2 at once, from the same key, within the lock (tried twice: a lost reply, a node behind).
        for _ in 0..2 {
            if chain.head().map_err(|_| fail("head"))? > until_n {
                break;
            }
            if let Ok(tx2) = chain.send(pool, data2.clone()) {
                return Ok(SplitSent { tx1, tx2, retried: attempt > 0 });
            }
        }
        if spent(chain, pool, nf[0]) {
            return Err(PayError::Unconfirmed);
        }
        if attempt == 1 {
            break;
        }
        // Missed the lock: wait out its last block, clear it, prove afresh.
        let mut waited = 0u64;
        while chain.head().map_err(|_| fail("head"))? <= until_n {
            waited += 1;
            if waited > (lock_blocks + 5) * 15 {
                return Err(fail("the lock did not pass"));
            }
            chain.pause();
        }
        let _ = chain.send(pool, ISplitPool::clearExpiredCall { key, stateHash: state_hash, nf0, nf1, until }.abi_encode());
        if spent(chain, pool, nf[0]) {
            return Err(PayError::Unconfirmed);
        }
    }
    Err(fail("part 2 missed the lock twice"))
}

fn spent(chain: &dyn DeskChain, pool: Address, nf: U256) -> bool {
    chain
        .call(pool, ISplitPool::nullifierSpentCall { nullifier: nf }.abi_encode())
        .ok()
        .and_then(|r| ISplitPool::nullifierSpentCall::abi_decode_returns(&r).ok())
        .unwrap_or(false)
}

// ------------------------------------------------------------------ prices and quotes

/// One leg's USD price (18 decimals), where it came from and how old it is.
#[derive(Clone, Debug, PartialEq)]
pub struct Price {
    pub usd_e18: U256,
    pub source: String,
    pub age: Option<u64>,
    /// The second source that agreed with it, and its age (B5f); `None`: unchecked.
    pub check: Option<(String, u64)>,
}

/// One asset's price now (`now`: the latest block's time), or the refusal.
pub fn price(chain: &dyn DeskChain, a: &Asset, now: u64) -> std::result::Result<Price, Refusal> {
    match &a.source {
        Source::Fixed { usd_e18, test } => Ok(Price {
            usd_e18: *usd_e18,
            source: if *test { "configured test price (not a market price)".into() } else { "1 USD by definition".into() },
            age: None,
            check: None,
        }),
        Source::Feed { addr, max_age } => {
            let f = chain.feed(*addr).map_err(|_| "no_price")?;
            check_feed(&f, now, *max_age).map(|(usd_e18, age)| Price { usd_e18, source: format!("feed {addr}"), age: Some(age), check: None })
        }
        // Read by the desk (`Desk::leg_price`), which holds the mainnet RPCs.
        Source::Mainnet { .. } => Err("no_price"),
    }
}

/// The feed rules (ethskills `security`, price feeds; design §1 and §3): a round must exist, the
/// answer be above 0, `answeredInRound >= roundId`, `updatedAt` at most `max_age` old and not
/// ahead of the chain; the decimals are the feed's own. Returns the price at 18 decimals and its
/// age in seconds.
pub fn check_feed(f: &FeedRead, now: u64, max_age: u64) -> std::result::Result<(U256, u64), Refusal> {
    if f.round == 0 || f.updated_at.is_zero() {
        return Err("no_price");
    }
    if f.answer <= I256::ZERO || f.decimals > 18 {
        return Err("bad_price");
    }
    if f.answered_in < f.round {
        return Err("stale_price");
    }
    let t = f.updated_at.saturating_to::<u64>();
    if t > now.saturating_add(FUTURE_SKEW) {
        return Err("bad_price");
    }
    let age = now.saturating_sub(t);
    if age > max_age {
        return Err("stale_price");
    }
    let p = f.answer.into_raw() * U256::from(10u64).pow(U256::from(18 - f.decimals as u64));
    Ok((p, age))
}

/// `floor(amount_in x pa x 10^dec_b x (10000 - s) / (pb x 10^dec_a x 10000))`.
pub fn amount_out(amount_in: u128, pa: U256, dec_a: u32, pb: U256, dec_b: u32, spread_bps: u32) -> U256 {
    let num = U256::from(amount_in) * pa * U256::from(10u64).pow(U256::from(dec_b)) * U256::from(10_000 - spread_bps as u64);
    let den = pb * U256::from(10u64).pow(U256::from(dec_a)) * U256::from(10_000u64);
    num / den
}

/// USD value (18 decimals) of `amount` base units at `p`.
pub fn usd_value(amount: u128, p: U256, dec: u32) -> U256 {
    U256::from(amount) * p / U256::from(10u64).pow(U256::from(dec))
}

#[derive(Clone, Debug, PartialEq)]
pub struct Quote {
    pub id: String,
    pub code: [u8; 32],
    pub from: usize,
    pub to: usize,
    pub amount_in: u128,
    pub amount_out: u128,
    pub spread_bps: u32,
    pub usd: U256,
    /// Chain time after which a payment is paid back in A.
    pub expires: u64,
    /// Chain time when it was given: a payment mined before it settles nothing.
    pub created: u64,
    pub pay_to: String,
    pub prices: [Price; 2],
}

#[derive(Default, Clone, Debug)]
struct Visitor {
    day: u64,
    usd: U256,
    swaps: u32,
    quotes: u32,
    last_quote: Option<u64>,
    out: HashMap<String, u128>,
    open: Option<String>,
}

impl Visitor {
    fn roll(&mut self, day: u64) {
        if self.day != day {
            *self = Visitor { day, open: self.open.take(), last_quote: self.last_quote, ..Default::default() };
        }
    }
}

/// The desk: settings, open quotes, per-visitor counts, what the desk paid today, the recent
/// demo swaps; sealed at rest when a [`Store`] is attached.
pub struct Desk {
    pub cfg: Config,
    quotes: HashMap<String, Quote>,
    visitors: HashMap<[u8; 32], Visitor>,
    desk_day: u64,
    desk_out: HashMap<String, u128>,
    /// The house's pool wallet's latest state, and the last block it read.
    pub state: Value,
    read_to: u64,
    /// Leaves of incoming notes already used (to settle a quote, or refunded by hand), with the
    /// payment's block time.
    used: HashMap<u64, u64>,
    pub recent: VecDeque<Value>,
    /// The second price source (84532; B5f).
    pub check: Option<Box<dyn PriceCheck>>,
    /// The Base mainnet RPCs for `mainnet-feed` sources (B5g), the latest good read of each feed
    /// (when it was read, at host time) and when a failed read may be tried again.
    pub remote: Option<Box<dyn RemoteFeeds>>,
    remote_last: HashMap<Address, (u64, FeedRead)>,
    remote_retry: u64,
    store: Option<Store>,
    /// The reference price (src/refprice.rs): exchange sources voting with the feed; `None` (no
    /// source configured) prices each leg from its feed alone, as before.
    pub reference: Option<crate::refprice::Panel>,
    /// The `maker` role's policy (src/maker.rs); `None` for the house desk.
    pub maker: Option<crate::maker::Policy>,
    /// The P2 split pool's `LOCK_BLOCKS` when payouts go in two parts ([`send_split`]); `None`:
    /// one `transact`.
    pub split: Option<u64>,
    /// Payouts whose first proof missed the split pool's lock and went again (this process).
    pub split_retries: u64,
}

/// The desk's sealed store (B5f): one blob (src/journal.rs `write_sealed`), bound to the chain id
/// and the pool, rewritten on every change.
pub struct Store {
    pub path: PathBuf,
    sealer: crate::journal::Sealer,
    aad: Vec<u8>,
}

impl Store {
    pub fn new(path: PathBuf, sealer: crate::journal::Sealer, chain_id: u64, pool: Address) -> Self {
        Store { path, sealer, aad: format!("p00rtal-swapdesk-v1/{chain_id}/{pool:#x}").into_bytes() }
    }
}

/// One answer: the HTTP status, the body, the log line.
#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub body: String,
    pub log: String,
}

/// A pool address's length in characters (note encryption v2, PQ1: the address carries the
/// ML-KEM-768 key; `p00r_pool_wasm::keys::PoolAddress::encode`).
pub const POOL_ADDRESS_CHARS: usize = 2014;

/// The characters the second data character of a version-4 address can be. The bech32 data
/// starts with the version byte: its top 5 bits (0 for every version so far) give the first
/// character, its low 3 bits and the owner key's top 2 the second; for version 4 (0b100) that is
/// 16..=19, "s3jn" in bech32's alphabet (version 3 gives "vdw0").
const V4_SECOND_CHAR: &[u8; 4] = b"s3jn";

/// A pool address's shape (the wallet checks it fully when it pays). A v1 address (118
/// characters) and an address of another version (the hash-based pool's version 3, from before
/// P0-1's key-derivation fix; the Groth16 pool's) are refused here, before the visitor pays, not
/// when the house pays back.
fn valid_pay_to(a: &str) -> bool {
    let b = a.as_bytes();
    a.starts_with("p00rpool1") && b.len() == POOL_ADDRESS_CHARS && b[9] == b'q' && V4_SECOND_CHAR.contains(&b[10])
}

fn day_of(unix: u64) -> u64 {
    unix / 86_400
}

fn units(v: u128, dec: u32) -> String {
    let s = format!("{v:0>width$}", width = dec as usize + 1);
    let (i, f) = s.split_at(s.len() - dec as usize);
    let f = f.trim_end_matches('0');
    if f.is_empty() { i.to_string() } else { format!("{i}.{f}") }
}

pub(crate) fn usd_text(v: U256) -> String {
    let cents = v / U256::from(10u128.pow(16));
    let c = cents.saturating_to::<u128>();
    format!("{}.{:02}", c / 100, c % 100)
}

impl Desk {
    pub fn new(cfg: Config) -> Self {
        let read_to = cfg.from_block.saturating_sub(1);
        Desk {
            cfg,
            quotes: HashMap::new(),
            visitors: HashMap::new(),
            desk_day: 0,
            desk_out: HashMap::new(),
            state: json!({}),
            read_to,
            used: HashMap::new(),
            recent: VecDeque::new(),
            check: None,
            remote: None,
            remote_last: HashMap::new(),
            remote_retry: 0,
            store: None,
            reference: None,
            maker: None,
            split: None,
            split_retries: 0,
        }
    }

    /// Proves and sends a payout from the desk's own key: one `transact`, or on the split pool
    /// part 1 then part 2 ([`send_split`]). Returns the transaction that lands it (part 2) and,
    /// on the split pool, part 1's.
    fn pay(&mut self, chain: &dyn DeskChain, w: &mut dyn HouseWallet, req: Value, entropy: [u8; 96]) -> std::result::Result<(B256, Option<B256>), PayError> {
        match self.split {
            Some(lock) => {
                let mut fresh = || {
                    let mut e = [0u8; 96];
                    getrandom::getrandom(&mut e).expect("os rng");
                    e
                };
                let s = send_split(chain, w, self.cfg.pool, lock, &req, entropy, &mut fresh)?;
                if s.retried {
                    self.split_retries += 1;
                }
                Ok((s.tx2, Some(s.tx1)))
            }
            None => w
                .transact(req, entropy)
                .and_then(|r| transact_calldata(&r))
                .and_then(|data| chain.send(self.cfg.pool, data))
                .map(|t| (t, None))
                .map_err(|e| PayError::Failed(format!("{e:#}"))),
        }
    }

    /// Opens the sealed store (made on the first write) and takes what it holds. A store that does
    /// not open (another key, another chain or pool, or altered) is an error, never read as empty.
    pub fn attach(&mut self, store: Store) -> Result<()> {
        if let Some(pt) = crate::journal::read_sealed(&store.path, &store.sealer, &store.aad)? {
            let v: Value = serde_json::from_slice(&pt).context("the swap desk's store is not JSON")?;
            self.restore(&v)?;
        }
        let legacy = store.sealer.take_legacy_used();
        self.store = Some(store);
        if legacy {
            let st = self.store.as_ref().expect("set");
            // PQ5: re-sealed once under the new key, as read (no compaction here).
            crate::journal::write_sealed(&st.path, &st.sealer, &st.aad, &Zeroizing::new(self.snapshot().to_string().into_bytes()))?;
        }
        Ok(())
    }

    /// Drops what is past retention ([`RETAIN_SECS`] after a quote's expiry or a used payment's
    /// block time, plus a quote's life for the payments; the visitors' counts of earlier days).
    fn compact(&mut self, now: u64) {
        self.quotes.retain(|_, q| q.expires.saturating_add(RETAIN_SECS) >= now);
        // A payment settles only quotes given before it, so a payment older than every kept quote
        // can't be offered again.
        let keep = RETAIN_SECS + self.cfg.quote_secs;
        self.used.retain(|_, t| t.saturating_add(keep) >= now);
        let (day, quotes) = (day_of(now), &self.quotes);
        self.visitors.retain(|_, v| v.day >= day || v.open.as_ref().is_some_and(|id| quotes.contains_key(id)));
    }

    /// Compacts and writes the store (no store: nothing).
    pub fn save(&mut self, now: u64) -> Result<()> {
        if self.store.is_none() {
            return Ok(());
        }
        self.compact(now);
        let pt = Zeroizing::new(self.snapshot().to_string().into_bytes());
        let st = self.store.as_ref().expect("checked");
        crate::journal::write_sealed(&st.path, &st.sealer, &st.aad, &pt)
    }

    /// Everything the store keeps, as JSON.
    pub fn snapshot(&self) -> Value {
        let hex = |b: &[u8]| alloy_primitives::hex::encode(b);
        let sym = |i: usize| self.cfg.assets[i].symbol.clone();
        let leg = |p: &Price| json!({"usd": p.usd_e18.to_string(), "source": p.source, "age": p.age, "check": p.check});
        json!({
            "v": 1,
            "quotes": self.quotes.values().map(|q| json!({
                "id": q.id, "code": hex(&q.code), "from": sym(q.from), "to": sym(q.to), "in": q.amount_in.to_string(), "out": q.amount_out.to_string(),
                "spread": q.spread_bps, "usd": q.usd.to_string(), "expires": q.expires, "created": q.created, "payTo": q.pay_to,
                "prices": [leg(&q.prices[0]), leg(&q.prices[1])],
            })).collect::<Vec<_>>(),
            "visitors": self.visitors.iter().map(|(h, v)| json!({
                "code": hex(h), "day": v.day, "usd": v.usd.to_string(), "swaps": v.swaps, "quotes": v.quotes, "last": v.last_quote,
                "out": v.out.iter().map(|(k, a)| (k.clone(), json!(a.to_string()))).collect::<serde_json::Map<_, _>>(), "open": v.open,
            })).collect::<Vec<_>>(),
            "used": self.used.iter().map(|(l, t)| json!([l, t])).collect::<Vec<_>>(),
            "deskDay": self.desk_day,
            "deskOut": self.desk_out.iter().map(|(k, a)| (k.clone(), json!(a.to_string()))).collect::<serde_json::Map<_, _>>(),
            "recent": self.recent,
        })
    }

    fn restore(&mut self, v: &Value) -> Result<()> {
        anyhow::ensure!(v["v"] == json!(1), "the swap desk's store: unknown version");
        let arr = |k: &str| v[k].as_array().cloned().unwrap_or_default();
        let code = |x: &Value| -> Result<[u8; 32]> {
            alloy_primitives::hex::decode(x.as_str().context("code")?)?.try_into().map_err(|_| anyhow::anyhow!("code: 32 bytes"))
        };
        let num = |x: &Value| -> Result<u128> { x.as_str().context("a number")?.parse::<u128>().context("a number") };
        let big = |x: &Value| -> Result<U256> { x.as_str().context("a number")?.parse::<U256>().map_err(|e| anyhow::anyhow!("{e}")) };
        let amounts = |x: &Value| -> Result<HashMap<String, u128>> {
            x.as_object().map(|o| o.iter().map(|(k, a)| Ok((k.clone(), num(a)?))).collect()).unwrap_or(Ok(HashMap::new()))
        };
        for q in arr("quotes") {
            // A quote of an asset this desk no longer lists is dropped (refund by hand).
            let (Some(from), Some(to)) = (q["from"].as_str().and_then(|s| self.asset(s)), q["to"].as_str().and_then(|s| self.asset(s))) else { continue };
            let leg = |p: &Value| -> Result<Price> {
                Ok(Price {
                    usd_e18: big(&p["usd"])?,
                    source: p["source"].as_str().unwrap_or("").into(),
                    age: p["age"].as_u64(),
                    check: p["check"].as_array().and_then(|c| Some((c.first()?.as_str()?.to_string(), c.get(1)?.as_u64()?))),
                })
            };
            let quote = Quote {
                id: q["id"].as_str().context("quote id")?.into(),
                code: code(&q["code"])?,
                from,
                to,
                amount_in: num(&q["in"])?,
                amount_out: num(&q["out"])?,
                spread_bps: q["spread"].as_u64().context("spread")? as u32,
                usd: big(&q["usd"])?,
                expires: q["expires"].as_u64().context("expires")?,
                created: q["created"].as_u64().context("created")?,
                pay_to: q["payTo"].as_str().context("payTo")?.into(),
                prices: [leg(&q["prices"][0])?, leg(&q["prices"][1])?],
            };
            self.quotes.insert(quote.id.clone(), quote);
        }
        for x in arr("visitors") {
            let vis = Visitor {
                day: x["day"].as_u64().unwrap_or(0),
                usd: big(&x["usd"])?,
                swaps: x["swaps"].as_u64().unwrap_or(0) as u32,
                quotes: x["quotes"].as_u64().unwrap_or(0) as u32,
                last_quote: x["last"].as_u64(),
                out: amounts(&x["out"])?,
                open: x["open"].as_str().map(str::to_string),
            };
            self.visitors.insert(code(&x["code"])?, vis);
        }
        for u in arr("used") {
            self.used.insert(u[0].as_u64().context("used leaf")?, u[1].as_u64().context("used time")?);
        }
        self.desk_day = v["deskDay"].as_u64().unwrap_or(0);
        self.desk_out = amounts(&v["deskOut"])?;
        self.recent = arr("recent").into_iter().take(RECENT).collect();
        Ok(())
    }

    fn asset(&self, sym: &str) -> Option<usize> {
        self.cfg.assets.iter().position(|a| a.symbol == sym)
    }

    /// Reads the pool's new logs into the house's wallet.
    pub fn sync(&mut self, chain: &dyn DeskChain, w: &mut dyn HouseWallet) -> Result<()> {
        let head = chain.head()?;
        if head > self.read_to || self.state == json!({}) {
            let from = self.read_to + 1;
            let logs = if head >= from { chain.pool_logs(self.cfg.pool, from, head)? } else { vec![] };
            self.state = w.ingest(logs)?;
            self.read_to = head.max(self.read_to);
        }
        Ok(())
    }

    /// The house's spendable notes of `asset` (base units), largest first.
    fn spendable_notes(&self, asset: u32) -> Vec<u128> {
        let mut v: Vec<u128> = self.state["notes"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter(|n| n["spendable"] == json!(true) && n["asset"].as_u64() == Some(asset as u64))
                    .filter_map(|n| n["value"].as_str()?.parse().ok())
                    .collect()
            })
            .unwrap_or_default();
        v.sort_unstable_by(|a, b| b.cmp(a));
        v
    }

    /// What the house can pay of `asset` in one transfer (its two largest spendable notes), less
    /// what open, unexpired quotes other than `except` reserve.
    fn can_pay(&self, asset_ix: usize, chain_now: u64, except: Option<&str>) -> u128 {
        let a = &self.cfg.assets[asset_ix];
        let two: u128 = self.spendable_notes(a.id).iter().take(2).sum();
        let held: u128 = self.quotes.values().filter(|q| q.to == asset_ix && q.expires >= chain_now && Some(q.id.as_str()) != except).map(|q| q.amount_out).sum();
        two.saturating_sub(held)
    }

    /// What the wallet holds of `asset_ix` in all spendable notes, less what open, unexpired
    /// quotes reserve (the maker's inventory).
    fn inventory(&self, asset_ix: usize, chain_now: u64) -> u128 {
        let a = &self.cfg.assets[asset_ix];
        let all: u128 = self.spendable_notes(a.id).iter().sum();
        let held: u128 = self.quotes.values().filter(|q| q.to == asset_ix && q.expires >= chain_now).map(|q| q.amount_out).sum();
        all.saturating_sub(held)
    }

    fn desk_roll(&mut self, day: u64) {
        if self.desk_day != day {
            self.desk_day = day;
            self.desk_out.clear();
        }
    }

    /// A quote for code `h` (host time `unix_now`), or the refusal and its detail.
    pub fn quote(&mut self, chain: &dyn DeskChain, w: &mut dyn HouseWallet, h: [u8; 32], v: &Value, unix_now: u64, id: String) -> std::result::Result<Quote, (Refusal, String)> {
        let r = |c: Refusal| (c, String::new());
        let (Some(fa), Some(ta)) = (v["from"].as_str().and_then(|s| self.asset(s)), v["to"].as_str().and_then(|s| self.asset(s))) else { return Err(r("bad_pair")) };
        if fa == ta {
            return Err(r("bad_pair"));
        }
        if self.maker.as_ref().is_some_and(|m| !m.accepts(&self.cfg.assets[fa].symbol, &self.cfg.assets[ta].symbol)) {
            return Err(r("not_accepted"));
        }
        let amount_in: u128 = v["amountIn"].as_str().and_then(|s| s.parse().ok()).ok_or(r("bad_amount"))?;
        if amount_in == 0 || amount_in >> 96 != 0 {
            return Err(r("bad_amount"));
        }
        let pay_to = v["payTo"].as_str().unwrap_or("").to_string();
        if !valid_pay_to(&pay_to) {
            return Err(r("bad_pay_to"));
        }
        // Rate and count first: a refused quote still counts, so nobody scrapes prices.
        let day = day_of(unix_now);
        let lim = self.cfg.limits.clone();
        let vis = self.visitors.entry(h).or_default();
        vis.roll(day);
        if vis.last_quote.is_some_and(|t| unix_now < t + lim.quote_every) || vis.quotes >= lim.quotes_day {
            return Err(r("quote_rate"));
        }
        vis.quotes += 1;
        vis.last_quote = Some(unix_now);
        let now = chain.now().map_err(|_| r("chain_unavailable"))?;
        let (a, b) = (self.cfg.assets[fa].clone(), self.cfg.assets[ta].clone());
        // B5f, design §4: the bound is the pair's spread.
        let mut spread = self.cfg.pair_spread(&a.symbol, &b.symbol);
        let pa = self.priced_leg(chain, &a, now, unix_now, spread)?;
        let pb = self.priced_leg(chain, &b, now, unix_now, spread)?;
        let usd = usd_value(amount_in, pa.usd_e18, a.decimals);
        if usd < lim.swap_min {
            return Err(r("too_small"));
        }
        if usd > lim.swap_max || self.maker.as_ref().is_some_and(|m| usd > m.max_quote_usd) {
            return Err(r("too_large"));
        }
        // The maker: its pair's half-spread, skewed toward the inventory it wants.
        let mut held = (0u128, 0u128);
        if let Some(m) = &self.maker {
            let m = m.clone();
            self.sync(chain, w).map_err(|_| r("chain_unavailable"))?;
            held = (self.inventory(fa, now), self.inventory(ta, now));
            spread = m.quoted_spread(&a.symbol, &b.symbol, held.0, held.1);
        }
        let vis = self.visitors.get(&h).cloned().unwrap_or_default();
        if vis.swaps >= lim.swaps_day {
            return Err(r("swaps_limit"));
        }
        if vis.usd + usd > lim.day_usd {
            return Err(r("day_limit"));
        }
        let out = amount_out(amount_in, pa.usd_e18, a.decimals, pb.usd_e18, b.decimals, spread);
        if out.is_zero() || out >= U256::from(1u128 << 96) {
            return Err(r("bad_amount"));
        }
        let out = out.to::<u128>();
        if lim.visitor_out_day.get(&b.symbol).is_some_and(|m| vis.out.get(&b.symbol).copied().unwrap_or(0) + out > *m) {
            return Err(r("visitor_out_limit"));
        }
        self.desk_roll(day);
        if lim.desk_out_day.get(&b.symbol).is_some_and(|m| self.desk_out.get(&b.symbol).copied().unwrap_or(0) + out > *m) {
            return Err(r("desk_out_limit"));
        }
        self.sync(chain, w).map_err(|_| r("chain_unavailable"))?;
        // One open quote a visitor: the new one replaces the old.
        if let Some(old) = vis.open.clone() {
            self.quotes.remove(&old);
        }
        if self.can_pay(ta, now, None) < out {
            return Err(r("house_short"));
        }
        if let Some(m) = &self.maker {
            m.check_inventory(&a.symbol, &b.symbol, held.0, held.1, amount_in, out).map_err(r)?;
        }
        let q = Quote { id: id.clone(), code: h, from: fa, to: ta, amount_in, amount_out: out, spread_bps: spread, usd, expires: now + self.cfg.quote_secs, created: now, pay_to, prices: [pa, pb] };
        self.quotes.insert(id.clone(), q.clone());
        let before = self.visitors.get_mut(&h).expect("made above").open.replace(id.clone());
        // Kept across a restart, or not given.
        if self.save(unix_now).is_err() {
            self.quotes.remove(&id);
            let back = before.filter(|o| self.quotes.contains_key(o));
            self.visitors.get_mut(&h).expect("made above").open = back;
            return Err(r("store_failed"));
        }
        Ok(q)
    }

    /// One leg's price: [`price`], or for a mainnet feed (B5g) an agreed read of it, at most
    /// [`REMOTE_POLL_SECS`] old, under the feed rules with its age against host time `unix_now`.
    fn leg_price(&mut self, chain: &dyn DeskChain, a: &Asset, now: u64, unix_now: u64) -> std::result::Result<Price, Refusal> {
        let Source::Mainnet { addr, max_age, base } = &a.source else { return price(chain, a, now) };
        let cached = self.remote_last.get(addr).filter(|(t, _)| unix_now < t + REMOTE_POLL_SECS).map(|(_, f)| *f);
        let f = match cached {
            Some(f) => f,
            None => {
                if unix_now < self.remote_retry {
                    return Err("no_price");
                }
                let r = self.remote.as_mut().ok_or("no_price")?;
                match r.read(*addr) {
                    Ok(f) => {
                        self.remote_last.insert(*addr, (unix_now, f));
                        f
                    }
                    Err(e) => {
                        self.remote_retry = unix_now + REMOTE_RETRY_SECS;
                        return Err(if e.downcast_ref::<crate::rpc::Disagree>().is_some() { "sources_disagree" } else { "no_price" });
                    }
                }
            }
        };
        check_feed(&f, unix_now, *max_age).map(|(usd_e18, age)| Price { usd_e18, source: Source::mainnet_label(base), age: Some(age), check: None })
    }

    /// One leg's price for a quote. With the reference configured for the asset (src/refprice.rs),
    /// the leg's feed is the anchor and the sources vote: the median, or `reference_halt` with the
    /// reason (fail closed). Otherwise as before: the feed, cross-checked by the second source.
    fn priced_leg(&mut self, chain: &dyn DeskChain, a: &Asset, now: u64, unix_now: u64, bound_bps: u32) -> std::result::Result<Price, (Refusal, String)> {
        let voted = !matches!(a.source, Source::Fixed { .. }) && self.reference.as_ref().is_some_and(|r| r.covers(&a.symbol));
        if !voted {
            let mut p = self.leg_price(chain, a, now, unix_now).map_err(|c| (c, a.symbol.clone()))?;
            self.cross_check(a, &mut p, bound_bps, unix_now).map_err(|c| (c, a.symbol.clone()))?;
            return Ok(p);
        }
        let anchor = self.leg_price(chain, a, now, unix_now).ok();
        let r = self.reference.as_mut().expect("voted");
        r.price(&a.symbol, anchor.as_ref(), unix_now, bound_bps).map_err(|h| (crate::refprice::HALT, format!("{}: {}", a.symbol, h.reason())))
    }

    /// Whether this leg's feed is cross-checked (B5f): a feed, an id for it, a second source.
    fn checked_leg(&self, a: &Asset) -> bool {
        matches!(a.source, Source::Feed { .. }) && self.cfg.check_ids.contains_key(&a.symbol) && self.check.is_some()
    }

    /// Design §3 rule 1 and §4: a fresh second source must agree with the feed within the bound;
    /// one that is down or stale leaves the leg unchecked.
    fn cross_check(&mut self, a: &Asset, p: &mut Price, bound_bps: u32, unix_now: u64) -> std::result::Result<(), Refusal> {
        if !self.checked_leg(a) {
            return Ok(());
        }
        let id = self.cfg.check_ids[&a.symbol].clone();
        let c = self.check.as_mut().expect("checked_leg");
        let Some((q, age)) = c.usd(&id, unix_now) else { return Ok(()) };
        if !agree(p.usd_e18, q, bound_bps) {
            return Err("sources_disagree");
        }
        p.check = Some((c.name().to_string(), age));
        Ok(())
    }

    /// The quote as the page sees it.
    pub fn quote_json(&self, q: &Quote, house: &str) -> Value {
        let (a, b) = (&self.cfg.assets[q.from], &self.cfg.assets[q.to]);
        let leg = |p: &Price, x: &Asset| {
            let check = match &p.check {
                Some((n, age)) => json!({"source": n, "ageSecs": age}),
                None if self.checked_leg(x) => json!("unchecked: the second source is down or stale"),
                None => Value::Null,
            };
            json!({"asset": x.symbol, "usd": usd_text(p.usd_e18), "source": p.source, "ageSecs": p.age, "check": check})
        };
        let coingecko = q.prices.iter().any(|p| p.check.as_ref().is_some_and(|c| c.0 == "CoinGecko"));
        json!({
            "id": q.id, "from": a.symbol, "to": b.symbol, "amountIn": q.amount_in.to_string(), "amountOut": q.amount_out.to_string(),
            "in": units(q.amount_in, a.decimals), "out": units(q.amount_out, b.decimals), "usd": usd_text(q.usd),
            "spreadBps": q.spread_bps, "expires": q.expires, "house": house, "prices": [leg(&q.prices[0], a), leg(&q.prices[1], b)],
            "attribution": if coingecko { json!("Powered by CoinGecko") } else { Value::Null },
            "demo": "a demo swap of test assets with no value, on a test network",
        })
    }

    /// Settles quote `qid` of code `h` with the visitor's transfer `tx`: pays B (or A back, if
    /// the payment landed after the expiry). Returns the payout's hash and whether it was late.
    pub fn settle(&mut self, chain: &dyn DeskChain, w: &mut dyn HouseWallet, h: [u8; 32], qid: &str, tx: B256, unix_now: u64, entropy: [u8; 96]) -> std::result::Result<(B256, bool, Quote), Refusal> {
        let q = self.quotes.get(qid).filter(|q| q.code == h).cloned().ok_or("unknown_quote")?;
        let m = chain.mined(tx).map_err(|_| "chain_unavailable")?.ok_or("tx_not_found")?;
        if !m.ok {
            return Err("tx_failed");
        }
        let leaves = self.transfer_leaves(&m);
        if leaves.is_empty() {
            return Err("not_a_transfer");
        }
        if m.time < q.created {
            return Err("payment_before_quote");
        }
        self.sync(chain, w).map_err(|_| "chain_unavailable")?;
        let a = self.cfg.assets[q.from].clone();
        let leaf = self.state["notes"]
            .as_array()
            .and_then(|ns| {
                ns.iter().find(|n| {
                    let l = n["leaf"].as_u64().unwrap_or(u64::MAX);
                    leaves.contains(&l)
                        && !self.used.contains_key(&l)
                        && n["asset"].as_u64() == Some(a.id as u64)
                        && n["value"].as_str().and_then(|s| s.parse::<u128>().ok()).is_some_and(|v| v >= q.amount_in)
                })
            })
            .and_then(|n| n["leaf"].as_u64())
            .ok_or("payment_not_found")?;
        let late = m.time > q.expires;
        let (pay_ix, amount) = if late { (q.from, q.amount_in) } else { (q.to, q.amount_out) };
        let pay = self.cfg.assets[pay_ix].clone();
        let now = chain.now().map_err(|_| "chain_unavailable")?;
        let req = json!({"asset": pay.id, "amount": amount.to_string(), "to": q.pay_to, "executor": chain.me().to_string(), "fee": "0", "validAfter": 0, "deadline": now + 600});
        // Written before the payout: a payment is never paid twice, even across a crash.
        self.used.insert(leaf, m.time);
        if self.save(unix_now).is_err() {
            self.used.remove(&leaf);
            return Err("store_failed");
        }
        let (payout, part1) = match self.pay(chain, w, req, entropy) {
            Ok(t) => t,
            Err(PayError::Failed(_)) => {
                // Not paid: the visitor may settle again with the same quote and transaction.
                self.used.remove(&leaf);
                let _ = self.save(unix_now);
                return Err("payout_failed");
            }
            // The split pool's part 2 may have landed: the payment stays used (never paid twice).
            Err(PayError::Unconfirmed) => return Err("payout_unconfirmed"),
        };
        let _ = self.sync(chain, w);
        self.quotes.remove(qid);
        let day = day_of(unix_now);
        let vis = self.visitors.entry(h).or_default();
        vis.roll(day);
        if vis.open.as_deref() == Some(qid) {
            vis.open = None;
        }
        if !late {
            vis.swaps += 1;
            vis.usd += q.usd;
            *vis.out.entry(pay.symbol.clone()).or_default() += amount;
            self.desk_roll(day);
            *self.desk_out.entry(pay.symbol.clone()).or_default() += amount;
        }
        let b = &self.cfg.assets[q.to];
        self.recent.push_front(json!({
            "demo": true, "time": m.time, "block": m.block, "pair": format!("{} -> {}", a.symbol, b.symbol), "in": units(q.amount_in, a.decimals), "out": if late { "paid back in A (late)".to_string() } else { units(q.amount_out, b.decimals) },
            "from": a.symbol, "to": b.symbol, "spreadBps": q.spread_bps, "usd": usd_text(q.usd), "payout": payout.to_string(), "late": late,
        }));
        if let (Some(p1), Some(r)) = (part1, self.recent.front_mut()) {
            r["payoutPart1"] = json!(p1.to_string());
        }
        self.recent.truncate(RECENT);
        // Paid: the payment is marked used already, so a failed write here pays nothing twice.
        let _ = self.save(unix_now);
        Ok((payout, late, q))
    }

    /// The new leaves of the pool's transfers in a mined transaction (two each).
    fn transfer_leaves(&self, m: &Mined) -> Vec<u64> {
        let topic = transacted_topic();
        let mut leaves = vec![];
        for (addr, topics, data) in &m.logs {
            if *addr == self.cfg.pool && topics.first() == Some(&topic) && data.len() >= 160 {
                let first = U256::from_be_slice(&data[128..160]).saturating_to::<u64>();
                leaves.extend([first, first + 1]);
            }
        }
        leaves
    }

    /// The manual refund (the worker README's runbook, `SWAPDESK_REFUND`): pays back the house's
    /// note that transfer `tx` made, in full and in its own asset, to `pay_to`, when no quote used
    /// it (its quote is gone: past retention, or the store was lost). Returns the payout, the
    /// asset and the amount.
    pub fn refund(&mut self, chain: &dyn DeskChain, w: &mut dyn HouseWallet, tx: B256, pay_to: &str, unix_now: u64, entropy: [u8; 96]) -> std::result::Result<(B256, String, u128), Refusal> {
        if !valid_pay_to(pay_to) {
            return Err("bad_pay_to");
        }
        let m = chain.mined(tx).map_err(|_| "chain_unavailable")?.ok_or("tx_not_found")?;
        if !m.ok {
            return Err("tx_failed");
        }
        let leaves = self.transfer_leaves(&m);
        if leaves.is_empty() {
            return Err("not_a_transfer");
        }
        self.sync(chain, w).map_err(|_| "chain_unavailable")?;
        let notes: Vec<(u64, u64, u128)> = self.state["notes"]
            .as_array()
            .map(|ns| {
                ns.iter()
                    .filter_map(|n| Some((n["leaf"].as_u64()?, n["asset"].as_u64()?, n["value"].as_str()?.parse::<u128>().ok()?)))
                    .filter(|(l, _, _)| leaves.contains(l))
                    .collect()
            })
            .unwrap_or_default();
        if notes.is_empty() {
            return Err("payment_not_found");
        }
        let (leaf, asset, amount) = notes.into_iter().find(|(l, _, _)| !self.used.contains_key(l)).ok_or("already_used")?;
        let ix = self.cfg.assets.iter().position(|a| a.id as u64 == asset).ok_or("unknown_asset")?;
        let now = chain.now().map_err(|_| "chain_unavailable")?;
        let req = json!({"asset": asset, "amount": amount.to_string(), "to": pay_to, "executor": chain.me().to_string(), "fee": "0", "validAfter": 0, "deadline": now + 600});
        self.used.insert(leaf, m.time);
        if self.save(unix_now).is_err() {
            self.used.remove(&leaf);
            return Err("store_failed");
        }
        let (payout, part1) = match self.pay(chain, w, req, entropy) {
            Ok(t) => t,
            Err(PayError::Failed(_)) => {
                self.used.remove(&leaf);
                let _ = self.save(unix_now);
                return Err("payout_failed");
            }
            Err(PayError::Unconfirmed) => return Err("payout_unconfirmed"),
        };
        let _ = self.sync(chain, w);
        let sym = self.cfg.assets[ix].symbol.clone();
        self.recent.push_front(json!({
            "demo": true, "time": m.time, "block": m.block, "pair": format!("{sym} -> {sym}"), "in": units(amount, self.cfg.assets[ix].decimals),
            "out": "paid back by hand (refund)", "from": sym, "to": sym, "payout": payout.to_string(), "late": true, "refund": true,
        }));
        if let (Some(p1), Some(r)) = (part1, self.recent.front_mut()) {
            r["payoutPart1"] = json!(p1.to_string());
        }
        self.recent.truncate(RECENT);
        let _ = self.save(unix_now);
        Ok((payout, sym, amount))
    }

    /// The desk's public description (`GET /v1/swap/desk`).
    pub fn info(&self, house: &str) -> Value {
        let l = &self.cfg.limits;
        json!({
            "house": house, "pool": self.cfg.pool.to_string(), "quoteSecs": self.cfg.quote_secs,
            "assets": self.cfg.assets.iter().map(|a| json!({"symbol": a.symbol, "id": a.id, "decimals": a.decimals,
                "source": match &a.source {
                    Source::Feed { addr, max_age } => format!("feed {addr}, refused past {max_age} s"),
                    Source::Mainnet { addr, max_age, base } => format!("{} {addr}, read-only, {} RPCs agreeing, refused past {max_age} s", Source::mainnet_label(base), self.cfg.feed_min_agree),
                    Source::Fixed { test: true, .. } => "configured test price (not a market price)".into(),
                    Source::Fixed { .. } => "1 USD by definition".into(),
                },
                "spreadBps": self.cfg.asset_spread(&a.symbol)})).collect::<Vec<_>>(),
            "spreadBps": self.cfg.spread_bps, "wideSpreadBps": self.cfg.wide_bps, "wide": self.cfg.wide.iter().collect::<Vec<_>>(),
            "pairSpread": "the larger of the two assets' spreads; also the bound of each leg's price checks",
            "limits": {"swapUsd": [usd_text(l.swap_min), usd_text(l.swap_max)], "dayUsd": usd_text(l.day_usd), "swapsDay": l.swaps_day, "quoteEverySecs": l.quote_every, "quotesDay": l.quotes_day},
            "check": match &self.check {
                Some(c) => json!({"source": c.name(), "assets": self.cfg.assets.iter().filter(|a| self.checked_leg(a)).map(|a| a.symbol.clone()).collect::<Vec<_>>(),
                    "bound": "the pair's spread", "attribution": if c.name() == "CoinGecko" { json!("Powered by CoinGecko") } else { Value::Null }}),
                None => Value::Null,
            },
            "note": "S0 demo swap desk on a test network: test assets with no value; the house quotes and pays back by private transfer. Not on mainnet.",
            "reference": self.reference.as_ref().map(|r| r.describe()),
            "maker": self.maker.as_ref().map(|m| m.describe()),
        })
    }
}

// ------------------------------------------------------------------ requests

/// The desk and its code book (the pool relayer's: well-formed codes, the faucet's list).
pub struct Server {
    pub desk: Desk,
    pub codes: crate::poolrelay::CodeBook,
}

impl Server {
    pub fn handle(&mut self, chain: &dyn DeskChain, w: &mut dyn HouseWallet, body: &[u8], unix_now: u64, tag: &str) -> Reply {
        let v: Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => return refuse(tag, "request", "bad_json", ""),
        };
        if v["v"].as_u64() != Some(1) {
            return refuse(tag, "request", "bad_version", "");
        }
        let op = match v["op"].as_str() {
            Some("quote") => "quote",
            Some("settle") => "settle",
            _ => return refuse(tag, "request", "bad_op", ""),
        };
        let h = match self.codes.admit(v["code"].as_str().unwrap_or(""), unix_now) {
            Ok(h) => h,
            Err(e) => return refuse(tag, op, e, ""),
        };
        if op == "quote" {
            let mut id = [0u8; 12];
            getrandom::getrandom(&mut id).expect("os rng");
            return match self.desk.quote(chain, w, h, &v, unix_now, alloy_primitives::hex::encode(id)) {
                Ok(q) => {
                    let body = json!({"ok": true, "quote": self.desk.quote_json(&q, &w.address()), "tag": tag});
                    let (a, b) = (&self.desk.cfg.assets[q.from].symbol, &self.desk.cfg.assets[q.to].symbol);
                    Reply { status: 200, body: body.to_string(), log: format!("{tag} quote {a}->{b} given (spread {} bps)", q.spread_bps) }
                }
                Err((c, d)) => refuse(tag, "quote", c, &d),
            };
        }
        let Some(tx) = v["tx"].as_str().and_then(|s| s.parse::<B256>().ok()) else { return refuse(tag, "settle", "bad_tx", "") };
        let mut entropy = [0u8; 96];
        getrandom::getrandom(&mut entropy).expect("os rng");
        let retries = self.desk.split_retries;
        match self.desk.settle(chain, w, h, v["quote"].as_str().unwrap_or(""), tx, unix_now, entropy) {
            Ok((payout, late, q)) => {
                let b = &self.desk.cfg.assets[if late { q.from } else { q.to }];
                let mut body = json!({"ok": true, "tx": payout.to_string(), "late": late, "asset": b.symbol, "amount": if late { q.amount_in } else { q.amount_out }.to_string(), "tag": tag});
                if let Some(p1) = self.desk.recent.front().and_then(|r| r["payoutPart1"].as_str()) {
                    body["tx1"] = json!(p1);
                }
                let again = if self.desk.split_retries > retries { "split payout: part 2 missed the lock, cleared and sent again with a fresh proof; " } else { "" };
                Reply { status: 200, body: body.to_string(), log: format!("{tag} {again}settle {} sent", if late { "late, paid back" } else { "paid" }) }
            }
            Err(c) => refuse(tag, "settle", c, ""),
        }
    }
}

fn refuse(tag: &str, op: &str, code: Refusal, detail: &str) -> Reply {
    Reply {
        status: if code == "quote_rate" || code == "rate_limited" { 429 } else { 400 },
        body: json!({"ok": false, "error": code, "detail": detail, "tag": tag}).to_string(),
        log: if detail.is_empty() { format!("{tag} {op} refused: {code}") } else { format!("{tag} {op} refused: {code} ({detail})") },
    }
}

fn reply_http(c: &mut dyn Write, status: u16, body: &str) {
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        429 => "Too Many Requests",
        _ => "Bad Request",
    };
    let _ = write!(c, "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
}

fn serve_one(s: &mut Server, chain: &dyn DeskChain, w: &mut dyn HouseWallet, mut c: Box<dyn crate::poolrelay::Conn>, log: &dyn Fn(&str)) {
    use std::io::BufRead;
    let mut r = std::io::BufReader::new(&mut c);
    let first = match r.fill_buf() {
        Ok(b) if !b.is_empty() => b.to_vec(),
        _ => return,
    };
    if first.starts_with(b"GET ") {
        drop(r);
        let body = if first.starts_with(b"GET /health ") || first.starts_with(b"GET /v1/health ") {
            Some(json!({"ok": true}))
        } else if first.starts_with(b"GET /v1/swap/recent ") {
            Some(json!({"ok": true, "swaps": s.desk.recent.iter().collect::<Vec<_>>()}))
        } else if first.starts_with(b"GET /v1/swap/desk ") {
            Some(s.desk.info(&w.address()))
        } else {
            None
        };
        match body {
            Some(b) => reply_http(&mut c, 200, &b.to_string()),
            None => reply_http(&mut c, 404, "{\"error\":\"not_found\"}"),
        }
        return;
    }
    let mut t = [0u8; 6];
    getrandom::getrandom(&mut t).expect("os rng");
    let t = alloy_primitives::hex::encode(t);
    let got = crate::inbox::read_request(&mut r, PATH);
    drop(r);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let reply = match got {
        Ok(body) => s.handle(chain, w, &body, now, &t),
        Err(e) => refuse(&t, "request", e, ""),
    };
    log(&reply.log);
    reply_http(&mut c, reply.status, &reply.body);
}

/// The `swap-desk` role.
pub fn run() -> Result<()> {
    run_role(false)
}

/// The `swap-desk` role, or with `maker` the `maker` role (src/maker.rs): the same protocol and
/// plumbing (`SWAPDESK_*`), with the maker's policy (`MAKER_*`) and 30 s quotes.
pub fn run_role(maker: bool) -> Result<()> {
    let role = if maker { "maker" } else { "swap-desk" };
    let name = crate::env("NAME", role);
    let log = |m: &str| crate::log_line(&name, m);
    crate::Access::current().take(&crate::datalock::data_dir(&name), |m| log(&m))?;
    let rpc = crate::env("EVM_RPC", "http://127.0.0.1:8545");
    let signer = crate::signer_from_env(role)?;
    // The store's key: the keystore's local-store key (PQ5); the anvil dev accounts' public fixture.
    let master = match &signer {
        crate::rpc::Signer::Key(k) => Some(crate::journal::StoreKey::of(k)?),
        _ => None,
    };
    let evm = Evm::new(rpc, signer)?;
    let chain_id = evm.chain_id()?;
    anyhow::ensure!(
        !crate::house::MAINNETS.contains(&chain_id),
        "the {role} refuses mainnet chain {chain_id}: it prices from feeds or a configured test price, and mainnet takes no off-chain price oracle"
    );
    let mut cfg = Config::from_env()?;
    check_sources(chain_id, &cfg, crate::net::private_reads())?;
    let get = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
    let reference = crate::refprice::from_env(chain_id, &get, crate::net::private_reads())?;
    if let Some(r) = &reference {
        r.check_distinct(&anchor_feeds(chain_id, &cfg))?;
    }
    let policy = if maker {
        cfg.quote_secs = get("MAKER_QUOTE_SECS").map(|v| v.trim().parse::<u64>()).transpose().context("MAKER_QUOTE_SECS: whole seconds")?.unwrap_or(crate::maker::QUOTE_SECS);
        anyhow::ensure!((10..=300).contains(&cfg.quote_secs), "MAKER_QUOTE_SECS: 10 to 300 s");
        // Off the local chains a maker quotes only on a voted reference (model §7: 3 of 5 + the feed).
        anyhow::ensure!(
            LOCAL_CHAINS.contains(&chain_id) || reference.as_ref().is_some_and(|r| r.min_agree >= 3),
            "the maker on chain {chain_id} needs the reference price with at least 3 agreeing (REFPRICE_SOURCES, each source's terms accepted)"
        );
        Some(crate::maker::Policy::from_env(&cfg.assets, &get)?)
    } else {
        None
    };
    let listener = crate::poolrelay::Listener::bind_as(&std::env::var("SWAPDESK_LISTEN").context("set SWAPDESK_LISTEN (127.0.0.1:PORT or unix:/path)")?, "SWAPDESK_LISTEN", role)?;
    let check = check_url(chain_id, get("SWAPDESK_CHECK_URL").as_deref())?;
    let seed = house_seed(chain_id, &get)?;
    let mut helper = Helper::start(&crate::env("SWAPDESK_HELPER", "pool-house"), &seed, chain_id, cfg.pool, cfg.from_block)?;
    drop(seed);
    // The P2 split pool (PrivatePoolV2Split): payouts in two parts, proved under configuration P2.
    let split = split_mode(get("SWAPDESK_SPLIT").as_deref(), read_lock_blocks(&EvmDesk { evm: &evm }, cfg.pool))?;
    if split.is_some() {
        anyhow::ensure!(
            helper.params == "p2",
            "the pool is the P2 split pool but the pool-house helper proves with {} parameters: build it with --features p00r-pool-stark/params-p2 (crates/p00r-pool-wasm/src/bin/pool-house.rs)",
            helper.params
        );
    }
    let sealer = match &master {
        Some(k) => k.sealer("swapdesk"),
        None => crate::journal::Sealer::sim_fixture(evm.from, "swapdesk"),
    };
    let store = Store::new(crate::datalock::data_dir(&name).join(if maker { "maker.p00rs" } else { "swapdesk.p00rs" }), sealer, chain_id, cfg.pool);
    let mut codes = crate::poolrelay::CodeBook::new(120, 60, None);
    if let Ok(p) = std::env::var("SWAPDESK_CODES_FILE") {
        codes.watch(p.into())?;
    }
    let ids: Vec<String> = cfg.check_ids.values().cloned().collect();
    let mut s = Server { desk: Desk::new(cfg), codes };
    s.desk.split = split;
    s.desk.reference = reference;
    s.desk.maker = policy;
    s.desk.attach(store).context("the swap desk's store (swapdesk.p00rs) does not open: another key, chain or pool, or altered")?;
    if let Some(u) = check {
        s.desk.check = Some(Box::new(CoinGecko::new(&u, &ids)));
    }
    let unix = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    // B5g: Chainlink's ZEC/USD on Base mainnet, read-only; checked before the first quote.
    if s.desk.cfg.assets.iter().any(|a| matches!(a.source, Source::Mainnet { .. })) {
        let mut r = MainnetRpc::connect(&s.desk.cfg.feed_rpcs, s.desk.cfg.feed_min_agree).context("the mainnet feed's RPCs")?;
        for line in verify_remote(&s.desk.cfg, &mut r, unix())? {
            log(&format!("price source checked: {line}"));
        }
        s.desk.remote = Some(Box::new(r));
    }
    let chain = EvmDesk { evm: &evm };
    s.desk.sync(&chain, &mut helper)?;
    // The runbook's refund by hand: SWAPDESK_REFUND=0xTX:p00rpool1… pays the transfer's note back
    // and exits (the desk itself is stopped meanwhile: one process holds the data directory).
    if let Some(r) = get("SWAPDESK_REFUND") {
        let (tx, to) = r.trim().split_once(':').context("SWAPDESK_REFUND: 0xTX:POOL_ADDRESS")?;
        let tx: B256 = tx.parse().context("SWAPDESK_REFUND: the transfer's hash")?;
        let mut entropy = [0u8; 96];
        getrandom::getrandom(&mut entropy).expect("os rng");
        return match s.desk.refund(&chain, &mut helper, tx, to, unix(), entropy) {
            Ok((payout, sym, _)) => {
                log(&format!("refund by hand: the transfer's {sym} note paid back in full, payout {payout}"));
                Ok(())
            }
            Err(c) => anyhow::bail!("refund refused: {c}"),
        };
    }
    let sources: Vec<String> = s
        .desk
        .cfg
        .assets
        .iter()
        .map(|a| {
            format!(
                "{} {}",
                a.symbol,
                match &a.source {
                    Source::Feed { max_age, .. } => format!("feed (max age {max_age} s)"),
                    Source::Mainnet { max_age, base, .. } => format!("{} (max age {max_age} s)", Source::mainnet_label(base)),
                    Source::Fixed { test: true, .. } => "configured test price".into(),
                    Source::Fixed { .. } => "1 USD".into(),
                }
            )
        })
        .collect();
    log(&format!(
        "{} on chain {chain_id}: {} assets ({}), spread {} bps ({} bps with {}; per asset {}), quotes live {} s, second source {}, reference {}, {} open quotes kept, payouts {}; listening (loopback or unix socket)",
        if maker { "maker" } else { "swap desk" },
        s.desk.cfg.assets.len(),
        sources.join(", "),
        s.desk.cfg.spread_bps,
        s.desk.cfg.wide_bps,
        s.desk.cfg.wide.iter().cloned().collect::<Vec<_>>().join(","),
        {
            let mut v: Vec<String> = s.desk.cfg.asset_spreads.iter().map(|(k, b)| format!("{k}={b}")).collect();
            v.sort();
            if v.is_empty() { "none".to_string() } else { v.join(",") }
        },
        s.desk.cfg.quote_secs,
        s.desk.check.as_ref().map_or("off", |c| c.name()),
        match &s.desk.reference {
            Some(r) => format!("{} agreeing of the feed and {} sources ({})", r.min_agree, r.sources.len(), r.sources.iter().map(|x| x.name()).collect::<Vec<_>>().join(",")),
            None => "the feed alone (no source configured)".into(),
        },
        s.desk.quotes.len(),
        match s.desk.split {
            Some(l) => format!("in two parts on the P2 split pool (lock {l} blocks; proofs under {})", helper.params),
            None => format!("one transact (proofs under {} parameters)", helper.params),
        }
    ));
    if let Some(m) = &s.desk.maker {
        let mut acc: Vec<&String> = m.accept.keys().collect();
        acc.sort();
        log(&format!("maker policy: accepts {}, half-spread {} bps, skew up to {} bps, largest quote {} USD", acc.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(","), m.spread_bps, m.skew_bps, usd_text(m.max_quote_usd)));
    }
    loop {
        match listener.accept() {
            Some(c) => {
                if let Err(e) = s.codes.refresh() {
                    log(&format!("code list re-read failed, keeping the last good one: {e:#}"));
                }
                serve_one(&mut s, &chain, &mut helper, c, &log);
            }
            None => std::thread::sleep(std::time::Duration::from_millis(100)),
        }
    }
}

#[cfg(test)]
mod tests;
