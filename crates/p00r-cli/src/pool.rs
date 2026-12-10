//! The p00l wallet from the command line: what the web app's p00ls tab does (web/app/pools.js,
//! its worker web/app/pool-worker.js), with the same Rust the tab's pool module is built from
//! (`p00r_pool_wasm::Session`), linked natively and built for configuration P2 (the split p00l's
//! verifier, `PoolStarkVerifierP2`; the house's `pool-house` is built the same way).
//!
//! | Step | The tab | Here |
//! |---|---|---|
//! | keys | `new PoolSession(seed, 0, chainId, pool, birthday)` | [`Wallet::open`] |
//! | read the p00l | `logsSince`, `ingest` (in `logChunk` ranges from `fromBlock`) | [`Wallet::sync`], from a saved read point when there is one ([`crate::cache`]) |
//! | the relayer's fee | `relayFee` | [`relay_fee`] |
//! | deposit | `deposit` (a permit and a `Deposit`, signed by the words' EVM key) | [`Wallet::deposit`] |
//! | send, withdraw | `transact`, `feeNoteFor`, `relaySplit` | [`Wallet::transact`] |
//! | checks before proving | `maxNow`, `canSpend` | [`Wallet::can_spend`] |
//! | the root | `folded` (`roots(i)` against the root computed from the leaves) | [`Wallet::folded`] |
//! | "send to" | `recipient` (v4, payment link, short v5 by the key registry, a registered 0x) | [`Wallet::recipient`] |
//!
//! Requests go to the house's pool relayer at `/poolrelay/v1/pool/relay` with the tab's bodies
//! ([`relay_body`], [`split_body`]), the invite code in them; it is never printed.

use crate::cache::{Saved, ScanCache};
use crate::site::{Config, Rpc, clean, fmt_units, quantity};
use crate::transport::Transport;
use p00r_pool_wasm::{Session, d_hex, deposit_commitment, logs_from_json, parse_address_json, request_from_json, resolve_key_log_json};
use p00r_sdk::U256;
use p00r_sdk::key::{DigestSigner, Signer};
use p00r_sdk_wasm::api;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;

/// `Deposited` of the p00l: topic 0 (pools.js `DEPOSITED`).
pub const DEPOSITED: &str = "0x5e3c3eafd3caa96f7a574f5bf9a527e03765b7731d8dd1d4ef39c1c7343c46a6";
/// `roots(uint256)`.
const ROOTS: &str = "0xc2b40ae4";
/// P00lKeyRegistry: `keyOf(address)`, `publishedAt(bytes32)`, `KeyPublished` (topic 0).
const KEY_OF: &str = "0xfa073d76";
const PUBLISHED_AT: &str = "0xf7473ff4";
const KEY_PUBLISHED: &str = "0x41f6c567ca1f4f5733e739b1bb30eb96cfcbe9456c4381d4332509e987e5def9";
const ZERO32: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";
/// The relayer's route on the site (Caddy strips `/poolrelay`).
pub const RELAY_PATH: &str = "/poolrelay/v1/pool/relay";

/// Progress lines: what the tab writes in its output box.
pub type Out<'a> = &'a dyn Fn(&str);

/// One of the p00l's assets (config.json `pool.assets`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PAsset {
    pub id: u32,
    pub symbol: String,
    pub name: String,
    pub decimals: u32,
    pub token: String,
}

/// What the relayer charges (config.json `pool.relay`: its POOLRELAY_PRICES, margin and tip cap,
/// and the gas bound per kind).
#[derive(Clone, Debug)]
pub struct RelayPrices {
    pub price_per_eth: BTreeMap<String, U256>,
    pub margin_bps: u64,
    pub tip_wei: U256,
    pub headroom_bps: u64,
    pub gas: BTreeMap<String, u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Deposit,
    Transfer,
    Withdrawal,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Deposit => "deposit",
            Kind::Transfer => "transfer",
            Kind::Withdrawal => "withdrawal",
        }
    }
}

/// config.json's `pool` (and `keyRegistry`), as pools.js reads them.
#[derive(Clone, Debug)]
pub struct PoolCfg {
    pub chain_id: u64,
    pub address: String,
    pub deposit_relay: String,
    pub relayer: String,
    pub from_block: u64,
    pub log_chunk: u64,
    /// Blocks read again after a saved read point, for reorgs (`pool.reorgMargin`, default 64).
    pub reorg_margin: u64,
    pub fee_asset: u32,
    pub relay: Option<RelayPrices>,
    /// The dev stand-in's fixed fees (`pool.fees`), used only when `relay` is absent.
    pub fees: BTreeMap<String, U256>,
    pub assets: Vec<PAsset>,
    pub split: bool,
    pub params: String,
    pub withdraw_only: bool,
    pub swap: bool,
    pub key_registry: Option<String>,
    pub stage: String,
}

fn addr(v: &Value, what: &str) -> Result<String, String> {
    let s = v.as_str().ok_or_else(|| format!("config.json: no {what}"))?;
    is_addr(s).then(|| s.to_string()).ok_or_else(|| format!("config.json: {what} is not an address"))
}

pub fn is_addr(s: &str) -> bool {
    s.len() == 42 && s.starts_with("0x") && s[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn uint(v: &Value, what: &str) -> Result<U256, String> {
    match v {
        Value::String(s) => U256::from_str_radix(s, 10).map_err(|_| format!("config.json: {what} is not an integer")),
        Value::Number(n) => n.as_u64().map(U256::from).ok_or_else(|| format!("config.json: {what} is not an integer")),
        _ => Err(format!("config.json: no {what}")),
    }
}

/// The proof parameters this program proves with: `p2` (46 queries) for the split p00l.
pub fn our_params() -> &'static str {
    if p00r_pool_wasm::PROOF_LABEL == p00r_pool_wasm::P2_LABEL { "p2" } else { "default" }
}

impl PoolCfg {
    pub fn parse(cfg: &Config) -> Result<PoolCfg, String> {
        let p = &cfg.raw["pool"];
        if !p.is_object() {
            return Err("this site has no p00l (config.json has no pool)".into());
        }
        if p["transport"].as_str() == Some("dev") {
            return Err("this config names the dev stand-in for the pool relayer, which only a --dev build of the web app has".into());
        }
        let mut assets = vec![];
        for a in p["assets"].as_array().ok_or("config.json: pool.assets is not a list")? {
            let symbol = a["symbol"].as_str().filter(|s| !s.is_empty() && s.len() <= 12 && s.bytes().all(|b| b.is_ascii_alphanumeric())).ok_or("config.json: a pool asset without a plain symbol")?;
            assets.push(PAsset {
                id: a["id"].as_u64().and_then(|x| u32::try_from(x).ok()).filter(|x| *x > 0).ok_or("config.json: a pool asset without an id")?,
                symbol: symbol.into(),
                name: a["name"].as_str().ok_or("config.json: a pool asset without a name (the permit's domain)")?.into(),
                decimals: a["decimals"].as_u64().filter(|d| *d <= 36).ok_or("config.json: a pool asset without decimals")? as u32,
                token: addr(&a["token"], "a pool asset's token")?,
            });
        }
        let relay = if p["relay"].is_object() {
            let r = &p["relay"];
            let mut price_per_eth = BTreeMap::new();
            for (k, v) in r["pricePerEth"].as_object().ok_or("config.json: pool.relay.pricePerEth")? {
                price_per_eth.insert(k.clone(), uint(v, "a relay price")?);
            }
            let mut gas = BTreeMap::new();
            for (k, v) in r["gas"].as_object().ok_or("config.json: pool.relay.gas")? {
                gas.insert(k.clone(), v.as_u64().ok_or("config.json: pool.relay.gas: integers")?);
            }
            Some(RelayPrices {
                price_per_eth,
                margin_bps: r["marginBps"].as_u64().ok_or("config.json: pool.relay.marginBps")?,
                tip_wei: if r["tipWei"].is_null() { U256::ZERO } else { uint(&r["tipWei"], "pool.relay.tipWei")? },
                headroom_bps: r["headroomBps"].as_u64().unwrap_or(0),
                gas,
            })
        } else {
            None
        };
        let mut fees = BTreeMap::new();
        if let Some(f) = p["fees"].as_object() {
            for (k, v) in f {
                fees.insert(k.clone(), uint(v, "a pool fee")?);
            }
        }
        let fee_asset = p["feeAsset"].as_u64().unwrap_or(1) as u32;
        if !assets.iter().any(|a| a.id == fee_asset) {
            return Err(format!("the pool config's fee asset {fee_asset} is not one of its assets"));
        }
        let key_registry = match &cfg.raw["keyRegistry"] {
            Value::Null => None,
            v => Some(addr(v, "keyRegistry")?),
        };
        Ok(PoolCfg {
            chain_id: cfg.chain_id,
            address: addr(&p["address"], "pool.address")?,
            deposit_relay: addr(&p["depositRelay"], "pool.depositRelay")?,
            relayer: addr(&p["relayer"], "pool.relayer")?,
            from_block: p["fromBlock"].as_u64().unwrap_or(0),
            log_chunk: p["logChunk"].as_u64().filter(|n| *n > 0).unwrap_or(if cfg.chain_id == 84532 { 200 } else { 10_000 }),
            reorg_margin: p["reorgMargin"].as_u64().unwrap_or(crate::cache::DEFAULT_REORG_MARGIN),
            fee_asset,
            relay,
            fees,
            assets,
            split: p["split"].as_bool().unwrap_or(false),
            params: p["params"].as_str().unwrap_or("default").to_string(),
            withdraw_only: p["withdrawOnly"].as_bool().unwrap_or(false),
            swap: !p["swap"].is_null() && p["swap"] != json!(false),
            key_registry,
            stage: cfg.raw["stage"].as_str().unwrap_or("").to_string(),
        })
    }

    /// The asset named `sym` (any case).
    pub fn asset(&self, sym: &str) -> Result<&PAsset, String> {
        self.assets.iter().find(|a| a.symbol.eq_ignore_ascii_case(sym)).ok_or_else(|| format!("{sym}: not an asset of this p00l ({})", self.assets.iter().map(|a| a.symbol.as_str()).collect::<Vec<_>>().join(", ")))
    }

    pub fn by_id(&self, id: u32) -> Option<&PAsset> {
        self.assets.iter().find(|a| a.id == id)
    }

    /// The one fee asset (test zZEC by default).
    pub fn fee(&self) -> &PAsset {
        self.by_id(self.fee_asset).expect("checked in parse")
    }

    /// Refuses a p00l whose verifier takes other proofs than this program makes.
    pub fn check_params(&self) -> Result<(), String> {
        if self.params != our_params() {
            return Err(format!("this site's p00l takes {} proofs and p00r proves for configuration {}: not started", self.params, our_params()));
        }
        Ok(())
    }
}

/// An amount as the tab reads one (pools.js `parse`): up to 12 digits, a point, at most `dec`
/// decimals.
pub fn parse_amount(text: &str, dec: u32) -> Result<u128, String> {
    let bad = || format!("\"{text}\" is not an amount: digits, and at most {dec} after the point");
    let t = text.trim();
    let (int, frac) = match t.split_once('.') {
        Some((i, f)) => (i, f),
        None => (t, ""),
    };
    if int.is_empty() || int.len() > 12 || !int.bytes().all(|b| b.is_ascii_digit()) || !frac.bytes().all(|b| b.is_ascii_digit()) || frac.len() > dec as usize {
        return Err(bad());
    }
    let scale = 10u128.checked_pow(dec).ok_or_else(bad)?;
    let f = if frac.is_empty() { 0 } else { format!("{frac:0<width$}", width = dec as usize).parse::<u128>().map_err(|_| bad())? };
    int.parse::<u128>().map_err(|_| bad())?.checked_mul(scale).and_then(|x| x.checked_add(f)).ok_or_else(bad)
}

/// The relayer's fee for a `kind` of asset `a`, in its base units (pools.js `relayFee`):
/// gas x (2 x base fee + tip) x price x (1 + margin) x (1 + headroom), rounded up.
pub fn relay_fee(p: &PoolCfg, a: &PAsset, kind: Kind, base_fee: U256) -> Result<u128, String> {
    let Some(r) = &p.relay else {
        return u128::try_from(p.fees.get(&a.symbol).copied().unwrap_or_default()).map_err(|_| "pool.fees: too large".into());
    };
    let per_eth = r.price_per_eth.get(&a.symbol).copied().unwrap_or_default();
    if per_eth.is_zero() {
        return Err(format!("the pool relayer has no price for {}", a.symbol));
    }
    let gas = U256::from(*r.gas.get(kind.name()).ok_or_else(|| format!("config.json: pool.relay.gas.{}", kind.name()))?);
    let per_gas = U256::from(2u8) * base_fee + r.tip_wei;
    let num = gas * per_gas * per_eth * U256::from(10_000 + r.margin_bps) * U256::from(10_000 + r.headroom_bps);
    let den = U256::from(10u8).pow(U256::from(26u8));
    u128::try_from((num + den - U256::from(1u8)) / den).map_err(|_| "the relayer's fee: too large".into())
}

/// A JSON object with its keys in the order given (JSON.stringify of the tab's object literals).
pub fn ordered(pairs: &[(&str, Value)]) -> String {
    let parts: Vec<String> = pairs.iter().map(|(k, v)| format!("{}:{v}", json!(k))).collect();
    format!("{{{}}}", parts.join(","))
}

/// The body of one relayed call (pools.js `relay`): `{"v":1,"code","to","data"}`.
pub fn relay_body(code: &str, to: &str, data: &str) -> String {
    ordered(&[("v", json!(1)), ("code", json!(code)), ("to", json!(to)), ("data", json!(data))])
}

/// The body of a split spend (pools.js `relaySplit`): part 1 as `data`, part 2 as `data2`.
pub fn split_body(code: &str, pool: &str, data1: &str, data2: &str) -> String {
    ordered(&[("v", json!(1)), ("code", json!(code)), ("to", json!(pool)), ("data", json!(data1)), ("data2", json!(data2))])
}

/// The relayer's answer: `(tx1, tx)` or the refusal in the tab's words.
pub fn relay_reply(status: u16, body: &[u8], what: &str) -> Result<(Option<String>, String), String> {
    let j: Value = serde_json::from_slice(body).unwrap_or(json!({}));
    let s = |k: &str| j[k].as_str().map(clean);
    if s("error").as_deref() == Some("bad_code") {
        return Err("the pool relayer did not accept that code: use the invite code from your invitation".into());
    }
    if status != 200 || j["ok"] != json!(true) {
        let why = s("error").unwrap_or_else(|| status.to_string());
        let after = s("tx1").map(|t| format!(" after part 1 ({t}; your note is free again after 30 blocks)")).unwrap_or_default();
        let tag = s("tag").map(|t| format!(" (tag {t})")).unwrap_or_default();
        return Err(format!("the pool relayer refused the {what}: {why}{after}{tag}"));
    }
    let tx = s("tx").filter(|t| t.len() == 66 && t.starts_with("0x")).ok_or_else(|| format!("the pool relayer answered the {what} without a transaction"))?;
    Ok((s("tx1"), tx))
}

fn u64_of(v: &Value) -> u64 {
    quantity(v).ok().and_then(|q| u64::try_from(q).ok()).unwrap_or(0)
}

fn word_at(r: &str, i: usize) -> String {
    format!("0x{}", r.get(2 + 64 * i..2 + 64 * (i + 1)).unwrap_or(""))
}

fn hex_u256(s: &str) -> U256 {
    U256::from_str_radix(s.trim_start_matches("0x"), 16).unwrap_or_default()
}

/// A payment link's token from what was pasted: the token itself, or a link with `#pay=` or
/// `?pay=` (pools.js `payToken`).
pub fn pay_token(text: &str) -> String {
    for k in ["#pay=", "?pay=", "&pay="] {
        if let Some(i) = text.find(k) {
            let rest = &text[i + k.len()..];
            let end = rest.find(|c: char| c == '&' || c == '#' || c.is_whitespace()).unwrap_or(rest.len());
            return percent_decode(&rest[..end]);
        }
    }
    text.to_string()
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit() {
            let d = |c: u8| (c as char).to_digit(16).unwrap_or(0) as u8;
            out.push(d(b[i + 1]) << 4 | d(b[i + 2]));
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Who "send to" names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Recipient {
    /// A p00l address: `to` the full (version 4) address the proof encrypts to.
    P00l { to: String, short: String, source: String },
    /// A 0x address that only a public withdrawal reaches.
    Public { to: String, why: String },
}

/// What one transact did.
#[derive(Clone, Debug)]
pub struct Done {
    /// The transaction that lands the spend (part 2 on the split p00l).
    pub tx: String,
    pub tx1: Option<String>,
    pub block: u64,
    pub gas: u64,
    pub fee: u128,
    /// Every fee this action paid the relayer in the fee asset (a fee note's transfer included).
    pub fees: u128,
    pub relays: u32,
    pub prove_ms: u64,
}

/// What can move in one spend (pools.js `maxNow`).
#[derive(Clone, Debug, Default)]
pub struct MaxNow {
    pub max: u128,
    pub f: u128,
    pub xs: Vec<u128>,
    pub why: String,
    pub merge: u128,
}

fn desc(mut v: Vec<u128>) -> Vec<u128> {
    v.sort_by(|a, b| b.cmp(a));
    v
}

/// The visitor's p00l wallet on the site's p00l.
pub struct Wallet<'a> {
    pub rpc: Rpc<'a>,
    t: &'a dyn Transport,
    pub p: PoolCfg,
    s: Session,
    next: u64,
    /// The full p00l address (version 4).
    pub address: String,
    pub state: Value,
    signer: Signer,
    code: Option<String>,
    out: Out<'a>,
    /// The saved read point (none with `--no-cache`), the logs read so far to save in it, and a
    /// wallet that has read nothing yet, to start again from the deploy block if a resumed read
    /// disagrees with the p00l's root.
    cache: Option<ScanCache>,
    logs: Vec<Value>,
    fresh: Option<Session>,
    resumed: Option<u64>,
}

/// How a run's p00l read started (for the tests and the progress lines).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    /// From the p00l's deploy block (no saved read point, or `--no-cache`).
    Deploy,
    /// From a saved read point, less the reorg margin: the first block read again.
    Resumed(u64),
}

impl<'a> Wallet<'a> {
    /// The wallet of the words' seed (`seed`, wiped by the caller) at account 0, as the tab opens
    /// it, reading the p00l from its deploy block on every run.
    pub fn open(t: &'a dyn Transport, cfg: &Config, seed: &[u8; 64], signer: Signer, code: Option<String>, out: Out<'a>) -> Result<Wallet<'a>, String> {
        Wallet::open_cached(t, cfg, seed, signer, code, out, None)
    }

    /// As [`Wallet::open`], resuming from the read point saved in `cache_dir` when there is a
    /// usable one (cache.rs), and saving it again after each read whose root the p00l confirms.
    pub fn open_cached(t: &'a dyn Transport, cfg: &Config, seed: &[u8; 64], signer: Signer, code: Option<String>, out: Out<'a>, cache_dir: Option<&Path>) -> Result<Wallet<'a>, String> {
        let p = PoolCfg::parse(cfg)?;
        p.check_params()?;
        let pool = p00r_pool_wasm::address_in(&p.address)?;
        let s = Session::new(seed, 0, p.chain_id, pool, p.from_block)?;
        let address = s.address().encode();
        let next = p.from_block;
        let cache = cache_dir.map(|d| ScanCache::new(d, p.chain_id, &p.address, p.from_block));
        let fresh = if cache.is_some() { Some(Session::new(seed, 0, p.chain_id, pool, p.from_block)?) } else { None };
        let mut w = Wallet { rpc: Rpc::new(t), t, p, state: s.state(), s, next, address, signer, code, out, cache, logs: vec![], fresh, resumed: None };
        w.resume();
        Ok(w)
    }

    /// Where this run's read started.
    pub fn start(&self) -> Start {
        self.resumed.map_or(Start::Deploy, Start::Resumed)
    }

    /// Loads the saved read point into the wallet: its logs trial-decrypted here with this
    /// wallet's keys, the reorg margin read again. Any problem: the file discarded, said, and the
    /// read starts at the deploy block.
    fn resume(&mut self) {
        let Some(c) = self.cache.clone() else { return };
        let shown = c.path.display().to_string();
        let saved = match c.load() {
            Ok(Some(s)) => s,
            Ok(None) => {
                self.say(&format!("no saved read point for this p00l yet: reading its logs from its deploy block (block {}); saved for the next run in {shown}", self.p.from_block));
                return;
            }
            Err(why) => {
                c.discard();
                self.say(&format!("the saved read point {shown} is not usable ({why}): discarded; reading the p00l's logs from its deploy block"));
                return;
            }
        };
        let to = saved.scanned_to;
        let Some((logs, next)) = saved.resume(self.p.from_block, self.p.reorg_margin) else {
            self.say(&format!("the saved read point (block {to}) is within {} blocks of the p00l's deploy block: reading from its deploy block", self.p.reorg_margin));
            return;
        };
        let t = Instant::now();
        match logs_from_json(&Value::Array(logs.clone())).and_then(|raw| self.s.ingest(&raw)) {
            Ok(n) => {
                self.say(&format!(
                    "saved read point: block {to}, {n} p00l events trial-decrypted here in {:.2} s; reading from block {next} ({} blocks again for reorgs)",
                    t.elapsed().as_secs_f64(),
                    to + 1 - next
                ));
                self.logs = logs;
                self.next = next;
                self.resumed = Some(next);
            }
            Err(why) => {
                self.restart();
                c.discard();
                self.say(&format!("the saved read point {shown} is not usable ({why}): discarded; reading the p00l's logs from its deploy block"));
            }
        }
    }

    /// Forgets what was read: the wallet that has read nothing takes over, from the deploy block.
    fn restart(&mut self) {
        if let Some(f) = self.fresh.take() {
            self.s = f;
        }
        self.next = self.p.from_block;
        self.logs.clear();
        self.resumed = None;
        self.state = self.s.state();
    }

    /// A resumed read the chain or the root disagrees with: the file discarded, said, and the
    /// p00l read again from its deploy block. False when the read was not resumed (nothing to
    /// fall back to).
    fn fall_back(&mut self, why: &str) -> bool {
        if self.resumed.is_none() || self.fresh.is_none() {
            return false;
        }
        if let Some(c) = &self.cache {
            c.discard();
        }
        self.say(&format!("{why}: the saved read point is discarded; reading the p00l's logs again from its deploy block"));
        self.restart();
        true
    }

    /// Saves the read point (only after the p00l confirmed the root). A failure is said, not fatal.
    fn save(&self) {
        let Some(c) = &self.cache else { return };
        if self.next <= self.p.from_block {
            return;
        }
        if let Err(e) = c.save(&Saved { scanned_to: self.next - 1, logs: self.logs.clone() }) {
            self.say(&format!("the read point was not saved: {e}"));
        }
    }

    fn say(&self, l: &str) {
        (self.out)(l)
    }

    fn code(&self) -> Result<&str, String> {
        self.code.as_deref().ok_or_else(|| "the pool relayer needs your invite code: --code, or P00R_CODE in the environment".into())
    }

    /// Reads the p00l's new logs into the wallet (pools.js `logsSince` and `ingest`). With a read
    /// point, a long read (from the deploy block) is checked against the p00l's root and saved at
    /// once, so a command that stops later does not read it all again.
    pub fn sync(&mut self) -> Result<&Value, String> {
        let n = self.read()?;
        if self.cache.is_some() && n > 20 * self.p.log_chunk {
            self.check_root()?;
            self.save();
        }
        self.state = self.s.state();
        Ok(&self.state)
    }

    /// The blocks from `next` to the head, in `log_chunk` ranges. Returns how many were read.
    fn read(&mut self) -> Result<u64, String> {
        let mut head = self.rpc.block_number()?;
        if head + 1 < self.next && self.fall_back(&format!("the chain's head (block {head}) is before the saved read point (block {})", self.next - 1)) {
            head = self.rpc.block_number()?;
        }
        if head < self.next {
            return Ok(0);
        }
        let n = head - self.next + 1;
        let t = Instant::now();
        if n > 20 * self.p.log_chunk {
            self.say(&format!("reading the p00l's logs: {n} blocks from block {} in ranges of {}", self.next, self.p.log_chunk));
        }
        let filter = json!({"address": self.p.address});
        let mut logs = vec![];
        let mut b = self.next;
        while b <= head {
            let e = (b + self.p.log_chunk - 1).min(head);
            for l in self.rpc.get_logs(&filter, b, e)? {
                logs.push(json!({"blockNumber": l["blockNumber"], "topics": l["topics"], "data": l["data"]}));
            }
            b = e + 1;
        }
        let logs = Value::Array(logs);
        self.s.ingest(&logs_from_json(&logs)?)?;
        if self.cache.is_some()
            && let Value::Array(l) = logs
        {
            self.logs.extend(l);
        }
        self.next = head + 1;
        if n > 20 * self.p.log_chunk {
            self.say(&format!("read to block {head} in {:.1} s", t.elapsed().as_secs_f64()));
        }
        Ok(n)
    }

    /// This wallet's unspent notes of `a` (values), from the state last read.
    pub fn notes_of(&self, a: &PAsset) -> Vec<u128> {
        self.state["notes"].as_array().map(|v| v.as_slice()).unwrap_or(&[]).iter().filter(|n| n["spent"] != json!(true) && n["asset"].as_u64() == Some(a.id as u64) && n["value"] != json!("0")).filter_map(|n| n["value"].as_str()?.parse().ok()).collect()
    }

    /// The pool's root in ring slot `i` (`roots(uint256)`).
    pub fn chain_root(&self, i: u64) -> Result<String, String> {
        self.rpc.eth_call(&self.p.address, &format!("{ROOTS}{i:064x}"))
    }

    /// After an action (and before showing balances): reads the p00l and checks that the root
    /// computed here from its leaves is the one the p00l keeps in that slot (pools.js `folded`).
    /// With a read point, it is saved once the root agrees.
    pub fn folded(&mut self) -> Result<(), String> {
        self.read()?;
        self.check_root()?;
        self.save();
        self.state = self.s.state();
        Ok(())
    }

    /// The root computed here from the leaves against the p00l's in that slot: `Some(why)` when
    /// they differ.
    fn root_differs(&self) -> Result<Option<String>, String> {
        let st = self.s.state();
        let r = &st["root"];
        if !r.is_object() {
            // Leaves with a gap make no tree: after a resume, the saved logs missed some.
            if self.resumed.is_some() && st["leaves"].as_u64().unwrap_or(0) > 0 {
                return Ok(Some("the saved read point's leaves have a gap (no root can be computed from them)".into()));
            }
            return Ok(None);
        }
        let on = self.chain_root(r["rootIndex"].as_u64().unwrap_or(0))?;
        let mine = r["root"].as_str().unwrap_or("");
        if hex_u256(&on) == hex_u256(mine) {
            return Ok(None);
        }
        Ok(Some(format!("the root computed here from the p00l's leaves ({}…) is not the p00l's root in slot {} ({}…)", &mine[..mine.len().min(12)], r["rootIndex"], &on[..on.len().min(12)])))
    }

    /// The root checked; after a resumed read that disagrees, the p00l read again from its
    /// deploy block and checked again.
    fn check_root(&mut self) -> Result<(), String> {
        let Some(why) = self.root_differs()? else { return Ok(()) };
        if !self.fall_back(&why) {
            return Err(format!("{why}: read the p00l's logs again from its deploy block"));
        }
        self.read()?;
        match self.root_differs()? {
            None => Ok(()),
            Some(why) => Err(format!("{why}: read the p00l's logs again from its deploy block")),
        }
    }

    fn base_fee(&self) -> Result<U256, String> {
        let b = self.rpc.latest()?;
        Ok(hex_u256(b["baseFeePerGas"].as_str().ok_or("the latest block has no baseFeePerGas")?))
    }

    pub fn relay_fee(&self, a: &PAsset, kind: Kind) -> Result<u128, String> {
        let base = if self.p.relay.is_some() { self.base_fee()? } else { U256::ZERO };
        relay_fee(&self.p, a, kind, base)
    }

    fn deadline(&self, s: u64) -> Result<u64, String> {
        Ok(self.rpc.now()? + s)
    }

    fn post_relay(&self, body: &str, what: &str) -> Result<(Option<String>, String), String> {
        let r = self.t.post(RELAY_PATH, "application/json", body.as_bytes()).map_err(|e| format!("the pool relayer did not answer the {what}: {e}"))?;
        relay_reply(r.status, &r.body, what)
    }

    /// One relayed call: the receipt, refused unless it succeeded (pools.js `relay`).
    fn relay(&self, to: &str, data: &str, what: &str) -> Result<(Value, u64), String> {
        let t = Instant::now();
        let (_, tx) = self.post_relay(&relay_body(self.code()?, to, data), what)?;
        let rc = self.rpc.receipt(&tx)?;
        if rc["status"] != json!("0x1") {
            return Err(format!("the {what} was sent but reverted on chain ({tx})"));
        }
        Ok((rc, t.elapsed().as_millis() as u64))
    }

    /// The split p00l's spend: part 1 then part 2 from one request (pools.js `relaySplit`).
    fn relay_split(&self, r: &Value, what: &str) -> Result<(Value, Value, u64), String> {
        let t = Instant::now();
        let s = &r["split"];
        let c1 = s["calldata1"].as_str().ok_or("the pool module gave no split calldata (is the request split?)")?;
        let c2 = s["calldata2"].as_str().ok_or("the pool module gave no split calldata")?;
        let queries = s["queries"].as_u64().unwrap_or(0);
        let lower = s["lower"].as_u64().unwrap_or(0);
        self.say(&format!(
            "{what}: step 1 of 2: the relayer checks both halves of the proof, then sends part 1 ({} B of proof, {} B of calldata: the header, the out-of-domain check and {lower} of {queries} queries), which locks your note for 30 blocks; then part 2 ({} B of proof: the other {} queries), which spends it",
            s["part1Bytes"], (c1.len() - 2) / 2, s["part2Bytes"], queries.saturating_sub(lower)
        ));
        let (tx1, tx) = self.post_relay(&split_body(self.code()?, &self.p.address, c1, c2), what)?;
        let tx1 = tx1.ok_or_else(|| format!("the pool relayer answered the {what} without part 1's transaction"))?;
        let rc1 = self.rpc.receipt(&tx1)?;
        let rc = self.rpc.receipt(&tx)?;
        if rc1["status"] != json!("0x1") || rc["status"] != json!("0x1") {
            return Err(format!("the {what} was sent but a part reverted on chain ({tx1}, {tx})"));
        }
        self.say(&format!("{what}: part 1 in block {} ({} gas), part 2 in block {} ({} gas)", u64_of(&rc1["blockNumber"]), u64_of(&rc1["gasUsed"]), u64_of(&rc["blockNumber"]), u64_of(&rc["gasUsed"])));
        Ok((rc, rc1, t.elapsed().as_millis() as u64))
    }

    /// A deposit of `amount` of `a` from the words' EVM address (pools.js `deposit`): a permit for
    /// the DepositRelay and a `Deposit`, both signed here, sent by the house's pool relayer for
    /// its fee in `a`. Returns the transaction and the fee.
    pub fn deposit(&mut self, a: &PAsset, amount: u128) -> Result<(String, u128), String> {
        if self.p.withdraw_only {
            return Err("previous p00l (withdraw only): deposits, sends and swaps go to the current p00l".into());
        }
        let owner = self.signer.address().to_string();
        let f = self.relay_fee(a, Kind::Deposit)?;
        let mut rseed = [0u8; 32];
        getrandom::getrandom(&mut rseed).map_err(|_| "no random numbers from the OS")?;
        let note = self.s.deposit_note(None, a.id, amount, &rseed);
        rseed.fill(0);
        let (p_digest, ct) = note?;
        let (p_hex, ct_hex) = (d_hex(&p_digest), p00r_pool_wasm::hex(&ct));
        let call = |name: &str, args: Value| api::call(name, &args);
        let nonce = loop {
            let mut b = [0u8; 8];
            getrandom::getrandom(&mut b[2..]).map_err(|_| "no random numbers from the OS")?;
            let n = u64::from_be_bytes(b);
            let used = api::decode_small(&self.rpc.eth_call(&self.p.deposit_relay, &call("relayNonceUsed", json!({"owner": owner, "nonce": n.to_string()}))?)?, 8)?;
            if used == 0 {
                break n;
            }
        };
        let dl = self.deadline(3600)?;
        let value = amount.checked_add(f).ok_or("amount + fee: too large")?.to_string();
        let pnonce = api::decode_word(&self.rpc.eth_call(&a.token, &call("permitNonce", json!({"owner": owner}))?)?)?;
        let b = DepositBuild { chain_id: self.p.chain_id, pool: &self.p.address, relay: &self.p.deposit_relay, relayer: &self.p.relayer, owner: &owner, asset: a, amount, fee: f, p: &p_hex, ciphertext: &ct_hex, nonce, deadline: dl, permit_nonce: &pnonce };
        let (permit_req, dep_req) = (b.permit(), b.deposit());
        let sign = |primary: &str, req: &Value| -> Result<String, String> {
            let d = api::signed(primary, req)?.digest();
            self.signer.sign_digest(d).map(|s| s.to_hex()).map_err(|e| format!("sign: {e}"))
        };
        let psig = sign("Permit", &permit_req)?;
        let dsig = sign("Deposit", &dep_req)?;
        let ours = api::signed("Deposit", &dep_req)?.digest().to_string();
        let theirs = api::decode_b256(&self.rpc.eth_call(&self.p.deposit_relay, &call("relayDigestOf", json!({"deposit": dep_req["message"]}))?)?)?;
        if !ours.eq_ignore_ascii_case(&theirs) {
            return Err(format!("the DepositRelay's digestOf ({}…) is not the digest signed here ({}…): not sent", &theirs[..18.min(theirs.len())], &ours[..18]));
        }
        self.say(&format!("signed: a permit for the DepositRelay and a Deposit (digest {}…; the relay's digestOf agrees); relayer fee {} {}", &ours[..18], fmt_units(f, a.decimals), a.symbol));
        let data = call("depositFor", json!({"deposit": dep_req["message"], "sig": dsig, "permit": {"value": value, "deadline": dl.to_string(), "sig": psig}}))?;
        let (rc, ms) = self.relay(&self.p.deposit_relay, &data, "deposit")?;
        let ev = rc["logs"].as_array().and_then(|ls| ls.iter().find(|l| l["address"].as_str().is_some_and(|x| x.eq_ignore_ascii_case(&self.p.address)) && l["topics"][0].as_str().is_some_and(|t| t.eq_ignore_ascii_case(DEPOSITED))).cloned());
        let agrees = ev.as_ref().and_then(|e| {
            let d = e["data"].as_str()?;
            let cm = format!("0x{}", d.get(2 + 64..2 + 128)?);
            let leaf = u64::from_str_radix(d.get(2 + 128..2 + 192)?, 16).ok()?;
            Some(hex_u256(&d_hex(&deposit_commitment(a.id, amount, &p_digest, leaf))) == hex_u256(&cm))
        });
        let tx = rc["transactionHash"].as_str().unwrap_or("").to_string();
        self.say(&format!(
            "deposit: mined in block {}, {} gas paid by the house, {:.1} s from the request to the receipt; the p00l's commitment {} this wallet's",
            u64_of(&rc["blockNumber"]),
            u64_of(&rc["gasUsed"]),
            ms as f64 / 1000.0,
            if agrees == Some(true) { "equals" } else { "is NOT" }
        ));
        if agrees != Some(true) {
            return Err(format!("the deposit landed ({tx}) but its commitment is not this wallet's note: tell the project"));
        }
        Ok((tx, f))
    }

    /// Proves `request` here (pools.js `prove`).
    fn prove(&mut self, request: &Value, what: &str) -> Result<Value, String> {
        self.sync()?;
        self.say(&format!("proving the {what} here…"));
        let mut entropy = [0u8; 96];
        getrandom::getrandom(&mut entropy).map_err(|_| "no random numbers from the OS")?;
        let r = request_from_json(request, &entropy);
        entropy.fill(0);
        let t = Instant::now();
        let mut out = self.s.transact(&r?)?;
        let ms = t.elapsed().as_millis() as u64;
        out["proveMs"] = json!(ms);
        let spends: Vec<String> = out["spends"].as_array().map(|v| v.iter().map(|x| x.to_string()).collect()).unwrap_or_default();
        self.say(&format!("{what}: STARK proof in {:.2} s (verified here first), {} bytes of calldata, spending note(s) at leaf {}", ms as f64 / 1000.0, (out["calldata"].as_str().unwrap_or("0x").len() - 2) / 2, spends.join(" and ")));
        Ok(out)
    }

    /// A transfer of `a` (not the fee asset) that leaves change needs a whole small fee note:
    /// made first when there is none (pools.js `feeNoteFor`).
    pub fn fee_note_for(&mut self, a: &PAsset, amount: u128, f: u128, kind: Kind) -> Result<Option<Done>, String> {
        self.sync()?;
        let fa = self.p.fee().clone();
        let fs = self.notes_of(&fa);
        if !fs.iter().any(|v| *v >= f) {
            return Err(format!("no {} note in your p00l wallet: every relayer fee is paid in {}, so deposit a little {} first", fa.symbol, fa.symbol, fa.symbol));
        }
        if kind != Kind::Transfer || self.notes_of(a).contains(&amount) || fs.iter().any(|v| *v >= f && *v <= 2 * f) {
            return Ok(None);
        }
        self.say(&format!("a fee note first: {} {} sent to yourself inside the p00l (your transfer leaves change in {}, so its fee is a whole small {} note)", fmt_units(f * 3 / 2, fa.decimals), fa.symbol, a.symbol, fa.symbol));
        let me = self.address.clone();
        let made = self.transact(&fa, f * 3 / 2, &json!({"to": me}), Kind::Transfer)?;
        self.folded()?;
        Ok(Some(made))
    }

    /// A transfer (`extra` = `{"to": full address}`) or a withdrawal (`{"recipient": 0x}`) of
    /// `amount` of `a`, proven here and sent by the house's pool relayer (pools.js `transact`).
    pub fn transact(&mut self, a: &PAsset, amount: u128, extra: &Value, kind: Kind) -> Result<Done, String> {
        let fa = self.p.fee().clone();
        let what = kind.name();
        let f = self.relay_fee(&fa, kind)?;
        let made = if f > 0 && a.id != fa.id { self.fee_note_for(a, amount, f, kind)? } else { None };
        let mut request = json!({"asset": a.id, "amount": amount.to_string(), "executor": self.p.relayer, "fee": f.to_string(), "feeAsset": fa.id, "maxFee": (2 * f).to_string(), "validAfter": 0, "deadline": self.deadline(3600)?});
        if self.p.split {
            request["split"] = json!(true);
        }
        for (k, v) in extra.as_object().into_iter().flatten() {
            request[k] = v.clone();
        }
        let r = self.prove(&request, what)?;
        let fee: u128 = r["fee"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0);
        let named: Vec<String> = r["args"]["slotAssets"].as_array().into_iter().flatten().filter_map(|x| x.as_u64()).filter(|x| *x != 0).filter_map(|x| self.p.by_id(x as u32)).map(|x| x.symbol.clone()).collect();
        self.say(&format!("{what}: relayer fee {} {}, paid from your {} note in the p00l (the calldata names {})", fmt_units(fee, fa.decimals), fa.symbol, fa.symbol, if named.is_empty() { "no asset".to_string() } else { named.join(" and ") }));
        let (rc, rc1, ms) = if self.p.split {
            let (rc, rc1, ms) = self.relay_split(&r, what)?;
            (rc, Some(rc1), ms)
        } else {
            let (rc, ms) = self.relay(&self.p.address, r["calldata"].as_str().unwrap_or(""), what)?;
            (rc, None, ms)
        };
        let gas = u64_of(&rc["gasUsed"]) + rc1.as_ref().map(|r| u64_of(&r["gasUsed"])).unwrap_or(0);
        let block = u64_of(&rc["blockNumber"]);
        self.say(&format!("{what}: mined in block {block}, {gas} gas paid by the house{}, {:.1} s from the request to the receipt", if rc1.is_some() { " (both parts)" } else { "" }, ms as f64 / 1000.0));
        Ok(Done {
            tx: rc["transactionHash"].as_str().unwrap_or("").to_string(),
            tx1: rc1.as_ref().and_then(|r| r["transactionHash"].as_str()).map(String::from),
            block,
            gas,
            fee,
            fees: fee + made.as_ref().map(|m| m.fees).unwrap_or(0),
            relays: 1 + made.as_ref().map(|m| m.relays).unwrap_or(0),
            prove_ms: r["proveMs"].as_u64().unwrap_or(0),
        })
    }

    /// What one spend of `a` can move now (pools.js `maxNow`).
    pub fn max_now(&mut self, a: &PAsset, kind: Kind) -> Result<MaxNow, String> {
        self.sync()?;
        let fa = self.p.fee().clone();
        let f = self.relay_fee(&fa, kind)?;
        let xs = desc(self.notes_of(a));
        let mut r = MaxNow { f, xs: xs.clone(), ..Default::default() };
        if xs.is_empty() {
            r.why = format!("no {} note in this p00l", a.symbol);
            return Ok(r);
        }
        if f == 0 || a.id == fa.id {
            let two: u128 = xs.iter().take(2).sum();
            r.max = two.saturating_sub(f);
            if r.max == 0 {
                r.why = format!("your {} notes ({}) do not cover the relayer fee of {} {}", a.symbol, fmt_units(two, a.decimals), fmt_units(f, fa.decimals), fa.symbol);
            }
            if xs.len() > 2 && xs[2] > f && two > f {
                r.merge = two - f;
            }
            return Ok(r);
        }
        let fs = desc(self.notes_of(&fa));
        if fs.first().is_none_or(|x| *x < f) {
            let has = match fs.first() {
                Some(x) => format!("your largest {} note holds {}", fa.symbol, fmt_units(*x, fa.decimals)),
                None => format!("you have no {} note in this p00l", fa.symbol),
            };
            let tail = if self.p.withdraw_only { ", and this previous p00l takes no deposits".to_string() } else { format!(". Deposit a little {} first", fa.symbol) };
            r.why = format!("the relayer fee is paid in {}: it needs one {} note of at least {}, and {has}{tail}", fa.symbol, fa.symbol, fmt_units(f, fa.decimals));
            return Ok(r);
        }
        r.max = xs[0];
        Ok(r)
    }

    /// Refuses `amount` of `a` before any proving, with the reason in words (pools.js `canSpend`).
    pub fn can_spend(&mut self, a: &PAsset, amount: u128, kind: Kind) -> Result<MaxNow, String> {
        let m = self.max_now(a, kind)?;
        let fa = self.p.fee().clone();
        let sym = |v: u128| format!("{} {}", fmt_units(v, a.decimals), a.symbol);
        let total: u128 = m.xs.iter().sum();
        let (what, one) = if kind == Kind::Withdrawal { ("withdraw", "withdrawal") } else { ("send", "send") };
        if !m.why.is_empty() {
            return Err(format!("not started: {}", m.why));
        }
        if amount <= m.max {
            if kind == Kind::Transfer && a.id != fa.id && m.f > 0 && !m.xs.contains(&amount) {
                let fs = desc(self.notes_of(&fa));
                let two: u128 = fs.iter().take(2).sum();
                if !fs.iter().any(|v| *v >= m.f && *v <= 2 * m.f) && two < m.f * 5 / 2 {
                    return Err(format!("not started: this send leaves change in {}, so its fee is a whole small {} note; making one costs {} {} and your two largest {} notes hold {}", a.symbol, fa.symbol, fmt_units(m.f * 5 / 2, fa.decimals), fa.symbol, fa.symbol, fmt_units(two, fa.decimals)));
                }
            }
            return Ok(m);
        }
        let over = if amount > total { format!("{} is more than the {} you hold in this p00l. ", sym(amount), sym(total)) } else { String::new() };
        let how = if m.f == 0 || a.id == fa.id {
            let mut h = format!("one {one} spends at most your two largest {} notes ({}){}", a.symbol, sym(m.xs.iter().take(2).sum()), if m.f > 0 { format!(", less the relayer fee of {}", sym(m.f)) } else { String::new() });
            let small = m.xs.iter().skip(2).filter(|v| **v <= m.f).count();
            if m.merge > 0 {
                h += &format!(". To move more, merge your notes first (send {} to yourself inside the p00l for one fee), or {what} the max now, then the rest", sym(m.merge));
            } else if m.xs.len() > 2 {
                h += &format!(". Your other {} no larger than the fee, so {} not worth spending", if small == 1 { "note is" } else { "notes are" }, if small == 1 { "it is" } else { "they are" });
            }
            h
        } else {
            let more = if m.xs.len() > 1 { format!(". {}{} the max now, then the rest note by note", what[..1].to_uppercase(), &what[1..]) } else { String::new() };
            format!("one {one} of {} spends one {} note (the other slot pays the fee in {}); your largest holds {}{more}", a.symbol, a.symbol, fa.symbol, sym(m.max))
        };
        Err(format!("not started: {over}max now: {}: {how}.", sym(m.max)))
    }

    fn reg_call(&self, data: &str) -> Result<String, String> {
        self.rpc.eth_call(self.p.key_registry.as_deref().ok_or("the key registry is not in this build")?, data)
    }

    /// The key published for `addr_hash` in `block`, checked by the pool module against the
    /// address's hash: `(short, full)` (pools.js `keyFromLog`).
    fn key_from_log(&self, addr_hash: &str, block: u64) -> Result<(String, String), String> {
        let kr = self.p.key_registry.clone().ok_or("the key registry is not in this build")?;
        let logs = self.rpc.get_logs(&json!({"address": kr, "topics": [KEY_PUBLISHED, addr_hash]}), block, block)?;
        let mut why = "no KeyPublished event in that block".to_string();
        for l in logs {
            match resolve_key_log_json(addr_hash, l["data"].as_str().unwrap_or("")) {
                Ok(v) => return Ok((v["short"].as_str().unwrap_or("").into(), v["full"].as_str().unwrap_or("").into())),
                Err(e) => why = e,
            }
        }
        Err(format!("the key registry's published key does not check out ({why}): not sent; nothing is encrypted to X25519 alone"))
    }

    /// Who "send to" names (pools.js `recipient`): a full p00l address, a payment link, a short
    /// p00l address (its key from the key registry) or a 0x address that registered one.
    pub fn recipient(&self, text: &str) -> Result<Recipient, String> {
        let t = pay_token(text.trim());
        if t.is_empty() {
            return Err("\"send to\" is empty: a p00l address (p00rpool1…), a payment link, or a 0x address".into());
        }
        if is_addr(&t) {
            let to = api::address(&t, "to")?.to_string();
            if self.p.key_registry.is_none() {
                return Ok(Recipient::Public { to, why: "the key registry is not in this build, so a 0x address can only receive a public withdrawal".into() });
            }
            let r = self.reg_call(&format!("{KEY_OF}{:0>64}", to[2..].to_lowercase()))?;
            let (hash, block) = (word_at(&r, 0), u64::try_from(hex_u256(&word_at(&r, 1))).unwrap_or(0));
            if hash == ZERO32 || hash.len() != 66 {
                return Ok(Recipient::Public { to, why: "this 0x address has not registered a p00l address, so it can only receive a public withdrawal".into() });
            }
            let (short, full) = self.key_from_log(&hash, block)?;
            return Ok(Recipient::P00l { to: full, short, source: format!("the key registry (registered by {to}, published in block {block}); the key matched the address's hash") });
        }
        let a = parse_address_json(&t)?;
        let s = |k: &str| a[k].as_str().unwrap_or("").to_string();
        match a["kind"].as_str() {
            Some("v4") => return Ok(Recipient::P00l { to: s("full"), short: s("short"), source: "the full address (version 4, the key inline)".into() }),
            Some("link") => return Ok(Recipient::P00l { to: s("full"), short: s("short"), source: "the payment link; its key matched the short address's hash".into() }),
            _ => {}
        }
        if self.p.key_registry.is_none() {
            return Err("a short p00l address needs its ML-KEM-768 key, from the key registry, which is not in this build: ask the recipient for a payment link".into());
        }
        let at = u64::try_from(hex_u256(&self.reg_call(&format!("{PUBLISHED_AT}{}", s("addrHash").trim_start_matches("0x")))?)).unwrap_or(0);
        if at == 0 {
            return Err("the key of this short p00l address is not published in the key registry: ask the recipient for a payment link".into());
        }
        let (short, full) = self.key_from_log(&s("addrHash"), at)?;
        if short != s("short") {
            return Err("the key registry's key is for another address: not sent".into());
        }
        Ok(Recipient::P00l { to: full, short, source: format!("the key registry (published in block {at}); the key matched the address's hash") })
    }

    /// The full p00l address whose short address hashes to `addr_hash` (a p00rname's record), its
    /// key from the key registry, checked against the hash.
    pub fn recipient_by_hash(&self, addr_hash: &str) -> Result<Recipient, String> {
        if self.p.key_registry.is_none() {
            return Err("a p00rname's p00l address needs its key from the key registry, which is not in this build".into());
        }
        let at = u64::try_from(hex_u256(&self.reg_call(&format!("{PUBLISHED_AT}{}", addr_hash.trim_start_matches("0x")))?)).unwrap_or(0);
        if at == 0 {
            return Err("the key of the name's p00l address is not published in the key registry: not sent".into());
        }
        let (short, full) = self.key_from_log(addr_hash, at)?;
        Ok(Recipient::P00l { to: full, short, source: format!("the name's record and the key registry (published in block {at}); the key matched the address's hash") })
    }

    /// The words' EVM address (a withdrawal's default recipient).
    pub fn evm(&self) -> String {
        self.signer.address().to_string()
    }

    /// The balances per asset from the state last read: (asset, in the p00l, unspent notes).
    pub fn balances(&self) -> Vec<(PAsset, u128, Vec<u128>)> {
        self.p.assets.iter().map(|a| {
            let xs = desc(self.notes_of(a));
            (a.clone(), xs.iter().sum(), xs)
        }).collect()
    }
}

/// The two signed requests of a deposit, built as pools.js builds them.
pub struct DepositBuild<'b> {
    pub chain_id: u64,
    pub pool: &'b str,
    pub relay: &'b str,
    pub relayer: &'b str,
    pub owner: &'b str,
    pub asset: &'b PAsset,
    pub amount: u128,
    pub fee: u128,
    pub p: &'b str,
    pub ciphertext: &'b str,
    pub nonce: u64,
    pub deadline: u64,
    pub permit_nonce: &'b str,
}

impl DepositBuild<'_> {
    /// The token's EIP-2612 permit to the DepositRelay for the amount and the fee.
    pub fn permit(&self) -> Value {
        json!({
            "domain": {"name": self.asset.name, "chainId": self.chain_id, "verifyingContract": self.asset.token},
            "message": {"owner": self.owner, "spender": self.relay, "value": (self.amount + self.fee).to_string(), "nonce": self.permit_nonce, "deadline": self.deadline.to_string()},
        })
    }

    /// The DepositRelay's `Deposit`.
    pub fn deposit(&self) -> Value {
        json!({
            "domain": {"chainId": self.chain_id, "verifyingContract": self.relay},
            "message": {"owner": self.owner, "pool": self.pool, "assetId": self.asset.id, "amount": self.amount.to_string(), "fee": self.fee.to_string(), "p": self.p, "ciphertext": self.ciphertext, "executor": self.relayer, "nonce": self.nonce.to_string(), "deadline": self.deadline.to_string()},
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        let mut v: Value = serde_json::from_str(include_str!("../../../infra/private-testnet/web-c-84532/config.json")).unwrap();
        v["keyRegistry"] = json!("0x00000000000000000000000000000000000000aa");
        v["pool"]["swap"] = json!({"plan": [["tzZEC", "pUSD", "10000000"]]});
        Config::parse(v).unwrap()
    }

    #[test]
    fn the_private_testnets_pool_config() {
        let p = PoolCfg::parse(&cfg()).unwrap();
        assert_eq!(p.address, "0x801df9e68aba0eae1c4d1ce432961aa209d73096");
        assert_eq!(p.fee().symbol, "tzZEC");
        assert!(p.split && p.swap && p.key_registry.is_some());
        assert_eq!(p.params, "p2");
        assert_eq!(our_params(), "p2", "p00r is built for configuration P2 (the split p00l)");
        p.check_params().unwrap();
        assert_eq!(p.log_chunk, 5000);
        assert_eq!(p.asset("pusd").unwrap().id, 2);
        assert!(p.asset("DOGE").is_err());
        let mut dev = cfg();
        dev.raw["pool"]["transport"] = json!("dev");
        assert!(PoolCfg::parse(&dev).unwrap_err().contains("dev stand-in"));
    }

    #[test]
    fn amounts_as_the_tab() {
        assert_eq!(parse_amount("0.2", 8).unwrap(), 20_000_000);
        assert_eq!(parse_amount(" 12 ", 6).unwrap(), 12_000_000);
        assert_eq!(parse_amount("1.", 6).unwrap(), 1_000_000);
        assert_eq!(parse_amount("0.000000000000000001", 18).unwrap(), 1);
        assert!(parse_amount("0.123456789", 8).is_err());
        assert!(parse_amount(".5", 8).is_err());
        assert!(parse_amount("1e3", 8).is_err());
        assert!(parse_amount("-1", 8).is_err());
        assert!(parse_amount("1234567890123", 0).is_err(), "13 digits");
    }

    /// pools.js `relayFee` by hand: gas x (2 base + tip) x perEth x 1.2 x 1.25 / 10^18, rounded up.
    #[test]
    fn the_relayers_fee() {
        let p = PoolCfg::parse(&cfg()).unwrap();
        let base = U256::from(1_000_000u64); // 0.001 gwei
        // tzZEC transfer: 15,200,000 x 4,000,000 x 1e10 x 12,000 x 12,500 / 1e26 = 912,000 zat.
        assert_eq!(relay_fee(&p, p.fee(), Kind::Transfer, base).unwrap(), 912_000);
        // pUSD deposit: 1,050,000 x 4e6 x 1,666,666,667 x 1.5e8 / 1e26 = 10,500.0000021: 10,501.
        assert_eq!(relay_fee(&p, p.asset("pUSD").unwrap(), Kind::Deposit, base).unwrap(), 10_501);
        // pETH (10^18 per ETH): past 2^128 on the way, no overflow.
        assert_eq!(relay_fee(&p, p.asset("pETH").unwrap(), Kind::Withdrawal, base).unwrap(), 91_500_000_000_000);
    }

    /// The bodies are byte for byte what pools.js's JSON.stringify sends.
    #[test]
    fn relay_bodies_as_the_tab() {
        assert_eq!(relay_body("p00r-0123456789abcdef0123456789abcdef", "0x2fda96f5b27dd3ec006b61050fc0ba0d4c16bfbb", "0x1234"), r#"{"v":1,"code":"p00r-0123456789abcdef0123456789abcdef","to":"0x2fda96f5b27dd3ec006b61050fc0ba0d4c16bfbb","data":"0x1234"}"#);
        assert_eq!(split_body("c0de", "0x801df9e68aba0eae1c4d1ce432961aa209d73096", "0xaa", "0xbb"), r#"{"v":1,"code":"c0de","to":"0x801df9e68aba0eae1c4d1ce432961aa209d73096","data":"0xaa","data2":"0xbb"}"#);
        // poolrelay.rs's dispatch reads these fields.
        let v: Value = serde_json::from_str(&split_body("c0de", "0x01", "0xaa", "0xbb")).unwrap();
        assert_eq!((v["v"].as_u64(), v["code"].as_str(), v["to"].as_str(), v["data"].as_str(), v["data2"].as_str()), (Some(1), Some("c0de"), Some("0x01"), Some("0xaa"), Some("0xbb")));
    }

    /// The relayer's answers, in poolrelay.rs `handle`'s exact format.
    #[test]
    fn relay_replies() {
        let tx = format!("0x{}", "99".repeat(32));
        let tx1 = format!("0x{}", "11".repeat(32));
        let ok = format!(r#"{{"ok":true,"tx1":"{tx1}","tx":"{tx}","tag":"ab12"}}"#);
        assert_eq!(relay_reply(200, ok.as_bytes(), "transfer").unwrap(), (Some(tx1.clone()), tx.clone()));
        let one = format!(r#"{{"ok":true,"tx":"{tx}","tag":"ab12"}}"#);
        assert_eq!(relay_reply(200, one.as_bytes(), "deposit").unwrap(), (None, tx.clone()));
        let e = relay_reply(400, br#"{"error":"underpaid_fee","tag":"ab12"}"#, "transfer").unwrap_err();
        assert_eq!(e, "the pool relayer refused the transfer: underpaid_fee (tag ab12)");
        let e = relay_reply(400, format!(r#"{{"error":"part2_failed","tx1":"{tx1}","tag":"t"}}"#).as_bytes(), "withdrawal").unwrap_err();
        assert!(e.contains("after part 1") && e.contains("free again after 30 blocks"), "{e}");
        assert!(relay_reply(400, br#"{"error":"bad_code","tag":"t"}"#, "deposit").unwrap_err().contains("did not accept that code"));
        assert_eq!(relay_reply(502, b"<html>", "deposit").unwrap_err(), "the pool relayer refused the deposit: 502");
        assert!(relay_reply(429, br#"{"error":"rate_limited","tag":"t"}"#, "deposit").unwrap_err().contains("rate_limited"));
    }

    #[test]
    fn deposit_requests_as_the_tab() {
        let p = PoolCfg::parse(&cfg()).unwrap();
        let a = p.asset("tzZEC").unwrap();
        let ct = format!("0x{}", "ab".repeat(1185));
        let b = DepositBuild { chain_id: 84532, pool: &p.address, relay: &p.deposit_relay, relayer: &p.relayer, owner: "0xF278cF59F82eDcf871d630F28EcC8056f25C1cdb", asset: a, amount: 20_000_000, fee: 6_300, p: "0x01", ciphertext: &ct, nonce: 77, deadline: 1_765_000_000, permit_nonce: "3" };
        let (pm, dep) = (b.permit(), b.deposit());
        assert_eq!(pm["message"]["value"], "20006300");
        assert_eq!(pm["domain"]["name"], "Test zZEC (unbacked testnet)");
        // The SDK reads both (the same typed data the tab signs) and the calldata builds.
        let pd = api::signed("Permit", &pm).unwrap().digest();
        let dd = api::signed("Deposit", &dep).unwrap().digest();
        assert_ne!(pd, dd);
        let k = crate::words::evm_signer(&crate::secret::Secret::new(format!("{}art", "abandon ".repeat(23)))).unwrap();
        let sig = k.sign_digest(dd).unwrap().to_hex();
        let data = api::call("depositFor", &json!({"deposit": dep["message"], "sig": sig, "permit": {"value": "20006300", "deadline": "1765000000", "sig": k.sign_digest(pd).unwrap().to_hex()}})).unwrap();
        assert!(data.len() > 2 + 2 * 1185);
        assert!(api::call("relayDigestOf", &json!({"deposit": dep["message"]})).unwrap().starts_with("0x"));
    }

    #[test]
    fn payment_links() {
        assert_eq!(pay_token("http://x.onion/app/#pools?pay=abc.de%2D"), "abc.de-");
        assert_eq!(pay_token("p00rpool1xyz"), "p00rpool1xyz");
        assert_eq!(pay_token("x?pay=t0k&y=1"), "t0k");
    }
}
