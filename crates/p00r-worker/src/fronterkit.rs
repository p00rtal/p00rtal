//! The fronter kit's commands for a third-party fronter (an internal record, slices
//! 1 and 3; decisions K1–K8 in an internal record 2026-12-08):
//!
//! - **`fronter-check CONFIG [--env CHAIN]`** (slice 1): reads the kit's config file and checks it
//!   before a start, read-only: the keystore is there (its address is printed, never its
//!   contents), each route's rate is within [the table's floor, the house's ceiling] (K6), the
//!   caps are within the table's and a front within the per-transfer cap ($100 and 0.1 ZEC), the
//!   capital within the stage's per-fronter limit (and the hot key's balance, when the config
//!   names the token), every EVM RPC answers with its chain id and enough of them agree, the
//!   owner's own zebrad answers on the mainnet profile (K5), the box has the memory and disk, and
//!   a root fronter's OP sources serve `eth_getProof` 53,500 blocks back (K7; a bridge fronter
//!   skips it). One JSON line per check (`{"check", "status": pass|warn|fail|skip, "detail"}`)
//!   and a last `result` line; exit 1 if any check fails. RPC URLs are never printed (they may
//!   carry API keys): sources are named by their place in the list. `--env CHAIN`, once every
//!   check passes, prints the worker's variables for that chain's unit instead of the result
//!   line (`FRONT_*`, `EVM_RPCS`, `BUDGET_GAS_ETH`, `PAYOUT`, …: the kit adds checks, not a
//!   second pricing path).
//! - **`fronter-report [--json] [--since UNIX_SECS]`** (slice 3): the fronter's P&L from its own
//!   sealed journal: fronts, settlements and their fees (in zat and in bps of the price paid),
//!   losses, gas (the hot key's ETH spent by each send, measured around it), capital locked now
//!   and over time, rejected offers by reason, and the annualised yield (fees only),
//!   per route and in total. `FRONT_CAPITAL_ZAT` adds the yield and the
//!   utilization on the configured capital. Nothing in it names an address.

use crate::rates::{Stage, Table};
use alloy_primitives::{Address, U256, hex};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The per-transfer cap a third-party front stays within (DECISIONS 2026-12-08): 0.1 ZEC.
pub const MAX_FRONT_ZAT: u128 = 10_000_000;
/// …and $100 at the table's ZEC price.
pub const MAX_FRONT_USD: u64 = 100;
/// K7: a root fronter's OP source serves `eth_getProof` this far back (the measured gap ≤ 10,275
/// blocks + a day of Base blocks).
pub const PROOF_WINDOW_BLOCKS: u64 = 53_500;
/// The OP-stack chains a root route starts from (the proof window applies there).
pub const OP_SOURCES: [u64; 2] = [8453, 84_532];
/// One fronter process's memory (box C peaked at 110–114 MiB; DESIGN §3 budgets 128 MiB each).
pub const MEM_PER_CHAIN: u64 = 128 << 20;
/// Free disk the data directory keeps (journals and openings are a few kB a front).
pub const MIN_DISK: u64 = 1 << 30;
/// Sources further apart than this (blocks) are flagged.
pub const MAX_HEAD_LAG: u64 = 10;

/// The public testnet's per-fronter capital limit (DESIGN §7: 1/6 of each bridge pool's K), USD.
pub fn stage_limit_usd(stage: Stage, route: &str) -> Option<u64> {
    match (stage, route) {
        (Stage::Testnet, "bridge-in-base") => Some(593),
        (Stage::Testnet, "bridge-in-arb") => Some(451),
        _ => None,
    }
}

// ------------------------------------------------------------------ the config

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Bridge,
    Root,
}

#[derive(Clone, Debug, Default)]
pub struct ChainCfg {
    pub id: u64,
    pub rpcs: Vec<String>,
    pub min_agree: usize,
    pub capital_zat: Option<u128>,
    pub gas_budget: Option<String>,
    pub gas_budget_wei: Option<u128>,
    /// The zZEC token, for the balance check (optional).
    pub zzec: Option<Address>,
}

#[derive(Clone, Debug, Default)]
pub struct RouteCfg {
    pub asset: String,
    pub rate_bps: Option<u32>,
    pub ceiling_bps: Option<u32>,
    pub day_cap_usd: Option<u64>,
    pub root_cap_usd: Option<u64>,
    pub max_front_zat: Option<u128>,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub stage: Stage,
    pub role: Role,
    pub keystore: Option<PathBuf>,
    pub payout: Option<String>,
    pub data_dir: PathBuf,
    pub chains: Vec<ChainCfg>,
    pub routes: BTreeMap<String, RouteCfg>,
    pub zcash_rpc: Option<String>,
}

/// "1.5", "1.5 tzZEC", "0.05 ETH": the number, in units of `decimals` places.
fn amount(v: &Value, decimals: u32, what: &str) -> Result<Option<u128>> {
    let s = match v {
        Value::Null => return Ok(None),
        Value::String(s) => s.split_whitespace().next().unwrap_or("").to_string(),
        Value::Number(n) => n.to_string(),
        _ => bail!("{what}: an amount, as \"1.5 tzZEC\""),
    };
    Ok(Some(crate::budget::parse_units(&s, decimals).with_context(|| what.to_string())?))
}

fn opt_u64(v: &Value, what: &str) -> Result<Option<u64>> {
    match v {
        Value::Null => Ok(None),
        v => Ok(Some(v.as_u64().with_context(|| format!("{what}: a whole number"))?)),
    }
}

impl Config {
    pub fn parse(text: &str, keystore_env: Option<String>) -> Result<Self> {
        let v: Value = serde_json::from_str(text).context("not JSON")?;
        let stage = Stage::parse(v["stage"].as_str().context("stage: testnet or mainnet")?)?;
        let role = match v["role"].as_str().unwrap_or("bridge") {
            "bridge" => Role::Bridge,
            "root" => Role::Root,
            o => bail!("role {o:?}: bridge or root"),
        };
        let mut chains = vec![];
        for (k, c) in v["chains"].as_object().context("chains: an object keyed by chain id")? {
            let id: u64 = k.parse().with_context(|| format!("chains: {k:?} is not a chain id"))?;
            let rpcs: Vec<String> = c["rpcs"].as_array().with_context(|| format!("chains.{k}.rpcs: a list of URLs"))?.iter().map(|u| u.as_str().map(str::to_string).with_context(|| format!("chains.{k}.rpcs: URLs"))).collect::<Result<_>>()?;
            let gas_budget = match &c["gas_budget_eth"] {
                Value::Null => None,
                g => Some(g.as_str().map(|s| s.split_whitespace().next().unwrap_or("").to_string()).unwrap_or_else(|| g.to_string())),
            };
            chains.push(ChainCfg {
                id,
                rpcs,
                min_agree: opt_u64(&c["min_agree"], &format!("chains.{k}.min_agree"))?.unwrap_or(2) as usize,
                capital_zat: amount(&c["capital"], 8, &format!("chains.{k}.capital"))?,
                gas_budget_wei: amount(&c["gas_budget_eth"], 18, &format!("chains.{k}.gas_budget_eth"))?,
                gas_budget,
                zzec: c["zzec"].as_str().map(|a| a.parse().with_context(|| format!("chains.{k}.zzec: an address"))).transpose()?,
            });
        }
        let mut routes = BTreeMap::new();
        if let Some(rs) = v["routes"].as_object() {
            for (k, r) in rs {
                let bps = |f: &str| -> Result<Option<u32>> { opt_u64(&r[f], &format!("routes.{k}.{f}"))?.map(|n| u32::try_from(n).context("bps")).transpose() };
                routes.insert(
                    k.clone(),
                    RouteCfg {
                        asset: r["asset"].as_str().unwrap_or("zZEC").to_string(),
                        rate_bps: bps("rate_bps")?,
                        ceiling_bps: bps("ceiling_bps")?,
                        day_cap_usd: opt_u64(&r["day_cap_usd"], &format!("routes.{k}.day_cap_usd"))?,
                        root_cap_usd: opt_u64(&r["root_cap_usd"], &format!("routes.{k}.root_cap_usd"))?,
                        max_front_zat: amount(&r["max_front"], 8, &format!("routes.{k}.max_front"))?,
                    },
                );
            }
        }
        Ok(Self {
            stage,
            role,
            keystore: v["keystore"].as_str().map(PathBuf::from).or(keystore_env.map(PathBuf::from)),
            payout: v["payout"].as_str().map(str::to_string),
            data_dir: v["data_dir"].as_str().map(PathBuf::from).unwrap_or_else(|| Path::new(&crate::env("STATE", "sim/state/eth.json")).parent().map(Path::to_path_buf).filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| ".".into())),
            chains,
            routes,
            zcash_rpc: v["zcash"]["rpc"].as_str().map(str::to_string),
        })
    }

    /// The route a chain's unit fronts: its bridge route (a root fronter's routes are listed).
    pub fn route_of(&self, chain: u64) -> &'static str {
        crate::rates::bridge_route(chain)
    }

    /// The routes to check: each chain's bridge route for a bridge fronter, plus the listed ones.
    fn routes_to_check(&self) -> Vec<(String, RouteCfg)> {
        let mut out: BTreeMap<String, RouteCfg> = self.routes.clone();
        if self.role == Role::Bridge {
            for c in &self.chains {
                out.entry(self.route_of(c.id).to_string()).or_insert_with(|| RouteCfg { asset: "zZEC".into(), ..Default::default() });
            }
        }
        out.into_iter().collect()
    }
}

// ------------------------------------------------------------------ checks

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    Pass,
    Skip,
    Warn,
    Fail,
}

impl Status {
    fn name(self) -> &'static str {
        match self {
            Status::Pass => "pass",
            Status::Skip => "skip",
            Status::Warn => "warn",
            Status::Fail => "fail",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Check {
    pub name: String,
    pub status: Status,
    pub detail: String,
}

impl Check {
    pub fn json(&self) -> Value {
        json!({"check": self.name, "status": self.status.name(), "detail": self.detail})
    }
}

/// What the checks read from the box and the network (a fake in the tests).
pub trait Probe {
    fn rpc(&self, url: &str, method: &str, params: Value) -> Result<Value>;
    /// Bytes of MemAvailable.
    fn mem_available(&self) -> Option<u64>;
    /// Bytes free for an unprivileged user on the file system holding `path`.
    fn disk_free(&self, path: &Path) -> Option<u64>;
    /// The file's permission bits and contents.
    fn read(&self, path: &Path) -> Option<(u32, Vec<u8>)>;
    fn exists(&self, path: &Path) -> bool;
}

/// The real box: the worker's own network route (src/net.rs), /proc/meminfo, statvfs.
pub struct BoxProbe;

impl Probe for BoxProbe {
    fn rpc(&self, url: &str, method: &str, params: Value) -> Result<Value> {
        crate::rpc::call_failover(&[url], method, params)
    }

    fn mem_available(&self) -> Option<u64> {
        let m = std::fs::read_to_string("/proc/meminfo").ok()?;
        let line = m.lines().find(|l| l.starts_with("MemAvailable:"))?;
        Some(line.split_whitespace().nth(1)?.parse::<u64>().ok()? * 1024)
    }

    fn disk_free(&self, path: &Path) -> Option<u64> {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
        // SAFETY: a zeroed statvfs filled by the call; `c` is a valid NUL-terminated path.
        let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
            return None;
        }
        Some(s.f_bavail as u64 * s.f_frsize as u64)
    }

    fn read(&self, path: &Path) -> Option<(u32, Vec<u8>)> {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path).ok().filter(|m| m.is_file())?;
        Some((meta.permissions().mode() & 0o777, std::fs::read(path).ok()?))
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }
}

fn hex_u64(v: &Value) -> Result<u64> {
    let s = v.as_str().context("not a hex quantity")?;
    Ok(u64::from_str_radix(s.trim_start_matches("0x"), 16)?)
}

fn hex_u256(v: &Value) -> Result<U256> {
    Ok(v.as_str().context("not a hex quantity")?.parse()?)
}

fn usd_of(table: &Table, zat: u128) -> f64 {
    zat as f64 / 1e8 * table.zec_usd
}

/// A URL's host (for the own-node rule), without printing it.
fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let auth = rest.split('/').next().unwrap_or("");
    let auth = auth.rsplit_once('@').map(|(_, h)| h).unwrap_or(auth);
    if let Some(v6) = auth.strip_prefix('[') {
        return v6.split(']').next().unwrap_or("").to_string();
    }
    auth.split(':').next().unwrap_or("").to_string()
}

/// The owner's own node: this box, its LAN or its WireGuard mesh (K5), never a public service.
pub fn own_host(url: &str) -> bool {
    let h = host_of(url);
    if crate::net::is_loopback(&h) {
        return true;
    }
    match h.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v)) => v.is_private() || (v.octets()[0] == 100 && (v.octets()[1] & 0xc0) == 64),
        Ok(std::net::IpAddr::V6(v)) => (v.segments()[0] & 0xfe00) == 0xfc00,
        Err(_) => h.ends_with(".local") || h.ends_with(".internal") || h.ends_with(".lan"),
    }
}

/// Every check of DESIGN-fronter-kit §2.2 and §7's checklist that can be read from the box.
pub fn run_checks(cfg: &Config, table: &Table, probe: &dyn Probe) -> Vec<Check> {
    let mut out = vec![];
    let mut put = |name: String, status: Status, detail: String| out.push(Check { name, status, detail });

    // ---- stage
    let mainnet_ids: Vec<u64> = cfg.chains.iter().map(|c| c.id).filter(|c| Stage::of_chain(*c) == Stage::Mainnet).collect();
    if cfg.chains.is_empty() {
        put("stage".into(), Status::Fail, "no chains configured".into());
    } else if cfg.stage == Stage::Testnet && !mainnet_ids.is_empty() {
        put("stage".into(), Status::Fail, format!("stage testnet on mainnet chain(s) {mainnet_ids:?}: a mainnet chain takes the mainnet rates"));
    } else if cfg.stage == Stage::Mainnet && mainnet_ids.len() != cfg.chains.len() {
        put("stage".into(), Status::Fail, "stage mainnet with a test chain: one config per stage".into());
    } else {
        put("stage".into(), Status::Pass, format!("{} on chains {:?}", cfg.stage.name(), cfg.chains.iter().map(|c| c.id).collect::<Vec<_>>()));
    }

    // ---- keystore (never its contents: the address only)
    let mut hot: Option<Address> = None;
    match &cfg.keystore {
        None => put("keystore".into(), Status::Fail, "no keystore: set \"keystore\" in the config or KEYSTORE (`p00r-worker keygen PATH` makes one on the box)".into()),
        Some(p) => match probe.read(p) {
            None => put("keystore".into(), Status::Fail, format!("{} is not a readable file", p.display())),
            Some((mode, bytes)) => {
                let v: Option<Value> = serde_json::from_slice(&bytes).ok();
                let enc = v.as_ref().is_some_and(|v| v["crypto"].is_object() || v["Crypto"].is_object());
                hot = v.as_ref().and_then(|v| v["address"].as_str()).and_then(|a| format!("0x{}", a.trim_start_matches("0x")).parse().ok());
                let addr = hot.map(|a| a.to_string()).unwrap_or_else(|| "(no address field)".into());
                let pw = std::env::var("KEYSTORE_PASSWORD_FILE").ok().map(PathBuf::from).or_else(|| std::env::var("CREDENTIALS_DIRECTORY").ok().map(|d| Path::new(&d).join("keystore-password")));
                if !enc {
                    put("keystore".into(), Status::Fail, format!("{} is not an encrypted keystore (Web3 Secret Storage)", p.display()));
                } else if mode & 0o077 != 0 {
                    put("keystore".into(), Status::Fail, format!("{} is readable by others (mode {mode:o}): chmod 600", p.display()));
                } else if !pw.as_deref().is_some_and(|p| probe.exists(p)) {
                    put("keystore".into(), Status::Warn, format!("{} present, encrypted, mode {mode:o}; hot key {addr}; no password file here (KEYSTORE_PASSWORD_FILE or systemd's LoadCredential): the unit must supply it", p.display()));
                } else {
                    put("keystore".into(), Status::Pass, format!("{} present, encrypted, mode {mode:o}; hot key {addr}", p.display()));
                }
            }
        },
    }

    // ---- payout
    match cfg.payout.as_deref().map(|p| p.trim().parse::<Address>()) {
        None => put("payout".into(), Status::Fail, "no payout: a cold address the owner holds (profits leave the hot key)".into()),
        Some(Err(_)) => put("payout".into(), Status::Fail, "payout is not a 0x address".into()),
        Some(Ok(a)) if a == Address::ZERO => put("payout".into(), Status::Fail, "payout is the zero address".into()),
        Some(Ok(a)) if Some(a) == hot => put("payout".into(), Status::Fail, "payout is the hot key itself: profits must leave it".into()),
        Some(Ok(a)) => put("payout".into(), Status::Pass, format!("{a}")),
    }

    // ---- rates and caps, per route (K6; the per-transfer cap)
    let max_front = MAX_FRONT_ZAT.min(table.usd_to_zat(MAX_FRONT_USD));
    for (route, rc) in cfg.routes_to_check() {
        let Some(row) = table.get(cfg.stage, &route, &rc.asset) else {
            put(format!("rate:{route}"), Status::Fail, format!("no {} row for {route} {} in the rate table", cfg.stage.name(), rc.asset));
            continue;
        };
        let rate = rc.rate_bps.unwrap_or(row.rate_bps);
        let ceiling = rc.ceiling_bps.unwrap_or(row.ceiling_bps);
        match row.min_rate_bps() {
            None => put(format!("rate:{route}"), Status::Fail, "the table's row has no floor_bps".into()),
            Some(f) if rate < f => put(format!("rate:{route}"), Status::Fail, format!("{rate} bps is below the floor {f} bps (floor_bps {} rounded up; K6): a front loses money at 10 %/yr", row.floor_bps.unwrap_or(0.0))),
            Some(_) if rate > row.ceiling_bps => put(format!("rate:{route}"), Status::Fail, format!("{rate} bps is above the house's ceiling {} bps: it would sell nothing while the house has capacity (K6)", row.ceiling_bps)),
            Some(f) => put(format!("rate:{route}"), Status::Pass, format!("{rate} bps in [{f}, {}]{}", row.ceiling_bps, if rc.rate_bps.is_none() { " (the default: floor + 5 bps)" } else { "" })),
        }
        if ceiling < rate || ceiling >= 10_000 {
            put(format!("ceiling:{route}"), Status::Fail, format!("{ceiling} bps: at least the rate {rate}, below 10000"));
        } else if ceiling > row.ceiling_bps {
            put(format!("ceiling:{route}"), Status::Warn, format!("{ceiling} bps is above the house's {} bps: such quotes lose to the house", row.ceiling_bps));
        } else {
            put(format!("ceiling:{route}"), Status::Pass, format!("{ceiling} bps"));
        }
        let day = rc.day_cap_usd.unwrap_or(row.day_cap_usd);
        let root = rc.root_cap_usd.unwrap_or(row.root_cap_usd);
        let mf = rc.max_front_zat.unwrap_or(max_front);
        let mut why = vec![];
        if day > row.day_cap_usd {
            why.push(format!("day cap ${day} above the table's ${}", row.day_cap_usd));
        }
        if root > row.root_cap_usd {
            why.push(format!("root cap ${root} above the table's ${}", row.root_cap_usd));
        }
        if root > day {
            why.push(format!("root cap ${root} above the day cap ${day}"));
        }
        if mf > max_front {
            why.push(format!("max_front {mf} zat above the per-transfer cap {max_front} zat (0.1 ZEC and ${MAX_FRONT_USD})"));
        }
        if mf == 0 || day == 0 {
            why.push("a cap of 0 fronts nothing".into());
        }
        if why.is_empty() {
            put(format!("caps:{route}"), Status::Pass, format!("day ${day}, root ${root}, a front at most {mf} zat"));
        } else {
            put(format!("caps:{route}"), Status::Fail, why.join("; "));
        }
    }

    // ---- per chain: capital, gas budget, RPC sources (+ balances)
    for c in &cfg.chains {
        let route = cfg.route_of(c.id);
        match c.capital_zat {
            None | Some(0) => put(format!("capital:{}", c.id), Status::Fail, "no capital: the zZEC this key fronts with (it becomes FRONT_CAPITAL_ZAT, the bounded approval)".into()),
            Some(k) => match stage_limit_usd(cfg.stage, route).map(|l| (l, table.usd_to_zat(l))) {
                Some((l, lz)) if k > lz => put(format!("capital:{}", c.id), Status::Fail, format!("{k} zat (${:.0}) is above the stage's per-fronter limit ${l} ({lz} zat)", usd_of(table, k))),
                Some((l, _)) => put(format!("capital:{}", c.id), Status::Pass, format!("{k} zat (${:.0}), within the stage's ${l}", usd_of(table, k))),
                None => put(format!("capital:{}", c.id), Status::Pass, format!("{k} zat (${:.0}); no per-fronter limit set for this stage yet", usd_of(table, k))),
            },
        }
        if c.gas_budget_wei.is_none_or(|g| g == 0) {
            put(format!("gas-budget:{}", c.id), Status::Fail, "no gas_budget_eth: BUDGET_GAS_ETH caps what the key spends on gas".into());
        }
        // RPCs: each answers with this chain id; at least min_agree (≥ 2) of them.
        let mut heads = vec![];
        let mut bad = vec![];
        for (i, u) in c.rpcs.iter().enumerate() {
            match probe.rpc(u, "eth_chainId", json!([])).and_then(|v| hex_u64(&v)) {
                Ok(id) if id == c.id => match probe.rpc(u, "eth_blockNumber", json!([])).and_then(|v| hex_u64(&v)) {
                    Ok(h) => heads.push((i, h)),
                    Err(_) => bad.push(format!("source {} gave no head", i + 1)),
                },
                Ok(id) => bad.push(format!("source {} serves chain {id}", i + 1)),
                Err(_) => bad.push(format!("source {} did not answer", i + 1)),
            }
        }
        let name = format!("rpc:{}", c.id);
        if c.min_agree < 2 {
            put(name, Status::Fail, format!("min_agree {}: at least 2 sources must agree (EVM_MIN_AGREE)", c.min_agree));
        } else if heads.len() < c.min_agree {
            put(name, Status::Fail, format!("{} of {} sources answer on chain {} (need {}){}", heads.len(), c.rpcs.len(), c.id, c.min_agree, if bad.is_empty() { String::new() } else { format!(": {}", bad.join(", ")) }));
        } else {
            let (lo, hi) = (heads.iter().map(|h| h.1).min().unwrap_or(0), heads.iter().map(|h| h.1).max().unwrap_or(0));
            let msg = format!("{} of {} sources on chain {}, heads {lo}..{hi}{}", heads.len(), c.rpcs.len(), c.id, if bad.is_empty() { String::new() } else { format!("; {}", bad.join(", ")) });
            put(name, if hi - lo > MAX_HEAD_LAG || !bad.is_empty() { Status::Warn } else { Status::Pass }, msg);
        }
        // Balances: the capital and the gas budget on the hot key (when the token is named).
        if let (Some(me), Some((i, _))) = (hot, heads.first()) {
            let u = &c.rpcs[*i];
            let eth = probe.rpc(u, "eth_getBalance", json!([me.to_string(), "latest"])).and_then(|v| hex_u256(&v));
            let zz = c.zzec.map(|t| {
                let data = format!("0x70a08231{:0>64}", hex::encode(me.as_slice()));
                probe.rpc(u, "eth_call", json!([{"to": t.to_string(), "data": data}, "latest"])).and_then(|v| hex_u256(&v))
            });
            let mut why = vec![];
            let mut msg = vec![];
            match eth {
                Ok(b) => {
                    msg.push(format!("{b} wei"));
                    if let Some(g) = c.gas_budget_wei
                        && b < U256::from(g)
                    {
                        why.push(format!("ETH {b} wei below the gas budget {g}"));
                    }
                }
                Err(_) => why.push("no ETH balance read".into()),
            }
            match zz {
                Some(Ok(b)) => {
                    msg.push(format!("{b} zat zZEC"));
                    if let Some(k) = c.capital_zat
                        && b < U256::from(k)
                    {
                        why.push(format!("zZEC {b} below the capital {k}"));
                    }
                }
                Some(Err(_)) => why.push("no zZEC balance read".into()),
                None => msg.push("zZEC not checked (no \"zzec\" token in the config)".into()),
            }
            let name = format!("balance:{}", c.id);
            if why.is_empty() {
                put(name, Status::Pass, msg.join(", "));
            } else {
                put(name, Status::Warn, format!("{} (refill before going live)", why.join("; ")));
            }
        }
        // K7: a root fronter's OP source serves the proof window.
        let name = format!("proof-window:{}", c.id);
        if cfg.role == Role::Bridge {
            put(name, Status::Skip, "a bridge fronter reads recent state only (K7 applies to root fronters)".into());
        } else if !OP_SOURCES.contains(&c.id) {
            put(name, Status::Skip, "not an OP source chain".into());
        } else if let Some(&(_, head)) = heads.iter().max_by_key(|h| h.1) {
            let at = head.saturating_sub(PROOF_WINDOW_BLOCKS);
            let ok: Vec<usize> = heads.iter().filter(|(i, _)| probe.rpc(&c.rpcs[*i], "eth_getProof", json!([Address::ZERO.to_string(), [], format!("{at:#x}")])).is_ok_and(|v| v.is_object())).map(|(i, _)| i + 1).collect();
            if ok.is_empty() {
                put(name, Status::Fail, format!("no source serves eth_getProof at head - {PROOF_WINDOW_BLOCKS} (block {at}): an archive RPC or an own archive node (K7)"));
            } else {
                put(name, Status::Pass, format!("sources {ok:?} serve eth_getProof {PROOF_WINDOW_BLOCKS} blocks back"));
            }
        } else {
            put(name, Status::Fail, "no source answered: the proof window can't be probed".into());
        }
    }

    // ---- zcash (K5: the mainnet profile runs its own zebrad)
    let want = if cfg.stage == Stage::Mainnet { "main" } else { "test" };
    match (&cfg.zcash_rpc, cfg.stage, cfg.role) {
        (_, _, Role::Root) => put("zcash".into(), Status::Skip, "a root fronter needs no Zcash node".into()),
        (None, Stage::Mainnet, _) => put("zcash".into(), Status::Fail, "the mainnet profile runs its own zebrad (K5): set zcash.rpc".into()),
        (None, Stage::Testnet, _) => put("zcash".into(), Status::Warn, "no zcash.rpc: shielded (Lane P) fills need the fronter's own Zcash view; it fronts proven claims only".into()),
        (Some(u), stage, _) => {
            if stage == Stage::Mainnet && !own_host(u) {
                put("zcash".into(), Status::Fail, "zcash.rpc is not on this box, its LAN or its mesh: the mainnet profile runs its own zebrad (K5)".into());
            } else {
                match probe.rpc(u, "getblockchaininfo", json!([])) {
                    Ok(i) if i["chain"].as_str() == Some(want) => put("zcash".into(), Status::Pass, format!("zebrad on {want}, height {}", i["blocks"].as_u64().unwrap_or(0))),
                    Ok(i) => put("zcash".into(), Status::Fail, format!("the node is on {:?}, not {want}", i["chain"].as_str().unwrap_or("?"))),
                    Err(_) => put("zcash".into(), Status::Fail, "zcash.rpc did not answer getblockchaininfo".into()),
                }
            }
        }
    }

    // ---- the box
    let need = MEM_PER_CHAIN * cfg.chains.len().max(1) as u64;
    match probe.mem_available() {
        Some(m) if m >= need => put("memory".into(), Status::Pass, format!("{} MiB available, {} MiB needed ({} fronter process(es))", m >> 20, need >> 20, cfg.chains.len())),
        Some(m) => put("memory".into(), Status::Fail, format!("{} MiB available, {} MiB needed", m >> 20, need >> 20)),
        None => put("memory".into(), Status::Warn, "MemAvailable unreadable".into()),
    }
    match probe.disk_free(&cfg.data_dir) {
        Some(d) if d >= MIN_DISK => put("disk".into(), Status::Pass, format!("{} MiB free at {}", d >> 20, cfg.data_dir.display())),
        Some(d) => put("disk".into(), Status::Fail, format!("{} MiB free at {}, {} MiB needed", d >> 20, cfg.data_dir.display(), MIN_DISK >> 20)),
        None => put("disk".into(), Status::Fail, format!("{} is not readable", cfg.data_dir.display())),
    }
    out
}

/// The worker's variables for `chain`'s unit (one line each, `KEY=VALUE`). No secret: the
/// keystore's path, never its password.
pub fn env_for(cfg: &Config, table: &Table, chain: u64) -> Result<Vec<String>> {
    let c = cfg.chains.iter().find(|c| c.id == chain).with_context(|| format!("chain {chain} is not in the config"))?;
    let route = cfg.route_of(chain);
    let rc = cfg.routes.get(route).cloned().unwrap_or_default();
    let row = table.get(cfg.stage, route, "zZEC").with_context(|| format!("no {} {route} row", cfg.stage.name()))?;
    let max_front = rc.max_front_zat.unwrap_or(MAX_FRONT_ZAT.min(table.usd_to_zat(MAX_FRONT_USD)));
    let mut out = vec![
        format!("FRONT_STAGE={}", cfg.stage.name()),
        format!("FRONT_ROUTE={route}"),
        format!("FRONT_RATE_BPS={}", rc.rate_bps.unwrap_or(row.rate_bps)),
        "FRONT_CEILING=1".to_string(),
        format!("FRONT_CEILING_BPS={}", rc.ceiling_bps.unwrap_or(row.ceiling_bps)),
        format!("FRONT_DAY_CAP_ZAT={}", table.usd_to_zat(rc.day_cap_usd.unwrap_or(row.day_cap_usd))),
        format!("FRONT_ROOT_CAP_ZAT={}", table.usd_to_zat(rc.root_cap_usd.unwrap_or(row.root_cap_usd))),
        format!("FRONT_MAX_ZAT={max_front}"),
        format!("FRONT_CAPITAL_ZAT={}", c.capital_zat.unwrap_or(0)),
        format!("EVM_RPCS={}", c.rpcs.join(",")),
        format!("EVM_MIN_AGREE={}", c.min_agree),
    ];
    if let Some(g) = &c.gas_budget {
        out.push(format!("BUDGET_GAS_ETH={g}"));
    }
    if let Some(p) = &cfg.payout {
        out.push(format!("PAYOUT={p}"));
    }
    if let Some(z) = &cfg.zcash_rpc {
        out.push(format!("ZEBRA_RPC={z}"));
    }
    if let Some(k) = &cfg.keystore {
        out.push(format!("KEYSTORE={}", k.display()));
    }
    Ok(out)
}

/// `fronter-check CONFIG [--env CHAIN]`: exit 0 when nothing fails, 1 otherwise.
pub fn check_cli(args: &[String]) -> Result<i32> {
    let usage = "usage: fronter-check CONFIG [--env CHAIN]";
    let path = args.first().context(usage)?;
    let env_chain: Option<u64> = match args.get(1).map(String::as_str) {
        None => None,
        Some("--env") => Some(args.get(2).context(usage)?.parse().context("CHAIN")?),
        Some(o) => bail!("{usage} (got {o})"),
    };
    let text = std::fs::read_to_string(path).with_context(|| path.clone())?;
    let table = Table::from_env()?;
    let cfg = match Config::parse(&text, std::env::var("KEYSTORE").ok()) {
        Ok(c) => c,
        Err(e) => {
            println!("{}", json!({"check": "config", "status": "fail", "detail": crate::net::redact(&format!("{e:#}"))}));
            println!("{}", json!({"check": "result", "status": "fail", "detail": "the config does not parse"}));
            return Ok(1);
        }
    };
    println!("{}", json!({"check": "config", "status": "pass", "detail": format!("{} {} fronter, {} chain(s)", cfg.stage.name(), if cfg.role == Role::Bridge { "bridge" } else { "root" }, cfg.chains.len())}));
    let checks = run_checks(&cfg, &table, &BoxProbe);
    for c in &checks {
        println!("{}", c.json());
    }
    let fails = checks.iter().filter(|c| c.status == Status::Fail).count();
    let warns = checks.iter().filter(|c| c.status == Status::Warn).count();
    if fails == 0
        && let Some(chain) = env_chain
    {
        for l in env_for(&cfg, &table, chain)? {
            println!("{l}");
        }
        return Ok(0);
    }
    let status = if fails > 0 { "fail" } else { "pass" };
    println!("{}", json!({"check": "result", "status": status, "detail": format!("{} checks: {fails} failed, {warns} warned", checks.len() + 1)}));
    Ok(if fails > 0 { 1 } else { 0 })
}

// ------------------------------------------------------------------ rejections

/// A refused offer's reason, as a short class for `fronter-report` (the full text is logged).
pub fn reject_class(why: &str) -> &'static str {
    const CLASSES: [(&str, &str); 25] = [
        ("early", "early"),
        ("below the floor", "floor"),
        ("capital cap", "capital-cap"),
        ("approval cap", "capital-cap"),
        ("invalid offer", "invalid"),
        ("another deployment", "other-deployment"),
        ("reserved for another fronter", "addressed-elsewhere"),
        ("expired", "expired"),
        ("nonce used", "nonce-used"),
        ("the fill is over", "fill-over"),
        ("not the current payout holder", "not-holder"),
        ("sponsored by", "no-sponsor-consent"),
        ("claims are closed", "claims-closed"),
        ("claim kit", "kit"),
        ("isn't in our book", "not-in-book"),
        ("false by our view", "false-claim"),
        ("quantum mode", "quantum-mode"),
        ("challenged", "challenged"),
        ("dispute opening", "no-opening"),
        ("unprofitable", "below-rate"),
        ("ceiling", "above-ceiling"),
        ("FRONT_MAX_ZAT", "max-front"),
        ("balance", "balance"),
        ("day cap", "day-cap"),
        ("per-root cap", "root-cap"),
    ];
    CLASSES.iter().find(|(k, _)| if *k == "early" { why.starts_with("early") || why.starts_with("an early") } else { why.contains(k) }).map(|(_, c)| *c).unwrap_or("other")
}

// ------------------------------------------------------------------ the report

const YEAR: f64 = 365.0 * 86_400.0;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Agg {
    pub fronts: u64,
    pub settled: u64,
    pub lost: u64,
    pub open: u64,
    /// zat paid for the fronts made in the window.
    pub paid: u128,
    /// zat paid for the fronts settled in the window, and the fees they earned.
    pub settled_paid: u128,
    pub fees: i128,
    pub losses: u128,
    pub gas_wei: u128,
    pub locked_now: u128,
    /// ∫ locked dt over the window (zat · s).
    pub capital_secs: u128,
    pub rejects: BTreeMap<String, u64>,
}

impl Agg {
    fn add(&mut self, o: &Agg) {
        self.fronts += o.fronts;
        self.settled += o.settled;
        self.lost += o.lost;
        self.open += o.open;
        self.paid += o.paid;
        self.settled_paid += o.settled_paid;
        self.fees += o.fees;
        self.losses += o.losses;
        self.gas_wei += o.gas_wei;
        self.locked_now += o.locked_now;
        self.capital_secs += o.capital_secs;
        for (k, v) in &o.rejects {
            *self.rejects.entry(k.clone()).or_default() += v;
        }
    }

    /// Fees over the settled fronts' price, in bps.
    pub fn fee_bps(&self) -> Option<f64> {
        (self.settled_paid > 0).then(|| self.fees as f64 / self.settled_paid as f64 * 1e4)
    }

    /// The window's fees net of losses (fees only), zat.
    pub fn net(&self) -> i128 {
        self.fees - self.losses as i128
    }

    /// %/yr on the capital while it was locked.
    pub fn yield_locked(&self) -> Option<f64> {
        (self.capital_secs > 0).then(|| self.net() as f64 / self.capital_secs as f64 * YEAR * 100.0)
    }

    /// Mean locked capital over `span` seconds (zat).
    pub fn mean_locked(&self, span: u64) -> Option<f64> {
        (span > 0).then(|| self.capital_secs as f64 / span as f64)
    }

    /// (%/yr on the configured capital, utilization %) over `span` seconds.
    pub fn on_capital(&self, capital: u128, span: u64) -> Option<(f64, f64)> {
        (capital > 0 && span > 0).then(|| {
            let cs = capital as f64 * span as f64;
            (self.net() as f64 / cs * YEAR * 100.0, self.capital_secs as f64 / cs * 100.0)
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    pub from: u64,
    pub now: u64,
    pub span: u64,
    pub routes: BTreeMap<String, Agg>,
    pub total: Agg,
    pub capital: Option<u128>,
}

fn num(v: &Value) -> i128 {
    match v {
        Value::String(s) => s.parse().unwrap_or(0),
        Value::Number(n) => n.as_i64().map(i128::from).or_else(|| n.as_u64().map(i128::from)).unwrap_or(0),
        _ => 0,
    }
}

fn fill_of(r: &Value) -> Option<String> {
    match &r["fill"] {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// The fronter's P&L over [`since`, `now`] from its journal's records (src/journal.rs): `front`
/// (paid, route), `earn` what=spread (zat, the fee), `loss` (zat), `gas` (wei), `reject` (why).
/// A record without a route (written before the kit) is the worker's `default_route`. Only
/// settlements and losses of fronts in this journal count.
pub fn report(records: &[Value], now: u64, since: Option<u64>, default_route: &str, capital: Option<u128>) -> Report {
    struct Leg {
        route: String,
        paid: u128,
        t0: u64,
        end: Option<u64>,
    }
    let route_of = |r: &Value| r["route"].as_str().unwrap_or(default_route).to_string();
    let first = records.iter().filter_map(|r| r["t"].as_u64()).min().unwrap_or(now);
    let from = since.unwrap_or(first).max(first).min(now);
    let in_win = |t: u64| t >= from && t <= now;
    let mut legs: BTreeMap<String, Leg> = BTreeMap::new();
    let mut routes: BTreeMap<String, Agg> = BTreeMap::new();
    for r in records {
        let t = r["t"].as_u64().unwrap_or(0);
        let kind = r["kind"].as_str().unwrap_or("");
        let fill = fill_of(r);
        match kind {
            "front" => {
                let Some(f) = fill else { continue };
                let paid = num(&r["paid"]).max(0) as u128;
                let route = route_of(r);
                let a = routes.entry(route.clone()).or_default();
                if in_win(t) {
                    a.fronts += 1;
                    a.paid += paid;
                }
                legs.insert(f, Leg { route, paid, t0: t, end: None });
            }
            "earn" if r["what"] == "spread" => {
                let Some(leg) = fill.and_then(|f| legs.get_mut(&f)) else { continue };
                leg.end = Some(t);
                let a = routes.entry(leg.route.clone()).or_default();
                if in_win(t) {
                    a.settled += 1;
                    a.settled_paid += leg.paid;
                    a.fees += num(&r["zat"]);
                }
            }
            "loss" => {
                let Some(leg) = fill.and_then(|f| legs.get_mut(&f)) else { continue };
                leg.end = Some(t);
                let a = routes.entry(leg.route.clone()).or_default();
                if in_win(t) {
                    a.lost += 1;
                    a.losses += num(&r["zat"]).max(0) as u128;
                }
            }
            "gas" if in_win(t) => {
                // A send for a fill takes that fill's route; an approval the record's.
                let route = fill.and_then(|f| legs.get(&f)).map(|l| l.route.clone()).unwrap_or_else(|| route_of(r));
                routes.entry(route).or_default().gas_wei += num(&r["wei"]).max(0) as u128;
            }
            "reject" if in_win(t) => {
                *routes.entry(route_of(r)).or_default().rejects.entry(r["why"].as_str().unwrap_or("other").to_string()).or_default() += 1;
            }
            _ => {}
        }
    }
    for leg in legs.values() {
        let a = routes.entry(leg.route.clone()).or_default();
        let end = leg.end.unwrap_or(now).min(now);
        let (s, e) = (leg.t0.max(from), end);
        if e > s {
            a.capital_secs += leg.paid * (e - s) as u128;
        }
        if leg.end.is_none_or(|t| t > now) && leg.t0 <= now {
            a.open += 1;
            a.locked_now += leg.paid;
        }
    }
    let mut total = Agg::default();
    for a in routes.values() {
        total.add(a);
    }
    Report { from, now, span: now - from, routes, total, capital }
}

fn zec(zat: i128) -> String {
    let sign = if zat < 0 { "-" } else { "" };
    let z = zat.unsigned_abs();
    format!("{sign}{}.{:08}", z / 100_000_000, z % 100_000_000)
}

fn eth(wei: u128) -> String {
    format!("{}.{:09}", wei / 1_000_000_000_000_000_000, (wei % 1_000_000_000_000_000_000) / 1_000_000_000)
}

impl Report {
    fn agg_json(&self, a: &Agg, capital: Option<u128>) -> Value {
        let oc = capital.and_then(|c| a.on_capital(c, self.span));
        json!({
            "fronts": a.fronts, "settled": a.settled, "lost": a.lost, "open": a.open,
            "paid_zat": a.paid.to_string(), "settled_paid_zat": a.settled_paid.to_string(),
            "fees_zat": a.fees.to_string(), "fee_bps": a.fee_bps(),
            "losses_zat": a.losses.to_string(), "net_zat": a.net().to_string(),
            "gas_wei": a.gas_wei.to_string(),
            "locked_now_zat": a.locked_now.to_string(),
            "capital_zat_secs": a.capital_secs.to_string(),
            "mean_locked_zat": a.mean_locked(self.span),
            "yield_on_locked_pct_yr": a.yield_locked(),
            "yield_on_capital_pct_yr": oc.map(|o| o.0),
            "over_cost_of_capital_pct_yr": oc.map(|o| o.0 - 10.0),
            "utilization_pct": oc.map(|o| o.1),
            "rejects": a.rejects,
        })
    }

    pub fn json(&self) -> Value {
        // The configured capital is one worker's (one route); the total takes it when there is one route.
        let one = self.routes.len() == 1;
        json!({
            "p00r_usd": 0, "basis": "fees only; gas in wei, not netted",
            "from": self.from, "now": self.now, "span_secs": self.span,
            "capital_zat": self.capital.map(|c| c.to_string()),
            "routes": self.routes.iter().map(|(k, a)| (k.clone(), self.agg_json(a, if one { self.capital } else { None }))).collect::<serde_json::Map<_, _>>(),
            "total": self.agg_json(&self.total, self.capital),
        })
    }

    fn agg_text(&self, name: &str, a: &Agg, capital: Option<u128>) -> String {
        let mut s = format!(
            "{name}: {} fronts ({} settled, {} lost, {} open); paid {} zZEC; fees {} zZEC{}; losses {} zZEC; net {} zZEC; gas {} ETH\n",
            a.fronts,
            a.settled,
            a.lost,
            a.open,
            zec(a.paid as i128),
            zec(a.fees),
            a.fee_bps().map(|b| format!(" = {b:.1} bps of the settled price")).unwrap_or_default(),
            zec(a.losses as i128),
            zec(a.net()),
            eth(a.gas_wei)
        );
        s += &format!(
            "  capital: locked now {} zZEC, mean locked {} zZEC; yield {} on the locked capital",
            zec(a.locked_now as i128),
            a.mean_locked(self.span).map(|m| zec(m as i128)).unwrap_or_else(|| "-".into()),
            a.yield_locked().map(|y| format!("{y:.2} %/yr")).unwrap_or_else(|| "-".into())
        );
        match capital.and_then(|c| a.on_capital(c, self.span).map(|o| (c, o))) {
            Some((c, (y, u))) => s += &format!(", {y:.2} %/yr on the capital {} zZEC ({:+.2} over 10 %/yr), utilization {u:.1} %\n", zec(c as i128), y - 10.0),
            None => s += " (set FRONT_CAPITAL_ZAT for the yield on the capital)\n",
        }
        if !a.rejects.is_empty() {
            s += &format!("  rejected offers: {}\n", a.rejects.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(", "));
        }
        s
    }

    pub fn text(&self) -> String {
        let one = self.routes.len() == 1;
        let mut s = format!("fronter-report (fees only; gas in ETH, not netted): {:.1} h from {} to {}\n", self.span as f64 / 3600.0, self.from, self.now);
        if self.routes.is_empty() {
            s += "no fronts, settlements or rejections recorded\n";
            return s;
        }
        for (k, a) in &self.routes {
            s += &self.agg_text(&format!("route {k}"), a, if one { self.capital } else { None });
        }
        s += &self.agg_text("total", &self.total, self.capital);
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct Fake {
        /// url -> chain id, head; None: no answer.
        rpcs: BTreeMap<String, Option<(u64, u64)>>,
        proofs: Vec<String>,
        zcash: Option<&'static str>,
        mem: u64,
        disk: u64,
        keystore: Option<(u32, String)>,
        calls: RefCell<Vec<String>>,
    }

    impl Fake {
        fn good() -> Self {
            let mut rpcs = BTreeMap::new();
            for (u, c, h) in [("https://a.base", 84_532, 1000), ("https://b.base", 84_532, 1001), ("https://a.arb", 421_614, 5000), ("https://b.arb", 421_614, 5000)] {
                rpcs.insert(u.to_string(), Some((c, h)));
            }
            let ks = json!({"address": "1111111111111111111111111111111111111111", "crypto": {"cipher": "aes-128-ctr"}}).to_string();
            Fake { rpcs, proofs: vec![], zcash: Some("test"), mem: 4 << 30, disk: 20 << 30, keystore: Some((0o600, ks)), calls: RefCell::new(vec![]) }
        }
    }

    impl Probe for Fake {
        fn rpc(&self, url: &str, method: &str, params: Value) -> Result<Value> {
            self.calls.borrow_mut().push(format!("{method}"));
            if method == "getblockchaininfo" {
                return self.zcash.map(|c| json!({"chain": c, "blocks": 123})).context("down");
            }
            let (c, h) = self.rpcs.get(url).copied().flatten().context("down")?;
            match method {
                "eth_chainId" => Ok(json!(format!("{c:#x}"))),
                "eth_blockNumber" => Ok(json!(format!("{h:#x}"))),
                "eth_getBalance" => Ok(json!("0xde0b6b3a7640000")),
                "eth_call" => Ok(json!(format!("{:#066x}", 200_000_000u64))),
                "eth_getProof" if self.proofs.iter().any(|p| p == url) => Ok(json!({"accountProof": [], "_at": params[2]})),
                _ => bail!("not served"),
            }
        }
        fn mem_available(&self) -> Option<u64> {
            Some(self.mem)
        }
        fn disk_free(&self, _: &Path) -> Option<u64> {
            Some(self.disk)
        }
        fn read(&self, _: &Path) -> Option<(u32, Vec<u8>)> {
            self.keystore.clone().map(|(m, s)| (m, s.into_bytes()))
        }
        fn exists(&self, _: &Path) -> bool {
            true
        }
    }

    fn cfg(v: Value) -> Config {
        Config::parse(&v.to_string(), None).unwrap()
    }

    /// The design's example config (§2.2), at the table's limits where it names them.
    fn example() -> Value {
        json!({
            "stage": "testnet",
            "keystore": "/var/lib/p00r/fronter.json",
            "payout": "0x2222222222222222222222222222222222222222",
            "chains": {
                "84532": {"rpcs": ["https://a.base", "https://b.base"], "min_agree": 2, "capital": "0.75 tzZEC", "gas_budget_eth": "0.05", "zzec": "0x3333333333333333333333333333333333333333"},
                "421614": {"rpcs": ["https://a.arb", "https://b.arb"], "min_agree": 2, "capital": "0.6 tzZEC", "gas_budget_eth": "0.05"}
            },
            "routes": {
                "bridge-in-base": {"rate_bps": 7, "ceiling_bps": 16, "day_cap_usd": 37745, "root_cap_usd": 1573, "max_front": "0.1 tzZEC"},
                "bridge-in-arb": {"rate_bps": 9, "ceiling_bps": 17, "day_cap_usd": 2000, "root_cap_usd": 300, "max_front": "0.1 tzZEC"}
            },
            "zcash": {"rpc": "http://127.0.0.1:18232"}
        })
    }

    fn status_of(checks: &[Check], name: &str) -> Status {
        checks.iter().find(|c| c.name == name).unwrap_or_else(|| panic!("no check {name}: {checks:?}")).status
    }

    fn run(v: Value, f: &Fake) -> Vec<Check> {
        run_checks(&cfg(v), &Table::defaults(), f)
    }

    #[test]
    fn the_designs_example_passes() {
        let f = Fake::good();
        let c = run(example(), &f);
        assert!(c.iter().all(|c| c.status != Status::Fail), "{c:#?}");
        for n in ["stage", "payout", "rate:bridge-in-base", "rate:bridge-in-arb", "caps:bridge-in-base", "capital:84532", "rpc:84532", "rpc:421614", "zcash", "memory", "disk", "balance:84532"] {
            assert_eq!(status_of(&c, n), Status::Pass, "{n}: {c:#?}");
        }
        assert_eq!(status_of(&c, "proof-window:84532"), Status::Skip, "K7: bridge fronters skip it");
        assert!(!f.calls.borrow().iter().any(|m| m == "eth_getProof"));
        // Never a URL in any line: sources are named by their place.
        assert!(c.iter().all(|c| !c.detail.contains("https://")), "{c:#?}");
        let ks = c.iter().find(|c| c.name == "keystore").unwrap();
        assert!(ks.detail.contains("0x1111111111111111111111111111111111111111") && !ks.detail.contains("aes"), "the address only: {ks:?}");
    }

    #[test]
    fn rates_are_within_the_floor_and_the_house_ceiling() {
        let f = Fake::good();
        let with = |route: &str, k: &str, v: Value| {
            let mut e = example();
            e["routes"][route][k] = v;
            run(e, &f)
        };
        // Testnet bridge-in-base: floor 1.3 -> 2, ceiling 16; bridge-in-arb: floor 3, ceiling 17.
        assert_eq!(status_of(&with("bridge-in-base", "rate_bps", json!(2)), "rate:bridge-in-base"), Status::Pass, "at the floor");
        assert_eq!(status_of(&with("bridge-in-base", "rate_bps", json!(1)), "rate:bridge-in-base"), Status::Fail, "one bps under");
        assert_eq!(status_of(&with("bridge-in-arb", "rate_bps", json!(2)), "rate:bridge-in-arb"), Status::Fail);
        assert_eq!(status_of(&with("bridge-in-base", "rate_bps", json!(16)), "rate:bridge-in-base"), Status::Pass, "at the house's ceiling");
        assert_eq!(status_of(&with("bridge-in-base", "rate_bps", json!(17)), "rate:bridge-in-base"), Status::Fail, "one over");
        assert_eq!(status_of(&with("bridge-in-base", "ceiling_bps", json!(6)), "ceiling:bridge-in-base"), Status::Fail, "below the rate");
        assert_eq!(status_of(&with("bridge-in-base", "ceiling_bps", json!(17)), "ceiling:bridge-in-base"), Status::Warn);
        // K6 defaults: a route left out of the config takes the table's (floor + 5 bps).
        let mut e = example();
        e["routes"].as_object_mut().unwrap().remove("bridge-in-base");
        let c = run(e, &f);
        assert_eq!(status_of(&c, "rate:bridge-in-base"), Status::Pass);
        assert!(c.iter().find(|c| c.name == "rate:bridge-in-base").unwrap().detail.contains("7 bps in [2, 16] (the default"));
    }

    #[test]
    fn caps_are_within_the_tables_and_the_per_transfer_cap() {
        let f = Fake::good();
        let with = |k: &str, v: Value| {
            let mut e = example();
            e["routes"]["bridge-in-base"][k] = v;
            status_of(&run(e, &f), "caps:bridge-in-base")
        };
        assert_eq!(with("day_cap_usd", json!(37_745)), Status::Pass, "the table's day cap");
        assert_eq!(with("day_cap_usd", json!(37_746)), Status::Fail, "one dollar over");
        assert_eq!(with("root_cap_usd", json!(1_574)), Status::Fail);
        assert_eq!(with("max_front", json!("0.1")), Status::Pass, "0.1 ZEC ($74.98)");
        assert_eq!(with("max_front", json!("0.10000001")), Status::Fail, "one zat over 0.1 ZEC");
        assert_eq!(with("max_front", json!("0")), Status::Fail);
        // The $100 bound binds when ZEC is dear: at $1,500 it is 0.0667 ZEC.
        let mut t = Table::defaults();
        t.zec_usd = 1_500.0;
        let mut e = example();
        e["routes"]["bridge-in-base"]["max_front"] = json!("0.1");
        assert_eq!(status_of(&run_checks(&cfg(e), &t, &f), "caps:bridge-in-base"), Status::Fail);
    }

    #[test]
    fn capital_stage_keys_and_payout() {
        let f = Fake::good();
        let with = |p: &[&str], v: Value| {
            let mut e = example();
            let mut x = &mut e;
            for k in p {
                x = &mut x[*k];
            }
            *x = v;
            run(e, &f)
        };
        // Testnet per-fronter limit: $593 on Base = 0.7908 tzZEC at $749.84... in zat 79_083_538.
        assert_eq!(status_of(&with(&["chains", "84532", "capital"], json!("0.79")), "capital:84532"), Status::Pass);
        assert_eq!(status_of(&with(&["chains", "84532", "capital"], json!("0.8")), "capital:84532"), Status::Fail);
        assert_eq!(status_of(&with(&["chains", "84532", "capital"], Value::Null), "capital:84532"), Status::Fail);
        // Balance below the capital: warn (refill), not fail.
        assert_eq!(status_of(&with(&["chains", "84532", "capital"], json!("0.7")), "balance:84532"), Status::Pass, "2 tzZEC held");
        assert_eq!(status_of(&with(&["stage"], json!("mainnet")), "stage"), Status::Fail, "mainnet stage on test chains");
        assert_eq!(status_of(&with(&["payout"], json!("0x1111111111111111111111111111111111111111")), "payout"), Status::Fail, "the hot key");
        assert_eq!(status_of(&with(&["payout"], json!("nope")), "payout"), Status::Fail);
        assert_eq!(status_of(&with(&["chains", "84532", "gas_budget_eth"], Value::Null), "gas-budget:84532"), Status::Fail);
        let mut g = Fake::good();
        g.keystore = Some((0o644, g.keystore.unwrap().1));
        assert_eq!(status_of(&run(example(), &g), "keystore"), Status::Fail, "readable by others");
        g.keystore = Some((0o600, json!({"address": "11", "privateKey": "aa"}).to_string()));
        assert_eq!(status_of(&run(example(), &g), "keystore"), Status::Fail, "not encrypted");
        g.keystore = None;
        assert_eq!(status_of(&run(example(), &g), "keystore"), Status::Fail);
    }

    #[test]
    fn rpcs_chain_ids_and_agreement() {
        let mut f = Fake::good();
        let c = run(example(), &f);
        assert!(c.iter().find(|c| c.name == "rpc:84532").unwrap().detail.contains("2 of 2 sources on chain 84532, heads 1000..1001"));
        f.rpcs.insert("https://b.base".into(), Some((1, 1001)));
        let c = run(example(), &f);
        assert_eq!(status_of(&c, "rpc:84532"), Status::Fail, "a source on another chain leaves 1 of 2");
        assert!(c.iter().find(|c| c.name == "rpc:84532").unwrap().detail.contains("source 2 serves chain 1"));
        f.rpcs.insert("https://b.base".into(), None);
        assert_eq!(status_of(&run(example(), &f), "rpc:84532"), Status::Fail);
        let mut e = example();
        e["chains"]["84532"]["rpcs"] = json!(["https://a.base", "https://b.base", "https://a.arb"]);
        let mut f = Fake::good();
        f.rpcs.insert("https://b.base".into(), Some((84_532, 1100)));
        let c = run(e.clone(), &f);
        assert_eq!(status_of(&c, "rpc:84532"), Status::Warn, "2 of 3 agree, one on another chain, heads 100 apart: {c:#?}");
        e["chains"]["84532"]["min_agree"] = json!(1);
        assert_eq!(status_of(&run(e, &f), "rpc:84532"), Status::Fail, "min_agree below 2");
    }

    #[test]
    fn mainnet_needs_its_own_zebrad() {
        let mut e = example();
        e["stage"] = json!("mainnet");
        e["chains"] = json!({"8453": {"rpcs": ["https://a.main", "https://b.main"], "capital": "0.5", "gas_budget_eth": "0.05"}});
        e["routes"] = json!({});
        let mut f = Fake::good();
        f.rpcs.insert("https://a.main".into(), Some((8453, 10)));
        f.rpcs.insert("https://b.main".into(), Some((8453, 10)));
        f.zcash = Some("main");
        let c = run(e.clone(), &f);
        assert_eq!(status_of(&c, "zcash"), Status::Pass, "{c:#?}");
        assert_eq!(status_of(&c, "rate:bridge-in-base"), Status::Pass, "mainnet defaults: 8 bps over a floor of 3");
        e["zcash"]["rpc"] = json!("https://zec.example.com:443");
        assert_eq!(status_of(&run(e.clone(), &f), "zcash"), Status::Fail, "a public node is not the owner's (K5)");
        e["zcash"]["rpc"] = json!("http://10.0.0.5:8232");
        assert_eq!(status_of(&run(e.clone(), &f), "zcash"), Status::Pass, "its LAN");
        e["zcash"] = Value::Null;
        assert_eq!(status_of(&run(e.clone(), &f), "zcash"), Status::Fail, "none at all");
        f.zcash = Some("test");
        e["zcash"] = json!({"rpc": "http://127.0.0.1:8232"});
        assert_eq!(status_of(&run(e, &f), "zcash"), Status::Fail, "a testnet node for mainnet");
        // Testnet without a node: a warning (proven claims only).
        let mut t = example();
        t["zcash"] = Value::Null;
        assert_eq!(status_of(&run(t, &Fake::good()), "zcash"), Status::Warn);
        assert!(own_host("http://[::1]:8232") && own_host("http://user:pw@localhost:8232") && !own_host("https://8.8.8.8"));
    }

    #[test]
    fn memory_disk_and_the_proof_window_for_root_fronters() {
        let mut f = Fake::good();
        f.mem = 200 << 20;
        f.disk = 512 << 20;
        let c = run(example(), &f);
        assert_eq!(status_of(&c, "memory"), Status::Fail, "two processes need 256 MiB");
        assert_eq!(status_of(&c, "disk"), Status::Fail);
        // K7: a root fronter probes eth_getProof at head - 53,500 on its OP source.
        let mut e = example();
        e["role"] = json!("root");
        e["routes"] = json!({"base-arb": {"asset": "pUSD"}});
        let mut f = Fake::good();
        let c = run(e.clone(), &f);
        assert_eq!(status_of(&c, "proof-window:84532"), Status::Fail, "no archive source");
        assert_eq!(status_of(&c, "proof-window:421614"), Status::Skip, "Arbitrum is not an OP source");
        assert_eq!(status_of(&c, "zcash"), Status::Skip);
        assert_eq!(status_of(&c, "rate:base-arb"), Status::Pass, "testnet base-arb pUSD: 32 bps over a floor of 27");
        f.proofs.push("https://b.base".into());
        let c = run(e, &f);
        assert_eq!(status_of(&c, "proof-window:84532"), Status::Pass);
        assert!(c.iter().find(|c| c.name == "proof-window:84532").unwrap().detail.contains("sources [2]"));
    }

    #[test]
    fn the_config_maps_onto_the_workers_variables() {
        let e = env_for(&cfg(example()), &Table::defaults(), 84_532).unwrap();
        for l in ["FRONT_STAGE=testnet", "FRONT_ROUTE=bridge-in-base", "FRONT_RATE_BPS=7", "FRONT_CEILING_BPS=16", "FRONT_MAX_ZAT=10000000", "FRONT_CAPITAL_ZAT=75000000", "EVM_RPCS=https://a.base,https://b.base", "EVM_MIN_AGREE=2", "BUDGET_GAS_ETH=0.05", "PAYOUT=0x2222222222222222222222222222222222222222", "KEYSTORE=/var/lib/p00r/fronter.json"] {
            assert!(e.contains(&l.to_string()), "{l}: {e:?}");
        }
        let arb = env_for(&cfg(example()), &Table::defaults(), 421_614).unwrap();
        assert!(arb.contains(&"FRONT_ROUTE=bridge-in-arb".to_string()) && arb.contains(&"FRONT_DAY_CAP_ZAT=266723567".to_string()), "{arb:?}");
        assert!(env_for(&cfg(example()), &Table::defaults(), 1).is_err());
        // What the env says, the worker's pricing accepts.
        let vars: BTreeMap<String, String> = e.iter().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let p = crate::front::Pricing::from_vars(84_532, &Table::defaults(), |k| vars.get(k).cloned()).unwrap();
        assert_eq!((p.rate_bps, p.min_bps, p.capital_zat, p.max_zat), (7, 2, Some(75_000_000), 10_000_000));
        assert!(Config::parse("{}", None).is_err());
        assert!(Config::parse(&json!({"stage": "testnet", "chains": {"x": {}}}).to_string(), None).is_err());
    }

    #[test]
    fn rejections_have_short_reasons() {
        for (why, class) in [
            ("unprofitable: the offer needs 5 zat, our price is at most 4", "below-rate"),
            ("the route's day cap: 1 fronted in 24 h, 2 more is above 2", "day-cap"),
            ("the per-root cap: 1 fronted against checkpoint 7, 2 more is above 2", "root-cap"),
            ("zZEC balance 1 below the price 2", "balance"),
            ("below the floor: paying 1 keeps 0 zat of 1, under the route's floor of 2 bps (K6)", "floor"),
            ("challenged: the fill may be slashed", "challenged"),
            ("shielded fill without the payer's dispute opening", "no-opening"),
            ("quantum mode: shielded (Lane P) fills are not fronted", "quantum-mode"),
            ("our ceiling's price 9 zat leaves less than our rate after the protocol's share (at most 8)", "above-ceiling"),
            ("early: the payment has 1 of 3 confirmations on our node", "early"),
            ("an early kit (no proof yet), and early fronting is off on this chain", "early"),
            ("reserved for another fronter", "addressed-elsewhere"),
            ("above the capital cap FRONT_CAPITAL_ZAT (5 zat > 4)", "capital-cap"),
            ("something new", "other"),
        ] {
            assert_eq!(reject_class(why), class, "{why}");
        }
    }

    fn rec(t: u64, kind: &str, f: Value) -> Value {
        let mut f = f;
        f["t"] = json!(t);
        f["kind"] = json!(kind);
        f
    }

    /// Journal fixtures with known fronts, settlements, a loss, gas and rejections: the totals by hand.
    #[test]
    fn the_report_matches_the_fixture_by_hand() {
        let h = 3600u64;
        let t0 = 1_000_000u64;
        let recs = vec![
            rec(t0, "start", json!({"as": "fronter"})),
            rec(t0, "gas", json!({"what": "approve", "wei": "50000", "route": "bridge-in-base"})),
            // Fill 1: 0.1 zZEC for 1 h, fee 7,000 zat (7 bps).
            rec(t0, "front", json!({"fill": "1", "paid": "10000000", "route": "bridge-in-base"})),
            rec(t0, "gas", json!({"what": "front", "wei": "130000", "fill": "1", "route": "bridge-in-base"})),
            rec(t0 + h, "gas", json!({"what": "settle", "wei": "70000", "fill": "1"})),
            rec(t0 + h, "earn", json!({"what": "spread", "fill": "1", "zat": "7000", "paid": "10000000", "route": "bridge-in-base"})),
            // Fill 2: 0.05 zZEC for 2 h, fee 4,500 zat (9 bps); an old record without a route.
            rec(t0 + h, "front", json!({"fill": "2", "paid": "5000000"})),
            rec(t0 + 3 * h, "earn", json!({"what": "spread", "fill": "2", "zat": "4500"})),
            // Fill 3 on Arbitrum: 0.02 zZEC, lost after 1 h.
            rec(t0 + h, "front", json!({"fill": "3", "paid": "2000000", "route": "bridge-in-arb"})),
            rec(t0 + 2 * h, "loss", json!({"fill": "3", "zat": "2000000", "route": "bridge-in-arb"})),
            // Fill 4: still open at the end, 0.1 zZEC for the last 2 h.
            rec(t0 + 8 * h, "front", json!({"fill": "4", "paid": "10000000", "route": "bridge-in-base"})),
            // Rejections; an LP's spread on a fill we never fronted is not ours.
            rec(t0 + 2 * h, "reject", json!({"fill": "9", "why": "below-rate", "route": "bridge-in-base"})),
            rec(t0 + 2 * h, "reject", json!({"fill": "8", "why": "day-cap", "route": "bridge-in-base"})),
            rec(t0 + 2 * h, "reject", json!({"fill": "7", "why": "below-rate", "route": "bridge-in-base"})),
            rec(t0 + 2 * h, "earn", json!({"what": "spread", "fill": "77", "zat": "999999"})),
        ];
        let now = t0 + 10 * h;
        let r = report(&recs, now, None, "bridge-in-base", Some(150_000_000));
        assert_eq!(r.span, 10 * h);
        let b = &r.routes["bridge-in-base"];
        assert_eq!((b.fronts, b.settled, b.lost, b.open), (3, 2, 0, 1));
        assert_eq!((b.paid, b.settled_paid, b.fees, b.losses), (25_000_000, 15_000_000, 11_500, 0));
        assert_eq!(b.gas_wei, 250_000, "approve + front + settle (the settle record takes its fill's route)");
        assert_eq!(b.locked_now, 10_000_000);
        // 0.1 × 1 h + 0.05 × 2 h + 0.1 × 2 h = 0.4 zZEC·h.
        assert_eq!(b.capital_secs, (10_000_000 + 10_000_000 + 20_000_000) as u128 * h as u128);
        assert!((b.fee_bps().unwrap() - 11_500.0 / 15_000_000.0 * 1e4).abs() < 1e-9, "7.67 bps");
        assert_eq!(b.rejects, BTreeMap::from([("below-rate".to_string(), 2), ("day-cap".to_string(), 1)]));
        // Yield on the locked capital: 11,500 / (40,000,000 zat·h) a year.
        let y = b.yield_locked().unwrap();
        assert!((y - 11_500.0 / (40_000_000.0 * 3600.0) * YEAR * 100.0).abs() < 1e-9, "{y}");
        let a = &r.routes["bridge-in-arb"];
        assert_eq!((a.fronts, a.lost, a.losses, a.open, a.capital_secs), (1, 1, 2_000_000, 0, 2_000_000 * h as u128));
        assert!(a.yield_locked().unwrap() < 0.0);
        let t = &r.total;
        assert_eq!((t.fronts, t.settled, t.lost, t.open, t.fees, t.losses, t.net()), (4, 2, 1, 1, 11_500, 2_000_000, 11_500 - 2_000_000));
        // On the capital (1.5 zZEC over 10 h): utilization = 0.42 zZEC·h / 15 zZEC·h = 2.8 %.
        let (yc, u) = t.on_capital(150_000_000, r.span).unwrap();
        assert!((u - 2.8).abs() < 1e-9, "{u}");
        assert!((yc - (11_500.0 - 2_000_000.0) / (150_000_000.0 * 36_000.0) * YEAR * 100.0).abs() < 1e-9);
        // A window: since t0 + 2 h, fill 1's settlement and fill 3's front fall outside.
        let w = report(&recs, now, Some(t0 + 2 * h), "bridge-in-base", None);
        let wb = &w.routes["bridge-in-base"];
        assert_eq!((wb.fronts, wb.settled, wb.fees, wb.gas_wei), (1, 1, 4_500, 0));
        assert_eq!(wb.capital_secs, (5_000_000 + 2 * 10_000_000) as u128 * h as u128, "fill 2's last hour, fill 4's two");
        assert_eq!(w.routes["bridge-in-arb"].lost, 1, "the loss is at t0 + 2 h: in the window");
        // JSON and text carry the same numbers and no address.
        let j = r.json();
        assert_eq!(j["total"]["fees_zat"], "11500");
        assert_eq!(j["routes"]["bridge-in-base"]["rejects"]["below-rate"], 2);
        assert_eq!(j["p00r_usd"], 0);
        assert!(j["total"]["utilization_pct"].as_f64().is_some());
        let txt = r.text();
        assert!(txt.contains("route bridge-in-base: 3 fronts (2 settled, 0 lost, 1 open); paid 0.25000000 zZEC; fees 0.00011500 zZEC = 7.7 bps"), "{txt}");
        assert!(txt.contains("rejected offers: below-rate 2, day-cap 1") && !txt.contains("0x"), "{txt}");
        assert!(report(&[], now, None, "bridge-in-base", None).text().contains("no fronts"));
    }
}
