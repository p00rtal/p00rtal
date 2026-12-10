//! Configuration: one JSON file (`crates/p00r-pool/pool.example.json`). Every key except
//! `pool_id`, `state_dir` and `zebra_rpc` has a default; amounts are integers in zatoshi,
//! difficulties in milli-units (1000 = difficulty 1, a share target of 2^252).

use anyhow::{Context, Result, bail, ensure};
/// The upgrade heights: the faucet crate's one parser (`p00r_faucet::heights`), so the pool, the
/// faucet and the worker never build transactions for different branches (DECISIONS 2026-11-30, F15).
pub use p00r_faucet::heights::Heights;
use serde_json::Value;
use std::path::PathBuf;

#[derive(Clone, Debug)]
pub struct Jobs {
    /// How often getblocktemplate is polled (a new tip is noticed within this).
    pub poll_ms: u64,
    /// A non-clean job (same tip, fresh mempool and time) at most this often.
    pub refresh_secs: u64,
    /// Shares on the previous tip's jobs are still credited this long after the tip changes.
    pub grace_ms: u64,
    /// How long `POST /v1/job` waits for a newer job before answering with the same one.
    pub longpoll_secs: u64,
    /// Jobs kept for share lookup (older ids are `unknown_job`).
    pub keep: usize,
}

#[derive(Clone, Debug)]
pub struct Vardiff {
    pub start: u64,
    pub min: u64,
    pub max: u64,
    /// Aim: one share per this many seconds per key.
    pub target_secs: u64,
    /// Retarget after this many shares (or after 3 × target_secs with fewer).
    pub retarget_shares: u32,
}

#[derive(Clone, Debug)]
pub struct Limits {
    pub http_threads: usize,
    pub job_burst: u32,
    pub jobs_per_hour: u32,
    pub share_burst: u32,
    pub shares_per_hour: u32,
}

/// The payout curve per epoch (README "Payout curve"): each key's weight is
/// `min(weight_cap, work ^ exponent)` with `work` in difficulty-1 shares; the epoch's budget is
/// split in proportion to weights, then capped per key.
#[derive(Clone, Debug)]
pub struct Accounting {
    pub epoch_secs: u64,
    pub exponent: f64,
    pub weight_cap: f64,
    /// Share of the epoch's confirmed coinbase that is paid out (the rest stays in the pool wallet).
    pub payout_fraction: f64,
    pub epoch_budget_cap_zat: u64,
    pub max_per_key_zat: u64,
    /// Group keys by invite tree (`identity: "invite_tree"`, the default) before the concave
    /// weight, so splitting one box over many keys of one invite earns nothing extra; `"key"`
    /// weighs each key alone (only for a pool whose invite list is one key per person).
    pub per_identity: bool,
    /// Most one identity (invite tree) gets per epoch, over all its keys.
    pub max_per_identity_zat: u64,
    /// Smaller amounts are not paid (they stay in the pool wallet).
    pub min_payout_zat: u64,
}

#[derive(Clone, Debug)]
pub struct Payouts {
    pub enabled: bool,
    /// The dispute buffer: an epoch is paid this long after it ends (admin forfeits apply until then).
    pub delay_secs: u64,
    /// Blocks an epoch's found blocks must have on top before the epoch is paid.
    pub min_conf: u32,
    /// The spend's anchor is this many blocks below the tip (ZIP 315's 3).
    pub anchor_depth: u32,
    pub expiry_delta: u32,
    pub max_inputs: usize,
    /// More unspent notes than this: merge `max_inputs` of the smallest into one (self-transfer).
    pub consolidate_above: usize,
    /// First height the wallet scans on a fresh state.
    pub birthday: u32,
    /// Blocks before a coinbase note is spent (zcashd's wallet rule; 100 on a public chain).
    pub coinbase_maturity: u32,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub pool_id: String,
    pub listen: String,
    pub state_dir: PathBuf,
    pub zebra_rpc: String,
    /// Address encoding: "test" (`utest1…`; p00rpriv is a Zebra configured testnet) or "regtest".
    pub network: String,
    /// What `getblockchaininfo.chain` must report.
    pub expect_chain: String,
    pub heights: Heights,
    /// The invite store and the pepper its tags use: by default the pool's own (state dir);
    /// point both at the faucet's files to share one invite list.
    pub invites: PathBuf,
    pub invite_pepper: PathBuf,
    /// Roles that may mine (empty: any registered role).
    pub roles: Vec<String>,
    pub jobs: Jobs,
    pub vardiff: Vardiff,
    pub limits: Limits,
    pub accounting: Accounting,
    pub payouts: Payouts,
}

fn u(v: &Value, k: &str, d: u64) -> Result<u64> {
    match &v[k] {
        Value::Null => Ok(d),
        Value::Number(n) => n.as_u64().with_context(|| format!("{k}: a non-negative integer")),
        Value::String(s) => s.parse().with_context(|| format!("{k}: a non-negative integer")),
        _ => bail!("{k}: a non-negative integer"),
    }
}

fn f(v: &Value, k: &str, d: f64) -> Result<f64> {
    match &v[k] {
        Value::Null => Ok(d),
        x => x.as_f64().with_context(|| format!("{k}: a number")),
    }
}

impl Config {
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        Self::parse(&serde_json::from_str(&text).context("config is not JSON")?)
    }

    pub fn parse(v: &Value) -> Result<Self> {
        let s = |k: &str| v[k].as_str().map(str::to_string).with_context(|| format!("config: {k} is required"));
        let pool_id = s("pool_id")?;
        ensure!(!pool_id.is_empty() && pool_id.len() <= 64 && pool_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.'), "pool_id: 1-64 of [A-Za-z0-9._-]");
        let state_dir = PathBuf::from(s("state_dir")?);
        // p00rpriv (infra/zcash-private): Canopy at 1, NU5 … NU7 at 2, the shared parser's defaults.
        let heights = Heights::from_json(&v["heights"]).context("config: heights")?;
        let network = v["network"].as_str().unwrap_or("test").to_string();
        ensure!(network == "test" || network == "regtest", "network: test or regtest (never mainnet)");
        let expect_chain = v["expect_chain"].as_str().unwrap_or("test").to_string();
        ensure!(expect_chain != "main", "expect_chain: never main");
        let inv = &v["invites"];
        let invites = inv["file"].as_str().map(PathBuf::from).unwrap_or_else(|| state_dir.join("invites.json"));
        let invite_pepper = inv["pepper"].as_str().map(PathBuf::from).unwrap_or_else(|| state_dir.join("pepper"));
        let roles = match &v["roles"] {
            Value::Null => vec![],
            Value::Array(a) => a.iter().map(|r| r.as_str().map(str::to_string).context("roles: strings")).collect::<Result<_>>()?,
            _ => bail!("roles: a list of role names"),
        };
        let j = &v["jobs"];
        let jobs = Jobs { poll_ms: u(j, "poll_ms", 1000)?, refresh_secs: u(j, "refresh_secs", 45)?, grace_ms: u(j, "grace_ms", 2000)?, longpoll_secs: u(j, "longpoll_secs", 25)?, keep: u(j, "keep", 32)? as usize };
        ensure!(jobs.poll_ms >= 100, "jobs.poll_ms: at least 100");
        // infra/zcash-private README, "Pool mining" (d): 30-60 s; shorter only for tests.
        ensure!((5..=300).contains(&jobs.refresh_secs), "jobs.refresh_secs: 5-300 (30-60 recommended)");
        ensure!(jobs.longpoll_secs >= 1 && jobs.longpoll_secs <= 50, "jobs.longpoll_secs: 1-50");
        ensure!(jobs.keep >= 4, "jobs.keep: at least 4");
        let vd = &v["vardiff"];
        let vardiff = Vardiff { start: u(vd, "start", 1000)?, min: u(vd, "min", 1000)?, max: u(vd, "max", 1_000_000_000)?, target_secs: u(vd, "target_secs", 45)?, retarget_shares: u(vd, "retarget_shares", 6)? as u32 };
        ensure!(vardiff.min >= 1 && vardiff.min <= vardiff.start && vardiff.start <= vardiff.max, "vardiff: min <= start <= max, min >= 1");
        ensure!(vardiff.target_secs >= 5 && vardiff.retarget_shares >= 2, "vardiff: target_secs >= 5, retarget_shares >= 2");
        let l = &v["limits"];
        let limits = Limits { http_threads: u(l, "http_threads", 64)? as usize, job_burst: u(l, "job_burst", 30)? as u32, jobs_per_hour: u(l, "jobs_per_hour", 3600)? as u32, share_burst: u(l, "share_burst", 60)? as u32, shares_per_hour: u(l, "shares_per_hour", 7200)? as u32 };
        ensure!(limits.http_threads >= 2, "limits.http_threads: at least 2 (long polls hold a thread)");
        let a = &v["accounting"];
        let accounting = Accounting {
            epoch_secs: u(a, "epoch_secs", 86_400)?,
            exponent: f(a, "exponent", 0.5)?,
            weight_cap: f(a, "weight_cap", 150.0)?,
            payout_fraction: f(a, "payout_fraction", 1.0)?,
            epoch_budget_cap_zat: u(a, "epoch_budget_cap_zat", 50 * 100_000_000)?,
            max_per_key_zat: u(a, "max_per_key_zat", 5 * 100_000_000)?,
            per_identity: match a["identity"].as_str().unwrap_or("invite_tree") {
                "invite_tree" => true,
                "key" => false,
                o => bail!("accounting.identity: invite_tree or key, not {o:?}"),
            },
            max_per_identity_zat: u(a, "max_per_identity_zat", 5 * 100_000_000)?,
            min_payout_zat: u(a, "min_payout_zat", 100_000)?,
        };
        ensure!(accounting.epoch_secs >= 60, "accounting.epoch_secs: at least 60");
        ensure!(accounting.exponent > 0.0 && accounting.exponent <= 1.0, "accounting.exponent: in (0, 1] (concave)");
        ensure!(accounting.weight_cap > 0.0, "accounting.weight_cap: positive");
        ensure!((0.0..=1.0).contains(&accounting.payout_fraction), "accounting.payout_fraction: in [0, 1]");
        let p = &v["payouts"];
        let payouts = Payouts {
            enabled: p["enabled"].as_bool().unwrap_or(true),
            delay_secs: u(p, "delay_secs", 3 * 86_400)?,
            min_conf: u(p, "min_conf", 10)? as u32,
            anchor_depth: u(p, "anchor_depth", 3)? as u32,
            expiry_delta: u(p, "expiry_delta", 40)? as u32,
            max_inputs: u(p, "max_inputs", 40)? as usize,
            consolidate_above: u(p, "consolidate_above", 100)? as usize,
            birthday: u(p, "birthday", 1)? as u32,
            coinbase_maturity: u(p, "coinbase_maturity", 100)? as u32,
        };
        ensure!(payouts.min_conf >= 1 && payouts.anchor_depth >= 1 && payouts.max_inputs >= 1 && payouts.expiry_delta >= 4, "payouts: min_conf, anchor_depth, max_inputs >= 1; expiry_delta >= 4");
        Ok(Self {
            pool_id,
            listen: v["listen"].as_str().unwrap_or("127.0.0.1:8620").to_string(),
            state_dir,
            zebra_rpc: s("zebra_rpc")?,
            network,
            expect_chain,
            heights,
            invites,
            invite_pepper,
            roles,
            jobs,
            vardiff,
            limits,
            accounting,
            payouts,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn example_parses() {
        let c = Config::load(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("pool.example.json")).unwrap();
        assert_eq!(c.accounting.exponent, 0.5);
        assert_eq!(c.heights.nu5, 2);
        assert_eq!(c.jobs.grace_ms, 2000);
    }

    #[test]
    fn unsafe_configs_refused() {
        let base = json!({"pool_id": "p", "state_dir": "/x", "zebra_rpc": "http://127.0.0.1:1"});
        assert!(Config::parse(&base).is_ok());
        // The shared heights parser: decreasing heights and heights past u32 are refused, not
        // truncated; strings are read as numbers.
        for bad in [json!({"nu5": 10, "nu6": 5}), json!({"nu7": 4_294_967_298u64}), json!([1])] {
            let mut v = base.clone();
            v["heights"] = bad;
            assert!(Config::parse(&v).is_err(), "heights {}", v["heights"]);
        }
        let mut v = base.clone();
        v["heights"] = json!({"nu5": "10"});
        let h = Config::parse(&v).unwrap().heights;
        assert_eq!((h.nu5, h.nu7, h.canopy), (10, 10, 1));
        for (k, bad) in [("network", json!("main")), ("expect_chain", json!("main")), ("pool_id", json!("a b"))] {
            let mut v = base.clone();
            v[k] = bad;
            assert!(Config::parse(&v).is_err(), "{k}");
        }
        let mut v = base.clone();
        v["accounting"] = json!({"exponent": 1.5});
        assert!(Config::parse(&v).is_err(), "convex curve");
        v["accounting"] = json!({"epoch_secs": 10});
        assert!(Config::parse(&v).is_err());
        v = base.clone();
        v["vardiff"] = json!({"min": 0});
        assert!(Config::parse(&v).is_err());
    }
}
