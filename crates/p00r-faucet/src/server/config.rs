//! Configuration: one JSON file (`infra/faucet/faucet.example.json`). Amounts are integers in
//! the chain's base unit (wei, token base units, zatoshi), as JSON numbers or decimal strings.

use crate::pow::Params;
use crate::sig::{Address, parse_address};
use anyhow::{Context, Result, anyhow, bail, ensure};
use serde_json::Value;
use std::path::PathBuf;

#[derive(Clone, Debug)]
pub struct Limits {
    pub http_threads: usize,
    /// Concurrent Argon2 verifications (each holds `pow.m_kib` of memory).
    pub verify_threads: usize,
    /// Claims waiting for verification; beyond this the server answers 503 before consuming
    /// the challenge.
    pub verify_queue: usize,
    /// Accepted claims not yet settled (verified and reserved, queued or being sent).
    pub max_pending: u32,
    /// Token bucket per invited key: burst and refill per hour, for challenges and for claims.
    pub burst: u32,
    pub per_hour: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Backend {
    /// Real payouts over JSON-RPC.
    Rpc,
    /// Records payouts, sends nothing (tests, local end-to-end runs).
    Mock,
}

#[derive(Clone, Debug)]
pub struct Token {
    pub symbol: String,
    pub address: Address,
    pub amount: u128,
    pub daily_cap: u128,
}

#[derive(Clone, Debug)]
pub struct EvmConfig {
    pub backend: Backend,
    /// `evm.rpc` as written: one URL, or a comma-separated list.
    pub rpc: String,
    /// The nodes the payouts use, in order, with failover (`payout::evmrpc`): `EVM_RPCS` from the
    /// environment, else `EVM_RPC`, else `evm.rpc` ([`Config::load`]; `parse` alone reads `evm.rpc`).
    pub rpcs: Vec<String>,
    /// Where `rpcs` came from (`EVM_RPCS`, `EVM_RPC` or `evm.rpc`), for the start-up log.
    pub rpcs_from: &'static str,
    pub chain_id: u64,
    pub eth_wei: u128,
    pub eth_daily_cap_wei: u128,
    /// Gas set aside per claim when checking the float (not counted against the cap).
    pub fee_reserve_wei: u128,
    pub per_key_per_day: u32,
    pub max_fee_gwei: u64,
    pub confirm_secs: u64,
    pub tokens: Vec<Token>,
}

/// The upgrade heights: one parser for the faucet and the worker (`crate::heights`).
pub use crate::heights::Heights;

#[derive(Clone, Debug)]
pub struct ZecConfig {
    pub backend: Backend,
    /// zcashd-compatible JSON-RPC: zebrad's RPC, or a light server that proxies it (Zaino).
    pub rpc: String,
    /// Address encoding: "test" (a Zebra configured testnet: `utest1…`, `tm…`) or "regtest".
    pub network: String,
    /// What `getblockchaininfo.chain` must report (refuses to pay on any other chain).
    pub expect_chain: String,
    pub heights: Heights,
    pub amount_zat: u64,
    pub daily_cap_zat: u64,
    pub fee_reserve_zat: u64,
    pub per_key_per_day: u32,
    /// Confirmations a float coin needs (100 if the float receives coinbase directly).
    pub min_conf: u32,
    pub expiry_delta: u32,
    /// Split change into up to this many coins so back-to-back payouts need not wait a block.
    pub change_split: u32,
}

/// Per-role payout multipliers (ROLLOUT-PLAN §10): LP keys get more (liquidity), light/phone
/// keys the base amount. Multiplies the configured amounts; fee reserves don't scale.
///
/// A role may instead give **fixed EVM amounts** per currency (`"evm": {"ETH": "…", "pUSD": "…"}`;
/// currencies left out are not paid), and may be **paid at redemption** (`"at_redeem": true`, the
/// demo's `user` role): `POST /v1/redeem` with the code and a payout address pays once, with no key
/// registered, no proof of work and no daily claim. Such a role pays no ZEC.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Role {
    pub zec: u32,
    pub evm: u32,
    pub evm_fixed: Option<std::collections::BTreeMap<String, u128>>,
    pub at_redeem: bool,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub faucet_id: String,
    pub listen: String,
    pub state_dir: PathBuf,
    /// The invite store (default `<state_dir>/invites.json`).
    pub invites: PathBuf,
    pub roles: std::collections::BTreeMap<String, Role>,
    /// Cap for trees created without an explicit one.
    pub tree_cap: u32,
    pub pow: Params,
    pub challenge_ttl_secs: u64,
    pub limits: Limits,
    pub evm: Option<EvmConfig>,
    pub zec: Option<ZecConfig>,
    /// The pool relayer's code list (`crate::relaycodes`; DECISIONS 2026-11-30, F18 #2).
    pub relay_codes: Option<RelayCodes>,
    /// The p00l gift (`super::p00l`, DECISIONS 2026-12-08): notes landed in the p00l with an
    /// EVM claim, paid by the EVM hot key on the same chain.
    pub p00l: Option<super::p00l::Gift>,
    /// The end of the demo's run (`RUN_ENDS_AT`, `crate::runend`): from the environment, the one
    /// setting the worker reads too; after it no new codes and no payouts.
    pub run_end: Option<crate::runend::RunEnd>,
}

/// `"relay_codes": {"file": "…", "roles": ["user"]}`: codes issued with a slot of one of `roles`
/// (default: the roles paid at redemption) are added, as hashes, to `file`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayCodes {
    pub file: PathBuf,
    pub roles: Vec<String>,
}

fn s<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str().with_context(|| format!("config: `{k}` must be a string"))
}
fn u(v: &Value, k: &str, default: Option<u128>) -> Result<u128> {
    match &v[k] {
        Value::Null => default.with_context(|| format!("config: `{k}` is required")),
        Value::Number(n) => n.as_u64().map(u128::from).with_context(|| format!("config: `{k}` must be a non-negative integer")),
        Value::String(t) => t.parse::<u128>().map_err(|_| anyhow!("config: `{k}` must be a decimal integer")),
        _ => bail!("config: `{k}` must be an integer"),
    }
}
fn u32_(v: &Value, k: &str, d: u32) -> Result<u32> {
    u32::try_from(u(v, k, Some(d as u128))?).map_err(|_| anyhow!("config: `{k}` is too large"))
}
fn u64_(v: &Value, k: &str, d: Option<u64>) -> Result<u64> {
    u64::try_from(u(v, k, d.map(u128::from))?).map_err(|_| anyhow!("config: `{k}` is too large"))
}
fn backend(v: &Value) -> Result<Backend> {
    match v["backend"].as_str().unwrap_or("rpc") {
        "rpc" => Ok(Backend::Rpc),
        "mock" => Ok(Backend::Mock),
        o => bail!("config: backend `{o}` (rpc or mock)"),
    }
}

/// A role's fixed EVM amounts: each currency is ETH or a configured token, paid more than 0 and
/// at most that currency's daily cap.
fn fixed_amounts(role: &str, m: &serde_json::Map<String, Value>, evm: Option<&EvmConfig>) -> Result<std::collections::BTreeMap<String, u128>> {
    let e = evm.with_context(|| format!("config: role {role}: fixed evm amounts need the evm section"))?;
    ensure!(!m.is_empty(), "config: role {role}: fixed evm amounts are empty");
    let obj = Value::Object(m.clone());
    let mut out = std::collections::BTreeMap::new();
    for cur in m.keys() {
        let cap = if cur == "ETH" { Some(e.eth_daily_cap_wei) } else { e.tokens.iter().find(|t| &t.symbol == cur).map(|t| t.daily_cap) };
        let cap = cap.with_context(|| format!("config: role {role}: {cur} is neither ETH nor a configured token"))?;
        let v = u(&obj, cur, None)?;
        ensure!(v > 0 && v <= cap, "config: role {role}: {cur} must be > 0 and <= its daily cap");
        out.insert(cur.clone(), v);
    }
    Ok(out)
}

impl Config {
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("read config {}", path.display()))?;
        let mut c = Self::parse(&serde_json::from_str(&text).context("config is not JSON")?)?;
        c.run_end = crate::runend::RunEnd::from_env()?;
        if let Some(e) = c.evm.as_mut().filter(|e| e.backend == Backend::Rpc) {
            let (rpcs, rpc) = (std::env::var("EVM_RPCS").ok(), std::env::var("EVM_RPC").ok());
            let (list, from, both) = crate::server::payout::evmrpc::endpoints(rpcs.as_deref(), rpc.as_deref(), &e.rpc).map_err(|m| anyhow!("config: {m}"))?;
            if both {
                crate::server::log("evm: EVM_RPCS and EVM_RPC are both set: using EVM_RPCS");
            }
            (e.rpcs, e.rpcs_from) = (list, from);
        }
        Ok(c)
    }

    pub fn parse(v: &Value) -> Result<Self> {
        let faucet_id = s(v, "faucet_id")?.to_string();
        ensure!(!faucet_id.is_empty() && faucet_id.len() <= 64 && faucet_id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)), "config: faucet_id must be 1-64 of [A-Za-z0-9-_.]");
        let p = &v["pow"];
        let d = crate::pow::DEFAULT;
        let pow = Params { m_kib: u32_(p, "m_kib", d.m_kib)?, t: u32_(p, "t", d.t)?, p: u32_(p, "p", d.p)?, difficulty: u8::try_from(u32_(p, "difficulty", d.difficulty as u32)?)? };
        // The server must never ask for more than an honest client accepts.
        pow.check(&crate::pow::CLIENT_BOUNDS).map_err(|e| anyhow!("config: pow parameters fail the client bounds: {e}"))?;
        let l = &v["limits"];
        let limits = Limits {
            http_threads: u32_(l, "http_threads", 8)?.clamp(1, 64) as usize,
            verify_threads: u32_(l, "verify_threads", 2)?.clamp(1, 16) as usize,
            verify_queue: u32_(l, "verify_queue", 16)?.clamp(1, 1024) as usize,
            max_pending: u32_(l, "max_pending", 32)?.clamp(1, 10_000),
            burst: u32_(l, "burst", 3)?.clamp(1, 100),
            per_hour: u32_(l, "per_hour", 4)?.clamp(1, 3600),
        };
        let evm = match &v["evm"] {
            Value::Null => None,
            e => Some(EvmConfig {
                backend: backend(e)?,
                rpc: e["rpc"].as_str().unwrap_or("").to_string(),
                rpcs: vec![],
                rpcs_from: "evm.rpc",
                chain_id: u64_(e, "chain_id", None)?,
                eth_wei: u(e, "eth_wei", None)?,
                eth_daily_cap_wei: u(e, "eth_daily_cap_wei", None)?,
                fee_reserve_wei: u(e, "fee_reserve_wei", Some(1_000_000_000_000_000))?,
                per_key_per_day: u32_(e, "per_key_per_day", 1)?,
                max_fee_gwei: u64_(e, "max_fee_gwei", Some(100))?,
                confirm_secs: u64_(e, "confirm_secs", Some(60))?,
                tokens: e["tokens"]
                    .as_array()
                    .map(|a| a.as_slice())
                    .unwrap_or(&[])
                    .iter()
                    .map(|t| {
                        let symbol = s(t, "symbol")?.to_string();
                        ensure!(!symbol.is_empty() && symbol.len() <= 16 && symbol.bytes().all(|b| b.is_ascii_alphanumeric()), "config: token symbol must be 1-16 alphanumerics");
                        Ok(Token { address: parse_address(s(t, "address")?).map_err(|e| anyhow!("config: token {symbol}: {e}"))?, amount: u(t, "amount", None)?, daily_cap: u(t, "daily_cap", None)?, symbol })
                    })
                    .collect::<Result<_>>()?,
            }),
        };
        if let Some(e) = &evm {
            ensure!(e.chain_id != 1, "config: evm.chain_id 1 is Ethereum mainnet; the faucet is for private chains");
            ensure!(e.backend == Backend::Mock || !e.rpc.is_empty(), "config: evm.rpc is required");
            ensure!(e.eth_wei > 0 && e.eth_wei <= e.eth_daily_cap_wei, "config: evm.eth_wei must be > 0 and <= eth_daily_cap_wei");
        }
        let evm = match evm {
            Some(mut e) if e.backend == Backend::Rpc => {
                e.rpcs = crate::server::payout::evmrpc::endpoints(None, None, &e.rpc).map_err(|m| anyhow!("config: {m}"))?.0;
                Some(e)
            }
            other => other,
        };
        let zec = match &v["zec"] {
            Value::Null => None,
            z => {
                let heights = Heights::from_json(&z["activation_heights"])?;
                let network = z["network"].as_str().unwrap_or("test").to_string();
                ensure!(network == "test" || network == "regtest", "config: zec.network must be test or regtest");
                Some(ZecConfig {
                    backend: backend(z)?,
                    rpc: z["rpc"].as_str().unwrap_or("").to_string(),
                    expect_chain: z["expect_chain"].as_str().unwrap_or(&network).to_string(),
                    network,
                    heights,
                    amount_zat: u64_(z, "amount_zat", None)?,
                    daily_cap_zat: u64_(z, "daily_cap_zat", None)?,
                    fee_reserve_zat: u64_(z, "fee_reserve_zat", Some(50_000))?,
                    per_key_per_day: u32_(z, "per_key_per_day", 1)?,
                    min_conf: u32_(z, "min_conf", 1)?,
                    expiry_delta: u32_(z, "expiry_delta", 40)?.clamp(3, 1000),
                    change_split: u32_(z, "change_split", 4)?.clamp(1, 16),
                })
            }
        };
        if let Some(z) = &zec {
            ensure!(z.expect_chain != "main", "config: the faucet never pays on Zcash mainnet");
            ensure!(z.backend == Backend::Mock || !z.rpc.is_empty(), "config: zec.rpc is required");
            ensure!(z.amount_zat > 0 && z.amount_zat <= z.daily_cap_zat, "config: zec.amount_zat must be > 0 and <= daily_cap_zat");
        }
        ensure!(evm.is_some() || zec.is_some(), "config: enable at least one of evm, zec");
        let mut roles = std::collections::BTreeMap::new();
        match v["roles"].as_object() {
            None => {
                roles.insert("lp".to_string(), Role { zec: 10, evm: 1, ..Default::default() });
                roles.insert("light".to_string(), Role { zec: 1, evm: 1, ..Default::default() });
            }
            Some(m) => {
                for (name, r) in m {
                    ensure!(crate::server::invite::valid_role(name), "config: role {name:?} must be 1-16 lowercase letters");
                    let (evm_mult, evm_fixed) = match r["evm"].as_object() {
                        Some(fixed) => (0, Some(fixed_amounts(name, fixed, evm.as_ref())?)),
                        None => (u32_(r, "evm", 1)?.clamp(0, 1000), None),
                    };
                    let at_redeem = match &r["at_redeem"] {
                        Value::Null => false,
                        Value::Bool(b) => *b,
                        _ => bail!("config: role {name}: at_redeem must be true or false"),
                    };
                    let role = Role { zec: u32_(r, "zec", if at_redeem { 0 } else { 1 })?.clamp(0, 1000), evm: evm_mult, evm_fixed, at_redeem };
                    if at_redeem {
                        ensure!(role.evm_fixed.is_some(), "config: role {name}: at_redeem needs fixed evm amounts");
                        ensure!(role.zec == 0, "config: role {name}: a role paid at redemption pays no ZEC");
                    }
                    roles.insert(name.clone(), role);
                }
            }
        }
        let relay_codes = match &v["relay_codes"] {
            Value::Null => None,
            r => {
                let file = PathBuf::from(s(r, "file")?);
                let list: Vec<String> = match &r["roles"] {
                    Value::Null => roles.iter().filter(|(_, x)| x.at_redeem).map(|(n, _)| n.clone()).collect(),
                    Value::Array(a) => a.iter().map(|x| x.as_str().map(str::to_string).context("config: relay_codes.roles must be role names")).collect::<Result<_>>()?,
                    _ => bail!("config: relay_codes.roles must be a list of role names"),
                };
                ensure!(!list.is_empty(), "config: relay_codes needs a role (no role is paid at redemption: list them in relay_codes.roles)");
                for r in &list {
                    ensure!(roles.contains_key(r), "config: relay_codes.roles: role {r:?} is not configured");
                }
                Some(RelayCodes { file, roles: list })
            }
        };
        let p00l = match &v["p00l"] {
            Value::Null => None,
            p => {
                ensure!(evm.is_some(), "config: p00l needs the evm section (its hot key pays the deposits)");
                let g = super::p00l::Gift::parse(p, &roles)?;
                g.check_roles(&roles)?;
                if let Some(e) = &evm {
                    for a in &g.assets {
                        if let Some(t) = e.tokens.iter().find(|t| t.symbol == a.symbol) {
                            ensure!(t.address == a.token, "config: p00l: {} is token {} in evm.tokens", a.symbol, crate::sig::fmt_address(&t.address));
                        }
                    }
                }
                Some(g)
            }
        };
        let state_dir = PathBuf::from(s(v, "state_dir")?);
        Ok(Config {
            faucet_id,
            listen: v["listen"].as_str().unwrap_or("127.0.0.1:8610").to_string(),
            invites: v["invites"].as_str().map(PathBuf::from).unwrap_or_else(|| state_dir.join("invites.json")),
            state_dir,
            roles,
            tree_cap: u32_(v, "tree_cap", 50)?.max(1),
            pow,
            challenge_ttl_secs: u64_(v, "challenge_ttl_secs", Some(900))?.clamp(60, 3600),
            limits,
            evm,
            zec,
            relay_codes,
            p00l,
            run_end: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_config_parses() {
        let v: Value = serde_json::from_str(include_str!("../../../../infra/faucet/faucet.example.json")).unwrap();
        let c = Config::parse(&v).unwrap();
        assert_eq!(c.evm.as_ref().unwrap().chain_id, 1882206322);
        assert_eq!(c.evm.as_ref().unwrap().tokens.len(), 2);
        assert_eq!(c.roles["lp"], Role { zec: 10, evm: 2, ..Default::default() });
        assert_eq!(c.zec.as_ref().unwrap().heights.nu7, 2);
        let g = c.p00l.as_ref().expect("the p00l gift");
        assert_eq!((g.assets.len(), g.plan().len()), (4, 6), "4 assets, 6 deposits a claim");
    }

    /// The demo's `user` role (infra/faucet/faucet.demo.example.json): paid once at redemption,
    /// fixed amounts of test ETH and tzZEC, no ZEC. pUSD is not paid at redemption: it follows a
    /// completed round trip (DECISIONS 2026-11-30), which this faucet does not check yet.
    #[test]
    fn demo_user_role() {
        let v: Value = serde_json::from_str(include_str!("../../../../infra/faucet/faucet.demo.example.json")).unwrap();
        let c = Config::parse(&v).unwrap();
        let u = &c.roles["user"];
        assert!(u.at_redeem);
        assert_eq!(u.zec, 0);
        let f = u.evm_fixed.as_ref().unwrap();
        assert_eq!(f["ETH"], 100_000_000_000_000, "0.0001 test ETH");
        assert_eq!(f["tzZEC"], 10_000_000, "0.1 tzZEC (8 decimals)");
        assert_eq!(f.len(), 2, "no pUSD at redemption");
        assert_eq!(c.evm.as_ref().unwrap().chain_id, 84532, "the Base test network");
        assert!(c.zec.is_none());
        // F18 #2: the user codes are listed for the pool relayer (roles default: paid at redemption).
        assert_eq!(c.relay_codes.as_ref().unwrap().roles, vec!["user".to_string()]);
        let mut w = v.clone();
        w["relay_codes"]["roles"] = serde_json::json!(["lp"]);
        assert!(Config::parse(&w).unwrap_err().to_string().contains("not configured"));

        let bad = |role: Value| {
            let mut w = v.clone();
            w["roles"] = serde_json::json!({ "user": role });
            Config::parse(&w).unwrap_err().to_string()
        };
        assert!(bad(serde_json::json!({"at_redeem": true, "evm": {"pUSD": "1"}})).contains("neither ETH nor a configured token"));
        assert!(bad(serde_json::json!({"at_redeem": true, "evm": {"tzZEC": "2000000001"}})).contains("daily cap"));
        assert!(bad(serde_json::json!({"at_redeem": true, "evm": {"tzZEC": "0"}})).contains("daily cap"));
        assert!(bad(serde_json::json!({"at_redeem": true, "evm": 1})).contains("fixed evm amounts"));
        assert!(bad(serde_json::json!({"at_redeem": true, "zec": 1, "evm": {"ETH": "1"}})).contains("no ZEC"));
        assert!(bad(serde_json::json!({"at_redeem": "yes", "evm": {"ETH": "1"}})).contains("true or false"));
    }

    #[test]
    fn unsafe_configs_refused() {
        let base = serde_json::json!({"faucet_id": "x", "state_dir": "/s", "evm": {"backend": "mock", "chain_id": 1, "eth_wei": 1, "eth_daily_cap_wei": 10}});
        assert!(Config::parse(&base).unwrap_err().to_string().contains("mainnet"));
        let mut v = base.clone();
        v["evm"]["chain_id"] = 7.into();
        v["pow"] = serde_json::json!({"m_kib": 1048576});
        assert!(Config::parse(&v).unwrap_err().to_string().contains("client bounds"), "server can't ask more than clients accept");
        v["pow"] = serde_json::json!({});
        v["zec"] = serde_json::json!({"backend": "mock", "expect_chain": "main", "amount_zat": 1, "daily_cap_zat": 1});
        assert!(Config::parse(&v).is_err());
    }
}
