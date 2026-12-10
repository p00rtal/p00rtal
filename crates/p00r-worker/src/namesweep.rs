//! The p00rnames **sweeper** (`names-sweeper` role; an internal record §6.4, Q7; local
//! testing, unaudited). It watches the one-time 0x addresses the resolver handed out
//! (`NAMES_RECEIVERS/<address>.json`, src/nameresolver.rs) and, once one holds a balance of a p00l
//! asset, calls `OneTimeReceiverFactory.sweep`: the balance becomes one p00l note for the owner,
//! and the sweeper earns the receiver's `feeBps` (25 bps by default, 1 % at most, the factory's
//! cap) in the swept asset. Anyone may sweep; this is the house's.
//!
//! - **What it reads**: for each receiver and each asset of its p00l (`assetCount`, `assetToken`,
//!   `minDeposit`), the token's `balanceOf(address)`. A balance under the p00l's minimum stays
//!   (the next payment takes it along, design §6.5). ETH is not swept here: the 84532 p00l lists no
//!   WETH (Q6), so ETH at a one-time address is only recoverable by its recovery key.
//! - **Limits**: `SWEEPER_MAX_PER_HOUR` (20) sweeps in any hour; one sweep an address every
//!   `SWEEPER_ADDR_GAP` seconds (600); a receiver is watched for `SWEEPER_WATCH_DAYS` (30) after
//!   it was handed out or last swept, then its file is moved aside (`.idle`). A sweep that would
//!   revert (a deposit cap, a fee-on-transfer token) is skipped and said once.
//! - **Spend budget**: the gas it pays is metered like the LP's (`BUDGET_GAS_ETH` and
//!   `BUDGET_LEDGER`, src/budget.rs), required off the local chains; a sweep that would cross the
//!   ceiling is not sent.
//! - Logs carry counts and outcomes, never an address, an amount or a name.

use crate::names::{IErc20Balance, IOneTimeReceiverFactory, IP00lViews};
use crate::nameresolver::Handed;
use crate::rpc::Evm;
use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::SolCall;
use anyhow::{Context, Result};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};

/// The sweeper's settings.
#[derive(Clone, Debug)]
pub struct Config {
    pub receivers: PathBuf,
    pub max_per_hour: u32,
    pub addr_gap: u64,
    pub watch_secs: u64,
}

impl Config {
    pub fn from_env(default_dir: PathBuf) -> Result<Self> {
        let n = |k: &str, d: u64| -> Result<u64> { std::env::var(k).ok().filter(|v| !v.trim().is_empty()).map(|v| v.trim().parse::<u64>().with_context(|| k.to_string())).unwrap_or(Ok(d)) };
        Ok(Self {
            receivers: std::env::var("NAMES_RECEIVERS").ok().filter(|v| !v.trim().is_empty()).map(PathBuf::from).unwrap_or(default_dir),
            max_per_hour: n("SWEEPER_MAX_PER_HOUR", 20)? as u32,
            addr_gap: n("SWEEPER_ADDR_GAP", 600)?,
            watch_secs: n("SWEEPER_WATCH_DAYS", 30)? * 86_400,
        })
    }
}

/// One p00l asset as the sweeper reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Asset {
    pub id: u32,
    pub token: Address,
    pub min: U256,
}

/// What a round did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Round {
    pub watched: usize,
    pub swept: Vec<(Address, u32, B256)>,
    pub skipped: Vec<(Address, u32, String)>,
    pub idle: usize,
}

pub struct Sweeper {
    pub cfg: Config,
    /// The p00l's assets, per pool, read once.
    assets: HashMap<Address, Vec<Asset>>,
    /// When each receiver was handed out or last swept (unix seconds).
    seen: HashMap<Address, u64>,
    last: HashMap<Address, u64>,
    hour: VecDeque<u64>,
}

fn view<C: SolCall>(evm: &Evm, to: Address, c: C) -> Result<C::Return> {
    Ok(C::abi_decode_returns(&evm.call(to, c.abi_encode())?)?)
}

/// Every receiver file in `dir`.
pub fn receivers(dir: &Path) -> Vec<(PathBuf, Result<Handed>)> {
    let Ok(rd) = std::fs::read_dir(dir) else { return vec![] };
    let mut v: Vec<_> = rd
        .flatten()
        .map(|d| d.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .map(|p| {
            let r = std::fs::read(&p).map_err(anyhow::Error::from).and_then(|b| Handed::from_json(&serde_json::from_slice(&b)?));
            (p, r)
        })
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

impl Sweeper {
    pub fn new(cfg: Config) -> Self {
        Self { cfg, assets: HashMap::new(), seen: HashMap::new(), last: HashMap::new(), hour: VecDeque::new() }
    }

    fn assets_of(&mut self, evm: &Evm, pool: Address) -> Result<Vec<Asset>> {
        if let Some(a) = self.assets.get(&pool) {
            return Ok(a.clone());
        }
        let n: u64 = view(evm, pool, IP00lViews::assetCountCall {})?.saturating_to();
        let mut v = vec![];
        for id in 1..=n.min(16) as u32 {
            let token = view(evm, pool, IP00lViews::assetTokenCall { assetId: U256::from(id) })?;
            let min = view(evm, pool, IP00lViews::minDepositCall { assetId: U256::from(id) })?;
            v.push(Asset { id, token, min });
        }
        self.assets.insert(pool, v.clone());
        Ok(v)
    }

    /// One pass over the receivers: sweeps what is funded, within the limits.
    pub fn round(&mut self, evm: &Evm, unix_now: u64) -> Result<Round> {
        let mut out = Round::default();
        let chain = evm.chain_id()?;
        while self.hour.front().is_some_and(|t| unix_now.saturating_sub(*t) >= 3600) {
            self.hour.pop_front();
        }
        for (path, h) in receivers(&self.cfg.receivers) {
            let Ok(h) = h else { continue };
            if h.receiver.chain_id != chain {
                continue;
            }
            let seen = *self.seen.entry(h.address).or_insert_with(|| std::fs::metadata(&path).ok().and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(unix_now, |d| d.as_secs()));
            if unix_now.saturating_sub(seen) > self.cfg.watch_secs {
                let _ = std::fs::rename(&path, path.with_extension("idle"));
                out.idle += 1;
                continue;
            }
            out.watched += 1;
            if self.last.get(&h.address).is_some_and(|t| unix_now.saturating_sub(*t) < self.cfg.addr_gap) {
                continue;
            }
            for a in self.assets_of(evm, h.receiver.pool)? {
                if self.hour.len() as u32 >= self.cfg.max_per_hour {
                    return Ok(out);
                }
                let bal = view(evm, a.token, IErc20Balance::balanceOfCall { who: h.address })?;
                if bal.is_zero() || bal < a.min {
                    continue;
                }
                let data = IOneTimeReceiverFactory::sweepCall { r: h.abi(), assetId: a.id, ct: h.ct.clone().into() }.abi_encode();
                if let Err(e) = evm.estimate(h.factory, &data, U256::ZERO) {
                    out.skipped.push((h.address, a.id, format!("would revert: {}", e.to_string().chars().take(120).collect::<String>())));
                    continue;
                }
                match evm.send(h.factory, data, U256::ZERO) {
                    Ok(tx) => {
                        self.hour.push_back(unix_now);
                        self.last.insert(h.address, unix_now);
                        self.seen.insert(h.address, unix_now);
                        out.swept.push((h.address, a.id, tx));
                        // One sweep an address a transaction, and a gap after it (design §6.2).
                        break;
                    }
                    Err(e) => out.skipped.push((h.address, a.id, format!("send failed: {}", e.to_string().chars().take(120).collect::<String>()))),
                }
            }
        }
        Ok(out)
    }
}

/// The `names-sweeper` role.
pub fn run() -> Result<()> {
    let name = crate::env("NAME", "names-sweeper");
    let log = |m: &str| crate::log_line(&name, m);
    crate::Access::current().take(&crate::datalock::data_dir(&name), |m| log(&m))?;
    let signer = crate::signer_from_env("names-sweeper")?;
    let mut evm = Evm::new(crate::env("EVM_RPC", "http://127.0.0.1:8545"), signer)?;
    let chain_id = evm.chain_id()?;
    let budget = crate::budget::Budget::from_env(false)?;
    anyhow::ensure!(
        budget.is_some() || crate::swapdesk::LOCAL_CHAINS.contains(&chain_id),
        "the names sweeper pays gas: set its spend budget (BUDGET_GAS_ETH, BUDGET_TZZEC=0, BUDGET_TAZ=0 and BUDGET_LEDGER) off the local chains"
    );
    evm.budget = budget.map(std::sync::Arc::new);
    let cfg = Config::from_env(crate::datalock::data_dir("names-resolver").join("receivers"))?;
    let interval: u64 = crate::env("INTERVAL", "15").parse().context("INTERVAL")?;
    log(&format!(
        "names sweeper on chain {chain_id}: receivers from {}, at most {} sweeps an hour, one an address every {} s, watched {} days{}",
        cfg.receivers.display(),
        cfg.max_per_hour,
        cfg.addr_gap,
        cfg.watch_secs / 86_400,
        evm.budget.as_ref().map(|b| format!("; budget {}", b.summary())).unwrap_or_default()
    ));
    let mut s = Sweeper::new(cfg);
    loop {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        match s.round(&evm, now) {
            Ok(r) if !r.swept.is_empty() || !r.skipped.is_empty() || r.idle > 0 => {
                log(&format!("{} watched, {} swept, {} skipped, {} idle{}", r.watched, r.swept.len(), r.skipped.len(), r.idle, evm.budget.as_ref().map(|b| format!("; budget {}", b.summary())).unwrap_or_default()))
            }
            Ok(_) => {}
            Err(e) => log(&format!("round failed: {}", e.to_string().chars().take(160).collect::<String>())),
        }
        std::thread::sleep(std::time::Duration::from_secs(interval));
    }
}
