//! `house`: the founder's testnet market maker. One process runs several of the ordinary roles
//! (default `user,lp,poster,watcher`), each on its own thread with **its own hot key** (one
//! key per role, so nonces never collide), against one configured deployment, under **one
//! shared budget ceiling**:
//! - `user`: opens offers at a configured rate and size (trades; zZEC → ZEC bridges);
//! - `lp`: fills them on Zcash (Lane T), claims and settles (ZEC liquidity);
//! - `poster` / `watcher`: keep the light client moving and honest (farming).
//!
//! It is exactly the code a public worker runs, configured by env; nothing here is privileged
//! on-chain.
//!
//! Config (env):
//! - HOUSE_ROLES: comma-separated roles (default `user,lp,poster,watcher`);
//! - keys: `KEYSTORE_<ROLE>` (e.g. KEYSTORE_LP), else `<HOUSE_KEYSTORE_DIR>/<role>`;
//!   KEYSTORE_PASSWORD_FILE. All paths, normally under the gitignored `secrets/`; the
//!   contents are never printed, only the derived addresses;
//! - ZCASH_NETWORK=testnet, ZCASH_KEY_FILE, ZCASH_WALLET_RPC for the lp (and the user's
//!   receivers, so house TAZ round-trips between the house user and the house LP);
//! - BUDGET_GAS_ETH, BUDGET_TZZEC, BUDGET_TAZ, BUDGET_LEDGER: required ceilings;
//! - rates and sizes: ORDER_PERIOD / ORDER_EVERY, ORDER_ZAT, ORDER_MIN_FILL, ORDER_TTL,
//!   POOL_FUND_ZAT, LP_MAX_FILL, LP_PERIOD, INTERVAL, MIN_STEP, MAX_FEE_GWEI;
//! - HOUSE_LOAD: the label of the load driving the rates (infra/rehearsal/houseload.py); every
//!   house log line reads `[house-ROLE simulated load=LABEL]` and every journal event carries
//!   `simulated`, `house` and `load` (the house's activity is always its own series);
//! - DRY_RUN=1: every EVM send is simulated (eth_estimateGas) and every Zcash payment is built
//!   and signed, but nothing is broadcast.

use crate::budget::{self, Budget};
use crate::evmkey::{self, HotKey};
use crate::rpc::Signer;
use crate::{Ctx, env, log_line, run_role, short};
use anyhow::{Context, Result, bail, ensure};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const ROLES: [&str; 4] = ["user", "lp", "poster", "watcher"];
/// Chains the house refuses outright: it is a testnet tool (the pool relayer too).
pub(crate) const MAINNETS: [u64; 8] = [1, 10, 56, 100, 137, 8453, 42161, 43114];

fn keystore_path(role: &str) -> Result<PathBuf> {
    if let Ok(p) = std::env::var(format!("KEYSTORE_{}", role.to_uppercase())) {
        return Ok(p.into());
    }
    let dir = std::env::var("HOUSE_KEYSTORE_DIR").with_context(|| format!("set KEYSTORE_{} or HOUSE_KEYSTORE_DIR", role.to_uppercase()))?;
    Ok(PathBuf::from(dir).join(role))
}

/// HOUSE_LOAD (infra/rehearsal/houseload.py writes it): the label of the load that sets the
/// house's rates, carried on every log line and journal event; letters, digits and `.-_/:`.
fn load_label(v: &str) -> Result<String> {
    let v = v.trim();
    ensure!(v.len() <= 48 && v.chars().all(|c| c.is_ascii_alphanumeric() || ".-_/:".contains(c)), "HOUSE_LOAD: at most 48 letters, digits or .-_/: ({v:?})");
    Ok(v.to_string())
}

pub fn run() -> Result<()> {
    let roles: Vec<String> = env("HOUSE_ROLES", &ROLES.join(",")).split(',').map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect();
    ensure!(!roles.is_empty(), "HOUSE_ROLES is empty");
    for r in &roles {
        ensure!(ROLES.contains(&r.as_str()), "house role {r} is not one of {}", ROLES.join(", "));
    }
    let dry_run = budget::dry_run_from_env();
    let load = load_label(&env("HOUSE_LOAD", ""))?;
    let budget = Arc::new(Budget::from_env(true)?.expect("required"));
    let pw = evmkey::password_path()?;

    // Decrypt every key up front: fail fast, and refuse two roles sharing one key.
    let mut keys = vec![];
    for r in &roles {
        let path = keystore_path(r)?;
        let k = HotKey::load(&path, &pw).with_context(|| format!("house {r} key"))?;
        if let Some((other, _)) = keys.iter().find(|(_, o): &&(String, HotKey)| o.address == k.address) {
            bail!("house roles {other} and {r} use the same key; give each role its own (nonces would collide)");
        }
        keys.push((r.clone(), k));
    }

    let mut handles = vec![];
    for (role, key) in keys {
        let name = format!("house-{role}");
        let mut ctx = Ctx::load_as(name.clone(), Signer::Key(key), Some(budget.clone()), dry_run)?;
        // The house's traffic is simulated activity, always labelled so (and by its load).
        ctx.sim = Some(load.clone());
        let chain = ctx.evm.chain_id()?;
        ensure!(!MAINNETS.contains(&chain), "house refuses to run on mainnet chain {chain}");
        ctx.check_worker_gate(&role)?; // roadmap B19: a key off the demo's gate stops the house here
        ctx.log(format!("role={role} account={} chain={chain}{} budget: {}", ctx.evm.from, if dry_run { " DRY-RUN" } else { "" }, budget.summary()));
        let h = std::thread::Builder::new().name(name.clone()).spawn(move || {
            loop {
                if let Err(e) = run_role(&role, &ctx) {
                    ctx.log(format!("error, retrying in 15s: {}", short(&e.to_string())));
                }
                std::thread::sleep(Duration::from_secs(15));
            }
        })?;
        handles.push((name, h));
    }
    // Every role loops forever; if a thread dies (a panic), the process exits and the
    // supervisor (systemd / compose) restarts it.
    loop {
        std::thread::sleep(Duration::from_secs(5));
        if let Some((name, _)) = handles.iter().find(|(_, h)| h.is_finished()) {
            log_line("house", &format!("{name} stopped; exiting so the supervisor restarts the house"));
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_labels_are_plain() {
        assert_eq!(load_label("").unwrap(), "");
        assert_eq!(load_label(" breakeven-12613/d ").unwrap(), "breakeven-12613/d");
        assert!(load_label("a b").is_err());
        assert!(load_label("x]y").is_err(), "no bracket: the log name stays parseable");
        assert!(load_label(&"x".repeat(49)).is_err());
    }
}
