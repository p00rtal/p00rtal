//! Spending ceilings and dry-run, for the house bot (and any worker that sets them).
//!
//! Three resources are metered, cumulatively over the process lifetime **and across restarts**
//! (the ledger is a small JSON file):
//! - `gas`: EVM gas fees paid (gasUsed × effectiveGasPrice). Bonds are not counted: honest
//!   bonds come back, and the hot key's own balance caps how much can be in flight;
//! - `zzec`: test zZEC committed to offers and to the header pool;
//! - `zat`: ZEC paid on Zcash by the LP, fees included.
//!
//! Before an action the caller reserves its worst case; afterwards it settles the actual cost.
//! A reservation that would cross the ceiling is refused, so concurrent roles cannot overshoot.

use anyhow::{Context, Result, anyhow, bail};
use std::path::PathBuf;
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Res {
    Gas,
    Zzec,
    Zat,
}

impl Res {
    fn idx(self) -> usize {
        self as usize
    }
    fn name(self) -> &'static str {
        ["gas", "zzec", "zat"][self.idx()]
    }
    fn unit(self) -> &'static str {
        ["wei", "tzat", "zat"][self.idx()]
    }
}

/// An action that was simulated but not sent (`DRY_RUN=1`).
#[derive(Debug)]
pub struct DryRun(pub String);

impl std::fmt::Display for DryRun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "dry-run: {}", self.0)
    }
}

impl std::error::Error for DryRun {}

pub fn is_dry_run(e: &anyhow::Error) -> Option<&DryRun> {
    e.downcast_ref::<DryRun>()
}

pub fn dry_run_from_env() -> bool {
    matches!(std::env::var("DRY_RUN").as_deref(), Ok("1" | "true" | "yes"))
}

struct State {
    spent: [u128; 3],
    held: [u128; 3],
}

pub struct Budget {
    limit: [Option<u128>; 3],
    ledger: Option<PathBuf>,
    st: Mutex<State>,
}

/// Parses a decimal amount ("0.25") into integer units with `decimals` places.
pub fn parse_units(s: &str, decimals: u32) -> Result<u128> {
    let s = s.trim();
    let (int, frac) = s.split_once('.').unwrap_or((s, ""));
    if int.is_empty() && frac.is_empty() || !int.chars().chain(frac.chars()).all(|c| c.is_ascii_digit()) {
        bail!("not a decimal amount: {s:?}");
    }
    if frac.len() > decimals as usize {
        bail!("{s} has more than {decimals} decimals");
    }
    let scale = 10u128.pow(decimals);
    let i: u128 = if int.is_empty() { 0 } else { int.parse()? };
    let f: u128 = if frac.is_empty() { 0 } else { frac.parse::<u128>()? * 10u128.pow(decimals - frac.len() as u32) };
    i.checked_mul(scale).and_then(|v| v.checked_add(f)).ok_or_else(|| anyhow!("{s} overflows"))
}

impl Budget {
    /// From `BUDGET_GAS_ETH`, `BUDGET_TZZEC`, `BUDGET_TAZ` (decimal amounts) and `BUDGET_LEDGER`
    /// (file path). `None` when no ceiling is set and `required` is false.
    pub fn from_env(required: bool) -> Result<Option<Self>> {
        let get = |k: &str, d: u32| -> Result<Option<u128>> {
            match std::env::var(k) {
                Ok(v) if !v.trim().is_empty() => Ok(Some(parse_units(&v, d).with_context(|| k.to_string())?)),
                _ => Ok(None),
            }
        };
        let limit = [get("BUDGET_GAS_ETH", 18)?, get("BUDGET_TZZEC", 8)?, get("BUDGET_TAZ", 8)?];
        if limit.iter().all(Option::is_none) && !required {
            return Ok(None);
        }
        if required && limit.iter().any(Option::is_none) {
            bail!("set every ceiling: BUDGET_GAS_ETH, BUDGET_TZZEC and BUDGET_TAZ (0 disables that resource)");
        }
        let ledger = std::env::var("BUDGET_LEDGER").ok().map(PathBuf::from);
        if required && ledger.is_none() {
            bail!("set BUDGET_LEDGER so spending survives restarts");
        }
        Self::new(limit, ledger).map(Some)
    }

    pub fn new(limit: [Option<u128>; 3], ledger: Option<PathBuf>) -> Result<Self> {
        let mut spent = [0u128; 3];
        if let Some(p) = &ledger
            && let Ok(text) = std::fs::read_to_string(p)
        {
            let v: serde_json::Value = serde_json::from_str(&text).with_context(|| format!("ledger {}", p.display()))?;
            for r in [Res::Gas, Res::Zzec, Res::Zat] {
                spent[r.idx()] = v[r.name()].as_str().unwrap_or("0").parse().context("ledger value")?;
            }
        }
        Ok(Self { limit, ledger, st: Mutex::new(State { spent, held: [0; 3] }) })
    }

    /// Holds `amount` against the ceiling until `settle`. Fails if it would cross it.
    pub fn reserve(&self, r: Res, amount: u128) -> Result<()> {
        let mut st = self.st.lock().unwrap();
        let i = r.idx();
        if let Some(lim) = self.limit[i] {
            let after = st.spent[i] + st.held[i] + amount;
            if after > lim {
                bail!("budget ceiling: {} would reach {after} of {lim} {}", r.name(), r.unit());
            }
        }
        st.held[i] += amount;
        Ok(())
    }

    /// Releases a reservation of `held` and records `actual` as spent.
    pub fn settle(&self, r: Res, held: u128, actual: u128) {
        let mut st = self.st.lock().unwrap();
        let i = r.idx();
        st.held[i] = st.held[i].saturating_sub(held);
        st.spent[i] += actual;
        if let Some(p) = &self.ledger {
            let v = serde_json::json!({"gas": st.spent[0].to_string(), "zzec": st.spent[1].to_string(), "zat": st.spent[2].to_string()});
            let tmp = p.with_extension("tmp");
            if std::fs::write(&tmp, v.to_string()).and_then(|_| std::fs::rename(&tmp, p)).is_err() {
                eprintln!("budget: could not write the ledger");
            }
        }
    }

    pub fn summary(&self) -> String {
        let st = self.st.lock().unwrap();
        [Res::Gas, Res::Zzec, Res::Zat]
            .iter()
            .map(|r| {
                let lim = self.limit[r.idx()].map_or("unlimited".to_string(), |l| l.to_string());
                format!("{} {}/{lim} {}", r.name(), st.spent[r.idx()], r.unit())
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units() {
        assert_eq!(parse_units("0.25", 18).unwrap(), 250_000_000_000_000_000);
        assert_eq!(parse_units("10", 8).unwrap(), 1_000_000_000);
        assert_eq!(parse_units(".5", 8).unwrap(), 50_000_000);
        assert!(parse_units("1.123456789", 8).is_err());
        assert!(parse_units("-1", 8).is_err());
        assert!(parse_units("", 8).is_err());
    }

    #[test]
    fn ceiling_and_ledger() {
        let dir = std::env::temp_dir().join(format!("p00r-budget-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ledger = dir.join("ledger.json");
        let _ = std::fs::remove_file(&ledger);
        let b = Budget::new([Some(100), Some(0), None], Some(ledger.clone())).unwrap();
        b.reserve(Res::Gas, 60).unwrap();
        assert!(b.reserve(Res::Gas, 50).is_err(), "held amounts count against the ceiling");
        b.settle(Res::Gas, 60, 30);
        b.reserve(Res::Gas, 70).unwrap();
        b.settle(Res::Gas, 70, 70);
        assert!(b.reserve(Res::Gas, 1).is_err());
        assert!(b.reserve(Res::Zzec, 1).is_err(), "a zero ceiling disables the resource");
        b.reserve(Res::Zat, u64::MAX as u128).unwrap();
        // A restart reloads what was spent.
        let b2 = Budget::new([Some(101), None, None], Some(ledger)).unwrap();
        b2.reserve(Res::Gas, 1).unwrap();
        assert!(b2.reserve(Res::Gas, 1).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
