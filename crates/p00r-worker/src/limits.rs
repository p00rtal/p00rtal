// The LP role that uses these runs only in the wallet builds (`zwallet`).
#![cfg_attr(not(feature = "zwallet"), allow(dead_code))]
//! The owner's limits on an LP worker (an internal record §5 H6, v0.2 §4–§6).
//!
//! - **`LP_FUND_CAP`** (zat): the most ZEC the worker keeps. Above it, the excess is swept to
//!   `OWNER_ZEC_ADDRESS` once confirmed (`ZCASH_MIN_CONF`), and the live exposure in fills never
//!   exceeds it. Default: 1 ZEC (funding to need at 2,000 participants) on testnet, off on the
//!   regtest sim. More than 10 ZEC is refused (the founder's ceiling).
//! - **`LP_MIN_FILL`** (zat): no fill below it. Default 0.1 ZEC on testnet, 0 on the regtest sim
//!   (its orders are tiny).
//! - **`LP_MAX_FILL`** (zat): no fill above it, and never above the escrow's `fillCap`. Default
//!   0.5 ZEC on testnet (the SDK's order minFill, so the LP can take a part of a larger order),
//!   0.05 ZEC on the regtest sim.
//! - **The set must be ordered** (DECISIONS 2026-11-30): minimum fill ≤ maximum fill ≤
//!   `LP_MAX_EXPOSURE` ≤ fund cap. The worker refuses to start on any other set
//!   ([`Limits::check`]). One case is not a configuration error: a chain whose `fillCap` is below
//!   the minimum fill (the mainnet canary starts at 0.01 ZEC). The LP then runs, says so once and
//!   fills nothing ([`Limits::effective_max_fill`]).
//! - **The zZEC reserve** (`LP_ZZEC_RESERVE`, tzat), with `LP_BENEFICIARY` set: the hot key keeps
//!   zZEC for its fill bonds and gas top-ups, reserving fills for itself until it holds the
//!   reserve, then for `LP_BENEFICIARY`; zZEC above the reserve is sent there.
//! - **Split roles** (`SPLIT_VERIFY=0x<the partner's address>` on the payer): the payer reserves
//!   nothing and pays only the partner's fills, and only after reading each fill from every EVM
//!   source (`EVM_RPCS`, two at least) and finding the beneficiary is `LP_BENEFICIARY`, the filler
//!   is the partner and the amount within the limits. Without that check a stolen claimant could
//!   reserve fills on its own orders for its own beneficiary and have the payer pay them.
//! - **The drain flag** (`DRAIN_FILE`, default `drain` next to STATE; `p00r-worker drain`): while it
//!   exists the LP reserves nothing new and finishes what is in flight, so a reboot or a lease end
//!   never strands a payment or a claim.

use alloy_primitives::{Address, B256, U256};
use anyhow::{Context, Result, bail, ensure};
use std::path::PathBuf;

pub const ZAT_PER_ZEC: u64 = 100_000_000;
/// Funding to need: the float in use at 2,000 participants (MODEL-bridging-workers-v0.2).
pub const FUND_CAP_DEFAULT: u64 = ZAT_PER_ZEC;
/// The founder's ceiling on what a worker's keys may hold.
pub const FUND_CAP_MAX: u64 = 10 * ZAT_PER_ZEC;
pub const MIN_FILL_DEFAULT: u64 = ZAT_PER_ZEC / 10;
/// The per-fill cap off the sim: 0.5 ZEC, the SDK's order minFill (DECISIONS 2026-11-30).
pub const MAX_FILL_DEFAULT: u64 = ZAT_PER_ZEC / 2;
/// The regtest sim keeps its old per-fill cap (its orders are tiny).
pub const MAX_FILL_SIM_DEFAULT: u64 = ZAT_PER_ZEC / 20;
/// No sweep of less than 0.01 ZEC (the ZIP 317 fee is 15,000 zat or more).
pub const SWEEP_MIN_DEFAULT: u64 = ZAT_PER_ZEC / 100;
/// About a quarter of an L1 worker's gas at the scenario prices ($11.5 of zZEC).
pub const GAS_ZZEC_DEFAULT: u64 = 1_400_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub fund_cap: u64,
    pub min_fill: u64,
    pub sweep_min: u64,
    /// `LP_MAX_FILL` as the owner set it; the chain's `fillCap` may cut it further.
    pub max_fill: u64,
}

impl Limits {
    /// From the environment; `sim` (the regtest network) turns the testnet defaults off. Refuses
    /// a set that is not ordered ([`Limits::check`]).
    pub fn from_env(sim: bool) -> Result<Self> {
        let get = |k: &str| std::env::var(k).ok();
        Self::parse_set(
            get("LP_FUND_CAP").as_deref(),
            get("LP_MIN_FILL").as_deref(),
            get("LP_FUND_SWEEP_MIN").as_deref(),
            get("LP_MAX_FILL").as_deref(),
            get("LP_MAX_EXPOSURE").as_deref(),
            sim,
        )
    }

    /// The fund cap, the minimum fill and the sweep minimum, with the default per-fill cap.
    #[cfg(test)]
    pub fn parse(cap: Option<&str>, min: Option<&str>, sweep: Option<&str>, sim: bool) -> Result<Self> {
        Self::parse_set(cap, min, sweep, None, None, sim)
    }

    pub fn parse_set(cap: Option<&str>, min: Option<&str>, sweep: Option<&str>, max_fill: Option<&str>, exposure: Option<&str>, sim: bool) -> Result<Self> {
        let num = |v: &str, k: &str| v.trim().parse::<u64>().with_context(|| format!("{k} must be a whole number of zat"));
        let fund_cap = match cap {
            Some(v) => {
                let c = num(v, "LP_FUND_CAP")?;
                ensure!(c > 0, "LP_FUND_CAP must be above 0");
                ensure!(c <= FUND_CAP_MAX, "LP_FUND_CAP {c} zat is above the 10 ZEC ceiling ({FUND_CAP_MAX} zat): fund to need instead");
                c
            }
            None if sim => u64::MAX,
            None => FUND_CAP_DEFAULT,
        };
        let min_fill = match min {
            Some(v) => num(v, "LP_MIN_FILL")?,
            None if sim => 0,
            None => MIN_FILL_DEFAULT,
        };
        let sweep_min = match sweep {
            Some(v) => num(v, "LP_FUND_SWEEP_MIN")?,
            None => SWEEP_MIN_DEFAULT,
        };
        let max_fill = match max_fill {
            Some(v) => num(v, "LP_MAX_FILL")?,
            None if sim => MAX_FILL_SIM_DEFAULT,
            None => MAX_FILL_DEFAULT,
        };
        let exposure = exposure.map(|v| v.trim().parse::<u128>().context("LP_MAX_EXPOSURE must be a whole number of zat")).transpose()?;
        let l = Self { fund_cap, min_fill, sweep_min, max_fill };
        l.check(exposure)?;
        Ok(l)
    }

    /// The owner's set must be ordered: minimum fill ≤ maximum fill ≤ exposure ≤ fund cap
    /// (DECISIONS 2026-11-30). `exposure` is `LP_MAX_EXPOSURE` when the owner set it; unset, it
    /// is the fund cap. Any other set fills nothing, or promises more than the box may hold.
    pub fn check(&self, exposure: Option<u128>) -> Result<()> {
        let (min, max, cap) = (self.min_fill, self.max_fill, self.fund_cap);
        ensure!(min <= max, "LP_MAX_FILL {max} zat is below LP_MIN_FILL {min} zat: no fill could pass. Raise LP_MAX_FILL (the default is {MAX_FILL_DEFAULT} zat, 0.5 ZEC) or lower LP_MIN_FILL");
        let expo = exposure.unwrap_or(cap as u128);
        let above = if exposure.is_some() { format!("LP_MAX_EXPOSURE {expo} zat") } else { format!("LP_FUND_CAP {cap} zat") };
        ensure!(max as u128 <= expo, "LP_MAX_FILL {max} zat is above {above}: lower LP_MAX_FILL or raise that limit");
        ensure!(expo <= cap as u128, "LP_MAX_EXPOSURE {expo} zat is above LP_FUND_CAP {cap} zat: the box can't have more in fills than it may hold");
        Ok(())
    }

    /// The per-fill cap in force: the owner's, never above the chain's `fillCap`. The second
    /// value is a line to log once when the chain's cap is below the owner's minimum fill (the
    /// mainnet canary starts at 0.01 ZEC): that is the chain's state, not a configuration error,
    /// so the LP keeps running and fills nothing.
    pub fn effective_max_fill(&self, fill_cap: U256) -> (U256, Option<String>) {
        let max = U256::from(self.max_fill).min(fill_cap);
        let note = (max < U256::from(self.min_fill)).then(|| {
            format!(
                "the chain's fillCap is {fill_cap} zat, below LP_MIN_FILL {} zat: this LP fills nothing until governance raises the cap (restart the worker then). Not a configuration error",
                self.min_fill
            )
        });
        (max, note)
    }

    /// What to sweep to the owner: the confirmed balance above the cap, if it is worth a sweep.
    pub fn excess(&self, confirmed: u64) -> Option<u64> {
        let x = confirmed.checked_sub(self.fund_cap)?;
        (x >= self.sweep_min.max(1)).then_some(x)
    }

    /// The live exposure ceiling: the owner's `LP_MAX_EXPOSURE`, never above the cap.
    pub fn exposure(&self, max_exposure: u128) -> u128 {
        max_exposure.min(self.fund_cap as u128)
    }
}

/// Why a fill amount is outside the owner's limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outside {
    BelowMinFill { min: u64 },
    AboveMaxFill { max: U256 },
}

pub fn fill_within(amount: U256, min_fill: u64, max_fill: U256) -> Result<(), Outside> {
    if amount < U256::from(min_fill) {
        return Err(Outside::BelowMinFill { min: min_fill });
    }
    if amount > max_fill {
        return Err(Outside::AboveMaxFill { max: max_fill });
    }
    Ok(())
}

/// Who a reservation names as beneficiary, given the hot key's zZEC (balance plus credit).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Payee {
    /// No `LP_BENEFICIARY`, or the hot key's zZEC is below the reserve: the proceeds stay here.
    SelfKey,
    Owner(Address),
}

pub fn payee(beneficiary: Option<Address>, zzec: U256, reserve: U256) -> Payee {
    match beneficiary {
        Some(b) if zzec >= reserve => Payee::Owner(b),
        _ => Payee::SelfKey,
    }
}

/// zZEC to send on to the owner: what the hot key holds above the reserve, if at least `min`.
pub fn zzec_excess(balance: U256, reserve: U256, min: U256) -> Option<U256> {
    let x = balance.checked_sub(reserve)?;
    (!x.is_zero() && x >= min).then_some(x)
}

/// What the payer reads of a fill before paying it, from one EVM source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FillRead {
    pub order: B256,
    pub filler: Address,
    pub beneficiary: Address,
    pub amount: U256,
    pub h_pay: u32,
    pub leaf: u16,
    pub status: u8,
    pub claim_status: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pay,
    /// Not now (a source is down or behind): ask again next round.
    Wait(String),
    /// Never pay this fill.
    Refuse(String),
}

pub struct SplitCheck {
    pub filler: Address,
    pub beneficiary: Address,
    pub min_fill: u64,
    pub max_fill: U256,
}

/// SPLIT_VERIFY: pay only a fill every source reports alike, reserved by our partner for the
/// owner's beneficiary, within the limits and before its hPay.
pub fn split_verdict(c: &SplitCheck, reads: &[Result<FillRead, String>], z_tip: u32) -> Verdict {
    if reads.len() < 2 {
        return Verdict::Refuse("SPLIT_VERIFY needs two EVM sources at least (EVM_RPCS)".into());
    }
    let mut ok = vec![];
    for (i, r) in reads.iter().enumerate() {
        match r {
            Ok(f) => ok.push(*f),
            Err(e) => return Verdict::Wait(format!("EVM source {i} did not answer: {e}")),
        }
    }
    let f = ok[0];
    if ok.iter().any(|g| *g != f) {
        return Verdict::Wait("the EVM sources disagree on this fill".into());
    }
    if f.filler != c.filler {
        return Verdict::Refuse(format!("filler {} is not our partner {}", f.filler, c.filler));
    }
    if f.beneficiary != c.beneficiary {
        return Verdict::Refuse(format!("beneficiary {} is not LP_BENEFICIARY {}", f.beneficiary, c.beneficiary));
    }
    if f.status != 1 || f.claim_status != 0 {
        return Verdict::Refuse(format!("not an open reservation (status {}, claim {})", f.status, f.claim_status));
    }
    if let Err(o) = fill_within(f.amount, c.min_fill, c.max_fill) {
        return Verdict::Refuse(format!("amount {} outside the limits: {o:?}", f.amount));
    }
    if z_tip >= f.h_pay {
        return Verdict::Refuse(format!("hPay {} already reached at zcash tip {z_tip}", f.h_pay));
    }
    Verdict::Pay
}

/// The drain flag: `DRAIN_FILE`, else `drain` next to STATE.
pub fn drain_path() -> PathBuf {
    match std::env::var("DRAIN_FILE") {
        Ok(p) => PathBuf::from(p),
        Err(_) => std::path::Path::new(&crate::env("STATE", "sim/state/eth.json")).with_file_name("drain"),
    }
}

pub fn draining() -> bool {
    match std::fs::read_to_string(drain_path()) {
        Ok(body) => flag_holds(&body, boot_id().as_deref()),
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

/// This boot's id (Linux), so a flag raised for a reboot ends with that reboot.
fn boot_id() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok().map(|s| s.trim().to_string())
}

/// A plain flag holds until `--off`; a `boot <id>` flag (`--until-reboot`) only during that boot.
pub fn flag_holds(body: &str, boot: Option<&str>) -> bool {
    match body.trim().strip_prefix("boot ") {
        Some(id) => boot.is_none_or(|b| b == id.trim()),
        None => true,
    }
}

/// `p00r-worker drain [--until-reboot | --off | --status]`: raise or clear the drain flag.
/// `inflight [--wait SECS]` says when the drain is done.
pub fn drain_cli(args: &[String]) -> Result<()> {
    let p = drain_path();
    let raise = |body: String| -> Result<()> {
        if let Some(d) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(&p, body).with_context(|| p.display().to_string())
    };
    match args.first().map(String::as_str) {
        None => {
            raise("drain\n".into())?;
            println!("draining: no new reservations; `p00r-worker inflight` exits 0 once nothing is due");
        }
        Some("--until-reboot") => {
            let id = boot_id().context("--until-reboot needs /proc/sys/kernel/random/boot_id (Linux)")?;
            raise(format!("boot {id}\n"))?;
            println!("draining until the next reboot: `p00r-worker inflight --wait SECS && systemctl reboot`");
        }
        Some("--off") => {
            match std::fs::remove_file(&p) {
                Ok(()) => println!("drain cleared"),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => println!("not draining"),
                Err(e) => return Err(e).with_context(|| p.display().to_string()),
            }
        }
        Some("--status") => println!("{}", if p.exists() { "draining" } else { "not draining" }),
        Some(o) => bail!("usage: drain [--until-reboot | --off | --status] (got {o})"),
    }
    Ok(())
}

/// The payer's heartbeat in split roles (`LP_REPLICA_DIR/payer.json`): the claimant reserves only
/// while it is fresh and its balance covers the fill.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Payer {
    pub at: u64,
    pub balance: u64,
    pub filler: Address,
}

impl Payer {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({"v": 1, "at": self.at, "balance": self.balance, "filler": self.filler.to_string()})
    }

    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        (v["v"].as_u64() == Some(1)).then_some(())?;
        Some(Self { at: v["at"].as_u64()?, balance: v["balance"].as_u64()?, filler: v["filler"].as_str()?.parse().ok()? })
    }

    /// Whether this heartbeat lets `me` reserve `need` zat at `now`.
    pub fn covers(&self, me: Address, need: u64, now: u64, max_age: u64) -> bool {
        self.filler == me && now.saturating_sub(self.at) <= max_age && self.balance >= need
    }
}

/// Writes `body` to `dir/name` atomically, mode 0640 (claim data: openings are private; only the owner and its group, which under --harden is the worker and the key agent).
pub fn write_private(dir: &std::path::Path, name: &str, body: &str) -> Result<PathBuf> {
    std::fs::create_dir_all(dir).with_context(|| dir.display().to_string())?;
    let path = dir.join(name);
    let tmp = dir.join(format!(".{name}.tmp"));
    {
        use std::io::Write;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // Owner and group: under --harden the agent (p00r-keyd) and the worker (p00r) share
            // a group and hand each other these files; nobody else reads them.
            o.mode(0o640);
        }
        let mut f = o.open(&tmp).with_context(|| tmp.display().to_string())?;
        // Again after the open: the units' UMask=0077 would leave it 0600.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o640))?;
        }
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, &path).with_context(|| path.display().to_string())?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_by_network() {
        let t = Limits::parse(None, None, None, false).unwrap();
        assert_eq!((t.fund_cap, t.min_fill, t.sweep_min), (FUND_CAP_DEFAULT, MIN_FILL_DEFAULT, SWEEP_MIN_DEFAULT));
        let s = Limits::parse(None, None, None, true).unwrap();
        assert_eq!((s.fund_cap, s.min_fill), (u64::MAX, 0), "the regtest sim keeps today's behaviour");
    }

    #[test]
    fn the_default_set_is_ordered_and_fills() {
        // DECISIONS 2026-11-30: 0.1 / 0.5 / 1 / 1 ZEC.
        let t = Limits::parse_set(None, None, None, None, None, false).unwrap();
        assert_eq!((t.min_fill, t.max_fill, t.fund_cap), (10_000_000, 50_000_000, 100_000_000));
        let (max, note) = t.effective_max_fill(U256::from(1_000_000_000u64));
        assert_eq!((max, note), (U256::from(50_000_000u64), None));
        assert_eq!(fill_within(U256::from(10_000_000u64), t.min_fill, max), Ok(()), "a 0.1 ZEC fill passes");
        assert_eq!(fill_within(U256::from(50_000_000u64), t.min_fill, max), Ok(()), "a 0.5 ZEC fill passes");
        // The regtest sim keeps its defaults: minimum 0, 0.05 ZEC a fill, no cap.
        let s = Limits::parse_set(None, None, None, None, None, true).unwrap();
        assert_eq!((s.min_fill, s.max_fill, s.fund_cap), (0, 5_000_000, u64::MAX));
        assert!(Limits::parse_set(None, None, None, Some("200000000"), None, true).is_ok(), "the sim's own LP_MAX_FILL");
    }

    #[test]
    fn a_set_out_of_order_is_refused() {
        let set = |cap, min, max, expo| Limits::parse_set(cap, min, None, max, expo, false);
        // What the installer wrote until 2026-11-30, and the worker's old fallback: below the minimum.
        let e = set(None, None, Some("1000000"), None).unwrap_err().to_string();
        assert!(e.contains("LP_MAX_FILL 1000000 zat is below LP_MIN_FILL 10000000"), "{e}");
        assert!(set(None, None, Some("5000000"), None).is_err(), "the old 0.05 ZEC fallback");
        assert!(set(None, Some("10000000"), Some("10000000"), None).is_ok(), "minimum = maximum");
        // Maximum fill above the exposure, or above the fund cap when no exposure is set.
        assert!(set(None, None, Some("50000000"), Some("40000000")).unwrap_err().to_string().contains("LP_MAX_EXPOSURE"));
        assert!(set(Some("30000000"), None, None, None).unwrap_err().to_string().contains("LP_FUND_CAP"), "0.5 a fill on a 0.3 ZEC cap");
        assert!(set(Some("30000000"), None, Some("30000000"), None).is_ok());
        // Exposure above the fund cap.
        let e = set(None, None, None, Some("100000001")).unwrap_err().to_string();
        assert!(e.contains("above LP_FUND_CAP"), "{e}");
        assert!(set(None, None, None, Some("100000000")).is_ok(), "the decided default: exposure = fund cap");
        // The ceiling for a VPS or PC LP: 10 ZEC, with a set in order below it.
        assert!(set(Some("1000000000"), None, Some("500000000"), Some("1000000000")).is_ok(), "0.1 / 5 / 10 / 10");
        assert!(set(Some("1000000001"), None, None, None).is_err());
        assert!(set(None, None, Some("0.5"), None).is_err(), "zat, not ZEC");
    }

    #[test]
    fn a_chain_cap_below_the_minimum_fills_nothing_and_is_no_error() {
        // The mainnet canary: fillCap 0.01 ZEC under the decided 0.1 ZEC minimum.
        let t = Limits::parse_set(None, None, None, None, None, false).unwrap();
        let (max, note) = t.effective_max_fill(U256::from(1_000_000u64));
        assert_eq!(max, U256::from(1_000_000u64), "the chain's cap wins");
        let note = note.expect("said once");
        assert!(note.contains("fillCap") && note.contains("Not a configuration error"), "{note}");
        for amount in [1u64, 1_000_000, 10_000_000, 50_000_000] {
            assert!(fill_within(U256::from(amount), t.min_fill, max).is_err(), "{amount} zat must not fill");
        }
        // At the 0.1 ZEC step only a fill of exactly the minimum passes, and nothing is logged.
        let (max, note) = t.effective_max_fill(U256::from(10_000_000u64));
        assert_eq!(note, None);
        assert_eq!(fill_within(U256::from(10_000_000u64), t.min_fill, max), Ok(()));
    }

    #[test]
    fn the_ceiling_is_refused_above_10_zec() {
        assert!(Limits::parse(Some("1000000000"), None, None, false).is_ok());
        let e = Limits::parse(Some("1000000001"), None, None, true).unwrap_err().to_string();
        assert!(e.contains("10 ZEC"), "{e}");
        assert!(Limits::parse(Some("0"), None, None, false).is_err());
        assert!(Limits::parse(Some("1.5"), None, None, false).is_err());
    }

    #[test]
    fn excess_sweeps_only_above_the_cap_and_the_minimum() {
        let l = Limits { fund_cap: 100_000_000, min_fill: 0, sweep_min: 1_000_000, max_fill: MAX_FILL_DEFAULT };
        assert_eq!(l.excess(100_000_000), None);
        assert_eq!(l.excess(100_999_999), None, "under the sweep minimum");
        assert_eq!(l.excess(150_000_000), Some(50_000_000));
        assert_eq!(l.excess(0), None);
        assert_eq!(Limits { sweep_min: 0, ..l }.excess(100_000_001), Some(1));
        assert_eq!(l.exposure(u128::MAX), 100_000_000);
        assert_eq!(l.exposure(5), 5);
    }

    #[test]
    fn fills_inside_the_limits() {
        let max = U256::from(500_000_000u64);
        assert_eq!(fill_within(U256::from(9_000_000u64), 10_000_000, max), Err(Outside::BelowMinFill { min: 10_000_000 }));
        assert_eq!(fill_within(U256::from(10_000_000u64), 10_000_000, max), Ok(()));
        assert_eq!(fill_within(max, 10_000_000, max), Ok(()));
        assert_eq!(fill_within(max + U256::from(1), 10_000_000, max), Err(Outside::AboveMaxFill { max }));
    }

    #[test]
    fn payee_fills_the_reserve_first() {
        let b = Address::repeat_byte(9);
        let r = U256::from(1000);
        assert_eq!(payee(None, U256::from(5000), r), Payee::SelfKey);
        assert_eq!(payee(Some(b), U256::from(999), r), Payee::SelfKey);
        assert_eq!(payee(Some(b), r, r), Payee::Owner(b));
        assert_eq!(zzec_excess(U256::from(1500), r, U256::from(100)), Some(U256::from(500)));
        assert_eq!(zzec_excess(U256::from(1050), r, U256::from(100)), None);
        assert_eq!(zzec_excess(U256::from(900), r, U256::ZERO), None);
    }

    fn read(filler: Address, beneficiary: Address, amount: u64) -> FillRead {
        FillRead { order: B256::repeat_byte(1), filler, beneficiary, amount: U256::from(amount), h_pay: 500, leaf: 0, status: 1, claim_status: 0 }
    }

    #[test]
    fn split_verify_pays_only_the_partners_fills_for_the_owner() {
        let (vps, owner, thief) = (Address::repeat_byte(1), Address::repeat_byte(2), Address::repeat_byte(3));
        let c = SplitCheck { filler: vps, beneficiary: owner, min_fill: 10_000_000, max_fill: U256::from(500_000_000u64) };
        let good = read(vps, owner, 50_000_000);
        assert_eq!(split_verdict(&c, &[Ok(good), Ok(good)], 400), Verdict::Pay);
        // a stolen claimant reserving for itself: refused, whatever the sources say
        let bad = read(vps, thief, 50_000_000);
        assert!(matches!(split_verdict(&c, &[Ok(bad), Ok(bad)], 400), Verdict::Refuse(_)));
        assert!(matches!(split_verdict(&c, &vec![Ok(read(thief, owner, 50_000_000)); 2], 400), Verdict::Refuse(_)));
        assert!(matches!(split_verdict(&c, &vec![Ok(read(vps, owner, 9_000_000)); 2], 400), Verdict::Refuse(_)));
        assert!(matches!(split_verdict(&c, &vec![Ok(read(vps, owner, 600_000_000)); 2], 400), Verdict::Refuse(_)));
        assert!(matches!(split_verdict(&c, &[Ok(good), Ok(good)], 500), Verdict::Refuse(_)), "hPay reached");
        // one source lying or down: wait, never pay on one source's word
        assert!(matches!(split_verdict(&c, &[Ok(good), Ok(bad)], 400), Verdict::Wait(_)));
        assert!(matches!(split_verdict(&c, &[Ok(good), Err("timeout".into())], 400), Verdict::Wait(_)));
        assert!(matches!(split_verdict(&c, &[Ok(good)], 400), Verdict::Refuse(_)), "one source is not enough");
        let claimed = FillRead { claim_status: 1, ..good };
        assert!(matches!(split_verdict(&c, &vec![Ok(claimed); 2], 400), Verdict::Refuse(_)));
    }

    #[test]
    fn a_reboot_drain_ends_with_the_boot() {
        assert!(flag_holds("drain\n", Some("a")));
        assert!(flag_holds("", None));
        assert!(flag_holds("boot a\n", Some("a")));
        assert!(!flag_holds("boot a\n", Some("b")), "rebooted: reserve again");
        assert!(flag_holds("boot a", None), "no boot id to compare: stay drained");
    }

    #[test]
    fn payer_heartbeat() {
        let me = Address::repeat_byte(1);
        let p = Payer { at: 1000, balance: 60_000_000, filler: me };
        assert_eq!(Payer::from_json(&p.to_json()), Some(p));
        assert!(p.covers(me, 60_000_000, 1180, 180));
        assert!(!p.covers(me, 60_000_000, 1181, 180), "stale");
        assert!(!p.covers(me, 60_000_001, 1000, 180), "short");
        assert!(!p.covers(Address::repeat_byte(2), 1, 1000, 180), "another claimant's payer");
        assert_eq!(Payer::from_json(&serde_json::json!({"v": 2, "at": 1, "balance": 1, "filler": me.to_string()})), None);
    }

    #[test]
    fn private_files_are_0640() {
        let d = std::env::temp_dir().join(format!("p00r-limits-test-{}", std::process::id()));
        let p = write_private(&d, "x.json", "{}").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "{}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o640);
        }
        std::fs::remove_dir_all(&d).unwrap();
    }
}
