// The LP side (the payer, the worker's use of the agent) is in the wallet builds (`zwallet`).
#![cfg_attr(not(feature = "zwallet"), allow(dead_code))]
//! `p00r-worker keyd`: the key agent (an internal record §4, §10 H15;
//! the messages in an internal record).
//!
//! **What it holds**, in this process's memory only:
//! - **the float key** (slot `float`): the account keys the client sends under (a′)
//!   (`p00r-acct-v1`, RAM only), or under (b) the 256-bit unlock secret of the encrypted key file
//!   (`zsecret-v1`). It is leased;
//! - **the claim key's password** (slot `claim`, kind `keystore-password`), only when the owner
//!   picks E2 (the client sends it). By default (E3, the founder's decision) the claim key restarts unattended
//!   from a systemd credential (TPM on a PC, on the disk on a VPS) and is never held here.
//!
//! **The defaults are the founder's decision** (DECISIONS 2026-11-26, "The worker key defaults").
//! Each stays a setting, and a switch is one line in the agent's environment file:
//!
//! | Setting | Default (decided) | Other values |
//! |---|---|---|
//! | `KEYD_LEASE_MODE` (R3) | `auto`: the client renews a 24 h lease (`LEASE_DEFAULT`) by itself while online; an owner approval (PIN or biometric) at least every `KEYD_REAPPROVE_SECS` (30 days) | `manual`: every key and renewal is an owner action |
//! | `KEYD_LEASE_MIN` / `KEYD_LEASE_MAX` (R3) | 2 h / 30 d | any range inside 60 s–30 d |
//! | `KEYD_REBOOT_RULE` (R4) | `announced`: after an announced, drained reboot the client may re-send the key by itself, once, within `KEYD_REUNLOCK_SECS` (30 min) | `owner`: every reboot waits for the owner |
//! | `KEYD_TRIP_WIPES` (R5) | `float`: a trip wipes the float key only | `all`: the claim slot too |
//! | `KEYD_VERIFY` (SPLIT_VERIFY in the agent) | `1`: the agent pays itself, only fills that match an on-chain reservation within the limits (the split payer of src/limits.rs, run inside this process), and never hands the float key out; the worker runs as `SPLIT_CLAIMANT=1` | `0`: the worker gets the key (`get`) and signs |
//!
//! The claim key's storage (R2: `CLAIM_KEY_STORAGE=tpm|host|client`) is chosen by the installer
//! (`scripts/vps/install.sh --harden`); `client` is E2 and uses the `claim` slot here.
//!
//! **What it signs for** (`KEYD_PINS`, with `KEYD_VERIFY=1`). The payer inside the agent reads
//! the escrow from the deployment file (STATE), which sits in the worker's state directory: the
//! worker's user owns that directory and can replace the file with one that names its own
//! contract on the same chain. So the agent takes the deployment it may pay for from its own
//! environment, which the installer writes to a root-owned file the worker's user can't change
//! (`/etc/p00r/keyd.pins.env`): `KEYD_PINS=<chain id>:<escrow>:<light client>:<zZEC token>`,
//! comma-separated for more than one deployment. A deployment file that names anything else, or
//! an RPC that serves another chain, stops the payer before it signs: it retries every 30 s and
//! says why. Without `KEYD_PINS` the agent refuses to start, except on the regtest sim.
//!
//! **Approvals.** Until the `pair` module carries `A_P` signatures, the agent takes the client's
//! word: a `put` says either `owner: true` with an approval no older than 10 minutes, or `auto:
//! true` (the R4 re-unlock). The checks catch a client that breaks the rules by mistake, not one
//! that lies.
//!
//! **Protocol.** One JSON request per line on a Unix socket (`KEYD_SOCKET`, mode 0600 unless
//! `KEYD_SOCKET_MODE`). Requests: `put {kind, hex, lease_secs, approved_at, owner | auto}`,
//! `renew {lease_secs, approved_at?, owner?}`, `revoke {slot?}`, `trip {reason}`, `status`,
//! `get {slot}`. Replies: `{ok: true, …}` or `{ok: false, error}`. Secrets are never logged.
//!
//! **Memory.** With an unlimited `RLIMIT_MEMLOCK` (the `--harden` unit sets
//! `LimitMEMLOCK=infinity`), `mlockall` locks every current and future page; `PR_SET_DUMPABLE 0`
//! always. With `KEYD_REQUIRE_MLOCK=1` a failure is fatal. Secrets sit in `Zeroizing` buffers,
//! wiped on lease end, revoke, trip and exit.

use alloy_primitives::Address;
use anyhow::{Context, Result, bail, ensure};
use k256::elliptic_curve::zeroize::Zeroizing;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The lease a client gets when it names none: 24 h (the founder's default, 2026-11-26).
pub const LEASE_DEFAULT: u64 = 86_400;
/// The longest lease the agent accepts at all (30 days).
pub const LEASE_CEILING: u64 = 30 * 86_400;
/// The drain lead before a lease ends (D_Z = 1.0 h, workersec.py).
pub const DRAIN_LEAD_DEFAULT: u64 = 3_600;
/// An owner action is fresh for this long.
const OWNER_FRESH: u64 = 600;
/// No request line above this.
const MAX_LINE: u64 = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseMode {
    Auto,
    Manual,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RebootRule {
    Announced,
    Owner,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TripWipes {
    Float,
    All,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub mode: LeaseMode,
    pub lease_min: u64,
    pub lease_max: u64,
    pub reapprove: u64,
    pub reboot_rule: RebootRule,
    pub reunlock_window: u64,
    pub trip_wipes: TripWipes,
    pub verify: bool,
}

impl Default for Policy {
    /// The founder's defaults (DECISIONS 2026-11-26; an internal record §8).
    fn default() -> Self {
        Self {
            mode: LeaseMode::Auto,
            lease_min: 2 * 3600,
            lease_max: LEASE_CEILING,
            reapprove: 30 * 86_400,
            reboot_rule: RebootRule::Announced,
            reunlock_window: 1800,
            trip_wipes: TripWipes::Float,
            verify: true,
        }
    }
}

impl Policy {
    pub fn from_env() -> Result<Self> {
        Self::parse(|k| std::env::var(k).ok())
    }

    pub fn parse(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let d = Self::default();
        let num = |k: &str, def: u64| -> Result<u64> { get(k).map(|v| v.trim().parse::<u64>().with_context(|| format!("{k}: whole seconds"))).transpose().map(|v| v.unwrap_or(def)) };
        let p = Self {
            mode: match get("KEYD_LEASE_MODE").as_deref() {
                None | Some("auto") => LeaseMode::Auto,
                Some("manual") => LeaseMode::Manual,
                Some(o) => bail!("KEYD_LEASE_MODE={o}: auto or manual"),
            },
            lease_min: num("KEYD_LEASE_MIN", d.lease_min)?,
            lease_max: num("KEYD_LEASE_MAX", d.lease_max)?,
            reapprove: num("KEYD_REAPPROVE_SECS", d.reapprove)?,
            reboot_rule: match get("KEYD_REBOOT_RULE").as_deref() {
                None | Some("announced") => RebootRule::Announced,
                Some("owner") => RebootRule::Owner,
                Some(o) => bail!("KEYD_REBOOT_RULE={o}: announced or owner"),
            },
            reunlock_window: num("KEYD_REUNLOCK_SECS", d.reunlock_window)?,
            trip_wipes: match get("KEYD_TRIP_WIPES").as_deref() {
                None | Some("float") => TripWipes::Float,
                Some("all") => TripWipes::All,
                Some(o) => bail!("KEYD_TRIP_WIPES={o}: float or all"),
            },
            verify: match get("KEYD_VERIFY").as_deref() {
                None | Some("1") => true,
                Some("0") => false,
                Some(o) => bail!("KEYD_VERIFY={o}: 1 or 0"),
            },
        };
        ensure!(60 <= p.lease_min && p.lease_min <= p.lease_max && p.lease_max <= LEASE_CEILING, "KEYD_LEASE_MIN..KEYD_LEASE_MAX must sit inside 60 s..30 days");
        Ok(p)
    }
}

// ------------------------------------------------------------------------- pins (KEYD_PINS)

/// One deployment the agent may pay for: the chain and its three contracts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pin {
    pub chain: u64,
    pub escrow: Address,
    pub light_client: Address,
    pub zzec: Address,
}

/// `KEYD_PINS`: `<chain id>:<escrow>:<light client>:<zZEC token>`, comma-separated.
pub fn parse_pins(s: &str) -> Result<Vec<Pin>> {
    let shape = "KEYD_PINS: each entry is <chain id>:<escrow>:<light client>:<zZEC token>";
    let mut out = vec![];
    for entry in s.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let p: Vec<&str> = entry.split(':').map(str::trim).collect();
        ensure!(p.len() == 4, "{shape}");
        let addr = |v: &str| -> Result<Address> {
            let a: Address = v.parse().ok().context(shape)?;
            ensure!(a != Address::ZERO, "KEYD_PINS: the zero address is not a contract");
            Ok(a)
        };
        out.push(Pin { chain: p[0].parse().ok().context(shape)?, escrow: addr(p[1])?, light_client: addr(p[2])?, zzec: addr(p[3])? });
    }
    ensure!(!out.is_empty(), "KEYD_PINS is empty: it names the deployment the agent may pay for");
    Ok(out)
}

/// The agent's pins. Unset is allowed on the regtest sim only (`sim`), where it returns None
/// and the deployment file is trusted as before.
pub fn pins_from_env(sim: bool) -> Result<Option<Vec<Pin>>> {
    match std::env::var("KEYD_PINS") {
        Ok(v) => parse_pins(&v).map(Some),
        Err(_) if sim => Ok(None),
        Err(_) => bail!("KEYD_VERIFY=1 needs KEYD_PINS (the chain id, escrow, light client and zZEC token the agent may pay for, from a root-owned file): re-run install.sh --harden-only, which writes it"),
    }
}

/// The pin a deployment matches. `chain` is None when it is not known yet (a deployment file
/// may leave its chain id out; the RPC's is checked once it is loaded). Refuses every
/// deployment that is not pinned whole: one other address is another deployment.
pub fn pinned(pins: &[Pin], chain: Option<u64>, escrow: Address, light_client: Address, zzec: Address) -> Result<Pin> {
    pins.iter().copied().find(|p| chain.is_none_or(|c| c == p.chain) && p.escrow == escrow && p.light_client == light_client && p.zzec == zzec).with_context(|| {
        format!(
            "REFUSED: the deployment (chain {}, escrow {escrow}, light client {light_client}, zZEC {zzec}) is not the one this agent is pinned to (KEYD_PINS, root-owned). The agent signs for nothing else: if the deployment file was not changed by you, treat the worker's user as compromised",
            chain.map(|c| c.to_string()).unwrap_or_else(|| "not stated".into())
        )
    })
}

/// [`pinned`] for a deployment file's JSON, before anything is loaded from it.
pub fn check_state(pins: &[Pin], state: &Value) -> Result<Pin> {
    let addr = |k: &str| -> Result<Address> { state[k].as_str().with_context(|| format!("the deployment file has no {k}"))?.parse().ok().with_context(|| format!("the deployment file's {k} is not an address")) };
    pinned(pins, state["chainId"].as_u64(), addr("escrow")?, addr("lightClient")?, addr("zzec")?)
}

/// [`check_state`] for the file at `path` (STATE).
pub fn check_state_file(pins: &[Pin], path: &Path) -> Result<Pin> {
    let body = std::fs::read_to_string(path).with_context(|| path.display().to_string())?;
    check_state(pins, &serde_json::from_str(&body).with_context(|| format!("{}: not JSON", path.display()))?)
}

/// Which slot a kind of secret goes to.
pub fn slot_of(kind: &str) -> Option<&'static str> {
    match kind {
        "p00r-acct-v1" | "zsecret-v1" => Some("float"),
        "keystore-password" => Some("claim"),
        _ => None,
    }
}

pub fn socket_path() -> PathBuf {
    match std::env::var("KEYD_SOCKET") {
        Ok(p) => PathBuf::from(p),
        Err(_) => Path::new(&crate::env("STATE", "sim/state/eth.json")).with_file_name("keyd.sock"),
    }
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub struct Held {
    pub kind: String,
    pub secret: Zeroizing<Vec<u8>>,
    /// The float key's lease end; None for the claim slot (R2: not leased).
    pub lease_until: Option<u64>,
    pub approved_at: u64,
}

/// What the agent knows about the boot it started in (R4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Boot {
    pub announced: bool,
    pub drained: bool,
    pub started: u64,
}

pub struct Agent {
    pub policy: Policy,
    pub float: Option<Held>,
    pub claim: Option<Held>,
    pub tripped: Option<String>,
    pub boot: Boot,
    /// The R4 re-unlock happens once per boot.
    pub reunlocked: bool,
}

impl Agent {
    pub fn new(policy: Policy, boot: Boot) -> Self {
        Self { policy, float: None, claim: None, tripped: None, boot, reunlocked: false }
    }

    /// Wipes the float key once its lease has ended; true if it did.
    pub fn expire(&mut self, now: u64) -> bool {
        if self.float.as_ref().is_some_and(|h| h.lease_until.is_some_and(|t| now >= t)) {
            self.float = None; // Zeroizing wipes the bytes
            return true;
        }
        false
    }

    /// Whether the client may re-send the keys by itself now (R4).
    pub fn auto_unlock(&self, now: u64) -> bool {
        self.policy.reboot_rule == RebootRule::Announced
            && self.boot.announced
            && self.boot.drained
            && !self.reunlocked
            && self.tripped.is_none()
            && now.saturating_sub(self.boot.started) <= self.policy.reunlock_window
    }

    pub fn handle(&mut self, req: &Value, now: u64) -> Value {
        match self.apply(req, now) {
            Ok(v) => v,
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        }
    }

    fn lease(&self, req: &Value) -> Result<u64> {
        let s = match &req["lease_secs"] {
            Value::Null => LEASE_DEFAULT,
            v => v.as_u64().context("lease_secs: whole seconds")?,
        };
        let (lo, hi) = (self.policy.lease_min, self.policy.lease_max);
        ensure!((lo..=hi).contains(&s), "lease_secs must be {lo} to {hi} (KEYD_LEASE_MIN..KEYD_LEASE_MAX)");
        Ok(s)
    }

    /// An owner action: `owner: true` with an approval at most 10 minutes old.
    fn owner_fresh(req: &Value, now: u64) -> Option<u64> {
        let at = req["approved_at"].as_u64()?;
        (req["owner"] == true && at <= now + 60 && now.saturating_sub(at) <= OWNER_FRESH).then_some(at)
    }

    fn apply(&mut self, req: &Value, now: u64) -> Result<Value> {
        self.expire(now);
        match req["op"].as_str().unwrap_or("") {
            "put" => {
                let kind = req["kind"].as_str().context("kind")?;
                let slot = slot_of(kind).with_context(|| format!("kind {kind:?}: p00r-acct-v1, zsecret-v1 or keystore-password"))?;
                if slot == "float"
                    && let Some(why) = &self.tripped
                {
                    bail!("tripped ({why}): no new float key until the agent restarts; the client moves to a new account");
                }
                let approved_at = match Self::owner_fresh(req, now) {
                    Some(at) => at,
                    None if req["auto"] == true => {
                        ensure!(self.auto_unlock(now), "no automatic re-unlock now (KEYD_REBOOT_RULE, an unannounced or undrained reboot, or the window passed): the owner approves");
                        let at = req["approved_at"].as_u64().context("approved_at: the owner's last approval")?;
                        let age = match self.policy.mode {
                            LeaseMode::Auto => self.policy.reapprove,
                            LeaseMode::Manual => self.policy.lease_max,
                        };
                        ensure!(now.saturating_sub(at) <= age, "the owner's last approval is too old: the owner approves");
                        at
                    }
                    None => bail!("an owner action (`owner: true`, approved within 10 minutes) or the R4 re-unlock (`auto: true`)"),
                };
                let hex = Zeroizing::new(req["hex"].as_str().context("hex")?.to_string());
                let secret = Zeroizing::new(alloy_primitives::hex::decode(hex.as_str()).map_err(|_| anyhow::anyhow!("hex: not hex"))?);
                ensure!(kind != "zsecret-v1" || secret.len() == 32, "a zsecret-v1 unlock secret is 32 bytes");
                ensure!(!secret.is_empty() && secret.len() <= 4096, "secret length out of range");
                if req["auto"] == true {
                    self.reunlocked = true;
                }
                if slot == "float" {
                    let until = now + self.lease(req)?;
                    self.float = Some(Held { kind: kind.into(), secret, lease_until: Some(until), approved_at });
                    Ok(json!({"ok": true, "slot": slot, "lease_until": until}))
                } else {
                    self.claim = Some(Held { kind: kind.into(), secret, lease_until: None, approved_at });
                    Ok(json!({"ok": true, "slot": slot}))
                }
            }
            "renew" => {
                let secs = self.lease(req)?;
                let fresh = Self::owner_fresh(req, now);
                let (mode, reapprove) = (self.policy.mode, self.policy.reapprove);
                let h = self.float.as_mut().context("locked: nothing to renew (the client sends the key again)")?;
                match (mode, fresh) {
                    (_, Some(at)) => h.approved_at = at,
                    (LeaseMode::Manual, None) => bail!("KEYD_LEASE_MODE=manual: every renewal is an owner action"),
                    (LeaseMode::Auto, None) => ensure!(now.saturating_sub(h.approved_at) <= reapprove, "the owner's approval is older than KEYD_REAPPROVE_SECS: the owner approves this renewal"),
                }
                let until = now + secs;
                h.lease_until = Some(until);
                Ok(json!({"ok": true, "lease_until": until}))
            }
            "revoke" => {
                let slot = req["slot"].as_str().unwrap_or("all");
                ensure!(matches!(slot, "float" | "claim" | "all"), "slot: float, claim or all");
                let mut wiped = vec![];
                if slot != "claim" && self.float.take().is_some() {
                    wiped.push("float");
                }
                if slot != "float" && self.claim.take().is_some() {
                    wiped.push("claim");
                }
                Ok(json!({"ok": true, "wiped": wiped}))
            }
            "trip" => {
                let why = req["reason"].as_str().unwrap_or("tripwire").chars().take(200).collect::<String>();
                let mut wiped = vec![];
                if self.float.take().is_some() {
                    wiped.push("float");
                }
                if self.policy.trip_wipes == TripWipes::All && self.claim.take().is_some() {
                    wiped.push("claim");
                }
                self.tripped = Some(why);
                Ok(json!({"ok": true, "wiped": wiped}))
            }
            "status" => Ok(json!({
                "ok": true,
                "held": self.float.is_some(),
                "kind": self.float.as_ref().map(|h| h.kind.clone()),
                "lease_until": self.float.as_ref().and_then(|h| h.lease_until),
                "approved_at": self.float.as_ref().map(|h| h.approved_at),
                "claim_held": self.claim.is_some(),
                "tripped": self.tripped,
                "mode": format!("{:?}", self.policy.mode).to_lowercase(),
                "verify": self.policy.verify,
                "boot": {"announced": self.boot.announced, "drained": self.boot.drained},
                "auto_unlock": self.auto_unlock(now),
                "now": now,
            })),
            "get" => {
                let slot = req["slot"].as_str().unwrap_or("float");
                let h = match slot {
                    "float" => {
                        ensure!(!self.policy.verify, "KEYD_VERIFY=1: the agent pays itself and never hands out the float key (run the LP as SPLIT_CLAIMANT=1)");
                        self.float.as_ref()
                    }
                    "claim" => self.claim.as_ref(),
                    o => bail!("slot {o:?}: float or claim"),
                };
                let h = h.context("locked: no key in that slot (lease ended, revoked, tripped, or not sent since the agent started)")?;
                Ok(json!({"ok": true, "kind": h.kind, "hex": alloy_primitives::hex::encode(h.secret.as_slice()), "lease_until": h.lease_until}))
            }
            o => bail!("unknown op {o:?}"),
        }
    }

    /// The float key for the in-process payer (KEYD_VERIFY=1): (kind, bytes, lease end).
    pub fn float_for_payer(&mut self, now: u64) -> Option<(String, Zeroizing<Vec<u8>>, u64)> {
        self.expire(now);
        self.float.as_ref().map(|h| (h.kind.clone(), h.secret.clone(), h.lease_until.unwrap_or(0)))
    }

    pub fn status(&self) -> Status {
        Status { held: self.float.is_some(), lease_until: self.float.as_ref().and_then(|h| h.lease_until).unwrap_or(0), tripped: self.tripped.is_some() }
    }
}

// ------------------------------------------------------------------------- reboots (R4)

pub fn reboot_notice_path() -> PathBuf {
    match std::env::var("KEYD_REBOOT_NOTICE") {
        Ok(p) => PathBuf::from(p),
        Err(_) => Path::new(&crate::env("STATE", "sim/state/eth.json")).with_file_name("reboot-notice.json"),
    }
}

fn boot_id() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok().map(|s| s.trim().to_string())
}

/// `p00r-worker reboot-notice`: the drained-reboot gate writes this right before it reboots.
pub fn write_reboot_notice() -> Result<()> {
    let id = boot_id().context("needs /proc/sys/kernel/random/boot_id (Linux)")?;
    let p = reboot_notice_path();
    let body = json!({"v": 1, "boot_id": id, "at": unix_now(), "drained": true}).to_string();
    let dir = p.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    crate::limits::write_private(dir, p.file_name().and_then(|n| n.to_str()).context("KEYD_REBOOT_NOTICE")?, &body)?;
    println!("reboot announced (boot {id}, drained)");
    Ok(())
}

/// The boot this agent runs in: announced when the notice names an earlier boot and was
/// written within the hour before `now`.
pub fn boot_from(notice: Option<&Value>, current: Option<&str>, now: u64) -> Boot {
    let announced = notice.is_some_and(|n| {
        n["v"] == 1 && n["boot_id"].as_str().is_some_and(|b| Some(b) != current) && n["at"].as_u64().is_some_and(|t| t <= now && now - t <= 3600)
    });
    Boot { announced, drained: announced && notice.is_some_and(|n| n["drained"] == true), started: now }
}

// ------------------------------------------------------------------------- the process

/// mlockall when the limit allows all of it, and never dumpable. Returns what was not done.
fn lock_memory() -> Vec<String> {
    let mut failed = vec![];
    // SAFETY: plain syscalls with constant or local arguments.
    unsafe {
        let mut lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        let unlimited = libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut lim) == 0 && lim.rlim_cur == libc::RLIM_INFINITY;
        if !unlimited {
            failed.push("RLIMIT_MEMLOCK is not unlimited (set LimitMEMLOCK=infinity): pages not locked".into());
        } else if libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) != 0 {
            failed.push(format!("mlockall: {}", std::io::Error::last_os_error()));
        }
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            failed.push(format!("PR_SET_DUMPABLE: {}", std::io::Error::last_os_error()));
        }
    }
    failed
}

/// `p00r-worker keyd`: serve until killed.
pub fn run() -> Result<()> {
    let policy = Policy::from_env()?;
    let failed = lock_memory();
    if !failed.is_empty() {
        let msg = failed.join("; ");
        ensure!(crate::env("KEYD_REQUIRE_MLOCK", "0") != "1", "KEYD_REQUIRE_MLOCK=1 and memory could not be locked: {msg}");
        eprintln!("keyd: WARNING {msg}: the secret could reach swap");
    }
    if policy.verify {
        ensure!(std::env::var("SPLIT_VERIFY").is_ok(), "KEYD_VERIFY=1 (the default): the agent pays only its claimant's verified fills; set SPLIT_VERIFY to the claimant's 0x address (the worker's hot key), or KEYD_VERIFY=0 to hand the key to the worker");
        #[cfg(not(feature = "zwallet"))]
        bail!("KEYD_VERIFY=1 needs the wallet build (the payer runs inside the agent); set KEYD_VERIFY=0");
        // The payer's two refusals that need no chain, before the agent takes a key: the
        // deployment it may pay for, and the owner's limits (an ordered set, src/limits.rs).
        #[cfg(feature = "zwallet")]
        {
            let sim = crate::zwallet::Net::from_env()? == crate::zwallet::Net::Regtest;
            pins_from_env(sim)?;
            crate::limits::Limits::from_env(sim).context("the key agent's payer refuses these limits")?;
        }
    }
    let path = socket_path();
    if path.exists() {
        ensure!(UnixStream::connect(&path).is_err(), "another key agent is listening on {}", path.display());
        std::fs::remove_file(&path)?;
    }
    if let Some(d) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(d)?;
    }
    let mode = u32::from_str_radix(&crate::env("KEYD_SOCKET_MODE", "600"), 8).context("KEYD_SOCKET_MODE: octal")?;
    let listener = UnixListener::bind(&path).with_context(|| path.display().to_string())?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
    }
    listener.set_nonblocking(true)?;
    let notice = std::fs::read_to_string(reboot_notice_path()).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok());
    let boot = boot_from(notice.as_ref(), boot_id().as_deref(), unix_now());
    eprintln!(
        "keyd: listening on {} (mode {mode:o}); {:?} lease, reboot rule {:?}, trip wipes {:?}, verify {}; this boot was {}; locked until the client sends a key",
        path.display(),
        policy.mode,
        policy.reboot_rule,
        policy.trip_wipes,
        policy.verify,
        if boot.announced { "announced and drained" } else { "not announced" }
    );
    let verify = policy.verify;
    let agent = Arc::new(Mutex::new(Agent::new(policy, boot)));
    if verify {
        #[cfg(feature = "zwallet")]
        {
            let a = agent.clone();
            std::thread::spawn(move || {
                loop {
                    if let Err(e) = crate::keyd_payer(a.clone()) {
                        eprintln!("keyd: payer stopped: {e:#}; restarting in 30 s");
                    }
                    std::thread::sleep(Duration::from_secs(30));
                }
            });
        }
    }
    loop {
        if agent.lock().map_err(|_| anyhow::anyhow!("agent lock"))?.expire(unix_now()) {
            eprintln!("keyd: lease ended: float key wiped");
        }
        match listener.accept() {
            Ok((s, _)) => {
                if let Err(e) = serve(&agent, s) {
                    eprintln!("keyd: request failed: {e}");
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(200)),
            Err(e) => return Err(e.into()),
        }
    }
}

fn serve(agent: &Mutex<Agent>, s: UnixStream) -> Result<()> {
    s.set_nonblocking(false)?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut line = Zeroizing::new(String::new());
    BufReader::new(s.try_clone()?.take(MAX_LINE)).read_line(&mut line)?;
    let req: Value = serde_json::from_str(line.trim()).context("not one JSON request")?;
    let op = req["op"].as_str().unwrap_or("?").to_string();
    let reply = agent.lock().map_err(|_| anyhow::anyhow!("agent lock"))?.handle(&req, unix_now());
    eprintln!("keyd: {op}: {}", if reply["ok"] == true { "ok" } else { reply["error"].as_str().unwrap_or("?") });
    let mut out = Zeroizing::new(reply.to_string());
    out.push('\n');
    (&s).write_all(out.as_bytes())?;
    Ok(())
}

// ------------------------------------------------------------------------- clients

/// One request to the agent at `path` (the worker's side, and the simulated client's).
pub fn request(path: &Path, req: &Value) -> Result<Value> {
    let mut s = UnixStream::connect(path).with_context(|| format!("key agent {}", path.display()))?;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut msg = Zeroizing::new(req.to_string());
    msg.push('\n');
    s.write_all(msg.as_bytes())?;
    let mut line = Zeroizing::new(String::new());
    BufReader::new(s.take(MAX_LINE)).read_line(&mut line)?;
    let v: Value = serde_json::from_str(line.trim()).context("the key agent's reply")?;
    if v["ok"] != true {
        bail!("key agent: {}", v["error"].as_str().unwrap_or("error"));
    }
    Ok(v)
}

/// The agent's state as the worker sees it each round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub held: bool,
    pub lease_until: u64,
    pub tripped: bool,
}

pub fn status(path: &Path) -> Result<Status> {
    let v = request(path, &json!({"op": "status"}))?;
    Ok(Status { held: v["held"] == true, lease_until: v["lease_until"].as_u64().unwrap_or(0), tripped: !v["tripped"].is_null() })
}

/// A slot's secret: (kind, bytes, lease end), or None while locked.
pub fn get(path: &Path, slot: &str) -> Result<Option<(String, Zeroizing<Vec<u8>>, u64)>> {
    let v = match request(path, &json!({"op": "get", "slot": slot})) {
        Ok(v) => v,
        Err(e) if e.to_string().contains("locked") => return Ok(None),
        Err(e) => return Err(e),
    };
    let hex = Zeroizing::new(v["hex"].as_str().context("hex")?.to_string());
    let bytes = Zeroizing::new(alloy_primitives::hex::decode(hex.as_str()).map_err(|_| anyhow::anyhow!("the agent's hex"))?);
    Ok(Some((v["kind"].as_str().context("kind")?.to_string(), bytes, v["lease_until"].as_u64().unwrap_or(0))))
}

/// Whether the worker may reserve now: no agent, or a lease that ends after the drain lead.
pub fn may_reserve(st: Option<&Status>, now: u64, lead: u64) -> bool {
    st.is_none_or(|s| s.held && s.lease_until > now.saturating_add(lead))
}

/// E2 (`CLAIM_KEY_STORAGE=client`): the keystore password from the agent's claim slot, waiting
/// up to `KEYD_CLAIM_WAIT` seconds (default 0) for the client to send it.
pub fn claim_password(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let wait: u64 = crate::env("KEYD_CLAIM_WAIT", "0").parse().context("KEYD_CLAIM_WAIT")?;
    let until = unix_now() + wait;
    loop {
        if let Some((_, pw, _)) = get(path, "claim")? {
            return Ok(pw);
        }
        ensure!(unix_now() < until, "the key agent holds no claim-key password yet (E2: the client sends it after each reboot)");
        std::thread::sleep(Duration::from_secs(5));
    }
}

/// `p00r-worker keyctl …`: the simulated client (local tests and drills; the real one is the app).
pub fn keyctl(args: &[String]) -> Result<()> {
    let path = socket_path();
    let usage = "keyctl put KIND HEXFILE [LEASE_SECS] [--auto --approved-at T] | renew LEASE_SECS [--owner] | revoke [float|claim|all] | trip REASON | status";
    let now = unix_now();
    let flag = |f: &str| args.iter().any(|a| a == f);
    let after = |f: &str| args.iter().position(|a| a == f).and_then(|i| args.get(i + 1)).map(|v| v.parse::<u64>()).transpose();
    let req = match args.first().map(String::as_str) {
        Some("put") => {
            let (kind, file) = (args.get(1).context(usage)?, args.get(2).context(usage)?);
            let hex = Zeroizing::new(std::fs::read_to_string(file).with_context(|| file.clone())?.trim().to_string());
            let hex = Zeroizing::new(hex.strip_prefix("zsecret-v1:").unwrap_or(hex.as_str()).to_string());
            let mut r = json!({"op": "put", "kind": kind, "hex": hex.as_str()});
            if let Some(s) = args.get(3).filter(|a| !a.starts_with("--")) {
                r["lease_secs"] = json!(s.parse::<u64>().context("LEASE_SECS")?);
            }
            if flag("--auto") {
                r["auto"] = json!(true);
                r["approved_at"] = json!(after("--approved-at").context("--approved-at")?.context("--auto needs --approved-at T (the owner's last approval)")?);
            } else {
                r["owner"] = json!(true);
                r["approved_at"] = json!(after("--approved-at").context("--approved-at")?.unwrap_or(now));
            }
            r
        }
        Some("renew") => {
            let mut r = json!({"op": "renew", "lease_secs": args.get(1).context(usage)?.parse::<u64>().context("LEASE_SECS")?});
            if flag("--owner") {
                r["owner"] = json!(true);
                r["approved_at"] = json!(now);
            }
            r
        }
        Some("revoke") => json!({"op": "revoke", "slot": args.get(1).map(String::as_str).unwrap_or("all")}),
        Some("trip") => json!({"op": "trip", "reason": args.get(1).map(String::as_str).unwrap_or("tripwire")}),
        Some("status") => json!({"op": "status"}),
        _ => bail!("usage: {usage}"),
    };
    println!("{}", request(&path, &req)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn agent(p: Policy) -> Agent {
        Agent::new(p, Boot { started: NOW, ..Default::default() })
    }

    fn put(a: &mut Agent, kind: &str, secs: u64, now: u64) -> Value {
        a.handle(&json!({"op": "put", "kind": kind, "hex": "11".repeat(32), "lease_secs": secs, "owner": true, "approved_at": now}), now)
    }

    #[test]
    fn founder_defaults_and_one_line_switches() {
        let d = Policy::parse(|_| None).unwrap();
        assert_eq!(d, Policy::default());
        assert_eq!((d.mode, d.reboot_rule, d.trip_wipes, d.verify), (LeaseMode::Auto, RebootRule::Announced, TripWipes::Float, true));
        assert_eq!((d.lease_min, d.lease_max), (7200, 30 * 86_400));
        let m = Policy::parse(|k| match k {
            "KEYD_LEASE_MODE" => Some("manual".into()),
            "KEYD_REBOOT_RULE" => Some("owner".into()),
            "KEYD_TRIP_WIPES" => Some("all".into()),
            "KEYD_VERIFY" => Some("0".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!((m.mode, m.reboot_rule, m.trip_wipes, m.verify), (LeaseMode::Manual, RebootRule::Owner, TripWipes::All, false));
        assert!(Policy::parse(|k| (k == "KEYD_LEASE_MAX").then(|| (31 * 86_400).to_string())).is_err());
        assert!(Policy::parse(|k| (k == "KEYD_LEASE_MODE").then(|| "sometimes".into())).is_err());
    }

    fn pin() -> Pin {
        Pin { chain: 31337, escrow: Address::repeat_byte(0x22), light_client: Address::repeat_byte(0x11), zzec: Address::repeat_byte(0x33) }
    }

    fn state(chain: Option<u64>, escrow: Address) -> Value {
        let mut v = json!({"lightClient": Address::repeat_byte(0x11).to_string(), "escrow": escrow.to_string(), "zzec": Address::repeat_byte(0x33).to_string(), "startBlock": 0});
        if let Some(c) = chain {
            v["chainId"] = json!(c);
        }
        v
    }

    #[test]
    fn the_agent_pays_only_for_the_pinned_deployment() {
        let text = format!("31337:{}:{}:{}", Address::repeat_byte(0x22), Address::repeat_byte(0x11), Address::repeat_byte(0x33));
        let pins = parse_pins(&text).unwrap();
        assert_eq!(pins, vec![pin()]);
        // The installer's deployment file.
        assert_eq!(check_state(&pins, &state(Some(31337), Address::repeat_byte(0x22))).unwrap(), pin());
        // The c6 attack: the worker's user swaps in its own escrow on the same chain. The
        // chain-id check alone passed this.
        let e = check_state(&pins, &state(Some(31337), Address::repeat_byte(0x66))).unwrap_err().to_string();
        assert!(e.contains("REFUSED") && e.contains("KEYD_PINS"), "{e}");
        // Another light client or token is another deployment too.
        let mut other = state(Some(31337), Address::repeat_byte(0x22));
        other["lightClient"] = json!(Address::repeat_byte(0x67).to_string());
        assert!(check_state(&pins, &other).is_err());
        let mut other = state(Some(31337), Address::repeat_byte(0x22));
        other["zzec"] = json!(Address::repeat_byte(0x68).to_string());
        assert!(check_state(&pins, &other).is_err());
        // The same addresses stated for another chain.
        assert!(check_state(&pins, &state(Some(1), Address::repeat_byte(0x22))).is_err());
        // A file that leaves the chain id out passes the file check; the chain the RPC serves
        // is then checked against the pin.
        assert!(check_state(&pins, &state(None, Address::repeat_byte(0x22))).is_ok());
        let p = pin();
        assert!(pinned(&pins, Some(31337), p.escrow, p.light_client, p.zzec).is_ok());
        assert!(pinned(&pins, Some(11155111), p.escrow, p.light_client, p.zzec).is_err(), "the RPC serves another chain");
        // A file with a field missing or malformed is refused, not defaulted.
        assert!(check_state(&pins, &json!({"chainId": 31337, "escrow": "0x22"})).is_err());
    }

    #[test]
    fn pins_one_per_chain_and_never_empty() {
        let (a, b, c) = (Address::repeat_byte(1), Address::repeat_byte(2), Address::repeat_byte(3));
        let two = parse_pins(&format!("11155111:{a}:{b}:{c}, 84532:{c}:{b}:{a}")).unwrap();
        assert_eq!(two.len(), 2);
        assert!(pinned(&two, Some(84532), c, b, a).is_ok());
        assert!(pinned(&two, Some(84532), a, b, c).is_err(), "chain 84532 has its own escrow");
        assert!(parse_pins("").is_err());
        assert!(parse_pins("31337").is_err());
        assert!(parse_pins(&format!("31337:{a}:{b}")).is_err());
        assert!(parse_pins(&format!("x:{a}:{b}:{c}")).is_err());
        assert!(parse_pins(&format!("31337:{a}:{b}:{}", Address::ZERO)).is_err(), "the zero address");
        assert!(parse_pins(&format!("31337:{a}:{b}:0x1234")).is_err());
    }

    #[test]
    fn lease_range_and_expiry() {
        let mut a = agent(Policy::default());
        assert_eq!(put(&mut a, "zsecret-v1", 3600, NOW)["ok"], false, "below the 2 h minimum");
        assert_eq!(put(&mut a, "zsecret-v1", 86_400, NOW)["lease_until"], NOW + 86_400);
        assert_eq!(a.handle(&json!({"op": "status"}), NOW + 86_399)["held"], true);
        assert_eq!(a.handle(&json!({"op": "status"}), NOW + 86_400)["held"], false, "wiped at the lease end");
        let mut d = agent(Policy::default());
        let r = d.handle(&json!({"op": "put", "kind": "zsecret-v1", "hex": "11".repeat(32), "owner": true, "approved_at": NOW}), NOW);
        assert_eq!(r["lease_until"], NOW + LEASE_DEFAULT, "no lease named: the 24 h default");
    }

    #[test]
    fn auto_mode_needs_an_owner_approval_every_30_days() {
        let mut a = agent(Policy::default());
        put(&mut a, "p00r-acct-v1", 86_400, NOW);
        let day = 86_400;
        // the client renews by itself, twice a day, while the approval is fresh
        for h in 1..60 {
            assert_eq!(a.handle(&json!({"op": "renew", "lease_secs": day}), NOW + h * day / 2)["ok"], true, "renewal {h}");
        }
        let late = NOW + 30 * day + 1;
        assert_eq!(a.handle(&json!({"op": "renew", "lease_secs": day}), late)["ok"], false, "needs the owner after 30 days");
        assert_eq!(a.handle(&json!({"op": "renew", "lease_secs": day, "owner": true, "approved_at": late}), late)["ok"], true);
    }

    #[test]
    fn manual_mode_renewals_are_owner_actions() {
        let mut a = agent(Policy { mode: LeaseMode::Manual, ..Policy::default() });
        put(&mut a, "zsecret-v1", 7200, NOW);
        assert_eq!(a.handle(&json!({"op": "renew", "lease_secs": 7200}), NOW + 60)["ok"], false);
        assert_eq!(a.handle(&json!({"op": "renew", "lease_secs": 7200, "owner": true, "approved_at": NOW + 60}), NOW + 60)["ok"], true);
        assert_eq!(a.handle(&json!({"op": "renew", "lease_secs": 7200, "owner": true, "approved_at": NOW}), NOW + 700)["ok"], false, "a stale approval");
    }

    #[test]
    fn puts_need_the_owner_or_the_reboot_rule() {
        let mut a = agent(Policy::default());
        let bare = json!({"op": "put", "kind": "zsecret-v1", "hex": "22".repeat(32), "lease_secs": 86_400});
        assert_eq!(a.handle(&bare, NOW)["ok"], false);
        let mut auto = bare.clone();
        auto["auto"] = json!(true);
        auto["approved_at"] = json!(NOW - 86_400);
        assert_eq!(a.handle(&auto, NOW)["ok"], false, "this boot was not announced");
        // an announced, drained reboot: one automatic re-unlock within 30 minutes
        let mut b = Agent::new(Policy::default(), Boot { announced: true, drained: true, started: NOW });
        assert_eq!(b.handle(&json!({"op": "status"}), NOW + 60)["auto_unlock"], true);
        assert_eq!(b.handle(&auto, NOW + 60)["ok"], true);
        b.handle(&json!({"op": "revoke"}), NOW + 61);
        assert_eq!(b.handle(&auto, NOW + 62)["ok"], false, "once per boot: a second instance is refused");
        let mut late = Agent::new(Policy::default(), Boot { announced: true, drained: true, started: NOW });
        assert_eq!(late.handle(&auto, NOW + 1801)["ok"], false, "the window passed");
        let mut owner_rule = Agent::new(Policy { reboot_rule: RebootRule::Owner, ..Policy::default() }, Boot { announced: true, drained: true, started: NOW });
        assert_eq!(owner_rule.handle(&auto, NOW + 60)["ok"], false, "KEYD_REBOOT_RULE=owner");
        let mut old = Agent::new(Policy::default(), Boot { announced: true, drained: true, started: NOW });
        auto["approved_at"] = json!(NOW - 31 * 86_400);
        assert_eq!(old.handle(&auto, NOW + 60)["ok"], false, "the owner's last approval is too old");
    }

    #[test]
    fn trips_wipe_the_float_key_only_by_default() {
        let mut a = agent(Policy::default());
        put(&mut a, "zsecret-v1", 86_400, NOW);
        put(&mut a, "keystore-password", 0, NOW);
        assert_eq!(a.handle(&json!({"op": "trip", "reason": "foreign spend"}), NOW + 1)["wiped"], json!(["float"]));
        assert!(a.claim.is_some(), "the claim key finishes the claims (R2, R5)");
        assert_eq!(put(&mut a, "zsecret-v1", 86_400, NOW + 2)["ok"], false, "no new float key after a trip");
        let mut all = agent(Policy { trip_wipes: TripWipes::All, ..Policy::default() });
        put(&mut all, "zsecret-v1", 86_400, NOW);
        put(&mut all, "keystore-password", 0, NOW);
        assert_eq!(all.handle(&json!({"op": "trip"}), NOW + 1)["wiped"], json!(["float", "claim"]));
    }

    #[test]
    fn verify_keeps_the_float_key_inside() {
        let mut a = agent(Policy::default());
        put(&mut a, "p00r-acct-v1", 86_400, NOW);
        put(&mut a, "keystore-password", 0, NOW);
        assert_eq!(a.handle(&json!({"op": "get", "slot": "float"}), NOW)["ok"], false, "KEYD_VERIFY=1");
        assert_eq!(a.handle(&json!({"op": "get", "slot": "claim"}), NOW)["hex"], "11".repeat(32), "E2: the worker reads its password");
        assert!(a.float_for_payer(NOW).is_some(), "the payer in this process uses it");
        let mut off = agent(Policy { verify: false, ..Policy::default() });
        put(&mut off, "p00r-acct-v1", 86_400, NOW);
        assert_eq!(off.handle(&json!({"op": "get", "slot": "float"}), NOW)["ok"], true);
        assert!(off.float_for_payer(NOW + 86_400).is_none(), "the lease ended");
    }

    #[test]
    fn bad_requests_are_refused() {
        let mut a = agent(Policy { verify: false, ..Policy::default() });
        assert_eq!(put(&mut a, "zseed-v1", 86_400, NOW)["ok"], false, "no seed kind");
        let short = json!({"op": "put", "kind": "zsecret-v1", "hex": "33".repeat(31), "lease_secs": 86_400, "owner": true, "approved_at": NOW});
        assert_eq!(a.handle(&short, NOW)["ok"], false, "32 bytes");
        assert_eq!(a.handle(&json!({"op": "dump"}), NOW)["ok"], false);
        assert_eq!(a.handle(&json!({"op": "revoke", "slot": "disk"}), NOW)["ok"], false);
        assert!(a.float.is_none() && a.claim.is_none());
    }

    #[test]
    fn reboot_notices() {
        let n = json!({"v": 1, "boot_id": "old", "at": NOW - 120, "drained": true});
        assert_eq!(boot_from(Some(&n), Some("new"), NOW), Boot { announced: true, drained: true, started: NOW });
        assert!(!boot_from(Some(&n), Some("old"), NOW).announced, "same boot: no reboot happened");
        assert!(!boot_from(Some(&n), Some("new"), NOW + 3600).announced, "too old");
        assert!(!boot_from(None, Some("new"), NOW).announced);
        let undrained = json!({"v": 1, "boot_id": "old", "at": NOW - 120});
        assert!(!boot_from(Some(&undrained), Some("new"), NOW).drained);
    }

    #[test]
    fn reserving_stops_one_drain_lead_before_the_lease_ends() {
        let s = Status { held: true, lease_until: 10_000, tripped: false };
        assert!(may_reserve(None, 0, 3600), "no agent: the old behaviour");
        assert!(may_reserve(Some(&s), 6_399, 3600));
        assert!(!may_reserve(Some(&s), 6_400, 3600));
        assert!(!may_reserve(Some(&Status { held: false, ..s.clone() }), 0, 3600));
    }

    #[test]
    fn socket_roundtrip() {
        let d = std::env::temp_dir().join(format!("p00r-keyd-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("k.sock");
        let l = UnixListener::bind(&p).unwrap();
        let t = std::thread::spawn(move || {
            let a = Mutex::new(Agent::new(Policy { verify: false, ..Policy::default() }, Boot::default()));
            for _ in 0..4 {
                let (s, _) = l.accept().unwrap();
                serve(&a, s).unwrap();
            }
        });
        assert!(!status(&p).unwrap().held);
        assert_eq!(get(&p, "float").unwrap().map(|x| x.0), None, "locked reads as None");
        let r = json!({"op": "put", "kind": "zsecret-v1", "hex": "44".repeat(32), "lease_secs": 7200, "owner": true, "approved_at": unix_now()});
        assert!(request(&p, &r).is_ok());
        assert_eq!(get(&p, "float").unwrap().map(|x| x.1.to_vec()), Some(vec![0x44; 32]));
        t.join().unwrap();
        std::fs::remove_dir_all(&d).unwrap();
    }
}
