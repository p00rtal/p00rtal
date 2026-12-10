//! `mine` role (feature `miner`): Equihash (200,9) solver threads that mine for the p00rtal pool
//! (`crates/p00r-pool`) on the private Zcash chain. Phones and 1 GB boxes mine this way: they run
//! no node and can't prove a shielded coinbase. Payouts are shielded (Ironwood) to
//! `MINE_PAYOUT_UA`, per epoch, on a capped concave curve (pool README).
//!
//! - **Work**: long-poll `POST /v1/job` (reads: `net::agent()`), solve `prefix ‖ NONCE_1 ‖
//!   NONCE_2` with `equihash =0.3.0`'s tromp solver (the one zebrad's internal miner uses), submit
//!   each solution under the share target as a signed share (sends: `net::send_agent()`). So the
//!   privacy routing applies: Tor/Nym for a public pool, direct for a local or LAN one.
//! - **Identity**: the EVM hot key (`KEYSTORE`) signs every request (EIP-191); the pool only
//!   pays invited keys.
//! - **Memory**: one solver thread peaks at ~150 MiB. The thread count (`MINE_THREADS`, default
//!   1) is capped so `64 MiB + 150 MiB × threads` fits `MINE_MEM_MB` and the cgroup limit, so a
//!   256 MB phone runs 1 thread, never 2.
//! - **Power** (best effort, checked every `MINE_CHECK_SECS`, default 60): pause when not
//!   charging (`MINE_ONLY_CHARGING`) or below `MINE_MIN_BATTERY` % (default 30) on battery.
//!   Read from `/sys/class/power_supply` (Linux, some Android kernels), else Termux:API's
//!   `termux-battery-status` (`$PREFIX/bin`, never `PATH`; 10 s timeout). No battery found off
//!   Android = mains power. On Android, unknown power state with `MINE_ONLY_CHARGING` pauses.
//! - **Network**: `MINE_WIFI_ONLY` pauses unless the default route (`/proc/net/route`) is a
//!   `wlan*`/`wl*` (or wired `eth*`/`en*`) interface, or `termux-wifi-connectioninfo` reports a
//!   connection. Undetectable = paused (fail closed).
//! - Defaults: `MINE_ONLY_CHARGING` and `MINE_WIFI_ONLY` are on on Android (ROLLOUT-PLAN §9),
//!   off elsewhere.
//!
//! Env: `POOL_URL` (https, or http to loopback; `POOL_ALLOW_HTTP=1` for a LAN pool),
//! `KEYSTORE` (+ password), `MINE_PAYOUT_UA` (or `FAUCET_ZEC_UA`), `MINE_THREADS`,
//! `MINE_MEM_MB`, `MINE_ONLY_CHARGING`, `MINE_MIN_BATTERY`, `MINE_WIFI_ONLY`, `MINE_CHECK_SECS`,
//! `STATS_EVERY` (default 60), `NAME` (log label).

use crate::evmkey::HotKey;
use crate::log_line;
use anyhow::{Context, Result, bail};
use p00r_pool::client::{self, Error, Job};
use p00r_pool::proto::{self, NONCE_LEN};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Peak memory of one tromp solver thread (cgroup `memory.peak`, infra/zcash-private README).
pub const THREAD_MIB: u64 = 150;
/// The rest of the worker (binary, Arti if a public pool is used, buffers).
pub const BASE_MIB: u64 = 64;

fn flag_default(k: &str, d: bool) -> bool {
    match std::env::var(k) {
        Ok(v) => v == "1" || v.eq_ignore_ascii_case("true"),
        Err(_) => d,
    }
}

fn num(k: &str, d: u64) -> Result<u64> {
    match std::env::var(k) {
        Ok(v) if !v.is_empty() => v.parse().with_context(|| format!("{k} must be a number")),
        _ => Ok(d),
    }
}

pub fn is_android() -> bool {
    Path::new("/system/build.prop").exists() || std::env::var_os("ANDROID_ROOT").is_some()
}

/// `https://…`, `http://` to loopback, or `http://` anywhere with `POOL_ALLOW_HTTP=1` (a LAN or
/// container network: shares are signed, so a meddler can waste work but not take it).
pub fn check_url(url: &str, allow_http: bool) -> Result<()> {
    let u = url.trim_end_matches('/');
    anyhow::ensure!(!u.contains('?') && !u.contains('#'), "POOL_URL must not carry a query or fragment");
    if u.starts_with("https://") && u.len() > 8 {
        return Ok(());
    }
    if let Some(rest) = u.strip_prefix("http://") {
        let auth = rest.split('/').next().unwrap_or("");
        let host = if let Some(h) = auth.strip_prefix('[') { h.split(']').next().unwrap_or("") } else { auth.split(':').next().unwrap_or("") };
        if allow_http || matches!(host, "127.0.0.1" | "localhost" | "::1") {
            return Ok(());
        }
    }
    bail!("POOL_URL must be https:// (plain http only to loopback, or with POOL_ALLOW_HTTP=1 on a LAN)")
}

// ------------------------------------------------------------------ memory

/// The cgroup memory limit in MiB, if any (v2 `memory.max`, v1 `memory.limit_in_bytes`).
pub fn cgroup_limit_mib() -> Option<u64> {
    for p in ["/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"] {
        if let Ok(s) = std::fs::read_to_string(p) {
            let s = s.trim();
            if let Ok(b) = s.parse::<u64>() {
                // v1 reports "unlimited" as a huge number.
                if b < (1u64 << 50) {
                    return Some(b >> 20);
                }
            }
        }
    }
    None
}

/// Threads that fit in `cap_mib` (None: no cap).
pub fn threads_for(want: u64, cap_mib: Option<u64>) -> u64 {
    match cap_mib {
        None => want,
        Some(c) => want.min(c.saturating_sub(BASE_MIB) / THREAD_MIB),
    }
}

// ------------------------------------------------------------------ power and network

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Power {
    pub charging: bool,
    /// Battery percentage, if a battery was found.
    pub percent: Option<u8>,
}

/// Reads `/sys/class/power_supply`. `Some(Power { charging: true, percent: None })` when there is
/// no battery but a power supply entry exists or the directory is empty off Android (a desktop).
pub fn sysfs_power(root: &Path) -> Option<Power> {
    let rd = std::fs::read_dir(root).ok()?;
    let read = |p: &Path, f: &str| std::fs::read_to_string(p.join(f)).ok().map(|s| s.trim().to_string());
    let (mut battery, mut external, mut seen) = (None::<(u8, String)>, false, false);
    for e in rd.flatten() {
        let p = e.path();
        seen = true;
        match read(&p, "type").as_deref() {
            Some("Battery") => {
                if let Some(c) = read(&p, "capacity").and_then(|c| c.parse::<u8>().ok()) {
                    battery = Some((c, read(&p, "status").unwrap_or_default()));
                }
            }
            Some("Mains" | "USB" | "Wireless" | "USB_C" | "USB_PD") => external |= read(&p, "online").as_deref() == Some("1"),
            _ => {}
        }
    }
    match battery {
        Some((c, status)) => Some(Power { charging: external || matches!(status.as_str(), "Charging" | "Full"), percent: Some(c) }),
        None if seen && !external => None, // entries but no battery and no supply online: unknown
        None => Some(Power { charging: true, percent: None }),
    }
}

fn termux_bin(name: &str) -> Option<PathBuf> {
    let prefix = std::env::var("PREFIX").unwrap_or_else(|_| "/data/data/com.termux/files/usr".into());
    Some(Path::new(&prefix).join("bin").join(name)).filter(|p| p.is_file())
}

/// Runs a Termux:API helper with a deadline (it blocks forever without the Termux:API app).
fn termux_json(name: &str) -> Option<serde_json::Value> {
    let bin = termux_bin(name)?;
    let mut child = std::process::Command::new(bin).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).stdin(std::process::Stdio::null()).spawn().ok()?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() < Duration::from_secs(10) => std::thread::sleep(Duration::from_millis(100)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let mut out = String::new();
    use std::io::Read;
    child.stdout.take()?.read_to_string(&mut out).ok()?;
    serde_json::from_str(&out).ok()
}

pub fn termux_power(v: &serde_json::Value) -> Option<Power> {
    let pct = v["percentage"].as_u64()? as u8;
    let plugged = v["plugged"].as_str().unwrap_or("UNPLUGGED");
    let status = v["status"].as_str().unwrap_or("");
    Some(Power { charging: plugged != "UNPLUGGED" || status == "CHARGING" || status == "FULL", percent: Some(pct) })
}

pub fn power() -> Option<Power> {
    if is_android() {
        // Android kernels often hide power_supply from apps; Termux:API first.
        termux_json("termux-battery-status").as_ref().and_then(termux_power).or_else(|| sysfs_power(Path::new("/sys/class/power_supply")).filter(|p| p.percent.is_some()))
    } else {
        sysfs_power(Path::new("/sys/class/power_supply"))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    Wifi,
    Wired,
    Mobile,
    Unknown,
}

/// The default route's interface kind, from `/proc/net/route`.
pub fn route_link(route: &str) -> Link {
    for line in route.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 || f[1] != "00000000" {
            continue;
        }
        let flags = u32::from_str_radix(f[3], 16).unwrap_or(0);
        if flags & 0x1 == 0 {
            continue; // not up
        }
        let i = f[0];
        return if i.starts_with("wlan") || i.starts_with("wl") || i.starts_with("swlan") {
            Link::Wifi
        } else if i.starts_with("eth") || i.starts_with("en") {
            Link::Wired
        } else if ["rmnet", "ccmni", "wwan", "pdp", "seth", "v4-rmnet", "usb", "rndis"].iter().any(|p| i.starts_with(p)) {
            Link::Mobile
        } else {
            Link::Unknown // tun/wg (a VPN hides the real link), bridges, …
        };
    }
    Link::Unknown
}

pub fn link() -> Link {
    let l = std::fs::read_to_string("/proc/net/route").map(|r| route_link(&r)).unwrap_or(Link::Unknown);
    if l != Link::Unknown {
        return l;
    }
    match termux_json("termux-wifi-connectioninfo") {
        Some(v) if v["supplicant_state"].as_str() == Some("COMPLETED") => Link::Wifi,
        Some(_) => Link::Mobile,
        None => Link::Unknown,
    }
}

#[derive(Clone, Debug)]
pub struct Policy {
    pub only_charging: bool,
    pub min_battery: u8,
    pub wifi_only: bool,
    pub android: bool,
}

/// Why mining should pause now (None: mine).
pub fn pause_reason(p: &Policy, power: Option<Power>, link: Link) -> Option<String> {
    match power {
        Some(pw) if p.only_charging && !pw.charging => return Some("not charging (MINE_ONLY_CHARGING)".into()),
        Some(Power { charging: false, percent: Some(c) }) if c < p.min_battery => return Some(format!("battery {c}% < MINE_MIN_BATTERY {}%", p.min_battery)),
        None if p.only_charging && p.android => return Some("power state not detectable (install Termux:API, or set MINE_ONLY_CHARGING=0)".into()),
        _ => {}
    }
    if p.wifi_only && !matches!(link, Link::Wifi | Link::Wired) {
        return Some(match link {
            Link::Mobile => "on mobile data (MINE_WIFI_ONLY)".into(),
            _ => "Wi-Fi not detectable (MINE_WIFI_ONLY; fails closed)".into(),
        });
    }
    None
}

// ------------------------------------------------------------------ mining

struct Current {
    job: Job,
    generation: u64,
}

#[derive(Default)]
struct Stats {
    runs: AtomicU64,
    sols: AtomicU64,
    shares: AtomicU64,
    accepted: AtomicU64,
    blocks: AtomicU64,
    rejected: Mutex<std::collections::BTreeMap<String, u64>>,
}

struct Share {
    job: String,
    nonce: [u8; NONCE_LEN],
    sol: Vec<u8>,
    d: u64,
}

/// One solver thread: solve the current job until it is replaced; queue shares.
fn solver(id: u8, cur: Arc<Mutex<Option<Arc<Current>>>>, generation: Arc<AtomicU64>, d: Arc<AtomicU64>, paused: Arc<AtomicBool>, stats: Arc<Stats>, tx: mpsc::SyncSender<Share>) {
    let mut nonce = [0u8; NONCE_LEN];
    loop {
        let w = cur.lock().unwrap().clone();
        let Some(w) = w.filter(|w| w.generation == generation.load(SeqCst) && !paused.load(SeqCst)) else {
            std::thread::sleep(Duration::from_millis(250));
            continue;
        };
        // NONCE_1 (pool) ‖ thread id ‖ 15 random bytes ‖ 8-byte counter.
        nonce[..8].copy_from_slice(&w.job.nonce1);
        nonce[8] = id;
        getrandom::getrandom(&mut nonce[9..24]).expect("os rng");
        let mut ctr: u64 = 0;
        let sols = equihash::tromp::solve_200_9(&w.job.prefix, || {
            if generation.load(SeqCst) != w.generation || paused.load(SeqCst) {
                return None;
            }
            ctr += 1;
            nonce[24..].copy_from_slice(&ctr.to_le_bytes());
            stats.runs.fetch_add(1, SeqCst);
            Some(nonce)
        });
        let dd = d.load(SeqCst);
        let target = proto::share_target(dd);
        for sol in sols {
            stats.sols.fetch_add(1, SeqCst);
            if !proto::valid_solution(&w.job.prefix, &nonce, &sol) {
                continue;
            }
            if proto::hash_be(&proto::header(&w.job.prefix, &nonce, &sol)) <= target {
                stats.shares.fetch_add(1, SeqCst);
                // A full queue (pool unreachable) drops shares rather than stalling the solver.
                let _ = tx.try_send(Share { job: w.job.id.clone(), nonce, sol, d: dd });
            }
        }
    }
}

pub fn run() -> Result<()> {
    let name = std::env::var("NAME").unwrap_or_else(|_| "mine".into());
    let log = |m: &str| log_line(&name, m);
    let url = std::env::var("POOL_URL").context("set POOL_URL (the pool's https:// URL)")?;
    check_url(&url, flag_default("POOL_ALLOW_HTTP", false))?;
    let ks = std::env::var("KEYSTORE").context("the pool identifies this worker by its hot key: set KEYSTORE")?;
    let key = Arc::new(HotKey::load(ks.as_ref(), &crate::evmkey::password_path()?)?);
    let payout = std::env::var("MINE_PAYOUT_UA").or_else(|_| std::env::var("FAUCET_ZEC_UA")).unwrap_or_default();
    if payout.is_empty() {
        log("WARNING no MINE_PAYOUT_UA: shares count, but the pool pays nothing until an address is registered");
    }
    let android = is_android();
    let policy = Policy { only_charging: flag_default("MINE_ONLY_CHARGING", android), min_battery: num("MINE_MIN_BATTERY", 30)?.min(100) as u8, wifi_only: flag_default("MINE_WIFI_ONLY", android), android };
    let want = num("MINE_THREADS", 1)?.max(1);
    let cap = match (std::env::var("MINE_MEM_MB").ok().and_then(|v| v.parse::<u64>().ok()), cgroup_limit_mib()) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let n = threads_for(want, cap);
    if n == 0 {
        bail!("a memory cap of {} MiB leaves no room for one solver thread (~{THREAD_MIB} MiB + {BASE_MIB} MiB)", cap.unwrap_or(0));
    }
    if n < want {
        log(&format!("memory cap {} MiB: {n} solver thread(s) instead of {want}", cap.unwrap_or(0)));
    }
    let every = num("STATS_EVERY", 60)?.max(5);
    let check = num("MINE_CHECK_SECS", 60)?.max(5);

    let signer = {
        let key = key.clone();
        move |h: &[u8; 32]| crate::faucet::sign_with(&key)(h)
    };
    // The pool's id and its seal key: the payout UA goes only sealed to it (PQ-G14a, W10).
    let (pool_id, seal_pub) = {
        let mut wait = 5;
        loop {
            match client::info(crate::net::agent(), &url) {
                Ok(i) => break (i.pool_id, i.seal_pub),
                Err(e) => {
                    log(&format!("pool not reachable ({e}); retrying in {wait} s"));
                    std::thread::sleep(Duration::from_secs(wait));
                    wait = (wait * 2).min(300);
                }
            }
        }
    };
    anyhow::ensure!(payout.is_empty() || seal_pub.is_some(), "the pool publishes no seal key (seal_pub): refusing to send MINE_PAYOUT_UA in clear over classical TLS (PQ-G14a)");
    log(&format!("mining for pool {pool_id} with {n} solver thread(s); only charging {}, Wi-Fi only {}", policy.only_charging, policy.wifi_only));

    let cur: Arc<Mutex<Option<Arc<Current>>>> = Arc::default();
    let generation = Arc::new(AtomicU64::new(0));
    let d = Arc::new(AtomicU64::new(proto::DIFF_ONE));
    let paused = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(Stats::default());
    let (tx, rx) = mpsc::sync_channel::<Share>(64);
    for id in 0..n {
        let (c, g, dd, p, s, t) = (cur.clone(), generation.clone(), d.clone(), paused.clone(), stats.clone(), tx.clone());
        std::thread::spawn(move || solver(id as u8, c, g, dd, p, s, t));
    }

    // Shares: one at a time, in order.
    {
        let (key, url, pool_id, d, stats, name, signer) = (key.clone(), url.clone(), pool_id.clone(), d.clone(), stats.clone(), name.clone(), signer.clone());
        std::thread::spawn(move || {
            for s in rx {
                match client::share(crate::net::send_agent(), &url, &pool_id, key.address.0.0, &s.job, &s.nonce, &s.sol, s.d, &signer) {
                    Ok(a) => {
                        stats.accepted.fetch_add(1, SeqCst);
                        if a.block {
                            stats.blocks.fetch_add(1, SeqCst);
                            log_line(&name, "share was a block");
                        }
                        d.store(a.d, SeqCst);
                    }
                    Err(Error::Refused { code, d: nd, retry_after }) => {
                        if let Some(nd) = nd {
                            d.store(nd, SeqCst);
                        }
                        *stats.rejected.lock().unwrap().entry(code.clone()).or_default() += 1;
                        if let Some(r) = retry_after.filter(|_| code == "rate_limited") {
                            std::thread::sleep(Duration::from_secs(r.min(60)));
                        }
                    }
                    Err(e) => *stats.rejected.lock().unwrap().entry(format!("transport ({})", crate::short(&e.to_string()))).or_default() += 1,
                }
            }
        });
    }

    // Stats.
    {
        let (stats, d, paused, name) = (stats.clone(), d.clone(), paused.clone(), name.clone());
        std::thread::spawn(move || {
            let start = Instant::now();
            loop {
                std::thread::sleep(Duration::from_secs(every));
                let t = start.elapsed().as_secs_f64();
                let sols = stats.sols.load(SeqCst);
                log_line(
                    &name,
                    &format!(
                        "stats elapsed={t:.0}s runs={} sols={sols} sol_per_s={:.2} shares={} accepted={} blocks={} rejected={:?} d={} paused={}",
                        stats.runs.load(SeqCst),
                        sols as f64 / t,
                        stats.shares.load(SeqCst),
                        stats.accepted.load(SeqCst),
                        stats.blocks.load(SeqCst),
                        stats.rejected.lock().unwrap(),
                        d.load(SeqCst),
                        paused.load(SeqCst)
                    ),
                );
            }
        });
    }

    // Power and network.
    {
        let (paused, name) = (paused.clone(), name.clone());
        std::thread::spawn(move || {
            let mut last: Option<String> = None;
            loop {
                let why = pause_reason(&policy, power(), if policy.wifi_only { link() } else { Link::Unknown });
                if why != last {
                    match &why {
                        Some(r) => log_line(&name, &format!("paused: {r}")),
                        None if last.is_some() => log_line(&name, "resumed"),
                        None => {}
                    }
                    // Solvers check the flag before every nonce: a run in progress finishes.
                    paused.store(why.is_some(), SeqCst);
                    last = why;
                }
                std::thread::sleep(Duration::from_secs(check));
            }
        });
    }

    // Jobs: long poll forever; back off on errors.
    let mut have = String::new();
    let mut backoff = 5u64;
    let mut last_ok = Instant::now();
    let mut sent_payout = false;
    loop {
        if paused.load(SeqCst) {
            std::thread::sleep(Duration::from_secs(5));
            continue;
        }
        let pay = if sent_payout { "" } else { payout.as_str() };
        match client::job(crate::net::agent(), &url, &pool_id, seal_pub.as_ref(), key.address.0.0, &have, pay, &signer) {
            Ok(j) => {
                backoff = 5;
                last_ok = Instant::now();
                sent_payout = true;
                if j.id != have {
                    have = j.id.clone();
                    d.store(j.d, SeqCst);
                    let g = generation.fetch_add(1, SeqCst) + 1;
                    *cur.lock().unwrap() = Some(Arc::new(Current { job: j, generation: g }));
                }
            }
            Err(Error::Refused { code, retry_after, .. }) => {
                let wait = match code.as_str() {
                    "not_invited" => 600,
                    "replayed" | "bad_timestamp" => 10,
                    _ => retry_after.unwrap_or(10).clamp(1, 600),
                };
                log(&format!("pool: {code}; next job request in {wait} s"));
                std::thread::sleep(Duration::from_secs(wait));
            }
            Err(e) => {
                log(&format!("{e}; retrying in {backoff} s"));
                // Stop burning power on work the pool will call stale.
                if last_ok.elapsed() > Duration::from_secs(120) {
                    *cur.lock().unwrap() = None;
                    have.clear();
                }
                std::thread::sleep(Duration::from_secs(backoff));
                backoff = (backoff * 2).min(300);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_cap_fits_one_thread_in_256_mb() {
        assert_eq!(threads_for(1, Some(256)), 1);
        assert_eq!(threads_for(2, Some(256)), 1, "two threads don't fit a 256 MB phone");
        assert_eq!(threads_for(2, Some(512)), 2);
        assert_eq!(threads_for(4, Some(2048)), 4);
        assert_eq!(threads_for(1, Some(128)), 0);
        assert_eq!(threads_for(3, None), 3);
    }

    #[test]
    fn urls() {
        assert!(check_url("https://pool.example", false).is_ok());
        assert!(check_url("http://127.0.0.1:8620", false).is_ok());
        assert!(check_url("http://10.0.0.2:8620", false).is_err());
        assert!(check_url("http://pool:8620", true).is_ok());
        assert!(check_url("https://pool.example/?x=1", false).is_err());
    }

    #[test]
    fn default_route_kinds() {
        let hdr = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n";
        let r = |i: &str| format!("{hdr}{i}\t00000000\t0102A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n{i}\t0002A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n");
        assert_eq!(route_link(&r("wlan0")), Link::Wifi);
        assert_eq!(route_link(&r("rmnet_data0")), Link::Mobile);
        assert_eq!(route_link(&r("eth0")), Link::Wired);
        assert_eq!(route_link(&r("tun0")), Link::Unknown);
        assert_eq!(route_link(hdr), Link::Unknown);
    }

    #[test]
    fn power_from_sysfs_and_termux() {
        let dir = std::env::temp_dir().join(format!("p00r-mine-ps-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mk = |n: &str, files: &[(&str, &str)]| {
            let p = dir.join(n);
            std::fs::create_dir_all(&p).unwrap();
            for (f, v) in files {
                std::fs::write(p.join(f), v).unwrap();
            }
        };
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(sysfs_power(&dir), Some(Power { charging: true, percent: None }), "no entries: a desktop");
        mk("BAT0", &[("type", "Battery\n"), ("capacity", "55\n"), ("status", "Discharging\n")]);
        mk("AC", &[("type", "Mains\n"), ("online", "0\n")]);
        assert_eq!(sysfs_power(&dir), Some(Power { charging: false, percent: Some(55) }));
        mk("AC", &[("online", "1\n")]);
        assert_eq!(sysfs_power(&dir), Some(Power { charging: true, percent: Some(55) }));
        std::fs::remove_dir_all(&dir).unwrap();
        let v = serde_json::json!({"health": "GOOD", "percentage": 81, "plugged": "PLUGGED_AC", "status": "CHARGING", "temperature": 30.1});
        assert_eq!(termux_power(&v), Some(Power { charging: true, percent: Some(81) }));
        let v = serde_json::json!({"percentage": 12, "plugged": "UNPLUGGED", "status": "DISCHARGING"});
        assert_eq!(termux_power(&v), Some(Power { charging: false, percent: Some(12) }));
    }

    #[test]
    fn pause_rules() {
        let phone = Policy { only_charging: true, min_battery: 30, wifi_only: true, android: true };
        let on = Some(Power { charging: true, percent: Some(50) });
        let off = Some(Power { charging: false, percent: Some(80) });
        assert_eq!(pause_reason(&phone, on, Link::Wifi), None);
        assert!(pause_reason(&phone, off, Link::Wifi).unwrap().contains("not charging"));
        assert!(pause_reason(&phone, on, Link::Mobile).unwrap().contains("mobile"));
        assert!(pause_reason(&phone, on, Link::Unknown).unwrap().contains("fails closed"));
        assert!(pause_reason(&phone, None, Link::Wifi).unwrap().contains("not detectable"));
        let laptop = Policy { only_charging: false, min_battery: 30, wifi_only: false, android: false };
        assert_eq!(pause_reason(&laptop, off, Link::Unknown), None);
        assert!(pause_reason(&laptop, Some(Power { charging: false, percent: Some(20) }), Link::Unknown).unwrap().contains("20%"));
        assert_eq!(pause_reason(&laptop, None, Link::Unknown), None, "a VPS: no battery");
    }

    /// One real solve run against a job, as the solver thread does, checked by the pool's verifier.
    #[test]
    fn solver_output_verifies_with_the_pool_rules() {
        let mut prefix = [0u8; proto::PREFIX_LEN];
        getrandom::getrandom(&mut prefix).unwrap();
        let mut nonce = [0u8; NONCE_LEN];
        nonce[..8].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let sols = loop {
            getrandom::getrandom(&mut nonce[8..]).unwrap();
            let mut once = Some(nonce);
            let s = equihash::tromp::solve_200_9(&prefix, || once.take());
            if !s.is_empty() {
                break s;
            }
        };
        for s in sols {
            assert_eq!(s.len(), proto::SOLUTION_LEN);
            assert!(proto::valid_solution(&prefix, &nonce, &s));
        }
    }
}
