//! `bench`: device measurements for the phone benchmark and the calibrated device profiles
//! (`sim/devices`, `sim/phones.sh bench`). Every subcommand prints one JSON object on stdout and
//! changes nothing: no keys, no state, no sends. The same binary is benched on the phone (the
//! default-feature build) and, under CPU and memory limits, on the PC (`sim/devices/profiles.py`
//! calibrates the limits until both agree).
//!
//! - `bench [--quick] [--secs S] [--phases startup,equihash,header,checkpoint,lanep]`:
//!   - `startup`: exec + exit of this binary (`help`), median of 7;
//!   - `equihash`: one solver thread (the `mine` default) for `S` seconds (60, `--quick` 20):
//!     solver runs per second (one run = one Equihash (200,9) solve attempt on a nonce; "solves
//!     per second" in the profiles) and solutions per second, sampled every `--every` seconds;
//!   - `header`: Equihash solution verification (the pool's and a header check's cost);
//!   - `checkpoint`: the CPU half of a watcher's checkpoint check (`chainwork::check_span` over a
//!     16-header span); the RPC half is network time, measured by `rtt`;
//!   - `lanep`: proving key setup and one proof (a fixture: phones never prove; `--fixture PATH`
//!     keeps that proof for later runs), the verifying key (once per process, part of a
//!     watcher's startup), then Lane P verifications;
//!   - peak RSS per phase (`VmHWM`, reset between phases through `/proc/self/clear_refs`).
//! - `bench mine --secs S [--every E]`: the solver alone, for the battery and thermal windows.
//! - `bench rtt [--n N] NAME=URL..`: JSON-RPC round trips (`eth_blockNumber` for names starting
//!   `evm`/`eth`/`arb`, else `getblockcount`).
//! - `bench poll URL --secs S [--every E]`: a watcher-like poll loop; its gaps show whether the
//!   process kept running and reaching the network (screen off, Doze).
//! - `bench probe URL [--timeout S]`: polls every 200 ms until it sees an outage end (a Wi-Fi
//!   off/on toggle); unix times, so the caller can line them up with the toggle.
//! - `bench privacy URL [--n N]`: round trips through Tor/Nym (`SOCKS_PROXY` to a sidecar, or the
//!   embedded `PRIVACY` layer); "not measured" when neither is set.

use crate::chainwork::{self, Header};
use alloy_primitives::{B256, U256};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn flag<'a>(args: &'a [String], k: &str) -> Option<&'a str> {
    args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).map(String::as_str)
}

fn num(args: &[String], k: &str, d: f64) -> Result<f64> {
    match flag(args, k) {
        Some(v) => v.parse::<f64>().with_context(|| format!("{k} must be a number")),
        None => Ok(d),
    }
}

fn unix() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

fn ms(d: Duration) -> f64 {
    (d.as_secs_f64() * 1e6).round() / 1e3
}

fn r3(x: f64) -> f64 {
    (x * 1e3).round() / 1e3
}

/// `p`-th percentile (nearest rank) of `xs`; 0 if empty.
pub fn pct(xs: &[f64], p: f64) -> f64 {
    if xs.is_empty() {
        return 0.0;
    }
    let mut v = xs.to_vec();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let i = ((p / 100.0) * v.len() as f64).ceil() as usize;
    v[i.clamp(1, v.len()) - 1]
}

fn mean(xs: &[f64]) -> f64 {
    if xs.is_empty() { 0.0 } else { xs.iter().sum::<f64>() / xs.len() as f64 }
}

/// A `/proc/self/status` field in MiB (`VmHWM`, `VmRSS`).
fn status_mib(field: &str) -> Option<f64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with(field))?;
    let kib: f64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some((kib / 1024.0 * 10.0).round() / 10.0)
}

/// Resets the peak RSS to the current RSS (Linux >= 4.0). False if not permitted.
fn reset_peak() -> bool {
    std::fs::write("/proc/self/clear_refs", "5").is_ok()
}

pub fn run(args: &[String]) -> Result<()> {
    let out = match args.first().map(String::as_str) {
        Some("mine") => {
            let secs = num(args, "--secs", 60.0)?;
            equihash(secs, num(args, "--every", 10.0)?).0
        }
        Some("rtt") => rtt(args)?,
        Some("poll") => poll(args)?,
        Some("probe") => probe(args)?,
        Some("privacy") => privacy(args)?,
        Some(a) if !a.starts_with("--") => bail!("usage: bench [--quick] [--secs S] [--phases ..] | mine | rtt | poll | probe | privacy"),
        _ => full(args)?,
    };
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

/// A file of this process's own cgroup v2 (a container's, or a systemd scope's).
fn cgroup_file(name: &str) -> Option<String> {
    let cg = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let path = cg.lines().find_map(|l| l.strip_prefix("0::"))?.trim();
    std::fs::read_to_string(format!("/sys/fs/cgroup{}/{name}", path.trim_end_matches('/'))).ok().map(|s| s.trim().to_string())
}

fn build_info() -> Value {
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "arch": std::env::consts::ARCH,
        "os": std::env::consts::OS,
        "android": std::path::Path::new("/system/build.prop").exists(),
        "features": {"miner": cfg!(feature = "miner"), "privacy": cfg!(feature = "privacy"), "zwallet": cfg!(feature = "zwallet")},
        "cpus_available": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1),
        "cgroup_cpu_max": cgroup_file("cpu.max"),
        "cgroup_memory_max": cgroup_file("memory.max"),
    })
}

fn full(args: &[String]) -> Result<Value> {
    let quick = args.iter().any(|a| a == "--quick");
    let secs = num(args, "--secs", if quick { 20.0 } else { 60.0 })?;
    let every = num(args, "--every", 10.0)?;
    let reps = num(args, "--verify-reps", if quick { 3.0 } else { 8.0 })?.max(1.0) as usize;
    let phases: Vec<String> = flag(args, "--phases").unwrap_or("startup,equihash,header,checkpoint,lanep").split(',').map(|s| s.trim().to_string()).collect();
    let on = |p: &str| phases.iter().any(|x| x == p);
    let t0 = Instant::now();
    let resettable = reset_peak();
    let mut o = serde_json::Map::new();
    o.insert("format".into(), json!("p00r-bench/1"));
    o.insert("build".into(), build_info());
    o.insert("rss_baseline_mib".into(), json!(status_mib("VmRSS")));
    o.insert("rss_peak_resettable".into(), json!(resettable));
    let mut peaks = serde_json::Map::new();
    let mut phase = |name: &str, f: &mut dyn FnMut() -> Value, o: &mut serde_json::Map<String, Value>| {
        reset_peak();
        let mut v = f();
        let peak = status_mib("VmHWM");
        if let Some(m) = v.as_object_mut() {
            m.insert("rss_peak_mib".into(), json!(peak));
        }
        peaks.insert(name.into(), json!(peak));
        o.insert(name.into(), v);
    };
    if on("startup") {
        phase("startup", &mut || startup(), &mut o);
    }
    #[allow(unused_mut)]
    let mut found: Vec<Found> = vec![];
    #[cfg(feature = "miner")]
    {
        if on("equihash") {
            phase("equihash", &mut || {
                let (v, f) = equihash(secs, every);
                found = f;
                v
            }, &mut o);
        }
        if on("header") {
            phase("header", &mut || header_verify(&mut found), &mut o);
        }
    }
    #[cfg(not(feature = "miner"))]
    for p in ["equihash", "header"] {
        if on(p) {
            o.insert(p.into(), json!({"measured": false, "note": "this build has no miner feature"}));
        }
    }
    if on("checkpoint") {
        phase("checkpoint", &mut || checkpoint_verify(), &mut o);
    }
    if on("lanep") {
        let fixture = flag(args, "--fixture");
        phase("lanep", &mut || lanep(reps, fixture), &mut o);
    }
    let _ = &found;
    let overall = peaks.values().filter_map(Value::as_f64).fold(None::<f64>, |a, b| Some(a.map_or(b, |a| a.max(b))));
    o.insert("rss_peak_mib".into(), json!(overall.or_else(|| status_mib("VmHWM"))));
    o.insert("rss_peak_by_phase_mib".into(), Value::Object(peaks));
    o.insert("wall_s".into(), json!(r3(t0.elapsed().as_secs_f64())));
    Ok(Value::Object(o))
}

fn startup() -> Value {
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => return json!({"measured": false, "note": format!("no current_exe: {e}")}),
    };
    let mut xs = vec![];
    for _ in 0..7 {
        let t = Instant::now();
        let ok = std::process::Command::new(&exe).arg("help").stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status().map(|s| s.success()).unwrap_or(false);
        if !ok {
            return json!({"measured": false, "note": "could not run this binary's help"});
        }
        xs.push(ms(t.elapsed()));
    }
    json!({"exec_ms": xs, "exec_ms_median": pct(&xs, 50.0)})
}

/// A solution and the nonce it solves (for the header phase).
#[allow(dead_code)]
type Found = ([u8; 32], Vec<u8>);

#[cfg(feature = "miner")]
fn equihash(secs: f64, every: f64) -> (Value, Vec<Found>) {
    use p00r_pool::proto::{NONCE_LEN, PREFIX_LEN};
    let mut prefix = [0u8; PREFIX_LEN];
    getrandom::getrandom(&mut prefix).expect("os rng");
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut nonce[..24]).expect("os rng");
    let start = Instant::now();
    let every = every.max(1.0);
    let (mut runs, mut sols, mut ctr) = (0u64, 0u64, 0u64);
    let (mut last_t, mut last_runs, mut last_sols) = (0.0f64, 0u64, 0u64);
    let mut series = vec![];
    let mut found = vec![];
    while start.elapsed().as_secs_f64() < secs {
        let s = equihash::tromp::solve_200_9(&prefix, || {
            let t = start.elapsed().as_secs_f64();
            if t - last_t >= every {
                let dt = t - last_t;
                series.push(json!({"t_s": r3(t), "runs_per_s": r3((runs - last_runs) as f64 / dt), "sols_per_s": r3((sols - last_sols) as f64 / dt)}));
                (last_t, last_runs, last_sols) = (t, runs, sols);
            }
            if t >= secs {
                return None;
            }
            ctr += 1;
            nonce[24..].copy_from_slice(&ctr.to_le_bytes());
            runs += 1;
            Some(nonce)
        });
        sols += s.len() as u64;
        for sol in s {
            if found.len() < 64 {
                found.push((nonce, sol));
            }
        }
    }
    let t = start.elapsed().as_secs_f64();
    let rates: Vec<f64> = series.iter().filter_map(|s| s["runs_per_s"].as_f64()).collect();
    let (first, last) = (rates.first().copied().unwrap_or(0.0), rates.last().copied().unwrap_or(0.0));
    let v = json!({
        "threads": 1,
        "secs": r3(t),
        "runs": runs,
        "solutions": sols,
        "runs_per_s": r3(runs as f64 / t),
        "sols_per_s": r3(sols as f64 / t),
        "series": series,
        // Thermal throttling: the last sample's rate against the first (1.0 = none).
        "last_over_first": if first > 0.0 { json!(r3(last / first)) } else { Value::Null },
        "end_unix": r3(unix()),
    });
    (v, found)
}

#[cfg(not(feature = "miner"))]
fn equihash(_secs: f64, _every: f64) -> (Value, Vec<Found>) {
    (json!({"measured": false, "note": "this build has no miner feature"}), vec![])
}

#[cfg(feature = "miner")]
fn header_verify(found: &mut Vec<Found>) -> Value {
    use p00r_pool::proto;
    let mut prefix = [0u8; proto::PREFIX_LEN];
    // Solutions from the equihash phase were for its own prefix; solve one here for ours.
    getrandom::getrandom(&mut prefix).expect("os rng");
    found.clear();
    let t = Instant::now();
    let mut nonce = [0u8; proto::NONCE_LEN];
    while found.is_empty() && t.elapsed() < Duration::from_secs(120) {
        getrandom::getrandom(&mut nonce).expect("os rng");
        let mut once = Some(nonce);
        for s in equihash::tromp::solve_200_9(&prefix, || once.take()) {
            found.push((nonce, s));
        }
    }
    if found.is_empty() {
        return json!({"measured": false, "note": "no solution found in 120 s"});
    }
    let (mut xs, mut invalid) = (vec![], 0u64);
    let deadline = Instant::now() + Duration::from_secs(3);
    while xs.len() < 50 || (Instant::now() < deadline && xs.len() < 2000) {
        for (n, s) in found.iter() {
            let t = Instant::now();
            let ok = proto::valid_solution(&prefix, n, s);
            xs.push(ms(t.elapsed()));
            invalid += u64::from(!ok);
        }
    }
    json!({"n": xs.len(), "invalid": invalid, "ms_mean": r3(mean(&xs)), "ms_p50": pct(&xs, 50.0), "ms_p95": pct(&xs, 95.0)})
}

/// The CPU half of a checkpoint check: the chain-work sum and time bounds over a span.
fn checkpoint_verify() -> Value {
    const SPAN: usize = 16;
    let hs: Vec<Header> = (0..SPAN + 3).map(|i| Header { hash: B256::with_last_byte(i as u8), prev: B256::ZERO, bits: 0x200f0f0f, time: 1_700_000_000 + 75 * i as u64 }).collect();
    let (span, above) = hs.split_at(SPAN);
    let parent = U256::from(1_000_000u64);
    let claimed = parent + chainwork::span_work(span);
    let (mut n, mut ok) = (0u64, 0u64);
    let t = Instant::now();
    while t.elapsed() < Duration::from_millis(500) || n < 100 {
        ok += u64::from(chainwork::check_span(parent, claimed, u64::MAX, 3, span, above) == chainwork::Verdict::True);
        n += 1;
    }
    let us = t.elapsed().as_secs_f64() * 1e6 / n as f64;
    json!({"span_headers": SPAN, "n": n, "true": ok, "us_mean": r3(us), "note": "CPU half only (chain work and time bounds); fetching the span is RPC time (see rtt)"})
}

/// Lane P: a fixture proof (seeded witness; proved here unless `fixture` holds its proof from an
/// earlier run, as the calibration loop does), the verifying key, then verifications.
fn lanep(reps: usize, fixture: Option<&str>) -> Value {
    use p00r_payment_circuit as circuit;
    use rand::SeedableRng;
    let mut rng = rand::rngs::StdRng::seed_from_u64(7);
    let w = circuit::example_witness(&mut rng, 2_500_000, 9, [0x5a; 32]);
    let cached = fixture.and_then(|f| std::fs::read(f).ok()).filter(|p| !p.is_empty());
    let (proof, keygen_ms, prove_ms) = match cached {
        Some(p) => (p, Value::Null, Value::Null),
        None => {
            let t = Instant::now();
            let keys = circuit::Keys::build();
            let keygen_ms = ms(t.elapsed());
            let t = Instant::now();
            let proof = match circuit::prove(&keys, w.circuit.clone(), &w.instance, &mut rng) {
                Ok(p) => p,
                Err(e) => return json!({"measured": false, "note": format!("fixture proof failed: {e:?}")}),
            };
            if let Some(f) = fixture {
                let _ = std::fs::write(f, &proof);
            }
            (proof, json!(keygen_ms), json!(ms(t.elapsed())))
        }
    };
    let t = Instant::now();
    let v = circuit::Verifier::build();
    let vk_ms = ms(t.elapsed());
    let mut xs = vec![];
    let mut failed = 0;
    for _ in 0..reps {
        let t = Instant::now();
        failed += usize::from(!v.verify(&proof, &w.public));
        xs.push(ms(t.elapsed()));
    }
    let mut bad = w.public;
    bad.value += 1;
    let rejects = !v.verify(&proof, &bad);
    json!({
        "fixture_keygen_ms": keygen_ms,
        "fixture_prove_ms": prove_ms,
        "proof_bytes": proof.len(),
        "verifier_build_ms": vk_ms,
        "verify_ms": xs,
        "verify_ms_median": pct(&xs, 50.0),
        "verify_failed": failed,
        "rejects_wrong_amount": rejects,
        "multicore": cfg!(feature = "zwallet"),
    })
}

fn rpc_method(name: &str) -> &'static str {
    if ["evm", "eth", "arb"].iter().any(|p| name.starts_with(p)) { "eth_blockNumber" } else { "getblockcount" }
}

fn agent(timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder().timeout_global(Some(timeout)).build().into()
}

/// One JSON-RPC round trip; Err on transport or HTTP errors (an RPC-level error still counts as
/// a round trip).
fn call(a: &ureq::Agent, url: &str, method: &str) -> Result<()> {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": []});
    let mut r = a.post(url).send_json(&body).map_err(|e| anyhow::anyhow!("{}", crate::net::redact(&e.to_string())))?;
    let _: Value = r.body_mut().read_json().context("bad JSON reply")?;
    Ok(())
}

fn rtt(args: &[String]) -> Result<Value> {
    let n = num(args, "--n", 20.0)?.max(2.0) as usize;
    let mut out = serde_json::Map::new();
    let mut i = 1;
    while i < args.len() {
        let a = &args[i];
        if a == "--n" {
            i += 2;
            continue;
        }
        let (name, url) = a.split_once('=').context("rtt takes NAME=URL arguments")?;
        let ag = agent(Duration::from_secs(5));
        let mut xs = vec![];
        let mut fails = 0;
        let mut first = None;
        for k in 0..n {
            let t = Instant::now();
            match call(&ag, url, rpc_method(name)) {
                Ok(()) if k == 0 => first = Some(ms(t.elapsed())),
                Ok(()) => xs.push(ms(t.elapsed())),
                Err(_) => fails += 1,
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        out.insert(name.into(), if xs.is_empty() {
            json!({"reachable": false, "fails": fails})
        } else {
            json!({"reachable": true, "n": xs.len(), "fails": fails, "first_ms": first, "p50_ms": pct(&xs, 50.0), "p95_ms": pct(&xs, 95.0), "min_ms": pct(&xs, 0.0), "max_ms": pct(&xs, 100.0)})
        });
        i += 1;
    }
    Ok(Value::Object(out))
}

fn poll(args: &[String]) -> Result<Value> {
    let url = args.get(1).context("usage: bench poll URL --secs S [--every E]")?;
    let secs = num(args, "--secs", 600.0)?;
    let every = num(args, "--every", 2.0)?.max(0.2);
    let method = flag(args, "--method").unwrap_or("getblockcount").to_string();
    let ag = agent(Duration::from_secs(10));
    let start = Instant::now();
    let t_start = unix();
    let (mut ok, mut fail) = (0u64, 0u64);
    let mut last_ok = unix();
    let mut max_gap = 0.0f64;
    let mut last_tick = unix();
    let mut max_tick_gap = 0.0f64;
    while start.elapsed().as_secs_f64() < secs {
        let now = unix();
        // A tick far beyond `every` means the process was frozen (Doze, a suspended CPU).
        max_tick_gap = max_tick_gap.max(now - last_tick);
        last_tick = now;
        match call(&ag, url, &method) {
            Ok(()) => {
                ok += 1;
                max_gap = max_gap.max(unix() - last_ok);
                last_ok = unix();
            }
            Err(_) => fail += 1,
        }
        std::thread::sleep(Duration::from_secs_f64(every));
    }
    max_gap = max_gap.max(unix() - last_ok);
    Ok(json!({"start_unix": r3(t_start), "end_unix": r3(unix()), "every_s": every, "ok": ok, "fail": fail, "max_ok_gap_s": r3(max_gap), "max_tick_gap_s": r3(max_tick_gap)}))
}

fn probe(args: &[String]) -> Result<Value> {
    let url = args.get(1).context("usage: bench probe URL [--timeout S]")?;
    let timeout = num(args, "--timeout", 180.0)?;
    let method = flag(args, "--method").unwrap_or("getblockcount").to_string();
    let ag = agent(Duration::from_secs(2));
    let start = Instant::now();
    let mut first_fail = None;
    while start.elapsed().as_secs_f64() < timeout {
        let ok = call(&ag, url, &method).is_ok();
        let now = unix();
        match (ok, first_fail) {
            (false, None) => first_fail = Some(now),
            (true, Some(f)) => return Ok(json!({"first_fail_unix": r3(f), "recovered_unix": r3(now), "outage_s": r3(now - f)})),
            _ => {}
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(json!({"first_fail_unix": first_fail.map(r3), "recovered_unix": null, "timeout_s": timeout}))
}

fn privacy(args: &[String]) -> Result<Value> {
    let url = args.get(1).context("usage: bench privacy URL [--n N]")?;
    let n = num(args, "--n", 5.0)?.max(1.0) as usize;
    let configured = std::env::var("SOCKS_PROXY").is_ok_and(|s| !s.trim().is_empty()) || std::env::var("PRIVACY").is_ok_and(|p| p != "off");
    if !configured {
        return Ok(json!({"measured": false, "note": "not measured: no Tor/Nym sidecar (SOCKS_PROXY) or PRIVACY layer configured"}));
    }
    let mode = crate::net::init()?;
    if mode == crate::net::Mode::Direct {
        return Ok(json!({"measured": false, "note": "not measured: the privacy layer is off in this build or config"}));
    }
    let t = Instant::now();
    let first = crate::net::agent().get(url.as_str()).call().map(|_| ms(t.elapsed()));
    let mut xs = vec![];
    for _ in 0..n {
        let t = Instant::now();
        if crate::net::agent().get(url.as_str()).call().is_ok() {
            xs.push(ms(t.elapsed()));
        }
    }
    Ok(json!({"measured": !xs.is_empty(), "mode": format!("{mode:?}"), "first_ms": first.ok(), "n": xs.len(), "p50_ms": pct(&xs, 50.0), "p95_ms": pct(&xs, 95.0)}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles() {
        assert_eq!(pct(&[], 50.0), 0.0);
        assert_eq!(pct(&[3.0, 1.0, 2.0], 50.0), 2.0);
        assert_eq!(pct(&[3.0, 1.0, 2.0], 0.0), 1.0);
        assert_eq!(pct(&[3.0, 1.0, 2.0], 100.0), 3.0);
    }

    #[test]
    fn checkpoint_fixture_is_true() {
        let v = checkpoint_verify();
        assert_eq!(v["true"], v["n"], "every synthetic span verifies");
    }

    #[cfg(feature = "miner")]
    #[test]
    fn solver_runs_and_solutions_verify() {
        let (v, _) = equihash(2.0, 1.0);
        assert!(v["runs"].as_u64().unwrap() >= 1);
        let mut found = vec![];
        let h = header_verify(&mut found);
        assert_eq!(h["invalid"], 0);
        assert!(h["n"].as_u64().unwrap() >= 50);
    }
}
