//! Repeated SSH login failures (drill K2): **counted, never sourced.**
//!
//! `install.sh --harden` runs `p00r-sshwatch.service` as root every 5 min. The service pipes
//! the last hour of sshd's journal into `p00r-worker sshwatch FILE`. This command counts the
//! lines that record a failed login and writes only the count, the window and the time to FILE
//! (`/run/p00r-sshwatch/failures.json`, 0640 root:p00r). It keeps no address, user name, port or
//! key fingerprint. The lines are read in memory and dropped (POLICY-no-ip-records-v0.1). After
//! `--harden`, SSH comes only over the onion, so sshd sees 127.0.0.1 anyway.
//!
//! The worker's alert thread (src/notify.rs, so it runs while the chains are down too) reads
//! FILE (`SSHWATCH_FILE`) at most once a minute. When the count reaches `SSH_FAIL_ALERT`
//! (default 20 in the hour), it sends one [`notify::Event::SshFailures`] alert per window through
//! the owner's configured channels. The window last alerted is kept next to STATE
//! (`sshwatch-alerted`), so a worker that restarts doesn't repeat it. The alert says only
//! "repeated SSH login failures"; the count goes to the worker's own log.

use crate::notify;
use anyhow::{Context, Result};
use std::io::BufRead;
use std::path::Path;
use std::sync::Mutex;

/// Phrases of sshd's own log lines (OpenSSH 9.x at LogLevel INFO and VERBOSE) that record a
/// failed attempt. Each matching line counts once; the count is a rough measure, not a number
/// of attackers.
pub const MARKERS: &[&str] = &[
    "Failed password",
    "Failed publickey",
    "Failed keyboard-interactive",
    "Failed none",
    "Invalid user ",
    "maximum authentication attempts exceeded",
    "Connection closed by authenticating user",
    "Connection closed by invalid user",
    "Disconnected from authenticating user",
];

pub const WINDOW_SECS: u64 = 3600;

/// The number of failure lines in `r`. A line that matches several markers counts once, and
/// "Failed … for invalid user X" is skipped: its "Invalid user X" line already counted.
pub fn count<R: BufRead>(r: R) -> u64 {
    r.lines()
        .map_while(|l| l.ok())
        .filter(|l| !(l.contains("Failed") && l.contains("for invalid user")))
        .filter(|l| MARKERS.iter().any(|m| l.contains(m)))
        .count() as u64
}

/// `p00r-worker sshwatch FILE`: count stdin's failure lines and write only the count.
pub fn record(file: &Path) -> Result<u64> {
    let now = unix_now();
    let n = count(std::io::stdin().lock());
    let body = serde_json::json!({"failures": n, "window_secs": WINDOW_SECS, "at": now}).to_string();
    let dir = file.parent().context("SSHWATCH file has no directory")?;
    let name = file.file_name().and_then(|s| s.to_str()).context("SSHWATCH file name")?;
    crate::limits::write_private(dir, name, &body)?;
    Ok(n)
}

/// The alert decision: `Some((count, window key))` when FILE is fresh (written within two
/// windows of `now`) and its count is at or above `threshold`.
pub fn over(body: &str, threshold: u64, now: u64) -> Option<(u64, u64)> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    let n = v["failures"].as_u64()?;
    let at = v["at"].as_u64()?;
    let w = v["window_secs"].as_u64().unwrap_or(WINDOW_SECS).max(1);
    (n >= threshold && at + 2 * w >= now && at <= now + 300).then_some((n, at / w))
}

static LAST: Mutex<u64> = Mutex::new(0);

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// `p00r-worker sshwatch --check`: FILE's count against the threshold, and when it is reached,
/// the alert through every configured backend now (the owner's check that the alert works).
pub fn check() -> Result<()> {
    let file = crate::env("SSHWATCH_FILE", "/run/p00r-sshwatch/failures.json");
    let body = std::fs::read_to_string(&file).with_context(|| format!("{file} (written by p00r-sshwatch.service)"))?;
    let threshold: u64 = crate::env("SSH_FAIL_ALERT", "20").parse().context("SSH_FAIL_ALERT")?;
    let now = unix_now();
    match over(&body, threshold.max(1), now) {
        Some((n, _)) => {
            println!("{n} SSH login failures in the last hour, threshold {threshold}: sending the alert");
            notify::send_now(notify::Event::SshFailures, &crate::env("NAME", "worker"))
        }
        None => {
            println!("below the threshold of {threshold}, or the count is stale: no alert ({body})");
            Ok(())
        }
    }
}

fn alerted_path() -> std::path::PathBuf {
    Path::new(&crate::env("STATE", "sim/state/eth.json")).with_file_name("sshwatch-alerted")
}

/// Called from the alert thread: at most once a minute, alert on FILE's count.
pub fn poll() {
    let now = unix_now();
    {
        let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
        if now < *last + 60 {
            return;
        }
        *last = now;
    }
    let file = crate::env("SSHWATCH_FILE", "/run/p00r-sshwatch/failures.json");
    let Ok(body) = std::fs::read_to_string(&file) else { return };
    let threshold: u64 = crate::env("SSH_FAIL_ALERT", "20").parse().unwrap_or(20).max(1);
    if let Some((n, key)) = over(&body, threshold, now) {
        let mark = alerted_path();
        if std::fs::read_to_string(&mark).ok().and_then(|s| s.trim().parse::<u64>().ok()) == Some(key) {
            return;
        }
        if let (Some(dir), Some(name)) = (mark.parent(), mark.file_name().and_then(|s| s.to_str())) {
            let _ = crate::limits::write_private(dir, name, &key.to_string());
        }
        crate::log_line("sshwatch", &format!("{n} SSH login failures in the last hour (threshold {threshold}): alerting the owner"));
        notify::alert(notify::Event::SshFailures, format!("ssh-failures-{key}"), None, None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = "\
Accepted publickey for op from 127.0.0.1 port 40000 ssh2: ED25519 SHA256:abc
Invalid user admin from 127.0.0.1 port 40002
Failed password for invalid user admin from 127.0.0.1 port 40002 ssh2
Failed password for op from 127.0.0.1 port 40004 ssh2
error: maximum authentication attempts exceeded for op from 127.0.0.1 port 40006 ssh2 [preauth]
Connection closed by authenticating user op 127.0.0.1 port 40008 [preauth]
Server listening on 0.0.0.0 port 22.
";

    #[test]
    fn ssh_failures_are_counted_never_sourced() {
        // Four: the accepted login and the listener don't count, and the invalid user's
        // password line is the same attempt as its "Invalid user" line.
        assert_eq!(count(LOG.as_bytes()), 4);
        let d = std::env::temp_dir().join(format!("p00r-sshwatch-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let body = serde_json::json!({"failures": count(LOG.as_bytes()), "window_secs": WINDOW_SECS, "at": 1}).to_string();
        let p = crate::limits::write_private(&d, "failures.json", &body).unwrap();
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(!text.contains("127.0.0.1") && !text.contains("op") && !text.contains("port"), "{text}");
        let keys: Vec<String> = serde_json::from_str::<serde_json::Value>(&text).unwrap().as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys, ["at", "failures", "window_secs"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn ssh_alert_fires_at_the_threshold_and_only_while_fresh() {
        let now = 10 * WINDOW_SECS;
        let body = |n: u64, at: u64| serde_json::json!({"failures": n, "window_secs": WINDOW_SECS, "at": at}).to_string();
        assert_eq!(over(&body(19, now), 20, now), None);
        assert_eq!(over(&body(20, now), 20, now), Some((20, 10)));
        assert_eq!(over(&body(50, now - 3 * WINDOW_SECS), 20, now), None, "stale");
        assert_eq!(over(&body(50, now + 3600), 20, now), None, "from the future");
        assert_eq!(over("not json", 20, now), None);
        // One alert key per window: the same window's later files share it.
        assert_eq!(over(&body(30, now + 60), 20, now + 60).map(|x| x.1), Some(10));
    }
}
