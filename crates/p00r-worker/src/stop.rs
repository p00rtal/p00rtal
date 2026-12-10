//! Stopping on SIGTERM and SIGINT (roadmap F27).
//!
//! In a container the worker is PID 1, and the kernel drops a signal PID 1 has no handler for:
//! without one, `podman stop` waited its 10 s and then killed the worker. A long-running role now
//! installs a handler that only sets a flag; a watchdog thread sees it within 50 ms and ends
//! the process, whatever step a role is in:
//!
//! - **Sends in flight finish first.** Each EVM send holds a [`Busy`] guard from before it signs
//!   until its budget is settled. The watchdog waits for every guard to drop, at most
//!   `STOP_GRACE_SECS` (default 8, under podman's 10). A send that starts after the signal
//!   refuses before it signs: nothing half-sent.
//! - **A receipt that doesn't come in time is abandoned safely.** With under 2 s of the grace
//!   left, a wait for a receipt gives up as a timeout does: the budget counts the worst case
//!   (the transaction may still be mined), and the next start reads its nonce as pending.
//! - **Everything else stops where it is**, as after a crash, which every role already
//!   survives: the LP's payments are stored before they are broadcast (src/payrec.rs), the
//!   journals and ledgers are written whole (a temporary file renamed), and every round
//!   re-reads the chain.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

static STOP: AtomicBool = AtomicBool::new(false);
static SEEN: OnceLock<Instant> = OnceLock::new();
static BUSY: AtomicUsize = AtomicUsize::new(0);

/// How long the watchdog waits for sends in flight (`STOP_GRACE_SECS`, default 8).
pub fn grace() -> Duration {
    Duration::from_secs(std::env::var("STOP_GRACE_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(8))
}

/// Installs the handlers (SIGTERM, SIGINT) and starts the watchdog.
pub fn install() -> anyhow::Result<()> {
    extern "C" fn on_signal(_: libc::c_int) {
        STOP.store(true, SeqCst); // async-signal-safe: one atomic store
    }
    for sig in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: a zeroed sigaction with an empty mask and a handler that only stores an atomic.
        let ok = unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
            sa.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(sig, &sa, std::ptr::null_mut()) == 0
        };
        anyhow::ensure!(ok, "sigaction({sig}): {}", std::io::Error::last_os_error());
    }
    std::thread::Builder::new().name("stop".into()).spawn(|| {
        while !requested() {
            std::thread::sleep(Duration::from_millis(50));
        }
        finish()
    })?;
    Ok(())
}

/// Waits for the sends in flight (at most the grace), then ends the process.
fn finish() -> ! {
    let seen = *SEEN.get_or_init(Instant::now);
    let grace = grace();
    let n = BUSY.load(SeqCst);
    crate::log_line("stop", &format!("stopping on a signal{}", if n > 0 { format!(": waiting for {n} send(s) in flight") } else { String::new() }));
    while BUSY.load(SeqCst) > 0 && seen.elapsed() < grace {
        std::thread::sleep(Duration::from_millis(20));
    }
    let n = BUSY.load(SeqCst);
    if n > 0 {
        crate::log_line("stop", &format!("WARNING {n} send(s) still in flight after {} s: exiting anyway", grace.as_secs()));
    }
    std::process::exit(0)
}

/// Whether a stop was asked for.
pub fn requested() -> bool {
    STOP.load(SeqCst)
}

/// Whether a wait for a receipt should give up now: stopping, with under 2 s of the grace left.
pub fn overdue() -> bool {
    requested() && SEEN.get().is_some_and(|t| t.elapsed() + Duration::from_secs(2) >= grace())
}

/// Held while a send is in flight: the watchdog waits for it (up to the grace).
pub struct Busy(());

impl Drop for Busy {
    fn drop(&mut self) {
        BUSY.fetch_sub(1, SeqCst);
    }
}

/// A guard for a send, or `None` once a stop was asked for (then the send must not start).
pub fn busy() -> Option<Busy> {
    BUSY.fetch_add(1, SeqCst);
    let b = Busy(());
    if requested() {
        return None; // drops `b`
    }
    Some(b)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    /// Runs the test `name` of this binary in a child process with `env`, waits for it to print
    /// "ready", sends it SIGTERM after `after`, and returns (exit code, seconds from the signal).
    pub(crate) fn signal_child(name: &str, env: &[(&str, &str)], after: Duration) -> (Option<i32>, f64) {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args([name, "--exact", "--nocapture", "--test-threads=1"]).env("P00R_STOP_CHILD", "1").stdout(Stdio::piped()).stderr(Stdio::inherit());
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        loop {
            line.clear();
            assert!(out.read_line(&mut line).unwrap() > 0, "the child ended before it was ready");
            if line.trim_end().ends_with("ready") {
                break;
            }
        }
        std::thread::spawn(move || std::io::copy(&mut out, &mut std::io::sink()));
        std::thread::sleep(after);
        let t = Instant::now();
        assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGTERM) }, 0);
        let status = child.wait().unwrap();
        (status.code(), t.elapsed().as_secs_f64())
    }

    pub(crate) fn is_child() -> bool {
        std::env::var("P00R_STOP_CHILD").is_ok()
    }

    /// The child: a role blocked in a long step, and a send in flight for 1.5 s more.
    #[test]
    fn child_blocked_with_a_send_in_flight() {
        if !is_child() {
            return;
        }
        install().unwrap();
        let g = busy().expect("not stopping yet");
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(1500));
            drop(g);
        });
        println!("ready");
        std::thread::sleep(Duration::from_secs(60)); // a step that would outlast podman's 10 s
        panic!("still running a minute after SIGTERM");
    }

    #[test]
    fn sigterm_ends_the_process_after_the_send_in_flight() {
        if is_child() {
            return;
        }
        let (code, secs) = signal_child("stop::tests::child_blocked_with_a_send_in_flight", &[], Duration::from_millis(200));
        assert_eq!(code, Some(0), "a clean exit, not killed by the signal");
        assert!(secs >= 1.0, "it waited for the send in flight ({secs:.2} s)");
        assert!(secs < 4.0, "and no longer ({secs:.2} s)");
    }
}
