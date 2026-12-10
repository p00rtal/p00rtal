//! One exclusive lock on a worker's **data directory**, held for the life of the process.
//!
//! A worker keeps state that lives in its memory between writes: the journal's chain tag
//! (src/journal.rs), the payment store and the paid book (src/payrec.rs, src/dispute.rs), each
//! rewritten whole from the process's own copy. A second process on the same directory forks the
//! journal's MAC chain (every later start then refuses it) and drops the first one's payment
//! records, which can pay a fill twice. So:
//!
//! - **The data directory** is `LP_DATA`, by default `lp-<NAME>` next to STATE (the name is
//!   older than the lock: every role has one now, and only an LP keeps payments in it).
//! - **The lock** is an exclusive `flock` on `<data directory>/lock`, taken without waiting and
//!   never released: the kernel drops it when the process exits, however it exits. The file
//!   holds the owner's process id, for the error message only.
//! - **Who takes it** (`main.rs`, `Access`): every long-running role must hold it and refuses to
//!   start without it. A one-shot that only adds a journal record (`open`, `intent`,
//!   `front-offer`) takes it when it is free; beside a running worker it does its work and
//!   leaves the journal alone. Every other one-shot (`status`, `report`, `balance`, `inflight`,
//!   the sweeps, …) reads only and never asks for it.
//!
//! The lock is advisory: it stops a second `p00r-worker`, not another program.

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// The data directory of the worker called `name`: `LP_DATA`, else `lp-<name>` next to STATE.
pub fn data_dir(name: &str) -> PathBuf {
    std::env::var("LP_DATA").map(PathBuf::from).unwrap_or_else(|_| Path::new(&crate::env("STATE", "sim/state/eth.json")).with_file_name(format!("lp-{name}")))
}

/// Why a lock was not taken.
#[derive(Debug)]
pub enum Refused {
    /// Another process holds it (its process id, when the lock file names one).
    Busy { dir: PathBuf, pid: Option<u32> },
    /// The directory or the lock file can't be created or opened.
    Io { dir: PathBuf, why: String },
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::Busy { dir, pid } => write!(
                f,
                "the data directory {} is in use by another p00r-worker process{}: two processes on one data directory fork the journal and can pay a fill twice. Stop the other one first, or give this one its own NAME and LP_DATA",
                dir.display(),
                pid.map(|p| format!(" (pid {p})")).unwrap_or_default()
            ),
            Refused::Io { dir, why } => write!(f, "the data directory {} can't be locked: {why}", dir.display()),
        }
    }
}

impl std::error::Error for Refused {}

/// An exclusive lock on one data directory, released when dropped (or when the process exits).
pub struct DirLock {
    _file: std::fs::File,
}

impl DirLock {
    /// Takes the lock on `dir` (created 0700 if missing) without waiting.
    pub fn acquire(dir: &Path) -> std::result::Result<Self, Refused> {
        use std::io::{Read, Seek, Write};
        let io = |e: std::io::Error| Refused::Io { dir: dir.to_path_buf(), why: e.to_string() };
        if !dir.exists() {
            let mut b = std::fs::DirBuilder::new();
            b.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                b.mode(0o700);
            }
            b.create(dir).map_err(io)?;
        }
        let mut o = std::fs::OpenOptions::new();
        o.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut file = o.open(dir.join("lock")).map_err(io)?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: `flock` on a file descriptor this function owns; no memory is passed.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
                    let mut s = String::new();
                    let _ = file.read_to_string(&mut s);
                    return Err(Refused::Busy { dir: dir.to_path_buf(), pid: s.trim().parse().ok() });
                }
                return Err(io(e));
            }
        }
        // Ours: name the owner for the other process's error message.
        let _ = file.set_len(0);
        let _ = file.rewind();
        let _ = writeln!(file, "{}", std::process::id());
        Ok(Self { _file: file })
    }
}

/// The locks this process holds, by canonical directory, until it exits.
static HELD: Mutex<Vec<(PathBuf, DirLock)>> = Mutex::new(Vec::new());

/// Takes the lock on `dir` for the rest of the process's life. Taking it again from the same
/// process is a no-op (a role that restarts its loop, the house bot's four roles).
pub fn hold(dir: &Path) -> std::result::Result<(), Refused> {
    let mut held = HELD.lock().unwrap_or_else(|e| e.into_inner());
    let key = |d: &Path| d.canonicalize().unwrap_or_else(|_| d.to_path_buf());
    if dir.exists() && held.iter().any(|(d, _)| *d == key(dir)) {
        return Ok(());
    }
    let lock = DirLock::acquire(dir)?;
    held.push((key(dir), lock));
    Ok(())
}

/// [`hold`] for a role that can't run without it, as an error that says what to do.
pub fn hold_or_fail(dir: &Path) -> Result<()> {
    hold(dir).map_err(anyhow::Error::from).context("refusing to start")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("p00r-datalock-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// B1: a second lock on the same directory is refused, with the owner's process id and what
    /// to do; a dropped lock (a process that exited) is free again.
    #[test]
    fn a_second_lock_on_the_directory_is_refused() {
        let d = tmp("second");
        let first = DirLock::acquire(&d).expect("the first lock");
        let e = match DirLock::acquire(&d) {
            Ok(_) => panic!("a second lock was granted"),
            Err(e) => e,
        };
        assert!(matches!(&e, Refused::Busy { pid: Some(p), .. } if *p == std::process::id()), "{e:?}");
        let msg = e.to_string();
        assert!(msg.contains("in use by another p00r-worker process") && msg.contains("Stop the other one first"), "{msg}");
        drop(first);
        // Another test may be between fork and exec with a copy of our descriptor (it closes on
        // exec), so the lock can outlive the drop by a moment: ask as a restarting worker does.
        let mut again = DirLock::acquire(&d);
        for _ in 0..40 {
            if again.is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
            again = DirLock::acquire(&d);
        }
        again.expect("free again once the owner is gone");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The same process may ask again (the role loop restarts, the house bot's roles).
    #[test]
    fn hold_is_idempotent_in_one_process_and_exclusive_to_it() {
        let d = tmp("hold");
        hold(&d).unwrap();
        hold(&d).unwrap();
        hold_or_fail(&d.join(".")).unwrap();
        assert!(matches!(DirLock::acquire(&d), Err(Refused::Busy { .. })), "nobody else gets it while we live");
    }

    /// A second process, not just a second handle: the test binary runs itself as the child.
    #[test]
    fn a_second_process_is_refused_and_a_dead_owner_frees_the_lock() {
        if let Ok(dir) = std::env::var("P00R_TEST_LOCK_CHILD") {
            // The child: try once, report through the exit code.
            std::process::exit(match hold(Path::new(&dir)) {
                Ok(()) => 0,
                Err(Refused::Busy { .. }) => 7,
                Err(_) => 9,
            });
        }
        let d = tmp("process");
        let child = |d: &Path| {
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "datalock::tests::a_second_process_is_refused_and_a_dead_owner_frees_the_lock", "--nocapture", "--test-threads=1"])
                .env("P00R_TEST_LOCK_CHILD", d)
                .status()
                .unwrap()
                .code()
        };
        let own = DirLock::acquire(&d).unwrap();
        assert_eq!(child(&d), Some(7), "the second process must be refused as busy");
        drop(own);
        // A few tries: a process another test is starting may hold a copy of the descriptor
        // until its exec.
        let freed = (0..10).any(|_| child(&d) == Some(0));
        assert!(freed, "with the owner gone the lock is free, though its file remains");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_unwritable_place_is_an_io_refusal_not_busy() {
        let e = match DirLock::acquire(Path::new("/proc/p00r-no-such-dir/x")) {
            Ok(_) => panic!("locked a directory that can't exist"),
            Err(e) => e,
        };
        assert!(matches!(e, Refused::Io { .. }), "{e:?}");
    }
}
