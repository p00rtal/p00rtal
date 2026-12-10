//! The end of the demo's run (roadmap A12e, DECISIONS 2026-12-01): one setting, `RUN_ENDS_AT`
//! (unix seconds), read by the faucet and by the worker, so the house stops starting new work when
//! the attested dispute verifier's run is over.
//!
//! The deploy (`infra/evm-private/basetest.sh`) writes it as the escrow's deploy time +
//! `VERIFIER_RUN` (30 days), in the addresses file (`runEndsAt`) and as a `RUN_ENDS_AT=` line,
//! and checks it against the verifier's `expiresAt` on chain. After `expiresAt` every open
//! challenge wins, true statements included, so from `RUN_ENDS_AT` on:
//! - the faucet gives no new codes and no payouts;
//! - the activity bot (the `user` role) opens no new offers;
//! - the LP reserves no new fills (fills already reserved are paid, claimed and settled);
//! - the poster, the watchers and the dispute verifier's attesters keep running, unchanged, until
//!   every open fill and challenge has settled.
//!
//! `RUN_END_WARN_HOURS` (default 24; 0: none) logs one warning that long before. Unset or empty
//! `RUN_ENDS_AT`: no end (local chains and the sim). Client side, no dependency beyond the crate's.

use anyhow::{Context, Result, ensure};
use std::sync::atomic::{AtomicBool, Ordering};

/// Default hours of warning before the end.
pub const DEFAULT_WARN_HOURS: u64 = 24;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunEnd {
    /// Unix seconds; at and after it the run is over.
    pub ends_at: u64,
    /// Seconds before `ends_at` at which one warning is logged (0: none).
    pub warn_secs: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Running,
    /// Inside the warning window: this many seconds are left.
    Ending(u64),
    Ended,
}

impl RunEnd {
    /// `RUN_ENDS_AT` and `RUN_END_WARN_HOURS` from the environment.
    pub fn from_env() -> Result<Option<Self>> {
        Self::parse(std::env::var("RUN_ENDS_AT").ok().as_deref(), std::env::var("RUN_END_WARN_HOURS").ok().as_deref())
    }

    /// `ends_at`: unix seconds (unset or empty: no end); `warn_hours`: whole hours (default 24).
    pub fn parse(ends_at: Option<&str>, warn_hours: Option<&str>) -> Result<Option<Self>> {
        let Some(e) = ends_at.map(str::trim).filter(|e| !e.is_empty()) else { return Ok(None) };
        let ends_at: u64 = e.parse().context("RUN_ENDS_AT: unix seconds (the deploy's runEndsAt)")?;
        // Before 2001-09-09 (10 digits) it is a typo or milliseconds' cousin, not a deploy time.
        ensure!((1_000_000_000..10_000_000_000).contains(&ends_at), "RUN_ENDS_AT: {ends_at} is not a unix time in seconds");
        let h = match warn_hours.map(str::trim).filter(|h| !h.is_empty()) {
            None => DEFAULT_WARN_HOURS,
            Some(h) => h.parse().context("RUN_END_WARN_HOURS: whole hours")?,
        };
        ensure!(h <= 24 * 30, "RUN_END_WARN_HOURS: at most 720 (the run's 30 days)");
        Ok(Some(RunEnd { ends_at, warn_secs: h * 3600 }))
    }

    pub fn phase(&self, now: u64) -> Phase {
        if now >= self.ends_at {
            Phase::Ended
        } else if self.warn_secs > 0 && now + self.warn_secs >= self.ends_at {
            Phase::Ending(self.ends_at - now)
        } else {
            Phase::Running
        }
    }

    /// An error once the run is over (for one-shot commands): `refused` names what is refused.
    pub fn refuse(&self, now: u64, refused: &str) -> Result<()> {
        ensure!(self.phase(now) != Phase::Ended, "{}", ended_message(self.ends_at, refused));
        Ok(())
    }
}

/// The line a refusal carries: the end time and what stops.
pub fn ended_message(ends_at: u64, what: &str) -> String {
    format!("the demo's run ended at RUN_ENDS_AT={ends_at} (the attested verifier's 30 days): {what}")
}

fn hours(secs: u64) -> String {
    format!("{} h {:02} min", secs / 3600, secs % 3600 / 60)
}

/// One component's view of the end: answers "is the run over?" and logs one line at the
/// warning and one at the switch (each once per process).
#[derive(Debug, Default)]
pub struct Switch {
    run: Option<RunEnd>,
    warned: AtomicBool,
    ended: AtomicBool,
}

impl Switch {
    pub fn new(run: Option<RunEnd>) -> Self {
        Switch { run, ..Default::default() }
    }

    pub fn run(&self) -> Option<RunEnd> {
        self.run
    }

    /// True at and after the end. `what` says what this component stops (e.g. "the activity bot
    /// opens no new offers"); `log` gets the warning once and the switch line once.
    pub fn ended(&self, now: u64, what: &str, log: impl FnOnce(String)) -> bool {
        let Some(r) = self.run else { return false };
        match r.phase(now) {
            Phase::Running => false,
            Phase::Ending(left) => {
                if !self.warned.swap(true, Ordering::SeqCst) {
                    log(format!("WARNING the demo's run ends in {} (RUN_ENDS_AT={}): then {what}", hours(left), r.ends_at));
                }
                false
            }
            Phase::Ended => {
                if !self.ended.swap(true, Ordering::SeqCst) {
                    log(format!("run over: {}; what is in flight still settles", ended_message(r.ends_at, what)));
                }
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const END: u64 = 1_800_000_000;

    #[test]
    fn parse_the_setting() {
        assert_eq!(RunEnd::parse(None, None).unwrap(), None);
        assert_eq!(RunEnd::parse(Some(" "), Some("3")).unwrap(), None, "empty: no end");
        assert_eq!(RunEnd::parse(Some("1800000000"), None).unwrap(), Some(RunEnd { ends_at: END, warn_secs: 24 * 3600 }));
        assert_eq!(RunEnd::parse(Some("1800000000"), Some("6")).unwrap().unwrap().warn_secs, 6 * 3600);
        assert_eq!(RunEnd::parse(Some("1800000000"), Some("0")).unwrap().unwrap().warn_secs, 0);
        for bad in ["soon", "-1", "2592000", "1800000000000"] {
            assert!(RunEnd::parse(Some(bad), None).is_err(), "{bad}");
        }
        assert!(RunEnd::parse(Some("1800000000"), Some("1h")).is_err());
        assert!(RunEnd::parse(Some("1800000000"), Some("721")).is_err());
    }

    #[test]
    fn phases_and_one_line_each() {
        let r = RunEnd { ends_at: END, warn_secs: 3600 };
        assert_eq!(r.phase(END - 3601), Phase::Running);
        assert_eq!(r.phase(END - 3600), Phase::Ending(3600));
        assert_eq!(r.phase(END - 1), Phase::Ending(1));
        assert_eq!(r.phase(END), Phase::Ended);
        assert!(r.refuse(END - 1, "x").is_ok());
        let e = r.refuse(END, "no new codes").unwrap_err().to_string();
        assert!(e.contains("RUN_ENDS_AT=1800000000") && e.contains("no new codes"), "{e}");

        let s = Switch::new(Some(r));
        let lines = RefCell::new(vec![]);
        let log = |l: String| lines.borrow_mut().push(l);
        assert!(!s.ended(END - 7200, "the bot stops", log));
        assert!(!s.ended(END - 1800, "the bot stops", log));
        assert!(!s.ended(END - 60, "the bot stops", log));
        assert!(s.ended(END, "the bot stops", log));
        assert!(s.ended(END + 99, "the bot stops", log));
        let lines = lines.into_inner();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].starts_with("WARNING the demo's run ends in 0 h 30 min (RUN_ENDS_AT=1800000000): then the bot stops"), "{}", lines[0]);
        assert!(lines[1].starts_with("run over: the demo's run ended at RUN_ENDS_AT=1800000000"), "{}", lines[1]);

        // No setting: never over, never a line.
        let off = Switch::new(None);
        assert!(!off.ended(u64::MAX, "x", |_| panic!("no line without RUN_ENDS_AT")));
    }
}
