//! Retention of per-fill Zcash details (F28 Q9, `DESIGN-beta-data-v0.1.md` §0): once a fill is
//! settled or released (expired, voided, slashed) **plus a 4-day buffer**, the worker's stores
//! drop what links it to its Zcash payment: the paid book keeps only the payment tag and fill
//! (replay challenges need them), the journal is compacted (src/journal.rs), and the fronter's
//! openings, the claim kits, the replicated payment records and the verifier's dispute
//! responses are deleted.
//!
//! - **When a fill is done.** A role's pass reads the status of every fill its stores still
//!   name; the first pass that finds one no longer reserved marks it with that UTC day
//!   (`done-<NAME>.p00rs` in the data directory, sealed: fill id and day, nothing finer). A
//!   mark is never earlier than the settlement, and its fill is pruned once
//!   `today > day + BUFFER_DAYS`, so at least 4 whole days after it. A mark goes once no store
//!   names its fill any more.
//! - **How often.** At most once per `PRUNE_EVERY` seconds (default 3600) per role; a fill
//!   whose status can't be read is skipped until the next pass.

use crate::journal::{Journal, Sealer, read_sealed, write_sealed};
use anyhow::{Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Days kept after a fill is done: a dispute answer can still be asked for in this window.
pub const BUFFER_DAYS: u64 = 4;

/// Today's UTC day (wall clock: retention is real time, not the chain's).
pub fn today() -> u64 {
    crate::journal::utc_day(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0))
}

/// A store holding per-fill details (fill ids are decimal strings).
pub trait FillStore {
    /// The fills whose details it still holds.
    fn fills(&self) -> Result<BTreeSet<String>>;
    /// Drops the details of the fills in `gone`; returns how many entries changed.
    fn drop_fills(&mut self, gone: &BTreeSet<String>) -> Result<usize>;
}

impl FillStore for crate::journal::OpeningStore {
    fn fills(&self) -> Result<BTreeSet<String>> {
        Ok(crate::journal::OpeningStore::fills(self))
    }
    fn drop_fills(&mut self, gone: &BTreeSet<String>) -> Result<usize> {
        crate::journal::OpeningStore::drop_fills(self, gone)
    }
}

/// The journal as a store: compaction redacts the records of gone fills.
pub struct JournalStore<'a>(pub &'a Journal);

impl FillStore for JournalStore<'_> {
    fn fills(&self) -> Result<BTreeSet<String>> {
        self.0.open_fills()
    }
    fn drop_fills(&mut self, gone: &BTreeSet<String>) -> Result<usize> {
        self.0.compact(gone)
    }
}

/// One file per fill in a directory, named `<prefix><fill>.<ext>` (claim kits, replicated
/// payment records, dispute responses): a gone fill's files are deleted.
pub struct FillFiles {
    pub dir: PathBuf,
    pub prefix: String,
    pub exts: &'static [&'static str],
}

impl FillFiles {
    fn entries(&self) -> Vec<(String, PathBuf)> {
        let Ok(rd) = std::fs::read_dir(&self.dir) else { return vec![] };
        rd.flatten()
            .filter_map(|e| {
                let p = e.path();
                let name = p.file_name()?.to_str()?;
                let (stem, ext) = name.rsplit_once('.')?;
                let fill = stem.strip_prefix(&self.prefix)?;
                (self.exts.contains(&ext) && !fill.is_empty() && fill.bytes().all(|b| b.is_ascii_digit())).then(|| (fill.to_string(), p.clone()))
            })
            .collect()
    }
}

impl FillStore for FillFiles {
    fn fills(&self) -> Result<BTreeSet<String>> {
        Ok(self.entries().into_iter().map(|(f, _)| f).collect())
    }
    fn drop_fills(&mut self, gone: &BTreeSet<String>) -> Result<usize> {
        let mut n = 0;
        for (f, p) in self.entries() {
            if gone.contains(&f) {
                std::fs::remove_file(&p).with_context(|| p.display().to_string())?;
                n += 1;
            }
        }
        Ok(n)
    }
}

const DONE_AAD: &[u8] = b"p00rtal-done-v1";

/// The day each fill was first seen done, sealed.
pub struct DoneBook {
    path: PathBuf,
    sealer: Sealer,
    map: BTreeMap<String, u64>,
}

impl DoneBook {
    pub fn open(path: PathBuf, sealer: Sealer) -> Result<Self> {
        let map = match read_sealed(&path, &sealer, DONE_AAD)? {
            Some(pt) => serde_json::from_slice(&pt).context("done book: not JSON")?,
            None => BTreeMap::new(),
        };
        let s = Self { path, sealer, map };
        if s.sealer.take_legacy_used() {
            s.save()?; // PQ5: re-sealed once under the new key
        }
        Ok(s)
    }

    pub fn default_path(name: &str) -> PathBuf {
        crate::datalock::data_dir(name).join(format!("done-{name}.p00rs"))
    }

    fn save(&self) -> Result<()> {
        write_sealed(&self.path, &self.sealer, DONE_AAD, &serde_json::to_vec(&self.map)?)
    }

    #[cfg(test)]
    pub fn day(&self, fill: &str) -> Option<u64> {
        self.map.get(fill).copied()
    }
}

/// What one pass did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub marked: usize,
    pub dropped: usize,
}

/// One pass over `stores`: mark the fills `terminal` says are done (`None`: unknown, skip),
/// drop the details of those past the buffer, forget marks no store needs.
pub fn pass(done: &mut DoneBook, stores: &mut [&mut dyn FillStore], today: u64, terminal: &mut dyn FnMut(&str) -> Option<bool>) -> Result<Report> {
    let mut named = BTreeSet::new();
    for s in stores.iter() {
        named.extend(s.fills()?);
    }
    let mut r = Report::default();
    for f in &named {
        if !done.map.contains_key(f) && terminal(f) == Some(true) {
            done.map.insert(f.clone(), today);
            r.marked += 1;
        }
    }
    let gone: BTreeSet<String> = done.map.iter().filter(|(_, d)| today > **d + BUFFER_DAYS).map(|(f, _)| f.clone()).collect();
    let mut still = BTreeSet::new();
    for s in stores.iter_mut() {
        if !gone.is_empty() {
            r.dropped += s.drop_fills(&gone)?;
        }
        still.extend(s.fills()?);
    }
    let before = done.map.clone();
    done.map.retain(|f, _| still.contains(f));
    if done.map != before || r.marked > 0 {
        done.save()?;
    }
    Ok(r)
}

/// A role's pruning schedule: its done book and the time of its last pass.
pub struct Pruner {
    pub done: DoneBook,
    every: Duration,
    last: Option<Instant>,
}

impl Pruner {
    pub fn new(done: DoneBook) -> Result<Self> {
        let every = Duration::from_secs(crate::env("PRUNE_EVERY", "3600").parse().context("PRUNE_EVERY")?);
        Ok(Self { done, every, last: None })
    }

    /// True at most once per `PRUNE_EVERY`.
    pub fn due(&mut self) -> bool {
        if self.last.is_some_and(|t| t.elapsed() < self.every) {
            return false;
        }
        self.last = Some(Instant::now());
        true
    }
}

/// The file a legacy plain store is migrated from: read it, write the sealed store, then remove
/// it (in that order: a crash in between leaves both, and the next start finishes the job).
pub fn remove_migrated(plain: &Path) -> Result<()> {
    match std::fs::remove_file(plain) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| plain.display().to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evmkey::HotKey;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("p00r-prune-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn sealer(p: &str) -> Sealer {
        Sealer::from_key(&HotKey::from_bytes(&[5u8; 32]), p)
    }

    /// A fill is dropped only after `BUFFER_DAYS` whole days past the day it was first seen
    /// done; a live fill or one whose status can't be read is kept.
    #[test]
    fn fills_go_four_days_after_they_are_done() {
        let d = tmp("pass");
        let kits = d.join("kits");
        std::fs::create_dir_all(&kits).unwrap();
        for f in ["1", "2", "3"] {
            std::fs::write(kits.join(format!("fill-{f}.p00rk")), "x").unwrap();
        }
        std::fs::write(kits.join("fill-x.p00rk"), "not a fill").unwrap();
        std::fs::write(kits.join("payer.json"), "{}").unwrap();
        let mut files = FillFiles { dir: kits.clone(), prefix: "fill-".into(), exts: &["p00rk", "json"] };
        let mut done = DoneBook::open(d.join("done.p00rs"), sealer("done")).unwrap();
        // 1 settled, 2 live, 3 unknown (RPC down).
        let mut status = |f: &str| match f {
            "1" => Some(true),
            "2" => Some(false),
            _ => None,
        };
        let day0 = 20_000;
        assert_eq!(pass(&mut done, &mut [&mut files], day0, &mut status).unwrap(), Report { marked: 1, dropped: 0 });
        for day in day0..=day0 + BUFFER_DAYS {
            assert_eq!(pass(&mut done, &mut [&mut files], day, &mut status).unwrap().dropped, 0, "day {day}: within the buffer");
        }
        // The mark survives a restart.
        let mut done = DoneBook::open(d.join("done.p00rs"), sealer("done")).unwrap();
        assert_eq!(done.day("1"), Some(day0));
        assert_eq!(pass(&mut done, &mut [&mut files], day0 + BUFFER_DAYS + 1, &mut status).unwrap().dropped, 1);
        assert_eq!(files.fills().unwrap(), ["2".to_string(), "3".to_string()].into());
        assert_eq!(done.day("1"), None, "the mark goes with the last store naming the fill");
        assert!(kits.join("payer.json").exists() && kits.join("fill-x.p00rk").exists(), "other files are left alone");
        assert!(!std::fs::read_to_string(d.join("done.p00rs")).unwrap().contains("20000"), "sealed");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn pruner_runs_at_most_once_per_period() {
        let d = tmp("every");
        let mut p = Pruner::new(DoneBook::open(d.join("done.p00rs"), sealer("done")).unwrap()).unwrap();
        assert!(p.due());
        assert!(!p.due());
        std::fs::remove_dir_all(d).unwrap();
    }
}
