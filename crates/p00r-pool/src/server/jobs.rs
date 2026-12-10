//! Jobs from zebrad's getblocktemplate.
//!
//! - A **clean** job on every new `previousblockhash`; a non-clean refresh (same tip, fresh
//!   mempool and `curtime`) at most every `refresh_secs`, not on every `longpollid` change
//!   (zebrad changes it about every 5 s).
//! - All jobs of the current tip stay valid: a block found on an older template of the same tip
//!   is still a valid block. Jobs of the previous tip are credited for `grace_ms` after the tip
//!   changes, never submitted as blocks.
//! - Header commitment field: `chainhistoryroot` below NU5 (height 1 on p00rpriv), else
//!   `blockcommitmentshash` (zebrad 7's `lightclientroothash` carries the NU5 value at every
//!   height; infra/zcash-private README, "Template quirk").

use crate::proto::PREFIX_LEN;
use anyhow::{Context, Result, anyhow};
use serde_json::Value;
use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct Job {
    pub id: String,
    /// Tip sequence number: bumped on every new `previousblockhash`.
    pub tip: u64,
    pub clean: bool,
    pub height: u32,
    pub prev: String,
    pub prefix: [u8; PREFIX_LEN],
    /// Block target, big-endian.
    pub target: [u8; 32],
    /// compactsize(tx count) ‖ coinbase ‖ template transactions.
    pub txs: Vec<u8>,
    pub created: Instant,
}

/// Where a share's job stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Freshness {
    Current,
    /// Previous tip, inside the grace window: credited, never a block.
    Late,
    Stale,
}

#[derive(Default)]
pub struct Board {
    pub jobs: VecDeque<Arc<Job>>,
    pub tip: u64,
    pub tip_changed: Option<Instant>,
    /// False while zebrad doesn't answer (jobs are then refused as `not_ready`).
    pub ready: bool,
    next_id: u64,
    salt: u32,
}

impl Board {
    pub fn new() -> Self {
        let mut b = [0u8; 4];
        getrandom::getrandom(&mut b).expect("os rng");
        // Job ids differ across restarts, so a share for a job of the previous process is unknown.
        Self { salt: u32::from_le_bytes(b), ..Default::default() }
    }

    pub fn current(&self) -> Option<Arc<Job>> {
        if self.ready { self.jobs.back().cloned() } else { None }
    }

    pub fn find(&self, id: &str) -> Option<Arc<Job>> {
        self.jobs.iter().rev().find(|j| j.id == id).cloned()
    }

    pub fn freshness(&self, job: &Job, grace: Duration, now: Instant) -> Freshness {
        if job.tip == self.tip {
            Freshness::Current
        } else if job.tip + 1 == self.tip && self.tip_changed.is_some_and(|t| now.duration_since(t) <= grace) {
            Freshness::Late
        } else {
            Freshness::Stale
        }
    }

    /// Adds a job built from `w`; `new_tip` starts a new tip sequence. Returns the job.
    pub fn push(&mut self, w: Work, new_tip: bool, keep: usize) -> Arc<Job> {
        if new_tip || self.jobs.is_empty() {
            self.tip += 1;
            self.tip_changed = Some(Instant::now());
        }
        self.next_id += 1;
        let job = Arc::new(Job {
            id: format!("{:08x}{:x}", self.salt, self.next_id),
            tip: self.tip,
            clean: new_tip,
            height: w.height,
            prev: w.prev,
            prefix: w.prefix,
            target: w.target,
            txs: w.txs,
            created: Instant::now(),
        });
        self.jobs.push_back(job.clone());
        while self.jobs.len() > keep {
            self.jobs.pop_front();
        }
        self.ready = true;
        job
    }
}

/// The board plus a condition variable that wakes long polls on a new job.
#[derive(Default)]
pub struct Shared {
    pub board: Mutex<Board>,
    pub changed: Condvar,
}

/// The parts of a template a job needs.
pub struct Work {
    pub height: u32,
    pub prev: String,
    pub prefix: [u8; PREFIX_LEN],
    pub target: [u8; 32],
    pub txs: Vec<u8>,
}

fn unhex(s: &str) -> Result<Vec<u8>> {
    p00r_faucet::hex::decode(s).ok_or_else(|| anyhow!("bad hex in template"))
}

/// RPC hashes are in display (reversed) order; headers carry them in internal order.
fn display_hash(s: &str) -> Result<[u8; 32]> {
    let mut v = unhex(s)?;
    v.reverse();
    v.try_into().map_err(|_| anyhow!("hash is not 32 bytes"))
}

pub fn compactsize(n: usize, out: &mut Vec<u8>) {
    match n {
        0..=0xfc => out.push(n as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        _ => {
            out.push(0xfe);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
    }
}

/// Builds the header prefix and block body from a template (same layout as zminer).
pub fn work_from_template(t: &Value, nu5: u32) -> Result<Work> {
    let s = |k: &str| t[k].as_str().with_context(|| format!("template: no {k}"));
    let u = |k: &str| t[k].as_u64().with_context(|| format!("template: no {k}"));
    let roots = &t["defaultroots"];
    let height = u("height")? as u32;
    let mut prefix = Vec::with_capacity(PREFIX_LEN);
    prefix.extend_from_slice(&(u("version")? as u32).to_le_bytes());
    prefix.extend_from_slice(&display_hash(s("previousblockhash")?)?);
    prefix.extend_from_slice(&display_hash(roots["merkleroot"].as_str().context("template: no merkleroot")?)?);
    let commitment = if height < nu5 { "chainhistoryroot" } else { "blockcommitmentshash" };
    prefix.extend_from_slice(&display_hash(roots[commitment].as_str().with_context(|| format!("template: no {commitment}"))?)?);
    prefix.extend_from_slice(&(u("curtime")? as u32).to_le_bytes());
    let bits = u32::from_str_radix(s("bits")?, 16)?;
    prefix.extend_from_slice(&bits.to_le_bytes());
    let txs_json = t["transactions"].as_array().cloned().unwrap_or_default();
    let mut txs = Vec::new();
    compactsize(1 + txs_json.len(), &mut txs);
    txs.extend(unhex(t["coinbasetxn"]["data"].as_str().context("template: no coinbasetxn")?)?);
    for tx in &txs_json {
        txs.extend(unhex(tx["data"].as_str().context("template: tx without data")?)?);
    }
    Ok(Work {
        height,
        prev: s("previousblockhash")?.to_string(),
        prefix: prefix.try_into().map_err(|_| anyhow!("prefix length"))?,
        target: unhex(s("target")?)?.try_into().map_err(|_| anyhow!("target length"))?,
        txs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn template(height: u64, prev: &str) -> Value {
        json!({
            "version": 4, "previousblockhash": prev, "height": height, "curtime": 1_700_000_000u64, "bits": "200fffff",
            "target": "0fffff0000000000000000000000000000000000000000000000000000000000",
            "defaultroots": {"merkleroot": "11".repeat(32), "chainhistoryroot": "00".repeat(32), "blockcommitmentshash": "22".repeat(32)},
            "coinbasetxn": {"data": "0500"}, "transactions": [{"data": "06"}]
        })
    }

    #[test]
    fn commitment_field_by_height() {
        let w1 = work_from_template(&template(1, &"ab".repeat(32)), 2).unwrap();
        assert_eq!(&w1.prefix[68..100], &[0u8; 32], "height 1: chainhistoryroot");
        let w2 = work_from_template(&template(2, &"ab".repeat(32)), 2).unwrap();
        assert_eq!(&w2.prefix[68..100], &[0x22; 32], "from NU5: blockcommitmentshash");
        assert_eq!(&w2.prefix[100..104], &1_700_000_000u32.to_le_bytes());
        assert_eq!(&w2.prefix[104..108], &0x200fffffu32.to_le_bytes());
        assert_eq!(w2.txs, vec![2, 5, 0, 6]);
        assert_eq!(w2.target[0], 0x0f);
    }

    #[test]
    fn freshness_and_grace() {
        let mut b = Board::new();
        let w = || work_from_template(&template(5, &"ab".repeat(32)), 2).unwrap();
        let a = b.push(w(), true, 8);
        let a2 = b.push(w(), false, 8);
        let g = Duration::from_millis(2000);
        let now = Instant::now();
        assert_eq!(b.freshness(&a, g, now), Freshness::Current, "older job of the same tip");
        assert_eq!(b.freshness(&a2, g, now), Freshness::Current);
        let c = b.push(w(), true, 8);
        assert!(c.clean && !a2.clean);
        assert_eq!(b.freshness(&a, g, Instant::now()), Freshness::Late);
        assert_eq!(b.freshness(&a, g, Instant::now() + Duration::from_secs(3)), Freshness::Stale);
        b.push(w(), true, 8);
        assert_eq!(b.freshness(&a, g, Instant::now()), Freshness::Stale, "two tips back");
        for _ in 0..10 {
            b.push(w(), false, 4);
        }
        assert!(b.find(&a.id).is_none());
        assert_eq!(b.jobs.len(), 4);
    }
}
