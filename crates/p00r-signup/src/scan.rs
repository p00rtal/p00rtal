//! The intake scanner. Holds the intake's **incoming viewing key only**: it can see payments to
//! the intake UA and their memos, and can't spend or see anything else.
//!
//! One pass:
//! 1. Tip = the lowest tip of all light servers, minus `confirmations`.
//! 2. Compact blocks from the cursor to the tip, in chunks. With two or more servers, every
//!    block is fetched from each and compared ([`crate::lwd::block_digest`]); any disagreement
//!    stops the pass before the cursor moves (a server hiding a transaction is detected).
//! 3. Trial-decrypt every compact Ironwood and Orchard action (52-byte prefix) with the IVK.
//! 4. For a hit, fetch the full transaction (plus up to `decoys` other shielded transactions of
//!    the same block, in random order, so the server can't tell which one we wanted), check it
//!    hashes to its txid, decrypt the memo, parse and verify the application, queue it.
//! 5. Save the cursor (`scan.json`: height and block hash). On restart, if the saved block's
//!    hash changed (a reorg), 100 blocks are rescanned; the queue's dedup makes that a no-op.

use crate::chain::{self, Ivk, Net};
use crate::format::Application;
use crate::lwd::CBlock;
use crate::queue::{Added, Queue};
use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use std::path::PathBuf;

/// Where chain data comes from (a light server, or a fixture in tests).
pub trait Source {
    fn tip(&self) -> Result<u64>;
    fn blocks(&self, start: u64, end: u64) -> Result<Vec<CBlock>>;
    fn tx(&self, txid: &[u8; 32]) -> Result<(Vec<u8>, u64)>;
}

impl Source for crate::h2::Endpoint {
    fn tip(&self) -> Result<u64> {
        Ok(crate::lwd::latest(self)?.0)
    }
    fn blocks(&self, start: u64, end: u64) -> Result<Vec<CBlock>> {
        crate::lwd::blocks(self, start, end)
    }
    fn tx(&self, txid: &[u8; 32]) -> Result<(Vec<u8>, u64)> {
        crate::lwd::transaction(self, txid)
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub blocks: u64,
    pub hits: u64,
    pub queued: u64,
    pub duplicates: u64,
    pub refused: u64,
    pub not_signups: u64,
    pub tip: u64,
}

pub struct Scanner<'a> {
    pub net: Net,
    pub signup_id: String,
    pub ivk: &'a Ivk,
    pub queue: &'a Queue,
    pub cursor: PathBuf,
    pub start_height: u64,
    pub confirmations: u64,
    pub decoys: usize,
    pub max_age: u64,
    pub pow_difficulty: u8,
    pub chunk: u64,
}

fn rand_below(n: usize) -> usize {
    let mut b = [0u8; 8];
    getrandom::getrandom(&mut b).expect("os rng");
    (u64::from_le_bytes(b) % n as u64) as usize
}

impl Scanner<'_> {
    fn load_cursor(&self) -> Result<Option<(u64, Vec<u8>)>> {
        match std::fs::read_to_string(&self.cursor) {
            Ok(t) => {
                let v: serde_json::Value = serde_json::from_str(&t).context("scan cursor is not JSON")?;
                let h = v["height"].as_u64().context("scan cursor height")?;
                let hash = p00r_faucet::hex::decode(v["hash"].as_str().unwrap_or("")).unwrap_or_default();
                Ok(Some((h, hash)))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => bail!("read scan cursor: {e}"),
        }
    }

    fn save_cursor(&self, h: u64, hash: &[u8]) -> Result<()> {
        let tmp = self.cursor.with_extension("tmp");
        std::fs::write(&tmp, json!({"height": h, "hash": p00r_faucet::hex::encode(hash)}).to_string())?;
        std::fs::rename(tmp, &self.cursor)?;
        Ok(())
    }

    /// One pass over `sources` (the first one also serves full transactions; all are
    /// cross-checked). `now` is unix seconds, `day` the UTC day for queue records.
    pub fn pass(&self, sources: &[&dyn Source], now: u64, day: u64) -> Result<Stats> {
        ensure!(!sources.is_empty(), "no light server");
        let mut st = Stats::default();
        let mut tip = u64::MAX;
        for s in sources {
            tip = tip.min(s.tip()?);
        }
        let target = tip.saturating_sub(self.confirmations);
        st.tip = target;
        let mut from = match self.load_cursor()? {
            None => self.start_height,
            Some((h, hash)) => {
                let b = sources[0].blocks(h, h)?;
                if !hash.is_empty() && b[0].hash != hash { h.saturating_sub(100).max(self.start_height) } else { h + 1 }
            }
        };
        while from <= target {
            let end = (from + self.chunk - 1).min(target);
            let bs = sources[0].blocks(from, end)?;
            for other in &sources[1..] {
                let ob = other.blocks(from, end)?;
                for (a, b) in bs.iter().zip(ob.iter()) {
                    if crate::lwd::block_digest(a) != crate::lwd::block_digest(b) {
                        bail!("light servers disagree about block {}; not advancing", a.height);
                    }
                }
            }
            for b in &bs {
                self.block(sources, b, now, day, &mut st)?;
            }
            st.blocks += bs.len() as u64;
            self.save_cursor(end, &bs.last().unwrap().hash)?;
            from = end + 1;
        }
        Ok(st)
    }

    fn block(&self, sources: &[&dyn Source], b: &CBlock, now: u64, day: u64, st: &mut Stats) -> Result<()> {
        let shielded: Vec<usize> = (0..b.vtx.len()).filter(|i| !b.vtx[*i].ironwood.is_empty() || !b.vtx[*i].orchard.is_empty()).collect();
        let hits: Vec<usize> = shielded
            .iter()
            .copied()
            .filter(|i| {
                let t = &b.vtx[*i];
                t.ironwood.iter().any(|a| chain::compact_hit(self.ivk, a, true)) || t.orchard.iter().any(|a| chain::compact_hit(self.ivk, a, false))
            })
            .collect();
        if hits.is_empty() {
            return Ok(());
        }
        // Fetch list: the hits plus random decoys from the same block, shuffled.
        let mut others: Vec<usize> = shielded.iter().copied().filter(|i| !hits.contains(i)).collect();
        let mut fetch = hits.clone();
        for _ in 0..self.decoys.min(others.len()) {
            fetch.push(others.swap_remove(rand_below(others.len())));
        }
        for i in (1..fetch.len()).rev() {
            fetch.swap(i, rand_below(i + 1));
        }
        for i in fetch {
            let t = &b.vtx[i];
            let src = sources[rand_below(sources.len())];
            let (raw, _) = src.tx(&t.txid)?;
            if !hits.contains(&i) {
                continue; // a decoy: fetched only so the server can't single out the hit
            }
            st.hits += 1;
            let tx = chain::parse_tx(&self.net, &raw, b.height, Some(&t.txid))?;
            for f in chain::decrypt_tx(self.ivk, &tx) {
                match Application::from_memo(&f.memo) {
                    None => st.not_signups += 1,
                    Some(Err(_)) => st.refused += 1,
                    Some(Ok(a)) => match a.verify(&self.signup_id, now, self.max_age, self.pow_difficulty) {
                        Err(_) => st.refused += 1,
                        Ok(()) => match self.queue.add(&a, "memo", day)? {
                            Added::Duplicate => st.duplicates += 1,
                            _ => st.queued += 1,
                        },
                    },
                }
            }
        }
        Ok(())
    }
}
