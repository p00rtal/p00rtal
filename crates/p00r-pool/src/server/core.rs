//! The pool's request logic, independent of HTTP and of zebrad (tests drive it directly).
//!
//! Share checks, cheapest first: job known and fresh (current tip, or the previous tip inside
//! the grace window) → nonce starts with the key's NONCE_1 → claimed difficulty ≥ what the key
//! was given → not a duplicate → header hash ≤ share target → valid Equihash solution. A share
//! that also meets the block target on the current tip is submitted with `submitblock`.

use super::accounting::{FoundBlock, Ledger, Tag};
use super::config::{Config, Vardiff};
use super::jobs::{Freshness, Job, Shared};
use crate::proto::{self, NONCE_LEN, NONCE1_LEN};
use hmac::{Hmac, Mac};
use p00r_faucet::server::invite::{Limiter, Store, invite_tag};
use p00r_faucet::server::payout::Rpc;
use p00r_faucet::sig::Address;
use serde_json::{Value, json};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Per-key vardiff state.
#[derive(Clone, Debug)]
pub struct Miner {
    pub d: u64,
    pub prev_d: u64,
    pub changed: Instant,
    win_start: Instant,
    win_shares: u32,
}

impl Miner {
    pub fn new(v: &Vardiff, now: Instant) -> Self {
        Self { d: v.start, prev_d: v.start, changed: now, win_start: now, win_shares: 0 }
    }

    /// Shares mined at the previous difficulty are still taken for a while after a change.
    pub fn min_accept(&self, v: &Vardiff, now: Instant) -> u64 {
        if now.duration_since(self.changed) < Duration::from_secs(2 * v.target_secs) { self.d.min(self.prev_d) } else { self.d }
    }

    fn set(&mut self, d: u64, now: Instant) -> Option<(u64, u64)> {
        let old = self.d;
        self.win_start = now;
        self.win_shares = 0;
        if d == old {
            return None;
        }
        self.prev_d = old;
        self.d = d;
        self.changed = now;
        Some((old, d))
    }

    /// One accepted share. Retargets after `retarget_shares` shares, or after 3 × target with
    /// fewer: d × target / observed interval, at most ×4 or ÷4 per step, ignored under 20%.
    pub fn on_share(&mut self, v: &Vardiff, now: Instant) -> Option<(u64, u64)> {
        self.win_shares += 1;
        let elapsed = now.duration_since(self.win_start).as_secs_f64().max(0.001);
        if self.win_shares < v.retarget_shares && elapsed < 3.0 * v.target_secs as f64 {
            return None;
        }
        let interval = elapsed / self.win_shares as f64;
        let ratio = (v.target_secs as f64 / interval).clamp(0.25, 4.0);
        let want = ((self.d as f64) * ratio).round().clamp(v.min as f64, v.max as f64) as u64;
        if (want as f64 - self.d as f64).abs() / (self.d as f64) < 0.2 {
            self.win_start = now;
            self.win_shares = 0;
            return None;
        }
        self.set(want, now)
    }

    /// No share for 3 × target: halve (checked on each job request).
    pub fn on_idle(&mut self, v: &Vardiff, now: Instant) -> Option<(u64, u64)> {
        if self.win_shares == 0 && now.duration_since(self.win_start) >= Duration::from_secs(3 * v.target_secs) && self.d > v.min {
            let d = (self.d / 2).max(v.min);
            return self.set(d, now);
        }
        None
    }
}

/// A refused request: HTTP status and error code (plus the key's difficulty when useful).
#[derive(Debug, PartialEq, Eq)]
pub struct Refusal {
    pub status: u16,
    pub code: &'static str,
    pub retry_after: Option<u64>,
    pub d: Option<u64>,
}

fn refuse(status: u16, code: &'static str) -> Refusal {
    Refusal { status, code, retry_after: None, d: None }
}

impl Refusal {
    pub fn to_json(&self) -> Value {
        let mut v = json!({"error": self.code});
        if let Some(r) = self.retry_after {
            v["retry_after"] = json!(r);
        }
        if let Some(d) = self.d {
            v["d"] = json!(d);
        }
        v
    }
}

/// Header hashes of accepted shares, for the current and the previous tip.
#[derive(Default)]
struct Seen {
    tip: u64,
    cur: HashSet<[u8; 32]>,
    prev: HashSet<[u8; 32]>,
}

pub struct Core {
    pub cfg: Config,
    pepper: [u8; 32],
    invite_pepper: [u8; 32],
    pub invites: Mutex<Store>,
    pub shared: Arc<Shared>,
    pub ledger: Mutex<Ledger>,
    pub miners: Mutex<HashMap<Tag, Miner>>,
    job_limits: Mutex<Limiter>,
    share_limits: Mutex<Limiter>,
    replay: Mutex<HashMap<[u8; 32], u64>>,
    seen: Mutex<Seen>,
    /// zebrad's RPC (None in tests: blocks are then recorded, not submitted).
    pub rpc: Option<Rpc>,
    pub paused_mining: AtomicBool,
    pub paused_payouts: AtomicBool,
    /// Ask the template poller for a new template now (after a block).
    pub refresh: AtomicBool,
    pub addr_check: Arc<dyn Fn(&str) -> bool + Send + Sync>,
    /// Opens `payout_sealed` (PQ-G14a, W10): derived from the pepper, published as `seal_pub`.
    pub seal: p00r_faucet::seal::SecretKey,
}

fn hmac(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

fn pad(t: &Tag) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[..16].copy_from_slice(t);
    k
}

pub fn epoch_of(unix: u64, epoch_secs: u64) -> u64 {
    unix / epoch_secs
}

pub struct ShareOk {
    pub block: bool,
    pub d: u64,
}

impl Core {
    pub fn new(cfg: Config, pepper: [u8; 32], invite_pepper: [u8; 32], invites: Store, rpc: Option<Rpc>, ledger: Ledger, addr_check: Arc<dyn Fn(&str) -> bool + Send + Sync>) -> Self {
        let l = &cfg.limits;
        let (jl, sl) = (Limiter::new(l.job_burst, l.jobs_per_hour), Limiter::new(l.share_burst, l.shares_per_hour));
        Self {
            seal: p00r_faucet::seal::secret_from_pepper(&pepper, "pool"),
            cfg,
            pepper,
            invite_pepper,
            invites: Mutex::new(invites),
            shared: Arc::new(Shared::default()),
            ledger: Mutex::new(ledger),
            miners: Mutex::new(HashMap::new()),
            job_limits: Mutex::new(jl),
            share_limits: Mutex::new(sl),
            replay: Mutex::new(HashMap::new()),
            seen: Mutex::new(Seen::default()),
            rpc,
            paused_mining: AtomicBool::new(false),
            paused_payouts: AtomicBool::new(false),
            refresh: AtomicBool::new(false),
            addr_check,
        }
    }

    pub fn tag(&self, key: &Address) -> Tag {
        hmac(&self.pepper, &[b"p00r-pool/v1 key", key])[..16].try_into().unwrap()
    }

    /// NONCE_1: fixed per key, unpredictable without the pepper.
    pub fn nonce1(&self, key: &Address) -> [u8; NONCE1_LEN] {
        hmac(&self.pepper, &[b"p00r-pool/v1 nonce1", key])[..NONCE1_LEN].try_into().unwrap()
    }

    /// The key's identity (its invite tree) if it is invited in an accepted role.
    fn invited(&self, key: &Address) -> Option<Tag> {
        let itag = invite_tag(&self.invite_pepper, key);
        let mut st = self.invites.lock().unwrap();
        let role = st.role_of(&itag)?;
        if !(self.cfg.roles.is_empty() || self.cfg.roles.contains(&role)) {
            return None;
        }
        st.data().keys.get(&itag).map(|e| e.tree)
    }

    pub fn epoch_now(&self) -> u64 {
        epoch_of(proto::now_unix(), self.cfg.accounting.epoch_secs)
    }

    /// Checks shared by both endpoints: invited, not rate limited, not paused.
    fn admit(&self, key: &Address, tag: &Tag, share: bool) -> Result<Tag, Refusal> {
        let Some(identity) = self.invited(key) else {
            return Err(refuse(403, "not_invited"));
        };
        let lim = if share { &self.share_limits } else { &self.job_limits };
        if let Err(wait) = lim.lock().unwrap().take(&pad(tag), Instant::now()) {
            return Err(Refusal { retry_after: Some(wait), ..refuse(429, "rate_limited") });
        }
        if self.paused_mining.load(Ordering::SeqCst) {
            return Err(Refusal { retry_after: Some(60), ..refuse(503, "paused") });
        }
        Ok(identity)
    }

    /// A signed job request whose signature already checked out as `key`.
    pub fn job(&self, key: &Address, sig_hash: [u8; 32], ts: u64, have: &str, payout: &str) -> Result<Value, Refusal> {
        let now = proto::now_unix();
        if ts + proto::TS_SKEW < now || ts > now + proto::TS_SKEW {
            return Err(refuse(400, "bad_timestamp"));
        }
        {
            let mut r = self.replay.lock().unwrap();
            r.retain(|_, t| *t + 2 * proto::TS_SKEW >= now);
            if r.insert(sig_hash, now).is_some() {
                return Err(refuse(409, "replayed"));
            }
        }
        let tag = self.tag(key);
        let identity = self.admit(key, &tag, false)?;
        {
            let mut l = self.ledger.lock().unwrap();
            if l.ids.get(&tag) != Some(&identity) {
                l.ids.insert(tag, identity);
            }
        }
        if !payout.is_empty() {
            if !(self.addr_check)(payout) {
                return Err(refuse(400, "bad_address"));
            }
            let mut l = self.ledger.lock().unwrap();
            if l.uas.get(&tag).map(String::as_str) != Some(payout) {
                l.uas.insert(tag, payout.to_string());
            }
        }
        // Long poll: wait for a job other than `have`.
        let deadline = Instant::now() + Duration::from_secs(self.cfg.jobs.longpoll_secs);
        let mut b = self.shared.board.lock().unwrap();
        let (job, have_tip) = loop {
            let have_tip = b.find(have).map(|j| j.tip);
            match b.current() {
                Some(j) if j.id != have || Instant::now() >= deadline => break (j, have_tip),
                None if Instant::now() >= deadline || have.is_empty() => return Err(Refusal { retry_after: Some(5), ..refuse(503, "not_ready") }),
                _ => {}
            }
            let left = deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(10));
            b = self.shared.changed.wait_timeout(b, left).unwrap().0;
        };
        drop(b);
        let d = {
            let mut m = self.miners.lock().unwrap();
            let now = Instant::now();
            let miner = m.entry(tag).or_insert_with(|| Miner::new(&self.cfg.vardiff, now));
            if let Some((a, z)) = miner.on_idle(&self.cfg.vardiff, now) {
                super::log(&format!("vardiff {} {a} -> {z} (idle)", &crate::hex(&tag)[..8]));
            }
            miner.d
        };
        self.ledger.lock().unwrap().count("jobs_served");
        Ok(self.job_json(&job, key, d, have_tip != Some(job.tip)))
    }

    fn job_json(&self, job: &Job, key: &Address, d: u64, clean: bool) -> Value {
        json!({
            "job": job.id, "clean": clean, "height": job.height,
            "prefix": crate::hex(&job.prefix), "nonce1": crate::hex(&self.nonce1(key)),
            "d": d, "target": crate::hex(&proto::share_target(d)),
        })
    }

    fn reject(&self, tag: Tag, epoch: u64, code: &'static str, d: u64) -> Refusal {
        let mut l = self.ledger.lock().unwrap();
        l.count(code);
        let s = l.stats_mut(epoch, tag);
        match code {
            "stale" | "unknown_job" => s.stale += 1,
            "duplicate" => s.dup += 1,
            _ => s.invalid += 1,
        }
        Refusal { d: Some(d), ..refuse(409, code) }
    }

    /// A signed share whose signature already checked out as `key`.
    pub fn share(&self, key: &Address, job_id: &str, nonce: &[u8; NONCE_LEN], sol: &[u8], d_claim: u64) -> Result<ShareOk, Refusal> {
        let tag = self.tag(key);
        self.admit(key, &tag, true)?;
        let epoch = self.epoch_now();
        let now = Instant::now();
        let v = &self.cfg.vardiff;
        let (d_now, d_min) = {
            let mut m = self.miners.lock().unwrap();
            let miner = m.entry(tag).or_insert_with(|| Miner::new(v, now));
            (miner.d, miner.min_accept(v, now))
        };
        let (job, fresh, tip) = {
            let b = self.shared.board.lock().unwrap();
            match b.find(job_id) {
                Some(j) => {
                    let f = b.freshness(&j, Duration::from_millis(self.cfg.jobs.grace_ms), now);
                    (j, f, b.tip)
                }
                None => return Err(self.reject(tag, epoch, "unknown_job", d_now)),
            }
        };
        if fresh == Freshness::Stale {
            return Err(self.reject(tag, epoch, "stale", d_now));
        }
        if nonce[..NONCE1_LEN] != self.nonce1(key) {
            return Err(self.reject(tag, epoch, "wrong_nonce_prefix", d_now));
        }
        if d_claim < d_min || d_claim > v.max.saturating_mul(16) {
            return Err(self.reject(tag, epoch, "bad_difficulty", d_now));
        }
        if sol.len() != proto::SOLUTION_LEN {
            return Err(self.reject(tag, epoch, "bad_solution", d_now));
        }
        let header = proto::header(&job.prefix, nonce, sol);
        let hash = proto::hash_be(&header);
        {
            let s = self.seen.lock().unwrap();
            if s.cur.contains(&hash) || s.prev.contains(&hash) {
                drop(s);
                return Err(self.reject(tag, epoch, "duplicate", d_now));
            }
        }
        if hash > proto::share_target(d_claim) {
            return Err(self.reject(tag, epoch, "low_difficulty", d_now));
        }
        if !proto::valid_solution(&job.prefix, nonce, sol) {
            return Err(self.reject(tag, epoch, "bad_solution", d_now));
        }
        {
            let mut s = self.seen.lock().unwrap();
            if s.tip != tip {
                s.prev = if s.tip + 1 == tip { std::mem::take(&mut s.cur) } else { HashSet::new() };
                s.cur.clear();
                s.tip = tip;
            }
            let set = if job.tip == tip { &mut s.cur } else { &mut s.prev };
            if !set.insert(hash) {
                drop(s);
                return Err(self.reject(tag, epoch, "duplicate", d_now));
            }
        }
        let d_next = {
            let mut m = self.miners.lock().unwrap();
            let miner = m.get_mut(&tag).expect("created above");
            if let Some((a, z)) = miner.on_share(v, now) {
                super::log(&format!("vardiff {} {a} -> {z}", &crate::hex(&tag)[..8]));
            }
            miner.d
        };
        {
            let mut l = self.ledger.lock().unwrap();
            l.count(if fresh == Freshness::Late { "shares_late" } else { "shares_ok" });
            let s = l.stats_mut(epoch, tag);
            s.work += d_claim;
            s.shares += 1;
            if fresh == Freshness::Late {
                s.late += 1;
            }
        }
        let mut block = false;
        if fresh == Freshness::Current && hash <= job.target {
            block = self.submit(&job, &header, &hash, tag, epoch);
        }
        Ok(ShareOk { block, d: d_next })
    }

    /// Submits a block; true if zebrad accepted it.
    fn submit(&self, job: &Job, header: &[u8], hash_be: &[u8; 32], tag: Tag, epoch: u64) -> bool {
        let mut block = header.to_vec();
        block.extend_from_slice(&job.txs);
        let hash = crate::hex(hash_be);
        let accepted = match &self.rpc {
            None => true,
            Some(rpc) => match rpc.call("submitblock", json!([crate::hex(&block)])) {
                Ok(Value::Null) => true,
                Ok(other) => {
                    super::log(&format!("block {} not accepted: {}", job.height, proto::clean_code(other.as_str().unwrap_or("?"))));
                    false
                }
                Err(e) => {
                    super::log(&format!("block {} submit failed: {e}", job.height));
                    false
                }
            },
        };
        let mut l = self.ledger.lock().unwrap();
        l.count("blocks_submitted");
        if accepted {
            l.count("blocks_accepted");
            l.stats_mut(epoch, tag).blocks += 1;
            l.epoch_mut(epoch).blocks.push(FoundBlock { height: job.height, hash: hash.clone(), tag, at: proto::now_unix() });
            super::log(&format!("block {} accepted {}… (share of {})", job.height, &hash[..16], &crate::hex(&tag)[..8]));
        } else {
            l.count("blocks_rejected");
        }
        drop(l);
        self.refresh.store(true, Ordering::SeqCst);
        accepted
    }

    pub fn info(&self) -> Value {
        let a = &self.cfg.accounting;
        json!({
            "pool_id": self.cfg.pool_id, "network": self.cfg.network, "epoch_secs": a.epoch_secs,
            "share_secs": self.cfg.vardiff.target_secs, "nonce1_len": NONCE1_LEN,
            "seal_pub": p00r_faucet::seal::public_hex(self.seal.public()),
            "payout": {"curve": format!("min({}, work^{})", a.weight_cap, a.exponent), "max_per_key_zat": a.max_per_key_zat, "delay_secs": self.cfg.payouts.delay_secs},
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vd() -> Vardiff {
        Vardiff { start: 1000, min: 1000, max: 1_000_000, target_secs: 45, retarget_shares: 6 }
    }

    /// Simulated miners at `sols` Sol/s: expected share interval at d is 16 d / (1000 sols).
    fn converge(sols: f64) -> u64 {
        let v = vd();
        let t0 = Instant::now();
        let mut m = Miner::new(&v, t0);
        let mut t = 0.0f64;
        for _ in 0..200 {
            t += 16.0 * (m.d as f64 / 1000.0) / sols;
            m.on_share(&v, t0 + Duration::from_secs_f64(t));
        }
        m.d
    }

    #[test]
    fn vardiff_converges_to_the_target_interval() {
        // 45 s per share: d = 45 · R / 16 (difficulty units) -> 4-core box 3.7 Sol/s ~ 10.4
        let d = converge(3.7);
        assert!((8_300..=12_500).contains(&d), "{d}");
        let d = converge(1.8);
        assert!((4_000..=6_100).contains(&d), "{d}");
        // a phone at 0.4 Sol/s makes a share every 40 s at d = 1: stays at the floor
        assert_eq!(converge(0.4), 1000);
    }

    #[test]
    fn vardiff_idle_halves_and_old_difficulty_is_accepted_for_a_while() {
        let v = vd();
        let t0 = Instant::now();
        let mut m = Miner::new(&v, t0);
        m.d = 8000;
        assert_eq!(m.on_idle(&v, t0 + Duration::from_secs(10)), None);
        assert_eq!(m.on_idle(&v, t0 + Duration::from_secs(136)), Some((8000, 4000)));
        assert_eq!(m.min_accept(&v, t0 + Duration::from_secs(140)), 4000);
        m.prev_d = 4000;
        m.d = 16000;
        m.changed = t0;
        assert_eq!(m.min_accept(&v, t0 + Duration::from_secs(10)), 4000, "in-flight shares at the old d");
        assert_eq!(m.min_accept(&v, t0 + Duration::from_secs(100)), 16000);
    }
}
