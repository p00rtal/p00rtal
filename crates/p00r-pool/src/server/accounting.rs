//! Per-epoch accounting and the payout curve.
//!
//! - **Work** per key per epoch is the sum of the difficulties of its accepted shares, in
//!   milli-units (a difficulty-1 share is 1000). Stale, duplicate and invalid shares count for
//!   nothing, but are recorded.
//! - **Identity**: keys are grouped by the invite tree they were registered under (one invite
//!   code or one sign-up approval = one identity; its slots are that person's devices). The
//!   concave weight applies to the identity's total work, so splitting one box over k keys of
//!   one invite earns exactly what one key would (audit 2026-11-23 §1.5). Inside an identity
//!   the payout is split linearly by work. `identity: "key"` turns grouping off.
//! - **Weight** = `min(weight_cap, (work / 1000) ^ exponent)`: concave and capped (default
//!   `min(150, sqrt(shares))`, README "Payout curve").
//! - **Budget** of an epoch = `min(epoch_budget_cap, payout_fraction × Σ coinbase)` over the
//!   blocks the pool found in it that are still in the best chain with `min_conf` blocks on top.
//! - **Split**: each identity gets `budget × weight / Σ weights`, at most `max_per_identity`;
//!   each key its work's part of that, at most `max_per_key`; amounts below
//!   `min_payout` are not paid. A forfeited key (admin, within the delay) or one with no payout
//!   address keeps its weight in the denominator, so its share stays in the pool wallet rather
//!   than going to the others.
//! - Keys are stored as 16-byte tags `HMAC(pepper, "p00r-pool/v1 key" ‖ key)`, so the state
//!   file does not list worker keys; `p00r-pool admin key 0x…` prints a key's tag.

use super::config::Accounting;
use anyhow::{Context, Result};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub type Tag = [u8; 16];

pub fn tag_hex(t: &Tag) -> String {
    crate::hex(t)
}

fn tag_from(s: &str) -> Result<Tag> {
    p00r_faucet::hex::decode_fixed::<16>(s).with_context(|| format!("bad tag {s:?}"))
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct KeyStats {
    /// Σ difficulty of accepted shares (milli-units).
    pub work: u64,
    pub shares: u64,
    /// Accepted inside the grace window after a tip change.
    pub late: u64,
    pub stale: u64,
    pub dup: u64,
    pub invalid: u64,
    pub blocks: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FoundBlock {
    pub height: u32,
    pub hash: String,
    pub tag: Tag,
    pub at: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Line {
    pub tag: Tag,
    pub work: u64,
    pub weight: f64,
    pub zat: u64,
    /// Why nothing (or less) is paid: "forfeited", "no_address", "below_min", "per_key_cap".
    pub note: String,
    pub ua: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// The epoch is running, or ended and waiting for its delay and confirmations.
    Open,
    /// Amounts fixed, not yet sent.
    Computed,
    Sent,
    Confirmed,
    /// Nothing to pay (no blocks, no work, payouts disabled for it).
    Skipped,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Status::Open => "open",
            Status::Computed => "computed",
            Status::Sent => "sent",
            Status::Confirmed => "confirmed",
            Status::Skipped => "skipped",
        }
    }
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "open" => Status::Open,
            "computed" => Status::Computed,
            "sent" => Status::Sent,
            "confirmed" => Status::Confirmed,
            "skipped" => Status::Skipped,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Epoch {
    pub id: u64,
    pub keys: BTreeMap<Tag, KeyStats>,
    pub blocks: Vec<FoundBlock>,
    pub status: Status,
    pub budget: u64,
    pub lines: Vec<Line>,
    pub txid: Option<String>,
    pub expiry: u32,
    pub mined_at: u32,
    pub reason: String,
}

impl Epoch {
    pub fn new(id: u64) -> Self {
        Self { id, keys: BTreeMap::new(), blocks: vec![], status: Status::Open, budget: 0, lines: vec![], txid: None, expiry: 0, mined_at: 0, reason: String::new() }
    }
    pub fn paid(&self) -> u64 {
        self.lines.iter().map(|l| l.zat).sum()
    }
}

/// Everything the pool persists about mining (the wallet keeps its own section).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Ledger {
    pub epochs: BTreeMap<u64, Epoch>,
    /// Latest payout address each key signed.
    pub uas: BTreeMap<Tag, String>,
    /// Each key's identity: the invite tree it is registered under (recorded on job requests).
    pub ids: BTreeMap<Tag, Tag>,
    pub counters: BTreeMap<String, u64>,
}

impl Ledger {
    pub fn epoch_mut(&mut self, id: u64) -> &mut Epoch {
        self.epochs.entry(id).or_insert_with(|| Epoch::new(id))
    }
    pub fn count(&mut self, what: &str) {
        *self.counters.entry(what.to_string()).or_default() += 1;
    }
    pub fn stats_mut(&mut self, epoch: u64, tag: Tag) -> &mut KeyStats {
        self.epoch_mut(epoch).keys.entry(tag).or_default()
    }

    pub fn to_json(&self) -> Value {
        let h = tag_hex;
        let epochs: Map<String, Value> = self
            .epochs
            .iter()
            .map(|(id, e)| {
                let keys: Map<String, Value> = e.keys.iter().map(|(t, s)| (h(t), json!({"work": s.work, "shares": s.shares, "late": s.late, "stale": s.stale, "dup": s.dup, "invalid": s.invalid, "blocks": s.blocks}))).collect();
                let blocks: Vec<Value> = e.blocks.iter().map(|b| json!({"height": b.height, "hash": b.hash, "tag": h(&b.tag), "at": b.at})).collect();
                let lines: Vec<Value> = e.lines.iter().map(|l| json!({"tag": h(&l.tag), "work": l.work, "weight": l.weight, "zat": l.zat, "note": l.note, "ua": l.ua})).collect();
                (id.to_string(), json!({"keys": keys, "blocks": blocks, "status": e.status.as_str(), "budget": e.budget, "lines": lines, "txid": e.txid, "expiry": e.expiry, "mined_at": e.mined_at, "reason": e.reason}))
            })
            .collect();
        let uas: Map<String, Value> = self.uas.iter().map(|(t, u)| (h(t), json!(u))).collect();
        let ids: Map<String, Value> = self.ids.iter().map(|(t, i)| (h(t), json!(h(i)))).collect();
        json!({"epochs": epochs, "uas": uas, "ids": ids, "counters": self.counters})
    }

    pub fn parse(v: &Value) -> Result<Self> {
        let mut l = Ledger::default();
        let n = |v: &Value, k: &str| v[k].as_u64().unwrap_or(0);
        for (id, e) in v["epochs"].as_object().cloned().unwrap_or_default() {
            let id: u64 = id.parse().context("epoch id")?;
            let mut ep = Epoch::new(id);
            for (t, s) in e["keys"].as_object().cloned().unwrap_or_default() {
                ep.keys.insert(tag_from(&t)?, KeyStats { work: n(&s, "work"), shares: n(&s, "shares"), late: n(&s, "late"), stale: n(&s, "stale"), dup: n(&s, "dup"), invalid: n(&s, "invalid"), blocks: n(&s, "blocks") as u32 });
            }
            for b in e["blocks"].as_array().cloned().unwrap_or_default() {
                ep.blocks.push(FoundBlock { height: n(&b, "height") as u32, hash: b["hash"].as_str().context("block hash")?.to_string(), tag: tag_from(b["tag"].as_str().context("block tag")?)?, at: n(&b, "at") });
            }
            for li in e["lines"].as_array().cloned().unwrap_or_default() {
                ep.lines.push(Line { tag: tag_from(li["tag"].as_str().context("line tag")?)?, work: n(&li, "work"), weight: li["weight"].as_f64().unwrap_or(0.0), zat: n(&li, "zat"), note: li["note"].as_str().unwrap_or("").to_string(), ua: li["ua"].as_str().map(str::to_string) });
            }
            ep.status = Status::parse(e["status"].as_str().unwrap_or("open")).context("epoch status")?;
            ep.budget = n(&e, "budget");
            ep.txid = e["txid"].as_str().map(str::to_string);
            ep.expiry = n(&e, "expiry") as u32;
            ep.mined_at = n(&e, "mined_at") as u32;
            ep.reason = e["reason"].as_str().unwrap_or("").to_string();
            l.epochs.insert(id, ep);
        }
        for (t, u) in v["uas"].as_object().cloned().unwrap_or_default() {
            l.uas.insert(tag_from(&t)?, u.as_str().context("ua")?.to_string());
        }
        for (t, i) in v["ids"].as_object().cloned().unwrap_or_default() {
            l.ids.insert(tag_from(&t)?, tag_from(i.as_str().context("id")?)?);
        }
        for (k, c) in v["counters"].as_object().cloned().unwrap_or_default() {
            l.counters.insert(k, c.as_u64().unwrap_or(0));
        }
        Ok(l)
    }
}

/// The payout weight of `work` (milli-units): `min(cap, (work/1000)^exponent)`.
pub fn weight(work: u64, a: &Accounting) -> f64 {
    ((work as f64) / 1000.0).powf(a.exponent).min(a.weight_cap)
}

/// Splits `budget` over the epoch's keys, grouped by identity (see the module docs).
pub fn split(budget: u64, keys: &BTreeMap<Tag, KeyStats>, a: &Accounting, forfeited: &BTreeSet<Tag>, uas: &BTreeMap<Tag, String>, ids: &BTreeMap<Tag, Tag>) -> Vec<Line> {
    let id_of = |t: &Tag| if a.per_identity { ids.get(t).copied().unwrap_or(*t) } else { *t };
    let mut group_work: BTreeMap<Tag, u64> = BTreeMap::new();
    for (t, s) in keys.iter().filter(|(_, s)| s.work > 0) {
        *group_work.entry(id_of(t)).or_default() += s.work;
    }
    let group_weight: BTreeMap<Tag, f64> = group_work.iter().map(|(g, w)| (*g, weight(*w, a))).collect();
    let total: f64 = group_weight.values().sum();
    if total <= 0.0 {
        return vec![];
    }
    keys.iter()
        .filter(|(_, s)| s.work > 0)
        .map(|(tag, s)| {
            let (tag, work, g) = (*tag, s.work, id_of(tag));
            let part = work as f64 / group_work[&g] as f64;
            let w = group_weight[&g] * part;
            let group_fair = ((budget as f64) * group_weight[&g] / total).floor() as u64;
            let group_pay = group_fair.min(a.max_per_identity_zat);
            let fair = ((group_pay as f64) * part).floor() as u64;
            let (zat, note) = if forfeited.contains(&tag) {
                (0, "forfeited")
            } else if !uas.contains_key(&tag) {
                (0, "no_address")
            } else if fair > a.max_per_key_zat {
                (a.max_per_key_zat, "per_key_cap")
            } else if group_fair > a.max_per_identity_zat && fair >= a.min_payout_zat {
                (fair, "per_identity_cap")
            } else if fair < a.min_payout_zat {
                (0, "below_min")
            } else {
                (fair, "")
            };
            Line { tag, work, weight: w, zat, note: note.into(), ua: if zat > 0 { uas.get(&tag).cloned() } else { None } }
        })
        .collect()
}

/// The epoch budget from its confirmed coinbase total.
pub fn budget(coinbase_total: u64, a: &Accounting) -> u64 {
    (((coinbase_total as f64) * a.payout_fraction).floor() as u64).min(a.epoch_budget_cap_zat)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acct() -> Accounting {
        Accounting { epoch_secs: 86_400, exponent: 0.5, weight_cap: 150.0, payout_fraction: 1.0, epoch_budget_cap_zat: 50 * 100_000_000, max_per_key_zat: 5 * 100_000_000, per_identity: true, max_per_identity_zat: 5 * 100_000_000, min_payout_zat: 100_000 }
    }

    /// Difficulty-1 shares per day at R Sol/s for `hours` (a solution meets d = 1 with p = 1/16).
    fn day_work(sols_per_s: f64, hours: f64) -> u64 {
        (sols_per_s * hours * 3600.0 / 16.0 * 1000.0) as u64
    }

    #[test]
    fn readme_table() {
        // crates/p00r-pool/README.md, "Payout curve": phone 0.5 Sol/s for 8 h, 2 GB box 1.8 Sol/s
        // all day, 4-core box 3.7 Sol/s all day, 8-core box 7.4 Sol/s all day.
        let a = acct();
        let w = |s, h| (weight(day_work(s, h), &a) * 10.0).round() / 10.0;
        assert_eq!(w(0.5, 8.0), 30.0);
        assert_eq!(w(1.8, 24.0), 98.6);
        assert_eq!(w(3.7, 24.0), 141.4);
        assert_eq!(w(7.4, 24.0), 150.0, "capped");
        assert_eq!(day_work(4.1667, 24.0) / 1000, 22_500, "the cap is reached at ~4.2 Sol/s all day");
    }

    fn tag(i: u8) -> Tag {
        [i; 16]
    }

    #[test]
    fn split_is_concave_capped_and_keeps_forfeits_in_the_pool() {
        let a = Accounting { max_per_key_zat: 40 * 100_000_000, max_per_identity_zat: 40 * 100_000_000, ..acct() };
        let ids = BTreeMap::new(); // every key its own identity
        let mut keys = BTreeMap::new();
        keys.insert(tag(1), KeyStats { work: day_work(0.5, 8.0), ..Default::default() });
        keys.insert(tag(2), KeyStats { work: day_work(1.8, 24.0), ..Default::default() });
        keys.insert(tag(3), KeyStats { work: day_work(3.7, 24.0), ..Default::default() });
        keys.insert(tag(4), KeyStats { work: 0, stale: 5, ..Default::default() });
        let uas: BTreeMap<Tag, String> = (1..=3).map(|i| (tag(i), format!("ua{i}"))).collect();
        let lines = split(10 * 100_000_000, &keys, &a, &BTreeSet::new(), &uas, &ids);
        assert_eq!(lines.len(), 3, "no work, no line");
        let z: Vec<u64> = lines.iter().map(|l| l.zat).collect();
        // weights 30 : 98.6 : 141.4 of 270.0 -> 11% / 37% / 52% (linear work would be 3% / 32% / 65%)
        assert_eq!(z.iter().map(|v| v * 100 / 1_000_000_000).collect::<Vec<_>>(), vec![11, 36, 52]);
        assert!(z.iter().sum::<u64>() <= 10 * 100_000_000);
        // forfeiting key 3 does not raise the others
        let f: BTreeSet<Tag> = [tag(3)].into();
        let lf = split(10 * 100_000_000, &keys, &a, &f, &uas, &ids);
        assert_eq!(lf[0].zat, z[0]);
        assert_eq!(lf[2].zat, 0);
        assert_eq!(lf[2].note, "forfeited");
        // per-key cap and minimum
        let small = Accounting { max_per_key_zat: 2 * 100_000_000, min_payout_zat: 150_000_000, ..a.clone() };
        let lc = split(10 * 100_000_000, &keys, &small, &BTreeSet::new(), &uas, &ids);
        assert_eq!((lc[0].zat, lc[0].note.as_str()), (0, "below_min"));
        assert_eq!((lc[2].zat, lc[2].note.as_str()), (2 * 100_000_000, "per_key_cap"));
        // no payout address: withheld
        let none = BTreeMap::new();
        assert!(split(10 * 100_000_000, &keys, &a, &BTreeSet::new(), &none, &ids).iter().all(|l| l.zat == 0 && l.note == "no_address"));
    }

    /// Audit 2026-11-23 §1.5: one 4-core box split into 64 keys next to an honest phone. Per
    /// key, the split earns 8x; grouped by invite tree it earns exactly what one key earns.
    #[test]
    fn splitting_one_invite_over_many_keys_earns_nothing() {
        let a = Accounting { max_per_key_zat: 40 * 100_000_000, max_per_identity_zat: 40 * 100_000_000, ..acct() };
        let (box_work, phone_work) = (day_work(3.7, 24.0) / 64 * 64, day_work(0.5, 8.0));
        let budget = 10 * 100_000_000;
        let run = |k: u8, a: &Accounting| {
            let mut keys = BTreeMap::new();
            let mut ids = BTreeMap::new();
            let mut uas = BTreeMap::new();
            for i in 0..k {
                let t = [i + 1, 0xb0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                keys.insert(t, KeyStats { work: box_work / k as u64, ..Default::default() });
                ids.insert(t, [0xb0; 16]); // one invite tree
                uas.insert(t, "ua".to_string());
            }
            let phone = [0xff; 16];
            keys.insert(phone, KeyStats { work: phone_work, ..Default::default() });
            uas.insert(phone, "ua".to_string());
            let lines = split(budget, &keys, a, &BTreeSet::new(), &uas, &ids);
            let box_zat: u64 = lines.iter().filter(|l| l.tag != phone).map(|l| l.zat).sum();
            let phone_zat = lines.iter().find(|l| l.tag == phone).unwrap().zat;
            (box_zat, phone_zat)
        };
        let (one, phone1) = run(1, &a);
        let (many, phone64) = run(64, &a);
        assert!(one.abs_diff(many) * 1_000_000 <= one, "grouped: {one} vs {many} (only rounding)");
        assert_eq!(phone1, phone64, "the phone loses nothing to the split");
        // Per key (identity = "key"): the same split takes 8x the weight.
        let per_key = Accounting { per_identity: false, ..a.clone() };
        let (_, p1) = run(1, &per_key);
        let (_, p64) = run(64, &per_key);
        let w1 = weight(box_work, &a);
        let w64 = 64.0 * weight(box_work / 64, &a);
        assert!((w64 / w1 - 8.0).abs() < 0.01, "{}", w64 / w1);
        assert!(p64 * 5 < p1, "per key, the phone's share collapses: {p1} -> {p64}");
        // The identity cap bounds a tree whatever its weight.
        let capped = Accounting { max_per_identity_zat: 3 * 100_000_000, ..a.clone() };
        let (c, _) = run(64, &capped);
        assert!(c <= 3 * 100_000_000);
    }

    #[test]
    fn budget_caps() {
        let a = Accounting { payout_fraction: 0.5, ..acct() };
        assert_eq!(budget(10 * 208_333_333, &a), 1_041_666_665);
        assert_eq!(budget(1000 * 208_333_333, &a), 50 * 100_000_000);
    }

    #[test]
    fn ledger_roundtrip() {
        let mut l = Ledger::default();
        l.stats_mut(7, tag(1)).work = 1234;
        l.epoch_mut(7).blocks.push(FoundBlock { height: 3, hash: "ab".into(), tag: tag(1), at: 9 });
        l.epoch_mut(7).lines.push(Line { tag: tag(1), work: 1234, weight: 1.1, zat: 5, note: String::new(), ua: Some("u".into()) });
        l.epoch_mut(7).status = Status::Sent;
        l.epoch_mut(7).txid = Some("cd".into());
        l.uas.insert(tag(1), "utest1x".into());
        l.ids.insert(tag(1), tag(9));
        l.count("shares_ok");
        assert_eq!(Ledger::parse(&l.to_json()).unwrap(), l);
    }
}
