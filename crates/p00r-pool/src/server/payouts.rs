//! The payout loop (one thread, owns the wallet): scan, settle sent payouts, fix the amounts of
//! epochs whose delay has passed, send one payment at a time, consolidate small notes.
//!
//! Epoch life: `open` → (end + `delay_secs`, every found block ≥ `min_conf` deep) `computed` →
//! `sent` → `confirmed`; a sent payment that expires unmined goes back to `computed`. Admin
//! forfeits (`forfeits.json`) apply until an epoch is computed. `pause.payouts` stops new
//! payments (scanning goes on).

use super::accounting::{self, Status, Tag};
use super::core::Core;
use super::wallet::Wallet;
use crate::proto;
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;

/// `forfeits.json`: `{"<epoch>": ["<tag hex>", …]}`, written by `p00r-pool admin forfeit`.
pub fn read_forfeits(path: &std::path::Path) -> BTreeMap<u64, BTreeSet<Tag>> {
    let mut out: BTreeMap<u64, BTreeSet<Tag>> = BTreeMap::new();
    let Ok(text) = std::fs::read_to_string(path) else { return out };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        super::log("forfeits.json is not JSON: ignored");
        return out;
    };
    for (e, tags) in v.as_object().cloned().unwrap_or_default() {
        let Ok(e) = e.parse::<u64>() else { continue };
        for t in tags.as_array().cloned().unwrap_or_default() {
            if let Some(t) = t.as_str().and_then(p00r_faucet::hex::decode_fixed::<16>) {
                out.entry(e).or_default().insert(t);
            }
        }
    }
    out
}

pub fn tick(core: &Core, w: &mut Wallet, forfeits_path: &std::path::Path) -> Result<()> {
    let tip = w.scan()?;
    let now = proto::now_unix();
    let (acfg, pcfg) = (&core.cfg.accounting, &core.cfg.payouts);

    // 1. Settle sent payments.
    {
        let mut l = core.ledger.lock().unwrap();
        for e in l.epochs.values_mut().filter(|e| e.status == Status::Sent) {
            let txid = e.txid.clone().unwrap_or_default();
            if let Some(h) = w.mined(&txid) {
                if tip + 1 >= h + pcfg.min_conf.min(3) {
                    e.status = Status::Confirmed;
                    e.mined_at = h;
                    super::log(&format!("epoch {}: payout {}… mined at {h}", e.id, &txid[..txid.len().min(16)]));
                }
            } else if tip > e.expiry {
                e.status = Status::Computed;
                e.txid = None;
                super::log(&format!("epoch {}: payout expired unmined; will rebuild", e.id));
            }
        }
    }

    // 2. Fix the amounts of epochs past their delay.
    let current = core.epoch_now();
    let forfeits = read_forfeits(forfeits_path);
    {
        let mut l = core.ledger.lock().unwrap();
        let uas = l.uas.clone();
        let ids = l.ids.clone();
        for e in l.epochs.values_mut().filter(|e| e.status == Status::Open && e.id < current) {
            let end = (e.id + 1) * acfg.epoch_secs;
            if now < end + pcfg.delay_secs {
                continue;
            }
            if !pcfg.enabled {
                e.status = Status::Skipped;
                e.reason = "payouts_disabled".into();
                continue;
            }
            let mut total = 0u64;
            let mut waiting = false;
            for b in &e.blocks {
                if b.height + pcfg.min_conf > tip + 1 {
                    waiting = true;
                    break;
                }
                if !w.is_on_chain(b.height, &b.hash)? {
                    continue; // reorged away: earns nothing
                }
                match w.coinbase_value(b.height, &b.hash) {
                    Some(v) => total += v,
                    None if b.height < w.scanned.saturating_sub(5) => {} // not ours (e.g. block 1's Sapling coinbase)
                    None => waiting = true,
                }
            }
            if waiting {
                continue;
            }
            let budget = accounting::budget(total, acfg);
            let empty = BTreeSet::new();
            let lines = accounting::split(budget, &e.keys, acfg, forfeits.get(&e.id).unwrap_or(&empty), &uas, &ids);
            e.budget = budget;
            e.lines = lines;
            if e.paid() == 0 {
                e.status = Status::Skipped;
                e.reason = if budget == 0 { "no_confirmed_blocks".into() } else { "nothing_to_pay".into() };
            } else {
                e.status = Status::Computed;
            }
            super::log(&format!("epoch {}: budget {budget} zat from {} block(s), {} line(s), {} zat to pay", e.id, e.blocks.len(), e.lines.len(), e.paid()));
        }
    }

    if core.paused_payouts.load(Ordering::SeqCst) {
        return Ok(());
    }
    // 3. One payment in flight at a time (simple note accounting, no chained change).
    let busy = core.ledger.lock().unwrap().epochs.values().any(|e| e.status == Status::Sent);
    if busy {
        return Ok(());
    }
    let next = core.ledger.lock().unwrap().epochs.values().find(|e| e.status == Status::Computed).cloned();
    if let Some(e) = next {
        let net = w.net;
        let mut outs = vec![];
        for li in e.lines.iter().filter(|l| l.zat > 0) {
            let Some(ua) = &li.ua else { continue };
            match p00r_faucet::server::payout::zec::parse_ua(ua, net) {
                Ok(a) => outs.push((a, li.zat)),
                Err(_) => super::log(&format!("epoch {}: payout address of {} no longer parses; skipped", e.id, &accounting::tag_hex(&li.tag)[..8])),
            }
        }
        let t = std::time::Instant::now();
        match w.build(&outs, tip, pcfg.anchor_depth, pcfg.expiry_delta, pcfg.max_inputs, None) {
            Ok(s) => {
                let expiry = tip + 1 + pcfg.expiry_delta;
                super::log(&format!("epoch {}: payment built in {:.1} s ({} inputs, {} outputs, fee {} zat)", e.id, t.elapsed().as_secs_f64(), s.inputs.len(), outs.len(), s.fee));
                let sent = w.send(&s, expiry);
                let mut l = core.ledger.lock().unwrap();
                let ep = l.epoch_mut(e.id);
                match sent {
                    Ok(true) | Err(_) => {
                        ep.status = Status::Sent;
                        ep.txid = Some(s.txid.clone());
                        ep.expiry = expiry;
                        super::log(&format!("epoch {}: payout sent {}…", e.id, &s.txid[..16]));
                        // Put it in the next job now rather than at the next refresh.
                        core.refresh.store(true, Ordering::SeqCst);
                    }
                    Ok(false) => {}
                }
            }
            // Returned, not logged: the payout loop logs a message once until it changes
            // (an epoch waiting for coinbase maturity retries every 10 s).
            Err(err) => anyhow::bail!("epoch {}: payment not built: {err:#}", e.id),
        }
        return Ok(());
    }
    // 4. Consolidate when idle.
    let (_, count) = w.balance();
    if count > pcfg.consolidate_above && tip > pcfg.anchor_depth {
        let ids = w.smallest(tip - pcfg.anchor_depth, pcfg.max_inputs);
        if ids.len() >= 2 {
            match w.build(&[], tip, pcfg.anchor_depth, pcfg.expiry_delta, pcfg.max_inputs, Some(&ids)) {
                Ok(s) => {
                    let _ = w.send(&s, tip + 1 + pcfg.expiry_delta);
                    super::log(&format!("wallet: consolidating {} notes ({}…)", s.inputs.len(), &s.txid[..16]));
                }
                Err(err) => super::log(&format!("wallet: consolidation not built: {err}")),
            }
        }
    }
    Ok(())
}
