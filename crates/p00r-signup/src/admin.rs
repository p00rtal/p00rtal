//! Admin review: open sealed applications (seal secret), approve into the faucet's invite store
//! (`p00r_faucet::server::invite::Store`, linked, same file lock as `p00r-faucet admin`), reject.
//!
//! Approval, in one locked update of the invite store:
//! 1. If the application carries an invite code, redeem it for the applicant's key and role
//!    (it uses a slot of the referrer's code and joins that tree). Otherwise, or if the code
//!    doesn't work, approve the key directly into a new tree.
//! 2. Unless the slots are all zero, issue the tester a code of their own (pre-beta default
//!    `{lp: 0, light: 2}`) in the tester's tree, so the tree cap counts what it grows.
//! 3. Delete the queue record (retention: sealed contact data goes with it).
//!
//! The applicant learns the result from a text memo to the reply UA inside the sealed box:
//! [`Decision`] carries the address and text; the CLI sends it from the reply float or prints
//! it for sending by hand.

use crate::chain::{self, Net};
use crate::format::{Private, fmt_code};
use crate::queue::{Checked, Queue, Record};
use anyhow::{Context, Result, anyhow, ensure};
use p00r_faucet::server::invite::{Store, invite_tag};
use std::collections::BTreeMap;

pub struct Opened {
    pub id: String,
    pub record: Record,
    pub app: Checked,
    /// `None` if the box doesn't open with this seal key (sealed to another key).
    pub private: Option<Private>,
    /// PQ11: a v2 (hybrid) box from the onion or CLI channel, or a v1 (classical) one: every
    /// memo application, and any made without the hybrid key.
    pub kind: crate::seal::BoxKind,
}

/// Opens either box (v1 classical or v2 hybrid) with the one seal secret.
pub fn open(record: &Record, id: &str, seal_sk: &[u8; 32]) -> Result<Opened> {
    let app = record.application()?;
    let kind = crate::seal::BoxKind::of(&app.sealed);
    let private = crate::seal::open_any(seal_sk, &app.sealed).and_then(|p| Private::from_bytes(&p).ok());
    Ok(Opened { id: id.to_string(), record: record.clone(), app, private, kind })
}

pub fn open_all(q: &Queue, seal_sk: &[u8; 32]) -> Result<Vec<Opened>> {
    q.list()?.iter().map(|(id, r)| open(r, id, seal_sk)).collect()
}

/// The faucet's invite store with what approvals need from the faucet config.
pub struct Faucet {
    pub pepper: [u8; 32],
    pub store: Store,
    pub tree_cap: u32,
    pub roles: Vec<String>,
}

impl Faucet {
    pub fn from_config(path: &std::path::Path) -> Result<Self> {
        let cfg = p00r_faucet::server::config::Config::load(path)?;
        let pepper = p00r_faucet::server::state::StateDir::open(&cfg.state_dir)?.pepper()?;
        Ok(Self { pepper, store: Store::open(cfg.invites.clone())?, tree_cap: cfg.tree_cap, roles: cfg.roles.keys().cloned().collect() })
    }
    pub fn registered(&mut self, key: &p00r_faucet::sig::Address) -> Option<String> {
        let tag = invite_tag(&self.pepper, key);
        self.store.update(|d| Ok(d.keys.get(&tag).map(|e| e.role.clone()))).ok().flatten()
    }
}

#[derive(Debug)]
pub struct Decision {
    /// Where the notice goes (Orchard-only UA re-encoded from the sealed receiver).
    pub reply_ua: String,
    pub reply_receiver: [u8; 43],
    pub text: String,
    /// The tester's new code, if one was issued (also inside `text`).
    pub code: Option<String>,
    /// The application's own code was redeemed (referral).
    pub redeemed_referral: bool,
}

fn slots_str(s: &BTreeMap<String, u32>) -> String {
    s.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(",")
}

#[allow(clippy::too_many_arguments)]
pub fn approve(q: &Queue, seal_sk: &[u8; 32], faucet: &mut Faucet, net: &Net, id: &str, role: &str, slots: &BTreeMap<String, u32>, faucet_url: &str) -> Result<Decision> {
    ensure!(faucet.roles.iter().any(|r| r == role), "role {role:?} is not configured in the faucet");
    for r in slots.keys() {
        ensure!(faucet.roles.iter().any(|x| x == r), "slot role {r:?} is not configured in the faucet");
    }
    let rec = q.list()?.remove(id).with_context(|| format!("no pending application {id}"))?;
    let o = open(&rec, id, seal_sk)?;
    let p = o.private.clone().ok_or_else(|| anyhow!("the application is not sealed to this seal key"))?;
    ensure!(chain::receiver_ok(&p.reply), "the reply receiver is not a valid Orchard address");
    let tag = invite_tag(&faucet.pepper, &o.app.key);
    let want: u32 = slots.values().sum();
    let cap = faucet.tree_cap.max(1 + want);
    let (code, redeemed) = faucet.store.update(|d| {
        let mut redeemed = false;
        if let Some(c) = &p.code {
            // An unknown or spent code (or an already registered key) falls back to approval.
            redeemed = d.redeem(&fmt_code(c), role, tag).is_ok();
        }
        let tree = if redeemed { d.keys[&tag].tree } else { d.approve(tag, role, None, cap)? };
        let code = if want > 0 { Some(d.issue(slots.clone(), Some(tree), 0)?.0) } else { None };
        Ok((code, redeemed))
    })?;
    let ss = slots_str(slots);
    let text = crate::format::reply_text(&o.app.key, Ok((role, code.as_deref().map(|c| (c, ss.as_str())))), faucet_url);
    q.remove(id)?;
    Ok(Decision { reply_ua: chain::encode_ua(&p.reply, net), reply_receiver: p.reply, text, code, redeemed_referral: redeemed })
}

/// Deletes the record. With `notify`, returns the "not approved" notice to send.
pub fn reject(q: &Queue, seal_sk: &[u8; 32], net: &Net, id: &str, notify: bool) -> Result<Option<Decision>> {
    let rec = q.remove(id)?.with_context(|| format!("no pending application {id}"))?;
    if !notify {
        return Ok(None);
    }
    let o = open(&rec, id, seal_sk)?;
    let Some(p) = o.private else { return Ok(None) };
    let text = crate::format::reply_text(&o.app.key, Err(()), "");
    Ok(Some(Decision { reply_ua: chain::encode_ua(&p.reply, net), reply_receiver: p.reply, text, code: None, redeemed_referral: false }))
}

/// Contact text for display: printable characters only (it is applicant-controlled).
pub fn printable(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}
