//! LP-relayed challenges: a phone or light watcher that holds no ETH for challenge bonds hands
//! its evidence to a relay (an LP or any funded worker), which re-checks it against its own
//! nodes and, if the statement is false, posts the bond and the challenge itself.
//!
//! - **Light side** (`watcher` with `CHALLENGE_RELAY=https://…/v1/challenge`, or `http://` to
//!   loopback or a `.onion`): a challenge it can't fund (its ETH is below the bond plus gas, or
//!   `RELAY_ONLY=1`) is POSTed as `{v, chain, contract, kind, id, reason, reporter, sig}`; `sig`
//!   is the hot key's EIP-191 signature over [`message`], so a report can't be forged in anyone
//!   else's name (the relay credits reporters off chain, from its journal).
//! - **Relay side** (`RELAY_LISTEN=127.0.0.1:8621` on a `watcher` or `lp`): reports are
//!   checked for shape, deployment and signature, de-duplicated and queued (at most
//!   [`MAX_QUEUE`]); the relay's own loop then judges each statement itself and challenges only
//!   a false one. Evidence is a hint, never trusted: a false report costs the relay nothing but a
//!   check.
//! - The dispute inbox (`DISPUTE_LISTEN`, src/dispute.rs) is the other direction: claimants (the
//!   filler, or the fronter that bought the fill, C-4) hand their dispute response to the
//!   verifier.

use alloy_primitives::{Address, U256};
use anyhow::Result;
use serde_json::{Value, json};
use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};

pub const MAX_QUEUE: usize = 256;
const MAX_REASON: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Checkpoint,
    Claim,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Checkpoint => "checkpoint",
            Kind::Claim => "claim",
        }
    }
}

/// One relayed challenge request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub kind: Kind,
    /// Checkpoint id or fill id.
    pub id: U256,
    pub reason: String,
    pub reporter: Address,
}

/// What the reporter signs (EIP-191).
pub fn message(chain: u64, contract: Address, kind: Kind, id: U256, reason: &str) -> String {
    format!("p00rtal challenge relay v1\nchain: {chain}\ncontract: {contract:#x}\nkind: {}\nid: {id}\nreason: {reason}", kind.name())
}

pub fn request(chain: u64, contract: Address, kind: Kind, id: U256, reason: &str, reporter: Address, sig: &[u8; 65]) -> Value {
    json!({"v": 1, "chain": chain, "contract": contract, "kind": kind.name(), "id": id.to_string(), "reason": reason, "reporter": reporter, "sig": alloy_primitives::Bytes::copy_from_slice(sig)})
}

/// Checks one report: shape, this deployment (the light client for checkpoints, the escrow for
/// claims) and the reporter's signature.
pub fn accept(body: &[u8], chain: u64, lc: Address, escrow: Address) -> std::result::Result<Report, &'static str> {
    let v: Value = serde_json::from_slice(body).map_err(|_| "bad_json")?;
    if v["v"].as_u64() != Some(1) {
        return Err("bad_version");
    }
    let kind = match v["kind"].as_str() {
        Some("checkpoint") => Kind::Checkpoint,
        Some("claim") => Kind::Claim,
        _ => return Err("bad_kind"),
    };
    let contract: Address = v["contract"].as_str().and_then(|c| c.parse().ok()).ok_or("bad_contract")?;
    let want = if kind == Kind::Checkpoint { lc } else { escrow };
    if v["chain"].as_u64() != Some(chain) || contract != want {
        return Err("wrong_deployment");
    }
    let id: U256 = v["id"].as_str().and_then(|i| i.parse().ok()).ok_or("bad_id")?;
    let reason = v["reason"].as_str().unwrap_or("");
    if reason.len() > MAX_REASON || reason.chars().any(|c| c.is_control()) {
        return Err("bad_reason");
    }
    let reporter: Address = v["reporter"].as_str().and_then(|r| r.parse().ok()).ok_or("bad_reporter")?;
    let sig: alloy_primitives::Bytes = v["sig"].as_str().and_then(|s| s.parse().ok()).ok_or("bad_signature")?;
    let h = alloy_primitives::eip191_hash_message(message(chain, contract, kind, id, reason));
    if crate::evmkey::recover(h, &sig) != Some(reporter) {
        return Err("bad_signature");
    }
    Ok(Report { kind, id, reason: reason.to_string(), reporter })
}

/// The relay's queue of reports to check, filled by the inbox thread.
#[derive(Default)]
pub struct Queue {
    q: VecDeque<Report>,
    seen: BTreeSet<(Kind, U256)>,
}

impl Queue {
    /// Queues a report unless its statement is already queued or the queue is full.
    pub fn push(&mut self, r: Report) -> std::result::Result<(), &'static str> {
        if self.seen.contains(&(r.kind, r.id)) {
            return Ok(()); // already reported: the first reporter is credited
        }
        if self.q.len() >= MAX_QUEUE {
            return Err("busy");
        }
        self.seen.insert((r.kind, r.id));
        self.q.push_back(r);
        Ok(())
    }

    pub fn drain(&mut self) -> Vec<Report> {
        self.q.drain(..).collect()
    }
}

/// Starts the relay inbox on `listen`.
pub fn serve(listen: &str, chain: u64, lc: Address, escrow: Address) -> Result<Arc<Mutex<Queue>>> {
    let q = Arc::new(Mutex::new(Queue::default()));
    let q2 = q.clone();
    crate::inbox::serve(
        listen,
        "challenge-relay",
        "/v1/challenge",
        Box::new(move |body: &[u8]| {
            let r = accept(body, chain, lc, escrow)?;
            q2.lock().map_err(|_| "busy")?.push(r)
        }),
    )?;
    Ok(q)
}

/// The light side's relay URL (`CHALLENGE_RELAY`), if acceptable.
pub fn relay_url() -> Option<String> {
    std::env::var("CHALLENGE_RELAY").ok().filter(|u| crate::inbox::acceptable_url(u))
}

/// Sends one report, signed by `sign`.
pub fn send(url: &str, chain: u64, contract: Address, kind: Kind, id: U256, reason: &str, reporter: Address, sign: &dyn Fn(alloy_primitives::B256) -> Result<[u8; 65]>) -> Result<()> {
    let sig = sign(alloy_primitives::eip191_hash_message(message(chain, contract, kind, id, reason)))?;
    crate::inbox::post(url, "challenge relay", &request(chain, contract, kind, id, reason, reporter, &sig))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evmkey::HotKey;

    #[test]
    fn reports_are_signed_bound_to_the_deployment_and_deduplicated() {
        let k = HotKey::from_bytes(&[0x33; 32]);
        let (lc, escrow) = (Address::repeat_byte(0x1c), Address::repeat_byte(0xe5));
        let body = |chain: u64, contract: Address, kind: Kind, id: u64, reason: &str, key: &HotKey| {
            let h = alloy_primitives::eip191_hash_message(message(chain, contract, kind, U256::from(id), reason));
            let sig = crate::ticket::sign(key, h).unwrap();
            let mut v = request(chain, contract, kind, U256::from(id), reason, k.address, &sig);
            v["reporter"] = json!(k.address);
            v.to_string()
        };
        let r = accept(body(31337, escrow, Kind::Claim, 7, "tx not on our chain", &k).as_bytes(), 31337, lc, escrow).unwrap();
        assert_eq!((r.kind, r.id, r.reporter), (Kind::Claim, U256::from(7), k.address));
        assert_eq!(accept(body(31337, escrow, Kind::Checkpoint, 7, "", &k).as_bytes(), 31337, lc, escrow), Err("wrong_deployment"), "a checkpoint report names the light client");
        assert_eq!(accept(body(1, escrow, Kind::Claim, 7, "", &k).as_bytes(), 31337, lc, escrow), Err("wrong_deployment"));
        let other = HotKey::from_bytes(&[0x44; 32]);
        assert_eq!(accept(body(31337, escrow, Kind::Claim, 7, "", &other).as_bytes(), 31337, lc, escrow), Err("bad_signature"), "signed by someone else in k's name");
        let tampered = body(31337, escrow, Kind::Claim, 7, "x", &k).replace("\"7\"", "\"8\"");
        assert_eq!(accept(tampered.as_bytes(), 31337, lc, escrow), Err("bad_signature"));
        assert_eq!(accept(body(31337, escrow, Kind::Claim, 7, "a\nb", &k).as_bytes(), 31337, lc, escrow), Err("bad_reason"));
        let mut q = Queue::default();
        q.push(r.clone()).unwrap();
        q.push(r.clone()).unwrap();
        assert_eq!(q.drain().len(), 1, "one challenge per statement");
        for i in 0..MAX_QUEUE as u64 {
            q.push(Report { id: U256::from(1000 + i), ..r.clone() }).unwrap();
        }
        assert_eq!(q.push(Report { id: U256::from(5), ..r }), Err("busy"));
    }
}
