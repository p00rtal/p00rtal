//! Quantum mode (PQ7, an internal record; the rule and the steps are in
//! an internal record). Off by default: `QUANTUM_MODE=1` turns it on.
//!
//! What it changes, and only this:
//! - **Watcher.** A Lane P (shielded) claim is no longer judged true on its Halo2 proof, since a
//!   discrete-log break would let anyone forge one. It is judged only once its receiver has
//!   confirmed the payment (`QUANTUM_CONFIRMED`, below); until then it waits, and an unconfirmed
//!   claim inside the deadline margin (the F2 margin: the last quarter of the challenge window,
//!   or `DEADLINE_MARGIN`) is FALSE and challenged. A confirmed claim is judged as before. Lane T
//!   claims and checkpoints are unchanged.
//! - **Fronter.** It fronts no shielded fill (Lane P or Z; only Lane T, whose payment is public).
//! - **LP.** It reserves nothing new and signs no reserve intent (entries stop on our side too,
//!   also after the switch's 24 h pause has run out). Fills already reserved are paid, claimed
//!   and answered as before: exits are never stopped.
//!
//! **Confirmations.** `QUANTUM_CONFIRMED` names a file of JSON lines, one per confirmed payment:
//! `{"chainId": 84532, "escrow": "0x…", "fillId": "12", "paymentTag": "0x…"}`. All four must
//! match the claim. The file is re-read on every check, so a confirmation counts as soon as it
//! is written. A receiver writes it for its own watcher (its wallet saw the payment); nothing in
//! it is signed, so a watcher must only take confirmations from a source it trusts (its own
//! wallet, or its operator). The second watcher client (watchers/p00r-watch-py) reads the same
//! format and applies the same rule (cross-client vector `watchers/vectors/quantum-mode.json`).
//!
//! What it does **not** do: it makes no part of the system post-quantum. It stops trusting the
//! one public check (Lane P's Halo2 proof) that a quantum computer could forge, and leans on the
//! receiver, who knows whether it was paid.

use alloy_primitives::{Address, B256, U256};
use serde_json::Value;
use std::path::Path;

/// Lane P's id in the escrow (as `LANE_P` in main.rs).
const LANE_P: u8 = 1;

/// Whether quantum mode is on (`QUANTUM_MODE=1`). Read on every call (tests flip it); a running
/// worker sees a change only after a restart, as with any environment variable.
pub fn on() -> bool {
    std::env::var("QUANTUM_MODE").is_ok_and(|v| v.trim() == "1")
}

/// What a watcher does with a claim this round, before reading any Zcash data.
#[derive(Debug, PartialEq, Eq)]
pub enum Gate {
    /// Judge it as usual (quantum mode off, not Lane P, or confirmed by its receiver).
    Judge,
    /// Not judged this round: an unconfirmed Lane P claim before the deadline margin.
    Wait,
    /// FALSE: an unconfirmed Lane P claim inside the deadline margin. Challenge it.
    Unconfirmed,
}

/// The quantum rule for one claim. `near`: inside the deadline margin.
pub fn claim_gate(mode_on: bool, lane: u8, confirmed: bool, near: bool) -> Gate {
    match (mode_on && lane == LANE_P, confirmed, near) {
        (false, _, _) | (true, true, _) => Gate::Judge,
        (true, false, false) => Gate::Wait,
        (true, false, true) => Gate::Unconfirmed,
    }
}

/// Whether `path` (JSON lines) confirms the payment `tag` of `fill_id` on this deployment. A
/// missing file confirms nothing; a malformed line is skipped (it confirms nothing either).
pub fn confirmed_in(path: &Path, chain_id: u64, escrow: Address, fill_id: U256, tag: B256) -> bool {
    let Ok(text) = std::fs::read_to_string(path) else { return false };
    text.lines().filter_map(|l| serde_json::from_str::<Value>(l.trim()).ok()).any(|v| {
        let num = |k: &str| match &v[k] {
            Value::Number(n) => n.as_u64().map(U256::from),
            Value::String(s) => s.parse::<U256>().ok(),
            _ => None,
        };
        num("chainId") == Some(U256::from(chain_id))
            && v["escrow"].as_str().and_then(|s| s.parse::<Address>().ok()) == Some(escrow)
            && num("fillId") == Some(fill_id)
            && v["paymentTag"].as_str().and_then(|s| s.parse::<B256>().ok()) == Some(tag)
    })
}

/// [`confirmed_in`] on `QUANTUM_CONFIRMED` (unset: nothing is confirmed).
pub fn confirmed(chain_id: u64, escrow: Address, fill_id: U256, tag: B256) -> bool {
    std::env::var("QUANTUM_CONFIRMED").is_ok_and(|p| confirmed_in(Path::new(&p), chain_id, escrow, fill_id, tag))
}

/// The keccak256 of the quantum advisory's exact bytes: the `advisoryHash` the Safe posts with
/// `EntrySwitch.trigger` (docs/advisories/quantum-event-v1.txt). Tests only: the worker needs no
/// copy of it, and the release build reads nothing outside the crate.
#[cfg(test)]
fn advisory_hash() -> B256 {
    alloy_primitives::keccak256(include_bytes!("../../../docs/advisories/quantum-event-v1.txt"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("p00r-quantum-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn the_rule_touches_only_unconfirmed_lane_p_claims_in_quantum_mode() {
        for lane in [0u8, 1, 2] {
            for c in [false, true] {
                for n in [false, true] {
                    assert_eq!(claim_gate(false, lane, c, n), Gate::Judge, "off by default changes nothing");
                }
            }
        }
        assert_eq!(claim_gate(true, 0, false, true), Gate::Judge, "Lane T: its payment is public");
        assert_eq!(claim_gate(true, 2, false, true), Gate::Judge, "Lane Z: already false without a verifier");
        assert_eq!(claim_gate(true, 1, true, true), Gate::Judge, "a confirmed Lane P claim is judged as before");
        assert_eq!(claim_gate(true, 1, false, false), Gate::Wait, "the receiver still has time to confirm");
        assert_eq!(claim_gate(true, 1, false, true), Gate::Unconfirmed);
    }

    /// The cross-client vector: the Python watcher's tests read the same file.
    #[test]
    fn the_cross_client_vector_holds() {
        let v: Value = serde_json::from_str(include_str!("../../../watchers/vectors/quantum-mode.json")).unwrap();
        let d = tmp("vector");
        let conf = d.join("confirmed.jsonl");
        let lines: Vec<String> = v["confirmations"].as_array().unwrap().iter().map(|c| c.as_str().map(String::from).unwrap_or_else(|| c.to_string())).collect();
        std::fs::write(&conf, lines.join("\n")).unwrap();
        let chain = v["chainId"].as_u64().unwrap();
        let escrow: Address = v["escrow"].as_str().unwrap().parse().unwrap();
        for c in v["cases"].as_array().unwrap() {
            let fill: U256 = c["fillId"].as_str().unwrap().parse().unwrap();
            let tag: B256 = c["paymentTag"].as_str().unwrap().parse().unwrap();
            let confirmed = confirmed_in(&conf, chain, escrow, fill, tag);
            let got = claim_gate(c["quantumMode"].as_bool().unwrap(), c["lane"].as_u64().unwrap() as u8, confirmed, c["near"].as_bool().unwrap());
            let want = match c["expect"].as_str().unwrap() {
                "judge" => Gate::Judge,
                "wait" => Gate::Wait,
                "challenge" => Gate::Unconfirmed,
                e => panic!("unknown expectation {e}"),
            };
            assert_eq!(got, want, "case {}", c["name"]);
        }
        assert!(!confirmed_in(&d.join("missing"), chain, escrow, U256::from(1), B256::ZERO), "no file: nothing confirmed");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_advisory_hash_is_the_one_the_runbook_names() {
        let runbook = include_str!("../../../docs/RUNBOOK-quantum-event-v0.1.md");
        assert!(runbook.contains(&advisory_hash().to_string()), "an internal record names the advisory's keccak256 {}", advisory_hash());
    }
}
