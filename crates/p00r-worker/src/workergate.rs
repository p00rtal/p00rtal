//! The demo's worker gate in the worker (roadmap B19, stage gate P-03; DECISIONS 2026-11-30,
//! "nobody outside joins as a worker"). On a gated deployment the light client's `workerGate()`
//! names a `WorkerGate` (`contracts/src/WorkerGate.sol`): only its keys post checkpoints, reserve
//! fills (every reserve path, so also an executor's `reserveWithSig`) and join the relayer
//! rotation. A role that does one of those checks its key once, at start, and refuses to run off
//! the list, instead of retrying calls the contracts refuse. Watching, challenging, proving and
//! the private pools are open to anyone, so those roles never check.
//!
//! | role | gated call |
//! |------|------------|
//! | `poster` | `postCheckpoint` |
//! | `adversary` (the drill keys are on the gate) | `postCheckpoint`, `reserve` |
//! | `lp` | `reserve`, `reserveFor` |
//! | `executor` | `reserveWithSig` |
//!
//! No worker role joins the rotation yet (`RelayerRotation.join` is gated on chain all the same).

use alloy_primitives::Address;

/// Whether `role` makes a call the gate refuses to an outside key.
pub fn gated(role: &str) -> bool {
    matches!(role, "poster" | "adversary" | "lp" | "executor")
}

/// Why `role` must not start with `key`, if it must not. `gate` is the light client's
/// `workerGate()` (zero: no gate, every key may work); `listed` whether `key` is on it.
pub fn refusal(role: &str, key: Address, gate: Address, listed: bool) -> Option<String> {
    if !gated(role) || gate.is_zero() || listed {
        return None;
    }
    Some(format!(
        "role {role}: key {key} is not on this deployment's worker gate {gate} (roadmap B19: only the house's keys \
         post checkpoints, reserve fills and take relayer turns here); the watcher and prover roles stay open"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> Address {
        Address::repeat_byte(0x11)
    }

    fn gate() -> Address {
        Address::repeat_byte(0x22)
    }

    #[test]
    fn an_outside_key_is_refused_in_every_gated_role() {
        for role in ["poster", "adversary", "lp", "executor"] {
            let m = refusal(role, key(), gate(), false).expect("refused");
            assert!(m.contains(role) && m.contains("worker gate"), "{m}");
        }
    }

    #[test]
    fn a_house_key_passes() {
        for role in ["poster", "adversary", "lp", "executor"] {
            assert_eq!(refusal(role, key(), gate(), true), None);
        }
    }

    #[test]
    fn no_gate_and_open_roles_never_refuse() {
        for role in ["poster", "lp", "executor", "watcher", "prover", "user", "miner", "fronter", "pool-relayer"] {
            assert_eq!(refusal(role, key(), Address::ZERO, false), None, "{role} without a gate");
        }
        for role in ["watcher", "prover", "user", "miner", "fronter", "pool-relayer", "fold-keeper", "report"] {
            assert_eq!(refusal(role, key(), gate(), false), None, "{role} is open to anyone");
        }
    }
}
