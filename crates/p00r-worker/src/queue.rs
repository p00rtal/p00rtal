//! The v0.08 settlement queues (`contracts/README.md`, "v0.08 audit fixes", H-1 and M-3).
//!
//! When a claim is posted it takes a place in two FIFO queues: the anchor capacity
//! (`claimSlot.capEnd`, against `capacityAt(lightClient.tipHeight() + depth)`, which grows by
//! κ × subsidy per Zcash block) and the settle-time slot (`claimSlot.notBefore`). `finalizeClaim`
//! reverts (`AnchorCapReached`, `SettleCapReached`) until both have opened. A queued claim is
//! **not stuck**: it keeps its fill alive (`expireFill` needs no claim) and settles once its slot
//! opens, so workers wait for it instead of retrying, alerting or dropping the fill. `0` in
//! either field means that cap is off.

use alloy_primitives::U256;

/// A claim's place in both queues, read from the escrow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    pub cap_end: U256,
    pub not_before: u64,
}

/// The light client's view the anchor queue depends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capacity {
    /// `capacityAt(tipHeight + depth)`.
    pub now: U256,
    /// `capacityAt(h + 1) − capacityAt(h)`: capacity per Zcash block.
    pub per_block: U256,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    /// `finalizeClaim` succeeds now (as far as the queues go).
    Open,
    /// Queued: `blocks` more light-client blocks (anchor capacity) and/or `secs` more seconds
    /// (settle slot). Not stuck.
    Queued { blocks: u64, secs: u64 },
}

pub fn wait(slot: Slot, cap: Capacity, now: u64) -> Wait {
    let blocks = if slot.cap_end.is_zero() || slot.cap_end <= cap.now {
        0
    } else if cap.per_block.is_zero() {
        u64::MAX
    } else {
        (slot.cap_end - cap.now).div_ceil(cap.per_block).saturating_to()
    };
    let secs = slot.not_before.saturating_sub(now);
    if blocks == 0 && secs == 0 { Wait::Open } else { Wait::Queued { blocks, secs } }
}

/// A short human line for logs and `status`.
pub fn describe(w: Wait, block_secs: u64) -> String {
    match w {
        Wait::Open => "slot open".into(),
        Wait::Queued { blocks, secs } => {
            let mut parts = vec![];
            if blocks == u64::MAX {
                parts.push("anchor capacity: no growth (subsidy 0?)".to_string());
            } else if blocks > 0 {
                parts.push(format!("anchor capacity in {blocks} light-client blocks (~{} min)", blocks.saturating_mul(block_secs) / 60));
            }
            if secs > 0 {
                parts.push(format!("settle slot in {secs} s"));
            }
            format!("queued (not stuck): {}", parts.join(", "))
        }
    }
}

/// How far ahead of us the queues reach: the next claim posted now would take its place after
/// `cap_queue` and `slot_end` (`queueEnds()`), so these are the backlog a new claim waits on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Backlog {
    pub cap_ahead: U256,
    pub secs_ahead: u64,
}

pub fn backlog(cap_queue: U256, slot_end: u64, cap: Capacity, now: u64) -> Backlog {
    Backlog { cap_ahead: cap_queue.saturating_sub(cap.now), secs_ahead: slot_end.saturating_sub(now) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queued_claims_wait_and_then_open() {
        let u = U256::from;
        let cap = Capacity { now: u(1_000), per_block: u(100) };
        assert_eq!(wait(Slot { cap_end: u(0), not_before: 0 }, cap, 50), Wait::Open, "caps off");
        assert_eq!(wait(Slot { cap_end: u(1_000), not_before: 50 }, cap, 50), Wait::Open, "exactly at capacity, at notBefore");
        assert_eq!(wait(Slot { cap_end: u(1_001), not_before: 0 }, cap, 50), Wait::Queued { blocks: 1, secs: 0 });
        assert_eq!(wait(Slot { cap_end: u(1_250), not_before: 80 }, cap, 50), Wait::Queued { blocks: 3, secs: 30 });
        assert_eq!(wait(Slot { cap_end: u(2_000), not_before: 0 }, Capacity { now: u(1_000), per_block: u(0) }, 0), Wait::Queued { blocks: u64::MAX, secs: 0 });
        assert!(describe(Wait::Queued { blocks: 3, secs: 30 }, 25).contains("not stuck"));
        assert_eq!(backlog(u(1_500), 90, cap, 50), Backlog { cap_ahead: u(500), secs_ahead: 40 });
        assert_eq!(backlog(u(500), 10, cap, 50), Backlog { cap_ahead: u(0), secs_ahead: 0 });
    }
}
