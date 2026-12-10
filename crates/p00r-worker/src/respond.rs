//! v0.08 responder commit-reveal (audit L-6, `contracts/README.md`).
//!
//! An answer (`respondClaim`, `respondCheckpoint`) pays the challenger's bond to the responder
//! only if it committed `keccak256(abi.encode(id, responder, keccak256(proof)))` with
//! `commitResponse` in an **earlier block**; otherwise the bond goes to the claim's poster (the
//! escrow: `claimedBy`, else the filler) or the checkpoint's poster. So a worker answering
//! someone else's challenge commits first and answers once the commitment is mined: a copier of
//! its proof from the mempool then gains nothing, and our worker is paid.
//!
//! The decision is stateless (the chain holds the commitment, `responseCommit(c)`): commit if
//! there is none; answer once it is at or below the head block (the answer lands in a later
//! block). When we are the payee anyway (our own claim or checkpoint), or too little time is left
//! for two transactions, answer at once: saving a true statement matters more than the bond.

use alloy_primitives::{Address, B256, U256, keccak256};
use alloy_sol_types::SolValue;

/// The commitment for an answer to dispute `id` by `responder` with `proof`.
pub fn commitment(id: U256, responder: Address, proof: &[u8]) -> B256 {
    keccak256((id, responder, keccak256(proof)).abi_encode())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Send `commitResponse(c)` now; answer in a later round (or right after it is mined).
    Commit,
    /// Our commitment is not mined at or below the head yet.
    Wait,
    /// Answer now. `paid`: the bond comes to us (committed earlier, or we are the payee anyway).
    Respond { paid: bool },
}

/// - `committed_at`: `responseCommit(c)` (0 = none);
/// - `head`: the latest block number;
/// - `payee_anyway`: we are the poster the uncommitted answer pays (W-1, our own statement);
/// - `secs_left`: until the answer window closes; `min_secs`: what a commit then an answer needs.
pub fn next(committed_at: u64, head: u64, payee_anyway: bool, secs_left: u64, min_secs: u64) -> Step {
    if payee_anyway {
        return Step::Respond { paid: true };
    }
    if committed_at != 0 && committed_at <= head {
        return Step::Respond { paid: true };
    }
    if secs_left <= min_secs {
        // no time for two blocks: save the statement, the bond goes to the poster
        return Step::Respond { paid: false };
    }
    if committed_at == 0 { Step::Commit } else { Step::Wait }
}

/// Seconds a commit then an answer need (RESPOND_COMMIT_SECS, default 4 × INTERVAL + 30).
pub fn min_secs(interval: u64) -> u64 {
    crate::env("RESPOND_COMMIT_SECS", "").parse().unwrap_or(4 * interval + 30)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commit_then_answer_in_a_later_block() {
        // our own statement (W-1): answer at once, we are paid as the poster
        assert_eq!(next(0, 10, true, 1_000, 60), Step::Respond { paid: true });
        // someone else's: commit first
        assert_eq!(next(0, 10, false, 1_000, 60), Step::Commit);
        // the commitment is in block 11, the head is 10: not mined yet as far as we know
        assert_eq!(next(11, 10, false, 1_000, 60), Step::Wait);
        // mined at or below the head: the answer lands in a later block
        assert_eq!(next(10, 10, false, 1_000, 60), Step::Respond { paid: true });
        // too late for two transactions: answer anyway (the statement is saved, the poster paid)
        assert_eq!(next(0, 10, false, 30, 60), Step::Respond { paid: false });
        assert_eq!(next(11, 10, false, 30, 60), Step::Respond { paid: false });
    }

    #[test]
    fn commitment_is_abi_encode_of_id_responder_proof_hash() {
        let r = Address::repeat_byte(7);
        let c = commitment(U256::from(5), r, &[1u8]);
        let mut raw = [0u8; 96];
        raw[31] = 5;
        raw[44..64].copy_from_slice(r.as_slice());
        raw[64..].copy_from_slice(keccak256([1u8]).as_slice());
        assert_eq!(c, keccak256(raw));
        assert_ne!(c, commitment(U256::from(5), Address::repeat_byte(8), &[1u8]), "binds the responder");
        assert_ne!(c, commitment(U256::from(5), r, &[2u8]), "binds the proof");
    }
}
