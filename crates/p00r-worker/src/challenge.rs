//! v0.11 challenger commit-reveal (an internal record §2.2.1, §2.3.2, §2.4.2).
//!
//! A challenge (`challengeCheckpoint`, `challengeClaim`, `challengeMint`) now carries a salt. It
//! earns its challenger a share of the liar's bond only if the challenger committed
//! `keccak256(abi.encode(SCOPE, id, challenger, salt))` with `commitChallenge` in an **earlier
//! block**. An uncommitted challenge is still accepted (a censored commit must never stop a
//! challenge), but a slash then pays it only its own bond back, and a committed caller may take
//! its seat over within stage 1 (`challengedAt + respondWindow`). So a copier who lifts our
//! challenge from the mempool earns nothing, and our committed reveal displaces it.
//!
//! The watcher therefore commits first and reveals once the commitment sits in a block lower
//! than any block the reveal can land in. With too little time left for two transactions it
//! reveals at once, uncommitted: saving the protocol matters more than the reward.
//!
//! **Arbitrum.** There `block.number` is L1's block number, and many L2 blocks share one. The
//! reveal must wait until the L1 number has moved past the commit's (`reveal_floor`: the head's
//! `l1BlockNumber` when the node reports one, else the head + 1).
//!
//! The salt is derived, not stored: `keccak256(seed ‖ scope ‖ id)`, with `seed` a one-way subkey
//! of the hot key (or a random per-process seed for dev accounts). So a restarted worker finds its
//! own commitment again, and nobody else can compute it before the reveal.

use alloy_primitives::{Address, B256, U256, keccak256};
use alloy_sol_types::SolValue;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scope {
    Checkpoint,
    Claim,
    // BurnMint's `SCOPE_MINT` ("p00rtal.challenge.mint.v1"): the worker doesn't challenge mints
    // (Lane P mints exist only on test chains; the sim's drill challenges them itself).
}

impl Scope {
    /// The contract's `SCOPE_*` constant.
    pub fn tag(self) -> B256 {
        keccak256(match self {
            Scope::Checkpoint => "p00rtal.challenge.checkpoint.v1",
            Scope::Claim => "p00rtal.challenge.claim.v1",
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Scope::Checkpoint => "checkpoint",
            Scope::Claim => "claim",
        }
    }
}

/// Our salt for challenging `id` in `scope`.
pub fn salt(seed: &[u8; 32], scope: Scope, id: U256) -> B256 {
    keccak256((B256::from(*seed), scope.tag(), id).abi_encode())
}

/// The commitment `commitChallenge` takes for a challenge of `id` by `challenger` with `salt`.
pub fn commitment(scope: Scope, id: U256, challenger: Address, salt: B256) -> B256 {
    keccak256((scope.tag(), id, challenger, salt).abi_encode())
}

/// The lowest `block.number` a transaction sent now can execute in: the head + 1, or on
/// Arbitrum (the head block carries `l1BlockNumber`) the head's L1 block number, which the next
/// L2 blocks may share.
pub fn reveal_floor(head: u64, l1_block_number: Option<u64>) -> u64 {
    match l1_block_number {
        Some(l1) => l1,
        None => head + 1,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Send `commitChallenge(c)` now; reveal once it is mined in an earlier block.
    Commit,
    /// Our commitment is not yet below the reveal floor (on Arbitrum: the L1 number has not moved).
    Wait,
    /// Send the challenge now. `committed`: the seat counts as committed (paid on a slash).
    Reveal { committed: bool },
    /// Nothing useful to send: a takeover needs a commitment and there is no time for one.
    Skip,
}

/// - `committed_at`: `challengeCommit(c)` (0 = none);
/// - `floor`: `reveal_floor` now;
/// - `takeover`: the seat is held by someone else's uncommitted challenge (only a committed
///   reveal can take it, within stage 1);
/// - `secs_left`: until the window this challenge must land in closes; `min_secs`: what a
///   commit then a reveal need.
pub fn next(committed_at: u64, floor: u64, takeover: bool, secs_left: u64, min_secs: u64) -> Step {
    if committed_at != 0 && committed_at < floor {
        return Step::Reveal { committed: true };
    }
    if secs_left <= min_secs {
        // No time for two blocks: an open seat is taken uncommitted (it pays nothing on a slash
        // but stops the lie); a held seat can't be taken without a commitment.
        return if takeover { Step::Skip } else { Step::Reveal { committed: false } };
    }
    if committed_at == 0 { Step::Commit } else { Step::Wait }
}

/// Seconds a commit then a reveal need (CHALLENGE_COMMIT_SECS, default 4 × INTERVAL + 30; on
/// Arbitrum add an L1 block, about 12 s, through the env).
pub fn min_secs(interval: u64) -> u64 {
    crate::env("CHALLENGE_COMMIT_SECS", "").parse().unwrap_or(4 * interval + 30)
}

/// Chain ids whose `block.number` is L1's (Arbitrum One, Nova, Sepolia).
pub fn is_arbitrum(chain_id: u64) -> bool {
    matches!(chain_id, 42161 | 42170 | 421614)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commit_then_reveal_in_a_later_block() {
        // nothing committed, time enough: commit first
        assert_eq!(next(0, 11, false, 1_000, 60), Step::Commit);
        // committed in block 10, the reveal lands in 11 or later: committed
        assert_eq!(next(10, 11, false, 1_000, 60), Step::Reveal { committed: true });
        // committed in block 11 (not mined below the floor yet): wait
        assert_eq!(next(11, 11, false, 1_000, 60), Step::Wait);
        // too late for two transactions: reveal uncommitted on an open seat, skip a takeover
        assert_eq!(next(0, 11, false, 30, 60), Step::Reveal { committed: false });
        assert_eq!(next(11, 11, false, 30, 60), Step::Reveal { committed: false });
        assert_eq!(next(0, 11, true, 30, 60), Step::Skip);
        // a takeover with a mined commitment goes ahead even late
        assert_eq!(next(10, 11, true, 30, 60), Step::Reveal { committed: true });
        assert_eq!(next(0, 11, true, 1_000, 60), Step::Commit);
    }

    #[test]
    fn arbitrum_waits_for_the_l1_number_to_advance() {
        // Several L2 blocks share L1 block 500: a commit at 500 can't be revealed until the head's
        // L1 number passes it, however many L2 blocks go by.
        let floor = reveal_floor(9_000_123, Some(500));
        assert_eq!(floor, 500);
        assert_eq!(next(500, floor, false, 100_000, 60), Step::Wait);
        assert_eq!(next(500, reveal_floor(9_000_999, Some(500)), false, 100_000, 60), Step::Wait);
        assert_eq!(next(500, reveal_floor(9_001_000, Some(501)), false, 100_000, 60), Step::Reveal { committed: true });
        // elsewhere the next block is always later
        assert_eq!(reveal_floor(500, None), 501);
        assert_eq!(next(500, reveal_floor(500, None), false, 100_000, 60), Step::Reveal { committed: true });
        assert!(is_arbitrum(42161) && is_arbitrum(421614) && !is_arbitrum(8453) && !is_arbitrum(1));
    }

    #[test]
    fn commitment_is_abi_encode_of_scope_id_challenger_salt() {
        let who = Address::repeat_byte(7);
        let s = B256::repeat_byte(9);
        let c = commitment(Scope::Claim, U256::from(5), who, s);
        let mut raw = [0u8; 128];
        raw[..32].copy_from_slice(keccak256("p00rtal.challenge.claim.v1").as_slice());
        raw[63] = 5;
        raw[76..96].copy_from_slice(who.as_slice());
        raw[96..].copy_from_slice(s.as_slice());
        assert_eq!(c, keccak256(raw));
        assert_ne!(c, commitment(Scope::Checkpoint, U256::from(5), who, s), "binds the scope");
        assert_ne!(c, commitment(Scope::Claim, U256::from(5), Address::repeat_byte(8), s), "binds the challenger");
        assert_ne!(c, commitment(Scope::Claim, U256::from(6), who, s), "binds the id");
        // the salt depends on the seed, the scope and the id
        let seed = [3u8; 32];
        assert_ne!(salt(&seed, Scope::Claim, U256::from(5)), salt(&[4u8; 32], Scope::Claim, U256::from(5)));
        assert_ne!(salt(&seed, Scope::Claim, U256::from(5)), salt(&seed, Scope::Checkpoint, U256::from(5)));
        assert_ne!(salt(&seed, Scope::Claim, U256::from(5)), salt(&seed, Scope::Claim, U256::from(6)));
    }
}
