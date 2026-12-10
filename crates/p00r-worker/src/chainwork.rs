//! Zcash chain work for the v0.07 light client (C-5: most-work fork choice).
//!
//! A checkpoint claims the cumulative chain work at its block. Its dispute statement
//! (`IZcashProofVerifier.CheckpointStatement`) is true only if:
//! - `chainWork = parentChainWork + Σ work(header)` over the headers in `(parentHeight, height]`,
//!   each header's work from its compact target `nBits` (zcashd `GetBlockProof`);
//! - no header in `(parentHeight, height + depth]` is dated after `maxTime` (the checkpoint's
//!   EVM post time plus the light client's `timeSlack`).
//!
//! Posters compute the work they claim from their own zebrad's headers and the parent's work as
//! the light client stores it (`chainWork(parentId)`), so it agrees with the statement whatever
//! the deployment's `GENESIS_CHAINWORK` is. Watchers and the dispute verifier check the same sum.

use alloy_primitives::{B256, U256};

/// One Zcash block header, as far as the statement needs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub hash: B256,
    /// The parent's hash (display order), from the header bytes (SPEC H3).
    pub prev: B256,
    pub bits: u32,
    pub time: u64,
}

/// The 256-bit target encoded by a compact `nBits` (Bitcoin's `SetCompact`), or None if it is
/// negative or overflows 256 bits.
pub fn compact_target(bits: u32) -> Option<U256> {
    let size = bits >> 24;
    let word = bits & 0x007f_ffff;
    if word != 0 && bits & 0x0080_0000 != 0 {
        return None; // negative
    }
    if word != 0 && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32)) {
        return None; // overflow
    }
    Some(if size <= 3 { U256::from(word >> (8 * (3 - size))) } else { U256::from(word) << (8 * (size as usize - 3)) })
}

/// The work of one block: `2^256 / (target + 1)`, 0 for an invalid or zero target (zcashd
/// `GetBlockProof`).
pub fn block_work(bits: u32) -> U256 {
    match compact_target(bits) {
        Some(t) if !t.is_zero() => (!t / (t + U256::from(1))) + U256::from(1),
        _ => U256::ZERO,
    }
}

/// Σ work over `headers`.
pub fn span_work(headers: &[Header]) -> U256 {
    headers.iter().fold(U256::ZERO, |acc, h| acc.saturating_add(block_work(h.bits)))
}

/// What a node can say about a checkpoint statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Holds on our chain: a proof can be built (and the dispute verifier may attest it).
    True,
    /// Doesn't hold: challenge it.
    False(String),
    /// Holds so far, but the `depth` headers above it aren't all on our chain yet, so their
    /// time bound can't be checked. Ask again later.
    Wait(String),
}

#[cfg(test)]
impl Verdict {
    pub fn is_false(&self) -> bool {
        matches!(self, Verdict::False(_))
    }
}

/// SPEC C5 (H3): `parent → span → above` is one linked chain. The reason if it isn't.
pub fn check_links(parent_hash: B256, span: &[Header], above: &[Header]) -> Option<String> {
    let mut prev = parent_hash;
    for (i, h) in span.iter().chain(above).enumerate() {
        if h.prev != prev {
            return Some(format!("C5 header {i} of the span does not link to its parent"));
        }
        prev = h.hash;
    }
    None
}

/// The header half of a statement: `span` = our headers in `(parentHeight, height]`, `above` =
/// those we have in `(height, height + depth]` (in order). Hashes are checked by the caller.
pub fn check_span(parent_work: U256, claimed_work: U256, max_time: u64, depth: u32, span: &[Header], above: &[Header]) -> Verdict {
    let sum = parent_work.saturating_add(span_work(span));
    if sum != claimed_work {
        return Verdict::False(format!("chain work {claimed_work} claimed, {sum} on our chain"));
    }
    if let Some(h) = span.iter().chain(above).find(|h| h.time > max_time) {
        return Verdict::False(format!("header {} is dated {} > maxTime {max_time}", h.hash, h.time));
    }
    if (above.len() as u64) < depth as u64 {
        return Verdict::Wait(format!("{} of {depth} headers above it so far", above.len()));
    }
    Verdict::True
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(bits: u32, time: u64) -> Header {
        Header { hash: B256::ZERO, prev: B256::ZERO, bits, time }
    }

    #[test]
    fn work_matches_known_values() {
        // Bitcoin genesis: nBits 0x1d00ffff, chainwork 0x100010001.
        assert_eq!(block_work(0x1d00ffff), U256::from(0x1_0001_0001u64));
        // Zcash regtest powLimit 0x0f0f0f…: nBits 0x200f0f0f → 2^256 / (0x0f0f0f·2^232 + 1) = 17.
        assert_eq!(block_work(0x200f0f0f), U256::from(17u64));
        // Zcash mainnet powLimit (nBits 0x1f07ffff): 2^256 / (0x07ffff·2^224 + 1) = 8192.
        assert_eq!(block_work(0x1f07ffff), U256::from(8192u64));
    }

    #[test]
    fn invalid_targets_have_no_work() {
        assert_eq!(block_work(0), U256::ZERO);
        assert_eq!(block_work(0x0180_0001), U256::ZERO, "negative");
        assert_eq!(block_work(0xff12_3456), U256::ZERO, "overflow");
        assert_eq!(compact_target(0x0312_3456), Some(U256::from(0x12_3456u64)));
        assert_eq!(compact_target(0x0212_3456), Some(U256::from(0x12u64 << 8 | 0x34)));
    }

    #[test]
    fn span_checks_work_time_and_depth() {
        let span = [h(0x200f0f0f, 100), h(0x200f0f0f, 110)];
        let above = [h(0x200f0f0f, 120), h(0x200f0f0f, 130)];
        let w = U256::from(1000u64);
        assert_eq!(check_span(w, w + U256::from(34u64), 200, 2, &span, &above), Verdict::True);
        assert!(check_span(w, w + U256::from(35u64), 200, 2, &span, &above).is_false(), "inflated work");
        assert!(check_span(w, w + U256::from(34u64), 125, 2, &span, &above).is_false(), "a depth header after maxTime");
        assert!(check_span(w, w + U256::from(34u64), 105, 2, &span, &above).is_false(), "a span header after maxTime");
        assert!(matches!(check_span(w, w + U256::from(34u64), 200, 3, &span, &above), Verdict::Wait(_)));
    }
}
