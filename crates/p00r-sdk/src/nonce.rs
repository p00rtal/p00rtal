//! The escrow's nonce bitmap (`nonceBitmap[signer][nonce >> 8]`, bit `nonce & 0xff`), shared by
//! fronts and intents. A nonce is used once and in any order.
//!
//! The core holds no state and reads no chain: the caller reads a bitmap word (`nonceBitmap`)
//! and keeps its own list of nonces it has signed but not yet seen used.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use alloy_primitives::U256;

/// The bitmap word and the bit of `nonce`.
pub fn position(nonce: U256) -> (U256, u8) {
    (nonce >> 8, nonce.as_limbs()[0] as u8)
}

/// The lowest nonce of word `word_pos` that is free on chain (`onchain_word` is that word of the
/// bitmap) and not in `pending`. `None`: the word is full, read the next one.
pub fn pick(word_pos: U256, onchain_word: U256, pending: &[U256]) -> Option<U256> {
    // A word index above 2^248 has no nonces (the nonce would not fit 256 bits).
    if word_pos >> 248 != U256::ZERO {
        return None;
    }
    (0..=255u8).filter(|b| !onchain_word.bit(*b as usize)).map(|b| (word_pos << 8) | U256::from(b)).find(|n| !pending.contains(n))
}

/// The `invalidateNonces(wordPos, mask)` calls that cancel `nonces`: one per word, in order.
pub fn invalidate_masks(nonces: &[U256]) -> Vec<(U256, U256)> {
    let mut by_word: BTreeMap<U256, U256> = BTreeMap::new();
    for n in nonces {
        let (word, bit) = position(*n);
        *by_word.entry(word).or_default() |= U256::from(1u8) << (bit as usize);
    }
    by_word.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn picks_the_lowest_free_bit_and_skips_pending_ones() {
        assert_eq!(pick(U256::ZERO, U256::ZERO, &[]), Some(U256::ZERO));
        assert_eq!(pick(U256::ZERO, U256::from(0b1011u8), &[]), Some(U256::from(2)));
        assert_eq!(pick(U256::ZERO, U256::from(0b1011u8), &[U256::from(2)]), Some(U256::from(4)));
        assert_eq!(pick(U256::ZERO, U256::MAX, &[]), None);
        assert_eq!(pick(U256::from(1), U256::from(1), &[]), Some(U256::from(257)));
        assert_eq!(pick(U256::from(1), U256::from(1), &[U256::from(257)]), Some(U256::from(258)), "never reissues a pending nonce");
        assert_eq!(pick(U256::from(1) << 248, U256::ZERO, &[]), None);
        let top = (U256::from(1) << 248) - U256::from(1);
        assert_eq!(pick(top, U256::MAX >> 1, &[]), Some(U256::MAX));
    }

    #[test]
    fn position_and_masks_agree_with_the_contract() {
        // _useNonce: bit = 1 << (nonce & 0xff), word = nonce >> 8
        assert_eq!(position(U256::from(0x1234u64)), (U256::from(0x12), 0x34));
        assert_eq!(position(U256::MAX), (U256::MAX >> 8, 255));
        let m = invalidate_masks(&[U256::from(3), U256::from(5), U256::from(256 + 1), U256::from(3)]);
        assert_eq!(m, vec![(U256::ZERO, U256::from(0b101000u8)), (U256::from(1), U256::from(0b10u8))]);
        assert!(invalidate_masks(&[]).is_empty());
        // every picked nonce lands on the bit it was picked from
        for w in [0u64, 1, 77] {
            let n = pick(U256::from(w), U256::from(0xffu8), &[]).unwrap();
            assert_eq!(position(n), (U256::from(w), 8));
        }
    }
}
