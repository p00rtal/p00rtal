//! The Fiat-Shamir transcript, Keccak-256 in a duplex shape the EVM runs with one `keccak256` per
//! challenge. Specified here and mirrored in `contracts/src/stark/StarkVerifier.sol` (its
//! transcript section: `_tNew`, `_tU32`, `_tCd`, `_tSqueeze`, `_tBase`, `_tExt`, `_tBits`).
//!
//! State `s`, 32 bytes, starts as `keccak256("p00r-stark/v1")`. Observing appends bytes to a
//! pending buffer `b`: a field element as its 4-byte big-endian canonical word, a digest as its 32
//! bytes. Every sample first absorbs: `s = keccak256(s || b)`, `b = ""`, then reads `s` as a
//! 256-bit big-endian integer `v`:
//!
//! - a base-field challenge is `v mod p` (statistical distance from uniform below 2^-224);
//! - an extension challenge is `EXT_DEGREE` base challenges (four; five with the `ext5`
//!   feature), coefficient 0 first;
//! - `sample_bits(k)` is `v mod 2^k`.
//!
//! Proof-of-work (grinding): observe the witness `w`, then `sample_bits(pow_bits) == 0`.

use p3_baby_bear::BabyBear;
use p3_challenger::{CanObserve, CanSample, CanSampleBits, FieldChallenger, GrindingChallenger};
use p3_field::extension::BinomialExtensionField;
use p3_field::{AbstractExtensionField, AbstractField, PrimeField32};
use p3_symmetric::Hash;

use crate::hash::keccak256;
use crate::EXT_DEGREE;

/// The transcript's domain separator, hashed to its initial state.
pub const DOMAIN: &[u8] = b"p00r-stark/v1";

#[derive(Clone, Debug)]
pub struct KeccakChallenger {
    state: [u8; 32],
    pending: Vec<u8>,
}

impl Default for KeccakChallenger {
    fn default() -> Self {
        Self::new()
    }
}

impl KeccakChallenger {
    pub fn new() -> Self {
        Self { state: keccak256(DOMAIN), pending: Vec::new() }
    }

    /// The current state, for tests that compare with the Solidity transcript.
    pub fn state(&self) -> [u8; 32] {
        self.state
    }

    fn squeeze(&mut self) -> [u8; 32] {
        let mut input = Vec::with_capacity(32 + self.pending.len());
        input.extend_from_slice(&self.state);
        input.extend_from_slice(&self.pending);
        self.state = keccak256(&input);
        self.pending.clear();
        self.state
    }
}

/// `v mod p` for a 256-bit big-endian `v`.
fn reduce_be(bytes: &[u8; 32]) -> u32 {
    let p = BabyBear::ORDER_U32 as u64;
    let mut r: u64 = 0;
    for &b in bytes {
        r = ((r << 8) | b as u64) % p;
    }
    r as u32
}

impl CanObserve<BabyBear> for KeccakChallenger {
    fn observe(&mut self, value: BabyBear) {
        self.pending.extend_from_slice(&value.as_canonical_u32().to_be_bytes());
    }
}

impl CanObserve<Hash<BabyBear, u8, 32>> for KeccakChallenger {
    fn observe(&mut self, value: Hash<BabyBear, u8, 32>) {
        let digest: [u8; 32] = value.into();
        self.pending.extend_from_slice(&digest);
    }
}

impl CanSample<BabyBear> for KeccakChallenger {
    fn sample(&mut self) -> BabyBear {
        let s = self.squeeze();
        BabyBear::from_canonical_u32(reduce_be(&s))
    }
}

impl CanSample<BinomialExtensionField<BabyBear, EXT_DEGREE>> for KeccakChallenger {
    fn sample(&mut self) -> BinomialExtensionField<BabyBear, EXT_DEGREE> {
        let coeffs: Vec<BabyBear> = (0..EXT_DEGREE).map(|_| CanSample::<BabyBear>::sample(self)).collect();
        BinomialExtensionField::from_base_slice(&coeffs)
    }
}

impl CanSampleBits<usize> for KeccakChallenger {
    fn sample_bits(&mut self, bits: usize) -> usize {
        assert!(bits < 64, "sample_bits: at most 63 bits");
        let s = self.squeeze();
        let low = u64::from_be_bytes(s[24..32].try_into().expect("8 bytes"));
        (low & ((1u64 << bits) - 1)) as usize
    }
}

impl FieldChallenger<BabyBear> for KeccakChallenger {}

impl GrindingChallenger for KeccakChallenger {
    type Witness = BabyBear;

    fn grind(&mut self, bits: usize) -> BabyBear {
        let witness = (0..BabyBear::ORDER_U32)
            .map(BabyBear::from_canonical_u32)
            .find(|w| self.clone().check_witness(bits, *w))
            .expect("no proof-of-work witness in the field");
        assert!(self.check_witness(bits, witness));
        witness
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reduce_matches_u128_for_small_values() {
        let mut b = [0u8; 32];
        b[24..32].copy_from_slice(&0x1234_5678_9abc_def0u64.to_be_bytes());
        assert_eq!(reduce_be(&b) as u64, 0x1234_5678_9abc_def0u64 % BabyBear::ORDER_U32 as u64);
    }

    #[test]
    fn an_extension_challenge_is_ext_degree_base_challenges() {
        use p3_field::AbstractExtensionField;
        let mut a = KeccakChallenger::new();
        a.observe(BabyBear::from_canonical_u32(3));
        let mut b = a.clone();
        let e: crate::Challenge = a.sample();
        let base: Vec<BabyBear> = (0..EXT_DEGREE).map(|_| CanSample::<BabyBear>::sample(&mut b)).collect();
        assert_eq!(<crate::Challenge as AbstractExtensionField<BabyBear>>::as_base_slice(&e), &base[..]);
        assert_eq!(a.state(), b.state(), "one squeeze a coefficient");
    }

    #[test]
    fn grinding_finds_a_witness_the_check_accepts() {
        let mut c = KeccakChallenger::new();
        c.observe(BabyBear::from_canonical_u32(7));
        let mut v = c.clone();
        let w = c.grind(8);
        assert!(v.check_witness(8, w));
    }
}
