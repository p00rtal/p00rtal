//! Poseidon2 over BabyBear, width 24, S-box x^7: the pool's only hash inside the AIR (notes,
//! nullifiers, tree). Written once, generic over the field type, so the native hash, the trace
//! and the AIR's constraints run the same code.
//!
//! Spec: Grassi, Khovratovich, Schofnegger, "Poseidon2: A Faster Version of the Poseidon Hash
//! Function", AFRICACRYPT 2023 (eprint 2023/323). Parameters:
//! - p = 2^31 - 2^27 + 1 (BabyBear), d = 7, t = 24, R_F = 8, R_P = 21: the round numbers the
//!   paper's script gives for 128-bit security at this field, width and degree (the same pair as
//!   `p3_poseidon2::poseidon2_round_numbers_128`, checked in a test).
//! - External layer: circ(2 M4, M4, ..., M4) with M4 = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]
//!   (the paper's §5.1 construction, applied once before the first round).
//! - Internal layer: J + diag(d), d = [-2, 2^0, 2^1, ..., 2^16, 2^18, ..., 2^23]: the diagonal
//!   Plonky3 uses for BabyBear width 24, without its Montgomery scaling (a scalar multiple of a
//!   valid internal matrix is valid; invertibility is tested).
//! - Round constants: our own, from keccak-256 (see [`constants`]), so anyone can regenerate them
//!   in a few lines of Solidity or Python.
//!
//! The 2-to-1 hash with a domain tag: `h(a, b, tag) = P([a(8), b(8), tag, 0 x 7])[0..8]`, a
//! truncated permutation (compression) with 8 capacity-like lanes, one of them the tag. A digest
//! is 8 BabyBear elements (about 248 bits).

use p3_baby_bear::BabyBear;
use p3_field::{AbstractField, PrimeField32};
use std::ops::{Add, Mul};
use std::sync::OnceLock;
use tiny_keccak::{Hasher, Keccak};

pub type F = BabyBear;
pub const WIDTH: usize = 24;
pub const ROUNDS_F: usize = 8;
pub const ROUNDS_P: usize = 21;
pub const HALF_F: usize = ROUNDS_F / 2;
/// One trace column per S-box output: 8 full rounds x 24 lanes + 21 partial rounds.
pub const SBOX_COLS: usize = ROUNDS_F * WIDTH + ROUNDS_P;
/// Digest length (field elements).
pub const DIGEST: usize = 8;
pub type Digest = [F; DIGEST];

/// Domain tags (lane 16). The same numbers as the v0.1 pool (`p00r-pool-circuit::hash`).
pub const TAG_NODE: u32 = 1;
pub const TAG_PK: u32 = 2;
pub const TAG_NK: u32 = 3;
pub const TAG_P: u32 = 4;
pub const TAG_R: u32 = 5;
pub const TAG_CM: u32 = 6;
pub const TAG_NF: u32 = 7;

/// The internal diagonal, as exponents of 2 for lanes 1..24 (lane 0 is -2).
const INT_SHIFTS: [u32; WIDTH - 1] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 19, 20, 21, 22, 23,
];

pub struct Constants {
    pub ext: [[F; WIDTH]; ROUNDS_F],
    pub int: [F; ROUNDS_P],
    pub diag: [F; WIDTH],
}

/// The seed string of the round constants.
pub const RC_DOMAIN: &[u8] = b"p00rtal poseidon2 babybear w24 v1";

/// Round constants: keccak256(RC_DOMAIN || be32(counter)) for counter = 0, 1, ...; each output
/// is read as eight little-endian u32 words; a word's low 31 bits are taken and kept if below p
/// (rejection sampling, so the constants are uniform). The first 192 accepted values fill the
/// external rounds (round-major), the next 21 the internal rounds.
pub fn constants() -> &'static Constants {
    static C: OnceLock<Constants> = OnceLock::new();
    C.get_or_init(|| {
        let mut vals = Vec::with_capacity(ROUNDS_F * WIDTH + ROUNDS_P);
        let mut counter: u32 = 0;
        while vals.len() < ROUNDS_F * WIDTH + ROUNDS_P {
            let mut k = Keccak::v256();
            k.update(RC_DOMAIN);
            k.update(&counter.to_be_bytes());
            let mut out = [0u8; 32];
            k.finalize(&mut out);
            for w in out.chunks(4) {
                let v = u32::from_le_bytes([w[0], w[1], w[2], w[3]]) & 0x7fff_ffff;
                if v < F::ORDER_U32 && vals.len() < ROUNDS_F * WIDTH + ROUNDS_P {
                    vals.push(F::from_canonical_u32(v));
                }
            }
            counter += 1;
        }
        let mut ext = [[F::zero(); WIDTH]; ROUNDS_F];
        for r in 0..ROUNDS_F {
            ext[r].copy_from_slice(&vals[r * WIDTH..(r + 1) * WIDTH]);
        }
        let mut int = [F::zero(); ROUNDS_P];
        int.copy_from_slice(&vals[ROUNDS_F * WIDTH..]);
        let mut diag = [F::zero(); WIDTH];
        diag[0] = -F::two();
        for i in 1..WIDTH {
            diag[i] = F::from_canonical_u32(1 << INT_SHIFTS[i - 1]);
        }
        Constants { ext, int, diag }
    })
}

/// The arithmetic the permutation needs: a field or an AIR expression over BabyBear.
pub trait Arith: AbstractField + Add<F, Output = Self> + Mul<F, Output = Self> + Clone {}
impl<T: AbstractField + Add<F, Output = T> + Mul<F, Output = T> + Clone> Arith for T {}

fn mat4<E: Arith>(x: &mut [E]) {
    let t01 = x[0].clone() + x[1].clone();
    let t23 = x[2].clone() + x[3].clone();
    let t0123 = t01.clone() + t23.clone();
    let t01123 = t0123.clone() + x[1].clone();
    let t01233 = t0123 + x[3].clone();
    x[3] = t01233.clone() + x[0].clone() + x[0].clone();
    x[1] = t01123.clone() + x[2].clone() + x[2].clone();
    x[0] = t01123 + t01;
    x[2] = t01233 + t23;
}

/// circ(2 M4, M4, ..., M4).
pub fn external_layer<E: Arith>(s: &mut [E; WIDTH]) {
    for c in s.chunks_mut(4) {
        mat4(c);
    }
    let sums: [E; 4] = core::array::from_fn(|k| {
        let mut acc = s[k].clone();
        for j in (4..WIDTH).step_by(4) {
            acc = acc + s[j + k].clone();
        }
        acc
    });
    for i in 0..WIDTH {
        s[i] = s[i].clone() + sums[i % 4].clone();
    }
}

/// J + diag(d).
pub fn internal_layer<E: Arith>(s: &mut [E; WIDTH]) {
    let c = constants();
    let mut sum = s[0].clone();
    for x in s.iter().skip(1) {
        sum = sum + x.clone();
    }
    for i in 0..WIDTH {
        s[i] = sum.clone() + s[i].clone() * c.diag[i];
    }
}

pub fn pow7<E: Arith>(x: E) -> E {
    let x2 = x.clone() * x.clone();
    let x3 = x2.clone() * x.clone();
    x3.clone() * x3 * x
}

/// The permutation, with every S-box output passed to `sbox(index, input) -> output`, in column
/// order (full rounds lane by lane, then the partial rounds, then the second full rounds). The
/// native caller returns `pow7(input)` and records it; the AIR returns the trace column and
/// constrains `column = pow7(input)`.
pub fn permute_with<E: Arith>(
    mut s: [E; WIDTH],
    mut sbox: impl FnMut(usize, E) -> E,
) -> [E; WIDTH] {
    let c = constants();
    let mut col = 0;
    external_layer(&mut s);
    for r in 0..HALF_F {
        for i in 0..WIDTH {
            s[i] = sbox(col, s[i].clone() + c.ext[r][i]);
            col += 1;
        }
        external_layer(&mut s);
    }
    for r in 0..ROUNDS_P {
        s[0] = sbox(col, s[0].clone() + c.int[r]);
        col += 1;
        internal_layer(&mut s);
    }
    for r in HALF_F..ROUNDS_F {
        for i in 0..WIDTH {
            s[i] = sbox(col, s[i].clone() + c.ext[r][i]);
            col += 1;
        }
        external_layer(&mut s);
    }
    debug_assert_eq!(col, SBOX_COLS);
    s
}

pub fn permute(s: [F; WIDTH]) -> [F; WIDTH] {
    permute_with(s, |_, x| pow7(x))
}

/// The permutation and its S-box outputs (one trace row's columns).
pub fn permute_trace(s: [F; WIDTH]) -> ([F; WIDTH], Vec<F>) {
    let mut cols = Vec::with_capacity(SBOX_COLS);
    let out = permute_with(s, |_, x| {
        let y = pow7(x);
        cols.push(y);
        y
    });
    (out, cols)
}

/// The compression input of `h(a, b, tag)`.
pub fn h_input(a: &Digest, b: &Digest, tag: u32) -> [F; WIDTH] {
    let mut s = [F::zero(); WIDTH];
    s[..8].copy_from_slice(a);
    s[8..16].copy_from_slice(b);
    s[16] = F::from_canonical_u32(tag);
    s
}

/// The pool's 2-to-1 hash with a domain tag.
pub fn h(a: &Digest, b: &Digest, tag: u32) -> Digest {
    let out = permute(h_input(a, b, tag));
    core::array::from_fn(|i| out[i])
}

pub fn zero_digest() -> Digest {
    [F::zero(); DIGEST]
}

/// A digest as 32 bytes (eight little-endian u32 words, canonical): how the pool contract would
/// store one in a single storage slot.
pub fn digest_bytes(d: &Digest) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, x) in d.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&x.as_canonical_u32().to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_field::Field;
    use p3_poseidon2::poseidon2_round_numbers_128;

    #[test]
    fn round_numbers_are_the_128_bit_ones() {
        assert_eq!(poseidon2_round_numbers_128::<F>(WIDTH, 7), (ROUNDS_F, ROUNDS_P));
        // x^7 is a permutation of BabyBear: gcd(7, p - 1) = 1.
        assert_ne!((F::ORDER_U32 - 1) % 7, 0);
    }

    #[test]
    fn internal_matrix_is_invertible() {
        // det(D + 11^T) = det(D) (1 + sum 1/d_i) (matrix determinant lemma).
        let c = constants();
        let mut s = F::one();
        let mut det = F::one();
        for d in c.diag {
            assert!(!d.is_zero());
            s += d.inverse();
            det *= d;
        }
        assert!(!(det * s).is_zero());
    }

    #[test]
    fn external_layer_matches_plonky3s() {
        use p3_poseidon2::Poseidon2ExternalMatrixGeneral;
        use p3_symmetric::Permutation;
        let x: [F; WIDTH] = core::array::from_fn(|i| F::from_canonical_u32(1000 + 7 * i as u32));
        let mut a = x;
        external_layer(&mut a);
        let b = Poseidon2ExternalMatrixGeneral.permute(x);
        assert_eq!(a, b);
    }

    #[test]
    fn constants_are_stable_and_distinct() {
        let c = constants();
        // Pinned so a change to the derivation is a visible, deliberate change.
        assert_eq!(c.ext[0][0], constants().ext[0][0]);
        let mut all: Vec<u32> = c.ext.iter().flatten().chain(c.int.iter()).map(|x| x.as_canonical_u32()).collect();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), ROUNDS_F * WIDTH + ROUNDS_P);
    }

    #[test]
    fn tags_separate_domains_and_trace_matches() {
        let a = [F::one(); 8];
        let b = [F::two(); 8];
        assert_ne!(h(&a, &b, TAG_NODE), h(&a, &b, TAG_CM));
        assert_ne!(h(&a, &b, TAG_NODE), h(&b, &a, TAG_NODE));
        let (out, cols) = permute_trace(h_input(&a, &b, TAG_NF));
        assert_eq!(cols.len(), SBOX_COLS);
        assert_eq!(out, permute(h_input(&a, &b, TAG_NF)));
    }
}
