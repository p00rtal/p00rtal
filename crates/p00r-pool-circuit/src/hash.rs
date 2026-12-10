//! Poseidon2 over the BN254 scalar field, t = 3: the pool's only hash (notes, nullifiers, tree).
//!
//! `h(a, b, tag) = Poseidon2([a, b, tag])[0]`. The third state element (the capacity) carries a
//! small domain tag, so a tree node can never equal a note commitment or a nullifier.

use crate::p2_constants::{EXTERNAL_RC, INTERNAL_RC, MAT_DIAG_M_1};
use ark_bn254::Fr;
use ark_ff::{AdditiveGroup, Field};
use std::str::FromStr;
use std::sync::OnceLock;

/// Domain tags (the capacity element). Shared with the Solidity pool and the circuit.
pub const TAG_NODE: u64 = 1;
pub const TAG_PK: u64 = 2;
pub const TAG_NK: u64 = 3;
pub const TAG_P: u64 = 4;
pub const TAG_R: u64 = 5;
pub const TAG_CM: u64 = 6;
pub const TAG_NF: u64 = 7;

/// Parsed round constants.
pub struct Params {
    pub diag_m_1: [Fr; 3],
    pub ext: [[Fr; 3]; 8],
    pub int: [Fr; 56],
}

pub fn params() -> &'static Params {
    static P: OnceLock<Params> = OnceLock::new();
    P.get_or_init(|| {
        let f = |s: &str| Fr::from_str(s).expect("Poseidon2 constant");
        let p = Params {
            diag_m_1: MAT_DIAG_M_1.map(f),
            ext: EXTERNAL_RC.map(|r| r.map(f)),
            int: INTERNAL_RC.map(f),
        };
        // The internal matrix is hard-coded below as J + diag(1, 1, 2).
        assert_eq!(p.diag_m_1, [Fr::from(1u64), Fr::from(1u64), Fr::from(2u64)]);
        p
    })
}

#[inline]
fn sbox(x: Fr) -> Fr {
    let x2 = x.square();
    let x4 = x2.square();
    x4 * x
}

#[inline]
fn mat_ext(s: &mut [Fr; 3]) {
    let sum = s[0] + s[1] + s[2];
    s[0] += sum;
    s[1] += sum;
    s[2] += sum;
}

#[inline]
fn mat_int(s: &mut [Fr; 3]) {
    let sum = s[0] + s[1] + s[2];
    s[0] += sum;
    s[1] += sum;
    s[2] = s[2].double() + sum;
}

/// The Poseidon2 permutation (HorizenLabs instance, R_F = 8, R_P = 56).
pub fn permute(mut s: [Fr; 3]) -> [Fr; 3] {
    let p = params();
    mat_ext(&mut s);
    for rc in &p.ext[..4] {
        for i in 0..3 {
            s[i] = sbox(s[i] + rc[i]);
        }
        mat_ext(&mut s);
    }
    for rc in &p.int {
        s[0] = sbox(s[0] + rc);
        mat_int(&mut s);
    }
    for rc in &p.ext[4..] {
        for i in 0..3 {
            s[i] = sbox(s[i] + rc[i]);
        }
        mat_ext(&mut s);
    }
    s
}

/// The pool's 2-to-1 hash with a domain tag.
pub fn h(a: Fr, b: Fr, tag: u64) -> Fr {
    permute([a, b, Fr::from(tag)])[0]
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_std::rand::{rngs::StdRng, SeedableRng};
    use ark_std::UniformRand;

    #[test]
    fn matches_taceo_poseidon2_kat_and_random() {
        // Known-answer test of the HorizenLabs instance: permutation([0, 1, 2]).
        let out = permute([Fr::from(0u64), Fr::from(1u64), Fr::from(2u64)]);
        assert_eq!(
            out[0],
            Fr::from_str(
                "5297208644449048816064511434384511824916970985131888684874823260532015509555"
            )
            .unwrap()
        );
        let mut rng = StdRng::seed_from_u64(1);
        for _ in 0..64 {
            let s = [Fr::rand(&mut rng), Fr::rand(&mut rng), Fr::rand(&mut rng)];
            assert_eq!(permute(s), taceo_poseidon2::bn254::t3::permutation(&s));
        }
    }
}
