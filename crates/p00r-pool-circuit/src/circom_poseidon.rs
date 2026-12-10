//! The original (circom-compatible) Poseidon, t = 3, R_F = 8, R_P = 57: only for the
//! Poseidon vs Poseidon2 comparison (R1CS constraints, native speed, Solidity gas).
//! Constants from `light-poseidon` (Apache-2.0); cross-checked against its hasher.

use crate::circuit::{mul, Num, Res};
use ark_bn254::Fr;
use ark_ff::Field;
use ark_relations::r1cs::ConstraintSystemRef;
use light_poseidon::{parameters::bn254_x5::get_poseidon_parameters, PoseidonParameters};
use std::sync::OnceLock;

pub fn params() -> &'static PoseidonParameters<Fr> {
    static P: OnceLock<PoseidonParameters<Fr>> = OnceLock::new();
    P.get_or_init(|| get_poseidon_parameters::<Fr>(3).expect("t = 3 parameters"))
}

/// The permutation on [capacity, a, b] (circom's layout).
pub fn permute(mut s: [Fr; 3]) -> [Fr; 3] {
    let p = params();
    let half = p.full_rounds / 2;
    let total = p.full_rounds + p.partial_rounds;
    for r in 0..total {
        for i in 0..3 {
            s[i] += p.ark[r * 3 + i];
        }
        if r < half || r >= half + p.partial_rounds {
            for x in s.iter_mut() {
                *x = x.pow([5]);
            }
        } else {
            s[0] = s[0].pow([5]);
        }
        let mut n = [Fr::from(0u64); 3];
        for (i, ni) in n.iter_mut().enumerate() {
            for j in 0..3 {
                *ni += p.mds[i][j] * s[j];
            }
        }
        s = n;
    }
    s
}

/// The same permutation in R1CS (81 S-boxes, 243 constraints), to count constraints.
pub fn permute_gadget(cs: &ConstraintSystemRef<Fr>, mut s: [Num; 3]) -> Res<[Num; 3]> {
    let p = params();
    let half = p.full_rounds / 2;
    let total = p.full_rounds + p.partial_rounds;
    for r in 0..total {
        for i in 0..3 {
            s[i] = s[i].add(&Num::constant(p.ark[r * 3 + i]));
        }
        let full = r < half || r >= half + p.partial_rounds;
        for i in 0..3 {
            if full || i == 0 {
                let x2 = mul(cs, &s[i], &s[i])?;
                let x4 = mul(cs, &x2, &x2)?;
                s[i] = mul(cs, &x4, &s[i])?;
            }
        }
        let mut n = [Num::zero(), Num::zero(), Num::zero()];
        for (i, ni) in n.iter_mut().enumerate() {
            for j in 0..3 {
                *ni = ni.add(&s[j].scale(p.mds[i][j]));
            }
        }
        s = n;
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use light_poseidon::{Poseidon, PoseidonHasher};

    #[test]
    fn matches_light_poseidon() {
        let mut hasher = Poseidon::<Fr>::new_circom(2).unwrap();
        let a = Fr::from(1u64);
        let b = Fr::from(2u64);
        assert_eq!(
            permute([Fr::from(0u64), a, b])[0],
            hasher.hash(&[a, b]).unwrap()
        );
    }
}
