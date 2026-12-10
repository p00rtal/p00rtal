// SPDX-License-Identifier: MIT OR Apache-2.0
//! A **P1-shaped** circuit, for proving-time and domain-size measurements only (local testing).
//!
//! It is NOT the P1 statement of `an internal record` §7 and is not wired to
//! Solidity: it is the v0.1 transact circuit plus constraints of the size and kind the
//! hashlocked-note extras would add, all of them real R1CS constraints:
//! - the hashlock `h = H(s, 0, TAG_HL)` with `s` private (the claim proves the preimage privately);
//! - the lock note's extra commitment over `(h, amountOut, t1, bridgerKey, refundKey)`:
//!   `lk1 = H(h, amountOut·2^64 + t1, TAG_LK1)`, `lk2 = H(bridgerKey, refundKey, TAG_LK2)`,
//!   `lockCm = H(lk1, lk2, TAG_LK)` (3 hashes), with `amountOut < 2^96` and `t1 < 2^64`;
//! - a 64-bit time comparison `tPub <= t1` against a public time `tPub < 2^64`;
//! - the reveal field: a public input bound by a constraint, equal to `s` when the transact is
//!   a release (`rel = 1`), free otherwise.
//!
//! Public inputs: the transact's 8, then `reveal`, then `tPub`. The design adds one public input
//! (the reveal field); this shape adds two (the reveal and a public time bound) so that the
//! domain-size margin is measured on the safe side. The time could later be packed into a slot
//! input's unused high bits (bits 160..253), which would remove one instance variable.
//!
//! The Groth16 parameters are an **INSECURE seeded dev setup** (`dev_setup`), like `prover`.

use crate::circuit::{h_gadget, mul, witness, Num, Res, TransactCircuit};
use crate::hash::h;
use ark_bn254::{Bn254, Fr};
use ark_ff::{AdditiveGroup, BigInteger, Field, One, PrimeField, Zero};
use ark_groth16::{Groth16, Proof, ProvingKey, VerifyingKey};
use ark_relations::r1cs::{
    ConstraintSynthesizer, ConstraintSystem, ConstraintSystemRef, LinearCombination,
    OptimizationGoal, SynthesisMode, Variable,
};
use ark_snark::{CircuitSpecificSetupSNARK, SNARK};
use ark_std::rand::{rngs::StdRng, CryptoRng, RngCore, SeedableRng};

/// Domain tags of the hashlock extras (after the pool's 1..7).
pub const TAG_HL: u64 = 8;
pub const TAG_LK1: u64 = 9;
pub const TAG_LK2: u64 = 10;
pub const TAG_LK: u64 = 11;

pub const LABEL: &str = "P1-SHAPED (size model, not the P1 statement); INSECURE DEV SETUP";

/// The hashlocked-note extras' witness and their two public inputs.
#[derive(Clone, Debug)]
pub struct P1Extra {
    pub s: Fr,
    pub amount_out: u128,
    pub t1: u64,
    pub bridger_key: Fr,
    pub refund_key: Fr,
    /// The transact is a release: the reveal field must equal `s`.
    pub release: bool,
    /// Public: the reveal field (`s` for a release, random otherwise).
    pub reveal: Fr,
    /// Public: the time bound the claim is checked against (`t_pub <= t1`).
    pub t_pub: u64,
}

impl P1Extra {
    pub fn lock_cm(&self) -> Fr {
        let hl = h(self.s, Fr::zero(), TAG_HL);
        let packed = Fr::from(self.amount_out) * Fr::from(2u64).pow([64]) + Fr::from(self.t1);
        let lk1 = h(hl, packed, TAG_LK1);
        let lk2 = h(self.bridger_key, self.refund_key, TAG_LK2);
        h(lk1, lk2, TAG_LK)
    }

    pub fn public(&self) -> [Fr; 2] {
        [self.reveal, Fr::from(self.t_pub)]
    }
}

#[derive(Clone, Debug)]
pub struct P1ShapeCircuit {
    pub inner: TransactCircuit,
    pub extra: Option<P1Extra>,
}

impl P1ShapeCircuit {
    pub fn blank(depth: usize) -> Self {
        P1ShapeCircuit {
            inner: TransactCircuit::blank(depth),
            extra: None,
        }
    }
}

fn input(cs: &ConstraintSystemRef<Fr>, v: Option<Fr>) -> Res<Num> {
    let var = cs.new_input_variable(|| v.ok_or(ark_relations::r1cs::SynthesisError::AssignmentMissing))?;
    Ok(Num {
        lc: var.into(),
        val: v,
    })
}

fn bit(cs: &ConstraintSystemRef<Fr>, v: Option<bool>) -> Res<Num> {
    let b = witness(cs, v.map(Fr::from))?;
    cs.enforce_constraint(
        b.lc.clone(),
        b.lc.clone() - (Fr::one(), Variable::One),
        LinearCombination::zero(),
    )?;
    Ok(b)
}

/// `n` boolean witnesses whose weighted sum is the value (a range check to `n` bits).
fn bits_of(cs: &ConstraintSystemRef<Fr>, v: Option<Fr>, n: usize) -> Res<Num> {
    let le = v.map(|x| x.into_bigint().to_bits_le());
    let mut sum = Num::zero();
    let mut w = Fr::one();
    for i in 0..n {
        let b = bit(cs, le.as_ref().map(|bits| bits[i]))?;
        sum = sum.add(&b.scale(w));
        w.double_in_place();
    }
    Ok(sum)
}

fn enforce_eq(cs: &ConstraintSystemRef<Fr>, a: &Num, b: &Num) -> Res<()> {
    cs.enforce_constraint(
        &a.lc - &b.lc,
        LinearCombination::from(Variable::One),
        LinearCombination::zero(),
    )
}

impl ConstraintSynthesizer<Fr> for P1ShapeCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Res<()> {
        // The transact first: it allocates public inputs 1..8 in the verifier's order.
        self.inner.generate_constraints(cs.clone())?;
        let cs = &cs;
        let x = self.extra.as_ref();
        let reveal = input(cs, x.map(|x| x.reveal))?;
        let t_pub_in = input(cs, x.map(|x| Fr::from(x.t_pub)))?;
        mul(cs, &reveal, &reveal)?; // bound, as extHash is

        let s = witness(cs, x.map(|x| x.s))?;
        let hl = h_gadget(cs, &s, &Num::zero(), TAG_HL)?;
        let amount = bits_of(cs, x.map(|x| Fr::from(x.amount_out)), 96)?;
        let t1 = bits_of(cs, x.map(|x| Fr::from(x.t1)), 64)?;
        let t_pub = bits_of(cs, x.map(|x| Fr::from(x.t_pub)), 64)?;
        enforce_eq(cs, &t_pub, &t_pub_in)?;
        // t1 - tPub in [0, 2^64): tPub <= t1.
        let diff = bits_of(cs, x.map(|x| Fr::from(x.t1) - Fr::from(x.t_pub)), 64)?;
        enforce_eq(cs, &diff, &t1.sub(&t_pub))?;
        let packed = amount.scale(Fr::from(2u64).pow([64])).add(&t1);
        let lk1 = h_gadget(cs, &hl, &packed, TAG_LK1)?;
        let bk = witness(cs, x.map(|x| x.bridger_key))?;
        let rk = witness(cs, x.map(|x| x.refund_key))?;
        let lk2 = h_gadget(cs, &bk, &rk, TAG_LK2)?;
        let lock_cm = h_gadget(cs, &lk1, &lk2, TAG_LK)?;
        let lock_cm_w = witness(cs, x.map(|x| x.lock_cm()))?;
        enforce_eq(cs, &lock_cm, &lock_cm_w)?;
        // A release reveals s: rel * (reveal - s) = 0.
        let rel = bit(cs, x.map(|x| x.release))?;
        cs.enforce_constraint(
            rel.lc.clone(),
            &reveal.lc - &s.lc,
            LinearCombination::zero(),
        )?;
        Ok(())
    }
}

/// (constraints, instance variables incl. the constant one, Groth16 domain size, satisfied).
pub fn shape(c: P1ShapeCircuit) -> (usize, usize, usize, bool) {
    let cs = ConstraintSystem::<Fr>::new_ref();
    cs.set_optimization_goal(OptimizationGoal::Constraints);
    let has_witness = c.extra.is_some() && c.inner.w.is_some();
    if !has_witness {
        cs.set_mode(SynthesisMode::Setup);
    }
    c.generate_constraints(cs.clone()).expect("synthesize");
    cs.finalize();
    let ok = has_witness && cs.is_satisfied().unwrap_or(false);
    let (n, i) = (cs.num_constraints(), cs.num_instance_variables());
    (n, i, (n + i).next_power_of_two(), ok)
}

pub fn dev_setup(depth: usize, seed: u64) -> (ProvingKey<Bn254>, VerifyingKey<Bn254>) {
    let mut rng = StdRng::seed_from_u64(seed);
    Groth16::<Bn254>::setup(P1ShapeCircuit::blank(depth), &mut rng).expect("setup")
}

pub fn prove<R: RngCore + CryptoRng>(
    pk: &ProvingKey<Bn254>,
    c: P1ShapeCircuit,
    rng: &mut R,
) -> Proof<Bn254> {
    Groth16::<Bn254>::prove(pk, c, rng).expect("prove")
}

pub fn verify(vk: &VerifyingKey<Bn254>, public: &[Fr], proof: &Proof<Bn254>) -> bool {
    Groth16::<Bn254>::verify(vk, public, proof).unwrap_or(false)
}

/// The deepest tree depth whose P1-shaped circuit still fits a 2^14 Groth16 domain.
pub fn deepest_2_14() -> usize {
    let mut best = 0;
    for d in 1..=32 {
        if shape(P1ShapeCircuit::blank(d)).2 <= 1 << 14 {
            best = d;
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::note::{ExtData, Keys, Note};
    use crate::tree::LeanImt;
    use crate::wallet::{build, NewNote, Owned};
    use ark_std::UniformRand;

    fn extra(rng: &mut StdRng, release: bool) -> P1Extra {
        let s = Fr::rand(rng);
        P1Extra {
            s,
            amount_out: 99_000_000,
            t1: 1_800_000_000,
            bridger_key: Fr::rand(rng),
            refund_key: Fr::rand(rng),
            release,
            reveal: if release { s } else { Fr::rand(rng) },
            t_pub: 1_799_990_000,
        }
    }

    fn circuit(rng: &mut StdRng, depth: usize, x: P1Extra) -> (P1ShapeCircuit, Vec<Fr>) {
        let alice = Keys::from_sk(Fr::rand(rng));
        let mut tree = LeanImt::default();
        let mut owned = vec![];
        for i in 0..8u64 {
            let note = Note {
                asset: 1,
                value: 500 + i as u128,
                pk: alice.pk,
                blinding: Fr::rand(rng),
                rho: Fr::from(i),
            };
            tree.insert(note.cm());
            if i < 2 {
                owned.push(Owned {
                    keys: alice,
                    note,
                    leaf: i as usize,
                });
            }
        }
        let outs = [
            NewNote {
                pk: alice.pk,
                blinding: Fr::rand(rng),
                asset: 1,
                value: 600,
            },
            NewNote {
                pk: alice.pk,
                blinding: Fr::rand(rng),
                asset: 1,
                value: 401,
            },
        ];
        let ext = ExtData {
            deadline: u64::MAX,
            ..Default::default()
        };
        let b = build(
            rng,
            depth,
            &tree,
            [1, 0],
            [Some(owned[0]), Some(owned[1])],
            outs,
            &ext,
            31337,
            &[0x33; 20],
        );
        let mut public = b.public.to_vec();
        public.extend(x.public());
        (
            P1ShapeCircuit {
                inner: b.circuit,
                extra: Some(x),
            },
            public,
        )
    }

    #[test]
    fn p1_shape_satisfies_and_rejects() {
        let mut rng = StdRng::seed_from_u64(11);
        let d = 8;
        for release in [false, true] {
            let x = extra(&mut rng, release);
            let (c, _) = circuit(&mut rng, d, x);
            assert!(shape(c).3, "honest shape, release = {release}");
        }
        // A release whose reveal is not s.
        let mut x = extra(&mut rng, true);
        x.reveal += Fr::one();
        assert!(!shape(circuit(&mut rng, d, x).0).3);
        // tPub after t1.
        let mut x = extra(&mut rng, false);
        x.t_pub = x.t1 + 1;
        assert!(!shape(circuit(&mut rng, d, x).0).3);
        // Domain: at D = 24 the extras push the transact (2^14) into 2^15.
        let (n24, i24, dom24, _) = shape(P1ShapeCircuit::blank(24));
        assert_eq!(i24, 11);
        assert!(n24 > crate::prover::shape(24, None).0);
        assert_eq!(dom24, 1 << 15);
        let dmax = deepest_2_14();
        assert!(dmax >= 16 && dmax < 24, "deepest 2^14 depth {dmax}");
    }

    #[test]
    fn p1_shape_real_proof_verifies() {
        let mut rng = StdRng::seed_from_u64(12);
        let d = 8;
        let (pk, vk) = dev_setup(d, 5);
        let x = extra(&mut rng, false);
        let (c, mut public) = circuit(&mut rng, d, x);
        let proof = prove(&pk, c, &mut rng);
        assert!(verify(&vk, &public, &proof));
        public[8] += Fr::one(); // the reveal field
        assert!(!verify(&vk, &public, &proof));
    }
}
