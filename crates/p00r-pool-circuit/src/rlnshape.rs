// SPDX-License-Identifier: MIT OR Apache-2.0
//! An **RLN-shaped** circuit, for proving-time and domain-size measurements only (local testing;
//! `an internal record` §13).
//!
//! It asks one question: can the private pool's Groth16 stack (BN254, Poseidon2 t = 3, LeanIMT)
//! host a Rate-Limiting Nullifier proof, and how long does one take? It is NOT a reviewed RLN
//! implementation, it is wired to no contract and no relay, and nothing uses it.
//!
//! The statement follows RLN v2 ("RLN-Diff", Vac RFC 32 and its v2 draft), with the pool's own
//! Poseidon2 `h(a, b, tag)` in place of circom's Poseidon, so every hash has two inputs and a
//! domain tag:
//! - identity: `idc = h(a0, 0, TAG_ID)`; leaf (rate commitment): `rc = h(idc, limit, TAG_RATE)`;
//! - membership: a LeanIMT path from `rc` to the public `root`;
//! - rate: `limit < 2^16` and `0 <= messageId < limit` (two 16-bit range checks);
//! - share line: `a1 = h(h(a0, extNullifier, TAG_A), messageId, TAG_A2)`, `y = a0 + a1 * x`;
//! - nullifier: `nf = h(a1, 0, TAG_RNF)`.
//!
//! Public inputs, in order: `root, x, extNullifier, y, nf`. Two messages under the same
//! `(extNullifier, messageId)` give two points on the line `a0 + a1 * X`, so anyone recovers `a0`
//! (the slashing rule; `recover_a0`).
//!
//! `Mode::Membership` drops the share line and the rate check: `nf = h(a0, extNullifier,
//! TAG_SLOT)`. That is the "member of the bonded set, once per slot" proof of option 5.
//!
//! The Groth16 parameters are an **INSECURE seeded dev setup** (`dev_setup`), like `prover`.

use crate::circuit::{h_gadget, mul, witness, Num, Res};
use crate::hash::{h, TAG_NODE};
use crate::tree::Path;
use ark_bn254::{Bn254, Fr};
use ark_ff::{AdditiveGroup, BigInteger, Field, One, PrimeField, Zero};
use ark_groth16::{Groth16, Proof, ProvingKey, VerifyingKey};
use ark_relations::r1cs::{
    ConstraintSynthesizer, ConstraintSystem, ConstraintSystemRef, LinearCombination,
    OptimizationGoal, SynthesisMode, Variable,
};
use ark_snark::{CircuitSpecificSetupSNARK, SNARK};
use ark_std::rand::{rngs::StdRng, CryptoRng, RngCore, SeedableRng};

/// Domain tags (after the pool's 1..7 and the P1 shape's 8..11).
pub const TAG_ID: u64 = 12;
pub const TAG_RATE: u64 = 13;
pub const TAG_A: u64 = 14;
pub const TAG_A2: u64 = 15;
pub const TAG_RNF: u64 = 16;
pub const TAG_SLOT: u64 = 17;

/// Bits of `limit` and `messageId` (RLN v2's pre-compiled circuits use 16).
pub const LIMIT_BITS: usize = 16;

pub const LABEL: &str = "RLN-SHAPED (size model, not a reviewed RLN); INSECURE DEV SETUP";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// RLN v2: membership, rate check, share line, nullifier.
    Rln,
    /// Membership and a per-slot nullifier only (option 5's slot claim).
    Membership,
}

/// The prover's secrets and the message it signals.
#[derive(Clone, Debug)]
pub struct RlnWitness {
    pub a0: Fr,
    pub limit: u64,
    pub message_id: u64,
    pub path: Path,
    /// The signal hash `x` (public).
    pub x: Fr,
    /// The external nullifier (epoch, slot or intent; public).
    pub ext: Fr,
}

impl RlnWitness {
    pub fn idc(&self) -> Fr {
        h(self.a0, Fr::zero(), TAG_ID)
    }

    pub fn leaf(&self, mode: Mode) -> Fr {
        match mode {
            Mode::Rln => h(self.idc(), Fr::from(self.limit), TAG_RATE),
            Mode::Membership => self.idc(),
        }
    }

    pub fn a1(&self) -> Fr {
        h(h(self.a0, self.ext, TAG_A), Fr::from(self.message_id), TAG_A2)
    }

    /// The public inputs `[root, x, ext, y, nf]` this witness implies.
    pub fn public(&self, mode: Mode) -> Vec<Fr> {
        let root = self.path.root_from(self.leaf(mode));
        match mode {
            Mode::Rln => {
                let a1 = self.a1();
                vec![root, self.x, self.ext, self.a0 + a1 * self.x, h(a1, Fr::zero(), TAG_RNF)]
            }
            Mode::Membership => vec![root, self.x, self.ext, Fr::zero(), h(self.a0, self.ext, TAG_SLOT)],
        }
    }
}

/// Two shares `(x1, y1)`, `(x2, y2)` on one line (same nullifier) give `a0` (the slashing rule).
pub fn recover_a0(x1: Fr, y1: Fr, x2: Fr, y2: Fr) -> Option<Fr> {
    let dx = x1 - x2;
    let inv = dx.inverse()?;
    let a1 = (y1 - y2) * inv;
    Some(y1 - a1 * x1)
}

#[derive(Clone, Debug)]
pub struct RlnShapeCircuit {
    pub depth: usize,
    pub mode: Mode,
    pub w: Option<RlnWitness>,
    /// Public inputs; `w.public(mode)` for an honest proof, altered in negative tests.
    pub public: Option<Vec<Fr>>,
}

impl RlnShapeCircuit {
    pub fn blank(depth: usize, mode: Mode) -> Self {
        RlnShapeCircuit { depth, mode, w: None, public: None }
    }

    pub fn honest(depth: usize, mode: Mode, w: RlnWitness) -> Self {
        let public = Some(w.public(mode));
        RlnShapeCircuit { depth, mode, w: Some(w), public }
    }
}

fn input(cs: &ConstraintSystemRef<Fr>, v: Option<Fr>) -> Res<Num> {
    let var = cs.new_input_variable(|| v.ok_or(ark_relations::r1cs::SynthesisError::AssignmentMissing))?;
    Ok(Num { lc: var.into(), val: v })
}

fn bit(cs: &ConstraintSystemRef<Fr>, v: Option<bool>) -> Res<Num> {
    let b = witness(cs, v.map(Fr::from))?;
    cs.enforce_constraint(b.lc.clone(), b.lc.clone() - (Fr::one(), Variable::One), LinearCombination::zero())?;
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
    cs.enforce_constraint(&a.lc - &b.lc, LinearCombination::from(Variable::One), LinearCombination::zero())
}

impl ConstraintSynthesizer<Fr> for RlnShapeCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Res<()> {
        let cs = &cs;
        let w = self.w.as_ref();
        let p = self.public.as_ref();
        let pi = |k: usize| p.map(|v| v[k]);
        let root = input(cs, pi(0))?;
        let x = input(cs, pi(1))?;
        let ext = input(cs, pi(2))?;
        let y = input(cs, pi(3))?;
        let nf = input(cs, pi(4))?;

        let a0 = witness(cs, w.map(|w| w.a0))?;
        let zero = Num::zero();
        let idc = h_gadget(cs, &a0, &zero, TAG_ID)?;
        let leaf = match self.mode {
            Mode::Rln => {
                let limit = bits_of(cs, w.map(|w| Fr::from(w.limit)), LIMIT_BITS)?;
                let mid = bits_of(cs, w.map(|w| Fr::from(w.message_id)), LIMIT_BITS)?;
                // limit - 1 - messageId in [0, 2^16): messageId < limit (and limit >= 1).
                let gap = bits_of(
                    cs,
                    w.map(|w| Fr::from(w.limit) - Fr::one() - Fr::from(w.message_id)),
                    LIMIT_BITS,
                )?;
                enforce_eq(cs, &gap, &limit.sub(&Num::constant(Fr::one())).sub(&mid))?;
                let rc = h_gadget(cs, &idc, &limit, TAG_RATE)?;
                let t = h_gadget(cs, &a0, &ext, TAG_A)?;
                let a1 = h_gadget(cs, &t, &mid, TAG_A2)?;
                let a1x = mul(cs, &a1, &x)?;
                enforce_eq(cs, &a0.add(&a1x), &y)?;
                let n = h_gadget(cs, &a1, &zero, TAG_RNF)?;
                enforce_eq(cs, &n, &nf)?;
                rc
            }
            Mode::Membership => {
                mul(cs, &x, &x)?; // bind x and y, as the pool binds extHash
                mul(cs, &y, &y)?;
                let n = h_gadget(cs, &a0, &ext, TAG_SLOT)?;
                enforce_eq(cs, &n, &nf)?;
                idc
            }
        };

        // LeanIMT path, as the transact: parent = empty ? node : (right ? h(sib, node) : h(node, sib)).
        let mut node = leaf;
        for l in 0..self.depth {
            let path = w.map(|w| &w.path);
            let sib = witness(cs, path.map(|pa| pa.siblings[l]))?;
            let empty = bit(cs, path.map(|pa| pa.empty[l]))?;
            let right = bit(cs, path.map(|pa| pa.right[l]))?;
            let delta = mul(cs, &right, &sib.sub(&node))?;
            let left_in = node.add(&delta);
            let right_in = sib.sub(&delta);
            let hsh = h_gadget(cs, &left_in, &right_in, TAG_NODE)?;
            let e = mul(cs, &empty, &node.sub(&hsh))?;
            node = hsh.add(&e);
        }
        enforce_eq(cs, &node, &root)?;
        Ok(())
    }
}

/// (constraints, instance variables incl. the constant one, Groth16 domain size, satisfied).
pub fn shape(c: RlnShapeCircuit) -> (usize, usize, usize, bool) {
    let cs = ConstraintSystem::<Fr>::new_ref();
    cs.set_optimization_goal(OptimizationGoal::Constraints);
    let has_witness = c.w.is_some() && c.public.is_some();
    if !has_witness {
        cs.set_mode(SynthesisMode::Setup);
    }
    c.generate_constraints(cs.clone()).expect("synthesize");
    cs.finalize();
    let ok = has_witness && cs.is_satisfied().unwrap_or(false);
    let (n, i) = (cs.num_constraints(), cs.num_instance_variables());
    (n, i, (n + i).next_power_of_two(), ok)
}

pub fn dev_setup(depth: usize, mode: Mode, seed: u64) -> (ProvingKey<Bn254>, VerifyingKey<Bn254>) {
    let mut rng = StdRng::seed_from_u64(seed);
    Groth16::<Bn254>::setup(RlnShapeCircuit::blank(depth, mode), &mut rng).expect("setup")
}

pub fn prove<R: RngCore + CryptoRng>(pk: &ProvingKey<Bn254>, c: RlnShapeCircuit, rng: &mut R) -> Proof<Bn254> {
    Groth16::<Bn254>::prove(pk, c, rng).expect("prove")
}

pub fn verify(vk: &VerifyingKey<Bn254>, public: &[Fr], proof: &Proof<Bn254>) -> bool {
    Groth16::<Bn254>::verify(vk, public, proof).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::LeanImt;
    use ark_std::UniformRand;

    /// A member at leaf 5 of a 40-member set.
    fn member(rng: &mut StdRng, depth: usize, mode: Mode, limit: u64, message_id: u64) -> RlnWitness {
        let mut tree = LeanImt::default();
        let mut mine = None;
        for i in 0..40u64 {
            let wi = RlnWitness {
                a0: Fr::rand(rng),
                limit,
                message_id,
                path: Path::dummy(depth),
                x: Fr::rand(rng),
                ext: Fr::from(77u64),
            };
            tree.insert(wi.leaf(mode));
            if i == 5 {
                mine = Some(wi);
            }
        }
        let mut w = mine.unwrap();
        w.path = tree.path(5, depth);
        w
    }

    #[test]
    fn rln_shape_satisfies_rejects_and_counts() {
        let mut rng = StdRng::seed_from_u64(21);
        let d = 8;
        let w = member(&mut rng, d, Mode::Rln, 4, 3);
        assert!(shape(RlnShapeCircuit::honest(d, Mode::Rln, w.clone())).3);
        // messageId = limit: over the rate.
        let over = member(&mut rng, d, Mode::Rln, 4, 4);
        assert!(!shape(RlnShapeCircuit::honest(d, Mode::Rln, over)).3);
        // Each public input altered.
        for k in 0..5 {
            let mut c = RlnShapeCircuit::honest(d, Mode::Rln, w.clone());
            c.public.as_mut().unwrap()[k] += Fr::one();
            assert!(!shape(c).3, "public input {k}");
        }
        // Size: 244 a level (as the transact's path), the rest fixed; domain 2^13 up to depth 32.
        let n = |depth| shape(RlnShapeCircuit::blank(depth, Mode::Rln)).0;
        assert_eq!(n(21) - n(20), 244);
        let (n20, i20, dom20, _) = shape(RlnShapeCircuit::blank(20, Mode::Rln));
        assert_eq!(i20, 6);
        assert_eq!(dom20, 1 << 13);
        assert!(n20 < crate::prover::shape(24, None).0 / 2);
        assert_eq!(shape(RlnShapeCircuit::blank(32, Mode::Rln)).2, 1 << 14);
        let m20 = shape(RlnShapeCircuit::blank(20, Mode::Membership)).0;
        assert!(m20 < n20);
    }

    #[test]
    fn two_shares_reveal_the_secret() {
        let mut rng = StdRng::seed_from_u64(22);
        let w1 = member(&mut rng, 8, Mode::Rln, 1, 0);
        let mut w2 = w1.clone();
        w2.x = Fr::rand(&mut rng);
        let (p1, p2) = (w1.public(Mode::Rln), w2.public(Mode::Rln));
        assert_eq!(p1[4], p2[4], "same epoch and message id: same nullifier");
        assert_eq!(recover_a0(p1[1], p1[3], p2[1], p2[3]), Some(w1.a0));
        // A second message id under the limit is a new line: nothing leaks.
        let mut w3 = member(&mut rng, 8, Mode::Rln, 2, 0);
        let mut w4 = w3.clone();
        w4.message_id = 1;
        w3.x = Fr::from(1u64);
        w4.x = Fr::from(2u64);
        let (p3, p4) = (w3.public(Mode::Rln), w4.public(Mode::Rln));
        assert_ne!(p3[4], p4[4]);
        assert_ne!(recover_a0(p3[1], p3[3], p4[1], p4[3]), Some(w3.a0));
    }

    #[test]
    fn real_proofs_verify_both_modes() {
        let mut rng = StdRng::seed_from_u64(23);
        let d = 8;
        for mode in [Mode::Rln, Mode::Membership] {
            let (pk, vk) = dev_setup(d, mode, 6);
            let w = member(&mut rng, d, mode, 4, 1);
            let public = w.public(mode);
            let proof = prove(&pk, RlnShapeCircuit::honest(d, mode, w), &mut rng);
            assert!(verify(&vk, &public, &proof), "{mode:?}");
            for k in 0..5 {
                let mut bad = public.clone();
                bad[k] += Fr::one();
                assert!(!verify(&vk, &bad, &proof), "{mode:?} public input {k} not bound");
            }
        }
    }
}
