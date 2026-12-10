//! The transact circuit: one 2-in / 2-out join-split over two asset slots (R1CS, BN254).
//!
//! Public inputs, in order: `root, nf0, nf1, cm0, cm1, slot0, slot1, extHash`.
//!
//! Statement (for depth `D`):
//! - slot assets `sa[s] < 2^32`; every note's asset is `sa[sel]` for its slot bit `sel`;
//! - each input: `value < 2^96`, `pk = h(sk,0,PK)`, `nk = h(sk,0,NK)`,
//!   `cm = h(av, h(h(pk,blinding,P), rho, R), CM)`, a LeanIMT path from `cm` to `root`
//!   (checked only when `value != 0`, so zero-value inputs are dummies), `nf = h(nk, cm, NF)`;
//! - each output j: `value < 2^96`, `cm_j = h(av_j, h(P_j, nf_j, R), CM)` (its rho is input j's
//!   nullifier, so commitments are unique: no "faerie gold");
//! - each slot: `slot = pa * 2^128 + enc` (unique split), `pubVal = enc - 2^127`, and per slot
//!   `sum(inputs in slot) + pubVal = sum(outputs in slot)`; `pa = sa[s]` if `pubVal != 0`, else 0
//!   (a transfer with no public flow in a slot does not reveal that slot's asset);
//! - `extHash` (recipient, relayer, fee, gas drop, deadlines, ciphertexts) is bound by a constraint.

use crate::hash::{params, TAG_CM, TAG_NF, TAG_NK, TAG_NODE, TAG_P, TAG_PK, TAG_R};
use crate::note::{pow2, ASSET_BITS, VALUE_BITS};
use crate::tree::Path;
use ark_bn254::Fr;
use ark_ff::{AdditiveGroup, BigInteger, Field, One, PrimeField, Zero};
use ark_relations::r1cs::{
    ConstraintSynthesizer, ConstraintSystemRef, LinearCombination, SynthesisError, Variable,
};

pub type Res<T> = Result<T, SynthesisError>;

/// A linear combination with its value (None while generating keys).
#[derive(Clone, Debug)]
pub struct Num {
    pub lc: LinearCombination<Fr>,
    pub val: Option<Fr>,
}

impl Num {
    pub fn constant(c: Fr) -> Self {
        Num {
            lc: LinearCombination::from((c, Variable::One)),
            val: Some(c),
        }
    }
    pub fn zero() -> Self {
        Num {
            lc: LinearCombination::zero(),
            val: Some(Fr::zero()),
        }
    }
    pub fn add(&self, o: &Num) -> Num {
        Num {
            lc: &self.lc + &o.lc,
            val: self.val.zip(o.val).map(|(a, b)| a + b),
        }
    }
    pub fn sub(&self, o: &Num) -> Num {
        Num {
            lc: &self.lc - &o.lc,
            val: self.val.zip(o.val).map(|(a, b)| a - b),
        }
    }
    pub fn scale(&self, c: Fr) -> Num {
        Num {
            lc: &self.lc * c,
            val: self.val.map(|a| a * c),
        }
    }
}

pub fn witness(cs: &ConstraintSystemRef<Fr>, v: Option<Fr>) -> Res<Num> {
    let var = cs.new_witness_variable(|| v.ok_or(SynthesisError::AssignmentMissing))?;
    Ok(Num {
        lc: var.into(),
        val: v,
    })
}

fn input(cs: &ConstraintSystemRef<Fr>, v: Option<Fr>) -> Res<Num> {
    let var = cs.new_input_variable(|| v.ok_or(SynthesisError::AssignmentMissing))?;
    Ok(Num {
        lc: var.into(),
        val: v,
    })
}

/// c = a * b (one constraint).
pub fn mul(cs: &ConstraintSystemRef<Fr>, a: &Num, b: &Num) -> Res<Num> {
    let c = witness(cs, a.val.zip(b.val).map(|(x, y)| x * y))?;
    cs.enforce_constraint(a.lc.clone(), b.lc.clone(), c.lc.clone())?;
    Ok(c)
}

fn enforce_mul(cs: &ConstraintSystemRef<Fr>, a: &Num, b: &Num, c: &Num) -> Res<()> {
    cs.enforce_constraint(a.lc.clone(), b.lc.clone(), c.lc.clone())
}

fn enforce_eq(cs: &ConstraintSystemRef<Fr>, a: &Num, b: &Num) -> Res<()> {
    cs.enforce_constraint(
        &a.lc - &b.lc,
        LinearCombination::from(Variable::One),
        LinearCombination::zero(),
    )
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

/// `n` boolean witnesses for the low bits of `v`, and their weighted sum (a range check).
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

/// A value range-checked to `n` bits: the value *is* the weighted bit sum, so it is < 2^n.
fn uint(cs: &ConstraintSystemRef<Fr>, v: Option<Fr>, n: usize) -> Res<Num> {
    bits_of(cs, v, n)
}

fn sbox(cs: &ConstraintSystemRef<Fr>, x: &Num) -> Res<Num> {
    let x2 = mul(cs, x, x)?;
    let x4 = mul(cs, &x2, &x2)?;
    mul(cs, &x4, x)
}

fn mat_ext(s: &mut [Num; 3]) {
    let sum = s[0].add(&s[1]).add(&s[2]);
    for x in s.iter_mut() {
        *x = x.add(&sum);
    }
}

fn mat_int(s: &mut [Num; 3]) {
    let sum = s[0].add(&s[1]).add(&s[2]);
    s[0] = s[0].add(&sum);
    s[1] = s[1].add(&sum);
    s[2] = s[2].scale(Fr::from(2u64)).add(&sum);
}

/// Poseidon2 permutation in R1CS: 80 S-boxes, 240 constraints.
pub fn permute_gadget(cs: &ConstraintSystemRef<Fr>, mut s: [Num; 3]) -> Res<[Num; 3]> {
    let p = params();
    mat_ext(&mut s);
    for rc in &p.ext[..4] {
        for i in 0..3 {
            s[i] = sbox(cs, &s[i].add(&Num::constant(rc[i])))?;
        }
        mat_ext(&mut s);
    }
    for rc in &p.int {
        s[0] = sbox(cs, &s[0].add(&Num::constant(*rc)))?;
        mat_int(&mut s);
    }
    for rc in &p.ext[4..] {
        for i in 0..3 {
            s[i] = sbox(cs, &s[i].add(&Num::constant(rc[i])))?;
        }
        mat_ext(&mut s);
    }
    Ok(s)
}

pub fn h_gadget(cs: &ConstraintSystemRef<Fr>, a: &Num, b: &Num, tag: u64) -> Res<Num> {
    let [o, _, _] = permute_gadget(cs, [a.clone(), b.clone(), Num::constant(Fr::from(tag))])?;
    Ok(o)
}

/// One spent note.
#[derive(Clone, Debug)]
pub struct InputWitness {
    pub sk: Fr,
    pub value: u128,
    pub blinding: Fr,
    pub rho: Fr,
    pub slot: bool,
    pub path: Path,
}

/// One created note: the recipient's part `p = h(pk, blinding)` is all the sender needs.
#[derive(Clone, Debug)]
pub struct OutputWitness {
    pub p: Fr,
    pub value: u128,
    pub slot: bool,
}

#[derive(Clone, Debug)]
pub struct TransactWitness {
    pub slot_asset: [u32; 2],
    pub ins: [InputWitness; 2],
    pub outs: [OutputWitness; 2],
}

#[derive(Clone, Debug, PartialEq)]
pub struct PublicInputs {
    pub root: Fr,
    pub nf: [Fr; 2],
    pub cm: [Fr; 2],
    pub slot: [Fr; 2],
    pub ext_hash: Fr,
}

impl PublicInputs {
    pub fn to_vec(&self) -> Vec<Fr> {
        vec![
            self.root,
            self.nf[0],
            self.nf[1],
            self.cm[0],
            self.cm[1],
            self.slot[0],
            self.slot[1],
            self.ext_hash,
        ]
    }
}

/// The circuit. `depth` is the maximum tree depth (capacity 2^depth leaves).
#[derive(Clone, Debug)]
pub struct TransactCircuit {
    pub depth: usize,
    pub w: Option<TransactWitness>,
    pub public: Option<PublicInputs>,
}

impl TransactCircuit {
    pub fn blank(depth: usize) -> Self {
        TransactCircuit {
            depth,
            w: None,
            public: None,
        }
    }
}

impl ConstraintSynthesizer<Fr> for TransactCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Res<()> {
        let cs = &cs;
        let w = self.w.as_ref();
        let p = self.public.as_ref();
        let d = self.depth;

        // Public inputs (order is the verifier's).
        let root = input(cs, p.map(|p| p.root))?;
        let nf_pub = [
            input(cs, p.map(|p| p.nf[0]))?,
            input(cs, p.map(|p| p.nf[1]))?,
        ];
        let cm_pub = [
            input(cs, p.map(|p| p.cm[0]))?,
            input(cs, p.map(|p| p.cm[1]))?,
        ];
        let slot_pub = [
            input(cs, p.map(|p| p.slot[0]))?,
            input(cs, p.map(|p| p.slot[1]))?,
        ];
        let ext = input(cs, p.map(|p| p.ext_hash))?;
        // Bind extHash: an input used in no constraint would not be checked by Groth16.
        mul(cs, &ext, &ext)?;

        let sa = [
            uint(cs, w.map(|w| Fr::from(w.slot_asset[0])), ASSET_BITS)?,
            uint(cs, w.map(|w| Fr::from(w.slot_asset[1])), ASSET_BITS)?,
        ];
        let sa_diff = sa[1].sub(&sa[0]);
        let two96 = pow2(VALUE_BITS as u32);
        let zero = Num::zero();

        let mut in_total = Num::zero();
        let mut in_slot1 = Num::zero();
        for i in 0..2 {
            let wi = w.map(|w| &w.ins[i]);
            let sel = bit(cs, wi.map(|x| x.slot))?;
            let asset = sa[0].add(&mul(cs, &sel, &sa_diff)?);
            let value = uint(cs, wi.map(|x| Fr::from(x.value)), VALUE_BITS)?;
            let av = asset.scale(two96).add(&value);
            let sk = witness(cs, wi.map(|x| x.sk))?;
            let pk = h_gadget(cs, &sk, &zero, TAG_PK)?;
            let nk = h_gadget(cs, &sk, &zero, TAG_NK)?;
            let blinding = witness(cs, wi.map(|x| x.blinding))?;
            let rho = witness(cs, wi.map(|x| x.rho))?;
            let pp = h_gadget(cs, &pk, &blinding, TAG_P)?;
            let r = h_gadget(cs, &pp, &rho, TAG_R)?;
            let cm = h_gadget(cs, &av, &r, TAG_CM)?;

            // LeanIMT path: parent = empty ? node : (right ? h(sib, node) : h(node, sib)).
            let mut node = cm.clone();
            for l in 0..d {
                let path = wi.map(|x| &x.path);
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
            // Zero-value inputs (dummies) skip the root check.
            enforce_mul(cs, &root.sub(&node), &value, &Num::zero())?;
            let nf = h_gadget(cs, &nk, &cm, TAG_NF)?;
            enforce_eq(cs, &nf, &nf_pub[i])?;

            in_total = in_total.add(&value);
            in_slot1 = in_slot1.add(&mul(cs, &sel, &value)?);
        }

        let mut out_total = Num::zero();
        let mut out_slot1 = Num::zero();
        for j in 0..2 {
            let wo = w.map(|w| &w.outs[j]);
            let sel = bit(cs, wo.map(|x| x.slot))?;
            let asset = sa[0].add(&mul(cs, &sel, &sa_diff)?);
            let value = uint(cs, wo.map(|x| Fr::from(x.value)), VALUE_BITS)?;
            let av = asset.scale(two96).add(&value);
            let pp = witness(cs, wo.map(|x| x.p))?;
            let r = h_gadget(cs, &pp, &nf_pub[j], TAG_R)?;
            let cm = h_gadget(cs, &av, &r, TAG_CM)?;
            enforce_eq(cs, &cm, &cm_pub[j])?;
            out_total = out_total.add(&value);
            out_slot1 = out_slot1.add(&mul(cs, &sel, &value)?);
        }

        let two127 = pow2(127);
        let two128 = pow2(128);
        let balance = [
            (in_total.sub(&in_slot1), out_total.sub(&out_slot1)),
            (in_slot1, out_slot1),
        ];
        for s in 0..2 {
            // slot = pa * 2^128 + enc, enc < 2^128, pa < 2^32: a unique split.
            let sv = slot_pub[s].val;
            let enc_v = sv.map(|x| {
                let mut bits = x.into_bigint().to_bits_le();
                bits.truncate(128);
                Fr::from_bigint(<Fr as PrimeField>::BigInt::from_bits_le(&bits)).unwrap()
            });
            let enc = bits_of(cs, enc_v, 128)?;
            let pa_v = sv
                .zip(enc_v)
                .map(|(x, e)| (x - e) * two128.inverse().unwrap());
            let pa = bits_of(cs, pa_v, ASSET_BITS)?;
            enforce_eq(cs, &pa.scale(two128).add(&enc), &slot_pub[s])?;
            let pub_val = enc.sub(&Num::constant(two127));

            // Conservation per slot.
            let (ins, outs) = &balance[s];
            enforce_eq(cs, &ins.add(&pub_val), outs)?;

            // nz = (pubVal != 0); pa = nz * sa[s].
            let inv = witness(cs, pub_val.val.map(|v| v.inverse().unwrap_or(Fr::zero())))?;
            let nz = mul(cs, &pub_val, &inv)?;
            enforce_mul(
                cs,
                &pub_val,
                &Num::constant(Fr::one()).sub(&nz),
                &Num::zero(),
            )?;
            enforce_mul(cs, &nz, &sa[s], &pa)?;
        }
        Ok(())
    }
}
