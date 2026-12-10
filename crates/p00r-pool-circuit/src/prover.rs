//! Groth16 over BN254 for the transact circuit, and the EVM encodings.
//!
//! **INSECURE DEV SETUP (local testing only).** `dev_setup` draws the circuit-specific Groth16
//! parameters from a *seeded* RNG, so anyone who knows the seed knows the toxic waste and can
//! forge proofs. It exists so the verifier and the fixtures are byte-reproducible in local
//! testing. Any public deployment (testnet included) needs a phase-2 ceremony instead.

use crate::circuit::{PublicInputs, TransactCircuit};
use ark_bn254::{Bn254, Fq, Fr, G1Affine, G2Affine};
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{Groth16, Proof, ProvingKey, VerifyingKey};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem, OptimizationGoal};
use ark_snark::{CircuitSpecificSetupSNARK, SNARK};
use ark_std::rand::{rngs::StdRng, CryptoRng, RngCore, SeedableRng};

pub const DEV_SETUP_LABEL: &str =
    "INSECURE DEV SETUP (seeded RNG): local testing only, never deploy";

pub fn dev_setup(depth: usize, seed: u64) -> (ProvingKey<Bn254>, VerifyingKey<Bn254>) {
    let mut rng = StdRng::seed_from_u64(seed);
    Groth16::<Bn254>::setup(TransactCircuit::blank(depth), &mut rng).expect("setup")
}

pub fn prove<R: RngCore + CryptoRng>(
    pk: &ProvingKey<Bn254>,
    c: TransactCircuit,
    rng: &mut R,
) -> Proof<Bn254> {
    Groth16::<Bn254>::prove(pk, c, rng).expect("prove")
}

pub fn verify(vk: &VerifyingKey<Bn254>, public: &PublicInputs, proof: &Proof<Bn254>) -> bool {
    Groth16::<Bn254>::verify(vk, &public.to_vec(), proof).unwrap_or(false)
}

/// (constraints, witness variables, instance variables incl. the constant one).
pub fn shape(depth: usize, c: Option<TransactCircuit>) -> (usize, usize, usize, bool) {
    let cs = ConstraintSystem::<Fr>::new_ref();
    cs.set_optimization_goal(OptimizationGoal::Constraints);
    let circuit = c.unwrap_or_else(|| TransactCircuit::blank(depth));
    let has_witness = circuit.w.is_some();
    if !has_witness {
        cs.set_mode(ark_relations::r1cs::SynthesisMode::Setup);
    }
    circuit
        .generate_constraints(cs.clone())
        .expect("synthesize");
    cs.finalize();
    let ok = has_witness && cs.is_satisfied().unwrap_or(false);
    (
        cs.num_constraints(),
        cs.num_witness_variables(),
        cs.num_instance_variables(),
        ok,
    )
}

/// Returns the name of the first unsatisfied constraint, if any (for negative tests).
pub fn satisfied(c: TransactCircuit) -> bool {
    shape(c.depth, Some(c)).3
}

fn hex32(b: Vec<u8>) -> String {
    let mut v = vec![0u8; 32 - b.len()];
    v.extend(b);
    format!(
        "0x{}",
        v.iter().map(|x| format!("{x:02x}")).collect::<String>()
    )
}

pub fn fq_hex(x: &Fq) -> String {
    hex32(x.into_bigint().to_bytes_be())
}

pub fn g1_words(p: &G1Affine) -> [String; 2] {
    [fq_hex(&p.x), fq_hex(&p.y)]
}

/// EIP-197 order: x = x1*i + x0 is encoded (x1, x0), then (y1, y0).
pub fn g2_words(p: &G2Affine) -> [String; 4] {
    [
        fq_hex(&p.x.c1),
        fq_hex(&p.x.c0),
        fq_hex(&p.y.c1),
        fq_hex(&p.y.c0),
    ]
}

/// The proof as the Solidity verifier takes it: [A.x, A.y, B.x1, B.x0, B.y1, B.y0, C.x, C.y].
pub fn proof_words(p: &Proof<Bn254>) -> [String; 8] {
    let a = g1_words(&p.a);
    let b = g2_words(&p.b);
    let c = g1_words(&p.c);
    [
        a[0].clone(),
        a[1].clone(),
        b[0].clone(),
        b[1].clone(),
        b[2].clone(),
        b[3].clone(),
        c[0].clone(),
        c[1].clone(),
    ]
}
