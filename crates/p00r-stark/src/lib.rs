//! p00r-stark (PQ9, local testing, unaudited): Plonky3 uni-STARK proofs in a configuration an EVM
//! contract verifies, and their calldata.
//!
//! The configuration (an internal record has the choice and the
//! alternatives, with numbers):
//!
//! - field BabyBear (p = 2^31 - 2^27 + 1), challenges in its degree-4 extension `x^4 - 11`; with
//!   the `ext5` feature (ROADMAP-post-quantum-v0.3 §4, configuration P2) in its degree-5
//!   extension `x^5 - 2` instead ([`EXT_DEGREE`]);
//! - Merkle trees and the Fiat-Shamir transcript in Keccak-256 ([`hash`], [`challenger`]), the
//!   EVM's native hash;
//! - FRI from `p3-fri` with arity 2 and a constant final polynomial; the PCS wrapped so the claimed
//!   evaluations enter the transcript before the batching challenge ([`pcs`]);
//! - the transcript first observes the AIR id, the parameters, the trace's log-height and the
//!   public values (`p3-uni-stark` 0.4.3 observes none of them).
//!
//! [`zk`] proves the same AIRs zero-knowledge (masked quotient chunks, a randomizer in the FRI batch,
//! salted Merkle leaves in [`salted`]); the pool (PQ13) uses it, the Fibonacci stand-in does not.
//!
//! The Solidity side is `contracts/src/stark/`. PQ13 (the pool's STARK proofs) reuses both: a new
//! AIR here, its constraint evaluation there; the field, hash, transcript, PCS and FRI are shared.

pub mod air;
pub mod calldata;
pub mod challenger;
pub mod hash;
pub mod multiproof;
pub mod pcs;
pub mod salted;
pub mod zk;

use p3_air::Air;
use p3_baby_bear::BabyBear;
use p3_challenger::CanObserve;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::AbstractField;
use p3_fri::{FriConfig, TwoAdicFriPcs};
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;
use p3_merkle_tree::FieldMerkleTreeMmcs;
use p3_uni_stark::{Proof, ProverConstraintFolder, StarkConfig, SymbolicAirBuilder, VerifierConstraintFolder};

pub use challenger::KeccakChallenger as Challenger;
use hash::{KeccakCompress, KeccakRowHash};

pub type Val = BabyBear;
/// The challenge field's degree over BabyBear: 4 (`x^4 - 11`, the default and every deployed
/// verifier) or, with the `ext5` feature, 5 (`x^5 - 2`, configuration P2 of
/// ROADMAP-post-quantum-v0.3 §4). One build has one challenge field; the choice of parameters is
/// per AIR ([`Params`]).
#[cfg(not(feature = "ext5"))]
pub const EXT_DEGREE: usize = 4;
#[cfg(feature = "ext5")]
pub const EXT_DEGREE: usize = 5;
/// Bytes of one extension element in calldata and in the transcript: `EXT_DEGREE` u32 words.
pub const EXT_BYTES: usize = 4 * EXT_DEGREE;
pub type Challenge = BinomialExtensionField<Val, EXT_DEGREE>;
pub type ValMmcs = FieldMerkleTreeMmcs<Val, u8, KeccakRowHash, KeccakCompress, 32>;
pub type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
pub type InnerPcs = TwoAdicFriPcs<Val, Radix2DitParallel, ValMmcs, ChallengeMmcs>;
pub type Config = StarkConfig<pcs::ObservingPcs, Challenge, Challenger>;
pub type StarkProof = Proof<Config>;

/// FRI parameters. The verifier contract fixes them at deploy (immutables); a proof states them in
/// the transcript only, never in a field the verifier trusts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub log_blowup: usize,
    pub num_queries: usize,
    pub pow_bits: usize,
}

/// PQ9's choice (the record's §2): blowup 16, 21 queries and 16 bits of grinding:
/// 21 x 4 + 16 = 100 bits under the ethSTARK conjecture.
pub const PARAMS: Params = Params { log_blowup: 4, num_queries: 21, pow_bits: 16 };

/// Configuration P2 (ROADMAP-post-quantum-v0.3 §4, the `ext5` feature only): blowup 16, 46
/// queries, 20 bits of grinding over the degree-5 extension. 46 x 4 + 20 = 204, capped by the
/// field at 154.5 conjectured bits; for the pool's 256-row trace `scripts/pq9/params.py --p2`
/// gives 101.5 provable bits under the Johnson reading (if that reading holds for batched FRI
/// with DEEP: an open question for the cryptographer) and 62.0 under unique decoding.
#[cfg(feature = "ext5")]
pub const PARAMS_P2: Params = Params { log_blowup: 4, num_queries: 46, pow_bits: 20 };

impl Params {
    /// Conjectured bits (ethSTARK conjecture): queries x log2(blowup) + grinding bits.
    pub fn conjectured_bits(&self) -> usize {
        self.num_queries * self.log_blowup + self.pow_bits
    }
}

/// The largest trace this configuration proves: BabyBear's two-adicity is 27.
pub const MAX_LOG_LDE: usize = 27;

pub fn config(params: Params) -> Config {
    let mmcs = ValMmcs::new(KeccakRowHash, KeccakCompress);
    let fri = FriConfig {
        log_blowup: params.log_blowup,
        num_queries: params.num_queries,
        proof_of_work_bits: params.pow_bits,
        mmcs: ChallengeMmcs::new(mmcs.clone()),
    };
    let inner = InnerPcs::new(MAX_LOG_LDE - params.log_blowup, Radix2DitParallel, mmcs.clone(), fri);
    Config::new(pcs::ObservingPcs { inner, mmcs, log_blowup: params.log_blowup })
}

/// What the transcript observes before the uni-stark protocol starts. Mirrored by
/// `StarkVerifier._observeHeader` in Solidity.
pub fn observe_header(ch: &mut Challenger, air_id: u32, params: Params, degree_bits: usize, public_values: &[Val]) {
    ch.observe(Val::from_canonical_u32(air_id));
    ch.observe(Val::from_canonical_usize(params.log_blowup));
    ch.observe(Val::from_canonical_usize(params.num_queries));
    ch.observe(Val::from_canonical_usize(params.pow_bits));
    ch.observe(Val::from_canonical_usize(degree_bits));
    ch.observe(Val::from_canonical_usize(public_values.len()));
    ch.observe_slice(public_values);
}

/// An AIR the prover accepts. In a debug build `p3-uni-stark` also checks the trace against the
/// constraints before proving, which needs one more builder.
#[cfg(debug_assertions)]
pub trait ProverAir:
    Air<SymbolicAirBuilder<Val>>
    + for<'a> Air<ProverConstraintFolder<'a, Config>>
    + for<'a> Air<p3_uni_stark::DebugConstraintBuilder<'a, Val>>
{
}
#[cfg(debug_assertions)]
impl<T> ProverAir for T where
    T: Air<SymbolicAirBuilder<Val>>
        + for<'a> Air<ProverConstraintFolder<'a, Config>>
        + for<'a> Air<p3_uni_stark::DebugConstraintBuilder<'a, Val>>
{
}
#[cfg(not(debug_assertions))]
pub trait ProverAir: Air<SymbolicAirBuilder<Val>> + for<'a> Air<ProverConstraintFolder<'a, Config>> {}
#[cfg(not(debug_assertions))]
impl<T> ProverAir for T where T: Air<SymbolicAirBuilder<Val>> + for<'a> Air<ProverConstraintFolder<'a, Config>> {}

/// Prove `trace` against `air` with the header bound into the transcript.
pub fn prove<A: ProverAir>(params: Params, air_id: u32, air: &A, trace: RowMajorMatrix<Val>, public_values: &[Val]) -> StarkProof {
    let degree_bits = p3_util::log2_strict_usize(trace.height());
    let cfg = config(params);
    let mut ch = Challenger::new();
    observe_header(&mut ch, air_id, params, degree_bits, public_values);
    p3_uni_stark::prove(&cfg, air, &mut ch, trace, &public_values.to_vec())
}

/// Verify with the same header. `degree_bits` comes from the proof (a caller that expects one
/// height pins it, as the contract does).
///
/// Safe for a proof from someone else (audit-fable F-PROTO-01): the opening proof's every size
/// (queries, batches, opened row widths, FRI rounds, Merkle path lengths) is fixed from `params`
/// and the AIR before `p3_uni_stark::verify`, which would otherwise check only as many as the
/// proof brings ([`pcs::check_opening_shape`]).
pub fn verify<A>(params: Params, air_id: u32, air: &A, proof: &StarkProof, public_values: &[Val]) -> Result<(), String>
where
    A: Air<SymbolicAirBuilder<Val>> + for<'a> Air<VerifierConstraintFolder<'a, Config>>,
{
    let (degree_bits, opening) = calldata::degree_bits_and_opening(proof);
    if degree_bits == 0 || degree_bits + params.log_blowup > MAX_LOG_LDE {
        return Err("InvalidProofShape: degree".into());
    }
    // Rounds: the trace (one matrix), then the quotient chunks (one matrix of `EXT_DEGREE` base
    // columns per chunk).
    let log_qd = p3_uni_stark::get_log_quotient_degree::<Val, A>(air, 0, public_values.len());
    let width = <A as p3_air::BaseAir<Val>>::width(air);
    pcs::check_opening_shape(&opening, params, degree_bits, &[vec![width], vec![EXT_DEGREE; 1 << log_qd]], |path: &Vec<[u8; 32]>| Some(path.len()))?;
    let cfg = config(params);
    let mut ch = Challenger::new();
    observe_header(&mut ch, air_id, params, degree_bits, public_values);
    p3_uni_stark::verify(&cfg, air, &mut ch, proof, &public_values.to_vec()).map_err(|e| format!("{e:?}"))
}
