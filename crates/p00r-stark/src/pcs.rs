//! `ObservingPcs`: Plonky3's `TwoAdicFriPcs` with the claimed evaluations bound into the transcript.
//!
//! In `p3-fri` 0.4.3-succinct, `open` and `verify` sample the batch-combination challenge `alpha`
//! before the opened values `p_i(z)` are observed. A prover who knows `alpha` first can then claim
//! false values that keep `sum_i alpha^i (p_i(X) - y_i) / (X - z)` low-degree (one linear condition
//! per point), and so pass the out-of-domain check with a false trace. Later Plonky3 releases
//! observe the values first; this wrapper does the same without changing the pinned crate: it
//! observes every claimed value (round by round, matrix by matrix, point by point, column by
//! column, each extension element as its 4 coefficients) and then calls the inner PCS unchanged.
//!
//! Generic over the input trees' MMCS: [`crate::ValMmcs`] (plain Keccak leaves, PQ9's proofs) or
//! [`crate::salted::SaltedMmcs`] (salted leaves, the zero-knowledge proofs of [`crate::zk`]).

use p3_baby_bear::BabyBear;
use p3_challenger::FieldChallenger;
use p3_commit::{Mmcs, OpenedValues, Pcs, TwoAdicMultiplicativeCoset};
use p3_field::AbstractField;
use p3_interpolation::interpolate_coset;
use p3_matrix::bitrev::BitReversalPerm;
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;

use p3_dft::Radix2DitParallel;
use p3_fri::TwoAdicFriPcs;
use p3_symmetric::Hash;

use crate::{Challenge, ChallengeMmcs, Challenger, ValMmcs};

pub struct ObservingPcs<M = ValMmcs> {
    pub inner: TwoAdicFriPcs<BabyBear, Radix2DitParallel, M, ChallengeMmcs>,
    pub mmcs: M,
    pub log_blowup: usize,
}

type Domain = TwoAdicMultiplicativeCoset<BabyBear>;

type Inner<M> = TwoAdicFriPcs<BabyBear, Radix2DitParallel, M, ChallengeMmcs>;

impl<M> Pcs<Challenge, Challenger> for ObservingPcs<M>
where
    M: Mmcs<BabyBear, Commitment = Hash<BabyBear, u8, 32>>,
    M::ProverData<RowMajorMatrix<BabyBear>>: Clone,
{
    type Domain = Domain;
    type Commitment = <Inner<M> as Pcs<Challenge, Challenger>>::Commitment;
    type ProverData = <Inner<M> as Pcs<Challenge, Challenger>>::ProverData;
    type Proof = <Inner<M> as Pcs<Challenge, Challenger>>::Proof;
    type Error = <Inner<M> as Pcs<Challenge, Challenger>>::Error;

    fn natural_domain_for_degree(&self, degree: usize) -> Domain {
        <Inner<M> as Pcs<Challenge, Challenger>>::natural_domain_for_degree(&self.inner, degree)
    }

    fn commit(&self, evaluations: Vec<(Domain, RowMajorMatrix<BabyBear>)>) -> (Self::Commitment, Self::ProverData) {
        <Inner<M> as Pcs<Challenge, Challenger>>::commit(&self.inner, evaluations)
    }

    fn get_evaluations_on_domain<'a>(
        &self,
        prover_data: &'a Self::ProverData,
        idx: usize,
        domain: Domain,
    ) -> impl Matrix<BabyBear> + 'a {
        <Inner<M> as Pcs<Challenge, Challenger>>::get_evaluations_on_domain(&self.inner, prover_data, idx, domain)
    }

    fn open(
        &self,
        rounds: Vec<(&Self::ProverData, Vec<Vec<Challenge>>)>,
        challenger: &mut Challenger,
    ) -> (OpenedValues<Challenge>, Self::Proof) {
        // The same barycentric evaluation the inner `open` makes, done first so it can be observed.
        for (data, points) in &rounds {
            let mats = self.mmcs.get_matrices(*data);
            assert_eq!(mats.len(), points.len(), "one point list per matrix");
            for (mat, points_for_mat) in mats.iter().zip(points) {
                for &z in points_for_mat {
                    let (low_coset, _) = mat.split_rows(mat.height() >> self.log_blowup);
                    let ys: Vec<Challenge> =
                        interpolate_coset(&BitReversalPerm::new_view(low_coset), BabyBear::generator(), z);
                    challenger.observe_ext_element_slice(&ys);
                }
            }
        }
        let (opened, proof) = <Inner<M> as Pcs<Challenge, Challenger>>::open(&self.inner, rounds, challenger);
        (opened, proof)
    }

    fn verify(
        &self,
        rounds: Vec<(Self::Commitment, Vec<(Domain, Vec<(Challenge, Vec<Challenge>)>)>)>,
        proof: &Self::Proof,
        challenger: &mut Challenger,
    ) -> Result<(), Self::Error> {
        for (_, mats) in &rounds {
            for (_, points) in mats {
                for (_, ys) in points {
                    challenger.observe_ext_element_slice(ys);
                }
            }
        }
        <Inner<M> as Pcs<Challenge, Challenger>>::verify(&self.inner, rounds, proof, challenger)
    }
}

/// The exact shape of a PCS opening proof, to check before [`ObservingPcs::verify`] (audit-fable
/// F-PROTO-01).
///
/// `p3-fri` 0.4.3 takes most of the proof's shape from the proof itself: it zips `query_openings`
/// with the query indices without counting them (zero openings = no query checked at all), zips
/// each query's batches with the rounds and each opened row with the claimed values (fewer
/// batches or a narrower row = columns bound to nothing), folds as many FRI rounds as the proof
/// has roots, and `FieldMerkleTreeMmcs::verify_batch` takes a FRI path of any length. So every
/// size is fixed here, from the parameters and the statement only:
///
/// - `num_queries` query openings, each with one batch per round (`batch_widths.len()`), each
///   batch with one opened row per matrix of exactly the expected width (`batch_widths[r][m]`)
///   and an input Merkle path of `degree_bits + log_blowup` nodes (every matrix committed here
///   has the trace's LDE height);
/// - `degree_bits` FRI roots (arity 2 down to a constant: one fold per bit of the trace's
///   height) and `num_queries` FRI query proofs, each with `degree_bits` steps whose Merkle paths
///   are `degree_bits + log_blowup - 1 - i` nodes long.
///
/// `input_path_len` reads the path length from the input MMCS's proof (`None`: malformed, e.g. a
/// salt of the wrong length). This is the shape the calldata reader
/// ([`crate::calldata::read_calldata_zk`]) builds by construction.
pub fn check_opening_shape<M>(
    proof: &p3_fri::TwoAdicFriPcsProof<BabyBear, Challenge, M, ChallengeMmcs>,
    params: crate::Params,
    degree_bits: usize,
    batch_widths: &[Vec<usize>],
    input_path_len: impl Fn(&M::Proof) -> Option<usize>,
) -> Result<(), String>
where
    M: Mmcs<BabyBear>,
{
    let bad = |what: &str| Err(format!("InvalidProofShape: {what}"));
    let log_lde = degree_bits + params.log_blowup;
    if proof.query_openings.len() != params.num_queries {
        return bad("query openings");
    }
    for query in &proof.query_openings {
        if query.len() != batch_widths.len() {
            return bad("batches per query");
        }
        for (batch, widths) in query.iter().zip(batch_widths) {
            if batch.opened_values.len() != widths.len() || batch.opened_values.iter().zip(widths).any(|(row, &w)| row.len() != w) {
                return bad("opened rows");
            }
            if input_path_len(&batch.opening_proof) != Some(log_lde) {
                return bad("input path");
            }
        }
    }
    let fri = &proof.fri_proof;
    if fri.commit_phase_commits.len() != degree_bits {
        return bad("fri rounds");
    }
    if fri.query_proofs.len() != params.num_queries {
        return bad("fri queries");
    }
    for q in &fri.query_proofs {
        if q.commit_phase_openings.len() != degree_bits {
            return bad("fri steps");
        }
        if q.commit_phase_openings.iter().enumerate().any(|(i, step)| step.opening_proof.len() != log_lde - 1 - i) {
            return bad("fri path");
        }
    }
    Ok(())
}
