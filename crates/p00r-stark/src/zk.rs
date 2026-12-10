//! Zero-knowledge uni-STARK proofs (PQ13 masking, local testing, unaudited).
//!
//! `p3-uni-stark` 0.4.3 is not zero-knowledge: it commits and opens the quotient chunks as they
//! are, its Merkle leaves are unsalted, and the FRI batch is a function of the witness. This module
//! is our own prover and verifier for the same AIRs, the same transcript (PQ9's header, the claimed
//! values observed) and the same FRI, with the three changes of the published constructions:
//!
//! 1. **Masked quotient chunks** (Haböck and Al Kindi, "A note on adding zero-knowledge to
//!    STARKs", ePrint 2024/1037, §4.2; the same algebra as Plonky3's later hiding PCS). The
//!    quotient `Q`, of degree below `qd·N` on a coset `D` of size `qd·N`, is split into `2·qd`
//!    chunks `q_i` (the interpolants of `Q` on the cosets `D_i` of size `m = N/2`), so that
//!    `Q(X) = Σ_i L_i(X) q_i(X)` with `L_i(X) = Π_{j≠i} V_j(X) / Π_{j≠i} V_j(s_i)`, `V_j` the
//!    normalized vanishing polynomial of `D_j` (`(X/s_j)^m - 1`) and `s_i` its shift. Each chunk
//!    is committed as `q'_i = q_i + V_i(X)·r_i(X)` with `r_i` random of degree below `m`, and the
//!    last `r` chosen so that `Σ_i r_i / c_i = 0` (`c_i = Π_{j≠i} V_j(s_i)`): then
//!    `Σ_i L_i(X) q'_i(X) = Q(X)` exactly, so the verifier's recombination is unchanged, while
//!    every committed chunk has degree below `2m = N` (the trace's degree bound: one FRI, one
//!    height) and its openings at `zeta` and at the queries are uniform but for that one relation.
//! 2. **A randomizer polynomial in the FRI batch** (ePrint 2024/1037, the DEEP-FRI batch; Plonky3's
//!    `get_opt_randomization_poly_commitment`): four uniformly random base columns `R_0..R_3` of
//!    degree below `N`, committed in the quotient round and opened at `zeta` only. The batched
//!    DEEP polynomial then contains `Σ_k a^(K+k) (R_k(X) - R_k(zeta)) / (X - zeta)`, a uniformly
//!    random polynomial of degree below `N - 1` (the four columns with independent powers of the
//!    batching challenge are a uniform extension-field polynomial), so the FRI codewords are
//!    uniform apart from their values at the queried points, which the openings fix anyway.
//! 3. **Hiding Merkle commitments** for the trace and the quotient round ([`crate::salted`]).
//!
//! **Opening at zeta·g only what the constraints read there** (PQ13 gas saving F). The trace is
//! committed as two matrices in one tree (one salted leaf per row: the two rows hashed one after
//! the other, then the salt): first the columns the AIR's constraints read on the next row, then
//! the others, each part in ascending column order ([`TraceSplit`], derived from the AIR's
//! symbolic constraints, never from the prover). The first matrix is opened at `zeta` and
//! `zeta·g`, the second at `zeta` only. A proof then holds the trace at `zeta` in that committed
//! order and the trace at `zeta·g` for the read columns only; the transcript observes them in
//! Plonky3's order (matrix by matrix, point by point): read columns at `zeta`, read columns at
//! `zeta·g`, the other columns at `zeta`. Nothing else changes: the out-of-domain identity reads
//! only the values sent, and every column is still bound by its opening at `zeta` and at the
//! queries.
//!
//! What the AIR must bring: its trace already randomized. Here that is the pool AIR's blinding
//! rows (`crates/p00r-pool-stark/src/air.rs`): the last `N/2` rows uniformly random with every
//! constraint switched off. Every trace column is opened at `zeta`, at most at `zeta·g`, and at the query points,
//! and the quotient's openings involve each column at `x` and `g·x` for each query `x`; the
//! simulator needs those `2·(q + 2·4)` base-field linear functionals (q queries, `zeta` and
//! `zeta·g` as 4 base functionals each) to be uniform, so the AIR needs at least that many random
//! rows: 58 at 21 queries ([`random_rows_needed`]), and the pool AIR has 64 (P2, `ext5`: 2·(46 + 2·5) = 112, and 192). The Fibonacci AIR has
//! none, so its proofs stay PQ9's (not zero-knowledge, not private, and nothing in it is secret).
//!
//! Soundness: the committed degree bound, the rate, the queries and the grinding are PQ9's; the
//! batch has 36 more columns and the out-of-domain identity has degree `(2qd - 1)·m + N` instead of
//! `(qd - 1)·N + N`, terms over |F^4| ≈ 2^124; the record (RECORD-pq13-zk-masking-2026-12-04.md)
//! has the numbers.

use itertools::Itertools;
use p3_air::{Air, BaseAir};
use p3_challenger::{CanObserve, FieldChallenger};
use p3_commit::{Pcs, PolynomialSpace};
use p3_dft::{Radix2DitParallel, TwoAdicSubgroupDft};
use p3_field::{AbstractExtensionField, AbstractField, Field, PackedValue, PrimeField32};
use p3_fri::{FriConfig, TwoAdicFriPcs, TwoAdicFriPcsProof};
use p3_matrix::dense::{RowMajorMatrix, RowMajorMatrixView};
use p3_matrix::stack::VerticalPair;
use p3_matrix::Matrix;
use p3_symmetric::Hash;
use p3_uni_stark::{get_log_quotient_degree, ProverConstraintFolder, SymbolicAirBuilder, VerifierConstraintFolder};
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::salted::SaltedMmcs;
use crate::{observe_header, pcs, Challenge, ChallengeMmcs, Challenger, Config, Params, Val, ValMmcs, EXT_DEGREE, MAX_LOG_LDE};

pub type ZkPcs = pcs::ObservingPcs<SaltedMmcs>;
pub type Commit = Hash<Val, u8, 32>;
pub type ZkOpeningProof = TwoAdicFriPcsProof<Val, Challenge, SaltedMmcs, ChallengeMmcs>;

/// Base columns of the randomizer polynomial (one extension element's worth: 4, or 5 with `ext5`).
pub const RANDOMIZER_COLS: usize = EXT_DEGREE;

/// A zero-knowledge proof. `degree_bits` stays the last field, so its bincode encoding ends with
/// the trace's log-height as a little-endian u64 (the pool pins it before decoding).
#[derive(Clone, Serialize, Deserialize)]
pub struct ZkProof {
    pub trace_commit: Commit,
    pub quotient_commit: Commit,
    /// The trace at zeta, in the committed order ([`TraceSplit::order`]): the columns read on the
    /// next row, then the others.
    pub trace_local: Vec<Challenge>,
    /// The trace at zeta·g, for the columns read on the next row only ([`TraceSplit::next`]).
    pub trace_next: Vec<Challenge>,
    /// The quotient round at zeta: the masked chunks (4 base columns each, chunk-major), then the
    /// randomizer's 4 columns.
    pub quotient: Vec<Challenge>,
    pub opening_proof: ZkOpeningProof,
    pub degree_bits: usize,
}

/// Which trace columns the AIR's constraints read on the next row (at `zeta·g`), and the order the
/// trace is committed and opened in. Derived from the AIR's symbolic constraints (the ones the
/// prover's quotient and the verifier's out-of-domain check evaluate), so prover and verifier
/// agree without the proof saying anything about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceSplit {
    pub width: usize,
    /// The columns read at `zeta·g`, ascending.
    pub next: Vec<usize>,
    /// The other columns, ascending.
    pub rest: Vec<usize>,
}

impl TraceSplit {
    /// The split of an AIR with `num_public` public values.
    pub fn of<A: Air<SymbolicAirBuilder<Val>>>(air: &A, num_public: usize) -> Self {
        Self::from_next(<A as BaseAir<Val>>::width(air), next_columns(air, num_public))
    }

    /// The split for a given set of next-row columns (sorted and deduplicated here).
    pub fn from_next(width: usize, mut next: Vec<usize>) -> Self {
        next.sort_unstable();
        next.dedup();
        assert!(next.iter().all(|&c| c < width), "a column inside the trace");
        let rest = (0..width).filter(|c| next.binary_search(c).is_err()).collect();
        Self { width, next, rest }
    }

    /// The committed order: committed position -> AIR column.
    pub fn order(&self) -> Vec<usize> {
        self.next.iter().chain(&self.rest).copied().collect()
    }

    /// The widths of the committed matrices (the read columns, then the others; an empty part is
    /// not committed).
    pub fn parts(&self) -> Vec<usize> {
        [self.next.len(), self.rest.len()].into_iter().filter(|&w| w > 0).collect()
    }

    /// The trace at zeta and zeta·g in the AIR's column order, from a proof's committed-order
    /// values. A column not read on the next row gets zero there: no constraint reads it.
    pub fn air_order(&self, local: &[Challenge], next: &[Challenge]) -> (Vec<Challenge>, Vec<Challenge>) {
        assert_eq!(local.len(), self.width);
        assert_eq!(next.len(), self.next.len());
        let mut l = vec![Challenge::zero(); self.width];
        let mut n = vec![Challenge::zero(); self.width];
        for (k, &c) in self.order().iter().enumerate() {
            l[c] = local[k];
        }
        for (k, &c) in self.next.iter().enumerate() {
            n[c] = next[k];
        }
        (l, n)
    }

    /// The committed matrices: the trace's columns split into the nonempty parts.
    fn split<M: Matrix<Val>>(&self, trace: &M) -> Vec<RowMajorMatrix<Val>> {
        let h = trace.height();
        [&self.next, &self.rest]
            .into_iter()
            .filter(|cols| !cols.is_empty())
            .map(|cols| {
                let mut v = Vec::with_capacity(h * cols.len());
                for r in 0..h {
                    let row: Vec<Val> = trace.row(r).collect();
                    v.extend(cols.iter().map(|&c| row[c]));
                }
                RowMajorMatrix::new(v, cols.len())
            })
            .collect()
    }

    /// The opening points of the committed matrices: the read columns at zeta and zeta·g, the
    /// others at zeta.
    fn points(&self, zeta: Challenge, zeta_next: Challenge) -> Vec<Vec<Challenge>> {
        let mut v = vec![];
        if !self.next.is_empty() {
            v.push(vec![zeta, zeta_next]);
        }
        if !self.rest.is_empty() {
            v.push(vec![zeta]);
        }
        v
    }

    /// The PCS's claims for the trace round: per committed matrix, its points and values.
    pub fn claims(&self, zeta: Challenge, zeta_next: Challenge, local: &[Challenge], next: &[Challenge]) -> Vec<Vec<(Challenge, Vec<Challenge>)>> {
        let nr = self.next.len();
        let mut v = vec![];
        if nr > 0 {
            v.push(vec![(zeta, local[..nr].to_vec()), (zeta_next, next.to_vec())]);
        }
        if !self.rest.is_empty() {
            v.push(vec![(zeta, local[nr..].to_vec())]);
        }
        v
    }
}

/// The trace columns an AIR's constraints read on the next row, ascending: every `Main` variable
/// with offset 1 in its symbolic constraints.
pub fn next_columns<A: Air<SymbolicAirBuilder<Val>>>(air: &A, num_public: usize) -> Vec<usize> {
    use p3_uni_stark::{Entry, SymbolicExpression};
    use std::collections::{BTreeSet, HashSet};
    type Sym = SymbolicExpression<Val>;
    fn walk(e: &Sym, seen: &mut HashSet<*const Sym>, out: &mut BTreeSet<usize>) {
        match e {
            Sym::Variable(v) => {
                if let Entry::Main { offset: 1 } = v.entry {
                    out.insert(v.index);
                }
            }
            Sym::Add { x, y, .. } | Sym::Sub { x, y, .. } | Sym::Mul { x, y, .. } => {
                for c in [x, y] {
                    if seen.insert(std::rc::Rc::as_ptr(c)) {
                        walk(c, seen, out);
                    }
                }
            }
            Sym::Neg { x, .. } => {
                if seen.insert(std::rc::Rc::as_ptr(x)) {
                    walk(x, seen, out);
                }
            }
            _ => {}
        }
    }
    let cs = p3_uni_stark::get_symbolic_constraints::<Val, A>(air, 0, num_public);
    let mut seen = HashSet::new();
    let mut out = BTreeSet::new();
    for c in &cs {
        walk(c, &mut seen, &mut out);
    }
    out.into_iter().collect()
}

/// The number of quotient chunks for an AIR of log quotient degree `log_qd`: twice uni-stark's.
pub const fn num_chunks(log_qd: usize) -> usize {
    1 << (log_qd + 1)
}

/// Base columns of the quotient round: `EXT_DEGREE` per chunk plus the randomizer.
pub const fn quotient_width(log_qd: usize) -> usize {
    EXT_DEGREE * num_chunks(log_qd) + RANDOMIZER_COLS
}

/// The random trace rows (each with every constraint off) an AIR needs for the openings to be
/// uniform: 2 x (queries + `EXT_DEGREE` x 2 out-of-domain points): 58 at PQ9's 21 queries over
/// the degree-4 extension, 112 at P2's 46 queries over the degree-5 extension.
pub const fn random_rows_needed(params: Params) -> usize {
    2 * (params.num_queries + EXT_DEGREE * 2)
}

pub fn zk_pcs(params: Params, mmcs: SaltedMmcs) -> ZkPcs {
    let fri_mmcs = ValMmcs::new(crate::hash::KeccakRowHash, crate::hash::KeccakCompress);
    let fri = FriConfig {
        log_blowup: params.log_blowup,
        num_queries: params.num_queries,
        proof_of_work_bits: params.pow_bits,
        mmcs: ChallengeMmcs::new(fri_mmcs),
    };
    let inner = TwoAdicFriPcs::new(MAX_LOG_LDE - params.log_blowup, Radix2DitParallel, mmcs.clone(), fri);
    pcs::ObservingPcs { inner, mmcs, log_blowup: params.log_blowup }
}

/// A uniform BabyBear element (rejection sampling on 31 bits).
pub fn random_val<R: RngCore + ?Sized>(rng: &mut R) -> Val {
    loop {
        let v = rng.next_u32() & 0x7fff_ffff;
        if v < Val::ORDER_U32 {
            return Val::from_canonical_u32(v);
        }
    }
}

/// `C(x) / Z_H(x)` on the quotient domain, as `p3-uni-stark`'s prover computes it.
fn quotient_values<A, M>(
    air: &A,
    public_values: &Vec<Val>,
    trace_domain: p3_commit::TwoAdicMultiplicativeCoset<Val>,
    quotient_domain: p3_commit::TwoAdicMultiplicativeCoset<Val>,
    trace_on_quotient_domain: M,
    alpha: Challenge,
) -> Vec<Challenge>
where
    A: for<'a> Air<ProverConstraintFolder<'a, Config>>,
    M: Matrix<Val> + Sync,
{
    type PV = <Val as Field>::Packing;
    type PC = <Challenge as p3_field::ExtensionField<Val>>::ExtensionPacking;
    let quotient_size = quotient_domain.size();
    let width = trace_on_quotient_domain.width();
    let mut sels = trace_domain.selectors_on_coset(quotient_domain);
    let qdb = p3_util::log2_strict_usize(quotient_size) - p3_util::log2_strict_usize(trace_domain.size());
    let next_step = 1 << qdb;
    for _ in quotient_size..PV::WIDTH {
        sels.is_first_row.push(Val::default());
        sels.is_last_row.push(Val::default());
        sels.is_transition.push(Val::default());
        sels.inv_zeroifier.push(Val::default());
    }
    let mut out = Vec::with_capacity(quotient_size);
    for i_start in (0..quotient_size).step_by(PV::WIDTH) {
        let r = i_start..i_start + PV::WIDTH;
        let main = RowMajorMatrix::new(
            core::iter::empty()
                .chain(trace_on_quotient_domain.vertically_packed_row(i_start))
                .chain(trace_on_quotient_domain.vertically_packed_row(i_start + next_step))
                .collect_vec(),
            width,
        );
        let mut folder = ProverConstraintFolder::<Config> {
            main,
            public_values,
            is_first_row: *PV::from_slice(&sels.is_first_row[r.clone()]),
            is_last_row: *PV::from_slice(&sels.is_last_row[r.clone()]),
            is_transition: *PV::from_slice(&sels.is_transition[r.clone()]),
            alpha,
            accumulator: PC::zero(),
        };
        air.eval(&mut folder);
        let quotient: PC = folder.accumulator * *PV::from_slice(&sels.inv_zeroifier[r]);
        for idx in 0..core::cmp::min(quotient_size, PV::WIDTH) {
            let coeffs: Vec<Val> = (0..EXT_DEGREE).map(|e| <PC as AbstractExtensionField<PV>>::as_base_slice(&quotient)[e].as_slice()[idx]).collect();
            out.push(Challenge::from_base_slice(&coeffs));
        }
    }
    out
}

/// `c_i = Π_{j≠i} V_j(s_i)` for the chunk domains (the normalizers of the recombination).
fn chunk_normalizers(domains: &[p3_commit::TwoAdicMultiplicativeCoset<Val>]) -> Vec<Val> {
    domains
        .iter()
        .enumerate()
        .map(|(i, di)| {
            domains
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, dj)| dj.zp_at_point(di.first_point()))
                .product::<Val>()
        })
        .collect()
}

/// The quotient round's matrix on the trace domain (N rows): the masked chunks q'_i (`EXT_DEGREE`
/// columns each) and the randomizer's `EXT_DEGREE` columns, all of degree below N.
pub fn masked_quotient_round<R: RngCore + ?Sized>(
    quotient_domain: p3_commit::TwoAdicMultiplicativeCoset<Val>,
    quotient_flat: RowMajorMatrix<Val>,
    n_chunks: usize,
    trace_height: usize,
    rng: &mut R,
) -> RowMajorMatrix<Val> {
    let dft = Radix2DitParallel;
    let chunks = quotient_domain.split_evals(n_chunks, quotient_flat);
    let domains = quotient_domain.split_domains(n_chunks);
    let m = domains[0].size();
    assert_eq!(2 * m, trace_height, "chunks of half the trace's height");
    let cs = chunk_normalizers(&domains);
    // r_i for i < last uniform; r_last = -c_last * Σ_{i<last} r_i / c_i.
    let last = n_chunks - 1;
    const E: usize = EXT_DEGREE;
    let mut masks: Vec<Vec<Val>> = (0..last).map(|_| (0..E * m).map(|_| random_val(rng)).collect()).collect();
    let mut tail = vec![Val::zero(); E * m];
    for (i, r) in masks.iter().enumerate() {
        let k = cs[i].inverse();
        for (t, v) in tail.iter_mut().zip(r) {
            *t += k * *v;
        }
    }
    let neg_cl = -cs[last];
    masks.push(tail.into_iter().map(|t| neg_cl * t).collect());

    let width = quotient_width_for(n_chunks);
    let mut out = vec![Val::zero(); trace_height * width];
    for (i, (chunk, dom)) in chunks.into_iter().zip(&domains).enumerate() {
        // Coefficients of q_i (degree < m), then + V_i(X) r_i(X) = s_i^-m X^m r_i(X) - r_i(X).
        let coeffs = dft.coset_idft_batch(chunk, dom.first_point());
        let s_inv_m = dom.first_point().inverse().exp_u64(m as u64);
        let mut c = vec![Val::zero(); 2 * m * E];
        for k in 0..m {
            for e in 0..E {
                let r = masks[i][E * k + e];
                c[E * k + e] = coeffs.values[E * k + e] - r;
                c[E * (k + m) + e] = s_inv_m * r;
            }
        }
        let evals = dft.dft_batch(RowMajorMatrix::new(c, E)).to_row_major_matrix();
        for row in 0..trace_height {
            for e in 0..E {
                out[row * width + E * i + e] = evals.values[row * E + e];
            }
        }
    }
    for row in 0..trace_height {
        for e in 0..RANDOMIZER_COLS {
            out[row * width + E * n_chunks + e] = random_val(rng);
        }
    }
    RowMajorMatrix::new(out, width)
}

fn quotient_width_for(n_chunks: usize) -> usize {
    EXT_DEGREE * n_chunks + RANDOMIZER_COLS
}

/// Proves `trace` against `air` with masked quotient chunks, a randomizer and salted trees. The
/// trace must already be randomized (see the module's documentation).
pub fn prove_zk<A, R>(params: Params, air_id: u32, air: &A, trace: RowMajorMatrix<Val>, public_values: &[Val], rng: &mut R) -> ZkProof
where
    A: crate::ProverAir,
    R: RngCore + ?Sized,
{
    prove_zk_mmcs(params, air_id, air, trace, public_values, rng, SaltedMmcs::prover)
}

/// TEST ONLY (audit v0.12 R-C-L1, the differential's prover-built class): [`prove_zk`] by a
/// prover that commits the words `rule` picks as `v + p` ([`SaltedMmcs::prover_twin`]). The
/// returned proof's openings are canonical; its calldata needs [`crate::calldata::twin_words`]
/// with the same rule, and only the calldata verifiers accept it (on chain, and
/// [`verify_zk_raw`] after [`crate::calldata::read_calldata_zk`]).
pub fn prove_zk_twin<A, R>(params: Params, air_id: u32, air: &A, trace: RowMajorMatrix<Val>, public_values: &[Val], rng: &mut R, rule: crate::salted::TwinRule) -> ZkProof
where
    A: crate::ProverAir,
    R: RngCore + ?Sized,
{
    prove_zk_mmcs(params, air_id, air, trace, public_values, rng, |seed| SaltedMmcs::prover_twin(seed, rule))
}

fn prove_zk_mmcs<A, R>(params: Params, air_id: u32, air: &A, trace: RowMajorMatrix<Val>, public_values: &[Val], rng: &mut R, mmcs: impl FnOnce([u8; 32]) -> SaltedMmcs) -> ZkProof
where
    A: crate::ProverAir,
    R: RngCore + ?Sized,
{
    let degree = trace.height();
    let degree_bits = p3_util::log2_strict_usize(degree);
    assert!(degree_bits >= 1);
    let log_qd = get_log_quotient_degree::<Val, A>(air, 0, public_values.len());
    let n_chunks = num_chunks(log_qd);
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    let pcs = zk_pcs(params, mmcs(seed));
    let trace_domain = <ZkPcs as Pcs<Challenge, Challenger>>::natural_domain_for_degree(&pcs, degree);
    let split = TraceSplit::of(air, public_values.len());
    let width = trace.width();
    let mats = split.split(&trace);

    let mut ch = Challenger::new();
    observe_header(&mut ch, air_id, params, degree_bits, public_values);
    let (trace_commit, trace_data) = <ZkPcs as Pcs<Challenge, Challenger>>::commit(&pcs, mats.into_iter().map(|m| (trace_domain, m)).collect());
    ch.observe(trace_commit.clone());
    let alpha: Challenge = ch.sample_ext_element();

    let quotient_domain = trace_domain.create_disjoint_domain(degree << log_qd);
    // The trace on the quotient domain in the AIR's column order, from the committed parts.
    let order = split.order();
    let qsize = quotient_domain.size();
    let mut on_q = vec![Val::zero(); qsize * width];
    let mut first = 0;
    for part in 0..split.parts().len() {
        let m = <ZkPcs as Pcs<Challenge, Challenger>>::get_evaluations_on_domain(&pcs, &trace_data, part, quotient_domain).to_row_major_matrix();
        let pw = m.width();
        for r in 0..qsize {
            for j in 0..pw {
                on_q[r * width + order[first + j]] = m.values[r * pw + j];
            }
        }
        first += pw;
    }
    let on_q = RowMajorMatrix::new(on_q, width);
    let pv = public_values.to_vec();
    let qv = quotient_values(air, &pv, trace_domain, quotient_domain, on_q, alpha);
    let flat = RowMajorMatrix::new_col(qv).flatten_to_base();
    let qround = masked_quotient_round(quotient_domain, flat, n_chunks, degree, rng);
    let (quotient_commit, quotient_data) = <ZkPcs as Pcs<Challenge, Challenger>>::commit(&pcs, vec![(trace_domain, qround)]);
    ch.observe(quotient_commit.clone());

    let zeta: Challenge = ch.sample_ext_element();
    let zeta_next = trace_domain.next_point(zeta).expect("next point");
    let (opened, opening_proof) = <ZkPcs as Pcs<Challenge, Challenger>>::open(
        &pcs,
        vec![(&trace_data, split.points(zeta, zeta_next)), (&quotient_data, vec![vec![zeta]])],
        &mut ch,
    );
    // The trace at zeta in the committed order, at zeta·g for the read columns.
    let mut trace_local = vec![];
    let mut trace_next = vec![];
    let mut parts = opened[0].iter();
    if !split.next.is_empty() {
        let o = parts.next().expect("the read columns");
        trace_local.extend_from_slice(&o[0]);
        trace_next.extend_from_slice(&o[1]);
    }
    if !split.rest.is_empty() {
        trace_local.extend_from_slice(&parts.next().expect("the other columns")[0]);
    }
    ZkProof {
        trace_commit,
        quotient_commit,
        trace_local,
        trace_next,
        quotient: opened[1][0][0].clone(),
        opening_proof,
        degree_bits,
    }
}

/// `Σ_i L_i(zeta) q'_i(zeta)` from the opened chunks (the randomizer's columns are not part of it).
pub fn quotient_at(trace_domain: p3_commit::TwoAdicMultiplicativeCoset<Val>, log_qd: usize, opened: &[Challenge], zeta: Challenge) -> Challenge {
    let n_chunks = num_chunks(log_qd);
    let quotient_domain = trace_domain.create_disjoint_domain(trace_domain.size() << log_qd);
    let domains = quotient_domain.split_domains(n_chunks);
    let cs = chunk_normalizers(&domains);
    let vz: Vec<Challenge> = domains.iter().map(|d| d.zp_at_point(zeta)).collect();
    (0..n_chunks)
        .map(|i| {
            let li: Challenge = (0..n_chunks).filter(|j| *j != i).map(|j| vz[j]).product::<Challenge>() * cs[i].inverse();
            let chunk: Challenge = (0..EXT_DEGREE).map(|e| <Challenge as AbstractExtensionField<Val>>::monomial(e) * opened[EXT_DEGREE * i + e]).sum();
            li * chunk
        })
        .sum()
}

/// Verifies a [`ZkProof`].
///
/// Safe for a proof from someone else (audit-fable F-PROTO-01): every size of the proof, the
/// opening proof's included, is fixed from `params`, the AIR and `public_values` before anything
/// is checked ([`crate::pcs::check_opening_shape`]), so a proof with fewer queries, batches,
/// columns or FRI rounds than the statement needs is refused. The caller still pins the height
/// (`degree_bits`) it expects, as the contract does; this function only bounds it.
pub fn verify_zk<A>(params: Params, air_id: u32, air: &A, proof: &ZkProof, public_values: &[Val]) -> Result<(), String>
where
    A: Air<SymbolicAirBuilder<Val>> + for<'a> Air<VerifierConstraintFolder<'a, Config>>,
{
    verify_zk_mmcs(params, air_id, air, proof, public_values, SaltedMmcs::verifier())
}

/// [`verify_zk`] of a proof read from calldata ([`crate::calldata::read_calldata_zk`]) with the
/// words its opened leaves were sent as (audit v0.12 R-C-L1): a leaf committed over `v + p` is
/// accepted as the on-chain verifier accepts it. With `raw` empty this is [`verify_zk`].
pub fn verify_zk_raw<A>(params: Params, air_id: u32, air: &A, proof: &ZkProof, public_values: &[Val], raw: crate::salted::RawLeaves) -> Result<(), String>
where
    A: Air<SymbolicAirBuilder<Val>> + for<'a> Air<VerifierConstraintFolder<'a, Config>>,
{
    verify_zk_mmcs(params, air_id, air, proof, public_values, SaltedMmcs::verifier_raw(raw))
}

fn verify_zk_mmcs<A>(params: Params, air_id: u32, air: &A, proof: &ZkProof, public_values: &[Val], mmcs: SaltedMmcs) -> Result<(), String>
where
    A: Air<SymbolicAirBuilder<Val>> + for<'a> Air<VerifierConstraintFolder<'a, Config>>,
{
    let degree_bits = proof.degree_bits;
    if degree_bits == 0 || degree_bits + params.log_blowup > MAX_LOG_LDE {
        return Err("InvalidProofShape: degree".into());
    }
    let log_qd = get_log_quotient_degree::<Val, A>(air, 0, public_values.len());
    let width = <A as BaseAir<Val>>::width(air);
    let split = TraceSplit::of(air, public_values.len());
    if proof.trace_local.len() != width || proof.trace_next.len() != split.next.len() || proof.quotient.len() != quotient_width(log_qd) {
        return Err("InvalidProofShape".into());
    }
    // Every size of the opening proof, before the PCS sees it (audit-fable F-PROTO-01: `p3-fri`
    // 0.4.3 would check as many queries, batches, columns and FRI rounds as the proof brings).
    // Rounds: the trace (its committed parts) and the quotient round (one matrix).
    crate::pcs::check_opening_shape(
        &proof.opening_proof,
        params,
        degree_bits,
        &[split.parts(), vec![quotient_width(log_qd)]],
        |(salt, path): &crate::salted::SaltedProof| (salt.len() == crate::salted::SALT_ELEMS).then_some(path.len()),
    )?;
    let pcs = zk_pcs(params, mmcs);
    let trace_domain = <ZkPcs as Pcs<Challenge, Challenger>>::natural_domain_for_degree(&pcs, 1 << degree_bits);

    let mut ch = Challenger::new();
    observe_header(&mut ch, air_id, params, degree_bits, public_values);
    ch.observe(proof.trace_commit.clone());
    let alpha: Challenge = ch.sample_ext_element();
    ch.observe(proof.quotient_commit.clone());
    let zeta: Challenge = ch.sample_ext_element();
    let zeta_next = trace_domain.next_point(zeta).expect("next point");

    <ZkPcs as Pcs<Challenge, Challenger>>::verify(
        &pcs,
        vec![
            (
                proof.trace_commit.clone(),
                split.claims(zeta, zeta_next, &proof.trace_local, &proof.trace_next).into_iter().map(|c| (trace_domain, c)).collect(),
            ),
            (proof.quotient_commit.clone(), vec![(trace_domain, vec![(zeta, proof.quotient.clone())])]),
        ],
        &proof.opening_proof,
        &mut ch,
    )
    .map_err(|e| format!("InvalidOpeningArgument: {e:?}"))?;

    let quotient = quotient_at(trace_domain, log_qd, &proof.quotient, zeta);
    let sels = trace_domain.selectors_at_point(zeta);
    let (local, next) = split.air_order(&proof.trace_local, &proof.trace_next);
    let main = VerticalPair::new(RowMajorMatrixView::new_row(&local), RowMajorMatrixView::new_row(&next));
    let pv = public_values.to_vec();
    let mut folder = VerifierConstraintFolder::<Config> {
        main,
        public_values: &pv,
        is_first_row: sels.is_first_row,
        is_last_row: sels.is_last_row,
        is_transition: sels.is_transition,
        alpha,
        accumulator: Challenge::zero(),
    };
    air.eval(&mut folder);
    if folder.accumulator * sels.inv_zeroifier != quotient {
        return Err("OodEvaluationMismatch".into());
    }
    Ok(())
}

/// zeta and the out-of-domain openings as an observer reads them (privacy tests).
pub fn observer_zeta(params: Params, air_id: u32, proof: &ZkProof, public_values: &[Val]) -> Challenge {
    let mut ch = Challenger::new();
    observe_header(&mut ch, air_id, params, proof.degree_bits, public_values);
    ch.observe(proof.trace_commit.clone());
    let _alpha: Challenge = ch.sample_ext_element();
    ch.observe(proof.quotient_commit.clone());
    ch.sample_ext_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::air::{fib_trace, FibLanesAir, FIB_AIR_ID};
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    const P: Params = Params { log_blowup: 2, num_queries: 8, pow_bits: 4 };

    fn twin_all(_: u64, _: u64, _: usize) -> bool {
        true
    }

    /// Configuration P2 (`ext5`): the zero-knowledge proof over BabyBear^5 with P2's parameters
    /// verifies, reads back from calldata byte for byte (20-byte extension elements), and a
    /// flipped bit in its header values, rows or FRI part is refused.
    #[cfg(feature = "ext5")]
    #[test]
    fn a_p2_proof_verifies_and_a_mutated_one_does_not() {
        let p = crate::PARAMS_P2;
        assert_eq!((EXT_DEGREE, crate::EXT_BYTES), (5, 20));
        let air = FibLanesAir { lanes: 2 };
        let qw = quotient_width(0);
        assert_eq!(qw, 2 * 5 + 5);
        let (trace, pis) = fib_trace(2, 6, 0, 1);
        let mut rng = StdRng::seed_from_u64(21);
        let proof = prove_zk(p, FIB_AIR_ID, &air, trace, &pis, &mut rng);
        verify_zk(p, FIB_AIR_ID, &air, &proof, &pis).expect("an honest P2 proof verifies");
        assert!(verify_zk(PARAMS_DEG4_SHAPE, FIB_AIR_ID, &air, &proof, &pis).is_err(), "other parameters refuse it");
        let cd = crate::calldata::to_calldata_zk(&proof, p, FIB_AIR_ID, 4, &pis);
        let back = crate::calldata::from_calldata_zk(&cd, p, FIB_AIR_ID, &pis, 4, 4, qw).expect("reads");
        assert_eq!(crate::calldata::to_calldata_zk(&back, p, FIB_AIR_ID, 4, &pis), cd);
        let lay = crate::calldata::layout_of_zk(&cd, p, FIB_AIR_ID, &pis, 4, 4, qw).expect("layout");
        let mut at = vec![1, 65 + 3, 65 + 20 + 3, lay.rows - 1, lay.rows - 5, lay.row(0, 0) + 3, lay.row(0, 1) + 3, cd.len() - 1];
        at.extend(lay.fri.iter().filter(|l| l.sibling_count > 0).map(|l| l.siblings + 3));
        for pos in at {
            let mut bad = cd.clone();
            bad[pos] ^= 1;
            let judged = crate::calldata::read_calldata_zk(&bad, p, FIB_AIR_ID, &pis, 4, 4, qw)
                .and_then(|(b, raw)| verify_zk_raw(p, FIB_AIR_ID, &air, &b, &pis, raw));
            assert!(judged.is_err(), "a flipped bit at byte {pos} of {} was accepted", cd.len());
        }
    }
    #[cfg(feature = "ext5")]
    const PARAMS_DEG4_SHAPE: Params = crate::PARAMS;
    fn twin_quotient_salt(tree: u64, _: u64, w: usize) -> bool {
        tree == 1 && w >= quotient_width(0)
    }

    /// Audit v0.12 R-C-L1, fix (a): a prover that commits row and salt words as v + p in its own
    /// trees makes calldata the contract accepts (it hashes those words as sent and reduces them).
    /// The calldata reader now takes it the same way (`read_calldata_zk` + `verify_zk_raw`), the
    /// `ZkProof`-only reader refuses it as non-canonical, and a third party who reduces one such
    /// word breaks its leaf, so its root: refused.
    #[test]
    fn a_prover_built_v_plus_p_encoding_is_read_as_the_contract_reads_it() {
        let air = FibLanesAir { lanes: 2 };
        let qw = quotient_width(0);
        for (seed, rule) in [(11u64, twin_all as crate::salted::TwinRule), (12, twin_quotient_salt)] {
            let (trace, pis) = fib_trace(2, 6, 0, 1);
            let mut rng = StdRng::seed_from_u64(seed);
            let proof = prove_zk_twin(P, FIB_AIR_ID, &air, trace, &pis, &mut rng, rule);
            // Its bincode form can't verify: the roots are over v + p, the openings canonical.
            assert!(verify_zk(P, FIB_AIR_ID, &air, &proof, &pis).is_err());
            let mut cd = crate::calldata::to_calldata_zk(&proof, P, FIB_AIR_ID, 4, &pis);
            let lay = crate::calldata::layout_of_zk(&cd, P, FIB_AIR_ID, &pis, 4, 4, qw).expect("layout");
            crate::calldata::twin_words(&mut cd, &lay, rule);
            let end = lay.rows + lay.unique.len() * (lay.round_bytes[0] + lay.round_bytes[1]);
            let at = (lay.rows..end).step_by(4).find(|&a| u32::from_be_bytes(cd[a..a + 4].try_into().unwrap()) >= Val::ORDER_U32).expect("a word at or above p");
            let (back, raw) = crate::calldata::read_calldata_zk(&cd, P, FIB_AIR_ID, &pis, 4, 4, qw).expect("reads");
            assert!(!raw.is_empty());
            verify_zk_raw(P, FIB_AIR_ID, &air, &back, &pis, raw).expect("the prover-built encoding verifies, as on chain");
            assert!(crate::calldata::from_calldata_zk(&cd, P, FIB_AIR_ID, &pis, 4, 4, qw).err().expect("refused").starts_with("NonCanonical"));
            // A third party reduces one such word: the leaf, so the root, no longer matches.
            let mut bad = cd.clone();
            let w = u32::from_be_bytes(bad[at..at + 4].try_into().unwrap()) - Val::ORDER_U32;
            bad[at..at + 4].copy_from_slice(&w.to_be_bytes());
            let (b2, raw2) = crate::calldata::read_calldata_zk(&bad, P, FIB_AIR_ID, &pis, 4, 4, qw).expect("reads");
            assert!(verify_zk_raw(P, FIB_AIR_ID, &air, &b2, &pis, raw2).is_err());
            // Or adds p to a word the prover committed canonical (an honest proof's): refused too.
            let (trace, pis) = fib_trace(2, 6, 0, 1);
            let honest = prove_zk(P, FIB_AIR_ID, &air, trace, &pis, &mut rng);
            let mut hc = crate::calldata::to_calldata_zk(&honest, P, FIB_AIR_ID, 4, &pis);
            let hl = crate::calldata::layout_of_zk(&hc, P, FIB_AIR_ID, &pis, 4, 4, qw).expect("layout");
            let x = u32::from_be_bytes(hc[hl.rows..hl.rows + 4].try_into().unwrap()) + Val::ORDER_U32;
            hc[hl.rows..hl.rows + 4].copy_from_slice(&x.to_be_bytes());
            let (b3, raw3) = crate::calldata::read_calldata_zk(&hc, P, FIB_AIR_ID, &pis, 4, 4, qw).expect("reads");
            assert!(verify_zk_raw(P, FIB_AIR_ID, &air, &b3, &pis, raw3).is_err());
        }
    }

    /// Fibonacci with a product column in front: `[s, l, r]`, `s = l * r` on every row. The
    /// constraints read `l` and `r` on the next row, never `s`: the split is `[1, 2] | [0]`.
    struct TaggedFib;

    impl<F> BaseAir<F> for TaggedFib {
        fn width(&self) -> usize {
            3
        }
    }

    impl<AB: p3_air::AirBuilderWithPublicValues> Air<AB> for TaggedFib {
        fn eval(&self, builder: &mut AB) {
            use p3_air::AirBuilder;
            let main = builder.main();
            let (local, next) = (main.row_slice(0), main.row_slice(1));
            let pis = builder.public_values();
            let (a, b, x) = (pis[0], pis[1], pis[2]);
            let (s, l, r) = (local[0], local[1], local[2]);
            builder.when_first_row().assert_eq(l, a);
            builder.when_first_row().assert_eq(r, b);
            builder.when_transition().assert_eq(next[1], r);
            builder.when_transition().assert_eq(next[2], l.into() + r);
            builder.assert_eq(s, l.into() * r);
            builder.when_last_row().assert_eq(r, x);
        }
    }

    fn tagged_trace(log_n: usize) -> (RowMajorMatrix<Val>, Vec<Val>) {
        let (fib, pis) = fib_trace(1, log_n, 0, 1);
        let v: Vec<Val> = (0..fib.height()).flat_map(|i| [fib.get(i, 0) * fib.get(i, 1), fib.get(i, 0), fib.get(i, 1)]).collect();
        (RowMajorMatrix::new(v, 3), pis)
    }

    #[test]
    fn only_the_columns_read_on_the_next_row_are_opened_at_zeta_next() {
        let air = TaggedFib;
        let split = TraceSplit::of(&air, 3);
        assert_eq!((split.next.clone(), split.rest.clone()), (vec![1, 2], vec![0]));
        assert_eq!(split.order(), vec![1, 2, 0]);
        assert_eq!(TraceSplit::of(&FibLanesAir { lanes: 2 }, 3).next, vec![0, 1, 2, 3]);
        let qw = quotient_width(0);
        for seed in 0..3u64 {
            let (trace, mut pis) = tagged_trace(5);
            let mut rng = StdRng::seed_from_u64(seed);
            let proof = prove_zk(P, FIB_AIR_ID, &air, trace, &pis, &mut rng);
            assert_eq!((proof.trace_local.len(), proof.trace_next.len()), (3, 2));
            verify_zk(P, FIB_AIR_ID, &air, &proof, &pis).expect("an honest proof verifies");
            let cd = crate::calldata::to_calldata_zk(&proof, P, FIB_AIR_ID, 3, &pis);
            let back = crate::calldata::from_calldata_zk(&cd, P, FIB_AIR_ID, &pis, 3, 2, qw).expect("reads");
            assert_eq!(bincode::serialize(&back).unwrap(), bincode::serialize(&proof).unwrap());
            verify_zk(P, FIB_AIR_ID, &air, &back, &pis).expect("the read proof verifies");
            // Read with another split (every column at zeta * g, or one column fewer): refused.
            assert!(crate::calldata::from_calldata_zk(&cd, P, FIB_AIR_ID, &pis, 3, 3, qw).is_err());
            assert!(crate::calldata::from_calldata_zk(&cd, P, FIB_AIR_ID, &pis, 3, 1, qw).is_err());
            // A value of the unread column at zeta * g, sent: not this proof's shape.
            let mut extra = proof.clone();
            extra.trace_next.push(proof.trace_local[2]);
            assert!(verify_zk(P, FIB_AIR_ID, &air, &extra, &pis).is_err());
            // The read columns' values at zeta * g swapped: refused.
            let mut swapped = proof.clone();
            swapped.trace_next.swap(0, 1);
            assert!(verify_zk(P, FIB_AIR_ID, &air, &swapped, &pis).is_err());
            // The trace at zeta in the AIR's order instead of the committed one: refused.
            let mut air_order = proof.clone();
            air_order.trace_local = vec![proof.trace_local[2], proof.trace_local[0], proof.trace_local[1]];
            assert!(verify_zk(P, FIB_AIR_ID, &air, &air_order, &pis).is_err());
            pis[2] += Val::one();
            assert!(verify_zk(P, FIB_AIR_ID, &air, &proof, &pis).is_err());
        }
    }

    #[test]
    fn a_zk_proof_verifies_and_a_changed_public_value_does_not() {
        let air = FibLanesAir { lanes: 2 };
        let (trace, mut pis) = fib_trace(2, 6, 0, 1);
        let mut rng = StdRng::seed_from_u64(1);
        let proof = prove_zk(P, FIB_AIR_ID, &air, trace, &pis, &mut rng);
        verify_zk(P, FIB_AIR_ID, &air, &proof, &pis).expect("an honest zk proof verifies");
        assert_eq!(proof.quotient.len(), quotient_width(0));
        pis[2] += Val::one();
        assert!(verify_zk(P, FIB_AIR_ID, &air, &proof, &pis).is_err());
    }

    /// audit-fable F-PROTO-01: every size of the opening proof is fixed by the verifier. Each of
    /// these shapes was zipped short by `p3-fri` 0.4.3 (fewer queries, batches, columns, FRI
    /// rounds or steps checked than the statement needs) or taken at the proof's length (a FRI or
    /// input path); now each is refused before the PCS runs.
    #[test]
    fn a_zk_proof_of_the_wrong_opening_shape_is_refused() {
        let air = FibLanesAir { lanes: 2 };
        let (trace, pis) = fib_trace(2, 6, 0, 1);
        let mut rng = StdRng::seed_from_u64(5);
        let proof = prove_zk(P, FIB_AIR_ID, &air, trace, &pis, &mut rng);
        verify_zk(P, FIB_AIR_ID, &air, &proof, &pis).expect("an honest zk proof verifies");
        type Mutation = (&'static str, fn(&mut ZkProof));
        let cases: [Mutation; 12] = [
            ("no query openings", |p| p.opening_proof.query_openings.clear()),
            ("one query opening fewer", |p| { p.opening_proof.query_openings.pop(); }),
            ("one query opening more", |p| {
                let q = p.opening_proof.query_openings[0].clone();
                p.opening_proof.query_openings.push(q)
            }),
            ("a query without its quotient batch", |p| { p.opening_proof.query_openings[3].pop(); }),
            ("a narrower trace row", |p| { p.opening_proof.query_openings[1][0].opened_values[0].pop(); }),
            ("a narrower quotient row", |p| { p.opening_proof.query_openings[2][1].opened_values[0].pop(); }),
            ("a shorter input path", |p| { p.opening_proof.query_openings[0][0].opening_proof.1.pop(); }),
            ("no FRI rounds", |p| {
                p.opening_proof.fri_proof.commit_phase_commits.clear();
                p.opening_proof.fri_proof.query_proofs.iter_mut().for_each(|q| q.commit_phase_openings.clear());
            }),
            ("one FRI round fewer", |p| {
                p.opening_proof.fri_proof.commit_phase_commits.pop();
                p.opening_proof.fri_proof.query_proofs.iter_mut().for_each(|q| { q.commit_phase_openings.pop(); });
            }),
            ("one FRI step fewer in one query", |p| { p.opening_proof.fri_proof.query_proofs[0].commit_phase_openings.pop(); }),
            ("a shorter FRI path", |p| { p.opening_proof.fri_proof.query_proofs[4].commit_phase_openings[0].opening_proof.pop(); }),
            ("a longer FRI path", |p| {
                let s = &mut p.opening_proof.fri_proof.query_proofs[4].commit_phase_openings[1].opening_proof;
                s.push(s[0])
            }),
        ];
        for (name, mutate) in cases {
            let mut bad = proof.clone();
            mutate(&mut bad);
            let e = verify_zk(P, FIB_AIR_ID, &air, &bad, &pis).expect_err(name);
            assert!(e.starts_with("InvalidProofShape"), "{name}: {e}");
        }
    }

    #[test]
    fn the_calldata_reads_back_to_the_same_proof() {
        let air = FibLanesAir { lanes: 2 };
        let (trace, pis) = fib_trace(2, 6, 0, 1);
        let mut rng = StdRng::seed_from_u64(3);
        let proof = prove_zk(P, FIB_AIR_ID, &air, trace, &pis, &mut rng);
        let qw = quotient_width(0);
        let cd = crate::calldata::to_calldata_zk(&proof, P, FIB_AIR_ID, 4, &pis);
        let back = crate::calldata::from_calldata_zk(&cd, P, FIB_AIR_ID, &pis, 4, 4, qw).expect("reads");
        assert_eq!(crate::calldata::to_calldata_zk(&back, P, FIB_AIR_ID, 4, &pis), cd);
        // The proof read back is the proof written (every computed node and sibling value equal).
        assert_eq!(bincode::serialize(&back).unwrap(), bincode::serialize(&proof).unwrap());
        verify_zk(P, FIB_AIR_ID, &air, &back, &pis).expect("the read proof verifies");
        // A non-canonical word, a short and a long proof are refused by the reader.
        let mut bad = cd.clone();
        bad[65..69].copy_from_slice(&0x7800_0001u32.to_be_bytes());
        assert!(crate::calldata::from_calldata_zk(&bad, P, FIB_AIR_ID, &pis, 4, 4, qw).err().expect("refused").starts_with("NonCanonical"));
        assert!(crate::calldata::from_calldata_zk(&cd[..cd.len() - 1], P, FIB_AIR_ID, &pis, 4, 4, qw).is_err());
        let mut long = cd.clone();
        long.push(0);
        assert!(crate::calldata::from_calldata_zk(&long, P, FIB_AIR_ID, &pis, 4, 4, qw).is_err());
    }

    #[test]
    fn multiproofs_with_repeated_indices_and_full_levels_read_back_and_verify() {
        // 40 queries on 2^5 points: repeated indices, every pair of a FRI round queried, whole
        // levels computed from the leaves (nothing sent there).
        let p = Params { log_blowup: 1, num_queries: 40, pow_bits: 1 };
        let air = FibLanesAir { lanes: 1 };
        let qw = quotient_width(0);
        for seed in 0..6u64 {
            let (trace, pis) = fib_trace(1, 4, seed as u32, 1);
            let mut rng = StdRng::seed_from_u64(seed);
            let proof = prove_zk(p, FIB_AIR_ID, &air, trace, &pis, &mut rng);
            let cd = crate::calldata::to_calldata_zk(&proof, p, FIB_AIR_ID, 2, &pis);
            let lay = crate::calldata::layout_of_zk(&cd, p, FIB_AIR_ID, &pis, 2, 2, qw).expect("layout");
            assert!(lay.unique.len() < lay.indices.len(), "repeated indices");
            assert_eq!(lay.len, cd.len());
            let back = crate::calldata::from_calldata_zk(&cd, p, FIB_AIR_ID, &pis, 2, 2, qw).expect("reads");
            assert_eq!(bincode::serialize(&back).unwrap(), bincode::serialize(&proof).unwrap());
            verify_zk(p, FIB_AIR_ID, &air, &back, &pis).expect("verifies");
            // A row written twice for a repeated index, or one node more or less: not this
            // format's length.
            let mut twice = cd.clone();
            let r = lay.row(0, 0);
            let row = cd[r..r + lay.row_bytes()].to_vec();
            twice.splice(r..r, row);
            assert!(crate::calldata::from_calldata_zk(&twice, p, FIB_AIR_ID, &pis, 2, 2, qw).is_err());
            let mut extra = cd.clone();
            extra.splice(lay.input_nodes[0]..lay.input_nodes[0], [7u8; 32]);
            assert!(crate::calldata::from_calldata_zk(&extra, p, FIB_AIR_ID, &pis, 2, 2, qw).is_err());
        }
    }

    #[test]
    fn the_masked_chunks_recombine_to_the_quotient_and_differ_from_it() {
        // A random "quotient" of degree < qd·N on the quotient domain; masked twice; both
        // recombine to the same value at a random point, chunk by chunk they differ.
        let mut rng = StdRng::seed_from_u64(2);
        let n = 16usize;
        let log_qd = 2;
        let trace_domain = p3_commit::TwoAdicMultiplicativeCoset { log_n: 4, shift: Val::one() };
        let qdom = trace_domain.create_disjoint_domain(n << log_qd);
        const E: usize = EXT_DEGREE;
        let coeffs: Vec<Val> = (0..(n << log_qd) * E).map(|_| random_val(&mut rng)).collect();
        let evals = Radix2DitParallel.coset_dft_batch(RowMajorMatrix::new(coeffs.clone(), E), qdom.first_point()).to_row_major_matrix();
        let z = Challenge::from_base_slice(&(0..E).map(|_| random_val(&mut rng)).collect::<Vec<_>>());
        // Q(z) directly.
        let mut qz = Challenge::zero();
        for k in (0..n << log_qd).rev() {
            let c = Challenge::from_base_slice(&coeffs[E * k..E * k + E]);
            qz = qz * z + c;
        }
        let eval_round = |m: &RowMajorMatrix<Val>| -> Vec<Challenge> {
            let co = Radix2DitParallel.idft_batch(m.clone());
            (0..m.width())
                .map(|col| {
                    let mut acc = Challenge::zero();
                    for k in (0..n).rev() {
                        acc = acc * z + Challenge::from_base(co.values[k * m.width() + col]);
                    }
                    acc
                })
                .collect()
        };
        let a = masked_quotient_round(qdom, evals.clone(), num_chunks(log_qd), n, &mut rng);
        let b = masked_quotient_round(qdom, evals, num_chunks(log_qd), n, &mut rng);
        let (oa, ob) = (eval_round(&a), eval_round(&b));
        assert_eq!(quotient_at(trace_domain, log_qd, &oa, z), qz);
        assert_eq!(quotient_at(trace_domain, log_qd, &ob, z), qz);
        assert!(oa.iter().zip(&ob).take(E * num_chunks(log_qd)).all(|(x, y)| x != y));
    }
}
