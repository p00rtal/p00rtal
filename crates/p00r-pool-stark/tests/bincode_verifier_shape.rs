//! Regression for audit-fable F-PROTO-01 (an internal record).
//!
//! The Rust verifier of a bincode proof (`prover::verify` / `verify_transact` -> `zk::verify_zk`)
//! used to take the shape of the opening proof from the proof. `p3-fri` 0.4.3 zips the query
//! openings with the query indices and never checks how many there are, so a proof with **no**
//! input openings had no query checked at all: only the out-of-domain identity was left, and its
//! claimed values are free. This test forges such a proof for a false statement (public values
//! no witness was proven for; all-zero trace openings) and checks `prover::verify` now refuses it
//! as a malformed shape, as it refuses the related shapes (fewer batches, narrower rows, fewer
//! FRI rounds or steps, shorter paths), while the honest proof still verifies.
//!
//! Run: cargo test -j2 --locked --features params-p2 --test bincode_verifier_shape -- --nocapture
#![cfg(feature = "params-p2")]

use p00r_pool_stark::air::{Kind, PoolAir};
use p00r_pool_stark::config::{self, Challenge, Challenger, Val, PARAMS};
use p00r_pool_stark::prover;
use p00r_pool_stark::DEPTH;
use p00r_stark::zk::{quotient_at, TraceSplit, ZkProof};
use p3_air::Air;
use p3_challenger::{CanObserve, FieldChallenger, GrindingChallenger};
use p3_commit::{PolynomialSpace, TwoAdicMultiplicativeCoset};
use p3_field::{AbstractField, Field};
use p3_matrix::dense::RowMajorMatrixView;
use p3_matrix::stack::VerticalPair;
use p3_uni_stark::{get_log_quotient_degree, VerifierConstraintFolder};

fn fixture(name: &str) -> Vec<u8> {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts/test/fixtures/stark/differential-p2").join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// Forge: any public values, any claimed trace values, no query at all.
fn forge(air: &PoolAir, shape: &ZkProof, pv: &[Val], keep_fri_shape: bool) -> ZkProof {
    let mut f = shape.clone();
    let n = f.degree_bits;
    let split = TraceSplit::of(air, pv.len());
    let log_qd = get_log_quotient_degree::<Val, PoolAir>(air, 0, pv.len());
    // 1. Claimed trace values: all zero (no trace behind them).
    for v in f.trace_local.iter_mut().chain(f.trace_next.iter_mut()).chain(f.quotient.iter_mut()) {
        *v = Challenge::zero();
    }
    // 2. The transcript up to zeta: roots are whatever bytes we like.
    f.trace_commit = [0x11u8; 32].into();
    f.quotient_commit = [0x22u8; 32].into();
    let mut ch = Challenger::new();
    p00r_stark::observe_header(&mut ch, config::AIR_ID_TRANSACT, PARAMS, n, pv);
    ch.observe(f.trace_commit.clone());
    let alpha: Challenge = ch.sample_ext_element();
    ch.observe(f.quotient_commit.clone());
    let zeta: Challenge = ch.sample_ext_element();
    // 3. Solve the out-of-domain identity for one quotient value.
    let dom = TwoAdicMultiplicativeCoset { log_n: n, shift: Val::one() };
    let sels = dom.selectors_at_point(zeta);
    let (local, next) = split.air_order(&f.trace_local, &f.trace_next);
    let pvv = pv.to_vec();
    let mut folder = VerifierConstraintFolder::<config::Config> {
        main: VerticalPair::new(RowMajorMatrixView::new_row(&local), RowMajorMatrixView::new_row(&next)),
        public_values: &pvv,
        is_first_row: sels.is_first_row,
        is_last_row: sels.is_last_row,
        is_transition: sels.is_transition,
        alpha,
        accumulator: Challenge::zero(),
    };
    air.eval(&mut folder);
    let want = folder.accumulator * sels.inv_zeroifier;
    let mut unit = f.quotient.clone();
    unit[0] = Challenge::one();
    let l0 = quotient_at(dom, log_qd, &unit, zeta);
    f.quotient[0] = want * l0.inverse();
    // 4. No input opening; optionally no FRI round either.
    f.opening_proof.query_openings.clear();
    if !keep_fri_shape {
        f.opening_proof.fri_proof.commit_phase_commits.clear();
        for q in f.opening_proof.fri_proof.query_proofs.iter_mut() {
            q.commit_phase_openings.clear();
        }
    }
    // 5. Grind (2^20 hashes): the claimed values, the batching challenge, the FRI roots and
    //    betas, the final value, as `ObservingPcs::verify` and `p3-fri` replay them.
    let nr = split.next.len();
    ch.observe_ext_element_slice(&f.trace_local[..nr]);
    ch.observe_ext_element_slice(&f.trace_next);
    ch.observe_ext_element_slice(&f.trace_local[nr..]);
    ch.observe_ext_element_slice(&f.quotient);
    let _pcs_alpha: Challenge = ch.sample_ext_element();
    for c in &f.opening_proof.fri_proof.commit_phase_commits {
        ch.observe(c.clone());
        let _beta: Challenge = ch.sample_ext_element();
    }
    ch.observe_ext_element(f.opening_proof.fri_proof.final_poly);
    f.opening_proof.fri_proof.pow_witness = ch.grind(PARAMS.pow_bits);
    f
}

/// The verdict is a refusal for the proof's shape, made before the PCS runs.
fn refused_for_shape(v: &Result<(), prover::VerifyError>) -> bool {
    matches!(v, Err(prover::VerifyError::Refused(e)) if e.starts_with("InvalidProofShape"))
}

/// The committed honest base (P2 transact, contracts/test/fixtures/stark/differential-p2), its
/// public values and the proof read back from its calldata.
fn base(air: &PoolAir) -> (Vec<Val>, ZkProof) {
    let (w, nr, qw) = (air.c.width, prover::next_width(air), prover::quotient_width(air));
    let cd = fixture("base-0.bin");
    let pv: Vec<Val> = fixture("base-0.pv").chunks(32).map(|c| Val::from_canonical_u32(u32::from_be_bytes(c[28..].try_into().unwrap()))).collect();
    assert_eq!(pv.len(), air.num_public());
    prover::verify_calldata(air, &pv, &cd).expect("the committed base verifies");
    let (honest, _) = p00r_stark::calldata::read_calldata_zk(&cd, PARAMS, config::AIR_ID_TRANSACT, &pv, w, nr, qw).expect("reads");
    assert_eq!(honest.opening_proof.query_openings.len(), PARAMS.num_queries);
    (pv, honest)
}

#[test]
fn a_bincode_proof_without_query_openings_is_refused_for_a_false_statement() {
    let air = PoolAir::new(Kind::Transact, DEPTH);
    let (pv, honest) = base(&air);
    let honest_bytes = bincode::serialize(&honest).unwrap();
    prover::verify(&air, &pv, &honest_bytes).expect("the honest proof verifies on the bincode path");

    // A false statement: public values nobody proved (every one changed).
    let false_pv: Vec<Val> = pv.iter().enumerate().map(|(i, v)| *v + Val::from_canonical_usize(i + 1)).collect();
    assert!(prover::verify(&air, &false_pv, &honest_bytes).is_err(), "the honest proof is not a proof of the false statement");

    for keep_fri_shape in [true, false] {
        let forged = forge(&air, &honest, &false_pv, keep_fri_shape);
        let bytes = bincode::serialize(&forged).unwrap();
        let verdict = prover::verify(&air, &false_pv, &bytes);
        println!(
            "forged proof (keep_fri_shape={keep_fri_shape}): {} bytes, query_openings={}, fri commits={}, prover::verify -> {:?}",
            bytes.len(),
            forged.opening_proof.query_openings.len(),
            forged.opening_proof.fri_proof.commit_phase_commits.len(),
            verdict
        );
        // F-PROTO-01: Ok before the fix; refused for its shape now.
        assert!(refused_for_shape(&verdict), "the forged proof (keep_fri_shape={keep_fri_shape}): {verdict:?}");
        // The calldata encoder cannot carry it either (nothing to open).
        let enc = std::panic::catch_unwind(|| prover::to_calldata(&air, &false_pv, &bytes));
        assert!(matches!(enc, Ok(Err(_))), "to_calldata refuses the forged proof");
    }
}

/// The related shapes the finding reasoned about, each on the honest proof of the true
/// statement: `p3-fri` 0.4.3 zipped each short or took it at the proof's length; each is now
/// refused for its shape before the PCS runs.
#[test]
fn a_bincode_proof_of_the_wrong_opening_shape_is_refused() {
    let air = PoolAir::new(Kind::Transact, DEPTH);
    let (pv, honest) = base(&air);
    type Mutation = (&'static str, fn(&mut ZkProof));
    let cases: [Mutation; 11] = [
        ("one query opening fewer", |p| { p.opening_proof.query_openings.pop(); }),
        ("one query opening more", |p| {
            let q = p.opening_proof.query_openings[0].clone();
            p.opening_proof.query_openings.push(q)
        }),
        ("a query without its quotient batch", |p| { p.opening_proof.query_openings[7].pop(); }),
        ("a query with no batch", |p| p.opening_proof.query_openings[9].clear()),
        ("a narrower trace row", |p| { p.opening_proof.query_openings[1][0].opened_values[0].pop(); }),
        ("a narrower quotient row", |p| { p.opening_proof.query_openings[2][1].opened_values[0].pop(); }),
        ("a shorter input path", |p| { p.opening_proof.query_openings[3][1].opening_proof.1.pop(); }),
        ("one FRI round fewer", |p| {
            p.opening_proof.fri_proof.commit_phase_commits.pop();
            p.opening_proof.fri_proof.query_proofs.iter_mut().for_each(|q| { q.commit_phase_openings.pop(); });
        }),
        ("one FRI step fewer in one query", |p| { p.opening_proof.fri_proof.query_proofs[5].commit_phase_openings.pop(); }),
        ("a shorter FRI path", |p| { p.opening_proof.fri_proof.query_proofs[6].commit_phase_openings[0].opening_proof.pop(); }),
        ("a longer FRI path", |p| {
            let s = &mut p.opening_proof.fri_proof.query_proofs[6].commit_phase_openings[3].opening_proof;
            s.push(s[0])
        }),
    ];
    for (name, mutate) in cases {
        let mut bad = honest.clone();
        mutate(&mut bad);
        let v = prover::verify(&air, &pv, &bincode::serialize(&bad).unwrap());
        assert!(refused_for_shape(&v), "{name}: {v:?}");
    }
}
