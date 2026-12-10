//! PQ13 gas study (2026-12-05, local testing): the numbers behind
//! `an internal record` that need the prover.
//!
//!   cargo run --release --offline -j4 --example gasstudy -- tape
//!       the constraint program's op mix and the trace columns read at zeta * g
//!   cargo run --release --offline -j4 --example gasstudy -- prove LOG_BLOWUP QUERIES POW_BITS RUNS
//!       prove time (wall clock, this PC) and calldata bytes of a transfer at other FRI parameters;
//!       the proof is checked by the Rust verifier at those parameters. Measurement only: the
//!       deployed verifier's immutables are PARAMS' (4 / 21 / 16).
//!
//! One JSON object per line on stdout.
use p00r_pool_stark::air::{Kind, PoolAir};
use p00r_pool_stark::evalgen::{Op, Tape};
use p00r_pool_stark::{demo, prover};
use p00r_stark::Params;
use std::collections::BTreeSet;
use std::time::Instant;

fn load1() -> String {
    std::fs::read_to_string("/proc/loadavg").unwrap_or_default().split_whitespace().next().unwrap_or("0").to_string()
}

fn tape() {
    let air = PoolAir::new(Kind::Transact, p00r_pool_stark::DEPTH);
    let t = Tape::of(&air);
    let mut next_cols = BTreeSet::new();
    let mut local_cols = BTreeSet::new();
    let (mut add, mut sub, mut neg, mut mul, mut mulc, mut addc, mut leaves) = (0, 0, 0, 0, 0, 0, 0);
    // Multiplications where one side is a base-field value (a constant or a public value):
    // a base-by-extension product is 4 mulmods instead of 16 muls.
    for op in &t.ops {
        match *op {
            Op::Main { next, col } => {
                leaves += 1;
                if next {
                    next_cols.insert(col);
                } else {
                    local_cols.insert(col);
                }
            }
            Op::Add(..) => add += 1,
            Op::Sub(..) => sub += 1,
            Op::Neg(..) => neg += 1,
            Op::Mul(..) => mul += 1,
            Op::MulC(..) => mulc += 1,
            Op::AddC(..) => addc += 1,
            _ => leaves += 1,
        }
    }
    let c = air.c;
    println!(
        "{{\"width\":{},\"slots\":{},\"constraints\":{},\"add\":{add},\"sub\":{sub},\"neg\":{neg},\"mul\":{mul},\"mulc\":{mulc},\"addc\":{addc},\"leaves\":{leaves},\"local_cols_read\":{},\"next_cols_read\":{},\"next_cols\":{:?}}}",
        c.width,
        t.ops.len(),
        t.outputs.len(),
        local_cols.len(),
        next_cols.len(),
        next_cols
    );
    eprintln!("{}", t.stats());
}

fn prove(params: Params, runs: usize) {
    let air = PoolAir::new(Kind::Transact, p00r_pool_stark::DEPTH);
    let (w, p) = demo::transfer(40, 7);
    let public = p.to_vec();
    let mut times = vec![];
    let mut len = 0;
    for r in 0..runs {
        let trace = prover::transact_trace(&air, &w, &p);
        let mut rng = rand::rngs::OsRng;
        let t0 = Instant::now();
        let proof = p00r_stark::zk::prove_zk(params, prover::air_id(Kind::Transact), &air, trace, &public, &mut rng);
        times.push(t0.elapsed().as_secs_f64() * 1e3);
        if r == 0 {
            p00r_stark::zk::verify_zk(params, prover::air_id(Kind::Transact), &air, &proof, &public).expect("verifies");
            len = p00r_stark::calldata::to_calldata_zk(&proof, params, prover::air_id(Kind::Transact), air.c.width, &public).len();
        }
    }
    let mut s = times.clone();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    println!(
        "{{\"log_blowup\":{},\"queries\":{},\"pow_bits\":{},\"conjectured\":{},\"runs\":{runs},\"prove_ms_median\":{:.1},\"prove_ms_min\":{:.1},\"calldata_proof_bytes\":{len},\"zk_rows_needed\":{},\"zk_rows_have\":{},\"load1\":{}}}",
        params.log_blowup,
        params.num_queries,
        params.pow_bits,
        params.log_blowup * params.num_queries + params.pow_bits,
        s[s.len() / 2],
        s[0],
        p00r_stark::zk::random_rows_needed(params),
        air.height() / 2,
        load1()
    );
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("tape") => tape(),
        Some("prove") => {
            let n = |i: usize| a.get(i).and_then(|s| s.parse().ok()).expect("LOG_BLOWUP QUERIES POW_BITS RUNS");
            prove(Params { log_blowup: n(2), num_queries: n(3), pow_bits: n(4) }, n(5));
        }
        _ => {
            eprintln!("usage: gasstudy tape | gasstudy prove LOG_BLOWUP QUERIES POW_BITS RUNS");
            std::process::exit(2)
        }
    }
}
