//! P2 review benchmark (2026-12-07, local testing): prove time, proof size and the two-part split
//! sizes of a transfer, per run, for an internal record §6.
//!
//!   cargo run --release --offline -j2 --features params-p2 --example p2bench -- LOG_BLOWUP QUERIES POW_BITS RUNS
//!
//! Each run proves a fresh transfer (another deadline, so another transcript) with fresh
//! zero-knowledge randomness; the first proof is checked by the Rust verifier at those
//! parameters. The split is `split_calldata_zk`, the relayer's cut, at these parameters.
//! Measurement only: no deployed verifier reads proofs at parameters other than the build's.
//! One JSON object per run on stdout, then a summary line. Peak memory: run it under
//! `/usr/bin/time -v`.
use p00r_pool_stark::air::{Kind, PoolAir};
use p00r_pool_stark::{demo, prover};
use p00r_stark::Params;
use std::time::Instant;

fn pct(sorted: &[f64], f: f64) -> f64 {
    sorted[((sorted.len() as f64 - 1.0) * f).round() as usize]
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let n = |i: usize| -> usize { a.get(i).and_then(|s| s.parse().ok()).expect("LOG_BLOWUP QUERIES POW_BITS RUNS") };
    let params = Params { log_blowup: n(1), num_queries: n(2), pow_bits: n(3) };
    let runs = n(4);
    let air = PoolAir::new(Kind::Transact, p00r_pool_stark::DEPTH);
    let id = prover::air_id(Kind::Transact);
    let (w_cols, nr, qw) = (air.c.width, prover::next_width(&air), prover::quotient_width(&air));
    let mut times = vec![];
    let mut sizes = vec![];
    let mut p1s = vec![];
    let mut p2s = vec![];
    for r in 0..runs {
        let (w, p) = demo::transfer(40, 1000 + r as u64);
        let public = p.to_vec();
        let trace = prover::transact_trace(&air, &w, &p);
        let mut rng = rand::rngs::OsRng;
        let t0 = Instant::now();
        let proof = p00r_stark::zk::prove_zk(params, id, &air, trace, &public, &mut rng);
        let ms = t0.elapsed().as_secs_f64() * 1e3;
        if r == 0 {
            p00r_stark::zk::verify_zk(params, id, &air, &proof, &public).expect("verifies");
        }
        let cd = p00r_stark::calldata::to_calldata_zk(&proof, params, id, w_cols, &public);
        let sp = p00r_stark::calldata::split_calldata_zk(&cd, params, id, &public, w_cols, nr, qw).expect("split");
        println!(
            "{{\"run\":{r},\"prove_ms\":{ms:.1},\"proof_bytes\":{},\"part1_bytes\":{},\"part2_bytes\":{},\"unique_queries\":{}}}",
            cd.len(),
            sp.part1.len(),
            sp.part2.len(),
            sp.unique
        );
        times.push(ms);
        sizes.push(cd.len() as f64);
        p1s.push(sp.part1.len() as f64);
        p2s.push(sp.part2.len() as f64);
    }
    for v in [&mut times, &mut sizes, &mut p1s, &mut p2s] {
        v.sort_by(|x, y| x.partial_cmp(y).unwrap());
    }
    let mean = |v: &[f64]| v.iter().sum::<f64>() / v.len() as f64;
    println!(
        "{{\"summary\":true,\"log_blowup\":{},\"queries\":{},\"pow_bits\":{},\"rows\":{},\"zk_rows_needed\":{},\"zk_rows_have\":{},\"runs\":{runs},\
\"prove_ms_median\":{:.1},\"prove_ms_p95\":{:.1},\"prove_ms_max\":{:.1},\"prove_ms_min\":{:.1},\
\"proof_bytes_mean\":{:.0},\"proof_bytes_min\":{},\"proof_bytes_p99\":{},\"proof_bytes_max\":{},\
\"part1_bytes_mean\":{:.0},\"part1_bytes_max\":{},\"part2_bytes_mean\":{:.0},\"part2_bytes_max\":{}}}",
        params.log_blowup,
        params.num_queries,
        params.pow_bits,
        air.height(),
        p00r_stark::zk::random_rows_needed(params),
        air.blinding_rows(),
        pct(&times, 0.5),
        pct(&times, 0.95),
        times[times.len() - 1],
        times[0],
        mean(&sizes),
        sizes[0],
        pct(&sizes, 0.99),
        sizes[sizes.len() - 1],
        mean(&p1s),
        p1s[p1s.len() - 1],
        mean(&p2s),
        p2s[p2s.len() - 1]
    );
}
