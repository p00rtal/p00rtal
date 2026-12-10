//! p00r-stark: prove the Fibonacci-lanes AIR and write the verifier's calldata (PQ9, local testing).
//!
//!   p00r-stark prove OUT_DIR [--lanes L] [--log-n N] [--log-blowup B] [--queries Q] [--pow P]
//!                            [--a A] [--b B]
//!
//! Writes OUT_DIR/proof.bin (the calldata, `bytes proof`) and OUT_DIR/meta.json (shape, public
//! values, sizes, times, the calldata's layout: `calldata::Layout::json`), after verifying the
//! proof in Rust. Prints meta.json on stdout.
use std::time::Instant;

use p00r_stark::air::{fib_trace, FibLanesAir, FIB_AIR_ID};
use p00r_stark::{calldata, prove, verify, Params, PARAMS};

fn usage() -> ! {
    eprintln!("usage: p00r-stark prove OUT_DIR [--lanes L] [--log-n N] [--log-blowup B] [--queries Q] [--pow P] [--a A] [--b B]");
    std::process::exit(2)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) != Some("prove") || args.len() < 2 {
        usage();
    }
    let out_dir = std::path::PathBuf::from(&args[1]);
    let (mut lanes, mut log_n, mut params, mut a, mut b) = (1usize, 10usize, PARAMS, 0u32, 1u32);
    let mut i = 2;
    while i < args.len() {
        let v: u64 = args.get(i + 1).and_then(|s| s.parse().ok()).unwrap_or_else(|| usage());
        match args[i].as_str() {
            "--lanes" => lanes = v as usize,
            "--log-n" => log_n = v as usize,
            "--log-blowup" => params.log_blowup = v as usize,
            "--queries" => params.num_queries = v as usize,
            "--pow" => params.pow_bits = v as usize,
            "--a" => a = v as u32,
            "--b" => b = v as u32,
            _ => usage(),
        }
        i += 2;
    }
    let p: Params = params;
    let air = FibLanesAir { lanes };
    let (trace, pis) = fib_trace(lanes, log_n, a, b);

    let t0 = Instant::now();
    let proof = prove(p, FIB_AIR_ID, &air, trace, &pis);
    let prove_ms = t0.elapsed().as_secs_f64() * 1e3;
    let t1 = Instant::now();
    verify(p, FIB_AIR_ID, &air, &proof, &pis).unwrap_or_else(|e| {
        eprintln!("p00r-stark: the proof does not verify in Rust: {e}");
        std::process::exit(1)
    });
    let verify_ms = t1.elapsed().as_secs_f64() * 1e3;

    let cd = calldata::to_calldata(&proof, p, FIB_AIR_ID, 2 * lanes, &pis);
    let indices = calldata::challenges_of(&cd, p, FIB_AIR_ID, &pis, 2 * lanes, 2 * lanes, 4).expect("the header reads").indices;
    let layout = calldata::layout(p, 2 * lanes, 2 * lanes, 4, 0, log_n, &indices);
    assert_eq!(layout.len, cd.len());
    let zero = cd.iter().filter(|&&x| x == 0).count();
    let pubs = calldata::public_u32(&pis);
    std::fs::create_dir_all(&out_dir).expect("create OUT_DIR");
    std::fs::write(out_dir.join("proof.bin"), &cd).expect("write proof.bin");
    let meta = format!(
        "{{\"air\":\"fib-lanes\",\"air_id\":{FIB_AIR_ID},\"lanes\":{lanes},\"width\":{},\"log_n\":{log_n},\"log_blowup\":{},\"num_queries\":{},\"pow_bits\":{},\"conjectured_bits\":{},\"public_values\":[{},{},{}],\"calldata_bytes\":{},\"calldata_zero_bytes\":{zero},\"calldata_bytes_without_multiproofs\":{},\"bincode_bytes\":{},\"layout\":{},\"prove_ms\":{prove_ms:.1},\"rust_verify_ms\":{verify_ms:.2}}}",
        2 * lanes,
        p.log_blowup,
        p.num_queries,
        p.pow_bits,
        p.conjectured_bits(),
        pubs[0],
        pubs[1],
        pubs[2],
        cd.len(),
        calldata::len_without_multiproofs(p, 2 * lanes, 2 * lanes, 4, 0, log_n),
        calldata::bincode_len(&proof),
        layout.json(),
    );
    std::fs::write(out_dir.join("meta.json"), format!("{meta}\n")).expect("write meta.json");
    println!("{meta}");
}
