//! Benchmark for the p00r-payment circuit: keygen, prove, verify, proof size, circuit cost,
//! plus a real-proof tamper check on every public input (MockProver checks constraints only;
//! this checks the proof itself).
//!
//! Usage: bench [iterations]   (default 5)

use std::time::Instant;

use halo2_proofs::dev::CircuitCost;
use p00r_payment_circuit::{
    example_witness, prove, verify, Keys, PaymentCircuit, K, MAX_FILLS, NUM_PUBLIC,
};
use pasta_curves::{pallas, vesta};
use rand::{rngs::SysRng, RngExt, SeedableRng};

fn main() {
    let iters: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(5);
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    println!(
        "p00r-payment bench: K={K} (2^{K} rows), iterations={iters}, cpus={threads}, multicore={}",
        cfg!(feature = "multicore")
    );
    let cost = CircuitCost::<vesta::Point, PaymentCircuit>::measure(K, &PaymentCircuit::default());
    println!("cost: {cost:?}");

    let mut rng = rand::rngs::StdRng::try_from_rng(&mut SysRng).expect("os rng");

    let t = Instant::now();
    let keys = Keys::build();
    let keygen = t.elapsed();
    println!("keygen (params+vk+pk): {:.2?}", keygen);

    let mut prove_ms = Vec::new();
    let mut verify_ms = Vec::new();
    let mut size = 0;
    for i in 0..iters {
        let fill_binding: [u8; 32] = rng.random();
        let leaf = (i % MAX_FILLS) as u32;
        let w = example_witness(&mut rng, 1_000_000 + i as u64, leaf, fill_binding);

        let t = Instant::now();
        let proof = prove(&keys, w.circuit, &w.instance, &mut rng).expect("prove");
        prove_ms.push(t.elapsed().as_secs_f64() * 1e3);
        size = proof.len();

        let t = Instant::now();
        verify(&keys.params, keys.vk(), &proof, &w.instance).expect("honest proof must verify");
        verify_ms.push(t.elapsed().as_secs_f64() * 1e3);

        // Tampering any public input must invalidate the proof.
        for idx in 0..NUM_PUBLIC {
            let mut bad = w.instance;
            bad[idx] += pallas::Base::from(1u64);
            assert!(
                verify(&keys.params, keys.vk(), &proof, &bad).is_err(),
                "tampered public input {idx} verified!"
            );
        }
    }

    let stats = |v: &[f64]| {
        let mut s = v.to_vec();
        s.sort_by(|a, b| a.partial_cmp(b).unwrap());
        (s[0], s[s.len() / 2], s[s.len() - 1])
    };
    let (pmin, pmed, pmax) = stats(&prove_ms);
    let (vmin, vmed, vmax) = stats(&verify_ms);
    println!("prove  ms: min {pmin:.0}  median {pmed:.0}  max {pmax:.0}");
    println!("verify ms: min {vmin:.1}  median {vmed:.1}  max {vmax:.1}");
    println!("proof size: {size} bytes");
    println!("tamper checks: all {NUM_PUBLIC} public inputs rejected on every proof");
}
