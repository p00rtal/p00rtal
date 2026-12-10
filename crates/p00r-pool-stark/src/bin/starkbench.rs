//! PQ13 bench (local testing). One JSON object per line on stdout.
//!
//!   starkbench prove KIND OUT N          prove KIND (transact | deposit) N times; the last proof to OUT
//!   starkbench verify KIND FILE N        verify the proof in FILE N times (a fresh process: peak RSS is the verifier's)
//!   starkbench hash N                    native Poseidon2 (width 24) hashes, median of N batches of 1,000
//!   starkbench keccak-path PERMS N       the comparison: Plonky3's Keccak-f AIR with PERMS permutations
//!                                        (a keccak Merkle path inside the AIR), same configuration
//!   starkbench tree LEAVES               on-chain tree hashes per insert (LeanIMT frontier), for the gas model
//!   starkbench sol DIR                   write the Solidity hash library and its gas test (a forge project) to DIR
//!
//! Times are wall clock, single thread (no rayon), medians.
use p00r_pool_stark::air::{Kind, PoolAir};
use p00r_pool_stark::{config, demo, note, poseidon2, prover};
use std::time::Instant;

fn peak_rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("VmHWM:")).and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok())))
        .unwrap_or(0)
}

fn cpu_ms() -> f64 {
    // utime + stime of this process, in clock ticks (100 Hz on Linux).
    let s = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let f: Vec<&str> = s.rsplit(')').next().unwrap_or("").split_whitespace().collect();
    let t = |i: usize| f.get(i).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
    (t(11) + t(12)) * 10.0
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn load1() -> String {
    std::fs::read_to_string("/proc/loadavg").unwrap_or_default().split_whitespace().next().unwrap_or("0").to_string()
}

fn arg<T: std::str::FromStr>(a: &[String], i: usize, what: &str) -> T {
    a.get(i).and_then(|s| s.parse().ok()).unwrap_or_else(|| {
        eprintln!("starkbench: {what} (argument {i}) missing or bad");
        std::process::exit(2)
    })
}

fn common() -> String {
    format!(
        "\"fri_hash\":\"{}\",\"log_blowup\":{},\"queries\":{},\"pow_bits\":{},\"conjectured_bits\":{},\"load1\":{}",
        config::fri_hash_name(),
        config::LOG_BLOWUP,
        config::NUM_QUERIES,
        config::POW_BITS,
        config::conjectured_bits(),
        load1()
    )
}

fn prove_once(kind: &str, seed: u64) -> (Vec<u8>, usize, usize) {
    match kind {
        "transact" => {
            let (w, p) = demo::transfer(40, seed);
            let air = PoolAir::new(Kind::Transact, p00r_pool_stark::DEPTH);
            (prover::prove_transact(p00r_pool_stark::DEPTH, &w, &p), air.c.width, air.height())
        }
        "deposit" => {
            let (w, p) = demo::deposit(seed);
            let air = PoolAir::new(Kind::Deposit, 0);
            (prover::prove_deposit(&w, &p), air.c.width, air.height())
        }
        _ => {
            eprintln!("starkbench: KIND is transact or deposit");
            std::process::exit(2)
        }
    }
}

fn verify_once(kind: &str, bytes: &[u8]) -> Result<(), prover::VerifyError> {
    match kind {
        "transact" => prover::verify_transact(p00r_pool_stark::DEPTH, &demo::transfer(40, 0).1, bytes),
        _ => prover::verify_deposit(&demo::deposit(0).1, bytes),
    }
}

mod keccak_cmp {
    use super::*;
    use p3_keccak_air::{generate_trace_rows, KeccakAir};
    use p3_matrix::Matrix;
    use rand::{Rng, SeedableRng};

    /// ASCII "kcm1": the comparison AIR's header id.
    const KECCAK_CMP_ID: u32 = 0x6b63_6d31;

    pub fn run(perms: usize, n: usize) -> String {
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        let inputs: Vec<[u64; 25]> = (0..perms).map(|_| rng.gen()).collect();
        let mut times = vec![];
        let mut bytes = vec![];
        let mut width = 0;
        let mut log_h = 0;
        for _ in 0..n.max(1) {
            let t = Instant::now();
            let trace = generate_trace_rows::<config::Val>(inputs.clone());
            width = trace.width();
            log_h = trace.height().trailing_zeros() as usize;
            let proof = p00r_stark::prove(config::PARAMS, KECCAK_CMP_ID, &KeccakAir {}, trace, &[]);
            bytes = bincode::serialize(&proof).unwrap();
            times.push(t.elapsed().as_secs_f64() * 1e3);
        }
        let proof: p3_uni_stark::Proof<config::Config> = bincode::deserialize(&bytes).unwrap();
        let mut vt = vec![];
        for _ in 0..n.max(1) {
            let t = Instant::now();
            p00r_stark::verify(config::PARAMS, KECCAK_CMP_ID, &KeccakAir {}, &proof, &[]).expect("keccak proof verifies");
            vt.push(t.elapsed().as_secs_f64() * 1e3);
        }
        format!(
            "{{\"mode\":\"keccak-path\",\"keccak_perms\":{perms},\"log_height\":{log_h},\"width\":{width},\"prove_ms_median\":{:.1},\"verify_ms_median\":{:.2},\"proof_bytes\":{},\"n\":{n},\"peak_rss_kib\":{},{}}}",
            median(times),
            median(vt),
            bytes.len(),
            peak_rss_kib(),
            common()
        )
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(|s| s.as_str()) {
        Some("prove") => {
            let kind: String = arg(&a, 2, "KIND");
            let out: String = arg(&a, 3, "OUT");
            let n: usize = arg(&a, 4, "N");
            let mut times = vec![];
            let mut cpu = vec![];
            // Each repetition proves another transcript (seed i), so the grinding's luck averages
            // out; the proof of seed 0 goes to OUT.
            let mut first = (vec![], 0, 0);
            for i in 0..n.max(1) {
                let (t, c) = (Instant::now(), cpu_ms());
                let p = prove_once(&kind, i as u64);
                if i == 0 {
                    first = p;
                }
                times.push(t.elapsed().as_secs_f64() * 1e3);
                cpu.push(cpu_ms() - c);
            }
            let last = first;
            std::fs::write(&out, &last.0).expect("write the proof");
            println!(
                "{{\"mode\":\"prove\",\"kind\":\"{kind}\",\"width\":{},\"height\":{},\"prove_ms_median\":{:.2},\"prove_ms_min\":{:.2},\"cpu_ms_median\":{:.1},\"proof_bytes\":{},\"n\":{n},\"peak_rss_kib\":{},{}}}",
                last.1,
                last.2,
                median(times.clone()),
                times.iter().cloned().fold(f64::INFINITY, f64::min),
                median(cpu),
                last.0.len(),
                peak_rss_kib(),
                common()
            );
        }
        Some("verify") => {
            let kind: String = arg(&a, 2, "KIND");
            let file: String = arg(&a, 3, "FILE");
            let n: usize = arg(&a, 4, "N");
            let bytes = std::fs::read(&file).expect("read the proof");
            let mut times = vec![];
            for _ in 0..n.max(1) {
                let t = Instant::now();
                verify_once(&kind, &bytes).expect("the proof verifies");
                times.push(t.elapsed().as_secs_f64() * 1e3);
            }
            println!(
                "{{\"mode\":\"verify\",\"kind\":\"{kind}\",\"verify_ms_median\":{:.3},\"proof_bytes\":{},\"n\":{n},\"peak_rss_kib\":{},{}}}",
                median(times),
                bytes.len(),
                peak_rss_kib(),
                common()
            );
        }
        Some("hash") => {
            let n: usize = arg(&a, 2, "N");
            let mut x = note::digest_from_u64(1);
            let y = note::digest_from_u64(2);
            let mut v = vec![];
            for _ in 0..n.max(1) {
                let t = Instant::now();
                for _ in 0..1000 {
                    x = poseidon2::h(&x, &y, poseidon2::TAG_NODE);
                }
                v.push(t.elapsed().as_secs_f64() * 1e6 / 1000.0);
            }
            std::hint::black_box(x);
            println!("{{\"mode\":\"hash\",\"poseidon2_w24_us\":{:.3},\"n\":{n},\"load1\":{}}}", median(v), load1());
        }
        Some("keccak-path") => {
            let perms: usize = arg(&a, 2, "PERMS");
            let n: usize = arg(&a, 3, "N");
            println!("{}", keccak_cmp::run(perms, n));
        }
        Some("tree") => {
            // Hashes the contract pays: per deposit (1 leaf + root), per transact (2 leaves + root,
            // the pair hashed together when the first index is even), averaged over a pool growing
            // to LEAVES leaves with deposits and transacts alternating 1:1.
            let leaves: u64 = arg(&a, 2, "LEAVES");
            let mut size = 0u64;
            let (mut dep_h, mut dep_n, mut tx_h, mut tx_n) = (0u64, 0u64, 0u64, 0u64);
            let fold = |n: u64| -> u64 { (n.count_ones() as u64).saturating_sub(1) };
            let insert = |i: u64| -> u64 { i.trailing_ones() as u64 };
            let mut dep = true;
            while size + 2 <= leaves {
                if dep {
                    dep_h += insert(size) + fold(size + 1);
                    size += 1;
                    dep_n += 1;
                } else {
                    let ins = if size % 2 == 0 { 1 + (size >> 1).trailing_ones() as u64 } else { insert(size) + insert(size + 1) };
                    tx_h += ins + fold(size + 2);
                    size += 2;
                    tx_n += 1;
                }
                dep = !dep;
            }
            println!(
                "{{\"mode\":\"tree\",\"leaves\":{leaves},\"hashes_per_deposit\":{:.2},\"hashes_per_transact\":{:.2},\"worst_root_fold\":{}}}",
                dep_h as f64 / dep_n as f64,
                tx_h as f64 / tx_n as f64,
                64 - leaves.leading_zeros() - 1
            );
        }
        Some("sol") => {
            let dir: String = arg(&a, 2, "DIR");
            let d = std::path::Path::new(&dir);
            std::fs::create_dir_all(d.join("src")).unwrap();
            std::fs::create_dir_all(d.join("test")).unwrap();
            std::fs::write(d.join("foundry.toml"), p00r_pool_stark::solidity::FOUNDRY_TOML).unwrap();
            std::fs::write(d.join("src/Poseidon2BB24.sol"), p00r_pool_stark::solidity::library()).unwrap();
            std::fs::write(d.join("test/Poseidon2BB24.t.sol"), p00r_pool_stark::solidity::test_contract()).unwrap();
            println!("{{\"mode\":\"sol\",\"dir\":\"{dir}\"}}");
        }
        _ => {
            eprintln!("usage: prove KIND OUT N | verify KIND FILE N | hash N | keccak-path PERMS N | tree LEAVES | sol DIR");
            std::process::exit(2)
        }
    }
}
