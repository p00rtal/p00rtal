//! Proving benchmark for the transact circuit (local testing). One JSON line per run.
//!
//!     cargo build --locked --release --bin bench
//!     ./target/release/bench --depth 24 --iters 9                  # all threads
//!     RAYON_NUM_THREADS=1 ./target/release/bench --depth 24        # one thread
//!     systemd-run --user --scope -p CPUQuota=50% -p MemoryMax=512M -p MemorySwapMax=0 -- \
//!         env RAYON_NUM_THREADS=1 ./target/release/bench --depth 24  # phone-class profile
//!     ./target/release/bench --hashes                              # Poseidon2 vs Poseidon
//!
//! The Groth16 parameters are an INSECURE seeded dev setup (timing is the same as a real one).

use ark_bn254::Fr;
use ark_relations::r1cs::{ConstraintSystem, ConstraintSystemRef};
use ark_serialize::CanonicalSerialize;
use ark_std::rand::{rngs::StdRng, SeedableRng};
use ark_std::UniformRand;
use p00r_pool_circuit::circuit::{witness, Num};
use p00r_pool_circuit::note::{ExtData, Keys, Note};
use p00r_pool_circuit::tree::LeanImt;
use p00r_pool_circuit::wallet::{build, NewNote, Owned};
use p00r_pool_circuit::{circom_poseidon, circuit, hash, prover};
use std::time::Instant;

fn arg(name: &str) -> Option<String> {
    let a: Vec<String> = std::env::args().collect();
    a.iter()
        .position(|x| x == name)
        .and_then(|i| a.get(i + 1).cloned())
}

fn peak_rss_mib() -> f64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .map(|l| l.to_string())
        })
        .and_then(|l| {
            l.split_whitespace()
                .nth(1)
                .and_then(|v| v.parse::<f64>().ok())
        })
        .map(|kib| kib / 1024.0)
        .unwrap_or(f64::NAN)
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn hashes() {
    let mut rng = StdRng::seed_from_u64(3);
    let s = [Fr::rand(&mut rng), Fr::rand(&mut rng), Fr::rand(&mut rng)];
    let n = 20_000;
    let t = Instant::now();
    let mut x = s;
    for _ in 0..n {
        x = hash::permute(x);
    }
    let p2 = t.elapsed().as_secs_f64() / n as f64;
    let t = Instant::now();
    let mut y = s;
    for _ in 0..n {
        y = circom_poseidon::permute(y);
    }
    let pc = t.elapsed().as_secs_f64() / n as f64;
    let count = |f: &dyn Fn(&ConstraintSystemRef<Fr>, [Num; 3])| {
        let cs = ConstraintSystem::<Fr>::new_ref();
        let a = [
            witness(&cs, Some(s[0])).unwrap(),
            witness(&cs, Some(s[1])).unwrap(),
            witness(&cs, Some(s[2])).unwrap(),
        ];
        f(&cs, a);
        cs.num_constraints()
    };
    let c2 = count(&|cs, a| {
        circuit::permute_gadget(cs, a).unwrap();
    });
    let cc = count(&|cs, a| {
        circom_poseidon::permute_gadget(cs, a).unwrap();
    });
    println!(
        "{{\"kind\":\"hash\",\"poseidon2_us\":{:.2},\"poseidon_circom_us\":{:.2},\"poseidon2_r1cs\":{c2},\"poseidon_circom_r1cs\":{cc},\"check\":\"{}\"}}",
        p2 * 1e6,
        pc * 1e6,
        (x[0] != y[0]) as u8
    );
}

fn main() {
    if std::env::args().any(|a| a == "--hashes") {
        hashes();
        return;
    }
    let depth: usize = arg("--depth")
        .map(|v| v.parse().unwrap())
        .unwrap_or(p00r_pool_circuit::DEPTH);
    let iters: usize = arg("--iters").map(|v| v.parse().unwrap()).unwrap_or(7);
    let threads = rayon_threads();
    let (constraints, witnesses, instances, _) = prover::shape(depth, None);

    let t = Instant::now();
    let (pk, vk) = prover::dev_setup(depth, 1);
    let setup_s = t.elapsed().as_secs_f64();
    let pk_bytes = pk.compressed_size();
    let pk_bytes_u = pk.uncompressed_size();

    // A realistic transfer: two owned notes in a 1,000-leaf tree, a fee.
    let mut rng = StdRng::seed_from_u64(9);
    let alice = Keys::from_sk(Fr::rand(&mut rng));
    let bob = Keys::from_sk(Fr::rand(&mut rng));
    let mut tree = LeanImt::default();
    let mut owned = vec![];
    for i in 0..1_000u64 {
        let note = Note {
            asset: 1,
            value: 1_000 + i as u128,
            pk: alice.pk,
            blinding: Fr::rand(&mut rng),
            rho: Fr::from(i),
        };
        tree.insert(note.cm());
        if i == 123 || i == 777 {
            owned.push(Owned {
                keys: alice,
                note,
                leaf: i as usize,
            });
        }
    }
    let total = owned[0].note.value + owned[1].note.value;
    let ext = ExtData {
        fee: 10,
        deadline: u64::MAX,
        ..Default::default()
    };
    let outs = [
        NewNote {
            pk: bob.pk,
            blinding: Fr::rand(&mut rng),
            asset: 1,
            value: 1_000,
        },
        NewNote {
            pk: alice.pk,
            blinding: Fr::rand(&mut rng),
            asset: 1,
            value: total - 1_000 - 10,
        },
    ];
    let pool = [0x22u8; 20];
    let mut wit = vec![];
    let mut prove_s = vec![];
    let mut verify_s = vec![];
    for _ in 0..iters {
        let t = Instant::now();
        let b = build(
            &mut rng,
            depth,
            &tree,
            [1, 0],
            [Some(owned[0]), Some(owned[1])],
            outs,
            &ext,
            31337,
            &pool,
        );
        wit.push(t.elapsed().as_secs_f64());
        let t = Instant::now();
        let proof = prover::prove(&pk, b.circuit, &mut rng);
        prove_s.push(t.elapsed().as_secs_f64());
        let t = Instant::now();
        assert!(prover::verify(&vk, &b.public, &proof));
        verify_s.push(t.elapsed().as_secs_f64());
    }
    println!(
        "{{\"kind\":\"prove\",\"system\":\"groth16-bn254\",\"hash\":\"poseidon2-t3\",\"depth\":{depth},\"threads\":{threads},\"constraints\":{constraints},\"witness_vars\":{witnesses},\"instances\":{instances},\"setup_s\":{setup_s:.3},\"wallet_build_s\":{:.4},\"prove_s_median\":{:.4},\"prove_s_min\":{:.4},\"prove_s_max\":{:.4},\"verify_ms_median\":{:.2},\"iters\":{iters},\"proof_bytes_evm\":256,\"proof_bytes_compressed\":128,\"pk_bytes_compressed\":{pk_bytes},\"pk_bytes_uncompressed\":{pk_bytes_u},\"peak_rss_mib\":{:.1},\"setup\":\"{}\"}}",
        median(wit),
        median(prove_s.clone()),
        prove_s.iter().cloned().fold(f64::INFINITY, f64::min),
        prove_s.iter().cloned().fold(0.0, f64::max),
        median(verify_s) * 1e3,
        peak_rss_mib(),
        prover::DEV_SETUP_LABEL
    );
}

fn rayon_threads() -> usize {
    std::env::var("RAYON_NUM_THREADS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
        })
}
