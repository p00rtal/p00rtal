//! Local-testing benchmark: Halo2-KZG (BN254, SHPLONK) join-split with an EVM verifier.
//! INSECURE DEV SETUP, local testing only (fixed-seed SRS).
//!
//! One JSON line per (depth, k) on stdout; progress on stderr.
//!
//!   bench [--depth 24[,16,...]] [--k 16[,17,...]] [--lookup-bits N] [--reps 5]
//!         [--no-evm] [--solc PATH] [--solc-optimize RUNS] [--out DIR] [--seed N]
//!         [--srs-dir DIR | --no-srs-cache]   (default SRS cache: target/h2kzg-srs)
//!
//! Threads: RAYON_NUM_THREADS (halo2 uses the global rayon pool).
//! solc: no optimizer by default, as snark-verifier's own `compile_solidity`; with
//! `--solc-optimize` solc 0.8.33 fails on this verifier with "stack too deep".

use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Instant,
};

use halo2_base::{
    gates::circuit::builder::BaseCircuitBuilder,
    halo2_proofs::{halo2curves::bn256::Fr, SerdeFormat},
};
use p00r_pool_h2kzg::*;
use snark_verifier_sdk::{
    evm::{encode_calldata, gen_evm_verifier_sol_code},
    snark_verifier::loader::evm::deploy_and_call,
    SHPLONK,
};

struct Args {
    depths: Vec<usize>,
    ks: Vec<usize>,
    lookup_bits: Option<usize>,
    reps: usize,
    evm: bool,
    solc: PathBuf,
    solc_optimize: Option<u32>,
    out: PathBuf,
    srs_dir: Option<PathBuf>,
    seed: u64,
}

fn parse_list(s: &str) -> Vec<usize> {
    s.split(',')
        .map(|x| x.trim().parse().expect("bad number"))
        .collect()
}

fn parse_args() -> Args {
    let home = std::env::var("HOME").unwrap_or_default();
    let mut a = Args {
        depths: vec![24],
        ks: vec![16],
        lookup_bits: None,
        reps: 5,
        evm: true,
        solc: std::env::var("SOLC")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                PathBuf::from(format!("{home}/.local/share/svm/0.8.33/solc-0.8.33"))
            }),
        solc_optimize: None,
        out: PathBuf::from("target/h2kzg-out"),
        srs_dir: Some(PathBuf::from("target/h2kzg-srs")),
        seed: 1,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut val = || it.next().unwrap_or_else(|| panic!("{flag} needs a value"));
        match flag.as_str() {
            "--depth" => a.depths = parse_list(&val()),
            "--k" => a.ks = parse_list(&val()),
            "--lookup-bits" => a.lookup_bits = Some(val().parse().unwrap()),
            "--reps" => a.reps = val().parse().unwrap(),
            "--no-evm" => a.evm = false,
            "--solc" => a.solc = PathBuf::from(val()),
            "--solc-optimize" => a.solc_optimize = Some(val().parse().unwrap()),
            "--out" => a.out = PathBuf::from(val()),
            "--seed" => a.seed = val().parse().unwrap(),
            "--srs-dir" => a.srs_dir = Some(PathBuf::from(val())),
            "--no-srs-cache" => a.srs_dir = None,
            "-h" | "--help" => {
                eprintln!("see the header of src/bin/bench.rs");
                std::process::exit(0);
            }
            other => panic!("unknown flag {other}"),
        }
    }
    a
}

fn median(v: &[f64]) -> f64 {
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = s.len();
    if n % 2 == 1 {
        s[n / 2]
    } else {
        (s[n / 2 - 1] + s[n / 2]) / 2.0
    }
}

/// Peak resident set (VmHWM) of this process, MiB.
fn peak_rss_mib() -> f64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    s.lines()
        .find(|l| l.starts_with("VmHWM:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|kb| kb.parse::<f64>().ok())
        .map(|kb| kb / 1024.0)
        .unwrap_or(f64::NAN)
}

/// Resets VmHWM to the current RSS (Linux >= 4.0), so later peaks measure one phase.
fn reset_peak_rss() -> bool {
    std::fs::write("/proc/self/clear_refs", "5").is_ok()
}

struct Counter(usize);
impl Write for Counter {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0 += b.len();
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct Solc {
    version: String,
    initcode: Vec<u8>,
    runtime: Vec<u8>,
}

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn compile(solc: &Path, code: &str, optimize: Option<u32>) -> Solc {
    let version = Command::new(solc)
        .arg("--version")
        .output()
        .expect("run solc --version");
    let version = String::from_utf8_lossy(&version.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("Version: ").map(str::to_string))
        .unwrap_or_default();
    let mut cmd = Command::new(solc);
    cmd.arg("--bin").arg("--bin-runtime");
    if let Some(runs) = optimize {
        cmd.arg("--optimize")
            .arg("--optimize-runs")
            .arg(runs.to_string());
    }
    let mut child = cmd
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn solc");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(code.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "solc failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let mut lines = text.lines();
    let (mut initcode, mut runtime) = (None, None);
    while let Some(l) = lines.next() {
        if l.starts_with("Binary of the runtime part") {
            runtime = lines.next().map(|h| hex_decode(h.trim()));
        } else if l.starts_with("Binary:") {
            initcode = lines.next().map(|h| hex_decode(h.trim()));
        }
    }
    Solc {
        version,
        initcode: initcode.expect("no --bin output"),
        runtime: runtime.expect("no --bin-runtime output"),
    }
}

fn main() {
    let args = parse_args();
    std::fs::create_dir_all(&args.out).ok();
    let threads = rayon::current_num_threads();
    eprintln!("{INSECURE_LABEL}: fixed-seed KZG SRS; numbers are for local testing only.");
    for &depth in &args.depths {
        for &k in &args.ks {
            run(&args, depth, k, threads);
        }
    }
}

fn run(args: &Args, depth: usize, k: usize, threads: usize) {
    let lookup_bits = args.lookup_bits.unwrap_or(k - 1);
    let w = sample_witness(depth, args.seed);
    eprintln!("[D={depth} k={k} lb={lookup_bits} threads={threads}] srs ...");
    let t = Instant::now();
    let (params, srs_cached) = dev_srs_cached(k as u32, args.srs_dir.as_deref());
    let srs_s = t.elapsed().as_secs_f64();

    eprintln!("  keygen ...");
    let keys = keygen(&params, k, lookup_bits, &w);
    let keygen_s = keys.keygen_vk_s + keys.keygen_pk_s;
    let mut c = Counter(0);
    keys.pk.write(&mut c, SerdeFormat::RawBytes).unwrap();
    let pk_bytes = c.0;
    let mut c = Counter(0);
    keys.pk
        .get_vk()
        .write(&mut c, SerdeFormat::RawBytes)
        .unwrap();
    let vk_bytes = c.0;
    let rss_after_keygen = peak_rss_mib();

    // Prove phase: peak RSS measured from here (pk + params already resident, as on a client).
    let reset_ok = reset_peak_rss();
    let mut witness_s = vec![];
    let mut create_s = vec![];
    let mut total_s = vec![];
    let mut last = None;
    for r in 0..args.reps.max(1) {
        let t0 = Instant::now();
        let (circuit, instances) = prover_circuit(&keys, &w);
        let tw = t0.elapsed().as_secs_f64();
        let t1 = Instant::now();
        let proof = prove(&params, &keys.pk, circuit, &instances, random_rng());
        let tp = t1.elapsed().as_secs_f64();
        witness_s.push(tw);
        create_s.push(tp);
        total_s.push(tw + tp);
        eprintln!("  prove {r}: witness {tw:.3}s create_proof {tp:.3}s");
        last = Some((instances, proof));
    }
    let prove_peak = peak_rss_mib();
    let (instances, proof) = last.unwrap();
    assert_eq!(instances, expected_instances(&w), "instances mismatch");

    let mut verify_s = vec![];
    for _ in 0..args.reps.max(5) {
        let t = Instant::now();
        let ok = verify(&params, keys.pk.get_vk(), &instances, &proof);
        verify_s.push(t.elapsed().as_secs_f64());
        assert!(ok, "native verification failed");
    }
    let mut bad = instances.clone();
    bad[0] += Fr::from(1);
    assert!(
        !verify(&params, keys.pk.get_vk(), &bad, &proof),
        "tampered instance accepted"
    );

    let calldata = encode_calldata(&[instances.clone()], &proof);
    let zeros = calldata.iter().filter(|b| **b == 0).count();
    let nonzeros = calldata.len() - zeros;
    let calldata_gas = 4 * zeros + 16 * nonzeros;
    let floor_gas = 21_000 + 10 * (zeros + 4 * nonzeros); // EIP-7623 floor (Prague)

    let mut evm = String::from("\"evm\":null");
    if args.evm {
        eprintln!("  evm verifier ...");
        let t = Instant::now();
        let sol = gen_evm_verifier_sol_code::<BaseCircuitBuilder<Fr>, SHPLONK>(
            &params,
            keys.pk.get_vk(),
            vec![NUM_INSTANCES],
        );
        let gen_s = t.elapsed().as_secs_f64();
        // snark-verifier pins `pragma solidity 0.8.19;`; the body is inline assembly, so we relax
        // the pragma to compile with the locally installed solc (0.8.33 by default).
        let sol = sol.replacen("pragma solidity 0.8.19;", "pragma solidity ^0.8.19;", 1);
        let tag = format!("d{depth}_k{k}_lb{lookup_bits}");
        let sol_path = args.out.join(format!("verifier_{tag}.sol"));
        std::fs::write(&sol_path, &sol).unwrap();
        let s = compile(&args.solc, &sol, args.solc_optimize);
        std::fs::write(
            args.out.join(format!("initcode_{tag}.hex")),
            hex_encode(&s.initcode),
        )
        .unwrap();
        std::fs::write(
            args.out.join(format!("runtime_{tag}.hex")),
            hex_encode(&s.runtime),
        )
        .unwrap();
        std::fs::write(
            args.out.join(format!("calldata_{tag}.hex")),
            hex_encode(&calldata),
        )
        .unwrap();
        let mut bad_cd = calldata.clone();
        bad_cd[31] ^= 1; // flip a bit of the root instance
        std::fs::write(
            args.out.join(format!("calldata_bad_{tag}.hex")),
            hex_encode(&bad_cd),
        )
        .unwrap();
        let fits = s.runtime.len() <= 24_576;
        let (gas, gas_err) = match deploy_and_call(s.initcode.clone(), calldata.clone()) {
            Ok(g) => (Some(g), None),
            Err(e) => (None, Some(e)),
        };
        let bad_rejected = deploy_and_call(s.initcode.clone(), bad_cd).is_err();
        if let Some(e) = &gas_err {
            eprintln!("  revm: {e}");
        }
        let gas_s = gas.map(|g| g.to_string()).unwrap_or("null".into());
        let exec_s = gas
            .map(|g| (g as i64 - 21_000 - calldata_gas as i64).to_string())
            .unwrap_or("null".into());
        evm = format!(
            "\"evm\":{{\"sol_gen_s\":{gen_s:.3},\"solc\":\"{}\",\"solc_optimize_runs\":{},\"initcode_bytes\":{},\"runtime_bytes\":{},\"eip170_limit\":24576,\"eip170_fits\":{fits},\"executor\":\"revm 27.1 (SpecId::PRAGUE default, EIP-170 enforced)\",\"verify_gas_total\":{gas_s},\"verify_gas_intrinsic\":21000,\"verify_gas_calldata\":{calldata_gas},\"verify_gas_execution\":{exec_s},\"eip7623_floor_total\":{floor_gas},\"tampered_rejected\":{bad_rejected},\"error\":{},\"artifacts\":\"{}\"}}",
            s.version,
            args.solc_optimize.map(|r| r.to_string()).unwrap_or("null".into()),
            s.initcode.len(),
            s.runtime.len(),
            gas_err.map(|e| format!("\"{}\"", e.replace('"', "'"))).unwrap_or("null".into()),
            args.out.join(format!("*_{tag}.*")).display(),
        );
    }

    let cfg = &keys.config;
    let usable_rows = (1usize << k) - MINIMUM_ROWS - 1;
    let num_advice = cfg.num_advice_per_phase[0];
    println!(
        "{{\"system\":\"halo2-kzg-shplonk-bn254 (halo2-axiom 0.5.3, halo2-base 0.5.6, snark-verifier 0.2.8)\",\"setup\":\"{INSECURE_LABEL}\",\"statement\":\"full join-split (2-in/2-out, LeanIMT, 2 public slots)\",\"hash\":\"Poseidon T=3 R_F=8 R_P=57 (halo2-base)\",\
\"depth\":{depth},\"k\":{k},\"lookup_bits\":{lookup_bits},\"threads\":{threads},\"asm\":{},\
\"permutations\":{},\"range_checks\":{},\"decomp_range_checks\":{},\"path_selects\":{},\"public_instances\":{},\
\"advice_cols\":{num_advice},\"lookup_advice_cols\":{},\"fixed_cols\":{},\"instance_cols\":1,\
\"advice_cells\":{},\"lookup_cells\":{},\"fixed_constants\":{},\"usable_rows\":{usable_rows},\"rows_used\":{},\"advice_utilization\":{:.4},\
\"srs_s\":{srs_s:.3},\"srs_from_cache\":{srs_cached},\"keygen_s\":{keygen_s:.3},\"keygen_vk_s\":{:.3},\"keygen_pk_s\":{:.3},\"pk_bytes\":{pk_bytes},\"vk_bytes\":{vk_bytes},\
\"reps\":{},\"witness_s_median\":{:.4},\"create_proof_s_median\":{:.4},\"prove_s_median\":{:.4},\"prove_s_all\":[{}],\
\"verify_s_median\":{:.5},\"proof_bytes\":{},\"calldata_bytes\":{},\
\"peak_rss_mib_after_keygen\":{rss_after_keygen:.1},\"prove_phase_peak_rss_mib\":{},\"peak_rss_mib_total\":{:.1},{evm}}}",
        cfg!(feature = "asm"),
        keys.counts.permutations,
        keys.counts.range_checks,
        keys.counts.decomp_range_checks,
        keys.counts.path_selects,
        instances.len(),
        cfg.num_lookup_advice_per_phase[0],
        cfg.num_fixed,
        keys.total_advice_cells,
        keys.total_lookup_cells,
        keys.total_fixed,
        if num_advice == 1 { keys.total_advice_cells } else { usable_rows },
        keys.total_advice_cells as f64 / (num_advice * usable_rows) as f64,
        keys.keygen_vk_s,
        keys.keygen_pk_s,
        total_s.len(),
        median(&witness_s),
        median(&create_s),
        median(&total_s),
        total_s.iter().map(|x| format!("{x:.4}")).collect::<Vec<_>>().join(","),
        median(&verify_s),
        proof.len(),
        calldata.len(),
        if reset_ok { format!("{prove_peak:.1}") } else { "null".into() },
        peak_rss_mib(),
    );
    std::io::stdout().flush().ok();
}
