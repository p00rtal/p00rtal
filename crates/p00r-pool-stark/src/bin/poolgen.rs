//! poolgen (PQ13, local testing): the generated contracts and the proofs the pool contract's tests
//! and dry run use.
//!
//!   poolgen sol CONTRACTS_DIR
//!       writes src/private/v2/Poseidon2BB24Hasher.sol and src/stark/PoolStarkVerifier.sol
//!   poolgen fixtures OUT_DIR CHAIN_ID POOL RECIPIENT [EXECUTOR]
//!       proves the scenario (src/scenario.rs) for that chain and pool address; writes
//!       OUT_DIR/scenario.json (flat keys, packed digests as 0x words; `NAME_layout` is the
//!       calldata's layout, `p00r_stark::calldata::Layout::json`) and the proofs' calldata,
//!       OUT_DIR/{transfer,withdraw,unbalanced}.bin; with EXECUTOR, `ExtData.executor` is it
//!       and each proof is also cut in two for the P2 split pool (NAME.p1, NAME.p2,
//!       `p00r_stark::calldata::split_calldata_zk`)
//!
//! Built with `--features params-p2` (configuration P2, ROADMAP-post-quantum-v0.3 §4):
//!
//!   poolgen sol CONTRACTS_DIR
//!       writes src/stark/PoolStarkVerifierP2.sol only (the default build writes the others)
//!   poolgen ext5-vectors FILE
//!       known answers for `BabyBear5.sol` from Plonky3's `BinomialExtensionField<BabyBear, 5>`:
//!       per vector 12 big-endian words (a, b, s, k, e, a + b, a - b, a b, a s, 1/a, a^(2^k),
//!       a x^e), extension elements packed as `BabyBear5` packs them (`c0 << 128 | ... | c4`)
use p00r_pool_stark::poseidon2::Digest;
use p00r_pool_stark::scenario::{Action, Scenario};
use p00r_pool_stark::solidity::pack;
#[cfg_attr(feature = "params-p2", allow(unused_imports))]
use p00r_pool_stark::{evalgen, solidity};
use std::fmt::Write;
use std::path::Path;

fn usage() -> ! {
    eprintln!("usage: poolgen sol CONTRACTS_DIR | poolgen fixtures OUT_DIR CHAIN_ID POOL RECIPIENT [EXECUTOR]");
    std::process::exit(2)
}

fn addr(s: &str) -> [u8; 20] {
    let h = s.strip_prefix("0x").unwrap_or(s);
    if h.len() != 40 {
        usage();
    }
    core::array::from_fn(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap_or_else(|_| usage()))
}

fn hexaddr(a: &[u8; 20]) -> String {
    let mut s = String::from("0x");
    for b in a {
        write!(s, "{b:02x}").unwrap();
    }
    s
}

fn d(x: &Digest) -> String {
    format!("\"{}\"", pack(x))
}

fn action_json(j: &mut String, name: &str, a: &Action) {
    let p = &a.public;
    let e = &a.ext;
    write!(
        j,
        "\"{name}_root\":{},\"{name}_rootSeq\":{},\"{name}_nf0\":{},\"{name}_nf1\":{},\"{name}_cm0\":{},\"{name}_cm1\":{},\
         \"{name}_slot0\":{},\"{name}_slot1\":{},\"{name}_withdraw0\":{},\"{name}_withdraw1\":{},\"{name}_fee\":{},\"{name}_feeSlot\":{},\
         \"{name}_deadline\":{},\"{name}_recipient\":\"{}\",\"{name}_proofBytes\":{},\"{name}_layout\":{},",
        d(&p.root),
        a.root_seq,
        d(&p.nf[0]),
        d(&p.nf[1]),
        d(&p.cm[0]),
        d(&p.cm[1]),
        // The calldata's `slotAssets`: the public assets (0 for a slot with no outflow; the pool
        // refuses a named asset there, audit v0.12 R-B-I1), not the witness's private ones.
        p.pa[0],
        p.pa[1],
        e.withdraw[0],
        e.withdraw[1],
        e.fee,
        e.fee_slot,
        e.deadline,
        hexaddr(&e.recipient),
        a.calldata.len(),
        a.layout.json(),
    )
    .unwrap();
}

/// Known answers for `BabyBear5.sol` (see the module doc): special values first, then random ones.
#[cfg(feature = "params-p2")]
fn ext5_vectors(path: &Path, n_random: usize) {
    use p00r_pool_stark::config::{Challenge, Val};
    use p3_field::{AbstractExtensionField, AbstractField, Field, PrimeField32};
    use rand::{Rng, SeedableRng};
    const P: u32 = 2013265921;
    let pack = |x: &Challenge| -> [u8; 32] {
        let mut w = [0u8; 32];
        for (i, c) in AbstractExtensionField::<Val>::as_base_slice(x).iter().enumerate() {
            w[12 + 4 * i..16 + 4 * i].copy_from_slice(&c.as_canonical_u32().to_be_bytes());
        }
        w
    };
    let word = |x: u64| -> [u8; 32] {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&x.to_be_bytes());
        w
    };
    let ext = |c: [u32; 5]| Challenge::from_base_fn(|i| Val::from_canonical_u32(c[i]));
    let mut rng = rand::rngs::StdRng::seed_from_u64(0xbb5);
    let mut cases: Vec<(Challenge, Challenge)> = vec![
        (ext([1, 0, 0, 0, 0]), ext([0, 0, 0, 0, 0])),
        (ext([0, 1, 0, 0, 0]), ext([0, 0, 0, 0, 1])),
        (ext([0, 0, 0, 0, 1]), ext([0, 0, 0, 0, 1])),
        (ext([P - 1; 5]), ext([P - 1; 5])),
        (ext([P - 1, 0, 0, 0, 0]), ext([1, 1, 1, 1, 1])),
        (ext([7, 0, 0, 0, 0]), ext([0, 0, 3, 0, 0])),
        (ext([0, 0, 0, P - 2, 0]), ext([P - 1, 0, 0, 0, P - 1])),
    ];
    for _ in 0..n_random {
        let mut r = || Challenge::from_base_fn(|_| Val::from_canonical_u32(rng.gen_range(0..P)));
        cases.push((r(), r()));
    }
    let mut out = Vec::new();
    for (i, (a, b)) in cases.iter().enumerate() {
        let s = Val::from_canonical_u32(if i < 3 { [0, 1, P - 1][i] } else { rng.gen_range(0..P) });
        let k = (i % 9) as u64;
        let e = (i % 5) as u64;
        let mut p2k = *a;
        for _ in 0..k {
            p2k = p2k * p2k;
        }
        let mono = *a * <Challenge as AbstractExtensionField<Val>>::monomial(e as usize);
        let inv = a.try_inverse().expect("every vector's a is nonzero");
        assert_eq!(inv * *a, Challenge::one());
        for w in [pack(a), pack(b), word(s.as_canonical_u32() as u64), word(k), word(e), pack(&(*a + *b)), pack(&(*a - *b)), pack(&(*a * *b)), pack(&(*a * s)), pack(&inv), pack(&p2k), pack(&mono)] {
            out.extend_from_slice(&w);
        }
    }
    std::fs::write(path, &out).expect("write vectors");
    println!("{}: {} vectors", path.display(), cases.len());
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        #[cfg(feature = "params-p2")]
        Some("sol") if args.len() == 2 => {
            let verifier = Path::new(&args[1]).join("src/stark/PoolStarkVerifierP2.sol");
            std::fs::write(&verifier, evalgen::verifier_contract_p2()).expect("write verifier");
            println!("{}", verifier.display());
        }
        #[cfg(feature = "params-p2")]
        Some("ext5-vectors") if args.len() == 2 => ext5_vectors(Path::new(&args[1]), 120),
        #[cfg(not(feature = "params-p2"))]
        Some("sol") if args.len() == 2 => {
            let dir = Path::new(&args[1]);
            let hasher = dir.join("src/private/v2/Poseidon2BB24Hasher.sol");
            std::fs::create_dir_all(hasher.parent().unwrap()).expect("mkdir");
            std::fs::write(&hasher, solidity::hasher_contract()).expect("write hasher");
            let verifier = dir.join("src/stark/PoolStarkVerifier.sol");
            std::fs::write(&verifier, evalgen::verifier_contract()).expect("write verifier");
            println!("{}\n{}", hasher.display(), verifier.display());
        }
        Some("fixtures") if args.len() == 5 || args.len() == 6 => {
            let out = Path::new(&args[1]);
            let chain: u64 = args[2].parse().unwrap_or_else(|_| usage());
            // EXECUTOR (optional): ExtData.executor; with it each proof is also cut in two
            // (NAME.p1, NAME.p2) for the P2 split pool (test/p2split/PrivatePoolV2Split.t.sol).
            let executor = args.get(5).map(|a| addr(a));
            let s = Scenario::with_executor(chain, addr(&args[3]), addr(&args[4]), executor.unwrap_or([0; 20]));
            std::fs::create_dir_all(out).expect("mkdir");
            let mut j = String::from("{");
            write!(j, "\"chainId\":{},\"pool\":\"{}\",\"recipient\":\"{}\",\"ctLen\":{},", s.chain_id, hexaddr(&s.pool), hexaddr(&s.recipient), p00r_pool_stark::scenario::CT_LEN).unwrap();
            for (i, dp) in s.deposits.iter().enumerate() {
                write!(j, "\"d{i}_asset\":{},\"d{i}_amount\":{},\"d{i}_p\":{},\"d{i}_cm\":{},", dp.asset, dp.amount, d(&dp.p), d(&dp.cm)).unwrap();
            }
            // With EXECUTOR: also the transfer proved again (another proof of the same spend).
            let again = executor.map(|_| s.reprove(&s.transfer));
            let mut actions = vec![("transfer", &s.transfer), ("withdraw", &s.withdraw), ("unbalanced", &s.unbalanced)];
            if let Some(a) = &again {
                actions.push(("transferAgain", a));
            }
            for (name, a) in actions {
                action_json(&mut j, name, a);
                std::fs::write(out.join(format!("{name}.bin")), &a.calldata).expect("write proof");
                if executor.is_some() {
                    let air = p00r_pool_stark::air::PoolAir::new(p00r_pool_stark::air::Kind::Transact, p00r_pool_stark::DEPTH);
                    let parts = p00r_pool_stark::prover::split_calldata(&air, &a.public.to_vec(), &a.calldata).expect("the proof cuts in two");
                    std::fs::write(out.join(format!("{name}.p1")), &parts.part1).expect("write part 1");
                    std::fs::write(out.join(format!("{name}.p2")), &parts.part2).expect("write part 2");
                    write!(j, "\"{name}_part1Bytes\":{},\"{name}_part2Bytes\":{},", parts.part1.len(), parts.part2.len()).unwrap();
                }
            }
            if let Some(x) = executor {
                write!(j, "\"executor\":\"{}\",", hexaddr(&x)).unwrap();
            }
            write!(j, "\"bobP\":{}", d(&s.transfer.witness.outs[0].p)).unwrap();
            j.push_str("}\n");
            std::fs::write(out.join("scenario.json"), &j).expect("write json");
            println!("{}", out.join("scenario.json").display());
        }
        _ => usage(),
    }
}
