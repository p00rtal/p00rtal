//! Writes the generated Solidity (Poseidon2 hasher bytecode, its Yul reference, verifier, fixtures,
//! bench-only circom Poseidon, the v0.1 hasher for the before/after bench) and the hasher's test
//! vectors (`contracts/test/golden/poseidon2-t3-vectors.json`).
//!
//!     cargo run --locked --release --bin gen -- ../../contracts
//!     (cd ../../contracts && forge fmt src/private test/private)
//!
//! INSECURE DEV SETUP: the verifier's key comes from a seeded Groth16 setup (local testing only).

use p00r_pool_circuit::{prover, scenario, solidity, DEPTH};
use std::path::PathBuf;
use std::time::Instant;

const SEED: u64 = 0x5eed_0001;

fn main() {
    let root = PathBuf::from(
        std::env::args()
            .nth(1)
            .unwrap_or_else(|| "../../contracts".into()),
    );
    let t = Instant::now();
    let (pk, vk) = prover::dev_setup(DEPTH, SEED);
    eprintln!(
        "{} (depth {DEPTH}): setup {:.2} s",
        prover::DEV_SETUP_LABEL,
        t.elapsed().as_secs_f64()
    );
    let t = Instant::now();
    let s = scenario::build_scenario(&pk, &vk, DEPTH);
    eprintln!(
        "scenario: {} proofs in {:.2} s",
        s.transacts.len(),
        t.elapsed().as_secs_f64()
    );
    let w = |rel: &str, body: String| {
        let p = root.join(rel);
        std::fs::write(&p, body).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        eprintln!("wrote {}", p.display());
    };
    w(
        "src/private/Poseidon2T3Code.sol",
        solidity::poseidon2_code_library(),
    );
    w(
        "test/private/Poseidon2T3.sol",
        solidity::poseidon2_library(),
    );
    w(
        "test/private/Poseidon2T3CodeV01.sol",
        solidity::poseidon2_code_v01_library(),
    );
    w(
        "test/golden/poseidon2-t3-vectors.json",
        p00r_pool_circuit::evm_hasher::vectors_json(256, 0x5eed_0002),
    );
    w(
        "src/private/PoolTransactVerifier.sol",
        solidity::verifier_contract(&vk, DEPTH, SEED),
    );
    w(
        "test/private/PoseidonT3Circom.sol",
        solidity::circom_poseidon_library(),
    );
    w(
        "test/private/PoolFixtures.sol",
        solidity::fixtures_library(&s, DEPTH, SEED),
    );
}
