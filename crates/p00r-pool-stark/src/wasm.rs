//! wasm32 bench entry points (local testing): the same prover and verifier as native, called
//! from `bench/wasm-node.cjs` to time proving in a WebAssembly engine (a stand-in for the tab).

use crate::{demo, prover, DEPTH};
use wasm_bindgen::prelude::*;

/// Proves the demo transfer; returns the proof.
#[wasm_bindgen]
pub fn prove_transact(seed: u32) -> Vec<u8> {
    let (w, p) = demo::transfer(40, seed as u64);
    prover::prove_transact(DEPTH, &w, &p)
}

/// Verifies a demo transfer proof.
#[wasm_bindgen]
pub fn verify_transact(seed: u32, proof: &[u8]) -> bool {
    prover::verify_transact(DEPTH, &demo::transfer(40, seed as u64).1, proof).is_ok()
}

#[wasm_bindgen]
pub fn prove_deposit(seed: u32) -> Vec<u8> {
    let (w, p) = demo::deposit(seed as u64);
    prover::prove_deposit(&w, &p)
}
