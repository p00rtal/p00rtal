//! WASM harness: `bench(iters)` builds keys, proves and verifies, returning a JSON summary.
//! `verify_lane_p(...)` is the watcher's Lane P check (an internal record, P2) for
//! clients that aren't written in Rust (`watchers/p00r-watch-py`): the same circuit and verifier
//! as the worker's, so a bug here is shared by both watcher clients (SPEC §12).
use p00r_payment_circuit::{example_witness, prove, verify, Keys, PublicInputs, Verifier};
use rand::{rngs::{StdRng, SysRng}, RngExt, SeedableRng};
use std::sync::OnceLock;
use wasm_bindgen::prelude::*;

fn now_ms() -> f64 {
    js_sys::Date::now()
}

#[wasm_bindgen]
pub fn bench(iters: u32) -> String {
    let mut rng = StdRng::try_from_rng(&mut SysRng).expect("crypto.getRandomValues");
    let t = now_ms();
    let keys = Keys::build();
    let keygen = now_ms() - t;
    let (mut prove_ms, mut verify_ms, mut size) = (Vec::new(), Vec::new(), 0usize);
    for i in 0..iters {
        let fill_binding: [u8; 32] = rng.random();
        let w = example_witness(&mut rng, 1_000_000 + i as u64, i % 256, fill_binding);
        let t = now_ms();
        let proof = prove(&keys, w.circuit, &w.instance, &mut rng).expect("prove");
        prove_ms.push(now_ms() - t);
        size = proof.len();
        let t = now_ms();
        verify(&keys.params, keys.vk(), &proof, &w.instance).expect("verify");
        verify_ms.push(now_ms() - t);
    }
    format!(
        "{{\"keygen_ms\":{keygen:.0},\"prove_ms\":{prove_ms:?},\"verify_ms\":{verify_ms:?},\"proof_bytes\":{size}}}"
    )
}

fn bytes32(b: &[u8]) -> Option<[u8; 32]> {
    b.try_into().ok()
}

/// Does `proof` verify for the Lane P public inputs taken from a `PaymentStatement`?
/// `ironwood_root` as the light client stores it (little-endian Pallas), `recv_root`,
/// `payment_tag` and `fill_binding` as the escrow's big-endian `bytes32`. Any malformed or
/// non-canonical input is `false`. The verifying key is built once per instance.
#[wasm_bindgen]
pub fn verify_lane_p(ironwood_root: &[u8], recv_root: &[u8], leaf_index: u32, amount: u64, payment_tag: &[u8], fill_binding: &[u8], proof: &[u8]) -> bool {
    static V: OnceLock<Verifier> = OnceLock::new();
    let (Some(a), Some(r), Some(t), Some(b)) = (bytes32(ironwood_root), bytes32(recv_root), bytes32(payment_tag), bytes32(fill_binding)) else {
        return false;
    };
    let Some(public) = PublicInputs::from_statement(&a, &r, leaf_index, amount, &t, &b) else {
        return false;
    };
    V.get_or_init(Verifier::build).verify(proof, &public)
}
