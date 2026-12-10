//! p00rtal private pool, hash-based proofs (PQ13; **local testing only, unaudited, nothing here
//! holds value**).
//!
//! The pool's two statements, deposit and transact (2-in/2-out over two asset slots: transfers,
//! withdrawals and mixes), as Plonky3 uni-STARK AIRs over BabyBear. Notes, nullifiers and the
//! lean incremental Merkle tree use Poseidon2 width 24 over BabyBear ([`poseidon2`]), so the
//! pool's on-chain tree must use the same hash. The proof configuration lives in [`config`].
//! Design and numbers: `an internal record`.
//!
//! Statement (transact, tree depth D), the v0.1 circuit's (`p00r-pool-circuit::circuit`) with
//! BabyBear digests:
//! - each input i: `pk = h(sk,0,PK)`, `nk = h(sk,0,NK)`, `cm = h(av, h(h(pk,blinding,P), rho, R), CM)`,
//!   a LeanIMT path from `cm` to `root` (checked only when the value is nonzero: zero-value inputs
//!   are dummies), `nf_i = h(nk, cm, NF)` public;
//! - each output j: `cm_j = h(av_j, h(P_j, nf_j, R), CM)` public (its rho is input j's nullifier);
//! - every note: asset = its slot's asset, value = four limbs each < 2^24;
//! - per slot: sum(inputs) = sum(outputs) + outflow (exact integer equality, limb-wise with
//!   carries); `pa = slot asset` whenever the outflow is nonzero;
//! - `extHash` (recipient, relayer, fee, ciphertexts, ...) is a public value, bound by the
//!   transcript.
//!
//! Deposit: `cm = h(av, h(P, rho, R), CM)` for a public asset, amount, rho and cm, with P private.

pub mod air;
pub mod check;
pub mod config;
pub mod demo;
pub mod evalgen;
pub mod note;
pub mod poseidon2;
#[cfg(test)]
pub mod privacy;
pub mod prover;
pub mod scenario;
pub mod solidity;
#[cfg(target_arch = "wasm32")]
pub mod wasm;

/// The pool tree's depth (capacity 2^24 leaves), as v0.1.
pub const DEPTH: usize = 24;

#[cfg(test)]
mod tests;
