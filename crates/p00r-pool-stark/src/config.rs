//! The proof configuration, in one place. Since the PQ9 alignment (2026-12-04) it is PQ9's
//! `p00r-stark`, re-exported: field, extension, Keccak-256 Merkle trees (big-endian words),
//! Keccak-256 transcript (`KeccakChallenger`), `ObservingPcs` (the claimed evaluations observed
//! before FRI's batching challenge), the header (AIR id, parameters, log-height, public values)
//! and the calldata format. The pool adds only its two AIR ids and, for comparison, `params-pq2`.
//!
//! | knob | value | where |
//! |---|---|---|
//! | trace field | BabyBear (p = 2^31 - 2^27 + 1) | `p00r_stark::Val` |
//! | challenge field | BabyBear^4 (x^4 - 11) | `p00r_stark::Challenge` |
//! | trace / FRI commitments | Keccak-256 Merkle trees, rows as big-endian u32 words | `p00r_stark::hash` |
//! | transcript | Keccak-256 duplex, domain "p00r-stark/v1" | `p00r_stark::challenger` |
//! | log blowup / queries / grinding | 4 / 21 / 16 (100 conjectured bits) | [`PARAMS`] = `p00r_stark::PARAMS` |
//! | zero knowledge | 16 masked quotient chunks + a 4-column randomizer, 4 salt words a leaf | `p00r_stark::zk`, `p00r_stark::salted` |
//!
//! Conjectured security (ethSTARK conjecture): `queries x log_blowup + grinding` = 21 x 4 + 16 =
//! 100 bits; PQ9's record §2.2 gives the provable readings (53 bits Johnson, 35 unique decoding).
//! The `params-pq2` feature switches to PQ2's 8x / 34 queries (118 conjectured bits) for
//! comparison only: the deployed verifier's immutables are PQ9's, so its proofs are refused there.
//!
//! The `params-p2` feature builds configuration P2 (ROADMAP-post-quantum-v0.3 §4, local testing):
//! challenges in BabyBear^5 (`x^5 - 2`), blowup 16, 46 queries, 20 grinding bits, and a transact
//! trace of 256 rows: 64 scheduled, 192 blinding rows (zero knowledge needs 2 x (46 + 2 x 5) =
//! 112, [`p00r_stark::zk::random_rows_needed`]; 128 rows would leave 64). `scripts/pq9/params.py
//! --p2` gives 154.5 conjectured bits, 101.5 provable bits under the Johnson reading (whether
//! that reading holds for batched FRI with DEEP is an open question for the cryptographer) and
//! 62.0 under unique decoding. No deployed verifier reads these proofs.
//!
//! The transact AIR has constraint degree 8, so the blowup must be at least 8 (`log_blowup >= 3`);
//! a test pins that.

pub use p00r_stark::{calldata, Challenge, Challenger, Config, Params, StarkProof, Val, EXT_DEGREE, MAX_LOG_LDE};

/// The pool's proofs are zero-knowledge (`p00r_stark::zk`, 2026-12-04): masked quotient chunks, a
/// randomizer in the FRI batch, salted Merkle leaves; `PARAMS` unchanged.
pub type PoolProof = p00r_stark::zk::ZkProof;

#[cfg(all(feature = "params-pq2", feature = "params-p2"))]
compile_error!("params-pq2 and params-p2 are two different configurations: enable one");

#[cfg(not(any(feature = "params-pq2", feature = "params-p2")))]
pub const PARAMS: Params = p00r_stark::PARAMS;
#[cfg(feature = "params-pq2")]
pub const PARAMS: Params = Params { log_blowup: 3, num_queries: 34, pow_bits: 16 };
#[cfg(feature = "params-p2")]
pub const PARAMS: Params = p00r_stark::PARAMS_P2;

/// The trace's height over its scheduled rows: the scheduled rows, then `HEIGHT_FACTOR - 1` times
/// as many blinding rows. 2 (128 transact rows) in PQ9's configuration; 4 (256 rows) under P2,
/// whose 46 queries need 112 blinding rows.
#[cfg(not(feature = "params-p2"))]
pub const HEIGHT_FACTOR: usize = 2;
#[cfg(feature = "params-p2")]
pub const HEIGHT_FACTOR: usize = 4;

pub const LOG_BLOWUP: usize = PARAMS.log_blowup;
pub const NUM_QUERIES: usize = PARAMS.num_queries;
pub const POW_BITS: usize = PARAMS.pow_bits;

/// The transact AIR's id in the transcript header: ASCII "ptx1" (below p, so one field element).
/// `PoolStarkVerifier.POOL_TRANSACT_AIR_ID` on chain.
pub const AIR_ID_TRANSACT: u32 = 0x7074_7831;
/// The deposit AIR's id: ASCII "pdp1". Deposits are proof-less on chain (DECISIONS 2026-12-04);
/// the AIR stays for the comparison and in case a deposit proof is wanted.
pub const AIR_ID_DEPOSIT: u32 = 0x7064_7031;

/// Conjectured security bits of this configuration, capped by the challenge field (whole bits of
/// `EXT_DEGREE x log2 p`, log2 p = 30.9: 123 over the degree-4 extension, 154 over degree 5).
pub const fn conjectured_bits() -> usize {
    let b = LOG_BLOWUP * NUM_QUERIES + POW_BITS;
    let cap = EXT_DEGREE * 309 / 10;
    if b < cap {
        b
    } else {
        cap
    }
}

pub fn fri_hash_name() -> &'static str {
    "keccak256"
}

pub fn config() -> Config {
    p00r_stark::config(PARAMS)
}
