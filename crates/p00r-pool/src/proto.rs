//! Wire protocol v1: what is signed, the nonce layout, share targets and header hashing. Shared
//! by the pool and the worker's `mine` role so the two cannot drift apart.
//!
//! | Endpoint | Body | Reply |
//! |---|---|---|
//! | `GET /v1/info` | — | `{pool_id, network, epoch_secs, share_secs, payout, seal_pub}` |
//! | `POST /v1/job` | `{key, ts, rid, have, payout_sealed, sig}` (long poll) | `{job, clean, height, prefix, nonce1, d, target}` |
//! | `POST /v1/share` | `{job, nonce, sol, d, key, sig}` | `{ok, block, d}` or `{error, d?}` |
//!
//! - Every body is JSON, every request with a key is a signed `POST`, and URLs with a query string
//!   are refused (nothing identifying ends up in an access log), as in the faucet.
//! - **The payout address is sealed** (PQ-G14a, W10): `payout_sealed` is the unified address as
//!   a box to the pool's `seal_pub` (hex, `p00r_faucet::seal`), or "" to keep the last one. The
//!   job message signs the address in clear; the pool checks it after opening the box. A plain
//!   `payout` field is refused (`unsealed`).
//! - Signatures are EIP-191 `personal_sign` by the worker's EVM hot key over [`job_message`] /
//!   [`share_message`].
//! - **Nonce layout (ZIP 301 style).** The 32-byte header nonce is `NONCE_1 (8 bytes, from the
//!   pool, fixed per worker key) ‖ NONCE_2 (24 bytes, the miner's)`. zebrad's coinbase has no
//!   extranonce, so this is the only thing that keeps miners' work disjoint.
//! - **Anti share stealing.** A share's header commits to its nonce, so to `NONCE_1`, and the pool
//!   accepts a nonce only from the key it assigned that `NONCE_1` to; the share is also signed by
//!   that key over the job id, nonce, difficulty and solution hash. Someone who sees a share in
//!   flight can neither re-sign it as their own key nor move it to another job.
//! - **Difficulty** is in milli-units of zebrad's `getdifficulty` on p00rpriv (relative to the
//!   PoW limit 2^252): `d = 1000` is a share target of 2^252, which a solution meets with
//!   probability 1/16.

use sha2::{Digest, Sha256};

/// version ‖ prev ‖ merkle root ‖ commitment field ‖ time ‖ bits: the Equihash input before the nonce.
pub const PREFIX_LEN: usize = 108;
pub const NONCE_LEN: usize = 32;
pub const NONCE1_LEN: usize = 8;
/// Equihash (200,9) minimal solution length, and its compactsize prefix (0xfd, 1344 LE).
pub const SOLUTION_LEN: usize = 1344;
pub const SOLUTION_LEN_PREFIX: [u8; 3] = [0xfd, 0x40, 0x05];
pub const HEADER_LEN: usize = PREFIX_LEN + NONCE_LEN + 3 + SOLUTION_LEN;
/// Largest request body: a share is ~3.0 KB of hex.
pub const MAX_BODY: usize = 8192;
/// Allowed clock skew for a job request's `ts`, seconds.
pub const TS_SKEW: u64 = 120;
/// `d` units per difficulty 1.
pub const DIFF_ONE: u64 = 1000;

/// What the worker signs to ask for work. `have` is the job id it is working on ("" at first);
/// `payout` is its unified address for shielded payouts ("" to keep the last one registered).
pub fn job_message(pool_id: &str, key: &str, ts: u64, rid: &str, have: &str, payout: &str) -> String {
    format!("p00r-pool/v1 job\npool: {pool_id}\nkey: {key}\nts: {ts}\nrid: {rid}\nhave: {have}\npayout: {payout}")
}

/// What the worker signs for one share: bound to the pool, the job, its nonce (which carries
/// the key's NONCE_1), the claimed difficulty and the solution.
pub fn share_message(pool_id: &str, job: &str, key: &str, nonce: &[u8; NONCE_LEN], sol: &[u8], d: u64) -> String {
    let sol_hash = crate::hex(&Sha256::digest(sol));
    format!("p00r-pool/v1 share\npool: {pool_id}\njob: {job}\nkey: {key}\nnonce: {}\nsol: {sol_hash}\nd: {d}", crate::hex(nonce))
}

/// Share target for difficulty `d` (milli-units): `floor(2^252 · 1000 / d)`, big-endian; a share
/// is good when its header hash, read as a little-endian integer, is at most this. Saturates at
/// 2^256 − 1 (only for `d` ≤ 62, which no config allows outside tests).
pub fn share_target(d: u64) -> [u8; 32] {
    let d = d.max(1) as u128;
    // 1000 · 2^252 as five big-endian 64-bit limbs: 1000 << 60 spans limbs 0 and 1.
    let num: [u64; 5] = [(DIFF_ONE >> 4), (DIFF_ONE & 0xf) << 60, 0, 0, 0];
    let mut q = [0u64; 5];
    let mut rem: u128 = 0;
    for i in 0..5 {
        let cur = (rem << 64) | num[i] as u128;
        q[i] = (cur / d) as u64;
        rem = cur % d;
    }
    if q[0] != 0 {
        return [0xff; 32];
    }
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&q[i + 1].to_be_bytes());
    }
    out
}

/// The full Equihash header: prefix ‖ nonce ‖ compactsize(1344) ‖ solution.
pub fn header(prefix: &[u8; PREFIX_LEN], nonce: &[u8; NONCE_LEN], sol: &[u8]) -> Vec<u8> {
    let mut h = Vec::with_capacity(HEADER_LEN);
    h.extend_from_slice(prefix);
    h.extend_from_slice(nonce);
    h.extend_from_slice(&SOLUTION_LEN_PREFIX);
    h.extend_from_slice(sol);
    h
}

pub fn sha256d(b: &[u8]) -> [u8; 32] {
    Sha256::digest(Sha256::digest(b)).into()
}

/// The block hash as a big-endian number (the reversed SHA-256d), comparable with targets.
pub fn hash_be(header: &[u8]) -> [u8; 32] {
    let mut h = sha256d(header);
    h.reverse();
    h
}

/// True iff `sol` is a valid Equihash (200,9) solution for `prefix ‖ nonce`.
pub fn valid_solution(prefix: &[u8; PREFIX_LEN], nonce: &[u8; NONCE_LEN], sol: &[u8]) -> bool {
    sol.len() == SOLUTION_LEN && equihash::is_valid_solution(200, 9, prefix, nonce, sol).is_ok()
}

/// Server error codes are short `[a-z_]` words; clients show nothing else from the server.
pub fn clean_code(s: &str) -> String {
    let ok = !s.is_empty() && s.len() <= 40 && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
    if ok { s.to_string() } else { "unknown".into() }
}

pub fn random_rid() -> String {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).expect("os rng");
    crate::hex(&b)
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_targets() {
        let one = share_target(DIFF_ONE);
        let mut want = [0u8; 32];
        want[0] = 0x10; // 2^252
        assert_eq!(one, want);
        // d = 2: 2^251
        let mut half = [0u8; 32];
        half[0] = 0x08;
        assert_eq!(share_target(2 * DIFF_ONE), half);
        // d = 1.5 lies between them, and targets fall as d rises
        let t = share_target(1500);
        assert!(t < one && t > half);
        assert!(share_target(1_000_000) < share_target(999_999));
        // tiny d (tests only) saturates instead of wrapping
        assert_eq!(share_target(1), [0xff; 32]);
        assert_eq!(share_target(0), [0xff; 32]);
        // zebrad's PoW limit on p00rpriv is 2^252 - 1: d = 1 is within one unit of it
        assert_eq!(share_target(62)[0], 0xff);
    }

    #[test]
    fn messages_are_stable() {
        let m = job_message("pool-a", "0xabc", 5, "00", "", "utest1x");
        assert_eq!(m, "p00r-pool/v1 job\npool: pool-a\nkey: 0xabc\nts: 5\nrid: 00\nhave: \npayout: utest1x");
        let s = share_message("pool-a", "j1", "0xabc", &[0u8; 32], b"", 1000);
        assert!(s.starts_with("p00r-pool/v1 share\npool: pool-a\njob: j1\nkey: 0xabc\nnonce: 0000"));
        assert!(s.ends_with("\nsol: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\nd: 1000"));
    }

    #[test]
    fn codes() {
        assert_eq!(clean_code("stale"), "stale");
        assert_eq!(clean_code("\x1b[31m"), "unknown");
        assert_eq!(clean_code(""), "unknown");
    }
}
