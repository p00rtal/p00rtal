//! Bounded Argon2id proof of work.
//!
//! `H = Argon2id(password = nonce as 8 bytes LE, salt = seed (32 bytes), m, t, p, 32-byte out)`.
//! A nonce is valid iff `H` has at least `difficulty` leading zero bits. The server picks fixed
//! parameters and the seed; it verifies exactly one hash per claim.
//!
//! The client never trusts the server's parameters: [`Params::check`] holds them to hard
//! [`Bounds`] (memory, passes, lanes, difficulty and total expected work), and [`solve`] stops at
//! a deadline and an attempt limit. A hostile server can therefore neither OOM a 512 MiB phone
//! nor make it mine forever (audit 2026-11-23 §2).

use argon2::{Algorithm, Argon2, Block, Version};
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// Memory in KiB (Argon2 `m`).
    pub m_kib: u32,
    /// Passes (Argon2 `t`).
    pub t: u32,
    /// Lanes (Argon2 `p`). Computed sequentially; only changes the result.
    pub p: u32,
    /// Required leading zero bits of the hash.
    pub difficulty: u8,
}

/// Hard limits the client applies to whatever the server asks for.
#[derive(Clone, Copy, Debug)]
pub struct Bounds {
    pub max_m_kib: u32,
    pub max_t: u32,
    pub max_p: u32,
    pub max_difficulty: u8,
    /// log2 of the expected total work, `2^difficulty × m_kib × t` (KiB-passes).
    pub max_work_log2: u32,
}

/// The worker's defaults: at most 64 MiB per hash, 4 passes, 4 lanes, 16 bits, and 2^28
/// KiB-passes expected in total (16× the server default below).
pub const CLIENT_BOUNDS: Bounds = Bounds { max_m_kib: 64 * 1024, max_t: 4, max_p: 4, max_difficulty: 16, max_work_log2: 28 };

/// Server default: 16 MiB, 2 passes, 1 lane, 10 bits. About 1024 hashes expected: ~30 s on a
/// laptop core, a few minutes on a phone. The server verifies with one 16 MiB hash.
pub const DEFAULT: Params = Params { m_kib: 16 * 1024, t: 2, p: 1, difficulty: 10 };

impl Params {
    /// log2 of the expected work, rounded up.
    pub fn work_log2(&self) -> u32 {
        let ceil_log2 = |x: u32| 32 - x.saturating_sub(1).leading_zeros();
        self.difficulty as u32 + ceil_log2(self.m_kib) + ceil_log2(self.t)
    }

    pub fn check(&self, b: &Bounds) -> Result<(), String> {
        if self.p == 0 || self.t == 0 || self.m_kib < 8 * self.p {
            return Err(format!("invalid argon2 parameters m={} t={} p={}", self.m_kib, self.t, self.p));
        }
        if self.m_kib > b.max_m_kib {
            return Err(format!("memory {} KiB is above the bound {} KiB", self.m_kib, b.max_m_kib));
        }
        if self.t > b.max_t {
            return Err(format!("passes {} above the bound {}", self.t, b.max_t));
        }
        if self.p > b.max_p {
            return Err(format!("lanes {} above the bound {}", self.p, b.max_p));
        }
        if self.difficulty == 0 || self.difficulty > b.max_difficulty {
            return Err(format!("difficulty {} outside 1..={}", self.difficulty, b.max_difficulty));
        }
        if self.work_log2() > b.max_work_log2 {
            return Err(format!("expected work 2^{} is above the bound 2^{}", self.work_log2(), b.max_work_log2));
        }
        Ok(())
    }

    fn argon(&self) -> Argon2<'static> {
        let p = argon2::Params::new(self.m_kib, self.t, self.p, Some(32)).expect("checked argon2 params");
        Argon2::new(Algorithm::Argon2id, Version::V0x13, p)
    }
}

/// Reusable hashing state (the Argon2 memory is allocated once).
pub struct Hasher {
    argon: Argon2<'static>,
    blocks: Vec<Block>,
    pub params: Params,
}

impl Hasher {
    /// `params` must already have passed [`Params::check`].
    pub fn new(params: Params) -> Self {
        let argon = params.argon();
        let n = argon2::Params::new(params.m_kib, params.t, params.p, Some(32)).expect("checked").block_count();
        Self { argon, blocks: vec![Block::default(); n], params }
    }

    pub fn hash(&mut self, seed: &[u8; 32], nonce: u64) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.argon.hash_password_into_with_memory(&nonce.to_le_bytes(), seed, &mut out, &mut self.blocks).expect("argon2 inputs are valid");
        out
    }

    pub fn verify(&mut self, seed: &[u8; 32], nonce: u64) -> bool {
        leading_zero_bits(&self.hash(seed, nonce)) >= self.params.difficulty as u32
    }
}

pub fn leading_zero_bits(h: &[u8]) -> u32 {
    let mut n = 0;
    for b in h {
        if *b == 0 {
            n += 8;
        } else {
            return n + b.leading_zeros();
        }
    }
    n
}

/// One-shot verification (the server; one hash).
pub fn verify(params: Params, seed: &[u8; 32], nonce: u64) -> bool {
    Hasher::new(params).verify(seed, nonce)
}

/// Searches nonces from a random start. Gives up after `max_attempts` hashes or at `deadline`.
pub fn solve(params: Params, seed: &[u8; 32], max_attempts: u64, deadline: Option<Instant>) -> Option<u64> {
    let mut h = Hasher::new(params);
    let mut start = [0u8; 8];
    getrandom::getrandom(&mut start).expect("os rng");
    let start = u64::from_le_bytes(start);
    for i in 0..max_attempts {
        if i % 8 == 0 && deadline.is_some_and(|d| Instant::now() >= d) {
            return None;
        }
        let nonce = start.wrapping_add(i);
        if h.verify(seed, nonce) {
            return Some(nonce);
        }
    }
    None
}

/// Attempts after which giving up is the right call: 32× the expected count (the chance an
/// honest search fails is e^-32).
pub fn attempt_limit(params: &Params) -> u64 {
    1u64 << (params.difficulty as u32 + 5).min(40)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TINY: Params = Params { m_kib: 64, t: 1, p: 1, difficulty: 6 };

    #[test]
    fn bounds_refuse_hostile_params() {
        assert!(DEFAULT.check(&CLIENT_BOUNDS).is_ok());
        assert_eq!(DEFAULT.work_log2(), 25);
        let bad = [
            Params { m_kib: 4 * 1024 * 1024, ..DEFAULT }, // 4 GiB: OOM a phone
            Params { t: 1000, ..DEFAULT },
            Params { p: 64, ..DEFAULT },
            Params { difficulty: 40, ..DEFAULT }, // mine forever
            Params { difficulty: 0, ..DEFAULT },
            Params { m_kib: 4, ..DEFAULT },
            Params { t: 0, ..DEFAULT },
            // Each knob inside its bound, but the product is not.
            Params { m_kib: 64 * 1024, t: 4, p: 1, difficulty: 16 },
        ];
        for p in bad {
            assert!(p.check(&CLIENT_BOUNDS).is_err(), "{p:?} must be refused");
        }
    }

    #[test]
    fn solve_and_verify() {
        let seed = [7u8; 32];
        let n = solve(TINY, &seed, attempt_limit(&TINY), None).expect("tiny difficulty solves");
        assert!(verify(TINY, &seed, n));
        // A different seed (another challenge) almost surely rejects the same nonce; find a
        // nonce that fails to prove the check is real.
        let mut h = Hasher::new(TINY);
        let failing = (0..1000u64).find(|i| !h.verify(&seed, *i)).unwrap();
        assert!(!verify(TINY, &seed, failing));
        // Parameters are part of the statement: the same nonce under other params is a new hash.
        assert_ne!(Hasher::new(TINY).hash(&seed, n), Hasher::new(Params { t: 2, ..TINY }).hash(&seed, n));
    }

    #[test]
    fn solve_respects_limits() {
        let hard = Params { m_kib: 64, t: 1, p: 1, difficulty: 30 };
        assert_eq!(solve(hard, &[1u8; 32], 50, None), None);
        let past = Instant::now();
        assert_eq!(solve(hard, &[1u8; 32], u64::MAX, Some(past)), None);
    }

    #[test]
    fn leading_zeros() {
        assert_eq!(leading_zero_bits(&[0, 0, 0x10]), 19);
        assert_eq!(leading_zero_bits(&[0xff]), 0);
        assert_eq!(leading_zero_bits(&[0, 0]), 16);
    }
}
