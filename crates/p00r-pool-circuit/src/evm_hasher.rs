//! Poseidon2 (t = 3) as hand-scheduled EVM bytecode: a standalone hasher contract the pool
//! deploys in its constructor and calls with `staticcall`.
//!
//! Why: solc (via-IR, `optimizer_runs = 200`) compiles the Yul permutation of
//! `Poseidon2T3.sol` to ~22.1k gas a hash, because its constant optimiser replaces every use
//! of the 32-byte modulus with a CODECOPY + MLOAD sequence (~40 gas each, ~6 uses a round).
//! Here the modulus stays on the stack and every DUP / SWAP depth is computed from a symbolic
//! stack, so the schedule is checked rather than hand-counted.
//!
//! Interface of the runtime code (v0.2, the pool's hasher): calldata `abi.encode(a, b, tag)`,
//! returns `Poseidon2([a, b, tag])[0]` (32 bytes). No selector, no storage. It **reverts**
//! (empty data) unless the calldata is exactly 96 bytes and each word is < p, so a caller can
//! never get a hash of a non-canonical encoding (no aliasing of `x` and `x + p`), which matches
//! the pool's other boundaries (`NotInField`, the verifier's field check).
//!
//! The v0.1 runtime ([`runtime_code_v01`], kept byte-for-byte for the before/after bench and the
//! audit diff) has no such check: it assumes reduced inputs. Fed a word >= p, its first plain ADD
//! can wrap mod 2^256 and it returns a wrong hash (tests below). The v0.1 pool never feeds it one.
//!
//! Lazy reduction (p ≈ 0.189 · 2^256, so 5p < 2^256 < 6p): every word carries a static bound
//! `< k·p`; MULMOD / ADDMOD outputs have k = 1, an ADD adds the bounds, and the generator
//! **refuses** (panics) to emit an ADD whose result could reach 5p + 1 or whose operand is an
//! unchecked calldata word. That is a proof over all canonical inputs, not a sample; the test
//! interpreter also asserts that no ADD wraps on the inputs it runs.

use crate::hash::params;
use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};

const ADD: u8 = 0x01;
const ADDMOD: u8 = 0x08;
const MULMOD: u8 = 0x09;
const LT: u8 = 0x10;
const EQ: u8 = 0x14;
const AND: u8 = 0x16;
const CALLDATALOAD: u8 = 0x35;
const CALLDATASIZE: u8 = 0x36;
const CODECOPY: u8 = 0x39;
const POP: u8 = 0x50;
const MSTORE: u8 = 0x52;
const JUMPI: u8 = 0x57;
const JUMPDEST: u8 = 0x5b;
const PUSH0: u8 = 0x5f;
const PUSH1: u8 = 0x60;
const PUSH2: u8 = 0x61;
const PUSH32: u8 = 0x7f;
const DUP1: u8 = 0x80;
const SWAP1: u8 = 0x90;
const RETURN: u8 = 0xf3;
const REVERT: u8 = 0xfd;

/// The BN254 scalar field modulus, big-endian.
const P_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

/// The largest k with k·p < 2^256 (5p < 2^256 < 6p; checked in the tests).
const K_MAX: u32 = 5;

/// A named stack slot. Copies made by DUP are anonymous, so a name is never ambiguous.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum V {
    P,
    S(usize),
    T,
    Anon,
}

/// A word's static upper bound.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum B {
    /// The word is < k·p.
    K(u32),
    /// The modulus itself: only ever the N operand of ADDMOD / MULMOD.
    Mod,
    /// No bound (a calldata word before the canonical check).
    Any,
}

/// Which schedule to emit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Schedule {
    /// The v0.1 hasher (BENCH-private-pool-v0.1): no input check, `replace`-style updates.
    V01,
    /// The v0.2 hasher: canonical-input check, consuming updates, a shorter S-box, and a final
    /// round that computes only the output word.
    V02,
}

struct Asm {
    code: Vec<u8>,
    st: Vec<(V, B)>, // bottom .. top
    /// V02: refuse any ADD that could wrap. V01: count the ADDs that take an unbounded word.
    strict: bool,
    unbounded_adds: usize,
    /// Bounded ADDs whose result could reach K_MAX + 1 (only possible when not strict).
    over_adds: usize,
    adds: usize,
}

impl Asm {
    fn new(strict: bool) -> Self {
        Asm {
            code: vec![],
            st: vec![],
            strict,
            unbounded_adds: 0,
            over_adds: 0,
            adds: 0,
        }
    }
    fn depth(&self, v: V) -> usize {
        let i = self
            .st
            .iter()
            .rposition(|&(x, _)| x == v)
            .unwrap_or_else(|| panic!("{v:?} not on the stack"));
        self.st.len() - i
    }
    fn top(&self, i: usize) -> B {
        self.st[self.st.len() - 1 - i].1
    }
    fn push_word(&mut self, be: [u8; 32], v: V, b: B) {
        self.code.push(PUSH32);
        self.code.extend(be);
        self.st.push((v, b));
    }
    fn push_fr(&mut self, x: &Fr) {
        let be: [u8; 32] = x.into_bigint().to_bytes_be().try_into().unwrap();
        self.push_word(be, V::Anon, B::K(1));
    }
    fn push_small(&mut self, x: u8) {
        if x == 0 {
            self.code.push(PUSH0);
        } else {
            self.code.extend([PUSH1, x]);
        }
        self.st.push((V::Anon, B::K(1)));
    }
    fn dup_n(&mut self, d: usize) {
        assert!((1..=16).contains(&d), "DUP{d}");
        self.code.push(DUP1 + d as u8 - 1);
        let b = self.top(d - 1);
        self.st.push((V::Anon, b));
    }
    fn dup(&mut self, v: V) {
        let d = self.depth(v);
        self.dup_n(d);
    }
    fn swap(&mut self, n: usize) {
        assert!((1..=16).contains(&n), "SWAP{n}");
        self.code.push(SWAP1 + n as u8 - 1);
        let l = self.st.len();
        self.st.swap(l - 1, l - 1 - n);
    }
    fn pop(&mut self) {
        self.code.push(POP);
        self.st.pop().expect("stack underflow");
    }
    /// ADD with the static bound check.
    fn add(&mut self) {
        let (a, b) = (self.top(0), self.top(1));
        self.adds += 1;
        let k = match (a, b) {
            (B::K(x), B::K(y)) => {
                let k = x + y;
                self.over_adds += (k > K_MAX) as usize;
                assert!(
                    !self.strict || k <= K_MAX,
                    "ADD could reach {k}p >= 2^256 (operands < {x}p and < {y}p)"
                );
                B::K(k)
            }
            (B::Mod, _) | (_, B::Mod) => panic!("ADD on the modulus"),
            _ => {
                assert!(!self.strict, "ADD on an unchecked calldata word");
                self.unbounded_adds += 1;
                B::Any
            }
        };
        self.code.push(ADD);
        self.st.pop();
        self.st.pop();
        self.st.push((V::Anon, k));
    }
    /// ADDMOD / MULMOD: the third operand must be the modulus; the result is reduced.
    fn modop(&mut self, opcode: u8) {
        assert_eq!(self.top(2), B::Mod, "modulus operand");
        self.code.push(opcode);
        for _ in 0..3 {
            self.st.pop();
        }
        self.st.push((V::Anon, B::K(1)));
    }
    /// LT / EQ / AND (booleans in, a boolean out).
    fn cmp(&mut self, opcode: u8) {
        self.code.push(opcode);
        self.st.pop();
        self.st.pop();
        self.st.push((V::Anon, B::K(1)));
    }
    fn calldataload(&mut self, off: u8, v: V) {
        self.push_small(off);
        self.code.push(CALLDATALOAD);
        self.st.pop();
        self.st.push((v, B::Any));
    }
    fn name_top(&mut self, v: V) {
        self.st.last_mut().unwrap().0 = v;
    }
    fn bound_of(&mut self, v: V, b: B) {
        let d = self.depth(v);
        let l = self.st.len();
        self.st[l - d].1 = b;
    }
    /// The top value replaces `v` in place: SWAP it into v's slot, then POP the old v.
    fn replace(&mut self, v: V) {
        let d = self.depth(v);
        assert!(d >= 2);
        self.swap(d - 1);
        self.pop();
        let l = self.st.len();
        self.st[l + 1 - d].0 = v;
    }
    fn bring_top(&mut self, v: V) {
        let d = self.depth(v);
        if d > 1 {
            self.swap(d - 1);
        }
    }
    fn drop(&mut self, v: V) {
        self.bring_top(v);
        self.pop();
    }

    // ------------------------------------------------------------------ v0.1 schedule

    /// `v = (v + c)^5 mod p`: 2 + 11 instructions, 54 gas.
    fn add_sbox_v01(&mut self, v: V, c: &Fr) {
        self.bring_top(v);
        self.push_fr(c);
        self.add(); // x = v + c (lazy)
        self.dup(V::P);
        self.dup_n(2);
        self.dup_n(1);
        self.modop(MULMOD); // [x, x^2]
        self.dup(V::P);
        self.swap(1);
        self.dup_n(1);
        self.modop(MULMOD); // [x, x^4]
        self.dup(V::P);
        self.swap(2);
        self.modop(MULMOD); // [x^5]
        self.name_top(v);
    }

    fn sum(&mut self) {
        self.dup(V::S(0));
        self.dup(V::S(1));
        self.add();
        self.dup(V::S(2));
        self.add();
        self.name_top(V::T);
    }

    fn addmod_t_v01(&mut self, i: usize, double: bool) {
        self.dup(V::P);
        self.dup(V::T);
        self.dup(V::S(i));
        if double {
            self.dup_n(1);
            self.add();
        }
        self.modop(ADDMOD);
        self.replace(V::S(i));
    }

    /// External matrix circ(2, 1, 1): `s_i += s0 + s1 + s2`, all reduced.
    fn mat_ext_v01(&mut self) {
        self.sum();
        for i in 0..3 {
            self.addmod_t_v01(i, false);
        }
        self.drop(V::T);
    }

    /// Internal matrix J + diag(1, 1, 2); `s0` stays unreduced (< 4p).
    fn mat_int_v01(&mut self) {
        self.sum();
        self.dup(V::T);
        self.dup(V::S(0));
        self.add();
        self.replace(V::S(0));
        self.addmod_t_v01(1, false);
        self.addmod_t_v01(2, true);
        self.drop(V::T);
    }

    // ------------------------------------------------------------------ v0.2 schedule

    /// `v = (v + c)^5 mod p` with the modulus copies placed first: 51 gas (v0.1: 54).
    fn add_sbox(&mut self, v: V, c: &Fr) {
        self.bring_top(v);
        self.push_fr(c);
        self.add(); // [x]
        self.dup(V::P);
        self.dup(V::P); // [x, P, P]
        self.dup_n(3);
        self.dup_n(1); // [x, P, P, x, x]
        self.modop(MULMOD); // [x, P, x^2]
        self.dup_n(1);
        self.modop(MULMOD); // [x, x^4]
        self.dup(V::P);
        self.swap(2); // [P, x^4, x]
        self.modop(MULMOD); // [x^5]
        self.name_top(v);
    }

    /// `v = (v (+ v) + T) mod p`, consuming the old v (no POP): 20 gas, 26 doubled.
    fn addmod_t(&mut self, v: V, double: bool) {
        self.bring_top(v);
        if double {
            self.dup_n(1);
            self.add();
        }
        self.dup(V::P);
        self.swap(1);
        self.dup(V::T);
        self.modop(ADDMOD);
        self.name_top(v);
    }

    /// External matrix circ(2, 1, 1), every word reduced.
    fn mat_ext(&mut self) {
        self.sum();
        for i in 0..3 {
            self.addmod_t(V::S(i), false);
        }
        self.drop(V::T);
    }

    /// Internal matrix J + diag(1, 1, 2): `s1, s2` reduced, `s0 = x + T` left < 4p.
    fn mat_int(&mut self) {
        self.sum();
        self.addmod_t(V::S(1), false);
        self.addmod_t(V::S(2), true);
        self.bring_top(V::T);
        assert_eq!(self.depth(V::S(0)), 2, "s0 must sit under T");
        self.add();
        self.name_top(V::S(0));
    }

    /// The last external matrix, output word only: `(2 s0 + s1 + s2) mod p`.
    fn mat_ext_out0(&mut self) {
        self.dup(V::P);
        self.dup(V::S(1));
        self.dup(V::S(0));
        self.add();
        self.dup(V::S(0));
        self.add(); // 2 s0 + s1 < 3p
        self.dup(V::S(2));
        self.modop(ADDMOD);
        self.name_top(V::T); // the output word (no T is live in the last round)
    }

    /// Reverts unless CALLDATASIZE == 96 and every input word is < p.
    fn canonical_check(&mut self) {
        for i in 0..3 {
            self.dup(V::P);
            self.dup(V::S(i));
            self.cmp(LT); // s_i < p
            if i > 0 {
                self.cmp(AND);
            }
        }
        self.push_small(0x60);
        self.code.push(CALLDATASIZE);
        self.st.push((V::Anon, B::K(1)));
        self.cmp(EQ);
        self.cmp(AND);
        // PUSH2 ok; JUMPI; PUSH0 PUSH0 REVERT; ok: JUMPDEST
        let at = self.code.len();
        self.code.extend([PUSH2, 0, 0, JUMPI, PUSH0, PUSH0, REVERT, JUMPDEST]);
        let dest = (at + 7) as u16;
        self.code[at + 1..at + 3].copy_from_slice(&dest.to_be_bytes());
        self.st.pop(); // JUMPI's condition (its destination was never on the symbolic stack)
        for i in 0..3 {
            self.bound_of(V::S(i), B::K(1));
        }
    }
}

fn build(schedule: Schedule) -> Asm {
    let p = params();
    let v2 = schedule == Schedule::V02;
    let mut a = Asm::new(v2);
    a.push_word(P_BE, V::P, B::Mod);
    for (i, off) in [(2usize, 0x40u8), (1, 0x20), (0, 0)] {
        a.calldataload(off, V::S(i));
    }
    if v2 {
        a.canonical_check();
    }
    let (sbox, ext): (fn(&mut Asm, V, &Fr), fn(&mut Asm)) = if v2 {
        (Asm::add_sbox, Asm::mat_ext)
    } else {
        (Asm::add_sbox_v01, Asm::mat_ext_v01)
    };
    ext(&mut a);
    for rc in &p.ext[..4] {
        for (i, c) in rc.iter().enumerate() {
            sbox(&mut a, V::S(i), c);
        }
        ext(&mut a);
    }
    for c in &p.int {
        sbox(&mut a, V::S(0), c);
        if v2 {
            a.mat_int();
        } else {
            a.mat_int_v01();
        }
    }
    let last = p.ext.len() - 1;
    for (r, rc) in p.ext[4..].iter().enumerate() {
        for (i, c) in rc.iter().enumerate() {
            sbox(&mut a, V::S(i), c);
        }
        if v2 && 4 + r == last {
            a.mat_ext_out0();
        } else {
            ext(&mut a);
        }
    }
    a.bring_top(if v2 { V::T } else { V::S(0) });
    a.push_small(0);
    a.code.push(MSTORE);
    a.st.pop();
    a.st.pop();
    a.push_small(0x20);
    a.push_small(0);
    a.code.push(RETURN);
    a
}

/// The pool's hasher runtime bytecode (v0.2).
pub fn runtime_code() -> Vec<u8> {
    build(Schedule::V02).code
}

/// The v0.1 hasher runtime, byte for byte (test and bench use: before/after gas, audit diff).
pub fn runtime_code_v01() -> Vec<u8> {
    build(Schedule::V01).code
}

/// (ADDs emitted, ADDs that take an unchecked calldata word, bounded ADDs that could reach 6p):
/// (n, 0, 0) for v0.2 by construction.
pub fn add_report(schedule: Schedule) -> (usize, usize, usize) {
    let a = build(schedule);
    (a.adds, a.unbounded_adds, a.over_adds)
}

/// Creation code for `rt`: copies the runtime after a 10-byte header and returns it.
pub fn init_code_for(rt: &[u8]) -> Vec<u8> {
    let n = rt.len();
    assert!(n <= 24_576, "EIP-170");
    let mut c = vec![
        PUSH2,
        (n >> 8) as u8,
        n as u8,
        DUP1,
        PUSH1,
        10,
        PUSH0,
        CODECOPY,
        PUSH0,
        RETURN,
    ];
    assert_eq!(c.len(), 10);
    c.extend(rt);
    c
}

/// Creation code of the pool's hasher (v0.2).
pub fn init_code() -> Vec<u8> {
    init_code_for(&runtime_code())
}

/// Creation code of the v0.1 hasher (test and bench use).
pub fn init_code_v01() -> Vec<u8> {
    init_code_for(&runtime_code_v01())
}

/// Test vectors for auditors and the forge suite (`contracts/test/golden/`): JSON with the
/// field, the parameters' provenance, random and edge-case vectors, and inputs that must revert.
pub fn vectors_json(n_random: usize, seed: u64) -> String {
    use ark_ff::UniformRand;
    use ark_std::rand::{rngs::StdRng, SeedableRng};
    let hx = |x: &Fr| format!("\"0x{}\"", hex(&x.into_bigint().to_bytes_be()));
    let out = |a: &Fr, b: &Fr, t: &Fr| crate::hash::permute([*a, *b, *t])[0];
    let mut rng = StdRng::seed_from_u64(seed);
    let mut rows = vec![];
    for _ in 0..n_random {
        let (a, b, t) = (Fr::rand(&mut rng), Fr::rand(&mut rng), Fr::rand(&mut rng));
        rows.push((a, b, t));
    }
    for tag in 0..8u64 {
        rows.push((Fr::rand(&mut rng), Fr::rand(&mut rng), Fr::from(tag)));
    }
    let e = edge_values();
    for x in &e {
        for y in &e {
            for z in &e {
                rows.push((*x, *y, *z));
            }
        }
    }
    let col = |f: &dyn Fn(&(Fr, Fr, Fr)) -> String| {
        rows.iter().map(f).collect::<Vec<_>>().join(",")
    };
    let p_hex = hex(&P_BE);
    let bad: Vec<String> = noncanonical_words()
        .iter()
        .map(|w| format!("\"0x{}\"", hex(w)))
        .collect();
    format!(
        "{{\n\"format\": \"p00rtal-poseidon2-t3-vectors/1\",\n\
         \"note\": \"GENERATED by crates/p00r-pool-circuit (cargo run --release --bin gen); do not edit. Local testing only.\",\n\
         \"permutation\": \"Poseidon2, BN254 scalar field, t = 3, R_F = 8, R_P = 56, x^5 S-box, HorizenLabs constants (src/p2_constants.rs), checked against taceo-poseidon2 0.2.1\",\n\
         \"output\": \"Poseidon2([a, b, tag])[0]\",\n\
         \"p\": \"0x{p_hex}\",\n\
         \"seed\": {seed},\n\
         \"count\": {},\n\
         \"a\": [{}],\n\"b\": [{}],\n\"tag\": [{}],\n\"out\": [{}],\n\
         \"must_revert_words\": [{}],\n\
         \"must_revert_rule\": \"the hasher reverts with empty data if any of a, b, tag is one of these words (each >= p), or if calldata is not exactly 96 bytes\"\n}}\n",
        rows.len(),
        col(&|r| hx(&r.0)),
        col(&|r| hx(&r.1)),
        col(&|r| hx(&r.2)),
        col(&|r| hx(&out(&r.0, &r.1, &r.2))),
        bad.join(",")
    )
}

fn hex(b: &[u8]) -> String {
    let mut v = vec![0u8; 32usize.saturating_sub(b.len())];
    v.extend(b);
    v.iter().map(|x| format!("{x:02x}")).collect()
}

/// Canonical edge values: 0, 1, 2, (p-1)/2, 2^128, p-2, p-1.
pub fn edge_values() -> Vec<Fr> {
    let m = -Fr::from(1u64);
    vec![
        Fr::from(0u64),
        Fr::from(1u64),
        Fr::from(2u64),
        m * ark_ff::Field::inverse(&Fr::from(2u64)).unwrap(), // (p-1)/2
        Fr::from(1u128 << 127) * Fr::from(2u64),
        m - Fr::from(1u64),
        m,
    ]
}

/// Words >= p (big-endian): p, p + 1, 2p - 1, 2p, 5p, 2^255, 2^256 - 1.
pub fn noncanonical_words() -> Vec<[u8; 32]> {
    use ark_ff::BigInt;
    let p = Fr::MODULUS;
    let mul = |k: u64| {
        let mut acc = BigInt::<4>::from(0u64);
        for _ in 0..k {
            assert!(!acc.add_with_carry(&p));
        }
        acc
    };
    let add1 = |mut x: BigInt<4>, d: i64| {
        if d >= 0 {
            assert!(!x.add_with_carry(&BigInt::from(d as u64)));
        } else {
            assert!(!x.sub_with_borrow(&BigInt::from((-d) as u64)));
        }
        x
    };
    let mut top = BigInt::<4>::from(0u64);
    top.0[3] = 1 << 63;
    let max = BigInt::<4>([u64::MAX; 4]);
    [
        p,
        add1(p, 1),
        add1(mul(2), -1),
        mul(2),
        mul(5),
        top,
        max,
    ]
    .iter()
    .map(|w| w.to_bytes_be().try_into().unwrap())
    .collect()
}

/// A minimal interpreter for exactly the opcodes above, with their static gas (test use).
#[cfg(test)]
pub(crate) mod interp {
    use super::*;
    use ark_ff::BigInt;

    type W = BigInt<4>;

    pub struct Out {
        pub data: Vec<u8>,
        pub gas: u64,
        pub reverted: bool,
    }

    pub fn from_be(b: &[u8]) -> W {
        let mut l = [0u64; 4];
        for (i, limb) in l.iter_mut().enumerate() {
            let s = 32 - 8 * (i + 1);
            *limb = u64::from_be_bytes(b[s..s + 8].try_into().unwrap());
        }
        BigInt::new(l)
    }
    fn to_fr(w: &W) -> Fr {
        Fr::from_le_bytes_mod_order(&w.to_bytes_le())
    }
    fn word(b: bool) -> W {
        W::from(b as u64)
    }

    /// JUMPDEST analysis: a 0x5b byte is a destination only outside PUSH data.
    fn jumpdests(code: &[u8]) -> Vec<bool> {
        let mut ok = vec![false; code.len()];
        let mut i = 0;
        while i < code.len() {
            let op = code[i];
            if op == JUMPDEST {
                ok[i] = true;
            }
            i += 1 + if (0x60..=0x7f).contains(&op) {
                (op - 0x5f) as usize
            } else {
                0
            };
        }
        ok
    }

    /// Runs `code` with `calldata`, asserting that no ADD wraps (the lazy-reduction bound).
    pub fn run(code: &[u8], calldata: &[u8]) -> (Vec<u8>, u64) {
        let o = run_with(code, calldata, true);
        assert!(!o.reverted, "unexpected revert");
        (o.data, o.gas)
    }

    /// `assert_no_wrap = false` lets ADD wrap mod 2^256, as the EVM does (non-canonical tests).
    pub fn run_with(code: &[u8], calldata: &[u8], assert_no_wrap: bool) -> Out {
        let dests = jumpdests(code);
        let mut st: Vec<W> = vec![];
        let mut mem = vec![0u8; 0];
        let mut gas = 0u64;
        let mut pc = 0;
        let word_at = |x: usize, cd: &[u8]| {
            let mut b = [0u8; 32];
            for (i, v) in b.iter_mut().enumerate() {
                *v = *cd.get(x + i).unwrap_or(&0);
            }
            from_be(&b)
        };
        let usize_of = |w: &W| w.0[0] as usize;
        let grow = |mem: &mut Vec<u8>, gas: &mut u64, end: usize| {
            let old = mem.len().div_ceil(32) as u64;
            let new = end.div_ceil(32) as u64;
            if new > old {
                let c = |w: u64| 3 * w + w * w / 512;
                *gas += c(new) - c(old);
                mem.resize(new as usize * 32, 0);
            }
        };
        loop {
            let op = code[pc];
            pc += 1;
            assert!(st.len() <= 1024, "stack overflow");
            match op {
                PUSH0 => {
                    gas += 2;
                    st.push(W::from(0u64));
                }
                0x60..=0x7f => {
                    let n = (op - 0x5f) as usize;
                    let mut b = [0u8; 32];
                    b[32 - n..].copy_from_slice(&code[pc..pc + n]);
                    pc += n;
                    gas += 3;
                    st.push(from_be(&b));
                }
                0x80..=0x8f => {
                    gas += 3;
                    let d = (op - 0x7f) as usize;
                    st.push(st[st.len() - d]);
                }
                0x90..=0x9f => {
                    gas += 3;
                    let n = (op - 0x8f) as usize;
                    let l = st.len();
                    st.swap(l - 1, l - 1 - n);
                }
                POP => {
                    gas += 2;
                    st.pop().unwrap();
                }
                ADD => {
                    gas += 3;
                    let mut a = st.pop().unwrap();
                    let b = st.pop().unwrap();
                    let carry = a.add_with_carry(&b);
                    assert!(
                        !(assert_no_wrap && carry),
                        "ADD wrapped: lazy reduction bound broken"
                    );
                    st.push(a);
                }
                ADDMOD | MULMOD => {
                    gas += 8;
                    let a = to_fr(&st.pop().unwrap());
                    let b = to_fr(&st.pop().unwrap());
                    let n = st.pop().unwrap();
                    assert_eq!(n, from_be(&P_BE), "modulus must be p");
                    st.push((if op == ADDMOD { a + b } else { a * b }).into_bigint());
                }
                LT => {
                    gas += 3;
                    let a = st.pop().unwrap();
                    let b = st.pop().unwrap();
                    st.push(word(a < b));
                }
                EQ => {
                    gas += 3;
                    let a = st.pop().unwrap();
                    let b = st.pop().unwrap();
                    st.push(word(a == b));
                }
                AND => {
                    gas += 3;
                    let a = st.pop().unwrap();
                    let b = st.pop().unwrap();
                    st.push(BigInt::new([
                        a.0[0] & b.0[0],
                        a.0[1] & b.0[1],
                        a.0[2] & b.0[2],
                        a.0[3] & b.0[3],
                    ]));
                }
                CALLDATALOAD => {
                    gas += 3;
                    let x = usize_of(&st.pop().unwrap());
                    st.push(word_at(x, calldata));
                }
                CALLDATASIZE => {
                    gas += 2;
                    st.push(W::from(calldata.len() as u64));
                }
                JUMPI => {
                    gas += 10;
                    let dst = usize_of(&st.pop().unwrap());
                    let cond = st.pop().unwrap();
                    if !cond.is_zero() {
                        assert!(dests.get(dst) == Some(&true), "bad jump destination");
                        pc = dst;
                    }
                }
                JUMPDEST => gas += 1,
                MSTORE => {
                    gas += 3;
                    let off = usize_of(&st.pop().unwrap());
                    let v = st.pop().unwrap();
                    grow(&mut mem, &mut gas, off + 32);
                    mem[off..off + 32].copy_from_slice(&v.to_bytes_be());
                }
                CODECOPY => {
                    let dst = usize_of(&st.pop().unwrap());
                    let src = usize_of(&st.pop().unwrap());
                    let n = usize_of(&st.pop().unwrap());
                    gas += 3 + 3 * n.div_ceil(32) as u64;
                    grow(&mut mem, &mut gas, dst + n);
                    for i in 0..n {
                        mem[dst + i] = *code.get(src + i).unwrap_or(&0);
                    }
                }
                RETURN | REVERT => {
                    let off = usize_of(&st.pop().unwrap());
                    let n = usize_of(&st.pop().unwrap());
                    grow(&mut mem, &mut gas, off + n);
                    return Out {
                        data: mem[off..off + n].to_vec(),
                        gas,
                        reverted: op == REVERT,
                    };
                }
                _ => panic!("opcode {op:#04x} not in the hasher's set"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::{h, permute};
    use ark_ff::{BigInt, UniformRand};
    use ark_std::rand::{rngs::StdRng, Rng, SeedableRng};

    fn calldata(a: Fr, b: Fr, tag: Fr) -> Vec<u8> {
        let mut c = vec![];
        for x in [a, b, tag] {
            c.extend(x.into_bigint().to_bytes_be());
        }
        c
    }
    fn be(x: Fr) -> Vec<u8> {
        x.into_bigint().to_bytes_be()
    }

    #[test]
    fn modulus_bounds() {
        // 5p < 2^256 < 6p: the K_MAX the static check uses.
        let p = Fr::MODULUS;
        let mut acc = BigInt::<4>::from(0u64);
        for k in 1..=6u32 {
            let carry = acc.add_with_carry(&p);
            assert_eq!(carry, k == 6, "k = {k}");
        }
        assert_eq!(K_MAX, 5);
        assert_eq!(interp::from_be(&P_BE), p);
    }

    #[test]
    fn v01_bytes_are_unchanged() {
        // The v0.1 hasher as deployed by BENCH-private-pool-v0.1 (5,287 B, 9,708 gas).
        let rt = runtime_code_v01();
        assert_eq!(rt.len(), 5_287);
        let mut k = tiny_keccak::Keccak::v256();
        let mut d = [0u8; 32];
        tiny_keccak::Hasher::update(&mut k, &rt);
        tiny_keccak::Hasher::finalize(k, &mut d);
        assert_eq!(
            hex(&d),
            "5d413660b21845a8069680eab9d0402a9c220caa57a567f5a19d126b0b4cf709",
            "keccak256 of the v0.1 runtime (Poseidon2T3Code.INIT at 4b1ea9b, minus its 10-byte header)"
        );
        let (_, g) = interp::run(&rt, &calldata(Fr::from(1u64), Fr::from(2u64), Fr::from(1u64)));
        assert_eq!(g, 9_708);
    }

    /// v0.2 against the Rust permutation: 20,000 random (a, b, tag) over the whole field, every
    /// pool tag, and all 343 triples of the canonical edge values. Also v0.1 on the same inputs.
    #[test]
    fn v02_matches_rust_poseidon2() {
        let (rt, rt1) = (runtime_code(), runtime_code_v01());
        let mut rng = StdRng::seed_from_u64(42);
        let mut gas = (0, 0);
        for i in 0..20_000u64 {
            let (a, b) = (Fr::rand(&mut rng), Fr::rand(&mut rng));
            let t = if i % 2 == 0 {
                Fr::from(i % 8)
            } else {
                Fr::rand(&mut rng)
            };
            let want = be(permute([a, b, t])[0]);
            let (out, g) = interp::run(&rt, &calldata(a, b, t));
            assert_eq!(out, want, "v0.2 case {i}");
            if i < 2_000 {
                let (out1, g1) = interp::run(&rt1, &calldata(a, b, t));
                assert_eq!(out1, want, "v0.1 case {i}");
                gas.1 = g1;
            }
            gas.0 = g;
        }
        let e = edge_values();
        for x in &e {
            for y in &e {
                for z in &e {
                    let (out, _) = interp::run(&rt, &calldata(*x, *y, *z));
                    assert_eq!(out, be(permute([*x, *y, *z])[0]));
                }
            }
        }
        assert_eq!(
            interp::run(&rt, &calldata(Fr::from(3u64), Fr::from(4u64), Fr::from(1u64))).0,
            be(h(Fr::from(3u64), Fr::from(4u64), 1))
        );
        assert!(gas.0 < gas.1, "v0.2 {} vs v0.1 {}", gas.0, gas.1);
        eprintln!(
            "hasher v0.2 runtime {} B, execution gas {}; v0.1 {} B, {}",
            rt.len(),
            gas.0,
            rt1.len(),
            gas.1
        );
    }

    /// Every input word >= p, in any position, and any calldata length other than 96 bytes,
    /// makes v0.2 revert with empty data.
    #[test]
    fn v02_rejects_noncanonical_and_bad_length() {
        let rt = runtime_code();
        let ok = calldata(Fr::from(5u64), Fr::from(6u64), Fr::from(1u64));
        let mut rng = StdRng::seed_from_u64(7);
        let mut words = noncanonical_words();
        for _ in 0..200 {
            // Random words in [p, 2^256).
            let mut w = [0u8; 32];
            rng.fill(&mut w[..]);
            if interp::from_be(&w) >= Fr::MODULUS {
                words.push(w);
            }
        }
        let mut n = 0;
        for w in &words {
            for pos in 0..3 {
                let mut c = ok.clone();
                c[32 * pos..32 * pos + 32].copy_from_slice(w);
                let o = interp::run_with(&rt, &c, false);
                assert!(o.reverted && o.data.is_empty(), "word in slot {pos}");
                n += 1;
            }
        }
        assert!(n >= 3 * 7);
        for len in [0usize, 1, 32, 64, 95, 97, 128, 160] {
            let mut c = ok.clone();
            c.resize(len, 0);
            let o = interp::run_with(&rt, &c, false);
            assert!(o.reverted, "calldata length {len}");
        }
        // p - 1 is canonical and accepted in every slot.
        let m = -Fr::from(1u64);
        let (out, _) = interp::run(&rt, &calldata(m, m, m));
        assert_eq!(out, be(permute([m, m, m])[0]));
    }

    /// The latent v0.1 behaviour on non-canonical words (the v0.1 pool never passes one): when
    /// the three words sum below 2^256 it hashes the reduced inputs; when they wrap it returns
    /// a hash of something else. v0.2 reverts on both.
    #[test]
    fn v01_noncanonical_behaviour_is_documented() {
        let rt1 = runtime_code_v01();
        let p = Fr::MODULUS;
        let mut p_plus_5 = p;
        p_plus_5.add_with_carry(&BigInt::from(5u64));
        let mut c = calldata(Fr::from(0u64), Fr::from(6u64), Fr::from(1u64));
        c[..32].copy_from_slice(&p_plus_5.to_bytes_be());
        let o = interp::run_with(&rt1, &c, false);
        assert_eq!(o.data, be(permute([Fr::from(5u64), Fr::from(6u64), Fr::from(1u64)])[0]));
        let max = [0xffu8; 32];
        let mut c = vec![];
        c.extend(max);
        c.extend(max);
        c.extend(Fr::from(1u64).into_bigint().to_bytes_be());
        let o = interp::run_with(&rt1, &c, false);
        let reduced = Fr::from_be_bytes_mod_order(&max);
        assert_ne!(o.data, be(permute([reduced, reduced, Fr::from(1u64)])[0]));
        assert!(interp::run_with(&runtime_code(), &c, false).reverted);
    }

    /// The static bound proof: v0.2 has no ADD that can wrap for any input that passed the
    /// check (the generator would have panicked); v0.1's unchecked ADDs are exactly those that
    /// touch calldata words.
    #[test]
    fn static_add_bounds() {
        let (n2, u2, o2) = add_report(Schedule::V02);
        assert_eq!((u2, o2), (0, 0));
        let (n1, u1, o1) = add_report(Schedule::V01);
        assert_eq!(o1, 0, "v0.1's bounded ADDs also stay < 5p");
        assert!(u1 > 0 && u1 < n1);
        eprintln!("ADDs: v0.2 {n2} (0 unbounded); v0.1 {n1} ({u1} take an unchecked calldata word)");
    }

    #[test]
    fn init_code_returns_runtime() {
        for (init, rt) in [
            (init_code(), runtime_code()),
            (init_code_v01(), runtime_code_v01()),
        ] {
            let (out, _) = interp::run(&init, &[]);
            assert_eq!(out, rt);
            assert_ne!(out[0], 0xef, "EIP-3541");
        }
    }

    #[test]
    fn vectors_json_is_consistent() {
        let j = vectors_json(4, 1);
        assert!(j.contains("\"count\": 355"));
        assert!(j.contains(&format!("\"0x{}\"", hex(&P_BE))));
    }
}
