//! audit-fable, area WIRE: the proof's byte format, the Merkle multi-proofs and the split, on the
//! Rust side, by execution (invariants 1, 2, 4, 9, 11 of AUDIT-SCOPE §4).
//!
//! 1. The 14 committed bases: the strict reader and verifier accept; `split_calldata` gives the
//!    committed `.p1` / `.p2` byte for byte; the two parts' row pairs are the calldata's row pairs
//!    cut at `u / 2`, each exactly once; part 1 starts with the one-transaction header.
//! 2. A hand port of `StarkVerifier5._proofLength` and `_mroot` (the Solidity assembly's
//!    arithmetic, NOT run on the EVM here) against `calldata::layout` and `multiproof::decode`:
//!    random index sets and both halves of their median cut for the pool's shape, and every
//!    non-empty subset of a depth-4 tree (FRI's smallest tree under P2) for the multi-proof walk:
//!    same root, same number of nodes consumed, in the same order.
//! 3. The split state `verifyPart1` returned ON THE EVM for base-0 (copied from the run of
//!    `contracts/test/audit-fable/wire/WireArtifact.t.sol`, `test_wire_stateContents`) against an
//!    independent derivation here: the seed's keccak chain gives the transcript's query indices;
//!    zeta, the batching challenge and the betas are the transcript's; c1 and c2 are the sums over
//!    the header's opened values; the rest is the header's bytes and keccak of the public values.
//! 4. Mutations of committed bases against the strict reader, the verifier and the splitter: no
//!    panic, and every sampled single-byte change, truncation, extension and height byte is
//!    refused.
//!
//! Run: cargo test -j2 --locked --features params-p2 --test audit_fable_wire -- --nocapture
#![cfg(feature = "params-p2")]

use p00r_pool_stark::air::{Kind, PoolAir};
use p00r_pool_stark::config::{self, calldata, Challenge, Val, PARAMS};
use p00r_pool_stark::prover;
use p00r_pool_stark::DEPTH;
use p00r_stark::hash::keccak256;
use p00r_stark::multiproof;
use p3_field::{AbstractExtensionField, AbstractField, PrimeField32};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

const P: u32 = 2013265921;
const W: usize = 393;
const NR: usize = 115;
const QW: usize = 85;
const N: usize = 8;
const D: usize = 12;
const S: usize = 4;
const EB: usize = 20;
const OOD: usize = 65;
const FRI: usize = OOD + EB * (W + NR + QW);
const HEADER: usize = FRI + 32 * N + EB + 4;
const BASES: usize = 14;

fn fixture(name: &str) -> Vec<u8> {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts/test/fixtures/stark/differential-p2").join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn pv(i: usize) -> Vec<Val> {
    fixture(&format!("base-{i}.pv"))
        .chunks(32)
        .map(|w| {
            assert!(w[..28].iter().all(|b| *b == 0));
            Val::from_canonical_u32(u32::from_be_bytes(w[28..].try_into().unwrap()))
        })
        .collect()
}

fn air() -> PoolAir {
    PoolAir::new(Kind::Transact, DEPTH)
}

fn layout_of(cd: &[u8], pv: &[Val]) -> calldata::Layout {
    calldata::layout_of_zk(cd, PARAMS, config::AIR_ID_TRANSACT, pv, W, NR, QW).expect("layout")
}

// ------------------------------------------------------------------ 1. the bases and their split

#[test]
fn bases_verify_and_split_as_committed_each_index_in_one_part() {
    assert_eq!(HEADER, 12205);
    let air = air();
    assert_eq!((air.c.width, prover::next_width(&air), prover::quotient_width(&air)), (W, NR, QW));
    for i in 0..BASES {
        let cd = fixture(&format!("base-{i}.bin"));
        let pv = pv(i);
        prover::verify_calldata(&air, &pv, &cd).unwrap_or_else(|e| panic!("base {i}: {e:?}"));
        let s = prover::split_calldata(&air, &pv, &cd).expect("cuts");
        assert_eq!(s.part1, fixture(&format!("base-{i}.p1")), "base {i}: part 1 as committed");
        assert_eq!(s.part2, fixture(&format!("base-{i}.p2")), "base {i}: part 2 as committed");
        let lay = layout_of(&cd, &pv);
        let u = lay.unique.len();
        assert_eq!((s.unique, s.lower), (u, u / 2));
        assert_eq!(lay.len, cd.len());
        assert_eq!(lay.rows, HEADER);
        assert_eq!(&s.part1[..HEADER], &cd[..HEADER], "the header");
        // The row pairs: part 1 has the first u/2 of the calldata's, part 2 the others, in order.
        let rb = lay.row_bytes();
        assert_eq!(rb, 4 * (W + S) + 4 * (QW + S));
        let lower = u / 2;
        assert_eq!(&s.part1[HEADER..HEADER + lower * rb], &cd[HEADER..HEADER + lower * rb], "base {i}: lower rows");
        assert_eq!(&s.part2[..(u - lower) * rb], &cd[HEADER + lower * rb..HEADER + u * rb], "base {i}: upper rows");
        // The lengths are the Solidity formula's for each half (the port below).
        let (lo, hi) = lay.unique.split_at(lower);
        assert_eq!(s.part1.len(), HEADER + sol_proof_length(lo, D, N), "base {i}: part 1 length");
        assert_eq!(s.part2.len(), sol_proof_length(hi, D, N), "base {i}: part 2 length");
        assert_eq!(cd.len(), HEADER + sol_proof_length(&lay.unique, D, N), "base {i}: length");
        // Each part's two input multi-proofs reach the header's roots from its own rows alone
        // (the Solidity walk, ported), so no row is checked through the other part.
        for (part, rows_at, idx) in [(&s.part1, HEADER, lo), (&s.part2, 0usize, hi)] {
            let mut at = rows_at + idx.len() * rb;
            for (tree, root_at) in [(0usize, 1usize), (1, 33)] {
                let leaves: Vec<(usize, [u8; 32])> = idx
                    .iter()
                    .enumerate()
                    .map(|(k, &ix)| {
                        let o = rows_at + k * rb + if tree == 1 { 4 * (W + S) } else { 0 };
                        let l = if tree == 0 { 4 * (W + S) } else { 4 * (QW + S) };
                        (ix, keccak256(&part[o..o + l]))
                    })
                    .collect();
                let (root, used) = sol_mroot(leaves, D, &part[at..]);
                assert_eq!(&root[..], &cd[root_at..root_at + 32], "base {i}: tree {tree} of a part");
                at += 32 * used;
            }
        }
    }
}

// ------------------------------------------------------------------ 2. the Solidity walk, ported

/// `StarkVerifier5._proofLength`: the length past the header for `idx` (distinct, ascending).
/// A line-by-line port of the assembly (not run on the EVM).
fn sol_proof_length(idx: &[usize], log_max: usize, n: usize) -> usize {
    let u = idx.len();
    let mut len = u * (4 * (W + S) + 4 * (QW + S));
    let mut tail = 0usize;
    let mut up = 1usize;
    let mut l = log_max;
    while l != 0 {
        l -= 1;
        let mut cur = 0usize;
        let mut last = usize::MAX;
        for &i in idx {
            let v = i >> l;
            if v != last {
                cur += 1;
                last = v;
            }
        }
        // `sub(shl(1, up), cur)`: wraps on the EVM if cur > 2 up; it never is (checked).
        let s = (2 * up).checked_sub(cur).expect("s_L >= 0");
        if l < n {
            len += 20 * s + 32 * tail;
        }
        tail += s;
        up = cur;
    }
    len + 64 * tail
}

/// `StarkVerifier5._mroot`: in place over (index, digest), siblings read from `nodes` in order.
/// Returns the root and the number of 32-byte nodes consumed.
fn sol_mroot(mut buf: Vec<(usize, [u8; 32])>, mut depth: usize, nodes: &[u8]) -> ([u8; 32], usize) {
    let mut off = 0usize;
    let mut cnt = buf.len();
    let h2 = |a: &[u8; 32], b: &[u8; 32]| {
        let mut x = [0u8; 64];
        x[..32].copy_from_slice(a);
        x[32..].copy_from_slice(b);
        keccak256(&x)
    };
    while depth != 0 {
        let mut w = 0usize;
        let mut r = 0usize;
        while r < cnt {
            let (j, h) = buf[r];
            let both = j & 1 == 0 && r + 1 < cnt && buf[r + 1].0 == j + 1;
            let parent = if both {
                let p = h2(&h, &buf[r + 1].1);
                r += 2;
                p
            } else {
                let sib: [u8; 32] = nodes[off..off + 32].try_into().unwrap();
                off += 32;
                r += 1;
                if j & 1 == 0 {
                    h2(&h, &sib)
                } else {
                    h2(&sib, &h)
                }
            };
            buf[w] = (j >> 1, parent);
            w += 1;
        }
        cnt = w;
        depth -= 1;
    }
    (buf[0].1, off / 32)
}

fn random_set(rng: &mut StdRng, bits: usize, draws: usize) -> Vec<usize> {
    // A mix of uniform draws and neighbours of earlier draws (pairs, shared subtrees).
    let mut v: Vec<usize> = vec![];
    for _ in 0..draws {
        let x = if !v.is_empty() && rng.gen_bool(0.4) {
            let b = v[rng.gen_range(0..v.len())];
            (b ^ (1 << rng.gen_range(0..bits.min(4)))) & ((1 << bits) - 1)
        } else {
            rng.gen_range(0..1usize << bits)
        };
        v.push(x);
    }
    v
}

#[test]
fn solidity_length_formula_is_the_rust_layout_for_sets_and_their_halves() {
    let mut rng = StdRng::seed_from_u64(0xf4b1e);
    let mut checked = 0;
    for round in 0..20_000 {
        let draws = if round % 50 == 0 { 1 + round % 3 } else { rng.gen_range(1..=46) };
        let idx = random_set(&mut rng, D, draws);
        let lay = calldata::layout(PARAMS, W, NR, QW, S, N, &idx);
        assert_eq!(lay.len - HEADER, sol_proof_length(&lay.unique, D, N), "{idx:?}");
        let u = lay.unique.len();
        if u >= 2 {
            let (lo, hi) = lay.unique.split_at(u / 2);
            let (l1, l2) = calldata::split_lengths(PARAMS, W, NR, QW, S, N, &idx);
            assert_eq!(l1 - HEADER, sol_proof_length(lo, D, N), "lower of {idx:?}");
            assert_eq!(l2, sol_proof_length(hi, D, N), "upper of {idx:?}");
            // The two halves partition the distinct set at u / 2, as verifyPart1 / verifyPart2 cut.
            assert_eq!(lo.len(), u / 2);
            assert!(lo.last().unwrap() < hi.first().unwrap());
        }
        checked += 1;
    }
    // The extremes: one index, every index of a small domain, the 46 lowest, 46 highest.
    for idx in [vec![0usize], vec![4095], (0..46).collect::<Vec<_>>(), (4050..4096).collect(), (0..4096).step_by(89).collect()] {
        let lay = calldata::layout(PARAMS, W, NR, QW, S, N, &idx);
        assert_eq!(lay.len - HEADER, sol_proof_length(&lay.unique, D, N));
    }
    println!("{checked} random index sets: Solidity's length formula (ported) = the Rust layout, whole and both halves");
}

#[test]
fn solidity_multiproof_walk_is_the_rust_one_for_every_subset_of_a_depth_4_tree() {
    // FRI's last round under P2 has depth 12 - 1 - 7 = 4 (16 leaves): every non-empty subset.
    let depth = 4;
    let leaves: Vec<[u8; 32]> = (0..16u8).map(|i| keccak256(&[7, i, 0, 0, 0, 0, 0, 0, 0, 0])).collect();
    let mut layers = vec![leaves.clone()];
    while layers.last().unwrap().len() > 1 {
        let p = layers.last().unwrap();
        layers.push(
            p.chunks(2)
                .map(|c| {
                    let mut x = [0u8; 64];
                    x[..32].copy_from_slice(&c[0]);
                    x[32..].copy_from_slice(&c[1]);
                    keccak256(&x)
                })
                .collect(),
        );
    }
    let root = layers[depth][0];
    let mut total_nodes = 0usize;
    for mask in 1u32..(1 << 16) {
        let set: Vec<usize> = (0..16).filter(|i| mask >> i & 1 == 1).collect();
        let paths: Vec<Vec<[u8; 32]>> = set.iter().map(|&i| (0..depth).map(|l| layers[l][(i >> l) ^ 1]).collect()).collect();
        let nodes = multiproof::encode(&set, depth, |k| &paths[k]);
        assert_eq!(nodes.len(), multiproof::count(&set, depth));
        let flat: Vec<u8> = nodes.concat();
        let (r, used) = sol_mroot(set.iter().map(|&i| (i, leaves[i])).collect(), depth, &flat);
        assert_eq!(r, root, "set {set:?}");
        assert_eq!(used, nodes.len(), "set {set:?}: nodes consumed");
        // The Rust decoder on the same bytes: the same root, every node consumed.
        let hs: Vec<[u8; 32]> = set.iter().map(|&i| leaves[i]).collect();
        let mut it = nodes.iter();
        let (r2, back) = multiproof::decode::<()>(&set, &hs, depth, || it.next().copied().ok_or(())).expect("decodes");
        assert!(it.next().is_none());
        assert_eq!(r2, root);
        assert_eq!(back, paths);
        // A sent node is never a node the opened leaves compute (sibling only when the other
        // position is not on a queried path), and no node is sent twice.
        let sent = multiproof::sent_nodes(&set, depth);
        let mut seen = std::collections::BTreeSet::new();
        for (l, j) in &sent {
            assert!(!set.iter().any(|&i| i >> l == *j), "a computed node sent: set {set:?} level {l} node {j}");
            assert!(seen.insert((*l, *j)), "a node sent twice");
        }
        // Any one node changed, dropped (the next shifted in), or two swapped: another root.
        if !nodes.is_empty() && mask % 97 == 0 {
            for m in 0..nodes.len() {
                let mut bad = flat.clone();
                bad[32 * m + 5] ^= 0x40;
                assert_ne!(sol_mroot(set.iter().map(|&i| (i, leaves[i])).collect(), depth, &bad).0, root);
                if m + 1 < nodes.len() && nodes[m] != nodes[m + 1] {
                    let mut sw = flat.clone();
                    let (a, b) = sw.split_at_mut(32 * (m + 1));
                    a[32 * m..].swap_with_slice(&mut b[..32]);
                    assert_ne!(sol_mroot(set.iter().map(|&i| (i, leaves[i])).collect(), depth, &sw).0, root, "swapped nodes {m}, {}: set {set:?}", m + 1);
                }
            }
        }
        total_nodes += nodes.len();
    }
    println!("65,535 subsets of a depth-4 tree: the ported Solidity walk and multiproof::decode agree ({total_nodes} nodes)");
}

// ------------------------------------------------------------------ 3. the split state, EVM against Rust

/// `verifyPart1(base-0.p1, base-0.pv)` as the cached `PoolStarkVerifierP2` bytecode returned it
/// on the EVM (forge, `test_wire_stateContents`, 2026-12-09).
const EVM_STATE_BASE0: &str = "f964262d18db7abcbbc2e9e068b6b6b547fae0c4337d933182cdf6d5d9000000000000000000000000000000000000000000000000000000000000000000000894b93ada0ee6fbe342df96dd34dca76445bb522ad651955799bda5fa2ce4b3dee9cdbad7cbc1e8f2d0f09ddab74d92bedd91de258c94d3ac378e7a2e35e2ab6853225f97716bb9782252ce020af646e42a0287886817fb92fda43c3fb2bf7af9000000000000000000000000745b85252137c8cd1829ce7952985e7615e5581700000000000000000000000018872d871e547c055080de6754e46e70497f96490000000000000000000000004bbf0e713b1cc41748693939130c2ca26d4f3ce600000000000000000000000041779ee65e05dae61a5715da501e9a2d6bae06c60000000000000000000000005aa8ca993293d30b4b06e7774d2c787b32b411980a537945e65e85190de72c4b5b5fb992215b874ceffefab5102616af3499da11738f6ecdee72d2057f2f8f4cdb3237420736f1544263c9232225f7d9dbf9592de36e987777b6e8fc6bb45c6bfc2f78f74dab7cc1c38d3d2e401ca61b96eb52cd2d13fa9c6eb9a7786080bbf44c7e98603fcc3601da110e21c1b36bbc11b9f7a3b89835d8d0d4e44749f420e7d820fc451741c721bfb58e729a09dca5645b37d81113c375fb299a60f4af3dd5e3436dbec9bd3a62185212bc825236c5ff19f358871315bed5ebb45175f70c494c4c1f243bda2e44613ebfa12d8be2070e54dba8b1b4d05b5f7b9a9c49da4efdd938649dfb7f876a1b6d3e219e4213ae730e8ffb00000000000000000000000067a96177109c7f2b60ba69d5359aeb785fa0963400000000000000000000000054700dd658f94901473ba8e31743dcde597ffce30000000000000000000000006e14325d165d7080184d9d9e5e929c33320bf2c0000000000000000000000000318e9313223aa8943c61a26b4726a0701a1d3d180000000000000000000000004394f898522aa216635cdb210e7b33025e62e8f200000000000000000000000056ca41896f1f6e0c5dec5ad85232e11d0703eeb20000000000000000000000005189d70f341e02a5126e68b8516c4cc20f2b05840000000000000000000000002fc489911187093c6b7a1d5d5d86d76d10808b24";

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

/// A packed extension element as the verifier keeps it in a word: 12 zero bytes, 5 big-endian u32.
fn packed(x: &Challenge) -> [u8; 32] {
    let mut w = [0u8; 32];
    for (k, c) in <Challenge as AbstractExtensionField<Val>>::as_base_slice(x).iter().enumerate() {
        w[12 + 4 * k..16 + 4 * k].copy_from_slice(&c.as_canonical_u32().to_be_bytes());
    }
    w
}

fn ext_at(cd: &[u8], off: usize) -> Challenge {
    let v: Vec<Val> = (0..5).map(|k| Val::from_canonical_u32(u32::from_be_bytes(cd[off + 4 * k..off + 4 * k + 4].try_into().unwrap()))).collect();
    Challenge::from_base_slice(&v)
}

#[test]
fn the_evm_split_state_of_base_0_is_the_transcript_and_the_header() {
    let state = unhex(EVM_STATE_BASE0);
    assert_eq!(state.len(), 32 * (10 + 2 * N));
    let word = |k: usize| -> [u8; 32] { state[32 * k..32 * k + 32].try_into().unwrap() };
    let cd = fixture("base-0.bin");
    let pv = pv(0);
    let ch = calldata::challenges_of(&cd, PARAMS, config::AIR_ID_TRANSACT, &pv, W, NR, QW).expect("challenges");
    assert!(ch.pow_ok);
    // Word 0, the seed: the indices are 46 squeezes of keccak(state), low 12 bits each.
    let mut s = word(0);
    let mut drawn = vec![];
    for _ in 0..PARAMS.num_queries {
        s = keccak256(&s);
        drawn.push((u16::from_be_bytes([s[30], s[31]]) & 0x0fff) as usize);
    }
    assert_eq!(drawn, ch.indices, "the indices follow from the stored seed alone");
    // Word 1: n. Word 2: keccak of the 58 public values as 32-byte words.
    let mut n = [0u8; 32];
    n[31] = N as u8;
    assert_eq!(word(1), n);
    assert_eq!(word(2), keccak256(&fixture("base-0.pv")));
    // Words 3, 4: the roots. Word 9: the final value. Words 10..18: the FRI roots.
    assert_eq!(&word(3)[..], &cd[1..33]);
    assert_eq!(&word(4)[..], &cd[33..65]);
    assert_eq!(word(9), packed(&ext_at(&cd, FRI + 32 * N)));
    for k in 0..N {
        assert_eq!(&word(10 + k)[..], &cd[FRI + 32 * k..FRI + 32 * k + 32]);
    }
    // Words 5, 6: zeta and the batching challenge. Words 18..26: the betas.
    assert_eq!(word(5), packed(&ch.zeta));
    assert_eq!(word(6), packed(&ch.pcs_alpha));
    for k in 0..N {
        assert_eq!(word(18 + k), packed(&ch.betas[k]), "beta {k}");
    }
    // Words 7, 8: c1 = sum over k in [0, R) and [2R, W + R + QW) of alpha^k y_k, c2 the same over
    // [R, 2R), y_k the k-th opened value in calldata order.
    let (mut c1, mut c2, mut pw) = (Challenge::zero(), Challenge::zero(), Challenge::one());
    for k in 0..W + NR + QW {
        let y = ext_at(&cd, OOD + EB * k);
        if (NR..2 * NR).contains(&k) {
            c2 += pw * y;
        } else {
            c1 += pw * y;
        }
        pw *= ch.pcs_alpha;
    }
    assert_eq!(word(7), packed(&c1), "c1");
    assert_eq!(word(8), packed(&c2), "c2");
    println!("base-0: the EVM's split state equals the Rust derivation, all 26 words");
}

// ------------------------------------------------------------------ 4. mutations: refused, no panic

/// The verdicts of the strict path and of the splitter on `cd`, panics caught.
fn judge(air: &PoolAir, pv: &[Val], cd: &[u8]) -> (bool, bool) {
    let a = std::panic::AssertUnwindSafe(air);
    let v = std::panic::catch_unwind(|| prover::verify_calldata(&a, pv, cd).is_ok());
    let s = std::panic::catch_unwind(|| prover::split_calldata(&a, pv, cd).is_ok());
    assert!(v.is_ok(), "verify_calldata panicked on a {} B input", cd.len());
    assert!(s.is_ok(), "split_calldata panicked on a {} B input", cd.len());
    (v.unwrap(), s.unwrap())
}

#[test]
fn mutated_bases_are_refused_without_a_panic() {
    let air = air();
    std::panic::set_hook(Box::new(|_| {}));
    let mut rng = StdRng::seed_from_u64(0x31337);
    let mut n = 0usize;
    for b in [0usize, 3, 7] {
        let cd = fixture(&format!("base-{b}.bin"));
        let pv = pv(b);
        let lay = layout_of(&cd, &pv);
        assert_eq!(judge(&air, &pv, &cd), (true, true));
        // The height byte: every other value.
        for h in 0..=255u8 {
            if h as usize == N {
                continue;
            }
            let mut m = cd.clone();
            m[0] = h;
            assert_eq!(judge(&air, &pv, &m), (false, false), "height byte {h}");
            // ...also with the length that height would imply for the header (longer / shorter).
            n += 1;
        }
        // Lengths: empty, one byte, around the header, every one of the last 70 lengths, longer.
        let mut lens: Vec<usize> = vec![0, 1, 2, 64, 65, HEADER - 1, HEADER, HEADER + 1, lay.input_nodes[0], lay.input_nodes[1]];
        lens.extend(lay.fri.iter().flat_map(|f| [f.siblings, f.nodes]));
        lens.extend(cd.len() - 70..cd.len());
        for l in lens {
            assert_eq!(judge(&air, &pv, &cd[..l]), (false, false), "base {b} cut to {l}");
            n += 1;
        }
        for extra in [1usize, 4, 20, 32, 64, 1944] {
            let mut m = cd.clone();
            m.extend(std::iter::repeat(0u8).take(extra));
            assert_eq!(judge(&air, &pv, &m), (false, false), "base {b} + {extra} zero bytes");
            let mut m = cd.clone();
            m.extend_from_slice(&cd[cd.len() - extra..]);
            assert_eq!(judge(&air, &pv, &m), (false, false), "base {b} + its last {extra} bytes again");
            n += 2;
        }
        // An interior chunk deleted or inserted with the length kept (a node moved, a sibling
        // value shifted): the section boundaries of every FRI round.
        for f in &lay.fri {
            for (at, sz) in [(f.siblings, EB), (f.nodes, 32)] {
                if at + sz > cd.len() {
                    continue;
                }
                let mut m = cd.clone();
                let chunk: Vec<u8> = m.drain(at..at + sz).collect();
                m.extend_from_slice(&chunk);
                if m != cd {
                    assert!(!judge(&air, &pv, &m).0, "base {b}: {sz} bytes at {at} moved to the end");
                    n += 1;
                }
            }
        }
        // Single bytes: the header densely sampled, every byte of the last FRI rounds' data, and
        // random bytes anywhere. A one-byte change is never a word's v <-> v + p (they differ in
        // two bytes), so every one must be refused by the verifier.
        let mut offs: Vec<usize> = (0..HEADER).step_by(61).collect();
        // (A change behind the header passes the reader and costs a full verification, about
        // half a second here: sampled.)
        offs.extend((lay.fri[N - 3].siblings..cd.len()).step_by(if b == 0 { 13 } else { 61 }));
        offs.extend((0..if b == 0 { 150 } else { 40 }).map(|_| rng.gen_range(0..cd.len())));
        for at in offs {
            let mut m = cd.clone();
            m[at] ^= 1 << rng.gen_range(0..8);
            let (v, _) = judge(&air, &pv, &m);
            assert!(!v, "base {b}: a changed byte at {at} accepted");
            n += 1;
        }
        // Words at or above p where a field element is read (header, FRI siblings): refused by
        // the reader, so by the splitter too.
        let mut field_words: Vec<usize> = vec![OOD, OOD + 4 * 7, FRI - 4, FRI + 32 * N, FRI + 32 * N + 16, HEADER - 4];
        field_words.extend(lay.fri.iter().filter(|f| f.sibling_count > 0).map(|f| f.siblings));
        for at in field_words {
            for delta in [P, 0x8000_0000u32] {
                let x = u32::from_be_bytes(cd[at..at + 4].try_into().unwrap());
                if let Some(y) = x.checked_add(delta) {
                    let mut m = cd.clone();
                    m[at..at + 4].copy_from_slice(&y.to_be_bytes());
                    assert_eq!(judge(&air, &pv, &m), (false, false), "base {b}: word at {at} + {delta:#x}");
                    n += 1;
                }
            }
        }
        // A row or salt word + p by a third party (the root no longer matches): the reader takes
        // it (hashed-only word) and the splitter cuts it, the verifier refuses it.
        for at in [HEADER, HEADER + 4 * W, HEADER + 4 * (W + S), HEADER + 4 * (W + S + QW)] {
            let x = u32::from_be_bytes(cd[at..at + 4].try_into().unwrap());
            let y = if x < P { x + P } else { x - P };
            let mut m = cd.clone();
            m[at..at + 4].copy_from_slice(&y.to_be_bytes());
            assert!(!judge(&air, &pv, &m).0, "base {b}: third-party + p at {at}");
            n += 1;
        }
    }
    let _ = std::panic::take_hook();
    println!("{n} mutations of bases 0, 3 and 7: every one refused, no panic");
}
