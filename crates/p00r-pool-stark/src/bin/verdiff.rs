//! verdiff (PQ13 pre-audit hardening, local testing): a differential and mutation corpus for the
//! transact verifier, judged by the Rust verifier here and by `PoolStarkVerifier` in forge
//! (`contracts/test/stark/PoolVerifierDifferential.t.sol`).
//!
//!   verdiff gen OUT_DIR N_PER_KIND SEED
//!       proves N transfers and N withdrawals (distinct notes, amounts, assets and recipients per
//!       k; history 0's two proofs are re-proved until their transcript draws a query index
//!       twice), writes their calldata (base-K.bin) and public values (base-K.pv, 58 x 32-byte
//!       words), derives the structured mutations from SEED, then proves 8 more by a misbehaving
//!       prover (audit v0.12 R-C-L1: row and salt words committed as v + p in its own trees,
//!       `prover::prove_twin_calldata`; class 42, which both sides must accept, and class 43, one
//!       such word reduced afterwards by a third party, which both must refuse), judges every
//!       case with the Rust verifier (`p00r_stark::calldata::read_calldata_zk` then
//!       `p00r_stark::zk::verify_zk_raw`, with the pool's height pin) and writes cases.bin (ops +
//!       Rust verdict + hashes of the exact inputs), rust.tsv (one line a case) and classes.tsv.
//!       The base files hold the honest proofs first, then the prover-built ones.
//!
//! The calldata is format v2 (gas saving H): one row pair per distinct query index, then one
//! Merkle multi-proof per tree. Its offsets follow from the transcript's query indices, so each
//! base proof has its own layout (`p00r_stark::calldata::Layout`), read here from its header.
//!
//! cases.bin, big-endian: "VDF1", u32 bases, u32 cases; per case: u16 class, u16 base, u16 pvBase,
//! u8 rustAccept, u8 nOps, the ops, bytes32 keccak(calldata), bytes32 keccak(publicValues words).
//! Ops (applied in order to base's calldata and pvBase's public values): 0 overwrite u32 off,
//! u32 len, data; 1 truncate u32 len; 2 append u32 len, data; 3 swap u32 a, u32 b, u32 len;
//! 4 set public value u16 index, bytes32; 5 resize public values u16 len (zero-extended);
//! 6 copy from base u16 j, u32 from, u32 to, u32 len; 7 append from base u16 j, u32 from, u32 len
//! (base j's calldata as generated); 8 fill u32 off, u32 len, u8 byte; 9 delete u32 off, u32 len;
//! 10 insert u32 off, u32 len, data. The re-ground classes (29, 30) end with an overwrite of the
//! grinding nonce by the smallest one the mutated transcript accepts (searched here), so the
//! mutation gets past the proof-of-work check and meets the checks behind it.
use p00r_pool_stark::air::{pv_t, Kind, PoolAir};
use p00r_pool_stark::config::calldata::Layout;
use p00r_pool_stark::config::{self, Val, PARAMS};
use p00r_pool_stark::note::{digest_from_u64, keccak, ExtData, Keys, LeanImt, Path};
use p00r_pool_stark::poseidon2::{h, TAG_P};
use p00r_pool_stark::prover::*;
use p00r_pool_stark::scenario::{deposit_commitment, rho_of_leaf};
use p00r_pool_stark::DEPTH;
use p3_field::{AbstractExtensionField, AbstractField, PrimeField32};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path as FsPath;
use std::time::Instant;

const P: u32 = 2013265921;
const W: usize = 393;
/// The trace columns the constraints read at zeta*g (`prover::next_width`, gas saving F): the
/// out-of-domain section is these columns at zeta, at zeta*g, then the other W - NR at zeta.
const NR: usize = 115;
/// Coefficients and calldata bytes of one extension element: 4 and 16, or 5 and 20 under
/// `params-p2` (configuration P2: the corpus for `PoolStarkVerifierP2`).
const ED: usize = config::EXT_DEGREE;
const EB: usize = 4 * ED;
/// The quotient round: 16 masked chunks of ED columns and the ED-column randomizer (68, or 85).
const QW: usize = 16 * ED + ED;
/// log2 of the trace's rows: 64 scheduled rows times `HEIGHT_FACTOR` (7, or 8 under P2).
const N: usize = 6 + config::HEIGHT_FACTOR.trailing_zeros() as usize;
const D: usize = N + PARAMS.log_blowup;
const S: usize = 4;
const NQ: usize = PARAMS.num_queries;

// The header of the calldata layout (`p00r_stark::calldata`, zk shape): fixed offsets.
const O_TROOT: usize = 1;
const O_QROOT: usize = 33;
const O_OOD: usize = 65;
const O_FRI: usize = O_OOD + EB * (W + NR + QW);
const O_FINAL: usize = O_FRI + 32 * N;
const O_POW: usize = O_FINAL + EB;
/// The first row (the header's end).
const O_Q0: usize = O_POW + 4;

pub const CLASSES: &[(u16, &str)] = &[
    (0, "valid proof (no mutation)"),
    (1, "degree byte (header), every other value"),
    (2, "trace commitment root"),
    (3, "quotient commitment root"),
    (4, "OOD trace values at zeta"),
    (5, "OOD trace values at zeta*g"),
    (6, "OOD masked quotient chunks"),
    (7, "OOD randomizer columns"),
    (8, "FRI layer roots"),
    (9, "FRI final value"),
    (10, "grinding nonce (pow witness)"),
    (11, "query: trace row value"),
    (12, "query: trace leaf salt"),
    (13, "trace multi-proof node"),
    (14, "query: quotient row value"),
    (15, "query: quotient leaf salt"),
    (16, "quotient multi-proof node"),
    (17, "FRI sibling value"),
    (18, "FRI multi-proof node"),
    (19, "random bit flips anywhere"),
    (20, "truncated calldata"),
    (21, "extended calldata"),
    (22, "rows swapped, copied, or in the transcript's order"),
    (23, "one public value changed (+1 mod p)"),
    (24, "public values: non-canonical or wrong count"),
    (25, "replay: all public values of another proof"),
    (26, "replay: one field group of another proof"),
    (27, "zero / identity sections"),
    (28, "splice: header of one proof, queries of another"),
    (29, "transcript change + fresh valid grinding nonce"),
    (30, "replay: one field group of another proof + fresh grinding nonce"),
    (31, "multi-proof: a node dropped"),
    (32, "multi-proof: an extra node"),
    (33, "multi-proof: two nodes swapped"),
    (34, "multi-proof: a node moved to another query's path"),
    (35, "duplicated query index: a row pair sent twice"),
    (36, "multi-proof: a node computable from the opened leaves sent or substituted"),
    (37, "multi-proof: the path of a different index"),
    (38, "FRI: a sibling value another query computes sent, or a needed one dropped"),
    (39, "zeta*g: a value of a column the constraints do not read there, sent"),
    (40, "zeta*g: a value the constraints read, dropped"),
    (41, "out-of-domain trace values reordered"),
    (42, "prover-built: row and salt words committed as v + p in the prover's own trees (valid: both accept)"),
    (43, "prover-built v + p word reduced to v by a third party (the root no longer matches)"),
];

/// The classes whose cases are valid proofs: the honest ones (0) and the prover-built
/// non-canonical encodings (42, audit v0.12 R-C-L1: the contract hashes the row and salt words as
/// sent and reduces them, and the Rust reader now does the same).
fn valid(class: u16) -> bool {
    class == 0 || class == 42
}

/// The misbehaving prover's choices of words to commit as v + p (`SaltedMmcs::prover_twin`):
/// (tree, leaf, word), tree 0 the trace (W row words, then S salt words), tree 1 the quotient
/// round (QW, then S).
fn twin_trace_rows(tree: u64, _leaf: u64, w: usize) -> bool {
    tree == 0 && w < W
}
fn twin_quotient_rows(tree: u64, _leaf: u64, w: usize) -> bool {
    tree == 1 && w < QW
}
fn twin_salts(tree: u64, _leaf: u64, w: usize) -> bool {
    w >= if tree == 0 { W } else { QW }
}
fn twin_scattered(tree: u64, leaf: u64, w: usize) -> bool {
    (tree * 7_919 + leaf * 104_729 + w as u64 * 31) % 3 == 0
}
const TWINS: [(&str, p00r_stark::salted::TwinRule); 4] =
    [("trace rows", twin_trace_rows), ("quotient rows", twin_quotient_rows), ("salts", twin_salts), ("a third of every word", twin_scattered)];

/// The out-of-domain position (in EB-byte values from O_OOD) of committed column k at zeta.
fn ood_local(k: usize) -> usize {
    if k < NR {
        k
    } else {
        NR + k
    }
}

#[derive(Clone)]
enum Op {
    Over(usize, Vec<u8>),
    Trunc(usize),
    Append(Vec<u8>),
    Swap(usize, usize, usize),
    PvSet(usize, [u8; 32]),
    PvResize(usize),
    /// Bytes of base j's calldata (as generated) copied over the case's: j, from, to, length.
    CopyFrom(usize, usize, usize, usize),
    /// Bytes of base j's calldata appended: j, from, length.
    AppendFrom(usize, usize, usize),
    /// A byte written over a range: offset, length, byte.
    Fill(usize, usize, u8),
    /// Bytes removed: offset, length.
    Delete(usize, usize),
    /// Bytes inserted before `offset`.
    Insert(usize, Vec<u8>),
    /// Resolved before output: the smallest grinding nonce the transcript so far accepts.
    Regrind,
}

#[derive(Clone)]
struct Case {
    class: u16,
    base: usize,
    pv_base: usize,
    ops: Vec<Op>,
    note: String,
}

/// One Merkle tree's multi-proof in a base proof: where its nodes lie, which nodes are sent, and
/// every node the per-query paths hold (sent or computed).
struct Tree {
    name: String,
    off: usize,
    /// The leaves (distinct indices or FRI pairs), ascending.
    leaves: Vec<usize>,
    /// The sent nodes in order: (level, node index).
    sent: Vec<(usize, usize)>,
    /// Every node of the leaves' paths: (level, node index) -> digest.
    all: BTreeMap<(usize, usize), [u8; 32]>,
}

impl Tree {
    /// `S_l`: the nodes the leaves compute at level l.
    fn computed_at(&self, l: usize) -> Vec<usize> {
        p00r_pool_stark::config::calldata::sorted_unique(self.leaves.iter().map(|x| x >> l))
    }
    /// The digests the verifier computes and the format never sends (both children of a pair
    /// computed): (level, index, digest).
    fn never_sent(&self) -> Vec<(usize, usize, [u8; 32])> {
        self.all.iter().filter(|((l, j), _)| self.computed_at(*l).binary_search(j).is_ok()).map(|((l, j), d)| (*l, *j, *d)).collect()
    }
    fn node_off(&self, k: usize) -> usize {
        self.off + 32 * k
    }
}

struct Base {
    kind: &'static str,
    cd: Vec<u8>,
    pv: Vec<[u8; 32]>,
    lay: Layout,
    /// The trace tree, the quotient tree, then FRI rounds 0..N.
    trees: Vec<Tree>,
    /// Per FRI round: position -> its sibling value (as the decoded proof holds it).
    fri_sib: Vec<BTreeMap<usize, [u8; EB]>>,
}

fn word(x: u32) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[28..].copy_from_slice(&x.to_be_bytes());
    w
}

fn pv_vals(pv: &[[u8; 32]]) -> Vec<Val> {
    pv.iter().map(|w| Val::from_canonical_u32(u32::from_be_bytes(w[28..].try_into().unwrap()))).collect()
}

fn ext_bytes(x: &config::Challenge) -> [u8; EB] {
    let mut b = [0u8; EB];
    for (i, c) in AbstractExtensionField::<Val>::as_base_slice(x).iter().enumerate() {
        b[4 * i..4 * i + 4].copy_from_slice(&c.as_canonical_u32().to_be_bytes());
    }
    b
}

/// A base proof with its layout and its trees, from the decoded (Plonky3-shaped) proof.
fn base(kind: &'static str, cd: Vec<u8>, pv_v: &[Val]) -> Base {
    let air = PoolAir::new(Kind::Transact, DEPTH);
    let lay = calldata_layout(&air, pv_v, &cd).expect("layout");
    assert_eq!(lay.len, cd.len());
    let (proof, _) = p00r_stark::calldata::read_calldata_zk(&cd, PARAMS, config::AIR_ID_TRANSACT, pv_v, W, NR, QW).expect("a valid proof reads");
    let idx = &lay.indices;
    let mut trees = vec![];
    for (round, name) in [(0usize, "trace"), (1, "quotient")] {
        let mut all = BTreeMap::new();
        for (q, &i) in idx.iter().enumerate() {
            for (l, d) in proof.opening_proof.query_openings[q][round].opening_proof.1.iter().enumerate() {
                all.insert((l, (i >> l) ^ 1), *d);
            }
        }
        trees.push(Tree {
            name: name.into(),
            off: lay.input_nodes[round],
            leaves: lay.unique.clone(),
            sent: p00r_stark::multiproof::sent_nodes(&lay.unique, D),
            all,
        });
    }
    let mut fri_sib = vec![];
    for i in 0..N {
        let pairs = p00r_pool_stark::config::calldata::sorted_unique(lay.unique.iter().map(|x| x >> (i + 1)));
        let mut all = BTreeMap::new();
        let mut sib = BTreeMap::new();
        for (q, &x) in idx.iter().enumerate() {
            let step = &proof.opening_proof.fri_proof.query_proofs[q].commit_phase_openings[i];
            for (l, d) in step.opening_proof.iter().enumerate() {
                all.insert((l, (x >> (i + 1 + l)) ^ 1), *d);
            }
            sib.insert(x >> i, ext_bytes(&step.sibling_value));
        }
        let depth = D - 1 - i;
        trees.push(Tree { name: format!("FRI {i}"), off: lay.fri[i].nodes, sent: p00r_stark::multiproof::sent_nodes(&pairs, depth), leaves: pairs, all });
        fri_sib.push(sib);
    }
    for t in &trees {
        // The layout and the sent list agree, and every sent node is the one at its offset.
        for (k, key) in t.sent.iter().enumerate() {
            assert_eq!(&cd[t.node_off(k)..t.node_off(k) + 32], &t.all[key][..], "tree {} node {k}", t.name);
        }
    }
    Base { kind, cd, pv: pv_v.iter().map(|v| word(canon(*v))).collect(), lay, trees, fri_sib }
}

fn apply(c: &Case, bases: &[Base]) -> (Vec<u8>, Vec<[u8; 32]>) {
    let mut cd = bases[c.base].cd.clone();
    let mut pv = bases[c.pv_base].pv.clone();
    for op in &c.ops {
        match op {
            Op::Over(off, data) => cd[*off..off + data.len()].copy_from_slice(data),
            Op::Trunc(n) => cd.truncate(*n),
            Op::Append(data) => cd.extend_from_slice(data),
            Op::Swap(a, b, n) => {
                let x = cd[*a..a + n].to_vec();
                let y = cd[*b..b + n].to_vec();
                cd[*a..a + n].copy_from_slice(&y);
                cd[*b..b + n].copy_from_slice(&x);
            }
            Op::PvSet(i, v) => pv[*i] = *v,
            Op::PvResize(n) => pv.resize(*n, [0u8; 32]),
            Op::CopyFrom(j, from, to, n) => cd[*to..to + n].copy_from_slice(&bases[*j].cd[*from..from + n]),
            Op::AppendFrom(j, from, n) => cd.extend_from_slice(&bases[*j].cd[*from..from + n]),
            Op::Fill(off, n, x) => cd[*off..off + n].fill(*x),
            Op::Delete(off, n) => {
                cd.drain(*off..off + n);
            }
            Op::Insert(off, data) => {
                cd.splice(*off..*off, data.iter().copied());
            }
            Op::Regrind => {
                let w = grind(&cd, &pv);
                cd[O_POW..O_POW + 4].copy_from_slice(&w.to_be_bytes());
            }
        }
    }
    (cd, pv)
}

/// The Rust side's verdict on exact calldata and public-value words: the pool's checks
/// (`prover::verify`: count, canonical values, height pinned to 2^7) around `verify_zk`.
fn rust_verify(cd: &[u8], pv: &[[u8; 32]], air: &PoolAir) -> Result<(), String> {
    if pv.len() != pv_t::LEN {
        return Err("PublicValuesLength".into());
    }
    let mut vals = Vec::with_capacity(pv.len());
    for w in pv {
        if w[..28].iter().any(|b| *b != 0) || u32::from_be_bytes(w[28..].try_into().unwrap()) >= P {
            return Err("NonCanonical public value".into());
        }
        vals.push(Val::from_canonical_u32(u32::from_be_bytes(w[28..].try_into().unwrap())));
    }
    // The strict reader: canonical field words, the row and salt words as any u32 (as the
    // contract: hashed as sent, reduced; audit v0.12 R-C-L1), the layout's exact length, the
    // multi-proofs expanded, and the canonical re-encoding required up to those words.
    let (proof, raw) = p00r_stark::calldata::read_calldata_zk(cd, PARAMS, config::AIR_ID_TRANSACT, &vals, W, NR, QW)?;
    if proof.degree_bits != N {
        return Err(format!("WrongHeight {}", proof.degree_bits));
    }
    p00r_stark::zk::verify_zk_raw(PARAMS, config::AIR_ID_TRANSACT, air, &proof, &vals, raw)
}

// ------------------------------------------------------------------ the transcript up to grinding

/// The transcript (`p00r_stark::challenger`, `StarkVerifier._init` .. `_friChallenges`) over the
/// calldata's bytes, up to the grinding witness: returns the state and the pending bytes.
fn before_pow(cd: &[u8], pv: &[[u8; 32]]) -> ([u8; 32], Vec<u8>) {
    let mut state = keccak(b"p00r-stark/v1");
    let mut pending = vec![];
    for x in [config::AIR_ID_TRANSACT, PARAMS.log_blowup as u32, NQ as u32, PARAMS.pow_bits as u32, cd[0] as u32, pv.len() as u32] {
        pending.extend_from_slice(&x.to_be_bytes());
    }
    for w in pv {
        pending.extend_from_slice(&w[28..]);
    }
    let squeeze_ext = |state: &mut [u8; 32], pending: &mut Vec<u8>| {
        for _ in 0..ED {
            let mut buf = state.to_vec();
            buf.extend_from_slice(pending);
            *state = keccak(&buf);
            pending.clear();
        }
    };
    pending.extend_from_slice(&cd[O_TROOT..O_TROOT + 32]);
    squeeze_ext(&mut state, &mut pending);
    pending.extend_from_slice(&cd[O_QROOT..O_QROOT + 32]);
    squeeze_ext(&mut state, &mut pending);
    pending.extend_from_slice(&cd[O_OOD..O_FRI]);
    squeeze_ext(&mut state, &mut pending);
    for i in 0..N {
        pending.extend_from_slice(&cd[O_FRI + 32 * i..O_FRI + 32 * i + 32]);
        squeeze_ext(&mut state, &mut pending);
    }
    pending.extend_from_slice(&cd[O_FINAL..O_FINAL + EB]);
    (state, pending)
}

fn pow_ok(state: &[u8; 32], pending: &[u8], w: u32) -> bool {
    let mut buf = state.to_vec();
    buf.extend_from_slice(pending);
    buf.extend_from_slice(&w.to_be_bytes());
    let s = keccak(&buf);
    u64::from_be_bytes(s[24..32].try_into().unwrap()) & ((1 << PARAMS.pow_bits) - 1) == 0
}

/// The smallest grinding witness the calldata's transcript accepts (about 2^pow_bits hashes).
fn grind(cd: &[u8], pv: &[[u8; 32]]) -> u32 {
    let (state, pending) = before_pow(cd, pv);
    (0..P).find(|w| pow_ok(&state, &pending, *w)).expect("a witness")
}

// ------------------------------------------------------------------ the valid proofs

fn ext(recipient: [u8; 20], withdraw: [u128; 2], fee: u128, k: u64) -> ExtData {
    ExtData {
        recipient,
        executor: [0; 20],
        withdraw,
        fee,
        fee_slot: 0,
        gas_drop: 0,
        valid_after: 0,
        deadline: 4_000_000_000 + k,
        ciphertext: [vec![0x01; 64], vec![0x02; 64]],
    }
}

/// A transfer and a withdrawal for history k: other keys, amounts, recipient and ciphertexts
/// for each k, so every public value group differs between the proofs. With `repeat`, each proof
/// is made again (fresh randomness, so fresh commitments and indices) until its transcript draws
/// some query index twice (about 1 proof in 10 at 21 queries on 2^11 points); returns the tries.
fn history(k: u64, repeat: bool, twin: Option<p00r_stark::salted::TwinRule>) -> ([(&'static str, Vec<u8>, Vec<Val>); 2], usize) {
    let chain = 31337u64;
    let pool = [0x33u8; 20];
    let alice = Keys::from_sk(digest_from_u64(0xa11ce + 1000 * k));
    let bob = Keys::from_sk(digest_from_u64(0xb0b + 1000 * k));
    let mut tree = LeanImt::default();
    let mut deps = vec![];
    for (i, (asset, amount)) in [(1u32 + k as u32, 500_000u128 + k as u128), (1 + k as u32, 300_000 + 7 * k as u128), (2 + k as u32, 10_000_000 + 13 * k as u128)].into_iter().enumerate() {
        let blinding = digest_from_u64(0x5eed + 100 * k + i as u64);
        let p = h(&alice.pk, &blinding, TAG_P);
        tree.insert(deposit_commitment(asset, amount, &p, i as u64));
        deps.push((asset, amount, blinding));
    }
    let input = |i: usize, tree: &LeanImt, slot: bool| InputWitness {
        sk: alice.sk,
        value: deps[i].1,
        blinding: deps[i].2,
        rho: rho_of_leaf(i as u64),
        slot,
        path: tree.path(i, DEPTH),
    };
    let out = |keys: &Keys, value: u128, seed: u64, slot: bool| OutputWitness { p: h(&keys.pk, &digest_from_u64(seed + 10 * k), TAG_P), value, slot };
    let air = PoolAir::new(Kind::Transact, DEPTH);
    let mut tries = 0;
    let mut prove_one = |w: &TransactWitness, root, e: &ExtData| loop {
        tries += 1;
        let public = transact_public(w, root, [e.outflow(0), e.outflow(1)], e.hash(chain, &pool));
        if let Some(rule) = twin {
            // The misbehaving prover: its calldata verifies (on chain and in `rust_verify`), its
            // bincode proof can't (it carries the canonical values, the roots are over v + p).
            break (prove_twin_calldata(&air, transact_trace(&air, w, &public), &public.to_vec(), rule), public.to_vec());
        }
        let bytes = prove(&air, transact_trace(&air, w, &public), &public.to_vec());
        verify_transact(DEPTH, &public, &bytes).expect("an honest proof verifies (bincode path)");
        let cd = to_calldata(&air, &public.to_vec(), &bytes).expect("calldata");
        let lay = calldata_layout(&air, &public.to_vec(), &cd).expect("layout");
        if !repeat || lay.unique.len() < lay.indices.len() {
            break (cd, public.to_vec());
        }
        assert!(tries < 400, "no repeated index in 400 proofs");
    };
    let a = deps[0].1 + deps[1].1;
    let tw = TransactWitness {
        slot_asset: [1 + k as u32, 2 + k as u32],
        ins: [input(0, &tree, false), input(1, &tree, false)],
        outs: [out(&bob, a - 100_000 - k as u128, 1, false), out(&alice, 100_000 + k as u128, 2, false)],
    };
    let (tcd, tpv) = prove_one(&tw, tree.root(), &ext([0; 20], [0, 0], 0, k));
    let wv = deps[2].1;
    let ww = TransactWitness {
        slot_asset: [2 + k as u32, 1 + k as u32],
        ins: [
            input(2, &tree, false),
            InputWitness { sk: alice.sk, value: 0, blinding: digest_from_u64(77 + k), rho: digest_from_u64(78 + k), slot: false, path: Path::dummy(DEPTH) },
        ],
        outs: [out(&alice, wv - 100_000, 3, false), out(&alice, 0, 4, true)],
    };
    let (wcd, wpv) = prove_one(&ww, tree.root(), &ext([0x44 ^ k as u8; 20], [90_000, 0], 10_000, k));
    ([("transfer", tcd, tpv), ("withdraw", wcd, wpv)], tries)
}

// ------------------------------------------------------------------ the mutations

fn get32(cd: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(cd[off..off + 4].try_into().unwrap())
}

/// The field-word mutations: +1 mod p, +p (the same residue, non-canonical), p, 2^32 - 1, 0.
fn word_muts(cd: &[u8], off: usize) -> Vec<(String, Vec<u8>)> {
    let v = get32(cd, off);
    vec![
        ("add1".into(), ((v + 1) % P).to_be_bytes().to_vec()),
        ("plusP".into(), (v + P).to_be_bytes().to_vec()),
        ("eqP".into(), P.to_be_bytes().to_vec()),
        ("max".into(), u32::MAX.to_be_bytes().to_vec()),
        ("zero".into(), 0u32.to_be_bytes().to_vec()),
    ]
}

fn ext_muts(rng: &mut StdRng, cd: &[u8], off: usize) -> Vec<(usize, String, Vec<u8>)> {
    let limb = rng.gen_range(0..ED);
    let mut v: Vec<(usize, String, Vec<u8>)> = word_muts(cd, off + 4 * limb).into_iter().map(|(n, b)| (off + 4 * limb, format!("limb{limb} {n}"), b)).collect();
    v.push((off, "ext zero".into(), vec![0; EB]));
    let mut one = vec![0u8; EB];
    one[3] = 1;
    v.push((off, "ext one".into(), one));
    v
}

fn flip(cd: &[u8], off: usize, bit: usize) -> Op {
    Op::Over(off + bit / 8, vec![cd[off + bit / 8] ^ (0x80 >> (bit % 8))])
}

fn compress(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(l);
    b[32..].copy_from_slice(r);
    keccak(&b)
}

const GROUPS: [(&str, usize, usize); 8] = [
    ("root", pv_t::ROOT, 8),
    ("nullifier 0", pv_t::NF[0], 8),
    ("nullifier 1", pv_t::NF[1], 8),
    ("commitment 0", pv_t::CM[0], 8),
    ("commitment 1", pv_t::CM[1], 8),
    ("slot 0 asset and outflow", pv_t::PA[0], 5),
    ("slot 1 asset and outflow", pv_t::PA[1], 5),
    ("extHash (recipient, fee, ...)", pv_t::EXT, 8),
];

/// The trees the multi-proof classes visit: trace, quotient, FRI rounds 0, 3 and the last one
/// that sends a node.
fn picked_trees(b: &Base) -> Vec<usize> {
    let mut t = vec![0, 1, 2, 5];
    if let Some(last) = (2..2 + N).rev().find(|&i| !b.trees[i].sent.is_empty()) {
        if !t.contains(&last) {
            t.push(last);
        }
    }
    t.retain(|&i| !b.trees[i].sent.is_empty());
    t
}

fn mutations(bases: &[Base], seed: u64) -> Vec<Case> {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut out = vec![];
    let nb = bases.len();
    for (b, base) in bases.iter().enumerate() {
        let cd = &base.cd;
        let lay = &base.lay;
        let len = cd.len();
        let u = lay.unique.len();
        let rb = lay.row_bytes();
        let mut push = |class: u16, ops: Vec<Op>, note: String| out.push(Case { class, base: b, pv_base: b, ops, note });
        push(0, vec![], format!("valid ({u} distinct of {NQ} query indices)"));
        // 1: the degree byte, every other value (two proofs: one of each kind).
        if b < 2 {
            for v in 0..=255u8 {
                if v as usize != N {
                    push(1, vec![Op::Over(0, vec![v])], format!("degree byte {v}"));
                }
            }
        }
        // 2, 3: the commitment roots.
        for (class, off, other) in [(2u16, O_TROOT, O_QROOT), (3, O_QROOT, O_TROOT)] {
            for _ in 0..8 {
                let bit = rng.gen_range(0..256);
                push(class, vec![flip(cd, off, bit)], format!("bit {bit}"));
            }
            push(class, vec![Op::Over(off, vec![0; 32])], "zero root".into());
            push(class, vec![Op::Over(off, cd[other..other + 32].to_vec())], "the other root".into());
        }
        // 4-7: the out-of-domain values (4: the trace at zeta, committed column k; 5: the read
        // columns at zeta*g).
        for (class, first, count, picks) in [(4u16, usize::MAX, W, 6usize), (5, NR, NR, 6), (6, W + NR, QW - ED, 6), (7, W + NR + QW - ED, ED, ED)] {
            let mut cols: Vec<usize> = (0..count).collect();
            for _ in 0..picks {
                let col = cols.swap_remove(rng.gen_range(0..cols.len()));
                let off = O_OOD + EB * if first == usize::MAX { ood_local(col) } else { first + col };
                for (o, n, data) in ext_muts(&mut rng, cd, off) {
                    push(class, vec![Op::Over(o, data)], format!("column {col} {n}"));
                }
            }
        }
        // 8: the FRI layer roots.
        for i in 0..N {
            let bit = rng.gen_range(0..256);
            push(8, vec![flip(cd, O_FRI + 32 * i, bit)], format!("layer {i} bit {bit}"));
            push(8, vec![Op::Over(O_FRI + 32 * i, vec![0; 32])], format!("layer {i} zero"));
        }
        // 9: the final value.
        for (o, n, data) in ext_muts(&mut rng, cd, O_FINAL) {
            push(9, vec![Op::Over(o, data)], n);
        }
        // 10: the grinding nonce.
        for (n, data) in word_muts(cd, O_POW) {
            push(10, vec![Op::Over(O_POW, data)], n);
        }
        for _ in 0..3 {
            let bit = rng.gen_range(0..32);
            push(10, vec![flip(cd, O_POW, bit)], format!("bit {bit}"));
        }
        // 11, 12, 14, 15: the rows of the first and the last distinct index, two more at random.
        let mut ks = vec![0, u - 1, rng.gen_range(1..u - 1), rng.gen_range(1..u - 1)];
        ks.dedup();
        for &k in &ks {
            for (class, round, cols) in [(11u16, 0usize, W), (14, 1, QW)] {
                let ro = lay.row(k, round);
                let col = rng.gen_range(0..cols);
                for (n, data) in word_muts(cd, ro + 4 * col).into_iter().take(2) {
                    push(class, vec![Op::Over(ro + 4 * col, data)], format!("index {} column {col} {n}", lay.unique[k]));
                }
                let s = rng.gen_range(0..S);
                for (n, data) in word_muts(cd, ro + 4 * cols + 4 * s).into_iter().take(2) {
                    push(class + 1, vec![Op::Over(ro + 4 * cols + 4 * s, data)], format!("index {} salt {s} {n}", lay.unique[k]));
                }
            }
        }
        // 13, 16, 18: multi-proof nodes. Input trees: every node on the first index's path, four
        // more at random; FRI trees: the first and the last node, one more at random.
        for (t, tree) in base.trees.iter().enumerate() {
            let class = match t {
                0 => 13u16,
                1 => 16,
                _ => 18,
            };
            if tree.sent.is_empty() {
                continue;
            }
            let mut picks: Vec<usize> = if t < 2 {
                let first = tree.leaves[0];
                let mut v: Vec<usize> = tree.sent.iter().enumerate().filter(|(_, (l, j))| (first >> l) ^ 1 == *j).map(|(k, _)| k).collect();
                v.extend((0..4).map(|_| rng.gen_range(0..tree.sent.len())));
                v
            } else {
                vec![0, tree.sent.len() - 1, rng.gen_range(0..tree.sent.len())]
            };
            picks.sort_unstable();
            picks.dedup();
            for k in picks {
                let bit = rng.gen_range(0..256);
                let (l, j) = tree.sent[k];
                push(class, vec![flip(cd, tree.node_off(k), bit)], format!("{} node {k} (level {l}, index {j}) bit {bit}", tree.name));
            }
        }
        // 17: FRI sibling values, the first and the last of each round.
        for (i, l) in lay.fri.iter().enumerate() {
            if l.sibling_count == 0 {
                continue;
            }
            let mut ks = vec![0, l.sibling_count - 1];
            ks.dedup();
            for k in ks {
                for (o, n, data) in ext_muts(&mut rng, cd, l.siblings + EB * k).into_iter().take(3) {
                    push(17, vec![Op::Over(o, data)], format!("layer {i} sibling {k} {n}"));
                }
            }
        }
        // 19: random bit flips anywhere.
        for _ in 0..40 {
            let bit = rng.gen_range(0..8 * len);
            push(19, vec![flip(cd, 0, bit)], format!("bit {bit} (byte {})", bit / 8));
        }
        // 20, 21: truncation and extension.
        for n in [len - 1, len - 4, len - 32, len - rb, len / 2, O_Q0, O_OOD, 1, 0] {
            push(20, vec![Op::Trunc(n)], format!("length {n}"));
        }
        push(21, vec![Op::Append(vec![0])], "+1 zero byte".into());
        push(21, vec![Op::Append(vec![0; 4])], "+4 zero bytes".into());
        push(21, vec![Op::Append(vec![0xff; 32])], "+32 bytes 0xff".into());
        push(21, vec![Op::AppendFrom(b, lay.rows, rb)], "+the first row pair again".into());
        // 22: rows swapped, copied, or in the transcript's order.
        let mut pairs = vec![(0, 1), (0, u - 1)];
        for _ in 0..3 {
            let a = rng.gen_range(0..u);
            let mut c = rng.gen_range(0..u);
            while c == a {
                c = rng.gen_range(0..u);
            }
            pairs.push((a.min(c), a.max(c)));
        }
        for (a, c) in pairs {
            push(22, vec![Op::Swap(lay.row(a, 0), lay.row(c, 0), rb)], format!("rows of indices {} and {} swapped", lay.unique[a], lay.unique[c]));
        }
        for _ in 0..3 {
            let a = rng.gen_range(0..u);
            let mut c = rng.gen_range(0..u);
            while c == a {
                c = rng.gen_range(0..u);
            }
            push(22, vec![Op::CopyFrom(b, lay.row(a, 0), lay.row(c, 0), rb)], format!("row of index {} copied over index {}", lay.unique[a], lay.unique[c]));
        }
        {
            // The distinct indices in the order the transcript drew them first.
            let mut seen = vec![];
            for &x in &lay.indices {
                if !seen.contains(&x) {
                    seen.push(x);
                }
            }
            let rows: Vec<u8> = seen.iter().flat_map(|x| cd[lay.row(lay.unique.binary_search(x).unwrap(), 0)..][..rb].to_vec()).collect();
            push(22, vec![Op::Over(lay.rows, rows)], "rows in the transcript's order, not ascending".into());
        }
        // 23: every public value, one at a time.
        for i in 0..pv_t::LEN {
            let v = u32::from_be_bytes(base.pv[i][28..].try_into().unwrap());
            push(23, vec![Op::PvSet(i, word((v + 1) % P))], format!("public value {i}"));
        }
        // 24: non-canonical public values, wrong counts.
        let i = rng.gen_range(0..pv_t::LEN);
        let v = u32::from_be_bytes(base.pv[i][28..].try_into().unwrap());
        let mut big = [0u8; 32];
        big[27] = 1;
        big[28..].copy_from_slice(&v.to_be_bytes());
        push(24, vec![Op::PvSet(i, word(v + P))], format!("public value {i} + p"));
        push(24, vec![Op::PvSet(i, word(P))], format!("public value {i} = p"));
        push(24, vec![Op::PvSet(i, big)], format!("public value {i} + 2^32"));
        push(24, vec![Op::PvSet(i, [0xff; 32])], format!("public value {i} = 2^256 - 1"));
        for n in [57, 59, 0] {
            push(24, vec![Op::PvResize(n)], format!("{n} public values"));
        }
        // 29: transcript-changing mutations with a fresh valid grinding nonce.
        let pick = |rng: &mut StdRng, first: usize, count: usize| O_OOD + EB * (first + rng.gen_range(0..count));
        let mut regr: Vec<(Op, String)> = vec![];
        for (name, first, _) in GROUPS {
            let v = u32::from_be_bytes(base.pv[first][28..].try_into().unwrap());
            regr.push((Op::PvSet(first, word((v + 1) % P)), format!("public value {first} ({name}) +1")));
        }
        for (name, off) in [("trace root", O_TROOT), ("quotient root", O_QROOT), ("FRI root 0", O_FRI), ("FRI root 6", O_FRI + 32 * 6)] {
            let bit = rng.gen_range(0..256);
            regr.push((flip(cd, off, bit), format!("{name} bit {bit}")));
        }
        for (name, first, count) in [("OOD trace at zeta", usize::MAX, W), ("OOD trace at zeta*g", NR, NR), ("OOD quotient chunk", W + NR, QW - ED), ("OOD randomizer", W + NR + QW - ED, ED)] {
            let off = if first == usize::MAX { O_OOD + EB * ood_local(rng.gen_range(0..W)) } else { pick(&mut rng, first, count) };
            regr.push((Op::Over(off + 12, ((get32(cd, off + 12) + 1) % P).to_be_bytes().to_vec()), format!("{name} at byte {off} +1")));
        }
        regr.push((Op::Over(O_FINAL + 12, ((get32(cd, O_FINAL + 12) + 1) % P).to_be_bytes().to_vec()), "final value +1".into()));
        for (op, note) in regr {
            push(29, vec![op, Op::Regrind], format!("{note}, re-ground"));
        }
        // 27: zero and identity sections.
        push(27, vec![Op::Fill(O_OOD, EB * (W + NR + QW), 0)], "every OOD value zero".into());
        let mut ones = vec![0u8; EB * (W + NR + QW)];
        for k in 0..W + NR + QW {
            ones[EB * k + 3] = 1;
        }
        push(27, vec![Op::Over(O_OOD, ones)], "every OOD value one".into());
        push(27, vec![Op::Fill(1, len - 1, 0)], "all-zero proof of the right length".into());
        push(27, vec![Op::Fill(O_Q0, len - O_Q0, 0)], "every row and node zero".into());
        push(27, vec![Op::Fill(lay.input_nodes[0], len - lay.input_nodes[0], 0)], "every multi-proof node and sibling value zero".into());
        push(27, vec![Op::Over(O_FINAL, vec![0; 20])], "final value and nonce zero".into());

        // ---------------- gas saving F: what is opened at zeta*g, and the order
        {
            let split = trace_split(&PoolAir::new(Kind::Transact, DEPTH));
            let o_next = O_OOD + EB * NR;
            let o_rest = O_OOD + EB * 2 * NR;
            let val = |k: usize| cd[O_OOD + EB * ood_local(k)..][..EB].to_vec();
            // 39: a value at zeta*g for a column the constraints do not read, sent: at its place
            // in column order among the read ones, or at the section's end; the column's zeta
            // value, zeros, or the value of the next read column. Plain (the length is not the
            // format's), with the length kept (the last EB bytes dropped), and that re-ground.
            for _ in 0..2 {
                let c = split.rest[rng.gen_range(0..split.rest.len())];
                let at = split.next.iter().filter(|&&r| r < c).count();
                let k = NR + split.rest.binary_search(&c).unwrap();
                for (where_, pos) in [("in column order", at), ("at the end", NR)] {
                    let off = o_next + EB * pos;
                    let near = cd[o_next + EB * pos.min(NR - 1)..][..EB].to_vec();
                    for (what, v) in [("its zeta value", val(k)), ("zeros", vec![0u8; EB]), ("a neighbour's zeta*g value", near)] {
                        push(39, vec![Op::Insert(off, v.clone())], format!("column {c} at zeta*g, {where_}: {what}"));
                        push(39, vec![Op::Insert(off, v.clone()), Op::Trunc(len)], format!("column {c} at zeta*g, {where_}: {what}, length kept"));
                    }
                    push(39, vec![Op::Insert(off, val(k)), Op::Trunc(len), Op::Regrind], format!("column {c} at zeta*g, {where_}: its zeta value, length kept, re-ground"));
                }
            }
            // 40: a read column's value at zeta*g dropped: plain, length restored (zeros at the
            // end), and that re-ground; the first, the last and two more.
            let mut ks = vec![0, NR - 1, rng.gen_range(1..NR - 1), rng.gen_range(1..NR - 1)];
            ks.dedup();
            for k in ks {
                let c = split.next[k];
                push(40, vec![Op::Delete(o_next + EB * k, EB)], format!("column {c} (read {k}) dropped at zeta*g"));
                push(40, vec![Op::Delete(o_next + EB * k, EB), Op::Append(vec![0; EB])], format!("column {c} (read {k}) dropped at zeta*g, length kept"));
                push(40, vec![Op::Delete(o_next + EB * k, EB), Op::Insert(o_rest - EB + EB * (W - NR), vec![0; EB]), Op::Regrind], format!("column {c} (read {k}) dropped at zeta*g, a zero at the end of the trace section, re-ground"));
            }
            // 41: reordered: two read columns' zeta*g values exchanged; two zeta values
            // exchanged (read with read, read with unread); the zeta*g section exchanged with the
            // read columns' zeta section; the unread columns' zeta section moved before zeta*g;
            // the trace at zeta in the AIR's column order. Each plain and re-ground.
            let mut reorders: Vec<(Vec<Op>, String)> = vec![];
            for _ in 0..2 {
                let a = rng.gen_range(0..NR);
                let mut b2 = rng.gen_range(0..NR);
                while b2 == a {
                    b2 = rng.gen_range(0..NR);
                }
                reorders.push((vec![Op::Swap(o_next + EB * a, o_next + EB * b2, EB)], format!("zeta*g values of read {a} and {b2} exchanged")));
            }
            let (a, b2) = (rng.gen_range(0..NR), rng.gen_range(NR..W));
            reorders.push((vec![Op::Swap(O_OOD + EB * ood_local(a), O_OOD + EB * ood_local(b2), EB)], format!("zeta values of committed columns {a} (read) and {b2} (not read) exchanged")));
            reorders.push((vec![Op::Swap(O_OOD, o_next, EB * NR)], "the read columns' zeta and zeta*g sections exchanged".into()));
            let moved: Vec<u8> = [&cd[o_rest..o_rest + EB * (W - NR)], &cd[o_next..o_rest]].concat();
            reorders.push((vec![Op::Over(o_next, moved)], "the other columns at zeta before the zeta*g section".into()));
            let mut air_order = vec![0u8; EB * W];
            for (k, &c) in split.order().iter().enumerate() {
                air_order[EB * c..EB * c + EB].copy_from_slice(&val(k));
            }
            let air_order: Vec<u8> = [&air_order[..EB * NR], &cd[o_next..o_rest], &air_order[EB * NR..]].concat();
            reorders.push((vec![Op::Over(O_OOD, air_order)], "the trace at zeta in the AIR's column order".into()));
            for (ops, note) in reorders {
                push(41, ops.clone(), note.clone());
                let mut g = ops;
                g.push(Op::Regrind);
                push(41, g, format!("{note}, re-ground"));
            }
        }

        // ---------------- the multi-proof classes
        let trees = picked_trees(base);
        // 31: a node dropped (the length then is not the layout's), or dropped and the length
        // restored (zeros, or the dropped node, at the end).
        for &t in &trees {
            let tree = &base.trees[t];
            let k = rng.gen_range(0..tree.sent.len());
            let last = tree.sent.len() - 1;
            let node = |k: usize| cd[tree.node_off(k)..tree.node_off(k) + 32].to_vec();
            push(31, vec![Op::Delete(tree.node_off(0), 32)], format!("{}: first node dropped", tree.name));
            push(31, vec![Op::Delete(tree.node_off(last), 32), Op::Append(vec![0; 32])], format!("{}: last node dropped, 32 zero bytes appended", tree.name));
            push(31, vec![Op::Delete(tree.node_off(k), 32), Op::Append(node(k))], format!("{}: node {k} dropped and appended at the end", tree.name));
        }
        // 32: an extra node (a copy of a sent node, zeros, a digest the verifier computes), with
        // and without the length restored.
        for &t in &trees {
            let tree = &base.trees[t];
            let k = rng.gen_range(0..=tree.sent.len());
            let first = cd[tree.node_off(0)..tree.node_off(0) + 32].to_vec();
            push(32, vec![Op::Insert(tree.node_off(0), first.clone())], format!("{}: first node sent twice", tree.name));
            push(32, vec![Op::Insert(tree.node_off(k), vec![0; 32]), Op::Trunc(len)], format!("{}: zero node inserted at {k}, length kept", tree.name));
            push(32, vec![Op::Insert(tree.node_off(tree.sent.len()), first), Op::Trunc(len)], format!("{}: first node repeated after the last, length kept", tree.name));
        }
        // 33: two nodes swapped: neighbours, first and last, the same place of the two input
        // trees, the first nodes of two FRI rounds.
        for &t in &trees {
            let tree = &base.trees[t];
            let n = tree.sent.len();
            if n >= 2 {
                let k = rng.gen_range(0..n - 1);
                push(33, vec![Op::Swap(tree.node_off(k), tree.node_off(k + 1), 32)], format!("{}: nodes {k} and {} swapped", tree.name, k + 1));
                push(33, vec![Op::Swap(tree.node_off(0), tree.node_off(n - 1), 32)], format!("{}: first and last node swapped", tree.name));
            }
        }
        {
            let k = rng.gen_range(0..base.trees[0].sent.len());
            push(33, vec![Op::Swap(base.trees[0].node_off(k), base.trees[1].node_off(k), 32)], format!("node {k} of the trace and the quotient trees swapped"));
            let (a, c) = (&base.trees[2], &base.trees[3]);
            push(33, vec![Op::Swap(a.node_off(0), c.node_off(0), 32)], "first nodes of FRI rounds 0 and 1 swapped".into());
        }
        // 34: a node moved to a place on another index's path: within its level, and two levels
        // up (the nodes between shift by one).
        for &t in &trees {
            let tree = &base.trees[t];
            let owner = |k: usize| {
                let (l, j) = tree.sent[k];
                tree.leaves.iter().position(|x| (x >> l) ^ 1 == j).unwrap()
            };
            let n = tree.sent.len();
            let mut moved = 0;
            for a in 0..n {
                for c in a + 1..n {
                    let same_level = tree.sent[a].0 == tree.sent[c].0;
                    let want = if moved == 0 { same_level } else { tree.sent[c].0 >= tree.sent[a].0 + 2 };
                    if moved < 2 && want && owner(a) != owner(c) {
                        let node = cd[tree.node_off(a)..tree.node_off(a) + 32].to_vec();
                        // After the delete the node formerly at c sits at c - 1: insert after it.
                        push(34, vec![Op::Delete(tree.node_off(a), 32), Op::Insert(tree.node_off(c), node)], format!("{}: node {a} (level {}) moved after node {c} (level {})", tree.name, tree.sent[a].0, tree.sent[c].0));
                        moved += 1;
                    }
                }
            }
        }
        // 35: a row pair sent twice (as one row per transcript query would): the first and the
        // last index, and the repeated index where the transcript drew one; with and without the
        // length restored.
        let mut dup_ks = vec![0, u - 1];
        for (q, x) in lay.indices.iter().enumerate() {
            if lay.indices[..q].contains(x) {
                dup_ks.push(lay.unique.binary_search(x).unwrap());
            }
        }
        dup_ks.sort_unstable();
        dup_ks.dedup();
        for k in dup_ks {
            let row = cd[lay.row(k, 0)..lay.row(k, 0) + rb].to_vec();
            let repeated = lay.indices.iter().filter(|&&x| x == lay.unique[k]).count() > 1;
            let what = if repeated { "repeated index" } else { "index" };
            push(35, vec![Op::Insert(lay.row(k, 0) + rb, row.clone())], format!("{what} {}: row pair twice", lay.unique[k]));
            push(35, vec![Op::Insert(lay.row(k, 0) + rb, row), Op::Trunc(len)], format!("{what} {}: row pair twice, length kept", lay.unique[k]));
        }
        // 36: a digest the verifier computes from the opened leaves (both children of a pair
        // queried), added to the multi-proof (with and without the length restored), or put in
        // place of a sent node of its level.
        for &t in &trees {
            let tree = &base.trees[t];
            let never = tree.never_sent();
            if never.is_empty() {
                continue;
            }
            let (l, j, d) = never[rng.gen_range(0..never.len())];
            // Where a full (unshared) path would have it: before the first sent node above level l.
            let at = tree.sent.iter().position(|(sl, _)| *sl > l).unwrap_or(tree.sent.len());
            push(36, vec![Op::Insert(tree.node_off(at), d.to_vec())], format!("{}: computed node (level {l}, index {j}) sent", tree.name));
            push(36, vec![Op::Insert(tree.node_off(at), d.to_vec()), Op::Trunc(len)], format!("{}: computed node (level {l}, index {j}) sent, length kept", tree.name));
            if let Some(k) = tree.sent.iter().position(|(sl, _)| *sl == l) {
                push(36, vec![Op::Over(tree.node_off(k), d.to_vec())], format!("{}: node {k} replaced by the computed node (level {l}, index {j})", tree.name));
            }
        }
        // 37: the path of a different index. For an opened leaf u whose level-l sibling is sent,
        // u's own subtree digest at level l is a valid path node for the unopened index
        // u xor 2^l: put it in place of the sent sibling (levels 0, 1 and 4). And in a FRI round,
        // two pairs' sibling values exchanged.
        for t in 0..2 {
            let tree = &base.trees[t];
            let k = rng.gen_range(0..u);
            let x = lay.unique[k];
            let mut node = keccak(&cd[lay.row(k, t)..lay.row(k, t) + lay.round_bytes[t]]);
            for l in 0..D {
                if l > 0 {
                    let sib = tree.all[&(l - 1, (x >> (l - 1)) ^ 1)];
                    node = if (x >> (l - 1)) & 1 == 0 { compress(&node, &sib) } else { compress(&sib, &node) };
                }
                if [0, 1, 4].contains(&l) {
                    if let Some(s) = tree.sent.iter().position(|&(sl, j)| sl == l && j == (x >> l) ^ 1) {
                        push(37, vec![Op::Over(tree.node_off(s), node.to_vec())], format!("{}: index {x}'s level-{l} sibling replaced by its own subtree (the path of index {})", tree.name, x ^ (1 << l)));
                    }
                }
            }
        }
        for (i, l) in lay.fri.iter().enumerate() {
            if l.sibling_count >= 2 && [0, 3].contains(&i) {
                let k = rng.gen_range(0..l.sibling_count - 1);
                push(37, vec![Op::Swap(l.siblings + EB * k, l.siblings + EB * (k + 1), EB)], format!("layer {i}: sibling values {k} and {} exchanged", k + 1));
            }
        }
        // 38: a FRI sibling value the verifier computes (the pair's other position is queried)
        // sent anyway, with and without the length restored; a needed one dropped (length kept).
        for (i, l) in lay.fri.iter().enumerate() {
            let pos = &l.positions;
            let both: Vec<usize> = pos.iter().copied().filter(|p| p & 1 == 0 && pos.binary_search(&(p + 1)).is_ok()).collect();
            if let Some(&p) = both.first() {
                // Its place were it sent: among the single-position pairs, by pair index.
                let before = p00r_pool_stark::config::calldata::sorted_unique(pos.iter().map(|x| x >> 1))
                    .into_iter()
                    .filter(|&pp| pp < p >> 1 && (pos.binary_search(&(2 * pp)).is_ok() != pos.binary_search(&(2 * pp + 1)).is_ok()))
                    .count();
                let v = base.fri_sib[i][&p].to_vec();
                push(38, vec![Op::Insert(l.siblings + EB * before, v.clone())], format!("layer {i}: the computed sibling of position {p} sent"));
                push(38, vec![Op::Insert(l.siblings + EB * before, v), Op::Trunc(len)], format!("layer {i}: the computed sibling of position {p} sent, length kept"));
            }
            if l.sibling_count > 0 && [0, 3].contains(&i) {
                push(38, vec![Op::Delete(l.siblings, EB), Op::Append(vec![0; EB])], format!("layer {i}: first sibling value dropped, length kept"));
            }
        }
    }
    // 25, 26, 28: across proofs.
    for b in 0..nb {
        for j in 0..nb {
            if j != b {
                out.push(Case { class: 25, base: b, pv_base: j, ops: vec![], note: format!("proof {b} with the public values of proof {j}") });
            }
        }
        for j in [(b + 1) % nb, (b + 2) % nb] {
            for (name, first, len) in GROUPS {
                let ops: Vec<Op> = (first..first + len).map(|i| Op::PvSet(i, bases[j].pv[i])).collect();
                out.push(Case { class: 26, base: b, pv_base: b, ops: ops.clone(), note: format!("{name} of proof {j}") });
                if j == (b + 1) % nb {
                    let mut ops = ops;
                    ops.push(Op::Regrind);
                    out.push(Case { class: 30, base: b, pv_base: b, ops, note: format!("{name} of proof {j}, re-ground") });
                }
            }
        }
        let j = (b + 1) % nb;
        let lj = bases[j].cd.len();
        out.push(Case { class: 28, base: b, pv_base: b, ops: vec![Op::Trunc(O_Q0), Op::AppendFrom(j, O_Q0, lj - O_Q0)], note: format!("rows and multi-proofs of proof {j}") });
        out.push(Case { class: 28, base: b, pv_base: b, ops: vec![Op::Trunc(O_FRI), Op::AppendFrom(j, O_FRI, lj - O_FRI)], note: format!("FRI part and queries of proof {j}") });
    }
    out
}

// ------------------------------------------------------------------ output

fn enc(out: &mut Vec<u8>, c: &Case, accept: bool, cd: &[u8], pv: &[[u8; 32]]) {
    out.extend_from_slice(&c.class.to_be_bytes());
    out.extend_from_slice(&(c.base as u16).to_be_bytes());
    out.extend_from_slice(&(c.pv_base as u16).to_be_bytes());
    out.push(accept as u8);
    out.push(u8::try_from(c.ops.len()).expect("ops"));
    for op in &c.ops {
        match op {
            Op::Over(off, data) => {
                out.push(0);
                out.extend_from_slice(&(*off as u32).to_be_bytes());
                out.extend_from_slice(&(data.len() as u32).to_be_bytes());
                out.extend_from_slice(data);
            }
            Op::Trunc(n) => {
                out.push(1);
                out.extend_from_slice(&(*n as u32).to_be_bytes());
            }
            Op::Append(data) => {
                out.push(2);
                out.extend_from_slice(&(data.len() as u32).to_be_bytes());
                out.extend_from_slice(data);
            }
            Op::Swap(a, b, n) => {
                out.push(3);
                for x in [a, b, n] {
                    out.extend_from_slice(&(*x as u32).to_be_bytes());
                }
            }
            Op::PvSet(i, v) => {
                out.push(4);
                out.extend_from_slice(&(*i as u16).to_be_bytes());
                out.extend_from_slice(v);
            }
            Op::PvResize(n) => {
                out.push(5);
                out.extend_from_slice(&(*n as u16).to_be_bytes());
            }
            Op::CopyFrom(j, from, to, n) => {
                out.push(6);
                out.extend_from_slice(&(*j as u16).to_be_bytes());
                for x in [from, to, n] {
                    out.extend_from_slice(&(*x as u32).to_be_bytes());
                }
            }
            Op::Regrind => unreachable!("resolved before output"),
            Op::Fill(off, n, x) => {
                out.push(8);
                for v in [off, n] {
                    out.extend_from_slice(&(*v as u32).to_be_bytes());
                }
                out.push(*x);
            }
            Op::AppendFrom(j, from, n) => {
                out.push(7);
                out.extend_from_slice(&(*j as u16).to_be_bytes());
                for x in [from, n] {
                    out.extend_from_slice(&(*x as u32).to_be_bytes());
                }
            }
            Op::Delete(off, n) => {
                out.push(9);
                for v in [off, n] {
                    out.extend_from_slice(&(*v as u32).to_be_bytes());
                }
            }
            Op::Insert(off, data) => {
                out.push(10);
                out.extend_from_slice(&(*off as u32).to_be_bytes());
                out.extend_from_slice(&(data.len() as u32).to_be_bytes());
                out.extend_from_slice(data);
            }
        }
    }
    out.extend_from_slice(&keccak(cd));
    out.extend_from_slice(&keccak(&pv.concat()));
}

fn gen(dir: &FsPath, per_kind: u64, seed: u64) {
    std::fs::create_dir_all(dir).expect("mkdir");
    assert_eq!(next_width(&PoolAir::new(Kind::Transact, DEPTH)), NR, "the AIR's columns read at zeta*g");
    let t0 = Instant::now();
    let mut bases = vec![];
    let mut tries = 0;
    // Order: transfer 0, withdraw 0, transfer 1, withdraw 1, ... History 0's proofs draw a
    // query index twice.
    for k in 0..per_kind {
        let (h, t) = history(k, k == 0, None);
        tries += t;
        for (kind, cd, pv) in h {
            bases.push(base(kind, cd, &pv));
        }
    }
    // Audit v0.12 R-C-L1: the misbehaving prover's proofs (other histories), kept out of the
    // structured mutations below.
    let honest = bases.len();
    let mut twin_of = vec![];
    for (j, (name, rule)) in TWINS.iter().enumerate() {
        let (h, t) = history(per_kind + j as u64, false, Some(*rule));
        tries += t;
        for (kind, cd, pv) in h {
            bases.push(base(kind, cd, &pv));
            twin_of.push(*name);
        }
    }
    let prove_s = t0.elapsed().as_secs_f64();
    // The transcript replica above agrees with the prover's: each real nonce passes it.
    for b in &bases {
        let (state, pending) = before_pow(&b.cd, &b.pv);
        assert!(pow_ok(&state, &pending, get32(&b.cd, O_POW)), "transcript replica");
        assert_eq!(pv_vals(&b.pv).len(), pv_t::LEN);
    }
    for (i, b) in bases.iter().enumerate() {
        std::fs::write(dir.join(format!("base-{i}.bin")), &b.cd).expect("write");
        std::fs::write(dir.join(format!("base-{i}.pv")), b.pv.concat()).expect("write");
    }
    let mut cases = mutations(&bases[..honest], seed);
    // 42: each prover-built proof as it is (valid); 43: its first word at or above p (row or
    // salt) written back as v by a third party (the leaf, so the root, no longer matches).
    for (j, b) in bases.iter().enumerate().skip(honest) {
        let rule = twin_of[j - honest];
        let end = b.lay.rows + b.lay.unique.len() * (b.lay.round_bytes[0] + b.lay.round_bytes[1]);
        let twinned = (b.lay.rows..end).step_by(4).filter(|&at| get32(&b.cd, at) >= P).count();
        assert!(twinned > 0, "a prover-built proof with no word at or above p");
        cases.push(Case { class: 42, base: j, pv_base: j, ops: vec![], note: format!("{} {}: {twinned} words at or above p", b.kind, rule) });
        let at = (b.lay.rows..end).step_by(4).find(|&at| get32(&b.cd, at) >= P).expect("a twinned word");
        cases.push(Case {
            class: 43,
            base: j,
            pv_base: j,
            ops: vec![Op::Over(at, (get32(&b.cd, at) - P).to_be_bytes().to_vec())],
            note: format!("{} {}: the word at byte {at} reduced", b.kind, rule),
        });
    }
    // Drop the mutations that change nothing (a zero written over a zero, two equal queries).
    let mut kept = vec![];
    let mut noop = 0;
    for c in cases {
        let (cd, pv) = apply(&c, &bases);
        if !valid(c.class) && cd == bases[c.base].cd && pv == bases[c.base].pv {
            noop += 1;
            continue;
        }
        kept.push(c);
    }
    // Resolve the re-grinds into plain overwrites of the nonce (the file carries no search).
    for c in kept.iter_mut() {
        if let Some(k) = c.ops.iter().position(|o| matches!(o, Op::Regrind)) {
            let head = Case { ops: c.ops[..k].to_vec(), ..c.clone() };
            let (cd, pv) = apply(&head, &bases);
            c.ops[k] = Op::Over(O_POW, grind(&cd, &pv).to_be_bytes().to_vec());
        }
    }
    // Judge in parallel (4 threads).
    let t1 = Instant::now();
    let air = PoolAir::new(Kind::Transact, DEPTH);
    let verdicts: Vec<(Result<(), String>, u128)> = {
        let chunks: Vec<&[Case]> = kept.chunks(kept.len().div_ceil(4)).collect();
        std::thread::scope(|s| {
            let hs: Vec<_> = chunks
                .into_iter()
                .map(|ch| {
                    let (bases, air) = (&bases, &air);
                    s.spawn(move || {
                        ch.iter()
                            .map(|c| {
                                let (cd, pv) = apply(c, bases);
                                let t = Instant::now();
                                let r = rust_verify(&cd, &pv, air);
                                (r, t.elapsed().as_micros())
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            hs.into_iter().flat_map(|h| h.join().expect("thread")).collect()
        })
    };
    let judge_s = t1.elapsed().as_secs_f64();
    let mut bin = b"VDF1".to_vec();
    bin.extend_from_slice(&(bases.len() as u32).to_be_bytes());
    bin.extend_from_slice(&(kept.len() as u32).to_be_bytes());
    let mut tsv = String::from("case\tclass\tbase\tkind\tpv_base\trust\treason\tmicros\tnote\n");
    let mut wrong = 0;
    for (i, (c, (r, us))) in kept.iter().zip(&verdicts).enumerate() {
        let (cd, pv) = apply(c, &bases);
        enc(&mut bin, c, r.is_ok(), &cd, &pv);
        let reason = match r {
            Ok(()) => "accept".to_string(),
            Err(e) => e.chars().take(80).collect::<String>().replace(['\t', '\n'], " "),
        };
        if r.is_ok() != valid(c.class) {
            wrong += 1;
            eprintln!("RUST UNEXPECTED: case {i} class {} base {}: {reason} ({})", c.class, c.base, c.note);
        }
        writeln!(tsv, "{i}\t{}\t{}\t{}\t{}\t{}\t{reason}\t{us}\t{}", c.class, c.base, bases[c.base].kind, c.pv_base, if r.is_ok() { 1 } else { 0 }, c.note).unwrap();
    }
    std::fs::write(dir.join("cases.bin"), &bin).expect("write");
    std::fs::write(dir.join("rust.tsv"), &tsv).expect("write");
    let mut ct = String::new();
    for (id, name) in CLASSES {
        writeln!(ct, "{id}\t{name}").unwrap();
    }
    std::fs::write(dir.join("classes.tsv"), &ct).expect("write");
    let mut so = std::io::stdout();
    for (i, b) in bases.iter().enumerate() {
        let made = if i < honest { String::new() } else { format!(", prover-built ({})", twin_of[i - honest]) };
        writeln!(so, "base {i} ({}{made}): {} B, {} distinct of {NQ} query indices", b.kind, b.cd.len(), b.lay.unique.len()).unwrap();
    }
    writeln!(
        so,
        "{} proofs ({tries} proved) in {prove_s:.1} s; {} cases ({noop} no-op mutations dropped), judged by Rust in {judge_s:.1} s (4 threads); unexpected Rust verdicts: {wrong}; cases.bin {} B",
        bases.len(),
        kept.len(),
        bin.len()
    )
    .unwrap();
    if wrong != 0 {
        std::process::exit(1);
    }
}

// ------------------------------------------------------------------ the two-transaction split

/// Reads cases.bin back (the inverse of [`enc`]): per case the class, the bases, the Rust verdict
/// and the ops.
fn dec(bin: &[u8]) -> (usize, Vec<(Case, bool)>) {
    struct R<'a>(&'a [u8], usize);
    impl R<'_> {
        fn take(&mut self, n: usize) -> &[u8] {
            self.1 += n;
            &self.0[self.1 - n..self.1]
        }
        fn u(&mut self, n: usize) -> usize {
            self.take(n).iter().fold(0usize, |x, b| (x << 8) | *b as usize)
        }
    }
    let mut r = R(bin, 0);
    assert_eq!(r.take(4), b"VDF1", "cases.bin magic");
    let bases = r.u(4);
    let count = r.u(4);
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let class = r.u(2) as u16;
        let base = r.u(2);
        let pv_base = r.u(2);
        let accept = r.u(1) == 1;
        let n_ops = r.u(1);
        let mut ops = Vec::with_capacity(n_ops);
        for _ in 0..n_ops {
            let op = match r.u(1) {
                0 => {
                    let off = r.u(4);
                    let n = r.u(4);
                    Op::Over(off, r.take(n).to_vec())
                }
                1 => Op::Trunc(r.u(4)),
                2 => {
                    let n = r.u(4);
                    Op::Append(r.take(n).to_vec())
                }
                3 => Op::Swap(r.u(4), r.u(4), r.u(4)),
                4 => {
                    let i = r.u(2);
                    Op::PvSet(i, r.take(32).try_into().unwrap())
                }
                5 => Op::PvResize(r.u(2)),
                6 => Op::CopyFrom(r.u(2), r.u(4), r.u(4), r.u(4)),
                7 => Op::AppendFrom(r.u(2), r.u(4), r.u(4)),
                8 => Op::Fill(r.u(4), r.u(4), r.u(1) as u8),
                9 => Op::Delete(r.u(4), r.u(4)),
                10 => {
                    let off = r.u(4);
                    let n = r.u(4);
                    Op::Insert(off, r.take(n).to_vec())
                }
                x => panic!("unknown op {x}"),
            };
            ops.push(op);
        }
        r.take(64); // the two hashes: checked by the caller
        out.push((Case { class, base, pv_base, ops, note: String::new() }, accept));
    }
    assert_eq!(r.1, bin.len(), "cases.bin read to its end");
    (bases, out)
}

/// The public values as field elements, if they are 58 canonical words (else the relayer would
/// refuse the transact before cutting it).
fn pv_canonical(pv: &[[u8; 32]]) -> Option<Vec<Val>> {
    if pv.len() != pv_t::LEN || pv.iter().any(|w| w[..28].iter().any(|b| *b != 0) || u32::from_be_bytes(w[28..].try_into().unwrap()) >= P) {
        return None;
    }
    Some(pv_vals(pv))
}

fn cut(cd: &[u8], pv: &[Val]) -> Result<p00r_stark::calldata::SplitCalldata, String> {
    p00r_stark::calldata::split_calldata_zk(cd, PARAMS, config::AIR_ID_TRANSACT, pv, W, NR, QW)
}

/// One part as a reference (a base's part 1 or 2, its one-transaction calldata, or nothing) plus
/// the byte runs that differ: `u16 ref base (0xffff: none), u8 which (1, 2, or 0: the calldata),
/// u32 len, u16 runs, runs (u32 off, u32 n, data)`. Rebuilt as: `len` bytes, the reference's
/// first `min(len, ref len)` copied, zeros after, then each run written.
fn enc_part(out: &mut Vec<u8>, refs: &[[Vec<u8>; 3]], r: Option<(usize, usize)>, part: &[u8]) {
    let empty = vec![];
    let reference = match r {
        Some((b, w)) => &refs[b][w],
        None => &empty,
    };
    let (rb, rw) = r.map(|(b, w)| (b as u16, w as u8)).unwrap_or((0xffff, 0));
    out.extend_from_slice(&rb.to_be_bytes());
    out.push(rw);
    out.extend_from_slice(&(part.len() as u32).to_be_bytes());
    let at = |i: usize| reference.get(i).copied().unwrap_or(0);
    let mut runs: Vec<(usize, usize)> = vec![];
    let mut i = 0;
    while i < part.len() {
        if part[i] == at(i) {
            i += 1;
            continue;
        }
        let start = i;
        let mut end = i + 1;
        // Extend over gaps of fewer than 16 equal bytes.
        let mut j = end;
        while j < part.len() && j < end + 16 {
            if part[j] != at(j) {
                end = j + 1;
            }
            j += 1;
        }
        runs.push((start, end));
        i = end;
    }
    out.extend_from_slice(&u16::try_from(runs.len()).expect("runs").to_be_bytes());
    for (s, e) in runs {
        out.extend_from_slice(&(s as u32).to_be_bytes());
        out.extend_from_slice(&((e - s) as u32).to_be_bytes());
        out.extend_from_slice(&part[s..e]);
    }
}

/// The split-only mutation classes (parts, not the one-transaction calldata), all refused.
pub const SPLIT_CLASSES: &[(u16, &str)] = &[
    (100, "part 2 of another proof (another statement)"),
    (101, "part 1 of another proof (its own public values) with this proof's part 2"),
    (102, "the two parts swapped"),
    (103, "cut elsewhere: one distinct index more or fewer in part 1"),
    (104, "part 1 truncated or extended"),
    (105, "part 2 truncated, extended or empty"),
    (106, "part 1: random bit flips"),
    (107, "part 2: random bit flips"),
    (108, "part 2 multi-proof: a node dropped or an extra node"),
    (109, "part 2: a row pair duplicated, or part 1's first row pair inserted"),
    (110, "part 2: a FRI sibling value or a row word made non-canonical (+p)"),
    (111, "the one-transaction calldata given as part 1 or as part 2"),
];

fn split(dir: &FsPath, seed: u64) {
    let t0 = Instant::now();
    let bin = std::fs::read(dir.join("cases.bin")).expect("cases.bin");
    let (nb, cases) = dec(&bin);
    let bases_raw: Vec<(Vec<u8>, Vec<[u8; 32]>)> = (0..nb)
        .map(|i| {
            let cd = std::fs::read(dir.join(format!("base-{i}.bin"))).expect("base");
            let pv = std::fs::read(dir.join(format!("base-{i}.pv"))).expect("pv").chunks(32).map(|c| c.try_into().unwrap()).collect();
            (cd, pv)
        })
        .collect();
    // `apply` needs `Base`s only for their calldata and public values.
    let bases: Vec<Base> = bases_raw
        .iter()
        .map(|(cd, pv)| Base { kind: "", cd: cd.clone(), pv: pv.clone(), lay: Layout { indices: vec![], unique: vec![], rows: 0, round_bytes: [0, 0], input_nodes: [0, 0], input_node_count: 0, fri: vec![], len: 0 }, trees: vec![], fri_sib: vec![] })
        .collect();
    // Each base cut once: refs[b] = [calldata, part 1, part 2].
    let mut refs: Vec<[Vec<u8>; 3]> = vec![];
    let mut sizes = String::from("base\tcalldata\tunique\tlower\tpart1\tpart2\n");
    for (b, (cd, pv)) in bases_raw.iter().enumerate() {
        let vals = pv_canonical(pv).expect("a base's public values");
        let s = cut(cd, &vals).expect("a base proof cuts");
        let lay = p00r_stark::calldata::layout_of_zk(cd, PARAMS, config::AIR_ID_TRANSACT, &vals, W, NR, QW).expect("layout");
        let (l1, l2) = p00r_stark::calldata::split_lengths(PARAMS, W, NR, QW, S, N, &lay.indices);
        assert_eq!((s.part1.len(), s.part2.len()), (l1, l2), "split_lengths");
        assert_eq!(&s.part1[..O_Q0], &cd[..O_Q0], "part 1 starts with the header");
        writeln!(sizes, "{b}\t{}\t{}\t{}\t{}\t{}", cd.len(), s.unique, s.lower, s.part1.len(), s.part2.len()).unwrap();
        std::fs::write(dir.join(format!("base-{b}.p1")), &s.part1).expect("write");
        std::fs::write(dir.join(format!("base-{b}.p2")), &s.part2).expect("write");
        refs.push([cd.clone(), s.part1, s.part2]);
    }
    let mut out = b"VDS1".to_vec();
    out.extend_from_slice(&(nb as u32).to_be_bytes());
    let count_at = out.len();
    out.extend_from_slice(&0u32.to_be_bytes());
    let mut n = 0u32;
    let mut tsv = String::from("entry\tcase\tclass\tbase\tsingle\tcut\treason\n");
    let (mut cut_ok, mut cut_refused, mut valid_refused) = (0, 0, 0);
    // 1. Every corpus case: cut its exact calldata (as the relayer would).
    for (i, (c, accept)) in cases.iter().enumerate() {
        let (cd, pv) = apply(c, &bases);
        out.push(0);
        out.extend_from_slice(&(i as u32).to_be_bytes());
        out.extend_from_slice(&c.class.to_be_bytes());
        out.extend_from_slice(&(c.base as u16).to_be_bytes());
        out.extend_from_slice(&(c.pv_base as u16).to_be_bytes());
        out.push(*accept as u8);
        let r = pv_canonical(&pv).ok_or_else(|| "public values".to_string()).and_then(|v| cut(&cd, &v));
        match &r {
            Ok(s) => {
                out.push(0);
                enc_part(&mut out, &refs, Some((c.base, 1)), &s.part1);
                enc_part(&mut out, &refs, Some((c.base, 2)), &s.part2);
                cut_ok += 1;
            }
            Err(_) => {
                out.push(1);
                cut_refused += 1;
                if *accept {
                    valid_refused += 1;
                    eprintln!("A VALID CASE DOES NOT CUT: case {i} class {}", c.class);
                }
            }
        }
        let reason = match &r {
            Ok(s) => format!("cut {} / {} B", s.part1.len(), s.part2.len()),
            Err(e) => e.chars().take(80).collect::<String>().replace(['\t', '\n'], " "),
        };
        writeln!(tsv, "{n}\t{i}\t{}\t{}\t{}\t{}\t{reason}", c.class, c.base, *accept as u8, r.is_ok() as u8).unwrap();
        n += 1;
    }
    // 2. Split-only mutations of every base's parts.
    let mut rng = StdRng::seed_from_u64(seed);
    let push = |out: &mut Vec<u8>, tsv: &mut String, n: &mut u32, class: u16, b: usize, pvb: usize, p1: (Option<(usize, usize)>, Vec<u8>), p2: (Option<(usize, usize)>, Vec<u8>), note: &str| {
        out.push(1);
        out.extend_from_slice(&u32::MAX.to_be_bytes());
        out.extend_from_slice(&class.to_be_bytes());
        out.extend_from_slice(&(b as u16).to_be_bytes());
        out.extend_from_slice(&(pvb as u16).to_be_bytes());
        out.push(0);
        out.push(0);
        enc_part(out, &refs, p1.0, &p1.1);
        enc_part(out, &refs, p2.0, &p2.1);
        writeln!(tsv, "{n}\t-\t{class}\t{b}\t0\t1\t{note}").unwrap();
        *n += 1;
    };
    for b in 0..nb {
        let (cd, pv) = &bases_raw[b];
        let vals = pv_canonical(pv).unwrap();
        let [_, p1, p2] = refs[b].clone();
        let lay = p00r_stark::calldata::layout_of_zk(cd, PARAMS, config::AIR_ID_TRANSACT, &vals, W, NR, QW).unwrap();
        let cut_idx = lay.unique[lay.unique.len() / 2];
        let hi: Vec<usize> = lay.indices.iter().copied().filter(|&i| i >= cut_idx).collect();
        // The upper half's layout as a one-transaction query section: its offsets minus the header.
        let lh = p00r_stark::calldata::layout(PARAMS, W, NR, QW, S, N, &hi);
        let rel = |x: usize| x - O_Q0;
        let j = (b + 1) % nb;
        let k1 = Some((b, 1));
        let k2 = Some((b, 2));
        push(&mut out, &mut tsv, &mut n, 100, b, b, (k1, p1.clone()), (Some((j, 2)), refs[j][2].clone()), "p2 of base j");
        push(&mut out, &mut tsv, &mut n, 101, b, j, (Some((j, 1)), refs[j][1].clone()), (k2, p2.clone()), "p1 of base j, pv of base j");
        push(&mut out, &mut tsv, &mut n, 102, b, b, (k2, p2.clone()), (k1, p1.clone()), "swapped");
        // 103: one distinct index moved across the cut, both ways (rows, multi-proofs and FRI
        // re-encoded by the encoder for the shifted index sets).
        for shift in [-1i64, 1] {
            if let Some((a, c2)) = recut(cd, &vals, &lay, shift) {
                push(&mut out, &mut tsv, &mut n, 103, b, b, (k1, a), (k2, c2), &format!("cut moved by {shift}"));
            }
        }
        for (cls, which, part) in [(104u16, 1usize, &p1), (105, 2, &p2)] {
            let mut t = |m: Vec<u8>, note: &str| {
                let (x, y) = if which == 1 { ((k1, m), (k2, p2.clone())) } else { ((k1, p1.clone()), (k2, m)) };
                push(&mut out, &mut tsv, &mut n, cls, b, b, x, y, note);
            };
            t(part[..part.len() - 1].to_vec(), "one byte short");
            t(part[..part.len() - 32].to_vec(), "32 bytes short");
            let mut e = part.clone();
            e.push(0);
            t(e, "one byte more");
            let mut e = part.clone();
            e.extend_from_slice(&[7u8; 32]);
            t(e, "32 bytes more");
            if which == 1 {
                t(part[..O_Q0].to_vec(), "the header only");
            } else {
                t(vec![], "empty");
            }
        }
        for (cls, which, part) in [(106u16, 1usize, &p1), (107, 2, &p2)] {
            for _ in 0..24 {
                let mut m = part.clone();
                let at = rng.gen_range(0..m.len());
                let bit = rng.gen_range(0..8);
                m[at] ^= 1 << bit;
                let (x, y) = if which == 1 { ((k1, m), (k2, p2.clone())) } else { ((k1, p1.clone()), (k2, m)) };
                push(&mut out, &mut tsv, &mut n, cls, b, b, x, y, &format!("bit {bit} of byte {at}"));
            }
        }
        // 108: part 2's trace multi-proof, its first node dropped; an extra node before it.
        let t0 = rel(lh.input_nodes[0]);
        let mut m = p2.clone();
        m.drain(t0..t0 + 32);
        push(&mut out, &mut tsv, &mut n, 108, b, b, (k1, p1.clone()), (k2, m), "trace node dropped");
        let mut m = p2.clone();
        m.splice(t0..t0, p2[t0..t0 + 32].iter().copied());
        push(&mut out, &mut tsv, &mut n, 108, b, b, (k1, p1.clone()), (k2, m), "trace node sent twice");
        let f = &lh.fri[N - 1];
        let mut m = p2.clone();
        m.drain(rel(f.nodes)..rel(f.nodes) + 32 * f.node_count.min(1));
        push(&mut out, &mut tsv, &mut n, 108, b, b, (k1, p1.clone()), (k2, m), "last FRI round: a node dropped");
        // 109: a row pair duplicated in part 2; part 1's first row pair inserted in part 2.
        let rb = lh.row_bytes();
        let mut m = p2.clone();
        m.splice(0..0, p2[..rb].iter().copied());
        push(&mut out, &mut tsv, &mut n, 109, b, b, (k1, p1.clone()), (k2, m), "first row pair twice");
        let mut m = p2.clone();
        m.splice(0..0, p1[O_Q0..O_Q0 + rb].iter().copied());
        push(&mut out, &mut tsv, &mut n, 109, b, b, (k1, p1.clone()), (k2, m), "part 1's first row pair");
        // 110: a FRI sibling value of part 2 (+p on its first coefficient) and a trace row word.
        if let Some(f) = lh.fri.iter().find(|f| f.sibling_count > 0) {
            let at = rel(f.siblings);
            let mut m = p2.clone();
            let x = u32::from_be_bytes(m[at..at + 4].try_into().unwrap());
            if x < P {
                m[at..at + 4].copy_from_slice(&(x + P).to_be_bytes());
                push(&mut out, &mut tsv, &mut n, 110, b, b, (k1, p1.clone()), (k2, m), "FRI sibling + p");
            }
        }
        let mut m = p2.clone();
        let x = u32::from_be_bytes(m[0..4].try_into().unwrap());
        m[0..4].copy_from_slice(&(if x < P { x + P } else { x - P }).to_be_bytes());
        push(&mut out, &mut tsv, &mut n, 110, b, b, (k1, p1.clone()), (k2, m), "part 2's first row word + p (a third party's)");
        push(&mut out, &mut tsv, &mut n, 111, b, b, (Some((b, 0)), cd.clone()), (k2, p2.clone()), "the calldata as part 1");
        push(&mut out, &mut tsv, &mut n, 111, b, b, (k1, p1.clone()), (Some((b, 0)), cd.clone()), "the calldata as part 2");
    }
    out[count_at..count_at + 4].copy_from_slice(&n.to_be_bytes());
    std::fs::write(dir.join("split-cases.bin"), &out).expect("write");
    std::fs::write(dir.join("split.tsv"), &tsv).expect("write");
    std::fs::write(dir.join("split-sizes.tsv"), &sizes).expect("write");
    let mut ct = String::new();
    for (id, name) in SPLIT_CLASSES {
        writeln!(ct, "{id}\t{name}").unwrap();
    }
    std::fs::write(dir.join("split-classes.tsv"), &ct).expect("write");
    println!(
        "{} corpus cases: {cut_ok} cut, {cut_refused} refused by the encoder ({valid_refused} of them valid); {} split-only mutations; split-cases.bin {} B; {:.1} s",
        cases.len(),
        n as usize - cases.len(),
        out.len(),
        t0.elapsed().as_secs_f64()
    );
    if valid_refused != 0 {
        std::process::exit(1);
    }
}

/// The parts if the cut were `shift` distinct indices off the median (class 103): the split
/// encoder's own rule with another cut, which the verifier (median only) must refuse.
fn recut(cd: &[u8], pv: &[Val], lay: &Layout, shift: i64) -> Option<(Vec<u8>, Vec<u8>)> {
    let lower = (lay.unique.len() / 2) as i64 + shift;
    if lower < 1 || lower as usize >= lay.unique.len() {
        return None;
    }
    p00r_stark::calldata::split_calldata_zk_at(cd, PARAMS, config::AIR_ID_TRANSACT, pv, W, NR, QW, lower as usize).ok().map(|s| (s.part1, s.part2))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("gen") if args.len() == 4 => gen(FsPath::new(&args[1]), args[2].parse().expect("N_PER_KIND"), args[3].parse().expect("SEED")),
        Some("split") if args.len() == 3 => split(FsPath::new(&args[1]), args[2].parse().expect("SEED")),
        _ => {
            eprintln!("usage: verdiff gen OUT_DIR N_PER_KIND SEED | verdiff split CORPUS_DIR SEED");
            std::process::exit(2)
        }
    }
}
