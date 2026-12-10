//! End to end: honest proofs verify; a wrong nullifier, a broken Merkle path, an unbalanced
//! transfer, a mutated proof and changed public values are refused.

use crate::air::{Kind, PoolAir, Role};
use crate::note::{commitment, digest_from_u64, ExtData, Keys, LeanImt, Note, Path};
use crate::poseidon2::{h, h_input, permute_trace, Digest, F, TAG_NF};
use crate::prover::*;
use crate::DEPTH;
use p3_field::AbstractField;
use p3_matrix::Matrix;

const POOL: [u8; 20] = [0x11; 20];
const CHAIN: u64 = 84532;

struct Fx {
    tree: LeanImt,
    alice: Keys,
    bob: Keys,
    /// (note, leaf index)
    owned: Vec<(Note, usize)>,
}

fn fixture() -> Fx {
    let alice = Keys::from_sk(digest_from_u64(1));
    let bob = Keys::from_sk(digest_from_u64(2));
    let mut tree = LeanImt::default();
    let mut owned = vec![];
    for (i, (asset, value)) in [(1u32, 500u128), (1, 300), (2, 10_000), (1, 7)].into_iter().enumerate() {
        // Deposits: rho is a fresh public nonce.
        let note = Note { asset, value, pk: alice.pk, blinding: digest_from_u64(100 + i as u64), rho: digest_from_u64(200 + i as u64) };
        let leaf = tree.insert(note.cm());
        owned.push((note, leaf));
    }
    // Some other leaves after them, so paths have both directions and pass-ups.
    for i in 0..5 {
        tree.insert(digest_from_u64(900 + i));
    }
    Fx { tree, alice, bob, owned }
}

fn input(fx: &Fx, k: usize, slot: bool) -> InputWitness {
    let (note, leaf) = fx.owned[k];
    InputWitness { sk: fx.alice.sk, value: note.value, blinding: note.blinding, rho: note.rho, slot, path: fx.tree.path(leaf, DEPTH) }
}

fn dummy_input(fx: &Fx) -> InputWitness {
    InputWitness { sk: fx.alice.sk, value: 0, blinding: digest_from_u64(77), rho: digest_from_u64(78), slot: false, path: Path::dummy(DEPTH) }
}

fn out_to(keys: &Keys, value: u128, slot: bool, seed: u64) -> OutputWitness {
    OutputWitness { p: h(&keys.pk, &digest_from_u64(seed), crate::poseidon2::TAG_P), value, slot }
}

fn ext(withdraw: [u128; 2], fee: u128) -> ExtData {
    ExtData {
        recipient: [0x22; 20],
        executor: [0; 20],
        withdraw,
        fee,
        fee_slot: 0,
        gas_drop: 0,
        valid_after: 0,
        deadline: 1 << 40,
        ciphertext: [vec![1; 1185], vec![2; 1185]],
    }
}

/// Alice sends 700 of asset 1 to Bob and keeps 100 (500 + 300 in).
fn transfer(fx: &Fx) -> (TransactWitness, TransactPublic) {
    let w = TransactWitness {
        slot_asset: [1, 2],
        ins: [input(fx, 0, false), input(fx, 1, false)],
        outs: [out_to(&fx.bob, 700, false, 1), out_to(&fx.alice, 100, false, 2)],
    };
    let e = ext([0, 0], 0);
    let p = transact_public(&w, fx.tree.root(), [0, 0], e.hash(CHAIN, &POOL));
    (w, p)
}

/// Alice withdraws 90 of asset 2 and pays a 10 fee in it (10,000 in, 9,900 back to her).
fn withdraw(fx: &Fx) -> (TransactWitness, TransactPublic) {
    let w = TransactWitness {
        slot_asset: [2, 1],
        ins: [input(fx, 2, false), dummy_input(fx)],
        outs: [out_to(&fx.alice, 9_900, false, 3), out_to(&fx.alice, 0, true, 4)],
    };
    let e = ext([90, 0], 10);
    assert_eq!(e.outflow(0), 100);
    let p = transact_public(&w, fx.tree.root(), [e.outflow(0), e.outflow(1)], e.hash(CHAIN, &POOL));
    (w, p)
}

/// Refused by the STARK verifier itself (not by a parse or height check).
fn refused(r: Result<(), VerifyError>) -> bool {
    matches!(r, Err(VerifyError::Refused(_)))
}

/// The rows of the honest trace break no constraint; returns the broken (row, constraint) pairs
/// of `w` and `p`.
fn broken(w: &TransactWitness, p: &TransactPublic) -> Vec<(usize, usize)> {
    let air = PoolAir::new(Kind::Transact, DEPTH);
    crate::check::failures(&air, &transact_trace(&air, w, p), &p.to_vec())
}

#[test]
fn schedule_is_64_rows_and_64_blinding_rows_at_depth_24() {
    // 64 blinding rows in PQ9's configuration, 192 under P2 (`params-p2`).
    let air = PoolAir::new(Kind::Transact, DEPTH);
    let f = crate::config::HEIGHT_FACTOR;
    assert_eq!((air.active_rows(), air.height(), air.blinding_rows()), (64, 64 * f, 64 * (f - 1)));
    assert!(air.blinding_rows() >= p00r_stark::zk::random_rows_needed(crate::config::PARAMS));
    assert!(!air.roles.contains(&Role::Pad));
    assert_eq!(PoolAir::new(Kind::Deposit, 0).height(), 4 * f);
}

#[test]
fn honest_transfer_verifies() {
    let fx = fixture();
    let (w, p) = transfer(&fx);
    assert_eq!(broken(&w, &p), vec![]);
    let proof = prove_transact(DEPTH, &w, &p);
    verify_transact(DEPTH, &p, &proof).expect("an honest transfer verifies");
}

#[test]
fn honest_withdrawal_verifies_and_its_publics_are_bound() {
    let fx = fixture();
    let (w, p) = withdraw(&fx);
    assert_eq!(p.pa, [2, 0]);
    assert_eq!(broken(&w, &p), vec![]);
    let proof = prove_transact(DEPTH, &w, &p);
    verify_transact(DEPTH, &p, &proof).expect("an honest withdrawal verifies");
    // The same proof with another outflow, asset, extHash or root: refused.
    let mut q = p.clone();
    q.out[0] = 101;
    assert!(refused(verify_transact(DEPTH, &q, &proof)));
    let mut q = p.clone();
    q.pa[0] = 1;
    assert!(refused(verify_transact(DEPTH, &q, &proof)));
    let mut q = p.clone();
    q.ext = ext([91, 0], 9).hash(CHAIN, &POOL);
    assert!(refused(verify_transact(DEPTH, &q, &proof)));
    let mut q = p.clone();
    q.root[3] += F::one();
    assert!(refused(verify_transact(DEPTH, &q, &proof)));
}

#[test]
fn a_withdrawal_claiming_another_asset_is_refused() {
    // The prover says asset 1 leaves (pa = 1) while the slot holds asset 2.
    let fx = fixture();
    let (w, mut p) = withdraw(&fx);
    p.pa[0] = 1;
    let proof = prove_transact(DEPTH, &w, &p);
    assert!(refused(verify_transact(DEPTH, &p, &proof)));
}

#[test]
fn a_wrong_nullifier_is_refused() {
    let fx = fixture();
    let (w, p) = transfer(&fx);
    // (a) An honest proof checked against another nullifier.
    let proof = prove_transact(DEPTH, &w, &p);
    let mut q = p.clone();
    q.nf[1][0] += F::one();
    assert!(refused(verify_transact(DEPTH, &q, &proof)));
    // (b) A dishonest prover hashes another nullifier key on the NF row (a fresh nullifier for
    // a spent note) and publishes that row's output: refused.
    let air = PoolAir::new(Kind::Transact, DEPTH);
    let mut trace = transact_trace(&air, &w, &p);
    let nf_row = air.roles.iter().position(|r| *r == Role::Nf(0)).unwrap();
    let cm0 = {
        let row = trace.row_slice(nf_row);
        core::array::from_fn::<F, 8, _>(|j| row[air.c.cm + j])
    };
    let fake_nk = digest_from_u64(4242);
    let input = h_input(&fake_nk, &cm0, TAG_NF);
    let (out, cols) = permute_trace(input);
    let wdt = air.c.width;
    for i in 0..24 {
        trace.values[nf_row * wdt + air.c.inp + i] = input[i];
    }
    for (i, v) in cols.into_iter().enumerate() {
        trace.values[nf_row * wdt + air.c.sbox + i] = v;
    }
    let mut q = p.clone();
    q.nf[0] = core::array::from_fn(|j| out[j]);
    // Output 0's rho is the published nullifier: recompute its commitment to match.
    q.cm[0] = commitment(1, 700, &w.outs[0].p, &q.nf[0]);
    assert!(!crate::check::failures(&air, &trace, &q.to_vec()).is_empty());
    let proof = prove(&air, trace, &q.to_vec());
    assert!(refused(verify_transact(DEPTH, &q, &proof)));
}

#[test]
fn a_broken_merkle_path_is_refused() {
    let fx = fixture();
    let (mut w, p) = transfer(&fx);
    // A note that is not in the tree, with a path that does not lead to the root.
    let lvl = w.ins[1].path.empty.iter().position(|e| !e).unwrap();
    w.ins[1].path.siblings[lvl][0] += F::one();
    assert!(!broken(&w, &p).is_empty());
    let proof = prove_transact(DEPTH, &w, &p);
    assert!(refused(verify_transact(DEPTH, &p, &proof)));
    // A forged note (value 300 never deposited) with an honest-looking path of another leaf.
    let (mut w, _) = transfer(&fx);
    w.ins[1].value = 301;
    w.outs[1].value = 101;
    let p = transact_public(&w, fx.tree.root(), [0, 0], ext([0, 0], 0).hash(CHAIN, &POOL));
    let proof = prove_transact(DEPTH, &w, &p);
    assert!(refused(verify_transact(DEPTH, &p, &proof)));
}

#[test]
fn an_unbalanced_transfer_is_refused() {
    let fx = fixture();
    let (mut w, _) = transfer(&fx);
    w.outs[0].value = 701; // 801 out of 800 in
    let p = transact_public(&w, fx.tree.root(), [0, 0], ext([0, 0], 0).hash(CHAIN, &POOL));
    // Only the last row's balance check breaks.
    let b = broken(&w, &p);
    assert!(!b.is_empty() && b.iter().all(|(row, _)| *row == 63), "{b:?}");
    let proof = prove_transact(DEPTH, &w, &p);
    assert!(refused(verify_transact(DEPTH, &p, &proof)));
    // Value moved across slots (asset 1 in, asset 2 out) is refused too.
    let (mut w, _) = transfer(&fx);
    w.outs[1].slot = true;
    let p = transact_public(&w, fx.tree.root(), [0, 0], ext([0, 0], 0).hash(CHAIN, &POOL));
    let proof = prove_transact(DEPTH, &w, &p);
    assert!(refused(verify_transact(DEPTH, &p, &proof)));
}

#[test]
fn a_mutated_proof_is_refused() {
    let fx = fixture();
    let (w, p) = transfer(&fx);
    let proof = prove_transact(DEPTH, &w, &p);
    verify_transact(DEPTH, &p, &proof).unwrap();
    let n = proof.len();
    // Bytes across the proof: commitments, opened values, the FRI layers, the query paths.
    let mut positions: Vec<usize> = (0..16).map(|i| 8 + i * (n - 24) / 16).collect();
    positions.push(n - 9);
    for pos in positions {
        let mut bad = proof.clone();
        bad[pos] ^= 0x01;
        let r = verify_transact(DEPTH, &p, &bad);
        assert!(matches!(r, Err(VerifyError::Refused(_)) | Err(VerifyError::Malformed(_))), "a flipped byte at {pos} of {n}: {r:?}");
    }
    // A proof for another height.
    let mut bad = proof.clone();
    bad[n - 8] ^= 1;
    assert!(matches!(verify_transact(DEPTH, &p, &bad), Err(VerifyError::WrongHeight { .. })));
    // A deposit proof is not a transact proof.
    let dp = deposit_case();
    let dproof = prove_deposit(&dp.0, &dp.1);
    assert!(verify_transact(DEPTH, &p, &dproof).is_err());
}

/// The bincode path (`prover::verify`, the web app's local check) judges the same statement as the
/// calldata path, so it must refuse the same re-encodings: a field word written as its value + p
/// (non-canonical, the same residue), bytes after the proof, an overflowing length prefix
/// (PQ13 verifier differential, 2026-12-05).
#[test]
fn the_bincode_path_refuses_reencodings() {
    let fx = fixture();
    let (w, p) = transfer(&fx);
    let proof = prove_transact(DEPTH, &w, &p);
    verify_transact(DEPTH, &p, &proof).unwrap();
    // Layout: trace commitment [32], quotient commitment [32], trace_local: u64 length, then
    // 4 x u32 little-endian per element. Byte 72 is trace_local[0]'s first word.
    let word = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    assert_eq!(u64::from_le_bytes(proof[64..72].try_into().unwrap()), 393);
    let mut noncanon = proof.clone();
    let v = word(&proof, 72);
    noncanon[72..76].copy_from_slice(&(v + 2013265921).to_le_bytes());
    let r = verify_transact(DEPTH, &p, &noncanon);
    assert!(matches!(r, Err(VerifyError::Malformed(_))), "a word + p: {r:?}");
    // Eight more bytes that repeat the height (the height pin reads the last eight).
    let mut long = proof.clone();
    let log_h = PoolAir::new(Kind::Transact, DEPTH).height().trailing_zeros() as u64;
    long.extend_from_slice(&log_h.to_le_bytes());
    let r = verify_transact(DEPTH, &p, &long);
    assert!(matches!(r, Err(VerifyError::Malformed(_))), "trailing bytes: {r:?}");
    // A length prefix of 2^64 - 1: an error, not a panic or an allocation.
    let mut huge = proof.clone();
    huge[64..72].copy_from_slice(&u64::MAX.to_le_bytes());
    let r = verify_transact(DEPTH, &p, &huge);
    assert!(matches!(r, Err(VerifyError::Malformed(_))), "length 2^64 - 1: {r:?}");
}

fn deposit_case() -> (DepositWitness, DepositPublic) {
    let keys = Keys::from_sk(digest_from_u64(5));
    let pp = h(&keys.pk, &digest_from_u64(6), crate::poseidon2::TAG_P);
    let rho: Digest = digest_from_u64(7);
    let amount = 123_456_789_012_345_678_901u128; // 123.45 tokens at 18 decimals, > 2^64
    let cm = commitment(3, amount, &pp, &rho);
    let e = ext([0, 0], 0).hash(CHAIN, &POOL);
    (DepositWitness { p: pp }, DepositPublic { asset: 3, amount, rho, cm, ext: e })
}

#[test]
fn honest_deposit_verifies_and_another_amount_is_refused() {
    let (w, p) = deposit_case();
    let proof = prove_deposit(&w, &p);
    verify_deposit(&p, &proof).expect("an honest deposit verifies");
    let mut q = p.clone();
    q.amount += 1;
    assert!(refused(verify_deposit(&q, &proof)));
    // A prover claiming a larger amount for the same commitment cannot make a proof.
    let proof = prove_deposit(&w, &q);
    assert!(refused(verify_deposit(&q, &proof)));
}

#[test]
fn constraint_counts() {
    let t = PoolAir::new(Kind::Transact, DEPTH);
    let d = PoolAir::new(Kind::Deposit, 0);
    let nt = crate::check::count(&t, t.c.width, t.num_public());
    let nd = crate::check::count(&d, d.c.width, d.num_public());
    println!("transact: width {} height {} constraints {nt}; deposit: width {} height {} constraints {nd}", t.c.width, t.height(), d.c.width, d.height());
    let f = crate::config::HEIGHT_FACTOR;
    assert_eq!((t.c.width, t.height(), nt), (393, 64 * f, 669));
    assert_eq!((d.c.width, d.height(), nd), (333, 4 * f, 313));
}

#[test]
fn a_dummy_input_needs_no_path_but_adds_nothing() {
    // A zero-value input with any path verifies (as v0.1): it adds 0 to the balance. Giving it a
    // nonzero value without a path is refused.
    let fx = fixture();
    let (w, p) = withdraw(&fx);
    let proof = prove_transact(DEPTH, &w, &p);
    verify_transact(DEPTH, &p, &proof).unwrap();
    let mut w2 = w.clone();
    w2.ins[1].value = 5;
    w2.outs[1].value = 5;
    let p2 = transact_public(&w2, fx.tree.root(), p.out, p.ext);
    assert!(!broken(&w2, &p2).is_empty());
    let proof = prove_transact(DEPTH, &w2, &p2);
    assert!(refused(verify_transact(DEPTH, &p2, &proof)));
}

/// The default build is PQ9's configuration byte for byte: the Rust calldata verifier still
/// accepts every committed base proof of the verifier differential (honest and prover-built, made
/// before the extension degree became a feature) and refuses one changed byte.
#[cfg(not(any(feature = "params-p2", feature = "params-pq2")))]
#[test]
fn the_committed_differential_bases_still_verify() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../contracts/test/fixtures/stark/differential/");
    let air = PoolAir::new(Kind::Transact, DEPTH);
    for k in 0..14 {
        let cd = std::fs::read(format!("{dir}base-{k}.bin")).expect("base calldata");
        let pv = std::fs::read(format!("{dir}base-{k}.pv")).expect("base public values");
        assert_eq!(pv.len(), 32 * air.num_public());
        let public: Vec<F> = pv.chunks(32).map(|w| F::from_canonical_u32(u32::from_be_bytes(w[28..].try_into().unwrap()))).collect();
        verify_calldata(&air, &public, &cd).unwrap_or_else(|e| panic!("base {k}: {e:?}"));
        let mut bad = cd.clone();
        bad[1] ^= 1; // the trace commitment
        assert!(verify_calldata(&air, &public, &bad).is_err(), "base {k} with a changed root");
    }
}

/// The split for the P2 two-transaction pool (DECISIONS 2026-12-07), in either configuration:
/// the calldata cut at the median of its distinct query indices; the one-transaction calldata is
/// what `to_calldata` gave (the split reads it, never re-encodes it); the parts' lengths are
/// `split_lengths`'; part 1 begins with the one-transaction header; cutting a mutated calldata is
/// refused (the cut runs the strict reader).
#[test]
fn a_transfer_cuts_in_two_at_the_median() {
    use crate::config;
    let air = PoolAir::new(Kind::Transact, DEPTH);
    let fx = fixture();
    let (w, p) = transfer(&fx);
    let proof = prove_transact(DEPTH, &w, &p);
    let public = p.to_vec();
    let cd = to_calldata(&air, &public, &proof).expect("calldata");
    let again = cd.clone();
    let s = split_calldata(&air, &public, &cd).expect("cuts");
    assert_eq!(cd, again);
    let lay = calldata_layout(&air, &public, &cd).expect("layout");
    assert_eq!(s.unique, lay.unique.len());
    assert_eq!(s.lower, s.unique / 2);
    let n = air.height().trailing_zeros() as usize;
    let (l1, l2) = config::calldata::split_lengths(config::PARAMS, air.c.width, next_width(&air), quotient_width(&air), p00r_stark::salted::SALT_ELEMS, n, &lay.indices);
    assert_eq!((s.part1.len(), s.part2.len()), (l1, l2), "split_lengths");
    assert_eq!(s.part1[..lay.rows], cd[..lay.rows], "part 1 starts with the header");
    eprintln!("split: calldata {} B -> part 1 {} B + part 2 {} B ({} of {} distinct indices in part 1)", cd.len(), s.part1.len(), s.part2.len(), s.lower, s.unique);
    let mut bad = cd.clone();
    bad[lay.row(0, 0) + 3] ^= 1;
    assert!(split_calldata(&air, &public, &bad).is_err() || verify_calldata(&air, &public, &bad).is_err());
}

/// Configuration P2 (ROADMAP-post-quantum-v0.3 §4, `--features params-p2`): a transfer proved and
/// verified over BabyBear^5 with 46 queries and 20 grinding bits on a 256-row trace, through the
/// bincode path and the calldata path; mutated calldata is refused. Prints sizes and times (the
/// release numbers come from `cargo test --release --features params-p2`).
#[cfg(feature = "params-p2")]
#[test]
fn p2_transfer_proves_verifies_and_a_mutated_proof_is_refused() {
    use crate::config;
    assert_eq!(config::EXT_DEGREE, 5);
    assert_eq!((config::LOG_BLOWUP, config::NUM_QUERIES, config::POW_BITS), (4, 46, 20));
    let air = PoolAir::new(Kind::Transact, DEPTH);
    assert_eq!((air.height(), air.blinding_rows()), (256, 192));
    let fx = fixture();
    let (w, p) = transfer(&fx);
    let t0 = std::time::Instant::now();
    let proof = prove_transact(DEPTH, &w, &p);
    let prove_ms = t0.elapsed().as_secs_f64() * 1e3;
    let t1 = std::time::Instant::now();
    verify_transact(DEPTH, &p, &proof).expect("an honest P2 transfer verifies");
    let verify_ms = t1.elapsed().as_secs_f64() * 1e3;
    let public = p.to_vec();
    let cd = to_calldata(&air, &public, &proof).expect("calldata");
    let lay = calldata_layout(&air, &public, &cd).expect("layout");
    assert_eq!(cd.len(), lay.len);
    verify_calldata(&air, &public, &cd).expect("the P2 calldata verifies");
    eprintln!(
        "P2 transfer: bincode {} B, calldata {} B ({} distinct of {} query indices), quotient width {}, next width {}, prove {prove_ms:.0} ms, verify {verify_ms:.0} ms",
        proof.len(),
        cd.len(),
        lay.unique.len(),
        config::NUM_QUERIES,
        quotient_width(&air),
        next_width(&air)
    );
    // One flipped bit in the header's values, the trace and quotient rows, the multi-proofs, the
    // FRI rounds' sibling values and nodes, the grinding witness and the last byte: each refused.
    let e = config::EXT_DEGREE;
    let mut positions = vec![1, 33, 65 + 3, 65 + 4 * e + 3, lay.rows - 1, lay.rows - 5, lay.row(0, 0) + 3, lay.row(0, 1) + 3, lay.input_nodes[0], lay.input_nodes[1]];
    for l in &lay.fri {
        if l.sibling_count > 0 {
            positions.push(l.siblings + 3);
        }
        if l.node_count > 0 {
            positions.push(l.nodes);
        }
    }
    positions.push(cd.len() - 1);
    for pos in positions {
        let mut bad = cd.clone();
        bad[pos] ^= 0x01;
        assert!(verify_calldata(&air, &public, &bad).is_err(), "a flipped bit at byte {pos} of {} was accepted", cd.len());
    }
    // A changed public value.
    let mut q = public.clone();
    q[0] += F::one();
    assert!(verify_calldata(&air, &q, &cd).is_err());
    // The bincode proof with a flipped byte in its opened values.
    let mut bad = proof.clone();
    bad[80] ^= 1;
    assert!(verify_transact(DEPTH, &p, &bad).is_err());
}
