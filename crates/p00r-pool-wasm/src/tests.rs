// SPDX-License-Identifier: MIT OR Apache-2.0
//! Native tests: keys and addresses, note encryption v2 with 8-lane blinding, a deposit, a
//! transfer and a withdrawal round-tripping through the logs `PrivatePoolV2` emits, the proof
//! checked against the public values the pool builds, and the blinding (two proofs of one
//! statement differ). The contract's own acceptance is the browser gate's: web/app/run-pool.sh.

use super::*;
use crate::abi::{topic, SIG_DEPOSITED, SIG_TRANSACT, SIG_TRANSACTED};
use crate::keys::{unpack, KeyError};
use p00r_pool_stark::prover::TransactPublic;

const POOL: [u8; 20] = [0x11; 20];
const CHAIN: u64 = 31337;

fn seed(i: u8) -> [u8; 64] {
    [i; 64]
}

fn w_u(x: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&x.to_be_bytes());
    w
}

fn tail(b: &[u8]) -> Vec<u8> {
    let mut out = w_u(b.len() as u128).to_vec();
    out.extend_from_slice(b);
    out.resize(32 + b.len().div_ceil(32) * 32, 0);
    out
}

/// A stand-in for `PrivatePoolV2`'s logs: leaves, root sequence numbers, events.
#[derive(Default)]
struct Chain {
    leaves: Vec<Digest>,
    logs: Vec<RawLog>,
    block: u64,
    seq: u64,
}

impl Chain {
    fn deposit(&mut self, asset: u32, amount: u128, p: &Digest, ct: &[u8]) -> Digest {
        self.block += 1;
        self.seq += 1;
        let leaf = self.leaves.len() as u64;
        let cm = deposit_commitment(asset, amount, p, leaf);
        self.leaves.push(cm);
        let mut d = vec![];
        for w in [w_u(amount), pack(&cm), w_u(leaf as u128), w_u(self.seq as u128), w_u(5 * 32)] {
            d.extend(w);
        }
        d.extend(tail(ct));
        self.logs.push(RawLog { block: self.block, topics: vec![topic(SIG_DEPOSITED), w_u(asset as u128)], data: d });
        cm
    }

    fn transact(&mut self, out: &Value) {
        self.block += 1;
        self.seq += 1;
        let a = &out["args"];
        let f = |v: &Value| unpack(&unhex(v.as_str().unwrap(), "d").unwrap().try_into().unwrap()).unwrap();
        let nf = [f(&a["nullifiers"][0]), f(&a["nullifiers"][1])];
        let cm = [f(&a["commitments"][0]), f(&a["commitments"][1])];
        let first = self.leaves.len() as u64;
        self.leaves.extend(cm);
        let (c0, c1) = cts(out);
        let t0 = tail(&c0);
        let mut d = vec![];
        for w in [pack(&nf[0]), pack(&nf[1]), pack(&cm[0]), pack(&cm[1]), w_u(first as u128), w_u(self.seq as u128), w_u(8 * 32), w_u((8 * 32 + t0.len()) as u128)] {
            d.extend(w);
        }
        d.extend(t0);
        d.extend(tail(&c1));
        self.logs.push(RawLog { block: self.block, topics: vec![topic(SIG_TRANSACTED)], data: d });
    }

    fn root(&self) -> Digest {
        let mut t = LeanImt::default();
        for l in &self.leaves {
            t.insert(*l);
        }
        t.root()
    }
}

/// The two ciphertexts, read back out of the calldata (ExtData's last two `bytes`).
fn cts(out: &Value) -> (Vec<u8>, Vec<u8>) {
    let cd = unhex(out["calldata"].as_str().unwrap(), "cd").unwrap();
    let body = &cd[4..];
    let word = |at: usize| u64::from_be_bytes(body[at + 24..at + 32].try_into().unwrap()) as usize;
    let e = word(32);
    let read = |off: usize| {
        let len = word(e + off);
        body[e + off + 32..e + off + 32 + len].to_vec()
    };
    (read(word(e + 9 * 32)), read(word(e + 10 * 32)))
}

/// The proof's bytes and the 58 public values exactly as `PrivatePoolV2.transact` builds them
/// from its own arguments (root, nullifiers, commitments, slot assets, outflows, extHash).
fn as_the_pool_sees_it(out: &Value) -> (Vec<u8>, TransactPublic) {
    let cd = unhex(out["calldata"].as_str().unwrap(), "cd").unwrap();
    assert_eq!(&cd[..4], &topic(SIG_TRANSACT)[..4]);
    let body = &cd[4..];
    let word = |at: usize| -> [u8; 32] { body[at..at + 32].try_into().unwrap() };
    let num = |at: usize| u128::from_be_bytes(word(at)[16..].try_into().unwrap());
    let t = num(0) as usize;
    let e = num(32) as usize;
    let d = |at: usize| unpack(&word(at)).expect("canonical");
    let poff = t + num(t) as usize;
    let proof = body[poff + 32..poff + 32 + num(poff) as usize].to_vec();
    let slots = [num(t + 7 * 32) as u32, num(t + 8 * 32) as u32];
    let (w0, w1, fee, fee_slot) = (num(e + 2 * 32), num(e + 3 * 32), num(e + 4 * 32), num(e + 5 * 32));
    let outflow = [w0 + if fee_slot == 0 { fee } else { 0 }, w1 + if fee_slot == 1 { fee } else { 0 }];
    let (c0, c1) = cts(out);
    let mut rec = [0u8; 20];
    rec.copy_from_slice(&word(e)[12..]);
    let mut exe = [0u8; 20];
    exe.copy_from_slice(&word(e + 32)[12..]);
    let ext = ExtData {
        recipient: rec,
        executor: exe,
        withdraw: [w0, w1],
        fee,
        fee_slot: fee_slot as u8,
        gas_drop: num(e + 6 * 32),
        valid_after: num(e + 7 * 32) as u64,
        deadline: num(e + 8 * 32) as u64,
        ciphertext: [c0, c1],
    };
    let public = TransactPublic {
        root: d(t + 32),
        nf: [d(t + 3 * 32), d(t + 4 * 32)],
        cm: [d(t + 5 * 32), d(t + 6 * 32)],
        pa: [if outflow[0] != 0 { slots[0] } else { 0 }, if outflow[1] != 0 { slots[1] } else { 0 }],
        out: outflow,
        ext: ext.hash(CHAIN, &POOL),
    };
    (proof, public)
}

/// The on-chain verifier reads the calldata format; the Rust verifier reads bincode. Re-prove
/// is not possible from calldata, so check the calldata's public side here and the proof itself
/// through the session's own verification (it verifies before returning) plus the format.
fn check_against_pool(out: &Value, root: &Digest) {
    let (proof, public) = as_the_pool_sees_it(out);
    assert_eq!(public.root, *root, "the proof's root is the pool's latest");
    assert_eq!(d_hex(&public.ext), out["extHash"].as_str().unwrap(), "extHash as the pool computes it");
    // Format v2 (Merkle multi-proofs): the length follows from the transcript's query indices; the
    // calldata reads back to a proof the Rust verifier accepts for the pool's public values.
    let air = p00r_pool_stark::air::PoolAir::new(p00r_pool_stark::air::Kind::Transact, p00r_pool_stark::DEPTH);
    let pv = public.to_vec();
    let lay = p00r_pool_stark::prover::calldata_layout(&air, &pv, &proof).expect("the calldata's layout");
    assert_eq!(proof.len(), lay.len, "the zero-knowledge calldata length for the pool's AIR");
    p00r_pool_stark::prover::verify_calldata(&air, &pv, &proof).expect("the Rust verifier accepts the calldata");
    for d in public.nf.iter().chain(&public.cm) {
        assert!(keys::unpack(&pack(d)).is_some());
    }
}

/// The shared fee asset of these tests (the demo's: asset 1, test zZEC).
const FEE: u32 = 1;

fn req(asset: u32, amount: u128, to: Option<PoolAddress>, recipient: [u8; 20], fee: u128, entropy: [u8; 96]) -> Request {
    Request { asset, amount, to, recipient, executor: [0x44; 20], fee, fee_asset: FEE, max_fee: 0, valid_after: 0, deadline: 4_000_000_000, entropy, split: false }
}

/// What the calldata names: `slotAssets` and `feeSlot`, read back out of it.
fn named(out: &Value) -> ([u32; 2], u8) {
    let cd = unhex(out["calldata"].as_str().unwrap(), "cd").unwrap();
    let body = &cd[4..];
    let num = |at: usize| u128::from_be_bytes(body[at + 16..at + 32].try_into().unwrap());
    let (t, e) = (num(0) as usize, num(32) as usize);
    ([num(t + 7 * 32) as u32, num(t + 8 * 32) as u32], num(e + 5 * 32) as u8)
}

#[test]
fn keys_and_addresses() {
    let a = Session::new(&seed(1), 0, CHAIN, POOL, 0).unwrap();
    let b = Session::new(&seed(1), 0, CHAIN, POOL, 0).unwrap();
    let c = Session::new(&seed(1), 1, CHAIN, POOL, 0).unwrap();
    assert_eq!(a.address(), b.address());
    assert_ne!(a.address().pk, c.address().pk);
    assert_ne!(a.address().ek, c.address().ek);
    let s = a.address().encode();
    assert!(s.starts_with("p00rpool1"));
    assert_eq!(s.len(), 2014, "the same length as a v2 address");
    assert_eq!(PoolAddress::decode(&s).unwrap(), a.address());
    assert_eq!(a.address().to_bytes()[0], 4, "version 4 since P0-1's fix");
    // A Groth16 pool's address (version 2, or 5 after the fix) is refused by name.
    for v in [2u8, 5] {
        let mut g = a.address().to_bytes();
        g[0] = v;
        assert_eq!(PoolAddress::from_bytes(&g), Err(KeyError::Groth16Address));
    }
    // This pool's version 3 (P0-1) is refused by name too, and so is an unknown version.
    let mut v3 = a.address().to_bytes();
    v3[0] = 3;
    assert_eq!(PoolAddress::from_bytes(&v3), Err(KeyError::OldAddress));
    v3[0] = 6;
    assert_eq!(PoolAddress::from_bytes(&v3), Err(KeyError::BadAddress));
    // A non-canonical owner key is refused.
    let mut bad = a.address().to_bytes();
    bad[1..5].copy_from_slice(&[0xff; 4]);
    assert_eq!(PoolAddress::from_bytes(&bad), Err(KeyError::BadAddress));
}

#[test]
fn note_encryption_v2_with_8_lane_blinding() {
    let bob = Session::new(&seed(2), 0, CHAIN, POOL, 0).unwrap();
    let carol = Session::new(&seed(3), 0, CHAIN, POOL, 0).unwrap();
    let rseed = [7u8; 32];
    let e = enc::encrypt(&bob.address(), 2, (1u128 << 96) - 1, &rseed).unwrap();
    assert_eq!(e.ciphertext.len(), enc::CT_LEN);
    assert_eq!(e.ciphertext.len(), 1185, "PrivatePoolV2.CT_LEN");
    let rho = rho_of_leaf(5);
    let cm = p00r_pool_stark::note::commitment(2, (1u128 << 96) - 1, &e.p, &rho);
    let got = enc::try_decrypt(&bob.scan, &cm, &rho, &e.ciphertext).expect("bob decrypts");
    assert_eq!((got.asset, got.value, got.blinding), (2, (1u128 << 96) - 1, e.blinding));
    assert!(enc::try_decrypt(&carol.scan, &cm, &rho, &e.ciphertext).is_none(), "not carol's");
    assert!(enc::try_decrypt(&bob.scan, &cm, &rho_of_leaf(6), &e.ciphertext).is_none(), "another rho: the commitment check fails");
    let mut t = e.ciphertext.clone();
    t[40] ^= 1;
    assert!(enc::try_decrypt(&bob.scan, &cm, &rho, &t).is_none(), "a tampered ML-KEM ciphertext");
    assert!(enc::encrypt(&bob.address(), 1, 1u128 << 96, &rseed).is_err());
}

#[test]
fn deposit_transfer_withdraw_through_the_pools_logs_and_blinding() {
    let mut alice = Session::new(&seed(4), 0, CHAIN, POOL, 0).unwrap();
    let mut bob = Session::new(&seed(5), 0, CHAIN, POOL, 0).unwrap();
    let mut chain = Chain::default();
    // Someone else's deposit first, so the paths are not trivial.
    let (p0, c0) = bob.deposit_note(None, 2, 1_000, &[9; 32]).unwrap();
    chain.deposit(2, 1_000, &p0, &c0);
    let (p, ct) = alice.deposit_note(None, 1, 500_000, &[1; 32]).unwrap();
    assert_eq!(ct.len(), 1185);
    chain.deposit(1, 500_000, &p, &ct);
    alice.ingest(&chain.logs).unwrap();
    let st = alice.state();
    assert_eq!(st["balance"]["1"], "500000");
    assert_eq!(st["spendable"]["1"], "500000", "eager roots: spendable at once");
    assert_eq!(st["root"]["seq"], 2);
    assert_eq!(st["root"]["root"], d_hex(&chain.root()));

    // Transfer 300,000 to bob, fee 1,000: one input and a dummy.
    let mut ent = [0u8; 96];
    ent.iter_mut().enumerate().for_each(|(i, b)| *b = i as u8);
    let r = req(1, 300_000, Some(bob.address()), [0; 20], 1_000, ent);
    let tr = alice.transact(&r).unwrap();
    check_against_pool(&tr, &chain.root());
    assert_eq!(tr["change"], "199000");
    assert_eq!(named(&tr), ([0, 1], 1), "a relayed transfer names the fee asset only");
    assert_eq!(tr["args"]["rootIndex"], "2");

    // Blinding: the same request (same notes, outputs, ciphertexts, so the same statement)
    // proven twice gives two different proofs with the same public values.
    let again = alice.transact(&r).unwrap();
    // The statement, without the proof's length: in calldata format v2 (one Merkle multi-proof
    // per tree) the length follows the query indices the transcript draws, so it differs too.
    let statement = |t: &serde_json::Value| {
        let mut a = t["args"].clone();
        a.as_object_mut().unwrap().remove("proofBytes");
        a
    };
    assert_eq!(statement(&again), statement(&tr), "the same statement");
    assert_eq!(again["extHash"], tr["extHash"]);
    assert_ne!(again["proofSha"], tr["proofSha"], "two proofs of one statement differ: the blinding rows are random");
    let (p1, _) = as_the_pool_sees_it(&tr);
    let (p2, _) = as_the_pool_sees_it(&again);
    let differ = p1.iter().zip(&p2).filter(|(a, b)| a != b).count();
    assert!(differ > p1.len() / 2, "the proofs differ in most bytes ({differ} of {})", p1.len());

    chain.transact(&tr);
    alice.ingest(&chain.logs[2..]).unwrap();
    bob.ingest(&chain.logs).unwrap();
    assert_eq!(alice.state()["balance"]["1"], "199000");
    assert_eq!(bob.state()["balance"]["1"], "300000");
    assert_eq!(bob.state()["balance"]["2"], "1000");
    // Spent: the same proof can't be built again (the note is gone).
    assert!(alice.transact(&req(1, 250_000, Some(bob.address()), [0; 20], 0, ent)).is_err());

    // Withdraw 100,000 to an EVM address, fee 500.
    let wd = alice.transact(&req(1, 100_000, None, [0x77; 20], 500, [3; 96])).unwrap();
    check_against_pool(&wd, &chain.root());
    let (_, pubw) = as_the_pool_sees_it(&wd);
    // Asset 1 is the fee asset: the withdrawal and its fee leave through slot 1.
    assert_eq!(pubw.pa, [0, 1]);
    assert_eq!(pubw.out, [0, 100_500]);
    assert_eq!(named(&wd), ([0, 1], 1));
    chain.transact(&wd);
    alice.ingest(&chain.logs[3..]).unwrap();
    assert_eq!(alice.state()["balance"]["1"], "98500");
    assert_eq!(alice.state()["notes"].as_array().unwrap().iter().filter(|n| n["spent"] == true).count(), 2);

    // Bob spends his note of asset 1 (one note, a dummy second) against the latest root.
    bob.ingest(&chain.logs[3..]).unwrap();
    let b =bob.transact(&req(1, 299_000, None, [0x78; 20], 1_000, [5; 96])).unwrap();
    check_against_pool(&b, &chain.root());
}

#[test]
fn two_inputs_and_a_v2_address_refused() {
    let mut alice = Session::new(&seed(6), 0, CHAIN, POOL, 0).unwrap();
    let mut chain = Chain::default();
    for (i, v) in [40_000u128, 70_000].into_iter().enumerate() {
        let (p, ct) = alice.deposit_note(None, 3, v, &[i as u8 + 1; 32]).unwrap();
        chain.deposit(3, v, &p, &ct);
    }
    alice.ingest(&chain.logs).unwrap();
    // Sent by the wallet itself (no fee): two notes of one asset in slot 0.
    let out = alice.transact(&req(3, 105_000, None, [0x55; 20], 0, [8; 96])).unwrap();
    assert_eq!(out["spends"], json!([1, 0]));
    assert_eq!(out["change"], "5000");
    assert_eq!(named(&out), ([3, 0], 0), "a withdrawal names its own asset: it leaves the pool");
    check_against_pool(&out, &chain.root());
    assert!(pool_address("p00rpool1qqqq").is_err());
}

/// DECISIONS 2026-12-05 ("The p00l wallet stops naming a transfer's asset"): a relayed transfer
/// of any asset names only the shared fee asset; a transfer the wallet sends itself names none;
/// a withdrawal names its own asset (it leaves the pool) and the fee asset. The proof binds the
/// real asset privately in every case (each is checked against the pool's public values).
#[test]
fn relayed_transacts_name_only_the_fee_asset() {
    let mut alice = Session::new(&seed(7), 0, CHAIN, POOL, 0).unwrap();
    let mut bob = Session::new(&seed(8), 0, CHAIN, POOL, 0).unwrap();
    let mut chain = Chain::default();
    for (i, (asset, v)) in [(2u32, 100_000u128), (2, 70_000), (FEE, 50_000)].into_iter().enumerate() {
        let (p, ct) = alice.deposit_note(None, asset, v, &[i as u8 + 20; 32]).unwrap();
        chain.deposit(asset, v, &p, &ct);
    }
    alice.ingest(&chain.logs).unwrap();
    let land = |alice: &mut Session, chain: &mut Chain, out: &Value| {
        check_against_pool(out, &chain.root());
        let n = chain.logs.len();
        chain.transact(out);
        alice.ingest(&chain.logs[n..]).unwrap();
    };
    let bal = |s: &Session, a: u32| s.state()["balance"][a.to_string()].as_str().unwrap_or("0").parse::<u128>().unwrap();

    // 1. A whole note of asset 2 to bob, fee 1,000 from the fee note (its change comes back).
    let whole = alice.transact(&req(2, 100_000, Some(bob.address()), [0; 20], 1_000, [31; 96])).unwrap();
    assert_eq!(named(&whole), ([0, FEE], 1), "only the fee asset is named");
    assert_eq!((whole["fee"].as_str(), whole["feeChange"].as_str(), whole["change"].as_str()), (Some("1000"), Some("49000"), Some("0")));
    land(&mut alice, &mut chain, &whole);
    assert_eq!((bal(&alice, 2), bal(&alice, FEE)), (70_000, 49_000));

    // 2. Part of a note of asset 2 (change in asset 2): no fee note yet, so it says so.
    let mut part = req(2, 30_000, Some(bob.address()), [0; 20], 1_000, [32; 96]);
    part.max_fee = 2_000;
    let e = alice.transact(&part).unwrap_err();
    assert!(e.starts_with(NO_FEE_NOTE), "{e}");

    // 3. The fee note: a transfer of the fee asset to oneself (slot 1 only).
    let mk = alice.transact(&req(FEE, 1_500, Some(alice.address()), [0; 20], 1_000, [33; 96])).unwrap();
    assert_eq!(named(&mk), ([0, FEE], 1));
    land(&mut alice, &mut chain, &mk);
    assert_eq!(bal(&alice, FEE), 49_000 - 1_000);

    // 4. Now the partial transfer spends the 1,500 fee note whole as its fee.
    let tr = alice.transact(&part).unwrap();
    assert_eq!(named(&tr), ([0, FEE], 1));
    assert_eq!((tr["fee"].as_str(), tr["change"].as_str()), (Some("1500"), Some("40000")));
    land(&mut alice, &mut chain, &tr);
    assert_eq!((bal(&alice, 2), bal(&alice, FEE)), (40_000, 48_000 - 1_500));

    // 5. A withdrawal of asset 2: its asset leaves the pool, so it is named; the fee asset too.
    let wd = alice.transact(&req(2, 10_000, None, [0x66; 20], 1_000, [34; 96])).unwrap();
    assert_eq!(named(&wd), ([2, FEE], 1));
    let (_, pubw) = as_the_pool_sees_it(&wd);
    assert_eq!((pubw.pa, pubw.out), ([2, FEE], [10_000, 1_000]));
    land(&mut alice, &mut chain, &wd);
    assert_eq!((bal(&alice, 2), bal(&alice, FEE)), (30_000, 46_500 - 1_000));

    // 6. Sent by the wallet itself (no fee): nothing is named.
    let own = alice.transact(&req(2, 5_000, Some(bob.address()), [0; 20], 0, [35; 96])).unwrap();
    assert_eq!(named(&own), ([0, 0], 0), "no outflow, no asset");
    land(&mut alice, &mut chain, &own);

    // 7. A fee with no fee asset is refused (a wallet cannot name its asset by mistake).
    let mut bad = req(2, 1_000, Some(bob.address()), [0; 20], 1_000, [36; 96]);
    bad.fee_asset = 0;
    assert!(alice.transact(&bad).unwrap_err().starts_with("feeAsset"));

    bob.ingest(&chain.logs).unwrap();
    assert_eq!(bal(&bob, 2), 100_000 + 30_000 + 5_000, "bob holds what was sent, in asset 2");
}

// ------------------------------------------------------------------ P0-1 (address version 4)

/// P0-1 of SECURITY-pq-matrix-v0.1.md: `kpk` is not `X25519(ivk)`, and the X25519 secret and the
/// ML-KEM seed are two independent, domain-separated hashes of `ivk`, so a discrete log of `kpk`
/// gives neither `ivk` nor the ML-KEM key.
#[test]
fn p0_1_kpk_is_not_x25519_of_ivk_and_the_secrets_are_independent_hashes() {
    use p00r_hybrid_kem::{blake2b, mlkem768, x25519_public};
    for (i, account) in [(1u8, 0u32), (1, 1), (9, 0)] {
        let sk = SpendingKey::from_seed(&seed(i), account).unwrap();
        let ivk = sk.ivk();
        let scan = sk.scan_key();
        let k = &scan.keys;
        // The flaw: version 3 had kpk = X25519(ivk, 9). Not any more.
        assert_ne!(*scan.kpk(), x25519_public(ivk), "kpk must not be X25519(ivk)");
        assert_ne!(k.x_sk, ivk);
        // The X25519 secret: BLAKE2b-256 of ivk under its own tag; kpk is its public key.
        assert_eq!(k.x_sk[..], *blake2b(b"p00rPool_X25519k", 32, &[&ivk]).as_bytes());
        assert_eq!(*scan.kpk(), x25519_public(k.x_sk));
        // The ML-KEM seed: BLAKE2b-512 of ivk under another tag; the address's ek is its key's.
        let dz = keys::mlkem_seed(&ivk);
        assert_eq!(dz[..], *blake2b(b"p00rPool_MLKEMkg", 64, &[&ivk]).as_bytes());
        assert_eq!(mlkem768::generate_key_pair(dz).public_key().as_slice(), scan.ek());
        // Independent: two personalisations of one input (BLAKE2b's parameter block), so neither
        // output follows from the other; checked here as distinct tags and no shared bytes.
        assert_ne!(keys::P_X25519, keys::P_MLKEM_KEYGEN);
        assert_ne!(k.x_sk[..], dz[..32]);
        assert_ne!(k.x_sk[..], dz[32..]);
        assert_ne!(x25519_public(dz[..32].try_into().unwrap()), *scan.kpk());
        // The version-4 ivk is not version 3's: a broken v3 address of the same words gives the
        // old ivk, which is neither the new one nor anything the new keys come from.
        let l = scan.legacy.as_deref().expect("the deprecation period scans v3 notes");
        assert_eq!(l.kpk, x25519_public(l.x_sk), "v3: kpk = X25519(ivk_v3), kept only to scan");
        assert_ne!(l.x_sk, ivk);
        assert_ne!(l.kpk, *scan.kpk());
        assert_ne!(l.ek(), scan.ek());
        assert_ne!(keys::mlkem_seed(&l.x_sk), dz);
        assert_ne!(keys::x25519_secret(&l.x_sk), k.x_sk);
    }
}

/// A note sent to the wallet's old (version 3) address still opens and is spendable; sending to
/// a version-3 address is refused by name.
#[test]
fn p0_1_v3_notes_still_scan_and_spend_but_v3_addresses_are_refused() {
    let mut alice = Session::new(&seed(10), 0, CHAIN, POOL, 0).unwrap();
    let v3 = alice.scan.legacy_address_bytes().unwrap();
    assert_eq!(v3[0], 3);
    let text = bech32::encode::<keys::Bech32mLong>(bech32::Hrp::parse(keys::ADDRESS_HRP).unwrap(), &v3).unwrap();
    let e = pool_address(&text).unwrap_err();
    assert!(e.contains("version 3"), "{e}");
    // An old sender's note to the v3 address (the same note encryption, the v3 keys).
    let old = PoolAddress { pk: alice.address().pk, kpk: v3[33..65].try_into().unwrap(), ek: v3[65..].try_into().unwrap() };
    let mut chain = Chain::default();
    let n3 = enc::encrypt(&old, 2, 40_000, &[21; 32]).unwrap();
    chain.deposit(2, 40_000, &n3.p, &n3.ciphertext);
    let (p4, c4) = alice.deposit_note(None, 2, 2_000, &[22; 32]).unwrap();
    chain.deposit(2, 2_000, &p4, &c4);
    alice.ingest(&chain.logs).unwrap();
    assert_eq!(alice.state()["balance"]["2"], "42000", "the v3 note and the v4 note both found");
    // Another wallet opens neither.
    let mut carol = Session::new(&seed(11), 0, CHAIN, POOL, 0).unwrap();
    carol.ingest(&chain.logs).unwrap();
    assert!(carol.state()["balance"]["2"].is_null(), "not carol's");
    // The v3 note is spent like any other (the owner key did not change); change goes to v4.
    let out = alice.transact(&req(2, 41_000, None, [0x66; 20], 0, [4; 96])).unwrap();
    check_against_pool(&out, &chain.root());
    chain.transact(&out);
    alice.ingest(&chain.logs[2..]).unwrap();
    assert_eq!(alice.state()["balance"]["2"], "1000");
}

// ------------------------------------------------------------------ golden vectors

const VECTORS: &str = include_str!("../vectors/pool-keys-v4.json");

fn vectors_json() -> String {
    use p00r_hybrid_kem::x25519_public;
    let mut keys_out = vec![];
    for (label, s) in [("seed-0x01", 1u8), ("seed-0x09", 9)] {
        for account in [0u32, 1] {
            let sk = SpendingKey::from_seed(&seed(s), account).unwrap();
            let scan = sk.scan_key();
            let ivk = sk.ivk();
            let l = scan.legacy.as_deref().unwrap();
            keys_out.push(format!(
                "    {{\"label\":\"{label}\",\"seed\":\"{}\",\"account\":{account},\"sk\":\"{}\",\"pk\":\"{}\",\"nk\":\"{}\",\"ivk\":\"{}\",\"x_sk\":\"{}\",\"kpk\":\"{}\",\"x25519_of_ivk\":\"{}\",\"mlkem_seed\":\"{}\",\"ek\":\"{}\",\"v3_ivk\":\"{}\",\"v3_kpk\":\"{}\",\"address\":\"{}\"}}",
                hex(&seed(s)),
                d_hex(&sk.sk),
                d_hex(&sk.pk),
                d_hex(&sk.nk),
                hex(&ivk),
                hex(&scan.keys.x_sk),
                hex(scan.kpk()),
                hex(&x25519_public(ivk)),
                hex(&keys::mlkem_seed(&ivk)),
                hex(scan.ek()),
                hex(&l.x_sk),
                hex(&l.kpk),
                scan.address().encode(),
            ));
        }
    }
    let bob = SpendingKey::from_seed(&seed(9), 0).unwrap().scan_key();
    let mut notes_out = vec![];
    for (asset, value, rseed, leaf) in [(1u32, 1u128, [0u8; 32], 0u64), (2, 500_000, [0x5a; 32], 7), (3, (1u128 << 96) - 1, [0xff; 32], 1_000_000)] {
        let e = enc::encrypt(&bob.address(), asset, value, &rseed).unwrap();
        let rho = rho_of_leaf(leaf);
        let cm = p00r_pool_stark::note::commitment(asset, value, &e.p, &rho);
        notes_out.push(format!(
            "    {{\"to\":\"seed-0x09/0\",\"asset\":{asset},\"value\":\"{value}\",\"rseed\":\"{}\",\"leaf\":{leaf},\"blinding\":\"{}\",\"p\":\"{}\",\"cm\":\"{}\",\"ct\":\"{}\"}}",
            hex(&rseed),
            d_hex(&e.blinding),
            d_hex(&e.p),
            d_hex(&cm),
            hex(&e.ciphertext),
        ));
    }
    format!(
        "{{\n  \"format\":\"p00rtal-pool-keys-v4/1\",\n  \"stage\":\"local testing\",\n  \"note\":\"TEST VECTORS ONLY (keys of public test seeds; never fund them). Hash-based pool (PrivatePoolV2) keys and address version 4 (finding P0-1 fixed). seed: 64 bytes; account: the ZIP 32 registered child (context 'p00rtal private pool v1', ZIP number 65535 as a draft placeholder, tag 'pool spending key'). sk = lanes(BLAKE2b-512('p00rPool_SK_bb24', cryptovalue)); pk = h(sk, 0, PK), nk = h(sk, 0, NK) (Poseidon2-24 over BabyBear); digests are the pool's packed uint256 (lane i in bits 32 i, big-endian). ivk = BLAKE2b-256('p00rPool_IVK_v4_', pk || nk); x_sk = BLAKE2b-256('p00rPool_X25519k', ivk); kpk = X25519(x_sk, 9) (RFC 7748 bytes); mlkem_seed = BLAKE2b-512('p00rPool_MLKEMkg', ivk) = d || z for ML-KEM-768 KeyGen_internal; ek its encapsulation key. x25519_of_ivk = X25519(ivk, 9), shown only to check that kpk differs from it. v3_ivk and v3_kpk: the version-3 derivation (ivk under 'p00rPool_IVK_v3_', kpk = X25519(v3_ivk, 9)), kept only to scan old notes. address: bech32m without its length limit, HRP 'p00rpool', over 0x04 || pk || kpk || ek. notes: note encryption v2 to seed-0x09 account 0; ct = epk || ML-KEM ct_m || ChaCha20-Poly1305(key, nonce 0, pt), key = BLAKE2b-256('p00rPool_KDF_v2_', ss_m || ss_x || epk || kpk || ct_m || ek); rho is the deposit rho of 'leaf'; cm is the pool's commitment.\",\n  \"keys\":[\n{}\n  ],\n  \"notes\":[\n{}\n  ]\n}}\n",
        keys_out.join(",\n"),
        notes_out.join(",\n")
    )
}

/// The checked-in golden file equals what this code computes (regenerate with
/// `P00R_WRITE_VECTORS=1 cargo test --offline golden`), and every note in it opens with the
/// recipient's key from its seed alone.
#[test]
fn golden_vectors_keys_addresses_and_notes() {
    let now = vectors_json();
    if std::env::var_os("P00R_WRITE_VECTORS").is_some() {
        std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/pool-keys-v4.json"), &now).unwrap();
        return;
    }
    assert_eq!(now, VECTORS, "regenerate with P00R_WRITE_VECTORS=1 cargo test --offline golden");
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let bob = SpendingKey::from_seed(&seed(9), 0).unwrap().scan_key();
    let k = v["keys"].as_array().unwrap();
    assert_eq!(k.len(), 4);
    for key in k {
        assert_ne!(key["kpk"], key["x25519_of_ivk"]);
        let a = PoolAddress::decode(key["address"].as_str().unwrap()).unwrap();
        assert_eq!(hex(&a.kpk), key["kpk"].as_str().unwrap());
        assert_eq!(hex(&a.ek), key["ek"].as_str().unwrap());
    }
    let notes = v["notes"].as_array().unwrap();
    assert_eq!(notes.len(), 3);
    for n in notes {
        let d = |f: &str| unpack(&unhex(n[f].as_str().unwrap(), f).unwrap().try_into().unwrap()).unwrap();
        let ct = unhex(n["ct"].as_str().unwrap(), "ct").unwrap();
        let got = enc::try_decrypt(&bob, &d("cm"), &rho_of_leaf(n["leaf"].as_u64().unwrap()), &ct).expect("opens");
        assert_eq!(got.value.to_string(), n["value"].as_str().unwrap());
        assert_eq!(got.blinding, d("blinding"));
    }
}

/// What the deprecation period's second key costs a scan: trial decryption of outputs that are
/// not the wallet's, with and without the version-3 keys. A measurement, not a check:
/// `cargo test --offline --release -- --ignored --nocapture scan_cost`.
#[test]
#[ignore]
fn scan_cost_of_the_v3_deprecation() {
    let me = SpendingKey::from_seed(&seed(12), 0).unwrap();
    let other = SpendingKey::from_seed(&seed(13), 0).unwrap().scan_key().address();
    let n = 2_428usize;
    let outs: Vec<_> = (0..n).map(|i| enc::encrypt(&other, 1, 1_000, &[(i % 251) as u8, (i / 251) as u8, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7]).unwrap().ciphertext).collect();
    let (cm, rho) = (p00r_pool_stark::poseidon2::zero_digest(), rho_of_leaf(0));
    let mut both = me.scan_key();
    let mut v4_only = me.scan_key();
    v4_only.legacy = None;
    for (name, k) in [("v4 only", &mut v4_only), ("v4 + v3", &mut both)] {
        let mut runs = vec![];
        for _ in 0..5 {
            let t = std::time::Instant::now();
            for c in &outs {
                assert!(enc::try_decrypt(k, &cm, &rho, c).is_none());
            }
            runs.push(t.elapsed().as_secs_f64());
        }
        runs.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!("{name}: {n} outputs not ours, median of 5 {:.3} s ({:.1} us an output), range {:.3}-{:.3} s", runs[2], runs[2] * 1e6 / n as f64, runs[0], runs[4]);
    }
}
