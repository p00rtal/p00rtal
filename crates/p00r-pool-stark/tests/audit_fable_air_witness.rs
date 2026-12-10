//! audit-fable, area AIR: adversarial witnesses against the transact AIR (configuration P2).
//!
//! Each case is a trace a cheating prover would build for a FALSE statement (a mint, an asset
//! conversion, a note that is not in the tree, a second nullifier for one note) that satisfies
//! every constraint but the one group that is supposed to stop it. The test then
//!   1. lists the broken (row, constraint) pairs with the crate's own row checker and asserts they
//!      all fall in the expected group (so the guard is load-bearing and nothing else was needed),
//!   2. proves the trace anyway and asserts both Rust verifiers (bincode and the on-chain
//!      calldata path, `verify_calldata`) refuse it.
//! Two cases are accepted and say so (`accepted_by_design_*`): they are the reproducers of
//! F-AIR-01 (public outflow limbs are not range-checked by the AIR) and the record that a
//! transaction of two dummy inputs does not bind the root.
//!
//! The trace builder below is this file's own (the crate's `transact_trace` takes an honest
//! witness); the AIR, the prover and the verifiers are the crate's, unmodified.
//!
//! Run: `cargo test --locked -j2 --features params-p2 --test audit_fable_air_witness -- --nocapture`
#![cfg(feature = "params-p2")]

use p00r_pool_stark::air::{pv_t, Kind, PoolAir, Role, DIGITS_PER_LIMB};
use p00r_pool_stark::check::failures;
use p00r_pool_stark::note::{digest_from_u64, Keys, LeanImt, Note};
use p00r_pool_stark::poseidon2::{
    h, h_input, permute_with, pow7, zero_digest, Digest, F, TAG_CM, TAG_NF, TAG_NK, TAG_NODE, TAG_P, TAG_PK, TAG_R,
};
use p00r_pool_stark::prover::{prove, to_calldata, verify, verify_calldata};
use p00r_pool_stark::DEPTH;
use p3_field::{AbstractField, Field, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use rand::RngCore;

const P: u64 = 2013265921;

fn f(x: u64) -> F {
    F::from_canonical_u64(x % P)
}

fn limbs_of(v: u128) -> [F; 4] {
    core::array::from_fn(|k| f(((v >> (24 * k)) & 0xff_ffff) as u64))
}

fn digits_of(limbs: &[F; 4]) -> [F; 48] {
    let mut d = [F::zero(); 48];
    for q in 0..4 {
        let mut x = limbs[q].as_canonical_u32();
        for k in 0..DIGITS_PER_LIMB {
            d[q * DIGITS_PER_LIMB + k] = f((x & 3) as u64);
            x >>= 2;
        }
    }
    d
}

#[derive(Clone)]
struct RawNote {
    /// None: `sa0 + sel (sa1 - sa0)`, what the asset constraint asks for.
    asset: Option<F>,
    limbs: [F; 4],
    digits: [F; 48],
    sel: F,
}

fn note(value: u128, slot: bool) -> RawNote {
    let limbs = limbs_of(value);
    RawNote { asset: None, limbs, digits: digits_of(&limbs), sel: F::from_bool(slot) }
}

#[derive(Clone)]
struct RawIn {
    /// The key hashed on the NK row and the one hashed on the PK row (the same, honestly).
    sk_nk: Digest,
    sk_pk: Digest,
    blinding: Digest,
    rho: Digest,
    note: RawNote,
    sib: Vec<Digest>,
    right: Vec<bool>,
    empty: Vec<F>,
    /// The VSUM register (None: the limb sum).
    vsum: Option<F>,
    /// The tag on the CM_IN row.
    cm_tag: u32,
    /// What the NF row hashes (None: the block's nk and cm); the registers on that row follow.
    nf_nk: Option<Digest>,
    nf_cm: Option<Digest>,
    /// Add 1 to the NF row's last S-box column.
    nf_sbox_tweak: bool,
}

#[derive(Clone)]
struct RawOut {
    p: Digest,
    /// None: the nullifier of the input with the same index.
    rho: Option<Digest>,
    note: RawNote,
}

#[derive(Clone)]
struct Raw {
    sa: [F; 2],
    /// The SA columns from row 60 (the output rows) on, if the prover switches them.
    sa_late: Option<[F; 2]>,
    ins: [RawIn; 2],
    outs: [RawOut; 2],
    root: Digest,
    pa: [F; 2],
    out_limbs: [[F; 4]; 2],
    /// Carries the prover writes (None: the field solution of the first three balance equations).
    carries: Option<[[F; 3]; 2]>,
}

struct Built {
    air: PoolAir,
    /// The 64 scheduled rows.
    rows: Vec<F>,
    public: Vec<F>,
}

fn build(raw: &Raw) -> Built {
    let air = PoolAir::new(Kind::Transact, DEPTH);
    let c = air.c;
    let (w, hh) = (c.width, c.h);
    assert_eq!((w, hh), (393, 64));
    let mut t = vec![F::zero(); hh * w];
    for r in 0..hh {
        t[r * w + c.phase + r] = F::one();
    }
    let sa_at = |r: usize| if r >= 60 { raw.sa_late.unwrap_or(raw.sa) } else { raw.sa };
    for r in 0..hh {
        let sa = sa_at(r);
        t[r * w + c.sa] = sa[0];
        t[r * w + c.sa + 1] = sa[1];
    }
    fn perm(t: &mut [F], c: &p00r_pool_stark::air::Cols, r: usize, input: [F; 24], tweak: Option<usize>) -> Digest {
        let w = c.width;
        let mut cols = vec![];
        let out = permute_with(input, |col, x| {
            let mut y = pow7(x);
            if tweak == Some(col) {
                y += F::one();
            }
            cols.push(y);
            y
        });
        for i in 0..24 {
            t[r * w + c.inp + i] = input[i];
        }
        for (i, v) in cols.into_iter().enumerate() {
            t[r * w + c.sbox + i] = v;
        }
        core::array::from_fn(|i| out[i])
    }
    let set_d = |t: &mut [F], r: usize, col: usize, d: &Digest| {
        for j in 0..8 {
            t[r * w + col + j] = d[j];
        }
    };
    let note_row = |t: &mut [F], r: usize, n: &RawNote, rr: &Digest, tag: u32| -> Digest {
        let sa = sa_at(r);
        let asset = n.asset.unwrap_or(sa[0] + n.sel * (sa[1] - sa[0]));
        let mut av = zero_digest();
        av[0] = asset;
        av[1..5].copy_from_slice(&n.limbs);
        let cm = perm(t, &c, r, h_input(&av, rr, tag), None);
        for (d, v) in n.digits.iter().enumerate() {
            t[r * w + c.dig + d] = *v;
        }
        t[r * w + c.sel] = n.sel;
        cm
    };
    let mut r = 0;
    let mut nfs = [zero_digest(); 2];
    let mut cms = [zero_digest(); 2];
    for i in 0..2 {
        let wi = &raw.ins[i];
        let start = r;
        assert_eq!(air.roles[r], Role::Nk);
        let nk = perm(&mut t, &c, r, h_input(&wi.sk_nk, &zero_digest(), TAG_NK), None);
        r += 1;
        let pk = perm(&mut t, &c, r, h_input(&wi.sk_pk, &zero_digest(), TAG_PK), None);
        r += 1;
        let pp = perm(&mut t, &c, r, h_input(&pk, &wi.blinding, TAG_P), None);
        r += 1;
        let rr = perm(&mut t, &c, r, h_input(&pp, &wi.rho, TAG_R), None);
        r += 1;
        let cm = note_row(&mut t, r, &wi.note, &rr, wi.cm_tag);
        r += 1;
        let mut node = cm;
        for lvl in 0..DEPTH {
            assert_eq!(air.roles[r], Role::Path);
            set_d(&mut t, r, c.node, &node);
            let input = if wi.right[lvl] { h_input(&wi.sib[lvl], &node, TAG_NODE) } else { h_input(&node, &wi.sib[lvl], TAG_NODE) };
            let o = perm(&mut t, &c, r, input, None);
            t[r * w + c.right] = F::from_bool(wi.right[lvl]);
            t[r * w + c.empty] = wi.empty[lvl];
            for j in 0..8 {
                node[j] = node[j] + (F::one() - wi.empty[lvl]) * (o[j] - node[j]);
            }
            r += 1;
        }
        assert_eq!(air.roles[r], Role::Nf(i));
        set_d(&mut t, r, c.node, &node);
        let (nf_nk, nf_cm) = (wi.nf_nk.unwrap_or(nk), wi.nf_cm.unwrap_or(cm));
        nfs[i] = perm(&mut t, &c, r, h_input(&nf_nk, &nf_cm, TAG_NF), if wi.nf_sbox_tweak { Some(212) } else { None });
        let vsum = wi.vsum.unwrap_or(wi.note.limbs.iter().copied().sum());
        for row in start..=r {
            set_d(&mut t, row, c.nk, if row == r { &nf_nk } else { &nk });
            set_d(&mut t, row, c.cm, if row == r { &nf_cm } else { &cm });
            t[row * w + c.vsum] = vsum;
        }
        r += 1;
    }
    for j in 0..2 {
        let wo = &raw.outs[j];
        assert_eq!(air.roles[r], Role::OutR(j));
        let rr = perm(&mut t, &c, r, h_input(&wo.p, &wo.rho.unwrap_or(nfs[j]), TAG_R), None);
        r += 1;
        cms[j] = note_row(&mut t, r, &wo.note, &rr, TAG_CM);
        r += 1;
    }
    assert_eq!(r, hh);
    // The accumulators, as the transition constraint defines them, in the field.
    let mut acc = [[F::zero(); 4]; 2];
    for r in 0..hh {
        for s in 0..2 {
            for q in 0..4 {
                t[r * w + c.acc + s * 4 + q] = acc[s][q];
            }
        }
        let sign = match air.roles[r] {
            Role::CmIn => F::one(),
            Role::OutCm(_) => -F::one(),
            _ => F::zero(),
        };
        let sel = t[r * w + c.sel];
        let ws = [F::one() - sel, sel];
        for s in 0..2 {
            for q in 0..4 {
                acc[s][q] += sign * ws[s] * t[r * w + c.inp + 1 + q];
            }
        }
    }
    let binv = f(1 << 24).inverse();
    for s in 0..2 {
        let e: Vec<F> = (0..4).map(|q| acc[s][q] - raw.out_limbs[s][q]).collect();
        let c0 = e[0] * binv;
        let c1 = (e[1] + c0) * binv;
        let c2 = (e[2] + c1) * binv;
        let cs = raw.carries.map(|x| x[s]).unwrap_or([c0, c1, c2]);
        for q in 0..3 {
            t[(hh - 1) * w + c.carry + s * 3 + q] = cs[q];
        }
    }
    let mut public = vec![];
    public.extend(raw.root);
    public.extend(nfs[0]);
    public.extend(nfs[1]);
    public.extend(cms[0]);
    public.extend(cms[1]);
    for s in 0..2 {
        public.push(raw.pa[s]);
        public.extend(raw.out_limbs[s]);
    }
    public.extend(digest_from_u64(0xe47)); // extHash: bound by the transcript only.
    assert_eq!(public.len(), pv_t::LEN);
    Built { air, rows: t, public }
}

fn rand_f(rng: &mut impl RngCore) -> F {
    loop {
        let v = rng.next_u32() & 0x7fff_ffff;
        if (v as u64) < P {
            return F::from_canonical_u32(v);
        }
    }
}

/// The 64 scheduled rows, then 192 blinding rows: uniform, every phase column 0.
fn full_trace(b: &Built) -> RowMajorMatrix<F> {
    let c = b.air.c;
    let mut v = b.rows.clone();
    let mut rng = rand::rngs::OsRng;
    for _ in 0..(b.air.height() - c.h) {
        for col in 0..c.width {
            v.push(if col >= c.phase && col < c.phase + c.h { F::zero() } else { rand_f(&mut rng) });
        }
    }
    RowMajorMatrix::new(v, c.width)
}

/// The constraint groups of `PoolAir::eval` (transact), by index in evaluation order.
fn group(k: usize) -> &'static str {
    match k {
        0..=212 => "sbox",
        213 => "tag",
        214..=220 => "zero-lanes",
        221..=349 => "phase",
        350..=352 => "bits",
        353..=400 => "digit-range",
        401..=512 => match (k - 401) % 14 {
            0 | 3 => "nk/pk-hi-zero",
            1 => "nk->pk-same-sk",
            2 => "nk-register",
            4 | 5 | 6 => "pk/p/r-chain",
            7 => "cm-register",
            8 => "path-start",
            9 | 10 => "path-side",
            11 => "path-next",
            12 => "carry-nk",
            _ => "carry-cm",
        },
        513 => "carry-vsum",
        514 => "vsum=limb-sum",
        515..=578 => match (k - 515) % 4 {
            0 => "nf-lo=nk",
            1 => "nf-hi=cm",
            2 => "nf-public",
            _ => "root",
        },
        579..=626 => match (k - 579) % 24 {
            x if x < 16 && x % 2 == 0 => "out-rho=nf",
            x if x < 16 => "out-r-chain",
            _ => "out-cm-public",
        },
        627..=629 => "av-zero-lanes",
        630 => "asset=slot-asset",
        631..=634 => "limb=digits",
        635 | 636 => "sa-constant",
        637..=668 => match (k - 637) % 16 {
            0 => "pa=sa",
            1 | 3 | 5 | 7 => "acc-first",
            2 | 4 | 6 | 8 => "acc-transition",
            9..=12 => "balance",
            _ => "carry-range",
        },
        _ => panic!("constraint index {k}"),
    }
}

struct Verdict {
    broken: Vec<(usize, &'static str)>,
    bincode: bool,
    calldata: bool,
}

fn judge(name: &str, b: &Built) -> Verdict {
    let trace = full_trace(b);
    let fails = failures(&b.air, &trace, &b.public);
    let mut broken: Vec<(usize, &'static str)> = fails.iter().map(|(r, k)| (*r, group(*k))).collect();
    broken.dedup();
    let proof = prove(&b.air, trace, &b.public);
    let bincode = verify(&b.air, &b.public, &proof).is_ok();
    let calldata = match to_calldata(&b.air, &b.public, &proof) {
        Ok(cd) => verify_calldata(&b.air, &b.public, &cd).is_ok(),
        Err(_) => false,
    };
    eprintln!(
        "audit-fable AIR {name}: {} broken constraint(s) {:?}; bincode verifier {}; calldata verifier {}",
        fails.len(),
        broken,
        if bincode { "ACCEPTS" } else { "refuses" },
        if calldata { "ACCEPTS" } else { "refuses" }
    );
    Verdict { broken, bincode, calldata }
}

/// A false statement: only constraints of `groups` are broken, and both verifiers refuse.
fn expect_refused(name: &str, b: &Built, groups: &[&str]) {
    let v = judge(name, b);
    assert!(!v.broken.is_empty(), "{name}: the forged trace satisfies EVERY constraint");
    for (row, g) in &v.broken {
        assert!(groups.contains(g), "{name}: unexpected broken group {g} on row {row}");
    }
    assert!(!v.bincode && !v.calldata, "{name}: a forged statement was ACCEPTED");
}

struct Fx {
    tree: LeanImt,
    alice: Keys,
    bob: Keys,
    notes: Vec<Note>,
}

fn fixture() -> Fx {
    let alice = Keys::from_sk(digest_from_u64(1));
    let bob = Keys::from_sk(digest_from_u64(2));
    let mut tree = LeanImt::default();
    let mut notes = vec![];
    for (i, (asset, value)) in [(1u32, 500u128), (1, 300), (2, 10_000), (1, 7)].into_iter().enumerate() {
        let n = Note { asset, value, pk: alice.pk, blinding: digest_from_u64(100 + i as u64), rho: digest_from_u64(200 + i as u64) };
        tree.insert(n.cm());
        notes.push(n);
    }
    for i in 0..5 {
        tree.insert(digest_from_u64(900 + i));
    }
    Fx { tree, alice, bob, notes }
}

fn real_in(fx: &Fx, k: usize, slot: bool) -> RawIn {
    let n = &fx.notes[k];
    let p = fx.tree.path(k, DEPTH);
    RawIn {
        sk_nk: fx.alice.sk,
        sk_pk: fx.alice.sk,
        blinding: n.blinding,
        rho: n.rho,
        note: note(n.value, slot),
        sib: p.siblings.clone(),
        right: p.right.clone(),
        empty: p.empty.iter().map(|e| F::from_bool(*e)).collect(),
        vsum: None,
        cm_tag: TAG_CM,
        nf_nk: None,
        nf_cm: None,
        nf_sbox_tweak: false,
    }
}

/// A note that was never inserted, with a path of pass-ups only.
fn loose_in(fx: &Fx, value: u128, slot: bool, seed: u64) -> RawIn {
    RawIn {
        sk_nk: fx.alice.sk,
        sk_pk: fx.alice.sk,
        blinding: digest_from_u64(seed),
        rho: digest_from_u64(seed + 1),
        note: note(value, slot),
        sib: vec![zero_digest(); DEPTH],
        right: vec![false; DEPTH],
        empty: vec![F::one(); DEPTH],
        vsum: None,
        cm_tag: TAG_CM,
        nf_nk: None,
        nf_cm: None,
        nf_sbox_tweak: false,
    }
}

fn out_to(keys: &Keys, value: u128, slot: bool, seed: u64) -> RawOut {
    RawOut { p: h(&keys.pk, &digest_from_u64(seed), TAG_P), rho: None, note: note(value, slot) }
}

/// Alice spends 500 + 300 of asset 1 (slot 0): 700 to bob, 100 back, nothing leaves.
fn honest(fx: &Fx) -> Raw {
    Raw {
        sa: [f(1), f(2)],
        sa_late: None,
        ins: [real_in(fx, 0, false), real_in(fx, 1, false)],
        outs: [out_to(&fx.bob, 700, false, 1), out_to(&fx.alice, 100, false, 2)],
        root: fx.tree.root(),
        pa: [F::zero(); 2],
        out_limbs: [[F::zero(); 4]; 2],
        carries: None,
    }
}

#[test]
fn a00_the_builder_makes_an_honest_proof() {
    let fx = fixture();
    let v = judge("honest", &build(&honest(&fx)));
    assert!(v.broken.is_empty() && v.bincode && v.calldata);
}

/// A non-boolean slot bit converts assets: with slot assets (1, 2), an output with sel = 2 is a
/// note of asset 3 and credits slot 0; one with sel = -1 is a note of asset 0. 800 of asset 1 in,
/// 500 of asset 1 withdrawn, and a note of 100 of asset 3 appears from nothing.
#[test]
fn a01_non_boolean_slot_bit_converts_assets() {
    let fx = fixture();
    let mut raw = honest(&fx);
    raw.outs[0].note = note(100, false);
    raw.outs[0].note.sel = f(2);
    raw.outs[1].note = note(200, false);
    raw.outs[1].note.sel = -F::one();
    raw.pa = [f(1), F::zero()];
    raw.out_limbs[0] = limbs_of(500);
    expect_refused("a01 non-boolean sel (asset conversion)", &build(&raw), &["bits"]);
}

/// An output of "minus 100" (limb 0 = p - 100) beside an output of 900: 800 in, 900 out.
#[test]
fn a02_negative_limb_mints() {
    let fx = fixture();
    let mut raw = honest(&fx);
    raw.outs[0].note = note(900, false);
    raw.outs[1].note = note(0, false);
    raw.outs[1].note.limbs[0] = -f(100);
    raw.outs[1].note.digits[0] = -f(100);
    expect_refused("a02 negative limb", &build(&raw), &["digit-range"]);
    // The same with in-range digits that do not recompose to the limb.
    raw.outs[1].note.digits = digits_of(&limbs_of(100));
    expect_refused("a02b limb not its digits", &build(&raw), &["limb=digits"]);
}

/// The balance holds modulo p only: an output of 800 + p (canonical 24-bit limbs) against 800 in,
/// with carries that are field elements outside [-3, 2]. Mints p base units.
#[test]
fn a03_balance_wraps_modulo_p() {
    let fx = fixture();
    let mut raw = honest(&fx);
    raw.outs[0].note = note(800 + P as u128, false);
    raw.outs[1].note = note(0, false);
    expect_refused("a03 balance mod p", &build(&raw), &["carry-range"]);
    // With in-range carries the last balance equation breaks instead.
    raw.carries = Some([[F::zero(); 3]; 2]);
    expect_refused("a03b balance mod p, small carries", &build(&raw), &["balance"]);
}

/// A note that is not in the tree: (a) with the VSUM register forced to 0 (no root check),
/// (b) with a path of pass-ups, (c) with the NODE register set to the root on the NF row.
#[test]
fn a04_a_note_outside_the_tree() {
    let fx = fixture();
    let mut raw = honest(&fx);
    raw.ins = [loose_in(&fx, 1_000_000, false, 50), loose_in(&fx, 0, false, 60)];
    raw.outs = [out_to(&fx.alice, 1_000_000, false, 1), out_to(&fx.alice, 0, false, 2)];
    let mut a = raw.clone();
    a.ins[0].vsum = Some(F::zero());
    expect_refused("a04a forged note, VSUM = 0", &build(&a), &["vsum=limb-sum"]);
    expect_refused("a04b forged note, pass-up path", &build(&raw), &["root"]);
    let mut b = build(&raw);
    let (c, w) = (b.air.c, b.air.c.width);
    let nf_row = b.air.roles.iter().position(|r| *r == Role::Nf(0)).unwrap();
    for j in 0..8 {
        b.rows[nf_row * w + c.node + j] = raw.root[j];
    }
    expect_refused("a04c forged note, NODE register set to the root", &b, &["path-next"]);
}

/// A second nullifier for a note in the tree (a double spend): (a) another key on the NK row,
/// (b) another nk on the NF row, (c) another cm on the NF row, (d) one S-box output of the NF row
/// changed.
#[test]
fn a05_a_second_nullifier_for_one_note() {
    let fx = fixture();
    let honest_nf = build(&honest(&fx)).public[pv_t::NF[0]..pv_t::NF[0] + 8].to_vec();
    let mut a = honest(&fx);
    a.ins[0].sk_nk = digest_from_u64(4242);
    let b = build(&a);
    assert_ne!(b.public[pv_t::NF[0]..pv_t::NF[0] + 8], honest_nf[..]);
    expect_refused("a05a another key on the NK row", &b, &["nk->pk-same-sk"]);
    let mut a = honest(&fx);
    a.ins[0].nf_nk = Some(digest_from_u64(4243));
    expect_refused("a05b another nk on the NF row", &build(&a), &["carry-nk"]);
    let mut a = honest(&fx);
    a.ins[0].nf_cm = Some(digest_from_u64(4244));
    expect_refused("a05c another cm on the NF row", &build(&a), &["carry-cm"]);
    let mut a = honest(&fx);
    a.ins[0].nf_sbox_tweak = true;
    let b = build(&a);
    assert_ne!(b.public[pv_t::NF[0]..pv_t::NF[0] + 8], honest_nf[..]);
    expect_refused("a05d one S-box output changed on the NF row", &b, &["sbox"]);
}

/// The last scheduled row switched off (its phase bit 0): no balance check, no output check;
/// the second output is a note of 10^9 from nothing.
#[test]
fn a06_a_scheduled_row_switched_off() {
    let fx = fixture();
    let mut raw = honest(&fx);
    raw.outs[1].note = note(1_000_000_000, false);
    let mut b = build(&raw);
    let (c, w) = (b.air.c, b.air.c.width);
    b.rows[63 * w + c.phase + 63] = F::zero();
    expect_refused("a06 phase bit of row 63 cleared", &b, &["phase"]);
}

/// The slot assets switched before the outputs: 800 of asset 1 in, 800 of asset 3 out.
#[test]
fn a07_slot_assets_switched_between_rows() {
    let fx = fixture();
    let mut raw = honest(&fx);
    raw.sa_late = Some([f(3), f(2)]);
    expect_refused("a07 SA columns switched at row 60", &build(&raw), &["sa-constant"]);
}

/// An output whose rho is not its input's nullifier (two outputs could then share a commitment).
#[test]
fn a08_output_rho_is_not_the_nullifier() {
    let fx = fixture();
    let mut raw = honest(&fx);
    raw.outs[0].rho = Some(digest_from_u64(31337));
    expect_refused("a08 free output rho", &build(&raw), &["out-rho=nf"]);
}

/// Domain confusion: a tree entry that is a NODE-tagged hash `h(av, R, NODE)` spent as a note.
#[test]
fn a09_a_node_hash_spent_as_a_note() {
    let mut fx = fixture();
    let (blinding, rho) = (digest_from_u64(70), digest_from_u64(71));
    let pp = h(&fx.alice.pk, &blinding, TAG_P);
    let rr = h(&pp, &rho, TAG_R);
    let mut av = zero_digest();
    av[0] = f(1);
    av[1] = f(999);
    let fake = h(&av, &rr, TAG_NODE);
    let leaf = fx.tree.insert(fake);
    let p = fx.tree.path(leaf, DEPTH);
    let mut raw = honest(&fx);
    raw.ins[0] = RawIn {
        sk_nk: fx.alice.sk,
        sk_pk: fx.alice.sk,
        blinding,
        rho,
        note: note(999, false),
        sib: p.siblings.clone(),
        right: p.right.clone(),
        empty: p.empty.iter().map(|e| F::from_bool(*e)).collect(),
        vsum: None,
        cm_tag: TAG_NODE,
        nf_nk: None,
        nf_cm: None,
        nf_sbox_tweak: false,
    };
    raw.ins[1] = loose_in(&fx, 0, false, 80);
    raw.outs = [out_to(&fx.alice, 999, false, 1), out_to(&fx.alice, 0, false, 2)];
    expect_refused("a09 NODE tag on the CM_IN row", &build(&raw), &["tag"]);
}

/// A phase bit set on a blinding row (a "real" row hidden among the random ones).
#[test]
fn a10_a_phase_bit_on_a_blinding_row() {
    let fx = fixture();
    let b = build(&honest(&fx));
    let mut trace = full_trace(&b);
    let (c, w) = (b.air.c, b.air.c.width);
    trace.values[100 * w + c.phase + 63] = F::one();
    let fails = failures(&b.air, &trace, &b.public);
    assert!(fails.iter().any(|(r, k)| *r == 99 && group(*k) == "phase"), "{:?}", &fails[..fails.len().min(8)]);
    let proof = prove(&b.air, trace, &b.public);
    assert!(verify(&b.air, &b.public, &proof).is_err());
    if let Ok(cd) = to_calldata(&b.air, &b.public, &proof) {
        assert!(verify_calldata(&b.air, &b.public, &cd).is_err());
    }
    eprintln!("audit-fable AIR a10 phase bit on blinding row 100: {} broken constraint(s); both verifiers refuse", fails.len());
}

/// Accepted by design (recorded, not a finding): two dummy inputs do not bind the root, so the
/// proof verifies for any root value. The p00l checks the root against its ring itself.
#[test]
fn accepted_by_design_two_dummies_and_any_root() {
    let fx = fixture();
    let mut raw = honest(&fx);
    raw.ins = [loose_in(&fx, 0, false, 50), loose_in(&fx, 0, false, 60)];
    raw.outs = [out_to(&fx.alice, 0, false, 1), out_to(&fx.alice, 0, false, 2)];
    raw.root = digest_from_u64(0xdead);
    let v = judge("two dummies, arbitrary root", &build(&raw));
    assert!(v.broken.is_empty() && v.bincode && v.calldata);
}

/// F-AIR-01 reproducer. The AIR does not range-check the public outflow limbs (pv 41..45,
/// 46..50). Alice's notes release exactly 100 of asset 1 (800 in, 700 kept), and the verifiers
/// ACCEPT the same witness under three other outflow vectors:
///   (a) a second encoding of 100: limbs (100 + 2^24, -1, 0, 0);
///   (b) limbs (p + 100 - 2^24, 1, 0, 0), which recompose over the integers to 100 + p;
///   (c) for an outflow of 2^24 - 1: limbs (p - 1, 1, 0, 0), whose sum is 0 mod p, so the
///       `pa = slot asset` check is off and any asset id can be named.
/// The p00l builds the limbs itself (`_limbs`: 24-bit masks of a value below 2^96), so none of
/// these is reachable on chain today: the balance statement is sound only together with that.
#[test]
fn accepted_by_design_f_air_01_public_outflow_limbs_are_not_range_checked() {
    let fx = fixture();
    let b24 = 1u64 << 24;
    let mut raw = honest(&fx);
    raw.outs[1].note = note(0, false);
    raw.pa = [f(1), F::zero()];
    // The canonical statement first.
    raw.out_limbs[0] = limbs_of(100);
    let v = judge("F-AIR-01 canonical outflow 100", &build(&raw));
    assert!(v.broken.is_empty() && v.bincode && v.calldata);
    // (a)
    raw.out_limbs[0] = [f(100 + b24), -F::one(), F::zero(), F::zero()];
    let v = judge("F-AIR-01 (a) limbs (100 + 2^24, -1, 0, 0)", &build(&raw));
    assert!(v.broken.is_empty() && v.bincode && v.calldata, "F-AIR-01 (a) no longer reproduces");
    // (b)
    raw.out_limbs[0] = [f(P + 100 - b24), F::one(), F::zero(), F::zero()];
    let b = build(&raw);
    let recomposed: u128 = (0..4).map(|q| (b.public[pv_t::OUT[0] + q].as_canonical_u32() as u128) << (24 * q)).sum();
    assert_eq!(recomposed, 100 + P as u128);
    let v = judge("F-AIR-01 (b) limbs recomposing to 100 + p", &b);
    assert!(v.broken.is_empty() && v.bincode && v.calldata, "F-AIR-01 (b) no longer reproduces");
    // (c): 800 in, 800 - (2^24 - 1) is negative, so use the 10,000 note of asset 2... keep asset 1:
    // spend 500 + 300 is too little; deposit-sized note instead.
    let mut fx2 = fixture();
    let big = Note { asset: 1, value: (b24 - 1) as u128, pk: fx2.alice.pk, blinding: digest_from_u64(300), rho: digest_from_u64(301) };
    let leaf = fx2.tree.insert(big.cm());
    fx2.notes.push(big);
    assert_eq!(leaf, 9);
    let p = fx2.tree.path(leaf, DEPTH);
    let mut raw = honest(&fx2);
    raw.ins[0] = RawIn {
        sk_nk: fx2.alice.sk,
        sk_pk: fx2.alice.sk,
        blinding: big.blinding,
        rho: big.rho,
        note: note(big.value, false),
        sib: p.siblings.clone(),
        right: p.right.clone(),
        empty: p.empty.iter().map(|e| F::from_bool(*e)).collect(),
        vsum: None,
        cm_tag: TAG_CM,
        nf_nk: None,
        nf_cm: None,
        nf_sbox_tweak: false,
    };
    raw.ins[1] = loose_in(&fx2, 0, false, 80);
    raw.outs = [out_to(&fx2.alice, 0, false, 1), out_to(&fx2.alice, 0, false, 2)];
    raw.out_limbs[0] = [-F::one(), F::one(), F::zero(), F::zero()];
    // The slot holds asset 1; the public value names asset 4.
    raw.pa = [f(4), F::zero()];
    let v = judge("F-AIR-01 (c) limbs (p - 1, 1, 0, 0), pa = 4 for a slot of asset 1", &build(&raw));
    assert!(v.broken.is_empty() && v.bincode && v.calldata, "F-AIR-01 (c) no longer reproduces");
    // With canonical limbs the wrong asset is refused.
    raw.out_limbs[0] = limbs_of((b24 - 1) as u128);
    expect_refused("F-AIR-01 (c) control: canonical limbs, pa = 4", &build(&raw), &["pa=sa"]);
}

/// Zero knowledge, the trace side (§4.14): in the prover's own trace every column that is not a
/// phase column takes at least 150 distinct values on the 192 blinding rows, every phase column
/// is 0 there, and two traces of one witness share no blinding-row cell pattern.
#[test]
fn z01_blinding_rows_randomize_every_opened_column() {
    use p00r_pool_stark::note::ExtData;
    use p00r_pool_stark::prover::{transact_public, transact_trace, InputWitness, OutputWitness, TransactWitness};
    let fx = fixture();
    let air = PoolAir::new(Kind::Transact, DEPTH);
    let c = air.c;
    let inp = |k: usize| InputWitness {
        sk: fx.alice.sk,
        value: fx.notes[k].value,
        blinding: fx.notes[k].blinding,
        rho: fx.notes[k].rho,
        slot: false,
        path: fx.tree.path(k, DEPTH),
    };
    let w = TransactWitness {
        slot_asset: [1, 2],
        ins: [inp(0), inp(1)],
        outs: [
            OutputWitness { p: h(&fx.bob.pk, &digest_from_u64(1), TAG_P), value: 700, slot: false },
            OutputWitness { p: h(&fx.alice.pk, &digest_from_u64(2), TAG_P), value: 100, slot: false },
        ],
    };
    let p = transact_public(&w, fx.tree.root(), [0, 0], ExtData::default().hash(1, &[0x11; 20]));
    let t1 = transact_trace(&air, &w, &p);
    let t2 = transact_trace(&air, &w, &p);
    assert_eq!(t1.values.len(), 256 * c.width);
    let mut weakest = usize::MAX;
    for col in 0..c.width {
        let vals: Vec<u32> = (64..256).map(|r| t1.values[r * c.width + col].as_canonical_u32()).collect();
        if col >= c.phase && col < c.phase + c.h {
            assert!(vals.iter().all(|v| *v == 0), "phase column {col} is not 0 on a blinding row");
            continue;
        }
        let mut d = vals.clone();
        d.sort();
        d.dedup();
        weakest = weakest.min(d.len());
        assert!(d.len() >= 150, "column {col}: only {} distinct values on the blinding rows", d.len());
        let same = (64..256).filter(|r| t1.values[r * c.width + col] == t2.values[r * c.width + col]).count();
        assert!(same <= 2, "column {col}: {same} blinding cells repeat between two traces");
    }
    // The scheduled rows are the same function of the witness in both.
    assert_eq!(t1.values[..64 * c.width], t2.values[..64 * c.width]);
    eprintln!("audit-fable AIR z01: 329 non-phase columns, fewest distinct blinding values in a column: {weakest} of 192");
}
