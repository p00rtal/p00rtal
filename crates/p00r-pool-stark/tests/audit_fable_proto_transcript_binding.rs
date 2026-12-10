//! audit-fable, area PROTO: invariants 6, 8 and 10 on the Rust calldata verifier, by execution.
//!
//! On the committed honest base `differential-p2/base-0`: change one header field at a time
//! (a public value, a root, a claimed opening of each kind, a FRI root, the final value), then
//! **re-grind** the proof-of-work witness as a prover would, and require a refusal. Without the
//! re-grind a change is refused by the grinding check alone, which would hide a value that no
//! later challenge depends on. Also: every change moves the query indices; a grinding witness
//! sent as w + p is refused; the indices are 46 draws of 12 bits.
//!
//! Run: cargo test -j2 --locked --features params-p2 --test audit_fable_proto_transcript_binding -- --nocapture
#![cfg(feature = "params-p2")]

use p00r_pool_stark::air::{Kind, PoolAir};
use p00r_pool_stark::config::{self, Challenge, Challenger, Val, PARAMS};
use p00r_pool_stark::prover;
use p00r_pool_stark::DEPTH;
use p3_challenger::{CanObserve, FieldChallenger, GrindingChallenger};
use p3_field::{AbstractField, PrimeField32};
use p3_symmetric::Hash;

const P: u32 = 2013265921;
const EB: usize = 20;

fn fixture(name: &str) -> Vec<u8> {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts/test/fixtures/stark/differential-p2").join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

struct Shape {
    opened: usize, // W + R + QW
    n: usize,
}

impl Shape {
    fn fri(&self) -> usize {
        65 + EB * self.opened
    }
    fn fin(&self) -> usize {
        self.fri() + 32 * self.n
    }
    fn pow(&self) -> usize {
        self.fin() + EB
    }
}

/// The grinding witness for this header, from the transcript replayed over the calldata bytes.
fn regrind(cd: &mut [u8], pv: &[Val], s: &Shape) {
    let mut ch = Challenger::new();
    p00r_stark::observe_header(&mut ch, config::AIR_ID_TRANSACT, PARAMS, s.n, pv);
    let root = |b: &[u8]| -> Hash<Val, u8, 32> { <[u8; 32]>::try_from(b).unwrap().into() };
    ch.observe(root(&cd[1..33]));
    let _: Challenge = ch.sample_ext_element();
    ch.observe(root(&cd[33..65]));
    let _: Challenge = ch.sample_ext_element();
    let word = |b: &[u8]| Val::from_canonical_u32(u32::from_be_bytes(b.try_into().unwrap()));
    for w in cd[65..s.fri()].chunks(4) {
        ch.observe(word(w));
    }
    let _: Challenge = ch.sample_ext_element();
    for i in 0..s.n {
        ch.observe(root(&cd[s.fri() + 32 * i..s.fri() + 32 * i + 32]));
        let _: Challenge = ch.sample_ext_element();
    }
    for w in cd[s.fin()..s.pow()].chunks(4) {
        ch.observe(word(w));
    }
    let w = ch.grind(PARAMS.pow_bits);
    cd[s.pow()..s.pow() + 4].copy_from_slice(&w.as_canonical_u32().to_be_bytes());
}

fn bump_word(cd: &mut [u8], at: usize) {
    let v = u32::from_be_bytes(cd[at..at + 4].try_into().unwrap());
    cd[at..at + 4].copy_from_slice(&((v + 1) % P).to_be_bytes());
}

#[test]
fn every_header_field_is_bound_even_after_a_regrind() {
    let air = PoolAir::new(Kind::Transact, DEPTH);
    let (w, nr, qw) = (air.c.width, prover::next_width(&air), prover::quotient_width(&air));
    assert_eq!((w, nr, qw), (393, 115, 85));
    let cd = fixture("base-0.bin");
    let pv: Vec<Val> = fixture("base-0.pv").chunks(32).map(|c| Val::from_canonical_u32(u32::from_be_bytes(c[28..].try_into().unwrap()))).collect();
    let s = Shape { opened: w + nr + qw, n: cd[0] as usize };
    assert_eq!(s.n, 8);
    prover::verify_calldata(&air, &pv, &cd).expect("the committed base verifies");
    let idx = |cd: &[u8], pv: &[Val]| p00r_stark::calldata::challenges_of(cd, PARAMS, config::AIR_ID_TRANSACT, pv, w, nr, qw).expect("header reads");
    let base = idx(&cd, &pv);
    assert!(base.pow_ok);
    // Invariant 8: 46 draws, each below 2^12; the layout's distinct list is sorted.
    assert_eq!(base.indices.len(), 46);
    assert!(base.indices.iter().all(|&i| i < 1 << 12));
    let lay = prover::calldata_layout(&air, &pv, &cd).expect("layout");
    assert!(lay.unique.windows(2).all(|p| p[0] < p[1]));
    assert_eq!(lay.unique.len(), { let mut v = base.indices.clone(); v.sort_unstable(); v.dedup(); v.len() });

    // The regrind helper is right: on the untouched proof it finds a witness the verifier takes.
    let mut same = cd.clone();
    regrind(&mut same, &pv, &s);
    prover::verify_calldata(&air, &pv, &same).expect("the re-ground honest proof verifies");

    // One field at a time, re-ground.
    let o = 65;
    let fields: Vec<(&str, usize, bool)> = vec![
        ("trace root", 1, false),
        ("quotient root", 33 + 31, false),
        ("opening at zeta, read column 0", o, true),
        ("opening at zeta, read column 114 (coefficient 4)", o + EB * 114 + 16, true),
        ("opening at zeta*g, column 0", o + EB * nr, true),
        ("opening at zeta*g, column 114", o + EB * (2 * nr - 1) + 8, true),
        ("opening at zeta, other column 0", o + EB * 2 * nr, true),
        ("opening at zeta, last trace column", o + EB * (w + nr - 1) + 4, true),
        ("quotient chunk 0, coefficient column 0", o + EB * (w + nr), true),
        ("quotient chunk 15, coefficient column 4", o + EB * (w + nr + 79) + 12, true),
        ("randomizer column 0", o + EB * (w + nr + 80), true),
        ("randomizer column 4", o + EB * (w + nr + 84) + 16, true),
        ("FRI root 0", s.fri(), false),
        ("FRI root 7", s.fri() + 32 * 7 + 5, false),
        ("final value, coefficient 0", s.fin(), true),
        ("final value, coefficient 4", s.fin() + 16, true),
    ];
    for (name, at, is_word) in &fields {
        let mut bad = cd.clone();
        if *is_word {
            bump_word(&mut bad, *at);
        } else {
            bad[*at] ^= 1;
        }
        assert!(prover::verify_calldata(&air, &pv, &bad).is_err(), "{name}: accepted without a regrind");
        regrind(&mut bad, &pv, &s);
        let ch = idx(&bad, &pv);
        assert!(ch.pow_ok, "{name}: the regrind");
        assert_ne!(ch.indices, base.indices, "{name}: the query indices do not depend on it");
        let v = prover::verify_calldata(&air, &pv, &bad);
        println!("{name:<50} re-ground -> {}", match &v { Ok(()) => "ACCEPTED".to_string(), Err(e) => format!("refused ({})", format!("{e:?}").chars().take(60).collect::<String>()) });
        assert!(v.is_err(), "{name}: accepted after a regrind");
    }
    // Each public value, re-ground.
    for i in [0usize, 1, 17, 40, 57] {
        let mut pv2 = pv.clone();
        pv2[i] += Val::one();
        let mut bad = cd.clone();
        regrind(&mut bad, &pv2, &s);
        assert_ne!(idx(&bad, &pv2).indices, base.indices);
        assert!(prover::verify_calldata(&air, &pv2, &bad).is_err(), "public value {i}: accepted after a regrind");
    }
    // Invariant 10: the grinding witness sent as w + p (same residue) is refused, not reduced.
    let wv = u32::from_be_bytes(cd[s.pow()..s.pow() + 4].try_into().unwrap());
    assert!(wv < P && (wv as u64 + P as u64) < (1u64 << 32));
    let mut twin = cd.clone();
    twin[s.pow()..s.pow() + 4].copy_from_slice(&(wv + P).to_be_bytes());
    let e = prover::verify_calldata(&air, &pv, &twin).expect_err("w + p refused");
    println!("grinding witness as w + p -> refused ({e:?})");
    // And an opened value / the final value as v + p.
    for at in [o, s.fin()] {
        let v = u32::from_be_bytes(cd[at..at + 4].try_into().unwrap());
        if (v as u64 + P as u64) < (1u64 << 32) {
            let mut t = cd.clone();
            t[at..at + 4].copy_from_slice(&(v + P).to_be_bytes());
            assert!(prover::verify_calldata(&air, &pv, &t).is_err(), "v + p at {at} accepted");
        }
    }
}
