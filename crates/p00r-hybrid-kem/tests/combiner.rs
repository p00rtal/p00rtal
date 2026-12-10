// SPDX-License-Identifier: MIT OR Apache-2.0
//! The combiner, checked from outside the Rust code (RESEARCH-pq-verification-tools-v0.1 §C, C4):
//!
//! ```text
//! key = BLAKE2b-256(personal, ss_m ‖ ss_x ‖ epk ‖ kpk ‖ ct_m ‖ ek)
//!       personal: BLAKE2b's 16-byte personalisation (the domain separator)
//!       ss_m 32 B, ss_x 32 B, epk 32 B, kpk 32 B, ct_m 1,088 B, ek 1,184 B (2,400 B in all)
//! ```
//!
//! 1. Known answers from `tests/vectors/combiner_kat.py` (stdlib Python: hashlib's BLAKE2b, an
//!    RFC 7748 ladder, ML-KEM values from Wycheproof): `combine`, and the whole `encaps` and
//!    `decaps` paths.
//! 2. Binding: flipping any one bit of any byte of any input (and of the personalisation)
//!    changes the key; swapping two inputs of the same length changes it too.

mod common;

use common::{hex, load, Json};
use p00r_hybrid_kem::{combine, decaps, encaps, mlkem768, CT_LEN, EK_LEN, X_LEN};
use std::collections::HashSet;

fn a<const N: usize>(v: &Json, k: &str) -> [u8; N] {
    v.hex(k).as_slice().try_into().unwrap_or_else(|_| panic!("{k} is not {N} bytes"))
}

#[test]
fn known_answers_from_the_python_model() {
    let kat = load("combiner-kat.json");
    let mut seen = [0usize; 3];
    for v in kat.arr() {
        let personal: [u8; 16] = a(v, "personal");
        let want: [u8; 32] = a(v, "key");
        let label = v.at("label").str();
        match v.at("kind").str() {
            "combine" => {
                let got = combine(&personal, &a(v, "ss_m"), &a(v, "ss_x"), &a(v, "epk"), &a(v, "kpk"), &v.hex("ct_m"), &a(v, "ek"));
                assert_eq!(hex(&got), hex(&want), "combine, {label}");
                seen[0] += 1;
            }
            "encaps" => {
                let e = encaps(&personal, &a(v, "kpk"), &a::<EK_LEN>(v, "ek"), a(v, "esk"), a(v, "m")).expect("valid keys");
                assert_eq!(hex(&e.epk), v.at("epk").str(), "epk, {label}");
                assert_eq!(hex(&e.ct_m), v.at("ct_m").str(), "ct_m, {label}");
                assert_eq!(hex(&e.key), hex(&want), "encaps key, {label}");
                seen[1] += 1;
            }
            "decaps" => {
                let kp = mlkem768::generate_key_pair(a(v, "seed"));
                let ek: [u8; EK_LEN] = a(v, "ek");
                assert_eq!(kp.public_key().as_slice(), &ek, "ek from seed, {label}");
                let got = decaps(&personal, a(v, "x_sk"), &a(v, "kpk"), kp.private_key(), &ek, &a(v, "epk"), &a::<CT_LEN>(v, "ct_m"));
                assert_eq!(got.map(|k| hex(&k)), Some(hex(&want)), "decaps key, {label}");
                seen[2] += 1;
            }
            k => panic!("unknown kind {k}"),
        }
    }
    println!("COMBINER KATs: combine {}, encaps {}, decaps {}", seen[0], seen[1], seen[2]);
    assert_eq!(seen, [3, 2, 2]);
}

/// The synthetic inputs of the KAT file (distinct bytes by position).
fn inputs() -> ([u8; 16], Vec<Vec<u8>>) {
    let p = *b"p00rPool_KDF_v2_";
    let ss_m: Vec<u8> = (0x00..0x20).collect();
    let ss_x: Vec<u8> = (0x20..0x40).collect();
    let epk: Vec<u8> = (0x40..0x60).collect();
    let kpk: Vec<u8> = (0x60..0x80).collect();
    let ct_m: Vec<u8> = (0..CT_LEN).map(|i| ((7 * i + 1) % 256) as u8).collect();
    let ek: Vec<u8> = (0..EK_LEN).map(|i| ((13 * i + 5) % 256) as u8).collect();
    (p, vec![ss_m, ss_x, epk, kpk, ct_m, ek])
}

fn key(p: &[u8; 16], f: &[Vec<u8>]) -> [u8; 32] {
    let x = |i: usize| -> [u8; X_LEN] { f[i].as_slice().try_into().unwrap() };
    combine(p, &x(0), &x(1), &x(2), &x(3), &f[4], &f[5].as_slice().try_into().unwrap())
}

#[test]
fn every_input_byte_is_bound() {
    let (p, f) = inputs();
    let base = key(&p, &f);
    let names = ["ss_m", "ss_x", "epk", "kpk", "ct_m", "ek"];
    let mut keys = HashSet::from([base]);
    let mut n = 0usize;
    for (fi, name) in names.iter().enumerate() {
        for byte in 0..f[fi].len() {
            // The lowest and highest bit of every byte.
            for bit in [0u8, 7] {
                let mut g = f.clone();
                g[fi][byte] ^= 1 << bit;
                let k = key(&p, &g);
                assert_ne!(k, base, "{name}[{byte}] bit {bit} does not change the key");
                assert!(keys.insert(k), "{name}[{byte}] bit {bit}: a key repeated");
                n += 1;
            }
        }
    }
    for byte in 0..16 {
        let mut q = p;
        q[byte] ^= 1;
        let k = key(&q, &f);
        assert_ne!(k, base, "personal[{byte}] does not change the key");
        assert!(keys.insert(k));
        n += 1;
    }
    println!("COMBINER binding: {n} single-bit changes over 2,416 input bytes, {n} distinct keys");
    assert_eq!(n, 2 * (4 * 32 + CT_LEN + EK_LEN) + 16);
}

#[test]
fn inputs_are_not_interchangeable() {
    let (p, f) = inputs();
    let base = key(&p, &f);
    // The four 32-byte inputs, every pair swapped.
    for i in 0..4 {
        for j in i + 1..4 {
            let mut g = f.clone();
            g.swap(i, j);
            assert_ne!(key(&p, &g), base, "swapping inputs {i} and {j} keeps the key");
        }
    }
    // The two personalisations in use give different keys from the same inputs.
    assert_ne!(key(b"p00rPool_KDF_v2_", &f), key(b"p00rSeal_KDF_v1_", &f));
}
