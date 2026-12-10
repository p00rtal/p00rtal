// SPDX-License-Identifier: MIT OR Apache-2.0
//! Wycheproof's test vectors (C2SP/wycheproof at c0cfeee0, `tests/vectors/wycheproof/README.md`)
//! run against the code paths p00rtal uses for note encryption v2 and the sealed box:
//!
//! - ML-KEM-768 key generation from the 64-byte seed `d ‖ z` (`mlkem768::generate_key_pair`, as
//!   `p00r-pool-notes` keys and `seal::SecretKey::from_seed` call it);
//! - encapsulation with the caller's 32-byte `m` (`mlkem_encaps`; deterministic, FIPS 203's
//!   `Encaps_internal`), the encapsulation-key check (`ek_valid`, `encaps`, `seal::PublicKey::from_bytes`);
//! - decapsulation, including implicit rejection (`mlkem_decaps`);
//! - X25519 with p00rtal's all-zero refusal (`x25519_ss`, `encaps`, `decaps`);
//! - ChaCha20-Poly1305 as both users call it (`new_from_slice`, `*_inout_detached`, a 96-bit nonce).
//!
//! Every vector of every file runs; each is counted passed, failed or skipped (with the reason),
//! and the counts are printed (`cargo test --test wycheproof -- --nocapture`). A failed vector
//! fails the test with its tcId, comment and what our code did.

mod common;

use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use common::{comment, hex, load, tests, Json, Tally};
use p00r_hybrid_kem::seal::{PublicKey, SealError};
use p00r_hybrid_kem::{decaps, ek_valid, encaps, mlkem768, mlkem_decaps, mlkem_encaps, x25519_public, x25519_ss, KemError, CT_LEN, EK_LEN};

const P: &[u8; 16] = b"p00rTest_KDF_v1_";

fn number_of_tests(d: &Json) -> usize {
    d.at("numberOfTests").num() as usize
}

fn wp(name: &str) -> Json {
    load(&format!("wycheproof/{name}"))
}

/// A valid X25519 key for the receiver's other half, where a vector tests only the ML-KEM half.
fn some_kpk() -> [u8; 32] {
    x25519_public([0x5a; 32])
}

#[test]
fn mlkem_768_keygen_seed() {
    let d = wp("mlkem_768_keygen_seed_test.json");
    assert_eq!(d.at("algorithm").str(), "ML-KEM");
    let mut t = Tally::new("mlkem_768_keygen_seed_test.json");
    for (g, v) in tests(&d) {
        assert_eq!(g.at("parameterSet").str(), "ML-KEM-768");
        let (seed, ek, dk) = (v.hex("seed"), v.hex("ek"), v.hex("dk"));
        let result = v.at("result").str();
        let Ok(seed64) = <[u8; 64]>::try_from(seed.as_slice()) else {
            // Our key generation takes exactly 64 bytes (`[u8; 64]`); no vector here is otherwise.
            t.check(result == "invalid", v, || format!("seed of {} bytes cannot reach generate_key_pair", seed.len()));
            continue;
        };
        let kp = mlkem768::generate_key_pair(seed64);
        let (got_ek, got_dk) = (kp.public_key().as_slice().to_vec(), kp.private_key().as_slice().to_vec());
        let same = got_ek == ek && got_dk == dk;
        // The key it gives must pass our own encapsulation-key check.
        let ok_ek = ek_valid(kp.public_key().as_slice());
        t.check((result == "valid") == (same && ok_ek) || (result == "acceptable"), v, || {
            format!("ek equal {}, dk equal {}, ek_valid {} (result {result})", got_ek == ek, got_dk == dk, ok_ek)
        });
    }
    t.finish(number_of_tests(&d));
}

#[test]
fn mlkem_768_encaps() {
    let d = wp("mlkem_768_encaps_test.json");
    let mut t = Tally::new("mlkem_768_encaps_test.json");
    let kpk = some_kpk();
    for (g, v) in tests(&d) {
        assert_eq!(g.at("parameterSet").str(), "ML-KEM-768");
        let (ek, m, c, k) = (v.hex("ek"), v.hex("m"), v.hex("c"), v.hex("K"));
        let m: [u8; 32] = m.as_slice().try_into().expect("m is 32 bytes in every vector");
        let result = v.at("result").str();
        // The sealed box's published key, `0x01 ‖ kpk ‖ ek`: the parser every remote ek goes through.
        let mut public = vec![0x01];
        public.extend_from_slice(&kpk);
        public.extend_from_slice(&ek);
        let parsed = PublicKey::from_bytes(&public);
        match <[u8; EK_LEN]>::try_from(ek.as_slice()) {
            Err(_) => {
                // Wrong length: no array of our type holds it, and the box's parser refuses it.
                let refused = parsed == Err(SealError::Malformed);
                t.check(result == "invalid" && refused, v, || format!("ek of {} bytes: PublicKey::from_bytes gave {parsed:?}", ek.len()));
            }
            Ok(ek) => {
                let valid = ek_valid(&ek);
                let hybrid = encaps(P, &kpk, &ek, [0x77; 32], m);
                if result == "invalid" {
                    // FIPS 203 §7.2: an encapsulation key with a coefficient ≥ q is refused before
                    // anything is encapsulated to it.
                    let refused = !valid && hybrid.as_ref().err() == Some(&KemError::BadKemKey) && parsed == Err(SealError::BadKey);
                    t.check(refused, v, || format!("ek_valid {valid}, encaps {:?}, PublicKey::from_bytes {parsed:?}", hybrid.as_ref().err()));
                } else {
                    let (ct, ss) = mlkem_encaps(&ek, m);
                    let same = ct[..] == c[..] && ss[..] == k[..];
                    // The hybrid sender path carries the same ciphertext.
                    let path = hybrid.as_ref().map(|e| e.ct_m[..] == c[..]).unwrap_or(false);
                    t.check(valid && same && path && parsed.is_ok(), v, || {
                        format!("ek_valid {valid}, ct equal {}, K equal {} (K = {}), hybrid encaps {}, parse ok {}", ct[..] == c[..], ss[..] == k[..], hex(&ss), path, parsed.is_ok())
                    });
                }
            }
        }
    }
    t.finish(number_of_tests(&d));
}

#[test]
fn mlkem_768_decaps() {
    let d = wp("mlkem_768_test.json");
    let mut t = Tally::new("mlkem_768_test.json");
    for (g, v) in tests(&d) {
        assert_eq!(g.at("parameterSet").str(), "ML-KEM-768");
        let (seed, c, k) = (v.hex("seed"), v.hex("c"), v.hex("K"));
        let ek = v.get("ek").map(|_| v.hex("ek")).unwrap_or_default();
        let result = v.at("result").str();
        // Our decapsulation keys exist only as seeds (FIPS 203 §7.3's dk check does not arise: no
        // expanded dk is ever parsed); a seed is `[u8; 64]` and a ciphertext `[u8; CT_LEN]`.
        let seed64 = <[u8; 64]>::try_from(seed.as_slice());
        let ct = <[u8; CT_LEN]>::try_from(c.as_slice());
        let (Ok(seed64), Ok(ct)) = (seed64, ct) else {
            t.check(result == "invalid", v, || format!("seed {} B / ciphertext {} B refused by type, but the vector is {result}", seed.len(), c.len()));
            continue;
        };
        let kp = mlkem768::generate_key_pair(seed64);
        let ek_same = ek.is_empty() || kp.public_key().as_slice()[..] == ek[..];
        let got = mlkem_decaps(kp.private_key(), &ct);
        if result == "invalid" {
            // Every length is right, yet the vector says reject: ML-KEM decapsulation never
            // fails, so ours would give a key here.
            t.check(false, v, || format!("decapsulated to {} instead of refusing", hex(&got)));
            continue;
        }
        // The hybrid receiver path gives the combiner exactly this K (checked against the
        // independent model in tests/combiner.rs); here: decaps agrees with mlkem_decaps.
        let x_sk = [0x5a; 32];
        let epk = x25519_public([0x33; 32]);
        let kpk = x25519_public(x_sk);
        let ek_arr: [u8; EK_LEN] = *kp.public_key().as_slice();
        let ss_x = x25519_ss(x_sk, epk).unwrap();
        let want_key = p00r_hybrid_kem::combine(P, &k.as_slice().try_into().unwrap(), &ss_x, &epk, &kpk, &ct, &ek_arr);
        let hybrid = decaps(P, x_sk, &kpk, kp.private_key(), &ek_arr, &epk, &ct);
        t.check(ek_same && got[..] == k[..] && hybrid == Some(want_key), v, || {
            format!("ek equal {ek_same}, K = {} want {} ({}), hybrid decaps equal {}", hex(&got), hex(&k), comment(v), hybrid == Some(want_key))
        });
    }
    t.finish(number_of_tests(&d));
}

#[test]
fn x25519() {
    let d = wp("x25519_test.json");
    assert_eq!(d.at("algorithm").str(), "XDH");
    let mut t = Tally::new("x25519_test.json");
    let kem = mlkem768::generate_key_pair([3u8; 64]);
    let ek: [u8; EK_LEN] = *kem.public_key().as_slice();
    for (g, v) in tests(&d) {
        assert_eq!(g.at("curve").str(), "curve25519");
        let (public, private, shared) = (v.hex("public"), v.hex("private"), v.hex("shared"));
        let result = v.at("result").str();
        let flags = v.strs("flags");
        let (Ok(pk), Ok(sk)) = (<[u8; 32]>::try_from(public.as_slice()), <[u8; 32]>::try_from(private.as_slice())) else {
            t.check(result == "invalid", v, || format!("public {} B / private {} B refused by type", public.len(), private.len()));
            continue;
        };
        let got = x25519_ss(sk, pk);
        if shared == [0u8; 32] {
            // Our policy: an all-zero shared secret (a low-order point) is refused, on both sides:
            // the sender with this kpk, the receiver with this epk.
            let sender = encaps(P, &pk, &ek, sk, [9u8; 32]).err();
            let receiver = decaps(P, sk, &x25519_public(sk), kem.private_key(), &ek, &pk, &[0u8; CT_LEN]);
            let ok = got.is_none() && sender == Some(KemError::LowOrderKey) && receiver.is_none() && result != "valid";
            t.check(ok, v, || format!("x25519_ss {got:?}, encaps {sender:?}, decaps {receiver:?}, flags {flags:?}"));
            continue;
        }
        // A non-zero expected secret, "valid" or "acceptable" (twist points, non-canonical u, which
        // RFC 7748 computes on: the top bit masked, u taken mod p): we must compute it. Our code
        // refuses only an all-zero result, so a refusal here would be a wrong computation.
        t.check(got.map(|s| s[..] == shared[..]) == Some(true), v, || {
            format!("x25519_ss gave {:?}, want {} (result {result})", got.map(|s| hex(&s)), hex(&shared))
        });
    }
    t.finish(number_of_tests(&d));
}

#[test]
fn chacha20_poly1305() {
    let d = wp("chacha20_poly1305_test.json");
    assert_eq!(d.at("algorithm").str(), "CHACHA20-POLY1305");
    let mut t = Tally::new("chacha20_poly1305_test.json");
    for (_, v) in tests(&d) {
        let (key, iv, aad, msg, ct, tag) = (v.hex("key"), v.hex("iv"), v.hex("aad"), v.hex("msg"), v.hex("ct"), v.hex("tag"));
        let result = v.at("result").str();
        // Both users build the cipher this way (`cipher()` in enc.rs and seal.rs).
        let Ok(cipher) = ChaCha20Poly1305::new_from_slice(&key) else {
            t.check(result == "invalid", v, || format!("key of {} bytes refused", key.len()));
            continue;
        };
        let Ok(nonce) = Nonce::try_from(iv.as_slice()) else {
            // Our nonce type is 96 bits; any other size cannot be expressed.
            t.check(result == "invalid", v, || format!("nonce of {} bytes refused by type, vector {result}", iv.len()));
            continue;
        };
        let Ok(tag_arr) = Tag::try_from(tag.as_slice()) else {
            t.check(result == "invalid", v, || format!("tag of {} bytes refused by type", tag.len()));
            continue;
        };
        // Decrypt as `open` does: detached tag, in place.
        let mut pt = ct.clone();
        let opened = cipher.decrypt_inout_detached(&nonce, &aad, pt.as_mut_slice().into(), &tag_arr).is_ok();
        if result == "invalid" {
            t.check(!opened, v, || "a modified tag or ciphertext opened".into());
            continue;
        }
        // Encrypt as `encrypt` / `seal` do.
        let mut c2 = msg.clone();
        let tag2 = cipher.encrypt_inout_detached(&nonce, &aad, c2.as_mut_slice().into()).expect("encrypts");
        let ok = opened && pt == msg && c2 == ct && tag2[..] == tag[..];
        t.check(ok || (result == "acceptable"), v, || format!("opened {opened}, plaintext equal {}, ciphertext equal {}, tag equal {}", pt == msg, c2 == ct, tag2[..] == tag[..]));
    }
    t.finish(number_of_tests(&d));
}
