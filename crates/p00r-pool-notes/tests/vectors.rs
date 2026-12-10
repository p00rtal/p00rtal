// SPDX-License-Identifier: MIT OR Apache-2.0
//! The checked-in test vectors equal what this code computes, and each vector's ciphertext opens
//! with the recipient's key derived from its words alone.

use p00r_pool_notes::enc::{try_decrypt, OutputRef};
use p00r_pool_notes::keys::{fr_from_bytes, phrase_from_entropy, SpendingKey};
use p00r_pool_notes::vectors::vectors_json;

const FILE: &str = include_str!("../vectors/pool-note-enc-v2.json");

fn field<'a>(line: &'a str, name: &str) -> &'a str {
    let k = format!("\"{name}\":\"");
    let i = line.find(&k).unwrap_or_else(|| panic!("{name}")) + k.len();
    &line[i..i + line[i..].find('"').unwrap()]
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn checked_in_vectors_match() {
    assert_eq!(
        vectors_json(),
        FILE,
        "regenerate with `cargo run --locked --release --bin notegen`"
    );
}

#[test]
fn every_vector_ciphertext_opens_from_the_words() {
    let alice = FILE
        .lines()
        .find(|l| l.contains("\"label\":\"restore-test-alice\""))
        .unwrap();
    let entropy: [u8; 32] = unhex(field(alice, "entropy")).try_into().unwrap();
    let words = phrase_from_entropy(&entropy);
    let ivk = SpendingKey::from_phrase(&words, "", 0).unwrap().ivk().scan_key();
    let mut n = 0;
    for l in FILE.lines().filter(|l| l.contains("\"ct\"")) {
        let b32 = |s: &str| -> [u8; 32] { unhex(field(l, s)).try_into().unwrap() };
        let ct = unhex(field(l, "ct"));
        let o = OutputRef {
            cm: fr_from_bytes(&b32("cm")).unwrap(),
            rho: fr_from_bytes(&b32("rho")).unwrap(),
            ciphertext: &ct,
        };
        let d = try_decrypt(&ivk, &o).expect("opens");
        assert_eq!(d.rseed, b32("rseed"));
        assert_eq!(d.note.value.to_string(), field(l, "value"));
        assert_eq!(d.memo.is_some(), !field(l, "memo").is_empty());
        n += 1;
    }
    assert_eq!(n, 5);
}

#[test]
fn bip39_matches_the_published_vector() {
    // trezor/python-mnemonic vectors.json: 256-bit zero entropy, passphrase "TREZOR".
    let words = p00r_pool_notes::keys::phrase_from_entropy(&[0u8; 32]);
    assert!(words.starts_with("abandon abandon") && words.ends_with(" art"));
    let seed = p00r_pool_notes::keys::seed_from_phrase(&words, "TREZOR").unwrap();
    assert_eq!(
        seed.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8"
    );
}
