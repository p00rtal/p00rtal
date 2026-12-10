// SPDX-License-Identifier: MIT OR Apache-2.0
//! Test vectors for note encryption v2 (`vectors/pool-note-enc-v2.json`): key derivation from 24
//! words (stored as their BIP39 entropy, so the file holds no phrase), then encryption intermediates (esk, epk, the X25519 secret, m, the ML-KEM secret, key, ciphertext, commitment), so
//! that a second implementation (a phone wallet, an auditor's script) can check every step.
//! `notegen` writes the file; `tests/vectors.rs` recomputes it and compares byte for byte.

use crate::demo::test_entropy;
use crate::enc::{derive_blinding, derive_esk, derive_kem_m, encapsulate, encrypt, kdf, MEMO_LEN};
use crate::keys::{
    fr_bytes, seed_from_phrase, SpendingKey, ADDRESS_HRP, ADDRESS_VERSION, CONTEXT,
    DRAFT_ZIP_NUMBER,
};
use ark_bn254::Fr;
use p00r_pool_circuit::note::{keccak, Note};
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};

pub const FORMAT: &str = "p00rtal-pool-note-enc-v2/2";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The vectors as JSON (deterministic; one object per line inside the arrays).
pub fn vectors_json() -> String {
    // BIP39 all-zero 256-bit entropy (with and without a passphrase), and two test wallets of the
    // restore scenario. Each phrase is BIP39(entropy).
    let phrases = [
        ("bip39-zero-entropy", [0u8; 32], ""),
        ("bip39-zero-entropy+passphrase", [0u8; 32], "TREZOR"),
        ("restore-test-alice", test_entropy("alice"), ""),
        ("restore-test-bob", test_entropy("bob"), ""),
    ];
    let mut keys = vec![];
    for (label, entropy, pass) in &phrases {
        let words = crate::keys::phrase_from_entropy(entropy);
        let seed = seed_from_phrase(&words, pass).unwrap();
        for account in [0u32, 1] {
            let sk = SpendingKey::from_seed(&seed, account).unwrap();
            let k = sk.keys();
            let ivk = sk.ivk();
            keys.push(format!(
                "    {{\"label\":\"{label}\",\"entropy\":\"{}\",\"passphrase\":\"{pass}\",\"seed\":\"{}\",\"account\":{account},\"sk\":\"{}\",\"pk\":\"{}\",\"nk\":\"{}\",\"ivk\":\"{}\",\"x_sk\":\"{}\",\"kpk\":\"{}\",\"mlkem_seed\":\"{}\",\"ek\":\"{}\",\"address\":\"{}\"}}",
                hex(entropy),
                hex(&seed),
                hex(&fr_bytes(&k.sk)),
                hex(&fr_bytes(&k.pk)),
                hex(&fr_bytes(&k.nk)),
                hex(&ivk.ivk),
                hex(&ivk.x25519_secret()),
                hex(&ivk.address().kpk),
                hex(&ivk.mlkem_seed()),
                hex(&ivk.address().ek),
                ivk.address().encode(),
            ));
        }
    }
    let to = SpendingKey::from_phrase(&crate::demo::test_words("alice"), "", 0).unwrap();
    let addr = to.address();
    let mut memo = [0u8; MEMO_LEN];
    memo[..18].copy_from_slice(b"invoice 42: thanks");
    let cases: [(&str, u32, u128, u64, bool); 5] = [
        ("deposit, 5 zZEC", 1, 500_000_000, 0, false),
        ("zero-value output", 1, 0, 7, false),
        ("max value (2^96 - 1)", 2, (1u128 << 96) - 1, 8, false),
        ("asset 4", 4, 1, 9, false),
        ("memo output", 1, 100_000_000, 10, true),
    ];
    let mut notes = vec![];
    for (i, (label, asset, value, rho, with_memo)) in cases.iter().enumerate() {
        let rseed = keccak(format!("p00rtal note-enc v2 vector rseed {i}").as_bytes());
        let esk = derive_esk(&rseed);
        let epk = x25519(esk, X25519_BASEPOINT_BYTES);
        let ss_x = x25519(esk, addr.kpk);
        let (ct_m, ss_m) = encapsulate(&addr.ek, &rseed);
        let key = kdf(&ss_m, &ss_x, &epk, &addr.kpk, &ct_m, &addr.ek);
        let e = encrypt(&addr, *asset, *value, &rseed, with_memo.then_some(&memo)).unwrap();
        let rho = Fr::from(*rho);
        let note = Note {
            asset: *asset,
            value: *value,
            pk: addr.pk,
            blinding: derive_blinding(&rseed),
            rho,
        };
        notes.push(format!(
            "    {{\"label\":\"{label}\",\"to\":\"{}\",\"asset\":{asset},\"value\":\"{value}\",\"rseed\":\"{}\",\"memo\":\"{}\",\"blinding\":\"{}\",\"p\":\"{}\",\"rho\":\"{}\",\"cm\":\"{}\",\"esk\":\"{}\",\"epk\":\"{}\",\"ss_x\":\"{}\",\"m\":\"{}\",\"ss_m\":\"{}\",\"key\":\"{}\",\"ct\":\"{}\"}}",
            addr.encode(),
            hex(&rseed),
            if *with_memo { hex(&memo) } else { String::new() },
            hex(&fr_bytes(&e.new_note.blinding)),
            hex(&fr_bytes(&e.p)),
            hex(&fr_bytes(&rho)),
            hex(&fr_bytes(&note.cm())),
            hex(&esk),
            hex(&epk),
            hex(&ss_x),
            hex(&derive_kem_m(&rseed)),
            hex(&ss_m),
            hex(&key),
            hex(&e.ciphertext),
        ));
    }
    format!(
        "{{\n  \"format\":\"{FORMAT}\",\n  \"stage\":\"local testing\",\n  \"note\":\"TEST VECTORS ONLY (public keys of public test wallets; never fund them). Each wallet is given by its BIP39 entropy: words = BIP39(entropy), seed = BIP39 seed(words, passphrase). 'ct' is the note ciphertext (epk || ML-KEM-768 ciphertext ct_m || AEAD output), with key = BLAKE2b-256(personal 'p00rPool_KDF_v2_', ss_m || ss_x || epk || kpk || ct_m || ek). Keys (address version 5, finding P0-1 fixed): ivk = BLAKE2b-256(personal 'p00rPool_IVK_v5_', pk || nk); x_sk = BLAKE2b-256(personal 'p00rPool_X25519k', ivk); kpk = X25519(x_sk, 9); mlkem_seed = BLAKE2b-512(personal 'p00rPool_MLKEMkg', ivk). ML-KEM-768 (FIPS 203): (ek, dk) = KeyGen_internal(d = mlkem_seed[..32], z = mlkem_seed[32..]); (ct_m, ss_m) = Encaps_internal(ek, m). Field elements are 32-byte big-endian; x25519 values are RFC 7748 little-endian bytes. Path: ZIP 32 registered derivation, context '{}', ZIP number {DRAFT_ZIP_NUMBER} (a draft placeholder), subpath [account' with tag 'pool spending key']; sk = cryptovalue (64 B) as a little-endian integer mod r. Addresses are bech32m without its 1,023-character limit, HRP '{ADDRESS_HRP}', over version {ADDRESS_VERSION} || pk || kpk || ek (1,249 bytes).\",\n  \"keys\":[\n{}\n  ],\n  \"notes\":[\n{}\n  ]\n}}\n",
        String::from_utf8_lossy(CONTEXT),
        keys.join(",\n"),
        notes.join(",\n"),
    )
}
