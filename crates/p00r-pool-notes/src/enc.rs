// SPDX-License-Identifier: MIT OR Apache-2.0
//! In-band note encryption v2 (PQ1): a hybrid of X25519 and ML-KEM-768 (FIPS 203), so a note
//! stays private if **either** holds. Modelled on Zcash's (ZIP 212's rseed-derived ephemeral
//! values), with BLAKE2b and ChaCha20-Poly1305 as in v1. Design note:
//! `an internal record`.
//!
//! ```text
//! sender, per output, with a fresh 32-byte rseed:
//!   blinding = BLAKE2b-512("p00rPool_Expand1", rseed ‖ [1]) mod r   (the note's blinding, so P = H(pk, blinding))
//!   esk      = BLAKE2b-512("p00rPool_Expand1", rseed ‖ [2])[..32]   (X25519 secret, clamped on use)
//!   m        = BLAKE2b-512("p00rPool_Expand1", rseed ‖ [3])[..32]   (ML-KEM encapsulation randomness)
//!   epk      = X25519(esk, 9)
//!   ss_x     = X25519(esk, kpk)                                    (all-zero refused: kpk of low order)
//!   ct_m, ss_m = ML-KEM-768.Encaps_internal(ek, m)                 (FIPS 203, Algorithm 17)
//!   key      = BLAKE2b-256("p00rPool_KDF_v2_", ss_m ‖ ss_x ‖ epk ‖ kpk ‖ ct_m ‖ ek)
//!   pt       = 0x02 ‖ asset (u32 BE) ‖ value (u96 BE) ‖ rseed [‖ memo (512 B)]
//!   output   = epk ‖ ct_m ‖ ChaCha20-Poly1305(key, nonce = 0, aad = "", pt)
//!              32 + 1,088 + 49 + 16 = 1,185 B, or 1,697 B with a memo
//! recipient (trial decryption): ss_x = X25519(x_sk, epk); ss_m = ML-KEM-768.Decaps(dk, ct_m);
//!   key; open; then, as Zcash's `check_note_validity`: the commitment from the plaintext must
//!   equal the published one, X25519(esk(rseed), 9) must equal epk, and
//!   Encaps_internal(ek, m(rseed)) must give ct_m.
//! ```
//!
//! **The combiner.** X-Wing (draft-connolly-cfrg-xwing-kem, §5) hashes
//! `ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ label` with SHA3-256; it may leave ML-KEM's ciphertext and public
//! key out because ML-KEM's own key derivation already binds them. Ours keeps X-Wing's order and
//! adds both (`ct_m`, `ek`), so the key binds both ciphertexts and both public keys whatever the
//! KEM, as the generic combiner of Giacon, Heuer and Poettering (PKC 2018) does. BLAKE2b with
//! its own personalisation stands in for SHA3-256 and the label, as in v1.
//!
//! ML-KEM's decapsulation never fails: a tampered `ct_m` gives a pseudo-random `ss_m` (implicit
//! rejection), so the AEAD tag fails. The key is fresh per output (a fresh rseed), so the fixed
//! nonce is never reused under a key. `rho` is not in the plaintext: it is public (a deposit's
//! leaf index, or the nullifier of the transact input with the same index).

use crate::keys::{blake2b, PoolAddress, ScanKey, MLKEM_EK_LEN};
use p00r_hybrid_kem as hybrid;
use ark_bn254::Fr;
use ark_ff::PrimeField;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
#[cfg(test)]
use libcrux_ml_kem::mlkem768::{self, MlKem768PublicKey};
use p00r_pool_circuit::note::Note;
use p00r_pool_circuit::wallet::NewNote;
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};

/// The plaintext's first byte: note plaintext v2 (v1 was 0x01).
pub const LEAD_BYTE: u8 = 0x02;
pub const EPK_LEN: usize = 32;
/// An ML-KEM-768 ciphertext: 1,088 bytes (FIPS 203, §8).
pub const MLKEM_CT_LEN: usize = hybrid::CT_LEN;
pub const TAG_LEN: usize = 16;
pub const MEMO_LEN: usize = 512;
/// Lead byte, asset, value, rseed.
pub const PT_LEN: usize = 1 + 4 + 12 + 32;
/// Where the AEAD output starts: after epk and the ML-KEM ciphertext.
pub const AEAD_AT: usize = EPK_LEN + MLKEM_CT_LEN;
/// An output without a memo: 1,185 bytes.
pub const CT_LEN: usize = AEAD_AT + PT_LEN + TAG_LEN;
/// An output with a 512-byte memo: 1,697 bytes.
pub const CT_LEN_MEMO: usize = CT_LEN + MEMO_LEN;

const P_EXPAND: &[u8; 16] = b"p00rPool_Expand1";
const P_KDF: &[u8; 16] = b"p00rPool_KDF_v2_";
const T_BLINDING: u8 = 1;
const T_ESK: u8 = 2;
const T_KEM: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncError {
    /// The address's kpk is a low-order point (the shared secret would be zero).
    LowOrderKey,
    /// The address's ML-KEM key fails FIPS 203's encapsulation-key check.
    BadKemKey,
    ValueTooLarge,
}

fn expand(rseed: &[u8; 32], t: u8) -> [u8; 64] {
    let h = blake2b(P_EXPAND, 64, &[rseed, &[t]]);
    let mut out = [0u8; 64];
    out.copy_from_slice(h.as_bytes());
    out
}

/// The note's blinding from its rseed.
pub fn derive_blinding(rseed: &[u8; 32]) -> Fr {
    Fr::from_le_bytes_mod_order(&expand(rseed, T_BLINDING))
}

/// The ephemeral X25519 secret from the rseed.
pub fn derive_esk(rseed: &[u8; 32]) -> [u8; 32] {
    let mut esk = [0u8; 32];
    esk.copy_from_slice(&expand(rseed, T_ESK)[..32]);
    esk
}

/// ML-KEM's encapsulation randomness `m` from the rseed.
pub fn derive_kem_m(rseed: &[u8; 32]) -> [u8; 32] {
    let mut m = [0u8; 32];
    m.copy_from_slice(&expand(rseed, T_KEM)[..32]);
    m
}

/// The combiner: the symmetric key of one output from both shared secrets, both ciphertexts and
/// both public keys.
/// The shared crate's (`p00r-hybrid-kem`) combiner under the notes' own personalisation.
pub fn kdf(
    ss_m: &[u8; 32],
    ss_x: &[u8; 32],
    epk: &[u8; 32],
    kpk: &[u8; 32],
    ct_m: &[u8],
    ek: &[u8; MLKEM_EK_LEN],
) -> [u8; 32] {
    hybrid::combine(P_KDF, ss_m, ss_x, epk, kpk, ct_m, ek)
}

fn cipher(key: &[u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new_from_slice(key).expect("32-byte key")
}

/// The ML-KEM-768 ciphertext and shared secret for `ek` from the rseed.
pub fn encapsulate(ek: &[u8; MLKEM_EK_LEN], rseed: &[u8; 32]) -> ([u8; MLKEM_CT_LEN], [u8; 32]) {
    hybrid::mlkem_encaps(ek, derive_kem_m(rseed))
}

/// What a sender needs for one output: the note to create (into the circuit or `deposit`) and
/// the bytes that go on chain.
#[derive(Clone, Debug)]
pub struct Encrypted {
    pub new_note: NewNote,
    /// P = H(pk, blinding), the recipient part a deposit takes.
    pub p: Fr,
    pub ciphertext: Vec<u8>,
}

/// Encrypts a new note of `value` of `asset` to `to`, from a fresh `rseed`.
pub fn encrypt(
    to: &PoolAddress,
    asset: u32,
    value: u128,
    rseed: &[u8; 32],
    memo: Option<&[u8; MEMO_LEN]>,
) -> Result<Encrypted, EncError> {
    if value >> 96 != 0 {
        return Err(EncError::ValueTooLarge);
    }
    // The hybrid KEM (`p00r-hybrid-kem`): X25519 (a low-order kpk refused) and ML-KEM-768 (the
    // key checked: PoolAddress::from_bytes already does, an address built in code is checked
    // here), both from the rseed, combined under the notes' personalisation.
    let hybrid::Encapsulated { epk, ct_m, key } =
        hybrid::encaps(P_KDF, &to.kpk, &to.ek, derive_esk(rseed), derive_kem_m(rseed)).map_err(
            |e| match e {
                hybrid::KemError::LowOrderKey => EncError::LowOrderKey,
                hybrid::KemError::BadKemKey => EncError::BadKemKey,
            },
        )?;
    let mut pt = Vec::with_capacity(PT_LEN + MEMO_LEN);
    pt.push(LEAD_BYTE);
    pt.extend_from_slice(&asset.to_be_bytes());
    pt.extend_from_slice(&value.to_be_bytes()[4..]);
    pt.extend_from_slice(rseed);
    if let Some(m) = memo {
        pt.extend_from_slice(m);
    }
    let tag = cipher(&key)
        .encrypt_inout_detached(&Nonce::default(), b"", pt.as_mut_slice().into())
        .expect("ChaCha20-Poly1305 encrypts any length below 256 GiB");
    let mut ct = Vec::with_capacity(AEAD_AT + pt.len() + TAG_LEN);
    ct.extend_from_slice(&epk);
    ct.extend_from_slice(&ct_m);
    ct.extend_from_slice(&pt);
    ct.extend_from_slice(&tag);
    let blinding = derive_blinding(rseed);
    let new_note = NewNote {
        pk: to.pk,
        blinding,
        asset,
        value,
    };
    let p = p00r_pool_circuit::hash::h(to.pk, blinding, p00r_pool_circuit::hash::TAG_P);
    Ok(Encrypted {
        new_note,
        p,
        ciphertext: ct,
    })
}

/// One published output: its commitment, its rho (public), and its ciphertext.
#[derive(Clone, Copy, Debug)]
pub struct OutputRef<'a> {
    pub cm: Fr,
    pub rho: Fr,
    pub ciphertext: &'a [u8],
}

#[derive(Clone, Debug)]
pub struct Decrypted {
    pub note: Note,
    pub rseed: [u8; 32],
    pub memo: Option<Vec<u8>>,
}

/// Step 1 of trial decryption, the costly one: the output's symmetric key from both key
/// agreements (one X25519, one ML-KEM decapsulation), or `None` for a wrong length or an all-zero
/// X25519 result (a low-order epk).
pub fn output_key(sk: &ScanKey, ciphertext: &[u8]) -> Option<[u8; 32]> {
    if ciphertext.len() != CT_LEN && ciphertext.len() != CT_LEN_MEMO {
        return None;
    }
    let epk: [u8; 32] = ciphertext[..EPK_LEN].try_into().unwrap();
    let ct_m: [u8; MLKEM_CT_LEN] = ciphertext[EPK_LEN..AEAD_AT].try_into().unwrap();
    hybrid::decaps(P_KDF, sk.x_sk(), sk.kpk(), sk.mlkem_dk(), sk.mlkem_ek(), &epk, &ct_m)
}

/// Step 2: the AEAD. `None` if the tag does not verify (not ours, or tampered).
pub fn open(key: &[u8; 32], ciphertext: &[u8]) -> Option<Vec<u8>> {
    let n = ciphertext.len().checked_sub(TAG_LEN)?;
    if n < AEAD_AT {
        return None;
    }
    let mut pt = ciphertext[AEAD_AT..n].to_vec();
    let tag = Tag::try_from(&ciphertext[n..]).ok()?;
    cipher(key)
        .decrypt_inout_detached(&Nonce::default(), b"", pt.as_mut_slice().into(), &tag)
        .ok()?;
    Some(pt)
}

/// Trial-decrypts one output with a scan key. `Some` only if the output is a valid note to this
/// key: the AEAD opens, the lead byte is v2's, the commitment from the plaintext equals the
/// published one, and epk and the ML-KEM ciphertext are the ones the rseed gives (ZIP 212).
pub fn try_decrypt(sk: &ScanKey, out: &OutputRef<'_>) -> Option<Decrypted> {
    let key = output_key(sk, out.ciphertext)?;
    let pt = open(&key, out.ciphertext)?;
    if pt[0] != LEAD_BYTE {
        return None;
    }
    let asset = u32::from_be_bytes(pt[1..5].try_into().unwrap());
    let mut v = [0u8; 16];
    v[4..].copy_from_slice(&pt[5..17]);
    let value = u128::from_be_bytes(v);
    let rseed: [u8; 32] = pt[17..49].try_into().unwrap();
    let note = Note {
        asset,
        value,
        pk: sk.ivk.pk,
        blinding: derive_blinding(&rseed),
        rho: out.rho,
    };
    if note.cm() != out.cm {
        return None;
    }
    if x25519(derive_esk(&rseed), X25519_BASEPOINT_BYTES) != out.ciphertext[..EPK_LEN] {
        return None;
    }
    if encapsulate(sk.mlkem_ek(), &rseed).0 != out.ciphertext[EPK_LEN..AEAD_AT] {
        return None;
    }
    let memo = (pt.len() == PT_LEN + MEMO_LEN).then(|| pt[PT_LEN..].to_vec());
    Some(Decrypted { note, rseed, memo })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::SpendingKey;

    fn seed(i: u8) -> [u8; 64] {
        [i; 64]
    }

    fn rseed(i: u8) -> [u8; 32] {
        let mut r = [0u8; 32];
        r[0] = i;
        r[31] = 0xA5;
        r
    }

    fn out<'a>(e: &'a Encrypted, rho: Fr) -> (Note, OutputRef<'a>) {
        let n = e.new_note;
        let note = Note {
            asset: n.asset,
            value: n.value,
            pk: n.pk,
            blinding: n.blinding,
            rho,
        };
        let r = OutputRef {
            cm: note.cm(),
            rho,
            ciphertext: &e.ciphertext,
        };
        (note, r)
    }

    #[test]
    fn sizes_are_the_research_numbers() {
        assert_eq!((CT_LEN, CT_LEN_MEMO), (1185, 1697));
        assert_eq!(CT_LEN - 97, 1088, "+1,088 B per output over v1");
    }

    #[test]
    fn roundtrip_with_and_without_memo() {
        let bob = SpendingKey::from_seed(&seed(2), 0).unwrap();
        let sk = bob.ivk().scan_key();
        let rho = Fr::from(77u64);
        let e = encrypt(&bob.address(), 1, (1u128 << 96) - 1, &rseed(1), None).unwrap();
        assert_eq!(e.ciphertext.len(), CT_LEN);
        let (note, o) = out(&e, rho);
        let d = try_decrypt(&sk, &o).expect("bob decrypts");
        assert_eq!(d.note.cm(), note.cm());
        assert_eq!(d.note.value, (1u128 << 96) - 1);
        assert_eq!(d.memo, None);

        let memo = [0x42u8; MEMO_LEN];
        let e = encrypt(&bob.address(), 2, 5, &rseed(2), Some(&memo)).unwrap();
        assert_eq!(e.ciphertext.len(), CT_LEN_MEMO);
        let (_, o) = out(&e, rho);
        let d = try_decrypt(&sk, &o).unwrap();
        assert_eq!(d.memo.as_deref(), Some(&memo[..]));
        assert!(encrypt(&bob.address(), 1, 1u128 << 96, &rseed(3), None).is_err());
    }

    #[test]
    fn every_output_has_a_fixed_length() {
        // Value, asset and recipient never change the length; only the memo does, and always by
        // 512 bytes.
        let to = [
            SpendingKey::from_seed(&seed(2), 0).unwrap().address(),
            SpendingKey::from_seed(&seed(3), 7).unwrap().address(),
        ];
        for (i, v) in [0u128, 1, 1 << 40, (1 << 96) - 1].iter().enumerate() {
            for a in &to {
                let r = rseed(10 + i as u8);
                assert_eq!(encrypt(a, i as u32, *v, &r, None).unwrap().ciphertext.len(), CT_LEN);
                let m = [i as u8; MEMO_LEN];
                let e = encrypt(a, 1, *v, &r, Some(&m)).unwrap();
                assert_eq!(e.ciphertext.len(), CT_LEN_MEMO);
            }
        }
    }

    #[test]
    fn other_keys_tampering_and_wrong_commitments_fail() {
        let alice = SpendingKey::from_seed(&seed(1), 0).unwrap();
        let bob = SpendingKey::from_seed(&seed(2), 0).unwrap();
        let sk = bob.ivk().scan_key();
        let rho = Fr::from(9u64);
        let memo = [7u8; MEMO_LEN];
        for m in [None, Some(&memo)] {
            let e = encrypt(&bob.address(), 1, 600, &rseed(4), m).unwrap();
            let (_, o) = out(&e, rho);
            assert!(try_decrypt(&sk, &o).is_some());
            assert!(try_decrypt(&alice.ivk().scan_key(), &o).is_none(), "another key");
            // Every single-bit flip fails, in each part: epk [0, 32), the ML-KEM ciphertext
            // [32, 1,120), the AEAD body and the tag.
            let mut parts = [0usize; 4];
            for i in 0..e.ciphertext.len() {
                let mut t = e.ciphertext.clone();
                t[i] ^= 0x10;
                let o2 = OutputRef {
                    ciphertext: &t,
                    ..o
                };
                assert!(try_decrypt(&sk, &o2).is_none(), "flip at {i}");
                let n = e.ciphertext.len() - TAG_LEN;
                parts[match i {
                    _ if i < EPK_LEN => 0,
                    _ if i < AEAD_AT => 1,
                    _ if i < n => 2,
                    _ => 3,
                }] += 1;
            }
            let body = PT_LEN + if m.is_some() { MEMO_LEN } else { 0 };
            assert_eq!(parts, [EPK_LEN, MLKEM_CT_LEN, body, TAG_LEN]);
            // Truncated or extended: refused by length.
            for len in [CT_LEN - 1, CT_LEN + 1, 97, 609, 0] {
                let mut t = e.ciphertext.clone();
                t.resize(len, 0);
                let o2 = OutputRef {
                    ciphertext: &t,
                    ..o
                };
                assert!(try_decrypt(&sk, &o2).is_none(), "length {len}");
            }
            // The right ciphertext against another commitment or rho (a copied ciphertext): refused.
            let o2 = OutputRef {
                cm: o.cm + Fr::from(1u64),
                ..o
            };
            assert!(try_decrypt(&sk, &o2).is_none());
            let o2 = OutputRef {
                rho: rho + Fr::from(1u64),
                ..o
            };
            assert!(try_decrypt(&sk, &o2).is_none());
        }
    }

    #[test]
    fn the_key_needs_both_secrets() {
        // The same output's key with either shared secret replaced does not open it: an
        // adversary who breaks one of X25519 and ML-KEM still lacks the other's secret.
        let bob = SpendingKey::from_seed(&seed(2), 0).unwrap();
        let a = bob.address();
        let r = rseed(8);
        let e = encrypt(&a, 1, 600, &r, None).unwrap();
        let esk = derive_esk(&r);
        let epk = x25519(esk, X25519_BASEPOINT_BYTES);
        let ss_x = x25519(esk, a.kpk);
        let (ct_m, ss_m) = encapsulate(&a.ek, &r);
        assert_eq!(&e.ciphertext[..EPK_LEN], &epk);
        assert_eq!(&e.ciphertext[EPK_LEN..AEAD_AT], &ct_m[..]);
        let good = kdf(&ss_m, &ss_x, &epk, &a.kpk, &ct_m, &a.ek);
        assert!(open(&good, &e.ciphertext).is_some());
        assert_eq!(output_key(&bob.ivk().scan_key(), &e.ciphertext), Some(good));
        let other = [0x55u8; 32];
        assert!(open(&kdf(&other, &ss_x, &epk, &a.kpk, &ct_m, &a.ek), &e.ciphertext).is_none());
        assert!(open(&kdf(&ss_m, &other, &epk, &a.kpk, &ct_m, &a.ek), &e.ciphertext).is_none());
        // Every public input is bound too: another kpk or ek gives another key.
        let carol = SpendingKey::from_seed(&seed(3), 0).unwrap().address();
        assert_ne!(kdf(&ss_m, &ss_x, &epk, &carol.kpk, &ct_m, &a.ek), good);
        assert_ne!(kdf(&ss_m, &ss_x, &epk, &a.kpk, &ct_m, &carol.ek), good);
    }

    #[test]
    fn values_not_derived_from_rseed_are_refused() {
        // A sender who encrypts the same plaintext under another ephemeral X25519 key or another
        // ML-KEM encapsulation (ZIP 212's case): the AEAD opens and the commitment matches, but
        // the rseed checks fail.
        let bob = SpendingKey::from_seed(&seed(2), 0).unwrap();
        let sk = bob.ivk().scan_key();
        let a = bob.address();
        let r = rseed(5);
        let honest = encrypt(&a, 1, 600, &r, None).unwrap();
        let rho = Fr::from(3u64);
        let (_, o) = out(&honest, rho);
        assert!(try_decrypt(&sk, &o).is_some());
        let pt = open(&output_key(&sk, &honest.ciphertext).unwrap(), &honest.ciphertext).unwrap();
        let forge = |esk: [u8; 32], m: [u8; 32]| {
            let epk = x25519(esk, X25519_BASEPOINT_BYTES);
            let ss_x = x25519(esk, a.kpk);
            let (ct, ss_m) = mlkem768::encapsulate(&MlKem768PublicKey::from(a.ek), m);
            let ct_m = *ct.as_slice();
            let key = kdf(&ss_m, &ss_x, &epk, &a.kpk, &ct_m, &a.ek);
            let mut body = pt.clone();
            let tag = cipher(&key)
                .encrypt_inout_detached(&Nonce::default(), b"", body.as_mut_slice().into())
                .unwrap();
            [&epk[..], &ct_m, &body, &tag].concat()
        };
        for (esk, m) in [([7u8; 32], derive_kem_m(&r)), (derive_esk(&r), [9u8; 32])] {
            let forged = forge(esk, m);
            let o2 = OutputRef {
                ciphertext: &forged,
                ..o
            };
            let key = output_key(&sk, &forged).unwrap();
            assert!(open(&key, &forged).is_some(), "the forged AEAD opens");
            assert!(try_decrypt(&sk, &o2).is_none(), "but epk or ct_m is not rseed's");
        }
    }

    #[test]
    fn low_order_and_invalid_keys_are_refused() {
        // The all-zero u-coordinate is a low-order point: X25519 gives zero on it.
        let bob = SpendingKey::from_seed(&seed(2), 0).unwrap();
        let mut bad = bob.address();
        bad.kpk = [0u8; 32];
        assert_eq!(
            encrypt(&bad, 1, 1, &rseed(6), None).unwrap_err(),
            EncError::LowOrderKey
        );
        let mut ct = vec![0u8; CT_LEN];
        ct[EPK_LEN] = 1;
        assert!(output_key(&bob.ivk().scan_key(), &ct).is_none());
        // An ML-KEM key with a coefficient >= q.
        let mut bad = bob.address();
        bad.ek[0] = 0xff;
        bad.ek[1] |= 0x0f;
        assert_eq!(
            encrypt(&bad, 1, 1, &rseed(6), None).unwrap_err(),
            EncError::BadKemKey
        );
    }
}
