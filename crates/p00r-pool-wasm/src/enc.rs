// SPDX-License-Identifier: MIT OR Apache-2.0
//! In-band note encryption v2 (PQ1's hybrid of X25519 and ML-KEM-768, unchanged: the same KEM,
//! combiner, KDF personalisation and AEAD as `p00r-pool-notes::enc`) carrying the hash-based
//! pool's notes (PQ13), whose blinding and rho are 8-lane BabyBear digests.
//!
//! ```text
//! sender, per output, with a fresh 32-byte rseed:
//!   blinding = lanes(BLAKE2b-512("p00rPool_Expand1", rseed ‖ [4]))   8 lanes (keys::lanes)
//!   esk      = BLAKE2b-512("p00rPool_Expand1", rseed ‖ [2])[..32]    X25519 secret
//!   m        = BLAKE2b-512("p00rPool_Expand1", rseed ‖ [3])[..32]    ML-KEM randomness
//!   key      = p00r_hybrid_kem::encaps("p00rPool_KDF_v2_", kpk, ek, esk, m)
//!   pt       = 0x03 ‖ asset (u32 BE) ‖ value (u96 BE) ‖ rseed [‖ memo (512 B)]
//!   output   = epk ‖ ct_m ‖ ChaCha20-Poly1305(key, nonce 0, pt)   1,185 B (1,697 with a memo)
//!   P        = h(pk, blinding, P);  cm = h(av, h(P, rho, R), CM)  (p00r-pool-stark::note)
//! ```
//!
//! The lead byte 0x03 marks the hash-based pool's plaintext (0x02 is the Groth16 pool's), so a
//! note of one pool never parses as the other's. `rho` is public: a deposit's leaf index in lane
//! 0, or the nullifier of the transact input with the same index. The recipient checks, as
//! Zcash's `check_note_validity`: the commitment from the plaintext and rho equals the published
//! one, and epk and the ML-KEM ciphertext are the ones the rseed gives.

use crate::keys::{lanes, KemKeys, PoolAddress, ScanKey};
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use p00r_hybrid_kem as hybrid;
use p00r_pool_stark::note::commitment;
use p00r_pool_stark::poseidon2::{h, Digest, TAG_P};

pub const LEAD_BYTE: u8 = 0x03;
pub const EPK_LEN: usize = 32;
pub const MLKEM_CT_LEN: usize = hybrid::CT_LEN;
pub const TAG_LEN: usize = 16;
pub const MEMO_LEN: usize = 512;
pub const PT_LEN: usize = 1 + 4 + 12 + 32;
pub const AEAD_AT: usize = EPK_LEN + MLKEM_CT_LEN;
/// 1,185 bytes: the pool's `CT_LEN`.
pub const CT_LEN: usize = AEAD_AT + PT_LEN + TAG_LEN;
pub const CT_LEN_MEMO: usize = CT_LEN + MEMO_LEN;

const P_EXPAND: &[u8; 16] = b"p00rPool_Expand1";
const P_KDF: &[u8; 16] = b"p00rPool_KDF_v2_";
const T_ESK: u8 = 2;
const T_KEM: u8 = 3;
/// The 8-lane blinding's tag (v2's BN254 blinding used 1).
const T_BLINDING_BB: u8 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncError {
    LowOrderKey,
    BadKemKey,
    ValueTooLarge,
}

fn expand(rseed: &[u8; 32], t: u8) -> [u8; 64] {
    let mut out = [0u8; 64];
    out.copy_from_slice(hybrid::blake2b(P_EXPAND, 64, &[rseed, &[t]]).as_bytes());
    out
}

pub fn derive_blinding(rseed: &[u8; 32]) -> Digest {
    lanes(&expand(rseed, T_BLINDING_BB))
}

fn derive_esk(rseed: &[u8; 32]) -> [u8; 32] {
    expand(rseed, T_ESK)[..32].try_into().unwrap()
}

fn derive_kem_m(rseed: &[u8; 32]) -> [u8; 32] {
    expand(rseed, T_KEM)[..32].try_into().unwrap()
}

fn cipher(key: &[u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new_from_slice(key).expect("32-byte key")
}

/// One encrypted output: the recipient part `P` (what a deposit sends, what a transact output
/// commits to) and the bytes that go on chain.
#[derive(Clone, Debug)]
pub struct Encrypted {
    pub p: Digest,
    pub blinding: Digest,
    pub ciphertext: Vec<u8>,
}

pub fn encrypt(to: &PoolAddress, asset: u32, value: u128, rseed: &[u8; 32]) -> Result<Encrypted, EncError> {
    if value >> 96 != 0 {
        return Err(EncError::ValueTooLarge);
    }
    let hybrid::Encapsulated { epk, ct_m, key } = hybrid::encaps(P_KDF, &to.kpk, &to.ek, derive_esk(rseed), derive_kem_m(rseed)).map_err(|e| match e {
        hybrid::KemError::LowOrderKey => EncError::LowOrderKey,
        hybrid::KemError::BadKemKey => EncError::BadKemKey,
    })?;
    let mut pt = Vec::with_capacity(PT_LEN);
    pt.push(LEAD_BYTE);
    pt.extend_from_slice(&asset.to_be_bytes());
    pt.extend_from_slice(&value.to_be_bytes()[4..]);
    pt.extend_from_slice(rseed);
    let tag = cipher(&key).encrypt_inout_detached(&Nonce::default(), b"", pt.as_mut_slice().into()).expect("ChaCha20-Poly1305 encrypts 49 bytes");
    let mut ct = Vec::with_capacity(CT_LEN);
    ct.extend_from_slice(&epk);
    ct.extend_from_slice(&ct_m);
    ct.extend_from_slice(&pt);
    ct.extend_from_slice(&tag);
    let blinding = derive_blinding(rseed);
    Ok(Encrypted { p: h(&to.pk, &blinding, TAG_P), blinding, ciphertext: ct })
}

/// A note this wallet owns, as decrypted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plain {
    pub asset: u32,
    pub value: u128,
    pub blinding: Digest,
    pub rho: Digest,
    pub cm: Digest,
}

/// Opens the AEAD with one version's keys: the plaintext if the tag verifies and the lead byte
/// is this pool's.
fn open_with(k: &KemKeys, epk: &[u8; 32], ct_m: &[u8; MLKEM_CT_LEN], ciphertext: &[u8]) -> Option<Vec<u8>> {
    let key = hybrid::decaps(P_KDF, k.x_sk, &k.kpk, k.kem.private_key(), k.ek(), epk, ct_m)?;
    let n = ciphertext.len() - TAG_LEN;
    let mut pt = ciphertext[AEAD_AT..n].to_vec();
    let tag = Tag::try_from(&ciphertext[n..]).ok()?;
    cipher(&key).decrypt_inout_detached(&Nonce::default(), b"", pt.as_mut_slice().into(), &tag).ok()?;
    (pt[0] == LEAD_BYTE).then_some(pt)
}

/// A one-time receiver's **template** (p00rnames, an internal record §6.3): a note
/// ciphertext to `to` whose plaintext names asset 0 and value 0, made before the amount is known.
/// The one-time 0x address binds `P` and the ciphertext; the sweep's `Deposited` event says the
/// asset and the amount, and the owner's wallet takes them from it ([`try_decrypt_deposit`]).
/// Asset 0 is never a listed asset, so a template is unambiguous.
pub fn template(to: &PoolAddress, rseed: &[u8; 32]) -> Result<Encrypted, EncError> {
    encrypt(to, 0, 0, rseed)
}

/// Trial-decrypts one output. `Some` only if it is a valid hash-based-pool note to this key:
/// first with the address's (version 4) keys, then, while [`crate::keys::SCAN_V3_NOTES`] holds,
/// with the wallet's version-3 keys (notes sent before P0-1's fix). A template (asset 0, value 0)
/// is never a note here: only a deposit's event completes it ([`try_decrypt_deposit`]).
pub fn try_decrypt(sk: &ScanKey, cm: &Digest, rho: &Digest, ciphertext: &[u8]) -> Option<Plain> {
    try_decrypt_deposit(sk, cm, rho, ciphertext, None)
}

/// [`try_decrypt`] for a deposit's output, with the `Deposited` event's `(asset, amount)`. The
/// template rule (design §6.3): a plaintext with asset 0 and value 0 takes the asset and the
/// amount from the event, and the note is accepted only if the commitment recomputed from them,
/// the plaintext's rseed and rho equals the published one; without an event it is ignored. Any
/// other plaintext is read as always (its own asset and value; the event's are not used).
pub fn try_decrypt_deposit(sk: &ScanKey, cm: &Digest, rho: &Digest, ciphertext: &[u8], deposit: Option<(u32, u128)>) -> Option<Plain> {
    if ciphertext.len() != CT_LEN && ciphertext.len() != CT_LEN_MEMO {
        return None;
    }
    let epk: [u8; 32] = ciphertext[..EPK_LEN].try_into().unwrap();
    let ct_m: [u8; MLKEM_CT_LEN] = ciphertext[EPK_LEN..AEAD_AT].try_into().unwrap();
    let (keys, pt) = match open_with(&sk.keys, &epk, &ct_m, ciphertext) {
        Some(pt) => (&sk.keys, pt),
        None => {
            let l = sk.legacy.as_deref()?;
            (l, open_with(l, &epk, &ct_m, ciphertext)?)
        }
    };
    let asset = u32::from_be_bytes(pt[1..5].try_into().unwrap());
    // A sender who knows the address could encrypt an asset id above the field: no panic in
    // the commitment's encoding, just not a note.
    if asset >= 2_013_265_921 {
        return None;
    }
    let mut v = [0u8; 16];
    v[4..].copy_from_slice(&pt[5..17]);
    let mut value = u128::from_be_bytes(v);
    let mut asset = asset;
    if asset == 0 && value == 0 {
        // A template: only a deposit's event completes it, with a listed asset and an amount.
        let (a, amount) = deposit?;
        if a == 0 || a >= 2_013_265_921 || amount == 0 || amount >> 96 != 0 {
            return None;
        }
        (asset, value) = (a, amount);
    }
    let rseed: [u8; 32] = pt[17..49].try_into().unwrap();
    let blinding = derive_blinding(&rseed);
    let p = h(&sk.pk, &blinding, TAG_P);
    if commitment(asset, value, &p, rho) != *cm {
        return None;
    }
    if hybrid::x25519_public(derive_esk(&rseed)) != epk {
        return None;
    }
    if hybrid::mlkem_encaps(keys.ek(), derive_kem_m(&rseed)).0 != ct_m {
        return None;
    }
    Some(Plain { asset, value, blinding, rho: *rho, cm: *cm })
}
