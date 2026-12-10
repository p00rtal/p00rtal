// SPDX-License-Identifier: MIT OR Apache-2.0
//! p00rtal's hybrid KEM (**local testing only, unaudited**): X25519 and ML-KEM-768 (FIPS 203),
//! one symmetric key from both, secret if **either** holds.
//!
//! ```text
//! encaps (sender; esk and m are 32 fresh random bytes each, from the caller):
//!   epk        = X25519(esk, 9)
//!   ss_x       = X25519(esk, kpk)                       (all-zero refused: kpk of low order)
//!   ct_m, ss_m = ML-KEM-768.Encaps_internal(ek, m)      (FIPS 203, Algorithm 17)
//!   key        = BLAKE2b-256(personal, ss_m ‖ ss_x ‖ epk ‖ kpk ‖ ct_m ‖ ek)
//! decaps (receiver): ss_x = X25519(x_sk, epk); ss_m = ML-KEM-768.Decaps(dk, ct_m); key as above
//! ```
//!
//! **The combiner** keeps X-Wing's order (draft-connolly-cfrg-xwing-kem §5,
//! `ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ label`) and adds ML-KEM's ciphertext and public key, so the key
//! binds both ciphertexts and both public keys whatever either KEM does (Giacon, Heuer and
//! Poettering, "KEM Combiners", PKC 2018). The 16-byte BLAKE2b personalisation is the label: each
//! use has its own (the pool's notes `p00rPool_KDF_v2_`, the sealed box `p00rSeal_KDF_v1_`), so
//! a key from one use is never a key of the other.
//!
//! Users: `p00r-pool-notes` (note encryption v2, PQ1; `an internal record`) and the
//! sealed box in [`seal`] (claim kits and dispute openings in transit, PQ4;
//! `an internal record`). What this does **not** make post-quantum: signatures,
//! proofs and anything on Zcash or Ethereum.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod seal;

pub use libcrux_ml_kem::mlkem768;
use libcrux_ml_kem::mlkem768::{MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey};
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};

/// An X25519 public key or shared secret.
pub const X_LEN: usize = 32;
/// An ML-KEM-768 encapsulation key (FIPS 203, §8).
pub const EK_LEN: usize = 1184;
/// An ML-KEM-768 ciphertext.
pub const CT_LEN: usize = 1088;
/// An ML-KEM-768 decapsulation key.
pub const DK_LEN: usize = 2400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KemError {
    /// The receiver's X25519 key is a low-order point (the shared secret would be zero).
    LowOrderKey,
    /// The receiver's ML-KEM key fails FIPS 203's encapsulation-key check (§7.2).
    BadKemKey,
}

/// Personalised BLAKE2b over the concatenation of `parts`.
pub fn blake2b(personal: &[u8; 16], len: usize, parts: &[&[u8]]) -> blake2b_simd::Hash {
    let mut st = blake2b_simd::Params::new().hash_length(len).personal(personal).to_state();
    for p in parts {
        st.update(p);
    }
    st.finalize()
}

/// The combiner: one 32-byte key from both shared secrets, both ciphertexts and both public keys.
pub fn combine(personal: &[u8; 16], ss_m: &[u8; 32], ss_x: &[u8; 32], epk: &[u8; X_LEN], kpk: &[u8; X_LEN], ct_m: &[u8], ek: &[u8; EK_LEN]) -> [u8; 32] {
    let mut k = [0u8; 32];
    k.copy_from_slice(blake2b(personal, 32, &[ss_m, ss_x, epk, kpk, ct_m, ek]).as_bytes());
    k
}

/// FIPS 203's encapsulation-key check (every coefficient below q).
pub fn ek_valid(ek: &[u8; EK_LEN]) -> bool {
    mlkem768::validate_public_key(&MlKem768PublicKey::from(*ek))
}

/// ML-KEM-768 `Encaps_internal(ek, m)`: the ciphertext and shared secret.
pub fn mlkem_encaps(ek: &[u8; EK_LEN], m: [u8; 32]) -> ([u8; CT_LEN], [u8; 32]) {
    let (ct, ss) = mlkem768::encapsulate(&MlKem768PublicKey::from(*ek), m);
    (*ct.as_slice(), ss)
}

/// ML-KEM-768 decapsulation; never fails (a wrong ciphertext gives a pseudo-random secret,
/// FIPS 203's implicit rejection).
pub fn mlkem_decaps(dk: &MlKem768PrivateKey, ct_m: &[u8; CT_LEN]) -> [u8; 32] {
    mlkem768::decapsulate(dk, &MlKem768Ciphertext::from(*ct_m))
}

/// The X25519 shared secret, or `None` when it is all-zero (a low-order point).
pub fn x25519_ss(sk: [u8; 32], pk: [u8; X_LEN]) -> Option<[u8; 32]> {
    let ss = x25519(sk, pk);
    (ss != [0u8; 32]).then_some(ss)
}

/// X25519's public key of a secret.
pub fn x25519_public(sk: [u8; 32]) -> [u8; X_LEN] {
    x25519(sk, X25519_BASEPOINT_BYTES)
}

/// What the sender keeps and sends: the key, and `epk ‖ ct_m`.
#[derive(Clone)]
pub struct Encapsulated {
    pub epk: [u8; X_LEN],
    pub ct_m: [u8; CT_LEN],
    pub key: [u8; 32],
}

/// The sender's half: both encapsulations to `(kpk, ek)` from the caller's randomness `esk` and
/// `m`, and the combined key under `personal`.
pub fn encaps(personal: &[u8; 16], kpk: &[u8; X_LEN], ek: &[u8; EK_LEN], esk: [u8; 32], m: [u8; 32]) -> Result<Encapsulated, KemError> {
    let ss_x = x25519_ss(esk, *kpk).ok_or(KemError::LowOrderKey)?;
    if !ek_valid(ek) {
        return Err(KemError::BadKemKey);
    }
    let epk = x25519_public(esk);
    let (ct_m, ss_m) = mlkem_encaps(ek, m);
    let key = combine(personal, &ss_m, &ss_x, &epk, kpk, &ct_m, ek);
    Ok(Encapsulated { epk, ct_m, key })
}

/// The receiver's half: the key from `epk` and `ct_m` with its secrets, or `None` for a
/// low-order `epk`. A wrong `ct_m` gives a wrong key (the AEAD then fails), never an error here.
pub fn decaps(personal: &[u8; 16], x_sk: [u8; 32], kpk: &[u8; X_LEN], dk: &MlKem768PrivateKey, ek: &[u8; EK_LEN], epk: &[u8; X_LEN], ct_m: &[u8; CT_LEN]) -> Option<[u8; 32]> {
    let ss_x = x25519_ss(x_sk, *epk)?;
    let ss_m = mlkem_decaps(dk, ct_m);
    Some(combine(personal, &ss_m, &ss_x, epk, kpk, ct_m, ek))
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: &[u8; 16] = b"p00rTest_KDF_v1_";

    #[test]
    fn both_halves_agree_and_the_key_needs_both_secrets() {
        let kp = mlkem768::generate_key_pair([3u8; 64]);
        let ek: [u8; EK_LEN] = *kp.public_key().as_slice();
        let x_sk = [5u8; 32];
        let kpk = x25519_public(x_sk);
        let e = encaps(P, &kpk, &ek, [7u8; 32], [9u8; 32]).unwrap();
        assert_eq!(decaps(P, x_sk, &kpk, kp.private_key(), &ek, &e.epk, &e.ct_m), Some(e.key));
        // Another personalisation, another key: the pool's and the box's keys never coincide.
        assert_ne!(decaps(b"p00rOther_KDF_v1", x_sk, &kpk, kp.private_key(), &ek, &e.epk, &e.ct_m), Some(e.key));
        // Either shared secret replaced: another key.
        let ss_x = x25519_ss([7u8; 32], kpk).unwrap();
        let (_, ss_m) = mlkem_encaps(&ek, [9u8; 32]);
        assert_eq!(combine(P, &ss_m, &ss_x, &e.epk, &kpk, &e.ct_m, &ek), e.key);
        assert_ne!(combine(P, &[0x55; 32], &ss_x, &e.epk, &kpk, &e.ct_m, &ek), e.key);
        assert_ne!(combine(P, &ss_m, &[0x55; 32], &e.epk, &kpk, &e.ct_m, &ek), e.key);
        // A tampered ML-KEM ciphertext: implicit rejection, another key.
        let mut ct = e.ct_m;
        ct[100] ^= 1;
        assert_ne!(decaps(P, x_sk, &kpk, kp.private_key(), &ek, &e.epk, &ct), Some(e.key));
    }

    #[test]
    fn low_order_and_invalid_keys_are_refused() {
        let kp = mlkem768::generate_key_pair([3u8; 64]);
        let ek: [u8; EK_LEN] = *kp.public_key().as_slice();
        assert_eq!(encaps(P, &[0u8; 32], &ek, [7u8; 32], [9u8; 32]).err(), Some(KemError::LowOrderKey));
        let mut bad = ek;
        bad[0] = 0xff;
        bad[1] |= 0x0f;
        assert_eq!(encaps(P, &x25519_public([5u8; 32]), &bad, [7u8; 32], [9u8; 32]).err(), Some(KemError::BadKemKey));
        assert!(decaps(P, [5u8; 32], &x25519_public([5u8; 32]), kp.private_key(), &ek, &[0u8; 32], &[0u8; CT_LEN]).is_none());
    }
}
