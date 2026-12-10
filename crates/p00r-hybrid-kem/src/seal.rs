// SPDX-License-Identifier: MIT OR Apache-2.0
//! The sealed box (PQ4): a message sealed to a receiver's published hybrid key, so what it
//! carries (a claim kit's dispute opening, an LP's dispute response) stays secret if **either**
//! X25519 or ML-KEM-768 holds, whatever the transport's own key exchange (TLS, an onion
//! stream) was. Only the message's confidentiality is post-quantum; who may send it is still
//! decided by the ECDSA signature inside it.
//!
//! ```text
//! receiver's secret: a 32-byte random seed
//!   x_sk     = BLAKE2b-256("p00rSeal_X25519k", seed);  kpk = X25519(x_sk, 9)
//!   d ‖ z    = BLAKE2b-512("p00rSeal_MLKEMkg", seed);  (ek, dk) = ML-KEM-768.KeyGen_internal(d, z)
//! public key = 0x01 ‖ kpk ‖ ek                                     1 + 32 + 1,184 = 1,217 B
//! key id     = BLAKE2b-256("p00rSeal_KeyId__", public key)[..8]
//!
//! box        = 0x01 ‖ key id ‖ epk ‖ ct_m ‖ ChaCha20-Poly1305(key, nonce 0, aad, padded) ‖ tag
//!              1 + 8 + 32 + 1,088 + n × 1,024 + 16 B
//! key        = BLAKE2b-256("p00rSeal_KDF_v1_", ss_m ‖ ss_x ‖ epk ‖ kpk ‖ ct_m ‖ ek)   (crate root)
//! aad        = 0x01 ‖ key id ‖ context               (context: what the box is for, e.g.
//!                                                     "p00rtal-seal-v1/intent/31337/0x…")
//! padded     = len (u32 BE) ‖ message ‖ zeros, to a multiple of 1,024 bytes
//! ```
//!
//! The sender draws 64 fresh random bytes (`esk ‖ m`) per box, so the key is fresh and the fixed
//! nonce never repeats under a key. The padding hides a message's length to the next 1,024
//! bytes: every dispute response and every claim kit of a lane seal to the same size.

use crate::{blake2b, decaps, encaps, mlkem768, x25519_public, KemError, CT_LEN, EK_LEN, X_LEN};
use alloc::vec::Vec;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use libcrux_ml_kem::mlkem768::MlKem768KeyPair;

/// The format's version: the first byte of a public key and of a box.
pub const VERSION: u8 = 0x01;
pub const KEY_ID_LEN: usize = 8;
/// A receiver's public key: version, X25519 key, ML-KEM-768 key.
pub const PUBLIC_LEN: usize = 1 + X_LEN + EK_LEN;
/// Version, key id, epk, ML-KEM ciphertext.
pub const HEADER_LEN: usize = 1 + KEY_ID_LEN + X_LEN + CT_LEN;
pub const TAG_LEN: usize = 16;
/// Messages are padded (with a 4-byte length) to a multiple of this.
pub const BUCKET: usize = 1024;
/// The largest message: 1 MiB (the transports cap far below it).
pub const MAX_MESSAGE: usize = 1 << 20;

const P_KDF: &[u8; 16] = b"p00rSeal_KDF_v1_";
const P_X: &[u8; 16] = b"p00rSeal_X25519k";
const P_M: &[u8; 16] = b"p00rSeal_MLKEMkg";
const P_ID: &[u8; 16] = b"p00rSeal_KeyId__";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealError {
    /// Not a public key or a box of this format (length, version, padding).
    Malformed,
    /// The box is for another key (its key id is not ours): the sender has an old or wrong key.
    OtherKey,
    /// The AEAD does not open: another key, another context, or tampered bytes.
    Opening,
    /// The receiver's public key is invalid (a low-order X25519 key, or an ML-KEM key that fails
    /// FIPS 203's check).
    BadKey,
    TooLarge,
}

impl SealError {
    /// A short `[a-z_]` code for replies.
    pub fn code(self) -> &'static str {
        match self {
            SealError::Malformed => "bad_seal",
            SealError::OtherKey => "other_seal_key",
            SealError::Opening => "seal_does_not_open",
            SealError::BadKey => "bad_seal_key",
            SealError::TooLarge => "too_large",
        }
    }
}

/// The length of a sealed `n`-byte message.
pub const fn sealed_len(n: usize) -> usize {
    HEADER_LEN + (n + 4).div_ceil(BUCKET) * BUCKET + TAG_LEN
}

/// A receiver's published key.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PublicKey {
    pub kpk: [u8; X_LEN],
    pub ek: [u8; EK_LEN],
}

impl PublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(PUBLIC_LEN);
        b.push(VERSION);
        b.extend_from_slice(&self.kpk);
        b.extend_from_slice(&self.ek);
        b
    }

    /// Parses and checks a published key: its length and version, a non-low-order X25519 key
    /// (checked when sealing) and FIPS 203's encapsulation-key check.
    pub fn from_bytes(b: &[u8]) -> Result<Self, SealError> {
        if b.len() != PUBLIC_LEN || b[0] != VERSION {
            return Err(SealError::Malformed);
        }
        let pk = Self { kpk: b[1..1 + X_LEN].try_into().unwrap(), ek: b[1 + X_LEN..].try_into().unwrap() };
        if !crate::ek_valid(&pk.ek) {
            return Err(SealError::BadKey);
        }
        Ok(pk)
    }

    pub fn key_id(&self) -> [u8; KEY_ID_LEN] {
        let mut id = [0u8; KEY_ID_LEN];
        id.copy_from_slice(&blake2b(P_ID, 32, &[&self.to_bytes()]).as_bytes()[..KEY_ID_LEN]);
        id
    }
}

/// A receiver's secret: the 32-byte seed and the keys it gives.
pub struct SecretKey {
    x_sk: [u8; 32],
    kem: MlKem768KeyPair,
    public: PublicKey,
}

impl SecretKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut x_sk = [0u8; 32];
        x_sk.copy_from_slice(blake2b(P_X, 32, &[seed]).as_bytes());
        let mut dz = [0u8; 64];
        dz.copy_from_slice(blake2b(P_M, 64, &[seed]).as_bytes());
        let kem = mlkem768::generate_key_pair(dz);
        dz.fill(0);
        let public = PublicKey { kpk: x25519_public(x_sk), ek: *kem.public_key().as_slice() };
        Self { x_sk, kem, public }
    }

    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// Opens a box sealed to this key for `context`.
    pub fn open(&self, context: &[u8], sealed: &[u8]) -> Result<Vec<u8>, SealError> {
        let n = sealed.len();
        if n < HEADER_LEN + BUCKET + TAG_LEN || (n - HEADER_LEN - TAG_LEN) % BUCKET != 0 || sealed[0] != VERSION {
            return Err(SealError::Malformed);
        }
        if n > sealed_len(MAX_MESSAGE) {
            return Err(SealError::TooLarge);
        }
        let id = &sealed[1..1 + KEY_ID_LEN];
        if id != self.public.key_id() {
            return Err(SealError::OtherKey);
        }
        let at = 1 + KEY_ID_LEN;
        let epk: [u8; X_LEN] = sealed[at..at + X_LEN].try_into().unwrap();
        let ct_m: [u8; CT_LEN] = sealed[at + X_LEN..HEADER_LEN].try_into().unwrap();
        let key = decaps(P_KDF, self.x_sk, &self.public.kpk, self.kem.private_key(), &self.public.ek, &epk, &ct_m).ok_or(SealError::Opening)?;
        let mut pt = sealed[HEADER_LEN..n - TAG_LEN].to_vec();
        let tag = Tag::try_from(&sealed[n - TAG_LEN..]).map_err(|_| SealError::Malformed)?;
        cipher(&key)
            .decrypt_inout_detached(&Nonce::default(), &aad(&sealed[1..1 + KEY_ID_LEN], context), pt.as_mut_slice().into(), &tag)
            .map_err(|_| SealError::Opening)?;
        let len = u32::from_be_bytes(pt[..4].try_into().unwrap()) as usize;
        // Only the sender's padding is accepted: the length fits and the rest is zeros.
        if len > pt.len() - 4 || pt[4 + len..].iter().any(|&b| b != 0) || sealed_len(len) != n {
            return Err(SealError::Malformed);
        }
        pt.truncate(4 + len);
        pt.drain(..4);
        Ok(pt)
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.x_sk.fill(0);
    }
}

fn cipher(key: &[u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new_from_slice(key).expect("32-byte key")
}

fn aad(key_id: &[u8], context: &[u8]) -> Vec<u8> {
    let mut a = Vec::with_capacity(1 + KEY_ID_LEN + context.len());
    a.push(VERSION);
    a.extend_from_slice(key_id);
    a.extend_from_slice(context);
    a
}

/// Seals `message` to `to` for `context`, with 64 fresh random bytes from the caller
/// (`esk ‖ m`; never reused).
pub fn seal(to: &PublicKey, context: &[u8], message: &[u8], random: &[u8; 64]) -> Result<Vec<u8>, SealError> {
    if message.len() > MAX_MESSAGE {
        return Err(SealError::TooLarge);
    }
    let esk: [u8; 32] = random[..32].try_into().unwrap();
    let m: [u8; 32] = random[32..].try_into().unwrap();
    let e = encaps(P_KDF, &to.kpk, &to.ek, esk, m).map_err(|e| match e {
        KemError::LowOrderKey | KemError::BadKemKey => SealError::BadKey,
    })?;
    let id = to.key_id();
    let total = sealed_len(message.len());
    let mut body = Vec::with_capacity(total - HEADER_LEN - TAG_LEN);
    body.extend_from_slice(&(message.len() as u32).to_be_bytes());
    body.extend_from_slice(message);
    body.resize(total - HEADER_LEN - TAG_LEN, 0);
    let tag = cipher(&e.key)
        .encrypt_inout_detached(&Nonce::default(), &aad(&id, context), body.as_mut_slice().into())
        .expect("ChaCha20-Poly1305 encrypts any length below 256 GiB");
    let mut out = Vec::with_capacity(total);
    out.push(VERSION);
    out.extend_from_slice(&id);
    out.extend_from_slice(&e.epk);
    out.extend_from_slice(&e.ct_m);
    out.extend_from_slice(&body);
    out.extend_from_slice(&tag);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn rnd(i: u8) -> [u8; 64] {
        let mut r = [0u8; 64];
        for (j, b) in r.iter_mut().enumerate() {
            *b = i.wrapping_mul(31).wrapping_add(j as u8);
        }
        r
    }

    const CTX: &[u8] = b"p00rtal-seal-v1/test/31337/0x00";

    #[test]
    fn round_trip_and_fixed_sizes() {
        let sk = SecretKey::from_seed(&[1u8; 32]);
        let pk = PublicKey::from_bytes(&sk.public().to_bytes()).unwrap();
        assert_eq!(sk.public().to_bytes().len(), 1217);
        for n in [0usize, 1, 300, 1020, 1021, 2044, 2045, 15_000] {
            let msg = vec![0x5au8; n];
            let b = seal(&pk, CTX, &msg, &rnd(n as u8)).unwrap();
            assert_eq!(b.len(), sealed_len(n));
            assert_eq!(sk.open(CTX, &b).unwrap(), msg);
        }
        // Every message up to 1,020 bytes seals to 2,169 bytes; up to 2,044 to 3,193.
        assert_eq!((sealed_len(0), sealed_len(1020), sealed_len(1021), sealed_len(2044)), (2169, 2169, 3193, 3193));
        assert_eq!(HEADER_LEN + TAG_LEN, 1145);
        // Fresh randomness, fresh box: two seals of one message differ everywhere after the key id.
        let a = seal(&pk, CTX, b"same", &rnd(1)).unwrap();
        let b = seal(&pk, CTX, b"same", &rnd(2)).unwrap();
        assert_eq!(a[..9], b[..9]);
        assert_ne!(a[9..41], b[9..41]);
    }

    #[test]
    fn wrong_key_or_context_fails() {
        let sk = SecretKey::from_seed(&[1u8; 32]);
        let other = SecretKey::from_seed(&[2u8; 32]);
        let b = seal(sk.public(), CTX, b"opening", &rnd(3)).unwrap();
        assert_eq!(other.open(CTX, &b), Err(SealError::OtherKey));
        // Even with our key id written in, another key does not open it.
        let mut forged = seal(other.public(), CTX, b"opening", &rnd(3)).unwrap();
        forged[1..9].copy_from_slice(&sk.public().key_id());
        assert_eq!(sk.open(CTX, &forged), Err(SealError::Opening));
        assert_eq!(sk.open(b"p00rtal-seal-v1/test/31337/0x01", &b), Err(SealError::Opening));
    }

    #[test]
    fn every_bit_flip_fails() {
        let sk = SecretKey::from_seed(&[1u8; 32]);
        let b = seal(sk.public(), CTX, b"{\"opening\":\"11\"}", &rnd(4)).unwrap();
        for i in 0..b.len() {
            for bit in [0u8, 3, 7] {
                let mut t = b.clone();
                t[i] ^= 1 << bit;
                assert!(sk.open(CTX, &t).is_err(), "byte {i} bit {bit}");
            }
        }
        for len in [0, 1, HEADER_LEN, b.len() - 1, b.len() + 1, b.len() + BUCKET] {
            let mut t = b.clone();
            t.resize(len, 0);
            assert!(sk.open(CTX, &t).is_err(), "length {len}");
        }
    }

    #[test]
    fn bad_public_keys_are_refused() {
        let sk = SecretKey::from_seed(&[1u8; 32]);
        let good = sk.public().to_bytes();
        let mut b = good.clone();
        b[0] = 2;
        assert_eq!(PublicKey::from_bytes(&b), Err(SealError::Malformed));
        assert_eq!(PublicKey::from_bytes(&good[..1216]), Err(SealError::Malformed));
        let mut b = good.clone();
        b[33] = 0xff;
        b[34] |= 0x0f;
        assert_eq!(PublicKey::from_bytes(&b), Err(SealError::BadKey));
        let mut low = sk.public().clone();
        low.kpk = [0u8; 32];
        assert_eq!(seal(&low, CTX, b"x", &rnd(5)), Err(SealError::BadKey));
    }
}
