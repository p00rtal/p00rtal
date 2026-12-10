//! Sealing to the intake seal key: v1, ECIES on secp256k1 (classical; the memo channel), and v2,
//! PQ4's hybrid sealed box (X25519 + ML-KEM-768; the onion and CLI channels, PQ11), both opened
//! with the one seal secret.
//!
//! v1:
//! `seal(PK, m) = E ‖ ChaCha20-Poly1305_k(nonce = 0, aad = "p00r-signup/v1 seal", m)`, where `E = e·G`
//! (33-byte compressed, `e` fresh per message), and
//! `k = SHA-256("p00r-signup/v1 seal" ‖ E ‖ PK ‖ x(e·PK))`.
//! The key is fresh per message, so the fixed nonce is never reused. Only the holder of the seal
//! secret (the admin review tool, never the online intake) can open it.
//!
//! Every crate used here is already in the faucet's lockfile (k256, sha2, chacha20poly1305).

use anyhow::{Result, anyhow};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};

/// Bytes a sealed box adds to its plaintext: the ephemeral key and the tag.
pub const OVERHEAD: usize = 33 + 16;
const DOMAIN: &[u8] = b"p00r-signup/v1 seal";

fn kdf(e: &[u8; 33], pk: &[u8; 33], shared_x: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(e);
    h.update(pk);
    h.update(shared_x);
    h.finalize().into()
}

fn compressed(p: &PublicKey) -> [u8; 33] {
    p.to_encoded_point(true).as_bytes().try_into().expect("33-byte compressed point")
}

fn shared_x(sk: &SecretKey, pk: &PublicKey) -> [u8; 32] {
    let p = (pk.to_projective() * *sk.to_nonzero_scalar()).to_affine();
    p.to_encoded_point(true).as_bytes()[1..33].try_into().unwrap()
}

fn random_secret() -> SecretKey {
    loop {
        let mut b = [0u8; 32];
        getrandom::getrandom(&mut b).expect("os rng");
        let k = SecretKey::from_slice(&b);
        b.fill(0);
        if let Ok(k) = k {
            return k;
        }
    }
}

fn cipher(k: &[u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new_from_slice(k).expect("32-byte key")
}

pub fn parse_pk(b: &[u8; 33]) -> Result<PublicKey> {
    PublicKey::from_sec1_bytes(b).map_err(|_| anyhow!("not a compressed secp256k1 public key"))
}

pub fn seal(pk: &[u8; 33], msg: &[u8]) -> Result<Vec<u8>> {
    let p = parse_pk(pk)?;
    let e = random_secret();
    let ec = compressed(&e.public_key());
    let k = kdf(&ec, pk, &shared_x(&e, &p));
    let ct = cipher(&k).encrypt(&Default::default(), Payload { msg, aad: DOMAIN }).map_err(|_| anyhow!("seal failed"))?;
    let mut out = ec.to_vec();
    out.extend_from_slice(&ct);
    Ok(out)
}

/// `None` if the box is not for `sk` or was tampered with.
pub fn open(sk: &[u8; 32], sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < OVERHEAD {
        return None;
    }
    let sk = SecretKey::from_slice(sk).ok()?;
    let pk = compressed(&sk.public_key());
    let ec: [u8; 33] = sealed[..33].try_into().ok()?;
    let e = PublicKey::from_sec1_bytes(&ec).ok()?;
    let k = kdf(&ec, &pk, &shared_x(&sk, &e));
    cipher(&k).decrypt(&Default::default(), Payload { msg: &sealed[33..], aad: DOMAIN }).ok()
}

/// The compressed public key of a seal secret.
pub fn public_of(sk: &[u8; 32]) -> Result<[u8; 33]> {
    Ok(compressed(&SecretKey::from_slice(sk).map_err(|_| anyhow!("not a secp256k1 secret"))?.public_key()))
}

/// A fresh (secret, public) pair.
pub fn generate() -> ([u8; 32], [u8; 33]) {
    let s = random_secret();
    let pk = compressed(&s.public_key());
    (s.to_bytes().into(), pk)
}

// ------------------------------------------------------------------------------------------
// v2 (PQ11): PQ4's hybrid sealed box (`p00r_hybrid_kem::seal`, X25519 + ML-KEM-768), for the
// onion and CLI channels. No new construction here: the box, its padding and its key are PQ4's;
// this only picks the sign-up's context and derives the hybrid seed from the same seal secret,
// so the admin keeps one `seal.key`. The memo channel stays v1 (classical): a hybrid box is
// 2,169 bytes and a memo has 511 bytes of room.
// ------------------------------------------------------------------------------------------

pub use p00r_hybrid_kem::seal::{PUBLIC_LEN as HYBRID_PUBLIC_LEN, PublicKey as HybridPublicKey};

/// What a v2 box is for (the sealed box's `context`, in its AEAD's associated data).
pub const HYBRID_CONTEXT: &[u8] = b"p00r-signup/v2 seal";
/// BLAKE2b personalisation of the hybrid seed derived from the seal secret.
const HYBRID_SEED: &[u8; 16] = b"p00rSignupHybrid";
/// Every v2 box is this long: the sealed plaintext (at most 156 bytes) fits one 1,024-byte bucket.
pub const HYBRID_BOX_LEN: usize = p00r_hybrid_kem::seal::sealed_len(0);

/// The hybrid key pair of a seal secret: seed `BLAKE2b-256("p00rSignupHybrid", seal secret)`.
pub fn hybrid_secret(sk: &[u8; 32]) -> p00r_hybrid_kem::seal::SecretKey {
    let mut seed = [0u8; 32];
    seed.copy_from_slice(p00r_hybrid_kem::blake2b(HYBRID_SEED, 32, &[sk]).as_bytes());
    let k = p00r_hybrid_kem::seal::SecretKey::from_seed(&seed);
    seed.fill(0);
    k
}

/// The published hybrid key (1,217 bytes) of a seal secret.
pub fn hybrid_public_of(sk: &[u8; 32]) -> Vec<u8> {
    hybrid_secret(sk).public().to_bytes()
}

pub fn parse_hybrid_pk(b: &[u8]) -> Result<HybridPublicKey> {
    HybridPublicKey::from_bytes(b).map_err(|e| anyhow!("not a hybrid seal key ({})", e.code()))
}

/// Seals to the hybrid key with 64 fresh random bytes.
pub fn seal_hybrid(pk: &HybridPublicKey, msg: &[u8]) -> Result<Vec<u8>> {
    let mut r = [0u8; 64];
    getrandom::getrandom(&mut r).expect("os rng");
    let out = p00r_hybrid_kem::seal::seal(pk, HYBRID_CONTEXT, msg, &r).map_err(|e| anyhow!("seal failed ({})", e.code()));
    r.fill(0);
    out
}

/// A v2 box's plaintext; `None` if it is not for this seal secret or was tampered with.
pub fn open_hybrid(sk: &[u8; 32], sealed: &[u8]) -> Option<Vec<u8>> {
    hybrid_secret(sk).open(HYBRID_CONTEXT, sealed).ok()
}

/// Which box an application carries. The lengths can't overlap: v1 is 93..=205 bytes, v2 2,169.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoxKind {
    /// v1: ECIES on secp256k1 (the memo channel, and any v1 application).
    Classical,
    /// v2: X25519 + ML-KEM-768 (PQ4's sealed box; the onion and CLI channels).
    Hybrid,
}

impl BoxKind {
    pub fn of(sealed: &[u8]) -> Self {
        if sealed.len() == HYBRID_BOX_LEN { BoxKind::Hybrid } else { BoxKind::Classical }
    }

    /// For the admin's review.
    pub fn label(self) -> &'static str {
        match self {
            BoxKind::Classical => "classical (v1, ECIES on secp256k1)",
            BoxKind::Hybrid => "hybrid (v2, X25519 + ML-KEM-768)",
        }
    }
}

/// Opens either box with the one seal secret.
pub fn open_any(sk: &[u8; 32], sealed: &[u8]) -> Option<Vec<u8>> {
    match BoxKind::of(sealed) {
        BoxKind::Classical => open(sk, sealed),
        BoxKind::Hybrid => open_hybrid(sk, sealed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open() {
        let (sk, pk) = generate();
        let b = seal(&pk, b"session 05ab").unwrap();
        assert_eq!(b.len(), OVERHEAD + 12);
        assert_eq!(open(&sk, &b).unwrap(), b"session 05ab");
        let (sk2, _) = generate();
        assert!(open(&sk2, &b).is_none(), "other key");
        let mut t = b.clone();
        t[40] ^= 1;
        assert!(open(&sk, &t).is_none(), "tampered");
        assert_ne!(seal(&pk, b"x").unwrap(), seal(&pk, b"x").unwrap(), "fresh ephemeral key");
        assert_eq!(public_of(&sk).unwrap(), pk);
    }

    /// PQ11: the v2 box is PQ4's hybrid box, opened by the same seal secret; one fixed size.
    #[test]
    fn hybrid_seal_open() {
        let (sk, _) = generate();
        let pk = parse_hybrid_pk(&hybrid_public_of(&sk)).unwrap();
        assert_eq!(hybrid_public_of(&sk).len(), HYBRID_PUBLIC_LEN);
        assert_eq!(HYBRID_BOX_LEN, 2169);
        let b = seal_hybrid(&pk, b"session 05ab").unwrap();
        assert_eq!(b.len(), HYBRID_BOX_LEN);
        assert_eq!(BoxKind::of(&b), BoxKind::Hybrid);
        assert_eq!(open_hybrid(&sk, &b).unwrap(), b"session 05ab");
        assert_eq!(open_any(&sk, &b).unwrap(), b"session 05ab");
        assert_eq!(seal_hybrid(&pk, &[0x55; 156]).unwrap().len(), HYBRID_BOX_LEN, "the largest plaintext, same size");
        let (sk2, _) = generate();
        assert!(open_any(&sk2, &b).is_none(), "other key");
        let mut t = b.clone();
        t[2000] ^= 1;
        assert!(open_any(&sk, &t).is_none(), "tampered");
        // The same plaintext under PQ4's box for another use (another context) does not open.
        let mut r = [7u8; 64];
        r[0] = 1;
        let other = p00r_hybrid_kem::seal::seal(&pk, b"p00rtal-seal-v1/intent/31337/0x00", b"session 05ab", &r).unwrap();
        assert!(open_hybrid(&sk, &other).is_none(), "another context");
        // v1 boxes still open, and are labelled classical.
        let (sk1, pk1) = generate();
        let v1 = seal(&pk1, b"x").unwrap();
        assert_eq!(BoxKind::of(&v1), BoxKind::Classical);
        assert_eq!(open_any(&sk1, &v1).unwrap(), b"x");
        assert!(parse_hybrid_pk(&[1u8; 33]).is_err());
    }
}
