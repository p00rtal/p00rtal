// SPDX-License-Identifier: MIT OR Apache-2.0
//! Pool keys from the wallet's one 24-word BIP39 seed (RESEARCH-wallet-indexer-comparison §2.6).
//!
//! ```text
//! seed (64 B, BIP39)
//!   --ZIP 32 registered--> 64-byte cryptovalue at m_CONTEXT / ZIP' / account' (tag SK_TAG)
//!   sk  = cryptovalue (little-endian) mod r          spending key (BN254 scalar)
//!   pk  = H(sk, 0, PK),  nk = H(sk, 0, NK)           full viewing key (pk, nk): finds spends
//!   ivk = BLAKE2b-256("p00rPool_IVK_v5_", pk ‖ nk)   incoming viewing key (pk, ivk): finds notes
//!   x_sk = BLAKE2b-256("p00rPool_X25519k", ivk)     X25519 secret (clamped on use)
//!   kpk = X25519(x_sk, 9)                            X25519 public key
//!   (ek, dk) = ML-KEM-768.KeyGen_internal(d, z)      ML-KEM keys (FIPS 203, Algorithm 16)
//!     with d ‖ z = BLAKE2b-512("p00rPool_MLKEMkg", ivk)
//!   address = (pk, kpk, ek)                          note encryption v2 (PQ1), version 5
//! ```
//!
//! `H` is the pool's Poseidon2 (`p00r_pool_circuit::hash::h`), so `(pk, nk)` are the keys the
//! circuit already uses. The incoming viewing key cannot give `nk` (BLAKE2b is one-way), so it
//! sees notes but not their spends. The address is reusable: every output to it carries a fresh
//! ephemeral key, and the ciphertext reveals neither `kpk` (§5 of the BENCH doc) nor `ek`.
//!
//! Both note-encryption secrets come from `ivk` by two independent hashes, so the 24 words still
//! restore everything and the secret a device keeps for scanning stays 32 bytes; a [`ScanKey`]
//! holds it expanded (2,400 B) while a scan runs. The address is 1,249 bytes
//! ([`ADDRESS_VERSION`] 5, see [`PoolAddress::to_bytes`]), 2,014 characters of text.
//!
//! **Version 5 (finding P0-1 of `SECURITY-pq-matrix-v0.1.md`).** Version 2 used `ivk` itself as
//! the X25519 secret and seeded ML-KEM from it too, so a discrete log of a known address's `kpk`
//! gave the ML-KEM key as well. Now the X25519 secret is its own hash of `ivk`, as the sealed
//! box's (`p00r_hybrid_kem::seal`), and `ivk` has a new tag so nothing is shared with a version-2
//! address of the same words. This crate is the Groth16 pool's (not deployed since PQ13); the fix
//! keeps it from serving as a template for the flaw. Version 2 is refused as old.

use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField, Zero};
use bech32::primitives::checksum::Checksum;
use bech32::{primitives::decode::CheckedHrpstring, Hrp};
use libcrux_ml_kem::mlkem768::{self, MlKem768KeyPair, MlKem768PrivateKey, MlKem768PublicKey};
use p00r_pool_circuit::note::Keys;
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};
use zip32::registered::{cryptovalue_from_subpath, PathElement};
use zip32::ChildIndex;

/// The registered key tree's context string (ZIP 32: globally unique, non-empty).
pub const CONTEXT: &[u8] = b"p00rtal private pool v1";
/// **Draft placeholder, not an assigned ZIP number.** ZIP 32 registered derivation names the ZIP
/// that documents the key tree. We write a short draft ZIP and ask for a number before the public
/// testnet; changing this constant changes every pool key, so it may change only before any value
/// is at stake.
pub const DRAFT_ZIP_NUMBER: u16 = 0xFFFF;
/// The tag of the spending key's cryptovalue at the account node.
pub const SK_TAG: &[u8] = b"pool spending key";
const P_IVK: &[u8; 16] = b"p00rPool_IVK_v5_";
const P_X25519: &[u8; 16] = b"p00rPool_X25519k";
const P_MLKEM_KEYGEN: &[u8; 16] = b"p00rPool_MLKEMkg";
/// The address's bech32m prefix (local testing; one prefix for every chain's pool).
pub const ADDRESS_HRP: &str = "p00rpool";
/// The address encoding's version byte, the first byte of [`PoolAddress::to_bytes`]: 5 since
/// P0-1's fix (3 and 4 are the hash-based pool's, `p00r-pool-wasm`). A v1 address had no version
/// byte (64 bytes, `pk ‖ kpk`) and a v2 address had `kpk = X25519(ivk, 9)`; both are refused
/// as [`KeyError::OldAddress`].
pub const ADDRESS_VERSION: u8 = 5;
/// The version before P0-1's fix, refused as old.
const ADDRESS_VERSION_V2: u8 = 2;
/// An ML-KEM-768 encapsulation (public) key: 1,184 bytes (FIPS 203, §8).
pub const MLKEM_EK_LEN: usize = 1184;
/// An address: version ‖ pk ‖ kpk ‖ ek, 1 + 32 + 32 + 1,184 = 1,249 bytes.
pub const ADDRESS_LEN: usize = 1 + 32 + 32 + MLKEM_EK_LEN;
/// A v1 address (pk ‖ kpk), recognised only to say that it is old.
const ADDRESS_V1_LEN: usize = 64;

/// Bech32m without its 1,023-character limit, as Zcash's unified addresses do (ZIP 316): the same
/// generator and target residue, so the same checksum. Past 89 characters Bech32m no longer
/// guarantees to catch any 4 errors, but a random error still passes with probability about
/// 2^-30. A 2,014-character address is shared as a QR code or a link, not read out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bech32mLong {}

impl Checksum for Bech32mLong {
    type MidstateRepr = u32;
    const CODE_LENGTH: usize = 4096;
    const CHECKSUM_LENGTH: usize = 6;
    const GENERATOR_SH: [u32; 5] = <bech32::Bech32m as Checksum>::GENERATOR_SH;
    const TARGET_RESIDUE: u32 = <bech32::Bech32m as Checksum>::TARGET_RESIDUE;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    BadPhrase,
    BadSeed,
    BadAccount,
    ZeroKey,
    BadAddress,
    /// A v1 address (no ML-KEM key) or a v2 address (P0-1): the recipient shares its current
    /// address again.
    OldAddress,
}

/// A field element as 32 big-endian bytes (the encoding the pool's ABI and `fr_hex` use).
pub fn fr_bytes(x: &Fr) -> [u8; 32] {
    let b = x.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    out[32 - b.len()..].copy_from_slice(&b);
    out
}

/// The field element of 32 big-endian bytes, only if they are canonical (< r).
pub fn fr_from_bytes(b: &[u8; 32]) -> Option<Fr> {
    let x = Fr::from_be_bytes_mod_order(b);
    (fr_bytes(&x) == *b).then_some(x)
}

/// Personalised BLAKE2b over the concatenation of the parts (the shared hybrid-KEM crate's).
pub use p00r_hybrid_kem::blake2b;

/// The 64-byte BIP39 seed of a phrase (English words, NFKD-normalised) and an optional passphrase.
pub fn seed_from_phrase(phrase: &str, passphrase: &str) -> Result<[u8; 64], KeyError> {
    let m = <bip0039::Mnemonic>::from_phrase(phrase).map_err(|_| KeyError::BadPhrase)?;
    Ok(m.to_seed(passphrase))
}

/// The 24 words of 32 bytes of entropy.
pub fn phrase_from_entropy(entropy: &[u8; 32]) -> String {
    <bip0039::Mnemonic>::from_entropy(entropy.to_vec())
        .expect("32 bytes is a 24-word phrase")
        .into_phrase()
}

/// The pool spending key. It is the only secret a spend needs.
#[derive(Clone, Copy)]
pub struct SpendingKey {
    sk: Fr,
}

impl core::fmt::Debug for SpendingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SpendingKey(..)")
    }
}

impl SpendingKey {
    /// The key at `m_CONTEXT / DRAFT_ZIP_NUMBER' / account'` of a BIP39 seed.
    pub fn from_seed(seed: &[u8], account: u32) -> Result<Self, KeyError> {
        if account >= 1 << 31 {
            return Err(KeyError::BadAccount);
        }
        let idx = ChildIndex::hardened(account);
        let cv = cryptovalue_from_subpath(
            CONTEXT,
            seed,
            DRAFT_ZIP_NUMBER,
            &[PathElement::new(idx, SK_TAG)],
        )
        .map_err(|_| KeyError::BadSeed)?;
        // 512 bits reduced mod r (254 bits): the bias is below 2^-250.
        let sk = Fr::from_le_bytes_mod_order(&cv);
        if sk.is_zero() {
            return Err(KeyError::ZeroKey);
        }
        Ok(SpendingKey { sk })
    }

    pub fn from_phrase(phrase: &str, passphrase: &str, account: u32) -> Result<Self, KeyError> {
        Self::from_seed(&seed_from_phrase(phrase, passphrase)?, account)
    }

    /// The circuit's key triple (sk, pk, nk).
    pub fn keys(&self) -> Keys {
        Keys::from_sk(self.sk)
    }

    pub fn fvk(&self) -> FullViewingKey {
        let k = self.keys();
        FullViewingKey { pk: k.pk, nk: k.nk }
    }

    pub fn ivk(&self) -> IncomingViewingKey {
        self.fvk().ivk()
    }

    pub fn address(&self) -> PoolAddress {
        self.ivk().address()
    }
}

/// `(pk, nk)`: finds a wallet's notes and their spends; cannot spend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FullViewingKey {
    pub pk: Fr,
    pub nk: Fr,
}

impl FullViewingKey {
    pub fn ivk(&self) -> IncomingViewingKey {
        let h = blake2b(P_IVK, 32, &[&fr_bytes(&self.pk), &fr_bytes(&self.nk)]);
        let mut ivk = [0u8; 32];
        ivk.copy_from_slice(h.as_bytes());
        IncomingViewingKey { pk: self.pk, ivk }
    }

    /// pk ‖ nk, 64 bytes (an export format for local testing).
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&fr_bytes(&self.pk));
        out[32..].copy_from_slice(&fr_bytes(&self.nk));
        out
    }

    /// The nullifier of a note with commitment `cm`: `H(nk, cm, NF)`.
    pub fn nullifier(&self, cm: Fr) -> Fr {
        p00r_pool_circuit::hash::h(self.nk, cm, p00r_pool_circuit::hash::TAG_NF)
    }
}

/// `(pk, ivk)`: decrypts and checks a wallet's notes; sees no spends.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct IncomingViewingKey {
    pub pk: Fr,
    /// The incoming viewing key: the X25519 secret and the ML-KEM seed are two hashes of it.
    pub ivk: [u8; 32],
}

impl core::fmt::Debug for IncomingViewingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("IncomingViewingKey(..)")
    }
}

impl IncomingViewingKey {
    /// The X25519 secret, `BLAKE2b-256("p00rPool_X25519k", ivk)` (clamped by `x25519` on use).
    pub fn x25519_secret(&self) -> [u8; 32] {
        let mut x = [0u8; 32];
        x.copy_from_slice(blake2b(P_X25519, 32, &[&self.ivk]).as_bytes());
        x
    }

    /// `d ‖ z`, the 64 bytes ML-KEM-768's key generation takes (FIPS 203, Algorithm 16).
    pub fn mlkem_seed(&self) -> [u8; 64] {
        let mut dz = [0u8; 64];
        dz.copy_from_slice(blake2b(P_MLKEM_KEYGEN, 64, &[&self.ivk]).as_bytes());
        dz
    }

    /// The ML-KEM-768 key pair of this viewing key (deterministic).
    pub fn mlkem_key_pair(&self) -> MlKem768KeyPair {
        mlkem768::generate_key_pair(self.mlkem_seed())
    }

    /// The key a scan holds: this viewing key with its ML-KEM key pair expanded once.
    pub fn scan_key(&self) -> ScanKey {
        let x_sk = self.x25519_secret();
        ScanKey {
            ivk: *self,
            x_sk,
            kpk: x25519(x_sk, X25519_BASEPOINT_BYTES),
            kem: self.mlkem_key_pair(),
        }
    }

    pub fn address(&self) -> PoolAddress {
        self.scan_key().address()
    }
}

/// An incoming viewing key with its ML-KEM-768 key pair expanded: what trial decryption takes.
/// Built once per wallet or scan ([`IncomingViewingKey::scan_key`]), never written anywhere.
pub struct ScanKey {
    pub ivk: IncomingViewingKey,
    x_sk: [u8; 32],
    kpk: [u8; 32],
    kem: MlKem768KeyPair,
}

impl core::fmt::Debug for ScanKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ScanKey(..)")
    }
}

impl ScanKey {
    /// The X25519 secret, `BLAKE2b-256("p00rPool_X25519k", ivk)`.
    pub fn x_sk(&self) -> [u8; 32] {
        self.x_sk
    }

    /// The X25519 public key, `X25519(x_sk, 9)`.
    pub fn kpk(&self) -> &[u8; 32] {
        &self.kpk
    }

    /// The ML-KEM-768 decapsulation key (2,400 bytes).
    pub fn mlkem_dk(&self) -> &MlKem768PrivateKey {
        self.kem.private_key()
    }

    /// The ML-KEM-768 encapsulation key (1,184 bytes).
    pub fn mlkem_ek(&self) -> &[u8; MLKEM_EK_LEN] {
        self.kem.public_key().as_slice()
    }

    pub fn address(&self) -> PoolAddress {
        PoolAddress {
            pk: self.ivk.pk,
            kpk: self.kpk,
            ek: *self.mlkem_ek(),
        }
    }
}

/// A pool address: the owner key that notes commit to, and note encryption v2's two public keys
/// (X25519 and ML-KEM-768).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolAddress {
    pub pk: Fr,
    pub kpk: [u8; 32],
    pub ek: [u8; MLKEM_EK_LEN],
}

impl PoolAddress {
    /// `ADDRESS_VERSION (0x05) ‖ pk (32, big-endian) ‖ kpk (32) ‖ ek (1,184)`: 1,249 bytes.
    pub fn to_bytes(&self) -> [u8; ADDRESS_LEN] {
        let mut out = [0u8; ADDRESS_LEN];
        out[0] = ADDRESS_VERSION;
        out[1..33].copy_from_slice(&fr_bytes(&self.pk));
        out[33..65].copy_from_slice(&self.kpk);
        out[65..].copy_from_slice(&self.ek);
        out
    }

    /// Refuses a v1 or v2 address (as old), another version, a non-canonical pk and an ML-KEM key that fails
    /// FIPS 203's encapsulation-key check (§7.2: every coefficient below q).
    pub fn from_bytes(b: &[u8]) -> Result<Self, KeyError> {
        if b.len() == ADDRESS_V1_LEN || (b.len() == ADDRESS_LEN && b[0] == ADDRESS_VERSION_V2) {
            return Err(KeyError::OldAddress);
        }
        if b.len() != ADDRESS_LEN || b[0] != ADDRESS_VERSION {
            return Err(KeyError::BadAddress);
        }
        let pk = fr_from_bytes(b[1..33].try_into().unwrap()).ok_or(KeyError::BadAddress)?;
        let kpk: [u8; 32] = b[33..65].try_into().unwrap();
        let ek: [u8; MLKEM_EK_LEN] = b[65..].try_into().unwrap();
        if !mlkem768::validate_public_key(&MlKem768PublicKey::from(ek)) {
            return Err(KeyError::BadAddress);
        }
        Ok(PoolAddress { pk, kpk, ek })
    }

    /// `p00rpool1…`: bech32m without the length limit over the 1,249 bytes (2,014 characters).
    pub fn encode(&self) -> String {
        bech32::encode::<Bech32mLong>(Hrp::parse(ADDRESS_HRP).unwrap(), &self.to_bytes())
            .expect("a 1,249-byte address fits the long bech32m")
    }

    pub fn decode(s: &str) -> Result<Self, KeyError> {
        let c = CheckedHrpstring::new::<Bech32mLong>(s).map_err(|_| KeyError::BadAddress)?;
        if c.hrp().as_str() != ADDRESS_HRP {
            return Err(KeyError::BadAddress);
        }
        let bytes: Vec<u8> = c.byte_iter().collect();
        Self::from_bytes(&bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon \
        abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
        abandon abandon abandon art";

    #[test]
    fn keys_are_deterministic_and_separated() {
        let a = SpendingKey::from_phrase(WORDS, "", 0).unwrap();
        let b = SpendingKey::from_phrase(WORDS, "", 0).unwrap();
        assert_eq!(a.address(), b.address());
        // Another account, another passphrase: unrelated keys.
        let c = SpendingKey::from_phrase(WORDS, "", 1).unwrap();
        let d = SpendingKey::from_phrase(WORDS, "TREZOR", 0).unwrap();
        for k in [c, d] {
            assert_ne!(k.address().pk, a.address().pk);
            assert_ne!(k.address().kpk, a.address().kpk);
        }
        // The address is the IVK's, the IVK the FVK's.
        assert_eq!(a.fvk().ivk().address(), a.address());
        assert!(SpendingKey::from_phrase(WORDS, "", 1 << 31).is_err());
        assert!(SpendingKey::from_phrase("abandon abandon", "", 0).is_err());
    }

    #[test]
    fn address_text_roundtrip() {
        let a = SpendingKey::from_phrase(WORDS, "", 0).unwrap().address();
        let s = a.encode();
        assert!(s.starts_with("p00rpool1"));
        // hrp 8 + separator 1 + ceil(1,249 x 8 / 5) = 1,999 data + 6 checksum characters.
        assert_eq!(s.len(), 2014);
        assert_eq!(a.to_bytes()[0], ADDRESS_VERSION);
        assert_eq!(PoolAddress::decode(&s).unwrap(), a);
        let mut t = s.clone().into_bytes();
        let n = t.len();
        t[n - 1] = if t[n - 1] == b'q' { b'p' } else { b'q' };
        assert!(PoolAddress::decode(core::str::from_utf8(&t).unwrap()).is_err());
        // A non-canonical pk (>= r) is refused.
        let mut b = a.to_bytes();
        b[1..33].copy_from_slice(&[0xff; 32]);
        assert!(PoolAddress::from_bytes(&b).is_err());
        // Another version byte, or a truncated address: refused.
        let mut b = a.to_bytes();
        b[0] = 1;
        assert_eq!(PoolAddress::from_bytes(&b), Err(KeyError::BadAddress));
        let short = &a.to_bytes()[..ADDRESS_LEN - 1];
        assert_eq!(PoolAddress::from_bytes(short), Err(KeyError::BadAddress));
        // An ML-KEM key whose first coefficient is 0xfff = 4,095 >= q = 3,329: refused.
        let mut b = a.to_bytes();
        b[65] = 0xff;
        b[66] |= 0x0f;
        assert_eq!(PoolAddress::from_bytes(&b), Err(KeyError::BadAddress));
    }

    #[test]
    fn a_v1_address_is_refused_as_old() {
        // v1: bech32m over pk ‖ kpk (64 bytes), the format before PQ1.
        let a = SpendingKey::from_phrase(WORDS, "", 0).unwrap().address();
        let mut v1 = [0u8; 64];
        v1[..32].copy_from_slice(&fr_bytes(&a.pk));
        v1[32..].copy_from_slice(&a.kpk);
        let hrp = Hrp::parse(ADDRESS_HRP).unwrap();
        let s = bech32::encode::<bech32::Bech32m>(hrp, &v1).unwrap();
        assert_eq!(PoolAddress::decode(&s), Err(KeyError::OldAddress));
    }

    #[test]
    fn the_mlkem_keys_come_from_the_ivk_alone() {
        let a = SpendingKey::from_phrase(WORDS, "", 0).unwrap();
        let b = SpendingKey::from_phrase(WORDS, "", 1).unwrap();
        assert_eq!(a.ivk().scan_key().address(), a.address());
        assert_eq!(a.ivk().mlkem_seed(), a.fvk().ivk().mlkem_seed());
        assert_ne!(a.address().ek, b.address().ek);
        assert_eq!(a.ivk().scan_key().mlkem_dk().as_slice().len(), 2400);
        let ek = MlKem768PublicKey::from(a.address().ek);
        assert!(mlkem768::validate_public_key(&ek));
    }

    /// P0-1: kpk is not X25519(ivk); the X25519 secret and the ML-KEM seed are two independent,
    /// domain-separated hashes of ivk; a version-2 address is refused as old.
    #[test]
    fn p0_1_kpk_is_not_x25519_of_ivk() {
        let a = SpendingKey::from_phrase(WORDS, "", 0).unwrap();
        let ivk = a.ivk();
        let s = ivk.scan_key();
        assert_ne!(*s.kpk(), x25519(ivk.ivk, X25519_BASEPOINT_BYTES));
        assert_eq!(s.x_sk()[..], *blake2b(b"p00rPool_X25519k", 32, &[&ivk.ivk]).as_bytes());
        assert_eq!(ivk.mlkem_seed()[..], *blake2b(b"p00rPool_MLKEMkg", 64, &[&ivk.ivk]).as_bytes());
        assert_eq!(*s.kpk(), x25519(s.x_sk(), X25519_BASEPOINT_BYTES));
        assert_ne!(s.x_sk()[..], ivk.mlkem_seed()[..32]);
        let mut v2 = a.address().to_bytes();
        assert_eq!(v2[0], 5);
        v2[0] = 2;
        assert_eq!(PoolAddress::from_bytes(&v2), Err(KeyError::OldAddress));
    }

    #[test]
    fn fr_bytes_roundtrip() {
        let x = Fr::from(123456789u64);
        assert_eq!(fr_from_bytes(&fr_bytes(&x)), Some(x));
    }
}
