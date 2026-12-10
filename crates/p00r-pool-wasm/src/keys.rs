// SPDX-License-Identifier: MIT OR Apache-2.0
//! Pool keys for the hash-based pool (`PrivatePoolV2`, PQ13), from the wallet's one 24-word seed.
//!
//! ```text
//! seed (64 B, BIP39)
//!   --ZIP 32 registered--> 64-byte cryptovalue at m_CONTEXT / ZIP' / account' (tag SK_TAG)
//!                          (the same path and tag as the Groth16 pool's key, p00r-pool-notes)
//!   sk   = lanes(BLAKE2b-512("p00rPool_SK_bb24", cryptovalue))   8 BabyBear elements
//!   pk   = h(sk, 0, PK),  nk = h(sk, 0, NK)                       Poseidon2-24 (p00r-pool-stark)
//!   ivk  = BLAKE2b-256("p00rPool_IVK_v4_", pack(pk) ‖ pack(nk))   incoming viewing key
//!   x_sk = BLAKE2b-256("p00rPool_X25519k", ivk)                   X25519 secret (clamped on use)
//!   kpk  = X25519(x_sk, 9)
//!   (ek, dk) = ML-KEM-768.KeyGen_internal(BLAKE2b-512("p00rPool_MLKEMkg", ivk))
//!   address = 0x04 ‖ pack(pk) ‖ kpk ‖ ek                          1,249 bytes, as v2's and v3's
//! ```
//!
//! `lanes(b)` reads 64 bytes as eight little-endian u64 words, each reduced mod p (bias below
//! 2^-32 per lane). `pack` is the pool's packed digest: lane i in bits [32 i, 32 i + 32) of a
//! big-endian uint256. The address keeps note encryption v2's keys (X25519 and ML-KEM-768, PQ1),
//! its KDF and its length.
//!
//! **Why version 4 (finding P0-1 of `SECURITY-pq-matrix-v0.1.md`).** Version 3 used `ivk` itself
//! as the X25519 secret (`kpk = X25519(ivk, 9)`) and also seeded ML-KEM from it. A discrete log of
//! a published `kpk` gave `ivk` (a few candidates, each checked against the address's `ek`), hence
//! the ML-KEM key: the hybrid collapsed to X25519 for anyone who knew the address. Version 4 takes
//! the two secrets from two independent hashes of `ivk`, as the sealed box does
//! (`p00r_hybrid_kem::seal`), so `kpk` gives at most `x_sk`, from which neither `ivk` nor the
//! ML-KEM seed follows (BLAKE2b is one-way). `ivk` itself moved to a new tag: a version-3 address
//! of the same words, once broken, gives the old `ivk`, which is `H(pk ‖ nk)` under another tag
//! and gives neither `nk` nor the new `ivk`. So a v4 address shares no secret with the v3 one.
//!
//! **Versions.** Sending needs version 4's keys: a version-4 address, or a version-5 (short)
//! address with its ML-KEM key fetched and checked against the address's hash (`short.rs`).
//! Otherwise sending accepts version 4 only: a version-3 address is refused by name
//! ([`KeyError::OldAddress`]), so nobody adds new notes under the broken derivation, and a
//! Groth16 pool's address (versions 2 and 5) is refused as such. Scanning still opens notes sent
//! to the wallet's own version-3 address ([`ScanKey::legacy`], [`SCAN_V3_NOTES`]) so a wallet
//! keeps the notes it already holds; they stay spendable, as the owner key (pk, nk) did not change.

use p00r_hybrid_kem::{blake2b, mlkem768, x25519_public, EK_LEN};
use p00r_pool_stark::poseidon2::{h, zero_digest, Digest, F, TAG_NF, TAG_NK, TAG_PK};
use p3_field::{AbstractField, PrimeField32};
use bech32::primitives::checksum::Checksum;
use bech32::{primitives::decode::CheckedHrpstring, Hrp};
use zip32::registered::{cryptovalue_from_subpath, PathElement};
use zip32::ChildIndex;

/// The registered key tree's context string (the Groth16 pool's, so one path serves both).
pub const CONTEXT: &[u8] = b"p00rtal private pool v1";
/// **Draft placeholder, not an assigned ZIP number** (as in `p00r-pool-notes`).
pub const DRAFT_ZIP_NUMBER: u16 = 0xFFFF;
pub const SK_TAG: &[u8] = b"pool spending key";
const P_SK: &[u8; 16] = b"p00rPool_SK_bb24";
const P_IVK: &[u8; 16] = b"p00rPool_IVK_v4_";
/// Version 3's incoming viewing key, kept only to scan notes already sent to a v3 address.
const P_IVK_V3: &[u8; 16] = b"p00rPool_IVK_v3_";
pub const P_X25519: &[u8; 16] = b"p00rPool_X25519k";
pub const P_MLKEM_KEYGEN: &[u8; 16] = b"p00rPool_MLKEMkg";
pub const ADDRESS_HRP: &str = "p00rpool";
/// The hash-based pool's address version: 4 since P0-1's fix (3 had `kpk = X25519(ivk, 9)`;
/// 2 and 5 are the Groth16 pool's, with a BN254 owner key).
pub const ADDRESS_VERSION: u8 = 4;
/// The hash-based pool's address version before P0-1's fix: refused for sending.
pub const ADDRESS_VERSION_V3: u8 = 3;
/// The Groth16 pool's address versions (2 before P0-1's fix, 5 after), refused by name.
pub const GROTH16_VERSIONS: [u8; 2] = [2, 5];
/// Whether a scan also tries the wallet's version-3 keys (the deprecation period: a wallet keeps
/// the notes sent to it before the fix). Costs a second ML-KEM decapsulation for every output
/// that is not the wallet's v4 note. To be turned off, with a release note, before the public
/// testnet.
pub const SCAN_V3_NOTES: bool = true;
pub const ADDRESS_LEN: usize = 1 + 32 + 32 + EK_LEN;

/// Bech32m without its 1,023-character limit, as `p00r-pool-notes` (ZIP 316's approach).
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
    BadSeed,
    BadAccount,
    ZeroKey,
    BadAddress,
    /// A version-2 or version-5 address: the Groth16 pool's (BN254 owner key).
    Groth16Address,
    /// A version-3 address: this pool's, with the key derivation P0-1 fixed. Refused for
    /// sending; the recipient opens its wallet again and shares its version-4 address.
    OldAddress,
    /// A version-5 (short) address where a full one is needed: its ML-KEM-768 key must be fetched
    /// first, from the key registry or a payment link (`short::ShortAddress::with_key`).
    NeedsKey,
    /// An ML-KEM-768 key that does not hash to the short address's `ekHash`, or fails FIPS 203's
    /// encapsulation-key check: refused, never replaced by X25519 alone.
    WrongKey,
}

/// A digest as the pool's packed uint256 (big-endian bytes; lane i in bits 32 i).
pub fn pack(d: &Digest) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[28 - 4 * i..32 - 4 * i].copy_from_slice(&d[i].as_canonical_u32().to_be_bytes());
    }
    out
}

/// The digest of a packed uint256, only if every lane is canonical (< p), as the pool checks.
pub fn unpack(b: &[u8; 32]) -> Option<Digest> {
    let mut d = zero_digest();
    for i in 0..8 {
        let w = u32::from_be_bytes(b[28 - 4 * i..32 - 4 * i].try_into().unwrap());
        if w >= F::ORDER_U32 {
            return None;
        }
        d[i] = F::from_canonical_u32(w);
    }
    Some(d)
}

/// 64 uniform bytes as a digest: eight little-endian u64 words, each mod p.
pub fn lanes(b: &[u8; 64]) -> Digest {
    core::array::from_fn(|i| F::from_canonical_u64(u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap()) % F::ORDER_U32 as u64))
}

fn h64(personal: &[u8; 16], parts: &[&[u8]]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out.copy_from_slice(blake2b(personal, 64, parts).as_bytes());
    out
}

/// The spending key: the only secret a spend needs.
#[derive(Clone, Copy)]
pub struct SpendingKey {
    pub sk: Digest,
    pub pk: Digest,
    pub nk: Digest,
}

impl core::fmt::Debug for SpendingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SpendingKey(..)")
    }
}

impl SpendingKey {
    pub fn from_seed(seed: &[u8], account: u32) -> Result<Self, KeyError> {
        if account >= 1 << 31 {
            return Err(KeyError::BadAccount);
        }
        let mut cv = cryptovalue_from_subpath(CONTEXT, seed, DRAFT_ZIP_NUMBER, &[PathElement::new(ChildIndex::hardened(account), SK_TAG)])
            .map_err(|_| KeyError::BadSeed)?;
        let mut wide = h64(P_SK, &[&cv]);
        cv.fill(0);
        let sk = lanes(&wide);
        wide.fill(0);
        if sk == zero_digest() {
            return Err(KeyError::ZeroKey);
        }
        Ok(Self::from_sk(sk))
    }

    pub fn from_sk(sk: Digest) -> Self {
        SpendingKey { sk, pk: h(&sk, &zero_digest(), TAG_PK), nk: h(&sk, &zero_digest(), TAG_NK) }
    }

    /// The nullifier of a note with commitment `cm`: `h(nk, cm, NF)`.
    pub fn nullifier(&self, cm: &Digest) -> Digest {
        h(&self.nk, cm, TAG_NF)
    }

    /// The incoming viewing key, `BLAKE2b-256("p00rPool_IVK_v4_", pack(pk) ‖ pack(nk))`.
    pub fn ivk(&self) -> [u8; 32] {
        ivk_of(P_IVK, &self.pk, &self.nk)
    }

    pub fn scan_key(&self) -> ScanKey {
        let legacy = SCAN_V3_NOTES.then(|| Box::new(KemKeys::v3(ivk_of(P_IVK_V3, &self.pk, &self.nk))));
        ScanKey { pk: self.pk, keys: KemKeys::v4(self.ivk()), legacy }
    }
}

fn ivk_of(tag: &[u8; 16], pk: &Digest, nk: &Digest) -> [u8; 32] {
    let mut ivk = [0u8; 32];
    ivk.copy_from_slice(blake2b(tag, 32, &[&pack(pk), &pack(nk)]).as_bytes());
    ivk
}

/// The X25519 secret of a v4 `ivk`: `BLAKE2b-256("p00rPool_X25519k", ivk)`, an independent hash
/// of the ML-KEM seed's. X25519 clamps it on use (RFC 7748 §5), as the sealed box's.
pub fn x25519_secret(ivk: &[u8; 32]) -> [u8; 32] {
    let mut x = [0u8; 32];
    x.copy_from_slice(blake2b(P_X25519, 32, &[ivk]).as_bytes());
    x
}

/// The 64 bytes `d ‖ z` ML-KEM-768's key generation takes: `BLAKE2b-512("p00rPool_MLKEMkg", ivk)`.
pub fn mlkem_seed(ivk: &[u8; 32]) -> [u8; 64] {
    h64(P_MLKEM_KEYGEN, &[ivk])
}

/// One version's pair of note-encryption keys: the X25519 secret and public key, and the
/// ML-KEM-768 key pair.
pub struct KemKeys {
    pub x_sk: [u8; 32],
    pub kpk: [u8; 32],
    pub kem: mlkem768::MlKem768KeyPair,
}

impl KemKeys {
    /// Version 4: two independent hashes of `ivk`.
    pub fn v4(ivk: [u8; 32]) -> Self {
        let x_sk = x25519_secret(&ivk);
        let mut seed = mlkem_seed(&ivk);
        let kem = mlkem768::generate_key_pair(seed);
        seed.fill(0);
        KemKeys { kpk: x25519_public(x_sk), x_sk, kem }
    }

    /// Version 3 (P0-1): `ivk` itself is the X25519 secret. Only to scan old notes.
    fn v3(ivk: [u8; 32]) -> Self {
        let kem = mlkem768::generate_key_pair(h64(P_MLKEM_KEYGEN, &[&ivk]));
        KemKeys { kpk: x25519_public(ivk), x_sk: ivk, kem }
    }

    pub fn ek(&self) -> &[u8; EK_LEN] {
        self.kem.public_key().as_slice()
    }
}

/// The incoming viewing key's note-encryption keys, expanded: what trial decryption takes.
pub struct ScanKey {
    pub pk: Digest,
    /// Version 4's keys: the address's.
    pub keys: KemKeys,
    /// Version 3's keys while [`SCAN_V3_NOTES`] holds: notes sent before the fix still open.
    pub legacy: Option<Box<KemKeys>>,
}

impl ScanKey {
    pub fn kpk(&self) -> &[u8; 32] {
        &self.keys.kpk
    }

    pub fn ek(&self) -> &[u8; EK_LEN] {
        self.keys.ek()
    }

    pub fn address(&self) -> PoolAddress {
        PoolAddress { pk: self.pk, kpk: self.keys.kpk, ek: *self.ek() }
    }

    /// The wallet's version-3 address (P0-1), for tests and the deprecation notice only:
    /// nothing sends to it.
    pub fn legacy_address_bytes(&self) -> Option<[u8; ADDRESS_LEN]> {
        self.legacy.as_ref().map(|l| {
            let mut b = PoolAddress { pk: self.pk, kpk: l.kpk, ek: *l.ek() }.to_bytes();
            b[0] = ADDRESS_VERSION_V3;
            b
        })
    }
}

/// A hash-based pool address (version 4): the owner key notes commit to, and note encryption
/// v2's keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolAddress {
    pub pk: Digest,
    pub kpk: [u8; 32],
    pub ek: [u8; EK_LEN],
}

impl PoolAddress {
    pub fn to_bytes(&self) -> [u8; ADDRESS_LEN] {
        let mut out = [0u8; ADDRESS_LEN];
        out[0] = ADDRESS_VERSION;
        out[1..33].copy_from_slice(&pack(&self.pk));
        out[33..65].copy_from_slice(&self.kpk);
        out[65..].copy_from_slice(&self.ek);
        out
    }

    /// Refuses another version (a Groth16 pool's address and this pool's version 3 by name), a
    /// non-canonical pk and an ML-KEM key that fails FIPS 203's encapsulation-key check.
    pub fn from_bytes(b: &[u8]) -> Result<Self, KeyError> {
        if b.len() == ADDRESS_LEN && GROTH16_VERSIONS.contains(&b[0]) {
            return Err(KeyError::Groth16Address);
        }
        if b.len() == ADDRESS_LEN && b[0] == ADDRESS_VERSION_V3 {
            return Err(KeyError::OldAddress);
        }
        if b.len() == crate::short::SHORT_LEN && b[0] == crate::short::SHORT_VERSION {
            return Err(KeyError::NeedsKey);
        }
        if b.len() != ADDRESS_LEN || b[0] != ADDRESS_VERSION {
            return Err(KeyError::BadAddress);
        }
        let pk = unpack(b[1..33].try_into().unwrap()).ok_or(KeyError::BadAddress)?;
        let kpk: [u8; 32] = b[33..65].try_into().unwrap();
        let ek: [u8; EK_LEN] = b[65..].try_into().unwrap();
        if !p00r_hybrid_kem::ek_valid(&ek) {
            return Err(KeyError::BadAddress);
        }
        Ok(PoolAddress { pk, kpk, ek })
    }

    /// `p00rpool1…`, 2,014 characters (as v2's and v3's).
    pub fn encode(&self) -> String {
        bech32::encode::<Bech32mLong>(Hrp::parse(ADDRESS_HRP).unwrap(), &self.to_bytes()).expect("a 1,249-byte address fits the long bech32m")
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
