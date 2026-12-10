// SPDX-License-Identifier: MIT OR Apache-2.0
//! The short p00l address (version 5) and the payment link (DECISIONS 2026-12-07;
//! `an internal record`).
//!
//! ```text
//! ekHash   = keccak256("p00rPool_EKhash5" ‖ ek)                 ek: ML-KEM-768, 1,184 bytes
//! v5       = 0x05 ‖ pack(pk) ‖ kpk ‖ ekHash                      97 bytes, bech32m "p00rpool1…"
//! addrHash = keccak256(v5)                                       the key registry's index
//! link     = <v5 address> "." base64url(ek)                      the payment link token
//! ```
//!
//! The keys are version 4's (same derivation, same note encryption); only the address changes:
//! it carries a hash of the ML-KEM key instead of the key. A sender gets the key from the
//! on-chain `P00lKeyRegistry` (a `KeyPublished` event) or from a payment link, and
//! [`ShortAddress::with_key`] refuses it unless its hash is the address's and it passes FIPS 203's
//! encapsulation-key check. Note encryption takes a full [`PoolAddress`] only, so there is no path
//! that encrypts to a short address with X25519 alone.
//!
//! keccak256 rather than BLAKE2b: the registry checks the hash on chain, where keccak256 is an
//! opcode. The 16-byte tag keeps it apart from every other keccak256 in the code base.

use crate::keys::{pack, unpack, Bech32mLong, KeyError, PoolAddress, ADDRESS_HRP};
use bech32::{primitives::decode::CheckedHrpstring, Hrp};
use p00r_hybrid_kem::EK_LEN;
use p00r_pool_stark::note::keccak;
use p00r_pool_stark::poseidon2::Digest;

/// The short address's version byte. (The retired Groth16 crate used 5 for its 1,249-byte
/// address; lengths tell them apart, and that crate is not used for sending.)
pub const SHORT_VERSION: u8 = 5;
pub const SHORT_LEN: usize = 1 + 32 + 32 + 32;
/// The domain tag of `ekHash` (16 ASCII bytes), the registry's `EK_HASH_TAG`.
pub const EK_HASH_TAG: &[u8; 16] = b"p00rPool_EKhash5";
/// What separates the address from the key in a payment link (in neither alphabet).
pub const LINK_SEP: char = '.';

/// `keccak256("p00rPool_EKhash5" ‖ ek)`.
pub fn ek_hash(ek: &[u8]) -> [u8; 32] {
    let mut b = Vec::with_capacity(16 + ek.len());
    b.extend_from_slice(EK_HASH_TAG);
    b.extend_from_slice(ek);
    keccak(&b)
}

/// A version-5 address: the owner key, the X25519 key and the hash of the ML-KEM-768 key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShortAddress {
    pub pk: Digest,
    pub kpk: [u8; 32],
    pub ek_hash: [u8; 32],
}

impl ShortAddress {
    pub fn to_bytes(&self) -> [u8; SHORT_LEN] {
        let mut out = [0u8; SHORT_LEN];
        out[0] = SHORT_VERSION;
        out[1..33].copy_from_slice(&pack(&self.pk));
        out[33..65].copy_from_slice(&self.kpk);
        out[65..].copy_from_slice(&self.ek_hash);
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, KeyError> {
        if b.len() != SHORT_LEN || b[0] != SHORT_VERSION {
            return Err(KeyError::BadAddress);
        }
        let pk = unpack(b[1..33].try_into().unwrap()).ok_or(KeyError::BadAddress)?;
        Ok(ShortAddress { pk, kpk: b[33..65].try_into().unwrap(), ek_hash: b[65..].try_into().unwrap() })
    }

    /// `keccak256` of the 97 bytes: what `P00lKeyRegistry` indexes the published key by.
    pub fn addr_hash(&self) -> [u8; 32] {
        keccak(&self.to_bytes())
    }

    /// `p00rpool1…`, 171 characters.
    pub fn encode(&self) -> String {
        bech32::encode::<Bech32mLong>(Hrp::parse(ADDRESS_HRP).unwrap(), &self.to_bytes()).expect("97 bytes fit")
    }

    pub fn decode(s: &str) -> Result<Self, KeyError> {
        match decode_bytes(s)? {
            b if b.first() == Some(&SHORT_VERSION) && b.len() == SHORT_LEN => Self::from_bytes(&b),
            _ => Err(KeyError::BadAddress),
        }
    }

    /// The full address, only if `ek` hashes to this address's `ekHash` and passes FIPS 203's
    /// encapsulation-key check ([`KeyError::WrongKey`] otherwise: the sender refuses to send).
    pub fn with_key(&self, ek: &[u8]) -> Result<PoolAddress, KeyError> {
        let ek: [u8; EK_LEN] = ek.try_into().map_err(|_| KeyError::WrongKey)?;
        if ek_hash(&ek) != self.ek_hash || !p00r_hybrid_kem::ek_valid(&ek) {
            return Err(KeyError::WrongKey);
        }
        Ok(PoolAddress { pk: self.pk, kpk: self.kpk, ek })
    }
}

impl PoolAddress {
    /// This address's version 5: the same keys, the ML-KEM key replaced by its hash.
    pub fn short(&self) -> ShortAddress {
        ShortAddress { pk: self.pk, kpk: self.kpk, ek_hash: ek_hash(&self.ek) }
    }

    /// The payment link token: the short address and the key (`<v5>.<base64url(ek)>`).
    pub fn payment_link(&self) -> String {
        format!("{}{LINK_SEP}{}", self.short().encode(), b64url(&self.ek))
    }
}

fn decode_bytes(s: &str) -> Result<Vec<u8>, KeyError> {
    let c = CheckedHrpstring::new::<Bech32mLong>(s).map_err(|_| KeyError::BadAddress)?;
    if c.hrp().as_str() != ADDRESS_HRP {
        return Err(KeyError::BadAddress);
    }
    Ok(c.byte_iter().collect())
}

/// What a sender was given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Parsed {
    /// A version-4 address: the key is inline.
    Full(PoolAddress),
    /// A payment link: the key travelled with the short address and matched its hash.
    Link(PoolAddress),
    /// A bare version-5 address: the key is still to be fetched from the registry.
    Short(ShortAddress),
}

impl Parsed {
    pub fn short(&self) -> ShortAddress {
        match self {
            Parsed::Full(a) | Parsed::Link(a) => a.short(),
            Parsed::Short(s) => *s,
        }
    }

    pub fn full(&self) -> Option<&PoolAddress> {
        match self {
            Parsed::Full(a) | Parsed::Link(a) => Some(a),
            Parsed::Short(_) => None,
        }
    }
}

/// A version-4 address, a version-5 address or a payment link. Every other version is refused as
/// [`PoolAddress::decode`] refuses it; a link whose key does not match is [`KeyError::WrongKey`].
pub fn parse(s: &str) -> Result<Parsed, KeyError> {
    let s = s.trim();
    if let Some((addr, key)) = s.split_once(LINK_SEP) {
        let short = ShortAddress::decode(addr)?;
        let ek = b64url_decode(key).ok_or(KeyError::WrongKey)?;
        return short.with_key(&ek).map(Parsed::Link);
    }
    let b = decode_bytes(s)?;
    if b.len() == SHORT_LEN && b[0] == SHORT_VERSION {
        return ShortAddress::from_bytes(&b).map(Parsed::Short);
    }
    PoolAddress::from_bytes(&b).map(Parsed::Full)
}

/// A `KeyPublished` log's data (`pk, kpk, ekHash, ek` ABI-encoded) for the address `addr_hash`
/// (the log's indexed topic, or the registry's `keyOf`): the full address, only if the fields hash
/// to `addr_hash` and the key to `ekHash` and passes FIPS 203's check.
pub fn resolve_key_log(addr_hash: &[u8; 32], data: &[u8]) -> Result<PoolAddress, KeyError> {
    // pk, kpk, ekHash, offset (0x80), length (1,184), the key (37 words, no padding).
    if data.len() != 5 * 32 + EK_LEN {
        return Err(KeyError::WrongKey);
    }
    let word = |i: usize| -> [u8; 32] { data[32 * i..32 * i + 32].try_into().unwrap() };
    let mut want_off = [0u8; 32];
    want_off[31] = 0x80;
    let mut want_len = [0u8; 32];
    want_len[30..].copy_from_slice(&(EK_LEN as u16).to_be_bytes());
    if word(3) != want_off || word(4) != want_len {
        return Err(KeyError::WrongKey);
    }
    let pk = unpack(&word(0)).ok_or(KeyError::WrongKey)?;
    let short = ShortAddress { pk, kpk: word(1), ek_hash: word(2) };
    if &short.addr_hash() != addr_hash {
        return Err(KeyError::WrongKey);
    }
    short.with_key(&data[5 * 32..])
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64url without padding (RFC 4648 §5).
pub fn b64url(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..c.len() + 1 {
            out.push(B64[(n >> (18 - 6 * i)) as usize & 63] as char);
        }
    }
    out
}

/// The inverse of [`b64url`]; None for padding, another alphabet, a stray length or non-zero
/// trailing bits (so each key has exactly one link).
pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for c in s.as_bytes().chunks(4) {
        let mut n = 0u32;
        for (i, &ch) in c.iter().enumerate() {
            n |= (B64.iter().position(|&x| x == ch)? as u32) << (18 - 6 * i);
        }
        let bytes = c.len() - 1;
        if n & ((1 << (24 - 8 * bytes)) - 1) != 0 {
            return None;
        }
        out.extend_from_slice(&n.to_be_bytes()[1..1 + bytes]);
    }
    Some(out)
}
