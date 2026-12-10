//! An in-memory secp256k1 key and the 65-byte signatures the contracts accept.
//!
//! - The contracts recover with OpenZeppelin's `ECDSA.tryRecover`: 65 bytes `r ‖ s ‖ v`, `v` 27
//!   or 28, `s` in the lower half of the group order. [`Signature`] holds exactly that set, so a
//!   value of the type is never a malleable twin of another.
//! - [`Signer`] keeps the secret in memory only. It is wiped when dropped (k256's `SigningKey`
//!   zeroizes itself). It has no `Display`, and its `Debug` prints the address alone. Nothing
//!   exports the secret.
//! - Signing is RFC 6979: deterministic, no randomness needed, the same bytes on every target.
//! - A wallet that holds its own key implements [`DigestSigner`] instead; the SDK then never
//!   sees a secret.

use crate::error::{Error, Result};
use alloy_primitives::{Address, B256, hex, keccak256};
use alloc::string::String;
use core::fmt;
use k256::ecdsa::{RecoveryId, SigningKey, VerifyingKey};

/// Who signs a 32-byte EIP-712 digest: the in-memory [`Signer`], or a wallet of the caller's.
pub trait DigestSigner {
    fn address(&self) -> Address;
    fn sign_digest(&self, digest: B256) -> Result<Signature>;
}

/// A secp256k1 secret key held in memory, with its EVM address.
pub struct Signer {
    sk: SigningKey,
    address: Address,
}

impl Signer {
    /// From 32 secret bytes (big-endian scalar). The caller wipes its own copy.
    pub fn from_bytes(secret: &[u8; 32]) -> Result<Self> {
        let sk = SigningKey::from_slice(secret).map_err(|_| Error::BadKey)?;
        let address = address_of(sk.verifying_key());
        Ok(Self { sk, address })
    }

    /// As [`Signer::from_bytes`], for a slice that must be 32 bytes long.
    pub fn from_slice(secret: &[u8]) -> Result<Self> {
        let b: &[u8; 32] = secret.try_into().map_err(|_| Error::BadKey)?;
        Self::from_bytes(b)
    }
}

impl DigestSigner for Signer {
    fn address(&self) -> Address {
        self.address
    }

    fn sign_digest(&self, digest: B256) -> Result<Signature> {
        let (sig, rid) = self.sk.sign_prehash_recoverable(digest.as_slice()).map_err(|_| Error::BadSignature)?;
        // k256 already returns a low s; normalizing again costs nothing and keeps the rule here.
        let (sig, rid) = match sig.normalize_s() {
            Some(low) => (low, RecoveryId::new(!rid.is_y_odd(), rid.is_x_reduced())),
            None => (sig, rid),
        };
        if rid.is_x_reduced() {
            // r overflowed the group order (about 2^-128): the contracts' ecrecover can't use it.
            return Err(Error::BadSignature);
        }
        let mut out = [0u8; 65];
        out[..64].copy_from_slice(&sig.to_bytes());
        out[64] = 27 + rid.is_y_odd() as u8;
        Ok(Signature(out))
    }
}

impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signer({})", self.address)
    }
}

/// `r ‖ s ‖ v`: 65 bytes, `v` 27 or 28, `r` and `s` in range, `s` low.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Signature([u8; 65]);

impl Signature {
    /// Checks the form the contracts accept; says nothing about who signed.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let b: [u8; 65] = bytes.try_into().map_err(|_| Error::BadSignature)?;
        // `from_slice` refuses r or s that is zero or not below the group order.
        let sig = k256::ecdsa::Signature::from_slice(&b[..64]).map_err(|_| Error::BadSignature)?;
        if sig.normalize_s().is_some() || !matches!(b[64], 27 | 28) {
            return Err(Error::BadSignature);
        }
        Ok(Self(b))
    }

    pub fn as_bytes(&self) -> &[u8; 65] {
        &self.0
    }

    /// `0x` and 130 lowercase hex characters.
    pub fn to_hex(&self) -> String {
        hex::encode_prefixed(self.0)
    }

    /// The address whose key signed `digest`.
    pub fn recover(&self, digest: B256) -> Result<Address> {
        let sig = k256::ecdsa::Signature::from_slice(&self.0[..64]).map_err(|_| Error::BadSignature)?;
        let rid = RecoveryId::new(self.0[64] == 28, false);
        let vk = VerifyingKey::recover_from_prehash(digest.as_slice(), &sig, rid).map_err(|_| Error::BadSignature)?;
        Ok(address_of(&vk))
    }

    /// `Ok` only if `signer` signed `digest`.
    pub fn verify(&self, digest: B256, signer: Address) -> Result<()> {
        if self.recover(digest)? == signer { Ok(()) } else { Err(Error::WrongSigner) }
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature({})", self.to_hex())
    }
}

/// The EVM address of a public key: the last 20 bytes of the keccak of its uncompressed point.
pub fn address_of(vk: &VerifyingKey) -> Address {
    let p = vk.to_encoded_point(false);
    Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloy_primitives::U256;

    const HALF_N: &str = "0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0";
    const N: &str = "0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141";

    fn key(n: u8) -> Signer {
        let mut b = [0u8; 32];
        b[31] = n;
        Signer::from_bytes(&b).unwrap()
    }

    #[test]
    fn private_key_one_has_the_known_address() {
        // The address of secret 1 (forge's `vm.addr(1)`, used by the contracts' tests).
        assert_eq!(key(1).address(), "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf".parse::<Address>().unwrap());
    }

    #[test]
    fn bad_keys_are_refused() {
        assert_eq!(Signer::from_bytes(&[0u8; 32]).unwrap_err(), Error::BadKey);
        assert_eq!(Signer::from_bytes(&[0xff; 32]).unwrap_err(), Error::BadKey);
        let n: U256 = N.parse().unwrap();
        assert_eq!(Signer::from_bytes(&n.to_be_bytes::<32>()).unwrap_err(), Error::BadKey);
        assert!(Signer::from_bytes(&(n - U256::from(1)).to_be_bytes::<32>()).is_ok());
        assert_eq!(Signer::from_slice(&[1u8; 31]).unwrap_err(), Error::BadKey);
        assert_eq!(Signer::from_slice(&[1u8; 33]).unwrap_err(), Error::BadKey);
    }

    #[test]
    fn signatures_are_low_s_recover_and_are_deterministic() {
        let half: U256 = HALF_N.parse().unwrap();
        for n in 1..=40u8 {
            let k = key(n);
            let d = keccak256([n; 7]);
            let sig = k.sign_digest(d).unwrap();
            assert!(U256::from_be_slice(&sig.as_bytes()[32..64]) <= half, "low s");
            assert!(matches!(sig.as_bytes()[64], 27 | 28));
            assert_eq!(sig.recover(d).unwrap(), k.address());
            sig.verify(d, k.address()).unwrap();
            assert_eq!(sig.verify(d, key(n + 1).address()), Err(Error::WrongSigner));
            assert_ne!(sig.recover(keccak256([n; 8])).ok(), Some(k.address()), "another digest");
            assert_eq!(k.sign_digest(d).unwrap(), sig, "RFC 6979");
            assert_eq!(Signature::from_bytes(sig.as_bytes()).unwrap(), sig);
        }
    }

    #[test]
    fn the_malleable_twin_and_other_forms_are_refused() {
        let k = key(7);
        let d = keccak256(b"p00rtal");
        let sig = k.sign_digest(d).unwrap();
        let n: U256 = N.parse().unwrap();
        // (r, n − s, the other v) verifies under plain ECDSA; the contracts and this type refuse it.
        let mut twin = *sig.as_bytes();
        let s = U256::from_be_slice(&twin[32..64]);
        twin[32..64].copy_from_slice(&(n - s).to_be_bytes::<32>());
        twin[64] = if twin[64] == 27 { 28 } else { 27 };
        assert_eq!(Signature::from_bytes(&twin), Err(Error::BadSignature));
        // v as 0/1 (some libraries' form) is not what ecrecover takes
        for v in [0u8, 1, 26, 29, 255] {
            let mut b = *sig.as_bytes();
            b[64] = v;
            assert_eq!(Signature::from_bytes(&b), Err(Error::BadSignature), "v = {v}");
        }
        // r or s zero, or not below the order
        for range in [0..32, 32..64] {
            let mut b = *sig.as_bytes();
            b[range.clone()].fill(0);
            assert_eq!(Signature::from_bytes(&b), Err(Error::BadSignature));
            b[range].copy_from_slice(&n.to_be_bytes::<32>());
            assert_eq!(Signature::from_bytes(&b), Err(Error::BadSignature));
        }
        // 64 bytes (EIP-2098) and 66 bytes
        assert_eq!(Signature::from_bytes(&sig.as_bytes()[..64]), Err(Error::BadSignature));
        assert_eq!(Signature::from_bytes(&[sig.as_bytes().as_slice(), &[0]].concat()), Err(Error::BadSignature));
        // the wrong v recovers another address, never the signer
        let mut flipped = *sig.as_bytes();
        flipped[64] = if flipped[64] == 27 { 28 } else { 27 };
        if let Ok(f) = Signature::from_bytes(&flipped) {
            assert_ne!(f.recover(d).ok(), Some(k.address()));
        }
    }

    #[test]
    fn debug_shows_the_address_only() {
        let secret = [0x5a; 32];
        let k = Signer::from_bytes(&secret).unwrap();
        let text = format!("{k:?}");
        assert_eq!(text, format!("Signer({})", k.address()));
        assert!(!text.to_lowercase().contains(&hex::encode(secret)));
    }

    #[test]
    fn the_key_is_wiped_on_drop() {
        fn wiped<T: k256::elliptic_curve::zeroize::ZeroizeOnDrop>() {}
        wiped::<SigningKey>();
    }
}
