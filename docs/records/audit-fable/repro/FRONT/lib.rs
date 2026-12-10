//! audit-fable, area FRONT: a private copy of crates/p00r-worker/src/fronters.rs (verbatim, its
//! test module cut) with the two things it takes from the worker: `evmkey::recover` (verbatim)
//! and `env`.
pub mod fronters;

pub fn env(k: &str, d: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| d.to_string())
}

pub mod evmkey {
    use alloy_primitives::{Address, B256, keccak256};
    use k256::ecdsa::VerifyingKey;
    // crates/p00r-worker/src/evmkey.rs:239, verbatim
    pub fn recover(h: B256, sig: &[u8]) -> Option<Address> {
        if sig.len() != 65 {
            return None;
        }
        let s = k256::ecdsa::Signature::from_slice(&sig[..64]).ok()?;
        if s.normalize_s().is_some() {
            return None;
        }
        let v = match sig[64] {
            0 | 27 => 0,
            1 | 28 => 1,
            _ => return None,
        };
        let vk = VerifyingKey::recover_from_prehash(h.as_slice(), &s, k256::ecdsa::RecoveryId::from_byte(v)?).ok()?;
        Some(address_of(&vk))
    }
    pub fn address_of(vk: &VerifyingKey) -> Address {
        let p = vk.to_encoded_point(false);
        Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..])
    }
}
