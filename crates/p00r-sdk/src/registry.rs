//! Hidden registration in `TesterRegistry` (`contracts/src/TesterRegistry.sol`).
//!
//! A key commits to a claim address without showing it: the record on chain is
//! `keccak256(abi.encode(claimAddress, salt))`. The key signs the registration
//! ([`crate::eip712::Registry::register_digest`]) and anyone may submit it, so the key needs no
//! ETH. The salt is what hides the address: the caller draws 32 random bytes, keeps them with
//! the address, and loses the claim if it loses them. The SDK draws no randomness and stores
//! nothing.
//!
//! The commitment covers one EVM address. A shielded address is not covered today (DECISIONS
//! 2026-11-30, "still to settle: how the commitment covers a shielded address").

use crate::eip712::Registry;
use crate::error::{Error, Result, invalid, malformed};
use crate::key::{DigestSigner, Signature};
use alloc::format;
use alloc::string::String;
use alloy_primitives::{Address, B256, hex, keccak256};

/// The nonce that seals a record: no later registration can beat it.
pub const SEAL: u64 = u64::MAX;

/// `ClaimCommitment.commit`: `keccak256(abi.encode(claimAddress, salt))`.
pub fn commitment(claim_address: Address, salt: B256) -> B256 {
    let mut buf = [0u8; 64];
    buf[12..32].copy_from_slice(claim_address.as_slice());
    buf[32..].copy_from_slice(salt.as_slice());
    keccak256(buf)
}

/// A signed `register(workerKey, claimCommitment, nonce, deadline, sig)` request, ready for any
/// submitter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    pub worker_key: Address,
    pub claim_commitment: B256,
    pub nonce: u64,
    pub deadline: u64,
    pub sig: Signature,
}

/// Signs a registration with `signer` (the worker key). `nonce` must be above the record's
/// current nonce (`recordOf`, read by the caller; 1 for a first registration).
pub fn sign_registration(registry: &Registry, signer: &impl DigestSigner, claim_commitment: B256, nonce: u64, deadline: u64) -> Result<Registration> {
    // The contract refuses these (`BadParams`, `StaleNonce`: the stored nonce starts at 0).
    if claim_commitment.is_zero() {
        return invalid("claimCommitment", "zero");
    }
    if nonce == 0 {
        return invalid("nonce", "must be above the stored nonce, which starts at 0");
    }
    let worker_key = signer.address();
    let sig = signer.sign_digest(registry.register_digest(worker_key, claim_commitment, nonce, deadline))?;
    Ok(Registration { worker_key, claim_commitment, nonce, deadline, sig })
}

impl Registration {
    /// `Ok` only if `worker_key` signed this registration for `registry`.
    pub fn verify(&self, registry: &Registry) -> Result<()> {
        self.sig.verify(registry.register_digest(self.worker_key, self.claim_commitment, self.nonce, self.deadline), self.worker_key)
    }
}

/// The printed backup of a hidden registration: `p00r-ticket-v1:<claim address>:<salt>:<check>`,
/// the address with its EIP-55 checksum, the salt as 64 hex digits, and the first 4 bytes of the
/// commitment as a check, which catches a mistyped address or salt when it is restored. The
/// worker's `ticket.rs` writes and reads the same line.
///
/// The ticket is the only way back to the claim: whoever holds it can show the commitment's
/// address. The client shows it once, for the visitor to save, and keeps no copy.
pub fn ticket_line(claim_address: Address, salt: B256) -> String {
    let c = commitment(claim_address, salt);
    format!("p00r-ticket-v1:{}:{}:{}", claim_address.to_checksum(None), hex::encode(salt), hex::encode(&c[..4]))
}

/// Reads a ticket line back: the claim address and the salt. Surrounding white space is ignored;
/// the address may be in any case, but a checksummed (mixed-case) one must be right.
pub fn parse_ticket(line: &str) -> Result<(Address, B256)> {
    let mut parts = line.trim().split(':');
    let (Some("p00r-ticket-v1"), Some(a), Some(s), Some(check), None) = (parts.next(), parts.next(), parts.next(), parts.next(), parts.next()) else {
        return malformed("ticket", "not a p00r-ticket-v1 line");
    };
    let claim = parse_address(a)?;
    if s.len() != 64 {
        return malformed("ticket", "the salt is not 32 bytes");
    }
    let salt = B256::from_slice(&hex::decode(s).map_err(|_| Error::Malformed { field: "ticket", why: "the salt is not hex" })?);
    if !check.eq_ignore_ascii_case(&hex::encode(&commitment(claim, salt)[..4])) {
        return invalid("ticket", "the check does not match: a typo in the address or the salt");
    }
    Ok((claim, salt))
}

fn parse_address(a: &str) -> Result<Address> {
    let bad = || Error::Malformed { field: "ticket", why: "not an address" };
    let digits = a.strip_prefix("0x").ok_or_else(bad)?;
    if digits.len() != 40 {
        return Err(bad());
    }
    let mixed = digits.bytes().any(|b| b.is_ascii_lowercase()) && digits.bytes().any(|b| b.is_ascii_uppercase());
    if mixed {
        return Address::parse_checksummed(a, None).map_err(|_| Error::Invalid { field: "ticket", why: "the address checksum does not match" });
    }
    Ok(Address::from_slice(&hex::decode(digits).map_err(|_| bad())?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;
    use crate::key::Signer;

    #[test]
    fn a_registration_verifies_only_for_its_registry() {
        let k = Signer::from_bytes(&[0x21; 32]).unwrap();
        let reg = Registry::new(84_532, Address::repeat_byte(0x7e));
        let c = commitment(Address::repeat_byte(0xaa), B256::repeat_byte(0x11));
        let r = sign_registration(&reg, &k, c, 1, 1_900_000_000).unwrap();
        r.verify(&reg).unwrap();
        assert_eq!(r.verify(&Registry::new(84_533, reg.address)), Err(Error::WrongSigner), "another chain");
        assert_eq!(r.verify(&Registry::new(84_532, Address::repeat_byte(0x7f))), Err(Error::WrongSigner), "another registry");
        let mut t = r.clone();
        t.nonce = SEAL;
        assert_eq!(t.verify(&reg), Err(Error::WrongSigner), "the nonce is signed");
        assert!(sign_registration(&reg, &k, B256::ZERO, 1, 2).is_err());
        assert!(sign_registration(&reg, &k, c, 0, 2).is_err());
    }

    #[test]
    fn a_ticket_round_trips_and_catches_typos() {
        let a: Address = "0x00000000000000000000000000000000000000aA".parse().unwrap();
        let salt = B256::repeat_byte(0x5a);
        let line = ticket_line(a, salt);
        assert!(line.starts_with("p00r-ticket-v1:0x"));
        assert_eq!(parse_ticket(&line).unwrap(), (a, salt));
        assert_eq!(parse_ticket(&format!("  {line}\n")).unwrap(), (a, salt));
        assert_eq!(parse_ticket(&line.to_lowercase()).unwrap(), (a, salt), "an all-lowercase address reads");
        let typo = line.replacen("5a5a", "5a5b", 1);
        assert!(parse_ticket(&typo).is_err(), "a typo in the salt");
        assert!(parse_ticket(&line.replace("p00r-ticket-v1", "p00r-ticket-v2")).is_err());
        assert!(parse_ticket(&format!("{line}:extra")).is_err());
        assert!(parse_ticket("p00r-ticket-v1:0x12:00:00").is_err());
    }

    #[test]
    fn the_salt_hides_the_address() {
        let a = Address::repeat_byte(0xaa);
        assert_ne!(commitment(a, B256::repeat_byte(1)), commitment(a, B256::repeat_byte(2)));
        assert_ne!(commitment(a, B256::repeat_byte(1)), commitment(Address::repeat_byte(0xab), B256::repeat_byte(1)));
    }
}
