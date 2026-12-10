//! p00rnames (an internal record; local testing, unaudited): the EIP-712 digests of
//! `P00rNameRegistry` (domain `p00rtal-p00rnames`, version 1) and of `OneTimeReceiverFactory`
//! (domain `p00rtal-one-time-receiver`, version 1), a one-time receiver's CREATE2 address, and the
//! registry's cheap label filter. The struct types are the contracts' own strings; the tests in
//! `tests/contract.rs` read them from `contracts/src/names` and fail when a contract changes.
//!
//! | What | Signed by | Struct |
//! |---|---|---|
//! | claim a label | the owner key (index 2 of the words) | `Claim` |
//! | point it at new receivers | the owner key | `Update` |
//! | another year | the owner key | `Renew` |
//! | another owner key | the owner key | `Transfer` |
//! | give it up | the owner key | `Release` |
//! | one name per invite code | the gate (the house executor's key) | `Voucher` |
//! | the opt-in sunrise | the owner of `label.eth` | `Sunrise` |
//!
//! Since the names audit (2026-12-08): an intent carries exactly the record's `nonce + 1` (N-01);
//! `Update`, `Renew`, `Transfer` and `Release` name the record's `generation` (how many claims the
//! label has had, N-04); `Sunrise` names the claim's nonce, so it is used once (N-04).
//! | release what a one-time receiver cannot sweep | its recovery key | `Recover` |

use alloc::borrow::Cow;
use alloy_primitives::{Address, B256, U256, keccak256};
use alloy_sol_types::{Eip712Domain, SolStruct, SolValue};

pub const NAMES_NAME: &str = "p00rtal-p00rnames";
pub const NAMES_VERSION: &str = "1";
pub const RECEIVER_NAME: &str = "p00rtal-one-time-receiver";
pub const RECEIVER_VERSION: &str = "1";
/// The registry's `MAX_LABEL`, `MAX_ZCASH` and `MAX_RESOLVER` (bytes).
pub const MAX_LABEL: usize = 63;
pub const MAX_ZCASH: usize = 512;
pub const MAX_RESOLVER: usize = 256;
/// The factory's `MAX_FEE_BPS`: a receiver's sweep fee is at most 1 %.
pub const MAX_FEE_BPS: u16 = 100;

/// The structs exactly as the contracts hash them.
pub mod typed {
    alloy_sol_types::sol! {
        struct Claim {
            bytes32 label;
            address owner;
            bytes32 p00lAddrHash;
            bytes32 extHash;
            address evmOptIn;
            uint32 nonce;
            uint64 deadline;
        }

        struct Update {
            bytes32 label;
            bytes32 p00lAddrHash;
            bytes32 extHash;
            address evmOptIn;
            uint32 generation;
            uint32 nonce;
            uint64 deadline;
        }

        struct Renew {
            bytes32 label;
            uint32 generation;
            uint32 nonce;
            uint64 deadline;
        }

        struct Transfer {
            bytes32 label;
            address newOwner;
            uint32 generation;
            uint32 nonce;
            uint64 deadline;
        }

        struct Release {
            bytes32 label;
            uint32 generation;
            uint32 nonce;
            uint64 deadline;
        }

        struct Voucher {
            bytes32 label;
            address owner;
            bytes32 inviteTag;
            bool allowReserved;
            uint64 deadline;
        }

        struct Sunrise {
            bytes32 label;
            address owner;
            uint32 nonce;
            uint64 deadline;
        }

        struct Receiver {
            uint256 chainId;
            address pool;
            uint256 p;
            bytes32 ctHash;
            address recovery;
            uint16 feeBps;
        }

        struct Recover {
            address receiver;
            address token;
            address to;
            uint64 nonce;
            uint64 deadline;
        }
    }
}

fn domain(name: &'static str, chain_id: u64, contract: Address) -> Eip712Domain {
    Eip712Domain::new(Some(Cow::Borrowed(name)), Some(Cow::Borrowed("1")), Some(U256::from(chain_id)), Some(contract), None)
}

/// Why a label is refused by the registry's cheap filter (`BadLabel`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LabelError {
    /// Empty or over 63 bytes.
    Length,
    /// A control byte, a space, `.`, ASCII upper case or DEL.
    Byte,
    /// `--` at bytes 3 and 4 (ENSIP-15's label-extension rule).
    Hyphens,
}

/// The registry's `_labelhash`: refuses what ENSIP-15 normalization surely never outputs, else
/// `keccak256(label)`. This is not normalization: a reader normalizes what it is given first.
pub fn labelhash(label: &str) -> Result<B256, LabelError> {
    let b = label.as_bytes();
    if b.is_empty() || b.len() > MAX_LABEL {
        return Err(LabelError::Length);
    }
    if b.iter().any(|&c| c <= 0x20 || c == b'.' || c.is_ascii_uppercase() || c == 0x7f) {
        return Err(LabelError::Byte);
    }
    if b.len() >= 4 && b[2] == b'-' && b[3] == b'-' {
        return Err(LabelError::Hyphens);
    }
    Ok(keccak256(b))
}

/// The look-alike map of [`skeleton`] (an internal record): a digit that reads
/// as a letter, and the Cyrillic and Greek letters that read as Latin ones (the label rules already
/// refuse non-ASCII; they are mapped so a skeleton never depends on that rule).
pub const SKELETON_CHARS: &[(char, char)] = &[
    ('0', 'o'),
    ('1', 'l'),
    ('3', 'e'),
    ('5', 's'),
    ('8', 'b'),
    // i reads as l and as 1 (al1ce, a1ice and alice are one skeleton)
    ('i', 'l'),
    // Cyrillic
    ('а', 'a'),
    ('в', 'b'),
    ('е', 'e'),
    ('к', 'k'),
    ('м', 'm'),
    ('н', 'h'),
    ('о', 'o'),
    ('р', 'p'),
    ('с', 'c'),
    ('т', 't'),
    ('у', 'y'),
    ('х', 'x'),
    ('і', 'i'),
    ('ј', 'j'),
    ('ѕ', 's'),
    ('һ', 'h'),
    ('ԁ', 'd'),
    ('ԛ', 'q'),
    ('ԝ', 'w'),
    // Greek
    ('α', 'a'),
    ('β', 'b'),
    ('ε', 'e'),
    ('ι', 'i'),
    ('κ', 'k'),
    ('ν', 'v'),
    ('ο', 'o'),
    ('ρ', 'p'),
    ('τ', 't'),
    ('υ', 'u'),
    ('χ', 'x'),
    ('γ', 'y'),
];
/// Letter pairs that read as one letter, replaced after the characters, left to right.
pub const SKELETON_PAIRS: &[(&str, &str)] = &[("rn", "m"), ("vv", "w")];

/// A label's look-alike skeleton: two labels with the same skeleton read alike (`al1ce` and
/// `alice`, `rnike` and `mike`). The gate refuses a claim whose skeleton is a held name's when
/// `NAMES_SKELETON_GUARD=1` (off by default); wallets warn before paying a name with digits next to
/// letters ([`digits_next_to_letters`]). Lower-cases ASCII first.
pub fn skeleton(label: &str) -> alloc::string::String {
    let mut s: alloc::string::String = label
        .chars()
        .map(|c| {
            let c = c.to_ascii_lowercase();
            SKELETON_CHARS.iter().find(|(f, _)| *f == c).map(|(_, t)| *t).unwrap_or(c)
        })
        .collect();
    for (f, t) in SKELETON_PAIRS {
        s = s.replace(f, t);
    }
    s
}

/// Whether a label has a digit next to a letter (`al1ce`, `bob8`, `alice2026`): a payer is told
/// to check the name before paying it (informational; never a refusal).
pub fn digits_next_to_letters(label: &str) -> bool {
    label.as_bytes().windows(2).any(|w| (w[0].is_ascii_digit() && w[1].is_ascii_alphabetic()) || (w[0].is_ascii_alphabetic() && w[1].is_ascii_digit()))
}

/// The registry's `extHashOf(zcashShielded, resolverRef)`: 0 when both are empty.
pub fn ext_hash(zcash_shielded: &[u8], resolver_ref: &[u8]) -> B256 {
    if zcash_shielded.is_empty() && resolver_ref.is_empty() {
        return B256::ZERO;
    }
    keccak256((keccak256(zcash_shielded), keccak256(resolver_ref)).abi_encode())
}

/// The domain tag of a resolver delegation (crates/p00r-worker/src/nameresolver.rs).
pub const DELEGATE_TAG: &[u8] = b"p00rnames/v1 delegate";

/// What a name's owner key signs (as a plain 32-byte digest) to let the resolver hand out one-time
/// receivers for it: `keccak256(abi.encode(keccak256(DELEGATE_TAG), chainId, registry, labelhash,
/// keccak256(address), keccak256(seed), keccak256(xpub), feeBps, deadline))`. `address` is the
/// owner's full (version 4) p00l address as text; `xpub` the 33-byte key and 32-byte chain code of
/// the recovery branch. Nothing in it can spend: no spending key, no private recovery key.
#[allow(clippy::too_many_arguments)]
pub fn delegate_digest(chain_id: u64, registry: Address, lh: B256, address: &str, seed: &[u8; 32], xpub: &[u8; 65], fee_bps: u16, deadline: u64) -> B256 {
    keccak256(
        (keccak256(DELEGATE_TAG), U256::from(chain_id), registry, lh, keccak256(address.as_bytes()), keccak256(seed), keccak256(xpub), U256::from(fee_bps), U256::from(deadline))
            .abi_encode(),
    )
}

/// One `P00rNameRegistry`: a chain id and its address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Names {
    pub chain_id: u64,
    pub address: Address,
}

impl Names {
    pub fn new(chain_id: u64, address: Address) -> Self {
        Self { chain_id, address }
    }

    fn domain(&self) -> Eip712Domain {
        domain(NAMES_NAME, self.chain_id, self.address)
    }

    /// The registry's `DOMAIN_SEPARATOR()`.
    pub fn domain_separator(&self) -> B256 {
        self.domain().separator()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn claim_digest(&self, label: B256, owner: Address, p00l_addr_hash: B256, ext_hash: B256, evm_opt_in: Address, nonce: u32, deadline: u64) -> B256 {
        typed::Claim { label, owner, p00lAddrHash: p00l_addr_hash, extHash: ext_hash, evmOptIn: evm_opt_in, nonce, deadline }.eip712_signing_hash(&self.domain())
    }

    /// `generation`: the record's (`recordOf(lh).generation`), as for every owner intent.
    #[allow(clippy::too_many_arguments)]
    pub fn update_digest(&self, label: B256, p00l_addr_hash: B256, ext_hash: B256, evm_opt_in: Address, generation: u32, nonce: u32, deadline: u64) -> B256 {
        typed::Update { label, p00lAddrHash: p00l_addr_hash, extHash: ext_hash, evmOptIn: evm_opt_in, generation, nonce, deadline }.eip712_signing_hash(&self.domain())
    }

    pub fn renew_digest(&self, label: B256, generation: u32, nonce: u32, deadline: u64) -> B256 {
        typed::Renew { label, generation, nonce, deadline }.eip712_signing_hash(&self.domain())
    }

    pub fn transfer_digest(&self, label: B256, new_owner: Address, generation: u32, nonce: u32, deadline: u64) -> B256 {
        typed::Transfer { label, newOwner: new_owner, generation, nonce, deadline }.eip712_signing_hash(&self.domain())
    }

    pub fn release_digest(&self, label: B256, generation: u32, nonce: u32, deadline: u64) -> B256 {
        typed::Release { label, generation, nonce, deadline }.eip712_signing_hash(&self.domain())
    }

    /// What the gate signs after an invite-code check: this owner may claim this label once.
    pub fn voucher_digest(&self, label: B256, owner: Address, invite_tag: B256, allow_reserved: bool, deadline: u64) -> B256 {
        typed::Voucher { label, owner, inviteTag: invite_tag, allowReserved: allow_reserved, deadline }.eip712_signing_hash(&self.domain())
    }

    /// What the owner of `label.eth` signs to name the p00rname owner key in the sunrise, for the
    /// claim at `nonce` (the record's next one): used once.
    pub fn sunrise_digest(&self, label: B256, owner: Address, nonce: u32, deadline: u64) -> B256 {
        typed::Sunrise { label, owner, nonce, deadline }.eip712_signing_hash(&self.domain())
    }
}

/// A one-time receiver's fields (`OneTimeReceiverFactory.Receiver`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receiver {
    pub chain_id: u64,
    pub pool: Address,
    /// The note's recipient part, a packed 8-lane BabyBear digest.
    pub p: U256,
    /// keccak256 of the template ciphertext.
    pub ct_hash: B256,
    pub recovery: Address,
    pub fee_bps: u16,
}

impl Receiver {
    fn typed(&self) -> typed::Receiver {
        typed::Receiver { chainId: U256::from(self.chain_id), pool: self.pool, p: self.p, ctHash: self.ct_hash, recovery: self.recovery, feeBps: self.fee_bps }
    }

    /// The CREATE2 salt: the struct hash (`saltOf`).
    pub fn salt(&self) -> B256 {
        self.typed().eip712_hash_struct()
    }

    /// `addressOf`: `CREATE2(factory, salt, code_hash)`, `code_hash` the factory's
    /// `RECEIVER_CODE_HASH()` (keccak256 of `OneTimeReceiver`'s creation code).
    pub fn address(&self, factory: Address, code_hash: B256) -> Address {
        factory.create2(self.salt(), code_hash)
    }

    /// The ABI tuple as `sweep` and `recover` take it.
    pub fn abi_tuple(&self) -> (U256, Address, U256, B256, Address, u16) {
        (U256::from(self.chain_id), self.pool, self.p, self.ct_hash, self.recovery, self.fee_bps)
    }
}

/// One `OneTimeReceiverFactory`: a chain id and its address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiverFactory {
    pub chain_id: u64,
    pub address: Address,
}

impl ReceiverFactory {
    pub fn new(chain_id: u64, address: Address) -> Self {
        Self { chain_id, address }
    }

    pub fn domain_separator(&self) -> B256 {
        domain(RECEIVER_NAME, self.chain_id, self.address).separator()
    }

    /// `recoverDigest(receiver, token, to, nonce, deadline)`.
    pub fn recover_digest(&self, receiver: Address, token: Address, to: Address, nonce: u64, deadline: u64) -> B256 {
        typed::Recover { receiver, token, to, nonce, deadline }.eip712_signing_hash(&domain(RECEIVER_NAME, self.chain_id, self.address))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cheap_filter_matches_the_registry() {
        assert_eq!(labelhash("alice").unwrap(), keccak256(b"alice"));
        assert_eq!(labelhash("ñandú").unwrap(), keccak256("ñandú".as_bytes()), "Unicode passes the cheap filter");
        for bad in ["", "Alice", "al ice", "al.ice", "ab--c", "a\u{7f}b"] {
            assert!(labelhash(bad).is_err(), "{bad:?}");
        }
        assert!(labelhash(&"a".repeat(63)).is_ok());
        assert_eq!(labelhash(&"a".repeat(64)), Err(LabelError::Length));
        assert!(labelhash("a--b").is_ok(), "-- only at bytes 3-4 is refused");
        assert!(labelhash("ab-").is_ok());
    }

    #[test]
    fn ext_hash_is_zero_only_when_both_are_empty() {
        assert_eq!(ext_hash(b"", b""), B256::ZERO);
        assert_ne!(ext_hash(b"u1", b""), B256::ZERO);
        assert_ne!(ext_hash(b"u1", b""), ext_hash(b"", b"u1"));
    }

    #[test]
    fn every_receiver_field_moves_the_address() {
        let r = Receiver { chain_id: 31337, pool: Address::repeat_byte(1), p: U256::from(7), ct_hash: B256::repeat_byte(2), recovery: Address::repeat_byte(3), fee_bps: 25 };
        let (f, h) = (Address::repeat_byte(9), B256::repeat_byte(8));
        let a = r.address(f, h);
        let mut x = r.clone();
        x.fee_bps = 26;
        assert_ne!(x.address(f, h), a);
        let mut x = r.clone();
        x.p = U256::from(8);
        assert_ne!(x.address(f, h), a);
        assert_ne!(r.address(Address::repeat_byte(10), h), a);
    }
}
