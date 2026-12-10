//! Keys, notes, commitments, nullifiers, and the public data a transaction binds.

use crate::hash::{h, TAG_CM, TAG_NF, TAG_NK, TAG_P, TAG_PK, TAG_R};
use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField, Zero};
use tiny_keccak::{Hasher, Keccak};

/// Note values are below 2^96 (79 billion ETH in wei); asset ids below 2^32.
pub const VALUE_BITS: usize = 96;
pub const ASSET_BITS: usize = 32;

pub fn pow2(n: u32) -> Fr {
    use ark_ff::Field;
    Fr::from(2u64).pow([n as u64])
}

/// A spending key and what derives from it. `pk` goes into notes; `nk` makes nullifiers.
/// (pk, nk) is a full viewing key: it finds spends but cannot spend (that needs `sk`).
#[derive(Clone, Copy, Debug)]
pub struct Keys {
    pub sk: Fr,
    pub pk: Fr,
    pub nk: Fr,
}

impl Keys {
    pub fn from_sk(sk: Fr) -> Self {
        Keys {
            sk,
            pk: h(sk, Fr::zero(), TAG_PK),
            nk: h(sk, Fr::zero(), TAG_NK),
        }
    }
}

/// A shielded note. `rho` makes its commitment unique: the leaf index for a deposit (set by
/// the contract), the nullifier of input j for output j of a transaction (set by the circuit).
#[derive(Clone, Copy, Debug)]
pub struct Note {
    pub asset: u32,
    pub value: u128,
    pub pk: Fr,
    pub blinding: Fr,
    pub rho: Fr,
}

impl Note {
    /// asset * 2^96 + value: one field element.
    pub fn av(&self) -> Fr {
        av(self.asset, self.value)
    }
    /// The recipient's part, P = h(pk, blinding): all a sender (or depositor) needs.
    pub fn p(&self) -> Fr {
        h(self.pk, self.blinding, TAG_P)
    }
    pub fn cm(&self) -> Fr {
        commitment(self.asset, self.value, self.p(), self.rho)
    }
    pub fn nullifier(&self, nk: Fr) -> Fr {
        h(nk, self.cm(), TAG_NF)
    }
}

pub fn av(asset: u32, value: u128) -> Fr {
    assert!(value < (1u128 << VALUE_BITS));
    Fr::from(asset) * pow2(VALUE_BITS as u32) + Fr::from(value)
}

/// cm = h(av, h(P, rho, R), CM): the pool computes exactly this for a deposit.
pub fn commitment(asset: u32, value: u128, p: Fr, rho: Fr) -> Fr {
    h(av(asset, value), h(p, rho, TAG_R), TAG_CM)
}

/// A public slot: pa * 2^128 + (2^127 - out), where `out` leaves the pool in asset `pa`
/// (0 and asset 0 when nothing leaves through this slot).
pub fn slot(asset_public: u32, out: u128) -> Fr {
    assert!(out < (1u128 << 127));
    Fr::from(asset_public) * pow2(128) + (pow2(127) - Fr::from(out))
}

/// Data the proof binds through `extHash` (recipient, relayer, fee, gas drop, timing, ciphertexts).
#[derive(Clone, Debug, Default)]
pub struct ExtData {
    pub recipient: [u8; 20],
    pub executor: [u8; 20],
    pub withdraw: [u128; 2],
    pub fee: u128,
    pub fee_slot: u8,
    pub gas_drop: u128,
    pub valid_after: u64,
    pub deadline: u64,
    pub ciphertext: [Vec<u8>; 2],
}

pub fn keccak(data: &[u8]) -> [u8; 32] {
    let mut k = Keccak::v256();
    k.update(data);
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    out
}

fn word_u128(x: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&x.to_be_bytes());
    w
}

fn word_addr(a: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

impl ExtData {
    /// The slot outflows: withdraw[s] + fee if s is the fee slot.
    pub fn outflow(&self, s: usize) -> u128 {
        self.withdraw[s]
            + if self.fee_slot as usize == s {
                self.fee
            } else {
                0
            }
    }

    /// uint256(keccak256(abi.encode(chainid, pool, recipient, executor, withdraw0, withdraw1, fee,
    /// feeSlot, gasDrop, validAfter, deadline, keccak256(ct0), keccak256(ct1)))) % r
    pub fn hash(&self, chain_id: u64, pool: &[u8; 20]) -> Fr {
        let mut buf = Vec::with_capacity(13 * 32);
        for w in [
            word_u128(chain_id as u128),
            word_addr(pool),
            word_addr(&self.recipient),
            word_addr(&self.executor),
            word_u128(self.withdraw[0]),
            word_u128(self.withdraw[1]),
            word_u128(self.fee),
            word_u128(self.fee_slot as u128),
            word_u128(self.gas_drop),
            word_u128(self.valid_after as u128),
            word_u128(self.deadline as u128),
            keccak(&self.ciphertext[0]),
            keccak(&self.ciphertext[1]),
        ] {
            buf.extend_from_slice(&w);
        }
        Fr::from_be_bytes_mod_order(&keccak(&buf))
    }
}

/// Big-endian 0x-hex of a field element.
pub fn fr_hex(x: &Fr) -> String {
    let b = x.into_bigint().to_bytes_be();
    format!(
        "0x{}",
        b.iter().map(|v| format!("{v:02x}")).collect::<String>()
    )
}
