//! Keccak-256 for the Merkle trees, in the byte layout the EVM hashes cheaply.
//!
//! A leaf is `keccak256` of its row's field elements, each as a 4-byte **big-endian** canonical
//! `u32`, concatenated (so a row of `w` elements is `4w` bytes of calldata, hashed as it lies).
//! An inner node is `keccak256(left || right)` over two 32-byte digests. Plonky3's own
//! `SerializingHasher32` writes little-endian words; big-endian is what `calldataload` and `shr`
//! read without a byte swap, so this crate defines its own hasher instead of adding `p3-keccak`.

use p3_baby_bear::BabyBear;
use p3_field::PrimeField32;
use p3_symmetric::{CryptographicHasher, PseudoCompressionFunction};
use tiny_keccak::{Hasher, Keccak};

/// `keccak256(bytes)`.
pub fn keccak256(bytes: &[u8]) -> [u8; 32] {
    let mut k = Keccak::v256();
    k.update(bytes);
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    out
}

/// Leaf hash: Keccak-256 over the big-endian canonical words of a row.
#[derive(Clone, Copy, Debug, Default)]
pub struct KeccakRowHash;

impl CryptographicHasher<BabyBear, [u8; 32]> for KeccakRowHash {
    fn hash_iter<I>(&self, input: I) -> [u8; 32]
    where
        I: IntoIterator<Item = BabyBear>,
    {
        let mut k = Keccak::v256();
        for x in input {
            k.update(&x.as_canonical_u32().to_be_bytes());
        }
        let mut out = [0u8; 32];
        k.finalize(&mut out);
        out
    }
}

/// Inner node: Keccak-256 of the two children's digests.
#[derive(Clone, Copy, Debug, Default)]
pub struct KeccakCompress;

impl PseudoCompressionFunction<[u8; 32], 2> for KeccakCompress {
    fn compress(&self, input: [[u8; 32]; 2]) -> [u8; 32] {
        let mut k = Keccak::v256();
        k.update(&input[0]);
        k.update(&input[1]);
        let mut out = [0u8; 32];
        k.finalize(&mut out);
        out
    }
}
