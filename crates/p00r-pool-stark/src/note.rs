//! Keys, notes, values, the note tree and the data a transaction binds, over BabyBear digests.
//!
//! The same structure as the v0.1 pool (`p00r-pool-circuit::note`), with every BN254 scalar
//! replaced by an 8-element BabyBear digest and the hash by Poseidon2 width 24:
//!
//! ```text
//! pk = h(sk, 0, PK)   nk = h(sk, 0, NK)   P = h(pk, blinding, P)
//! cm = h(av, h(P, rho, R), CM)            nf = h(nk, cm, NF)
//! av = [asset, v0, v1, v2, v3, 0, 0, 0]   value = v0 + v1 2^24 + v2 2^48 + v3 2^72, each vk < 2^24
//! ```
//! A transact output's rho is its input's nullifier with the same index; a deposit's rho is a
//! fresh public nonce the pool refuses twice (PQ13 design record §2.1).

use crate::poseidon2::{h, zero_digest, Digest, F, TAG_CM, TAG_NF, TAG_NK, TAG_NODE, TAG_P, TAG_PK, TAG_R};
use p3_field::{AbstractField, PrimeField32};
use tiny_keccak::{Hasher, Keccak};

/// Values below 2^96 (the pool's uint96 amounts), as four 24-bit limbs.
pub const VALUE_BITS: u32 = 96;
pub const LIMB_BITS: u32 = 24;
pub const LIMBS: usize = 4;

pub fn limbs(value: u128) -> [u32; LIMBS] {
    assert!(value < 1u128 << VALUE_BITS, "value over 2^96");
    core::array::from_fn(|k| ((value >> (LIMB_BITS as usize * k)) & 0xff_ffff) as u32)
}

pub fn limbs_f(value: u128) -> [F; LIMBS] {
    limbs(value).map(F::from_canonical_u32)
}

/// The note's asset-and-value block (one hash input).
pub fn av(asset: u32, value: u128) -> Digest {
    assert!(asset < F::ORDER_U32, "asset id over the field");
    let l = limbs(value);
    let mut d = zero_digest();
    d[0] = F::from_canonical_u32(asset);
    for k in 0..LIMBS {
        d[1 + k] = F::from_canonical_u32(l[k]);
    }
    d
}

/// A spending key and what derives from it.
#[derive(Clone, Copy, Debug)]
pub struct Keys {
    pub sk: Digest,
    pub pk: Digest,
    pub nk: Digest,
}

impl Keys {
    pub fn from_sk(sk: Digest) -> Self {
        Keys {
            sk,
            pk: h(&sk, &zero_digest(), TAG_PK),
            nk: h(&sk, &zero_digest(), TAG_NK),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Note {
    pub asset: u32,
    pub value: u128,
    pub pk: Digest,
    pub blinding: Digest,
    pub rho: Digest,
}

impl Note {
    /// The recipient's part, P = h(pk, blinding).
    pub fn p(&self) -> Digest {
        h(&self.pk, &self.blinding, TAG_P)
    }
    pub fn cm(&self) -> Digest {
        commitment(self.asset, self.value, &self.p(), &self.rho)
    }
    pub fn nullifier(&self, nk: &Digest) -> Digest {
        h(nk, &self.cm(), TAG_NF)
    }
}

pub fn commitment(asset: u32, value: u128, p: &Digest, rho: &Digest) -> Digest {
    h(&av(asset, value), &h(p, rho, TAG_R), TAG_CM)
}

// ------------------------------------------------------------------ tree

/// A membership path through `depth` levels (LeanIMT, as v0.1).
#[derive(Clone, Debug)]
pub struct Path {
    pub siblings: Vec<Digest>,
    /// No sibling at this level: the node passes up unchanged.
    pub empty: Vec<bool>,
    /// The node is the right child: parent = h(sibling, node).
    pub right: Vec<bool>,
}

impl Path {
    pub fn dummy(depth: usize) -> Self {
        Path {
            siblings: vec![zero_digest(); depth],
            empty: vec![true; depth],
            right: vec![false; depth],
        }
    }

    pub fn root_from(&self, leaf: &Digest) -> Digest {
        let mut node = *leaf;
        for l in 0..self.siblings.len() {
            if self.empty[l] {
                continue;
            }
            node = if self.right[l] {
                h(&self.siblings[l], &node, TAG_NODE)
            } else {
                h(&node, &self.siblings[l], TAG_NODE)
            };
        }
        node
    }
}

/// The full lean incremental Merkle tree, as a wallet or an indexer keeps it.
#[derive(Clone, Debug, Default)]
pub struct LeanImt {
    pub leaves: Vec<Digest>,
}

impl LeanImt {
    pub fn insert(&mut self, leaf: Digest) -> usize {
        self.leaves.push(leaf);
        self.leaves.len() - 1
    }

    fn levels(&self) -> Vec<Vec<Digest>> {
        let mut levels = vec![self.leaves.clone()];
        while levels.last().unwrap().len() > 1 {
            let cur = levels.last().unwrap();
            let next = cur
                .chunks(2)
                .map(|c| if c.len() == 2 { h(&c[0], &c[1], TAG_NODE) } else { c[0] })
                .collect();
            levels.push(next);
        }
        levels
    }

    pub fn root(&self) -> Digest {
        if self.leaves.is_empty() {
            return zero_digest();
        }
        self.levels().last().unwrap()[0]
    }

    pub fn path(&self, index: usize, depth: usize) -> Path {
        assert!(index < self.leaves.len());
        let levels = self.levels();
        let mut p = Path { siblings: vec![], empty: vec![], right: vec![] };
        for l in 0..depth {
            let j = index >> l;
            let (sib, empty, right) = match levels.get(l) {
                Some(lv) if j % 2 == 1 => (lv[j - 1], false, true),
                Some(lv) if j + 1 < lv.len() => (lv[j + 1], false, false),
                _ => (zero_digest(), true, false),
            };
            p.siblings.push(sib);
            p.empty.push(empty);
            p.right.push(right);
        }
        assert_eq!(p.root_from(&self.leaves[index]), self.root());
        p
    }
}

/// The on-chain view (the pool's `sideNodes` frontier), counting the hashes the contract pays.
#[derive(Clone, Debug)]
pub struct Frontier {
    pub side: Vec<Digest>,
    pub size: u64,
    pub hashes: u64,
}

impl Frontier {
    pub fn new(depth: usize) -> Self {
        Frontier { side: vec![zero_digest(); depth + 1], size: 0, hashes: 0 }
    }

    pub fn insert(&mut self, leaf: Digest) {
        let i = self.size;
        let mut node = leaf;
        let mut l = 0;
        while (i >> l) & 1 == 1 {
            node = h(&self.side[l], &node, TAG_NODE);
            self.hashes += 1;
            l += 1;
        }
        self.side[l] = node;
        self.size += 1;
    }

    pub fn root(&mut self) -> Digest {
        let mut acc: Option<Digest> = None;
        let n = self.size;
        let mut l = 0;
        while (n >> l) != 0 {
            if (n >> l) & 1 == 1 {
                acc = Some(match acc {
                    None => self.side[l],
                    Some(a) => {
                        self.hashes += 1;
                        h(&self.side[l], &a, TAG_NODE)
                    }
                });
            }
            l += 1;
        }
        acc.unwrap_or_else(zero_digest)
    }
}

// ------------------------------------------------------------------ bound data

pub fn keccak(data: &[u8]) -> [u8; 32] {
    let mut k = Keccak::v256();
    k.update(data);
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    out
}

/// 32 bytes as a digest: eight big-endian u32 words, each reduced mod p (about 247 bits bound).
pub fn bytes_to_digest(b: &[u8; 32]) -> Digest {
    core::array::from_fn(|i| {
        let w = u32::from_be_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]);
        F::from_canonical_u32(w % F::ORDER_U32)
    })
}

/// Data a transaction binds through `extHash` (as v0.1: recipient, relayer, amounts, fee, gas
/// drop, timing, ciphertexts).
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
    pub fn outflow(&self, s: usize) -> u128 {
        self.withdraw[s] + if self.fee_slot as usize == s { self.fee } else { 0 }
    }

    /// keccak256(abi.encode(chainid, pool, recipient, executor, withdraw0, withdraw1, fee,
    /// feeSlot, gasDrop, validAfter, deadline, keccak256(ct0), keccak256(ct1))) as a digest.
    pub fn hash(&self, chain_id: u64, pool: &[u8; 20]) -> Digest {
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
        bytes_to_digest(&keccak(&buf))
    }
}

pub fn digest_from_u64(seed: u64) -> Digest {
    core::array::from_fn(|i| F::from_canonical_u64((seed.wrapping_mul(0x9e37_79b9) + i as u64) % F::ORDER_U32 as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limbs_recompose() {
        for v in [0u128, 1, (1 << 24) - 1, 1 << 24, (1u128 << 96) - 1, 123_456_789_012_345_678_901] {
            let l = limbs(v);
            let back: u128 = (0..LIMBS).map(|k| (l[k] as u128) << (24 * k)).sum();
            assert_eq!(back, v);
            assert!(l.iter().all(|x| *x < 1 << 24));
        }
    }

    #[test]
    fn frontier_root_equals_full_tree_root() {
        let mut t = LeanImt::default();
        let mut f = Frontier::new(24);
        assert_eq!(f.root(), t.root());
        for i in 0..40u64 {
            let leaf = digest_from_u64(1000 + i);
            t.insert(leaf);
            f.insert(leaf);
            assert_eq!(f.root(), t.root(), "size {}", i + 1);
            for j in [0, i as usize / 2, i as usize] {
                let p = t.path(j, 24);
                assert_eq!(p.root_from(&t.leaves[j]), t.root());
            }
        }
    }
}
