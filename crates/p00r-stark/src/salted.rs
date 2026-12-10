//! `SaltedMmcs`: a hiding Merkle commitment for the zero-knowledge proofs ([`crate::zk`]).
//!
//! The same Keccak-256 tree as [`crate::hash`] with one change: every leaf hashes its row's words
//! followed by [`SALT_ELEMS`] salt words, `leaf = keccak256(row_be || salt_be)`, and an opening
//! carries the salt next to the row. A Merkle path then shows a sibling's digest without that
//! digest being a function of the sibling's row alone, so an unopened row stays hidden even when
//! it has little entropy (the hiding commitment of Ben-Sasson, Chiesa and Spooner, "Interactive
//! Oracle Proofs", TCC 2016-B, §6; Plonky3's later `MerkleTreeHidingMmcs` does the same).
//!
//! The salts come from a 256-bit seed the prover draws from its random source:
//! `salt = keccak256("p00r-stark/salt" || seed || tree || leaf)`, read as four 64-bit big-endian
//! words, each reduced mod p (four elements, about 124 bits). `tree` counts the commitments made
//! with one `SaltedMmcs`, so two trees never share a salt. A verifier's `SaltedMmcs` has no seed
//! and only checks.
//!
//! Restriction: every matrix in one commitment has the same height (the uni-STARK rounds do), so a
//! leaf is the concatenation of the rows at one index; `verify_batch` refuses mixed heights.
//!
//! **Words as sent** (audit v0.12 R-C-L1). The on-chain verifier hashes a leaf's words exactly as
//! the calldata carries them and reduces them mod p only to compute with them; it does not check
//! them below p. So a prover may build its tree over a word `v + p` (any u32 whose residue is the
//! opened value) and the contract accepts the opening. A verifier made with
//! [`SaltedMmcs::verifier_raw`] accepts the same set: for a leaf it has the sent words of, it
//! checks that each reduces to the opened value and hashes the words as sent.
//! [`SaltedMmcs::prover_twin`] is that prover (tests and the differential corpus only).

use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use p3_baby_bear::BabyBear;
use p3_commit::Mmcs;
use p3_field::{AbstractField, PrimeField32};
use p3_matrix::{Dimensions, Matrix};
use p3_symmetric::Hash;
use tiny_keccak::{Hasher, Keccak};

use crate::hash::keccak256;

/// Salt words per leaf.
pub const SALT_ELEMS: usize = 4;

/// The salt's domain separator.
pub const SALT_DOMAIN: &[u8] = b"p00r-stark/salt";

type Digest = [u8; 32];

/// Which committed words a [`SaltedMmcs::prover_twin`] writes as `v + p`: `(tree, leaf, word)`,
/// with `tree` 0 the trace and 1 the quotient round of a proof, `word` the position in the leaf
/// (the rows' words in order, then the salt words).
pub type TwinRule = fn(u64, u64, usize) -> bool;

/// The words of opened leaves as the calldata sent them, by `(root, leaf index)`: the rows' words
/// in order, then the salt words. Only leaves with a word at or above p need an entry.
pub type RawLeaves = std::collections::HashMap<(Digest, usize), Vec<u32>>;

#[derive(Clone, Debug)]
pub struct SaltedMmcs {
    seed: Option<[u8; 32]>,
    trees: Arc<AtomicU64>,
    twin: Option<TwinRule>,
    raw: Option<Arc<RawLeaves>>,
}

impl SaltedMmcs {
    /// A prover's: salts derived from `seed` (256 bits from the prover's random source).
    pub fn prover(seed: [u8; 32]) -> Self {
        Self { seed: Some(seed), trees: Arc::new(AtomicU64::new(0)), twin: None, raw: None }
    }

    /// A verifier's: commits nothing, checks openings.
    pub fn verifier() -> Self {
        Self { seed: None, trees: Arc::new(AtomicU64::new(0)), twin: None, raw: None }
    }

    /// A verifier's that takes the sent words of the leaves in `raw` (the calldata reader's,
    /// [`crate::calldata::read_calldata_zk`]): such a leaf verifies if each word reduces mod p to
    /// the opened value (or salt) and the words as sent hash to the path's leaf, as on chain.
    pub fn verifier_raw(raw: RawLeaves) -> Self {
        Self { seed: None, trees: Arc::new(AtomicU64::new(0)), twin: None, raw: Some(Arc::new(raw)) }
    }

    /// TEST ONLY (audit v0.12 R-C-L1): a misbehaving prover that commits each word `rule` picks as
    /// `v + p` instead of `v` (a second encoding of the same element). Its openings carry the
    /// canonical values; [`crate::calldata::twin_words`] writes the committed words into the
    /// calldata. No soundness use: the proof states the same, with other bytes.
    pub fn prover_twin(seed: [u8; 32], rule: TwinRule) -> Self {
        Self { seed: Some(seed), trees: Arc::new(AtomicU64::new(0)), twin: Some(rule), raw: None }
    }

    fn salt(seed: &[u8; 32], tree: u64, leaf: u64) -> [BabyBear; SALT_ELEMS] {
        let mut k = Keccak::v256();
        k.update(SALT_DOMAIN);
        k.update(seed);
        k.update(&tree.to_be_bytes());
        k.update(&leaf.to_be_bytes());
        let mut out = [0u8; 32];
        k.finalize(&mut out);
        core::array::from_fn(|i| {
            let w = u64::from_be_bytes(out[8 * i..8 * i + 8].try_into().expect("8 bytes"));
            BabyBear::from_canonical_u64(w % BabyBear::ORDER_U32 as u64)
        })
    }
}

/// `keccak256` over big-endian u32 words as given (a leaf as the on-chain verifier hashes it).
pub fn raw_leaf(words: &[u32]) -> Digest {
    let mut k = Keccak::v256();
    for x in words {
        k.update(&x.to_be_bytes());
    }
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    out
}

/// `keccak256` over big-endian words of `rows` (in order), then the salt.
pub fn salted_leaf<'a>(rows: impl IntoIterator<Item = &'a [BabyBear]>, salt: &[BabyBear]) -> Digest {
    let mut k = Keccak::v256();
    for row in rows {
        for x in row {
            k.update(&x.as_canonical_u32().to_be_bytes());
        }
    }
    for x in salt {
        k.update(&x.as_canonical_u32().to_be_bytes());
    }
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    out
}

fn compress(l: &Digest, r: &Digest) -> Digest {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(l);
    b[32..].copy_from_slice(r);
    keccak256(&b)
}

/// The committed matrices, their salts and every layer of the tree (layer 0: the leaves).
#[derive(Clone)]
pub struct SaltedTree<M> {
    pub mats: Vec<M>,
    pub salts: Vec<[BabyBear; SALT_ELEMS]>,
    pub layers: Vec<Vec<Digest>>,
}

/// An opening's proof: the leaf's salt, then the Merkle path (siblings, leaf level first).
pub type SaltedProof = (Vec<BabyBear>, Vec<Digest>);

impl Mmcs<BabyBear> for SaltedMmcs {
    type ProverData<M> = SaltedTree<M>;
    type Commitment = Hash<BabyBear, u8, 32>;
    type Proof = SaltedProof;
    type Error = ();

    fn commit<M: Matrix<BabyBear>>(&self, inputs: Vec<M>) -> (Self::Commitment, Self::ProverData<M>) {
        let seed = self.seed.expect("a verifier's SaltedMmcs does not commit");
        let tree = self.trees.fetch_add(1, Ordering::SeqCst);
        assert!(!inputs.is_empty());
        let h = inputs[0].height();
        assert!(h.is_power_of_two(), "a power-of-two height");
        assert!(inputs.iter().all(|m| m.height() == h), "SaltedMmcs: one height per commitment");
        let salts: Vec<[BabyBear; SALT_ELEMS]> = (0..h as u64).map(|i| Self::salt(&seed, tree, i)).collect();
        let leaves: Vec<Digest> = (0..h)
            .map(|i| {
                let rows: Vec<Vec<BabyBear>> = inputs.iter().map(|m| m.row(i).collect()).collect();
                match self.twin {
                    None => salted_leaf(rows.iter().map(|r| r.as_slice()), &salts[i]),
                    Some(rule) => {
                        let words: Vec<u32> = rows
                            .iter()
                            .flatten()
                            .chain(salts[i].iter())
                            .enumerate()
                            .map(|(w, x)| x.as_canonical_u32() + if rule(tree, i as u64, w) { BabyBear::ORDER_U32 } else { 0 })
                            .collect();
                        raw_leaf(&words)
                    }
                }
            })
            .collect();
        let mut layers = vec![leaves];
        while layers.last().expect("a layer").len() > 1 {
            let prev = layers.last().expect("a layer");
            let next: Vec<Digest> = prev.chunks(2).map(|p| compress(&p[0], &p[1])).collect();
            layers.push(next);
        }
        let root = layers.last().expect("the root")[0];
        (root.into(), SaltedTree { mats: inputs, salts, layers })
    }

    fn open_batch<M: Matrix<BabyBear>>(&self, index: usize, data: &Self::ProverData<M>) -> (Vec<Vec<BabyBear>>, Self::Proof) {
        let rows = data.mats.iter().map(|m| m.row(index).collect()).collect();
        let depth = data.layers.len() - 1;
        let path = (0..depth).map(|i| data.layers[i][(index >> i) ^ 1]).collect();
        (rows, (data.salts[index].to_vec(), path))
    }

    fn get_matrices<'a, M: Matrix<BabyBear>>(&self, data: &'a Self::ProverData<M>) -> Vec<&'a M> {
        data.mats.iter().collect()
    }

    fn verify_batch(
        &self,
        commit: &Self::Commitment,
        dimensions: &[Dimensions],
        mut index: usize,
        opened_values: &[Vec<BabyBear>],
        proof: &Self::Proof,
    ) -> Result<(), Self::Error> {
        let (salt, path) = proof;
        if dimensions.is_empty() || opened_values.len() != dimensions.len() || salt.len() != SALT_ELEMS {
            return Err(());
        }
        let h = dimensions[0].height;
        if !h.is_power_of_two() || dimensions.iter().any(|d| d.height != h) || path.len() != h.trailing_zeros() as usize {
            return Err(());
        }
        let root: Digest = (*commit).into();
        let sent = self.raw.as_ref().and_then(|m| m.get(&(root, index)));
        let mut node = match sent {
            None => salted_leaf(opened_values.iter().map(|r| r.as_slice()), salt),
            Some(words) => {
                // The words as sent: each must reduce to the opened value, then hash as sent.
                let vals: Vec<&BabyBear> = opened_values.iter().flatten().chain(salt.iter()).collect();
                if words.len() != vals.len() || words.iter().zip(&vals).any(|(w, v)| w % BabyBear::ORDER_U32 != v.as_canonical_u32()) {
                    return Err(());
                }
                raw_leaf(words)
            }
        };
        for sib in path {
            node = if index & 1 == 0 { compress(&node, sib) } else { compress(sib, &node) };
            index >>= 1;
        }
        if node == root {
            Ok(())
        } else {
            Err(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_matrix::dense::RowMajorMatrix;

    #[test]
    fn openings_verify_and_a_changed_salt_or_row_does_not() {
        let m = RowMajorMatrix::new((0..64u32).map(BabyBear::from_canonical_u32).collect(), 4);
        let mmcs = SaltedMmcs::prover([7u8; 32]);
        let (root, data) = mmcs.commit(vec![m]);
        let v = SaltedMmcs::verifier();
        let dims = [Dimensions { width: 0, height: 16 }];
        for i in 0..16 {
            let (rows, proof) = mmcs.open_batch(i, &data);
            assert!(v.verify_batch(&root, &dims, i, &rows, &proof).is_ok());
            let mut bad = proof.clone();
            bad.0[0] += BabyBear::one();
            assert!(v.verify_batch(&root, &dims, i, &rows, &bad).is_err());
            let mut rows2 = rows.clone();
            rows2[0][0] += BabyBear::one();
            assert!(v.verify_batch(&root, &dims, i, &rows2, &proof).is_err());
        }
        // Two commitments to the same matrix differ (another tree counter, other salts).
        let m2 = RowMajorMatrix::new((0..64u32).map(BabyBear::from_canonical_u32).collect(), 4);
        assert_ne!(mmcs.commit(vec![m2]).0, root);
    }
}
