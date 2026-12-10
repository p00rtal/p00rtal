//! The note tree: a lean incremental Merkle tree (LeanIMT), no zero hashes.
//!
//! A parent is `h(left, right, TAG_NODE)`; a node without a right sibling is passed up unchanged.
//! The on-chain pool keeps only the roots of the complete subtrees on the right frontier
//! (`Frontier`), one per set bit of the size, and folds them into the root. Both views give the
//! same root (tested), so a wallet can build paths from the full leaf list.

use crate::hash::{h, TAG_NODE};
use ark_bn254::Fr;
use ark_ff::Zero;

/// A membership path through `depth` levels (the circuit's fixed depth).
#[derive(Clone, Debug)]
pub struct Path {
    pub siblings: Vec<Fr>,
    /// No sibling at this level: the node passes up unchanged.
    pub empty: Vec<bool>,
    /// The node is the right child: parent = h(sibling, node).
    pub right: Vec<bool>,
}

impl Path {
    /// A path for a dummy (zero-value) input: never checked against the root.
    pub fn dummy(depth: usize) -> Self {
        Path {
            siblings: vec![Fr::zero(); depth],
            empty: vec![true; depth],
            right: vec![false; depth],
        }
    }

    /// Walks the path from `leaf` and returns the root it implies.
    pub fn root_from(&self, leaf: Fr) -> Fr {
        let mut node = leaf;
        for l in 0..self.siblings.len() {
            if self.empty[l] {
                continue;
            }
            node = if self.right[l] {
                h(self.siblings[l], node, TAG_NODE)
            } else {
                h(node, self.siblings[l], TAG_NODE)
            };
        }
        node
    }
}

/// The full tree, as a wallet or indexer keeps it.
#[derive(Clone, Debug, Default)]
pub struct LeanImt {
    pub leaves: Vec<Fr>,
}

impl LeanImt {
    pub fn insert(&mut self, leaf: Fr) -> usize {
        self.leaves.push(leaf);
        self.leaves.len() - 1
    }

    fn levels(&self) -> Vec<Vec<Fr>> {
        let mut levels = vec![self.leaves.clone()];
        while levels.last().unwrap().len() > 1 {
            let cur = levels.last().unwrap();
            let next = cur
                .chunks(2)
                .map(|c| {
                    if c.len() == 2 {
                        h(c[0], c[1], TAG_NODE)
                    } else {
                        c[0]
                    }
                })
                .collect();
            levels.push(next);
        }
        levels
    }

    /// The root (0 for an empty tree; the leaf itself for a one-leaf tree).
    pub fn root(&self) -> Fr {
        if self.leaves.is_empty() {
            return Fr::zero();
        }
        self.levels().last().unwrap()[0]
    }

    /// The path of leaf `index`, padded to `depth` levels with pass-ups.
    pub fn path(&self, index: usize, depth: usize) -> Path {
        assert!(index < self.leaves.len());
        let levels = self.levels();
        let mut p = Path {
            siblings: vec![],
            empty: vec![],
            right: vec![],
        };
        for l in 0..depth {
            let j = index >> l;
            let level = levels.get(l);
            let (sib, empty, right) = match level {
                Some(lv) if j % 2 == 1 => (lv[j - 1], false, true),
                Some(lv) if j + 1 < lv.len() => (lv[j + 1], false, false),
                _ => (Fr::zero(), true, false),
            };
            p.siblings.push(sib);
            p.empty.push(empty);
            p.right.push(right);
        }
        assert_eq!(p.root_from(self.leaves[index]), self.root());
        p
    }
}

/// The on-chain view: complete-subtree roots on the right frontier (the pool's `sideNodes`).
#[derive(Clone, Debug)]
pub struct Frontier {
    pub side: Vec<Fr>,
    pub size: u64,
    /// Poseidon2 calls made so far (to model on-chain gas).
    pub hashes: u64,
}

impl Frontier {
    pub fn new(depth: usize) -> Self {
        Frontier {
            side: vec![Fr::zero(); depth + 1],
            size: 0,
            hashes: 0,
        }
    }

    pub fn insert(&mut self, leaf: Fr) {
        let i = self.size;
        let mut node = leaf;
        let mut l = 0;
        while (i >> l) & 1 == 1 {
            node = h(self.side[l], node, TAG_NODE);
            self.hashes += 1;
            l += 1;
        }
        self.side[l] = node;
        self.size += 1;
    }

    pub fn root(&mut self) -> Fr {
        let mut acc: Option<Fr> = None;
        let n = self.size;
        let mut l = 0;
        while (n >> l) != 0 {
            if (n >> l) & 1 == 1 {
                acc = Some(match acc {
                    None => self.side[l],
                    Some(a) => {
                        self.hashes += 1;
                        h(self.side[l], a, TAG_NODE)
                    }
                });
            }
            l += 1;
        }
        acc.unwrap_or(Fr::zero())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frontier_root_equals_full_tree_root() {
        let mut t = LeanImt::default();
        let mut f = Frontier::new(24);
        assert_eq!(f.root(), t.root());
        for i in 0..70u64 {
            let leaf = Fr::from(1000 + i);
            t.insert(leaf);
            f.insert(leaf);
            assert_eq!(f.root(), t.root(), "size {}", i + 1);
            for j in [0, i as usize / 2, i as usize] {
                let p = t.path(j, 24);
                assert_eq!(p.root_from(t.leaves[j]), t.root());
            }
        }
    }
}
