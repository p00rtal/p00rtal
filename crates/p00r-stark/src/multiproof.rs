//! Merkle multi-proofs (PQ13 gas saving H): the authentication paths of several leaves of one
//! binary Keccak-256 tree sent as one batch, each node at most once.
//!
//! The leaves are given as a **sorted list of distinct** indices (the verifier derives it from the
//! transcript's query indices: sorted, duplicates removed; never from the prover). Level 0 is the
//! leaves, level `depth` the root. At level `L` let `S_L` be the distinct node indices on the
//! leaves' paths (`S_0` the leaves, `S_{L+1} = { j >> 1 : j in S_L }`). For each `j` in `S_L`,
//! ascending, the sibling `j ^ 1` is **sent** if it is not itself in `S_L` (when it is, both
//! children are computed from the opened leaves and nothing is sent). So a multi-proof is the
//! sent siblings, level 0 first and ascending within a level, 32 bytes each:
//!
//! - a node shared by several paths is sent once;
//! - a node that the opened leaves compute is not sent;
//! - the count at level `L` is `2 |S_{L+1}| - |S_L|`, a function of the index set only, so the
//!   proof's length is fixed by the transcript and one encoding exists per proof.
//!
//! The Solidity verifier (`StarkVerifier._mroot`) walks the same order in place.

use crate::hash::keccak256;

pub type Digest = [u8; 32];

/// `|S_L|` for `L` in `0..=depth` (`|S_depth| = 1` for a non-empty set).
pub fn level_sizes(leaves: &[usize], depth: usize) -> Vec<usize> {
    debug_assert!(leaves.windows(2).all(|w| w[0] < w[1]), "sorted, distinct");
    (0..=depth)
        .map(|l| {
            let mut n = 0;
            let mut last = usize::MAX;
            for &i in leaves {
                if i >> l != last {
                    n += 1;
                    last = i >> l;
                }
            }
            n
        })
        .collect()
}

/// The sent siblings per level, in the proof's order: `(level, node index)`.
pub fn sent_nodes(leaves: &[usize], depth: usize) -> Vec<(usize, usize)> {
    let mut out = vec![];
    let mut cur: Vec<usize> = leaves.to_vec();
    for l in 0..depth {
        let mut next = vec![];
        let mut r = 0;
        while r < cur.len() {
            let j = cur[r];
            if j & 1 == 0 && r + 1 < cur.len() && cur[r + 1] == j + 1 {
                r += 2;
            } else {
                out.push((l, j ^ 1));
                r += 1;
            }
            next.push(j >> 1);
        }
        cur = next;
    }
    out
}

/// The number of sent siblings.
pub fn count(leaves: &[usize], depth: usize) -> usize {
    let s = level_sizes(leaves, depth);
    (0..depth).map(|l| 2 * s[l + 1] - s[l]).sum()
}

fn compress(l: &Digest, r: &Digest) -> Digest {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(l);
    b[32..].copy_from_slice(r);
    keccak256(&b)
}

/// The multi-proof of `leaves` from full per-leaf paths (`path(k)` is leaf `leaves[k]`'s path,
/// leaf level first). Every path that passes through a sent node must carry the same digest
/// there (an honest proof's do); panics otherwise.
pub fn encode<'a>(leaves: &[usize], depth: usize, path: impl Fn(usize) -> &'a [Digest]) -> Vec<Digest> {
    for k in 0..leaves.len() {
        assert_eq!(path(k).len(), depth, "path length");
    }
    sent_nodes(leaves, depth)
        .into_iter()
        .map(|(l, s)| {
            let mut found: Option<Digest> = None;
            for (k, &i) in leaves.iter().enumerate() {
                if (i >> l) ^ 1 == s {
                    let d = path(k)[l];
                    if let Some(f) = found {
                        assert_eq!(f, d, "paths disagree on a shared node");
                    }
                    found = Some(d);
                }
            }
            found.expect("a sent node lies on some path")
        })
        .collect()
}

/// Reads a multi-proof: `hashes[k]` is leaf `leaves[k]`'s digest, `next()` yields the sent nodes
/// in order. Returns the root and each leaf's full path (leaf level first), so a single-path
/// verifier can check every leaf on its own; each such path reaches the returned root.
pub fn decode<E>(leaves: &[usize], hashes: &[Digest], depth: usize, mut next: impl FnMut() -> Result<Digest, E>) -> Result<(Digest, Vec<Vec<Digest>>), E> {
    assert_eq!(leaves.len(), hashes.len());
    assert!(!leaves.is_empty());
    // levels[l]: every node of level l the leaves' paths touch (computed or sent), by index.
    let mut levels: Vec<std::collections::BTreeMap<usize, Digest>> = Vec::with_capacity(depth);
    let mut cur: Vec<(usize, Digest)> = leaves.iter().copied().zip(hashes.iter().copied()).collect();
    for _ in 0..depth {
        let mut map: std::collections::BTreeMap<usize, Digest> = cur.iter().copied().collect();
        let mut up = Vec::with_capacity(cur.len());
        let mut r = 0;
        while r < cur.len() {
            let (j, h) = cur[r];
            let parent = if j & 1 == 0 && r + 1 < cur.len() && cur[r + 1].0 == j + 1 {
                r += 2;
                compress(&h, &cur[r - 1].1)
            } else {
                let s = next()?;
                map.insert(j ^ 1, s);
                r += 1;
                if j & 1 == 0 {
                    compress(&h, &s)
                } else {
                    compress(&s, &h)
                }
            };
            up.push((j >> 1, parent));
        }
        levels.push(map);
        cur = up;
    }
    debug_assert_eq!(cur.len(), 1);
    let root = cur[0].1;
    let paths = leaves.iter().map(|&i| (0..depth).map(|l| levels[l][&((i >> l) ^ 1)]).collect()).collect();
    Ok((root, paths))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(depth: usize, seed: u8) -> Vec<Vec<Digest>> {
        let mut layers = vec![(0..1usize << depth).map(|i| keccak256(&[seed, i as u8, (i >> 8) as u8])).collect::<Vec<_>>()];
        while layers.last().unwrap().len() > 1 {
            let p = layers.last().unwrap();
            layers.push(p.chunks(2).map(|c| compress(&c[0], &c[1])).collect());
        }
        layers
    }

    fn path(t: &[Vec<Digest>], i: usize) -> Vec<Digest> {
        (0..t.len() - 1).map(|l| t[l][(i >> l) ^ 1]).collect()
    }

    #[test]
    fn round_trip_and_counts() {
        let depth = 6;
        let t = tree(depth, 1);
        for leaves in [vec![0usize], vec![0, 1], vec![3, 4], vec![0, 1, 2, 3, 63], vec![5, 9, 10, 11, 40, 41, 62], (0..64).collect()] {
            let paths: Vec<Vec<Digest>> = leaves.iter().map(|&i| path(&t, i)).collect();
            let nodes = encode(&leaves, depth, |k| &paths[k]);
            assert_eq!(nodes.len(), count(&leaves, depth));
            assert_eq!(nodes.len(), sent_nodes(&leaves, depth).len());
            let hs: Vec<Digest> = leaves.iter().map(|&i| t[0][i]).collect();
            let mut it = nodes.iter();
            let (root, back) = decode::<()>(&leaves, &hs, depth, || Ok(*it.next().unwrap())).unwrap();
            assert!(it.next().is_none());
            assert_eq!(root, t[depth][0]);
            assert_eq!(back, paths);
        }
        // All leaves: nothing sent; one leaf: the whole path.
        assert_eq!(count(&(0..64).collect::<Vec<_>>(), depth), 0);
        assert_eq!(count(&[17], depth), depth);
    }

    #[test]
    fn a_changed_node_or_leaf_moves_the_root() {
        let depth = 5;
        let t = tree(depth, 2);
        let leaves = vec![1usize, 2, 7, 20];
        let paths: Vec<Vec<Digest>> = leaves.iter().map(|&i| path(&t, i)).collect();
        let nodes = encode(&leaves, depth, |k| &paths[k]);
        let hs: Vec<Digest> = leaves.iter().map(|&i| t[0][i]).collect();
        for m in 0..nodes.len() {
            let mut bad = nodes.clone();
            bad[m][0] ^= 1;
            let mut it = bad.iter();
            let (root, _) = decode::<()>(&leaves, &hs, depth, || Ok(*it.next().unwrap())).unwrap();
            assert_ne!(root, t[depth][0]);
        }
        let mut hs2 = hs.clone();
        hs2[2][31] ^= 1;
        let mut it = nodes.iter();
        assert_ne!(decode::<()>(&leaves, &hs2, depth, || Ok(*it.next().unwrap())).unwrap().0, t[depth][0]);
    }
}
