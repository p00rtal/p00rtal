//! Lane T receivers: an order's 256 one-time transparent Zcash receivers and their tree.
//!
//! An order's `recvRoot` is the root of a depth-8 keccak tree; the escrow hands leaf
//! `leafIndex` to each fill and never reuses it. For Lane T (the worker's `main.rs`, the watcher's
//! `rules.py` and `IZcashProofVerifier.sol` use the same rules):
//!
//! - leaf = `keccak256(abi.encode("p00rtal-laneT", taddr, salt))`, node = `keccak256(left ‖ right)`;
//! - claim data = `abi.encode(string txid, uint32 vout, string taddr, bytes32 salt, bytes32[8] path)`;
//! - payment tag = `keccak256(abi.encode("p00rtal-laneT-tag", txid, vout))`;
//! - the paying transaction also carries an `OP_RETURN` output pushing exactly the fill's binding
//!   ([`fill_binding`], 32 bytes; [`binding_script`]).
//!
//! The salt is what keeps the 256 leaves apart when they share one t-address, and keeps a
//! receiver from being guessed from the root. The SDK draws no randomness: the caller passes an
//! order salt (32 random bytes, fresh per order) and the leaves' salts are derived from it as the
//! worker does, `keccak256(abi.encode(orderSalt, j))`. Losing the order salt loses nothing the
//! chain holds: the payer gets its leaf and path with the quote.

use crate::error::{Error, Result, malformed};
use alloc::string::String;
use alloc::vec::Vec;
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_sol_types::SolValue;

/// `_RECV_TREE_DEPTH`.
pub const DEPTH: usize = 8;
/// `_MAX_FILLS_PER_ORDER`.
pub const LEAVES: usize = 1 << DEPTH;
/// The longest t-address accepted (a Zcash P2PKH or P2SH address is 35 characters).
pub const MAX_TADDR: usize = 64;

/// A leaf's sibling hashes, bottom-up.
pub type Path = [B256; DEPTH];

fn check_taddr(taddr: &str) -> Result<()> {
    if taddr.is_empty() || taddr.len() > MAX_TADDR || !taddr.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return malformed("taddr", "not a base58 t-address");
    }
    Ok(())
}

/// A receiver leaf.
pub fn leaf(taddr: &str, salt: B256) -> B256 {
    keccak256(("p00rtal-laneT", taddr, salt).abi_encode_params())
}

/// The leaf salt `j` of an order salt: `keccak256(abi.encode(orderSalt, j))`.
pub fn leaf_salt(order_salt: B256, j: usize) -> B256 {
    keccak256((order_salt, U256::from(j)).abi_encode_params())
}

fn node(left: B256, right: B256) -> B256 {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(left.as_slice());
    b[32..].copy_from_slice(right.as_slice());
    keccak256(b)
}

/// The root `leaf` at `index` reaches with `path`.
pub fn root_from_path(leaf: B256, index: u16, path: &Path) -> B256 {
    path.iter().enumerate().fold(leaf, |cur, (i, sib)| if (index >> i) & 1 == 1 { node(*sib, cur) } else { node(cur, *sib) })
}

/// A Lane T payment's tag.
pub fn payment_tag(txid: &str, vout: u32) -> B256 {
    keccak256(("p00rtal-laneT-tag", txid, vout).abi_encode_params())
}

/// The escrow's `fillBinding(fillId)`: what the payment's `OP_RETURN` must push.
pub fn fill_binding(chain_id: u64, escrow: Address, fill_id: U256, filler: Address, beneficiary: Address) -> B256 {
    keccak256(("p00rtal-fill", U256::from(chain_id), escrow, fill_id, filler, beneficiary).abi_encode_params())
}

/// The `OP_RETURN` script that carries `binding`: `0x6a 0x20 ‖ binding` (34 bytes).
pub fn binding_script(binding: B256) -> [u8; 34] {
    let mut s = [0u8; 34];
    s[0] = 0x6a;
    s[1] = 0x20;
    s[2..].copy_from_slice(binding.as_slice());
    s
}

/// A Lane T claim's data for payment `txid:vout` to receiver `(taddr, salt)` with its path.
pub fn claim_data(txid: &str, vout: u32, taddr: &str, salt: B256, path: &Path) -> Bytes {
    Bytes::from((txid, vout, taddr, salt, *path).abi_encode_params())
}

/// A Lane T claim's data, read back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimData {
    pub txid: String,
    pub vout: u32,
    pub taddr: String,
    pub salt: B256,
    pub path: Path,
}

impl ClaimData {
    /// Decodes claim data (from a `ClaimPosted` event). Form only: [`ClaimData::opens`] checks
    /// it against an order's root.
    pub fn decode(data: &[u8]) -> Result<Self> {
        let (txid, vout, taddr, salt, path) = <(String, u32, String, B256, Path)>::abi_decode_params_validate(data).map_err(|_| Error::Malformed { field: "data", why: "not Lane T claim data" })?;
        Ok(Self { txid, vout, taddr, salt, path })
    }

    /// True if the data's receiver is leaf `index` of `recv_root` and `tag` is its payment's.
    pub fn opens(&self, recv_root: B256, index: u16, tag: B256) -> bool {
        root_from_path(leaf(&self.taddr, self.salt), index, &self.path) == recv_root && payment_tag(&self.txid, self.vout) == tag
    }
}

/// One receiver as a payer gets it with its quote: the t-address, the salt and the path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receiver {
    pub index: u16,
    pub taddr: String,
    pub salt: B256,
    pub path: Path,
}

impl Receiver {
    /// True if this receiver is leaf `index` of `recv_root` (what a payer checks before paying).
    pub fn opens(&self, recv_root: B256) -> bool {
        check_taddr(&self.taddr).is_ok() && root_from_path(leaf(&self.taddr, self.salt), self.index, &self.path) == recv_root
    }

    /// The claim data for a payment `txid:vout` to this receiver.
    pub fn claim_data(&self, txid: &str, vout: u32) -> Bytes {
        claim_data(txid, vout, &self.taddr, self.salt, &self.path)
    }
}

/// An order's full receiver tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiverTree {
    leaves: Vec<(String, B256)>,
    /// levels[0] are the leaf hashes, levels[DEPTH] the root.
    levels: Vec<Vec<B256>>,
}

impl ReceiverTree {
    /// From exactly 256 `(t-address, salt)` receivers.
    pub fn new(leaves: Vec<(String, B256)>) -> Result<Self> {
        if leaves.len() != LEAVES {
            return malformed("leaves", "exactly 256 receivers");
        }
        for (t, _) in &leaves {
            check_taddr(t)?;
        }
        let mut levels = alloc::vec![leaves.iter().map(|(t, s)| leaf(t, *s)).collect::<Vec<_>>()];
        for _ in 0..DEPTH {
            let next = levels.last().unwrap().chunks(2).map(|p| node(p[0], p[1])).collect();
            levels.push(next);
        }
        Ok(Self { leaves, levels })
    }

    /// 256 receivers at one t-address, the leaf salts derived from `order_salt` (the worker's
    /// tree for a wallet with one transparent address). `order_salt` must be fresh per order: a
    /// root the escrow has seen is refused (`RecvRootUsed`).
    pub fn one_address(taddr: &str, order_salt: B256) -> Result<Self> {
        check_taddr(taddr)?;
        Self::new((0..LEAVES).map(|j| (String::from(taddr), leaf_salt(order_salt, j))).collect())
    }

    /// The order's `recvRoot`.
    pub fn root(&self) -> B256 {
        self.levels[DEPTH][0]
    }

    /// Receiver `index`, with its path.
    pub fn receiver(&self, index: u16) -> Result<Receiver> {
        let i = index as usize;
        let (taddr, salt) = self.leaves.get(i).ok_or(Error::Invalid { field: "leafIndex", why: "at most 255" })?;
        let path = core::array::from_fn(|lvl| self.levels[lvl][(i >> lvl) ^ 1]);
        Ok(Receiver { index, taddr: taddr.clone(), salt: *salt, path })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree() -> ReceiverTree {
        let leaves = (0..LEAVES).map(|j| (alloc::format!("tmLeaf{j}"), keccak256(U256::from(j).to_be_bytes::<32>()))).collect();
        ReceiverTree::new(leaves).unwrap()
    }

    #[test]
    fn a_path_opens_only_its_own_leaf() {
        let t = tree();
        for k in [0u16, 1, 2, 127, 128, 254, 255] {
            let r = t.receiver(k).unwrap();
            assert!(r.opens(t.root()), "leaf {k}");
            let mut other = r.clone();
            other.index ^= 1;
            assert!(!other.opens(t.root()), "leaf {k} at another index");
            let mut wrong = r.clone();
            wrong.taddr.push('x');
            assert!(!wrong.opens(t.root()), "another receiver at leaf {k}");
        }
        assert!(t.receiver(256).is_err());
    }

    #[test]
    fn claim_data_round_trips_and_opens() {
        let t = tree();
        let r = t.receiver(9).unwrap();
        let txid = "ab".repeat(32);
        let d = ClaimData::decode(&r.claim_data(&txid, 3)).unwrap();
        assert_eq!((d.txid.as_str(), d.vout, d.taddr.as_str(), d.salt), (txid.as_str(), 3, r.taddr.as_str(), r.salt));
        assert!(d.opens(t.root(), 9, payment_tag(&txid, 3)));
        assert!(!d.opens(t.root(), 8, payment_tag(&txid, 3)));
        assert!(!d.opens(t.root(), 9, payment_tag(&txid, 4)));
        assert!(ClaimData::decode(&[0u8; 31]).is_err());
    }

    #[test]
    fn bad_receivers_are_refused() {
        assert!(ReceiverTree::new(alloc::vec![(String::from("tm1"), B256::ZERO); 255]).is_err());
        assert!(ReceiverTree::one_address("", B256::ZERO).is_err());
        assert!(ReceiverTree::one_address("tm 1", B256::ZERO).is_err());
        assert!(ReceiverTree::one_address(&"t".repeat(65), B256::ZERO).is_err());
        let a = ReceiverTree::one_address("tmAbc", B256::repeat_byte(1)).unwrap();
        let b = ReceiverTree::one_address("tmAbc", B256::repeat_byte(2)).unwrap();
        assert_ne!(a.root(), b.root(), "a fresh order salt gives a fresh root");
    }

    #[test]
    fn the_binding_script() {
        let s = binding_script(B256::repeat_byte(7));
        assert_eq!(&s[..2], &[0x6a, 0x20]);
        assert_eq!(&s[2..], &[7u8; 32]);
    }
}
