//! The burn address of a proof-of-burn mint (`contracts/src/BurnMint.sol`, BLACKPAPER §5.7).
//!
//! One shielded Ironwood address per chain, mint deployment and pool, that nobody can spend
//! from, with a **public** full viewing key. Its only input is the mint's on-chain
//! `burnDomain()`:
//!
//! ```text
//! domain = keccak256(abi.encode("p00rtal-burn-v1", chainid, mint, pool))   (pool 1 = Ironwood)
//! msg    = domain ‖ ctr                                                    (ctr = 0, 1, …)
//! ak     = GroupHash^P("p00rtal-burn-v1-ak", msg), negated if ỹ(ak) = 1
//! nk     = x(GroupHash^P("p00rtal-burn-v1-nk", msg))
//! rivk   = ToScalar(x ‖ y of GroupHash^P("p00rtal-burn-v1-rivk", msg))     (64 bytes, wide reduction)
//! fvk    = (ak, nk, rivk); the first ctr for which it is a valid FVK (ivk ≠ 0, ⊥)
//! addr   = fvk.address_at(0, External)
//! leaf   = Poseidon(x(g_d), y(g_d), x(pk_d), y(pk_d), 0); the other 255 leaves are 0
//! burnRecvRoot = the depth-8 receiver-tree root (the mint's constructor input)
//! ```
//!
//! `GroupHash^P` is Pallas hash-to-curve (`pasta_curves` `hash_to_curve`, simplified SWU via an
//! isogeny), as Orchard uses for its own generators: a nothing-up-my-sleeve point.
//!
//! **Why it is unspendable.** Spending an Orchard/Ironwood note needs a RedPallas spend
//! authorization signature under `rk = ak + [α]G`, which needs `ask` with `ak = [ask]G`, the
//! discrete log of a hash-to-curve output. Nobody knows it; finding it is the discrete-log
//! problem on Pallas. **Not quantum-safe**: Shor's algorithm recovers `ask`. With `nk` public,
//! anyone computes every burn note's nullifier, so a spend of a burn note (which should never
//! happen) is publicly detectable. The ỹ = 0 normalization is Orchard's own rule for `ak` and
//! does not reveal a discrete log (negation maps `ask` to `-ask`).
//!
//! **Why the viewing key is public.** The supply dashboard decrypts every burn (amount and memo)
//! to recompute `ZEC burned`, watchers check each mint's memo binding in the optimistic path, and
//! any prover can answer a challenge (the note's `rseed` gives `esk`, so the `pk_d ‖ esk`
//! opening of the memo rule). Burns are public by design; the burner's funding stays shielded.
//!
//! [U] The Ironwood key structure is assumed to follow Orchard's (`orchard` 0.16 uses one key
//! type for both pools). Confirm against the Ironwood ZIPs before the first mainnet burn.

use ff::{FromUniformBytes, PrimeField};
use group::{Curve, GroupEncoding};
use orchard::keys::{FullViewingKey, Scope};
use pasta_curves::{
    arithmetic::{CurveAffine, CurveExt},
    pallas,
};

use crate::{recv_leaf_of, to_be_bytes, RecvTree, MAX_FILLS};

pub const AK_DOMAIN: &str = "p00rtal-burn-v1-ak";
pub const NK_DOMAIN: &str = "p00rtal-burn-v1-nk";
pub const RIVK_DOMAIN: &str = "p00rtal-burn-v1-rivk";

/// The burn address derived from one domain, and what the mint and the dashboard need of it.
pub struct BurnAddress {
    pub domain: [u8; 32],
    /// The counter that gave a valid FVK (0 in practice).
    pub ctr: u8,
    pub fvk: FullViewingKey,
    pub address: orchard::Address,
    pub recv_leaf: pallas::Base,
    pub recv_root: pallas::Base,
}

impl BurnAddress {
    /// `burnRecvRoot` as the contract takes it: `bytes32(uint256(root))`, big-endian, `< p`.
    pub fn recv_root_bytes32(&self) -> [u8; 32] {
        to_be_bytes(self.recv_root)
    }
}

fn point(domain: &str, msg: &[u8]) -> pallas::Affine {
    pallas::Point::hash_to_curve(domain)(msg).to_affine()
}

/// Derives the burn address of `domain` (the mint's `burnDomain()`).
pub fn derive(domain: &[u8; 32]) -> BurnAddress {
    for ctr in 0u8..=255 {
        let mut msg = [0u8; 33];
        msg[..32].copy_from_slice(domain);
        msg[32] = ctr;

        let mut ak = pallas::Point::hash_to_curve(AK_DOMAIN)(&msg);
        if ak.to_affine().to_bytes()[31] >> 7 == 1 {
            ak = -ak; // Orchard requires ỹ(ak) = 0
        }
        let nk = *point(NK_DOMAIN, &msg).coordinates().unwrap().x();
        let r = point(RIVK_DOMAIN, &msg);
        let rc = r.coordinates().unwrap();
        let mut wide = [0u8; 64];
        wide[..32].copy_from_slice(&rc.x().to_repr());
        wide[32..].copy_from_slice(&rc.y().to_repr());
        let rivk = pallas::Scalar::from_uniform_bytes(&wide);

        let mut raw = [0u8; 96];
        raw[..32].copy_from_slice(&ak.to_affine().to_bytes());
        raw[32..64].copy_from_slice(&nk.to_repr());
        raw[64..].copy_from_slice(&rivk.to_repr());
        let Some(fvk) = FullViewingKey::from_bytes(&raw) else {
            continue;
        };
        let address = fvk.address_at(0u32, Scope::External);
        let recv_leaf = recv_leaf_of(&address, pallas::Base::zero());
        let mut leaves = vec![pallas::Base::zero(); MAX_FILLS];
        leaves[0] = recv_leaf;
        let recv_root = RecvTree::new(leaves).root();
        return BurnAddress {
            domain: *domain,
            ctr,
            fvk,
            address,
            recv_leaf,
            recv_root,
        };
    }
    unreachable!("no valid burn FVK in 256 counters")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{recv_root_from_path, RECV_DEPTH};
    use ff::Field;

    fn domain(i: u8) -> [u8; 32] {
        let mut d = [0x5au8; 32];
        d[0] = i;
        d
    }

    #[test]
    fn deterministic_and_well_formed() {
        let a = derive(&domain(1));
        let b = derive(&domain(1));
        assert_eq!(
            a.address.to_raw_address_bytes(),
            b.address.to_raw_address_bytes()
        );
        assert_eq!(a.recv_root, b.recv_root);
        assert_eq!(a.fvk.to_bytes(), b.fvk.to_bytes());
        // ak has ỹ = 0 (Orchard's rule) and the FVK round-trips.
        let fvk = a.fvk.to_bytes();
        assert_eq!(fvk[31] >> 7, 0);
        assert!(FullViewingKey::from_bytes(&fvk).is_some());
        // The root is canonical (< p) in the contract's big-endian bytes32.
        let be = a.recv_root_bytes32();
        assert_eq!(crate::from_be_bytes(&be), Some(a.recv_root));
    }

    #[test]
    fn leaf_zero_path_reaches_the_root() {
        let a = derive(&domain(2));
        // Leaf 0's siblings: an all-zero subtree at each level.
        let mut path = [pallas::Base::ZERO; RECV_DEPTH];
        let mut zero = pallas::Base::ZERO;
        for sib in path.iter_mut() {
            *sib = zero;
            zero = crate::recv_node(zero, zero);
        }
        assert_eq!(recv_root_from_path(a.recv_leaf, 0, &path), a.recv_root);
    }

    /// Pins the derivation: anvil (31337), a mint at 0x5FbDB2315678afecb367f032d93F642f64180aa3,
    /// pool 1. `cast keccak $(cast abi-encode "f(string,uint256,address,uint8)" p00rtal-burn-v1
    /// 31337 0x5FbDB2315678afecb367f032d93F642f64180aa3 1)`.
    #[test]
    fn golden_vector() {
        let h = "1d01b095fa4155eb9838a6b8eead4cb1f89d495c75bbc3a9a8e362d4731ad686";
        let mut d = [0u8; 32];
        for (i, o) in d.iter_mut().enumerate() {
            *o = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap();
        }
        let a = derive(&d);
        assert_eq!(a.ctr, 0);
        let hex: String = a
            .recv_root_bytes32()
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect();
        assert_eq!(
            hex,
            "2f95abe2ec26b96289467e163d7d2837dced4ed5a942ca24ab9b8b1e774acef0"
        );
        let raw: String = a
            .address
            .to_raw_address_bytes()
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect();
        assert_eq!(
            raw,
            "6bf3f89a1aa1686e36665827135bfd916d11e30507e65fd55c7e69023591ba7fac52c6f3f2b5f826599981"
        );
    }

    #[test]
    fn one_address_per_domain() {
        let roots: Vec<_> = (0..8).map(|i| derive(&domain(i)).recv_root).collect();
        for i in 0..roots.len() {
            for j in i + 1..roots.len() {
                assert_ne!(
                    roots[i], roots[j],
                    "domains {i} and {j} share a burn address"
                );
            }
        }
    }
}
