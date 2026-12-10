//! The pool contract's view of a short history, computed in Rust exactly as `PrivatePoolV2` does
//! it on chain: three proof-less deposits (the contract computes each commitment, `rho` = the
//! leaf index), a transfer that spends two of them, and a withdrawal with a relayer fee that
//! spends the third. `poolgen fixtures` writes it for the forge tests; `poolgen` also serves the
//! 84532 dry run.

use crate::air::{Kind, PoolAir};
use crate::note::{commitment, digest_from_u64, ExtData, Keys, LeanImt, Path};
use crate::poseidon2::{h, zero_digest, Digest, F, TAG_P};
use crate::prover::*;
use crate::DEPTH;
use p3_field::AbstractField;

/// A deposit as the contract computes it: `cm = h(av, h(p, [leafIndex, 0 x 7], R), CM)`.
pub fn deposit_commitment(asset: u32, amount: u128, p: &Digest, leaf_index: u64) -> Digest {
    commitment(asset, amount, p, &rho_of_leaf(leaf_index))
}

pub fn rho_of_leaf(leaf_index: u64) -> Digest {
    let mut d = zero_digest();
    d[0] = F::from_canonical_u64(leaf_index);
    d
}

pub struct Deposit {
    pub asset: u32,
    pub amount: u128,
    pub blinding: Digest,
    /// h(pk, blinding, P): what the depositor sends.
    pub p: Digest,
    pub cm: Digest,
}

pub struct Action {
    pub witness: TransactWitness,
    pub public: TransactPublic,
    pub ext: ExtData,
    /// The bincode proof (local) and its calldata (on chain).
    pub proof: Vec<u8>,
    pub calldata: Vec<u8>,
    /// The calldata's layout (format v2: its offsets follow from the transcript's query indices).
    pub layout: crate::config::calldata::Layout,
    /// The ring position of the root the proof uses: its root sequence number (deposits push
    /// one root each, from 1).
    pub root_seq: u64,
}

pub struct Scenario {
    pub chain_id: u64,
    pub pool: [u8; 20],
    pub recipient: [u8; 20],
    pub deposits: Vec<Deposit>,
    pub transfer: Action,
    pub withdraw: Action,
    /// A transfer whose outputs exceed its inputs by 1 (an honest-looking public side): the
    /// prover makes a proof anyway; the verifier must refuse it.
    pub unbalanced: Action,
    pub alice: Keys,
    pub bob: Keys,
}

pub const CT_LEN: usize = 1185;

fn ext(recipient: [u8; 20], executor: [u8; 20], withdraw: [u128; 2], fee: u128) -> ExtData {
    ExtData {
        recipient,
        executor,
        withdraw,
        fee,
        fee_slot: 0,
        gas_drop: 0,
        valid_after: 0,
        deadline: 4_000_000_000,
        ciphertext: [vec![0x01; CT_LEN], vec![0x02; CT_LEN]],
    }
}

fn act(w: TransactWitness, root: Digest, root_seq: u64, e: ExtData, chain_id: u64, pool: &[u8; 20]) -> Action {
    let public = transact_public(&w, root, [e.outflow(0), e.outflow(1)], e.hash(chain_id, pool));
    let air = PoolAir::new(Kind::Transact, DEPTH);
    let proof = prove(&air, transact_trace(&air, &w, &public), &public.to_vec());
    let calldata = to_calldata(&air, &public.to_vec(), &proof).expect("calldata");
    let layout = calldata_layout(&air, &public.to_vec(), &calldata).expect("layout");
    Action { witness: w, public, ext: e, proof, calldata, layout, root_seq }
}

impl Scenario {
    pub fn new(chain_id: u64, pool: [u8; 20], recipient: [u8; 20]) -> Self {
        Self::with_executor(chain_id, pool, recipient, [0; 20])
    }

    /// The same scenario with `ExtData.executor` set (the P2 split pool requires one).
    pub fn with_executor(chain_id: u64, pool: [u8; 20], recipient: [u8; 20], executor: [u8; 20]) -> Self {
        let alice = Keys::from_sk(digest_from_u64(0xa11ce));
        let bob = Keys::from_sk(digest_from_u64(0xb0b));
        let mut tree = LeanImt::default();
        let mut deposits = vec![];
        for (i, (asset, amount)) in [(1u32, 500_000u128), (1, 300_000), (2, 10_000_000)].into_iter().enumerate() {
            let blinding = digest_from_u64(0x5eed + i as u64);
            let p = h(&alice.pk, &blinding, TAG_P);
            let cm = deposit_commitment(asset, amount, &p, i as u64);
            tree.insert(cm);
            deposits.push(Deposit { asset, amount, blinding, p, cm });
        }
        let input = |k: usize, tree: &LeanImt, slot: bool| InputWitness {
            sk: alice.sk,
            value: deposits[k].amount,
            blinding: deposits[k].blinding,
            rho: rho_of_leaf(k as u64),
            slot,
            path: tree.path(k, DEPTH),
        };
        let out = |keys: &Keys, value: u128, seed: u64, slot: bool| OutputWitness {
            p: h(&keys.pk, &digest_from_u64(seed), TAG_P),
            value,
            slot,
        };
        // Transfer: 500,000 + 300,000 of asset 1 in; 700,000 to Bob, 100,000 back to Alice.
        let root3 = tree.root();
        let tw = TransactWitness {
            slot_asset: [1, 2],
            ins: [input(0, &tree, false), input(1, &tree, false)],
            outs: [out(&bob, 700_000, 1, false), out(&alice, 100_000, 2, false)],
        };
        let transfer = act(tw.clone(), root3, 3, ext([0; 20], executor, [0, 0], 0), chain_id, &pool);
        // Unbalanced: Bob gets 700,001 (one more than goes in).
        let mut uw = tw;
        uw.outs[0].value = 700_001;
        let unbalanced = act(uw, root3, 3, ext([0; 20], executor, [0, 0], 0), chain_id, &pool);
        // The transfer's outputs enter the tree as the contract inserts them.
        tree.insert(transfer.public.cm[0]);
        tree.insert(transfer.public.cm[1]);
        // Withdrawal: Alice's 10,000,000 of asset 2: 90,000 to the recipient, 10,000 to the
        // relayer, 9,900,000 back to her; the second input is a dummy.
        let ww = TransactWitness {
            slot_asset: [2, 1],
            ins: [
                input(2, &tree, false),
                InputWitness { sk: alice.sk, value: 0, blinding: digest_from_u64(77), rho: digest_from_u64(78), slot: false, path: Path::dummy(DEPTH) },
            ],
            outs: [out(&alice, 9_900_000, 3, false), out(&alice, 0, 4, true)],
        };
        let withdraw = act(ww, tree.root(), 4, ext(recipient, executor, [90_000, 0], 10_000), chain_id, &pool);
        Scenario { chain_id, pool, recipient, deposits, transfer, withdraw, unbalanced, alice, bob }
    }

    /// `a` proved again: the same statement (witness, root, `ExtData`), fresh zero-knowledge
    /// randomness, so another proof of it (another transcript).
    pub fn reprove(&self, a: &Action) -> Action {
        act(a.witness.clone(), a.public.root, a.root_seq, a.ext.clone(), self.chain_id, &self.pool)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scenarios_proofs_verify_and_the_unbalanced_one_does_not() {
        let s = Scenario::new(31337, [0x33; 20], [0x44; 20]);
        for a in [&s.transfer, &s.withdraw] {
            verify_transact(DEPTH, &a.public, &a.proof).expect("honest");
            assert_eq!(a.calldata.len(), a.layout.len);
            // Saving H: shorter than every query's full paths (103,433 B).
            let air = crate::air::PoolAir::new(crate::air::Kind::Transact, DEPTH);
            let (qw, log_h) = (crate::prover::quotient_width(&air), air.height().trailing_zeros() as usize);
            assert!(a.calldata.len() < p00r_stark::calldata::len_without_multiproofs(crate::config::PARAMS, 393, 393, qw, 4, log_h));
            let back = p00r_stark::calldata::from_calldata_zk(&a.calldata, crate::config::PARAMS, crate::config::AIR_ID_TRANSACT, &a.public.to_vec(), 393, crate::prover::next_width(&air), qw).expect("reads back");
            assert_eq!(bincode::serialize(&back).unwrap(), a.proof, "the calldata reads back to the bincode proof");
        }
        assert!(verify_transact(DEPTH, &s.unbalanced.public, &s.unbalanced.proof).is_err());
    }
}
