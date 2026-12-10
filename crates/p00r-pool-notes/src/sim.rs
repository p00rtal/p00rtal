// SPDX-License-Identifier: MIT OR Apache-2.0
//! A local-testing stand-in for `PrivatePoolLazyRoot`: the same leaves, folds, ring slots and
//! events, plus the ground truth (every note created, its owner and whether it is spent) that a
//! restored wallet must match. Used by the restore test and by `notegen` (the forge + anvil
//! fixtures). Senders encrypt every output with [`crate::enc::encrypt`].

use crate::enc::{encrypt, EncError, MEMO_LEN};
use crate::keys::PoolAddress;
use crate::scan::PoolEvent;
use ark_bn254::Fr;
use ark_std::rand::RngCore;
use p00r_pool_circuit::circuit::PublicInputs;
use p00r_pool_circuit::note::{ExtData, Keys, Note};
use p00r_pool_circuit::tree::LeanImt;
use p00r_pool_circuit::wallet::{build, Built, Owned};

/// A note the simulator created, with its owner: the ground truth.
#[derive(Clone, Copy, Debug)]
pub struct Created {
    pub note: Note,
    pub leaf: u64,
    pub block: u64,
    pub spent: bool,
}

/// One output to create: recipient, asset, value, rseed, optional memo.
pub struct Out<'a> {
    pub to: PoolAddress,
    pub asset: u32,
    pub value: u128,
    pub rseed: [u8; 32],
    pub memo: Option<&'a [u8; MEMO_LEN]>,
}

pub struct DepositRec {
    pub asset: u32,
    pub amount: u128,
    pub p: Fr,
    pub cm: Fr,
    pub ciphertext: Vec<u8>,
    pub leaf: u64,
}

pub struct TransactRec {
    pub built: Built,
    pub public: PublicInputs,
    pub ext: ExtData,
    pub root_index: u64,
    pub slot_assets: [u32; 2],
    pub first_leaf: u64,
}

pub struct SimPool {
    pub depth: usize,
    pub chain_id: u64,
    pub pool: [u8; 20],
    pub tree: LeanImt,
    pub events: Vec<PoolEvent>,
    pub block: u64,
    pub root_seq: u64,
    pub folded_size: u64,
    pub created: Vec<Created>,
}

impl SimPool {
    pub fn new(depth: usize, chain_id: u64, pool: [u8; 20]) -> Self {
        SimPool {
            depth,
            chain_id,
            pool,
            tree: LeanImt::default(),
            events: vec![],
            block: 1,
            root_seq: 0,
            folded_size: 0,
            created: vec![],
        }
    }

    pub fn size(&self) -> u64 {
        self.tree.leaves.len() as u64
    }

    /// The next transaction lands in a new block.
    pub fn next_block(&mut self) {
        self.block += 1;
    }

    fn create(&mut self, note: Note) -> u64 {
        let leaf = self.size();
        self.tree.insert(note.cm());
        self.created.push(Created {
            note,
            leaf,
            block: self.block,
            spent: false,
        });
        leaf
    }

    pub fn deposit(&mut self, out: &Out<'_>) -> Result<DepositRec, EncError> {
        let e = encrypt(&out.to, out.asset, out.value, &out.rseed, out.memo)?;
        let leaf = self.size();
        let note = Note {
            asset: out.asset,
            value: out.value,
            pk: out.to.pk,
            blinding: e.new_note.blinding,
            rho: Fr::from(leaf),
        };
        self.create(note);
        self.events.push(PoolEvent::Deposited {
            block: self.block,
            asset: out.asset,
            amount: out.value,
            cm: note.cm(),
            leaf,
            ciphertext: e.ciphertext.clone(),
        });
        Ok(DepositRec {
            asset: out.asset,
            amount: out.value,
            p: e.p,
            cm: note.cm(),
            ciphertext: e.ciphertext,
            leaf,
        })
    }

    /// `foldRoot()`: records the root of every leaf so far.
    pub fn fold(&mut self) -> Fr {
        assert!(self.size() > self.folded_size, "NothingToFold");
        self.root_seq += 1;
        self.folded_size = self.size();
        let root = self.tree.root();
        self.events.push(PoolEvent::RootFolded {
            block: self.block,
            root,
            size: self.folded_size,
        });
        root
    }

    /// The owned-note handle a spender needs, from the ground truth and the owner's keys.
    pub fn owned(&self, keys: &Keys, leaf: u64) -> Owned {
        let c = &self.created[leaf as usize];
        assert!(!c.spent && c.note.pk == keys.pk);
        Owned {
            keys: *keys,
            note: c.note,
            leaf: leaf as usize,
        }
    }

    /// A 2-in-2-out transact against the latest fold, which must cover every leaf (the caller
    /// folds first). The ciphertexts in `ext` are replaced by the outputs' encryptions.
    #[allow(clippy::too_many_arguments)]
    pub fn transact<R: RngCore>(
        &mut self,
        rng: &mut R,
        slot_assets: [u32; 2],
        ins: [Option<Owned>; 2],
        outs: [Out<'_>; 2],
        mut ext: ExtData,
    ) -> Result<TransactRec, EncError> {
        assert_eq!(self.folded_size, self.size(), "fold before a transact");
        let e0 = encrypt(
            &outs[0].to,
            outs[0].asset,
            outs[0].value,
            &outs[0].rseed,
            outs[0].memo,
        )?;
        let e1 = encrypt(
            &outs[1].to,
            outs[1].asset,
            outs[1].value,
            &outs[1].rseed,
            outs[1].memo,
        )?;
        ext.ciphertext = [e0.ciphertext.clone(), e1.ciphertext.clone()];
        let built = build(
            rng,
            self.depth,
            &self.tree,
            slot_assets,
            ins,
            [e0.new_note, e1.new_note],
            &ext,
            self.chain_id,
            &self.pool,
        );
        let public = built.public.clone();
        let root_index = self.root_seq % 256;
        for o in ins.iter().flatten() {
            self.created[o.leaf].spent = true;
        }
        let first_leaf = self.size();
        self.create(built.outputs[0]);
        self.create(built.outputs[1]);
        self.events.push(PoolEvent::Transacted {
            block: self.block,
            nf: public.nf,
            cm: public.cm,
            first_leaf,
            ciphertext: ext.ciphertext.clone(),
        });
        Ok(TransactRec {
            built,
            public,
            ext,
            root_index,
            slot_assets,
            first_leaf,
        })
    }

    /// The ground truth for one owner: (notes, unspent value per asset).
    pub fn truth(&self, pk: Fr) -> (Vec<Created>, std::collections::BTreeMap<u32, u128>) {
        let notes: Vec<Created> = self
            .created
            .iter()
            .filter(|c| c.note.pk == pk)
            .copied()
            .collect();
        let mut bal = std::collections::BTreeMap::new();
        for c in notes.iter().filter(|c| !c.spent && c.note.value != 0) {
            *bal.entry(c.note.asset).or_insert(0u128) += c.note.value;
        }
        (notes, bal)
    }
}
