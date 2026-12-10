//! Wallet-side construction of a transact: picks slots, makes dummies, derives the public inputs.

use crate::circuit::{InputWitness, OutputWitness, PublicInputs, TransactCircuit, TransactWitness};
use crate::note::{slot, ExtData, Keys, Note};
use crate::tree::{LeanImt, Path};
use ark_bn254::Fr;
use ark_ff::Zero;
use ark_std::rand::RngCore;
use ark_std::UniformRand;

/// A note the wallet owns, at a leaf of the tree.
#[derive(Clone, Copy, Debug)]
pub struct Owned {
    pub keys: Keys,
    pub note: Note,
    pub leaf: usize,
}

/// A note to create: the recipient's pk, a fresh blinding, asset and value.
#[derive(Clone, Copy, Debug)]
pub struct NewNote {
    pub pk: Fr,
    pub blinding: Fr,
    pub asset: u32,
    pub value: u128,
}

pub struct Built {
    pub circuit: TransactCircuit,
    pub public: PublicInputs,
    /// The created notes (rho = the input nullifier of the same index).
    pub outputs: [Note; 2],
}

fn slot_bit(sa: [u32; 2], asset: u32) -> bool {
    if asset == sa[0] {
        false
    } else {
        assert_eq!(asset, sa[1], "asset {asset} is in neither slot");
        true
    }
}

/// Builds a 2-in/2-out transact. `None` inputs become zero-value dummies.
pub fn build<R: RngCore>(
    rng: &mut R,
    depth: usize,
    tree: &LeanImt,
    sa: [u32; 2],
    ins: [Option<Owned>; 2],
    outs: [NewNote; 2],
    ext: &ExtData,
    chain_id: u64,
    pool: &[u8; 20],
) -> Built {
    let root = tree.root();
    let mut in_w = Vec::new();
    let mut nfs = [Fr::zero(); 2];
    let mut bal_in = [0u128; 2];
    for (i, o) in ins.iter().enumerate() {
        let (keys, note, path) = match o {
            Some(o) => (o.keys, o.note, tree.path(o.leaf, depth)),
            None => {
                let keys = Keys::from_sk(Fr::rand(rng));
                let note = Note {
                    asset: sa[0],
                    value: 0,
                    pk: keys.pk,
                    blinding: Fr::rand(rng),
                    rho: Fr::rand(rng),
                };
                (keys, note, Path::dummy(depth))
            }
        };
        assert_eq!(note.pk, keys.pk);
        let sel = slot_bit(sa, note.asset);
        bal_in[sel as usize] += note.value;
        nfs[i] = note.nullifier(keys.nk);
        in_w.push(InputWitness {
            sk: keys.sk,
            value: note.value,
            blinding: note.blinding,
            rho: note.rho,
            slot: sel,
            path,
        });
    }
    let mut out_w = Vec::new();
    let mut notes = Vec::new();
    let mut bal_out = [0u128; 2];
    for (j, n) in outs.iter().enumerate() {
        let note = Note {
            asset: n.asset,
            value: n.value,
            pk: n.pk,
            blinding: n.blinding,
            rho: nfs[j],
        };
        let sel = slot_bit(sa, n.asset);
        bal_out[sel as usize] += n.value;
        out_w.push(OutputWitness {
            p: note.p(),
            value: n.value,
            slot: sel,
        });
        notes.push(note);
    }
    let mut slots = [Fr::zero(); 2];
    for s in 0..2 {
        let out = ext.outflow(s);
        assert_eq!(bal_in[s], bal_out[s] + out, "slot {s} does not balance");
        slots[s] = slot(if out == 0 { 0 } else { sa[s] }, out);
    }
    let public = PublicInputs {
        root,
        nf: nfs,
        cm: [notes[0].cm(), notes[1].cm()],
        slot: slots,
        ext_hash: ext.hash(chain_id, pool),
    };
    let w = TransactWitness {
        slot_asset: sa,
        ins: [in_w[0].clone(), in_w[1].clone()],
        outs: [out_w[0].clone(), out_w[1].clone()],
    };
    Built {
        circuit: TransactCircuit {
            depth,
            w: Some(w),
            public: Some(public.clone()),
        },
        public,
        outputs: [notes[0], notes[1]],
    }
}
