//! p00rtal private EVM pool, v0.1 (**local testing only, unaudited, nothing here holds value**).
//!
//! One join-split (2 inputs, 2 outputs, two asset slots) proven with Groth16 over BN254, notes
//! hashed with Poseidon2 (t = 3), a lean incremental Merkle tree (LeanIMT) of max depth `D`.
//! The Solidity side is `contracts/src/private/`. Design: `an internal record`;
//! numbers: `an internal record`.
//!
//! The Groth16 parameters come from [`prover::dev_setup`], an **insecure seeded dev setup**.

pub mod circom_poseidon;
pub mod circuit;
pub mod evm_hasher;
pub mod hash;
pub mod note;
pub mod p1shape;
mod p2_constants;
pub mod prover;
pub mod rlnshape;
pub mod scenario;
pub mod solidity;
pub mod tree;
pub mod wallet;

/// The circuit's tree depth used for the v0.1 contracts (capacity 2^24 = 16.7M leaves).
pub const DEPTH: usize = 24;

#[cfg(test)]
mod tests {
    use crate::circuit::TransactCircuit;
    use crate::note::{slot, ExtData, Keys, Note};
    use crate::prover::{dev_setup, prove, satisfied, shape, verify};
    use crate::tree::LeanImt;
    use crate::wallet::{build, Built, NewNote, Owned};
    use ark_bn254::Fr;
    use ark_std::rand::{rngs::StdRng, SeedableRng};
    use ark_std::UniformRand;

    const D: usize = 16;
    const POOL: [u8; 20] = [0x11; 20];

    struct Fx {
        rng: StdRng,
        tree: LeanImt,
        alice: Keys,
        bob: Keys,
        owned: Vec<Owned>,
    }

    fn fixture() -> Fx {
        let mut rng = StdRng::seed_from_u64(7);
        let alice = Keys::from_sk(Fr::rand(&mut rng));
        let bob = Keys::from_sk(Fr::rand(&mut rng));
        let mut tree = LeanImt::default();
        let mut owned = vec![];
        for (asset, value) in [(1u32, 500u128), (1, 300), (2, 10_000), (1, 7)] {
            let leaf = tree.leaves.len();
            let note = Note {
                asset,
                value,
                pk: alice.pk,
                blinding: Fr::rand(&mut rng),
                rho: Fr::from(leaf as u64),
            };
            tree.insert(note.cm());
            owned.push(Owned {
                keys: alice,
                note,
                leaf,
            });
        }
        Fx {
            rng,
            tree,
            alice,
            bob,
            owned,
        }
    }

    fn transfer(fx: &mut Fx, fee: u128) -> Built {
        let ext = ExtData {
            fee,
            deadline: u64::MAX,
            ..Default::default()
        };
        let outs = [
            NewNote {
                pk: fx.bob.pk,
                blinding: Fr::rand(&mut fx.rng),
                asset: 1,
                value: 600,
            },
            NewNote {
                pk: fx.alice.pk,
                blinding: Fr::rand(&mut fx.rng),
                asset: 1,
                value: 200 - fee,
            },
        ];
        build(
            &mut fx.rng,
            D,
            &fx.tree,
            [1, 0],
            [Some(fx.owned[0]), Some(fx.owned[1])],
            outs,
            &ext,
            31337,
            &POOL,
        )
    }

    #[test]
    fn honest_transfer_satisfies_and_counts() {
        let mut fx = fixture();
        let b = transfer(&mut fx, 10);
        let (n, _, inst, ok) = shape(D, Some(b.circuit));
        assert!(ok);
        assert_eq!(inst, 9);
        // 4,637 + 488 D constraints (see the bench report).
        assert_eq!(n, 4_637 + 488 * D);
        assert_eq!(shape(24, None).0, 4_637 + 488 * 24);
    }

    #[test]
    fn inflation_fails() {
        let mut fx = fixture();
        let b = transfer(&mut fx, 10);
        let mut c = b.circuit.clone();
        // Bob's output +1 with a matching public commitment: only conservation can catch it.
        let w = c.w.as_mut().unwrap();
        w.outs[0].value += 1;
        let note = Note {
            value: b.outputs[0].value + 1,
            ..b.outputs[0]
        };
        c.public.as_mut().unwrap().cm[0] = note.cm();
        assert!(!satisfied(c));
    }

    #[test]
    fn wrong_root_or_nullifier_or_commitment_fails() {
        let mut fx = fixture();
        let b = transfer(&mut fx, 10);
        for k in 0..4 {
            let mut c = b.circuit.clone();
            let p = c.public.as_mut().unwrap();
            match k {
                0 => p.root += Fr::from(1u64),
                1 => p.nf[0] += Fr::from(1u64),
                2 => p.nf[1] += Fr::from(1u64),
                _ => p.cm[1] += Fr::from(1u64),
            }
            assert!(!satisfied(c), "case {k}");
        }
    }

    #[test]
    fn cross_asset_spend_fails() {
        // Spend asset 1, create the same value of asset 2: per-slot conservation must fail.
        let mut fx = fixture();
        let ext = ExtData {
            deadline: u64::MAX,
            ..Default::default()
        };
        let mut c = build(
            &mut fx.rng,
            D,
            &fx.tree,
            [1, 2],
            [Some(fx.owned[0]), None],
            [
                NewNote {
                    pk: fx.bob.pk,
                    blinding: Fr::from(5u64),
                    asset: 1,
                    value: 500,
                },
                NewNote {
                    pk: fx.bob.pk,
                    blinding: Fr::from(6u64),
                    asset: 2,
                    value: 0,
                },
            ],
            &ext,
            31337,
            &POOL,
        )
        .circuit;
        let w = c.w.as_mut().unwrap();
        w.outs[0].slot = true; // claim the 500 as asset 2
        let p = c.public.as_mut().unwrap();
        let note = Note {
            asset: 2,
            value: 500,
            pk: fx.bob.pk,
            blinding: Fr::from(5u64),
            rho: p.nf[0],
        };
        p.cm[0] = note.cm();
        assert!(!satisfied(c));
    }

    #[test]
    fn asset_disclosure_rule() {
        let mut fx = fixture();
        // Fee 0: nothing leaves, so slot 0 must show asset 0 (hidden), not 1.
        let b = transfer(&mut fx, 0);
        assert_eq!(b.public.slot[0], slot(0, 0));
        assert!(satisfied(b.circuit.clone()));
        let mut c = b.circuit.clone();
        c.public.as_mut().unwrap().slot[0] = slot(1, 0);
        assert!(!satisfied(c));
        // Fee 10: slot 0 must show asset 1; showing 0 or 2 fails.
        let b = transfer(&mut fx, 10);
        for pa in [0u32, 2] {
            let mut c = b.circuit.clone();
            c.public.as_mut().unwrap().slot[0] = slot(pa, 10);
            assert!(!satisfied(c), "pa {pa}");
        }
    }

    #[test]
    fn dummy_input_cannot_carry_value() {
        let mut fx = fixture();
        let b = transfer(&mut fx, 10);
        let mut c = b.circuit.clone();
        // Replace input 1 by a made-up note of value 300 (not in the tree) with a dummy path, and
        // make every public input consistent with it: only the root check can catch it.
        let fake = Note {
            blinding: Fr::from(99u64),
            ..fx.owned[1].note
        };
        let nf = fake.nullifier(fx.alice.nk);
        let w = c.w.as_mut().unwrap();
        w.ins[1].path = crate::tree::Path::dummy(D);
        w.ins[1].blinding = fake.blinding;
        let p = c.public.as_mut().unwrap();
        p.nf[1] = nf;
        p.cm[1] = Note {
            rho: nf,
            ..b.outputs[1]
        }
        .cm();
        assert!(!satisfied(c.clone()));
        // The same made-up note with value 0 is a valid dummy.
        let w = c.w.as_mut().unwrap();
        w.ins[1].value = 0;
        let fake0 = Note { value: 0, ..fake };
        let nf0 = fake0.nullifier(fx.alice.nk);
        w.outs[1].value = 0;
        let p = c.public.as_mut().unwrap();
        p.nf[1] = nf0;
        p.cm[1] = Note {
            rho: nf0,
            value: 0,
            ..b.outputs[1]
        }
        .cm();
        // Balance: 500 in, 600 + 0 out + fee 10 does not balance, so move value: Bob gets 490.
        c.w.as_mut().unwrap().outs[0].value = 490;
        c.public.as_mut().unwrap().cm[0] = Note {
            value: 490,
            ..b.outputs[0]
        }
        .cm();
        assert!(satisfied(c));
    }

    #[test]
    fn two_asset_fee_in_second_slot() {
        // zZEC transfer (slot 0 hidden), fee paid from a second-asset note (slot 1 public).
        let mut fx = fixture();
        let ext = ExtData {
            fee: 25,
            fee_slot: 1,
            deadline: u64::MAX,
            ..Default::default()
        };
        let b = build(
            &mut fx.rng,
            D,
            &fx.tree,
            [1, 2],
            [Some(fx.owned[0]), Some(fx.owned[2])],
            [
                NewNote {
                    pk: fx.bob.pk,
                    blinding: Fr::from(1u64),
                    asset: 1,
                    value: 500,
                },
                NewNote {
                    pk: fx.alice.pk,
                    blinding: Fr::from(2u64),
                    asset: 2,
                    value: 10_000 - 25,
                },
            ],
            &ext,
            31337,
            &POOL,
        );
        assert_eq!(b.public.slot[0], slot(0, 0));
        assert_eq!(b.public.slot[1], slot(2, 25));
        assert!(satisfied(b.circuit));
    }

    #[test]
    fn real_proof_binds_every_public_input() {
        let mut fx = fixture();
        let b = transfer(&mut fx, 10);
        let (pk, vk) = dev_setup(D, 42);
        let proof = prove(&pk, b.circuit.clone(), &mut fx.rng);
        assert!(verify(&vk, &b.public, &proof));
        for k in 0..8 {
            let mut p = b.public.clone();
            match k {
                0 => p.root += Fr::from(1u64),
                1 => p.nf[0] += Fr::from(1u64),
                2 => p.nf[1] += Fr::from(1u64),
                3 => p.cm[0] += Fr::from(1u64),
                4 => p.cm[1] += Fr::from(1u64),
                5 => p.slot[0] += Fr::from(1u64),
                6 => p.slot[1] += Fr::from(1u64),
                _ => p.ext_hash += Fr::from(1u64),
            }
            assert!(!verify(&vk, &p, &proof), "public input {k} not bound");
        }
        let _ = TransactCircuit::blank(D);
    }
}
