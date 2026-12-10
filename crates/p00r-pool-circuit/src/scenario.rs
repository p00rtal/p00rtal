//! The deterministic local-testing scenario behind the Solidity fixtures and the anvil gas bench.
//!
//! WARM deposits of 1 unit (p = k + 1) fill the root ring and give a mid-size tree, then:
//! D1-D3 deposits (5 + 3 zZEC-like, 100 second-asset), T1 relayed transfer with a zZEC fee (named
//! relayer), T2 withdraw-with-gas (open relayer), T3 transfer of zZEC with the fee paid from a
//! second-asset note (two slots; the zZEC slot stays hidden), T4 plain withdraw with no fee.
//! Keys, blindings and proof randomness come from a seeded RNG (byte-reproducible fixtures).

use crate::circuit::PublicInputs;
use crate::note::{commitment, keccak, ExtData, Keys, Note};
use crate::prover::{proof_words, prove, verify};
use crate::tree::LeanImt;
use crate::wallet::{build, NewNote, Owned};
use ark_bn254::{Bn254, Fr};
use ark_groth16::ProvingKey;
use ark_std::rand::{rngs::StdRng, SeedableRng};
use ark_std::UniformRand;

pub const CHAIN_ID: u64 = 31337;
pub const WARM: usize = 300;
/// anvil's public default accounts 0, 1, 2 (well-known dev keys; local testing only).
pub const DEPLOYER: [u8; 20] = hex20("f39fd6e51aad88f6f4ce6ab8827279cfffb92266");
pub const RELAYER: [u8; 20] = hex20("70997970c51812dc3a010c7d01b50e0d17dc79c8");
pub const ALICE: [u8; 20] = hex20("3c44cdddb6a900fa2b585dd299e03d12fa4293bc");
/// A fresh address with no code and no balance (the withdraw-with-gas target).
pub const RECIPIENT: [u8; 20] = hex20("00000000000000000000000000000000c0ffee01");
pub const GAS_DROP: u128 = 2_000_000_000_000_000; // 0.002 ETH

const fn hex20(s: &str) -> [u8; 20] {
    let b = s.as_bytes();
    let mut out = [0u8; 20];
    let mut i = 0;
    while i < 20 {
        out[i] = (nib(b[2 * i]) << 4) | nib(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nib(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("hex"),
    }
}

/// The CREATE address of `sender` at `nonce` (< 0x80).
pub fn create_address(sender: &[u8; 20], nonce: u8) -> [u8; 20] {
    let mut rlp = vec![0xd6, 0x94];
    rlp.extend_from_slice(sender);
    rlp.push(if nonce == 0 { 0x80 } else { nonce });
    let h = keccak(&rlp);
    let mut out = [0u8; 20];
    out.copy_from_slice(&h[12..]);
    out
}

/// The pool is the deployer's 4th contract: token A, token B, verifier, pool.
pub fn pool_address() -> [u8; 20] {
    create_address(&DEPLOYER, 3)
}

pub struct Deposit {
    pub asset: u32,
    pub amount: u128,
    pub p: Fr,
    pub cm: Fr,
    pub root_after: Fr,
}

pub struct Transact {
    pub label: &'static str,
    pub proof: [String; 8],
    pub public: PublicInputs,
    pub root_index: u64,
    pub slot_assets: [u32; 2],
    pub ext: ExtData,
    pub sender: [u8; 20],
    pub root_after: Fr,
}

pub struct Scenario {
    pub warm_root: Fr,
    pub deposits: Vec<Deposit>,
    pub transacts: Vec<Transact>,
    /// Poseidon2 KAT vectors (a, b, tag, h).
    pub kat: Vec<[Fr; 4]>,
}

fn placeholder_ct(tag: &str, len: usize) -> Vec<u8> {
    // Pseudo-random placeholder bytes of note encryption v2's length (X25519 key 32 + ML-KEM-768
    // ciphertext 1,088 + plaintext 49 + tag 16). The fixtures' notes need no decryption; real
    // ciphertexts from 24-word wallets are in crates/p00r-pool-notes (PoolNoteFixtures.sol).
    let mut out = Vec::new();
    let mut i = 0u32;
    while out.len() < len {
        out.extend_from_slice(&keccak(format!("{tag}/{i}").as_bytes()));
        i += 1;
    }
    out.truncate(len);
    out
}

/// Note encryption v2 without a memo (`p00r_pool_notes::CT_LEN`; the pool checks the length).
pub const CT_LEN: usize = 1185;

pub fn build_scenario(
    pk: &ProvingKey<Bn254>,
    vk: &ark_groth16::VerifyingKey<Bn254>,
    depth: usize,
) -> Scenario {
    let mut rng = StdRng::seed_from_u64(20261124);
    let pool = pool_address();
    let alice = Keys::from_sk(Fr::rand(&mut rng));
    let bob = Keys::from_sk(Fr::rand(&mut rng));
    let carol = Keys::from_sk(Fr::rand(&mut rng));
    let mut tree = LeanImt::default();
    let mut seq: u64 = 0;

    for k in 0..WARM {
        tree.insert(commitment(1, 1, Fr::from(k as u64 + 1), Fr::from(k as u64)));
        seq += 1;
    }
    let warm_root = tree.root();

    let mut deposits = vec![];
    let mut owned = vec![];
    for (asset, amount) in [
        (1u32, 500_000_000u128),
        (1, 300_000_000),
        (2, 100_000_000_000_000_000_000),
    ] {
        let leaf = tree.leaves.len();
        let note = Note {
            asset,
            value: amount,
            pk: alice.pk,
            blinding: Fr::rand(&mut rng),
            rho: Fr::from(leaf as u64),
        };
        tree.insert(note.cm());
        seq += 1;
        deposits.push(Deposit {
            asset,
            amount,
            p: note.p(),
            cm: note.cm(),
            root_after: tree.root(),
        });
        owned.push(Owned {
            keys: alice,
            note,
            leaf,
        });
    }

    let mut transacts = vec![];
    let mut run = |label: &'static str,
                   rng: &mut StdRng,
                   tree: &mut LeanImt,
                   seq: &mut u64,
                   sa: [u32; 2],
                   ins: [Option<Owned>; 2],
                   outs: [NewNote; 2],
                   ext: ExtData,
                   sender: [u8; 20]|
     -> [Owned; 2] {
        let b = build(rng, depth, tree, sa, ins, outs, &ext, CHAIN_ID, &pool);
        let proof = prove(pk, b.circuit, rng);
        assert!(
            verify(vk, &b.public, &proof),
            "{label}: proof does not verify"
        );
        let root_index = *seq % 256;
        let first = tree.leaves.len();
        tree.insert(b.public.cm[0]);
        tree.insert(b.public.cm[1]);
        *seq += 1;
        let owners = [outs[0].pk, outs[1].pk];
        let key_of = |pk: Fr| {
            [alice, bob, carol]
                .into_iter()
                .find(|k| k.pk == pk)
                .unwrap()
        };
        let made = [
            Owned {
                keys: key_of(owners[0]),
                note: b.outputs[0],
                leaf: first,
            },
            Owned {
                keys: key_of(owners[1]),
                note: b.outputs[1],
                leaf: first + 1,
            },
        ];
        transacts.push(Transact {
            label,
            proof: proof_words(&proof),
            public: b.public,
            root_index,
            slot_assets: sa,
            ext,
            sender,
            root_after: tree.root(),
        });
        made
    };

    let ct = |s: &str| {
        [
            placeholder_ct(&format!("{s}/0"), CT_LEN),
            placeholder_ct(&format!("{s}/1"), CT_LEN),
        ]
    };
    let far = 1u64 << 40;

    // T1: transfer 6 to Bob, change to Alice, fee 0.001 to the named relayer.
    let t1 = run(
        "T1 transfer, named relayer, zZEC fee",
        &mut rng,
        &mut tree,
        &mut seq,
        [1, 0],
        [Some(owned[0]), Some(owned[1])],
        [
            NewNote {
                pk: bob.pk,
                blinding: Fr::rand(&mut StdRng::seed_from_u64(11)),
                asset: 1,
                value: 600_000_000,
            },
            NewNote {
                pk: alice.pk,
                blinding: Fr::rand(&mut StdRng::seed_from_u64(12)),
                asset: 1,
                value: 199_900_000,
            },
        ],
        ExtData {
            executor: RELAYER,
            fee: 100_000,
            deadline: far,
            ciphertext: ct("t1"),
            ..Default::default()
        },
        RELAYER,
    );
    // T2: Bob withdraws 5.5 to a fresh address with a 0.002 ETH gas drop; open relayer; fee 0.002.
    let t2 = run(
        "T2 withdraw-with-gas, open relayer",
        &mut rng,
        &mut tree,
        &mut seq,
        [1, 0],
        [Some(t1[0]), None],
        [
            NewNote {
                pk: bob.pk,
                blinding: Fr::rand(&mut StdRng::seed_from_u64(21)),
                asset: 1,
                value: 49_800_000,
            },
            NewNote {
                pk: bob.pk,
                blinding: Fr::rand(&mut StdRng::seed_from_u64(22)),
                asset: 1,
                value: 0,
            },
        ],
        ExtData {
            recipient: RECIPIENT,
            withdraw: [550_000_000, 0],
            fee: 200_000,
            gas_drop: GAS_DROP,
            deadline: far,
            ciphertext: ct("t2"),
            ..Default::default()
        },
        RELAYER,
    );
    // T3: Alice sends her zZEC change to Carol; the fee (5 units) comes from her second-asset note.
    let _t3 = run(
        "T3 two-asset: zZEC transfer, second-asset fee",
        &mut rng,
        &mut tree,
        &mut seq,
        [1, 2],
        [Some(t1[1]), Some(owned[2])],
        [
            NewNote {
                pk: carol.pk,
                blinding: Fr::rand(&mut StdRng::seed_from_u64(31)),
                asset: 1,
                value: 199_900_000,
            },
            NewNote {
                pk: alice.pk,
                blinding: Fr::rand(&mut StdRng::seed_from_u64(32)),
                asset: 2,
                value: 95_000_000_000_000_000_000,
            },
        ],
        ExtData {
            executor: RELAYER,
            fee: 5_000_000_000_000_000_000,
            fee_slot: 1,
            deadline: far,
            ciphertext: ct("t3"),
            ..Default::default()
        },
        RELAYER,
    );
    // T4: Bob withdraws his remaining 0.498 with no fee, self-submitted (any sender).
    let _t4 = run(
        "T4 withdraw, no fee, self-submitted",
        &mut rng,
        &mut tree,
        &mut seq,
        [1, 0],
        [Some(t2[0]), None],
        [
            NewNote {
                pk: bob.pk,
                blinding: Fr::rand(&mut StdRng::seed_from_u64(41)),
                asset: 1,
                value: 0,
            },
            NewNote {
                pk: bob.pk,
                blinding: Fr::rand(&mut StdRng::seed_from_u64(42)),
                asset: 1,
                value: 0,
            },
        ],
        ExtData {
            recipient: RECIPIENT,
            withdraw: [49_800_000, 0],
            deadline: far,
            ciphertext: ct("t4"),
            ..Default::default()
        },
        ALICE,
    );

    let mut kat = vec![[
        Fr::from(0u64),
        Fr::from(1u64),
        Fr::from(2u64),
        crate::hash::h(Fr::from(0u64), Fr::from(1u64), 2),
    ]];
    for _ in 0..3 {
        let (a, b) = (Fr::rand(&mut rng), Fr::rand(&mut rng));
        kat.push([a, b, Fr::from(1u64), crate::hash::h(a, b, 1)]);
    }
    Scenario {
        warm_root,
        deposits,
        transacts,
        kat,
    }
}
