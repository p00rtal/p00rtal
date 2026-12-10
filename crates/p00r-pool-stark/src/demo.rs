//! An honest transfer, withdrawal and deposit on a small tree, for the bench (and anyone who
//! wants a worked example).

use crate::note::{commitment, digest_from_u64, ExtData, Keys, LeanImt, Note};
use crate::poseidon2::{h, TAG_P};
use crate::prover::*;
use crate::DEPTH;

pub const POOL: [u8; 20] = [0x11; 20];
pub const CHAIN: u64 = 84532;

/// A tree with `leaves` leaves (at least 2) whose first two are Alice's notes of 500 and 300 of
/// asset 1; Alice sends 700 to Bob and keeps 100. `seed` changes only the bound deadline, so each
/// seed is another transcript (the bench averages the grinding over them).
pub fn transfer(leaves: usize, seed: u64) -> (TransactWitness, TransactPublic) {
    let alice = Keys::from_sk(digest_from_u64(1));
    let bob = Keys::from_sk(digest_from_u64(2));
    let mut tree = LeanImt::default();
    let notes: Vec<Note> = [500u128, 300]
        .iter()
        .enumerate()
        .map(|(i, v)| Note { asset: 1, value: *v, pk: alice.pk, blinding: digest_from_u64(10 + i as u64), rho: digest_from_u64(20 + i as u64) })
        .collect();
    for n in &notes {
        tree.insert(n.cm());
    }
    for i in 2..leaves.max(2) {
        tree.insert(digest_from_u64(1000 + i as u64));
    }
    let input = |k: usize| InputWitness {
        sk: alice.sk,
        value: notes[k].value,
        blinding: notes[k].blinding,
        rho: notes[k].rho,
        slot: false,
        path: tree.path(k, DEPTH),
    };
    let w = TransactWitness {
        slot_asset: [1, 2],
        ins: [input(0), input(1)],
        outs: [
            OutputWitness { p: h(&bob.pk, &digest_from_u64(31), TAG_P), value: 700, slot: false },
            OutputWitness { p: h(&alice.pk, &digest_from_u64(32), TAG_P), value: 100, slot: false },
        ],
    };
    let e = ExtData { deadline: (1 << 40) + seed, ciphertext: [vec![1; 1185], vec![2; 1185]], ..Default::default() };
    let p = transact_public(&w, tree.root(), [0, 0], e.hash(CHAIN, &POOL));
    (w, p)
}

pub fn deposit(seed: u64) -> (DepositWitness, DepositPublic) {
    let keys = Keys::from_sk(digest_from_u64(5));
    let pp = h(&keys.pk, &digest_from_u64(6), TAG_P);
    let rho = digest_from_u64(7);
    let amount = 123_456_789_012_345_678_901u128;
    let cm = commitment(3, amount, &pp, &rho);
    let e = ExtData { deadline: (1 << 40) + seed, ciphertext: [vec![1; 1185], vec![]], ..Default::default() };
    (DepositWitness { p: pp }, DepositPublic { asset: 3, amount, rho, cm, ext: e.hash(CHAIN, &POOL) })
}
