// SPDX-License-Identifier: MIT OR Apache-2.0
//! The restore scenario (local testing), shared by `tests/restore.rs` (depth 16, witness checks)
//! and `notegen` (depth 24, real proofs: the forge + anvil end-to-end fixtures).
//!
//! Three wallets from fixed 24-word test phrases (TEST ONLY: their entropy is keccak of a public
//! label). Carol is active before Alice's birthday; then deposits, a fold after every transaction
//! (as a keeper would), a transfer, a memo payment, a withdrawal with a zero-value output, and a
//! payment from Carol.

use crate::enc::{EncError, MEMO_LEN};
use crate::keys::{phrase_from_entropy, SpendingKey};
use crate::sim::{DepositRec, Out, SimPool, TransactRec};
use ark_std::rand::{rngs::StdRng, RngCore, SeedableRng};
use p00r_pool_circuit::note::{keccak, ExtData};

pub const ZEC: u128 = 100_000_000;
pub const P00R: u128 = 1_000_000_000_000_000_000;
pub const MEMO_TEXT: &str = "invoice 42: thanks";

/// The 24 words of a test wallet. TEST ONLY: anyone can recompute them from the label.
pub fn test_words(label: &str) -> String {
    phrase_from_entropy(&test_entropy(label))
}

/// The BIP39 entropy behind [`test_words`] (the vectors store entropy, never a phrase).
pub fn test_entropy(label: &str) -> [u8; 32] {
    keccak(format!("p00rtal restore test: {label}").as_bytes())
}

pub enum Action {
    Deposit(DepositRec),
    Fold,
    Transact(Box<TransactRec>),
}

pub struct Demo {
    pub sim: SimPool,
    pub actions: Vec<Action>,
    /// The block at which Alice's wallet was created (in `sim`'s block numbers).
    pub alice_birthday: u64,
    /// (name, words), Alice, Bob, Carol.
    pub wallets: [(&'static str, String); 3],
}

/// Runs the scenario on a fresh simulated lazy-root pool.
pub fn run(
    depth: usize,
    chain_id: u64,
    pool: [u8; 20],
    recipient: [u8; 20],
) -> Result<Demo, EncError> {
    let mut rng = StdRng::seed_from_u64(0x7e57_0001);
    let names = ["alice", "bob", "carol"];
    let words = names.map(test_words);
    let [alice, bob, carol] =
        [0, 1, 2].map(|i| SpendingKey::from_phrase(&words[i], "", 0).expect("valid words"));
    let (a, b, c) = (alice.address(), bob.address(), carol.address());
    let mut sim = SimPool::new(depth, chain_id, pool);
    let mut actions = vec![];
    let rseed = |rng: &mut StdRng| {
        let mut r = [0u8; 32];
        rng.fill_bytes(&mut r);
        r
    };
    let out = |to, asset, value, rng: &mut StdRng| Out {
        to,
        asset,
        value,
        rseed: rseed(rng),
        memo: None,
    };
    let ext = |fee: u128| ExtData {
        fee,
        deadline: 1 << 40,
        ..Default::default()
    };
    macro_rules! fold {
        () => {{
            sim.fold();
            actions.push(Action::Fold);
            sim.next_block();
        }};
    }
    macro_rules! deposit {
        ($o:expr) => {{
            let o = $o;
            let d = sim.deposit(&o)?;
            let leaf = d.leaf;
            actions.push(Action::Deposit(d));
            sim.next_block();
            leaf
        }};
    }
    macro_rules! transact {
        ($ins:expr, $outs:expr, $ext:expr) => {{
            let (ins, outs, e) = ($ins, $outs, $ext);
            let t = sim.transact(&mut rng, [1, 0], ins, outs, e)?;
            let first = t.first_leaf;
            actions.push(Action::Transact(Box::new(t)));
            sim.next_block();
            fold!();
            first
        }};
    }

    // Carol, before Alice's wallet exists.
    let c0 = deposit!(out(c, 1, 2 * ZEC, &mut rng));
    let c1 = deposit!(out(c, 1, 3 * ZEC, &mut rng));
    deposit!(out(c, 1, ZEC / 2, &mut rng));
    fold!();
    let ins = [
        Some(sim.owned(&carol.keys(), c0)),
        Some(sim.owned(&carol.keys(), c1)),
    ];
    let o = [
        out(c, 1, 4 * ZEC, &mut rng),
        out(c, 1, ZEC - 1_000, &mut rng),
    ];
    let r = transact!(ins, o, ext(1_000));

    // Alice's wallet is created here (its birthday).
    let alice_birthday = sim.block;
    let d0 = deposit!(out(a, 1, 5 * ZEC, &mut rng));
    let d1 = deposit!(out(a, 1, 3 * ZEC, &mut rng));
    deposit!(out(a, 2, 100 * P00R, &mut rng));
    fold!();

    // T1: Alice pays Bob 6 zZEC; change to Alice; 0.001 to the relayer.
    let ins = [
        Some(sim.owned(&alice.keys(), d0)),
        Some(sim.owned(&alice.keys(), d1)),
    ];
    let o = [
        out(b, 1, 6 * ZEC, &mut rng),
        out(a, 1, 2 * ZEC - 100_000, &mut rng),
    ];
    let t1 = transact!(ins, o, ext(100_000));

    // T2: Bob pays Alice 1 zZEC with a memo; change to Bob; 0.002 to the relayer.
    let mut m = [0u8; MEMO_LEN];
    m[..MEMO_TEXT.len()].copy_from_slice(MEMO_TEXT.as_bytes());
    let ins = [Some(sim.owned(&bob.keys(), t1)), None];
    let mut pay = out(a, 1, ZEC, &mut rng);
    pay.memo = Some(&m);
    let o = [pay, out(b, 1, 5 * ZEC - 200_000, &mut rng)];
    let t2 = transact!(ins, o, ext(200_000));

    // T3: Alice joins her change and Bob's payment and withdraws 0.5 zZEC to a public address.
    let ins = [
        Some(sim.owned(&alice.keys(), t1 + 1)),
        Some(sim.owned(&alice.keys(), t2)),
    ];
    let mut e = ext(0);
    e.recipient = recipient;
    e.withdraw = [ZEC / 2, 0];
    let o = [
        out(a, 1, 3 * ZEC - 100_000 - ZEC / 2, &mut rng),
        out(a, 1, 0, &mut rng),
    ];
    transact!(ins, o, e);

    // T4: Carol pays Alice 0.25 zZEC; the second output is Carol's change.
    let ins = [Some(sim.owned(&carol.keys(), r)), None];
    let o = [
        out(a, 1, ZEC / 4, &mut rng),
        out(c, 1, 4 * ZEC - ZEC / 4, &mut rng),
    ];
    transact!(ins, o, ext(0));

    Ok(Demo {
        sim,
        actions,
        alice_birthday,
        wallets: [
            ("alice", words[0].clone()),
            ("bob", words[1].clone()),
            ("carol", words[2].clone()),
        ],
    })
}
