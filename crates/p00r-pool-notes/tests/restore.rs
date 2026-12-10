// SPDX-License-Identifier: MIT OR Apache-2.0
//! The restore test (local testing): wallets made from 24 words receive pool notes (deposits,
//! transfers, a memo, change, a withdrawal), everything but the words is deleted, and wallets
//! restored from the words alone find the same notes, the same spent flags and the same balance.
//! Every transact's witness satisfies the real circuit (depth 16 here; the forge + anvil
//! end-to-end run uses real depth-24 proofs: bench/e2e-anvil.sh).

use p00r_pool_circuit::prover::satisfied;
use p00r_pool_notes::abi;
use p00r_pool_notes::demo::{self, Action, Demo, MEMO_TEXT, P00R, ZEC};
use p00r_pool_notes::enc::{try_decrypt, OutputRef};
use p00r_pool_notes::keys::{fr_bytes, SpendingKey};
use p00r_pool_notes::scan::{PoolEvent, PoolWallet};
use p00r_pool_notes::sim::SimPool;
use p00r_pool_notes::CT_LEN_MEMO;
use std::collections::BTreeMap;

const D: usize = 16;

fn history() -> Demo {
    let mut d = demo::run(D, 31337, [0x11; 20], [0xC0; 20]).unwrap();
    let mut n = 0;
    for a in d.actions.iter_mut() {
        if let Action::Transact(t) = a {
            assert!(satisfied(t.built.circuit.clone()), "transact {n}: witness");
            n += 1;
        }
    }
    assert_eq!(n, 5);
    d
}

fn words(d: &Demo, name: &str) -> String {
    d.wallets.iter().find(|w| w.0 == name).unwrap().1.clone()
}

fn check(name: &str, w: &PoolWallet, sim: &SimPool) {
    let (truth, bal) = sim.truth(w.fvk.pk);
    let truth: Vec<_> = truth
        .into_iter()
        .filter(|c| c.block >= w.birthday)
        .collect();
    assert_eq!(w.notes.len(), truth.len(), "{name}: note count");
    for (n, t) in w.notes.iter().zip(&truth) {
        assert_eq!(
            fr_bytes(&n.note.cm()),
            fr_bytes(&t.note.cm()),
            "{name}: same note"
        );
        assert_eq!(n.leaf, t.leaf, "{name}: same leaf");
        assert_eq!(
            w.is_spent(n),
            t.spent,
            "{name}: spent flag at leaf {}",
            t.leaf
        );
    }
    assert_eq!(w.balance(), bal, "{name}: same balance");
}

#[test]
fn restore_from_24_words_finds_the_same_notes_and_balance() {
    let d = history();
    let sim = &d.sim;
    // Everything but the words (and Alice's birthday height) is gone: each wallet is rebuilt from
    // its phrase alone and scans the chain's events.
    let mut alice = PoolWallet::restore(&words(&d, "alice"), "", 0, d.alice_birthday).unwrap();
    alice.scan(&sim.events);
    check("alice", &alice, sim);
    let mut expect = BTreeMap::new();
    expect.insert(1u32, 3 * ZEC - 100_000 - ZEC / 2 + ZEC / 4);
    expect.insert(2u32, 100 * P00R);
    assert_eq!(alice.balance(), expect);
    assert_eq!(
        alice.notes.len(),
        8,
        "3 deposits, T1 change, T2 payment, T3 change + zero note, T4 payment"
    );
    assert_eq!(alice.unspent().count(), 4);
    assert_eq!(
        alice.spendable().count(),
        4,
        "the last fold covers every leaf"
    );
    let memo_note = alice
        .notes
        .iter()
        .find(|n| n.memo.is_some())
        .expect("the memo note");
    assert!(memo_note
        .memo
        .as_ref()
        .unwrap()
        .starts_with(MEMO_TEXT.as_bytes()));

    let mut bob = PoolWallet::restore(&words(&d, "bob"), "", 0, 0).unwrap();
    bob.scan(&sim.events);
    check("bob", &bob, sim);
    assert_eq!(bob.balance().get(&1), Some(&(5 * ZEC - 200_000)));
    assert_eq!(bob.notes.len(), 2);

    let mut carol = PoolWallet::restore(&words(&d, "carol"), "", 0, 0).unwrap();
    carol.scan(&sim.events);
    check("carol", &carol, sim);
    assert_eq!(
        carol.balance().get(&1),
        Some(&(ZEC / 2 + ZEC - 1_000 + 4 * ZEC - ZEC / 4))
    );

    // Every output is trial-decrypted once by each wallet; Alice skips those before her birthday.
    let outputs = sim.created.len() as u64;
    assert_eq!(carol.outputs_scanned, outputs);
    assert_eq!(
        alice.outputs_scanned,
        outputs - 5,
        "Carol's 3 deposits and first transact precede it"
    );

    // Restoring twice, or from a fresh copy of the words, gives the same line.
    let mut again = PoolWallet::restore(&words(&d, "alice"), "", 0, d.alice_birthday).unwrap();
    again.scan(&sim.events);
    assert_eq!(again.summary("alice"), alice.summary("alice"));
}

#[test]
fn restore_through_raw_logs_matches() {
    // The same, through the pool's ABI-encoded logs (what eth_getLogs returns) and the text form
    // `bench/fetch_logs.py` writes.
    let d = history();
    let mut lines = String::new();
    for ev in &d.sim.events {
        let l = abi::encode(ev);
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        lines += &format!("{} 0x{}", l.block, hex(&l.data));
        for t in &l.topics {
            lines += &format!(" 0x{}", hex(t));
        }
        lines += "\n";
    }
    let events: Vec<PoolEvent> = lines
        .lines()
        .map(|l| abi::decode(&abi::parse_line(l).expect("a line")).expect("a pool log"))
        .collect();
    assert_eq!(events, d.sim.events);
    let mut alice = PoolWallet::restore(&words(&d, "alice"), "", 0, d.alice_birthday).unwrap();
    alice.scan(&events);
    check("alice via logs", &alice, &d.sim);
}

#[test]
fn a_late_birthday_misses_notes_and_an_ivk_sees_no_spends() {
    let d = history();
    let w = words(&d, "alice");
    // A birthday after her deposits misses them: the user keeps the birthday with the words, or
    // restores from the pool's deployment at a higher scan cost.
    let mut late = PoolWallet::restore(&w, "", 0, d.alice_birthday + 3).unwrap();
    late.scan(&d.sim.events);
    assert_eq!(late.notes.len(), 5, "the 3 deposits are missed");
    // The incoming viewing key finds the notes but not their spends (it has no nk); the balance
    // needs the full viewing key, which the seed gives.
    let ivk = SpendingKey::from_phrase(&w, "", 0).unwrap().fvk().ivk().scan_key();
    let mut found = 0;
    for ev in &d.sim.events {
        if let PoolEvent::Transacted {
            cm, nf, ciphertext, ..
        } = ev
        {
            for j in 0..2 {
                let o = OutputRef {
                    cm: cm[j],
                    rho: nf[j],
                    ciphertext: &ciphertext[j],
                };
                if let Some(n) = try_decrypt(&ivk, &o) {
                    found += 1;
                    if n.memo.is_some() {
                        assert_eq!(ciphertext[j].len(), CT_LEN_MEMO);
                    }
                }
            }
        }
    }
    assert_eq!(found, 5, "the IVK finds Alice's 5 transact outputs");
    // A wrong passphrase gives another wallet, which finds nothing.
    let mut other = PoolWallet::restore(&w, "not my passphrase", 0, 0).unwrap();
    other.scan(&d.sim.events);
    assert!(other.notes.is_empty());
    // Another account under the same words is another wallet too.
    let mut acct1 = PoolWallet::restore(&w, "", 1, 0).unwrap();
    acct1.scan(&d.sim.events);
    assert!(acct1.notes.is_empty());
}
