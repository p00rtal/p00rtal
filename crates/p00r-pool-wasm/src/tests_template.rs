// SPDX-License-Identifier: MIT OR Apache-2.0
//! p00rnames' template rule (an internal record §6.3): a one-time receiver's note
//! ciphertext names asset 0 and value 0; the owner's wallet takes the asset and the amount from
//! the sweep's `Deposited` event and accepts the note only if the commitment recomputed from them
//! equals the published one. The vector is the one the names contracts' forge test sweeps
//! (contracts/test/names/TemplateVector.t.sol) into a real `PrivatePoolV2Split` with the real
//! Poseidon2 hasher, so the commitment below is also the chain's.

use super::*;
use crate::abi::{topic, SIG_DEPOSITED};
use p00r_pool_stark::note::keccak;
use p00r_pool_stark::scenario::rho_of_leaf;

const POOL: [u8; 20] = [0x11; 20];
const CHAIN: u64 = 31337;
const VECTOR: &str = "../../contracts/test/names/vectors/template-v1.json";

fn seed(i: u8) -> [u8; 64] {
    [i; 64]
}

fn w_u(x: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&x.to_be_bytes());
    w
}

/// A `Deposited(asset indexed, amount, cm, leaf, seq, ciphertext)` log as the p00l emits it.
fn deposited(block: u64, asset: u32, amount: u128, cm: &Digest, leaf: u64, seq: u64, ct: &[u8]) -> RawLog {
    let mut d = vec![];
    for w in [w_u(amount), pack(cm), w_u(leaf as u128), w_u(seq as u128), w_u(5 * 32), w_u(ct.len() as u128)] {
        d.extend(w);
    }
    d.extend_from_slice(ct);
    d.resize(d.len().div_ceil(32) * 32, 0);
    RawLog { block, topics: vec![topic(SIG_DEPOSITED), w_u(asset as u128)], data: d }
}

/// A template to wallet `seed(7)` with rseed `0x5a…`, swept with 1,000,000 base units of asset 1
/// at 25 bps into a fresh p00l (leaf 0): 997,500 deposited.
fn template_vector() -> Value {
    let owner = Session::new(&seed(7), 0, CHAIN, POOL, 0).unwrap();
    let (p, ct) = template_note(&owner.address(), &[0x5a; 32]).unwrap();
    let (asset, paid, fee_bps, leaf) = (1u32, 250_000_000u128, 25u128, 0u64);
    let net = paid - paid * fee_bps / 10_000;
    let cm = deposit_commitment(asset, net, &p, leaf);
    json!({
        "note": "p00rnames template rule vector (crates/p00r-pool-wasm/src/tests_template.rs); local testing",
        "owner": owner.address().encode(),
        "p": d_hex(&p),
        "ciphertext": hex(&ct),
        "ctHash": hex(&keccak(&ct)),
        "asset": asset,
        "paid": paid as u64,
        "feeBps": fee_bps as u64,
        "net": net as u64,
        "leaf": leaf,
        "commitment": d_hex(&cm),
    })
}

#[test]
fn template_vector_is_the_checked_in_one() {
    let v = template_vector();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(VECTOR);
    if std::env::var("WRITE_VECTORS").as_deref() == Ok("1") {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
    }
    let on_disk: Value = serde_json::from_str(&std::fs::read_to_string(&path).expect("the vector file (WRITE_VECTORS=1 writes it)")).unwrap();
    assert_eq!(on_disk, v, "the template vector changed: rerun with WRITE_VECTORS=1, then the forge test");
}

#[test]
fn a_template_takes_asset_and_amount_from_the_deposit_event() {
    let mut owner = Session::new(&seed(7), 0, CHAIN, POOL, 0).unwrap();
    let mut other = Session::new(&seed(8), 0, CHAIN, POOL, 0).unwrap();
    let (p, ct) = template_note(&owner.address(), &[0x5a; 32]).unwrap();
    assert_eq!(ct.len(), enc::CT_LEN);
    // The vector's sweep (leaf 0), then the same address swept again in another asset (leaf 1):
    // two notes with the same P on new leaves, so new commitments and nullifiers.
    let cm0 = deposit_commitment(1, 249_375_000, &p, 0);
    let cm1 = deposit_commitment(3, 42_000, &p, 1);
    let logs = vec![deposited(10, 1, 249_375_000, &cm0, 0, 1, &ct), deposited(11, 3, 42_000, &cm1, 1, 2, &ct)];
    owner.ingest(&logs).unwrap();
    other.ingest(&logs).unwrap();
    let st = owner.state();
    let notes = st["notes"].as_array().unwrap();
    assert_eq!(notes.len(), 2, "both sweeps are the owner's notes: {st}");
    assert_eq!((notes[0]["asset"].as_u64(), notes[0]["value"].as_str()), (Some(1), Some("249375000")));
    assert_eq!((notes[1]["asset"].as_u64(), notes[1]["value"].as_str()), (Some(3), Some("42000")));
    assert_eq!(notes[0]["spendable"], json!(true));
    assert_eq!(st["balance"]["1"], json!("249375000"));
    assert_ne!(owner.notes[0].nf, owner.notes[1].nf, "two nullifiers");
    assert_eq!(other.state()["notes"].as_array().unwrap().len(), 0, "another wallet finds nothing");
    // The checked-in vector's commitment is this one (and the forge test's sweep makes it).
    assert_eq!(template_vector()["commitment"], json!(d_hex(&cm0)));
}

#[test]
fn a_template_is_refused_without_the_event_or_with_a_wrong_one() {
    let owner = Session::new(&seed(7), 0, CHAIN, POOL, 0).unwrap();
    let (p, ct) = template_note(&owner.address(), &[0x5a; 32]).unwrap();
    let rho = rho_of_leaf(0);
    let cm = deposit_commitment(1, 249_375_000, &p, 0);
    let sk = &owner.scan;
    assert!(enc::try_decrypt(sk, &cm, &rho, &ct).is_none(), "no event (a transact output): ignored");
    assert!(enc::try_decrypt_deposit(sk, &cm, &rho, &ct, None).is_none());
    let n = enc::try_decrypt_deposit(sk, &cm, &rho, &ct, Some((1, 249_375_000))).expect("the event completes it");
    assert_eq!((n.asset, n.value), (1, 249_375_000));
    // The commitment still binds the asset and the amount: any other is not a note.
    assert!(enc::try_decrypt_deposit(sk, &cm, &rho, &ct, Some((1, 997_501))).is_none());
    assert!(enc::try_decrypt_deposit(sk, &cm, &rho, &ct, Some((2, 249_375_000))).is_none());
    // Nor on another leaf, nor with asset 0 or a zero amount in the event.
    assert!(enc::try_decrypt_deposit(sk, &cm, &rho_of_leaf(1), &ct, Some((1, 249_375_000))).is_none());
    assert!(enc::try_decrypt_deposit(sk, &deposit_commitment(0, 249_375_000, &p, 0), &rho, &ct, Some((0, 249_375_000))).is_none());
    // An ordinary note reads its own asset and value, whatever the event says.
    let (p2, ct2) = owner.deposit_note(None, 2, 5_000, &[0x11; 32]).unwrap();
    let cm2 = deposit_commitment(2, 5_000, &p2, 0);
    let n2 = enc::try_decrypt_deposit(sk, &cm2, &rho, &ct2, Some((9, 1))).unwrap();
    assert_eq!((n2.asset, n2.value), (2, 5_000));
    // A template made for another wallet: never this one's.
    let other = Session::new(&seed(8), 0, CHAIN, POOL, 0).unwrap();
    let (p3, ct3) = template_note(&other.address(), &[0x5a; 32]).unwrap();
    let cm3 = deposit_commitment(1, 249_375_000, &p3, 0);
    assert!(enc::try_decrypt_deposit(sk, &cm3, &rho, &ct3, Some((1, 249_375_000))).is_none());
}
