//! W1: a payment built by the wasm-compatible code path, checked natively the way the worker
//! checks its own Lane P payments (crates/p00r-worker/src/zwallet.rs tests): parse under our
//! chain's branch, v6, the action proof against the post-NU6.3 verifying key, the value
//! balance, plus the spend authorization and binding signatures over the ZIP 244 sighash
//! recomputed from the parsed bytes, and the LP's side: trial decryption with its ivk, the fill
//! memo, the memo rule with the payer's opening.
//!
//! `ZWEB_RAW=<file with the hex the tab returned>` also checks a transaction built in WASM.

use orchard::{
    bundle::BundleVersion,
    circuit::VerifyingKey,
    keys::{FullViewingKey, PreparedIncomingViewingKey, Scope, SpendingKey},
    note_encryption::IronwoodDomain,
};
use p00r_zweb::*;
use rand::SeedableRng;
use zcash_primitives::transaction::{
    Authorization, Transaction, TransactionData, TxVersion,
    sighash::{PrecomputedSighashData, SignableInput},
};
use zcash_protocol::consensus::BranchId;

const BINDING: [u8; 32] = [0x42; 32];

/// A parsed, authorized transaction with no transparent bundle, as the sighash wants it.
struct Parsed;

impl Authorization for Parsed {
    type TransparentAuth = zcash_transparent::bundle::EffectsOnly;
    type SaplingAuth = sapling_crypto::bundle::Authorized;
    type OrchardAuth = orchard::bundle::Authorized;
}

fn lp() -> FullViewingKey {
    FullViewingKey::from(&SpendingKey::from_bytes([7; 32]).unwrap())
}

/// What the chain and the LP would check; returns (value balance, value paid to the LP).
fn check(raw: &[u8], height: u32, vk: &VerifyingKey) -> (i64, u64) {
    let branch = branch(height);
    assert_eq!(branch, BranchId::Nu7, "our chain is NU7 from height 2");
    let tx = Transaction::read(raw, branch).expect("parses under our branch");
    assert_eq!(tx.version(), TxVersion::V6);
    assert_eq!(tx.consensus_branch_id(), branch, "consensus branch id in the header");
    assert!(tx.transparent_bundle().is_none() && tx.sapling_bundle().is_none() && tx.orchard_bundle().is_none(), "Ironwood only");
    let b = tx.ironwood_bundle().expect("an Ironwood bundle").clone();
    assert_eq!(b.actions().len(), ACTIONS);
    assert!(b.flags().spends_enabled() && b.flags().outputs_enabled());
    assert!(b.verify_proof(vk).is_ok(), "action proof");
    let vb = i64::from(*b.value_balance());
    assert_eq!(vb as u64, fee(ACTIONS).unwrap(), "value balance = the fee: nothing else leaves the pool");

    // Signatures over the sighash recomputed from the parsed transaction.
    // (Rebuilt with the parsed parts under an authorization type the sighash accepts: there is
    // no transparent bundle, so `EffectsOnly` carries nothing.)
    let parts = TransactionData::<Parsed>::from_parts_v6(tx.consensus_branch_id(), tx.lock_time(), tx.expiry_height(), None, None, None, Some(b.clone()));
    let sighash: [u8; 32] = *PrecomputedSighashData::new_zip244(parts).unwrap().signature_hash(&SignableInput::Shielded).as_ref();    for a in b.actions() {
        assert!(a.rk().verify(&sighash, a.authorization()).is_ok(), "spend authorization signature");
    }
    assert!(b.binding_validating_key().verify(&sighash, b.authorization().binding_signature()).is_ok(), "binding signature");

    // The LP: finds its note by trial decryption and reads the fill memo.
    let ivk = PreparedIncomingViewingKey::new(&lp().to_ivk(Scope::External));
    let mut paid = 0;
    for a in b.actions() {
        if let Some((n, _, m)) = zcash_note_encryption::try_note_decryption(&IronwoodDomain::for_action(a), &ivk, a) {
            assert_eq!(p00r_memo::parse_fill_memo(&m).unwrap(), BINDING, "fill memo");
            paid += n.value().inner();
        }
    }
    (vb, paid)
}

#[test]
fn tab_payment_is_valid_for_our_chain_and_the_lp_recognises_it() {
    let mut rng = rand::rngs::StdRng::seed_from_u64(7);
    let seed = [0x5au8; 64];
    let sk = spending_key(&seed, 0).unwrap();
    let fvk = FullViewingKey::from(&sk);
    let note = fixture_note(&fvk, 1_000_000, &mut rng).unwrap();
    let nf = note.nullifier(&fvk);
    let (anchor, path) = single_leaf_witness(&note);
    let height = 1_000;
    let req = Request { to: lp().address_at(3u32, Scope::External), amount: 250_000, memo: p00r_memo::fill_memo(&BINDING), target_height: height, expiry: height + 20 };

    let pk = proving_key();
    let built = build_unproven(&sk, Spendable { note, path }, anchor, &req, &mut rng).unwrap();
    let p = prove_and_sign(&pk, built, &mut rng).unwrap();
    assert_eq!(p.fee, 10_000, "ZIP 317: 2 Ironwood actions");

    let vk = VerifyingKey::build(BundleVersion::ironwood_v3().circuit_version());
    let (vb, paid) = check(&p.raw, height, &vk);
    assert_eq!((vb, paid), (10_000, 250_000));

    let tx = Transaction::read(&p.raw[..], BranchId::Nu7).unwrap();
    assert_eq!(tx.txid().to_string(), p.txid);
    assert_eq!(u32::from(tx.expiry_height()), height + 20);
    let b = tx.ironwood_bundle().unwrap();
    assert_eq!(*b.anchor(), anchor);
    assert!(b.actions().iter().any(|a| *a.nullifier() == nf), "spends the note");
    // The claim side: the payer's opening (recovered with its ovk) passes the memo rule for
    // this fill only, and names the LP's receiver and the amount.
    let f = p00r_memo::ActionFields::from(&b.actions()[p.action_index as usize]);
    let n = p00r_memo::check_memo_binding(&f, &p.opening, &BINDING).expect("memo binds this fill");
    assert_eq!(n.value().inner(), 250_000);
    assert_eq!(n.recipient().to_raw_address_bytes(), req.to.to_raw_address_bytes());
    let mut other = BINDING;
    other[0] ^= 1;
    assert!(p00r_memo::check_memo_binding(&f, &p.opening, &other).is_err());
    // The change is ours: the payer's internal ivk decrypts note value − amount − fee.
    let ivk = PreparedIncomingViewingKey::new(&fvk.to_ivk(Scope::Internal));
    let change: u64 = b.actions().iter().filter_map(|a| zcash_note_encryption::try_note_decryption(&IronwoodDomain::for_action(a), &ivk, a)).map(|(n, _, _)| n.value().inner()).sum();
    assert_eq!(change, 1_000_000 - 250_000 - 10_000);

    // Refusals: not enough value, a past expiry.
    let mut rng2 = rand::rngs::StdRng::seed_from_u64(8);
    let note = fixture_note(&fvk, 1_000_000, &mut rng2).unwrap();
    let (anchor, path) = single_leaf_witness(&note);
    let big = Request { amount: 995_000, ..req };
    assert!(build_unproven(&sk, Spendable { note, path }, anchor, &big, &mut rng2).is_err());
    let note = fixture_note(&fvk, 1_000_000, &mut rng2).unwrap();
    let (anchor, path) = single_leaf_witness(&note);
    let late = Request { amount: 1, expiry: height - 1, ..big };
    assert!(build_unproven(&sk, Spendable { note, path }, anchor, &late, &mut rng2).is_err());
}

/// A transaction the WASM build returned (hex in the file `ZWEB_RAW`), checked the same way.
#[test]
fn wasm_built_payment_verifies_natively() {
    let Ok(path) = std::env::var("ZWEB_RAW") else {
        eprintln!("ZWEB_RAW not set: skipped");
        return;
    };
    let hex = std::fs::read_to_string(path).unwrap();
    let hex = hex.trim();
    let raw: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
    let vk = VerifyingKey::build(BundleVersion::ironwood_v3().circuit_version());
    let (vb, paid) = check(&raw, 1_000, &vk);
    assert_eq!((vb, paid), (10_000, 250_000));
}
