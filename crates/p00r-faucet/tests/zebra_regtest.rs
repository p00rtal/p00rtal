//! Real Zcash backend against a live zebrad 7 regtest (run by `infra/faucet/e2e-zebra.sh`):
//! the faucet's float pays a shielded UA, zebrad accepts and mines the transaction, and the
//! recipient's viewing key decrypts the Ironwood note from the mined block.
//!
//! `FAUCET_ZEBRA_RPC=http://127.0.0.1:18299 FAUCET_ZEC_KEY=…/zec.key \
//!   cargo test --release --test zebra_regtest -- --ignored --nocapture`
#![cfg(feature = "zec")]

use orchard::keys::{FullViewingKey, PreparedIncomingViewingKey, Scope, SpendingKey};
use p00r_faucet::server::config::Config;
use p00r_faucet::server::payout::zec::{FloatKey, ZecPayout};
use p00r_faucet::server::payout::{Payout, Rpc};
use serde_json::json;
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::BranchId;

#[test]
#[ignore = "needs a zebrad regtest: infra/faucet/e2e-zebra.sh"]
fn pays_a_shielded_ua_on_zebrad_regtest() {
    let rpc_url = std::env::var("FAUCET_ZEBRA_RPC").expect("FAUCET_ZEBRA_RPC");
    let key_path = std::env::var("FAUCET_ZEC_KEY").expect("FAUCET_ZEC_KEY");
    let cfg = Config::parse(&json!({
        "faucet_id": "zebra-e2e", "state_dir": "/nonexistent",
        "zec": {"backend": "rpc", "rpc": rpc_url, "network": "regtest", "expect_chain": "test", "amount_zat": 25_000_000, "daily_cap_zat": 1_000_000_000, "min_conf": 100, "change_split": 3}
    }))
    .unwrap();
    let z = cfg.zec.unwrap();
    let mut backend = ZecPayout::new(&z, FloatKey::from_file(std::path::Path::new(&key_path)).unwrap()).unwrap();
    let before = backend.balances().unwrap()[0].1;
    println!("float {} holds {before} zat spendable", backend.taddr());
    assert!(before > 25_000_000, "mine to the float first");

    let sk: SpendingKey = (0u8..).find_map(|i| Option::<SpendingKey>::from(SpendingKey::from_bytes([i; 32]))).unwrap();
    let fvk = FullViewingKey::from(&sk);
    let ua = "uregtest1xa48x3xe5463kc67cusrfr2ymsxhez87r8jt6tj7dl6u2y04zxd8gpjd3xauzaula0zqu0z6th8yza0dy3pgzp7cewadwzep4gwcuunf";
    assert!((backend.address_check())(ua));

    let t = std::time::Instant::now();
    let items = backend.amounts();
    let out = backend.pay(ua, &items);
    println!("pay: {:?} in {:.1} s", out, t.elapsed().as_secs_f64());
    assert_eq!(out.error, None);
    let txid = out.txids[0].clone();

    // A second payout right away spends the other coins (no wait for change).
    let out2 = backend.pay(ua, &items);
    assert_eq!(out2.error, None, "back-to-back payout");

    let rpc = Rpc::new(&rpc_url);
    rpc.call("generate", json!([1])).unwrap();
    let v = rpc.call("getrawtransaction", json!([txid, 1])).unwrap();
    assert!(v["height"].as_u64().unwrap_or(0) > 0, "payout mined");
    let raw = p00r_faucet::hex::decode(v["hex"].as_str().unwrap()).unwrap();
    let tx = Transaction::read(&raw[..], BranchId::Nu7).unwrap();
    let ivk = PreparedIncomingViewingKey::new(&fvk.to_ivk(Scope::External));
    let (note, _, _) = tx
        .ironwood_bundle()
        .unwrap()
        .actions()
        .iter()
        .find_map(|a| zcash_note_encryption::try_note_decryption(&orchard::note_encryption::IronwoodDomain::for_action(a), &ivk, a))
        .expect("recipient decrypts its note");
    assert_eq!(note.value().inner(), 25_000_000);
    let v2 = rpc.call("getrawtransaction", json!([out2.txids[0], 1])).unwrap();
    assert!(v2["height"].as_u64().unwrap_or(0) > 0, "second payout mined");
    println!("mined at height {}; recipient decrypted {} zat", v["height"], note.value().inner());
}
