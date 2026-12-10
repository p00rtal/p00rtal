//! The p00rnames resolver kit against `tests/vectors/resolver-v1.json`, made by
//! `gen_vectors_resolver.py` with no Rust (an internal record §7). The same
//! file is read by the WASM binding's Node test and the copyable JS example. Stage: local testing.
//!
//! Every case runs twice: through the sans-I/O steps, and through `Resolver::resolve` over a
//! stand-in `NamesRpc` that answers from the vector (and refuses a log query the kit should not
//! make).

use p00r_sdk::resolve::{self, Log, NamesRpc, Resolution, Resolver, Target};
use p00r_sdk::{Address, B256};
use serde_json::Value;
use std::cell::Cell;

fn v() -> Value {
    serde_json::from_str(include_str!("vectors/resolver-v1.json")).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    let h = v.as_str().unwrap().trim_start_matches("0x");
    (0..h.len() / 2).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn b(v: &Value) -> B256 {
    v.as_str().unwrap().parse().unwrap()
}

fn hex(b: &[u8]) -> String {
    let mut s = String::from("0x");
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

fn logs(c: &Value) -> Vec<Log> {
    c["logs"].as_array().unwrap().iter().map(|l| Log { topics: l["topics"].as_array().unwrap().iter().map(b).collect(), data: bytes(&l["data"]) }).collect()
}

fn opt(v: Option<String>) -> Value {
    v.map(Value::String).unwrap_or(Value::Null)
}

fn check(c: &Value, r: &Resolution) {
    let w = &c["resolution"];
    let name = c["case"].as_str().unwrap();
    assert_eq!(r.label, w["label"].as_str().unwrap(), "{name}");
    assert_eq!(r.labelhash, b(&w["labelhash"]), "{name}");
    assert_eq!(r.owner.to_checksum(None), w["owner"].as_str().unwrap(), "{name}");
    assert_eq!(r.expires, w["expires"].as_u64().unwrap(), "{name}");
    assert_eq!(r.generation as u64, w["generation"].as_u64().unwrap(), "{name}");
    assert_eq!(opt(r.p00l.map(|h| h.to_string())), w["p00l"], "{name}");
    assert_eq!(opt(r.zcash_shielded.clone()), w["zcashShielded"], "{name}");
    assert_eq!(opt(r.zcash_shielded_kind.map(|k| k.as_str().into())), w["zcashShieldedKind"], "{name}");
    assert_eq!(opt(r.zcash_transparent.clone()), w["zcashTransparent"], "{name}");
    assert_eq!(opt(r.evm.map(|a| a.to_checksum(None))), w["evm"], "{name}");
    assert_eq!(opt(r.contenthash.as_deref().map(hex)), w["contenthash"], "{name}");
    assert_eq!(opt(r.onion.as_deref().map(hex)), w["onion"], "{name}");
    assert_eq!(opt(r.resolver_url.clone()), w["resolverUrl"], "{name}");
    let warns: Vec<&str> = r.warnings.iter().map(|w| w.code()).collect();
    let want: Vec<&str> = w["warnings"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
    assert_eq!(warns, want, "{name}");
    for p in c["payTo"].as_array().unwrap() {
        let ts = |k: &str| -> Vec<Target> { p[k].as_array().unwrap().iter().map(|t| Target::parse(t.as_str().unwrap()).unwrap()).collect() };
        let got = r.pay_to(&ts("priority"), &ts("supports"));
        match (&got, &p["choice"]) {
            (None, Value::Null) => {}
            (Some(g), w) => {
                assert_eq!(g.target.as_str(), w["target"].as_str().unwrap(), "{name} {p}");
                assert_eq!(g.value, w["value"].as_str().unwrap(), "{name} {p}");
                assert_eq!(g.public, w["public"].as_bool().unwrap(), "{name} {p}");
                assert_eq!(g.skipped_private, w["skippedPrivate"].as_bool().unwrap(), "{name} {p}");
            }
            (None, w) => panic!("{name}: no choice, want {w}"),
        }
    }
    for (coin, want) in c["addr"].as_object().unwrap() {
        assert_eq!(opt(r.addr(coin.parse().unwrap())), *want, "{name} coin {coin}");
    }
}

#[test]
fn names_parse_as_the_vectors() {
    let f = v();
    let endings: Vec<String> = f["endings"].as_array().unwrap().iter().map(|e| e.as_str().unwrap().to_string()).collect();
    for (name, want) in f["names"].as_object().unwrap() {
        match resolve::parse_name(name, &endings) {
            Ok(q) => {
                assert_eq!(q.label, want["label"].as_str().unwrap(), "{name:?}");
                assert_eq!(q.ending.as_deref(), want["ending"].as_str(), "{name:?}");
                assert_eq!(q.labelhash, b(&want["labelhash"]), "{name:?}");
            }
            Err(e) => assert_eq!(e.code(), want["error"].as_str().unwrap_or("(ok)"), "{name:?}"),
        }
    }
    assert_eq!(hex(&resolve::record_of_call(B256::ZERO)[..4]), f["selectors"]["recordOf"].as_str().unwrap());
    assert_eq!(hex(&resolve::owner_of_call(B256::ZERO)[..4]), f["selectors"]["ownerOf"].as_str().unwrap());
    assert_eq!(hex(&resolve::endings_call()[..4]), f["selectors"]["endings"].as_str().unwrap());
    assert_eq!(resolve::record_set_topic(), b(&f["recordSetTopic"]));
}

#[test]
fn every_case_resolves_as_the_vectors_step_by_step() {
    let f = v();
    let endings: Vec<String> = f["endings"].as_array().unwrap().iter().map(|e| e.as_str().unwrap().to_string()).collect();
    for c in f["cases"].as_array().unwrap() {
        let q = resolve::parse_name(c["name"].as_str().unwrap(), &endings).unwrap();
        let rec = resolve::decode_record(&bytes(&c["recordOf"])).unwrap();
        let owner = resolve::decode_owner(&bytes(&c["ownerOf"])).unwrap();
        let filt = resolve::set_filter(q.labelhash, &rec).filter(|_| owner != Address::ZERO);
        match (&filt, &c["logFilter"]) {
            (None, Value::Null) => {}
            (Some(x), w) => {
                assert_eq!(x.block, w["block"].as_u64().unwrap());
                assert_eq!(x.topics.to_vec(), w["topics"].as_array().unwrap().iter().map(b).collect::<Vec<_>>());
            }
            (None, w) => panic!("{}: no filter, want {w}", c["case"]),
        }
        let out = resolve::finish(&q, &rec, owner, &logs(c));
        match c.get("error") {
            Some(e) => assert_eq!(out.unwrap_err().code(), e.as_str().unwrap(), "{}", c["case"]),
            None => {
                let r = out.unwrap();
                // Every case's record was set at its latest intent (its RecordSet given): clean,
                // no Renewed query (the void rule has its own cases, below).
                assert_eq!((r.owner_check, r.renewals_filter()), (resolve::OwnerCheck::Clean, None), "{}", c["case"]);
                check(c, &r)
            }
        }
    }
}

/// A `NamesRpc` answering one case from the vector; counts log queries.
struct Stand<'a> {
    c: &'a Value,
    registry: Address,
    log_queries: Cell<u32>,
    range_queries: Cell<u32>,
}

fn stand<'a>(c: &'a Value, registry: Address) -> Stand<'a> {
    Stand { c, registry, log_queries: Cell::new(0), range_queries: Cell::new(0) }
}

/// The block a `Stand` is read at.
const STAND_AT: u64 = 0x99;

impl NamesRpc for Stand<'_> {
    fn block_number(&self) -> Result<u64, String> {
        Ok(STAND_AT)
    }

    fn eth_call(&self, to: Address, data: &[u8], block: u64) -> Result<Vec<u8>, String> {
        assert_eq!((to, block), (self.registry, STAND_AT), "every call at the pinned block");
        match &data[..4] {
            [0xd1, 0xc6, 0x0a, 0x3a] => Ok(bytes(&self.c["recordOf"])),
            [0x7d, 0xd5, 0x64, 0x11] => Ok(bytes(&self.c["ownerOf"])),
            _ => Err("unexpected call".into()),
        }
    }

    /// The record's RecordSet, at its updatedBlock: the vector's logs. No vector case needs the
    /// Renewed range (each record was set at its latest intent): that read is counted, empty.
    fn get_logs(&self, address: Address, topics: &[B256], from: u64, to: u64) -> Result<Vec<Log>, String> {
        assert_eq!(address, self.registry);
        assert_eq!(topics.len(), 2);
        let rec = resolve::decode_record(&bytes(&self.c["recordOf"])).unwrap();
        if topics[0] != resolve::record_set_topic() {
            assert_eq!((topics[0], from, to), (resolve::renewed_topic(), rec.updatedBlock, STAND_AT));
            self.range_queries.set(self.range_queries.get() + 1);
            return Ok(vec![]);
        }
        assert_eq!((from, to), (rec.updatedBlock, rec.updatedBlock), "{}: only the record's block", self.c["case"]);
        if let Some(w) = self.c["logFilter"].as_object() {
            assert_eq!(from, w["block"].as_u64().unwrap());
        }
        self.log_queries.set(self.log_queries.get() + 1);
        Ok(logs(self.c))
    }
}

/// `voidRule` (audit-fable F-NAMES-02, positive evidence): the rule alone, and through
/// `Resolver::resolve` over a stand-in chain at the vector's block, for every case.
#[test]
fn the_void_rule_holds_as_the_vectors() {
    let f = v();
    let vr = &f["voidRule"];
    let lh = b(&vr["labelhash"]);
    assert_eq!(resolve::renewed_topic(), b(&vr["renewedTopic"]));
    assert_eq!(resolve::transferred_topic(), b(&vr["transferredTopic"]));
    let registry: Address = f["registry"].as_str().unwrap().parse().unwrap();
    let r = Resolver::new(registry, vec!["p00r".into()]);
    struct VoidStand<'a>(&'a Value, u64, Address);
    impl NamesRpc for VoidStand<'_> {
        fn block_number(&self) -> Result<u64, String> {
            Ok(self.1)
        }
        fn eth_call(&self, _: Address, data: &[u8], block: u64) -> Result<Vec<u8>, String> {
            assert_eq!(block, self.1);
            Ok(bytes(&self.0[if data[..4] == [0xd1, 0xc6, 0x0a, 0x3a] { "recordOf" } else { "ownerOf" }]))
        }
        fn get_logs(&self, address: Address, topics: &[B256], from: u64, to: u64) -> Result<Vec<Log>, String> {
            assert_eq!(address, self.2);
            let k = if topics[0] == resolve::record_set_topic() { "recordSetLogs" } else { "renewalLogs" };
            if k == "renewalLogs" {
                assert_eq!(to, self.1, "the renewals scanned to the block the record was read at");
            }
            let _ = from;
            Ok(self.0[k].as_array().unwrap().iter().map(|l| Log { topics: l["topics"].as_array().unwrap().iter().map(b).collect(), data: bytes(&l["data"]) }).collect())
        }
    }
    for c in vr["cases"].as_array().unwrap() {
        let name = c["case"].as_str().unwrap();
        let want = c["void"].as_bool().unwrap();
        let ls: Vec<Log> = c["renewalLogs"].as_array().unwrap().iter().map(|l| Log { topics: l["topics"].as_array().unwrap().iter().map(b).collect(), data: bytes(&l["data"]) }).collect();
        let set = c["setNonce"].as_u64().map(|n| n as u32);
        assert_eq!(resolve::void_by_renewals(lh, set, c["nonce"].as_u64().unwrap() as u32, &ls), want, "{name}: the rule");
        let got = r.resolve(&VoidStand(c, vr["block"].as_u64().unwrap(), registry), "alice.p00r").unwrap();
        assert_eq!(got.owner_changed(), want, "{name}: Resolver::resolve");
        assert_eq!(got.pay_to(&resolve::DEFAULT_PRIORITY, &[]).is_some(), !want, "{name}: paid only when clean");
    }
}

#[test]
fn every_case_resolves_as_the_vectors_through_the_rpc_trait() {
    let f = v();
    let registry: Address = f["registry"].as_str().unwrap().parse().unwrap();
    let endings: Vec<String> = f["endings"].as_array().unwrap().iter().map(|e| e.as_str().unwrap().to_string()).collect();
    let r = Resolver::new(registry, endings);
    for c in f["cases"].as_array().unwrap() {
        let rpc = stand(c, registry);
        let out = r.resolve(&rpc, c["name"].as_str().unwrap());
        assert!(rpc.log_queries.get() <= 1, "at most one eth_getLogs of the record's block");
        assert!(rpc.range_queries.get() <= 1, "at most one Transferred query");
        // With its RecordSet given, a record set at its latest intent needs no Transferred query.
        if !c["logs"].as_array().unwrap().is_empty() && c.get("error").is_none() {
            assert_eq!(rpc.range_queries.get(), 0, "{}", c["case"]);
        }
        match c.get("error") {
            Some(e) => assert_eq!(out.unwrap_err().code(), e.as_str().unwrap(), "{}", c["case"]),
            None => check(c, &out.unwrap()),
        }
    }
}

#[test]
fn every_ending_names_the_same_record() {
    let f = v();
    let registry: Address = f["registry"].as_str().unwrap().parse().unwrap();
    let endings: Vec<String> = f["endings"].as_array().unwrap().iter().map(|e| e.as_str().unwrap().to_string()).collect();
    let c = f["cases"].as_array().unwrap().iter().find(|c| c["case"] == "bob").unwrap();
    let r = Resolver::new(registry, endings.clone());
    let first = r.resolve(&stand(c, registry), "bob.p00r").unwrap();
    for e in &endings {
        let got = r.resolve(&stand(c, registry), &format!("BOB.{}", e.to_uppercase())).unwrap();
        assert_eq!(got, first, "bob.{e}");
    }
}
