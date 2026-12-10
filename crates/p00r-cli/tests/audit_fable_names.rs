//! audit-fable, area NAMES (2026-12-09): the command line's name steps against a stand-in chain
//! (no network, no words file; the registry's live build, where a transfer keeps the record's
//! values). Tests named `finding_*` assert the behaviour their finding describes; the findings
//! fixed since are regression tests here, named for the behaviour they hold
//! (docs/records/audit-fable/FIXES.md), and each ends with what a payer is given.
//!
//! `cargo test -j2 --locked --test audit_fable_names`

use p00r_cli::name::{self, NamesCfg, Record};
use p00r_cli::site::Rpc;
use p00r_cli::transport::{Reply, Transport};
use p00r_sdk::{Address, B256, U256};
use serde_json::{Value, json};
use std::cell::RefCell;

const ALICE: Address = Address::repeat_byte(0xa1);
const BOB: Address = Address::repeat_byte(0xb0);
const P_ALICE: B256 = B256::repeat_byte(0xaa);
const P_BOB: B256 = B256::repeat_byte(0xbb);
const Z_ALICE: &[u8] = b"utest1alicealicealice";

fn hx(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn w(x: u64) -> String {
    format!("{:064x}", U256::from(x))
}

fn a(x: Address) -> String {
    format!("{:0>64}", hx(x.as_slice()))
}

fn padded(b: &[u8]) -> String {
    let mut s = hx(b);
    while s.len() % 64 != 0 {
        s.push('0');
    }
    s
}

/// One label's registry (the live build): the record, its logs by block, the head; `said_head`
/// is what `eth_blockNumber` answers (a backend behind the one that answers `eth_call`).
struct Chain {
    rec: Record,
    logs: Vec<(u64, Value)>,
    head: u64,
    said_head: Option<u64>,
}

struct Site(RefCell<Chain>);

fn lh() -> B256 {
    p00r_sdk::names::labelhash("alice").unwrap()
}

impl Chain {
    fn set(&mut self, f: &name::Fields) {
        self.head += 10;
        self.rec.nonce += 1;
        self.rec.p00l_addr_hash = f.p00l_addr_hash;
        self.rec.evm_opt_in = f.evm_opt_in;
        self.rec.ext_hash = p00r_sdk::names::ext_hash(&f.zcash_shielded, &f.resolver_ref);
        self.rec.updated_block = self.head;
        let z_words = padded(&f.zcash_shielded).len() as u64 / 64;
        let data = format!(
            "0x{}{}{}{}{}{}{}{}{}",
            w(self.rec.nonce as u64),
            hx(f.p00l_addr_hash.as_slice()),
            a(f.evm_opt_in),
            w(160),
            w(160 + 32 + 32 * z_words),
            w(f.zcash_shielded.len() as u64),
            padded(&f.zcash_shielded),
            w(f.resolver_ref.len() as u64),
            padded(&f.resolver_ref)
        );
        self.logs.push((self.head, json!({"topics": ["0x472e51c8a571057bcb2ad0a73cdcb45a40678fddf34a87ce65ade8da6dd3d6a0", lh().to_string()], "data": data})));
    }

    fn transfer(&mut self, to: Address) {
        self.head += 10;
        self.rec.nonce += 1;
        self.rec.owner = to;
        self.logs.push((self.head, json!({"topics": [p00r_sdk::resolve::transferred_topic().to_string(), lh().to_string(), format!("0x{}", a(to))], "data": format!("0x{}", w(self.rec.nonce as u64))})));
    }

    fn renew(&mut self) {
        self.head += 10;
        self.rec.nonce += 1;
        self.logs.push((self.head, json!({"topics": [p00r_sdk::resolve::renewed_topic().to_string(), lh().to_string()], "data": format!("0x{}{}", w(self.rec.expires), w(self.rec.nonce as u64))})));
    }
}

impl Transport for Site {
    fn get(&self, _: &str) -> Result<Reply, String> {
        Err("no GET".into())
    }

    fn describe(&self) -> String {
        "a stand-in chain".into()
    }

    fn post(&self, _: &str, _: &str, body: &[u8]) -> Result<Reply, String> {
        let q: Value = serde_json::from_slice(body).unwrap();
        let c = self.0.borrow();
        let r = &c.rec;
        let result = match q["method"].as_str().unwrap() {
            "eth_call" => match &q["params"][0]["data"].as_str().unwrap()[..10] {
                "0xd1c60a3a" => json!(format!("0x{}{}{}{}{}{}{}{}", a(r.owner), w(r.expires), w(r.nonce as u64), hx(r.p00l_addr_hash.as_slice()), a(r.evm_opt_in), w(r.updated_block), w(r.generation as u64), hx(r.ext_hash.as_slice()))),
                "0x7dd56411" => json!(format!("0x{}", a(r.owner))),
                s => panic!("unexpected call {s}"),
            },
            "eth_blockNumber" => json!(format!("0x{:x}", c.said_head.unwrap_or(c.head))),
            "eth_getLogs" => {
                let f = &q["params"][0];
                let n = |k: &str| u64::from_str_radix(f[k].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
                let (from, to) = (n("fromBlock"), n("toBlock"));
                assert_eq!(f["address"].as_str().unwrap().to_lowercase(), nc().registry.to_string().to_lowercase(), "the filter names the registry");
                json!(c.logs.iter().filter(|(b, l)| *b >= from && *b <= to && l["topics"][0] == f["topics"][0] && l["topics"][1] == f["topics"][1]).map(|(_, l)| l.clone()).collect::<Vec<_>>())
            }
            m => panic!("unexpected {m}"),
        };
        Ok(Reply { status: 200, body: json!({"jsonrpc": "2.0", "id": q["id"], "result": result}).to_string().into_bytes() })
    }
}

fn nc() -> NamesCfg {
    NamesCfg { chain_id: 84532, registry: Address::repeat_byte(0x4e), endings: vec!["p00r".into()], log_chunk: 5000 }
}

/// alice claimed alice.p00r (her p00l address and her Zcash address), then it was transferred to
/// bob with no clear (a plain `Transfer`: the live finding of 2026-12-09, and what the executor
/// still takes and anyone may send to the registry).
fn transferred_to_bob() -> Site {
    let rec = Record { owner: ALICE, expires: 2_000_000_000, nonce: 0, generation: 1, ..Default::default() };
    let mut c = Chain { rec, logs: vec![], head: 1000, said_head: None };
    c.set(&name::Fields { p00l_addr_hash: P_ALICE, zcash_shielded: Z_ALICE.to_vec(), resolver_ref: vec![], evm_opt_in: Address::ZERO });
    c.transfer(BOB);
    Site(RefCell::new(c))
}

/// The record as the CLI reads it for a decision on its values: at one block (`record_pinned`).
fn read(site: &Site) -> (Record, bool, u64) {
    name::record_pinned(&Rpc::new(site), nc().registry, lh()).unwrap()
}

/// Regression for F-NAMES-01 (fixed 2026-12-09): `p00r name set` on a transferred name whose
/// values are void starts from empty fields (`fields_of` returns them and says so), as the app's
/// `readFields` does; `name show` prints no void value. After the transfer, the next step
/// `name show` prints (`p00r name set alice.p00r p00l mine`) signs bob's p00l address and nothing
/// of alice's; setting another field first (`evm`) signs no p00l address at all. No reader is
/// ever offered alice's addresses.
#[test]
fn name_set_on_a_void_name_starts_from_empty_fields() {
    let site = transferred_to_bob();
    let rpc = Rpc::new(&site);
    let (rec, live, at) = read(&site);
    assert!(live && rec.owner == BOB);
    // The readers agree before bob does anything: void, nothing to pay.
    assert!(name::records_void(&rpc, &nc(), lh(), &rec, at).unwrap().2);
    let shown = name::show(&rpc, &nc(), "alice.p00r").unwrap();
    assert_eq!((shown["recordsVoid"].as_bool(), shown["payable"].as_bool()), (Some(true), Some(false)));
    assert_eq!(shown["next"], json!("set your payment records: p00r name set alice.p00r p00l mine (and zcash mine, if you take Zcash)"));
    // `name show` prints none of the void values.
    for k in ["p00lAddrHash", "zcashShielded", "resolverRef", "evmOptIn"] {
        assert_eq!(shown[k], Value::Null, "{k} of a void record is not shown");
    }

    // bob follows it: `p00r name set alice.p00r p00l mine` (main.rs: fields_of, then set_field).
    let (cur, void) = name::fields_of(&rpc, &nc(), lh(), &rec, at).unwrap();
    assert!(void, "name set says the records were the previous owner's");
    assert_eq!(cur, name::Fields::default(), "the update starts from empty fields");
    let (new, warn) = name::set_field(&cur, "p00l", "mine", Some(P_BOB)).unwrap();
    assert_eq!(warn, None);
    assert_eq!(new, name::Fields { p00l_addr_hash: P_BOB, ..Default::default() }, "bob's update carries nothing of alice's");
    // The update lands (signed by bob at the record's next nonce).
    site.0.borrow_mut().set(&new);
    let (rec, live, at) = read(&site);
    assert!(!name::records_void(&rpc, &nc(), lh(), &rec, at).unwrap().2, "set at the latest nonce: clean");
    let shown = name::show(&rpc, &nc(), "alice.p00r").unwrap();
    assert_eq!((shown["p00lAddrHash"].as_str(), shown["zcashShielded"].as_str()), (Some(P_BOB.to_string().as_str()), Some("")), "bob's p00l address, an empty Zcash field");
    let r = name::resolve_name(&rpc, &nc(), "alice.p00r").unwrap();
    assert_eq!((r["ownerChanged"].as_bool(), r["owner"].as_str()), (Some(false), Some(BOB.to_string().as_str())));
    assert_eq!(r["zcashShielded"], Value::Null, "a Zcash payer of bob's name is offered nothing");
    assert_eq!(r["pay"]["value"], json!(P_BOB.to_string()));
    assert!(live);

    // The other order: bob sets another field first (`p00r name set alice.p00r evm 0x…`).
    let site = transferred_to_bob();
    let rpc = Rpc::new(&site);
    let (rec, _, at) = read(&site);
    let (cur, _) = name::fields_of(&rpc, &nc(), lh(), &rec, at).unwrap();
    let (new, _) = name::set_field(&cur, "evm", &BOB.to_string(), Some(P_BOB)).unwrap();
    assert_eq!(new, name::Fields { evm_opt_in: BOB, ..Default::default() }, "bob's update carries no p00l address of alice's");
    site.0.borrow_mut().set(&new);
    let (rec, live, at) = read(&site);
    let void = name::records_void(&rpc, &nc(), lh(), &rec, at).unwrap().2;
    // `p00r pay alice.p00r …`: no p00l address, nothing sent.
    assert!(name::check_pay(None, "alice", &rec, live, void).unwrap_err().contains("has no p00l address"));
    let r = name::resolve_name(&rpc, &nc(), "alice.p00r").unwrap();
    assert_eq!((r["pay"]["target"].as_str(), r["pay"]["value"].as_str()), (Some("evm"), Some(BOB.to_checksum(None).as_str())), "only what bob set");
}

/// Regression for F-NAMES-02 (fixed 2026-12-09) on the command line: the record is read at one
/// block (`record_pinned`) and the values stand only when every intent after their set is found
/// as a `Renewed` up to that block. A backend behind the one that answered `recordOf` (here its
/// `eth_blockNumber` one block behind the transfer, while `eth_call` answers at the head) leaves
/// the intent unexplained: void, `p00r pay` sends nothing. A renewal that is found keeps the name
/// payable; the same renewal behind a lagging head voids until the backend catches up.
#[test]
fn a_head_behind_the_record_read_voids_the_values() {
    let site = transferred_to_bob();
    let rpc = Rpc::new(&site);
    let (rec, _live, at) = read(&site);
    assert_eq!((rec.owner, rec.nonce), (BOB, 2));
    assert!(name::records_void(&rpc, &nc(), lh(), &rec, at).unwrap().2, "an up-to-date backend: void");
    let transfer_block = site.0.borrow().head;
    site.0.borrow_mut().said_head = Some(transfer_block - 1);
    let (rec, live, at) = read(&site);
    assert_eq!((rec.owner, at), (BOB, transfer_block - 1), "eth_call answered at the head, the pin one block behind");
    let void = name::records_void(&rpc, &nc(), lh(), &rec, at).unwrap().2;
    assert!(void, "one block behind: no renewal explains nonce 2, void");
    assert!(name::check_pay(None, "alice", &rec, live, void).unwrap_err().contains("changed owner"));
    assert_eq!(name::show(&rpc, &nc(), "alice.p00r").unwrap()["payable"], json!(false));
    assert_eq!(name::resolve_name(&rpc, &nc(), "alice.p00r").unwrap()["pay"], Value::Null);

    // No transfer, a renewal by alice (nonce 2): payable when its log is found, void while the
    // head the reads are pinned to is behind it.
    let rec = Record { owner: ALICE, expires: 2_000_000_000, nonce: 0, generation: 1, ..Default::default() };
    let mut c = Chain { rec, logs: vec![], head: 1000, said_head: None };
    c.set(&name::Fields { p00l_addr_hash: P_ALICE, ..Default::default() });
    c.renew();
    let site = Site(RefCell::new(c));
    let rpc = Rpc::new(&site);
    let (rec, live, at) = read(&site);
    let void = name::records_void(&rpc, &nc(), lh(), &rec, at).unwrap().2;
    assert_eq!(name::check_pay(None, "alice", &rec, live, void), Ok(P_ALICE));
    let renew_block = site.0.borrow().head;
    site.0.borrow_mut().said_head = Some(renew_block - 1);
    let (rec, live, at) = read(&site);
    let void = name::records_void(&rpc, &nc(), lh(), &rec, at).unwrap().2;
    assert!(name::check_pay(None, "alice", &rec, live, void).is_err());
}

/// F-NAMES-03 through the WASM binding's JSON (crates/p00r-sdk-wasm `namesResolveFinish`, linked
/// natively here): called as before 2026-12-09 (no `transfers`), the answer says
/// `ownerCheck: "pending"` and still carries alice's `p00l` and `zcashShielded`.
#[test]
fn finding_03_the_wasm_answer_carries_the_values_while_pending() {
    let site = transferred_to_bob();
    let c = site.0.borrow();
    let r = &c.rec;
    let record_of = format!("0x{}{}{}{}{}{}{}{}", a(r.owner), w(r.expires), w(r.nonce as u64), hx(r.p00l_addr_hash.as_slice()), a(r.evm_opt_in), w(r.updated_block), w(r.generation as u64), hx(r.ext_hash.as_slice()));
    let owner_of = format!("0x{}", a(r.owner));
    let logs: Vec<Value> = c.logs.iter().filter(|(b, l)| *b == r.updated_block && l["topics"][0] == "0x472e51c8a571057bcb2ad0a73cdcb45a40678fddf34a87ce65ade8da6dd3d6a0").map(|(_, l)| l.clone()).collect();
    assert_eq!(logs.len(), 1);
    let got = p00r_sdk_wasm::resolve::finish(&json!({"name": "alice.p00r", "endings": ["p00r"], "recordOf": record_of, "ownerOf": owner_of, "logs": logs})).unwrap();
    assert_eq!(got["ownerCheck"], json!("pending"));
    assert_eq!(got["owner"].as_str().unwrap().to_lowercase(), BOB.to_string().to_lowercase());
    assert_eq!(got["targets"], json!([]), "the kit's chooser refuses (holds)");
    assert_eq!(p00r_sdk_wasm::resolve::pay_to(&got, &json!({})).unwrap(), Value::Null, "namesPayTo refuses (holds)");
    assert_eq!(got["p00l"], json!(P_ALICE.to_string()), "the answer's p00l is alice's");
    assert_eq!(got["zcashShielded"], json!(String::from_utf8_lossy(Z_ALICE)), "and its Zcash address");
    assert_eq!(got["warnings"], json!([]));
}
