//! `p00r pool register` (and the key step of `name claim`) against stand-ins (no network, no
//! chain).
//!
//! - **The tab's item, byte for byte**: the golden file tests/vectors/keyreg.json was made by the
//!   web app's own WASM modules on pools.js `registerKey`'s path (tests/wasm-keyreg.mjs; their
//!   SHA-256 pins are in the file, the same as derive.json's); the item built here must equal it,
//!   and it must pass the house executor's checks (crates/p00r-worker/src/intentapi.rs `KeyRegSig`:
//!   the signature recovers to the owner, `ek` is 1,184 bytes and hashes to `ekHash` under
//!   `p00rPool_EKhash5`, the address hash is `keccak256(0x05 ‖ pk ‖ kpk ‖ ekHash)`).
//! - **The stand-in executor**: a site whose `/rpc` answers the key registry's `keyOf` and
//!   `publishedAt` and whose executor endpoint opens each sealed item with the test key, checks
//!   it as the worker does (and the nonce above the stored one), and "mines" it. The first
//!   register publishes; a second one says "already published" and sends nothing; `--check`
//!   reads only; a refusal is reported with the executor's reason, and a name claim's gate
//!   explains `pool register` when the key is not published.

use p00r_cli::keyreg::{self, Fields, Outcome, Sender, Status};
use p00r_cli::site::{Config, Rpc};
use p00r_cli::transport::{Reply, Transport};
use p00r_cli::words;
use p00r_sdk::key::DigestSigner as _;
use p00r_sdk::{Address, B256};
use p00r_zweb::scan::{hex, unhex};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::HashMap;
use std::time::Duration;

const REGISTRY: &str = "0x1dD49b70773e4E2CFB338832b0e659Cc59880bA8";

fn keccak(b: &[u8]) -> B256 {
    p00r_sdk_wasm::api::keccak(&format!("0x{}", hex(b))).unwrap().parse().unwrap()
}

fn words_of(fill: u8) -> p00r_cli::secret::Secret {
    p00r_cli::secret::Secret::new(p00r_sdk_wasm::seed::words_from_entropy(&[fill; 32]).unwrap())
}

fn keys(fill: u8) -> (p00r_sdk::key::Signer, Fields) {
    let w = words_of(fill);
    let owner = p00r_sdk_wasm::seed::evm_signer_at(w.expose(), keyreg::REG_INDEX).unwrap();
    let f = Fields::from_seed(&words::seed_bytes(&w).unwrap()).unwrap();
    (owner, f)
}

/// The house executor's checks of a `keyreg` item (intentapi.rs `KeyRegSig::from_json`,
/// `verify`, the BabyBear lanes of `pk`): Ok((owner, addrHash, nonce)) or the refusal's code.
fn worker_check(item: &Value, chain: u64, registry: Address) -> Result<(Address, B256, u64), &'static str> {
    if item["v"] != json!(1) || item["kind"] != "keyreg" {
        return Err("bad_message");
    }
    let m = &item["message"];
    let s = |k: &str| m[k].as_str().ok_or("bad_message");
    let owner: Address = s("owner")?.parse().map_err(|_| "bad_message")?;
    let pk: B256 = s("pk")?.parse().map_err(|_| "bad_message")?;
    let kpk: B256 = s("kpk")?.parse().map_err(|_| "bad_message")?;
    let ek_hash: B256 = s("ekHash")?.parse().map_err(|_| "bad_message")?;
    let nonce: u64 = s("nonce")?.parse().map_err(|_| "bad_message")?;
    let deadline: u64 = s("deadline")?.parse().map_err(|_| "bad_message")?;
    let ek = unhex(item["ek"].as_str().ok_or("bad_message")?.trim_start_matches("0x")).map_err(|_| "bad_message")?;
    let sig = unhex(item["sig"].as_str().ok_or("bad_message")?.trim_start_matches("0x")).map_err(|_| "bad_message")?;
    let d = p00r_sdk::eip712::KeyRegistry::new(chain, registry).p00l_key_digest(owner, pk, kpk, ek_hash, nonce, deadline);
    let got = p00r_sdk::key::Signature::from_bytes(&sig).and_then(|s| s.recover(d)).map_err(|_| "bad_signature")?;
    if got != owner {
        return Err("bad_signature");
    }
    if ek.len() != 1184 {
        return Err("bad_key_length");
    }
    let mut b = b"p00rPool_EKhash5".to_vec();
    b.extend_from_slice(&ek);
    if keccak(&b) != ek_hash {
        return Err("wrong_hash");
    }
    if !pk.as_slice().chunks(4).all(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]) < 2_013_265_921) {
        return Err("bad_message");
    }
    let mut a = vec![5u8];
    a.extend_from_slice(pk.as_slice());
    a.extend_from_slice(kpk.as_slice());
    a.extend_from_slice(ek_hash.as_slice());
    Ok((owner, keccak(&a), nonce))
}

#[test]
fn the_cli_signs_the_tabs_keyreg_item() {
    let v: Value = serde_json::from_str(include_str!("vectors/keyreg.json")).unwrap();
    let d: Value = serde_json::from_str(include_str!("vectors/derive.json")).unwrap();
    assert_eq!(v["pins"]["pkg/sdk/p00r_sdk_wasm_bg.wasm"], d["pins"]["pkg/sdk/p00r_sdk_wasm_bg.wasm"], "the same web app build as derive.json");
    let chain = v["chainId"].as_u64().unwrap();
    let items = v["items"].as_array().unwrap();
    assert!(items.len() >= 2);
    for it in items {
        let label = it["label"].as_str().unwrap();
        let (owner, f) = keys(it["entropyFill"].as_u64().unwrap() as u8);
        let want: Value = serde_json::from_str(it["body"].as_str().unwrap()).unwrap();
        let registry: Address = it["registry"].as_str().unwrap().parse().unwrap();
        assert_eq!(registry.to_string(), it["registry"].as_str().unwrap(), "{label}: EIP-55 as the tab");
        let m = &want["message"];
        let n = |k: &str| m[k].as_str().unwrap().parse::<u64>().unwrap();
        let body = keyreg::item(&owner, chain, registry, &f, n("nonce"), n("deadline")).unwrap();
        assert_eq!(body, it["body"].as_str().unwrap(), "{label}: the item, byte for byte");
        assert_eq!(f.addr_hash.to_string(), it["addrHash"].as_str().unwrap(), "{label}: address hash");
        assert_eq!(f.short, it["short"].as_str().unwrap(), "{label}: short address");
        let shorts: Vec<&str> = d["keys"].as_array().unwrap().iter().map(|k| k["p00lShort"].as_str().unwrap()).collect();
        assert!(shorts.contains(&f.short.as_str()), "{label}: the short address derive.json has");
        let (o, h, _) = worker_check(&want, chain, registry).unwrap();
        assert_eq!((o, h), (owner.address(), f.addr_hash), "{label}: the executor's checks pass");
        assert_ne!(owner.address(), p00r_sdk_wasm::seed::evm_signer(words_of(it["entropyFill"].as_u64().unwrap() as u8).expose()).unwrap().address(), "{label}: not the trip key");
    }
}

// ------------------------------------------------------------------ the stand-in site

#[derive(Default)]
struct Reg {
    /// owner -> (addrHash, block, nonce)
    key_of: HashMap<Address, (B256, u64, u64)>,
    published: HashMap<B256, u64>,
    items: Vec<Value>,
    states: HashMap<String, Value>,
    head: u64,
    /// The executor refuses the next item with this reason.
    refuse: Option<String>,
    posts: usize,
}

struct Site {
    registry: Address,
    chain: u64,
    sk: p00r_hybrid_kem::seal::SecretKey,
    ctx: String,
    st: RefCell<Reg>,
}

fn word_u(v: u64) -> String {
    format!("{v:064x}")
}

impl Site {
    fn call(&self, data: &str) -> String {
        let s = self.st.borrow();
        let arg = &data[10..];
        if data.starts_with(keyreg::KEY_OF) {
            let who = Address::from_slice(&unhex(&arg[24..64]).unwrap());
            let (h, b, n) = s.key_of.get(&who).copied().unwrap_or_default();
            format!("0x{}{}{}", hex(h.as_slice()), word_u(b), word_u(n))
        } else if data.starts_with(keyreg::PUBLISHED_AT) {
            let h: B256 = format!("0x{}", &arg[..64]).parse().unwrap();
            format!("0x{}", word_u(s.published.get(&h).copied().unwrap_or(0)))
        } else {
            panic!("eth_call {data}")
        }
    }

    /// The executor: open, check as the worker, then mine (or refuse).
    fn take(&self, body: &[u8]) -> Reply {
        let item: Value = serde_json::from_slice(&self.sk.open(self.ctx.as_bytes(), body).expect("sealed to the executor's key")).unwrap();
        let mut s = self.st.borrow_mut();
        s.posts += 1;
        s.items.push(item.clone());
        let id = format!("k{}", s.posts);
        let state = match (s.refuse.take(), worker_check(&item, self.chain, self.registry)) {
            (Some(r), _) => json!({"state": "refused", "reason": r}),
            (None, Err(code)) => json!({"state": "refused", "reason": code}),
            (None, Ok((owner, h, nonce))) => {
                let stored = s.key_of.get(&owner).map(|k| k.2).unwrap_or(0);
                if nonce <= stored {
                    json!({"state": "refused", "reason": "nonce_used"})
                } else {
                    s.head += 1;
                    let b = s.head;
                    s.key_of.insert(owner, (h, b, nonce));
                    s.published.entry(h).or_insert(b);
                    json!({"state": "mined", "tx": format!("0x{:064x}", b)})
                }
            }
        };
        s.states.insert(id.clone(), state);
        Reply { status: 202, body: json!({"id": id}).to_string().into_bytes() }
    }
}

impl Transport for Site {
    fn get(&self, path: &str) -> Result<Reply, String> {
        let id = path.strip_prefix("/intent/v1/intent/").unwrap_or_else(|| panic!("GET {path}"));
        Ok(match self.st.borrow().states.get(id) {
            Some(v) => Reply { status: 200, body: v.to_string().into_bytes() },
            None => Reply { status: 404, body: b"{}".to_vec() },
        })
    }
    fn post(&self, path: &str, ct: &str, body: &[u8]) -> Result<Reply, String> {
        if path == "/intent/v1/intent" {
            assert_eq!(ct, "application/octet-stream", "sealed, as the tab's transport");
            return Ok(self.take(body));
        }
        assert_eq!(path, "/rpc");
        let req: Value = serde_json::from_slice(body).unwrap();
        let p = &req["params"];
        let result = match req["method"].as_str().unwrap() {
            "eth_getBlockByNumber" => json!({"number": format!("0x{:x}", self.st.borrow().head), "timestamp": "0x6a000000"}),
            "eth_call" => {
                assert!(p[0]["to"].as_str().unwrap().eq_ignore_ascii_case(&self.registry.to_string()), "{p}");
                json!(self.call(p[0]["data"].as_str().unwrap()))
            }
            m => panic!("/rpc {m}"),
        };
        Ok(Reply { status: 200, body: json!({"jsonrpc": "2.0", "id": req["id"], "result": result}).to_string().into_bytes() })
    }
    fn describe(&self) -> String {
        "stand-in site".into()
    }
}

fn site() -> (Site, Config) {
    let sk = p00r_hybrid_kem::seal::SecretKey::from_seed(&[9; 32]);
    let mut v: Value = serde_json::from_str(include_str!("../../../infra/private-testnet/web-c-84532/config.json")).unwrap();
    v["sealKey"] = json!(hex(&sk.public().to_bytes()));
    v["keyRegistry"] = json!(REGISTRY);
    let cfg = Config::parse(v).unwrap();
    let ctx = p00r_cli::escrow::BridgeCfg::parse(&cfg).unwrap().seal_context();
    (Site { registry: REGISTRY.parse().unwrap(), chain: cfg.chain_id, sk, ctx, st: RefCell::new(Reg { head: 100, ..Default::default() }) }, cfg)
}

fn sender<'a>(s: &'a Site, cfg: &Config) -> Sender<'a> {
    let mut x = Sender::new(s, cfg).unwrap();
    assert!(x.sealed(), "config.json's sealKey: sealed");
    x.poll = Duration::from_millis(5);
    x.reads = 3;
    x
}

#[test]
fn register_publishes_once_then_says_already() {
    let (s, cfg) = site();
    let (owner, f) = keys(0);
    let rpc = Rpc::new(&s);
    let kr = keyreg::registry(&rpc, &cfg).unwrap();
    assert_eq!(kr, s.registry);
    let lines = RefCell::new(vec![]);
    let out = |l: &str| lines.borrow_mut().push(l.to_string());

    // --check: read only.
    let st = Status::read(&rpc, kr, owner.address(), &f).unwrap();
    assert!(!st.registered() && !st.published(), "{}", st.line());
    assert!(st.line().starts_with("not published"));
    assert_eq!(s.st.borrow().posts, 0);
    assert!(keyreg::name_gate(st.published(), false).unwrap_err().contains("p00r pool register"), "a name claim explains the command");

    // The first register: signed, sealed, checked as the worker does, mined, read back.
    let o = keyreg::register(&rpc, &mut sender(&s, &cfg), cfg.chain_id, kr, &owner, &f, &out).unwrap();
    let Outcome::Registered { tx, status } = o else { panic!("{o:?}") };
    assert!(tx.starts_with("0x"));
    assert!(status.registered() && status.published());
    assert_eq!(status.key_of.nonce, 1, "nonce: the stored one plus 1");
    assert_eq!(s.st.borrow().items[0]["kind"], "keyreg");
    assert_eq!(s.st.borrow().items[0]["message"]["deadline"], json!((0x6a000000u64 + keyreg::DEADLINE_S).to_string()), "the chain's time plus 30 min");
    assert!(lines.borrow().iter().any(|l| l.contains("index 1")), "{:?}", lines.borrow());
    assert_eq!(keyreg::name_gate(true, false), Ok(false), "a name claim goes ahead");

    // Again: nothing signed or sent.
    let o = keyreg::register(&rpc, &mut sender(&s, &cfg), cfg.chain_id, kr, &owner, &f, &out).unwrap();
    let Outcome::Already(st) = o else { panic!("{o:?}") };
    assert!(st.line().starts_with("already published"), "{}", st.line());
    assert_eq!(s.st.borrow().posts, 1);
}

#[test]
fn a_new_registration_takes_the_next_nonce_and_a_refusal_is_said() {
    let (s, cfg) = site();
    let (owner, f) = keys(7);
    let rpc = Rpc::new(&s);
    // The owner registered another address before (nonce 4): the next is 5.
    s.st.borrow_mut().key_of.insert(owner.address(), (B256::repeat_byte(1), 50, 4));
    let st = Status::read(&rpc, s.registry, owner.address(), &f).unwrap();
    assert!(st.line().contains("another p00l address"), "{}", st.line());

    s.st.borrow_mut().refuse = Some("deadline_passed".into());
    let e = keyreg::register(&rpc, &mut sender(&s, &cfg), cfg.chain_id, s.registry, &owner, &f, &|_| {}).unwrap_err();
    assert!(e.contains("deadline_passed"), "{e}");
    assert_eq!(s.st.borrow().key_of[&owner.address()].2, 4, "nothing changed");

    let o = keyreg::register(&rpc, &mut sender(&s, &cfg), cfg.chain_id, s.registry, &owner, &f, &|_| {}).unwrap();
    assert!(matches!(o, Outcome::Registered { ref status, .. } if status.key_of.nonce == 5), "{o:?}");
}

#[test]
fn an_item_signed_by_another_key_is_refused_by_the_executors_checks() {
    let (s, cfg) = site();
    let (owner, f) = keys(0);
    let (other, _) = keys(7);
    let body = keyreg::item(&owner, cfg.chain_id, s.registry, &f, 1, 1_900_000_000).unwrap();
    let mut v: Value = serde_json::from_str(&body).unwrap();
    v["message"]["owner"] = json!(other.address().to_string());
    assert_eq!(worker_check(&v, cfg.chain_id, s.registry), Err("bad_signature"));
    let mut v: Value = serde_json::from_str(&body).unwrap();
    v["ek"] = json!(format!("0x{}", "00".repeat(1184)));
    assert_eq!(worker_check(&v, cfg.chain_id, s.registry), Err("wrong_hash"));
    // Another chain's or registry's signature does not verify here.
    let v: Value = serde_json::from_str(&keyreg::item(&owner, 1, s.registry, &f, 1, 1_900_000_000).unwrap()).unwrap();
    assert_eq!(worker_check(&v, cfg.chain_id, s.registry), Err("bad_signature"));
}
