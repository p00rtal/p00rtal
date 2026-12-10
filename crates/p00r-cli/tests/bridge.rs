//! Slice 3 against stand-ins (no network, no chain): the Zcash light wallet scans hand-made
//! compact blocks served as the site's `/zc/v1/` bridge serves them (whole chunks, tails, tree
//! states), checks the roots, keeps the final chunks and reads them back, discards a damaged one;
//! the bridge back's payment is built and proven here, mined in a stand-in block, and its Lane P
//! proof made at a checkpoint verifies with the watchers' verifier; an exit's open item, sealed
//! as it leaves, carries receivers that open the order's `recvRoot`.
//!
//! Against a stand-in escrow (its `/rpc` reads and logs, the executor's sealed endpoint, the
//! LP's receivers): a reserve the executor holds queued for want of ETH is kept in the sealed
//! record from the moment it is sent and resumed from it; a reserve past its deadline or refused
//! ends with nothing paid; an existing fill is adopted only while its pay window is open; the
//! escrow's read point saves during a long read, resumes, and is checked against `nextFillId`.
//!
//! The live run on the private testnet is the main session's (an internal record).

use incrementalmerkletree::frontier::CommitmentTree;
use p00r_cli::bridge;
use p00r_sdk::key::DigestSigner as _;
use p00r_cli::escrow::{self, BridgeCfg, EscrowLogs, Executor, ZERO};
use p00r_cli::secret::Secret;
use p00r_cli::site::Config;
use p00r_cli::transport::{Reply, Transport};
use p00r_cli::words;
use p00r_cli::zec::{self, ChunkCache, ZWallet};
use p00r_zweb::orchard::builder::{Builder, BundleType};
use p00r_zweb::orchard::bundle::BundleVersion;
use p00r_zweb::orchard::keys::{FullViewingKey, Scope, SpendingKey};
use p00r_zweb::orchard::note::ExtractedNoteCommitment;
use p00r_zweb::orchard::tree::MerkleHashOrchard;
use p00r_zweb::orchard::value::NoteValue;
use p00r_zweb::orchard::{Address, Anchor};
use p00r_zweb::scan::{hex, unhex};
use rand::SeedableRng;
use rand::rngs::StdRng;
use serde_json::{Value, json};
use std::cell::RefCell;
use std::path::PathBuf;

const CHUNK: u32 = 10;
const TAIL: u32 = 5;
const FINAL: u32 = 3;

fn words() -> Secret {
    Secret::new(format!("{}art", "abandon ".repeat(23)))
}

fn seed() -> [u8; 64] {
    words::seed_bytes(&words()).unwrap()
}

fn fvk() -> FullViewingKey {
    FullViewingKey::from(&p00r_zweb::spending_key(&seed(), 0).unwrap())
}

// ------------------------------------------------------------------ compact blocks

fn varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}
fn bytes(out: &mut Vec<u8>, f: u32, b: &[u8]) {
    varint(out, ((f as u64) << 3) | 2);
    varint(out, b.len() as u64);
    out.extend_from_slice(b);
}
fn int(out: &mut Vec<u8>, f: u32, v: u64) {
    varint(out, (f as u64) << 3);
    varint(out, v);
}

/// One compact Ironwood action: nf, cmx, epk, the first 52 ciphertext bytes.
#[derive(Clone)]
struct Act {
    nf: [u8; 32],
    cmx: [u8; 32],
    epk: [u8; 32],
    enc: Vec<u8>,
}

fn encode(height: u32, actions: &[Act], tree_size: u64) -> Vec<u8> {
    let mut tx = vec![];
    int(&mut tx, 1, 0);
    bytes(&mut tx, 2, &[9; 32]);
    for a in actions {
        let mut x = vec![];
        bytes(&mut x, 1, &a.nf);
        bytes(&mut x, 2, &a.cmx);
        bytes(&mut x, 3, &a.epk);
        bytes(&mut x, 4, &a.enc);
        bytes(&mut tx, 9, &x);
    }
    let mut meta = vec![];
    int(&mut meta, 3, tree_size);
    let hash = |h: u32| {
        let mut b = [0u8; 32];
        b[..4].copy_from_slice(&(h + 1).to_be_bytes());
        b
    };
    let mut b = vec![];
    int(&mut b, 2, height as u64);
    bytes(&mut b, 3, &hash(height));
    bytes(&mut b, 4, &if height == 0 { [0; 32] } else { hash(height - 1) });
    if !actions.is_empty() {
        bytes(&mut b, 7, &tx);
    }
    bytes(&mut b, 8, &meta);
    b
}

/// Ironwood outputs as compact actions.
fn outputs(outs: &[(u64, Address)], rng: &mut StdRng) -> Vec<Act> {
    let v = BundleVersion::ironwood_v3();
    let mut b = Builder::new(BundleType::DEFAULT, v, v.default_flags(), Anchor::empty_tree()).unwrap();
    for (value, to) in outs {
        b.add_output(None, *to, NoteValue::from_raw(*value), zec::no_memo()).unwrap();
    }
    let (bundle, _) = b.build::<i64>(&mut *rng).unwrap().unwrap();
    bundle.actions().iter().map(|a| Act { nf: a.nullifier().to_bytes(), cmx: a.cmx().to_bytes(), epk: a.encrypted_note().epk_bytes, enc: a.encrypted_note().enc_ciphertext.0[..52].to_vec() }).collect()
}

// ------------------------------------------------------------------ the stand-in bridge

struct Chain {
    blocks: Vec<Vec<Act>>,
    sent: Vec<Vec<u8>>,
    gets: Vec<String>,
    /// Cut the next answer to `blocks/<k>` short this many times.
    cut: u32,
}

impl Chain {
    fn tip(&self) -> u32 {
        self.blocks.len() as u32 - 1
    }

    fn tree(&self, through: i64) -> CommitmentTree<MerkleHashOrchard, 32> {
        let mut t = CommitmentTree::empty();
        for b in self.blocks.iter().take((through + 1).max(0) as usize) {
            for a in b {
                t.append(MerkleHashOrchard::from_cmx(&ExtractedNoteCommitment::from_bytes(&a.cmx).unwrap())).unwrap();
            }
        }
        t
    }

    fn size(&self, through: u32) -> u64 {
        self.blocks.iter().take(through as usize + 1).map(|b| b.len() as u64).sum()
    }

    fn span(&self, from: u32, n: u32) -> Vec<u8> {
        let mut c = vec![];
        for h in from..(from + n).min(self.tip() + 1) {
            let b = encode(h, &self.blocks[h as usize], self.size(h));
            c.extend_from_slice(&(b.len() as u32).to_be_bytes());
            c.extend_from_slice(&b);
        }
        c
    }
}

struct Zc(RefCell<Chain>);

impl Transport for Zc {
    fn get(&self, path: &str) -> Result<Reply, String> {
        let mut c = self.0.borrow_mut();
        c.gets.push(path.to_string());
        let p = path.strip_prefix("/zc/v1/").unwrap_or_else(|| panic!("GET {path}: not the Zcash bridge"));
        let ok = |b: Vec<u8>| Ok(Reply { status: 200, body: b });
        let (what, n) = p.split_once('/').unwrap_or((p, ""));
        let n: u32 = n.parse().unwrap_or(0);
        match what {
            "info" => ok(json!({"tip": c.tip(), "hash": "00", "chunk": CHUNK, "tail": TAIL, "final": FINAL, "second": 1}).to_string().into_bytes()),
            "tree" => {
                let h = n as i64 * CHUNK as i64 - 1;
                let t = c.tree(h);
                let mut b = vec![];
                zcash_primitives::merkle_tree::write_commitment_tree(&t, &mut b).unwrap();
                ok(json!({"height": h, "ironwoodTree": if h < 0 { String::new() } else { hex(&b) }}).to_string().into_bytes())
            }
            "blocks" => {
                let mut d = c.span(n * CHUNK, CHUNK);
                if c.cut > 0 {
                    c.cut -= 1;
                    d.truncate(d.len() - 3);
                }
                ok(d)
            }
            "tail" => ok(c.span(n * TAIL, TAIL)),
            _ => Ok(Reply { status: 404, body: b"{\"error\":\"not found\"}".to_vec() }),
        }
    }
    fn post(&self, path: &str, _: &str, body: &[u8]) -> Result<Reply, String> {
        assert_eq!(path, "/zc/v1/send");
        self.0.borrow_mut().sent.push(body.to_vec());
        Ok(Reply { status: 200, body: br#"{"code":0,"message":"accepted"}"#.to_vec() })
    }
    fn describe(&self) -> String {
        "stand-in".into()
    }
}

/// Blocks 0..=24: 200,000 zat to the words at block 3, 1,000 to someone else at block 7, 50,000
/// to the words at block 12; the rest empty.
fn chain() -> Zc {
    let mut rng = StdRng::seed_from_u64(11);
    let me = fvk().address_at(0u32, Scope::External);
    let other = FullViewingKey::from(&SpendingKey::from_bytes([7; 32]).unwrap()).address_at(0u32, Scope::External);
    let mut blocks = vec![vec![]; 25];
    blocks[3] = outputs(&[(200_000, me)], &mut rng);
    blocks[7] = outputs(&[(1_000, other)], &mut rng);
    blocks[12] = outputs(&[(50_000, me)], &mut rng);
    Zc(RefCell::new(Chain { blocks, sent: vec![], gets: vec![], cut: 0 }))
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("p00r-bridge-it-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn count(z: &Zc, prefix: &str) -> usize {
    z.0.borrow().gets.iter().filter(|g| g.starts_with(prefix)).count()
}

#[test]
fn the_light_wallet_scans_keeps_final_chunks_and_drops_a_damaged_one() {
    let z = chain();
    let lines = RefCell::new(vec![]);
    let out = |l: &str| lines.borrow_mut().push(l.to_string());
    let dir = tmp("scan");
    let cc = ChunkCache::new(&dir, 84532, "0xLC");
    let s = seed();

    // First run: chunks 0 and 1 whole (both final: 19 + 3 ≤ 24), the tip's chunk as tail 4; the
    // roots at blocks 9 and 19 checked against tree/1 and tree/2; a chunk cut short asked again.
    z.0.borrow_mut().cut = 1;
    let mut w = ZWallet::open(&z, &s, 0, Some(cc.clone()), &out).unwrap();
    let st = w.sync().unwrap();
    assert_eq!((st.from, st.to, st.blocks, st.chunks, st.saved, st.roots, st.rescans), (0, 24, 25, 3, 0, 2, 0));
    assert_eq!(w.state()["total"], json!(250_000));
    assert_eq!(w.state()["notes"].as_array().unwrap().len(), 2);
    assert_eq!(count(&z, "/zc/v1/blocks/0"), 2, "the cut chunk was asked again");
    assert_eq!(count(&z, "/zc/v1/tail/4"), 1);
    let mut files: Vec<String> = std::fs::read_dir(&cc.dir).unwrap().map(|f| f.unwrap().file_name().into_string().unwrap()).collect();
    files.sort();
    assert_eq!(files, ["b-10-0.bin", "b-10-1.bin", "tree-10-1.json", "tree-10-2.json"], "only final chunks and tree states are kept");
    use std::os::unix::fs::PermissionsExt;
    for f in &files {
        assert_eq!(std::fs::metadata(cc.dir.join(f)).unwrap().permissions().mode() & 0o777, 0o600);
    }
    // Public data only: the saved bytes are the bridge's, byte for byte.
    let saved = std::fs::read(cc.dir.join("b-10-0.bin")).unwrap();
    let body = &saved[saved.iter().position(|b| *b == b'\n').unwrap() + 1..];
    assert_eq!(body, z.0.borrow().span(0, CHUNK).as_slice());

    // Second run: the two final chunks from disk, only the tip's tail from the bridge.
    let before = count(&z, "/zc/v1/blocks/");
    let mut w = ZWallet::open(&z, &s, 0, Some(cc.clone()), &out).unwrap();
    let st = w.sync().unwrap();
    assert_eq!((st.chunks, st.saved, st.roots), (3, 2, 2));
    assert_eq!(count(&z, "/zc/v1/blocks/"), before, "no chunk downloaded again");
    assert_eq!(w.state()["total"], json!(250_000));

    // A damaged saved chunk: discarded, said, and the scan done again from the bridge.
    let p = cc.dir.join("b-10-1.bin");
    let mut b = std::fs::read(&p).unwrap();
    let n = b.len();
    b[n - 5] ^= 1;
    std::fs::write(&p, &b).unwrap();
    let mut w = ZWallet::open(&z, &s, 0, Some(cc.clone()), &out).unwrap();
    let st = w.sync().unwrap();
    assert_eq!((st.rescans, st.saved), (1, 0));
    assert_eq!(w.state()["total"], json!(250_000));
    assert!(lines.borrow().iter().any(|l| l.contains("saved chunks failed") && l.contains("discarded")), "{:?}", lines.borrow());
    assert!(!cc.dir.exists());

    // --no-cache reads as the tab does; a birthday of 15 starts at chunk 1 (tree/1) and finds only
    // the later note.
    let mut w = ZWallet::open(&z, &s, 0, None, &out).unwrap();
    assert_eq!(w.sync().unwrap().saved, 0);
    assert_eq!(w.state()["total"], json!(250_000));
    let mut w = ZWallet::open(&z, &s, 15, None, &out).unwrap();
    let st = w.sync().unwrap();
    assert_eq!((st.from, st.to), (10, 24));
    assert_eq!(w.state()["total"], json!(50_000));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The bridge back's payment and proof, as `bridge back` makes them: pay_fill to receiver 7 of an
/// LP's published receivers with the fill memo, the transaction posted to /zc/v1/send; mined in
/// a stand-in block; the scan tracks it; the Lane P proof at a later checkpoint verifies with the
/// watchers' verifier for exactly the escrow's public inputs.
#[test]
fn a_bridge_back_payment_and_its_lane_p_proof() {
    let z = chain();
    let out = |_: &str| {};
    let s = seed();
    let mut w = ZWallet::open(&z, &s, 0, None, &out).unwrap();
    w.sync().unwrap();
    let lp = FullViewingKey::from(&SpendingKey::from_bytes([5; 32]).unwrap());
    let mut salts = StdRng::seed_from_u64(3);
    let r = p00r_zweb::lanep::exit_receivers(&lp, 42, |_| {
        let mut x = [0u8; 32];
        rand::Rng::fill_bytes(&mut salts, &mut x);
        x
    });
    let recv_root = format!("0x{}", hex(&r.root));
    let binding = format!("0x{}", "ab".repeat(32));
    assert!(w.pay_fill(&r.file, &format!("0x{}", "00".repeat(32)), 7, 100_000, &binding, 60).is_err(), "receivers that do not open the order's recvRoot");
    assert!(w.pay_fill(&r.file, &recv_root, 7, 100_000, &binding, 25).unwrap_err().contains("pay window"));
    let p = w.pay_fill(&r.file, &recv_root, 7, 100_000, &binding, 60).unwrap();
    assert!(p.accepted());
    assert_eq!(z.0.borrow().sent, vec![p.raw.clone()]);
    assert_eq!((p.expiry, p.fee), (60, 10_000));
    assert!(p.tag.starts_with("0x") && p.tag.len() == 66);
    assert_eq!(p.recv_path.len(), 8, "the receiver's opening: its path in the receivers' tree");
    assert!(!p.recv_salt.is_empty());
    // The note round-trips through the sealed record's form.
    let back = zec::note_from_parts(&zec::note_parts(&p.note), &p.cmx).unwrap();
    assert_eq!(ExtractedNoteCommitment::from(back.commitment()).to_bytes(), p.cmx);
    // The payment's items: the dispute record and the front's v2 record, as the tab writes them.
    let d = escrow::dispute("9", &p.tag, &p.txid, p.action, &p.opening);
    assert!(d.starts_with("{\"fillId\":\"9\",\"lane\":1,\"tag\":\"0x"));

    // Mined at block 25 (the spent note's nullifier, the payment's cmx); the chain goes on to 30.
    let spent = w.scan.notes.iter().find(|n| n.pending).map(|n| n.nf).expect("the spent note is pending");
    {
        let mut c = z.0.borrow_mut();
        c.blocks.push(vec![Act { nf: spent, cmx: p.cmx, epk: [1; 32], enc: vec![0; 52] }]);
        for _ in 26..=30 {
            c.blocks.push(vec![]);
        }
    }
    w.sync().unwrap();
    assert_eq!(w.scan.tracked_mined(&p.cmx), Some(25));
    assert_eq!(w.state()["total"], json!(50_000), "the 200,000 note is spent (its change is not in the stand-in block)");

    // The checkpoint at 28: its root is the chain's tree after block 28.
    let root = z.0.borrow().tree(28).root().to_bytes();
    let c = zec::lane_p_claim(&w.scan, &p.note, &p.cmx, &r.file, &recv_root, 7, 100_000, &binding, 28, &format!("0x{}", hex(&root))).unwrap();
    assert_eq!(c.tag, p.tag);
    eprintln!("Lane P: key {} ms, proof {} ms, {} B; payment: key {} ms, proof {} ms", c.key_ms, c.prove_ms, c.proof_bytes, p.key_ms, p.prove_ms);
    let data = unhex(c.data.trim_start_matches("0x")).unwrap();
    let off = u64::from_be_bytes(data[56..64].try_into().unwrap()) as usize;
    let len = u64::from_be_bytes(data[off + 24..off + 32].try_into().unwrap()) as usize;
    let proof = &data[off + 32..off + 32 + len];
    assert_eq!(len, c.proof_bytes);
    let tag: [u8; 32] = unhex(c.tag.trim_start_matches("0x")).unwrap().try_into().unwrap();
    let b: [u8; 32] = unhex(&"ab".repeat(32)).unwrap().try_into().unwrap();
    let public = p00r_payment_circuit::PublicInputs::from_statement(&root, &r.root, 7, 100_000, &tag, &b).unwrap();
    let v = p00r_payment_circuit::Verifier::build();
    assert!(v.verify(proof, &public), "the watchers' verifier accepts the proof made here");
    let other = p00r_payment_circuit::PublicInputs::from_statement(&root, &r.root, 7, 99_999, &tag, &b).unwrap();
    assert!(!v.verify(proof, &other), "and only for that amount");
    // A checkpoint whose root is not the scan's is refused before proving.
    assert!(zec::lane_p_claim(&w.scan, &p.note, &p.cmx, &r.file, &recv_root, 7, 100_000, &binding, 28, &format!("0x{}", "11".repeat(32))).unwrap_err().contains("not the one our scan computed"));
}

/// An exit's open item, as `bridge out` sends it: the SDK's `OpenIntent` envelope signed by the
/// words' key, the tab's item with the receivers after it, sealed to the executor's key; opened
/// with that key, the receivers open the order's `recvRoot` and pay the words' own account.
#[test]
fn an_exit_open_item_sealed_with_its_receivers() {
    use p00r_hybrid_kem::seal::SecretKey;
    use p00r_sdk::key::DigestSigner;
    use p00r_sdk_wasm::api;
    let mut v: Value = serde_json::from_str(include_str!("../../../infra/private-testnet/web-c-84532/config.json")).unwrap();
    let sk = SecretKey::from_seed(&[9; 32]);
    v["sealKey"] = json!(hex(&sk.public().to_bytes()));
    let c = BridgeCfg::parse(&Config::parse(v).unwrap()).unwrap();
    let z = chain();
    let out = |_: &str| {};
    let w = ZWallet::open(&z, &seed(), 0, None, &out).unwrap();
    let (root, file) = w.exit_receivers().unwrap();
    let signer = words::evm_signer(&words()).unwrap();
    let me = signer.address().to_string();
    let t = 1_765_000_000u64;
    let order = json!({"direction": 0, "locker": me, "taker": ZERO, "amount": "500000", "minFill": "1954", "recvRoot": root, "expiry": (t + 3600).to_string(), "nonce": t.to_string(), "agent": ZERO});
    let msg = json!({"order": order, "premium": {"startBps": 0, "endBps": 0, "duration": 0}, "maxFee": "1234", "executor": c.executor, "nonce": "5", "deadline": (t + 600).to_string(), "openAfter": "0", "integrator": ZERO, "integratorBps": 0, "ethZatRung": 3});
    let env = api::sign_envelope(&signer, "OpenIntent", &json!({"domain": {"chainId": c.chain_id, "verifyingContract": c.escrow}, "message": msg})).unwrap();
    let checked = api::verify_envelope(&env, c.chain_id, &c.escrow, t).unwrap();
    assert_eq!(checked["signer"], json!(me));
    assert_eq!(checked["kind"], json!("open"));
    let item = escrow::envelope_item(&env, None, &[("receivers", json!(file))]).unwrap();
    assert!(item.starts_with("{\"v\":1,\"kind\":\"open\",\"message\":{"));
    assert!(item.ends_with(&format!(",\"receivers\":{}}}", json!(file))));

    struct No;
    impl Transport for No {
        fn get(&self, p: &str) -> Result<Reply, String> {
            panic!("GET {p}")
        }
        fn post(&self, p: &str, _: &str, _: &[u8]) -> Result<Reply, String> {
            panic!("POST {p}")
        }
        fn describe(&self) -> String {
            "no".into()
        }
    }
    let x = Executor::new(&No, &c).unwrap();
    let (sealed, ct, _) = x.body(&item).unwrap();
    assert_eq!(ct, "application/octet-stream");
    assert!(!sealed.windows(16).any(|w| file.as_bytes().windows(16).next() == Some(w)), "nothing of the receivers in the clear");
    let opened: Value = serde_json::from_slice(&sk.open(c.seal_context().as_bytes(), &sealed).unwrap()).unwrap();
    assert_eq!(opened["kind"], json!("open"));
    assert_eq!(opened["message"]["order"]["recvRoot"], json!(root));
    let recv = p00r_zweb::lanep::Receivers::parse(opened["receivers"].as_str().unwrap(), &root).unwrap();
    let (a, _, _) = recv.leaf(200).unwrap();
    let mine = fvk();
    assert!(mine.scope_for_address(&a) == Some(Scope::External), "the exit's receivers are the words' own addresses");
    // The order id the CLI waits for is the SDK's.
    assert!(api::order_id(c.chain_id, &c.escrow, &order).unwrap().starts_with("0x"));
}

// ------------------------------------------------------------------ the stand-in escrow

/// The stand-in chain's time and the fills' and orders' fixed parts.
const T0: u64 = 1_765_000_000;
const AMOUNT: u128 = 100_000;
const BINDING: &str = "abababababababababababababababababababababababababababababababab";

fn w(v: u128) -> String {
    format!("{v:064x}")
}
fn wa(a: &str) -> String {
    format!("{:0>64}", a.trim_start_matches("0x").to_ascii_lowercase())
}
fn order_id() -> String {
    format!("0x{}", "0e".repeat(32))
}

/// One fill of the stand-in escrow (id = index + 1).
#[derive(Clone)]
struct SFill {
    beneficiary: String,
    h_pay: u32,
    status: u8,
    claim: u8,
}

struct EvmState {
    head: u64,
    time: u64,
    logs: Vec<Value>,
    fills: Vec<SFill>,
    used_nonces: Vec<u64>,
    receipts: Vec<(String, Value)>,
    /// The executor's answers to `GET /intent/v1/intent/<id>`, in turn; the last one repeats;
    /// none: 404 (an executor that no longer knows the id).
    states: Vec<Value>,
    items: Vec<Value>,
    ranges: Vec<(u64, u64)>,
    /// `eth_getLogs` fails after this many calls.
    logs_fail_after: Option<usize>,
    /// Every `/rpc` method asked, in order.
    methods: Vec<String>,
    /// The upstream's largest `eth_getLogs` range (publicnode's 50,000), refused above.
    max_range: Option<u64>,
    /// The executor's answers to the next item POSTs (status, body), before the usual `{"id"}`.
    post_answers: Vec<(u16, String)>,
}

/// A stand-in site for the bridge: `/rpc` (the escrow's reads and logs), the executor's
/// endpoint (it opens each sealed item with the test key), the LP's published receivers, and the
/// `/zc/v1/` Zcash bridge above.
struct Evm {
    zc: Zc,
    st: RefCell<EvmState>,
    escrow: String,
    executor: String,
    lp: String,
    sk: p00r_hybrid_kem::seal::SecretKey,
    ctx: String,
    recv_root: String,
    recv_file: String,
}

fn sel(name: &str, args: Value) -> String {
    p00r_sdk_wasm::api::call(name, &args).unwrap()[..10].to_string()
}

impl Evm {
    fn new(c: &BridgeCfg, sk: p00r_hybrid_kem::seal::SecretKey) -> Evm {
        let lp = FullViewingKey::from(&SpendingKey::from_bytes([5; 32]).unwrap());
        let mut salts = StdRng::seed_from_u64(3);
        let r = p00r_zweb::lanep::exit_receivers(&lp, 42, |_| {
            let mut x = [0u8; 32];
            rand::Rng::fill_bytes(&mut salts, &mut x);
            x
        });
        Evm {
            zc: chain(),
            st: RefCell::new(EvmState { head: 200, time: T0, logs: vec![], fills: vec![], used_nonces: vec![], receipts: vec![], states: vec![], items: vec![], ranges: vec![], logs_fail_after: None, methods: vec![], max_range: None, post_answers: vec![] }),
            escrow: c.escrow.clone(),
            executor: c.executor.clone(),
            lp: format!("0x{}", "1f".repeat(20)),
            sk,
            ctx: c.seal_context(),
            recv_root: format!("0x{}", hex(&r.root)),
            recv_file: r.file,
        }
    }

    fn log(&self, block: u64, tx: &str, topics: Vec<String>, data: String) -> Value {
        json!({"address": self.escrow, "blockNumber": format!("0x{block:x}"), "logIndex": "0x0", "transactionHash": tx, "topics": topics, "data": format!("0x{data}")})
    }

    /// The LP's entry order (direction 1), opened at `block`.
    fn order_opened(&self, block: u64) -> Value {
        let t = escrow::topic("OrderOpened(bytes32,(uint8,address,address,uint256,uint256,bytes32,uint64,uint256,address))");
        let data = [w(1), wa(&self.lp), wa(ZERO), w(1_000_000), w(1), self.recv_root[2..].to_string(), w((T0 + 86_400) as u128), w(1), wa(ZERO)].concat();
        self.log(block, "0xopen", vec![t, order_id()], data)
    }

    fn fill_reserved(&self, block: u64, tx: &str, id: u128, beneficiary: &str, h_pay: u32) -> Value {
        let t = escrow::topic(escrow::FILL_RESERVED);
        let data = [wa(&self.lp), wa(beneficiary), w(AMOUNT), w(7), w(h_pay as u128), w(h_pay as u128 + 10)].concat();
        self.log(block, tx, vec![t, format!("0x{}", w(id)), order_id()], data)
    }

    fn intent_executed(&self, block: u64, tx: &str, signer: &str, nonce: u64) -> Value {
        let t = escrow::topic("IntentExecuted(address,address,uint256,uint256)");
        self.log(block, tx, vec![t, format!("0x{}", wa(signer)), format!("0x{}", wa(&self.executor))], [w(nonce as u128), w(5)].concat())
    }

    /// A fill reserved for `beneficiary` at `block` in transaction `tx`, logged and in the state.
    fn reserve(&self, block: u64, tx: &str, beneficiary: &str, h_pay: u32, nonce: Option<u64>) -> u128 {
        let mut s = self.st.borrow_mut();
        s.fills.push(SFill { beneficiary: beneficiary.to_string(), h_pay, status: 1, claim: 0 });
        let id = s.fills.len() as u128;
        let mut logs = vec![];
        if let Some(n) = nonce {
            s.used_nonces.push(n);
            logs.push(self.intent_executed(block, tx, beneficiary, n));
        }
        logs.push(self.fill_reserved(block, tx, id, beneficiary, h_pay));
        s.logs.extend(logs.clone());
        s.receipts.push((tx.to_string(), json!({"transactionHash": tx, "blockNumber": format!("0x{block:x}"), "status": "0x1", "logs": logs})));
        id
    }

    fn call(&self, data: &str) -> String {
        let s = self.st.borrow();
        let arg = |i: usize| u128::from_str_radix(&data[10 + 64 * i + 32..10 + 64 * (i + 1)], 16).unwrap();
        let x = &data[..10];
        let k = |n: &str| p00r_sdk_wasm::api::keccak(&format!("0x{}", hex(n.as_bytes()))).unwrap()[..10].to_string();
        let fill = |id: u128| s.fills.get((id as usize).wrapping_sub(1)).cloned().unwrap_or(SFill { beneficiary: ZERO.into(), h_pay: 0, status: 0, claim: 0 });
        let out = if x == sel("getFill", json!({"fillId": "1"})) {
            let f = fill(arg(0));
            [order_id()[2..].to_string(), w(AMOUNT), wa(&self.lp), w(20), w(f.h_pay as u128), w(f.h_pay as u128 + 10), wa(&f.beneficiary), w(0), w(7), w(f.status as u128), w(f.claim as u128), w(0), w(0), w(0), w(0), wa(ZERO), w(0), w(0), "0".repeat(64), "0".repeat(64)].concat()
        } else if x == sel("getOrder", json!({"orderId": order_id()})) {
            [wa(&self.lp), wa(ZERO), w((T0 + 86_400) as u128), w(0), w(0), w(1), wa(ZERO), w(1), w(1_000_000), self.recv_root[2..].to_string()].concat()
        } else if x == sel("payoutHolder", json!({"fillId": "1"})) {
            wa(&fill(arg(0)).beneficiary)
        } else if x == sel("fillBinding", json!({"fillId": "1"})) {
            BINDING.to_string()
        } else if x == sel("nonceBitmap", json!({"owner": ZERO, "word": "0"})) {
            let word = arg(1) as u64;
            let mut v = p00r_sdk::U256::ZERO;
            for n in s.used_nonces.iter().filter(|n| *n / 256 == word) {
                v |= p00r_sdk::U256::from(1u8) << (*n % 256) as usize;
            }
            format!("{v:064x}")
        } else if x == sel("premiumShareBps", json!({})) {
            w(0)
        } else if x == sel("protocolFeeBps", json!({})) {
            w(25)
        } else if x == k("nextFillId()") {
            w(s.fills.len() as u128 + 1)
        } else {
            panic!("eth_call {x} to the escrow")
        };
        format!("0x{out}")
    }
}

impl Transport for Evm {
    fn get(&self, path: &str) -> Result<Reply, String> {
        if path.starts_with("/zc/v1/") {
            return self.zc.get(path);
        }
        if let Some(root) = path.strip_prefix("/receivers/").and_then(|p| p.strip_suffix(".json")) {
            return Ok(if root == self.recv_root { Reply { status: 200, body: self.recv_file.clone().into_bytes() } } else { Reply { status: 404, body: vec![] } });
        }
        if path.starts_with("/intent/v1/intent/") {
            let mut s = self.st.borrow_mut();
            if s.states.is_empty() {
                return Ok(Reply { status: 404, body: b"{\"error\":\"unknown\"}".to_vec() });
            }
            let v = if s.states.len() > 1 { s.states.remove(0) } else { s.states[0].clone() };
            return Ok(Reply { status: 200, body: v.to_string().into_bytes() });
        }
        panic!("GET {path}")
    }
    fn post(&self, path: &str, ct: &str, body: &[u8]) -> Result<Reply, String> {
        if path == "/zc/v1/send" {
            return self.zc.post(path, ct, body);
        }
        if path == "/intent/v1/intent" {
            assert_eq!(ct, "application/octet-stream", "sealed only");
            let item: Value = serde_json::from_slice(&self.sk.open(self.ctx.as_bytes(), body).unwrap()).unwrap();
            if !self.st.borrow().post_answers.is_empty() {
                let (status, b) = self.st.borrow_mut().post_answers.remove(0);
                return Ok(Reply { status, body: b.into_bytes() });
            }
            self.st.borrow_mut().items.push(item);
            return Ok(Reply { status: 200, body: br#"{"id":"r1"}"#.to_vec() });
        }
        assert_eq!(path, "/rpc");
        let req: Value = serde_json::from_slice(body).unwrap();
        let p = &req["params"];
        self.st.borrow_mut().methods.push(req["method"].as_str().unwrap().to_string());
        let result = match req["method"].as_str().unwrap() {
            "eth_blockNumber" => json!(format!("0x{:x}", self.st.borrow().head)),
            "eth_getBlockByNumber" => {
                let s = self.st.borrow();
                // A block every 2 s, the head's at the chain's time.
                let n = match p[0].as_str().unwrap() {
                    "latest" => s.head,
                    h => u64::from_str_radix(h.trim_start_matches("0x"), 16).unwrap(),
                };
                json!({"number": format!("0x{n:x}"), "timestamp": format!("0x{:x}", s.time - 2 * (s.head - n)), "baseFeePerGas": "0x3e8"})
            }
            "eth_getLogs" => {
                let mut s = self.st.borrow_mut();
                let q = |k: &str| u64::from_str_radix(p[0][k].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
                let (from, to) = (q("fromBlock"), q("toBlock"));
                if s.max_range.is_some_and(|m| to + 1 - from > m) {
                    return Ok(Reply { status: 200, body: format!(r#"{{"jsonrpc":"2.0","id":1,"error":{{"message":"exceed maximum block range: {}"}}}}"#, s.max_range.unwrap()).into_bytes() });
                }
                if s.logs_fail_after.is_some_and(|n| s.ranges.len() >= n) {
                    return Ok(Reply { status: 400, body: br#"{"jsonrpc":"2.0","id":1,"error":{"message":"stand-in: no more ranges"}}"#.to_vec() });
                }
                s.ranges.push((from, to));
                let b = |l: &Value| u64::from_str_radix(l["blockNumber"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
                json!(s.logs.iter().filter(|l| (from..=to).contains(&b(l))).cloned().collect::<Vec<_>>())
            }
            "eth_getTransactionReceipt" => {
                let s = self.st.borrow();
                s.receipts.iter().find(|(t, _)| p[0] == json!(t)).map(|(_, r)| r.clone()).unwrap_or(Value::Null)
            }
            "eth_call" => {
                assert!(p[0]["to"].as_str().unwrap().eq_ignore_ascii_case(&self.escrow), "{p}");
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

fn bridge_cfg() -> (BridgeCfg, p00r_hybrid_kem::seal::SecretKey) {
    let sk = p00r_hybrid_kem::seal::SecretKey::from_seed(&[9; 32]);
    let mut v: Value = serde_json::from_str(include_str!("../../../infra/private-testnet/web-c-84532/config.json")).unwrap();
    v["sealKey"] = json!(hex(&sk.public().to_bytes()));
    let mut c = BridgeCfg::parse(&Config::parse(v).unwrap()).unwrap();
    c.from_block = 100;
    c.log_chunk = 10;
    (c, sk)
}

/// A bridge context on the stand-in, polling every 10 ms, a reserve waited for 300 ms.
fn ctx<'a>(evm: &'a Evm, c: &BridgeCfg, out: &'a dyn Fn(&str), cache: Option<PathBuf>) -> bridge::Ctx<'a> {
    let mut x = Executor::new(evm, c).unwrap();
    x.poll = std::time::Duration::from_millis(10);
    let mut cx = bridge::Ctx::new(escrow::Escrow::new(evm, c.clone()), x, words::evm_signer(&words()).unwrap(), out, cache);
    cx.poll = std::time::Duration::from_millis(10);
    cx.reserve_wait = std::time::Duration::from_millis(300);
    cx
}

fn has(lines: &RefCell<Vec<String>>, s: &str) -> usize {
    lines.borrow().iter().filter(|l| l.contains(s)).count()
}

/// The live case of 2026-12-08: the executor holds the reserve queued (its key lacks the ETH for
/// the 0.02 ETH fill bond). `bridge back` saves the record before the reserve is sent, says the
/// executor's note and what it means, waits its bound, and ends saying how to resume. Once the
/// executor is funded and the reserve mined, `bridge status` goes on from the record: the fill
/// found by the executor's receipt, or, when the executor no longer knows the id, by the nonce and
/// the escrow's logs.
#[test]
fn a_queued_reserve_is_kept_from_the_moment_it_is_sent_and_resumed() {
    let (c, sk) = bridge_cfg();
    let evm = Evm::new(&c, sk);
    let me = words::evm_signer(&words()).unwrap().address().to_string();
    evm.st.borrow_mut().logs.push(evm.order_opened(150));
    let queued = json!({"state": "queued", "note": "would revert: eth_estimateGas OutOfFunds"});
    evm.st.borrow_mut().states = vec![json!({"state": "queued"}), queued.clone()];
    let lines = RefCell::new(vec![]);
    let out = |l: &str| lines.borrow_mut().push(l.to_string());
    let cx = ctx(&evm, &c, &out, None);
    let dir = tmp("record");
    let rec = bridge::Record::new(&dir, &seed(), &c);
    let mut zw = ZWallet::open(&evm, &seed(), 0, None, &out).unwrap();
    let asked = RefCell::new(vec![]);
    let yes = |l: &str| {
        asked.borrow_mut().push(l.to_string());
        true
    };

    let b = bridge::back(&cx, &mut zw, Some(&rec), AMOUNT, &yes, false).unwrap();
    let bridge::Back::Waiting(line) = b else { panic!("{b:?}") };
    assert!(line.contains("still queued at the house executor") && line.contains("OutOfFunds"), "{line}");
    assert!(line.contains("the house executor cannot post the fill bond right now; nothing was paid"), "{line}");
    assert!(line.contains("may still be mined until its deadline") && line.contains("`p00r bridge status --wait`"), "{line}");
    assert_eq!(has(&lines, "reserve: queued (would revert: eth_estimateGas OutOfFunds)"), 1, "the note said once: {:?}", lines.borrow());
    assert_eq!(has(&lines, "cannot post the fill bond right now"), 1);
    assert_eq!(has(&lines, "the reserve is in your sealed record"), 1);
    assert_eq!(asked.borrow().len(), 1, "one question, before signing");
    // The executor got one item, sealed: the reserve of this amount on the LP's order.
    let items = evm.st.borrow().items.clone();
    assert_eq!(items.len(), 1);
    let m = items[0]["message"].to_string();
    assert_eq!(items[0]["kind"].as_str(), Some("reserve"));
    assert!(m.contains(&format!("\"orderId\":\"{}\"", order_id())) && m.contains("\"amount\":\"100000\"") && m.contains(&format!("\"beneficiary\":\"{me}\"")), "{m}");
    // The record: the reserve sent, no fill yet.
    let st = rec.load().unwrap().unwrap();
    assert_eq!((st["phase"].as_str(), st["reserveId"].as_str(), st["fillId"].is_null()), (Some("reserve-sent"), Some("r1"), true));
    assert_eq!((st["deadline"].as_u64(), st["sentBlock"].as_u64(), st["recvRoot"].as_str()), (Some(T0 + 600), Some(200), Some(evm.recv_root.as_str())));
    assert_eq!(st["receivers"].as_str(), Some(evm.recv_file.as_str()));
    let nonce: u64 = st["nonce"].as_str().unwrap().parse().unwrap();
    // Another bridge back is refused while this one is open.
    let e = bridge::back(&cx, &mut zw, Some(&rec), AMOUNT, &yes, false).unwrap_err();
    assert!(e.contains("not finished (a reserve of 0.00100000 test zZEC sent (executor id r1), not yet seen on chain)"), "{e}");
    // `bridge status` without --wait while still queued: one look, the record kept.
    let mut again = st.clone();
    let b = bridge::resolve_reserve(&cx, Some(&rec), &mut again, false).unwrap();
    assert!(matches!(b, Some(bridge::Back::Waiting(_))), "{b:?}");
    assert!(rec.load().unwrap().is_some());

    // The executor funded: the reserve mined in block 205 (tx 0xfill), fill 1 reserved for us.
    evm.st.borrow_mut().head = 210;
    evm.st.borrow_mut().time = T0 + 120;
    evm.reserve(205, "0xfill", &me, 60, Some(nonce));
    evm.st.borrow_mut().states = vec![json!({"state": "sent", "tx": "0xfill"}), json!({"state": "mined", "tx": "0xfill"})];
    let mut st1 = st.clone();
    assert_eq!(bridge::resolve_reserve(&cx, Some(&rec), &mut st1, true).unwrap(), None);
    assert_eq!((st1["fillId"].as_str(), st1["phase"].as_str(), st1["reserveTx"].as_str()), (Some("1"), Some("reserved"), Some("0xfill")));
    assert_eq!((st1["leaf"].as_u64(), st1["hPay"].as_u64(), st1["amount"].as_str()), (Some(7), Some(60), Some("100000")));
    assert_eq!(st1["binding"].as_str(), Some(format!("0x{BINDING}").as_str()));
    assert_eq!(st1["receivers"], st["receivers"], "the receivers kept from the reserve");
    assert_eq!(rec.load().unwrap().unwrap(), st1, "the record holds the fill");
    assert!(has(&lines, "fill reserved: fill 1") >= 1);

    // The same from the chain alone: an executor that no longer knows the id (restarted).
    rec.save(&st).unwrap();
    evm.st.borrow_mut().states = vec![];
    let mut st2 = st.clone();
    assert_eq!(bridge::resolve_reserve(&cx, Some(&rec), &mut st2, true).unwrap(), None);
    assert_eq!(st2["fillId"].as_str(), Some("1"));
    assert_eq!(st2["reserveTx"].as_str(), Some("0xfill"));
    assert!(has(&lines, "looking on chain until its deadline") >= 1);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A reserve still unmined when the chain's time passes its deadline (nonce unused) can never be
/// mined: the record is removed and nothing was paid. A reserve the executor refuses: the same.
#[test]
fn a_reserve_past_its_deadline_or_refused_ends_with_nothing_paid() {
    let (c, sk) = bridge_cfg();
    let evm = Evm::new(&c, sk);
    let lines = RefCell::new(vec![]);
    let out = |l: &str| lines.borrow_mut().push(l.to_string());
    let cx = ctx(&evm, &c, &out, None);
    let dir = tmp("deadline");
    let rec = bridge::Record::new(&dir, &seed(), &c);
    let st = json!({"v": 1, "phase": "reserve-sent", "orderId": order_id(), "amount": "100000", "recvRoot": evm.recv_root, "receivers": evm.recv_file, "nonce": "0", "deadline": T0 + 600, "sentBlock": 200, "reserveId": "r1", "birthday": 0, "started": T0});
    evm.st.borrow_mut().states = vec![json!({"state": "queued", "note": "would revert: eth_estimateGas OutOfFunds"})];
    evm.st.borrow_mut().time = T0 + 601;
    rec.save(&st).unwrap();
    let mut s = st.clone();
    let b = bridge::resolve_reserve(&cx, Some(&rec), &mut s, true).unwrap();
    let Some(bridge::Back::Failed(why)) = b else { panic!("{b:?}") };
    assert!(why.contains("not mined by its deadline") && why.contains("cannot post the fill bond") && why.contains("Nothing was reserved and nothing was paid"), "{why}");
    assert_eq!(rec.load().unwrap(), None, "the record removed");

    evm.st.borrow_mut().time = T0;
    evm.st.borrow_mut().states = vec![json!({"state": "refused", "reason": "insufficient funds for gas * price + value"})];
    rec.save(&st).unwrap();
    let mut s = st.clone();
    let Some(bridge::Back::Failed(why)) = bridge::resolve_reserve(&cx, Some(&rec), &mut s, true).unwrap() else { panic!() };
    assert!(why.contains("the house executor cannot post the fill bond right now; nothing was paid") && why.contains("starts again"), "{why}");
    assert_eq!(rec.load().unwrap(), None);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Adopting a fill reserved for this address with no record here (`bridge back --fill ID`,
/// `bridge status`): rebuilt from the chain and the published receivers while its pay window is
/// open; refused after it, for another's fill, for a fill with a claim, and when not confirmed.
#[test]
fn an_existing_fill_is_adopted_only_while_its_pay_window_is_open() {
    let (c, sk) = bridge_cfg();
    let evm = Evm::new(&c, sk);
    let me = words::evm_signer(&words()).unwrap().address().to_string();
    evm.st.borrow_mut().logs.push(evm.order_opened(150));
    let open = evm.reserve(160, "0xa", &me, 60, None);
    let passed = evm.reserve(170, "0xb", &me, 20, None);
    let other = evm.reserve(180, "0xc", &format!("0x{}", "22".repeat(20)), 60, None);
    assert_eq!((open, passed, other), (1, 2, 3));
    let lines = RefCell::new(vec![]);
    let out = |l: &str| lines.borrow_mut().push(l.to_string());
    let cx = ctx(&evm, &c, &out, None);
    let mut zw = ZWallet::open(&evm, &seed(), 0, None, &out).unwrap();

    let st = bridge::adopt_record(&cx, &mut zw, "1").unwrap();
    assert_eq!((st["fillId"].as_str(), st["orderId"].as_str(), st["recvRoot"].as_str()), (Some("1"), Some(order_id().as_str()), Some(evm.recv_root.as_str())));
    assert_eq!((st["leaf"].as_u64(), st["hPay"].as_u64(), st["amount"].as_str(), st["adopted"].as_bool()), (Some(7), Some(60), Some("100000"), Some(true)));
    assert_eq!(st["receivers"].as_str(), Some(evm.recv_file.as_str()));
    assert_eq!(st["binding"].as_str(), Some(format!("0x{BINDING}").as_str()));
    assert!(st["pay"].is_null(), "nothing paid yet: the opening is made when it is paid");
    // The record opens the published receivers at the fill's leaf: what pay_fill needs.
    p00r_zweb::lanep::Receivers::parse(st["receivers"].as_str().unwrap(), &evm.recv_root).unwrap().leaf(7).unwrap();

    let e = bridge::adopt_record(&cx, &mut zw, "2").unwrap_err();
    assert!(e.contains("fill 2's pay window has passed") && e.contains("before Zcash height 20") && e.contains("our chain is at 24") && e.contains("Nothing was paid"), "{e}");
    assert!(bridge::adopt_record(&cx, &mut zw, "3").unwrap_err().contains("not reserved for these words' address"));
    assert!(bridge::adopt_record(&cx, &mut zw, "9").unwrap_err().contains("not reserved for these words' address"));
    assert!(bridge::adopt_record(&cx, &mut zw, "1x").unwrap_err().contains("digits"));

    // `bridge status` without a record: fill 1 offered, fill 2's window said, fill 3 not ours.
    let (o, p) = bridge::adoptable(&cx, &mut zw).unwrap();
    assert_eq!(o.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(), ["1"]);
    assert!(o[0].1.contains("not paid by p00r on this machine; pay by Zcash height 60"), "{}", o[0].1);
    assert_eq!(p.len(), 1);
    assert!(p[0].contains("fill 2's pay window has passed"));

    // Not confirmed: nothing paid, nothing kept.
    let dir = tmp("adopt");
    let rec = bridge::Record::new(&dir, &seed(), &c);
    let asked = RefCell::new(String::new());
    let no = |l: &str| {
        *asked.borrow_mut() = l.to_string();
        false
    };
    assert_eq!(bridge::back_fill(&cx, &mut zw, Some(&rec), "1", &no, false).unwrap_err(), "not paid: nothing was sent");
    assert!(asked.borrow().contains("Only if you did not pay this fill from the tab"), "{}", asked.borrow());
    assert_eq!(rec.load().unwrap(), None);
    assert!(evm.zc.0.borrow().sent.is_empty(), "nothing sent to our chain");
    // A record of another bridge back in progress: refused.
    rec.save(&json!({"fillId": "5", "amount": "100000"})).unwrap();
    assert!(bridge::back_fill(&cx, &mut zw, Some(&rec), "1", &no, false).unwrap_err().contains("not finished (fill 5)"));
    rec.remove();

    // A claim posted (it was paid): refused.
    evm.st.borrow_mut().fills[0].claim = 1;
    assert!(bridge::adopt_record(&cx, &mut zw, "1").unwrap_err().contains("already has a claim (pending)"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// 2026-12-09, fill 339: paid, the early front offered, and the house fronter bought the payout
/// 11 s later; `p00r-sdk-demo zb-back --wait` went on waiting for a final checkpoint (handProof)
/// and was stopped at 1,800 s. With `prove_after_front` off, `--wait` ends at the payout: no
/// block, no checkpoint looked for (the stand-in escrow would panic at `confirmations`), and the
/// record is removed. The run notes when it saw the payout.
#[test]
fn the_early_fronts_payout_ends_a_waiting_bridge_back() {
    let (c, sk) = bridge_cfg();
    let evm = Evm::new(&c, sk);
    let fronter = format!("0x{}", "33".repeat(20));
    // Fill 1: the payout now held by the fronter (it paid the words' address).
    evm.reserve(160, "0xa", &fronter, 60, None);
    let lines = RefCell::new(vec![]);
    let out = |l: &str| lines.borrow_mut().push(l.to_string());
    let mut cx = ctx(&evm, &c, &out, None);
    cx.prove_after_front = false;
    let mut zw = ZWallet::open(&evm, &seed(), 0, None, &out).unwrap();
    let dir = tmp("early-front");
    let rec = bridge::Record::new(&dir, &seed(), &c);
    let pay = json!({"txid": "ab".repeat(32), "action": 0, "opening": "0x01", "tag": format!("0x{}", "cd".repeat(32)), "recvSalt": "0x02", "recvPath": [], "cmx": "ef".repeat(32), "at": T0});
    let mut st = json!({"v": 1, "fillId": "1", "amount": "100000", "leaf": 7, "hPay": 60, "recvRoot": evm.recv_root, "receivers": evm.recv_file, "binding": format!("0x{BINDING}"), "pay": pay, "early": {"id": "f1", "minOut": "90000"}});
    rec.save(&st).unwrap();
    let b = bridge::advance(&cx, &mut zw, Some(&rec), &mut st, true).unwrap();
    let bridge::Back::Done(line) = b else { panic!("{b:?}") };
    assert!(line.contains("fill 1: a fronter (") && line.contains("bought your payout: test zZEC in your address"), "{line}");
    assert!(line.contains("the house makes it from the opening it holds"), "{line}");
    assert_eq!(rec.load().unwrap(), None, "the record removed: the bridge back is done");
    assert_eq!(st["done"], json!(true));
    let times = cx.times.borrow().clone();
    assert_eq!(times.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), ["received"]);
    assert_eq!(cx.paid_to_received(), None, "paid in an earlier run: no payment-to-received time");
    assert_eq!(has(&lines, "waiting for a final checkpoint"), 0, "{:?}", lines.borrow());
    let _ = std::fs::remove_dir_all(&dir);
}

/// The escrow's saved read point: a long read saves every 20 ranges, so a run that stops
/// halfway resumes from there; a resumed read is checked against `nextFillId` and the head, and
/// a point that misses a fill, or lies past the head, is discarded and the logs read again.
#[test]
fn the_escrows_read_point_resumes_and_is_checked() {
    let (c, sk) = bridge_cfg();
    let evm = Evm::new(&c, sk);
    let me = words::evm_signer(&words()).unwrap().address().to_string();
    evm.st.borrow_mut().head = 400;
    evm.reserve(120, "0x1", &me, 60, None);
    evm.reserve(150, "0x2", &me, 60, None);
    evm.reserve(330, "0x3", &me, 60, None);
    let lines = RefCell::new(vec![]);
    let out = |l: &str| lines.borrow_mut().push(l.to_string());
    let rpc = p00r_cli::site::Rpc::new(&evm);
    let dir = tmp("escrow-logs");
    let cache = p00r_cli::cache::ScanCache::new(&dir, c.chain_id, &c.escrow, c.from_block);

    // First run: 301 blocks in ranges of 10 (31 ranges); the 26th range fails. Saved at 20.
    evm.st.borrow_mut().logs_fail_after = Some(25);
    let mut l = EscrowLogs::open(&rpc, &c, Some(&dir), &out);
    assert!(l.read().is_err());
    assert_eq!(cache.load().unwrap().unwrap().scanned_to, 299, "saved after 20 ranges (blocks 100 to 299)");
    assert_eq!(has(&lines, "the read point saved every 20 ranges"), 1);

    // Second run: from the saved point less the margin, checked (fills 1 to 3 all there).
    evm.st.borrow_mut().logs_fail_after = None;
    evm.st.borrow_mut().ranges.clear();
    let mut l = EscrowLogs::open(&rpc, &c, Some(&dir), &out);
    l.read().unwrap();
    assert_eq!(has(&lines, "the escrow's saved read point: block 299; reading from block 236"), 1, "{:?}", lines.borrow());
    assert_eq!(evm.st.borrow().ranges.first().map(|r| r.0), Some(224), "the margin and the run's own reorg blocks only");
    assert_eq!(l.missing_fill(4), None);
    assert_eq!(l.events(100).iter().filter(|e| e["event"] == "FillReserved").count(), 3);
    assert_eq!(cache.load().unwrap().unwrap().scanned_to, 400);

    // A saved point that misses fill 2 (written with a good checksum): discarded, read again.
    let mut saved = cache.load().unwrap().unwrap();
    let t = escrow::topic(escrow::FILL_RESERVED);
    saved.logs.retain(|g| !(g["topics"][0] == json!(t) && g["topics"][1] == json!(format!("0x{}", w(2)))));
    cache.save(&saved).unwrap();
    evm.st.borrow_mut().ranges.clear();
    let mut l = EscrowLogs::open(&rpc, &c, Some(&dir), &out);
    l.read().unwrap();
    assert_eq!(has(&lines, "disagrees with the escrow (it misses fill 2, which the escrow has (nextFillId 4)): discarded"), 1, "{:?}", lines.borrow());
    assert_eq!(evm.st.borrow().ranges.iter().filter(|r| r.0 == 100).count(), 1, "read again from the deploy block");
    assert_eq!(l.missing_fill(4), None);
    assert_eq!(cache.load().unwrap().unwrap().logs.len(), 3);

    // A saved point past the chain's head: discarded.
    cache.save(&p00r_cli::cache::Saved { scanned_to: 1000, logs: vec![] }).unwrap();
    let mut l = EscrowLogs::open(&rpc, &c, Some(&dir), &out);
    l.read().unwrap();
    assert_eq!(has(&lines, "the chain's head 400 is before it"), 1);
    assert_eq!(l.missing_fill(4), None);
    // --no-cache: no file read or written.
    let mut l = EscrowLogs::open(&rpc, &c, None, &out);
    l.read().unwrap();
    assert_eq!(l.missing_fill(4), None);
    let _ = std::fs::remove_dir_all(&dir);
}

/// How many times `/rpc` was asked `method` (every method with "").
fn asked(evm: &Evm, method: &str) -> usize {
    evm.st.borrow().methods.iter().filter(|m| method.is_empty() || *m == method).count()
}

/// The live case of 2026-12-09: the escrow deployed ~1.14 M blocks ago, the LP's order opened
/// 600 blocks ago, logChunk 5000, an upstream that takes 50,000 blocks a query. Forward from the
/// deploy block (a fresh visitor) the order is found after 228 ranges; back from the head, in
/// one. Each order is still read on chain (getOrder) before it is offered.
#[test]
fn an_open_order_is_found_back_from_the_head() {
    let (mut c, sk) = bridge_cfg();
    c.log_chunk = 5000;
    let evm = Evm::new(&c, sk);
    let head = 100 + 1_136_000;
    evm.st.borrow_mut().head = head;
    evm.st.borrow_mut().max_range = Some(50_000);
    evm.st.borrow_mut().logs.push(evm.order_opened(head - 600));
    let lines = RefCell::new(vec![]);
    let out = |l: &str| lines.borrow_mut().push(l.to_string());
    let cx = ctx(&evm, &c, &out, None);

    // Before: the escrow's logs forward from the deploy block (no read point: a fresh visitor).
    let mut l = EscrowLogs::open(&cx.e.rpc, &c, None, &out);
    l.read().unwrap();
    let before = bridge::entry_orders(&cx, &l.events(c.from_block), AMOUNT).unwrap();
    assert_eq!(before.len(), 1);
    let (calls_before, logs_before) = (asked(&evm, ""), asked(&evm, "eth_getLogs"));
    assert_eq!(logs_before, 228, "1,136,101 blocks in ranges of 5,000");

    // After: back from the head; found in the first range.
    evm.st.borrow_mut().methods.clear();
    let (book, orders) = bridge::find_orders(&cx, AMOUNT).unwrap();
    assert_eq!(orders.len(), 1);
    assert_eq!(orders[0].0, order_id());
    assert_eq!(orders[0].1["phase"], "Open", "read on chain before it is offered");
    let (calls_after, logs_after) = (asked(&evm, ""), asked(&evm, "eth_getLogs"));
    assert_eq!(logs_after, 1);
    // The lookback (6 h + 15 min at 2 s a block) is within the first range of 50,000.
    assert_eq!(book.lo(), head - 11_250);
    assert!(calls_after <= 6, "{:?}", evm.st.borrow().methods);
    eprintln!("RPC calls to find the order: before {calls_before} ({logs_before} eth_getLogs), after {calls_after} ({logs_after} eth_getLogs): {:?}", evm.st.borrow().methods);
    assert_eq!(has(&lines, "looked for an LP's order back from the chain's head: 11251 blocks"), 1, "{:?}", lines.borrow());

    // An upstream that takes only logChunk blocks: halved down to it, then on.
    evm.st.borrow_mut().max_range = Some(5000);
    evm.st.borrow_mut().methods.clear();
    let (book, orders) = bridge::find_orders(&cx, AMOUNT).unwrap();
    assert_eq!((orders.len(), book.chunk), (1, 5000));
    assert_eq!(asked(&evm, "eth_getLogs"), 7, "50,000, 25,000, 12,500 and 6,250 refused; 11,251 blocks read in 3 ranges of 5,000");

    // No order: read back to the lookback bound (6 h + 15 min at 2 s a block), no further.
    evm.st.borrow_mut().max_range = Some(50_000);
    evm.st.borrow_mut().logs.clear();
    evm.st.borrow_mut().methods.clear();
    let (mut book, orders) = bridge::find_orders(&cx, AMOUNT).unwrap();
    assert!(orders.is_empty());
    assert_eq!(book.lo(), head - (21_600 + 900) / 2);
    assert_eq!(asked(&evm, "eth_getLogs"), 1);
    // The next look reads only the blocks since (and the reorg margin).
    evm.st.borrow_mut().head = head + 30;
    evm.st.borrow_mut().time += 60;
    evm.st.borrow_mut().logs.push(evm.order_opened(head + 20));
    evm.st.borrow_mut().ranges.clear();
    book.forward().unwrap();
    assert_eq!(evm.st.borrow().ranges, vec![(head + 1 - 12, head + 30)]);
    assert_eq!(bridge::entry_orders(&cx, &book.events(), AMOUNT).unwrap().len(), 1);
}

/// 2026-12-09: the executor answered the front offer 503 `chain_unavailable` and the bridge back
/// ended. A passing failure is not a refusal: the same item again (2, 4, 8, 16, 30 s), each try
/// said; a refusal about the item ends at once; a minute of failures ends with UNAVAILABLE.
#[test]
fn a_503_from_the_executor_is_tried_again() {
    let (c, sk) = bridge_cfg();
    let evm = Evm::new(&c, sk);
    let mut x = Executor::new(&evm, &c).unwrap();
    x.retry_unit = std::time::Duration::from_millis(1);
    let lines = RefCell::new(vec![]);
    let out = |l: &str| lines.borrow_mut().push(l.to_string());
    let unavailable = (503, r#"{"error":"chain_unavailable","tag":"t"}"#.to_string());
    evm.st.borrow_mut().post_answers = vec![unavailable.clone(), (502, "bad gateway".into())];
    let (id, _) = x.send_told(r#"{"v":1,"kind":"front"}"#, "front", &out).unwrap();
    assert_eq!(id, "r1");
    assert_eq!(evm.st.borrow().items.len(), 1);
    assert_eq!(lines.borrow().len(), 2);
    assert!(lines.borrow()[0].contains("could not take the front just now (chain_unavailable), not a refusal: the same front again in 2 s (try 2 of 6)"), "{:?}", lines.borrow());
    // A refusal about the item: at once.
    evm.st.borrow_mut().post_answers = vec![(400, r#"{"error":"bad_signature"}"#.into()), unavailable.clone()];
    assert_eq!(x.send_told("{}", "front", &out).unwrap_err(), "the executor refused the front: bad_signature");
    // Six in a row: the error says it could not be taken (bridge.rs goes on without the offer).
    evm.st.borrow_mut().post_answers = vec![unavailable; 6];
    let e = x.send_told("{}", "front", &out).unwrap_err();
    assert!(e.starts_with(escrow::UNAVAILABLE) && e.contains("6 tries over 60 s"), "{e}");
}
