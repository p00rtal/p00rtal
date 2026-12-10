//! The p00l wallet against a stand-in of the site's /rpc and pool relayer (no network, no chain):
//! the p00l's logs hold two deposits to the test words' p00l address; the wallet finds them, checks
//! the root it computes against the p00l's `roots(i)`, refuses a deposit whose DepositRelay
//! digest disagrees before anything is sent, and proves a withdrawal for configuration P2 and
//! hands the relayer the split p00l's two calls in the tab's body.
//!
//! A run against a real p00l needs the P2 verifier contracts compiled and deployed on a local
//! chain (via-IR, about 8.5 GB): not here. The live test is the main session's, on the private
//! testnet (an internal record).

use p00r_cli::cache::ScanCache;
use p00r_cli::pool::{DEPOSITED, Kind, RELAY_PATH, Start, Wallet};
use p00r_cli::secret::Secret;
use p00r_cli::site::Config;
use p00r_cli::transport::{Reply, Transport};
use p00r_cli::words;
use p00r_pool_stark::note::LeanImt;
use p00r_pool_stark::poseidon2::Digest;
use p00r_pool_wasm::abi::{SIG_DEPOSITED, SIG_TRANSACT_PART1, SIG_TRANSACT_PART2, topic};
use p00r_pool_wasm::keys::pack;
use p00r_pool_wasm::{Session, d_hex, deposit_commitment, hex};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::path::{Path, PathBuf};

const POOL: &str = "0x801df9e68aba0eae1c4d1ce432961aa209d73096";
const CODE: &str = "p00r-0123456789abcdef0123456789abcdef";
const BIRTHDAY: u64 = 100;

fn words() -> Secret {
    Secret::new(format!("{}art", "abandon ".repeat(23)))
}

fn config() -> Config {
    let mut v: Value = serde_json::from_str(include_str!("../../../infra/private-testnet/web-c-84532/config.json")).unwrap();
    v["pool"]["fromBlock"] = json!(BIRTHDAY);
    Config::parse(v).unwrap()
}

fn w_u(x: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&x.to_be_bytes());
    w
}

/// The stand-in: the p00l's logs and leaves, what reached the relayer.
struct Site {
    logs: Vec<Value>,
    leaves: Vec<Digest>,
    head: u64,
    relayed: RefCell<Vec<String>>,
    calls: RefCell<Vec<String>>,
    /// Every `eth_getLogs` range asked for.
    ranges: RefCell<Vec<(u64, u64)>>,
}

impl Site {
    /// A deposit of `amount` of `asset` to the test words' p00l address, as `Deposited` logs it.
    fn deposit(&mut self, s: &Session, asset: u32, amount: u128) {
        let (p, ct) = s.deposit_note(None, asset, amount, &[asset as u8 + 7; 32]).unwrap();
        let leaf = self.leaves.len() as u64;
        let cm = deposit_commitment(asset, amount, &p, leaf);
        self.leaves.push(cm);
        let mut d = vec![];
        for w in [w_u(amount), pack(&cm), w_u(leaf as u128), w_u(leaf as u128 + 1), w_u(5 * 32)] {
            d.extend(w);
        }
        d.extend(w_u(ct.len() as u128));
        d.extend(&ct);
        d.resize(6 * 32 + ct.len().div_ceil(32) * 32, 0);
        self.head += 1;
        self.logs.push(json!({"address": POOL, "blockNumber": format!("0x{:x}", self.head), "topics": [hex(&topic(SIG_DEPOSITED)), hex(&w_u(asset as u128))], "data": hex(&d)}));
    }

    fn root(&self) -> String {
        let mut t = LeanImt::default();
        for l in &self.leaves {
            t.insert(*l);
        }
        d_hex(&t.root())
    }

    fn rpc(&self, req: &Value) -> Value {
        let p = &req["params"];
        let m = req["method"].as_str().unwrap();
        self.calls.borrow_mut().push(m.into());
        let q = |v: &Value| u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        match m {
            "eth_blockNumber" => json!(format!("0x{:x}", self.head)),
            "eth_getBlockByNumber" => json!({"number": format!("0x{:x}", self.head), "timestamp": "0x6930a000", "baseFeePerGas": "0xf4240"}),
            "eth_getLogs" => {
                let (from, to) = (q(&p[0]["fromBlock"]), q(&p[0]["toBlock"]));
                assert!(from >= BIRTHDAY, "read from the p00l's deploy block");
                self.ranges.borrow_mut().push((from, to));
                json!(self.logs.iter().filter(|l| (from..=to).contains(&q(&l["blockNumber"]))).collect::<Vec<_>>())
            }
            "eth_call" => {
                let data = p[0]["data"].as_str().unwrap();
                match &data[..10] {
                    "0xc2b40ae4" => json!(self.root()), // roots(i)
                    "0x70a08231" => json!(format!("0x{:064x}", 50_000_000u128)), // balanceOf
                    // relayNonceUsed: no; permitNonce: 0; relayDigestOf: not the visitor's digest.
                    _ => json!(format!("0x{:064x}", if data.len() > 400 { 0xbadu64 } else { 0 })),
                }
            }
            "eth_getTransactionReceipt" => {
                json!({"status": "0x1", "blockNumber": format!("0x{:x}", self.head + 1), "gasUsed": "0x4c4b40", "transactionHash": p[0], "logs": [{"address": POOL, "topics": [DEPOSITED], "data": "0x"}]})
            }
            _ => panic!("{m} is not a call the wallet makes"),
        }
    }
}

struct Stand(RefCell<Site>);

impl Transport for Stand {
    fn get(&self, path: &str) -> Result<Reply, String> {
        panic!("GET {path}: the wallet reads the config once, before it opens")
    }
    fn post(&self, path: &str, _: &str, body: &[u8]) -> Result<Reply, String> {
        let s = self.0.borrow();
        let reply = match path {
            "/rpc" => {
                let req: Value = serde_json::from_slice(body).unwrap();
                json!({"jsonrpc": "2.0", "id": req["id"], "result": s.rpc(&req)})
            }
            RELAY_PATH => {
                s.relayed.borrow_mut().push(String::from_utf8(body.to_vec()).unwrap());
                json!({"ok": true, "tx1": format!("0x{}", "11".repeat(32)), "tx": format!("0x{}", "22".repeat(32)), "tag": "t"})
            }
            _ => panic!("POST {path}"),
        };
        Ok(Reply { status: 200, body: reply.to_string().into_bytes() })
    }
    fn describe(&self) -> String {
        "stand-in".into()
    }
}

fn site() -> Stand {
    let mut seed = p00r_sdk_wasm::seed::seed(words().expose()).unwrap();
    let s = Session::new(&seed, 0, 84532, p00r_pool_wasm::address_in(POOL).unwrap(), BIRTHDAY).unwrap();
    seed.fill(0);
    let mut site = Site { logs: vec![], leaves: vec![], head: BIRTHDAY, relayed: RefCell::new(vec![]), calls: RefCell::new(vec![]), ranges: RefCell::new(vec![]) };
    site.deposit(&s, 1, 20_000_000); // 0.2 tzZEC: the relayer's fees
    site.deposit(&s, 2, 10_000_000); // 10 pUSD
    site.head += 3;
    Stand(RefCell::new(site))
}

fn open<'a>(t: &'a Stand, cfg: &Config, out: &'a dyn Fn(&str)) -> Wallet<'a> {
    let w = words();
    let mut seed = words::seed_bytes(&w).unwrap();
    let wallet = Wallet::open(t, cfg, &seed, words::evm_signer(&w).unwrap(), Some(CODE.into()), out).unwrap();
    seed.fill(0);
    wallet
}

#[test]
fn balance_from_the_pools_logs_and_the_root_checked() {
    let t = site();
    let cfg = config();
    let mut w = open(&t, &cfg, &|_| {});
    w.folded().unwrap();
    let b: Vec<(String, u128, usize)> = w.balances().into_iter().map(|(a, s, n)| (a.symbol, s, n.len())).collect();
    assert_eq!(b, [("tzZEC".into(), 20_000_000, 1), ("pUSD".into(), 10_000_000, 1), ("pBTC".into(), 0, 0), ("pETH".into(), 0, 0)]);
    assert_eq!(w.state["root"]["size"], 2);
    // Nothing went to the relayer; the logs were read from the deploy block once.
    assert!(t.0.borrow().relayed.borrow().is_empty());
    // A root the p00l does not keep is refused.
    let first = t.0.borrow().leaves[0];
    t.0.borrow_mut().leaves.push(first);
    let e = w.folded().unwrap_err();
    assert!(e.contains("is not the p00l's root"), "{e}");
}

#[test]
fn a_deposit_whose_digest_the_relay_disagrees_with_is_not_sent() {
    let t = site();
    let cfg = config();
    let mut w = open(&t, &cfg, &|_| {});
    let a = w.p.asset("pUSD").unwrap().clone();
    let e = w.deposit(&a, 1_000_000).unwrap_err();
    assert!(e.contains("is not the digest signed here") && e.contains("not sent"), "{e}");
    assert!(t.0.borrow().relayed.borrow().is_empty(), "nothing reached the relayer");
}

#[test]
fn checks_before_proving_in_the_tabs_words() {
    let t = site();
    let cfg = config();
    let mut w = open(&t, &cfg, &|_| {});
    let usd = w.p.asset("pUSD").unwrap().clone();
    let e = w.can_spend(&usd, 11_000_000, Kind::Withdrawal).unwrap_err();
    assert_eq!(e, "not started: 11 pUSD is more than the 10 pUSD you hold in this p00l. max now: 10 pUSD: one withdrawal of pUSD spends one pUSD note (the other slot pays the fee in tzZEC); your largest holds 10 pUSD.");
    let btc = w.p.asset("pBTC").unwrap().clone();
    assert_eq!(w.can_spend(&btc, 1, Kind::Transfer).unwrap_err(), "not started: no pBTC note in this p00l");
    // A send of pUSD that leaves change needs a small fee note, made first from the 0.2 tzZEC.
    let m = w.can_spend(&usd, 1_000_000, Kind::Transfer).unwrap();
    assert_eq!(m.f, 912_000, "the transfer's fee at a base fee of 0.001 gwei");
}

/// The withdrawal is proven here (configuration P2, verified before it is returned) and reaches
/// the relayer as the tab sends it: `{"v":1,"code","to":pool,"data":part 1,"data2":part 2}`.
#[test]
fn a_withdrawal_is_proven_here_and_sent_in_two_parts() {
    let t = site();
    let cfg = config();
    let lines = RefCell::new(vec![]);
    let say = |l: &str| lines.borrow_mut().push(l.to_string());
    let mut w = open(&t, &cfg, &say);
    let usd = w.p.asset("pUSD").unwrap().clone();
    w.can_spend(&usd, 1_000_000, Kind::Withdrawal).unwrap();
    let evm = w.evm();
    let d = w.transact(&usd, 1_000_000, &json!({"recipient": evm}), Kind::Withdrawal).unwrap();
    assert_eq!(d.tx, format!("0x{}", "22".repeat(32)));
    assert_eq!(d.tx1, Some(format!("0x{}", "11".repeat(32))), "part 1, read from its receipt");
    assert_eq!(d.fee, 915_000, "the withdrawal's fee in tzZEC");
    assert_eq!(d.relays, 1);
    let site = t.0.borrow();
    let sent = site.relayed.borrow();
    assert_eq!(sent.len(), 1);
    let body: Value = serde_json::from_str(&sent[0]).unwrap();
    let keys: Vec<&str> = sent[0].trim_matches(|c| c == '{' || c == '}').split(",\"").map(|k| k.trim_start_matches('"').split('"').next().unwrap()).collect();
    assert_eq!(keys, ["v", "code", "to", "data", "data2"], "the tab's key order");
    assert_eq!((body["v"].as_u64(), body["code"].as_str(), body["to"].as_str()), (Some(1), Some(CODE), Some(POOL)));
    let sel = |s: &str| hex(&topic(s)[..4]);
    assert!(body["data"].as_str().unwrap().starts_with(&sel(SIG_TRANSACT_PART1)));
    assert!(body["data2"].as_str().unwrap().starts_with(&sel(SIG_TRANSACT_PART2)));
    // Each part under the 131,072-byte transaction limit; together a P2 proof's size.
    let (b1, b2) = ((body["data"].as_str().unwrap().len() - 2) / 2, (body["data2"].as_str().unwrap().len() - 2) / 2);
    assert!(b1 < 131_072 && b2 < 131_072 && b1 + b2 > 100_000, "{b1} + {b2} bytes");
    eprintln!("calldata: part 1 {b1} B, part 2 {b2} B");
    let l = lines.borrow();
    assert!(l.iter().any(|x| x.starts_with("withdrawal: STARK proof in ")), "{l:?}");
    assert!(l.iter().any(|x| x.contains("the calldata names pUSD and tzZEC")), "{l:?}");
    eprintln!("{}", l.join("\n"));
}

// ------------------------------------------------------------------ the saved read point

fn session() -> Session {
    let mut seed = p00r_sdk_wasm::seed::seed(words().expose()).unwrap();
    let s = Session::new(&seed, 0, 84532, p00r_pool_wasm::address_in(POOL).unwrap(), BIRTHDAY).unwrap();
    seed.fill(0);
    s
}

/// The p00l read in ranges of 50 blocks (the private testnet's are 5000), so a run's reads count.
fn config50() -> Config {
    let mut v: Value = serde_json::from_str(include_str!("../../../infra/private-testnet/web-c-84532/config.json")).unwrap();
    v["pool"]["fromBlock"] = json!(BIRTHDAY);
    v["pool"]["logChunk"] = json!(50);
    Config::parse(v).unwrap()
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("p00r-cache-it-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d.join("p00r")
}

/// The stand-in at block 305: the two deposits (blocks 101 and 102), then 203 empty blocks.
fn site305() -> Stand {
    let t = site();
    t.0.borrow_mut().head += 200;
    t
}

/// One command's run with the read point in `dir`: opened, read, the root checked (and the point
/// saved). Where it started, the balances, the `eth_getLogs` ranges it asked for, its lines.
type Run = (Start, Vec<(String, u128)>, Vec<(u64, u64)>, Vec<String>);

fn run(t: &Stand, cfg: &Config, dir: &Path) -> Run {
    t.0.borrow().ranges.borrow_mut().clear();
    let lines = RefCell::new(vec![]);
    let say = |l: &str| lines.borrow_mut().push(l.to_string());
    let w = words();
    let mut seed = words::seed_bytes(&w).unwrap();
    let mut wallet = Wallet::open_cached(t, cfg, &seed, words::evm_signer(&w).unwrap(), None, &say, Some(dir)).unwrap();
    seed.fill(0);
    let start = wallet.start();
    wallet.folded().unwrap();
    let b = wallet.balances().into_iter().map(|(a, s, _)| (a.symbol, s)).collect();
    drop(wallet);
    let ranges = t.0.borrow().ranges.borrow().clone();
    (start, b, ranges, lines.into_inner())
}

fn cache_of(dir: &Path) -> ScanCache {
    ScanCache::new(dir, 84532, POOL, BIRTHDAY)
}

fn held(b: &[(String, u128)]) -> Vec<(&str, u128)> {
    b.iter().filter(|x| x.1 > 0).map(|(s, v)| (s.as_str(), *v)).collect()
}

#[test]
fn a_second_run_reads_only_the_new_blocks() {
    let t = site305();
    let cfg = config50();
    let dir = tmp("second");
    // First run: no read point; the p00l read from its deploy block, 5 ranges of 50.
    let (start, b, ranges, lines) = run(&t, &cfg, &dir);
    assert_eq!(start, Start::Deploy);
    assert_eq!(ranges, [(100, 149), (150, 199), (200, 249), (250, 299), (300, 305)]);
    assert_eq!(held(&b), [("tzZEC", 20_000_000), ("pUSD", 10_000_000)]);
    assert!(lines[0].starts_with("no saved read point for this p00l yet"), "{lines:?}");
    let saved = cache_of(&dir).load().unwrap().unwrap();
    assert_eq!((saved.scanned_to, saved.logs.len()), (305, 2));
    // On disk: the p00l's public logs only, not the wallet's address or notes.
    let text = std::fs::read_to_string(&cache_of(&dir).path).unwrap();
    let me = session().address().encode();
    assert!(!text.contains(&me[20..80]) && !text.contains("\"value\"") && !text.contains("\"notes\""));
    // A deposit of pBTC lands at block 306; the head moves to 315.
    t.0.borrow_mut().deposit(&session(), 3, 7_000);
    t.0.borrow_mut().head += 9;
    // Second run: from the read point less 64 blocks for reorgs: blocks 242 to 315, 2 ranges.
    let (start, b, ranges, lines) = run(&t, &cfg, &dir);
    assert_eq!(start, Start::Resumed(242));
    assert_eq!(ranges, [(242, 291), (292, 315)], "only the new blocks and the margin");
    assert_eq!(held(&b), [("tzZEC", 20_000_000), ("pUSD", 10_000_000), ("pBTC", 7_000)]);
    assert!(lines[0].starts_with("saved read point: block 305, 2 p00l events trial-decrypted here in ") && lines[0].ends_with("reading from block 242 (64 blocks again for reorgs)"), "{lines:?}");
    let saved = cache_of(&dir).load().unwrap().unwrap();
    assert_eq!((saved.scanned_to, saved.logs.len()), (315, 3));
    // Third run, nothing new: the margin only.
    let (start, b2, ranges, _) = run(&t, &cfg, &dir);
    assert_eq!((start, ranges, b2), (Start::Resumed(252), vec![(252, 301), (302, 315)], b));
    // Without the read point (Wallet::open, what --no-cache opens): from the deploy block, and
    // the file is not touched.
    let before = std::fs::read(&cache_of(&dir).path).unwrap();
    t.0.borrow().ranges.borrow_mut().clear();
    open(&t, &cfg, &|_| {}).folded().unwrap();
    assert_eq!(t.0.borrow().ranges.borrow().len(), 5);
    assert_eq!(t.0.borrow().ranges.borrow()[0], (100, 149));
    assert_eq!(std::fs::read(&cache_of(&dir).path).unwrap(), before);
    assert_eq!(p00r_cli::cache::clear(&dir).unwrap(), 1);
    std::fs::remove_dir_all(dir.parent().unwrap()).unwrap();
}

#[test]
fn a_read_point_the_root_disagrees_with_is_discarded() {
    for (drop, why) in [(1, "is not the p00l's root in slot"), (0, "the saved read point's leaves have a gap")] {
        let t = site305();
        let cfg = config50();
        let dir = tmp(&format!("root{drop}"));
        run(&t, &cfg, &dir);
        // A read point with a good checksum that misses one of the p00l's two deposits.
        let mut saved = cache_of(&dir).load().unwrap().unwrap();
        saved.logs.remove(drop);
        cache_of(&dir).save(&saved).unwrap();
        let (start, b, ranges, lines) = run(&t, &cfg, &dir);
        assert_eq!(start, Start::Resumed(242));
        assert!(lines.iter().any(|l| l.contains(why) && l.ends_with("the saved read point is discarded; reading the p00l's logs again from its deploy block")), "{lines:?}");
        assert_eq!(ranges, [(242, 291), (292, 305), (100, 149), (150, 199), (200, 249), (250, 299), (300, 305)], "the margin, then all of it again");
        assert_eq!(held(&b), [("tzZEC", 20_000_000), ("pUSD", 10_000_000)], "both notes found");
        assert_eq!(cache_of(&dir).load().unwrap().unwrap().logs.len(), 2, "saved again, whole");
        std::fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }
}

#[test]
fn a_damaged_read_point_is_discarded_and_said() {
    let t = site305();
    let cfg = config50();
    let dir = tmp("damaged");
    run(&t, &cfg, &dir);
    let path = cache_of(&dir).path;
    let mut raw = std::fs::read(&path).unwrap();
    let n = raw.len();
    raw[n - 40] ^= 0x01;
    std::fs::write(&path, &raw).unwrap();
    let (start, b, ranges, lines) = run(&t, &cfg, &dir);
    assert_eq!(start, Start::Deploy);
    assert!(lines[0].contains("is not usable (its checksum does not match") && lines[0].ends_with("discarded; reading the p00l's logs from its deploy block"), "{lines:?}");
    assert_eq!(ranges.len(), 5);
    assert_eq!(held(&b), [("tzZEC", 20_000_000), ("pUSD", 10_000_000)]);
    assert!(cache_of(&dir).load().unwrap().is_some(), "written anew");
    std::fs::remove_dir_all(dir.parent().unwrap()).unwrap();
}

#[test]
fn a_read_point_past_the_chains_head_is_discarded() {
    let t = site305();
    let cfg = config50();
    let dir = tmp("ahead");
    run(&t, &cfg, &dir);
    // Saved at a block this chain has not reached (a reset chain behind the same id).
    let mut saved = cache_of(&dir).load().unwrap().unwrap();
    saved.scanned_to += 1000;
    cache_of(&dir).save(&saved).unwrap();
    let (start, b, ranges, lines) = run(&t, &cfg, &dir);
    assert_eq!(start, Start::Resumed(1242));
    assert!(lines.iter().any(|l| l.starts_with("the chain's head (block 305) is before the saved read point (block 1241)")), "{lines:?}");
    assert_eq!(ranges, [(100, 149), (150, 199), (200, 249), (250, 299), (300, 305)]);
    assert_eq!(held(&b), [("tzZEC", 20_000_000), ("pUSD", 10_000_000)]);
    assert_eq!(cache_of(&dir).load().unwrap().unwrap().scanned_to, 305);
    std::fs::remove_dir_all(dir.parent().unwrap()).unwrap();
}
