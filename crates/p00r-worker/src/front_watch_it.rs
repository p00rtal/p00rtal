//! The front watcher end to end on three anvils (LOCAL TESTING; ignored by default: it needs `anvil`,
//! `forge` through ops/forge-slot.sh and the next version's contracts, `FOUNDRY_PROFILE=multichain`).
//! The deploy and the p00l steps are `script/mcpilot/McFrontLocal.s.sol`'s, as `mc-pilot.sh
//! local-front` runs them (31337 the hub with the mocked messengers and the OP portal's prove stage,
//! 31338 the OP-like A, 3133731 the Arbitrum-like B); B's inbox lists the house fronter and, as its
//! `watcher()` (review 2, RF2-02: a role of its own), the watcher's own key (`MCF_WATCHER`, a fresh
//! keystore). A front needs the fronter's and the watcher's proofs of one content (RF2-05). The L1 → L2
//! deliveries are sent by the aliased hub, as the script does. The run:
//!
//! 1. seed: the fronter's 300 mUSD on B by the canonical route (exits on A, push, finalize, forward,
//!    claim on B);
//! 2. honest: an exit on A, pushed, proven by the fronter and relayed; the watcher proves and relays
//!    its own proof (the dual proof); fronted on B once both landed: the watcher leaves it alone
//!    (still open, its root flagged fronted, not revoked);
//! 3. forged: a provisional root at a count A never pushed, "proven" on the mocked portal by the
//!    fooled fronter and under the watcher's key (impersonated here: a second stack of the house
//!    fooled, the two-key failure), relayed and fronted: the watcher's own check of the source kills
//!    it (final since RF2-01: the segment fails); the time from the front to the revocation is
//!    measured, and the root's claims never open;
//! 4. down then up: the watcher stopped, a second forged front, the watcher started again from its
//!    saved state: it catches up and kills it.
//!
//! It prints one `FRONT_WATCH_E2E {json}` line. Anvils run with `--prune-history` and are killed on
//! drop. `cargo test --locked -- --ignored front_watch_e2e`; FW_IT_CONTRACTS (default ../../contracts),
//! FW_IT_FORGE_SLOT (default ../../../ops/forge-slot.sh: `ops/` beside the repo), FW_IT_PORT (28891).

use crate::evmkey::HotKey;
use crate::front_watch::{self, Chain, Config, IFrontHub, IFrontInbox, IFrontLocal, RootMsgF, Watcher};
use crate::rpc::{Evm, Signer, call_failover};
use alloy_primitives::{Address, B256, U256, address};
use alloy_sol_types::SolCall;
use serde_json::{Value, json};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const L1: u64 = 31337;
const A: u64 = 31338;
const B: u64 = 3133731;
const DEPLOYER: Address = address!("f39Fd6e51aad88F6F4ce6aB8827279cffFb92266");
const OPERATOR: Address = address!("70997970C51812dc3A010C7d01b50e0d17dc79C8");
const FRONTER: Address = address!("90F79bf6EB2c4f870365E785982E1f101E93b906");
const MOCK: Address = address!("a0Ee7A142d267C1f36714E4a8F75612F20a79720");
const MIN_GAS: u64 = 200_000;

struct Anvil(Child);
impl Drop for Anvil {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Net {
    urls: [String; 3],
    contracts: String,
    forge_slot: String,
    broadcast: std::path::PathBuf,
    watcher: Address,
}

impl Net {
    fn url(&self, chain: u64) -> &str {
        &self.urls[match chain {
            L1 => 0,
            A => 1,
            _ => 2,
        }]
    }

    /// One McFrontLocal step, broadcast from an unlocked dev account (the shell's `step`).
    fn step(&self, chain: u64, from: Address, sig: &str, args: &[&str]) {
        let out = Command::new(&self.forge_slot)
            .current_dir(&self.contracts)
            .env("FOUNDRY_PROFILE", "multichain")
            .env("FOUNDRY_BROADCAST", &self.broadcast)
            .env("MCF_DEPLOYER", DEPLOYER.to_string())
            .env("MCF_OPERATOR", OPERATOR.to_string())
            .env("MCF_FRONTER", FRONTER.to_string())
            .env("MCF_MOCK", MOCK.to_string())
            .env("MCF_WATCHER", self.watcher.to_string())
            .args(["forge", "script", "script/mcpilot/McFrontLocal.s.sol:McFrontLocal", "--offline", "--sig", sig])
            .args(args)
            .args(["--rpc-url", self.url(chain), "--broadcast", "--slow", "--unlocked", "--sender", &from.to_string()])
            .output()
            .expect("forge-slot.sh and forge on PATH");
        assert!(out.status.success(), "step {sig} on {chain}: {}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    }

    fn rpc(&self, chain: u64, method: &str, params: Value) -> Value {
        call_failover(&[self.url(chain)], method, params).unwrap_or_else(|e| panic!("{method} on {chain}: {e}"))
    }

    /// A transaction from an unlocked (or impersonated) account; its receipt (must succeed).
    fn send(&self, chain: u64, from: Address, to: Address, data: Vec<u8>) -> Value {
        let h = self.rpc(chain, "eth_sendTransaction", json!([{"from": from, "to": to, "data": format!("0x{}", alloy_primitives::hex::encode(&data)), "gas": "0x4c4b40"}]));
        for _ in 0..200 {
            let r = self.rpc(chain, "eth_getTransactionReceipt", json!([h]));
            if !r.is_null() {
                assert_eq!(r["status"].as_str(), Some("0x1"), "tx to {to} on {chain} reverted");
                return r;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("tx {h} on {chain} not mined");
    }

    /// An L1 → L2 message as the mocked messenger delivers it: from the hub's alias.
    fn as_hub(&self, hub: Address, to: Address, data: Vec<u8>) -> Value {
        let alias = alias(hub);
        self.rpc(B, "anvil_impersonateAccount", json!([alias]));
        self.rpc(B, "anvil_setBalance", json!([alias, "0xde0b6b3a7640000"]));
        let r = self.send(B, alias, to, data);
        self.rpc(B, "anvil_stopImpersonatingAccount", json!([alias]));
        r
    }

    fn view<C: SolCall>(&self, chain: u64, to: Address, c: C) -> C::Return {
        let v = self.rpc(chain, "eth_call", json!([{"to": to, "data": format!("0x{}", alloy_primitives::hex::encode(c.abi_encode()))}, "latest"]));
        C::abi_decode_returns(&v.as_str().unwrap().parse::<alloy_primitives::Bytes>().unwrap()).unwrap()
    }

    /// Moves every chain's clock (the watcher compares A's safe head time with B's).
    fn warp(&self, secs: u64) {
        for c in [L1, A, B] {
            self.rpc(c, "evm_increaseTime", json!([secs]));
            self.rpc(c, "evm_mine", json!([]));
        }
    }

    fn block_ts(&self, chain: u64, receipt: &Value) -> u64 {
        let b = self.rpc(chain, "eth_getBlockByNumber", json!([receipt["blockNumber"], false]));
        u64::from_str_radix(b["timestamp"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
    }
}

/// The address `a`'s `nonce`-th CREATE makes (nonce < 128: rlp([a, nonce])).
fn create_at(a: Address, nonce: u8) -> Address {
    assert!(nonce < 0x80);
    let mut b = vec![0xd6, 0x94];
    b.extend_from_slice(a.as_slice());
    b.push(if nonce == 0 { 0x80 } else { nonce });
    Address::from_word(alloy_primitives::keccak256(&b))
}

/// The L2 address an L1 contract's messages arrive from (the rollups' address alias).
fn alias(a: Address) -> Address {
    let mask = (U256::from(1) << 160) - U256::from(1);
    let v = (U256::from_be_slice(a.as_slice()) + U256::from_be_slice(address!("1111000000000000000000000000000000001111").as_slice())) & mask;
    Address::from_word(B256::from(v))
}

/// The last message A's outbox pushed: (nonce, gas limit, calldata, message).
fn last_push(net: &Net, passer: Address, outbox: Address, hub: Address) -> (U256, U256, Vec<u8>, RootMsgF) {
    let head = u64::from_str_radix(net.rpc(A, "eth_blockNumber", json!([])).as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let logs = front_watch::get_logs(net.url(A), passer, &[], 0, head).unwrap();
    let (n, g, d) = logs.iter().rev().find_map(|l| front_watch::parse_passed(l, outbox, hub)).expect("a push");
    let m = IFrontHub::receiveFromL2Call::abi_decode(&d).unwrap().m;
    (n, g, d, m)
}

/// Finalize on L1, forward, deliver on B: the canonical root.
fn canonical(net: &Net, w: &Wiring, n: U256, g: U256, d: &[u8], m: &RootMsgF) {
    net.send(L1, OPERATOR, w.portal, IFrontLocal::finalizeCall { nonce: n, sender: w.outbox, target: w.hub, gasLimit: g, data: d.to_vec().into() }.abi_encode());
    net.send(L1, OPERATOR, w.hub, IFrontLocal::forwardCall { m: m.clone(), forwarder: OPERATOR, gasLimit: MIN_GAS, maxSubmissionCost: U256::ZERO, maxFeePerGas: U256::ZERO }.abi_encode());
    let mut f = m.clone();
    f.forwarder = OPERATOR;
    net.as_hub(w.hub, w.inbox, IFrontLocal::receiveRootCall { m: f }.abi_encode());
}

/// Prove (by `prover`, on the mocked portal), relayProven on L1, deliver on B: a provisional root.
fn provisional(net: &Net, w: &Wiring, prover: Address, n: U256, g: U256, m: &RootMsgF) {
    let d = IFrontHub::receiveFromL2Call { m: m.clone() }.abi_encode();
    net.send(L1, prover, w.portal, IFrontLocal::proveCall { nonce: n, sender: w.outbox, target: w.hub, gasLimit: g, data: d.into(), game: w.game }.abi_encode());
    net.send(L1, prover, w.hub, IFrontHub::relayProvenCall { m: m.clone(), nonce: n, withdrawalGasLimit: g, prover, gasLimit: MIN_GAS, maxSubmissionCost: U256::ZERO, maxFeePerGas: U256::ZERO }.abi_encode());
    net.as_hub(w.hub, w.inbox, IFrontInbox::receiveProvisionalCall { m: m.clone(), prover }.abi_encode());
}

struct Wiring {
    hub: Address,
    portal: Address,
    game: Address,
    passer: Address,
    pool: Address,
    outbox: Address,
    inbox: Address,
}

/// The watcher, in a thread, a round a second, until `stop`; built from its keystore and state file.
fn spawn_watcher(urls: [String; 3], hub: Address, passer: Address, game: Address, keystore: std::path::PathBuf, pw: std::path::PathBuf, state: std::path::PathBuf, stop: Arc<AtomicBool>) -> std::thread::JoinHandle<Vec<front_watch::Round>> {
    std::thread::spawn(move || {
        let signer = || Signer::Key(HotKey::load(&keystore, &pw).unwrap());
        let l1 = Evm::new(urls[0].clone(), signer()).unwrap();
        let chains = vec![
            Chain { id: A, evm: Evm::new(urls[1].clone(), signer()).unwrap(), urls: vec![urls[1].clone()], passer, proof_urls: vec![urls[1].clone()], from_block: 0 },
            Chain { id: B, evm: Evm::new(urls[2].clone(), signer()).unwrap(), urls: vec![urls[2].clone()], passer, proof_urls: vec![urls[2].clone()], from_block: 0 },
        ];
        let cfg = Config { interval: 1, mock_game: Some(game), ..Config::default() };
        let mut w = Watcher::new(cfg, l1, hub, chains, state, "front-watcher-it").unwrap();
        assert!(w.listed_everywhere(), "the watcher key is the watcher() of both inboxes");
        assert!(!w.is_a_fronter());
        let mut rounds = vec![];
        while !stop.load(Ordering::SeqCst) {
            rounds.push(w.round());
            std::thread::sleep(Duration::from_millis(1000));
        }
        rounds
    })
}

/// Polls B until segment `k` is written off (since RF2-01 the watcher's kill fails it at once);
/// (wall seconds since `t0`, B's head time then).
fn wait_written_off(net: &Net, w: &Wiring, k: u64, t0: Instant, limit: Duration) -> Option<(f64, u64)> {
    while t0.elapsed() < limit {
        let st = net.view(B, w.inbox, IFrontLocal::segmentStatusCall { route: 0, k: U256::from(k) });
        if st == front_watch::ST_WRITTEN_OFF || st == front_watch::ST_FAILED {
            let head = net.rpc(B, "eth_getBlockByNumber", json!(["latest", false]));
            return Some((t0.elapsed().as_secs_f64(), u64::from_str_radix(head["timestamp"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap()));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
}

#[test]
#[ignore]
fn front_watch_e2e() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let contracts = std::env::var("FW_IT_CONTRACTS").unwrap_or_else(|_| root.join("contracts").display().to_string());
    let forge_slot = std::env::var("FW_IT_FORGE_SLOT").unwrap_or_else(|_| root.join("../ops/forge-slot.sh").display().to_string());
    let port: u16 = std::env::var("FW_IT_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(28891);
    let dir = std::env::temp_dir().join(format!("front-watch-it-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    // The watcher's own key: a fresh keystore (keystore only, as the role requires).
    let pw = dir.join("pw");
    std::fs::write(&pw, "front-watch-it\n").unwrap();
    let keystore = dir.join("watcher.json");
    let k = HotKey::generate().unwrap();
    k.save(&keystore, &pw).unwrap();
    let watcher = k.address;

    // Three anvils, each making a block a second, as live chains do: with automine a burst of transactions
    // pushes a chain's timestamps ahead of the wall clock (one second a block), which would skew the
    // watcher's comparison of A's safe head time with B's provisional roots.
    let mut anvils = vec![];
    let urls: [String; 3] = [0, 1, 2].map(|i| format!("http://127.0.0.1:{}", port + i));
    for (i, (chain, bt)) in [(L1, Some("1")), (A, Some("1")), (B, Some("1"))].into_iter().enumerate() {
        let mut c = Command::new("anvil");
        c.args(["--chain-id", &chain.to_string(), "--port", &(port + i as u16).to_string(), "--host", "127.0.0.1", "--prune-history", "200", "--silent"]);
        if let Some(bt) = bt {
            c.args(["--block-time", bt]);
        }
        anvils.push(Anvil(c.stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("anvil on PATH")));
    }
    let net = Net { urls: urls.clone(), contracts, forge_slot, broadcast: dir.join("broadcast"), watcher };
    for c in [L1, A, B] {
        let t0 = Instant::now();
        while call_failover(&[net.url(c)], "eth_chainId", json!([])).is_err() {
            assert!(t0.elapsed() < Duration::from_secs(60), "anvil {c} did not start");
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    for c in [L1, B] {
        net.rpc(c, "anvil_setBalance", json!([watcher, "0x56bc75e2d63100000"]));
    }
    // The forged proofs under the watcher's key (a second, fooled stack of the house).
    net.rpc(L1, "anvil_impersonateAccount", json!([watcher]));

    // Deploy (the shell's order): the mocks from MOCK, the spoke sets, the hub.
    let t_deploy = Instant::now();
    for c in [L1, A, B] {
        net.step(c, MOCK, "deployMocks()", &[]);
    }
    for c in [A, B] {
        net.step(c, DEPLOYER, "deploySpoke()", &[]);
    }
    net.step(L1, DEPLOYER, "deployHub()", &[]);
    let w = Wiring {
        hub: create_at(DEPLOYER, 0),
        portal: create_at(MOCK, 1),
        game: create_at(MOCK, 2),
        passer: create_at(MOCK, 0),
        pool: create_at(DEPLOYER, 4),
        outbox: create_at(DEPLOYER, 5),
        inbox: create_at(DEPLOYER, 6),
    };
    let tk0 = create_at(DEPLOYER, 2);
    assert_eq!(net.view(B, w.inbox, IFrontInbox::watcherCall {}), watcher);
    assert_eq!(net.view(B, w.inbox, IFrontInbox::fronter1Call {}), Address::ZERO);
    let deploy_s = t_deploy.elapsed().as_secs_f64();

    // 1. Seed: 300 mUSD to the fronter on B by the canonical route.
    net.step(A, OPERATOR, "deposit(uint256,uint96)", &["0", "1000000000"]);
    for _ in 0..3 {
        net.step(A, OPERATOR, "exit(uint256,uint96,uint96)", &["0", "100000000", "1000"]);
    }
    net.step(A, OPERATOR, "push()", &[]);
    let (n, g, d, m) = last_push(&net, w.passer, w.outbox, w.hub);
    canonical(&net, &w, n, g, &d, &m);
    net.warp(620);
    net.step(B, OPERATOR, "claim(uint256,uint96,address)", &["0", "300000000", &FRONTER.to_string()]);
    net.send(B, FRONTER, tk0, IFrontLocal::approveCall { s: w.inbox, a: U256::from(10u64).pow(U256::from(12)) }.abi_encode());

    // The watcher starts (fresh state).
    let state = dir.join("lp-front-watcher").join("front-watch.json");
    let stop = Arc::new(AtomicBool::new(false));
    let h = spawn_watcher(urls.clone(), w.hub, w.passer, w.game, keystore.clone(), pw.clone(), state.clone(), stop.clone());

    // 2. Honest: pushed, proven by the fronter, relayed; the watcher's own proof relayed by the
    //    watcher (RF2-05); fronted once both landed. Left alone.
    net.step(A, OPERATOR, "exit(uint256,uint96,uint96)", &["0", "100000000", "1000"]);
    net.step(A, OPERATOR, "push()", &[]);
    let (hn, hg, _hd, hm) = last_push(&net, w.passer, w.outbox, w.hub);
    provisional(&net, &w, FRONTER, hn, hg, &hm);
    // The watcher relays its own proof on L1 (`ProvenRelayed`, relayer = the watcher); the mocked
    // messenger does not deliver, so the test delivers it from the hub's alias, as the script does.
    let t_dual = Instant::now();
    let topic = format!("{:#x}", alloy_primitives::keccak256("ProvenRelayed(bytes32,uint256,uint64,address,address)"));
    loop {
        assert!(t_dual.elapsed() < Duration::from_secs(60), "the watcher never relayed its own proof of the honest count");
        let logs = net.rpc(L1, "eth_getLogs", json!([{"address": w.hub, "topics": [topic], "fromBlock": "0x0", "toBlock": "latest"}]));
        let mine = logs.as_array().unwrap().iter().any(|l| {
            let d = alloy_primitives::hex::decode(l["data"].as_str().unwrap().trim_start_matches("0x")).unwrap();
            d.len() >= 96 && U256::from_be_slice(&d[0..32]) == U256::from(hm.leafCount) && Address::from_slice(&d[76..96]) == watcher
        });
        if mine {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    net.as_hub(w.hub, w.inbox, IFrontInbox::receiveProvisionalCall { m: hm.clone(), prover: watcher }.abi_encode());
    assert!(net.view(B, w.inbox, IFrontInbox::frontableCall { route: 0, leafCount: hm.leafCount }), "both proofs landed: frontable");
    net.send(B, FRONTER, w.inbox, IFrontLocal::frontCall { m: hm.clone() }.abi_encode());
    let honest_root = net.view(B, w.pool, IFrontLocal::currentForeignRootCall { route: 0 }).root;
    std::thread::sleep(Duration::from_secs(8));
    assert_eq!(net.view(B, w.inbox, IFrontLocal::segmentStatusCall { route: 0, k: U256::ZERO }), front_watch::ST_OPEN, "the honest front was left open");
    assert_eq!(net.view(B, w.pool, IFrontLocal::foreignRootStateCall { route: U256::ZERO, root: honest_root }), 1, "the honest root stays flagged fronted, not revoked");

    // 3. Forged: a count A never pushed, "proven" by the fooled fronter, relayed, fronted.
    let forge = |count: u64, extra: u128, base: &RootMsgF| {
        let mut f = base.clone();
        f.leafCount = count;
        f.root = U256::from(0x0bad_f00du64 + count);
        f.burnedOut[0] += extra;
        f
    };
    let f1 = forge(hm.leafCount + 5, 50_000_000, &hm);
    provisional(&net, &w, FRONTER, U256::from(1_000_001u64), U256::from(MIN_GAS), &f1);
    provisional(&net, &w, watcher, U256::from(1_000_001u64), U256::from(MIN_GAS), &f1);
    let r1 = net.send(B, FRONTER, w.inbox, IFrontLocal::frontCall { m: f1.clone() }.abi_encode());
    let t_front1 = Instant::now();
    let front1_ts = net.block_ts(B, &r1);
    let cur = net.view(B, w.pool, IFrontLocal::currentForeignRootCall { route: 0 });
    let (idx1, at1) = (cur.rootIndex, cur.at);
    let opens1 = net.view(B, w.pool, IFrontLocal::claimableAtCall { route: 0, slot: idx1 });
    assert_eq!(opens1, U256::from(at1) + U256::from(7200 + 10), "a fronted root's claims open 2 h + ringStep after it");
    let (wall1, ts1) = wait_written_off(&net, &w, 1, t_front1, Duration::from_secs(120)).expect("the watcher wrote the forged front off");
    assert_eq!(net.view(B, w.pool, IFrontLocal::claimableAtCall { route: 0, slot: idx1 }), U256::MAX, "revoked: its claims never open");
    assert!(ts1 < at1 + 7200, "revoked before any claim could mature");
    assert_eq!(net.view(B, w.inbox, IFrontLocal::segmentStatusCall { route: 0, k: U256::ZERO }), front_watch::ST_OPEN, "the honest one still left alone");

    // 4. Down, a second forged front, up again from the saved state.
    stop.store(true, Ordering::SeqCst);
    let rounds_a = h.join().unwrap();
    let f2 = forge(hm.leafCount + 10, 20_000_000, &f1);
    provisional(&net, &w, FRONTER, U256::from(1_000_002u64), U256::from(MIN_GAS), &f2);
    provisional(&net, &w, watcher, U256::from(1_000_002u64), U256::from(MIN_GAS), &f2);
    let r2 = net.send(B, FRONTER, w.inbox, IFrontLocal::frontCall { m: f2.clone() }.abi_encode());
    let front2_ts = net.block_ts(B, &r2);
    std::thread::sleep(Duration::from_secs(5));
    assert_eq!(net.view(B, w.inbox, IFrontLocal::segmentStatusCall { route: 0, k: U256::from(2) }), front_watch::ST_OPEN, "nobody revokes while the watcher is down");
    let down_s = 5.0;
    let stop2 = Arc::new(AtomicBool::new(false));
    let t_up = Instant::now();
    let h2 = spawn_watcher(urls.clone(), w.hub, w.passer, w.game, keystore, pw, state.clone(), stop2.clone());
    let (_, ts2) = wait_written_off(&net, &w, 2, t_up, Duration::from_secs(120)).expect("the restarted watcher caught up");
    let catchup = t_up.elapsed().as_secs_f64();
    stop2.store(true, Ordering::SeqCst);
    let rounds_b = h2.join().unwrap();
    assert_eq!(net.view(B, w.inbox, IFrontLocal::segmentStatusCall { route: 0, k: U256::ZERO }), front_watch::ST_OPEN, "the honest one is never written off");
    let ours: usize = rounds_a.iter().chain(&rounds_b).map(|r| r.written_off.len()).sum();
    assert_eq!(ours, 2, "exactly the two forged fronts written off");
    let gas_of = |tx: B256| -> u64 {
        let r = net.rpc(B, "eth_getTransactionReceipt", json!([tx]));
        u64::from_str_radix(r["gasUsed"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
    };
    let wo_gas: Vec<u64> = rounds_a.iter().chain(&rounds_b).flat_map(|r| r.written_off.iter().map(|x| gas_of(x.3))).collect();
    let saved_bytes = std::fs::metadata(&state).map(|m| m.len()).unwrap_or(0);
    // Review 2's dual proof: the watcher's own proof of the honest count, proven and relayed on L1.
    let own: Vec<Value> = rounds_a
        .iter()
        .chain(&rounds_b)
        .flat_map(|r| r.own_relayed.clone())
        .map(|(dst, count, push_ts, tx)| {
            let rc = net.rpc(L1, "eth_getTransactionReceipt", json!([tx]));
            let gas = u64::from_str_radix(rc["gasUsed"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
            json!({"dest": dst, "count": count, "pushToRelaySecs": net.block_ts(L1, &rc).saturating_sub(push_ts), "relayGas": gas})
        })
        .collect();
    assert!(own.iter().any(|o| o["count"] == json!(hm.leafCount)), "the watcher relayed its own proof of the honest count: {own:?}");

    // 5. (FW_IT_BIN, the built `p00r-worker`) the role itself, from its environment and the same saved
    //    state: a third forged front, caught by the process; its peak memory read from /proc.
    let mut bin_json = Value::Null;
    if let Ok(bin) = std::env::var("FW_IT_BIN") {
        let f3 = forge(hm.leafCount + 15, 10_000_000, &f2);
        provisional(&net, &w, FRONTER, U256::from(1_000_003u64), U256::from(MIN_GAS), &f3);
        provisional(&net, &w, watcher, U256::from(1_000_003u64), U256::from(MIN_GAS), &f3);
        net.send(B, FRONTER, w.inbox, IFrontLocal::frontCall { m: f3.clone() }.abi_encode());
        let t_bin = Instant::now();
        let mut child = Command::new(&bin)
            .arg("front-watcher")
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("NAME", "front-watcher")
            .env("LP_DATA", state.parent().unwrap())
            .env("KEYSTORE", dir.join("watcher.json"))
            .env("KEYSTORE_PASSWORD_FILE", dir.join("pw"))
            .env("PRIVACY", "off")
            .env("ALLOW_CLEARNET", "1")
            .env("FRONT_WATCH_L1_RPC", &urls[0])
            .env("FRONT_WATCH_HUB", w.hub.to_string())
            .env("FRONT_WATCH_CHAINS", format!("{A}={},{B}={}", urls[1], urls[2]))
            .env(format!("FRONT_WATCH_PASSER_{A}"), w.passer.to_string())
            .env(format!("FRONT_WATCH_PASSER_{B}"), w.passer.to_string())
            .env("FRONT_WATCH_INTERVAL", "1")
            .env("FRONT_WATCH_MOCK_GAME", w.game.to_string())
            .stdout(std::fs::File::create(dir.join("bin.log")).unwrap())
            .stderr(Stdio::null())
            .spawn()
            .expect("FW_IT_BIN");
        let got = wait_written_off(&net, &w, 3, t_bin, Duration::from_secs(120));
        // Its log line comes after the receipt: give it a moment before reading and stopping it.
        let t_log = Instant::now();
        while t_log.elapsed() < Duration::from_secs(15) && !std::fs::read_to_string(dir.join("bin.log")).unwrap_or_default().contains("REVOKED") {
            std::thread::sleep(Duration::from_millis(200));
        }
        let status = std::fs::read_to_string(format!("/proc/{}/status", child.id())).unwrap_or_default();
        let kib = |k: &str| status.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_whitespace().nth(1)).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        let (hwm, rss) = (kib("VmHWM:"), kib("VmRSS:"));
        let _ = child.kill();
        let _ = child.wait();
        let log = std::fs::read_to_string(dir.join("bin.log")).unwrap_or_default();
        let (wall3, _) = got.unwrap_or_else(|| panic!("the role process did not write the third forged front off:\n{log}"));
        assert!(log.contains("REVOKED route 3133731/0 segment 3"), "{log}");
        bin_json = json!({"startToRevokedWallSecs": wall3, "vmHwmKiB": hwm, "vmRssKiB": rss});
    }
    println!(
        "FRONT_WATCH_E2E {}",
        json!({
            "deploySecs": deploy_s,
            "forged1": {"detectWallSecs": wall1, "frontTs": front1_ts, "revokedTs": ts1, "chainSecs": ts1 - front1_ts, "claimsWouldOpenTs": at1 + 7210, "marginSecs": at1 + 7210 - ts1},
            "downThenUp": {"downSecs": down_s, "frontTs": front2_ts, "revokedTs": ts2, "catchUpWallSecs": catchup},
            "writeOffGas": wo_gas,
            "rounds": rounds_a.len() + rounds_b.len(),
            "stateBytes": saved_bytes,
            "roleProcess": bin_json,
            "ownRelays": own,
        })
    );
    drop(anvils);
    let _ = std::fs::remove_dir_all(&dir);
}
