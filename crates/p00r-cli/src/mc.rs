//! `p00r mc`: an inter-EVM transfer through the multichain p00ls pilot (**stage: private
//! testnet**: p00ls on Base Sepolia 84532 and Arbitrum Sepolia 421614, the hub on Sepolia
//! 11155111; test assets with no value; a stand-in verifier, so the pilot's spends are its
//! operator's only). The SDK's [`p00r_sdk::mc`] builds every call; this sends them, reads the
//! three chains for the status, and keeps a resumable record per journey.
//!
//! | Command | Who | What |
//! |---|---|---|
//! | `mc send` | you | deposit on the source p00l, then the exit's two parts (a route leaf for the destination) |
//! | `mc status [--wait]` | read only | pushed / proven / at the hub / forwarded / delivered / claimable, with the earliest time and its source |
//! | `mc claim [--wait]` | you | the claim on the destination p00l, paid out to `--to-addr` (or kept private in the p00l) |
//! | `mc push`, `mc forward`, `mc finalize`, `mc execute` | anyone (optional) | the house relayer's steps, done yourself |
//!
//! The house relayer (`infra/multichain-pilot/mc_live.py relay`) pushes, proves and finalizes
//! (Base) or executes (Arbitrum), and forwards. A push by you makes you the only forwarder for
//! the hub's first hour (`P00lHubL1.FORWARD_EXCLUSIVE`): then forward yourself too.
//!
//! Every remote RPC goes through the SOCKS5h proxy (Tor), as the other commands; `--mc-local DIR`
//! (local testing) takes loopback RPCs only. The record (`$XDG_DATA_HOME/p00r/mc/<id>.json`, 0600)
//! holds the journey's seed: the stand-in spends' nullifiers, commitments and route-note part are
//! derived from it, so the claim can be made again from the record alone.
//!
//! **Real proofs** (the visitor profile, an internal record): when a
//! p00l's verifier is `PoolStarkVerifierP2` and not the stand-in, `send` and `claim` prove with
//! the wallet module ([`p2`]) and any key may spend; the stand-in path stays for the pilot.

use crate::cache::{default_dir, write_private};
use crate::evmtx::Tx;
use crate::site::{Rpc, clean, fmt_units, quantity};
use crate::transport::{LoopbackHttp, SocksHttp, Transport};
use p00r_sdk::key::{DigestSigner, Signer};
use p00r_sdk::mc::abi::{IArbL1, IArbOutbox, IAsset, IGame, IHub, IInbox, IOpDelays, IOpPortal, IOutbox, IP00lX, IStandIn, RootMsg};
use p00r_sdk::mc::{self, ExitTo, L2Kind, L2ToL1, Phase, Pilot, Reads, SolCall, SolValue, SpendParams, Spoke};
use p00r_sdk::{Address, B256, Bytes, U256};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[path = "mc_p2.rs"]
pub mod p2;

/// The pilot's RPCs (infra/multichain-pilot/params.env: publicnode for the three, through Tor).
pub const RPC_HUB: &str = "https://ethereum-sepolia-rpc.publicnode.com";
pub const RPC_BASE: &str = "https://base-sepolia-rpc.publicnode.com";
pub const RPC_ARB: &str = "https://arbitrum-sepolia-rpc.publicnode.com";
/// L1 execution gas a push buys for the hub's `receiveFromL2` (live.env MCL_PUSH_GAS_TO_L1).
pub const PUSH_GAS_TO_L1: u64 = 200_000;
/// L2 gas of a forward (live.env MCL_FORWARD_GAS_TO_L2; the hub's minimum is 500,000, but the first root
/// carrying all three assets needs about 653,000: AUDIT-ethskills-multichain-visitor VP-01).
pub const FORWARD_GAS_TO_L2: u64 = 800_000;
/// An Arbitrum retryable's maxFeePerGas floor (live.env MCL_ARB_MAX_FEE_PER_GAS: 0.1 gwei).
pub const ARB_MAX_FEE_PER_GAS: u128 = 100_000_000;
/// Carry fee per mille of the exit (live.env MCL_FEE_PERMILLE).
pub const CARRY_PERMILLE: u128 = 1;
/// `--wait` polls through waits up to this long by default (live.env MCL_WAIT_MAX).
pub const WAIT_MAX: u64 = 7200;
/// Part 2's gas limits (measured in RECORD-multichain-local-pilot-2026-12-08: an exit's part 2
/// 741,346; a claim's 141,064 private, 351,390 with a withdrawal), with margin. Fixed, because a
/// lagging public node may not see part 1 yet while the lock window runs.
const PART2_GAS_EXIT: u64 = 1_200_000;
const PART2_GAS_SPEND: u64 = 800_000;
/// Arbitrum's NodeInterface precompile.
const NODE_INTERFACE: &str = "0x00000000000000000000000000000000000000C8";

pub type Out<'a> = &'a dyn Fn(&str);

// ------------------------------------------------------------------ the network

/// Which deployment and which RPCs.
pub struct Net {
    pub pilot: Pilot,
    /// Hub, base, arb.
    pub urls: [String; 3],
    pub local: bool,
    /// `--mc-set DIR`: another deployed set on the public test chains (the visitor set).
    pub set: bool,
}

fn read_json(p: &Path) -> Result<Value, String> {
    let t = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
    serde_json::from_str(&t).map_err(|_| format!("{}: not JSON", p.display()))
}

impl Net {
    /// The deployed pilot (neither `--mc-local` nor `--mc-set` given), a local run's three
    /// `addresses-<id>.json` (`--mc-local`), or another set deployed on the public test chains
    /// (`--mc-set`: the deploy script's `addresses-<id>.json` for 11155111, 84532 and 421614).
    pub fn new(local_dir: Option<&Path>, set_dir: Option<&Path>, rpc: [Option<String>; 3]) -> Result<Net, String> {
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        let [h, b, a] = rpc;
        if let Some(d) = local_dir {
            if set_dir.is_some() {
                return Err("--mc-local or --mc-set, not both".into());
            }
            let f = |id: u64| read_json(&d.join(format!("addresses-{id}.json")));
            let pilot = Pilot::from_chains(&f(mc::LOCAL_HUB_CHAIN)?, &f(mc::LOCAL_OP_CHAIN)?, &f(mc::LOCAL_ARB_CHAIN)?).map_err(|e| format!("{}: {e}", d.display()))?;
            let need = |x: Option<String>, k: &str| x.ok_or_else(|| format!("--mc-local needs --rpc-{k} http://127.0.0.1:PORT"));
            return Ok(Net { pilot, urls: [need(h, "hub")?, need(b, "base")?, need(a, "arb")?], local: true, set: false });
        }
        let pick = |x: Option<String>, k: &str, d: &str| x.or_else(|| env(k)).unwrap_or_else(|| d.to_string());
        let urls = [pick(h, "P00R_MC_RPC_HUB", RPC_HUB), pick(b, "P00R_MC_RPC_BASE", RPC_BASE), pick(a, "P00R_MC_RPC_ARB", RPC_ARB)];
        if let Some(d) = set_dir {
            return Ok(Net { pilot: set_of(d)?, urls, local: false, set: true });
        }
        Ok(Net { pilot: Pilot::deployed(), urls, local: false, set: false })
    }

    pub fn name(&self) -> &'static str {
        if self.local {
            "local"
        } else if self.set {
            "set"
        } else {
            "pilot"
        }
    }

    /// What a journey's record keeps of its deployment: the hub and both p00ls.
    pub fn ident(&self) -> Value {
        let p = &self.pilot;
        json!({"hub": p.hub.to_string(), "base": p.base.pool.to_string(), "arb": p.arb.pool.to_string()})
    }

    /// A journey's record against this deployment: one made on another (the default pilot, a
    /// `--mc-set`, a local run) is refused. Records from before `deployment` was kept are checked
    /// by their `net`.
    pub fn check(&self, jr: &Journey) -> Result<(), String> {
        let d = &jr.j["deployment"];
        let lc = |v: &Value| v.as_str().unwrap_or("").to_ascii_lowercase();
        let ok = if d.is_object() {
            let me = self.ident();
            ["hub", "base", "arb"].iter().all(|k| lc(&d[*k]) == lc(&me[*k]))
        } else {
            jr.j["net"].as_str() == Some(self.name())
        };
        if ok {
            return Ok(());
        }
        let was = if d.is_object() { format!("hub {}, p00l {}", lc(&d["hub"]), lc(&d["base"])) } else { jr.j["net"].as_str().unwrap_or("?").to_string() };
        Err(format!("journey {} was made on another deployment ({was}): give the same --mc-set DIR or --mc-local DIR as its mc send", jr.id()))
    }
}

/// A deployed set from its three `addresses-<id>.json` (`--mc-set DIR`): each confirmed by its
/// deploy and naming its own chain, both p00ls at one address, the Arbitrum scan from its own block.
fn set_of(d: &Path) -> Result<Pilot, String> {
    let f = |id: u64| -> Result<Value, String> {
        let p = d.join(format!("addresses-{id}.json"));
        let v = read_json(&p)?;
        if v["confirmed"] != json!(true) {
            return Err(format!("{}: not confirmed by its deploy", p.display()));
        }
        if v["chainId"].as_u64() != Some(id) {
            return Err(format!("{}: its chainId is not {id}", p.display()));
        }
        Ok(v)
    };
    let (hub, base, arb) = (f(mc::HUB_CHAIN)?, f(mc::BASE_CHAIN)?, f(mc::ARB_CHAIN)?);
    // The deploy script records Arbitrum's `block.number`, an L1 number, as `fromBlock`; the
    // wallet's scan of the Arbitrum p00l needs the chain's own block (`fromBlockL2`).
    if arb.get("fromBlock").is_some() && arb.get("fromBlockL2").and_then(Value::as_u64).is_none() {
        return Err(format!("{}: fromBlock on Arbitrum is an L1 block number; give fromBlockL2 (the block of the deploy's first receipt)", d.join("addresses-421614.json").display()));
    }
    let p = Pilot::from_chains(&hub, &base, &arb).map_err(|e| format!("{}: {e}", d.display()))?;
    if p.base.pool != p.arb.pool {
        return Err(format!("{}: the two p00ls are at different addresses", d.display()));
    }
    Ok(p)
}

/// The three transports (owned; the chains borrow them).
pub struct Links(Vec<Box<dyn Transport>>);

impl Links {
    pub fn open(net: &Net, proxy: &str) -> Result<Links, String> {
        let mut v: Vec<Box<dyn Transport>> = Vec::new();
        for u in &net.urls {
            if net.local {
                v.push(Box::new(LoopbackHttp::new(u)?));
            } else {
                v.push(Box::new(SocksHttp::new(u, proxy)?));
            }
        }
        Ok(Links(v))
    }
}

/// One chain's RPC.
pub struct Chain<'a> {
    pub id: u64,
    pub rpc: Rpc<'a>,
    pub local: bool,
}

fn hex0(b: &[u8]) -> String {
    format!("0x{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    s.parse::<Bytes>().map(|b| b.to_vec()).map_err(|_| "not hex".to_string())
}

fn num(v: &Value) -> Result<u64, String> {
    quantity(v).and_then(|q| u64::try_from(q).map_err(|_| "too large".into()))
}

fn now_wall() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl<'a> Chain<'a> {
    pub fn name(&self) -> &'static str {
        mc::chain_name(self.id)
    }

    /// `eth_call` at the latest block: the return bytes.
    pub fn call(&self, to: Address, data: &[u8]) -> Result<Vec<u8>, String> {
        self.call_from(None, to, data)
    }

    pub fn call_from(&self, from: Option<Address>, to: Address, data: &[u8]) -> Result<Vec<u8>, String> {
        let mut tx = json!({"to": to.to_string(), "data": hex0(data)});
        if let Some(f) = from {
            tx["from"] = json!(f.to_string());
        }
        let r = self.rpc.call("eth_call", json!([tx, "latest"])).map_err(|e| format!("{}: {e}", self.name()))?;
        unhex(r.as_str().unwrap_or("")).map_err(|e| format!("{} eth_call: {e}", self.name()))
    }

    /// A typed view.
    pub fn view<C: SolCall>(&self, to: Address, c: C) -> Result<C::Return, String> {
        let r = self.call(to, &c.abi_encode())?;
        C::abi_decode_returns(&r).map_err(|_| format!("{}: {} at {to}: no answer (is it deployed?)", self.name(), C::SIGNATURE))
    }

    pub fn head(&self) -> Result<(u64, u64), String> {
        let b = self.rpc.latest()?;
        Ok((num(&b["number"])?, num(&b["timestamp"])?))
    }

    pub fn block_time(&self, n: u64) -> Result<u64, String> {
        let b = self.rpc.call("eth_getBlockByNumber", json!([format!("0x{n:x}"), false]))?;
        num(&b["timestamp"])
    }

    pub fn base_fee(&self) -> Result<u128, String> {
        quantity(&self.rpc.latest()?["baseFeePerGas"]).or(Ok(0))
    }

    /// Logs of `address` with `topics` over [from, to], in ranges the node accepts (halved on a
    /// range refusal, as the live driver's reader).
    pub fn logs(&self, address: Address, topics: Value, from: u64, to: u64) -> Result<Vec<Value>, String> {
        let mut out = Vec::new();
        // A public node takes 50,000 blocks a query (publicnode, 2026-12-09: "exceed maximum
        // block range: 50000"); Base Sepolia makes ~5 blocks a second.
        let mut chunk: u64 = if self.local { 100_000 } else { 50_000 };
        let mut a = from;
        while a <= to {
            let b = (a + chunk - 1).min(to);
            let f = json!({"address": address.to_string(), "topics": topics});
            match self.rpc.get_logs(&f, a, b) {
                Ok(v) => {
                    out.extend(v);
                    a = b + 1;
                }
                Err(e) if chunk > 100 && ["range", "limit", "block", "too many", "exceed"].iter().any(|k| e.to_lowercase().contains(k)) => chunk /= 2,
                Err(e) => return Err(format!("{}: {e}", self.name())),
            }
        }
        Ok(out)
    }

    pub fn receipt(&self, hash: &str) -> Result<Option<Value>, String> {
        let r = self.rpc.call("eth_getTransactionReceipt", json!([hash]))?;
        Ok(if r.is_object() { Some(r) } else { None })
    }

    /// The receipt of `hash`, waited for up to `secs`.
    pub fn wait_receipt(&self, hash: &str, secs: u64) -> Result<Value, String> {
        let t = std::time::Instant::now();
        loop {
            if let Some(r) = self.receipt(hash)? {
                return Ok(r);
            }
            if t.elapsed().as_secs() > secs {
                return Err(format!("{hash} on {} has no receipt after {secs} s; run the command again later (it is recorded)", self.name()));
            }
            std::thread::sleep(Duration::from_millis(if self.local { 200 } else { 3000 }));
        }
    }

    /// Gas for a call from `from`: the node's estimate x 1.3 + 10,000 (the live driver's rule);
    /// a remote node that refuses with a revert is asked again (it may lag one block behind).
    pub fn estimate(&self, from: Address, to: Address, data: &[u8], value: U256) -> Result<u64, String> {
        let tx = json!({"from": from.to_string(), "to": to.to_string(), "data": hex0(data), "value": format!("0x{value:x}")});
        let mut k = 0;
        loop {
            match self.rpc.call("eth_estimateGas", json!([tx])) {
                Ok(g) => return Ok(num(&g)? * 13 / 10 + 10_000),
                Err(e) if !self.local && e.contains("revert") && k < 5 => {
                    k += 1;
                    std::thread::sleep(Duration::from_secs(6));
                }
                Err(e) => return Err(format!("{}: the call would fail: {}", self.name(), clean(&e))),
            }
        }
    }

    /// Sign and send; the hash at once (the caller records it before it waits).
    pub fn send(&self, key: &Signer, to: Address, data: &[u8], value: U256, gas: Option<u64>) -> Result<String, String> {
        let me = key.address();
        let gas = match gas {
            Some(g) => g,
            None => self.estimate(me, to, data, value)?,
        };
        let nonce = num(&self.rpc.call("eth_getTransactionCount", json!([me.to_string(), "pending"]))?)?;
        let base = self.base_fee()?;
        let tip = self.rpc.call("eth_maxPriorityFeePerGas", json!([])).ok().and_then(|v| quantity(&v).ok()).unwrap_or(1_000_000);
        let tx = Tx { chain_id: self.id, nonce, max_priority_fee_per_gas: tip, max_fee_per_gas: 2 * base + tip, gas, to, value, data: data.to_vec() };
        let (raw, h) = tx.sign(key)?;
        let got = self.rpc.call("eth_sendRawTransaction", json!([hex0(&raw)])).map_err(|e| format!("{}: {}", self.name(), clean(&e)))?;
        let hs = h.to_string();
        if got.as_str().is_some_and(|g| !g.eq_ignore_ascii_case(&hs)) {
            return Err(format!("{}: the node answered another hash ({got}) than {hs}", self.name()));
        }
        Ok(hs)
    }
}

/// The three chains of one command.
pub struct Ctx<'a> {
    pub net: &'a Net,
    pub hub: Chain<'a>,
    pub base: Chain<'a>,
    pub arb: Chain<'a>,
    pub key: Option<&'a Signer>,
    pub say: Out<'a>,
}

impl<'a> Ctx<'a> {
    pub fn new(net: &'a Net, links: &'a Links, key: Option<&'a Signer>, say: Out<'a>) -> Result<Ctx<'a>, String> {
        let p = &net.pilot;
        let ch = |i: usize, id: u64| Chain { id, rpc: Rpc::at(&*links.0[i], "/"), local: net.local };
        let c = Ctx { net, hub: ch(0, p.hub_chain), base: ch(1, p.base.chain_id), arb: ch(2, p.arb.chain_id), key, say };
        for x in [&c.hub, &c.base, &c.arb] {
            let got = x.rpc.chain_id()?;
            if got != x.id {
                return Err(format!("the RPC for {} answers chain {got}, not {}", x.name(), x.id));
            }
        }
        Ok(c)
    }

    pub fn chain(&self, id: u64) -> &Chain<'a> {
        if id == self.base.id {
            &self.base
        } else if id == self.arb.id {
            &self.arb
        } else {
            &self.hub
        }
    }

    pub fn spoke(&self, id: u64) -> Result<&Spoke, String> {
        let p = &self.net.pilot;
        [&p.base, &p.arb].into_iter().find(|s| s.chain_id == id).ok_or_else(|| format!("chain {id} is not a spoke of the pilot"))
    }

    fn key(&self) -> Result<&'a Signer, String> {
        self.key.ok_or_else(|| "this step signs: give the words (--words-file or stdin) or --key-env".to_string())
    }

    fn me(&self) -> Option<Address> {
        self.key.map(|k| k.address())
    }

    /// Which proofs the p00l takes: `true` for the real P2 verifier (anyone's spends, the wallet
    /// module proves); `false` for the pilot's stand-in, which takes part 1 only from its
    /// operator: then this key is checked before any gas is spent.
    fn real_proofs(&self, s: &Spoke) -> Result<bool, String> {
        let ch = self.chain(s.chain_id);
        let v = ch.view(s.pool, IP00lX::verifierCall {})?;
        if p2::is_p2(ch, v)? {
            return Ok(true);
        }
        let op = ch.view(v, IStandIn::operatorCall {})?;
        let me = self.key()?.address();
        if op != me {
            return Err(format!("the pilot's stand-in verifier on {} takes spends from its operator only ({op}); this key is {me}. The pilot measures the messaging; a user's own spends need the real P2 verifier", ch.name()));
        }
        Ok(false)
    }
}

// ------------------------------------------------------------------ the record

/// Where the journeys are kept: `$XDG_DATA_HOME/p00r/mc`.
pub fn dir() -> Result<PathBuf, String> {
    default_dir().map(|d| d.join("mc")).ok_or_else(|| "no $XDG_DATA_HOME or $HOME for the journey record".into())
}

/// One journey's record (a JSON object), saved after every change.
pub struct Journey {
    pub path: PathBuf,
    pub j: Value,
}

impl Journey {
    pub fn save(&self) -> Result<(), String> {
        let dir = self.path.parent().ok_or("no directory")?;
        write_private(dir, &self.path, serde_json::to_string_pretty(&self.j).map_err(|e| e.to_string())?.as_bytes())
    }

    pub fn load(dir: &Path, id: Option<&str>) -> Result<Journey, String> {
        let path = match id {
            Some(i) => {
                if !i.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                    return Err("--journey: letters, digits and '-' only".into());
                }
                dir.join(format!("{i}.json"))
            }
            None => {
                let mut best: Option<(SystemTime, PathBuf)> = None;
                for e in std::fs::read_dir(dir).map_err(|_| "no journey yet (p00r mc send)".to_string())?.flatten() {
                    let p = e.path();
                    if p.extension().is_some_and(|x| x == "json") {
                        let t = e.metadata().and_then(|m| m.modified()).unwrap_or(UNIX_EPOCH);
                        if best.as_ref().is_none_or(|(b, _)| t > *b) {
                            best = Some((t, p));
                        }
                    }
                }
                best.ok_or("no journey yet (p00r mc send)")?.1
            }
        };
        let j = read_json(&path)?;
        if j["version"] != 1 {
            return Err(format!("{}: not a journey record this p00r reads", path.display()));
        }
        Ok(Journey { path, j })
    }

    pub fn id(&self) -> String {
        self.j["id"].as_str().unwrap_or("?").to_string()
    }

    fn u(&self, k: &str) -> Result<u64, String> {
        self.j[k].as_u64().ok_or_else(|| format!("the record has no {k}"))
    }

    fn big(&self, k: &str) -> U256 {
        self.j[k].as_str().and_then(|s| s.parse().ok()).unwrap_or_default()
    }

    fn seed(&self) -> Result<B256, String> {
        self.j["seed"].as_str().and_then(|s| s.parse().ok()).ok_or_else(|| "the record has no seed".into())
    }

    pub fn src(&self) -> u64 {
        self.j["src"].as_u64().unwrap_or(0)
    }

    pub fn dst(&self) -> u64 {
        self.j["dst"].as_u64().unwrap_or(0)
    }

    fn leaf(&self) -> Option<u64> {
        self.j["exit"]["leafIndex"].as_u64()
    }

    fn done(&self, step: &str) -> bool {
        self.j[step]["tx"].is_string()
    }
}

/// Send one transaction of `step`, resumable: the hash is recorded before the wait; a rerun
/// waits for the recorded one instead of sending again.
fn send_step(cx: &Ctx, jr: &mut Journey, label: &str, chain: u64, to: Address, data: &[u8], value: U256, gas: Option<u64>) -> Result<Value, String> {
    let ch = cx.chain(chain);
    let wait = if ch.local { 60 } else { 900 };
    if jr.j["pending"]["label"] == label && jr.j["pending"]["chain"] == chain {
        let h = jr.j["pending"]["hash"].as_str().unwrap_or("").to_string();
        (cx.say)(&format!("   waiting for the recorded {label} ({h})"));
        let rc = ch.wait_receipt(&h, wait)?;
        jr.j.as_object_mut().unwrap().remove("pending");
        jr.save()?;
        if rc["status"] != "0x1" {
            return Err(format!("{label}: {h} reverted on {}", ch.name()));
        }
        return Ok(rc);
    }
    let h = ch.send(cx.key()?, to, data, value, gas)?;
    jr.j["pending"] = json!({"label": label, "hash": h, "chain": chain});
    jr.save()?;
    let rc = ch.wait_receipt(&h, wait)?;
    jr.j.as_object_mut().unwrap().remove("pending");
    jr.save()?;
    let gas_used = num(&rc["gasUsed"]).unwrap_or(0);
    if rc["status"] != "0x1" {
        return Err(format!("{label}: {h} reverted on {} (gas {gas_used})", ch.name()));
    }
    (cx.say)(&format!("   {:17} {label:34} gas {gas_used:>9}  {h}", ch.name()));
    Ok(rc)
}

fn logs_of<'r>(rc: &'r Value, addr: Address) -> impl Iterator<Item = (Vec<B256>, Vec<u8>)> + 'r {
    rc["logs"].as_array().into_iter().flatten().filter(move |l| l["address"].as_str().and_then(|a| a.parse::<Address>().ok()) == Some(addr)).filter_map(|l| {
        let t: Vec<B256> = l["topics"].as_array()?.iter().filter_map(|x| x.as_str()?.parse().ok()).collect();
        Some((t, unhex(l["data"].as_str()?).ok()?))
    })
}

fn block_of(rc: &Value) -> u64 {
    num(&rc["blockNumber"]).unwrap_or(0)
}

/// A spend's two parts (exit or claim), resumable across a lapsed part 1 (a new attempt).
/// `fresh` reads the root to name: (root, rootIndex).
fn spend(cx: &Ctx, jr: &mut Journey, what: &str, chain: u64, fresh: &dyn Fn() -> Result<(U256, U256), String>, build: &dyn Fn(u32, U256, U256, u64) -> SpendParams) -> Result<Value, String> {
    let ch = cx.chain(chain);
    let pool = cx.spoke(chain)?.pool;
    loop {
        let rec = jr.j[what].clone();
        let attempt = rec["attempt"].as_u64().unwrap_or(0) as u32;
        let part1_done = rec["part1"].is_string();
        if part1_done && ch.head()?.1 > rec["until"].as_u64().unwrap_or(0) {
            (cx.say)(&format!("   part 1 of the {what} lapsed its lock before part 2: a new attempt"));
            jr.j[what] = json!({"attempt": attempt + 1});
            jr.save()?;
            continue;
        }
        let (root, ri, dl) = if part1_done {
            (rec["root"].as_str().and_then(|s| s.parse().ok()).unwrap_or_default(), rec["rootIndex"].as_str().and_then(|s| s.parse().ok()).unwrap_or_default(), rec["deadline"].as_u64().unwrap_or(0))
        } else {
            let (root, ri) = fresh()?;
            (root, ri, ch.head()?.1 + 3600)
        };
        let p = build(attempt, root, ri, dl);
        let plan = mc::plan_spend(&p).map_err(|e| format!("{what}: {e}"))?;
        if !part1_done {
            jr.j[what] = json!({"attempt": attempt, "root": root.to_string(), "rootIndex": ri.to_string(), "deadline": dl});
            jr.save()?;
            let rc = send_step(cx, jr, &format!("{what} part 1"), chain, pool, &plan.part1, U256::ZERO, None)?;
            let until = logs_of(&rc, pool).find_map(|(t, d)| mc::decode_transact_begun(&t, &d).ok().flatten()).map(|x| x.1).ok_or("part 1 left no TransactBegun")?;
            jr.j[what]["part1"] = json!(rc["transactionHash"]);
            jr.j[what]["until"] = json!(until);
            jr.save()?;
        }
        let gas = if p.exit.is_some() { PART2_GAS_EXIT } else { PART2_GAS_SPEND };
        let rc = send_step(cx, jr, &format!("{what} part 2"), chain, pool, &plan.part2, U256::ZERO, Some(gas))?;
        let t = ch.block_time(block_of(&rc))?;
        jr.j[what]["tx"] = json!(rc["transactionHash"]);
        jr.j[what]["block"] = json!(block_of(&rc));
        jr.j[what]["time"] = json!(t);
        jr.save()?;
        return Ok(rc);
    }
}

// ------------------------------------------------------------------ send

/// What `mc send` asks for.
pub struct SendArgs {
    pub from: String,
    pub to: String,
    pub asset: String,
    /// In whole units (a listed denomination of the route).
    pub amount: String,
    pub to_addr: Option<Address>,
    pub carry_fee: Option<String>,
    pub deposit: bool,
    pub push: bool,
}

/// The plan of a send, read from the chains before anything is signed.
pub struct SendPlan {
    pub src: u64,
    pub dst: u64,
    pub asset: usize,
    pub symbol: &'static str,
    pub decimals: u32,
    pub src_asset_id: u32,
    pub dst_asset_id: u32,
    pub value: u128,
    pub carry_fee: u128,
    pub deposit: u128,
    pub denominations: Vec<u128>,
}

impl SendPlan {
    pub fn line(&self, a: &SendArgs) -> String {
        let f = |x: u128| fmt_units(x, self.decimals);
        format!(
            "{}send {} {} from {} to {} (carry fee {}){}; then {}",
            if a.deposit { format!("deposit {} {} on {}, then ", f(self.deposit), self.symbol, mc::chain_name(self.src)) } else { String::new() },
            f(self.value),
            self.symbol,
            mc::chain_name(self.src),
            mc::chain_name(self.dst),
            f(self.carry_fee),
            if a.push { " and push the route root yourself" } else { "" },
            match a.to_addr {
                Some(r) => format!("claim it on {} paid out to {r}", mc::chain_name(self.dst)),
                None => format!("claim it on {} into the p00l (private)", mc::chain_name(self.dst)),
            }
        )
    }
}

pub fn plan_send(cx: &Ctx, a: &SendArgs) -> Result<SendPlan, String> {
    let p = &cx.net.pilot;
    let src = p.spoke(&a.from).ok_or_else(|| format!("--from {}: base or arb", a.from))?;
    let dst = p.spoke(&a.to).ok_or_else(|| format!("--to {}: base or arb", a.to))?;
    if src.chain_id == dst.chain_id {
        return Err("--from and --to are the same chain".into());
    }
    let asset = mc::asset_index(&a.asset).ok_or_else(|| format!("--asset {}: {}", a.asset, mc::ASSETS.join(", ")))?;
    let ch = cx.chain(src.chain_id);
    let decimals = ch.view(src.tokens[asset], IAsset::decimalsCall {})? as u32;
    let value = crate::pool::parse_amount(&a.amount, decimals)?;
    let dens: Vec<u128> = ch.view(src.outbox, IOutbox::denominationsCall { assetIndex: U256::from(asset) })?.iter().map(|d| d.to::<u128>()).filter(|d| *d != 0).collect();
    if !dens.contains(&value) {
        let list: Vec<String> = dens.iter().map(|d| fmt_units(*d, decimals)).collect();
        return Err(format!("{} {} is not a denomination of this route; exits are {} {}", a.amount, mc::ASSETS[asset], list.join(", "), mc::ASSETS[asset]));
    }
    let carry_fee = match &a.carry_fee {
        Some(t) => crate::pool::parse_amount(t, decimals)?,
        None => mc::carry_fee(value, CARRY_PERMILLE),
    };
    let ids = ch.view(src.pool, IP00lX::assetIdsCall {})?;
    let route = ch.view(src.outbox, IOutbox::routeOfCall { destChainId: U256::from(dst.chain_id) })?;
    if route.destPool != dst.pool {
        return Err(format!("the route's destination p00l is {}, not the pilot's {}", route.destPool, dst.pool));
    }
    if !ch.view(src.outbox, IOutbox::exitsOpenCall {})? {
        return Err(format!("exits are paused on {} (the hub's switch)", ch.name()));
    }
    let min = ch.view(src.pool, IP00lX::minDepositCall { assetId: U256::from(ids[asset]) })?.to::<u128>();
    Ok(SendPlan {
        src: src.chain_id,
        dst: dst.chain_id,
        asset,
        symbol: mc::ASSETS[asset],
        decimals,
        src_asset_id: ids[asset],
        dst_asset_id: route.dstAssetIds[asset],
        value,
        carry_fee,
        deposit: (value + carry_fee).max(min),
        denominations: dens,
    })
}

fn fresh_seed() -> Result<B256, String> {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).map_err(|e| format!("entropy: {e}"))?;
    Ok(B256::from(b))
}

/// Deposit (unless --no-deposit) and exit; push too with --push. The record is written first.
pub fn send(cx: &Ctx, a: &SendArgs, plan: &SendPlan) -> Result<Journey, String> {
    let key = cx.key()?;
    let me = key.address();
    let src = cx.spoke(plan.src)?.clone();
    let dst = cx.spoke(plan.dst)?.clone();
    let real = cx.real_proofs(&src)?;
    if real != cx.real_proofs(&dst)? {
        return Err("the two p00ls verify differently (one real P2, one the stand-in): not this deployment".into());
    }
    let ch = cx.chain(plan.src);
    let need = if a.deposit { plan.deposit } else { 0 };
    let bal = ch.view(src.tokens[plan.asset], IAsset::balanceOfCall { who: me })?.to::<u128>();
    if bal < need {
        return Err(format!("{me} holds {} {} on {}; the deposit needs {}", fmt_units(bal, plan.decimals), plan.symbol, ch.name(), fmt_units(need, plan.decimals)));
    }
    let seed = fresh_seed()?;
    let id = format!("{}-{}", if plan.src == cx.net.pilot.base.chain_id { "b2a" } else { "a2b" }, &seed.to_string()[2..10]);
    let starts = json!({"src": ch.head()?.0, "hub": cx.hub.head()?.0, "dst": cx.chain(plan.dst).head()?.0});
    let mut jr = Journey {
        path: dir()?.join(format!("{id}.json")),
        j: json!({
            "version": 1, "id": id, "net": cx.net.name(), "deployment": cx.net.ident(),
            "stage": if real { "private testnet: multichain p00ls with real P2 proofs (test assets)" } else { "private testnet: the multichain p00ls pilot (test assets, stand-in verifier)" },
            "proofs": if real { "p2" } else { "stand-in" },
            "createdAt": now_wall(), "src": plan.src, "dst": plan.dst, "hub": cx.net.pilot.hub_chain,
            "asset": plan.asset, "symbol": plan.symbol, "decimals": plan.decimals,
            "srcAssetId": plan.src_asset_id, "dstAssetId": plan.dst_asset_id,
            "value": plan.value.to_string(), "carryFee": plan.carry_fee.to_string(),
            "recipient": a.to_addr.map(|r| r.to_string()), "sender": me.to_string(),
            "seed": seed.to_string(), "starts": starts,
            "depositAmount": need.to_string(), "pushToo": a.push,
        }),
    };
    jr.save()?;
    (cx.say)(&format!("journey {id} (record {})", jr.path.display()));
    if !a.deposit {
        jr.j["deposit"] = json!({"skipped": true});
        jr.save()?;
    }
    finish_send(cx, &mut jr)?;
    Ok(jr)
}

/// `mc send --journey ID`: a send that stopped (a lost connection, a lapsed lock) goes on from
/// its record: the deposit's note is derived from the seed and a recorded transaction is waited
/// for, not sent again; the exit resumes as `claim` does.
pub fn resume_send(cx: &Ctx, jr: &mut Journey) -> Result<(), String> {
    if jr.done("exit") {
        (cx.say)(&format!("journey {}: the exit is done ({}); nothing to resume", jr.id(), jr.j["exit"]["tx"].as_str().unwrap_or("")));
        return Ok(());
    }
    if jr.j["sender"].as_str().map(|s| s.to_ascii_lowercase()) != Some(cx.key()?.address().to_string().to_ascii_lowercase()) {
        return Err(format!("journey {} was sent by {}, not this key", jr.id(), jr.j["sender"].as_str().unwrap_or("?")));
    }
    (cx.say)(&format!("journey {}: resuming the send (record {})", jr.id(), jr.path.display()));
    finish_send(cx, jr)
}

/// The deposit (unless done or skipped), then the exit; the push too when the send asked for it.
fn finish_send(cx: &Ctx, jr: &mut Journey) -> Result<(), String> {
    let me = cx.key()?.address();
    let src = cx.spoke(jr.src())?.clone();
    let dst = cx.spoke(jr.dst())?.clone();
    let real = jr.j["proofs"] == "p2";
    if real != cx.real_proofs(&src)? || real != cx.real_proofs(&dst)? {
        return Err("the p00ls do not verify as the record says (real P2 or the stand-in): not this deployment".into());
    }
    let seed = jr.seed()?;
    let asset = jr.u("asset")? as usize;
    let src_aid = jr.u("srcAssetId")? as u32;
    let amount = jr.big("depositAmount").to::<u128>();
    if !jr.done("deposit") && jr.j["deposit"]["skipped"] != json!(true) {
        if amount == 0 {
            return Err("the record has no depositAmount: this send cannot be resumed".into());
        }
        let ch = cx.chain(src.chain_id);
        let pool = src.pool;
        let tok = src.tokens.get(asset).copied().ok_or("the record's asset is not one of the pilot's")?;
        if ch.view(tok, IAsset::allowanceCall { owner: me, spender: pool })?.to::<u128>() < amount {
            send_step(cx, jr, "approve", src.chain_id, tok, &mc::calldata::approve(pool, U256::from(amount)), U256::ZERO, None)?;
        }
        // Real proofs: a note to the journey's p00l key (the wallet module's); the stand-in: a
        // derived `p` and a zero ciphertext.
        let (p, ct) = if real {
            p2::deposit_note(&seed, src.chain_id, pool, src_aid, amount)?
        } else {
            (mc::derive(&seed, "deposit/p", 0), mc::zero_ciphertext().0.to_vec())
        };
        let data = mc::calldata::deposit(src_aid, amount, p, &ct).map_err(|e| format!("deposit: {e}"))?;
        let rc = send_step(cx, jr, "deposit", src.chain_id, pool, &data, U256::ZERO, None)?;
        let (aid, _, cm, leaf) = logs_of(&rc, pool).find_map(|(t, d)| mc::decode_deposited(&t, &d).ok().flatten()).ok_or("the deposit left no Deposited")?;
        // The p00l's commitment against the wallet module's (p00r-pool-wasm): the hashed asset id,
        // the leaf and the recipient part agree with the note code the p00ls tab proves with.
        let ours = p00r_pool_wasm::keys::unpack(&p.to_be_bytes::<32>()).map(|d| p00r_pool_wasm::d_hex(&p00r_pool_wasm::deposit_commitment(aid, amount, &d, leaf)));
        let agrees = ours.as_deref().and_then(|o| o.parse::<U256>().ok()) == Some(cm);
        jr.j["deposit"] = json!({"tx": rc["transactionHash"], "leafIndex": leaf, "commitment": cm.to_string(), "walletModuleAgrees": agrees});
        jr.save()?;
        if !agrees {
            return Err("the p00l's deposit commitment is not the wallet module's: stopped before the exit".into());
        }
    } else if jr.done("deposit") && jr.j["deposit"]["walletModuleAgrees"] != json!(true) {
        return Err("the p00l's deposit commitment is not the wallet module's: stopped before the exit".into());
    }
    exit(cx, jr, &src, &dst)?;
    if jr.j["pushToo"] == json!(true) {
        push(cx, jr)?;
    }
    Ok(())
}

fn exit(cx: &Ctx, jr: &mut Journey, src: &Spoke, dst: &Spoke) -> Result<(), String> {
    if jr.done("exit") {
        return Ok(());
    }
    let rc = if jr.j["proofs"] == "p2" { p2::exit(cx, jr, src, dst)? } else { exit_standin(cx, jr, src, dst)? };
    let ex = logs_of(&rc, src.outbox).find_map(|(t, d)| mc::decode_exited(&t, &d).ok().flatten()).ok_or("the exit left no Exited")?;
    jr.j["exit"]["leafIndex"] = json!(ex.leaf_index);
    jr.j["exit"]["commitment"] = json!(ex.commitment.to_string());
    jr.save()?;
    (cx.say)(&format!("   route leaf {} for {} (value {}, carry fee {})", ex.leaf_index, mc::chain_name(ex.dest_chain_id), ex.value, ex.carry_fee));
    Ok(())
}

fn exit_standin(cx: &Ctx, jr: &mut Journey, src: &Spoke, dst: &Spoke) -> Result<Value, String> {
    let key = cx.key()?;
    let seed = jr.seed()?;
    let (value, carry) = (jr.big("value").to::<u128>(), jr.big("carryFee").to::<u128>());
    let src_aid = jr.u("srcAssetId")? as u32;
    let ch = cx.chain(src.chain_id);
    let (chain_id, pool, outbox, dest_chain, dest_pool) = (src.chain_id, src.pool, src.outbox, dst.chain_id, dst.pool);
    let fresh = || -> Result<(U256, U256), String> {
        let r = ch.view(pool, IP00lX::currentRootCall {})?;
        Ok((r.root, r.rootIndex))
    };
    let build = |attempt: u32, root: U256, ri: U256, dl: u64| SpendParams {
        chain_id,
        pool,
        executor: key.address(),
        root,
        root_index: ri,
        asset_id: src_aid,
        recipient: outbox,
        withdraw0: value + carry,
        fee: 0,
        deadline: dl,
        exit: Some(ExitTo { dest_chain_id: dest_chain, dest_pool, p_b: mc::derive(&seed, "exit/pB", 0), carry_fee: carry }),
        keys: mc::spend_keys(&seed, "exit", attempt),
    };
    spend(cx, jr, "exit", chain_id, &fresh, &build)
}

// ------------------------------------------------------------------ the push and the hub

/// Record a push's message from its receipt (the route's messenger's event).
fn record_push(cx: &Ctx, jr: &mut Journey, rc: &Value) -> Result<(), String> {
    let src = cx.spoke(jr.src())?;
    let ch = cx.chain(src.chain_id);
    let route = ch.view(src.outbox, IOutbox::routeOfCall { destChainId: U256::from(jr.dst()) })?;
    let msg = logs_of(rc, route.messenger).find_map(|(t, d)| mc::decode_l2l1(&t, &d).ok().flatten()).ok_or("the push receipt has no L2 -> L1 message of the route's messenger")?;
    let m = msg.root_msg().map_err(|e| format!("push: {e}"))?;
    let leaf = jr.leaf().ok_or("no exit")?;
    if !mc::covers(m.leafCount, leaf) {
        return Err(format!("that push carries {} leaves; it does not cover leaf {leaf}", m.leafCount));
    }
    let t = ch.block_time(block_of(rc))?;
    let mut rec = json!({"tx": rc["transactionHash"], "block": block_of(rc), "time": t, "leafCount": m.leafCount, "pusher": m.pusher.to_string(),
        "msgHash": mc::msg_hash(&m).to_string(), "data": msg.data().to_string()});
    match &msg {
        L2ToL1::Op(o) => {
            rec["op"] = json!({"nonce": o.tx.nonce.to_string(), "sender": o.tx.sender.to_string(), "target": o.tx.target.to_string(), "value": o.tx.value.to_string(), "gasLimit": o.tx.gasLimit.to_string(), "withdrawalHash": o.withdrawal_hash.to_string()});
        }
        L2ToL1::Arb(a) => {
            rec["arb"] = json!({"position": a.position, "caller": a.caller.to_string(), "destination": a.destination.to_string(), "arbBlock": a.arb_block.to_string(), "ethBlock": a.eth_block.to_string(), "timestamp": a.timestamp.to_string(), "callvalue": a.callvalue.to_string()});
        }
    }
    jr.j["push"] = rec;
    jr.save()
}

/// Find a push covering the leaf (anyone's), scanning the source outbox from the exit.
fn find_push(cx: &Ctx, jr: &mut Journey) -> Result<(), String> {
    if jr.j["push"]["tx"].is_string() {
        return Ok(());
    }
    let Some(leaf) = jr.leaf() else { return Ok(()) };
    let src = cx.spoke(jr.src())?.clone();
    let ch = cx.chain(src.chain_id);
    let from = jr.j["scan"]["src"].as_u64().unwrap_or(jr.j["exit"]["block"].as_u64().unwrap_or(0));
    let top = ch.head()?.0;
    if from > top {
        return Ok(());
    }
    let topics = json!([mc::topics::root_pushed().to_string(), B256::from(U256::from(jr.dst())).to_string()]);
    for l in ch.logs(src.outbox, topics, from, top)? {
        let d = unhex(l["data"].as_str().unwrap_or(""))?;
        let t: Vec<B256> = l["topics"].as_array().into_iter().flatten().filter_map(|x| x.as_str()?.parse().ok()).collect();
        if let Some((_, _, lc, _)) = mc::decode_root_pushed(&t, &d).map_err(|e| e.to_string())? {
            if mc::covers(lc, leaf) {
                let h = l["transactionHash"].as_str().unwrap_or("");
                let rc = ch.wait_receipt(h, 60)?;
                return record_push(cx, jr, &rc);
            }
        }
    }
    jr.j["scan"]["src"] = json!(top + 1);
    jr.save()
}

fn root_msg(jr: &Journey) -> Result<RootMsg, String> {
    let d = unhex(jr.j["push"]["data"].as_str().ok_or("no push recorded")?)?;
    mc::decode_root_msg(&d).map_err(|e| e.to_string())
}

/// `mc push`: the route root, pushed by you (permissionless).
pub fn push(cx: &Ctx, jr: &mut Journey) -> Result<(), String> {
    if !jr.done("exit") {
        return Err("the exit is not done (p00r mc send)".into());
    }
    find_push(cx, jr)?;
    if jr.j["push"]["tx"].is_string() {
        (cx.say)(&format!("   a push already covers the leaf: {}", jr.j["push"]["tx"].as_str().unwrap_or("")));
        return Ok(());
    }
    let src = cx.spoke(jr.src())?.clone();
    let ch = cx.chain(src.chain_id);
    let route = ch.view(src.outbox, IOutbox::routeOfCall { destChainId: U256::from(jr.dst()) })?;
    let me = cx.key()?.address();
    let data = mc::calldata::push(jr.dst(), me, PUSH_GAS_TO_L1.max(route.minGas));
    let rc = send_step(cx, jr, "push", src.chain_id, src.outbox, &data, U256::ZERO, None)?;
    record_push(cx, jr, &rc)?;
    (cx.say)("   you pushed: for the hub's first hour only you may forward it (p00r mc forward)");
    Ok(())
}

/// `mc forward`: the hub's forward of the arrived root, by you.
pub fn forward(cx: &Ctx, jr: &mut Journey) -> Result<(), String> {
    find_push(cx, jr)?;
    let m = root_msg(jr)?;
    let mh = mc::msg_hash(&m);
    let hub = cx.net.pilot.hub;
    let at = cx.hub.view(hub, IHub::arrivedAtCall { msgHash: mh })?;
    if at == 0 {
        return Err("the root has not reached the hub yet (p00r mc status)".into());
    }
    let me = cx.key()?.address();
    let now = cx.hub.head()?.1;
    if m.pusher != me && now < at + mc::FORWARD_EXCLUSIVE {
        return Err(format!("only the pusher ({}) forwards before {} (P00lHubL1.FORWARD_EXCLUSIVE)", m.pusher, utc(at + mc::FORWARD_EXCLUSIVE)));
    }
    let sp = cx.hub.view(hub, IHub::spokeOfCall { chainId: U256::from(jr.dst()) })?;
    let gas = FORWARD_GAS_TO_L2.max(sp.minGas);
    let (mut sub, mut fee, mut value) = (U256::ZERO, U256::ZERO, U256::ZERO);
    if sp.l1ToL2Kind == mc::L1L2_ARB_INBOX {
        let body_len = m.abi_encode().len() + 4;
        let base = cx.hub.base_fee()?;
        sub = cx.hub.view(sp.l1ToL2Messenger, IArbL1::calculateRetryableSubmissionFeeCall { dataLength: U256::from(body_len), baseFee: U256::from(3 * base) })?;
        let l2base = cx.chain(jr.dst()).base_fee()?;
        fee = U256::from(ARB_MAX_FEE_PER_GAS.max(2 * l2base));
        value = sub + U256::from(gas) * fee;
    }
    let data = mc::calldata::forward(&m, me, gas, sub, fee);
    let rc = send_step(cx, jr, "forward", cx.hub.id, hub, &data, value, None)?;
    jr.j["forward"] = json!({"tx": rc["transactionHash"], "block": block_of(&rc), "time": cx.hub.block_time(block_of(&rc))?, "valueWei": value.to_string()});
    jr.save()
}

fn op_portal(cx: &Ctx, jr: &Journey) -> Result<Address, String> {
    Ok(cx.hub.view(cx.net.pilot.hub, IHub::spokeOfCall { chainId: U256::from(jr.src()) })?.l1Receiver)
}

fn withdrawal(jr: &Journey) -> Result<IOpPortal::WithdrawalTransaction, String> {
    let o = &jr.j["push"]["op"];
    let g = |k: &str| o[k].as_str().ok_or_else(|| format!("no push {k} recorded"));
    Ok(IOpPortal::WithdrawalTransaction {
        nonce: g("nonce")?.parse().map_err(|_| "nonce")?,
        sender: g("sender")?.parse().map_err(|_| "sender")?,
        target: g("target")?.parse().map_err(|_| "target")?,
        value: g("value")?.parse().map_err(|_| "value")?,
        gasLimit: g("gasLimit")?.parse().map_err(|_| "gasLimit")?,
        data: unhex(jr.j["push"]["data"].as_str().unwrap_or(""))?.into(),
    })
}

/// Who proved the withdrawal (the house's operator, or you): (submitter, game, proven at).
fn proof_of(cx: &Ctx, jr: &Journey, portal: Address) -> Result<Option<(Address, Address, u64)>, String> {
    let wh: B256 = jr.j["push"]["op"]["withdrawalHash"].as_str().and_then(|s| s.parse().ok()).ok_or("no withdrawal hash recorded")?;
    let mut who = vec![cx.net.pilot.operator];
    if let Some(me) = cx.me() {
        if me != cx.net.pilot.operator {
            who.push(me);
        }
    }
    for w in who {
        let r = cx.hub.view(portal, IOpPortal::provenWithdrawalsCall { withdrawalHash: wh, submitter: w })?;
        if r.disputeGameProxy != Address::ZERO {
            return Ok(Some((w, r.disputeGameProxy, r.timestamp)));
        }
    }
    Ok(None)
}

/// `mc finalize` (Base Sepolia only): the house proved it; you finalize once it may be.
pub fn finalize(cx: &Ctx, jr: &mut Journey) -> Result<(), String> {
    if cx.net.local {
        return Err("on the local anvils the OP portal is a mock: the house relay (mc_live.py relay, dry) finalizes".into());
    }
    if L2Kind::of_chain(jr.src()) != Some(L2Kind::Op) {
        return Err("finalize is Base Sepolia's step; from Arbitrum: p00r mc execute".into());
    }
    find_push(cx, jr)?;
    let portal = op_portal(cx, jr)?;
    let w = withdrawal(jr)?;
    let wh = mc::op_withdrawal_hash(&w);
    if cx.hub.view(portal, IOpPortal::finalizedWithdrawalsCall { withdrawalHash: wh })? {
        (cx.say)("   already finalized");
        return Ok(());
    }
    let (who, _, _) = proof_of(cx, jr, portal)?.ok_or("not proven yet (the house proves it once a dispute game covers the push: p00r mc status)")?;
    cx.hub.call(portal, &IOpPortal::checkWithdrawalCall { withdrawalHash: wh, proofSubmitter: who }.abi_encode()).map_err(|e| format!("the portal refuses to finalize yet: {e} (p00r mc status for the time)"))?;
    let data = mc::calldata::op_finalize_external(&w, who);
    send_step(cx, jr, "finalize", cx.hub.id, portal, &data, U256::ZERO, None)?;
    Ok(())
}

/// `mc execute` (Arbitrum Sepolia only): the L2 -> L1 message, once its assertion is confirmed.
pub fn execute(cx: &Ctx, jr: &mut Journey) -> Result<(), String> {
    if cx.net.local {
        return Err("on the local anvils the Arbitrum outbox is a mock: the house relay (mc_live.py relay, dry) executes".into());
    }
    if L2Kind::of_chain(jr.src()) != Some(L2Kind::Arb) {
        return Err("execute is Arbitrum's step; from Base: p00r mc finalize".into());
    }
    find_push(cx, jr)?;
    let a = &jr.j["push"]["arb"];
    let g = |k: &str| a[k].as_str().and_then(|s| s.parse::<U256>().ok()).ok_or_else(|| format!("no push {k} recorded"));
    let m = mc::ArbMessage {
        position: a["position"].as_u64().ok_or("no position")?,
        caller: a["caller"].as_str().and_then(|s| s.parse().ok()).ok_or("caller")?,
        destination: a["destination"].as_str().and_then(|s| s.parse().ok()).ok_or("destination")?,
        arb_block: g("arbBlock")?,
        eth_block: g("ethBlock")?,
        timestamp: g("timestamp")?,
        callvalue: g("callvalue")?,
        data: unhex(jr.j["push"]["data"].as_str().unwrap_or(""))?.into(),
    };
    let bridge = op_portal(cx, jr)?;
    let rollup = cx.hub.view(bridge, IArbL1::rollupCall {})?;
    let outbox = cx.hub.view(rollup, IArbL1::outboxCall {})?;
    if cx.hub.view(outbox, IArbOutbox::isSpentCall { index: U256::from(m.position) })? {
        (cx.say)("   already executed");
        return Ok(());
    }
    let from = m.eth_block.to::<u64>().saturating_sub(10);
    let top = cx.hub.head()?.0;
    let t0 = json!([<IArbL1::AssertionConfirmed as mc::SolEvent>::SIGNATURE_HASH.to_string()]);
    let mut size = None;
    for l in cx.hub.logs(rollup, t0, from, top)? {
        let d = unhex(l["data"].as_str().unwrap_or(""))?;
        if d.len() < 64 {
            continue;
        }
        let bh = hex0(&d[..32]);
        let b = cx.arb.rpc.call("eth_getBlockByHash", json!([bh, false]))?;
        let sc = num(&b["sendCount"]).unwrap_or(0);
        if sc > m.position {
            size = Some(sc);
            break;
        }
    }
    let size = size.ok_or("no confirmed assertion covers the send yet (p00r mc status for the time)")?;
    let node: Address = NODE_INTERFACE.parse().unwrap();
    let pr = cx.arb.view(node, IArbOutbox::constructOutboxProofCall { size, leaf: m.position })?;
    let data = mc::calldata::arb_execute(&pr.proof, &m);
    send_step(cx, jr, "execute", cx.hub.id, outbox, &data, U256::ZERO, None)?;
    Ok(())
}

// ------------------------------------------------------------------ status

/// Everything the status reads, and the SDK's verdict.
pub struct Seen {
    pub reads: Reads,
    pub status: mc::Status,
    pub route: u8,
}

pub fn read(cx: &Ctx, jr: &mut Journey) -> Result<Seen, String> {
    let (src, dst) = (cx.spoke(jr.src())?.clone(), cx.spoke(jr.dst())?.clone());
    let dch = cx.chain(dst.chain_id);
    let route = dch.view(dst.inbox, IInbox::routeOfCall { srcChainId: U256::from(src.chain_id) })?.route;
    let mut r = Reads { src_kind: src.kind.code(), dst_chain_id: dst.chain_id, now: dch.head()?.1, ..Default::default() };
    if jr.j["claim"]["tx"].is_string() {
        r.claimed = true;
        let s = mc::assess(&r);
        return Ok(Seen { reads: r, status: s, route });
    }
    r.exited_at = jr.j["exit"]["time"].as_u64().filter(|_| jr.done("exit"));
    let leaf = jr.leaf();
    if let Some(leaf) = leaf {
        let st = dch.view(dst.inbox, IInbox::stateOfCall { route })?;
        r.delivered = mc::covers(st.leafCount, leaf);
    }
    if r.delivered {
        let f = dch.view(dst.pool, IP00lX::currentForeignRootCall { route })?;
        r.foreign_at = Some(f.at);
        r.claim_delay = dch.view(dst.pool, IP00lX::claimDelayCall {})?.to::<u64>();
        r.ring_step = dch.view(dst.pool, IP00lX::ringStepCall {})?.to::<u64>();
        // For the record's list of transactions (once; the scan points are kept).
        if !jr.j["forward"]["tx"].is_string() {
            find_push(cx, jr)?;
            if let Some(mh) = jr.j["push"]["msgHash"].as_str().and_then(|s| s.parse::<B256>().ok()) {
                forwarded_at(cx, jr, mh)?;
            }
        }
    } else if leaf.is_some() {
        find_push(cx, jr)?;
        if jr.j["push"]["tx"].is_string() {
            r.pushed_at = jr.j["push"]["time"].as_u64();
            let mh: B256 = jr.j["push"]["msgHash"].as_str().and_then(|s| s.parse().ok()).ok_or("msgHash")?;
            let at = cx.hub.view(cx.net.pilot.hub, IHub::arrivedAtCall { msgHash: mh })?;
            if at > 0 {
                r.hub_arrived_at = Some(at);
                r.forwarded_at = forwarded_at(cx, jr, mh)?;
            } else if src.kind == L2Kind::Op && !cx.net.local {
                let portal = op_portal(cx, jr)?;
                if let Some((_, game, at)) = proof_of(cx, jr, portal)? {
                    r.proven_at = Some(at);
                    r.game_status = cx.hub.view(game, IGame::statusCall {}).ok();
                    r.game_created_at = cx.hub.view(game, IGame::createdAtCall {}).ok();
                    r.game_resolved_at = cx.hub.view(game, IGame::resolvedAtCall {}).ok();
                    r.maturity_delay = cx.hub.view(portal, IOpPortal::proofMaturityDelaySecondsCall {}).map(|x| x.to::<u64>()).unwrap_or(0);
                    r.finality_delay = match cx.hub.view(portal, IOpDelays::disputeGameFinalityDelaySecondsCall {}) {
                        Ok(x) => x.to::<u64>(),
                        Err(_) => cx.hub.view(portal, IOpDelays::anchorStateRegistryCall {}).and_then(|asr| cx.hub.view(asr, IOpDelays::disputeGameFinalityDelaySecondsCall {})).map(|x| x.to::<u64>()).unwrap_or(0),
                    };
                }
            }
        }
    }
    let s = mc::assess(&r);
    Ok(Seen { reads: r, status: s, route })
}

fn forwarded_at(cx: &Ctx, jr: &mut Journey, mh: B256) -> Result<Option<u64>, String> {
    if let Some(t) = jr.j["forward"]["time"].as_u64() {
        return Ok(Some(t));
    }
    let from = jr.j["scan"]["hub"].as_u64().unwrap_or(jr.j["starts"]["hub"].as_u64().unwrap_or(0));
    let top = cx.hub.head()?.0;
    if from <= top {
        let topics = json!([mc::topics::forwarded().to_string(), mh.to_string()]);
        if let Some(l) = cx.hub.logs(cx.net.pilot.hub, topics, from, top)?.first() {
            let b = num(&l["blockNumber"])?;
            let t = cx.hub.block_time(b)?;
            jr.j["forward"] = json!({"tx": l["transactionHash"], "block": b, "time": t, "by": "seen on the hub"});
            jr.save()?;
            return Ok(Some(t));
        }
        jr.j["scan"]["hub"] = json!(top + 1);
        jr.save()?;
    }
    Ok(None)
}

/// A unix time as `YYYY-MM-DD HH:MM:SSZ`.
pub fn utc(t: u64) -> String {
    let (d, s) = ((t / 86400) as i64, t % 86400);
    // Civil from days (Howard Hinnant's algorithm).
    let z = d + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}Z", s / 3600, s % 3600 / 60, s % 60)
}

/// A duration in words (`4 d 3 h`, `1 h 12 min`, `40 s`).
pub fn dur(s: i64) -> String {
    let (neg, s) = (s < 0, s.unsigned_abs());
    let out = if s >= 86400 {
        format!("{} d {} h", s / 86400, s % 86400 / 3600)
    } else if s >= 3600 {
        format!("{} h {} min", s / 3600, s % 3600 / 60)
    } else if s >= 60 {
        format!("{} min {} s", s / 60, s % 60)
    } else {
        format!("{s} s")
    };
    if neg { format!("-{out}") } else { out }
}

pub fn status_json(jr: &Journey, seen: &Seen) -> Value {
    let s = &seen.status;
    json!({
        "journey": jr.id(), "record": jr.path.display().to_string(), "net": jr.j["net"],
        "from": mc::chain_name(jr.src()), "to": mc::chain_name(jr.dst()), "symbol": jr.j["symbol"], "value": jr.j["value"], "carryFee": jr.j["carryFee"],
        "recipient": jr.j["recipient"], "leafIndex": jr.leaf(),
        "phase": s.phase.name(), "actor": s.actor.name(), "next": s.next, "eta": s.eta, "etaUtc": s.eta.map(utc), "source": s.source,
        "doItMyself": s.do_it_myself, "now": seen.reads.now,
        "txs": {"deposit": jr.j["deposit"]["tx"], "exit": jr.j["exit"]["tx"], "push": jr.j["push"]["tx"], "forward": jr.j["forward"]["tx"], "claim": jr.j["claim"]["tx"]},
        "msgHash": jr.j["push"]["msgHash"], "withdrawalHash": jr.j["push"]["op"]["withdrawalHash"],
    })
}

pub fn print_status(jr: &Journey, seen: &Seen) {
    let dec = jr.j["decimals"].as_u64().unwrap_or(0) as u32;
    let v = jr.big("value").to::<u128>();
    println!(
        "journey {}: {} {} from {} to {}, {}",
        jr.id(),
        fmt_units(v, dec),
        jr.j["symbol"].as_str().unwrap_or(""),
        mc::chain_name(jr.src()),
        mc::chain_name(jr.dst()),
        match jr.j["recipient"].as_str() {
            Some(r) => format!("paid out to {r}"),
            None => "kept in the destination p00l".into(),
        }
    );
    for (k, label) in [("deposit", "deposit"), ("exit", "exit"), ("push", "push"), ("forward", "forward"), ("claim", "claim")] {
        if let Some(h) = jr.j[k]["tx"].as_str() {
            println!("  {label:8} {h}");
        }
    }
    let s = &seen.status;
    println!("phase    {}", s.phase.name());
    println!("next     {} ({})", s.next, s.actor.name());
    if let Some(e) = s.eta {
        let left = e as i64 - seen.reads.now as i64;
        println!("earliest {} ({}){}", utc(e), if left > 0 { format!("in {}", dur(left)) } else { "now".into() }, if s.source.is_empty() { String::new() } else { format!("; source: {}", s.source) });
    } else if !s.source.is_empty() {
        println!("time     {}", s.source);
    }
    if !s.do_it_myself.is_empty() {
        println!("yourself {} (optional: p00r mc {})", s.do_it_myself.join(", "), s.do_it_myself[0]);
    }
}

/// `--wait`: poll until the claim can be sent (or is), or the next step is further than `max`.
pub fn wait_until_claimable(cx: &Ctx, jr: &mut Journey, max: u64) -> Result<Seen, String> {
    let t0 = now_wall();
    loop {
        let seen = read(cx, jr)?;
        if seen.status.phase >= Phase::Claimable {
            return Ok(seen);
        }
        let left = seen.status.eta.map(|e| e as i64 - seen.reads.now as i64);
        let spent = now_wall() - t0;
        if left.is_some_and(|l| l > (max.saturating_sub(spent)) as i64) || spent >= max {
            return Ok(seen);
        }
        let nap = if cx.net.local { 1 } else { left.map(|l| l.clamp(10, 60) as u64).unwrap_or(60) };
        (cx.say)(&format!("   {}: waiting ({})", seen.status.phase.name(), seen.status.next));
        std::thread::sleep(Duration::from_secs(nap));
    }
}

// ------------------------------------------------------------------ claim

/// `mc claim`: the claim on the destination p00l under the carried root; paid out to the
/// recipient in the same spend (or kept private in the p00l).
pub fn claim(cx: &Ctx, jr: &mut Journey, seen: &Seen) -> Result<(), String> {
    if jr.done("claim") {
        (cx.say)("   already claimed");
        return Ok(());
    }
    if seen.status.phase != Phase::Claimable && !jr.j["claim"]["part1"].is_string() {
        return Err(format!("not claimable yet: {} ({}); p00r mc claim --wait", seen.status.phase.name(), seen.status.next));
    }
    let key = cx.key()?;
    let dst = cx.spoke(jr.dst())?.clone();
    let real = cx.real_proofs(&dst)?;
    let dch = cx.chain(dst.chain_id);
    let seed = jr.seed()?;
    let value = jr.big("value").to::<u128>();
    let recipient: Option<Address> = jr.j["recipient"].as_str().and_then(|s| s.parse().ok());
    let dst_aid = jr.u("dstAssetId")? as u32;
    let tok = dst.tokens[jr.u("asset")? as usize];
    let before = match recipient {
        Some(r) => Some(dch.view(tok, IAsset::balanceOfCall { who: r })?),
        None => None,
    };
    let route = seen.route;
    if real {
        p2::claim(cx, jr, route, recipient)?;
    } else {
        let (chain_id, pool) = (dst.chain_id, dst.pool);
        let fresh = || -> Result<(U256, U256), String> {
            let f = dch.view(pool, IP00lX::currentForeignRootCall { route })?;
            Ok((f.root, f.rootIndex))
        };
        let build = |attempt: u32, root: U256, ri: U256, dl: u64| SpendParams {
            chain_id,
            pool,
            executor: key.address(),
            root,
            root_index: ri,
            asset_id: if recipient.is_some() { dst_aid } else { 0 },
            recipient: recipient.unwrap_or(Address::ZERO),
            withdraw0: if recipient.is_some() { value } else { 0 },
            fee: 0,
            deadline: dl,
            exit: None,
            keys: mc::spend_keys(&seed, "claim", attempt),
        };
        spend(cx, jr, "claim", chain_id, &fresh, &build)?;
    }
    if let (Some(r), Some(b)) = (recipient, before) {
        let after = dch.view(tok, IAsset::balanceOfCall { who: r })?;
        let got = after - b;
        jr.j["claim"]["received"] = json!(got.to_string());
        jr.save()?;
        if got != U256::from(value) {
            return Err(format!("{r} received {got}, expected {value}"));
        }
        (cx.say)(&format!("   {r} received {} {} on {}", fmt_units(value, jr.j["decimals"].as_u64().unwrap_or(0) as u32), jr.j["symbol"].as_str().unwrap_or(""), dch.name()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        assert_eq!(utc(0), "1970-01-01 00:00:00Z");
        assert_eq!(utc(1_765_000_000), "2025-12-06 05:46:40Z");
        assert_eq!(utc(1_766_000_000 + 86400 * 365), "2026-12-17 19:33:20Z");
        assert_eq!(dur(4 * 86400 + 3 * 3600 + 5), "4 d 3 h");
        assert_eq!(dur(3600 + 12 * 60), "1 h 12 min");
        assert_eq!(dur(-40), "-40 s");
    }

    #[test]
    fn nets() {
        let n = Net::new(None, None, [None, None, None]).unwrap();
        assert!(!n.local);
        assert_eq!(n.pilot.base.chain_id, mc::BASE_CHAIN);
        assert!(n.urls[0].starts_with("https://"));
        // A local run needs its loopback RPCs, and a remote one is refused there.
        let d = std::env::temp_dir().join(format!("p00r-mc-net-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        assert!(Net::new(Some(&d), None, [None, None, None]).is_err());
        assert!(Net::new(Some(&d), Some(&d), [None, None, None]).is_err(), "--mc-local or --mc-set");
        let _ = std::fs::remove_dir_all(&d);
        assert!(LoopbackHttp::new(RPC_BASE).is_err());
    }

    /// `--mc-set DIR`: the visitor set as its deploy wrote it (RECORD-multichain-pilot-contracts-2026-12-09),
    /// refused until 421614's file has its own `fromBlockL2`, or a file is unconfirmed; a journey's
    /// record is refused on another deployment.
    #[test]
    fn a_deployed_set() {
        let d = std::env::temp_dir().join(format!("p00r-mc-set-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (hub, pool) = ("0x5459F76A703bAE7546eA708ee3FfbAd24f156878", "0xa004Be05651684139c2cD27Ff334d53DD1fC6dE5");
        let spoke = |id: u64, v: &str, from: u64| {
            json!({"chainId": id, "confirmed": true, "P00lHubL1": hub, "operator": "0x55B86fc4B35242d4261338fD98Bc80A9233a8153",
                "PrivatePoolV2X": pool, "P00lOutbox": "0x897BE49e1Dbe54e66fd35f67e59F30c4A1583Bc6", "P00lInbox": "0xfDD13b2d910568ABA9F798CfEcc66221b2e3aa72",
                "PoolStarkVerifierP2": v, "mUSD": "0x485e542f00AA1c92248bDD1f6874D7822f9281E8", "mBTC": "0x342e5761b248ddF43B46eb212eBbe4adF8D1F652",
                "mETH": "0x561ED771f176ffAe9a4575F71c730057edb7588E", "proofs": "p2", "fromBlock": from})
        };
        let put = |id: u64, v: &Value| std::fs::write(d.join(format!("addresses-{id}.json")), v.to_string()).unwrap();
        put(11155111, &json!({"chainId": 11155111, "confirmed": true, "P00lHubL1": hub, "operator": "0x55B86fc4B35242d4261338fD98Bc80A9233a8153"}));
        put(84532, &spoke(84532, "0x6a591040DfaA2B8367e0aac3d4265bE79129C87C", 69_187_909));
        let mut arb = spoke(421614, "0x7F200D2dAf537B1A94568f5939e99638476fc55f", 12_297_491);
        put(421614, &arb);
        let e = Net::new(None, Some(&d), [None, None, None]).err().unwrap();
        assert!(e.contains("fromBlockL2"), "{e}");
        arb["fromBlockL2"] = json!(336_108_282u64);
        arb["confirmed"] = json!(false);
        put(421614, &arb);
        assert!(Net::new(None, Some(&d), [None, None, None]).err().unwrap().contains("not confirmed"));
        arb["confirmed"] = json!(true);
        put(421614, &arb);
        let n = Net::new(None, Some(&d), [None, None, None]).unwrap();
        assert!(n.set && !n.local);
        assert_eq!(n.name(), "set");
        assert!(n.pilot.base.p2 && n.pilot.arb.p2);
        assert_eq!((n.pilot.base.from_block, n.pilot.arb.from_block), (69_187_909, 336_108_282));
        assert_eq!(n.pilot.hub, hub.parse::<Address>().unwrap());
        assert!(n.urls[1].starts_with("https://"));
        // Records: one of this set passes; the pilot's (by deployment, or an older one by net) not.
        let rec = |j: Value| Journey { path: d.join("x.json"), j };
        assert!(n.check(&rec(json!({"id": "b2a-1", "net": "set", "deployment": n.ident()}))).is_ok());
        let pilot = Net::new(None, None, [None, None, None]).unwrap();
        assert!(n.check(&rec(json!({"id": "b2a-2", "net": "pilot", "deployment": pilot.ident()}))).is_err());
        assert!(n.check(&rec(json!({"id": "b2a-3", "net": "pilot"}))).is_err());
        assert!(pilot.check(&rec(json!({"id": "b2a-3", "net": "pilot"}))).is_ok());
        assert!(pilot.check(&rec(json!({"id": "b2a-1", "net": "set", "deployment": n.ident()}))).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The CLI's spends are the SDK's, byte for byte, on the shared vectors (the same file the
    /// SDK's and the WASM binding's tests read).
    #[test]
    fn the_vectors_spends() {
        let v: Value = serde_json::from_str(include_str!("../../p00r-sdk/tests/vectors/mc-v1.json")).unwrap();
        for sp in v["spends"].as_array().unwrap() {
            let p = &sp["params"];
            let s = |k: &str| p[k].as_str().map(String::from).unwrap_or_else(|| p[k].to_string());
            let seed: B256 = s("seed").parse().unwrap();
            let x = p.get("exit").map(|x| ExitTo { dest_chain_id: x["destChainId"].as_u64().unwrap(), dest_pool: x["destPool"].as_str().unwrap().parse().unwrap(), p_b: x["pB"].as_str().unwrap().parse().unwrap(), carry_fee: x["carryFee"].as_u64().unwrap() as u128 });
            let plan = mc::plan_spend(&SpendParams {
                chain_id: p["chainId"].as_u64().unwrap(),
                pool: s("pool").parse().unwrap(),
                executor: s("executor").parse().unwrap(),
                root: s("root").parse().unwrap(),
                root_index: s("rootIndex").parse().unwrap(),
                asset_id: p["assetId"].as_u64().unwrap() as u32,
                recipient: s("recipient").parse().unwrap(),
                withdraw0: p["withdraw0"].as_u64().unwrap() as u128,
                fee: p["fee"].as_u64().unwrap() as u128,
                deadline: p["deadline"].as_u64().unwrap(),
                exit: x,
                keys: mc::spend_keys(&seed, &s("what"), p["attempt"].as_u64().unwrap() as u32),
            })
            .unwrap();
            assert_eq!(plan.part1.to_string(), sp["part1"].as_str().unwrap());
            assert_eq!(plan.part2.to_string(), sp["part2"].as_str().unwrap());
        }
        assert_eq!(v["sender"].as_str().unwrap().parse::<Address>().unwrap(), Signer::from_slice(&unhex(v["tx"]["secret"].as_str().unwrap()).unwrap()).unwrap().address());
    }
}
