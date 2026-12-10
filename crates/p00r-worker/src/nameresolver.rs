//! The p00rnames **resolver** (`names-resolver` role; an internal record §6.4; local
//! testing, unaudited). It answers "pay NAME" with the name's private receivers and hands out
//! **one-time 0x addresses** (design §6): fresh `OneTimeReceiverFactory` addresses that any wallet
//! or exchange pays like any 0x, swept by anyone into a p00l note for the owner.
//!
//! **What the owner delegates** (`op: delegate`, signed by the name's owner key): its version-4
//! p00l address (the public one, with the ML-KEM key; its version-5 hash must be the record's
//! `p00lAddrHash`), a per-name **receive seed** (32 bytes; `p00r name delegate` derives it from the
//! words and the label), and a **recovery xpub** (the compressed key and chain code of
//! `m/44'/60'/0'/1` of the words). With them the resolver makes, for request `i`:
//!
//! ```text
//! rseed_i    = HMAC-SHA256(seed, "p00rnames/v1 rseed" ‖ i)          (u64 BE)
//! (P_i, ct_i) = template note to the owner's address with rseed_i   (pool-house `templateNote`)
//! recovery_i = address of the BIP-32 public child i of the xpub     (m/44'/60'/0'/1/i)
//! receiver_i = {chainId, pool, P_i, keccak256(ct_i), recovery_i, feeBps}
//! address_i  = CREATE2(factory, hashStruct(receiver_i), RECEIVER_CODE_HASH)
//! ```
//!
//! **It can never spend**: spending a note needs the owner's spending key, which it never sees,
//! and the recovery keys' private halves stay in the words. It can link the addresses it handed
//! out to the name, and it learns the amounts of those payments (public anyway once swept).
//!
//! Each handed-out receiver (its fields and ciphertext, no name, no label) is written to
//! `NAMES_RECEIVERS/<address>.json` for the sweeper (src/namesweep.rs), which publishes nothing
//! and sweeps when the address is funded.
//!
//! **Endpoint** (`RESOLVER_LISTEN`, loopback or a unix socket only; the web box proxies
//! `/names/v1/resolve` with `/names` stripped, as the swap desk): `POST /v1/resolve` with
//! `{"v":1,"op":"pay"|"receive"|"delegate",…}`; `GET /v1/health`. Rate limits key on the name,
//! never on an address (an internal record): `RESOLVER_NAME_DAY` (100) one-time
//! addresses a name a UTC day, `RESOLVER_PER_MIN` (120) requests a minute in all. Logs carry a
//! request tag, the operation and the outcome code, never a name, an address or an amount.
//!
//! **At rest**: the delegations (each seed, xpub, address and next index) are one sealed blob,
//! `names-resolver.p00rs` in the data directory (LP_DATA), under the role's hot key (the anvil dev
//! accounts: the sim's public fixture key), bound to the chain id and the registry.

use crate::names::{IOneTimeReceiverFactory, IP00rNameRegistry};
use crate::rpc::Evm;
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_sol_types::{SolCall, SolEvent};
use anyhow::{Context, Result};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::{Sha256, Sha512};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::PathBuf;

pub const PATH: &str = "/v1/resolve";
/// The sweep fee the resolver writes into its receivers by default (design Q5): 25 bps.
pub const DEFAULT_FEE_BPS: u16 = 25;

type Refusal = &'static str;

// ------------------------------------------------------------------ BIP-32 public derivation

/// BIP-32 `CKDpub`: the non-hardened child `i` of `(pk, cc)`, a compressed secp256k1 key and its
/// chain code. The resolver derives each receiver's recovery key with it; only the words hold
/// the private keys (`m/44'/60'/0'/1/i`).
pub fn ckd_pub(pk: &[u8; 33], cc: &[u8; 32], i: u32) -> Result<([u8; 33], [u8; 32])> {
    use k256::elliptic_curve::PrimeField;
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    anyhow::ensure!(i < 0x8000_0000, "a hardened index cannot be derived from a public key");
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(cc).expect("any key length");
    mac.update(pk);
    mac.update(&i.to_be_bytes());
    let out = mac.finalize().into_bytes();
    let il = Option::<k256::Scalar>::from(k256::Scalar::from_repr({
        let mut f = k256::FieldBytes::default();
        f.copy_from_slice(&out[..32]);
        f
    })).context("bip32: invalid child (IL not below n)")?;
    let parent = k256::PublicKey::from_sec1_bytes(pk).map_err(|_| anyhow::anyhow!("bip32: not a compressed secp256k1 key"))?;
    let child = k256::ProjectivePoint::GENERATOR * il + parent.to_projective();
    let child = k256::PublicKey::from_affine(child.into()).map_err(|_| anyhow::anyhow!("bip32: invalid child (the point at infinity)"))?;
    let mut k = [0u8; 33];
    k.copy_from_slice(child.to_encoded_point(true).as_bytes());
    let mut c = [0u8; 32];
    c.copy_from_slice(&out[32..]);
    Ok((k, c))
}

/// The 0x address of a compressed secp256k1 key.
pub fn address_of_pk(pk: &[u8; 33]) -> Result<Address> {
    let vk = k256::ecdsa::VerifyingKey::from_sec1_bytes(pk).map_err(|_| anyhow::anyhow!("not a secp256k1 key"))?;
    Ok(crate::evmkey::address_of(&vk))
}

/// `rseed_i = HMAC-SHA256(seed, "p00rnames/v1 rseed" ‖ i)`.
pub fn rseed_of(seed: &[u8; 32], i: u64) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(seed).expect("any key length");
    m.update(b"p00rnames/v1 rseed");
    m.update(&i.to_be_bytes());
    m.finalize().into_bytes().into()
}

/// What the owner key signs to delegate a name's one-time receiving (the SDK's, shared with `p00r`).
pub use p00r_sdk::names::delegate_digest;

// ------------------------------------------------------------------ the template helper

/// What the resolver needs of the p00l wallet code: a template note, and an address's hash.
pub trait Templates {
    /// `(P, ciphertext)` of a template note to the version-4 address `to` with `rseed`.
    fn template(&mut self, to: &str, rseed: &[u8; 32]) -> Result<(U256, Vec<u8>)>;
    /// The registry's `addrHash` of a version-4 address (its version-5 hash).
    fn addr_hash(&mut self, to: &str) -> Result<B256>;
}

/// The `pool-house` helper (crates/p00r-pool-wasm/src/bin/pool-house.rs), with no wallet opened:
/// it holds no seed.
pub struct Helper {
    child: std::process::Child,
    out: std::io::BufReader<std::process::ChildStdout>,
    seq: u64,
}

impl Helper {
    pub fn start(bin: &str) -> Result<Self> {
        let mut child = std::process::Command::new(bin)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .with_context(|| format!("RESOLVER_HELPER: can't start {bin} (build crates/p00r-pool-wasm: cargo build --release --bin pool-house)"))?;
        let out = std::io::BufReader::new(child.stdout.take().context("helper stdout")?);
        Ok(Self { child, out, seq: 0 })
    }

    fn ask(&mut self, mut req: Value) -> Result<Value> {
        use std::io::{BufRead, Write};
        self.seq += 1;
        req["id"] = json!(self.seq);
        let stdin = self.child.stdin.as_mut().context("helper stdin")?;
        writeln!(stdin, "{req}")?;
        stdin.flush()?;
        let mut line = String::new();
        anyhow::ensure!(self.out.read_line(&mut line)? > 0, "the pool-house helper stopped");
        let v: Value = serde_json::from_str(&line).context("helper: bad answer")?;
        anyhow::ensure!(v["id"] == json!(self.seq), "helper: answer out of order");
        anyhow::ensure!(v["ok"] == json!(true), "helper: {}", v["error"].as_str().unwrap_or("failed"));
        Ok(v)
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Templates for Helper {
    fn template(&mut self, to: &str, rseed: &[u8; 32]) -> Result<(U256, Vec<u8>)> {
        let r = self.ask(json!({"cmd": "templateNote", "to": to, "rseed": format!("0x{}", alloy_primitives::hex::encode(rseed))}))?;
        let p: U256 = r["p"].as_str().context("p")?.parse()?;
        let ct = alloy_primitives::hex::decode(r["ciphertext"].as_str().context("ciphertext")?)?;
        Ok((p, ct))
    }

    fn addr_hash(&mut self, to: &str) -> Result<B256> {
        let r = self.ask(json!({"cmd": "address", "address": to}))?;
        anyhow::ensure!(r["kind"] == "v4", "not a full (version 4) p00l address");
        Ok(r["addrHash"].as_str().context("addrHash")?.parse()?)
    }
}

// ------------------------------------------------------------------ the chain

/// What the resolver reads.
pub trait NamesChain {
    fn now(&self) -> Result<u64>;
    /// `recordOf(lh)` and whether it is unexpired (`ownerOf(lh) != 0`), both read at one block
    /// taken once (`eth_blockNumber`), and that block: the void rule's reads are pinned to it
    /// (audit-fable F-NAMES-02).
    fn record(&self, lh: B256) -> Result<(IP00rNameRegistry::Record, bool, u64)>;
    /// The last `RecordSet` of `lh` in block `block`: `(zcashShielded, resolverRef, nonce)`.
    fn record_set(&self, lh: B256, block: u64) -> Result<Option<(Bytes, Bytes, u32)>>;
    /// The registry's logs over blocks `from..=to` that may be `lh`'s `Renewed` (a stand-in may
    /// answer more: [`records_void`] keeps only the `Renewed` of `lh`, decoded strictly).
    fn renewals(&self, lh: B256, from: u64, to: u64) -> Result<Vec<p00r_sdk::resolve::Log>>;
}

/// Whether the record's values are void (the founder's decision of 2026-12-09): set before the
/// name's latest transfer, so the previous owner's, or not shown to be otherwise. p00r-sdk's
/// rule, `void_by_renewals`, with positive evidence (audit-fable F-NAMES-02): its `RecordSet`
/// (at `updatedBlock`) gives the nonce it was set at; when that is the record's nonce nothing
/// followed; else every nonce after it must be found as a `Renewed` of the label between
/// `updatedBlock` and `at` (the block the record was read at). A missing `RecordSet`, a transfer
/// or a log not answered voids. Returns the `(zcashShielded, resolverRef)` the event revealed
/// (empty when it was not read) and whether the values are void.
pub fn records_void(chain: &dyn NamesChain, lh: B256, rec: &IP00rNameRegistry::Record, at: u64) -> Result<(Bytes, Bytes, bool)> {
    let set = if rec.updatedBlock <= at { chain.record_set(lh, rec.updatedBlock)? } else { None };
    let set_nonce = set.as_ref().map(|s| s.2);
    let (z, r) = set.map(|s| (s.0, s.1)).unwrap_or_default();
    if set_nonce == Some(rec.nonce) {
        return Ok((z, r, false));
    }
    let logs = if set_nonce.is_some() { chain.renewals(lh, rec.updatedBlock, at)? } else { vec![] };
    Ok((z, r, p00r_sdk::resolve::void_by_renewals(lh, set_nonce, rec.nonce, &logs)))
}

pub struct EvmNames<'a> {
    pub evm: &'a Evm,
    pub registry: Address,
}

impl NamesChain for EvmNames<'_> {
    fn now(&self) -> Result<u64> {
        self.evm.timestamp()
    }
    fn record(&self, lh: B256) -> Result<(IP00rNameRegistry::Record, bool, u64)> {
        use IP00rNameRegistry as R;
        let at = self.evm.block_number()?;
        let rec = R::recordOfCall::abi_decode_returns(&self.evm.call_at(self.registry, R::recordOfCall { lh }.abi_encode(), at)?)?;
        let live = R::ownerOfCall::abi_decode_returns(&self.evm.call_at(self.registry, R::ownerOfCall { lh }.abi_encode(), at)?)? != Address::ZERO;
        Ok((rec, live, at))
    }
    fn record_set(&self, lh: B256, block: u64) -> Result<Option<(Bytes, Bytes, u32)>> {
        let t0 = IP00rNameRegistry::RecordSet::SIGNATURE_HASH;
        let mut last = None;
        for l in self.evm.logs(self.registry, block, block)? {
            if l.topics.first() == Some(&t0) && l.topics.get(1) == Some(&lh) {
                let e = IP00rNameRegistry::RecordSet::decode_raw_log(l.topics.iter().copied(), &l.data)?;
                last = Some((e.zcashShielded, e.resolverRef, e.nonce));
            }
        }
        Ok(last)
    }
    fn renewals(&self, lh: B256, from: u64, to: u64) -> Result<Vec<p00r_sdk::resolve::Log>> {
        let t0 = p00r_sdk::resolve::renewed_topic();
        let chunk = crate::log_chunk();
        let mut out = vec![];
        let mut a = from;
        while a <= to {
            let b = to.min(a.saturating_add(chunk - 1));
            for l in self.evm.logs(self.registry, a, b)? {
                if l.topics.first() == Some(&t0) && l.topics.get(1) == Some(&lh) {
                    out.push(p00r_sdk::resolve::Log { topics: l.topics, data: l.data });
                }
            }
            a = b + 1;
        }
        Ok(out)
    }
}

// ------------------------------------------------------------------ the resolver

/// One delegated name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delegation {
    pub label: String,
    pub owner: Address,
    /// The owner's version-4 p00l address.
    pub to: String,
    pub seed: [u8; 32],
    /// The recovery xpub: 33-byte compressed key ‖ 32-byte chain code.
    pub xpub: [u8; 65],
    pub fee_bps: u16,
    /// The next request index.
    pub next: u64,
}

impl Delegation {
    fn to_json(&self) -> Value {
        json!({"label": self.label, "owner": self.owner.to_string(), "to": self.to, "seed": alloy_primitives::hex::encode(self.seed),
            "xpub": alloy_primitives::hex::encode(self.xpub), "feeBps": self.fee_bps, "next": self.next})
    }

    fn from_json(v: &Value) -> Result<Self> {
        let s = |k: &str| v[k].as_str().with_context(|| k.to_string());
        Ok(Self {
            label: s("label")?.to_string(),
            owner: s("owner")?.parse()?,
            to: s("to")?.to_string(),
            seed: alloy_primitives::hex::decode(s("seed")?)?.try_into().map_err(|_| anyhow::anyhow!("seed"))?,
            xpub: alloy_primitives::hex::decode(s("xpub")?)?.try_into().map_err(|_| anyhow::anyhow!("xpub"))?,
            fee_bps: u16::try_from(v["feeBps"].as_u64().context("feeBps")?)?,
            next: v["next"].as_u64().context("next")?,
        })
    }
}

/// The resolver's settings.
#[derive(Clone, Debug)]
pub struct Config {
    pub chain_id: u64,
    pub registry: Address,
    pub factory: Address,
    pub pool: Address,
    /// `RECEIVER_CODE_HASH()` of the factory, read at start.
    pub code_hash: B256,
    pub fee_bps: u16,
    /// Where handed-out receivers are written for the sweeper.
    pub receivers: PathBuf,
    pub name_day: u32,
    pub per_min: u32,
    /// Known endings (`alice.p00r`): the registry's `endings()`, read at start.
    pub endings: Vec<String>,
}

pub struct Resolver {
    pub cfg: Config,
    pub delegations: BTreeMap<B256, Delegation>,
    /// One-time addresses handed out per name today: (UTC day, count).
    day: HashMap<B256, (u64, u32)>,
    recent: VecDeque<u64>,
    store: Option<Store>,
}

/// The sealed store of delegations.
pub struct Store {
    path: PathBuf,
    sealer: crate::journal::Sealer,
    aad: Vec<u8>,
}

impl Store {
    pub fn new(path: PathBuf, sealer: crate::journal::Sealer, chain: u64, registry: Address) -> Self {
        let mut aad = b"p00rnames/v1 resolver store".to_vec();
        aad.extend_from_slice(&chain.to_be_bytes());
        aad.extend_from_slice(registry.as_slice());
        Self { path, sealer, aad }
    }

    fn load(&self) -> Result<BTreeMap<B256, Delegation>> {
        let Ok(b) = std::fs::read(&self.path) else { return Ok(BTreeMap::new()) };
        let pt = self.sealer.open(&self.aad, &b)?;
        let v: Value = serde_json::from_slice(&pt)?;
        let mut m = BTreeMap::new();
        for d in v["delegations"].as_array().context("delegations")? {
            let d = Delegation::from_json(d)?;
            m.insert(keccak256(d.label.as_bytes()), d);
        }
        Ok(m)
    }

    fn save(&self, m: &BTreeMap<B256, Delegation>) -> Result<()> {
        let v = json!({"v": 1, "delegations": m.values().map(Delegation::to_json).collect::<Vec<_>>()});
        let sealed = self.sealer.seal(&self.aad, v.to_string().as_bytes())?;
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, sealed)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

/// A one-time receiver as handed out (and as the sweeper reads it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handed {
    pub address: Address,
    pub factory: Address,
    pub receiver: p00r_sdk::names::Receiver,
    pub ct: Vec<u8>,
    pub index: u64,
}

impl Handed {
    /// What the payer and the sweeper are given (no name, no label).
    pub fn to_json(&self) -> Value {
        let r = &self.receiver;
        json!({"address": self.address.to_string(), "factory": self.factory.to_string(), "chainId": r.chain_id, "pool": r.pool.to_string(),
            "p": format!("{:#066x}", r.p), "ctHash": r.ct_hash.to_string(), "recovery": r.recovery.to_string(), "feeBps": r.fee_bps,
            "ciphertext": format!("0x{}", alloy_primitives::hex::encode(&self.ct)), "index": self.index})
    }

    pub fn from_json(v: &Value) -> Result<Self> {
        let s = |k: &str| v[k].as_str().with_context(|| k.to_string());
        let ct = alloy_primitives::hex::decode(s("ciphertext")?)?;
        let receiver = p00r_sdk::names::Receiver {
            chain_id: v["chainId"].as_u64().context("chainId")?,
            pool: s("pool")?.parse()?,
            p: s("p")?.parse()?,
            ct_hash: s("ctHash")?.parse()?,
            recovery: s("recovery")?.parse()?,
            fee_bps: u16::try_from(v["feeBps"].as_u64().context("feeBps")?)?,
        };
        anyhow::ensure!(keccak256(&ct) == receiver.ct_hash, "the ciphertext is not the receiver's");
        Ok(Self { address: s("address")?.parse()?, factory: s("factory")?.parse()?, receiver, ct, index: v["index"].as_u64().unwrap_or(0) })
    }

    pub fn abi(&self) -> IOneTimeReceiverFactory::Receiver {
        let r = &self.receiver;
        IOneTimeReceiverFactory::Receiver { chainId: U256::from(r.chain_id), pool: r.pool, p: r.p, ctHash: r.ct_hash, recovery: r.recovery, feeBps: r.fee_bps }
    }
}

/// The label of a name as typed: lower-cased ASCII, a known ending stripped (`alice.p00r`).
/// Non-ASCII is refused: the reference ENSIP-15 normalizer is not built into the resolver.
pub fn label_of(name: &str, endings: &[String]) -> std::result::Result<String, Refusal> {
    let n = name.trim();
    if n.is_empty() || n.len() > 100 || !n.is_ascii() {
        return Err("bad_name");
    }
    let n = n.to_ascii_lowercase();
    let label = match n.rsplit_once('.') {
        Some((l, e)) if endings.iter().any(|x| x.eq_ignore_ascii_case(e)) => l.to_string(),
        Some(_) => return Err("unknown_ending"),
        None => n,
    };
    p00r_sdk::names::labelhash(&label).map_err(|_| "bad_name")?;
    Ok(label)
}

impl Resolver {
    pub fn new(cfg: Config) -> Self {
        Self { cfg, delegations: BTreeMap::new(), day: HashMap::new(), recent: VecDeque::new(), store: None }
    }

    /// Opens the sealed store (a store that does not open stops the resolver).
    pub fn attach(&mut self, store: Store) -> Result<()> {
        self.delegations = store.load()?;
        self.store = Some(store);
        Ok(())
    }

    fn persist(&self) -> std::result::Result<(), Refusal> {
        match &self.store {
            Some(s) => s.save(&self.delegations).map_err(|_| "store_failed"),
            None => Ok(()),
        }
    }

    /// One request's answer (JSON body) or a refusal code.
    pub fn handle(&mut self, chain: &dyn NamesChain, t: &mut dyn Templates, body: &[u8], unix_now: u64) -> std::result::Result<Value, Refusal> {
        while self.recent.front().is_some_and(|x| unix_now.saturating_sub(*x) >= 60) {
            self.recent.pop_front();
        }
        if self.recent.len() as u32 >= self.cfg.per_min {
            return Err("rate_limited");
        }
        self.recent.push_back(unix_now);
        let v: Value = serde_json::from_slice(body).map_err(|_| "bad_json")?;
        if v["v"].as_u64() != Some(1) {
            return Err("bad_version");
        }
        match v["op"].as_str() {
            Some("pay") => self.pay(chain, t, &v, unix_now),
            Some("receive") => {
                let (lh, _, _, _) = self.live(chain, &v)?;
                Ok(json!({"ok": true, "oneTime": self.hand_out(chain, t, lh, unix_now)?.to_json()}))
            }
            Some("delegate") => self.delegate(chain, t, &v),
            _ => Err("bad_op"),
        }
    }

    /// The record of `v["name"]`, unexpired, and the block it was read at.
    fn live(&self, chain: &dyn NamesChain, v: &Value) -> std::result::Result<(B256, String, IP00rNameRegistry::Record, u64), Refusal> {
        let label = label_of(v["name"].as_str().ok_or("bad_name")?, &self.cfg.endings)?;
        let lh = keccak256(label.as_bytes());
        let (rec, live, at) = chain.record(lh).map_err(|_| "chain_unavailable")?;
        if !live {
            return Err("unknown_name");
        }
        Ok((lh, label, rec, at))
    }

    fn pay(&mut self, chain: &dyn NamesChain, t: &mut dyn Templates, v: &Value, unix_now: u64) -> std::result::Result<Value, Refusal> {
        let (lh, label, rec, at) = self.live(chain, v)?;
        let (zcash, rref, void) = records_void(chain, lh, &rec, at).map_err(|_| "chain_unavailable")?;
        // 2026-12-09: values set before the name's latest transfer are the previous owner's.
        if void {
            return Err("owner_changed");
        }
        if p00r_sdk::names::ext_hash(&zcash, &rref) != rec.extHash {
            return Err(if rec.extHash != B256::ZERO && zcash.is_empty() && rref.is_empty() { "record_not_found" } else { "record_mismatch" });
        }
        // A one-time 0x only for a delegated name, and only while its address is the record's.
        let one = match self.delegations.get(&lh) {
            Some(d) if d.owner == rec.owner => Some(self.hand_out(chain, t, lh, unix_now)?.to_json()),
            _ => None,
        };
        Ok(json!({"ok": true, "label": label, "labelhash": lh.to_string(), "owner": rec.owner.to_string(), "p00lAddrHash": rec.p00lAddrHash.to_string(),
            "zcashShielded": zcash.to_string(), "resolverRef": rref.to_string(), "evmOptIn": rec.evmOptIn.to_string(), "updatedBlock": rec.updatedBlock, "oneTime": one}))
    }

    fn delegate(&mut self, chain: &dyn NamesChain, t: &mut dyn Templates, v: &Value) -> std::result::Result<Value, Refusal> {
        let (lh, label, rec, _) = self.live(chain, v)?;
        let to = v["address"].as_str().ok_or("bad_message")?.to_string();
        let hx = |k: &str, n: usize| -> std::result::Result<Vec<u8>, Refusal> {
            let b = alloy_primitives::hex::decode(v[k].as_str().ok_or("bad_message")?).map_err(|_| "bad_message")?;
            if b.len() != n {
                return Err("bad_message");
            }
            Ok(b)
        };
        let seed: [u8; 32] = hx("seed", 32)?.try_into().unwrap();
        let xpub: [u8; 65] = hx("xpub", 65)?.try_into().unwrap();
        let fee_bps = match v.get("feeBps") {
            None => self.cfg.fee_bps,
            Some(f) => f.as_u64().and_then(|f| u16::try_from(f).ok()).filter(|f| *f <= p00r_sdk::names::MAX_FEE_BPS).ok_or("bad_fee")?,
        };
        let deadline = v["deadline"].as_u64().ok_or("bad_message")?;
        let now = chain.now().map_err(|_| "chain_unavailable")?;
        if deadline < now || deadline > now + 86_400 {
            return Err("outside_window");
        }
        let sig = alloy_primitives::hex::decode(v["sig"].as_str().ok_or("bad_signature")?).map_err(|_| "bad_signature")?;
        let d = delegate_digest(self.cfg.chain_id, self.cfg.registry, lh, &to, &seed, &xpub, fee_bps, deadline);
        if crate::evmkey::recover(d, &sig) != Some(rec.owner) {
            return Err("not_owner");
        }
        let mut pk = [0u8; 33];
        pk.copy_from_slice(&xpub[..33]);
        if address_of_pk(&pk).is_err() {
            return Err("bad_xpub");
        }
        if t.addr_hash(&to).map_err(|_| "bad_address")? != rec.p00lAddrHash {
            return Err("not_the_records_address");
        }
        // A new delegation by the same owner keeps counting (no index is handed out twice).
        let next = self.delegations.get(&lh).filter(|d| d.owner == rec.owner).map_or(0, |d| d.next);
        self.delegations.insert(lh, Delegation { label, owner: rec.owner, to, seed, xpub, fee_bps, next });
        self.persist()?;
        Ok(json!({"ok": true, "delegated": true, "next": next, "feeBps": fee_bps}))
    }

    /// A fresh one-time receiver of the delegated name `lh`, written for the sweeper.
    pub fn hand_out(&mut self, chain: &dyn NamesChain, t: &mut dyn Templates, lh: B256, unix_now: u64) -> std::result::Result<Handed, Refusal> {
        let (rec, live, _) = chain.record(lh).map_err(|_| "chain_unavailable")?;
        let d = self.delegations.get(&lh).cloned().ok_or("not_delegated")?;
        if !live || d.owner != rec.owner {
            return Err("not_delegated");
        }
        let today = unix_now / 86_400;
        let e = self.day.entry(lh).or_insert((today, 0));
        if e.0 != today {
            *e = (today, 0);
        }
        if e.1 >= self.cfg.name_day {
            return Err("name_day_limit");
        }
        let i = d.next;
        let (p, ct) = t.template(&d.to, &rseed_of(&d.seed, i)).map_err(|_| "helper_failed")?;
        let mut pk = [0u8; 33];
        pk.copy_from_slice(&d.xpub[..33]);
        let mut cc = [0u8; 32];
        cc.copy_from_slice(&d.xpub[33..]);
        let idx = u32::try_from(i).ok().filter(|i| *i < 0x8000_0000).ok_or("index_exhausted")?;
        let recovery = ckd_pub(&pk, &cc, idx).and_then(|(k, _)| address_of_pk(&k)).map_err(|_| "bad_xpub")?;
        let receiver = p00r_sdk::names::Receiver { chain_id: self.cfg.chain_id, pool: self.cfg.pool, p, ct_hash: keccak256(&ct), recovery, fee_bps: d.fee_bps };
        let h = Handed { address: receiver.address(self.cfg.factory, self.cfg.code_hash), factory: self.cfg.factory, receiver, ct, index: i };
        // The index is spent before the address leaves: never handed out twice, even on a crash.
        self.delegations.get_mut(&lh).expect("present").next = i + 1;
        self.persist()?;
        std::fs::create_dir_all(&self.cfg.receivers).map_err(|_| "store_failed")?;
        let f = self.cfg.receivers.join(format!("{}.json", h.address));
        let tmp = f.with_extension("tmp");
        std::fs::write(&tmp, h.to_json().to_string()).and_then(|()| std::fs::rename(&tmp, &f)).map_err(|_| "store_failed")?;
        self.day.get_mut(&lh).expect("present").1 += 1;
        Ok(h)
    }
}

/// The `names-resolver` role.
pub fn run() -> Result<()> {
    let name = crate::env("NAME", "names-resolver");
    let log = |m: &str| crate::log_line(&name, m);
    crate::Access::current().take(&crate::datalock::data_dir(&name), |m| log(&m))?;
    let get = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty()).map(|v| v.trim().to_string());
    let addr = |k: &str| -> Result<Address> { get(k).with_context(|| format!("set {k}"))?.parse().with_context(|| k.to_string()) };
    let signer = crate::signer_from_env("names-resolver")?;
    let master = match &signer {
        crate::rpc::Signer::Key(k) => Some(crate::journal::StoreKey::of(k)?),
        _ => None,
    };
    let evm = Evm::new(crate::env("EVM_RPC", "http://127.0.0.1:8545"), signer)?;
    let chain_id = evm.chain_id()?;
    let (registry, factory, pool) = (addr("RESOLVER_NAMES")?, addr("RESOLVER_FACTORY")?, addr("RESOLVER_POOL")?);
    let code_hash = IOneTimeReceiverFactory::RECEIVER_CODE_HASHCall::abi_decode_returns(&evm.call(factory, IOneTimeReceiverFactory::RECEIVER_CODE_HASHCall {}.abi_encode())?)?;
    let endings = IP00rNameRegistry::endingsCall::abi_decode_returns(&evm.call(registry, IP00rNameRegistry::endingsCall {}.abi_encode())?)?;
    let fee_bps: u16 = get("RESOLVER_FEE_BPS").map(|v| v.parse()).transpose().context("RESOLVER_FEE_BPS")?.unwrap_or(DEFAULT_FEE_BPS);
    anyhow::ensure!(fee_bps <= p00r_sdk::names::MAX_FEE_BPS, "RESOLVER_FEE_BPS: at most 100 (1 %, the factory's cap)");
    let cfg = Config {
        chain_id,
        registry,
        factory,
        pool,
        code_hash,
        fee_bps,
        receivers: get("NAMES_RECEIVERS").map(PathBuf::from).unwrap_or_else(|| crate::datalock::data_dir(&name).join("receivers")),
        name_day: get("RESOLVER_NAME_DAY").map(|v| v.parse()).transpose().context("RESOLVER_NAME_DAY")?.unwrap_or(100),
        per_min: get("RESOLVER_PER_MIN").map(|v| v.parse()).transpose().context("RESOLVER_PER_MIN")?.unwrap_or(120),
        endings,
    };
    let listener = crate::poolrelay::Listener::bind_as(&get("RESOLVER_LISTEN").context("set RESOLVER_LISTEN (127.0.0.1:PORT or unix:/path)")?, "RESOLVER_LISTEN", "the names resolver")?;
    let mut helper = Helper::start(&crate::env("RESOLVER_HELPER", "pool-house"))?;
    let sealer = match &master {
        Some(k) => k.sealer("names-resolver"),
        None => crate::journal::Sealer::sim_fixture(evm.from, "names-resolver"),
    };
    let store = Store::new(crate::datalock::data_dir(&name).join("names-resolver.p00rs"), sealer, chain_id, registry);
    let mut r = Resolver::new(cfg);
    r.attach(store).context("the resolver's store (names-resolver.p00rs) does not open: another key, chain or registry, or altered")?;
    log(&format!(
        "names resolver on chain {chain_id}: registry {registry}, one-time receivers from {factory} into the p00l {pool} at {fee_bps} bps; {} delegated names; receivers for the sweeper in {}",
        r.delegations.len(),
        r.cfg.receivers.display()
    ));
    let chain = EvmNames { evm: &evm, registry };
    loop {
        match listener.accept() {
            Some(c) => serve_one(&mut r, &chain, &mut helper, c, &log),
            None => std::thread::sleep(std::time::Duration::from_millis(50)),
        }
    }
}

fn reply_http(c: &mut dyn std::io::Write, status: u16, body: &str) {
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        429 => "Too Many Requests",
        _ => "Bad Request",
    };
    let _ = write!(c, "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
}

pub(crate) fn serve_one(r: &mut Resolver, chain: &dyn NamesChain, t: &mut dyn Templates, mut c: Box<dyn crate::poolrelay::Conn>, log: &dyn Fn(&str)) {
    use std::io::BufRead;
    let mut rd = std::io::BufReader::new(&mut c);
    let first = match rd.fill_buf() {
        Ok(b) if !b.is_empty() => b.to_vec(),
        _ => return,
    };
    if first.starts_with(b"GET ") {
        drop(rd);
        if first.starts_with(b"GET /health ") || first.starts_with(b"GET /v1/health ") {
            reply_http(&mut c, 200, "{\"ok\":true}");
        } else {
            reply_http(&mut c, 404, "{\"error\":\"not_found\"}");
        }
        return;
    }
    let mut tg = [0u8; 6];
    getrandom::getrandom(&mut tg).expect("os rng");
    let tag = alloy_primitives::hex::encode(tg);
    let got = crate::inbox::read_request(&mut rd, PATH);
    drop(rd);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let op = got.as_ref().ok().and_then(|b| serde_json::from_slice::<Value>(b).ok()).and_then(|v| v["op"].as_str().filter(|o| ["pay", "receive", "delegate"].contains(o)).map(String::from)).unwrap_or_else(|| "request".into());
    let (status, body, outcome) = match got.map_err(|e| e).and_then(|b| r.handle(chain, t, &b, now)) {
        Ok(mut v) => {
            v["tag"] = json!(tag);
            (200, v.to_string(), "ok".to_string())
        }
        Err(code) => (if code == "rate_limited" || code == "name_day_limit" { 429 } else { 400 }, json!({"ok": false, "error": code, "tag": tag}).to_string(), format!("refused: {code}")),
    };
    log(&format!("{tag} {op} {outcome}"));
    reply_http(&mut c, status, &body);
}


#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use k256::elliptic_curve::PrimeField;
    use std::cell::RefCell;

    /// BIP-32 `CKDpriv` for a non-hardened index, to check `ckd_pub` against.
    fn ckd_priv(k: &[u8; 32], cc: &[u8; 32], i: u32) -> [u8; 32] {
        let sk = k256::ecdsa::SigningKey::from_slice(k).unwrap();
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(cc).unwrap();
        mac.update(sk.verifying_key().to_encoded_point(true).as_bytes());
        mac.update(&i.to_be_bytes());
        let out = mac.finalize().into_bytes();
        let fb = |b: &[u8]| {
            let mut f = k256::FieldBytes::default();
            f.copy_from_slice(b);
            f
        };
        let il = k256::Scalar::from_repr(fb(&out[..32])).unwrap();
        let p = k256::Scalar::from_repr(fb(k)).unwrap();
        (il + p).to_bytes().into()
    }

    pub(crate) fn xpub_of(k: &[u8; 32], cc: &[u8; 32]) -> [u8; 65] {
        let sk = k256::ecdsa::SigningKey::from_slice(k).unwrap();
        let mut x = [0u8; 65];
        x[..33].copy_from_slice(sk.verifying_key().to_encoded_point(true).as_bytes());
        x[33..].copy_from_slice(cc);
        x
    }

    #[test]
    fn ckd_pub_matches_the_private_derivation() {
        let (k, cc) = ([0x21u8; 32], [0x37u8; 32]);
        let x = xpub_of(&k, &cc);
        let pk: [u8; 33] = x[..33].try_into().unwrap();
        for i in [0u32, 1, 2, 1000, 0x7fff_ffff] {
            let (child, _) = ckd_pub(&pk, &cc, i).unwrap();
            let sk = ckd_priv(&k, &cc, i);
            let want = crate::evmkey::address_of(k256::ecdsa::SigningKey::from_slice(&sk).unwrap().verifying_key());
            assert_eq!(address_of_pk(&child).unwrap(), want, "child {i}");
        }
        assert!(ckd_pub(&pk, &cc, 0x8000_0000).is_err(), "hardened");
    }

    #[test]
    fn names_are_read_as_labels() {
        let e = vec!["p00r".to_string(), "poor".into(), "pobre".into(), "pauvre".into()];
        assert_eq!(label_of("alice.p00r", &e), Ok("alice".into()));
        assert_eq!(label_of(" ALICE.Pobre ", &e), Ok("alice".into()));
        assert_eq!(label_of("alice", &e), Ok("alice".into()));
        assert_eq!(label_of("alice.eth", &e), Err("unknown_ending"));
        assert_eq!(label_of("аlice.p00r", &e), Err("bad_name"), "non-ASCII: no normalizer here");
        assert_eq!(label_of("", &e), Err("bad_name"));
    }

    /// A stand-in for the chain: one record.
    pub(crate) struct OneName {
        pub rec: RefCell<IP00rNameRegistry::Record>,
        pub zcash: Bytes,
        /// The nonce its RecordSet was set at (`None`: the record's own), and the nonces of its
        /// Renewed events.
        pub set_nonce: RefCell<Option<u32>>,
        pub renewed: RefCell<Vec<u32>>,
    }

    /// The block a stand-in chain is read at.
    const AT: u64 = 9_000;

    /// A `Renewed` log of `lh` at `nonce`, as the registry emits it.
    fn renewed_log(lh: B256, nonce: u32) -> p00r_sdk::resolve::Log {
        let mut data = vec![0u8; 64];
        data[24..32].copy_from_slice(&2_000_000_000u64.to_be_bytes());
        data[60..64].copy_from_slice(&nonce.to_be_bytes());
        p00r_sdk::resolve::Log { topics: vec![p00r_sdk::resolve::renewed_topic(), lh], data }
    }

    impl NamesChain for OneName {
        fn now(&self) -> Result<u64> {
            Ok(1_800_000_000)
        }
        fn record(&self, lh: B256) -> Result<(IP00rNameRegistry::Record, bool, u64)> {
            let r = self.rec.borrow().clone();
            Ok(if lh == keccak256(b"alice") { (r.clone(), r.owner != Address::ZERO, AT) } else { (IP00rNameRegistry::Record { owner: Address::ZERO, expires: 0, nonce: 0, p00lAddrHash: B256::ZERO, evmOptIn: Address::ZERO, updatedBlock: 0, generation: 0, extHash: B256::ZERO }, false, AT) })
        }
        fn record_set(&self, _lh: B256, _block: u64) -> Result<Option<(Bytes, Bytes, u32)>> {
            Ok(Some((self.zcash.clone(), Bytes::new(), self.set_nonce.borrow().unwrap_or(self.rec.borrow().nonce))))
        }
        fn renewals(&self, lh: B256, _from: u64, to: u64) -> Result<Vec<p00r_sdk::resolve::Log>> {
            assert_eq!(to, AT, "the renewals scanned to the block the record was read at");
            Ok(self.renewed.borrow().iter().map(|n| renewed_log(lh, *n)).collect())
        }
    }

    /// Templates without the helper: P and a ciphertext from the rseed, the address's hash fixed.
    pub(crate) struct FakeTemplates;
    impl Templates for FakeTemplates {
        fn template(&mut self, to: &str, rseed: &[u8; 32]) -> Result<(U256, Vec<u8>)> {
            let p = U256::from_be_bytes(keccak256([to.as_bytes(), rseed].concat()).0) >> 8;
            Ok((p, [rseed.as_slice(), &[0u8; 1153]].concat()))
        }
        fn addr_hash(&mut self, _to: &str) -> Result<B256> {
            Ok(B256::repeat_byte(0xa5))
        }
    }

    fn cfg(dir: &std::path::Path) -> Config {
        Config {
            chain_id: 31337,
            registry: Address::repeat_byte(0x4e),
            factory: Address::repeat_byte(0xfa),
            pool: Address::repeat_byte(0x11),
            code_hash: B256::repeat_byte(0xc0),
            fee_bps: 25,
            receivers: dir.join("receivers"),
            name_day: 3,
            per_min: 100,
            endings: vec!["p00r".into()],
        }
    }

    #[test]
    fn delegate_pay_and_receive() {
        let dir = std::env::temp_dir().join(format!("p00r-resolver-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let owner = crate::evmkey::HotKey::generate().unwrap();
        let chain = OneName {
            rec: RefCell::new(IP00rNameRegistry::Record { owner: owner.address, expires: 1_900_000_000, nonce: 1, p00lAddrHash: B256::repeat_byte(0xa5), evmOptIn: Address::ZERO, updatedBlock: 7, generation: 1, extHash: p00r_sdk::names::ext_hash(b"u1z", b"") }),
            zcash: Bytes::from_static(b"u1z"),
            set_nonce: RefCell::new(None),
            renewed: RefCell::new(vec![]),
        };
        let mut t = FakeTemplates;
        let mut r = Resolver::new(cfg(&dir));
        let pay = |r: &mut Resolver, t: &mut FakeTemplates, name: &str| r.handle(&chain, t, json!({"v": 1, "op": "pay", "name": name}).to_string().as_bytes(), 1_800_000_000);
        // Not delegated: the private receivers, no one-time 0x.
        let a = pay(&mut r, &mut t, "alice.p00r").unwrap();
        assert_eq!(a["p00lAddrHash"], json!(B256::repeat_byte(0xa5).to_string()));
        assert_eq!(a["zcashShielded"], json!(Bytes::from_static(b"u1z").to_string()));
        assert!(a["oneTime"].is_null());
        assert_eq!(pay(&mut r, &mut t, "nobody.p00r"), Err("unknown_name"));
        assert_eq!(r.handle(&chain, &mut t, json!({"v": 1, "op": "receive", "name": "alice"}).to_string().as_bytes(), 1_800_000_000), Err("not_delegated"));
        // Delegate: signed by the owner key, for the record's address.
        let (seed, xpub, deadline) = ([0x77u8; 32], xpub_of(&[0x21; 32], &[0x37; 32]), 1_800_000_600u64);
        let to = "p00rpool1example";
        let body = |signer: &crate::evmkey::HotKey, fee: u64| {
            let d = delegate_digest(31337, Address::repeat_byte(0x4e), keccak256(b"alice"), to, &seed, &xpub, fee as u16, deadline);
            let sig = crate::ticket::sign(signer, d).unwrap();
            json!({"v": 1, "op": "delegate", "name": "alice.p00r", "address": to, "seed": alloy_primitives::hex::encode(seed), "xpub": alloy_primitives::hex::encode(xpub), "feeBps": fee, "deadline": deadline, "sig": alloy_primitives::hex::encode(sig)}).to_string()
        };
        let stranger = crate::evmkey::HotKey::generate().unwrap();
        assert_eq!(r.handle(&chain, &mut t, body(&stranger, 25).as_bytes(), 1_800_000_000), Err("not_owner"));
        assert_eq!(r.handle(&chain, &mut t, body(&owner, 101).as_bytes(), 1_800_000_000), Err("bad_fee"));
        assert_eq!(r.handle(&chain, &mut t, body(&owner, 25).as_bytes(), 1_800_000_000).unwrap()["next"], json!(0));
        // Pay and receive now hand out fresh addresses, each written for the sweeper.
        let a = pay(&mut r, &mut t, "alice.p00r").unwrap();
        let b = r.handle(&chain, &mut t, json!({"v": 1, "op": "receive", "name": "ALICE.p00r"}).to_string().as_bytes(), 1_800_000_000).unwrap();
        let (h1, h2) = (Handed::from_json(&a["oneTime"]).unwrap(), Handed::from_json(&b["oneTime"]).unwrap());
        assert_ne!(h1.address, h2.address);
        assert_ne!(h1.receiver.recovery, h2.receiver.recovery, "a recovery key per address");
        assert_eq!((h1.index, h2.index, h1.receiver.fee_bps), (0, 1, 25));
        assert_eq!(h1.address, h1.receiver.address(Address::repeat_byte(0xfa), B256::repeat_byte(0xc0)));
        let pk: [u8; 33] = xpub[..33].try_into().unwrap();
        assert_eq!(h2.receiver.recovery, address_of_pk(&ckd_pub(&pk, &xpub[33..].try_into().unwrap(), 1).unwrap().0).unwrap());
        let written = Handed::from_json(&serde_json::from_slice(&std::fs::read(dir.join("receivers").join(format!("{}.json", h2.address))).unwrap()).unwrap()).unwrap();
        assert_eq!(written, h2);
        assert!(!std::fs::read_to_string(dir.join("receivers").join(format!("{}.json", h2.address))).unwrap().contains("alice"), "no name in the sweeper's file");
        // The day's limit (3 here).
        r.handle(&chain, &mut t, json!({"v": 1, "op": "receive", "name": "alice"}).to_string().as_bytes(), 1_800_000_000).unwrap();
        assert_eq!(r.handle(&chain, &mut t, json!({"v": 1, "op": "receive", "name": "alice"}).to_string().as_bytes(), 1_800_000_000), Err("name_day_limit"));
        // Two days on (past the day's limit): a renewal (nonce 2, set at 1, no transfer), its
        // Renewed log found: the values stand.
        let pay = |r: &mut Resolver, t: &mut FakeTemplates, name: &str| r.handle(&chain, t, json!({"v": 1, "op": "pay", "name": name}).to_string().as_bytes(), 1_800_000_000 + 2 * 86_400);
        chain.rec.borrow_mut().nonce = 2;
        *chain.set_nonce.borrow_mut() = Some(1);
        *chain.renewed.borrow_mut() = vec![2];
        assert_eq!(pay(&mut r, &mut t, "alice").unwrap()["p00lAddrHash"], json!(B256::repeat_byte(0xa5).to_string()));
        // The same renewal's log not answered (a lagging or empty eth_getLogs): void, nothing is
        // handed out (audit-fable F-NAMES-02: positive evidence).
        chain.renewed.borrow_mut().clear();
        assert_eq!(pay(&mut r, &mut t, "alice"), Err("owner_changed"));
        *chain.renewed.borrow_mut() = vec![2];
        // Another owner now (a transfer at nonce 3, the live registry keeps the values; no
        // renewal explains nonce 3): the previous owner's values are void (2026-12-09).
        chain.rec.borrow_mut().owner = stranger.address;
        chain.rec.borrow_mut().nonce = 3;
        assert_eq!(pay(&mut r, &mut t, "alice"), Err("owner_changed"));
        // The new owner sets theirs (nonce 4): payable again; the old delegation no longer counts.
        chain.rec.borrow_mut().nonce = 4;
        *chain.set_nonce.borrow_mut() = None;
        assert!(pay(&mut r, &mut t, "alice").unwrap()["oneTime"].is_null());
        // A RecordSet not found: void whatever the renewals (fail closed).
        let (rec, lh) = (chain.rec.borrow().clone(), keccak256(b"alice"));
        *chain.renewed.borrow_mut() = (1..=rec.nonce).collect();
        struct NoSet<'a>(&'a OneName);
        impl NamesChain for NoSet<'_> {
            fn now(&self) -> Result<u64> {
                self.0.now()
            }
            fn record(&self, lh: B256) -> Result<(IP00rNameRegistry::Record, bool, u64)> {
                self.0.record(lh)
            }
            fn record_set(&self, _: B256, _: u64) -> Result<Option<(Bytes, Bytes, u32)>> {
                Ok(None)
            }
            fn renewals(&self, lh: B256, from: u64, to: u64) -> Result<Vec<p00r_sdk::resolve::Log>> {
                self.0.renewals(lh, from, to)
            }
        }
        assert!(records_void(&NoSet(&chain), lh, &rec, AT).unwrap().2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The void rule as every reader applies it (audit-fable F-NAMES-02): p00r-sdk's
    /// resolver-v1.json `voidRule`, through `records_void` and the resolver's `pay`, the range
    /// read answering what the vector says (unfiltered: the reader picks the evidence).
    #[test]
    fn the_void_rule_holds_as_the_shared_vectors() {
        use alloy_sol_types::SolValue;
        let f: Value = serde_json::from_str(include_str!("../../p00r-sdk/tests/vectors/resolver-v1.json")).unwrap();
        let vr = &f["voidRule"];
        let hexb = |v: &Value| alloy_primitives::hex::decode(v.as_str().unwrap()).unwrap();
        let logs = |v: &Value| -> Vec<p00r_sdk::resolve::Log> {
            v.as_array().unwrap().iter().map(|l| p00r_sdk::resolve::Log { topics: l["topics"].as_array().unwrap().iter().map(|t| t.as_str().unwrap().parse().unwrap()).collect(), data: hexb(&l["data"]) }).collect()
        };
        struct Case {
            rec: IP00rNameRegistry::Record,
            set: Vec<p00r_sdk::resolve::Log>,
            renewals: Vec<p00r_sdk::resolve::Log>,
            at: u64,
        }
        impl NamesChain for Case {
            fn now(&self) -> Result<u64> {
                Ok(1_800_000_000)
            }
            fn record(&self, lh: B256) -> Result<(IP00rNameRegistry::Record, bool, u64)> {
                assert_eq!(lh, keccak256(b"alice"));
                Ok((self.rec.clone(), true, self.at))
            }
            fn record_set(&self, lh: B256, _: u64) -> Result<Option<(Bytes, Bytes, u32)>> {
                let t0 = IP00rNameRegistry::RecordSet::SIGNATURE_HASH;
                let last = self.set.iter().rfind(|l| l.topics.first() == Some(&t0) && l.topics.get(1) == Some(&lh));
                Ok(match last {
                    Some(l) => {
                        let e = IP00rNameRegistry::RecordSet::decode_raw_log(l.topics.iter().copied(), &l.data)?;
                        Some((e.zcashShielded, e.resolverRef, e.nonce))
                    }
                    None => None,
                })
            }
            fn renewals(&self, _: B256, _: u64, to: u64) -> Result<Vec<p00r_sdk::resolve::Log>> {
                assert_eq!(to, self.at);
                Ok(self.renewals.clone())
            }
        }
        let dir = std::env::temp_dir().join(format!("p00r-resolver-void-{}", std::process::id()));
        let mut r = Resolver::new(cfg(&dir));
        let mut t = FakeTemplates;
        for c in vr["cases"].as_array().unwrap() {
            let name = c["case"].as_str().unwrap();
            let want = c["void"].as_bool().unwrap();
            let rec = IP00rNameRegistry::Record::abi_decode(&hexb(&c["recordOf"])).unwrap();
            let chain = Case { rec: rec.clone(), set: logs(&c["recordSetLogs"]), renewals: logs(&c["renewalLogs"]), at: vr["block"].as_u64().unwrap() };
            assert_eq!(records_void(&chain, keccak256(b"alice"), &rec, chain.at).unwrap().2, want, "{name}: records_void");
            let got = r.handle(&chain, &mut t, json!({"v": 1, "op": "pay", "name": "alice.p00r"}).to_string().as_bytes(), 1_800_000_000);
            assert_eq!(got.err(), want.then_some("owner_changed"), "{name}: pay");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_store_round_trips_sealed() {
        let dir = std::env::temp_dir().join(format!("p00r-resolver-store-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.p00rs");
        let s = Store::new(path.clone(), crate::journal::Sealer::sim_fixture(Address::repeat_byte(1), "names-resolver"), 31337, Address::repeat_byte(0x4e));
        let mut m = BTreeMap::new();
        m.insert(keccak256(b"alice"), Delegation { label: "alice".into(), owner: Address::repeat_byte(2), to: "p00rpool1x".into(), seed: [7; 32], xpub: [8; 65], fee_bps: 25, next: 4 });
        s.save(&m).unwrap();
        assert!(!std::fs::read(&path).unwrap().windows(5).any(|w| w == b"alice"), "sealed");
        assert_eq!(s.load().unwrap(), m);
        let other = Store::new(path, crate::journal::Sealer::sim_fixture(Address::repeat_byte(1), "names-resolver"), 31337, Address::repeat_byte(0x4f));
        assert!(other.load().is_err(), "bound to the registry");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
