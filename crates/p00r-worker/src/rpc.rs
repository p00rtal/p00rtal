//! Minimal JSON-RPC clients: zebrad (Zcash) and an EVM node (anvil / any eth_* endpoint).
//!
//! Reads go through `net::agent()`, transaction broadcasts (`SEND_METHODS`) through
//! `net::send_agent()` (the mixnet, when the privacy layer is on). Errors name the RPC method,
//! never the endpoint URL, which may carry a host, an IP or an API key.

use crate::budget::{Budget, DryRun, Res};
use crate::evmkey::{HotKey, Tx1559};
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use crate::chainwork::Header;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Methods that publish a transaction: they take the send route.
pub const SEND_METHODS: [&str; 3] = ["eth_sendRawTransaction", "eth_sendTransaction", "sendrawtransaction"];

thread_local! {
    /// The time one source may take to answer a cross-checked read (E2e): set on the threads
    /// that read several sources at once ([`each_source`]), so a hung source costs at most this,
    /// never the agent's 60 s.
    static SOURCE_TIMEOUT: Cell<Option<Duration>> = const { Cell::new(None) };
}

/// E2e: how long one of several sources may take to answer a read (`SOURCE_TIMEOUT_SECS`,
/// default 8 s). With one source there is nothing to fall back on: the agent's timeout.
pub fn source_timeout() -> Duration {
    #[cfg(test)]
    if let Some(t) = tests::SOURCE_TIMEOUT_FOR_TESTS.get() {
        return *t;
    }
    Duration::from_secs(std::env::var("SOURCE_TIMEOUT_SECS").ok().and_then(|v| v.parse().ok()).filter(|s| *s > 0).unwrap_or(8))
}

/// Runs `f` on every item, at most `width` at a time, each on a thread of its own; the results
/// in the items' order (E2e: one slow read no longer waits behind the others).
pub fn par_map<I: Sync, T: Send>(items: &[I], width: usize, f: impl Fn(&I) -> T + Sync) -> Vec<T> {
    if items.len() <= 1 || width <= 1 {
        return items.iter().map(f).collect();
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let out: Vec<Mutex<Option<T>>> = items.iter().map(|_| Mutex::new(None)).collect();
    std::thread::scope(|s| {
        for _ in 0..width.min(items.len()) {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if i >= items.len() {
                        break;
                    }
                    let r = f(&items[i]);
                    *out[i].lock().unwrap() = Some(r);
                }
            });
        }
    });
    out.into_iter().map(|m| m.into_inner().unwrap().expect("every item ran")).collect()
}

/// One read of every source at once, each bounded by [`source_timeout`]: `(index, answer)` in
/// the sources' order. With one source, a plain read on this thread.
pub fn each_source<T: Send>(urls: &[&str], f: impl Fn(&str) -> Result<T> + Sync) -> Vec<(usize, Result<T>)> {
    if urls.len() == 1 {
        return vec![(0, f(urls[0]))];
    }
    let t = source_timeout();
    let idx: Vec<usize> = (0..urls.len()).collect();
    par_map(&idx, idx.len(), |&i| {
        SOURCE_TIMEOUT.with(|c| c.set(Some(t)));
        (i, f(urls[i]))
    })
}

/// How many more times [`each_source_until`] asks the sources that failed without the node's
/// own answer, each on a fresh circuit (the failure asked for one, src/net.rs `new_circuit`).
const RETRY_PASSES: usize = 2;

/// `f` on `url` with the cross-checked read's time limit set on this thread, restored after.
fn bounded<T>(t: Duration, f: impl FnOnce() -> T) -> T {
    let prev = SOURCE_TIMEOUT.with(|c| c.replace(Some(t)));
    let r = f();
    SOURCE_TIMEOUT.with(|c| c.set(prev));
    r
}

/// A failure that says nothing about the chain (no node's own JSON-RPC error): worth asking
/// that source again.
fn worth_retrying(e: &anyhow::Error) -> bool {
    e.downcast_ref::<NodeError>().is_none()
}

/// [`each_source`] on `first` (indices into `urls`), then, while fewer than `need` answered, up
/// to [`RETRY_PASSES`] more passes over the sources that failed without the node answering (a
/// 403 from a blocked exit, an exit refusal, a timeout), plus `later` (sources not asked in the
/// first pass, e.g. their head is unknown). Every pass is bounded by [`source_timeout`] per
/// source. `(index into urls, answer)`, each source's last outcome, in index order.
fn each_source_until<T: Send>(urls: &[&str], first: &[usize], later: &[usize], need: usize, f: impl Fn(&str) -> Result<T> + Sync) -> Vec<(usize, Result<T>)> {
    let ask = |idx: &[usize]| -> Vec<(usize, Result<T>)> {
        let t = source_timeout();
        if urls.len() == 1 {
            // One source: nothing to fall back on, the agent's own timeout (as `each_source`).
            return idx.iter().map(|&i| (i, f(urls[i]))).collect();
        }
        par_map(idx, idx.len(), |&i| (i, bounded(t, || f(urls[i]))))
    };
    let mut all = ask(first);
    let mut later: Vec<usize> = later.iter().copied().filter(|i| !first.contains(i)).collect();
    for _ in 0..RETRY_PASSES {
        if all.iter().filter(|(_, r)| r.is_ok()).count() >= need {
            break;
        }
        let mut again: Vec<usize> = all.iter().filter(|(_, r)| r.as_ref().err().is_some_and(worth_retrying)).map(|(i, _)| *i).collect();
        again.append(&mut later);
        if again.is_empty() {
            break;
        }
        for (i, r) in ask(&again) {
            match all.iter_mut().find(|(j, _)| *j == i) {
                Some(slot) => slot.1 = r,
                None => all.push((i, r)),
            }
        }
    }
    all.sort_by_key(|(i, _)| *i);
    all
}

/// A source's failures in an error message: `evm[1]: <why>` (never its URL).
fn failures<T>(what: &str, answers: &[(usize, Result<T>)]) -> String {
    let v: Vec<String> = answers.iter().filter_map(|(i, r)| r.as_ref().err().map(|e| format!("{what}[{i}]: {}", short_err(e)))).collect();
    v.join("; ")
}

/// One `eth_call` at block `b` from every source whose head has it, at once (E2e): each
/// source's answer or failure, by source index. While fewer than `need` answered, the sources
/// that failed without the node answering are asked again on fresh circuits
/// ([`each_source_until`]); with `unknown_heads`, so are the sources whose head read failed
/// (a call at an explicit block a node lacks is its own error, never an answer).
fn call_sources(urls: &[&str], heads: &[Option<u64>], b: u64, req: &Value, need: usize, unknown_heads: bool) -> Vec<(usize, Result<Vec<u8>>)> {
    let first: Vec<usize> = (0..urls.len()).filter(|i| heads.get(*i).copied().flatten().is_some_and(|h| h >= b)).collect();
    let later: Vec<usize> = if unknown_heads { (0..urls.len()).filter(|i| heads.get(*i).copied().flatten().is_none()).collect() } else { vec![] };
    if first.is_empty() && later.is_empty() {
        return vec![];
    }
    each_source_until(urls, &first, &later, need, |u| {
        let v = call(u, "eth_call", req.clone())?;
        Ok(v.as_str().context("eth_call: no result")?.parse::<Bytes>()?.to_vec())
    })
}

/// The pinned read of [`Evm::call`] without its side effects: the first answer (the primary's
/// when it answered), its source, and the sources that answered differently; or why none did.
fn pinned_read(urls: &[&str], heads: &[Option<u64>], from: Address, b: u64, to: Address, data: &[u8]) -> Result<(Vec<u8>, usize, Vec<usize>)> {
    let req = json!([{"from": from, "to": to, "data": Bytes::copy_from_slice(data)}, format!("{b:#x}")]);
    let all = call_sources(urls, heads, b, &req, 1, false);
    let sel = data.get(..4).map(alloy_primitives::hex::encode).unwrap_or_default();
    let Some((first_i, first)) = all.iter().find_map(|(i, r)| r.as_ref().ok().map(|v| (*i, v.clone()))) else {
        let why = format!("eth_call 0x{sel}: no EVM source answered at block {b} ({})", failures("evm", &all));
        // No node's own answer (a revert, say) among the failures: the sources are unavailable.
        if all.iter().any(|(_, r)| r.as_ref().err().is_some_and(|e| e.downcast_ref::<NodeError>().is_some())) {
            bail!(why);
        }
        return Err(Unavailable(why).into());
    };
    let split = all.iter().filter(|(_, r)| r.as_ref().is_ok_and(|v| *v != first)).map(|(i, _)| *i).collect();
    Ok((first, first_i, split))
}

fn short_err(e: &anyhow::Error) -> String {
    let s = crate::net::redact(&e.to_string());
    if s.chars().count() > 160 { format!("{}…", s.chars().take(160).collect::<String>()) } else { s }
}

/// A call that got no answer from the node itself: a connection error (an exit-policy refusal, a
/// timeout waiting for the exit), an HTTP error status in front of the node (a provider's 403 or
/// 429 to one Tor exit, a 5xx), or a body that is not JSON-RPC. It says nothing about the
/// chain, so the same call may go to another source ([`call_failover`]); and the URL rests for
/// a while and gets a fresh circuit ([`note_transient`]).
#[derive(Debug)]
pub struct Transient(pub String);
impl std::fmt::Display for Transient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Transient {}

pub fn is_transient(e: &anyhow::Error) -> bool {
    e.downcast_ref::<Transient>().is_some()
}

/// JSON-RPC "limit exceeded" (EIP-1474): a provider's rate limit, not the node's verdict.
const LIMIT_EXCEEDED: i64 = -32005;

/// Until when each URL that failed transiently is passed over by [`call_failover`].
static RESTING: Mutex<Option<HashMap<String, Instant>>> = Mutex::new(None);

/// How long a URL that failed transiently rests (`RPC_BACKOFF_SECS`, default 45 s).
fn backoff() -> Duration {
    Duration::from_secs(std::env::var("RPC_BACKOFF_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(45))
}

/// `url` failed transiently: it rests for [`backoff`], and its next request goes out on a
/// fresh Tor circuit (src/net.rs `new_circuit`), away from an exit the provider blocks.
fn note_transient(url: &str) {
    let mut g = RESTING.lock().unwrap_or_else(|e| e.into_inner());
    let m = g.get_or_insert_with(HashMap::new);
    if m.len() >= 256 {
        m.retain(|_, t| *t > Instant::now());
    }
    m.insert(url.to_string(), Instant::now() + backoff());
    drop(g);
    crate::net::new_circuit(url);
}

fn resting(url: &str) -> bool {
    RESTING.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|m| m.get(url)).is_some_and(|t| *t > Instant::now())
}

fn answered(url: &str) {
    let mut g = RESTING.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(m) = g.as_mut() {
        m.remove(url);
    }
}

fn call(url: &str, method: &str, params: Value) -> Result<Value> {
    let r = call_once(url, method, params);
    match &r {
        Err(e) if is_transient(e) => note_transient(url),
        Ok(_) => answered(url),
        Err(_) => {}
    }
    r
}

fn call_once(url: &str, method: &str, params: Value) -> Result<Value> {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let send = SEND_METHODS.contains(&method);
    let agent = if send { crate::net::send_agent_for(url) } else { crate::net::agent_for(url) };
    // zcashd-style servers send a JSON-RPC error with an HTTP error status: read the body
    // whatever the status, so the node's own answer (its error code) is not lost.
    let mut cfg = agent.post(url).config().http_status_as_error(false);
    if let Some(t) = SOURCE_TIMEOUT.with(Cell::get) {
        cfg = cfg.timeout_global(Some(t));
    }
    if let Some(p) = crate::net::proxy_override(url, send) {
        cfg = cfg.proxy(Some(p));
    }
    let mut resp = cfg.build().send_json(&body).map_err(|e| Transient(format!("{method}: {}", crate::net::redact(&e.to_string()))))?;
    let status = resp.status().as_u16();
    // A 403 or 429 is the provider's front (a blocked exit, a rate limit), whatever its body.
    if matches!(status, 403 | 408 | 429) {
        return Err(Transient(format!("{method}: HTTP {status}")).into());
    }
    let v: Value = resp.body_mut().read_json().map_err(|_| Transient(format!("{method}: HTTP {status}, bad JSON reply")))?;
    if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
        if err["code"].as_i64() == Some(LIMIT_EXCEEDED) {
            return Err(Transient(format!("{method}: rate limited ({})", err["code"])).into());
        }
        return Err(NodeError { code: err["code"].as_i64(), text: format!("{method}: {err}") }.into());
    }
    if status >= 400 {
        return Err(Transient(format!("{method}: HTTP {status}")).into());
    }
    Ok(v["result"].clone())
}

/// One call on one source within `t`, whatever [`source_timeout`] or the agent's own limit is: a
/// role's own limit for a slow read it cannot do without (the front watcher's `eth_getProof`, which
/// a proof RPC serves only for about a minute after each new game). The thread's limit is restored
/// after, so no other call changes.
pub fn call_within(url: &str, method: &str, params: Value, t: Duration) -> Result<Value> {
    bounded(t, || call(url, method, params))
}

/// One call on the first source that answers (single-source reads and sends; never where
/// several sources must agree): `urls` in order, those resting after a recent transient failure
/// last, moving on only after a [`Transient`] failure. The node's own error ends it.
pub fn call_failover(urls: &[&str], method: &str, params: Value) -> Result<Value> {
    if urls.len() <= 1 {
        return call(urls.first().copied().unwrap_or_default(), method, params);
    }
    let (fresh, rest): (Vec<&str>, Vec<&str>) = urls.iter().partition(|u| !resting(u));
    let mut last = None;
    for u in fresh.into_iter().chain(rest) {
        match call(u, method, params.clone()) {
            Err(e) if is_transient(&e) => last = Some(e),
            r => return r,
        }
    }
    Err(last.expect("at least one source"))
}

/// A send's node error that means this very transaction is already in the pool.
fn already_known(e: &NodeError) -> bool {
    let t = e.text.to_ascii_lowercase();
    ["already known", "known transaction", "alreadyknown", "already imported", "already exists"].iter().any(|k| t.contains(k))
}

fn nonce_too_low(e: &NodeError) -> bool {
    let t = e.text.to_ascii_lowercase();
    t.contains("nonce too low") || t.contains("noncetoolow")
}

/// The node answered with a JSON-RPC error object: its own verdict, not a lost reply.
#[derive(Debug)]
pub struct NodeError {
    pub code: Option<i64>,
    text: String,
}

impl std::fmt::Display for NodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for NodeError {}

/// zcashd and zebrad: "No such mempool or main chain transaction" (RPC_INVALID_ADDRESS_OR_KEY).
const TX_NOT_FOUND: i64 = -5;

/// What the sources say about one transaction, before the quorum rules.
#[derive(Debug, PartialEq, Eq)]
enum TxAnswers {
    /// At least `min_agree` sources answered, and every answer is the node's own "not found".
    Missing,
    /// Some sources hold it and others say it does not exist.
    Split,
    /// Anything else: let the quorum rules decide (agreed, disagreeing, or too few answers).
    Quorum,
}

fn tx_answers<T>(answers: &[(usize, Result<T>)], min_agree: usize) -> TxAnswers {
    let found = answers.iter().filter(|(_, r)| r.is_ok()).count();
    let missing = answers.iter().filter(|(_, r)| matches!(r, Err(e) if e.downcast_ref::<NodeError>().is_some_and(|n| n.code == Some(TX_NOT_FOUND)))).count();
    if found == 0 && missing >= min_agree {
        TxAnswers::Missing
    } else if found > 0 && missing > 0 {
        TxAnswers::Split
    } else {
        TxAnswers::Quorum
    }
}

/// How a JSON-RPC call failed (src/payrec.rs must tell a rejection from a lost reply).
#[cfg(feature = "zwallet")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RpcFail {
    /// The node answered with a JSON-RPC error object.
    Node { code: i64, message: String },
    /// No usable answer: a connection error, a timeout, an HTTP error status, bad JSON.
    Transport(String),
}

#[cfg(feature = "zwallet")]
impl std::fmt::Display for RpcFail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RpcFail::Node { code, message } => write!(f, "node error {code}: {message}"),
            RpcFail::Transport(e) => write!(f, "no answer: {e}"),
        }
    }
}

/// [`call`] with the failure kind kept.
#[cfg(feature = "zwallet")]
fn call_typed(url: &str, method: &str, params: Value) -> std::result::Result<Value, RpcFail> {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let agent = if SEND_METHODS.contains(&method) { crate::net::send_agent_for(url) } else { crate::net::agent_for(url) };
    // zcashd-style servers send a JSON-RPC error with HTTP 500: read the body whatever the status.
    let mut cfg = agent.post(url).config().http_status_as_error(false);
    if let Some(p) = crate::net::proxy_override(url, SEND_METHODS.contains(&method)) {
        cfg = cfg.proxy(Some(p));
    }
    let mut resp = cfg
        .build()
        .send_json(&body)
        .map_err(|e| RpcFail::Transport(format!("{method}: {}", crate::net::redact(&e.to_string()))))?;
    let status = resp.status().as_u16();
    let v: Value = resp.body_mut().read_json().map_err(|_| RpcFail::Transport(format!("{method}: HTTP {status}, no JSON-RPC reply")))?;
    match v.get("error").filter(|e| e.is_object()) {
        Some(err) => Err(RpcFail::Node { code: err["code"].as_i64().unwrap_or(0), message: crate::net::redact(err["message"].as_str().unwrap_or("")) }),
        None => Ok(v["result"].clone()),
    }
}

// ------------------------------------------------------------------ Zcash

/// Several sources gave distinct answers (an internal record, Q3): watchers turn this into
/// a challenge (Q4), never into acceptance.
#[derive(Debug)]
pub struct Disagree(pub String);
impl std::fmt::Display for Disagree {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "sources disagree: {}", self.0)
    }
}
impl std::error::Error for Disagree {}

/// Fewer than the minimum agreement count answered (Q3).
#[derive(Debug)]
pub struct Unavailable(pub String);
impl std::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "unavailable: {}", self.0)
    }
}
impl std::error::Error for Unavailable {}

/// An answer that breaks a header rule (H1–H5): discarded, its source flagged (Q2).
#[derive(Debug)]
struct Invalid(String);
impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid: {}", self.0)
    }
}
impl std::error::Error for Invalid {}

/// `ALARM` log lines (SPEC §10), each distinct line at most once a minute.
pub fn alarm(kind: &str, detail: &str) {
    static LAST: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    let line = format!("ALARM {kind}: {detail}");
    let mut m = LAST.get_or_init(|| Mutex::new(HashMap::new())).lock().unwrap();
    if m.get(&line).is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
        m.insert(line.clone(), Instant::now());
        crate::log_line(&std::env::var("NAME").unwrap_or_else(|_| "worker".into()), &line);
    }
}

/// H6: whether headers' proof of work is checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowMode {
    Verify,
    Skip,
    /// Verify iff the agreed block 0 is Zcash mainnet's or testnet's genesis.
    Auto,
}

const MAINNET_GENESIS: &str = "00040fe8ec8471911baa1db1266ea15dd06b4a8a5c453883c000b031973dce08";
const TESTNET_GENESIS: &str = "05a60a92d99d85997cce3b87616c089f6124d7342af37106edc76126334a2c38";

/// One or more zcashd/zebrad JSON-RPC sources with quorum reads (SPEC §3). With one source it
/// behaves as a plain client. Wallet calls (`send_raw`, `generate`, UTXOs, tree states) go to
/// the first source only.
pub struct Zcash {
    /// The first source (wallet calls and `ZCASH_WALLET_RPC` defaults).
    pub url: String,
    urls: Vec<String>,
    min_agree: usize,
    pow_mode: PowMode,
    pow_limit: Option<U256>,
    pow: OnceLock<(bool, Option<U256>)>,
    /// Headers by block hash (a hash names one header forever, so reorgs can't stale it).
    headers: Mutex<HashMap<B256, Header>>,
}

/// Most headers kept in `Zcash::headers` before it is cleared.
const HEADER_CACHE: usize = 8192;

/// Display-order hex (as zebrad prints it) → bytes32. This is the sim's canonical encoding
/// for block hashes and tree roots on the EVM side.
pub fn display_hex_to_b256(s: &str) -> Result<B256> {
    s.parse::<B256>().map_err(|e| anyhow!("bad hash {s}: {e}"))
}

/// The answers of every source, reduced by Q2/Q3: the agreed value, or a `Disagree` /
/// `Unavailable` error. `project` is what must agree (e.g. a tx's height and outputs, not its
/// confirmations); the first answer with the agreed projection is returned.
fn quorum<T, K: PartialEq + std::fmt::Debug>(what: &str, min_agree: usize, answers: Vec<(usize, Result<T>)>, project: impl Fn(&T) -> K) -> Result<T> {
    let (mut ok, mut invalid, mut last_err) = (Vec::<(usize, T)>::new(), 0usize, None::<String>);
    for (i, a) in answers {
        match a {
            Ok(v) => ok.push((i, v)),
            Err(e) => {
                if let Some(inv) = e.downcast_ref::<Invalid>() {
                    invalid += 1;
                    alarm("source invalid", &format!("zcash[{i}]: {}", inv.0));
                }
                last_err = Some(crate::net::redact(&e.to_string()));
            }
        }
    }
    if invalid > 0 && ok.is_empty() {
        return Err(Disagree(format!("{what}: only invalid answers")).into());
    }
    if let Some((_, first)) = ok.first() {
        let k0 = project(first);
        let split: Vec<usize> = ok.iter().filter(|(_, v)| project(v) != k0).map(|(i, _)| *i).collect();
        if !split.is_empty() {
            let agree: Vec<usize> = ok.iter().filter(|(_, v)| project(v) == k0).map(|(i, _)| *i).collect();
            alarm("zcash sources disagree", &format!("{what}: sources {agree:?} vs {split:?}"));
            return Err(Disagree(what.to_string()).into());
        }
    }
    if ok.len() < min_agree {
        let why = last_err.map(|e| format!(" (last error: {e})")).unwrap_or_default();
        return Err(Unavailable(format!("{what}: {} of {min_agree} sources answered{why}", ok.len())).into());
    }
    Ok(ok.swap_remove(0).1)
}

/// A header parsed from its bytes (H1, H2): (hash, prev, bits, time), with H4/H5 when `pow`.
pub fn parse_header(raw: &[u8], pow: Option<Option<U256>>) -> Result<Header> {
    use sha2::{Digest, Sha256};
    let bad = |m: String| -> anyhow::Error { Invalid(m).into() };
    if raw.len() < 143 {
        return Err(bad("short header".into()));
    }
    let (n, at) = match raw[140] {
        0xfd => (u16::from_le_bytes([raw[141], raw[142]]) as usize, 143),
        b if b < 0xfd => (b as usize, 141),
        _ => return Err(bad("bad solution size".into())),
    };
    if raw.len() < at + n {
        return Err(bad("short solution".into()));
    }
    let bytes = &raw[..at + n];
    let digest: [u8; 32] = Sha256::digest(Sha256::digest(bytes)).into();
    let mut display = digest;
    display.reverse();
    let mut prev = [0u8; 32];
    prev.copy_from_slice(&raw[4..36]);
    prev.reverse();
    let time = u32::from_le_bytes(raw[100..104].try_into().unwrap()) as u64;
    let bits = u32::from_le_bytes(raw[104..108].try_into().unwrap());
    if let Some(limit) = pow {
        let target = crate::chainwork::compact_target(bits).filter(|t| !t.is_zero()).ok_or_else(|| bad(format!("bits {bits:#010x} invalid")))?;
        if limit.is_some_and(|l| target > l) {
            return Err(bad(format!("target of bits {bits:#010x} above the pow limit")));
        }
        if U256::from_le_bytes(digest) > target {
            return Err(bad("header hash above its target".into()));
        }
        if equihash::is_valid_solution(200, 9, &raw[..108], &raw[108..140], &raw[at..at + n]).is_err() {
            return Err(bad("invalid Equihash (200,9) solution".into()));
        }
    }
    Ok(Header { hash: B256::from(display), prev: B256::from(prev), bits, time })
}

impl Zcash {
    pub fn new(url: String) -> Self {
        Self::multi(vec![url], 1, PowMode::Auto, None)
    }

    pub fn multi(urls: Vec<String>, min_agree: usize, pow_mode: PowMode, pow_limit: Option<U256>) -> Self {
        assert!(!urls.is_empty(), "no Zcash sources");
        let min_agree = min_agree.clamp(1, urls.len());
        Self { url: urls[0].clone(), urls, min_agree, pow_mode, pow_limit, pow: OnceLock::new(), headers: Mutex::new(HashMap::new()) }
    }

    /// ZEBRA_RPCS (comma-separated; else ZEBRA_RPC), ZCASH_MIN_AGREE (default 1 for one source,
    /// else 2), ZCASH_POW (verify | skip | auto, default auto), ZCASH_POW_LIMIT (hex target).
    pub fn from_env() -> Result<Self> {
        Self::from_vars(|k| std::env::var(k).ok())
    }

    /// [`Zcash::from_env`] with the variables read through `var` (tests pass their own).
    pub fn from_vars(var: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let list = var("ZEBRA_RPCS").or_else(|| var("ZEBRA_RPC")).unwrap_or_else(|| "http://127.0.0.1:18232".into());
        let urls: Vec<String> = list.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        anyhow::ensure!(!urls.is_empty(), "ZEBRA_RPCS is empty");
        let min = match var("ZCASH_MIN_AGREE") {
            Some(v) => v.parse().context("ZCASH_MIN_AGREE")?,
            None => if urls.len() == 1 { 1 } else { 2 },
        };
        let pow = match var("ZCASH_POW").as_deref() {
            Some("verify") => PowMode::Verify,
            Some("skip") => PowMode::Skip,
            Some("auto") | None => PowMode::Auto,
            Some(o) => bail!("ZCASH_POW must be verify, skip or auto, not {o}"),
        };
        let limit = match var("ZCASH_POW_LIMIT") {
            Some(v) => Some(U256::from_str_radix(v.trim_start_matches("0x"), 16).context("ZCASH_POW_LIMIT")?),
            None => None,
        };
        Ok(Self::multi(urls, min, pow, limit))
    }

    pub fn sources(&self) -> usize {
        self.urls.len()
    }

    pub fn min_agree(&self) -> usize {
        self.min_agree
    }

    /// Every source at once (E2e), each within [`source_timeout`].
    fn ask<T: Send>(&self, f: impl Fn(&str) -> Result<T> + Sync) -> Vec<(usize, Result<T>)> {
        let urls: Vec<&str> = self.urls.iter().map(String::as_str).collect();
        each_source(&urls, f)
    }

    /// H6: (check PoW?, pow limit).
    pub fn pow(&self) -> Result<(bool, Option<U256>)> {
        if let Some(p) = self.pow.get() {
            return Ok(*p);
        }
        let p = match self.pow_mode {
            PowMode::Skip => (false, None),
            PowMode::Verify => (true, Some(self.pow_limit.unwrap_or(U256::from(0x0007_ffffu64) << 224))),
            PowMode::Auto => {
                let g = format!("{:x}", self.block_hash(0)?);
                match g.as_str() {
                    MAINNET_GENESIS => (true, Some(self.pow_limit.unwrap_or(U256::from(0x0007_ffffu64) << 224))),
                    // The public testnet and the private testnet p00rpriv share this genesis with
                    // different limits: only ZCASH_POW_LIMIT bounds the target here.
                    TESTNET_GENESIS => (true, self.pow_limit),
                    _ => (false, None),
                }
            }
        };
        let _ = self.pow.set(p);
        Ok(p)
    }

    /// Q5: the `min_agree`-th highest tip among the sources that answer.
    pub fn tip(&self) -> Result<u32> {
        let mut tips: Vec<u32> = self
            .ask(|u| Ok(call(u, "getblockcount", json!([]))?.as_u64().context("height")? as u32))
            .into_iter()
            .filter_map(|(_, r)| r.ok())
            .collect();
        tips.sort_unstable_by(|a, b| b.cmp(a));
        tips.get(self.min_agree - 1).copied().ok_or_else(|| Unavailable(format!("tip: {} of {} sources answered", tips.len(), self.min_agree)).into())
    }
    pub fn block_hash(&self, h: u32) -> Result<B256> {
        let a = self.ask(|u| display_hex_to_b256(call(u, "getblockhash", json!([h]))?.as_str().context("hash")?));
        quorum(&format!("hash({h})"), self.min_agree, a, |v| *v)
    }
    /// Ironwood note-commitment tree root after block `h`.
    pub fn ironwood_root(&self, h: u32) -> Result<B256> {
        let a = self.ask(|u| {
            let v = call(u, "z_gettreestate", json!([h.to_string()]))?;
            display_hex_to_b256(v["ironwood"]["commitments"]["finalRoot"].as_str().context("z_gettreestate has no ironwood.commitments.finalRoot")?)
        });
        quorum(&format!("root({h})"), self.min_agree, a, |v| *v)
    }
    #[cfg(feature = "zwallet")]
    /// `z_gettreestate` after block `h`: the serialized Ironwood note-commitment tree
    /// (`ironwood.commitments.finalState`, the legacy `CommitmentTree` encoding) and its root as
    /// zebrad prints it (`finalRoot`).
    pub fn ironwood_tree_state(&self, h: u32) -> Result<(Vec<u8>, String)> {
        let v = call(&self.url, "z_gettreestate", json!([h.to_string()]))?;
        let c = &v["ironwood"]["commitments"];
        let state = c["finalState"].as_str().context("z_gettreestate has no ironwood.commitments.finalState")?;
        let root = c["finalRoot"].as_str().context("z_gettreestate has no ironwood.commitments.finalRoot")?;
        Ok((alloy_primitives::hex::decode(state).context("finalState hex")?, root.to_string()))
    }
    /// The txids of block `h`, in block order (T7).
    pub fn block_txids(&self, h: u32) -> Result<Vec<String>> {
        let a = self.ask(|u| {
            let v = call(u, "getblock", json!([h.to_string(), 1]))?;
            v["tx"].as_array().context("getblock tx")?.iter().map(|t| t.as_str().map(str::to_string).context("txid")).collect::<Result<Vec<_>>>()
        });
        quorum(&format!("txids({h})"), self.min_agree, a, |v| v.clone())
    }
    pub fn generate(&self, n: u32) -> Result<()> {
        call(&self.url, "generate", json!([n]))?;
        Ok(())
    }
    /// The verbose transaction; sources must agree on its height and outputs (not on fields
    /// like `confirmations`, which move with each source's tip).
    #[cfg_attr(not(feature = "zwallet"), allow(dead_code))]
    pub fn raw_tx(&self, txid: &str) -> Result<Value> {
        let a = self.ask(|u| call(u, "getrawtransaction", json!([txid, 1])));
        let project = |v: &Value| -> String {
            let outs: Vec<Value> = v["vout"].as_array().map(|o| o.iter().map(|x| json!([x["valueZat"], x["scriptPubKey"]["addresses"], x["scriptPubKey"]["hex"]])).collect()).unwrap_or_default();
            json!([v["height"], outs]).to_string()
        };
        quorum(&format!("tx({})", &txid[..txid.len().min(16)]), self.min_agree, a, project)
    }
    /// [`Zcash::raw_tx`] for a judge: `Ok(None)` only when the sources' own answer is "no such
    /// transaction" (code -5 from at least `min_agree` of them, and none holding it). A timeout,
    /// a busy node or any other error is [`Unavailable`], never "not found"; sources that
    /// split between "exists" and "not found" are a [`Disagree`].
    pub fn find_tx(&self, txid: &str) -> Result<Option<Value>> {
        let what = format!("tx({})", &txid[..txid.len().min(16)]);
        let a = self.ask(|u| call(u, "getrawtransaction", json!([txid, 1])));
        match tx_answers(&a, self.min_agree) {
            TxAnswers::Missing => return Ok(None),
            TxAnswers::Split => {
                alarm("zcash sources disagree", &format!("{what}: some sources hold it, others say it does not exist"));
                return Err(Disagree(what).into());
            }
            TxAnswers::Quorum => {}
        }
        let project = |v: &Value| -> String {
            let outs: Vec<Value> = v["vout"].as_array().map(|o| o.iter().map(|x| json!([x["valueZat"], x["scriptPubKey"]["addresses"], x["scriptPubKey"]["hex"]])).collect()).unwrap_or_default();
            json!([v["height"], outs]).to_string()
        };
        quorum(&what, self.min_agree, a, project).map(Some)
    }
    #[cfg(feature = "zwallet")]
    /// `sendrawtransaction` on this node only, telling an answer from no answer: a JSON-RPC error
    /// object is the node's verdict ([`RpcFail::Node`]); anything else, including an HTTP error
    /// status, is [`RpcFail::Transport`] (the outcome is unknown).
    pub fn broadcast_typed(&self, hex: &str) -> std::result::Result<String, RpcFail> {
        call_typed(&self.url, "sendrawtransaction", json!([hex]))?.as_str().map(str::to_string).ok_or_else(|| RpcFail::Transport("sendrawtransaction: no txid in the reply".into()))
    }
    #[cfg(feature = "zwallet")]
    /// `getrawtransaction <txid> 1` on this node only. `Ok(None)` is a definite "not in the
    /// mempool or the chain" (code -5); an RPC or transport error is an error, never "not found".
    pub fn lookup_tx(&self, txid: &str) -> std::result::Result<Option<Value>, RpcFail> {
        match call_typed(&self.url, "getrawtransaction", json!([txid, 1])) {
            Ok(v) => Ok(Some(v)),
            Err(RpcFail::Node { code: -5, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }
    #[cfg(feature = "zwallet")]
    /// This node's `getblockchaininfo`: chain name, height, consensus branch ids.
    pub fn chain_info(&self) -> Result<Value> {
        call(&self.url, "getblockchaininfo", json!([]))
    }
    #[cfg(feature = "zwallet")]
    /// Mined (not mempool) outputs to `taddr` that are unspent on the best chain.
    pub fn address_utxos(&self, taddr: &str) -> Result<Vec<Value>> {
        let v = call(&self.url, "getaddressutxos", json!([{"addresses": [taddr]}]))?;
        Ok(v.as_array().context("getaddressutxos")?.clone())
    }
    #[cfg(feature = "zwallet")]
    /// Whether any mined transaction up to `tip` pays or spends from `taddr` (`getaddresstxids`).
    /// zsweep never reuses a ZIP 320 ephemeral address the chain has seen.
    pub fn address_has_history(&self, taddr: &str, tip: u32) -> Result<bool> {
        let v = call(&self.url, "getaddresstxids", json!([{"addresses": [taddr], "start": 1, "end": tip.max(1)}]))?;
        Ok(!v.as_array().context("getaddresstxids")?.is_empty())
    }
    #[cfg(feature = "zwallet")]
    /// The verbose mempool transactions; one that leaves the mempool meanwhile is skipped.
    fn mempool_txs(&self) -> Result<Vec<Value>> {
        let ids = call(&self.url, "getrawmempool", json!([]))?;
        Ok(ids.as_array().context("getrawmempool")?.iter().filter_map(Value::as_str).filter_map(|id| call(&self.url, "getrawtransaction", json!([id, 1])).ok()).collect())
    }
    #[cfg(feature = "zwallet")]
    /// How many mempool transactions spend one of `outpoints` (txid, output index): zsweep
    /// refuses while one is pending.
    pub fn mempool_spends(&self, outpoints: &std::collections::HashSet<(String, u32)>) -> Result<usize> {
        Ok(self
            .mempool_txs()?
            .iter()
            .filter(|tx| tx["vin"].as_array().is_some_and(|vin| vin.iter().any(|i| i["txid"].as_str().zip(i["vout"].as_u64()).is_some_and(|(t, o)| outpoints.contains(&(t.to_string(), o as u32))))))
            .count())
    }
    #[cfg(feature = "zwallet")]
    /// The addresses among `taddrs` that a mempool transaction pays.
    pub fn mempool_pays(&self, taddrs: &std::collections::HashSet<String>) -> Result<std::collections::HashSet<String>> {
        let mut paid = std::collections::HashSet::new();
        for tx in self.mempool_txs()? {
            for o in tx["vout"].as_array().into_iter().flatten() {
                for a in o["scriptPubKey"]["addresses"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                    if taddrs.contains(a) {
                        paid.insert(a.to_string());
                    }
                }
            }
        }
        Ok(paid)
    }
    #[cfg(feature = "zwallet")]
    pub fn send_raw(&self, hex: &str) -> Result<String> {
        Ok(call(&self.url, "sendrawtransaction", json!([hex]))?.as_str().context("txid")?.to_string())
    }
    /// One source's header at `h`, from its bytes (`getblockheader <hash> false`, else the start
    /// of `getblock <hash> 0`), checked against the hash that source names (H1) and, per H6,
    /// its proof of work.
    fn header_from(&self, url: &str, h: u32, pow: Option<Option<U256>>) -> Result<Header> {
        let hash = display_hex_to_b256(call(url, "getblockhash", json!([h]))?.as_str().context("hash")?)?;
        if let Some(hd) = self.headers.lock().unwrap().get(&hash) {
            return Ok(*hd);
        }
        let hex = format!("{hash:x}");
        let raw = match call(url, "getblockheader", json!([hex, false])) {
            Ok(v) => v,
            Err(_) => call(url, "getblock", json!([hex, 0]))?,
        };
        let raw = alloy_primitives::hex::decode(raw.as_str().context("raw header")?).context("raw header hex")?;
        let hd = parse_header(&raw, pow)?;
        if hd.hash != hash {
            return Err(Invalid(format!("header at {h} hashes to {}, the source named {hash}", hd.hash)).into());
        }
        let mut c = self.headers.lock().unwrap();
        if c.len() >= HEADER_CACHE {
            c.clear();
        }
        c.insert(hash, hd);
        Ok(hd)
    }
    /// The best chain's header at `h`: hash, parent, compact target and time, parsed from the
    /// header bytes and agreed by the sources (SPEC H1–H6, Q2–Q3).
    pub fn header(&self, h: u32) -> Result<Header> {
        let (on, limit) = self.pow()?;
        let pow = on.then_some(limit);
        let a = self.ask(|u| self.header_from(u, h, pow));
        quorum(&format!("header({h})"), self.min_agree, a, |v| *v)
    }
    /// Best-chain headers at heights `from..=to` (empty if `from > to`).
    pub fn headers(&self, from: u32, to: u32) -> Result<Vec<Header>> {
        (from..=to).map(|h| self.header(h)).collect()
    }
    /// Cumulative chain work at `h`: the node's `chainwork` if it reports one, else the sum of
    /// every header's work from the genesis block (`GENESIS_CHAINWORK` for a deploy).
    pub fn chain_work_at(&self, h: u32) -> Result<U256> {
        let hex = format!("{:x}", self.block_hash(h)?);
        if let Ok(v) = call(&self.url, "getblockheader", json!([hex, true]))
            && let Some(w) = v["chainwork"].as_str()
        {
            return U256::from_str_radix(w.trim_start_matches("0x"), 16).with_context(|| format!("bad chainwork {w}"));
        }
        let mut sum = U256::ZERO;
        for i in 0..=h {
            sum += crate::chainwork::block_work(self.header(i)?.bits);
        }
        Ok(sum)
    }
    /// True iff (height, hash, root) is on this node's best chain.
    pub fn checkpoint_is_true(&self, h: u32, hash: B256, root: B256) -> Result<bool> {
        if h > self.tip()? {
            return Ok(false);
        }
        Ok(self.block_hash(h)? == hash && self.ironwood_root(h)? == root)
    }
}

// ------------------------------------------------------------------ EVM

/// Who signs EVM transactions.
pub enum Signer {
    /// An unlocked dev account of the node (`eth_accounts[i]`): anvil in the sim.
    Dev(usize),
    /// A local hot key (keystore file). The node only ever sees signed transactions.
    Key(HotKey),
    /// No signer: views only (`report` against a chain without dev accounts). Sends fail.
    ReadOnly(Address),
}

pub struct Evm {
    pub url: String,
    pub from: Address,
    key: Option<HotKey>,
    read_only: bool,
    /// Simulate (estimate gas, check the budget) but never broadcast.
    pub dry_run: bool,
    pub budget: Option<Arc<Budget>>,
    chain: OnceLock<u64>,
    /// Refuse to pay more than this per gas unit (`MAX_FEE_GWEI`).
    max_fee: Option<u128>,
    /// The most priority fee a send pays per gas (`MAX_TIP_WEI`); unset, the node's suggestion.
    /// anvil suggests a fixed 1 gwei whatever its base fee (which falls to 7 wei on empty blocks).
    max_tip: Option<u128>,
    /// A15: the most priority fee a send pays while set (the escrow's tip allowance A, which is
    /// all its L1 fee cap pays back over the base fee); the 1 gwei fallback is capped too.
    /// Estimates then carry the fee fields, so the cap sees a real gas price.
    pub tip_cap: Cell<Option<u128>>,
    tx_timeout: Duration,
    /// Re-sign a pipelined transaction with higher fees after it waited this long
    /// (TX_REPLACE_SECS, default 30).
    replace_after: Duration,
    /// Gas budget already held by the caller that the next send may draw on (and leaves the
    /// unused rest in). See `Ctx::send_from_hold`.
    pub gas_credit: Cell<u128>,
    /// Gas added over `eth_estimateGas` (GAS_HEADROOM, default 150k).
    gas_headroom: u64,
    /// More EVM sources (EVM_RPCS after the first; an internal record §3), cross-checked
    /// while a block is pinned (`pin`, the watcher's rounds).
    extra: Vec<String>,
    min_agree: usize,
    /// Q6: the block every source is read at this round.
    pinned: Cell<Option<u64>>,
    /// Each source's head at the last `pin` (primary first).
    heads: RefCell<Vec<Option<u64>>>,
    /// Views on which the sources disagreed so far (Q4: the watcher challenges the item).
    disputes: Cell<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub struct Log {
    pub address: Address,
    pub topics: Vec<B256>,
    pub data: Vec<u8>,
    pub block: u64,
    pub tx: B256,
    pub index: u64,
}

fn hex_u64(v: &Value) -> Result<u64> {
    let s = v.as_str().context("not a hex string")?;
    Ok(u64::from_str_radix(s.trim_start_matches("0x"), 16)?)
}

fn hex_u128(v: &Value) -> Result<u128> {
    let s = v.as_str().context("not a hex string")?;
    Ok(u128::from_str_radix(s.trim_start_matches("0x"), 16)?)
}

/// The fees a send sets, (max priority fee, max fee) per gas, from the latest `base` fee and the
/// node's suggested tip: the tip is the node's, at most `MAX_TIP_WEI` (`max_tip`) and the A15
/// allowance (`tip_cap`); the max fee is twice the base fee plus the tip, at most
/// `MAX_FEE_GWEI` (`max_fee_cap`).
pub(crate) fn fee_fields(base: u128, node_tip: u128, tip_cap: Option<u128>, max_tip: Option<u128>, max_fee_cap: Option<u128>) -> Result<(u128, u128)> {
    let mut tip = node_tip;
    for cap in [tip_cap, max_tip].into_iter().flatten() {
        tip = tip.min(cap);
    }
    let mut max_fee = base * 2 + tip;
    if let Some(cap) = max_fee_cap {
        if base > cap {
            bail!("base fee {base} wei is above MAX_FEE_GWEI; not sending");
        }
        max_fee = max_fee.min(cap);
        tip = tip.min(max_fee - base);
    }
    Ok((tip, max_fee))
}

/// What the chain charges per gas for a transaction with these fields at `base` (EIP-1559):
/// `min(max fee, base + tip)`.
pub(crate) fn paid_per_gas(base: u128, tip: u128, max_fee: u128) -> u128 {
    max_fee.min(base.saturating_add(tip))
}

impl Evm {
    pub fn new(url: String, signer: Signer) -> Result<Self> {
        let read_only = matches!(signer, Signer::ReadOnly(_));
        let (from, key) = match signer {
            Signer::Dev(i) => {
                let accts = call(&url, "eth_accounts", json!([]))?;
                let from: Address = accts.get(i).and_then(Value::as_str).context("account index out of range (no dev accounts on this node? set KEYSTORE)")?.parse()?;
                (from, None)
            }
            Signer::Key(k) => (k.address, Some(k)),
            Signer::ReadOnly(a) => (a, None),
        };
        let max_fee = match std::env::var("MAX_FEE_GWEI") {
            Ok(g) => Some(crate::budget::parse_units(&g, 9).context("MAX_FEE_GWEI")?),
            Err(_) => None,
        };
        let max_tip = match std::env::var("MAX_TIP_WEI") {
            Ok(w) if !w.trim().is_empty() => Some(w.trim().parse::<u128>().context("MAX_TIP_WEI: wei, a whole number")?),
            _ => None,
        };
        let gas_headroom = std::env::var("GAS_HEADROOM").ok().and_then(|g| g.parse().ok()).unwrap_or(150_000);
        let tx_timeout = Duration::from_secs(std::env::var("TX_TIMEOUT").ok().and_then(|t| t.parse().ok()).unwrap_or(if key.is_some() { 180 } else { 10 }));
        let replace_after = Duration::from_secs(std::env::var("TX_REPLACE_SECS").ok().and_then(|t| t.parse().ok()).unwrap_or(30).max(1));
        Ok(Self {
            url,
            from,
            key,
            read_only,
            dry_run: false,
            budget: None,
            chain: OnceLock::new(),
            max_fee,
            max_tip,
            tip_cap: Cell::new(None),
            tx_timeout,
            replace_after,
            gas_credit: Cell::new(0),
            gas_headroom,
            extra: vec![],
            min_agree: 1,
            pinned: Cell::new(None),
            heads: RefCell::new(vec![]),
            disputes: Cell::new(0),
        })
    }

    /// Cross-check reads against more sources (SPEC §3): `extra` after the primary, with
    /// `min_agree` of them needed for a pinned block.
    pub fn set_sources(&mut self, extra: Vec<String>, min_agree: usize) {
        self.min_agree = min_agree.clamp(1, extra.len() + 1);
        self.extra = extra;
    }

    pub fn sources(&self) -> usize {
        1 + self.extra.len()
    }

    /// `eth_chainId` from every source at once (primary first), each answer kept apart: the swap
    /// desk checks that each Base mainnet RPC is chain 8453 before it reads a feed there.
    pub fn chain_id_each(&self) -> Vec<Option<u64>> {
        each_source(&self.urls(), |u| hex_u64(&call(u, "eth_chainId", json!([]))?)).into_iter().map(|(_, r)| r.ok()).collect()
    }

    fn all_urls(&self) -> impl Iterator<Item = &String> {
        std::iter::once(&self.url).chain(self.extra.iter())
    }

    fn urls(&self) -> Vec<&str> {
        self.all_urls().map(String::as_str).collect()
    }

    /// Every source's head, read at once (None: no answer in time); while fewer than
    /// `min_agree` answered, the failed sources are asked again on fresh circuits.
    fn heads_now(&self) -> Vec<Option<u64>> {
        let urls = self.urls();
        let all: Vec<usize> = (0..urls.len()).collect();
        each_source_until(&urls, &all, &[], self.min_agree, |u| hex_u64(&call(u, "eth_blockNumber", json!([]))?)).into_iter().map(|(_, r)| r.ok()).collect()
    }

    /// Several views at once (E2e: a watcher's round reads every live fill and checkpoint),
    /// each as [`Evm::call`] reads it, with whether its sources split (Q4). The splits are
    /// raised (alarm, dispute count) here, on the caller's thread.
    pub fn call_many(&self, reqs: &[(Address, Vec<u8>)]) -> Vec<(Result<Vec<u8>>, bool)> {
        const WIDTH: usize = 8;
        let from = self.from;
        let Some(b) = self.pinned.get().filter(|_| !self.extra.is_empty()) else {
            let urls = self.urls();
            return par_map(reqs, WIDTH, |(to, data)| {
                let r = call_failover(&urls, "eth_call", json!([{"from": from, "to": to, "data": Bytes::copy_from_slice(data)}, "latest"]))
                    .and_then(|v| Ok(v.as_str().context("call result")?.parse::<Bytes>()?.to_vec()));
                (r, false)
            });
        };
        let heads = self.heads.borrow().clone();
        let urls = self.urls();
        let out = par_map(reqs, WIDTH, |(to, data)| pinned_read(&urls, &heads, from, b, *to, data));
        out.into_iter()
            .zip(reqs)
            .map(|(r, (_, data))| match r {
                Ok((v, first_i, split)) => {
                    let disputed = !split.is_empty();
                    if disputed {
                        self.raise_split(data, b, first_i, &split);
                    }
                    (Ok(v), disputed)
                }
                Err(e) => (Err(e), false),
            })
            .collect()
    }

    fn raise_split(&self, data: &[u8], b: u64, first_i: usize, split: &[usize]) {
        let sel = data.get(..4).map(alloy_primitives::hex::encode).unwrap_or_default();
        crate::rpc::alarm("evm sources disagree", &format!("eth_call 0x{sel} at block {b}: sources {split:?} differ from source {first_i}"));
        self.disputes.set(self.disputes.get() + 1);
    }

    /// Q6: pins this round's block, the `min_agree`-th highest head, and flags stale sources
    /// (more than EVM_MAX_LAG, default 64, blocks behind). A no-op with one source.
    pub fn pin(&self) -> Result<()> {
        if self.extra.is_empty() {
            return Ok(());
        }
        let heads = self.heads_now();
        let mut hs: Vec<u64> = heads.iter().flatten().copied().collect();
        hs.sort_unstable_by(|a, b| b.cmp(a));
        let max_lag: u64 = std::env::var("EVM_MAX_LAG").ok().and_then(|v| v.parse().ok()).unwrap_or(64);
        if let Some(top) = hs.first() {
            for (i, h) in heads.iter().enumerate() {
                if let Some(h) = h
                    && top - h > max_lag
                {
                    crate::rpc::alarm("source stale", &format!("evm[{i}] is {} blocks behind", top - h));
                }
            }
        }
        let b = *hs.get(self.min_agree - 1).ok_or_else(|| Unavailable(format!("evm heads: {} of {} sources answered", hs.len(), self.min_agree)))?;
        self.pinned.set(Some(b));
        *self.heads.borrow_mut() = heads;
        Ok(())
    }

    /// How many views the sources disagreed on so far (Q4).
    pub fn disputes(&self) -> u64 {
        self.disputes.get()
    }

    /// `r ‖ s ‖ v` (v = 27/28) over a 32-byte prehash with the local hot key (dev accounts
    /// can't: their key lives in the node).
    pub fn sign_hash(&self, h: B256) -> Result<[u8; 65]> {
        let key = self.key.as_ref().context("signing needs a local hot key (KEYSTORE)")?;
        crate::ticket::sign(key, h)
    }

    /// `eth_estimateGas` for a call from the hot account (an executor's cost model).
    pub fn estimate(&self, to: Address, data: &[u8], value: U256) -> Result<u64> {
        let mut req = json!({"from": self.from, "to": to, "data": Bytes::copy_from_slice(data), "value": format!("{value:#x}")});
        if self.tip_cap.get().is_some() {
            let (tip, max_fee) = self.fees()?;
            req["maxFeePerGas"] = json!(format!("{max_fee:#x}"));
            req["maxPriorityFeePerGas"] = json!(format!("{tip:#x}"));
        }
        hex_u64(&self.rpc("eth_estimateGas", json!([req]))?)
    }

    pub fn chain_id(&self) -> Result<u64> {
        if let Some(c) = self.chain.get() {
            return Ok(*c);
        }
        let c = hex_u64(&self.rpc("eth_chainId", json!([]))?)?;
        let _ = self.chain.set(c);
        Ok(c)
    }
    pub fn block_number(&self) -> Result<u64> {
        // Q6: with several sources, the round's pinned block (what `min_agree` of them have).
        if let Some(b) = self.pinned.get().filter(|_| !self.extra.is_empty()) {
            return Ok(b);
        }
        hex_u64(&self.rpc("eth_blockNumber", json!([]))?)
    }
    pub fn timestamp(&self) -> Result<u64> {
        let b = self.rpc("eth_getBlockByNumber", json!(["latest", false]))?;
        hex_u64(&b["timestamp"])
    }
    /// Block `n`'s timestamp (the swap desk checks a payment's time against its quote).
    pub fn block_timestamp(&self, n: u64) -> Result<u64> {
        let b = self.rpc("eth_getBlockByNumber", json!([format!("{n:#x}"), false]))?;
        hex_u64(&b["timestamp"])
    }
    /// The lowest `block.number` a transaction sent now executes in (src/challenge.rs): the head
    /// + 1, or the head's `l1BlockNumber` where the node reports one (Arbitrum: `block.number`
    /// is L1's, shared by many L2 blocks). Read live, never at the pinned block.
    pub fn reveal_floor(&self) -> Result<u64> {
        let b = self.rpc("eth_getBlockByNumber", json!(["latest", false]))?;
        let l1 = b.get("l1BlockNumber").filter(|v| v.is_string()).map(hex_u64).transpose()?;
        Ok(crate::challenge::reveal_floor(hex_u64(&b["number"])?, l1))
    }
    /// The seed of our challenge salts (src/challenge.rs): a one-way subkey of the keystore's
    /// store secret (PQ5), so a restarted worker derives the same salts; a random per-process
    /// seed for dev accounts.
    pub fn salt_seed(&self) -> [u8; 32] {
        static DEV: OnceLock<[u8; 32]> = OnceLock::new();
        match &self.key {
            Some(k) => *k.salt_seed(),
            None => *DEV.get_or_init(|| {
                let mut b = [0u8; 32];
                getrandom::getrandom(&mut b).expect("os rng");
                b
            }),
        }
    }
    pub fn balance(&self, who: Address) -> Result<U256> {
        let v = self.rpc("eth_getBalance", json!([who, "latest"]))?;
        Ok(v.as_str().context("balance")?.parse()?)
    }
    pub fn call(&self, to: Address, data: Vec<u8>) -> Result<Vec<u8>> {
        let Some(b) = self.pinned.get().filter(|_| !self.extra.is_empty()) else {
            let v = self.rpc("eth_call", json!([{"from": self.from, "to": to, "data": Bytes::from(data)}, "latest"]))?;
            return Ok(v.as_str().context("call result")?.parse::<Bytes>()?.to_vec());
        };
        // Q6: every source with the pinned block answers at it; a split is a dispute (Q4), and
        // the first answer (the primary's when it is up) is returned, so a dead or lying source
        // never stops the watcher: the item is challenged instead.
        // E2e: the sources are read at once, each within SOURCE_TIMEOUT_SECS.
        let heads = self.heads.borrow().clone();
        let (first, first_i, split) = pinned_read(&self.urls(), &heads, self.from, b, to, &data)?;
        if !split.is_empty() {
            self.raise_split(&data, b, first_i, &split);
        }
        Ok(first)
    }

    /// An `eth_call` at block `block` on the primary source: a reader that pins several reads of
    /// one decision to one block (the names resolver's void rule, src/nameresolver.rs).
    pub fn call_at(&self, to: Address, data: Vec<u8>, block: u64) -> Result<Vec<u8>> {
        let v = self.rpc("eth_call", json!([{"from": self.from, "to": to, "data": Bytes::from(data)}, format!("{block:#x}")]))?;
        Ok(v.as_str().context("call result")?.parse::<Bytes>()?.to_vec())
    }

    /// An `eth_call` from the hot account with `value` attached, at `latest`, on the primary
    /// source only: the pool relayer's simulation of the exact transaction it is about to send
    /// (src/poolrelay.rs). A revert comes back as an error.
    pub fn call_value(&self, to: Address, data: &[u8], value: U256) -> Result<Vec<u8>> {
        let req = json!([{"from": self.from, "to": to, "data": Bytes::copy_from_slice(data), "value": format!("{value:#x}")}, "latest"]);
        let v = self.rpc("eth_call", req)?;
        Ok(v.as_str().context("call result")?.parse::<Bytes>()?.to_vec())
    }

    /// An `eth_call` whose answer must be agreed before anyone acts on it (the successor light
    /// client's address, src/succ.rs). With several sources: every source that has the block
    /// answers at it (the round's pinned block, or the `min_agree`-th highest head when no round
    /// is pinned); fewer than `min_agree` answers is [`Unavailable`], and any two different
    /// answers are [`Disagree`]. Unlike [`Evm::call`], no answer is returned on a split. With
    /// one source there is nothing to cross-check: its answer at `latest`.
    pub fn call_agreed(&self, to: Address, data: Vec<u8>) -> Result<Vec<u8>> {
        if self.extra.is_empty() {
            return self.call(to, data);
        }
        let (b, heads) = match self.pinned.get() {
            Some(b) => (b, self.heads.borrow().clone()),
            None => {
                let heads = self.heads_now();
                let mut hs: Vec<u64> = heads.iter().flatten().copied().collect();
                hs.sort_unstable_by(|a, b| b.cmp(a));
                let b = *hs.get(self.min_agree - 1).ok_or_else(|| Unavailable(format!("evm heads: {} of {} sources answered", hs.len(), self.min_agree)))?;
                (b, heads)
            }
        };
        let req = json!([{"from": self.from, "to": to, "data": Bytes::from(data.clone())}, format!("{b:#x}")]);
        // Every source with the block, at once; while fewer than `min_agree` answered, the ones
        // that failed without the node answering (and those whose head is unknown) again, each
        // on a fresh circuit: one blocked exit no longer stops an agreement read.
        let all = call_sources(&self.urls(), &heads, b, &req, self.min_agree, true);
        let why = failures("evm", &all);
        let answers: Vec<(usize, Vec<u8>)> = all.into_iter().filter_map(|(i, r)| r.ok().map(|v| (i, v))).collect();
        let sel = data.get(..4).map(alloy_primitives::hex::encode).unwrap_or_default();
        if answers.len() < self.min_agree {
            let why = if why.is_empty() { String::new() } else { format!(" ({why})") };
            return Err(Unavailable(format!("eth_call 0x{sel} at block {b}: {} of {} sources answered{why}", answers.len(), self.min_agree)).into());
        }
        let first = &answers[0].1;
        let split: Vec<usize> = answers.iter().filter(|(_, v)| v != first).map(|(i, _)| *i).collect();
        if !split.is_empty() {
            self.disputes.set(self.disputes.get() + 1);
            return Err(Disagree(format!("eth_call 0x{sel} at block {b}: sources {split:?} differ from source {}", answers[0].0)).into());
        }
        Ok(first.clone())
    }

    /// The same `eth_call` at `latest` from every source (primary first), each answer or error
    /// kept apart: SPLIT_VERIFY pays a fill only when all of them agree (src/limits.rs).
    #[cfg_attr(not(feature = "zwallet"), allow(dead_code))]
    pub fn call_each(&self, to: Address, data: Vec<u8>) -> Vec<std::result::Result<Vec<u8>, String>> {
        let req = json!([{"from": self.from, "to": to, "data": Bytes::from(data)}, "latest"]);
        self.all_urls()
            .map(|u| {
                let v = call(u, "eth_call", req.clone()).map_err(|e| e.to_string())?;
                let s = v.as_str().ok_or("eth_call: no result")?;
                s.parse::<Bytes>().map(|b| b.to_vec()).map_err(|e| e.to_string())
            })
            .collect()
    }

    /// Sends and waits for the receipt. Reverts surface as errors: anvil estimates gas first,
    /// and the local signer always does.
    pub fn send(&self, to: Address, data: Vec<u8>, value: U256) -> Result<B256> {
        if self.read_only {
            bail!("read-only: no signer (set KEYSTORE)");
        }
        // F27: held until the send is settled; refused once a stop was asked for (src/stop.rs).
        let Some(_busy) = crate::stop::busy() else { bail!("stopping: not sent") };
        if self.key.is_some() {
            return self.send_signed(to, data, value);
        }
        if self.dry_run {
            self.rpc("eth_estimateGas", json!([{"from": self.from, "to": to, "data": Bytes::from(data), "value": format!("{value:#x}")}]))?;
            return Err(DryRun("simulated ok, not sent".into()).into());
        }
        let mut tx = json!({"from": self.from, "to": to, "data": Bytes::from(data), "value": format!("{value:#x}")});
        if self.tip_cap.get().is_some() {
            let (tip, max_fee) = self.fees()?;
            tx["maxFeePerGas"] = json!(format!("{max_fee:#x}"));
            tx["maxPriorityFeePerGas"] = json!(format!("{tip:#x}"));
        }
        // Same headroom as the signer path: anvil's own estimate is exact for the state it ran
        // on, and a transaction mined first in the same block can push a claim past it
        // (seen as ReentrancySentryOOG on a 5 KB Lane P claim).
        let est = hex_u64(&self.rpc("eth_estimateGas", json!([tx.clone()]))?)?;
        tx["gas"] = json!(format!("{:#x}", est + est / 5 + self.gas_headroom));
        let hash: B256 = call(&self.url, "eth_sendTransaction", json!([tx]))?
            .as_str()
            .context("tx hash")?
            .parse()?;
        self.wait(hash).map(|_| hash)
    }

    /// A mined transaction's receipt (null if unknown).
    #[cfg_attr(not(feature = "zwallet"), allow(dead_code))]
    pub fn receipt(&self, hash: B256) -> Result<Value> {
        self.rpc("eth_getTransactionReceipt", json!([hash]))
    }

    fn wait(&self, hash: B256) -> Result<Value> {
        let start = Instant::now();
        let mut pause = Duration::from_millis(100);
        while start.elapsed() < self.tx_timeout {
            if crate::stop::overdue() {
                bail!("stopping: gave up waiting for tx {hash}");
            }
            // A lost reply is no answer: ask again (on another source, after a fresh circuit).
            let r = match self.rpc("eth_getTransactionReceipt", json!([hash])) {
                Err(e) if is_transient(&e) => Value::Null,
                r => r?,
            };
            if !r.is_null() {
                if r["status"].as_str() != Some("0x1") {
                    bail!("tx {hash} reverted");
                }
                return Ok(r);
            }
            std::thread::sleep(pause);
            pause = (pause * 2).min(Duration::from_secs(2));
        }
        bail!("tx {hash} not mined within {}s", self.tx_timeout.as_secs())
    }

    /// The latest block's base fee per gas.
    pub fn base_fee(&self) -> Result<u128> {
        let block = self.rpc("eth_getBlockByNumber", json!(["latest", false]))?;
        hex_u128(&block["baseFeePerGas"]).context("no baseFeePerGas: not an EIP-1559 chain")
    }

    /// EIP-1559 fees: (max priority fee, max fee) per gas.
    pub fn fees(&self) -> Result<(u128, u128)> {
        self.fees_at().map(|(_, tip, max_fee)| (tip, max_fee))
    }

    /// The latest base fee and the fees a send sets now: (base fee, max priority fee, max fee).
    fn fees_at(&self) -> Result<(u128, u128, u128)> {
        let block = self.rpc("eth_getBlockByNumber", json!(["latest", false]))?;
        let base = hex_u128(&block["baseFeePerGas"]).context("no baseFeePerGas: not an EIP-1559 chain")?;
        let node_tip = self.rpc("eth_maxPriorityFeePerGas", json!([])).ok().and_then(|v| hex_u128(&v).ok()).unwrap_or(1_000_000_000);
        let (tip, max_fee) = fee_fields(base, node_tip, self.tip_cap.get(), self.max_tip, self.max_fee)?;
        Ok((base, tip, max_fee))
    }

    /// What a send pays per gas unit if it is mined now: the base fee plus its tip, at most its
    /// max fee (EIP-1559). The executor prices an intent's gas at this, not at the max fee.
    pub fn gas_price_paid(&self) -> Result<u128> {
        let (base, tip, max_fee) = self.fees_at()?;
        Ok(paid_per_gas(base, tip, max_fee))
    }

    fn send_signed(&self, to: Address, data: Vec<u8>, value: U256) -> Result<B256> {
        let key = self.key.as_ref().expect("signer");
        let mut req = json!({"from": self.from, "to": to, "data": Bytes::from(data.clone()), "value": format!("{value:#x}")});
        if self.tip_cap.get().is_some() {
            let (tip, max_fee) = self.fees()?;
            req["maxFeePerGas"] = json!(format!("{max_fee:#x}"));
            req["maxPriorityFeePerGas"] = json!(format!("{tip:#x}"));
        }
        let est = hex_u64(&self.rpc("eth_estimateGas", json!([req]))?)?;
        // Headroom over the estimate: v0.03 reward hooks need ~107k spare gas (the contracts
        // revert with HookGas below that). Unused gas is not charged.
        let gas = est + est / 5 + self.gas_headroom;
        let (tip, max_fee) = self.fees()?;
        let worst = gas as u128 * max_fee;
        if let Some(b) = &self.budget {
            // Draw on a hold the caller already has, then reserve only the rest.
            let credit = self.gas_credit.get();
            let take = credit.min(worst);
            b.reserve(Res::Gas, worst - take)?;
            self.gas_credit.set(credit - take);
        }
        let settle = |actual: u128| {
            if let Some(b) = &self.budget {
                b.settle(Res::Gas, worst, actual);
            }
        };
        if self.dry_run {
            settle(0);
            return Err(DryRun(format!("simulated ok, gas {est}, not sent")).into());
        }
        let sent = (|| -> Result<B256> {
            let nonce = hex_u64(&self.rpc("eth_getTransactionCount", json!([self.from, "pending"]))?)?;
            let tx = Tx1559 { chain_id: self.chain_id()?, nonce, max_priority_fee: tip, max_fee, gas, to, value, data };
            let raw = tx.sign(key)?;
            let hash = keccak256(&raw);
            anyhow::ensure!(self.send_raw(&raw)? == hash);
            Ok(hash)
        })();
        let hash = match sent {
            Ok(h) => h,
            Err(e) => {
                settle(0);
                return Err(e);
            }
        };
        match self.wait(hash) {
            Ok(r) => {
                settle(hex_u128(&r["gasUsed"]).unwrap_or(gas as u128) * hex_u128(&r["effectiveGasPrice"]).unwrap_or(max_fee));
                Ok(hash)
            }
            Err(e) => {
                // A revert still paid gas; a timeout may yet be mined: count the worst case.
                let r = self.rpc("eth_getTransactionReceipt", json!([hash])).unwrap_or(Value::Null);
                match (hex_u128(&r["gasUsed"]), hex_u128(&r["effectiveGasPrice"])) {
                    (Ok(g), Ok(p)) => settle(g * p),
                    _ => settle(worst),
                }
                Err(e)
            }
        }
    }

    /// `eth_estimateGas` for a plain ETH transfer of `value` from the hot account.
    pub fn estimate_transfer(&self, to: Address, value: U256) -> Result<u64> {
        hex_u64(&self.rpc("eth_estimateGas", json!([{"from": self.from, "to": to, "value": format!("{value:#x}")}]))?)
    }

    /// (latest, pending) nonces of the hot account: they differ while a tx is in flight.
    pub fn nonces(&self) -> Result<(u64, u64)> {
        let n = |tag: &str| -> Result<u64> { hex_u64(&self.rpc("eth_getTransactionCount", json!([self.from, tag]))?) };
        Ok((n("latest")?, n("pending")?))
    }

    /// A plain ETH transfer with exactly these limits, signed by the local hot key, with the
    /// priority fee equal to the max fee: the price paid per gas is then exactly `fee_per_gas`
    /// (on chains that honour the priority fee), so `gas * fee_per_gas` is the whole cost.
    /// Waits for the receipt. Dry-run: built and signed, never broadcast.
    pub fn send_transfer_exact(&self, to: Address, value: U256, gas: u64, fee_per_gas: u128) -> Result<Value> {
        let key = self.key.as_ref().context("this needs a local hot key (KEYSTORE), not a dev account")?;
        // F27: held until the send is settled; refused once a stop was asked for (src/stop.rs).
        let Some(_busy) = crate::stop::busy() else { bail!("stopping: not sent") };
        let nonce = hex_u64(&self.rpc("eth_getTransactionCount", json!([self.from, "pending"]))?)?;
        let tx = Tx1559 { chain_id: self.chain_id()?, nonce, max_priority_fee: fee_per_gas, max_fee: fee_per_gas, gas, to, value, data: vec![] };
        let raw = tx.sign(key)?;
        if self.dry_run {
            return Err(DryRun(format!("signed transfer of {value} wei, gas {gas} at {fee_per_gas} wei, not sent")).into());
        }
        let hash = self.send_raw(&raw)?;
        self.wait(hash)
    }

    /// Sends several transactions **pipelined**: consecutive nonces, all broadcast before any
    /// receipt is awaited, so N time-critical sends cost about one block, not N. Results are in
    /// input order.
    ///
    /// - Each is estimated first; one that would revert is skipped (its error returned) and
    ///   takes no nonce. The batch is cut where the balance can't cover value + worst-case gas
    ///   of everything before it, and at the first broadcast error, so no nonce gap is left.
    /// - **Stuck nonce:** a transaction still unmined `TX_REPLACE_SECS` after its last
    ///   broadcast is re-signed at the same nonce with both fees raised 12.5% (nodes require
    ///   >= 10%) and rebroadcast, within `MAX_FEE_GWEI`. Any of its hashes may be the one mined.
    /// - Budget: each send reserves its worst case (more on a fee bump) and settles to what
    ///   the receipt says, as `send` does.
    /// - Dev accounts (the sim): `eth_sendTransaction` for each, then the receipts; the node
    ///   assigns nonces and nothing is replaced.
    pub fn send_batch(&self, txs: &[(Address, Vec<u8>, U256)]) -> Vec<Result<B256>> {
        if self.read_only {
            return txs.iter().map(|_| Err(anyhow!("read-only: no signer (set KEYSTORE)"))).collect();
        }
        // F27: held until every send of the batch is settled (src/stop.rs).
        let Some(_busy) = crate::stop::busy() else {
            return txs.iter().map(|_| Err(anyhow!("stopping: not sent"))).collect();
        };
        let mut out: Vec<Option<Result<B256>>> = (0..txs.len()).map(|_| None).collect();
        let Some(key) = self.key.as_ref() else {
            let mut sent = vec![];
            for (i, (to, data, value)) in txs.iter().enumerate() {
                if self.dry_run {
                    out[i] = Some(self.rpc("eth_estimateGas", json!([{"from": self.from, "to": to, "data": Bytes::from(data.clone()), "value": format!("{value:#x}")}])).and_then(|_| Err(DryRun("simulated ok, not sent".into()).into())));
                    continue;
                }
                let r = (|| -> Result<B256> {
                    let mut tx = json!({"from": self.from, "to": to, "data": Bytes::from(data.clone()), "value": format!("{value:#x}")});
                    let est = hex_u64(&self.rpc("eth_estimateGas", json!([tx.clone()]))?)?;
                    tx["gas"] = json!(format!("{:#x}", est + est / 5 + self.gas_headroom));
                    Ok(call(&self.url, "eth_sendTransaction", json!([tx]))?.as_str().context("tx hash")?.parse()?)
                })();
                match r {
                    Ok(h) => sent.push((i, h)),
                    Err(e) => out[i] = Some(Err(e)),
                }
            }
            for (i, h) in sent {
                out[i] = Some(self.wait(h).map(|_| h));
            }
            return out.into_iter().map(|r| r.unwrap_or_else(|| Err(anyhow!("not sent")))).collect();
        };

        struct Live {
            i: usize,
            nonce: u64,
            to: Address,
            gas: u64,
            tip: u128,
            max_fee: u128,
            held: u128,
            hashes: Vec<B256>,
            last: Instant,
        }
        let fees = match self.fees() {
            Ok(f) => f,
            Err(e) => {
                let m = e.to_string();
                return txs.iter().map(|_| Err(anyhow!("{m}"))).collect();
            }
        };
        let (tip, max_fee) = fees;
        let mut spendable = self.balance(self.from).unwrap_or(U256::MAX);
        let mut nonce = match self.rpc("eth_getTransactionCount", json!([self.from, "pending"])).and_then(|v| hex_u64(&v)) {
            Ok(n) => n,
            Err(e) => {
                let m = e.to_string();
                return txs.iter().map(|_| Err(anyhow!("{m}"))).collect();
            }
        };
        let chain = match self.chain_id() {
            Ok(c) => c,
            Err(e) => {
                let m = e.to_string();
                return txs.iter().map(|_| Err(anyhow!("{m}"))).collect();
            }
        };
        let settle = |held: u128, actual: u128| {
            if let Some(b) = &self.budget {
                b.settle(Res::Gas, held, actual);
            }
        };
        let mut live: Vec<Live> = vec![];
        let mut stop: Option<String> = None;
        for (i, (to, data, value)) in txs.iter().enumerate() {
            if let Some(why) = &stop {
                out[i] = Some(Err(anyhow!("not sent: {why}")));
                continue;
            }
            let req = json!({"from": self.from, "to": to, "data": Bytes::from(data.clone()), "value": format!("{value:#x}")});
            let est = match self.rpc("eth_estimateGas", json!([req])).and_then(|v| hex_u64(&v)) {
                Ok(g) => g,
                Err(e) => {
                    out[i] = Some(Err(e)); // would revert now: skip, no nonce used
                    continue;
                }
            };
            let gas = est + est / 5 + self.gas_headroom;
            let worst = gas as u128 * max_fee;
            let cost = U256::from(worst) + *value;
            if cost > spendable {
                stop = Some("balance too low for the rest of the batch".into());
                out[i] = Some(Err(anyhow!("not sent: balance too low")));
                continue;
            }
            if let Some(b) = &self.budget {
                let credit = self.gas_credit.get();
                let take = credit.min(worst);
                if let Err(e) = b.reserve(Res::Gas, worst - take) {
                    out[i] = Some(Err(e));
                    stop = Some("budget".into());
                    continue;
                }
                self.gas_credit.set(credit - take);
            }
            if self.dry_run {
                settle(worst, 0);
                out[i] = Some(Err(DryRun(format!("simulated ok, gas {est}, not sent")).into()));
                continue;
            }
            let tx = Tx1559 { chain_id: chain, nonce, max_priority_fee: tip, max_fee, gas, to: *to, value: *value, data: data.clone() };
            match tx.sign(key).and_then(|raw| self.broadcast(&raw)) {
                Ok(h) => {
                    spendable -= cost;
                    live.push(Live { i, nonce, to: *to, gas, tip, max_fee, held: worst, hashes: vec![h], last: Instant::now() });
                    nonce += 1;
                }
                Err(e) => {
                    settle(worst, 0);
                    stop = Some("an earlier transaction of the batch was refused".into());
                    out[i] = Some(Err(e));
                }
            }
        }

        // Receipts, with fee bumps for stuck nonces.
        let start = Instant::now();
        let mut pause = Duration::from_millis(100);
        while !live.is_empty() {
            let mut k = 0;
            while k < live.len() {
                let l = &mut live[k];
                let mut done = None;
                for h in &l.hashes {
                    match self.rpc("eth_getTransactionReceipt", json!([h])) {
                        Ok(r) if !r.is_null() => {
                            let paid = hex_u128(&r["gasUsed"]).unwrap_or(l.gas as u128) * hex_u128(&r["effectiveGasPrice"]).unwrap_or(l.max_fee);
                            settle(l.held, paid);
                            done = Some(if r["status"].as_str() == Some("0x1") { Ok(*h) } else { Err(anyhow!("tx {h} reverted")) });
                            break;
                        }
                        _ => {}
                    }
                }
                if let Some(r) = done {
                    out[l.i] = Some(r);
                    live.swap_remove(k);
                    continue;
                }
                if l.last.elapsed() >= self.replace_after {
                    let (ntip, nmax) = (l.tip + l.tip / 8 + 1, l.max_fee + l.max_fee / 8 + 1);
                    let cap_ok = self.max_fee.is_none_or(|c| nmax <= c);
                    l.last = Instant::now();
                    if cap_ok {
                        let (txi, data, value) = (&txs[l.i].0, &txs[l.i].1, txs[l.i].2);
                        debug_assert_eq!(*txi, l.to);
                        let extra = l.gas as u128 * (nmax - l.max_fee);
                        let reserved = self.budget.as_ref().is_none_or(|b| b.reserve(Res::Gas, extra).is_ok());
                        if reserved {
                            let tx = Tx1559 { chain_id: chain, nonce: l.nonce, max_priority_fee: ntip, max_fee: nmax, gas: l.gas, to: l.to, value, data: data.clone() };
                            match tx.sign(key).and_then(|raw| self.broadcast(&raw)) {
                                Ok(h) => {
                                    l.hashes.push(h);
                                    l.tip = ntip;
                                    l.max_fee = nmax;
                                    l.held += extra;
                                }
                                // e.g. "nonce too low": mined meanwhile; the receipt shows it
                                Err(_) => settle(extra, 0),
                            }
                        }
                    }
                }
                k += 1;
            }
            if live.is_empty() {
                break;
            }
            let stopping = crate::stop::overdue();
            if stopping || start.elapsed() >= self.tx_timeout {
                for l in live.drain(..) {
                    settle(l.held, l.held); // may yet be mined: count the worst case
                    out[l.i] = Some(Err(if stopping {
                        anyhow!("stopping: gave up waiting for the tx at nonce {}", l.nonce)
                    } else {
                        anyhow!("tx at nonce {} not mined within {}s", l.nonce, self.tx_timeout.as_secs())
                    }));
                }
                break;
            }
            std::thread::sleep(pause);
            pause = (pause * 2).min(Duration::from_secs(2));
        }
        out.into_iter().map(|r| r.unwrap_or_else(|| Err(anyhow!("not sent")))).collect()
    }

    fn broadcast(&self, raw: &[u8]) -> Result<B256> {
        let hash = keccak256(raw);
        // Q9: the same signed tx to every other source too (one that censors can't hold it back).
        for u in &self.extra {
            let _ = call(u, "eth_sendRawTransaction", json!([Bytes::from(raw.to_vec())]));
        }
        anyhow::ensure!(self.send_raw(raw)? == hash);
        Ok(hash)
    }

    /// Publishes one signed transaction, on the next source when one fails transiently: the
    /// same bytes, so the same hash and nonce, are safe to publish again. A node that already
    /// holds it ("already known") is success; "nonce too low" is success only if this very
    /// transaction has a receipt (mined, e.g. after a reply lost on the way back).
    fn send_raw(&self, raw: &[u8]) -> Result<B256> {
        let hash = keccak256(raw);
        match call_failover(&self.urls(), "eth_sendRawTransaction", json!([Bytes::from(raw.to_vec())])) {
            Ok(v) => {
                let got: B256 = v.as_str().context("tx hash")?.parse()?;
                if got != hash {
                    bail!("node returned tx hash {got}, expected {hash}");
                }
                Ok(hash)
            }
            Err(e) => match e.downcast_ref::<NodeError>() {
                Some(n) if already_known(n) => Ok(hash),
                Some(n) if nonce_too_low(n) && self.rpc("eth_getTransactionReceipt", json!([hash])).is_ok_and(|r| !r.is_null()) => Ok(hash),
                _ => Err(e),
            },
        }
    }

    /// One call on the primary, or the next source when it fails transiently
    /// ([`call_failover`]): single-source reads and sends. Agreement reads use the sources apart.
    fn rpc(&self, method: &str, params: Value) -> Result<Value> {
        call_failover(&self.urls(), method, params)
    }

    /// Logs of `address` in `[from_block, to_block]`. With more sources (Q7): the union of every
    /// source that has reached `to_block`, and an alarm for a source that left out a log another
    /// reported (logs only point at what to judge; the judging re-reads state).
    pub fn logs(&self, address: Address, from_block: u64, to_block: u64) -> Result<Vec<Log>> {
        if self.extra.is_empty() {
            return Self::logs_from(&self.url, address, from_block, to_block);
        }
        let heads = self.heads.borrow().clone();
        let mut union: Vec<Log> = vec![];
        let mut per: Vec<(usize, Vec<Log>)> = vec![];
        // E2e: every source at once; none answering is an error, never an empty range (the
        // scanner would move past it).
        let all = each_source(&self.urls(), |u| Self::logs_from(u, address, from_block, to_block));
        if all.iter().all(|(_, r)| r.is_err()) {
            return Err(Unavailable(format!("eth_getLogs {from_block}..={to_block}: no EVM source answered ({})", failures("evm", &all))).into());
        }
        for (i, r) in all {
            if let Ok(ls) = r {
                for l in &ls {
                    if !union.iter().any(|x| x.tx == l.tx && x.index == l.index) {
                        union.push(l.clone());
                    }
                }
                // Only a source that has reached to_block can be said to leave logs out.
                if heads.get(i).copied().flatten().is_some_and(|h| h >= to_block) {
                    per.push((i, ls));
                }
            }
        }
        for (i, ls) in &per {
            if ls.len() < union.len() {
                crate::rpc::alarm("source hiding logs", &format!("evm[{i}] reported {} of {} logs in blocks {from_block}..={to_block}", ls.len(), union.len()));
            }
        }
        union.sort_by_key(|l| (l.block, l.index));
        Ok(union)
    }

    fn logs_from(url: &str, address: Address, from_block: u64, to_block: u64) -> Result<Vec<Log>> {
        let v = call(
            url,
            "eth_getLogs",
            json!([{"address": address, "fromBlock": format!("{from_block:#x}"), "toBlock": format!("{to_block:#x}")}]),
        )?;
        let mut out = vec![];
        for l in v.as_array().context("logs")? {
            out.push(Log {
                address: l["address"].as_str().context("addr")?.parse()?,
                topics: l["topics"]
                    .as_array()
                    .context("topics")?
                    .iter()
                    .map(|t| t.as_str().unwrap_or_default().parse())
                    .collect::<Result<_, _>>()?,
                data: l["data"].as_str().context("data")?.parse::<Bytes>()?.to_vec(),
                block: hex_u64(&l["blockNumber"])?,
                tx: l["transactionHash"].as_str().unwrap_or_default().parse().unwrap_or_default(),
                index: hex_u64(&l["logIndex"]).unwrap_or(0),
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    //! The pipelined sender against a mock EVM node that mines a block every 300 ms and keeps
    //! underpriced transactions stuck in its pool.
    use super::*;
    use std::collections::BTreeMap;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Top-level items of an RLP list (strings as bytes, nested lists raw).
    fn rlp_items(b: &[u8]) -> Vec<Vec<u8>> {
        fn len_of(b: &[u8], i: usize) -> (usize, usize) {
            // (header length, payload length)
            let p = b[i];
            match p {
                0x00..=0x7f => (0, 1),
                0x80..=0xb7 => (1, (p - 0x80) as usize),
                0xb8..=0xbf => {
                    let n = (p - 0xb7) as usize;
                    (1 + n, b[i + 1..i + 1 + n].iter().fold(0, |a, x| a * 256 + *x as usize))
                }
                0xc0..=0xf7 => (1, (p - 0xc0) as usize),
                _ => {
                    let n = (p - 0xf7) as usize;
                    (1 + n, b[i + 1..i + 1 + n].iter().fold(0, |a, x| a * 256 + *x as usize))
                }
            }
        }
        let (h, n) = len_of(b, 0);
        let body = &b[h..h + n];
        let mut out = vec![];
        let mut i = 0;
        while i < body.len() {
            let (h, n) = len_of(body, i);
            out.push(body[i + h..i + h + n].to_vec());
            i += h + n;
        }
        out
    }

    fn be(b: &[u8]) -> u128 {
        b.iter().fold(0u128, |a, x| a * 256 + *x as u128)
    }

    #[derive(Default)]
    struct Chain {
        next_nonce: u64,
        /// nonce -> (max fee, hash)
        pool: BTreeMap<u64, (u128, B256)>,
        mined: BTreeMap<B256, u128>,
        broadcasts: Vec<(u64, u128, B256)>,
        max_in_pool: usize,
        /// Transactions with a lower max fee are not mined.
        min_fee: u128,
    }

    fn handle(c: &Mutex<Chain>, req: &Value) -> Value {
        let mut ch = c.lock().unwrap();
        let p = &req["params"];
        match req["method"].as_str().unwrap() {
            "eth_chainId" => json!("0x7a69"),
            "eth_getBlockByNumber" => json!({"baseFeePerGas": "0x3b9aca00", "timestamp": "0x1"}),
            "eth_maxPriorityFeePerGas" => json!("0x3b9aca00"),
            "eth_getBalance" => json!("0xffffffffffffffffffff"),
            "eth_getTransactionCount" => json!(format!("{:#x}", ch.next_nonce)),
            "eth_estimateGas" => json!("0x5208"),
            "eth_sendRawTransaction" => {
                let raw: Bytes = p[0].as_str().unwrap().parse().unwrap();
                let it = rlp_items(&raw[1..]);
                let (nonce, max_fee) = (be(&it[1]) as u64, be(&it[3]));
                let hash = keccak256(&raw);
                if ch.pool.get(&nonce).is_some_and(|(_, h)| *h == hash) {
                    return json!({"error": "already known"});
                }
                if let Some((old, _)) = ch.pool.get(&nonce) {
                    if max_fee < old + old / 10 {
                        return json!({"error": "replacement transaction underpriced"});
                    }
                }
                if nonce < ch.next_nonce {
                    return json!({"error": "nonce too low"});
                }
                ch.pool.insert(nonce, (max_fee, hash));
                ch.broadcasts.push((nonce, max_fee, hash));
                ch.max_in_pool = ch.max_in_pool.max(ch.pool.len());
                json!(hash)
            }
            "eth_getTransactionReceipt" => {
                let h: B256 = p[0].as_str().unwrap().parse().unwrap();
                match ch.mined.get(&h) {
                    Some(fee) => json!({"status": "0x1", "gasUsed": "0x5208", "effectiveGasPrice": format!("{fee:#x}")}),
                    None => Value::Null,
                }
            }
            m => panic!("unexpected {m}"),
        }
    }

    /// How a source's front answers (a provider's CDN in front of the node).
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Front {
        /// The node's own answer.
        Pass,
        /// A 403 page in HTML: the provider blocks this exit; the node never sees the call.
        Block,
        /// The node handles the call, but the reply is lost (a 403 on the way back).
        LoseReply,
        /// The connection closes without a reply (an exit refusing or timing out).
        Drop,
    }

    /// The chain behind a front whose behaviour the test sets; counts the requests it got.
    fn serve(c: Arc<Mutex<Chain>>, front: Arc<Mutex<Front>>) -> (String, Arc<AtomicUsize>) {
        let hits = Arc::new(AtomicUsize::new(0));
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let h = hits.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(s) = s else { continue };
                let c = c.clone();
                let front = front.clone();
                let h = h.clone();
                std::thread::spawn(move || {
                    let mut r = BufReader::new(&s);
                    let mut len = 0;
                    loop {
                        let mut h = String::new();
                        if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                            break;
                        }
                        if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                            len = v.trim().parse().unwrap();
                        }
                    }
                    let mut body = vec![0u8; len];
                    if r.read_exact(&mut body).is_err() {
                        return;
                    }
                    h.fetch_add(1, Ordering::SeqCst);
                    let req: Value = serde_json::from_slice(&body).unwrap();
                    let mut w = &s;
                    let f = *front.lock().unwrap();
                    if f == Front::Drop {
                        return;
                    }
                    if f == Front::Block {
                        let page = "<html>403 Forbidden</html>";
                        let _ = write!(w, "HTTP/1.1 403 Forbidden\r\ncontent-type: text/html\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{page}", page.len());
                        return;
                    }
                    let res = handle(&c, &req);
                    if f == Front::LoseReply {
                        let _ = write!(w, "HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
                        return;
                    }
                    let out = if res.get("error").is_some() { json!({"jsonrpc": "2.0", "id": 1, "error": {"message": res["error"]}}) } else { json!({"jsonrpc": "2.0", "id": 1, "result": res}) }.to_string();
                    let _ = write!(w, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{out}", out.len());
                });
            }
        });
        (url, hits)
    }

    fn mock(min_fee: u128) -> (String, Arc<Mutex<Chain>>) {
        let chain = Arc::new(Mutex::new(Chain { min_fee, ..Default::default() }));
        let (url, _) = serve(chain.clone(), Arc::new(Mutex::new(Front::Pass)));
        mine(chain.clone());
        (url, chain)
    }

    /// The miner: one block every 300 ms, in nonce order, skipping nothing.
    fn mine(c: Arc<Mutex<Chain>>) {
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(300));
                let mut ch = c.lock().unwrap();
                loop {
                    let n = ch.next_nonce;
                    match ch.pool.get(&n).copied() {
                        Some((fee, h)) if fee >= ch.min_fee => {
                            ch.pool.remove(&n);
                            ch.mined.insert(h, fee);
                            ch.next_nonce += 1;
                        }
                        _ => break,
                    }
                }
            }
        });
    }

    fn key() -> HotKey {
        HotKey::generate().unwrap()
    }

    #[test]
    fn batch_is_pipelined_all_in_the_pool_at_once() {
        let (url, chain) = mock(0);
        let mut e = Evm::new(url, Signer::Key(key())).unwrap();
        e.tx_timeout = Duration::from_secs(20);
        let txs: Vec<_> = (0..12u8).map(|i| (Address::repeat_byte(i + 1), vec![i], U256::ZERO)).collect();
        let t = Instant::now();
        let r = e.send_batch(&txs);
        assert!(r.iter().all(|x| x.is_ok()), "{r:?}");
        let ch = chain.lock().unwrap();
        // every transaction was broadcast before the first block took any: one block for 12
        assert_eq!(ch.max_in_pool, 12);
        assert_eq!(ch.broadcasts.iter().map(|b| b.0).collect::<Vec<_>>(), (0..12).collect::<Vec<_>>());
        // serially (send, wait for the receipt) this takes 12 blocks, about 3.6 s
        assert!(t.elapsed() < Duration::from_millis(2500), "{:?}", t.elapsed());
    }

    #[test]
    fn stuck_nonce_is_replaced_with_higher_fees() {
        // Our first max fee is 2 * 1 gwei base + 1 gwei tip = 3 gwei; the node wants 3.5 gwei.
        let (url, chain) = mock(3_500_000_000);
        let mut e = Evm::new(url, Signer::Key(key())).unwrap();
        e.replace_after = Duration::from_millis(400);
        e.tx_timeout = Duration::from_secs(20);
        let r = e.send_batch(&[(Address::repeat_byte(1), vec![], U256::ZERO), (Address::repeat_byte(2), vec![], U256::ZERO)]);
        assert!(r.iter().all(|x| x.is_ok()), "{r:?}");
        let ch = chain.lock().unwrap();
        let n0: Vec<u128> = ch.broadcasts.iter().filter(|b| b.0 == 0).map(|b| b.1).collect();
        assert!(n0.len() >= 3, "two bumps of 12.5% are needed to pass 3.5 gwei: {n0:?}");
        assert!(n0.windows(2).all(|w| w[1] >= w[0] + w[0] / 10), "each bump is >= 10%: {n0:?}");
        // what was mined for nonce 0 is a replacement, not the first broadcast
        let first = ch.broadcasts.iter().find(|b| b.0 == 0).unwrap().2;
        let got = *r[0].as_ref().unwrap();
        assert!(ch.mined.contains_key(&got) && got != first);
    }

    #[test]
    fn fee_cap_stops_replacement() {
        let (url, chain) = mock(3_500_000_000);
        let mut e = Evm::new(url, Signer::Key(key())).unwrap();
        e.replace_after = Duration::from_millis(300);
        e.tx_timeout = Duration::from_secs(2);
        e.max_fee = Some(3_100_000_000);
        let r = e.send_batch(&[(Address::repeat_byte(1), vec![], U256::ZERO)]);
        assert!(r[0].as_ref().unwrap_err().to_string().contains("not mined"));
        assert!(chain.lock().unwrap().broadcasts.iter().all(|b| b.1 <= 3_100_000_000));
    }

    /// The child: a send whose receipt never comes (the mock mines nothing), budget on.
    #[test]
    fn child_stopped_while_waiting_for_a_receipt() {
        if !crate::stop::tests::is_child() {
            return;
        }
        let ledger = std::path::PathBuf::from(std::env::var("P00R_TEST_LEDGER").unwrap());
        let (url, _chain) = mock(u128::MAX);
        let mut e = Evm::new(url, Signer::Key(key())).unwrap();
        e.budget = Some(Arc::new(Budget::new([None, None, None], Some(ledger)).unwrap()));
        crate::stop::install().unwrap();
        println!("ready");
        let r = e.send_batch(&[(Address::repeat_byte(1), vec![], U256::ZERO)]);
        // The send gives up once the grace is nearly spent; the watchdog then ends the process
        // while the role goes on (here, a long pause).
        assert!(r[0].as_ref().unwrap_err().to_string().contains("stopping"), "{r:?}");
        std::thread::sleep(Duration::from_secs(60));
        panic!("still running a minute after SIGTERM");
    }

    /// F27: SIGTERM while a send waits for its receipt: the process ends within the grace, and
    /// the budget ledger counts the worst case (the transaction may still be mined).
    #[test]
    fn sigterm_while_waiting_for_a_receipt_settles_the_worst_case() {
        if crate::stop::tests::is_child() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("p00r-stop-{}-{}", std::process::id(), Instant::now().elapsed().as_nanos()));
        std::fs::create_dir_all(&dir).unwrap();
        let ledger = dir.join("ledger.json");
        let (code, secs) = crate::stop::tests::signal_child(
            "rpc::tests::child_stopped_while_waiting_for_a_receipt",
            &[("P00R_TEST_LEDGER", ledger.to_str().unwrap()), ("STOP_GRACE_SECS", "3")],
            Duration::from_millis(800),
        );
        assert_eq!(code, Some(0), "a clean exit, not killed by the signal");
        assert!(secs < 3.5, "within the grace ({secs:.2} s)");
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&ledger).expect("the ledger was written")).unwrap();
        // 21,000 estimated + 20% + 150k headroom, at 2 × 1 gwei + 1 gwei
        assert_eq!(v["gas"], json!(((21_000u128 + 4_200 + 150_000) * 3_000_000_000).to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The per-source time limit of cross-checked reads in these tests (E2e).
    pub(super) static SOURCE_TIMEOUT_FOR_TESTS: OnceLock<Duration> = OnceLock::new();

    fn short_timeouts() -> Duration {
        *SOURCE_TIMEOUT_FOR_TESTS.get_or_init(|| Duration::from_secs(3))
    }

    /// An EVM source at head 0x10: `eth_call` answers `word` (None: a revert), after `delay`.
    fn evm_source(word: Option<u8>, delay: Duration) -> String {
        crate::succ::mock::serve_fn(move |req| {
            let ok = |v: Value| Some(json!({"jsonrpc": "2.0", "id": req["id"], "result": v}));
            match req["method"].as_str()? {
                "eth_blockNumber" => ok(json!("0x10")),
                "eth_call" => {
                    std::thread::sleep(delay);
                    match word {
                        Some(w) => ok(json!(format!("0x{}", alloy_primitives::hex::encode([w; 32])))),
                        None => Some(json!({"jsonrpc": "2.0", "id": req["id"], "error": {"code": 3, "message": "execution reverted"}})),
                    }
                }
                "eth_getLogs" => {
                    std::thread::sleep(delay);
                    ok(json!([]))
                }
                _ => None,
            }
        })
    }

    /// `call_within`: the call's own limit holds both ways (shorter and longer than the
    /// cross-checked reads' limit), a timeout reads as one, and the thread's limit is restored.
    #[test]
    fn call_within_sets_its_own_limit() {
        let limit = short_timeouts();
        let slow = evm_source(Some(1), limit + Duration::from_secs(1));
        let p = json!([{"to": Address::ZERO, "data": "0x01020304"}, "latest"]);
        let t = Instant::now();
        let e = call_within(&slow, "eth_call", p.clone(), Duration::from_secs(1)).expect_err("1 s is too short");
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
        assert!(is_transient(&e) && e.to_string().contains("timeout"), "{e:#}");
        assert_eq!(SOURCE_TIMEOUT.with(Cell::get), None, "restored");
        // Longer than the cross-checked limit: answered.
        let v = call_within(&slow, "eth_call", p, limit + Duration::from_secs(10)).unwrap();
        assert_eq!(v.as_str().unwrap(), format!("0x{}", "01".repeat(32)));
    }

    /// E2e: a cross-checked read asks every source at once, and a source that hangs costs its
    /// time limit, not the agent's 60 s: the round goes on with the sources that answered.
    /// (Before: one source after the other, the hung one waited out in full.)
    #[test]
    fn a_hung_source_costs_its_time_limit_not_the_round() {
        let limit = short_timeouts();
        let hung = evm_source(Some(1), Duration::from_secs(30));
        let good = evm_source(Some(2), Duration::ZERO);
        let e = crate::succ::mock::evm(&[hung.clone(), good.clone()], 1);
        e.pin().unwrap();
        let t = Instant::now();
        assert_eq!(e.call(Address::ZERO, vec![1, 2, 3, 4]).unwrap(), vec![2u8; 32], "the source that answered");
        let took = t.elapsed();
        assert!(took >= limit.saturating_sub(Duration::from_millis(200)) && took < limit + Duration::from_secs(2), "{took:?}");
        // Several views at once: the hung source's limit is paid once per batch, not per view.
        let reqs: Vec<(Address, Vec<u8>)> = (0..8u8).map(|i| (Address::repeat_byte(i), vec![i; 4])).collect();
        let t = Instant::now();
        let out = e.call_many(&reqs);
        assert!(out.iter().all(|(r, split)| r.as_ref().is_ok_and(|v| *v == vec![2u8; 32]) && !split), "{out:?}");
        assert!(t.elapsed() < limit * 2 + Duration::from_secs(1), "{:?}", t.elapsed());
        // Logs: none answering is an error, never an empty range the scanner would skip.
        let dead = crate::succ::mock::evm(&[hung, evm_source(None, Duration::from_secs(30))], 1);
        dead.pin().unwrap();
        let err = dead.logs(Address::ZERO, 1, 2).expect_err("no source answered");
        assert!(err.downcast_ref::<Unavailable>().is_some(), "{err:#}");
    }

    /// E2e: views read together keep their own outcome: one that every source refuses fails
    /// alone (with each source's reason), the others are answered, and a split is flagged.
    #[test]
    fn views_read_together_fail_alone() {
        short_timeouts();
        let reverts = crate::succ::mock::serve_fn(|req| {
            let ok = |v: Value| Some(json!({"jsonrpc": "2.0", "id": req["id"], "result": v}));
            match req["method"].as_str()? {
                "eth_blockNumber" => ok(json!("0x10")),
                // The view with selector 0x09…: a revert; the others: a word of 2s.
                "eth_call" if req["params"][0]["data"].as_str()?.starts_with("0x09") => Some(json!({"jsonrpc": "2.0", "id": req["id"], "error": {"code": 3, "message": "execution reverted"}})),
                "eth_call" => ok(json!(format!("0x{}", "02".repeat(32)))),
                _ => None,
            }
        });
        let other = evm_source(Some(7), Duration::ZERO);
        let e = crate::succ::mock::evm(&[reverts.clone(), reverts], 2);
        e.pin().unwrap();
        let out = e.call_many(&[(Address::ZERO, vec![1; 4]), (Address::ZERO, vec![9; 4]), (Address::ZERO, vec![3; 4])]);
        assert_eq!(out[0].0.as_ref().unwrap(), &vec![2u8; 32]);
        let err = out[1].0.as_ref().unwrap_err();
        assert!(format!("{err:#}").contains("evm[0]") && format!("{err:#}").contains("evm[1]") && err.downcast_ref::<Unavailable>().is_none(), "a node's own refusal, per source: {err:#}");
        assert_eq!(out[2].0.as_ref().unwrap(), &vec![2u8; 32]);
        // Two sources that disagree: the first answer, flagged and counted (Q4).
        let split = crate::succ::mock::evm(&[evm_source(Some(2), Duration::ZERO), other], 2);
        split.pin().unwrap();
        let out = split.call_many(&[(Address::ZERO, vec![1; 4])]);
        assert!(out[0].1 && out[0].0.as_ref().is_ok_and(|v| *v == vec![2u8; 32]));
        assert_eq!(split.disputes(), 1);
    }

    /// E2e: the Zcash sources are asked at once too; with a quorum of 2, a hung source makes
    /// the read unavailable after its time limit (F2 then decides), never a verdict.
    #[test]
    fn zcash_sources_are_asked_at_once() {
        let limit = short_timeouts();
        let hash = "11".repeat(32);
        let h2 = hash.clone();
        let good = crate::succ::mock::serve_fn(move |req| Some(json!({"jsonrpc": "2.0", "id": req["id"], "result": h2})));
        let hung = crate::succ::mock::serve_fn(move |req| {
            std::thread::sleep(Duration::from_secs(30));
            Some(json!({"jsonrpc": "2.0", "id": req["id"], "result": "00"}))
        });
        let one = Zcash::multi(vec![hung.clone(), good.clone()], 1, PowMode::Skip, None);
        let t = Instant::now();
        assert_eq!(format!("{:x}", one.block_hash(5).unwrap()), hash);
        assert!(t.elapsed() < limit + Duration::from_secs(2), "{:?}", t.elapsed());
        let two = Zcash::multi(vec![hung, good], 2, PowMode::Skip, None);
        let err = two.block_hash(5).expect_err("one answer of the two needed");
        assert!(err.downcast_ref::<Unavailable>().is_some(), "{err:#}");
    }

    /// Two fronts on one chain: the primary's (behaving as `primary`) and a second source's.
    #[allow(clippy::type_complexity)]
    fn two_sources(primary: Front) -> (Evm, Arc<Mutex<Chain>>, Arc<Mutex<Front>>, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let chain = Arc::new(Mutex::new(Chain { min_fee: 0, ..Default::default() }));
        let pf = Arc::new(Mutex::new(primary));
        let (p, ph) = serve(chain.clone(), pf.clone());
        let (b, bh) = serve(chain.clone(), Arc::new(Mutex::new(Front::Pass)));
        mine(chain.clone());
        let mut e = Evm::new(p, Signer::Key(key())).unwrap();
        e.set_sources(vec![b], 2);
        e.tx_timeout = Duration::from_secs(10);
        (e, chain, pf, ph, bh)
    }

    /// What box C saw: a provider answering one Tor exit with an HTML 403 page (28 times in a
    /// row), an exit that drops the connection. Each is transient; the node's own JSON-RPC error
    /// is not, and neither is zcashd's JSON error with HTTP 500.
    #[test]
    fn transient_failures_are_told_from_the_node_answering() {
        let page = |status: u16, ctype: &'static str, body: &'static str| {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", l.local_addr().unwrap());
            std::thread::spawn(move || {
                for s in l.incoming() {
                    let Ok(s) = s else { continue };
                    let mut r = BufReader::new(&s);
                    let mut len = 0;
                    loop {
                        let mut h = String::new();
                        if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                            break;
                        }
                        if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                            len = v.trim().parse().unwrap();
                        }
                    }
                    let mut b = vec![0u8; len];
                    let _ = r.read_exact(&mut b);
                    let mut w = &s;
                    let _ = write!(w, "HTTP/1.1 {status} X\r\ncontent-type: {ctype}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                }
            });
            url
        };
        let json_err = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"insufficient funds"}}"#;
        for (url, transient) in [
            (page(403, "text/html", "<html>Attention Required</html>"), true),
            (page(403, "application/json", json_err), true),
            (page(429, "application/json", r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32005,"message":"rate limited"}}"#), true),
            (page(200, "application/json", r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32005,"message":"limit exceeded"}}"#), true),
            (page(502, "text/html", "bad gateway"), true),
            (page(503, "application/json", "{}"), true),
            (crate::succ::mock::serve_fn(|_| None), true),
            (page(200, "application/json", json_err), false),
            (page(500, "application/json", r#"{"result":null,"error":{"code":-5,"message":"No such mempool or main chain transaction"},"id":1}"#), false),
        ] {
            let e = call(&url, "eth_getBlockByNumber", json!(["latest", false])).unwrap_err();
            assert_eq!(is_transient(&e), transient, "{e}");
            assert_eq!(resting(&url), transient, "a transient failure rests the URL");
            assert!(!e.to_string().contains("127.0.0.1"), "never the URL: {e}");
        }
    }

    /// A read the primary's front refuses goes to the next source; the primary then rests (no
    /// request for RPC_BACKOFF_SECS) instead of failing every 5 s, and comes back after a
    /// success.
    #[test]
    fn a_blocked_primary_fails_over_and_rests() {
        for f in [Front::Block, Front::Drop] {
            let (e, _, pf, ph, bh) = two_sources(f);
            assert_eq!(e.timestamp().unwrap(), 1, "{f:?}: answered by the second source");
            assert_eq!((ph.load(Ordering::SeqCst), bh.load(Ordering::SeqCst)), (1, 1));
            assert!(resting(&e.url));
            for _ in 0..3 {
                e.timestamp().unwrap();
            }
            assert_eq!((ph.load(Ordering::SeqCst), bh.load(Ordering::SeqCst)), (1, 4), "{f:?}: the resting primary is passed over");
            // Every source resting: still tried, in order; a success ends the rest.
            *pf.lock().unwrap() = Front::Pass;
            note_transient(&e.extra[0]);
            e.timestamp().unwrap();
            assert_eq!(ph.load(Ordering::SeqCst), 2);
            assert!(!resting(&e.url));
        }
    }

    /// A send whose primary refuses it goes to the next source with the same signed bytes, so
    /// the same nonce and hash: mined once.
    #[test]
    fn a_refused_send_goes_to_the_next_source() {
        let (e, chain, _, ph, _) = two_sources(Front::Block);
        let r = e.send_transfer_exact(Address::repeat_byte(7), U256::from(1), 21_000, 1_000_000_000).unwrap();
        assert_eq!(r["status"], "0x1");
        assert!(ph.load(Ordering::SeqCst) >= 1);
        let ch = chain.lock().unwrap();
        assert_eq!((ch.broadcasts.len(), ch.mined.len()), (1, 1), "one transaction, sent once");
    }

    /// A send that reached the node but whose reply was lost: the next source says "already
    /// known" for the same bytes, which is success; nothing is signed again with another nonce.
    /// Once it is mined, the same bytes get "nonce too low", which is success only because this
    /// very transaction has a receipt.
    #[test]
    fn a_send_whose_reply_was_lost_is_not_sent_twice() {
        let (e, chain, pf, ph, bh) = two_sources(Front::LoseReply);
        let to = Address::repeat_byte(7);
        let key = e.key.as_ref().unwrap();
        let tx = |value: u64| Tx1559 { chain_id: 31337, nonce: 0, max_priority_fee: 1_000_000_000, max_fee: 1_000_000_000, gas: 21_000, to, value: U256::from(value), data: vec![] }.sign(key).unwrap();
        let hash = e.send_raw(&tx(1)).unwrap();
        assert_eq!((ph.load(Ordering::SeqCst), bh.load(Ordering::SeqCst)), (1, 1), "the primary took it, the second source knew it");
        assert_eq!(e.wait(hash).unwrap()["status"], "0x1");
        let ch = chain.lock().unwrap();
        assert_eq!((ch.broadcasts.len(), ch.mined.len(), ch.next_nonce), (1, 1, 1), "the pool got it once; nonce 0 only");
        drop(ch);
        // The same bytes again, after it was mined.
        *pf.lock().unwrap() = Front::Pass;
        assert_eq!(e.send_raw(&tx(1)).unwrap(), hash, "mined: nonce too low for this very tx");
        let other = e.send_raw(&tx(2)).unwrap_err();
        assert!(other.to_string().contains("nonce too low"), "another tx at a used nonce fails: {other}");
    }

    #[test]
    fn read_only_signer_refuses_to_send() {
        let (url, _) = mock(0);
        let e = Evm::new(url, Signer::ReadOnly(Address::ZERO)).unwrap();
        assert!(e.send(Address::ZERO, vec![], U256::ZERO).is_err());
        assert!(e.send_batch(&[(Address::ZERO, vec![], U256::ZERO)])[0].is_err());
        assert_eq!(e.chain_id().unwrap(), 31337);
    }
}
