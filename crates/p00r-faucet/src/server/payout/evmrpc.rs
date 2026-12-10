//! The EVM payout's JSON-RPC client: a list of nodes (`EVM_RPCS`) with failover, the approach of
//! infra/rehearsal/rpcfilter (its `Pool`, `node_trouble`, `cooldown`), shaped for a client that
//! signs and sends.
//!
//! - Reads start at the node that last answered, then the others; a node is passed over for a
//!   transport error, a timeout, a non-2xx status, a body that is not JSON, or a JSON-RPC error
//!   that reads as the node's trouble ([`node_trouble`]: a rate limit, -32005, -32603, 429,
//!   "header not found", a timeout, ...). An execution revert is the chain's answer: passed on,
//!   never retried. A failed node is skipped for 30 s, doubling per failure in a row up to 5 min
//!   ([`cooldown`]); cooling nodes are still tried, last.
//! - `eth_sendRawTransaction` goes to one node. Only when no response came back at all (no
//!   connection, TLS, the proxy, a timeout before any reply) does the next node get the same
//!   signed bytes: the same transaction hash, so a second broadcast cannot pay twice. A node that
//!   then answers "already known" has it; any other refusal after a possible delivery is an
//!   unknown outcome, never a refusal (the first node may have taken it).
//! - Receipts: a node that answers `null` may not have seen a transaction another node accepted,
//!   so `null` moves on to the next node ([`EvmRpc::call_found`]).
//! - Every node must serve the configured chain id: checked before its first use; a node on
//!   another chain is never used.
//! - Logs name a node as `#N host` only: never the URL's path (it may hold a provider key), never
//!   an error's text (it can carry the URL).

use super::RpcError;
use serde_json::{Value, json};
use std::cell::RefCell;
use std::time::{Duration, Instant};

/// The first skip after a failure; it doubles per failure in a row, up to [`COOL_MAX`].
const COOL_BASE: Duration = Duration::from_secs(30);
const COOL_MAX: Duration = Duration::from_secs(300);
/// One node's time for one call, and one call's time over all nodes.
const NODE_TIMEOUT: Duration = Duration::from_secs(20);
const CALL_TOTAL: Duration = Duration::from_secs(45);
const MAX_REPLY: u64 = 32 << 20;

/// How long a node is skipped after `fails` failures in a row: 30 s, 60 s, ... 5 min.
pub fn cooldown(fails: u32) -> Duration {
    COOL_BASE.saturating_mul(1u32 << fails.saturating_sub(1).min(16)).min(COOL_MAX)
}

/// The node list: `EVM_RPCS` (comma-separated) wins over `EVM_RPC` (one URL), which wins over
/// the config's `evm.rpc` (one URL or a comma-separated list). An empty variable counts as
/// unset. Returns the list, where it came from, and whether both variables were set. Every entry
/// is an http:// or https:// URL; errors never name one.
pub fn endpoints(env_rpcs: Option<&str>, env_rpc: Option<&str>, cfg_rpc: &str) -> Result<(Vec<String>, &'static str, bool), String> {
    let set = |v: Option<&str>| v.map(str::trim).filter(|v| !v.is_empty()).map(str::to_string);
    let (rpcs, rpc) = (set(env_rpcs), set(env_rpc));
    let both = rpcs.is_some() && rpc.is_some();
    let (raw, from) = match (rpcs, rpc) {
        (Some(l), _) => (l, "EVM_RPCS"),
        (None, Some(u)) => (u, "EVM_RPC"),
        (None, None) => (cfg_rpc.to_string(), "evm.rpc"),
    };
    let list: Vec<String> = raw.split(',').map(str::trim).filter(|u| !u.is_empty()).map(str::to_string).collect();
    if list.is_empty() {
        return Err(format!("{from} lists no URL (set EVM_RPCS, EVM_RPC or evm.rpc)"));
    }
    for (i, u) in list.iter().enumerate() {
        if !(u.starts_with("http://") || u.starts_with("https://")) {
            return Err(format!("{from}: node #{} must be an http:// or https:// URL", i + 1));
        }
    }
    Ok((list, from, both))
}

/// `#N host`: what a log line may say about a node.
pub fn label(i: usize, url: &str) -> String {
    let host = url.parse::<ureq::http::Uri>().ok().and_then(|u| u.host().map(str::to_string)).unwrap_or_else(|| "?".into());
    format!("#{} {host}", i + 1)
}

/// A JSON-RPC error object that reads as the node's trouble (a rate limit, a quota, a timeout, a
/// node that is behind or overloaded), so another node may answer; never an execution revert,
/// which is the chain's real answer.
pub fn node_trouble(err: &Value) -> bool {
    let code = err.get("code").and_then(Value::as_i64).unwrap_or(0);
    let msg = err.get("message").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
    if code == 3 || msg.contains("revert") {
        return false;
    }
    // EIP-1474 -32005 limit exceeded, -32603 internal error; 429 as a code on some nodes.
    if matches!(code, -32005 | -32603 | 429) {
        return true;
    }
    const WORDS: &[&str] = &[
        "rate limit", "rate-limit", "ratelimit", "too many", "exceeded", "quota", "capacity", "throttl", "overload", "busy", "timeout", "timed out", "unavailable",
        "upstream", "backend", "try again", "temporar", "internal error", "header not found", "missing trie node", "not synced", "syncing",
    ];
    WORDS.iter().any(|w| msg.contains(w))
}

/// A send refusal that means the node already holds this very transaction.
fn already_known(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    ["already known", "known transaction", "already imported", "already in mempool", "already exists"].iter().any(|w| m.contains(w))
}

/// Why a node's answer was not used (a fixed phrase for the log, never its text).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Why {
    /// No response at all: no connection, TLS, the proxy, or a timeout before any reply.
    Unreachable,
    /// The response started but its body could not be read (cut, too slow, too large).
    Cut,
    Status(u16),
    NotJson,
    /// A JSON-RPC error that reads as a rate limit or a node problem ([`node_trouble`]).
    NodeTrouble,
    /// It serves another chain id: never used.
    WrongChain,
}

impl std::fmt::Display for Why {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Why::Unreachable => write!(f, "no response"),
            Why::Cut => write!(f, "the response was cut"),
            Why::Status(s) => write!(f, "HTTP {s}"),
            Why::NotJson => write!(f, "not JSON"),
            Why::NodeTrouble => write!(f, "a rate limit or node error"),
            Why::WrongChain => write!(f, "another chain id"),
        }
    }
}

struct Health {
    current: usize,
    fails: Vec<u32>,
    until: Vec<Option<Instant>>,
    /// None until its chain id was read; Some(false): another chain, never used.
    chain_ok: Vec<Option<bool>>,
}

pub struct EvmRpc {
    urls: Vec<String>,
    labels: Vec<String>,
    chain_id: u64,
    agent: ureq::Agent,
    node_timeout: Duration,
    total: Duration,
    health: RefCell<Health>,
}

fn log(msg: &str) {
    crate::server::log(msg);
}

/// A JSON-RPC error's message, short and redacted, prefixed with the method.
fn refusal(method: &str, err: &Value) -> String {
    let msg: String = err["message"].as_str().unwrap_or("error").chars().take(200).collect();
    format!("{method}: {}", super::redact(&msg))
}

impl EvmRpc {
    /// The proxy comes from the environment (ALL_PROXY / NO_PROXY), as for the faucet's other calls.
    pub fn new(urls: Vec<String>, chain_id: u64) -> Self {
        let agent = ureq::Agent::config_builder().max_redirects(0).http_status_as_error(false).build().into();
        Self::with_agent(urls, chain_id, agent, NODE_TIMEOUT, CALL_TOTAL)
    }

    pub fn with_agent(urls: Vec<String>, chain_id: u64, agent: ureq::Agent, node_timeout: Duration, total: Duration) -> Self {
        let n = urls.len();
        let labels = urls.iter().enumerate().map(|(i, u)| label(i, u)).collect();
        Self { urls, labels, chain_id, agent, node_timeout, total, health: RefCell::new(Health { current: 0, fails: vec![0; n], until: vec![None; n], chain_ok: vec![None; n] }) }
    }

    pub fn labels(&self) -> &[String] {
        &self.labels
    }

    /// The order to try: from the last one that answered, those not cooling down first, then
    /// the cooling ones (a last resort, still in order). Nodes on another chain never.
    fn order(&self) -> Vec<usize> {
        let h = self.health.borrow();
        let (n, now) = (self.urls.len(), Instant::now());
        let (mut ok, mut cool): (Vec<usize>, Vec<usize>) =
            (0..n).map(|k| (h.current + k) % n).filter(|&i| h.chain_ok[i] != Some(false)).partition(|&i| h.until[i].is_none_or(|t| t <= now));
        ok.append(&mut cool);
        ok
    }

    fn answered(&self, i: usize) {
        let (moved, recovered) = {
            let mut h = self.health.borrow_mut();
            let moved = h.current != i;
            let recovered = h.fails[i] > 0;
            h.current = i;
            h.fails[i] = 0;
            h.until[i] = None;
            (moved, recovered)
        };
        if recovered {
            log(&format!("evm: node {} answers again", self.labels[i]));
        }
        if moved {
            log(&format!("evm: now using node {}", self.labels[i]));
        }
    }

    fn failed(&self, i: usize, why: Why) {
        if why == Why::WrongChain {
            return;
        }
        let cool = {
            let mut h = self.health.borrow_mut();
            h.fails[i] = h.fails[i].saturating_add(1);
            let cool = cooldown(h.fails[i]);
            h.until[i] = Some(Instant::now() + cool);
            cool
        };
        log(&format!("evm: node {} failed ({why}); skipping it for {} s", self.labels[i], cool.as_secs()));
    }

    /// One request to node `i`: the parsed reply. With `any_status`, a non-2xx reply that is JSON
    /// still counts as the node's answer (a send's refusal).
    fn post(&self, i: usize, method: &str, params: &Value, timeout: Duration, any_status: bool) -> Result<Value, Why> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
        let sent = self.agent.post(&self.urls[i]).config().timeout_global(Some(timeout)).build().header("content-type", "application/json").send(body);
        // No detail from an error: its text can carry the URL.
        let mut resp = sent.map_err(|_| Why::Unreachable)?;
        let status = resp.status().as_u16();
        let ok_status = (200..300).contains(&status);
        if !ok_status && !any_status {
            return Err(Why::Status(status));
        }
        let data = resp.body_mut().with_config().limit(MAX_REPLY).read_to_vec().map_err(|_| Why::Cut)?;
        match serde_json::from_slice::<Value>(&data) {
            Ok(v) if v.is_object() => Ok(v),
            _ if !ok_status => Err(Why::Status(status)),
            _ => Err(Why::NotJson),
        }
    }

    /// Reads node `i`'s chain id once; a node on another chain is never used again.
    fn chain_checked(&self, i: usize, timeout: Duration) -> Result<(), Why> {
        match self.health.borrow().chain_ok[i] {
            Some(true) => return Ok(()),
            Some(false) => return Err(Why::WrongChain),
            None => {}
        }
        let v = self.post(i, "eth_chainId", &json!([]), timeout, false)?;
        if v.get("error").is_some_and(|e| !e.is_null()) {
            return Err(Why::NodeTrouble);
        }
        let id = super::parse_quantity(&v["result"]).ok_or(Why::NotJson)?;
        let ok = id == self.chain_id as u128;
        self.health.borrow_mut().chain_ok[i] = Some(ok);
        if !ok {
            log(&format!("evm: node {} serves chain id {id}, not {}: never used", self.labels[i], self.chain_id));
            return Err(Why::WrongChain);
        }
        Ok(())
    }

    /// Checks every node's chain id before anything is signed: an error if one serves another
    /// chain (a configuration mistake) or if none answers. Nodes that do not answer now are
    /// checked before their first use.
    pub fn check_chain(&self) -> anyhow::Result<usize> {
        let mut good = 0;
        for i in 0..self.urls.len() {
            match self.chain_checked(i, self.node_timeout) {
                Ok(()) => good += 1,
                Err(Why::WrongChain) => anyhow::bail!("EVM node {} serves another chain id than the configured {}", self.labels[i], self.chain_id),
                Err(why) => self.failed(i, why),
            }
        }
        anyhow::ensure!(good > 0, "no EVM node answered eth_chainId ({} tried)", self.urls.len());
        Ok(good)
    }

    /// A read with failover. Errors: `Refused` when a node answered with a JSON-RPC error (a
    /// revert, or node trouble on every node), `Unknown` when none answered.
    pub fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        self.read(method, &params, false)
    }

    /// A read where `null` means "this node has not seen it" (a receipt, a transaction): `null`
    /// moves on to the next node, and comes back only when every node that answered said `null`.
    pub fn call_found(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        self.read(method, &params, true)
    }

    fn read(&self, method: &str, params: &Value, null_moves_on: bool) -> Result<Value, RpcError> {
        let deadline = Instant::now() + self.total;
        let mut node_error: Option<String> = None;
        let mut null_seen = false;
        for i in self.order() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left < Duration::from_millis(500) {
                break;
            }
            let timeout = self.node_timeout.min(left);
            let reply = self.chain_checked(i, timeout).and_then(|()| self.post(i, method, params, timeout, false));
            let v = match reply {
                Ok(v) => v,
                Err(why) => {
                    self.failed(i, why);
                    continue;
                }
            };
            if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
                if node_trouble(err) {
                    self.failed(i, Why::NodeTrouble);
                    node_error = Some(refusal(method, err));
                    continue;
                }
                // The chain's answer (a revert, bad params): the same on every node.
                self.answered(i);
                return Err(RpcError::Refused(refusal(method, err)));
            }
            let result = v.get("result").cloned().unwrap_or(Value::Null);
            if null_moves_on && result.is_null() {
                null_seen = true;
                continue;
            }
            self.answered(i);
            return Ok(result);
        }
        if null_seen {
            return Ok(Value::Null);
        }
        Err(match node_error {
            Some(m) => RpcError::Refused(m),
            None => RpcError::Unknown(format!("{method}: no node answered")),
        })
    }

    /// Broadcasts one signed transaction whose hash is `hash` (computed locally). `Ok(hash)`:
    /// a node took it; `Refused`: a node refused it and no node can have it; `Unknown`: maybe.
    pub fn send_raw(&self, raw: &[u8], hash: &str) -> Result<String, RpcError> {
        let method = "eth_sendRawTransaction";
        let params = json!([format!("0x{}", crate::hex::encode(raw))]);
        let deadline = Instant::now() + self.total;
        // Whether an earlier node may have received the bytes (it sent no response).
        let mut maybe_delivered = false;
        for i in self.order() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left < Duration::from_millis(500) {
                break;
            }
            let timeout = self.node_timeout.min(left);
            // The chain check is a read: when it fails, this node never saw the transaction.
            if let Err(why) = self.chain_checked(i, timeout) {
                self.failed(i, why);
                continue;
            }
            let v = match self.post(i, method, &params, timeout, true) {
                Ok(v) => v,
                Err(Why::Unreachable) => {
                    // Nothing came back: the next node gets the same bytes (the same hash).
                    self.failed(i, Why::Unreachable);
                    maybe_delivered = true;
                    continue;
                }
                Err(why) => {
                    // A response came back but cannot be read: the node may have taken it.
                    self.failed(i, why);
                    return Err(RpcError::Unknown(format!("{method}: node {}: {why}", self.labels[i])));
                }
            };
            if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
                let m = refusal(method, err);
                if already_known(&m) {
                    self.answered(i);
                    log(&format!("evm: node {} already holds the transaction", self.labels[i]));
                    return Ok(hash.to_string());
                }
                if node_trouble(err) {
                    self.failed(i, Why::NodeTrouble);
                } else {
                    self.answered(i);
                }
                return Err(if maybe_delivered { RpcError::Unknown(format!("{m} (after an earlier node gave no response)")) } else { RpcError::Refused(m) });
            }
            self.answered(i);
            return match v.get("result").and_then(Value::as_str) {
                Some(h) => {
                    if !h.eq_ignore_ascii_case(hash) {
                        log(&format!("evm: node {} named another hash than the signed transaction's; following the signed one", self.labels[i]));
                    }
                    Ok(hash.to_string())
                }
                None => Err(RpcError::Unknown(format!("{method}: node {}: no hash in the reply", self.labels[i]))),
            };
        }
        Err(RpcError::Unknown(format!("{method}: no node answered")))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Read;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    pub type Answer = Arc<dyn Fn(&Value) -> (u16, String) + Send + Sync>;

    /// A local JSON-RPC node: `answer` maps each request to (status, body). Keeps the request
    /// bodies, to count calls per method. Its URL has a path, as a provider key would.
    pub struct Mock {
        pub url: String,
        pub got: Arc<Mutex<Vec<Value>>>,
    }

    impl Mock {
        pub fn hits_of(&self, method: &str) -> usize {
            self.got.lock().unwrap().iter().filter(|v| v["method"] == method).count()
        }
    }

    pub fn node(answer: Answer) -> Mock {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let port = server.server_addr().to_ip().unwrap().port();
        let got = Arc::new(Mutex::new(Vec::new()));
        let g = got.clone();
        std::thread::spawn(move || {
            while let Ok(mut req) = server.recv() {
                let mut b = Vec::new();
                let _ = req.as_reader().read_to_end(&mut b);
                let v: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
                let (status, body) = answer(&v);
                g.lock().unwrap().push(v);
                let _ = req.respond(tiny_http::Response::from_data(body.into_bytes()).with_status_code(status));
            }
        });
        Mock { url: format!("http://127.0.0.1:{port}/v2/SECRET-KEY"), got }
    }

    pub const CHAIN: u64 = 84532;

    pub fn ok(result: Value) -> (u16, String) {
        (200, json!({"jsonrpc": "2.0", "id": 1, "result": result}).to_string())
    }
    pub fn rpc_err(code: i64, message: &str) -> (u16, String) {
        (200, json!({"jsonrpc": "2.0", "id": 1, "error": {"code": code, "message": message}}).to_string())
    }

    /// A node on CHAIN that answers `other` for every other method.
    pub fn chain_node(other: impl Fn(&Value) -> (u16, String) + Send + Sync + 'static) -> Mock {
        node(Arc::new(move |v: &Value| if v["method"] == "eth_chainId" { ok(json!(format!("0x{CHAIN:x}"))) } else { other(v) }))
    }

    /// A local URL nothing listens on: the connection is refused (no response at all).
    pub fn dead() -> String {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        format!("http://127.0.0.1:{port}/")
    }

    /// A node on CHAIN that reads a send and closes the connection without a byte back (the
    /// Tor failure: it may have taken the transaction). Counts the sends it read.
    pub fn mute_on_send() -> (String, Arc<AtomicUsize>) {
        use std::io::Write;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let sends = Arc::new(AtomicUsize::new(0));
        let s = sends.clone();
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                // Headers, then the body by Content-Length.
                let body = loop {
                    let Ok(n) = c.read(&mut chunk) else { break None };
                    if n == 0 {
                        break None;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some(end) = text.find("\r\n\r\n") {
                        let len = text[..end].lines().find_map(|h| h.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
                        if buf.len() >= end + 4 + len {
                            break Some(buf[end + 4..end + 4 + len].to_vec());
                        }
                    }
                };
                let v: Value = body.and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null);
                if v["method"] == "eth_chainId" {
                    let reply = ok(json!(format!("0x{CHAIN:x}"))).1;
                    let _ = write!(c, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}", reply.len());
                } else {
                    s.fetch_add(1, Ordering::SeqCst);
                }
                drop(c);
            }
        });
        (format!("http://127.0.0.1:{port}/"), sends)
    }

    pub fn pool(urls: &[&str]) -> EvmRpc {
        let agent = ureq::Agent::config_builder().proxy(None).max_redirects(0).http_status_as_error(false).build().into();
        EvmRpc::with_agent(urls.iter().map(|s| s.to_string()).collect(), CHAIN, agent, Duration::from_secs(5), Duration::from_secs(10))
    }

    #[test]
    fn a_failing_node_moves_to_the_next_and_is_skipped_after() {
        let bads: Vec<Answer> = vec![
            Arc::new(|_: &Value| (503, "busy".to_string())),
            Arc::new(|_: &Value| (200, "<html>not json</html>".to_string())),
            Arc::new(|_: &Value| rpc_err(-32005, "rate limit exceeded")),
            Arc::new(|_: &Value| rpc_err(-32000, "header not found")),
            Arc::new(|_: &Value| rpc_err(429, "slow down")),
            Arc::new(|_: &Value| rpc_err(-32603, "internal error")),
            Arc::new(|_: &Value| rpc_err(-32000, "request timeout")),
        ];
        for bad in bads {
            // The bad node answers eth_chainId (so the failure is the read's own).
            let bad = chain_node(move |v| bad(v));
            let good = chain_node(|_| ok(json!("0x2a")));
            let p = pool(&[&bad.url, &good.url]);
            assert_eq!(p.call("eth_getBalance", json!(["0x00", "pending"])).unwrap(), json!("0x2a"));
            assert_eq!((bad.hits_of("eth_getBalance"), good.hits_of("eth_getBalance")), (1, 1));
            // The next call starts from the one that answered; the failed one cools down.
            assert_eq!(p.call("eth_getBalance", json!(["0x00", "pending"])).unwrap(), json!("0x2a"));
            assert_eq!((bad.hits_of("eth_getBalance"), good.hits_of("eth_getBalance")), (1, 2));
            assert_eq!(p.order(), vec![1, 0]);
            assert_eq!(p.health.borrow().fails[0], 1);
        }
        // A refused connection too.
        let good = chain_node(|_| ok(json!("0x1")));
        let p = pool(&[&dead(), &good.url]);
        assert_eq!(p.call("eth_blockNumber", json!([])).unwrap(), json!("0x1"));
    }

    #[test]
    fn a_revert_is_passed_on_never_retried() {
        let first = chain_node(|_| (200, json!({"jsonrpc": "2.0", "id": 1, "error": {"code": 3, "message": "execution reverted: no", "data": "0x08c379a0"}}).to_string()));
        let second = chain_node(|_| ok(json!("0x01")));
        let p = pool(&[&first.url, &second.url]);
        match p.call("eth_call", json!([{"to": "0x00"}, "latest"])) {
            Err(RpcError::Refused(m)) => assert!(m.contains("execution reverted"), "{m}"),
            o => panic!("{o:?}"),
        }
        assert_eq!(second.hits_of("eth_call"), 0);
        assert!(!node_trouble(&json!({"code": -32000, "message": "execution reverted"})));
        assert!(!node_trouble(&json!({"code": -32603, "message": "VM Exception: revert"})));
        assert!(!node_trouble(&json!({"code": -32000, "message": "nonce too low"})));
        assert!(node_trouble(&json!({"code": -32000, "message": "header not found"})));
        assert!(node_trouble(&json!({"code": -32016, "message": "Too Many Requests"})));
    }

    #[test]
    fn when_every_node_fails() {
        let p = pool(&[&dead(), &dead()]);
        assert!(matches!(p.call("eth_blockNumber", json!([])), Err(RpcError::Unknown(_))));
        // A node's own JSON-RPC error is still the answer when no node does better.
        let limited = chain_node(|_| rpc_err(-32005, "limit"));
        let p = pool(&[&limited.url, &dead()]);
        assert!(matches!(p.call("eth_blockNumber", json!([])), Err(RpcError::Refused(m)) if m.contains("limit")));
        // Cooling nodes are still tried, last, and recover.
        let c = chain_node(|_| ok(json!("0x5")));
        let p = pool(&[&c.url]);
        p.failed(0, Why::Unreachable);
        assert_eq!(p.call("eth_blockNumber", json!([])).unwrap(), json!("0x5"));
        assert_eq!(p.health.borrow().fails[0], 0, "recovered");
    }

    #[test]
    fn cooldown_doubles_to_five_minutes() {
        let s: Vec<u64> = (1..=6).map(|n| cooldown(n).as_secs()).collect();
        assert_eq!(s, vec![30, 60, 120, 240, 300, 300]);
        assert_eq!(cooldown(1000).as_secs(), 300);
    }

    #[test]
    fn a_node_on_another_chain_is_never_used() {
        let other = node(Arc::new(|v: &Value| if v["method"] == "eth_chainId" { ok(json!("0x1")) } else { ok(json!("0xbad")) }));
        let good = chain_node(|_| ok(json!("0x7")));
        let p = pool(&[&other.url, &good.url]);
        assert!(p.check_chain().is_err(), "a wrong chain id at start is a configuration error");
        let p = pool(&[&other.url, &good.url]);
        assert_eq!(p.call("eth_blockNumber", json!([])).unwrap(), json!("0x7"));
        assert_eq!(other.hits_of("eth_blockNumber"), 0);
        assert_eq!(p.order(), vec![1]);
        // None answers at start: an error; one answers: fine.
        assert!(pool(&[&dead()]).check_chain().is_err());
        assert_eq!(pool(&[&dead(), &good.url]).check_chain().unwrap(), 1);
    }

    #[test]
    fn a_send_goes_to_one_node_unless_nothing_came_back() {
        let raw = [0x02u8, 0xf8, 0x01];
        let hash = "0xabc";
        // The first answers (a result, a refusal, node trouble, a bad status): the second is never called.
        let answers: Vec<(Answer, &str)> = vec![
            (Arc::new(|_: &Value| ok(json!("0xabc"))), "ok"),
            (Arc::new(|_: &Value| rpc_err(-32000, "nonce too low")), "refused"),
            (Arc::new(|_: &Value| rpc_err(-32005, "rate limit")), "refused"),
            (Arc::new(|_: &Value| (429, json!({"jsonrpc": "2.0", "id": 1, "error": {"code": 429, "message": "slow"}}).to_string())), "refused"),
            (Arc::new(|_: &Value| (503, "<html>".to_string())), "unknown"),
            (Arc::new(|_: &Value| (200, "garbage".to_string())), "unknown"),
        ];
        for (a, want) in answers {
            let first = chain_node(move |v| a(v));
            let second = chain_node(|_| ok(json!("0xabc")));
            let p = pool(&[&first.url, &second.url]);
            let r = p.send_raw(&raw, hash);
            let got = match &r {
                Ok(h) => {
                    assert_eq!(h, hash);
                    "ok"
                }
                Err(RpcError::Refused(_)) => "refused",
                Err(RpcError::Unknown(_)) => "unknown",
            };
            assert_eq!(got, want, "{r:?}");
            assert_eq!((first.hits_of("eth_sendRawTransaction"), second.hits_of("eth_sendRawTransaction")), (1, 0));
        }
        // No response at all to the send: the next node gets the very same bytes.
        let (mute, mute_sends) = mute_on_send();
        let second = chain_node(|_| ok(json!("0xabc")));
        let p = pool(&[&mute, &second.url]);
        assert_eq!(p.send_raw(&raw, hash).unwrap(), hash);
        assert_eq!(mute_sends.load(Ordering::SeqCst), 1);
        let sent: Vec<Value> = second.got.lock().unwrap().iter().filter(|v| v["method"] == "eth_sendRawTransaction").cloned().collect();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["params"], json!(["0x02f801"]));
        // ... and "already known" from it means it has the transaction: sent, with the signed hash.
        let (mute, _) = mute_on_send();
        let known = chain_node(|_| rpc_err(-32000, "already known"));
        let p = pool(&[&mute, &known.url]);
        assert_eq!(p.send_raw(&raw, hash).unwrap(), hash);
        // Any other refusal after a possible delivery is unknown, never a refusal.
        let (mute, _) = mute_on_send();
        let low = chain_node(|_| rpc_err(-32000, "nonce too low"));
        let p = pool(&[&mute, &low.url]);
        assert!(matches!(p.send_raw(&raw, hash), Err(RpcError::Unknown(_))));
        // A node that is down before the send (its chain check fails) never saw it: the next
        // node's refusal stands.
        let low = chain_node(|_| rpc_err(-32000, "nonce too low"));
        assert!(matches!(pool(&[&dead(), &low.url]).send_raw(&raw, hash), Err(RpcError::Refused(_))));
        // Nobody answers: unknown.
        let (m1, _) = mute_on_send();
        let (m2, _) = mute_on_send();
        assert!(matches!(pool(&[&m1, &m2]).send_raw(&raw, hash), Err(RpcError::Unknown(_))));
        assert!(matches!(pool(&[&dead(), &dead()]).send_raw(&raw, hash), Err(RpcError::Unknown(_))));
    }

    #[test]
    fn a_receipt_another_node_has_is_found() {
        let blind = chain_node(|_| ok(Value::Null));
        let seen = chain_node(|_| ok(json!({"status": "0x1"})));
        let p = pool(&[&blind.url, &seen.url]);
        assert_eq!(p.call_found("eth_getTransactionReceipt", json!(["0xabc"])).unwrap()["status"], "0x1");
        assert_eq!(p.health.borrow().fails[0], 0, "a null is not a failure");
        // Every node says null: null.
        let p = pool(&[&blind.url, &dead()]);
        assert!(p.call_found("eth_getTransactionReceipt", json!(["0xabc"])).unwrap().is_null());
        // A plain read takes the first answer, null or not.
        let p = pool(&[&blind.url, &seen.url]);
        assert!(p.call("eth_getTransactionReceipt", json!(["0xabc"])).unwrap().is_null());
    }

    #[test]
    fn the_node_list_and_its_labels() {
        let e = |a, b, c| endpoints(a, b, c).map(|(l, f, both)| (l, f, both));
        assert_eq!(e(None, None, "http://anvil:8545"), Ok((vec!["http://anvil:8545".to_string()], "evm.rpc", false)));
        assert_eq!(e(None, Some("https://one"), "http://anvil:8545"), Ok((vec!["https://one".to_string()], "EVM_RPC", false)));
        assert_eq!(e(Some(""), Some("http://anvil:8545"), ""), Ok((vec!["http://anvil:8545".to_string()], "EVM_RPC", false)), "run.sh's local profile empties EVM_RPCS");
        assert_eq!(e(Some(" https://a/k , https://b ,"), Some("https://c"), "x"), Ok((vec!["https://a/k".to_string(), "https://b".to_string()], "EVM_RPCS", true)));
        assert_eq!(e(None, None, "https://a,https://b").unwrap().0.len(), 2);
        assert!(e(None, None, "").is_err());
        assert!(e(Some(","), None, "").is_err());
        let err = e(Some("https://a,ftp://secret-key"), None, "").unwrap_err();
        assert!(err.contains("#2") && !err.contains("secret"), "{err}");
        assert_eq!(label(0, "https://base.example/v2/SECRET"), "#1 base.example");
        assert_eq!(label(2, "https://user:pw@rpc.example:8443/x?key=1"), "#3 rpc.example");
    }
}
