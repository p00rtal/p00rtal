//! The miner's side of the protocol: `info`, a signed long-poll `job`, a signed `share`. The
//! caller passes its own `ureq::Agent`s (so the worker's Tor/Nym/SOCKS routing applies) and a
//! signing closure over its hot key (the secret never crosses into this crate). Nothing logs.

use crate::proto::{self, NONCE1_LEN, NONCE_LEN, PREFIX_LEN};
use p00r_faucet::sig::{Address, eip191_hash, fmt_address};
use serde_json::{Value, json};

/// A signer over an EIP-191 prehash: `r ‖ s ‖ v` (v = 27/28).
pub type Sign<'a> = &'a dyn Fn(&[u8; 32]) -> Result<[u8; 65], String>;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The pool said no: `not_invited`, `rate_limited`, `stale`, `duplicate`, `paused`, …
    /// `retry_after` in seconds when given; `d` is the difficulty to use from now on, if sent.
    Refused { code: String, retry_after: Option<u64>, d: Option<u64> },
    /// Transport failure or a reply that isn't the protocol.
    Transport(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Refused { code, retry_after: Some(s), .. } => write!(f, "pool refused: {code} (retry in {s} s)"),
            Error::Refused { code, .. } => write!(f, "pool refused: {code}"),
            Error::Transport(m) => write!(f, "pool: {m}"),
        }
    }
}
impl std::error::Error for Error {}

#[derive(Clone, Debug)]
pub struct Info {
    pub pool_id: String,
    /// The pool's published key for the payout address (`seal_pub`; PQ-G14a, W10).
    pub seal_pub: Option<p00r_faucet::seal::PublicKey>,
    pub network: String,
    pub epoch_secs: u64,
    pub share_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job {
    pub id: String,
    /// A new tip: drop older work at once.
    pub clean: bool,
    pub height: u32,
    pub prefix: [u8; PREFIX_LEN],
    pub nonce1: [u8; NONCE1_LEN],
    /// Share difficulty (milli-units) to mine at.
    pub d: u64,
    pub target: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accepted {
    /// This share was also a block the pool submitted.
    pub block: bool,
    /// Difficulty for the next shares.
    pub d: u64,
}

fn base(url: &str) -> &str {
    url.trim_end_matches('/')
}

fn reply(r: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<(u16, Value), Error> {
    let mut resp = r.map_err(|e| Error::Transport(format!("transport: {}", short(&e.to_string()))))?;
    let status = resp.status().as_u16();
    let bytes = resp.body_mut().with_config().limit(64 * 1024).read_to_vec().map_err(|_| Error::Transport("reading reply".into()))?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| Error::Transport(format!("HTTP {status}: reply is not JSON")))?;
    Ok((status, v))
}

/// Error text without URLs (they can carry hosts).
fn short(s: &str) -> String {
    s.split(' ').map(|t| if t.contains("://") { "<url>" } else { t }).collect::<Vec<_>>().join(" ").chars().take(160).collect()
}

fn refused(status: u16, v: &Value) -> Error {
    match v["error"].as_str() {
        Some(c) => Error::Refused { code: proto::clean_code(c), retry_after: v["retry_after"].as_u64(), d: v["d"].as_u64() },
        None => Error::Transport(format!("HTTP {status} without an error code")),
    }
}

fn post(agent: &ureq::Agent, url: &str, body: Value) -> Result<(u16, Value), Error> {
    reply(agent.post(url).config().http_status_as_error(false).build().header("content-type", "application/json").send(body.to_string()))
}

pub fn info(agent: &ureq::Agent, url: &str) -> Result<Info, Error> {
    let (status, v) = reply(agent.get(format!("{}/v1/info", base(url))).config().http_status_as_error(false).build().call())?;
    if status != 200 {
        return Err(refused(status, &v));
    }
    let s = |k: &str| v[k].as_str().map(str::to_string).ok_or_else(|| Error::Transport(format!("info: no {k}")));
    let pool_id = s("pool_id")?;
    if pool_id.is_empty() || pool_id.len() > 64 || !pool_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.') {
        return Err(Error::Transport("info: bad pool_id".into()));
    }
    let seal_pub = v["seal_pub"].as_str().and_then(p00r_faucet::seal::parse_public_hex);
    Ok(Info { pool_id, seal_pub, network: s("network")?, epoch_secs: v["epoch_secs"].as_u64().unwrap_or(0), share_secs: v["share_secs"].as_u64().unwrap_or(0) })
}

fn hex_fixed<const N: usize>(v: &Value, k: &str) -> Result<[u8; N], Error> {
    v[k].as_str().and_then(p00r_faucet::hex::decode_fixed::<N>).ok_or_else(|| Error::Transport(format!("job: bad {k}")))
}

/// Long-polls for work: returns at once when the pool's current job is not `have`, else when a
/// new one appears or the pool's long-poll timeout passes (then the same job comes back).
/// A non-empty `payout` goes only sealed to `seal` (the pool's `seal_pub`; PQ-G14a, W10).
#[allow(clippy::too_many_arguments)]
pub fn job(agent: &ureq::Agent, url: &str, pool_id: &str, seal: Option<&p00r_faucet::seal::PublicKey>, key: Address, have: &str, payout: &str, sign: Sign) -> Result<Job, Error> {
    let key_s = fmt_address(&key);
    let (ts, rid) = (proto::now_unix(), proto::random_rid());
    let sig = sign(&eip191_hash(proto::job_message(pool_id, &key_s, ts, &rid, have, payout).as_bytes())).map_err(Error::Transport)?;
    let body = job_body(pool_id, seal, &key_s, ts, &rid, have, payout, &sig)?;
    let (status, v) = post(agent, &format!("{}/v1/job", base(url)), body)?;
    if status != 200 {
        return Err(refused(status, &v));
    }
    let id = v["job"].as_str().filter(|s| !s.is_empty() && s.len() <= 32).ok_or_else(|| Error::Transport("job: no id".into()))?.to_string();
    let d = v["d"].as_u64().filter(|d| *d > 0).ok_or_else(|| Error::Transport("job: no d".into()))?;
    Ok(Job {
        id,
        clean: v["clean"].as_bool().unwrap_or(false),
        height: v["height"].as_u64().unwrap_or(0) as u32,
        prefix: hex_fixed(&v, "prefix")?,
        nonce1: hex_fixed(&v, "nonce1")?,
        d,
        target: proto::share_target(d),
    })
}

/// The job request's body: the payout address, when given, only as a box to the pool's key
/// (`payout_sealed`, hex; "" keeps the last one registered). No plain fallback.
#[allow(clippy::too_many_arguments)]
pub fn job_body(pool_id: &str, seal: Option<&p00r_faucet::seal::PublicKey>, key: &str, ts: u64, rid: &str, have: &str, payout: &str, sig: &[u8; 65]) -> Result<Value, Error> {
    let sealed = if payout.is_empty() {
        String::new()
    } else {
        let pk = seal.ok_or_else(|| Error::Transport("the pool publishes no seal key (seal_pub): the payout address is not sent in clear".into()))?;
        p00r_faucet::seal::seal_hex(pk, &p00r_faucet::seal::context("pool", pool_id, "payout"), payout).map_err(|e| Error::Transport(format!("sealing the payout address: {e}")))?
    };
    Ok(json!({"key": key, "ts": ts, "rid": rid, "have": have, "payout_sealed": sealed, "sig": format!("0x{}", crate::hex(sig))}))
}

/// Submits one share (`d` is the difficulty it was mined at; the hash must meet it).
pub fn share(agent: &ureq::Agent, url: &str, pool_id: &str, key: Address, job: &str, nonce: &[u8; NONCE_LEN], sol: &[u8], d: u64, sign: Sign) -> Result<Accepted, Error> {
    let key_s = fmt_address(&key);
    let sig = sign(&eip191_hash(proto::share_message(pool_id, job, &key_s, nonce, sol, d).as_bytes())).map_err(Error::Transport)?;
    let body = json!({"job": job, "nonce": crate::hex(nonce), "sol": crate::hex(sol), "d": d, "key": key_s, "sig": format!("0x{}", crate::hex(&sig))});
    let (status, v) = post(agent, &format!("{}/v1/share", base(url)), body)?;
    if status != 200 || v["ok"].as_bool() != Some(true) {
        return Err(refused(status, &v));
    }
    Ok(Accepted { block: v["block"].as_bool().unwrap_or(false), d: v["d"].as_u64().filter(|d| *d > 0).unwrap_or(d) })
}
