//! The worker's side: one blocking call, [`claim`], that runs the whole flow unattended.
//!
//! 0. Once, with an invite code: [`redeem`] registers the worker key in a role.
//! 1. `GET /v1/info` for the faucet id (part of every signed message).
//! 2. Sign a challenge request with the worker key; `POST /v1/challenge`.
//! 3. Check the server's PoW parameters against hard [`Bounds`]; mine with a deadline.
//! 4. Sign the claim (binds the payout address to this challenge); `POST /v1/claim` with the
//!    address sealed to the faucet's `seal_pub` from step 1 (PQ-G14a, W9: `crate::seal`).
//! 5. Poll `POST /v1/status` until the payout is sent, refused, or `max_wait` passes.
//!
//! The worker passes its own `ureq::Agent` (so its SOCKS5/Nym routing applies) and a signing
//! closure over its hot key (so the secret never crosses into this crate). Nothing here logs.

use crate::pow::{self, Bounds, Params};
use crate::proto::{self, Kind};
use crate::sig::{Address, eip191_hash, fmt_address};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

pub struct Claim<'a> {
    /// Faucet base URL, e.g. `https://faucet.prebeta.example`. Must be https unless loopback
    /// (or `Options::allow_plain_http`).
    pub url: &'a str,
    pub kind: Kind,
    /// The worker's invited key (its EVM hot key address).
    pub key: Address,
    /// Payout address: a unified address with an Orchard receiver (`zec`) or `0x…` (`evm`).
    pub to: &'a str,
}

#[derive(Clone, Debug)]
pub struct Options {
    pub bounds: Bounds,
    /// Give up mining after this long (also capped by the challenge's own expiry).
    pub max_solve: Duration,
    /// How long to wait for the payout to be sent after the claim is accepted.
    pub max_wait: Duration,
    pub poll: Duration,
    /// Allow `http://` to a non-loopback host (private network only; never over Nym).
    pub allow_plain_http: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self { bounds: pow::CLIENT_BOUNDS, max_solve: Duration::from_secs(20 * 60), max_wait: Duration::from_secs(10 * 60), poll: Duration::from_secs(5), allow_plain_http: false }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The faucet said no. `code` is one of `not_invited`, `cap_reached`, `rate_limited`,
    /// `bad_address`, `float_low`, `bad_pow`, … `retry_after` is in seconds when the server
    /// gave one (for `cap_reached`: until the next UTC day).
    Refused { code: String, retry_after: Option<u64> },
    /// Overloaded; try again after `retry_after` seconds.
    Busy { retry_after: u64 },
    /// The server asked for proof-of-work parameters outside our bounds. Do not retry.
    Bounds(String),
    /// Mining or the payout wait ran out of time.
    Timeout(&'static str),
    /// The payout was attempted and failed on the server's side.
    Failed { code: String },
    Transport(String),
    Protocol(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Refused { code, retry_after } => write!(f, "faucet refused: {code}{}", retry_after.map(|s| format!(" (retry in {s} s)")).unwrap_or_default()),
            Error::Busy { retry_after } => write!(f, "faucet busy, retry in {retry_after} s"),
            Error::Bounds(e) => write!(f, "faucet proof-of-work parameters refused: {e}"),
            Error::Timeout(w) => write!(f, "timed out {w}"),
            Error::Failed { code } => write!(f, "payout failed: {code}"),
            Error::Transport(e) => write!(f, "faucet unreachable: {e}"),
            Error::Protocol(e) => write!(f, "faucet protocol error: {e}"),
        }
    }
}
impl std::error::Error for Error {}

#[derive(Debug)]
pub struct Receipt {
    /// Transaction ids of the payout (EVM: ETH then each token; ZEC: one txid).
    pub txids: Vec<String>,
}

/// Signs a 32-byte prehash with the worker key: returns `r ‖ s ‖ v` (v = 27/28 or 0/1).
pub type Signer<'a> = &'a dyn Fn(&[u8; 32]) -> Result<[u8; 65], String>;

fn check_url(url: &str, allow_plain: bool) -> Result<String, Error> {
    let u = url.trim_end_matches('/');
    if u.contains('?') || u.contains('#') {
        return Err(Error::Protocol("faucet URL must not carry a query or fragment"));
    }
    if u.starts_with("https://") {
        return Ok(u.to_string());
    }
    if let Some(rest) = u.strip_prefix("http://") {
        let host = rest.split('/').next().unwrap_or("");
        let host = if host.starts_with('[') { host.split(']').next().unwrap_or("").trim_start_matches('[') } else { host.split(':').next().unwrap_or("") };
        if allow_plain || matches!(host, "127.0.0.1" | "localhost" | "::1") {
            return Ok(u.to_string());
        }
    }
    Err(Error::Protocol("faucet URL must be https (plain http only to loopback)"))
}

fn read(mut resp: ureq::http::Response<ureq::Body>) -> Result<(u16, Value), Error> {
    let status = resp.status().as_u16();
    let body = resp.body_mut().with_config().limit(64 * 1024).read_to_vec().map_err(|e| Error::Transport(e.to_string()))?;
    let v: Value = serde_json::from_slice(&body).map_err(|_| Error::Protocol("reply is not JSON"))?;
    Ok((status, v))
}

fn post(agent: &ureq::Agent, url: &str, body: &Value) -> Result<(u16, Value), Error> {
    let resp = agent
        .post(url)
        .config()
        .http_status_as_error(false)
        .build()
        .header("content-type", "application/json")
        .send(body.to_string())
        .map_err(|e| Error::Transport(e.to_string()))?;
    read(resp)
}

fn refusal(status: u16, v: &Value) -> Error {
    let code = proto::clean_code(v["error"].as_str().unwrap_or(""));
    let retry_after = v["retry_after"].as_u64();
    if status == 503 {
        return Error::Busy { retry_after: retry_after.unwrap_or(30).min(3600) };
    }
    Error::Refused { code, retry_after }
}

fn hexfield<const N: usize>(v: &Value, k: &str) -> Result<[u8; N], Error> {
    v[k].as_str().and_then(crate::hex::decode_fixed::<N>).ok_or(Error::Protocol("malformed challenge"))
}

fn info(agent: &ureq::Agent, base: &str) -> Result<Value, Error> {
    let resp = agent.get(format!("{base}/v1/info")).config().http_status_as_error(false).build().call().map_err(|e| Error::Transport(e.to_string()))?;
    let (st, info) = read(resp)?;
    if st != 200 {
        return Err(refusal(st, &info));
    }
    Ok(info)
}

fn faucet_id_of(info: &Value) -> Result<String, Error> {
    info["faucet_id"].as_str().filter(|s| !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_graphic())).map(String::from).ok_or(Error::Protocol("bad faucet_id"))
}

fn faucet_id(agent: &ureq::Agent, base: &str) -> Result<String, Error> {
    faucet_id_of(&info(agent, base)?)
}

/// The claim's body: the payout address only as a box to the faucet's published key, so a
/// recording of this classical-TLS hop holds no address (PQ-G14a, W9). A faucet without a key
/// is refused: no plain fallback.
pub fn claim_body(info: &Value, faucet_id: &str, id_hex: &str, nonce: u64, to: &str, sig: &[u8; 65]) -> Result<Value, Error> {
    let pk = info["seal_pub"].as_str().and_then(crate::seal::parse_public_hex).ok_or(Error::Protocol("faucet publishes no seal key (seal_pub)"))?;
    let sealed = crate::seal::seal_hex(&pk, &crate::seal::context("faucet", faucet_id, "to"), to).map_err(|_| Error::Protocol("sealing the payout address failed"))?;
    Ok(json!({"id": id_hex, "nonce": nonce, "to_sealed": sealed, "sig": format!("0x{}", crate::hex::encode(sig))}))
}

/// Redeems an invite code once, registering `key` in `role` (e.g. `light`, `lp`). Codes are
/// bearer tokens: keep them out of logs. `already_registered` means the key is in already.
pub fn redeem(agent: &ureq::Agent, url: &str, code: &str, role: &str, key: Address, sign: Signer, allow_plain_http: bool) -> Result<(), Error> {
    let base = check_url(url, allow_plain_http)?;
    let faucet_id = faucet_id(agent, &base)?;
    let k = fmt_address(&key);
    let ts = proto::now_unix();
    let s = sign(&eip191_hash(proto::redeem_message(&faucet_id, role, &k, ts).as_bytes())).map_err(|_| Error::Protocol("signer failed"))?;
    let body = json!({"code": code, "role": role, "key": k, "ts": ts, "sig": format!("0x{}", crate::hex::encode(&s))});
    let (st, v) = post(agent, &format!("{base}/v1/redeem"), &body)?;
    if st == 200 { Ok(()) } else { Err(refusal(st, &v)) }
}

/// Runs the full claim. Blocking; mining takes minutes by design, so call it from a thread
/// that may block (the worker's funding step).
pub fn claim(agent: &ureq::Agent, c: &Claim, sign: Signer, opt: &Options) -> Result<Receipt, Error> {
    let base = check_url(c.url, opt.allow_plain_http)?;
    let key = fmt_address(&c.key);

    // 1. info (the faucet id and its seal key)
    let info = info(agent, &base)?;
    let faucet_id = faucet_id_of(&info)?;

    // 2. challenge
    let ts = proto::now_unix();
    let rid = proto::random_rid();
    let msg = proto::challenge_message(&faucet_id, c.kind, &key, ts, &rid);
    let s = sign(&eip191_hash(msg.as_bytes())).map_err(|_| Error::Protocol("signer failed"))?;
    let body = json!({"kind": c.kind.as_str(), "key": key, "ts": ts, "rid": rid, "sig": format!("0x{}", crate::hex::encode(&s))});
    let (st, ch) = post(agent, &format!("{base}/v1/challenge"), &body)?;
    if st != 200 {
        return Err(refusal(st, &ch));
    }
    let id: [u8; 16] = hexfield(&ch, "id")?;
    let seed: [u8; 32] = hexfield(&ch, "seed")?;
    let p = &ch["pow"];
    let num = |k: &str| p[k].as_u64().filter(|x| *x <= u32::MAX as u64).map(|x| x as u32).ok_or(Error::Protocol("malformed pow parameters"));
    let params = Params { m_kib: num("m_kib")?, t: num("t")?, p: num("p")?, difficulty: num("difficulty")?.min(255) as u8 };
    params.check(&opt.bounds).map_err(Error::Bounds)?;

    // 3. mine, within our own deadline and the challenge's
    let expires_in = ch["expires_in"].as_u64().unwrap_or(0).min(24 * 3600);
    let budget = opt.max_solve.min(Duration::from_secs(expires_in.saturating_sub(10)));
    let deadline = Instant::now() + budget;
    let nonce = pow::solve(params, &seed, pow::attempt_limit(&params), Some(deadline)).ok_or(Error::Timeout("mining the proof of work"))?;

    // 4. claim
    let id_hex = crate::hex::encode(&id);
    let msg = proto::claim_message(&faucet_id, &id_hex, &crate::hex::encode(&seed), nonce, c.kind, c.to);
    let s = sign(&eip191_hash(msg.as_bytes())).map_err(|_| Error::Protocol("signer failed"))?;
    let body = claim_body(&info, &faucet_id, &id_hex, nonce, c.to, &s)?;
    let (st, r) = post(agent, &format!("{base}/v1/claim"), &body)?;
    if st != 202 {
        return Err(refusal(st, &r));
    }
    let ticket = r["ticket"].as_str().filter(|t| t.len() == 32 && t.bytes().all(|b| b.is_ascii_hexdigit())).ok_or(Error::Protocol("bad ticket"))?.to_string();

    // 5. wait for the payout
    let until = Instant::now() + opt.max_wait;
    loop {
        let (st, v) = post(agent, &format!("{base}/v1/status"), &json!({"ticket": ticket}))?;
        if st != 200 {
            return Err(refusal(st, &v));
        }
        match v["state"].as_str().unwrap_or("") {
            "sent" => {
                let txids = v["txids"].as_array().map(|a| a.iter().filter_map(|t| t.as_str()).filter(|t| t.len() <= 80 && t.bytes().all(|b| b.is_ascii_hexdigit() || b == b'x')).map(String::from).collect()).unwrap_or_default();
                return Ok(Receipt { txids });
            }
            "rejected" => return Err(Error::Refused { code: proto::clean_code(v["reason"].as_str().unwrap_or("")), retry_after: v["retry_after"].as_u64() }),
            "failed" => return Err(Error::Failed { code: proto::clean_code(v["reason"].as_str().unwrap_or("")) }),
            _ => {}
        }
        if Instant::now() >= until {
            return Err(Error::Timeout("waiting for the payout"));
        }
        std::thread::sleep(opt.poll);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert!(check_url("https://f.example/", false).is_ok());
        assert!(check_url("http://127.0.0.1:8610", false).is_ok());
        assert!(check_url("http://[::1]:8610", false).is_ok());
        assert!(check_url("http://localhost:8610", false).is_ok());
        assert!(check_url("http://faucet.example", false).is_err());
        assert!(check_url("http://faucet.example", true).is_ok());
        assert!(check_url("https://f.example/?to=0xabc", false).is_err());
        assert!(check_url("ftp://f.example", false).is_err());
        assert!(check_url("http://127.0.0.1.evil.example", false).is_err());
    }

    /// PQ-G14a (W9): the claim carries the payout address only as a box to the faucet's key.
    #[test]
    fn the_claim_body_seals_the_payout_address() {
        let sk = crate::seal::secret_from_pepper(&[7; 32], "faucet");
        let ua = "utest1payoutaddressofatester";
        let info = json!({"faucet_id": "f-1", "seal_pub": crate::seal::public_hex(sk.public())});
        let b = claim_body(&info, "f-1", "00", 5, ua, &[1; 65]).unwrap();
        assert!(b.get("to").is_none() && !b.to_string().contains(ua), "no address in the body");
        assert_eq!(crate::seal::open_hex(&sk, &crate::seal::context("faucet", "f-1", "to"), b["to_sealed"].as_str().unwrap()).unwrap(), ua);
        assert_eq!(claim_body(&json!({"faucet_id": "f-1"}), "f-1", "00", 5, ua, &[1; 65]).unwrap_err(), Error::Protocol("faucet publishes no seal key (seal_pub)"));
        assert!(b.to_string().len() < crate::proto::MAX_BODY);
    }
}
