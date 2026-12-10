//! The code-gated faucet, the tab's flow step by step (app.js `faucetCoins`, `faucetMined`,
//! `faucetPow`, `faucetZec`, `faucetTicket`), with the tab's own body builders and miner
//! (`p00r_sdk_wasm::faucet::{FaucetKey, FaucetMiner}`, the faucet crate's protocol linked
//! natively). The faucet is at `/faucet/v1/...` on the site (infra/faucet/README.md).
//!
//! 1. `GET /v1/info`.
//! 2. A role paid at redemption first (`POST /v1/redeem {code, role, to}`); a code with no slot
//!    there is a worker code:
//! 3. a key made for this one code (memory only) redeems it, lightest worker role first; then for
//!    each kind (test zZEC and gas on the EVM side, then shielded test ZEC): a challenge, the
//!    Argon2id proof of work, a claim with the payout address sealed to the faucet's key;
//! 4. each ticket followed to `sent`, then the balance read until the coins arrive.
//!
//! What differs from the tab: the shielded test ZEC is claimed to the words' shielded address
//! without waiting for a wallet to scan (slice 1 has no Zcash wallet sync; its arrival is not
//! checked), and a challenge that fails (bad_pow, ran past its time, busy) is asked again up to
//! three times in the same run, because the key that redeemed the code lives only as long as
//! this process.

use crate::site::{Config, Rpc, fmt_units};
use crate::transport::Transport;
use p00r_sdk_wasm::faucet::{FaucetKey, FaucetMiner};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

/// What each refusal means (app.js `FAUCET_SAYS`; the faucet's error codes, nothing else from it
/// is shown).
pub fn says(code: &str) -> Option<&'static str> {
    Some(match code {
        "unknown_code" => "the faucet does not know this code, or it was used already: each code pays once",
        "bad_code" => "that is not a faucet code: p00r- and 32 characters 0-9 and a-f",
        "no_slot_for_role" => "this code has no place left to redeem",
        "tree_full" => "the invitations this code belongs to are all used",
        "already_registered" => "this code was redeemed already",
        "run_ended" => "the demo's run has ended: the faucet gives no new coins",
        "rate_limited" => "the faucet is taking many requests; try again in a few minutes",
        "busy" => "the faucet is busy; try again in a minute",
        "cap_reached" | "daily_cap_reached" => "the faucet has paid what it can for today; try again tomorrow (UTC)",
        "float_low" => "the faucet is low on test coins; the project tops it up by hand, try again later",
        "bad_address" => "the faucet refused your address",
        "bad_pow" => "the faucet did not accept the proof of work; ask again",
        "stale_ts" => "this machine's clock is more than two minutes off; set it and ask again",
        "not_invited" => "the faucet does not know this run's key for your code; ask the project for a new code",
        "role_not_paid" => "your code's role is not paid in this kind of coin",
        "replayed_request" => "the faucet saw this request already; ask again",
        _ => return None,
    })
}

#[derive(Debug)]
pub enum Error {
    /// The faucet said no: its code (`[a-z_]`, cleaned) and any detail.
    Refused(String, String),
    Other(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Refused(code, extra) => match says(code) {
                Some(s) => write!(f, "{s}{extra}"),
                None => write!(f, "the faucet refused ({code}){extra}"),
            },
            Error::Other(s) => f.write_str(s),
        }
    }
}

impl From<String> for Error {
    fn from(s: String) -> Self {
        Error::Other(s)
    }
}

type R<T> = Result<T, Error>;

fn refused(code: &str) -> Error {
    Error::Refused(code.into(), String::new())
}

fn is(e: &Error, code: &str) -> bool {
    matches!(e, Error::Refused(c, _) if c == code)
}

/// Timings, so a test can run the flow fast.
#[derive(Clone, Debug)]
pub struct Options {
    /// Claim shielded test ZEC too, when the code's role pays it.
    pub zec: bool,
    /// Between two status or balance reads.
    pub poll: Duration,
    /// Status reads before giving up on a ticket (the tab: 300).
    pub ticket_reads: u32,
    /// Balance reads before giving up on the coins' arrival (the tab: 300).
    pub arrive_reads: u32,
}

impl Default for Options {
    fn default() -> Self {
        Options { zec: true, poll: Duration::from_secs(1), ticket_reads: 300, arrive_reads: 300 }
    }
}

/// What the claim did.
#[derive(Debug, Default)]
pub struct Outcome {
    pub role: String,
    pub paid_at_redeem: bool,
    pub evm_txids: Vec<String>,
    /// tzZEC that arrived at the EVM address (base units), and test ETH for gas (wei).
    pub tzzec: u128,
    pub eth: u128,
    /// The shielded test ZEC claim: its txids, and its amount in zatoshi (0 when not claimed).
    pub zec_txids: Vec<String>,
    pub zec_zat: u128,
    /// Why no shielded test ZEC was claimed, when none was.
    pub zec_skipped: Option<String>,
}

struct Faucet<'a> {
    t: &'a dyn Transport,
}

impl Faucet<'_> {
    /// app.js `faucetFetch`: JSON or a refusal by its code.
    fn fetch(&self, path: &str, body: Option<&str>) -> R<Value> {
        let full = format!("/faucet{path}");
        let r = match body {
            None => self.t.get(&full),
            Some(b) => self.t.post(&full, "application/json", b.as_bytes()),
        }
        .map_err(|e| Error::Other(format!("the faucet is not reachable ({e})")))?;
        let j = r.json().ok_or_else(|| Error::Other(format!("the faucet is not reachable (HTTP {})", r.status)))?;
        if !(200..300).contains(&r.status) {
            let code = p00r_faucet::proto::clean_code(j["error"].as_str().unwrap_or(""));
            let extra = match (code.as_str(), j["run_ends_at"].as_u64()) {
                ("run_ended", Some(t)) => format!(" (unix time {t})"),
                _ => String::new(),
            };
            return Err(Error::Refused(code, extra));
        }
        Ok(j)
    }
}

fn now() -> u64 {
    p00r_faucet::proto::now_unix()
}

/// The ZEC a role's claim pays, in zatoshi (app.js `faucetZat`).
pub fn role_zat(info: &Value, role: &str) -> u128 {
    let r = &info["roles"][role];
    let mult = r["zec"].as_u64().unwrap_or(0) as u128;
    let amounts = info["kinds"]["zec"]["amounts"].as_array();
    let Some(amounts) = amounts.filter(|_| mult > 0) else { return 0 };
    let a = amounts.iter().find(|x| x["currency"] == "ZEC").or_else(|| amounts.first());
    let v = a.and_then(|a| a["value"].as_str().and_then(|s| s.parse::<u128>().ok()).or_else(|| a["value"].as_u64().map(u128::from)));
    v.unwrap_or(0) * mult
}

/// The worker roles that pay test zZEC, lightest first (app.js `faucetMined`).
pub fn worker_roles(info: &Value) -> Vec<String> {
    let mut v: Vec<(String, u64, u64)> = info["roles"]
        .as_object()
        .map(|m| {
            m.iter()
                .filter(|(_, r)| r["at_redeem"] != true && r["evm"].as_u64().unwrap_or(0) > 0)
                .map(|(n, r)| (n.clone(), r["evm"].as_u64().unwrap_or(0), r["zec"].as_u64().unwrap_or(0)))
                .collect()
        })
        .unwrap_or_default();
    v.sort_by_key(|x| (x.1, x.2));
    v.into_iter().map(|x| x.0).collect()
}

/// Claims with `code` to the EVM address `evm_to` and, when the role pays it and `opts.zec`, to
/// the shielded address `zec_to`. `say` gets each line of progress.
pub fn claim(t: &dyn Transport, cfg: &Config, code: &str, evm_to: &str, zec_to: &str, opts: &Options, say: &dyn Fn(&str)) -> R<Outcome> {
    let f = Faucet { t };
    let rpc = Rpc::new(t);
    let tzzec = |who: &str| rpc.token_balance(&cfg.zzec, who).map_err(Error::Other);
    say("reading the faucet…");
    let info = f.fetch("/v1/info", None)?;
    let it = info.to_string();
    let (before, eth_before) = (tzzec(evm_to)?, rpc.eth_balance(evm_to)?);
    let mut out = Outcome::default();

    // A role paid at redemption first (the demo's); a code without a slot there is a worker code.
    let mut ticket = None;
    let at_redeem: Vec<String> = info["roles"].as_object().map(|m| m.iter().filter(|(_, r)| r["at_redeem"] == true).map(|(n, _)| n.clone()).collect()).unwrap_or_default();
    for role in at_redeem {
        say("redeeming your code…");
        match f.fetch("/v1/redeem", Some(&json!({"code": code, "role": role, "to": evm_to}).to_string())) {
            Ok(v) => {
                ticket = v["ticket"].as_str().map(String::from);
                out.role = role;
                out.paid_at_redeem = true;
                break;
            }
            Err(e) if is(&e, "no_slot_for_role") => continue,
            Err(e) => return Err(e),
        }
    }

    let mut zec_key = None;
    if ticket.is_none() {
        // The key exists for this one code, in memory only; dropped when this returns.
        let key = FaucetKey::new();
        let roles = worker_roles(&info);
        if roles.is_empty() {
            return Err(refused("no_slot_for_role"));
        }
        say("redeeming your code…");
        for r in &roles {
            let body = key.redeem(&it, code, r, now())?;
            match f.fetch("/v1/redeem", Some(&body)) {
                Ok(_) => {
                    out.role = r.clone();
                    break;
                }
                Err(e) if is(&e, "no_slot_for_role") => continue,
                Err(e) => return Err(e),
            }
        }
        if out.role.is_empty() {
            return Err(refused("no_slot_for_role"));
        }
        ticket = Some(pow_claim(&f, &key, &it, "evm", evm_to, say)?);
        zec_key = Some(key);
    }
    let ticket = ticket.ok_or_else(|| Error::Other("the faucet answered without a ticket".into()))?;
    out.evm_txids = follow(&f, &ticket, opts, say)?;

    // The coins on the EVM side, read until they arrive.
    let mut b = before;
    for i in 0..opts.arrive_reads {
        b = tzzec(evm_to)?;
        if b > before {
            break;
        }
        say(&format!("the faucet sent it ({}); waiting for the chain · your balance {} test zZEC · {i} s", out.evm_txids.join(", "), fmt_units(b, 8)));
        std::thread::sleep(opts.poll);
    }
    if b <= before {
        return Err(Error::Other("the faucet sent the coins but none arrived in time".into()));
    }
    out.tzzec = b - before;
    out.eth = rpc.eth_balance(evm_to)?.saturating_sub(eth_before);
    say(&format!("arrived: {} test zZEC{} · your balance {} test zZEC", fmt_units(out.tzzec, 8), if out.eth > 0 { format!(" and {} test ETH for gas", fmt_units(out.eth, 18)) } else { String::new() }, fmt_units(b, 8)));

    // A worker code's shielded test ZEC, with the same key.
    let zat = role_zat(&info, &out.role);
    match (zec_key, zat) {
        (None, _) => out.zec_skipped = Some("this code's role is paid at redemption, on the EVM side only".into()),
        (Some(_), 0) => out.zec_skipped = Some("this code's role pays no shielded test ZEC".into()),
        (Some(_), _) if !opts.zec => out.zec_skipped = Some("not asked (--no-zec)".into()),
        (Some(key), zat) => {
            let t = pow_claim(&f, &key, &it, "zec", zec_to, say).map_err(|e| Error::Other(format!("your test zZEC came; your shielded test ZEC did not: {e}")))?;
            drop(key);
            out.zec_txids = follow(&f, &t, opts, say)?;
            out.zec_zat = zat;
            say(&format!("the faucet sent {} shielded test ZEC to your shielded address; this slice does not scan our Zcash test chain, so its arrival is not checked here", fmt_units(zat, 8)));
        }
    }
    Ok(out)
}

/// One kind's claim (app.js `faucetPow`), asked again up to three times when the challenge
/// fails on the way (the key that redeemed the code does not outlive this process).
fn pow_claim(f: &Faucet, key: &FaucetKey, it: &str, kind: &str, to: &str, say: &dyn Fn(&str)) -> R<String> {
    let mut last = None;
    for attempt in 0..3 {
        if attempt > 0 {
            say("asking for a new challenge…");
        }
        match pow_once(f, key, it, kind, to, say) {
            Ok(t) => return Ok(t),
            Err(e) if ["bad_pow", "replayed_request", "busy", "challenge_expired", "unknown_challenge"].iter().any(|c| is(&e, c)) || matches!(&e, Error::Other(s) if s.contains("ran past its challenge")) => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| Error::Other("no claim".into())))
}

fn pow_once(f: &Faucet, key: &FaucetKey, it: &str, kind: &str, to: &str, say: &dyn Fn(&str)) -> R<String> {
    let what = if kind == "zec" { "shielded test ZEC" } else { "test zZEC" };
    say(&format!("asking for a proof-of-work challenge for your {what}…"));
    let ch = f.fetch("/v1/challenge", Some(&key.challenge(it, kind, now())?))?;
    let chs = ch.to_string();
    let mut miner = FaucetMiner::from_challenge(&chs)?;
    let t0 = Instant::now();
    let until = Duration::from_secs(ch["expires_in"].as_u64().unwrap_or(0).saturating_sub(15));
    let mut tried = 0u64;
    let nonce = loop {
        if let Some(n) = miner.try_some(1) {
            break n;
        }
        tried += 1;
        if miner.exhausted() {
            return Err(Error::Other("the proof of work found nothing in 32 times the expected tries; ask again".into()));
        }
        if t0.elapsed() > until {
            return Err(Error::Other("the proof of work ran past its challenge; ask again".into()));
        }
        if tried % 4 == 0 {
            let s = t0.elapsed().as_secs_f64();
            say(&format!("proof of work for your {what}: {tried} tries of about {} expected · {s:.0} s · about {:.0} ms a try", miner.expected() as u64, s / tried as f64 * 1e3));
        }
    };
    say(&format!("proof of work done in {:.1} s; claiming your {what}, your address sealed to the faucet's key…", t0.elapsed().as_secs_f64()));
    let body = key.claim(it, &chs, &nonce, kind, to)?;
    let r = f.fetch("/v1/claim", Some(&body))?;
    r["ticket"].as_str().map(String::from).ok_or_else(|| Error::Other("the faucet answered without a ticket".into()))
}

/// Follows a ticket to `sent` (app.js `faucetTicket`); its transaction ids.
fn follow(f: &Faucet, ticket: &str, opts: &Options, say: &dyn Fn(&str)) -> R<Vec<String>> {
    for i in 0..opts.ticket_reads {
        let s = f.fetch("/v1/status", Some(&json!({"ticket": ticket}).to_string()))?;
        match s["state"].as_str().unwrap_or("") {
            "sent" => {
                let ok = |t: &&str| t.len() == 66 && t.starts_with("0x") && t[2..].bytes().all(|b| b.is_ascii_hexdigit()) || t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit());
                return Ok(s["txids"].as_array().map(|a| a.iter().filter_map(|t| t.as_str()).filter(ok).map(String::from).collect()).unwrap_or_default());
            }
            "rejected" => return Err(refused(&p00r_faucet::proto::clean_code(s["reason"].as_str().unwrap_or("")))),
            "failed" => return Err(Error::Other("the payout failed on the faucet's side; ask again later".into())),
            st => {
                let w = match st {
                    "verifying" => "the faucet is checking the proof of work",
                    "queued" => "the payout is queued",
                    "sending" => "the faucet is sending it",
                    _ => "waiting for the faucet",
                };
                say(&format!("{w} · {i} s"));
            }
        }
        std::thread::sleep(opts.poll);
    }
    Err(Error::Other("the faucet did not send the payout in time".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_and_amounts() {
        let info = json!({
            "roles": {"lp": {"zec": 10, "evm": 2}, "light": {"zec": 1, "evm": 1}, "user": {"at_redeem": true, "evm": {"ETH": "1"}, "zec": 0}},
            "kinds": {"zec": {"amounts": [{"currency": "ZEC", "value": 100000}]}}
        });
        assert_eq!(worker_roles(&info), ["light", "lp"]);
        assert_eq!(role_zat(&info, "light"), 100000);
        assert_eq!(role_zat(&info, "lp"), 1000000);
        assert_eq!(role_zat(&info, "user"), 0);
    }

    #[test]
    fn refusals_in_words() {
        assert_eq!(refused("unknown_code").to_string(), "the faucet does not know this code, or it was used already: each code pays once");
        assert_eq!(refused("weird").to_string(), "the faucet refused (weird)");
    }
}
