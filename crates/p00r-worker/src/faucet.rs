//! Pre-beta faucet client: registers the hot key with an invite code once, then tops up the
//! hot key (ETH plus test tokens) and, for LPs, ZEC when a balance runs low. The protocol is
//! the `p00r-faucet` crate's client (`infra/faucet/README.md`, "Worker integration"); this
//! module only decides when to call it and what to do with the answer.
//!
//! - **Identity:** the EVM hot key (`KEYSTORE`). Dev accounts (the sim) can't sign, so the
//!   faucet needs a keystore.
//! - **Transport:** `net::send_agent()`: the Nym mixnet when the privacy layer is on, else the
//!   operator's `SOCKS_PROXY`. `FAUCET_URL` must be `https://`, or `http://` to loopback.
//! - **Redeem:** with `FAUCET_CODE` set and no marker file yet, `redeem` once in `FAUCET_ROLE`
//!   (default `lp` for the lp role, else `light`); `already_registered` counts as success. The
//!   marker (`<KEYSTORE>.faucet`, or `FAUCET_MARKER`) records only that it's done. The code is
//!   never logged.
//! - **Claims** run on their own thread (mining takes minutes by design), checked every
//!   `FAUCET_CHECK_SECS` (default 600):
//!   - `evm` when the hot key holds less than `FAUCET_MIN_ETH` (default 0.005) ETH, or less
//!     than `FAUCET_MIN_TZZEC` tzZEC (default 0: off);
//!   - `zec` to `FAUCET_ZEC_UA` (a unified address with an Orchard receiver) when the LP
//!     wallet holds less than `FAUCET_MIN_ZEC` (default 1) ZEC. Needs the `zwallet` build.
//! - **Answers** (per kind): `cap_reached` / `daily_cap_reached` wait `retry_after` (the next
//!   UTC day); `Busy` waits its `retry_after`; `not_invited` waits 6 h (an admin may approve the
//!   key); `Bounds` stops that kind for good and alerts (the server asks for more work than our
//!   hard bounds); anything else backs off exponentially, 5 min up to 6 h.

use crate::evmkey::HotKey;
use crate::log_line;
use alloy_primitives::{Address, B256, U256};
use anyhow::{Context, Result, bail};
use p00r_faucet::client::{self, Claim, Error, Options};
use p00r_faucet::proto::Kind;
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub struct Faucet {
    url: String,
    key: HotKey,
    role: String,
    code: Option<String>,
    marker: PathBuf,
}

/// `https://…`, or `http://` to a loopback host. No query or fragment.
pub fn check_url(url: &str) -> Result<()> {
    let u = url.trim_end_matches('/');
    anyhow::ensure!(!u.contains('?') && !u.contains('#'), "FAUCET_URL must not carry a query or fragment");
    if u.starts_with("https://") && u.len() > "https://".len() {
        return Ok(());
    }
    if let Some(rest) = u.strip_prefix("http://") {
        let auth = rest.split('/').next().unwrap_or("");
        let host = if let Some(h) = auth.strip_prefix('[') { h.split(']').next().unwrap_or("") } else { auth.split(':').next().unwrap_or("") };
        if matches!(host, "127.0.0.1" | "localhost" | "::1") {
            return Ok(());
        }
    }
    bail!("FAUCET_URL must be https:// (plain http only to loopback)")
}

pub(crate) fn sign_with(key: &HotKey) -> impl Fn(&[u8; 32]) -> std::result::Result<[u8; 65], String> + '_ {
    move |h: &[u8; 32]| {
        let (y, r, s) = key.sign_hash(B256::from(*h)).map_err(|e| e.to_string())?;
        let mut out = [0u8; 65];
        out[..32].copy_from_slice(&r.to_be_bytes::<32>());
        out[32..64].copy_from_slice(&s.to_be_bytes::<32>());
        out[64] = 27 + y as u8;
        Ok(out)
    }
}

impl Faucet {
    /// None when `FAUCET_URL` is unset.
    pub fn from_env(worker_role: &str) -> Result<Option<Self>> {
        let Some(url) = std::env::var("FAUCET_URL").ok().filter(|u| !u.is_empty()) else { return Ok(None) };
        check_url(&url)?;
        let ks = std::env::var("KEYSTORE").context("the faucet identifies this worker by its hot key: set KEYSTORE")?;
        let key = HotKey::load(ks.as_ref(), &crate::evmkey::password_path()?)?;
        let role = std::env::var("FAUCET_ROLE").unwrap_or_else(|_| if worker_role == "lp" { "lp".into() } else { "light".into() });
        anyhow::ensure!(!role.is_empty() && role.len() <= 32 && role.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'), "FAUCET_ROLE must be a short lowercase word");
        let marker = std::env::var("FAUCET_MARKER").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from(format!("{ks}.faucet")));
        Ok(Some(Self { url, key, role, code: std::env::var("FAUCET_CODE").ok().filter(|c| !c.is_empty()), marker }))
    }

    pub fn address(&self) -> Address {
        self.key.address
    }

    /// Redeems `FAUCET_CODE` unless the marker says it was done. `already_registered` is success.
    pub fn redeem_once(&self) -> Result<()> {
        let Some(code) = &self.code else { return Ok(()) };
        if self.marker.exists() {
            return Ok(());
        }
        let sign = sign_with(&self.key);
        match client::redeem(crate::net::send_agent_for(&self.url), &self.url, code, &self.role, self.key.address.0.0, &sign, false) {
            Ok(()) => log_line("faucet", &format!("invite code redeemed: this key is registered as {}", self.role)),
            Err(Error::Refused { code, .. }) if code == "already_registered" => log_line("faucet", "this key was already registered"),
            Err(e) => bail!("faucet redeem: {e}"),
        }
        crate::evmkey::write_new_private(&self.marker, b"registered\n").or_else(|e| if self.marker.exists() { Ok(()) } else { Err(e) })
    }

    pub fn claim(&self, kind: Kind, to: &str) -> std::result::Result<client::Receipt, Error> {
        let sign = sign_with(&self.key);
        let c = Claim { url: &self.url, kind, key: self.key.address.0.0, to };
        client::claim(crate::net::send_agent_for(&self.url), &c, &sign, &Options::default())
    }
}

/// What to do after a claim attempt.
#[derive(Debug, PartialEq, Eq)]
pub enum Next {
    /// Try again (if still low) after this long.
    After(Duration),
    /// Never again in this process: the server's proof-of-work parameters are out of bounds.
    Stop,
}

const HOUR: u64 = 3600;

/// The retry policy of `infra/faucet/README.md` §"Worker integration" 4. `failures` counts
/// consecutive failures of this kind (for the backoff), including this one.
pub fn next_after(r: &std::result::Result<client::Receipt, Error>, failures: u32) -> Next {
    let backoff = || Duration::from_secs((300u64 << failures.saturating_sub(1).min(7)).min(6 * HOUR));
    match r {
        // Funds arrive with the next blocks; the balance check reruns after the usual period.
        Ok(_) => Next::After(Duration::ZERO),
        Err(Error::Refused { code, retry_after }) => match code.as_str() {
            "cap_reached" | "daily_cap_reached" => Next::After(Duration::from_secs(retry_after.unwrap_or(6 * HOUR).clamp(60, 36 * HOUR))),
            "not_invited" | "role_not_paid" => Next::After(Duration::from_secs(6 * HOUR)),
            // The demo's run is over (RUN_ENDS_AT): the faucet pays nothing more, ever.
            "run_ended" => Next::Stop,
            _ => Next::After(retry_after.map(|s| Duration::from_secs(s.clamp(60, 36 * HOUR))).unwrap_or_else(backoff)),
        },
        Err(Error::Busy { retry_after }) => Next::After(Duration::from_secs((*retry_after).clamp(5, HOUR))),
        Err(Error::Bounds(_)) => Next::Stop,
        Err(_) => Next::After(backoff()),
    }
}

/// Balances the funder checks, in wei / tzat / zat. None: not known (skip that kind).
pub struct Balances {
    pub eth: Option<U256>,
    pub tzzec: Option<U256>,
    pub zec: Option<u64>,
}

pub type Probe = Box<dyn FnMut() -> Result<Balances> + Send>;

struct Lane {
    kind: Kind,
    not_before: Instant,
    failures: u32,
    stopped: bool,
}

fn units_env(k: &str, d: &str, decimals: u32) -> Result<U256> {
    Ok(U256::from(crate::budget::parse_units(&std::env::var(k).unwrap_or_else(|_| d.into()), decimals).with_context(|| k.to_string())?))
}

/// Starts the funding thread: redeems once, then claims whenever a balance is low.
pub fn spawn(f: Faucet, mut probe: Probe) -> Result<()> {
    let min_eth = units_env("FAUCET_MIN_ETH", "0.005", 18)?;
    let min_tz = units_env("FAUCET_MIN_TZZEC", "0", 8)?;
    let min_zec: u64 = units_env("FAUCET_MIN_ZEC", "1", 8)?.try_into().context("FAUCET_MIN_ZEC")?;
    let zec_to = std::env::var("FAUCET_ZEC_UA").ok().filter(|s| !s.is_empty());
    let period = Duration::from_secs(std::env::var("FAUCET_CHECK_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(600).max(30));
    std::thread::Builder::new().name("faucet".into()).spawn(move || {
        if let Err(e) = f.redeem_once() {
            log_line("faucet", &format!("{e:#}; will not claim until the key is registered"));
        }
        let evm_to = format!("{:#x}", f.address());
        let now = Instant::now();
        let mut lanes = [Lane { kind: Kind::Evm, not_before: now, failures: 0, stopped: false }, Lane { kind: Kind::Zec, not_before: now, failures: 0, stopped: zec_to.is_none() }];
        loop {
            match probe() {
                Err(e) => log_line("faucet", &format!("balance check failed: {e}")),
                Ok(b) => {
                    for l in lanes.iter_mut().filter(|l| !l.stopped && Instant::now() >= l.not_before) {
                        let (low, to) = match l.kind {
                            Kind::Evm => (b.eth.is_some_and(|e| e < min_eth) || (!min_tz.is_zero() && b.tzzec.is_some_and(|t| t < min_tz)), evm_to.as_str()),
                            Kind::Zec => (b.zec.is_some_and(|z| z < min_zec), zec_to.as_deref().unwrap_or("")),
                        };
                        if !low {
                            continue;
                        }
                        log_line("faucet", &format!("{} balance low: claiming (proof of work, a few minutes)", l.kind.as_str()));
                        let r = f.claim(l.kind, to);
                        l.failures = if r.is_ok() { 0 } else { l.failures + 1 };
                        match &r {
                            Ok(rc) => log_line("faucet", &format!("{} payout sent ({} transaction(s))", l.kind.as_str(), rc.txids.len())),
                            Err(Error::Bounds(e)) => log_line("faucet", &format!("ALERT {} claims stopped: the faucet asks for proof-of-work parameters outside our bounds ({e})", l.kind.as_str())),
                            Err(e) => log_line("faucet", &format!("{} claim: {e}", l.kind.as_str())),
                        }
                        match next_after(&r, l.failures) {
                            Next::Stop => l.stopped = true,
                            Next::After(d) => l.not_before = Instant::now() + d,
                        }
                    }
                }
            }
            std::thread::sleep(period);
        }
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn faucet_url_must_be_https_or_loopback() {
        for ok in ["https://faucet.example", "https://faucet.example/", "http://127.0.0.1:8610", "http://localhost:8610", "http://[::1]:8610"] {
            assert!(check_url(ok).is_ok(), "{ok}");
        }
        for bad in ["http://faucet.example", "http://10.0.0.5:8610", "http://127.0.0.1.evil.example", "https://", "https://f.example/?to=0x1", "ftp://f.example", "faucet.example"] {
            assert!(check_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn retry_policy_follows_the_faucet_readme() {
        let refused = |c: &str, ra| Err(Error::Refused { code: c.into(), retry_after: ra });
        // caps: until the next UTC day, as the server says
        assert_eq!(next_after(&refused("daily_cap_reached", Some(40_000)), 1), Next::After(Duration::from_secs(40_000)));
        assert_eq!(next_after(&refused("cap_reached", Some(5)), 1), Next::After(Duration::from_secs(60)));
        // busy: its retry_after
        assert_eq!(next_after(&Err(Error::Busy { retry_after: 30 }), 1), Next::After(Duration::from_secs(30)));
        // out-of-bounds proof of work: stop for good
        assert_eq!(next_after(&Err(Error::Bounds("m_kib".into())), 1), Next::Stop);
        // the demo's run is over (roadmap A12e): stop for good
        assert_eq!(next_after(&refused("run_ended", None), 1), Next::Stop);
        // not invited: retry rarely
        assert_eq!(next_after(&refused("not_invited", None), 1), Next::After(Duration::from_secs(6 * HOUR)));
        // transport errors back off exponentially, capped at 6 h
        assert_eq!(next_after(&Err(Error::Transport("x".into())), 1), Next::After(Duration::from_secs(300)));
        assert_eq!(next_after(&Err(Error::Transport("x".into())), 3), Next::After(Duration::from_secs(1200)));
        assert_eq!(next_after(&Err(Error::Timeout("mining")), 30), Next::After(Duration::from_secs(6 * HOUR)));
        assert_eq!(next_after(&Ok(client::Receipt { txids: vec![] }), 0), Next::After(Duration::ZERO));
    }

    #[test]
    fn signer_output_recovers_to_the_hot_key() {
        let k = HotKey::generate().unwrap();
        let h = p00r_faucet::sig::eip191_hash(b"p00r-faucet/v1 test");
        let sig = sign_with(&k)(&h).unwrap();
        assert_eq!(p00r_faucet::sig::recover(&h, &sig), Some(k.address.0.0));
    }
}
