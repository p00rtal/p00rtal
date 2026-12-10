//! Opt-in alert notifications: tell a challenged payer, LP or watcher on another device in time.
//!
//! The risk of losing an honest claim is driven by being offline when challenged, not by
//! storage (an internal record §7: a lone phone ≈ 0.5% at 72 h,
//! 0.003% with a second device). An alert on another device closes most of that gap until
//! better tools exist. The channel comparison is an internal record.
//!
//! **Off unless a backend is configured.** Each backend is opt-in; several may be on at once.
//!
//! | Backend | Env | Transport | Who can read the alert |
//! |---|---|---|---|
//! | ntfy | `NOTIFY_NTFY_URL` (`https://host/topic`), `NOTIFY_NTFY_TOKEN` | HTTPS POST | the ntfy server (and Google, for the Play build on ntfy.sh) |
//! | email (via ntfy) | `NOTIFY_NTFY_EMAIL` | the ntfy server mails it (`Email:` header) | the ntfy server, its mail relay and your mail provider |
//! | webhook | `NOTIFY_WEBHOOK_URL`, `NOTIFY_WEBHOOK_TOKEN` | HTTPS POST `{"text",..}` | the receiving service |
//! | Telegram | `NOTIFY_TELEGRAM_TOKEN`, `NOTIFY_TELEGRAM_CHAT` | HTTPS POST `sendMessage` | **Telegram** (bot chats are not end-to-end encrypted) |
//! | Matrix | `NOTIFY_MATRIX_URL`, `NOTIFY_MATRIX_ROOM`, `NOTIFY_MATRIX_TOKEN` | HTTPS PUT (client-server API) | the homeserver (plain `m.text`), unless the URL is a local E2EE proxy |
//! | Signal | `NOTIFY_SIGNAL_URL` (a local `signal-cli daemon --http`), `NOTIFY_SIGNAL_TO` | local JSON-RPC | the recipient only (E2EE) |
//! | SimpleX | `NOTIFY_SIMPLEX_WS` (a local `simplex-chat -p PORT`), `NOTIFY_SIMPLEX_TO` | local WebSocket | the recipient only (E2EE) |
//!
//! - **Messages reveal nothing**: "p00rtal: action needed on your worker, deadline in N h". No
//!   worker address or id, amounts, txids, chains, fill ids or worker NAME. `NOTIFY_ALIAS` (e.g.
//!   `phone-2`) is an optional local label, meaningless to outsiders, shown as "p00rtal
//!   (phone-2): …"; the on-chain worker address is never sent, because it would link the chat or
//!   email identity to the worker (check the details yourself: `p00r-worker status`, or the
//!   explorer). Only the end-to-end encrypted channels (Signal, SimpleX) may opt into detail
//!   (`NOTIFY_<B>_DETAIL=full`: the event, the fill or checkpoint number, the chain id, NAME).
//!   Keys, openings and txids are never in any alert: the text is built here from typed fields.
//! - **Timing still leaks**: an alert a few seconds after an on-chain challenge links the chat
//!   account to the challenged address for whoever reads the alerts. Prefer an E2EE or
//!   self-hosted channel where that matters.
//! - **Routing**: remote backends use the send route of src/net.rs (the Nym mixnet, Tor when it
//!   is unreachable, or SOCKS_PROXY); local ones (loopback, LAN) go direct. Signal and SimpleX
//!   must be on loopback: the worker talks to their local client, never to their servers.
//! - **Classical TLS** (PQ-G14a, W6): the worker's TLS offers X25519 only and an onion is Tor's
//!   ntor, so a remote backend's secret (topic or webhook URL, token, the ntfy e-mail address)
//!   could be read from a recording once X25519 breaks. The loopback Signal and SimpleX backends
//!   are the recommended default; with any remote one configured, start-up logs one `WARNING`
//!   naming each such backend and what it sends (names only). No backend is removed.
//! - **Secrets** (bot tokens, access tokens, topic and webhook URLs) come from the environment
//!   or from `NAME_FILE` (a file, normally under the gitignored `secrets/`), and are never
//!   logged or printed: every error is scrubbed of them.
//! - **Never blocks a role**: alerts go to one background thread through a bounded queue. Each
//!   alert has a key and is sent once per key. Failed sends retry with doubling waits
//!   (`NOTIFY_RETRIES`, default 5; `NOTIFY_RETRY_SECS`, default 10, capped at 300) until the
//!   deadline. A backend sends at most `NOTIFY_MAX_PER_HOUR` (default 20); the rest are counted
//!   and announced with the next alert.
//! - **Liveness**: every successful chain read (`Ctx::now`) marks the worker alive. With no read
//!   for `NOTIFY_STALL_SECS` (default 900), or a chain head older than `NOTIFY_LAG_SECS` (default
//!   900), the worker sends a "lagging" alert. Its own alerts can't report it dead, so
//!   `NOTIFY_HEARTBEAT_URL` gets a POST every `NOTIFY_HEARTBEAT_SECS` (default 300) while it is
//!   alive: a Healthchecks-style dead-man's switch, or `p00r-worker notify-watch` on the second
//!   device, which alerts when the heartbeats stop.
//!
//! One-shots: `notify-test` sends a test alert through every configured backend and prints
//! which ones worked; `notify-watch` is the second device's side (`HEARTBEAT_LISTEN`,
//! `HEARTBEAT_TOKEN`, `HEARTBEAT_MAX_SILENCE`, default 900 s).

use anyhow::{Context, Result, bail};
use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// ------------------------------------------------------------------ events

/// How loud an alert is (ntfy priority, the message wording).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// Act before a deadline.
    Urgent,
    /// Look at the worker soon.
    Attention,
    /// Nothing to do.
    Info,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// A claim of ours (as LP, sponsor, fronter or fallback claimant) was challenged.
    ClaimChallenged,
    /// A checkpoint we posted was challenged.
    CheckpointChallenged,
    /// A challenge on our claim or checkpoint is still unanswered with little time left.
    RespondLow,
    /// Our answer to a challenge failed to send.
    RespondFailed,
    /// Our answer landed.
    RespondOk,
    /// A challenge of ours was upheld: the false claim or checkpoint was slashed (drill catches
    /// included, once drills exist).
    Catch,
    /// No chain read for a while, or a stale chain head.
    Lagging,
    /// `notify-watch`: the worker stopped sending heartbeats.
    Silent,
    /// `notify-watch`: heartbeats are back.
    Back,
    /// Our data sources disagree (e.g. the light-client tip is not on our Zcash chain).
    SourceDisagreement,
    /// A fill above the backup threshold has no recovery-kit backup on a second device. Raised
    /// by the recovery kit (R2-08, `LANEP_MAX_UNBACKED`) once it lands; the hook is here now.
    #[allow(dead_code)]
    KitBackupMissing,
    /// Repeated SSH login failures on the box (src/sshwatch.rs; counted, never sourced).
    SshFailures,
    /// LP: a payment of ours is stuck: our node gave no usable answer about a stored payment,
    /// or about a paid fill's transaction. Nothing is paid again; the fill is kept.
    PaymentStuck,
    /// LP: the key agent holds no float key (lease ended, revoked or tripped): no fill is paid
    /// until the client sends the key again.
    FloatLocked,
    /// LP: the key agent tripped (its tripwire saw a spend it did not make).
    AgentTripped,
    /// LP (split payer): a fill of our claimant's was refused payment (SPLIT_VERIFY).
    FillRefused,
    /// LP: a reserved fill was given up unpaid or its payment can no longer be mined: its bond
    /// is at risk.
    FillDropped,
    /// Pool relayer (src/poolrelay.rs): notes wait in the demo pool but the house can't fold it
    /// (its daily fold budget is spent, or folds keep failing): visitors' notes stay unspendable.
    FoldStalled,
    /// `notify-test`.
    Test,
}

impl Event {
    pub fn level(self) -> Level {
        match self {
            Event::ClaimChallenged | Event::CheckpointChallenged | Event::RespondLow | Event::RespondFailed | Event::PaymentStuck | Event::AgentTripped | Event::FillDropped => Level::Urgent,
            Event::Lagging | Event::Silent | Event::SourceDisagreement | Event::KitBackupMissing | Event::SshFailures | Event::FloatLocked | Event::FillRefused | Event::FoldStalled => Level::Attention,
            Event::RespondOk | Event::Catch | Event::Back | Event::Test => Level::Info,
        }
    }

    /// The detailed wording (only with `NOTIFY_<B>_DETAIL=full`).
    fn describe(self) -> &'static str {
        match self {
            Event::ClaimChallenged => "your claim was challenged; the worker answers on its own once it can",
            Event::CheckpointChallenged => "your checkpoint was challenged; the worker answers on its own once it is proven",
            Event::RespondLow => "a challenge on yours is still unanswered and the respond window is running low",
            Event::RespondFailed => "the answer to a challenge failed to send; it is retried every round",
            Event::RespondOk => "the answer to a challenge landed",
            Event::Catch => "a challenge of yours was upheld and the false statement slashed",
            Event::Lagging => "the worker is lagging: no fresh chain reads",
            Event::Silent => "the worker has stopped sending heartbeats",
            Event::Back => "the worker sends heartbeats again",
            Event::SourceDisagreement => "the worker's data sources disagree; it stopped acting on the disputed view",
            Event::KitBackupMissing => "a fill above the backup threshold has no recovery-kit backup on a second device",
            Event::SshFailures => "repeated SSH login failures on the worker's box in the last hour (a count; no sources are kept)",
            Event::PaymentStuck => "a payment of yours is stuck: the Zcash node gave no usable answer about it; the fill is kept and nothing is paid again, check the node",
            Event::FloatLocked => "the key agent holds no float key (lease ended or revoked): no fill is paid until the client sends it again; claims go on",
            Event::AgentTripped => "the key agent tripped and dropped the float key: no fill is paid; check the float account",
            Event::FillRefused => "a fill of your claimant's was refused payment: it is outside your limits or the sources disagree on it",
            Event::FillDropped => "a reserved fill was given up without a mined payment: its bond is at risk",
            Event::FoldStalled => "notes wait in the demo pool but the keeper can't fold it (fold budget spent or folds failing): new notes are not spendable yet",
            Event::Test => "test alert; alerts from this worker work",
        }
    }
}

/// What an alert is about, for the detailed wording only. Numbers only, never addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subject {
    /// "claim on fill" | "checkpoint".
    pub what: &'static str,
    /// The fill or checkpoint number (decimal digits).
    pub id: String,
    pub chain: u64,
}

#[derive(Clone, Debug)]
pub struct Alert {
    pub event: Event,
    /// Seconds left to act, counted from `at`.
    pub secs_left: Option<u64>,
    pub subject: Option<Subject>,
    pub at: Instant,
}

impl Alert {
    pub fn new(event: Event, secs_left: Option<u64>, subject: Option<Subject>) -> Self {
        Self { event, secs_left, subject, at: Instant::now() }
    }

    fn left(&self, now: Instant) -> Option<u64> {
        self.secs_left.map(|s| s.saturating_sub(now.saturating_duration_since(self.at).as_secs()))
    }
}

/// "N h" (rounded down), or minutes or seconds when that would read 0 or 1 h.
pub fn human(secs: u64) -> String {
    if secs >= 7200 {
        format!("{} h", secs / 3600)
    } else if secs >= 120 {
        format!("{} min", secs / 60)
    } else {
        format!("{secs} s")
    }
}

/// The alert's text. Minimal unless `full`; `held` alerts were held back by the rate limit.
fn render(a: &Alert, prefix: &str, name: &str, full: bool, held: u32, now: Instant) -> String {
    let left = a.left(now);
    let p = prefix;
    let mut t = if full {
        let mut s = format!("{p} [{name}]: {}", a.event.describe());
        if let Some(sub) = &a.subject {
            s.push_str(&format!(" ({} #{}, chain {})", sub.what, sub.id, sub.chain));
        }
        if let Some(l) = left {
            s.push_str(&format!("; deadline in {}", human(l)));
        }
        s.push('.');
        s
    } else {
        match (a.event, left) {
            (Event::Silent, _) => format!("{p}: your worker has stopped checking in; check it."),
            (Event::Back, _) => format!("{p}: your worker checks in again."),
            (Event::Lagging, _) => format!("{p}: your worker is lagging; check it."),
            (Event::SshFailures, _) => format!("{p}: repeated SSH login failures on your worker; check it."),
            (Event::Test, _) => format!("{p}: test alert. Alerts from your worker work."),
            (e, _) if e.level() == Level::Info => format!("{p}: news from your worker, no action needed."),
            (_, Some(l)) => format!("{p}: action needed on your worker, deadline in {}.", human(l)),
            (_, None) => format!("{p}: action needed on your worker."),
        }
    };
    if held > 0 {
        t.push_str(&format!(" (+{held} more alerts held back by the rate limit)"));
    }
    t
}

// ------------------------------------------------------------------ secrets and config

/// A secret config value: never printed (Debug shows `<secret>`).
#[derive(Clone)]
pub struct Secret(String);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<secret>")
    }
}

impl Secret {
    fn get(&self) -> &str {
        &self.0
    }
}

type Lookup<'a> = &'a dyn Fn(&str) -> Option<String>;

/// `NAME_FILE` (the file's content, trailing whitespace trimmed) or `NAME`; empty = unset.
fn secret(get: Lookup, name: &str) -> Result<Option<Secret>> {
    if let Some(p) = get(&format!("{name}_FILE")).filter(|p| !p.is_empty()) {
        let s = std::fs::read_to_string(&p).with_context(|| format!("{name}_FILE: can't read the file"))?;
        let s = s.trim_end().to_string();
        anyhow::ensure!(!s.is_empty(), "{name}_FILE is empty");
        return Ok(Some(Secret(s)));
    }
    Ok(get(name).filter(|s| !s.trim().is_empty()).map(|s| Secret(s.trim().to_string())))
}

fn num(get: Lookup, name: &str, default: u64) -> Result<u64> {
    match get(name).filter(|s| !s.is_empty()) {
        Some(v) => v.parse().with_context(|| format!("{name} must be a whole number")),
        None => Ok(default),
    }
}

fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    let auth = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
    if let Some(v6) = auth.strip_prefix('[') {
        return v6.split(']').next().unwrap_or("").to_ascii_lowercase();
    }
    auth.split(':').next().unwrap_or("").to_ascii_lowercase()
}

fn is_loopback(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1") || host.starts_with("127.")
}

/// A remote endpoint: `https://`, or `http://` only to loopback or a `.onion`.
fn check_url(name: &str, url: &str) -> Result<()> {
    let h = host_of(url);
    let ok = url.starts_with("https://") || (url.starts_with("http://") && (is_loopback(&h) || h.ends_with(".onion")));
    anyhow::ensure!(ok && !h.is_empty(), "{name} must be https:// (http:// only to loopback or a .onion)");
    Ok(())
}

/// PQ-G14a (W6): the start-up warning that names each remote backend and the secret it sends
/// over a classical key exchange (the worker's TLS offers X25519 only; an onion is Tor's ntor).
/// A recording of that traffic could be opened once X25519 breaks; the loopback Signal and
/// SimpleX backends send nothing secret off the box. Names only, never a value.
fn classical_warning(items: &[String]) -> String {
    format!(
        "these backends send a secret over classical TLS (X25519) or Tor, which a recording made today could open later: {}; prefer the loopback Signal or SimpleX backends (NOTIFY_SIGNAL_URL, NOTIFY_SIMPLEX_WS), or rotate these secrets",
        items.join(", ")
    )
}

/// A local client's endpoint: loopback only.
fn check_local(name: &str, url: &str) -> Result<()> {
    anyhow::ensure!(is_loopback(&host_of(url)), "{name} must be on loopback (127.0.0.1): the worker only talks to a local client");
    Ok(())
}

/// `NOTIFY_ALIAS`: a short local label, never anything that names the worker on chain.
fn check_alias(a: &str) -> Result<()> {
    let ok = a.len() <= 24 && a.chars().all(|c| c.is_ascii_alphanumeric() || " _-".contains(c));
    anyhow::ensure!(ok, "NOTIFY_ALIAS must be up to 24 letters, digits, spaces, _ or - (a local label like phone-2)");
    let l = a.to_ascii_lowercase();
    let hexrun = l.split(|c: char| !c.is_ascii_hexdigit()).map(str::len).max().unwrap_or(0);
    let digits = l.split(|c: char| !c.is_ascii_digit()).map(str::len).max().unwrap_or(0);
    anyhow::ensure!(
        !l.starts_with("0x") && hexrun < 8 && digits < 5 && !["t1", "t3", "tm", "zs", "u1", "utest"].iter().any(|p| l.starts_with(p) && l.len() > 12),
        "NOTIFY_ALIAS looks like an address or an id: use a label only you understand (it must not link the channel to your worker)"
    );
    Ok(())
}

/// Detail for one backend: `NOTIFY_<B>_DETAIL` = `min` (default) | `full`.
fn detail(get: Lookup, name: &str) -> Result<bool> {
    match get(name).as_deref() {
        None | Some("") | Some("min") => Ok(false),
        Some("full") => Ok(true),
        Some(_) => bail!("{name} must be `min` or `full`"),
    }
}

pub struct Config {
    pub backends: Vec<Box<dyn Backend>>,
    /// "p00rtal" or "p00rtal (ALIAS)".
    pub prefix: String,
    pub warnings: Vec<String>,
    pub retries: u32,
    pub retry_base: Duration,
    pub max_per_hour: usize,
    pub heartbeat: Option<(Secret, Option<Secret>, Duration)>,
    pub stall: Duration,
    pub lag_secs: u64,
    /// Seconds left under which an unanswered challenge on ours raises `RespondLow`.
    pub low_secs: u64,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        Self::from_lookup(&|k: &str| std::env::var(k).ok())
    }

    pub fn from_lookup(get: Lookup) -> Result<Self> {
        let mut b: Vec<Box<dyn Backend>> = vec![];
        let mut warnings = vec![];
        let mut remote: Vec<(&'static str, String)> = vec![];
        // PQ-G14a (W6): backends that send a secret over a classical key exchange.
        let mut classical: Vec<String> = vec![];
        let prefix = match get("NOTIFY_ALIAS").map(|a| a.trim().to_string()).filter(|a| !a.is_empty()) {
            Some(a) => {
                check_alias(&a)?;
                format!("p00rtal ({a})")
            }
            None => "p00rtal".into(),
        };
        // Detail only where nobody but the recipient reads it (founder decision 2026-11-24).
        for k in ["NOTIFY_NTFY_DETAIL", "NOTIFY_WEBHOOK_DETAIL", "NOTIFY_TELEGRAM_DETAIL", "NOTIFY_MATRIX_DETAIL"] {
            if get(k).is_some_and(|v| v == "full") {
                warnings.push(format!("{k}=full is ignored: detail goes only to end-to-end encrypted channels (Signal, SimpleX)"));
            }
        }
        if let Some(url) = secret(get, "NOTIFY_NTFY_URL")? {
            check_url("NOTIFY_NTFY_URL", url.get())?;
            let public = host_of(url.get()) == "ntfy.sh";
            if public {
                warnings.push("ntfy.sh can read every alert, and anyone who knows the topic can too: use a long random topic or an access token".into());
            }
            remote.push(("NOTIFY_NTFY_URL", url.get().to_string()));
            let firebase = get("NOTIFY_NTFY_FIREBASE").as_deref() != Some("no");
            let email = secret(get, "NOTIFY_NTFY_EMAIL")?;
            if let Some(e) = &email {
                anyhow::ensure!(e.get().contains('@') && !e.get().contains(char::is_whitespace), "NOTIFY_NTFY_EMAIL must be one email address");
                warnings.push("email alerts: the ntfy server, its mail relay and your mail provider read them (Proton recommended; still not end-to-end encrypted)".into());
            }
            let token = secret(get, "NOTIFY_NTFY_TOKEN")?;
            if !is_loopback(&host_of(url.get())) {
                classical.push(format!("ntfy (the topic URL{}{})", if token.is_some() { ", a bearer token" } else { "" }, if email.is_some() { ", your e-mail address" } else { "" }));
            }
            b.push(Box::new(Ntfy { url, token, firebase, email }));
        }
        if let Some(url) = secret(get, "NOTIFY_WEBHOOK_URL")? {
            check_url("NOTIFY_WEBHOOK_URL", url.get())?;
            remote.push(("NOTIFY_WEBHOOK_URL", url.get().to_string()));
            let token = secret(get, "NOTIFY_WEBHOOK_TOKEN")?;
            if !is_loopback(&host_of(url.get())) {
                classical.push(format!("webhook (the webhook URL{})", if token.is_some() { ", a bearer token" } else { "" }));
            }
            b.push(Box::new(Webhook { url, token }));
        }
        if let Some(token) = secret(get, "NOTIFY_TELEGRAM_TOKEN")? {
            let chat = secret(get, "NOTIFY_TELEGRAM_CHAT")?.context("NOTIFY_TELEGRAM_TOKEN needs NOTIFY_TELEGRAM_CHAT (the chat id)")?;
            let api = get("NOTIFY_TELEGRAM_API").filter(|s| !s.is_empty()).unwrap_or_else(|| "https://api.telegram.org".into());
            check_url("NOTIFY_TELEGRAM_API", &api)?;
            warnings.push("Telegram sees every alert's text and timing (bot chats are not end-to-end encrypted) and your account's phone number".into());
            remote.push(("NOTIFY_TELEGRAM_API", api.clone()));
            if !is_loopback(&host_of(&api)) {
                classical.push("telegram (the bot token, in the URL path)".into());
            }
            b.push(Box::new(Telegram { api, token, chat }));
        }
        if let Some(url) = secret(get, "NOTIFY_MATRIX_URL")? {
            check_url("NOTIFY_MATRIX_URL", url.get())?;
            let room = secret(get, "NOTIFY_MATRIX_ROOM")?.context("NOTIFY_MATRIX_URL needs NOTIFY_MATRIX_ROOM (!room:server)")?;
            let token = secret(get, "NOTIFY_MATRIX_TOKEN")?.context("NOTIFY_MATRIX_URL needs NOTIFY_MATRIX_TOKEN (the bot's access token)")?;
            if !is_loopback(&host_of(url.get())) {
                warnings.push("Matrix: alerts are sent unencrypted, so the homeserver reads them; self-host it, or point NOTIFY_MATRIX_URL at a local E2EE proxy".into());
                remote.push(("NOTIFY_MATRIX_URL", url.get().to_string()));
                classical.push("matrix (the access token)".into());
            }
            b.push(Box::new(Matrix { url, room, token, n: AtomicU64::new(0) }));
        }
        if let Some(url) = secret(get, "NOTIFY_SIGNAL_URL")? {
            check_local("NOTIFY_SIGNAL_URL", url.get())?;
            let to = secret(get, "NOTIFY_SIGNAL_TO")?.context("NOTIFY_SIGNAL_URL needs NOTIFY_SIGNAL_TO (the recipient)")?;
            b.push(Box::new(Signal { url, to, account: secret(get, "NOTIFY_SIGNAL_ACCOUNT")?, full: detail(get, "NOTIFY_SIGNAL_DETAIL")? }));
        }
        if let Some(ws) = secret(get, "NOTIFY_SIMPLEX_WS")? {
            check_local("NOTIFY_SIMPLEX_WS", ws.get())?;
            let to = secret(get, "NOTIFY_SIMPLEX_TO")?.context("NOTIFY_SIMPLEX_WS needs NOTIFY_SIMPLEX_TO (@contact or #group)")?;
            let t = to.get();
            anyhow::ensure!(
                t.len() >= 2 && t.len() <= 65 && (t.starts_with('@') || t.starts_with('#')) && t[1..].bytes().all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c)),
                "NOTIFY_SIMPLEX_TO must be @name or #group (letters, digits, _ . -)"
            );
            b.push(Box::new(Simplex { ws, to, full: detail(get, "NOTIFY_SIMPLEX_DETAIL")?, n: AtomicU64::new(0) }));
        }
        let heartbeat = match secret(get, "NOTIFY_HEARTBEAT_URL")? {
            Some(u) => {
                check_url("NOTIFY_HEARTBEAT_URL", u.get())?;
                remote.push(("NOTIFY_HEARTBEAT_URL", u.get().to_string()));
                let token = secret(get, "NOTIFY_HEARTBEAT_TOKEN")?;
                if !is_loopback(&host_of(u.get())) {
                    classical.push(format!("heartbeat (the heartbeat URL{})", if token.is_some() { ", its token" } else { "" }));
                }
                Some((u, token, Duration::from_secs(num(get, "NOTIFY_HEARTBEAT_SECS", 300)?.max(10))))
            }
            None => None,
        };
        if !classical.is_empty() {
            warnings.push(classical_warning(&classical));
        }
        // Nym exits pass 443 and 8232-8233 only (src/net.rs); loopback and onions don't cross one.
        let far: Vec<(&str, &str)> = remote.iter().filter(|(_, u)| !is_loopback(&host_of(u)) && !host_of(u).ends_with(".onion")).map(|(k, u)| (*k, u.as_str())).collect();
        warnings.extend(crate::net::check_endpoints(&far));
        Ok(Self {
            backends: b,
            prefix,
            warnings,
            retries: num(get, "NOTIFY_RETRIES", 5)? as u32,
            retry_base: Duration::from_secs(num(get, "NOTIFY_RETRY_SECS", 10)?.max(1)),
            max_per_hour: num(get, "NOTIFY_MAX_PER_HOUR", 20)?.max(1) as usize,
            heartbeat,
            stall: Duration::from_secs(num(get, "NOTIFY_STALL_SECS", 900)?.max(10)),
            lag_secs: num(get, "NOTIFY_LAG_SECS", 900)?,
            low_secs: num(get, "NOTIFY_LOW_SECS", 0)?,
        })
    }

    /// Every secret value, to scrub from error text.
    fn secrets(&self) -> Vec<String> {
        let mut v: Vec<String> = self.backends.iter().flat_map(|b| b.secrets()).collect();
        if let Some((u, t, _)) = &self.heartbeat {
            v.push(u.get().into());
            if let Some(t) = t {
                v.push(t.get().into());
            }
        }
        v
    }
}

// ------------------------------------------------------------------ backends

/// Why a send failed. Messages never hold a URL or a secret.
#[derive(Debug, PartialEq, Eq)]
pub enum SendErr {
    /// Try again later (transport error, 408, 429, 5xx).
    Retry(String),
    /// Will not work as configured (other 4xx, a refusal).
    Fatal(String),
}

pub trait Backend: Send + Sync {
    fn name(&self) -> &'static str;
    /// Whether alerts carry detail (opt-in, and only where it is allowed).
    fn full(&self) -> bool;
    fn send(&self, level: Level, text: &str) -> std::result::Result<(), SendErr>;
    /// Its secret values (for scrubbing).
    fn secrets(&self) -> Vec<String>;
}

fn classify(status: u16) -> std::result::Result<(), SendErr> {
    match status {
        200..=299 => Ok(()),
        408 | 425 | 429 | 500..=599 => Err(SendErr::Retry(format!("HTTP {status}"))),
        s => Err(SendErr::Fatal(format!("HTTP {s}"))),
    }
}

/// One HTTP request over the send route; returns the status and up to 4 KiB of the body.
fn http(method: &str, url: &str, headers: &[(&str, &str)], body: Vec<u8>) -> std::result::Result<(u16, String), SendErr> {
    let a = crate::net::send_agent_for(url);
    let req = match method {
        "PUT" => a.put(url),
        _ => a.post(url),
    };
    let mut req = req.config().http_status_as_error(false).build();
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    // The transport error is not shown: it can name the host or carry the URL.
    let mut resp = req.send(&body[..]).map_err(|_| SendErr::Retry("connection failed".into()))?;
    let st = resp.status().as_u16();
    let text = resp.body_mut().with_config().limit(4096).read_to_string().unwrap_or_default();
    Ok((st, text))
}

fn priority(l: Level) -> &'static str {
    match l {
        Level::Urgent => "5",
        Level::Attention => "4",
        Level::Info => "2",
    }
}

fn level_name(l: Level) -> &'static str {
    match l {
        Level::Urgent => "urgent",
        Level::Attention => "attention",
        Level::Info => "info",
    }
}

/// ntfy (https://ntfy.sh or self-hosted): POST the text to the topic URL.
struct Ntfy {
    url: Secret,
    token: Option<Secret>,
    /// `NOTIFY_NTFY_EMAIL`: also mailed by the ntfy server (its `Email:` header; a self-hosted
    /// server needs its `smtp-sender-*` settings).
    email: Option<Secret>,
    /// `NOTIFY_NTFY_FIREBASE=no` sends `Firebase: no` (ntfy.sh then doesn't forward to Google's
    /// push; the F-Droid app's own connection still gets it).
    firebase: bool,
}

impl Backend for Ntfy {
    fn name(&self) -> &'static str {
        if self.email.is_some() { "ntfy+email" } else { "ntfy" }
    }
    fn full(&self) -> bool {
        false
    }
    fn send(&self, level: Level, text: &str) -> std::result::Result<(), SendErr> {
        let auth = self.token.as_ref().map(|t| format!("Bearer {}", t.get()));
        let tags = if level == Level::Info { "information_source" } else { "warning" };
        let mut h = vec![("Title", "p00rtal"), ("Priority", priority(level)), ("Tags", tags)];
        if let Some(a) = &auth {
            h.push(("Authorization", a));
        }
        if !self.firebase {
            h.push(("Firebase", "no"));
        }
        if let Some(e) = &self.email {
            h.push(("Email", e.get()));
        }
        classify(http("POST", self.url.get(), &h, text.as_bytes().to_vec())?.0)
    }
    fn secrets(&self) -> Vec<String> {
        [Some(&self.url), self.token.as_ref(), self.email.as_ref()].into_iter().flatten().map(|s| s.get().to_string()).collect()
    }
}

/// A plain webhook: POST `{"source":"p00rtal","level":..,"text":..}` (Slack and Mattermost
/// incoming webhooks read `text`).
struct Webhook {
    url: Secret,
    token: Option<Secret>,
}

impl Backend for Webhook {
    fn name(&self) -> &'static str {
        "webhook"
    }
    fn full(&self) -> bool {
        false
    }
    fn send(&self, level: Level, text: &str) -> std::result::Result<(), SendErr> {
        let auth = self.token.as_ref().map(|t| format!("Bearer {}", t.get()));
        let mut h = vec![("content-type", "application/json")];
        if let Some(a) = &auth {
            h.push(("Authorization", a));
        }
        let body = serde_json::json!({"source": "p00rtal", "level": level_name(level), "text": text});
        classify(http("POST", self.url.get(), &h, body.to_string().into_bytes())?.0)
    }
    fn secrets(&self) -> Vec<String> {
        [Some(&self.url), self.token.as_ref()].into_iter().flatten().map(|s| s.get().to_string()).collect()
    }
}

/// Telegram Bot API `sendMessage`. Never detailed: Telegram reads bot chats.
struct Telegram {
    api: String,
    token: Secret,
    chat: Secret,
}

impl Backend for Telegram {
    fn name(&self) -> &'static str {
        "telegram"
    }
    fn full(&self) -> bool {
        false
    }
    fn send(&self, _level: Level, text: &str) -> std::result::Result<(), SendErr> {
        let url = format!("{}/bot{}/sendMessage", self.api.trim_end_matches('/'), self.token.get());
        let body = serde_json::json!({"chat_id": self.chat.get(), "text": text, "link_preview_options": {"is_disabled": true}});
        classify(http("POST", &url, &[("content-type", "application/json")], body.to_string().into_bytes())?.0)
    }
    fn secrets(&self) -> Vec<String> {
        vec![self.token.get().into(), self.chat.get().into()]
    }
}

/// Matrix client-server API: PUT an `m.text` event into the room. E2EE only through a local
/// E2EE proxy at the URL (pantalaimon was archived in 2026-04); a homeserver URL sends it unencrypted.
struct Matrix {
    url: Secret,
    room: Secret,
    token: Secret,
    n: AtomicU64,
}

fn pct_encode(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl Backend for Matrix {
    fn name(&self) -> &'static str {
        "matrix"
    }
    fn full(&self) -> bool {
        false
    }
    fn send(&self, _level: Level, text: &str) -> std::result::Result<(), SendErr> {
        // A transaction id per message: the homeserver drops a retried duplicate.
        let txn = format!("p00r{}-{}", unix_now(), self.n.fetch_add(1, Ordering::Relaxed));
        let url = format!("{}/_matrix/client/v3/rooms/{}/send/m.room.message/{txn}", self.url.get().trim_end_matches('/'), pct_encode(self.room.get()));
        let auth = format!("Bearer {}", self.token.get());
        let body = serde_json::json!({"msgtype": "m.text", "body": text});
        classify(http("PUT", &url, &[("content-type", "application/json"), ("Authorization", &auth)], body.to_string().into_bytes())?.0)
    }
    fn secrets(&self) -> Vec<String> {
        vec![self.url.get().into(), self.room.get().into(), self.token.get().into()]
    }
}

/// Signal through a local `signal-cli daemon --http 127.0.0.1:PORT`: JSON-RPC `send` at
/// `/api/v1/rpc`. signal-cli is unofficial and needs its own registered number.
struct Signal {
    url: Secret,
    to: Secret,
    account: Option<Secret>,
    full: bool,
}

impl Backend for Signal {
    fn name(&self) -> &'static str {
        "signal"
    }
    fn full(&self) -> bool {
        self.full
    }
    fn send(&self, _level: Level, text: &str) -> std::result::Result<(), SendErr> {
        let mut params = serde_json::json!({"recipient": [self.to.get()], "message": text});
        if let Some(a) = &self.account {
            params["account"] = a.get().into();
        }
        let body = serde_json::json!({"jsonrpc": "2.0", "method": "send", "params": params, "id": "p00r"});
        let url = format!("{}/api/v1/rpc", self.url.get().trim_end_matches('/'));
        let (st, reply) = http("POST", &url, &[("content-type", "application/json")], body.to_string().into_bytes())?;
        classify(st)?;
        let v: serde_json::Value = serde_json::from_str(&reply).unwrap_or_default();
        match v.get("error").filter(|e| !e.is_null()) {
            // The code only: the message can quote the recipient.
            Some(e) => Err(SendErr::Fatal(format!("signal-cli error {}", e["code"].as_i64().unwrap_or(0)))),
            None => Ok(()),
        }
    }
    fn secrets(&self) -> Vec<String> {
        [Some(&self.url), Some(&self.to), self.account.as_ref()].into_iter().flatten().map(|s| s.get().to_string()).collect()
    }
}

/// SimpleX through a local `simplex-chat -p PORT`: one WebSocket text frame
/// `{"corrId":..,"cmd":"@contact text"}`, then its reply.
struct Simplex {
    ws: Secret,
    to: Secret,
    full: bool,
    n: AtomicU64,
}

impl Backend for Simplex {
    fn name(&self) -> &'static str {
        "simplex"
    }
    fn full(&self) -> bool {
        self.full
    }
    fn send(&self, _level: Level, text: &str) -> std::result::Result<(), SendErr> {
        let corr = format!("p00r-{}", self.n.fetch_add(1, Ordering::Relaxed));
        let one_line: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
        let cmd = serde_json::json!({"corrId": corr, "cmd": format!("{} {one_line}", self.to.get())});
        let reply = ws_roundtrip(self.ws.get(), &cmd.to_string(), &corr).map_err(SendErr::Retry)?;
        let v: serde_json::Value = serde_json::from_str(&reply).unwrap_or_default();
        let ty = v["resp"]["type"].as_str().unwrap_or("");
        if ty.to_ascii_lowercase().contains("error") {
            return Err(SendErr::Fatal(format!("simplex-chat refused it ({})", ty.chars().filter(|c| c.is_ascii_alphanumeric()).take(40).collect::<String>())));
        }
        Ok(())
    }
    fn secrets(&self) -> Vec<String> {
        vec![self.ws.get().into(), self.to.get().into()]
    }
}

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// A minimal WebSocket client for one loopback round trip (RFC 6455: the opening handshake, one
/// masked text frame, then server frames until the one naming `corr`). Loopback only, so the
/// server's accept hash isn't checked.
fn ws_roundtrip(url: &str, payload: &str, corr: &str) -> std::result::Result<String, String> {
    let rest = url.strip_prefix("ws://").ok_or("NOTIFY_SIMPLEX_WS must be ws://127.0.0.1:PORT")?;
    let hostport = rest.split('/').next().unwrap_or("");
    let addr: std::net::SocketAddr = hostport.replace("localhost", "127.0.0.1").parse().map_err(|_| "NOTIFY_SIMPLEX_WS must be ws://127.0.0.1:PORT".to_string())?;
    let t = Duration::from_secs(10);
    let mut s = std::net::TcpStream::connect_timeout(&addr, t).map_err(|_| "connection failed".to_string())?;
    let _ = s.set_read_timeout(Some(t));
    let _ = s.set_write_timeout(Some(t));
    let mut key = [0u8; 16];
    getrandom::getrandom(&mut key).map_err(|_| "os rng".to_string())?;
    let req = format!("GET / HTTP/1.1\r\nHost: {hostport}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n\r\n", b64(&key));
    s.write_all(req.as_bytes()).map_err(|_| "handshake failed".to_string())?;
    let mut head = vec![];
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 8192 || s.read(&mut byte).map_err(|_| "handshake failed".to_string())? == 0 {
            return Err("handshake failed".into());
        }
        head.push(byte[0]);
    }
    let status = String::from_utf8_lossy(&head);
    if !status.lines().next().is_some_and(|l| l.split_whitespace().nth(1) == Some("101")) {
        return Err("no WebSocket upgrade".into());
    }
    let p = payload.as_bytes();
    let mut f = vec![0x81u8];
    match p.len() {
        n if n < 126 => f.push(0x80 | n as u8),
        n if n < 65536 => {
            f.push(0x80 | 126);
            f.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            f.push(0x80 | 127);
            f.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    let mut mask = [0u8; 4];
    getrandom::getrandom(&mut mask).map_err(|_| "os rng".to_string())?;
    f.extend_from_slice(&mask);
    f.extend(p.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    s.write_all(&f).map_err(|_| "send failed".to_string())?;
    // simplex-chat also pushes unrelated events; read until our reply (at most 16 frames).
    for _ in 0..16 {
        let mut h = [0u8; 2];
        s.read_exact(&mut h).map_err(|_| "no reply".to_string())?;
        let op = h[0] & 0x0f;
        let mut len = (h[1] & 0x7f) as u64;
        if len == 126 {
            let mut b = [0u8; 2];
            s.read_exact(&mut b).map_err(|_| "no reply".to_string())?;
            len = u16::from_be_bytes(b) as u64;
        } else if len == 127 {
            let mut b = [0u8; 8];
            s.read_exact(&mut b).map_err(|_| "no reply".to_string())?;
            len = u64::from_be_bytes(b);
        }
        if len > 1 << 20 {
            return Err("reply too large".into());
        }
        let m = if h[1] & 0x80 != 0 {
            let mut b = [0u8; 4];
            s.read_exact(&mut b).map_err(|_| "no reply".to_string())?;
            Some(b)
        } else {
            None
        };
        let mut body = vec![0u8; len as usize];
        s.read_exact(&mut body).map_err(|_| "no reply".to_string())?;
        if let Some(m) = m {
            body.iter_mut().enumerate().for_each(|(i, b)| *b ^= m[i % 4]);
        }
        if op == 0x8 {
            return Err("closed".into());
        }
        let text = String::from_utf8_lossy(&body).into_owned();
        if op == 0x1 && text.contains(&format!("\"{corr}\"")) {
            let _ = s.write_all(&[0x88, 0x80, 0, 0, 0, 0]); // close
            return Ok(text);
        }
    }
    Err("no reply".into())
}

// ------------------------------------------------------------------ the sender

/// Removes every secret value (and any URL or IP left) from `s`.
fn scrub(s: &str, secrets: &[String]) -> String {
    let mut out = s.to_string();
    for x in secrets.iter().filter(|x| x.len() >= 4) {
        out = out.replace(x.as_str(), "<secret>");
    }
    crate::net::redact(&out)
}

struct Job {
    alert: Alert,
    backend: usize,
    attempt: u32,
    /// None: due now.
    next: Option<Instant>,
}

/// The sending side: per-backend queues, retries, rate limits, the heartbeat and lag checks.
pub struct Runner {
    cfg: Config,
    name: String,
    secrets: Vec<String>,
    jobs: Vec<Job>,
    sent: Vec<VecDeque<Instant>>,
    held: Vec<u32>,
    next_heartbeat: Instant,
    seen: Arc<Dedup>,
    live: &'static Live,
    log: Box<dyn Fn(&str) + Send>,
}

impl Runner {
    pub fn new(cfg: Config, name: &str, seen: Arc<Dedup>) -> Self {
        let n = cfg.backends.len();
        let secrets = cfg.secrets();
        Self {
            cfg,
            name: name.chars().filter(|c| c.is_ascii_graphic()).take(32).collect(),
            secrets,
            jobs: vec![],
            sent: vec![VecDeque::new(); n],
            held: vec![0; n],
            next_heartbeat: Instant::now(),
            seen,
            live: &LIVE,
            log: Box::new(|m| crate::log_line("notify", m)),
        }
    }

    fn log(&self, m: &str) {
        (self.log)(&scrub(m, &self.secrets))
    }

    pub fn push(&mut self, a: Alert) {
        for i in 0..self.cfg.backends.len() {
            self.jobs.push(Job { alert: a.clone(), backend: i, attempt: 0, next: None });
        }
    }

    /// Sends the jobs that are due; returns how many were delivered.
    pub fn tick(&mut self, now: Instant) -> usize {
        self.liveness(now);
        let hour = Duration::from_secs(3600);
        let mut delivered = 0;
        let mut keep = vec![];
        for mut j in std::mem::take(&mut self.jobs) {
            if j.next.is_some_and(|n| n > now) {
                keep.push(j);
                continue;
            }
            if j.alert.secs_left.is_some() && j.alert.left(now) == Some(0) {
                self.log(&format!("{}: dropped an alert past its deadline", self.cfg.backends[j.backend].name()));
                continue;
            }
            let i = j.backend;
            while self.sent[i].front().is_some_and(|t| now.saturating_duration_since(*t) >= hour) {
                self.sent[i].pop_front();
            }
            if self.sent[i].len() >= self.cfg.max_per_hour {
                self.held[i] += 1;
                continue;
            }
            let b = &self.cfg.backends[i];
            let text = render(&j.alert, &self.cfg.prefix, &self.name, b.full(), self.held[i], now);
            let level = j.alert.event.level();
            let r = b.send(level, &text);
            let bname = b.name();
            match r {
                Ok(()) => {
                    self.sent[i].push_back(now);
                    self.held[i] = 0;
                    delivered += 1;
                    self.log(&format!("sent a {} alert via {bname}", level_name(level)));
                }
                Err(SendErr::Fatal(e)) => self.log(&format!("WARNING {bname}: alert refused ({e}); check its NOTIFY_ settings with `p00r-worker notify-test`")),
                Err(SendErr::Retry(e)) if j.attempt < self.cfg.retries => {
                    let wait = (self.cfg.retry_base * 2u32.saturating_pow(j.attempt.min(16))).min(Duration::from_secs(300));
                    j.attempt += 1;
                    j.next = Some(now + wait);
                    self.log(&format!("{bname}: alert not sent ({e}), retry {} in {} s", j.attempt, wait.as_secs()));
                    keep.push(j);
                }
                Err(SendErr::Retry(e)) => self.log(&format!("WARNING {bname}: alert not sent ({e}) after {} retries", self.cfg.retries)),
            }
        }
        // Jobs pushed during the sends (none today) stay queued after the kept ones.
        keep.append(&mut self.jobs);
        self.jobs = keep;
        delivered
    }

    /// The heartbeat (only while the worker reads the chain) and the lag alerts.
    fn liveness(&mut self, now: Instant) {
        let last = self.live.alive.load(Ordering::Relaxed);
        if last == 0 {
            return; // not a chain-reading role (yet)
        }
        let wall = unix_now();
        let stalled = wall.saturating_sub(last) >= self.cfg.stall.as_secs();
        if stalled {
            if self.seen.first("lag-stall") {
                self.push(Alert::new(Event::Lagging, None, None));
            }
        } else {
            self.seen.forget("lag-stall");
        }
        let chain = self.live.chain.load(Ordering::Relaxed);
        if self.cfg.lag_secs > 0 && last.saturating_sub(chain) >= self.cfg.lag_secs {
            if self.seen.first("lag-chain") {
                self.push(Alert::new(Event::Lagging, None, None));
            }
        } else {
            self.seen.forget("lag-chain");
        }
        if let Some((url, token, every)) = &self.cfg.heartbeat {
            if now >= self.next_heartbeat {
                self.next_heartbeat = now + *every;
                if !stalled {
                    let body = match token {
                        Some(t) => serde_json::json!({"token": t.get()}).to_string(),
                        None => "{}".into(),
                    };
                    if let Err(e) = http("POST", url.get(), &[("content-type", "application/json")], body.into_bytes()).and_then(|(s, _)| classify(s)) {
                        let e = match e {
                            SendErr::Retry(e) | SendErr::Fatal(e) => e,
                        };
                        self.log(&format!("heartbeat not sent ({e})"));
                    }
                }
            }
        }
    }
}

/// Keys already alerted (sent once per key; at most 4096 remembered, oldest dropped first).
#[derive(Default)]
pub struct Dedup(Mutex<BTreeMap<String, Instant>>);

impl Dedup {
    /// True the first time `key` is seen (and remembers it).
    pub fn first(&self, key: &str) -> bool {
        let mut m = self.0.lock().unwrap_or_else(|p| p.into_inner());
        if m.contains_key(key) {
            return false;
        }
        if m.len() >= 4096 {
            if let Some(oldest) = m.iter().min_by_key(|(_, t)| **t).map(|(k, _)| k.clone()) {
                m.remove(&oldest);
            }
        }
        m.insert(key.to_string(), Instant::now());
        true
    }

    pub fn forget(&self, key: &str) {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).remove(key);
    }
}

// ------------------------------------------------------------------ the process-wide notifier

struct Global {
    tx: mpsc::SyncSender<Alert>,
    seen: Arc<Dedup>,
    low_secs: u64,
}

static G: OnceLock<Global> = OnceLock::new();
/// Wall-clock second of the last successful chain read, and that read's chain timestamp.
#[derive(Default)]
pub struct Live {
    alive: AtomicU64,
    chain: AtomicU64,
}

static LIVE: Live = Live { alive: AtomicU64::new(0), chain: AtomicU64::new(0) };

/// Starts the sender thread if any backend is configured. Call once, after `net::init`.
pub fn init(name: &str) -> Result<()> {
    let cfg = Config::from_env()?;
    if cfg.backends.is_empty() && cfg.heartbeat.is_none() {
        return Ok(());
    }
    let mut on: Vec<String> = cfg.backends.iter().map(|b| format!("{}{}", b.name(), if b.full() { " (detailed)" } else { "" })).collect();
    if let Some((_, _, every)) = &cfg.heartbeat {
        on.push(format!("heartbeat every {} s", every.as_secs()));
    }
    crate::log_line("notify", &format!("alerts on: {}", on.join(", ")));
    for w in &cfg.warnings {
        crate::log_line("notify", &format!("WARNING {w}"));
    }
    let (tx, rx) = mpsc::sync_channel::<Alert>(64);
    let seen = Arc::new(Dedup::default());
    let low_secs = cfg.low_secs;
    let mut r = Runner::new(cfg, name, seen.clone());
    std::thread::Builder::new().name("notify".into()).spawn(move || {
        loop {
            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(a) => r.push(a),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
            while let Ok(a) = rx.try_recv() {
                r.push(a);
            }
            r.tick(Instant::now());
            crate::sshwatch::poll();
        }
    })?;
    let _ = G.set(Global { tx, seen, low_secs });
    Ok(())
}

/// Queues an alert, once per key; a no-op when notifications are off. Never blocks.
pub fn alert(event: Event, key: impl Into<String>, secs_left: Option<u64>, subject: Option<Subject>) {
    let Some(g) = G.get() else { return };
    let key = key.into();
    if !g.seen.first(&key) {
        return;
    }
    if g.tx.try_send(Alert::new(event, secs_left, subject)).is_err() {
        g.seen.forget(&key);
        crate::log_line("notify", "WARNING alert queue full: an alert was dropped");
    }
}

/// Forgets `key`, so the next alert with it is sent again.
pub fn forget(key: &str) {
    if let Some(g) = G.get() {
        g.seen.forget(key);
    }
}

/// The worker read the chain head (`chain_ts`, its timestamp) just now.
pub fn alive(chain_ts: u64) {
    LIVE.alive.store(unix_now(), Ordering::Relaxed);
    LIVE.chain.store(chain_ts, Ordering::Relaxed);
}

/// Seconds left under which an unanswered challenge raises `RespondLow`: `NOTIFY_LOW_SECS`, or
/// a quarter of the whole respond time.
pub fn low_mark(total: u64) -> u64 {
    match G.get() {
        Some(g) if g.low_secs > 0 => g.low_secs,
        _ => total / 4,
    }
}

/// Alerts for a challenge on our own claim or checkpoint, called every round while it is open:
/// "challenged" once, then "running low" once under the low mark.
pub fn challenge_open(event: Event, what: &'static str, id: String, chain: u64, secs_left: u64, total: u64) {
    if G.get().is_none() {
        return;
    }
    let sub = Some(Subject { what, id: id.clone(), chain });
    alert(event, format!("{what}-challenged-{chain}-{id}"), Some(secs_left), sub.clone());
    if secs_left <= low_mark(total) {
        alert(Event::RespondLow, format!("{what}-low-{chain}-{id}"), Some(secs_left), sub);
    }
}

/// The outcome of our answer to a challenge on ours (`ok`), once each.
pub fn respond_result(ok: bool, what: &'static str, id: String, chain: u64, secs_left: u64) {
    if G.get().is_none() {
        return;
    }
    let sub = Some(Subject { what, id: id.clone(), chain });
    if ok {
        alert(Event::RespondOk, format!("{what}-answered-{chain}-{id}"), None, sub);
    } else {
        alert(Event::RespondFailed, format!("{what}-answer-failed-{chain}-{id}"), Some(secs_left), sub);
    }
}

// ------------------------------------------------------------------ one-shots

/// `notify-test`: one test alert through every configured backend, now; prints the result per
/// backend (names only).
pub fn test_once() -> Result<()> {
    send_now(Event::Test, "test")
}

/// Sends one alert through every configured backend now, without the sender thread, and
/// prints which backends worked (`notify-test`, `sshwatch --check`).
pub fn send_now(event: Event, name: &str) -> Result<()> {
    let cfg = Config::from_env()?;
    for w in &cfg.warnings {
        println!("warning: {w}");
    }
    anyhow::ensure!(!cfg.backends.is_empty(), "no backend configured: set NOTIFY_NTFY_URL, NOTIFY_WEBHOOK_URL, NOTIFY_TELEGRAM_TOKEN, NOTIFY_MATRIX_URL, NOTIFY_SIGNAL_URL or NOTIFY_SIMPLEX_WS");
    let secrets = cfg.secrets();
    let a = Alert::new(event, None, None);
    let mut failed = 0;
    for b in &cfg.backends {
        let text = render(&a, &cfg.prefix, name, b.full(), 0, Instant::now());
        match b.send(event.level(), &text) {
            Ok(()) => println!("{}: ok{}", b.name(), if b.full() { " (detailed alerts)" } else { "" }),
            Err(SendErr::Retry(e) | SendErr::Fatal(e)) => {
                failed += 1;
                println!("{}: FAILED ({})", b.name(), scrub(&e, &secrets));
            }
        }
    }
    anyhow::ensure!(failed == 0, "{failed} backend(s) failed");
    Ok(())
}

/// Constant-time equality (heartbeat tokens).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// What `notify-watch` should say now: `Some(true)` = silent too long, `Some(false)` = back.
pub fn watch_verdict(last_beat: u64, started: u64, now: u64, max_silence: u64, alerted: bool) -> Option<bool> {
    let since = if last_beat == 0 { started } else { last_beat };
    let silent = now.saturating_sub(since) >= max_silence;
    match (silent, alerted) {
        (true, false) => Some(true),
        (false, true) => Some(false),
        _ => None,
    }
}

/// `notify-watch`: the second device's side of the heartbeat. Listens on `HEARTBEAT_LISTEN`
/// (POST /v1/heartbeat `{"token":..}`; put an onion service in front of it) and alerts through
/// this device's own NOTIFY_* backends when the worker has been silent `HEARTBEAT_MAX_SILENCE`
/// seconds, and again when it is back.
pub fn watch() -> Result<()> {
    let listen = std::env::var("HEARTBEAT_LISTEN").context("notify-watch: set HEARTBEAT_LISTEN (host:port)")?;
    let token = secret(&|k: &str| std::env::var(k).ok(), "HEARTBEAT_TOKEN")?.context("notify-watch: set HEARTBEAT_TOKEN (or HEARTBEAT_TOKEN_FILE)")?;
    let max = num(&|k: &str| std::env::var(k).ok(), "HEARTBEAT_MAX_SILENCE", 900)?.max(10);
    init("watch")?;
    anyhow::ensure!(G.get().is_some(), "notify-watch: configure at least one NOTIFY_* backend on this device");
    let last = Arc::new(AtomicU64::new(0));
    let l2 = last.clone();
    let tok = token.get().to_string();
    crate::inbox::serve(
        &listen,
        "heartbeat",
        "/v1/heartbeat",
        Box::new(move |body: &[u8]| {
            let v: serde_json::Value = serde_json::from_slice(body).map_err(|_| "bad_json")?;
            if !ct_eq(v["token"].as_str().unwrap_or("").as_bytes(), tok.as_bytes()) {
                return Err("bad_token");
            }
            l2.store(unix_now(), Ordering::Relaxed);
            Ok(())
        }),
    )?;
    crate::log_line("watch", &format!("waiting for heartbeats; alerting after {} of silence", human(max)));
    let started = unix_now();
    let mut alerted = false;
    loop {
        let now = unix_now();
        let beat = last.load(Ordering::Relaxed);
        match watch_verdict(beat, started, now, max, alerted) {
            Some(true) => {
                alerted = true;
                forget("watch-back");
                alert(Event::Silent, "watch-silent", None, None);
            }
            Some(false) => {
                alerted = false;
                forget("watch-silent");
                alert(Event::Back, "watch-back", None, None);
            }
            None => {}
        }
        std::thread::sleep(Duration::from_secs(5));
    }
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};

    #[derive(Debug, Clone)]
    pub struct Req {
        pub method: String,
        pub path: String,
        pub headers: Vec<(String, String)>,
        pub body: String,
    }

    impl Req {
        fn header(&self, k: &str) -> Option<&str> {
            self.headers.iter().find(|(h, _)| h.eq_ignore_ascii_case(k)).map(|(_, v)| v.as_str())
        }
    }

    /// A mock HTTP server on loopback: answers with `statuses` in turn (the last one repeats)
    /// and `reply` as the body; records every request.
    pub fn mock(statuses: Vec<u16>, reply: &'static str) -> (String, Arc<Mutex<Vec<Req>>>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let reqs = Arc::new(Mutex::new(vec![]));
        let r2 = reqs.clone();
        std::thread::spawn(move || {
            let mut i = 0;
            for s in l.incoming() {
                let Ok(s) = s else { continue };
                let mut r = BufReader::new(&s);
                let mut line = String::new();
                if r.read_line(&mut line).is_err() {
                    continue;
                }
                let mut it = line.split_whitespace();
                let (method, path) = (it.next().unwrap_or("").to_string(), it.next().unwrap_or("").to_string());
                let mut headers = vec![];
                let mut len = 0;
                loop {
                    let mut h = String::new();
                    if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                        break;
                    }
                    if let Some((k, v)) = h.trim_end().split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            len = v.trim().parse().unwrap_or(0);
                        }
                        headers.push((k.to_string(), v.trim().to_string()));
                    }
                }
                let mut body = vec![0u8; len];
                let _ = r.read_exact(&mut body);
                r2.lock().unwrap().push(Req { method, path, headers, body: String::from_utf8_lossy(&body).into() });
                let st = statuses[i.min(statuses.len() - 1)];
                i += 1;
                let mut w = &s;
                let _ = write!(w, "HTTP/1.1 {st} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}", reply.len());
            }
        });
        (base, reqs)
    }

    fn cfg(vars: &[(&str, &str)]) -> Result<Config> {
        let m: BTreeMap<String, String> = vars.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        Config::from_lookup(&move |k| m.get(k).cloned())
    }

    fn runner(c: Config) -> (Runner, Arc<Mutex<Vec<String>>>) {
        let logs = Arc::new(Mutex::new(vec![]));
        let l2 = logs.clone();
        let mut r = Runner::new(c, "lf-lp-a", Arc::new(Dedup::default()));
        r.log = Box::new(move |m| l2.lock().unwrap().push(m.to_string()));
        (r, logs)
    }

    fn challenged() -> Alert {
        Alert::new(Event::ClaimChallenged, Some(3 * 86_400 - 5), Some(Subject { what: "claim on fill", id: "12345".into(), chain: 31337 }))
    }

    /// B27: the LP's money events are alerts, at a level that reaches the operator.
    #[test]
    fn lp_money_events_are_alerts_that_ask_for_action() {
        let now = Instant::now();
        for e in [Event::PaymentStuck, Event::AgentTripped, Event::FillDropped] {
            assert_eq!(e.level(), Level::Urgent, "{e:?}");
        }
        for e in [Event::FloatLocked, Event::FillRefused] {
            assert_eq!(e.level(), Level::Attention, "{e:?}");
        }
        for e in [Event::PaymentStuck, Event::AgentTripped, Event::FillDropped, Event::FloatLocked, Event::FillRefused] {
            // Minimal wording says nothing about money; the detailed one names the event.
            assert_eq!(render(&Alert::new(e, None, None), "p00rtal", "n", false, 0, now), "p00rtal: action needed on your worker.");
            assert!(render(&Alert::new(e, None, None), "p00rtal", "n", true, 0, now).len() > 40);
        }
    }

    #[test]
    fn minimal_text_carries_no_ids_amounts_or_names() {
        let now = Instant::now();
        let t = render(&challenged(), "p00rtal", "lf-lp-a", false, 0, now);
        assert_eq!(t, "p00rtal: action needed on your worker, deadline in 71 h.");
        for leak in ["12345", "31337", "lf-lp-a", "fill", "claim", "0x"] {
            assert!(!t.contains(leak), "{leak} in {t}");
        }
        let f = render(&challenged(), "p00rtal", "lf-lp-a", true, 2, now);
        assert!(f.contains("claim on fill #12345, chain 31337") && f.contains("[lf-lp-a]") && f.contains("+2 more"), "{f}");
        assert_eq!(render(&Alert::new(Event::Catch, None, None), "p00rtal", "n", false, 0, now), "p00rtal: news from your worker, no action needed.");
        assert_eq!(render(&Alert::new(Event::KitBackupMissing, None, None), "p00rtal", "n", false, 0, now), "p00rtal: action needed on your worker.");
        assert_eq!(render(&challenged(), "p00rtal (phone-2)", "n", false, 0, now), "p00rtal (phone-2): action needed on your worker, deadline in 71 h.");
        assert_eq!(human(40), "40 s");
        assert_eq!(human(600), "10 min");
        assert_eq!(human(7200), "2 h");
    }

    #[test]
    fn config_is_opt_in_and_detail_is_refused_where_others_read() {
        assert!(cfg(&[]).unwrap().backends.is_empty());
        let c = cfg(&[("NOTIFY_NTFY_URL", "https://ntfy.sh/p00r-x"), ("NOTIFY_NTFY_DETAIL", "full"), ("NOTIFY_TELEGRAM_TOKEN", "123:abc"), ("NOTIFY_TELEGRAM_CHAT", "42"), ("NOTIFY_TELEGRAM_DETAIL", "full")]).unwrap();
        assert_eq!(c.backends.iter().map(|b| (b.name(), b.full())).collect::<Vec<_>>(), vec![("ntfy", false), ("telegram", false)]);
        assert!(c.warnings.iter().any(|w| w.contains("Telegram sees every alert")));
        assert!(c.warnings.iter().any(|w| w.contains("ntfy.sh")));
        assert!(c.warnings.iter().any(|w| w.contains("NOTIFY_TELEGRAM_DETAIL=full is ignored")));
        // detail only on the end-to-end encrypted channels, even on a self-hosted ntfy
        let c = cfg(&[("NOTIFY_NTFY_URL", "https://ntfy.example.org/t"), ("NOTIFY_NTFY_DETAIL", "full"), ("NOTIFY_SIGNAL_URL", "http://127.0.0.1:8080"), ("NOTIFY_SIGNAL_TO", "+15550100"), ("NOTIFY_SIGNAL_DETAIL", "full")]).unwrap();
        assert_eq!(c.backends.iter().map(|b| (b.name(), b.full())).collect::<Vec<_>>(), vec![("ntfy", false), ("signal", true)]);
        // the local alias: a label, never an address or an id
        assert_eq!(cfg(&[("NOTIFY_ALIAS", "phone-2")]).unwrap().prefix, "p00rtal (phone-2)");
        assert_eq!(cfg(&[]).unwrap().prefix, "p00rtal");
        for bad in ["0xAbC123", "deadbeef00", "t1Rv4exT7bqhZqi2j7xz8bUHDMxwosrjADU", "fill 123456", "a;b", "x".repeat(25).as_str()] {
            assert!(cfg(&[("NOTIFY_ALIAS", bad)]).is_err(), "{bad}");
        }
        assert!(cfg(&[("NOTIFY_NTFY_URL", "https://ntfy.example.org/t"), ("NOTIFY_NTFY_EMAIL", "not an address")]).is_err());
        // cleartext to a public host, a remote signal-cli, a bad SimpleX name
        assert!(cfg(&[("NOTIFY_WEBHOOK_URL", "http://hooks.example.org/x")]).is_err());
        assert!(cfg(&[("NOTIFY_SIGNAL_URL", "https://signal.example.org"), ("NOTIFY_SIGNAL_TO", "+1")]).is_err());
        assert!(cfg(&[("NOTIFY_SIMPLEX_WS", "ws://127.0.0.1:5225"), ("NOTIFY_SIMPLEX_TO", "@bob; rm")]).is_err());
        assert!(cfg(&[("NOTIFY_TELEGRAM_TOKEN", "1:a")]).is_err(), "a chat id is required");
        // PQ-G14a (W6): each remote backend's secret is named in one warning, never its value;
        // the loopback backends raise none.
        let c = cfg(&[
            ("NOTIFY_NTFY_URL", "https://ntfy.example.org/t"),
            ("NOTIFY_NTFY_TOKEN", "tk_secret"),
            ("NOTIFY_NTFY_EMAIL", "me@example.org"),
            ("NOTIFY_TELEGRAM_TOKEN", "123:abc"),
            ("NOTIFY_TELEGRAM_CHAT", "42"),
            ("NOTIFY_WEBHOOK_URL", "https://hooks.example.org/x"),
            ("NOTIFY_MATRIX_URL", "https://hs.example.org"),
            ("NOTIFY_MATRIX_ROOM", "!r:hs.example.org"),
            ("NOTIFY_MATRIX_TOKEN", "syt_secret"),
            ("NOTIFY_HEARTBEAT_URL", "http://beat.onion/x"),
        ])
        .unwrap();
        let w: Vec<&String> = c.warnings.iter().filter(|w| w.contains("classical TLS")).collect();
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("ntfy (the topic URL, a bearer token, your e-mail address), webhook (the webhook URL), telegram (the bot token, in the URL path), matrix (the access token), heartbeat (the heartbeat URL)"), "{}", w[0]);
        assert!(!w[0].contains("tk_secret") && !w[0].contains("123:abc") && !w[0].contains("example") && !w[0].contains("me@"), "names only");
        let c = cfg(&[("NOTIFY_SIGNAL_URL", "http://127.0.0.1:8080"), ("NOTIFY_SIGNAL_TO", "+15550100"), ("NOTIFY_SIMPLEX_WS", "ws://127.0.0.1:5225"), ("NOTIFY_SIMPLEX_TO", "@bob"), ("NOTIFY_MATRIX_URL", "http://127.0.0.1:8009"), ("NOTIFY_MATRIX_ROOM", "!r:x"), ("NOTIFY_MATRIX_TOKEN", "t")]).unwrap();
        assert!(!c.warnings.iter().any(|w| w.contains("classical TLS")), "loopback backends send nothing secret off the box");
        // the Nym exit port warning names the variable, not the host
        let c = cfg(&[("NOTIFY_WEBHOOK_URL", "https://hooks.example.org:8443/x")]).unwrap();
        assert!(c.warnings.iter().any(|w| w.contains("NOTIFY_WEBHOOK_URL uses port 8443") && !w.contains("example")));
    }

    #[test]
    fn secrets_come_from_files_and_never_show() {
        let dir = std::env::temp_dir().join(format!("p00r-notify-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("tg");
        std::fs::write(&f, "999:SECRET-TOKEN\n").unwrap();
        let c = cfg(&[("NOTIFY_TELEGRAM_TOKEN_FILE", f.to_str().unwrap()), ("NOTIFY_TELEGRAM_CHAT", "42")]).unwrap();
        assert_eq!(c.secrets()[0], "999:SECRET-TOKEN");
        assert_eq!(format!("{:?}", Secret("x".into())), "<secret>");
        assert_eq!(scrub("GET /bot999:SECRET-TOKEN/sendMessage failed", &c.secrets()), "GET /bot<secret>/sendMessage failed");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ntfy_post_with_priority_and_token() {
        let (base, reqs) = mock(vec![200], "{}");
        let (mut r, logs) = runner(cfg(&[("NOTIFY_NTFY_URL", &format!("{base}/p00r-topic")), ("NOTIFY_NTFY_TOKEN", "tk_abc123"), ("NOTIFY_NTFY_FIREBASE", "no"), ("NOTIFY_NTFY_EMAIL", "me@proton.me")]).unwrap());
        r.push(challenged());
        assert_eq!(r.tick(Instant::now()), 1);
        let q = reqs.lock().unwrap()[0].clone();
        assert_eq!((q.method.as_str(), q.path.as_str()), ("POST", "/p00r-topic"));
        assert_eq!(q.header("Priority"), Some("5"));
        assert_eq!(q.header("Authorization"), Some("Bearer tk_abc123"));
        assert_eq!(q.header("Firebase"), Some("no"));
        assert_eq!(q.header("Email"), Some("me@proton.me"));
        assert_eq!(q.body, "p00rtal: action needed on your worker, deadline in 71 h.");
        assert!(logs.lock().unwrap().iter().all(|l| !l.contains("tk_abc123") && !l.contains("p00r-topic") && !l.contains("127.0.0.1") && !l.contains("proton")));
    }

    #[test]
    fn telegram_webhook_matrix_and_signal_requests() {
        let (tg, tq) = mock(vec![200], "{\"ok\":true}");
        let (wh, wq) = mock(vec![200], "ok");
        let (mx, mq) = mock(vec![200], "{\"event_id\":\"$e\"}");
        let (sg, sq) = mock(vec![200], "{\"jsonrpc\":\"2.0\",\"result\":{\"timestamp\":1},\"id\":\"p00r\"}");
        let (mut r, _) = runner(cfg(&[
            ("NOTIFY_TELEGRAM_TOKEN", "777:TOKEN"),
            ("NOTIFY_TELEGRAM_CHAT", "4242"),
            ("NOTIFY_TELEGRAM_API", &tg),
            ("NOTIFY_WEBHOOK_URL", &format!("{wh}/hook")),
            ("NOTIFY_WEBHOOK_TOKEN", "whsecret"),
            ("NOTIFY_MATRIX_URL", &mx),
            ("NOTIFY_MATRIX_ROOM", "!room:example.org"),
            ("NOTIFY_MATRIX_TOKEN", "syt_x"),
            ("NOTIFY_MATRIX_DETAIL", "full"),
            ("NOTIFY_SIGNAL_URL", &sg),
            ("NOTIFY_SIGNAL_TO", "+15550100"),
            ("NOTIFY_SIGNAL_DETAIL", "full"),
        ])
        .unwrap());
        r.push(challenged());
        assert_eq!(r.tick(Instant::now()), 4);
        let t = tq.lock().unwrap()[0].clone();
        assert_eq!(t.path, "/bot777:TOKEN/sendMessage");
        let v: serde_json::Value = serde_json::from_str(&t.body).unwrap();
        assert_eq!((v["chat_id"].as_str(), v["text"].as_str()), (Some("4242"), Some("p00rtal: action needed on your worker, deadline in 71 h.")));
        let w = wq.lock().unwrap()[0].clone();
        assert_eq!(w.header("Authorization"), Some("Bearer whsecret"));
        let v: serde_json::Value = serde_json::from_str(&w.body).unwrap();
        assert_eq!((v["level"].as_str(), v["source"].as_str()), (Some("urgent"), Some("p00rtal")));
        let m = mq.lock().unwrap()[0].clone();
        assert_eq!(m.method, "PUT");
        assert!(m.path.starts_with("/_matrix/client/v3/rooms/%21room%3Aexample.org/send/m.room.message/p00r"), "{}", m.path);
        assert!(!m.body.contains("12345"), "Matrix is not end-to-end encrypted: no detail ({})", m.body);
        let s = sq.lock().unwrap()[0].clone();
        let v: serde_json::Value = serde_json::from_str(&s.body).unwrap();
        assert_eq!((s.path.as_str(), v["method"].as_str(), v["params"]["recipient"][0].as_str()), ("/api/v1/rpc", Some("send"), Some("+15550100")));
        assert!(v["params"]["message"].as_str().unwrap().contains("claim on fill #12345"), "Signal opted into detail");
    }

    #[test]
    fn retries_transient_failures_and_gives_up_on_refusals() {
        let (base, reqs) = mock(vec![503, 429, 200], "");
        let (mut r, logs) = runner(cfg(&[("NOTIFY_WEBHOOK_URL", &format!("{base}/h")), ("NOTIFY_RETRY_SECS", "1")]).unwrap());
        r.push(challenged());
        let t0 = Instant::now();
        assert_eq!(r.tick(t0), 0);
        assert_eq!(r.tick(t0), 0, "not due yet");
        assert_eq!(r.tick(t0 + Duration::from_secs(1)), 0, "429: retried again");
        assert_eq!(r.tick(t0 + Duration::from_secs(3)), 1, "delivered on the third try");
        assert_eq!(reqs.lock().unwrap().len(), 3);
        assert!(logs.lock().unwrap().iter().any(|l| l.contains("retry 2 in 2 s")));
        let (base, reqs) = mock(vec![401], "");
        let (mut r, logs) = runner(cfg(&[("NOTIFY_TELEGRAM_TOKEN", "1:SEKRIT"), ("NOTIFY_TELEGRAM_CHAT", "1"), ("NOTIFY_TELEGRAM_API", &base)]).unwrap());
        r.push(challenged());
        r.tick(t0);
        r.tick(t0 + Duration::from_secs(600));
        assert_eq!(reqs.lock().unwrap().len(), 1, "a 401 is not retried");
        assert!(logs.lock().unwrap().iter().any(|l| l.contains("alert refused (HTTP 401)") && !l.contains("SEKRIT")));
        // an unreachable endpoint: retried, the error names nothing
        let dead = { std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port() };
        let (mut r, logs) = runner(cfg(&[("NOTIFY_NTFY_URL", &format!("http://127.0.0.1:{dead}/t")), ("NOTIFY_RETRIES", "0")]).unwrap());
        r.push(challenged());
        r.tick(t0);
        assert!(logs.lock().unwrap().iter().any(|l| l.contains("connection failed") && !l.contains(&dead.to_string())), "{:?}", logs.lock().unwrap());
    }

    #[test]
    fn rate_limit_holds_back_and_announces() {
        let (base, reqs) = mock(vec![200], "");
        let (mut r, _) = runner(cfg(&[("NOTIFY_NTFY_URL", &format!("{base}/t")), ("NOTIFY_MAX_PER_HOUR", "2")]).unwrap());
        let t0 = Instant::now();
        for _ in 0..4 {
            r.push(challenged());
        }
        assert_eq!(r.tick(t0), 2);
        r.push(challenged());
        assert_eq!(r.tick(t0 + Duration::from_secs(3601)), 1);
        let q = reqs.lock().unwrap();
        assert_eq!(q.len(), 3);
        assert!(q[2].body.contains("(+2 more alerts held back"), "{}", q[2].body);
    }

    #[test]
    fn past_deadline_alerts_are_dropped() {
        let (base, reqs) = mock(vec![503], "");
        let (mut r, _) = runner(cfg(&[("NOTIFY_NTFY_URL", &format!("{base}/t"))]).unwrap());
        r.push(Alert::new(Event::RespondLow, Some(5), None));
        let t0 = Instant::now();
        r.tick(t0);
        r.tick(t0 + Duration::from_secs(60));
        assert_eq!(reqs.lock().unwrap().len(), 1, "the retry after the deadline is dropped");
    }

    #[test]
    fn dedup_once_per_key() {
        let d = Dedup::default();
        assert!(d.first("a") && !d.first("a") && d.first("b"));
        d.forget("a");
        assert!(d.first("a"));
    }

    #[test]
    fn simplex_over_a_local_websocket() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let got = Arc::new(Mutex::new(String::new()));
        let g2 = got.clone();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut head = vec![];
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                s.read_exact(&mut b).unwrap();
                head.push(b[0]);
            }
            assert!(String::from_utf8_lossy(&head).contains("Upgrade: websocket"));
            s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").unwrap();
            let mut h = [0u8; 2];
            s.read_exact(&mut h).unwrap();
            assert_eq!(h[0], 0x81);
            assert!(h[1] & 0x80 != 0, "client frames are masked");
            let mut len = (h[1] & 0x7f) as usize;
            if len == 126 {
                let mut x = [0u8; 2];
                s.read_exact(&mut x).unwrap();
                len = u16::from_be_bytes(x) as usize;
            }
            let mut m = [0u8; 4];
            s.read_exact(&mut m).unwrap();
            let mut p = vec![0u8; len];
            s.read_exact(&mut p).unwrap();
            p.iter_mut().enumerate().for_each(|(i, b)| *b ^= m[i % 4]);
            let msg = String::from_utf8(p).unwrap();
            *g2.lock().unwrap() = msg.clone();
            let corr = serde_json::from_str::<serde_json::Value>(&msg).unwrap()["corrId"].as_str().unwrap().to_string();
            // an unrelated event first, then the reply
            for body in [r#"{"resp":{"type":"contactConnected"}}"#.to_string(), format!(r#"{{"corrId":"{corr}","resp":{{"type":"newChatItems"}}}}"#)] {
                let mut f = vec![0x81u8, body.len() as u8];
                f.extend_from_slice(body.as_bytes());
                s.write_all(&f).unwrap();
            }
            let _ = s.read(&mut [0u8; 8]);
        });
        let (mut r, _) = runner(cfg(&[("NOTIFY_SIMPLEX_WS", &format!("ws://127.0.0.1:{port}")), ("NOTIFY_SIMPLEX_TO", "@alice")]).unwrap());
        r.push(challenged());
        assert_eq!(r.tick(Instant::now()), 1);
        let v: serde_json::Value = serde_json::from_str(&got.lock().unwrap()).unwrap();
        assert_eq!(v["cmd"].as_str(), Some("@alice p00rtal: action needed on your worker, deadline in 71 h."));
    }

    #[test]
    fn heartbeat_only_while_alive_and_lag_alerts() {
        let (base, reqs) = mock(vec![200], "");
        let (hook, hq) = mock(vec![200], "");
        let (mut r, _) = runner(cfg(&[("NOTIFY_HEARTBEAT_URL", &format!("{base}/ping/abc")), ("NOTIFY_HEARTBEAT_TOKEN", "hb"), ("NOTIFY_WEBHOOK_URL", &format!("{hook}/h")), ("NOTIFY_STALL_SECS", "60")]).unwrap());
        let live: &'static Live = Box::leak(Box::default());
        r.live = live;
        let t0 = Instant::now();
        // never alive: no heartbeat (not a chain-reading role)
        r.tick(t0);
        assert!(reqs.lock().unwrap().is_empty());
        live.alive.store(unix_now(), Ordering::Relaxed);
        live.chain.store(unix_now(), Ordering::Relaxed);
        r.tick(t0);
        assert_eq!(reqs.lock().unwrap().len(), 1);
        assert_eq!(reqs.lock().unwrap()[0].body, "{\"token\":\"hb\"}");
        // stalled: no heartbeat, one lagging alert
        live.alive.store(unix_now() - 120, Ordering::Relaxed);
        r.tick(t0 + Duration::from_secs(400));
        r.tick(t0 + Duration::from_secs(800));
        assert_eq!(reqs.lock().unwrap().len(), 1, "no heartbeat while stalled");
        assert_eq!(hq.lock().unwrap().len(), 1, "one lagging alert");
        assert!(hq.lock().unwrap()[0].body.contains("lagging"));
        // a stale chain head while reads succeed
        live.alive.store(unix_now(), Ordering::Relaxed);
        live.chain.store(unix_now() - 5000, Ordering::Relaxed);
        r.tick(t0 + Duration::from_secs(1200));
        r.tick(t0 + Duration::from_secs(1200));
        assert_eq!(hq.lock().unwrap().len(), 2);
    }

    #[test]
    fn watch_verdicts() {
        assert_eq!(watch_verdict(0, 1000, 1500, 900, false), None, "grace after start");
        assert_eq!(watch_verdict(0, 1000, 1900, 900, false), Some(true));
        assert_eq!(watch_verdict(1800, 1000, 1900, 900, true), Some(false), "back");
        assert_eq!(watch_verdict(1800, 1000, 1900, 900, false), None);
        assert_eq!(watch_verdict(1000, 0, 2000, 900, true), None, "still silent, alerted once");
        assert!(ct_eq(b"abc", b"abc") && !ct_eq(b"abc", b"abd") && !ct_eq(b"ab", b"abc"));
        assert_eq!(b64(b"hello world!"), "aGVsbG8gd29ybGQh");
        assert_eq!(b64(b"ab"), "YWI=");
        assert_eq!(b64(b"a"), "YQ==");
    }
}
