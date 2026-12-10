//! Request handling, the verification pool and the payout threads.
//!
//! Claim pipeline (each stage bounded):
//!
//! ```text
//! POST /v1/claim ── cheap checks ──► verify queue (bounded) ──► verifier threads (N)
//!   consume challenge, signature,       503 before consuming     one Argon2id hash,
//!   invite, rate limit, address,        the challenge if full    then atomic reserve
//!   cap pre-check                                                       │
//!                                                                       ▼
//!                               ticket state ◄── payout thread per kind (serial)
//! ```
//!
//! Audit §3.1: the challenge is removed on the first claim attempt, whatever the outcome; the
//! Argon2 hash never runs on a request thread; at most `verify_threads` hashes run at once; each
//! invited key is rate limited; non-invited keys never reach the hash. §3.5: challenges live in
//! memory only, so a restart invalidates all of them.

use super::invite::{Limiter, Store, day_tag, invite_tag, valid_role};
use super::ledger::{Amount, Ledger, Refusal, Reservation, secs_to_tomorrow, today};
use super::p00l::{self, Gift, Note};
use super::payout::{AddrCheck, Payout};
use super::log;
use crate::pow::{self, Params};
use crate::proto::{self, Kind};
use crate::sig::{Address, eip191_hash, fmt_address, parse_address, recover};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, SyncSender, TrySendError, channel, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub struct AppConfig {
    pub faucet_id: String,
    pub pow: Params,
    pub challenge_ttl: Duration,
    pub verify_threads: usize,
    pub verify_queue: usize,
    pub max_pending: u32,
    pub burst: u32,
    pub per_hour: u32,
    pub ledger_path: Option<std::path::PathBuf>,
    /// How often an idle payout thread re-reads the float balance.
    pub balance_refresh: Duration,
    /// Role → (zec multiplier, evm multiplier).
    pub roles: BTreeMap<String, super::config::Role>,
    /// The end of the demo's run (`RUN_ENDS_AT`): from then on no new codes and no payouts.
    pub run_end: Option<crate::runend::RunEnd>,
}

pub struct BackendSpec {
    pub backend: Box<dyn Payout>,
    pub per_key_per_day: u32,
    /// Daily cap per currency.
    pub caps: Vec<(String, u128)>,
}

struct KindState {
    amounts: Vec<Amount>,
    per_key_per_day: u32,
    check: AddrCheck,
    payout_tx: Mutex<Sender<PayJob>>,
}

struct Challenge {
    key: Address,
    kind: Kind,
    seed: [u8; 32],
    expires: Instant,
}

#[derive(Default)]
struct Challenges {
    by_id: HashMap<[u8; 16], Challenge>,
    by_key: HashMap<(Address, Kind), [u8; 16]>,
}

type TicketMap = Mutex<HashMap<[u8; 16], (TicketState, Instant)>>;
type Tickets = Arc<TicketMap>;

const MAX_CHALLENGES: usize = 4096;
const MAX_TICKETS: usize = 4096;
const TICKET_TTL: Duration = Duration::from_secs(3600);
/// What the faucet stops at the run's end.
const RUN_END_STOPS: &str = "the faucet gives no new codes and no payouts";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TicketState {
    Verifying,
    Queued,
    Sending,
    Sent(Vec<String>),
    Rejected(&'static str, Option<u64>),
    Failed(&'static str),
}

struct VerifyJob {
    ticket: [u8; 16],
    kind: Kind,
    seed: [u8; 32],
    nonce: u64,
    tag: [u8; 16],
    to: String,
    items: Vec<Amount>,
    /// The p00l gift's notes this claim carries (`super::p00l`).
    notes: Option<Vec<Note>>,
}

struct PayJob {
    ticket: [u8; 16],
    to: String,
    notes: Option<Vec<Note>>,
    res: Reservation,
    /// A code spent by a role paid at redemption: given back if nothing went out.
    refund: Option<Refund>,
}

/// The slot to give back: the code's hash (never the code), its role and its tree.
struct Refund {
    code_hash: [u8; 32],
    role: String,
    tree: [u8; 16],
}

type Invites = Arc<Mutex<Store>>;

pub struct App {
    cfg: AppConfig,
    pepper: [u8; 32],
    invites: Invites,
    challenges: Mutex<Challenges>,
    /// Challenge-request signatures seen in the last 2 × TS_SKEW (no replays).
    seen_requests: Mutex<HashMap<[u8; 32], u64>>,
    lim_challenge: Mutex<Limiter>,
    lim_claim: Mutex<Limiter>,
    /// Global bucket for failed code redemptions (codes are 128-bit, this just bounds noise).
    lim_redeem: Mutex<Limiter>,
    ledger: Arc<Mutex<Ledger>>,
    tickets: Tickets,
    kinds: BTreeMap<Kind, KindState>,
    verify_tx: SyncSender<VerifyJob>,
    verify_queued: Arc<AtomicUsize>,
    info: Value,
    run_end: crate::runend::Switch,
    /// Opens `to_sealed` (PQ-G14a, W9): derived from the pepper, published as `seal_pub`.
    seal: crate::seal::SecretKey,
    /// The p00l gift, when configured (DECISIONS 2026-12-08).
    p00l: Option<Gift>,
}

fn rand16() -> [u8; 16] {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).expect("os rng");
    b
}

type Reply = (u16, Value);

fn err(status: u16, code: &str) -> Reply {
    (status, json!({"error": code}))
}
fn err_retry(status: u16, code: &str, retry_after: u64) -> Reply {
    (status, json!({"error": code, "retry_after": retry_after}))
}
fn refusal_reply(r: Refusal) -> Reply {
    match r {
        Refusal::KeyCap | Refusal::TotalCap => err_retry(429, r.code(), secs_to_tomorrow()),
        Refusal::FloatLow | Refusal::FloatUnknown | Refusal::Pending => err_retry(503, r.code(), 300),
    }
}

fn set_ticket(t: &TicketMap, id: &[u8; 16], s: TicketState) {
    if let Some(e) = t.lock().unwrap().get_mut(id) {
        *e = (s, Instant::now());
    }
}

impl App {
    /// Builds the app and starts its verifier and payout threads.
    pub fn start(cfg: AppConfig, pepper: [u8; 32], invites: Store, backends: Vec<BackendSpec>) -> Arc<App> {
        Self::start_with_p00l(cfg, pepper, invites, backends, None)
    }

    /// [`App::start`] with the p00l gift and its chain id (`/v1/info` names both): its daily caps
    /// join the ledger's, and the EVM backend must pay its deposits (`Payout::pay_p00l`).
    pub fn start_with_p00l(cfg: AppConfig, pepper: [u8; 32], invites: Store, backends: Vec<BackendSpec>, p00l: Option<(Gift, u64)>) -> Arc<App> {
        let mut caps = BTreeMap::new();
        for b in &backends {
            for (c, v) in &b.caps {
                caps.insert(c.clone(), *v);
            }
        }
        for (c, v) in p00l.iter().flat_map(|(g, _)| g.caps()) {
            caps.insert(c, v);
        }
        let ledger = Arc::new(Mutex::new(Ledger::new(caps, cfg.max_pending, cfg.ledger_path.clone(), today())));
        let tickets: Tickets = Default::default();
        let invites: Invites = Arc::new(Mutex::new(invites));

        let mut kinds = BTreeMap::new();
        let mut info_kinds = serde_json::Map::new();
        for spec in backends {
            let kind = spec.backend.kind();
            let amounts = spec.backend.amounts();
            let check = spec.backend.address_check();
            let (tx, rx) = channel::<PayJob>();
            info_kinds.insert(kind.as_str().into(), json!({"amounts": amounts.iter().map(|a| json!({"currency": a.currency, "value": a.value.to_string()})).collect::<Vec<_>>(), "per_key_per_day": spec.per_key_per_day}));
            spawn_payout(spec.backend, rx, ledger.clone(), tickets.clone(), invites.clone(), cfg.balance_refresh);
            kinds.insert(kind, KindState { amounts, per_key_per_day: spec.per_key_per_day, check, payout_tx: Mutex::new(tx) });
        }

        let seal = crate::seal::secret_from_pepper(&pepper, "faucet");
        let mut info = json!({
            "api": "v1",
            "faucet_id": cfg.faucet_id,
            // PQ-G14a (W9): the key a claim's payout address is sealed to.
            "seal_pub": crate::seal::public_hex(seal.public()),
            "pow": {"algorithm": "argon2id", "m_kib": cfg.pow.m_kib, "t": cfg.pow.t, "p": cfg.pow.p, "difficulty": cfg.pow.difficulty},
            "challenge_ttl": cfg.challenge_ttl.as_secs(),
            "kinds": info_kinds,
            // The end of the demo's run, if set: after it no new codes and no payouts.
            "run_ends_at": cfg.run_end.map(|r| r.ends_at),
            "roles": cfg.roles.iter().map(|(r, m)| {
                let mut v = json!({"zec": m.zec, "evm": m.evm});
                if let Some(f) = &m.evm_fixed {
                    v["evm"] = f.iter().map(|(c, a)| (c.clone(), json!(a.to_string()))).collect::<serde_json::Map<String, Value>>().into();
                }
                if m.at_redeem {
                    v["at_redeem"] = true.into();
                }
                (r.clone(), v)
            }).collect::<serde_json::Map<String, Value>>(),
        });
        // The p00l gift: the notes an EVM claim of these roles lands in the p00l (the tab makes
        // them and seals them to `seal_pub` as `p00l_sealed`).
        if let Some((g, chain)) = &p00l {
            info["p00l"] = g.info(*chain);
        }
        let p00l = p00l.map(|(g, _)| g);
        let (verify_tx, verify_rx) = sync_channel::<VerifyJob>(cfg.verify_queue);
        let run_end = crate::runend::Switch::new(cfg.run_end);
        let app = Arc::new(App {
            lim_challenge: Mutex::new(Limiter::new(cfg.burst, cfg.per_hour)),
            lim_claim: Mutex::new(Limiter::new(cfg.burst, cfg.per_hour)),
            lim_redeem: Mutex::new(Limiter::new(20, 120)),
            cfg,
            pepper,
            invites,
            challenges: Default::default(),
            seen_requests: Default::default(),
            ledger,
            tickets,
            kinds,
            verify_tx,
            verify_queued: Default::default(),
            info,
            run_end,
            seal,
            p00l,
        });
        // The warning and the switch are logged on time, not only at the next request.
        if app.cfg.run_end.is_some() {
            let app = Arc::downgrade(&app);
            std::thread::spawn(move || {
                while let Some(a) = app.upgrade() {
                    let over = a.run_over();
                    drop(a);
                    if over {
                        return;
                    }
                    std::thread::sleep(Duration::from_secs(30));
                }
            });
        }
        let rx = Arc::new(Mutex::new(verify_rx));
        for _ in 0..app.cfg.verify_threads {
            let (app, rx) = (Arc::downgrade(&app), rx.clone());
            std::thread::spawn(move || {
                loop {
                    let job = match rx.lock().unwrap().recv() {
                        Ok(j) => j,
                        Err(_) => return,
                    };
                    let Some(app) = app.upgrade() else { return };
                    app.verify(job);
                }
            });
        }
        app
    }

    pub fn ledger(&self) -> &Arc<Mutex<Ledger>> {
        &self.ledger
    }

    /// Routes one request. `path` must already be free of a query string.
    pub fn handle(&self, method: &str, path: &str, body: &[u8]) -> Reply {
        // Roadmap A12e: after the run's end nothing new starts; reads still answer.
        if method == "POST" && matches!(path, "/v1/redeem" | "/v1/challenge" | "/v1/claim") && self.run_over() {
            let end = self.cfg.run_end.map_or(0, |r| r.ends_at);
            return (410, json!({"error": "run_ended", "message": crate::runend::ended_message(end, RUN_END_STOPS), "run_ends_at": end}));
        }
        match (method, path) {
            ("GET", "/healthz") => (200, json!({"ok": true})),
            ("GET", "/v1/info") => (200, self.info.clone()),
            ("POST", "/v1/redeem") => self.json(body, |v| self.redeem(v)),
            ("POST", "/v1/challenge") => self.json(body, |v| self.challenge(v)),
            ("POST", "/v1/claim") => self.json_max(body, proto::MAX_CLAIM_BODY, |v| self.claim(v)),
            ("POST", "/v1/status") => self.json(body, |v| self.status(v)),
            (_, "/healthz" | "/v1/info" | "/v1/redeem" | "/v1/challenge" | "/v1/claim" | "/v1/status") => err(405, "method_not_allowed"),
            _ => err(404, "not_found"),
        }
    }

    /// Whether the demo's run is over (`RUN_ENDS_AT`, wall clock); logs the warning and the
    /// switch once each.
    pub fn run_over(&self) -> bool {
        self.run_end.ended(proto::now_unix(), RUN_END_STOPS, |l| log(&l))
    }

    fn json(&self, body: &[u8], f: impl FnOnce(&Value) -> Reply) -> Reply {
        self.json_max(body, proto::MAX_BODY, f)
    }

    fn json_max(&self, body: &[u8], max: usize, f: impl FnOnce(&Value) -> Reply) -> Reply {
        if body.len() > max {
            return err(413, "body_too_large");
        }
        match serde_json::from_slice::<Value>(body) {
            Ok(v) if v.is_object() => f(&v),
            _ => err(400, "bad_json"),
        }
    }

    fn kind(&self, v: &Value) -> Option<(Kind, &KindState)> {
        let k = Kind::parse(v["kind"].as_str()?)?;
        Some((k, self.kinds.get(&k)?))
    }

    fn challenge(&self, v: &Value) -> Reply {
        let Some((kind, ks)) = self.kind(v) else { return err(400, "bad_kind") };
        let Some(key) = v["key"].as_str().and_then(|s| parse_address(s).ok()) else { return err(400, "bad_key") };
        let Some(ts) = v["ts"].as_u64() else { return err(400, "bad_ts") };
        let Some(rid) = v["rid"].as_str().filter(|r| r.len() == 32 && crate::hex::decode(r).is_some()) else { return err(400, "bad_rid") };
        let Some(sig) = v["sig"].as_str().and_then(crate::hex::decode).filter(|s| s.len() == 65) else { return err(400, "bad_signature") };
        let now = proto::now_unix();
        if ts.abs_diff(now) > proto::TS_SKEW {
            return err(400, "stale_ts");
        }
        let msg = proto::challenge_message(&self.cfg.faucet_id, kind, &fmt_address(&key), ts, rid);
        if recover(&eip191_hash(msg.as_bytes()), &sig) != Some(key) {
            return err(401, "bad_signature");
        }
        let itag = invite_tag(&self.pepper, &key);
        let Some(role) = self.invites.lock().unwrap().role_of(&itag) else { return err(403, "not_invited") };
        let Some(items) = self.items(kind, ks, &role) else { return err(403, "role_not_paid") };
        {
            let mut seen = self.seen_requests.lock().unwrap();
            seen.retain(|_, t| t.saturating_add(2 * proto::TS_SKEW) >= now);
            if seen.len() > 50_000 {
                return err_retry(503, "busy", 30);
            }
            if seen.insert(crate::sig::keccak256(&sig), ts).is_some() {
                return err(409, "replayed_request");
            }
        }
        if let Err(s) = self.lim_challenge.lock().unwrap().take(&itag, Instant::now()) {
            return err_retry(429, "rate_limited", s);
        }
        // Don't let a worker mine for a claim that can't be paid today.
        let tag = day_tag(&self.pepper, today(), kind, &key);
        if let Err(r) = self.ledger.lock().unwrap().check(today(), &tag, ks.per_key_per_day, &items) {
            return refusal_reply(r);
        }
        let id = rand16();
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).expect("os rng");
        {
            let mut c = self.challenges.lock().unwrap();
            let now_i = Instant::now();
            if c.by_id.len() >= MAX_CHALLENGES {
                c.by_id.retain(|_, ch| ch.expires > now_i);
                let live: std::collections::HashSet<[u8; 16]> = c.by_id.keys().copied().collect();
                c.by_key.retain(|_, id| live.contains(id));
                if c.by_id.len() >= MAX_CHALLENGES {
                    return err_retry(503, "busy", 60);
                }
            }
            // One live challenge per key and kind: a new one replaces the old.
            if let Some(old) = c.by_key.insert((key, kind), id) {
                c.by_id.remove(&old);
            }
            c.by_id.insert(id, Challenge { key, kind, seed, expires: now_i + self.cfg.challenge_ttl });
        }
        let p = self.cfg.pow;
        (200, json!({
            "id": crate::hex::encode(&id),
            "seed": crate::hex::encode(&seed),
            "pow": {"algorithm": "argon2id", "m_kib": p.m_kib, "t": p.t, "p": p.p, "difficulty": p.difficulty},
            "expires_in": self.cfg.challenge_ttl.as_secs(),
        }))
    }

    fn claim(&self, v: &Value) -> Reply {
        let Some(id) = v["id"].as_str().and_then(crate::hex::decode_fixed::<16>) else { return err(400, "bad_id") };
        let Some(nonce) = v["nonce"].as_u64() else { return err(400, "bad_nonce") };
        // PQ-G14a (W9): the payout address arrives only sealed to `seal_pub`; a plain `to` is
        // refused, so no client sends one over the classical-TLS hop.
        if v.get("to").is_some() {
            return err(400, "unsealed");
        }
        let Some(sealed) = v["to_sealed"].as_str() else { return err(400, "bad_address") };
        let to = match crate::seal::open_hex(&self.seal, &crate::seal::context("faucet", &self.cfg.faucet_id, "to"), sealed) {
            Ok(to) => to,
            Err(_) => return err(400, "bad_seal"),
        };
        let to = to.as_str();
        if to.is_empty() || to.len() > 1024 {
            return err(400, "bad_address");
        }
        // The p00l gift (DECISIONS 2026-12-08): the signed `to` names the notes' digest, and
        // `p00l_sealed` carries them, sealed as `to` is. No digest, no notes.
        let (addr, digest) = p00l::split_to(to);
        let notes = match (digest, v.get("p00l_sealed")) {
            (None, None) => None,
            (None, Some(_)) => return err(400, "unbound_p00l"),
            (Some(d), sealed) => {
                let Some(g) = &self.p00l else { return err(400, "p00l_not_offered") };
                let Some(sealed) = sealed.and_then(Value::as_str) else { return err(400, "bad_p00l") };
                let plain = match crate::seal::open_hex(&self.seal, &crate::seal::context("faucet", &self.cfg.faucet_id, p00l::FIELD), sealed) {
                    Ok(p) => p,
                    Err(_) => return err(400, "bad_seal"),
                };
                if p00l::digest(&plain) != d {
                    return err(400, "p00l_digest");
                }
                match g.notes_from(&plain) {
                    Ok(n) => Some(n),
                    Err(c) => return err(400, c),
                }
            }
        };
        let Some(sig) = v["sig"].as_str().and_then(crate::hex::decode).filter(|s| s.len() == 65) else { return err(400, "bad_signature") };

        // Overloaded: refuse *before* consuming the challenge, so the worker's work isn't lost.
        if self.verify_queued.load(Ordering::SeqCst) >= self.cfg.verify_queue || self.tickets.lock().unwrap().len() >= MAX_TICKETS && !self.gc_tickets() {
            return err_retry(503, "busy", 30);
        }

        // Consumed on the first attempt, whatever happens next.
        let ch = {
            let mut c = self.challenges.lock().unwrap();
            let ch = c.by_id.remove(&id);
            if let Some(ch) = &ch {
                c.by_key.remove(&(ch.key, ch.kind));
            }
            ch
        };
        let Some(ch) = ch else { return err(410, "unknown_challenge") };
        if ch.expires <= Instant::now() {
            return err(410, "challenge_expired");
        }
        let ks = &self.kinds[&ch.kind];
        let msg = proto::claim_message(&self.cfg.faucet_id, &crate::hex::encode(&id), &crate::hex::encode(&ch.seed), nonce, ch.kind, to);
        if recover(&eip191_hash(msg.as_bytes()), &sig) != Some(ch.key) {
            return err(401, "bad_signature");
        }
        let itag = invite_tag(&self.pepper, &ch.key);
        // Re-read: the key may have been revoked (or its role changed) since the challenge.
        let Some(role) = self.invites.lock().unwrap().role_of(&itag) else { return err(403, "not_invited") };
        let Some(mut items) = self.items(ch.kind, ks, &role) else { return err(403, "role_not_paid") };
        if notes.is_some() {
            // Only an EVM claim, of a role the gift names, lands notes; reserved with the claim.
            let g = self.p00l.as_ref().expect("checked above");
            if ch.kind != Kind::Evm {
                return err(400, "bad_p00l");
            }
            if !g.gets(&role) {
                return err(403, "p00l_not_offered");
            }
            items.extend(g.items());
        }
        if let Err(s) = self.lim_claim.lock().unwrap().take(&itag, Instant::now()) {
            return err_retry(429, "rate_limited", s);
        }
        if !(ks.check)(addr) {
            return err(400, "bad_address");
        }
        let tag = day_tag(&self.pepper, today(), ch.kind, &ch.key);
        if let Err(r) = self.ledger.lock().unwrap().check(today(), &tag, ks.per_key_per_day, &items) {
            return refusal_reply(r);
        }
        let ticket = rand16();
        self.tickets.lock().unwrap().insert(ticket, (TicketState::Verifying, Instant::now()));
        self.verify_queued.fetch_add(1, Ordering::SeqCst);
        match self.verify_tx.try_send(VerifyJob { ticket, kind: ch.kind, seed: ch.seed, nonce, tag, to: addr.to_string(), items, notes }) {
            Ok(()) => (202, json!({"ticket": crate::hex::encode(&ticket)})),
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.verify_queued.fetch_sub(1, Ordering::SeqCst);
                self.tickets.lock().unwrap().remove(&ticket);
                err_retry(503, "busy", 30)
            }
        }
    }

    /// What one claim of `kind` pays a key in `role`. `None` if the role isn't configured or
    /// is paid nothing for this kind.
    /// A role paid at redemption gets nothing here: it has no daily claim.
    fn items(&self, kind: Kind, ks: &KindState, role: &str) -> Option<Vec<Amount>> {
        let r = self.cfg.roles.get(role)?;
        if r.at_redeem {
            return None;
        }
        self.role_items(kind, ks, r)
    }

    fn role_items(&self, kind: Kind, ks: &KindState, r: &super::config::Role) -> Option<Vec<Amount>> {
        if let (Kind::Evm, Some(f)) = (kind, &r.evm_fixed) {
            let v: Vec<Amount> = ks.amounts.iter().filter_map(|a| f.get(&a.currency).map(|x| Amount { value: *x, ..a.clone() })).collect();
            return (!v.is_empty()).then_some(v);
        }
        let m = match kind {
            Kind::Zec => r.zec,
            Kind::Evm => r.evm,
        } as u128;
        (m > 0).then(|| ks.amounts.iter().map(|a| Amount { value: a.value.saturating_mul(m), ..a.clone() }).collect())
    }

    /// Redeems an invite code: registers the signing key in one role and takes that slot.
    fn redeem(&self, v: &Value) -> Reply {
        let Some(code) = v["code"].as_str().filter(|c| c.len() <= 64) else { return err(400, "bad_code") };
        let Some(role) = v["role"].as_str().filter(|r| valid_role(r)) else { return err(400, "bad_role") };
        let Some(r) = self.cfg.roles.get(role) else { return err(400, "bad_role") };
        if r.at_redeem {
            return self.redeem_and_pay(v, code, role, r);
        }
        let Some(key) = v["key"].as_str().and_then(|s| parse_address(s).ok()) else { return err(400, "bad_key") };
        let Some(ts) = v["ts"].as_u64() else { return err(400, "bad_ts") };
        let Some(sig) = v["sig"].as_str().and_then(crate::hex::decode).filter(|s| s.len() == 65) else { return err(400, "bad_signature") };
        if ts.abs_diff(proto::now_unix()) > proto::TS_SKEW {
            return err(400, "stale_ts");
        }
        let msg = proto::redeem_message(&self.cfg.faucet_id, role, &fmt_address(&key), ts);
        if recover(&eip191_hash(msg.as_bytes()), &sig) != Some(key) {
            return err(401, "bad_signature");
        }
        if let Err(s) = self.lim_redeem.lock().unwrap().take(&[0u8; 32], Instant::now()) {
            return err_retry(429, "rate_limited", s);
        }
        let tag = invite_tag(&self.pepper, &key);
        let r = self.invites.lock().unwrap().redeem(code, role, tag);
        match r {
            Ok(Ok(())) => {
                log(&format!("code redeemed: role={role}"));
                (200, json!({"role": role}))
            }
            Ok(Err(e)) => err(if e == super::invite::RedeemError::AlreadyRegistered { 409 } else { 403 }, e.code()),
            Err(e) => {
                log(&format!("invite store write failed: {e}"));
                err_retry(503, "busy", 60)
            }
        }
    }

    /// A role paid at redemption (the demo's `user`): `{code, role, to}` spends one slot of the
    /// code and queues one EVM payout of the role's fixed amounts to `to`. No key is registered and
    /// no signature or proof of work is asked: the code is the gate, and it works once. Nothing
    /// stores `to` (it lives in memory until its payout is sent) and the ledger's per-key entry is a
    /// random tag. If the payout certainly fails, the slot is given back.
    fn redeem_and_pay(&self, v: &Value, code: &str, role: &str, r: &super::config::Role) -> Reply {
        let Some(ks) = self.kinds.get(&Kind::Evm) else { return err(400, "bad_role") };
        let Some(to) = v["to"].as_str().filter(|s| !s.is_empty() && s.len() <= 64 && (ks.check)(s)) else { return err(400, "bad_address") };
        let Some(items) = self.role_items(Kind::Evm, ks, r) else { return err(403, "role_not_paid") };
        if let Err(s) = self.lim_redeem.lock().unwrap().take(&[0u8; 32], Instant::now()) {
            return err_retry(429, "rate_limited", s);
        }
        if self.tickets.lock().unwrap().len() >= MAX_TICKETS && !self.gc_tickets() {
            return err_retry(503, "busy", 30);
        }
        let tag = rand16();
        // Don't spend a code on a payout that can't be made today (caps, float).
        if let Err(e) = self.ledger.lock().unwrap().check(today(), &tag, 1, &items) {
            return refusal_reply(e);
        }
        let spent = self.invites.lock().unwrap().spend(code, role);
        let tree = match spent {
            Ok(Ok(t)) => t,
            Ok(Err(e)) => return err(403, e.code()),
            Err(e) => {
                log(&format!("invite store write failed: {e}"));
                return err_retry(503, "busy", 60);
            }
        };
        let refund = Refund { code_hash: super::invite::code_hash(code), role: role.to_string(), tree };
        let res = self.ledger.lock().unwrap().reserve(today(), Kind::Evm, tag, 1, items);
        let res = match res {
            Ok(res) => res,
            Err(e) => {
                give_back(&self.invites, refund);
                return refusal_reply(e);
            }
        };
        let ticket = rand16();
        self.tickets.lock().unwrap().insert(ticket, (TicketState::Queued, Instant::now()));
        log(&format!("code redeemed: role={role}, payout queued"));
        if let Err(e) = ks.payout_tx.lock().unwrap().send(PayJob { ticket, to: to.to_string(), notes: None, res, refund: Some(refund) }) {
            let job = e.0;
            let cur: Vec<String> = job.res.items.iter().map(|a| a.currency.clone()).collect();
            self.ledger.lock().unwrap().settle(job.res, &cur);
            if let Some(rf) = job.refund {
                give_back(&self.invites, rf);
            }
            self.tickets.lock().unwrap().remove(&ticket);
            return err_retry(503, "busy", 60);
        }
        (202, json!({"role": role, "ticket": crate::hex::encode(&ticket)}))
    }

    /// Drops finished tickets older than the TTL. True if there is room afterwards.
    fn gc_tickets(&self) -> bool {
        let mut t = self.tickets.lock().unwrap();
        t.retain(|_, (s, at)| matches!(s, TicketState::Verifying | TicketState::Queued | TicketState::Sending) || at.elapsed() < TICKET_TTL);
        t.len() < MAX_TICKETS
    }

    fn status(&self, v: &Value) -> Reply {
        let Some(id) = v["ticket"].as_str().and_then(crate::hex::decode_fixed::<16>) else { return err(400, "bad_ticket") };
        let Some((s, _)) = self.tickets.lock().unwrap().get(&id).cloned() else { return err(404, "unknown_ticket") };
        let r = match s {
            TicketState::Verifying => json!({"state": "verifying"}),
            TicketState::Queued => json!({"state": "queued"}),
            TicketState::Sending => json!({"state": "sending"}),
            TicketState::Sent(txids) => json!({"state": "sent", "txids": txids}),
            TicketState::Rejected(r, retry) => json!({"state": "rejected", "reason": r, "retry_after": retry}),
            TicketState::Failed(r) => json!({"state": "failed", "reason": r}),
        };
        (200, r)
    }

    /// Verifier thread: one Argon2 hash, then the authoritative reservation.
    fn verify(&self, job: VerifyJob) {
        let ok = pow::verify(self.cfg.pow, &job.seed, job.nonce);
        self.verify_queued.fetch_sub(1, Ordering::SeqCst);
        if !ok {
            set_ticket(&self.tickets, &job.ticket, TicketState::Rejected("bad_pow", None));
            return;
        }
        let ks = &self.kinds[&job.kind];
        let res = self.ledger.lock().unwrap().reserve(today(), job.kind, job.tag, ks.per_key_per_day, job.items);
        match res {
            Err(r) => {
                let retry = matches!(r, Refusal::KeyCap | Refusal::TotalCap).then(secs_to_tomorrow).or(Some(300));
                set_ticket(&self.tickets, &job.ticket, TicketState::Rejected(r.code(), retry));
            }
            Ok(res) => {
                set_ticket(&self.tickets, &job.ticket, TicketState::Queued);
                log(&format!("claim accepted: kind={}{}", job.kind.as_str(), job.notes.as_ref().map(|n| format!(" p00l_notes={}", n.len())).unwrap_or_default()));
                if let Err(e) = ks.payout_tx.lock().unwrap().send(PayJob { ticket: job.ticket, to: job.to, notes: job.notes, res, refund: None }) {
                    // Payout thread gone: nothing was sent.
                    let job = e.0;
                    let cur: Vec<String> = job.res.items.iter().map(|a| a.currency.clone()).collect();
                    self.ledger.lock().unwrap().settle(job.res, &cur);
                    set_ticket(&self.tickets, &job.ticket, TicketState::Failed("backend_down"));
                }
            }
        }
    }

    /// Test hook: the current state of a ticket.
    pub fn ticket_state(&self, ticket_hex: &str) -> Option<TicketState> {
        let id = crate::hex::decode_fixed::<16>(ticket_hex)?;
        self.tickets.lock().unwrap().get(&id).map(|(s, _)| s.clone())
    }
}

fn refresh(backend: &mut dyn Payout, ledger: &Mutex<Ledger>) {
    match backend.balances() {
        Ok(bs) => {
            let mut l = ledger.lock().unwrap();
            for (c, v) in bs {
                l.set_balance(&c, v);
            }
        }
        Err(e) => log(&format!("{} float balance unavailable: {e}", backend.kind().as_str())),
    }
}

/// Gives a spent code's slot back (its payout certainly did not go out).
fn give_back(invites: &Invites, r: Refund) {
    if let Err(e) = invites.lock().unwrap().unspend(r.code_hash, &r.role, r.tree) {
        log(&format!("invite store write failed, a code was not given back: {e}"));
    } else {
        log(&format!("code given back: role={}", r.role));
    }
}

fn spawn_payout(mut backend: Box<dyn Payout>, rx: Receiver<PayJob>, ledger: Arc<Mutex<Ledger>>, tickets: Tickets, invites: Invites, every: Duration) {
    std::thread::spawn(move || {
        refresh(backend.as_mut(), &ledger);
        let mut last = Instant::now();
        loop {
            let job = match rx.recv_timeout(every) {
                Ok(j) => j,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    refresh(backend.as_mut(), &ledger);
                    last = Instant::now();
                    continue;
                }
                Err(_) => return,
            };
            if last.elapsed() > every {
                refresh(backend.as_mut(), &ledger);
            }
            set_ticket(&tickets, &job.ticket, TicketState::Sending);
            let kind = backend.kind().as_str();
            let out = match &job.notes {
                Some(n) => backend.pay_p00l(&job.to, &job.res.items, n),
                None => backend.pay(&job.to, &job.res.items),
            };
            drop(job.to);
            drop(job.notes);
            let nothing_out = job.res.items.iter().all(|a| out.released.contains(&a.currency));
            ledger.lock().unwrap().settle(job.res, &out.released);
            if let (true, Some(rf)) = (nothing_out, job.refund) {
                give_back(&invites, rf);
            }
            let state = if out.txids.is_empty() {
                log(&format!("payout failed: kind={kind} reason={}", out.error.unwrap_or("unknown")));
                TicketState::Failed(out.error.unwrap_or("payout_failed"))
            } else {
                log(&format!("payout sent: kind={kind} txs={}{}", out.txids.len(), out.error.map(|e| format!(" partial={e}")).unwrap_or_default()));
                TicketState::Sent(out.txids)
            };
            set_ticket(&tickets, &job.ticket, state);
            // Re-read right after a payout so the next claim sees the new float.
            refresh(backend.as_mut(), &ledger);
            last = Instant::now();
        }
    });
}
