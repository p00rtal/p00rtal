//! The **`gpu-broker` role** (feature `gpu-broker`, off by default; DECISIONS 2026-11-23 "GPU-broker
//! worker role" and 2026-12-05 "Providers and the GPU broker"; `an internal record`).
//! Stage: local testing, a skeleton. Unaudited.
//!
//! **What it is.** A worker on a cheap box with no GPU of its own. It holds a GPU provider's API
//! key and a small prepaid balance, rents a GPU **on demand** for one job at a time, runs a
//! hash-pinned image, **verifies the result locally**, and cancels the rental whatever happened.
//!
//! **Which jobs** ([`JobKind`]): only jobs whose inputs are public.
//! - `header_range_proof`: the SP1 header guest over a range of Zcash headers (the second path
//!   for checkpoint disputes, U-02; the one-header check of 2026-12-05 needs no prover);
//! - `benchmark_synthetic`: a synthetic benchmark, timing only.
//!
//! **A payment dispute is refused** ([`REFUSED_PAYMENT_DISPUTE`]): proving one would show the
//! payment's witness to the GPU's owner. By default a third-party GPU never proves one; an LP
//! that opts in rents for its own disputes outside this role.
//!
//! **Money.** Micro-USD integers. Each job reserves its worst case (price x the job kind's hour
//! cap) against a per-job and a per-day budget before renting; spot offers are never taken (a
//! spot rental can be outbid mid-job). A cancel that fails pauses the broker and raises a
//! critical alert: the rental may still be billing.
//!
//! **Status for pairing** ([`handle_http`]): `GET /status` (balance, budget, jobs, alerts,
//! paused), `POST /pause`, `POST /resume` (refused while a critical alert is open). Loopback
//! only: the pairing mailbox (`an internal record`, not built) carries
//! it to the Android manager, the desktop and the CLI. No key material is ever in a reply: the
//! key lives in [`ApiKey`], whose `Debug` prints `[redacted]` and which no status reads.
//!
//! **Not built yet** (said, not hidden): the job runner inside the rental (Clore's API documents
//! no start command; `infra/providers/clore.py bench` does it over SSH by hand), so
//! [`CloreProvider::run`] fails and the rental is cancelled; the SP1 header guest is not in this
//! repository, so the default verifier [`NoGuestVerifier`] refuses every proof (fail closed);
//! submission of a verified proof (the challenge game's wiring); announcements over Nym.

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The refusal for any payment-dispute job, from any source.
pub const REFUSED_PAYMENT_DISPUTE: &str = "refused: a third-party GPU never proves a payment dispute (the provider would see the payment's witness); an LP proves its own on its own hardware or by its own opt-in rental (DECISIONS 2026-12-05)";

const MICRO: u64 = 1_000_000;

// ------------------------------------------------------------------ jobs

/// The job kinds the broker takes. Their inputs are public.
#[derive(Clone, Debug, PartialEq)]
pub enum JobKind {
    /// The SP1 header guest over Zcash headers `from..=to` (public headers).
    HeaderRangeProof { from: u32, to: u32 },
    /// A synthetic benchmark: no input but its size.
    BenchmarkSynthetic { size: u32 },
}

/// The most headers one job proves (a bound on the rental, not a measured figure).
pub const MAX_HEADERS_PER_JOB: u32 = 10_000;

impl JobKind {
    /// Parses `{"kind": ..., ...}`. Anything naming a payment or a dispute other than the header
    /// range is refused with [`REFUSED_PAYMENT_DISPUTE`]; unknown kinds are refused too.
    pub fn parse(v: &Value) -> Result<Self> {
        let kind = v.get("kind").and_then(Value::as_str).context("a job needs a string `kind`")?;
        let k = kind.to_ascii_lowercase();
        if k.contains("payment") || k.contains("lane_p") || k.contains("lane_z") || k.contains("lane_t") || (k.contains("dispute") && k != "header_range_proof") || v.get("witness").is_some() {
            bail!(REFUSED_PAYMENT_DISPUTE);
        }
        let u32_of = |name: &str| -> Result<u32> {
            let n = v.get(name).and_then(Value::as_u64).with_context(|| format!("{kind}: needs a number `{name}`"))?;
            u32::try_from(n).map_err(|_| anyhow!("{kind}: `{name}` is too large"))
        };
        match kind {
            "header_range_proof" => {
                let (from, to) = (u32_of("from")?, u32_of("to")?);
                anyhow::ensure!(from <= to, "header_range_proof: from > to");
                anyhow::ensure!(to - from < MAX_HEADERS_PER_JOB, "header_range_proof: at most {MAX_HEADERS_PER_JOB} headers a job");
                Ok(JobKind::HeaderRangeProof { from, to })
            }
            "benchmark_synthetic" => Ok(JobKind::BenchmarkSynthetic { size: u32_of("size").unwrap_or(1) }),
            other => bail!("unknown job kind {other:?}: the broker takes header_range_proof and benchmark_synthetic only"),
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            JobKind::HeaderRangeProof { .. } => "header_range_proof",
            JobKind::BenchmarkSynthetic { .. } => "benchmark_synthetic",
        }
    }

    /// The rental's hour cap for this kind: the worst case the budget reserves.
    pub fn max_hours(&self) -> u64 {
        match self {
            JobKind::HeaderRangeProof { .. } => 2,
            JobKind::BenchmarkSynthetic { .. } => 1,
        }
    }

    /// Whether a proof comes back that must verify before anything is done with it.
    pub fn has_proof(&self) -> bool {
        matches!(self, JobKind::HeaderRangeProof { .. })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Job {
    pub id: u64,
    pub kind: JobKind,
}

#[derive(Clone, Debug, PartialEq)]
pub enum JobState {
    Queued,
    Running,
    /// Done. A proof job's proof verified locally and is kept for the submitter.
    Done,
    Failed(String),
    Refused(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct JobRecord {
    pub id: u64,
    pub kind: &'static str,
    pub state: JobState,
    pub cost_micro_usd: u64,
    pub seconds: Option<f64>,
}

// ------------------------------------------------------------------ providers

/// One rentable GPU offer, priced in micro-USD per hour.
#[derive(Clone, Debug, PartialEq)]
pub struct Offer {
    pub id: String,
    pub gpu: String,
    pub micro_usd_per_hr: u64,
    pub on_demand: bool,
    /// The provider's maximum rental length, when it states one.
    pub max_hours: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Rental {
    pub id: String,
    pub offer: Offer,
}

/// What a job returns from the rental.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct JobOutput {
    pub proof: Vec<u8>,
    pub public_values: Vec<u8>,
    pub seconds: f64,
}

/// A GPU provider. Clore.ai first; others (and our own GPU workers) later.
pub trait Provider: Send {
    fn name(&self) -> &'static str;
    /// Balances as (currency, amount), as the provider reports them.
    fn balance(&mut self) -> Result<Vec<(String, f64)>>;
    fn offers(&mut self, gpu: &str) -> Result<Vec<Offer>>;
    /// Rents `offer` on demand with the pinned `image`.
    fn rent(&mut self, offer: &Offer, image: &str) -> Result<Rental>;
    fn run(&mut self, rental: &Rental, job: &Job) -> Result<JobOutput>;
    fn cancel(&mut self, rental: &Rental) -> Result<()>;
}

/// Checks a returned proof before anything uses it.
pub trait ProofVerifier: Send {
    fn verify(&self, kind: &JobKind, out: &JobOutput) -> Result<()>;
}

/// The default verifier: the SP1 header guest and its verifying key are not in this repository,
/// so every proof is refused (fail closed) until they are.
pub struct NoGuestVerifier;

impl ProofVerifier for NoGuestVerifier {
    fn verify(&self, kind: &JobKind, _: &JobOutput) -> Result<()> {
        bail!("{}: no verifier: the SP1 header guest is not in this build, so the proof is not trusted", kind.name())
    }
}

// ------------------------------------------------------------------ budget

/// Per-job and per-day ceilings in micro-USD; the day is the UTC day of `now`.
#[derive(Clone, Debug, PartialEq)]
pub struct Budget {
    pub job_cap: u64,
    pub day_cap: u64,
    pub day: u64,
    pub spent_today: u64,
    pub reserved: u64,
}

impl Budget {
    pub fn new(job_cap: u64, day_cap: u64) -> Self {
        Budget { job_cap, day_cap, day: 0, spent_today: 0, reserved: 0 }
    }

    fn roll(&mut self, now: u64) {
        let d = now / 86_400;
        if d != self.day {
            self.day = d;
            self.spent_today = 0;
        }
    }

    /// Reserves a job's worst case, or refuses.
    pub fn reserve(&mut self, now: u64, worst: u64) -> Result<()> {
        self.roll(now);
        anyhow::ensure!(worst <= self.job_cap, "budget: the job's worst case USD {} is above the per-job cap USD {}", usd(worst), usd(self.job_cap));
        let after = self.spent_today.saturating_add(self.reserved).saturating_add(worst);
        anyhow::ensure!(after <= self.day_cap, "budget: USD {} spent or held today + USD {} would pass the daily cap USD {}", usd(self.spent_today + self.reserved), usd(worst), usd(self.day_cap));
        self.reserved += worst;
        Ok(())
    }

    /// Releases a reservation and books what was actually spent (which may exceed it if a cancel
    /// came late: it is booked anyway).
    pub fn settle(&mut self, now: u64, worst: u64, actual: u64) {
        self.reserved = self.reserved.saturating_sub(worst);
        self.roll(now);
        self.spent_today = self.spent_today.saturating_add(actual);
    }

    pub fn to_json(&self) -> Value {
        json!({ "day": self.day, "spent_today": self.spent_today })
    }

    /// Restores today's spending from a ledger written by [`Budget::to_json`].
    pub fn restore(&mut self, v: &Value, now: u64) {
        self.roll(now);
        if v.get("day").and_then(Value::as_u64) == Some(self.day) {
            self.spent_today = v.get("spent_today").and_then(Value::as_u64).unwrap_or(0);
        }
    }
}

fn usd(micro: u64) -> String {
    format!("{}.{:02}", micro / MICRO, (micro % MICRO) / 10_000)
}

// ------------------------------------------------------------------ the broker

#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    pub gpu: String,
    /// `name@sha256:<64 hex>`.
    pub image: String,
    pub max_micro_usd_per_hr: u64,
    /// Alert when a balance of this currency falls below the amount.
    pub low_balance: Option<(String, f64)>,
}

/// Whether `image` is pinned by digest.
pub fn pinned(image: &str) -> bool {
    match image.rsplit_once("@sha256:") {
        Some((name, hex)) => !name.is_empty() && hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        None => false,
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Alert {
    pub level: &'static str,
    pub text: String,
    pub at: u64,
}

/// What the status endpoint reads, and the switch it flips. Shared with the HTTP thread; the
/// provider (and its key) is not in here.
#[derive(Debug)]
pub struct Shared {
    pub provider: &'static str,
    pub paused: bool,
    pub queue: VecDeque<Job>,
    pub records: Vec<JobRecord>,
    pub alerts: Vec<Alert>,
    pub budget: Budget,
    pub balance: Vec<(String, f64)>,
    next_id: u64,
}

impl Shared {
    fn alert(&mut self, level: &'static str, text: String, at: u64) {
        self.alerts.push(Alert { level, text, at });
        if self.alerts.len() > 50 {
            self.alerts.remove(0);
        }
    }

    fn record(&mut self, r: JobRecord) {
        self.records.retain(|x| x.id != r.id);
        self.records.push(r);
        if self.records.len() > 100 {
            self.records.remove(0);
        }
    }

    pub fn critical_open(&self) -> bool {
        self.alerts.iter().any(|a| a.level == "critical")
    }

    pub fn status(&self) -> Value {
        let jobs: Vec<Value> = self
            .records
            .iter()
            .rev()
            .take(20)
            .map(|r| {
                let (state, why) = match &r.state {
                    JobState::Queued => ("queued", None),
                    JobState::Running => ("running", None),
                    JobState::Done => ("done", None),
                    JobState::Failed(w) => ("failed", Some(w.clone())),
                    JobState::Refused(w) => ("refused", Some(w.clone())),
                };
                json!({ "id": r.id, "kind": r.kind, "state": state, "why": why, "cost_usd": usd(r.cost_micro_usd), "seconds": r.seconds })
            })
            .collect();
        json!({
            "role": "gpu-broker",
            "provider": self.provider,
            "paused": self.paused,
            "balance": self.balance.iter().map(|(c, a)| json!({ "currency": c, "amount": a })).collect::<Vec<_>>(),
            "budget": {
                "job_cap_usd": usd(self.budget.job_cap),
                "day_cap_usd": usd(self.budget.day_cap),
                "spent_today_usd": usd(self.budget.spent_today),
                "held_usd": usd(self.budget.reserved),
            },
            "queued": self.queue.len(),
            "jobs": jobs,
            "alerts": self.alerts.iter().map(|a| json!({ "level": a.level, "text": a.text, "at": a.at })).collect::<Vec<_>>(),
        })
    }
}

pub struct Broker {
    pub cfg: Config,
    provider: Box<dyn Provider>,
    verifier: Box<dyn ProofVerifier>,
    pub shared: Arc<Mutex<Shared>>,
    clock: Box<dyn Fn() -> u64 + Send>,
    ledger: Option<std::path::PathBuf>,
}

impl Broker {
    pub fn new(cfg: Config, provider: Box<dyn Provider>, verifier: Box<dyn ProofVerifier>, budget: Budget, clock: Box<dyn Fn() -> u64 + Send>) -> Result<Self> {
        anyhow::ensure!(pinned(&cfg.image), "the image must be pinned by digest (name@sha256:<64 hex>)");
        let shared = Shared { provider: provider.name(), paused: false, queue: VecDeque::new(), records: vec![], alerts: vec![], budget, balance: vec![], next_id: 1 };
        Ok(Broker { cfg, provider, verifier, shared: Arc::new(Mutex::new(shared)), clock, ledger: None })
    }

    pub fn with_ledger(mut self, path: std::path::PathBuf) -> Self {
        if let Ok(s) = std::fs::read_to_string(&path)
            && let Ok(v) = serde_json::from_str::<Value>(&s)
        {
            let now = (self.clock)();
            self.lock().budget.restore(&v, now);
        }
        self.ledger = Some(path);
        self
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Shared> {
        self.shared.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Queues a job, or refuses it (a payment dispute, an unknown kind). A refusal is recorded so
    /// the paired devices see it.
    pub fn enqueue(&self, v: &Value) -> Result<u64> {
        let mut s = self.lock();
        let id = s.next_id;
        s.next_id += 1;
        match JobKind::parse(v) {
            Ok(kind) => {
                s.record(JobRecord { id, kind: kind.name(), state: JobState::Queued, cost_micro_usd: 0, seconds: None });
                s.queue.push_back(Job { id, kind });
                Ok(id)
            }
            Err(e) => {
                s.record(JobRecord { id, kind: "refused", state: JobState::Refused(e.to_string()), cost_micro_usd: 0, seconds: None });
                Err(e)
            }
        }
    }

    pub fn refresh_balance(&mut self) {
        let now = (self.clock)();
        match self.provider.balance() {
            Ok(b) => {
                let mut s = self.lock();
                if let Some((cur, min)) = &self.cfg.low_balance
                    && let Some((_, amt)) = b.iter().find(|(c, _)| c == cur)
                    && amt < min
                {
                    s.alert("warning", format!("{cur} balance {amt} is below {min}: top up only if jobs are planned"), now);
                }
                s.balance = b;
            }
            Err(e) => self.lock().alert("warning", format!("balance unreadable: {e}"), now),
        }
    }

    /// Runs the next queued job, if any and not paused. Returns its final record.
    pub fn step(&mut self) -> Option<JobRecord> {
        let job = {
            let mut s = self.lock();
            if s.paused {
                return None;
            }
            s.queue.pop_front()?
        };
        let rec = self.run_job(&job);
        let mut s = self.lock();
        s.record(rec.clone());
        drop(s);
        self.save_ledger();
        Some(rec)
    }

    fn run_job(&mut self, job: &Job) -> JobRecord {
        let now = (self.clock)();
        let fail = |state: JobState, cost: u64, seconds: Option<f64>| JobRecord { id: job.id, kind: job.kind.name(), state, cost_micro_usd: cost, seconds };
        let hours = job.kind.max_hours();
        let offers = match self.provider.offers(&self.cfg.gpu) {
            Ok(o) => o,
            Err(e) => return fail(JobState::Failed(format!("offers: {e}")), 0, None),
        };
        let pick = offers
            .into_iter()
            .filter(|o| o.on_demand && o.micro_usd_per_hr > 0 && o.micro_usd_per_hr <= self.cfg.max_micro_usd_per_hr && o.max_hours.is_none_or(|m| m >= hours))
            .min_by_key(|o| o.micro_usd_per_hr);
        let Some(offer) = pick else {
            return fail(JobState::Failed(format!("no on-demand {} at or under USD {}/h", self.cfg.gpu, usd(self.cfg.max_micro_usd_per_hr))), 0, None);
        };
        let worst = offer.micro_usd_per_hr.saturating_mul(hours);
        let reserved = self.lock().budget.reserve(now, worst);
        if let Err(e) = reserved {
            let mut s = self.lock();
            s.alert("warning", format!("job {} refused: {e}", job.id), now);
            return fail(JobState::Refused(e.to_string()), 0, None);
        }
        {
            let mut s = self.lock();
            s.record(JobRecord { id: job.id, kind: job.kind.name(), state: JobState::Running, cost_micro_usd: 0, seconds: None });
        }
        let rental = match self.provider.rent(&offer, &self.cfg.image) {
            Ok(r) => r,
            Err(e) => {
                let mut s = self.lock();
                s.budget.settle(now, worst, 0);
                s.alert("warning", format!("job {}: the rental failed ({e}); check the provider's order list", job.id), now);
                return fail(JobState::Failed(format!("rent: {e}")), 0, None);
            }
        };
        let started = (self.clock)();
        let out = self.provider.run(&rental, job);
        // Always cancel, whatever the run did.
        let mut cancelled = self.provider.cancel(&rental);
        if cancelled.is_err() {
            cancelled = self.provider.cancel(&rental);
        }
        let ended = (self.clock)();
        let secs = ended.saturating_sub(started);
        let cost = offer.micro_usd_per_hr.saturating_mul(secs.max(60)) / 3600;
        let mut s = self.lock();
        s.budget.settle(ended, worst, cost);
        if let Err(e) = cancelled {
            s.paused = true;
            s.alert("critical", format!("rental {} NOT cancelled ({e}): it may still be billing; cancel it at the provider; the broker is paused", rental.id), ended);
        }
        drop(s);
        match out {
            Err(e) => fail(JobState::Failed(format!("run: {e}")), cost, None),
            Ok(o) if job.kind.has_proof() => match self.verifier.verify(&job.kind, &o) {
                Ok(()) => fail(JobState::Done, cost, Some(o.seconds)),
                Err(e) => {
                    self.lock().alert("warning", format!("job {}: the proof did not verify and was not used: {e}", job.id), ended);
                    fail(JobState::Failed(format!("verify: {e}")), cost, Some(o.seconds))
                }
            },
            Ok(o) => fail(JobState::Done, cost, Some(o.seconds)),
        }
    }

    fn save_ledger(&self) {
        if let Some(p) = &self.ledger {
            let v = self.lock().budget.to_json();
            let tmp = p.with_extension("tmp");
            if std::fs::write(&tmp, v.to_string()).and_then(|_| std::fs::rename(&tmp, p)).is_err() {
                let now = (self.clock)();
                self.lock().alert("warning", "the budget ledger could not be written: daily spending would reset on restart".into(), now);
            }
        }
    }
}

/// The status endpoint's routes: `(HTTP status, JSON body)`. Nothing here can reach a key.
pub fn handle_http(shared: &Mutex<Shared>, method: &str, path: &str) -> (u16, Value) {
    let mut s = shared.lock().unwrap_or_else(|p| p.into_inner());
    match (method, path) {
        ("GET", "/status") => (200, s.status()),
        ("POST", "/pause") => {
            s.paused = true;
            (200, json!({ "paused": true }))
        }
        ("POST", "/resume") if s.critical_open() => (409, json!({ "error": "critical_alert_open", "paused": s.paused })),
        ("POST", "/resume") => {
            s.paused = false;
            (200, json!({ "paused": false }))
        }
        _ => (404, json!({ "error": "not_found" })),
    }
}

/// Serves [`handle_http`] on a loopback address, on its own thread.
pub fn serve(listen: &str, shared: Arc<Mutex<Shared>>) -> Result<()> {
    use std::io::{BufRead, BufReader, Read, Write};
    let addr: std::net::SocketAddr = listen.parse().context("GPU_BROKER_LISTEN: an ip:port")?;
    anyhow::ensure!(addr.ip().is_loopback(), "GPU_BROKER_LISTEN must be a loopback address: the pairing mailbox carries the status off the box");
    let l = std::net::TcpListener::bind(addr).context("gpu-broker: bind")?;
    std::thread::Builder::new().name("gpu-broker-status".into()).spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { continue };
            let _ = c.set_read_timeout(Some(Duration::from_secs(10)));
            let mut line = String::new();
            {
                let mut r = BufReader::new((&c).take(256));
                if r.read_line(&mut line).is_err() {
                    continue;
                }
            }
            let mut parts = line.split_whitespace();
            let (m, p) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
            let (code, body) = handle_http(&shared, m, p);
            let body = body.to_string();
            let reason = match code {
                200 => "OK",
                409 => "Conflict",
                _ => "Not Found",
            };
            let _ = write!(c, "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        }
    })?;
    Ok(())
}

// ------------------------------------------------------------------ Clore.ai

/// A provider API key. Read from one environment variable; `Debug` never shows it.
pub struct ApiKey(String);

impl ApiKey {
    pub fn from_env(var: &str) -> Result<Self> {
        let k = std::env::var(var).map_err(|_| anyhow!("set {var} in the broker's environment (never in a file in the repo)"))?;
        let k = k.trim().to_string();
        anyhow::ensure!(!k.is_empty(), "{var} is empty");
        Ok(ApiKey(k))
    }
    #[cfg(test)]
    pub fn test(k: &str) -> Self {
        ApiKey(k.into())
    }
    fn scrub(&self, s: &str) -> String {
        s.replace(&self.0, "[redacted]")
    }
}

impl std::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ApiKey([redacted])")
    }
}

/// One HTTP exchange: `(status, JSON body or Null)`.
pub trait Http: Send {
    fn call(&mut self, method: &str, url: &str, headers: &[(&str, &str)], body: Option<&Value>) -> Result<(u16, Value)>;
}

/// The worker's own route (src/net.rs: Tor or the operator's proxy when configured).
pub struct NetHttp;

impl Http for NetHttp {
    fn call(&mut self, method: &str, url: &str, headers: &[(&str, &str)], body: Option<&Value>) -> Result<(u16, Value)> {
        anyhow::ensure!(url.starts_with("https://"), "https only");
        let a = crate::net::send_agent_for(url);
        // Transport errors are not shown: they could name the host or carry the URL.
        let mut resp = if method == "GET" {
            let mut req = a.get(url).config().http_status_as_error(false).build();
            for (k, v) in headers {
                req = req.header(*k, *v);
            }
            req.call().map_err(|_| anyhow!("{method}: connection failed"))?
        } else {
            let mut req = a.post(url).config().http_status_as_error(false).build();
            for (k, v) in headers {
                req = req.header(*k, *v);
            }
            req = req.header("Content-Type", "application/json");
            let b = body.map(Value::to_string).unwrap_or_default();
            req.send(b.as_bytes()).map_err(|_| anyhow!("{method}: connection failed"))?
        };
        let st = resp.status().as_u16();
        let text = resp.body_mut().with_config().limit(8 * 1024 * 1024).read_to_string().unwrap_or_default();
        Ok((st, serde_json::from_str(&text).unwrap_or(Value::Null)))
    }
}

/// Clore.ai (https://docs.clore.ai/dev/reference/api-reference.md, read 2026-12-05): base
/// `https://api.clore.ai/v1`, header `auth: <key>` (not Bearer), 1 request a second per key (code 5
/// or HTTP 429 when exceeded). Field names marked TODO-verify are listed in the design doc.
pub struct CloreProvider {
    http: Box<dyn Http>,
    key: ApiKey,
    ssh_pubkey: String,
    last: Option<std::time::Instant>,
    sleep: fn(Duration),
}

pub const CLORE_BASE: &str = "https://api.clore.ai/v1";

impl CloreProvider {
    pub fn new(http: Box<dyn Http>, key: ApiKey, ssh_pubkey: String, sleep: fn(Duration)) -> Result<Self> {
        let k = ssh_pubkey.trim().to_string();
        anyhow::ensure!(!k.contains("PRIVATE KEY") && (k.starts_with("ssh-ed25519 ") || k.starts_with("ssh-rsa ") || k.starts_with("ecdsa-sha2-")), "GPU_BROKER_SSH_PUBKEY_FILE must be an OpenSSH public key");
        Ok(CloreProvider { http, key, ssh_pubkey: k, last: None, sleep })
    }

    fn call(&mut self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        for attempt in 0..5u32 {
            if let Some(t) = self.last {
                let gap = t.elapsed();
                if gap < Duration::from_millis(1050) {
                    (self.sleep)(Duration::from_millis(1050) - gap);
                }
            }
            self.last = Some(std::time::Instant::now());
            let url = format!("{CLORE_BASE}{path}");
            let (st, v) = self.http.call(method, &url, &[("auth", self.key.0.as_str())], body).map_err(|e| anyhow!(self.key.scrub(&e.to_string())))?;
            let code = v.get("code").and_then(Value::as_i64);
            if st == 429 || code == Some(5) {
                (self.sleep)(Duration::from_secs(1 << attempt));
                continue;
            }
            anyhow::ensure!(st < 400, "{method} {path}: HTTP {st}");
            if let Some(c) = code
                && c != 0
            {
                let err = v.get("error").map(Value::to_string).unwrap_or_default();
                bail!("{}", self.key.scrub(&format!("{method} {path}: code {c} {err}")));
            }
            return Ok(v);
        }
        bail!("{method} {path}: rate limited 5 times")
    }
}

impl Provider for CloreProvider {
    fn name(&self) -> &'static str {
        "clore"
    }

    fn balance(&mut self) -> Result<Vec<(String, f64)>> {
        let v = self.call("GET", "/wallets", None)?;
        Ok(v.get("wallets").and_then(Value::as_array).into_iter().flatten().filter_map(|w| Some((w.get("name")?.as_str()?.to_string(), w.get("balance")?.as_f64()?))).collect())
    }

    fn offers(&mut self, gpu: &str) -> Result<Vec<Offer>> {
        let v = self.call("GET", "/marketplace", None)?;
        let g = gpu.to_ascii_lowercase();
        Ok(v.get("servers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|s| !s.get("rented").and_then(Value::as_bool).unwrap_or(true))
            .filter_map(|s| {
                let name = s.pointer("/specs/gpu")?.as_str()?.to_string();
                if !name.to_ascii_lowercase().contains(&g) {
                    return None;
                }
                // "USD per hour" for an on-demand rental paid in CLORE.
                let usd = s.pointer("/price/usd/on_demand_clore")?.as_f64()?;
                if !(usd > 0.0 && usd < 1000.0) {
                    return None;
                }
                Some(Offer { id: s.get("id")?.to_string(), gpu: name, micro_usd_per_hr: (usd * MICRO as f64).round() as u64, on_demand: true, max_hours: s.get("mrl").and_then(Value::as_u64) })
            })
            .collect())
    }

    fn rent(&mut self, offer: &Offer, image: &str) -> Result<Rental> {
        anyhow::ensure!(offer.on_demand, "on-demand only");
        anyhow::ensure!(pinned(image), "the image must be pinned by digest");
        let server: u64 = offer.id.trim_matches('"').parse().context("a Clore server id is a number")?;
        let body = json!({
            "renting_server": server,
            "type": "on-demand",
            "currency": "CLORE-Blockchain",
            "image": image,
            "ports": { "22": "tcp" },
            "env": {},
            "ssh_key": self.ssh_pubkey, // TODO-verify the field name (clore-client.md)
        });
        let v = self.call("POST", "/create_order", Some(&body))?;
        let id = v.get("order_id").or_else(|| v.get("id")).context("create_order: no order id (TODO-verify the field); check my_orders and cancel by hand")?;
        Ok(Rental { id: id.to_string().trim_matches('"').to_string(), offer: offer.clone() })
    }

    fn run(&mut self, _: &Rental, job: &Job) -> Result<JobOutput> {
        bail!("{}: the job runner inside a Clore rental is not built yet (no documented start command; infra/providers/clore.py bench runs the benchmark over SSH by hand)", job.kind.name())
    }

    fn cancel(&mut self, rental: &Rental) -> Result<()> {
        let id: Value = rental.id.parse::<u64>().map(Value::from).unwrap_or_else(|_| Value::from(rental.id.clone()));
        self.call("POST", "/cancel_order", Some(&json!({ "id": id })))?;
        Ok(())
    }
}

// ------------------------------------------------------------------ the role

fn env(k: &str, d: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| d.to_string())
}

fn usd_env(k: &str, d: &str) -> Result<u64> {
    let v: f64 = env(k, d).parse().with_context(|| format!("{k}: a USD amount"))?;
    anyhow::ensure!(v >= 0.0 && v < 1_000_000.0, "{k}: out of range");
    Ok((v * MICRO as f64).round() as u64)
}

/// `p00r-worker gpu-broker`. Config by env:
/// GPU_BROKER_PROVIDER (`clore`), CLORE_API_KEY, GPU_BROKER_SSH_PUBKEY_FILE, GPU_BROKER_IMAGE
/// (pinned by digest), GPU_BROKER_GPU (`RTX 4090`), GPU_BROKER_MAX_USD_HR (0.5),
/// GPU_BROKER_JOB_USD (2), GPU_BROKER_DAY_USD (5), GPU_BROKER_LOW_BALANCE (`CURRENCY:AMOUNT`),
/// GPU_BROKER_LISTEN (127.0.0.1:8790), GPU_BROKER_JOBS (a JSON array file of jobs),
/// GPU_BROKER_LEDGER (the daily-spend file), GPU_BROKER_POLL_SECS (30), GPU_BROKER_PAUSED (1:
/// start paused).
pub fn run() -> Result<()> {
    let provider = env("GPU_BROKER_PROVIDER", "clore");
    anyhow::ensure!(provider == "clore", "GPU_BROKER_PROVIDER: only `clore` is built");
    let pubfile = std::env::var("GPU_BROKER_SSH_PUBKEY_FILE").context("set GPU_BROKER_SSH_PUBKEY_FILE (a .pub file)")?;
    anyhow::ensure!(pubfile.ends_with(".pub"), "GPU_BROKER_SSH_PUBKEY_FILE must be the .pub file");
    let pubkey = std::fs::read_to_string(&pubfile).context("GPU_BROKER_SSH_PUBKEY_FILE")?;
    let p = CloreProvider::new(Box::new(NetHttp), ApiKey::from_env("CLORE_API_KEY")?, pubkey, std::thread::sleep)?;
    let low_balance = match std::env::var("GPU_BROKER_LOW_BALANCE") {
        Ok(s) => {
            let (c, a) = s.rsplit_once(':').context("GPU_BROKER_LOW_BALANCE: CURRENCY:AMOUNT")?;
            Some((c.to_string(), a.parse().context("GPU_BROKER_LOW_BALANCE amount")?))
        }
        Err(_) => None,
    };
    let cfg = Config {
        gpu: env("GPU_BROKER_GPU", "RTX 4090"),
        image: std::env::var("GPU_BROKER_IMAGE").context("set GPU_BROKER_IMAGE (name@sha256:<64 hex>)")?,
        max_micro_usd_per_hr: usd_env("GPU_BROKER_MAX_USD_HR", "0.5")?,
        low_balance,
    };
    let budget = Budget::new(usd_env("GPU_BROKER_JOB_USD", "2")?, usd_env("GPU_BROKER_DAY_USD", "5")?);
    let clock = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let mut b = Broker::new(cfg, Box::new(p), Box::new(NoGuestVerifier), budget, Box::new(clock))?;
    if let Ok(l) = std::env::var("GPU_BROKER_LEDGER") {
        b = b.with_ledger(l.into());
    }
    b.lock().paused = env("GPU_BROKER_PAUSED", "0") == "1";
    if let Ok(f) = std::env::var("GPU_BROKER_JOBS") {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&f).context("GPU_BROKER_JOBS")?).context("GPU_BROKER_JOBS: a JSON array")?;
        for j in v.as_array().context("GPU_BROKER_JOBS: a JSON array")? {
            if let Err(e) = b.enqueue(j) {
                eprintln!("gpu-broker: a job was refused: {e}");
            }
        }
    }
    serve(&env("GPU_BROKER_LISTEN", "127.0.0.1:8790"), b.shared.clone())?;
    let poll: u64 = env("GPU_BROKER_POLL_SECS", "30").parse().context("GPU_BROKER_POLL_SECS")?;
    eprintln!("gpu-broker: provider clore, status on GET /status (loopback), on-demand only");
    let mut last_balance = 0u64;
    loop {
        if crate::stop::requested() {
            return Ok(());
        }
        let now = clock();
        if now.saturating_sub(last_balance) >= 600 {
            b.refresh_balance();
            last_balance = now;
        }
        if let Some(r) = b.step() {
            eprintln!("gpu-broker: job {} {} -> {:?}, USD {}", r.id, r.kind, r.state, usd(r.cost_micro_usd));
        }
        std::thread::sleep(Duration::from_secs(poll.max(1)));
    }
}

#[cfg(test)]
mod tests;
