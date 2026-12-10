use super::*;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

const IMAGE: &str = "ghcr.io/example/sp1-header@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const KEY: &str = "clore-test-key-0123456789abcdef";

#[derive(Default)]
struct Log {
    rented: Vec<String>,
    cancelled: Vec<String>,
}

/// A provider with scripted offers and outcomes; advances the shared clock by `run_secs`.
struct FakeProvider {
    offers: Vec<Offer>,
    run: std::result::Result<JobOutput, String>,
    cancel_fails: bool,
    run_secs: u64,
    clock: Arc<AtomicU64>,
    log: Arc<Mutex<Log>>,
}

impl Provider for FakeProvider {
    fn name(&self) -> &'static str {
        "fake"
    }
    fn balance(&mut self) -> Result<Vec<(String, f64)>> {
        Ok(vec![("CLORE-Blockchain".into(), 40.0)])
    }
    fn offers(&mut self, _: &str) -> Result<Vec<Offer>> {
        Ok(self.offers.clone())
    }
    fn rent(&mut self, offer: &Offer, image: &str) -> Result<Rental> {
        assert!(pinned(image));
        self.log.lock().unwrap().rented.push(offer.id.clone());
        Ok(Rental { id: format!("r-{}", offer.id), offer: offer.clone() })
    }
    fn run(&mut self, _: &Rental, _: &Job) -> Result<JobOutput> {
        self.clock.fetch_add(self.run_secs, SeqCst);
        self.run.clone().map_err(|e| anyhow!(e))
    }
    fn cancel(&mut self, r: &Rental) -> Result<()> {
        self.log.lock().unwrap().cancelled.push(r.id.clone());
        if self.cancel_fails { bail!("cancel refused") } else { Ok(()) }
    }
}

struct OkVerifier;
impl ProofVerifier for OkVerifier {
    fn verify(&self, _: &JobKind, out: &JobOutput) -> Result<()> {
        anyhow::ensure!(out.proof == b"good", "bad proof");
        Ok(())
    }
}

fn offer(id: &str, usd_hr: f64, on_demand: bool) -> Offer {
    Offer { id: id.into(), gpu: "RTX 4090".into(), micro_usd_per_hr: (usd_hr * 1e6) as u64, on_demand, max_hours: Some(96) }
}

struct Rig {
    b: Broker,
    log: Arc<Mutex<Log>>,
    clock: Arc<AtomicU64>,
}

fn rig(offers: Vec<Offer>, run: std::result::Result<JobOutput, String>, cancel_fails: bool, verifier: Box<dyn ProofVerifier>, budget: Budget) -> Rig {
    let clock = Arc::new(AtomicU64::new(86_400 * 20_000 + 3_600));
    let log = Arc::new(Mutex::new(Log::default()));
    let p = FakeProvider { offers, run, cancel_fails, run_secs: 1_800, clock: clock.clone(), log: log.clone() };
    let c = clock.clone();
    let cfg = Config { gpu: "RTX 4090".into(), image: IMAGE.into(), max_micro_usd_per_hr: 500_000, low_balance: Some(("CLORE-Blockchain".into(), 50.0)) };
    let b = Broker::new(cfg, Box::new(p), verifier, budget, Box::new(move || c.load(SeqCst))).unwrap();
    Rig { b, log, clock }
}

fn good() -> std::result::Result<JobOutput, String> {
    Ok(JobOutput { proof: b"good".to_vec(), public_values: vec![], seconds: 1_790.0 })
}

#[test]
fn payment_disputes_are_refused() {
    for kind in ["payment_dispute", "lane_p_dispute", "lane_z_dispute", "Lane_T_Dispute", "dispute", "payment"] {
        let e = JobKind::parse(&json!({ "kind": kind })).unwrap_err();
        assert_eq!(e.to_string(), REFUSED_PAYMENT_DISPUTE, "{kind}");
    }
    // A witness never rides along, whatever the kind says.
    let e = JobKind::parse(&json!({ "kind": "header_range_proof", "from": 1, "to": 2, "witness": "00" })).unwrap_err();
    assert_eq!(e.to_string(), REFUSED_PAYMENT_DISPUTE);
    assert!(JobKind::parse(&json!({ "kind": "mystery" })).unwrap_err().to_string().contains("unknown job kind"));
    let r = rig(vec![offer("1", 0.4, true)], good(), false, Box::new(OkVerifier), Budget::new(2_000_000, 5_000_000));
    assert!(r.b.enqueue(&json!({ "kind": "payment_dispute" })).is_err());
    let st = r.b.shared.lock().unwrap().status();
    assert_eq!(st["jobs"][0]["state"], "refused");
    assert_eq!(st["queued"], 0);
}

#[test]
fn public_job_kinds_parse() {
    assert_eq!(JobKind::parse(&json!({ "kind": "header_range_proof", "from": 10, "to": 20 })).unwrap(), JobKind::HeaderRangeProof { from: 10, to: 20 });
    assert!(JobKind::parse(&json!({ "kind": "header_range_proof", "from": 20, "to": 10 })).is_err());
    assert!(JobKind::parse(&json!({ "kind": "header_range_proof", "from": 0, "to": MAX_HEADERS_PER_JOB })).is_err());
    assert_eq!(JobKind::parse(&json!({ "kind": "benchmark_synthetic", "size": 3 })).unwrap(), JobKind::BenchmarkSynthetic { size: 3 });
}

#[test]
fn a_verified_proof_job_runs_cheapest_on_demand_and_cancels() {
    let mut r = rig(vec![offer("spot", 0.1, false), offer("dear", 0.45, true), offer("cheap", 0.3, true), offer("over", 0.9, true)], good(), false, Box::new(OkVerifier), Budget::new(2_000_000, 5_000_000));
    r.b.enqueue(&json!({ "kind": "header_range_proof", "from": 1, "to": 100 })).unwrap();
    let rec = r.b.step().unwrap();
    assert_eq!(rec.state, JobState::Done);
    assert_eq!(r.log.lock().unwrap().rented, vec!["cheap"]);
    assert_eq!(r.log.lock().unwrap().cancelled, vec!["r-cheap"]);
    assert_eq!(rec.cost_micro_usd, 150_000); // 0.30 USD/h x 30 min
    let s = r.b.shared.lock().unwrap();
    assert_eq!(s.budget.spent_today, 150_000);
    assert_eq!(s.budget.reserved, 0);
}

#[test]
fn a_bad_proof_is_not_used() {
    let bad = Ok(JobOutput { proof: b"forged".to_vec(), public_values: vec![], seconds: 1.0 });
    let mut r = rig(vec![offer("1", 0.4, true)], bad, false, Box::new(OkVerifier), Budget::new(2_000_000, 5_000_000));
    r.b.enqueue(&json!({ "kind": "header_range_proof", "from": 1, "to": 2 })).unwrap();
    let rec = r.b.step().unwrap();
    assert!(matches!(rec.state, JobState::Failed(ref w) if w.starts_with("verify")));
    assert_eq!(r.log.lock().unwrap().cancelled.len(), 1);
    assert!(r.b.shared.lock().unwrap().alerts.iter().any(|a| a.text.contains("did not verify")));
}

#[test]
fn the_default_verifier_fails_closed() {
    let mut r = rig(vec![offer("1", 0.4, true)], good(), false, Box::new(NoGuestVerifier), Budget::new(2_000_000, 5_000_000));
    r.b.enqueue(&json!({ "kind": "header_range_proof", "from": 1, "to": 2 })).unwrap();
    assert!(matches!(r.b.step().unwrap().state, JobState::Failed(ref w) if w.contains("SP1 header guest is not in this build")));
    // A benchmark has no proof: timing only.
    r.b.enqueue(&json!({ "kind": "benchmark_synthetic" })).unwrap();
    assert_eq!(r.b.step().unwrap().state, JobState::Done);
}

#[test]
fn cancel_happens_when_the_run_fails() {
    let mut r = rig(vec![offer("1", 0.4, true)], Err("runner died".into()), false, Box::new(OkVerifier), Budget::new(2_000_000, 5_000_000));
    r.b.enqueue(&json!({ "kind": "benchmark_synthetic" })).unwrap();
    let rec = r.b.step().unwrap();
    assert!(matches!(rec.state, JobState::Failed(ref w) if w.contains("runner died")));
    assert_eq!(r.log.lock().unwrap().cancelled, vec!["r-1"]);
    assert_eq!(rec.cost_micro_usd, 200_000);
}

#[test]
fn a_failed_cancel_pauses_and_alerts() {
    let mut r = rig(vec![offer("1", 0.4, true)], good(), true, Box::new(OkVerifier), Budget::new(2_000_000, 5_000_000));
    r.b.enqueue(&json!({ "kind": "benchmark_synthetic" })).unwrap();
    r.b.enqueue(&json!({ "kind": "benchmark_synthetic" })).unwrap();
    r.b.step().unwrap();
    assert_eq!(r.log.lock().unwrap().cancelled.len(), 2); // retried once
    assert!(r.b.shared.lock().unwrap().paused);
    assert!(r.b.step().is_none(), "paused: the second job waits");
    // A paired device cannot resume over an open critical alert.
    let (code, _) = handle_http(&r.b.shared, "POST", "/resume");
    assert_eq!(code, 409);
}

#[test]
fn budgets_per_job_and_per_day() {
    // Per job: 0.40 USD/h x 2 h = 0.80 > 0.50.
    let mut r = rig(vec![offer("1", 0.4, true)], good(), false, Box::new(OkVerifier), Budget::new(500_000, 5_000_000));
    r.b.enqueue(&json!({ "kind": "header_range_proof", "from": 1, "to": 2 })).unwrap();
    assert!(matches!(r.b.step().unwrap().state, JobState::Refused(ref w) if w.contains("per-job cap")));
    assert!(r.log.lock().unwrap().rented.is_empty());
    // Per day: each benchmark holds 0.40 and spends 0.20; the cap is 1.00.
    let mut r = rig(vec![offer("1", 0.4, true)], good(), false, Box::new(OkVerifier), Budget::new(2_000_000, 1_000_000));
    for _ in 0..5 {
        r.b.enqueue(&json!({ "kind": "benchmark_synthetic" })).unwrap();
    }
    let states: Vec<_> = (0..5).map(|_| r.b.step().unwrap().state).collect();
    assert_eq!(states.iter().filter(|s| **s == JobState::Done).count(), 4);
    assert!(matches!(states[4], JobState::Refused(ref w) if w.contains("daily cap")));
    // The next UTC day starts afresh.
    r.clock.fetch_add(86_400, SeqCst);
    r.b.enqueue(&json!({ "kind": "benchmark_synthetic" })).unwrap();
    assert_eq!(r.b.step().unwrap().state, JobState::Done);
}

#[test]
fn the_ledger_survives_a_restart() {
    let dir = std::env::temp_dir().join(format!("p00r-gpubroker-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("ledger.json");
    let _ = std::fs::remove_file(&path);
    let r = rig(vec![offer("1", 0.4, true)], good(), false, Box::new(OkVerifier), Budget::new(2_000_000, 5_000_000));
    let mut b = r.b.with_ledger(path.clone());
    b.enqueue(&json!({ "kind": "benchmark_synthetic" })).unwrap();
    b.step().unwrap();
    let r2 = rig(vec![], good(), false, Box::new(OkVerifier), Budget::new(2_000_000, 5_000_000));
    let b2 = r2.b.with_ledger(path.clone());
    assert_eq!(b2.shared.lock().unwrap().budget.spent_today, 200_000);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn status_pause_resume_and_no_key() {
    let mut r = rig(vec![offer("1", 0.4, true)], good(), false, Box::new(OkVerifier), Budget::new(2_000_000, 5_000_000));
    r.b.refresh_balance();
    let (code, st) = handle_http(&r.b.shared, "GET", "/status");
    assert_eq!(code, 200);
    assert_eq!(st["role"], "gpu-broker");
    assert_eq!(st["balance"][0]["amount"], 40.0);
    assert_eq!(st["budget"]["day_cap_usd"], "5.00");
    assert!(st["alerts"][0]["text"].as_str().unwrap().contains("below 50")); // low balance
    assert_eq!(handle_http(&r.b.shared, "POST", "/pause").0, 200);
    r.b.enqueue(&json!({ "kind": "benchmark_synthetic" })).unwrap();
    assert!(r.b.step().is_none());
    assert_eq!(handle_http(&r.b.shared, "POST", "/resume").0, 200);
    assert!(r.b.step().is_some());
    assert_eq!(handle_http(&r.b.shared, "POST", "/keys").0, 404);
    assert_eq!(handle_http(&r.b.shared, "GET", "/config").0, 404);
}

/// A fake HTTP for the Clore provider: scripted replies, every request recorded.
struct FakeHttp {
    replies: Arc<Mutex<VecDeque<(u16, Value)>>>,
    seen: Arc<Mutex<Vec<(String, String, Vec<(String, String)>, Option<Value>)>>>,
}

impl Http for FakeHttp {
    fn call(&mut self, method: &str, url: &str, headers: &[(&str, &str)], body: Option<&Value>) -> Result<(u16, Value)> {
        self.seen.lock().unwrap().push((method.into(), url.into(), headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(), body.cloned()));
        match self.replies.lock().unwrap().pop_front() {
            Some(r) => Ok(r),
            None => bail!("transport down while sending auth {KEY}"),
        }
    }
}

static SLEPT_MS: AtomicU64 = AtomicU64::new(0);
fn fake_sleep(d: Duration) {
    SLEPT_MS.fetch_add(d.as_millis() as u64, SeqCst);
}

type Seen = Arc<Mutex<Vec<(String, String, Vec<(String, String)>, Option<Value>)>>>;

fn clore(replies: Vec<(u16, Value)>) -> (CloreProvider, Seen) {
    let seen = Arc::new(Mutex::new(vec![]));
    let http = FakeHttp { replies: Arc::new(Mutex::new(replies.into())), seen: seen.clone() };
    (CloreProvider::new(Box::new(http), ApiKey::test(KEY), "ssh-ed25519 AAAAC3Nza broker".into(), fake_sleep).unwrap(), seen)
}

#[test]
fn clore_request_shapes() {
    let market = json!({ "code": 0, "servers": [
        { "id": 11, "rented": false, "mrl": 48, "specs": { "gpu": "1x NVIDIA GeForce RTX 4090" }, "price": { "usd": { "on_demand_clore": 0.35 } } },
        { "id": 12, "rented": true, "specs": { "gpu": "1x NVIDIA GeForce RTX 4090" }, "price": { "usd": { "on_demand_clore": 0.1 } } },
        { "id": 13, "rented": false, "specs": { "gpu": "RTX 3090" }, "price": { "usd": { "on_demand_clore": 0.1 } } },
    ]});
    let (mut p, seen) = clore(vec![(200, market), (200, json!({ "code": 0, "order_id": 99 })), (200, json!({ "code": 0 }))]);
    let offers = p.offers("RTX 4090").unwrap();
    assert_eq!(offers, vec![Offer { id: "11".into(), gpu: "1x NVIDIA GeForce RTX 4090".into(), micro_usd_per_hr: 350_000, on_demand: true, max_hours: Some(48) }]);
    let rental = p.rent(&offers[0], IMAGE).unwrap();
    assert_eq!(rental.id, "99");
    p.cancel(&rental).unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].1, "https://api.clore.ai/v1/marketplace");
    assert_eq!(seen[0].2, vec![("auth".to_string(), KEY.to_string())]);
    let body = seen[1].3.clone().unwrap();
    assert_eq!(body["renting_server"], 11);
    assert_eq!(body["type"], "on-demand");
    assert_eq!(body["image"], IMAGE);
    assert_eq!(body["ssh_key"], "ssh-ed25519 AAAAC3Nza broker");
    assert!(body.get("ssh_password").is_none() && body.get("spotprice").is_none());
    assert_eq!(seen[2].1, "https://api.clore.ai/v1/cancel_order");
    assert_eq!(seen[2].3.clone().unwrap(), json!({ "id": 99 }));
}

#[test]
fn clore_backs_off_and_keeps_the_key_out() {
    let before = SLEPT_MS.load(SeqCst);
    let (mut p, seen) = clore(vec![(429, Value::Null), (200, json!({ "code": 5 })), (200, json!({ "code": 0, "wallets": [{ "name": "CLORE-Blockchain", "balance": 3.5, "address": "x" }] }))]);
    assert_eq!(p.balance().unwrap(), vec![("CLORE-Blockchain".to_string(), 3.5)]);
    assert_eq!(seen.lock().unwrap().len(), 3);
    assert!(SLEPT_MS.load(SeqCst) - before >= 3_000, "1 s + 2 s backoff");
    // Errors and Debug never carry the key.
    let (mut p, _) = clore(vec![(200, json!({ "code": 3, "error": format!("bad key {KEY}") }))]);
    let e = p.balance().unwrap_err().to_string();
    assert!(!e.contains(KEY) && e.contains("[redacted]"), "{e}");
    let (mut p, _) = clore(vec![]);
    let e = p.balance().unwrap_err().to_string();
    assert!(!e.contains(KEY), "{e}");
    assert!(!format!("{:?}", ApiKey::test(KEY)).contains(KEY));
    assert!(p.rent(&Offer { on_demand: false, ..offer("1", 0.1, false) }, IMAGE).is_err());
    assert!(p.rent(&offer("1", 0.1, true), "ghcr.io/example/x:latest").is_err());
}

#[test]
fn the_status_never_holds_the_key() {
    // The Clore provider (with its key) behind the broker; the status and Debug of the shared
    // state never show it.
    let (p, _) = clore(vec![]);
    let cfg = Config { gpu: "RTX 4090".into(), image: IMAGE.into(), max_micro_usd_per_hr: 500_000, low_balance: None };
    let mut b = Broker::new(cfg, Box::new(p), Box::new(NoGuestVerifier), Budget::new(1, 1), Box::new(|| 0)).unwrap();
    b.refresh_balance(); // fails: the transport error names the key; the alert must not
    b.enqueue(&json!({ "kind": "benchmark_synthetic" })).unwrap();
    let _ = b.step();
    let s = b.shared.lock().unwrap();
    let text = format!("{} {:?}", s.status(), *s);
    assert!(!text.contains(KEY), "{text}");
}

#[test]
fn images_must_be_pinned() {
    assert!(pinned(IMAGE));
    for bad in ["ghcr.io/x:latest", "x@sha256:abc", "@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "x@sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"] {
        assert!(!pinned(bad), "{bad}");
    }
    let cfg = Config { gpu: "x".into(), image: "x:latest".into(), max_micro_usd_per_hr: 1, low_balance: None };
    let (p, _) = clore(vec![]);
    assert!(Broker::new(cfg, Box::new(p), Box::new(NoGuestVerifier), Budget::new(1, 1), Box::new(|| 0)).is_err());
}
