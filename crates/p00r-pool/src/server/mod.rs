//! The pool service (feature `server`).
//!
//! Threads: HTTP request threads (`limits.http_threads`; a long poll holds one), the template
//! poller, and the payout loop (wallet scan, payouts, state file every 10 s).
//!
//! Privacy rules, as in the faucet: no IP is ever read; URLs with a query string are refused;
//! log lines carry heights, counts and 8-hex key-tag prefixes, never a key, an address or a txid
//! in full. The state file stores key tags, not keys; it does store each key's latest payout
//! UA, which it needs until the epoch is paid.
//!
//! State directory (mode 0700):
//!
//! | File | What |
//! |---|---|
//! | `pepper` | 32 random bytes: HMAC key for key tags and NONCE_1 (and the invite tags, unless the faucet's store is used) |
//! | `pool.mnemonic` | the pool wallet's BIP39 phrase (0600; `p00r-pool init` prints only the UA) |
//! | `invites.json` | invite store (the faucet's format and code), unless `invites.file` points at the faucet's |
//! | `state.json` | epochs, shares per key tag, found blocks, payouts, wallet notes (no plaintexts), counters |
//! | `pause.mining`, `pause.payouts` | present = paused (`p00r-pool admin pause …`) |
//! | `forfeits.json` | admin forfeits per epoch (`p00r-pool admin forfeit …`) |

pub mod accounting;
pub mod config;
pub mod core;
pub mod jobs;
pub mod payouts;
pub mod wallet;

use crate::proto;
use anyhow::{Context, Result};
use p00r_faucet::server::state::StateDir;
use serde_json::{Value, json};
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// The only log sink. Lines must never contain keys, addresses, IPs or full txids; URLs and
/// IP-like tokens are redacted as a last line of defence (the faucet's [`p00r_faucet::server::line`]).
pub fn log(msg: &str) {
    eprintln!("{}", p00r_faucet::server::line("p00r-pool", msg));
}

pub struct Paths {
    pub state: PathBuf,
    pub mnemonic: PathBuf,
    pub pause_mining: PathBuf,
    pub pause_payouts: PathBuf,
    pub forfeits: PathBuf,
}

impl Paths {
    pub fn new(st: &StateDir) -> Self {
        Self { state: st.path("state.json"), mnemonic: st.path("pool.mnemonic"), pause_mining: st.path("pause.mining"), pause_payouts: st.path("pause.payouts"), forfeits: st.path("forfeits.json") }
    }
}

/// Reads the invite pepper (the pool's own, created on first use, or the faucet's).
pub fn invite_pepper(cfg: &config::Config, st: &StateDir) -> Result<[u8; 32]> {
    if cfg.invite_pepper == st.path("pepper") {
        st.pepper()
    } else {
        p00r_faucet::sig::read_secret_hex(&cfg.invite_pepper).context("invites.pepper")
    }
}

fn load_state(path: &std::path::Path) -> Result<Value> {
    match std::fs::read_to_string(path) {
        Ok(t) => serde_json::from_str(&t).context("state.json is not JSON"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Value::Null),
        Err(e) => Err(e).context("read state.json"),
    }
}

/// Atomic write (tmp + rename), mode 0600.
pub fn write_private(path: &std::path::Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn save(core: &core::Core, w: Option<&wallet::Wallet>, paths: &Paths) -> Result<()> {
    let ledger = core.ledger.lock().unwrap().to_json();
    let miners: serde_json::Map<String, Value> = core.miners.lock().unwrap().iter().map(|(t, m)| (crate::hex(t), json!(m.d))).collect();
    let (height, jobs) = {
        let b = core.shared.board.lock().unwrap();
        (b.current().map(|j| j.height), b.jobs.len())
    };
    let v = json!({
        "v": 1, "pool_id": core.cfg.pool_id, "saved_at": proto::now_unix(), "ledger": ledger,
        "wallet": w.map(|w| w.to_json()),
        "live": {"vardiff_d": miners, "job_height": height, "jobs": jobs,
                 "paused_mining": core.paused_mining.load(Ordering::SeqCst), "paused_payouts": core.paused_payouts.load(Ordering::SeqCst)},
    });
    write_private(&paths.state, serde_json::to_string_pretty(&v)?.as_bytes())
}

/// Opens the state dir, keys, invite store and zebrad; restores the state file.
pub fn build(cfg: config::Config) -> Result<(Arc<core::Core>, wallet::Wallet, Paths)> {
    let st = StateDir::open(&cfg.state_dir)?;
    let pepper = st.pepper()?;
    let paths = Paths::new(&st);
    let inv_pepper = invite_pepper(&cfg, &st)?;
    let invites = p00r_faucet::server::invite::Store::open(cfg.invites.clone())?;
    log(&format!("invite store: {} keys", invites.data().keys.len()));
    let rpc = p00r_faucet::server::payout::Rpc::new(&cfg.zebra_rpc);
    let info = rpc.call("getblockchaininfo", json!([])).map_err(|e| anyhow::anyhow!("zebrad: {e}"))?;
    let chain = info["chain"].as_str().context("getblockchaininfo.chain")?;
    anyhow::ensure!(chain != "main", "zebrad serves mainnet; refusing");
    anyhow::ensure!(chain == cfg.expect_chain, "zebrad serves chain {chain:?}, not {:?}", cfg.expect_chain);
    let net = wallet::network_type(&cfg.network);
    let params = wallet::params(&cfg.heights);
    let keys = wallet::Keys::from_file(&paths.mnemonic, net, &params).context("pool key (run `p00r-pool init`)")?;
    let state = load_state(&paths.state)?;
    let ledger = if state["ledger"].is_null() { accounting::Ledger::default() } else { accounting::Ledger::parse(&state["ledger"])? };
    let mut w = wallet::Wallet::new(keys, p00r_faucet::server::payout::Rpc::new(&cfg.zebra_rpc), params, net, cfg.payouts.birthday);
    w.coinbase_maturity = cfg.payouts.coinbase_maturity;
    w.restore(&state["wallet"])?;
    let check = p00r_faucet::server::payout::zec::ua_check(net);
    let core = Arc::new(core::Core::new(cfg, pepper, inv_pepper, invites, Some(rpc), ledger, check));
    Ok((core, w, paths))
}

/// The template poller: a clean job on a new tip; a refresh every `refresh_secs`, or within 5 s
/// when the template's transaction set changes (so a mempool payment is mined even when tips
/// come faster than `refresh_secs`: zebrad answers a new tip before its mempool re-verifies).
pub fn poller(core: Arc<core::Core>, paths: &Paths) {
    let rpc = core.rpc.as_ref().expect("poller needs zebrad");
    let nu5 = loop {
        match rpc.call("getblockchaininfo", json!([])) {
            Ok(i) => break i["upgrades"]["c2d6d0b4"]["activationheight"].as_u64().unwrap_or(0) as u32,
            Err(e) => {
                log(&format!("waiting for zebrad: {e}"));
                std::thread::sleep(Duration::from_secs(4));
            }
        }
    };
    let (mut last_prev, mut last_job) = (String::new(), Instant::now());
    let mut last_txs: Vec<String> = vec![];
    let mut last_err = String::new();
    let mut failing_since: Option<Instant> = None;
    loop {
        core.paused_mining.store(paths.pause_mining.exists(), Ordering::SeqCst);
        core.paused_payouts.store(paths.pause_payouts.exists(), Ordering::SeqCst);
        let forced = core.refresh.swap(false, Ordering::SeqCst);
        let t0 = Instant::now();
        match rpc.call("getblocktemplate", json!([])) {
            Ok(t) => {
                last_err.clear();
                failing_since = None;
                let prev = t["previousblockhash"].as_str().unwrap_or_default().to_string();
                let new_tip = prev != last_prev;
                let txs: Vec<String> = t["transactions"].as_array().map(|a| a.iter().filter_map(|x| x["hash"].as_str().map(str::to_string)).collect()).unwrap_or_default();
                let mempool = txs != last_txs && last_job.elapsed() >= Duration::from_secs(5);
                if new_tip || forced || mempool || last_job.elapsed() >= Duration::from_secs(core.cfg.jobs.refresh_secs) {
                    match jobs::work_from_template(&t, nu5) {
                        Ok(w) => {
                            let h = w.height;
                            let job = core.shared.board.lock().unwrap().push(w, new_tip, core.cfg.jobs.keep);
                            core.shared.changed.notify_all();
                            if new_tip {
                                log(&format!("job {} height {h} (new tip, template in {} ms)", job.id, t0.elapsed().as_millis()));
                            }
                            last_prev = prev;
                            last_txs = txs;
                            last_job = Instant::now();
                        }
                        Err(e) => log(&format!("bad template: {e}")),
                    }
                }
            }
            Err(e) => {
                let m = e.to_string();
                if m != last_err {
                    log(&format!("waiting for a template: {m}"));
                    last_err = m;
                }
                // Keep the last job for a short outage; refuse work after 30 s.
                if failing_since.get_or_insert_with(Instant::now).elapsed() > Duration::from_secs(30) {
                    core.shared.board.lock().unwrap().ready = false;
                }
            }
        }
        let step = Duration::from_millis(core.cfg.jobs.poll_ms);
        let until = Instant::now() + step;
        while Instant::now() < until && !core.refresh.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// The payout loop; also writes the state file.
pub fn payout_loop(core: Arc<core::Core>, mut w: wallet::Wallet, paths: Paths) {
    let mut last_err = String::new();
    loop {
        if let Err(e) = payouts::tick(&core, &mut w, &paths.forfeits) {
            let m = format!("{e:#}");
            if m != last_err {
                log(&format!("payouts: {m}"));
                last_err = m;
            }
        } else {
            last_err.clear();
        }
        if let Err(e) = save(&core, Some(&w), &paths) {
            log(&format!("state not saved: {e}"));
        }
        std::thread::sleep(Duration::from_secs(10));
    }
}

/// Serves the API on `server` with `threads` request threads. Blocks.
pub fn serve(core: Arc<core::Core>, server: tiny_http::Server, threads: usize) {
    let server = Arc::new(server);
    log(&format!("listening ({threads} request threads)"));
    let hs: Vec<_> = (0..threads)
        .map(|_| {
            let (server, core) = (server.clone(), core.clone());
            std::thread::spawn(move || {
                loop {
                    let Ok(mut req) = server.recv() else { return };
                    let (status, body) = respond(&core, &mut req);
                    let resp = tiny_http::Response::from_string(body.to_string())
                        .with_status_code(status)
                        .with_header(tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap())
                        .with_header(tiny_http::Header::from_bytes(&b"Cache-Control"[..], &b"no-store"[..]).unwrap());
                    let _ = req.respond(resp);
                }
            })
        })
        .collect();
    for h in hs {
        let _ = h.join();
    }
}

fn respond(core: &core::Core, req: &mut tiny_http::Request) -> (u16, Value) {
    let url = req.url().to_string();
    if url.contains('?') {
        return (400, json!({"error": "query_string_refused"}));
    }
    if req.body_length().is_some_and(|n| n > proto::MAX_BODY) {
        return (413, json!({"error": "body_too_large"}));
    }
    let mut body = Vec::new();
    if req.as_reader().take(proto::MAX_BODY as u64 + 1).read_to_end(&mut body).is_err() || body.len() > proto::MAX_BODY {
        return (413, json!({"error": "body_too_large"}));
    }
    let method = req.method().as_str().to_string();
    handle(core, &method, &url, &body)
}

fn bad(code: &str) -> (u16, Value) {
    (400, json!({"error": code}))
}

/// Parses `key` and checks `sig` (EIP-191 over `msg`) recovers it. Returns the key and the
/// signature's hash (for the replay cache).
fn signed(v: &Value, msg: &str) -> Result<(p00r_faucet::sig::Address, [u8; 32]), (u16, Value)> {
    let key = v["key"].as_str().ok_or_else(|| bad("bad_key"))?;
    let key_b = p00r_faucet::sig::parse_address(key).map_err(|_| bad("bad_key"))?;
    if key != p00r_faucet::sig::fmt_address(&key_b) {
        return Err(bad("key_not_lowercase"));
    }
    let sig = v["sig"].as_str().and_then(p00r_faucet::hex::decode).ok_or_else(|| bad("bad_signature"))?;
    match p00r_faucet::sig::recover(&p00r_faucet::sig::eip191_hash(msg.as_bytes()), &sig) {
        Some(a) if a == key_b => Ok((key_b, proto::sha256d(&sig))),
        _ => Err((401, json!({"error": "bad_signature"}))),
    }
}

pub fn handle(core: &core::Core, method: &str, path: &str, body: &[u8]) -> (u16, Value) {
    let pool = &core.cfg.pool_id;
    match (method, path) {
        ("GET", "/v1/info") => (200, core.info()),
        ("POST", "/v1/job") => {
            let Ok(v) = serde_json::from_slice::<Value>(body) else { return bad("bad_json") };
            // PQ-G14a (W10): the payout address arrives only sealed to `seal_pub`.
            if v.get("payout").is_some() {
                return bad("unsealed");
            }
            let (Some(ts), Some(rid), Some(have), Some(sealed), Some(key)) = (v["ts"].as_u64(), v["rid"].as_str(), v["have"].as_str(), v["payout_sealed"].as_str(), v["key"].as_str()) else { return bad("bad_request") };
            let payout = if sealed.is_empty() {
                String::new()
            } else {
                match p00r_faucet::seal::open_hex(&core.seal, &p00r_faucet::seal::context("pool", pool, "payout"), sealed) {
                    Ok(p) => p,
                    Err(_) => return bad("bad_seal"),
                }
            };
            let payout = payout.as_str();
            if rid.len() != 32 || p00r_faucet::hex::decode(rid).is_none() || have.len() > 32 || payout.len() > 1024 {
                return bad("bad_request");
            }
            let (k, sh) = match signed(&v, &proto::job_message(pool, key, ts, rid, have, payout)) {
                Ok(x) => x,
                Err(e) => return e,
            };
            match core.job(&k, sh, ts, have, payout) {
                Ok(j) => (200, j),
                Err(r) => (r.status, r.to_json()),
            }
        }
        ("POST", "/v1/share") => {
            let Ok(v) = serde_json::from_slice::<Value>(body) else { return bad("bad_json") };
            let (Some(job), Some(nonce), Some(sol), Some(d), Some(key)) = (v["job"].as_str(), v["nonce"].as_str().and_then(p00r_faucet::hex::decode_fixed::<32>), v["sol"].as_str().and_then(p00r_faucet::hex::decode), v["d"].as_u64(), v["key"].as_str()) else { return bad("bad_request") };
            if job.len() > 32 {
                return bad("bad_request");
            }
            let (k, _) = match signed(&v, &proto::share_message(pool, job, key, &nonce, &sol, d)) {
                Ok(x) => x,
                Err(e) => return e,
            };
            match core.share(&k, job, &nonce, &sol, d) {
                Ok(ok) => (200, json!({"ok": true, "block": ok.block, "d": ok.d})),
                Err(r) => (r.status, r.to_json()),
            }
        }
        (_, "/v1/info" | "/v1/job" | "/v1/share") => (405, json!({"error": "method_not_allowed"})),
        _ => (404, json!({"error": "not_found"})),
    }
}
