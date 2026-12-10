//! The pool's HTTP flow with real Equihash solutions and no zebrad: invited key → long-poll job
//! → solve with the tromp solver → signed share → accepted; then every rejection path a miner
//! (or someone stealing shares) can hit.

use p00r_faucet::server::invite::{Data, Store, invite_tag};
use p00r_faucet::sig::LocalKey;
use p00r_pool::client::{self, Error};
use p00r_pool::proto::{self, NONCE_LEN};
use p00r_pool::server::{self, accounting::Ledger, config::Config, core::Core, jobs::Work};
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, Instant};

const PEPPER: [u8; 32] = [7; 32];

fn config() -> Config {
    Config::parse(&json!({
        "pool_id": "test-pool", "state_dir": "/nonexistent", "zebra_rpc": "http://127.0.0.1:1",
        "jobs": {"longpoll_secs": 2, "grace_ms": 400, "refresh_secs": 5},
        // d = 1 milli-unit: every solution is a share, so the tests are deterministic.
        "vardiff": {"start": 1, "min": 1, "max": 1000000, "target_secs": 45, "retarget_shares": 1000},
        "limits": {"http_threads": 4, "share_burst": 1000, "shares_per_hour": 360000},
    }))
    .unwrap()
}

struct Pool {
    core: Arc<Core>,
    url: String,
}

fn start(invited: &[&LocalKey]) -> Pool {
    let mut d = Data::default();
    for k in invited {
        d.approve(invite_tag(&PEPPER, &k.address), "light", None, 100).unwrap();
    }
    let core = Arc::new(Core::new(config(), [9; 32], PEPPER, Store::memory(d), None, Ledger::default(), Arc::new(|s: &str| s.starts_with("utest1"))));
    let http = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let url = format!("http://{}", http.server_addr().to_ip().unwrap());
    let c = core.clone();
    std::thread::spawn(move || server::serve(c, http, 4));
    Pool { core, url }
}

/// A job whose block target is easy (`block`) or impossible.
fn push(p: &Pool, new_tip: bool, block: bool) -> String {
    let mut prefix = [0u8; proto::PREFIX_LEN];
    getrandom::getrandom(&mut prefix).unwrap();
    let w = Work { height: 7, prev: "ab".repeat(32), prefix, target: if block { [0xff; 32] } else { [0; 32] }, txs: vec![1, 0] };
    let id = p.core.shared.board.lock().unwrap().push(w, new_tip, 8).id.clone();
    p.core.shared.changed.notify_all();
    id
}

fn signer(k: &LocalKey) -> impl Fn(&[u8; 32]) -> Result<[u8; 65], String> + '_ {
    |h: &[u8; 32]| Ok(k.sign_prehash(h))
}

/// Mines one run on `job` with nonce1 ‖ random: returns (nonce, solutions).
fn solve(job: &client::Job) -> ([u8; NONCE_LEN], Vec<Vec<u8>>) {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[..8].copy_from_slice(&job.nonce1);
    loop {
        getrandom::getrandom(&mut nonce[8..]).unwrap();
        let mut n = Some(nonce);
        let sols = equihash::tromp::solve_200_9(&job.prefix, || n.take());
        if !sols.is_empty() {
            return (nonce, sols);
        }
    }
}

fn refused(e: Result<client::Accepted, Error>) -> String {
    match e {
        Err(Error::Refused { code, .. }) => code,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn shares_flow_and_rejections() {
    let (alice, bob, eve) = (LocalKey::generate(), LocalKey::generate(), LocalKey::generate());
    let p = start(&[&alice, &bob]);
    let agent: ureq::Agent = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(30))).build().into();
    let info = client::info(&agent, &p.url).unwrap();
    assert_eq!(info.pool_id, "test-pool");
    let sa = signer(&alice);

    // No template yet.
    match client::job(&agent, &p.url, &info.pool_id, info.seal_pub.as_ref(), alice.address, "", "", &sa) {
        Err(Error::Refused { code, .. }) => assert_eq!(code, "not_ready"),
        other => panic!("{other:?}"),
    }
    let j1 = push(&p, true, true);
    let job = client::job(&agent, &p.url, &info.pool_id, info.seal_pub.as_ref(), alice.address, "", "utest1alice", &sa).unwrap();
    assert_eq!(job.id, j1);
    assert!(job.clean);
    assert_eq!(job.d, 1);
    // Long poll: same job -> waits, then a new job wakes it.
    let t = Instant::now();
    let same = client::job(&agent, &p.url, &info.pool_id, info.seal_pub.as_ref(), alice.address, &job.id, "", &sa).unwrap();
    assert_eq!(same.id, job.id);
    assert!(t.elapsed() >= Duration::from_millis(1900), "waited for the long-poll timeout");
    assert!(!same.clean, "same tip");
    // Uninvited key.
    match client::job(&agent, &p.url, &info.pool_id, info.seal_pub.as_ref(), eve.address, "", "", &signer(&eve)) {
        Err(Error::Refused { code, .. }) => assert_eq!(code, "not_invited"),
        other => panic!("{other:?}"),
    }
    // Bob has another NONCE_1.
    let bjob = client::job(&agent, &p.url, &info.pool_id, info.seal_pub.as_ref(), bob.address, "", "utest1bob", &signer(&bob)).unwrap();
    assert_ne!(bjob.nonce1, job.nonce1);

    let (nonce, sols) = solve(&job);
    let sol = &sols[0];
    // Accepted; the target is easy, so it is also a block (recorded: no zebrad in this test).
    let ok = client::share(&agent, &p.url, &info.pool_id, alice.address, &job.id, &nonce, sol, job.d, &sa).unwrap();
    assert!(ok.block);
    // Duplicate.
    assert_eq!(refused(client::share(&agent, &p.url, &info.pool_id, alice.address, &job.id, &nonce, sol, job.d, &sa)), "duplicate");
    // Share stealing: Bob re-signs Alice's share as his own -> her NONCE_1 is not his.
    let stolen = sols.get(1).unwrap_or(sol);
    assert_eq!(refused(client::share(&agent, &p.url, &info.pool_id, bob.address, &job.id, &nonce, stolen, job.d, &signer(&bob))), "wrong_nonce_prefix");
    // Eve signs a share claiming to be Alice: the signature does not recover Alice.
    let forged = client::share(&agent, &p.url, &info.pool_id, alice.address, &job.id, &nonce, stolen, job.d, &signer(&eve));
    assert_eq!(refused(forged), "bad_signature");
    // A tampered solution.
    let mut bad = sols.last().unwrap().clone();
    bad[100] ^= 1;
    let code = refused(client::share(&agent, &p.url, &info.pool_id, alice.address, &job.id, &nonce, &bad, job.d, &sa));
    assert!(code == "bad_solution" || code == "low_difficulty", "{code}");
    // Claimed difficulty the hash does not meet (d far above any real hash at this nonce).
    let code = refused(client::share(&agent, &p.url, &info.pool_id, alice.address, &job.id, &nonce, stolen, 1_000_000, &sa));
    assert!(code == "low_difficulty" || code == "duplicate", "{code}");
    // Unknown job.
    assert_eq!(refused(client::share(&agent, &p.url, &info.pool_id, alice.address, "nope", &nonce, sol, job.d, &sa)), "unknown_job");

    // Tip change: inside the grace window a share of the old tip is credited ("late"), never a block.
    let (n2, s2) = solve(&job);
    push(&p, true, true);
    let late = client::share(&agent, &p.url, &info.pool_id, alice.address, &job.id, &n2, &s2[0], job.d, &sa).unwrap();
    assert!(!late.block, "old tip: credited, not submitted");
    // After the grace window: stale.
    let (n3, s3) = solve(&job);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(refused(client::share(&agent, &p.url, &info.pool_id, alice.address, &job.id, &n3, &s3[0], job.d, &sa)), "stale");

    // Accounting: Alice has 2 credited shares (1 late) and 1 block; payout address registered.
    let l = p.core.ledger.lock().unwrap();
    let e = l.epochs.values().next().unwrap();
    let st = &e.keys[&p.core.tag(&alice.address)];
    assert_eq!((st.shares, st.late, st.blocks, st.work), (2, 1, 1, 2));
    assert!(st.dup >= 1, "duplicate (twice when the run had a single solution)");
    assert!(st.stale >= 2, "stale + unknown job");
    assert_eq!(e.blocks.len(), 1);
    assert_eq!(l.uas[&p.core.tag(&alice.address)], "utest1alice");
    // Each approval is its own identity (invite tree); the payout curve groups by it.
    let (ia, ib) = (l.ids[&p.core.tag(&alice.address)], l.ids[&p.core.tag(&bob.address)]);
    assert_ne!(ia, ib);
    assert_eq!(l.counters["shares_late"], 1);
}

#[test]
fn http_hygiene() {
    let alice = LocalKey::generate();
    let p = start(&[&alice]);
    let c = &p.core;
    assert_eq!(server::handle(c, "GET", "/v1/job", b"").0, 405);
    assert_eq!(server::handle(c, "POST", "/v1/job", b"not json").0, 400);
    assert_eq!(server::handle(c, "GET", "/nope", b"").0, 404);
    // A replayed job request is refused.
    push(&p, true, false);
    let key = p00r_faucet::sig::fmt_address(&alice.address);
    let (ts, rid) = (proto::now_unix(), proto::random_rid());
    let sig = alice.sign_prehash(&p00r_faucet::sig::eip191_hash(proto::job_message("test-pool", &key, ts, &rid, "", "").as_bytes()));
    let body = json!({"key": key, "ts": ts, "rid": rid, "have": "", "payout_sealed": "", "sig": format!("0x{}", p00r_pool::hex(&sig))}).to_string();
    assert_eq!(server::handle(c, "POST", "/v1/job", body.as_bytes()).0, 200);
    let (s, v) = server::handle(c, "POST", "/v1/job", body.as_bytes());
    assert_eq!((s, v["error"].as_str()), (409, Some("replayed")));
    // An old timestamp.
    let ts = proto::now_unix() - 1000;
    let rid = proto::random_rid();
    let sig = alice.sign_prehash(&p00r_faucet::sig::eip191_hash(proto::job_message("test-pool", &key, ts, &rid, "", "").as_bytes()));
    let body = json!({"key": key, "ts": ts, "rid": rid, "have": "", "payout_sealed": "", "sig": format!("0x{}", p00r_pool::hex(&sig))}).to_string();
    assert_eq!(server::handle(c, "POST", "/v1/job", body.as_bytes()).1["error"], "bad_timestamp");
    // A bad payout address.
    let (ts, rid) = (proto::now_unix(), proto::random_rid());
    let sig = alice.sign_prehash(&p00r_faucet::sig::eip191_hash(proto::job_message("test-pool", &key, ts, &rid, "", "tm123").as_bytes()));
    let seal = |payout: &str, pool: &str| p00r_faucet::seal::seal_hex(p.core.seal.public(), &p00r_faucet::seal::context("pool", pool, "payout"), payout).unwrap();
    let body = json!({"key": key, "ts": ts, "rid": rid, "have": "", "payout_sealed": seal("tm123", "test-pool"), "sig": format!("0x{}", p00r_pool::hex(&sig))}).to_string();
    assert_eq!(server::handle(c, "POST", "/v1/job", body.as_bytes()).1["error"], "bad_address");
    // PQ-G14a (W10): a plain payout is refused, a box for another pool does not open, and the
    // published key is the one the pool opens with.
    let (ts, rid) = (proto::now_unix(), proto::random_rid());
    let sig = alice.sign_prehash(&p00r_faucet::sig::eip191_hash(proto::job_message("test-pool", &key, ts, &rid, "", "utest1alice").as_bytes()));
    let plain = json!({"key": key, "ts": ts, "rid": rid, "have": "", "payout": "utest1alice", "sig": format!("0x{}", p00r_pool::hex(&sig))}).to_string();
    assert_eq!(server::handle(c, "POST", "/v1/job", plain.as_bytes()).1["error"], "unsealed");
    let other = json!({"key": key, "ts": ts, "rid": rid, "have": "", "payout_sealed": seal("utest1alice", "other-pool"), "sig": format!("0x{}", p00r_pool::hex(&sig))}).to_string();
    assert_eq!(server::handle(c, "POST", "/v1/job", other.as_bytes()).1["error"], "bad_seal");
    assert_eq!(server::handle(c, "GET", "/v1/info", b"").1["seal_pub"].as_str().unwrap(), p00r_faucet::seal::public_hex(p.core.seal.public()));
    // The client never sends a payout address without the pool's key, and its body holds none.
    assert!(client::job_body("test-pool", None, &key, ts, &rid, "", "utest1alice", &[1; 65]).is_err());
    let b = client::job_body("test-pool", Some(p.core.seal.public()), &key, ts, &rid, "", "utest1alice", &[1; 65]).unwrap();
    assert!(b.get("payout").is_none() && !b.to_string().contains("utest1alice"));
    assert!(b.to_string().len() < proto::MAX_BODY);
}
