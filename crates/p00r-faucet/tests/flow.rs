//! Service-level tests with mocked payout backends: invite gating, challenge replay and
//! consumption, PoW bounds, rate limits, caps under concurrency, release on failure, and the
//! full client ↔ HTTP server flow.
#![cfg(feature = "server")]

use p00r_faucet::pow::Params;
use p00r_faucet::proto::{self, Kind};
use p00r_faucet::server::app::{App, AppConfig, BackendSpec, TicketState};
use p00r_faucet::server::config::Role;
use p00r_faucet::server::invite::{Data, Store, invite_tag, parse_slots};
use p00r_faucet::server::ledger::Amount;
use p00r_faucet::server::payout::MockPayout;
use p00r_faucet::sig::{LocalKey, eip191_hash, fmt_address, parse_address};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PEPPER: [u8; 32] = [42; 32];
const TINY: Params = Params { m_kib: 64, t: 1, p: 1, difficulty: 4 };
const ZEC: u128 = 10_000_000;
const UA: &str = "uregtest1mockaddress";

struct Setup {
    app: Arc<App>,
    zec_paid: Arc<Mutex<Vec<String>>>,
    evm_paid: Arc<Mutex<Vec<String>>>,
    zec_items: Arc<Mutex<Vec<Vec<Amount>>>>,
    evm_items: Arc<Mutex<Vec<Vec<Amount>>>>,
}

/// The demo's `user` role in these tests: paid once at redemption, 0.0001 ETH and 0.1 tzZEC.
const USER_ETH: u128 = 100_000_000_000_000;
const USER_TZZEC: u128 = 10_000_000;

fn user_role() -> Role {
    Role { at_redeem: true, evm_fixed: Some([("ETH".to_string(), USER_ETH), ("tzZEC".to_string(), USER_TZZEC)].into()), ..Default::default() }
}

fn setup(invited: &[&LocalKey], zec_cap: u128, burst: u32, fail_zec: bool) -> Setup {
    let mut d = Data::default();
    for k in invited {
        d.approve(invite_tag(&PEPPER, &k.address), "light", None, 10_000).unwrap();
    }
    setup_store(Store::memory(d), zec_cap, burst, fail_zec)
}

fn setup_store(invites: Store, zec_cap: u128, burst: u32, fail_zec: bool) -> Setup {
    setup_full(invites, zec_cap, burst, fail_zec, false)
}

fn setup_full(invites: Store, zec_cap: u128, burst: u32, fail_zec: bool, fail_evm: bool) -> Setup {
    setup_run(invites, zec_cap, burst, fail_zec, fail_evm, None)
}

fn setup_run(invites: Store, zec_cap: u128, burst: u32, fail_zec: bool, fail_evm: bool, run_end: Option<p00r_faucet::runend::RunEnd>) -> Setup {
    let cfg = AppConfig {
        faucet_id: "test-faucet".into(),
        pow: TINY,
        challenge_ttl: Duration::from_secs(600),
        verify_threads: 2,
        verify_queue: 64,
        max_pending: 64,
        burst,
        per_hour: 60,
        ledger_path: None,
        balance_refresh: Duration::from_secs(1),
        roles: [
            ("lp".to_string(), Role { zec: 10, evm: 1, ..Default::default() }),
            ("light".to_string(), Role { zec: 1, evm: 1, ..Default::default() }),
            ("watcher".to_string(), Role { zec: 0, evm: 1, ..Default::default() }),
            ("user".to_string(), user_role()),
        ]
        .into(),
        run_end,
    };
    let mut zec = MockPayout::new(Kind::Zec, vec![Amount { currency: "ZEC".into(), value: ZEC, fee_reserve: 10_000 }], 1u128 << 60, Arc::new(|s: &str| s.starts_with("uregtest1")));
    zec.fail = fail_zec;
    let mut evm = MockPayout::new(
        Kind::Evm,
        vec![Amount { currency: "ETH".into(), value: 10u128.pow(17), fee_reserve: 10u128.pow(15) }, Amount { currency: "tzZEC".into(), value: 10u128.pow(9), fee_reserve: 0 }],
        1u128 << 100,
        Arc::new(|s: &str| parse_address(s).is_ok()),
    );
    evm.fail = fail_evm;
    let (zec_paid, evm_paid) = (zec.paid.clone(), evm.paid.clone());
    let (zec_items, evm_items) = (zec.paid_items.clone(), evm.paid_items.clone());
    let backends = vec![
        BackendSpec { backend: Box::new(zec), per_key_per_day: 1, caps: vec![("ZEC".into(), zec_cap)] },
        BackendSpec { backend: Box::new(evm), per_key_per_day: 1, caps: vec![("ETH".into(), 10u128.pow(20)), ("tzZEC".into(), 10u128.pow(12))] },
    ];
    let app = App::start(cfg, PEPPER, invites, backends);
    // Wait for the payout threads' first balance read.
    let t = Instant::now();
    while app.ledger().lock().unwrap().balance("ZEC").is_none() || app.ledger().lock().unwrap().balance("ETH").is_none() {
        assert!(t.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(10));
    }
    Setup { app, zec_paid, evm_paid, zec_items, evm_items }
}

fn post(app: &App, path: &str, v: Value) -> (u16, Value) {
    app.handle("POST", path, v.to_string().as_bytes())
}

fn challenge_req(key: &LocalKey, kind: Kind, ts: u64) -> Value {
    let rid = proto::random_rid();
    let msg = proto::challenge_message("test-faucet", kind, &fmt_address(&key.address), ts, &rid);
    let s = key.sign_prehash(&eip191_hash(msg.as_bytes()));
    json!({"kind": kind.as_str(), "key": fmt_address(&key.address), "ts": ts, "rid": rid, "sig": format!("0x{}", p00r_faucet::hex::encode(&s))})
}

fn challenge(app: &App, key: &LocalKey, kind: Kind) -> (u16, Value) {
    post(app, "/v1/challenge", challenge_req(key, kind, proto::now_unix()))
}

fn claim_body(key: &LocalKey, ch: &Value, nonce: u64, kind: Kind, to: &str) -> Value {
    let (id, seed) = (ch["id"].as_str().unwrap(), ch["seed"].as_str().unwrap());
    let msg = proto::claim_message("test-faucet", id, seed, nonce, kind, to);
    let s = key.sign_prehash(&eip191_hash(msg.as_bytes()));
    json!({"id": id, "nonce": nonce, "to_sealed": sealed_to(to), "sig": format!("0x{}", p00r_faucet::hex::encode(&s))})
}

/// The payout address sealed to the test faucet's key (PQ-G14a, W9).
fn sealed_to(to: &str) -> String {
    let pk = p00r_faucet::seal::secret_from_pepper(&PEPPER, "faucet").public().clone();
    p00r_faucet::seal::seal_hex(&pk, &p00r_faucet::seal::context("faucet", "test-faucet", "to"), to).unwrap()
}

fn solve(ch: &Value) -> u64 {
    let seed: [u8; 32] = p00r_faucet::hex::decode_fixed(ch["seed"].as_str().unwrap()).unwrap();
    p00r_faucet::pow::solve(TINY, &seed, 1 << 20, None).unwrap()
}

fn bad_nonce(ch: &Value) -> u64 {
    let seed: [u8; 32] = p00r_faucet::hex::decode_fixed(ch["seed"].as_str().unwrap()).unwrap();
    let mut h = p00r_faucet::pow::Hasher::new(TINY);
    (0..).find(|n| !h.verify(&seed, *n)).unwrap()
}

fn wait(app: &App, ticket: &str) -> TicketState {
    let t = Instant::now();
    loop {
        let s = app.ticket_state(ticket).unwrap();
        if !matches!(s, TicketState::Verifying | TicketState::Queued | TicketState::Sending) {
            return s;
        }
        assert!(t.elapsed() < Duration::from_secs(20), "ticket stuck in {s:?}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Challenge → solve → claim → final ticket state.
fn full(app: &App, key: &LocalKey, kind: Kind, to: &str) -> Result<TicketState, (u16, Value)> {
    let (st, ch) = challenge(app, key, kind);
    if st != 200 {
        return Err((st, ch));
    }
    let (st, r) = post(app, "/v1/claim", claim_body(key, &ch, solve(&ch), kind, to));
    if st != 202 {
        return Err((st, r));
    }
    Ok(wait(app, r["ticket"].as_str().unwrap()))
}

#[test]
fn invite_gating() {
    let (inv, outsider) = (LocalKey::generate(), LocalKey::generate());
    let s = setup(&[&inv], 100 * ZEC, 3, false);
    let (st, v) = challenge(&s.app, &outsider, Kind::Zec);
    assert_eq!((st, v["error"].as_str()), (403, Some("not_invited")));
    // A valid invited key, but the signature is by someone else.
    let mut req = challenge_req(&outsider, Kind::Zec, proto::now_unix());
    req["key"] = json!(fmt_address(&inv.address));
    assert_eq!(post(&s.app, "/v1/challenge", req).0, 401);
    assert!(matches!(full(&s.app, &inv, Kind::Zec, UA), Ok(TicketState::Sent(_))));
    assert_eq!(*s.zec_paid.lock().unwrap(), vec![UA.to_string()]);
}

#[test]
fn challenge_is_consumed_on_first_attempt() {
    let k = LocalKey::generate();
    let s = setup(&[&k], 100 * ZEC, 10, false);
    // Wrong nonce: accepted for verification, rejected, and the challenge is gone.
    let (_, ch) = challenge(&s.app, &k, Kind::Zec);
    let (st, r) = post(&s.app, "/v1/claim", claim_body(&k, &ch, bad_nonce(&ch), Kind::Zec, UA));
    assert_eq!(st, 202);
    assert_eq!(wait(&s.app, r["ticket"].as_str().unwrap()), TicketState::Rejected("bad_pow", None));
    let (st, r) = post(&s.app, "/v1/claim", claim_body(&k, &ch, solve(&ch), Kind::Zec, UA));
    assert_eq!((st, r["error"].as_str()), (410, Some("unknown_challenge")), "no second try on the same seed");
    // Bad signature also consumes it.
    let (_, ch) = challenge(&s.app, &k, Kind::Zec);
    let mut body = claim_body(&k, &ch, solve(&ch), Kind::Zec, UA);
    body["to_sealed"] = json!(sealed_to("uregtest1attackerredirect"));
    assert_eq!(post(&s.app, "/v1/claim", body).0, 401, "payout address is bound by the signature");
    assert_eq!(post(&s.app, "/v1/claim", claim_body(&k, &ch, solve(&ch), Kind::Zec, UA)).0, 410);
    // A successful claim can't be replayed either.
    let (_, ch) = challenge(&s.app, &k, Kind::Zec);
    let body = claim_body(&k, &ch, solve(&ch), Kind::Zec, UA);
    let (st, r) = post(&s.app, "/v1/claim", body.clone());
    assert_eq!(st, 202);
    assert!(matches!(wait(&s.app, r["ticket"].as_str().unwrap()), TicketState::Sent(_)));
    assert_eq!(post(&s.app, "/v1/claim", body).0, 410);
    assert_eq!(s.zec_paid.lock().unwrap().len(), 1);
    // A new challenge replaces the old one for the same key and kind.
    let k2 = LocalKey::generate();
    let s2 = setup(&[&k2], 100 * ZEC, 10, false);
    let (_, old) = challenge(&s2.app, &k2, Kind::Evm);
    let (_, _new) = challenge(&s2.app, &k2, Kind::Evm);
    assert_eq!(post(&s2.app, "/v1/claim", claim_body(&k2, &old, solve(&old), Kind::Evm, &fmt_address(&k2.address))).0, 410);
}

#[test]
fn challenge_requests_cannot_be_replayed_or_stale() {
    let k = LocalKey::generate();
    let s = setup(&[&k], 100 * ZEC, 10, false);
    let req = challenge_req(&k, Kind::Zec, proto::now_unix());
    assert_eq!(post(&s.app, "/v1/challenge", req.clone()).0, 200);
    assert_eq!(post(&s.app, "/v1/challenge", req).1["error"], "replayed_request");
    assert_eq!(post(&s.app, "/v1/challenge", challenge_req(&k, Kind::Zec, proto::now_unix() - 600)).1["error"], "stale_ts");
}

#[test]
fn rate_limit_per_key() {
    let (a, b) = (LocalKey::generate(), LocalKey::generate());
    let s = setup(&[&a, &b], 100 * ZEC, 2, false);
    let ts = proto::now_unix();
    assert_eq!(post(&s.app, "/v1/challenge", challenge_req(&a, Kind::Zec, ts)).0, 200);
    assert_eq!(post(&s.app, "/v1/challenge", challenge_req(&a, Kind::Zec, ts - 1)).0, 200);
    let (st, v) = post(&s.app, "/v1/challenge", challenge_req(&a, Kind::Zec, ts - 2));
    assert_eq!((st, v["error"].as_str()), (429, Some("rate_limited")));
    assert!(v["retry_after"].as_u64().unwrap() > 0);
    assert_eq!(challenge(&s.app, &b, Kind::Zec).0, 200, "other keys unaffected");
}

#[test]
fn per_key_daily_cap_and_kinds() {
    let k = LocalKey::generate();
    let s = setup(&[&k], 100 * ZEC, 10, false);
    assert!(matches!(full(&s.app, &k, Kind::Zec, UA), Ok(TicketState::Sent(_))));
    let e = full(&s.app, &k, Kind::Zec, UA).unwrap_err();
    assert_eq!((e.0, e.1["error"].as_str()), (429, Some("cap_reached")), "refused before any mining");
    // The EVM kind has its own per-key budget.
    assert!(matches!(full(&s.app, &k, Kind::Evm, &fmt_address(&k.address)), Ok(TicketState::Sent(_))));
    assert_eq!(s.evm_paid.lock().unwrap().len(), 1);
    // Bad payout addresses are refused per kind.
    let k2 = LocalKey::generate();
    let s2 = setup(&[&k2], 100 * ZEC, 10, false);
    assert_eq!(full(&s2.app, &k2, Kind::Zec, "tmNotAShieldedAddress").unwrap_err().1["error"], "bad_address");
    assert_eq!(full(&s2.app, &k2, Kind::Evm, "0x1234").unwrap_err().1["error"], "bad_address");
}

/// Audit §3.2: parallel claims must never exceed the daily cap, counting reserved and queued
/// payouts. 40 invited workers race for a cap of 10 payouts.
#[test]
fn total_cap_holds_under_concurrency() {
    let keys: Vec<LocalKey> = (0..40).map(|_| LocalKey::generate()).collect();
    let s = setup(&keys.iter().collect::<Vec<_>>(), 10 * ZEC, 10, false);
    // Slow payouts keep claims queued, which is exactly what the original server missed.
    let barrier = Arc::new(std::sync::Barrier::new(keys.len()));
    let results: Vec<_> = std::thread::scope(|sc| {
        let hs: Vec<_> = keys
            .iter()
            .map(|k| {
                let (app, barrier) = (s.app.clone(), barrier.clone());
                sc.spawn(move || {
                    // Everyone gets a challenge first, then all claim at once.
                    let (st, ch) = challenge(&app, k, Kind::Zec);
                    let nonce = (st == 200).then(|| solve(&ch));
                    barrier.wait();
                    let nonce = nonce?;
                    let (st, r) = post(&app, "/v1/claim", claim_body(k, &ch, nonce, Kind::Zec, UA));
                    (st == 202).then(|| wait(&app, r["ticket"].as_str().unwrap()))
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let sent = results.iter().filter(|r| matches!(r, Some(TicketState::Sent(_)))).count();
    let capped = results.iter().filter(|r| matches!(r, Some(TicketState::Rejected("daily_cap_reached", _)))).count();
    assert_eq!(sent, 10, "exactly the cap");
    assert_eq!(s.zec_paid.lock().unwrap().len(), 10);
    assert_eq!(sent + capped + results.iter().filter(|r| r.is_none()).count(), 40);
    let snap = s.app.ledger().lock().unwrap().snapshot("ZEC");
    assert_eq!((snap.spent, snap.reserved, snap.pending), (10 * ZEC, 0, 0));
}

#[test]
fn failed_payout_releases_the_reservation() {
    let k = LocalKey::generate();
    let s = setup(&[&k], 100 * ZEC, 10, true);
    assert_eq!(full(&s.app, &k, Kind::Zec, UA), Ok(TicketState::Failed("mock_failure")));
    let snap = s.app.ledger().lock().unwrap().snapshot("ZEC");
    assert_eq!((snap.spent, snap.reserved, snap.pending), (0, 0, 0));
    // Nothing went out, so the key keeps its claim for today.
    assert_eq!(challenge(&s.app, &k, Kind::Zec).0, 200);
}

#[test]
fn server_refuses_hostile_inputs() {
    let k = LocalKey::generate();
    let s = setup(&[&k], 100 * ZEC, 10, false);
    // A claim may carry the p00l gift's sealed notes (96 KiB); every other body keeps 8 KiB.
    assert_eq!(s.app.handle("POST", "/v1/claim", &vec![b' '; proto::MAX_CLAIM_BODY + 1]).0, 413);
    assert_eq!(s.app.handle("POST", "/v1/claim", &vec![b' '; 10_000]).0, 400);
    assert_eq!(s.app.handle("POST", "/v1/challenge", &vec![b' '; 10_000]).0, 413);
    assert_eq!(s.app.handle("POST", "/v1/claim", b"not json").0, 400);
    assert_eq!(s.app.handle("GET", "/v1/claim", b"").0, 405);
    assert_eq!(s.app.handle("GET", "/v1/nope", b"").0, 404);
    let info = s.app.handle("GET", "/v1/info", b"").1;
    assert_eq!(info["faucet_id"], "test-faucet");
    assert_eq!(info["pow"]["m_kib"], 64);
    // PQ-G14a (W9): the published seal key; a plain `to` and a box that does not open are refused.
    let pk = p00r_faucet::seal::secret_from_pepper(&PEPPER, "faucet").public().clone();
    assert_eq!(info["seal_pub"].as_str().unwrap(), p00r_faucet::seal::public_hex(&pk));
    let (_, ch) = challenge(&s.app, &k, Kind::Zec);
    let mut plain = claim_body(&k, &ch, solve(&ch), Kind::Zec, UA);
    plain["to"] = json!(UA);
    assert_eq!(post(&s.app, "/v1/claim", plain).1["error"], "unsealed");
    let mut other = claim_body(&k, &ch, solve(&ch), Kind::Zec, UA);
    other["to_sealed"] = json!(p00r_faucet::seal::seal_hex(&pk, &p00r_faucet::seal::context("faucet", "other-faucet", "to"), UA).unwrap());
    assert_eq!(post(&s.app, "/v1/claim", other).1["error"], "bad_seal");
    let mut none = claim_body(&k, &ch, solve(&ch), Kind::Zec, UA);
    none.as_object_mut().unwrap().remove("to_sealed");
    assert_eq!(post(&s.app, "/v1/claim", none).1["error"], "bad_address");
}

/// The real client against the real HTTP server (mock backends): what the worker will run.
#[test]
fn client_end_to_end_over_http() {
    let (k, k4, outsider) = (LocalKey::generate(), LocalKey::generate(), LocalKey::generate());
    let s = setup(&[&k, &k4], 100 * ZEC, 10, false);
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    let app = s.app.clone();
    std::thread::spawn(move || p00r_faucet::server::serve_bound(app, server, 4));
    let url = format!("http://127.0.0.1:{port}");
    let agent: ureq::Agent = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(10))).build().into();
    let opt = p00r_faucet::client::Options { poll: Duration::from_millis(20), ..Default::default() };
    let sign = |h: &[u8; 32]| Ok(k.sign_prehash(h));

    let c = p00r_faucet::client::Claim { url: &url, kind: Kind::Zec, key: k.address, to: UA };
    let r = p00r_faucet::client::claim(&agent, &c, &sign, &opt).unwrap();
    assert_eq!(r.txids.len(), 1);
    let again = p00r_faucet::client::claim(&agent, &c, &sign, &opt).unwrap_err();
    assert!(matches!(again, p00r_faucet::client::Error::Refused { ref code, retry_after: Some(_) } if code == "cap_reached"), "{again:?}");

    let to = fmt_address(&k.address);
    let c = p00r_faucet::client::Claim { url: &url, kind: Kind::Evm, key: k.address, to: &to };
    assert!(p00r_faucet::client::claim(&agent, &c, &sign, &opt).is_ok());

    let osign = |h: &[u8; 32]| Ok(outsider.sign_prehash(h));
    let c = p00r_faucet::client::Claim { url: &url, kind: Kind::Zec, key: outsider.address, to: UA };
    assert!(matches!(p00r_faucet::client::claim(&agent, &c, &osign, &opt), Err(p00r_faucet::client::Error::Refused { code, .. }) if code == "not_invited"));

    // Query strings are refused outright (an address must never be in a URL).
    let resp = agent.get(format!("{url}/v1/info?to=0xabc")).config().http_status_as_error(false).build().call().unwrap();
    assert_eq!(resp.status().as_u16(), 400);

    // A client with tighter bounds refuses this server's parameters before mining.
    let strict = p00r_faucet::client::Options { bounds: p00r_faucet::pow::Bounds { max_m_kib: 32, ..p00r_faucet::pow::CLIENT_BOUNDS }, ..opt.clone() };
    let sign4 = |h: &[u8; 32]| Ok(k4.sign_prehash(h));
    let c = p00r_faucet::client::Claim { url: &url, kind: Kind::Zec, key: k4.address, to: UA };
    assert!(matches!(p00r_faucet::client::claim(&agent, &c, &sign4, &strict), Err(p00r_faucet::client::Error::Bounds(_))));
    assert_eq!(s.zec_paid.lock().unwrap().len(), 1);
}

fn redeem_req(key: &LocalKey, code: &str, role: &str) -> Value {
    let ts = proto::now_unix();
    let msg = proto::redeem_message("test-faucet", role, &fmt_address(&key.address), ts);
    let s = key.sign_prehash(&eip191_hash(msg.as_bytes()));
    json!({"code": code, "role": role, "key": fmt_address(&key.address), "ts": ts, "sig": format!("0x{}", p00r_faucet::hex::encode(&s))})
}

/// Invite codes with role slots (ROLLOUT-PLAN §10), and per-role amounts.
#[test]
fn codes_register_keys_in_roles() {
    let mut d = Data::default();
    let (code, _) = d.issue(parse_slots("lp=1,light=1,watcher=1").unwrap(), None, 2).unwrap();
    let s = setup_store(Store::memory(d), 1000 * ZEC, 10, false);
    let (lp, light, third, thief) = (LocalKey::generate(), LocalKey::generate(), LocalKey::generate(), LocalKey::generate());
    assert_eq!(challenge(&s.app, &lp, Kind::Zec).1["error"], "not_invited");
    // The signature must be by the key being registered.
    let mut forged = redeem_req(&thief, &code, "lp");
    forged["key"] = json!(fmt_address(&lp.address));
    assert_eq!(post(&s.app, "/v1/redeem", forged).0, 401);
    assert_eq!(post(&s.app, "/v1/redeem", redeem_req(&lp, &code, "lp")).1["role"], "lp");
    assert_eq!(post(&s.app, "/v1/redeem", redeem_req(&lp, &code, "light")).1["error"], "already_registered");
    assert_eq!(post(&s.app, "/v1/redeem", redeem_req(&thief, &code, "lp")).1["error"], "no_slot_for_role");
    assert_eq!(post(&s.app, "/v1/redeem", redeem_req(&light, &code, "light")).1["role"], "light");
    // Tree cap 2: the watcher slot is left, but the tree is full.
    assert_eq!(post(&s.app, "/v1/redeem", redeem_req(&third, &code, "watcher")).1["error"], "tree_full");
    assert_eq!(post(&s.app, "/v1/redeem", redeem_req(&third, "p00r-0000", "light")).1["error"], "unknown_code");
    assert_eq!(post(&s.app, "/v1/redeem", redeem_req(&third, &code, "admin")).1["error"], "bad_role");
    // LP keys get 10x the ZEC; light keys the base amount.
    assert!(matches!(full(&s.app, &lp, Kind::Zec, UA), Ok(TicketState::Sent(_))));
    assert_eq!(s.app.ledger().lock().unwrap().snapshot("ZEC").spent, 10 * ZEC);
    assert!(matches!(full(&s.app, &light, Kind::Zec, UA), Ok(TicketState::Sent(_))));
    assert_eq!(s.app.ledger().lock().unwrap().snapshot("ZEC").spent, 11 * ZEC);
    // What went out, not only what the ledger counted: the LP was paid 10x (before item 118 the
    // backend paid the base amount to every role while the ledger counted the multiple).
    let paid: Vec<u128> = s.zec_items.lock().unwrap().iter().map(|v| v[0].value).collect();
    assert_eq!(paid, vec![10 * ZEC, ZEC]);
}

fn user_redeem(code: &str, to: &str) -> Value {
    json!({"code": code, "role": "user", "to": to})
}

/// The demo's `user` role: one redemption of a code pays the fixed amounts once to the given
/// address; a second redemption is refused; no key is registered; the store keeps neither the
/// code nor the address.
#[test]
fn user_code_pays_once_at_redemption() {
    let dir = std::env::temp_dir().join(format!("p00r-faucet-user-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("invites.json");
    let mut admin = Store::open(path.clone()).unwrap();
    let (code, _) = admin.update(|d| d.issue(parse_slots("user=1").unwrap(), None, 100)).unwrap();
    let s = setup_store(Store::open(path.clone()).unwrap(), 100 * ZEC, 10, false);
    let visitor = LocalKey::generate();
    let to = fmt_address(&visitor.address);

    // A bad address is refused before the code is touched.
    assert_eq!(post(&s.app, "/v1/redeem", user_redeem(&code, "0xnot-an-address")), (400, json!({"error": "bad_address"})));
    assert_eq!(post(&s.app, "/v1/redeem", user_redeem("p00r-0000", &to)).1["error"], "unknown_code");

    let (st, r) = post(&s.app, "/v1/redeem", user_redeem(&code, &to));
    assert_eq!((st, r["role"].as_str()), (202, Some("user")));
    assert!(matches!(wait(&s.app, r["ticket"].as_str().unwrap()), TicketState::Sent(_)));
    assert_eq!(*s.evm_paid.lock().unwrap(), vec![to.clone()]);
    let items: Vec<(String, u128)> = s.evm_items.lock().unwrap()[0].iter().map(|a| (a.currency.clone(), a.value)).collect();
    assert_eq!(items, vec![("ETH".to_string(), USER_ETH), ("tzZEC".to_string(), USER_TZZEC)]);

    // Once only, for this address or any other.
    let (st, r) = post(&s.app, "/v1/redeem", user_redeem(&code, &to));
    assert_eq!((st, r["error"].as_str()), (403, Some("unknown_code")));
    let other = fmt_address(&LocalKey::generate().address);
    assert_eq!(post(&s.app, "/v1/redeem", user_redeem(&code, &other)).1["error"], "unknown_code");
    assert_eq!(s.evm_paid.lock().unwrap().len(), 1);

    // No key registered, no daily claim, nothing stored about the code or the address.
    assert_eq!(challenge(&s.app, &visitor, Kind::Evm).1["error"], "not_invited");
    let stored = std::fs::read_to_string(&path).unwrap().to_lowercase();
    assert!(!stored.contains(&code[5..]) && !stored.contains(&to[2..].to_lowercase()), "neither the code nor the address");
    assert!(admin.update(|d| Ok(d.keys.is_empty())).unwrap());
    std::fs::remove_dir_all(dir).unwrap();
}

/// A payout that certainly failed gives the code back; a key approved into the `user` role gets
/// no daily claim.
#[test]
fn user_code_given_back_when_nothing_went_out() {
    let mut d = Data::default();
    let (code, _) = d.issue(parse_slots("user=1").unwrap(), None, 100).unwrap();
    let k = LocalKey::generate();
    d.approve(invite_tag(&PEPPER, &k.address), "user", None, 100).unwrap();
    let s = setup_full(Store::memory(d), 100 * ZEC, 10, false, true);
    let to = fmt_address(&LocalKey::generate().address);
    let (st, r) = post(&s.app, "/v1/redeem", user_redeem(&code, &to));
    assert_eq!(st, 202);
    assert_eq!(wait(&s.app, r["ticket"].as_str().unwrap()), TicketState::Failed("mock_failure"));
    // Given back: the same code redeems again (and fails again here, the mock never pays).
    let (st, r) = post(&s.app, "/v1/redeem", user_redeem(&code, &to));
    assert_eq!(st, 202, "{r}");
    wait(&s.app, r["ticket"].as_str().unwrap());
    assert_eq!(challenge(&s.app, &k, Kind::Evm).1["error"], "role_not_paid", "no daily claim for user");
    assert_eq!(s.app.ledger().lock().unwrap().snapshot("ETH").spent, 0);
}

#[test]
fn roles_paid_nothing_and_revocation() {
    let w = LocalKey::generate();
    let mut d = Data::default();
    d.approve(invite_tag(&PEPPER, &w.address), "watcher", None, 10).unwrap();
    let s = setup_store(Store::memory(d), 100 * ZEC, 10, false);
    assert_eq!(challenge(&s.app, &w, Kind::Zec).1["error"], "role_not_paid", "watchers get no ZEC");
    assert!(matches!(full(&s.app, &w, Kind::Evm, &fmt_address(&w.address)), Ok(TicketState::Sent(_))));
}

/// A key revoked between challenge and claim is refused at the claim (file store, admin write).
#[test]
fn revoked_between_challenge_and_claim() {
    let dir = std::env::temp_dir().join(format!("p00r-faucet-flow-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("invites.json");
    let k = LocalKey::generate();
    let mut admin = Store::open(path.clone()).unwrap();
    admin.update(|d| d.approve(invite_tag(&PEPPER, &k.address), "light", None, 10)).unwrap();
    let s = setup_store(Store::open(path.clone()).unwrap(), 100 * ZEC, 10, false);
    let (st, ch) = challenge(&s.app, &k, Kind::Zec);
    assert_eq!(st, 200);
    admin.update(|d| Ok(d.revoke(&invite_tag(&PEPPER, &k.address)))).unwrap();
    std::thread::sleep(Duration::from_millis(2100)); // the server re-checks the file every 2 s
    let (st, r) = post(&s.app, "/v1/claim", claim_body(&k, &ch, solve(&ch), Kind::Zec, UA));
    assert_eq!((st, r["error"].as_str()), (403, Some("not_invited")));
    std::fs::remove_dir_all(dir).unwrap();
}

/// Roadmap A12e: at RUN_ENDS_AT (the attested verifier's 30 days) the faucet gives no new codes
/// and no payouts, with a clear message; before it, it works; a payout accepted before the end
/// still went out, and its ticket can still be read.
#[test]
fn run_end_stops_codes_and_payouts() {
    use p00r_faucet::runend::RunEnd;
    let mut d = Data::default();
    let (code, _) = d.issue(parse_slots("user=2,light=2").unwrap(), None, 100).unwrap();
    let (k, k2, late) = (LocalKey::generate(), LocalKey::generate(), LocalKey::generate());
    d.approve(invite_tag(&PEPPER, &k.address), "light", None, 100).unwrap();
    d.approve(invite_tag(&PEPPER, &k2.address), "light", None, 100).unwrap();
    // The run ends 3 s from now (whole seconds: the faucet reads the wall clock).
    let end = proto::now_unix() + 3;
    let s = setup_run(Store::memory(d), 100 * ZEC, 10, false, false, Some(RunEnd { ends_at: end, warn_secs: 3600 }));
    assert_eq!(s.app.handle("GET", "/v1/info", b"").1["run_ends_at"], end);

    // Before the end: a claim, a user code paid at redemption, a key's code, a challenge.
    assert!(matches!(full(&s.app, &k, Kind::Zec, UA), Ok(TicketState::Sent(_))));
    let to = fmt_address(&LocalKey::generate().address);
    let (st, r) = post(&s.app, "/v1/redeem", user_redeem(&code, &to));
    assert_eq!(st, 202, "{r}");
    let before = r["ticket"].as_str().unwrap().to_string();
    assert!(matches!(wait(&s.app, &before), TicketState::Sent(_)));
    assert_eq!(post(&s.app, "/v1/redeem", redeem_req(&late, &code, "light")).1["role"], "light");
    let (st, ch) = challenge(&s.app, &k2, Kind::Zec);
    assert_eq!(st, 200);

    while proto::now_unix() < end {
        std::thread::sleep(Duration::from_millis(50));
    }
    // After: every new code and payout is refused with one clear message.
    let refused = |(st, v): (u16, Value)| {
        assert_eq!((st, v["error"].as_str()), (410, Some("run_ended")), "{v}");
        let m = v["message"].as_str().unwrap();
        assert!(m.contains(&format!("RUN_ENDS_AT={end}")) && m.contains("no new codes and no payouts"), "{m}");
        assert_eq!(v["run_ends_at"], end);
    };
    refused(post(&s.app, "/v1/claim", claim_body(&k2, &ch, solve(&ch), Kind::Zec, UA)));
    refused(post(&s.app, "/v1/challenge", challenge_req(&k2, Kind::Evm, proto::now_unix())));
    refused(post(&s.app, "/v1/redeem", user_redeem(&code, &to)));
    refused(post(&s.app, "/v1/redeem", redeem_req(&LocalKey::generate(), &code, "light")));
    // Reads still answer: a ticket from before the end, the info, the health check.
    assert!(matches!(s.app.ticket_state(&before), Some(TicketState::Sent(_))));
    assert_eq!(post(&s.app, "/v1/status", json!({"ticket": before})).1["state"], "sent");
    assert_eq!(s.app.handle("GET", "/healthz", b"").0, 200);
    assert_eq!(s.zec_paid.lock().unwrap().len(), 1, "nothing paid after the end");
    assert_eq!(s.evm_paid.lock().unwrap().len(), 1);
}
