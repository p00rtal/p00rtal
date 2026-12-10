//! The p00l gift (DECISIONS 2026-12-08), service level with a mocked EVM backend: one EVM claim
//! lands the configured notes in the p00l, bound to the signed `to` by their digest and sealed to
//! the faucet's key; the faucet checks them note for note, reserves them with the claim under
//! their own daily caps, and refuses every way of getting more, other notes, or notes unbound.
#![cfg(feature = "server")]

use p00r_faucet::pow::Params;
use p00r_faucet::proto::{self, Kind};
use p00r_faucet::server::app::{App, AppConfig, BackendSpec, TicketState};
use p00r_faucet::server::config::Role;
use p00r_faucet::server::invite::{Data, Store, invite_tag};
use p00r_faucet::server::ledger::Amount;
use p00r_faucet::server::p00l::{self, CT_LEN, Gift, Note};
use p00r_faucet::server::payout::MockPayout;
use p00r_faucet::sig::{LocalKey, eip191_hash, fmt_address, parse_address};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PEPPER: [u8; 32] = [7; 32];
const TINY: Params = Params { m_kib: 64, t: 1, p: 1, difficulty: 4 };
const ID: &str = "gift-faucet";
const UA: &str = "uregtest1mockaddress";

/// The gift proposed for box C: 0.01 tzZEC to spend plus two 0.0009 tzZEC fee notes, 25 pUSD,
/// 0.0005 pBTC and 0.015 pETH. Caps: two claims a day of tzZEC, more of the rest.
fn gift() -> Gift {
    let roles = [("light".to_string(), Role { zec: 1, evm: 1, ..Default::default() }), ("lp".to_string(), Role { zec: 10, evm: 1, ..Default::default() })].into();
    let g = Gift::parse(
        &json!({"pool": "0x00000000000000000000000000000000000000aa", "roles": ["light"], "assets": [
            {"id": 1, "symbol": "tzZEC", "token": "0x0000000000000000000000000000000000000001", "decimals": 8, "notes": ["1000000", "90000", "90000"], "daily_cap": "2360000"},
            {"id": 2, "symbol": "pUSD", "token": "0x0000000000000000000000000000000000000002", "decimals": 6, "notes": ["25000000"], "daily_cap": "2500000000"},
            {"id": 3, "symbol": "pBTC", "token": "0x0000000000000000000000000000000000000003", "decimals": 8, "notes": ["50000"], "daily_cap": "5000000"},
            {"id": 4, "symbol": "pETH", "token": "0x0000000000000000000000000000000000000004", "decimals": 18, "notes": ["15000000000000000"], "daily_cap": "1500000000000000000"}]}),
        &roles,
    )
    .unwrap();
    g.check_roles(&roles).unwrap();
    g
}

struct Setup {
    app: Arc<App>,
    items: Arc<Mutex<Vec<Vec<Amount>>>>,
    notes: Arc<Mutex<Vec<Vec<Note>>>>,
}

fn setup(light: &[&LocalKey], lp: &[&LocalKey], with_gift: bool) -> Setup {
    let mut d = Data::default();
    for k in light {
        d.approve(invite_tag(&PEPPER, &k.address), "light", None, 10_000).unwrap();
    }
    for k in lp {
        d.approve(invite_tag(&PEPPER, &k.address), "lp", None, 10_000).unwrap();
    }
    let cfg = AppConfig {
        faucet_id: ID.into(),
        pow: TINY,
        challenge_ttl: Duration::from_secs(600),
        verify_threads: 2,
        verify_queue: 64,
        max_pending: 64,
        burst: 10,
        per_hour: 60,
        ledger_path: None,
        balance_refresh: Duration::from_secs(1),
        roles: [("light".to_string(), Role { zec: 1, evm: 1, ..Default::default() }), ("lp".to_string(), Role { zec: 10, evm: 1, ..Default::default() })].into(),
        run_end: None,
    };
    let g = gift();
    let evm = MockPayout::new(
        Kind::Evm,
        vec![Amount { currency: "ETH".into(), value: 2 * 10u128.pow(15), fee_reserve: 10u128.pow(15) }, Amount { currency: "tzZEC".into(), value: 10_000_000, fee_reserve: 0 }],
        1u128 << 100,
        Arc::new(|s: &str| parse_address(s).is_ok()),
    )
    .with_p00l(&g, 1u128 << 100);
    let zec = MockPayout::new(Kind::Zec, vec![Amount { currency: "ZEC".into(), value: 10_000_000, fee_reserve: 10_000 }], 1u128 << 60, Arc::new(|s: &str| s.starts_with("uregtest1")));
    let (items, notes) = (evm.paid_items.clone(), evm.paid_notes.clone());
    let backends = vec![
        BackendSpec { backend: Box::new(zec), per_key_per_day: 1, caps: vec![("ZEC".into(), 10u128.pow(12))] },
        BackendSpec { backend: Box::new(evm), per_key_per_day: 1, caps: vec![("ETH".into(), 10u128.pow(20)), ("tzZEC".into(), 10u128.pow(12))] },
    ];
    let app = App::start_with_p00l(cfg, PEPPER, Store::memory(d), backends, with_gift.then_some((g, 84532)));
    let t = Instant::now();
    while app.ledger().lock().unwrap().balance("ETH").is_none() || (with_gift && app.ledger().lock().unwrap().balance("p00l:pETH").is_none()) {
        assert!(t.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(10));
    }
    Setup { app, items, notes }
}

fn post(app: &App, path: &str, v: Value) -> (u16, Value) {
    app.handle("POST", path, v.to_string().as_bytes())
}

fn challenge(app: &App, key: &LocalKey, kind: Kind) -> Value {
    let (ts, rid) = (proto::now_unix(), proto::random_rid());
    let msg = proto::challenge_message(ID, kind, &fmt_address(&key.address), ts, &rid);
    let s = key.sign_prehash(&eip191_hash(msg.as_bytes()));
    let (st, ch) = post(app, "/v1/challenge", json!({"kind": kind.as_str(), "key": fmt_address(&key.address), "ts": ts, "rid": rid, "sig": format!("0x{}", p00r_faucet::hex::encode(&s))}));
    assert_eq!(st, 200, "{ch}");
    ch
}

fn seal(field: &str, text: &str) -> String {
    let pk = p00r_faucet::seal::secret_from_pepper(&PEPPER, "faucet").public().clone();
    p00r_faucet::seal::seal_hex(&pk, &p00r_faucet::seal::context("faucet", ID, field), text).unwrap()
}

/// The tab's list for `plan` (`(asset, amount)`), each note's `p` and ciphertext made up.
fn notes_json(plan: &[(u32, u128)]) -> String {
    let notes: Vec<Value> = plan
        .iter()
        .enumerate()
        .map(|(i, (a, n))| json!({"asset": a, "amount": n.to_string(), "p": format!("0x{}", p00r_faucet::hex::encode(&[i as u8 + 1; 32])), "ct": format!("0x{}", p00r_faucet::hex::encode(&[0x5a; CT_LEN]))}))
        .collect();
    json!({"v": 1, "notes": notes}).to_string()
}

/// A claim: `to` signed as given, `p00l` (if any) sealed as `p00l_sealed`.
fn claim(app: &App, key: &LocalKey, kind: Kind, to: &str, p00l: Option<&str>) -> (u16, Value) {
    let ch = challenge(app, key, kind);
    let (id, seed) = (ch["id"].as_str().unwrap(), ch["seed"].as_str().unwrap());
    let seed_b: [u8; 32] = p00r_faucet::hex::decode_fixed(seed).unwrap();
    let nonce = p00r_faucet::pow::solve(TINY, &seed_b, 1 << 20, None).unwrap();
    let msg = proto::claim_message(ID, id, seed, nonce, kind, to);
    let s = key.sign_prehash(&eip191_hash(msg.as_bytes()));
    let mut body = json!({"id": id, "nonce": nonce, "to_sealed": seal("to", to), "sig": format!("0x{}", p00r_faucet::hex::encode(&s))});
    if let Some(p) = p00l {
        body["p00l_sealed"] = seal(p00l::FIELD, p).into();
    }
    assert!(body.to_string().len() < proto::MAX_CLAIM_BODY);
    post(app, "/v1/claim", body)
}

fn bound(key: &LocalKey, plain: &str) -> String {
    format!("{}{}{}", fmt_address(&key.address), p00l::TO_MARK, p00r_faucet::hex::encode(&p00l::digest(plain)))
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

#[test]
fn a_claim_lands_the_notes_with_the_coins() {
    let k = LocalKey::generate();
    let s = setup(&[&k], &[], true);
    let info = s.app.handle("GET", "/v1/info", b"").1;
    assert_eq!(info["p00l"]["chain_id"], 84532);
    assert_eq!(info["p00l"]["roles"], json!(["light"]));
    assert_eq!(info["p00l"]["notes"].as_array().unwrap().len(), 6);
    let plain = notes_json(&gift().plan());
    let (st, r) = claim(&s.app, &k, Kind::Evm, &bound(&k, &plain), Some(&plain));
    assert_eq!(st, 202, "{r}");
    assert!(matches!(wait(&s.app, r["ticket"].as_str().unwrap()), TicketState::Sent(_)));
    // One payout: the coins and the gift together, reserved together.
    let items = s.items.lock().unwrap();
    let cur: Vec<&str> = items[0].iter().map(|a| a.currency.as_str()).collect();
    assert_eq!(cur, ["ETH", "tzZEC", "p00l:tzZEC", "p00l:pUSD", "p00l:pBTC", "p00l:pETH"]);
    assert_eq!(items[0][2].value, 1_180_000);
    let notes = s.notes.lock().unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0].iter().map(|n| (n.asset, n.amount)).collect::<Vec<_>>(), gift().plan());
    assert_eq!(notes[0][5].p, [6; 32]);
    let l = s.app.ledger().lock().unwrap();
    assert_eq!(l.snapshot("p00l:pUSD").spent, 25_000_000);
    assert_eq!(l.snapshot("p00l:tzZEC").spent, 1_180_000);
}

#[test]
fn a_claim_without_notes_is_todays_claim() {
    let k = LocalKey::generate();
    let s = setup(&[&k], &[], true);
    let (st, r) = claim(&s.app, &k, Kind::Evm, &fmt_address(&k.address), None);
    assert_eq!(st, 202, "{r}");
    assert!(matches!(wait(&s.app, r["ticket"].as_str().unwrap()), TicketState::Sent(_)));
    assert_eq!(s.items.lock().unwrap()[0].len(), 2);
    assert!(s.notes.lock().unwrap().is_empty());
    // One EVM claim a key a day, gift or not: a second is refused before any mining.
    assert_eq!(challenge_status(&s.app, &k), (429, "cap_reached".to_string()));
}

fn challenge_status(app: &App, key: &LocalKey) -> (u16, String) {
    let (ts, rid) = (proto::now_unix(), proto::random_rid());
    let msg = proto::challenge_message(ID, Kind::Evm, &fmt_address(&key.address), ts, &rid);
    let s = key.sign_prehash(&eip191_hash(msg.as_bytes()));
    let (st, v) = post(app, "/v1/challenge", json!({"kind": "evm", "key": fmt_address(&key.address), "ts": ts, "rid": rid, "sig": format!("0x{}", p00r_faucet::hex::encode(&s))}));
    (st, v["error"].as_str().unwrap_or("").to_string())
}

#[test]
fn notes_unbound_altered_or_not_offered_are_refused() {
    let keys: Vec<LocalKey> = (0..8).map(|_| LocalKey::generate()).collect();
    let lp = LocalKey::generate();
    let s = setup(&keys.iter().collect::<Vec<_>>(), &[&lp], true);
    let plan = gift().plan();
    let plain = notes_json(&plan);
    let code = |r: (u16, Value)| (r.0, r.1["error"].as_str().unwrap_or("").to_string());
    // Sealed notes with no digest in the signed `to`.
    assert_eq!(code(claim(&s.app, &keys[0], Kind::Evm, &fmt_address(&keys[0].address), Some(&plain))), (400, "unbound_p00l".into()));
    // A digest with no notes, and notes that are not the digest's.
    assert_eq!(code(claim(&s.app, &keys[1], Kind::Evm, &bound(&keys[1], &plain), None)), (400, "bad_p00l".into()));
    let other = notes_json(&plan).replace("\"p\":\"0x01", "\"p\":\"0x02");
    assert_eq!(code(claim(&s.app, &keys[2], Kind::Evm, &bound(&keys[2], &plain), Some(&other))), (400, "p00l_digest".into()));
    // More than the faucet gives: another amount, one note more.
    let mut more = plan.clone();
    more[3].1 += 1;
    let p = notes_json(&more);
    assert_eq!(code(claim(&s.app, &keys[3], Kind::Evm, &bound(&keys[3], &p), Some(&p))), (400, "p00l_mismatch".into()));
    let mut extra = plan.clone();
    extra.push((2, 25_000_000));
    let p = notes_json(&extra);
    assert_eq!(code(claim(&s.app, &keys[4], Kind::Evm, &bound(&keys[4], &p), Some(&p))), (400, "p00l_mismatch".into()));
    // A box for another field (the address's) does not open as the notes.
    let ch = challenge(&s.app, &keys[5], Kind::Evm);
    let to = bound(&keys[5], &plain);
    let (id, seed) = (ch["id"].as_str().unwrap(), ch["seed"].as_str().unwrap());
    let nonce = p00r_faucet::pow::solve(TINY, &p00r_faucet::hex::decode_fixed(seed).unwrap(), 1 << 20, None).unwrap();
    let sig = keys[5].sign_prehash(&eip191_hash(proto::claim_message(ID, id, seed, nonce, Kind::Evm, &to).as_bytes()));
    let body = json!({"id": id, "nonce": nonce, "to_sealed": seal("to", &to), "p00l_sealed": seal("to", &plain), "sig": format!("0x{}", p00r_faucet::hex::encode(&sig))});
    assert_eq!(code(post(&s.app, "/v1/claim", body)), (400, "bad_seal".into()));
    // A role the gift does not name, and the ZEC kind.
    assert_eq!(code(claim(&s.app, &lp, Kind::Evm, &bound(&lp, &plain), Some(&plain))), (403, "p00l_not_offered".into()));
    let zto = format!("{UA}{}{}", p00l::TO_MARK, p00r_faucet::hex::encode(&p00l::digest(&plain)));
    assert_eq!(code(claim(&s.app, &keys[6], Kind::Zec, &zto, Some(&plain))), (400, "bad_p00l".into()));
    // Nothing was paid by any of them.
    assert!(s.notes.lock().unwrap().is_empty());
    assert_eq!(s.app.ledger().lock().unwrap().snapshot("p00l:tzZEC").spent, 0);
    // The faucet without a gift refuses notes.
    let k = LocalKey::generate();
    let bare = setup(&[&k], &[], false);
    assert!(bare.app.handle("GET", "/v1/info", b"").1.get("p00l").is_none());
    assert_eq!(code(claim(&bare.app, &k, Kind::Evm, &bound(&k, &plain), Some(&plain))), (400, "p00l_not_offered".into()));
}

#[test]
fn the_gift_has_its_own_daily_cap() {
    // tzZEC's cap is two gifts (2 x 0.0118): the third claim is refused before any mining.
    let keys: Vec<LocalKey> = (0..3).map(|_| LocalKey::generate()).collect();
    let s = setup(&keys.iter().collect::<Vec<_>>(), &[], true);
    let plain = notes_json(&gift().plan());
    for k in &keys[..2] {
        let (st, r) = claim(&s.app, k, Kind::Evm, &bound(k, &plain), Some(&plain));
        assert_eq!(st, 202, "{r}");
        assert!(matches!(wait(&s.app, r["ticket"].as_str().unwrap()), TicketState::Sent(_)));
    }
    let (st, r) = claim(&s.app, &keys[2], Kind::Evm, &bound(&keys[2], &plain), Some(&plain));
    assert_eq!((st, r["error"].as_str()), (429, Some("daily_cap_reached")), "{r}");
    // Today's claim without the gift still pays.
    let (st, r) = claim(&s.app, &keys[2], Kind::Evm, &fmt_address(&keys[2].address), None);
    assert_eq!(st, 202, "{r}");
    assert_eq!(s.notes.lock().unwrap().len(), 2);
}
