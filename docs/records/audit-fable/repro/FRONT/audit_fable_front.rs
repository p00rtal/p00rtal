//! audit-fable, area FRONT. Runs against a private copy of crates/p00r-worker/src/fronters.rs
//! (the worker is a binary crate: its modules cannot be linked from tests/). Stage: private
//! testnet; no network, no chain.
//!
//!   cd JOBTMP/audit-front && cargo test --offline -j2 --test audit_fable_front -- --nocapture --test-threads=1
//!
//! Tests named `finding_*` demonstrate an issue on current code (they pass and print what they
//! saw); tests named `holds_*` are attacks that the code refuses.
use alloy_primitives::{Address, B256, Bytes, U256};
use audit_front::fronters::{FronterSet, QUOTE_MAX_TTL, Quote, best, live, store};
use k256::ecdsa::SigningKey;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

const CHAIN: u64 = 84_532;
const NOW: u64 = 1_800_000_000;

fn escrow() -> Address {
    Address::repeat_byte(0xE5)
}

struct Key {
    sk: SigningKey,
    address: Address,
}

fn key(n: u64) -> Key {
    let mut b = [0x11u8; 32];
    b[24..].copy_from_slice(&n.to_be_bytes());
    let sk = SigningKey::from_slice(&b).unwrap();
    let address = audit_front::evmkey::address_of(sk.verifying_key());
    Key { sk, address }
}

/// r ‖ s ‖ v (27/28), low s: what src/ticket.rs `sign` gives.
fn sign(k: &Key, h: B256) -> Vec<u8> {
    let (sig, rid) = k.sk.sign_prehash_recoverable(h.as_slice()).unwrap();
    let mut out = sig.to_bytes().to_vec();
    out.push(27 + rid.to_byte());
    out
}

fn quote(k: &Key, tiers: &[(&str, u32)], max_zat: u64, expires: u64) -> Quote {
    let mut q = Quote { chain: CHAIN, escrow: escrow(), fronter: k.address, tiers: tiers.iter().map(|(a, b)| (a.to_string(), *b)).collect(), max_zat, expires, sig: Bytes::new() };
    q.sig = sign(k, q.digest()).into();
    q
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("audit-fable-front-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// crates/p00r-worker/src/intentapi.rs `submit_quote` (lines 1706-1721), the same checks in the
/// same order, on the endpoint's chain time `now`.
fn submit_quote(dir: &Path, set: &FronterSet, v: &Value, now: u64) -> Result<(), &'static str> {
    let q = Quote::from_json(v).map_err(|_| "bad_message")?;
    if q.chain != CHAIN || q.escrow != escrow() {
        return Err("wrong_deployment");
    }
    q.verify().map_err(|e| if e.to_string().contains("signature") { "bad_signature" } else { "bad_message" })?;
    if !set.admits(q.fronter) {
        return Err("not_our_executor");
    }
    if q.expires <= now + 60 || q.expires > now + QUOTE_MAX_TTL {
        return Err("outside_window");
    }
    store(dir, &q).map_err(|_| "stale")
}

// ------------------------------------------------------------------ findings

/// F-FRONT-01: with `any`, a quote from a fresh key at 0 bps wins every pick for the `final`
/// tier; the offer then names it alone. Nothing binds a quote to an executor either: the same
/// signed quote is taken by a second executor of the deployment.
#[test]
fn finding_01_a_free_quote_takes_every_final_offer() {
    let (d1, d2) = (tmp("grief-a"), tmp("grief-b"));
    let house = key(1);
    let sybil = key(2);
    let set = FronterSet::from_vars(Some("any"), Some(&house.address.to_string())).unwrap();
    submit_quote(&d1, &set, &quote(&house, &[("0", 111), ("final", 39)], 10_000_000, NOW + 300).to_json(), NOW).unwrap();
    let s = quote(&sybil, &[("0", 0), ("final", 0)], u64::MAX, NOW + 900);
    submit_quote(&d1, &set, &s.to_json(), NOW).unwrap();
    let qs = live(&d1, CHAIN, escrow(), NOW, &set);
    let (f, bps, min_out) = best(&qs, "final", 1_000_000, NOW, 60, 500).unwrap();
    println!("F-FRONT-01 final pick: fronter {f} at {bps} bps, minOut {min_out} (house {} quoted 39)", house.address);
    assert_eq!(f, sybil.address, "the 0-bps quote of an unknown key wins");
    // the early tier is protected (no consent: stripped), the final tier is not
    assert_eq!(best(&qs, "0", 1_000_000, NOW, 60, 500).unwrap().0, house.address);
    // the same bytes, replayed by anyone to another executor of the same deployment
    let other_executor = FronterSet::from_vars(Some("any"), None).unwrap();
    let house_q = quote(&house, &[("final", 39)], 10_000_000, NOW + 300).to_json();
    assert_eq!(submit_quote(&d2, &other_executor, &house_q, NOW), Ok(()));
    println!("F-FRONT-01 replay: the house fronter's quote was stored by a second executor it never posted to");
    for d in [d1, d2] {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// F-FRONT-02: with `any`, each fresh key adds one file that is never removed; every GET reads
/// and parses all of them, and verifies and returns every live one.
#[test]
fn finding_02_the_quote_store_grows_without_bound() {
    let dir = tmp("grow");
    let set = FronterSet::from_vars(Some("any"), None).unwrap();
    let n = 3_000u64;
    for i in 0..n {
        submit_quote(&dir, &set, &quote(&key(1_000 + i), &[("final", 1)], 1, NOW + 900).to_json(), NOW).unwrap();
    }
    let files = || std::fs::read_dir(&dir).unwrap().count();
    assert_eq!(files() as u64, n);
    let t = std::time::Instant::now();
    let served = live(&dir, CHAIN, escrow(), NOW, &set);
    let live_ms = t.elapsed().as_millis();
    let body = json!({"quotes": served.iter().map(|q| q.to_json()).collect::<Vec<_>>(), "now": NOW}).to_string();
    assert_eq!(served.len() as u64, n);
    // an hour later: nothing is live, nothing was removed, every file is still read on each GET
    let t = std::time::Instant::now();
    let later = live(&dir, CHAIN, escrow(), NOW + 3_600, &set);
    let dead_ms = t.elapsed().as_millis();
    assert!(later.is_empty());
    assert_eq!(files() as u64, n, "expired quotes are never pruned");
    println!("F-FRONT-02 {n} quotes from fresh keys: {} files; one GET while live: {live_ms} ms, {} bytes of JSON; one GET after all expired: {dead_ms} ms, files still {}", n, body.len(), files());
    let _ = std::fs::remove_dir_all(dir);
}

/// F-FRONT-04: both ends of the advertised FRONT_QUOTE_TTL range (60-900 s) are refused by the
/// endpoint the fronter posts to: 60 always, 900 whenever the endpoint's chain view is a block
/// behind the fronter's.
#[test]
fn finding_04_the_ttl_range_ends_are_refused() {
    let dir = tmp("ttl");
    let house = key(1);
    let set = FronterSet::from_vars(None, Some(&house.address.to_string())).unwrap();
    let post = |ttl: u64, fronter_now: u64, endpoint_now: u64| submit_quote(&dir, &set, &quote(&house, &[("final", 39)], 10_000_000, fronter_now + ttl).to_json(), endpoint_now);
    let r60 = post(60, NOW, NOW);
    let r60_late = post(60, NOW, NOW + 2);
    let r900_behind = post(900, NOW, NOW - 2); // the endpoint's RPC one L2 block behind
    let r900_same = post(900, NOW, NOW);
    println!("F-FRONT-04 TTL 60: {r60:?} / 2 s later {r60_late:?}; TTL 900: endpoint 2 s behind {r900_behind:?}, same block {r900_same:?}");
    assert_eq!(r60, Err("outside_window"));
    assert_eq!(r60_late, Err("outside_window"));
    assert_eq!(r900_behind, Err("outside_window"));
    assert_eq!(r900_same, Ok(()));
    // written to the folder instead (the house's own box): a 60 s quote is live but no visitor
    // can pick it one second later (lead 60 s)
    let d2 = tmp("ttl-local");
    let q = quote(&house, &[("final", 39)], 10_000_000, NOW + 60);
    store(&d2, &q).unwrap();
    let qs = live(&d2, CHAIN, escrow(), NOW + 1, &set);
    assert_eq!(qs.len(), 1);
    assert_eq!(best(&qs, "final", 1_000_000, NOW + 1, 60, 500), None);
    println!("F-FRONT-04 TTL 60 in the folder: served, never picked 1 s after signing");
    for d in [dir, d2] {
        let _ = std::fs::remove_dir_all(d);
    }
}

// ------------------------------------------------------------------ attacks refused

#[test]
fn holds_q1_signature_forms() {
    let k = key(7);
    let q = quote(&k, &[("0", 111), ("final", 39)], 10_000_000, NOW + 600);
    q.verify().unwrap();
    // v 0/1 instead of 27/28: the same signer, the same quote (no second identity)
    let mut v01 = q.clone();
    let mut s = v01.sig.to_vec();
    s[64] -= 27;
    v01.sig = s.into();
    v01.verify().unwrap();
    assert_eq!(v01.digest(), q.digest());
    // high-s twin (s' = n - s, v flipped): refused
    let n = U256::from_be_slice(&alloy_primitives::hex!("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"));
    let mut hi = q.sig.to_vec();
    let s_val = U256::from_be_slice(&hi[32..64]);
    hi[32..64].copy_from_slice(&(n - s_val).to_be_bytes::<32>());
    hi[64] = if hi[64] == 27 { 28 } else { 27 };
    let mut m = q.clone();
    m.sig = hi.into();
    assert!(m.verify().is_err(), "the malleable twin is refused");
    // other v, other lengths
    for bad in [vec![0u8; 0], q.sig[..64].to_vec(), [q.sig.to_vec(), vec![0]].concat()] {
        let mut m = q.clone();
        m.sig = bad.into();
        assert!(m.verify().is_err());
    }
    let mut m = q.clone();
    let mut s = m.sig.to_vec();
    s[64] = 29;
    m.sig = s.into();
    assert!(m.verify().is_err());
    // every signed field, and a tier added or removed
    let mut m = q.clone();
    m.tiers.insert("3".into(), 1);
    assert!(m.verify().is_err());
    let mut m = q.clone();
    m.tiers.remove("0");
    assert!(m.verify().is_err());
    let mut m = q.clone();
    m.fronter = key(8).address;
    assert!(m.verify().is_err());
}

#[test]
fn holds_q1_json_forms() {
    let k = key(7);
    let q = quote(&k, &[("0", 111), ("final", 39)], 10_000_000, NOW + 600);
    let base = q.to_json();
    let with = |f: &dyn Fn(&mut Value)| {
        let mut v = base.clone();
        f(&mut v);
        Quote::from_json(&v).and_then(|q| q.verify().map(|_| q))
    };
    // numbers as numbers: the same quote
    assert_eq!(with(&|v| v["message"]["chain"] = json!(CHAIN)).unwrap(), q);
    // "+84532" parses as 84532 in Rust: two JSON texts, one quote, one digest (harmless)
    assert_eq!(with(&|v| v["message"]["chain"] = json!("+84532")).unwrap().digest(), q.digest());
    // lower-case and upper-case addresses: the same quote
    assert_eq!(with(&|v| v["message"]["fronter"] = json!(k.address.to_string().to_lowercase())).unwrap(), q);
    // refused shapes
    for (what, f) in [
        ("float chain", Box::new(|v: &mut Value| v["message"]["chain"] = json!(84532.0)) as Box<dyn Fn(&mut Value)>),
        ("hex chain", Box::new(|v: &mut Value| v["message"]["chain"] = json!("0x14a34"))),
        ("negative expires", Box::new(|v: &mut Value| v["message"]["expires"] = json!(-1))),
        ("u64 overflow", Box::new(|v: &mut Value| v["message"]["maxZat"] = json!("18446744073709551616"))),
        ("tier as string", Box::new(|v: &mut Value| v["message"]["tiers"]["final"] = json!("39"))),
        ("tier float", Box::new(|v: &mut Value| v["message"]["tiers"]["final"] = json!(39.5))),
        ("tier negative", Box::new(|v: &mut Value| v["message"]["tiers"]["final"] = json!(-1))),
        ("tier 10000", Box::new(|v: &mut Value| v["message"]["tiers"]["final"] = json!(10_000))),
        ("tier huge", Box::new(|v: &mut Value| v["message"]["tiers"]["final"] = json!(4_294_967_296u64 + 39))),
        ("unknown field", Box::new(|v: &mut Value| v["message"]["executor"] = json!("0x00"))),
        ("extra tier 2", Box::new(|v: &mut Value| v["message"]["tiers"]["2"] = json!(1))),
        ("tier -1", Box::new(|v: &mut Value| v["message"]["tiers"]["-1"] = json!(1))),
        ("tier 'final '", Box::new(|v: &mut Value| v["message"]["tiers"]["final "] = json!(1))),
        ("tier 01", Box::new(|v: &mut Value| v["message"]["tiers"]["01"] = json!(1))),
        ("tier 1000", Box::new(|v: &mut Value| v["message"]["tiers"]["1000"] = json!(1))),
        ("tier arabic-indic digit", Box::new(|v: &mut Value| v["message"]["tiers"]["\u{0663}"] = json!(1))),
        ("tier FINAL", Box::new(|v: &mut Value| v["message"]["tiers"]["FINAL"] = json!(1))),
        ("v 2", Box::new(|v: &mut Value| v["v"] = json!(2))),
    ] {
        assert!(with(&*f).is_err(), "{what} must be refused");
    }
    // a duplicate key: serde_json keeps the last; the signature decides (here: refused)
    let text = base.to_string().replace("\"final\":39", "\"final\":39,\"final\":1");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert!(Quote::from_json(&v).unwrap().verify().is_err());
    // a signed tier above Cap A (up to 9999) is well formed and stored; the pick skips it
    let dear = quote(&k, &[("final", 9_999)], 10_000_000, NOW + 600);
    dear.verify().unwrap();
    assert_eq!(best(&[dear], "final", 1_000_000, NOW, 60, 500), None);
}

#[test]
fn holds_q5_no_rollback_no_cross_deployment() {
    let dir = tmp("rollback");
    let k = key(9);
    let set = FronterSet::from_vars(Some(&k.address.to_string()), None).unwrap();
    let cheap_old = quote(&k, &[("final", 5)], 10_000_000, NOW + 300);
    let dear_new = quote(&k, &[("final", 60)], 10_000_000, NOW + 600);
    submit_quote(&dir, &set, &cheap_old.to_json(), NOW).unwrap();
    submit_quote(&dir, &set, &dear_new.to_json(), NOW + 10).unwrap();
    assert_eq!(submit_quote(&dir, &set, &cheap_old.to_json(), NOW + 20), Err("stale"), "the older, cheaper quote cannot be put back");
    // another chain or escrow never reaches the store
    let mut other = quote(&k, &[("final", 1)], 10_000_000, NOW + 900);
    other.chain = 421_614;
    other.sig = sign(&k, other.digest()).into();
    assert_eq!(submit_quote(&dir, &set, &other.to_json(), NOW), Err("wrong_deployment"));
    assert_eq!(live(&dir, CHAIN, escrow(), NOW + 20, &set)[0].tiers["final"], 60);
    // the file name comes from the recovered-and-checked address only
    let names: Vec<String> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    assert_eq!(names, vec![format!("{}.json", k.address.to_string().to_lowercase())]);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn holds_q3_the_set_never_consents_through_any() {
    let a = key(21).address;
    let b = key(22).address;
    for (fronters, fronter) in [
        (Some("any"), None),
        (Some(" ANY , any,,Any "), None),
        (Some("any"), Some("0x0000000000000000000000000000000000000000")),
        (Some("any,"), Some("  ")),
    ] {
        let s = FronterSet::from_vars(fronters, fronter).unwrap();
        assert!(s.any && s.listed.is_empty() && s.admits(a) && !s.consents(a) && !s.consents(Address::ZERO) && !s.admits(Address::ZERO), "{fronters:?} {fronter:?}");
    }
    // listed + any: only the listed one is consented to, whatever the case or the duplicates
    let list = format!("any,{},{},{}", a.to_string().to_lowercase(), a.to_string().to_uppercase().replace("0X", "0x"), a);
    let s = FronterSet::from_vars(Some(&list), None).unwrap();
    assert_eq!(s.listed, vec![a]);
    assert!(s.consents(a) && !s.consents(b) && s.admits(b));
    // `any` is not an address, the zero address is refused in the list, INTENT_FRONTER=any is refused
    assert!(FronterSet::from_vars(Some("0x0000000000000000000000000000000000000000"), None).is_err());
    assert!(FronterSet::from_vars(None, Some("any")).is_err());
    assert!(FronterSet::from_vars(Some("anyone"), None).is_err());
    // served: a quote of a fronter admitted through `any` keeps `final` only
    let k = key(22);
    let q = quote(&k, &[("0", 1), ("1", 1), ("3", 1), ("final", 1)], 1, NOW + 600);
    let served = q.served(&s).unwrap();
    assert_eq!(served.tiers.keys().cloned().collect::<Vec<_>>(), vec!["final"]);
    assert!(quote(&k, &[("0", 1)], 1, NOW + 600).served(&s).is_none());
}

/// F-FRONT-03 (worker side): what the endpoint serves for a fronter without early consent is
/// the quote with its early tiers cut, under the signature made over all tiers: nobody
/// downstream can check it. The clients check no signature at all (web/app/audit_fable_front_pick.mjs).
#[test]
fn finding_03_a_served_quote_cannot_be_verified_by_its_reader() {
    let k = key(31);
    let set = FronterSet::from_vars(Some("any"), None).unwrap();
    let q = quote(&k, &[("0", 60), ("final", 20)], 10_000_000, NOW + 600);
    q.verify().unwrap();
    let served = Quote::from_json(&q.served(&set).unwrap().to_json()).unwrap();
    println!("F-FRONT-03 served tiers {:?}; verify: {:?}", served.tiers, served.verify().map_err(|e| e.to_string()));
    assert!(served.verify().is_err(), "the served form does not carry a checkable signature");
}
