//! End-to-end flows without a network: real Ironwood transactions (Halo2-proven) carrying
//! applications, scanned by the IVK-only scanner from a fixture light server; the onion form's
//! POST endpoint over HTTP; approval into the faucet's invite store.

use p00r_faucet::server::invite::{Store, invite_tag, parse_slots};
use p00r_faucet::sig::LocalKey;
use p00r_signup::chain::{self, Coin, Ivk, Net, TKey};
use p00r_signup::format::{Application, Private, Role, fmt_code};
use p00r_signup::lwd::{CAction, CBlock, CTx};
use p00r_signup::queue::{Queue, id_of};
use p00r_signup::scan::{Scanner, Source};
use std::collections::BTreeMap;
use std::path::PathBuf;
use zcash_primitives::transaction::Transaction;

const ID: &str = "flow-test";
const NOW: u64 = 1_800_000_000;

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("p00r-signup-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    d
}

fn app(seal_pk: &[u8; 33], role: Role, contact: &str, code: Option<[u8; 16]>) -> (LocalKey, Application) {
    let k = LocalKey::generate();
    let p = Private { reply: chain::new_intake_key().2, code, contact: contact.into() };
    let a = Application::build(ID, seal_pk, k.address, role, &p, NOW as u32, 1, &|h| Ok(k.sign_prehash(h))).unwrap();
    (k, a)
}

// ---- the scanner on real Ironwood outputs ----

struct Fixture {
    blocks: Vec<CBlock>,
    txs: BTreeMap<[u8; 32], (Vec<u8>, u64)>,
    fetched: std::cell::RefCell<Vec<[u8; 32]>>,
}

impl Source for Fixture {
    fn tip(&self) -> anyhow::Result<u64> {
        Ok(self.blocks.last().unwrap().height)
    }
    fn blocks(&self, start: u64, end: u64) -> anyhow::Result<Vec<CBlock>> {
        Ok(self.blocks.iter().filter(|b| b.height >= start && b.height <= end).cloned().collect())
    }
    fn tx(&self, txid: &[u8; 32]) -> anyhow::Result<(Vec<u8>, u64)> {
        self.fetched.borrow_mut().push(*txid);
        self.txs.get(txid).cloned().ok_or_else(|| anyhow::anyhow!("unknown tx"))
    }
}

/// The compact form of a transaction, as lightwalletd serves it.
fn compact(index: u64, raw: &[u8], net: &Net, height: u64) -> CTx {
    let tx = chain::parse_tx(net, raw, height, None).unwrap();
    let mut t = CTx { index, txid: *tx.txid().as_ref(), orchard: vec![], ironwood: vec![] };
    for a in tx.ironwood_bundle().map(|b| b.actions().iter().collect::<Vec<_>>()).unwrap_or_default() {
        let e = a.encrypted_note();
        t.ironwood.push(CAction { nf: a.nullifier().to_bytes(), cmx: a.cmx().to_bytes(), epk: e.epk_bytes, ct: e.enc_ciphertext.0[..52].try_into().unwrap() });
    }
    t
}

fn text_memo(s: &str) -> [u8; 512] {
    let mut m = [0u8; 512];
    m[..s.len()].copy_from_slice(s.as_bytes());
    m
}

/// Builds and proves real transactions (a few seconds each with optimized dependencies).
#[test]
fn scanner_finds_applications_in_real_ironwood_outputs() {
    let net = Net::parse("regtest").unwrap();
    let dir = tmp("scan");
    let (_, ivk_bytes, intake_raw) = chain::new_intake_key();
    let ivk = Ivk::from_bytes(&ivk_bytes).unwrap();
    let intake = orchard::Address::from_raw_address_bytes(&intake_raw).unwrap();
    let (seal_sk, seal_pk) = p00r_signup::seal::generate();
    let payer = TKey::from_secret(secp256k1::SecretKey::from_secret_bytes([7; 32]).unwrap());
    let coin = |i: u8| vec![Coin { txid: [i; 32], n: 0, value: 100_000_000 }];
    let anchor = orchard::Anchor::empty_tree();

    // 1. Binary (0xFF) memo, as our CLI sends it.
    let (k1, a1) = app(&seal_pk, Role::Light, "session 05abcdef", None);
    let t1 = chain::build_memo_tx(&net, &payer, &coin(1), intake, 10_000, &a1.to_memo().unwrap(), anchor, 200, 240).unwrap();
    // 2. Text memo with a Zingo-style "Reply to" suffix, as pasted into Zingo.
    let (k2, a2) = app(&seal_pk, Role::Lp, "", None);
    let t2 = chain::build_memo_tx(&net, &payer, &coin(2), intake, 10_000, &text_memo(&format!("{}\nReply to: \nutest1…", a2.to_text())), anchor, 200, 240).unwrap();
    // 3. A decoy: someone else's payment in the same block (not to the intake).
    let other = orchard::Address::from_raw_address_bytes(&chain::new_intake_key().2).unwrap();
    let t3 = chain::build_memo_tx(&net, &payer, &coin(3), other, 10_000, &[0; 512], anchor, 200, 240).unwrap();
    // 4. A payment to the intake with an unrelated memo, and 5. a forged application.
    let t4 = chain::build_memo_tx(&net, &payer, &coin(4), intake, 10_000, &text_memo("thanks!"), anchor, 201, 240).unwrap();
    let mut forged = a1.clone();
    forged.role = Role::Lp;
    let t5 = chain::build_memo_tx(&net, &payer, &coin(5), intake, 10_000, &forged.to_memo().unwrap(), anchor, 201, 240).unwrap();

    let mut txs = BTreeMap::new();
    let mut blocks = vec![];
    for (h, group) in [(200u64, vec![&t1, &t2, &t3]), (201, vec![&t4, &t5])] {
        let vtx: Vec<CTx> = group.iter().enumerate().map(|(i, s)| compact(i as u64, &s.raw, &net, h)).collect();
        for (s, c) in group.iter().zip(&vtx) {
            txs.insert(c.txid, (s.raw.clone(), h));
        }
        let prev = blocks.last().map(|b: &CBlock| b.hash.clone()).unwrap_or(vec![0; 32]);
        blocks.push(CBlock { height: h, hash: vec![h as u8; 32], prev_hash: prev, time: 0, vtx });
    }
    // Tip 204 with 3 confirmations: blocks 202-204 are empty.
    for h in 202..=204u64 {
        let prev = blocks.last().unwrap().hash.clone();
        blocks.push(CBlock { height: h, hash: vec![h as u8; 32], prev_hash: prev, time: 0, vtx: vec![] });
    }
    // The decrypted notes are Ironwood (V3) notes.
    let found = chain::decrypt_tx(&ivk, &Transaction::read(&t1.raw[..], chain::branch(&net, 200)).unwrap());
    assert_eq!((found.len(), found[0].pool, found[0].value), (1, "ironwood", 10_000));

    let fx = Fixture { blocks: blocks.clone(), txs: txs.clone(), fetched: Default::default() };
    let q = Queue::open(dir.join("queue.json"));
    let s = Scanner { net, signup_id: ID.into(), ivk: &ivk, queue: &q, cursor: dir.join("scan.json"), start_height: 200, confirmations: 3, decoys: 4, max_age: 30 * 86_400, pow_difficulty: 1, chunk: 1 };
    let st = s.pass(&[&fx], NOW, 1).unwrap();
    assert_eq!((st.blocks, st.hits, st.queued, st.refused, st.not_signups), (2, 4, 2, 1, 1));
    assert!(fx.fetched.borrow().contains(&compact(2, &t3.raw, &net, 200).txid), "the decoy was fetched too");
    let l = q.list().unwrap();
    assert_eq!(l.len(), 2);
    assert_eq!(l[&id_of(&k1.address)].via, "memo");
    let opened = p00r_signup::admin::open(&l[&id_of(&k1.address)], "x", &seal_sk).unwrap();
    // PQ-G11: a v1 memo application still works, and is shown as classical.
    assert_eq!(opened.kind, p00r_signup::seal::BoxKind::Classical);
    assert_eq!(opened.kind.label(), "classical (v1, ECIES on secp256k1)");
    assert_eq!(opened.private.unwrap().contact, "session 05abcdef");
    assert_eq!(l[&id_of(&k2.address)].application().unwrap().role, Role::Lp);

    // Rescan from the cursor: nothing new; a full rescan: duplicates only (dedup by key).
    assert_eq!(s.pass(&[&fx], NOW, 1).unwrap().blocks, 0);
    std::fs::remove_file(dir.join("scan.json")).unwrap();
    let st = s.pass(&[&fx], NOW, 1).unwrap();
    assert_eq!((st.queued, st.duplicates), (0, 2));

    // Cross-check: a second server that hides the sign-up stops the pass.
    let mut lying = blocks.clone();
    lying[0].vtx.remove(0);
    let liar = Fixture { blocks: lying, txs, fetched: Default::default() };
    std::fs::remove_file(dir.join("scan.json")).unwrap();
    let e = s.pass(&[&fx, &liar], NOW, 1).unwrap_err();
    assert!(e.to_string().contains("disagree"), "{e}");
    assert!(!dir.join("scan.json").exists(), "the cursor did not move");
    std::fs::remove_dir_all(dir).unwrap();
}

// ---- the onion form backend ----

#[test]
fn post_endpoint() {
    let dir = tmp("http");
    let (_, seal_pk) = p00r_signup::seal::generate();
    let mut a = p00r_signup::http::App::with(ID.into(), Queue::open(dir.join("queue.json")), "<!doctype html><form></form>".into());
    a.pow_difficulty = 1;
    a.now = Box::new(|| NOW);
    let app = std::sync::Arc::new(a);
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    let a2 = app.clone();
    std::thread::spawn(move || p00r_signup::http::serve(a2, server, 2));
    let base = format!("http://127.0.0.1:{port}");
    let agent: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
    let post_form = |body: String| {
        let mut r = agent.post(&format!("{base}/v1/apply")).header("content-type", "application/x-www-form-urlencoded").send(body).unwrap();
        (r.status().as_u16(), r.body_mut().read_to_string().unwrap())
    };
    let (_, a1) = app_tuple(&seal_pk);
    let (st, body) = post_form(format!("application={}", a1.to_text()));
    assert_eq!(st, 200, "{body}");
    assert!(body.contains("code: new") && body.contains("<p>"), "HTML reply for forms");
    let (st, body) = post_form(format!("application={}", a1.to_text()));
    assert!(st == 200 && body.contains("duplicate"));
    // JSON, same validation: a tampered application is refused.
    let mut bad = a1.clone();
    bad.role = Role::Lp;
    let mut r = agent.post(&format!("{base}/v1/apply")).header("content-type", "application/json").send(serde_json::json!({"application": bad.to_text()}).to_string()).unwrap();
    assert_eq!(r.status().as_u16(), 400);
    assert_eq!(r.body_mut().read_to_string().unwrap(), r#"{"error":"bad_signature"}"#);
    let (st, _) = post_form("application=p00r1garbage".into());
    assert_eq!(st, 400);
    // Stale (signed more than a day before NOW).
    let k = LocalKey::generate();
    let old = Application::build(ID, &seal_pk, k.address, Role::Light, &Private { reply: [1; 43], code: None, contact: String::new() }, (NOW - 2 * 86_400) as u32, 1, &|h| Ok(k.sign_prehash(h))).unwrap();
    let (st, body) = post_form(format!("application={}", old.to_text()));
    assert!(st == 400 && body.contains("stale_ts"), "{body}");
    // Query strings, oversize bodies, unknown paths.
    assert_eq!(agent.get(&format!("{base}/?ref=x")).call().unwrap().status().as_u16(), 400);
    assert_eq!(post_form("application=".to_string() + &"q".repeat(9000)).0, 413);
    assert_eq!(agent.get(&format!("{base}/admin")).call().unwrap().status().as_u16(), 404);
    let mut r = agent.get(&format!("{base}/")).call().unwrap();
    assert_eq!(r.headers().get("cache-control").unwrap(), "no-store");
    assert!(r.headers().get("content-security-policy").unwrap().to_str().unwrap().contains("default-src 'none'"));
    assert!(!r.body_mut().read_to_string().unwrap().contains("<script"));
    assert_eq!(Queue::open(dir.join("queue.json")).list().unwrap().values().next().unwrap().via, "form");
    std::fs::remove_dir_all(dir).unwrap();
}

/// Gate PQ-G11: an onion application with a v2 (hybrid) box, POSTed to the form backend, is
/// queued as ciphertext only, opened by the admin tool with the one seal secret, labelled hybrid,
/// and approved into the invite store; a v1 one through the same form still works and is
/// labelled classical. (The v1 memo application is in `scanner_finds_applications_…`.)
#[test]
fn onion_v2_application_is_opened_by_the_admin_tool() {
    use p00r_signup::seal::BoxKind;
    let dir = tmp("pq11");
    let net = Net::parse("regtest").unwrap();
    let (seal_sk, seal_pk) = p00r_signup::seal::generate();
    let seal_pk_v2 = p00r_signup::seal::parse_hybrid_pk(&p00r_signup::seal::hybrid_public_of(&seal_sk)).unwrap();
    let mut a = p00r_signup::http::App::with(ID.into(), Queue::open(dir.join("queue.json")), String::new());
    a.pow_difficulty = 1;
    a.now = Box::new(|| NOW);
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    let backend = std::sync::Arc::new(a);
    std::thread::spawn(move || p00r_signup::http::serve(backend, server, 2));
    let agent: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
    let post_form = |text: String| {
        let mut r = agent.post(&format!("http://127.0.0.1:{port}/v1/apply")).header("content-type", "application/x-www-form-urlencoded").send(format!("application={text}")).unwrap();
        (r.status().as_u16(), r.body_mut().read_to_string().unwrap())
    };
    // v2 over the onion form (what the browser's textarea sends) and over the CLI's JSON POST.
    let (k2, contact) = (LocalKey::generate(), "session 05hybrid");
    let p = Private { reply: chain::new_intake_key().2, code: None, contact: contact.into() };
    let v2 = Application::build_hybrid(ID, &seal_pk_v2, k2.address, Role::Light, &p, NOW as u32, 1, &|h| Ok(k2.sign_prehash(h))).unwrap();
    assert!(v2.to_text().starts_with("p00r2"));
    let (st, body) = post_form(v2.to_text());
    assert_eq!(st, 200, "{body}");
    let k3 = LocalKey::generate();
    let v2b = Application::build_hybrid(ID, &seal_pk_v2, k3.address, Role::Lp, &Private { contact: "cli".into(), ..p.clone() }, NOW as u32, 1, &|h| Ok(k3.sign_prehash(h))).unwrap();
    let mut r = agent.post(&format!("http://127.0.0.1:{port}/v1/apply")).header("content-type", "application/json").send(serde_json::json!({"application": v2b.to_text()}).to_string()).unwrap();
    assert_eq!((r.status().as_u16(), r.body_mut().read_to_string().unwrap()), (200, r#"{"ok":"new"}"#.to_string()));
    // v1 through the same form: still taken.
    let (k1, v1) = app(&seal_pk, Role::Light, "session 05classic", None);
    assert_eq!(post_form(v1.to_text()).0, 200);
    // The queue holds the boxes only: no contact in clear.
    let raw = std::fs::read_to_string(dir.join("queue.json")).unwrap();
    assert!(!raw.contains("05hybrid") && !raw.contains("05classic"));
    // The admin tool opens both with the one seal secret, and labels them.
    let q = Queue::open(dir.join("queue.json"));
    let all = p00r_signup::admin::open_all(&q, &seal_sk).unwrap();
    assert_eq!(all.len(), 3);
    let by = |k: &LocalKey| all.iter().find(|o| o.app.key == k.address).unwrap();
    assert_eq!((by(&k2).kind, by(&k2).record.via.as_str()), (BoxKind::Hybrid, "form"));
    assert_eq!(by(&k2).kind.label(), "hybrid (v2, X25519 + ML-KEM-768)");
    assert_eq!(by(&k2).private.as_ref().unwrap().contact, contact);
    assert_eq!(by(&k2).private.as_ref().unwrap().reply, p.reply);
    assert_eq!(by(&k3).private.as_ref().unwrap().contact, "cli");
    assert_eq!((by(&k1).kind, by(&k1).private.as_ref().unwrap().contact.as_str()), (BoxKind::Classical, "session 05classic"));
    // Another seal secret opens neither.
    let (other, _) = p00r_signup::seal::generate();
    assert!(p00r_signup::admin::open_all(&q, &other).unwrap().iter().all(|o| o.private.is_none()));
    // Approval works on the v2 application as on v1.
    let fcfg = faucet_config(&dir);
    let mut faucet = p00r_signup::admin::Faucet::from_config(&fcfg).unwrap();
    let d = p00r_signup::admin::approve(&q, &seal_sk, &mut faucet, &net, &id_of(&k2.address), "light", &parse_slots("lp=0,light=2").unwrap(), "").unwrap();
    assert!(d.text.starts_with("p00rtal sign-up: APPROVED as light"));
    assert_eq!(d.reply_receiver, p.reply);
    assert_eq!(faucet.registered(&k2.address).as_deref(), Some("light"));
    std::fs::remove_dir_all(dir).unwrap();
}

/// PQ11: the served form's command carries the hybrid key when the deployment has one, and
/// leaves the line out (a v1 command) when it hasn't; no placeholder is left either way.
#[test]
fn the_form_names_the_hybrid_key() {
    let (seal_sk, seal_pk) = p00r_signup::seal::generate();
    let v2 = p00r_signup::seal::hybrid_public_of(&seal_sk);
    let ua = chain::encode_ua(&chain::new_intake_key().2, &Net::parse("regtest").unwrap());
    let cfg = |v2: Option<&[u8]>| {
        let mut c = serde_json::json!({"signup_id": ID, "network": "regtest", "seal_pk": p00r_faucet::hex::encode(&seal_pk), "intake_ua": ua, "light_servers": ["https://127.0.0.1:9067"], "state_dir": "/nonexistent"});
        if let Some(k) = v2 {
            c["seal_pk_v2"] = p00r_faucet::hex::encode(k).into();
        }
        p00r_signup::config::Config::parse(&c)
    };
    let with = p00r_signup::http::form_page(&cfg(Some(&v2)).unwrap());
    assert!(with.contains(&format!("--seal-pk-v2 {}", p00r_faucet::hex::encode(&v2))));
    let without = p00r_signup::http::form_page(&cfg(None).unwrap());
    assert!(!without.contains("--seal-pk-v2") && without.contains("--seal-pk "));
    for page in [&with, &without] {
        assert!(!page.contains("{{"), "no placeholder left");
    }
    // A malformed hybrid key is refused at load.
    let mut bad = v2.clone();
    bad[0] = 9;
    assert!(cfg(Some(&bad)).is_err());
}

fn app_tuple(seal_pk: &[u8; 33]) -> (LocalKey, Application) {
    app(seal_pk, Role::Light, "signal: someone.42", None)
}

#[test]
fn the_shipped_form_has_no_script_and_renders() {
    let html = include_str!("../../../infra/signup/form.html");
    assert!(!html.contains("<script") && !html.contains("http://") && !html.contains("https://"), "no JS, no external resources");
    assert!(html.contains("{{SEAL_PK}}") && html.contains("  --seal-pk-v2 {{SEAL_PK_V2}} \\\n") && html.contains("action=\"/v1/apply\""));
}

// ---- approval into the faucet's invite store ----

fn faucet_config(dir: &std::path::Path) -> PathBuf {
    let p = dir.join("faucet.json");
    std::fs::write(&p, serde_json::json!({"faucet_id": "t", "state_dir": dir.join("fstate"), "tree_cap": 50, "zec": {"backend": "mock", "network": "regtest", "amount_zat": 1, "daily_cap_zat": 10}}).to_string()).unwrap();
    p
}

#[test]
fn approval_writes_the_invite_store() {
    let dir = tmp("admin");
    let net = Net::parse("regtest").unwrap();
    let (seal_sk, seal_pk) = p00r_signup::seal::generate();
    let fcfg = faucet_config(&dir);
    let mut faucet = p00r_signup::admin::Faucet::from_config(&fcfg).unwrap();
    let q = Queue::open(dir.join("queue.json"));

    // A plain application: approved directly, and the tester gets a {lp: 0, light: 2} code.
    let (k1, a1) = app(&seal_pk, Role::Light, "me@example.org", None);
    q.add(&a1, "memo", 1).unwrap();
    let slots = parse_slots("lp=0,light=2").unwrap();
    let d = p00r_signup::admin::approve(&q, &seal_sk, &mut faucet, &net, &id_of(&k1.address), "light", &slots, "http://faucet.onion").unwrap();
    let code = d.code.clone().unwrap();
    assert!(d.text.starts_with("p00rtal sign-up: APPROVED as light") && d.text.contains(&code) && d.text.contains("slots: light=2,lp=0"));
    assert!(d.reply_ua.starts_with("uregtest1"));
    assert!(d.text.len() <= 512);
    assert!(q.list().unwrap().is_empty(), "the record (and its sealed contact) is deleted on approval");
    let pepper = p00r_faucet::server::state::StateDir::open(&dir.join("fstate")).unwrap().pepper().unwrap();
    // The faucet sees what the admin CLI wrote (same file, same lock).
    let store = Store::open(dir.join("fstate/invites.json")).unwrap();
    let tag1 = invite_tag(&pepper, &k1.address);
    let e1 = store.data().keys[&tag1].clone();
    assert_eq!(e1.role, "light");
    assert_eq!(store.data().codes.len(), 1);
    assert_eq!(store.data().trees[&e1.tree].used, 1);

    // A referral: the next applicant carries that code; approval redeems it in the same tree,
    // and their own code joins the tree too.
    let raw: [u8; 16] = p00r_faucet::hex::decode_fixed(&code[5..]).unwrap();
    let (k2, a2) = app(&seal_pk, Role::Light, "", Some(raw));
    q.add(&a2, "form", 1).unwrap();
    let d2 = p00r_signup::admin::approve(&q, &seal_sk, &mut faucet, &net, &id_of(&k2.address), "light", &slots, "").unwrap();
    assert!(d2.redeemed_referral);
    let store = Store::open(dir.join("fstate/invites.json")).unwrap();
    let e2 = &store.data().keys[&invite_tag(&pepper, &k2.address)];
    assert_eq!(e2.tree, e1.tree, "referred keys join the referrer's tree");
    assert_eq!(store.data().trees[&e1.tree].used, 2);
    let c1 = &store.data().codes[&p00r_faucet::server::invite::code_hash(&code)];
    assert_eq!(c1.slots["light"], 1, "one slot used");
    assert_eq!(fmt_code(&raw), code);

    // Unknown roles and unknown ids are refused; reject deletes; review shows registration.
    let (k3, a3) = app(&seal_pk, Role::Lp, "x", None);
    q.add(&a3, "memo", 1).unwrap();
    assert!(p00r_signup::admin::approve(&q, &seal_sk, &mut faucet, &net, &id_of(&k3.address), "whale", &slots, "").is_err());
    assert!(p00r_signup::admin::approve(&q, &seal_sk, &mut faucet, &net, "000000000000", "lp", &slots, "").is_err());
    assert_eq!(faucet.registered(&k1.address).as_deref(), Some("light"));
    assert_eq!(faucet.registered(&k3.address), None);
    let n = p00r_signup::admin::reject(&q, &seal_sk, &net, &id_of(&k3.address), true).unwrap().unwrap();
    assert!(n.text.starts_with("p00rtal sign-up: not approved"));
    assert!(q.list().unwrap().is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}
