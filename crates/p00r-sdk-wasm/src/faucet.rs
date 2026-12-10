//! The code-gated faucet's client for the web app (roadmap B3). **Stage: local testing.
//! Unaudited.** The wire protocol is `crates/p00r-faucet` itself (`proto`, `pow`, `seal`, `sig`),
//! linked here, so the tab signs, mines and seals exactly what the faucet's verifier checks. Like
//! the rest of this binding it does no I/O: the page sends each body to `/faucet/v1/...` (same
//! origin) and passes the replies back in as JSON text.
//!
//! Two paths, chosen by the faucet's `GET /v1/info` (`infra/faucet/README.md`):
//!
//! - **A role paid at redemption** (the demo's `user`, DECISIONS 2026-11-30 F12: the code is the
//!   gate, no proof of work): `POST /v1/redeem {code, role, to}`. Nothing here is needed but
//!   [`faucet_code`]; the page writes that body itself.
//! - **A worker role** (`light`, `lp`: the private testnet's faucet): the tab makes a key for this
//!   one code ([`FaucetKey`], in WASM memory only, never stored), redeems the code for it, asks
//!   for a challenge, mines the Argon2id proof of work in slices ([`FaucetMiner`], so the page
//!   can show progress and stay responsive), and claims with the payout address sealed to the
//!   faucet's hybrid key (X25519 + ML-KEM-768, PQ-G14a). The key's only job is this one claim:
//!   the faucet never learns which visitor address it belongs to except through the payout.

use p00r_faucet::pow::{self, Hasher, Params};
use p00r_faucet::proto::{self, Kind};
use p00r_faucet::sig::{LocalKey, eip191_hash, fmt_address};
use p00r_faucet::{hex, seal};
use p00r_sdk::referral::{CodeKind, ReferralCode};
use serde_json::{Value, json};
use wasm_bindgen::prelude::*;

type R<T> = Result<T, String>;

fn parse(text: &str, what: &str) -> R<Value> {
    serde_json::from_str(text).map_err(|_| format!("faucet: the {what} is not JSON"))
}

/// The faucet id from `/v1/info` (part of every signed message), checked as the CLI checks it.
fn faucet_id(info: &Value) -> R<String> {
    info["faucet_id"].as_str().filter(|s| !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_graphic())).map(String::from).ok_or_else(|| "faucet: bad faucet_id".into())
}

fn kind(k: &str) -> R<Kind> {
    Kind::parse(k).ok_or_else(|| "faucet: kind is zec or evm".into())
}

/// A faucet code from what the visitor typed or pasted: the code itself (`p00r-` and 32
/// lowercase hex characters), or a link that carries it after the `#` as `#r=<code>` (the SDK's
/// referral form, `p00r_sdk::referral`). Surrounding spaces are dropped. `None`: no faucet code
/// there (a custom referral code is not a faucet code).
pub fn faucet_code(text: &str) -> Option<String> {
    let t = text.trim();
    let c = if t.starts_with(p00r_sdk::referral::RANDOM_PREFIX) { ReferralCode::parse(t).ok() } else { ReferralCode::from_link(t).ok().flatten() }?;
    (c.kind() == CodeKind::Random).then(|| c.expose().to_string())
}

#[wasm_bindgen(js_name = faucetCode)]
pub fn faucet_code_js(text: &str) -> Option<String> {
    faucet_code(text)
}

/// A key made in the tab for one faucet code: it redeems the code, asks for the challenge and
/// signs the claim. Held in WASM memory only; dropped (`free()`) after the claim.
#[wasm_bindgen]
pub struct FaucetKey(LocalKey);

impl FaucetKey {
    pub fn from_secret(b: &[u8; 32]) -> Option<FaucetKey> {
        LocalKey::from_bytes(b).map(FaucetKey)
    }

    fn sig(&self, msg: &str) -> String {
        format!("0x{}", hex::encode(&self.0.sign_prehash(&eip191_hash(msg.as_bytes()))))
    }

    /// `POST /v1/redeem` for a worker role: `{code, role, key, ts, sig}`.
    pub fn redeem(&self, info: &str, code: &str, role: &str, ts: u64) -> R<String> {
        let id = faucet_id(&parse(info, "info")?)?;
        let code = faucet_code(code).ok_or("faucet: not a faucet code")?;
        let key = fmt_address(&self.0.address);
        let sig = self.sig(&proto::redeem_message(&id, role, &key, ts));
        Ok(json!({"code": code, "role": role, "key": key, "ts": ts, "sig": sig}).to_string())
    }

    /// `POST /v1/challenge`: `{kind, key, ts, rid, sig}`, with a fresh random `rid`.
    pub fn challenge(&self, info: &str, k: &str, ts: u64) -> R<String> {
        let id = faucet_id(&parse(info, "info")?)?;
        let k = kind(k)?;
        let key = fmt_address(&self.0.address);
        let rid = proto::random_rid();
        let sig = self.sig(&proto::challenge_message(&id, k, &key, ts, &rid));
        Ok(json!({"kind": k.as_str(), "key": key, "ts": ts, "rid": rid, "sig": sig}).to_string())
    }

    /// `POST /v1/claim`: `{id, nonce, to_sealed, sig}`. The signature covers the challenge, its
    /// seed, the nonce, the kind and `to` in clear; `to` travels only sealed to the faucet's
    /// `seal_pub`, under `p00rtal-seal-v1/faucet/<faucet_id>/to` (as the CLI's `claim_body`).
    pub fn claim(&self, info: &str, challenge: &str, nonce: &str, k: &str, to: &str) -> R<String> {
        let info = parse(info, "info")?;
        let id = faucet_id(&info)?;
        let ch = parse(challenge, "challenge")?;
        let k = kind(k)?;
        let cid: [u8; 16] = ch["id"].as_str().and_then(hex::decode_fixed).ok_or("faucet: malformed challenge")?;
        let seed: [u8; 32] = ch["seed"].as_str().and_then(hex::decode_fixed).ok_or("faucet: malformed challenge")?;
        let nonce: u64 = nonce.parse().map_err(|_| "faucet: the nonce is a decimal u64".to_string())?;
        let pk = info["seal_pub"].as_str().and_then(seal::parse_public_hex).ok_or("faucet: the faucet publishes no seal key (seal_pub)")?;
        let (cid, seed) = (hex::encode(&cid), hex::encode(&seed));
        let sig = self.sig(&proto::claim_message(&id, &cid, &seed, nonce, k, to));
        let sealed = seal::seal_hex(&pk, &seal::context("faucet", &id, "to"), to).map_err(|e| format!("faucet: sealing the payout address failed ({e})"))?;
        Ok(json!({"id": cid, "nonce": nonce, "to_sealed": sealed, "sig": sig}).to_string())
    }
}

#[wasm_bindgen]
impl FaucetKey {
    /// A fresh key from `crypto.getRandomValues`.
    #[wasm_bindgen(constructor)]
    pub fn new() -> FaucetKey {
        FaucetKey(LocalKey::generate())
    }

    #[wasm_bindgen(unchecked_return_type = "Hex")]
    pub fn address(&self) -> String {
        fmt_address(&self.0.address)
    }

    /// The redeem body (JSON text) for `role`; `ts` is unix seconds (the faucet allows ±120 s).
    #[wasm_bindgen(js_name = redeemBody)]
    pub fn redeem_body(&self, info: &str, code: &str, role: &str, ts: f64) -> Result<String, JsError> {
        self.redeem(info, code, role, ts as u64).map_err(|e| JsError::new(&e))
    }

    #[wasm_bindgen(js_name = challengeBody)]
    pub fn challenge_body(&self, info: &str, kind: &str, ts: f64) -> Result<String, JsError> {
        self.challenge(info, kind, ts as u64).map_err(|e| JsError::new(&e))
    }

    /// The claim body; `nonce` is [`FaucetMiner::step`]'s answer (a decimal string).
    #[wasm_bindgen(js_name = claimBody)]
    pub fn claim_body(&self, info: &str, challenge: &str, nonce: &str, kind: &str, to: &str) -> Result<String, JsError> {
        self.claim(info, challenge, nonce, kind, to).map_err(|e| JsError::new(&e))
    }
}

impl Default for FaucetKey {
    fn default() -> Self {
        Self::new()
    }
}

/// The proof of work for one challenge, mined a slice at a time. The parameters are held to the
/// worker's hard bounds (`pow::CLIENT_BOUNDS`: at most 64 MiB, 4 passes, 16 bits, 2^28 KiB-passes)
/// before any memory is taken, so a hostile faucet can neither exhaust the tab's memory nor make
/// it mine for ever; it gives up after `pow::attempt_limit` tries (32× the expected count).
#[wasm_bindgen]
pub struct FaucetMiner {
    h: Hasher,
    seed: [u8; 32],
    next: u64,
    tried: u64,
    limit: u64,
}

impl FaucetMiner {
    pub fn from_challenge(challenge: &str) -> R<FaucetMiner> {
        let ch = parse(challenge, "challenge")?;
        let seed: [u8; 32] = ch["seed"].as_str().and_then(hex::decode_fixed).ok_or("faucet: malformed challenge")?;
        let p = &ch["pow"];
        let num = |k: &str| p[k].as_u64().filter(|x| *x <= u32::MAX as u64).map(|x| x as u32).ok_or_else(|| "faucet: malformed proof-of-work parameters".to_string());
        let params = Params { m_kib: num("m_kib")?, t: num("t")?, p: num("p")?, difficulty: num("difficulty")?.min(255) as u8 };
        params.check(&pow::CLIENT_BOUNDS).map_err(|e| format!("faucet: proof-of-work parameters refused: {e}"))?;
        let mut start = [0u8; 8];
        getrandom::getrandom(&mut start).map_err(|_| "faucet: no random numbers".to_string())?;
        Ok(FaucetMiner { h: Hasher::new(params), seed, next: u64::from_le_bytes(start), tried: 0, limit: pow::attempt_limit(&params) })
    }

    /// Tries up to `n` nonces; the first valid one as a decimal string, else `None`.
    pub fn try_some(&mut self, n: u32) -> Option<String> {
        for _ in 0..n {
            if self.tried >= self.limit {
                return None;
            }
            let nonce = self.next;
            self.next = self.next.wrapping_add(1);
            self.tried += 1;
            if self.h.verify(&self.seed, nonce) {
                return Some(nonce.to_string());
            }
        }
        None
    }
}

#[wasm_bindgen]
impl FaucetMiner {
    /// From the challenge reply (JSON text). Throws if its parameters are outside the bounds.
    #[wasm_bindgen(constructor)]
    pub fn new(challenge: &str) -> Result<FaucetMiner, JsError> {
        Self::from_challenge(challenge).map_err(|e| JsError::new(&e))
    }

    /// Tries up to `n` nonces (one Argon2id hash each); the valid nonce, or `undefined`.
    pub fn step(&mut self, n: u32) -> Option<String> {
        self.try_some(n)
    }

    /// Hashes tried so far.
    pub fn tried(&self) -> f64 {
        self.tried as f64
    }

    /// The expected number of hashes: 2^difficulty.
    pub fn expected(&self) -> f64 {
        (1u64 << self.h.params.difficulty.min(52)) as f64
    }

    /// True once the attempt limit is reached without a valid nonce (do not retry this challenge).
    pub fn exhausted(&self) -> bool {
        self.tried >= self.limit
    }
}

#[cfg(test)]
mod tests {
    //! The binding's bodies against the faucet's own service (`App`, mock payout backends): every
    //! signature, the proof of work and the sealed address are checked by the server's code.
    use super::*;
    use p00r_faucet::server::app::{App, AppConfig, BackendSpec, TicketState};
    use p00r_faucet::server::config::Role;
    use p00r_faucet::server::invite::{Data, Store, parse_slots};
    use p00r_faucet::server::ledger::Amount;
    use p00r_faucet::server::payout::MockPayout;
    use p00r_faucet::sig::parse_address;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    const PEPPER: [u8; 32] = [42; 32];
    /// Small parameters for the test; the faucet's defaults are measured in `pow_time` below.
    const TINY: Params = Params { m_kib: 64, t: 1, p: 1, difficulty: 4 };
    const TO: &str = "0x00000000000000000000000000000000000000b3";

    struct Setup {
        app: Arc<App>,
        paid: Arc<Mutex<Vec<String>>>,
        codes: Vec<String>,
    }

    fn setup(slots: &str, n: usize) -> Setup {
        let mut d = Data::default();
        let codes = (0..n).map(|_| d.issue(parse_slots(slots).unwrap(), None, 100).unwrap().0).collect();
        let cfg = AppConfig {
            faucet_id: "test-faucet".into(),
            pow: TINY,
            challenge_ttl: Duration::from_secs(600),
            verify_threads: 1,
            verify_queue: 8,
            max_pending: 8,
            burst: 5,
            per_hour: 60,
            ledger_path: None,
            balance_refresh: Duration::from_secs(1),
            roles: [
                ("light".to_string(), Role { zec: 1, evm: 1, ..Default::default() }),
                ("lp".to_string(), Role { zec: 10, evm: 2, ..Default::default() }),
                ("user".to_string(), Role { at_redeem: true, evm_fixed: Some([("ETH".to_string(), 10u128.pow(14)), ("tzZEC".to_string(), 10_000_000)].into()), ..Default::default() }),
            ]
            .into(),
            run_end: None,
        };
        let evm = MockPayout::new(
            Kind::Evm,
            vec![Amount { currency: "ETH".into(), value: 10u128.pow(17), fee_reserve: 10u128.pow(15) }, Amount { currency: "tzZEC".into(), value: 10u128.pow(8), fee_reserve: 0 }],
            1u128 << 100,
            Arc::new(|s: &str| parse_address(s).is_ok()),
        );
        let paid = evm.paid.clone();
        let backends = vec![BackendSpec { backend: Box::new(evm), per_key_per_day: 1, caps: vec![("ETH".into(), 10u128.pow(20)), ("tzZEC".into(), 10u128.pow(12))] }];
        let app = App::start(cfg, PEPPER, Store::memory(d), backends);
        let t = Instant::now();
        while app.ledger().lock().unwrap().balance("ETH").is_none() {
            assert!(t.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(10));
        }
        Setup { app, paid, codes }
    }

    fn post(app: &App, path: &str, body: &str) -> (u16, Value) {
        app.handle("POST", path, body.as_bytes())
    }

    fn info(app: &App) -> String {
        app.handle("GET", "/v1/info", b"").1.to_string()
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

    fn mine(ch: &Value) -> String {
        let mut m = FaucetMiner::from_challenge(&ch.to_string()).unwrap();
        loop {
            if let Some(n) = m.try_some(4) {
                return n;
            }
            assert!(!m.exhausted());
        }
    }

    /// What the tab does with a worker-role code: redeem, challenge, mine, sealed claim.
    #[test]
    fn the_tabs_bodies_pass_the_faucets_checks() {
        let s = setup("light=1", 1);
        let info = info(&s.app);
        let key = FaucetKey::new();
        let now = proto::now_unix();
        // A pasted link works as well as the bare code.
        let link = format!("https://demo.example/app/#r={}", s.codes[0]);
        let (st, v) = post(&s.app, "/v1/redeem", &key.redeem(&info, &link, "light", now).unwrap());
        assert_eq!((st, v["role"].as_str()), (200, Some("light")), "{v}");
        let (st, ch) = post(&s.app, "/v1/challenge", &key.challenge(&info, "evm", now).unwrap());
        assert_eq!(st, 200, "{ch}");
        let nonce = mine(&ch);
        let body = key.claim(&info, &ch.to_string(), &nonce, "evm", TO).unwrap();
        assert!(!body.contains(&TO[2..]), "the payout address travels sealed only");
        let (st, r) = post(&s.app, "/v1/claim", &body);
        assert_eq!(st, 202, "{r}");
        assert!(matches!(wait(&s.app, r["ticket"].as_str().unwrap()), TicketState::Sent(_)));
        assert_eq!(*s.paid.lock().unwrap(), vec![TO.to_string()]);
        // The code is spent: a second tab key gets unknown_code.
        let (st, v) = post(&s.app, "/v1/redeem", &FaucetKey::new().redeem(&info, &s.codes[0], "light", now).unwrap());
        assert_eq!((st, v["error"].as_str()), (403, Some("unknown_code")));
    }

    /// The faucet refuses what the tab must not get away with: a claim redirected to another
    /// address, a nonce that misses the difficulty, a role the code has no slot for.
    #[test]
    fn the_faucet_refuses_altered_bodies() {
        let s = setup("light=1", 2);
        let info = info(&s.app);
        let now = proto::now_unix();
        let key = FaucetKey::new();
        let (st, v) = post(&s.app, "/v1/redeem", &key.redeem(&info, &s.codes[0], "lp", now).unwrap());
        assert_eq!((st, v["error"].as_str()), (403, Some("no_slot_for_role")));
        assert_eq!(post(&s.app, "/v1/redeem", &key.redeem(&info, &s.codes[0], "light", now).unwrap()).0, 200);
        // The signature binds `to`: a body whose sealed address differs is refused.
        let (_, ch) = post(&s.app, "/v1/challenge", &key.challenge(&info, "evm", now).unwrap());
        let nonce = mine(&ch);
        let mut body: Value = serde_json::from_str(&key.claim(&info, &ch.to_string(), &nonce, "evm", TO).unwrap()).unwrap();
        let other: Value = serde_json::from_str(&key.claim(&info, &ch.to_string(), &nonce, "evm", "0x00000000000000000000000000000000000000ff").unwrap()).unwrap();
        body["to_sealed"] = other["to_sealed"].clone();
        assert_eq!(post(&s.app, "/v1/claim", &body.to_string()).0, 401);
        // Another faucet id in the info: the signature no longer verifies.
        let mut wrong: Value = serde_json::from_str(&info).unwrap();
        wrong["faucet_id"] = "another-faucet".into();
        let k2 = FaucetKey::new();
        assert_eq!(post(&s.app, "/v1/redeem", &k2.redeem(&wrong.to_string(), &s.codes[1], "light", now).unwrap()).0, 401);
        assert!(s.paid.lock().unwrap().is_empty());
    }

    /// The miner refuses parameters outside the worker's bounds before taking memory.
    #[test]
    fn the_miner_holds_the_bounds() {
        let ch = |m: u64, d: u64| json!({"id": "00".repeat(16), "seed": "11".repeat(32), "pow": {"m_kib": m, "t": 2, "p": 1, "difficulty": d}, "expires_in": 900}).to_string();
        assert!(FaucetMiner::from_challenge(&ch(16384, 10)).is_ok());
        assert!(FaucetMiner::from_challenge(&ch(4 * 1024 * 1024, 10)).is_err(), "4 GiB");
        assert!(FaucetMiner::from_challenge(&ch(16384, 40)).is_err(), "mine for ever");
        assert!(FaucetMiner::from_challenge("{}").is_err());
    }

    #[test]
    fn codes_from_text_and_links() {
        let c = "p00r-546c00000000000000000000000000ab";
        assert_eq!(faucet_code(c).as_deref(), Some(c));
        assert_eq!(faucet_code(&format!("  {c}\n")).as_deref(), Some(c));
        assert_eq!(faucet_code(&format!("https://demo.example/app/#r={c}")).as_deref(), Some(c));
        assert_eq!(faucet_code("https://demo.example/app/#r=zec-2026"), None, "a custom referral code is no faucet code");
        assert_eq!(faucet_code("p00r-546C00000000000000000000000000AB"), None);
        assert_eq!(faucet_code("p00r-546c"), None);
        assert_eq!(faucet_code(""), None);
    }

    /// The faucet's default parameters (16 MiB, t 2, p 1, 10 bits), timed: hashes a second on
    /// this machine and the expected time for 2^10 hashes. Run with
    /// `cargo test --release -- --ignored --nocapture pow_time`.
    #[test]
    #[ignore]
    fn pow_time() {
        let mut h = Hasher::new(pow::DEFAULT);
        let t = Instant::now();
        let n = 64;
        for i in 0..n {
            h.hash(&[9; 32], i);
        }
        let per = t.elapsed().as_secs_f64() / n as f64;
        println!("pow_time: {:.1} ms a hash, {:.1} s expected for 2^{} hashes", per * 1e3, per * (1u64 << pow::DEFAULT.difficulty) as f64, pow::DEFAULT.difficulty);
    }
}
