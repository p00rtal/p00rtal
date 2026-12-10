//! The bridge from the command line (slice 3): bridge out (an exit: test zZEC to shielded test
//! ZEC), bridge back (an entry: shielded test ZEC to test zZEC), cancel, withdraw and the visitor's
//! orders, as web/app/app.js `exit`, `trackExit`, `entry`, `entryJoin`, `handProof`, `cancel`,
//! `withdraw` and `refreshMine` do them, with the words' EVM key and Zcash wallet.
//!
//! **The bridge back's record.** The tab holds a bridge back in memory and loses it when it
//! closes (the house then proves from the opening it holds, or the fill is released). `p00r` keeps
//! what it needs to go on in another run (the fill, the LP's receivers, the payment's note and
//! opening, the steps done), sealed to a key derived from the words (the hybrid X25519 +
//! ML-KEM-768 box of p00r-hybrid-kem, the one the tab seals its intents with), in
//! `$XDG_DATA_HOME/p00r/bridge-<chain id>-<key id>.sealed` (0600). The key id is a hash of that
//! derived key: it names no address. `p00r bridge status [--wait]` reads it and goes on from the
//! chain's state; a finished bridge back's record is removed.
//!
//! **The record from the reserve on.** It is written once the reserve is signed, before it is
//! sent (phase `reserve-sent`: the order, its receivers, the intent's nonce and deadline, the
//! block it was sent at, then the executor's id), so a run that stops while the house executor
//! holds the reserve queued loses nothing: `bridge status --wait` follows the executor's state
//! and the chain (the nonce used: the fill found in the escrow's logs; the deadline passed with
//! the nonce unused: it never will be mined, and the record is removed), then pays and proves.
//!
//! **Adopting a fill.** A fill reserved for the words' address with no record here (the tab
//! closed, or a run before records began at the reserve) is adopted by `bridge back --fill ID`,
//! or offered by `bridge status`: the record is rebuilt from `getFill`, `getOrder`,
//! `fillBinding` and the published receivers (the payment's note, opening and memo are made when
//! it is paid), only while its pay window is open, and only after the visitor confirms it was not
//! paid elsewhere (compact blocks do not show the wallet's own outgoing payments).

use crate::cache;
use crate::escrow::{BridgeCfg, Checkpoint, Escrow, EscrowLogs, Executor, OrderWindow, RESERVE_WAIT_S, SealedSizes, UNAVAILABLE, ZERO, about, dec, dispute, envelope_item, front_auth, front_item, front_kit, front_record, funds_line, kit_item, pick_quote, out_of_funds, permit_item, permit_message, quote_lines, refusal, short, state_line, trip_quote, word128, zz};
use crate::site::quantity;
use crate::zec::{self, ZWallet};
use p00r_sdk::key::{DigestSigner, Signer};
use p00r_sdk_wasm::api;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How long the bridge back waits for an LP's order (app.js `ENTRY_WAIT`).
pub const ENTRY_WAIT: (u64, u64, u64) = (2, 30, 20 * 60);
/// When the house fronts, in words (app.js `earlyWhen`).
pub fn early_when(confs: u64) -> String {
    if confs == 0 { "as soon as your payment is in our chain's mempool (our house-mined test chain only)".into() } else { format!("once our chain has {confs} blocks on your payment") }
}

/// The wait for a front after the offer (app.js `FRONT_WAIT_S`).
pub const FRONT_WAIT_S: u64 = 180;
/// Seconds the house (the fill's sponsor) has with the claim kit before a fallback claim, even
/// when its head start ended before the kit left (app.js resume.js `KIT_WAIT_S`, `claimStep`).
pub const KIT_WAIT_S: u64 = 180;

/// The claim step's next move (resume.js `claimStep`): "claimed" when a claim is posted or the
/// fill is no longer reserved; "wait" while the head start runs (`opens`, the escrow's
/// fallbackOpensAt; 0 before a final checkpoint above hProof) or the house has had the kit under
/// KIT_WAIT_S; "fallback" after both.
pub fn claim_step(status: &str, claim_status: &str, opens: u128, chain_now: u128, since_kit: u64) -> &'static str {
    if status != "Reserved" || claim_status != "None" {
        return "claimed";
    }
    if opens == 0 || chain_now < opens || since_kit < KIT_WAIT_S {
        return "wait";
    }
    "fallback"
}

/// The words when the house claimed for you (resume.js `claimedWords`).
pub fn claimed_words(window_s: u64) -> String {
    format!("the house claimed for you; it settles after the challenge window (~{} min)", window_s.div_ceil(60).max(1))
}
/// Seconds from "paid" to "received" in a run's [`Ctx::times`], when it holds both.
pub fn paid_to_received(times: &[(String, f64)]) -> Option<f64> {
    let at = |k: &str| times.iter().find(|(n, _)| n == k).map(|(_, t)| *t);
    Some(at("received")? - at("paid")?).filter(|d| *d >= 0.0)
}

/// A fill whose payout the early fronter bought (no claim posted, the early offer made) is done:
/// the test zZEC is in the address. Only with `wait` and [`Ctx::prove_after_front`] does the run
/// first prove the payment for the house (handProof, a final checkpoint away).
pub fn early_front_done(fronted: bool, st: &Value, claim_status: &str, wait: bool, prove_after_front: bool) -> bool {
    fronted && st["claim"].is_null() && claim_status == "None" && st["early"].is_object() && !(wait && prove_after_front)
}

/// The wait for a final checkpoint (app.js: 90 minutes).
pub const ANCHOR_WAIT_S: u64 = 90 * 60;

/// What every bridge command works with.
pub struct Ctx<'a> {
    pub e: Escrow<'a>,
    pub x: Executor<'a>,
    pub signer: Signer,
    pub me: String,
    pub out: &'a dyn Fn(&str),
    pub t0: Instant,
    /// The saved read points' directory (none with `--no-cache`).
    pub cache_dir: Option<PathBuf>,
    /// The poll period while waiting on the chain (config.json `zcPoll`, at least 2 s).
    pub poll: Duration,
    /// How long a reserve the executor holds queued is waited for ([`RESERVE_WAIT_S`];
    /// `--max-wait S`).
    pub reserve_wait: Duration,
    /// With `wait`, true makes a payout the early fronter bought still wait for a final checkpoint
    /// of our chain (20-40 minutes) to prove the payment for the house here (handProof). False,
    /// the default since 2026-12-09 (DECISIONS): the bridge back ends at the payout, as without
    /// `wait`, and the house proves from the opening it holds.
    pub prove_after_front: bool,
    /// Moments of this run, in seconds since `t0`, each noted once: "paid" (our chain accepted
    /// the payment), "received" (the test zZEC in the address from a fronter, or the credit of a
    /// claim settled to you).
    pub times: RefCell<Vec<(String, f64)>>,
}

impl<'a> Ctx<'a> {
    pub fn new(e: Escrow<'a>, x: Executor<'a>, signer: Signer, out: &'a dyn Fn(&str), cache_dir: Option<PathBuf>) -> Ctx<'a> {
        let me = signer.address().to_string();
        let poll = Duration::from_secs(e.c.zc_poll);
        Ctx { e, x, signer, me, out, t0: Instant::now(), cache_dir, poll, reserve_wait: Duration::from_secs(RESERVE_WAIT_S), prove_after_front: false, times: RefCell::new(vec![]) }
    }

    /// Notes a moment of this run, the first time only; see [`Ctx::times`].
    pub fn mark(&self, k: &str) {
        let mut t = self.times.borrow_mut();
        if !t.iter().any(|(n, _)| n == k) {
            t.push((k.to_string(), self.t0.elapsed().as_secs_f64()));
        }
    }

    /// Seconds from the payment to the payout received, when this run saw both.
    pub fn paid_to_received(&self) -> Option<f64> {
        paid_to_received(&self.times.borrow())
    }

    /// A step with the seconds since the command started.
    pub fn step(&self, l: &str) {
        (self.out)(&format!("[{:>7.1} s] {l}", self.t0.elapsed().as_secs_f64()))
    }

    fn say(&self, l: &str) {
        (self.out)(l)
    }

    fn secs(&self) -> f64 {
        (self.t0.elapsed().as_secs_f64() * 10.0).round() / 10.0
    }

    fn is_me(&self, a: &Value) -> bool {
        a.as_str().is_some_and(|s| s.eq_ignore_ascii_case(&self.me))
    }

    /// Sends one item, a passing failure of the executor's tried again for up to 60 s and said
    /// (`Executor::send_told`); returns its id.
    pub fn send(&self, item: &str, kind: &str) -> Result<(String, SealedSizes), String> {
        self.x.send_told(item, kind, &|l| self.step(l))
    }

    /// Sends one item and waits for its transaction; returns the receipt (app.js `viaExecutor`).
    fn via(&self, item: &str, kind: &str) -> Result<Value, String> {
        let (id, s) = self.send(item, kind)?;
        self.step(&format!("{kind}: sent to the house executor sealed to its key {} ({} B of JSON as a {} B box; id {id})", self.x.key_id, s.plain, s.sealed));
        let st = self.x.settle(&id, kind, &|l| self.step(l))?;
        let tx = st["tx"].as_str().ok_or_else(|| format!("{kind}: mined without a transaction"))?;
        self.e.rpc.receipt(tx)
    }

    fn logs(&self, from_deploy: bool, from: u64) -> EscrowLogs<'_> {
        let mut c = self.e.c.clone();
        if !from_deploy {
            c.from_block = from;
        }
        EscrowLogs::open(&self.e.rpc, &c, if from_deploy { self.cache_dir.as_deref() } else { None }, self.out)
    }
}

fn s(v: &Value) -> String {
    v.as_str().map(String::from).unwrap_or_else(|| v.to_string())
}

/// 248 random bits as a decimal (app.js `BigInt(rand32()) >> 8n`): a front's nonce.
fn random_nonce() -> Result<String, String> {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b[1..]).map_err(|_| "no random numbers from the OS")?;
    Ok(p00r_sdk::U256::from_be_slice(&b).to_string())
}

// ------------------------------------------------------------------ bridge out

/// What an exit did, with the seconds from the start of the command.
#[derive(Clone, Debug, Default)]
pub struct ExitOut {
    pub order_id: String,
    pub open_tx: String,
    pub fills: Vec<String>,
    pub arrived: u128,
    pub times: Vec<(String, f64)>,
}

/// An exit of `amount` zat (app.js `exit` and `trackExit`): the receivers made in the wallet, the
/// quote shown and confirmed, a permit and an `OpenIntent` signed here and sent by the executor
/// with the receivers (sealed), then the order's fills and the shielded test ZEC followed until
/// the wallet holds `amount` more than before, or `wait_s` passes.
pub fn exit(cx: &Ctx, zw: &mut ZWallet, amount: u128, confirm: &dyn Fn(&str) -> bool, wait_s: u64) -> Result<ExitOut, String> {
    let c = &cx.e.c;
    let (lo, hi) = c.exit_fill;
    if amount < lo || amount > hi {
        return Err(format!("on the test network the house LP pays an exit in one fill of {} to {} test zZEC: choose an amount in that range", zz(lo), zz(hi)));
    }
    let bal = cx.e.balance(&cx.me)?;
    if bal < amount {
        return Err(format!("you hold {} test zZEC, less than {}: get test coins first", zz(bal), zz(amount)));
    }
    let st = zw.sync()?;
    let before = zw.state()["total"].as_u64().unwrap_or(0) as u128;
    cx.step(&format!("your Zcash wallet read to block {} ({} shielded test ZEC)", st.to, zec::state_json(&zw.scan)["total"].as_u64().map(|v| zz(v as u128)).unwrap_or_default()));
    let (root, file) = zw.exit_receivers()?;
    cx.step(&format!("made 256 one-time receivers for this exit in your wallet (shielded addresses of your own account); their root {} goes in the order", short(&root)));
    let t = cx.e.now()?;
    let order = json!({"direction": 0, "locker": cx.me, "taker": ZERO, "amount": amount.to_string(), "minFill": amount.div_ceil(256).to_string(), "recvRoot": root, "expiry": (t + 3600).to_string(), "nonce": t.to_string(), "agent": ZERO});
    let (max_fee, rung) = cx.e.fee_quote("open", bal - amount, "order")?;
    let share = cx.e.small("premiumShareBps", 16, json!({}))? as u16;
    if let Some(tq) = trip_quote(true, amount, cx.e.base_fee()?, share, 0, Some(bal))? {
        let (get, warn) = quote_lines(true, amount, &tq);
        let line = format!("before you sign: {get}{}; you lock {} test zZEC and the fee, at most {}", if warn.is_empty() { String::new() } else { format!(". {warn}") }, zz(amount), zz(max_fee.parse().unwrap_or(0)));
        if !confirm(&line) {
            return Err("not signed: nothing was sent".into());
        }
    }
    let nonce = cx.e.free_nonce(&cx.me)?;
    let deadline = t + 600;
    let value = amount + max_fee.parse::<u128>().map_err(|_| "maxFee")?;
    let pnonce = api::decode_word(&cx.e.read(&c.zzec, "permitNonce", json!({"owner": cx.me}))?)?;
    let pmsg = permit_message(&cx.me, &c.escrow, value, &pnonce, deadline);
    let psig = cx.e.sign_typed(&cx.signer, "Permit", &json!({"domain": {"chainId": c.chain_id, "verifyingContract": c.zzec, "name": c.token_name}, "message": serde_json::from_str::<Value>(&pmsg).unwrap()}))?;
    let mut msg = cx.e.intent_fields(&max_fee, rung, &nonce, deadline);
    msg["order"] = order.clone();
    msg["premium"] = json!({"startBps": 0, "endBps": 0, "duration": 0});
    let env = cx.e.envelope(&cx.signer, "OpenIntent", &json!({"domain": cx.e.domain(), "message": msg}), "open")?;
    cx.step(&format!("signed here: a permit for {} and an exit order of {} (fee at most {})", zz(value), zz(amount), zz(max_fee.parse().unwrap_or(0))));
    let rc = cx.via(&permit_item(&pmsg, &psig), "permit")?;
    if !cx.e.decode(&rc["logs"]).iter().any(|e| e["event"] == "Approval" && cx.is_me(&e["owner"]) && e["value"] == json!(value.to_string())) {
        return Err(format!("the permit was mined ({}) but the token shows no approval of it", s(&rc["transactionHash"])));
    }
    // As the tab's `item.receivers = recv.file`: the receivers file as a JSON object, not a string.
    let file: Value = serde_json::from_str(&file).map_err(|e| format!("the receivers file is not JSON: {e}"))?;
    let item = envelope_item(&env, None, &[("receivers", file)])?;
    let rc = cx.via(&item, "open")?;
    let ev = cx.e.decode(&rc["logs"]);
    let order_id = api::order_id(c.chain_id, &c.escrow, &order)?;
    let ok = ev.iter().any(|e| e["event"] == "IntentExecuted" && cx.is_me(&e["signer"]) && e["nonce"] == json!(nonce)) && ev.iter().any(|e| e["event"] == "OrderOpened" && e["orderId"] == json!(order_id) && cx.is_me(&e["order"]["locker"]));
    if !ok {
        return Err(format!("the open was mined ({}) but the escrow shows no order {} of yours", s(&rc["transactionHash"]), short(&order_id)));
    }
    let open_block = quantity(&rc["blockNumber"]).unwrap_or(0) as u64;
    let mut o = ExitOut { order_id: order_id.clone(), open_tx: s(&rc["transactionHash"]), ..Default::default() };
    let os = cx.e.order(&order_id, cx.e.now()?)?;
    cx.step(&format!("order mined: exit order {} in block {open_block} ({}): {}, {} test zZEC waiting for an LP; expires {} s from now (chain time)", short(&order_id), o.open_tx, s(&os["phase"]), zz(dec(&os["available"])?), t + 3600 - cx.e.now()?.min(t + 3600)));
    o.times.push(("order mined".into(), cx.secs()));
    // Follow it (app.js trackExit): the fills on the escrow, the test ZEC in the wallet.
    let mut logs = cx.logs(false, open_block);
    let until = Instant::now() + Duration::from_secs(wait_s);
    let mut zec_at = None;
    // Model §1.3 (founder decision 2026-12-09, 3c): once an LP has reserved, the LP's payment is
    // looked for in the mempool too and said as "seen, confirming", a block before the scan finds
    // it. A display rule: "arrived" still waits for the block. `looks` turns off on a bridge
    // without the route (an older zcbridge: 404).
    let (mut seen, mut looks) = (false, true);
    loop {
        logs.read()?;
        for e in logs.events(open_block) {
            if e["event"] == "FillReserved" && e["orderId"] == json!(order_id) && !o.fills.contains(&s(&e["fillId"])) {
                o.fills.push(s(&e["fillId"]));
                cx.step(&format!("fill reserved: fill {} of {} test zZEC by {} in block {}; the LP pays your receiver {} before Zcash height {}", s(&e["fillId"]), zz(dec(&e["amount"])?), short(&s(&e["filler"])), e["block"], e["leafIndex"], e["hPay"]));
                o.times.push((format!("fill {} reserved", s(&e["fillId"])), cx.secs()));
            }
        }
        if zec_at.is_none() && !seen && looks && !o.fills.is_empty() {
            match zw.mempool_seen() {
                Ok(l) => {
                    let sum: u128 = l.seen.iter().filter(|n| !n.internal).map(|n| n.value as u128).sum();
                    if sum >= amount {
                        cx.step(&format!("seen in the mempool, confirming: {} shielded test ZEC to this exit's receivers, not yet in a block (not spendable until it is mined and your wallet finds it)", zz(sum)));
                        o.times.push(("seen in the mempool".into(), cx.secs()));
                        seen = true;
                    }
                }
                Err(e) if e.contains(": 404") => looks = false,
                Err(_) => {}
            }
        }
        if zec_at.is_none() {
            zw.sync()?;
            let total = zw.state()["total"].as_u64().unwrap_or(0) as u128;
            if total >= before + amount {
                o.arrived = total - before;
                cx.step(&format!("shielded ZEC arrived: {} shielded test ZEC in your wallet (scanned to block {})", zz(o.arrived), zw.scan.scanned().unwrap_or(0)));
                o.times.push(("shielded ZEC arrived".into(), cx.secs()));
                zec_at = Some(Instant::now());
            }
        }
        if zec_at.is_some() {
            return Ok(o);
        }
        if Instant::now() > until {
            cx.say(&format!("still waiting after {wait_s} s: the order stays open until it expires (an hour after it was opened); `p00r orders` and `p00r zec balance` show it later, `p00r bridge cancel` what to do if no LP pays"));
            return Ok(o);
        }
        std::thread::sleep(cx.poll);
    }
}

// ------------------------------------------------------------------ the bridge back's record

/// The bridge back's sealed record (module docs).
pub struct Record {
    dir: PathBuf,
    path: PathBuf,
    sk: p00r_hybrid_kem::seal::SecretKey,
    context: String,
}

const RECORD_MAX: u64 = 4 << 20;

impl Record {
    /// The record of `seed`'s bridge back on this deployment.
    pub fn new(dir: &Path, seed: &[u8; 64], c: &BridgeCfg) -> Record {
        let mut h = Sha256::new();
        h.update(b"p00r-cli/bridge-back-record/v1");
        h.update(seed);
        let mut k: [u8; 32] = h.finalize().into();
        let sk = p00r_hybrid_kem::seal::SecretKey::from_seed(&k);
        k.fill(0);
        let id = p00r_zweb::scan::hex(&sk.public().key_id());
        Record { dir: dir.to_path_buf(), path: dir.join(format!("bridge-{}-{id}.sealed", c.chain_id)), sk, context: format!("p00r-cli/bridge-back/{}/{}", c.chain_id, c.escrow.to_ascii_lowercase()) }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> Result<Option<Value>, String> {
        let Some(raw) = cache::read_private(&self.path, RECORD_MAX)? else { return Ok(None) };
        let plain = self.sk.open(self.context.as_bytes(), &raw).map_err(|e| format!("{}: does not open with these words ({})", self.path.display(), e.code()))?;
        serde_json::from_slice(&plain).map(Some).map_err(|_| format!("{}: not a record", self.path.display()))
    }

    pub fn save(&self, v: &Value) -> Result<(), String> {
        let mut rnd = [0u8; 64];
        getrandom::getrandom(&mut rnd).map_err(|_| "no random numbers from the OS")?;
        let b = p00r_hybrid_kem::seal::seal(self.sk.public(), self.context.as_bytes(), v.to_string().as_bytes(), &rnd).map_err(|e| format!("seal: {}", e.code()));
        rnd.fill(0);
        cache::write_private(&self.dir, &self.path, &b?)
    }

    pub fn remove(&self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

// ------------------------------------------------------------------ bridge back

/// Open entry orders with room for `amount` (app.js `entryOrders`): any open order not the
/// visitor's, taker none or the visitor, not expiring in 10 minutes, `available` ≥ amount ≥
/// `minFill`, whose receivers the site publishes; an LP's entry order (direction 1) first, then
/// the soonest to expire. The order's own event (cancelled, expiry, amount) rules out most
/// orders before `getOrder` is read, with the same result.
pub fn entry_orders(cx: &Ctx, events: &[Value], amount: u128) -> Result<Vec<(String, Value)>, String> {
    let t = cx.e.now()?;
    let cancelled: Vec<&Value> = events.iter().filter(|e| e["event"] == "OrderCancelled").map(|e| &e["orderId"]).collect();
    let mut found = vec![];
    for e in events.iter().filter(|e| e["event"] == "OrderOpened") {
        let o = &e["order"];
        if cx.is_me(&o["locker"]) || !(o["taker"] == json!(ZERO) || cx.is_me(&o["taker"])) || cancelled.contains(&&e["orderId"]) {
            continue;
        }
        if dec(&o["expiry"]).unwrap_or(0) as u64 <= t + 600 || dec(&o["amount"]).unwrap_or(0) < amount || dec(&o["minFill"]).unwrap_or(u128::MAX) > amount {
            continue;
        }
        let id = s(&e["orderId"]);
        let os = cx.e.order(&id, t)?;
        if os["phase"] != "Open" || dec(&os["expiry"])? as u64 <= t + 600 || dec(&os["available"])? < amount || dec(&os["minFill"])? > amount {
            continue;
        }
        let r = cx.e.t.get(&format!("/receivers/{}.json", s(&os["recvRoot"])))?;
        if r.status != 200 {
            continue;
        }
        found.push((id, os));
    }
    found.sort_by_key(|(_, os)| (os["direction"] != json!(1), dec(&os["expiry"]).unwrap_or(0)));
    Ok(found)
}

/// The most any open order takes now (app.js `noOrderLine`'s X): the largest `available` of an
/// open order the visitor could reserve from (not theirs, taker none or theirs, open 10 more
/// minutes, receivers published), whose minimum fill is at most that. 0 when none.
pub fn most_on_offer(cx: &Ctx, events: &[Value]) -> Result<u128, String> {
    let t = cx.e.now()?;
    let cancelled: Vec<&Value> = events.iter().filter(|e| e["event"] == "OrderCancelled").map(|e| &e["orderId"]).collect();
    let mut most = 0;
    for e in events.iter().filter(|e| e["event"] == "OrderOpened") {
        let o = &e["order"];
        if cx.is_me(&o["locker"]) || !(o["taker"] == json!(ZERO) || cx.is_me(&o["taker"])) || cancelled.contains(&&e["orderId"]) || dec(&o["expiry"]).unwrap_or(0) as u64 <= t + 600 {
            continue;
        }
        let os = cx.e.order(&s(&e["orderId"]), t)?;
        let a = dec(&os["available"])?;
        if os["phase"] != "Open" || a <= most || dec(&os["minFill"])? > a || cx.e.t.get(&format!("/receivers/{}.json", s(&os["recvRoot"])))?.status != 200 {
            continue;
        }
        most = a;
    }
    Ok(most)
}

/// The line when no order has room for `amount` (app.js resume.js `noOrderLine`), said at once.
pub fn no_order_line(amount: u128, most: u128, refill_min: Option<u64>) -> String {
    let refill = refill_min.map(|m| format!("; the house refills its offer every {m} min")).unwrap_or_default();
    let smaller = if most == 0 {
        "; nothing smaller is on offer either, so wait".to_string()
    } else if most < amount {
        format!("; try a smaller amount up to {}, or wait", zz(most))
    } else {
        "; the orders on offer take larger fills only, so wait".to_string()
    };
    format!("no provider has {} test zZEC on offer right now{refill}{smaller}", zz(amount))
}

/// Where a bridge back stands at the end of a run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Back {
    /// Finished: test zZEC in your address (fronted), or credit in the escrow (settled to you).
    Done(String),
    /// Waiting on the chains; `p00r bridge status --wait` goes on.
    Waiting(String),
    /// The fill did not settle to you.
    Failed(String),
}

/// The open orders with room for `amount`, looked for back from the chain's head (`OrderWindow`):
/// the newest range of the escrow's logs first, stopping at the first range with a usable order,
/// within the order lookback (6 h). Each one is read on chain (`getOrder`, by `entry_orders`)
/// before it is returned. The window is kept for the next looks, which read only the new blocks.
pub fn find_orders<'b>(cx: &'b Ctx, amount: u128) -> Result<(OrderWindow<'b>, Vec<(String, Value)>), String> {
    let t0 = Instant::now();
    let mut book = OrderWindow::new(&cx.e.rpc, &cx.e.c);
    let mut orders = vec![];
    let blocks = book.back(cx.e.now()?, &mut |evs| {
        orders = entry_orders(cx, evs, amount)?;
        Ok(!orders.is_empty())
    })?;
    cx.step(&format!(
        "looked for an LP's order back from the chain's head: {blocks} blocks (to block {}) in {} range{} of up to {}, {:.1} s; {}",
        book.lo(),
        book.ranges,
        if book.ranges == 1 { "" } else { "s" },
        book.chunk,
        t0.elapsed().as_secs_f64(),
        if orders.is_empty() { format!("none with room in the last {} h", cx.e.c.order_lookback_s.div_ceil(3600)) } else { format!("{} with room", orders.len()) }
    ));
    Ok((book, orders))
}

/// A bridge back of `amount` zat (app.js `entry`): the quote shown and confirmed, the wallet
/// checked for a note that pays it, an LP's order found (looked for again with a bounded
/// backoff), a `ReserveIntent` signed here and sent by the executor; then [`advance`].
pub fn back(cx: &Ctx, zw: &mut ZWallet, rec: Option<&Record>, amount: u128, confirm: &dyn Fn(&str) -> bool, wait: bool) -> Result<Back, String> {
    if let Some(r) = rec
        && let Some(v) = r.load()?
        && v["done"] != json!(true)
    {
        return Err(format!("a bridge back of these words is not finished ({}): `p00r bridge status --wait` goes on with it", record_words(&v)));
    }
    let pf = cx.e.small("protocolFeeBps", 16, json!({}))? as u128;
    let share = cx.e.small("premiumShareBps", 16, json!({}))? as u16;
    let tq = trip_quote(false, amount, cx.e.base_fee()?, share, pf, None)?.ok_or("no quote")?;
    let (get, warn) = quote_lines(false, amount, &tq);
    if tq.payout == 0 {
        return Err(format!("{get}: raise the amount. {warn}"));
    }
    let st = zw.sync()?;
    let fee = p00r_zweb::fee(p00r_zweb::ACTIONS).map_err(|e| e.0)? as u128;
    if zw.scan.pick((amount + fee) as u64, 1).is_none() {
        return Err(format!("your Zcash wallet (read to block {}) has no single spendable note of {} shielded test ZEC (the amount and our chain's fee {}): `p00r zec balance`; nothing was signed", st.to, zz(amount + fee), zz(fee)));
    }
    if !confirm(&format!("before you sign: {get}{}", if warn.is_empty() { String::new() } else { format!(". {warn}") })) {
        return Err("not signed: nothing was sent".into());
    }
    let (mut book, mut orders) = find_orders(cx, amount)?;
    if orders.is_empty() {
        cx.step(&no_order_line(amount, most_on_offer(cx, &book.events())?, cx.e.c.refill_min));
        let t0 = Instant::now();
        let (mut delay, max, total) = ENTRY_WAIT;
        let mut looks = 1;
        while orders.is_empty() {
            if t0.elapsed().as_secs() + delay > total {
                return Err(format!("no LP opened an entry order with room for {} in {} minutes; try a smaller amount or later. Nothing was signed", zz(amount), total / 60));
            }
            cx.step(&format!("waiting for an order from a provider; usually a few minutes · none with room for {} test zZEC yet · looked {looks} time{} · next look in {delay} s", zz(amount), if looks == 1 { "" } else { "s" }));
            std::thread::sleep(Duration::from_secs(delay));
            looks += 1;
            book.forward()?;
            orders = entry_orders(cx, &book.events(), amount)?;
            delay = (delay * 2).min(max);
        }
        cx.step(&format!("an LP's order opened while you waited: found on look {looks}"));
    }
    let (order_id, os) = orders.swap_remove(0);
    cx.step(&format!("LP order {}: {} available", short(&order_id), zz(dec(&os["available"])?)));
    let recv_root = s(&os["recvRoot"]);
    let receivers = published_receivers(cx, &recv_root)?;
    let payout = amount - amount * pf / 10_000;
    let (max_fee, rung) = cx.e.fee_quote("reserveAll", payout, "reserve")?;
    let t = cx.e.now()?;
    let nonce = cx.e.free_nonce(&cx.me)?;
    let deadline = t + 600;
    let mut msg = cx.e.intent_fields(&max_fee, rung, &nonce, deadline);
    msg["orderId"] = json!(order_id);
    msg["amount"] = json!(amount.to_string());
    msg["beneficiary"] = json!(cx.me);
    msg["premiumBps"] = json!(0);
    let env = cx.e.envelope(&cx.signer, "ReserveIntent", &json!({"domain": cx.e.domain(), "message": msg}), "reserve")?;
    cx.step(&format!("signed here: a reserve of {} for yourself (fee at most {})", zz(amount), zz(max_fee.parse().unwrap_or(0))));
    // The record first: from here on the reserve may be mined whether or not this run sees it.
    let sent_block = cx.e.rpc.block_number()?;
    let mut st = json!({
        "v": 1, "phase": "reserve-sent", "orderId": order_id, "amount": amount.to_string(), "recvRoot": recv_root, "receivers": receivers,
        "nonce": nonce, "deadline": deadline, "sentBlock": sent_block, "reserveId": null, "birthday": zw.birthday, "started": t,
    });
    save(rec, &st, cx);
    match cx.send(&envelope_item(&env, None, &[])?, "reserve") {
        Ok((id, sz)) => {
            cx.step(&format!("reserve: sent to the house executor sealed to its key {} ({} B of JSON as a {} B box; id {id})", cx.x.key_id, sz.plain, sz.sealed));
            st["reserveId"] = json!(id);
            save(rec, &st, cx);
            if rec.is_some() {
                cx.step("the reserve is in your sealed record: if this run stops, `p00r bridge status --wait` picks it up");
            }
        }
        Err(e) if e.starts_with("the executor refused") => {
            if let Some(r) = rec {
                r.remove();
            }
            let funds = if out_of_funds(&e) { format!(" ({})", funds_line("reserve")) } else { String::new() };
            return Err(format!("{e}{funds}; nothing was reserved and nothing was paid"));
        }
        Err(e) => {
            cx.say(&format!("{e}: the executor may still have the reserve; looking on chain until its deadline"));
        }
    }
    if let Some(b) = resolve_reserve(cx, rec, &mut st, true)? {
        return Ok(b);
    }
    advance(cx, zw, rec, &mut st, wait)
}

/// The LP's receivers file for `recv_root`, as the site publishes it.
fn published_receivers(cx: &Ctx, recv_root: &str) -> Result<String, String> {
    let r = cx.e.t.get(&format!("/receivers/{recv_root}.json"))?;
    if r.status != 200 {
        return Err(format!("the LP's receivers for {} are not published ({})", short(recv_root), r.status));
    }
    Ok(String::from_utf8_lossy(&r.body).into_owned())
}

/// Whether `owner`'s intent nonce is used (the escrow's nonce bitmap).
fn nonce_used(cx: &Ctx, nonce: &str) -> Result<bool, String> {
    let n: u64 = nonce.parse().map_err(|_| "the record's nonce")?;
    let w = api::decode_word(&cx.e.read(&cx.e.c.escrow, "nonceBitmap", json!({"owner": cx.me, "word": (n / 256).to_string()}))?)?;
    let word: p00r_sdk::U256 = w.parse().map_err(|_| "nonceBitmap: not a number")?;
    Ok(word.bit((n % 256) as usize))
}

/// The fill a reserve made, among decoded events: a `FillReserved` for this address on the
/// record's order, in the transaction whose `IntentExecuted` is this address's with the record's
/// nonce (when the events hold it).
fn reserved_fill(cx: &Ctx, ev: &[Value], st: &Value) -> Option<(String, String)> {
    let txs: Vec<&Value> = ev.iter().filter(|e| e["event"] == "IntentExecuted" && cx.is_me(&e["signer"]) && e["nonce"] == st["nonce"]).map(|e| &e["tx"]).collect();
    ev.iter()
        .find(|e| e["event"] == "FillReserved" && cx.is_me(&e["beneficiary"]) && e["orderId"] == st["orderId"] && (txs.is_empty() || txs.contains(&&e["tx"])))
        .map(|e| (s(&e["fillId"]), s(&e["tx"])))
}

/// The rest of a bridge back's record once its fill is known: the fill's own fields from the
/// chain (`getFill`, `fillBinding`), over `base` (the order, its receivers, the birthday).
pub fn fill_record(cx: &Ctx, fill_id: &str, base: &Value, reserve_tx: Option<&str>) -> Result<Value, String> {
    let f = cx.e.fill(fill_id)?;
    if !cx.is_me(&f["beneficiary"]) || f["orderId"] != base["orderId"] {
        return Err(format!("fill {fill_id} is not this record's (beneficiary {}, order {})", short(&s(&f["beneficiary"])), short(&s(&f["orderId"]))));
    }
    let binding = api::decode_b256(&cx.e.read(&cx.e.c.escrow, "fillBinding", json!({"fillId": fill_id}))?)?;
    let mut st = base.clone();
    for (k, v) in [
        ("phase", json!("reserved")),
        ("fillId", json!(fill_id)),
        ("amount", json!(s(&f["amount"]))),
        ("leaf", f["leafIndex"].clone()),
        ("hPay", f["hPay"].clone()),
        ("hProof", f["hProof"].clone()),
        ("reserveTip", f["reserveTip"].clone()),
        ("filler", f["filler"].clone()),
        ("binding", json!(binding)),
        ("reserveTx", reserve_tx.map(Value::from).unwrap_or(Value::Null)),
    ] {
        st[k] = v;
    }
    Ok(st)
}

/// A reserve sent and not yet seen mined (the record's phase `reserve-sent`): the executor's
/// state followed (each new state and note said; an out-of-funds note in plain words), the chain
/// checked (the nonce used: the fill found in the escrow's logs; the deadline passed with the
/// nonce unused: it never will be). Waits up to [`Ctx::reserve_wait`] with `wait`, else looks
/// once. `None` once the record holds the fill; else where the bridge back stands.
pub fn resolve_reserve(cx: &Ctx, rec: Option<&Record>, st: &mut Value, wait: bool) -> Result<Option<Back>, String> {
    let deadline = st["deadline"].as_u64().ok_or("the record has no deadline")?;
    let nonce = s(&st["nonce"]);
    let id = st["reserveId"].as_str().map(String::from);
    let amount = zz(dec(&st["amount"]).unwrap_or(0));
    let t0 = Instant::now();
    let mut last = (String::new(), String::new());
    let mut funds = false;
    let mut unknown = false;
    let mut chain_at: Option<Instant> = None;
    let found = |st: &mut Value, fill_id: &str, tx: &str| -> Result<Option<Back>, String> {
        *st = fill_record(cx, fill_id, st, Some(tx))?;
        save(rec, st, cx);
        cx.step(&format!("fill reserved: fill {fill_id}, {} test zZEC reserved for you ({tx}); pay the LP by Zcash height {}", zz(dec(&st["amount"])?), st["hPay"]));
        Ok(None)
    };
    let gone = |why: String| -> Result<Option<Back>, String> {
        if let Some(r) = rec {
            r.remove();
        }
        Ok(Some(Back::Failed(why)))
    };
    loop {
        // The executor's state, every poll.
        if let Some(id) = &id
            && !unknown
        {
            match cx.x.status(id) {
                Ok(x) => {
                    let state = x["state"].as_str().unwrap_or("").to_string();
                    let note = x["note"].as_str().map(crate::site::clean).unwrap_or_default();
                    let changed = (state.as_str(), note.as_str()) != (last.0.as_str(), last.1.as_str());
                    if changed {
                        cx.step(&state_line("reserve", &x));
                        if !funds && out_of_funds(&note) {
                            cx.step(&funds_line("reserve"));
                            funds = true;
                        }
                    }
                    last = (state.clone(), note);
                    match state.as_str() {
                        "mined" if changed => {
                            if let Some(tx) = x["tx"].as_str() {
                                let rc = cx.e.rpc.receipt(tx)?;
                                if let Some((fid, tx)) = reserved_fill(cx, &cx.e.decode(&rc["logs"]), st) {
                                    return found(st, &fid, &tx);
                                }
                                cx.step(&format!("reserve: the executor's transaction {tx} holds no fill of yours: looking on chain"));
                            }
                        }
                        "refused" => {
                            let why = refusal("reserve", &x);
                            return gone(format!("{why}. Nothing was reserved and nothing was paid; `p00r bridge back` starts again"));
                        }
                        _ => {}
                    }
                }
                Err(e) => {
                    cx.step(&format!("reserve: {e}; looking on chain until its deadline"));
                    unknown = true;
                }
            }
        }
        // The chain: at once, then every `poll`.
        if chain_at.is_none_or(|t| t.elapsed() >= cx.poll) {
            chain_at = Some(Instant::now());
            let now = cx.e.now()?;
            if nonce_used(cx, &nonce)? {
                let from = st["sentBlock"].as_u64().unwrap_or(cx.e.c.from_block).saturating_sub(crate::escrow::REORG);
                let mut logs = cx.logs(false, from);
                logs.read()?;
                if let Some((fid, tx)) = reserved_fill(cx, &logs.events(from), st) {
                    return found(st, &fid, &tx);
                }
            } else if now > deadline {
                let why = if funds { format!("; {}", funds_line("reserve")) } else { String::new() };
                return gone(format!(
                    "the reserve was not mined by its deadline ({} chain time){why}, and now it cannot be. Nothing was reserved and nothing was paid; `p00r bridge back` starts again",
                    local_time(deadline)
                ));
            }
            if !wait || t0.elapsed() >= cx.reserve_wait {
                save(rec, st, cx);
                let state = if last.0.is_empty() { "not seen mined".to_string() } else { format!("still {} at the house executor", last.0) };
                let note = if last.1.is_empty() { String::new() } else { format!(" (its note: {})", last.1) };
                let after = if wait { format!(" after {} s", t0.elapsed().as_secs()) } else { String::new() };
                let why = if funds { format!("; {}", funds_line("reserve")) } else { "; nothing was paid".into() };
                return Ok(Some(Back::Waiting(format!(
                    "the reserve of {amount} test zZEC is {state}{note}{after}{why}. It may still be mined until its deadline, {} chain time (in {} s): `p00r bridge status --wait` picks it up from your sealed record, then pays and proves",
                    local_time(deadline),
                    deadline.saturating_sub(now)
                ))));
            }
        }
        // The executor every second while it knows the reserve; else the chain every `poll`.
        std::thread::sleep(if id.is_some() && !unknown { cx.x.poll.min(cx.poll) } else { cx.poll });
    }
}

/// [`adoptable`]'s answer: the fills to offer (`(fill id, line)`) and the passed windows' lines.
pub type Adoptable = (Vec<(String, String)>, Vec<String>);

/// Fills reserved for this address that p00r could pay (app.js keeps them in the page only):
/// reserved, no claim, the payout still this address's. Returns those whose pay window is open
/// (`(fill id, line)`) and lines for those whose window has passed.
pub fn adoptable(cx: &Ctx, zw: &mut ZWallet) -> Result<Adoptable, String> {
    let mut logs = cx.logs(true, 0);
    logs.read()?;
    let mut cands = vec![];
    for e in logs.events(cx.e.c.from_block).iter().filter(|e| e["event"] == "FillReserved" && cx.is_me(&e["beneficiary"])) {
        let id = s(&e["fillId"]);
        let f = cx.e.fill(&id)?;
        if f["status"] == "Reserved" && f["claimStatus"] == "None" && cx.e.payout_holder(&id)?.eq_ignore_ascii_case(&cx.me) {
            cands.push((id, f));
        }
    }
    if cands.is_empty() {
        return Ok((vec![], vec![]));
    }
    zw.sync()?;
    let tip = zw.scan.scanned().unwrap_or(0);
    let (mut open, mut passed) = (vec![], vec![]);
    for (id, f) in cands {
        let h_pay = f["hPay"].as_u64().unwrap_or(0) as u32;
        if tip + 1 >= h_pay {
            passed.push(window_passed(&id, h_pay, tip));
        } else {
            open.push((id.clone(), format!("fill {id}: {} test zZEC reserved for you and not paid by p00r on this machine; pay by Zcash height {h_pay} (our chain at {tip})", zz(dec(&f["amount"])?))));
        }
    }
    Ok((open, passed))
}

fn window_passed(fill_id: &str, h_pay: u32, tip: u32) -> String {
    format!(
        "fill {fill_id}'s pay window has passed: it had to be paid before Zcash height {h_pay}, and our chain is at {tip}. Nothing was paid and nothing can be now; nothing of yours is held: the fill goes back to the LP's order when its claim window closes"
    )
}

/// The record of an existing fill reserved for this address and not yet paid, rebuilt from the
/// chain and the published receivers (the payment's note, opening and memo are made when it is
/// paid, so nothing else is needed): refused unless it is reserved for this address, has no
/// claim, its payout is still this address's, its pay window is open, and one note pays it.
pub fn adopt_record(cx: &Ctx, zw: &mut ZWallet, fill_id: &str) -> Result<Value, String> {
    if fill_id.is_empty() || !fill_id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("--fill {fill_id}: a fill id is digits (`p00r orders` lists yours)"));
    }
    let f = cx.e.fill(fill_id)?;
    if !cx.is_me(&f["beneficiary"]) {
        return Err(format!("fill {fill_id} is not reserved for these words' address {}: nothing to adopt", cx.me));
    }
    if f["status"] != "Reserved" {
        return Err(format!("fill {fill_id} is {}: nothing to pay", fill_words(&f, fill_id, &[])));
    }
    if f["claimStatus"] != "None" {
        return Err(format!("fill {fill_id} already has a claim ({}): it was paid; `p00r orders` follows it", s(&f["claimStatus"]).to_lowercase()));
    }
    if !cx.e.payout_holder(fill_id)?.eq_ignore_ascii_case(&cx.me) {
        return Err(format!("fill {fill_id}'s payout was sold to a fronter: it was paid; nothing to do"));
    }
    let h_pay = f["hPay"].as_u64().unwrap_or(0) as u32;
    let st = zw.sync()?;
    if st.to + 1 >= h_pay {
        return Err(window_passed(fill_id, h_pay, st.to));
    }
    let amount = dec(&f["amount"])?;
    let fee = p00r_zweb::fee(p00r_zweb::ACTIONS).map_err(|e| e.0)? as u128;
    if zw.scan.pick((amount + fee) as u64, 1).is_none() {
        return Err(format!("your Zcash wallet (read to block {}) has no single spendable note of {} shielded test ZEC (the fill and our chain's fee {}): `p00r zec balance`; nothing was paid", st.to, zz(amount + fee), zz(fee)));
    }
    let order_id = s(&f["orderId"]);
    let os = cx.e.order(&order_id, cx.e.now()?)?;
    let recv_root = s(&os["recvRoot"]);
    let receivers = published_receivers(cx, &recv_root)?;
    let base = json!({"v": 1, "orderId": order_id, "recvRoot": recv_root, "receivers": receivers, "birthday": zw.birthday, "started": cx.e.now()?, "adopted": true});
    fill_record(cx, fill_id, &base, None)
}

/// `bridge back --fill ID` (and `bridge status` with no record): an existing fill reserved for
/// this address adopted ([`adopt_record`]), asked first (it spends shielded test ZEC; a fill
/// already paid from the tab must not be paid again), kept in the sealed record, then [`advance`].
pub fn back_fill(cx: &Ctx, zw: &mut ZWallet, rec: Option<&Record>, fill_id: &str, confirm: &dyn Fn(&str) -> bool, wait: bool) -> Result<Back, String> {
    if let Some(r) = rec
        && let Some(mut v) = r.load()?
        && v["done"] != json!(true)
    {
        if s(&v["fillId"]) == fill_id {
            cx.say(&format!("your sealed record already holds fill {fill_id}: going on with it"));
            return advance(cx, zw, rec, &mut v, wait);
        }
        return Err(format!("a bridge back of these words is not finished ({}): `p00r bridge status --wait` goes on with it", record_words(&v)));
    }
    let mut st = adopt_record(cx, zw, fill_id)?;
    let line = format!(
        "fill {fill_id}: {} test zZEC reserved for you on LP order {}. p00r pays the LP {} shielded test ZEC (plus our chain's fee) from your wallet now, before Zcash height {}, then proves it. Only if you did not pay this fill from the tab or another machine",
        zz(dec(&st["amount"])?),
        short(&s(&st["orderId"])),
        zz(dec(&st["amount"])?),
        st["hPay"]
    );
    if !confirm(&line) {
        return Err("not paid: nothing was sent".into());
    }
    save(rec, &st, cx);
    advance(cx, zw, rec, &mut st, wait)
}

/// A record in a few words: its fill, or the reserve not yet seen on chain.
pub fn record_words(v: &Value) -> String {
    match v["fillId"].as_str() {
        Some(f) => format!("fill {f}"),
        None => format!("a reserve of {} test zZEC sent{}, not yet seen on chain", zz(dec(&v["amount"]).unwrap_or(0)), v["reserveId"].as_str().map(|i| format!(" (executor id {i})")).unwrap_or_default()),
    }
}

fn save(rec: Option<&Record>, st: &Value, cx: &Ctx) {
    if let Some(r) = rec
        && let Err(e) = r.save(st)
    {
        cx.say(&format!("the bridge back's record was not saved ({e}): this run must finish it"));
    }
}

fn release_reason(fill_id: &str, evs: &[Value]) -> String {
    let of: Vec<&Value> = evs.iter().filter(|e| e["fillId"] == json!(fill_id)).collect();
    let has = |n: &str| of.iter().any(|e| e["event"] == n);
    if has("ReleasedUnserved") {
        return "released: the order's agent never handed over the receiver to pay, so nothing was paid and the fill went back to its order".into();
    }
    if of.iter().any(|e| e["event"] == "FillReleased" && e["slashed"] == json!(true)) {
        return "released: the claim was challenged and no proof came in time".into();
    }
    if has("ClaimVoided") {
        return "released: the same payment had already settled another fill".into();
    }
    if !has("ClaimPosted") {
        return "released: the claim window closed before a claim was posted".into();
    }
    if has("ClaimDropped") {
        return "released: its claim was dropped with its checkpoint, and the claim window closed".into();
    }
    "released: the claim did not settle".into()
}

/// A fill's state in words (app.js `fillWords`).
pub fn fill_words(f: &Value, fill_id: &str, evs: &[Value]) -> String {
    match f["status"].as_str().unwrap_or("") {
        "Released" => release_reason(fill_id, evs),
        "Reserved" if f["claimStatus"] == "None" => format!("reserved: pay by Zcash height {}", f["hPay"]),
        "Reserved" => format!("claim {}", s(&f["claimStatus"]).to_lowercase()),
        x => x.to_lowercase(),
    }
}

/// An entry fill's words while it is reserved with no claim (resume.js `entryFillState`): past
/// its pay-by height it has lapsed, and the escrow releases it by `expireFill`, which anyone may
/// call once claims on the fill close. `z_tip`: our chain's height (None: unknown, "pay by").
pub fn entry_fill_state(f: &Value, z_tip: Option<u64>) -> Option<String> {
    if f["status"] != "Reserved" || f["claimStatus"] != "None" {
        return None;
    }
    let h_pay = dec(&f["hPay"]).unwrap_or(0) as u64;
    Some(match z_tip {
        Some(t) if t + 1 >= h_pay => format!("lapsed: not paid by Zcash height {h_pay}; the reservation is released when anyone calls expireFill, once claims on the fill close"),
        _ => format!("Reserved: pay by Zcash height {h_pay}"),
    })
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn local_time(unix: u64) -> String {
    let d = unix % 86_400;
    format!("{:02}:{:02} UTC", d / 3600, d % 3600 / 60)
}

/// Goes on with a bridge back from where the chain and the record say it stands (app.js
/// `entryJoin`, `noFront`, `watchUnfronted`, `handProof`): the payment to the LP's receiver,
/// mined; the early front when the site offers it; a final checkpoint (with `wait`); the Lane P
/// proof made here; the claim kit to the sponsor (its fallback claim if it does not claim in its
/// head start); the front offer; the fast payout, or the claim's settle time.
pub fn advance(cx: &Ctx, zw: &mut ZWallet, rec: Option<&Record>, st: &mut Value, wait: bool) -> Result<Back, String> {
    // 0. A reserve sent and not yet seen mined (the record saved before it was sent).
    if st["fillId"].is_null()
        && let Some(b) = resolve_reserve(cx, rec, st, wait)?
    {
        return Ok(b);
    }
    let c = cx.e.c.clone();
    let fill_id = s(&st["fillId"]);
    let amount = dec(&st["amount"])?;
    let leaf = st["leaf"].as_u64().unwrap_or(0) as u16;
    let h_pay = st["hPay"].as_u64().unwrap_or(0) as u32;
    let recv_root = s(&st["recvRoot"]);
    let receivers = s(&st["receivers"]);
    let binding = s(&st["binding"]);
    if let Some(cmx) = st["pay"]["cmx"].as_str() {
        zw.track(p00r_zweb::scan::unhex(cmx).ok().and_then(|b| b.try_into().ok()).ok_or("the record's cmx")?);
    }
    let finish = |st: &mut Value, b: Back| -> Result<Back, String> {
        st["done"] = json!(true);
        if let Some(r) = rec {
            r.remove();
        }
        Ok(b)
    };
    // The early front offer could not be handed in this run (the executor unavailable for a
    // minute): the usual way instead.
    let mut early_unsent = false;
    // An item the executor could not take for a minute: with `wait`, the loop goes on and hands
    // it again; without, the record is kept for `p00r bridge status --wait`.
    let later = |st: &mut Value, e: &str, what: &str| -> Option<Back> {
        if wait {
            cx.step(&format!("{e}: the {what} again in {} s", cx.poll.as_secs()));
            std::thread::sleep(cx.poll);
            None
        } else {
            save(rec, st, cx);
            Some(Back::Waiting(format!("{e}. `p00r bridge status --wait` hands the {what} again")))
        }
    };
    loop {
        let f = cx.e.fill(&fill_id)?;
        let holder = cx.e.payout_holder(&fill_id)?;
        let fronted = !holder.eq_ignore_ascii_case(&cx.me);
        match f["status"].as_str().unwrap_or("") {
            "Settled" => {
                if !fronted {
                    cx.mark("received");
                }
                let to = if fronted { format!("to the fronter {} (who paid you earlier)", short(&holder)) } else { "to you, as credit in the escrow: `p00r escrow withdraw`".to_string() };
                return finish(st, Back::Done(format!("fill {fill_id} settled {to}")));
            }
            "Released" => {
                let mut logs = cx.logs(true, 0);
                logs.read()?;
                return finish(st, Back::Failed(format!("fill {fill_id} {}", release_reason(&fill_id, &logs.events(c.from_block)))));
            }
            _ => {}
        }
        // 1. The payment, from the wallet, to the fill's receiver with the fill memo.
        if st["pay"].is_null() {
            zw.sync()?;
            let tip = zw.scan.scanned().unwrap_or(0);
            if tip + 1 >= h_pay {
                return finish(st, Back::Failed(format!("the fill's pay window has ended (hPay {h_pay}, our chain at {tip}) and nothing was paid: the fill is released when its window passes")));
            }
            cx.step(&format!("proving your payment to the provider here: {} shielded test ZEC to receiver {leaf} of the LP's order, memo bound to fill {fill_id}", zz(amount)));
            let p = zw.pay_fill(&receivers, &recv_root, leaf, amount as u64, &binding, h_pay)?;
            if !p.accepted() {
                return Err(format!("our chain refused the fill payment: {}", s(&p.sent["message"])));
            }
            cx.mark("paid");
            cx.step(&format!(
                "paid: txid {}, {} B, fee {} test ZEC, expiring at Zcash height {}; proving key {:.1} s, proof and signatures {:.1} s",
                p.txid,
                p.raw.len(),
                zz(p.fee as u128),
                p.expiry,
                p.key_ms as f64 / 1e3,
                p.prove_ms as f64 / 1e3
            ));
            st["pay"] = json!({"txid": p.txid, "action": p.action, "opening": p.opening, "tag": p.tag, "recvSalt": p.recv_salt, "recvPath": p.recv_path, "cmx": p00r_zweb::scan::hex(&p.cmx), "note": zec::note_parts(&p.note), "at": cx.e.now().unwrap_or(0)});
            save(rec, st, cx);
        }
        let pay = st["pay"].clone();
        let cmx: [u8; 32] = p00r_zweb::scan::unhex(&s(&pay["cmx"])).ok().and_then(|b| b.try_into().ok()).ok_or("the record's cmx")?;
        let record = front_record(&fill_id, &s(&pay["tag"]), &s(&pay["txid"]), pay["action"].as_u64().unwrap_or(0) as u32, &s(&pay["opening"]), &s(&pay["recvSalt"]), &pay["recvPath"].as_array().map(|a| a.iter().map(s).collect::<Vec<_>>()).unwrap_or_default());
        // 2. W7b: the early front, before any proof, where the site offers it. Offered right after
        // the payment, as the tab does: at 0 confirmations (DECISIONS 2026-12-09, our house-mined
        // chain only) the house fronts from its node's mempool, before the block.
        if let Some(confs) = c.early_confs
            && let Some(fronter) = &c.fronter
            && !fronted
            && !early_unsent
            && st["early"].is_null()
            && f["claimStatus"] == "None"
        {
            let to_holder = word128(&cx.e.words(&c.escrow, "settlementAmounts", json!({"fillId": fill_id}))?[0])?;
            // Open fronting: the cheapest live quote for this tier, else the house fronter at 90 %.
            let now = cx.e.now()?;
            let (fronter, min_out, quoted) = match pick_quote(&cx.x.quotes(), c.chain_id, &c.escrow, &confs.to_string(), to_holder, now) {
                Some((f, bps, m)) => (f, m, Some(bps)),
                None => (fronter.clone(), to_holder * 90 / 100, None),
            };
            let fronter = &fronter;
            if let Some(bps) = quoted {
                cx.step(&format!("front quotes: the lowest for {} is {bps} bps, from {}", early_when(confs), short(fronter)));
            }
            let auth = front_auth(&fill_id, &cx.me, fronter, &c.zzec, min_out, &random_nonce()?, now + 900);
            let sig = cx.e.sign_typed(&cx.signer, "Front", &json!({"domain": cx.e.domain(), "message": serde_json::from_str::<Value>(&auth).unwrap()}))?;
            let kit = front_kit(&fill_id, 0, &s(&pay["tag"]), "0x", &record);
            let id = match cx.send(&front_item(&auth, &sig, &kit), "front") {
                Ok((id, _)) => id,
                // Not taken for a minute (the house cannot reach the chain): the payment stands,
                // and the usual way (a final checkpoint, the proof, the claim) goes on.
                Err(e) if e.starts_with(UNAVAILABLE) => {
                    cx.step(&format!("{e}: no early front this time; going on the usual way (`p00r bridge status --wait` offers it again)"));
                    early_unsent = true;
                    continue;
                }
                Err(e) => return Err(e),
            };
            let who = if quoted.is_some() { format!("the fronter {}", short(fronter)) } else { "the house fronter".into() };
            cx.step(&format!("front offer to {who} (id {id}), before any proof: it pays {}; at least {} of the {} payout", early_when(confs), zz(min_out), zz(to_holder)));
            st["early"] = json!({"id": id, "minOut": min_out.to_string()});
            save(rec, st, cx);
            let t0 = Instant::now();
            let until = t0 + Duration::from_secs(ANCHOR_WAIT_S);
            let mut i = 0;
            loop {
                std::thread::sleep(Duration::from_secs(2));
                if !cx.e.payout_holder(&fill_id)?.eq_ignore_ascii_case(&cx.me) {
                    cx.mark("received");
                    cx.step(&format!("test zZEC received: the house fronter bought your payout {:.1} s after the offer", t0.elapsed().as_secs_f64()));
                    break;
                }
                i += 1;
                if i % 5 != 0 {
                    continue;
                }
                // No early front by the time a final checkpoint covers the payment: the usual way.
                if st["mined"].is_null() {
                    zw.sync()?;
                    if let Some(h) = zw.scan.tracked_mined(&cmx) {
                        st["mined"] = json!(h);
                        save(rec, st, cx);
                    }
                }
                if let Some(m) = st["mined"].as_u64() {
                    let conf = cx.e.small("confirmations", 32, json!({}))?;
                    let need = (m.max(st["reserveTip"].as_u64().unwrap_or(0)) + conf) as u32;
                    if cx.e.final_above(need - 1)?.is_some_and(|cp| cp.height >= need) {
                        cx.step("no early front before a final checkpoint covered the payment: the usual way");
                        break;
                    }
                }
                if Instant::now() > until {
                    return Err("no front and no final checkpoint in 90 minutes".into());
                }
            }
            continue;
        }
        // The early front paid: the test zZEC is in the address. With no proof to make here for
        // the house, nothing to wait for (not even the block).
        if early_front_done(fronted, st, f["claimStatus"].as_str().unwrap_or(""), wait, cx.prove_after_front) {
            cx.mark("received");
            return finish(st, Back::Done(format!("fill {fill_id}: a fronter ({}) bought your payout: test zZEC in your address. The proof that you paid (Lane P) follows: the house makes it from the opening it holds", short(&holder))));
        }
        // 3. Mined.
        if st["mined"].is_null() {
            let until = Instant::now() + Duration::from_secs(900);
            loop {
                zw.sync()?;
                if let Some(h) = zw.scan.tracked_mined(&cmx) {
                    st["mined"] = json!(h);
                    break;
                }
                if Instant::now() > until {
                    return Err("the payment is not mined after 15 minutes: `p00r bridge status --wait` looks again".into());
                }
                std::thread::sleep(cx.poll);
            }
            let m = st["mined"].as_u64().unwrap_or(0) as u32;
            cx.step(&format!("payment mined at Zcash height {m} (hPay {h_pay})"));
            save(rec, st, cx);
        }
        let mined = st["mined"].as_u64().unwrap_or(0) as u32;
        let conf = cx.e.small("confirmations", 32, json!({}))? as u32;
        let need = mined.max(st["reserveTip"].as_u64().unwrap_or(0) as u32) + conf;
        if fronted {
            let got = format!("fill {fill_id}: a fronter ({}) bought your payout: test zZEC in your address", short(&holder));
            if st["claim"].is_null() && f["claimStatus"] == "None" && st["early"].is_object() {
                // (Without `wait`, or without `prove_after_front`, `early_front_done` ended above.)
                // handProof: this run proves for the house once a final checkpoint covers it.
                let cp = wait_anchor(cx, need, true)?.ok_or("no final checkpoint")?;
                let claim = prove(cx, zw, st, &cmx, &cp, leaf, amount, &receivers, &recv_root, &binding)?;
                let env = sign_claim(cx, &fill_id, &cp, &claim, amount)?;
                match cx.send(&kit_item(&env, &dispute(&fill_id, &claim.1, &s(&pay["txid"]), pay["action"].as_u64().unwrap_or(0) as u32, &s(&pay["opening"])))?, "kit") {
                    Ok((id, _)) => cx.step(&format!("proved your payment here (Lane P) and handed the proof to the house ({id}), which claims with it")),
                    // Your zZEC is in your address already: the house proves from the opening.
                    Err(e) if e.starts_with(UNAVAILABLE) => cx.step(&format!("{e}: the house makes the proof from the opening it holds")),
                    Err(e) => return Err(e),
                }
            }
            return finish(st, Back::Done(got));
        }
        // 4. The anchor, the proof and the claim kit (the sponsor claims within its head start).
        if st["claim"].is_null() && f["claimStatus"] == "None" {
            let Some(cp) = wait_anchor(cx, need, wait)? else {
                let long = cx.e.light_window().ok().filter(|w| *w >= 600).map(|w| format!("about {}–{} minutes on the test network", (w + 30) / 60, (2 * w + 30) / 60)).unwrap_or_else(|| "some minutes".into());
                save(rec, st, cx);
                return Ok(Back::Waiting(format!("paid and mined at Zcash height {mined}; the proof needs a final checkpoint of our chain on Base at or above height {need}, {long}. `p00r bridge status --wait` goes on (the record is kept sealed to your words)")));
            };
            cx.step(&format!("anchor: checkpoint {} at Zcash height {} (final on the light client)", cp.id, cp.height));
            let claim = prove(cx, zw, st, &cmx, &cp, leaf, amount, &receivers, &recv_root, &binding)?;
            let env = sign_claim(cx, &fill_id, &cp, &claim, amount)?;
            let kit = kit_item(&env, &dispute(&fill_id, &claim.1, &s(&pay["txid"]), pay["action"].as_u64().unwrap_or(0) as u32, &s(&pay["opening"])))?;
            let (id, sz) = match cx.send(&kit, "kit") {
                Ok(x) => x,
                Err(e) if e.starts_with(UNAVAILABLE) => match later(st, &e, "claim kit") {
                    Some(b) => return Ok(b),
                    None => continue,
                },
                Err(e) => return Err(e),
            };
            cx.step(&format!("claim kit: handed to the house executor ({id}; {} B sealed as {} B); the sponsor claims within its head start", sz.plain, sz.sealed));
            st["claim"] = json!({"data": claim.0, "tag": claim.1, "cpId": cp.id, "cpHeight": cp.height, "kit": id, "kitAt": unix_now()});
            save(rec, st, cx);
        }
        // 5. The sponsor's claim, or the fallback after its head start and KIT_WAIT_S with the kit
        // (a resumed fill hands its kit after the head start ended: 2026-12-08, fill 189).
        let mut f2 = cx.e.fill(&fill_id)?;
        if f2["claimStatus"] == "None" {
            let t2 = Instant::now();
            // A record from before kitAt: the kit's time is unknown, so the wait counts from now.
            let kit_at = st["claim"]["kitAt"].as_u64().unwrap_or_else(unix_now);
            loop {
                f2 = cx.e.fill(&fill_id)?;
                let opens = if f2["claimStatus"] == "None" { cx.e.word("fallbackOpensAt", json!({"fillId": fill_id}))? } else { 0 };
                let step = claim_step(&s(&f2["status"]), &s(&f2["claimStatus"]), opens, cx.e.now()? as u128, unix_now().saturating_sub(kit_at));
                if step == "claimed" {
                    break;
                }
                if step == "fallback" {
                    // Before any fallback, the fill once more: the house may have claimed meanwhile.
                    f2 = cx.e.fill(&fill_id)?;
                    if f2["claimStatus"] != "None" || f2["status"] != "Reserved" {
                        cx.step(&claimed_words(cx.e.challenge_window()?));
                        break;
                    }
                    cx.step(&format!("no claim from the house {} s after the kit and past its head start: the fallback claim (claimWithSig) forfeits its bonds", unix_now().saturating_sub(kit_at)));
                    let cl = &st["claim"];
                    let cp = Checkpoint { id: s(&cl["cpId"]), height: cl["cpHeight"].as_u64().unwrap_or(0) as u32, root: String::new(), at: 0 };
                    let env = sign_claim(cx, &fill_id, &cp, &(s(&cl["data"]), s(&cl["tag"])), amount)?;
                    if let Err(e) = cx.via(&envelope_item(&env, None, &[])?, "claim") {
                        // Refused (BadStatus, 0x5c975bda) because the house's claim landed first: no error.
                        f2 = cx.e.fill(&fill_id)?;
                        if f2["claimStatus"] == "None" && !e.contains("0x5c975bda") {
                            return Err(e);
                        }
                        cx.step(&claimed_words(cx.e.challenge_window()?));
                    }
                    f2 = cx.e.fill(&fill_id)?;
                    break;
                }
                if !wait && t2.elapsed() > Duration::from_secs(600) {
                    save(rec, st, cx);
                    return Ok(Back::Waiting("the house has not claimed for you yet: `p00r bridge status --wait` goes on".into()));
                }
                std::thread::sleep(cx.poll);
            }
            cx.step(&format!("claim posted (Lane P), {}: pending its challenge window", s(&f2["claimStatus"]).to_lowercase()));
        }
        // 6. The front offer: the payout sold now for test zZEC.
        if st["front"].is_null() && f2["claimStatus"] != "None" {
            let cl = st["claim"].clone();
            let to_holder = word128(&cx.e.words(&c.escrow, "settlementAmounts", json!({"fillId": fill_id}))?[0])?;
            // Open fronting: addressed to the cheapest live `final` quote, else open (fronter 0) at 90 %.
            let now = cx.e.now()?;
            let (fronter, min_out) = match pick_quote(&cx.x.quotes(), c.chain_id, &c.escrow, "final", to_holder, now) {
                Some((f, bps, m)) => {
                    cx.step(&format!("front quotes: the lowest for a posted claim is {bps} bps, from {}", short(&f)));
                    (f, m)
                }
                None => (ZERO.to_string(), to_holder * 90 / 100),
            };
            let auth = front_auth(&fill_id, &cx.me, &fronter, &c.zzec, min_out, &random_nonce()?, now + 900);
            let sig = cx.e.sign_typed(&cx.signer, "Front", &json!({"domain": cx.e.domain(), "message": serde_json::from_str::<Value>(&auth).unwrap()}))?;
            let cp_id: u64 = s(&cl["cpId"]).parse().unwrap_or(0);
            let kit = front_kit(&fill_id, cp_id, &s(&cl["tag"]), &s(&cl["data"]), &record);
            let before = cx.e.balance(&cx.me)?;
            let id = match cx.send(&front_item(&auth, &sig, &kit), "front") {
                Ok((id, _)) => id,
                // The claim stands and settles to you anyway; the offer is made again.
                Err(e) if e.starts_with(UNAVAILABLE) => match later(st, &e, "front offer") {
                    Some(b) => return Ok(b),
                    None => continue,
                },
                Err(e) => return Err(e),
            };
            cx.step(&format!("front offer: sent to the house executor (id {id}); at least {} of the {} payout", zz(min_out), zz(to_holder)));
            st["front"] = json!({"id": id, "before": before.to_string()});
            save(rec, st, cx);
            let until = Instant::now() + Duration::from_secs(FRONT_WAIT_S);
            while Instant::now() < until {
                std::thread::sleep(Duration::from_secs(2));
                if !cx.e.payout_holder(&fill_id)?.eq_ignore_ascii_case(&cx.me) {
                    let after = cx.e.balance(&cx.me)?;
                    let got = after.saturating_sub(before);
                    cx.mark("received");
                    cx.step(&format!("fast payout: received {} test zZEC, the fronter bought your payout", zz(got)));
                    return finish(st, Back::Done(format!("fill {fill_id}: {} test zZEC in your address now", zz(got))));
                }
            }
            let at = cx.e.settle_at(&fill_id)?;
            let line = format!("no fast payout offered; your zZEC arrives when the claim settles, {}", at.map(|a| format!("about {}", local_time(a))).unwrap_or_else(|| "once its challenge window has passed".into()));
            cx.step(&line);
            if !wait {
                save(rec, st, cx);
                return Ok(Back::Waiting(format!("{line}. `p00r bridge status --wait` watches it")));
            }
        }
        // 7. Watching an unfronted claim (app.js `watchUnfronted`).
        if !wait {
            save(rec, st, cx);
            return Ok(Back::Waiting(format!("fill {fill_id}: {}; `p00r bridge status --wait` watches it", fill_words(&f2, &fill_id, &[]))));
        }
        std::thread::sleep(Duration::from_secs(10));
    }
}

/// The first final checkpoint at or above `need` (app.js: looked for every 2 s, here every
/// `poll`; for at most 90 minutes). Without `wait`, one look.
fn wait_anchor(cx: &Ctx, need: u32, wait: bool) -> Result<Option<Checkpoint>, String> {
    let until = Instant::now() + Duration::from_secs(ANCHOR_WAIT_S);
    let mut said = false;
    loop {
        if let Some(cp) = cx.e.final_above(need - 1)?.filter(|cp| cp.height >= need) {
            return Ok(Some(cp));
        }
        if !wait {
            return Ok(None);
        }
        if !said {
            let long = cx.e.light_window().ok().filter(|w| *w >= 600).map(|w| format!(", about {}–{} minutes on the test network", (w + 30) / 60, (2 * w + 30) / 60)).unwrap_or_default();
            cx.step(&format!("waiting for a final checkpoint of our chain on Base at or above Zcash height {need}{long}"));
            said = true;
        }
        if Instant::now() > until {
            return Err(format!("no final checkpoint at or above Zcash height {need} in 90 minutes"));
        }
        std::thread::sleep(cx.poll.max(Duration::from_secs(10)));
    }
}

/// The Lane P proof at `cp`: the scan taken to the checkpoint's height (again from the birthday
/// when its path there is no longer kept), the note from the record. Returns (data, tag).
#[allow(clippy::too_many_arguments)]
fn prove(cx: &Ctx, zw: &mut ZWallet, st: &Value, cmx: &[u8; 32], cp: &Checkpoint, leaf: u16, amount: u128, receivers: &str, recv_root: &str, binding: &str) -> Result<(String, String), String> {
    if zw.scan.scanned().is_none_or(|h| h < cp.height) {
        zw.sync_to(Some(cp.height))?;
    }
    if zw.scan.tracked_path(cmx, cp.height).is_none() {
        cx.say("the scan no longer holds the payment's path at the checkpoint: scanning again to it");
        let mut fresh = ZWallet::open_like(zw)?;
        fresh.track(*cmx);
        fresh.sync_to(Some(cp.height))?;
        *zw = fresh;
    }
    let note = zec::note_from_parts(&st["pay"]["note"], cmx)?;
    cx.step("proving here that you paid (Lane P)");
    let c = zec::lane_p_claim(&zw.scan, &note, cmx, receivers, recv_root, leaf, amount as u64, binding, cp.height, &cp.root)?;
    if c.tag != s(&st["pay"]["tag"]) {
        return Err("the proof's tag is not the payment's".into());
    }
    cx.step(&format!("Lane P proof made here: proving key {:.1} s, proof {:.1} s, {} B", c.key_ms as f64 / 1e3, c.prove_ms as f64 / 1e3, c.proof_bytes));
    Ok((c.data, c.tag))
}

/// The `ClaimIntent` envelope with the Lane P data (app.js `signClaim`).
fn sign_claim(cx: &Ctx, fill_id: &str, cp: &Checkpoint, claim: &(String, String), amount: u128) -> Result<String, String> {
    // claimAll: a claim intent's executor also finalizes, and prices both (2026-12-08: a maxFee
    // for the claim alone was refused, "needs a fee of 65305 tzat … maxFee is 52940").
    let (max_fee, rung) = cx.e.fee_quote("claimAll", amount, "claim")?;
    let nonce = cx.e.free_nonce(&cx.me)?;
    let mut msg = cx.e.intent_fields(&max_fee, rung, &nonce, cx.e.now()? + 600);
    msg["fillId"] = json!(fill_id);
    msg["checkpointId"] = json!(cp.id);
    msg["lane"] = json!(1);
    msg["paymentTag"] = json!(claim.1);
    msg["dataHash"] = json!(api::keccak(&claim.0)?);
    cx.e.envelope(&cx.signer, "ClaimIntent", &json!({"domain": cx.e.domain(), "message": msg, "data": claim.0}), "claim")
}

// ------------------------------------------------------------------ cancel, withdraw, orders

/// Your open exit orders and what to do with each (app.js `cancel`): the site's `/rpc` sends no
/// transaction, so `p00r` cannot send `cancel` itself (as the tab's own key cannot). An order
/// returns its zZEC as credit when it expires: the house's watcher calls `reclaimExpired` for any
/// expired order. With `wait`, waits for that and says the credit.
pub fn cancel(cx: &Ctx, order: Option<&str>, wait: bool) -> Result<Value, String> {
    let mut logs = cx.logs(true, 0);
    logs.read()?;
    let evs = logs.events(cx.e.c.from_block);
    let t = cx.e.now()?;
    let mut open = vec![];
    for e in evs.iter().filter(|e| e["event"] == "OrderOpened" && e["order"]["direction"] == json!(0) && cx.is_me(&e["order"]["locker"])) {
        let id = s(&e["orderId"]);
        if order.is_some_and(|o| !o.eq_ignore_ascii_case(&id)) {
            continue;
        }
        let os = cx.e.order(&id, t)?;
        if matches!(os["phase"].as_str(), Some("Open" | "Expired")) && dec(&os["available"])? > 0 {
            open.push((id, os));
        }
    }
    let Some((id, os)) = open.pop() else {
        return Err(if order.is_some() { "that order is not an open exit of yours".into() } else { "no open exit of yours: nothing to cancel".into() });
    };
    let expiry = dec(&os["expiry"])? as u64;
    let data = api::call("cancel", &json!({"orderId": id}))?;
    cx.say(&format!("exit order {} ({}): {}, {} test zZEC not filled; expires {} (chain time), in {} s", short(&id), id, s(&os["phase"]), zz(dec(&os["available"])?), local_time(expiry), expiry.saturating_sub(t)));
    cx.say("p00r cannot send a transaction itself (the site's /rpc reads only, and the tab's own key signs typed data only). Two ways:");
    cx.say(&format!("  wait: when the order expires the house returns its zZEC to you as credit (reclaimExpired; anyone may call it); then `p00r escrow withdraw`{}", if wait { "" } else { " (`p00r bridge cancel --wait` waits for it)" }));
    cx.say(&format!("  now: send cancel from a standard EVM wallet holding your words' key (m/44'/60'/0'/0/0), with a little test ETH for gas: to {} data {data}", cx.e.c.escrow));
    if !wait {
        return Ok(json!({"orderId": id, "expiry": expiry, "cancelCalldata": data, "to": cx.e.c.escrow}));
    }
    let until = Instant::now() + Duration::from_secs(expiry.saturating_sub(t) + 1800);
    loop {
        logs.read()?;
        if let Some(e) = logs.events(cx.e.c.from_block).iter().find(|e| e["event"] == "OrderCancelled" && e["orderId"] == json!(id)) {
            let credit = cx.e.word("zzecCredit", json!({"owner": cx.me}))?;
            cx.step(&format!("cancelled: {} test zZEC credited to you in the escrow (block {}); credit now {}: `p00r escrow withdraw`", zz(dec(&e["returned"])?), e["block"], zz(credit)));
            return Ok(json!({"orderId": id, "returned": s(&e["returned"]), "credit": credit.to_string()}));
        }
        if Instant::now() > until {
            return Err("the order was not returned 30 minutes after its expiry: `p00r orders` shows it; send cancel from a wallet (above)".into());
        }
        std::thread::sleep(Duration::from_secs(30));
    }
}

/// Withdraws your credit in the escrow to your address (app.js `withdraw`): a `WithdrawIntent`
/// signed here, sent by the executor for its fee.
pub fn withdraw(cx: &Ctx) -> Result<Value, String> {
    let credit = cx.e.word("zzecCredit", json!({"owner": cx.me}))?;
    if credit == 0 {
        return Err("you have no credit in the escrow: credit comes from a cancelled or expired exit, or a bridge back whose claim settled to you".into());
    }
    let (max_fee, rung) = cx.e.fee_quote("withdraw", credit, "withdrawal")?;
    let t = cx.e.now()?;
    let nonce = cx.e.free_nonce(&cx.me)?;
    let mut msg = cx.e.intent_fields(&max_fee, rung, &nonce, t + 600);
    msg["owner"] = json!(cx.me);
    msg["to"] = json!(cx.me);
    msg["amount"] = json!(credit.to_string());
    let env = cx.e.envelope(&cx.signer, "WithdrawIntent", &json!({"domain": cx.e.domain(), "message": msg}), "withdraw")?;
    cx.step(&format!("signed here: a withdrawal of {} (fee at most {})", zz(credit), zz(max_fee.parse().unwrap_or(0))));
    let before = cx.e.balance(&cx.me)?;
    let rc = cx.via(&envelope_item(&env, None, &[])?, "withdraw")?;
    let ev = cx.e.decode(&rc["logs"]).into_iter().find(|e| e["event"] == "Withdrawn" && cx.is_me(&e["from"]) && cx.is_me(&e["to"])).ok_or("no Withdrawn event in the receipt")?;
    let after = cx.e.balance(&cx.me)?;
    cx.step(&format!("withdrawn: {} test zZEC back in your address; balance {} ({})", zz(dec(&ev["zzec"])?), zz(after), s(&rc["transactionHash"])));
    Ok(json!({"withdrawn": s(&ev["zzec"]), "tx": rc["transactionHash"], "before": before.to_string(), "after": after.to_string()}))
}

/// Your orders and fills (app.js `refreshMine`): exit orders you opened, fills of them, fills
/// reserved for you, withdrawals; your credit and balance.
pub fn orders(cx: &Ctx) -> Result<Value, String> {
    let mut logs = cx.logs(true, 0);
    logs.read()?;
    let evs = logs.events(cx.e.c.from_block);
    let t = cx.e.now()?;
    let mut mine = vec![];
    let mut rows = vec![];
    let mut z_tip: Option<Option<u64>> = None;
    for e in &evs {
        if e["event"] == "OrderOpened" && cx.is_me(&e["order"]["locker"]) {
            let id = s(&e["orderId"]);
            mine.push(id.clone());
            let os = cx.e.order(&id, t)?;
            let what = if e["order"]["direction"] == json!(0) { "exit order" } else { "entry order" };
            rows.push(json!({"what": what, "id": id, "amount": zz(dec(&e["order"]["amount"])?), "state": format!("{}, {} available", s(&os["phase"]), zz(dec(&os["available"])?)), "block": e["block"]}));
        } else if e["event"] == "FillReserved" && (cx.is_me(&e["beneficiary"]) || mine.contains(&s(&e["orderId"]))) {
            let id = s(&e["fillId"]);
            let f = cx.e.fill(&id)?;
            let mut words = fill_words(&f, &id, &evs);
            let what = if cx.is_me(&e["beneficiary"]) {
                if f["status"] == "Reserved" && f["claimStatus"] == "None" {
                    // Our chain's height once, for the pay-by (app.js refreshMine, zcHeight).
                    let tip = *z_tip.get_or_insert_with(|| zec::info(cx.e.t).ok().map(|i| u64::from(i.tip)));
                    words = entry_fill_state(&f, tip).unwrap_or(words);
                }
                if !cx.e.payout_holder(&id)?.eq_ignore_ascii_case(&cx.me) {
                    words += "; payout sold to a fronter";
                }
                "entry fill"
            } else {
                "exit fill"
            };
            rows.push(json!({"what": what, "id": format!("fill {id}"), "amount": zz(dec(&e["amount"])?), "state": words, "block": e["block"]}));
        } else if e["event"] == "Withdrawn" && cx.is_me(&e["from"]) {
            rows.push(json!({"what": "withdrawal", "id": s(&e["tx"]), "amount": zz(dec(&e["zzec"])?), "state": "done", "block": e["block"]}));
        }
    }
    let credit = cx.e.word("zzecCredit", json!({"owner": cx.me}))?;
    let bal = cx.e.balance(&cx.me)?;
    Ok(json!({"address": cx.me, "rows": rows, "credit": zz(credit), "balance": zz(bal), "about": about(bal)}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::site::Config;

    fn cfg() -> BridgeCfg {
        let v: Value = serde_json::from_str(include_str!("../../../infra/private-testnet/web-c-84532/config.json")).unwrap();
        BridgeCfg::parse(&Config::parse(v).unwrap()).unwrap()
    }

    /// The bridge back's record: sealed to the words, 0600, opened only with the same words and
    /// deployment, named by a key id that is not an address.
    #[test]
    fn the_record_is_sealed_to_the_words() {
        let dir = std::env::temp_dir().join(format!("p00r-record-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let c = cfg();
        let r = Record::new(&dir, &[1; 64], &c);
        assert_eq!(r.load().unwrap(), None);
        let v = json!({"fillId": "7", "pay": {"opening": "secret-opening"}});
        r.save(&v).unwrap();
        assert_eq!(r.load().unwrap(), Some(v));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(r.path()).unwrap().permissions().mode() & 0o777, 0o600);
        let raw = std::fs::read(r.path()).unwrap();
        assert!(!raw.windows(14).any(|w| w == b"secret-opening"), "nothing in the clear");
        let name = r.path().file_name().unwrap().to_str().unwrap().to_string();
        assert!(name.starts_with("bridge-84532-") && name.ends_with(".sealed"), "{name}");
        // Other words: another file; this file under other words does not open.
        let other = Record::new(&dir, &[2; 64], &c);
        assert_ne!(other.path(), r.path());
        std::fs::copy(r.path(), other.path()).unwrap();
        assert!(other.load().unwrap_err().contains("does not open"));
        r.remove();
        assert_eq!(r.load().unwrap(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_late_kit_waits_for_the_house_and_a_claimed_fill_never_falls_back() {
        // Resume.js claimStep's table, the same here: fill 189 (2026-12-08) handed its kit after
        // the head start ended, and the CLI must give the house KIT_WAIT_S before a fallback.
        assert_eq!(claim_step("Reserved", "None", 1_000, 5_000, 0), "wait");
        assert_eq!(claim_step("Reserved", "None", 1_000, 5_000, KIT_WAIT_S - 1), "wait");
        assert_eq!(claim_step("Reserved", "None", 1_000, 5_000, KIT_WAIT_S), "fallback");
        assert_eq!(claim_step("Reserved", "None", 6_000, 5_000, 999), "wait", "the head start still on");
        assert_eq!(claim_step("Reserved", "None", 0, 5_000, 999), "wait", "no final checkpoint above hProof yet");
        assert_eq!(claim_step("Reserved", "Pending", 1_000, 5_000, 999), "claimed");
        assert_eq!(claim_step("Settled", "None", 1_000, 5_000, 999), "claimed");
        assert_eq!(claimed_words(1_200), "the house claimed for you; it settles after the challenge window (~20 min)");
    }

    /// 2026-12-09, fill 339: the house fronted 11 s after the offer and `p00r-sdk-demo zb-back
    /// --wait` went on to the final checkpoint (killed at 1,800 s). The early front's payout ends
    /// the bridge back unless this run is to prove for the house first.
    #[test]
    fn the_early_fronts_payout_ends_the_wait_unless_proving_for_the_house() {
        let early = json!({"early": {"id": "f1", "minOut": "620122"}});
        assert!(early_front_done(true, &early, "None", true, false), "the demo: --wait, no handProof");
        assert!(early_front_done(true, &early, "None", false, true), "no --wait");
        assert!(!early_front_done(true, &early, "None", true, true), "the CLI's --wait proves for the house first");
        assert!(!early_front_done(false, &early, "None", true, false), "not fronted yet");
        assert!(!early_front_done(true, &early, "Pending", true, false), "a claim posted: the usual way");
        let no_offer = json!({"amount": "800000"});
        assert!(!early_front_done(true, &no_offer, "None", true, false), "no early offer from this record");
        let claimed = json!({"early": {"id": "f1"}, "claim": {"kit": "k"}});
        assert!(!early_front_done(true, &claimed, "None", true, false));
    }

    #[test]
    fn paid_to_received_needs_both_moments() {
        let t = |v: &[(&str, f64)]| v.iter().map(|(k, s)| (k.to_string(), *s)).collect::<Vec<_>>();
        assert_eq!(paid_to_received(&t(&[("paid", 30.5), ("received", 121.0)])), Some(90.5));
        assert_eq!(paid_to_received(&t(&[("received", 3.0)])), None, "paid in an earlier run");
        assert_eq!(paid_to_received(&t(&[("paid", 3.0)])), None);
        assert_eq!(paid_to_received(&t(&[("received", 3.0), ("paid", 9.0)])), None);
    }

    #[test]
    fn no_order_line_as_the_tab() {
        assert_eq!(no_order_line(1_000_000, 907_702, Some(3)), "no provider has 0.01000000 test zZEC on offer right now; the house refills its offer every 3 min; try a smaller amount up to 0.00907702, or wait");
        assert_eq!(no_order_line(800_000, 500_000, Some(3)), "no provider has 0.00800000 test zZEC on offer right now; the house refills its offer every 3 min; try a smaller amount up to 0.00500000, or wait");
        assert!(no_order_line(800_000, 10_000_000, Some(3)).ends_with("; the orders on offer take larger fills only, so wait"));
        assert_eq!(no_order_line(800_000, 0, None), "no provider has 0.00800000 test zZEC on offer right now; nothing smaller is on offer either, so wait");
    }

    #[test]
    fn a_fill_past_its_pay_by_height_has_lapsed() {
        let f = json!({"status": "Reserved", "claimStatus": "None", "hPay": "8880"});
        assert_eq!(entry_fill_state(&f, Some(9_300)).unwrap(), "lapsed: not paid by Zcash height 8880; the reservation is released when anyone calls expireFill, once claims on the fill close");
        assert!(entry_fill_state(&f, Some(8_879)).unwrap().starts_with("lapsed"), "the next block is the pay-by height");
        assert_eq!(entry_fill_state(&f, Some(8_800)).unwrap(), "Reserved: pay by Zcash height 8880");
        assert_eq!(entry_fill_state(&f, None).unwrap(), "Reserved: pay by Zcash height 8880");
        assert_eq!(entry_fill_state(&json!({"status": "Reserved", "claimStatus": "Pending", "hPay": "8880"}), Some(9_300)), None);
    }

    #[test]
    fn fill_words_as_the_tab() {
        let f = json!({"status": "Reserved", "claimStatus": "None", "hPay": 120});
        assert_eq!(fill_words(&f, "1", &[]), "reserved: pay by Zcash height 120");
        assert_eq!(fill_words(&json!({"status": "Reserved", "claimStatus": "Pending"}), "1", &[]), "claim pending");
        assert_eq!(fill_words(&json!({"status": "Settled"}), "1", &[]), "settled");
        let evs = [json!({"event": "ClaimPosted", "fillId": "1"}), json!({"event": "FillReleased", "fillId": "1", "slashed": true})];
        assert!(fill_words(&json!({"status": "Released"}), "1", &evs).contains("challenged"));
        assert!(fill_words(&json!({"status": "Released"}), "1", &[]).contains("closed before a claim"));
    }
}
