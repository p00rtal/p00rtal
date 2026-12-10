//! The tab's entry points (wasm32 only). `spike(seed)` derives a key from a 64-byte seed,
//! builds the proving key once per instance, then builds, proves and signs one payment to a
//! fixture receiver with a fill memo, and returns timings and the raw transaction as JSON.
//! The note it spends is a fixture in a one-leaf tree. `ZWallet` (W3) is the visitor's wallet:
//! address, scan, balance, and a payment from a scanned note.

use crate::*;
use rand::{SeedableRng, rngs::{StdRng, SysRng}};
use std::sync::OnceLock;
use wasm_bindgen::prelude::*;

fn now_ms() -> f64 {
    js_sys::Date::now()
}

static PK: OnceLock<ProvingKey> = OnceLock::new();

/// Builds the action proving key (once per instance); returns the milliseconds it took.
#[wasm_bindgen]
pub fn build_key() -> f64 {
    let t = now_ms();
    PK.get_or_init(proving_key);
    now_ms() - t
}

/// Builds the Lane P proving key (once per instance); returns the milliseconds it took.
#[wasm_bindgen]
pub fn build_lane_p_key() -> f64 {
    let t = now_ms();
    crate::lanep::keys();
    now_ms() - t
}

/// W4's bench: one Lane P proof of a random note (the key built first if needed), timed.
#[wasm_bindgen]
pub fn bench_lane_p() -> Result<String, JsError> {
    let key_ms = build_lane_p_key();
    let mut rng = StdRng::try_from_rng(&mut SysRng).map_err(|_| JsError::new("crypto.getRandomValues"))?;
    let t = now_ms();
    let n = crate::lanep::bench_proof(crate::lanep::keys(), &mut rng).map_err(je)?;
    Ok(format!("{{\"key_ms\":{key_ms:.0},\"prove_ms\":{:.0},\"proof_bytes\":{n}}}", now_ms() - t))
}

/// One payment, built in this instance. `seed`: 64 bytes (a BIP 39 seed).
#[wasm_bindgen]
pub fn spike(seed: &[u8]) -> Result<String, JsError> {
    let seed: &[u8; 64] = seed.try_into().map_err(|_| JsError::new("seed must be 64 bytes"))?;
    let mut rng = StdRng::try_from_rng(&mut SysRng).map_err(|_| JsError::new("crypto.getRandomValues"))?;
    let key_ms = build_key();
    let pk = PK.get().expect("built above");

    let t0 = now_ms();
    let sk = spending_key(seed, 0).map_err(|e| JsError::new(&e.0))?;
    let fvk = FullViewingKey::from(&sk);
    let note = fixture_note(&fvk, 1_000_000, &mut rng).map_err(|e| JsError::new(&e.0))?;
    let (anchor, path) = single_leaf_witness(&note);
    let lp = FullViewingKey::from(&SpendingKey::from_bytes([7; 32]).expect("fixture key"));
    let req = Request { to: lp.address_at(3u32, Scope::External), amount: 250_000, memo: p00r_memo::fill_memo(&[0x42; 32]), target_height: 1_000, expiry: 1_020 };
    let u = build_unproven(&sk, Spendable { note, path }, anchor, &req, &mut rng).map_err(|e| JsError::new(&e.0))?;
    let t1 = now_ms();
    let p = prove_and_sign(pk, u, &mut rng).map_err(|e| JsError::new(&e.0))?;
    let t2 = now_ms();
    let hex: String = p.raw.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!(
        "{{\"key_ms\":{key_ms:.0},\"build_ms\":{:.1},\"prove_sign_ms\":{:.0},\"tx_bytes\":{},\"txid\":\"{}\",\"fee\":{},\"raw\":\"{hex}\"}}",
        t1 - t0,
        t2 - t1,
        p.raw.len(),
        p.txid,
        p.fee
    ))
}

// ------------------------------------------------------------------ W3: the wallet in the tab

/// The visitor's Zcash wallet in this instance: the spending key from the seed, the scan
/// (`crate::scan`), and payments from the notes it finds. Memory only; dropping it (or the
/// worker) forgets everything.
#[wasm_bindgen]
pub struct ZWallet {
    sk: SpendingKey,
    scan: crate::scan::Scanner,
    /// The entry's payment to an LP's receiver (W5), until the tab closes.
    fill: Option<FillPayment>,
}

/// What the claim needs of the fill payment this tab sent.
struct FillPayment {
    note: orchard::Note,
    cmx: [u8; 32],
    receivers: crate::lanep::Receivers,
    leaf: u16,
    amount: u64,
    binding: [u8; 32],
}

fn je(e: crate::Error) -> JsError {
    JsError::new(&e.0)
}

/// One chunk scanned, and what it did and took, as JSON (`ZWallet::scan`, `ZView::scan`).
fn scan_json(scan: &mut crate::scan::Scanner, chunk: &[u8]) -> Result<String, JsError> {
    let t = now_ms();
    let s = scan.scan_chunk(chunk).map_err(je)?;
    Ok(format!(
        "{{\"blocks\":{},\"skipped\":{},\"first\":{},\"last\":{},\"ironwood\":{},\"orchard\":{},\"sapling\":{},\"found\":{},\"spent\":{},\"ms\":{:.1},\"bytes\":{}}}",
        s.blocks,
        s.skipped,
        s.first,
        s.last,
        s.ironwood_actions,
        s.orchard_actions,
        s.sapling_outputs,
        s.found,
        s.spent,
        now_ms() - t,
        chunk.len()
    ))
}

/// The balance and notes as JSON (values in zatoshi; `ZWallet::state`, `ZView::state`).
fn state_json(scan: &crate::scan::Scanner, depth: u32) -> String {
    let b = scan.balance(depth);
    let notes: Vec<String> = scan
        .notes
        .iter()
        .map(|n| {
            format!(
                "{{\"height\":{},\"value\":{},\"change\":{},\"spent\":{},\"spentTx\":{},\"pending\":{}}}",
                n.height,
                n.value,
                n.internal,
                n.spent.map_or("null".into(), |h| h.to_string()),
                n.spent_tx.map_or("null".into(), |h| format!("\"{}\"", crate::scan::hex(&h))),
                n.pending
            )
        })
        .collect();
    format!(
        "{{\"scanned\":{},\"total\":{},\"spendable\":{},\"unspent\":{},\"treeSize\":{},\"memory\":{},\"notes\":[{}]}}",
        scan.scanned().map_or(-1, |h| h as i64),
        b.total,
        b.spendable,
        b.notes,
        scan.tree_size(),
        scan.memory_estimate(),
        notes.join(",")
    )
}

/// The explorer's viewing-key check (roadmap X2; DECISIONS 2026-12-06): a scan with a unified
/// full viewing key pasted into the tab. It finds the notes and spends the key's wallet finds,
/// and holds no spending key, so it cannot pay. Memory only, like `ZWallet`.
#[wasm_bindgen]
pub struct ZView {
    scan: crate::scan::Scanner,
}

#[wasm_bindgen]
impl ZView {
    /// `ufvk`: a unified full viewing key (testnet or regtest) with an Ironwood part.
    #[wasm_bindgen(constructor)]
    pub fn new(ufvk: &str) -> Result<ZView, JsError> {
        Ok(ZView { scan: crate::scan::Scanner::new(crate::scan::parse_ufvk(ufvk).map_err(je)?) })
    }

    /// The key's unified address (`utest1…`), the one its wallet shows.
    pub fn address(&self) -> String {
        crate::scan::unified_address(self.scan.fvk())
    }

    /// As `ZWallet::start`.
    pub fn start(&mut self, tree_height: f64, ironwood_tree_hex: &str) -> Result<(), JsError> {
        self.scan.start(tree_height as i64, ironwood_tree_hex).map_err(je)
    }

    /// As `ZWallet::next_height`.
    pub fn next_height(&self) -> f64 {
        self.scan.next_height().map_or(-1.0, |h| h as f64)
    }

    /// As `ZWallet::scan`.
    pub fn scan(&mut self, chunk: &[u8]) -> Result<String, JsError> {
        scan_json(&mut self.scan, chunk)
    }

    /// As `ZWallet::check_root`.
    pub fn check_root(&self, height: f64, ironwood_tree_hex: &str) -> Result<bool, JsError> {
        self.scan.check_root(height as i64, ironwood_tree_hex).map_err(je)
    }

    /// As `ZWallet::state`.
    pub fn state(&self, depth: u32) -> String {
        state_json(&self.scan, depth)
    }
}

#[wasm_bindgen]
impl ZWallet {
    /// `seed`: 64 bytes (a BIP 39 seed); ZIP 32 account 0, coin type 1. The caller wipes it.
    #[wasm_bindgen(constructor)]
    pub fn new(seed: &[u8]) -> Result<ZWallet, JsError> {
        let seed: &[u8; 64] = seed.try_into().map_err(|_| JsError::new("seed must be 64 bytes"))?;
        let sk = spending_key(seed, 0).map_err(je)?;
        let scan = crate::scan::Scanner::new(FullViewingKey::from(&sk));
        Ok(ZWallet { sk, scan, fill: None })
    }

    /// The unified address (`utest1…`, one Ironwood receiver).
    pub fn address(&self) -> String {
        crate::scan::unified_address(self.scan.fvk())
    }

    /// Starts the scan after block `tree_height` from its Ironwood tree state (bridge `/zc/v1/tree/<k>`).
    pub fn start(&mut self, tree_height: f64, ironwood_tree_hex: &str) -> Result<(), JsError> {
        self.scan.start(tree_height as i64, ironwood_tree_hex).map_err(je)
    }

    /// The next height to scan (−1 before `start`).
    pub fn next_height(&self) -> f64 {
        self.scan.next_height().map_or(-1.0, |h| h as f64)
    }

    /// Scans one chunk (bridge `/zc/v1/blocks/<k>`); returns what it did and took, as JSON.
    pub fn scan(&mut self, chunk: &[u8]) -> Result<String, JsError> {
        scan_json(&mut self.scan, chunk)
    }

    /// Whether the scanned root after `height` equals the light server's tree state there.
    pub fn check_root(&self, height: f64, ironwood_tree_hex: &str) -> Result<bool, JsError> {
        self.scan.check_root(height as i64, ironwood_tree_hex).map_err(je)
    }

    /// The balance and notes as JSON (values in zatoshi). `depth`: blocks before a note counts
    /// as spendable (1 = mined).
    pub fn state(&self, depth: u32) -> String {
        state_json(&self.scan, depth)
    }

    /// Read only: the notes to this account in the light server's mempool (bridge
    /// `/zc/v1/mempool`), trial-decrypted here; the wallet's notes and balance are not changed.
    /// `{"txs","ironwood","ms","seen":[{"txid","value","change"}]}` (txid in internal byte order,
    /// as `spentTx`; values in zatoshi).
    pub fn mempool_seen(&self, data: &[u8]) -> Result<String, JsError> {
        let t = now_ms();
        let l = self.scan.mempool_seen(data).map_err(je)?;
        let seen: Vec<String> = l.seen.iter().map(|s| format!("{{\"txid\":\"{}\",\"value\":{},\"change\":{}}}", crate::scan::hex(&s.txid), s.value, s.internal)).collect();
        Ok(format!("{{\"txs\":{},\"ironwood\":{},\"ms\":{:.1},\"seen\":[{}]}}", l.txs, l.ironwood_actions, now_ms() - t, seen.join(",")))
    }

    /// The unified full viewing key (`uviewtest1…`, roadmap X2): sees every note and spend of
    /// this account, cannot spend.
    pub fn ufvk(&self) -> String {
        crate::scan::unified_fvk(self.scan.fvk())
    }

    /// The unified incoming viewing key (`uivktest1…`): what this account received only.
    pub fn uivk(&self) -> String {
        crate::scan::unified_ivk(self.scan.fvk())
    }

    /// Builds, proves and signs a payment of `amount` zatoshi to `to` (a unified address with an
    /// Ironwood receiver) with the fill memo of `binding_hex` (32 bytes), from one scanned note,
    /// anchored at the scanned tip, for the next block, expiring `expiry_delta` blocks later.
    /// The note is then held as pending. Returns the raw transaction and timings as JSON.
    pub fn pay(&mut self, to: &str, amount: f64, binding_hex: &str, expiry_delta: u32) -> Result<String, JsError> {
        let to = crate::scan::ironwood_receiver(to).map_err(je)?;
        let binding: [u8; 32] = crate::scan::unhex(binding_hex).map_err(je)?.try_into().map_err(|_| JsError::new("the binding is 32 bytes"))?;
        let amount = amount as u64;
        let fee = fee(ACTIONS).map_err(je)?;
        let tip = self.scan.scanned().ok_or_else(|| JsError::new("scan first"))?;
        let (i, spendable, anchor) = self.scan.pick(amount + fee, 1).ok_or_else(|| JsError::new(&format!("no single note holds {} zat (the amount and the fee {fee}) yet", amount + fee)))?;
        let mut rng = StdRng::try_from_rng(&mut SysRng).map_err(|_| JsError::new("crypto.getRandomValues"))?;
        let key_ms = build_key();
        let pk = PK.get().expect("built above");
        let req = Request { to, amount, memo: p00r_memo::fill_memo(&binding), target_height: tip + 1, expiry: tip + 1 + expiry_delta };
        let t0 = now_ms();
        let u = build_unproven(&self.sk, spendable, anchor, &req, &mut rng).map_err(je)?;
        let t1 = now_ms();
        let p = prove_and_sign(pk, u, &mut rng).map_err(je)?;
        let t2 = now_ms();
        self.scan.mark_pending(i);
        Ok(format!(
            "{{\"key_ms\":{key_ms:.0},\"build_ms\":{:.1},\"prove_sign_ms\":{:.0},\"tx_bytes\":{},\"txid\":\"{}\",\"fee\":{},\"action\":{},\"opening\":\"{}\",\"anchor_height\":{tip},\"expiry\":{},\"raw\":\"{}\"}}",
            t1 - t0,
            t2 - t1,
            p.raw.len(),
            p.txid,
            p.fee,
            p.action_index,
            crate::scan::hex(&p.opening.0),
            req.expiry,
            crate::scan::hex(&p.raw)
        ))
    }

    /// W5: pays an LP's fill. `receivers_json` is the order's published receivers, refused
    /// unless they open `recv_root` (the order's, from the escrow); the payment goes to receiver
    /// `leaf` with the fill memo of `binding_hex` (the escrow's `fillBinding`), expires at
    /// `expiry_height` (the fill's `hPay`), and its output is tracked for the claim.
    pub fn pay_fill(&mut self, receivers_json: &str, recv_root: &str, leaf: u16, amount: f64, binding_hex: &str, expiry_height: u32) -> Result<String, JsError> {
        let receivers = crate::lanep::Receivers::parse(receivers_json, recv_root).map_err(je)?;
        let (to, _, _) = receivers.leaf(leaf).map_err(je)?;
        let binding: [u8; 32] = crate::scan::unhex(binding_hex.trim_start_matches("0x")).map_err(je)?.try_into().map_err(|_| JsError::new("the binding is 32 bytes"))?;
        let amount = amount as u64;
        let fee = fee(ACTIONS).map_err(je)?;
        let tip = self.scan.scanned().ok_or_else(|| JsError::new("scan first"))?;
        if expiry_height <= tip + 1 {
            return Err(JsError::new(&format!("the fill's pay window has ended (hPay {expiry_height}, our chain at {tip})")));
        }
        let (i, spendable, anchor) = self.scan.pick(amount + fee, 1).ok_or_else(|| JsError::new(&format!("no single note holds {} zat (the amount and the fee {fee}) yet", amount + fee)))?;
        let mut rng = StdRng::try_from_rng(&mut SysRng).map_err(|_| JsError::new("crypto.getRandomValues"))?;
        let key_ms = build_key();
        let pk = PK.get().expect("built above");
        let req = Request { to, amount, memo: p00r_memo::fill_memo(&binding), target_height: tip + 1, expiry: expiry_height };
        let t0 = now_ms();
        let u = build_unproven(&self.sk, spendable, anchor, &req, &mut rng).map_err(je)?;
        let t1 = now_ms();
        let p = prove_and_sign(pk, u, &mut rng).map_err(je)?;
        let t2 = now_ms();
        self.scan.mark_pending(i);
        self.scan.track(p.cmx);
        let tag = p00r_memo::payment_tag(&p.note);
        // PQ15: the receiver leaf's salt and path, for the v2 dispute record a front offer carries.
        let (recv_salt, recv_path) = receivers.leaf_opening_hex(leaf).map_err(je)?;
        let recv_path = recv_path.iter().map(|h| format!("\"{h}\"")).collect::<Vec<_>>().join(",");
        self.fill = Some(FillPayment { note: p.note, cmx: p.cmx, receivers, leaf, amount, binding });
        Ok(format!(
            "{{\"key_ms\":{key_ms:.0},\"build_ms\":{:.1},\"prove_sign_ms\":{:.0},\"tx_bytes\":{},\"txid\":\"{}\",\"fee\":{},\"action\":{},\"opening\":\"{}\",\"tag\":\"0x{}\",\"recv_salt\":\"{recv_salt}\",\"recv_path\":[{recv_path}],\"anchor_height\":{tip},\"expiry\":{},\"raw\":\"{}\"}}",
            t1 - t0,
            t2 - t1,
            p.raw.len(),
            p.txid,
            p.fee,
            p.action_index,
            crate::scan::hex(&p.opening.0),
            crate::scan::hex(&tag),
            req.expiry,
            crate::scan::hex(&p.raw)
        ))
    }

    /// Resume (a tab reloaded or restored from its words after paying a fill): finds the fill
    /// payment in `raw`, a transaction this account sent (mined at `height`, fetched from the
    /// bridge's `/zc/v1/tx/<hex>` by the id the scan saw spend one of its notes), with the
    /// account's outgoing viewing key, held to the memo rule for `binding_hex`, receiver `leaf`
    /// of the order's receivers (checked against `recv_root`) and `amount`. When found, it is
    /// this tab's fill payment for `lane_p_claim`, and its output is tracked: rescan from a height
    /// at or below the one it was mined at so the scan keeps its path. Returns `{"found":false}`
    /// or the fields `pay_fill` returns for the claim and the front (no raw transaction).
    pub fn recover_fill(&mut self, raw: &[u8], height: u32, receivers_json: &str, recv_root: &str, leaf: u16, amount: f64, binding_hex: &str) -> Result<String, JsError> {
        let receivers = crate::lanep::Receivers::parse(receivers_json, recv_root).map_err(je)?;
        let binding: [u8; 32] = crate::scan::unhex(binding_hex.trim_start_matches("0x")).map_err(je)?.try_into().map_err(|_| JsError::new("the binding is 32 bytes"))?;
        let amount = amount as u64;
        let Some(r) = crate::lanep::recover_fill_payment(self.scan.fvk(), raw, height, &receivers, leaf, amount, binding).map_err(je)? else {
            return Ok("{\"found\":false}".into());
        };
        let tag = p00r_memo::payment_tag(&r.note);
        let (recv_salt, recv_path) = receivers.leaf_opening_hex(leaf).map_err(je)?;
        let recv_path = recv_path.iter().map(|h| format!("\"{h}\"")).collect::<Vec<_>>().join(",");
        self.scan.track(r.cmx);
        self.fill = Some(FillPayment { note: r.note, cmx: r.cmx, receivers, leaf, amount, binding });
        Ok(format!(
            "{{\"found\":true,\"txid\":\"{}\",\"txidRaw\":\"{}\",\"action\":{},\"opening\":\"{}\",\"tag\":\"0x{}\",\"recv_salt\":\"{recv_salt}\",\"recv_path\":[{recv_path}],\"expiry\":{}}}",
            r.txid,
            crate::scan::hex(&r.txid_raw),
            r.action,
            crate::scan::hex(&r.opening.0),
            crate::scan::hex(&tag),
            r.expiry
        ))
    }

    /// C3: 256 fresh one-time receivers of this account for an exit (bridge out), as the house
    /// user makes its Lane P receivers: diversified addresses at a random order sequence, a random
    /// salt each. Returns `{"root":"0x…","file":{"lane":"P","leaves":[…]}}`: `root` goes in the
    /// order as `recvRoot`, `file` to the executor with the sealed open intent, for the LP. The
    /// scan already finds notes to them (the account's incoming viewing key).
    pub fn exit_receivers(&self) -> Result<String, JsError> {
        let mut rng = StdRng::try_from_rng(&mut SysRng).map_err(|_| JsError::new("crypto.getRandomValues"))?;
        let seq = crate::lanep::exit_seq(rand::Rng::next_u64(&mut rng));
        let e = crate::lanep::exit_receivers(self.scan.fvk(), seq, |_| {
            let mut s = [0u8; 32];
            rand::Rng::fill_bytes(&mut rng, &mut s);
            s
        });
        Ok(format!("{{\"root\":\"0x{}\",\"file\":{}}}", crate::scan::hex(&e.root), e.file))
    }

    /// The height of the block holding the fill payment, once scanned (−1 before).
    pub fn fill_mined(&self) -> f64 {
        self.fill.as_ref().and_then(|f| self.scan.tracked_mined(&f.cmx)).map_or(-1.0, f64::from)
    }

    /// W5: the Lane P claim of the fill payment, anchored at the final checkpoint at
    /// `anchor_height` whose `ironwoodRoot` is `anchor_root_hex` (little-endian, as the light
    /// client stores it). Refused unless our scan's root there is that root. Returns
    /// `{data, tag, key_ms, prove_ms, proof_bytes}`.
    pub fn lane_p_claim(&self, anchor_height: u32, anchor_root_hex: &str) -> Result<String, JsError> {
        let f = self.fill.as_ref().ok_or_else(|| JsError::new("no fill payment in this tab"))?;
        let want: [u8; 32] = crate::scan::unhex(anchor_root_hex.trim_start_matches("0x")).map_err(je)?.try_into().map_err(|_| JsError::new("the root is 32 bytes"))?;
        let (path, root) = self.scan.tracked_path(&f.cmx, anchor_height).ok_or_else(|| JsError::new(&format!("this scan holds no path for the payment at height {anchor_height}")))?;
        if root != want {
            return Err(JsError::new(&format!("the checkpoint's Ironwood root at {anchor_height} is not the one our scan computed: not proving")));
        }
        let key_ms = build_lane_p_key();
        let mut rng = StdRng::try_from_rng(&mut SysRng).map_err(|_| JsError::new("crypto.getRandomValues"))?;
        let t = now_ms();
        let c = crate::lanep::prove(crate::lanep::keys(), &f.note, &path, root, &f.receivers, f.leaf, f.amount, f.binding, &mut rng).map_err(je)?;
        Ok(format!(
            "{{\"data\":\"0x{}\",\"tag\":\"0x{}\",\"key_ms\":{key_ms:.0},\"prove_ms\":{:.0},\"proof_bytes\":{}}}",
            crate::scan::hex(&c.data),
            crate::scan::hex(&c.tag),
            now_ms() - t,
            c.proof_bytes
        ))
    }
}
