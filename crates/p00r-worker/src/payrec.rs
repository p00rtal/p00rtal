//! The LP's **payment store**: every fill payment is written here, signed, before it is
//! broadcast (an internal record §3.1, drill K34).
//!
//! A broadcast whose reply is lost has an *unknown* outcome: the node may hold the transaction
//! even though `sendrawtransaction` returned an error. A worker that then builds a fresh
//! payment can pay the same fill twice once the first is mined. So:
//!
//! - **Before the broadcast**, the signed bytes, the txid, the Lane P opening (or the Lane T
//!   output), the inputs, the paying address and the expiry (`hPay`) go to
//!   `LP_DATA/payments.p00rs` (default `lp-<NAME>/payments.p00rs` next to STATE), sealed like
//!   the paid book (src/journal.rs; BD1q): a temporary file of mode 0600, fsynced, renamed over
//!   the old one, then the directory fsynced. If that write fails, nothing is broadcast. A plain
//!   `payments.json` from before BD1q is merged in, sealed and removed when the store opens.
//! - **A stored payment is retried, not rebuilt.** Each round looks its txid up on our own node
//!   (`getrawtransaction`, never a public source: a lookup discloses interest) and, if the node
//!   definitely doesn't know it, rebroadcasts the same bytes until `hPay`.
//! - **One exception: an explicit rejection of the first broadcast.** If the node answered the
//!   very first `sendrawtransaction` with a rejection (a JSON-RPC error, codes -22, -25, -26;
//!   never a lost reply, a timeout or "already known"), the bytes were never accepted anywhere,
//!   since we broadcast only to our own node. The payment is then re-planned **once**, and only
//!   when a later round confirms that the node still doesn't know the txid and that every input
//!   is still unspent. The new payment must spend at least one of the old one's inputs, so the
//!   two can never both be mined. The old record is kept beside the new one and is looked up
//!   too.
//! - **Dead only when it is definite.** Past `hPay`, a payment is marked dead (the fill is
//!   dropped, never repaid) only after a definite "not found" (code -5) that is confirmed,
//!   either by its inputs still being unspent or by a second "not found" on a later round. Any
//!   RPC or transport error keeps it pending and raises an alert.
//! - **The spent-coin list** is every live stored payment's inputs until its expiry height. The
//!   wallet restores it at start-up, so a restarted worker doesn't pick the coins of its own
//!   unmined payment.
//!
//! The file holds openings, which are secret until a dispute: the same class of data as the paid
//! book (`paid.p00rs`), and sealed the same way. A store that doesn't open (another key, or
//! altered) stops the LP: read as empty, it would pay again.

use crate::journal::Sealer;
use alloy_primitives::{B256, U256};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Blocks past a record's expiry before it is pruned (about 7 h at 25 s). The paid book keeps
/// what disputes need; this file only has to outlive the payment's chance to be mined.
pub const PRUNE_AFTER: u32 = 1_000;

/// At most this many re-plans per fill, and only after an explicit first-broadcast rejection.
pub const MAX_REPLANS: u32 = 1;

/// One fill payment, signed and stored before its first broadcast.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayRecord {
    pub fill_id: U256,
    pub lane: u8,
    pub txid: String,
    /// The signed transaction, hex.
    pub raw: String,
    /// Lane T: the paying output (vout). Lane P: the Ironwood action index.
    pub index: u32,
    pub tag: B256,
    /// Lane P: `pk_d ‖ esk` of the paying output (hex), secret until a dispute.
    pub opening: Option<String>,
    /// The t-address the inputs belong to (to check they are unspent).
    pub from: String,
    /// The outpoints the payment spends.
    pub inputs: Vec<(String, u32)>,
    /// `nExpiryHeight`: the fill's `hPay`.
    pub expiry: u32,
    pub amount: u64,
    pub fee: u64,
    /// Broadcast attempts so far.
    pub broadcasts: u32,
    /// The node's rejection of the *first* broadcast, if it rejected it explicitly.
    pub rejected: Option<String>,
    /// How many times this fill's payment was re-planned (at most [`MAX_REPLANS`]).
    pub replans: u32,
    /// Definite "not found" reads past `hPay` (two mark it dead).
    pub misses: u32,
    /// The payment this one replaced after an explicit rejection: still looked up.
    pub prev: Option<Box<PayRecord>>,
    /// Written to the paid book.
    pub recorded: bool,
    /// Past its expiry and definitely unknown to our node: it can never be mined.
    pub dead: bool,
}

impl PayRecord {
    /// A record for a payment about to be broadcast for the first time.
    #[allow(clippy::too_many_arguments)]
    pub fn new(fill_id: U256, lane: u8, txid: String, raw: String, index: u32, tag: B256, opening: Option<String>, from: String, inputs: Vec<(String, u32)>, expiry: u32, amount: u64, fee: u64) -> Self {
        Self { fill_id, lane, txid, raw, index, tag, opening, from, inputs, expiry, amount, fee, broadcasts: 0, rejected: None, replans: 0, misses: 0, prev: None, recorded: false, dead: false }
    }

    fn to_json(&self) -> Value {
        json!({
            "fillId": self.fill_id.to_string(),
            "lane": self.lane,
            "txid": self.txid,
            "raw": self.raw,
            "index": self.index,
            "tag": self.tag.to_string(),
            "opening": self.opening,
            "from": self.from,
            "inputs": self.inputs.iter().map(|(t, n)| json!([t, n])).collect::<Vec<_>>(),
            "expiry": self.expiry,
            "amount": self.amount,
            "fee": self.fee,
            "broadcasts": self.broadcasts,
            "rejected": self.rejected,
            "replans": self.replans,
            "misses": self.misses,
            "prev": self.prev.as_ref().map(|p| p.to_json()),
            "recorded": self.recorded,
            "dead": self.dead,
        })
    }

    fn from_json(v: &Value) -> Option<Self> {
        let inputs = v["inputs"]
            .as_array()?
            .iter()
            .map(|i| Some((i[0].as_str()?.to_string(), u32::try_from(i[1].as_u64()?).ok()?)))
            .collect::<Option<Vec<_>>>()?;
        let prev = match &v["prev"] {
            Value::Null => None,
            p => Some(Box::new(PayRecord::from_json(p)?)),
        };
        let small = |k: &str| v[k].as_u64().and_then(|x| u32::try_from(x).ok()).unwrap_or(0);
        Some(PayRecord {
            fill_id: v["fillId"].as_str()?.parse().ok()?,
            lane: u8::try_from(v["lane"].as_u64()?).ok()?,
            txid: v["txid"].as_str()?.to_string(),
            raw: v["raw"].as_str()?.to_string(),
            index: u32::try_from(v["index"].as_u64()?).ok()?,
            tag: v["tag"].as_str()?.parse().ok()?,
            opening: v["opening"].as_str().map(str::to_string),
            from: v["from"].as_str().unwrap_or("").to_string(),
            inputs,
            expiry: u32::try_from(v["expiry"].as_u64()?).ok()?,
            amount: v["amount"].as_u64()?,
            fee: v["fee"].as_u64()?,
            broadcasts: small("broadcasts"),
            rejected: v["rejected"].as_str().map(str::to_string),
            replans: small("replans"),
            misses: small("misses"),
            prev,
            recorded: v["recorded"].as_bool().unwrap_or(false),
            dead: v["dead"].as_bool().unwrap_or(false),
        })
    }
}

/// The stored payments, by fill.
pub struct PayStore {
    /// The sealed file and its key (None: memory only, for tests and dry runs).
    file: Option<(PathBuf, Sealer)>,
    recs: BTreeMap<U256, PayRecord>,
}

const PAYMENTS_AAD: &[u8] = b"p00rtal-payments-v1";

impl PayStore {
    /// `LP_DATA/payments.p00rs` (default `lp-<NAME>/` next to STATE), beside the paid book,
    /// sealed with `sealer`.
    pub fn open(name: &str, sealer: Sealer) -> Result<Self> {
        Self::open_in(&crate::datalock::data_dir(name), sealer)
    }

    /// The store of the data directory `dir`, under that directory's exclusive lock
    /// (src/datalock.rs), which this process then holds until it exits. A second process is
    /// refused here: it would load its own copy, never see our records, and its first save
    /// would drop them, so a fill could be paid twice.
    pub fn open_in(dir: &Path, sealer: Sealer) -> Result<Self> {
        crate::datalock::hold_or_fail(dir)?;
        Self::sealed(dir.join("payments.p00rs"), &dir.join("payments.json"), sealer)
    }

    /// A store kept in memory only (tests, dry runs).
    pub fn memory() -> Self {
        Self { file: None, recs: BTreeMap::new() }
    }

    /// The sealed store at `path`. A file that exists but doesn't open or parse is an error,
    /// never an empty store: an empty one would pay again. A plain store at `plain` (written
    /// before BD1q) is merged in (a fill's sealed record wins), sealed, then removed.
    pub fn sealed(path: PathBuf, plain: &Path, sealer: Sealer) -> Result<Self> {
        let mut recs = BTreeMap::new();
        if let Some(pt) = crate::journal::read_sealed(&path, &sealer, PAYMENTS_AAD).context("refusing to start without the payment store")? {
            let v: Value = serde_json::from_slice(&pt).with_context(|| format!("{}: not JSON; refusing to start without the payment store", path.display()))?;
            parse_into(&v, &mut recs)?;
        }
        let s_legacy = sealer.take_legacy_used();
        let mut s = Self { file: Some((path, sealer)), recs };
        if s_legacy {
            s.save()?; // PQ5: re-sealed once under the new key
        }
        match std::fs::read_to_string(plain) {
            Ok(text) => {
                let v: Value = serde_json::from_str(&text).with_context(|| format!("{}: not JSON; refusing to start without the payment store", plain.display()))?;
                let mut old = BTreeMap::new();
                parse_into(&v, &mut old)?;
                for (k, r) in old {
                    s.recs.entry(k).or_insert(r);
                }
                s.save()?;
                crate::prune::remove_migrated(plain)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| plain.display().to_string()),
        }
        Ok(s)
    }

    pub fn get(&self, fill_id: U256) -> Option<&PayRecord> {
        self.recs.get(&fill_id)
    }

    /// Stores a new payment durably. Refuses a second payment for a fill that has one.
    pub fn put(&mut self, r: PayRecord) -> Result<()> {
        if let Some(old) = self.recs.get(&r.fill_id) {
            ensure!(old.txid == r.txid, "fill #{} already has stored payment {}; refusing a second one", r.fill_id, old.txid);
            return Ok(());
        }
        self.store(r)
    }

    /// Writes `r` over the fill's record; on a failed write the old record stays.
    fn store(&mut self, r: PayRecord) -> Result<()> {
        let old = self.recs.insert(r.fill_id, r.clone());
        if let Err(e) = self.save() {
            match old {
                Some(o) => self.recs.insert(r.fill_id, o),
                None => self.recs.remove(&r.fill_id),
            };
            return Err(e);
        }
        Ok(())
    }

    fn update(&mut self, fill_id: U256, f: impl FnOnce(&mut PayRecord)) -> Result<()> {
        let Some(mut r) = self.recs.get(&fill_id).cloned() else { return Ok(()) };
        f(&mut r);
        self.store(r)
    }

    /// The payment is in the paid book.
    pub fn mark_recorded(&mut self, fill_id: U256) -> Result<()> {
        self.update(fill_id, |r| r.recorded = true)
    }

    /// Outpoints our stored, live payments spend, each with its expiry: the wallet skips them.
    pub fn spent(&self, tip: u32) -> Vec<((String, u32), u32)> {
        self.recs.values().filter(|r| !r.dead && r.expiry >= tip).flat_map(|r| r.inputs.iter().map(move |o| (o.clone(), r.expiry))).collect()
    }

    /// Drops records `PRUNE_AFTER` blocks past their expiry once they are recorded or dead.
    pub fn prune(&mut self, tip: u32) -> Result<()> {
        let before = self.recs.len();
        self.recs.retain(|_, r| !((r.recorded || r.dead) && tip > r.expiry.saturating_add(PRUNE_AFTER)));
        if self.recs.len() != before { self.save() } else { Ok(()) }
    }

    fn save(&self) -> Result<()> {
        let Some((path, sealer)) = &self.file else { return Ok(()) };
        let body = k256::elliptic_curve::zeroize::Zeroizing::new(Value::Array(self.recs.values().map(PayRecord::to_json).collect()).to_string().into_bytes());
        write_durable(path, alloy_primitives::hex::encode(sealer.seal(PAYMENTS_AAD, &body)?).as_bytes())
    }
}

/// The records of a store's JSON list into `recs`; any record that doesn't parse is an error.
fn parse_into(v: &Value, recs: &mut BTreeMap<U256, PayRecord>) -> Result<()> {
    for r in v.as_array().context("payment store: not a list")? {
        let r = PayRecord::from_json(r).context("payment store: a record doesn't parse")?;
        recs.insert(r.fill_id, r);
    }
    Ok(())
}

/// Writes `body` to `path` so that after a crash the file holds either the old or the new
/// content, never part of one: a 0600 temporary file, fsynced, renamed, then the directory
/// fsynced (the rename itself must reach the disk). The directory is created 0700.
pub fn write_durable(path: &Path, body: &[u8]) -> Result<()> {
    use std::io::Write;
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    if !dir.exists() {
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(dir).with_context(|| dir.display().to_string())?;
    }
    let name = path.file_name().context("payment store path has no file name")?.to_string_lossy();
    let tmp = dir.join(format!(".{name}.tmp"));
    {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp).with_context(|| tmp.display().to_string())?;
        f.write_all(body)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path).with_context(|| path.display().to_string())?;
    #[cfg(unix)]
    std::fs::File::open(dir).and_then(|d| d.sync_all()).with_context(|| format!("fsync {}", dir.display()))?;
    Ok(())
}

/// What our node says about a txid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    /// In its mempool or chain.
    Found,
    /// A definite "no such transaction" (code -5).
    NotFound,
    /// No answer, or another error: we know nothing.
    Error(String),
}

/// What our node said to a broadcast.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sent {
    /// It accepted the transaction and named this txid.
    Accepted(String),
    /// It rejected the transaction as invalid (a JSON-RPC error, codes -22, -25, -26).
    Rejected(String),
    /// No usable answer, or an answer that doesn't settle it ("already known", busy): unknown.
    Lost(String),
}

/// The node the payment goes through: our own (`ZCASH_WALLET_RPC`).
pub trait Chain {
    fn tip(&self) -> Result<u32>;
    fn lookup(&self, txid: &str) -> Lookup;
    fn broadcast(&self, raw_hex: &str) -> Sent;
    /// Whether every outpoint is an unspent mined output of `from` (`getaddressutxos`).
    fn unspent(&self, from: &str, inputs: &[(String, u32)]) -> Result<bool>;
}

/// JSON-RPC codes for a transaction the node refused as invalid: -22 (decode failed), -25
/// (verify error), -26 (verify rejected). -27 ("already in chain") and messages saying "already"
/// mean the node holds it; anything else (warming up, internal errors) settles nothing.
fn is_rejection(code: i64, message: &str) -> bool {
    matches!(code, -22 | -25 | -26) && !message.to_ascii_lowercase().contains("already")
}

impl Chain for crate::rpc::Zcash {
    fn tip(&self) -> Result<u32> {
        crate::rpc::Zcash::tip(self)
    }
    fn lookup(&self, txid: &str) -> Lookup {
        match self.lookup_tx(txid) {
            Ok(Some(_)) => Lookup::Found,
            Ok(None) => Lookup::NotFound,
            Err(e) => Lookup::Error(e.to_string()),
        }
    }
    fn broadcast(&self, raw_hex: &str) -> Sent {
        use crate::rpc::RpcFail;
        match self.broadcast_typed(raw_hex) {
            Ok(t) => Sent::Accepted(t),
            Err(RpcFail::Node { code, message }) if is_rejection(code, &message) => Sent::Rejected(format!("{code}: {message}")),
            Err(e) => Sent::Lost(e.to_string()),
        }
    }
    fn unspent(&self, from: &str, inputs: &[(String, u32)]) -> Result<bool> {
        ensure!(!from.is_empty(), "the stored payment has no paying address");
        let mut have = std::collections::BTreeSet::new();
        for u in self.address_utxos(from)? {
            if let (Some(t), Some(n)) = (u["txid"].as_str(), u["outputIndex"].as_u64().or_else(|| u["n"].as_u64())) {
                have.insert((t.to_string(), n as u32));
            }
        }
        Ok(inputs.iter().all(|i| have.contains(i)))
    }
}

/// What happened to a fill's payment this round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The node accepted the broadcast now.
    Accepted,
    /// The node already holds the stored transaction (mempool or chain).
    Known,
    /// The broadcast's reply was lost or unclear: the same bytes are retried next round.
    Unknown(String),
    /// The node explicitly rejected the first broadcast. A later round re-plans it once, if the
    /// node still doesn't know it and its inputs are unspent.
    Rejected(String),
    /// Our node gave no usable answer, or the state needs a second look: kept pending. Alert.
    Alert(String),
    /// Past `hPay` and confirmed unknown to the node: it can't be mined; the fill is lost, not
    /// repaid.
    Dead,
}

/// Delivers the one payment of `fill_id` (see the module doc). `build(None)` makes the first
/// payment of a fill with none; `build(Some(old))` re-plans after an explicit rejection (the
/// caller releases `old`'s coins first). `build` returning None means "not now" (no budget).
/// Every new payment is stored durably before its broadcast; a failed write broadcasts nothing.
/// Returns the record, the outcome, and whether the record was built this call.
pub fn deliver(store: &mut PayStore, chain: &dyn Chain, fill_id: U256, build: impl FnOnce(Option<&PayRecord>) -> Result<Option<PayRecord>>) -> Result<Option<(PayRecord, Outcome, bool)>> {
    let Some(r) = store.get(fill_id).cloned() else {
        let Some(n) = build(None)? else { return Ok(None) };
        ensure!(n.fill_id == fill_id, "built a payment for fill #{}, expected #{fill_id}", n.fill_id);
        store.put(n.clone()).context("could not store the signed payment; not broadcasting it")?;
        return send(store, chain, n, true).map(Some);
    };
    if r.dead {
        return Ok(Some((r, Outcome::Dead, false)));
    }
    // The current payment, then the one it replaced: whichever the node holds is the payment.
    match chain.lookup(&r.txid) {
        Lookup::Found => return Ok(Some((r, Outcome::Known, false))),
        Lookup::Error(e) => return Ok(Some((r, Outcome::Alert(format!("looking up the stored payment: {e}")), false))),
        Lookup::NotFound => {}
    }
    if let Some(p) = &r.prev {
        match chain.lookup(&p.txid) {
            Lookup::Found => return Ok(Some(((**p).clone(), Outcome::Known, false))),
            Lookup::Error(e) => return Ok(Some((r, Outcome::Alert(format!("looking up the replaced payment: {e}")), false))),
            Lookup::NotFound => {}
        }
    }
    let tip = match chain.tip() {
        Ok(t) => t,
        Err(e) => return Ok(Some((r, Outcome::Alert(format!("node tip: {e:#}")), false))),
    };
    if tip > r.expiry {
        // Definitely not found, past hPay. Dead only once confirmed: inputs still unspent, or a
        // second definite "not found" on a later round.
        let confirmed = matches!(chain.unspent(&r.from, &r.inputs), Ok(true)) || r.misses >= 1;
        if confirmed {
            store.update(fill_id, |r| r.dead = true)?;
            let r = store.get(fill_id).cloned().context("stored payment vanished")?;
            return Ok(Some((r, Outcome::Dead, false)));
        }
        store.update(fill_id, |r| r.misses += 1)?;
        let r = store.get(fill_id).cloned().context("stored payment vanished")?;
        let why = format!("past hPay {} and not found once, inputs not confirmed unspent: checking again next round", r.expiry);
        return Ok(Some((r, Outcome::Alert(why), false)));
    }
    if r.rejected.is_some() && r.replans < MAX_REPLANS {
        match chain.unspent(&r.from, &r.inputs) {
            Ok(true) => {}
            Ok(false) => return Ok(Some((r, Outcome::Alert("the node rejected it, but its inputs are no longer all unspent: not re-planning; retrying the same bytes".into()), false))),
            Err(e) => return Ok(Some((r, Outcome::Alert(format!("checking the rejected payment's inputs: {e:#}")), false))),
        }
        let Some(mut n) = build(Some(&r))? else { return Ok(None) };
        ensure!(n.fill_id == fill_id, "built a payment for fill #{}, expected #{fill_id}", n.fill_id);
        // The guarantee: the old and new payments share an input, so at most one can be mined.
        ensure!(n.inputs.iter().any(|i| r.inputs.contains(i)), "the re-planned payment of fill #{fill_id} shares no input with the rejected one; refusing it");
        ensure!(n.txid != r.txid, "the re-planned payment of fill #{fill_id} is the rejected one");
        n.replans = r.replans + 1;
        let mut old = r.clone();
        old.prev = None;
        n.prev = Some(Box::new(old));
        store.store(n.clone()).context("could not store the re-planned payment; not broadcasting it")?;
        return send(store, chain, n, true).map(Some);
    }
    send(store, chain, r, false).map(Some)
}

/// Broadcasts `r` once and stores the attempt: the count, and the node's rejection if this was
/// the first broadcast and the node refused it explicitly.
fn send(store: &mut PayStore, chain: &dyn Chain, mut r: PayRecord, fresh: bool) -> Result<(PayRecord, Outcome, bool)> {
    let first = r.broadcasts == 0;
    let outcome = match chain.broadcast(&r.raw) {
        Sent::Accepted(t) if t == r.txid => Outcome::Accepted,
        Sent::Accepted(t) => Outcome::Unknown(format!("node returned txid {t}, expected {}", r.txid)),
        Sent::Rejected(e) if first => Outcome::Rejected(e),
        // A rejection after an earlier attempt settles nothing: the earlier one may have reached
        // the network (its inputs then read as spent, or "missing" to the node).
        Sent::Rejected(e) => Outcome::Unknown(format!("rejected on a retry: {e}")),
        Sent::Lost(e) => Outcome::Unknown(e),
    };
    r.broadcasts = r.broadcasts.saturating_add(1);
    if let Outcome::Rejected(e) = &outcome {
        r.rejected = Some(e.clone());
    }
    store.store(r.clone()).with_context(|| format!("broadcast of {} done ({outcome:?}), but the attempt could not be stored", r.txid))?;
    Ok((r, outcome, fresh))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeSet;

    /// Our node, with switches for every failure the store must survive.
    struct FakeNode {
        tip: Cell<u32>,
        mempool: RefCell<BTreeSet<String>>,
        /// Every txid the node ever accepted, in order.
        accepted: RefCell<Vec<String>>,
        /// Accept, then lose the reply.
        drop_reply: Cell<bool>,
        /// No answer to anything.
        down: Cell<bool>,
        /// Lookups fail (an RPC error that is not "not found"); broadcasts still work.
        lookup_fails: Cell<bool>,
        /// Raw transactions the node rejects as invalid.
        rejects: RefCell<BTreeSet<String>>,
        /// Outpoints spent on chain.
        spent: RefCell<BTreeSet<(String, u32)>>,
    }

    impl FakeNode {
        fn new(tip: u32) -> Self {
            Self {
                tip: Cell::new(tip),
                mempool: RefCell::default(),
                accepted: RefCell::default(),
                drop_reply: Cell::new(false),
                down: Cell::new(false),
                lookup_fails: Cell::new(false),
                rejects: RefCell::default(),
                spent: RefCell::default(),
            }
        }
    }

    impl Chain for FakeNode {
        fn tip(&self) -> Result<u32> {
            ensure!(!self.down.get(), "getblockcount: connection refused");
            Ok(self.tip.get())
        }
        fn lookup(&self, txid: &str) -> Lookup {
            if self.down.get() || self.lookup_fails.get() {
                return Lookup::Error("getrawtransaction: node error -28: Loading block index".into());
            }
            if self.mempool.borrow().contains(txid) { Lookup::Found } else { Lookup::NotFound }
        }
        fn broadcast(&self, raw: &str) -> Sent {
            if self.down.get() {
                return Sent::Lost("sendrawtransaction: connection refused".into());
            }
            if self.rejects.borrow().contains(raw) {
                return Sent::Rejected("-26: bad-txns-sapling-binding-signature-invalid".into());
            }
            let txid = format!("tx-of-{raw}");
            if self.mempool.borrow_mut().insert(txid.clone()) {
                self.accepted.borrow_mut().push(txid.clone());
            }
            if self.drop_reply.get() {
                return Sent::Lost("sendrawtransaction: connection reset by peer".into());
            }
            Sent::Accepted(txid)
        }
        fn unspent(&self, _from: &str, inputs: &[(String, u32)]) -> Result<bool> {
            ensure!(!self.down.get(), "getaddressutxos: connection refused");
            Ok(inputs.iter().all(|i| !self.spent.borrow().contains(i)))
        }
    }

    fn c(i: u8) -> (String, u32) {
        (format!("{i:02x}").repeat(32), u32::from(i))
    }

    fn rec_with(fill: u64, raw: &str, expiry: u32, inputs: Vec<(String, u32)>) -> PayRecord {
        PayRecord::new(U256::from(fill), 1, format!("tx-of-{raw}"), raw.into(), 1, B256::repeat_byte(fill as u8), Some("ab".repeat(64)), "tmFake".into(), inputs, expiry, 1_000_000, 15_000)
    }

    fn rec(fill: u64, raw: &str, expiry: u32) -> PayRecord {
        rec_with(fill, raw, expiry, vec![c(0xc0), c(0xc1)])
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("p00r-payrec-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d.join("payments.p00rs")
    }

    fn key() -> Sealer {
        Sealer::from_key(&crate::evmkey::HotKey::from_bytes(&[7u8; 32]), "payments")
    }

    /// The sealed store at `path`, with a plain `payments.json` beside it migrated.
    fn at(path: &Path) -> Result<PayStore> {
        PayStore::sealed(path.to_path_buf(), &path.with_file_name("payments.json"), key())
    }

    /// Each call to `build` signs a new transaction (fresh randomness): the double payment. A
    /// re-plan reuses the old payment's coins, as the worker's wallet does (largest first, the
    /// old inputs preferred).
    fn builder<'a>(n: &'a Cell<u32>, fill: u64) -> impl FnOnce(Option<&PayRecord>) -> Result<Option<PayRecord>> + 'a {
        move |old| {
            n.set(n.get() + 1);
            let inputs = old.map(|o| o.inputs.clone()).unwrap_or_else(|| vec![c(0xc0), c(0xc1)]);
            Ok(Some(rec_with(fill, &format!("raw{}", n.get()), 120, inputs)))
        }
    }

    fn go(store: &mut PayStore, node: &FakeNode, fill: u64, builds: &Cell<u32>) -> (PayRecord, Outcome, bool) {
        deliver(store, node, U256::from(fill), builder(builds, fill)).unwrap().unwrap()
    }

    /// B1: a second process on the LP's data directory would load its own copy of the store and
    /// drop the first one's payments on its first save. It is refused instead.
    #[test]
    fn a_second_process_cannot_open_the_payment_store() {
        let dir = tmp("locked").parent().unwrap().to_path_buf();
        // The first process: here a lock held by someone else (another handle, as another
        // process would hold it; src/datalock.rs tests the two-process case itself).
        let first = crate::datalock::DirLock::acquire(&dir).unwrap();
        let e = match PayStore::open_in(&dir, key()) {
            Ok(_) => panic!("a second opener got the payment store"),
            Err(e) => format!("{e:#}"),
        };
        assert!(e.contains("refusing to start") && e.contains("in use by another p00r-worker process"), "{e}");
        assert!(!dir.join("payments.p00rs").exists(), "the refused opener wrote nothing");
        // Once the first is gone, the store opens, and this process keeps the lock.
        drop(first);
        // A few tries: a process another test is starting may hold a copy of the descriptor
        // until its exec.
        let mut opened = PayStore::open_in(&dir, key());
        for _ in 0..40 {
            if opened.is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
            opened = PayStore::open_in(&dir, key());
        }
        let mut s = opened.unwrap();
        s.put(rec(7, "raw7", 120)).unwrap();
        assert!(matches!(crate::datalock::DirLock::acquire(&dir), Err(crate::datalock::Refused::Busy { .. })));
    }

    #[test]
    fn a_lost_broadcast_reply_is_never_paid_twice() {
        let node = FakeNode::new(100);
        let mut store = PayStore::memory();
        let builds = Cell::new(0);
        node.drop_reply.set(true);
        let (r, o, fresh) = go(&mut store, &node, 7, &builds);
        assert!(fresh && matches!(o, Outcome::Unknown(_)), "a dropped reply is an unknown outcome: {o:?}");
        node.drop_reply.set(false);
        // Every later round finds the stored txid and never builds again.
        for _ in 0..3 {
            let (r2, o, fresh) = go(&mut store, &node, 7, &builds);
            assert_eq!((o, fresh, r2.txid.clone()), (Outcome::Known, false, r.txid.clone()));
        }
        assert_eq!(builds.get(), 1, "one payment built for the fill");
        assert_eq!(node.accepted.borrow().as_slice(), [r.txid.clone()], "the node saw one transaction");
    }

    #[test]
    fn a_node_that_is_down_gets_the_same_bytes_again() {
        let node = FakeNode::new(100);
        let mut store = PayStore::memory();
        let builds = Cell::new(0);
        node.down.set(true);
        let (r, o, _) = go(&mut store, &node, 3, &builds);
        assert!(matches!(o, Outcome::Unknown(_)));
        let (_, o, _) = go(&mut store, &node, 3, &builds);
        assert!(matches!(o, Outcome::Alert(_)), "no answer to the lookup: pending, with an alert: {o:?}");
        node.down.set(false);
        let (_, o, fresh) = go(&mut store, &node, 3, &builds);
        assert_eq!((o, fresh), (Outcome::Accepted, false), "rebroadcast, not rebuilt");
        assert_eq!((builds.get(), node.accepted.borrow().clone()), (1, vec![r.txid]));
    }

    #[test]
    fn a_crash_between_broadcast_and_record_resumes_from_disk() {
        let path = tmp("crash");
        let node = FakeNode::new(100);
        let builds = Cell::new(0);
        let txid = {
            let mut store = at(&path).unwrap();
            let (r, o, _) = go(&mut store, &node, 9, &builds);
            assert_eq!(o, Outcome::Accepted);
            // The process dies here: no paid-book write, no mark_recorded, no in-memory locks.
            r.txid
        };
        let mut store = at(&path).unwrap();
        let r = store.get(U256::from(9)).cloned().expect("the signed payment survived the crash");
        assert_eq!((r.txid.as_str(), r.opening.as_deref(), r.recorded, r.broadcasts), (txid.as_str(), Some("ab".repeat(64).as_str()), false, 1));
        // The restarted wallet locks the payment's coins before any coin selection.
        assert_eq!(store.spent(100), vec![(c(0xc0), 120), (c(0xc1), 120)]);
        let (_, o, fresh) = go(&mut store, &node, 9, &builds);
        assert_eq!((o, fresh, builds.get()), (Outcome::Known, false, 1));
        store.mark_recorded(U256::from(9)).unwrap();
        assert!(at(&path).unwrap().get(U256::from(9)).unwrap().recorded);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn a_crash_before_the_broadcast_sends_the_stored_bytes() {
        let path = tmp("prebroadcast");
        let node = FakeNode::new(100);
        {
            // Stored, then the process died before calling sendrawtransaction.
            at(&path).unwrap().put(rec(4, "rawA", 120)).unwrap();
        }
        let mut store = at(&path).unwrap();
        let builds = Cell::new(0);
        let (r, o, fresh) = go(&mut store, &node, 4, &builds);
        assert_eq!((o, fresh, builds.get(), r.txid.as_str()), (Outcome::Accepted, false, 0, "tx-of-rawA"));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn past_hpay_a_missing_payment_with_unspent_inputs_is_dead_and_the_fill_is_not_repaid() {
        let node = FakeNode::new(100);
        let mut store = PayStore::memory();
        let builds = Cell::new(0);
        node.down.set(true);
        go(&mut store, &node, 5, &builds);
        node.down.set(false);
        node.tip.set(121); // hPay 120 has passed; the node never received it
        let (_, o, fresh) = go(&mut store, &node, 5, &builds);
        assert_eq!((o, fresh), (Outcome::Dead, false), "definitely not found, inputs unspent: dead in one read");
        assert!(store.spent(100).is_empty(), "a dead payment locks no coins");
        let (_, o, _) = go(&mut store, &node, 5, &builds);
        assert_eq!((o, builds.get()), (Outcome::Dead, 1));
        assert!(node.accepted.borrow().is_empty());
    }

    #[test]
    fn past_hpay_an_rpc_error_keeps_the_payment_pending() {
        let node = FakeNode::new(100);
        let mut store = PayStore::memory();
        let builds = Cell::new(0);
        let (r, o, _) = go(&mut store, &node, 6, &builds);
        assert_eq!(o, Outcome::Accepted);
        // It was mined; past hPay our node errors on every lookup. It must never read as dead.
        node.tip.set(200);
        node.lookup_fails.set(true);
        for _ in 0..5 {
            let (_, o, _) = go(&mut store, &node, 6, &builds);
            assert!(matches!(o, Outcome::Alert(_)), "{o:?}");
        }
        let s = store.get(U256::from(6)).unwrap();
        assert!(!s.dead && s.misses == 0, "errors are not misses");
        assert_eq!(store.spent(120).len(), 2, "its coins stay locked");
        node.lookup_fails.set(false);
        let (r2, o, _) = go(&mut store, &node, 6, &builds);
        assert_eq!((o, r2.txid, builds.get()), (Outcome::Known, r.txid, 1));
    }

    #[test]
    fn past_hpay_a_miss_with_spent_inputs_needs_a_second_read() {
        let node = FakeNode::new(100);
        let mut store = PayStore::memory();
        let builds = Cell::new(0);
        node.down.set(true);
        go(&mut store, &node, 8, &builds);
        node.down.set(false);
        node.tip.set(121);
        // Something else spent one of its coins (a sweep after a restart, say): one "not found"
        // isn't enough to call it dead.
        node.spent.borrow_mut().insert(c(0xc0));
        let (_, o, _) = go(&mut store, &node, 8, &builds);
        assert!(matches!(o, Outcome::Alert(_)), "{o:?}");
        assert_eq!(store.get(U256::from(8)).unwrap().misses, 1);
        let (_, o, _) = go(&mut store, &node, 8, &builds);
        assert_eq!((o, builds.get()), (Outcome::Dead, 1), "the second definite miss settles it");
    }

    #[test]
    fn an_explicit_first_rejection_is_replanned_once_with_a_shared_input() {
        let node = FakeNode::new(100);
        let mut store = PayStore::memory();
        let builds = Cell::new(0);
        node.rejects.borrow_mut().insert("raw1".into());
        let (r1, o, fresh) = go(&mut store, &node, 11, &builds);
        assert!(fresh && matches!(o, Outcome::Rejected(_)), "{o:?}");
        assert!(store.get(U256::from(11)).unwrap().rejected.is_some());
        // Next round: not found, inputs unspent: re-planned, stored, broadcast.
        let (r2, o, fresh) = go(&mut store, &node, 11, &builds);
        assert_eq!((o, fresh, builds.get(), r2.txid.as_str(), r2.replans), (Outcome::Accepted, true, 2, "tx-of-raw2", 1));
        assert_eq!(r2.prev.as_ref().unwrap().txid, r1.txid);
        assert!(r2.inputs.iter().any(|i| r1.inputs.contains(i)), "the two can't both be mined");
        // Settled from here on: never a third build.
        for _ in 0..3 {
            let (_, o, _) = go(&mut store, &node, 11, &builds);
            assert_eq!(o, Outcome::Known);
        }
        assert_eq!((builds.get(), node.accepted.borrow().clone()), (2, vec![r2.txid]));
    }

    #[test]
    fn a_replanned_payment_that_is_rejected_again_is_not_replanned() {
        let node = FakeNode::new(100);
        let mut store = PayStore::memory();
        let builds = Cell::new(0);
        node.rejects.borrow_mut().extend(["raw1".to_string(), "raw2".to_string()]);
        go(&mut store, &node, 12, &builds);
        let (_, o, _) = go(&mut store, &node, 12, &builds);
        assert!(matches!(o, Outcome::Rejected(_)), "{o:?}");
        for _ in 0..3 {
            let (_, o, _) = go(&mut store, &node, 12, &builds);
            assert!(matches!(o, Outcome::Unknown(_)), "the same bytes, retried: {o:?}");
        }
        assert_eq!(builds.get(), 2, "one re-plan at most");
        assert!(node.accepted.borrow().is_empty());
    }

    #[test]
    fn a_rejection_with_spent_inputs_is_not_replanned() {
        let node = FakeNode::new(100);
        let mut store = PayStore::memory();
        let builds = Cell::new(0);
        node.rejects.borrow_mut().insert("raw1".into());
        go(&mut store, &node, 13, &builds);
        node.spent.borrow_mut().insert(c(0xc1));
        let (_, o, _) = go(&mut store, &node, 13, &builds);
        assert!(matches!(o, Outcome::Alert(_)), "{o:?}");
        // The same check failing for lack of an answer re-plans nothing either.
        node.spent.borrow_mut().clear();
        node.down.set(true);
        let (_, o, _) = go(&mut store, &node, 13, &builds);
        assert!(matches!(o, Outcome::Alert(_)), "{o:?}");
        assert_eq!(builds.get(), 1);
    }

    #[test]
    fn a_rejection_after_a_lost_first_broadcast_is_not_replanned() {
        let node = FakeNode::new(100);
        let mut store = PayStore::memory();
        let builds = Cell::new(0);
        node.down.set(true);
        go(&mut store, &node, 14, &builds);
        node.down.set(false);
        // The lost first attempt may have reached the network; a later rejection settles nothing.
        node.rejects.borrow_mut().insert("raw1".into());
        for _ in 0..3 {
            let (_, o, _) = go(&mut store, &node, 14, &builds);
            assert!(matches!(o, Outcome::Unknown(_)), "{o:?}");
        }
        assert!(store.get(U256::from(14)).unwrap().rejected.is_none());
        assert_eq!(builds.get(), 1);
    }

    #[test]
    fn a_replan_that_shares_no_input_is_refused() {
        let node = FakeNode::new(100);
        let mut store = PayStore::memory();
        node.rejects.borrow_mut().insert("raw1".into());
        let builds = Cell::new(0);
        go(&mut store, &node, 15, &builds);
        let other = |_: Option<&PayRecord>| Ok(Some(rec_with(15, "rawZ", 120, vec![c(0xd0)])));
        assert!(deliver(&mut store, &node, U256::from(15), other).is_err());
        assert_eq!(store.get(U256::from(15)).unwrap().txid, "tx-of-raw1", "the rejected record stays");
        assert!(node.accepted.borrow().is_empty());
    }

    #[test]
    fn the_replaced_payment_is_still_looked_up() {
        let node = FakeNode::new(100);
        let mut store = PayStore::memory();
        let builds = Cell::new(0);
        node.rejects.borrow_mut().extend(["raw1".to_string(), "raw2".to_string()]);
        go(&mut store, &node, 16, &builds);
        go(&mut store, &node, 16, &builds);
        // However unlikely, if the node ever holds the old bytes, that is the payment.
        node.mempool.borrow_mut().insert("tx-of-raw1".into());
        let (r, o, _) = go(&mut store, &node, 16, &builds);
        assert_eq!((o, r.txid.as_str()), (Outcome::Known, "tx-of-raw1"));
    }

    #[test]
    fn rejection_codes_are_told_from_already_known() {
        assert!(is_rejection(-26, "bad-txns-inputs-spent"));
        assert!(is_rejection(-25, "missing inputs"));
        assert!(is_rejection(-22, "TX decode failed"));
        assert!(!is_rejection(-26, "txn-already-in-mempool"));
        assert!(!is_rejection(-27, "transaction already in block chain"));
        assert!(!is_rejection(-28, "Loading block index..."));
        assert!(!is_rejection(-1, "internal error"));
    }

    #[test]
    fn records_survive_a_round_trip_and_old_files_still_parse() {
        let mut r = rec(17, "raw1", 120);
        r.rejected = Some("-26: x".into());
        r.broadcasts = 1;
        let mut n = rec(17, "raw2", 120);
        n.replans = 1;
        n.prev = Some(Box::new(r));
        assert_eq!(PayRecord::from_json(&n.to_json()), Some(n));
        // A record written before these fields existed.
        let mut v = rec(18, "raw3", 120).to_json();
        for k in ["from", "broadcasts", "rejected", "replans", "misses", "prev"] {
            v.as_object_mut().unwrap().remove(k);
        }
        let old = PayRecord::from_json(&v).unwrap();
        assert_eq!((old.from.as_str(), old.broadcasts, old.replans, old.prev.is_none()), ("", 0, 0, true));
    }

    #[test]
    fn a_failed_store_write_broadcasts_nothing() {
        let path = tmp("blocked");
        let mut store = at(&path).unwrap();
        // The store's directory is replaced by a regular file: every write fails.
        std::fs::write(path.parent().unwrap(), b"x").unwrap();
        let node = FakeNode::new(100);
        let builds = Cell::new(0);
        assert!(deliver(&mut store, &node, U256::from(1), builder(&builds, 1)).is_err());
        assert!(node.accepted.borrow().is_empty() && store.get(U256::from(1)).is_none());
        let _ = std::fs::remove_file(path.parent().unwrap());
    }

    #[test]
    fn the_store_is_private_and_refuses_a_second_payment() {
        let path = tmp("mode");
        let mut store = at(&path).unwrap();
        store.put(rec(2, "rawX", 120)).unwrap();
        assert!(store.put(rec(2, "rawY", 120)).is_err(), "one payment per fill");
        store.put(rec(2, "rawX", 120)).unwrap(); // the same one again is fine
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(std::fs::metadata(path.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
        }
        // A corrupt store stops the worker instead of reading as empty.
        std::fs::write(&path, b"{not json").unwrap();
        assert!(at(&path).is_err());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn records_are_pruned_only_once_settled_and_old() {
        let mut store = PayStore::memory();
        store.put(rec(1, "a", 120)).unwrap();
        store.put(rec(2, "b", 120)).unwrap();
        store.mark_recorded(U256::from(1)).unwrap();
        store.prune(120 + PRUNE_AFTER + 1).unwrap();
        assert!(store.get(U256::from(1)).is_none());
        assert!(store.get(U256::from(2)).is_some(), "an unrecorded live payment is kept");
        assert!(store.spent(121).is_empty(), "past its expiry it locks nothing");
    }

    /// BD1q: the store is sealed at rest like the paid book (signed bytes, openings and inputs
    /// never in clear); a plain `payments.json` from before is merged in, sealed and removed; a
    /// store under another key, or altered, stops the LP instead of reading as empty.
    #[test]
    fn the_store_is_sealed_and_a_plain_one_migrates() {
        let path = tmp("sealed");
        let opening = "ab".repeat(64);
        {
            let mut s = at(&path).unwrap();
            s.put(rec(21, "rawsecret21", 120)).unwrap();
        }
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains(&opening) && !text.contains("rawsecret21") && !text.contains("fillId") && !text.contains("tmFake"), "nothing in clear");
        assert_eq!(at(&path).unwrap().get(U256::from(21)), Some(&rec(21, "rawsecret21", 120)));
        // Another key: refused, never an empty store (it would pay again).
        let other = Sealer::from_key(&crate::evmkey::HotKey::from_bytes(&[8u8; 32]), "payments");
        let e = PayStore::sealed(path.clone(), &path.with_file_name("payments.json"), other).err().expect("another key must not open the store");
        assert!(format!("{e:#}").contains("refusing to start"), "{e:#}");
        // A plain store from before: merged (the sealed record of a fill wins), sealed, removed.
        let mut old21 = rec(21, "rawsecret21", 120);
        old21.broadcasts = 9;
        let plain = path.with_file_name("payments.json");
        std::fs::write(&plain, Value::Array(vec![rec(22, "rawsecret22", 130).to_json(), old21.to_json()]).to_string()).unwrap();
        let s = at(&path).unwrap();
        assert!(!plain.exists(), "the plain file is gone");
        assert_eq!((s.get(U256::from(21)).unwrap().broadcasts, s.get(U256::from(22)).map(|r| r.raw.as_str())), (0, Some("rawsecret22")));
        assert!(!std::fs::read_to_string(&path).unwrap().contains("rawsecret22"));
        assert_eq!(at(&path).unwrap().spent(100).len(), 4, "both payments' coins are locked after the migration");
        // A plain file that doesn't parse stops the start and is left where it is.
        std::fs::write(&plain, b"[{not json").unwrap();
        assert!(at(&path).is_err() && plain.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// PQ5: a payment store a pre-PQ5 worker sealed under the hot-key derivation opens once
    /// after the keystore upgrade, is re-sealed under the store key, and then opens without the
    /// legacy key; the hot-key derivation opens it no more.
    #[test]
    fn a_store_sealed_before_pq5_reseals_once() {
        use crate::journal::StoreKey;
        let path = tmp("pq5");
        let plain = path.with_file_name("payments.json");
        let hot = crate::evmkey::HotKey::from_bytes(&[7u8; 32]);
        let pre = || Sealer::from_master(&hot.pre_pq5_store_master(), "payments");
        PayStore::sealed(path.clone(), &plain, pre()).unwrap().put(rec(31, "raw31", 120)).unwrap();
        let sk = StoreKey { master: k256::elliptic_curve::zeroize::Zeroizing::new([0x5a; 32]), legacy: Some(hot.pre_pq5_store_master()) };
        assert_eq!(PayStore::sealed(path.clone(), &plain, sk.sealer("payments")).unwrap().get(U256::from(31)), Some(&rec(31, "raw31", 120)));
        let restarted = PayStore::sealed(path.clone(), &plain, Sealer::from_master(&sk.master, "payments")).unwrap();
        assert_eq!(restarted.get(U256::from(31)), Some(&rec(31, "raw31", 120)));
        assert!(PayStore::sealed(path.clone(), &plain, pre()).is_err(), "no longer a function of the hot key");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
