//! Encrypted local records: the worker's **action journal** and the fronter's **opening store**.
//!
//! - **Crypto.** AES-256-CTR, then HMAC-SHA256 over the ciphertext (encrypt-then-MAC), from the
//!   `aes`, `ctr`, `hmac` and `sha2` crates the keystore already uses (no new dependency). Both
//!   keys are derived one-way from the keystore's **store secret** (`HotKey::store_subkey`, one
//!   label per purpose; PQ5), a random 32 bytes sealed in the keystore beside the hot key, so
//!   the keystore password unlocks them, and a quantum computer that recovers the hot key from
//!   its on-chain public key does not learn them. A keystore upgraded from before PQ5 also
//!   offers the old hot-key derivation once ([`StoreKey::legacy`]), and a store opened with it is
//!   re-sealed under the new key. Keys are never
//!   printed, logged or written. Dev accounts (the sim) have no local key: they use a fixture key
//!   derived from the public address, which hides nothing and is labelled as such.
//! - **Journal** (`JOURNAL`, default `journal-<NAME>.p00rj` next to STATE; `JOURNAL=off`
//!   disables it): one sealed JSON record per line (`hex(iv ‖ ct ‖ tag)`), mode 0600. Each
//!   record's MAC also covers the previous record's tag, so a record removed, reordered or
//!   altered in the middle fails verification (only a cut tail goes unnoticed). Records:
//!   `{t, kind, role, fill?, zat?, wei?, note}`; `kind = "earn"` carries what we earned.
//! - **Compaction** (F28 Q9, src/prune.rs): once a fill is settled or released plus the 4-day
//!   buffer, its records lose their Zcash details (`txid`) and their exact time (`t` becomes the
//!   start of its UTC day, `pruned: true`). The journal is rewritten as one **checkpoint**
//!   record `{kind: "compact", heads, records, summary}` followed by every record, redacted
//!   where due, re-chained from the checkpoint. `heads` holds the chain head (the last tag) of
//!   each journal it replaced, so a copy taken before a compaction can be matched to it;
//!   `summary` holds the counts and earnings of the `records` that follow it, and every open
//!   checks them. A checkpoint is valid only as the first line, and only the key holder can
//!   seal one: a removed, altered, reordered or forged line still fails verification.
//! - **Opening store** (`OPENINGS`, default `openings-<NAME>.p00rs`): the payers' dispute
//!   openings a fronter must hold (`contracts/README.md`, fast fills), one sealed JSON map.

use crate::evmkey::HotKey;
use aes::Aes256;
use alloy_primitives::{Address, hex, keccak256};
use anyhow::{Context, Result, anyhow, ensure};
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use k256::elliptic_curve::zeroize::Zeroizing;
use serde_json::{Value, json};
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const TAG: usize = 32;
const IV: usize = 16;

/// The local-store keys of a worker: the master every sealed local file derives from, and,
/// for a keystore upgraded by `keystore-upgrade` (PQ5), the pre-PQ5 master its stores may still
/// be sealed under.
pub struct StoreKey {
    pub master: Zeroizing<[u8; 32]>,
    pub legacy: Option<Zeroizing<[u8; 32]>>,
}

impl StoreKey {
    /// From the keystore's store secret (src/evmkey.rs). A keystore without one is refused.
    pub fn of(k: &HotKey) -> Result<Self> {
        Ok(Self { master: k.store_master()?, legacy: k.legacy_store_master() })
    }

    /// A master with no legacy key (the key agent's kit-key master).
    pub fn plain(master: Zeroizing<[u8; 32]>) -> Self {
        Self { master, legacy: None }
    }

    /// The sealer for one purpose; it also opens what the legacy master sealed.
    pub fn sealer(&self, purpose: &str) -> Sealer {
        let s = Sealer::from_master(&self.master, purpose);
        match &self.legacy {
            Some(l) => s.with_legacy(Sealer::from_master(l, purpose)),
            None => s,
        }
    }
}

/// Seals and opens records under two keys derived from one secret.
pub struct Sealer {
    enc: Zeroizing<[u8; 32]>,
    mac: Zeroizing<[u8; 32]>,
    /// The sim's fixture key (a dev account): not secret.
    pub fixture: bool,
    /// PQ5: the pre-upgrade keys. `open` falls back to them, and records that it did, so the
    /// store re-seals under the new keys (`seal` never uses them).
    legacy: Option<Box<Sealer>>,
    legacy_used: std::sync::atomic::AtomicBool,
}

impl Sealer {
    #[cfg(test)]
    pub fn from_key(k: &HotKey, purpose: &str) -> Self {
        StoreKey::of(k).unwrap().sealer(purpose)
    }

    /// From the worker's local-store master key (`StoreKey::master`), one pair per purpose.
    pub fn from_master(master: &[u8; 32], purpose: &str) -> Self {
        let k = |p: &str| {
            let mut m = <Hmac<Sha256> as Mac>::new_from_slice(master).expect("any key length");
            m.update(format!("{purpose}/{p}").as_bytes());
            Zeroizing::new(<[u8; 32]>::from(m.finalize().into_bytes()))
        };
        Self { enc: k("enc"), mac: k("mac"), fixture: false, legacy: None, legacy_used: false.into() }
    }

    /// Dev accounts (anvil): their key lives in the node, so this is a public fixture.
    pub fn sim_fixture(who: Address, purpose: &str) -> Self {
        let k = |p: &str| Zeroizing::new(keccak256(format!("p00rtal-sim fixture {purpose}/{p} {who:#x}")).0);
        Self { enc: k("enc"), mac: k("mac"), fixture: true, legacy: None, legacy_used: false.into() }
    }

    /// Also opens records sealed by `legacy` (never seals with it).
    pub fn with_legacy(mut self, legacy: Sealer) -> Self {
        self.legacy = Some(Box::new(legacy));
        self
    }

    /// Whether some `open` since the last call needed the legacy keys (and clears the mark):
    /// the caller then re-seals what it read.
    pub fn take_legacy_used(&self) -> bool {
        self.legacy_used.swap(false, std::sync::atomic::Ordering::SeqCst)
    }

    fn tag(&self, aad: &[u8], iv: &[u8], ct: &[u8]) -> [u8; TAG] {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(self.mac.as_slice()).expect("any key length");
        m.update(b"p00rtal-sealed-v1");
        m.update(&(aad.len() as u64).to_be_bytes());
        m.update(aad);
        m.update(iv);
        m.update(ct);
        m.finalize().into_bytes().into()
    }

    /// `iv ‖ AES-256-CTR(pt) ‖ HMAC(aad, iv, ct)` with a fresh random IV.
    pub fn seal(&self, aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        let mut iv = [0u8; IV];
        getrandom::getrandom(&mut iv).map_err(|e| anyhow!("os rng: {e}"))?;
        let mut ct = pt.to_vec();
        ctr::Ctr128BE::<Aes256>::new(self.enc.as_slice().into(), iv[..].into()).apply_keystream(&mut ct);
        let tag = self.tag(aad, &iv, &ct);
        Ok([&iv[..], &ct, &tag].concat())
    }

    /// The plaintext, if `sealed` was sealed by this key with this `aad`.
    pub fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        ensure!(sealed.len() >= IV + TAG, "sealed record too short");
        let (iv, rest) = sealed.split_at(IV);
        let (ct, tag) = rest.split_at(rest.len() - TAG);
        let want = self.tag(aad, iv, ct);
        if want.iter().zip(tag).fold(0u8, |a, (x, y)| a | (x ^ y)) != 0 {
            if let Some(l) = &self.legacy {
                if let Ok(pt) = l.open(aad, sealed) {
                    self.legacy_used.store(true, std::sync::atomic::Ordering::SeqCst);
                    return Ok(pt);
                }
            }
            anyhow::bail!("MAC mismatch (wrong key, or the record was altered)");
        }
        let mut pt = Zeroizing::new(ct.to_vec());
        ctr::Ctr128BE::<Aes256>::new(self.enc.as_slice().into(), iv.into()).apply_keystream(&mut pt);
        Ok(pt)
    }

    fn last_tag(sealed: &[u8]) -> [u8; TAG] {
        sealed[sealed.len() - TAG..].try_into().expect("checked length")
    }
}

/// Opens (creating if needed) a file for appending, mode 0600.
fn open_private_append(path: &Path) -> Result<std::fs::File> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let mut o = std::fs::OpenOptions::new();
    o.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path).with_context(|| format!("open {}", path.display()))
}

/// Writes `data` to `path` atomically (tmp + rename), mode 0600.
pub fn write_private_atomic(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&tmp).with_context(|| format!("open {}", tmp.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path).with_context(|| path.display().to_string())
}

/// A one-blob sealed file (`hex(iv ‖ ct ‖ tag)`), `None` if it doesn't exist. A file that
/// doesn't open (another key, or altered) is an error, never read as empty.
pub fn read_sealed(path: &Path, sealer: &Sealer, aad: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
    match std::fs::read_to_string(path) {
        Ok(t) => {
            let raw = hex::decode(t.trim()).map_err(|_| anyhow!("{}: not hex", path.display()))?;
            Ok(Some(sealer.open(aad, &raw).with_context(|| path.display().to_string())?))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| path.display().to_string()),
    }
}

/// Seals `pt` into `path` (atomic, mode 0600).
pub fn write_sealed(path: &Path, sealer: &Sealer, aad: &[u8], pt: &[u8]) -> Result<()> {
    write_private_atomic(path, hex::encode(sealer.seal(aad, pt)?).as_bytes())
}

/// The UTC day of a unix time.
pub fn utc_day(t: u64) -> u64 {
    t / 86_400
}

// ------------------------------------------------------------------ journal

/// The kind of the compaction checkpoint (only ever the first record).
pub const COMPACT: &str = "compact";
/// The Zcash details a record loses once its fill is pruned.
const ZCASH_DETAILS: [&str; 2] = ["txid", "opening"];

/// A record's fill id, if it names one.
fn fill_of(r: &Value) -> Option<String> {
    match &r["fill"] {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// The checkpoint's `summary`: what `summarize` gives, as JSON (amounts as decimal strings).
fn summary_json(s: &Summary) -> Value {
    json!({
        "roles": s.roles,
        "counts": s.counts,
        "earned": s.earned.iter().map(|(k, (z, w))| (k.clone(), json!([z.to_string(), w.to_string()]))).collect::<serde_json::Map<_, _>>(),
        "zat": s.total_zat.to_string(),
        "wei": s.total_wei.to_string(),
    })
}

/// The append-only, hash-chained, encrypted action log.
pub struct Journal {
    path: PathBuf,
    sealer: Sealer,
    role: String,
    prev: Mutex<[u8; TAG]>,
    /// False for a reader: a process that doesn't hold the data directory's lock
    /// (src/datalock.rs). The chain's last tag lives in the memory of the process that does, so
    /// an append from anyone else would fork the chain.
    writable: bool,
}

/// Default journal path: `journal-<NAME>.p00rj` next to STATE.
pub fn default_path(name: &str) -> PathBuf {
    std::env::var("JOURNAL").map(PathBuf::from).unwrap_or_else(|_| Path::new(&crate::env("STATE", "sim/state/eth.json")).with_file_name(format!("journal-{name}.p00rj")))
}

impl Journal {
    /// Opens the journal at `path`, verifying every record already in it (a tampered journal is
    /// refused, never silently extended).
    pub fn open(path: PathBuf, sealer: Sealer, role: &str) -> Result<Self> {
        Self::open_as(path, sealer, role, true)
    }

    /// Opens the journal for reading only (`status`, and any command run beside the worker that
    /// owns it): the records are verified, and `append` writes nothing.
    pub fn open_reader(path: PathBuf, sealer: Sealer, role: &str) -> Result<Self> {
        Self::open_as(path, sealer, role, false)
    }

    /// A writer whose journal opened only under the legacy keys (PQ5) re-seals it once: the
    /// same records, checkpoint first, re-chained under the new keys.
    fn open_as(path: PathBuf, sealer: Sealer, role: &str, writable: bool) -> Result<Self> {
        let prev = match std::fs::read_to_string(&path) {
            Ok(text) => {
                let (cp, recs, head) = verify_chain(&text, &sealer)?;
                if writable && sealer.take_legacy_used() {
                    let (out, tag) = chain_text(&sealer, cp.iter().chain(recs.iter()))?;
                    write_private_atomic(&path, out.as_bytes())?;
                    tag
                } else {
                    head
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => [0u8; TAG],
            Err(e) => return Err(e).with_context(|| path.display().to_string()),
        };
        Ok(Self { path, sealer, role: role.to_string(), prev: Mutex::new(prev), writable })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(test)]
    pub fn writable(&self) -> bool {
        self.writable
    }

    /// Appends `{t, kind, role, …fields}`. A reader appends nothing.
    pub fn append(&self, kind: &str, mut fields: Value) -> Result<()> {
        if !self.writable {
            return Ok(());
        }
        ensure!(kind != COMPACT, "{COMPACT} is the compaction checkpoint's kind");
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        if !fields.is_object() {
            fields = json!({ "note": fields });
        }
        fields["t"] = json!(t);
        fields["kind"] = json!(kind);
        fields["role"] = json!(self.role);
        let mut prev = self.prev.lock().map_err(|_| anyhow!("journal lock poisoned"))?;
        let sealed = self.sealer.seal(&*prev, fields.to_string().as_bytes())?;
        let mut f = open_private_append(&self.path)?;
        // One write for the record and its newline: a reader beside us never sees half a line.
        f.write_all(format!("{}\n", hex::encode(&sealed)).as_bytes())?;
        *prev = Sealer::last_tag(&sealed);
        Ok(())
    }

    /// Every record, verified (a compaction checkpoint is checked, not returned).
    pub fn read_all(path: &Path, sealer: &Sealer) -> Result<Vec<Value>> {
        Ok(Self::read_chain(path, sealer)?.1)
    }

    /// The checkpoint (if the journal was compacted), every other record, and the chain head.
    fn read_chain(path: &Path, sealer: &Sealer) -> Result<(Option<Value>, Vec<Value>, [u8; TAG])> {
        match std::fs::read_to_string(path) {
            Ok(text) => verify_chain(&text, sealer),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((None, vec![], [0u8; TAG])),
            Err(e) => Err(e).with_context(|| path.display().to_string()),
        }
    }

    /// The chain head: the last record's tag (all zeros for an empty journal). A copy of the
    /// journal taken before a compaction ends at a head the checkpoint lists in `heads`.
    #[cfg(test)]
    pub fn head(path: &Path, sealer: &Sealer) -> Result<[u8; TAG]> {
        Ok(Self::read_chain(path, sealer)?.2)
    }

    /// The fills named by records that still carry their details (not yet `pruned`).
    pub fn open_fills(&self) -> Result<BTreeSet<String>> {
        let (_, recs, _) = Self::read_chain(&self.path, &self.sealer)?;
        Ok(recs.iter().filter(|r| r["pruned"] != json!(true)).filter_map(fill_of).collect())
    }

    /// Compaction: the records of the fills in `gone` lose their Zcash details and their exact
    /// time; the journal is rewritten as a checkpoint (the old chain head, the summary) and
    /// every record re-chained after it. Returns how many records were redacted (0: nothing is
    /// rewritten). A reader compacts nothing.
    pub fn compact(&self, gone: &BTreeSet<String>) -> Result<usize> {
        if !self.writable || gone.is_empty() {
            return Ok(0);
        }
        let mut prev = self.prev.lock().map_err(|_| anyhow!("journal lock poisoned"))?;
        let (cp, mut recs, head) = Self::read_chain(&self.path, &self.sealer)?;
        ensure!(head == *prev, "the journal changed under us (another writer?): not compacting");
        let mut n = 0;
        for r in recs.iter_mut() {
            if r["pruned"] == json!(true) || !fill_of(r).is_some_and(|f| gone.contains(&f)) {
                continue;
            }
            let obj = r.as_object_mut().context("journal record is not an object")?;
            for k in ZCASH_DETAILS {
                obj.remove(k);
            }
            if let Some(t) = obj.get("t").and_then(Value::as_u64) {
                obj.insert("t".into(), json!(utc_day(t) * 86_400));
            }
            obj.insert("pruned".into(), json!(true));
            n += 1;
        }
        if n == 0 {
            return Ok(0);
        }
        let mut heads: Vec<Value> = cp.as_ref().and_then(|c| c["heads"].as_array().cloned()).unwrap_or_default();
        heads.push(json!(hex::encode(head)));
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let checkpoint = json!({"t": utc_day(now) * 86_400, "kind": COMPACT, "role": self.role, "heads": heads, "records": recs.len(), "summary": summary_json(&summarize(&recs))});
        let (out, tag) = chain_text(&self.sealer, std::iter::once(&checkpoint).chain(recs.iter()))?;
        write_private_atomic(&self.path, out.as_bytes())?;
        *prev = tag;
        Ok(n)
    }
}

/// The journal text of `records`, each sealed and chained to the one before, and its head.
fn chain_text<'a>(sealer: &Sealer, records: impl Iterator<Item = &'a Value>) -> Result<(String, [u8; TAG])> {
    let mut out = String::new();
    let mut tag = [0u8; TAG];
    for r in records {
        let pt = Zeroizing::new(r.to_string().into_bytes());
        let sealed = sealer.seal(&tag, &pt)?;
        out.push_str(&hex::encode(&sealed));
        out.push('\n');
        tag = Sealer::last_tag(&sealed);
    }
    Ok((out, tag))
}

/// Verifies every line's MAC against the previous line's tag. A compaction checkpoint is
/// accepted only as the first line, and the counts and earnings it carries must be those of
/// the records it covers.
fn verify_chain(text: &str, sealer: &Sealer) -> Result<(Option<Value>, Vec<Value>, [u8; TAG])> {
    let mut prev = [0u8; TAG];
    let mut out = vec![];
    let mut cp: Option<Value> = None;
    for (n, (i, line)) in text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()).enumerate() {
        let sealed = hex::decode(line.trim()).map_err(|_| anyhow!("journal line {}: not hex", i + 1))?;
        let pt = sealer.open(&prev, &sealed).with_context(|| format!("journal line {}", i + 1))?;
        let r: Value = serde_json::from_slice(&pt).with_context(|| format!("journal line {}: not JSON", i + 1))?;
        prev = Sealer::last_tag(&sealed);
        if r["kind"] == json!(COMPACT) {
            ensure!(n == 0, "journal line {}: a compaction checkpoint after the first record", i + 1);
            cp = Some(r);
            continue;
        }
        out.push(r);
    }
    if let Some(c) = &cp {
        let covered = c["records"].as_u64().context("journal checkpoint: records")? as usize;
        ensure!(covered <= out.len(), "the journal checkpoint covers {covered} records but {} follow it", out.len());
        ensure!(summary_json(&summarize(&out[..covered])) == c["summary"], "the journal checkpoint's summary is not that of the records it covers");
    }
    Ok((cp, out, prev))
}

/// What the journal says we did and earned.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct Summary {
    pub roles: Vec<String>,
    pub counts: BTreeMap<String, u64>,
    /// Earned, by source (`fee`, `premium`, `spread`, `challenge`, `responder`, …): zat, wei.
    pub earned: BTreeMap<String, (i128, i128)>,
    pub total_zat: i128,
    pub total_wei: i128,
}

fn num(v: &Value) -> i128 {
    match v {
        Value::String(s) => s.parse().unwrap_or(0),
        Value::Number(n) => n.as_i64().map(i128::from).or_else(|| n.as_u64().map(i128::from)).unwrap_or(0),
        _ => 0,
    }
}

pub fn summarize(records: &[Value]) -> Summary {
    let mut s = Summary::default();
    for r in records.iter().filter(|r| r["kind"] != json!(COMPACT)) {
        let kind = r["kind"].as_str().unwrap_or("?").to_string();
        // the roles this worker ran: `start` records name them
        if let Some(role) = r["as"].as_str().filter(|_| kind == "start") {
            if !s.roles.iter().any(|x| x == role) {
                s.roles.push(role.to_string());
            }
        }
        *s.counts.entry(kind.clone()).or_default() += 1;
        if kind == "earn" {
            let (z, w) = (num(&r["zat"]), num(&r["wei"]));
            let e = s.earned.entry(r["what"].as_str().unwrap_or("other").to_string()).or_default();
            e.0 += z;
            e.1 += w;
            s.total_zat += z;
            s.total_wei += w;
        }
    }
    s
}

// ------------------------------------------------------------------ opening store

/// The payers' dispute openings a fronter holds, keyed by fill id: one sealed JSON map.
pub struct OpeningStore {
    path: PathBuf,
    sealer: Sealer,
    map: BTreeMap<String, Value>,
}

const OPENINGS_AAD: &[u8] = b"p00rtal-openings-v1";

pub fn default_openings_path(name: &str) -> PathBuf {
    std::env::var("OPENINGS").map(PathBuf::from).unwrap_or_else(|_| Path::new(&crate::env("STATE", "sim/state/eth.json")).with_file_name(format!("openings-{name}.p00rs")))
}

impl OpeningStore {
    pub fn open(path: PathBuf, sealer: Sealer) -> Result<Self> {
        let map = match read_sealed(&path, &sealer, OPENINGS_AAD)? {
            Some(pt) => serde_json::from_slice(&pt).context("opening store: not JSON")?,
            None => BTreeMap::new(),
        };
        let s = Self { path, sealer, map };
        if s.sealer.take_legacy_used() {
            s.save()?; // PQ5: re-sealed once under the new key
        }
        Ok(s)
    }

    /// The fills it holds an entry for.
    pub fn fills(&self) -> BTreeSet<String> {
        self.map.keys().cloned().collect()
    }

    /// Deletes the entries of the fills in `gone` (settled or released plus the buffer: nobody
    /// can ask for the opening any more). Returns how many.
    pub fn drop_fills(&mut self, gone: &BTreeSet<String>) -> Result<usize> {
        let before = self.map.len();
        self.map.retain(|k, _| !gone.contains(k));
        let n = before - self.map.len();
        if n > 0 {
            self.save()?;
        }
        Ok(n)
    }

    fn save(&self) -> Result<()> {
        let pt = Zeroizing::new(serde_json::to_vec(&self.map)?);
        write_sealed(&self.path, &self.sealer, OPENINGS_AAD, &pt)
    }

    pub fn get(&self, fill_id: &str) -> Option<&Value> {
        self.map.get(fill_id)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Stores (or replaces) a fill's dispute record and rewrites the sealed file atomically.
    pub fn put(&mut self, fill_id: &str, record: Value) -> Result<()> {
        self.map.insert(fill_id.to_string(), record);
        self.save()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("p00r-journal-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn key() -> HotKey {
        HotKey::from_bytes(&[7u8; 32])
    }

    #[test]
    fn seal_roundtrip_and_tamper() {
        let s = Sealer::from_key(&key(), "t");
        let c = s.seal(b"aad", b"hello").unwrap();
        assert_eq!(&*s.open(b"aad", &c).unwrap(), b"hello");
        assert!(!c.windows(5).any(|w| w == b"hello"), "ciphertext hides the plaintext");
        assert!(s.open(b"other", &c).is_err(), "aad is bound");
        let mut bad = c.clone();
        bad[IV] ^= 1;
        assert!(s.open(b"aad", &bad).is_err(), "ciphertext is authenticated");
        assert!(Sealer::from_key(&HotKey::from_bytes(&[8u8; 32]), "t").open(b"aad", &c).is_err(), "another key");
        assert!(Sealer::from_key(&key(), "u").open(b"aad", &c).is_err(), "another purpose");
        assert_ne!(s.seal(b"aad", b"hello").unwrap(), c, "fresh IV per record");
    }

    #[test]
    fn journal_chains_records_and_refuses_edits() {
        let d = tmp("chain");
        let path = d.join("j.p00rj");
        let j = Journal::open(path.clone(), Sealer::from_key(&key(), "journal"), "lp").unwrap();
        j.append("start", json!({"as": "lp"})).unwrap();
        j.append("fill", json!({"fill": "3", "note": "reserved"})).unwrap();
        j.append("earn", json!({"what": "fee", "zat": 1500, "fill": "3"})).unwrap();
        j.append("earn", json!({"what": "challenge", "wei": "20000000000000000"})).unwrap();
        // reopened after a restart, it continues the chain
        let j = Journal::open(path.clone(), Sealer::from_key(&key(), "journal"), "w").unwrap();
        j.append("start", json!({"as": "fronter"})).unwrap();
        j.append("earn", json!({"what": "fee", "zat": 500})).unwrap();
        let recs = Journal::read_all(&path, &Sealer::from_key(&key(), "journal")).unwrap();
        assert_eq!(recs.len(), 6);
        let s = summarize(&recs);
        assert_eq!(s.roles, vec!["lp".to_string(), "fronter".to_string()]);
        assert_eq!(s.earned["fee"], (2000, 0));
        assert_eq!(s.total_wei, 20_000_000_000_000_000);
        assert_eq!(s.counts["earn"], 3);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("reserved") && !text.contains("what"), "nothing in clear (words with non-hex letters: the file is hex)");
        // dropping a middle record breaks the chain
        let lines: Vec<&str> = text.lines().collect();
        std::fs::write(&path, format!("{}\n{}\n", lines[0], lines[2])).unwrap();
        assert!(Journal::read_all(&path, &Sealer::from_key(&key(), "journal")).is_err());
        assert!(Journal::open(path.clone(), Sealer::from_key(&key(), "journal"), "lp").is_err(), "never extends a tampered journal");
        // the wrong key reads nothing
        std::fs::write(&path, format!("{}\n", lines[0])).unwrap();
        assert!(Journal::read_all(&path, &Sealer::from_key(&HotKey::from_bytes(&[9u8; 32]), "journal")).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let j2 = d.join("new.p00rj");
            Journal::open(j2.clone(), Sealer::from_key(&key(), "journal"), "x").unwrap().append("x", json!({})).unwrap();
            assert_eq!(std::fs::metadata(&j2).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    /// B8: a one-shot run beside the worker (`intent withdraw`, `open`, `front-offer`) must not
    /// append: the worker's next record chains to the tag in its own memory, the chain forks,
    /// and every later start refuses the journal.
    #[test]
    fn a_command_beside_the_worker_does_not_fork_the_chain() {
        let d = tmp("beside");
        let path = d.join("j.p00rj");
        let sealer = || Sealer::from_key(&key(), "journal");
        let worker = Journal::open(path.clone(), sealer(), "lp").unwrap();
        worker.append("start", json!({"as": "lp"})).unwrap();
        // The one-shot: the worker holds the data directory's lock, so it gets a reader.
        let one_shot = Journal::open_reader(path.clone(), sealer(), "lp").unwrap();
        assert!(!one_shot.writable());
        one_shot.append("front-offer", json!({"fill": "3"})).unwrap();
        worker.append("claim", json!({"fill": "3"})).unwrap();
        one_shot.append("intent", json!({"kind": "withdraw"})).unwrap();
        worker.append("earn", json!({"what": "fee", "zat": 5})).unwrap();
        // The next start verifies the whole chain: it must hold, with the worker's records only.
        let recs = Journal::read_all(&path, &sealer()).expect("the chain is whole");
        assert_eq!(recs.iter().map(|r| r["kind"].as_str().unwrap()).collect::<Vec<_>>(), ["start", "claim", "earn"]);
        Journal::open(path.clone(), sealer(), "lp").expect("the worker restarts on its journal");
        // Every line is whole (one write per record).
        assert!(std::fs::read_to_string(&path).unwrap().ends_with('\n'));
        std::fs::remove_dir_all(d).unwrap();
    }

    /// BD1p (F28 Q9): compaction drops the pruned fills' Zcash details and exact times, keeps
    /// every record, the summary and a chain that still refuses tampering.
    #[test]
    fn compaction_prunes_details_and_keeps_the_chain_checked() {
        let d = tmp("compact");
        let path = d.join("j.p00rj");
        let sealer = || Sealer::from_key(&key(), "journal");
        let j = Journal::open(path.clone(), sealer(), "lp").unwrap();
        let txid = "ab".repeat(32);
        j.append("start", json!({"as": "lp"})).unwrap();
        j.append("pay-alert", json!({"fill": "3", "txid": txid})).unwrap();
        j.append("earn", json!({"what": "fee", "zat": 1500, "fill": "3"})).unwrap();
        j.append("pay-expired", json!({"fill": "4", "txid": "cd".repeat(32)})).unwrap();
        j.append("earn", json!({"what": "challenge", "wei": "7"})).unwrap();
        let before = Journal::read_all(&path, &sealer()).unwrap();
        let old_head = Journal::head(&path, &sealer()).unwrap();
        // A copy kept from before the compaction.
        let old_text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(j.open_fills().unwrap(), ["3", "4"].map(String::from).into_iter().collect());

        let gone: BTreeSet<String> = ["3".to_string()].into();
        assert_eq!(j.compact(&gone).unwrap(), 2, "both records of fill 3");
        assert_eq!(j.compact(&gone).unwrap(), 0, "idempotent: nothing left to redact");
        let after = Journal::read_all(&path, &sealer()).unwrap();
        assert_eq!(after.len(), before.len(), "no record is dropped");
        assert_eq!(summarize(&after), summarize(&before), "counts and earnings kept");
        for r in after.iter().filter(|r| r["fill"] == json!("3")) {
            assert!(r.get("txid").is_none(), "{r}");
            assert_eq!(r["t"].as_u64().unwrap() % 86_400, 0, "the day only");
            assert_eq!(r["pruned"], json!(true));
        }
        assert_eq!(after[3]["txid"], json!("cd".repeat(32)), "fill 4 is not due yet");
        assert_eq!(j.open_fills().unwrap(), ["4".to_string()].into());
        // The checkpoint names the old chain head, so the old copy is matched to it.
        let text = std::fs::read_to_string(&path).unwrap();
        let first = hex::decode(text.lines().next().unwrap()).unwrap();
        let cp: Value = serde_json::from_slice(&sealer().open(&[0u8; TAG], &first).unwrap()).unwrap();
        assert_eq!(cp["kind"], json!(COMPACT));
        assert_eq!(cp["heads"], json!([hex::encode(old_head)]));
        assert_eq!(Journal::head(&d.join("none"), &sealer()).unwrap(), [0u8; TAG]);
        std::fs::write(d.join("old.p00rj"), &old_text).unwrap();
        assert_eq!(hex::encode(Journal::head(&d.join("old.p00rj"), &sealer()).unwrap()), cp["heads"][0].as_str().unwrap());

        // The chain continues after a restart; a second compaction keeps both heads.
        let j = Journal::open(path.clone(), sealer(), "lp").unwrap();
        j.append("pay-alert", json!({"fill": "5", "txid": "ef".repeat(32)})).unwrap();
        let mid_head = Journal::head(&path, &sealer()).unwrap();
        assert_eq!(j.compact(&["4".to_string()].into()).unwrap(), 1);
        let text = std::fs::read_to_string(&path).unwrap();
        let cp: Value = serde_json::from_slice(&sealer().open(&[0u8; TAG], &hex::decode(text.lines().next().unwrap()).unwrap()).unwrap()).unwrap();
        assert_eq!(cp["heads"], json!([hex::encode(old_head), hex::encode(mid_head)]));
        assert_eq!(Journal::read_all(&path, &sealer()).unwrap().len(), 6);
        assert!(!text.contains(&txid), "nothing in clear");

        // Tampering is still detected after compaction.
        let lines: Vec<&str> = text.lines().collect();
        let refused = |body: String| {
            std::fs::write(&path, body).unwrap();
            assert!(Journal::read_all(&path, &sealer()).is_err());
            assert!(Journal::open(path.clone(), sealer(), "lp").is_err(), "never extends a tampered journal");
        };
        refused(lines[1..].join("\n") + "\n"); // the checkpoint removed
        refused([&lines[..2], &lines[3..]].concat().join("\n") + "\n"); // a middle record removed
        refused([lines[0], lines[2], lines[1]].iter().chain(&lines[3..]).copied().collect::<Vec<_>>().join("\n") + "\n"); // reordered
        let mut flipped = hex::decode(lines[0]).unwrap();
        flipped[IV + 3] ^= 1;
        refused([hex::encode(flipped)].into_iter().chain(lines[1..].iter().map(|l| l.to_string())).collect::<Vec<_>>().join("\n") + "\n"); // checkpoint altered
        refused(old_text.lines().take(2).chain(lines[2..].iter().copied()).collect::<Vec<_>>().join("\n") + "\n"); // spliced onto the old chain
        // A checkpoint whose summary does not match what follows (sealed with the key, as a buggy
        // compactor would) is refused too, and a checkpoint is never valid after the first line.
        let s = sealer();
        let bad_cp = s.seal(&[0u8; TAG], json!({"kind": COMPACT, "heads": [], "records": 1, "summary": {}}).to_string().as_bytes()).unwrap();
        let rec = s.seal(&Sealer::last_tag(&bad_cp), json!({"kind": "start", "as": "lp"}).to_string().as_bytes()).unwrap();
        refused(format!("{}\n{}\n", hex::encode(&bad_cp), hex::encode(&rec)));
        let first = s.seal(&[0u8; TAG], json!({"kind": "start"}).to_string().as_bytes()).unwrap();
        let late_cp = s.seal(&Sealer::last_tag(&first), json!({"kind": COMPACT, "heads": [], "records": 0, "summary": summary_json(&Summary::default())}).to_string().as_bytes()).unwrap();
        refused(format!("{}\n{}\n", hex::encode(&first), hex::encode(&late_cp)));
        assert!(Journal::open(d.join("x.p00rj"), sealer(), "lp").unwrap().append(COMPACT, json!({})).is_err(), "no forged checkpoint by append");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn opening_store_drops_pruned_fills() {
        let d = tmp("open-prune");
        let path = d.join("o.p00rs");
        let mut s = OpeningStore::open(path.clone(), Sealer::from_key(&key(), "openings")).unwrap();
        s.put("12", json!({"opening": "11".repeat(64)})).unwrap();
        s.put("13", json!({"opening": "22".repeat(64)})).unwrap();
        assert_eq!(s.drop_fills(&["12".to_string(), "99".to_string()].into()).unwrap(), 1);
        let s = OpeningStore::open(path, Sealer::from_key(&key(), "openings")).unwrap();
        assert_eq!(s.fills(), ["13".to_string()].into());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn opening_store_persists_sealed() {
        let d = tmp("open");
        let path = d.join("o.p00rs");
        let mut s = OpeningStore::open(path.clone(), Sealer::from_key(&key(), "openings")).unwrap();
        s.put("12", json!({"opening": "11".repeat(64)})).unwrap();
        let s = OpeningStore::open(path.clone(), Sealer::from_key(&key(), "openings")).unwrap();
        assert_eq!(s.get("12").unwrap()["opening"], json!("11".repeat(64)));
        assert!(!std::fs::read_to_string(&path).unwrap().contains(&"11".repeat(64)));
        assert!(OpeningStore::open(path, Sealer::from_key(&HotKey::from_bytes(&[1u8; 32]), "openings")).is_err());
        std::fs::remove_dir_all(d).unwrap();
    }
}
