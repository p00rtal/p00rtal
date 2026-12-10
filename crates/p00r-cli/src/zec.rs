//! The Zcash light wallet (slice 3): the tab's `ZWallet` (crates/p00r-zweb, web.rs) and its worker
//! (web/app/zc-worker.js), natively. The spending key is ZIP 32 account 0 of the words' seed
//! (coin type 1); the scan is p00r-zweb's `Scanner`; payments are p00r-zweb's builder and
//! Ironwood proof; the bridge back's proof is p00r-zweb's Lane P prover. Nothing here is new
//! cryptography: it is the same Rust the tab's WASM module is built from.
//!
//! **The light server**, through the site's `/zc/` bridge (infra/zcash-private/zcbridge), the
//! requests the tab makes and no others:
//!
//! ```text
//! GET  /zc/v1/info        {"tip","hash","chunk","tail","final","second"}
//! GET  /zc/v1/tree/<k>    the Ironwood tree state after block k·chunk − 1
//! GET  /zc/v1/blocks/<k>  blocks k·chunk … k·chunk + chunk − 1, each a 4-byte length + CompactBlock
//! GET  /zc/v1/tail/<j>    blocks j·tail … j·tail + tail − 1 (the tip's chunk, polled small)
//! GET  /zc/v1/mempool     the whole mempool as compact transactions (bridge out: "seen")
//! POST /zc/v1/send       a raw transaction → {"code","message"} (code 0: accepted)
//! ```
//!
//! As in zc-worker.js `syncOnce`: whole chunks from the birthday's chunk to the tip's, and the
//! tip's chunk in fixed tail chunks; at each chunk's end the root computed here is checked against
//! the light server's tree state there; a chunk cut short on the way (a Tor stream dropped) is
//! fetched again, up to 3 times; a block that does not follow the one before it (a reorganisation)
//! drops the scan and starts again at the birthday's chunk.
//!
//! **The saved chunks** (public data only; `--no-cache` turns them off). A chunk that ends more
//! than `final` blocks under the tip is immutable (the bridge caches it and serves it as a static
//! file): `p00r` keeps it, and the tree states at chunk starts, in
//! `$XDG_DATA_HOME/p00r/zc-<chain id>-<light client>/` (0700; files 0600, a checksum header),
//! so the next run downloads only the blocks after them. They are the same bytes for every
//! visitor; no key, note or nullifier is written: each run trial-decrypts the saved chunks again
//! with the keys it derives from the words. A file that is damaged, or a scan over saved chunks
//! that the chain or the light server's roots disagree with, discards the directory, says so, and
//! scans again from the birthday without it.

use crate::cache;
use crate::site::clean;
use crate::transport::Transport;
use p00r_zweb::orchard::keys::{FullViewingKey, SpendingKey};
use p00r_zweb::orchard::note::{ExtractedNoteCommitment, RandomSeed, Rho};
use p00r_zweb::orchard::value::NoteValue;
use p00r_zweb::orchard::{Address, Note, NoteVersion};
use p00r_zweb::scan::{self, Scanner, hex, unhex};
use p00r_zweb::{ACTIONS, Request, build_unproven, prove_and_sign};
use rand::SeedableRng;
use rand::rngs::{StdRng, SysRng};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Instant;

pub const ZC: &str = "/zc/v1";
/// Blocks a plain send may wait to be mined (zc-worker.js `w.pay(…, 40)`).
pub const EXPIRY_DELTA: u32 = 40;
/// The largest chunk read (a chunk of 1,000 busy blocks is a few MB).
const MAX_CHUNK_FILE: u64 = 64 << 20;
const CHUNK_MAGIC: &str = "p00r-zc-chunk 1 ";
const TREE_MAGIC: &str = "p00r-zc-tree 1 ";

/// The ZIP 302 "no memo": 0xF6 then zeros. A plain send carries it (the tab sends only fill
/// payments, with a fill memo).
pub fn no_memo() -> [u8; 512] {
    let mut m = [0u8; 512];
    m[0] = 0xF6;
    m
}

/// `/zc/v1/info`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    pub tip: u32,
    pub chunk: u32,
    pub tail: u32,
    pub final_depth: u32,
}

impl Info {
    pub fn parse(v: &Value) -> Result<Info, String> {
        let n = |k: &str| v[k].as_u64().and_then(|x| u32::try_from(x).ok()).ok_or_else(|| format!("/zc/v1/info: no {k}"));
        let chunk = n("chunk")?;
        if chunk == 0 {
            return Err("/zc/v1/info: chunk 0".into());
        }
        Ok(Info { tip: n("tip")?, chunk, tail: v["tail"].as_u64().unwrap_or(0) as u32, final_depth: v["final"].as_u64().unwrap_or(100) as u32 })
    }

    /// Whether `kind` chunk `k` ('b' a chunk, 't' a tail chunk) is immutable now (zcbridge `span`):
    /// full, and its last block `final` or more under the tip.
    pub fn immutable(&self, size: u32, k: u32) -> bool {
        let end = (k as u64 + 1) * size as u64 - 1;
        end + self.final_depth as u64 <= self.tip as u64
    }
}

/// One GET under `/zc/v1/`: the body, or the bridge's error as the worker words it.
pub fn zc_get(t: &dyn Transport, path: &str) -> Result<Vec<u8>, String> {
    let r = t.get(&format!("{ZC}/{path}"))?;
    if r.status != 200 {
        let j = r.json().unwrap_or(json!({}));
        return Err(format!("{ZC}/{path}: {} {}", r.status, j["error"].as_str().map(clean).unwrap_or_default()).trim().to_string());
    }
    Ok(r.body)
}

pub fn info(t: &dyn Transport) -> Result<Info, String> {
    let b = zc_get(t, "info")?;
    Info::parse(&serde_json::from_slice(&b).map_err(|_| "/zc/v1/info: not JSON")?)
}

/// The frames of a chunk (4-byte big-endian length, then a CompactBlock), checked: a chunk cut
/// short is "truncated chunk", as the scanner says it.
pub fn frames(data: &[u8]) -> Result<Vec<&[u8]>, String> {
    let mut out = vec![];
    let mut d = data;
    while !d.is_empty() {
        if d.len() < 4 {
            return Err("truncated chunk".into());
        }
        let n = u32::from_be_bytes(d[..4].try_into().unwrap()) as usize;
        if n > d.len() - 4 {
            return Err("truncated chunk".into());
        }
        out.push(&d[4..4 + n]);
        d = &d[4 + n..];
    }
    Ok(out)
}

/// The first `n` frames of a chunk, as a chunk.
pub fn first_frames(data: &[u8], n: usize) -> Result<Vec<u8>, String> {
    let mut out = vec![];
    for f in frames(data)?.into_iter().take(n) {
        out.extend_from_slice(&(f.len() as u32).to_be_bytes());
        out.extend_from_slice(f);
    }
    Ok(out)
}

/// The saved chunks of one Zcash chain (module docs).
#[derive(Clone, Debug)]
pub struct ChunkCache {
    pub dir: PathBuf,
}

impl ChunkCache {
    /// Per EVM chain and light client: the Zcash chain the site's light client follows.
    pub fn new(data_dir: &Path, chain_id: u64, light_client: &str) -> ChunkCache {
        ChunkCache { dir: data_dir.join(format!("zc-{chain_id}-{}", light_client.to_ascii_lowercase())) }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn load(&self, name: &str, magic: &str) -> Result<Option<Vec<u8>>, String> {
        match cache::read_private(&self.path(name), MAX_CHUNK_FILE)? {
            None => Ok(None),
            Some(raw) => cache::checked(magic, &raw).map(|b| Some(b.to_vec())),
        }
    }

    fn save(&self, name: &str, magic: &str, body: &[u8]) -> Result<(), String> {
        cache::write_private(&self.dir, &self.path(name), &cache::with_sum(magic, body))
    }

    /// A saved chunk: 'b' (size `chunk`) or 't' (size `tail`), index `k`.
    pub fn chunk(&self, kind: char, size: u32, k: u32) -> Result<Option<Vec<u8>>, String> {
        let c = self.load(&format!("{kind}-{size}-{k}.bin"), CHUNK_MAGIC)?;
        if let Some(d) = &c {
            frames(d)?;
        }
        Ok(c)
    }

    pub fn save_chunk(&self, kind: char, size: u32, k: u32, data: &[u8]) -> Result<(), String> {
        self.save(&format!("{kind}-{size}-{k}.bin"), CHUNK_MAGIC, data)
    }

    /// A saved tree state at the start of chunk `k`: `(height, ironwoodTree)`.
    pub fn tree(&self, size: u32, k: u32) -> Result<Option<(i64, String)>, String> {
        let Some(b) = self.load(&format!("tree-{size}-{k}.json"), TREE_MAGIC)? else { return Ok(None) };
        let v: Value = serde_json::from_slice(&b).map_err(|_| "a saved tree state is not JSON")?;
        let h = v["height"].as_i64().ok_or("a saved tree state without its height")?;
        if h != k as i64 * size as i64 - 1 {
            return Err("a saved tree state of another height".into());
        }
        Ok(Some((h, v["ironwoodTree"].as_str().ok_or("a saved tree state without its tree")?.to_string())))
    }

    pub fn save_tree(&self, size: u32, k: u32, height: i64, tree: &str) -> Result<(), String> {
        self.save(&format!("tree-{size}-{k}.json"), TREE_MAGIC, json!({"height": height, "ironwoodTree": tree}).to_string().as_bytes())
    }

    /// Removes the directory's files and the directory.
    pub fn discard(&self) {
        if let Ok(rd) = std::fs::read_dir(&self.dir) {
            for f in rd.flatten() {
                let _ = std::fs::remove_file(f.path());
            }
        }
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// What one sync did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncStats {
    pub from: u32,
    pub to: u32,
    pub blocks: u32,
    pub chunks: u32,
    /// Chunks read from the saved chunks instead of the bridge.
    pub saved: u32,
    pub bytes: u64,
    pub roots: u32,
    pub ms: u64,
    pub rescans: u32,
}

/// The balance and notes, as the tab's `ZWallet::state(1)` (values in zatoshi).
pub fn state_json(s: &Scanner) -> Value {
    let b = s.balance(1);
    let notes: Vec<Value> = s.notes.iter().map(|n| json!({"height": n.height, "value": n.value, "change": n.internal, "spent": n.spent, "pending": n.pending})).collect();
    json!({"scanned": s.scanned().map_or(-1, |h| h as i64), "total": b.total, "spendable": b.spendable, "unspent": b.notes, "treeSize": s.tree_size(), "notes": notes})
}

/// The Ironwood action proving key, built once per run (Halo2, nothing downloaded).
fn proving_key() -> &'static p00r_zweb::orchard::circuit::ProvingKey {
    static PK: OnceLock<p00r_zweb::orchard::circuit::ProvingKey> = OnceLock::new();
    PK.get_or_init(p00r_zweb::proving_key)
}

fn rng() -> Result<StdRng, String> {
    StdRng::try_from_rng(&mut SysRng).map_err(|_| "no random numbers from the OS".to_string())
}

fn b32(s: &str, what: &str) -> Result<[u8; 32], String> {
    unhex(s.trim().trim_start_matches("0x")).map_err(|e| e.0)?.try_into().map_err(|_| format!("{what}: 32 bytes"))
}

/// A payment built, proven and signed here (zc-worker.js `pay` / `payfill`, the `paid` and
/// `paidfill` messages), and the bridge's answer to it.
#[derive(Clone, Debug)]
pub struct Paid {
    pub txid: String,
    pub raw: Vec<u8>,
    pub fee: u64,
    pub action: u32,
    /// `pk_d ‖ esk` of the paying output, hex (no 0x), as the tab's `opening`.
    pub opening: String,
    /// The payment tag (`0x` hex), as the tab's `tag`.
    pub tag: String,
    /// The receiver leaf's salt and path (little-endian hex), for the v2 dispute record.
    pub recv_salt: String,
    pub recv_path: Vec<String>,
    pub cmx: [u8; 32],
    pub note: Note,
    pub anchor_height: u32,
    pub expiry: u32,
    pub key_ms: u64,
    pub prove_ms: u64,
    /// The bridge's answer: `{"code","message"}`.
    pub sent: Value,
}

impl Paid {
    pub fn accepted(&self) -> bool {
        self.sent["code"] == json!(0)
    }
}

/// A paid note's parts, to keep it between runs (the bridge back's sealed record) and rebuild it.
pub fn note_parts(n: &Note) -> Value {
    json!({"recipient": hex(&n.recipient().to_raw_address_bytes()), "value": n.value().inner(), "rho": hex(&n.rho().to_bytes()), "rseed": hex(n.rseed().as_bytes())})
}

/// The note back from its parts, refused unless it commits to `cmx`.
pub fn note_from_parts(v: &Value, cmx: &[u8; 32]) -> Result<Note, String> {
    let bad = || "the saved payment's note does not rebuild".to_string();
    let raw: [u8; 43] = unhex(v["recipient"].as_str().ok_or_else(bad)?).map_err(|_| bad())?.try_into().map_err(|_| bad())?;
    let recipient = Option::<Address>::from(Address::from_raw_address_bytes(&raw)).ok_or_else(bad)?;
    let rho = Option::<Rho>::from(Rho::from_bytes(&b32(v["rho"].as_str().ok_or_else(bad)?, "rho")?)).ok_or_else(bad)?;
    let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(b32(v["rseed"].as_str().ok_or_else(bad)?, "rseed")?, &rho)).ok_or_else(bad)?;
    let value = NoteValue::from_raw(v["value"].as_u64().ok_or_else(bad)?);
    let n = Option::<Note>::from(Note::from_parts(recipient, value, rho, rseed, NoteVersion::V3)).ok_or_else(bad)?;
    if ExtractedNoteCommitment::from(n.commitment()).to_bytes() != *cmx {
        return Err("the saved payment's note does not commit to its cmx".into());
    }
    Ok(n)
}

/// The words' Zcash wallet.
pub struct ZWallet<'a> {
    t: &'a dyn Transport,
    sk: SpendingKey,
    pub scan: Scanner,
    pub birthday: u32,
    pub info: Option<Info>,
    cache: Option<ChunkCache>,
    out: &'a dyn Fn(&str),
    /// The cmx of outputs this run tracks (a fill payment), tracked again after a rescan.
    tracked: Vec<[u8; 32]>,
}

impl<'a> ZWallet<'a> {
    /// `seed`: the words' 64-byte seed (wiped by the caller). `birthday`: the height the scan
    /// starts at (its chunk's start), as the tab's restore field; 0 scans the whole chain.
    pub fn open(t: &'a dyn Transport, seed: &[u8; 64], birthday: u32, cache: Option<ChunkCache>, out: &'a dyn Fn(&str)) -> Result<ZWallet<'a>, String> {
        let sk = p00r_zweb::spending_key(seed, 0).map_err(|e| format!("zcash key: {e}"))?;
        let scan = Scanner::new(FullViewingKey::from(&sk));
        Ok(ZWallet { t, sk, scan, birthday, info: None, cache, out, tracked: vec![] })
    }

    /// The same wallet with nothing scanned (its tracked outputs tracked again).
    pub fn open_like(w: &ZWallet<'a>) -> Result<ZWallet<'a>, String> {
        let mut n = ZWallet { t: w.t, sk: w.sk.clone(), scan: Scanner::new(w.scan.fvk().clone()), birthday: w.birthday, info: None, cache: w.cache.clone(), out: w.out, tracked: vec![] };
        for c in w.tracked.clone() {
            n.track(c);
        }
        Ok(n)
    }

    /// The unified address (`utest1…`), as the tab's `address()`.
    pub fn address(&self) -> String {
        scan::unified_address(self.scan.fvk())
    }

    fn say(&self, l: &str) {
        (self.out)(l)
    }

    /// Tracks an output this wallet paid (its cmx), now and after any rescan.
    pub fn track(&mut self, cmx: [u8; 32]) {
        if !self.tracked.contains(&cmx) {
            self.tracked.push(cmx);
        }
        self.scan.track(cmx);
    }

    /// Scans to the tip (zc-worker.js `sync`).
    pub fn sync(&mut self) -> Result<SyncStats, String> {
        self.sync_to(None)
    }

    /// Scans to the tip, or to `limit` when given (a bridge back's anchor height: the scan stops
    /// there so the payment's path at that height is kept). On a reorganisation, the scan starts
    /// again at the birthday's chunk; on any disagreement while saved chunks were used, they are
    /// discarded, said, and the scan starts again without them.
    pub fn sync_to(&mut self, limit: Option<u32>) -> Result<SyncStats, String> {
        let mut rescans = 0;
        loop {
            let used = self.cache.is_some();
            match self.sync_once(limit) {
                Ok(mut s) => {
                    s.rescans = rescans;
                    return Ok(s);
                }
                Err(e) => {
                    let reorg = e.contains("reorganisation");
                    if rescans >= 2 || !(reorg || used) {
                        return Err(e);
                    }
                    if used && let Some(c) = self.cache.take() {
                        c.discard();
                        self.say(&format!("the scan over saved chunks failed ({e}): they are discarded; scanning again from the birthday's chunk without them"));
                    } else {
                        self.say(&format!("{e}: scanning again from the birthday's chunk"));
                    }
                    self.restart();
                    rescans += 1;
                }
            }
        }
    }

    /// Drops the scan (the tracked outputs are tracked again).
    fn restart(&mut self) {
        let fvk = self.scan.fvk().clone();
        self.scan = Scanner::new(fvk);
        for c in self.tracked.clone() {
            self.scan.track(c);
        }
    }

    /// The tree state at the start of chunk `k` (`/zc/v1/tree/<k>`), saved once immutable.
    fn tree(&mut self, k: u32, i: &Info) -> Result<(i64, String), String> {
        if let Some(c) = &self.cache {
            match c.tree(i.chunk, k) {
                Ok(Some(t)) => return Ok(t),
                Ok(None) => {}
                Err(e) => return Err(format!("a saved tree state is not usable ({e})")),
            }
        }
        let b = zc_get(self.t, &format!("tree/{k}"))?;
        let v: Value = serde_json::from_slice(&b).map_err(|_| format!("{ZC}/tree/{k}: not JSON"))?;
        let h = v["height"].as_i64().ok_or_else(|| format!("{ZC}/tree/{k}: no height"))?;
        let tree = v["ironwoodTree"].as_str().unwrap_or("").to_string();
        let fin = h >= 0 && (h as u64) + i.final_depth as u64 <= i.tip as u64;
        if fin
            && let Some(c) = &self.cache
            && let Err(e) = c.save_tree(i.chunk, k, h, &tree)
        {
            self.say(&format!("a tree state was not saved: {e}"));
        }
        Ok((h, tree))
    }

    /// One chunk: from the saved chunks when immutable and saved; else from the bridge (asked
    /// again up to 3 times when the body is cut short or the request fails), saved once
    /// immutable. Returns the data and whether it came from the saved chunks.
    fn chunk(&self, kind: char, size: u32, k: u32, i: &Info) -> Result<(Vec<u8>, bool), String> {
        let fin = i.immutable(size, k);
        if fin && let Some(c) = &self.cache {
            match c.chunk(kind, size, k) {
                Ok(Some(d)) => return Ok((d, true)),
                Ok(None) => {}
                Err(e) => return Err(format!("a saved chunk is not usable ({e})")),
            }
        }
        let path = if kind == 't' { format!("tail/{k}") } else { format!("blocks/{k}") };
        let mut a = 0;
        let data = loop {
            match zc_get(self.t, &path).and_then(|d| frames(&d).map(|_| ()).map(|_| d)) {
                Ok(d) => break d,
                Err(e) if a < 3 && !e.contains(": 4") => {
                    a += 1;
                    self.say(&format!("{path}: {e}; asking again ({a} of 3)"));
                    std::thread::sleep(std::time::Duration::from_millis(1000 * a));
                }
                Err(e) => return Err(e),
            }
        };
        if fin
            && let Some(c) = &self.cache
            && let Err(e) = c.save_chunk(kind, size, k, &data)
        {
            self.say(&format!("a chunk was not saved: {e}"));
        }
        Ok((data, false))
    }

    fn sync_once(&mut self, limit: Option<u32>) -> Result<SyncStats, String> {
        let t0 = Instant::now();
        let i = info(self.t)?;
        self.info = Some(i);
        if self.scan.next_height().is_none() {
            let k = self.birthday.min(i.tip) / i.chunk;
            let (h, tree) = self.tree(k, &i)?;
            self.scan.start(h, &tree).map_err(|e| e.0)?;
        }
        let next = self.scan.next_height().unwrap_or(0);
        let mut st = SyncStats { from: next, to: next.saturating_sub(1), ..Default::default() };
        let top = limit.map_or(i.tip, |l| l.min(i.tip));
        if next > top {
            st.ms = t0.elapsed().as_millis() as u64;
            return Ok(st);
        }
        // Whole chunks up to the tip's; in the tip's chunk (not full yet), the bridge's fixed tail
        // chunks from the next height (zc-worker.js `syncOnce`).
        let mut parts: Vec<(char, u32, u32, u32)> = vec![];
        let mut k = next / i.chunk;
        while k as u64 * i.chunk as u64 <= top as u64 {
            if i.tail > 0 && (k as u64 + 1) * i.chunk as u64 - 1 > i.tip as u64 {
                let mut j = next.max(k * i.chunk) / i.tail;
                while j as u64 * i.tail as u64 <= top as u64 {
                    parts.push(('t', i.tail, j, k));
                    j += 1;
                }
            } else {
                parts.push(('b', i.chunk, k, k));
            }
            k += 1;
        }
        let long = parts.len() > 3;
        for (kind, size, k, ck) in parts {
            let (mut data, saved) = self.chunk(kind, size, k, &i)?;
            let start = k * size;
            if top < start + size - 1 {
                // Stop at the limit: the chunk's blocks are contiguous from its start.
                data = first_frames(&data, (top + 1).saturating_sub(start) as usize)?;
            }
            let s = self.scan.scan_chunk(&data).map_err(|e| e.0)?;
            st.blocks += s.blocks;
            st.chunks += 1;
            st.saved += saved as u32;
            st.bytes += data.len() as u64;
            // At a chunk's end, the light server's tree state there must give the root computed here.
            if s.blocks > 0 && (s.last + 1) % i.chunk == 0 && s.last < i.tip {
                let (_, tree) = self.tree((s.last + 1) / i.chunk, &i)?;
                if !self.scan.check_root(s.last as i64, &tree).map_err(|e| e.0)? {
                    return Err(format!("the Ironwood root after block {} is not the light server's: stopped", s.last));
                }
                st.roots += 1;
            }
            if long && kind == 'b' {
                self.say(&format!("scanned chunk {ck} (to block {}) of our chain's tip {}", self.scan.scanned().unwrap_or(0), i.tip));
            }
        }
        st.to = self.scan.scanned().unwrap_or(0);
        if let Some(l) = limit
            && l <= i.tip
            && st.to != l
        {
            return Err(format!("the scan reached block {} instead of {l}", st.to));
        }
        st.ms = t0.elapsed().as_millis() as u64;
        Ok(st)
    }

    /// The balance and notes (the tab's `state(1)`).
    pub fn state(&self) -> Value {
        state_json(&self.scan)
    }

    /// Read only (the tab's `mempool_seen`, model §1.3): the notes to this wallet in the light
    /// server's mempool, found here by trial decryption in the whole mempool the bridge sends
    /// every client alike. Seen, not spendable: the scan, notes and balance are not changed.
    pub fn mempool_seen(&self) -> Result<scan::MempoolLook, String> {
        let data = zc_get(self.t, "mempool")?;
        self.scan.mempool_seen(&data).map_err(|e| e.0)
    }

    /// Posts a raw transaction to `/zc/v1/send` (zc-worker.js `pay`): the bridge's
    /// `{"code","message"}`, or the HTTP status when it is not JSON.
    pub fn send_raw(&self, raw: &[u8]) -> Result<Value, String> {
        let r = self.t.post(&format!("{ZC}/send"), "application/octet-stream", raw)?;
        Ok(r.json().unwrap_or_else(|| json!({"code": -1, "message": format!("HTTP {}", r.status)})))
    }

    /// A shielded payment of `amount` zat to a unified address (an Ironwood receiver), from one
    /// note, anchored at the scanned tip, expiring [`EXPIRY_DELTA`] blocks after the next
    /// (ZWallet `pay`, with no memo instead of the practice fill memo). Sent to our chain.
    pub fn send(&mut self, to: &str, amount: u64, memo: [u8; 512]) -> Result<Paid, String> {
        let to = scan::ironwood_receiver(to).map_err(|e| e.0)?;
        self.pay(to, amount, memo, None)
    }

    /// The bridge back's payment (ZWallet `pay_fill`): to receiver `leaf` of the LP's published
    /// receivers (refused unless they open `recv_root`), with the fill memo of `binding`,
    /// expiring at `expiry` (the fill's hPay); the paying output is tracked.
    pub fn pay_fill(&mut self, receivers_json: &str, recv_root: &str, leaf: u16, amount: u64, binding: &str, expiry: u32) -> Result<Paid, String> {
        let receivers = p00r_zweb::lanep::Receivers::parse(receivers_json, recv_root).map_err(|e| e.0)?;
        let (to, _, _) = receivers.leaf(leaf).map_err(|e| e.0)?;
        let binding = b32(binding, "the binding")?;
        let tip = self.scan.scanned().ok_or("scan first")?;
        if expiry <= tip + 1 {
            return Err(format!("the fill's pay window has ended (hPay {expiry}, our chain at {tip})"));
        }
        let mut p = self.pay(to, amount, p00r_zweb::p00r_memo::fill_memo(&binding), Some(expiry))?;
        let (salt, path) = receivers.leaf_opening_hex(leaf).map_err(|e| e.0)?;
        p.recv_salt = salt;
        p.recv_path = path;
        self.track(p.cmx);
        Ok(p)
    }

    fn pay(&mut self, to: Address, amount: u64, memo: [u8; 512], expiry: Option<u32>) -> Result<Paid, String> {
        let fee = p00r_zweb::fee(ACTIONS).map_err(|e| e.0)?;
        let tip = self.scan.scanned().ok_or("scan first")?;
        let need = amount.checked_add(fee).ok_or("amount: too large")?;
        let (i, spendable, anchor) = self.scan.pick(need, 1).ok_or_else(|| format!("no single note holds {need} zat (the amount and the fee {fee}) yet"))?;
        let mut rng = rng()?;
        let tk = Instant::now();
        let pk = proving_key();
        let key_ms = tk.elapsed().as_millis() as u64;
        let req = Request { to, amount, memo, target_height: tip + 1, expiry: expiry.unwrap_or(tip + 1 + EXPIRY_DELTA) };
        let t0 = Instant::now();
        let u = build_unproven(&self.sk, spendable, anchor, &req, &mut rng).map_err(|e| e.0)?;
        let p = prove_and_sign(pk, u, &mut rng).map_err(|e| e.0)?;
        let prove_ms = t0.elapsed().as_millis() as u64;
        self.scan.mark_pending(i);
        let tag = format!("0x{}", hex(&p00r_zweb::p00r_memo::payment_tag(&p.note)));
        let sent = self.send_raw(&p.raw)?;
        Ok(Paid {
            txid: p.txid,
            fee: p.fee,
            action: p.action_index,
            opening: hex(&p.opening.0),
            tag,
            recv_salt: String::new(),
            recv_path: vec![],
            cmx: p.cmx,
            note: p.note,
            anchor_height: tip,
            expiry: req.expiry,
            key_ms,
            prove_ms,
            sent,
            raw: p.raw,
        })
    }

    /// An exit's 256 fresh one-time receivers of this account (ZWallet `exit_receivers`): the
    /// root (`0x` hex, the order's `recvRoot`) and the file the executor gets with the open.
    pub fn exit_receivers(&self) -> Result<(String, String), String> {
        let mut rng = rng()?;
        let seq = p00r_zweb::lanep::exit_seq(rand::Rng::next_u64(&mut rng));
        let e = p00r_zweb::lanep::exit_receivers(self.scan.fvk(), seq, |_| {
            let mut s = [0u8; 32];
            rand::Rng::fill_bytes(&mut rng, &mut s);
            s
        });
        Ok((format!("0x{}", hex(&e.root)), e.file))
    }
}

/// A Lane P claim made here.
#[derive(Clone, Debug)]
pub struct LanePClaim {
    /// `abi.encode("p00rtal-laneP-v1", proof)`, `0x` hex: the claim's `data`.
    pub data: String,
    pub tag: String,
    pub key_ms: u64,
    pub prove_ms: u64,
    pub proof_bytes: usize,
}

/// The Lane P proof of a fill payment (ZWallet `lane_p_claim`), anchored at the final checkpoint
/// at `height` whose Ironwood root is `root` (as the light client stores it): refused unless the
/// scan's root there is that root.
#[allow(clippy::too_many_arguments)]
pub fn lane_p_claim(scan: &Scanner, note: &Note, cmx: &[u8; 32], receivers_json: &str, recv_root: &str, leaf: u16, amount: u64, binding: &str, height: u32, root: &str) -> Result<LanePClaim, String> {
    let receivers = p00r_zweb::lanep::Receivers::parse(receivers_json, recv_root).map_err(|e| e.0)?;
    let want = b32(root, "the root")?;
    let binding = b32(binding, "the binding")?;
    let (path, got) = scan.tracked_path(cmx, height).ok_or_else(|| format!("this scan holds no path for the payment at height {height}"))?;
    if got != want {
        return Err(format!("the checkpoint's Ironwood root at {height} is not the one our scan computed: not proving"));
    }
    let tk = Instant::now();
    let keys = p00r_zweb::lanep::keys();
    let key_ms = tk.elapsed().as_millis() as u64;
    let mut rng = rng()?;
    let t = Instant::now();
    let c = p00r_zweb::lanep::prove(keys, note, &path, got, &receivers, leaf, amount, binding, &mut rng).map_err(|e| e.0)?;
    Ok(LanePClaim { data: format!("0x{}", hex(&c.data)), tag: format!("0x{}", hex(&c.tag)), key_ms, prove_ms: t.elapsed().as_millis() as u64, proof_bytes: c.proof_bytes })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn info_and_finality_as_the_bridge() {
        let i = Info::parse(&json!({"tip": 2_150, "hash": "ab", "chunk": 1000, "tail": 100, "final": 100, "second": true})).unwrap();
        assert_eq!(i, Info { tip: 2150, chunk: 1000, tail: 100, final_depth: 100 });
        // zcbridge `span`: full and `final` under the tip.
        assert!(i.immutable(1000, 0));
        assert!(i.immutable(1000, 1), "blocks 1000..=1999, 1999 + 100 <= 2150");
        assert!(!i.immutable(1000, 2));
        assert!(i.immutable(100, 19), "tail 1900..=1999");
        assert!(!i.immutable(100, 20), "tail 2000..=2099: 2099 + 100 > 2150");
        assert!(Info::parse(&json!({"tip": 5, "chunk": 0})).is_err());
        assert!(Info::parse(&json!({"chunk": 10})).is_err());
    }

    #[test]
    fn frames_and_their_cut() {
        let mut c = vec![];
        for b in [&b"abc"[..], b"", b"defg"] {
            c.extend_from_slice(&(b.len() as u32).to_be_bytes());
            c.extend_from_slice(b);
        }
        assert_eq!(frames(&c).unwrap(), vec![&b"abc"[..], b"", b"defg"]);
        assert_eq!(frames(&first_frames(&c, 2).unwrap()).unwrap(), vec![&b"abc"[..], b""]);
        assert_eq!(first_frames(&c, 9).unwrap(), c);
        assert_eq!(frames(&c[..c.len() - 1]).unwrap_err(), "truncated chunk");
        assert_eq!(frames(&c[..2]).unwrap_err(), "truncated chunk");
        assert!(frames(&[]).unwrap().is_empty());
    }

    #[test]
    fn saved_chunks_round_trip_and_refuse_damage() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("p00r-zc-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let c = ChunkCache::new(&d, 84532, "0xB7D852A9262E771BD7E31BA411858022811FFED8");
        assert!(c.dir.ends_with("zc-84532-0xb7d852a9262e771bd7e31ba411858022811ffed8"));
        assert_eq!(c.chunk('b', 1000, 3).unwrap(), None);
        let data = [&3u32.to_be_bytes()[..], b"xyz"].concat();
        c.save_chunk('b', 1000, 3, &data).unwrap();
        c.save_tree(1000, 3, 2999, "01ab").unwrap();
        assert_eq!(c.chunk('b', 1000, 3).unwrap(), Some(data.clone()));
        assert_eq!(c.tree(1000, 3).unwrap(), Some((2999, "01ab".into())));
        assert_eq!(std::fs::metadata(&c.dir).unwrap().permissions().mode() & 0o777, 0o700);
        let f = c.dir.join("b-1000-3.bin");
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
        // Nothing but the chunk's own bytes on disk (no key, no note).
        let raw = std::fs::read(&f).unwrap();
        assert!(raw.starts_with(b"p00r-zc-chunk 1 sha256:") && raw.ends_with(&data));
        // A changed byte, a tree of another height, a file others can read: refused.
        let mut bad = raw.clone();
        *bad.last_mut().unwrap() ^= 1;
        std::fs::write(&f, &bad).unwrap();
        assert!(c.chunk('b', 1000, 3).unwrap_err().contains("checksum"));
        c.save_tree(1000, 4, 2999, "").unwrap();
        assert!(c.tree(1000, 4).unwrap_err().contains("another height"));
        c.save_chunk('t', 100, 7, &data).unwrap();
        std::fs::set_permissions(c.dir.join("t-100-7.bin"), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(c.chunk('t', 100, 7).unwrap_err().contains("mode"));
        c.discard();
        assert!(!c.dir.exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn no_memo_is_zip_302() {
        let m = no_memo();
        assert_eq!(m[0], 0xF6);
        assert!(m[1..].iter().all(|b| *b == 0));
    }
}
