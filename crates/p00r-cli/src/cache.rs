//! The saved read point of a p00l: the p00l's own logs, as `eth_getLogs` returned them, up to the
//! last block read, so the next command reads only the blocks after it (less a reorg margin).
//!
//! Only public data is kept: the logs any visitor reads from the chain (block number, topics,
//! data), the block they were read to and the p00l's deploy block. No words, no key, no viewing
//! key, no note and no nullifier of the wallet: the next run trial-decrypts the saved logs again
//! with the keys it derives from the words (about 0.2 ms per output, measured below), so nothing on
//! disk says which notes are whose. The file is per chain and p00l, not per wallet: its content is
//! the same for every wallet, and a wallet's tag in its name would be the one thing on disk that
//! tied this machine to a p00l address.
//!
//! The file (`$XDG_DATA_HOME/p00r/logs-<chain id>-<p00l address>.json`, else
//! `~/.local/share/p00r/…`; the directory mode 0700, the file 0600, written whole to a temporary
//! file and renamed):
//!
//! ```text
//! p00r-scan-cache 1 sha256:<64 hex digits of the SHA-256 of the next line>
//! {"chainId":84532,"pool":"0x…","fromBlock":N,"scannedTo":M,"logs":[{"blockNumber":"0x…","topics":["0x…",…],"data":"0x…"},…]}
//! ```
//!
//! A file that is not exactly that (another version, a checksum that disagrees, another chain,
//! p00l or deploy block, logs out of order or outside the range read, a mode that lets others in,
//! another owner) is refused; the wallet then reads from the deploy block and says so. The root
//! the wallet computes from the leaves is checked against the p00l's `roots(i)` as before; on a
//! mismatch after a resume the file is discarded and the p00l read again from its deploy block.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// The blocks read again after the saved point, for reorgs (`pool.reorgMargin` in config.json
/// overrides it).
pub const DEFAULT_REORG_MARGIN: u64 = 64;
const MAGIC: &str = "p00r-scan-cache 1 sha256:";
/// About 3 kB a log: room for some 80,000 p00l events.
const MAX_FILE: u64 = 256 << 20;

/// Where the read points live: `$XDG_DATA_HOME/p00r` (an absolute path), else
/// `$HOME/.local/share/p00r`.
pub fn default_dir() -> Option<PathBuf> {
    let env = |k: &str| std::env::var_os(k).map(PathBuf::from).filter(|p| p.is_absolute());
    env("XDG_DATA_HOME").map(|d| d.join("p00r")).or_else(|| env("HOME").map(|h| h.join(".local/share/p00r")))
}

/// What a read point holds.
#[derive(Clone, Debug, PartialEq)]
pub struct Saved {
    /// The last block read.
    pub scanned_to: u64,
    /// The p00l's logs from its deploy block to `scanned_to`, in chain order.
    pub logs: Vec<Value>,
}

impl Saved {
    /// The part to resume from: the logs at or below `scanned_to - margin`, and the first block
    /// to read again. `None` when nothing before the margin is left.
    pub fn resume(self, from_block: u64, margin: u64) -> Option<(Vec<Value>, u64)> {
        let keep_to = self.scanned_to.checked_sub(margin)?;
        if keep_to < from_block {
            return None;
        }
        let logs = self.logs.into_iter().filter(|l| block_of(l).is_some_and(|b| b <= keep_to)).collect();
        Some((logs, keep_to + 1))
    }
}

fn block_of(l: &Value) -> Option<u64> {
    let s = l["blockNumber"].as_str()?.strip_prefix("0x")?;
    u64::from_str_radix(s, 16).ok()
}

fn is_hex(v: &Value, len: Option<usize>) -> bool {
    v.as_str().is_some_and(|s| s.starts_with("0x") && len.is_none_or(|n| s.len() == n) && s.len() % 2 == 0 && s[2..].bytes().all(|b| b.is_ascii_hexdigit()))
}

fn me() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// The read point of one p00l on one chain.
#[derive(Clone, Debug)]
pub struct ScanCache {
    pub dir: PathBuf,
    pub path: PathBuf,
    chain_id: u64,
    pool: String,
    from_block: u64,
}

impl ScanCache {
    pub fn new(dir: &Path, chain_id: u64, pool: &str, from_block: u64) -> ScanCache {
        let pool = pool.to_ascii_lowercase();
        ScanCache { dir: dir.to_path_buf(), path: dir.join(format!("logs-{chain_id}-{pool}.json")), chain_id, pool, from_block }
    }

    /// The saved read point: `Ok(None)` when there is none, `Err(why)` when the file is there and
    /// not usable.
    pub fn load(&self) -> Result<Option<Saved>, String> {
        let m = match std::fs::symlink_metadata(&self.path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        if !m.file_type().is_file() {
            return Err("not a regular file".into());
        }
        if m.uid() != me() {
            return Err("owned by another user".into());
        }
        if m.mode() & 0o077 != 0 {
            return Err(format!("mode {:04o} lets others in (0600 expected)", m.mode() & 0o7777));
        }
        if m.len() > MAX_FILE {
            return Err(format!("{} bytes is too long", m.len()));
        }
        let raw = std::fs::read(&self.path).map_err(|e| e.to_string())?;
        self.parse(&raw).map(Some)
    }

    fn parse(&self, raw: &[u8]) -> Result<Saved, String> {
        let nl = raw.iter().position(|b| *b == b'\n').ok_or("no header line")?;
        let head = std::str::from_utf8(&raw[..nl]).map_err(|_| "header: not text")?;
        let sum = head.strip_prefix(MAGIC).ok_or("not a p00r read point of this version")?;
        let body = &raw[nl + 1..];
        if sum != hex32(&Sha256::digest(body)) {
            return Err("its checksum does not match (a partial or damaged file)".into());
        }
        let v: Value = serde_json::from_slice(body).map_err(|e| format!("not JSON: {e}"))?;
        if v["chainId"].as_u64() != Some(self.chain_id) || v["pool"].as_str() != Some(&self.pool) || v["fromBlock"].as_u64() != Some(self.from_block) {
            return Err("another chain, p00l or deploy block".into());
        }
        let scanned_to = v["scannedTo"].as_u64().ok_or("no scannedTo")?;
        if scanned_to < self.from_block {
            return Err("read to a block before the p00l's deploy block".into());
        }
        let logs = v["logs"].as_array().ok_or("no logs")?.clone();
        let mut last = self.from_block;
        for l in &logs {
            let b = block_of(l).ok_or("a log without a block number")?;
            if b < last || b > scanned_to {
                return Err(format!("a log of block {b} out of order or past block {scanned_to}"));
            }
            last = b;
            if !l["topics"].as_array().is_some_and(|t| t.iter().all(|x| is_hex(x, Some(66)))) || !is_hex(&l["data"], None) {
                return Err(format!("a log of block {b} is not a log"));
            }
        }
        Ok(Saved { scanned_to, logs })
    }

    /// Writes the read point: the directory made (0700) if needed, the file written to a
    /// temporary name with mode 0600 and renamed over the old one.
    pub fn save(&self, saved: &Saved) -> Result<(), String> {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&self.dir).map_err(|e| format!("{}: {e}", self.dir.display()))?;
        let dm = std::fs::symlink_metadata(&self.dir).map_err(|e| e.to_string())?;
        if !dm.is_dir() || dm.uid() != me() {
            return Err(format!("{}: not a directory of this user", self.dir.display()));
        }
        if dm.mode() & 0o077 != 0 {
            std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
        }
        let body = json!({"chainId": self.chain_id, "pool": self.pool, "fromBlock": self.from_block, "scannedTo": saved.scanned_to, "logs": saved.logs}).to_string();
        let tmp = self.path.with_extension(format!("tmp{}", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        let w = (|| {
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
            f.write_all(format!("{MAGIC}{}\n", hex32(&Sha256::digest(body.as_bytes()))).as_bytes())?;
            f.write_all(body.as_bytes())?;
            f.sync_all()?;
            std::fs::rename(&tmp, &self.path)
        })();
        if let Err(e) = w {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("{}: {e}", self.path.display()));
        }
        Ok(())
    }

    /// Removes the file (if any).
    pub fn discard(&self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn hex32(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// `p00r cache clear`: removes every read point in `dir` (the p00ls' and the escrow's logs) and
/// every saved chunk of our Zcash chain (`zc-*` directories, slice 3). Returns how many files.
/// The bridge back's sealed record (`bridge-*.sealed`) is not a cache and stays.
pub fn clear(dir: &Path) -> Result<usize, String> {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    let mut n = 0;
    for e in rd.flatten() {
        let name = e.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("logs-") && (name.ends_with(".json") || name.contains(".tmp")) {
            std::fs::remove_file(e.path()).map_err(|x| format!("{}: {x}", e.path().display()))?;
            n += 1;
        } else if name.starts_with("zc-") && e.file_type().is_ok_and(|t| t.is_dir()) {
            for f in std::fs::read_dir(e.path()).map_err(|x| format!("{}: {x}", e.path().display()))?.flatten() {
                if f.file_type().is_ok_and(|t| t.is_file()) {
                    std::fs::remove_file(f.path()).map_err(|x| format!("{}: {x}", f.path().display()))?;
                    n += 1;
                }
            }
            std::fs::remove_dir(e.path()).map_err(|x| format!("{}: {x}", e.path().display()))?;
        }
    }
    Ok(n)
}

/// A file this program keeps (a saved chunk, the bridge back's record): `Ok(None)` when there is
/// none; refused unless it is a regular file of this user that nobody else can open (mode 0600)
/// and at most `max` bytes. The same rules as a read point's.
pub fn read_private(path: &Path, max: u64) -> Result<Option<Vec<u8>>, String> {
    let m = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    if !m.file_type().is_file() {
        return Err("not a regular file".into());
    }
    if m.uid() != me() {
        return Err("owned by another user".into());
    }
    if m.mode() & 0o077 != 0 {
        return Err(format!("mode {:04o} lets others in (0600 expected)", m.mode() & 0o7777));
    }
    if m.len() > max {
        return Err(format!("{} bytes is too long", m.len()));
    }
    std::fs::read(path).map(Some).map_err(|e| e.to_string())
}

/// Writes `bytes` to `path` in `dir` as a read point is written: the directory made (0700, this
/// user's), a temporary file with mode 0600, renamed over the old one.
pub fn write_private(dir: &Path, path: &Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let dm = std::fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
    if !dm.is_dir() || dm.uid() != me() {
        return Err(format!("{}: not a directory of this user", dir.display()));
    }
    if dm.mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let w = (|| {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if let Err(e) = w {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("{}: {e}", path.display()));
    }
    Ok(())
}

/// `body` behind a header line `<magic>sha256:<hex of its SHA-256>`.
pub fn with_sum(magic: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!("{magic}sha256:{}\n", hex32(&Sha256::digest(body))).into_bytes();
    out.extend_from_slice(body);
    out
}

/// The body of a file [`with_sum`] wrote; refused unless its header and checksum hold.
pub fn checked<'b>(magic: &str, raw: &'b [u8]) -> Result<&'b [u8], String> {
    let nl = raw.iter().position(|b| *b == b'\n').ok_or("no header line")?;
    let head = std::str::from_utf8(&raw[..nl]).map_err(|_| "header: not text")?;
    let sum = head.strip_prefix(magic).and_then(|h| h.strip_prefix("sha256:")).ok_or("not a file of this kind and version")?;
    let body = &raw[nl + 1..];
    if sum != hex32(&Sha256::digest(body)) {
        return Err("its checksum does not match (a partial or damaged file)".into());
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    const POOL: &str = "0x801DF9E68ABA0EAE1C4D1CE432961AA209D73096";

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("p00r-cache-unit-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d.join("p00r")
    }

    fn log(b: u64) -> Value {
        json!({"blockNumber": format!("0x{b:x}"), "topics": [format!("0x{}", "ab".repeat(32))], "data": "0x00ff"})
    }

    fn saved() -> Saved {
        Saved { scanned_to: 400, logs: vec![log(100), log(100), log(250), log(390)] }
    }

    #[test]
    fn round_trip_with_the_modes() {
        let d = dir("rt");
        let c = ScanCache::new(&d, 84532, POOL, 100);
        assert_eq!(c.load().unwrap(), None, "none yet");
        c.save(&saved()).unwrap();
        assert_eq!(c.load().unwrap(), Some(saved()));
        assert_eq!(std::fs::metadata(&d).unwrap().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(&c.path).unwrap().mode() & 0o777, 0o600);
        assert!(c.path.file_name().unwrap().to_str().unwrap() == "logs-84532-0x801df9e68aba0eae1c4d1ce432961aa209d73096.json");
        // Saved again over it: still one file, no temporary left.
        c.save(&Saved { scanned_to: 500, logs: vec![log(100)] }).unwrap();
        assert_eq!(c.load().unwrap().unwrap().scanned_to, 500);
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
        // Nothing but public data: no word, key or note field.
        let text = std::fs::read_to_string(&c.path).unwrap();
        let v: Value = serde_json::from_str(text.lines().nth(1).unwrap()).unwrap();
        let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["chainId", "fromBlock", "logs", "pool", "scannedTo"]);
        // Another p00l, chain or deploy block does not read it.
        assert_eq!(ScanCache::new(&d, 84532, POOL, 99).parse(&std::fs::read(&c.path).unwrap()).unwrap_err(), "another chain, p00l or deploy block");
        assert_eq!(ScanCache::new(&d, 8453, POOL, 100).load().unwrap(), None, "another file name");
        assert_eq!(clear(&d).unwrap(), 1);
        assert_eq!(c.load().unwrap(), None);
        std::fs::remove_dir_all(d.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_corrupt_file_is_refused() {
        let d = dir("corrupt");
        let c = ScanCache::new(&d, 84532, POOL, 100);
        c.save(&saved()).unwrap();
        let good = std::fs::read(&c.path).unwrap();
        let put = |b: &[u8]| std::fs::write(&c.path, b).unwrap();
        // One byte changed in the logs.
        let mut bad = good.clone();
        let i = bad.len() - 10;
        bad[i] ^= 1;
        put(&bad);
        assert!(c.load().unwrap_err().contains("checksum"), "{:?}", c.load());
        // Cut short.
        put(&good[..good.len() / 2]);
        assert!(c.load().unwrap_err().contains("checksum"));
        put(b"garbage");
        assert!(c.load().is_err());
        put(&good[1..]);
        assert!(c.load().unwrap_err().contains("not a p00r read point"));
        // Logs out of order or past scannedTo, written with a good checksum.
        let with = |s: &Saved| {
            let body = json!({"chainId": 84532, "pool": POOL.to_ascii_lowercase(), "fromBlock": 100, "scannedTo": s.scanned_to, "logs": s.logs}).to_string();
            put(format!("{MAGIC}{}\n{body}", hex32(&Sha256::digest(body.as_bytes()))).as_bytes());
            c.load()
        };
        assert!(with(&saved()).is_ok(), "the hand-made file is a good one");
        assert!(with(&Saved { scanned_to: 400, logs: vec![log(250), log(100)] }).unwrap_err().contains("out of order"));
        assert!(with(&Saved { scanned_to: 200, logs: vec![log(250)] }).unwrap_err().contains("past block 200"));
        assert!(with(&Saved { scanned_to: 200, logs: vec![log(99)] }).unwrap_err().contains("out of order"));
        assert!(with(&Saved { scanned_to: 200, logs: vec![json!({"blockNumber": "0x65", "topics": ["0x12"], "data": "0x"})] }).unwrap_err().contains("not a log"));
        std::fs::remove_dir_all(d.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_file_others_can_open_is_refused() {
        let d = dir("modes");
        let c = ScanCache::new(&d, 84532, POOL, 100);
        c.save(&saved()).unwrap();
        std::fs::set_permissions(&c.path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(c.load().unwrap_err().contains("mode 0644"));
        std::fs::set_permissions(&c.path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(c.load().is_ok());
        // A link in its place is not followed.
        let other = d.join("elsewhere");
        std::fs::rename(&c.path, &other).unwrap();
        std::os::unix::fs::symlink(&other, &c.path).unwrap();
        assert!(c.load().unwrap_err().contains("not a regular file"));
        // A directory others could open is closed again on the next save.
        std::fs::remove_file(&c.path).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        c.save(&saved()).unwrap();
        assert_eq!(std::fs::metadata(&d).unwrap().mode() & 0o777, 0o700);
        std::fs::remove_dir_all(d.parent().unwrap()).unwrap();
    }

    #[test]
    fn the_reorg_margin() {
        // Read to 400 with a margin of 64: logs to block 336 kept, read again from 337.
        let (logs, next) = saved().resume(100, 64).unwrap();
        assert_eq!((logs.iter().map(|l| block_of(l).unwrap()).collect::<Vec<_>>(), next), (vec![100, 100, 250], 337));
        // A margin of 0 keeps everything.
        assert_eq!(saved().resume(100, 0).unwrap(), (saved().logs, 401));
        // Read to a block within the margin of the deploy block: nothing to resume from.
        assert_eq!(Saved { scanned_to: 150, logs: vec![log(100)] }.resume(100, 64), None);
        assert_eq!(Saved { scanned_to: 30, logs: vec![] }.resume(0, 64), None);
        // Exactly at the edge: the deploy block's logs kept.
        assert_eq!(Saved { scanned_to: 164, logs: vec![log(100), log(101)] }.resume(100, 64).unwrap(), (vec![log(100)], 101));
    }

    #[test]
    fn the_default_dir() {
        let d = default_dir();
        assert!(d.is_none_or(|p| p.is_absolute() && p.ends_with("p00r")));
    }
}
