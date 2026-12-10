//! The demo's code list for the pool relayer (DECISIONS 2026-11-30, F18 #2). Local testing.
//!
//! The faucet's code service writes it; the worker's `pool-relayer` reads it
//! (`POOLRELAY_CODES_FILE`) and keeps no code of its own. It holds **code hashes only**, the same
//! hash the invite store keeps ([`code_hash`]): one lowercase hex SHA-256 a line, `#` comments
//! allowed. A code is added when it is issued with a slot of a relay role (config
//! `relay_codes.roles`, default the roles paid at redemption: the demo's `user`) and stays
//! listed after the faucet spends it, so the visitor can use the relayer after redeeming.
//!
//! Writes are a locked read-modify-write (`<file>.lock`), then a temporary file, `fsync` and a
//! rename over the list: a reader sees the old list or the new one, never a part.
//! Client side: no server code, so the worker links it.

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::Path;

/// `SHA-256("p00r-faucet/v1 code" ‖ code)`: how the invite store and the relayer's list keep a
/// code (the code itself is never stored).
pub fn code_hash(code: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"p00r-faucet/v1 code");
    h.update(code.trim().as_bytes());
    h.finalize().into()
}

/// Parses a list: one 64-hex hash a line; blank lines and `#` comments skipped. Anything else
/// (a plain code, say) is refused, so a list in the old format can't be read as empty.
pub fn parse(text: &str) -> Result<BTreeSet<[u8; 32]>> {
    let mut out = BTreeSet::new();
    for (i, l) in text.lines().enumerate() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        match crate::hex::decode_fixed::<32>(l) {
            Some(h) if l.len() == 64 => {
                out.insert(h);
            }
            _ => bail!("code list line {}: not a code hash (64 hex characters); the faucet writes this file (config relay_codes)", i + 1),
        }
    }
    Ok(out)
}

/// The file's text for `hashes`.
pub fn render(hashes: &BTreeSet<[u8; 32]>) -> String {
    let mut s = String::from("# p00rtal demo codes for the pool relayer: SHA-256(\"p00r-faucet/v1 code\" || code), one a line\n");
    for h in hashes {
        s.push_str(&crate::hex::encode(h));
        s.push('\n');
    }
    s
}

/// Reads the list at `path` (a missing file is an empty list).
pub fn read(path: &Path) -> Result<BTreeSet<[u8; 32]>> {
    match std::fs::read_to_string(path) {
        Ok(t) => parse(&t).with_context(|| path.display().to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeSet::new()),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

/// Adds `hashes` to the list at `path`: locked, then written whole to `<file>.tmp`, synced and
/// renamed over the list (mode 0644: hashes of random codes, for a relayer that may run as
/// another user).
pub fn add(path: &Path, hashes: &[[u8; 32]]) -> Result<()> {
    use std::io::Write;
    let lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(path.with_extension("lock")).with_context(|| format!("lock {}", path.display()))?;
    lock.lock()?;
    let mut set = read(path)?;
    let before = set.len();
    set.extend(hashes.iter().copied());
    if set.len() != before || !path.exists() {
        let tmp = path.with_extension("tmp");
        {
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o644);
            }
            let mut f = o.open(&tmp).with_context(|| format!("write {}", tmp.display()))?;
            f.write_all(render(&set).as_bytes())?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, path)?;
    }
    drop(lock);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn written_atomically_read_back_and_never_a_code() {
        let d = std::env::temp_dir().join(format!("p00r-relaycodes-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("codes.txt");
        let (a, b) = (code_hash("p00r-aaaa"), code_hash("p00r-bbbb"));
        add(&f, &[a]).unwrap();
        add(&f, &[b, a]).unwrap();
        let text = std::fs::read_to_string(&f).unwrap();
        assert_eq!(read(&f).unwrap(), BTreeSet::from([a, b]));
        assert_eq!(text.lines().filter(|l| !l.starts_with('#')).count(), 2, "no duplicates");
        assert!(!text.contains("aaaa") && !text.contains("bbbb"), "hashes only");
        assert!(!f.with_extension("tmp").exists(), "the temporary file was renamed");
        // The same hash the invite store keeps.
        assert_eq!(a, code_hash(" p00r-aaaa\n"), "trimmed like a redemption");
        // A list of plain codes (the old format) is refused, not read as empty.
        assert!(parse("p00r-aaaa\n").is_err());
        assert!(parse(&format!("{}x\n", crate::hex::encode(&a))).is_err());
        assert_eq!(read(&d.join("missing.txt")).unwrap().len(), 0);
        let _ = std::fs::remove_dir_all(&d);
    }
}
