//! The test-only audit view (roadmap B2a, stage gate L-28b): how the rehearsal's report learns
//! that an unchallenged Lane P claim was honest.
//!
//! The report (`report`, the audit judge `claim_audit`) rates a Lane P claim honest only with the
//! payment's opening: from a dispute response, or from the paying LP's paid book. An LP with
//! its own keystore key seals that book under its key, which the report never holds, so on the
//! rehearsal every unchallenged Lane P claim read as false (the first six-hour run: 54 "false
//! claims settled" that nothing on chain disputed).
//!
//! With `AUDIT_DIR` set, the `lp` role also writes, for each payment it makes, the record its
//! sealed book holds (fill, lane, payment tag, txid, action index, opening; nothing else, no key
//! and no address) to `AUDIT_DIR/<tag>.json` (mode 0600), and the report reads that directory
//! after the sealed books (src/dispute.rs, `audit_record`). Neither ever logs the directory or a
//! record.
//!
//! An opening is the secret a dispute needs, so the view exists only for local testing: both
//! roles refuse to start with `AUDIT_DIR` on any chain id outside [`LOCAL_CHAINS`] (an allow
//! list, so the Base test network 84532, Sepolia 11155111, every other public test network and
//! every mainnet are refused, known or not), the way the B19 worker gate refuses by chain id.
//! The rehearsal sets it in its local profile only (infra/rehearsal/compose.audit.yaml).
//! Off the local chain ids, a Lane P claim the report finds no opening for is counted as
//! "unjudged", never as false nor as honest (src/main.rs, `no_opening`).

use alloy_primitives::B256;
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// The chain ids the audit view is allowed on: anvil's default (31337, local-fast's chain A),
/// local-fast's chain C (31338) and chain B (3133731, a private id: sim/fast/harness.py), and our
/// private EVM chain (1882206322: infra/evm-private, and the rehearsal's anvil).
pub const LOCAL_CHAINS: [u64; 4] = [31337, 31338, 3133731, 1882206322];

pub fn allowed(chain: u64) -> bool {
    LOCAL_CHAINS.contains(&chain)
}

/// `AUDIT_DIR`'s value on `chain`: the directory, none when unset or empty, or why the role
/// must not start. The message never names the directory.
pub fn dir_from(value: Option<&str>, chain: u64) -> Result<Option<PathBuf>> {
    let Some(v) = value.map(str::trim).filter(|v| !v.is_empty()) else { return Ok(None) };
    anyhow::ensure!(
        allowed(chain),
        "AUDIT_DIR is a test-only audit view of the LPs' payment openings, allowed only on the local chain ids {LOCAL_CHAINS:?}; refused on chain {chain}: unset it"
    );
    Ok(Some(PathBuf::from(v)))
}

/// [`dir_from`] with the environment's `AUDIT_DIR`.
pub fn dir(chain: u64) -> Result<Option<PathBuf>> {
    dir_from(std::env::var("AUDIT_DIR").ok().as_deref(), chain)
}

fn path(dir: &Path, tag: &B256) -> PathBuf {
    dir.join(format!("{tag}.json"))
}

/// Writes one payment's record (`Paid::to_json`, src/dispute.rs) under its tag, atomically and
/// readable by its owner only.
#[cfg_attr(not(feature = "zwallet"), allow(dead_code))] // the `lp` role and the report's audit
pub fn write(dir: &Path, tag: &B256, record: &serde_json::Value) -> Result<()> {
    anyhow::ensure!(record["tag"].as_str() == Some(tag.to_string().as_str()), "audit view: the record is not this tag's");
    std::fs::create_dir_all(dir).context("audit view: the directory")?;
    let p = path(dir, tag);
    let tmp = p.with_extension("tmp");
    {
        use std::io::Write;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp).context("audit view: a record")?;
        f.write_all(record.to_string().as_bytes()).context("audit view: a record")?;
    }
    std::fs::rename(&tmp, &p).context("audit view: a record")
}

/// The record for `tag`, if the view holds one that names it.
#[cfg_attr(not(feature = "zwallet"), allow(dead_code))]
pub fn read(dir: &Path, tag: &B256) -> Option<serde_json::Value> {
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path(dir, tag)).ok()?).ok()?;
    (v["tag"].as_str()? == tag.to_string()).then_some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every public test network and mainnet we know of, and ids next to the local ones.
    const REFUSED: [u64; 24] = [
        84532, 11155111, 421614, 11155420, // Base Sepolia, Sepolia, Arbitrum Sepolia, OP Sepolia
        1, 10, 56, 100, 137, 8453, 42161, 42170, 43114, 324, 59144, 534352, 81457, 130, 146, 7777777, // mainnets
        0, 31336, 1882206321, 3133730,
    ];

    #[test]
    fn refused_off_the_local_chain_ids() {
        for chain in REFUSED.into_iter().chain(crate::house::MAINNETS) {
            let e = dir_from(Some("/audit"), chain).unwrap_err().to_string();
            assert!(e.contains("AUDIT_DIR") && e.contains(&format!("chain {chain}")), "{chain}: {e}");
            assert!(!e.contains("/audit"), "the message never names the directory: {e}");
        }
    }

    #[test]
    fn allowed_on_the_local_chain_ids_and_off_when_unset() {
        for chain in LOCAL_CHAINS {
            assert_eq!(dir_from(Some("/audit"), chain).unwrap(), Some(PathBuf::from("/audit")), "{chain}");
        }
        for chain in REFUSED.into_iter().chain(LOCAL_CHAINS) {
            assert_eq!(dir_from(None, chain).unwrap(), None, "unset: nothing to refuse on {chain}");
            assert_eq!(dir_from(Some(" "), chain).unwrap(), None, "empty: unset");
        }
    }

    #[test]
    fn a_record_is_written_under_its_tag_and_read_back() {
        let d = std::env::temp_dir().join(format!("p00r-auditview-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let tag = B256::repeat_byte(7);
        let rec = serde_json::json!({"fillId": "3", "lane": 1, "tag": tag.to_string(), "txid": "ab".repeat(32), "index": 1, "opening": "11".repeat(64)});
        write(&d, &tag, &rec).unwrap();
        assert_eq!(read(&d, &tag), Some(rec.clone()));
        assert_eq!(read(&d, &B256::repeat_byte(8)), None, "another tag");
        assert!(write(&d, &B256::repeat_byte(8), &rec).is_err(), "a record filed under another tag");
        std::fs::write(path(&d, &B256::repeat_byte(9)), rec.to_string()).unwrap();
        assert_eq!(read(&d, &B256::repeat_byte(9)), None, "a file whose record names another tag");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(path(&d, &tag)).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 2, "no temporary file left");
        std::fs::remove_dir_all(d).unwrap();
    }
}
