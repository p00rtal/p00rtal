// The LP role that uses these runs only in the wallet builds (`zwallet`).
#![cfg_attr(not(feature = "zwallet"), allow(dead_code))]
//! Claim kits: everything a third party needs to claim a fill it did not pay, handed over by
//! the payer (`KITS`, a directory; default `claimkits` next to STATE).
//!
//! - **Sponsored fills** (`reserveFor` / `reserveWithSig`): the beneficiary paid the ZEC, so it
//!   gives its sponsor (the executor that reserved) the claim arguments and, for Lanes P/Z, the
//!   dispute record with the output's opening; a sponsor should hold the opening before it
//!   claims, so it can answer a challenge in stage 1.
//! - **Fronted fills**: the holder selling its payout attaches the kit to its front offer, so
//!   the fronter can claim and answer (src/front.rs).
//!
//! The receiver of a kit re-checks it against the chain and its own Zcash view before it uses
//! it (`kit_holds` in main.rs): a kit is evidence, never trusted.
//!
//! - **At rest** (BD1p): `fill-<id>.p00rk`, sealed like the journal (src/journal.rs) under the
//!   kit key [`key_path`], with the fill id bound in. A plain `fill-<id>.json` left from before
//!   is sealed and removed when it is read, and at every LP, executor and split claimant start.
//!   Kits go once their fill is settled or released plus the 4-day buffer (src/prune.rs).
//! - **Everything under the kit key ends in `.p00rk`** (BD1q): the kits, the LP's payment copies
//!   in `LP_REPLICA_DIR` (`paid-<fill>.p00rk`, [`write_paid_copy`]) and the front offers
//!   (src/front.rs). They are hand-overs between users (on a hardened box the key agent's payer
//!   and the worker share a group), so they are written 0640, like the other replica files;
//!   the key file itself is 0640 root:p00r there (scripts/vps/install.sh, H12).
//! - **The owner's copy** of the key opens a replica off the box: `p00r-worker replica-open DIR
//!   FILL` prints the fill's kit and payment record.

use crate::journal::{Sealer, read_sealed};
use alloy_primitives::{B256, Bytes, U256, keccak256};
use anyhow::{Context, Result, anyhow, ensure};
use k256::elliptic_curve::zeroize::Zeroizing;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimKit {
    pub fill_id: U256,
    pub checkpoint_id: u64,
    pub lane: u8,
    pub tag: B256,
    pub data: Bytes,
    /// The payer's dispute record (`dispute::Paid` JSON: fill, lane, tag, txid, index, opening).
    pub dispute: Option<Value>,
}

impl ClaimKit {
    pub fn data_hash(&self) -> B256 {
        keccak256(&self.data)
    }

    /// An **early kit** (W7b, src/early.rs; proof of concept only): a front offer's kit sent
    /// before any final checkpoint covers the payment, so it has no checkpoint and no proof yet,
    /// only the tag and the payer's dispute record. Nobody can claim with it; the fronter checks
    /// the payment on its own node instead, and the claim's proof comes later.
    pub fn is_early(&self) -> bool {
        self.checkpoint_id == 0 && self.data.is_empty()
    }

    pub fn to_json(&self) -> Value {
        json!({"v": 1, "fillId": self.fill_id.to_string(), "checkpointId": self.checkpoint_id, "lane": self.lane, "paymentTag": self.tag.to_string(), "data": self.data.to_string(), "dispute": self.dispute})
    }

    pub fn from_json(v: &Value) -> Result<Self> {
        ensure!(v["v"].as_u64() == Some(1), "unknown kit version");
        let kit = Self {
            fill_id: v["fillId"].as_str().context("fillId")?.parse().map_err(|_| anyhow!("fillId"))?,
            checkpoint_id: v["checkpointId"].as_u64().context("checkpointId")?,
            lane: u8::try_from(v["lane"].as_u64().context("lane")?)?,
            tag: v["paymentTag"].as_str().context("paymentTag")?.parse().map_err(|_| anyhow!("paymentTag"))?,
            data: v["data"].as_str().context("data")?.parse().map_err(|_| anyhow!("data"))?,
            dispute: v.get("dispute").filter(|d| !d.is_null()).cloned(),
        };
        if let Some(d) = &kit.dispute {
            ensure!(d["fillId"].as_str() == Some(&kit.fill_id.to_string()), "the dispute record is for another fill");
            ensure!(d["tag"].as_str().and_then(|t| t.parse::<B256>().ok()) == Some(kit.tag), "the dispute record is for another payment tag");
        }
        Ok(kit)
    }
}

pub fn dir() -> PathBuf {
    std::env::var("KITS").map(PathBuf::from).unwrap_or_else(|_| Path::new(&crate::env("STATE", "sim/state/eth.json")).with_file_name("claimkits"))
}

/// A sealed kit: `fill-<id>.p00rk`.
pub fn path(dir: &Path, fill_id: U256) -> PathBuf {
    dir.join(format!("fill-{fill_id}.p00rk"))
}

/// A plain kit as written before BD1p (`fill-<id>.json`): read once, sealed, removed.
pub fn plain_path(dir: &Path, fill_id: U256) -> PathBuf {
    dir.join(format!("fill-{fill_id}.json"))
}

/// The claim kits as a prunable store (src/prune.rs): sealed kits and any plain one left.
pub fn files(dir: &Path) -> crate::prune::FillFiles {
    crate::prune::FillFiles { dir: dir.to_path_buf(), prefix: "fill-".into(), exts: &["p00rk", "json"] }
}

/// The kit key file (`KITS_KEY`, default `kits.key` next to STATE): 32 random bytes in hex,
/// mode 0600, shared by everyone a kit passes between (the payer, its sponsor or split
/// claimant, the owner who recovers from LP_REPLICA_DIR). A kit is a hand-over between
/// different hot keys, so it can't be sealed under one of them.
pub fn key_path() -> PathBuf {
    std::env::var("KITS_KEY").map(PathBuf::from).unwrap_or_else(|_| Path::new(&crate::env("STATE", "sim/state/eth.json")).with_file_name("kits.key"))
}

/// The kit sealer from `key`; `create` makes the key file if it is missing (writers only).
pub fn sealer_at(key: &Path, create: bool) -> Result<Option<Sealer>> {
    Ok(key_bytes(key, create)?.map(|k| Sealer::from_master(&k, "kits")))
}

/// A local-store master key derived from the kit key, for a process that holds no hot key: the
/// key agent's payer (KEYD_VERIFY=1) seals its paid book and payment store with it (BD1q), where
/// it would otherwise have only the sim's public fixture.
pub fn store_master(key: &Path, create: bool) -> Result<Option<Zeroizing<[u8; 32]>>> {
    use hmac::{Hmac, Mac};
    Ok(key_bytes(key, create)?.map(|k| {
        let mut m = <Hmac<sha2::Sha256> as Mac>::new_from_slice(&k[..]).expect("any key length");
        m.update(b"p00rtal-kit-key/local-store");
        Zeroizing::new(<[u8; 32]>::from(m.finalize().into_bytes()))
    }))
}

/// The kit key's 32 bytes; `create` makes the file if it is missing. Also the format of the
/// PQ4 seal keys' secrets (src/pqseal.rs).
pub(crate) fn key_bytes(key: &Path, create: bool) -> Result<Option<Zeroizing<[u8; 32]>>> {
    let text = match std::fs::read_to_string(key) {
        Ok(t) => Zeroizing::new(t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && create => {
            let mut k = Zeroizing::new([0u8; 32]);
            getrandom::getrandom(&mut k[..]).map_err(|e| anyhow!("os rng: {e}"))?;
            if let Some(d) = key.parent() {
                std::fs::create_dir_all(d)?;
            }
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            match o.open(key) {
                Ok(mut f) => {
                    use std::io::Write;
                    f.write_all(alloy_primitives::hex::encode(&k[..]).as_bytes())?;
                    f.sync_all()?;
                }
                // Another process made it first: use theirs.
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e).with_context(|| key.display().to_string()),
            }
            Zeroizing::new(std::fs::read_to_string(key).with_context(|| key.display().to_string())?)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| key.display().to_string()),
    };
    let raw = Zeroizing::new(alloy_primitives::hex::decode(text.trim()).map_err(|_| anyhow!("{}: not hex", key.display()))?);
    let k: Zeroizing<[u8; 32]> = Zeroizing::new(raw.as_slice().try_into().map_err(|_| anyhow!("{}: not 32 bytes", key.display()))?);
    Ok(Some(k))
}

fn aad(fill_id: U256) -> Vec<u8> {
    format!("p00rtal-kit-v1/{fill_id}").into_bytes()
}

/// Writes a kit sealed under the kit key (mode 0600), creating the key if needed.
pub fn write(dir: &Path, kit: &ClaimKit) -> Result<PathBuf> {
    let s = sealer_at(&key_path(), true)?.context("kit key")?;
    write_with(dir, kit, &s)
}

pub fn write_with(dir: &Path, kit: &ClaimKit, s: &Sealer) -> Result<PathBuf> {
    write_shared(dir, &format!("fill-{}.p00rk", kit.fill_id), s, &aad(kit.fill_id), kit.to_json().to_string().as_bytes())
}

/// Seals `pt` under the kit key into `dir/name`, mode 0640 (a hand-over between the users that
/// share the kit key; src/limits.rs `write_private`: temporary file, fsync, rename).
pub fn write_shared(dir: &Path, name: &str, s: &Sealer, aad: &[u8], pt: &[u8]) -> Result<PathBuf> {
    crate::limits::write_private(dir, name, &alloy_primitives::hex::encode(s.seal(aad, pt)?))
}

// ------------------------------------------------------------------ the LP's payment copies

fn paid_aad(fill_id: U256) -> Vec<u8> {
    format!("p00rtal-replica-paid-v1/{fill_id}").into_bytes()
}

/// The LP's copy of a payment record in `LP_REPLICA_DIR` (H12), sealed under the kit key.
pub fn paid_copy_path(dir: &Path, fill_id: U256) -> PathBuf {
    dir.join(format!("paid-{fill_id}.p00rk"))
}

/// Writes the payment copy `body` (`{v, chain, escrow, paid}`) of `fill_id`, sealed, 0640.
pub fn write_paid_copy(dir: &Path, fill_id: U256, body: &Value, s: &Sealer) -> Result<PathBuf> {
    write_shared(dir, &format!("paid-{fill_id}.p00rk"), s, &paid_aad(fill_id), body.to_string().as_bytes())
}

/// The payment copy of `fill_id`, if it opens under `s` (or a plain one left from before BD1q).
pub fn read_paid_copy(dir: &Path, fill_id: U256, s: Option<&Sealer>) -> Option<Value> {
    if let Some(s) = s
        && let Ok(Some(pt)) = read_sealed(&paid_copy_path(dir, fill_id), s, &paid_aad(fill_id))
    {
        return serde_json::from_slice::<Value>(&pt).ok().filter(|v| v["paid"]["fillId"].as_str() == Some(&fill_id.to_string()));
    }
    let v: Value = serde_json::from_slice(&std::fs::read(dir.join(format!("paid-{fill_id}.json"))).ok()?).ok()?;
    (v["paid"]["fillId"].as_str() == Some(&fill_id.to_string())).then_some(v)
}

/// Seals every plain payment copy (`paid-<fill>.json`, written before BD1q) in `dir` and
/// removes it (a start's migration). Returns how many.
pub fn migrate_paid_copies(dir: &Path, s: &Sealer) -> usize {
    let Ok(rd) = std::fs::read_dir(dir) else { return 0 };
    let ids: Vec<U256> = rd.flatten().filter_map(|e| e.file_name().to_str()?.strip_prefix("paid-")?.strip_suffix(".json")?.parse().ok()).collect();
    let mut n = 0;
    for id in ids {
        let plain = dir.join(format!("paid-{id}.json"));
        let Some(v) = std::fs::read(&plain).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else { continue };
        if write_paid_copy(dir, id, &v, s).is_ok() && crate::prune::remove_migrated(&plain).is_ok() {
            n += 1;
        }
    }
    n
}

/// `p00r-worker replica-open DIR FILL`: what a replica holds for `fill`, opened with the kit
/// key at `key` (the owner's copy): `{"kit": …, "paid": …}`, each null when absent. The kit is
/// the form `front-offer --kit` takes. Errors when neither is there or the key opens neither.
pub fn open_replica(dir: &Path, fill: U256, key: &Path) -> Result<Value> {
    let s = sealer_at(key, false)?.with_context(|| format!("no kit key at {} (KITS_KEY)", key.display()))?;
    // Read only: a plain kit left from before is shown, not migrated.
    let sealed = read_sealed(&path(dir, fill), &s, &aad(fill)).ok().flatten().and_then(|pt| serde_json::from_slice::<Value>(&pt).ok());
    let k = sealed.and_then(|v| ClaimKit::from_json(&v).ok()).filter(|k| k.fill_id == fill).or_else(|| read_with(dir, fill, None));
    let p = read_paid_copy(dir, fill, Some(&s));
    ensure!(k.is_some() || p.is_some(), "nothing for fill #{fill} in {} opens under this kit key", dir.display());
    Ok(json!({"kit": k.map(|k| k.to_json()), "paid": p.map(|p| p["paid"].clone())}))
}

/// The payment copies as a prunable store (src/prune.rs): sealed ones and any plain one left.
pub fn paid_copies(dir: &Path) -> crate::prune::FillFiles {
    crate::prune::FillFiles { dir: dir.to_path_buf(), prefix: "paid-".into(), exts: &["p00rk", "json"] }
}

/// The kit of `fill_id` in `dir`, if there is one that opens and holds together.
pub fn read(dir: &Path, fill_id: U256) -> Option<ClaimKit> {
    read_with(dir, fill_id, sealer_at(&key_path(), false).ok().flatten().as_ref())
}

/// Reads the sealed kit, or a plain one left from before BD1p, which it then seals and removes
/// (with a sealer at hand).
pub fn read_with(dir: &Path, fill_id: U256, s: Option<&Sealer>) -> Option<ClaimKit> {
    if let Some(s) = s
        && let Ok(Some(pt)) = read_sealed(&path(dir, fill_id), s, &aad(fill_id))
    {
        let v: Value = serde_json::from_slice(&pt).ok()?;
        return ClaimKit::from_json(&v).ok().filter(|k| k.fill_id == fill_id);
    }
    let plain = plain_path(dir, fill_id);
    let v: Value = serde_json::from_slice(&std::fs::read(&plain).ok()?).ok()?;
    let k = ClaimKit::from_json(&v).ok().filter(|k| k.fill_id == fill_id)?;
    if let Some(s) = s
        && write_with(dir, &k, s).is_ok()
    {
        let _ = crate::prune::remove_migrated(&plain);
    }
    Some(k)
}

/// Seals every plain kit in `dir` (a start's migration). Returns how many.
pub fn migrate(dir: &Path, s: &Sealer) -> usize {
    let Ok(rd) = std::fs::read_dir(dir) else { return 0 };
    let ids: Vec<U256> = rd
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.strip_prefix("fill-")?.strip_suffix(".json")?.parse().ok())
        .collect();
    ids.into_iter().filter(|id| read_with(dir, *id, Some(s)).is_some() && !plain_path(dir, *id).exists()).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kit_roundtrip_and_binding() {
        let d = std::env::temp_dir().join(format!("p00r-kit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let tag = B256::repeat_byte(5);
        let k = ClaimKit { fill_id: U256::from(9), checkpoint_id: 4, lane: 1, tag, data: Bytes::from(vec![1, 2]), dispute: Some(json!({"fillId": "9", "tag": tag.to_string(), "opening": "11"})) };
        let s = sealer_at(&d.join("kits.key"), true).unwrap().unwrap();
        write_with(&d, &k, &s).unwrap();
        assert_eq!(read_with(&d, U256::from(9), Some(&s)), Some(k.clone()));
        assert_eq!(read_with(&d, U256::from(8), Some(&s)), None);
        let mut v = k.to_json();
        v["dispute"]["fillId"] = json!("10");
        assert!(ClaimKit::from_json(&v).is_err(), "a dispute record for another fill");
        let mut v = k.to_json();
        v["dispute"]["tag"] = json!(B256::repeat_byte(6).to_string());
        assert!(ClaimKit::from_json(&v).is_err(), "a dispute record for another payment");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // BD1q: a kit is a hand-over between the key agent's payer and the worker (one group).
            assert_eq!(std::fs::metadata(path(&d, U256::from(9))).unwrap().permissions().mode() & 0o777, 0o640);
            assert_eq!(std::fs::metadata(d.join("kits.key")).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    /// BD1p: a kit at rest is sealed under the kit key, bound to its fill; a plain kit left
    /// from before is sealed and removed on first read (and by `migrate` at a start).
    #[test]
    fn kits_are_sealed_and_plain_ones_migrate() {
        let d = std::env::temp_dir().join(format!("p00r-kit-seal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let tag = B256::repeat_byte(5);
        let opening = "11".repeat(64);
        let kit = |id: u64| ClaimKit { fill_id: U256::from(id), checkpoint_id: 4, lane: 1, tag, data: Bytes::from(vec![1, 2]), dispute: Some(json!({"fillId": id.to_string(), "tag": tag.to_string(), "txid": "ab".repeat(32), "opening": opening})) };
        let key = d.join("kits.key");
        assert!(sealer_at(&key, false).unwrap().is_none(), "a reader never makes the key");
        let s = sealer_at(&key, true).unwrap().unwrap();
        let p = write_with(&d, &kit(9), &s).unwrap();
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(!text.contains(&opening) && !text.contains(&"ab".repeat(32)) && !text.contains("fillId"), "nothing in clear");
        // Same key file, another process: it reads; another key does not.
        assert_eq!(read_with(&d, U256::from(9), sealer_at(&key, false).unwrap().as_ref()), Some(kit(9)));
        let other = sealer_at(&d.join("other.key"), true).unwrap().unwrap();
        assert_eq!(read_with(&d, U256::from(9), Some(&other)), None);
        // Renamed to another fill: the fill id is bound in.
        std::fs::copy(&p, path(&d, U256::from(10))).unwrap();
        assert_eq!(read_with(&d, U256::from(10), Some(&s)), None);
        std::fs::remove_file(path(&d, U256::from(10))).unwrap();
        // Plain kits from before: read once, sealed, removed.
        for id in [11u64, 12] {
            std::fs::write(plain_path(&d, U256::from(id)), kit(id).to_json().to_string()).unwrap();
        }
        assert_eq!(read_with(&d, U256::from(11), Some(&s)), Some(kit(11)));
        assert!(!plain_path(&d, U256::from(11)).exists() && path(&d, U256::from(11)).exists());
        assert_eq!(migrate(&d, &s), 1);
        assert!(!plain_path(&d, U256::from(12)).exists());
        assert_eq!(read_with(&d, U256::from(12), Some(&s)), Some(kit(12)));
        // Without the key a plain kit is still read (and left as it is).
        std::fs::write(plain_path(&d, U256::from(13)), kit(13).to_json().to_string()).unwrap();
        assert_eq!(read_with(&d, U256::from(13), None), Some(kit(13)));
        assert!(plain_path(&d, U256::from(13)).exists());
        std::fs::remove_dir_all(d).unwrap();
    }

    /// BD1q: the LP's payment copies in LP_REPLICA_DIR are sealed under the kit key (the owner
    /// keeps a copy of it off the box), bound to their fill, 0640 like the other replica files;
    /// a plain copy from before is sealed and removed at the start.
    #[test]
    fn payment_copies_are_sealed_under_the_kit_key() {
        let d = std::env::temp_dir().join(format!("p00r-kit-paid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let s = sealer_at(&d.join("kits.key"), true).unwrap().unwrap();
        let opening = "11".repeat(64);
        let body = |id: u64| json!({"v": 1, "chain": 31337, "escrow": "0x22", "paid": {"fillId": id.to_string(), "lane": 1, "tag": B256::repeat_byte(5).to_string(), "txid": "ab".repeat(32), "index": 0, "opening": opening}});
        let p = write_paid_copy(&d, U256::from(7), &body(7), &s).unwrap();
        assert_eq!(p, d.join("paid-7.p00rk"));
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(!text.contains(&opening) && !text.contains(&"ab".repeat(32)) && !text.contains("fillId"), "nothing in clear");
        assert_eq!(read_paid_copy(&d, U256::from(7), Some(&s)), Some(body(7)));
        // The owner's copy of the key opens it; another key does not; another fill's name does not.
        assert_eq!(read_paid_copy(&d, U256::from(7), sealer_at(&d.join("kits.key"), false).unwrap().as_ref()), Some(body(7)));
        assert_eq!(read_paid_copy(&d, U256::from(7), Some(&sealer_at(&d.join("other.key"), true).unwrap().unwrap())), None);
        std::fs::copy(&p, d.join("paid-8.p00rk")).unwrap();
        assert_eq!(read_paid_copy(&d, U256::from(8), Some(&s)), None);
        std::fs::remove_file(d.join("paid-8.p00rk")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o640);
        }
        // Plain copies from before: sealed and removed at the start; the retention pass sees both kinds.
        std::fs::write(d.join("paid-9.json"), body(9).to_string()).unwrap();
        assert_eq!(migrate_paid_copies(&d, &s), 1);
        assert!(!d.join("paid-9.json").exists() && d.join("paid-9.p00rk").exists());
        assert_eq!(read_paid_copy(&d, U256::from(9), Some(&s)), Some(body(9)));
        use crate::prune::FillStore;
        std::fs::write(d.join("paid-10.json"), body(10).to_string()).unwrap();
        let mut store = paid_copies(&d);
        assert_eq!(store.fills().unwrap(), ["10", "7", "9"].iter().map(|x| x.to_string()).collect());
        assert_eq!(store.drop_fills(&["7".to_string(), "10".to_string()].into()).unwrap(), 2);
        assert!(!p.exists() && !d.join("paid-10.json").exists() && d.join("paid-9.p00rk").exists());
        // The owner's recovery: the kit and the payment record of a fill, with the kit key.
        let tag = B256::repeat_byte(5);
        let k = ClaimKit { fill_id: U256::from(9), checkpoint_id: 4, lane: 1, tag, data: Bytes::from(vec![1, 2]), dispute: None };
        write_with(&d, &k, &s).unwrap();
        let got = open_replica(&d, U256::from(9), &d.join("kits.key")).unwrap();
        assert_eq!((got["kit"].clone(), got["paid"]["txid"].as_str()), (k.to_json(), Some("ab".repeat(32).as_str())));
        assert!(open_replica(&d, U256::from(9), &d.join("other.key")).is_err(), "another key opens nothing");
        assert!(open_replica(&d, U256::from(99), &d.join("kits.key")).is_err(), "nothing for that fill");
        std::fs::remove_dir_all(d).unwrap();
    }

    /// BD1q: the key agent's payer holds no hot key; its store master comes from the kit key.
    #[test]
    fn the_store_master_is_derived_from_the_kit_key() {
        let d = std::env::temp_dir().join(format!("p00r-kit-master-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        assert!(store_master(&d.join("kits.key"), false).unwrap().is_none(), "a reader never makes the key");
        let m = store_master(&d.join("kits.key"), true).unwrap().unwrap();
        assert_eq!(*m, *store_master(&d.join("kits.key"), false).unwrap().unwrap(), "the same key file, the same master");
        let raw = alloy_primitives::hex::decode(std::fs::read_to_string(d.join("kits.key")).unwrap().trim()).unwrap();
        assert_ne!(&m[..], &raw[..], "derived, not the kit key itself");
        let a = Sealer::from_master(&m, "paid");
        assert!(sealer_at(&d.join("kits.key"), false).unwrap().unwrap().open(b"x", &a.seal(b"x", b"y").unwrap()).is_err(), "not the kits' sealer");
        std::fs::remove_dir_all(d).unwrap();
    }
}
