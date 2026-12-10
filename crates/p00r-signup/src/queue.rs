//! Pending applications (`<state_dir>/queue.json`), one per worker key.
//!
//! ```json
//! {"v": 2, "apps": {"<id>": {"key": "0x…", "role": "light", "signed": 20415, "sealed": "…", "day": 20415, "via": "memo"}}}
//! ```
//!
//! - `id` = first 12 hex of `SHA-256("p00r-signup/v1 id" ‖ key)`: a short handle for the admin.
//! - Only what is left of an application **once its signature is checked** (BD1p): the worker
//!   key, the role, the UTC day it was signed (`signed`) and its sealed box (contact, reply
//!   address and code, sealed to the intake key, so never in clear here). The signing time to
//!   the second, the proof-of-work nonce and the signature are not kept: with the day, any of
//!   them would pin the time back down (the signature and the nonce can be checked against
//!   each second of the day), and a memo application's time times its Zcash transaction.
//! - `day` is the UTC day it arrived (no finer time is kept); `via` is `memo` or `form`.
//! - **Dedup by key:** an application signed on a later day replaces the record; one signed on
//!   the same day replaces it only if its sealed box differs (the later arrival wins: an
//!   applicant's correction); an earlier day, or the same box again, is ignored (replays and
//!   rescans are no-ops).
//! - **Retention:** records are deleted on a decision, and by [`Queue::prune`] once they are
//!   `retention_days` old.
//! - A version-1 file (the whole signed application, `app`) is rewritten as version 2 on the
//!   next write; [`Queue::open`] callers trigger it by any `update` (`list` included).
//!
//! Writes are locked read-modify-writes (`queue.lock`, tmp + rename, 0600), the faucet invite
//! store's pattern, so the scanner, the form backend and the admin CLI can run at once.

use crate::format::{Application, Role};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// What the queue keeps of a checked application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    pub key: p00r_faucet::sig::Address,
    pub role: Role,
    /// The UTC day of the signing time.
    pub signed: u64,
    /// The sealed box (contact, reply receiver, code), sealed to the intake key.
    pub sealed: Vec<u8>,
}

impl Checked {
    /// Of an application whose signature (and proof of work) was checked.
    pub fn of(a: &Application) -> Self {
        Self { key: a.key, role: a.role, signed: a.ts as u64 / 86_400, sealed: a.sealed.clone() }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub app: Checked,
    pub day: u64,
    pub via: String,
}

impl Record {
    pub fn application(&self) -> Result<Checked> {
        Ok(self.app.clone())
    }

    fn to_json(&self) -> Value {
        json!({
            "key": format!("0x{}", p00r_faucet::hex::encode(&self.app.key)),
            "role": self.app.role.as_str(),
            "signed": self.app.signed,
            "sealed": p00r_faucet::hex::encode(&self.app.sealed),
            "day": self.day,
            "via": self.via,
        })
    }

    /// A version-2 record, or a version-1 one (`app`: the signed application), cut down.
    fn from_json(r: &Value, v1: bool) -> Result<Self> {
        let day = r["day"].as_u64().context("queue day")?;
        let via = r["via"].as_str().unwrap_or("").to_string();
        if v1 {
            let a = Application::from_text(r["app"].as_str().context("queue app")?).map_err(|e| anyhow::anyhow!("queued application: {e}"))?;
            return Ok(Self { app: Checked::of(&a), day, via });
        }
        let key = p00r_faucet::hex::decode_fixed::<20>(r["key"].as_str().context("queue key")?.trim_start_matches("0x")).context("queue key")?;
        let app = Checked {
            key,
            role: Role::parse(r["role"].as_str().context("queue role")?).context("queue role")?,
            signed: r["signed"].as_u64().context("queue signed day")?,
            sealed: p00r_faucet::hex::decode(r["sealed"].as_str().context("queue sealed")?).context("queue sealed")?,
        };
        Ok(Self { app, day, via })
    }
}

pub fn id_of(key: &p00r_faucet::sig::Address) -> String {
    let mut h = Sha256::new();
    h.update(b"p00r-signup/v1 id");
    h.update(key);
    p00r_faucet::hex::encode(&h.finalize()[..6])
}

pub fn today() -> u64 {
    p00r_faucet::proto::now_unix() / 86_400
}

#[derive(Debug, PartialEq, Eq)]
pub enum Added {
    New,
    Replaced,
    Duplicate,
}

pub struct Queue {
    path: PathBuf,
}

impl Queue {
    pub fn open(path: PathBuf) -> Self {
        Self { path }
    }

    /// The records, and whether the file is an old version (to be rewritten).
    fn read(&self) -> Result<(BTreeMap<String, Record>, bool)> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((BTreeMap::new(), false)),
            Err(e) => bail!("read queue {}: {e}", self.path.display()),
        };
        let v: Value = serde_json::from_str(&text).context("queue is not JSON")?;
        let version = v["v"].as_u64();
        ensure!(version == Some(1) || version == Some(2), "queue: unknown version");
        let v1 = version == Some(1);
        let mut m = BTreeMap::new();
        for (id, r) in v["apps"].as_object().cloned().unwrap_or_default() {
            m.insert(id, Record::from_json(&r, v1)?);
        }
        Ok((m, v1))
    }

    /// Locked read-modify-write.
    pub fn update<T>(&self, f: impl FnOnce(&mut BTreeMap<String, Record>) -> Result<T>) -> Result<T> {
        if let Some(d) = self.path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(self.path.with_extension("lock"))?;
        lock.lock()?;
        let (before, old_version) = self.read()?;
        let mut m = before.clone();
        let out = f(&mut m)?;
        if m != before || old_version || !self.path.exists() {
            let apps: Map<String, Value> = m.iter().map(|(k, r)| (k.clone(), r.to_json())).collect();
            let tmp = self.path.with_extension("tmp");
            {
                use std::io::Write;
                let mut o = std::fs::OpenOptions::new();
                o.write(true).create(true).truncate(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    o.mode(0o600);
                }
                let mut file = o.open(&tmp)?;
                file.write_all(serde_json::to_string_pretty(&json!({"v": 2, "apps": apps}))?.as_bytes())?;
                file.sync_all()?;
            }
            std::fs::rename(&tmp, &self.path)?;
        }
        drop(lock);
        Ok(out)
    }

    pub fn list(&self) -> Result<BTreeMap<String, Record>> {
        self.update(|m| Ok(m.clone()))
    }

    /// Adds a **verified** application (its signature and proof of work checked): only its
    /// [`Checked`] part is kept. Dedup by key: a later signing day replaces, the same day
    /// replaces only with another sealed box.
    pub fn add(&self, a: &Application, via: &str, day: u64) -> Result<Added> {
        let id = id_of(&a.key);
        let app = Checked::of(a);
        self.update(|m| {
            let newer = m.get(&id).map(|old| app.signed > old.app.signed || (app.signed == old.app.signed && app.sealed != old.app.sealed));
            let r = Record { app, day, via: via.to_string() };
            match newer {
                None => {
                    m.insert(id, r);
                    Ok(Added::New)
                }
                Some(true) => {
                    m.insert(id, r);
                    Ok(Added::Replaced)
                }
                Some(false) => Ok(Added::Duplicate),
            }
        })
    }

    pub fn remove(&self, id: &str) -> Result<Option<Record>> {
        self.update(|m| Ok(m.remove(id)))
    }

    /// Deletes records at least `days` old. Returns how many.
    pub fn prune(&self, today: u64, days: u64) -> Result<usize> {
        self.update(|m| {
            let n = m.len();
            m.retain(|_, r| r.day + days > today);
            Ok(n - m.len())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::{Private, Role};
    use p00r_faucet::sig::LocalKey;

    fn app(key: &LocalKey, pk: &[u8; 33], ts: u32) -> Application {
        Application::build("q", pk, key.address, Role::Light, &Private { reply: [3; 43], code: None, contact: "c".into() }, ts, 1, &|h| Ok(key.sign_prehash(h))).unwrap()
    }

    #[test]
    fn dedup_replace_and_retention() {
        let dir = std::env::temp_dir().join(format!("p00r-signup-queue-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let q = Queue::open(dir.join("queue.json"));
        let (_, pk) = crate::seal::generate();
        let k1 = LocalKey::generate();
        const D: u32 = 86_400;
        let a1 = app(&k1, &pk, 10 * D + 1000);
        assert_eq!(q.add(&a1, "memo", 10).unwrap(), Added::New);
        assert_eq!(q.add(&a1, "form", 10).unwrap(), Added::Duplicate, "same application over another channel");
        let a1_old = app(&k1, &pk, 9 * D + 999);
        assert_eq!(q.add(&a1_old, "form", 10).unwrap(), Added::Duplicate, "signed on an earlier day: ignored");
        let a1_fix = app(&k1, &pk, 10 * D + 2000);
        assert_eq!(q.add(&a1_fix, "form", 10).unwrap(), Added::Replaced, "same day, another sealed box: the later arrival wins");
        assert_eq!(q.add(&a1_fix, "memo", 10).unwrap(), Added::Duplicate, "and the same box again is a no-op");
        let a1_new = app(&k1, &pk, 11 * D);
        assert_eq!(q.add(&a1_new, "form", 11).unwrap(), Added::Replaced);
        let k2 = LocalKey::generate();
        q.add(&app(&k2, &pk, 10 * D), "memo", 12).unwrap();
        let l = q.list().unwrap();
        assert_eq!(l.len(), 2, "one record per key");
        let r = l[&id_of(&k1.address)].application().unwrap();
        assert_eq!((r.signed, r.role, r.key, r.sealed.clone()), (11, Role::Light, k1.address, a1_new.sealed.clone()));
        // Nothing sealed is readable in the file.
        let text = std::fs::read_to_string(dir.join("queue.json")).unwrap();
        assert!(!text.contains("\"c\""));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(dir.join("queue.json")).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(q.prune(41, 30).unwrap(), 1, "day 11 is 30 days old on day 41");
        assert_eq!(q.prune(41, 30).unwrap(), 0);
        assert!(q.remove(&id_of(&k2.address)).unwrap().is_some());
        assert!(q.list().unwrap().is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// BD1p: once its signature is checked, an application is kept without its signing time
    /// to the second, its signature or its nonce: only the UTC day it was signed.
    #[test]
    fn keeps_only_the_signing_day_once_checked() {
        let dir = std::env::temp_dir().join(format!("p00r-signup-queue-day-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let q = Queue::open(dir.join("queue.json"));
        let (_, pk) = crate::seal::generate();
        let k = LocalKey::generate();
        let ts = 20_415 * 86_400 + 12_345;
        let a = app(&k, &pk, ts);
        q.add(&a, "memo", 20_415).unwrap();
        let text = std::fs::read_to_string(dir.join("queue.json")).unwrap();
        assert!(!text.contains(&a.to_text()), "the signed application is not kept");
        assert!(!text.contains(&p00r_faucet::hex::encode(&a.sig)), "nor its signature");
        assert!(!text.contains(&ts.to_string()), "nor its signing time");
        assert!(!text.contains("nonce") && !text.contains("\"ts\""));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A version-1 queue (whole signed applications) is cut down to version 2 on first use,
    /// and the admin can still open the sealed box.
    #[test]
    fn a_version_1_queue_is_cut_down() {
        let dir = std::env::temp_dir().join(format!("p00r-signup-queue-v1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (sk, pk) = crate::seal::generate();
        let k = LocalKey::generate();
        let a = app(&k, &pk, 20_415 * 86_400 + 77);
        let id = id_of(&k.address);
        std::fs::write(dir.join("queue.json"), json!({"v": 1, "apps": {id.clone(): {"app": a.to_text(), "day": 20_415, "via": "memo"}}}).to_string()).unwrap();
        let q = Queue::open(dir.join("queue.json"));
        let l = q.list().unwrap();
        let text = std::fs::read_to_string(dir.join("queue.json")).unwrap();
        assert!(text.contains("\"v\": 2") && !text.contains(&a.to_text()), "rewritten without the signed text");
        assert_eq!(l[&id].app, Checked { key: k.address, role: Role::Light, signed: 20_415, sealed: a.sealed.clone() });
        let o = crate::admin::open(&l[&id], &id, &sk).unwrap();
        assert_eq!(o.private.unwrap().contact, "c");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
