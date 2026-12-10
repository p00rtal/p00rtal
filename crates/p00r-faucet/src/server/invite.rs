//! Invite store (ROLLOUT-PLAN §8, §10): registered worker keys with a role, and invite codes
//! with slots per role, grouped in trees with a cap.
//!
//! - **Key tag** `HMAC-SHA256(pepper, "p00r-faucet/v1 invite" ‖ key)`: how a registered key is
//!   stored. Without the pepper the store does not reveal which on-chain keys are registered.
//! - **Code**: a random bearer token (`p00r-` + 32 hex), shown once when issued. Stored only as
//!   `SHA-256("p00r-faucet/v1 code" ‖ code)` with its remaining slots, e.g. `{lp: 1, light: 3}`.
//!   Redeeming it registers one key in one role and takes one slot; a code with no slots left
//!   is deleted.
//! - **Tree**: an opaque random id with a cap and a count. Codes and keys carry their tree id
//!   only so the tree cap can be counted (and, on testnet, so codes a key earns join its tree).
//!   No key records the code it came from or who invited it.
//! - **Day tag** `HMAC(pepper, "p00r-faucet/v1 day" ‖ day ‖ kind ‖ key)[..16]`: the only per-key
//!   record the cap ledger keeps; it rotates daily.
//!
//! The store is one JSON file (format in `infra/faucet/README.md`). Every change is a locked
//! read-modify-write (`<file>.lock`, `File::lock`) followed by an atomic rename, so the running
//! server (redemptions) and the admin CLI (`p00r-faucet admin …`, or the sign-up form's backend
//! through [`Store`]) never lose each other's writes. The server re-reads it when it changes.

use crate::proto::Kind;
use crate::sig::Address;
use anyhow::{Context, Result, bail, ensure};
use hmac::{Hmac, Mac};
use serde_json::{Map, Value, json};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime};

fn hmac(pepper: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = Hmac::<Sha256>::new_from_slice(pepper).expect("any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

pub fn invite_tag(pepper: &[u8; 32], key: &Address) -> [u8; 32] {
    hmac(pepper, &[b"p00r-faucet/v1 invite", key])
}

pub fn day_tag(pepper: &[u8; 32], day: u64, kind: Kind, key: &Address) -> [u8; 16] {
    hmac(pepper, &[b"p00r-faucet/v1 day", &day.to_be_bytes(), kind.as_str().as_bytes(), key])[..16].try_into().unwrap()
}

/// `SHA-256("p00r-faucet/v1 code" ‖ code)`; client side, so the pool relayer hashes alike.
pub use crate::relaycodes::code_hash;

/// Role names: 1–16 lowercase letters (`lp`, `light`, …). Which roles exist, and what each is
/// paid, is faucet config; the store only records names.
pub fn valid_role(r: &str) -> bool {
    !r.is_empty() && r.len() <= 16 && r.bytes().all(|b| b.is_ascii_lowercase())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Code {
    pub slots: BTreeMap<String, u32>,
    pub tree: [u8; 16],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tree {
    pub cap: u32,
    pub used: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEntry {
    pub role: String,
    pub tree: [u8; 16],
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Data {
    pub codes: BTreeMap<[u8; 32], Code>,
    pub trees: BTreeMap<[u8; 16], Tree>,
    pub keys: BTreeMap<[u8; 32], KeyEntry>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RedeemError {
    UnknownCode,
    NoSlot,
    TreeFull,
    AlreadyRegistered,
}

impl RedeemError {
    pub fn code(&self) -> &'static str {
        match self {
            RedeemError::UnknownCode => "unknown_code",
            RedeemError::NoSlot => "no_slot_for_role",
            RedeemError::TreeFull => "tree_full",
            RedeemError::AlreadyRegistered => "already_registered",
        }
    }
}

fn hx<const N: usize>(s: &str) -> Result<[u8; N]> {
    crate::hex::decode_fixed::<N>(s).with_context(|| format!("invite store: bad id {s:?}"))
}

impl Data {
    pub fn parse(v: &Value) -> Result<Self> {
        ensure!(v["v"].as_u64() == Some(1), "invite store: unknown version");
        let obj = |k: &str| v[k].as_object().cloned().unwrap_or_default();
        let mut d = Data::default();
        for (k, t) in obj("trees") {
            d.trees.insert(hx(&k)?, Tree { cap: t["cap"].as_u64().context("tree cap")? as u32, used: t["used"].as_u64().context("tree used")? as u32 });
        }
        for (k, c) in obj("codes") {
            let mut slots = BTreeMap::new();
            for (r, n) in c["slots"].as_object().context("code slots")? {
                ensure!(valid_role(r), "invite store: bad role {r:?}");
                slots.insert(r.clone(), n.as_u64().context("slot count")? as u32);
            }
            d.codes.insert(hx(&k)?, Code { slots, tree: hx(c["tree"].as_str().context("code tree")?)? });
        }
        for (k, e) in obj("keys") {
            let role = e["role"].as_str().filter(|r| valid_role(r)).context("key role")?.to_string();
            d.keys.insert(hx(&k)?, KeyEntry { role, tree: hx(e["tree"].as_str().context("key tree")?)? });
        }
        Ok(d)
    }

    pub fn to_json(&self) -> Value {
        let h = crate::hex::encode;
        let trees: Map<String, Value> = self.trees.iter().map(|(k, t)| (h(k), json!({"cap": t.cap, "used": t.used}))).collect();
        let codes: Map<String, Value> = self.codes.iter().map(|(k, c)| (h(k), json!({"slots": c.slots, "tree": h(&c.tree)}))).collect();
        let keys: Map<String, Value> = self.keys.iter().map(|(k, e)| (h(k), json!({"role": e.role, "tree": h(&e.tree)}))).collect();
        json!({"v": 1, "trees": trees, "codes": codes, "keys": keys})
    }

    fn tree_or_new(&mut self, tree: Option<[u8; 16]>, cap: u32) -> Result<[u8; 16]> {
        match tree {
            Some(t) => {
                ensure!(self.trees.contains_key(&t), "unknown tree {}", crate::hex::encode(&t));
                Ok(t)
            }
            None => {
                let mut t = [0u8; 16];
                getrandom::getrandom(&mut t).map_err(|e| anyhow::anyhow!("os rng: {e}"))?;
                self.trees.insert(t, Tree { cap, used: 0 });
                Ok(t)
            }
        }
    }

    /// Admin: register `tag` in `role` directly (sign-up form approvals). Counts against the
    /// tree (a new tree with `cap` if none is given). Re-approving changes the role.
    pub fn approve(&mut self, tag: [u8; 32], role: &str, tree: Option<[u8; 16]>, cap: u32) -> Result<[u8; 16]> {
        ensure!(valid_role(role), "role must be 1-16 lowercase letters");
        if let Some(e) = self.keys.get_mut(&tag) {
            e.role = role.to_string();
            return Ok(e.tree);
        }
        let t = self.tree_or_new(tree, cap)?;
        let tr = self.trees.get_mut(&t).unwrap();
        ensure!(tr.used < tr.cap, "tree is full ({} of {})", tr.used, tr.cap);
        tr.used += 1;
        self.keys.insert(tag, KeyEntry { role: role.to_string(), tree: t });
        Ok(t)
    }

    /// Admin: a new code with `slots`. Returns the bearer token (shown once) and its tree.
    pub fn issue(&mut self, slots: BTreeMap<String, u32>, tree: Option<[u8; 16]>, cap: u32) -> Result<(String, [u8; 16])> {
        ensure!(!slots.is_empty() && slots.values().any(|n| *n > 0), "a code needs at least one slot");
        ensure!(slots.keys().all(|r| valid_role(r)), "roles must be 1-16 lowercase letters");
        let t = self.tree_or_new(tree, cap)?;
        let mut b = [0u8; 16];
        getrandom::getrandom(&mut b).map_err(|e| anyhow::anyhow!("os rng: {e}"))?;
        let code = format!("p00r-{}", crate::hex::encode(&b));
        self.codes.insert(code_hash(&code), Code { slots, tree: t });
        Ok((code, t))
    }

    /// Worker: redeem `code` for `role`, registering `tag`.
    pub fn redeem(&mut self, code: &str, role: &str, tag: [u8; 32]) -> std::result::Result<(), RedeemError> {
        if self.keys.contains_key(&tag) {
            return Err(RedeemError::AlreadyRegistered);
        }
        let tree = self.spend(code, role)?;
        self.keys.insert(tag, KeyEntry { role: role.to_string(), tree });
        Ok(())
    }

    /// Takes one `role` slot of `code` and counts it in the code's tree, registering nothing.
    /// A code with no slots left is deleted, so a second redemption finds `unknown_code`. Used
    /// directly by roles paid at redemption (`user`), which never register a key.
    pub fn spend(&mut self, code: &str, role: &str) -> std::result::Result<[u8; 16], RedeemError> {
        let h = code_hash(code);
        let c = self.codes.get_mut(&h).ok_or(RedeemError::UnknownCode)?;
        let slot = c.slots.get_mut(role).filter(|n| **n > 0).ok_or(RedeemError::NoSlot)?;
        let tr = self.trees.get_mut(&c.tree).ok_or(RedeemError::UnknownCode)?;
        if tr.used >= tr.cap {
            return Err(RedeemError::TreeFull);
        }
        *slot -= 1;
        tr.used += 1;
        let tree = c.tree;
        if c.slots.values().all(|n| *n == 0) {
            self.codes.remove(&h);
        }
        Ok(tree)
    }

    /// Gives back a slot taken by [`Data::spend`] whose payout certainly did not go out. Stores
    /// the code hash again if the code had been deleted (the code itself is never stored).
    pub fn unspend(&mut self, hash: [u8; 32], role: &str, tree: [u8; 16]) {
        let c = self.codes.entry(hash).or_insert_with(|| Code { slots: BTreeMap::new(), tree });
        *c.slots.entry(role.to_string()).or_insert(0) += 1;
        if let Some(t) = self.trees.get_mut(&tree) {
            t.used = t.used.saturating_sub(1);
        }
    }

    /// Admin: drop a key (its tree count is kept: the slot was used).
    pub fn revoke(&mut self, tag: &[u8; 32]) -> bool {
        self.keys.remove(tag).is_some()
    }
}

/// The store file (or an in-memory store for tests), cached and re-read when it changes.
pub struct Store {
    path: Option<PathBuf>,
    data: Data,
    mtime: Option<SystemTime>,
    checked: Option<Instant>,
}

impl Store {
    /// Opens the store, creating an empty one if the file doesn't exist.
    pub fn open(path: PathBuf) -> Result<Self> {
        let mut s = Self { path: Some(path), data: Data::default(), mtime: None, checked: None };
        s.update(|_| Ok(()))?;
        Ok(s)
    }

    pub fn memory(data: Data) -> Self {
        Self { path: None, data, mtime: None, checked: None }
    }

    pub fn data(&self) -> &Data {
        &self.data
    }

    fn read(&mut self) -> Result<()> {
        let Some(p) = &self.path else { return Ok(()) };
        match std::fs::read_to_string(p) {
            Ok(text) => {
                self.data = Data::parse(&serde_json::from_str(&text).context("invite store is not JSON")?)?;
                self.mtime = std::fs::metadata(p).ok().and_then(|m| m.modified().ok());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => self.data = Data::default(),
            Err(e) => bail!("read invite store {}: {e}", p.display()),
        }
        Ok(())
    }

    /// Locked read-modify-write. `f` sees the current file contents.
    pub fn update<T>(&mut self, f: impl FnOnce(&mut Data) -> Result<T>) -> Result<T> {
        let Some(p) = self.path.clone() else { return f(&mut self.data) };
        let lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(p.with_extension("lock"))?;
        lock.lock()?;
        self.read()?;
        let mut d = self.data.clone();
        let out = f(&mut d)?;
        if d != self.data || !p.exists() {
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
                let mut file = o.open(&tmp)?;
                file.write_all(serde_json::to_string_pretty(&d.to_json())?.as_bytes())?;
                file.sync_all()?;
            }
            std::fs::rename(&tmp, &p)?;
            self.data = d;
            self.mtime = std::fs::metadata(&p).ok().and_then(|m| m.modified().ok());
        }
        drop(lock);
        Ok(out)
    }

    /// The role of a registered key tag. Re-reads the file if it changed (at most every 2 s).
    pub fn role_of(&mut self, tag: &[u8; 32]) -> Option<String> {
        if let Some(p) = &self.path
            && self.checked.is_none_or(|c| c.elapsed() >= Duration::from_secs(2))
        {
            self.checked = Some(Instant::now());
            let m = std::fs::metadata(p).ok().and_then(|m| m.modified().ok());
            if m != self.mtime
                && let Err(e) = self.read()
            {
                crate::server::log(&format!("invite store reload failed, keeping the last good copy: {e}"));
            }
        }
        self.data.keys.get(tag).map(|e| e.role.clone())
    }

    pub fn redeem(&mut self, code: &str, role: &str, tag: [u8; 32]) -> Result<std::result::Result<(), RedeemError>> {
        self.update(|d| Ok(d.redeem(code, role, tag)))
    }

    pub fn spend(&mut self, code: &str, role: &str) -> Result<std::result::Result<[u8; 16], RedeemError>> {
        self.update(|d| Ok(d.spend(code, role)))
    }

    /// Admin: issues a code ([`Data::issue`]). A code with a slot of a relay role (config
    /// `relay_codes`) also has its hash added to the pool relayer's list, inside the same locked
    /// update: if the list can't be written, the store isn't either and no code is returned.
    pub fn issue(&mut self, slots: BTreeMap<String, u32>, tree: Option<[u8; 16]>, cap: u32, relay: Option<&crate::server::config::RelayCodes>) -> Result<(String, [u8; 16])> {
        let relayed = relay.filter(|r| slots.iter().any(|(role, n)| *n > 0 && r.roles.contains(role)));
        self.update(|d| {
            let (code, t) = d.issue(slots, tree, cap)?;
            if let Some(r) = relayed {
                crate::relaycodes::add(&r.file, &[code_hash(&code)])?;
            }
            Ok((code, t))
        })
    }

    pub fn unspend(&mut self, hash: [u8; 32], role: &str, tree: [u8; 16]) -> Result<()> {
        self.update(|d| {
            d.unspend(hash, role, tree);
            Ok(())
        })
    }
}

/// Token bucket per key tag: `burst` requests at once, refilled at `per_hour`.
pub struct Limiter {
    burst: f64,
    per_sec: f64,
    map: std::collections::HashMap<[u8; 32], (f64, Instant)>,
}

impl Limiter {
    pub fn new(burst: u32, per_hour: u32) -> Self {
        Self { burst: burst as f64, per_sec: per_hour as f64 / 3600.0, map: Default::default() }
    }

    /// Takes one token, or returns the seconds until one is available.
    pub fn take(&mut self, k: &[u8; 32], now: Instant) -> std::result::Result<(), u64> {
        if self.map.len() > 100_000 {
            let (burst, per_sec) = (self.burst, self.per_sec);
            self.map.retain(|_, (t, at)| *t + now.duration_since(*at).as_secs_f64() * per_sec < burst);
        }
        let e = self.map.entry(*k).or_insert((self.burst, now));
        let tokens = (e.0 + now.duration_since(e.1).as_secs_f64() * self.per_sec).min(self.burst);
        if tokens >= 1.0 {
            *e = (tokens - 1.0, now);
            Ok(())
        } else {
            *e = (tokens, now);
            Err(((1.0 - tokens) / self.per_sec).ceil() as u64)
        }
    }
}

/// Parses `lp=1,light=3`.
pub fn parse_slots(s: &str) -> Result<BTreeMap<String, u32>> {
    s.split(',')
        .filter(|p| !p.trim().is_empty())
        .map(|p| {
            let (r, n) = p.split_once('=').with_context(|| format!("slot {p:?}: expected role=count"))?;
            ensure!(valid_role(r.trim()), "bad role {r:?}");
            Ok((r.trim().to_string(), n.trim().parse::<u32>().with_context(|| format!("slot count {n:?}"))?))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_are_keyed_and_daily() {
        let (p1, p2) = ([1u8; 32], [2u8; 32]);
        let k = [9u8; 20];
        assert_ne!(invite_tag(&p1, &k), invite_tag(&p2, &k), "pepper matters");
        assert_ne!(day_tag(&p1, 1, Kind::Zec, &k), day_tag(&p1, 2, Kind::Zec, &k), "tags rotate daily");
        assert_ne!(day_tag(&p1, 1, Kind::Zec, &k), day_tag(&p1, 1, Kind::Evm, &k), "per kind");
    }

    #[test]
    fn codes_slots_and_tree_cap() {
        let mut d = Data::default();
        let (code, tree) = d.issue(parse_slots("lp=1,light=2").unwrap(), None, 3).unwrap();
        assert!(code.starts_with("p00r-") && code.len() == 37);
        let stored = d.to_json().to_string();
        assert!(!stored.contains(&code[5..]), "only the hash is stored");
        assert_eq!(d.redeem("p00r-wrong", "lp", [1; 32]), Err(RedeemError::UnknownCode));
        assert_eq!(d.redeem(&code, "lp", [1; 32]), Ok(()));
        assert_eq!(d.redeem(&code, "lp", [2; 32]), Err(RedeemError::NoSlot), "one LP slot");
        assert_eq!(d.redeem(&code, "light", [1; 32]), Err(RedeemError::AlreadyRegistered));
        assert_eq!(d.redeem(&code, "light", [2; 32]), Ok(()));
        // A second code in the same tree: the tree cap (3) is shared.
        let (code2, _) = d.issue(parse_slots("light=5").unwrap(), Some(tree), 0).unwrap();
        assert_eq!(d.redeem(&code2, "light", [3; 32]), Ok(()));
        assert_eq!(d.redeem(&code, "light", [4; 32]), Err(RedeemError::TreeFull));
        assert_eq!(d.trees[&tree], Tree { cap: 3, used: 3 });
        assert_eq!(d.keys[&[1; 32]].role, "lp");
        // Spent codes disappear.
        let (c3, _) = d.issue(parse_slots("light=1").unwrap(), None, 10).unwrap();
        d.redeem(&c3, "light", [5; 32]).unwrap();
        assert!(!d.codes.contains_key(&code_hash(&c3)));
        // Keys record their tree only, never the code.
        assert!(!d.to_json()["keys"].to_string().contains(&crate::hex::encode(&code_hash(&code))));
    }

    /// Roles paid at redemption: a code is spent without registering a key, once; a payout that
    /// certainly failed gives the slot back.
    #[test]
    fn spend_once_and_unspend() {
        let mut d = Data::default();
        let (code, tree) = d.issue(parse_slots("user=1").unwrap(), None, 10).unwrap();
        assert_eq!(d.spend(&code, "user"), Ok(tree));
        assert!(d.keys.is_empty(), "no key registered");
        assert!(d.codes.is_empty(), "the spent code is gone");
        assert_eq!(d.trees[&tree].used, 1);
        assert_eq!(d.spend(&code, "user"), Err(RedeemError::UnknownCode), "a second redemption is refused");
        d.unspend(code_hash(&code), "user", tree);
        assert_eq!(d.trees[&tree].used, 0);
        assert!(!d.to_json().to_string().contains(&code[5..]), "only the hash comes back");
        assert_eq!(d.spend(&code, "user"), Ok(tree), "usable again after a refund");
        assert_eq!(d.spend(&code, "user"), Err(RedeemError::UnknownCode));
    }

    /// F18 #2: a code issued with a relay role's slot is added to the relayer's list as its
    /// hash, and stays there after the faucet spends it; other codes are not added. A list that
    /// can't be written leaves the store unchanged and returns no code.
    #[test]
    fn relay_codes_are_listed_at_issue() {
        use crate::server::config::RelayCodes;
        let dir = std::env::temp_dir().join(format!("p00r-invite-relay-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let rc = RelayCodes { file: dir.join("codes.txt"), roles: vec!["user".into()] };
        let mut st = Store::open(dir.join("invites.json")).unwrap();
        let (user, _) = st.issue(parse_slots("user=1").unwrap(), None, 10, Some(&rc)).unwrap();
        let (lp, _) = st.issue(parse_slots("lp=1").unwrap(), None, 10, Some(&rc)).unwrap();
        let listed = crate::relaycodes::read(&rc.file).unwrap();
        assert_eq!(listed, std::collections::BTreeSet::from([code_hash(&user)]), "the user code only");
        assert!(!std::fs::read_to_string(&rc.file).unwrap().contains(&user[5..]), "a hash, never the code");
        st.spend(&user, "user").unwrap().unwrap();
        assert!(crate::relaycodes::read(&rc.file).unwrap().contains(&code_hash(&user)), "still listed once spent");
        assert!(st.data().codes.contains_key(&code_hash(&lp)));
        // An unwritable list (its directory is missing): nothing issued.
        let bad = RelayCodes { file: dir.join("missing/codes.txt"), roles: vec!["user".into()] };
        let n = st.data().codes.len();
        assert!(st.issue(parse_slots("user=1").unwrap(), None, 10, Some(&bad)).is_err());
        assert_eq!(st.data().codes.len(), n, "the store is unchanged");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn approve_and_revoke() {
        let mut d = Data::default();
        let t = d.approve([1; 32], "light", None, 2).unwrap();
        d.approve([2; 32], "lp", Some(t), 0).unwrap();
        assert!(d.approve([3; 32], "lp", Some(t), 0).is_err(), "tree cap");
        d.approve([1; 32], "lp", None, 2).unwrap();
        assert_eq!(d.keys[&[1; 32]].role, "lp", "re-approval changes the role");
        assert!(d.revoke(&[1; 32]));
        assert!(!d.revoke(&[1; 32]));
        assert!(d.approve([3; 32], "Bad Role", None, 2).is_err());
    }

    #[test]
    fn file_store_roundtrip_and_shared_writes() {
        let dir = std::env::temp_dir().join(format!("p00r-faucet-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("invites.json");
        let mut server = Store::open(p.clone()).unwrap();
        let mut admin = Store::open(p.clone()).unwrap();
        let (code, _) = admin.update(|d| d.issue(parse_slots("light=2").unwrap(), None, 10)).unwrap();
        // The server's redemption sees the admin's write (locked re-read), and vice versa.
        assert_eq!(server.redeem(&code, "light", [7; 32]).unwrap(), Ok(()));
        admin.update(|d| d.approve([8; 32], "lp", None, 5)).unwrap();
        std::thread::sleep(Duration::from_millis(10));
        server.checked = None;
        assert_eq!(server.role_of(&[8; 32]).as_deref(), Some("lp"));
        assert_eq!(server.role_of(&[7; 32]).as_deref(), Some("light"));
        let reopened = Store::open(p.clone()).unwrap();
        assert_eq!(reopened.data().keys.len(), 2);
        std::fs::write(&p, "{\"v\": 9}").unwrap();
        assert!(Store::open(p).is_err(), "unknown versions are refused");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn limiter() {
        let mut l = Limiter::new(2, 3600); // 2 burst, 1 per second
        let t0 = Instant::now();
        let k = [0u8; 32];
        assert!(l.take(&k, t0).is_ok());
        assert!(l.take(&k, t0).is_ok());
        assert_eq!(l.take(&k, t0), Err(1));
        assert!(l.take(&[1u8; 32], t0).is_ok(), "per key");
        assert!(l.take(&k, t0 + Duration::from_millis(1100)).is_ok());
    }
}
