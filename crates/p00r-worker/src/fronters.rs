//! **Open fronting** (an internal record §6): which fronters the house executor
//! works with, and the fronters' signed quotes. Stage: private testnet; no contract change.
//!
//! **Which fronters** (`INTENT_FRONTERS`, read by the executor and its intent endpoint): a comma
//! list of addresses, and/or the word `any`. `INTENT_FRONTER` (one address, the house fronter)
//! is still read and joins the list, so a box that sets only it behaves as before.
//! - The endpoint accepts a front offer addressed to fronter 0 (anyone, as before) or to a fronter
//!   the set admits: a listed one, or any address with `any`. Quotes ([`Quote`]) follow the same
//!   rule.
//! - The executor's **consent** to an early front (src/early.rs, v0.08 M-1: its bonds then back
//!   the fronter's claim) goes to **listed** fronters only, never to `any`: a fronter that never
//!   claims burns the sponsor's bonds, and a false claim pays a sybil challenger half of them
//!   (0.02 ETH + 5 % of the fill, more than a whole PoC fill). A quote from a fronter the executor
//!   does not consent to is served with its `final` tier only.
//!
//! **Quotes.** A fronter signs, with its hot key, the discount it takes per confirmation tier
//! (bps of the payout, what the visitor allows: `minOut = payout × (1 − bps / 10⁴)`), the largest
//! payout it fronts and an expiry. The tiers are `"0"`, `"1"`, `"3"` (an early front at that many
//! Zcash confirmations on the fronter's node) and `"final"` (a front of a posted claim). The tab
//! and the CLI read the live quotes (`GET /v1/intent/quotes`), address their offer to the lowest
//! for their tier (`fronter` = that address) and set `minOut` from it; the first valid buy wins on
//! chain as before (`holder`, `front`). No quote: today's offer (the house fronter, 90 %).
//!
//! The signature is EIP-191 over `keccak256("p00rtal front quote v1" ‖ chain ‖ escrow ‖ fronter ‖
//! keccak256(tiers) ‖ maxZat ‖ expires)` (each number a 32-byte word; `tiers` its canonical text,
//! `key=bps` sorted by key, comma-joined), so a quote can never be replayed as a transaction, an
//! EIP-712 message or a quote of another deployment.

use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The longest a quote may be valid for, ahead of the chain's time (the fronter re-signs it each
/// round, so a stale one dies quickly).
pub const QUOTE_MAX_TTL: u64 = 900;
/// The tier names a quote may carry, besides a number of confirmations.
pub const FINAL: &str = "final";

/// The fronters the executor works with (`INTENT_FRONTERS`, `INTENT_FRONTER`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FronterSet {
    /// `any`: an offer or a quote may name any fronter (never a consent).
    pub any: bool,
    /// Named fronters: admitted, and consented to for early fronts.
    pub listed: Vec<Address>,
}

impl FronterSet {
    pub fn from_env() -> Result<Self> {
        Self::from_vars(std::env::var("INTENT_FRONTERS").ok().as_deref(), std::env::var("INTENT_FRONTER").ok().as_deref())
    }

    pub fn from_vars(fronters: Option<&str>, fronter: Option<&str>) -> Result<Self> {
        let mut s = Self::default();
        for part in fronters.unwrap_or("").split(',').map(str::trim).filter(|p| !p.is_empty()) {
            if part.eq_ignore_ascii_case("any") {
                s.any = true;
                continue;
            }
            let a: Address = part.parse().with_context(|| format!("INTENT_FRONTERS: {part:?} is neither an address nor `any`"))?;
            ensure!(a != Address::ZERO, "INTENT_FRONTERS: the zero address (an open offer needs no listing)");
            if !s.listed.contains(&a) {
                s.listed.push(a);
            }
        }
        if let Some(f) = fronter.map(str::trim).filter(|f| !f.is_empty()) {
            let a: Address = f.parse().context("INTENT_FRONTER")?;
            if a != Address::ZERO && !s.listed.contains(&a) {
                s.listed.insert(0, a);
            }
        }
        Ok(s)
    }

    /// No fronter is named and `any` is off: only open offers (fronter 0).
    pub fn is_empty(&self) -> bool {
        !self.any && self.listed.is_empty()
    }

    /// An offer or a quote may name `a`.
    pub fn admits(&self, a: Address) -> bool {
        a != Address::ZERO && (self.any || self.listed.contains(&a))
    }

    /// The executor consents to `a`'s early fronts (M-1): listed fronters only.
    pub fn consents(&self, a: Address) -> bool {
        a != Address::ZERO && self.listed.contains(&a)
    }

    /// The set in words, for the start line.
    pub fn describe(&self) -> String {
        let named = self.listed.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", ");
        match (self.any, self.listed.is_empty()) {
            (false, true) => "open offers only".into(),
            (false, false) => format!("offers to {named}"),
            (true, true) => "offers to any fronter; early consent to none".into(),
            (true, false) => format!("offers to any fronter; early consent to {named}"),
        }
    }
}

/// A tier's key: an early front's confirmations, or `final` (None).
pub fn tier_key(confs: Option<u32>) -> String {
    confs.map(|c| c.to_string()).unwrap_or_else(|| FINAL.into())
}

fn valid_tier(k: &str) -> bool {
    k == FINAL || (!k.is_empty() && k.len() <= 3 && k.bytes().all(|b| b.is_ascii_digit()) && (k == "0" || !k.starts_with('0')))
}

/// A fronter's signed quote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Quote {
    pub chain: u64,
    pub escrow: Address,
    pub fronter: Address,
    /// Tier → the visitor's discount in bps of the payout.
    pub tiers: BTreeMap<String, u32>,
    /// The largest payout (zat) this quote fronts.
    pub max_zat: u64,
    /// Chain time (unix seconds) after which the quote is dead.
    pub expires: u64,
    pub sig: Bytes,
}

impl Quote {
    /// The tiers' canonical text: `key=bps`, sorted by key, comma-joined.
    pub fn tiers_text(&self) -> String {
        self.tiers.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(",")
    }

    pub fn digest(&self) -> B256 {
        let mut b = Vec::with_capacity(22 + 6 * 32);
        b.extend_from_slice(b"p00rtal front quote v1");
        b.extend_from_slice(&U256::from(self.chain).to_be_bytes::<32>());
        b.extend_from_slice(B256::left_padding_from(self.escrow.as_slice()).as_slice());
        b.extend_from_slice(B256::left_padding_from(self.fronter.as_slice()).as_slice());
        b.extend_from_slice(keccak256(self.tiers_text().as_bytes()).as_slice());
        b.extend_from_slice(&U256::from(self.max_zat).to_be_bytes::<32>());
        b.extend_from_slice(&U256::from(self.expires).to_be_bytes::<32>());
        alloy_primitives::eip191_hash_message(keccak256(&b))
    }

    /// The signature recovers to `fronter`, and the tiers are well formed.
    pub fn verify(&self) -> Result<()> {
        ensure!(!self.tiers.is_empty(), "a quote with no tier");
        for (k, v) in &self.tiers {
            ensure!(valid_tier(k), "tier {k:?}: a number of confirmations or `final`");
            ensure!(*v < 10_000, "tier {k}: {v} bps is the whole payout");
        }
        ensure!(crate::evmkey::recover(self.digest(), &self.sig) == Some(self.fronter), "the signature is not the fronter's");
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        json!({"v": 1, "kind": "quote", "message": {"chain": self.chain.to_string(), "escrow": self.escrow.to_string(), "fronter": self.fronter.to_string(),
            "tiers": self.tiers, "maxZat": self.max_zat.to_string(), "expires": self.expires.to_string()}, "sig": self.sig.to_string()})
    }

    /// From `{"v":1,"kind":"quote","message":{…},"sig"}` (numbers as decimal strings or numbers).
    pub fn from_json(v: &Value) -> Result<Self> {
        ensure!(v["v"].as_u64() == Some(1) && v["kind"] == "quote", "not a v1 quote");
        let m = &v["message"];
        let o = m.as_object().context("message")?;
        ensure!(o.keys().all(|k| ["chain", "escrow", "fronter", "tiers", "maxZat", "expires"].contains(&k.as_str())), "unknown field in a quote");
        let n = |k: &str| -> Result<u64> {
            match &m[k] {
                Value::String(s) => s.parse().with_context(|| k.to_string()),
                x => x.as_u64().with_context(|| k.to_string()),
            }
        };
        let mut tiers = BTreeMap::new();
        for (k, x) in m["tiers"].as_object().context("tiers")? {
            let bps = x.as_u64().filter(|b| *b < 10_000).with_context(|| format!("tier {k}"))?;
            tiers.insert(k.clone(), bps as u32);
        }
        let sig: Bytes = v["sig"].as_str().context("sig")?.parse().context("sig")?;
        Ok(Self {
            chain: n("chain")?,
            escrow: m["escrow"].as_str().context("escrow")?.parse().context("escrow")?,
            fronter: m["fronter"].as_str().context("fronter")?.parse().context("fronter")?,
            tiers,
            max_zat: n("maxZat")?,
            expires: n("expires")?,
            sig,
        })
    }

    /// The quote as the executor serves it to `set`: the early tiers only when the executor
    /// consents to the fronter's early fronts; None when nothing is left.
    pub fn served(&self, set: &FronterSet) -> Option<Self> {
        let mut q = self.clone();
        if !set.consents(q.fronter) {
            q.tiers.retain(|k, _| k == FINAL);
        }
        (!q.tiers.is_empty()).then_some(q)
    }
}

/// Where quotes are kept (`FRONT_QUOTES`; default `front-quotes` next to STATE), one file a
/// fronter: `<address, lowercase>.json`.
pub fn quotes_dir() -> PathBuf {
    std::env::var("FRONT_QUOTES").map(PathBuf::from).unwrap_or_else(|_| Path::new(&crate::env("STATE", "sim/state/eth.json")).with_file_name("front-quotes"))
}

fn file_of(dir: &Path, fronter: Address) -> PathBuf {
    dir.join(format!("{}.json", fronter.to_string().to_lowercase()))
}

/// Stores `q` (verified by the caller) as its fronter's quote, replacing an older one; a quote
/// that expires before the stored one is refused (no rollback to an older price).
pub fn store(dir: &Path, q: &Quote) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("{}", dir.display()))?;
    let path = file_of(dir, q.fronter);
    if let Some(old) = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).and_then(|v| Quote::from_json(&v).ok())
        && old.chain == q.chain
        && old.escrow == q.escrow
        && old.expires > q.expires
    {
        bail!("an older quote than the one stored");
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, q.to_json().to_string())?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

/// The live quotes in `dir` for this deployment at chain time `now`: verified, unexpired and not
/// too far ahead, from fronters the set admits, as served to it ([`Quote::served`]); sorted by
/// fronter.
pub fn live(dir: &Path, chain: u64, escrow: Address, now: u64, set: &FronterSet) -> Vec<Quote> {
    let Ok(rd) = std::fs::read_dir(dir) else { return vec![] };
    let mut out: Vec<Quote> = rd
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .filter_map(|e| std::fs::read(e.path()).ok())
        .filter_map(|b| serde_json::from_slice::<Value>(&b).ok())
        .filter_map(|v| Quote::from_json(&v).ok())
        .filter(|q| q.chain == chain && q.escrow == escrow && q.expires > now && q.expires <= now + QUOTE_MAX_TTL && set.admits(q.fronter) && q.verify().is_ok())
        .filter_map(|q| q.served(set))
        .collect();
    out.sort_by_key(|q| q.fronter);
    out
}

/// The visitor's choice (the CLI and the tab do the same): among `quotes` that carry `tier`,
/// front a payout of `payout` zat, and live at least `lead` seconds after `now`, the lowest
/// discount at most `max_bps` (the escrow's Cap A: a deeper discount cannot be paid); ties go to
/// the lower address. Returns (fronter, bps, minOut).
pub fn best(quotes: &[Quote], tier: &str, payout: u64, now: u64, lead: u64, max_bps: u32) -> Option<(Address, u32, u64)> {
    quotes
        .iter()
        .filter(|q| q.expires >= now + lead && q.max_zat >= payout)
        .filter_map(|q| q.tiers.get(tier).filter(|b| **b <= max_bps).map(|b| (*b, q.fronter)))
        .min()
        .map(|(b, f)| (f, b, (u128::from(payout) * u128::from(10_000 - b) / 10_000) as u64))
}

/// The discount a fronter quotes so that it keeps `need_bps` after the protocol's `share_bps` of
/// the spread (src/front.rs `max_price`), plus 1 bps for rounding (the payout the visitor reads
/// may differ from the fronter's base by a zat).
pub fn quote_bps(need_bps: u32, share_bps: u16) -> u32 {
    let keep = 10_000u64 - u64::from(share_bps.min(9_999));
    let q = (u64::from(need_bps) * 10_000).div_ceil(keep) + 1;
    q.min(9_999) as u32
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evmkey::HotKey;

    fn signed(key: &HotKey, tiers: &[(&str, u32)], max_zat: u64, expires: u64) -> Quote {
        let mut q = Quote {
            chain: 84_532,
            escrow: Address::repeat_byte(0xE5),
            fronter: key.address,
            tiers: tiers.iter().map(|(k, v)| (k.to_string(), *v)).collect(),
            max_zat,
            expires,
            sig: Bytes::new(),
        };
        q.sig = crate::ticket::sign(key, q.digest()).unwrap().to_vec().into();
        q
    }

    #[test]
    fn the_set_keeps_todays_single_fronter_and_never_consents_to_any() {
        let house: Address = "0x00000000000000000000000000000000000000A1".parse().unwrap();
        let other: Address = "0x00000000000000000000000000000000000000B2".parse().unwrap();
        // today: INTENT_FRONTER only
        let s = FronterSet::from_vars(None, Some(&house.to_string())).unwrap();
        assert!(s.admits(house) && s.consents(house) && !s.admits(other) && !s.admits(Address::ZERO));
        // a list: both admitted and consented to; the house first
        let s = FronterSet::from_vars(Some(&format!(" {other} ")), Some(&house.to_string())).unwrap();
        assert_eq!(s.listed, vec![house, other]);
        assert!(s.consents(other));
        // any: admits everyone, consents only to the listed
        let s = FronterSet::from_vars(Some("any"), Some(&house.to_string())).unwrap();
        assert!(s.admits(other) && !s.consents(other) && s.consents(house));
        let s = FronterSet::from_vars(Some("ANY"), None).unwrap();
        assert!(s.any && s.listed.is_empty() && !s.consents(other) && !s.is_empty());
        assert!(FronterSet::from_vars(None, None).unwrap().is_empty());
        assert!(FronterSet::from_vars(Some("0xnope"), None).is_err());
        assert!(FronterSet::from_vars(Some(&Address::ZERO.to_string()), None).is_err());
    }

    #[test]
    fn a_quote_round_trips_and_only_its_fronter_can_sign_it() {
        let k = HotKey::from_bytes(&[0x41; 32]);
        let q = signed(&k, &[("0", 111), ("final", 39)], 10_000_000, 1_000);
        q.verify().unwrap();
        let back = Quote::from_json(&q.to_json()).unwrap();
        assert_eq!(back, q);
        back.verify().unwrap();
        // any change breaks the signature
        let edits: [fn(&mut Quote); 5] = [
            |q: &mut Quote| q.chain = 1,
            |q: &mut Quote| q.escrow = Address::repeat_byte(1),
            |q: &mut Quote| *q.tiers.get_mut("final").unwrap() = 38,
            |q: &mut Quote| q.max_zat += 1,
            |q: &mut Quote| q.expires += 1,
        ];
        for f in edits {
            let mut m = q.clone();
            f(&mut m);
            assert!(m.verify().is_err());
        }
        // another key's signature over a quote naming k's address
        let other = HotKey::from_bytes(&[0x42; 32]);
        let mut forged = signed(&other, &[("final", 1)], 1, 1_000);
        forged.fronter = k.address;
        assert!(forged.verify().is_err());
        // malformed tiers
        assert!(signed(&k, &[("01", 5)], 1, 1).verify().is_err());
        assert!(signed(&k, &[("soon", 5)], 1, 1).verify().is_err());
        assert!(signed(&k, &[("final", 10_000)], 1, 1).verify().is_err());
        assert!(signed(&k, &[], 1, 1).verify().is_err());
    }

    #[test]
    fn the_endpoint_serves_live_quotes_and_strips_early_tiers_without_consent() {
        let dir = std::env::temp_dir().join(format!("p00r-quotes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let house = HotKey::from_bytes(&[0x51; 32]);
        let outsider = HotKey::from_bytes(&[0x52; 32]);
        let stranger = HotKey::from_bytes(&[0x53; 32]);
        let now = 10_000;
        store(&dir, &signed(&house, &[("0", 111), ("final", 39)], 10_000_000, now + 600)).unwrap();
        store(&dir, &signed(&outsider, &[("0", 60), ("final", 20)], 10_000_000, now + 600)).unwrap();
        store(&dir, &signed(&stranger, &[("final", 5)], 10_000_000, now + 600)).unwrap();
        // an older quote never replaces a newer one
        assert!(store(&dir, &signed(&house, &[("final", 1)], 10_000_000, now + 300)).is_err());
        let set = FronterSet::from_vars(Some("any"), Some(&house.address.to_string())).unwrap();
        let qs = live(&dir, 84_532, Address::repeat_byte(0xE5), now, &set);
        assert_eq!(qs.len(), 3);
        let of = |a: Address| qs.iter().find(|q| q.fronter == a).unwrap();
        assert_eq!(of(house.address).tiers.len(), 2, "the house is consented to: its early tier is served");
        assert_eq!(of(outsider.address).tiers.keys().collect::<Vec<_>>(), vec!["final"], "no consent: final only");
        // the visitor's pick: early tier 0 → only the house; final → the stranger's 5 bps
        let (f, b, min_out) = best(&qs, "0", 1_000_000, now, 60, 500).unwrap();
        assert_eq!((f, b, min_out), (house.address, 111, 988_900));
        assert_eq!(best(&qs, FINAL, 1_000_000, now, 60, 500).unwrap().0, stranger.address);
        // without `any`, the strangers' quotes are not served at all
        let listed = FronterSet::from_vars(Some(&outsider.address.to_string()), Some(&house.address.to_string())).unwrap();
        let qs2 = live(&dir, 84_532, Address::repeat_byte(0xE5), now, &listed);
        assert_eq!(qs2.len(), 2);
        assert_eq!(best(&qs2, "0", 1_000_000, now, 60, 500).unwrap().0, outsider.address, "listed: consented, and cheaper");
        // expired, another deployment, or too far ahead: not live
        assert!(live(&dir, 84_532, Address::repeat_byte(0xE5), now + 600, &set).is_empty());
        assert!(live(&dir, 1, Address::repeat_byte(0xE5), now, &set).is_empty());
        assert!(live(&dir, 84_532, Address::repeat_byte(0xE5), now - QUOTE_MAX_TTL, &set).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_pick_skips_small_stale_and_unpayable_quotes() {
        let a = HotKey::from_bytes(&[0x61; 32]);
        let b = HotKey::from_bytes(&[0x62; 32]);
        let c = HotKey::from_bytes(&[0x63; 32]);
        let now = 5_000;
        let qs = vec![
            signed(&a, &[("final", 10)], 500_000, now + 600),  // too small for the payout
            signed(&b, &[("final", 20)], 5_000_000, now + 30), // dies within the lead
            signed(&c, &[("final", 600)], 5_000_000, now + 600), // above Cap A: unpayable
        ];
        assert_eq!(best(&qs, FINAL, 1_000_000, now, 60, 500), None);
        assert_eq!(best(&qs, FINAL, 400_000, now, 60, 500).unwrap().0, a.address);
        assert_eq!(best(&qs, "3", 400_000, now, 60, 500), None, "no quote for the tier");
    }

    #[test]
    fn the_quote_keeps_the_need_after_the_protocols_share() {
        for need in [7u32, 32, 82, 93, 250] {
            let q = quote_bps(need, 1500);
            let payout = U256::from(10_000_000u64);
            let price = payout - payout * U256::from(q) / U256::from(10_000u32);
            let max = crate::front::max_price(payout, need, 1500, true, payout);
            assert!(price <= max, "need {need}: quote {q} pays {price} > {max}");
        }
        assert_eq!(quote_bps(82, 1500), 98);
        assert_eq!(quote_bps(93, 1500), 111);
        assert_eq!(quote_bps(32, 1500), 39);
    }
}
