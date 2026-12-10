//! The p00l gift (DECISIONS 2026-12-08): one EVM claim also lands notes inside the p00l for the
//! visitor, so the swaps and sends need no deposit of their own. Stage: private testnet; test
//! assets with no value.
//!
//! **Who makes the notes.** The visitor's tab, never the faucet: from its 24 words the tab's p00l
//! wallet makes one deposit note per configured amount (`p`, the recipient part of the commitment,
//! and the note's ciphertext; the pool module's `depositNote`), seals the list to the faucet's
//! `seal_pub` under the context `p00rtal-seal-v1/faucet/<id>/p00l` and sends it with the claim as
//! `p00l_sealed`. The signed `to` carries the list's SHA-256 (`0x…#p00l=<hex>`), so the claim's
//! signature binds the notes as it binds the address. The faucet never sees the visitor's p00l
//! address: `p` is a hash of it with a fresh blinding, and the ciphertext opens only with the
//! visitor's key. What the faucet learns, `(asset, amount, p, ciphertext)`, is what the pool's
//! public `Deposited` event shows once the deposit lands.
//!
//! **Who pays.** The faucet's EVM hot key, in the same payout as the claim's ETH and tokens, on
//! the following nonces: `approve(pool, max)` once per token, then one
//! `deposit(assetId, amount, p, ciphertext)` per note (the pool has no batch deposit). The amounts
//! are the faucet's, from its config: the tab's list must match them note for note.
//!
//! **Caps.** Each asset is its own ledger currency, `p00l:<symbol>`, with its own daily cap and
//! float (the hot key's token balance), reserved with the claim, so the per-key limit, the pending
//! limit and the release rules are the claim's own.

use super::ledger::Amount;
use crate::sig::{Address, fmt_address, keccak256, parse_address};
use anyhow::{Context, Result, anyhow, bail, ensure};
use serde_json::{Value, json};

/// The pool's note ciphertext length (`PrivatePoolV2.CT_LEN`: a deposit without a memo).
pub const CT_LEN: usize = 1185;
/// The BabyBear prime: each 32-bit lane of a packed digest is below it (`PrivatePoolV2._canonical`).
const BABYBEAR: u32 = 0x7800_0001;
/// What separates the address from the notes' digest in the signed `to`.
pub const TO_MARK: &str = "#p00l=";
/// The sealed box's field name (its context: `seal::context("faucet", id, FIELD)`).
pub const FIELD: &str = "p00l";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GiftAsset {
    /// The pool's asset id (1 = the fee asset, test zZEC, on the demo's p00ls).
    pub id: u32,
    pub symbol: String,
    pub token: Address,
    pub decimals: u8,
    /// One deposit per entry, in base units.
    pub notes: Vec<u128>,
    pub daily_cap: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gift {
    pub pool: Address,
    pub assets: Vec<GiftAsset>,
    /// The roles whose claims carry the gift.
    pub roles: Vec<String>,
    /// The gas limit of one deposit when the node's estimate is not available (and the most an
    /// estimate may ask).
    pub deposit_gas: u64,
}

/// One note the tab made, checked against the gift.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note {
    pub asset: u32,
    pub amount: u128,
    pub p: [u8; 32],
    pub ct: Vec<u8>,
}

/// The ledger currency of a gift asset.
pub fn currency(symbol: &str) -> String {
    format!("p00l:{symbol}")
}

fn num(v: &Value, k: &str) -> Result<u128> {
    match &v[k] {
        Value::Number(n) => n.as_u64().map(u128::from).with_context(|| format!("config: p00l: `{k}` must be a non-negative integer")),
        Value::String(t) => t.parse::<u128>().map_err(|_| anyhow!("config: p00l: `{k}` must be a decimal integer")),
        _ => bail!("config: p00l: `{k}` is required"),
    }
}

impl Gift {
    /// `"p00l": {"pool", "roles"?, "deposit_gas"?, "assets": [{"id", "symbol", "token",
    /// "decimals", "notes": [...], "daily_cap"}]}`. `roles` defaults to every role paid by proof
    /// of work (the gift rides on the sealed claim; a role paid at redemption has none).
    /// The roles are checked by [`Gift::check_roles`].
    pub fn parse(v: &Value, roles: &std::collections::BTreeMap<String, super::config::Role>) -> Result<Self> {
        let pool = parse_address(v["pool"].as_str().context("config: p00l.pool must be a 0x address")?).map_err(|e| anyhow!("config: p00l.pool: {e}"))?;
        let list = v["assets"].as_array().filter(|a| !a.is_empty()).context("config: p00l.assets must list at least one asset")?;
        let mut assets: Vec<GiftAsset> = vec![];
        for a in list {
            let symbol = a["symbol"].as_str().context("config: p00l: an asset needs its symbol")?.to_string();
            ensure!(!symbol.is_empty() && symbol.len() <= 16 && symbol.bytes().all(|b| b.is_ascii_alphanumeric()), "config: p00l: symbol must be 1-16 alphanumerics");
            let id = u32::try_from(num(a, "id")?).ok().filter(|i| (1..=4).contains(i)).with_context(|| format!("config: p00l: {symbol}: id must be 1 to 4 (the pool's assets)"))?;
            let token = parse_address(a["token"].as_str().unwrap_or("")).map_err(|e| anyhow!("config: p00l: {symbol}: token: {e}"))?;
            let decimals = u8::try_from(num(a, "decimals")?).ok().filter(|d| *d <= 36).with_context(|| format!("config: p00l: {symbol}: decimals"))?;
            let notes = a["notes"].as_array().filter(|n| !n.is_empty() && n.len() <= 8).with_context(|| format!("config: p00l: {symbol}: notes must list 1 to 8 amounts"))?;
            let notes: Vec<u128> = notes.iter().map(|n| num(&json!({"n": n}), "n")).collect::<Result<_>>()?;
            ensure!(notes.iter().all(|n| *n > 0 && *n >> 96 == 0), "config: p00l: {symbol}: every note is 1 to 2^96 - 1 base units");
            let daily_cap = num(a, "daily_cap")?;
            ensure!(notes.iter().sum::<u128>() <= daily_cap, "config: p00l: {symbol}: one claim's notes exceed the daily cap");
            ensure!(!assets.iter().any(|x| x.id == id || x.symbol == symbol), "config: p00l: asset {symbol} (id {id}) listed twice");
            assets.push(GiftAsset { id, symbol, token, decimals, notes, daily_cap });
        }
        ensure!(assets.iter().map(|a| a.notes.len()).sum::<usize>() <= 12, "config: p00l: at most 12 notes a claim");
        let roles: Vec<String> = match &v["roles"] {
            Value::Null => roles.iter().filter(|(_, r)| !r.at_redeem).map(|(n, _)| n.clone()).collect(),
            Value::Array(a) => a.iter().map(|x| x.as_str().map(str::to_string).context("config: p00l.roles must be role names")).collect::<Result<_>>()?,
            _ => bail!("config: p00l.roles must be a list of role names"),
        };
        let deposit_gas = match &v["deposit_gas"] {
            Value::Null => 1_200_000,
            x => u64::try_from(num(&json!({"g": x}), "g")?).ok().filter(|g| (200_000..=16_000_000).contains(g)).context("config: p00l.deposit_gas must be 200,000 to 16,000,000")?,
        };
        Ok(Gift { pool, assets, roles, deposit_gas })
    }

    /// Checks the roles against the configured ones (`config::Config::parse` calls it).
    pub fn check_roles(&self, roles: &std::collections::BTreeMap<String, super::config::Role>) -> Result<()> {
        ensure!(!self.roles.is_empty(), "config: p00l: no role gets the gift (no role is paid by proof of work: list them in p00l.roles)");
        for r in &self.roles {
            let role = roles.get(r).with_context(|| format!("config: p00l.roles: role {r:?} is not configured"))?;
            ensure!(!role.at_redeem, "config: p00l.roles: role {r:?} is paid at redemption, which carries no sealed claim");
        }
        Ok(())
    }

    /// The notes one claim carries, in order: `(asset id, amount)`.
    pub fn plan(&self) -> Vec<(u32, u128)> {
        self.assets.iter().flat_map(|a| a.notes.iter().map(move |n| (a.id, *n))).collect()
    }

    /// What one claim reserves: one ledger currency per asset, the sum of its notes.
    pub fn items(&self) -> Vec<Amount> {
        self.assets.iter().map(|a| Amount { currency: currency(&a.symbol), value: a.notes.iter().sum(), fee_reserve: 0 }).collect()
    }

    /// Daily caps per ledger currency.
    pub fn caps(&self) -> Vec<(String, u128)> {
        self.assets.iter().map(|a| (currency(&a.symbol), a.daily_cap)).collect()
    }

    /// What `GET /v1/info` says: the pool, the notes a claim lands and the roles that get them.
    pub fn info(&self, chain_id: u64) -> Value {
        json!({
            "pool": fmt_address(&self.pool),
            "chain_id": chain_id,
            "roles": self.roles,
            "notes": self.plan().iter().map(|(id, n)| {
                let a = self.assets.iter().find(|a| a.id == *id).expect("planned from the assets");
                json!({"asset": id, "symbol": a.symbol, "decimals": a.decimals, "amount": n.to_string()})
            }).collect::<Vec<_>>(),
        })
    }

    pub fn gets(&self, role: &str) -> bool {
        self.roles.iter().any(|r| r == role)
    }

    /// The tab's list (the opened box), checked note for note against the plan: the same assets
    /// and amounts in order, each `p` a canonical packed digest, each ciphertext the pool's length.
    pub fn notes_from(&self, plain: &str) -> Result<Vec<Note>, &'static str> {
        let v: Value = serde_json::from_str(plain).map_err(|_| "bad_p00l")?;
        if v["v"].as_u64() != Some(1) {
            return Err("bad_p00l");
        }
        let list = v["notes"].as_array().ok_or("bad_p00l")?;
        let plan = self.plan();
        if list.len() != plan.len() {
            return Err("p00l_mismatch");
        }
        let mut out = Vec::with_capacity(plan.len());
        for (n, (id, amount)) in list.iter().zip(plan) {
            if n["asset"].as_u64() != Some(id as u64) || n["amount"].as_str().and_then(|s| s.parse::<u128>().ok()) != Some(amount) {
                return Err("p00l_mismatch");
            }
            let p: [u8; 32] = n["p"].as_str().and_then(crate::hex::decode_fixed).ok_or("bad_p00l")?;
            if !canonical(&p) {
                return Err("bad_p00l");
            }
            let ct = n["ct"].as_str().and_then(crate::hex::decode).filter(|c| c.len() == CT_LEN).ok_or("bad_p00l")?;
            out.push(Note { asset: id, amount, p, ct });
        }
        Ok(out)
    }

    pub fn asset(&self, id: u32) -> Option<&GiftAsset> {
        self.assets.iter().find(|a| a.id == id)
    }
}

/// `PrivatePoolV2._canonical`: each of the eight 32-bit lanes below the BabyBear prime.
pub fn canonical(p: &[u8; 32]) -> bool {
    p.chunks(4).all(|l| u32::from_be_bytes(l.try_into().unwrap()) < BABYBEAR)
}

/// The signed `to` split into the payout address and the notes' digest, if it carries one.
pub fn split_to(to: &str) -> (&str, Option<[u8; 32]>) {
    match to.split_once(TO_MARK) {
        Some((addr, d)) => (addr, Some(crate::hex::decode_fixed::<32>(d).filter(|_| d.len() == 64).unwrap_or([0xff; 32]))),
        None => (to, None),
    }
}

/// SHA-256 of the box's plaintext, as the tab writes it into `to`.
pub fn digest(plain: &str) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(plain.as_bytes()).into()
}

fn word(out: &mut Vec<u8>, v: u128) {
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&v.to_be_bytes());
}

/// `deposit(uint32 assetId, uint96 amount, uint256 p, bytes ciphertext)` calldata.
pub fn deposit_calldata(n: &Note) -> Vec<u8> {
    let mut d = keccak256(b"deposit(uint32,uint96,uint256,bytes)")[..4].to_vec();
    word(&mut d, n.asset as u128);
    word(&mut d, n.amount);
    d.extend_from_slice(&n.p);
    word(&mut d, 0x80);
    word(&mut d, n.ct.len() as u128);
    d.extend_from_slice(&n.ct);
    d.resize(d.len() + (32 - n.ct.len() % 32) % 32, 0);
    d
}

/// `approve(spender, 2^256 - 1)` calldata.
pub fn approve_max(spender: &Address) -> Vec<u8> {
    let mut d = vec![0x09, 0x5e, 0xa7, 0xb3];
    d.extend_from_slice(&[0u8; 12]);
    d.extend_from_slice(spender);
    d.extend_from_slice(&[0xff; 32]);
    d
}

/// `allowance(owner, spender)` calldata.
pub fn allowance_call(owner: &Address, spender: &Address) -> Vec<u8> {
    let mut d = vec![0xdd, 0x62, 0xed, 0x3e];
    for a in [owner, spender] {
        d.extend_from_slice(&[0u8; 12]);
        d.extend_from_slice(a);
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::config::Role;

    pub fn gift() -> Gift {
        let roles = [("light".to_string(), Role { zec: 1, evm: 1, ..Default::default() })].into();
        Gift::parse(
            &json!({"pool": "0x00000000000000000000000000000000000000aa", "assets": [
                {"id": 1, "symbol": "tzZEC", "token": "0x0000000000000000000000000000000000000001", "decimals": 8, "notes": ["1000000", "90000", "90000"], "daily_cap": "200000000"},
                {"id": 2, "symbol": "pUSD", "token": "0x0000000000000000000000000000000000000002", "decimals": 6, "notes": ["25000000"], "daily_cap": "5000000000"}]}),
            &roles,
        )
        .unwrap()
    }

    fn note_json(asset: u32, amount: &str, p: [u8; 32]) -> Value {
        json!({"asset": asset, "amount": amount, "p": format!("0x{}", crate::hex::encode(&p)), "ct": format!("0x{}", crate::hex::encode(&[7u8; CT_LEN]))})
    }

    #[test]
    fn plan_items_caps_and_info() {
        let g = gift();
        assert_eq!(g.roles, vec!["light".to_string()]);
        assert_eq!(g.plan(), vec![(1, 1_000_000), (1, 90_000), (1, 90_000), (2, 25_000_000)]);
        assert_eq!(g.items(), vec![Amount { currency: "p00l:tzZEC".into(), value: 1_180_000, fee_reserve: 0 }, Amount { currency: "p00l:pUSD".into(), value: 25_000_000, fee_reserve: 0 }]);
        assert_eq!(g.caps()[1], ("p00l:pUSD".to_string(), 5_000_000_000));
        let i = g.info(84532);
        assert_eq!(i["notes"].as_array().unwrap().len(), 4);
        assert_eq!(i["notes"][3], json!({"asset": 2, "symbol": "pUSD", "decimals": 6, "amount": "25000000"}));
        assert_eq!(i["pool"], "0x00000000000000000000000000000000000000aa");
    }

    #[test]
    fn notes_must_match_the_plan() {
        let g = gift();
        let p = [1u8; 32];
        let good = json!({"v": 1, "notes": [note_json(1, "1000000", p), note_json(1, "90000", p), note_json(1, "90000", p), note_json(2, "25000000", p)]});
        let n = g.notes_from(&good.to_string()).unwrap();
        assert_eq!((n.len(), n[3].asset, n[3].amount, n[3].ct.len()), (4, 2, 25_000_000, CT_LEN));
        // More than configured, another amount, another order, a short list: refused.
        let mut more = good.clone();
        more["notes"][3]["amount"] = "25000001".into();
        assert_eq!(g.notes_from(&more.to_string()), Err("p00l_mismatch"));
        let mut swap = good.clone();
        swap["notes"].as_array_mut().unwrap().swap(0, 3);
        assert_eq!(g.notes_from(&swap.to_string()), Err("p00l_mismatch"));
        let mut short = good.clone();
        short["notes"].as_array_mut().unwrap().pop();
        assert_eq!(g.notes_from(&short.to_string()), Err("p00l_mismatch"));
        // A non-canonical p (a lane at the prime), a ciphertext of another length, a version 2.
        let mut nc = good.clone();
        nc["notes"][0]["p"] = format!("0x78000001{}", "00".repeat(28)).into();
        assert_eq!(g.notes_from(&nc.to_string()), Err("bad_p00l"));
        let mut ct = good.clone();
        ct["notes"][0]["ct"] = format!("0x{}", "07".repeat(CT_LEN - 1)).into();
        assert_eq!(g.notes_from(&ct.to_string()), Err("bad_p00l"));
        let mut v2 = good;
        v2["v"] = 2.into();
        assert_eq!(g.notes_from(&v2.to_string()), Err("bad_p00l"));
    }

    #[test]
    fn to_carries_the_digest() {
        let d = digest("{}");
        let to = format!("0x00000000000000000000000000000000000000bb{TO_MARK}{}", crate::hex::encode(&d));
        assert_eq!(split_to(&to), ("0x00000000000000000000000000000000000000bb", Some(d)));
        assert_eq!(split_to("0x00000000000000000000000000000000000000bb"), ("0x00000000000000000000000000000000000000bb", None));
        // A malformed digest never matches a real one.
        assert_eq!(split_to("0xbb#p00l=zz").1, Some([0xff; 32]));
    }

    #[test]
    fn calldata_layout() {
        let n = Note { asset: 2, amount: 25_000_000, p: [3; 32], ct: vec![9; CT_LEN] };
        let d = deposit_calldata(&n);
        assert_eq!(&d[..4], &keccak256(b"deposit(uint32,uint96,uint256,bytes)")[..4]);
        assert_eq!(d.len(), 4 + 5 * 32 + CT_LEN.div_ceil(32) * 32);
        assert_eq!(d[4 + 31], 2);
        assert_eq!(u128::from_be_bytes(d[4 + 48..4 + 64].try_into().unwrap()), 25_000_000);
        assert_eq!(&d[4 + 64..4 + 96], &[3; 32]);
        assert_eq!(d[4 + 127], 0x80);
        assert_eq!(u128::from_be_bytes(d[4 + 144..4 + 160].try_into().unwrap()), CT_LEN as u128);
        assert!(d[4 + 160 + CT_LEN..].iter().all(|b| *b == 0));
        assert_eq!(&approve_max(&[0xaa; 20])[..4], &keccak256(b"approve(address,uint256)")[..4]);
        assert_eq!(&allowance_call(&[1; 20], &[2; 20])[..4], &keccak256(b"allowance(address,address)")[..4]);
        assert!(canonical(&[0x77; 32]) && !canonical(&[0x78; 32]));
    }

    #[test]
    fn config_refusals() {
        let roles: std::collections::BTreeMap<String, Role> = [("light".to_string(), Role { zec: 1, evm: 1, ..Default::default() }), ("user".to_string(), Role { at_redeem: true, ..Default::default() })].into();
        let base = json!({"pool": "0x00000000000000000000000000000000000000aa", "assets": [{"id": 1, "symbol": "tzZEC", "token": "0x0000000000000000000000000000000000000001", "decimals": 8, "notes": ["100"], "daily_cap": "1000"}]});
        let err = |f: &dyn Fn(&mut Value)| {
            let mut v = base.clone();
            f(&mut v);
            match Gift::parse(&v, &roles) {
                Ok(g) => g.check_roles(&roles).unwrap_err().to_string(),
                Err(e) => e.to_string(),
            }
        };
        assert!(err(&|v| v["assets"][0]["id"] = 5.into()).contains("id must be 1 to 4"));
        assert!(err(&|v| v["assets"][0]["notes"] = json!(["2000"])).contains("daily cap"));
        assert!(err(&|v| v["assets"][0]["notes"] = json!(["0"])).contains("1 to 2^96"));
        assert!(err(&|v| v["roles"] = json!(["user"])).contains("paid at redemption"));
        assert!(err(&|v| v["roles"] = json!(["nobody"])).contains("not configured"));
        assert!(err(&|v| v["deposit_gas"] = 1.into()).contains("deposit_gas"));
        let g = Gift::parse(&base, &roles).unwrap();
        assert_eq!(g.roles, vec!["light".to_string()], "default: the roles paid by proof of work");
        assert_eq!(g.deposit_gas, 1_200_000);
    }
}
