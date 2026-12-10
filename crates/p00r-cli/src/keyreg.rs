//! Publishing the words' p00l key in the `P00lKeyRegistry` (`pool register`), as the tab's
//! "register" button does it (pools.js `registerKey`; DECISIONS 2026-12-07, the short p00l
//! address version 5). Private testnet; unaudited.
//!
//! - **What is published**: the short p00l address carries `pk`, `kpk` and a 32-byte hash of the
//!   ML-KEM-768 key; the registry publishes the full key once (event data), so a short address, a
//!   registered 0x and a p00rname can be paid without a payment link. A name claim with a p00l
//!   address hash is refused by the registry, and by the house executor before it
//!   (`key_not_published`), until that key is published.
//! - **Who signs**: the owner is `m/44'/60'/0'/0/1` of the words ([`REG_INDEX`]), the 0x the tab
//!   suggests for p00ls: not the trip key (index 0), not the name key (index 2). It signs the
//!   SDK's EIP-712 `P00lKey` (`p00r_sdk_wasm::api::signed`, the tab's `signTypedData`); the house
//!   executor sends `register`, unpaid (intent kind `keyreg`, sealed to its published key as the
//!   tab's transport seals it). The item is the tab's byte for byte (tests/keyreg.rs, against a
//!   golden file made by the web app's own WASM modules).
//! - **Idempotent**: the registry is read first (`keyOf(owner)`); when it already names this
//!   address, nothing is signed or sent.

use crate::escrow::{BridgeCfg, Executor};
use crate::pool::ordered;
use crate::site::{Config, Rpc, clean};
use crate::transport::Transport;
use p00r_sdk::key::{DigestSigner, Signer};
use p00r_sdk::{Address, B256, U256};
use serde_json::{Value, json};
use std::time::Duration;

/// The owner of the p00l key registration: `m/44'/60'/0'/0/1` of the words (pools.js `REG_INDEX`).
pub const REG_INDEX: u32 = 1;
/// `keyOf(address) -> (bytes32 addrHash, uint64 publishedBlock, uint64 nonce)`.
pub const KEY_OF: &str = "0xfa073d76";
/// `publishedAt(bytes32) -> uint64`.
pub const PUBLISHED_AT: &str = "0xf7473ff4";
/// The p00rnames registry's `keyRegistry() -> address`.
pub const NAMES_KEY_REGISTRY: &str = "0x086b5198";
/// The registration's deadline from the chain's time (pools.js `deadline(1800)`).
pub const DEADLINE_S: u64 = 1800;

/// What registering takes, from the words' p00l address (pool-worker.js `myShort`'s `fields`):
/// the hex strings exactly as the pool module writes them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fields {
    pub pk: String,
    pub kpk: String,
    pub ek_hash: String,
    pub ek: String,
    pub addr_hash: B256,
    pub short: String,
}

impl Fields {
    /// From the 64-byte seed (account 0, as `new PoolSession(seed, 0, …)`); the caller wipes it.
    pub fn from_seed(seed: &[u8; 64]) -> Result<Self, String> {
        let psk = p00r_pool_wasm::keys::SpendingKey::from_seed(seed, 0).map_err(|e| format!("p00l key: {e:?}"))?;
        Self::from_json(&p00r_pool_wasm::registry_fields(&psk.scan_key().address()))
    }

    pub fn from_json(f: &Value) -> Result<Self, String> {
        let s = |k: &str| f[k].as_str().map(String::from).ok_or_else(|| format!("the p00l module's registry fields: no {k}"));
        Ok(Self { pk: s("pk")?, kpk: s("kpk")?, ek_hash: s("ekHash")?, ek: s("ek")?, addr_hash: s("addrHash")?.parse().map_err(|_| "addrHash")?, short: s("short")? })
    }
}

/// The p00l key registration item the house executor takes (pools.js `registerKey`):
/// `{"v":1,"kind":"keyreg","message":{owner,pk,kpk,ekHash,nonce,deadline},"ek","sig"}`, the
/// owner's `P00lKey` signature over the SDK's typed data for the registry at `registry`.
pub fn item(owner: &Signer, chain_id: u64, registry: Address, f: &Fields, nonce: u64, deadline: u64) -> Result<String, String> {
    let message = ordered(&[
        ("owner", json!(owner.address().to_string())),
        ("pk", json!(f.pk)),
        ("kpk", json!(f.kpk)),
        ("ekHash", json!(f.ek_hash)),
        ("nonce", json!(nonce.to_string())),
        ("deadline", json!(deadline.to_string())),
    ]);
    let req = json!({"domain": {"chainId": chain_id, "verifyingContract": registry.to_string()}, "message": serde_json::from_str::<Value>(&message).map_err(|e| e.to_string())?});
    let d = p00r_sdk_wasm::api::signed("P00lKey", &req)?.digest();
    let sig = owner.sign_digest(d).map_err(|e| format!("signing: {e}"))?.to_hex();
    Ok(format!("{{\"v\":1,\"kind\":\"keyreg\",\"message\":{message},\"ek\":{},\"sig\":{}}}", json!(f.ek), json!(sig)))
}

/// `keyOf(owner)`: the address hash it receives at (zero: none), the block its key was
/// published in, and the registration's nonce.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyOf {
    pub addr_hash: B256,
    pub block: u64,
    pub nonce: u64,
}

fn word(r: &str, i: usize) -> Result<[u8; 32], String> {
    let h = r.trim_start_matches("0x");
    let w = h.get(64 * i..64 * (i + 1)).ok_or("the key registry's answer is short")?;
    let mut out = [0u8; 32];
    for (j, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&w[2 * j..2 * j + 2], 16).map_err(|_| "the key registry's answer is not hex")?;
    }
    Ok(out)
}

fn small(w: [u8; 32]) -> u64 {
    U256::from_be_bytes(w).saturating_to()
}

pub fn key_of(rpc: &Rpc, registry: Address, owner: Address) -> Result<KeyOf, String> {
    let r = rpc.eth_call(&registry.to_string(), &format!("{KEY_OF}{:0>64}", hex::lower(owner.as_slice())))?;
    Ok(KeyOf { addr_hash: B256::from(word(&r, 0)?), block: small(word(&r, 1)?), nonce: small(word(&r, 2)?) })
}

/// `publishedAt(addrHash)`: the block the address's key was published in, 0 if it is not.
pub fn published_at(rpc: &Rpc, registry: Address, addr_hash: B256) -> Result<u64, String> {
    let r = rpc.eth_call(&registry.to_string(), &format!("{PUBLISHED_AT}{}", hex::lower(addr_hash.as_slice())))?;
    Ok(small(word(&r, 0)?))
}

mod hex {
    pub fn lower(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}

/// The key registry the site names: config.json's `keyRegistry`, else the p00rnames registry's
/// `keyRegistry()`.
pub fn registry(rpc: &Rpc, cfg: &Config) -> Result<Address, String> {
    if let Some(s) = cfg.raw["keyRegistry"].as_str().filter(|s| !s.is_empty()) {
        return s.parse().map_err(|_| "config.json keyRegistry: not an address".to_string());
    }
    if let Ok(nc) = crate::name::NamesCfg::parse(cfg) {
        return names_key_registry(rpc, nc.registry);
    }
    Err("the key registry is not in this build (config.json has no keyRegistry)".into())
}

/// The key registry a p00rnames registry checks claims against (`keyRegistry()`).
pub fn names_key_registry(rpc: &Rpc, names: Address) -> Result<Address, String> {
    let w = word(&rpc.eth_call(&names.to_string(), NAMES_KEY_REGISTRY)?, 0)?;
    Ok(Address::from_slice(&w[12..]))
}

/// Where the words' p00l key stands in the registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub registry: Address,
    pub owner: Address,
    pub short: String,
    pub addr_hash: B256,
    /// `keyOf(owner)`.
    pub key_of: KeyOf,
    /// `publishedAt(addrHash)`: 0 when the key is not published.
    pub published_at: u64,
}

impl Status {
    pub fn read(rpc: &Rpc, registry: Address, owner: Address, f: &Fields) -> Result<Self, String> {
        Ok(Self { registry, owner, short: f.short.clone(), addr_hash: f.addr_hash, key_of: key_of(rpc, registry, owner)?, published_at: published_at(rpc, registry, f.addr_hash)? })
    }

    /// The owner already receives at this short address (nothing to send).
    pub fn registered(&self) -> bool {
        self.key_of.addr_hash == self.addr_hash
    }

    /// The address's key is published (a name claim with this address may go ahead).
    pub fn published(&self) -> bool {
        self.published_at != 0
    }

    pub fn line(&self) -> String {
        if self.registered() {
            format!(
                "already published: {} receives at your short p00l address (registration {}, key published in block {})",
                self.owner, self.key_of.nonce, self.key_of.block
            )
        } else if self.published() {
            format!("your p00l key is published (block {}), but {} is not registered to it{}", self.published_at, self.owner, self.other())
        } else {
            format!("not published: the key registry {} has no key for your short p00l address, and {} is not registered to it{}", self.registry, self.owner, self.other())
        }
    }

    fn other(&self) -> &'static str {
        if self.key_of.addr_hash == B256::ZERO { "" } else { " (it receives at another p00l address)" }
    }

    pub fn to_json(&self) -> Value {
        json!({"registry": self.registry.to_string(), "owner": self.owner.to_string(), "index": REG_INDEX, "short": self.short, "addrHash": self.addr_hash.to_string(),
            "registered": self.registered(), "published": self.published(), "publishedAt": self.published_at,
            "keyOf": {"addrHash": self.key_of.addr_hash.to_string(), "block": self.key_of.block, "nonce": self.key_of.nonce}})
    }
}

/// How the item reaches the house executor: sealed to its published key when config.json has
/// one (the tab's transport), else as JSON.
pub struct Sender<'a> {
    t: &'a dyn Transport,
    sealed: Option<Executor<'a>>,
    /// Status polls: every `poll`, at most `limit` (the executor's), then `keyOf` every `poll`
    /// up to `reads` times (pools.js: 2 s, 30 times).
    pub poll: Duration,
    pub limit: Duration,
    pub reads: u32,
}

impl<'a> Sender<'a> {
    pub fn new(t: &'a dyn Transport, cfg: &Config) -> Result<Self, String> {
        let sealed = match BridgeCfg::parse(cfg) {
            Ok(c) if c.seal_key.is_some() => Some(Executor::new(t, &c)?),
            _ => None,
        };
        Ok(Self { t, sealed, poll: Duration::from_secs(2), limit: Duration::from_secs(120), reads: 30 })
    }

    pub fn sealed(&self) -> bool {
        self.sealed.is_some()
    }

    /// Sends the item and waits until the executor has it mined (or refuses it).
    fn send(&mut self, item: &str, out: &dyn Fn(&str)) -> Result<Value, String> {
        if let Some(x) = &mut self.sealed {
            x.poll = self.poll;
            x.limit = self.limit;
            let (id, _) = x.send(item, "keyreg")?;
            out(&format!("keyreg: sent to the house executor, sealed to its key {} (id {id})", x.key_id));
            return x.settle(&id, "keyreg", out);
        }
        let r = self.t.post(crate::name::INTENT_PATH, "application/json", item.as_bytes()).map_err(|e| format!("the executor did not answer the keyreg: {e}"))?;
        let j = r.json().unwrap_or(json!({}));
        let id = match j["id"].as_str() {
            Some(id) if (200..300).contains(&r.status) && !id.is_empty() => clean(id),
            _ => return Err(format!("the executor refused the keyreg: {}", j["error"].as_str().map(clean).unwrap_or_else(|| r.status.to_string()))),
        };
        out(&format!("keyreg: sent to the house executor (id {id})"));
        let t0 = std::time::Instant::now();
        loop {
            let s = self.t.get(&format!("{}/{id}", crate::name::INTENT_PATH))?.json().unwrap_or(json!({}));
            match s["state"].as_str() {
                Some("mined") => return Ok(s),
                Some("refused") => return Err(crate::escrow::refusal("keyreg", &s)),
                _ if t0.elapsed() > self.limit => return Err(format!("the keyreg is still {} after {} s", s["state"].as_str().map(clean).unwrap_or_default(), self.limit.as_secs())),
                _ => std::thread::sleep(self.poll),
            }
        }
    }
}

/// What `register` did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The registry already named the address: nothing signed or sent.
    Already(Status),
    /// Sent and read back: the transaction and the status after it.
    Registered { tx: String, status: Status },
}

/// `pool register`: reads the registry; unless the owner already receives at the address, signs
/// the `P00lKey` registration (nonce: the stored one plus 1; deadline: the chain's time plus
/// 30 min), has the house executor send it, and reads `keyOf` until it shows.
pub fn register(rpc: &Rpc, s: &mut Sender, chain_id: u64, registry: Address, owner: &Signer, f: &Fields, out: &dyn Fn(&str)) -> Result<Outcome, String> {
    let st = Status::read(rpc, registry, owner.address(), f)?;
    if st.registered() {
        return Ok(Outcome::Already(st));
    }
    let nonce = st.key_of.nonce + 1;
    let body = item(owner, chain_id, registry, f, nonce, rpc.now()? + DEADLINE_S)?;
    out(&format!("signed by {} (a key of your words at index {REG_INDEX}, not your trip key): P00lKey, registration {nonce}", owner.address()));
    let r = s.send(&body, out)?;
    let tx = r["tx"].as_str().map(clean).unwrap_or_default();
    for i in 0..s.reads.max(1) {
        let now = Status::read(rpc, registry, owner.address(), f)?;
        if now.registered() {
            return Ok(Outcome::Registered { tx, status: now });
        }
        if i + 1 < s.reads {
            std::thread::sleep(s.poll);
        }
    }
    Err(format!("the registration was sent ({tx}), but the key registry does not show it yet: read again later with p00r pool register --check"))
}

/// A name claim's p00l address must have its key published (the registry's `KeyNotPublished`,
/// the executor's `key_not_published`). `publish`: `--register` given, or the question answered
/// yes. Ok(true): publish first; Ok(false): nothing to do; Err: the explanation.
pub fn name_gate(published: bool, publish: bool) -> Result<bool, String> {
    if published {
        return Ok(false);
    }
    if publish {
        return Ok(true);
    }
    Err("not claimed: your short p00l address's key is not published in the key registry yet, and the registry refuses a name for an address whose key is not published (key_not_published). Publish it first: p00r pool register (free; the house executor sends it), then claim again; or claim with --register to do both".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selectors() {
        let sel = |s: &str| p00r_sdk_wasm::api::keccak(&format!("0x{}", hex::lower(s.as_bytes()))).unwrap()[..10].to_string();
        assert_eq!(sel("keyOf(address)"), KEY_OF);
        assert_eq!(sel("publishedAt(bytes32)"), PUBLISHED_AT);
        assert_eq!(sel("keyRegistry()"), NAMES_KEY_REGISTRY);
    }

    #[test]
    fn keyof_words_decode() {
        let r = format!("0x{}{:064x}{:064x}", "ab".repeat(32), 1234, 7);
        let mut words = vec![];
        for i in 0..3 {
            words.push(word(&r, i).unwrap());
        }
        assert_eq!(B256::from(words[0]), B256::repeat_byte(0xab));
        assert_eq!((small(words[1]), small(words[2])), (1234, 7));
        assert!(word("0x00", 0).is_err());
    }

    #[test]
    fn the_name_gate() {
        assert_eq!(name_gate(true, false), Ok(false));
        assert_eq!(name_gate(true, true), Ok(false));
        assert_eq!(name_gate(false, true), Ok(true));
        let e = name_gate(false, false).unwrap_err();
        assert!(e.contains("p00r pool register") && e.contains("--register"), "{e}");
    }

    #[test]
    fn status_lines() {
        let f = Fields { pk: String::new(), kpk: String::new(), ek_hash: String::new(), ek: String::new(), addr_hash: B256::repeat_byte(5), short: "p00rpool1x".into() };
        let mut s = Status { registry: Address::repeat_byte(1), owner: Address::repeat_byte(2), short: f.short.clone(), addr_hash: f.addr_hash, key_of: KeyOf::default(), published_at: 0 };
        assert!(!s.registered() && !s.published() && s.line().starts_with("not published"));
        s.published_at = 9;
        assert!(s.published() && !s.registered());
        s.key_of = KeyOf { addr_hash: B256::repeat_byte(5), block: 9, nonce: 1 };
        assert!(s.registered() && s.line().starts_with("already published"));
        assert_eq!(s.to_json()["registered"], json!(true));
    }
}
