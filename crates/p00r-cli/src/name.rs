//! p00rnames from the command line (an internal record; private testnet, unaudited):
//! `name show`, `name claim`, `name renew`, `name release`, `name transfer`, `name set`, `name key`,
//! `name delegate`, `name receive-address` and `pay NAME`.
//!
//! - **The owner key** of every name is `m/44'/60'/0'/0/2` of the words ([`OWNER_INDEX`]): not the
//!   trip key (index 0), not the key that registered the short p00l address (index 1). It signs the
//!   registry's EIP-712 `Claim` (and later intents); the house executor sends them (intent kind
//!   `name`, `POST /intent/v1/intent`), and the gate's voucher, bound to the invite code's keyed
//!   tag, is signed there. The invite code goes to the executor and no further.
//! - **Paying a name** asks the house's resolver (`POST /names/v1/resolve`, op `pay`) and checks
//!   its answer against the chain before anything is sent: the name is unexpired and the record's
//!   p00l address hash is the resolver's. The key for that hash comes from the key registry, as for
//!   a short address; the payment is an ordinary p00l transfer.
//! - **One-time 0x addresses** (`name delegate`, then `name receive-address`): the owner key
//!   signs a delegation to the resolver of the name's full p00l address, a per-name receive seed and
//!   the recovery branch's public key (`m/44'/60'/0'/1`). The resolver can then make template notes
//!   to the owner and hand out fresh one-time receivers; it can never spend (no spending key, no
//!   private recovery key).

use crate::pool::ordered;
use crate::site::{Config, Rpc, clean};
use crate::transport::Transport;
use p00r_sdk::key::{DigestSigner, Signer};
use p00r_sdk::{Address, B256, U256};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const INTENT_PATH: &str = "/intent/v1/intent";
pub const RESOLVE_PATH: &str = "/names/v1/resolve";
/// The owner key of p00rnames: `m/44'/60'/0'/0/2` of the words.
pub const OWNER_INDEX: u32 = 2;
/// The sweep fee asked of the resolver by default (design Q5).
pub const DEFAULT_FEE_BPS: u16 = 25;

/// `recordOf(bytes32)`, `ownerOf(bytes32)`; `RecordSet(bytes32,uint32,bytes32,address,bytes,bytes)`.
const RECORD_OF: &str = "0xd1c60a3a";
const OWNER_OF: &str = "0x7dd56411";
const RECORD_SET: &str = "0x472e51c8a571057bcb2ad0a73cdcb45a40678fddf34a87ce65ade8da6dd3d6a0";

/// config.json's `names`: `{"registry": "0x…", "endings": ["p00r", …]}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamesCfg {
    pub chain_id: u64,
    pub registry: Address,
    pub endings: Vec<String>,
    /// config.json's `logChunk`: the most blocks one `eth_getLogs` asks for (the `Transferred`
    /// read of a name whose record had intents after it was set).
    pub log_chunk: u64,
}

impl NamesCfg {
    pub fn parse(cfg: &Config) -> Result<Self, String> {
        let n = &cfg.raw["names"];
        let registry = n["registry"].as_str().filter(|s| !s.is_empty()).ok_or("p00rnames are not in this build (config.json has no names.registry)")?;
        let registry: Address = registry.parse().map_err(|_| "config.json names.registry: not an address".to_string())?;
        let endings = n["endings"].as_array().map(|a| a.iter().filter_map(|e| e.as_str().map(|s| s.to_ascii_lowercase())).collect()).unwrap_or_else(|| vec!["p00r".into()]);
        let log_chunk = cfg.raw["logChunk"].as_u64().filter(|c| *c > 0).unwrap_or(5000);
        Ok(Self { chain_id: cfg.chain_id, registry, endings, log_chunk })
    }
}

/// What a payer is told about a name that changed owner after its records were set (the
/// founder's decision of 2026-12-09; names.js `OWNER_CHANGED`, word for word).
pub const OWNER_CHANGED: &str = "changed owner and has no payment address yet; nothing sent";

/// The new owner's next step after a transfer (names.js `SET_RECORDS`, word for word).
pub const SET_RECORDS: &str = "set your payment records";

/// `name show`'s next step for a name with no payment address: the command.
pub fn set_records_hint(name: &str) -> String {
    format!("{SET_RECORDS}: p00r name set {name} p00l mine (and zcash mine, if you take Zcash)")
}

/// The label of a name as typed: lower-cased ASCII, a known ending stripped (`alice.p00r`).
/// Non-ASCII is refused here: this build has no ENSIP-15 normalizer.
pub fn label_of(name: &str, endings: &[String]) -> Result<String, String> {
    let n = name.trim();
    if n.is_empty() {
        return Err("no name: type one such as alice.p00r".into());
    }
    if !n.is_ascii() {
        return Err(format!("{}: a name in ASCII letters, digits and hyphens (this build has no Unicode normalizer)", clean(n)));
    }
    let n = n.to_ascii_lowercase();
    let label = match n.rsplit_once('.') {
        Some((l, e)) if endings.iter().any(|x| x == e) => l.to_string(),
        Some((_, e)) => return Err(format!("{}: unknown ending .{e} (known: {})", clean(&n), endings.iter().map(|e| format!(".{e}")).collect::<Vec<_>>().join(", "))),
        None => n,
    };
    p00r_sdk::names::labelhash(&label).map_err(|e| format!("{label}: refused by the registry's filter ({e:?})"))?;
    Ok(label)
}

/// What the house's gate vouches for a claim in the proof of concept (crates/p00r-worker/src/
/// names.rs `vouchable`): `[a-z0-9-]`, 3 to 63 bytes, no hyphen first or last, no `--` at bytes
/// 3-4. Said before anything is signed or sent, in the web app's words (web/app/names.js
/// `claimable`; both are held to p00r-sdk's tests/vectors/names-labels-v1.json).
pub fn claimable(label: &str) -> Result<(), String> {
    let b = label.as_bytes();
    if !(3..=p00r_sdk::names::MAX_LABEL).contains(&b.len()) {
        return Err(format!("{}: a name you claim here has 3 to 63 characters", clean(label)));
    }
    if !b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-') {
        return Err(format!("{}: a name you claim here has only the letters a to z, the digits 0 to 9 and hyphens", clean(label)));
    }
    if b[0] == b'-' || b[b.len() - 1] == b'-' {
        return Err(format!("{label}: a name you claim here neither starts nor ends with a hyphen"));
    }
    if b.len() >= 4 && &b[2..4] == b"--" {
        return Err(format!("{label}: no \"--\" as the 3rd and 4th characters (kept for encoded names)"));
    }
    Ok(())
}

/// The executor's refusals of a name intent, in the web app's words (web/app/names.js
/// `NAME_REFUSED`; a test reads that file and holds the two to the same text).
pub const REFUSED: &[(&str, &str)] = &[
    ("nonce_used", "That intent's nonce is spent: the record moved on. Read the name again and press again."),
    ("nonce_gap", "The registry takes exactly the record's next nonce, and another intent for this name is ahead of this one. Read the name again, wait for the other to land, and press again."),
    ("wrong_generation", "Signed under an earlier claim of this label (its generation moved on): the name was released or claimed again. Read it again."),
    ("not_active", "The name is not active (never claimed, expired, or released; a renewal has 30 days of grace)."),
    ("not_owner", "Your name key is not this name's owner."),
    ("taken", "Someone holds this name."),
    ("reserved", "This label is reserved by the registry."),
    ("reserved_for_ens", "During the sunrise this label is held for the holder of the same .eth name: they claim it with the sunrise."),
    ("not_sunrise", "The sunrise is over: claim the name the usual way."),
    ("not_ens_owner", "The signature is not from the holder of the .eth name (as the registry's ENS source reads it)."),
    ("outside_window", "A deadline is too near or too far: sign again (the holder's signature too, for a sunrise)."),
    ("no_code", "A claim needs your invite code."),
    ("invite_used", "This invite code already claimed a name: one name per invite code."),
    ("label_locked", "The gate vouched this label for another code in the last 24 hours. Try again later or pick another label."),
    ("label_not_vouched", "The gate does not vouch for this label (too short, or not a plain label). Pick another."),
    ("label_lookalike", "This label reads like a name someone holds (a digit for a letter, rn for m, vv for w): pick another."),
    ("key_not_published", "Your p00l key is not published in the key registry yet: a name points at a published short p00l address. Publish it first, then claim."),
    ("not_our_gate", "This executor is not the registry's gate: claims go through another house."),
    ("bad_signature", "The executor could not check the signature. Start again (reload the page, or run the command again)."),
    ("bad_label", "The registry's filter refuses this label."),
    ("bad_message", "The executor could not read the intent. Start again (reload the page, or run the command again)."),
    ("bad_code", "The executor did not accept that code: use the invite code from your invitation."),
    ("unsupported_kind", "This house does not take names yet."),
    ("chain_unavailable", "The executor could not read the chain just now. Press again in a minute."),
    ("rate_limited", "Too many requests just now: wait a minute and press again."),
];

/// An executor refusal code in words, with the code (`words (code)`); an unknown code as it is.
pub fn refusal(code: &str) -> String {
    match REFUSED.iter().find(|(c, _)| *c == code) {
        Some((c, w)) => format!("{w} ({c})"),
        None => clean(code),
    }
}

/// A name's record as `recordOf` returns it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Record {
    pub owner: Address,
    pub expires: u64,
    pub nonce: u32,
    pub p00l_addr_hash: B256,
    pub evm_opt_in: Address,
    pub updated_block: u64,
    /// How many claims the label has had (the owner intents name it; audit N-04).
    pub generation: u32,
    pub ext_hash: B256,
}

fn words(hex: &str) -> Result<Vec<[u8; 32]>, String> {
    let h = hex.trim_start_matches("0x");
    if h.len() % 64 != 0 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("the registry's answer is not ABI words".into());
    }
    Ok((0..h.len() / 64)
        .map(|i| {
            let mut w = [0u8; 32];
            for (j, b) in w.iter_mut().enumerate() {
                *b = u8::from_str_radix(&h[i * 64 + 2 * j..i * 64 + 2 * j + 2], 16).unwrap();
            }
            w
        })
        .collect())
}

fn addr_of(w: &[u8; 32]) -> Address {
    Address::from_slice(&w[12..])
}

fn u64_of(w: &[u8; 32]) -> u64 {
    U256::from_be_bytes(*w).saturating_to()
}

impl Record {
    pub fn decode(hex: &str) -> Result<Self, String> {
        let w = words(hex)?;
        if w.len() != 8 {
            return Err("the registry's record has 8 fields".into());
        }
        Ok(Self {
            owner: addr_of(&w[0]),
            expires: u64_of(&w[1]),
            nonce: u64_of(&w[2]) as u32,
            p00l_addr_hash: B256::from(w[3]),
            evm_opt_in: addr_of(&w[4]),
            updated_block: u64_of(&w[5]),
            generation: u64_of(&w[6]) as u32,
            ext_hash: B256::from(w[7]),
        })
    }
}

/// `recordOf(lh)` and whether the name is unexpired (`ownerOf(lh) != 0`), at the latest block.
pub fn record(rpc: &Rpc, registry: Address, lh: B256) -> Result<(Record, bool), String> {
    record_with(lh, |data| rpc.eth_call(&registry.to_string(), data))
}

/// [`record`] read at one block taken once (`eth_blockNumber`), and that block: every read that
/// decides whether the values are void ([`records_void`]) is made at it (audit-fable F-NAMES-02).
pub fn record_pinned(rpc: &Rpc, registry: Address, lh: B256) -> Result<(Record, bool, u64), String> {
    let at = rpc.block_number()?;
    let (rec, live) = record_with(lh, |data| rpc.eth_call_at(&registry.to_string(), data, at))?;
    Ok((rec, live, at))
}

fn record_with(lh: B256, call: impl Fn(&str) -> Result<String, String>) -> Result<(Record, bool), String> {
    let lhx = lh.to_string();
    let rec = Record::decode(&call(&format!("{RECORD_OF}{}", lhx.trim_start_matches("0x")))?)?;
    let o = words(&call(&format!("{OWNER_OF}{}", lhx.trim_start_matches("0x")))?)?;
    Ok((rec, o.first().is_some_and(|w| addr_of(w) != Address::ZERO)))
}

/// The `zcashShielded` and `resolverRef` of `lh`'s `RecordSet` in `block` (the record keeps their
/// hash only).
pub fn record_set(rpc: &Rpc, registry: Address, lh: B256, block: u64) -> Result<(Vec<u8>, Vec<u8>), String> {
    set_of(rpc, registry, lh, block)?.map(|(z, r, _)| (z, r)).ok_or_else(|| "the record's RecordSet event is not in its block".to_string())
}

/// The last `RecordSet` of `lh` in `block`: `(zcashShielded, resolverRef, nonce)`, or `None`.
pub fn set_of(rpc: &Rpc, registry: Address, lh: B256, block: u64) -> Result<Option<(Vec<u8>, Vec<u8>, u32)>, String> {
    let logs = rpc.get_logs(&json!({"address": registry.to_string(), "topics": [RECORD_SET, lh.to_string()]}), block, block)?;
    let Some(l) = logs.last() else { return Ok(None) };
    let w = words(l["data"].as_str().unwrap_or(""))?;
    let bytes_at = |off: u64| -> Result<Vec<u8>, String> {
        let i = (off / 32) as usize;
        let n = u64_of(w.get(i).ok_or("short event")?) as usize;
        let flat: Vec<u8> = w[i + 1..].iter().flatten().copied().collect();
        flat.get(..n).map(|s| s.to_vec()).ok_or_else(|| "short event".to_string())
    };
    if w.len() < 5 {
        return Err("short event".into());
    }
    Ok(Some((bytes_at(u64_of(&w[3]))?, bytes_at(u64_of(&w[4]))?, u64_of(&w[0]) as u32)))
}

/// The logs at `registry` with exactly `topics` over blocks `from..=to`, `chunk` blocks a request.
fn range_logs(rpc: &Rpc, registry: Address, topics: &[B256], from: u64, to: u64, chunk: u64) -> Result<Vec<p00r_sdk::resolve::Log>, String> {
    let f = json!({"address": registry.to_string(), "topics": topics.iter().map(|t| t.to_string()).collect::<Vec<_>>()});
    let mut out = vec![];
    let mut a = from;
    while a <= to {
        let b = to.min(a.saturating_add(chunk.max(1) - 1));
        for l in rpc.get_logs(&f, a, b)? {
            out.push(kit_log(&l)?);
        }
        a = b + 1;
    }
    Ok(out)
}

/// The `Renewed` logs of `lh` from block `from` to block `to` (the block the record was read at),
/// `chunk` blocks a request: the evidence [`records_void`] needs.
pub fn renewal_logs(rpc: &Rpc, registry: Address, lh: B256, from: u64, to: u64, chunk: u64) -> Result<Vec<p00r_sdk::resolve::Log>, String> {
    range_logs(rpc, registry, &[p00r_sdk::resolve::renewed_topic(), lh], from, to, chunk)
}

fn kit_log(l: &Value) -> Result<p00r_sdk::resolve::Log, String> {
    let topics = l["topics"].as_array().ok_or("log: topics")?.iter().map(|t| t.as_str().and_then(|s| s.parse().ok()).ok_or("log: topic")).collect::<Result<Vec<B256>, _>>()?;
    Ok(p00r_sdk::resolve::Log { topics, data: unhex(l["data"].as_str().ok_or("log: data")?)? })
}

/// Whether `lh`'s record values are void: set before the name's latest transfer, so the previous
/// owner's (the founder's decision of 2026-12-09), or not shown to be otherwise. The rule is
/// p00r-sdk's [`p00r_sdk::resolve::void_by_renewals`], with positive evidence (audit-fable
/// F-NAMES-02): the `RecordSet` at `updatedBlock` gives the nonce the values were set at; when
/// that is the record's nonce nothing followed (one bounded read); else every nonce after it must
/// be found as a `Renewed` of the label between `updatedBlock` and `at`, the block the record was
/// read at ([`record_pinned`]). A missing `RecordSet`, a transfer, or a log not answered voids.
/// Also returns the event's `(zcashShielded, resolverRef)` (empty when it was not found).
pub fn records_void(rpc: &Rpc, nc: &NamesCfg, lh: B256, rec: &Record, at: u64) -> Result<(Vec<u8>, Vec<u8>, bool), String> {
    let set = if rec.updated_block <= at { set_of(rpc, nc.registry, lh, rec.updated_block)? } else { None };
    let set_nonce = set.as_ref().map(|s| s.2);
    let (z, r) = set.map(|s| (s.0, s.1)).unwrap_or_default();
    if set_nonce == Some(rec.nonce) {
        return Ok((z, r, false));
    }
    let logs = if set_nonce.is_some() { renewal_logs(rpc, nc.registry, lh, rec.updated_block, at, nc.log_chunk)? } else { vec![] };
    Ok((z, r, p00r_sdk::resolve::void_by_renewals(lh, set_nonce, rec.nonce, &logs)))
}

/// Whether a record points at nothing a payer could pay (no p00l address, no Zcash address or
/// resolver reference, no public 0x).
pub fn is_empty(rec: &Record) -> bool {
    rec.p00l_addr_hash == B256::ZERO && rec.ext_hash == B256::ZERO && rec.evm_opt_in == Address::ZERO
}

/// `name show`: what the chain says of a name (no resolver, no words). `recordsVoid`: its values
/// were set before its latest transfer (they are the previous owner's: nothing pays them);
/// `payable`: active, with values of its owner's; `next`: what its owner does next when it has
/// no payment address.
pub fn show(rpc: &Rpc, nc: &NamesCfg, name: &str) -> Result<Value, String> {
    let label = label_of(name, &nc.endings)?;
    let lh = p00r_sdk::names::labelhash(&label).map_err(|e| format!("{e:?}"))?;
    let (rec, live, at) = record_pinned(rpc, nc.registry, lh)?;
    if rec.owner == Address::ZERO {
        return Ok(json!({"label": label, "labelhash": lh.to_string(), "claimed": false}));
    }
    let (z, r, void) = records_void(rpc, nc, lh, &rec, at)?;
    let checked = p00r_sdk::names::ext_hash(&z, &r) == rec.ext_hash;
    if rec.ext_hash != B256::ZERO && !checked {
        return Err("the record's RecordSet event is not in its block, or does not hash to its extHash (a lying RPC?)".into());
    }
    let main_end = nc.endings.first().cloned().unwrap_or_else(|| "p00r".into());
    let next = (void || is_empty(&rec)).then(|| set_records_hint(&format!("{label}.{main_end}")));
    // Void values are the previous owner's: never printed as the record's (audit-fable
    // F-NAMES-01), so a script reading this JSON cannot take them for the name's.
    let shown = |v: Value| if void { Value::Null } else { v };
    Ok(json!({
        "label": label, "labelhash": lh.to_string(), "claimed": true, "active": live, "owner": rec.owner.to_string(), "expires": rec.expires, "nonce": rec.nonce, "generation": rec.generation,
        "p00lAddrHash": shown(json!(rec.p00l_addr_hash.to_string())), "evmOptIn": shown(json!(rec.evm_opt_in.to_string())),
        "zcashShielded": shown(json!(String::from_utf8_lossy(&z))), "resolverRef": shown(json!(String::from_utf8_lossy(&r))), "updatedBlock": rec.updated_block, "eventChecked": checked,
        "recordsVoid": void, "payable": live && !void && !is_empty(&rec), "next": next,
    }))
}

/// The SDK resolver kit's JSON-RPC methods over this CLI's transport (log ranges in `logChunk`).
struct KitRpc<'a, 'b>(&'a Rpc<'b>, u64);

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    let h = s.trim_start_matches("0x");
    if h.len() % 2 != 0 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("not hex".into());
    }
    Ok((0..h.len() / 2).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()).collect())
}

impl p00r_sdk::resolve::NamesRpc for KitRpc<'_, '_> {
    fn block_number(&self) -> Result<u64, String> {
        self.0.block_number()
    }

    fn eth_call(&self, to: Address, data: &[u8], block: u64) -> Result<Vec<u8>, String> {
        unhex(&self.0.eth_call_at(&to.to_string(), &hex(data), block)?)
    }

    fn get_logs(&self, address: Address, topics: &[B256], from: u64, to: u64) -> Result<Vec<p00r_sdk::resolve::Log>, String> {
        range_logs(self.0, address, topics, from, to, self.1)
    }
}

/// `name resolve`: the SDK resolver kit's answer (what a wallet would pay), every revealed value
/// checked against the record's extHash; `pay` is the kit's default choice (p00l > shielded >
/// transparent > EVM). `ownerChanged`: the name changed owner after its record was set, so it has
/// no payment address yet (every value void, `pay` null).
pub fn resolve_name(rpc: &Rpc, nc: &NamesCfg, name: &str) -> Result<Value, String> {
    use p00r_sdk::resolve::{DEFAULT_PRIORITY, Resolver};
    let r = Resolver::new(nc.registry, nc.endings.clone()).resolve(&KitRpc(rpc, nc.log_chunk), name).map_err(|e| format!("{}: {e}", e.code()))?;
    let pay = r.pay_to(&DEFAULT_PRIORITY, &[]).map(|c| json!({"target": c.target.as_str(), "value": c.value, "public": c.public, "skippedPrivate": c.skipped_private}));
    Ok(json!({
        "label": r.label, "labelhash": r.labelhash.to_string(), "owner": r.owner.to_string(), "expires": r.expires,
        "p00l": r.p00l.map(|h| h.to_string()), "zcashShielded": r.zcash_shielded, "zcashTransparent": r.zcash_transparent,
        "evm": r.evm.map(|a| a.to_string()), "contenthash": r.contenthash.as_deref().map(hex), "resolverUrl": r.resolver_url,
        "warnings": r.warnings.iter().map(|w| w.code()).collect::<Vec<_>>(), "pay": pay, "ownerChanged": r.owner_changed(),
    }))
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(2 + 2 * b.len());
    s.push_str("0x");
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

/// The executor's `name` intent for a claim: the owner key's `Claim` signature, the code
/// alongside (the executor keeps only its keyed tag).
#[allow(clippy::too_many_arguments)]
pub fn claim_body(owner: &Signer, nc: &NamesCfg, label: &str, p00l_addr_hash: B256, zcash: &[u8], nonce: u32, deadline: u64, code: Option<&str>) -> Result<String, String> {
    let lh = p00r_sdk::names::labelhash(label).map_err(|e| format!("{e:?}"))?;
    let ext = p00r_sdk::names::ext_hash(zcash, b"");
    let d = p00r_sdk::names::Names::new(nc.chain_id, nc.registry).claim_digest(lh, owner.address(), p00l_addr_hash, ext, Address::ZERO, nonce, deadline);
    let sig = owner.sign_digest(d).map_err(|e| format!("signing: {e:?}"))?;
    let message = json!({"label": label, "owner": owner.address().to_string(), "p00lAddrHash": p00l_addr_hash.to_string(), "zcashShielded": hex(zcash), "resolverRef": "0x",
        "evmOptIn": Address::ZERO.to_string(), "nonce": nonce.to_string(), "deadline": deadline.to_string()});
    let mut pairs = vec![("v", json!(1)), ("kind", json!("name")), ("op", json!("claim")), ("message", message), ("sig", json!(hex(sig.as_bytes())))];
    if let Some(c) = code {
        pairs.push(("code", json!(c)));
    }
    Ok(ordered(&pairs))
}

/// The executor's `name` intent for an owner's `renew` or `release` of `label`, under the
/// record's `generation` (N-04) and its next nonce (N-01): the web app's body (names.js
/// `ownerItem`) and names-v1.json's, field for field.
pub fn owner_body(owner: &Signer, nc: &NamesCfg, op: &str, label: &str, generation: u32, nonce: u32, deadline: u64) -> Result<String, String> {
    let lh = p00r_sdk::names::labelhash(label).map_err(|e| format!("{e:?}"))?;
    let n = p00r_sdk::names::Names::new(nc.chain_id, nc.registry);
    let d = match op {
        "renew" => n.renew_digest(lh, generation, nonce, deadline),
        "release" => n.release_digest(lh, generation, nonce, deadline),
        _ => return Err(format!("not an owner intent here: {}", clean(op))),
    };
    let sig = owner.sign_digest(d).map_err(|e| format!("signing: {e:?}"))?;
    let message = json!({"label": label, "generation": generation.to_string(), "nonce": nonce.to_string(), "deadline": deadline.to_string()});
    Ok(ordered(&[("v", json!(1)), ("kind", json!("name")), ("op", json!(op)), ("message", message), ("sig", json!(hex(sig.as_bytes())))]))
}

/// The executor's `name` intent for an owner's `transfer` of `label` to `new_owner` (another
/// name key), under the record's generation and next nonce: names.js `ownerItem` and
/// names-v1.json's body.
pub fn transfer_body(owner: &Signer, nc: &NamesCfg, label: &str, new_owner: Address, generation: u32, nonce: u32, deadline: u64) -> Result<String, String> {
    let lh = p00r_sdk::names::labelhash(label).map_err(|e| format!("{e:?}"))?;
    let d = p00r_sdk::names::Names::new(nc.chain_id, nc.registry).transfer_digest(lh, new_owner, generation, nonce, deadline);
    let sig = owner.sign_digest(d).map_err(|e| format!("signing: {e:?}"))?;
    let message = json!({"label": label, "newOwner": new_owner.to_string(), "generation": generation.to_string(), "nonce": nonce.to_string(), "deadline": deadline.to_string()});
    Ok(ordered(&[("v", json!(1)), ("kind", json!("name")), ("op", json!("transfer")), ("message", message), ("sig", json!(hex(sig.as_bytes())))]))
}

/// `name transfer`'s intent (the founder's decision of 2026-12-09): the transfer at the record's
/// nonce + 2, and `clearSig`, the owner's `Update` to empty fields at nonce + 1 (same generation and
/// deadline), which the executor sends first, so the name's payment records are cleared on chain
/// before it changes owner (names.js `transferItem`). `nonce`: the transfer's.
pub fn transfer_clear_body(owner: &Signer, nc: &NamesCfg, label: &str, new_owner: Address, generation: u32, nonce: u32, deadline: u64) -> Result<String, String> {
    if nonce < 2 {
        return Err("a transfer that clears is at nonce 2 at least".into());
    }
    let lh = p00r_sdk::names::labelhash(label).map_err(|e| format!("{e:?}"))?;
    let n = p00r_sdk::names::Names::new(nc.chain_id, nc.registry);
    let sig = owner.sign_digest(n.transfer_digest(lh, new_owner, generation, nonce, deadline)).map_err(|e| format!("signing: {e:?}"))?;
    let clear = owner.sign_digest(n.update_digest(lh, B256::ZERO, B256::ZERO, Address::ZERO, generation, nonce - 1, deadline)).map_err(|e| format!("signing: {e:?}"))?;
    let message = json!({"label": label, "newOwner": new_owner.to_string(), "generation": generation.to_string(), "nonce": nonce.to_string(), "deadline": deadline.to_string()});
    Ok(ordered(&[("v", json!(1)), ("kind", json!("name")), ("op", json!("transfer")), ("message", message), ("sig", json!(hex(sig.as_bytes()))), ("clearSig", json!(hex(clear.as_bytes())))]))
}

/// A record's writable fields, as an `Update` signs them: the p00l address hash, the shielded
/// Zcash address (text bytes), the `resolverRef` bytes (v1 entries) and the opt-in public 0x.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fields {
    pub p00l_addr_hash: B256,
    pub zcash_shielded: Vec<u8>,
    pub resolver_ref: Vec<u8>,
    pub evm_opt_in: Address,
}

/// The executor's `name` intent for an owner's `update` of `label` to `f`: names.js `ownerItem`
/// and names-v1.json's body.
pub fn update_body(owner: &Signer, nc: &NamesCfg, label: &str, f: &Fields, generation: u32, nonce: u32, deadline: u64) -> Result<String, String> {
    let lh = p00r_sdk::names::labelhash(label).map_err(|e| format!("{e:?}"))?;
    let ext = p00r_sdk::names::ext_hash(&f.zcash_shielded, &f.resolver_ref);
    let d = p00r_sdk::names::Names::new(nc.chain_id, nc.registry).update_digest(lh, f.p00l_addr_hash, ext, f.evm_opt_in, generation, nonce, deadline);
    let sig = owner.sign_digest(d).map_err(|e| format!("signing: {e:?}"))?;
    let message = json!({"label": label, "p00lAddrHash": f.p00l_addr_hash.to_string(), "zcashShielded": hex(&f.zcash_shielded), "resolverRef": hex(&f.resolver_ref),
        "evmOptIn": f.evm_opt_in.to_string(), "generation": generation.to_string(), "nonce": nonce.to_string(), "deadline": deadline.to_string()});
    Ok(ordered(&[("v", json!(1)), ("kind", json!("name")), ("op", json!("update")), ("message", message), ("sig", json!(hex(sig.as_bytes())))]))
}

/// The fields `name set` changes (names.js `RECORD_FIELDS`).
pub const SET_FIELDS: &[(&str, &str)] = &[
    ("p00l", "the short p00l address it points at (mine: yours; none: no p00l address)"),
    ("zcash", "a shielded Zcash address, unified or Sapling (mine: your address on our Zcash test chain)"),
    ("zcash-transparent", "a transparent Zcash address: PUBLIC, every payment to it is linked to the name"),
    ("evm", "a public 0x address: PUBLIC, every payment to it is linked to the name"),
    ("resolver", "the resolver's URL (https:// or an .onion)"),
];

/// What `name set` and the app's "update" make of a record: `cur` with `field` set to `value`
/// ("none" or "" clears it), and the line to show before signing when the change makes payments
/// public or moves them away (`None`: a plain change). `my_hash`: the visitor's own p00l address
/// hash, for "mine". The Zcash address must already be resolved from "mine" by the caller.
pub fn set_field(cur: &Fields, field: &str, value: &str, my_hash: Option<B256>) -> Result<(Fields, Option<String>), String> {
    use p00r_sdk::resolve::{ResolverRef, ZcashKind, zcash_kind};
    let v = value.trim();
    let none = v.is_empty() || v.eq_ignore_ascii_case("none");
    let mut f = cur.clone();
    let mut warn = None;
    let mut r = match ResolverRef::decode(&cur.resolver_ref) {
        Ok(r) => r,
        Err(e) if matches!(field, "zcash-transparent" | "resolver") => return Err(format!("the record's resolver reference does not read ({e:?}): set it whole with the SDK")),
        Err(_) => ResolverRef::default(),
    };
    match field {
        "p00l" => {
            if none {
                f.p00l_addr_hash = B256::ZERO;
                warn = Some("the name will point at no p00l address: nobody can pay it in the p00ls until you set one again".into());
            } else if v.eq_ignore_ascii_case("mine") {
                f.p00l_addr_hash = my_hash.ok_or("your p00l address is not known here")?;
            } else {
                let h: B256 = v.parse().map_err(|_| format!("{}: the p00l field takes mine, none or a p00l address hash (0x and 64 hex)", clean(v)))?;
                if Some(h) != my_hash {
                    warn = Some(format!("{h} is not your p00l address: payments to the name then go to whoever holds that address"));
                }
                f.p00l_addr_hash = h;
            }
        }
        "zcash" => {
            if none {
                f.zcash_shielded = vec![];
            } else {
                match zcash_kind(v) {
                    ZcashKind::Unified | ZcashKind::Sapling => {}
                    ZcashKind::Transparent => return Err(format!("{}: a transparent address; it goes in zcash-transparent, where it is public", clean(v))),
                    ZcashKind::Unknown => return Err(format!("{}: not a shielded Zcash address (utest1…, u1…, zs1…)", clean(v))),
                }
                if v.len() > p00r_sdk::names::MAX_ZCASH {
                    return Err(format!("a Zcash address of at most {} characters", p00r_sdk::names::MAX_ZCASH));
                }
                f.zcash_shielded = v.as_bytes().to_vec();
            }
        }
        "zcash-transparent" => {
            if none {
                r.zcash_transparent = None;
            } else {
                if zcash_kind(v) != ZcashKind::Transparent {
                    return Err(format!("{}: not a transparent Zcash address (t…, tm…, tex1…)", clean(v)));
                }
                r.zcash_transparent = Some(v.to_string());
                warn = Some(format!("{v} is PUBLIC: every payment to it can be seen and is linked to the name"));
            }
        }
        "evm" => {
            if none {
                f.evm_opt_in = Address::ZERO;
            } else {
                let a: Address = v.parse().map_err(|_| format!("{}: not a 0x address", clean(v)))?;
                if a == Address::ZERO {
                    return Err("the zero address: say none to clear it".into());
                }
                f.evm_opt_in = a;
                warn = Some(format!("{a} is PUBLIC: every payment to it can be seen and is linked to the name"));
            }
        }
        "resolver" => {
            if none {
                r.resolver_url = None;
            } else {
                let onion = v.strip_prefix("http://").is_some_and(|h| h.split(['/', ':']).next().is_some_and(|h| h.ends_with(".onion")));
                if !(v.starts_with("https://") || onion) || v.len() > 200 || v.chars().any(|c| c.is_whitespace() || c.is_control()) {
                    return Err(format!("{}: a resolver URL is https://… or http://….onion, at most 200 characters", clean(v)));
                }
                r.resolver_url = Some(v.to_string());
            }
        }
        _ => return Err(format!("{}: a field is one of {}", clean(field), SET_FIELDS.iter().map(|(k, _)| *k).collect::<Vec<_>>().join(", "))),
    }
    if matches!(field, "zcash-transparent" | "resolver") {
        f.resolver_ref = r.encode().map_err(|e| format!("{e:?}"))?;
    }
    if f == *cur {
        return Err(format!("{field}: the record already says that; nothing to change"));
    }
    Ok((f, warn))
}

/// The fields an update of the record starts from, and whether the record's values were void:
/// its stored ones and the `RecordSet` event's bytes, checked against its `extHash`; or, when the
/// values were set before the name's latest transfer ([`records_void`], the readers' rule), empty
/// fields, so the new owner never signs the previous owner's addresses again (audit-fable
/// F-NAMES-01; names.js `readFields` does the same).
/// `at`: the block the record was read at ([`record_pinned`]).
pub fn fields_of(rpc: &Rpc, nc: &NamesCfg, lh: B256, rec: &Record, at: u64) -> Result<(Fields, bool), String> {
    let (z, r, void) = records_void(rpc, nc, lh, rec, at)?;
    if void {
        return Ok((Fields::default(), true));
    }
    let (z, r) = if rec.ext_hash == B256::ZERO { (vec![], vec![]) } else { (z, r) };
    if p00r_sdk::names::ext_hash(&z, &r) != rec.ext_hash {
        return Err("the record's event does not hash to its extHash (a lying RPC?): not changed".into());
    }
    Ok((Fields { p00l_addr_hash: rec.p00l_addr_hash, zcash_shielded: z, resolver_ref: r, evm_opt_in: rec.evm_opt_in }, false))
}

/// What `name set` says before signing an update that starts from void values ([`fields_of`]).
pub const VOID_DROPPED: &str = "the records it holds were its previous owner's and are dropped: only what you set now is kept";

/// What a transfer must not go to: nobody, the name key itself, or another key of the same
/// words (the trip key, index 0, or the 0x for p00ls, index 1), which is not a name key.
pub fn check_new_owner(to: Address, me: Address, own: &[(u32, Address)]) -> Result<(), String> {
    if to == Address::ZERO {
        return Err("the zero address owns nothing: not sent".into());
    }
    if to == me {
        return Err(format!("{to} is your own name key already: not sent"));
    }
    if let Some((i, _)) = own.iter().find(|(_, a)| *a == to) {
        return Err(format!("{to} is your own key at index {i} of your words, not a name key: a name is held by index {OWNER_INDEX} (p00r name key prints it); not sent"));
    }
    Ok(())
}

/// The payer's note for a name with a digit next to a letter (names.js `LOOKALIKE_NOTE`, word for
/// word): informational, never a refusal.
pub const LOOKALIKE_NOTE: &str = "has a digit next to a letter: check it is the name you were given (0 and o, 1 and l, 3 and e, 5 and s, 8 and b look alike)";

pub fn lookalike_note(label: &str, name: &str) -> Option<String> {
    p00r_sdk::names::digits_next_to_letters(label).then(|| format!("{name} {LOOKALIKE_NOTE}"))
}

/// The per-name receive seed: `SHA-256("p00rnames/v1 receive seed" ‖ seed ‖ labelhash)`. The
/// resolver gets it to make template notes; it is not a spending key.
pub fn receive_seed(seed: &[u8; 64], lh: B256) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"p00rnames/v1 receive seed");
    h.update(seed);
    h.update(lh.as_slice());
    h.finalize().into()
}

/// The delegation the resolver takes (`op: delegate`).
#[allow(clippy::too_many_arguments)]
pub fn delegate_body(owner: &Signer, nc: &NamesCfg, label: &str, address_v4: &str, seed: &[u8; 32], xpub: &[u8; 65], fee_bps: u16, deadline: u64) -> Result<String, String> {
    let lh = p00r_sdk::names::labelhash(label).map_err(|e| format!("{e:?}"))?;
    let d = p00r_sdk::names::delegate_digest(nc.chain_id, nc.registry, lh, address_v4, seed, xpub, fee_bps, deadline);
    let sig = owner.sign_digest(d).map_err(|e| format!("signing: {e:?}"))?;
    Ok(ordered(&[
        ("v", json!(1)),
        ("op", json!("delegate")),
        ("name", json!(label)),
        ("address", json!(address_v4)),
        ("seed", json!(hex(seed))),
        ("xpub", json!(hex(xpub))),
        ("feeBps", json!(fee_bps)),
        ("deadline", json!(deadline)),
        ("sig", json!(hex(sig.as_bytes()))),
    ]))
}

/// The resolver's answer, or its refusal.
pub fn resolve(t: &dyn Transport, body: &str) -> Result<Value, String> {
    let r = t.post(RESOLVE_PATH, "application/json", body.as_bytes()).map_err(|e| format!("the names resolver did not answer ({e})"))?;
    let j: Value = serde_json::from_slice(&r.body).unwrap_or(json!({}));
    if r.status == 200 && j["ok"] == json!(true) {
        return Ok(j);
    }
    Err(format!("the names resolver refused: {}", j["error"].as_str().map(clean).unwrap_or_else(|| r.status.to_string())))
}

pub fn pay_body(name: &str) -> String {
    ordered(&[("v", json!(1)), ("op", json!("pay")), ("name", json!(name))])
}

pub fn receive_body(name: &str) -> String {
    ordered(&[("v", json!(1)), ("op", json!("receive")), ("name", json!(name))])
}

/// `pay NAME`: the chain's record pays, and the resolver's answer, when the house runs one, is
/// checked against it. The resolver adds nothing a payment needs (the web app pays a name from
/// the record alone, pools.js), so `answer: None` (no resolver on this site) pays the same
/// address. Returns the record's p00l address hash (the key comes from the key registry next).
/// `void`: the record's values were set before the name's latest transfer ([`records_void`]), so
/// they are the previous owner's: nothing is sent (the founder's decision of 2026-12-09).
pub fn check_pay(answer: Option<&Value>, label: &str, rec: &Record, live: bool, void: bool) -> Result<B256, String> {
    if rec.owner == Address::ZERO {
        return Err(format!("{label} is not claimed: no one holds it on chain, so it points at no p00l address; not sent"));
    }
    if !live {
        return Err(format!("{label} is not an active name on chain (expired; its owner may renew it within 30 days): not sent"));
    }
    if void {
        return Err(format!("{label} {OWNER_CHANGED}"));
    }
    if let Some(answer) = answer {
        let said: B256 = answer["p00lAddrHash"].as_str().and_then(|s| s.parse().ok()).ok_or("the resolver's answer has no p00l address hash")?;
        if answer["label"].as_str() != Some(label) || said != rec.p00l_addr_hash {
            return Err("the resolver's answer is not the chain's record: not sent".into());
        }
        if answer["owner"].as_str().and_then(|s| s.parse::<Address>().ok()) != Some(rec.owner) {
            return Err("the resolver's answer names another owner than the chain: not sent".into());
        }
    }
    if rec.p00l_addr_hash == B256::ZERO {
        return Err(format!("{label} has no p00l address in its record (a name that changed owner has none until its new owner sets one): not sent"));
    }
    Ok(rec.p00l_addr_hash)
}

/// A one-time receiver as the resolver hands it out, checked: the address is the factory's
/// CREATE2 of the fields, and the ciphertext's hash is the one bound in.
pub fn check_one_time(v: &Value, code_hash: B256) -> Result<Address, String> {
    let s = |k: &str| v[k].as_str().ok_or_else(|| format!("one-time receiver: no {k}"));
    let r = p00r_sdk::names::Receiver {
        chain_id: v["chainId"].as_u64().ok_or("one-time receiver: no chainId")?,
        pool: s("pool")?.parse().map_err(|_| "pool")?,
        p: s("p")?.parse().map_err(|_| "p")?,
        ct_hash: s("ctHash")?.parse().map_err(|_| "ctHash")?,
        recovery: s("recovery")?.parse().map_err(|_| "recovery")?,
        fee_bps: v["feeBps"].as_u64().and_then(|f| u16::try_from(f).ok()).filter(|f| *f <= p00r_sdk::names::MAX_FEE_BPS).ok_or("one-time receiver: fee above 1 %")?,
    };
    let factory: Address = s("factory")?.parse().map_err(|_| "factory")?;
    let a = r.address(factory, code_hash);
    if s("address")?.parse::<Address>().ok() != Some(a) {
        return Err("the one-time address is not the factory's address for its fields: not used".into());
    }
    Ok(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nc() -> NamesCfg {
        NamesCfg { chain_id: 84532, registry: Address::repeat_byte(0x4e), endings: vec!["p00r".into(), "poor".into()], log_chunk: 5000 }
    }

    /// A JSON-RPC stand-in answering one case of resolver-v1.json.
    struct Chain(serde_json::Value);

    impl crate::transport::Transport for Chain {
        fn get(&self, _: &str) -> Result<crate::transport::Reply, String> {
            Err("no GET".into())
        }

        fn describe(&self) -> String {
            "a stand-in chain".into()
        }

        fn post(&self, path: &str, _: &str, body: &[u8]) -> Result<crate::transport::Reply, String> {
            assert_eq!(path, "/rpc");
            let q: Value = serde_json::from_slice(body).unwrap();
            let c = &self.0;
            let result = match q["method"].as_str().unwrap() {
                "eth_call" => match &q["params"][0]["data"].as_str().unwrap()[..10] {
                    "0xd1c60a3a" => c["recordOf"].clone(),
                    "0x7dd56411" => c["ownerOf"].clone(),
                    s => panic!("unexpected call {s}"),
                },
                // The record's RecordSet; every vector case was set at its latest intent, so a
                // Renewed range is never asked (and would answer nothing).
                "eth_getLogs" => {
                    let f = &q["params"][0];
                    if f["topics"][0] == p00r_sdk::resolve::renewed_topic().to_string() {
                        json!([])
                    } else {
                        if !c["logFilter"].is_null() {
                            assert_eq!(f["fromBlock"], format!("0x{:x}", c["logFilter"]["block"].as_u64().unwrap()));
                            assert_eq!(f["topics"], c["logFilter"]["topics"]);
                        }
                        c["logs"].clone()
                    }
                }
                "eth_blockNumber" => json!(format!("0x{:x}", Record::decode(c["recordOf"].as_str().unwrap()).unwrap().updated_block + 10)),
                m => panic!("unexpected {m}"),
            };
            Ok(crate::transport::Reply { status: 200, body: json!({"jsonrpc": "2.0", "id": q["id"], "result": result}).to_string().into_bytes() })
        }
    }

    #[test]
    fn name_resolve_reads_the_chain_with_the_sdk_kit() {
        let f: Value = serde_json::from_str(include_str!("../../p00r-sdk/tests/vectors/resolver-v1.json")).unwrap();
        let mut n = nc();
        n.registry = f["registry"].as_str().unwrap().parse().unwrap();
        n.endings = f["endings"].as_array().unwrap().iter().map(|e| e.as_str().unwrap().to_string()).collect();
        let case = |k: &str| f["cases"].as_array().unwrap().iter().find(|c| c["case"] == k).unwrap().clone();
        let t = Chain(case("bob"));
        let j = resolve_name(&Rpc::new(&t), &n, "Bob.Garib").unwrap();
        assert_eq!(j["zcashShielded"], case("bob")["resolution"]["zcashShielded"]);
        assert_eq!(j["pay"]["target"], "p00l");
        assert_eq!(j["pay"]["public"], false);
        assert_eq!(j["warnings"], json!(["publishes_transparent"]));
        let t = Chain(case("charlie"));
        let j = resolve_name(&Rpc::new(&t), &n, "charlie.p00r").unwrap();
        assert_eq!((j["pay"]["target"].as_str(), j["pay"]["public"].as_bool()), (Some("zcashTransparent"), Some(true)));
        let t = Chain(case("bob-tampered"));
        assert!(resolve_name(&Rpc::new(&t), &n, "bob.p00r").unwrap_err().starts_with("event_mismatch"));
        let t = Chain(case("erin-expired"));
        assert!(resolve_name(&Rpc::new(&t), &n, "erin.poor").unwrap_err().starts_with("expired"));
    }

    #[test]
    fn labels() {
        let e = nc().endings;
        assert_eq!(label_of("Alice.P00R", &e).unwrap(), "alice");
        assert_eq!(label_of("alice", &e).unwrap(), "alice");
        assert!(label_of("alice.eth", &e).is_err());
        assert!(label_of("ойcan", &e).is_err());
    }

    #[test]
    fn records_decode() {
        let mut h = String::from("0x");
        for w in [
            format!("{:0>64}", "00000000000000000000000000000000000000aa"),
            format!("{:064x}", 1_900_000_000u64),
            format!("{:064x}", 3),
            "77".repeat(32),
            format!("{:064x}", 0),
            format!("{:064x}", 1234),
            format!("{:064x}", 2),
            "00".repeat(32),
        ] {
            h += &w;
        }
        let r = Record::decode(&h).unwrap();
        assert_eq!((r.owner, r.expires, r.nonce, r.updated_block), (Address::from_slice(&[[0u8; 19].as_slice(), &[0xaa]].concat()), 1_900_000_000, 3, 1234));
        assert_eq!(r.p00l_addr_hash, B256::repeat_byte(0x77));
        assert_eq!(r.generation, 2);
        assert!(Record::decode("0x00").is_err());
    }

    #[test]
    fn claim_and_delegate_bodies_verify() {
        let k = Signer::from_bytes(&[0x42; 32]).unwrap();
        let b: Value = serde_json::from_str(&claim_body(&k, &nc(), "alice", B256::repeat_byte(7), b"", 1, 1_900_000_000, Some("p00r-x")).unwrap()).unwrap();
        assert_eq!((b["kind"].as_str(), b["op"].as_str(), b["code"].as_str()), (Some("name"), Some("claim"), Some("p00r-x")));
        let sig = p00r_sdk::key::Signature::from_bytes(&words_bytes(b["sig"].as_str().unwrap())).unwrap();
        let lh = p00r_sdk::names::labelhash("alice").unwrap();
        let d = p00r_sdk::names::Names::new(84532, Address::repeat_byte(0x4e)).claim_digest(lh, k.address(), B256::repeat_byte(7), B256::ZERO, Address::ZERO, 1, 1_900_000_000);
        assert_eq!(sig.recover(d).unwrap(), k.address());
        let seed = receive_seed(&[9; 64], lh);
        assert_ne!(seed, receive_seed(&[9; 64], p00r_sdk::names::labelhash("other").unwrap()), "a seed per name");
        let x = [3u8; 65];
        let b: Value = serde_json::from_str(&delegate_body(&k, &nc(), "alice", "p00rpool1x", &seed, &x, 25, 1_900_000_000).unwrap()).unwrap();
        let d = p00r_sdk::names::delegate_digest(84532, Address::repeat_byte(0x4e), lh, "p00rpool1x", &seed, &x, 25, 1_900_000_000);
        assert_eq!(p00r_sdk::key::Signature::from_bytes(&words_bytes(b["sig"].as_str().unwrap())).unwrap().recover(d).unwrap(), k.address());
    }

    /// The claim body is names-v1.json's (made in Python from the registry's source, and the one
    /// the web app builds: web/app/test-names.mjs), field for field and signature for signature.
    #[test]
    fn the_claim_body_is_the_shared_vector() {
        let f: Value = serde_json::from_str(include_str!("../../p00r-sdk/tests/vectors/names-v1.json")).unwrap();
        let it = f["items"].as_array().unwrap().iter().find(|i| i["case"] == "claim").unwrap();
        let m = &it["body"]["message"];
        let k = Signer::from_slice(&words_bytes(f["ownerSecret"].as_str().unwrap())).unwrap();
        let nc = NamesCfg { chain_id: f["chainId"].as_u64().unwrap(), registry: f["registry"].as_str().unwrap().parse().unwrap(), endings: vec!["p00r".into()], log_chunk: 5000 };
        let body = claim_body(&k, &nc, m["label"].as_str().unwrap(), m["p00lAddrHash"].as_str().unwrap().parse().unwrap(), b"", m["nonce"].as_str().unwrap().parse().unwrap(), m["deadline"].as_str().unwrap().parse().unwrap(), f["code"].as_str()).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), it["body"]);
    }

    fn words_bytes(h: &str) -> Vec<u8> {
        let h = h.trim_start_matches("0x");
        (0..h.len() / 2).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn a_resolver_answer_must_be_the_chains_record() {
        let rec = Record { owner: Address::repeat_byte(1), p00l_addr_hash: B256::repeat_byte(7), ..Default::default() };
        let ok = json!({"label": "alice", "owner": Address::repeat_byte(1).to_string(), "p00lAddrHash": B256::repeat_byte(7).to_string()});
        assert_eq!(check_pay(Some(&ok), "alice", &rec, true, false).unwrap(), B256::repeat_byte(7));
        assert!(check_pay(Some(&ok), "alice", &rec, false, false).unwrap_err().contains("not an active name"), "expired");
        let mut lie = ok.clone();
        lie["p00lAddrHash"] = json!(B256::repeat_byte(8).to_string());
        assert!(check_pay(Some(&lie), "alice", &rec, true, false).is_err(), "another address");
        let mut lie = ok.clone();
        lie["owner"] = json!(Address::repeat_byte(2).to_string());
        assert!(check_pay(Some(&lie), "alice", &rec, true, false).is_err(), "another owner");
        assert!(check_pay(Some(&ok), "other", &rec, true, false).is_err(), "another label");
    }

    /// No resolver on the site (box C runs none yet): the chain's record alone pays, as the web
    /// app's "send to NAME" does; an unclaimed name or one with no p00l address pays nothing.
    #[test]
    fn a_name_pays_from_the_chain_without_a_resolver() {
        let rec = Record { owner: Address::repeat_byte(1), p00l_addr_hash: B256::repeat_byte(7), ..Default::default() };
        assert_eq!(check_pay(None, "alice", &rec, true, false).unwrap(), B256::repeat_byte(7));
        assert!(check_pay(None, "alice", &rec, false, false).unwrap_err().contains("not an active name"));
        assert!(check_pay(None, "bob", &Record::default(), false, false).unwrap_err().contains("bob is not claimed"));
        let empty = Record { owner: Address::repeat_byte(1), ..Default::default() };
        assert!(check_pay(None, "carol", &empty, true, false).unwrap_err().contains("no p00l address in its record"));
        // 2026-12-09: values set before the name's latest transfer pay nothing, the resolver's
        // answer or not.
        let ok = json!({"label": "alice", "owner": Address::repeat_byte(1).to_string(), "p00lAddrHash": B256::repeat_byte(7).to_string()});
        for a in [None, Some(&ok)] {
            assert_eq!(check_pay(a, "alice.p00r", &rec, true, true).unwrap_err(), format!("alice.p00r {OWNER_CHANGED}"));
        }
    }

    /// A stand-in chain for one name: its record, its RecordSet (`set`: the nonce it was set at,
    /// `None`: no RecordSet in the block), the nonces of its Renewed logs, the head at block 9000
    /// (every read asserted to be pinned to it).
    struct Moved {
        rec: Record,
        set: Option<u32>,
        renewed: Vec<u32>,
        ranges: std::cell::Cell<u32>,
    }

    impl crate::transport::Transport for Moved {
        fn get(&self, _: &str) -> Result<crate::transport::Reply, String> {
            Err("no GET".into())
        }

        fn describe(&self) -> String {
            "a stand-in chain".into()
        }

        fn post(&self, _: &str, _: &str, body: &[u8]) -> Result<crate::transport::Reply, String> {
            let q: Value = serde_json::from_slice(body).unwrap();
            let r = &self.rec;
            let w = |x: U256| format!("{x:064x}");
            let a = |x: Address| format!("{:0>64}", hex(x.as_slice()).trim_start_matches("0x"));
            let lh = p00r_sdk::names::labelhash("alice").unwrap();
            let result = match q["method"].as_str().unwrap() {
                "eth_call" => match &q["params"][0]["data"].as_str().unwrap()[..10] {
                    _ if q["params"][1] != "0x2328" => panic!("a call not pinned to the head read: {}", q["params"][1]),
                    "0xd1c60a3a" => json!(format!(
                        "0x{}{}{}{}{}{}{}{}",
                        a(r.owner),
                        w(U256::from(r.expires)),
                        w(U256::from(r.nonce)),
                        hex(r.p00l_addr_hash.as_slice()).trim_start_matches("0x"),
                        a(r.evm_opt_in),
                        w(U256::from(r.updated_block)),
                        w(U256::from(r.generation)),
                        hex(r.ext_hash.as_slice()).trim_start_matches("0x")
                    )),
                    "0x7dd56411" => json!(format!("0x{}", a(r.owner))),
                    s => panic!("unexpected call {s}"),
                },
                "eth_blockNumber" => json!("0x2328"),
                "eth_getLogs" => {
                    let f = &q["params"][0];
                    let from = u64::from_str_radix(f["fromBlock"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
                    let to = u64::from_str_radix(f["toBlock"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
                    assert!(to - from < 5000, "chunked");
                    if f["topics"][0] == RECORD_SET {
                        assert_eq!((from, to), (r.updated_block, r.updated_block));
                        let data = format!("0x{}{}{}{}{}{}{}", w(U256::from(self.set.unwrap_or(0))), hex(r.p00l_addr_hash.as_slice()).trim_start_matches("0x"), a(r.evm_opt_in), w(U256::from(160)), w(U256::from(192)), w(U256::ZERO), w(U256::ZERO));
                        json!(self.set.map(|_| vec![json!({"topics": [RECORD_SET, lh.to_string()], "data": data})]).unwrap_or_default())
                    } else {
                        assert_eq!(f["topics"][0], p00r_sdk::resolve::renewed_topic().to_string());
                        assert!(to <= 0x2328, "scanned past the block the record was read at");
                        self.ranges.set(self.ranges.get() + 1);
                        let logs: Vec<Value> = if from == r.updated_block {
                            self.renewed.iter().map(|n| json!({"topics": [p00r_sdk::resolve::renewed_topic().to_string(), lh.to_string()], "data": format!("0x{}{}", w(U256::from(r.expires)), w(U256::from(*n)))})).collect()
                        } else {
                            vec![]
                        };
                        json!(logs)
                    }
                }
                m => panic!("unexpected {m}"),
            };
            Ok(crate::transport::Reply { status: 200, body: json!({"jsonrpc": "2.0", "id": q["id"], "result": result}).to_string().into_bytes() })
        }
    }

    /// The live finding of 2026-12-09: alice-e6a486.p00r transferred with `p00r name transfer`
    /// kept the previous owner's p00l address (nonce 2, set at 1). `name show` says the values are
    /// void and what the new owner does next; `name resolve` offers nothing to pay.
    #[test]
    fn a_name_that_changed_owner_shows_void_records() {
        let rec = Record { owner: Address::repeat_byte(0xb0), expires: 2_000_000_000, nonce: 2, p00l_addr_hash: B256::repeat_byte(7), updated_block: 1000, generation: 1, ..Default::default() };
        let t = Moved { rec: rec.clone(), set: Some(1), renewed: vec![], ranges: Default::default() };
        let rpc = Rpc::new(&t);
        let j = show(&rpc, &nc(), "alice.p00r").unwrap();
        assert_eq!((j["recordsVoid"].as_bool(), j["payable"].as_bool()), (Some(true), Some(false)));
        assert_eq!(j["next"], json!(set_records_hint("alice.p00r")));
        assert!(j["next"].as_str().unwrap().starts_with("set your payment records: p00r name set alice.p00r p00l mine"));
        assert_eq!((&j["p00lAddrHash"], &j["zcashShielded"]), (&Value::Null, &Value::Null), "void values are not shown (F-NAMES-01)");
        assert_eq!(t.ranges.get(), 2, "8001 blocks from the record's, in 5000-block reads");
        let r = resolve_name(&rpc, &nc(), "alice.p00r").unwrap();
        assert_eq!((r["ownerChanged"].as_bool(), &r["pay"], &r["p00l"]), (Some(true), &Value::Null, &Value::Null));
        assert!(records_void(&rpc, &nc(), p00r_sdk::names::labelhash("alice").unwrap(), &rec, 0x2328).unwrap().2);
        // A renewal only (nonce 2, set at 1), its Renewed log found: payable.
        let t = Moved { rec: rec.clone(), set: Some(1), renewed: vec![2], ranges: Default::default() };
        let j = show(&Rpc::new(&t), &nc(), "alice").unwrap();
        assert_eq!((j["recordsVoid"].as_bool(), j["payable"].as_bool(), &j["next"]), (Some(false), Some(true), &Value::Null));
        // Set at the latest intent: one bounded read, no Renewed query.
        let t = Moved { rec: Record { nonce: 1, ..rec.clone() }, set: Some(1), renewed: vec![], ranges: Default::default() };
        assert!(show(&Rpc::new(&t), &nc(), "alice").unwrap()["payable"].as_bool().unwrap());
        assert_eq!(t.ranges.get(), 0);
        // The executor's clear and the next deploy's transfer leave it empty: not payable, the
        // same next step.
        let empty = Record { p00l_addr_hash: B256::ZERO, nonce: 3, ..rec };
        let t = Moved { rec: empty, set: Some(2), renewed: vec![], ranges: Default::default() };
        let j = show(&Rpc::new(&t), &nc(), "alice").unwrap();
        assert_eq!((j["payable"].as_bool(), j["next"].as_str().is_some()), (Some(false), true));
    }

    /// One case of resolver-v1.json `voidRule`: the record, its RecordSet and the Renewed range's
    /// answer (unfiltered: the reader must pick the evidence), the head at the vector's block.
    struct VoidCase(Value, u64);

    impl crate::transport::Transport for VoidCase {
        fn get(&self, _: &str) -> Result<crate::transport::Reply, String> {
            Err("no GET".into())
        }

        fn describe(&self) -> String {
            "a stand-in chain".into()
        }

        fn post(&self, _: &str, _: &str, body: &[u8]) -> Result<crate::transport::Reply, String> {
            let q: Value = serde_json::from_slice(body).unwrap();
            let c = &self.0;
            let at = format!("0x{:x}", self.1);
            let result = match q["method"].as_str().unwrap() {
                "eth_blockNumber" => json!(at),
                "eth_call" => {
                    assert_eq!(q["params"][1], json!(at), "pinned");
                    if q["params"][0]["data"].as_str().unwrap().starts_with(RECORD_OF) { c["recordOf"].clone() } else { c["ownerOf"].clone() }
                }
                "eth_getLogs" => {
                    let f = &q["params"][0];
                    if f["topics"][0] == RECORD_SET {
                        c["recordSetLogs"].clone()
                    } else {
                        assert_eq!(f["toBlock"], json!(at), "the renewals scanned to the block the record was read at");
                        c["renewalLogs"].clone()
                    }
                }
                m => panic!("unexpected {m}"),
            };
            Ok(crate::transport::Reply { status: 200, body: json!({"jsonrpc": "2.0", "id": q["id"], "result": result}).to_string().into_bytes() })
        }
    }

    /// The void rule as every reader applies it (audit-fable F-NAMES-02): p00r-sdk's
    /// resolver-v1.json `voidRule`, through `records_void`, `name show` and `name resolve`.
    #[test]
    fn the_void_rule_holds_as_the_shared_vectors() {
        let f: Value = serde_json::from_str(include_str!("../../p00r-sdk/tests/vectors/resolver-v1.json")).unwrap();
        let vr = &f["voidRule"];
        let lh: B256 = vr["labelhash"].as_str().unwrap().parse().unwrap();
        let mut n = nc();
        n.registry = f["registry"].as_str().unwrap().parse().unwrap();
        for c in vr["cases"].as_array().unwrap() {
            let name = c["case"].as_str().unwrap();
            let want = c["void"].as_bool().unwrap();
            let t = VoidCase(c.clone(), vr["block"].as_u64().unwrap());
            let rpc = Rpc::new(&t);
            let (rec, live, at) = record_pinned(&rpc, n.registry, lh).unwrap();
            assert!(live);
            assert_eq!(records_void(&rpc, &n, lh, &rec, at).unwrap().2, want, "{name}: records_void");
            let j = show(&rpc, &n, "alice.p00r").unwrap();
            assert_eq!((j["recordsVoid"].as_bool(), j["payable"].as_bool()), (Some(want), Some(!want)), "{name}: name show");
            assert_eq!(resolve_name(&rpc, &n, "alice.p00r").unwrap()["ownerChanged"].as_bool(), Some(want), "{name}: name resolve");
        }
    }

    /// `name transfer` sends the clear with the transfer: both signed by the name key, the clear
    /// an empty Update one nonce below, under the same generation and deadline.
    #[test]
    fn a_transfer_clears_the_records_first() {
        let k = Signer::from_bytes(&[0x42; 32]).unwrap();
        let to = Address::repeat_byte(9);
        let b: Value = serde_json::from_str(&transfer_clear_body(&k, &nc(), "alice", to, 1, 3, 1_900_000_000).unwrap()).unwrap();
        assert_eq!((b["op"].as_str(), b["message"]["nonce"].as_str()), (Some("transfer"), Some("3")));
        let n = p00r_sdk::names::Names::new(84532, Address::repeat_byte(0x4e));
        let lh = p00r_sdk::names::labelhash("alice").unwrap();
        let rec = |h: &str, d: B256| p00r_sdk::key::Signature::from_bytes(&words_bytes(b[h].as_str().unwrap())).unwrap().recover(d).unwrap();
        assert_eq!(rec("sig", n.transfer_digest(lh, to, 1, 3, 1_900_000_000)), k.address());
        assert_eq!(rec("clearSig", n.update_digest(lh, B256::ZERO, B256::ZERO, Address::ZERO, 1, 2, 1_900_000_000)), k.address());
        assert!(transfer_clear_body(&k, &nc(), "alice", to, 1, 1, 1_900_000_000).is_err());
    }

    /// p00r-sdk's tests/vectors/names-labels-v1.json: a name as typed reads to the same label as
    /// in the SDK, the web app and the gate; `claimable` is the gate's `vouchable`.
    #[test]
    fn labels_are_the_shared_vectors() {
        let f: Value = serde_json::from_str(include_str!("../../p00r-sdk/tests/vectors/names-labels-v1.json")).unwrap();
        let endings: Vec<String> = f["endings"].as_array().unwrap().iter().map(|e| e.as_str().unwrap().to_string()).collect();
        for c in f["cases"].as_array().unwrap() {
            let input = c["in"].as_str().unwrap();
            match c["refused"].as_str() {
                Some(kind) => {
                    let e = label_of(input, &endings).expect_err(input);
                    let got = if e.contains("unknown ending") {
                        "unknown_ending"
                    } else if e.contains("Unicode normalizer") {
                        "needs_normalizer"
                    } else if e.contains("filter") || e.starts_with("no name") {
                        "bad"
                    } else {
                        panic!("{input:?}: {e}")
                    };
                    assert_eq!(got, kind, "{input:?}: {e}");
                }
                None => {
                    let l = label_of(input, &endings).unwrap_or_else(|e| panic!("{input:?}: {e}"));
                    assert_eq!(l, c["label"].as_str().unwrap(), "{input:?}");
                    assert_eq!(claimable(&l).is_ok(), c["claimable"].as_bool().unwrap(), "{input:?}: {:?}", claimable(&l));
                }
            }
        }
    }

    /// The executor's refusals read the same here as in the web app: every code of names.js's
    /// NAME_REFUSED, word for word.
    #[test]
    fn refusals_are_the_web_apps_words() {
        let js = include_str!("../../../web/app/names.js");
        let start = js.find("export const NAME_REFUSED = {").expect("NAME_REFUSED in names.js");
        let body = &js[start..start + js[start..].find("\n};").unwrap()];
        let mut n = 0;
        for line in body.lines().skip(1) {
            let (code, rest) = line.trim().split_once(": '").unwrap_or_else(|| panic!("{line}"));
            let words = rest.strip_suffix("',").unwrap_or_else(|| panic!("{line}")).replace("\\'", "'");
            assert_eq!(refusal(code), format!("{words} ({code})"), "{code}");
            n += 1;
        }
        assert_eq!(n, REFUSED.len(), "the same codes in both");
        assert_eq!(refusal("something_new"), "something_new");
    }

    /// `name renew` and `name release` send names-v1.json's bodies (the web app's ownerItem).
    #[test]
    fn owner_bodies_are_the_shared_vectors() {
        let f: Value = serde_json::from_str(include_str!("../../p00r-sdk/tests/vectors/names-v1.json")).unwrap();
        let k = Signer::from_slice(&words_bytes(f["ownerSecret"].as_str().unwrap())).unwrap();
        let nc = NamesCfg { chain_id: f["chainId"].as_u64().unwrap(), registry: f["registry"].as_str().unwrap().parse().unwrap(), endings: vec!["p00r".into()], log_chunk: 5000 };
        for op in ["renew", "release"] {
            let it = f["items"].as_array().unwrap().iter().find(|i| i["case"] == op).unwrap();
            let m = &it["body"]["message"];
            let n = |k: &str| m[k].as_str().unwrap().parse::<u64>().unwrap();
            let body = owner_body(&k, &nc, op, m["label"].as_str().unwrap(), n("generation") as u32, n("nonce") as u32, n("deadline")).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), it["body"], "{op}");
        }
        assert!(owner_body(&k, &nc, "burn", "alice", 1, 1, 1).is_err());
    }

    /// `name transfer` and `name set` send names-v1.json's bodies (the web app's ownerItem).
    #[test]
    fn transfer_and_update_bodies_are_the_shared_vectors() {
        let f: Value = serde_json::from_str(include_str!("../../p00r-sdk/tests/vectors/names-v1.json")).unwrap();
        let k = Signer::from_slice(&words_bytes(f["ownerSecret"].as_str().unwrap())).unwrap();
        let nc = NamesCfg { chain_id: f["chainId"].as_u64().unwrap(), registry: f["registry"].as_str().unwrap().parse().unwrap(), endings: vec!["p00r".into()], log_chunk: 5000 };
        let item = |c: &str| f["items"].as_array().unwrap().iter().find(|i| i["case"] == c).unwrap()["body"].clone();
        let n = |m: &Value, k: &str| m[k].as_str().unwrap().parse::<u64>().unwrap();
        let t = item("transfer");
        let m = &t["message"];
        let body = transfer_body(&k, &nc, "alice", m["newOwner"].as_str().unwrap().parse().unwrap(), n(m, "generation") as u32, n(m, "nonce") as u32, n(m, "deadline")).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), t);
        let u = item("update");
        let m = &u["message"];
        let fields = Fields {
            p00l_addr_hash: m["p00lAddrHash"].as_str().unwrap().parse().unwrap(),
            zcash_shielded: words_bytes(m["zcashShielded"].as_str().unwrap()),
            resolver_ref: words_bytes(m["resolverRef"].as_str().unwrap()),
            evm_opt_in: m["evmOptIn"].as_str().unwrap().parse().unwrap(),
        };
        let body = update_body(&k, &nc, "alice", &fields, n(m, "generation") as u32, n(m, "nonce") as u32, n(m, "deadline")).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), u);
    }

    /// `name set FIELD VALUE`: each field, "mine" and "none", the public ones said before signing,
    /// the resolver reference's other entries kept, refusals in words.
    #[test]
    fn set_changes_one_field_and_warns_for_public_ones() {
        use p00r_sdk::resolve::ResolverRef;
        let mine = B256::repeat_byte(0x5a);
        let cur = Fields { p00l_addr_hash: B256::repeat_byte(0x77), ..Default::default() };
        let (f, w) = set_field(&cur, "p00l", "mine", Some(mine)).unwrap();
        assert_eq!((f.p00l_addr_hash, w), (mine, None));
        let (f, w) = set_field(&cur, "p00l", "none", Some(mine)).unwrap();
        assert_eq!(f.p00l_addr_hash, B256::ZERO);
        assert!(w.unwrap().contains("no p00l address"));
        assert!(set_field(&cur, "p00l", &B256::repeat_byte(0x77).to_string(), Some(mine)).unwrap_err().contains("nothing to change"));
        assert!(set_field(&cur, "p00l", &B256::repeat_byte(0x11).to_string(), Some(mine)).unwrap().1.unwrap().contains("is not your p00l address"));
        let ua = "utest1qqqqzwcx4kqkm0f9rd6xpnw0g0chhjqfpsnf5yd3pjtvyq7mu9rqahzs8y7lz";
        let (f, w) = set_field(&cur, "zcash", ua, None).unwrap();
        assert_eq!((f.zcash_shielded.as_slice(), w), (ua.as_bytes(), None));
        assert!(set_field(&cur, "zcash", "tmHQEn1dK5ntLBP5fbizGMMhsx8wQynqqau", None).unwrap_err().contains("zcash-transparent"));
        assert!(set_field(&cur, "zcash", "hello", None).unwrap_err().contains("not a shielded Zcash address"));
        let (f, _) = set_field(&f, "zcash", "none", None).unwrap();
        assert!(f.zcash_shielded.is_empty());
        let (f, w) = set_field(&cur, "evm", "0x9999999999999999999999999999999999999999", None).unwrap();
        assert_eq!(f.evm_opt_in, Address::repeat_byte(0x99));
        assert!(w.unwrap().contains("PUBLIC"));
        assert!(set_field(&cur, "evm", "0x0000000000000000000000000000000000000000", None).is_err());
        // The resolver reference: a URL, then a transparent address beside it, then the URL gone.
        let (f, w) = set_field(&cur, "resolver", "https://resolver.example/names", None).unwrap();
        assert_eq!(w, None);
        assert_eq!(ResolverRef::decode(&f.resolver_ref).unwrap().resolver_url.as_deref(), Some("https://resolver.example/names"));
        let (f, w) = set_field(&f, "zcash-transparent", "tmHQEn1dK5ntLBP5fbizGMMhsx8wQynqqau", None).unwrap();
        assert!(w.unwrap().contains("PUBLIC"));
        let r = ResolverRef::decode(&f.resolver_ref).unwrap();
        assert_eq!((r.resolver_url.as_deref(), r.zcash_transparent.as_deref()), (Some("https://resolver.example/names"), Some("tmHQEn1dK5ntLBP5fbizGMMhsx8wQynqqau")));
        let (f, _) = set_field(&f, "resolver", "none", None).unwrap();
        let r = ResolverRef::decode(&f.resolver_ref).unwrap();
        assert_eq!((r.resolver_url, r.zcash_transparent.as_deref()), (None, Some("tmHQEn1dK5ntLBP5fbizGMMhsx8wQynqqau")));
        let (f, _) = set_field(&f, "zcash-transparent", "none", None).unwrap();
        assert!(f.resolver_ref.is_empty(), "no entries: no bytes");
        assert!(set_field(&cur, "resolver", "http://example.com", None).is_err());
        assert!(set_field(&cur, "resolver", "http://abcdef.onion/r", None).is_ok());
        assert!(set_field(&cur, "colour", "red", None).unwrap_err().contains("p00l, zcash"));
    }

    #[test]
    fn a_transfer_goes_to_another_name_key_only() {
        let me = Address::repeat_byte(2);
        let own = [(0, Address::repeat_byte(0)), (1, Address::repeat_byte(1))];
        assert!(check_new_owner(Address::ZERO, me, &own).is_err());
        assert!(check_new_owner(me, me, &own).unwrap_err().contains("already"));
        assert!(check_new_owner(Address::repeat_byte(1), me, &own).unwrap_err().contains("index 1"));
        assert!(check_new_owner(Address::repeat_byte(9), me, &own).is_ok());
    }

    /// The payer's look-alike note: names.js says the same words.
    #[test]
    fn the_lookalike_note_is_the_web_apps() {
        let js = include_str!("../../../web/app/names.js");
        assert!(js.contains(&format!("export const LOOKALIKE_NOTE = '{LOOKALIKE_NOTE}';")), "names.js LOOKALIKE_NOTE");
        assert_eq!(lookalike_note("al1ce", "al1ce.p00r").unwrap(), format!("al1ce.p00r {LOOKALIKE_NOTE}"));
        assert!(lookalike_note("alice", "alice.p00r").is_none());
        assert!(lookalike_note("bob-99", "bob-99.p00r").is_none(), "digits after a hyphen");
        let f: Value = serde_json::from_str(include_str!("../../p00r-sdk/tests/vectors/names-skeleton-v1.json")).unwrap();
        for c in f["cases"].as_array().unwrap() {
            assert_eq!(lookalike_note(c["in"].as_str().unwrap(), "x").is_some(), c["digits"].as_bool().unwrap(), "{}", c["in"]);
        }
    }

    #[test]
    fn one_time_receivers_are_checked() {
        let r = p00r_sdk::names::Receiver { chain_id: 84532, pool: Address::repeat_byte(0x11), p: U256::from(5), ct_hash: B256::repeat_byte(9), recovery: Address::repeat_byte(2), fee_bps: 25 };
        let (fac, code) = (Address::repeat_byte(0xfa), B256::repeat_byte(0xc0));
        let mut v = json!({"address": r.address(fac, code).to_string(), "factory": fac.to_string(), "chainId": 84532, "pool": r.pool.to_string(), "p": "0x05",
            "ctHash": r.ct_hash.to_string(), "recovery": r.recovery.to_string(), "feeBps": 25});
        assert_eq!(check_one_time(&v, code).unwrap(), r.address(fac, code));
        v["recovery"] = json!(Address::repeat_byte(3).to_string());
        assert!(check_one_time(&v, code).is_err(), "a swapped recovery key");
        v["recovery"] = json!(r.recovery.to_string());
        v["feeBps"] = json!(101);
        assert!(check_one_time(&v, code).is_err(), "fee cap");
    }
}
