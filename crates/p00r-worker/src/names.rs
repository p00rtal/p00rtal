//! **p00rnames intents** (an internal record; local testing, unaudited): the
//! executor's intent kind `name`, as `keyreg` (src/intentapi.rs): the owner key (index 2 of the
//! 24 words) signs an EIP-712 intent for `P00rNameRegistry`, the web app or `p00r name` posts it
//! to `/v1/intent`, the endpoint checks it off chain and queues it in `INTENTS/names`, and the
//! executor sends the registry call, unpaid: the house pays the gas, the owner needs no ETH.
//!
//! Operations (`"op"`): `claim`, `sunrise` (the opt-in ENS sunrise, design §4), `update`, `renew`,
//! `transfer`, `release`.
//!
//! **The gate's voucher** (design §3.4). The registry's `gate` is the executor's own key. A claim
//! carries the visitor's **invite code** (`"code"`, never written anywhere): the endpoint checks it
//! against the faucet's code list (`INTENT_NAMES_CODES_FILE`, the same hash list the pool relayer
//! and the swap desk read, `p00r_faucet::relaycodes`: invite codes are checked today by the
//! faucet's invite store when redeemed, and by that list everywhere else), rate-limits it, and
//! turns it into the one-use **invite tag** `HMAC-SHA256(tag key, "p00rnames/v1 invite" ‖
//! SHA-256("p00r-faucet/v1 code" ‖ code))`. Only the tag is queued. The tag key
//! (`INTENT_NAMES_TAG_KEY_FILE`, 32 bytes as hex) is the executor's: the faucet's records do not
//! hold it, so a tag links the name to nothing public, and the code cannot be found from the tag.
//! The executor signs `Voucher {label, owner, inviteTag, allowReserved: false, deadline}` when it
//! sends the claim, and the registry marks the tag used: one name per invite code, on chain.
//!
//! **What the gate vouches** (design §3.2 step 3, Q9): in the proof of concept only labels that
//! are certainly ENSIP-15-normalized, `[a-z0-9-]`, 3 to 63 bytes, no hyphen first or last, no `--`
//! at bytes 3-4 (`label_not_vouched` otherwise). Unicode labels need the reference normalizer in
//! the gate, which is not built; the registry itself accepts them (by a sunrise, or with another
//! gate). The claim's owner, nonce and deadline are checked as every intent's.
//!
//! **Since the names audit (2026-12-08).** A sunrise claim carries an invite code and gets the
//! gate's voucher too (N-02: one name per invite holds in the sunrise); the executor sends only
//! the record's next nonce (`nonce + 1`, N-01) and drops any other; `update`, `renew`, `transfer`
//! and `release` carry the record's `generation` and are dropped if it moved on (N-04).
//!
//! **A transfer clears the payment records** (the founder's decision of 2026-12-09). The registry
//! live on 84532 keeps them on a transfer, so a `transfer` intent may carry `clearSig`: the owner's
//! `Update` signature over empty fields (no p00l address, no Zcash address, no resolver reference,
//! no public 0x) at the nonce before the transfer's, under the same generation and deadline. The
//! executor sends that update, then the transfer: the chain itself then shows empty records, and a
//! payment by name fails until the new owner sets theirs. If the update landed and the transfer
//! did not, the next round sends the transfer alone (the record is empty at the transfer's nonce
//! minus one); if anything else took that nonce, the intent is dropped. Readers treat records set
//! before a transfer as void either way (p00r-sdk `resolve`); the next deploy's registry clears them
//! in `transfer` itself.

use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_sol_types::SolCall;
use anyhow::{Context, Result};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;
use std::path::{Path, PathBuf};

alloy_sol_types::sol! {
    /// contracts/src/names/P00rNameRegistry.sol, what the executor, the resolver and the e2e use.
    interface IP00rNameRegistry {
        struct Record {
            address owner;
            uint64 expires;
            uint32 nonce;
            bytes32 p00lAddrHash;
            address evmOptIn;
            uint64 updatedBlock;
            uint32 generation;
            bytes32 extHash;
        }
        struct Fields {
            bytes32 p00lAddrHash;
            bytes zcashShielded;
            bytes resolverRef;
            address evmOptIn;
        }
        struct Auth {
            uint32 nonce;
            uint64 deadline;
            bytes sig;
        }
        struct Voucher {
            bytes32 inviteTag;
            bool allowReserved;
            uint64 deadline;
            bytes sig;
        }
        function claim(string label, address owner, Fields f, Auth a, Voucher v) external returns (bytes32 lh);
        function claimSunrise(string label, address owner, Fields f, Auth a, Voucher v, uint64 ensDeadline, bytes ensSig) external returns (bytes32 lh);
        function update(bytes32 lh, Fields f, Auth a) external;
        function renew(bytes32 lh, Auth a) external;
        function transfer(bytes32 lh, address newOwner, Auth a) external;
        function release(bytes32 lh, Auth a) external;
        function recordOf(bytes32 lh) external view returns (Record);
        function ownerOf(bytes32 lh) external view returns (address);
        function available(bytes32 lh) external view returns (bool);
        function inviteUsed(bytes32 inviteTag) external view returns (bool);
        function reserved(bytes32 lh) external view returns (bool);
        function gate() external view returns (address);
        function keyRegistry() external view returns (address);
        function inSunrise() external view returns (bool);
        function ensSource() external view returns (address);
        function endings() external view returns (string[]);
        event RecordSet(bytes32 indexed labelhash, uint32 nonce, bytes32 p00lAddrHash, address evmOptIn, bytes zcashShielded, bytes resolverRef);
        event Transferred(bytes32 indexed labelhash, address indexed newOwner, uint32 nonce);
    }

    /// contracts/src/names/EnsOwnerSource.sol.
    interface IEnsOwnerSource {
        function ownerOfLabel(bytes32 lh) external view returns (address);
    }

    /// contracts/src/names/OneTimeReceiverFactory.sol.
    interface IOneTimeReceiverFactory {
        struct Receiver {
            uint256 chainId;
            address pool;
            uint256 p;
            bytes32 ctHash;
            address recovery;
            uint16 feeBps;
        }
        function sweep(Receiver r, uint32 assetId, bytes ct) external returns (uint256 commitment, uint256 leafIndex, uint256 fee);
        function addressOf(Receiver r) external view returns (address);
        function RECEIVER_CODE_HASH() external view returns (bytes32);
        function heldEth(address receiver) external view returns (uint256);
        function weth() external view returns (address);
        event Swept(address indexed receiver, uint32 indexed assetId, uint256 amount, uint256 fee, uint256 commitment, uint256 leafIndex, address sweeper);
    }

    /// The p00l views the resolver and the sweeper read (`PrivatePoolV2`, `PrivatePoolV2Split`).
    interface IP00lViews {
        function assetCount() external view returns (uint256);
        function assetToken(uint256 assetId) external view returns (address);
        function minDeposit(uint256 assetId) external view returns (uint256);
    }

    interface IErc20Balance {
        function balanceOf(address who) external view returns (uint256);
    }
}

/// One registry operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Claim,
    Sunrise,
    Update,
    Renew,
    Transfer,
    Release,
}

impl Op {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "claim" => Op::Claim,
            "sunrise" => Op::Sunrise,
            "update" => Op::Update,
            "renew" => Op::Renew,
            "transfer" => Op::Transfer,
            "release" => Op::Release,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Op::Claim => "claim",
            Op::Sunrise => "sunrise",
            Op::Update => "update",
            Op::Renew => "renew",
            Op::Transfer => "transfer",
            Op::Release => "release",
        }
    }

    /// Claims make a record; the others need its owner's signature.
    pub fn claims(self) -> bool {
        matches!(self, Op::Claim | Op::Sunrise)
    }

    /// Whether the message names receivers (`p00lAddrHash`, `zcashShielded`, `resolverRef`, `evmOptIn`).
    pub fn has_fields(self) -> bool {
        matches!(self, Op::Claim | Op::Sunrise | Op::Update)
    }
}

/// An owner's signed name intent, queued by the endpoint (`INTENTS/names`) and sent by the
/// executor. `owner` is the key the intent's signature must recover to: a claim's new owner, or
/// the record's owner when it was queued (the executor checks it against the chain again).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameIntent {
    pub chain: u64,
    pub registry: Address,
    pub op: Op,
    pub label: String,
    pub owner: Address,
    pub p00l_addr_hash: B256,
    pub zcash_shielded: Bytes,
    pub resolver_ref: Bytes,
    pub evm_opt_in: Address,
    /// `transfer`: the new owner key.
    pub new_owner: Address,
    pub nonce: u32,
    pub deadline: u64,
    /// `update`, `renew`, `transfer`, `release`: the record's generation the owner signed under
    /// (N-04); 0 for a claim.
    pub generation: u32,
    /// 65 bytes, `v` 27/28.
    pub sig: Bytes,
    /// `claim` or `sunrise` with a gate: the one-use tag of the invite code (never the code).
    pub invite_tag: B256,
    /// `sunrise`: the ENS owner's `Sunrise` signature and its deadline.
    pub ens_deadline: u64,
    pub ens_sig: Bytes,
    /// R2 (RESEARCH-names-ens-wei §5): `owner` is a contract (a Safe) whose ERC-1271
    /// `isValidSignature` accepts `sig`; checked on chain, never by ECDSA.
    pub erc1271: bool,
    /// `transfer` only (2026-12-09): the owner's `Update` signature over empty fields at `nonce -
    /// 1` (same generation and deadline), sent before the transfer so the records are cleared.
    /// Empty: a plain transfer (readers void its records anyway).
    pub clear_sig: Bytes,
}

impl NameIntent {
    pub fn names(&self) -> p00r_sdk::names::Names {
        p00r_sdk::names::Names::new(self.chain, self.registry)
    }

    pub fn labelhash(&self) -> Result<B256> {
        p00r_sdk::names::labelhash(&self.label).map_err(|e| anyhow::anyhow!("label refused by the registry's filter: {e:?}"))
    }

    pub fn ext_hash(&self) -> B256 {
        p00r_sdk::names::ext_hash(&self.zcash_shielded, &self.resolver_ref)
    }

    /// What the owner key signed.
    pub fn digest(&self) -> Result<B256> {
        let (n, lh) = (self.names(), self.labelhash()?);
        Ok(match self.op {
            Op::Claim | Op::Sunrise => n.claim_digest(lh, self.owner, self.p00l_addr_hash, self.ext_hash(), self.evm_opt_in, self.nonce, self.deadline),
            Op::Update => n.update_digest(lh, self.p00l_addr_hash, self.ext_hash(), self.evm_opt_in, self.generation, self.nonce, self.deadline),
            Op::Renew => n.renew_digest(lh, self.generation, self.nonce, self.deadline),
            Op::Transfer => n.transfer_digest(lh, self.new_owner, self.generation, self.nonce, self.deadline),
            Op::Release => n.release_digest(lh, self.generation, self.nonce, self.deadline),
        })
    }

    /// Whether this transfer carries the clear of its records (`clear_sig`).
    pub fn clears(&self) -> bool {
        self.op == Op::Transfer && !self.clear_sig.is_empty()
    }

    /// What the owner key signed for the clear: `Update` with empty fields at `nonce - 1`.
    pub fn clear_digest(&self) -> Result<B256> {
        anyhow::ensure!(self.clears() && self.nonce >= 2, "not a transfer with a clear");
        Ok(self.names().update_digest(self.labelhash()?, B256::ZERO, B256::ZERO, Address::ZERO, self.generation, self.nonce - 1, self.deadline))
    }

    /// The registry's `update` that clears the records, with the clear's signature.
    pub fn clear_calldata(&self) -> Result<Vec<u8>> {
        use IP00rNameRegistry as R;
        self.clear_digest()?;
        let f = R::Fields { p00lAddrHash: B256::ZERO, zcashShielded: Bytes::new(), resolverRef: Bytes::new(), evmOptIn: Address::ZERO };
        let a = R::Auth { nonce: self.nonce - 1, deadline: self.deadline, sig: self.clear_sig.clone() };
        Ok(R::updateCall { lh: self.labelhash()?, f, a }.abi_encode())
    }

    /// The nonce of the intent's first registry call (the record's next one when it is sent): its
    /// own, or the clear's (one below) for a transfer that clears first.
    pub fn first_nonce(&self) -> u32 {
        self.nonce.saturating_sub(if self.clears() { 1 } else { 0 })
    }

    /// The signature recovers to `owner` (low `s` only), or, for a contract owner (R2), its
    /// ERC-1271 check `is_valid` accepts it; the fields fit the registry's limits.
    pub fn verify_with(&self, is_valid: &dyn Fn(Address, B256, &[u8]) -> bool) -> Result<()> {
        if !self.erc1271 {
            return self.verify();
        }
        anyhow::ensure!(self.owner != Address::ZERO && self.nonce != 0, "owner and nonce must be nonzero");
        anyhow::ensure!(is_valid(self.owner, self.digest()?, &self.sig), "the owner contract's ERC-1271 check refuses the signature");
        if self.clears() {
            anyhow::ensure!(is_valid(self.owner, self.clear_digest()?, &self.clear_sig), "the owner contract's ERC-1271 check refuses the clear's signature");
        }
        Ok(())
    }

    /// The signature recovers to `owner` (low `s` only); the fields fit the registry's limits.
    pub fn verify(&self) -> Result<()> {
        anyhow::ensure!(!self.erc1271, "an ERC-1271 owner's signature is checked on chain (verify_with)");
        anyhow::ensure!(self.owner != Address::ZERO && self.nonce != 0, "owner and nonce must be nonzero");
        anyhow::ensure!(self.zcash_shielded.len() <= p00r_sdk::names::MAX_ZCASH && self.resolver_ref.len() <= p00r_sdk::names::MAX_RESOLVER, "a receiver field is too long");
        anyhow::ensure!(self.op != Op::Transfer || self.new_owner != Address::ZERO, "transfer to the zero key");
        let got = crate::evmkey::recover(self.digest()?, &self.sig).context("bad signature (malformed or high-s)")?;
        anyhow::ensure!(got == self.owner, "the name intent is signed by {got}, not by {}", self.owner);
        anyhow::ensure!(self.clear_sig.is_empty() || self.op == Op::Transfer, "only a transfer clears");
        if self.clears() {
            let c = crate::evmkey::recover(self.clear_digest()?, &self.clear_sig).context("bad clear signature (malformed or high-s)")?;
            anyhow::ensure!(c == self.owner, "the clear is signed by {c}, not by {}", self.owner);
        }
        Ok(())
    }

    /// The `Sunrise` digest the ENS owner signed: for this claim's nonce (N-04).
    pub fn sunrise_digest(&self) -> Result<B256> {
        Ok(self.names().sunrise_digest(self.labelhash()?, self.owner, self.nonce, self.ens_deadline))
    }

    /// `name-<16 hex of the digest>.json`.
    pub fn file_name(&self) -> Result<String> {
        Ok(format!("name-{}.json", &self.digest()?.to_string()[2..18]))
    }

    fn fields(&self) -> IP00rNameRegistry::Fields {
        IP00rNameRegistry::Fields { p00lAddrHash: self.p00l_addr_hash, zcashShielded: self.zcash_shielded.clone(), resolverRef: self.resolver_ref.clone(), evmOptIn: self.evm_opt_in }
    }

    fn auth(&self) -> IP00rNameRegistry::Auth {
        IP00rNameRegistry::Auth { nonce: self.nonce, deadline: self.deadline, sig: self.sig.clone() }
    }

    /// The registry call; a claim or a sunrise claim with `voucher` (the gate's signature and its
    /// deadline; None when the registry has no gate).
    pub fn calldata(&self, voucher: Option<(Bytes, u64)>) -> Result<Vec<u8>> {
        use IP00rNameRegistry as R;
        let lh = self.labelhash()?;
        let v = || match voucher.clone() {
            Some((sig, deadline)) => R::Voucher { inviteTag: self.invite_tag, allowReserved: false, deadline, sig },
            None => R::Voucher { inviteTag: B256::ZERO, allowReserved: false, deadline: 0, sig: Bytes::new() },
        };
        Ok(match self.op {
            Op::Claim => R::claimCall { label: self.label.clone(), owner: self.owner, f: self.fields(), a: self.auth(), v: v() }.abi_encode(),
            Op::Sunrise => R::claimSunriseCall { label: self.label.clone(), owner: self.owner, f: self.fields(), a: self.auth(), v: v(), ensDeadline: self.ens_deadline, ensSig: self.ens_sig.clone() }.abi_encode(),
            Op::Update => R::updateCall { lh, f: self.fields(), a: self.auth() }.abi_encode(),
            Op::Renew => R::renewCall { lh, a: self.auth() }.abi_encode(),
            Op::Transfer => R::transferCall { lh, newOwner: self.new_owner, a: self.auth() }.abi_encode(),
            Op::Release => R::releaseCall { lh, a: self.auth() }.abi_encode(),
        })
    }

    pub fn to_json(&self) -> Value {
        json!({"v": 1, "kind": "name", "op": self.op.as_str(), "chain": self.chain, "registry": self.registry.to_string(), "label": self.label,
            "owner": self.owner.to_string(), "p00lAddrHash": self.p00l_addr_hash.to_string(), "zcashShielded": self.zcash_shielded.to_string(),
            "resolverRef": self.resolver_ref.to_string(), "evmOptIn": self.evm_opt_in.to_string(), "newOwner": self.new_owner.to_string(),
            "nonce": self.nonce, "generation": self.generation, "deadline": self.deadline.to_string(), "sig": self.sig.to_string(), "inviteTag": self.invite_tag.to_string(),
            "ensDeadline": self.ens_deadline.to_string(), "ensSig": self.ens_sig.to_string(), "erc1271": self.erc1271, "clearSig": self.clear_sig.to_string()})
    }

    pub fn from_json(v: &Value) -> Result<Self> {
        anyhow::ensure!(v["v"].as_u64() == Some(1) && v["kind"] == "name", "not a name intent");
        let s = |k: &str| -> Result<&str> { v[k].as_str().with_context(|| k.to_string()) };
        let r = Self {
            chain: v["chain"].as_u64().context("chain")?,
            registry: s("registry")?.parse()?,
            op: Op::parse(s("op")?).context("op")?,
            label: s("label")?.to_string(),
            owner: s("owner")?.parse()?,
            p00l_addr_hash: s("p00lAddrHash")?.parse()?,
            zcash_shielded: s("zcashShielded")?.parse()?,
            resolver_ref: s("resolverRef")?.parse()?,
            evm_opt_in: s("evmOptIn")?.parse()?,
            new_owner: s("newOwner")?.parse()?,
            nonce: u32::try_from(v["nonce"].as_u64().context("nonce")?)?,
            // absent in intents queued before the names audit: 0 (the executor then drops a non-claim)
            generation: u32::try_from(v["generation"].as_u64().unwrap_or(0))?,
            deadline: s("deadline")?.parse()?,
            sig: s("sig")?.parse()?,
            invite_tag: s("inviteTag")?.parse()?,
            ens_deadline: s("ensDeadline")?.parse()?,
            ens_sig: s("ensSig")?.parse()?,
            erc1271: v["erc1271"].as_bool().unwrap_or(false),
            // absent in intents queued before 2026-12-09: a plain transfer
            clear_sig: v["clearSig"].as_str().map(str::parse).transpose()?.unwrap_or_default(),
        };
        anyhow::ensure!(r.sig.len() == 65 || (r.erc1271 && !r.sig.is_empty() && r.sig.len() <= MAX_SIG), "sig: 65 bytes (an ERC-1271 owner's: at most {MAX_SIG})");
        anyhow::ensure!(r.clear_sig.is_empty() || r.clear_sig.len() == 65 || (r.erc1271 && r.clear_sig.len() <= MAX_SIG), "clearSig: 65 bytes (an ERC-1271 owner's: at most {MAX_SIG})");
        Ok(r)
    }
}

/// The longest signature taken for an ERC-1271 owner (a Safe's is 65 bytes a signer).
pub const MAX_SIG: usize = 2048;

/// ERC-1271's magic value: `isValidSignature(bytes32,bytes)`'s selector.
pub const ERC1271_MAGIC: [u8; 4] = [0x16, 0x26, 0xba, 0x7e];

alloy_sol_types::sol! {
    interface IErc1271 {
        function isValidSignature(bytes32 hash, bytes signature) external view returns (bytes4);
    }
}

/// R2: whether the contract `who` accepts `sig` over `digest` (ERC-1271), read with one call.
pub fn erc1271_ok(evm: &crate::rpc::Evm, who: Address, digest: B256, sig: &[u8]) -> bool {
    let c = IErc1271::isValidSignatureCall { hash: digest, signature: Bytes::copy_from_slice(sig) };
    evm.call(who, c.abi_encode()).ok().and_then(|out| IErc1271::isValidSignatureCall::abi_decode_returns(&out).ok()).is_some_and(|m| m.0 == ERC1271_MAGIC)
}

// ------------------------------------------------------------------ R6: one voucher a label a day

/// R6 (RESEARCH-names-ens-wei §5, F4): the gate vouches a label for one invite code at most in
/// any 24 hours, so an insider who sees a pending claim cannot get a second voucher to race it.
pub const VOUCH_LOCK_SECS: u64 = 86_400;

/// The gate's table: labelhash → (when, invite tag) of its last voucher, kept in
/// `INTENTS/names/vouched.json` (written by the executor, read by the endpoint).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VouchLocks(pub std::collections::BTreeMap<B256, (u64, B256)>);

impl VouchLocks {
    pub fn path(dir: &Path) -> PathBuf {
        dir.join("vouched.json")
    }

    pub fn load(dir: &Path) -> Self {
        let Some(v) = std::fs::read(Self::path(dir)).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else { return Self::default() };
        let mut m = std::collections::BTreeMap::new();
        if let Some(o) = v.as_object() {
            for (k, e) in o {
                if let (Ok(lh), Some(t), Some(tag)) = (k.parse::<B256>(), e["at"].as_u64(), e["tag"].as_str().and_then(|s| s.parse::<B256>().ok())) {
                    m.insert(lh, (t, tag));
                }
            }
        }
        Self(m)
    }

    /// Whether `lh` was vouched for another invite tag in the last 24 hours (the same tag: the
    /// same claim sent again, allowed).
    pub fn locked(&self, lh: B256, tag: B256, now: u64) -> bool {
        self.0.get(&lh).is_some_and(|(t, g)| *g != tag && now < t.saturating_add(VOUCH_LOCK_SECS))
    }

    /// Records a voucher and drops entries older than the lock.
    pub fn record(&mut self, lh: B256, tag: B256, now: u64) {
        self.0.retain(|_, (t, _)| now < t.saturating_add(VOUCH_LOCK_SECS));
        self.0.insert(lh, (now, tag));
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        std::fs::create_dir_all(dir)?;
        let v: serde_json::Map<String, Value> = self.0.iter().map(|(k, (t, g))| (k.to_string(), json!({"at": t, "tag": g.to_string()}))).collect();
        let p = Self::path(dir);
        let tmp = p.with_extension("tmp");
        std::fs::write(&tmp, Value::Object(v).to_string())?;
        std::fs::rename(&tmp, &p)?;
        Ok(())
    }
}

// ------------------------------------------------------------------ look-alikes

/// `NAMES_SKELETON_GUARD`: `1` turns the look-alike guard on; unset, empty or `0` leaves it off.
pub fn skeleton_guard_from_env() -> Result<bool> {
    match std::env::var("NAMES_SKELETON_GUARD").ok().as_deref().map(str::trim) {
        None | Some("") | Some("0") => Ok(false),
        Some("1") => Ok(true),
        Some(_) => anyhow::bail!("NAMES_SKELETON_GUARD: 0 or 1"),
    }
}

/// The gate's look-alike index: skeleton (p00r_sdk::names::skeleton) → the labels it vouched with
/// that skeleton, in `INTENTS/names/skeletons.json` (written by the executor when it signs a
/// voucher, read by the endpoint when `NAMES_SKELETON_GUARD=1`). Labels only, no owner, no code:
/// the same labels the registry's `Claimed` events publish.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SkeletonIndex(pub std::collections::BTreeMap<String, std::collections::BTreeMap<String, B256>>);

impl SkeletonIndex {
    pub fn path(dir: &Path) -> PathBuf {
        dir.join("skeletons.json")
    }

    pub fn load(dir: &Path) -> Self {
        let Some(v) = std::fs::read(Self::path(dir)).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else { return Self::default() };
        let mut m = std::collections::BTreeMap::new();
        for (sk, labels) in v.as_object().into_iter().flatten() {
            let e: std::collections::BTreeMap<String, B256> = labels.as_object().into_iter().flatten().filter_map(|(l, h)| Some((l.clone(), h.as_str()?.parse().ok()?))).collect();
            m.insert(sk.clone(), e);
        }
        Self(m)
    }

    pub fn record(&mut self, label: &str, lh: B256) {
        self.0.entry(p00r_sdk::names::skeleton(label)).or_default().insert(label.to_string(), lh);
    }

    /// The labelhashes of the vouched labels that read like `label` (itself included if vouched).
    pub fn alike(&self, label: &str) -> Vec<B256> {
        self.0.get(&p00r_sdk::names::skeleton(label)).map(|e| e.values().copied().collect()).unwrap_or_default()
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        std::fs::create_dir_all(dir)?;
        let v: serde_json::Map<String, Value> = self.0.iter().map(|(k, e)| (k.clone(), json!(e.iter().map(|(l, h)| (l.clone(), json!(h.to_string()))).collect::<serde_json::Map<_, _>>()))).collect();
        let p = Self::path(dir);
        let tmp = p.with_extension("tmp");
        std::fs::write(&tmp, Value::Object(v).to_string())?;
        std::fs::rename(&tmp, &p)?;
        Ok(())
    }
}

/// What the gate vouches in the proof of concept: `[a-z0-9-]`, 3 to 63 bytes, no hyphen first or
/// last, and the registry's own filter (no `--` at bytes 3-4). Such a label is its own ENSIP-15
/// normalization. Err: the refusal code.
pub fn vouchable(label: &str) -> std::result::Result<(), &'static str> {
    let b = label.as_bytes();
    if !(3..=p00r_sdk::names::MAX_LABEL).contains(&b.len()) || !b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-') || b[0] == b'-' || b[b.len() - 1] == b'-' {
        return Err("label_not_vouched");
    }
    p00r_sdk::names::labelhash(label).map(|_| ()).map_err(|_| "label_not_vouched")
}

/// The one-use invite tag of a code: `HMAC-SHA256(key, "p00rnames/v1 invite" ‖ code_hash)`, with
/// `code_hash` the faucet's `SHA-256("p00r-faucet/v1 code" ‖ code)`.
pub fn invite_tag(key: &[u8; 32], code_hash: &[u8; 32]) -> B256 {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("any key length");
    m.update(b"p00rnames/v1 invite");
    m.update(code_hash);
    B256::from_slice(&m.finalize().into_bytes())
}

/// The tag key: `INTENT_NAMES_TAG_KEY_FILE` (32 bytes, 0x hex). On the local chains (31337,
/// 31338) without it, a public fixture, said so in the log; refused on every other chain.
pub fn tag_key_from_env(chain_id: u64) -> Result<([u8; 32], bool)> {
    match std::env::var("INTENT_NAMES_TAG_KEY_FILE").ok().filter(|s| !s.trim().is_empty()) {
        Some(p) => {
            let t = std::fs::read_to_string(p.trim()).context("INTENT_NAMES_TAG_KEY_FILE: can't read it")?;
            let b = alloy_primitives::hex::decode(t.trim()).context("INTENT_NAMES_TAG_KEY_FILE: 32 bytes as hex")?;
            Ok((b.try_into().map_err(|_| anyhow::anyhow!("INTENT_NAMES_TAG_KEY_FILE: 32 bytes as hex"))?, false))
        }
        None => {
            anyhow::ensure!(crate::swapdesk::LOCAL_CHAINS.contains(&chain_id), "set INTENT_NAMES_TAG_KEY_FILE (32 random bytes as hex, mode 0600): the invite tags' key; a fixture key is for the local chains only");
            Ok((*keccak256(b"p00rnames local-testing fixture tag key (public)"), true))
        }
    }
}

/// `INTENT_NAMES`: the `P00rNameRegistry` the endpoint takes name intents for and the executor
/// sends them to; unset or empty, none.
pub fn registry_from_env() -> Result<Option<Address>> {
    std::env::var("INTENT_NAMES").ok().filter(|s| !s.trim().is_empty()).map(|s| s.trim().parse::<Address>()).transpose().context("INTENT_NAMES")
}

/// Where accepted name intents wait for the executor.
pub fn names_dir(intents_dir: &Path) -> PathBuf {
    intents_dir.join("names")
}

/// Every name intent in `dir`.
pub fn scan(dir: &Path) -> Vec<(PathBuf, Result<NameIntent>)> {
    let Ok(rd) = std::fs::read_dir(dir) else { return vec![] };
    let mut v: Vec<_> = rd
        .flatten()
        .map(|d| d.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json") && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("name-")))
        .map(|p| {
            let r = std::fs::read(&p).map_err(anyhow::Error::from).and_then(|b| NameIntent::from_json(&serde_json::from_slice(&b)?));
            (p, r)
        })
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

fn view<C: SolCall>(evm: &crate::rpc::Evm, to: Address, c: C) -> Result<C::Return> {
    Ok(C::abi_decode_returns(&evm.call(to, c.abi_encode())?)?)
}

/// The executor's check at start: the registry's gate must be this executor's key (it signs the
/// vouchers), or 0 (open claims). Returns the gate.
pub fn check_gate(evm: &crate::rpc::Evm, registry: Address) -> Result<Address> {
    let gate = view(evm, registry, IP00rNameRegistry::gateCall {})?;
    anyhow::ensure!(gate == Address::ZERO || gate == evm.from, "the P00rNameRegistry at {registry} has gate {gate}, not this executor {}: its vouchers would be refused", evm.from);
    Ok(gate)
}

/// How long a voucher the executor signs holds (it is sent at once).
pub const VOUCHER_SECS: u64 = 900;

/// What one name intent came to in a round.
#[derive(Debug, PartialEq, Eq)]
pub enum Sent {
    Mined(B256),
    /// Dropped for good, with why.
    Dropped(String),
    /// Kept for the next round, with why.
    Kept(String),
}

/// The executor's step: every queued name intent in `dir`, checked against the chain again and
/// sent (`claim` with the gate's voucher). `done` holds the digests already settled.
pub fn send_queued(evm: &crate::rpc::Evm, registry: Address, gate: Address, dir: &Path, done: &mut std::collections::BTreeSet<B256>, log: &dyn Fn(&str)) -> Result<Vec<(PathBuf, Sent)>> {
    let found = scan(dir);
    let mut out = vec![];
    if found.is_empty() {
        return Ok(out);
    }
    let (now, chain) = (evm.timestamp()?, evm.chain_id()?);
    for (path, n) in found {
        let n = match n {
            Ok(n) => n,
            Err(e) => {
                log(&format!("skip unreadable name intent {}: {e:#}", path.display()));
                continue;
            }
        };
        let Ok(d) = n.digest() else { continue };
        if done.contains(&d) {
            continue;
        }
        let r = send_one(evm, registry, gate, &n, now, chain, dir);
        match &r {
            Sent::Mined(tx) => {
                done.insert(d);
                log(&format!("ok   name {} of {} (nonce {}), unpaid", n.op.as_str(), n.owner, n.nonce));
                crate::intentapi::mark(&path, "mined", Some(*tx), None);
                let _ = std::fs::rename(&path, path.with_extension("done"));
            }
            Sent::Dropped(why) => {
                done.insert(d);
                log(&format!("drop name {} of {}: {why}", n.op.as_str(), n.owner));
                crate::intentapi::mark(&path, "refused", None, Some(why));
                let _ = std::fs::rename(&path, path.with_extension("dropped"));
            }
            Sent::Kept(why) => crate::intentapi::mark(&path, "queued", None, Some(why)),
        }
        out.push((path, r));
    }
    Ok(out)
}

fn short(s: &str) -> String {
    s.chars().take(160).collect()
}

fn send_one(evm: &crate::rpc::Evm, registry: Address, gate: Address, n: &NameIntent, now: u64, chain: u64, dir: &Path) -> Sent {
    use IP00rNameRegistry as R;
    if n.verify_with(&|w, d, s| erc1271_ok(evm, w, d, s)).is_err() || n.chain != chain || n.registry != registry {
        return Sent::Dropped("invalid".into());
    }
    if n.deadline < now + 30 {
        return Sent::Dropped("expired".into());
    }
    let Ok(lh) = n.labelhash() else { return Sent::Dropped("invalid label".into()) };
    let rec = match view(evm, registry, R::recordOfCall { lh }) {
        Ok(r) => r,
        Err(e) => return Sent::Kept(format!("chain unavailable: {}", short(&e.to_string()))),
    };
    // 2026-12-09: a transfer whose clear landed in an earlier round (the transfer did not): the
    // record is empty at the clear's nonce, and only the transfer is left.
    let empty = rec.p00lAddrHash == B256::ZERO && rec.extHash == B256::ZERO && rec.evmOptIn == Address::ZERO;
    let clear_done = n.clears() && rec.nonce == n.first_nonce() && empty;
    let first = if clear_done { n.nonce } else { n.first_nonce() };
    // N-01: the registry takes exactly the record's next nonce; anything else can never be sent.
    if first <= rec.nonce {
        return Sent::Dropped("the record's nonce is as high (a later intent won)".into());
    }
    if u64::from(first) != u64::from(rec.nonce) + 1 {
        return Sent::Dropped(format!("nonce {first} is not the record's next ({})", u64::from(rec.nonce) + 1));
    }
    // N-04: an owner intent signed under an earlier claim of the label.
    if !n.op.claims() && n.generation != rec.generation {
        return Sent::Dropped(format!("signed under generation {}, the record is at {}", n.generation, rec.generation));
    }
    let mut voucher = None;
    if n.op.claims() {
        match view(evm, registry, R::availableCall { lh }) {
            Ok(false) => return Sent::Dropped("taken".into()),
            Err(e) => return Sent::Kept(format!("chain unavailable: {}", short(&e.to_string()))),
            Ok(true) => {}
        }
        // N-02: a sunrise claim needs the gate's voucher too (one name per invite).
        if gate != Address::ZERO {
            match view(evm, registry, R::inviteUsedCall { inviteTag: n.invite_tag }) {
                Ok(true) => return Sent::Dropped("invite code already used for a name".into()),
                Err(e) => return Sent::Kept(format!("chain unavailable: {}", short(&e.to_string()))),
                Ok(false) => {}
            }
            // R6: one invite code a label in any 24 hours.
            let mut locks = VouchLocks::load(dir);
            if locks.locked(lh, n.invite_tag, now) {
                return Sent::Dropped("the label was vouched for another invite code in the last 24 h".into());
            }
            let vd = now + VOUCHER_SECS;
            let digest = n.names().voucher_digest(lh, n.owner, n.invite_tag, false, vd);
            match evm.sign_hash(digest) {
                Ok(sig) => voucher = Some((Bytes::from(sig.to_vec()), vd)),
                Err(e) => return Sent::Kept(format!("can't sign the voucher: {}", short(&e.to_string()))),
            }
            // Recorded before the voucher leaves: a crash after the send cannot free the label.
            locks.record(lh, n.invite_tag, now);
            if let Err(e) = locks.save(dir) {
                return Sent::Kept(format!("can't record the voucher: {}", short(&e.to_string())));
            }
            // The look-alike index, guard on or off, so turning the guard on finds the names
            // vouched before.
            let mut idx = SkeletonIndex::load(dir);
            idx.record(&n.label, lh);
            if let Err(e) = idx.save(dir) {
                return Sent::Kept(format!("can't record the label's skeleton: {}", short(&e.to_string())));
            }
        }
    } else if rec.owner != n.owner || u64::from(rec.expires) + if n.op == Op::Renew { 30 * 86_400 } else { 0 } < now {
        return Sent::Dropped("not the name's owner, or the name is not active".into());
    }
    let data = match n.calldata(voucher) {
        Ok(d) => d,
        Err(e) => return Sent::Dropped(format!("invalid: {}", short(&e.to_string()))),
    };
    // The clear first (an update to empty fields by the owner, at the nonce before the
    // transfer's), mined before the transfer is estimated.
    if n.clears() && !clear_done {
        let clear = match n.clear_calldata() {
            Ok(d) => d,
            Err(e) => return Sent::Dropped(format!("invalid clear: {}", short(&e.to_string()))),
        };
        if let Err(e) = evm.estimate(registry, &clear, U256::ZERO) {
            return Sent::Kept(format!("the clear would revert: {}", short(&e.to_string())));
        }
        if let Err(e) = evm.send(registry, clear, U256::ZERO) {
            return Sent::Kept(format!("the clear's send failed: {}", short(&e.to_string())));
        }
    }
    if let Err(e) = evm.estimate(registry, &data, U256::ZERO) {
        return Sent::Kept(format!("would revert: {}", short(&e.to_string())));
    }
    match evm.send(registry, data, U256::ZERO) {
        Ok(tx) => Sent::Mined(tx),
        Err(e) => Sent::Kept(format!("send failed: {}", short(&e.to_string()))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evmkey::HotKey;

    fn sign(k: &HotKey, d: B256) -> Bytes {
        Bytes::from(crate::ticket::sign(k, d).unwrap().to_vec())
    }

    pub(crate) fn claim(k: &HotKey, label: &str) -> NameIntent {
        let mut n = NameIntent {
            chain: 84532,
            registry: Address::repeat_byte(0x4e),
            op: Op::Claim,
            label: label.into(),
            owner: k.address,
            p00l_addr_hash: B256::repeat_byte(7),
            zcash_shielded: Bytes::from_static(b"u1test"),
            resolver_ref: Bytes::new(),
            evm_opt_in: Address::ZERO,
            new_owner: Address::ZERO,
            nonce: 1,
            deadline: 2_000_000_000,
            generation: 0,
            sig: Bytes::new(),
            invite_tag: B256::repeat_byte(9),
            ens_deadline: 0,
            ens_sig: Bytes::new(),
            erc1271: false,
            clear_sig: Bytes::new(),
        };
        n.sig = sign(k, n.digest().unwrap());
        n
    }

    #[test]
    fn a_claim_round_trips_and_verifies() {
        let k = HotKey::generate().unwrap();
        let n = claim(&k, "alice");
        n.verify().unwrap();
        let back = NameIntent::from_json(&n.to_json()).unwrap();
        assert_eq!(back, n);
        assert!(n.file_name().unwrap().starts_with("name-"));
        // Another field than the one signed: refused.
        let mut x = n.clone();
        x.p00l_addr_hash = B256::repeat_byte(8);
        assert!(x.verify().is_err());
        let mut x = n.clone();
        x.label = "bob".into();
        assert!(x.verify().is_err());
        // The calldata names the label, the owner and the voucher.
        let cd = n.calldata(Some((Bytes::from(vec![1u8; 65]), 99))).unwrap();
        let c = IP00rNameRegistry::claimCall::abi_decode(&cd).unwrap();
        assert_eq!((c.label.as_str(), c.owner, c.v.inviteTag, c.v.deadline, c.a.nonce), ("alice", k.address, B256::repeat_byte(9), 99, 1));
    }

    #[test]
    fn the_sdk_digests_match_the_intents() {
        let k = HotKey::generate().unwrap();
        let mut n = claim(&k, "alice");
        n.op = Op::Renew;
        n.nonce = 2;
        n.generation = 1;
        let d = n.digest().unwrap();
        assert_eq!(d, p00r_sdk::names::Names::new(84532, n.registry).renew_digest(keccak256(b"alice"), 1, 2, n.deadline));
        n.generation = 2;
        assert_ne!(n.digest().unwrap(), d, "the generation is signed (N-04)");
        n.generation = 1;
        // A sunrise's ENS signature names the claim's nonce (N-04).
        n.op = Op::Sunrise;
        let s1 = n.sunrise_digest().unwrap();
        n.nonce = 3;
        assert_ne!(n.sunrise_digest().unwrap(), s1);
        assert_eq!(s1, p00r_sdk::names::Names::new(84532, n.registry).sunrise_digest(keccak256(b"alice"), n.owner, 2, n.ens_deadline));
        // A sunrise claim carries the voucher (N-02).
        let cd = n.calldata(Some((Bytes::from(vec![1u8; 65]), 99))).unwrap();
        let c = IP00rNameRegistry::claimSunriseCall::abi_decode(&cd).unwrap();
        assert_eq!((c.v.inviteTag, c.v.deadline), (n.invite_tag, 99));
        n.nonce = 2;
        n.op = Op::Transfer;
        n.new_owner = Address::repeat_byte(3);
        n.sig = sign(&k, n.digest().unwrap());
        n.verify().unwrap();
        n.new_owner = Address::ZERO;
        assert!(n.verify().is_err(), "transfer to 0");
    }

    #[test]
    fn the_gate_vouches_plain_labels_only() {
        for ok in ["alice", "abc", "a-b", "p00r-2", &"a".repeat(63)] {
            assert_eq!(vouchable(ok), Ok(()), "{ok}");
        }
        for bad in ["ab", "Alice", "-ab", "ab-", "ab--c", "ñandú", "al ice", "a.b", &"a".repeat(64), "xn--abc"] {
            assert_eq!(vouchable(bad), Err("label_not_vouched"), "{bad}");
        }
        // The labels the wallets read (p00r-sdk's names-labels-v1.json): the gate vouches exactly
        // those the web app's and the CLI's `claimable` take, so neither sends a claim it refuses.
        let f: Value = serde_json::from_str(include_str!("../../p00r-sdk/tests/vectors/names-labels-v1.json")).unwrap();
        for c in f["cases"].as_array().unwrap() {
            if let Some(l) = c["label"].as_str() {
                assert_eq!(vouchable(l).is_ok(), c["claimable"].as_bool().unwrap(), "{l}");
            }
        }
    }

    #[test]
    fn invite_tags_are_keyed_and_one_per_code() {
        let h1 = p00r_faucet::relaycodes::code_hash("p00r-0123456789abcdef0123456789abcdef");
        let h2 = p00r_faucet::relaycodes::code_hash("p00r-0123456789abcdef0123456789abcdee");
        let (k1, k2) = ([1u8; 32], [2u8; 32]);
        assert_eq!(invite_tag(&k1, &h1), invite_tag(&k1, &h1));
        assert_ne!(invite_tag(&k1, &h1), invite_tag(&k1, &h2));
        assert_ne!(invite_tag(&k1, &h1), invite_tag(&k2, &h1), "another key, another tag: the faucet's records alone do not give it");
        assert_ne!(invite_tag(&k1, &h1), B256::from(h1));
    }

    /// R2: an ERC-1271 owner's intent is checked by the contract's answer, never by ECDSA, and
    /// round-trips with a longer signature (a 2-of-3 Safe's is 195 bytes).
    #[test]
    fn an_erc1271_owner_is_checked_on_chain() {
        let k = HotKey::generate().unwrap();
        let mut n = claim(&k, "safe-name");
        n.owner = Address::repeat_byte(0x5a);
        n.sig = Bytes::from(vec![7u8; 195]);
        assert!(n.verify().is_err(), "not by ECDSA");
        n.erc1271 = true;
        assert!(n.verify().is_err(), "verify() refuses to judge an ERC-1271 owner");
        let d = n.digest().unwrap();
        let sig = n.sig.clone();
        let accepts = move |w: Address, h: B256, s: &[u8]| w == Address::repeat_byte(0x5a) && h == d && s == sig.as_ref();
        n.verify_with(&accepts).unwrap();
        assert!(n.verify_with(&|_, _, _| false).is_err());
        let back = NameIntent::from_json(&n.to_json()).unwrap();
        assert_eq!(back, n);
        let mut j = n.to_json();
        j["erc1271"] = json!(false);
        assert!(NameIntent::from_json(&j).is_err(), "a 195-byte signature is not an EOA's");
    }

    /// R6: a label is vouched for one invite tag at most in any 24 hours (fuzzed over times and
    /// tags); the same tag again is the same claim resent and passes.
    #[test]
    fn one_voucher_a_label_a_day() {
        let dir = std::env::temp_dir().join(format!("p00r-vouch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (lh, a, b) = (B256::repeat_byte(1), B256::repeat_byte(0xa), B256::repeat_byte(0xb));
        let mut l = VouchLocks::load(&dir);
        assert!(!l.locked(lh, a, 1000));
        l.record(lh, a, 1000);
        l.save(&dir).unwrap();
        let l = VouchLocks::load(&dir);
        assert!(!l.locked(lh, a, 1001), "the same claim resent");
        assert!(l.locked(lh, b, 1001));
        assert!(l.locked(lh, b, 1000 + VOUCH_LOCK_SECS - 1));
        assert!(!l.locked(lh, b, 1000 + VOUCH_LOCK_SECS));
        assert!(!l.locked(B256::repeat_byte(2), b, 1001), "another label");
        // Fuzz: a deterministic stream of (time, tag) events against a model.
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut locks = VouchLocks::default();
        let mut model: Option<(u64, u8)> = None;
        let mut t = 0u64;
        for _ in 0..5000 {
            t += next() % 20_000;
            let tag = (next() % 3) as u8;
            let want = model.is_some_and(|(mt, mg)| mg != tag && t < mt + VOUCH_LOCK_SECS);
            assert_eq!(locks.locked(lh, B256::repeat_byte(tag), t), want, "at {t}");
            if !want {
                locks.record(lh, B256::repeat_byte(tag), t);
                model = Some((t, tag));
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// R7: nothing here writes a reverse record or a primary name, on any chain: every call a
    /// name intent can become is one of the registry's six, none of ENS's reverse setters.
    #[test]
    fn no_reverse_records() {
        let k = HotKey::generate().unwrap();
        let reverse = [
            alloy_primitives::keccak256("setName(string)")[..4].to_vec(),
            alloy_primitives::keccak256("setNameForAddr(address,address,address,string)")[..4].to_vec(),
            alloy_primitives::keccak256("setReverseRecord(string)")[..4].to_vec(),
        ];
        let allowed = [
            IP00rNameRegistry::claimCall::SELECTOR,
            IP00rNameRegistry::claimSunriseCall::SELECTOR,
            IP00rNameRegistry::updateCall::SELECTOR,
            IP00rNameRegistry::renewCall::SELECTOR,
            IP00rNameRegistry::transferCall::SELECTOR,
            IP00rNameRegistry::releaseCall::SELECTOR,
        ];
        for op in [Op::Claim, Op::Sunrise, Op::Update, Op::Renew, Op::Transfer, Op::Release] {
            let mut n = claim(&k, "alice");
            n.op = op;
            n.new_owner = Address::repeat_byte(3);
            let cd = n.calldata(Some((Bytes::from(vec![1u8; 65]), 9))).unwrap();
            assert!(allowed.contains(&cd[..4].try_into().unwrap()), "{op:?}");
            assert!(!reverse.iter().any(|r| r[..] == cd[..4]), "{op:?}");
        }
        // And no source of the names code calls one.
        for f in ["names.rs", "nameresolver.rs", "namesweep.rs"] {
            let src = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join(f)).unwrap();
            let call = ["setName", "(", "\""].concat();
            assert!(!src.contains(&call) && !src.contains(&["Reverse", "Registrar"].concat()), "{f}");
        }
    }
}
