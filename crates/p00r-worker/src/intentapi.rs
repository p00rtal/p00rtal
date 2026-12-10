//! The **intent endpoint** (roadmap F23, DECISIONS 2026-12-01; local testing): the web app hands
//! a visitor's signed intents to the house executor over HTTP instead of the shared `INTENTS` and
//! `FRONT_OFFERS` directories. It runs inside the `executor` role when `INTENT_LISTEN` is set.
//!
//! - `POST /v1/intent`: one signed item, in one of three forms:
//!   - the web app's (`web/app/transport.js`): `{"v":1,"kind":"open"|"reserve"|"withdraw"|"claim",
//!     "message":<the SDK envelope without its sig>,"sig":"0x…"}`;
//!   - the envelope the SDK-WASM's `envelopeFromSignature` returns (`{"v":2,…}`, the worker's own
//!     file format), as it is;
//!   - `{"v":1,"kind":"<primaryType>","message":{…},"sig":"0x…"}` with the `message` of the typed
//!     data the SDK-WASM's `typedData` built (`uint64` and `uint256` as decimal strings, `uint8`
//!     to `uint32` as numbers): `OpenIntent`, `ReserveIntent`, `WithdrawIntent`, `ClaimIntent`
//!     (plus `"data"`), `Front` (plus optional `"claimantSig"` and `"kit"`), `ReleaseUnserved`,
//!     and `permit` (a zZEC EIP-2612 permit for the escrow, sent by the executor before the
//!     intents of its round, unpaid), and `register` (below).
//!   Answers 202 `{"id":"…","state":"queued"}`.
//! - `POST /v1/intent` with `"kind":"kit"` (W5a, F30): the beneficiary of a fill this executor
//!   sponsors hands over its **claim kit**, so the executor claims within its head start
//!   (`sponsored` in src/executor.rs) instead of the beneficiary's fallback `claimWithSig`,
//!   which forfeits the sponsor's bonds. `{"v":1,"kind":"kit","message","sig","dispute"}`: the
//!   claim as a signed `ClaimIntent` in either form above (the SDK envelope without its `sig`, or
//!   the typed `message` plus `"data"`), which authenticates the beneficiary and binds the fill,
//!   checkpoint, lane, payment tag and data; and `dispute`, the payer's dispute record for the
//!   same fill, lane and tag (`{"fillId","lane","tag","txid","index","opening"}`, required for
//!   Lane P). The intent is never executed: the kit is sealed under the kit key (src/kit.rs),
//!   replacing an earlier kit of that fill. Refused unless the fill is ours (`not_our_fill`), the
//!   signer its beneficiary (`not_beneficiary`) and its claim open to us now
//!   (`claim_not_open`): we are its claimant, or (W7b, early fronting on) the house fronter
//!   `INTENT_FRONTER` is, after an early front; the fronter then claims with the kit. Answers 202 `{"id":"kit-<fill>","state":"stored"}`; the visitor
//!   watches the chain for the claim.
//! - **A hidden registration** (DECISIONS 2026-11-30, "the demo's sign-up"): `{"v":1,
//!   "kind":"register","message":{"workerKey","claimCommitment","nonce","deadline"},"sig"}`, the
//!   SDK's `Register` typed data for the `TesterRegistry` at `INTENT_REGISTRY` (an optional
//!   `domain` must name it). The executor sends `register` for it, unpaid, as for a permit: the
//!   visitor needs no ETH. The commitment is `keccak256(abi.encode(claimAddress, salt))`, made in
//!   the tab; the endpoint sees the hash only, never the address or the salt. Refused without
//!   `INTENT_REGISTRY` (`unsupported_kind`), for a house key (`excluded`: the registry refuses
//!   them), once the registry is frozen (`frozen`), and for a nonce not above the stored one
//!   (`nonce_used`). Queued in `INTENTS/registers`.
//! - **A tester badge** (2026-12-07, replacing the registration in the web app): `{"v":1,
//!   "kind":"badge","message":{"recipient","feedbackHash","referrer","deadline","nonce"},"sig","activity",
//!   "feedback"?}`, the SDK's `Badge` typed data for the `TesterBadge` at `INTENT_BADGE`, signed by
//!   the trip key (the signer is the key the signature recovers to). `activity` names the
//!   signer's use of the bridge, checked on chain with two getters at most: `{"fillId":"<dec>"}`, a
//!   **settled** fill whose beneficiary or whose order's locker is the signer, or
//!   `{"orderId":"0x…"}`, a **cancelled** order the signer locked (`no_activity` otherwise). The
//!   optional `feedback` (at most 1,000 characters) must hash (keccak256 of its UTF-8) to
//!   `feedbackHash`, and travels sealed once the seal key is published (`unsealed`); it is kept
//!   in `INTENTS/feedback/<feedbackHash>.txt`, the text only, and only its hash goes on chain.
//!   Refused without `INTENT_BADGE` (`unsupported_kind`), after `closeAt` (`closed`), for a house
//!   key as signer or recipient (`excluded`), and when the signer or the recipient has a badge
//!   (`has_badge`, `recipient_has_badge`), and for a `referrer` (the inviting badge's id, 0 for
//!   none: one level, a count only) that is not a minted badge (`bad_referrer`). Queued in
//!   `INTENTS/badges`; one queued badge per signer at a time.
//! - **A p00l key registration** (2026-12-07, the short p00l address): `{"v":1,"kind":"keyreg",
//!   "message":{"owner","pk","kpk","ekHash","nonce","deadline"},"ek","sig"}`, the SDK's `P00lKey`
//!   typed data for the `P00lKeyRegistry` at `INTENT_KEYREG`, signed by `owner` (the 0x address
//!   that will receive at the p00l address version 5 `(pk, kpk, ekHash)`), with `ek` the full
//!   ML-KEM-768 key (1,184 bytes) the registry publishes. Checked here before anything is
//!   written: the signature recovers to `owner` (`bad_signature`), `ek` is 1,184 bytes
//!   (`bad_key_length`) and `keccak256("p00rPool_EKhash5" ‖ ek)` is `ekHash` (`wrong_hash`), the
//!   fields are nonzero and `pk`'s eight 32-bit lanes are below BabyBear's modulus
//!   (`bad_message`), and the nonce is above the owner's stored one (`nonce_used`). Refused
//!   without `INTENT_KEYREG` (`unsupported_kind`). Queued in `INTENTS/keyregs`, one per owner: a
//!   higher nonce replaces a queued one (its status reads `refused`, `replaced`), a lower or
//!   equal one is refused (`nonce_pending`). The executor sends `register`, unpaid, with `ek`
//!   left out when the address's key is already published.
//! - **C3, an exit's receivers**: an `open` item (the web app's form or the typed form) may carry `"receivers"`, the
//!   visitor's one-time Lane P receivers for an exit (`{"lane":"P","leaves":[{"addr","salt"}]}`,
//!   256 leaves: the file the house user publishes, `lanep::ShieldedReceivers`), made in the tab
//!   from its own Zcash account. Refused unless the order is an exit (direction 0) and the file
//!   opens its `recvRoot` (`bad_receivers`, `receivers_mismatch`; `no_receivers` in a build
//!   without the Zcash wallet), and, once the seal key is published, unless the body is sealed
//!   (`unsealed`). Accepted, the file is written as `<RECEIVERS>/<recvRoot>.json` beside the
//!   queued intent: the executor's own receivers directory, which the house LPs read as
//!   RECEIVERS_ALSO and the web box does not serve. Only the house LP and the tab learn the
//!   addresses; the chain holds the root only, as for any order.
//! - `GET /v1/intent/<id>`: `{"id","state","tx"?,"reason"?}`, `state` one of `queued`, `sent`,
//!   `mined` (with `tx`), `refused` (with `reason`; final). A queued intent the executor can't
//!   take yet carries its reason in `note`.
//! - **Open fronting** (src/fronters.rs; an internal record §6): `POST` of
//!   `{"v":1,"kind":"quote","message":{"chain","escrow","fronter","tiers","maxZat","expires"},
//!   "sig"}`, a fronter's signed discount per confirmation tier, stored as its latest (202
//!   `stored`) when `INTENT_FRONTERS` admits it; `GET /v1/intent/quotes`: `{"quotes":[…],"now"}`,
//!   the live ones, early tiers only from fronters the executor consents to. A front offer may
//!   name fronter 0 or any fronter the set admits.
//! - `OPTIONS`: the CORS preflight. Only origins in `INTENT_CORS_ORIGINS` (comma-separated,
//!   default none: the web app is served from our own origin, behind the same proxy) get CORS
//!   headers; a preflight from any other origin is refused (403).
//!
//! **Checks before anything is queued** (each a refusal code; nothing is written on a refusal):
//! size (`too_large`), form (`bad_json`, `bad_version`, `bad_kind`, `bad_message`,
//! `unsupported_kind`), the escrow's domain (`wrong_deployment`: chain id and escrow), the
//! signature recovering to the signer the action names (`bad_signature`, low `s` only), the SDK's
//! stateless rules (`bad_intent`: integrator cap, an order's own rules, claim data against its
//! hash), the deadline between `INTENT_DEADLINE_LEAD` (60 s) and `INTENT_MAX_TTL` (1 day) ahead of
//! the chain's time (`outside_window`), `maxFee` at most `INTENT_MAX_FEE_ZAT` (1 ZEC;
//! `fee_too_high`), an executor of 0 or this one (`not_our_executor`; a front's fronter 0 or
//! `INTENT_FRONTER`), the nonce unused on chain (`nonce_used`) and not taken by another queued
//! intent (`nonce_pending`), a claim's or release's fill and its beneficiary (`unknown_fill`,
//! `not_beneficiary`; a release needs a fill this executor sponsors, `not_our_fill`), and the
//! rate limits (429 `rate_limited`): `INTENT_SIGNER_MAX` (10) per signer and `INTENT_SOURCE_MAX`
//! (120) per source in `INTENT_WINDOW` (3600) seconds. A source is the request's `Origin` (none
//! is one source): rate limits key on keys, never on IPs (an internal record),
//! and behind the proxy every visitor is one peer anyway. Counts live in memory only.
//!
//! **Hand-off.** An accepted intent is written where a file intent would be (`intents::post` to
//! `INTENTS`, `front::post_offer` to `FRONT_OFFERS`, a release to `INTENTS/releases`, a permit to
//! `INTENTS/permits`, a registration to `INTENTS/registers`, a badge to `INTENTS/badges`, a p00l key
//! registration to `INTENTS/keyregs`), with a
//! `<id>.status` beside it; the executor (and the fronter) read it in their next round, recheck
//! everything against the chain as for any file, and update the status. The same body posted
//! twice gets the same id.
//!
//! **Listening.** `INTENT_LISTEN=127.0.0.1:PORT` or `unix:/path`, never a public address (as the
//! pool relayer's `POOLRELAY_LISTEN`): the web box proxies `/v1/intent`. Logs hold a request tag,
//! the kind and the outcome code, never an address, a signature or an IP.

use crate::front::Offer;
use crate::intents::{self, Action, Envelope};
use crate::{ClaimIntent, FrontAuth, Intent, Order, PremiumSchedule, ReserveIntent, WithdrawIntent};
use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_sol_types::SolCall;
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};

pub const PATH: &str = "/v1/intent";
/// The largest request body: the SDK's largest envelope (a claim with 32 KiB of data, as hex)
/// plus room for a front offer's claim kit.
pub const MAX_BODY: usize = p00r_sdk::envelope::MAX_ENVELOPE_JSON + 16 * 1024;
/// The largest sealed body (PQ4, src/pqseal.rs): a [`MAX_BODY`] item in the hybrid sealed box.
pub const MAX_SEALED: usize = crate::pqseal::sealed_len(MAX_BODY);
/// The most header bytes read.
const MAX_HEAD: usize = 8 * 1024;
/// Rate-limit table sizes (signers, sources); a full table refuses new keys (`busy`).
const MAX_KEYS: usize = 10_000;

/// A refusal code (`[a-z_]`).
type Refusal = &'static str;

/// What the endpoint reads from the chain.
pub trait Chain {
    /// The executor's address (the sponsor of its reserve intents).
    fn me(&self) -> Address;
    /// The latest block's timestamp.
    fn now(&self) -> Result<u64>;
    /// `frontNonceUsed(signer, nonce)`: the bitmap fronts and intents share.
    fn nonce_used(&self, signer: Address, nonce: U256) -> Result<bool>;
    /// A fill's `(filler, beneficiary)`, None if there is no such fill.
    fn fill(&self, id: U256) -> Result<Option<(Address, Address)>>;
    /// zZEC's `name()`, its EIP-2612 domain name.
    fn token_name(&self) -> Result<String>;
    /// zZEC's `nonces(owner)`: the nonce the owner's next permit must carry.
    fn permit_nonce(&self, owner: Address) -> Result<U256>;
    /// Whether the house may claim the fill now: reserved, no claim on it, and the escrow's
    /// `claimant` is us (a sponsored fill within its head start, never fronted) or, with early
    /// fronting on (W7b, src/early.rs), the house fronter `INTENT_FRONTER` after an early front.
    fn claim_open(&self, id: U256) -> Result<bool>;
    /// `TesterRegistry` at `registry`: `key`'s stored nonce (`recordOf`), whether it is a house
    /// key (`isExcluded`), and whether the registry is frozen.
    fn registry_state(&self, registry: Address, key: Address) -> Result<RegistryState>;
    /// `TesterBadge` at `badge`: whether it is closed, whether `signer` or `recipient` is a house
    /// key, and whether either has a badge already.
    fn badge_state(&self, badge: Address, signer: Address, recipient: Address) -> Result<BadgeState>;
    /// `P00lKeyRegistry` at `registry`: `owner`'s stored nonce (`keyOf`).
    fn keyreg_nonce(&self, registry: Address, owner: Address) -> Result<u64>;
    /// `P00rNameRegistry` at `registry`: what a name intent for `lh` is checked against, with
    /// whether `addr_hash` (0: none) is published in the registry's key registry.
    fn name_state(&self, _registry: Address, _lh: B256, _addr_hash: B256) -> Result<NameState> {
        anyhow::bail!("no name registry")
    }
    /// `P00rNameRegistry.inviteUsed(tag)`.
    fn invite_used(&self, _registry: Address, _tag: B256) -> Result<bool> {
        anyhow::bail!("no name registry")
    }
    /// R2: whether the contract `who` accepts `sig` over `digest` (ERC-1271).
    fn erc1271(&self, _who: Address, _digest: B256, _sig: &[u8]) -> Result<bool> {
        Ok(false)
    }
    /// A **settled** fill's beneficiary and its order's locker; None for any other fill.
    fn settled_fill(&self, id: U256) -> Result<Option<(Address, Address)>>;
    /// A **cancelled** order's locker; None for any other order.
    fn cancelled_order(&self, id: B256) -> Result<Option<Address>>;
}

/// What the endpoint reads from `TesterBadge` before it queues a badge.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BadgeState {
    pub closed: bool,
    pub signer_excluded: bool,
    pub recipient_excluded: bool,
    pub signer_has: bool,
    pub recipient_has: bool,
    /// `totalSupply`: badge ids are 1 to it.
    pub supply: u64,
}

/// What the endpoint reads from `P00rNameRegistry` before it queues a name intent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NameState {
    /// The record as stored (`recordOf`; owner 0: never claimed, or released).
    pub owner: Address,
    pub expires: u64,
    pub nonce: u32,
    /// How many claims the label has had; the owner intents name it (audit N-04).
    pub generation: u32,
    /// `available(lh)`: claimable now (ignoring vouchers and reserved labels).
    pub available: bool,
    pub reserved: bool,
    /// The registry's voucher signer (0: open claims).
    pub gate: Address,
    pub in_sunrise: bool,
    /// The ENS owner source's owner of `label.eth` (0: none, or no source).
    pub ens_owner: Address,
    /// The p00l address hash named is published in the registry's key registry.
    pub key_published: bool,
}

/// The name intents' settings (`INTENT_NAMES`): the registry, the invite tags' key, and the
/// faucet's code list a claim's code must be in.
#[derive(Clone, Debug)]
pub struct NamesCfg {
    pub registry: Address,
    pub tag_key: [u8; 32],
    /// `INTENT_NAMES_CODES_FILE`: the faucet's code hash list (`p00r_faucet::relaycodes`). None:
    /// any well-formed code (local testing only, refused elsewhere at start).
    pub codes: Option<PathBuf>,
    /// `NAMES_SKELETON_GUARD=1`: refuse a claim whose look-alike skeleton is a held name's
    /// (`label_lookalike`; an internal record). Off by default (the
    /// founder's decision); the gate records the skeletons it vouches either way.
    pub skeleton_guard: bool,
}

impl NamesCfg {
    pub fn from_env(chain_id: u64) -> Result<Option<Self>> {
        let Some(registry) = crate::names::registry_from_env()? else { return Ok(None) };
        let (tag_key, _) = crate::names::tag_key_from_env(chain_id)?;
        let codes = std::env::var("INTENT_NAMES_CODES_FILE").ok().filter(|s| !s.trim().is_empty()).map(|s| PathBuf::from(s.trim()));
        anyhow::ensure!(codes.is_some() || crate::swapdesk::LOCAL_CHAINS.contains(&chain_id), "set INTENT_NAMES_CODES_FILE (the faucet's code list): name claims need an invite code off the local chains");
        let skeleton_guard = crate::names::skeleton_guard_from_env()?;
        Ok(Some(Self { registry, tag_key, codes, skeleton_guard }))
    }
}

/// The longest feedback text, in characters (Unicode scalar values).
pub const MAX_FEEDBACK_CHARS: usize = 1000;

/// What the endpoint reads from `TesterRegistry` before it queues a registration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RegistryState {
    pub nonce: u64,
    pub excluded: bool,
    pub frozen: bool,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub chain_id: u64,
    pub escrow: Address,
    /// zZEC: the token a permit is for.
    pub zzec: Address,
    pub intents_dir: PathBuf,
    pub fronts_dir: PathBuf,
    /// Where accepted claim kits are sealed (`KITS`, src/kit.rs) and the kit key (`KITS_KEY`).
    pub kits_dir: PathBuf,
    pub kits_key: PathBuf,
    pub deadline_lead: u64,
    pub max_ttl: u64,
    pub max_fee: U256,
    /// Open fronting (src/fronters.rs): the fronters an offer or a quote may name
    /// (`INTENT_FRONTER`, `INTENT_FRONTERS`); early consent and kits for the listed ones only.
    pub fronters: crate::fronters::FronterSet,
    /// Where the fronters' signed quotes are kept (`FRONT_QUOTES`).
    pub quotes_dir: PathBuf,
    pub signer_max: usize,
    pub source_max: usize,
    pub window: u64,
    pub origins: Vec<String>,
    /// PQ4: the endpoint's hybrid seal key (`INTENT_SEAL_KEY`, src/pqseal.rs), if published.
    /// With it, sealed bodies are opened and a plain body carrying a kit is refused (`unsealed`).
    pub seal: Option<std::sync::Arc<crate::pqseal::Receiver>>,
    /// C3: where an exit's receivers are written (the executor's RECEIVERS directory); None in a
    /// build without the Zcash wallet, which refuses them (`no_receivers`).
    pub receivers_dir: Option<PathBuf>,
    /// The `TesterRegistry` registrations are for (`INTENT_REGISTRY`); None refuses them.
    pub registry: Option<Address>,
    /// The `TesterBadge` badges are for (`INTENT_BADGE`); None refuses them.
    pub badge: Option<Address>,
    /// The `P00lKeyRegistry` p00l key registrations are for (`INTENT_KEYREG`); None refuses them.
    pub keyreg: Option<Address>,
    /// p00rnames (`INTENT_NAMES`, src/names.rs); None refuses name intents.
    pub names: Option<NamesCfg>,
}

/// The executor's receivers directory (RECEIVERS, default `receivers` beside STATE).
#[cfg(feature = "zwallet")]
fn receivers_dir() -> Option<PathBuf> {
    crate::receivers_path(B256::ZERO).parent().map(Path::to_path_buf)
}

#[cfg(not(feature = "zwallet"))]
fn receivers_dir() -> Option<PathBuf> {
    None
}

/// An exit's receivers, checked (C3).
#[cfg(feature = "zwallet")]
type ExitReceivers = crate::lanep::ShieldedReceivers;
#[cfg(not(feature = "zwallet"))]
type ExitReceivers = ();

/// C3: the receivers an `open` item carries, for its order: an exit's (direction 0: its locker
/// is paid ZEC), Lane P, opening the order's `recvRoot`. Nothing is written here.
fn exit_receivers(cfg: &Config, v: &Value, order: &Order) -> std::result::Result<ExitReceivers, Refusal> {
    if order.direction != 0 {
        return Err("bad_receivers");
    }
    if cfg.receivers_dir.is_none() {
        return Err("no_receivers");
    }
    #[cfg(feature = "zwallet")]
    {
        let r = crate::lanep::ShieldedReceivers::parse(v).ok_or("bad_receivers")?;
        if r.root() != order.recvRoot {
            return Err("receivers_mismatch");
        }
        Ok(r)
    }
    #[cfg(not(feature = "zwallet"))]
    {
        let _ = v;
        Err("no_receivers")
    }
}

impl Config {
    pub fn from_env(chain_id: u64, escrow: Address, zzec: Address) -> Result<Self> {
        let n = |k: &str, d: &str| -> Result<u64> { crate::env(k, d).trim().parse().with_context(|| k.to_string()) };
        Ok(Self {
            chain_id,
            escrow,
            zzec,
            intents_dir: intents::outbox(),
            fronts_dir: crate::front::offers_dir(),
            kits_dir: crate::kit::dir(),
            kits_key: crate::kit::key_path(),
            deadline_lead: n("INTENT_DEADLINE_LEAD", "60")?,
            max_ttl: n("INTENT_MAX_TTL", "86400")?,
            max_fee: U256::from(n("INTENT_MAX_FEE_ZAT", "100000000")?),
            fronters: crate::fronters::FronterSet::from_env()?,
            quotes_dir: crate::fronters::quotes_dir(),
            signer_max: n("INTENT_SIGNER_MAX", "10")? as usize,
            source_max: n("INTENT_SOURCE_MAX", "120")? as usize,
            window: n("INTENT_WINDOW", "3600")?,
            origins: crate::env("INTENT_CORS_ORIGINS", "").split(',').map(|s| s.trim().trim_end_matches('/').to_string()).filter(|s| !s.is_empty()).collect(),
            seal: crate::pqseal::Receiver::load(crate::pqseal::Role::Intent, &crate::pqseal::Role::Intent.key_path(), false, chain_id, escrow)?.map(std::sync::Arc::new),
            receivers_dir: receivers_dir(),
            registry: registry_from_env()?,
            badge: badge_from_env()?,
            keyreg: keyreg_from_env()?,
            names: NamesCfg::from_env(chain_id)?,
        })
    }

    fn names_dir(&self) -> PathBuf {
        crate::names::names_dir(&self.intents_dir)
    }

    fn releases_dir(&self) -> PathBuf {
        releases_dir(&self.intents_dir)
    }

    fn permits_dir(&self) -> PathBuf {
        permits_dir(&self.intents_dir)
    }

    fn registers_dir(&self) -> PathBuf {
        registers_dir(&self.intents_dir)
    }

    fn badges_dir(&self) -> PathBuf {
        badges_dir(&self.intents_dir)
    }

    fn keyregs_dir(&self) -> PathBuf {
        keyregs_dir(&self.intents_dir)
    }
}

/// `INTENT_KEYREG`: the `P00lKeyRegistry` the endpoint takes p00l key registrations for and the
/// executor sends them to; unset or empty, none.
pub fn keyreg_from_env() -> Result<Option<Address>> {
    std::env::var("INTENT_KEYREG").ok().filter(|s| !s.trim().is_empty()).map(|s| s.trim().parse::<Address>()).transpose().context("INTENT_KEYREG")
}

/// Where accepted p00l key registrations wait for the executor.
pub fn keyregs_dir(intents_dir: &Path) -> PathBuf {
    intents_dir.join("keyregs")
}

/// `INTENT_BADGE`: the `TesterBadge` the endpoint takes badges for and the executor sends them
/// to; unset or empty, none.
pub fn badge_from_env() -> Result<Option<Address>> {
    std::env::var("INTENT_BADGE").ok().filter(|s| !s.trim().is_empty()).map(|s| s.trim().parse::<Address>()).transpose().context("INTENT_BADGE")
}

/// Where accepted badges wait for the executor.
pub fn badges_dir(intents_dir: &Path) -> PathBuf {
    intents_dir.join("badges")
}

/// Where badge feedback is kept: `<feedbackHash>.txt`, the text only (no time, no address).
pub fn feedback_dir(intents_dir: &Path) -> PathBuf {
    intents_dir.join("feedback")
}

/// `INTENT_REGISTRY`: the `TesterRegistry` the endpoint takes registrations for and the executor
/// sends them to; unset or empty, none.
pub fn registry_from_env() -> Result<Option<Address>> {
    std::env::var("INTENT_REGISTRY").ok().filter(|s| !s.trim().is_empty()).map(|s| s.trim().parse::<Address>()).transpose().context("INTENT_REGISTRY")
}

/// Where accepted `ReleaseUnserved` signatures wait for the executor.
pub fn releases_dir(intents_dir: &Path) -> PathBuf {
    intents_dir.join("releases")
}

/// Where accepted zZEC permits wait for the executor (sent before the intents of each round).
pub fn permits_dir(intents_dir: &Path) -> PathBuf {
    intents_dir.join("permits")
}

/// Where accepted registrations wait for the executor.
pub fn registers_dir(intents_dir: &Path) -> PathBuf {
    intents_dir.join("registers")
}

// ------------------------------------------------------------------ status files

/// The status file beside an intent file (`open-….json` → `open-….status`).
pub fn status_path(intent_file: &Path) -> PathBuf {
    intent_file.with_extension("status")
}

/// Updates an intent's status, only if the endpoint queued it (its status file exists): file
/// intents of the shared directories get no status file.
pub fn mark(intent_file: &Path, state: &str, tx: Option<B256>, reason: Option<&str>) {
    let p = status_path(intent_file);
    if !p.exists() {
        return;
    }
    let mut v = json!({"state": state});
    if let Some(t) = tx {
        v["tx"] = json!(t.to_string());
    }
    if let Some(r) = reason {
        v[if state == "queued" { "note" } else { "reason" }] = json!(r.chars().take(200).collect::<String>());
    }
    let tmp = p.with_extension("status-tmp");
    if std::fs::write(&tmp, v.to_string()).is_ok() {
        let _ = std::fs::rename(&tmp, &p);
    }
}

// ------------------------------------------------------------------ releases

/// A beneficiary's `ReleaseUnserved` signature for a fill this executor sponsors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub chain: u64,
    pub escrow: Address,
    pub signer: Address,
    pub fill_id: U256,
    pub nonce: U256,
    pub deadline: U256,
    pub sig: Bytes,
}

impl Release {
    pub fn digest(&self) -> B256 {
        intents::release_unserved_digest(self.chain, self.escrow, self.fill_id, self.nonce, self.deadline)
    }

    pub fn verify(&self) -> Result<()> {
        let got = crate::evmkey::recover(self.digest(), &self.sig).context("bad signature (malformed or high-s)")?;
        anyhow::ensure!(got == self.signer, "signature is by {got}, not by {}", self.signer);
        Ok(())
    }

    pub fn file_name(&self) -> String {
        format!("release-{}.json", &self.digest().to_string()[2..18])
    }

    pub fn to_json(&self) -> Value {
        json!({"v": 1, "kind": "release", "chain": self.chain, "escrow": self.escrow.to_string(), "signer": self.signer.to_string(),
            "fillId": self.fill_id.to_string(), "nonce": self.nonce.to_string(), "deadline": self.deadline.to_string(), "sig": self.sig.to_string()})
    }

    pub fn from_json(v: &Value) -> Result<Self> {
        anyhow::ensure!(v["v"].as_u64() == Some(1) && v["kind"] == "release", "not a release");
        let s = |k: &str| -> Result<&str> { v[k].as_str().with_context(|| k.to_string()) };
        Ok(Self {
            chain: v["chain"].as_u64().context("chain")?,
            escrow: s("escrow")?.parse()?,
            signer: s("signer")?.parse()?,
            fill_id: s("fillId")?.parse()?,
            nonce: s("nonce")?.parse()?,
            deadline: s("deadline")?.parse()?,
            sig: s("sig")?.parse()?,
        })
    }
}

/// Every release in `dir`.
pub fn scan_releases(dir: &Path) -> Vec<(PathBuf, Result<Release>)> {
    let Ok(rd) = std::fs::read_dir(dir) else { return vec![] };
    let mut v: Vec<_> = rd
        .flatten()
        .map(|d| d.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .map(|p| {
            let r = std::fs::read(&p).map_err(anyhow::Error::from).and_then(|b| Release::from_json(&serde_json::from_slice(&b)?));
            (p, r)
        })
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

// ------------------------------------------------------------------ permits

/// A visitor's EIP-2612 permit on zZEC for the escrow (so an `OpenIntent` can pull the order's
/// amount and fee): the executor sends `permit` before the intents of its round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermitSig {
    pub chain: u64,
    pub token: Address,
    /// The token's `name()`, its domain name.
    pub name: String,
    pub owner: Address,
    pub spender: Address,
    pub value: U256,
    pub nonce: U256,
    pub deadline: U256,
    /// 65 bytes, `v` 27/28.
    pub sig: Bytes,
}

impl PermitSig {
    pub fn digest(&self) -> B256 {
        let p = p00r_sdk::eip712::Permit { owner: self.owner, spender: self.spender, value: self.value, nonce: self.nonce, deadline: self.deadline };
        p00r_sdk::eip712::Token::new(&self.name, self.chain, self.token).permit_digest(&p)
    }

    pub fn verify(&self) -> Result<()> {
        let got = crate::evmkey::recover(self.digest(), &self.sig).context("bad signature (malformed or high-s)")?;
        anyhow::ensure!(got == self.owner, "the permit is signed by {got}, not by its owner {}", self.owner);
        Ok(())
    }

    pub fn file_name(&self) -> String {
        format!("permit-{}.json", &self.digest().to_string()[2..18])
    }

    /// `permit(owner, spender, value, deadline, v, r, s)`.
    pub fn call(&self) -> crate::IToken::permitCall {
        crate::IToken::permitCall {
            owner: self.owner,
            spender: self.spender,
            value: self.value,
            deadline: self.deadline,
            v: self.sig[64],
            r: B256::from_slice(&self.sig[..32]),
            s: B256::from_slice(&self.sig[32..64]),
        }
    }

    pub fn to_json(&self) -> Value {
        json!({"v": 1, "kind": "permit", "chain": self.chain, "token": self.token.to_string(), "name": self.name, "owner": self.owner.to_string(),
            "spender": self.spender.to_string(), "value": self.value.to_string(), "nonce": self.nonce.to_string(), "deadline": self.deadline.to_string(), "sig": self.sig.to_string()})
    }

    pub fn from_json(v: &Value) -> Result<Self> {
        anyhow::ensure!(v["v"].as_u64() == Some(1) && v["kind"] == "permit", "not a permit");
        let s = |k: &str| -> Result<&str> { v[k].as_str().with_context(|| k.to_string()) };
        let p = Self {
            chain: v["chain"].as_u64().context("chain")?,
            token: s("token")?.parse()?,
            name: s("name")?.to_string(),
            owner: s("owner")?.parse()?,
            spender: s("spender")?.parse()?,
            value: s("value")?.parse()?,
            nonce: s("nonce")?.parse()?,
            deadline: s("deadline")?.parse()?,
            sig: s("sig")?.parse()?,
        };
        anyhow::ensure!(p.sig.len() == 65, "sig: 65 bytes");
        Ok(p)
    }
}

/// Every permit in `dir`.
pub fn scan_permits(dir: &Path) -> Vec<(PathBuf, Result<PermitSig>)> {
    let Ok(rd) = std::fs::read_dir(dir) else { return vec![] };
    let mut v: Vec<_> = rd
        .flatten()
        .map(|d| d.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .map(|p| {
            let r = std::fs::read(&p).map_err(anyhow::Error::from).and_then(|b| PermitSig::from_json(&serde_json::from_slice(&b)?));
            (p, r)
        })
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

// ------------------------------------------------------------------ registrations

/// A key's signed `Register` for `TesterRegistry`: the executor sends `register`, unpaid. The
/// commitment hides the claim address; nothing here sees the address or the salt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisterSig {
    pub chain: u64,
    pub registry: Address,
    pub worker_key: Address,
    pub commitment: B256,
    pub nonce: u64,
    pub deadline: u64,
    /// 65 bytes, `v` 27/28.
    pub sig: Bytes,
}

impl RegisterSig {
    pub fn digest(&self) -> B256 {
        p00r_sdk::eip712::Registry::new(self.chain, self.registry).register_digest(self.worker_key, self.commitment, self.nonce, self.deadline)
    }

    pub fn verify(&self) -> Result<()> {
        let got = crate::evmkey::recover(self.digest(), &self.sig).context("bad signature (malformed or high-s)")?;
        anyhow::ensure!(got == self.worker_key, "the registration is signed by {got}, not by its key {}", self.worker_key);
        Ok(())
    }

    pub fn file_name(&self) -> String {
        format!("register-{}.json", &self.digest().to_string()[2..18])
    }

    /// `register(workerKey, claimCommitment, nonce, deadline, sig)`.
    pub fn call(&self) -> crate::ITesterRegistry::registerCall {
        crate::ITesterRegistry::registerCall { workerKey: self.worker_key, claimCommitment: self.commitment, nonce: self.nonce, deadline: self.deadline, sig: self.sig.clone() }
    }

    pub fn to_json(&self) -> Value {
        json!({"v": 1, "kind": "register", "chain": self.chain, "registry": self.registry.to_string(), "workerKey": self.worker_key.to_string(),
            "claimCommitment": self.commitment.to_string(), "nonce": self.nonce.to_string(), "deadline": self.deadline.to_string(), "sig": self.sig.to_string()})
    }

    pub fn from_json(v: &Value) -> Result<Self> {
        anyhow::ensure!(v["v"].as_u64() == Some(1) && v["kind"] == "register", "not a registration");
        let s = |k: &str| -> Result<&str> { v[k].as_str().with_context(|| k.to_string()) };
        let r = Self {
            chain: v["chain"].as_u64().context("chain")?,
            registry: s("registry")?.parse()?,
            worker_key: s("workerKey")?.parse()?,
            commitment: s("claimCommitment")?.parse()?,
            nonce: s("nonce")?.parse()?,
            deadline: s("deadline")?.parse()?,
            sig: s("sig")?.parse()?,
        };
        anyhow::ensure!(r.sig.len() == 65, "sig: 65 bytes");
        Ok(r)
    }
}

/// Every registration in `dir`.
pub fn scan_registers(dir: &Path) -> Vec<(PathBuf, Result<RegisterSig>)> {
    let Ok(rd) = std::fs::read_dir(dir) else { return vec![] };
    let mut v: Vec<_> = rd
        .flatten()
        .map(|d| d.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .map(|p| {
            let r = std::fs::read(&p).map_err(anyhow::Error::from).and_then(|b| RegisterSig::from_json(&serde_json::from_slice(&b)?));
            (p, r)
        })
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

// ------------------------------------------------------------------ p00l key registrations

/// ML-KEM-768's encapsulation key length (FIPS 203), as `P00lKeyRegistry.EK_LEN`.
pub const EK_LEN: usize = 1184;
/// The domain tag of a version-5 address's key hash, as `P00lKeyRegistry.EK_HASH_TAG`.
pub const EK_HASH_TAG: &[u8; 16] = b"p00rPool_EKhash5";
/// BabyBear's modulus: each 32-bit lane of a packed `pk` is below it.
const BABYBEAR_P: u32 = 2_013_265_921;

/// `keccak256("p00rPool_EKhash5" ‖ ek)`: the hash a p00l address version 5 carries.
pub fn ek_hash_of(ek: &[u8]) -> B256 {
    let mut b = Vec::with_capacity(EK_HASH_TAG.len() + ek.len());
    b.extend_from_slice(EK_HASH_TAG);
    b.extend_from_slice(ek);
    alloy_primitives::keccak256(&b)
}

/// keccak256 of the 97 bytes `0x05 ‖ pk ‖ kpk ‖ ekHash`: the registry's `addrHashOf`.
pub fn addr_hash_of(pk: B256, kpk: B256, ek_hash: B256) -> B256 {
    let mut b = Vec::with_capacity(97);
    b.push(5u8);
    b.extend_from_slice(pk.as_slice());
    b.extend_from_slice(kpk.as_slice());
    b.extend_from_slice(ek_hash.as_slice());
    alloy_primitives::keccak256(&b)
}

/// A packed `pk` whose eight 32-bit lanes are all canonical (below BabyBear's modulus).
pub fn pk_canonical(pk: B256) -> bool {
    pk.as_slice().chunks(4).all(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]) < BABYBEAR_P)
}

/// An owner's signed `P00lKey` for `P00lKeyRegistry`, with the full key: the executor sends
/// `register`, unpaid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRegSig {
    pub chain: u64,
    pub registry: Address,
    pub owner: Address,
    pub pk: B256,
    pub kpk: B256,
    pub ek_hash: B256,
    /// The ML-KEM-768 key, 1,184 bytes.
    pub ek: Bytes,
    pub nonce: u64,
    pub deadline: u64,
    /// 65 bytes, `v` 27/28.
    pub sig: Bytes,
}

impl KeyRegSig {
    pub fn digest(&self) -> B256 {
        p00r_sdk::eip712::KeyRegistry::new(self.chain, self.registry).p00l_key_digest(self.owner, self.pk, self.kpk, self.ek_hash, self.nonce, self.deadline)
    }

    /// The signature recovers to `owner`, and the key is the one the address commits to.
    pub fn verify(&self) -> Result<()> {
        let got = crate::evmkey::recover(self.digest(), &self.sig).context("bad signature (malformed or high-s)")?;
        anyhow::ensure!(got == self.owner, "the p00l key registration is signed by {got}, not by its owner {}", self.owner);
        anyhow::ensure!(self.ek.len() == EK_LEN, "ek: {EK_LEN} bytes");
        anyhow::ensure!(ek_hash_of(&self.ek) == self.ek_hash, "ek does not hash to ekHash");
        Ok(())
    }

    pub fn addr_hash(&self) -> B256 {
        addr_hash_of(self.pk, self.kpk, self.ek_hash)
    }

    pub fn file_name(&self) -> String {
        format!("keyreg-{}.json", &self.digest().to_string()[2..18])
    }

    /// `register(owner, pk, kpk, ekHash, ek, deadline, nonce, sig)`; `with_key` false leaves `ek`
    /// out (the registry allows it once the address's key is published, and it costs less).
    pub fn call(&self, with_key: bool) -> crate::IP00lKeyRegistry::registerCall {
        crate::IP00lKeyRegistry::registerCall {
            owner: self.owner,
            pk: self.pk,
            kpk: self.kpk,
            ekHash: self.ek_hash,
            ek: if with_key { self.ek.clone() } else { Bytes::new() },
            deadline: self.deadline,
            nonce: self.nonce,
            sig: self.sig.clone(),
        }
    }

    pub fn to_json(&self) -> Value {
        json!({"v": 1, "kind": "keyreg", "chain": self.chain, "registry": self.registry.to_string(), "owner": self.owner.to_string(),
            "pk": self.pk.to_string(), "kpk": self.kpk.to_string(), "ekHash": self.ek_hash.to_string(), "ek": self.ek.to_string(),
            "nonce": self.nonce.to_string(), "deadline": self.deadline.to_string(), "sig": self.sig.to_string()})
    }

    pub fn from_json(v: &Value) -> Result<Self> {
        anyhow::ensure!(v["v"].as_u64() == Some(1) && v["kind"] == "keyreg", "not a p00l key registration");
        let s = |k: &str| -> Result<&str> { v[k].as_str().with_context(|| k.to_string()) };
        let r = Self {
            chain: v["chain"].as_u64().context("chain")?,
            registry: s("registry")?.parse()?,
            owner: s("owner")?.parse()?,
            pk: s("pk")?.parse()?,
            kpk: s("kpk")?.parse()?,
            ek_hash: s("ekHash")?.parse()?,
            ek: s("ek")?.parse()?,
            nonce: s("nonce")?.parse()?,
            deadline: s("deadline")?.parse()?,
            sig: s("sig")?.parse()?,
        };
        anyhow::ensure!(r.sig.len() == 65, "sig: 65 bytes");
        Ok(r)
    }
}

/// Every p00l key registration in `dir`.
pub fn scan_keyregs(dir: &Path) -> Vec<(PathBuf, Result<KeyRegSig>)> {
    let Ok(rd) = std::fs::read_dir(dir) else { return vec![] };
    let mut v: Vec<_> = rd
        .flatten()
        .map(|d| d.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .map(|p| {
            let r = std::fs::read(&p).map_err(anyhow::Error::from).and_then(|b| KeyRegSig::from_json(&serde_json::from_slice(&b)?));
            (p, r)
        })
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

// ------------------------------------------------------------------ badges

/// A trip key's signed `Badge` for `TesterBadge`: the executor sends `mint`, unpaid. `signer` is
/// the key the signature recovers to (the message names none).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BadgeSig {
    pub chain: u64,
    pub badge: Address,
    pub signer: Address,
    pub recipient: Address,
    pub feedback_hash: B256,
    /// The inviting badge's id (0: none).
    pub referrer: U256,
    pub deadline: u64,
    pub nonce: u64,
    /// 65 bytes, `v` 27/28.
    pub sig: Bytes,
}

impl BadgeSig {
    pub fn digest(&self) -> B256 {
        p00r_sdk::eip712::BadgeContract::new(self.chain, self.badge).badge_digest(self.recipient, self.feedback_hash, self.referrer, self.deadline, self.nonce)
    }

    pub fn verify(&self) -> Result<()> {
        let got = crate::evmkey::recover(self.digest(), &self.sig).context("bad signature (malformed or high-s)")?;
        anyhow::ensure!(got == self.signer, "the badge is signed by {got}, not by {}", self.signer);
        Ok(())
    }

    pub fn file_name(&self) -> String {
        format!("badge-{}.json", &self.digest().to_string()[2..18])
    }

    /// `mint(recipient, feedbackHash, referrer, deadline, nonce, sig)`.
    pub fn call(&self) -> crate::ITesterBadge::mintCall {
        crate::ITesterBadge::mintCall { recipient: self.recipient, feedbackHash: self.feedback_hash, referrer: self.referrer, deadline: self.deadline, nonce: self.nonce, sig: self.sig.clone() }
    }

    pub fn to_json(&self) -> Value {
        json!({"v": 1, "kind": "badge", "chain": self.chain, "badge": self.badge.to_string(), "signer": self.signer.to_string(), "recipient": self.recipient.to_string(),
            "feedbackHash": self.feedback_hash.to_string(), "referrer": self.referrer.to_string(), "deadline": self.deadline.to_string(), "nonce": self.nonce.to_string(), "sig": self.sig.to_string()})
    }

    pub fn from_json(v: &Value) -> Result<Self> {
        anyhow::ensure!(v["v"].as_u64() == Some(1) && v["kind"] == "badge", "not a badge");
        let s = |k: &str| -> Result<&str> { v[k].as_str().with_context(|| k.to_string()) };
        let b = Self {
            chain: v["chain"].as_u64().context("chain")?,
            badge: s("badge")?.parse()?,
            signer: s("signer")?.parse()?,
            recipient: s("recipient")?.parse()?,
            feedback_hash: s("feedbackHash")?.parse()?,
            referrer: s("referrer")?.parse()?,
            deadline: s("deadline")?.parse()?,
            nonce: s("nonce")?.parse()?,
            sig: s("sig")?.parse()?,
        };
        anyhow::ensure!(b.sig.len() == 65, "sig: 65 bytes");
        Ok(b)
    }
}

/// Every badge in `dir`.
pub fn scan_badges(dir: &Path) -> Vec<(PathBuf, Result<BadgeSig>)> {
    let Ok(rd) = std::fs::read_dir(dir) else { return vec![] };
    let mut v: Vec<_> = rd
        .flatten()
        .map(|d| d.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .map(|p| {
            let r = std::fs::read(&p).map_err(anyhow::Error::from).and_then(|b| BadgeSig::from_json(&serde_json::from_slice(&b)?));
            (p, r)
        })
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

/// The signer's use of the bridge a badge item names (`"activity"`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Activity {
    /// A settled fill: the signer is its beneficiary or its order's locker.
    Fill(U256),
    /// A cancelled order the signer locked.
    Order(B256),
}

fn activity_of(v: &Value) -> std::result::Result<Activity, Refusal> {
    let Some(a) = v.get("activity") else { return Err("no_activity") };
    let o = a.as_object().ok_or("bad_message")?;
    match (o.len(), o.contains_key("fillId"), o.contains_key("orderId")) {
        (1, true, _) => Ok(Activity::Fill(dec(a, "fillId")?)),
        (1, _, true) => Ok(Activity::Order(b32(a, "orderId")?)),
        _ => Err("bad_message"),
    }
}

/// The optional feedback text: it must hash to `feedbackHash` (keccak256 of its UTF-8), at most
/// [`MAX_FEEDBACK_CHARS`] characters, no control character but tab and line breaks; a zero
/// `feedbackHash` carries none.
fn feedback_of(v: &Value, hash: B256) -> std::result::Result<Option<String>, Refusal> {
    let text = match v.get("feedback") {
        None | Some(Value::Null) => None,
        Some(Value::String(t)) if !t.is_empty() => Some(t.clone()),
        _ => return Err("bad_feedback"),
    };
    match &text {
        None if hash == B256::ZERO => Ok(None),
        None => Err("bad_feedback"),
        Some(_) if hash == B256::ZERO => Err("bad_feedback"),
        Some(t) => {
            if t.chars().count() > MAX_FEEDBACK_CHARS || t.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) {
                return Err("bad_feedback");
            }
            if alloy_primitives::keccak256(t.as_bytes()) != hash {
                return Err("feedback_mismatch");
            }
            Ok(text)
        }
    }
}

// ------------------------------------------------------------------ requests

/// A parsed HTTP request.
#[derive(Debug, Default)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub origin: Option<String>,
    pub body: Vec<u8>,
}

/// Reads one request: the request line, headers (at most [`MAX_HEAD`] bytes), and a body of at
/// most [`MAX_SEALED`] bytes (a sealed [`MAX_BODY`]; a plain body is held to [`MAX_BODY`] later).
pub fn read_request<R: Read>(s: R) -> std::result::Result<Request, Refusal> {
    let mut r = BufReader::new(s);
    let mut head = 0usize;
    let mut line = String::new();
    head += r.by_ref().take(MAX_HEAD as u64).read_line(&mut line).map_err(|_| "bad_request")?;
    let mut it = line.split_whitespace();
    let (Some(method), Some(path)) = (it.next(), it.next()) else { return Err("bad_request") };
    let mut req = Request { method: method.to_string(), path: path.to_string(), ..Default::default() };
    let mut len = 0usize;
    loop {
        let mut h = String::new();
        let n = r.by_ref().take((MAX_HEAD - head.min(MAX_HEAD)) as u64).read_line(&mut h).map_err(|_| "bad_request")?;
        head += n;
        if n == 0 || h == "\r\n" || h == "\n" {
            break;
        }
        if head >= MAX_HEAD {
            return Err("too_large");
        }
        if let Some((k, v)) = h.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                len = v.trim().parse().map_err(|_| "bad_request")?;
            } else if k.eq_ignore_ascii_case("origin") {
                req.origin = Some(v.trim().to_string());
            }
        }
    }
    if req.method == "POST" {
        if len == 0 {
            return Err("bad_request");
        }
        if len > MAX_SEALED {
            return Err("too_large");
        }
        req.body = vec![0u8; len];
        r.read_exact(&mut req.body).map_err(|_| "bad_request")?;
    }
    Ok(req)
}

#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub body: String,
    /// CORS headers to add (an allowed origin).
    pub cors: Option<String>,
    pub preflight: bool,
    pub log: String,
}

impl Reply {
    fn json(status: u16, body: Value, log: String) -> Self {
        Self { status, body: body.to_string(), cors: None, preflight: false, log }
    }

    fn refused(status: u16, code: &str, tag: &str, what: &str) -> Self {
        Self::json(status, json!({"error": code, "tag": tag}), format!("{tag} {what} refused: {code}"))
    }

    pub fn to_http(&self) -> String {
        let reason = match self.status {
            200 => "OK",
            202 => "Accepted",
            204 => "No Content",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            413 => "Payload Too Large",
            429 => "Too Many Requests",
            503 => "Service Unavailable",
            _ => "Bad Request",
        };
        let mut h = format!("HTTP/1.1 {} {reason}\r\ncontent-type: application/json\r\ncache-control: no-store\r\nconnection: close\r\n", self.status);
        if let Some(o) = &self.cors {
            h.push_str(&format!("access-control-allow-origin: {o}\r\nvary: origin\r\n"));
            if self.preflight {
                h.push_str("access-control-allow-methods: GET, POST, OPTIONS\r\naccess-control-allow-headers: content-type\r\naccess-control-max-age: 600\r\n");
            }
        }
        let body = if self.status == 204 { "" } else { self.body.as_str() };
        format!("{h}content-length: {}\r\n\r\n{body}", body.len())
    }
}

// ------------------------------------------------------------------ rate limits

/// Sliding-window counts per key, in memory only.
#[derive(Default)]
pub struct Limits {
    seen: HashMap<String, VecDeque<u64>>,
}

impl Limits {
    /// Counts one request of `key` at `now`; refuses past `max` in `window` seconds.
    pub fn admit(&mut self, key: &str, now: u64, max: usize, window: u64) -> std::result::Result<(), Refusal> {
        if self.seen.len() >= MAX_KEYS && !self.seen.contains_key(key) {
            self.seen.retain(|_, q| q.back().is_some_and(|t| *t + window > now));
            if self.seen.len() >= MAX_KEYS {
                return Err("busy");
            }
        }
        let q = self.seen.entry(key.to_string()).or_default();
        while q.front().is_some_and(|t| *t + window <= now) {
            q.pop_front();
        }
        if q.len() >= max {
            return Err("rate_limited");
        }
        q.push_back(now);
        Ok(())
    }
}

// ------------------------------------------------------------------ parsing the v1 form

fn obj<'a>(v: &'a Value, keys: &[&str]) -> std::result::Result<&'a serde_json::Map<String, Value>, Refusal> {
    let m = v.as_object().ok_or("bad_message")?;
    if m.len() != keys.len() || !keys.iter().all(|k| m.contains_key(*k)) {
        return Err("bad_message");
    }
    Ok(m)
}

fn dec(v: &Value, k: &str) -> std::result::Result<U256, Refusal> {
    let s = v[k].as_str().ok_or("bad_message")?;
    if s.is_empty() || s.len() > 78 || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
        return Err("bad_message");
    }
    s.parse().map_err(|_| "bad_message")
}

fn dec64(v: &Value, k: &str) -> std::result::Result<u64, Refusal> {
    u64::try_from(dec(v, k)?).map_err(|_| "bad_message")
}

fn small<T: TryFrom<u64>>(v: &Value, k: &str) -> std::result::Result<T, Refusal> {
    T::try_from(v[k].as_u64().ok_or("bad_message")?).map_err(|_| "bad_message")
}

fn addr(v: &Value, k: &str) -> std::result::Result<Address, Refusal> {
    let s = v[k].as_str().ok_or("bad_message")?;
    if s.len() != 42 || !s.starts_with("0x") {
        return Err("bad_message");
    }
    if s[2..].bytes().any(|b| b.is_ascii_uppercase()) {
        Address::parse_checksummed(s, None).map_err(|_| "bad_message")
    } else {
        s.parse().map_err(|_| "bad_message")
    }
}

fn b32(v: &Value, k: &str) -> std::result::Result<B256, Refusal> {
    let s = v[k].as_str().ok_or("bad_message")?;
    if s.len() != 66 || !s.starts_with("0x") {
        return Err("bad_message");
    }
    s.parse().map_err(|_| "bad_message")
}

fn hex_bytes(v: &Value, k: &str, max: usize) -> std::result::Result<Bytes, Refusal> {
    let s = v[k].as_str().ok_or("bad_message")?;
    if !s.starts_with("0x") || s.len() > 2 + 2 * max {
        return Err("bad_message");
    }
    s.parse().map_err(|_| "bad_message")
}

const INTENT_KEYS: [&str; 8] = ["maxFee", "executor", "nonce", "deadline", "openAfter", "integrator", "integratorBps", "ethZatRung"];

fn intent_of(m: &Value) -> std::result::Result<Intent, Refusal> {
    Ok(Intent {
        maxFee: dec(m, "maxFee")?,
        executor: addr(m, "executor")?,
        nonce: dec(m, "nonce")?,
        deadline: dec(m, "deadline")?,
        openAfter: dec64(m, "openAfter")?,
        integrator: addr(m, "integrator")?,
        integratorBps: small(m, "integratorBps")?,
        ethZatRung: small(m, "ethZatRung")?,
    })
}

fn with_intent<'a>(own: &[&'a str]) -> Vec<&'a str> {
    let mut k = own.to_vec();
    k.extend(INTENT_KEYS);
    k
}

/// What a request asks to queue.
enum Item {
    Intent(Envelope),
    Front(Offer),
    Release(Release),
    Permit(PermitSig),
    Register(RegisterSig),
    /// A badge, the signer's activity it names, and its feedback text.
    Badge(BadgeSig, Activity, Option<String>),
    KeyReg(KeyRegSig),
    /// p00rnames: an owner's name intent (a claim's invite tag is filled in by `submit`).
    Name(crate::names::NameIntent),
}

/// The 65-byte signature, `v` 0/1 moved to 27/28 as the SDK-WASM's `wallet_signature` does.
fn signature(v: &Value, k: &str) -> std::result::Result<Bytes, Refusal> {
    let b = hex_bytes(v, k, 65).map_err(|_| "bad_signature")?;
    if b.len() != 65 {
        return Err("bad_signature");
    }
    let mut b = b.to_vec();
    if b[64] < 2 {
        b[64] += 27;
    }
    Ok(b.into())
}

/// The v1 form: `{"v":1,"kind","message","sig", …}`; the domain is ours (an optional `domain`
/// must name it).
fn parse_v1(cfg: &Config, chain: &dyn Chain, v: &Value) -> std::result::Result<(Item, &'static str), Refusal> {
    // The SDK's envelope kinds name the typed-data kinds too.
    let kind = match v["kind"].as_str().ok_or("bad_kind")? {
        "open" => "OpenIntent",
        "reserve" => "ReserveIntent",
        "withdraw" => "WithdrawIntent",
        "claim" => "ClaimIntent",
        "front" => "Front",
        "release" | "releaseUnserved" => "ReleaseUnserved",
        "permit" => "Permit",
        "register" => "Register",
        "badge" => "Badge",
        "keyreg" => "P00lKey",
        k => k,
    };
    if kind == "Permit" {
        return Ok((parse_permit(cfg, chain, v)?, "permit"));
    }
    if kind == "Register" {
        return Ok((parse_register(cfg, v)?, "register"));
    }
    if kind == "Badge" {
        return Ok((parse_badge(cfg, v)?, "badge"));
    }
    if kind == "P00lKey" {
        return Ok((parse_keyreg(cfg, v)?, "keyreg"));
    }
    if kind == "name" {
        return Ok((parse_name(cfg, v)?, "name"));
    }
    if let Some(d) = v.get("domain") {
        let chain_ok = d.get("chainId").is_none_or(|c| c.as_u64() == Some(cfg.chain_id));
        let escrow_ok = d.get("verifyingContract").is_none_or(|e| e.as_str().and_then(|s| s.parse::<Address>().ok()) == Some(cfg.escrow));
        let name_ok = d.get("name").is_none_or(|n| n == p00r_sdk::eip712::ESCROW_NAME);
        let version_ok = d.get("version").is_none_or(|n| n == p00r_sdk::eip712::ESCROW_VERSION);
        if !(chain_ok && escrow_ok && name_ok && version_ok) {
            return Err("wrong_deployment");
        }
    }
    let m = &v["message"];
    let sig = signature(v, "sig")?;
    let envelope = |action: Action, intent: Intent| -> std::result::Result<Item, Refusal> {
        let mut e = Envelope { chain: cfg.chain_id, escrow: cfg.escrow, signer: Address::ZERO, action, intent, sig: sig.clone() };
        e.signer = crate::evmkey::recover(e.digest(), &e.sig).ok_or("bad_signature")?;
        Ok(Item::Intent(e))
    };
    let allowed_top = |extra: &[&str]| -> std::result::Result<(), Refusal> {
        let o = v.as_object().ok_or("bad_json")?;
        if o.keys().all(|k| ["v", "kind", "message", "sig", "domain"].contains(&k.as_str()) || extra.contains(&k.as_str())) { Ok(()) } else { Err("bad_message") }
    };
    Ok(match kind {
        "OpenIntent" => {
            allowed_top(&[])?;
            obj(m, &with_intent(&["order", "premium"]))?;
            let o = &m["order"];
            obj(o, &["direction", "locker", "taker", "amount", "minFill", "recvRoot", "expiry", "nonce", "agent"])?;
            let order = Order { direction: small(o, "direction")?, locker: addr(o, "locker")?, taker: addr(o, "taker")?, amount: dec(o, "amount")?, minFill: dec(o, "minFill")?, recvRoot: b32(o, "recvRoot")?, expiry: dec64(o, "expiry")?, nonce: dec(o, "nonce")?, agent: addr(o, "agent")? };
            let p = &m["premium"];
            obj(p, &["startBps", "endBps", "duration"])?;
            let premium = PremiumSchedule { startBps: small(p, "startBps")?, endBps: small(p, "endBps")?, duration: small(p, "duration")? };
            (envelope(Action::Open { order, premium }, intent_of(m)?)?, "open")
        }
        "ReserveIntent" => {
            allowed_top(&[])?;
            obj(m, &with_intent(&["orderId", "amount", "beneficiary", "premiumBps"]))?;
            let r = ReserveIntent { orderId: b32(m, "orderId")?, amount: dec(m, "amount")?, beneficiary: addr(m, "beneficiary")?, premiumBps: small(m, "premiumBps")? };
            (envelope(Action::Reserve(r), intent_of(m)?)?, "reserve")
        }
        "WithdrawIntent" => {
            allowed_top(&[])?;
            obj(m, &with_intent(&["owner", "to", "amount"]))?;
            let w = WithdrawIntent { owner: addr(m, "owner")?, to: addr(m, "to")?, amount: dec(m, "amount")? };
            (envelope(Action::Withdraw(w), intent_of(m)?)?, "withdraw")
        }
        "ClaimIntent" => {
            allowed_top(&["data"])?;
            obj(m, &with_intent(&["fillId", "checkpointId", "lane", "paymentTag", "dataHash"]))?;
            let c = ClaimIntent { fillId: dec(m, "fillId")?, checkpointId: dec64(m, "checkpointId")?, lane: small(m, "lane")?, paymentTag: b32(m, "paymentTag")?, dataHash: b32(m, "dataHash")? };
            let data = hex_bytes(v, "data", p00r_sdk::envelope::MAX_CLAIM_DATA)?;
            (envelope(Action::Claim { c, data }, intent_of(m)?)?, "claim")
        }
        "Front" => {
            allowed_top(&["claimantSig", "kit"])?;
            obj(m, &["fillId", "holder", "fronter", "asset", "minOut", "nonce", "deadline"])?;
            let auth = FrontAuth { fillId: dec(m, "fillId")?, fronter: addr(m, "fronter")?, asset: addr(m, "asset")?, minOut: dec(m, "minOut")?, nonce: dec(m, "nonce")?, deadline: dec(m, "deadline")? };
            let claimant_sig = match v.get("claimantSig") {
                None => Bytes::new(),
                Some(_) => signature(v, "claimantSig")?,
            };
            let kit = match v.get("kit") {
                None | Some(Value::Null) => None,
                Some(k) => Some(crate::kit::ClaimKit::from_json(k).map_err(|_| "bad_message")?),
            };
            (Item::Front(Offer { chain: cfg.chain_id, escrow: cfg.escrow, holder: addr(m, "holder")?, auth, holder_sig: sig, claimant_sig, kit }), "front")
        }
        "ReleaseUnserved" => {
            allowed_top(&[])?;
            obj(m, &["fillId", "nonce", "deadline"])?;
            let mut r = Release { chain: cfg.chain_id, escrow: cfg.escrow, signer: Address::ZERO, fill_id: dec(m, "fillId")?, nonce: dec(m, "nonce")?, deadline: dec(m, "deadline")?, sig };
            r.signer = crate::evmkey::recover(r.digest(), &r.sig).ok_or("bad_signature")?;
            (Item::Release(r), "release")
        }
        _ => return Err("bad_kind"),
    })
}

/// A zZEC permit: `{"v":1,"kind":"permit","message":{"owner","spender","value","nonce","deadline"},"sig"}`
/// (the token's domain is ours: zZEC's name, chain id and address; an optional `domain` must
/// name it). The spender must be the escrow.
fn parse_permit(cfg: &Config, chain: &dyn Chain, v: &Value) -> std::result::Result<Item, Refusal> {
    let o = v.as_object().ok_or("bad_json")?;
    if !o.keys().all(|k| ["v", "kind", "message", "sig", "domain"].contains(&k.as_str())) {
        return Err("bad_message");
    }
    let m = &v["message"];
    obj(m, &["owner", "spender", "value", "nonce", "deadline"])?;
    let name = chain.token_name().map_err(|_| "chain_unavailable")?;
    if let Some(d) = v.get("domain") {
        let ok = d.get("chainId").is_none_or(|c| c.as_u64() == Some(cfg.chain_id))
            && d.get("verifyingContract").is_none_or(|e| e.as_str().and_then(|s| s.parse::<Address>().ok()) == Some(cfg.zzec))
            && d.get("name").is_none_or(|n| n.as_str() == Some(name.as_str()))
            && d.get("version").is_none_or(|n| n == p00r_sdk::eip712::PERMIT_VERSION);
        if !ok {
            return Err("wrong_deployment");
        }
    }
    let p = PermitSig {
        chain: cfg.chain_id,
        token: cfg.zzec,
        name,
        owner: addr(m, "owner")?,
        spender: addr(m, "spender")?,
        value: dec(m, "value")?,
        nonce: dec(m, "nonce")?,
        deadline: dec(m, "deadline")?,
        sig: signature(v, "sig")?,
    };
    if p.spender != cfg.escrow {
        return Err("bad_spender");
    }
    p.verify().map_err(|_| "bad_signature")?;
    Ok(Item::Permit(p))
}

/// A registration: `{"v":1,"kind":"register","message":{"workerKey","claimCommitment","nonce",
/// "deadline"},"sig"}` (`nonce` and `deadline` as decimal strings, as the SDK's typed data writes
/// `uint64`), for the registry at `INTENT_REGISTRY` (an optional `domain` must name it). The
/// signature must recover to `workerKey`.
fn parse_register(cfg: &Config, v: &Value) -> std::result::Result<Item, Refusal> {
    let Some(registry) = cfg.registry else { return Err("unsupported_kind") };
    let o = v.as_object().ok_or("bad_json")?;
    if !o.keys().all(|k| ["v", "kind", "message", "sig", "domain"].contains(&k.as_str())) {
        return Err("bad_message");
    }
    if let Some(d) = v.get("domain") {
        let ok = d.get("chainId").is_none_or(|c| c.as_u64() == Some(cfg.chain_id))
            && d.get("verifyingContract").is_none_or(|e| e.as_str().and_then(|s| s.parse::<Address>().ok()) == Some(registry))
            && d.get("name").is_none_or(|n| n == p00r_sdk::eip712::REGISTRY_NAME)
            && d.get("version").is_none_or(|n| n == p00r_sdk::eip712::REGISTRY_VERSION);
        if !ok {
            return Err("wrong_deployment");
        }
    }
    let m = &v["message"];
    obj(m, &["workerKey", "claimCommitment", "nonce", "deadline"])?;
    let r = RegisterSig {
        chain: cfg.chain_id,
        registry,
        worker_key: addr(m, "workerKey")?,
        commitment: b32(m, "claimCommitment")?,
        nonce: dec64(m, "nonce")?,
        deadline: dec64(m, "deadline")?,
        sig: signature(v, "sig")?,
    };
    // The registry refuses these (`BadParams`, `StaleNonce`: the stored nonce starts at 0).
    if r.worker_key == Address::ZERO || r.commitment == B256::ZERO || r.nonce == 0 {
        return Err("bad_message");
    }
    r.verify().map_err(|_| "bad_signature")?;
    Ok(Item::Register(r))
}

/// A badge: `{"v":1,"kind":"badge","message":{"recipient","feedbackHash","referrer","deadline",
/// "nonce"},"sig","activity","feedback"?}` (`referrer`, `deadline` and `nonce` as decimal strings), for the badge
/// contract at `INTENT_BADGE` (an optional `domain` must name it). The signer is the key the
/// signature recovers to.
fn parse_badge(cfg: &Config, v: &Value) -> std::result::Result<Item, Refusal> {
    let Some(badge) = cfg.badge else { return Err("unsupported_kind") };
    let o = v.as_object().ok_or("bad_json")?;
    if !o.keys().all(|k| ["v", "kind", "message", "sig", "domain", "activity", "feedback"].contains(&k.as_str())) {
        return Err("bad_message");
    }
    if let Some(d) = v.get("domain") {
        let ok = d.get("chainId").is_none_or(|c| c.as_u64() == Some(cfg.chain_id))
            && d.get("verifyingContract").is_none_or(|e| e.as_str().and_then(|s| s.parse::<Address>().ok()) == Some(badge))
            && d.get("name").is_none_or(|n| n == p00r_sdk::eip712::BADGE_NAME)
            && d.get("version").is_none_or(|n| n == p00r_sdk::eip712::BADGE_VERSION);
        if !ok {
            return Err("wrong_deployment");
        }
    }
    let m = &v["message"];
    obj(m, &["recipient", "feedbackHash", "referrer", "deadline", "nonce"])?;
    let mut b = BadgeSig {
        chain: cfg.chain_id,
        badge,
        signer: Address::ZERO,
        recipient: addr(m, "recipient")?,
        feedback_hash: b32(m, "feedbackHash")?,
        referrer: dec(m, "referrer")?,
        deadline: dec64(m, "deadline")?,
        nonce: dec64(m, "nonce")?,
        sig: signature(v, "sig")?,
    };
    // The contract refuses a zero recipient (`BadParams`).
    if b.recipient == Address::ZERO {
        return Err("bad_message");
    }
    b.signer = crate::evmkey::recover(b.digest(), &b.sig).ok_or("bad_signature")?;
    let feedback = feedback_of(v, b.feedback_hash)?;
    let activity = activity_of(v)?;
    Ok(Item::Badge(b, activity, feedback))
}

/// A p00l key registration: `{"v":1,"kind":"keyreg","message":{"owner","pk","kpk","ekHash","nonce",
/// "deadline"},"ek","sig"}` (`nonce` and `deadline` as decimal strings), for the registry at
/// `INTENT_KEYREG` (an optional `domain` must name it). The signature must recover to `owner`,
/// and `ek` must be the key the address commits to.
fn parse_keyreg(cfg: &Config, v: &Value) -> std::result::Result<Item, Refusal> {
    let Some(registry) = cfg.keyreg else { return Err("unsupported_kind") };
    let o = v.as_object().ok_or("bad_json")?;
    if !o.keys().all(|k| ["v", "kind", "message", "ek", "sig", "domain"].contains(&k.as_str())) {
        return Err("bad_message");
    }
    if let Some(d) = v.get("domain") {
        let ok = d.get("chainId").is_none_or(|c| c.as_u64() == Some(cfg.chain_id))
            && d.get("verifyingContract").is_none_or(|e| e.as_str().and_then(|s| s.parse::<Address>().ok()) == Some(registry))
            && d.get("name").is_none_or(|n| n == p00r_sdk::eip712::KEYREG_NAME)
            && d.get("version").is_none_or(|n| n == p00r_sdk::eip712::KEYREG_VERSION);
        if !ok {
            return Err("wrong_deployment");
        }
    }
    let m = &v["message"];
    obj(m, &["owner", "pk", "kpk", "ekHash", "nonce", "deadline"])?;
    let r = KeyRegSig {
        chain: cfg.chain_id,
        registry,
        owner: addr(m, "owner")?,
        pk: b32(m, "pk")?,
        kpk: b32(m, "kpk")?,
        ek_hash: b32(m, "ekHash")?,
        ek: hex_bytes(v, "ek", EK_LEN + 1)?,
        nonce: dec64(m, "nonce")?,
        deadline: dec64(m, "deadline")?,
        sig: signature(v, "sig")?,
    };
    // The registry refuses these (`BadParams`; `StaleNonce`: the stored nonce starts at 0).
    if r.owner == Address::ZERO || r.pk == B256::ZERO || r.kpk == B256::ZERO || r.ek_hash == B256::ZERO || r.nonce == 0 || !pk_canonical(r.pk) {
        return Err("bad_message");
    }
    let got = crate::evmkey::recover(r.digest(), &r.sig).ok_or("bad_signature")?;
    if got != r.owner {
        return Err("bad_signature");
    }
    if r.ek.len() != EK_LEN {
        return Err("bad_key_length");
    }
    if ek_hash_of(&r.ek) != r.ek_hash {
        return Err("wrong_hash");
    }
    Ok(Item::KeyReg(r))
}

/// A p00rnames intent (src/names.rs): `{"v":1,"kind":"name","op","message","sig"}` plus `code` (a
/// claim's invite code) or `ensDeadline`, `ensSig` and `code` (a sunrise claim: one name per invite
/// holds there too, audit N-02), for the registry at `INTENT_NAMES` (an optional `domain` must name
/// it). `message` by op, `nonce`, `generation` and `deadline` as decimal strings, byte fields as 0x hex:
/// - `claim`, `sunrise`: `{label, owner, p00lAddrHash, zcashShielded, resolverRef, evmOptIn, nonce, deadline}`;
/// - `update`: `{label, p00lAddrHash, zcashShielded, resolverRef, evmOptIn, generation, nonce, deadline}`;
/// - `renew`, `release`: `{label, generation, nonce, deadline}`; `transfer`: `{label, newOwner, generation, nonce, deadline}`.
///
/// `nonce` must be the record's next (`recordOf(lh).nonce + 1`, audit N-01) and `generation` the
/// record's (`recordOf(lh).generation`, audit N-04).
///
/// A claim's signature must recover to `owner`; for the others the signer is the key it recovers
/// to, checked against the record in `submit`.
fn parse_name(cfg: &Config, v: &Value) -> std::result::Result<Item, Refusal> {
    use crate::names::{NameIntent, Op};
    let Some(nc) = &cfg.names else { return Err("unsupported_kind") };
    let registry = nc.registry;
    let o = v.as_object().ok_or("bad_json")?;
    let op = Op::parse(v["op"].as_str().ok_or("bad_message")?).ok_or("bad_message")?;
    let extra: &[&str] = match op {
        Op::Claim => &["code"],
        Op::Sunrise => &["ensDeadline", "ensSig", "code"],
        // 2026-12-09: a transfer's clear of the payment records (an Update to empty fields at
        // the nonce before the transfer's), sent first by the executor.
        Op::Transfer => &["signer", "clearSig"],
        // R2: a contract owner (a Safe) names itself; its signature is checked by ERC-1271.
        _ => &["signer"],
    };
    // A 65-byte ECDSA signature, or (R2) an ERC-1271 owner's bytes, checked on chain later.
    let any_sig = |k: &str| -> std::result::Result<Bytes, Refusal> {
        signature(v, k).or_else(|_| hex_bytes(v, k, crate::names::MAX_SIG).ok().filter(|b| !b.is_empty()).ok_or("bad_signature"))
    };
    if !o.keys().all(|k| ["v", "kind", "op", "message", "sig", "domain"].contains(&k.as_str()) || extra.contains(&k.as_str())) {
        return Err("bad_message");
    }
    if let Some(d) = v.get("domain") {
        let ok = d.get("chainId").is_none_or(|c| c.as_u64() == Some(cfg.chain_id))
            && d.get("verifyingContract").is_none_or(|e| e.as_str().and_then(|s| s.parse::<Address>().ok()) == Some(registry))
            && d.get("name").is_none_or(|n| n == p00r_sdk::names::NAMES_NAME)
            && d.get("version").is_none_or(|n| n == p00r_sdk::names::NAMES_VERSION);
        if !ok {
            return Err("wrong_deployment");
        }
    }
    let m = &v["message"];
    let keys: &[&str] = match op {
        Op::Claim | Op::Sunrise => &["label", "owner", "p00lAddrHash", "zcashShielded", "resolverRef", "evmOptIn", "nonce", "deadline"],
        Op::Update => &["label", "p00lAddrHash", "zcashShielded", "resolverRef", "evmOptIn", "generation", "nonce", "deadline"],
        Op::Renew | Op::Release => &["label", "generation", "nonce", "deadline"],
        Op::Transfer => &["label", "newOwner", "generation", "nonce", "deadline"],
    };
    obj(m, keys)?;
    let label = m["label"].as_str().ok_or("bad_message")?.to_string();
    if p00r_sdk::names::labelhash(&label).is_err() {
        return Err("bad_label");
    }
    let fields = op.has_fields();
    let mut n = NameIntent {
        chain: cfg.chain_id,
        registry,
        op,
        label,
        owner: if op.claims() { addr(m, "owner")? } else { Address::ZERO },
        p00l_addr_hash: if fields { b32(m, "p00lAddrHash")? } else { B256::ZERO },
        zcash_shielded: if fields { hex_bytes(m, "zcashShielded", p00r_sdk::names::MAX_ZCASH)? } else { Bytes::new() },
        resolver_ref: if fields { hex_bytes(m, "resolverRef", p00r_sdk::names::MAX_RESOLVER)? } else { Bytes::new() },
        evm_opt_in: if fields { addr(m, "evmOptIn")? } else { Address::ZERO },
        new_owner: if op == Op::Transfer { addr(m, "newOwner")? } else { Address::ZERO },
        nonce: u32::try_from(dec64(m, "nonce")?).map_err(|_| "bad_message")?,
        deadline: dec64(m, "deadline")?,
        generation: if op.claims() { 0 } else { u32::try_from(dec64(m, "generation")?).map_err(|_| "bad_message")? },
        sig: any_sig("sig")?,
        invite_tag: B256::ZERO,
        ens_deadline: if op == Op::Sunrise { dec64(v, "ensDeadline")? } else { 0 },
        ens_sig: if op == Op::Sunrise { any_sig("ensSig")? } else { Bytes::new() },
        erc1271: false,
        clear_sig: if v.get("clearSig").is_some() { any_sig("clearSig")? } else { Bytes::new() },
    };
    if n.nonce == 0 || (op.claims() && n.owner == Address::ZERO) || (op == Op::Transfer && n.new_owner == Address::ZERO) || (n.clears() && n.nonce < 2) {
        return Err("bad_message");
    }
    let got = crate::evmkey::recover(n.digest().map_err(|_| "bad_label")?, &n.sig);
    let named = if op.claims() { Some(n.owner) } else { v.get("signer").map(|_| addr(v, "signer")).transpose()? };
    match (named, got) {
        // An EOA: the signature recovers to the key named (or, unnamed, names it).
        (Some(o), Some(g)) if o == g => {}
        (None, Some(g)) => n.owner = g,
        // R2: a named owner the signature does not recover to: its ERC-1271 answer decides
        // (`check_name`); an EOA there simply fails that check.
        (Some(o), _) if o != Address::ZERO => {
            n.owner = o;
            n.erc1271 = true;
        }
        _ => return Err("bad_signature"),
    }
    // The clear is the same owner's: by ECDSA here, or (R2) by the owner contract in check_name.
    if n.clears() && !n.erc1271 && crate::evmkey::recover(n.clear_digest().map_err(|_| "bad_message")?, &n.clear_sig) != Some(n.owner) {
        return Err("bad_signature");
    }
    Ok(Item::Name(n))
}

/// The SDK's own reading and checks of an intent (strict form, deployment, signer, deadline,
/// integrator cap, an order's rules, claim data, low-s signature), and the same digest.
fn sdk_check(cfg: &Config, e: &Envelope, now: u64) -> std::result::Result<(), Refusal> {
    let text = e.to_json().to_string();
    let s = p00r_sdk::envelope::Envelope::from_json(&text).map_err(|_| "bad_intent")?;
    let d = p00r_sdk::eip712::Deployment::new(cfg.chain_id, cfg.escrow);
    match s.verify(&d, now) {
        Ok(()) => {}
        Err(p00r_sdk::Error::WrongDeployment) => return Err("wrong_deployment"),
        Err(p00r_sdk::Error::WrongSigner | p00r_sdk::Error::BadSignature) => return Err("bad_signature"),
        Err(_) => return Err("bad_intent"),
    }
    if s.digest() != e.digest() {
        return Err("bad_intent");
    }
    Ok(())
}

// ------------------------------------------------------------------ the endpoint

pub struct Endpoint {
    pub cfg: Config,
    signers: Limits,
    sources: Limits,
    /// (signer, nonce) → id of each intent queued by this process.
    /// (signer, nonce, a permit's token nonce) → id of each item queued by this process.
    /// (signer, nonce, its nonce space: 0 the escrow's, 1 a permit's, 2 a registration's, 3 a
    /// badge's, nonce 0: one queued badge per signer; 4 a p00l key registration's, nonce 0: one
    /// queued per owner; 5 a name intent's, keyed on the labelhash: one queued per label; 6 a
    /// name claim's invite tag: one queued per code) → id.
    pending: HashMap<(Address, U256, u8), String>,
    /// p00rnames: the invite codes a claim may carry (the faucet's list), rate-limited per code.
    name_codes: Option<crate::poolrelay::CodeBook>,
}

/// An id names a file: `open-<16 hex>`, `front-<fill>-<12 hex>`, `release-<16 hex>`, `permit-<16 hex>`,
/// `register-<16 hex>`, `badge-<16 hex>`, `keyreg-<16 hex>`, `name-<16 hex>`.
fn id_ok(id: &str) -> bool {
    let hexn = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
    if let Some(rest) = id.strip_prefix("front-") {
        return rest.split_once('-').is_some_and(|(f, h)| !f.is_empty() && f.len() <= 78 && f.bytes().all(|b| b.is_ascii_digit()) && hexn(h, 12));
    }
    id.split_once('-').is_some_and(|(k, h)| ["open", "reserve", "withdraw", "claim", "release", "permit", "register", "badge", "keyreg", "name"].contains(&k) && hexn(h, 16))
}

impl Endpoint {
    pub fn new(cfg: Config) -> Self {
        // p00rnames: a claim's code, 10 requests a code an hour at most; the list is re-read when
        // the faucet replaces it. An unreadable list leaves claims refused (`bad_code`).
        let name_codes = cfg.names.as_ref().map(|n| {
            let mut b = crate::poolrelay::CodeBook::new(10, 3600, None);
            if let Some(p) = &n.codes {
                if b.watch(p.clone()).is_err() {
                    b = crate::poolrelay::CodeBook::new(10, 3600, Some(std::collections::HashSet::new()));
                }
            }
            b
        });
        Self { cfg, signers: Limits::default(), sources: Limits::default(), pending: HashMap::new(), name_codes }
    }

    fn dir_of(&self, id: &str) -> PathBuf {
        if id.starts_with("front-") {
            self.cfg.fronts_dir.clone()
        } else if id.starts_with("release-") {
            self.cfg.releases_dir()
        } else if id.starts_with("permit-") {
            self.cfg.permits_dir()
        } else if id.starts_with("register-") {
            self.cfg.registers_dir()
        } else if id.starts_with("badge-") {
            self.cfg.badges_dir()
        } else if id.starts_with("keyreg-") {
            self.cfg.keyregs_dir()
        } else if id.starts_with("name-") {
            self.cfg.names_dir()
        } else {
            self.cfg.intents_dir.clone()
        }
    }

    fn origin_allowed(&self, o: &str) -> bool {
        self.cfg.origins.iter().any(|a| a == o)
    }

    /// Answers one request; `unix_now` is the host clock (rate limits), `tag` the request tag.
    pub fn handle(&mut self, chain: &dyn Chain, req: &Request, unix_now: u64, tag: &str) -> Reply {
        let cors = req.origin.clone().filter(|o| self.origin_allowed(o));
        let mut reply = self.route(chain, req, unix_now, tag);
        reply.cors = cors;
        reply
    }

    fn route(&mut self, chain: &dyn Chain, req: &Request, unix_now: u64, tag: &str) -> Reply {
        let path = req.path.split('?').next().unwrap_or("");
        match req.method.as_str() {
            "OPTIONS" if path == PATH || path.starts_with(&format!("{PATH}/")) => match &req.origin {
                Some(o) if self.origin_allowed(o) => Reply { status: 204, body: String::new(), cors: None, preflight: true, log: format!("{tag} preflight ok") },
                _ => Reply::refused(403, "origin_not_allowed", tag, "preflight"),
            },
            "GET" => match path.strip_prefix(&format!("{PATH}/")) {
                Some("quotes") => self.quotes(chain, tag),
                Some(id) if id_ok(id) => self.status(id, tag),
                _ => Reply::refused(404, "not_found", tag, "status"),
            },
            "POST" if path == PATH => {
                let source = req.origin.clone().unwrap_or_else(|| "-".into());
                if let Err(c) = self.sources.admit(&source, unix_now, self.cfg.source_max, self.cfg.window) {
                    return Reply::refused(429, c, tag, "request");
                }
                match self.submit(chain, &req.body, unix_now) {
                    Ok((id, kind)) => {
                        let state = if kind == "kit" || kind == "quote" { "stored" } else { "queued" };
                        Reply::json(202, json!({"id": id, "state": state, "tag": tag}), format!("{tag} {kind} {state}"))
                    }
                    Err((kind, code)) => Reply::refused(
                        match code {
                            "rate_limited" | "busy" => 429,
                            "too_large" => 413,
                            "chain_unavailable" => 503,
                            _ => 400,
                        },
                        code,
                        tag,
                        kind,
                    ),
                }
            }
            "POST" | "OPTIONS" => Reply::refused(404, "not_found", tag, "request"),
            _ => Reply::refused(405, "method_not_allowed", tag, "request"),
        }
    }

    fn state_of(&self, id: &str) -> Option<String> {
        let b = std::fs::read(self.dir_of(id).join(format!("{id}.status"))).ok()?;
        serde_json::from_slice::<Value>(&b).ok()?["state"].as_str().map(String::from)
    }

    /// Open fronting: the live quotes for this deployment (src/fronters.rs `live`), as served
    /// to the visitor: `{"quotes": [<signed quote>…], "now"}`. Early tiers only from fronters the
    /// executor consents to. Empty when none (the tab and the CLI then offer as before).
    fn quotes(&self, chain: &dyn Chain, tag: &str) -> Reply {
        let Ok(now) = chain.now() else { return Reply::refused(503, "chain_unavailable", tag, "quotes") };
        let qs = crate::fronters::live(&self.cfg.quotes_dir, self.cfg.chain_id, self.cfg.escrow, now, &self.cfg.fronters);
        let n = qs.len();
        Reply::json(200, json!({"quotes": qs.iter().map(|q| q.to_json()).collect::<Vec<_>>(), "now": now}), format!("{tag} quotes ({n})"))
    }

    /// Open fronting: a fronter's signed quote (`{"v":1,"kind":"quote","message":{"chain","escrow",
    /// "fronter","tiers","maxZat","expires"},"sig"}`), stored as that fronter's latest. Refused
    /// for another deployment (`wrong_deployment`), a bad signature or tiers (`bad_signature`,
    /// `bad_message`), a fronter the set does not admit (`not_our_executor`) and an expiry not
    /// within `QUOTE_MAX_TTL` ahead (`outside_window`) or older than the stored one (`stale`).
    fn submit_quote(&mut self, v: &Value, now: u64) -> std::result::Result<(String, &'static str), (&'static str, Refusal)> {
        let fail = |c: Refusal| ("quote", c);
        let q = crate::fronters::Quote::from_json(v).map_err(|_| fail("bad_message"))?;
        if q.chain != self.cfg.chain_id || q.escrow != self.cfg.escrow {
            return Err(fail("wrong_deployment"));
        }
        q.verify().map_err(|e| fail(if e.to_string().contains("signature") { "bad_signature" } else { "bad_message" }))?;
        if !self.cfg.fronters.admits(q.fronter) {
            return Err(fail("not_our_executor"));
        }
        if q.expires <= now + 60 || q.expires > now + crate::fronters::QUOTE_MAX_TTL {
            return Err(fail("outside_window"));
        }
        crate::fronters::store(&self.cfg.quotes_dir, &q).map_err(|_| fail("stale"))?;
        Ok((format!("quote-{}", &q.digest().to_string()[2..18]), "quote"))
    }

    fn status(&self, id: &str, tag: &str) -> Reply {
        let p = self.dir_of(id).join(format!("{id}.status"));
        let Some(mut v) = std::fs::read(&p).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else {
            return Reply::refused(404, "unknown_id", tag, "status");
        };
        v["id"] = json!(id);
        Reply::json(200, v, format!("{tag} status"))
    }

    /// p00rnames: a name intent against the registry (src/names.rs). A claim or a sunrise claim
    /// with a gate also needs a vouchable label and an invite code in the faucet's list, not yet
    /// used for a name: its tag is filled in and returned. The nonce must be the record's next and
    /// an owner intent's generation the record's. Nothing is written here.
    fn check_name(&mut self, chain: &dyn Chain, n: &mut crate::names::NameIntent, code: Option<&str>, now: u64, unix_now: u64) -> std::result::Result<Option<B256>, Refusal> {
        use crate::names::Op;
        let nc = self.cfg.names.clone().ok_or("unsupported_kind")?;
        let lh = n.labelhash().map_err(|_| "bad_label")?;
        let st = chain.name_state(nc.registry, lh, if n.op.has_fields() { n.p00l_addr_hash } else { B256::ZERO }).map_err(|_| "chain_unavailable")?;
        // R2: a contract owner's signature, by its own ERC-1271 answer.
        if n.erc1271 && !chain.erc1271(n.owner, n.digest().map_err(|_| "bad_label")?, &n.sig).map_err(|_| "chain_unavailable")? {
            return Err("bad_signature");
        }
        if n.erc1271 && n.clears() && !chain.erc1271(n.owner, n.clear_digest().map_err(|_| "bad_message")?, &n.clear_sig).map_err(|_| "chain_unavailable")? {
            return Err("bad_signature");
        }
        // A transfer that clears first: its clear takes the record's next nonce.
        let first = n.first_nonce();
        if first <= st.nonce {
            return Err("nonce_used");
        }
        // N-01: the registry takes exactly the next nonce.
        if u64::from(first) != u64::from(st.nonce) + 1 {
            return Err("nonce_gap");
        }
        if n.op.has_fields() && n.p00l_addr_hash != B256::ZERO && !st.key_published {
            return Err("key_not_published");
        }
        if !n.op.claims() {
            // Updates, transfers and releases need an unexpired name; renewal its grace (30 days).
            let grace = if n.op == Op::Renew { 30 * 86_400 } else { 0 };
            if st.owner == Address::ZERO || now > st.expires + grace {
                return Err("not_active");
            }
            if st.owner != n.owner {
                return Err("not_owner");
            }
            // N-04: signed under an earlier claim of the label.
            if n.generation != st.generation {
                return Err("wrong_generation");
            }
            return Ok(None);
        }
        if !st.available {
            return Err("taken");
        }
        if st.reserved {
            return Err("reserved");
        }
        if n.op == Op::Sunrise {
            if !st.in_sunrise {
                return Err("not_sunrise");
            }
            if n.ens_deadline < now.saturating_add(self.cfg.deadline_lead) || n.ens_deadline > now.saturating_add(self.cfg.max_ttl) {
                return Err("outside_window");
            }
            // The ENS owner (R1's source: grace counts as not owned, R4) signed, by ECDSA or (R2,
            // a Safe) by ERC-1271.
            let d = n.sunrise_digest().map_err(|_| "bad_label")?;
            let ecdsa = crate::evmkey::recover(d, &n.ens_sig) == Some(st.ens_owner);
            if st.ens_owner == Address::ZERO || !(ecdsa || chain.erc1271(st.ens_owner, d, &n.ens_sig).map_err(|_| "chain_unavailable")?) {
                return Err("not_ens_owner");
            }
            // N-02: and the gate's voucher, as any claim (below).
        } else if st.in_sunrise && st.ens_owner != Address::ZERO {
            return Err("reserved_for_ens");
        }
        if st.gate == Address::ZERO {
            return Ok(None);
        }
        if st.gate != chain.me() {
            return Err("not_our_gate");
        }
        crate::names::vouchable(&n.label)?;
        // Look-alikes (off by default): a label that reads as a name someone holds, or holds
        // within its grace (`available` false), is refused before the code is spent.
        if nc.skeleton_guard {
            let idx = crate::names::SkeletonIndex::load(&self.cfg.names_dir());
            for other in idx.alike(&n.label) {
                if other != lh && !chain.name_state(nc.registry, other, B256::ZERO).map_err(|_| "chain_unavailable")?.available {
                    return Err("label_lookalike");
                }
            }
        }
        // R6: a label the gate vouched for another code in the last 24 hours (checked again,
        // with the code's tag, below and by the executor before it signs).
        let locks = crate::names::VouchLocks::load(&self.cfg.names_dir());
        // The code is read here and dropped: only its keyed tag goes further.
        let codes = self.name_codes.as_mut().ok_or("unsupported_kind")?;
        let _ = codes.refresh();
        let code = code.ok_or("no_code")?;
        let h = codes.admit(code.trim(), unix_now)?;
        let tag = crate::names::invite_tag(&nc.tag_key, &h);
        if locks.locked(lh, tag, now) {
            return Err("label_locked");
        }
        if chain.invite_used(nc.registry, tag).map_err(|_| "chain_unavailable")? {
            return Err("invite_used");
        }
        n.invite_tag = tag;
        Ok(Some(tag))
    }

    /// Checks one body and queues it; returns its id and kind, or the kind and a refusal code.
    fn submit(&mut self, chain: &dyn Chain, body: &[u8], unix_now: u64) -> std::result::Result<(String, &'static str), (&'static str, Refusal)> {
        let r = |c: Refusal| ("request", c);
        // PQ4: a sealed body is opened with the endpoint's hybrid key; what is inside is read
        // exactly as a plain body would be.
        let sealed = crate::pqseal::is_sealed(body);
        let opened;
        let body = if sealed {
            if body.len() > MAX_SEALED {
                return Err(r("too_large"));
            }
            let Some(key) = &self.cfg.seal else { return Err(r("no_seal_key")) };
            opened = key.open(body).map_err(r)?;
            &opened[..]
        } else {
            body
        };
        if body.len() > MAX_BODY {
            return Err(r("too_large"));
        }
        let text = std::str::from_utf8(body).map_err(|_| r("bad_json"))?;
        let mut v: Value = serde_json::from_str(text).map_err(|_| r("bad_json"))?;
        // Once the key is published, a kit (with the payer's dispute opening) and an exit's
        // receivers (the visitor's shielded addresses, C3) travel sealed only.
        // So does a badge's feedback (free text: whatever the tester wrote).
        if !sealed && self.cfg.seal.is_some() && (v["kind"] == "kit" || v.get("kit").is_some_and(|k| !k.is_null()) || v.get("receivers").is_some() || v.get("feedback").is_some_and(|f| !f.is_null())) {
            return Err(r("unsealed"));
        }
        let now = chain.now().map_err(|_| r("chain_unavailable"))?;
        if v["kind"] == "kit" {
            return self.submit_kit(chain, &v, now, unix_now);
        }
        if v["kind"] == "quote" {
            return self.submit_quote(&v, now);
        }
        // C3: an exit's receivers ride beside the item; the item itself is read as without them.
        let receivers = v.as_object_mut().and_then(|o| o.remove("receivers"));
        let (item, kind) = match v["v"].as_u64() {
            // The web app's form: the SDK envelope without its `sig` as `message`, and `sig`.
            Some(1) if v["message"].get("v").is_some() => {
                let o = v.as_object().ok_or(r("bad_json"))?;
                if !o.keys().all(|k| ["v", "kind", "message", "sig"].contains(&k.as_str())) || v["message"].get("sig").is_some() {
                    return Err(r("bad_message"));
                }
                if v["kind"].as_str().is_none() || v["kind"] != v["message"]["kind"] {
                    return Err(r("bad_kind"));
                }
                let mut env = v["message"].clone();
                env["sig"] = v["sig"].clone();
                envelope_item(&env.to_string()).map_err(r)?
            }
            Some(1) => parse_v1(&self.cfg, chain, &v).map_err(r)?,
            // The envelope as the SDK-WASM's `envelopeFromSignature` returns it.
            Some(2) => envelope_item(text).map_err(r)?,
            _ => return Err(r("bad_version")),
        };
        let fail = |c: Refusal| (kind, c);
        let window = |deadline: U256| -> std::result::Result<(), Refusal> {
            if deadline < U256::from(now.saturating_add(self.cfg.deadline_lead)) || deadline > U256::from(now.saturating_add(self.cfg.max_ttl)) {
                return Err("outside_window");
            }
            Ok(())
        };
        let (signer, nonce, deadline) = match &item {
            Item::Intent(e) => {
                if e.chain != self.cfg.chain_id || e.escrow != self.cfg.escrow {
                    return Err(fail("wrong_deployment"));
                }
                e.verify().map_err(|err| fail(if err.to_string().contains("dataHash") { "bad_intent" } else { "bad_signature" }))?;
                sdk_check(&self.cfg, e, now).map_err(fail)?;
                if e.intent.executor != Address::ZERO && e.intent.executor != chain.me() {
                    return Err(fail("not_our_executor"));
                }
                if e.intent.maxFee > self.cfg.max_fee {
                    return Err(fail("fee_too_high"));
                }
                if let Action::Claim { c, .. } = &e.action {
                    match chain.fill(c.fillId).map_err(|_| fail("chain_unavailable"))? {
                        None => return Err(fail("unknown_fill")),
                        Some((_, b)) if b != e.signer => return Err(fail("not_beneficiary")),
                        Some(_) => {}
                    }
                }
                (e.signer, e.intent.nonce, e.intent.deadline)
            }
            Item::Front(o) => {
                o.verify().map_err(|err| fail(if err.to_string().contains("kit") { "bad_message" } else { "bad_signature" }))?;
                if o.auth.fronter != Address::ZERO && !self.cfg.fronters.admits(o.auth.fronter) {
                    return Err(fail("not_our_executor"));
                }
                if chain.fill(o.auth.fillId).map_err(|_| fail("chain_unavailable"))?.is_none() {
                    return Err(fail("unknown_fill"));
                }
                (o.holder, o.auth.nonce, o.auth.deadline)
            }
            Item::Release(rel) => {
                match chain.fill(rel.fill_id).map_err(|_| fail("chain_unavailable"))? {
                    None => return Err(fail("unknown_fill")),
                    Some((filler, _)) if filler != chain.me() => return Err(fail("not_our_fill")),
                    Some((_, b)) if b != rel.signer => return Err(fail("bad_signature")),
                    Some(_) => {}
                }
                (rel.signer, rel.nonce, rel.deadline)
            }
            Item::Permit(p) => (p.owner, p.nonce, p.deadline),
            Item::Register(g) => (g.worker_key, U256::from(g.nonce), U256::from(g.deadline)),
            // One queued badge per signer, whatever its nonce: the contract mints one per signer.
            Item::Badge(b, ..) => (b.signer, U256::ZERO, U256::from(b.deadline)),
            // One queued registration per owner: a higher nonce replaces it (below).
            Item::KeyReg(k) => (k.owner, U256::ZERO, U256::from(k.deadline)),
            // One queued intent per label, whatever its signer (below).
            Item::Name(n) => (Address::ZERO, U256::from_be_bytes(n.labelhash().map_err(|_| fail("bad_label"))?.0), U256::from(n.deadline)),
        };
        window(deadline).map_err(fail)?;
        // C3: an exit's receivers, only on an open item, checked before anything is written.
        let receivers = match (&receivers, &item) {
            (None, _) => None,
            (Some(rv), Item::Intent(e)) => match &e.action {
                Action::Open { order, .. } => Some(exit_receivers(&self.cfg, rv, order).map_err(fail)?),
                _ => return Err(fail("bad_receivers")),
            },
            (Some(_), _) => return Err(fail("bad_receivers")),
        };
        let (dir, name) = match &item {
            Item::Intent(e) => (self.cfg.intents_dir.clone(), e.file_name()),
            Item::Front(o) => (self.cfg.fronts_dir.clone(), format!("{}.json", crate::front::offer_stem(o))),
            Item::Release(rel) => (self.cfg.releases_dir(), rel.file_name()),
            Item::Permit(p) => (self.cfg.permits_dir(), p.file_name()),
            Item::Register(g) => (self.cfg.registers_dir(), g.file_name()),
            Item::Badge(b, ..) => (self.cfg.badges_dir(), b.file_name()),
            Item::KeyReg(k) => (self.cfg.keyregs_dir(), k.file_name()),
            Item::Name(n) => (self.cfg.names_dir(), n.file_name().map_err(|_| fail("bad_label"))?),
        };
        let id = name.trim_end_matches(".json").to_string();
        // Each item's nonces are their own: the escrow's bitmap, the token's, the registry's.
        let space: u8 = match &item {
            Item::Permit(_) => 1,
            Item::Register(_) => 2,
            Item::Badge(..) => 3,
            Item::KeyReg(_) => 4,
            Item::Name(_) => 5,
            _ => 0,
        };
        let key = (signer, nonce, space);
        // The same body again: the same id (idempotent), not a second count.
        if self.pending.get(&key) == Some(&id) {
            return Ok((id, kind));
        }
        // Another item on this nonce: refused while it is being sent; a queued one (unprofitable
        // at its maxFee, say) may be replaced by a new signature, and the chain keeps only one.
        if let Some(prev) = self.pending.get(&key) {
            if self.state_of(prev).as_deref() == Some("sent") {
                return Err(fail("nonce_pending"));
            }
        }
        // A p00l key registration replaces its owner's queued one only with a higher nonce.
        let mut replaces = None;
        if let (Item::KeyReg(k), Some(prev)) = (&item, self.pending.get(&key)) {
            let pf = self.cfg.keyregs_dir().join(format!("{prev}.json"));
            if let Some(p) = std::fs::read(&pf).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).and_then(|v| KeyRegSig::from_json(&v).ok()) {
                if k.nonce <= p.nonce {
                    return Err(fail("nonce_pending"));
                }
                replaces = Some(pf);
            }
        }
        // p00rnames: one queued intent per label at a time.
        if let (Item::Name(_), Some(prev)) = (&item, self.pending.get(&key)) {
            if matches!(self.state_of(prev).as_deref(), Some("queued" | "sent")) {
                return Err(fail("name_pending"));
            }
        }
        let mut item = item;
        let mut name_tag = None;
        if let Item::Name(n) = &mut item {
            let tag = self.check_name(chain, n, v["code"].as_str(), now, unix_now).map_err(fail)?;
            if let Some(t) = tag {
                let k6 = (Address::ZERO, U256::from_be_bytes(t.0), 6u8);
                if let Some(prev) = self.pending.get(&k6) {
                    if matches!(self.state_of(prev).as_deref(), Some("queued" | "sent")) {
                        return Err(fail("invite_pending"));
                    }
                }
                name_tag = Some(k6);
            }
        }
        if let Item::Name(n) = &item {
            self.signers.admit(&n.owner.to_string(), unix_now, self.cfg.signer_max, self.cfg.window).map_err(fail)?;
        } else if let Item::KeyReg(k) = &item {
            // The registry keeps the highest nonce: a registration must beat the stored one.
            let stored = chain.keyreg_nonce(k.registry, k.owner).map_err(|_| fail("chain_unavailable"))?;
            if k.nonce <= stored {
                return Err(fail("nonce_used"));
            }
        } else if let Item::Badge(b, activity, _) = &item {
            let st = chain.badge_state(b.badge, b.signer, b.recipient).map_err(|_| fail("chain_unavailable"))?;
            if st.closed {
                return Err(fail("closed"));
            }
            if st.signer_excluded || st.recipient_excluded {
                return Err(fail("excluded"));
            }
            if st.signer_has {
                return Err(fail("has_badge"));
            }
            if st.recipient_has {
                return Err(fail("recipient_has_badge"));
            }
            // One level, a count only: the referrer must be a minted badge (its own is impossible:
            // the signer and the recipient hold none).
            if b.referrer > U256::from(st.supply) {
                return Err(fail("bad_referrer"));
            }
            // Real use of the bridge, read with two getters at most (no log scan).
            let active = match *activity {
                Activity::Fill(id) => chain.settled_fill(id).map_err(|_| fail("chain_unavailable"))?.is_some_and(|(ben, locker)| ben == b.signer || locker == b.signer),
                Activity::Order(id) => chain.cancelled_order(id).map_err(|_| fail("chain_unavailable"))? == Some(b.signer),
            };
            if !active {
                return Err(fail("no_activity"));
            }
        } else if let Item::Register(g) = &item {
            // The registry keeps the highest nonce: a registration must beat the stored one.
            let st = chain.registry_state(g.registry, g.worker_key).map_err(|_| fail("chain_unavailable"))?;
            if st.frozen {
                return Err(fail("frozen"));
            }
            if st.excluded {
                return Err(fail("excluded"));
            }
            if g.nonce <= st.nonce {
                return Err(fail("nonce_used"));
            }
        } else if space == 1 {
            // The token's nonces are sequential: the permit must carry the next one.
            let next = chain.permit_nonce(signer).map_err(|_| fail("chain_unavailable"))?;
            if nonce != next {
                return Err(fail(if nonce < next { "nonce_used" } else { "bad_nonce" }));
            }
        } else if chain.nonce_used(signer, nonce).map_err(|_| fail("chain_unavailable"))? {
            return Err(fail("nonce_used"));
        }
        if !matches!(item, Item::Name(_)) {
            self.signers.admit(&signer.to_string(), unix_now, self.cfg.signer_max, self.cfg.window).map_err(fail)?;
        }
        let path = match &item {
            Item::Intent(e) => {
                std::fs::create_dir_all(&dir).map_err(|_| fail("store_failed"))?;
                // The receivers first, so the house LP finds them once the order is open.
                if let Some(rs) = &receivers {
                    #[cfg(feature = "zwallet")]
                    rs.publish_in(self.cfg.receivers_dir.as_deref().ok_or(fail("no_receivers"))?).map_err(|_| fail("store_failed"))?;
                    #[cfg(not(feature = "zwallet"))]
                    let () = *rs;
                }
                write_status(&dir.join(&name), "queued").map_err(|_| fail("store_failed"))?;
                intents::post(&dir, e).map_err(|_| fail("store_failed"))?
            }
            Item::Front(o) => {
                std::fs::create_dir_all(&dir).map_err(|_| fail("store_failed"))?;
                // Sealed under the kit key, like the kit it carries (BD1q).
                let sealer = crate::kit::sealer_at(&self.cfg.kits_key, true).ok().flatten().ok_or(fail("store_failed"))?;
                write_status(&dir.join(&name), "queued").map_err(|_| fail("store_failed"))?;
                crate::front::post_offer(&dir, o, &sealer).map_err(|_| fail("store_failed"))?
            }
            Item::Release(rel) => write_job(&dir, &name, &rel.to_json()).map_err(|_| fail("store_failed"))?,
            Item::Permit(p) => write_job(&dir, &name, &p.to_json()).map_err(|_| fail("store_failed"))?,
            Item::Register(g) => write_job(&dir, &name, &g.to_json()).map_err(|_| fail("store_failed"))?,
            // The invite tag only: the code itself is never written.
            Item::Name(n) => write_job(&dir, &name, &n.to_json()).map_err(|_| fail("store_failed"))?,
            Item::KeyReg(k) => {
                let p = write_job(&dir, &name, &k.to_json()).map_err(|_| fail("store_failed"))?;
                // The one it replaces leaves the queue; its status says why.
                if let Some(old) = &replaces {
                    mark(old, "refused", None, Some("replaced"));
                    let _ = std::fs::remove_file(old);
                }
                p
            }
            Item::Badge(b, _, feedback) => {
                // The text alone, named by its hash: no time, no address, no source.
                if let Some(t) = feedback {
                    let fd = feedback_dir(&self.cfg.intents_dir);
                    std::fs::create_dir_all(&fd).map_err(|_| fail("store_failed"))?;
                    let f = fd.join(format!("{}.txt", b.feedback_hash));
                    if !f.exists() {
                        let tmp = f.with_extension("txt-tmp");
                        std::fs::write(&tmp, t.as_bytes()).and_then(|()| std::fs::rename(&tmp, &f)).map_err(|_| fail("store_failed"))?;
                    }
                }
                write_job(&dir, &name, &b.to_json()).map_err(|_| fail("store_failed"))?
            }
        };
        debug_assert_eq!(path.file_stem().and_then(|s| s.to_str()), Some(id.as_str()));
        self.pending.insert(key, id.clone());
        if let Some(k6) = name_tag {
            self.pending.insert(k6, id.clone());
        }
        Ok((id, kind))
    }

    /// A beneficiary's claim kit for a fill we sponsor (see the module docs): checked, then
    /// sealed where the executor's `sponsored` step reads kits. Nothing is queued.
    fn submit_kit(&mut self, chain: &dyn Chain, v: &Value, now: u64, unix_now: u64) -> std::result::Result<(String, &'static str), (&'static str, Refusal)> {
        let fail = |c: Refusal| ("kit", c);
        let o = v.as_object().ok_or(fail("bad_json"))?;
        if v["v"].as_u64() != Some(1) {
            return Err(fail("bad_version"));
        }
        if !o.contains_key("dispute") || !o.keys().all(|k| ["v", "kind", "message", "sig", "data", "domain", "dispute"].contains(&k.as_str())) {
            return Err(fail("bad_message"));
        }
        // The claim, in the web app's form (the SDK envelope without its sig) or the typed form.
        let (item, _) = if v["message"].get("v").is_some() {
            if o.contains_key("data") || o.contains_key("domain") || v["message"].get("sig").is_some() {
                return Err(fail("bad_message"));
            }
            if v["message"]["kind"] != "claim" {
                return Err(fail("bad_kind"));
            }
            let mut env = v["message"].clone();
            env["sig"] = v["sig"].clone();
            envelope_item(&env.to_string()).map_err(fail)?
        } else {
            let mut c = v.clone();
            c["kind"] = json!("ClaimIntent");
            c.as_object_mut().map(|m| m.remove("dispute"));
            parse_v1(&self.cfg, chain, &c).map_err(fail)?
        };
        let Item::Intent(e) = item else { return Err(fail("bad_kind")) };
        let Action::Claim { c, data } = &e.action else { return Err(fail("bad_kind")) };
        if e.chain != self.cfg.chain_id || e.escrow != self.cfg.escrow {
            return Err(fail("wrong_deployment"));
        }
        e.verify().map_err(|err| fail(if err.to_string().contains("dataHash") { "bad_intent" } else { "bad_signature" }))?;
        sdk_check(&self.cfg, &e, now).map_err(fail)?;
        if e.intent.executor != Address::ZERO && e.intent.executor != chain.me() {
            return Err(fail("not_our_executor"));
        }
        let d = e.intent.deadline;
        if d < U256::from(now.saturating_add(self.cfg.deadline_lead)) || d > U256::from(now.saturating_add(self.cfg.max_ttl)) {
            return Err(fail("outside_window"));
        }
        match chain.fill(c.fillId).map_err(|_| fail("chain_unavailable"))? {
            None => return Err(fail("unknown_fill")),
            Some((filler, b)) if filler != chain.me() || b == chain.me() => return Err(fail("not_our_fill")),
            Some((_, b)) if b != e.signer => return Err(fail("not_beneficiary")),
            Some(_) => {}
        }
        if !chain.claim_open(c.fillId).map_err(|_| fail("chain_unavailable"))? {
            return Err(fail("claim_not_open"));
        }
        let dispute = dispute_record(&v["dispute"], c.fillId, c.lane, c.paymentTag).map_err(fail)?;
        if dispute.is_none() && c.lane != 0 {
            return Err(fail("bad_message")); // a shielded claim's sponsor must be able to answer
        }
        self.signers.admit(&e.signer.to_string(), unix_now, self.cfg.signer_max, self.cfg.window).map_err(fail)?;
        let kit = crate::kit::ClaimKit { fill_id: c.fillId, checkpoint_id: c.checkpointId, lane: c.lane, tag: c.paymentTag, data: data.clone(), dispute };
        // The same reading the executor will do (fill id and tag bound in the dispute record).
        let kit = crate::kit::ClaimKit::from_json(&kit.to_json()).map_err(|_| fail("bad_message"))?;
        let sealer = crate::kit::sealer_at(&self.cfg.kits_key, true).ok().flatten().ok_or(fail("store_failed"))?;
        crate::kit::write_with(&self.cfg.kits_dir, &kit, &sealer).map_err(|_| fail("store_failed"))?;
        Ok((format!("kit-{}", c.fillId), "kit"))
    }
}

/// The payer's dispute record in a kit, strictly: exactly `fillId` (decimal), `lane`, `tag`
/// (0x and 64 hex), `txid` (64 hex), `index` (an action index) and `opening` (64 bytes as 128
/// hex), for this fill, lane and tag. `null` is no record (Lane T only).
fn dispute_record(v: &Value, fill: U256, lane: u8, tag: B256) -> std::result::Result<Option<Value>, Refusal> {
    if v.is_null() {
        return Ok(None);
    }
    obj(v, &["fillId", "lane", "tag", "txid", "index", "opening"])?;
    let hexn = |k: &str, n: usize| v[k].as_str().is_some_and(|s| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit()));
    if dec(v, "fillId")? != fill || small::<u8>(v, "lane")? != lane || b32(v, "tag")? != tag {
        return Err("bad_message");
    }
    if !hexn("txid", 64) || !hexn("opening", 128) || small::<u16>(v, "index").is_err() {
        return Err("bad_message");
    }
    Ok(Some(v.clone()))
}

/// A release or permit file and its first status, beside each other in `dir`.
fn write_job(dir: &Path, name: &str, v: &Value) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let p = dir.join(name);
    write_status(&p, "queued")?;
    let tmp = p.with_extension("tmp");
    std::fs::write(&tmp, v.to_string())?;
    std::fs::rename(&tmp, &p)?;
    Ok(p)
}

/// An envelope text (format 2): the SDK's strict reader first, then the worker's, the same digest.
fn envelope_item(text: &str) -> std::result::Result<(Item, &'static str), Refusal> {
    let s = p00r_sdk::envelope::Envelope::from_json(text).map_err(|_| "bad_message")?;
    let v: Value = serde_json::from_str(text).map_err(|_| "bad_json")?;
    let e = Envelope::from_json(&v).map_err(|_| "bad_message")?;
    if s.digest() != e.digest() {
        return Err("bad_message");
    }
    let kind = e.action.kind();
    Ok((Item::Intent(e), kind))
}

/// The first status of a queued intent (written before the intent file, so the executor finds it).
fn write_status(intent_file: &Path, state: &str) -> std::io::Result<()> {
    std::fs::write(status_path(intent_file), json!({"state": state}).to_string())
}

// ------------------------------------------------------------------ the listener

/// The chain through a read-only `Evm` of the endpoint's own thread.
pub struct EvmChain {
    pub evm: crate::rpc::Evm,
    pub escrow: Address,
    pub zzec: Address,
    pub me: Address,
}

/// W7b: the fronters the executor consents to (`INTENT_FRONTER` and those listed in
/// `INTENT_FRONTERS`) when early fronting is on for this chain: after an early front one of them
/// is the fill's claimant, and the tab's kit goes to it. Set once by `spawn`.
static EARLY_FRONTERS: std::sync::OnceLock<Option<crate::fronters::FronterSet>> = std::sync::OnceLock::new();

fn early_consents(c: Address) -> bool {
    EARLY_FRONTERS.get().and_then(|s| s.as_ref()).is_some_and(|s| s.consents(c))
}

impl EvmChain {
    fn view<C: alloy_sol_types::SolCall>(&self, c: C) -> Result<C::Return> {
        Ok(C::abi_decode_returns(&self.evm.call(self.escrow, c.abi_encode())?)?)
    }
}

impl Chain for EvmChain {
    fn me(&self) -> Address {
        self.me
    }
    fn now(&self) -> Result<u64> {
        self.evm.timestamp()
    }
    fn nonce_used(&self, signer: Address, nonce: U256) -> Result<bool> {
        self.view(crate::IEscrowExt::frontNonceUsedCall { holder: signer, nonce })
    }
    fn fill(&self, id: U256) -> Result<Option<(Address, Address)>> {
        let f = self.view(crate::IEscrow::getFillCall { fillId: id })?;
        Ok(if f.filler == Address::ZERO { None } else { Some((f.filler, f.beneficiary)) })
    }
    fn token_name(&self) -> Result<String> {
        let out = self.evm.call(self.zzec, crate::IToken::nameCall {}.abi_encode())?;
        Ok(crate::IToken::nameCall::abi_decode_returns(&out)?)
    }
    fn permit_nonce(&self, owner: Address) -> Result<U256> {
        let out = self.evm.call(self.zzec, crate::IToken::noncesCall { owner }.abi_encode())?;
        Ok(crate::IToken::noncesCall::abi_decode_returns(&out)?)
    }
    fn claim_open(&self, id: U256) -> Result<bool> {
        let f = self.view(crate::IEscrow::getFillCall { fillId: id })?;
        if f.status != crate::FILL_RESERVED || f.claimStatus != crate::CL_NONE {
            return Ok(false);
        }
        let c = self.view(crate::IEscrow::claimantCall { fillId: id })?;
        Ok(c == self.me || early_consents(c))
    }
    fn registry_state(&self, registry: Address, key: Address) -> Result<RegistryState> {
        use crate::ITesterRegistry as R;
        let call = |data: Vec<u8>| self.evm.call(registry, data);
        let rec = R::recordOfCall::abi_decode_returns(&call(R::recordOfCall { workerKey: key }.abi_encode())?)?;
        Ok(RegistryState {
            nonce: rec.nonce,
            excluded: R::isExcludedCall::abi_decode_returns(&call(R::isExcludedCall { workerKey: key }.abi_encode())?)?,
            frozen: R::frozenCall::abi_decode_returns(&call(R::frozenCall {}.abi_encode())?)?,
        })
    }
    fn badge_state(&self, badge: Address, signer: Address, recipient: Address) -> Result<BadgeState> {
        use crate::ITesterBadge as T;
        let call = |data: Vec<u8>| self.evm.call(badge, data);
        let excluded = |key: Address| -> Result<bool> { Ok(T::isExcludedCall::abi_decode_returns(&call(T::isExcludedCall { key }.abi_encode())?)?) };
        Ok(BadgeState {
            closed: T::closedCall::abi_decode_returns(&call(T::closedCall {}.abi_encode())?)?,
            signer_excluded: excluded(signer)?,
            recipient_excluded: excluded(recipient)?,
            signer_has: T::badgeBySignerCall::abi_decode_returns(&call(T::badgeBySignerCall { signer }.abi_encode())?)? != U256::ZERO,
            recipient_has: T::badgeOfCall::abi_decode_returns(&call(T::badgeOfCall { recipient }.abi_encode())?)? != U256::ZERO,
            supply: T::totalSupplyCall::abi_decode_returns(&call(T::totalSupplyCall {}.abi_encode())?)?.saturating_to(),
        })
    }
    fn keyreg_nonce(&self, registry: Address, owner: Address) -> Result<u64> {
        use crate::IP00lKeyRegistry as K;
        let out = self.evm.call(registry, K::keyOfCall { owner }.abi_encode())?;
        Ok(K::keyOfCall::abi_decode_returns(&out)?.nonce)
    }
    fn name_state(&self, registry: Address, lh: B256, addr_hash: B256) -> Result<NameState> {
        use crate::names::IP00rNameRegistry as R;
        let call = |data: Vec<u8>| self.evm.call(registry, data);
        let rec = R::recordOfCall::abi_decode_returns(&call(R::recordOfCall { lh }.abi_encode())?)?;
        let in_sunrise = R::inSunriseCall::abi_decode_returns(&call(R::inSunriseCall {}.abi_encode())?)?;
        let ens = R::ensSourceCall::abi_decode_returns(&call(R::ensSourceCall {}.abi_encode())?)?;
        let ens_owner = if ens == Address::ZERO {
            Address::ZERO
        } else {
            let out = self.evm.call(ens, crate::names::IEnsOwnerSource::ownerOfLabelCall { lh }.abi_encode())?;
            crate::names::IEnsOwnerSource::ownerOfLabelCall::abi_decode_returns(&out)?
        };
        let key_published = if addr_hash == B256::ZERO {
            false
        } else {
            let kr = R::keyRegistryCall::abi_decode_returns(&call(R::keyRegistryCall {}.abi_encode())?)?;
            let out = self.evm.call(kr, crate::IP00lKeyRegistry::publishedAtCall { addrHash: addr_hash }.abi_encode())?;
            crate::IP00lKeyRegistry::publishedAtCall::abi_decode_returns(&out)? != 0
        };
        Ok(NameState {
            owner: rec.owner,
            expires: rec.expires,
            nonce: rec.nonce,
            generation: rec.generation,
            available: R::availableCall::abi_decode_returns(&call(R::availableCall { lh }.abi_encode())?)?,
            reserved: R::reservedCall::abi_decode_returns(&call(R::reservedCall { lh }.abi_encode())?)?,
            gate: R::gateCall::abi_decode_returns(&call(R::gateCall {}.abi_encode())?)?,
            in_sunrise,
            ens_owner,
            key_published,
        })
    }
    fn erc1271(&self, who: Address, digest: B256, sig: &[u8]) -> Result<bool> {
        Ok(crate::names::erc1271_ok(&self.evm, who, digest, sig))
    }
    fn invite_used(&self, registry: Address, tag: B256) -> Result<bool> {
        use crate::names::IP00rNameRegistry as R;
        Ok(R::inviteUsedCall::abi_decode_returns(&self.evm.call(registry, R::inviteUsedCall { inviteTag: tag }.abi_encode())?)?)
    }
    fn settled_fill(&self, id: U256) -> Result<Option<(Address, Address)>> {
        let f = self.view(crate::IEscrow::getFillCall { fillId: id })?;
        if f.status != crate::FILL_SETTLED {
            return Ok(None);
        }
        let o = self.view(crate::IEscrow::getOrderCall { id: f.orderId })?;
        Ok(Some((f.beneficiary, o.locker)))
    }
    fn cancelled_order(&self, id: B256) -> Result<Option<Address>> {
        let o = self.view(crate::IEscrow::getOrderCall { id })?;
        Ok(if o.cancelled && o.locker != Address::ZERO { Some(o.locker) } else { None })
    }
}

/// Each chain read asked again when it fails, [`READ_RETRIES`] times [`READ_RETRY_PAUSE`] apart,
/// before the request is answered `chain_unavailable` (503). 2026-12-09: one Tor stream of the
/// executor's RPC failed ("Protocol error while launching a data stream") as a visitor's front
/// offer came in; the offer was answered 503 though the next read would have passed. The reads
/// are views, so asking again changes nothing.
pub struct Retrying<'a> {
    inner: &'a dyn Chain,
    retries: u32,
    pause: std::time::Duration,
    /// Reads that failed and were asked again, in this request.
    pub retried: std::cell::Cell<u32>,
}

/// Retries of a failed chain read in the intent endpoint, and the pause before each.
pub const READ_RETRIES: u32 = 2;
pub const READ_RETRY_PAUSE: std::time::Duration = std::time::Duration::from_secs(1);

impl<'a> Retrying<'a> {
    pub fn new(inner: &'a dyn Chain, retries: u32, pause: std::time::Duration) -> Self {
        Retrying { inner, retries, pause, retried: std::cell::Cell::new(0) }
    }

    fn again<T>(&self, f: impl Fn() -> Result<T>) -> Result<T> {
        let mut n = 0;
        loop {
            match f() {
                Ok(v) => return Ok(v),
                Err(e) if n >= self.retries => return Err(e),
                Err(_) => {
                    n += 1;
                    self.retried.set(self.retried.get() + 1);
                    std::thread::sleep(self.pause);
                }
            }
        }
    }
}

impl Chain for Retrying<'_> {
    fn me(&self) -> Address {
        self.inner.me()
    }
    fn now(&self) -> Result<u64> {
        self.again(|| self.inner.now())
    }
    fn nonce_used(&self, signer: Address, nonce: U256) -> Result<bool> {
        self.again(|| self.inner.nonce_used(signer, nonce))
    }
    fn fill(&self, id: U256) -> Result<Option<(Address, Address)>> {
        self.again(|| self.inner.fill(id))
    }
    fn token_name(&self) -> Result<String> {
        self.again(|| self.inner.token_name())
    }
    fn permit_nonce(&self, owner: Address) -> Result<U256> {
        self.again(|| self.inner.permit_nonce(owner))
    }
    fn claim_open(&self, id: U256) -> Result<bool> {
        self.again(|| self.inner.claim_open(id))
    }
    fn registry_state(&self, registry: Address, key: Address) -> Result<RegistryState> {
        self.again(|| self.inner.registry_state(registry, key))
    }
    fn badge_state(&self, badge: Address, signer: Address, recipient: Address) -> Result<BadgeState> {
        self.again(|| self.inner.badge_state(badge, signer, recipient))
    }
    fn keyreg_nonce(&self, registry: Address, owner: Address) -> Result<u64> {
        self.again(|| self.inner.keyreg_nonce(registry, owner))
    }
    fn name_state(&self, registry: Address, lh: B256, addr_hash: B256) -> Result<NameState> {
        self.again(|| self.inner.name_state(registry, lh, addr_hash))
    }
    fn invite_used(&self, registry: Address, tag: B256) -> Result<bool> {
        self.again(|| self.inner.invite_used(registry, tag))
    }
    fn erc1271(&self, who: Address, digest: B256, sig: &[u8]) -> Result<bool> {
        self.again(|| self.inner.erc1271(who, digest, sig))
    }
    fn settled_fill(&self, id: U256) -> Result<Option<(Address, Address)>> {
        self.again(|| self.inner.settled_fill(id))
    }
    fn cancelled_order(&self, id: B256) -> Result<Option<Address>> {
        self.again(|| self.inner.cancelled_order(id))
    }
}

fn tag() -> String {
    let mut b = [0u8; 6];
    getrandom::getrandom(&mut b).expect("os rng");
    alloy_primitives::hex::encode(b)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Serves the endpoint on its own thread (`INTENT_LISTEN`), with its own read-only view of the
/// chain at `rpc`; `me` is the executor's address.
pub fn spawn(listen: &str, cfg: Config, rpc: String, me: Address, name: String) -> Result<()> {
    let listener = crate::poolrelay::Listener::bind_as(listen, "INTENT_LISTEN", "the intent endpoint")?;
    let (escrow, zzec) = (cfg.escrow, cfg.zzec);
    let origins = cfg.origins.len();
    std::thread::Builder::new().name("intent-endpoint".into()).spawn(move || {
        let log = |m: &str| crate::log_line(&name, m);
        let evm = match crate::rpc::Evm::new(rpc, crate::rpc::Signer::ReadOnly(me)) {
            Ok(e) => e,
            Err(e) => return log(&format!("intent endpoint: no chain view, not serving: {e:#}")),
        };
        let _ = EARLY_FRONTERS.set(Some(cfg.fronters.clone()).filter(|_| crate::early::Policy::from_env(cfg.chain_id).ok().flatten().is_some()));
        let chain = EvmChain { evm, escrow, zzec, me };
        let mut ep = Endpoint::new(cfg);
        let fronting = ep.cfg.fronters.describe();
        log(&format!("intent endpoint {PATH} listening (loopback or unix socket), CORS origins: {origins}; front offers and quotes: {fronting}"));
        loop {
            match listener.accept() {
                Some(c) => serve_one(&mut ep, &chain, c, &log),
                None => std::thread::sleep(std::time::Duration::from_millis(50)),
            }
        }
    })?;
    Ok(())
}

/// One connection: read, answer, log the outcome code.
fn serve_one<C: Read + Write>(ep: &mut Endpoint, chain: &dyn Chain, mut c: C, log: &dyn Fn(&str)) {
    let t = tag();
    let chain = Retrying::new(chain, READ_RETRIES, READ_RETRY_PAUSE);
    let mut reply = match read_request(&mut c) {
        Ok(req) => ep.handle(&chain, &req, unix_now(), &t),
        Err(e) => Reply::refused(if e == "too_large" { 413 } else { 400 }, e, &t, "request"),
    };
    if chain.retried.get() > 0 {
        reply.log = format!("{} (chain reads asked again: {})", reply.log, chain.retried.get());
    }
    log(&reply.log);
    let _ = c.write_all(reply.to_http().as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evmkey::HotKey;
    use std::cell::RefCell;
    use std::collections::HashSet;

    const NOW: u64 = 1_800_000_000;
    const CHAIN: u64 = 84532;

    fn escrow() -> Address {
        Address::repeat_byte(0xe5)
    }

    fn zzec() -> Address {
        Address::repeat_byte(0x2c)
    }

    struct Mock {
        me: Address,
        used: RefCell<HashSet<(Address, U256)>>,
        fills: HashMap<U256, (Address, Address)>,
        /// Fills whose claim is posted (or not ours to post).
        claimed: RefCell<HashSet<U256>>,
        /// The registry's answer for every key.
        reg: RefCell<RegistryState>,
        /// The badge contract's answer for every pair.
        badge: RefCell<BadgeState>,
        /// Settled fills: (beneficiary, the order's locker).
        settled: HashMap<U256, (Address, Address)>,
        /// The key registry's stored nonce for every owner.
        keyreg: RefCell<u64>,
        /// The name registry's answer for every label, and the invite tags used.
        names: RefCell<NameState>,
        tags_used: RefCell<HashSet<B256>>,
        /// Labels held by someone (`available` false), read by the look-alike guard.
        held: RefCell<HashSet<B256>>,
        /// R2: contracts whose ERC-1271 check says yes (to any signature).
        safes: RefCell<HashSet<Address>>,
        /// Cancelled orders' lockers.
        cancelled: HashMap<B256, Address>,
    }

    impl Chain for Mock {
        fn me(&self) -> Address {
            self.me
        }
        fn now(&self) -> Result<u64> {
            Ok(NOW)
        }
        fn nonce_used(&self, signer: Address, nonce: U256) -> Result<bool> {
            Ok(self.used.borrow().contains(&(signer, nonce)))
        }
        fn fill(&self, id: U256) -> Result<Option<(Address, Address)>> {
            Ok(self.fills.get(&id).copied())
        }
        fn token_name(&self) -> Result<String> {
            Ok("p00rtal zZEC".into())
        }
        fn permit_nonce(&self, _owner: Address) -> Result<U256> {
            Ok(U256::from(2))
        }
        fn claim_open(&self, id: U256) -> Result<bool> {
            Ok(!self.claimed.borrow().contains(&id))
        }
        fn registry_state(&self, registry: Address, _key: Address) -> Result<RegistryState> {
            assert_eq!(registry, registry_addr(), "the configured registry is read");
            Ok(*self.reg.borrow())
        }
        fn badge_state(&self, badge: Address, _signer: Address, _recipient: Address) -> Result<BadgeState> {
            assert_eq!(badge, badge_addr(), "the configured badge contract is read");
            Ok(*self.badge.borrow())
        }
        fn name_state(&self, registry: Address, lh: B256, _addr_hash: B256) -> Result<NameState> {
            assert_eq!(registry, names_addr(), "the configured name registry is read");
            if self.held.borrow().contains(&lh) {
                return Ok(NameState { owner: Address::repeat_byte(0xb0), expires: NOW + 1000, nonce: 1, generation: 1, available: false, gate: house(), key_published: true, ..Default::default() });
            }
            Ok(*self.names.borrow())
        }
        fn erc1271(&self, who: Address, _digest: B256, _sig: &[u8]) -> Result<bool> {
            Ok(self.safes.borrow().contains(&who))
        }
        fn invite_used(&self, _registry: Address, tag: B256) -> Result<bool> {
            Ok(self.tags_used.borrow().contains(&tag))
        }
        fn keyreg_nonce(&self, registry: Address, _owner: Address) -> Result<u64> {
            assert_eq!(registry, keyreg_addr(), "the configured key registry is read");
            Ok(*self.keyreg.borrow())
        }
        fn settled_fill(&self, id: U256) -> Result<Option<(Address, Address)>> {
            Ok(self.settled.get(&id).copied())
        }
        fn cancelled_order(&self, id: B256) -> Result<Option<Address>> {
            Ok(self.cancelled.get(&id).copied())
        }
    }

    fn badge_addr() -> Address {
        Address::repeat_byte(0xbd)
    }

    fn registry_addr() -> Address {
        Address::repeat_byte(0x7e)
    }

    fn keyreg_addr() -> Address {
        Address::repeat_byte(0x6b)
    }

    fn names_addr() -> Address {
        Address::repeat_byte(0x4e)
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("p00r-intentapi-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn cfg(dir: &Path) -> Config {
        Config {
            chain_id: CHAIN,
            escrow: escrow(),
            zzec: zzec(),
            intents_dir: dir.join("intents"),
            fronts_dir: dir.join("fronts"),
            kits_dir: dir.join("kits"),
            kits_key: dir.join("kits.key"),
            deadline_lead: 60,
            max_ttl: 86_400,
            max_fee: U256::from(100_000_000u64),
            fronters: Default::default(),
            quotes_dir: dir.join("front-quotes"),
            signer_max: 3,
            source_max: 100,
            window: 3600,
            origins: vec!["https://app.example".into()],
            seal: None,
            receivers_dir: Some(dir.join("receivers")),
            registry: Some(registry_addr()),
            badge: Some(badge_addr()),
            keyreg: Some(keyreg_addr()),
            names: Some(NamesCfg { registry: names_addr(), tag_key: [0x5e; 32], codes: Some(dir.join("codes.txt")), skeleton_guard: false }),
        }
    }

    fn visitor() -> HotKey {
        HotKey::from_bytes(&[0x42; 32])
    }

    fn house() -> Address {
        Address::repeat_byte(0x77)
    }

    fn mock() -> Mock {
        let mut fills = HashMap::new();
        fills.insert(U256::from(5), (house(), visitor().address));
        fills.insert(U256::from(6), (Address::repeat_byte(0x99), visitor().address));
        Mock { me: house(), used: RefCell::new(HashSet::new()), fills, claimed: RefCell::new(HashSet::new()), reg: RefCell::new(RegistryState::default()), badge: RefCell::new(BadgeState::default()), settled: HashMap::new(), cancelled: HashMap::new(), keyreg: RefCell::new(0), names: RefCell::new(NameState { available: true, gate: house(), key_published: true, ..Default::default() }), tags_used: RefCell::new(HashSet::new()), safes: RefCell::new(HashSet::new()), held: RefCell::new(HashSet::new()) }
    }

    fn sdk_key() -> p00r_sdk::key::Signer {
        p00r_sdk::key::Signer::from_bytes(&[0x42; 32]).unwrap()
    }

    fn deployment() -> p00r_sdk::eip712::Deployment {
        p00r_sdk::eip712::Deployment::new(CHAIN, escrow())
    }

    fn sdk_intent(nonce: u64) -> p00r_sdk::order::Intent {
        p00r_sdk::order::Intent { max_fee: U256::from(50_000u64), executor: Address::ZERO, nonce: U256::from(nonce), deadline: U256::from(NOW + 600), open_after: 0, integrator: Address::ZERO, integrator_bps: 0, eth_zat_rung: 99 }
    }

    fn sdk_order() -> p00r_sdk::order::Order {
        p00r_sdk::order::Order { direction: 0, locker: visitor().address, taker: Address::ZERO, amount: U256::from(10_000_000u64), min_fill: U256::from(2_500_000u64), recv_root: B256::repeat_byte(4), expiry: NOW + 3600, nonce: U256::from(9), agent: Address::ZERO }
    }

    /// A wallet's `eth_signTypedData_v4` stand-in: the SDK's typed data, signed over the SDK's
    /// digest, as `{"v":1,"kind","message","sig"}`.
    fn v1(primary: &str, typed: &str, digest: B256) -> Value {
        use p00r_sdk::key::DigestSigner;
        let doc: Value = serde_json::from_str(typed).unwrap();
        assert_eq!(doc["primaryType"], primary);
        let sig = sdk_key().sign_digest(digest).unwrap();
        json!({"v": 1, "kind": primary, "message": doc["message"], "sig": sig.to_hex()})
    }

    fn post(ep: &mut Endpoint, chain: &Mock, body: &Value, origin: Option<&str>) -> Reply {
        let req = Request { method: "POST".into(), path: PATH.into(), origin: origin.map(String::from), body: body.to_string().into_bytes() };
        ep.handle(chain, &req, NOW, "t")
    }

    fn get(ep: &mut Endpoint, chain: &Mock, id: &str) -> Reply {
        let req = Request { method: "GET".into(), path: format!("{PATH}/{id}"), origin: None, body: vec![] };
        ep.handle(chain, &req, NOW, "t")
    }

    fn id_of(r: &Reply) -> String {
        assert_eq!(r.status, 202, "{}", r.body);
        serde_json::from_str::<Value>(&r.body).unwrap()["id"].as_str().unwrap().to_string()
    }

    fn code(r: &Reply) -> String {
        serde_json::from_str::<Value>(&r.body).unwrap()["error"].as_str().unwrap_or("").to_string()
    }

    /// Open fronting (src/fronters.rs): a fronter posts its signed quote, the tab reads the live
    /// ones; offers addressed to an admitted fronter are taken, others refused; early tiers are
    /// served only for fronters the executor consents to.
    #[test]
    fn quotes_are_stored_served_and_offers_follow_the_fronter_set() {
        use crate::fronters::{FronterSet, Quote};
        let dir = tmp("quotes");
        let chain = mock();
        let house_fronter = HotKey::from_bytes(&[0x71; 32]);
        let outsider = HotKey::from_bytes(&[0x72; 32]);
        let fronters = FronterSet::from_vars(Some("any"), Some(&house_fronter.address.to_string())).unwrap();
        let mut ep = Endpoint::new(Config { signer_max: 10, fronters, ..cfg(&dir) });
        let quote = |k: &HotKey, tiers: &[(&str, u32)], expires: u64| {
            let mut q = Quote { chain: CHAIN, escrow: escrow(), fronter: k.address, tiers: tiers.iter().map(|(a, b)| (a.to_string(), *b)).collect(), max_zat: 10_000_000, expires, sig: Bytes::new() };
            q.sig = crate::ticket::sign(k, q.digest()).unwrap().to_vec().into();
            q
        };
        // nothing yet: an empty list, the tab offers as before
        let req = Request { method: "GET".into(), path: format!("{PATH}/quotes"), origin: None, body: vec![] };
        let r = ep.handle(&chain, &req, NOW, "t");
        assert_eq!(r.status, 200);
        assert_eq!(serde_json::from_str::<Value>(&r.body).unwrap()["quotes"], json!([]));
        // two quotes stored
        let r = post(&mut ep, &chain, &quote(&house_fronter, &[("0", 111), ("final", 39)], NOW + 600).to_json(), None);
        assert!(id_of(&r).starts_with("quote-"));
        assert_eq!(serde_json::from_str::<Value>(&r.body).unwrap()["state"], "stored");
        id_of(&post(&mut ep, &chain, &quote(&outsider, &[("0", 60), ("final", 20)], NOW + 600).to_json(), None));
        // refusals: too far ahead, about to expire, another deployment, a forged signer, older
        assert_eq!(code(&post(&mut ep, &chain, &quote(&outsider, &[("final", 20)], NOW + 5_000).to_json(), None)), "outside_window");
        assert_eq!(code(&post(&mut ep, &chain, &quote(&outsider, &[("final", 20)], NOW + 30).to_json(), None)), "outside_window");
        let mut other = quote(&outsider, &[("final", 20)], NOW + 600);
        other.chain = 1;
        assert_eq!(code(&post(&mut ep, &chain, &other.to_json(), None)), "wrong_deployment");
        let mut forged = quote(&outsider, &[("final", 1)], NOW + 600);
        forged.fronter = house_fronter.address;
        assert_eq!(code(&post(&mut ep, &chain, &forged.to_json(), None)), "bad_signature");
        assert_eq!(code(&post(&mut ep, &chain, &quote(&outsider, &[("final", 1)], NOW + 300).to_json(), None)), "stale");
        // served: the house fronter with both tiers, the outsider (no consent) with `final` only
        let r = ep.handle(&chain, &req, NOW, "t");
        let served: Vec<Quote> = serde_json::from_str::<Value>(&r.body).unwrap()["quotes"].as_array().unwrap().iter().map(|v| Quote::from_json(v).unwrap()).collect();
        assert_eq!(served.len(), 2);
        let of = |a: Address| served.iter().find(|q| q.fronter == a).unwrap().tiers.keys().cloned().collect::<Vec<_>>();
        assert_eq!(of(house_fronter.address), vec!["0", "final"]);
        assert_eq!(of(outsider.address), vec!["final"]);
        // without `any`, the outsider's quote is refused
        let mut closed = Endpoint::new(Config { fronters: FronterSet::from_vars(None, Some(&house_fronter.address.to_string())).unwrap(), quotes_dir: dir.join("q2"), ..cfg(&dir) });
        assert_eq!(code(&post(&mut closed, &chain, &quote(&outsider, &[("final", 20)], NOW + 600).to_json(), None)), "not_our_executor");
        // a front offer addressed to the outsider: taken with `any`, refused without it
        let a = p00r_sdk::order::FrontAuth { fill_id: U256::from(5), fronter: outsider.address, asset: Address::repeat_byte(3), min_out: U256::from(99u64), nonce: U256::from(61), deadline: U256::from(NOW + 900) };
        let d = deployment();
        let typed = d.front_typed_data(&a, visitor().address);
        let body = v1("Front", &typed, d.front_digest(&a, visitor().address));
        assert!(id_of(&post(&mut ep, &chain, &body, None)).starts_with("front-5-"));
        assert_eq!(code(&post(&mut closed, &chain, &body, None)), "not_our_executor");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F23: the SDK-WASM's envelope (`envelopeFromSignature`, v 2) and the typed-data form (v 1)
    /// of each intent are queued where the executor reads file intents, as the file it would
    /// read; the status answers queued.
    #[test]
    fn every_intent_kind_is_queued_as_a_file_intent() {
        let dir = tmp("kinds");
        let chain = mock();
        let mut ep = Endpoint::new(Config { signer_max: 10, ..cfg(&dir) });
        let d = deployment();
        let key = sdk_key();
        use p00r_sdk::envelope::{Action as SA, Envelope as SE};
        // v 2: the SDK's envelope text, exactly
        let open = SE::sign(&d, SA::Open { order: sdk_order(), premium: p00r_sdk::order::PremiumSchedule { start_bps: 100, end_bps: 100, duration: 0 } }, sdk_intent(1), &key).unwrap();
        let r = post(&mut ep, &chain, &serde_json::from_str(&open.to_json()).unwrap(), None);
        let id = id_of(&r);
        assert!(id.starts_with("open-"), "{id}");
        let file = dir.join("intents").join(format!("{id}.json"));
        let back = Envelope::from_json(&serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap()).unwrap();
        back.verify().unwrap();
        assert_eq!(back.digest(), open.digest(), "the executor reads the same intent");
        assert_eq!(intents::scan(&dir.join("intents")).len(), 1, "the status file is not read as an intent");
        assert_eq!(serde_json::from_str::<Value>(&get(&mut ep, &chain, &id).body).unwrap()["state"], "queued");
        // v 1: the typed-data message of each kind
        let reserve = p00r_sdk::order::ReserveIntent { order_id: B256::repeat_byte(1), amount: U256::from(5_000_000u64), beneficiary: visitor().address, premium_bps: 50 };
        let id = id_of(&post(&mut ep, &chain, &v1("ReserveIntent", &d.reserve_typed_data(&reserve, &sdk_intent(2)), d.reserve_digest(&reserve, &sdk_intent(2))), None));
        assert!(id.starts_with("reserve-"));
        let w = p00r_sdk::order::WithdrawIntent { owner: visitor().address, to: Address::repeat_byte(9), amount: U256::from(77u64) };
        assert!(id_of(&post(&mut ep, &chain, &v1("WithdrawIntent", &d.withdraw_typed_data(&w, &sdk_intent(3)), d.withdraw_digest(&w, &sdk_intent(3))), None)).starts_with("withdraw-"));
        let o = sdk_order();
        let p = p00r_sdk::order::PremiumSchedule { start_bps: 150, end_bps: 90, duration: 600 };
        assert!(id_of(&post(&mut ep, &chain, &v1("OpenIntent", &d.open_typed_data(&o, &p, &sdk_intent(4)), d.open_digest(&o, &p, &sdk_intent(4))), None)).starts_with("open-"));
        let data = vec![1u8, 2, 3];
        let c = p00r_sdk::order::ClaimIntent { fill_id: U256::from(5), checkpoint_id: 12, lane: 0, payment_tag: B256::repeat_byte(5), data_hash: alloy_primitives::keccak256(&data) };
        let mut body = v1("ClaimIntent", &d.claim_typed_data(&c, &sdk_intent(5)), d.claim_digest(&c, &sdk_intent(5)));
        body["data"] = json!("0x010203");
        assert!(id_of(&post(&mut ep, &chain, &body, None)).starts_with("claim-"));
        assert_eq!(intents::scan(&dir.join("intents")).iter().filter(|(_, e)| e.as_ref().is_ok_and(|e| e.verify().is_ok())).count(), 5);
        // the front offer, to the fronters' directory
        let a = p00r_sdk::order::FrontAuth { fill_id: U256::from(5), fronter: Address::ZERO, asset: Address::repeat_byte(3), min_out: U256::from(99u64), nonce: U256::from(6), deadline: U256::from(NOW + 900) };
        let id = id_of(&post(&mut ep, &chain, &v1("Front", &d.front_typed_data(&a, visitor().address), d.front_digest(&a, visitor().address)), None));
        assert!(id.starts_with("front-5-"), "{id}");
        let offers = crate::front::scan_offers(&dir.join("fronts"), crate::kit::sealer_at(&dir.join("kits.key"), false).unwrap().as_ref());
        assert!(offers[0].0.extension().is_some_and(|e| e == "p00rk"), "sealed under the kit key (BD1q)");
        assert_eq!(offers.len(), 1);
        offers[0].1.as_ref().unwrap().verify().unwrap();
        // the release of an unserved fill the house sponsors
        let id = id_of(&post(&mut ep, &chain, &v1("ReleaseUnserved", &d.release_unserved_typed_data(U256::from(5), U256::from(7), U256::from(NOW + 900)), d.release_unserved_digest(U256::from(5), U256::from(7), U256::from(NOW + 900))), None));
        let rels = scan_releases(&releases_dir(&dir.join("intents")));
        assert_eq!(rels.len(), 1, "{id}");
        let rel = rels[0].1.as_ref().unwrap();
        rel.verify().unwrap();
        assert_eq!((rel.signer, rel.fill_id), (visitor().address, U256::from(5)));
        // a registration, in the typed-data form of the SDK's `Register`
        let reg = p00r_sdk::eip712::Registry::new(CHAIN, registry_addr());
        let c = B256::repeat_byte(0xc0);
        let id = id_of(&post(&mut ep, &chain, &v1("Register", &reg.register_typed_data(visitor().address, c, 1, NOW + 600), reg.register_digest(visitor().address, c, 1, NOW + 600)), None));
        assert!(id.starts_with("register-"), "{id}");
        assert_eq!(scan_registers(&registers_dir(&dir.join("intents"))).len(), 1);
        // without a registry configured, not executor work
        let mut none = Endpoint::new(Config { registry: None, ..cfg(&tmp("kinds-noreg")) });
        let body = v1("Register", &reg.register_typed_data(visitor().address, c, 2, NOW + 600), reg.register_digest(visitor().address, c, 2, NOW + 600));
        assert_eq!(code(&post(&mut none, &chain, &body, None)), "unsupported_kind");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(tmp("kinds-noreg"));
    }

    /// A chain whose next `fails` reads fail (a Tor stream that drops), then the mock's.
    struct Flaky {
        inner: Mock,
        fails: std::cell::Cell<u32>,
        reads: std::cell::Cell<u32>,
    }

    impl Flaky {
        fn read<T>(&self, f: impl FnOnce(&Mock) -> Result<T>) -> Result<T> {
            self.reads.set(self.reads.get() + 1);
            if self.fails.get() > 0 {
                self.fails.set(self.fails.get() - 1);
                anyhow::bail!("bad API usage (bug): Protocol error while launching a data stream");
            }
            f(&self.inner)
        }
    }

    impl Chain for Flaky {
        fn me(&self) -> Address {
            self.inner.me()
        }
        fn now(&self) -> Result<u64> {
            self.read(|m| m.now())
        }
        fn nonce_used(&self, s: Address, n: U256) -> Result<bool> {
            self.read(|m| m.nonce_used(s, n))
        }
        fn fill(&self, id: U256) -> Result<Option<(Address, Address)>> {
            self.read(|m| m.fill(id))
        }
        fn token_name(&self) -> Result<String> {
            self.read(|m| m.token_name())
        }
        fn permit_nonce(&self, o: Address) -> Result<U256> {
            self.read(|m| m.permit_nonce(o))
        }
        fn claim_open(&self, id: U256) -> Result<bool> {
            self.read(|m| m.claim_open(id))
        }
        fn registry_state(&self, r: Address, k: Address) -> Result<RegistryState> {
            self.read(|m| m.registry_state(r, k))
        }
        fn badge_state(&self, b: Address, s: Address, r: Address) -> Result<BadgeState> {
            self.read(|m| m.badge_state(b, s, r))
        }
        fn keyreg_nonce(&self, r: Address, o: Address) -> Result<u64> {
            self.read(|m| m.keyreg_nonce(r, o))
        }
        fn settled_fill(&self, id: U256) -> Result<Option<(Address, Address)>> {
            self.read(|m| m.settled_fill(id))
        }
        fn cancelled_order(&self, id: B256) -> Result<Option<Address>> {
            self.read(|m| m.cancelled_order(id))
        }
    }

    /// 2026-12-09: a front offer answered 503 `chain_unavailable` for one failed Tor stream. A
    /// failed chain read is asked again twice (1 s apart live, at once here) before the 503: a
    /// passing failure queues the offer; three failures in a row still answer 503, and nothing
    /// is written; a refusal about the item is never retried into anything else.
    #[test]
    fn a_passing_chain_failure_is_read_again_before_a_503() {
        let dir = tmp("retry-reads");
        let mut ep = Endpoint::new(Config { signer_max: 10, ..cfg(&dir) });
        let d = deployment();
        let front = |nonce: u64, fill: u64| {
            let a = p00r_sdk::order::FrontAuth { fill_id: U256::from(fill), fronter: Address::ZERO, asset: Address::repeat_byte(3), min_out: U256::from(99u64), nonce: U256::from(nonce), deadline: U256::from(NOW + 900) };
            v1("Front", &d.front_typed_data(&a, visitor().address), d.front_digest(&a, visitor().address))
        };
        let send = |ep: &mut Endpoint, flaky: &Flaky, body: &Value| {
            let rc = Retrying::new(flaky, READ_RETRIES, std::time::Duration::ZERO);
            let req = Request { method: "POST".into(), path: PATH.into(), origin: None, body: body.to_string().into_bytes() };
            (ep.handle(&rc, &req, NOW, "t"), rc.retried.get())
        };
        // Before: the plain chain view answers 503 at the first failure.
        let flaky = Flaky { inner: mock(), fails: std::cell::Cell::new(1), reads: std::cell::Cell::new(0) };
        let req = Request { method: "POST".into(), path: PATH.into(), origin: None, body: front(6, 5).to_string().into_bytes() };
        let r = ep.handle(&flaky, &req, NOW, "t");
        assert_eq!((r.status, code(&r).as_str()), (503, "chain_unavailable"));
        // One failure (the live case) and two in a row: queued.
        for (n, fails) in [(7, 1), (8, 2)] {
            let flaky = Flaky { inner: mock(), fails: std::cell::Cell::new(fails), reads: std::cell::Cell::new(0) };
            let (r, retried) = send(&mut ep, &flaky, &front(n, 5));
            assert!(id_of(&r).starts_with("front-5-"));
            assert_eq!(retried, fails);
        }
        // Three in a row: 503 still, nothing written for it.
        let before = std::fs::read_dir(dir.join("fronts")).map(|d| d.count()).unwrap_or(0);
        let flaky = Flaky { inner: mock(), fails: std::cell::Cell::new(3), reads: std::cell::Cell::new(0) };
        let (r, retried) = send(&mut ep, &flaky, &front(9, 5));
        assert_eq!((r.status, code(&r).as_str(), retried, flaky.reads.get()), (503, "chain_unavailable", 2, 3));
        assert_eq!(std::fs::read_dir(dir.join("fronts")).map(|d| d.count()).unwrap_or(0), before);
        // A final answer is not retried: an unknown fill is refused at once.
        let flaky = Flaky { inner: mock(), fails: std::cell::Cell::new(0), reads: std::cell::Cell::new(0) };
        let (r, retried) = send(&mut ep, &flaky, &front(10, 404));
        assert_eq!((r.status, code(&r).as_str(), retried), (400, "unknown_fill", 0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F23: what the endpoint refuses before anything is written.
    #[test]
    fn refusals_write_nothing() {
        let dir = tmp("refusals");
        let chain = mock();
        let mut ep = Endpoint::new(cfg(&dir));
        let d = deployment();
        let w = p00r_sdk::order::WithdrawIntent { owner: visitor().address, to: Address::repeat_byte(9), amount: U256::from(77u64) };
        let body = |i: &p00r_sdk::order::Intent| v1("WithdrawIntent", &d.withdraw_typed_data(&w, i), d.withdraw_digest(&w, i));
        let refused = |ep: &mut Endpoint, b: &Value| code(&post(ep, &chain, b, None));
        // another chain's or escrow's domain: the signature recovers to someone else
        let other = p00r_sdk::eip712::Deployment::new(CHAIN + 1, escrow());
        let b = v1("WithdrawIntent", &other.withdraw_typed_data(&w, &sdk_intent(1)), other.withdraw_digest(&w, &sdk_intent(1)));
        assert_eq!(refused(&mut ep, &b), "bad_signature", "signed for another chain");
        let mut b = body(&sdk_intent(1));
        b["domain"] = json!({"chainId": CHAIN + 1});
        assert_eq!(refused(&mut ep, &b), "wrong_deployment");
        // a tampered field
        let mut b = body(&sdk_intent(1));
        b["message"]["amount"] = json!("78");
        assert_eq!(refused(&mut ep, &b), "bad_signature");
        // the message's form
        let mut b = body(&sdk_intent(1));
        b["message"]["extra"] = json!("1");
        assert_eq!(refused(&mut ep, &b), "bad_message");
        let mut b = body(&sdk_intent(1));
        b["message"]["amount"] = json!(77);
        assert_eq!(refused(&mut ep, &b), "bad_message", "uint256 as a decimal string only");
        assert_eq!(refused(&mut ep, &json!({"v": 3})), "bad_version");
        // deadline bounds
        let mut i = sdk_intent(1);
        i.deadline = U256::from(NOW + 30);
        assert_eq!(refused(&mut ep, &body(&i)), "outside_window");
        i.deadline = U256::from(NOW + 2 * 86_400);
        assert_eq!(refused(&mut ep, &body(&i)), "outside_window");
        // fee bound and executor
        let mut i = sdk_intent(1);
        i.max_fee = U256::from(100_000_001u64);
        assert_eq!(refused(&mut ep, &body(&i)), "fee_too_high");
        let mut i = sdk_intent(1);
        i.executor = Address::repeat_byte(0x55);
        assert_eq!(refused(&mut ep, &body(&i)), "not_our_executor");
        let mut i = sdk_intent(1);
        i.executor = house();
        assert_eq!(post(&mut ep, &chain, &body(&i), None).status, 202, "named to us");
        // the integrator cap (the SDK's rule)
        let mut i = sdk_intent(2);
        i.integrator = Address::repeat_byte(3);
        i.integrator_bps = 51;
        assert_eq!(refused(&mut ep, &body(&i)), "bad_intent");
        // a used nonce, and one queued for another intent
        chain.used.borrow_mut().insert((visitor().address, U256::from(8)));
        assert_eq!(refused(&mut ep, &body(&sdk_intent(8))), "nonce_used");
        let mut i = sdk_intent(1);
        i.max_fee = U256::from(60_000u64);
        let again = id_of(&post(&mut ep, &chain, &body(&i), None));
        mark(&dir.join("intents").join(format!("{again}.json")), "sent", None, None);
        i.max_fee = U256::from(70_000u64);
        assert_eq!(refused(&mut ep, &body(&i)), "nonce_pending", "not while one is being sent");
        // a claim for a fill of someone else, a release of a fill we don't sponsor
        let c = p00r_sdk::order::ClaimIntent { fill_id: U256::from(404), checkpoint_id: 1, lane: 0, payment_tag: B256::ZERO, data_hash: alloy_primitives::keccak256([]) };
        let mut b = v1("ClaimIntent", &d.claim_typed_data(&c, &sdk_intent(3)), d.claim_digest(&c, &sdk_intent(3)));
        b["data"] = json!("0x");
        assert_eq!(refused(&mut ep, &b), "unknown_fill");
        let r = |f: u64| v1("ReleaseUnserved", &d.release_unserved_typed_data(U256::from(f), U256::from(3), U256::from(NOW + 900)), d.release_unserved_digest(U256::from(f), U256::from(3), U256::from(NOW + 900)));
        assert_eq!(refused(&mut ep, &r(6)), "not_our_fill");
        assert_eq!(std::fs::read_dir(dir.join("intents")).unwrap().count(), 4, "only the two accepted intents and their statuses");
        assert!(!releases_dir(&dir.join("intents")).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F23: per-signer and per-source limits (429), idempotent re-posts, and CORS for the
    /// configured origins only.
    #[test]
    fn limits_idempotence_and_cors() {
        let dir = tmp("limits");
        let chain = mock();
        let mut c = cfg(&dir);
        c.source_max = 6;
        let mut ep = Endpoint::new(c);
        let d = deployment();
        let w = p00r_sdk::order::WithdrawIntent { owner: visitor().address, to: Address::repeat_byte(9), amount: U256::from(77u64) };
        let body = |n: u64| v1("WithdrawIntent", &d.withdraw_typed_data(&w, &sdk_intent(n)), d.withdraw_digest(&w, &sdk_intent(n)));
        let first = id_of(&post(&mut ep, &chain, &body(1), Some("https://app.example")));
        assert_eq!(id_of(&post(&mut ep, &chain, &body(1), Some("https://app.example"))), first, "the same body, the same id");
        assert_eq!(post(&mut ep, &chain, &body(2), Some("https://app.example")).status, 202);
        assert_eq!(post(&mut ep, &chain, &body(3), Some("https://app.example")).status, 202);
        let r = post(&mut ep, &chain, &body(4), Some("https://app.example"));
        assert_eq!((r.status, code(&r)), (429, "rate_limited".into()), "a 4th intent of one signer (max 3)");
        // the source's count: 5 requests so far from this origin, the 7th is refused
        assert_eq!(post(&mut ep, &chain, &body(5), Some("https://app.example")).status, 429);
        let r = post(&mut ep, &chain, &body(5), Some("https://app.example"));
        assert_eq!((r.status, code(&r)), (429, "rate_limited".into()));
        // CORS: our listed origin gets the headers, another gets none and its preflight is refused
        let r = post(&mut ep, &chain, &body(1), Some("https://evil.example"));
        assert!(r.cors.is_none() && !r.to_http().contains("access-control"));
        let pre = |o: &str| Request { method: "OPTIONS".into(), path: PATH.into(), origin: Some(o.into()), body: vec![] };
        let r = ep.handle(&chain, &pre("https://app.example"), NOW, "t");
        assert_eq!(r.status, 204);
        let http = r.to_http();
        assert!(http.contains("access-control-allow-origin: https://app.example\r\n") && http.contains("access-control-allow-methods: GET, POST, OPTIONS"), "{http}");
        assert_eq!(ep.handle(&chain, &pre("https://evil.example"), NOW, "t").status, 403);
        // default: no origin at all
        let mut none = Endpoint::new(cfg(&dir));
        none.cfg.origins.clear();
        assert_eq!(none.handle(&chain, &pre("https://app.example"), NOW, "t").status, 403);
        // status of an unknown or malformed id
        assert_eq!(get(&mut ep, &chain, "open-0000000000000000").status, 404);
        assert_eq!(get(&mut ep, &chain, "../etc").status, 404);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The executor's status updates show through `GET`, and only for endpoint intents.
    #[test]
    fn status_follows_the_executor() {
        let dir = tmp("status");
        let chain = mock();
        let mut ep = Endpoint::new(cfg(&dir));
        let d = deployment();
        let w = p00r_sdk::order::WithdrawIntent { owner: visitor().address, to: Address::repeat_byte(9), amount: U256::from(77u64) };
        let id = id_of(&post(&mut ep, &chain, &v1("WithdrawIntent", &d.withdraw_typed_data(&w, &sdk_intent(1)), d.withdraw_digest(&w, &sdk_intent(1))), None));
        let file = dir.join("intents").join(format!("{id}.json"));
        let st = |ep: &mut Endpoint| serde_json::from_str::<Value>(&get(ep, &chain, &id).body).unwrap();
        mark(&file, "queued", None, Some("unprofitable: needs a fee of 9 tzat"));
        assert_eq!(st(&mut ep)["note"], "unprofitable: needs a fee of 9 tzat");
        mark(&file, "sent", None, None);
        assert_eq!(st(&mut ep)["state"], "sent");
        let tx = B256::repeat_byte(0xab);
        mark(&file, "mined", Some(tx), None);
        let v = st(&mut ep);
        assert_eq!((v["state"].as_str(), v["tx"].as_str(), v["id"].as_str()), (Some("mined"), Some(tx.to_string().as_str()), Some(id.as_str())));
        // a file intent of the shared directory gets no status file
        let other = dir.join("intents").join("open-1111111111111111.json");
        mark(&other, "mined", Some(tx), None);
        assert!(!status_path(&other).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The web app's `transport.js` form (C5): `{"v":1,"kind":"open","message":<the SDK
    /// envelope without sig>,"sig"}`, and a zZEC permit as kind `permit` before it.
    #[test]
    fn the_web_apps_form_and_its_permit() {
        use p00r_sdk::envelope::{Action as SA, Envelope as SE};
        use p00r_sdk::key::DigestSigner;
        let dir = tmp("webapp");
        let chain = mock();
        let mut ep = Endpoint::new(cfg(&dir));
        // what itemFromEnvelope(envelopeText) gives
        let env = SE::sign(&deployment(), SA::Open { order: sdk_order(), premium: p00r_sdk::order::PremiumSchedule { start_bps: 100, end_bps: 100, duration: 0 } }, sdk_intent(1), &sdk_key()).unwrap();
        let mut message: Value = serde_json::from_str(&env.to_json()).unwrap();
        let sig = message.as_object_mut().unwrap().remove("sig").unwrap();
        let item = json!({"v": 1, "kind": "open", "message": message, "sig": sig});
        let id = id_of(&post(&mut ep, &chain, &item, None));
        let back = Envelope::from_json(&serde_json::from_slice(&std::fs::read(dir.join("intents").join(format!("{id}.json"))).unwrap()).unwrap()).unwrap();
        assert_eq!(back.digest(), env.digest());
        let mut wrong = item.clone();
        wrong["kind"] = json!("withdraw");
        assert_eq!(code(&post(&mut ep, &chain, &wrong, None)), "bad_kind");
        let mut tampered = item.clone();
        tampered["message"]["intent"]["maxFee"] = json!("50001");
        assert_eq!(code(&post(&mut ep, &chain, &tampered, None)), "bad_signature");
        // the permit: the token's domain (zZEC's name, chain, address), the next token nonce
        let token = p00r_sdk::eip712::Token::new("p00rtal zZEC", CHAIN, zzec());
        let permit = |spender: Address, nonce: u64| {
            let p = p00r_sdk::eip712::Permit { owner: visitor().address, spender, value: U256::from(10_050_000u64), nonce: U256::from(nonce), deadline: U256::from(NOW + 600) };
            let sig = sdk_key().sign_digest(token.permit_digest(&p)).unwrap().to_hex();
            json!({"v": 1, "kind": "permit", "message": {"owner": p.owner.to_string(), "spender": p.spender.to_string(), "value": p.value.to_string(), "nonce": p.nonce.to_string(), "deadline": p.deadline.to_string()}, "sig": sig})
        };
        let id = id_of(&post(&mut ep, &chain, &permit(escrow(), 2), None));
        assert!(id.starts_with("permit-"), "{id}");
        let ps = scan_permits(&permits_dir(&dir.join("intents")));
        assert_eq!(ps.len(), 1);
        let p = ps[0].1.as_ref().unwrap();
        p.verify().unwrap();
        let call = p.call();
        assert_eq!((call.owner, call.spender, call.value, call.v), (visitor().address, escrow(), U256::from(10_050_000u64), p.sig[64]));
        assert!(call.v == 27 || call.v == 28);
        assert_eq!(serde_json::from_str::<Value>(&get(&mut ep, &chain, &id).body).unwrap()["state"], "queued");
        assert_eq!(code(&post(&mut ep, &chain, &permit(Address::repeat_byte(0x66), 2), None)), "bad_spender");
        assert_eq!(code(&post(&mut ep, &chain, &permit(escrow(), 1), None)), "nonce_used");
        assert_eq!(code(&post(&mut ep, &chain, &permit(escrow(), 3), None)), "bad_nonce");
        let mut other_name = permit(escrow(), 2);
        other_name["domain"] = json!({"name": "another token"});
        assert_eq!(code(&post(&mut ep, &chain, &other_name, None)), "wrong_deployment");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The demo's sign-up (DECISIONS 2026-11-30): the web app's `register` item, the SDK's
    /// `Register` signed by the tab key over a commitment, queued for the executor as the call
    /// the registry takes; what the endpoint refuses before anything is written.
    #[test]
    fn a_registration_is_queued_for_the_registry() {
        use p00r_sdk::key::DigestSigner;
        let dir = tmp("register");
        let chain = mock();
        let mut ep = Endpoint::new(Config { signer_max: 20, ..cfg(&dir) });
        let reg = p00r_sdk::eip712::Registry::new(CHAIN, registry_addr());
        // the commitment the tab makes: the SDK's, the contract's encoding (ClaimCommitment.commit)
        let commitment = p00r_sdk::registry::commitment(Address::repeat_byte(0xaa), B256::repeat_byte(0x11));
        let item = |r: &p00r_sdk::eip712::Registry, key: Address, c: B256, nonce: u64, deadline: u64| {
            let sig = sdk_key().sign_digest(r.register_digest(key, c, nonce, deadline)).unwrap().to_hex();
            json!({"v": 1, "kind": "register", "message": {"workerKey": key.to_string(), "claimCommitment": c.to_string(), "nonce": nonce.to_string(), "deadline": deadline.to_string()}, "sig": sig})
        };
        let me = visitor().address;
        let body = item(&reg, me, commitment, 1, NOW + 3600);
        let id = id_of(&post(&mut ep, &chain, &body, None));
        assert!(id.starts_with("register-"), "{id}");
        assert_eq!(serde_json::from_str::<Value>(&get(&mut ep, &chain, &id).body).unwrap()["state"], "queued");
        assert_eq!(id_of(&post(&mut ep, &chain, &body, None)), id, "the same body again: the same id");
        let rs = scan_registers(&registers_dir(&dir.join("intents")));
        assert_eq!(rs.len(), 1);
        let g = rs[0].1.as_ref().unwrap();
        g.verify().unwrap();
        let call = g.call();
        assert_eq!((call.workerKey, call.claimCommitment, call.nonce, call.deadline), (me, commitment, 1, NOW + 3600));
        assert_eq!(call.sig.len(), 65);
        assert!(call.sig[64] == 27 || call.sig[64] == 28);
        // nothing in the queued file but the hash: no claim address, no salt
        let text = std::fs::read_to_string(&rs[0].0).unwrap();
        assert!(!text.to_lowercase().contains(&"aa".repeat(20)) && !text.contains(&"11".repeat(32)), "{text}");
        // the same key's escrow nonce 1 is another space: not taken by the registration
        let w = p00r_sdk::order::WithdrawIntent { owner: me, to: Address::repeat_byte(9), amount: U256::from(77u64) };
        let d = deployment();
        assert!(id_of(&post(&mut ep, &chain, &v1("WithdrawIntent", &d.withdraw_typed_data(&w, &sdk_intent(1)), d.withdraw_digest(&w, &sdk_intent(1))), None)).starts_with("withdraw-"));
        // refusals
        let refused = |ep: &mut Endpoint, b: &Value| code(&post(ep, &chain, b, None));
        let other = p00r_sdk::eip712::Registry::new(CHAIN, Address::repeat_byte(0x66));
        assert_eq!(refused(&mut ep, &item(&other, me, commitment, 2, NOW + 3600)), "bad_signature", "signed for another registry");
        let mut named = item(&reg, me, commitment, 2, NOW + 3600);
        named["domain"] = json!({"verifyingContract": Address::repeat_byte(0x66).to_string()});
        assert_eq!(refused(&mut ep, &named), "wrong_deployment");
        assert_eq!(refused(&mut ep, &item(&reg, Address::repeat_byte(0x99), commitment, 2, NOW + 3600)), "bad_signature", "signed by another key");
        assert_eq!(refused(&mut ep, &item(&reg, me, B256::ZERO, 2, NOW + 3600)), "bad_message", "a zero commitment");
        assert_eq!(refused(&mut ep, &item(&reg, me, commitment, 0, NOW + 3600)), "bad_message", "nonce 0");
        assert_eq!(refused(&mut ep, &item(&reg, me, commitment, 2, NOW + 10)), "outside_window");
        let mut extra = item(&reg, me, commitment, 2, NOW + 3600);
        extra["message"]["claimAddress"] = json!(Address::repeat_byte(0xaa).to_string());
        assert_eq!(refused(&mut ep, &extra), "bad_message", "no field but the four signed");
        *chain.reg.borrow_mut() = RegistryState { nonce: 1, ..Default::default() };
        assert_eq!(refused(&mut ep, &item(&reg, me, commitment, 1, NOW + 3599)), "nonce_used", "not above the stored nonce");
        *chain.reg.borrow_mut() = RegistryState { excluded: true, ..Default::default() };
        assert_eq!(refused(&mut ep, &item(&reg, me, commitment, 2, NOW + 3600)), "excluded", "a house key");
        *chain.reg.borrow_mut() = RegistryState { frozen: true, ..Default::default() };
        assert_eq!(refused(&mut ep, &item(&reg, me, commitment, 2, NOW + 3600)), "frozen");
        assert_eq!(scan_registers(&registers_dir(&dir.join("intents"))).len(), 1, "no refusal wrote anything");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The short p00l address (2026-12-07): the web app's `keyreg` item, the SDK's `P00lKey`
    /// signed by the owner with the full ML-KEM-768 key, queued for the executor as the call the
    /// registry takes; one per owner, a higher nonce replacing it; what the endpoint refuses
    /// before anything is written.
    #[test]
    fn a_p00l_key_registration_is_queued_for_the_registry() {
        use p00r_sdk::key::DigestSigner;
        let dir = tmp("keyreg");
        let chain = mock();
        let mut ep = Endpoint::new(Config { signer_max: 30, ..cfg(&dir) });
        let reg = p00r_sdk::eip712::KeyRegistry::new(CHAIN, keyreg_addr());
        let ek: Vec<u8> = (0..EK_LEN).map(|i| (i * 7 + 3) as u8).collect();
        let eh = ek_hash_of(&ek);
        // a packed pk: lanes below BabyBear's modulus
        let pk = B256::repeat_byte(0x11);
        let kpk = B256::repeat_byte(0x22);
        let me = visitor().address;
        let item = |r: &p00r_sdk::eip712::KeyRegistry, owner: Address, pk: B256, eh: B256, ek: &[u8], nonce: u64, deadline: u64| {
            let sig = sdk_key().sign_digest(r.p00l_key_digest(owner, pk, kpk, eh, nonce, deadline)).unwrap().to_hex();
            json!({"v": 1, "kind": "keyreg", "message": {"owner": owner.to_string(), "pk": pk.to_string(), "kpk": kpk.to_string(), "ekHash": eh.to_string(), "nonce": nonce.to_string(), "deadline": deadline.to_string()}, "ek": Bytes::copy_from_slice(ek).to_string(), "sig": sig})
        };
        let body = item(&reg, me, pk, eh, &ek, 1, NOW + 3600);
        let id = id_of(&post(&mut ep, &chain, &body, None));
        assert!(id.starts_with("keyreg-"), "{id}");
        assert_eq!(serde_json::from_str::<Value>(&get(&mut ep, &chain, &id).body).unwrap()["state"], "queued");
        assert_eq!(id_of(&post(&mut ep, &chain, &body, None)), id, "the same body again: the same id");
        let ks = scan_keyregs(&keyregs_dir(&dir.join("intents")));
        assert_eq!(ks.len(), 1);
        let k = ks[0].1.as_ref().unwrap();
        k.verify().unwrap();
        assert_eq!(k.addr_hash(), addr_hash_of(pk, kpk, eh));
        let call = k.call(true);
        assert_eq!((call.owner, call.pk, call.kpk, call.ekHash, call.nonce, call.deadline), (me, pk, kpk, eh, 1, NOW + 3600));
        assert_eq!(call.ek.len(), EK_LEN);
        assert!(k.call(false).ek.is_empty(), "the key left out once published");
        assert!(call.sig[64] == 27 || call.sig[64] == 28);
        // the typed-data form of the SDK's P00lKey is the same item
        let typed: Value = serde_json::from_str(&reg.p00l_key_typed_data(me, pk, kpk, eh, 1, NOW + 3600)).unwrap();
        assert_eq!(typed["primaryType"], "P00lKey");
        let mut tbody = v1("P00lKey", &reg.p00l_key_typed_data(me, pk, kpk, eh, 1, NOW + 3600), reg.p00l_key_digest(me, pk, kpk, eh, 1, NOW + 3600));
        tbody["ek"] = body["ek"].clone();
        assert_eq!(id_of(&post(&mut ep, &chain, &tbody, None)), id);
        // a higher nonce replaces the queued one; a lower or equal one is refused
        let refused = |ep: &mut Endpoint, b: &Value| code(&post(ep, &chain, b, None));
        let id2 = id_of(&post(&mut ep, &chain, &item(&reg, me, pk, eh, &ek, 3, NOW + 3600), None));
        assert_ne!(id2, id);
        let ks = scan_keyregs(&keyregs_dir(&dir.join("intents")));
        assert_eq!(ks.len(), 1, "one queued per owner");
        assert_eq!(ks[0].1.as_ref().unwrap().nonce, 3);
        let old: Value = serde_json::from_str(&get(&mut ep, &chain, &id).body).unwrap();
        assert_eq!((old["state"].as_str(), old["reason"].as_str()), (Some("refused"), Some("replaced")));
        assert_eq!(refused(&mut ep, &item(&reg, me, pk, eh, &ek, 2, NOW + 3600)), "nonce_pending");
        // refusals (a fresh endpoint)
        let rdir = tmp("keyreg-r");
        let mut ep = Endpoint::new(Config { signer_max: 30, ..cfg(&rdir) });
        let other = p00r_sdk::eip712::KeyRegistry::new(CHAIN, Address::repeat_byte(0x66));
        assert_eq!(refused(&mut ep, &item(&other, me, pk, eh, &ek, 1, NOW + 3600)), "bad_signature", "signed for another registry");
        assert_eq!(refused(&mut ep, &item(&reg, Address::repeat_byte(0x99), pk, eh, &ek, 1, NOW + 3600)), "bad_signature", "signed by another key");
        let mut bad = item(&reg, me, pk, eh, &ek, 1, NOW + 3600);
        bad["sig"] = json!(format!("0x{}", "00".repeat(65)));
        assert_eq!(refused(&mut ep, &bad), "bad_signature", "a malformed signature");
        let mut tampered = ek.clone();
        tampered[100] ^= 1;
        assert_eq!(refused(&mut ep, &item(&reg, me, pk, eh, &tampered, 1, NOW + 3600)), "wrong_hash", "a key that is not the committed one");
        let short = &ek[..EK_LEN - 1];
        assert_eq!(refused(&mut ep, &item(&reg, me, pk, ek_hash_of(short), short, 1, NOW + 3600)), "bad_key_length");
        let mut long = ek.clone();
        long.push(0);
        assert_eq!(refused(&mut ep, &item(&reg, me, pk, ek_hash_of(&long), &long, 1, NOW + 3600)), "bad_key_length");
        let mut huge = item(&reg, me, pk, eh, &ek, 1, NOW + 3600);
        huge["ek"] = json!(format!("0x{}", "ab".repeat(EK_LEN + 2)));
        assert_eq!(refused(&mut ep, &huge), "bad_message", "far too long");
        assert_eq!(refused(&mut ep, &item(&reg, me, B256::repeat_byte(0xff), eh, &ek, 1, NOW + 3600)), "bad_message", "a non-canonical pk lane");
        assert_eq!(refused(&mut ep, &item(&reg, me, B256::ZERO, eh, &ek, 1, NOW + 3600)), "bad_message", "a zero pk");
        assert_eq!(refused(&mut ep, &item(&reg, me, pk, eh, &ek, 0, NOW + 3600)), "bad_message", "nonce 0");
        assert_eq!(refused(&mut ep, &item(&reg, me, pk, eh, &ek, 1, NOW + 10)), "outside_window", "expired or too soon");
        assert_eq!(refused(&mut ep, &item(&reg, me, pk, eh, &ek, 1, NOW + 86_400 * 2)), "outside_window", "too far ahead");
        let mut named = item(&reg, me, pk, eh, &ek, 1, NOW + 3600);
        named["domain"] = json!({"name": "p00rtal-tester-badge"});
        assert_eq!(refused(&mut ep, &named), "wrong_deployment");
        let mut extra = item(&reg, me, pk, eh, &ek, 1, NOW + 3600);
        extra["message"]["note"] = json!("x");
        assert_eq!(refused(&mut ep, &extra), "bad_message", "no field but the six signed");
        let mut top = item(&reg, me, pk, eh, &ek, 1, NOW + 3600);
        top["contact"] = json!("someone");
        assert_eq!(refused(&mut ep, &top), "bad_message", "no field but the item's");
        *chain.keyreg.borrow_mut() = 4;
        assert_eq!(refused(&mut ep, &item(&reg, me, pk, eh, &ek, 4, NOW + 3600)), "nonce_used", "not above the stored nonce (replay)");
        assert!(scan_keyregs(&keyregs_dir(&rdir.join("intents"))).is_empty(), "no refusal wrote anything");
        assert!(id_of(&post(&mut ep, &chain, &item(&reg, me, pk, eh, &ek, 5, NOW + 3600), None)).starts_with("keyreg-"), "rotation: a higher nonce");
        *chain.keyreg.borrow_mut() = 0;
        // without a registry configured, not executor work
        let mut off = Endpoint::new(Config { keyreg: None, ..cfg(&tmp("keyreg-off")) });
        assert_eq!(refused(&mut off, &item(&reg, me, pk, eh, &ek, 1, NOW + 3600)), "unsupported_kind");
        // the hashes agree with the contract's definitions on a fixed input
        assert_eq!(ek_hash_of(&[]), alloy_primitives::keccak256(b"p00rPool_EKhash5"));
        assert!(pk_canonical(B256::from(U256::from(BABYBEAR_P - 1))) && !pk_canonical(B256::from(U256::from(BABYBEAR_P))));
        for d in [dir, rdir] {
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    /// The tester badge (2026-12-07): the web app's `badge` item, the SDK's `Badge` signed by the
    /// trip key, queued for the executor as the `mint` call; its feedback kept as text named by
    /// its hash, sealed once the key is published; what the endpoint refuses before anything is
    /// written.
    #[test]
    fn a_badge_is_queued_with_its_feedback_and_activity() {
        use crate::pqseal::{Receiver, Role, seal_to};
        use p00r_sdk::key::DigestSigner;
        let dir = tmp("badge");
        let mut chain = mock();
        let me = visitor().address;
        let to = Address::repeat_byte(0xa1);
        // fill 40 settled to the visitor; fill 41 settled with the visitor as the order's locker;
        // fill 42 someone else's; order 0x0c… cancelled by the visitor
        chain.settled.insert(U256::from(40), (me, house()));
        chain.settled.insert(U256::from(41), (Address::repeat_byte(0x55), me));
        chain.settled.insert(U256::from(42), (Address::repeat_byte(0x55), house()));
        chain.cancelled.insert(B256::repeat_byte(0x0c), me);
        let bc = p00r_sdk::eip712::BadgeContract::new(CHAIN, badge_addr());
        let text = "The exit took 6 minutes. Step two was unclear — ¿por qué?";
        let fb = alloy_primitives::keccak256(text.as_bytes());
        let item_ref = |c: &p00r_sdk::eip712::BadgeContract, to: Address, fb: B256, referrer: u64, deadline: u64, nonce: u64, activity: Value| {
            let sig = sdk_key().sign_digest(c.badge_digest(to, fb, U256::from(referrer), deadline, nonce)).unwrap().to_hex();
            json!({"v": 1, "kind": "badge", "message": {"recipient": to.to_string(), "feedbackHash": fb.to_string(), "referrer": referrer.to_string(), "deadline": deadline.to_string(), "nonce": nonce.to_string()}, "sig": sig, "activity": activity})
        };
        let item = |c: &p00r_sdk::eip712::BadgeContract, to: Address, fb: B256, deadline: u64, nonce: u64, activity: Value| item_ref(c, to, fb, 0, deadline, nonce, activity);
        let fill = |n: u64| json!({"fillId": n.to_string()});
        let refused = |ep: &mut Endpoint, chain: &Mock, b: &Value| code(&post(ep, chain, b, None));
        let mut ep = Endpoint::new(Config { signer_max: 30, ..cfg(&dir) });
        // with feedback, by a settled fill as its beneficiary
        let mut body = item(&bc, to, fb, NOW + 3600, 1, fill(40));
        body["feedback"] = json!(text);
        let id = id_of(&post(&mut ep, &chain, &body, None));
        assert!(id.starts_with("badge-"), "{id}");
        assert_eq!(serde_json::from_str::<Value>(&get(&mut ep, &chain, &id).body).unwrap()["state"], "queued");
        assert_eq!(id_of(&post(&mut ep, &chain, &body, None)), id, "the same body again: the same id");
        let bs = scan_badges(&badges_dir(&dir.join("intents")));
        assert_eq!(bs.len(), 1);
        let b = bs[0].1.as_ref().unwrap();
        b.verify().unwrap();
        assert_eq!(b.signer, me);
        let call = b.call();
        assert_eq!((call.recipient, call.feedbackHash, call.referrer, call.deadline, call.nonce), (to, fb, U256::ZERO, NOW + 3600, 1));
        assert!(call.sig[64] == 27 || call.sig[64] == 28);
        // the feedback: the text alone, named by its hash; the queued file holds the hash only
        let fpath = feedback_dir(&dir.join("intents")).join(format!("{fb}.txt"));
        assert_eq!(std::fs::read_to_string(&fpath).unwrap(), text);
        assert_eq!(std::fs::read_dir(feedback_dir(&dir.join("intents"))).unwrap().count(), 1);
        assert!(!std::fs::read_to_string(&bs[0].0).unwrap().contains("minutes"));
        // another signer: fill 41's locker is the visitor, not this key; its own settled fill passes
        let other = p00r_sdk::key::Signer::from_bytes(&[0x43; 32]).unwrap();
        let mut ob = item(&bc, Address::repeat_byte(0xa2), B256::ZERO, NOW + 3600, 1, fill(41));
        ob["sig"] = json!(other.sign_digest(bc.badge_digest(Address::repeat_byte(0xa2), B256::ZERO, U256::ZERO, NOW + 3600, 1)).unwrap().to_hex());
        assert_eq!(refused(&mut ep, &chain, &ob), "no_activity");
        chain.settled.insert(U256::from(43), (Address::repeat_byte(0x55), other.address()));
        ob["activity"] = fill(43);
        assert!(id_of(&post(&mut ep, &chain, &ob, None)).starts_with("badge-"));
        // the visitor's other proofs: as the order's locker of a settled fill, and a cancelled order
        let mut ep2 = Endpoint::new(Config { signer_max: 30, ..cfg(&tmp("badge-2")) });
        assert!(id_of(&post(&mut ep2, &chain, &item(&bc, to, B256::ZERO, NOW + 3600, 2, fill(41)), None)).starts_with("badge-"));
        let mut ep3 = Endpoint::new(Config { signer_max: 30, ..cfg(&tmp("badge-3")) });
        let cancelled = json!({"orderId": B256::repeat_byte(0x0c).to_string()});
        assert!(id_of(&post(&mut ep3, &chain, &item(&bc, to, B256::ZERO, NOW + 3600, 3, cancelled), None)).starts_with("badge-"));
        // refusals, on a fresh endpoint
        let rdir = tmp("badge-r");
        let mut ep = Endpoint::new(Config { signer_max: 30, ..cfg(&rdir) });
        let ok = |n: u64| item(&bc, to, B256::ZERO, NOW + 3600, n, fill(40));
        assert_eq!(refused(&mut ep, &chain, &item(&bc, to, B256::ZERO, NOW + 3600, 1, fill(42))), "no_activity", "someone else's fill");
        assert_eq!(refused(&mut ep, &chain, &item(&bc, to, B256::ZERO, NOW + 3600, 1, fill(99))), "no_activity", "no such settled fill");
        let open_order = json!({"orderId": B256::repeat_byte(0x0d).to_string()});
        assert_eq!(refused(&mut ep, &chain, &item(&bc, to, B256::ZERO, NOW + 3600, 1, open_order)), "no_activity");
        let mut none = ok(1);
        none.as_object_mut().unwrap().remove("activity");
        assert_eq!(refused(&mut ep, &chain, &none), "no_activity", "no activity named");
        let both = json!({"fillId": "40", "orderId": B256::ZERO.to_string()});
        assert_eq!(refused(&mut ep, &chain, &item(&bc, to, B256::ZERO, NOW + 3600, 1, both)), "bad_message");
        assert_eq!(refused(&mut ep, &chain, &item(&bc, Address::ZERO, B256::ZERO, NOW + 3600, 1, fill(40))), "bad_message", "a zero recipient");
        assert_eq!(refused(&mut ep, &chain, &item(&bc, to, B256::ZERO, NOW + 10, 1, fill(40))), "outside_window");
        let mut named = ok(1);
        named["domain"] = json!({"verifyingContract": Address::repeat_byte(0x66).to_string()});
        assert_eq!(refused(&mut ep, &chain, &named), "wrong_deployment");
        let mut wrong = ok(1);
        wrong["domain"] = json!({"name": "p00rtal-tester-registry"});
        assert_eq!(refused(&mut ep, &chain, &wrong), "wrong_deployment");
        // signed for another contract: it recovers to a key with no activity
        let elsewhere = p00r_sdk::eip712::BadgeContract::new(CHAIN, Address::repeat_byte(0x66));
        assert_eq!(refused(&mut ep, &chain, &item(&elsewhere, to, B256::ZERO, NOW + 3600, 1, fill(40))), "no_activity");
        let mut extra = ok(1);
        extra["message"]["signer"] = json!(me.to_string());
        assert_eq!(refused(&mut ep, &chain, &extra), "bad_message", "no field but the four signed");
        let mut top = ok(1);
        top["contact"] = json!("someone");
        assert_eq!(refused(&mut ep, &chain, &top), "bad_message", "no field but the item's");
        // feedback: hash and text agree, at most 1,000 characters, no control characters
        let fbody = |t: &str, h: B256| {
            let mut b = item(&bc, to, h, NOW + 3600, 1, fill(40));
            b["feedback"] = json!(t);
            b
        };
        assert_eq!(refused(&mut ep, &chain, &fbody("other text", fb)), "feedback_mismatch");
        assert_eq!(refused(&mut ep, &chain, &item(&bc, to, fb, NOW + 3600, 1, fill(40))), "bad_feedback", "a hash without its text");
        assert_eq!(refused(&mut ep, &chain, &fbody(text, B256::ZERO)), "bad_feedback", "a text with a zero hash");
        let max = "é".repeat(1000);
        let long = "é".repeat(1001);
        assert_eq!(refused(&mut ep, &chain, &fbody(&long, alloy_primitives::keccak256(long.as_bytes()))), "bad_feedback");
        let ctl = "a\u{7}b";
        assert_eq!(refused(&mut ep, &chain, &fbody(ctl, alloy_primitives::keccak256(ctl.as_bytes()))), "bad_feedback");
        let mut num = ok(1);
        num["feedback"] = json!(5);
        assert_eq!(refused(&mut ep, &chain, &num), "bad_feedback");
        // the contract's state
        *chain.badge.borrow_mut() = BadgeState { closed: true, ..Default::default() };
        assert_eq!(refused(&mut ep, &chain, &ok(1)), "closed");
        *chain.badge.borrow_mut() = BadgeState { signer_excluded: true, ..Default::default() };
        assert_eq!(refused(&mut ep, &chain, &ok(1)), "excluded", "a house key signs");
        *chain.badge.borrow_mut() = BadgeState { recipient_excluded: true, ..Default::default() };
        assert_eq!(refused(&mut ep, &chain, &ok(1)), "excluded", "to a house key");
        *chain.badge.borrow_mut() = BadgeState { signer_has: true, ..Default::default() };
        assert_eq!(refused(&mut ep, &chain, &ok(1)), "has_badge");
        *chain.badge.borrow_mut() = BadgeState { recipient_has: true, ..Default::default() };
        assert_eq!(refused(&mut ep, &chain, &ok(1)), "recipient_has_badge");
        // a referrer: a minted badge (ids 1 to totalSupply), one level, a count only
        *chain.badge.borrow_mut() = BadgeState { supply: 4, ..Default::default() };
        assert_eq!(refused(&mut ep, &chain, &item_ref(&bc, to, B256::ZERO, 5, NOW + 3600, 1, fill(40))), "bad_referrer");
        let mut big = item_ref(&bc, to, B256::ZERO, 4, NOW + 3600, 1, fill(40));
        big["message"]["referrer"] = json!("04");
        assert_eq!(refused(&mut ep, &chain, &big), "bad_message", "no leading zeros");
        *chain.badge.borrow_mut() = BadgeState::default();
        assert!(scan_badges(&badges_dir(&rdir.join("intents"))).is_empty(), "no refusal wrote anything");
        assert!(!feedback_dir(&rdir.join("intents")).exists(), "no refused feedback was kept");
        // invited by badge #4: queued with its referrer, signed into the digest
        *chain.badge.borrow_mut() = BadgeState { supply: 4, ..Default::default() };
        let rq = tmp("badge-ref");
        let mut epr = Endpoint::new(Config { signer_max: 30, ..cfg(&rq) });
        assert!(id_of(&post(&mut epr, &chain, &item_ref(&bc, to, B256::ZERO, 4, NOW + 3600, 1, fill(40)), None)).starts_with("badge-"));
        let q = scan_badges(&badges_dir(&rq.join("intents")));
        let qb = q[0].1.as_ref().unwrap();
        qb.verify().unwrap();
        assert_eq!((qb.signer, qb.call().referrer), (me, U256::from(4)));
        let _ = std::fs::remove_dir_all(&rq);
        *chain.badge.borrow_mut() = BadgeState::default();
        // 1,000 characters (2,000 bytes) pass
        assert!(id_of(&post(&mut ep, &chain, &fbody(&max, alloy_primitives::keccak256(max.as_bytes())), None)).starts_with("badge-"));
        // without a badge contract configured, not executor work
        let mut off = Endpoint::new(Config { badge: None, ..cfg(&tmp("badge-off")) });
        assert_eq!(refused(&mut off, &chain, &ok(1)), "unsupported_kind");
        // once the seal key is published, feedback travels sealed; a badge without feedback need not
        let sdir = tmp("badge-sealed");
        let key = std::sync::Arc::new(Receiver::new(Role::Intent, &[0x5eu8; 32], CHAIN, escrow()));
        let mut sealed = Endpoint::new(Config { signer_max: 30, seal: Some(key.clone()), ..cfg(&sdir) });
        assert_eq!(refused(&mut sealed, &chain, &body), "unsealed");
        assert!(!feedback_dir(&sdir.join("intents")).exists());
        let boxed = seal_to(key.public(), Role::Intent, CHAIN, escrow(), body.to_string().as_bytes()).unwrap();
        assert!(!boxed.windows(7).any(|w| w == b"minutes"));
        assert!(id_of(&post_raw(&mut sealed, &chain, boxed)).starts_with("badge-"));
        assert_eq!(std::fs::read_to_string(feedback_dir(&sdir.join("intents")).join(format!("{fb}.txt"))).unwrap(), text);
        let mut sealed2 = Endpoint::new(Config { signer_max: 30, seal: Some(key), ..cfg(&tmp("badge-sealed2")) });
        assert!(id_of(&post(&mut sealed2, &chain, &ok(5), None)).starts_with("badge-"));
        for d in [dir, rdir, sdir, tmp("badge-2"), tmp("badge-3"), tmp("badge-off"), tmp("badge-sealed2")] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    /// Over a loopback socket, as the web box's proxy calls it: the SDK's envelope in, 202 and
    /// the id out, then the status by id; a preflight from the listed origin.
    #[test]
    fn over_a_socket() {
        let dir = tmp("socket");
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let c = cfg(&dir);
        let server = std::thread::spawn(move || {
            let chain = mock();
            let mut ep = Endpoint::new(c);
            for s in l.incoming().take(4) {
                serve_one(&mut ep, &chain, s.unwrap(), &|_| {});
            }
        });
        let send = |req: String| -> String {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            s.write_all(req.as_bytes()).unwrap();
            let mut out = String::new();
            let _ = s.read_to_string(&mut out);
            out
        };
        use p00r_sdk::envelope::{Action as SA, Envelope as SE};
        let w = p00r_sdk::order::WithdrawIntent { owner: visitor().address, to: Address::repeat_byte(9), amount: U256::from(77u64) };
        let env = SE::sign(&deployment(), SA::Withdraw(w), sdk_intent(1), &sdk_key()).unwrap().to_json();
        let out = send(format!("POST /v1/intent HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nOrigin: https://app.example\r\nContent-Length: {}\r\n\r\n{env}", env.len()));
        assert!(out.starts_with("HTTP/1.1 202 Accepted\r\n") && out.contains("access-control-allow-origin: https://app.example\r\n"), "{out}");
        let body: Value = serde_json::from_str(out.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let id = body["id"].as_str().unwrap().to_string();
        let out = send(format!("GET /v1/intent/{id} HTTP/1.1\r\nHost: x\r\n\r\n"));
        assert!(out.starts_with("HTTP/1.1 200 OK\r\n") && out.contains(r#""state":"queued""#), "{out}");
        let out = send("OPTIONS /v1/intent HTTP/1.1\r\nOrigin: https://app.example\r\n\r\n".into());
        assert!(out.starts_with("HTTP/1.1 204 No Content\r\n") && out.contains("access-control-allow-headers: content-type"), "{out}");
        let out = send(format!("POST /v1/intent HTTP/1.1\r\nContent-Length: {}\r\n\r\n", MAX_SEALED + 1));
        assert!(out.starts_with("HTTP/1.1 413 "), "{out}");
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The HTTP side: request parsing, size limits, the reply's form.
    #[test]
    fn http_requests_and_replies() {
        let body = r#"{"v":1}"#;
        let raw = format!("POST /v1/intent HTTP/1.1\r\nHost: x\r\nOrigin: https://app.example\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        let r = read_request(raw.as_bytes()).unwrap();
        assert_eq!((r.method.as_str(), r.path.as_str(), r.origin.as_deref(), r.body.as_slice()), ("POST", "/v1/intent", Some("https://app.example"), body.as_bytes()));
        let r = read_request("GET /v1/intent/open-0123456789abcdef HTTP/1.1\r\n\r\n".as_bytes()).unwrap();
        assert_eq!((r.method.as_str(), r.body.len()), ("GET", 0));
        assert_eq!(read_request(format!("POST /v1/intent HTTP/1.1\r\ncontent-length: {}\r\n\r\n", MAX_SEALED + 1).as_bytes()).unwrap_err(), "too_large");
        assert_eq!(read_request(format!("GET / HTTP/1.1\r\nx: {}\r\n\r\n", "a".repeat(MAX_HEAD)).as_bytes()).unwrap_err(), "too_large");
        let reply = Reply::json(202, json!({"id": "x"}), String::new());
        assert!(reply.to_http().starts_with("HTTP/1.1 202 Accepted\r\n") && reply.to_http().ends_with("\r\n\r\n{\"id\":\"x\"}"));
        assert!(id_ok("open-0123456789abcdef") && id_ok("front-12-0123456789ab") && id_ok("release-0123456789abcdef"));
        assert!(!id_ok("open-0123456789ABCDEF") && !id_ok("x-0123456789abcdef") && !id_ok("front--0123456789ab") && !id_ok("open-../../a"));
    }

    /// W5a (F30): the beneficiary's claim kit for a fill we sponsor, in both claim forms, is
    /// sealed where the executor reads kits; others' fills, closed claims, mismatched or
    /// oversized records are refused and nothing is written.
    #[test]
    fn claim_kits_are_sealed_for_our_sponsored_fills_only() {
        let dir = tmp("kits");
        let chain = mock();
        let mut ep = Endpoint::new(Config { signer_max: 20, ..cfg(&dir) });
        let d = deployment();
        let data = vec![7u8; 40];
        let tag = B256::repeat_byte(0x7a);
        let claim = |fill: u64| p00r_sdk::order::ClaimIntent { fill_id: U256::from(fill), checkpoint_id: 12, lane: 1, payment_tag: tag, data_hash: alloy_primitives::keccak256(&data) };
        let record = |fill: u64| json!({"fillId": fill.to_string(), "lane": 1, "tag": tag.to_string(), "txid": "ab".repeat(32), "index": 1, "opening": "11".repeat(64)});
        // the typed form: the ClaimIntent message, its data, and the record
        let typed = |fill: u64, nonce: u64| {
            let c = claim(fill);
            let mut b = v1("ClaimIntent", &d.claim_typed_data(&c, &sdk_intent(nonce)), d.claim_digest(&c, &sdk_intent(nonce)));
            b["kind"] = json!("kit");
            b["data"] = json!(format!("0x{}", alloy_primitives::hex::encode(&data)));
            b["dispute"] = record(fill);
            b
        };
        let r = post(&mut ep, &chain, &typed(5, 1), None);
        assert_eq!(id_of(&r), "kit-5");
        let sealer = crate::kit::sealer_at(&dir.join("kits.key"), false).unwrap().expect("the kit key was made");
        let k = crate::kit::read_with(&dir.join("kits"), U256::from(5), Some(&sealer)).expect("the executor reads the kit");
        assert_eq!((k.fill_id, k.checkpoint_id, k.lane, k.tag, k.data.to_vec()), (U256::from(5), 12, 1, tag, data.clone()));
        assert_eq!(k.dispute, Some(record(5)));
        let raw = std::fs::read(crate::kit::path(&dir.join("kits"), U256::from(5))).unwrap();
        let raw = String::from_utf8_lossy(&raw);
        assert!(!raw.contains(&"11".repeat(64)) && !raw.contains("fillId"), "sealed at rest");
        assert!(intents::scan(&dir.join("intents")).is_empty(), "the claim intent is not queued");
        // the web app's form: the SDK envelope without its sig, replacing the earlier kit
        use p00r_sdk::envelope::{Action as SA, Envelope as SE};
        let env = SE::sign(&d, SA::Claim { claim: claim(5), data: data.clone().into() }, sdk_intent(2), &sdk_key()).unwrap();
        let mut message: Value = serde_json::from_str(&env.to_json()).unwrap();
        let sig = message.as_object_mut().unwrap().remove("sig").unwrap();
        let web = json!({"v": 1, "kind": "kit", "message": message, "sig": sig, "dispute": record(5)});
        assert_eq!(id_of(&post(&mut ep, &chain, &web, None)), "kit-5");
        // refusals, nothing written for them
        let before = std::fs::read(crate::kit::path(&dir.join("kits"), U256::from(5))).unwrap();
        let refused = |ep: &mut Endpoint, b: &Value| code(&post(ep, &chain, b, None));
        assert_eq!(refused(&mut ep, &typed(6, 3)), "not_our_fill", "a fill another sponsor reserved");
        assert_eq!(refused(&mut ep, &typed(404, 3)), "unknown_fill");
        let mut b = typed(5, 3);
        b["dispute"]["fillId"] = json!("6");
        assert_eq!(refused(&mut ep, &b), "bad_message", "a record for another fill");
        let mut b = typed(5, 3);
        b["dispute"]["tag"] = json!(B256::repeat_byte(1).to_string());
        assert_eq!(refused(&mut ep, &b), "bad_message", "a record for another payment");
        let mut b = typed(5, 3);
        b["dispute"]["opening"] = json!("11".repeat(65));
        assert_eq!(refused(&mut ep, &b), "bad_message", "an opening of the wrong size");
        let mut b = typed(5, 3);
        b["dispute"]["extra"] = json!(1);
        assert_eq!(refused(&mut ep, &b), "bad_message", "a record with more fields");
        let mut b = typed(5, 3);
        b["dispute"] = Value::Null;
        assert_eq!(refused(&mut ep, &b), "bad_message", "a Lane P kit without the opening");
        let mut b = typed(5, 3);
        b.as_object_mut().unwrap().remove("dispute");
        assert_eq!(refused(&mut ep, &b), "bad_message");
        let mut b = typed(5, 3);
        b["data"] = json!(format!("0x{}", "07".repeat(41)));
        assert_eq!(refused(&mut ep, &b), "bad_intent", "data that isn't the signed dataHash");
        let mut b = typed(5, 3);
        b["data"] = json!(format!("0x{}", "07".repeat(p00r_sdk::envelope::MAX_CLAIM_DATA + 1)));
        assert_eq!(refused(&mut ep, &b), "bad_message", "data over the claim limit");
        // signed by someone who isn't the fill's beneficiary
        use p00r_sdk::key::DigestSigner;
        let other = p00r_sdk::key::Signer::from_bytes(&[0x43; 32]).unwrap();
        let mut b = typed(5, 3);
        b["sig"] = json!(other.sign_digest(d.claim_digest(&claim(5), &sdk_intent(3))).unwrap().to_hex());
        assert_eq!(refused(&mut ep, &b), "not_beneficiary");
        // a claim already posted (or open to the beneficiary only): too late for a kit
        chain.claimed.borrow_mut().insert(U256::from(5));
        assert_eq!(refused(&mut ep, &typed(5, 3)), "claim_not_open");
        assert_eq!(std::fs::read(crate::kit::path(&dir.join("kits"), U256::from(5))).unwrap(), before, "the stored kit is unchanged");
        assert_eq!(std::fs::read_dir(dir.join("kits")).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn post_raw(ep: &mut Endpoint, chain: &Mock, body: Vec<u8>) -> Reply {
        let req = Request { method: "POST".into(), path: PATH.into(), origin: None, body };
        ep.handle(chain, &req, NOW, "t")
    }

    /// PQ4: with its hybrid seal key published, the endpoint opens a sealed kit (the web app's
    /// form, from the WASM) and stores it; a plain kit or front offer with a kit is refused
    /// (`unsealed`) while plain intents without an opening still pass; a box for another key,
    /// another deployment, or altered, is refused and nothing is written. Without a key, a
    /// sealed body is refused (`no_seal_key`).
    #[test]
    fn sealed_kits_open_and_plain_kits_are_refused_once_the_key_is_published() {
        use crate::pqseal::{Receiver, Role, seal_to};
        let dir = tmp("sealed");
        let chain = mock();
        let seed = [0x5eu8; 32];
        let key = std::sync::Arc::new(Receiver::new(Role::Intent, &seed, CHAIN, escrow()));
        let mut ep = Endpoint::new(Config { signer_max: 20, seal: Some(key.clone()), ..cfg(&dir) });
        let d = deployment();
        let data = vec![7u8; 40];
        let tag = B256::repeat_byte(0x7a);
        let opening = "11".repeat(64);
        let c = p00r_sdk::order::ClaimIntent { fill_id: U256::from(5), checkpoint_id: 12, lane: 1, payment_tag: tag, data_hash: alloy_primitives::keccak256(&data) };
        use p00r_sdk::envelope::{Action as SA, Envelope as SE};
        let kit = |nonce: u64| {
            let env = SE::sign(&d, SA::Claim { claim: c.clone(), data: data.clone().into() }, sdk_intent(nonce), &sdk_key()).unwrap();
            let mut message: Value = serde_json::from_str(&env.to_json()).unwrap();
            let sig = message.as_object_mut().unwrap().remove("sig").unwrap();
            json!({"v": 1, "kind": "kit", "message": message, "sig": sig, "dispute": {"fillId": "5", "lane": 1, "tag": tag.to_string(), "txid": "ab".repeat(32), "index": 1, "opening": opening}})
        };
        let seal = |v: &Value| seal_to(key.public(), Role::Intent, CHAIN, escrow(), v.to_string().as_bytes()).unwrap();
        // Plain: refused before anything is read or written.
        assert_eq!(code(&post(&mut ep, &chain, &kit(1), None)), "unsealed");
        assert!(!dir.join("kits").exists());
        // Sealed: the box carries no byte of the opening, opens, and the kit is stored.
        let b = seal(&kit(1));
        assert!(!alloy_primitives::hex::encode(&b).contains(&opening) && !b.windows(6).any(|w| w == b"fillId"));
        assert_eq!(b.len(), crate::pqseal::sealed_len(kit(1).to_string().len()));
        assert_eq!(id_of(&post_raw(&mut ep, &chain, b.clone())), "kit-5");
        let sealer = crate::kit::sealer_at(&dir.join("kits.key"), false).unwrap().unwrap();
        assert_eq!(crate::kit::read_with(&dir.join("kits"), U256::from(5), Some(&sealer)).unwrap().dispute.unwrap()["opening"], json!(opening));
        let before = std::fs::read(crate::kit::path(&dir.join("kits"), U256::from(5))).unwrap();
        // Another key, another deployment, any altered byte: refused, the stored kit unchanged.
        let other = Receiver::new(Role::Intent, &[0x5fu8; 32], CHAIN, escrow());
        let b2 = seal_to(other.public(), Role::Intent, CHAIN, escrow(), kit(2).to_string().as_bytes()).unwrap();
        assert_eq!(code(&post_raw(&mut ep, &chain, b2)), "other_seal_key");
        let b3 = seal_to(key.public(), Role::Intent, CHAIN + 1, escrow(), kit(2).to_string().as_bytes()).unwrap();
        assert_eq!(code(&post_raw(&mut ep, &chain, b3)), "seal_does_not_open");
        let b4 = seal_to(key.public(), Role::Dispute, CHAIN, escrow(), kit(2).to_string().as_bytes()).unwrap();
        assert_eq!(code(&post_raw(&mut ep, &chain, b4)), "seal_does_not_open", "a box for the dispute inbox");
        for at in [9usize, 41, 600, 1129, 1500, b.len() - 1] {
            let mut t = seal(&kit(2));
            t[at] ^= 0x40;
            assert_eq!(code(&post_raw(&mut ep, &chain, t)), "seal_does_not_open", "byte {at}");
        }
        let mut t = seal(&kit(2));
        t.truncate(t.len() - 1);
        assert_eq!(code(&post_raw(&mut ep, &chain, t)), "bad_seal");
        assert_eq!(std::fs::read(crate::kit::path(&dir.join("kits"), U256::from(5))).unwrap(), before);
        // A plain front offer with a kit: refused too; a plain intent without one still passes.
        let mut f = kit(3);
        f["kind"] = json!("Front");
        f["kit"] = json!({});
        assert_eq!(code(&post(&mut ep, &chain, &f, None)), "unsealed");
        let withdraw = |nonce: u64| {
            let w = p00r_sdk::order::WithdrawIntent { owner: visitor().address, to: Address::repeat_byte(9), amount: U256::from(77u64) };
            let env = SE::sign(&d, SA::Withdraw(w), sdk_intent(nonce), &sdk_key()).unwrap();
            let mut message: Value = serde_json::from_str(&env.to_json()).unwrap();
            let sig = message.as_object_mut().unwrap().remove("sig").unwrap();
            json!({"v": 1, "kind": "withdraw", "message": message, "sig": sig})
        };
        assert!(id_of(&post(&mut ep, &chain, &withdraw(4), None)).starts_with("withdraw-"), "plain, no opening");
        assert!(id_of(&post_raw(&mut ep, &chain, seal(&withdraw(6)))).starts_with("withdraw-"), "any item may be sealed");
        // Without a published key: sealed bodies are refused, plain kits pass as before.
        let mut plain = Endpoint::new(Config { signer_max: 20, ..cfg(&dir) });
        assert_eq!(code(&post_raw(&mut plain, &chain, seal(&kit(5)))), "no_seal_key");
        assert_eq!(id_of(&post(&mut plain, &chain, &kit(5), None)), "kit-5");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// C3: an exit's receivers made in the tab (the zweb crate's fixture, its `exit_receivers`)
    /// open the same root under the worker's reader; an open item carrying them is queued and
    /// the file written as `<receivers>/<recvRoot>.json` only when they open the order's root,
    /// the order is an exit and the item is an open; sealed only once the key is published.
    /// Every refusal writes nothing.
    #[cfg(feature = "zwallet")]
    #[test]
    fn exit_receivers_are_written_only_when_they_open_the_orders_root() {
        use crate::lanep::ShieldedReceivers;
        use crate::pqseal::{Receiver, Role, seal_to};
        use p00r_sdk::envelope::{Action as SA, Envelope as SE};
        let fixture: Value = serde_json::from_str(include_str!("../../p00r-zweb/tests/data/exit-receivers.json")).unwrap();
        let root: B256 = fixture["root"].as_str().unwrap().parse().unwrap();
        let file = fixture["file"].clone();
        // The tab's root is the worker's root for the same receivers.
        assert_eq!(ShieldedReceivers::parse(&file).unwrap().root(), root);
        let dir = tmp("c3");
        let chain = mock();
        let mut ep = Endpoint::new(Config { signer_max: 20, ..cfg(&dir) });
        let item = |order: p00r_sdk::order::Order, nonce: u64, receivers: &Value| {
            let env = SE::sign(&deployment(), SA::Open { order, premium: p00r_sdk::order::PremiumSchedule { start_bps: 0, end_bps: 0, duration: 0 } }, sdk_intent(nonce), &sdk_key()).unwrap();
            let mut message: Value = serde_json::from_str(&env.to_json()).unwrap();
            let sig = message.as_object_mut().unwrap().remove("sig").unwrap();
            json!({"v": 1, "kind": "open", "message": message, "sig": sig, "receivers": receivers})
        };
        let exit = p00r_sdk::order::Order { recv_root: root, min_fill: U256::from(39_063u64), ..sdk_order() };
        let written = dir.join("receivers").join(format!("{root}.json"));
        let queued = || std::fs::read_dir(dir.join("intents")).map(|d| d.count()).unwrap_or(0);
        // Another order's root: refused, nothing written.
        let other = p00r_sdk::order::Order { recv_root: B256::repeat_byte(4), ..exit.clone() };
        assert_eq!(code(&post(&mut ep, &chain, &item(other, 1, &file), None)), "receivers_mismatch");
        // An entry order (direction 1): its locker pays ZEC, so it has no receivers of its own.
        let entry = p00r_sdk::order::Order { direction: 1, ..exit.clone() };
        assert_eq!(code(&post(&mut ep, &chain, &item(entry, 2, &file), None)), "bad_receivers");
        // Not Lane P, or not 256 leaves.
        let mut lane_t = file.clone();
        lane_t["lane"] = json!("T");
        assert_eq!(code(&post(&mut ep, &chain, &item(exit.clone(), 3, &lane_t), None)), "bad_receivers");
        let mut short = file.clone();
        short["leaves"].as_array_mut().unwrap().pop();
        assert_eq!(code(&post(&mut ep, &chain, &item(exit.clone(), 4, &short), None)), "bad_receivers");
        // On another kind of item.
        let w = SE::sign(&deployment(), SA::Withdraw(p00r_sdk::order::WithdrawIntent { owner: visitor().address, to: visitor().address, amount: U256::from(5u64) }), sdk_intent(5), &sdk_key()).unwrap();
        let mut message: Value = serde_json::from_str(&w.to_json()).unwrap();
        let sig = message.as_object_mut().unwrap().remove("sig").unwrap();
        assert_eq!(code(&post(&mut ep, &chain, &json!({"v": 1, "kind": "withdraw", "message": message, "sig": sig, "receivers": file}), None)), "bad_receivers");
        assert!(!dir.join("receivers").exists() && queued() == 0, "a refusal writes nothing");
        // The exit's own root: queued, and the file opens the root under the worker's reader.
        let id = id_of(&post(&mut ep, &chain, &item(exit.clone(), 6, &file), None));
        assert!(id.starts_with("open-"), "{id}");
        let back: Value = serde_json::from_slice(&std::fs::read(&written).unwrap()).unwrap();
        assert_eq!(ShieldedReceivers::parse(&back).unwrap().root(), root);
        assert_eq!(back["leaves"], file["leaves"]);
        // The queued intent is the open as signed, without the receivers.
        let env = Envelope::from_json(&serde_json::from_slice(&std::fs::read(dir.join("intents").join(format!("{id}.json"))).unwrap()).unwrap()).unwrap();
        assert!(matches!(env.action, Action::Open { ref order, .. } if order.recvRoot == root));
        // With the seal key published: plain receivers are refused; sealed ones pass.
        let key = std::sync::Arc::new(Receiver::new(Role::Intent, &[0x5eu8; 32], CHAIN, escrow()));
        let dir2 = tmp("c3-sealed");
        let mut sealed = Endpoint::new(Config { signer_max: 20, seal: Some(key.clone()), ..cfg(&dir2) });
        assert_eq!(code(&post(&mut sealed, &chain, &item(exit.clone(), 7, &file), None)), "unsealed");
        assert!(!dir2.join("receivers").exists());
        let b = seal_to(key.public(), Role::Intent, CHAIN, escrow(), item(exit.clone(), 7, &file).to_string().as_bytes()).unwrap();
        assert!(b.len() <= MAX_SEALED);
        assert!(id_of(&post_raw(&mut sealed, &chain, b)).starts_with("open-"));
        assert!(dir2.join("receivers").join(format!("{root}.json")).exists());
        // A build without a receivers directory refuses them.
        let mut none = Endpoint::new(Config { signer_max: 20, receivers_dir: None, ..cfg(&tmp("c3-none")) });
        assert_eq!(code(&post(&mut none, &chain, &item(exit, 8, &file), None)), "no_receivers");
        // The house LP reads the executor's copy through RECEIVERS_ALSO.
        assert_eq!(ShieldedReceivers::find(root, &format!("/nonexistent:{}", dir.join("receivers").display())).unwrap().root(), root);
        assert!(ShieldedReceivers::find(B256::repeat_byte(4), &dir.join("receivers").display().to_string()).is_none());
        for d in [dir, dir2] {
            let _ = std::fs::remove_dir_all(&d);
        }
    }
    // ------------------------------------------------------------------ p00rnames

    fn owner_key() -> HotKey {
        HotKey::from_bytes(&[0x43; 32])
    }

    /// A name intent as `p00r name` posts it: the message, the owner key's signature over the
    /// SDK's digest, and `extra` top-level fields (the code). A renewal names generation 1.
    fn name_body(k: &HotKey, op: &str, label: &str, nonce: u32, extra: Value) -> Value {
        let n = p00r_sdk::names::Names::new(CHAIN, names_addr());
        let lh = alloy_primitives::keccak256(label.as_bytes());
        let (p, z) = (B256::repeat_byte(7), b"u1zcash".to_vec());
        let ext = p00r_sdk::names::ext_hash(&z, b"");
        let deadline = NOW + 600;
        let (message, d) = match op {
            "claim" | "sunrise" => (
                json!({"label": label, "owner": k.address.to_string(), "p00lAddrHash": p.to_string(), "zcashShielded": Bytes::from(z.clone()).to_string(), "resolverRef": "0x", "evmOptIn": Address::ZERO.to_string(), "nonce": nonce.to_string(), "deadline": deadline.to_string()}),
                n.claim_digest(lh, k.address, p, ext, Address::ZERO, nonce, deadline),
            ),
            "renew" => (json!({"label": label, "generation": "1", "nonce": nonce.to_string(), "deadline": deadline.to_string()}), n.renew_digest(lh, 1, nonce, deadline)),
            "transfer" => (
                json!({"label": label, "newOwner": Address::repeat_byte(9).to_string(), "generation": "1", "nonce": nonce.to_string(), "deadline": deadline.to_string()}),
                n.transfer_digest(lh, Address::repeat_byte(9), 1, nonce, deadline),
            ),
            _ => unreachable!(),
        };
        let sig = crate::ticket::sign(k, d).unwrap();
        let mut v = json!({"v": 1, "kind": "name", "op": op, "message": message, "sig": Bytes::from(sig.to_vec()).to_string()});
        if let Some(m) = extra.as_object() {
            for (a, b) in m {
                v[a] = b.clone();
            }
        }
        v
    }

    /// `clearSig` (2026-12-09): the owner's `Update` to empty fields at `nonce - 1`, the
    /// generation and deadline of the transfer's message (name_body's).
    fn clear_sig(k: &HotKey, label: &str, nonce: u32) -> String {
        let n = p00r_sdk::names::Names::new(CHAIN, names_addr());
        let d = n.update_digest(alloy_primitives::keccak256(label.as_bytes()), B256::ZERO, B256::ZERO, Address::ZERO, 1, nonce - 1, NOW + 600);
        Bytes::from(crate::ticket::sign(k, d).unwrap().to_vec()).to_string()
    }

    /// A transfer that clears the payment records (the founder's decision of 2026-12-09): its
    /// clear takes the record's next nonce and the transfer the one after; the clear must be the
    /// owner's; only a transfer carries one; a plain transfer is still taken (readers void its
    /// records).
    #[test]
    fn a_transfer_carries_the_owners_clear_of_its_records() {
        let dir = tmp("names-clear");
        std::fs::create_dir_all(&dir).unwrap();
        let mut ep = Endpoint::new(Config { signer_max: 50, ..cfg(&dir) });
        let chain = mock();
        let k = owner_key();
        *chain.names.borrow_mut() = NameState { owner: k.address, expires: NOW + 1000, nonce: 1, generation: 1, gate: house(), key_published: true, ..Default::default() };
        let t = |nonce: u32, by: &HotKey| name_body(&k, "transfer", "moving", nonce, json!({"clearSig": clear_sig(by, "moving", nonce)}));
        assert_eq!(code(&post(&mut ep, &chain, &t(2, &k), None)), "nonce_used", "the clear at 1: taken");
        assert_eq!(code(&post(&mut ep, &chain, &t(4, &k), None)), "nonce_gap");
        assert_eq!(code(&post(&mut ep, &chain, &t(3, &visitor()), None)), "bad_signature", "a clear by another key");
        let mut bad = t(3, &k);
        bad["clearSig"] = json!("0x1234");
        assert_eq!(code(&post(&mut ep, &chain, &bad, None)), "bad_signature", "a malformed clear");
        assert_eq!(code(&post(&mut ep, &chain, &name_body(&k, "renew", "moving", 2, json!({"clearSig": clear_sig(&k, "moving", 2)})), None)), "bad_message", "only a transfer clears");
        let id = id_of(&post(&mut ep, &chain, &t(3, &k), None));
        assert!(id.starts_with("name-"));
        let file = crate::names::names_dir(&cfg(&dir).intents_dir).join(format!("{id}.json"));
        let q = crate::names::NameIntent::from_json(&serde_json::from_str::<Value>(&std::fs::read_to_string(file).unwrap()).unwrap()).unwrap();
        assert!(q.clears() && q.first_nonce() == 2, "queued with its clear");
        q.verify().unwrap();
        // A plain transfer (no clear) at the record's next nonce: taken as before.
        let dir2 = tmp("names-plain");
        std::fs::create_dir_all(&dir2).unwrap();
        let mut ep2 = Endpoint::new(Config { signer_max: 50, ..cfg(&dir2) });
        assert!(id_of(&post(&mut ep2, &chain, &name_body(&k, "transfer", "moving", 2, json!({})), None)).starts_with("name-"));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    /// Look-alikes: with `NAMES_SKELETON_GUARD` off (the default) a1ice is claimable next to a held
    /// alice; on, it is refused (`label_lookalike`) before the code is spent, while alice itself,
    /// a label of another skeleton, and a look-alike of a released name stay claimable.
    #[test]
    fn the_skeleton_guard_refuses_look_alikes_of_held_names_only_when_on() {
        let dir = tmp("names-skeleton");
        std::fs::create_dir_all(&dir).unwrap();
        let codes: Vec<String> = (0..5).map(|i| format!("p00r-{:032x}", 0xabc0 + i)).collect();
        p00r_faucet::relaycodes::add(&dir.join("codes.txt"), &codes.iter().map(|c| p00r_faucet::relaycodes::code_hash(c)).collect::<Vec<_>>()).unwrap();
        let alice = alloy_primitives::keccak256(b"alice");
        let mut idx = crate::names::SkeletonIndex::default();
        idx.record("alice", alice);
        idx.save(&crate::names::names_dir(&cfg(&dir).intents_dir)).unwrap();
        let chain = mock();
        chain.held.borrow_mut().insert(alice);
        let k = owner_key();
        let claim = |l: &str, c: usize| name_body(&k, "claim", l, 1, json!({"code": codes[c]}));
        let mut off = Endpoint::new(Config { signer_max: 50, ..cfg(&dir) });
        assert!(!off.cfg.names.as_ref().unwrap().skeleton_guard, "off by default");
        assert!(id_of(&post(&mut off, &chain, &claim("a1ice", 0), None)).starts_with("name-"), "guard off: claimable");
        let mut on_cfg = cfg(&dir);
        on_cfg.names.as_mut().unwrap().skeleton_guard = true;
        let mut on = Endpoint::new(Config { signer_max: 50, ..on_cfg });
        assert_eq!(code(&post(&mut on, &chain, &claim("alic3", 1), None)), "label_lookalike");
        assert_eq!(code(&post(&mut on, &chain, &claim("a1ic3", 1), None)), "label_lookalike");
        assert_eq!(code(&post(&mut on, &chain, &claim("al1ce", 1), None)), "label_lookalike", "1 and i both read as l");
        assert!(id_of(&post(&mut on, &chain, &claim("a1ic4", 1), None)).starts_with("name-"), "4 is not in the map: another skeleton");
        // Released (available again): its look-alike is claimable.
        chain.held.borrow_mut().clear();
        assert!(id_of(&post(&mut on, &chain, &claim("alic3", 2), None)).starts_with("name-"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_skeleton_index_round_trips() {
        let dir = tmp("skeleton-index");
        let mut i = crate::names::SkeletonIndex::default();
        i.record("alice", B256::repeat_byte(1));
        i.record("a1ice", B256::repeat_byte(2));
        i.record("rnike", B256::repeat_byte(3));
        i.save(&dir).unwrap();
        let j = crate::names::SkeletonIndex::load(&dir);
        assert_eq!(i, j);
        assert_eq!(j.alike("al1c3"), vec![B256::repeat_byte(2), B256::repeat_byte(1)]);
        assert_eq!(j.alike("mike"), vec![B256::repeat_byte(3)]);
        assert!(j.alike("bob").is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// p00rnames: a claim with an invite code from the faucet's list is queued with the code's
    /// keyed tag only; one queued claim per code and per label; the gate's label rule, the
    /// registry's state and the owner of a renewal are checked before anything is written.
    #[test]
    fn name_intents_are_checked_and_queued_with_the_invite_tag_only() {
        let dir = tmp("names");
        std::fs::create_dir_all(&dir).unwrap();
        let (code1, code2) = ("p00r-0123456789abcdef0123456789abcdef", "p00r-fedcba9876543210fedcba9876543210");
        p00r_faucet::relaycodes::add(&dir.join("codes.txt"), &[p00r_faucet::relaycodes::code_hash(code1), p00r_faucet::relaycodes::code_hash(code2)]).unwrap();
        let mut ep = Endpoint::new(Config { signer_max: 50, ..cfg(&dir) });
        let chain = mock();
        let k = owner_key();
        // Not in the faucet's list, no code, a bad label, one the gate does not vouch.
        assert_eq!(code(&post(&mut ep, &chain, &name_body(&k, "claim", "alice", 1, json!({"code": "p00r-00000000000000000000000000000000"})), None)), "bad_code");
        assert_eq!(code(&post(&mut ep, &chain, &name_body(&k, "claim", "alice", 1, json!({})), None)), "no_code");
        assert_eq!(code(&post(&mut ep, &chain, &name_body(&k, "claim", "Alice", 1, json!({"code": code1})), None)), "bad_label");
        assert_eq!(code(&post(&mut ep, &chain, &name_body(&k, "claim", "ab", 1, json!({"code": code1})), None)), "label_not_vouched");
        // Another field than the one signed: the signature recovers to another key.
        let mut forged = name_body(&k, "claim", "alice", 1, json!({"code": code1}));
        forged["message"]["p00lAddrHash"] = json!(B256::repeat_byte(8).to_string());
        assert_eq!(code(&post(&mut ep, &chain, &forged, None)), "bad_signature");
        assert!(!dir.join("intents").join("names").exists(), "a refusal writes nothing");
        // Queued: the file has the tag, never the code.
        let id = id_of(&post(&mut ep, &chain, &name_body(&k, "claim", "alice", 1, json!({"code": code1})), None));
        assert!(id.starts_with("name-"), "{id}");
        let text = std::fs::read_to_string(dir.join("intents").join("names").join(format!("{id}.json"))).unwrap();
        assert!(!text.contains(code1) && !text.contains(&alloy_primitives::hex::encode(p00r_faucet::relaycodes::code_hash(code1))), "no code, no code hash");
        let n = crate::names::NameIntent::from_json(&serde_json::from_str(&text).unwrap()).unwrap();
        n.verify().unwrap();
        assert_eq!(n.invite_tag, crate::names::invite_tag(&[0x5e; 32], &p00r_faucet::relaycodes::code_hash(code1)));
        assert_eq!(serde_json::from_str::<Value>(&get(&mut ep, &chain, &id).body).unwrap()["state"], "queued");
        // The same body again: the same id. The same code for another label, the same label
        // with another code: refused while the first is queued.
        assert_eq!(id_of(&post(&mut ep, &chain, &name_body(&k, "claim", "alice", 1, json!({"code": code1})), None)), id);
        assert_eq!(code(&post(&mut ep, &chain, &name_body(&k, "claim", "other", 1, json!({"code": code1})), None)), "invite_pending");
        assert_eq!(code(&post(&mut ep, &chain, &name_body(&k, "claim", "alice", 2, json!({"code": code2})), None)), "name_pending");
        // A code whose tag the registry has seen; a label taken; a reserved one; a key not published.
        chain.tags_used.borrow_mut().insert(crate::names::invite_tag(&[0x5e; 32], &p00r_faucet::relaycodes::code_hash(code2)));
        assert_eq!(code(&post(&mut ep, &chain, &name_body(&k, "claim", "third", 1, json!({"code": code2})), None)), "invite_used");
        chain.names.borrow_mut().available = false;
        assert_eq!(code(&post(&mut ep, &chain, &name_body(&k, "claim", "fourth", 1, json!({"code": code2})), None)), "taken");
        *chain.names.borrow_mut() = NameState { available: true, reserved: true, gate: house(), key_published: true, ..Default::default() };
        assert_eq!(code(&post(&mut ep, &chain, &name_body(&k, "claim", "fifth", 1, json!({"code": code2})), None)), "reserved");
        *chain.names.borrow_mut() = NameState { available: true, gate: house(), key_published: false, ..Default::default() };
        assert_eq!(code(&post(&mut ep, &chain, &name_body(&k, "claim", "sixth", 1, json!({"code": code2})), None)), "key_not_published");
        // Another executor's gate: its vouchers are not ours to sign.
        *chain.names.borrow_mut() = NameState { available: true, gate: Address::repeat_byte(1), key_published: true, ..Default::default() };
        assert_eq!(code(&post(&mut ep, &chain, &name_body(&k, "claim", "seventh", 1, json!({"code": code2})), None)), "not_our_gate");
        // A renewal: signed by the owner of an active name, with the next nonce (N-01) and the
        // record's generation (N-04).
        *chain.names.borrow_mut() = NameState { owner: k.address, expires: NOW + 1000, nonce: 1, generation: 1, gate: house(), key_published: true, ..Default::default() };
        assert_eq!(code(&post(&mut ep, &chain, &name_body(&k, "renew", "renewed", 1, json!({})), None)), "nonce_used");
        assert_eq!(code(&post(&mut ep, &chain, &name_body(&k, "renew", "renewed", 3, json!({})), None)), "nonce_gap");
        chain.names.borrow_mut().generation = 2;
        assert_eq!(code(&post(&mut ep, &chain, &name_body(&k, "renew", "renewed", 2, json!({})), None)), "wrong_generation", "signed under the label's previous claim");
        chain.names.borrow_mut().generation = 1;
        let mut nogen = name_body(&k, "renew", "renewed", 2, json!({}));
        nogen["message"].as_object_mut().unwrap().remove("generation");
        assert_eq!(code(&post(&mut ep, &chain, &nogen, None)), "bad_message");
        assert_eq!(code(&post(&mut ep, &chain, &name_body(&visitor(), "renew", "renewed", 2, json!({})), None)), "not_owner");
        assert_eq!(code(&post(&mut ep, &chain, &name_body(&k, "renew", "renewed", 2, json!({"code": code2})), None)), "bad_message");
        assert!(id_of(&post(&mut ep, &chain, &name_body(&k, "renew", "renewed", 2, json!({})), None)).starts_with("name-"));
        // Past the grace: not active.
        *chain.names.borrow_mut() = NameState { owner: k.address, expires: NOW - 31 * 86_400, nonce: 1, generation: 1, ..Default::default() };
        assert_eq!(code(&post(&mut ep, &chain, &name_body(&k, "renew", "lapsed", 2, json!({})), None)), "not_active");
        // N-02: a sunrise claim needs the ENS owner's signature (for this claim's nonce) and an
        // invite code, as any claim; the code's tag is queued with it.
        let ens = HotKey::from_bytes(&[0x45; 32]);
        *chain.names.borrow_mut() = NameState { available: true, gate: house(), key_published: true, in_sunrise: true, ens_owner: ens.address, ..Default::default() };
        let ens_deadline = NOW + 600;
        let sd = p00r_sdk::names::Names::new(CHAIN, names_addr()).sunrise_digest(alloy_primitives::keccak256(b"ensname"), k.address, 1, ens_deadline);
        let ens_sig = Bytes::from(crate::ticket::sign(&ens, sd).unwrap().to_vec()).to_string();
        let sun = |extra: Value| {
            let mut e = json!({"ensDeadline": ens_deadline.to_string(), "ensSig": ens_sig});
            for (a, b) in extra.as_object().unwrap() {
                e[a] = b.clone();
            }
            name_body(&k, "sunrise", "ensname", 1, e)
        };
        assert_eq!(code(&post(&mut ep, &chain, &sun(json!({})), None)), "no_code", "no invite, no sunrise name");
        let old = p00r_sdk::names::Names::new(CHAIN, names_addr()).sunrise_digest(alloy_primitives::keccak256(b"ensname"), k.address, 7, ens_deadline);
        assert_eq!(code(&post(&mut ep, &chain, &sun(json!({"code": code2, "ensSig": Bytes::from(crate::ticket::sign(&ens, old).unwrap().to_vec()).to_string()})), None)), "not_ens_owner", "an ENS signature for another nonce");
        chain.tags_used.borrow_mut().clear(); // code2 was marked used on chain above
        let sid = id_of(&post(&mut ep, &chain, &sun(json!({"code": code2})), None));
        let sn = crate::names::NameIntent::from_json(&serde_json::from_str(&std::fs::read_to_string(dir.join("intents").join("names").join(format!("{sid}.json"))).unwrap()).unwrap()).unwrap();
        assert_eq!(sn.invite_tag, crate::names::invite_tag(&[0x5e; 32], &p00r_faucet::relaycodes::code_hash(code2)));
        // Without INTENT_NAMES: refused.
        let mut off = Endpoint::new(Config { names: None, ..cfg(&tmp("names-off")) });
        assert_eq!(code(&post(&mut off, &chain, &name_body(&k, "claim", "alice", 1, json!({"code": code1})), None)), "unsupported_kind");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// R6 and R2 at the endpoint (an internal record): a label the gate vouched in
    /// the last 24 hours is refused for another code; a contract owner (a Safe) is accepted on its
    /// ERC-1271 answer and refused without it.
    #[test]
    fn a_vouched_label_is_locked_a_day_and_safes_sign_by_erc1271() {
        let dir = tmp("names-r6");
        std::fs::create_dir_all(&dir).unwrap();
        let (code1, code2) = ("p00r-11111111111111111111111111111111", "p00r-22222222222222222222222222222222");
        p00r_faucet::relaycodes::add(&dir.join("codes.txt"), &[p00r_faucet::relaycodes::code_hash(code1), p00r_faucet::relaycodes::code_hash(code2)]).unwrap();
        let mut ep = Endpoint::new(Config { signer_max: 50, ..cfg(&dir) });
        let chain = mock();
        let k = owner_key();
        let tag1 = crate::names::invite_tag(&[0x5e; 32], &p00r_faucet::relaycodes::code_hash(code1));
        // The executor vouched "alice" for code1 an hour ago (its claim may be in a mempool).
        let names_dir = dir.join("intents").join("names");
        let mut locks = crate::names::VouchLocks::default();
        locks.record(alloy_primitives::keccak256(b"alice"), tag1, NOW - 3600);
        locks.save(&names_dir).unwrap();
        assert_eq!(code(&post(&mut ep, &chain, &name_body(&k, "claim", "alice", 1, json!({"code": code2})), None)), "label_locked");
        // The same code again (the same claim resent) passes the lock.
        assert!(id_of(&post(&mut ep, &chain, &name_body(&k, "claim", "alice", 1, json!({"code": code1})), None)).starts_with("name-"));
        // A day later the label is open to another code.
        let mut locks = crate::names::VouchLocks::default();
        locks.record(alloy_primitives::keccak256(b"other"), tag1, NOW - 86_400);
        locks.save(&names_dir).unwrap();
        assert!(id_of(&post(&mut ep, &chain, &name_body(&k, "claim", "other", 1, json!({"code": code2})), None)).starts_with("name-"));
        // R2: a claim for a Safe, signed by one of its signers (not the Safe's own key).
        let safe = Address::repeat_byte(0x5a);
        let mut b = name_body(&k, "claim", "treasury", 1, json!({}));
        b["message"]["owner"] = json!(safe.to_string());
        *chain.names.borrow_mut() = NameState { available: true, gate: Address::ZERO, key_published: true, ..Default::default() };
        assert_eq!(code(&post(&mut ep, &chain, &b, None)), "bad_signature", "no ERC-1271 yes");
        chain.safes.borrow_mut().insert(safe);
        let id = id_of(&post(&mut ep, &chain, &b, None));
        let n = crate::names::NameIntent::from_json(&serde_json::from_str(&std::fs::read_to_string(names_dir.join(format!("{id}.json"))).unwrap()).unwrap()).unwrap();
        assert!(n.erc1271 && n.owner == safe);
        // A renewal by a Safe names it as `signer`; without the field, the key it recovers to.
        *chain.names.borrow_mut() = NameState { owner: safe, expires: NOW + 1000, nonce: 1, generation: 1, gate: house(), key_published: true, ..Default::default() };
        assert_eq!(code(&post(&mut ep, &chain, &name_body(&k, "renew", "vault", 2, json!({})), None)), "not_owner");
        assert!(id_of(&post(&mut ep, &chain, &name_body(&k, "renew", "vault", 2, json!({"signer": safe.to_string()})), None)).starts_with("name-"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
