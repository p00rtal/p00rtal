//! p00rnames resolver kit (an internal record; local testing, unaudited):
//! a name such as `alice.p00r` to where a wallet can pay it, read from `P00rNameRegistry` at one
//! block with two `eth_call`s, one single-block `eth_getLogs` and, when intents followed the
//! record's set, one range of `Renewed` logs, every revealed value checked against the record's
//! `extHash` before it is returned.
//!
//! Two ways to use it:
//!
//! - **Sans I/O** (the WASM binding, a phone, anything async): [`parse_name`], then take the head
//!   block once and send [`record_of_call`] and [`owner_of_call`] at it, then the `eth_getLogs` of
//!   [`set_filter`], then [`finish`], then, when the resolution is pending, the `Renewed` logs of
//!   [`Resolution::renewals_filter`] up to that block and [`Resolution::apply_renewals`]. The
//!   core never touches the network.
//! - **One call** (Rust with a blocking transport, the CLI): implement [`NamesRpc`] and call
//!   [`Resolver::resolve`].
//!
//! What it returns, and where each value comes from:
//!
//! | Field | Source | On chain? |
//! |---|---|---|
//! | `owner`, `expires`, `generation` | `recordOf` | storage |
//! | active | `ownerOf != 0` (the chain's clock; a name past `expires` resolves to nothing, grace or not) | storage |
//! | `p00l` | `recordOf.p00lAddrHash` (the key itself: `P00lKeyRegistry`) | storage |
//! | `evm` | `recordOf.evmOptIn` (the owner chose to show it) | storage |
//! | `zcash_shielded` | `RecordSet.zcashShielded` | event data, committed in `extHash` |
//! | `zcash_transparent`, `contenthash`, `onion`, `resolver_url` | `RecordSet.resolverRef` (v1 entries) | event data, committed in `extHash` |
//!
//! **Privacy rule** (design §4): [`Resolution::pay_to`] walks p00l > shielded > transparent > EVM
//! unless the integrator passes its own order, and its answer says when a public target was taken
//! while a private one existed (`skipped_private`), so a wallet can never pay a public address
//! silently. A transparent address filed in the shielded field is dropped, never paid.
//!
//! **A name that changed owner** (the founder's decision of 2026-12-09): records set before the
//! name's latest `Transferred` are void, so a payer never pays the previous owner by name. The
//! registry live on 84532 keeps the records on a transfer, so the kit compares nonces: the
//! `RecordSet` that wrote the record carries the nonce of its intent (`set_nonce`); when the record's
//! nonce is that one, nothing happened since (no query). Otherwise intents followed, and the rule
//! needs **positive evidence** (audit-fable F-NAMES-02): the values stand only when every nonce
//! after the set, up to the record's, is found as a `Renewed` of the label
//! ([`Resolution::renewals_filter`], `Renewed` from the record's `updatedBlock` to the block the
//! record was read at; [`void_by_nonces`]). A transfer, a missing or late log, an empty answer, or
//! a set nonce not known all void every value ([`Resolution::apply_renewals`], warning
//! `owner_changed`). Every intent bumps the nonce by one; between a set and the record's nonce the
//! only intents that leave the values in place are renewals (an update or a claim sets them again,
//! a transfer voids them, a release empties the record). Until that query is answered the
//! resolution offers nothing to pay ([`OwnerCheck::Pending`]). [`Resolver::resolve`] reads the
//! record and scans the logs at one block (`eth_blockNumber` once).
//!
//! Endings are aliases of one record: `alice.p00r`, `alice.poor` and `alice.garib` are one name.
//! Labels are ASCII only here: this crate has no ENSIP-15 normalizer, so anything else is refused
//! rather than hashed un-normalized ([`ResolveError::NeedsNormalizer`]).

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use alloy_primitives::{Address, B256};
use alloy_sol_types::{SolCall, SolEvent, SolValue};
use core::fmt;

use crate::names;

alloy_sol_types::sol! {
    /// The reads of `P00rNameRegistry` a resolver needs.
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

        function recordOf(bytes32 lh) external view returns (Record memory);
        function ownerOf(bytes32 lh) external view returns (address);
        function endings() external view returns (string[] memory);

        event RecordSet(bytes32 indexed labelhash, uint32 nonce, bytes32 p00lAddrHash, address evmOptIn, bytes zcashShielded, bytes resolverRef);
        event Transferred(bytes32 indexed labelhash, address indexed newOwner, uint32 nonce);
        event Renewed(bytes32 indexed labelhash, uint64 expires, uint32 nonce);
    }
}

pub use IP00rNameRegistry::Record;

/// SLIP-44 coin types, as ENSIP-9 uses them: EVM (60) and Zcash (133).
pub const COIN_EVM: u32 = 60;
pub const COIN_ZEC: u32 = 133;
/// ENSIP-11: an EVM chain's coin type is `0x8000_0000 | chainId`; ENSIP-19's default EVM coin
/// type is `0x8000_0000` itself (chain id 0).
pub const COIN_EVM_DEFAULT: u32 = 0x8000_0000;

/// `resolverRef` v1 (an internal record §1.1): `0x01 ‖ (type ‖ len ‖ value)*`.
pub const REF_V1: u8 = 0x01;
pub const REF_RESOLVER: u8 = 0x01;
pub const REF_CONTENTHASH: u8 = 0x02;
pub const REF_ONION: u8 = 0x03;
pub const REF_PIN: u8 = 0x04;
/// Proposed (design §3.3, not written by any client yet): a Zcash transparent address the owner
/// chose to publish, ASCII, at most 64 bytes.
pub const REF_ZCASH_TRANSPARENT: u8 = 0x05;
/// Proposed (design §6, receive policy): a receive-policy entry; read, never acted on here.
pub const REF_RECEIVE_POLICY: u8 = 0x06;

/// Why a name does not resolve. Fixed text: never the input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolveError {
    /// Empty, or a label the registry's filter refuses (length, a byte, `--` at 3-4, a dot).
    BadName,
    /// An ending that is not in the registry's list.
    UnknownEnding,
    /// Not ASCII: a label needs ENSIP-15 normalization before hashing, which this crate lacks.
    NeedsNormalizer,
    /// Nobody holds the label (never claimed, or released).
    NotClaimed,
    /// Claimed, but past `expires`: it resolves to nothing (renewal grace included).
    Expired,
    /// `recordOf` and `ownerOf` disagree (read at different blocks, or a lying node).
    Inconsistent,
    /// No `RecordSet` in the record's block reveals values that hash to its `extHash`.
    EventMismatch,
    /// An answer that is not the ABI the registry returns.
    Malformed(&'static str),
    /// The transport's own error (the integrator's text).
    Rpc(String),
}

impl ResolveError {
    /// A stable code (the vectors' and the WASM binding's).
    pub fn code(&self) -> &'static str {
        match self {
            Self::BadName => "bad_name",
            Self::UnknownEnding => "unknown_ending",
            Self::NeedsNormalizer => "needs_normalizer",
            Self::NotClaimed => "not_claimed",
            Self::Expired => "expired",
            Self::Inconsistent => "inconsistent",
            Self::EventMismatch => "event_mismatch",
            Self::Malformed(_) => "malformed",
            Self::Rpc(_) => "rpc",
        }
    }
}

impl ZcashKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ZcashKind::Unified => "unified",
            ZcashKind::Sapling => "sapling",
            ZcashKind::Transparent => "transparent",
            ZcashKind::Unknown => "unknown",
        }
    }
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadName => f.write_str("not a p00rname: a label of 1 to 63 ASCII letters, digits or hyphens, then a known ending"),
            Self::UnknownEnding => f.write_str("unknown ending"),
            Self::NeedsNormalizer => f.write_str("non-ASCII names need an ENSIP-15 normalizer, which this build lacks"),
            Self::NotClaimed => f.write_str("the name is not claimed"),
            Self::Expired => f.write_str("the name has expired"),
            Self::Inconsistent => f.write_str("recordOf and ownerOf disagree: read both at one block"),
            Self::EventMismatch => f.write_str("the revealed Zcash address and resolver reference do not match the record's extHash"),
            Self::Malformed(w) => write!(f, "malformed answer: {w}"),
            Self::Rpc(e) => write!(f, "rpc: {e}"),
        }
    }
}

/// A name as typed, parsed: the label, the ending it carried and the labelhash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameQuery {
    pub label: String,
    /// `None`: no ending was typed (a bare label). A wallet that detects p00rnames in an address
    /// field should require one ([`is_p00r_name`]).
    pub ending: Option<String>,
    pub labelhash: B256,
}

/// `alice.p00r`, ` Alice.POOR `, `bob` → the label, its ending and labelhash. Trims spaces and
/// lower-cases ASCII; refuses non-ASCII, an unknown ending, and what the registry's filter refuses.
/// `endings`: the registry's `endings()` (or a pinned copy of it).
pub fn parse_name<S: AsRef<str>>(name: &str, endings: &[S]) -> Result<NameQuery, ResolveError> {
    let n = name.trim();
    if n.is_empty() {
        return Err(ResolveError::BadName);
    }
    if !n.is_ascii() {
        return Err(ResolveError::NeedsNormalizer);
    }
    let n = n.to_ascii_lowercase();
    let (label, ending) = match n.split_once('.') {
        Some((l, e)) => {
            if !endings.iter().any(|x| x.as_ref() == e) {
                return Err(if e.contains('.') { ResolveError::BadName } else { ResolveError::UnknownEnding });
            }
            (l.to_string(), Some(e.to_string()))
        }
        None => (n, None),
    };
    let labelhash = names::labelhash(&label).map_err(|_| ResolveError::BadName)?;
    Ok(NameQuery { label, ending, labelhash })
}

/// Whether `name` looks like a p00rname a wallet should resolve here: ASCII, a known ending.
pub fn is_p00r_name<S: AsRef<str>>(name: &str, endings: &[S]) -> bool {
    matches!(parse_name(name, endings), Ok(NameQuery { ending: Some(_), .. }))
}

/// `recordOf(labelhash)` calldata.
pub fn record_of_call(lh: B256) -> Vec<u8> {
    IP00rNameRegistry::recordOfCall { lh }.abi_encode()
}

/// `ownerOf(labelhash)` calldata.
pub fn owner_of_call(lh: B256) -> Vec<u8> {
    IP00rNameRegistry::ownerOfCall { lh }.abi_encode()
}

/// `endings()` calldata.
pub fn endings_call() -> Vec<u8> {
    IP00rNameRegistry::endingsCall {}.abi_encode()
}

pub fn decode_record(ret: &[u8]) -> Result<Record, ResolveError> {
    if ret.len() != 8 * 32 {
        return Err(ResolveError::Malformed("recordOf: 8 words"));
    }
    Record::abi_decode(ret).map_err(|_| ResolveError::Malformed("recordOf"))
}

pub fn decode_owner(ret: &[u8]) -> Result<Address, ResolveError> {
    if ret.len() != 32 || ret[..12].iter().any(|&b| b != 0) {
        return Err(ResolveError::Malformed("ownerOf: one address word"));
    }
    Ok(Address::from_slice(&ret[12..]))
}

pub fn decode_endings(ret: &[u8]) -> Result<Vec<String>, ResolveError> {
    <Vec<String>>::abi_decode(ret).map_err(|_| ResolveError::Malformed("endings"))
}

/// `RecordSet`'s topic 0.
pub fn record_set_topic() -> B256 {
    IP00rNameRegistry::RecordSet::SIGNATURE_HASH
}

/// One `eth_getLogs` filter: the registry, these topics, from block = to block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogFilter {
    pub topics: [B256; 2],
    pub block: u64,
}

/// The log query that reveals the record's Zcash address and resolver reference, or `None` when
/// the record commits to none (`extHash == 0`): then no `eth_getLogs` is needed for the values.
pub fn record_set_filter(lh: B256, rec: &Record) -> Option<LogFilter> {
    (rec.extHash != B256::ZERO).then(|| LogFilter { topics: [record_set_topic(), lh], block: rec.updatedBlock })
}

/// The same query for any held record, `extHash` 0 included: its `RecordSet` also carries the
/// nonce it was set at, which spares the `Renewed` query when nothing followed it
/// ([`Resolution::renewals_filter`]). `None` for a record nobody holds.
pub fn set_filter(lh: B256, rec: &Record) -> Option<LogFilter> {
    (rec.owner != Address::ZERO).then(|| LogFilter { topics: [record_set_topic(), lh], block: rec.updatedBlock })
}

/// `Transferred`'s topic 0.
pub fn transferred_topic() -> B256 {
    IP00rNameRegistry::Transferred::SIGNATURE_HASH
}

/// `Renewed`'s topic 0.
pub fn renewed_topic() -> B256 {
    IP00rNameRegistry::Renewed::SIGNATURE_HASH
}

/// One `eth_getLogs` filter over a range: the registry, these topics, from `from_block` to the
/// block the record was read at (in the transport's own chunks).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RangeFilter {
    pub topics: [B256; 2],
    pub from_block: u64,
}

/// A decoded `Transferred`: the label, the new owner, the intent's nonce.
pub fn decode_transferred(log: &Log) -> Result<(B256, Address, u32), ResolveError> {
    if log.topics.len() != 3 || log.topics[0] != transferred_topic() {
        return Err(ResolveError::Malformed("not a Transferred log"));
    }
    let w = &log.topics[2];
    if w[..12].iter().any(|&b| b != 0) {
        return Err(ResolveError::Malformed("Transferred: newOwner"));
    }
    let nonce = <u32>::abi_decode(&log.data).map_err(|_| ResolveError::Malformed("Transferred data"))?;
    Ok((log.topics[1], Address::from_slice(&w[12..]), nonce))
}

/// A decoded `Renewed`: the label and the intent's nonce. Strict, as every reader decodes it
/// (resolver-v1.json `voidRule`): two words, the expiry within 64 bits and the nonce within 32
/// (the registry's types); anything else is not a `Renewed`.
pub fn decode_renewed(log: &Log) -> Result<(B256, u32), ResolveError> {
    if log.topics.len() != 2 || log.topics[0] != renewed_topic() {
        return Err(ResolveError::Malformed("not a Renewed log"));
    }
    let d = &log.data;
    if d.len() != 64 || d[..24].iter().any(|&b| b != 0) || d[32..60].iter().any(|&b| b != 0) {
        return Err(ResolveError::Malformed("Renewed data"));
    }
    Ok((log.topics[1], u32::from_be_bytes([d[60], d[61], d[62], d[63]])))
}

/// The void rule (the founder's decision of 2026-12-09, with positive evidence since audit-fable
/// F-NAMES-02), the same in every reader: values set at `set_nonce` of a record now at `nonce`
/// stand only when the set is known and every nonce after it, up to the record's, is one of
/// `renewed` (the nonces of the label's `Renewed` logs from the record's `updatedBlock` to the
/// block the record was read at). A set at the record's nonce needs none. An unknown set, a set
/// above the record's nonce, or any nonce not found (a transfer, a missing or late log, an empty
/// answer) voids: the rule fails closed.
pub fn void_by_nonces(set_nonce: Option<u32>, nonce: u32, renewed: &[u32]) -> bool {
    let Some(s) = set_nonce else { return true };
    if s > nonce || (nonce - s) as usize > renewed.len() {
        return true;
    }
    !(u64::from(s) + 1..=u64::from(nonce)).all(|k| renewed.iter().any(|&r| u64::from(r) == k))
}

/// [`void_by_nonces`] over logs: the `Renewed` logs of `lh` among `logs` are the evidence; any
/// other log (another label's, a `Transferred`, a malformed one) is none.
pub fn void_by_renewals(lh: B256, set_nonce: Option<u32>, nonce: u32, logs: &[Log]) -> bool {
    let renewed: Vec<u32> = logs.iter().filter_map(|l| decode_renewed(l).ok()).filter(|(h, _)| *h == lh).map(|(_, n)| n).collect();
    void_by_nonces(set_nonce, nonce, &renewed)
}

/// A log as `eth_getLogs` returns it (the address filter is the caller's).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Log {
    pub topics: Vec<B256>,
    pub data: Vec<u8>,
}

/// A decoded `RecordSet`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordSet {
    pub labelhash: B256,
    pub nonce: u32,
    pub p00l_addr_hash: B256,
    pub evm_opt_in: Address,
    pub zcash_shielded: Vec<u8>,
    pub resolver_ref: Vec<u8>,
}

pub fn decode_record_set(log: &Log) -> Result<RecordSet, ResolveError> {
    if log.topics.len() != 2 || log.topics[0] != record_set_topic() {
        return Err(ResolveError::Malformed("not a RecordSet log"));
    }
    let (nonce, p, e, z, r) = <(u32, B256, Address, alloy_primitives::Bytes, alloy_primitives::Bytes)>::abi_decode_params(&log.data)
        .map_err(|_| ResolveError::Malformed("RecordSet data"))?;
    Ok(RecordSet { labelhash: log.topics[1], nonce, p00l_addr_hash: p, evm_opt_in: e, zcash_shielded: z.to_vec(), resolver_ref: r.to_vec() })
}

/// What a Zcash address is, by its human-readable prefix (ZIP-316, ZIP-320, ZIP-173). A prefix
/// check only: the receiving wallet still parses the address in full before paying it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZcashKind {
    /// `u1…` (mainnet), `utest1…`, `uregtest1…`. A unified address may still carry a transparent
    /// receiver; ZIP-316 senders pay its most private receiver they support.
    Unified,
    /// `zs1…`, `ztestsapling1…`, `zregtestsapling1…`.
    Sapling,
    /// `t1…`, `t3…` (mainnet), `tm…`, `t2…` (testnet), `tex1…`, `textest1…` (ZIP-320).
    Transparent,
    Unknown,
}

pub fn zcash_kind(addr: &str) -> ZcashKind {
    let a = addr.to_ascii_lowercase();
    let has = |p: &str| a.starts_with(p);
    if has("u1") || has("utest1") || has("uregtest1") {
        ZcashKind::Unified
    } else if has("zs1") || has("ztestsapling1") || has("zregtestsapling1") {
        ZcashKind::Sapling
    } else if has("tex1") || has("textest1") || ((has("t1") || has("t3") || has("tm") || has("t2")) && addr.len() == 35) {
        ZcashKind::Transparent
    } else {
        ZcashKind::Unknown
    }
}

/// A record's `resolverRef`, read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolverRef {
    /// 0: empty; 1: v1 entries; 255: a legacy value (v0.1: the whole value is a resolver URL).
    pub version: u8,
    pub resolver_url: Option<String>,
    /// ENSIP-7 bytes.
    pub contenthash: Option<Vec<u8>>,
    /// ENSIP-7 onion3 bytes.
    pub onion: Option<Vec<u8>>,
    pub pin: Option<Vec<u8>>,
    pub zcash_transparent: Option<String>,
    pub receive_policy: Option<Vec<u8>>,
}

impl ResolverRef {
    /// The reader's rules: entries in increasing type order, each type once, unknown types
    /// skipped, the whole value at most 256 bytes. A first byte other than `0x01` is a legacy URL.
    pub fn decode(b: &[u8]) -> Result<Self, ResolveError> {
        if b.is_empty() {
            return Ok(Self::default());
        }
        if b.len() > names::MAX_RESOLVER {
            return Err(ResolveError::Malformed("resolverRef: over 256 bytes"));
        }
        if b[0] != REF_V1 {
            let url = core::str::from_utf8(b).map_err(|_| ResolveError::Malformed("resolverRef: legacy value is not UTF-8"))?;
            return Ok(Self { version: 255, resolver_url: Some(url.to_string()), ..Self::default() });
        }
        let mut out = Self { version: 1, ..Self::default() };
        let (mut i, mut last) = (1usize, 0u8);
        while i < b.len() {
            if i + 2 > b.len() {
                return Err(ResolveError::Malformed("resolverRef: short entry"));
            }
            let (t, n) = (b[i], b[i + 1] as usize);
            let v = b.get(i + 2..i + 2 + n).ok_or(ResolveError::Malformed("resolverRef: short entry"))?;
            if t <= last {
                return Err(ResolveError::Malformed("resolverRef: entries out of order or repeated"));
            }
            last = t;
            let text = || core::str::from_utf8(v).map(|s| s.to_string()).map_err(|_| ResolveError::Malformed("resolverRef: text entry is not UTF-8"));
            match t {
                REF_RESOLVER => out.resolver_url = Some(text()?),
                REF_CONTENTHASH => out.contenthash = Some(v.to_vec()),
                REF_ONION => out.onion = Some(v.to_vec()),
                REF_PIN => out.pin = Some(v.to_vec()),
                REF_ZCASH_TRANSPARENT => out.zcash_transparent = Some(text()?),
                REF_RECEIVE_POLICY => out.receive_policy = Some(v.to_vec()),
                _ => {}
            }
            i += 2 + n;
        }
        Ok(out)
    }

    /// The v1 bytes of the entries set (empty when none is).
    pub fn encode(&self) -> Result<Vec<u8>, ResolveError> {
        let mut out = alloc::vec![REF_V1];
        let mut put = |t: u8, v: &[u8]| -> Result<(), ResolveError> {
            let n = u8::try_from(v.len()).map_err(|_| ResolveError::Malformed("resolverRef: entry over 255 bytes"))?;
            out.push(t);
            out.push(n);
            out.extend_from_slice(v);
            Ok(())
        };
        if let Some(u) = &self.resolver_url {
            put(REF_RESOLVER, u.as_bytes())?;
        }
        if let Some(c) = &self.contenthash {
            put(REF_CONTENTHASH, c)?;
        }
        if let Some(o) = &self.onion {
            put(REF_ONION, o)?;
        }
        if let Some(p) = &self.pin {
            put(REF_PIN, p)?;
        }
        if let Some(t) = &self.zcash_transparent {
            put(REF_ZCASH_TRANSPARENT, t.as_bytes())?;
        }
        if let Some(p) = &self.receive_policy {
            put(REF_RECEIVE_POLICY, p)?;
        }
        if out.len() == 1 {
            return Ok(Vec::new());
        }
        if out.len() > names::MAX_RESOLVER {
            return Err(ResolveError::Malformed("resolverRef: over 256 bytes"));
        }
        Ok(out)
    }
}

/// Something a wallet can pay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Target {
    /// A p00l transfer to the record's p00l address (key from `P00lKeyRegistry`). Private.
    P00l,
    /// A Zcash shielded payment (unified or Sapling). Private.
    ZcashShielded,
    /// A Zcash transparent payment. Public: links the name to the payment.
    ZcashTransparent,
    /// A plain EVM transfer to the owner's opt-in address. Public.
    Evm,
}

impl Target {
    pub fn is_private(self) -> bool {
        matches!(self, Target::P00l | Target::ZcashShielded)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Target::P00l => "p00l",
            Target::ZcashShielded => "zcashShielded",
            Target::ZcashTransparent => "zcashTransparent",
            Target::Evm => "evm",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Target::P00l, Target::ZcashShielded, Target::ZcashTransparent, Target::Evm].into_iter().find(|t| t.as_str() == s)
    }
}

/// The kit's default order: p00l > shielded > transparent > EVM.
pub const DEFAULT_PRIORITY: [Target; 4] = [Target::P00l, Target::ZcashShielded, Target::ZcashTransparent, Target::Evm];

/// A warning the wallet must show or log; fixed codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Warning {
    /// The record's shielded field holds a transparent address: dropped, never paid.
    TransparentInShieldedField,
    /// The record's shielded field is not a Zcash address this kit knows: dropped.
    UnknownZcashAddress,
    /// The transparent entry is not a transparent address: dropped.
    NotTransparent,
    /// `resolverRef` broke the v1 rules: its entries are ignored (the other fields stand).
    BadResolverRef,
    /// The name publishes a transparent Zcash address: every payment to it is public and linked.
    PublishesTransparent,
    /// The name publishes an EVM address: every payment to it is public and linked.
    PublishesEvm,
    /// The name changed owner after its record was set: every value is void (it would pay the
    /// previous owner) until the new owner sets theirs.
    OwnerChanged,
}

impl Warning {
    pub fn code(self) -> &'static str {
        match self {
            Warning::OwnerChanged => "owner_changed",
            Warning::TransparentInShieldedField => "transparent_in_shielded_field",
            Warning::UnknownZcashAddress => "unknown_zcash_address",
            Warning::NotTransparent => "not_transparent",
            Warning::BadResolverRef => "bad_resolver_ref",
            Warning::PublishesTransparent => "publishes_transparent",
            Warning::PublishesEvm => "publishes_evm",
        }
    }
}

/// Whether the record's values are its owner's (module docs: a name that changed owner).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerCheck {
    /// Set at the record's latest intent, or every intent since found as a renewal: the values
    /// stand.
    Clean,
    /// Intents followed the set, or the set is not known: the `Renewed` query must be answered
    /// ([`Resolution::apply_renewals`]); until then nothing is offered to pay.
    Pending,
    /// An intent after the set is not a renewal found on chain (a transfer, or a log not
    /// answered), or the set is not known: the values are void (cleared here).
    Changed,
}

impl OwnerCheck {
    pub fn as_str(self) -> &'static str {
        match self {
            OwnerCheck::Clean => "clean",
            OwnerCheck::Pending => "pending",
            OwnerCheck::Changed => "changed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [OwnerCheck::Clean, OwnerCheck::Pending, OwnerCheck::Changed].into_iter().find(|c| c.as_str() == s)
    }
}

/// A resolved name: every value checked against the chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolution {
    pub label: String,
    pub labelhash: B256,
    pub owner: Address,
    pub expires: u64,
    pub generation: u32,
    /// The record's nonce now, and the nonce its `RecordSet` was set at (`None`: no `RecordSet`
    /// was given, which only an `extHash` of 0 allows, and which voids the values).
    pub nonce: u32,
    pub set_nonce: Option<u32>,
    pub updated_block: u64,
    /// [`OwnerCheck`]: `pay_to`, `targets` and `addr` offer nothing unless it is `Clean`.
    pub owner_check: OwnerCheck,
    /// The p00l address hash (`p00lAddrHash`, nonzero), whose key `P00lKeyRegistry` holds.
    pub p00l: Option<B256>,
    pub zcash_shielded: Option<String>,
    pub zcash_shielded_kind: Option<ZcashKind>,
    pub zcash_transparent: Option<String>,
    pub evm: Option<Address>,
    pub contenthash: Option<Vec<u8>>,
    pub onion: Option<Vec<u8>>,
    pub resolver_url: Option<String>,
    /// Proposed receive-policy bytes (design §6), passed through unread.
    pub receive_policy: Option<Vec<u8>>,
    pub warnings: Vec<Warning>,
}

/// Where to pay, as [`Resolution::pay_to`] chose it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    pub target: Target,
    /// The p00l address hash (0x hex), the Zcash address, or the 0x address.
    pub value: String,
    /// The payment is public on its chain and linked to the name.
    pub public: bool,
    /// A private target existed but this public one was taken (the integrator's order, or a
    /// wallet that cannot pay the private one): the wallet must say so before paying.
    pub skipped_private: bool,
}

impl Resolution {
    fn value(&self, t: Target) -> Option<String> {
        if self.owner_check != OwnerCheck::Clean {
            return None;
        }
        match t {
            Target::P00l => self.p00l.map(|h| h.to_string()),
            Target::ZcashShielded => self.zcash_shielded.clone(),
            Target::ZcashTransparent => self.zcash_transparent.clone(),
            Target::Evm => self.evm.map(|a| a.to_checksum(None)),
        }
    }

    /// Every target the name offers, in the kit's order.
    pub fn targets(&self) -> Vec<Target> {
        DEFAULT_PRIORITY.into_iter().filter(|&t| self.value(t).is_some()).collect()
    }

    /// The first target in `priority` that the name offers and the wallet `supports` (empty: all).
    /// `None` when there is none. A public target taken while a private one exists is flagged.
    pub fn pay_to(&self, priority: &[Target], supports: &[Target]) -> Option<Choice> {
        let ok = |t: Target| supports.is_empty() || supports.contains(&t);
        let target = priority.iter().copied().find(|&t| ok(t) && self.value(t).is_some())?;
        let any_private = DEFAULT_PRIORITY.into_iter().any(|t| t.is_private() && self.value(t).is_some());
        Some(Choice { target, value: self.value(target)?, public: !target.is_private(), skipped_private: !target.is_private() && any_private })
    }

    /// ENSIP-9 / ENSIP-11 `addr(node, coinType)` as text: 60, `0x8000_0000` and
    /// `0x8000_0000 | chainId` give the opt-in EVM address; 133 the shielded Zcash address, or
    /// the transparent one only when no shielded one exists. Anything else: `None`.
    pub fn addr(&self, coin_type: u32) -> Option<String> {
        if coin_type == COIN_EVM || coin_type & COIN_EVM_DEFAULT != 0 {
            return self.value(Target::Evm);
        }
        if coin_type == COIN_ZEC {
            return self.value(Target::ZcashShielded).or_else(|| self.value(Target::ZcashTransparent));
        }
        None
    }

    /// The `Renewed` query a [`OwnerCheck::Pending`] resolution needs (from the record's
    /// `updatedBlock` to the block the record was read at, not the head of another read), or
    /// `None`.
    pub fn renewals_filter(&self) -> Option<RangeFilter> {
        (self.owner_check == OwnerCheck::Pending).then(|| RangeFilter { topics: [renewed_topic(), self.labelhash], from_block: self.updated_block })
    }

    /// The answer to [`Self::renewals_filter`] ([`void_by_renewals`]): `Clean` when every intent
    /// after the set is found as a renewal, else `Changed` with every value cleared and the
    /// `owner_changed` warning (an empty or partial answer voids). A resolution that is not
    /// pending is left as it is.
    pub fn apply_renewals(&mut self, logs: &[Log]) {
        if self.owner_check != OwnerCheck::Pending {
            return;
        }
        if !void_by_renewals(self.labelhash, self.set_nonce, self.nonce, logs) {
            self.owner_check = OwnerCheck::Clean;
            return;
        }
        self.owner_check = OwnerCheck::Changed;
        self.p00l = None;
        self.zcash_shielded = None;
        self.zcash_shielded_kind = None;
        self.zcash_transparent = None;
        self.evm = None;
        self.contenthash = None;
        self.onion = None;
        self.resolver_url = None;
        self.receive_policy = None;
        self.warnings = alloc::vec![Warning::OwnerChanged];
    }

    /// The name changed owner after its record was set: it has no payment address yet.
    pub fn owner_changed(&self) -> bool {
        self.owner_check == OwnerCheck::Changed
    }
}

/// The last step: the two reads and the logs of [`set_filter`] (the record's `RecordSet`) to a
/// checked [`Resolution`]. Fails closed: a record whose revealed values do not hash to `extHash`
/// does not resolve at all; one whose `RecordSet` was not given (its set nonce unknown) is
/// `Pending`, and void once [`Resolution::apply_renewals`] is called, whatever the logs.
pub fn finish(q: &NameQuery, rec: &Record, owner_now: Address, logs: &[Log]) -> Result<Resolution, ResolveError> {
    if rec.owner == Address::ZERO {
        return Err(ResolveError::NotClaimed);
    }
    if owner_now == Address::ZERO {
        return Err(ResolveError::Expired);
    }
    if owner_now != rec.owner {
        return Err(ResolveError::Inconsistent);
    }
    let (mut z, mut r) = (Vec::new(), Vec::new());
    // The last RecordSet of this label in the block whose fields are the record's: needed for the
    // values when extHash is not 0, read for its nonce whenever it was given.
    let hit = logs.iter().rev().filter_map(|l| decode_record_set(l).ok()).find(|s| {
        s.labelhash == q.labelhash
            && s.p00l_addr_hash == rec.p00lAddrHash
            && s.evm_opt_in == rec.evmOptIn
            && names::ext_hash(&s.zcash_shielded, &s.resolver_ref) == rec.extHash
            && s.nonce <= rec.nonce
    });
    if rec.extHash != B256::ZERO && hit.is_none() {
        return Err(ResolveError::EventMismatch);
    }
    let set_nonce = hit.as_ref().map(|s| s.nonce);
    if let Some(s) = hit {
        z = s.zcash_shielded;
        r = s.resolver_ref;
    }
    let mut warnings = Vec::new();
    let (mut zcash_shielded, mut zcash_shielded_kind) = (None, None);
    if !z.is_empty() {
        match core::str::from_utf8(&z).map(|s| (s, zcash_kind(s))) {
            Ok((s, k @ (ZcashKind::Unified | ZcashKind::Sapling))) => {
                zcash_shielded = Some(s.to_string());
                zcash_shielded_kind = Some(k);
            }
            Ok((_, ZcashKind::Transparent)) => warnings.push(Warning::TransparentInShieldedField),
            _ => warnings.push(Warning::UnknownZcashAddress),
        }
    }
    let rr = ResolverRef::decode(&r).unwrap_or_else(|_| {
        warnings.push(Warning::BadResolverRef);
        ResolverRef::default()
    });
    let zcash_transparent = match rr.zcash_transparent {
        Some(t) if zcash_kind(&t) == ZcashKind::Transparent => {
            warnings.push(Warning::PublishesTransparent);
            Some(t)
        }
        Some(_) => {
            warnings.push(Warning::NotTransparent);
            None
        }
        None => None,
    };
    let evm = (rec.evmOptIn != Address::ZERO).then_some(rec.evmOptIn);
    if evm.is_some() {
        warnings.push(Warning::PublishesEvm);
    }
    Ok(Resolution {
        label: q.label.clone(),
        labelhash: q.labelhash,
        owner: rec.owner,
        expires: rec.expires,
        generation: rec.generation,
        nonce: rec.nonce,
        set_nonce,
        updated_block: rec.updatedBlock,
        owner_check: if set_nonce == Some(rec.nonce) { OwnerCheck::Clean } else { OwnerCheck::Pending },
        p00l: (rec.p00lAddrHash != B256::ZERO).then_some(rec.p00lAddrHash),
        zcash_shielded,
        zcash_shielded_kind,
        zcash_transparent,
        evm,
        contenthash: rr.contenthash,
        onion: rr.onion,
        resolver_url: rr.resolver_url,
        receive_policy: rr.receive_policy,
        warnings,
    })
}

/// The three JSON-RPC methods a resolver needs, on the chain of the registry. Every read of one
/// resolution is made at one block, taken once from `block_number` (audit-fable F-NAMES-02: a
/// record read at one height and logs scanned to another, lower, head left the transfer unread).
pub trait NamesRpc {
    /// `eth_blockNumber`: the block every other read of one resolution is made at.
    fn block_number(&self) -> Result<u64, String>;
    /// `eth_call` of `data` at `to`, at block `block`; the return bytes.
    fn eth_call(&self, to: Address, data: &[u8], block: u64) -> Result<Vec<u8>, String>;
    /// `eth_getLogs` at `address` with exactly these topics over blocks `from..=to`, in whatever
    /// ranges the transport's upstream takes. A backend that has not indexed the range yet may
    /// answer less: the kit then voids the values, never the reverse.
    fn get_logs(&self, address: Address, topics: &[B256], from: u64, to: u64) -> Result<Vec<Log>, String>;
}

/// A registry to resolve against: its address and its endings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolver {
    pub registry: Address,
    pub endings: Vec<String>,
}

impl Resolver {
    pub fn new(registry: Address, endings: Vec<String>) -> Self {
        Self { registry, endings }
    }

    /// Reads the registry's `endings()` (append-only, so a cached copy only ever lacks new ones).
    pub fn load<R: NamesRpc>(rpc: &R, registry: Address) -> Result<Self, ResolveError> {
        let at = rpc.block_number().map_err(ResolveError::Rpc)?;
        let e = decode_endings(&rpc.eth_call(registry, &endings_call(), at).map_err(ResolveError::Rpc)?)?;
        Ok(Self::new(registry, e))
    }

    /// `name` to its checked [`Resolution`]: `recordOf`, `ownerOf`, the record's `RecordSet` and,
    /// when intents followed its set, the label's `Renewed` logs, all at one block.
    pub fn resolve<R: NamesRpc>(&self, rpc: &R, name: &str) -> Result<Resolution, ResolveError> {
        let q = parse_name(name, &self.endings)?;
        let at = rpc.block_number().map_err(ResolveError::Rpc)?;
        let rec = decode_record(&rpc.eth_call(self.registry, &record_of_call(q.labelhash), at).map_err(ResolveError::Rpc)?)?;
        let owner = decode_owner(&rpc.eth_call(self.registry, &owner_of_call(q.labelhash), at).map_err(ResolveError::Rpc)?)?;
        let logs = match set_filter(q.labelhash, &rec) {
            Some(f) if owner != Address::ZERO && f.block <= at => rpc.get_logs(self.registry, &f.topics, f.block, f.block).map_err(ResolveError::Rpc)?,
            _ => Vec::new(),
        };
        let mut r = finish(&q, &rec, owner, &logs)?;
        if let Some(f) = r.renewals_filter() {
            // Nothing to scan when the set is unknown (void whatever the logs) or the range is empty.
            let t = if r.set_nonce.is_some() && f.from_block <= at { rpc.get_logs(self.registry, &f.topics, f.from_block, at).map_err(ResolveError::Rpc)? } else { Vec::new() };
            r.apply_renewals(&t);
        }
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::keccak256;

    #[test]
    fn selectors_and_topic_are_the_clis() {
        // crates/p00r-cli/src/name.rs: recordOf 0xd1c60a3a, ownerOf 0x7dd56411, RecordSet topic.
        assert_eq!(&record_of_call(B256::ZERO)[..4], &[0xd1, 0xc6, 0x0a, 0x3a]);
        assert_eq!(&owner_of_call(B256::ZERO)[..4], &[0x7d, 0xd5, 0x64, 0x11]);
        assert_eq!(record_set_topic().to_string(), "0x472e51c8a571057bcb2ad0a73cdcb45a40678fddf34a87ce65ade8da6dd3d6a0");
    }

    #[test]
    fn names_parse_with_every_ending_and_refuse_the_rest() {
        let e = ["p00r", "poor", "garib"];
        let q = parse_name(" Alice.POOR ", &e).unwrap();
        assert_eq!((q.label.as_str(), q.ending.as_deref()), ("alice", Some("poor")));
        assert_eq!(q.labelhash, keccak256(b"alice"));
        assert_eq!(parse_name("alice.garib", &e).unwrap().labelhash, q.labelhash);
        assert_eq!(parse_name("bob", &e).unwrap().ending, None);
        assert_eq!(parse_name("alice.eth", &e), Err(ResolveError::UnknownEnding));
        assert_eq!(parse_name("a.b.p00r", &e), Err(ResolveError::BadName));
        assert_eq!(parse_name("ålice.p00r", &e), Err(ResolveError::NeedsNormalizer));
        assert_eq!(parse_name(".p00r", &e), Err(ResolveError::BadName));
        assert!(is_p00r_name("charlie.p00r", &e) && !is_p00r_name("charlie", &e));
    }

    // ---- a name that changed owner (2026-12-09)

    fn rec(nonce: u32, p: u8, z: &[u8]) -> Record {
        Record {
            owner: Address::repeat_byte(0xb0),
            expires: 2_000_000_000,
            nonce,
            p00lAddrHash: B256::repeat_byte(p),
            evmOptIn: Address::ZERO,
            updatedBlock: 500,
            generation: 1,
            extHash: names::ext_hash(z, b""),
        }
    }

    fn set_log(lh: B256, nonce: u32, p: u8, z: &[u8]) -> Log {
        use alloy_primitives::Bytes;
        let data = (nonce, B256::repeat_byte(p), Address::ZERO, Bytes::copy_from_slice(z), Bytes::new()).abi_encode_params();
        Log { topics: alloc::vec![record_set_topic(), lh], data }
    }

    fn transferred(lh: B256, to: Address, nonce: u32) -> Log {
        Log { topics: alloc::vec![transferred_topic(), lh, to.into_word()], data: nonce.abi_encode() }
    }

    fn renewed(lh: B256, nonce: u32) -> Log {
        Log { topics: alloc::vec![renewed_topic(), lh], data: (2_000_000_000u64, nonce).abi_encode_params() }
    }

    /// A stand-in chain at block 900: one record, its RecordSet, the logs of the label's range
    /// read (from the record's block to 900; every read asserted to be at that block).
    struct Chain {
        rec: Record,
        set: Vec<Log>,
        moves: Vec<Log>,
        ranges: core::cell::Cell<u32>,
    }

    const AT: u64 = 900;

    impl NamesRpc for Chain {
        fn block_number(&self) -> Result<u64, String> {
            Ok(AT)
        }
        fn eth_call(&self, _: Address, data: &[u8], block: u64) -> Result<Vec<u8>, String> {
            assert_eq!(block, AT, "every call at the pinned block");
            Ok(if data[..4] == record_of_call(B256::ZERO)[..4] { self.rec.abi_encode() } else { self.rec.owner.into_word().to_vec() })
        }
        fn get_logs(&self, _: Address, topics: &[B256], from: u64, to: u64) -> Result<Vec<Log>, String> {
            if topics[0] == record_set_topic() {
                assert_eq!((from, to), (self.rec.updatedBlock, self.rec.updatedBlock));
                return Ok(self.set.clone());
            }
            assert_eq!((topics[0], from, to), (renewed_topic(), self.rec.updatedBlock, AT), "the renewals up to the pinned block");
            self.ranges.set(self.ranges.get() + 1);
            Ok(self.moves.clone())
        }
    }

    fn chain(rec: Record, set: Vec<Log>, moves: Vec<Log>) -> Chain {
        Chain { rec, set, moves, ranges: core::cell::Cell::new(0) }
    }

    #[test]
    fn records_set_before_a_transfer_are_void() {
        let lh = keccak256(b"alice");
        let r = Resolver::new(Address::repeat_byte(0x4e), alloc::vec!["p00r".into()]);
        // The live finding: claimed (nonce 1, alice's p00l address and Zcash address), then
        // transferred (nonce 2): the record still holds alice's values.
        let c = chain(rec(2, 0x77, b"utest1alice"), alloc::vec![set_log(lh, 1, 0x77, b"utest1alice")], alloc::vec![transferred(lh, Address::repeat_byte(0xb0), 2)]);
        let got = r.resolve(&c, "alice.p00r").unwrap();
        assert!(got.owner_changed());
        assert_eq!((got.p00l, got.zcash_shielded.as_deref(), got.warnings.as_slice()), (None, None, &[Warning::OwnerChanged][..]));
        assert_eq!(got.pay_to(&DEFAULT_PRIORITY, &[]), None, "nothing is paid to the previous owner");
        assert_eq!(got.addr(COIN_ZEC), None);
        assert!(got.targets().is_empty());
        // A renewal after the set, found on chain: the values stand.
        let c = chain(rec(2, 0x77, b"utest1alice"), alloc::vec![set_log(lh, 1, 0x77, b"utest1alice")], alloc::vec![renewed(lh, 2)]);
        let got = r.resolve(&c, "alice.p00r").unwrap();
        assert_eq!((got.owner_check, got.pay_to(&DEFAULT_PRIORITY, &[]).unwrap().target), (OwnerCheck::Clean, Target::P00l));
        // The same with the Renewed log not answered (a lagging or empty eth_getLogs): void.
        let c = chain(rec(2, 0x77, b"utest1alice"), alloc::vec![set_log(lh, 1, 0x77, b"utest1alice")], alloc::vec![]);
        assert!(r.resolve(&c, "alice.p00r").unwrap().owner_changed(), "no evidence of a renewal: void (F-NAMES-02)");
        // The new owner set theirs after the transfer (nonce 3): set at the latest intent, no query.
        let c = chain(rec(3, 0x55, b""), alloc::vec![set_log(lh, 3, 0x55, b"")], alloc::vec![transferred(lh, Address::repeat_byte(0xb0), 2)]);
        let got = r.resolve(&c, "alice.p00r").unwrap();
        assert_eq!((got.owner_check, got.p00l, c.ranges.get()), (OwnerCheck::Clean, Some(B256::repeat_byte(0x55)), 0));
        // Transferred, then renewed (nonce 3) by the new owner: void still.
        let c = chain(rec(3, 0x77, b""), alloc::vec![set_log(lh, 1, 0x77, b"")], alloc::vec![transferred(lh, Address::repeat_byte(0xb0), 2), renewed(lh, 3)]);
        assert!(r.resolve(&c, "alice.p00r").unwrap().owner_changed());
        // The executor's clear in the same intent (an empty update at 2, the transfer at 3): void
        // and empty.
        let c = chain(rec(3, 0, b""), alloc::vec![set_log(lh, 2, 0, b"")], alloc::vec![transferred(lh, Address::repeat_byte(0xb0), 3)]);
        assert!(r.resolve(&c, "alice.p00r").unwrap().owner_changed());
        // The next deploy's transfer: the clear is a RecordSet at the transfer's own nonce.
        let c = chain(rec(2, 0, b""), alloc::vec![set_log(lh, 2, 0, b"")], alloc::vec![transferred(lh, Address::repeat_byte(0xb0), 2)]);
        let got = r.resolve(&c, "alice.p00r").unwrap();
        assert_eq!((got.owner_check, got.pay_to(&DEFAULT_PRIORITY, &[])), (OwnerCheck::Clean, None));
    }

    #[test]
    fn an_unknown_set_nonce_or_a_missing_renewal_fails_closed() {
        let lh = keccak256(b"alice");
        let r = Resolver::new(Address::repeat_byte(0x4e), alloc::vec!["p00r".into()]);
        // No RecordSet answered for a p00l-only record: void whatever the logs, no range read.
        let c = chain(rec(5, 0x77, b""), alloc::vec![], (2..=5).map(|n| renewed(lh, n)).collect());
        assert!(r.resolve(&c, "alice.p00r").unwrap().owner_changed());
        assert_eq!(c.ranges.get(), 0);
        // Sans I/O: pending until answered, nothing to pay.
        let q = parse_name("alice.p00r", &["p00r"]).unwrap();
        let fresh = || finish(&q, &rec(3, 0x77, b""), Address::repeat_byte(0xb0), &[set_log(lh, 1, 0x77, b"")]).unwrap();
        let mut got = fresh();
        assert_eq!(got.renewals_filter(), Some(RangeFilter { topics: [renewed_topic(), lh], from_block: 500 }));
        assert_eq!(got.pay_to(&DEFAULT_PRIORITY, &[]), None);
        got.apply_renewals(&[renewed(keccak256(b"bob"), 2), renewed(keccak256(b"bob"), 3)]);
        assert!(got.owner_changed(), "another label's renewals are no evidence");
        let mut got = fresh();
        got.apply_renewals(&[renewed(lh, 3)]);
        assert!(got.owner_changed(), "nonce 2 not found: void");
        let mut got = fresh();
        got.apply_renewals(&[renewed(lh, 3), renewed(lh, 2)]);
        assert_eq!(got.owner_check, OwnerCheck::Clean, "both found, in any order");
        // Strict decoding: a nonce wider than 32 bits is no Renewed.
        let mut wide = renewed(lh, 2);
        wide.data[59] = 1;
        assert!(decode_renewed(&wide).is_err() && decode_renewed(&set_log(lh, 1, 0, b"")).is_err());
        assert!(decode_transferred(&set_log(lh, 1, 0, b"")).is_err());
        // The rule itself, at its edges.
        assert!(!void_by_nonces(Some(2), 2, &[]));
        assert!(void_by_nonces(None, 1, &[1]));
        assert!(void_by_nonces(Some(3), 2, &[]), "a set above the record's nonce");
        assert!(!void_by_nonces(Some(u32::MAX), u32::MAX, &[]));
        assert!(void_by_nonces(Some(0), u32::MAX, &[1]), "more intents than logs: void at once");
    }

    #[test]
    fn resolver_ref_round_trips_and_keeps_its_rules() {
        let r = ResolverRef { version: 1, contenthash: Some(alloc::vec![0xe3, 1]), zcash_transparent: Some("t1abc".into()), ..Default::default() };
        let b = r.encode().unwrap();
        assert_eq!(ResolverRef::decode(&b).unwrap(), r);
        assert!(ResolverRef::decode(&[1, 5, 0, 2, 0, 0]).is_err(), "out of order");
        assert!(ResolverRef::decode(&[1, 2, 3, 0]).is_err(), "short");
        assert_eq!(ResolverRef::decode(&[1, 0x7f, 1, 9]).unwrap().version, 1, "unknown types skipped");
        assert_eq!(ResolverRef::decode(b"https://x").unwrap().resolver_url.as_deref(), Some("https://x"));
    }
}
