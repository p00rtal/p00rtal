//! WASM + TypeScript binding of the p00rtal SDK core (roadmap C4). **Stage: local testing.
//! Unaudited. Nothing here holds value.**
//!
//! A thin layer over `crates/p00r-sdk`: every value crosses as a plain JS object or string and
//! the core does the work, so the browser computes the same bytes as the CLI and the worker.
//! Like the core, it has **no I/O**: the page reads the chain and sends what this returns.
//!
//! The TypeScript declarations below are emitted by `wasm-bindgen` into `p00r_sdk_wasm.d.ts`;
//! the numbers follow the SDK's typed-data rules (`uint64` and `uint256` as decimal strings).

#![forbid(unsafe_code)]

pub mod api;
pub mod evmtx;
pub mod faucet;
pub mod mc;
pub mod resolve;
pub mod seed;

use api::Res;
use js_sys::JSON;
use p00r_sdk::key::{DigestSigner, Signer};
use wasm_bindgen::prelude::*;

#[wasm_bindgen(typescript_custom_section)]
const TS: &str = r#"
/** A decimal string (or 0x hex) for uint64 and uint256; numbers are read only below 2^53. */
export type Uint = string;
export type Hex = `0x${string}`;
export type PrimaryType = "OpenIntent" | "ReserveIntent" | "WithdrawIntent" | "ClaimIntent" | "Front" | "ReleaseUnserved" | "Permit" | "Register" | "Badge" | "P00lKey" | "Deposit" | NameType;
/** p00rnames (P00rNameRegistry, domain "p00rtal-p00rnames" version 1): the owner key's five and the ENS holder's Sunrise. */
export type NameType = "Claim" | "Update" | "Renew" | "Transfer" | "Release" | "Sunrise";
/** A name's `label`: the label as text (hashed by the registry's filter) or its labelhash (0x, 32 bytes). Its extHash: given, or the registry's extHashOf(zcashShielded, resolverRef) of the two (0x hex), never both. */
export type NameExt = { extHash: Hex } | { zcashShielded: Hex; resolverRef: Hex };
/** The four that travel in an envelope to an executor. */
export type IntentType = "OpenIntent" | "ReserveIntent" | "WithdrawIntent" | "ClaimIntent";
/** name and version may be left out except a permit's name (the token's); when given they must be the SDK's. */
export interface Domain { chainId: number; verifyingContract: Hex; name?: string; version?: string }
export interface IntentFields { maxFee: Uint; executor: Hex; nonce: Uint; deadline: Uint; openAfter: Uint | number; integrator: Hex; integratorBps: number; ethZatRung: number }
export interface Order { direction: 0 | 1; locker: Hex; taker: Hex; amount: Uint; minFill: Uint; recvRoot: Hex; expiry: Uint | number; nonce: Uint; agent: Hex }
export interface Premium { startBps: number; endBps: number; duration: number }
/** The `message` of each type, field names as in its EIP-712 struct. */
export interface Messages {
  OpenIntent: IntentFields & { order: Order; premium: Premium };
  ReserveIntent: IntentFields & { orderId: Hex; amount: Uint; beneficiary: Hex; premiumBps: number };
  WithdrawIntent: IntentFields & { owner: Hex; to: Hex; amount: Uint };
  ClaimIntent: IntentFields & { fillId: Uint; checkpointId: Uint | number; lane: number; paymentTag: Hex; dataHash: Hex };
  Front: { fillId: Uint; holder: Hex; fronter: Hex; asset: Hex; minOut: Uint; nonce: Uint; deadline: Uint };
  ReleaseUnserved: { fillId: Uint; nonce: Uint; deadline: Uint };
  Permit: { owner: Hex; spender: Hex; value: Uint; nonce: Uint; deadline: Uint };
  Register: { workerKey: Hex; claimCommitment: Hex; nonce: Uint | number; deadline: Uint | number };
  /** TesterBadge: signed by the trip key; feedbackHash is keccak256 of the feedback text, or zero; referrer the inviting badge's id, or 0. */
  Badge: { recipient: Hex; feedbackHash: Hex; referrer: Uint | number; deadline: Uint | number; nonce: Uint | number };
  /** P00lKeyRegistry: signed by `owner`, the 0x address that will receive at the p00l address version 5 (pk, kpk, ekHash); nonce above the stored one. */
  P00lKey: { owner: Hex; pk: Hex; kpk: Hex; ekHash: Hex; nonce: Uint | number; deadline: Uint | number };
  /** The private pool DepositRelay; `ciphertext` is the note bytes (1,185 or 1,697: note encryption v2), the signed field is their keccak256. */
  Deposit: { owner: Hex; pool: Hex; assetId: number; amount: Uint; fee: Uint; p: Hex; ciphertext: Hex; executor: Hex; nonce: Uint; deadline: Uint | number };
  /** nonce: the record's plus 1 (N-01); generation: the record's (N-04). */
  Claim: { label: string; owner: Hex; p00lAddrHash: Hex; evmOptIn: Hex; nonce: Uint | number; deadline: Uint | number } & NameExt;
  Update: { label: string; p00lAddrHash: Hex; evmOptIn: Hex; generation: Uint | number; nonce: Uint | number; deadline: Uint | number } & NameExt;
  Renew: { label: string; generation: Uint | number; nonce: Uint | number; deadline: Uint | number };
  Transfer: { label: string; newOwner: Hex; generation: Uint | number; nonce: Uint | number; deadline: Uint | number };
  Release: { label: string; generation: Uint | number; nonce: Uint | number; deadline: Uint | number };
  /** Signed by the holder of label.eth over the claim's nonce, in the holder's own wallet. */
  Sunrise: { label: string; owner: Hex; nonce: Uint | number; deadline: Uint | number };
}
/** What every signing call takes: an eth_signTypedData_v4 document's domain and message (a claim also its data). */
export interface SignRequest<P extends PrimaryType = PrimaryType> { domain: Domain; message: Messages[P]; data?: Hex }
export interface CheckedEnvelope { digest: Hex; signer: Hex; kind: "open" | "reserve" | "withdraw" | "claim"; envelope: string }
export interface FeeQuote { want: Uint; rung: number; maxFee: Uint | null }
export interface FeeGas { open: number; withdraw: number; reserve: number; claim: number; finalize: number; reserveAll: number; claimAll: number }
export type CallName =
  | "approve" | "transfer" | "permit"
  | "open" | "cancel" | "reclaimExpired" | "withdrawZzec" | "withdrawEth" | "invalidateNonces" | "reserve" | "reserveFor"
  | "finalizeClaim" | "markLeafSent" | "front" | "releaseUnserved"
  | "getOrder" | "getFill" | "orderId" | "domainSeparator" | "nonceBitmap" | "zzecCredit" | "ethCredit" | "maxPremiumBps"
  | "premiumShareBps" | "protocolFeeBps" | "fillBond" | "minPayLead" | "fillBinding" | "zZEC" | "lightClient"
  | "permitNonce" | "balanceOf" | "allowance" | "tokenDomainSeparator" | "recordOf" | "tipHeight"
  | "fallbackOpensAt" | "payoutHolder" | "confirmations" | "claimGrace" | "firstFinalAbove" | "finalCheckpoint" | "isAnchorUsable" | "settlementAmounts" | "frontNonceUsed"
  | "poolDeposit" | "poolTransact" | "foldRoot" | "depositFor" | "poolCurrentRoot" | "poolFoldedSize" | "poolPendingLeaves"
  | "poolAssetToken" | "poolMinDeposit" | "poolTotals" | "poolNullifierSpent" | "relayNonceUsed" | "relayDigestOf";
export interface OrderState { locker: Hex; taker: Hex; expiry: Uint; cancelled: boolean; nextLeaf: number; direction: number; agent: Hex; minFill: Uint; available: Uint; recvRoot: Hex; phase: "Unknown" | "Open" | "Cancelled" | "Expired" | "Exhausted" }
export interface FillState { orderId: Hex; amount: Uint; filler: Hex; reserveTip: number; hPay: number; hProof: number; beneficiary: Hex; backstop: Uint; leafIndex: number; status: "None" | "Reserved" | "Settled" | "Released"; claimStatus: "None" | "Pending" | "Challenged" | "Proven"; lane: number; checkpointId: Uint; postedAt: Uint; challengedAt: Uint; challenger: Hex; challengerCommitted: boolean; leafSent: boolean; paymentTag: Hex; dataHash: Hex }
/** A decoded escrow or token log: `event` is its name (OrderOpened, FillReserved, IntentExecuted, Withdrawn, Approval, ...), the rest its fields in camelCase. */
export interface DecodedEvent { event: string; [field: string]: unknown }
/** A decoded private pool or DepositRelay log; field elements as 0x hex. */
export interface PoolEvent { event: "Deposited" | "Transacted" | "RootFolded" | "RelayedDeposit"; [field: string]: unknown }
export interface Ticket { line: string; commitment: Hex }
"#;

fn js(r: Res<impl Into<JsValue>>) -> Result<JsValue, JsError> {
    r.map(Into::into).map_err(|e| JsError::new(&e))
}

fn obj(v: Res<serde_json::Value>) -> Result<JsValue, JsError> {
    let v = v.map_err(|e| JsError::new(&e))?;
    JSON::parse(&v.to_string()).map_err(|_| JsError::new("internal: JSON"))
}

/// A JS value as the core's JSON.
fn value(v: &JsValue) -> Res<serde_json::Value> {
    let s: String = JSON::stringify(v).map_err(|_| "not a plain object")?.into();
    api::parse_json(&s)
}

fn chain(c: f64) -> Res<u64> {
    if c.fract() == 0.0 && (0.0..9_007_199_254_740_992.0).contains(&c) { Ok(c as u64) } else { Err("chainId: not a chain id".into()) }
}

/// The SDK core's version.
#[wasm_bindgen(js_name = sdkVersion)]
pub fn sdk_version() -> String {
    p00r_sdk::SDK_VERSION.into()
}

/// The `eth_signTypedData_v4` document (a JSON string, as wallets take it) for `request`.
#[wasm_bindgen(js_name = typedData)]
pub fn typed_data(#[wasm_bindgen(unchecked_param_type = "PrimaryType")] primary: &str, #[wasm_bindgen(unchecked_param_type = "SignRequest")] request: &JsValue) -> Result<String, JsError> {
    value(request).and_then(|r| api::signed(primary, &r)).map(|t| t.typed_data()).map_err(|e| JsError::new(&e))
}

/// The EIP-712 digest of `request` (what the contract recovers the signer from).
#[wasm_bindgen(js_name = typedDataDigest, unchecked_return_type = "Hex")]
pub fn typed_data_digest(#[wasm_bindgen(unchecked_param_type = "PrimaryType")] primary: &str, #[wasm_bindgen(unchecked_param_type = "SignRequest")] request: &JsValue) -> Result<JsValue, JsError> {
    js(value(request).and_then(|r| api::signed(primary, &r)).map(|t| t.digest().to_string()))
}

/// The envelope (canonical JSON text) for a request a wallet signed: refused unless `sig` is
/// `signer`'s over the SDK's digest and `signer` is the one the action names. `v` 0/1 is taken.
#[wasm_bindgen(js_name = envelopeFromSignature)]
pub fn envelope_from_signature(
    #[wasm_bindgen(unchecked_param_type = "IntentType")] primary: &str,
    #[wasm_bindgen(unchecked_param_type = "SignRequest")] request: &JsValue,
    signer: &str,
    sig: &str,
) -> Result<String, JsError> {
    value(request).and_then(|r| api::envelope_from_signature(primary, &r, signer, sig)).map_err(|e| JsError::new(&e))
}

/// Reads an envelope and checks it at `now` for the deployment the caller means.
#[wasm_bindgen(js_name = verifyEnvelope, unchecked_return_type = "CheckedEnvelope")]
pub fn verify_envelope(envelope: &str, chain_id: f64, escrow: &str, now: f64) -> Result<JsValue, JsError> {
    obj(chain(chain_id).and_then(|c| api::verify_envelope(envelope, c, escrow, chain(now)?)))
}

/// The signer of `digest`.
#[wasm_bindgen(unchecked_return_type = "Hex")]
pub fn recover(digest: &str, sig: &str) -> Result<JsValue, JsError> {
    js(api::recover(digest, sig))
}

/// An address in its EIP-55 form (the form every SDK output uses).
#[wasm_bindgen(js_name = checksumAddress, unchecked_return_type = "Hex")]
pub fn checksum_address(address: &str) -> Result<JsValue, JsError> {
    js(api::address(address, "address").map(|a| a.to_string()))
}

#[wasm_bindgen(js_name = escrowDomainSeparator, unchecked_return_type = "Hex")]
pub fn escrow_domain_separator(chain_id: f64, escrow: &str) -> Result<JsValue, JsError> {
    js(chain(chain_id).and_then(|c| api::domain_separators(c, escrow)).map(|v| v["escrow"].as_str().unwrap_or_default().to_string()))
}

#[wasm_bindgen(js_name = orderId, unchecked_return_type = "Hex")]
pub fn order_id(chain_id: f64, escrow: &str, #[wasm_bindgen(unchecked_param_type = "Order")] order: &JsValue) -> Result<JsValue, JsError> {
    js(chain(chain_id).and_then(|c| api::order_id(c, escrow, &value(order)?)))
}

/// Calldata an executor sends for an envelope, asking `fee` (at most its `maxFee`). `hPay`:
/// the Zcash payment height, for a reserve only.
#[wasm_bindgen(js_name = submitCalldata, unchecked_return_type = "Hex")]
pub fn submit_calldata(envelope: &str, #[wasm_bindgen(unchecked_param_type = "Uint")] fee: &str, h_pay: Option<u32>) -> Result<JsValue, JsError> {
    js(api::submit(envelope, fee, h_pay))
}

/// Calldata of any other call or read, by name: `args` holds its arguments by their ABI names
/// (`orderId`, `owner`, `fillId`, …; signatures as hex; `order` and `auth` as objects).
#[wasm_bindgen(unchecked_return_type = "Hex")]
pub fn calldata(#[wasm_bindgen(unchecked_param_type = "CallName")] name: &str, #[wasm_bindgen(unchecked_param_type = "Record<string, unknown>")] args: &JsValue) -> Result<JsValue, JsError> {
    js(value(args).and_then(|a| api::call(name, &a)))
}

/// One escrow or token log, decoded; `undefined` for a kind the SDK does not decode.
#[wasm_bindgen(js_name = decodeLog, unchecked_return_type = "DecodedEvent | undefined")]
pub fn decode_log(topics: Vec<String>, data: &str) -> Result<JsValue, JsError> {
    match api::decode_log(&topics, data) {
        Ok(Some(v)) => obj(Ok(v)),
        Ok(None) => Ok(JsValue::UNDEFINED),
        Err(e) => Err(JsError::new(&e)),
    }
}

/// A private pool or `DepositRelay` log (`Deposited`, `Transacted`, `RootFolded`,
/// `RelayedDeposit`), or `undefined` for any other.
#[wasm_bindgen(js_name = decodePoolLog, unchecked_return_type = "PoolEvent | undefined")]
pub fn decode_pool_log(topics: Vec<String>, data: &str) -> Result<JsValue, JsError> {
    match api::decode_pool_log(&topics, data) {
        Ok(Some(v)) => obj(Ok(v)),
        Ok(None) => Ok(JsValue::UNDEFINED),
        Err(e) => Err(JsError::new(&e)),
    }
}

#[wasm_bindgen(js_name = decodeOrder, unchecked_return_type = "OrderState")]
pub fn decode_order(answer: &str, now: f64) -> Result<JsValue, JsError> {
    obj(chain(now).and_then(|n| api::decode_order(answer, n)))
}

#[wasm_bindgen(js_name = decodeFill, unchecked_return_type = "FillState")]
pub fn decode_fill(answer: &str) -> Result<JsValue, JsError> {
    obj(api::decode_fill(answer))
}

/// One word as a decimal `uint256`.
#[wasm_bindgen(js_name = decodeWord, unchecked_return_type = "Uint")]
pub fn decode_word(answer: &str) -> Result<JsValue, JsError> {
    js(api::decode_word(answer))
}

/// One word as an integer of at most `bits` (≤ 53) bits.
#[wasm_bindgen(js_name = decodeSmall)]
pub fn decode_small(answer: &str, bits: usize) -> Result<f64, JsError> {
    api::decode_small(answer, bits.min(53)).map(|v| v as f64).map_err(|e| JsError::new(&e))
}

#[wasm_bindgen(js_name = decodeBytes32, unchecked_return_type = "Hex")]
pub fn decode_bytes32(answer: &str) -> Result<JsValue, JsError> {
    js(api::decode_b256(answer))
}

#[wasm_bindgen(js_name = decodeAddress, unchecked_return_type = "Hex")]
pub fn decode_address(answer: &str) -> Result<JsValue, JsError> {
    js(api::decode_address(answer))
}

/// A return of several static words (a tuple of uints, bools, bytes32), each as `0x` + 64 hex.
#[wasm_bindgen(js_name = decodeWords, unchecked_return_type = "Hex[]")]
pub fn decode_words(answer: &str) -> Result<Vec<String>, JsError> {
    api::decode_words(answer).map_err(|e| JsError::new(&e))
}

/// keccak256 of `0x` hex bytes (a claim's `dataHash`).
#[wasm_bindgen(js_name = keccak256, unchecked_return_type = "Hex")]
pub fn keccak256(data: &str) -> Result<JsValue, JsError> {
    js(api::keccak(data))
}

/// p00rnames: the registry's labelhash of `label` (its cheap filter, then keccak256); throws the
/// filter's refusal in words. Not a normalizer: the page lower-cases ASCII before it asks.
#[wasm_bindgen(js_name = namesLabelhash, unchecked_return_type = "Hex")]
pub fn names_labelhash(label: &str) -> Result<JsValue, JsError> {
    js(api::names_labelhash(label).map(|h| h.to_string()))
}

#[wasm_bindgen(typescript_custom_section)]
const TS_RESOLVE: &str = r#"
/** p00rnames resolver kit (an internal record). Targets in the kit's default order: p00l > zcashShielded > zcashTransparent > evm. */
export type NamesTarget = "p00l" | "zcashShielded" | "zcashTransparent" | "evm";
export interface NamesResolveStart { label: string; ending: string | null; labelhash: Hex; calls: { recordOf: { to: Hex; data: Hex }; ownerOf: { to: Hex; data: Hex } } }
export interface NamesLogFilter { topics: [Hex, Hex]; fromBlock: Hex; toBlock: Hex }
export interface NamesResolution {
  label: string; labelhash: Hex; owner: Hex; expires: number; generation: number;
  p00l: Hex | null; zcashShielded: string | null; zcashShieldedKind: "unified" | "sapling" | null; zcashTransparent: string | null; evm: Hex | null;
  contenthash: Hex | null; onion: Hex | null; resolverUrl: string | null; receivePolicy: Hex | null;
  warnings: ("transparent_in_shielded_field" | "unknown_zcash_address" | "not_transparent" | "bad_resolver_ref" | "publishes_transparent" | "publishes_evm" | "owner_changed")[];
  targets: NamesTarget[];
  /** The record's nonce and the one its RecordSet was set at; "pending": read renewalFilter to the block the calls were made at and finish again with `renewals`; "changed": an intent after the set is not a renewal found on chain (the name changed owner, or a log was not answered), every value void. */
  nonce: number; setNonce: number | null; ownerCheck: "clean" | "pending" | "changed";
  renewalFilter: { topics: [Hex, Hex]; fromBlock: Hex } | null;
}
export interface NamesChoice { target: NamesTarget; value: string; public: boolean; skippedPrivate: boolean }
"#;

/// p00rnames resolver, step 1: parse `name` against the registry's `endings` and say which two
/// `eth_call`s to make. Throws `code: reason` (bad_name, unknown_ending, needs_normalizer).
#[wasm_bindgen(js_name = namesResolveStart, unchecked_return_type = "NamesResolveStart")]
pub fn names_resolve_start(name: &str, #[wasm_bindgen(unchecked_param_type = "Hex")] registry: &str, #[wasm_bindgen(unchecked_param_type = "string[]")] endings: &JsValue) -> Result<JsValue, JsError> {
    obj(value(endings).and_then(|e| resolve::start(name, registry, &e)))
}

/// Step 2: the `eth_getLogs` filter of the record's `RecordSet` (add the registry as `address`),
/// or `null` when the name does not resolve. Make every read at one block.
#[wasm_bindgen(js_name = namesResolveLogs, unchecked_return_type = "NamesLogFilter | null")]
pub fn names_resolve_logs(#[wasm_bindgen(unchecked_param_type = "Hex")] labelhash: &str, #[wasm_bindgen(unchecked_param_type = "Hex")] record_of: &str, #[wasm_bindgen(unchecked_param_type = "Hex")] owner_of: &str) -> Result<JsValue, JsError> {
    obj(resolve::logs_filter(labelhash, record_of, owner_of))
}

/// Step 3: `{name, endings, recordOf, ownerOf, logs, renewals?}` → the checked resolution. Throws
/// `code: reason` (not_claimed, expired, inconsistent, event_mismatch, malformed). Step 4, when its
/// `ownerCheck` is "pending": the `renewalFilter`'s logs up to the block the two calls were made
/// at, as `renewals`, again (`transfers`, the key before, is read as more `renewals`).
#[wasm_bindgen(js_name = namesResolveFinish, unchecked_return_type = "NamesResolution")]
pub fn names_resolve_finish(#[wasm_bindgen(unchecked_param_type = "{ name: string; endings: string[]; recordOf: Hex; ownerOf: Hex; logs?: { topics: Hex[]; data: Hex }[] | null; renewals?: { topics: Hex[]; data: Hex }[] | null; transfers?: { topics: Hex[]; data: Hex }[] | null }")] input: &JsValue) -> Result<JsValue, JsError> {
    obj(value(input).and_then(|i| resolve::finish(&i)))
}

/// Where to pay a resolution: the first of `priority` (default p00l > zcashShielded >
/// zcashTransparent > evm) the name offers and the wallet `supports` (default all). `public` and
/// `skippedPrivate` must be shown before paying.
#[wasm_bindgen(js_name = namesPayTo, unchecked_return_type = "NamesChoice | null")]
pub fn names_pay_to(#[wasm_bindgen(unchecked_param_type = "NamesResolution")] resolution: &JsValue, #[wasm_bindgen(unchecked_param_type = "{ priority?: NamesTarget[]; supports?: NamesTarget[] } | undefined")] opts: &JsValue) -> Result<JsValue, JsError> {
    let o = if opts.is_undefined() || opts.is_null() { Ok(serde_json::json!({})) } else { value(opts) };
    obj(value(resolution).and_then(|r| o.and_then(|o| resolve::pay_to(&r, &o))))
}

/// ENSIP-9 / ENSIP-11 `addr(coinType)` of a resolution: 60 or 0x80000000|chainId → evm; 133 →
/// the shielded Zcash address, the transparent one only if no shielded one exists.
#[wasm_bindgen(js_name = namesAddr, unchecked_return_type = "string | null")]
pub fn names_addr(#[wasm_bindgen(unchecked_param_type = "NamesResolution")] resolution: &JsValue, coin_type: u32) -> Result<JsValue, JsError> {
    obj(value(resolution).and_then(|r| resolve::addr(&r, coin_type)))
}

/// A record's `resolverRef` bytes → its v1 entries (or a legacy URL: version 255).
#[wasm_bindgen(js_name = namesResolverRefDecode)]
pub fn names_resolver_ref_decode(#[wasm_bindgen(unchecked_param_type = "Hex")] b: &str) -> Result<JsValue, JsError> {
    obj(resolve::resolver_ref_decode(b))
}

/// `{resolverUrl?, contenthash?, onion?, pin?, zcashTransparent?}` → `resolverRef` v1 bytes.
/// Publishing `zcashTransparent` links the name to every payment to it: warn first.
#[wasm_bindgen(js_name = namesResolverRefEncode, unchecked_return_type = "Hex")]
pub fn names_resolver_ref_encode(entries: &JsValue) -> Result<JsValue, JsError> {
    js(value(entries).and_then(|e| resolve::resolver_ref_encode(&e)))
}

/// The executor's default price (the worker's model) for `gas` at `weiPerGas`: its want, the
/// rung to sign, and the `maxFee` to sign capped at `cap` (`null`: no executor would take it).
#[wasm_bindgen(js_name = feeQuote, unchecked_return_type = "FeeQuote")]
pub fn fee_quote(gas: u32, #[wasm_bindgen(unchecked_param_type = "Uint")] wei_per_gas: &str, share_bps: u16, #[wasm_bindgen(unchecked_param_type = "Uint")] cap: &str) -> Result<JsValue, JsError> {
    obj(api::fee_quote(gas.into(), wei_per_gas, share_bps, cap))
}

/// The escrow's L1 fee cap (`feeCapFor` with the cap on).
#[wasm_bindgen(js_name = feeCap, unchecked_return_type = "Uint")]
pub fn fee_cap(gas: u32, #[wasm_bindgen(unchecked_param_type = "Uint")] wei_per_gas: &str, rung: u8, share_bps: u16) -> Result<JsValue, JsError> {
    js(api::fee_cap(gas.into(), wei_per_gas, rung, share_bps))
}

/// The R10 rung a price of `zatPerEth` signs.
#[wasm_bindgen(js_name = rungFor)]
pub fn rung_for(#[wasm_bindgen(unchecked_param_type = "Uint")] zat_per_eth: &str) -> Result<u8, JsError> {
    api::rung_for(zat_per_eth).map_err(|e| JsError::new(&e))
}

/// The gas each action is priced at.
#[wasm_bindgen(js_name = feeGas, unchecked_return_type = "FeeGas")]
pub fn fee_gas() -> Result<JsValue, JsError> {
    obj(Ok(api::fee_gas()))
}

/// A free nonce in word `wordPos` of the signer's bitmap, skipping `pending`; `undefined` when
/// the word is full.
#[wasm_bindgen(js_name = pickNonce, unchecked_return_type = "Uint | undefined")]
pub fn pick_nonce(#[wasm_bindgen(unchecked_param_type = "Uint")] word_pos: &str, #[wasm_bindgen(unchecked_param_type = "Uint")] word: &str, pending: Vec<String>) -> Result<JsValue, JsError> {
    api::pick_nonce(word_pos, word, &pending).map(|n| n.map(JsValue::from).unwrap_or(JsValue::UNDEFINED)).map_err(|e| JsError::new(&e))
}

/// The `invalidateNonces` calls that cancel `nonces`.
#[wasm_bindgen(js_name = invalidateMasks, unchecked_return_type = "{ wordPos: Uint; mask: Uint }[]")]
pub fn invalidate_masks(nonces: Vec<String>) -> Result<JsValue, JsError> {
    obj(api::invalidate_masks(&nonces))
}

/// The `recvRoot` of an order's 256 Lane T receivers at one t-address; `orderSalt` fresh per order.
#[wasm_bindgen(js_name = laneTRoot, unchecked_return_type = "Hex")]
pub fn lane_t_root(taddr: &str, order_salt: &str) -> Result<JsValue, JsError> {
    js(api::lane_t_root(taddr, order_salt))
}

/// The printed backup of a hidden registration, and its commitment.
#[wasm_bindgen(js_name = ticketLine, unchecked_return_type = "Ticket")]
pub fn ticket_line(claim_address: &str, salt: &str) -> Result<JsValue, JsError> {
    obj(api::ticket(claim_address, salt))
}

#[wasm_bindgen(js_name = parseTicket, unchecked_return_type = "{ claimAddress: Hex; salt: Hex; commitment: Hex }")]
pub fn parse_ticket(line: &str) -> Result<JsValue, JsError> {
    obj(api::parse_ticket(line))
}

/// PQ4: `message` (UTF-8) sealed to a receiver's published hybrid key (X25519 + ML-KEM-768,
/// `p00r-hybrid-kem`'s sealed box; `public` in hex, 1,217 bytes) for `context`, with 64 bytes of
/// `crypto.getRandomValues`, zeroed on return. The box is the request body
/// (`application/octet-stream`): only the receiver's secret opens it, if either X25519 or
/// ML-KEM-768 holds, whatever TLS negotiated.
#[wasm_bindgen(js_name = sealFor)]
pub fn seal_for(public: &str, context: &str, message: &str, random: &mut [u8]) -> Result<Vec<u8>, JsError> {
    let r: Result<Vec<u8>, String> = (|| {
        let b = alloy_primitives::hex::decode(public.trim()).map_err(|_| "the seal key is not hex".to_string())?;
        let pk = p00r_hybrid_kem::seal::PublicKey::from_bytes(&b).map_err(|e| format!("seal key: {}", e.code()))?;
        let rnd: &[u8; 64] = (&*random).try_into().map_err(|_| "sealing takes 64 random bytes".to_string())?;
        p00r_hybrid_kem::seal::seal(&pk, context.as_bytes(), message.as_bytes(), rnd).map_err(|e| format!("seal: {}", e.code()))
    })();
    random.fill(0);
    r.map_err(|e| JsError::new(&e))
}

/// A published seal key's id (8 bytes, hex): what a box names as its receiver.
#[wasm_bindgen(js_name = sealKeyId)]
pub fn seal_key_id(public: &str) -> Result<String, JsError> {
    let b = alloy_primitives::hex::decode(public.trim()).map_err(|_| JsError::new("the seal key is not hex"))?;
    let pk = p00r_hybrid_kem::seal::PublicKey::from_bytes(&b).map_err(|e| JsError::new(&format!("seal key: {}", e.code())))?;
    Ok(alloy_primitives::hex::encode(pk.key_id()))
}

/// 24 seed words (BIP-39, English) for 32 bytes of `crypto.getRandomValues`. The array is zeroed
/// on return. The words are the visitor's one backup: the Zcash seed and the tab's EVM key.
#[wasm_bindgen(js_name = seedWords)]
pub fn seed_words(entropy: &mut [u8]) -> Result<String, JsError> {
    let r = seed::words_from_entropy(entropy);
    entropy.fill(0);
    r.map_err(|e| JsError::new(&e))
}

/// The words checked (wordlist, checksum, 24 of them) and normalized; throws what is wrong.
#[wasm_bindgen(js_name = checkSeedWords)]
pub fn check_seed_words(words: &str) -> Result<String, JsError> {
    seed::check(words).map_err(|e| JsError::new(&e))
}

/// The 64-byte BIP-39 seed (empty passphrase), for the Zcash builder's ZIP 32 keys. The caller
/// wipes the array after use.
#[wasm_bindgen(js_name = seedBytes)]
pub fn seed_bytes(words: &str) -> Result<Vec<u8>, JsError> {
    seed::seed_vec(words).map_err(|e| JsError::new(&e))
}

/// A key made in the tab, held in WASM memory only and wiped when freed. It has no export.
#[wasm_bindgen]
pub struct TabKey(Signer);

#[wasm_bindgen]
impl TabKey {
    /// From 32 bytes of `crypto.getRandomValues`. The array is zeroed on return, and so is the
    /// copy in WASM memory.
    #[wasm_bindgen(js_name = fromEntropy)]
    pub fn from_entropy(entropy: &mut [u8]) -> Result<TabKey, JsError> {
        let k = Signer::from_slice(entropy);
        entropy.fill(0);
        k.map(TabKey).map_err(|e| JsError::new(&format!("sdk: {e}")))
    }

    /// From the seed words: BIP-44 `m/44'/60'/0'/0/0`, the first account a standard EVM wallet
    /// derives from the same words (one backup for both sides).
    #[wasm_bindgen(js_name = fromSeedWords)]
    pub fn from_seed_words(words: &str) -> Result<TabKey, JsError> {
        seed::evm_signer(words).map(TabKey).map_err(|e| JsError::new(&e))
    }

    /// From the seed words at BIP-44 `m/44'/60'/0'/0/index` (index below 2^31): another 0x
    /// address of the same words. The web app uses index 1 for the 0x it suggests registering
    /// for p00ls (`P00lKeyRegistry`), so that address is not the trip key's.
    #[wasm_bindgen(js_name = fromSeedWordsAt)]
    pub fn from_seed_words_at(words: &str, index: u32) -> Result<TabKey, JsError> {
        seed::evm_signer_at(words, index).map(TabKey).map_err(|e| JsError::new(&e))
    }

    #[wasm_bindgen(unchecked_return_type = "Hex")]
    pub fn address(&self) -> String {
        self.0.address().to_string()
    }

    /// Signs a request of any of the signed types; returns the 65-byte signature as hex.
    #[wasm_bindgen(js_name = signTypedData, unchecked_return_type = "Hex")]
    pub fn sign_typed_data(&self, #[wasm_bindgen(unchecked_param_type = "PrimaryType")] primary: &str, #[wasm_bindgen(unchecked_param_type = "SignRequest")] request: &JsValue) -> Result<JsValue, JsError> {
        js(value(request).and_then(|r| api::signed(primary, &r)).and_then(|t| self.0.sign_digest(t.digest()).map(|s| s.to_hex()).map_err(|e| format!("sdk: {e}"))))
    }

    /// Signs an intent into an envelope (canonical JSON text).
    #[wasm_bindgen(js_name = signEnvelope)]
    pub fn sign_envelope(&self, #[wasm_bindgen(unchecked_param_type = "IntentType")] primary: &str, #[wasm_bindgen(unchecked_param_type = "SignRequest")] request: &JsValue) -> Result<String, JsError> {
        value(request).and_then(|r| api::sign_envelope(&self.0, primary, &r)).map_err(|e| JsError::new(&e))
    }

    /// Signs an EIP-1559 transaction of this key (the multichain card's own sends: the visitor's
    /// deposit, exit and claim, each spend in two parts): `{raw, hash}`.
    #[wasm_bindgen(js_name = signTx, unchecked_return_type = "{ raw: Hex; hash: Hex }")]
    pub fn sign_tx(&self, #[wasm_bindgen(unchecked_param_type = "Tx1559")] tx: &JsValue) -> Result<JsValue, JsError> {
        obj(value(tx).and_then(|t| evmtx::sign(&self.0, &t)))
    }
}

// ------------------------------------------------------------------ the multichain p00ls pilot

#[wasm_bindgen(typescript_custom_section)]
const TS_MC: &str = r#"
/** The multichain p00ls pilot (private testnet: test assets; a stand-in verifier, so the pilot's spends are its operator's only). */
export interface McSpoke { chainId: number; kind: "op" | "arb"; name: string; pool: Hex; outbox: Hex; inbox: Hex; verifier: Hex; tokens: { mUSD: Hex; mBTC: Hex; mETH: Hex } }
export interface McPilot {
  stage: string; hubChain: number; hub: Hex; operator: Hex; base: McSpoke; arb: McSpoke; assets: ["mUSD", "mBTC", "mETH"]; forwardExclusive: number;
  timing: { opProveAfterPush: number; opGameResolve: number; arbConfirmAfterPush: number; l1l2Base: number; l1l2Arb: number };
  topics: { exited: Hex; rootPushed: Hex; forwarded: Hex; foreignRoot: Hex; rootAccepted: Hex };
}
/** An exit's route (`exit`) makes the spend an exit (recipient: the source outbox; withdraw0: value + carryFee). */
export interface McExit { destChainId: number; destPool: Hex; pB: Uint; carryFee: Uint }
/** One spend on a pilot p00l. Keys come from seed (32 bytes), what ("exit" | "claim" | ...) and attempt (a lapsed part 1 needs the next). A claim's root/rootIndex: currentForeignRoot of the inbox's route. */
export interface McSpendParams { chainId: number; pool: Hex; executor: Hex; root: Uint; rootIndex: Uint; assetId: number; recipient: Hex; withdraw0: Uint; fee: Uint; deadline: Uint | number; exit?: McExit | null; seed: Hex; what: string; attempt?: number }
export interface McSpendPlan { part1: Hex; part2: Hex; extHash: Uint; state: Hex; publicValues: Uint[] }
export interface McWithdrawal { nonce: Uint; sender: Hex; target: Hex; value: Uint; gasLimit: Uint; data: Hex }
export interface McArbMessage { position: number; caller: Hex; destination: Hex; arbBlock: Uint; ethBlock: Uint; timestamp: Uint; callvalue: Uint; data: Hex }
export type McCallName =
  | "approve" | "deposit" | "push" | "forward" | "opFinalizeExternal" | "arbExecute"
  | "currentRoot" | "currentForeignRoot" | "assetIds" | "minDeposit" | "claimDelay" | "ringStep" | "verifier" | "nullifierSpent" | "standInOperator"
  | "leafCountOf" | "routeOf" | "denominations" | "exitsOpen" | "inboxRouteOf" | "inboxStateOf" | "arrivedAt" | "spokeOf"
  | "provenWithdrawals" | "finalizedWithdrawals" | "balanceOf" | "allowance" | "decimals" | "part1State";
/** An EIP-1559 transaction for `TabKey.signTx` (no access list; `to` required). */
export interface Tx1559 { chainId: number; nonce: Uint | number; maxPriorityFeePerGas: Uint; maxFeePerGas: Uint; gas: Uint | number; to: Hex; value?: Uint; data?: Hex }
/** A wallet-module spend checked by `mcCheckSpend`: what part 1 names, and its extHash (decimal). */
export interface McChecked { extHash: Uint; recipient: Hex; executor: Hex; withdraw0: Uint; deadline: Uint; exit: { destChainId: Uint; destPool: Hex; pB: Uint; carryFee: Uint } | null }
export interface McRootMsg { srcChainId: Uint; srcOutbox: Hex; destChainId: Uint; destPool: Hex; root: Uint; leafCount: number; dstAssetIds: number[]; burnedOut: Uint[]; feesOut: Uint[]; pusher: Hex; msgHash: Hex }
export type McEvent =
  | { event: "Exited"; destChainId: number; leafIndex: number; commitment: Uint; dstAssetId: number; value: Uint; carryFee: Uint }
  | { event: "RootPushed"; destChainId: number; root: Uint; leafCount: number; pusher: Hex }
  | { event: "OpMessage"; withdrawal: McWithdrawal; withdrawalHash: Hex; rootMsg: McRootMsg }
  | { event: "ArbMessage"; message: McArbMessage; rootMsg: McRootMsg }
  | { event: "ForeignRoot"; route: number; seq: number; root: Uint; leafCount: number }
  | { event: "Deposited"; assetId: number; amount: Uint; commitment: Uint; leafIndex: number }
  | { event: "TransactBegun"; key: Hex; until: number };
/** What the page read for one journey (unix seconds; omit what is not seen yet). srcKind: 11 OP (Base), 12 Arbitrum. */
export interface McReads { srcKind: 11 | 12; dstChainId: number; now: number; exitedAt?: number; pushedAt?: number; provenAt?: number; gameCreatedAt?: number; gameResolvedAt?: number; gameStatus?: 0 | 1 | 2; finalityDelay?: number; maturityDelay?: number; hubArrivedAt?: number; forwardedAt?: number; delivered?: boolean; foreignAt?: number; claimDelay?: number; ringStep?: number; claimed?: boolean }
export interface McStatus { phase: "started" | "exited" | "pushed" | "proven" | "at-hub" | "forwarded" | "delivered" | "claimable" | "claimed"; actor: "you" | "house" | "rollup" | "nobody"; next: string; eta: number | null; source: string; doItMyself: ("push" | "finalize" | "execute" | "forward")[] } // no-ip-ok: the hub's Forwarded message phase, not an HTTP header
"#;

/// The deployed pilot: chains, addresses, topics and the measured waits. `chains`: a local run's
/// three addresses-<id>.json objects ([hub, spoke, spoke]) instead.
#[wasm_bindgen(js_name = mcPilot, unchecked_return_type = "McPilot")]
pub fn mc_pilot(#[wasm_bindgen(unchecked_param_type = "unknown[] | undefined")] chains: &JsValue) -> Result<JsValue, JsError> {
    if chains.is_undefined() || chains.is_null() {
        return obj(mc::pilot(None));
    }
    obj(value(chains).and_then(|c| mc::pilot(Some(&c))))
}

/// A journey's derived digest (decimal): deposit `p` ("deposit/p", 0), route-note `pB` ("exit/pB", 0).
#[wasm_bindgen(js_name = mcDerive, unchecked_return_type = "Uint")]
pub fn mc_derive(#[wasm_bindgen(unchecked_param_type = "Hex")] seed: &str, label: &str, index: u32) -> Result<JsValue, JsError> {
    js(mc::derive(seed, label, index))
}

/// A spend's nullifiers, commitments and stand-in part 1 at `attempt`.
#[wasm_bindgen(js_name = mcSpendKeys, unchecked_return_type = "{ nullifiers: [Uint, Uint]; commitments: [Uint, Uint]; part1: Hex }")]
pub fn mc_spend_keys(#[wasm_bindgen(unchecked_param_type = "Hex")] seed: &str, what: &str, attempt: u32) -> Result<JsValue, JsError> {
    obj(mc::spend_keys(seed, what, attempt))
}

/// Both parts of a spend (exit, claim, withdrawal) with the stand-in proof: send part1, then
/// part2 from the same address within the p00l's lock window.
#[wasm_bindgen(js_name = mcPlanSpend, unchecked_return_type = "McSpendPlan")]
pub fn mc_plan_spend(#[wasm_bindgen(unchecked_param_type = "McSpendParams")] params: &JsValue) -> Result<JsValue, JsError> {
    obj(value(params).and_then(|p| mc::plan_spend(&p)))
}

/// Calldata of a journey's call or read by name. `deposit` {assetId, amount, p, ciphertext? (absent or "zero": the zero ciphertext)};
/// `push` {destChainId, beneficiary, gasLimit}; `forward` {message: the receiveFromL2 calldata,
/// forwarder, gasLimit, maxSubmissionCost, maxFeePerGas}; `opFinalizeExternal` {withdrawal,
/// submitter}; `arbExecute` {proof, message}; reads by their ABI argument names.
#[wasm_bindgen(js_name = mcCalldata, unchecked_return_type = "Hex")]
pub fn mc_calldata(#[wasm_bindgen(unchecked_param_type = "McCallName")] name: &str, #[wasm_bindgen(unchecked_param_type = "Record<string, unknown>")] args: &JsValue) -> Result<JsValue, JsError> {
    js(value(args).and_then(|a| mc::call(name, &a)))
}

/// A read's `eth_call` answer, decoded (the reads of `mcCalldata`).
#[wasm_bindgen(js_name = mcDecodeReturn)]
pub fn mc_decode_return(#[wasm_bindgen(unchecked_param_type = "McCallName")] name: &str, #[wasm_bindgen(unchecked_param_type = "Hex")] answer: &str) -> Result<JsValue, JsError> {
    obj(mc::decode_return(name, answer))
}

/// A pilot log (outbox, messengers real or mocked, p00l), or `undefined` for another.
#[wasm_bindgen(js_name = mcDecodeLog, unchecked_return_type = "McEvent | undefined")]
pub fn mc_decode_log(topics: Vec<String>, #[wasm_bindgen(unchecked_param_type = "Hex")] data: &str) -> Result<JsValue, JsError> {
    match mc::decode_log(&topics, data) {
        Ok(Some(v)) => obj(Ok(v)),
        Ok(None) => Ok(JsValue::UNDEFINED),
        Err(e) => Err(JsError::new(&e)),
    }
}

/// The hub's key of a pushed message (`receiveFromL2` calldata).
#[wasm_bindgen(js_name = mcMsgHash, unchecked_return_type = "Hex")]
pub fn mc_msg_hash(#[wasm_bindgen(unchecked_param_type = "Hex")] data: &str) -> Result<JsValue, JsError> {
    js(mc::msg_hash(data))
}

/// Where a journey stands, who acts next, the earliest time and its source.
#[wasm_bindgen(js_name = mcStatus, unchecked_return_type = "McStatus")]
pub fn mc_status(#[wasm_bindgen(unchecked_param_type = "McReads")] reads: &JsValue) -> Result<JsValue, JsError> {
    obj(value(reads).and_then(|r| mc::status(&r)))
}

/// A claim's rootIndex: FOREIGN_FLAG | route << 128 | slot.
#[wasm_bindgen(js_name = mcForeignRootIndex, unchecked_return_type = "Uint")]
pub fn mc_foreign_root_index(route: u8, slot: u32) -> String {
    mc::foreign_root_index(route, u64::from(slot))
}

/// Part 2 of a split spend with the state filled in: `state` is `part1State`'s answer, decoded
/// (`mcDecodeReturn("part1State", …)`); the wallet module leaves it empty.
#[wasm_bindgen(js_name = mcWithState, unchecked_return_type = "Hex")]
pub fn mc_with_state(#[wasm_bindgen(unchecked_param_type = "Hex")] part2: &str, #[wasm_bindgen(unchecked_param_type = "Hex")] state: &str) -> Result<JsValue, JsError> {
    js(mc::with_state(part2, state))
}

/// The wallet module's spend (`PoolSession.exit` / `claim` output) checked against the SDK's ABI
/// and public values for this chain and p00l, before anything is sent; throws on a mismatch.
#[wasm_bindgen(js_name = mcCheckSpend, unchecked_return_type = "McChecked")]
pub fn mc_check_spend(#[wasm_bindgen(unchecked_param_type = "Record<string, unknown>")] out: &JsValue, chain_id: f64, #[wasm_bindgen(unchecked_param_type = "Hex")] pool: &str) -> Result<JsValue, JsError> {
    obj(value(out).and_then(|o| chain(chain_id).and_then(|c| mc::check_spend(&o, c, pool))))
}

/// The carry fee of an exit at `permille` (the pilot's default: 1).
#[wasm_bindgen(js_name = mcCarryFee, unchecked_return_type = "Uint")]
pub fn mc_carry_fee(#[wasm_bindgen(unchecked_param_type = "Uint")] value: &str, #[wasm_bindgen(unchecked_param_type = "Uint")] permille: &str) -> Result<JsValue, JsError> {
    js(mc::carry_fee(value, permille))
}
