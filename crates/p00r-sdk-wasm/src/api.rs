//! The binding's logic, on plain strings and JSON values so it runs and is tested natively.
//! `lib.rs` only moves values across the JavaScript boundary.
//!
//! Conventions (the SDK's typed-data rules): addresses as hex strings (any case in, EIP-55 out),
//! `bytes32` and bytes as `0x` hex, `uint8` to `uint32` as JSON numbers, `uint64` and `uint256` as
//! decimal strings (a number is also read when it is an exact integer below 2^53). Every error is
//! fixed text naming the field, never the value.

use alloy_primitives::{Address, B256, Bytes, U256, hex};
use alloy_sol_types::SolCall;
use p00r_sdk::abi::{IEscrow, ILightClient};
use p00r_sdk::calldata::{self, view};
use p00r_sdk::abi::{IDepositRelay, IPrivatePool};
use p00r_sdk::eip712::{BADGE_NAME, BADGE_VERSION, BadgeContract, DEPOSIT_RELAY_NAME, DEPOSIT_RELAY_VERSION, Deployment, DepositRelay, ESCROW_NAME, ESCROW_VERSION, KEYREG_NAME, KEYREG_VERSION, KeyRegistry, PERMIT_VERSION, Permit, REGISTRY_NAME, REGISTRY_VERSION, Registry, SignedDeposit, Token};
use alloy_primitives::aliases::U96;
use p00r_sdk::envelope::{Action, Envelope};
use p00r_sdk::fee::{self, FeeModel};
use p00r_sdk::key::{DigestSigner, Signature, Signer};
use p00r_sdk::lanet::ReceiverTree;
use p00r_sdk::order::{ClaimIntent, FrontAuth, Intent, Order, PremiumSchedule, ReserveIntent, WithdrawIntent};
use p00r_sdk::state::{self, Event};
use p00r_sdk::names::Names;
use p00r_sdk::{nonce, registry};
use serde_json::{Value, json};

pub type Res<T> = Result<T, String>;

fn sdk<T>(r: p00r_sdk::Result<T>) -> Res<T> {
    r.map_err(|e| format!("sdk: {e}"))
}

// ------------------------------------------------------------------ reading values

pub fn parse_json(text: &str) -> Res<Value> {
    serde_json::from_str(text).map_err(|_| "not JSON".to_string())
}

fn field<'a>(o: &'a Value, k: &str) -> Res<&'a Value> {
    o.get(k).ok_or_else(|| format!("missing field {k}"))
}

fn text<'a>(v: &'a Value, k: &str) -> Res<&'a str> {
    field(v, k)?.as_str().ok_or_else(|| format!("{k}: not a string"))
}

pub fn address(s: &str, k: &str) -> Res<Address> {
    s.parse().map_err(|_| format!("{k}: not an address"))
}

pub fn b32(s: &str, k: &str) -> Res<B256> {
    s.parse().map_err(|_| format!("{k}: not 32 bytes of 0x hex"))
}

pub fn bytes(s: &str, k: &str) -> Res<Vec<u8>> {
    hex::decode(s).map_err(|_| format!("{k}: not 0x hex"))
}

/// A decimal string (or `0x` hex), or an exact integer JSON number below 2^53.
pub fn uint(s: &str, k: &str) -> Res<U256> {
    let r = match s.strip_prefix("0x") {
        Some(h) => U256::from_str_radix(h, 16),
        None => U256::from_str_radix(s, 10),
    };
    r.map_err(|_| format!("{k}: not an unsigned integer"))
}

fn get_addr(o: &Value, k: &str) -> Res<Address> {
    address(text(o, k)?, k)
}

fn get_b32(o: &Value, k: &str) -> Res<B256> {
    b32(text(o, k)?, k)
}

fn get_u256(o: &Value, k: &str) -> Res<U256> {
    match field(o, k)? {
        Value::String(s) => uint(s, k),
        Value::Number(n) => n.as_u64().filter(|x| *x < 1 << 53).map(U256::from).ok_or_else(|| format!("{k}: a number must be an integer below 2^53")),
        _ => Err(format!("{k}: not an unsigned integer")),
    }
}

fn get_small<T: TryFrom<u64>>(o: &Value, k: &str) -> Res<T> {
    let v = get_u256(o, k)?;
    let v: u64 = v.try_into().map_err(|_| format!("{k}: out of range"))?;
    T::try_from(v).map_err(|_| format!("{k}: out of range"))
}

// ------------------------------------------------------------------ the signed types

/// The signed types, by their EIP-712 `primaryType` (eleven, and p00rnames' six).
pub enum Signed {
    Open(Deployment, Order, PremiumSchedule, Intent),
    Reserve(Deployment, ReserveIntent, Intent),
    Withdraw(Deployment, WithdrawIntent, Intent),
    Claim(Deployment, ClaimIntent, Intent),
    Front(Deployment, FrontAuth, Address),
    ReleaseUnserved(Deployment, U256, U256, U256),
    Permit(Token, Permit),
    Register(Registry, Address, B256, u64, u64),
    /// The tester badge (`TesterBadge`): recipient, feedback hash, referrer, deadline, nonce.
    Badge(BadgeContract, Address, B256, U256, u64, u64),
    /// The p00l key registry (`P00lKeyRegistry`): owner, pk, kpk, ekHash, nonce, deadline.
    P00lKey(KeyRegistry, Address, B256, B256, B256, u64, u64),
    /// The private pool's relayed deposit, with the note's ciphertext (the digest hashes it).
    Deposit(DepositRelay, SignedDeposit, Vec<u8>),
    /// p00rnames (`P00rNameRegistry`): `Claim`, `Update`, `Renew`, `Transfer`, `Release`, `Sunrise`.
    Name(Names, NameMsg),
}

/// A p00rnames message; `label` is the labelhash.
pub enum NameMsg {
    Claim { label: B256, owner: Address, p00l_addr_hash: B256, ext_hash: B256, evm_opt_in: Address, nonce: u32, deadline: u64 },
    Update { label: B256, p00l_addr_hash: B256, ext_hash: B256, evm_opt_in: Address, generation: u32, nonce: u32, deadline: u64 },
    Renew { label: B256, generation: u32, nonce: u32, deadline: u64 },
    Transfer { label: B256, new_owner: Address, generation: u32, nonce: u32, deadline: u64 },
    Release { label: B256, generation: u32, nonce: u32, deadline: u64 },
    Sunrise { label: B256, owner: Address, nonce: u32, deadline: u64 },
}

/// The registry's labelhash of `label` (its cheap filter, then keccak256), with the filter's
/// refusal in words.
pub fn names_labelhash(label: &str) -> Res<B256> {
    p00r_sdk::names::labelhash(label).map_err(|e| {
        match e {
            p00r_sdk::names::LabelError::Length => "label: 1 to 63 bytes",
            p00r_sdk::names::LabelError::Byte => "label: no capital letters, spaces, dots or control characters (the registry's filter)",
            p00r_sdk::names::LabelError::Hyphens => "label: no \"--\" as its 3rd and 4th characters (the registry's filter)",
        }
        .to_string()
    })
}

/// A message's `label`: the label as text (hashed by the registry's filter), or its labelhash as
/// 32 bytes of 0x hex (as in the typed data a wallet shows). A label of 66 characters cannot pass
/// the filter (63 bytes at most), so the two never mix up.
fn name_label(m: &Value) -> Res<B256> {
    let l = text(m, "label")?;
    if l.len() == 66 && l.starts_with("0x") { b32(l, "label") } else { names_labelhash(l) }
}

/// `extHash`, or the registry's `extHashOf(zcashShielded, resolverRef)` of the executor body's two
/// byte fields (as `0x` hex).
fn name_ext(m: &Value) -> Res<B256> {
    if m.get("extHash").is_some() {
        if m.get("zcashShielded").is_some() || m.get("resolverRef").is_some() {
            return Err("extHash: give it, or zcashShielded and resolverRef, not both".into());
        }
        return get_b32(m, "extHash");
    }
    let z = bytes(text(m, "zcashShielded")?, "zcashShielded")?;
    let r = bytes(text(m, "resolverRef")?, "resolverRef")?;
    if z.len() > p00r_sdk::names::MAX_ZCASH || r.len() > p00r_sdk::names::MAX_RESOLVER {
        return Err("zcashShielded or resolverRef: longer than the registry takes".into());
    }
    Ok(p00r_sdk::names::ext_hash(&z, &r))
}

fn name_msg(primary: &str, m: &Value) -> Res<NameMsg> {
    let label = name_label(m)?;
    Ok(match primary {
        "Claim" => NameMsg::Claim { label, owner: get_addr(m, "owner")?, p00l_addr_hash: get_b32(m, "p00lAddrHash")?, ext_hash: name_ext(m)?, evm_opt_in: get_addr(m, "evmOptIn")?, nonce: get_small(m, "nonce")?, deadline: get_small(m, "deadline")? },
        "Update" => NameMsg::Update { label, p00l_addr_hash: get_b32(m, "p00lAddrHash")?, ext_hash: name_ext(m)?, evm_opt_in: get_addr(m, "evmOptIn")?, generation: get_small(m, "generation")?, nonce: get_small(m, "nonce")?, deadline: get_small(m, "deadline")? },
        "Renew" => NameMsg::Renew { label, generation: get_small(m, "generation")?, nonce: get_small(m, "nonce")?, deadline: get_small(m, "deadline")? },
        "Transfer" => NameMsg::Transfer { label, new_owner: get_addr(m, "newOwner")?, generation: get_small(m, "generation")?, nonce: get_small(m, "nonce")?, deadline: get_small(m, "deadline")? },
        "Release" => NameMsg::Release { label, generation: get_small(m, "generation")?, nonce: get_small(m, "nonce")?, deadline: get_small(m, "deadline")? },
        _ => NameMsg::Sunrise { label, owner: get_addr(m, "owner")?, nonce: get_small(m, "nonce")?, deadline: get_small(m, "deadline")? },
    })
}

impl NameMsg {
    fn typed_data(&self, n: &Names) -> String {
        match *self {
            NameMsg::Claim { label, owner, p00l_addr_hash, ext_hash, evm_opt_in, nonce, deadline } => n.claim_typed_data(label, owner, p00l_addr_hash, ext_hash, evm_opt_in, nonce, deadline),
            NameMsg::Update { label, p00l_addr_hash, ext_hash, evm_opt_in, generation, nonce, deadline } => n.update_typed_data(label, p00l_addr_hash, ext_hash, evm_opt_in, generation, nonce, deadline),
            NameMsg::Renew { label, generation, nonce, deadline } => n.renew_typed_data(label, generation, nonce, deadline),
            NameMsg::Transfer { label, new_owner, generation, nonce, deadline } => n.transfer_typed_data(label, new_owner, generation, nonce, deadline),
            NameMsg::Release { label, generation, nonce, deadline } => n.release_typed_data(label, generation, nonce, deadline),
            NameMsg::Sunrise { label, owner, nonce, deadline } => n.sunrise_typed_data(label, owner, nonce, deadline),
        }
    }

    fn digest(&self, n: &Names) -> B256 {
        match *self {
            NameMsg::Claim { label, owner, p00l_addr_hash, ext_hash, evm_opt_in, nonce, deadline } => n.claim_digest(label, owner, p00l_addr_hash, ext_hash, evm_opt_in, nonce, deadline),
            NameMsg::Update { label, p00l_addr_hash, ext_hash, evm_opt_in, generation, nonce, deadline } => n.update_digest(label, p00l_addr_hash, ext_hash, evm_opt_in, generation, nonce, deadline),
            NameMsg::Renew { label, generation, nonce, deadline } => n.renew_digest(label, generation, nonce, deadline),
            NameMsg::Transfer { label, new_owner, generation, nonce, deadline } => n.transfer_digest(label, new_owner, generation, nonce, deadline),
            NameMsg::Release { label, generation, nonce, deadline } => n.release_digest(label, generation, nonce, deadline),
            NameMsg::Sunrise { label, owner, nonce, deadline } => n.sunrise_digest(label, owner, nonce, deadline),
        }
    }
}

fn get_u96(o: &Value, k: &str) -> Res<U96> {
    let v = get_u256(o, k)?;
    if v >> 96 != U256::ZERO {
        return Err(format!("{k}: below 2^96"));
    }
    Ok(U96::from_limbs([v.as_limbs()[0], v.as_limbs()[1]]))
}

/// A `Deposit` message: the relay's `SignedDeposit` fields, `ciphertext` the note's bytes (1,185 or
/// 1,697: note encryption v2, as the pool module returns them; the signed field is their keccak256).
pub fn signed_deposit(m: &Value) -> Res<(SignedDeposit, Vec<u8>)> {
    let d = SignedDeposit {
        owner: get_addr(m, "owner")?,
        pool: get_addr(m, "pool")?,
        asset_id: get_small(m, "assetId")?,
        amount: get_u96(m, "amount")?,
        fee: get_u96(m, "fee")?,
        p: get_u256(m, "p")?,
        executor: get_addr(m, "executor")?,
        nonce: get_u256(m, "nonce")?,
        deadline: get_small(m, "deadline")?,
    };
    let ct = bytes(text(m, "ciphertext")?, "ciphertext")?;
    if ct.len() != 1185 && ct.len() != 1697 {
        return Err("ciphertext: the note's 1,185 or 1,697 bytes (note encryption v2)".into());
    }
    Ok((d, ct))
}

fn intent(m: &Value) -> Res<Intent> {
    Ok(Intent {
        max_fee: get_u256(m, "maxFee")?,
        executor: get_addr(m, "executor")?,
        nonce: get_u256(m, "nonce")?,
        deadline: get_u256(m, "deadline")?,
        open_after: get_small(m, "openAfter")?,
        integrator: get_addr(m, "integrator")?,
        integrator_bps: get_small(m, "integratorBps")?,
        eth_zat_rung: get_small(m, "ethZatRung")?,
    })
}

pub fn order(o: &Value) -> Res<Order> {
    Ok(Order {
        direction: get_small(o, "direction")?,
        locker: get_addr(o, "locker")?,
        taker: get_addr(o, "taker")?,
        amount: get_u256(o, "amount")?,
        min_fill: get_u256(o, "minFill")?,
        recv_root: get_b32(o, "recvRoot")?,
        expiry: get_small(o, "expiry")?,
        nonce: get_u256(o, "nonce")?,
        agent: get_addr(o, "agent")?,
    })
}

/// The domain's `name` and `version`, when given, must be the SDK's: a document for another
/// contract version is refused, not re-labelled.
fn check_domain(d: &Value, name: &str, version: &str) -> Res<()> {
    for (k, want) in [("name", name), ("version", version)] {
        if d.get(k).is_some_and(|v| v.as_str() != Some(want)) {
            return Err(format!("domain.{k}: not the SDK's ({want})"));
        }
    }
    Ok(())
}

fn chain_id(d: &Value) -> Res<u64> {
    get_small(d, "chainId").map_err(|_| "domain.chainId: not a chain id".to_string())
}

/// `request` is `{domain, message}` as in an `eth_signTypedData_v4` document (its `types` and
/// `primaryType` are ignored): `domain` needs `chainId` and `verifyingContract`, plus `name`
/// for a permit (the token's name).
pub fn signed(primary: &str, request: &Value) -> Res<Signed> {
    let d = field(request, "domain")?;
    let m = field(request, "message")?;
    let chain = chain_id(d)?;
    let contract = get_addr(d, "verifyingContract")?;
    let escrow = || -> Res<Deployment> {
        check_domain(d, ESCROW_NAME, ESCROW_VERSION)?;
        Ok(Deployment::new(chain, contract))
    };
    Ok(match primary {
        "OpenIntent" => {
            let p = field(m, "premium")?;
            let premium = PremiumSchedule { start_bps: get_small(p, "startBps")?, end_bps: get_small(p, "endBps")?, duration: get_small(p, "duration")? };
            Signed::Open(escrow()?, order(field(m, "order")?)?, premium, intent(m)?)
        }
        "ReserveIntent" => {
            let r = ReserveIntent { order_id: get_b32(m, "orderId")?, amount: get_u256(m, "amount")?, beneficiary: get_addr(m, "beneficiary")?, premium_bps: get_small(m, "premiumBps")? };
            Signed::Reserve(escrow()?, r, intent(m)?)
        }
        "WithdrawIntent" => Signed::Withdraw(escrow()?, WithdrawIntent { owner: get_addr(m, "owner")?, to: get_addr(m, "to")?, amount: get_u256(m, "amount")? }, intent(m)?),
        "ClaimIntent" => {
            let c = ClaimIntent { fill_id: get_u256(m, "fillId")?, checkpoint_id: get_small(m, "checkpointId")?, lane: get_small(m, "lane")?, payment_tag: get_b32(m, "paymentTag")?, data_hash: get_b32(m, "dataHash")? };
            Signed::Claim(escrow()?, c, intent(m)?)
        }
        "Front" => {
            let a = FrontAuth { fill_id: get_u256(m, "fillId")?, fronter: get_addr(m, "fronter")?, asset: get_addr(m, "asset")?, min_out: get_u256(m, "minOut")?, nonce: get_u256(m, "nonce")?, deadline: get_u256(m, "deadline")? };
            Signed::Front(escrow()?, a, get_addr(m, "holder")?)
        }
        "ReleaseUnserved" => Signed::ReleaseUnserved(escrow()?, get_u256(m, "fillId")?, get_u256(m, "nonce")?, get_u256(m, "deadline")?),
        "Permit" => {
            let name = text(d, "name").map_err(|_| "domain.name: the token's name is required".to_string())?;
            check_domain(d, name, PERMIT_VERSION)?;
            let p = Permit { owner: get_addr(m, "owner")?, spender: get_addr(m, "spender")?, value: get_u256(m, "value")?, nonce: get_u256(m, "nonce")?, deadline: get_u256(m, "deadline")? };
            Signed::Permit(Token::new(name, chain, contract), p)
        }
        "Register" => {
            check_domain(d, REGISTRY_NAME, REGISTRY_VERSION)?;
            Signed::Register(Registry::new(chain, contract), get_addr(m, "workerKey")?, get_b32(m, "claimCommitment")?, get_small(m, "nonce")?, get_small(m, "deadline")?)
        }
        "Badge" => {
            check_domain(d, BADGE_NAME, BADGE_VERSION)?;
            Signed::Badge(BadgeContract::new(chain, contract), get_addr(m, "recipient")?, get_b32(m, "feedbackHash")?, get_u256(m, "referrer")?, get_small(m, "deadline")?, get_small(m, "nonce")?)
        }
        "P00lKey" => {
            check_domain(d, KEYREG_NAME, KEYREG_VERSION)?;
            Signed::P00lKey(KeyRegistry::new(chain, contract), get_addr(m, "owner")?, get_b32(m, "pk")?, get_b32(m, "kpk")?, get_b32(m, "ekHash")?, get_small(m, "nonce")?, get_small(m, "deadline")?)
        }
        "Deposit" => {
            check_domain(d, DEPOSIT_RELAY_NAME, DEPOSIT_RELAY_VERSION)?;
            let (dep, ct) = signed_deposit(m)?;
            Signed::Deposit(DepositRelay::new(chain, contract), dep, ct)
        }
        "Claim" | "Update" | "Renew" | "Transfer" | "Release" | "Sunrise" => {
            check_domain(d, p00r_sdk::names::NAMES_NAME, p00r_sdk::names::NAMES_VERSION)?;
            Signed::Name(Names::new(chain, contract), name_msg(primary, m)?)
        }
        _ => return Err("primaryType: not one of the SDK's signed types".into()),
    })
}

impl Signed {
    pub fn typed_data(&self) -> String {
        match self {
            Signed::Open(d, o, p, i) => d.open_typed_data(o, p, i),
            Signed::Reserve(d, r, i) => d.reserve_typed_data(r, i),
            Signed::Withdraw(d, w, i) => d.withdraw_typed_data(w, i),
            Signed::Claim(d, c, i) => d.claim_typed_data(c, i),
            Signed::Front(d, a, h) => d.front_typed_data(a, *h),
            Signed::ReleaseUnserved(d, f, n, t) => d.release_unserved_typed_data(*f, *n, *t),
            Signed::Permit(t, p) => t.permit_typed_data(p),
            Signed::Register(r, w, c, n, t) => r.register_typed_data(*w, *c, *n, *t),
            Signed::Badge(b, r, f, x, t, n) => b.badge_typed_data(*r, *f, *x, *t, *n),
            Signed::P00lKey(r, o, p, k, e, n, t) => r.p00l_key_typed_data(*o, *p, *k, *e, *n, *t),
            Signed::Deposit(r, dep, ct) => r.deposit_typed_data(dep, ct),
            Signed::Name(n, m) => m.typed_data(n),
        }
    }

    pub fn digest(&self) -> B256 {
        match self {
            Signed::Open(d, o, p, i) => d.open_digest(o, p, i),
            Signed::Reserve(d, r, i) => d.reserve_digest(r, i),
            Signed::Withdraw(d, w, i) => d.withdraw_digest(w, i),
            Signed::Claim(d, c, i) => d.claim_digest(c, i),
            Signed::Front(d, a, h) => d.front_digest(a, *h),
            Signed::ReleaseUnserved(d, f, n, t) => d.release_unserved_digest(*f, *n, *t),
            Signed::Permit(t, p) => t.permit_digest(p),
            Signed::Register(r, w, c, n, t) => r.register_digest(*w, *c, *n, *t),
            Signed::Badge(b, r, f, x, t, n) => b.badge_digest(*r, *f, *x, *t, *n),
            Signed::P00lKey(r, o, p, k, e, n, t) => r.p00l_key_digest(*o, *p, *k, *e, *n, *t),
            Signed::Deposit(r, dep, ct) => r.deposit_digest(dep, ct),
            Signed::Name(n, m) => m.digest(n),
        }
    }

    /// The envelope's action, for the four intents. A claim also needs its data (`request.data`).
    fn action(self, request: &Value) -> Res<(Deployment, Action, Intent)> {
        Ok(match self {
            Signed::Open(d, order, premium, i) => (d, Action::Open { order, premium }, i),
            Signed::Reserve(d, r, i) => (d, Action::Reserve(r), i),
            Signed::Withdraw(d, w, i) => (d, Action::Withdraw(w), i),
            Signed::Claim(d, claim, i) => (d, Action::Claim { claim, data: Bytes::from(bytes(text(request, "data")?, "data")?) }, i),
            _ => return Err("primaryType: only OpenIntent, ReserveIntent, WithdrawIntent and ClaimIntent travel in an envelope".into()),
        })
    }
}

/// A signature made elsewhere (a browser wallet), accepted only for the digest it signs.
struct Given {
    signer: Address,
    sig: Signature,
}

impl DigestSigner for Given {
    fn address(&self) -> Address {
        self.signer
    }
    fn sign_digest(&self, digest: B256) -> p00r_sdk::Result<Signature> {
        self.sig.verify(digest, self.signer)?;
        Ok(self.sig)
    }
}

/// A wallet's 65-byte signature in the form the contracts take: `v` 0/1 is moved to 27/28; a
/// high `s` is refused (the contracts refuse it too), not flipped.
pub fn wallet_signature(sig: &str) -> Res<Signature> {
    let mut b = bytes(sig, "sig")?;
    if b.len() == 65 && b[64] < 2 {
        b[64] += 27;
    }
    sdk(Signature::from_bytes(&b))
}

/// The envelope (canonical JSON) for a request signed by `signer` elsewhere. Refused unless the
/// signature is `signer`'s over the SDK's own digest, and `signer` is the one the action names.
pub fn envelope_from_signature(primary: &str, request: &Value, signer: &str, sig: &str) -> Res<String> {
    let given = Given { signer: address(signer, "signer")?, sig: wallet_signature(sig)? };
    let (d, action, i) = signed(primary, request)?.action(request)?;
    Ok(sdk(Envelope::sign(&d, action, i, &given))?.to_json())
}

pub fn sign_envelope(key: &Signer, primary: &str, request: &Value) -> Res<String> {
    let (d, action, i) = signed(primary, request)?.action(request)?;
    Ok(sdk(Envelope::sign(&d, action, i, key))?.to_json())
}

/// Reads an envelope and checks it for the deployment the caller means at `now`: form,
/// deployment, deadline, the contract's stateless rules and the signature. Returns its digest and
/// canonical text.
pub fn verify_envelope(text: &str, chain: u64, escrow: &str, now: u64) -> Res<Value> {
    let e = sdk(Envelope::from_json_verified(text, &Deployment::new(chain, address(escrow, "escrow")?), now))?;
    Ok(json!({"digest": e.digest().to_string(), "signer": e.signer.to_string(), "kind": e.action.kind(), "envelope": e.to_json()}))
}

// ------------------------------------------------------------------ calldata

fn hexs(b: &[u8]) -> String {
    hex::encode_prefixed(b)
}

/// `submit`: what an executor sends for an envelope, asking `fee`; `h_pay` for a reserve only.
pub fn submit(envelope: &str, fee: &str, h_pay: Option<u32>) -> Res<String> {
    let e = sdk(Envelope::from_json(envelope))?;
    Ok(hexs(&sdk(calldata::submit(&e, uint(fee, "fee")?, h_pay))?))
}

/// The other calls, by name, with their arguments in an object.
pub fn call(name: &str, a: &Value) -> Res<String> {
    let sig = |k: &str| -> Res<Signature> { wallet_signature(text(a, k)?) };
    let opt_sig = |k: &str| -> Res<Option<Signature>> { if a.get(k).is_none_or(Value::is_null) { Ok(None) } else { sig(k).map(Some) } };
    let front_auth = |a: &Value| -> Res<FrontAuth> {
        Ok(FrontAuth { fill_id: get_u256(a, "fillId")?, fronter: get_addr(a, "fronter")?, asset: get_addr(a, "asset")?, min_out: get_u256(a, "minOut")?, nonce: get_u256(a, "nonce")?, deadline: get_u256(a, "deadline")? })
    };
    let b: Bytes = match name {
        // the token
        "approve" => calldata::approve(get_addr(a, "spender")?, get_u256(a, "value")?),
        "transfer" => calldata::transfer(get_addr(a, "to")?, get_u256(a, "value")?),
        "permit" => {
            let p = Permit { owner: get_addr(a, "owner")?, spender: get_addr(a, "spender")?, value: get_u256(a, "value")?, nonce: get_u256(a, "nonce")?, deadline: get_u256(a, "deadline")? };
            calldata::permit(&p, &sig("sig")?)
        }
        // the escrow
        "open" => calldata::open(&order(field(a, "order")?)?),
        "cancel" => calldata::cancel(get_b32(a, "orderId")?),
        "reclaimExpired" => calldata::reclaim_expired(get_b32(a, "orderId")?),
        "withdrawZzec" => calldata::withdraw_zzec(get_addr(a, "to")?),
        "withdrawEth" => calldata::withdraw_eth(get_addr(a, "to")?),
        "invalidateNonces" => calldata::invalidate_nonces(get_u256(a, "wordPos")?, get_u256(a, "mask")?),
        "reserve" => calldata::reserve(get_b32(a, "orderId")?, get_u256(a, "amount")?, get_small(a, "hPay")?),
        "reserveFor" => calldata::reserve_for(get_b32(a, "orderId")?, get_u256(a, "amount")?, get_addr(a, "beneficiary")?, get_small(a, "hPay")?),
        "finalizeClaim" => calldata::finalize_claim(get_u256(a, "fillId")?),
        "markLeafSent" => calldata::mark_leaf_sent(get_u256(a, "fillId")?),
        "front" => calldata::front(&front_auth(field(a, "auth")?)?, get_u256(a, "amountOut")?, &sig("holderSig")?, opt_sig("claimantSig")?.as_ref()),
        "releaseUnserved" => calldata::release_unserved(get_u256(a, "fillId")?, get_u256(a, "nonce")?, get_u256(a, "deadline")?, opt_sig("sig")?.as_ref()),
        // reads (eth_call)
        "getOrder" => view::get_order(get_b32(a, "orderId")?),
        "getFill" => view::get_fill(get_u256(a, "fillId")?),
        "orderId" => view::order_id(&order(field(a, "order")?)?),
        "domainSeparator" => view::domain_separator(),
        "nonceBitmap" => view::nonce_bitmap(get_addr(a, "owner")?, get_u256(a, "word")?),
        "zzecCredit" => view::zzec_credit(get_addr(a, "owner")?),
        "ethCredit" => view::eth_credit(get_addr(a, "owner")?),
        "maxPremiumBps" => view::max_premium_bps(),
        "premiumShareBps" => view::premium_share_bps(),
        "protocolFeeBps" => IEscrow::protocolFeeBpsCall {}.abi_encode().into(),
        "fillBond" => IEscrow::fillBondCall {}.abi_encode().into(),
        "minPayLead" => IEscrow::minPayLeadCall {}.abi_encode().into(),
        "fillBinding" => view::fill_binding(get_u256(a, "fillId")?),
        "zZEC" => view::zzec(),
        "lightClient" => view::light_client(),
        "permitNonce" => view::permit_nonce(get_addr(a, "owner")?),
        "balanceOf" => view::balance_of(get_addr(a, "owner")?),
        "allowance" => view::allowance(get_addr(a, "owner")?, get_addr(a, "spender")?),
        "tokenDomainSeparator" => view::token_domain_separator(),
        "recordOf" => view::record_of(get_addr(a, "workerKey")?),
        "tipHeight" => view::tip_height(),
        // W5's joined entry: when the fill's claim can be made, and the anchor it proves against.
        "fallbackOpensAt" => IEscrow::fallbackOpensAtCall { fillId: get_u256(a, "fillId")? }.abi_encode().into(),
        "payoutHolder" => IEscrow::payoutHolderCall { fillId: get_u256(a, "fillId")? }.abi_encode().into(),
        "confirmations" => IEscrow::confirmationsCall {}.abi_encode().into(),
        "claimGrace" => IEscrow::claimGraceCall {}.abi_encode().into(),
        "firstFinalAbove" => ILightClient::firstFinalAboveCall { h: get_small(a, "h")? }.abi_encode().into(),
        "finalCheckpoint" => ILightClient::finalCheckpointCall { id: get_small(a, "id")? }.abi_encode().into(),
        "isAnchorUsable" => ILightClient::isAnchorUsableCall { id: get_small(a, "id")? }.abi_encode().into(),
        "settlementAmounts" => IEscrow::settlementAmountsCall { fillId: get_u256(a, "fillId")? }.abi_encode().into(),
        "frontNonceUsed" => IEscrow::frontNonceUsedCall { holder: get_addr(a, "holder")?, nonce: get_u256(a, "nonce")? }.abi_encode().into(),
        // the private pool (to: the pool) and its DepositRelay (to: the relay)
        "poolDeposit" => calldata::pool::deposit(get_small(a, "assetId")?, get_u96(a, "amount")?, get_u256(a, "p")?, &bytes(text(a, "ciphertext")?, "ciphertext")?),
        "poolTransact" => calldata::pool::transact(tx_args(field(a, "args")?)?, ext_data(field(a, "ext")?)?),
        "foldRoot" => calldata::pool::fold_root(),
        "depositFor" => {
            let (d, ct) = signed_deposit(field(a, "deposit")?)?;
            let permit = match a.get("permit") {
                Some(pm) if !pm.is_null() => Some((get_u256(pm, "value")?, get_u256(pm, "deadline")?, wallet_signature(text(pm, "sig")?)?)),
                _ => None,
            };
            calldata::pool::deposit_for(&d, &ct, &sig("sig")?, permit.as_ref().map(|(v, t, s)| (*v, *t, s)))
        }
        "poolCurrentRoot" => calldata::pool::current_root(),
        "poolFoldedSize" => calldata::pool::folded_size(),
        "poolPendingLeaves" => calldata::pool::pending_leaves(),
        "poolAssetToken" => calldata::pool::asset_token(get_u256(a, "assetId")?),
        "poolMinDeposit" => calldata::pool::min_deposit(get_u256(a, "assetId")?),
        "poolTotals" => calldata::pool::totals(get_u256(a, "assetId")?),
        "poolNullifierSpent" => calldata::pool::nullifier_spent(get_u256(a, "nullifier")?),
        "relayNonceUsed" => calldata::pool::relay_nonce_used(get_addr(a, "owner")?, get_u256(a, "nonce")?),
        "relayDigestOf" => {
            let (d, ct) = signed_deposit(field(a, "deposit")?)?;
            calldata::pool::relay_digest_of(&d, &ct)
        }
        _ => return Err("call: not a call the binding knows".into()),
    };
    Ok(hexs(&b))
}

fn words<const N: usize>(o: &Value, k: &str) -> Res<[U256; N]> {
    let arr = field(o, k)?.as_array().ok_or_else(|| format!("{k}: a list of {N}"))?;
    if arr.len() != N {
        return Err(format!("{k}: a list of {N}"));
    }
    let mut out = [U256::ZERO; N];
    for (i, v) in arr.iter().enumerate() {
        out[i] = match v {
            Value::String(s) => uint(s, k)?,
            Value::Number(n) => n.as_u64().filter(|x| *x < 1 << 53).map(U256::from).ok_or_else(|| format!("{k}: integers"))?,
            _ => return Err(format!("{k}: integers")),
        };
    }
    Ok(out)
}

/// `TxArgs` as the pool module returns it: `{proof[8], root, rootIndex, nullifiers[2],
/// commitments[2], slotAssets[2]}`.
pub fn tx_args(t: &Value) -> Res<IPrivatePool::TxArgs> {
    let sa = words::<2>(t, "slotAssets")?;
    let small = |x: U256| -> Res<u32> { u32::try_from(x).map_err(|_| "slotAssets: below 2^32".to_string()) };
    Ok(IPrivatePool::TxArgs {
        proof: words::<8>(t, "proof")?,
        root: get_u256(t, "root")?,
        rootIndex: get_u256(t, "rootIndex")?,
        nullifiers: words::<2>(t, "nullifiers")?,
        commitments: words::<2>(t, "commitments")?,
        slotAssets: [small(sa[0])?, small(sa[1])?],
    })
}

/// `ExtData` as the pool module returns it (the proof binds every field through `extHash`).
pub fn ext_data(e: &Value) -> Res<IPrivatePool::ExtData> {
    Ok(IPrivatePool::ExtData {
        recipient: get_addr(e, "recipient")?,
        executor: get_addr(e, "executor")?,
        withdraw0: get_u96(e, "withdraw0")?,
        withdraw1: get_u96(e, "withdraw1")?,
        fee: get_u96(e, "fee")?,
        feeSlot: get_small(e, "feeSlot")?,
        gasDrop: get_u96(e, "gasDrop")?,
        foldTip: get_u96(e, "foldTip")?,
        validAfter: get_small(e, "validAfter")?,
        deadline: get_small(e, "deadline")?,
        ciphertext0: Bytes::from(bytes(text(e, "ciphertext0")?, "ciphertext0")?),
        ciphertext1: Bytes::from(bytes(text(e, "ciphertext1")?, "ciphertext1")?),
    })
}

/// A pool or relay log decoded: `Deposited`, `Transacted`, `RootFolded` or `RelayedDeposit`
/// (`undefined` for any other). Field elements as 0x hex; the ciphertexts are left to the pool
/// module, which trial-decrypts them.
pub fn decode_pool_log(topics: &[String], data: &str) -> Res<Option<Value>> {
    use alloy_sol_types::SolEvent;
    let t: Vec<B256> = topics.iter().map(|s| b32(s, "topic")).collect::<Res<_>>()?;
    let d = bytes(data, "data")?;
    let Some(t0) = t.first() else { return Ok(None) };
    let w = |x: U256| hexs(&x.to_be_bytes::<32>());
    Ok(Some(if *t0 == IPrivatePool::Deposited::SIGNATURE_HASH {
        let e = IPrivatePool::Deposited::decode_raw_log(t.iter().copied(), &d).map_err(|_| "Deposited: malformed".to_string())?;
        json!({"event": "Deposited", "assetId": e.assetId.to_string(), "amount": e.amount.to_string(), "commitment": w(e.commitment), "leafIndex": e.leafIndex.to_string(), "rootSeq": e.rootSeq.to_string()})
    } else if *t0 == IPrivatePool::Transacted::SIGNATURE_HASH {
        let e = IPrivatePool::Transacted::decode_raw_log(t.iter().copied(), &d).map_err(|_| "Transacted: malformed".to_string())?;
        json!({"event": "Transacted", "nullifiers": [w(e.nullifier0), w(e.nullifier1)], "commitments": [w(e.commitment0), w(e.commitment1)], "firstLeafIndex": e.firstLeafIndex.to_string()})
    } else if *t0 == IPrivatePool::RootFolded::SIGNATURE_HASH {
        let e = IPrivatePool::RootFolded::decode_raw_log(t.iter().copied(), &d).map_err(|_| "RootFolded: malformed".to_string())?;
        json!({"event": "RootFolded", "rootSeq": e.rootSeq.to_string(), "root": w(e.root), "size": e.size.to_string()})
    } else if *t0 == IDepositRelay::RelayedDeposit::SIGNATURE_HASH {
        let e = IDepositRelay::RelayedDeposit::decode_raw_log(t.iter().copied(), &d).map_err(|_| "RelayedDeposit: malformed".to_string())?;
        json!({"event": "RelayedDeposit", "owner": e.owner.to_string(), "pool": e.pool.to_string(), "assetId": e.assetId, "amount": e.amount.to_string(), "fee": e.fee.to_string(), "relayer": e.relayer.to_string(), "nonce": e.nonce.to_string(), "commitment": w(e.commitment)})
    } else {
        return Ok(None);
    }))
}

// ------------------------------------------------------------------ decoding

fn hex_in(s: &str) -> Res<Vec<u8>> {
    bytes(s, "answer")
}

pub fn decode_word(ret: &str) -> Res<String> {
    Ok(sdk(state::decode_u256(&hex_in(ret)?))?.to_string())
}

pub fn decode_small(ret: &str, bits: usize) -> Res<u64> {
    sdk(state::decode_small(&hex_in(ret)?, bits))
}

pub fn decode_b256(ret: &str) -> Res<String> {
    Ok(sdk(state::decode_b256(&hex_in(ret)?))?.to_string())
}

pub fn decode_address(ret: &str) -> Res<String> {
    Ok(sdk(state::decode_address(&hex_in(ret)?))?.to_string())
}

pub fn decode_words(ret: &str) -> Res<Vec<String>> {
    let b = hex_in(ret)?;
    if b.is_empty() || b.len() % 32 != 0 {
        return Err(format!("answer: {} bytes is not a list of 32-byte words", b.len()));
    }
    Ok(b.chunks(32).map(hexs).collect())
}

pub fn keccak(data: &str) -> Res<String> {
    Ok(alloy_primitives::keccak256(bytes(data, "data")?).to_string())
}

pub fn decode_order(ret: &str, now: u64) -> Res<Value> {
    let o = sdk(state::decode_order(&hex_in(ret)?))?;
    Ok(json!({
        "locker": o.locker.to_string(), "taker": o.taker.to_string(), "expiry": o.expiry.to_string(), "cancelled": o.cancelled,
        "nextLeaf": o.next_leaf, "direction": o.direction, "agent": o.agent.to_string(), "minFill": o.min_fill.to_string(),
        "available": o.available.to_string(), "recvRoot": o.recv_root.to_string(), "phase": format!("{:?}", o.phase(now)),
    }))
}

pub fn decode_fill(ret: &str) -> Res<Value> {
    let f = sdk(state::decode_fill(&hex_in(ret)?))?;
    Ok(json!({
        "orderId": f.order_id.to_string(), "amount": f.amount.to_string(), "filler": f.filler.to_string(), "reserveTip": f.reserve_tip,
        "hPay": f.h_pay, "hProof": f.h_proof, "beneficiary": f.beneficiary.to_string(), "backstop": f.backstop.to_string(),
        "leafIndex": f.leaf_index, "status": format!("{:?}", f.status), "claimStatus": format!("{:?}", f.claim_status), "lane": f.lane,
        "checkpointId": f.checkpoint_id.to_string(), "postedAt": f.posted_at.to_string(), "challengedAt": f.challenged_at.to_string(),
        "challenger": f.challenger.to_string(), "challengerCommitted": f.challenger_committed, "leafSent": f.leaf_sent,
        "paymentTag": f.payment_tag.to_string(), "dataHash": f.data_hash.to_string(),
    }))
}

fn order_json(o: &Order) -> Value {
    json!({
        "direction": o.direction, "locker": o.locker.to_string(), "taker": o.taker.to_string(), "amount": o.amount.to_string(),
        "minFill": o.min_fill.to_string(), "recvRoot": o.recv_root.to_string(), "expiry": o.expiry.to_string(),
        "nonce": o.nonce.to_string(), "agent": o.agent.to_string(),
    })
}

/// One log (`topics`, `data` as `0x` hex): `{"event": name, …fields}`, or `None` for a topic the
/// SDK does not decode. A known topic that does not decode is an error.
pub fn decode_log(topics: &[String], data: &str) -> Res<Option<Value>> {
    let topics = topics.iter().map(|t| b32(t, "topic")).collect::<Res<Vec<_>>>()?;
    let Some(e) = sdk(state::decode_log(&topics, &bytes(data, "data")?))? else { return Ok(None) };
    let (name, mut v): (&str, Value) = match e {
        Event::OrderOpened { order_id, order } => ("OrderOpened", json!({"orderId": order_id.to_string(), "order": order_json(&order)})),
        Event::OrderCancelled { order_id, returned } => ("OrderCancelled", json!({"orderId": order_id.to_string(), "returned": returned.to_string()})),
        Event::OrderPremium { order_id, start_bps, end_bps, duration, locker_pays } => ("OrderPremium", json!({"orderId": order_id.to_string(), "startBps": start_bps, "endBps": end_bps, "duration": duration, "lockerPays": locker_pays})),
        Event::FillReserved { fill_id, order_id, filler, beneficiary, amount, leaf_index, h_pay, h_proof } => (
            "FillReserved",
            json!({"fillId": fill_id.to_string(), "orderId": order_id.to_string(), "filler": filler.to_string(), "beneficiary": beneficiary.to_string(), "amount": amount.to_string(), "leafIndex": leaf_index, "hPay": h_pay, "hProof": h_proof}),
        ),
        Event::LeafSent { fill_id } => ("LeafSent", json!({"fillId": fill_id.to_string()})),
        Event::ReleasedUnserved { fill_id, by } => ("ReleasedUnserved", json!({"fillId": fill_id.to_string(), "by": by.to_string()})),
        Event::ClaimPosted { fill_id, checkpoint_id, lane, payment_tag, data } => {
            ("ClaimPosted", json!({"fillId": fill_id.to_string(), "checkpointId": checkpoint_id.to_string(), "lane": lane, "paymentTag": payment_tag.to_string(), "data": hexs(&data)}))
        }
        Event::ClaimChallenged { fill_id, challenger } => ("ClaimChallenged", json!({"fillId": fill_id.to_string(), "challenger": challenger.to_string()})),
        Event::ClaimProven { fill_id, responder } => ("ClaimProven", json!({"fillId": fill_id.to_string(), "responder": responder.to_string()})),
        Event::ClaimSlashed { fill_id, challenger } => ("ClaimSlashed", json!({"fillId": fill_id.to_string(), "challenger": challenger.to_string()})),
        Event::ClaimVoided { fill_id, settled_fill } => ("ClaimVoided", json!({"fillId": fill_id.to_string(), "settledFill": settled_fill.to_string()})),
        Event::ClaimDropped { fill_id, checkpoint_id } => ("ClaimDropped", json!({"fillId": fill_id.to_string(), "checkpointId": checkpoint_id.to_string()})),
        Event::FillSettled { fill_id, to_holder } => ("FillSettled", json!({"fillId": fill_id.to_string(), "toHolder": to_holder.to_string()})),
        Event::FillReleased { fill_id, slashed } => ("FillReleased", json!({"fillId": fill_id.to_string(), "slashed": slashed})),
        Event::FillFronted { fill_id, fronter } => ("FillFronted", json!({"fillId": fill_id.to_string(), "fronter": fronter.to_string()})),
        Event::FallbackClaimed { fill_id, executor } => ("FallbackClaimed", json!({"fillId": fill_id.to_string(), "executor": executor.to_string()})),
        Event::IntentExecuted { signer, executor, nonce, fee } => ("IntentExecuted", json!({"signer": signer.to_string(), "executor": executor.to_string(), "nonce": nonce.to_string(), "fee": fee.to_string()})),
        Event::NoncesInvalidated { owner, word_pos, mask } => ("NoncesInvalidated", json!({"owner": owner.to_string(), "wordPos": word_pos.to_string(), "mask": mask.to_string()})),
        Event::Withdrawn { from, to, eth, zzec } => ("Withdrawn", json!({"from": from.to_string(), "to": to.to_string(), "eth": eth.to_string(), "zzec": zzec.to_string()})),
        Event::Transfer { from, to, value } => ("Transfer", json!({"from": from.to_string(), "to": to.to_string(), "value": value.to_string()})),
        Event::Approval { owner, spender, value } => ("Approval", json!({"owner": owner.to_string(), "spender": spender.to_string(), "value": value.to_string()})),
        _ => return Ok(None),
    };
    v.as_object_mut().expect("an object").insert("event".into(), json!(name));
    Ok(Some(v))
}

// ------------------------------------------------------------------ fees, nonces, Lane T, the registry

/// The executor's default price model (the worker's): its want, its rung, and the `maxFee` to
/// sign for `gas` at `wei_per_gas`, capped at `cap` (`None`: no executor would take it).
pub fn fee_quote(gas: u64, wei_per_gas: &str, share_bps: u16, cap: &str) -> Res<Value> {
    let price: u128 = uint(wei_per_gas, "weiPerGas")?.try_into().map_err(|_| "weiPerGas: out of range")?;
    let cap: u128 = uint(cap, "cap")?.saturating_to();
    let m = FeeModel::DEFAULT;
    let max_fee = fee::suggest_max_fee(&m, gas, price, share_bps, fee::MAX_FEE_HEADROOM_BPS, cap);
    Ok(json!({"want": m.want(gas, price, share_bps).to_string(), "rung": m.rung(), "maxFee": max_fee.map(|f| f.to_string())}))
}

/// The escrow's L1 fee cap for `gas` at `wei_per_gas` and `rung` (`feeCapFor`).
pub fn fee_cap(gas: u64, wei_per_gas: &str, rung: u8, share_bps: u16) -> Res<String> {
    let price: u128 = uint(wei_per_gas, "weiPerGas")?.try_into().map_err(|_| "weiPerGas: out of range")?;
    Ok(fee::fee_cap(gas, price, rung, share_bps).to_string())
}

/// The rung a price of `zat_per_eth` signs.
pub fn rung_for(zat_per_eth: &str) -> Res<u8> {
    Ok(fee::rung_for(uint(zat_per_eth, "zatPerEth")?.saturating_to()))
}

pub fn fee_gas() -> Value {
    use fee::gas::*;
    json!({"open": OPEN, "withdraw": WITHDRAW, "reserve": RESERVE, "claim": CLAIM, "finalize": FINALIZE, "reserveAll": RESERVE_ALL, "claimAll": CLAIM_ALL})
}

pub fn pick_nonce(word_pos: &str, word: &str, pending: &[String]) -> Res<Option<String>> {
    let pending = pending.iter().map(|p| uint(p, "pending")).collect::<Res<Vec<_>>>()?;
    Ok(nonce::pick(uint(word_pos, "wordPos")?, uint(word, "word")?, &pending).map(|n| n.to_string()))
}

pub fn invalidate_masks(nonces: &[String]) -> Res<Value> {
    let n = nonces.iter().map(|p| uint(p, "nonce")).collect::<Res<Vec<_>>>()?;
    Ok(Value::Array(nonce::invalidate_masks(&n).into_iter().map(|(w, m)| json!({"wordPos": w.to_string(), "mask": m.to_string()})).collect()))
}

/// The `recvRoot` of 256 Lane T receivers at one t-address (`ReceiverTree::one_address`).
pub fn lane_t_root(taddr: &str, order_salt: &str) -> Res<String> {
    Ok(sdk(ReceiverTree::one_address(taddr, b32(order_salt, "orderSalt")?))?.root().to_string())
}

pub fn ticket(claim: &str, salt: &str) -> Res<Value> {
    let (c, s) = (address(claim, "claimAddress")?, b32(salt, "salt")?);
    Ok(json!({"line": registry::ticket_line(c, s), "commitment": registry::commitment(c, s).to_string()}))
}

pub fn parse_ticket(line: &str) -> Res<Value> {
    let (c, s) = sdk(registry::parse_ticket(line))?;
    Ok(json!({"claimAddress": c.to_string(), "salt": s.to_string(), "commitment": registry::commitment(c, s).to_string()}))
}

pub fn recover(digest: &str, sig: &str) -> Res<String> {
    Ok(sdk(wallet_signature(sig)?.recover(b32(digest, "digest")?))?.to_string())
}

pub fn domain_separators(chain: u64, escrow: &str) -> Res<Value> {
    let d = Deployment::new(chain, address(escrow, "escrow")?);
    Ok(json!({"escrow": d.domain_separator().to_string()}))
}

pub fn order_id(chain: u64, escrow: &str, o: &Value) -> Res<String> {
    Ok(Deployment::new(chain, address(escrow, "escrow")?).order_id(&order(o)?).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setb() -> Value {
        parse_json(include_str!("../../p00r-sdk/tests/vectors/setb-v1.json")).unwrap()
    }

    fn live() -> Value {
        parse_json(include_str!("../../p00r-sdk/tests/vectors/live-escrow-v1.json")).unwrap()
    }

    const PRIMARY: [(&str, &str); 8] = [
        ("open", "OpenIntent"),
        ("reserve", "ReserveIntent"),
        ("withdraw", "WithdrawIntent"),
        ("claim", "ClaimIntent"),
        ("front", "Front"),
        ("releaseUnserved", "ReleaseUnserved"),
        ("permitTestToken", "Permit"),
        ("register", "Register"),
    ];

    #[test]
    fn typed_data_round_trips_the_python_documents() {
        let v = setb();
        for (k, primary) in PRIMARY {
            let doc = &v["typedData"][k];
            assert_eq!(doc["primaryType"], primary);
            let out = parse_json(&signed(primary, doc).unwrap().typed_data()).unwrap();
            assert_eq!(&out, doc, "{k}");
        }
    }

    #[test]
    fn the_gate_visitor_reproduces_the_accepted_envelopes() {
        let l = live();
        let key = Signer::from_bytes(&alloy_primitives::keccak256("p00rtal c1a gate visitor (local testing only)").0).unwrap();
        assert_eq!(key.address().to_string(), l["visitor"].as_str().unwrap());
        let (chain, escrow) = (l["chainId"].as_u64().unwrap(), l["escrow"].as_str().unwrap());
        for k in ["open", "reserve", "withdraw", "claim"] {
            let env = &l[k]["envelope"];
            let text = env.to_string();
            let deadline: u64 = env["intent"]["deadline"].as_str().unwrap().parse().unwrap();
            let checked = verify_envelope(&text, chain, escrow, deadline).unwrap();
            let e = Envelope::from_json(&text).unwrap();
            // Rebuild the request from the envelope and sign it again: RFC 6979 gives the bytes the escrow accepted.
            let primary = match k { "open" => "OpenIntent", "reserve" => "ReserveIntent", "withdraw" => "WithdrawIntent", _ => "ClaimIntent" };
            let doc = parse_json(&e.typed_data()).unwrap();
            let mut req = json!({"domain": doc["domain"], "message": doc["message"]});
            if k == "claim" {
                req["data"] = env["data"].clone();
            }
            let again = sign_envelope(&key, primary, &req).unwrap();
            assert_eq!(parse_json(&again).unwrap(), *env, "{k}");
            assert_eq!(checked["envelope"].as_str().unwrap(), again);
            // The wallet path: the same signature given from outside.
            let via_wallet = envelope_from_signature(primary, &req, key.address().to_string().as_str(), env["sig"].as_str().unwrap()).unwrap();
            assert_eq!(via_wallet, again);
            // v as 0/1, as some wallets return it.
            let mut sig = bytes(env["sig"].as_str().unwrap(), "sig").unwrap();
            sig[64] -= 27;
            assert_eq!(envelope_from_signature(primary, &req, &key.address().to_string(), &hexs(&sig)).unwrap(), again);
            // Another signer's signature is refused.
            let other = Signer::from_bytes(&[7u8; 32]).unwrap();
            let bad = other.sign_digest(e.digest()).unwrap();
            assert!(envelope_from_signature(primary, &req, &key.address().to_string(), &bad.to_hex()).is_err());
        }
    }

    #[test]
    fn domains_of_another_version_are_refused() {
        let mut doc = setb()["typedData"]["reserve"].clone();
        doc["domain"]["version"] = json!("0.0.10");
        assert!(signed("ReserveIntent", &doc).is_err());
        assert!(signed("Nope", &setb()["typedData"]["reserve"]).is_err());
    }

    #[test]
    fn calldata_and_logs() {
        let l = live();
        let env = l["reserve"]["envelope"].to_string();
        let cd = submit(&env, "1", Some(1_000)).unwrap();
        assert_eq!(&cd[..10], &format!("0x{}", hex::encode(IEscrow::reserveWithSigCall::SELECTOR)));
        assert!(submit(&env, "1", None).is_err());
        assert!(call("fillBond", &json!({})).is_ok());
        assert!(call("nope", &json!({})).is_err());
        let ex = IEscrow::IntentExecuted { signer: Address::repeat_byte(1), executor: Address::repeat_byte(2), nonce: U256::from(3), fee: U256::from(4) };
        let log = alloy_sol_types::SolEvent::encode_log_data(&ex);
        let topics: Vec<String> = log.topics().iter().map(|t| t.to_string()).collect();
        let v = decode_log(&topics, &hexs(&log.data)).unwrap().unwrap();
        assert_eq!(v["event"], "IntentExecuted");
        assert_eq!(v["fee"], "4");
        assert_eq!(decode_log(&[B256::repeat_byte(9).to_string()], "0x").unwrap(), None);
    }

    #[test]
    fn fees_match_the_vectors() {
        let v = setb();
        for row in v["fees"]["suggest"].as_array().unwrap() {
            let r = row.as_array().unwrap();
            let q = fee_quote(r[0].as_u64().unwrap(), &r[1].to_string(), r[2].as_u64().unwrap() as u16, r[3].as_str().unwrap()).unwrap();
            assert_eq!(q["maxFee"], r[4], "{row}");
        }
    }

    #[test]
    fn ticket_round_trip() {
        let t = &setb()["ticket"];
        let out = ticket(t["claim"].as_str().unwrap(), t["salt"].as_str().unwrap()).unwrap();
        assert_eq!(out["line"], t["line"]);
        assert_eq!(parse_ticket(t["line"].as_str().unwrap()).unwrap()["commitment"], out["commitment"]);
    }

    /// The tester badge: the request the web app builds gives the SDK's digest, and the typed
    /// data round-trips; another domain name is refused.
    #[test]
    fn badge_typed_data() {
        let c = "0x7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e";
        let fb = format!("0x{}", "ab".repeat(32));
        let req = parse_json(&format!(r#"{{"domain":{{"chainId":84532,"verifyingContract":"{c}"}},"message":{{"recipient":"0x1111111111111111111111111111111111111111","feedbackHash":"{fb}","referrer":"3","deadline":"1800000000","nonce":"7"}}}}"#)).unwrap();
        let s = signed("Badge", &req).unwrap();
        let want = BadgeContract::new(84532, address(c, "c").unwrap()).badge_digest(Address::repeat_byte(0x11), b32(&fb, "fb").unwrap(), U256::from(3), 1_800_000_000, 7);
        assert_eq!(s.digest(), want);
        let doc = parse_json(&s.typed_data()).unwrap();
        assert_eq!(doc["primaryType"], "Badge");
        assert_eq!(doc["domain"]["name"], "p00rtal-tester-badge");
        assert_eq!(signed("Badge", &doc).unwrap().digest(), want);
        let mut other = req.clone();
        other["domain"]["name"] = serde_json::json!("p00rtal-tester-registry");
        assert!(signed("Badge", &other).is_err());
    }

    /// The p00l key registry: the request the web app builds gives the SDK's digest, and the
    /// typed data round-trips; another domain name is refused.
    #[test]
    fn p00l_key_typed_data() {
        let c = "0x7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e";
        let (pk, kpk, eh) = (format!("0x{}", "01".repeat(32)), format!("0x{}", "02".repeat(32)), format!("0x{}", "03".repeat(32)));
        let req = parse_json(&format!(r#"{{"domain":{{"chainId":84532,"verifyingContract":"{c}"}},"message":{{"owner":"0x1111111111111111111111111111111111111111","pk":"{pk}","kpk":"{kpk}","ekHash":"{eh}","nonce":"1","deadline":"1800000000"}}}}"#)).unwrap();
        let s = signed("P00lKey", &req).unwrap();
        let want = KeyRegistry::new(84532, address(c, "c").unwrap()).p00l_key_digest(Address::repeat_byte(0x11), B256::repeat_byte(1), B256::repeat_byte(2), B256::repeat_byte(3), 1, 1_800_000_000);
        assert_eq!(s.digest(), want);
        let doc = parse_json(&s.typed_data()).unwrap();
        assert_eq!(doc["primaryType"], "P00lKey");
        assert_eq!(doc["domain"]["name"], "p00rtal-p00l-key-registry");
        assert_eq!(signed("P00lKey", &doc).unwrap().digest(), want);
        let mut other = req.clone();
        other["domain"]["name"] = serde_json::json!("p00rtal-tester-badge");
        assert!(signed("P00lKey", &other).is_err());
    }

    /// p00rnames: the request the web app builds (the executor body's own `message`: the label as
    /// text, zcashShielded and resolverRef as hex) gives names-v1.json's digest (made in Python
    /// from the registry's source), its typed data round-trips through the labelhash form a wallet
    /// shows, and the key of the vectors signs the same bytes; another domain name is refused.
    #[test]
    fn names_typed_data_are_the_vectors() {
        let f: Value = serde_json::from_str(include_str!("../../p00r-sdk/tests/vectors/names-v1.json")).unwrap();
        let owner = Signer::from_slice(&bytes(f["ownerSecret"].as_str().unwrap(), "k").unwrap()).unwrap();
        let ens = Signer::from_slice(&bytes(f["ensSecret"].as_str().unwrap(), "k").unwrap()).unwrap();
        for it in f["items"].as_array().unwrap() {
            let (case, primary) = (it["case"].as_str().unwrap(), it["primaryType"].as_str().unwrap());
            let s = signed(primary, &it["request"]).unwrap();
            assert_eq!(s.digest().to_string(), it["digest"].as_str().unwrap(), "{case}");
            let doc = parse_json(&s.typed_data()).unwrap();
            assert_eq!(doc, it["typedData"], "{case}");
            assert_eq!(signed(primary, &doc).unwrap().digest(), s.digest(), "{case}: the wallet's form");
            let key = if it["signer"] == f["ensHolder"] { &ens } else { &owner };
            assert_eq!(key.sign_digest(s.digest()).unwrap().to_hex(), it["sig"].as_str().unwrap(), "{case}");
            let mut other = it["request"].clone();
            other["domain"]["name"] = serde_json::json!("p00rtal-p00l-key-registry");
            assert!(signed(primary, &other).is_err(), "{case}");
        }
        for (label, want) in f["labels"]["ok"].as_object().unwrap() {
            assert_eq!(names_labelhash(label).unwrap().to_string(), want.as_str().unwrap());
        }
        for label in f["labels"]["refused"].as_array().unwrap() {
            assert!(names_labelhash(label.as_str().unwrap()).is_err());
        }
        // A claim whose message carries both extHash and the fields is refused, not guessed.
        let mut both = f["items"][0]["request"].clone();
        both["message"]["extHash"] = serde_json::json!(format!("0x{}", "00".repeat(32)));
        assert!(signed("Claim", &both).is_err());
    }
}
