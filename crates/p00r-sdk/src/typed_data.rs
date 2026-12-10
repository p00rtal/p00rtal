//! Typed-data JSON for `eth_signTypedData_v4`: what a browser or hardware wallet that holds its
//! own key signs, for every digest in [`crate::eip712`].
//!
//! The `types` are generated from the same struct definitions the digests hash
//! ([`crate::eip712::typed`]), so the JSON and the digest cannot drift apart; the tests rebuild the
//! EIP-712 type string from the JSON and compare it with the contracts' source, and the live gate
//! has a wallet (anvil's `eth_signTypedData_v4`) sign the JSON and recovers the signer from the
//! SDK's digest.
//!
//! Values: addresses with their EIP-55 checksum, `bytes32` as lowercase hex, `uint8` to `uint32`
//! as JSON numbers, `uint64` and `uint256` as decimal strings (a JavaScript number is exact only
//! below 2^53), the domain's `chainId` as a number. Keys are in the type's field order.
//!
//! The signature a wallet returns goes back through [`crate::key::Signature::from_bytes`] and is
//! checked with [`crate::key::Signature::verify`] against the SDK's digest before anything is
//! sent: a wallet that signed something else is caught there.

use crate::eip712::{BADGE_NAME, BADGE_VERSION, BadgeContract, DEPOSIT_RELAY_NAME, DEPOSIT_RELAY_VERSION, DepositRelay, SignedDeposit, Deployment, ESCROW_NAME, ESCROW_VERSION, KEYREG_NAME, KEYREG_VERSION, KeyRegistry, PERMIT_VERSION, Permit, REGISTRY_NAME, REGISTRY_VERSION, Registry, Token, typed};
use crate::envelope::{Action, Envelope};
use crate::order::{ClaimIntent, FrontAuth, Intent, Order, PremiumSchedule, ReserveIntent, WithdrawIntent};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use alloy_primitives::{Address, B256, U256, hex};
use alloy_sol_types::SolStruct;

/// JSON string escaping for the few free-text values (a token's name).
fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The `types` member: `EIP712Domain` and every struct of `encode_type`
/// (`Primary(type name,…)Dep(…)…`), each field as `{"name":…,"type":…}`.
fn types_json(encode_type: &str) -> String {
    let mut groups: Vec<String> = alloc::vec![String::from(
        r#""EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}]"#
    )];
    let mut rest = encode_type;
    while let Some(open) = rest.find('(') {
        let name = &rest[..open];
        let close = open + rest[open..].find(')').expect("a closed type");
        let fields: Vec<String> = rest[open + 1..close]
            .split(',')
            .filter(|f| !f.is_empty())
            .map(|f| {
                let (ty, n) = f.split_once(' ').expect("type and name");
                format!(r#"{{"name":"{n}","type":"{ty}"}}"#)
            })
            .collect();
        groups.push(format!(r#""{name}":[{}]"#, fields.join(",")));
        rest = &rest[close + 1..];
    }
    format!("{{{}}}", groups.join(","))
}

fn document<T: SolStruct>(name: &str, version: &str, chain_id: u64, contract: Address, message: String) -> String {
    format!(
        r#"{{"types":{},"primaryType":"{}","domain":{{"name":{},"version":{},"chainId":{},"verifyingContract":"{}"}},"message":{}}}"#,
        types_json(&T::eip712_encode_type()),
        T::NAME,
        json_str(name),
        json_str(version),
        chain_id,
        contract,
        message
    )
}

/// A message object, its keys in the order written.
struct Msg(Vec<String>);

impl Msg {
    fn new() -> Self {
        Self(Vec::new())
    }
    fn raw(mut self, k: &str, v: String) -> Self {
        self.0.push(format!(r#""{k}":{v}"#));
        self
    }
    fn addr(self, k: &str, a: Address) -> Self {
        self.raw(k, format!(r#""{a}""#))
    }
    fn b32(self, k: &str, b: B256) -> Self {
        self.raw(k, format!(r#""{}""#, hex::encode_prefixed(b)))
    }
    fn small(self, k: &str, v: u32) -> Self {
        self.raw(k, format!("{v}"))
    }
    fn big(self, k: &str, v: U256) -> Self {
        self.raw(k, format!(r#""{v}""#))
    }
    fn done(self) -> String {
        format!("{{{}}}", self.0.join(","))
    }
}

fn order_msg(o: &Order) -> String {
    Msg::new()
        .small("direction", o.direction as u32)
        .addr("locker", o.locker)
        .addr("taker", o.taker)
        .big("amount", o.amount)
        .big("minFill", o.min_fill)
        .b32("recvRoot", o.recv_root)
        .big("expiry", U256::from(o.expiry))
        .big("nonce", o.nonce)
        .addr("agent", o.agent)
        .done()
}

fn with_intent(m: Msg, i: &Intent) -> Msg {
    m.big("maxFee", i.max_fee)
        .addr("executor", i.executor)
        .big("nonce", i.nonce)
        .big("deadline", i.deadline)
        .big("openAfter", U256::from(i.open_after))
        .addr("integrator", i.integrator)
        .small("integratorBps", i.integrator_bps as u32)
        .small("ethZatRung", i.eth_zat_rung as u32)
}

impl Deployment {
    fn doc<T: SolStruct>(&self, message: String) -> String {
        document::<T>(ESCROW_NAME, ESCROW_VERSION, self.chain_id, self.escrow, message)
    }

    /// The typed data of [`Deployment::open_digest`].
    pub fn open_typed_data(&self, o: &Order, p: &PremiumSchedule, i: &Intent) -> String {
        let premium = Msg::new().small("startBps", p.start_bps as u32).small("endBps", p.end_bps as u32).small("duration", p.duration).done();
        self.doc::<typed::OpenIntent>(with_intent(Msg::new().raw("order", order_msg(o)).raw("premium", premium), i).done())
    }

    /// The typed data of [`Deployment::reserve_digest`].
    pub fn reserve_typed_data(&self, r: &ReserveIntent, i: &Intent) -> String {
        let m = Msg::new().b32("orderId", r.order_id).big("amount", r.amount).addr("beneficiary", r.beneficiary).small("premiumBps", r.premium_bps as u32);
        self.doc::<typed::ReserveIntent>(with_intent(m, i).done())
    }

    /// The typed data of [`Deployment::withdraw_digest`].
    pub fn withdraw_typed_data(&self, w: &WithdrawIntent, i: &Intent) -> String {
        let m = Msg::new().addr("owner", w.owner).addr("to", w.to).big("amount", w.amount);
        self.doc::<typed::WithdrawIntent>(with_intent(m, i).done())
    }

    /// The typed data of [`Deployment::claim_digest`].
    pub fn claim_typed_data(&self, c: &ClaimIntent, i: &Intent) -> String {
        let m = Msg::new().big("fillId", c.fill_id).big("checkpointId", U256::from(c.checkpoint_id)).small("lane", c.lane as u32).b32("paymentTag", c.payment_tag).b32("dataHash", c.data_hash);
        self.doc::<typed::ClaimIntent>(with_intent(m, i).done())
    }

    /// The typed data of [`Deployment::front_digest`].
    pub fn front_typed_data(&self, a: &FrontAuth, holder: Address) -> String {
        let m = Msg::new().big("fillId", a.fill_id).addr("holder", holder).addr("fronter", a.fronter).addr("asset", a.asset).big("minOut", a.min_out).big("nonce", a.nonce).big("deadline", a.deadline);
        self.doc::<typed::Front>(m.done())
    }

    /// The typed data of [`Deployment::release_unserved_digest`].
    pub fn release_unserved_typed_data(&self, fill_id: U256, nonce: U256, deadline: U256) -> String {
        self.doc::<typed::ReleaseUnserved>(Msg::new().big("fillId", fill_id).big("nonce", nonce).big("deadline", deadline).done())
    }

    /// The typed data of `action` under `intent`: what an envelope's signer signs.
    pub fn intent_typed_data(&self, action: &Action, intent: &Intent) -> String {
        match action {
            Action::Open { order, premium } => self.open_typed_data(order, premium, intent),
            Action::Reserve(r) => self.reserve_typed_data(r, intent),
            Action::Withdraw(w) => self.withdraw_typed_data(w, intent),
            Action::Claim { claim, .. } => self.claim_typed_data(claim, intent),
        }
    }
}

impl Envelope {
    /// The typed data this envelope's signature is over.
    pub fn typed_data(&self) -> String {
        self.deployment().intent_typed_data(&self.action, &self.intent)
    }
}

impl Token {
    /// The typed data of [`Token::permit_digest`].
    pub fn permit_typed_data(&self, p: &Permit) -> String {
        let m = Msg::new().addr("owner", p.owner).addr("spender", p.spender).big("value", p.value).big("nonce", p.nonce).big("deadline", p.deadline);
        document::<typed::Permit>(&self.name, PERMIT_VERSION, self.chain_id, self.address, m.done())
    }
}

impl DepositRelay {
    /// The typed data of [`DepositRelay::deposit_digest`] (`ciphertext` is hashed into it).
    pub fn deposit_typed_data(&self, d: &SignedDeposit, ciphertext: &[u8]) -> String {
        let m = Msg::new()
            .addr("owner", d.owner)
            .addr("pool", d.pool)
            .small("assetId", d.asset_id)
            .big("amount", U256::from(d.amount))
            .big("fee", U256::from(d.fee))
            .big("p", d.p)
            .b32("ciphertext", alloy_primitives::keccak256(ciphertext))
            .addr("executor", d.executor)
            .big("nonce", d.nonce)
            .big("deadline", U256::from(d.deadline));
        document::<typed::Deposit>(DEPOSIT_RELAY_NAME, DEPOSIT_RELAY_VERSION, self.chain_id, self.address, m.done())
    }
}

impl Registry {
    /// The typed data of [`Registry::register_digest`].
    pub fn register_typed_data(&self, worker_key: Address, claim_commitment: B256, nonce: u64, deadline: u64) -> String {
        let m = Msg::new().addr("workerKey", worker_key).b32("claimCommitment", claim_commitment).big("nonce", U256::from(nonce)).big("deadline", U256::from(deadline));
        document::<typed::Register>(REGISTRY_NAME, REGISTRY_VERSION, self.chain_id, self.address, m.done())
    }
}

impl BadgeContract {
    /// The typed data of [`BadgeContract::badge_digest`].
    pub fn badge_typed_data(&self, recipient: Address, feedback_hash: B256, referrer: U256, deadline: u64, nonce: u64) -> String {
        let m = Msg::new().addr("recipient", recipient).b32("feedbackHash", feedback_hash).big("referrer", referrer).big("deadline", U256::from(deadline)).big("nonce", U256::from(nonce));
        document::<typed::Badge>(BADGE_NAME, BADGE_VERSION, self.chain_id, self.address, m.done())
    }
}

impl KeyRegistry {
    /// The typed data of [`KeyRegistry::p00l_key_digest`].
    pub fn p00l_key_typed_data(&self, owner: Address, pk: B256, kpk: B256, ek_hash: B256, nonce: u64, deadline: u64) -> String {
        let m = Msg::new().addr("owner", owner).b32("pk", pk).b32("kpk", kpk).b32("ekHash", ek_hash).big("nonce", U256::from(nonce)).big("deadline", U256::from(deadline));
        document::<typed::P00lKey>(KEYREG_NAME, KEYREG_VERSION, self.chain_id, self.address, m.done())
    }
}

/// p00rnames (`P00rNameRegistry`): what the owner key signs, and the `Sunrise` an ENS holder's own
/// wallet signs. `label` is the labelhash, as the registry hashes it.
impl crate::names::Names {
    fn doc<T: SolStruct>(&self, message: String) -> String {
        document::<T>(crate::names::NAMES_NAME, crate::names::NAMES_VERSION, self.chain_id, self.address, message)
    }

    /// The typed data of [`crate::names::Names::claim_digest`].
    #[allow(clippy::too_many_arguments)]
    pub fn claim_typed_data(&self, label: B256, owner: Address, p00l_addr_hash: B256, ext_hash: B256, evm_opt_in: Address, nonce: u32, deadline: u64) -> String {
        let m = Msg::new().b32("label", label).addr("owner", owner).b32("p00lAddrHash", p00l_addr_hash).b32("extHash", ext_hash).addr("evmOptIn", evm_opt_in).small("nonce", nonce).big("deadline", U256::from(deadline));
        self.doc::<crate::names::typed::Claim>(m.done())
    }

    /// The typed data of [`crate::names::Names::update_digest`].
    #[allow(clippy::too_many_arguments)]
    pub fn update_typed_data(&self, label: B256, p00l_addr_hash: B256, ext_hash: B256, evm_opt_in: Address, generation: u32, nonce: u32, deadline: u64) -> String {
        let m = Msg::new().b32("label", label).b32("p00lAddrHash", p00l_addr_hash).b32("extHash", ext_hash).addr("evmOptIn", evm_opt_in).small("generation", generation).small("nonce", nonce).big("deadline", U256::from(deadline));
        self.doc::<crate::names::typed::Update>(m.done())
    }

    /// The typed data of [`crate::names::Names::renew_digest`].
    pub fn renew_typed_data(&self, label: B256, generation: u32, nonce: u32, deadline: u64) -> String {
        self.doc::<crate::names::typed::Renew>(Msg::new().b32("label", label).small("generation", generation).small("nonce", nonce).big("deadline", U256::from(deadline)).done())
    }

    /// The typed data of [`crate::names::Names::transfer_digest`].
    pub fn transfer_typed_data(&self, label: B256, new_owner: Address, generation: u32, nonce: u32, deadline: u64) -> String {
        let m = Msg::new().b32("label", label).addr("newOwner", new_owner).small("generation", generation).small("nonce", nonce).big("deadline", U256::from(deadline));
        self.doc::<crate::names::typed::Transfer>(m.done())
    }

    /// The typed data of [`crate::names::Names::release_digest`].
    pub fn release_typed_data(&self, label: B256, generation: u32, nonce: u32, deadline: u64) -> String {
        self.doc::<crate::names::typed::Release>(Msg::new().b32("label", label).small("generation", generation).small("nonce", nonce).big("deadline", U256::from(deadline)).done())
    }

    /// The typed data of [`crate::names::Names::sunrise_digest`]: what the owner of `label.eth`
    /// signs in their own wallet.
    pub fn sunrise_typed_data(&self, label: B256, owner: Address, nonce: u32, deadline: u64) -> String {
        self.doc::<crate::names::typed::Sunrise>(Msg::new().b32("label", label).addr("owner", owner).small("nonce", nonce).big("deadline", U256::from(deadline)).done())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn types_follow_the_encode_type() {
        let t = types_json("A(uint8 x,B b)B(address y)");
        assert!(t.ends_with(r#""A":[{"name":"x","type":"uint8"},{"name":"b","type":"B"}],"B":[{"name":"y","type":"address"}]}"#), "{t}");
        assert_eq!(json_str("a\"b\\c\n"), r#""a\"b\\c\u000a""#);
    }
}
