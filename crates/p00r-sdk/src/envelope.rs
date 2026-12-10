//! A signed intent as it travels from its signer to an executor: JSON, format version 2 (the
//! format of the worker's `src/intents.rs`, so the worker's executor reads what the SDK writes
//! and the SDK reads what the worker writes).
//!
//! ```text
//! {"chain":84532,"escrow":"0x…","intent":{"deadline":"…","ethZatRung":99,"executor":"0x…",
//!  "integrator":"0x…","integratorBps":0,"maxFee":"…","nonce":"…","openAfter":0},
//!  "kind":"open","order":{…},"premium":{…},"sig":"0x…","signer":"0x…","v":2}
//! ```
//!
//! - **Writing** gives one canonical text: keys in alphabetical order, no spaces, `uint256` as
//!   decimal strings, small integers as numbers, addresses with their EIP-55 checksum, hashes and
//!   bytes as lowercase hex.
//! - **Reading** is strict (see `json.rs`): exact key sets, no duplicate keys, one spelling per
//!   value, a size limit. Key order and spaces are free, so the worker's files read.
//! - **Nothing in an envelope is trusted.** Reading checks the form only. [`Envelope::verify`]
//!   checks the deployment, the deadline, the contract's rules and the signature.

use crate::eip712::Deployment;
use crate::error::{Error, Result, malformed};
use crate::json::{self, Obj};
use crate::key::{DigestSigner, Signature};
use crate::order::{ClaimIntent, Intent, Order, PremiumSchedule, ReserveIntent, WithdrawIntent};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use alloy_primitives::{Address, B256, Bytes, hex, keccak256};

/// The envelope format this crate reads and writes.
pub const ENVELOPE_VERSION: u64 = 2;
/// The longest claim data an envelope may carry (a Lane P proof is about 5 kB).
pub const MAX_CLAIM_DATA: usize = 32 * 1024;
/// The longest envelope text read.
pub const MAX_ENVELOPE_JSON: usize = 2 * MAX_CLAIM_DATA + 4096;

/// What a signed intent asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// `openWithSig`: an exit. Signed by the order's locker.
    Open { order: Order, premium: PremiumSchedule },
    /// `reserveWithSig`: an entry through a sponsor. Signed by the beneficiary.
    Reserve(ReserveIntent),
    /// `withdrawZzecWithSig`. Signed by the credit's owner.
    Withdraw(WithdrawIntent),
    /// `claimWithSig`: the beneficiary's fallback claim, with the data `claim.data_hash` commits to.
    Claim { claim: ClaimIntent, data: Bytes },
}

impl Action {
    pub fn kind(&self) -> &'static str {
        match self {
            Action::Open { .. } => "open",
            Action::Reserve(_) => "reserve",
            Action::Withdraw(_) => "withdraw",
            Action::Claim { .. } => "claim",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub chain_id: u64,
    pub escrow: Address,
    pub signer: Address,
    pub action: Action,
    pub intent: Intent,
    pub sig: Signature,
}

impl Envelope {
    /// Signs `action` under `intent` for `deployment`. Refuses an action that names another
    /// signer (an order's locker, a reserve's beneficiary, a withdrawal's owner), and claim
    /// data that does not match its hash or is over the limit.
    pub fn sign(deployment: &Deployment, action: Action, intent: Intent, signer: &impl DigestSigner) -> Result<Self> {
        let me = signer.address();
        let named = match &action {
            Action::Open { order, .. } => order.locker,
            Action::Reserve(r) => r.beneficiary,
            Action::Withdraw(w) => w.owner,
            Action::Claim { .. } => me,
        };
        if named != me {
            return Err(Error::WrongSigner);
        }
        check_claim_data(&action)?;
        let digest = digest_of(deployment, &action, &intent);
        let sig = signer.sign_digest(digest)?;
        Ok(Self { chain_id: deployment.chain_id, escrow: deployment.escrow, signer: me, action, intent, sig })
    }

    /// The deployment the envelope names (not yet checked against the caller's).
    pub fn deployment(&self) -> Deployment {
        Deployment::new(self.chain_id, self.escrow)
    }

    /// The EIP-712 digest the signer signed.
    pub fn digest(&self) -> B256 {
        digest_of(&self.deployment(), &self.action, &self.intent)
    }

    /// The address the escrow checks the signature against.
    pub fn expected_signer(&self) -> Address {
        match &self.action {
            Action::Open { order, .. } => order.locker,
            Action::Reserve(r) => r.beneficiary,
            Action::Withdraw(w) => w.owner,
            // the fill's beneficiary: only the chain knows it; the envelope names it
            Action::Claim { .. } => self.signer,
        }
    }

    /// Everything that can be checked without the chain, at time `now`, for the deployment the
    /// caller means: the chain id and escrow are `expect`'s; the signer is the one the action
    /// names; the deadline has not passed; the integrator fee is within the cap; an order obeys
    /// the contract's stateless rules; claim data matches its hash; the signature is by the
    /// signer. Still for the caller, from the chain: the nonce is unused, balances and
    /// allowances, the order's state, and for a claim that the signer is the fill's beneficiary.
    pub fn verify(&self, expect: &Deployment, now: u64) -> Result<()> {
        if self.deployment() != *expect {
            return Err(Error::WrongDeployment);
        }
        if self.signer != self.expected_signer() {
            return Err(Error::WrongSigner);
        }
        self.intent.validate(now)?;
        if let Action::Open { order, .. } = &self.action {
            order.validate(now, self.escrow)?;
        }
        check_claim_data(&self.action)?;
        self.sig.verify(self.digest(), self.signer)
    }

    /// A stable name for the envelope: its kind and the first 8 bytes of its digest.
    pub fn file_name(&self) -> String {
        format!("{}-{}.json", self.action.kind(), hex::encode(&self.digest()[..8]))
    }

    /// The canonical text.
    pub fn to_json(&self) -> String {
        let i = &self.intent;
        let intent = format!(
            r#"{{"deadline":"{}","ethZatRung":{},"executor":"{}","integrator":"{}","integratorBps":{},"maxFee":"{}","nonce":"{}","openAfter":{}}}"#,
            i.deadline, i.eth_zat_rung, i.executor, i.integrator, i.integrator_bps, i.max_fee, i.nonce, i.open_after
        );
        let mut fields: Vec<(&str, String)> = vec![
            ("chain", format!("{}", self.chain_id)),
            ("escrow", format!(r#""{}""#, self.escrow)),
            ("intent", intent),
            ("kind", format!(r#""{}""#, self.action.kind())),
            ("sig", format!(r#""{}""#, self.sig.to_hex())),
            ("signer", format!(r#""{}""#, self.signer)),
            ("v", format!("{ENVELOPE_VERSION}")),
        ];
        match &self.action {
            Action::Open { order: o, premium: p } => {
                fields.push((
                    "order",
                    format!(
                        r#"{{"agent":"{}","amount":"{}","direction":{},"expiry":{},"locker":"{}","minFill":"{}","nonce":"{}","recvRoot":"{}","taker":"{}"}}"#,
                        o.agent,
                        o.amount,
                        o.direction,
                        o.expiry,
                        o.locker,
                        o.min_fill,
                        o.nonce,
                        hex::encode_prefixed(o.recv_root),
                        o.taker
                    ),
                ));
                fields.push(("premium", format!(r#"{{"duration":{},"endBps":{},"startBps":{}}}"#, p.duration, p.end_bps, p.start_bps)));
            }
            Action::Reserve(r) => fields.push(("reserve", format!(r#"{{"amount":"{}","beneficiary":"{}","orderId":"{}","premiumBps":{}}}"#, r.amount, r.beneficiary, hex::encode_prefixed(r.order_id), r.premium_bps))),
            Action::Withdraw(w) => fields.push(("withdraw", format!(r#"{{"amount":"{}","owner":"{}","to":"{}"}}"#, w.amount, w.owner, w.to))),
            Action::Claim { claim: c, data } => {
                fields.push((
                    "claim",
                    format!(r#"{{"checkpointId":{},"dataHash":"{}","fillId":"{}","lane":{},"paymentTag":"{}"}}"#, c.checkpoint_id, hex::encode_prefixed(c.data_hash), c.fill_id, c.lane, hex::encode_prefixed(c.payment_tag)),
                ));
                fields.push(("data", format!(r#""{}""#, hex::encode_prefixed(data))));
            }
        }
        fields.sort_by_key(|(k, _)| *k);
        let body: Vec<String> = fields.iter().map(|(k, v)| format!(r#""{k}":{v}"#)).collect();
        format!("{{{}}}", body.join(","))
    }

    /// Reads an envelope. The form is checked; the signature is **not**: call
    /// [`Envelope::verify`], or use [`Envelope::from_json_verified`].
    pub fn from_json(text: &str) -> Result<Self> {
        let mut top = json::parse(text, MAX_ENVELOPE_JSON)?;
        if top.num("v")? != ENVELOPE_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        const COMMON: [&str; 7] = ["v", "kind", "chain", "escrow", "signer", "intent", "sig"];
        let exactly = |top: &Obj, extra: &[&str]| top.exactly(&[&COMMON[..], extra].concat());
        let kind = String::from(top.str("kind")?);
        let action = match kind.as_str() {
            "open" => {
                exactly(&top, &["order", "premium"])?;
                let o = top.obj("order")?;
                o.exactly(&["direction", "locker", "taker", "amount", "minFill", "recvRoot", "expiry", "nonce", "agent"])?;
                let p = top.obj("premium")?;
                p.exactly(&["startBps", "endBps", "duration"])?;
                Action::Open {
                    order: Order { direction: o.small("direction")?, locker: o.address("locker")?, taker: o.address("taker")?, amount: o.u256("amount")?, min_fill: o.u256("minFill")?, recv_root: o.b256("recvRoot")?, expiry: o.num("expiry")?, nonce: o.u256("nonce")?, agent: o.address("agent")? },
                    premium: PremiumSchedule { start_bps: p.small("startBps")?, end_bps: p.small("endBps")?, duration: p.small("duration")? },
                }
            }
            "reserve" => {
                exactly(&top, &["reserve"])?;
                let r = top.obj("reserve")?;
                r.exactly(&["orderId", "amount", "beneficiary", "premiumBps"])?;
                Action::Reserve(ReserveIntent { order_id: r.b256("orderId")?, amount: r.u256("amount")?, beneficiary: r.address("beneficiary")?, premium_bps: r.small("premiumBps")? })
            }
            "withdraw" => {
                exactly(&top, &["withdraw"])?;
                let w = top.obj("withdraw")?;
                w.exactly(&["owner", "to", "amount"])?;
                Action::Withdraw(WithdrawIntent { owner: w.address("owner")?, to: w.address("to")?, amount: w.u256("amount")? })
            }
            "claim" => {
                exactly(&top, &["claim", "data"])?;
                let c = top.obj("claim")?;
                c.exactly(&["fillId", "checkpointId", "lane", "paymentTag", "dataHash"])?;
                Action::Claim {
                    claim: ClaimIntent { fill_id: c.u256("fillId")?, checkpoint_id: c.num("checkpointId")?, lane: c.small("lane")?, payment_tag: c.b256("paymentTag")?, data_hash: c.b256("dataHash")? },
                    data: top.bytes("data", MAX_CLAIM_DATA)?,
                }
            }
            _ => return malformed("kind", "not open, reserve, withdraw or claim"),
        };
        let i = top.obj("intent")?;
        i.exactly(&["maxFee", "executor", "nonce", "deadline", "openAfter", "integrator", "integratorBps", "ethZatRung"])?;
        let intent = Intent {
            max_fee: i.u256("maxFee")?,
            executor: i.address("executor")?,
            nonce: i.u256("nonce")?,
            deadline: i.u256("deadline")?,
            open_after: i.num("openAfter")?,
            integrator: i.address("integrator")?,
            integrator_bps: i.small("integratorBps")?,
            eth_zat_rung: i.small("ethZatRung")?,
        };
        let sig = Signature::from_bytes(&top.bytes("sig", 65)?)?;
        Ok(Self { chain_id: top.num("chain")?, escrow: top.address("escrow")?, signer: top.address("signer")?, action, intent, sig })
    }

    /// Reads and verifies in one step.
    pub fn from_json_verified(text: &str, expect: &Deployment, now: u64) -> Result<Self> {
        let e = Self::from_json(text)?;
        e.verify(expect, now)?;
        Ok(e)
    }
}

fn digest_of(d: &Deployment, action: &Action, i: &Intent) -> B256 {
    match action {
        Action::Open { order, premium } => d.open_digest(order, premium, i),
        Action::Reserve(r) => d.reserve_digest(r, i),
        Action::Withdraw(w) => d.withdraw_digest(w, i),
        Action::Claim { claim, .. } => d.claim_digest(claim, i),
    }
}

fn check_claim_data(action: &Action) -> Result<()> {
    if let Action::Claim { claim, data } = action {
        if data.len() > MAX_CLAIM_DATA {
            return Err(Error::TooLong { field: "data", max: MAX_CLAIM_DATA });
        }
        if keccak256(data) != claim.data_hash {
            return Err(Error::DataHashMismatch);
        }
    }
    Ok(())
}
