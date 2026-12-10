//! Escrow v0.11 signatures: front offers and the gasless intents (`contracts/README.md`, "Fast
//! fills" and "Gasless intents").
//!
//! - **EIP-712.** Domain `("p00rtal-escrow", "0.0.11", chainId, escrow)`; the type strings are the
//!   contract's (`P00rtalEscrowExt`, `_FRONT_TYPEHASH`), rebuilt here with alloy's `SolStruct`
//!   (the same encoding as `eth_signTypedData_v4`; `OpenIntent` nests `Order` and
//!   `PremiumSchedule`). v0.11's type freeze adds `Order.agent` and, to every intent, the envelope
//!   `openAfter, integrator, integratorBps, ethZatRung` (rotation, integrator fee, the L1 fee cap).
//! - **Envelopes.** A signed intent travels as JSON (`{v: 2, kind, chain, escrow, signer, …,
//!   intent: {maxFee, executor, nonce, deadline, openAfter, integrator, integratorBps, ethZatRung},
//!   sig}`): the user's worker writes it to the
//!   intent outbox (`INTENTS`, a directory; default `intents` next to STATE) and any executor
//!   picks it up. Executors re-derive the digest and recover the signer: nothing in the file is
//!   trusted.
//! - **Nonces.** Permit2-style bitmaps shared by fronts and intents (`nonceBitmap[signer][n >>
//!   8]`): `NonceBook` picks the lowest bit that is free on chain and not already issued
//!   locally (an unsubmitted offer or intent), and `invalidate_masks` turns nonces into the
//!   `invalidateNonces(word, mask)` calls that cancel them.
//! - **Fees.** No oracle: the executor converts its gas cost to zZEC at an operator-set price
//!   (`ZEC_PER_ETH`), adds `EXECUTOR_MARGIN_BPS`, grosses it up for the protocol's
//!   `premiumShareBps` cut of every intent fee, and refuses when `maxFee` doesn't cover it.
//! - **The L1 fee cap (A15).** Where the escrow has it on (`feeCapParams`), it also refuses a fee
//!   above `gasUsed × min(gasprice, basefee + A) × rate × 1.3 / (1 − share)`, the rate being the
//!   signed `ethZatRung` (the signer's price of 1 ETH in zat, rounded up to the R10 ladder).

use crate::{ClaimIntent, FrontAuth, Intent, Order, PremiumSchedule, ReserveIntent, WithdrawIntent};
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_sol_types::{Eip712Domain, SolStruct, eip712_domain};
use anyhow::{Context, Result, anyhow, bail, ensure};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The EIP-712 structs exactly as the escrow hashes them.
pub mod typed {
    alloy_sol_types::sol! {
        struct Front {
            uint256 fillId;
            address holder;
            address fronter;
            address asset;
            uint256 minOut;
            uint256 nonce;
            uint256 deadline;
        }

        struct Order {
            uint8 direction;
            address locker;
            address taker;
            uint256 amount;
            uint256 minFill;
            bytes32 recvRoot;
            uint64 expiry;
            uint256 nonce;
            address agent;
        }

        struct PremiumSchedule {
            uint16 startBps;
            uint16 endBps;
            uint32 duration;
        }

        struct OpenIntent {
            Order order;
            PremiumSchedule premium;
            uint256 maxFee;
            address executor;
            uint256 nonce;
            uint256 deadline;
            uint64 openAfter;
            address integrator;
            uint16 integratorBps;
            uint8 ethZatRung;
        }

        struct ReserveIntent {
            bytes32 orderId;
            uint256 amount;
            address beneficiary;
            uint16 premiumBps;
            uint256 maxFee;
            address executor;
            uint256 nonce;
            uint256 deadline;
            uint64 openAfter;
            address integrator;
            uint16 integratorBps;
            uint8 ethZatRung;
        }

        struct WithdrawIntent {
            address owner;
            address to;
            uint256 amount;
            uint256 maxFee;
            address executor;
            uint256 nonce;
            uint256 deadline;
            uint64 openAfter;
            address integrator;
            uint16 integratorBps;
            uint8 ethZatRung;
        }

        struct ClaimIntent {
            uint256 fillId;
            uint64 checkpointId;
            uint8 lane;
            bytes32 paymentTag;
            bytes32 dataHash;
            uint256 maxFee;
            address executor;
            uint256 nonce;
            uint256 deadline;
            uint64 openAfter;
            address integrator;
            uint16 integratorBps;
            uint8 ethZatRung;
        }

        struct ReleaseUnserved {
            uint256 fillId;
            uint256 nonce;
            uint256 deadline;
        }
    }
}

pub fn domain(chain: u64, escrow: Address) -> Eip712Domain {
    eip712_domain! { name: "p00rtal-escrow", version: "0.0.11", chain_id: chain, verifying_contract: escrow, }
}

fn typed_order(o: &Order) -> typed::Order {
    typed::Order { direction: o.direction, locker: o.locker, taker: o.taker, amount: o.amount, minFill: o.minFill, recvRoot: o.recvRoot, expiry: o.expiry, nonce: o.nonce, agent: o.agent }
}

/// The digest the payout holder signs for `front` (`frontDigest(a, holder)`).
pub fn front_digest(chain: u64, escrow: Address, a: &FrontAuth, holder: Address) -> B256 {
    typed::Front { fillId: a.fillId, holder, fronter: a.fronter, asset: a.asset, minOut: a.minOut, nonce: a.nonce, deadline: a.deadline }.eip712_signing_hash(&domain(chain, escrow))
}

/// A fixed premium of `bps` (start = end, no ramp).
pub fn fixed(bps: u16) -> PremiumSchedule {
    PremiumSchedule { startBps: bps, endBps: bps, duration: 0 }
}

/// A v0.11 intent with no rotation (`openAfter` 0) and no integrator; `rung` is the signer's price
/// of 1 ETH (`rung_for`).
pub fn intent(max_fee: U256, executor: Address, nonce: U256, deadline: U256, rung: u8) -> Intent {
    Intent { maxFee: max_fee, executor, nonce, deadline, openAfter: 0, integrator: Address::ZERO, integratorBps: 0, ethZatRung: rung }
}

pub fn open_digest(chain: u64, escrow: Address, o: &Order, p: &PremiumSchedule, i: &Intent) -> B256 {
    let premium = typed::PremiumSchedule { startBps: p.startBps, endBps: p.endBps, duration: p.duration };
    typed::OpenIntent { order: typed_order(o), premium, maxFee: i.maxFee, executor: i.executor, nonce: i.nonce, deadline: i.deadline, openAfter: i.openAfter, integrator: i.integrator, integratorBps: i.integratorBps, ethZatRung: i.ethZatRung }
        .eip712_signing_hash(&domain(chain, escrow))
}

pub fn reserve_digest(chain: u64, escrow: Address, r: &ReserveIntent, i: &Intent) -> B256 {
    typed::ReserveIntent { orderId: r.orderId, amount: r.amount, beneficiary: r.beneficiary, premiumBps: r.premiumBps, maxFee: i.maxFee, executor: i.executor, nonce: i.nonce, deadline: i.deadline, openAfter: i.openAfter, integrator: i.integrator, integratorBps: i.integratorBps, ethZatRung: i.ethZatRung }
        .eip712_signing_hash(&domain(chain, escrow))
}

pub fn withdraw_digest(chain: u64, escrow: Address, w: &WithdrawIntent, i: &Intent) -> B256 {
    typed::WithdrawIntent { owner: w.owner, to: w.to, amount: w.amount, maxFee: i.maxFee, executor: i.executor, nonce: i.nonce, deadline: i.deadline, openAfter: i.openAfter, integrator: i.integrator, integratorBps: i.integratorBps, ethZatRung: i.ethZatRung }
        .eip712_signing_hash(&domain(chain, escrow))
}

pub fn claim_digest(chain: u64, escrow: Address, c: &ClaimIntent, i: &Intent) -> B256 {
    typed::ClaimIntent { fillId: c.fillId, checkpointId: c.checkpointId, lane: c.lane, paymentTag: c.paymentTag, dataHash: c.dataHash, maxFee: i.maxFee, executor: i.executor, nonce: i.nonce, deadline: i.deadline, openAfter: i.openAfter, integrator: i.integrator, integratorBps: i.integratorBps, ethZatRung: i.ethZatRung }
        .eip712_signing_hash(&domain(chain, escrow))
}

/// The digest a fill's beneficiary signs so its filler may release an unserved fill (§2.3.5).
pub fn release_unserved_digest(chain: u64, escrow: Address, fill_id: U256, nonce: U256, deadline: U256) -> B256 {
    typed::ReleaseUnserved { fillId: fill_id, nonce, deadline }.eip712_signing_hash(&domain(chain, escrow))
}

// ------------------------------------------------------------------ the L1 fee cap (A15)

/// The R10 ladder's mantissas (×100): rung i is `R10[i % 10] × 10^(i / 10) / 100` zat an ETH.
pub const R10: [u128; 10] = [100, 125, 160, 200, 250, 315, 400, 500, 630, 800];
/// The cap's multiplier m0 (bps); the contract also adds 25,000 gas for the transaction's own base cost.
pub const FEE_CAP_M0_BPS: u128 = 13_000;

/// Rung `r`'s rate, in hundredths of a zat an ETH (exact; rungs past 76 saturate, far above any price).
pub fn rung_rate100(r: u8) -> u128 {
    R10[(r % 10) as usize].saturating_mul(10u128.saturating_pow((r / 10) as u32))
}

/// The rung an SDK signs for a price of `zat_per_eth`: the lowest rung at or above it (rounded up).
pub fn rung_for(zat_per_eth: u128) -> u8 {
    let want = zat_per_eth.saturating_mul(100);
    (0..=u8::MAX).find(|&r| rung_rate100(r) >= want).unwrap_or(u8::MAX)
}

/// The escrow's cap on an intent fee (`feeCapFor`), in zat: `gas × price × rate × m0 / (1 − share)`,
/// rounded up, with `price` already `min(gasprice, basefee + A)`.
pub fn fee_cap(gas: u64, price_wei: u128, rung: u8, share_bps: u16) -> u128 {
    let num = U256::from(gas) * U256::from(price_wei) * U256::from(rung_rate100(rung)) * U256::from(FEE_CAP_M0_BPS);
    let den = U256::from(10_000u128 - share_bps.min(9_999) as u128) * U256::from(1_000_000_000_000_000_000u128) * U256::from(100u8);
    ((num + den - U256::from(1u8)) / den).saturating_to()
}

// ------------------------------------------------------------------ envelopes

/// What a signed intent asks for.
#[derive(Clone)]
pub enum Action {
    Open { order: Order, premium: PremiumSchedule },
    Reserve(ReserveIntent),
    Withdraw(WithdrawIntent),
    /// The beneficiary's fallback claim, with the claim data it commits to (`dataHash`).
    Claim { c: ClaimIntent, data: Bytes },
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

/// A signed intent, as it travels between the signer and an executor.
#[derive(Clone)]
pub struct Envelope {
    pub chain: u64,
    pub escrow: Address,
    pub signer: Address,
    pub action: Action,
    pub intent: Intent,
    pub sig: Bytes,
}

fn s(v: impl ToString) -> Value {
    Value::String(v.to_string())
}

fn u(v: &Value, k: &str) -> Result<U256> {
    v[k].as_str().with_context(|| format!("{k}: missing"))?.parse().map_err(|_| anyhow!("{k}: not a number"))
}

fn a(v: &Value, k: &str) -> Result<Address> {
    v[k].as_str().with_context(|| format!("{k}: missing"))?.parse().map_err(|_| anyhow!("{k}: not an address"))
}

fn b32(v: &Value, k: &str) -> Result<B256> {
    v[k].as_str().with_context(|| format!("{k}: missing"))?.parse().map_err(|_| anyhow!("{k}: not 32 bytes"))
}

fn small<T: TryFrom<u64>>(v: &Value, k: &str) -> Result<T> {
    T::try_from(v[k].as_u64().with_context(|| format!("{k}: missing"))?).map_err(|_| anyhow!("{k}: out of range"))
}

pub fn order_json(o: &Order) -> Value {
    json!({"direction": o.direction, "locker": s(o.locker), "taker": s(o.taker), "amount": s(o.amount), "minFill": s(o.minFill), "recvRoot": s(o.recvRoot), "expiry": o.expiry, "nonce": s(o.nonce), "agent": s(o.agent)})
}

pub fn order_from(v: &Value) -> Result<Order> {
    Ok(Order { direction: small(v, "direction")?, locker: a(v, "locker")?, taker: a(v, "taker")?, amount: u(v, "amount")?, minFill: u(v, "minFill")?, recvRoot: b32(v, "recvRoot")?, expiry: small(v, "expiry")?, nonce: u(v, "nonce")?, agent: a(v, "agent")? })
}

impl Envelope {
    pub fn digest(&self) -> B256 {
        let (c, e, i) = (self.chain, self.escrow, &self.intent);
        match &self.action {
            Action::Open { order, premium } => open_digest(c, e, order, premium, i),
            Action::Reserve(r) => reserve_digest(c, e, r, i),
            Action::Withdraw(w) => withdraw_digest(c, e, w, i),
            Action::Claim { c: ci, .. } => claim_digest(c, e, ci, i),
        }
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

    /// Recovers the signer from the digest (ECDSA; contract wallets are checked on chain only).
    pub fn verify(&self) -> Result<()> {
        ensure!(self.signer == self.expected_signer(), "the envelope's signer is not the intent's signer");
        let got = crate::evmkey::recover(self.digest(), &self.sig).context("bad signature (malformed or high-s)")?;
        ensure!(got == self.signer, "signature is by {got}, not by {}", self.signer);
        if let Action::Claim { c, data } = &self.action {
            ensure!(keccak256(data) == c.dataHash, "claim data does not match its dataHash");
        }
        Ok(())
    }

    /// The calldata (to the escrow) submitting this intent for `fee`, and the ETH it must carry.
    pub fn call(&self, fee: U256, fill_bond: U256) -> (Vec<u8>, U256) {
        use alloy_sol_types::SolCall;
        let (i, sig) = (self.intent.clone(), self.sig.clone());
        match &self.action {
            Action::Open { order, premium } => (crate::IEscrowExt::openWithSigCall { o: order.clone(), p: premium.clone(), i, fee, sig }.abi_encode(), U256::ZERO),
            Action::Reserve(_) => unreachable!("reserve intents need hPay: use reserve_call"),
            Action::Withdraw(w) => (crate::IEscrowExt::withdrawZzecWithSigCall { w: w.clone(), i, fee, sig }.abi_encode(), U256::ZERO),
            Action::Claim { c, data } => (crate::IEscrowExt::claimWithSigCall { c: c.clone(), data: data.clone(), i, fee, sig }.abi_encode(), fill_bond),
        }
    }

    pub fn reserve_call(&self, h_pay: u32, fee: U256, fill_bond: U256) -> Result<(Vec<u8>, U256)> {
        use alloy_sol_types::SolCall;
        let Action::Reserve(r) = &self.action else { bail!("not a reserve intent") };
        Ok((crate::IEscrowExt::reserveWithSigCall { r: r.clone(), hPay: h_pay, i: self.intent.clone(), fee, sig: self.sig.clone() }.abi_encode(), fill_bond))
    }

    pub fn to_json(&self) -> Value {
        let i = &self.intent;
        let mut v = json!({
            "v": 2, "kind": self.action.kind(), "chain": self.chain, "escrow": s(self.escrow), "signer": s(self.signer),
            "intent": {"maxFee": s(i.maxFee), "executor": s(i.executor), "nonce": s(i.nonce), "deadline": s(i.deadline), "openAfter": i.openAfter, "integrator": s(i.integrator), "integratorBps": i.integratorBps, "ethZatRung": i.ethZatRung},
            "sig": s(&self.sig),
        });
        match &self.action {
            Action::Open { order, premium } => {
                v["order"] = order_json(order);
                v["premium"] = json!({"startBps": premium.startBps, "endBps": premium.endBps, "duration": premium.duration});
            }
            Action::Reserve(r) => v["reserve"] = json!({"orderId": s(r.orderId), "amount": s(r.amount), "beneficiary": s(r.beneficiary), "premiumBps": r.premiumBps}),
            Action::Withdraw(w) => v["withdraw"] = json!({"owner": s(w.owner), "to": s(w.to), "amount": s(w.amount)}),
            Action::Claim { c, data } => {
                v["claim"] = json!({"fillId": s(c.fillId), "checkpointId": c.checkpointId, "lane": c.lane, "paymentTag": s(c.paymentTag), "dataHash": s(c.dataHash)});
                v["data"] = s(data);
            }
        }
        v
    }

    pub fn from_json(v: &Value) -> Result<Self> {
        // v1 envelopes were signed in the v0.10 domain ("0.0.8"): they can't verify any more.
        ensure!(v["v"].as_u64() == Some(2), "unknown envelope version (v0.11 envelopes are v 2)");
        let iv = &v["intent"];
        let intent = Intent {
            maxFee: u(iv, "maxFee")?,
            executor: a(iv, "executor")?,
            nonce: u(iv, "nonce")?,
            deadline: u(iv, "deadline")?,
            openAfter: small(iv, "openAfter")?,
            integrator: a(iv, "integrator")?,
            integratorBps: small(iv, "integratorBps")?,
            ethZatRung: small(iv, "ethZatRung")?,
        };
        let action = match v["kind"].as_str() {
            Some("open") => {
                let p = &v["premium"];
                Action::Open { order: order_from(&v["order"])?, premium: PremiumSchedule { startBps: small(p, "startBps")?, endBps: small(p, "endBps")?, duration: small(p, "duration")? } }
            }
            Some("reserve") => {
                let r = &v["reserve"];
                Action::Reserve(ReserveIntent { orderId: b32(r, "orderId")?, amount: u(r, "amount")?, beneficiary: a(r, "beneficiary")?, premiumBps: small(r, "premiumBps")? })
            }
            Some("withdraw") => {
                let w = &v["withdraw"];
                Action::Withdraw(WithdrawIntent { owner: a(w, "owner")?, to: a(w, "to")?, amount: u(w, "amount")? })
            }
            Some("claim") => {
                let c = &v["claim"];
                let data: Bytes = v["data"].as_str().context("data")?.parse().map_err(|_| anyhow!("data: not hex"))?;
                Action::Claim { c: ClaimIntent { fillId: u(c, "fillId")?, checkpointId: small(c, "checkpointId")?, lane: small(c, "lane")?, paymentTag: b32(c, "paymentTag")?, dataHash: b32(c, "dataHash")? }, data }
            }
            k => bail!("unknown intent kind {k:?}"),
        };
        let sig: Bytes = v["sig"].as_str().context("sig")?.parse().map_err(|_| anyhow!("sig: not hex"))?;
        Ok(Self { chain: v["chain"].as_u64().context("chain")?, escrow: a(v, "escrow")?, signer: a(v, "signer")?, action, intent, sig })
    }

    /// A stable file name: the digest.
    pub fn file_name(&self) -> String {
        format!("{}-{}.json", self.action.kind(), &self.digest().to_string()[2..18])
    }
}

/// The intent outbox / executor inbox directory.
pub fn outbox() -> PathBuf {
    std::env::var("INTENTS").map(PathBuf::from).unwrap_or_else(|_| Path::new(&crate::env("STATE", "sim/state/eth.json")).with_file_name("intents"))
}

/// Writes an envelope to the outbox (atomically; never overwrites one with the same digest).
pub fn post(dir: &Path, e: &Envelope) -> Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(e.file_name());
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, e.to_json().to_string())?;
    std::fs::rename(&tmp, &path)?;
    Ok(path)
}

/// Every envelope in `dir` (unreadable files are skipped and named).
pub fn scan(dir: &Path) -> Vec<(PathBuf, Result<Envelope>)> {
    let Ok(rd) = std::fs::read_dir(dir) else { return vec![] };
    let mut out: Vec<(PathBuf, Result<Envelope>)> = rd
        .flatten()
        .map(|d| d.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .map(|p| {
            let e = std::fs::read(&p).map_err(anyhow::Error::from).and_then(|b| Envelope::from_json(&serde_json::from_slice(&b)?));
            (p, e)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

// ------------------------------------------------------------------ nonces

/// The lowest bit of `word` that is clear and not in `skip`.
pub fn free_bit(word: U256, skip: impl Fn(u8) -> bool) -> Option<u8> {
    (0..=255u8).find(|b| !word.bit(*b as usize) && !skip(*b))
}

/// `invalidateNonces(wordPos, mask)` calls that cancel `nonces` (one per word).
pub fn invalidate_masks(nonces: &[U256]) -> Vec<(U256, U256)> {
    let mut by_word: std::collections::BTreeMap<U256, U256> = Default::default();
    for n in nonces {
        let bit = U256::from(1u8) << (n.as_limbs()[0] as usize & 0xff);
        *by_word.entry(*n >> 8).or_default() |= bit;
    }
    by_word.into_iter().collect()
}

/// Nonces issued locally but maybe not yet used on chain, so two pending offers or intents never
/// share a bit. The file is `nonces.json` in the worker's data directory (`NONCES` overrides the
/// path), and the book opens only under that directory's lock (src/datalock.rs, A9a): two
/// processes each with its own copy would hand out the same bit. A one-shot (`intent`,
/// `front-offer`, `open --gasless`) beside a running worker is refused rather than race it.
/// A book from before A9a (`nonces-<NAME>.json` next to STATE) is read once and carried over.
pub struct NonceBook {
    path: Option<PathBuf>,
    issued: BTreeSet<U256>,
}

impl NonceBook {
    pub fn open(name: &str) -> Result<Self> {
        let legacy = Path::new(&crate::env("STATE", "sim/state/eth.json")).with_file_name(format!("nonces-{name}.json"));
        Self::open_in(&crate::datalock::data_dir(name), std::env::var("NONCES").ok().map(PathBuf::from), Some(legacy))
    }

    /// The book of the worker whose data directory is `dir`: takes (or already holds) its lock,
    /// then reads `path` (default `dir/nonces.json`) and, the first time, the `legacy` file.
    pub fn open_in(dir: &Path, path: Option<PathBuf>, legacy: Option<PathBuf>) -> Result<Self> {
        crate::datalock::hold(dir).map_err(anyhow::Error::from).context("the nonce book is under the data directory's lock: let the running worker sign, or stop it first")?;
        let path = path.unwrap_or_else(|| dir.join("nonces.json"));
        let mut book = Self::at(Some(path.clone()));
        if !path.exists()
            && let Some(old) = legacy.filter(|p| p.exists())
        {
            book.issued.extend(Self::at(Some(old)).issued);
            book.save()?;
        }
        Ok(book)
    }

    pub fn at(path: Option<PathBuf>) -> Self {
        let issued = path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|t| serde_json::from_str::<Vec<String>>(&t).ok())
            .map(|v| v.iter().filter_map(|n| n.parse().ok()).collect())
            .unwrap_or_default();
        Self { path, issued }
    }

    /// The next nonce: the lowest bit free on chain (`word(w)` reads `nonceBitmap[me][w]`) and
    /// never issued here. Records it.
    pub fn next(&mut self, mut word: impl FnMut(U256) -> Result<U256>) -> Result<U256> {
        for w in 0u64..1024 {
            let wp = U256::from(w);
            let onchain = word(wp)?;
            if let Some(b) = free_bit(onchain, |b| self.issued.contains(&((wp << 8) | U256::from(b)))) {
                let n = (wp << 8) | U256::from(b);
                self.issued.insert(n);
                self.save()?;
                return Ok(n);
            }
        }
        bail!("no free nonce in the first 1024 words")
    }

    fn save(&self) -> Result<()> {
        if let Some(p) = &self.path {
            if let Some(d) = p.parent() {
                std::fs::create_dir_all(d)?;
            }
            std::fs::write(p, serde_json::to_string(&self.issued.iter().map(|n| n.to_string()).collect::<Vec<_>>())?)?;
        }
        Ok(())
    }
}

// ------------------------------------------------------------------ executor fees

/// Gas the later steps of an action cost the executor (`contracts/README.md`, gas tables, with
/// headroom): a reserve intent's executor also claims and finalizes; a fallback claim's executor
/// finalizes.
pub const CLAIM_GAS: u64 = 300_000;
pub const FINALIZE_GAS: u64 = 300_000;

/// The headroom a signer puts on `maxFee` over its want at signing: k = 1.25 (the founder's A15
/// row, DECISIONS 2026-11-26: "headroom 1.25 ... stay"). Under A15 the cap binds an open or
/// withdraw intent on L1; a reserve or claim intent's fee has only `maxFee` above it (v0.11.1
/// item 87), so k is all a greedy executor can take over the want there.
pub const MAX_FEE_HEADROOM_BPS: u16 = 2_500;

/// The executor's price model (env): `ZEC_PER_ETH` (the operator's own price of 1 ETH in ZEC; no
/// oracle; default 100), `EXECUTOR_MARGIN_BPS` (profit over cost, default 2000 = 20%),
/// `EXECUTOR_MIN_FEE_ZAT` (floor, default 0).
#[derive(Clone, Copy, Debug)]
pub struct FeeModel {
    /// zatoshi per ETH (1 ZEC = 1e8 zat).
    pub zat_per_eth: u128,
    pub margin_bps: u16,
    pub min_fee: u128,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FeeDecision {
    /// Submit, asking `fee` (≤ maxFee); `net` is what we keep after the protocol's share.
    Submit { fee: u128, net: u128, cost: u128 },
    /// `maxFee` doesn't cover cost + margin.
    Unprofitable { need: u128, max_fee: u128, cost: u128 },
}

impl FeeModel {
    pub fn from_env() -> Result<Self> {
        let zec_per_eth = crate::budget::parse_units(&crate::env("ZEC_PER_ETH", "100"), 8).context("ZEC_PER_ETH")?;
        Ok(Self { zat_per_eth: zec_per_eth, margin_bps: crate::env("EXECUTOR_MARGIN_BPS", "2000").parse().context("EXECUTOR_MARGIN_BPS")?, min_fee: crate::env("EXECUTOR_MIN_FEE_ZAT", "0").parse().context("EXECUTOR_MIN_FEE_ZAT")? })
    }

    /// `gas × wei/gas` in zat, rounded up.
    pub fn cost_zat(&self, gas: u64, wei_per_gas: u128) -> u128 {
        let wei = U256::from(gas) * U256::from(wei_per_gas);
        let zat = (wei * U256::from(self.zat_per_eth) + U256::from(999_999_999_999_999_999u128)) / U256::from(1_000_000_000_000_000_000u128);
        zat.saturating_to()
    }

    /// The fee to ask for `gas` at `wei_per_gas`, when the protocol keeps `share_bps` of it.
    pub fn decide(&self, gas: u64, wei_per_gas: u128, share_bps: u16, max_fee: u128) -> FeeDecision {
        let cost = self.cost_zat(gas, wei_per_gas);
        let want_net = (cost * (10_000 + self.margin_bps as u128)).div_ceil(10_000).max(self.min_fee);
        // fee − floor(fee × share / 10⁴) ≥ want_net
        let keep = 10_000 - share_bps.min(9_999) as u128;
        let mut fee = (want_net * 10_000).div_ceil(keep);
        while fee > 0 && net_of_share(fee - 1, share_bps) >= want_net {
            fee -= 1;
        }
        while net_of_share(fee, share_bps) < want_net {
            fee += 1;
        }
        if fee > max_fee {
            return FeeDecision::Unprofitable { need: fee, max_fee, cost };
        }
        FeeDecision::Submit { fee, net: net_of_share(fee, share_bps), cost }
    }
}

/// The rung this signer signs (A15): `ETH_ZAT_RUNG` if set, else its own `ZEC_PER_ETH` rounded up
/// to the R10 ladder (the same price its fee model uses; no oracle).
pub fn signer_rung() -> Result<u8> {
    match std::env::var("ETH_ZAT_RUNG") {
        Ok(r) => r.parse().context("ETH_ZAT_RUNG: 0..255"),
        Err(_) => Ok(rung_for(FeeModel::from_env()?.zat_per_eth)),
    }
}

/// What the executor keeps of `fee`: the escrow routes `floor(fee × share / 10⁴)` to the protocol.
pub fn net_of_share(fee: u128, share_bps: u16) -> u128 {
    fee - fee * share_bps as u128 / 10_000
}

/// The fee a user should sign as `maxFee` for `gas` at the current price (the same model as the
/// executor's, plus `headroom_bps` for price moves).
pub fn suggest_max_fee(m: &FeeModel, gas: u64, wei_per_gas: u128, share_bps: u16, headroom_bps: u16) -> u128 {
    match m.decide(gas, wei_per_gas, share_bps, u128::MAX) {
        FeeDecision::Submit { fee, .. } | FeeDecision::Unprofitable { need: fee, .. } => (fee * (10_000 + headroom_bps as u128)).div_ceil(10_000),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evmkey::HotKey;

    fn sign(k: &HotKey, h: B256) -> Bytes {
        Bytes::copy_from_slice(&crate::ticket::sign(k, h).unwrap())
    }

    /// The type strings are the contract's, byte for byte (`P00rtalEscrowExt` and
    /// `_FRONT_TYPEHASH`); the anvil test also checks `frontDigest` against the deployed escrow.
    #[test]
    fn type_strings_match_the_contract() {
        assert_eq!(typed::Front::eip712_encode_type(), "Front(uint256 fillId,address holder,address fronter,address asset,uint256 minOut,uint256 nonce,uint256 deadline)");
        assert_eq!(
            typed::OpenIntent::eip712_encode_type(),
            "OpenIntent(Order order,PremiumSchedule premium,uint256 maxFee,address executor,uint256 nonce,uint256 deadline,uint64 openAfter,address integrator,uint16 integratorBps,uint8 ethZatRung)Order(uint8 direction,address locker,address taker,uint256 amount,uint256 minFill,bytes32 recvRoot,uint64 expiry,uint256 nonce,address agent)PremiumSchedule(uint16 startBps,uint16 endBps,uint32 duration)"
        );
        assert_eq!(typed::ReserveIntent::eip712_encode_type(), "ReserveIntent(bytes32 orderId,uint256 amount,address beneficiary,uint16 premiumBps,uint256 maxFee,address executor,uint256 nonce,uint256 deadline,uint64 openAfter,address integrator,uint16 integratorBps,uint8 ethZatRung)");
        assert_eq!(typed::WithdrawIntent::eip712_encode_type(), "WithdrawIntent(address owner,address to,uint256 amount,uint256 maxFee,address executor,uint256 nonce,uint256 deadline,uint64 openAfter,address integrator,uint16 integratorBps,uint8 ethZatRung)");
        assert_eq!(
            typed::ClaimIntent::eip712_encode_type(),
            "ClaimIntent(uint256 fillId,uint64 checkpointId,uint8 lane,bytes32 paymentTag,bytes32 dataHash,uint256 maxFee,address executor,uint256 nonce,uint256 deadline,uint64 openAfter,address integrator,uint16 integratorBps,uint8 ethZatRung)"
        );
        assert_eq!(typed::ReleaseUnserved::eip712_encode_type(), "ReleaseUnserved(uint256 fillId,uint256 nonce,uint256 deadline)");
        // and the contract's source still says so
        let src = include_str!("../../../contracts/src/P00rtalEscrowExt.sol");
        for t in [typed::OpenIntent::eip712_encode_type(), typed::ReserveIntent::eip712_encode_type(), typed::WithdrawIntent::eip712_encode_type(), typed::ClaimIntent::eip712_encode_type()] {
            assert!(src.contains(&format!("\"{t}\"")), "{t} not in P00rtalEscrowExt.sol");
        }
        let src2 = include_str!("../../../contracts/src/P00rtalEscrowExt2.sol");
        assert!(src2.contains(&format!("\"{}\"", typed::ReleaseUnserved::eip712_encode_type())));
        // the cap's constants and ladder are the contract's
        assert!(base_has_r10(include_str!("../../../contracts/src/P00rtalEscrowBase.sol")));
        let base = include_str!("../../../contracts/src/P00rtalEscrowBase.sol");
        assert!(base.contains("\"Front(uint256 fillId,address holder,address fronter,address asset,uint256 minOut,uint256 nonce,uint256 deadline)\""));
        assert!(base.contains("EIP712(\"p00rtal-escrow\", \"0.0.11\")"));
        assert!(base.contains(&format!("_FEE_CAP_M0_BPS = {}", "13_000")) && base.contains("_FEE_CAP_GAS_BASE = 25_000"));
    }

    /// `_R10` packs the mantissas 16 bits each, rung 0 lowest.
    fn base_has_r10(base: &str) -> bool {
        let packed: String = R10.iter().rev().map(|m| format!("{m:04x}")).collect();
        let want = format!("0x0000_{}", packed.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("_"));
        base.contains(&want)
    }

    #[test]
    fn rungs_round_up_and_the_cap_matches_the_formula() {
        assert_eq!(rung_rate100(0), 100, "rung 0 is 1 zat");
        assert_eq!(rung_rate100(84), 25_000_000_000, "rung 84 is 250,000,000 zat");
        assert_eq!(rung_for(250_000_000), 84, "on a rung");
        assert_eq!(rung_for(250_000_001), 85, "rounded up");
        assert_eq!(rung_rate100(85), 31_500_000_000);
        for p in [1u128, 7, 99, 12_345_678, 7_500_000_000, 10u128.pow(20)] {
            let r = rung_for(p);
            assert!(rung_rate100(r) >= p * 100 && (r == 0 || rung_rate100(r - 1) < p * 100), "{p}: rung {r}");
        }
        // 200k gas at 10 gwei, 75 ZEC an ETH (rung 99: 80 ZEC), share 15%:
        // 2e15 wei x 8e9 zat / 1e18 = 16,000,000 zat; x 1.3 / 0.85 = 24,470,588.2 -> 24,470,589
        assert_eq!(rung_for(75 * 100_000_000), 99);
        assert_eq!(fee_cap(200_000, 10_000_000_000, 99, 1_500), 24_470_589);
        assert_eq!(fee_cap(0, 10, 99, 1_500), 0);
    }

    fn sample_order(locker: Address) -> Order {
        Order { direction: 0, locker, taker: Address::ZERO, amount: U256::from(10_000_000u64), minFill: U256::from(2_500_000u64), recvRoot: B256::repeat_byte(4), expiry: 1_900_000_000, nonce: U256::from(9), agent: Address::ZERO }
    }

    #[test]
    fn every_field_changes_the_digest_and_the_domain_binds() {
        let i = intent(U256::from(100), Address::ZERO, U256::from(1), U256::from(2_000_000_000u64), 99);
        let o = sample_order(Address::repeat_byte(1));
        let e = Address::repeat_byte(0xe5);
        let p = fixed(100);
        let base = open_digest(31337, e, &o, &p, &i);
        assert_ne!(base, open_digest(31338, e, &o, &p, &i), "chain id");
        assert_ne!(base, open_digest(31337, Address::repeat_byte(0xe6), &o, &p, &i), "escrow");
        assert_ne!(base, open_digest(31337, e, &o, &fixed(101), &i), "premium");
        for f in 0..3 {
            let mut q = p.clone();
            match f {
                0 => q.startBps += 1,
                1 => q.endBps += 1,
                _ => q.duration += 1,
            }
            assert_ne!(base, open_digest(31337, e, &o, &q, &i), "schedule field {f}");
        }
        let mut o2 = o.clone();
        o2.nonce = U256::from(10);
        assert_ne!(base, open_digest(31337, e, &o2, &p, &i), "order field");
        let mut o3 = o.clone();
        o3.agent = Address::repeat_byte(7);
        assert_ne!(base, open_digest(31337, e, &o3, &p, &i), "the agent is signed");
        for f in 0..8 {
            let mut j = i.clone();
            match f {
                0 => j.maxFee += U256::from(1),
                1 => j.executor = Address::repeat_byte(2),
                2 => j.nonce += U256::from(1),
                3 => j.deadline += U256::from(1),
                4 => j.openAfter += 1,
                5 => j.integrator = Address::repeat_byte(3),
                6 => j.integratorBps += 1,
                _ => j.ethZatRung += 1,
            }
            assert_ne!(base, open_digest(31337, e, &o, &p, &j), "intent field {f}");
        }
        assert_ne!(release_unserved_digest(1, e, U256::from(1), U256::ZERO, U256::from(9)), release_unserved_digest(1, e, U256::from(2), U256::ZERO, U256::from(9)));
        let a = FrontAuth { fillId: U256::from(5), fronter: Address::ZERO, asset: Address::repeat_byte(3), minOut: U256::from(99), nonce: U256::from(0), deadline: U256::from(7) };
        assert_ne!(front_digest(1, e, &a, Address::repeat_byte(1)), front_digest(1, e, &a, Address::repeat_byte(2)), "holder is signed");
    }

    #[test]
    fn envelope_roundtrip_and_verification() {
        let k = HotKey::from_bytes(&[0x11; 32]);
        let i = intent(U256::from(5000), Address::ZERO, U256::from(3), U256::from(2_000_000_000u64), 99);
        let mut e = Envelope { chain: 31337, escrow: Address::repeat_byte(0xe5), signer: k.address, action: Action::Open { order: sample_order(k.address), premium: PremiumSchedule { startBps: 150, endBps: 90, duration: 600 } }, intent: i.clone(), sig: Bytes::new() };
        e.sig = sign(&k, e.digest());
        e.verify().unwrap();
        let back = Envelope::from_json(&e.to_json()).unwrap();
        back.verify().unwrap();
        assert_eq!(back.digest(), e.digest());
        // tampering with any signed field breaks it
        let mut t = e.to_json();
        t["premium"]["endBps"] = json!(500);
        assert!(Envelope::from_json(&t).unwrap().verify().is_err());
        let mut t = e.to_json();
        t["intent"]["maxFee"] = json!("6000");
        assert!(Envelope::from_json(&t).unwrap().verify().is_err());
        let mut t = e.to_json();
        t["intent"]["ethZatRung"] = json!(100);
        assert!(Envelope::from_json(&t).unwrap().verify().is_err(), "the rung is signed");
        // a v0.10 envelope (v 1) is refused outright
        let mut t = e.to_json();
        t["v"] = json!(1);
        assert!(Envelope::from_json(&t).is_err());
        // another signer
        let other = HotKey::from_bytes(&[0x22; 32]);
        let mut f = e.clone();
        f.sig = sign(&other, e.digest());
        assert!(f.verify().is_err());
        // withdraw and claim envelopes round-trip; claim data is bound to dataHash
        let w = Envelope { chain: 1, escrow: Address::ZERO, signer: k.address, action: Action::Withdraw(WithdrawIntent { owner: k.address, to: Address::repeat_byte(9), amount: U256::from(77) }), intent: i.clone(), sig: Bytes::new() };
        let mut w = w;
        w.sig = sign(&k, w.digest());
        Envelope::from_json(&w.to_json()).unwrap().verify().unwrap();
        let data = Bytes::from(vec![1, 2, 3]);
        let c = ClaimIntent { fillId: U256::from(4), checkpointId: 2, lane: 0, paymentTag: B256::repeat_byte(5), dataHash: keccak256(&data) };
        let mut ce = Envelope { chain: 1, escrow: Address::ZERO, signer: k.address, action: Action::Claim { c, data }, intent: i, sig: Bytes::new() };
        ce.sig = sign(&k, ce.digest());
        let mut j = ce.to_json();
        Envelope::from_json(&j).unwrap().verify().unwrap();
        j["data"] = json!("0x010204");
        assert!(Envelope::from_json(&j).unwrap().verify().unwrap_err().to_string().contains("dataHash"));
    }

    #[test]
    fn nonce_bitmap_allocation_and_invalidation() {
        assert_eq!(free_bit(U256::ZERO, |_| false), Some(0));
        assert_eq!(free_bit(U256::from(0b1011u8), |_| false), Some(2));
        assert_eq!(free_bit(U256::from(0b1011u8), |b| b == 2), Some(4));
        assert_eq!(free_bit(U256::MAX, |_| false), None);
        let mut nb = NonceBook::at(None);
        // word 0 full on chain, word 1 has bit 0 used
        let chain = |w: U256| -> Result<U256> { Ok(if w.is_zero() { U256::MAX } else if w == U256::from(1) { U256::from(1) } else { U256::ZERO }) };
        assert_eq!(nb.next(chain).unwrap(), U256::from(257));
        assert_eq!(nb.next(chain).unwrap(), U256::from(258), "never reissues a pending nonce");
        let m = invalidate_masks(&[U256::from(3), U256::from(5), U256::from(256 + 1)]);
        assert_eq!(m, vec![(U256::ZERO, U256::from(0b101000u8)), (U256::from(1), U256::from(0b10u8))]);
    }

    /// A9a (3): the nonce book lives in the data directory and opens only under its lock: a
    /// second process (here: another lock on the same directory) can't issue nonces from its own
    /// copy. An old book next to STATE is carried over once.
    #[test]
    fn the_nonce_book_is_under_the_data_directory_lock() {
        let root = std::env::temp_dir().join(format!("p00r-noncebook-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (dir, legacy) = (root.join("lp-w"), root.join("nonces-w.json"));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&legacy, r#"["7"]"#).unwrap();
        let other = crate::datalock::DirLock::acquire(&dir).expect("the running worker's lock");
        assert!(NonceBook::open_in(&dir, None, Some(legacy.clone())).is_err(), "a second process must not open the book beside the lock holder");
        drop(other);
        // The lock may outlive the drop by a moment (another test's fork holds the descriptor).
        let mut nb = Err(anyhow!("not tried"));
        for _ in 0..40 {
            nb = NonceBook::open_in(&dir, None, Some(legacy.clone()));
            if nb.is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let mut nb = nb.expect("ours once free");
        assert!(dir.join("nonces.json").exists(), "the book is in the data directory");
        assert_eq!(nb.next(|_| Ok(U256::from(0x7f))).unwrap(), U256::from(8), "bit 7 carried over from the old book");
        assert!(matches!(crate::datalock::DirLock::acquire(&dir), Err(crate::datalock::Refused::Busy { .. })), "held for the process's life");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn fees_cover_gas_margin_and_the_protocol_share() {
        let m = FeeModel { zat_per_eth: 100 * 100_000_000, margin_bps: 2000, min_fee: 0 };
        // 100k gas at 1 gwei = 1e14 wei = 1e-4 ETH = 0.01 ZEC = 1,000,000 zat
        assert_eq!(m.cost_zat(100_000, 1_000_000_000), 1_000_000);
        match m.decide(100_000, 1_000_000_000, 1500, 10_000_000) {
            FeeDecision::Submit { fee, net, cost } => {
                assert_eq!(cost, 1_000_000);
                assert!(net >= 1_200_000, "cost + 20%");
                assert!(net_of_share(fee - 1, 1500) < 1_200_000, "the smallest such fee");
            }
            d => panic!("{d:?}"),
        }
        assert!(matches!(m.decide(100_000, 1_000_000_000, 1500, 1_000_000), FeeDecision::Unprofitable { .. }), "maxFee below cost: refused");
        assert!(matches!(m.decide(100_000, 0, 1500, 0), FeeDecision::Submit { fee: 0, .. }), "free gas, no fee");
        let floor = FeeModel { min_fee: 5000, ..m };
        assert!(matches!(floor.decide(1, 1, 0, 4999), FeeDecision::Unprofitable { need: 5000, .. }));
        assert!(suggest_max_fee(&m, 100_000, 1_000_000_000, 1500, 5000) > 1_400_000);
        // rounding up never undercharges a tiny cost
        assert_eq!(m.cost_zat(1, 1), 1);
    }

    /// Roadmap F27 (R1a): the web page signs `maxFee` for gas at twice the base fee, with the
    /// SDK's default model (100 ZEC an ETH, 20% margin, k = 1.25). The rehearsal's executor runs
    /// that model too and must take what the page signs: it prices gas at what the chain charges
    /// (base fee + its tip), with its tip at most `MAX_TIP_WEI` (the rehearsal sets 1 wei), not at
    /// anvil's fixed 1 gwei suggestion. Bases: anvil's floor after empty blocks (7 wei), between,
    /// the R1a run's 0.01 gwei, and anvil's genesis 1 gwei.
    #[test]
    fn the_executor_takes_what_the_page_quotes() {
        use p00r_sdk::fee as page;
        let exe = FeeModel { zat_per_eth: page::FeeModel::DEFAULT.zat_per_eth, margin_bps: page::FeeModel::DEFAULT.margin_bps, min_fee: 0 };
        let anvil_tip = 1_000_000_000u128;
        for share in [0u16, 1500] {
            for base in [7u128, 1_000, 10_000_000, 1_000_000_000] {
                for gas in [page::gas::OPEN, page::gas::WITHDRAW, page::gas::RESERVE_ALL, page::gas::CLAIM_ALL] {
                    let signed = page::suggest_max_fee(&page::FeeModel::DEFAULT, gas, 2 * base, share, page::MAX_FEE_HEADROOM_BPS, u128::MAX).unwrap();
                    let (tip, max_fee) = crate::rpc::fee_fields(base, anvil_tip, None, Some(1), Some(20_000_000_000)).unwrap();
                    let price = crate::rpc::paid_per_gas(base, tip, max_fee);
                    let d = exe.decide(gas, price, share, signed);
                    assert!(matches!(d, FeeDecision::Submit { .. }), "base {base} wei, {gas} gas, share {share}: {d:?} (paid {price} wei/gas)");
                }
            }
        }
        // Unset, the node's tip stands, and the price is still base + tip, never the max fee.
        let (tip, max_fee) = crate::rpc::fee_fields(7, anvil_tip, None, None, None).unwrap();
        assert_eq!((tip, max_fee), (anvil_tip, 14 + anvil_tip));
        assert_eq!(crate::rpc::paid_per_gas(7, tip, max_fee), 7 + anvil_tip);
        // A max fee below base + tip bounds what is paid.
        assert_eq!(crate::rpc::paid_per_gas(100, 50, 120), 120);
    }
}
