//! The gasless-intent executor (`executor` role) and the user-side intent one-shots.
//!
//! **Executor.** Reads signed envelopes from the intent inbox (`INTENTS`, src/intents.rs),
//! re-checks each against the chain (signature, deployment, deadline, executor, nonce, and the
//! action's own preconditions: the locker's balance and allowance, the owner's credit, the
//! order's premium, the fallback window), estimates its gas with `eth_estimateGas` plus the
//! later steps it commits to (a reserve's claim and finalize, a fallback claim's finalize),
//! prices it in zZEC (`ZEC_PER_ETH`, `EXECUTOR_MARGIN_BPS`, the protocol's share of the fee) and
//! **refuses** what `maxFee` doesn't cover. It then submits `openWithSig` /
//! `withdrawZzecWithSig` (paid at once), `reserveWithSig` (it becomes the sponsor: posts both
//! bonds, picks `hPay`, claims with the beneficiary's kit, answers, finalizes; paid at
//! settlement) or `claimWithSig` (the beneficiary's fallback claim, fresh bonds; paid at
//! settlement). Everything is journaled; nothing in an envelope is trusted.
//!
//! **User side.** `intent withdraw --to 0x… --amount ZAT [--max-fee ZAT] [--executor 0x…]`
//! signs a `WithdrawIntent` for this key's escrow credit; the `user` role's `USER_GASLESS=1`
//! signs `OpenIntent`s (`sign_open`); the LP's `LP_SPONSOR` signs `ReserveIntent`s.

use crate::intentapi;
use crate::intents::{self, Action, Envelope, FeeDecision, FeeModel, NonceBook};
use crate::{
    Book, CL_CHALLENGED, CL_NONE, Ctx, FILL_RESERVED, IEscrow, IEscrowExt, ILightClient, IToken, Order, PremiumSchedule, Scanner, WithdrawIntent, Windows, env, kit, queue, short,
};
use alloy_primitives::{Address, B256, U256};
use anyhow::{Context, Result, bail};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The user's `openWithSig` intent for `o`, to the outbox.
pub fn sign_open(ctx: &Ctx, nonces: &mut NonceBook, o: Order, premium: PremiumSchedule, now: u64) -> Result<PathBuf> {
    let me = ctx.evm.from;
    let max_fee = match std::env::var("USER_MAX_FEE_ZAT") {
        Ok(v) => v.parse::<u128>().context("USER_MAX_FEE_ZAT")?,
        Err(_) => {
            let share = ctx.view(ctx.escrow, IEscrow::premiumShareBpsCall {})?;
            intents::suggest_max_fee(&FeeModel::from_env()?, 300_000, ctx.evm.fees()?.1, share, intents::MAX_FEE_HEADROOM_BPS)
        }
    };
    let nonce = nonces.next(|w| ctx.view(ctx.escrow, IEscrow::nonceBitmapCall { owner: me, word: w }))?;
    let executor: Address = env("INTENT_EXECUTOR", &Address::ZERO.to_string()).parse().context("INTENT_EXECUTOR")?;
    let i = intents::intent(U256::from(max_fee), executor, nonce, U256::from(now + env("INTENT_TTL", "600").parse::<u64>()?), intents::signer_rung()?);
    let mut e = Envelope { chain: ctx.evm.chain_id()?, escrow: ctx.escrow, signer: me, action: Action::Open { order: o, premium }, intent: i, sig: Default::default() };
    e.sig = ctx.sign_digest(e.digest())?.to_vec().into();
    ctx.note("intent", serde_json::json!({"kind": "open", "maxFee": max_fee.to_string()}));
    intents::post(&intents::outbox(), &e)
}

/// `intent withdraw --to 0x… --amount ZAT [--max-fee ZAT] [--executor 0x…] [--ttl SECS]`.
pub fn cli(ctx: &Ctx, args: &[String]) -> Result<()> {
    let flag = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned();
    match args.first().map(String::as_str) {
        Some("withdraw") => {
            let me = ctx.evm.from;
            let to: Address = flag("--to").context("--to 0x… is required")?.parse().context("--to")?;
            let credit = ctx.view(ctx.escrow, IEscrow::zzecCreditCall(me))?;
            let amount: U256 = match flag("--amount") {
                Some(a) => a.parse().context("--amount")?,
                None => credit,
            };
            anyhow::ensure!(!amount.is_zero() && amount <= credit, "escrow credit is {credit} tzat; --amount {amount} doesn't fit");
            let share = ctx.view(ctx.escrow, IEscrow::premiumShareBpsCall {})?;
            let max_fee: u128 = match flag("--max-fee") {
                Some(f) => f.parse().context("--max-fee")?,
                None => intents::suggest_max_fee(&FeeModel::from_env()?, 120_000, ctx.evm.fees()?.1, share, intents::MAX_FEE_HEADROOM_BPS),
            };
            let now = ctx.now()?;
            let mut nonces = NonceBook::open(&ctx.name)?;
            let nonce = nonces.next(|w| ctx.view(ctx.escrow, IEscrow::nonceBitmapCall { owner: me, word: w }))?;
            let executor: Address = flag("--executor").unwrap_or_else(|| Address::ZERO.to_string()).parse().context("--executor")?;
            let ttl: u64 = flag("--ttl").unwrap_or_else(|| "600".into()).parse()?;
            let i = intents::intent(U256::from(max_fee), executor, nonce, U256::from(now + ttl), intents::signer_rung()?);
            let mut e = Envelope { chain: ctx.evm.chain_id()?, escrow: ctx.escrow, signer: me, action: Action::Withdraw(WithdrawIntent { owner: me, to, amount }), intent: i, sig: Default::default() };
            e.sig = ctx.sign_digest(e.digest())?.to_vec().into();
            let p = intents::post(&intents::outbox(), &e)?;
            println!("withdraw intent: {amount} tzat to {to}, maxFee {max_fee} tzat (protocol share {share} bps of the fee), nonce {nonce}: {}", p.display());
            ctx.note("intent", serde_json::json!({"kind": "withdraw", "zat": amount.to_string(), "maxFee": max_fee.to_string()}));
            Ok(())
        }
        Some("cancel") => {
            let nonces: Vec<U256> = args[1..].iter().map(|n| n.parse()).collect::<std::result::Result<_, _>>().context("nonces")?;
            anyhow::ensure!(!nonces.is_empty(), "usage: intent cancel NONCE…");
            for (w, mask) in intents::invalidate_masks(&nonces) {
                anyhow::ensure!(ctx.try_send(&format!("invalidate nonce word {w} mask {mask:#x}"), ctx.escrow, IEscrowExt::invalidateNoncesCall { wordPos: w, mask }, U256::ZERO), "invalidateNonces failed");
            }
            Ok(())
        }
        _ => bail!("usage: intent withdraw --to 0x… [--amount ZAT] [--max-fee ZAT] [--executor 0x…] [--ttl SECS] | intent cancel NONCE…"),
    }
}

/// Holds the Evm's tip cap at A for one intent's execution (A15), and lifts it on drop.
struct TipCap<'a>(&'a Ctx);

impl<'a> TipCap<'a> {
    fn hold(ctx: &'a Ctx, a: Option<u128>) -> Self {
        ctx.evm.tip_cap.set(a);
        Self(ctx)
    }
}

impl Drop for TipCap<'_> {
    fn drop(&mut self) {
        self.0.evm.tip_cap.set(None);
    }
}

enum Outcome {
    /// Mined, in this transaction.
    Submitted(B256),
    /// Retry later (unprofitable, short allowance, too early…).
    Refused(String),
    /// Never valid again: drop it.
    Gone(String),
}

struct Exec {
    model: FeeModel,
    share: u16,
    /// A15: the escrow's tip allowance A when its L1 fee cap is on (`feeCapParams`), else None.
    fee_cap_tip: Option<u128>,
    fill_bond: U256,
    min_pay_lead: u32,
    max_pay_window: u32,
    pay_margin: u32,
    window: u64,
    w: Windows,
    done: BTreeSet<B256>,
    noted: BTreeMap<String, String>,
    book: Book,
    scanners: (Scanner, Scanner),
    /// Retention of the claim kits we were handed (src/prune.rs).
    pruner: crate::prune::Pruner,
    /// W7b (src/early.rs): the fronters we consent to early fronts for (`INTENT_FRONTER` and the
    /// addresses listed in `INTENT_FRONTERS`, never `any`: src/fronters.rs), when early fronting is
    /// on (`FRONT_EARLY`, default on; each offer's chain is checked too).
    early_fronters: Option<crate::fronters::FronterSet>,
    /// AUDIT_DIR (src/auditview.rs): the test-only audit view, local chain ids only. When we
    /// claim a fill we sponsor with the visitor's kit, its Lane P payer record goes there, so the
    /// rehearsal's report can judge a visitor's payment no one fronted (checklist gap 15: no LP
    /// paid it, so no LP book holds it). The report re-checks every record against the
    /// transaction and the claim's statement: a record never makes a false claim true.
    #[cfg_attr(not(feature = "zwallet"), allow(dead_code))]
    audit: Option<PathBuf>,
    /// `INTENT_REGISTRY`: the `TesterRegistry` visitors' registrations are sent to (None: none).
    registry: Option<Address>,
    /// `INTENT_BADGE`: the `TesterBadge` testers' badges are sent to (None: none).
    badge: Option<Address>,
    /// `INTENT_KEYREG`: the `P00lKeyRegistry` owners' p00l key registrations are sent to (None:
    /// none).
    keyreg: Option<Address>,
    /// `INTENT_NAMES`: the `P00rNameRegistry` owners' name intents are sent to, and its gate (this
    /// executor's key, which signs the vouchers; 0: open claims). None: no name intents.
    names: Option<(Address, Address)>,
}

impl Exec {
    fn note_once(&mut self, ctx: &Ctx, key: String, msg: String) {
        let shape = crate::note_shape(&msg);
        if self.noted.get(&key) != Some(&shape) {
            ctx.log(&msg);
            self.noted.insert(key, shape);
        }
    }

    /// Submits `data` if `maxFee` covers its gas (`gas` = the estimate plus later steps), priced
    /// at what the chain charges per gas now (base fee + our tip), not at the max fee we set.
    fn priced(&self, ctx: &Ctx, e: &Envelope, gas: u64) -> Result<std::result::Result<u128, String>> {
        let price = ctx.evm.gas_price_paid()?;
        Ok(match self.model.decide(gas, price, self.share, e.intent.maxFee.saturating_to()) {
            FeeDecision::Submit { fee, .. } => Ok(fee),
            FeeDecision::Unprofitable { need, max_fee, cost } => Err(format!("unprofitable: needs a fee of {need} tzat (gas cost {cost} tzat at {price} wei/gas + margin), maxFee is {max_fee}")),
        })
    }

    fn evaluate(&mut self, ctx: &Ctx, e: &Envelope, path: &Path) -> Result<Outcome> {
        let me = ctx.evm.from;
        let now = ctx.now()?;
        if let Err(err) = e.verify() {
            return Ok(Outcome::Gone(format!("invalid: {err}")));
        }
        if e.chain != ctx.evm.chain_id()? || e.escrow != ctx.escrow {
            return Ok(Outcome::Gone("for another deployment".into()));
        }
        if e.intent.deadline < U256::from(now + 30) {
            return Ok(Outcome::Gone("expired".into()));
        }
        if e.intent.executor != Address::ZERO && e.intent.executor != me {
            return Ok(Outcome::Gone(format!("names another executor ({})", e.intent.executor)));
        }
        if ctx.view(ctx.escrow, IEscrowExt::frontNonceUsedCall { holder: e.signer, nonce: e.intent.nonce })? {
            return Ok(Outcome::Gone("nonce already used or cancelled".into()));
        }
        let max_fee = e.intent.maxFee;
        // Reserve and claim fees are capped by the fill's payout (the escrow's FeeTooHigh): estimate
        // with a fee that fits, so a signed maxFee above the payout reads as unprofitable, not as a
        // revert, and never ask for more than the cap.
        let mut cap = U256::MAX;
        let (data, value, extra_gas, paid_now) = match &e.action {
            Action::Open { order, .. } => {
                let id = ctx.view(ctx.escrow, IEscrow::orderIdCall { o: order.clone() })?;
                if ctx.view(ctx.escrow, IEscrow::getOrderCall { id })?.locker != Address::ZERO {
                    return Ok(Outcome::Gone("the order already exists".into()));
                }
                let need = order.amount + max_fee;
                if ctx.view(ctx.zzec, IToken::balanceOfCall(order.locker))? < need || ctx.view(ctx.zzec, IToken::allowanceCall { owner: order.locker, spender: ctx.escrow })? < need {
                    return Ok(Outcome::Refused("the locker's zZEC balance or allowance is below amount + maxFee".into()));
                }
                let (d, v) = e.call(max_fee, self.fill_bond);
                (d, v, 0u64, true)
            }
            Action::Withdraw(w) => {
                if ctx.view(ctx.escrow, IEscrow::zzecCreditCall(w.owner))? < w.amount {
                    return Ok(Outcome::Refused("the owner's credit is short".into()));
                }
                let (d, v) = e.call(max_fee.min(w.amount), self.fill_bond);
                (d, v, 0, true)
            }
            Action::Reserve(r) => {
                let st = ctx.view(ctx.escrow, IEscrow::getOrderCall { id: r.orderId })?;
                if st.locker == Address::ZERO || st.cancelled || st.expiry <= now {
                    return Ok(Outcome::Gone("the order is closed".into()));
                }
                // v0.11: a schedule moves the premium; the signed one is a bound (at least it for a
                // locker-paid premium, at most it for a filler-paid one), as `reserveWithSig` checks.
                let bps = ctx.view(ctx.escrow, IEscrowExt::orderPremiumCall { id: r.orderId })?.bps;
                if if st.direction == 0 { bps < r.premiumBps } else { bps > r.premiumBps } {
                    return Ok(Outcome::Refused(format!("signed premium bound {} bps, the order's is {bps} now", r.premiumBps)));
                }
                if !ctx.can_bond(r.amount)? {
                    return Ok(Outcome::Refused("we lack the zZEC fill bond".into()));
                }
                let lc_tip = ctx.view(ctx.lc(), ILightClient::tipHeightCall {})?;
                let Some(h_pay) = crate::pick_hpay(lc_tip, ctx.z.tip()?, self.min_pay_lead, self.max_pay_window, self.pay_margin) else {
                    return Ok(Outcome::Refused("the light client lags too far for a safe hPay".into()));
                };
                cap = U256::from(crate::intent_fee_cap(ctx, r.orderId, r.amount)?);
                let (d, v) = e.reserve_call(h_pay, max_fee.min(cap), self.fill_bond)?;
                (d, v, intents::CLAIM_GAS + intents::FINALIZE_GAS, false)
            }
            Action::Claim { c, .. } => {
                let opens: u64 = ctx.view(ctx.escrow, IEscrowExt::fallbackOpensAtCall { fillId: c.fillId })?.saturating_to();
                if opens == 0 || now < opens {
                    return Ok(Outcome::Refused(format!("the fallback window opens at {opens}")));
                }
                let f = ctx.fill(c.fillId)?;
                if f.status != FILL_RESERVED || f.beneficiary != e.signer {
                    return Ok(Outcome::Gone("not a live fill of the signer".into()));
                }
                if !ctx.can_bond(f.amount)? {
                    return Ok(Outcome::Refused("we lack the zZEC fill bond".into()));
                }
                cap = U256::from(crate::intent_fee_cap(ctx, f.orderId, f.amount)?);
                let (d, v) = e.call(max_fee.min(cap), self.fill_bond);
                (d, v, intents::FINALIZE_GAS, false)
            }
        };
        // A15 caps open and withdraw intents only (each is our one transaction). A reserve or claim
        // intent's fee also pays our later claim and finalize, so the signed maxFee alone bounds it
        // (v0.11.1 item 87). Under the cap a probe at maxFee may revert (FeeTooHigh), so probe at
        // fee 0, with our tip held to A (all the cap pays back over the base fee).
        let capped = self.fee_cap_tip.filter(|_| matches!(e.action, Action::Open { .. } | Action::Withdraw(_)));
        let _tip = TipCap::hold(ctx, capped);
        let (data, value) = if capped.is_some() { self.probe(e, ctx)? } else { (data, value) };
        let gas = match ctx.evm.estimate(ctx.escrow, &data, value) {
            Ok(g) => g + extra_gas,
            Err(err) => return Ok(Outcome::Refused(format!("would revert: {}", short(&err.to_string())))),
        };
        let fee = match self.priced(ctx, e, gas)? {
            Ok(f) if U256::from(f) > cap => return Ok(Outcome::Refused(format!("unprofitable: needs a fee of {f} tzat, above the fill's payout {cap}"))),
            Ok(f) => f,
            Err(why) => return Ok(Outcome::Refused(why)),
        };
        // The cap counts the call's own gas: at most the fee-0 probe's gas, at the price the next
        // block may have (the base fee falls at most 1/8).
        if let Some(a) = capped {
            let (tip, _) = ctx.evm.fees()?;
            let price = ctx.evm.base_fee()? * 7 / 8 + tip.min(a);
            let own = (gas - extra_gas) * 9 / 10;
            let cap15 = intents::fee_cap(own, price, e.intent.ethZatRung, self.share);
            if fee > cap15 {
                return Ok(Outcome::Refused(format!(
                    "unprofitable under the L1 fee cap: needs {fee} tzat, the cap pays {cap15} (rung {}, {own} gas at {price} wei)",
                    e.intent.ethZatRung
                )));
            }
        }
        // Rebuild with the fee we ask (≤ maxFee), not maxFee.
        let fee_u = U256::from(fee);
        let (data, value) = match &e.action {
            Action::Reserve(_) => {
                let lc_tip = ctx.view(ctx.lc(), ILightClient::tipHeightCall {})?;
                let h_pay = crate::pick_hpay(lc_tip, ctx.z.tip()?, self.min_pay_lead, self.max_pay_window, self.pay_margin).context("hPay")?;
                e.reserve_call(h_pay, fee_u, self.fill_bond)?
            }
            Action::Withdraw(w) => e.call(fee_u.min(w.amount), self.fill_bond),
            _ => e.call(fee_u, self.fill_bond),
        };
        let what = format!("execute {} intent of {} for a fee of {fee} tzat", e.action.kind(), e.signer);
        intentapi::mark(path, "sent", None, None);
        match ctx.evm.send(ctx.escrow, data, value) {
            Ok(tx) => {
                ctx.log(format!("ok   {what}"));
                let net = intents::net_of_share(fee, self.share);
                ctx.note("intent-exec", serde_json::json!({"kind": e.action.kind(), "signer": e.signer.to_string(), "fee": fee.to_string(), "paidNow": paid_now}));
                if paid_now && net > 0 {
                    ctx.note("earn", serde_json::json!({"what": "intent-fee", "kind": e.action.kind(), "zat": net.to_string()}));
                }
                Ok(Outcome::Submitted(tx))
            }
            Err(err) => Ok(Outcome::Refused(format!("send failed: {}", short(&err.to_string())))),
        }
    }

    /// The intent's calldata at fee 0 (the A15 probe: a zero fee is under any cap).
    /// Open and withdraw intents only: the capped kinds.
    fn probe(&self, e: &Envelope, _ctx: &Ctx) -> Result<(Vec<u8>, U256)> {
        Ok(e.call(U256::ZERO, self.fill_bond))
    }

    /// Fills we sponsor (reserve intents) or fallback-claimed for a beneficiary: claim with the
    /// beneficiary's kit, answer a challenge, finalize when the v0.08 queue opens.
    fn sponsored(&mut self, ctx: &Ctx) -> Result<()> {
        let me = ctx.evm.from;
        // W7b: consent to early fronts first. One that cannot be given (no local hot key, say)
        // must not stop the round: the sponsor's own claims come next.
        if let Err(err) = self.early_consent(ctx, me) {
            self.note_once(ctx, "early-consent".into(), format!("early front consent: {}", short(&err.to_string())));
        }
        let now = ctx.now()?;
        let ours: Vec<U256> = self
            .book
            .parties
            .iter()
            .filter(|(id, (filler, beneficiary))| (*filler == me && *beneficiary != me) || self.book.fallbacks.get(id) == Some(&me))
            .map(|(id, _)| *id)
            .collect();
        for fill_id in ours {
            let f = ctx.fill(fill_id)?;
            if f.status != FILL_RESERVED {
                continue;
            }
            let fallback_ours = self.book.fallbacks.get(&fill_id) == Some(&me);
            let we_claim = ctx.view(ctx.escrow, IEscrow::claimantCall { fillId: fill_id })? == me;
            if f.claimStatus == CL_NONE && we_claim && !fallback_ours {
                let Some(k) = kit::read(&kit::dir(), fill_id) else {
                    self.note_once(ctx, format!("kit-{fill_id}"), format!("sponsored fill #{fill_id}: waiting for the beneficiary's claim kit"));
                    continue;
                };
                if !crate::kit_holds(ctx, &k)? {
                    self.note_once(ctx, format!("kit-{fill_id}"), format!("sponsored fill #{fill_id}: the claim kit doesn't hold against our view (yet): not claiming"));
                    continue;
                }
                let call = IEscrow::claimCall { fillId: fill_id, checkpointId: k.checkpoint_id, lane: k.lane, paymentTag: k.tag, data: k.data.clone() };
                if ctx.try_send(&format!("claim sponsored fill #{fill_id} with the beneficiary's kit"), ctx.escrow, call, U256::ZERO) {
                    ctx.note("claim", serde_json::json!({"fill": fill_id.to_string(), "sponsored": true}));
                    #[cfg(feature = "zwallet")]
                    if crate::dispute::audit_kit(ctx, self.audit.as_deref(), fill_id, k.dispute.as_ref()).is_err() {
                        ctx.log(format!("WARNING could not write the payment of sponsored fill #{fill_id} to the audit view"));
                    }
                }
                continue;
            }
            if f.claimStatus == CL_CHALLENGED {
                #[cfg(feature = "zwallet")]
                if let Some(p) = kit::read(&kit::dir(), fill_id).and_then(|k| k.dispute).and_then(|d| crate::dispute::Paid::from_json(&d)) {
                    let p = crate::dispute::response_for(ctx, fill_id, &f, &p); // PQ15: v2 for Lane P
                    if let Err(err) = crate::dispute::publish_response(ctx.evm.chain_id()?, ctx.escrow, &p, &|h| ctx.evm.sign_hash(h)) {
                        ctx.log(format!("fail publish dispute response for sponsored fill #{fill_id}: {}", short(&err.to_string())));
                    }
                }
                crate::answer_claim(ctx, fill_id, &f, &self.w, crate::Answer::Defend, true, &|| Ok(false))?;
                continue;
            }
            if crate::claim_ready(&f, now, self.window) {
                match crate::queue_wait(ctx, fill_id)? {
                    queue::Wait::Open => {
                        let a = ctx.view(ctx.escrow, IEscrow::settlementAmountsCall { fillId: fill_id }).ok();
                        if ctx.try_send(&format!("settle sponsored fill #{fill_id}"), ctx.escrow, IEscrow::finalizeClaimCall { fillId: fill_id }, U256::ZERO) {
                            if let Some(a) = a.filter(|a| !a.toExecutor.is_zero()) {
                                ctx.note("earn", serde_json::json!({"what": "intent-fee", "kind": if fallback_ours { "claim" } else { "reserve" }, "fill": fill_id.to_string(), "zat": a.toExecutor.to_string()}));
                            }
                        }
                    }
                    w => self.note_once(ctx, format!("queue-{fill_id}"), format!("sponsored fill #{fill_id}: {}", queue::describe(w, crate::zcash_block_secs()))),
                }
            }
        }
        Ok(())
    }

    /// W7b (src/early.rs; proof of concept, test networks only): a visitor's early front offer
    /// on a fill we sponsor, with no claim yet, needs our consent as the fill's claimant (v0.08
    /// M-1: the sponsor gives up its claim right, and its bonds then back the fronter's claim).
    /// We sign it only for an offer reserved for the house fronter (`INTENT_FRONTER`), which
    /// checks the payment on its own node before it buys, and re-post the offer with it. The
    /// offer's chain must be one where early fronting runs; the consent signs that chain's
    /// EIP-712 domain, so an offer naming another chain gets a consent no escrow here accepts,
    /// and the fronter checks the offer's chain against its own before it buys.
    fn early_consent(&mut self, ctx: &Ctx, me: Address) -> Result<()> {
        let Some(fronters) = self.early_fronters.clone() else { return Ok(()) };
        let Some(sealer) = kit::sealer_at(&kit::key_path(), false).ok().flatten() else { return Ok(()) };
        let dir = crate::front::offers_dir();
        for (_, o) in crate::front::scan_offers(&dir, Some(&sealer)) {
            let Ok(mut o) = o else { continue };
            if !o.claimant_sig.is_empty() || !fronters.consents(o.auth.fronter) || !o.kit.as_ref().is_some_and(|k| k.is_early()) {
                continue;
            }
            if o.escrow != ctx.escrow || o.verify().is_err() || crate::early::Policy::from_env(o.chain)?.is_none() {
                continue;
            }
            let fill_id = o.auth.fillId;
            let f = ctx.fill(fill_id)?;
            if f.status != FILL_RESERVED || f.claimStatus != CL_NONE || f.filler != me || f.beneficiary != o.holder {
                continue;
            }
            if ctx.view(ctx.escrow, IEscrow::claimantCall { fillId: fill_id })? != me || ctx.view(ctx.escrow, IEscrow::payoutHolderCall { fillId: fill_id })? != o.holder {
                continue;
            }
            o.claimant_sig = ctx.sign_digest(o.digest())?.to_vec().into();
            crate::front::post_offer(&dir, &o, &sealer)?;
            ctx.log(format!("sponsored fill #{fill_id}: consent to its early front offer (to {}, a listed fronter, which checks the payment first)", o.auth.fronter));
        }
        Ok(())
    }

    /// Beneficiaries' `ReleaseUnserved` signatures for fills we sponsor (queued by the intent
    /// endpoint in `INTENTS/releases`, src/intentapi.rs): `releaseUnserved` once the escrow
    /// allows it (an unserved fill past its leaf wait), until the signature's deadline.
    fn releases(&mut self, ctx: &Ctx) -> Result<()> {
        use alloy_sol_types::SolCall;
        let me = ctx.evm.from;
        let dir = intentapi::releases_dir(&intents::outbox());
        let found = intentapi::scan_releases(&dir);
        if found.is_empty() {
            return Ok(());
        }
        let (now, chain) = (ctx.now()?, ctx.evm.chain_id()?);
        for (path, r) in found {
            let r = match r {
                Ok(r) => r,
                Err(err) => {
                    self.note_once(ctx, path.display().to_string(), format!("skip unreadable release {}: {}", path.display(), short(&err.to_string())));
                    continue;
                }
            };
            let d = r.digest();
            if self.done.contains(&d) {
                continue;
            }
            let f = ctx.fill(r.fill_id)?;
            let gone = if r.verify().is_err() || r.chain != chain || r.escrow != ctx.escrow {
                Some("invalid".to_string())
            } else if r.deadline < U256::from(now + 30) {
                Some("expired".into())
            } else if f.filler != me || f.beneficiary != r.signer || f.status != FILL_RESERVED {
                Some("not a live fill we sponsor for the signer".into())
            } else if ctx.view(ctx.escrow, IEscrowExt::frontNonceUsedCall { holder: r.signer, nonce: r.nonce })? {
                Some("nonce already used or cancelled".into())
            } else {
                None
            };
            if let Some(why) = gone {
                self.done.insert(d);
                ctx.log(format!("drop release of fill #{}: {why}", r.fill_id));
                intentapi::mark(&path, "refused", None, Some(&why));
                let _ = std::fs::rename(&path, path.with_extension("dropped"));
                continue;
            }
            let call = IEscrowExt::releaseUnservedCall { fillId: r.fill_id, nonce: r.nonce, deadline: r.deadline, sig: r.sig.clone() };
            if let Err(err) = ctx.evm.estimate(ctx.escrow, &call.abi_encode(), U256::ZERO) {
                let why = format!("not yet: would revert: {}", short(&err.to_string()));
                intentapi::mark(&path, "queued", None, Some(&why));
                self.note_once(ctx, d.to_string(), format!("release of fill #{}: {why}", r.fill_id));
                continue;
            }
            intentapi::mark(&path, "sent", None, None);
            match ctx.send(ctx.escrow, call, U256::ZERO) {
                Ok(tx) => {
                    self.done.insert(d);
                    ctx.log(format!("ok   release unserved fill #{} (the beneficiary's signature)", r.fill_id));
                    intentapi::mark(&path, "mined", Some(tx), None);
                    let _ = std::fs::rename(&path, path.with_extension("done"));
                }
                Err(err) => intentapi::mark(&path, "queued", None, Some(&format!("send failed: {}", short(&err.to_string())))),
            }
        }
        Ok(())
    }

    /// Visitors' zZEC permits for the escrow (queued by the intent endpoint in
    /// `INTENTS/permits`): `permit` on the token, unpaid (the intent it enables pays the fee).
    fn permits(&mut self, ctx: &Ctx) -> Result<()> {
        use alloy_sol_types::SolCall;
        let found = intentapi::scan_permits(&intentapi::permits_dir(&intents::outbox()));
        if found.is_empty() {
            return Ok(());
        }
        let (now, chain) = (ctx.now()?, ctx.evm.chain_id()?);
        for (path, p) in found {
            let p = match p {
                Ok(p) => p,
                Err(err) => {
                    self.note_once(ctx, path.display().to_string(), format!("skip unreadable permit {}: {}", path.display(), short(&err.to_string())));
                    continue;
                }
            };
            let d = p.digest();
            if self.done.contains(&d) {
                continue;
            }
            let gone = if p.verify().is_err() || p.chain != chain || p.token != ctx.zzec || p.spender != ctx.escrow {
                Some("invalid".to_string())
            } else if p.deadline < U256::from(now + 30) {
                Some("expired".into())
            } else if ctx.view(ctx.zzec, IToken::noncesCall { owner: p.owner })? != p.nonce {
                Some("the token's nonce moved on (used or replaced)".into())
            } else {
                None
            };
            if let Some(why) = gone {
                self.done.insert(d);
                ctx.log(format!("drop permit of {}: {why}", p.owner));
                intentapi::mark(&path, "refused", None, Some(&why));
                let _ = std::fs::rename(&path, path.with_extension("dropped"));
                continue;
            }
            let call = p.call();
            if let Err(err) = ctx.evm.estimate(ctx.zzec, &call.abi_encode(), U256::ZERO) {
                let why = format!("would revert: {}", short(&err.to_string()));
                intentapi::mark(&path, "queued", None, Some(&why));
                self.note_once(ctx, d.to_string(), format!("permit of {}: {why}", p.owner));
                continue;
            }
            intentapi::mark(&path, "sent", None, None);
            match ctx.send(ctx.zzec, call, U256::ZERO) {
                Ok(tx) => {
                    self.done.insert(d);
                    ctx.log(format!("ok   permit of {} for the escrow ({} tzat)", p.owner, p.value));
                    intentapi::mark(&path, "mined", Some(tx), None);
                    let _ = std::fs::rename(&path, path.with_extension("done"));
                }
                Err(err) => intentapi::mark(&path, "queued", None, Some(&format!("send failed: {}", short(&err.to_string())))),
            }
        }
        Ok(())
    }

    /// Visitors' hidden registrations (queued by the intent endpoint in `INTENTS/registers`):
    /// `register` on `TesterRegistry`, unpaid, as a permit is. The commitment is all we hold.
    fn registers(&mut self, ctx: &Ctx) -> Result<()> {
        use alloy_sol_types::SolCall;
        let Some(registry) = self.registry else { return Ok(()) };
        let found = intentapi::scan_registers(&intentapi::registers_dir(&intents::outbox()));
        if found.is_empty() {
            return Ok(());
        }
        let (now, chain) = (ctx.now()?, ctx.evm.chain_id()?);
        for (path, g) in found {
            let g = match g {
                Ok(g) => g,
                Err(err) => {
                    self.note_once(ctx, path.display().to_string(), format!("skip unreadable registration {}: {}", path.display(), short(&err.to_string())));
                    continue;
                }
            };
            let d = g.digest();
            if self.done.contains(&d) {
                continue;
            }
            let rec = ctx.view(registry, crate::ITesterRegistry::recordOfCall { workerKey: g.worker_key })?;
            let gone = if g.verify().is_err() || g.chain != chain || g.registry != registry {
                Some("invalid".to_string())
            } else if g.deadline < now + 30 {
                Some("expired".into())
            } else if rec.nonce >= g.nonce {
                Some("the key's record has a nonce as high (a later registration won)".into())
            } else {
                None
            };
            if let Some(why) = gone {
                self.done.insert(d);
                ctx.log(format!("drop registration of {}: {why}", g.worker_key));
                intentapi::mark(&path, "refused", None, Some(&why));
                let _ = std::fs::rename(&path, path.with_extension("dropped"));
                continue;
            }
            let call = g.call();
            if let Err(err) = ctx.evm.estimate(registry, &call.abi_encode(), U256::ZERO) {
                // Frozen or a house key (checked by the endpoint too), or the node is down: kept
                // until its deadline, which the endpoint holds to at most INTENT_MAX_TTL.
                let why = format!("would revert: {}", short(&err.to_string()));
                intentapi::mark(&path, "queued", None, Some(&why));
                self.note_once(ctx, d.to_string(), format!("registration of {}: {why}", g.worker_key));
                continue;
            }
            intentapi::mark(&path, "sent", None, None);
            match ctx.send(registry, call, U256::ZERO) {
                Ok(tx) => {
                    self.done.insert(d);
                    ctx.log(format!("ok   registration of {} (nonce {}; a commitment only)", g.worker_key, g.nonce));
                    intentapi::mark(&path, "mined", Some(tx), None);
                    let _ = std::fs::rename(&path, path.with_extension("done"));
                }
                Err(err) => intentapi::mark(&path, "queued", None, Some(&format!("send failed: {}", short(&err.to_string())))),
            }
        }
        Ok(())
    }

    /// Testers' badges (queued by the intent endpoint in `INTENTS/badges`, after it checked the
    /// signer's activity): `mint` on `TesterBadge`, unpaid, as a registration is. Dropped once the
    /// signer or the recipient holds a badge (another of its items won), or past its deadline.
    fn badges(&mut self, ctx: &Ctx) -> Result<()> {
        use alloy_sol_types::SolCall;
        let Some(badge) = self.badge else { return Ok(()) };
        let found = intentapi::scan_badges(&intentapi::badges_dir(&intents::outbox()));
        if found.is_empty() {
            return Ok(());
        }
        let (now, chain) = (ctx.now()?, ctx.evm.chain_id()?);
        for (path, b) in found {
            let b = match b {
                Ok(b) => b,
                Err(err) => {
                    self.note_once(ctx, path.display().to_string(), format!("skip unreadable badge {}: {}", path.display(), short(&err.to_string())));
                    continue;
                }
            };
            let d = b.digest();
            if self.done.contains(&d) {
                continue;
            }
            let gone = if b.verify().is_err() || b.chain != chain || b.badge != badge {
                Some("invalid".to_string())
            } else if b.deadline < now + 30 {
                Some("expired".into())
            } else if ctx.view(badge, crate::ITesterBadge::badgeBySignerCall { signer: b.signer })? != U256::ZERO {
                Some("the signer has a badge (another of its badges won)".into())
            } else if ctx.view(badge, crate::ITesterBadge::badgeOfCall { recipient: b.recipient })? != U256::ZERO {
                Some("the recipient has a badge".into())
            } else {
                None
            };
            if let Some(why) = gone {
                self.done.insert(d);
                ctx.log(format!("drop badge of {}: {why}", b.signer));
                intentapi::mark(&path, "refused", None, Some(&why));
                let _ = std::fs::rename(&path, path.with_extension("dropped"));
                continue;
            }
            let call = b.call();
            if let Err(err) = ctx.evm.estimate(badge, &call.abi_encode(), U256::ZERO) {
                // Closed or a house key (checked by the endpoint too), or the node is down: kept
                // until its deadline, which the endpoint holds to at most INTENT_MAX_TTL.
                let why = format!("would revert: {}", short(&err.to_string()));
                intentapi::mark(&path, "queued", None, Some(&why));
                self.note_once(ctx, d.to_string(), format!("badge of {}: {why}", b.signer));
                continue;
            }
            intentapi::mark(&path, "sent", None, None);
            match ctx.send(badge, call, U256::ZERO) {
                Ok(tx) => {
                    self.done.insert(d);
                    ctx.log(format!("ok   badge of {} (a feedback hash {})", b.signer, if b.feedback_hash == B256::ZERO { "no" } else { "and" }));
                    intentapi::mark(&path, "mined", Some(tx), None);
                    let _ = std::fs::rename(&path, path.with_extension("done"));
                }
                Err(err) => intentapi::mark(&path, "queued", None, Some(&format!("send failed: {}", short(&err.to_string())))),
            }
        }
        Ok(())
    }

    /// Owners' p00l key registrations (queued by the intent endpoint in `INTENTS/keyregs`):
    /// `register` on `P00lKeyRegistry`, unpaid, as a badge is. Sent without the 1,184-byte key
    /// when the address's key is already published (`publishedAt`), which the registry allows.
    /// Dropped once the owner's stored nonce is as high (a later registration won), or past its
    /// deadline.
    fn keyregs(&mut self, ctx: &Ctx) -> Result<()> {
        use alloy_sol_types::SolCall;
        let Some(registry) = self.keyreg else { return Ok(()) };
        let found = intentapi::scan_keyregs(&intentapi::keyregs_dir(&intents::outbox()));
        if found.is_empty() {
            return Ok(());
        }
        let (now, chain) = (ctx.now()?, ctx.evm.chain_id()?);
        for (path, k) in found {
            let k = match k {
                Ok(k) => k,
                Err(err) => {
                    self.note_once(ctx, path.display().to_string(), format!("skip unreadable p00l key registration {}: {}", path.display(), short(&err.to_string())));
                    continue;
                }
            };
            let d = k.digest();
            if self.done.contains(&d) {
                continue;
            }
            let gone = if k.verify().is_err() || k.chain != chain || k.registry != registry {
                Some("invalid".to_string())
            } else if k.deadline < now + 30 {
                Some("expired".into())
            } else if ctx.view(registry, crate::IP00lKeyRegistry::keyOfCall { owner: k.owner })?.nonce >= k.nonce {
                Some("the owner's record has a nonce as high (a later registration won)".into())
            } else {
                None
            };
            if let Some(why) = gone {
                self.done.insert(d);
                ctx.log(format!("drop p00l key registration of {}: {why}", k.owner));
                intentapi::mark(&path, "refused", None, Some(&why));
                let _ = std::fs::rename(&path, path.with_extension("dropped"));
                continue;
            }
            let published = ctx.view(registry, crate::IP00lKeyRegistry::publishedAtCall { addrHash: k.addr_hash() })? != 0;
            let call = k.call(!published);
            if let Err(err) = ctx.evm.estimate(registry, &call.abi_encode(), U256::ZERO) {
                // The node is down, or the chain moved under it: kept until its deadline, which
                // the endpoint holds to at most INTENT_MAX_TTL.
                let why = format!("would revert: {}", short(&err.to_string()));
                intentapi::mark(&path, "queued", None, Some(&why));
                self.note_once(ctx, d.to_string(), format!("p00l key registration of {}: {why}", k.owner));
                continue;
            }
            intentapi::mark(&path, "sent", None, None);
            match ctx.send(registry, call, U256::ZERO) {
                Ok(tx) => {
                    self.done.insert(d);
                    ctx.log(format!("ok   p00l key registration of {} (nonce {}; the key {})", k.owner, k.nonce, if published { "already published, left out" } else { "published" }));
                    intentapi::mark(&path, "mined", Some(tx), None);
                    let _ = std::fs::rename(&path, path.with_extension("done"));
                }
                Err(err) => intentapi::mark(&path, "queued", None, Some(&format!("send failed: {}", short(&err.to_string())))),
            }
        }
        Ok(())
    }

    /// p00rnames (src/names.rs): owners' name intents queued by the endpoint in `INTENTS/names`,
    /// checked against the registry again and sent unpaid; a claim carries this executor's voucher.
    fn names(&mut self, ctx: &Ctx) -> Result<()> {
        let Some((registry, gate)) = self.names else { return Ok(()) };
        let dir = crate::names::names_dir(&intents::outbox());
        crate::names::send_queued(&ctx.evm, registry, gate, &dir, &mut self.done, &|m: &str| ctx.log(m))?;
        Ok(())
    }

    fn round(&mut self, ctx: &Ctx) -> Result<()> {
        self.book.poll(ctx, &mut self.scanners.0, &mut self.scanners.1)?;
        // Permits first, so an open intent that needs one finds the allowance in the same round.
        self.permits(ctx)?;
        self.registers(ctx)?;
        self.badges(ctx)?;
        self.keyregs(ctx)?;
        self.names(ctx)?;
        for (path, e) in intents::scan(&intents::outbox()) {
            let e = match e {
                Ok(e) => e,
                Err(err) => {
                    self.note_once(ctx, path.display().to_string(), format!("skip unreadable intent {}: {}", path.display(), short(&err.to_string())));
                    continue;
                }
            };
            let d = e.digest();
            if self.done.contains(&d) {
                continue;
            }
            match self.evaluate(ctx, &e, &path)? {
                Outcome::Submitted(tx) => {
                    self.done.insert(d);
                    intentapi::mark(&path, "mined", Some(tx), None);
                    let _ = std::fs::rename(&path, path.with_extension("done"));
                }
                Outcome::Gone(why) => {
                    self.done.insert(d);
                    ctx.log(format!("drop {} intent of {}: {why}", e.action.kind(), e.signer));
                    intentapi::mark(&path, "refused", None, Some(&why));
                    let _ = std::fs::rename(&path, path.with_extension("dropped"));
                }
                Outcome::Refused(why) => {
                    intentapi::mark(&path, "queued", None, Some(&why));
                    self.note_once(ctx, d.to_string(), format!("refuse {} intent of {} for now: {why}", e.action.kind(), e.signer));
                }
            }
        }
        self.releases(ctx)?;
        self.sponsored(ctx)?;
        // BD1p: the kits we were handed go 4 days after their fill is done; BD1q: so do the
        // front offers the intent endpoint queued (each carries a kit).
        let mut kits = kit::files(&kit::dir());
        let mut offers = crate::front::OfferFiles { dir: crate::front::offers_dir() };
        ctx.retention(&mut self.pruner, &mut [&mut kits, &mut offers]);
        ctx.sweep()
    }
}

/// The `executor` role.
pub fn run(ctx: &Ctx) -> Result<()> {
    let mut x = Exec {
        model: FeeModel::from_env()?,
        share: ctx.view(ctx.escrow, IEscrow::premiumShareBpsCall {})?,
        // a pre-v0.11 escrow has no such view: no cap
        fee_cap_tip: ctx.view(ctx.escrow, IEscrowExt::feeCapParamsCall {}).ok().filter(|p| p.on).map(|p| p.tipWei.saturating_to()),
        fill_bond: ctx.view(ctx.escrow, IEscrow::fillBondCall {})?,
        min_pay_lead: ctx.view(ctx.escrow, IEscrow::minPayLeadCall {})?,
        max_pay_window: ctx.view(ctx.escrow, IEscrow::maxPayWindowCall {})?,
        pay_margin: env("LP_PAY_MARGIN", "120").parse()?,
        window: ctx.view(ctx.escrow, IEscrow::challengeWindowCall {})?,
        w: Windows::of_escrow(ctx)?,
        done: BTreeSet::new(),
        noted: BTreeMap::new(),
        book: Book::default(),
        scanners: (Scanner::new(), Scanner::new()),
        pruner: ctx.pruner()?,
        early_fronters: match std::env::var("FRONT_EARLY").map(|v| v.trim() == "0") {
            Ok(true) => None,
            _ => Some(crate::fronters::FronterSet::from_env()?).filter(|s| !s.listed.is_empty()),
        },
        // Refused off the local chain ids, before anything is sent (src/auditview.rs).
        audit: crate::auditview::dir(ctx.evm.chain_id()?)?,
        registry: intentapi::registry_from_env()?,
        badge: intentapi::badge_from_env()?,
        keyreg: intentapi::keyreg_from_env()?,
        names: match crate::names::registry_from_env()? {
            Some(r) => Some((r, crate::names::check_gate(&ctx.evm, r)?)),
            None => None,
        },
    };
    if let Some((r, gate)) = x.names {
        let (_, fixture) = crate::names::tag_key_from_env(ctx.evm.chain_id()?)?;
        ctx.log(format!(
            "executor: sends owners' name intents to the P00rNameRegistry at {r}, unpaid; {}{}",
            if gate == Address::ZERO { "open claims (no gate)" } else { "signs the gate's vouchers (one name per invite code)" },
            if fixture { "; invite tags under the public local-testing fixture key" } else { "" }
        ));
    }
    if let Some(k) = x.keyreg {
        ctx.log(format!("executor: sends owners' p00l key registrations to the P00lKeyRegistry at {k}, unpaid"));
    }
    if let Some(b) = x.badge {
        ctx.log(format!("executor: sends testers' badges to the TesterBadge at {b}, unpaid"));
    }
    if let Some(r) = x.registry {
        ctx.log(format!("executor: sends visitors' hidden registrations to the TesterRegistry at {r}, unpaid"));
    }
    if let Some(f) = &x.early_fronters {
        let named = f.listed.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", ");
        ctx.log(format!("executor: consents to early front offers for the fills it sponsors, sold to {named} only (W7b, proof of concept; INTENT_FRONTER, INTENT_FRONTERS)"));
    }
    // Plain claim kits from before BD1p (KITS): sealed under the kit key, then removed.
    if let Ok(Some(s)) = kit::sealer_at(&kit::key_path(), false) {
        let n = kit::migrate(&kit::dir(), &s);
        if n > 0 {
            ctx.log(format!("claim kits: sealed {n} plain kits"));
        }
    }
    ctx.log(format!(
        "executor: intents from {} (fee model: {} zat per ETH, margin {} bps, protocol share {} bps of each fee)",
        intents::outbox().display(),
        x.model.zat_per_eth,
        x.model.margin_bps,
        x.share
    ));
    // Roadmap F23: the web app's intents over HTTP, into the same inbox (src/intentapi.rs).
    if let Some(listen) = std::env::var("INTENT_LISTEN").ok().filter(|l| !l.trim().is_empty()) {
        let cfg = intentapi::Config::from_env(ctx.evm.chain_id()?, ctx.escrow, ctx.zzec)?;
        intentapi::spawn(listen.trim(), cfg, ctx.evm.url.clone(), ctx.evm.from, ctx.name.clone())?;
    }
    ctx.ready_fill_bonds()?;
    loop {
        if let Err(e) = x.round(ctx) {
            ctx.log(format!("round failed: {}", short(&e.to_string())));
        }
        std::thread::sleep(Duration::from_secs(ctx.interval));
    }
}
