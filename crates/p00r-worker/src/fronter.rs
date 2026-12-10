//! The `fronter` role and the holder's front one-shots (`front-offer`, `front-quote`,
//! `front-cancel`); the pricing and the offer format are in src/front.rs.

use crate::front::{self, ClaimState, Offer, Pricing, Risk};
use crate::journal::{OpeningStore, default_openings_path};
use crate::{
    Book, CL_CHALLENGED, CL_NONE, CL_PENDING, CP_FINAL, Ctx, FILL_RESERVED, FILL_SETTLED, Fill, FrontAuth, IEscrow, IEscrowExt, IToken, LANE_P, LANE_T, Scanner, Truth, Windows, early, env, kit,
    queue, short,
};
use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_sol_types::SolCall;
use anyhow::{Context, Result, bail, ensure};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// The payout base, floor and amounts of a fill, from the escrow's public views.
struct Terms {
    base: U256,
    floor: U256,
    to_holder: U256,
    fronted: bool,
}

fn terms(ctx: &Ctx, fill_id: U256, share: u16, max_bps: u16, book: Option<&Book>) -> Result<Terms> {
    let a = ctx.view(ctx.escrow, IEscrow::settlementAmountsCall { fillId: fill_id })?;
    let base = front::front_base(a.toHolder, a.toExecutor, a.extraShare, share);
    let f = ctx.fill(fill_id)?;
    let holder = ctx.view(ctx.escrow, IEscrow::payoutHolderCall { fillId: fill_id })?;
    let fronted = holder != f.beneficiary || book.is_some_and(|b| b.fronted.contains_key(&fill_id));
    Ok(Terms { base, floor: front::floor_price(base, max_bps), to_holder: a.toHolder, fronted })
}

/// Seconds until the fill is expected to settle (pricing input).
fn secs_left(ctx: &Ctx, fill_id: U256, f: &Fill, window: u64) -> Result<u64> {
    let now = ctx.now()?;
    let dispute = match ClaimState::of(f.claimStatus) {
        ClaimState::None => env("FRONT_ASSUME_SECS", "").parse().unwrap_or(window * 2 + 1800),
        ClaimState::Pending => (f.postedAt + window).saturating_sub(now),
        _ => 0,
    };
    let queued = match crate::queue_wait(ctx, fill_id)? {
        queue::Wait::Open => 0,
        queue::Wait::Queued { blocks, secs } => blocks.saturating_mul(crate::zcash_block_secs()).max(secs),
    };
    Ok(dispute.max(queued))
}

/// Is the payer's dispute record usable: it opens the payment the claim (or kit) cites?
#[cfg(feature = "zwallet")]
fn opening_holds(ctx: &Ctx, fill_id: U256, k: &kit::ClaimKit) -> Result<bool> {
    let Some(p) = k.dispute.as_ref().and_then(crate::dispute::Paid::from_json) else { return Ok(false) };
    if p.opening_bytes().is_none() || p.tag != k.tag || p.fill_id != fill_id {
        return Ok(false);
    }
    let s = ctx.view(ctx.escrow, IEscrow::paymentStatementCall { fillId: fill_id, checkpointId: k.checkpoint_id, lane: k.lane, paymentTag: k.tag, dataHash: k.data_hash() })?;
    // PQ15: the verifier will want the receiver leaf (v2); a web payer's v1 record gets it from
    // the order's receivers, so we only buy what the verifier would judge true.
    crate::dispute::memo_rule_with(&ctx.z, &s, &crate::dispute::with_receiver(&p, s.recvRoot, s.leafIndex))
}

#[cfg(not(feature = "zwallet"))]
fn opening_holds(_ctx: &Ctx, _fill_id: U256, _k: &kit::ClaimKit) -> Result<bool> {
    Ok(false) // no note decryption in this build: shielded fronts need a proven claim
}

/// The root a front rests on (D3's per-root cap): the Zcash checkpoint of the fill's claim, or of
/// the kit we would claim with; None for an early kit (no checkpoint yet: the early caps hold it).
fn front_root(claim: ClaimState, k: Option<&kit::ClaimKit>, f: &Fill) -> Option<u64> {
    let id = match claim {
        ClaimState::None => k.filter(|k| !k.is_early()).map(|k| k.checkpoint_id)?,
        _ => f.checkpointId,
    };
    (id != 0).then_some(id)
}

/// What an early-fronted fill needs next (W7b).
enum EarlyStep {
    Wait,
    Lost,
    Kit(kit::ClaimKit),
}

/// W7b: an early kit's payment checked on our node (src/early.rs): Ok(confirmations) or why not.
#[cfg(feature = "zwallet")]
fn early_payment(ctx: &Ctx, fill_id: U256, f: &Fill, k: &kit::ClaimKit, mempool_ok: bool) -> Result<std::result::Result<u32, String>> {
    let binding = ctx.view(ctx.escrow, IEscrow::fillBindingCall { fillId: fill_id })?;
    let order = ctx.view(ctx.escrow, IEscrow::getOrderCall { id: f.orderId })?;
    Ok(early::check_payment(&ctx.z, f, binding, order.recvRoot, k, mempool_ok)?.map(|p| p.confs))
}

#[cfg(not(feature = "zwallet"))]
fn early_payment(_ctx: &Ctx, _fill_id: U256, _f: &Fill, _k: &kit::ClaimKit, _mempool_ok: bool) -> Result<std::result::Result<u32, String>> {
    Ok(Err("this build cannot open a Lane P payment (feature zwallet)".into()))
}

struct Fronter {
    pricing: Pricing,
    share: u16,
    max_bps: u16,
    window: u64,
    w: Windows,
    store: OpeningStore,
    book: Book,
    scanners: (Scanner, Scanner),
    seen: BTreeMap<B256, String>,
    /// Offers already booked as rejected, by reason class (one `reject` record each).
    rejected: BTreeSet<(B256, &'static str)>,
    noted: BTreeMap<String, String>,
    paid: BTreeMap<U256, U256>,
    done: BTreeSet<U256>,
    /// Retention of the opening store and the offers (src/prune.rs).
    pruner: crate::prune::Pruner,
    /// The kit key's sealer: offers are sealed under it (BD1q).
    kits: Option<crate::journal::Sealer>,
    /// W7b: early fronting's caps on this chain (src/early.rs), None where it is off or refused;
    /// decided at the first offer of our deployment (its chain checked against our node's).
    early: Option<early::Policy>,
    /// The chain that decision was made on (0: not yet).
    chain: u64,
    /// Early fronts: rounds their payment was definitely missing past hPay (src/lpguard.rs).
    misses: BTreeMap<U256, u32>,
    /// Between rounds: what our node said last about each waiting offer's payment
    /// (`watch_between`).
    watched: BTreeMap<B256, String>,
    /// Early fronts: when (chain time) we first saw a final checkpoint that covers the payment.
    anchor_seen: BTreeMap<U256, u64>,
    /// AUDIT_DIR (src/auditview.rs): the test-only audit view, local chain ids only. A bought
    /// Lane P front's payer record goes there, so the rehearsal's report can judge a visitor's
    /// payment (no LP paid it, so no LP book holds it). The report re-checks every record against
    /// the transaction and the claim's statement: a record never makes a false claim true.
    #[cfg_attr(not(feature = "zwallet"), allow(dead_code))]
    audit: Option<std::path::PathBuf>,
    #[cfg(feature = "zwallet")]
    ichain: crate::lanep::IronwoodChain,
    /// Open fronting (src/fronters.rs): our signed quote's life in seconds (`FRONT_QUOTE_TTL`;
    /// 0, the default: no quote, today's behaviour), where it is written (`FRONT_QUOTES`) and the
    /// executor's endpoint it is posted to (`FRONT_QUOTE_URL`, a fronter on another box).
    quote_ttl: u64,
    quote_url: Option<String>,
    /// When we last published (chain time).
    quoted_at: u64,
}

impl Fronter {
    /// Open fronting: the quote for our tiers, from our own pricing. The early tier is our
    /// policy's confirmations (when early fronting runs on this chain) and prices an unclaimed
    /// Lane P fill with its opening; `final` prices a posted, unproven Lane P claim. Each is what
    /// the visitor allows (src/fronters.rs `quote_bps`: our discount kept after the protocol's
    /// share, + 1 bps). The largest payout: our balance, the capital, FRONT_MAX_ZAT and, with an
    /// early tier, the early cap.
    fn make_quote(&mut self, ctx: &Ctx, now: u64) -> Result<Option<crate::fronters::Quote>> {
        use crate::fronters::{FINAL, Quote, quote_bps, tier_key};
        let chain = ctx.evm.chain_id()?;
        self.learn_chain(ctx, chain)?;
        let mut tiers = BTreeMap::new();
        let early = |confs| Risk { secs_left: 0, lane: LANE_P, claim: ClaimState::None, has_opening: true, confs: Some(confs) };
        let mut max_zat = self.pricing.max_zat.min(self.pricing.capital_zat.unwrap_or(u128::MAX));
        if let Some(p) = self.early {
            if let Ok(d) = self.pricing.discount_bps(&early(p.confs)) {
                tiers.insert(tier_key(Some(p.confs)), quote_bps(d, self.share));
                max_zat = max_zat.min(u128::from(p.max_zat));
            }
        }
        let fin = Risk { secs_left: 0, lane: LANE_P, claim: ClaimState::Pending, has_opening: true, confs: None };
        if let Ok(d) = self.pricing.discount_bps(&fin) {
            tiers.insert(FINAL.to_string(), quote_bps(d, self.share));
        }
        let balance: u128 = ctx.view(ctx.zzec, IToken::balanceOfCall(ctx.evm.from))?.saturating_to();
        let max_zat = u64::try_from(max_zat.min(balance)).unwrap_or(u64::MAX);
        if tiers.is_empty() || max_zat == 0 {
            return Ok(None);
        }
        let mut q = Quote { chain, escrow: ctx.escrow, fronter: ctx.evm.from, tiers, max_zat, expires: now + self.quote_ttl, sig: Bytes::new() };
        q.sig = ctx.sign_digest(q.digest())?.to_vec().into();
        Ok(Some(q))
    }

    /// Publishes our quote once a third of its life has passed: to the quotes folder (the house's
    /// own box) and, with FRONT_QUOTE_URL, to the executor's endpoint (`kind: quote`).
    fn publish_quote(&mut self, ctx: &Ctx) -> Result<()> {
        if self.quote_ttl == 0 {
            return Ok(());
        }
        let now = ctx.now()?;
        if self.quoted_at != 0 && now < self.quoted_at + self.quote_ttl / 3 {
            return Ok(());
        }
        let Some(q) = self.make_quote(ctx, now)? else {
            self.note_once(ctx, "quote".into(), "fronter: no quote published (no tier priced, or no zZEC to front with)".into());
            return Ok(());
        };
        self.quoted_at = now;
        match &self.quote_url {
            None => crate::fronters::store(&crate::fronters::quotes_dir(), &q)?,
            Some(url) => {
                let r = crate::net::send_agent_for(url).post(url.as_str()).config().http_status_as_error(false).build().send_json(&q.to_json());
                match r {
                    Ok(resp) if resp.status().as_u16() == 202 => {}
                    Ok(resp) => self.note_once(ctx, "quote-post".into(), format!("fronter: the executor refused our quote ({})", resp.status().as_u16())),
                    Err(e) => self.note_once(ctx, "quote-post".into(), format!("fronter: could not post our quote: {}", crate::net::redact(&e.to_string()))),
                }
            }
        }
        self.note_once(ctx, "quote".into(), format!("fronter: quote published, bps by tier {} (the visitor's discount), up to {} tzat, for {} s", q.tiers_text(), q.max_zat, self.quote_ttl));
        Ok(())
    }

    /// W7b: early fronting's policy for our chain, once (`chain` is an offer's, already checked
    /// to be our node's), and the line that says what it is.
    fn learn_chain(&mut self, ctx: &Ctx, chain: u64) -> Result<()> {
        if self.chain == chain {
            return Ok(());
        }
        self.chain = chain;
        self.early = early::Policy::from_env(chain)?;
        match self.early {
            Some(p) => ctx.log(format!(
                "fronter: early fronting ON (proof of concept, chain {chain}): a joined entry {}, at most {} tzat a front and {} early fronts a day; the house proves {} s after a final checkpoint if the tab has not",
                if p.takes_mempool() { "at 0 confirmations, as soon as the payment is in our node's mempool (our house-mined Zcash chain only)".to_string() } else { format!("after {} Zcash confirmations on our node", p.confs) },
                p.max_zat,
                p.day_cap,
                p.tab_secs
            )),
            None => ctx.log(format!("fronter: early fronting off on chain {chain}: fronts against a final checkpoint only")),
        }
        Ok(())
    }

    /// Sends like `ctx.try_send` and books the gas it cost in the journal (`gas`: the hot key's
    /// ETH before and after; a revert's gas counts too), for `fronter-report`.
    fn send_metered<C: SolCall>(&self, ctx: &Ctx, what: &str, fill: Option<U256>, msg: &str, to: Address, call: C) -> bool {
        let before = if ctx.evm.dry_run { None } else { ctx.evm.balance(ctx.evm.from).ok() };
        let ok = ctx.try_send(msg, to, call, U256::ZERO);
        if let Some(b) = before
            && let Ok(a) = ctx.evm.balance(ctx.evm.from)
            && b > a
        {
            ctx.note("gas", serde_json::json!({"what": what, "wei": (b - a).to_string(), "fill": fill.map(|f| f.to_string()), "route": self.pricing.route}));
        }
        ok
    }

    /// The bounded approval before paying `pay` (src/front.rs `approval_for`): approves the
    /// capital (FRONT_CAPITAL_ZAT, else the balance) when the allowance is short of `pay` or above
    /// the cap. False: no front (above the cap, or the approval failed).
    fn allow(&self, ctx: &Ctx, pay: U256) -> Result<bool> {
        let me = ctx.evm.from;
        let allowance = ctx.view(ctx.zzec, IToken::allowanceCall { owner: me, spender: ctx.escrow })?;
        let balance = ctx.view(ctx.zzec, IToken::balanceOfCall(me))?;
        match front::approval_for(pay, allowance, self.pricing.capital_zat, balance) {
            Ok(None) => Ok(true),
            // DRY_RUN: the approval is simulated, then the front too (its estimate may revert
            // for the missing allowance; both are logged).
            Ok(Some(target)) => Ok(self.send_metered(ctx, "approve", None, &format!("approve escrow for {target} tzat (the capital cap; was {allowance})"), ctx.zzec, IToken::approveCall { spender: ctx.escrow, amount: target }) || ctx.evm.dry_run),
            Err(why) => {
                ctx.log(format!("skip front: {why}"));
                Ok(false)
            }
        }
    }

    fn note_once(&mut self, ctx: &Ctx, key: String, msg: String) {
        let shape = crate::note_shape(&msg);
        if self.noted.get(&key) != Some(&shape) {
            ctx.log(&msg);
            self.noted.insert(key, shape);
        }
    }

    /// Ok(price) to buy `o`, or why not.
    fn evaluate(&mut self, ctx: &Ctx, o: &Offer) -> Result<std::result::Result<U256, String>> {
        let me = ctx.evm.from;
        let now = ctx.now()?;
        let fill_id = o.auth.fillId;
        if let Err(e) = o.verify() {
            return Ok(Err(format!("invalid offer: {e}")));
        }
        if o.chain != ctx.evm.chain_id()? || o.escrow != ctx.escrow || o.auth.asset != ctx.zzec {
            return Ok(Err("another deployment or asset".into()));
        }
        self.learn_chain(ctx, o.chain)?;
        if o.auth.fronter != Address::ZERO && o.auth.fronter != me {
            return Ok(Err("reserved for another fronter".into()));
        }
        if o.auth.deadline < U256::from(now + 60) {
            return Ok(Err("expired (or about to)".into()));
        }
        if ctx.view(ctx.escrow, IEscrowExt::frontNonceUsedCall { holder: o.holder, nonce: o.auth.nonce })? {
            return Ok(Err("nonce used or cancelled".into()));
        }
        let f = ctx.fill(fill_id)?;
        if f.status != FILL_RESERVED {
            return Ok(Err("the fill is over".into()));
        }
        if ctx.view(ctx.escrow, IEscrow::payoutHolderCall { fillId: fill_id })? != o.holder || o.holder == me {
            return Ok(Err("the signer is not the current payout holder".into()));
        }
        let claim = ClaimState::of(f.claimStatus);
        let mut has_opening = false;
        let mut early_confs = None;
        match claim {
            ClaimState::None => {
                // We become the only claimant: we need the kit, and a sponsor's consent (M-1).
                let claimant = ctx.view(ctx.escrow, IEscrow::claimantCall { fillId: fill_id })?;
                if claimant != o.holder && claimant != me && crate::evmkey::recover(o.digest(), &o.claimant_sig) != Some(claimant) {
                    return Ok(Err(format!("sponsored by {claimant} without its consent (v0.08 M-1: the beneficiary claims with claimWithSig first, then sells)")));
                }
                if ctx.view(ctx.escrow, IEscrow::claimsClosedCall { fillId: fill_id })? {
                    return Ok(Err("claims are closed".into()));
                }
                let Some(k) = &o.kit else { return Ok(Err("no claim kit: we could never claim".into())) };
                if k.is_early() {
                    // W7b: no proof yet; the payment, its opening and its receiver on our node.
                    let Some(p) = self.early else { return Ok(Err("an early kit (no proof yet), and early fronting is off on this chain".into())) };
                    if k.lane != LANE_P {
                        return Ok(Err("early fronting takes Lane P payments only".into()));
                    }
                    match early_payment(ctx, fill_id, &f, k, p.takes_mempool())? {
                        Ok(confs) if confs >= p.confs => {
                            has_opening = true;
                            early_confs = Some(confs);
                        }
                        Ok(confs) => return Ok(Err(format!("early: the payment has {confs} of {} confirmations on our node", p.confs))),
                        Err(why) => return Ok(Err(format!("early: {why}"))),
                    }
                } else {
                    if !crate::kit_holds(ctx, k)? {
                        return Ok(Err("the claim kit doesn't hold against our view".into()));
                    }
                    if k.lane != LANE_T {
                        has_opening = opening_holds(ctx, fill_id, k)?;
                    }
                }
            }
            ClaimState::Pending | ClaimState::Proven => {
                let Some((lane, data)) = self.book.claims.get(&fill_id).cloned() else { return Ok(Err("its claim isn't in our book yet".into())) };
                if !crate::claim_truth(ctx, fill_id, lane, &data, Truth::Watcher)? {
                    return Ok(Err("its posted claim is false by our view".into()));
                }
                if lane != LANE_T && claim == ClaimState::Pending {
                    // An early kit (W7b) names no checkpoint: the posted claim's own fields.
                    let k = o.kit.clone().filter(|k| !k.is_early()).unwrap_or(kit::ClaimKit { fill_id, checkpoint_id: f.checkpointId, lane, tag: f.paymentTag, data: data.into(), dispute: None });
                    let k = kit::ClaimKit { dispute: o.kit.as_ref().and_then(|k| k.dispute.clone()), ..k };
                    has_opening = opening_holds(ctx, fill_id, &k)?;
                }
            }
            ClaimState::Challenged => {}
        }
        let lane = if claim == ClaimState::None { o.kit.as_ref().map(|k| k.lane).unwrap_or(LANE_T) } else { f.lane };
        // PQ7: in quantum mode a Lane P fill is not fronted (its Halo2 proof could be forged).
        if lane != LANE_T && crate::quantum::on() {
            return Ok(Err("quantum mode: shielded (Lane P) fills are not fronted".into()));
        }
        let risk = Risk { secs_left: secs_left(ctx, fill_id, &f, self.window)?, lane, claim, has_opening, confs: early_confs };
        let d = match self.pricing.discount_bps(&risk) {
            Ok(d) => d,
            Err(why) => return Ok(Err(why.into())),
        };
        let t = terms(ctx, fill_id, self.share, self.max_bps, Some(&self.book))?;
        let max = front::max_price(t.base, d, self.share, !t.fronted, t.to_holder);
        let balance = ctx.view(ctx.zzec, IToken::balanceOfCall(me))?;
        // D5: a first front pays at least our ceiling's price (a re-front's price is fixed by the
        // payout we receive, so it keeps the asked price).
        let least = match self.pricing.ceiling_for(&risk) {
            Some(c) if !t.fronted => front::ceiling_price(t.base, c),
            _ => U256::ZERO,
        };
        let pay = match front::decide(o.auth.minOut, t.floor, least, max, balance, self.pricing.max_zat) {
            Ok(pay) => pay,
            Err(why) => return Ok(Err(why)),
        };
        // K6: whatever the pricing above says, never a front that keeps less than the floor.
        if let Err(why) = self.pricing.floor_holds(t.base, pay, self.share, !t.fronted, t.to_holder) {
            return Ok(Err(why));
        }
        if let Some(cap) = self.pricing.capital_zat
            && pay > U256::from(cap)
        {
            return Ok(Err(format!("above the capital cap FRONT_CAPITAL_ZAT ({pay} zat > {cap})")));
        }
        // D3: the route's day cap and the per-root cap (the checkpoint the claim rests on).
        let root = front_root(claim, o.kit.as_ref(), &f);
        let (day, at_root) = crate::rates::used(self.store.fills().iter().filter_map(|id| self.store.get(id)), now, root);
        if let Err(why) = crate::rates::admit_caps(pay.saturating_to(), day, self.pricing.day_cap_zat, root.map(|r| (r, at_root)), self.pricing.root_cap_zat) {
            return Ok(Err(why));
        }
        if let (Some(confs), Some(p)) = (early_confs, self.early) {
            let today = early::fronts_last_day(self.store.fills().iter().filter_map(|id| self.store.get(id)), now);
            if let Err(why) = p.admit(o.chain, confs, pay, today) {
                return Ok(Err(format!("early: {why}")));
            }
        }
        Ok(Ok(pay))
    }

    fn buy(&mut self, ctx: &Ctx, o: &Offer, pay: U256) -> Result<bool> {
        let fill_id = o.auth.fillId;
        // The kit's bounded approval: the escrow may pull at most the capital (never U256::MAX).
        if !self.allow(ctx, pay)? {
            return Ok(false);
        }
        let call = IEscrowExt::frontCall { a: o.auth.clone(), amountOut: pay, holderSig: o.holder_sig.clone(), claimantSig: o.claimant_sig.clone() };
        if !self.send_metered(ctx, "front", Some(fill_id), &format!("front fill #{fill_id}: pay {pay} tzat to {} for its payout", o.holder), ctx.escrow, call) {
            return Ok(false);
        }
        // The payer's opening (and the kit) is what lets us answer a challenge: keep it sealed.
        // `unclaimed`: we post the claim ourselves, so an uncommitted answer still pays us (the poster).
        let f = ctx.fill(fill_id)?;
        let unclaimed = f.claimStatus == CL_NONE;
        let is_early = unclaimed && o.kit.as_ref().is_some_and(|k| k.is_early());
        // `root`: the checkpoint the front rests on, for D3's per-root cap (src/rates.rs).
        let root = front_root(ClaimState::of(f.claimStatus), o.kit.as_ref(), &f);
        let rec = serde_json::json!({"paid": pay.to_string(), "kit": o.kit.as_ref().map(|k| k.to_json()), "unclaimed": unclaimed, "early": is_early, "at": ctx.now()?, "root": root});
        if let Err(e) = self.store.put(&fill_id.to_string(), rec) {
            ctx.log(format!("WARNING could not store the opening of fronted fill #{fill_id}: {}", short(&e.to_string())));
        }
        ctx.note("front", serde_json::json!({"fill": fill_id.to_string(), "paid": pay.to_string(), "holder": o.holder.to_string(), "early": is_early, "route": self.pricing.route}));
        self.paid.insert(fill_id, pay);
        self.audit_record(ctx, fill_id, o);
        Ok(true)
    }

    /// The test-only audit view (L-28b): the payer's record of a bought Lane P front, with its
    /// receiver leaf from the order's receivers. Never logs the directory or the record.
    #[cfg(feature = "zwallet")]
    fn audit_record(&self, ctx: &Ctx, fill_id: U256, o: &Offer) {
        if crate::dispute::audit_kit(ctx, self.audit.as_deref(), fill_id, o.kit.as_ref().and_then(|k| k.dispute.as_ref())).is_err() {
            ctx.log(format!("WARNING could not write the payment of fronted fill #{fill_id} to the audit view"));
        }
    }

    #[cfg(not(feature = "zwallet"))]
    fn audit_record(&self, _ctx: &Ctx, _fill_id: U256, _o: &Offer) {}

    /// Our fronted fills: claim with the kit, answer a challenge, settle when the queue opens.
    fn manage(&mut self, ctx: &Ctx) -> Result<()> {
        let me = ctx.evm.from;
        let now = ctx.now()?;
        let ours: Vec<U256> = self.book.fronted.iter().filter(|(id, a)| **a == me && !self.done.contains(id)).map(|(id, _)| *id).collect();
        for fill_id in ours {
            let f = ctx.fill(fill_id)?;
            let rec = self.store.get(&fill_id.to_string()).cloned();
            let k = rec.as_ref().and_then(|r| r.get("kit")).filter(|k| !k.is_null()).and_then(|k| kit::ClaimKit::from_json(k).ok());
            if f.status != FILL_RESERVED || ctx.view(ctx.escrow, IEscrow::payoutHolderCall { fillId: fill_id })? != me {
                if f.status == FILL_SETTLED {
                    ctx.log(format!("fronted fill #{fill_id} settled"));
                } else if f.status != FILL_RESERVED {
                    ctx.log(format!("fronted fill #{fill_id} was released: the price is lost (the fronter carries the fill's risk)"));
                    ctx.note("loss", serde_json::json!({"fill": fill_id.to_string(), "zat": rec.as_ref().and_then(|r| r["paid"].as_str()).unwrap_or("0"), "route": self.pricing.route}));
                }
                self.done.insert(fill_id);
                continue;
            }
            match f.claimStatus {
                CL_NONE => {
                    let Some(mut k) = k else {
                        self.note_once(ctx, format!("nokit-{fill_id}"), format!("fronted fill #{fill_id}: no claim kit stored, can't claim"));
                        continue;
                    };
                    if k.is_early() {
                        // W7b: we fronted before any proof; the claim's proof comes from the tab
                        // or from us (src/early.rs).
                        match self.early_claim_kit(ctx, fill_id, &f, &k, rec.as_ref())? {
                            EarlyStep::Wait => continue,
                            EarlyStep::Lost => {
                                self.done.insert(fill_id);
                                continue;
                            }
                            EarlyStep::Kit(full) => {
                                let mut r = rec.clone().unwrap_or_default();
                                r["kit"] = full.to_json();
                                if let Err(e) = self.store.put(&fill_id.to_string(), r) {
                                    ctx.log(format!("WARNING could not store the claim kit of fronted fill #{fill_id}: {}", short(&e.to_string())));
                                }
                                k = full;
                            }
                        }
                    }
                    if ctx.cp(k.checkpoint_id)?.status != CP_FINAL {
                        continue;
                    }
                    let call = IEscrow::claimCall { fillId: fill_id, checkpointId: k.checkpoint_id, lane: k.lane, paymentTag: k.tag, data: k.data.clone() };
                    if self.send_metered(ctx, "claim", Some(fill_id), &format!("claim fronted fill #{fill_id}"), ctx.escrow, call) {
                        ctx.note("claim", serde_json::json!({"fill": fill_id.to_string(), "fronted": true}));
                    }
                }
                CL_CHALLENGED => {
                    #[cfg(feature = "zwallet")]
                    if let Some(p) = k.as_ref().and_then(|k| k.dispute.as_ref()).and_then(crate::dispute::Paid::from_json) {
                        // Signed by us, the claimant: the inbox accepts the fronter (C-4).
                        let p = crate::dispute::response_for(ctx, fill_id, &f, &p); // PQ15: v2 for Lane P
                        if let Err(e) = crate::dispute::publish_response(ctx.evm.chain_id()?, ctx.escrow, &p, &|h| ctx.evm.sign_hash(h)) {
                            ctx.log(format!("fail publish dispute response for fronted fill #{fill_id}: {}", short(&e.to_string())));
                        }
                    }
                    // We posted the claim if the fill was unclaimed when we bought it; otherwise the
                    // poster is the seller, and we commit before answering (v0.08 L-6).
                    let we_posted = rec.as_ref().and_then(|r| r["unclaimed"].as_bool()).unwrap_or(false);
                    crate::answer_claim(ctx, fill_id, &f, &self.w, crate::Answer::Defend, we_posted, &|| Ok(false))?;
                }
                _ => {
                    if crate::claim_ready(&f, now, self.window) {
                        match crate::queue_wait(ctx, fill_id)? {
                            queue::Wait::Open => {
                                let a = ctx.view(ctx.escrow, IEscrow::settlementAmountsCall { fillId: fill_id })?;
                                if self.send_metered(ctx, "settle", Some(fill_id), &format!("settle fronted fill #{fill_id}"), ctx.escrow, IEscrow::finalizeClaimCall { fillId: fill_id }) {
                                    let paid: U256 = rec.as_ref().and_then(|r| r["paid"].as_str()).and_then(|p| p.parse().ok()).unwrap_or_default();
                                    let spread = a.toHolder.saturating_to::<i128>() - paid.saturating_to::<i128>();
                                    ctx.note("earn", serde_json::json!({"what": "spread", "fill": fill_id.to_string(), "zat": spread.to_string(), "paid": paid.to_string(), "route": self.pricing.route}));
                                    self.done.insert(fill_id);
                                }
                            }
                            w => self.note_once(ctx, format!("queue-{fill_id}"), format!("fronted fill #{fill_id}: {}", queue::describe(w, crate::zcash_block_secs()))),
                        }
                    } else if f.claimStatus == CL_PENDING {
                        // nothing to do until the window passes
                    }
                }
            }
        }
        Ok(())
    }

    /// W7b: the claim kit for an early-fronted fill, once there can be one: the tab's (handed to
    /// the house executor's intent endpoint, src/intentapi.rs), else, `tab_secs` after a final
    /// checkpoint first covers the payment, our own proof from the opening we hold. Meanwhile the
    /// payment is looked up every round: gone for good (a reorg deeper than the confirmations,
    /// then past hPay), the price is booked as a loss.
    #[cfg(feature = "zwallet")]
    fn early_claim_kit(&mut self, ctx: &Ctx, fill_id: U256, f: &Fill, k: &kit::ClaimKit, rec: Option<&serde_json::Value>) -> Result<EarlyStep> {
        use crate::ILightClient;
        let Some(txid) = k.dispute.as_ref().and_then(|d| d["txid"].as_str()) else {
            self.note_once(ctx, format!("early-{fill_id}"), format!("fronted fill #{fill_id}: its early kit has no payment record"));
            return Ok(EarlyStep::Wait);
        };
        let seen = match crate::lpguard::tx_seen(ctx.z.lookup_tx(txid)) {
            crate::lpguard::TxSeen::Mined(h) => early::Seen::Mined(h),
            crate::lpguard::TxSeen::Pending => early::Seen::Pending,
            crate::lpguard::TxSeen::Missing => early::Seen::Missing,
            crate::lpguard::TxSeen::Unknown(_) => early::Seen::Unknown,
        };
        let tip = ctx.z.tip()?;
        let misses = self.misses.entry(fill_id).or_insert(0);
        if early::watch(&seen, tip, f.hPay, misses) == early::Held::Lost {
            let zat = rec.and_then(|r| r["paid"].as_str()).unwrap_or("0").to_string();
            ctx.log(early::loss_line(fill_id, &zat));
            ctx.note("loss", serde_json::json!({"fill": fill_id.to_string(), "zat": zat, "why": "early-front-reorg", "route": self.pricing.route}));
            return Ok(EarlyStep::Lost);
        }
        let early::Seen::Mined(mined) = seen else { return Ok(EarlyStep::Wait) };
        // The tab's kit, if it came (a beneficiary's signed ClaimIntent, checked by the endpoint).
        if let Some(tab) = kit::read(&kit::dir(), fill_id).filter(|t| !t.is_early() && t.lane == k.lane && t.tag == k.tag)
            && crate::kit_holds(ctx, &tab)?
        {
            ctx.log(format!("fronted fill #{fill_id}: claiming with the tab's proof"));
            let dispute = tab.dispute.clone().or_else(|| k.dispute.clone());
            return Ok(EarlyStep::Kit(kit::ClaimKit { dispute, ..tab }));
        }
        let conf: u32 = ctx.view(ctx.escrow, IEscrow::confirmationsCall {})?;
        let need = mined.max(f.reserveTip).saturating_add(conf);
        let found = ctx.view(ctx.lc_root, ILightClient::firstFinalAboveCall { h: need.saturating_sub(1) })?;
        if !found.found {
            return Ok(EarlyStep::Wait);
        }
        let now = ctx.now()?;
        let first = *self.anchor_seen.entry(fill_id).or_insert(now);
        let tab_secs = self.early.map(|p| p.tab_secs).unwrap_or(early::TAB_SECS);
        if now < first.saturating_add(tab_secs) {
            self.note_once(ctx, format!("early-{fill_id}"), format!("fronted fill #{fill_id}: a final checkpoint covers the payment; waiting up to {tab_secs} s for the tab's proof"));
            return Ok(EarlyStep::Wait);
        }
        self.house_proof(ctx, fill_id, f, k, mined, found.id)
    }

    /// The tab is gone: we prove Lane P ourselves with the payer's opening (feature `zwallet`).
    #[cfg(feature = "zwallet")]
    fn house_proof(&mut self, ctx: &Ctx, fill_id: U256, f: &Fill, k: &kit::ClaimKit, mined: u32, anchor_id: u64) -> Result<EarlyStep> {
        use crate::ILightClient;
        let Some(p) = k.dispute.as_ref().and_then(crate::dispute::Paid::from_json) else { return Ok(EarlyStep::Wait) };
        let Some(opening) = p.opening_bytes() else { return Ok(EarlyStep::Wait) };
        let net = crate::zwallet::Net::from_env()?;
        let fields = self
            .ichain
            .block(&ctx.z, net, mined)?
            .iter()
            .find(|t| t.txid == p.txid)
            .and_then(|t| t.actions.get(p.index as usize).cloned())
            .context("the paying action is not in its block")?;
        let binding = ctx.view(ctx.escrow, IEscrow::fillBindingCall { fillId: fill_id })?;
        let note = p00r_memo::check_memo_binding(&fields, &p00r_memo::Opening(opening), &binding.0).map_err(|e| anyhow::anyhow!("the opening: {e}"))?;
        let order = ctx.view(ctx.escrow, IEscrow::getOrderCall { id: f.orderId })?;
        let set = crate::lanep::ShieldedReceivers::load(order.recvRoot).context("the order's receivers are not published here (RECEIVERS)")?;
        let receiver = set.leaf(f.leafIndex).context("leaf out of range")?;
        let anchor = ctx.view(ctx.lc_root, ILightClient::finalCheckpointCall { id: anchor_id })?;
        let t = std::time::Instant::now();
        let c = crate::lanep::prove_claim(&mut self.ichain, &ctx.z, net, &note, mined, &p.txid, p.index, anchor.height, anchor.ironwoodRoot, receiver, order.recvRoot, f.leafIndex, f.amount.to::<u64>(), binding)?;
        ensure!(c.tag == k.tag, "the proved tag is not the kit's tag");
        ctx.log(format!("fronted fill #{fill_id}: no proof from the tab; the house proved Lane P itself ({} bytes in {:.2?}, anchor h={})", c.data.len(), t.elapsed(), anchor.height));
        self.ichain.prune_below(mined.saturating_sub(1));
        Ok(EarlyStep::Kit(kit::ClaimKit { checkpoint_id: anchor_id, data: c.data.into(), ..k.clone() }))
    }

    /// Without `zwallet` no early front is ever bought (the payment can't be opened), so there
    /// is nothing to claim; a stored one waits for a build that can.
    #[cfg(not(feature = "zwallet"))]
    fn early_claim_kit(&mut self, ctx: &Ctx, fill_id: U256, _f: &Fill, _k: &kit::ClaimKit, _rec: Option<&serde_json::Value>) -> Result<EarlyStep> {
        self.note_once(ctx, format!("early-{fill_id}"), format!("fronted fill #{fill_id}: an early front, and this build cannot open or prove a Lane P payment (feature zwallet)"));
        Ok(EarlyStep::Wait)
    }

    fn readable(&mut self, ctx: &Ctx, path: &std::path::Path, o: Result<Offer>) -> Option<Offer> {
        match o {
            Ok(o) => Some(o),
            Err(e) => {
                self.note_once(ctx, path.display().to_string(), format!("skip unreadable offer {}: {}", path.display(), short(&e.to_string())));
                None
            }
        }
    }

    /// One offer: evaluated, bought if it holds, else marked queued with the reason.
    fn consider(&mut self, ctx: &Ctx, path: &std::path::Path, o: &Offer) -> Result<()> {
        let d = o.digest();
        if self.seen.get(&d).is_some_and(|s| s == "bought") {
            return Ok(());
        }
        if !self.seen.contains_key(&d) {
            // Once per offer: the rehearsal's report counts the offers seen (gate.py).
            ctx.log(format!("new front offer on fill #{}: at least {} tzat, until {}", o.auth.fillId, o.auth.minOut, o.auth.deadline));
        }
        match self.evaluate(ctx, o)? {
            Ok(pay) => {
                if self.buy(ctx, o, pay)? {
                    self.seen.insert(d, "bought".into());
                    // An offer the intent endpoint queued (src/intentapi.rs): bought.
                    crate::intentapi::mark(path, "mined", None, None);
                    let _ = std::fs::rename(path, path.with_extension("done"));
                }
            }
            Err(why) => {
                crate::intentapi::mark(path, "queued", None, Some(&why));
                if self.seen.get(&d) != Some(&why) {
                    ctx.log(format!("skip front offer on fill #{}: {why}", o.auth.fillId));
                    // Once per offer and reason class: `fronter-report` counts them by reason.
                    let class = crate::fronterkit::reject_class(&why);
                    if self.rejected.insert((d, class)) {
                        ctx.note("reject", serde_json::json!({"fill": o.auth.fillId.to_string(), "why": class, "route": self.pricing.route}));
                    }
                    self.seen.insert(d, why);
                }
            }
        }
        Ok(())
    }

    /// Between two rounds (DECISIONS 2026-12-09, "the fronter pushes"): every FRONT_WATCH_MS the
    /// offers folder and, for an early offer not yet bought, the payment on our own Zcash node.
    /// An offer is evaluated (and bought) at once when it is new or when what our node says about
    /// its payment changed (into the mempool, mined, one more block), instead of at the next round
    /// after its book poll (the ~34 s the model measured). No EVM read unless something changed.
    fn watch_between(&mut self, ctx: &Ctx, for_secs: u64, every: Duration) -> Result<()> {
        let until = std::time::Instant::now() + Duration::from_secs(for_secs);
        while std::time::Instant::now() < until {
            std::thread::sleep(every.min(until.saturating_duration_since(std::time::Instant::now())));
            let tip = ctx.z.tip().ok();
            for (path, o) in front::scan_offers(&front::offers_dir(), self.kits.as_ref()) {
                let Ok(o) = o else { continue };
                let d = o.digest();
                if self.seen.get(&d).is_some_and(|s| s == "bought") {
                    continue;
                }
                // Early kits (and the node lookup they need) exist only with the wallet build.
                #[cfg(feature = "zwallet")]
                let state = match o.kit.as_ref().filter(|k| k.is_early()).and_then(|k| k.dispute.as_ref()).and_then(|r| r["txid"].as_str()) {
                    Some(txid) => early::payment_state(tip, &early::seen_of(ctx.z.lookup_tx(txid))),
                    None => String::new(),
                };
                #[cfg(not(feature = "zwallet"))]
                let state = {
                    let _ = tip;
                    String::new()
                };
                let new = !self.seen.contains_key(&d);
                if !early::wakes(new, self.watched.get(&d), &state) {
                    continue;
                }
                self.watched.insert(d, state);
                if let Err(e) = self.consider(ctx, &path, &o) {
                    ctx.log(format!("front offer on fill #{}: {}", o.auth.fillId, short(&e.to_string())));
                }
            }
        }
        Ok(())
    }

    fn round(&mut self, ctx: &Ctx) -> Result<()> {
        self.book.poll(ctx, &mut self.scanners.0, &mut self.scanners.1)?;
        for (path, o) in front::scan_offers(&front::offers_dir(), self.kits.as_ref()) {
            let Some(o) = self.readable(ctx, &path, o) else { continue };
            self.consider(ctx, &path, &o)?;
        }
        self.manage(ctx)?;
        if let Err(e) = self.publish_quote(ctx) {
            ctx.log(format!("quote failed: {}", short(&e.to_string())));
        }
        // BD1p: the openings of fills done more than 4 days ago go; BD1q: their offers too.
        let mut offers = front::OfferFiles { dir: front::offers_dir() };
        ctx.retention(&mut self.pruner, &mut [&mut self.store, &mut offers]);
        ctx.sweep()
    }
}

/// The `fronter` role.
pub fn run(ctx: &Ctx) -> Result<()> {
    let store = OpeningStore::open(default_openings_path(&ctx.name), ctx.sealer("openings"))?;
    let mut x = Fronter {
        pricing: Pricing::from_env(ctx.evm.chain_id()?)?,
        share: ctx.view(ctx.escrow, IEscrow::premiumShareBpsCall {})?,
        max_bps: crate::reward_cap(ctx)?,
        window: ctx.view(ctx.escrow, IEscrow::challengeWindowCall {})?,
        w: Windows::of_escrow(ctx)?,
        store,
        book: Book::default(),
        scanners: (Scanner::new(), Scanner::new()),
        seen: BTreeMap::new(),
        rejected: BTreeSet::new(),
        noted: BTreeMap::new(),
        paid: BTreeMap::new(),
        done: BTreeSet::new(),
        pruner: ctx.pruner()?,
        kits: kit::sealer_at(&kit::key_path(), true).ok().flatten(),
        early: None,
        chain: 0,
        misses: BTreeMap::new(),
        watched: BTreeMap::new(),
        anchor_seen: BTreeMap::new(),
        // Refused off the local chain ids, before anything is sent (src/auditview.rs).
        audit: crate::auditview::dir(ctx.evm.chain_id()?)?,
        #[cfg(feature = "zwallet")]
        ichain: crate::lanep::IronwoodChain::default(),
        quote_ttl: {
            let t: u64 = env("FRONT_QUOTE_TTL", "0").parse().context("FRONT_QUOTE_TTL")?;
            ensure!(t <= crate::fronters::QUOTE_MAX_TTL, "FRONT_QUOTE_TTL above {} s: the endpoint refuses a quote that far ahead", crate::fronters::QUOTE_MAX_TTL);
            ensure!(t == 0 || t >= 60, "FRONT_QUOTE_TTL: 0 (off) or at least 60 s (the visitor needs a minute to use it)");
            t
        },
        quote_url: std::env::var("FRONT_QUOTE_URL").ok().map(|u| u.trim().to_string()).filter(|u| !u.is_empty()),
        quoted_at: 0,
    };
    if x.quote_ttl > 0 {
        ctx.log(format!(
            "fronter: open fronting: our quote (bps by tier, signed) goes to {} every {} s",
            x.quote_url.as_deref().map(crate::net::redact).unwrap_or_else(|| crate::fronters::quotes_dir().display().to_string()),
            x.quote_ttl / 3
        ));
    }
    ctx.log(format!("fronter: per-route rate (DECISIONS 2026-12-08, Fronter liquidity): {}", x.pricing.describe()));
    ctx.log("fronter: early fronting (W7b, proof of concept) is decided on our deployment's first offer: allowed on local chain ids, 84532 and 11155111 only; 0 confirmations only on our house-mined Zcash chain with 84532 or 31337");
    // DECISIONS 2026-12-09: a 0-confirmation setting on any other chain is refused here, at start.
    early::Policy::from_env(ctx.evm.chain_id()?)?;
    ctx.log(format!("fronter: offers from {}, {} openings held (sealed)", front::offers_dir().display(), x.store.len()));
    // Plain offers from before BD1q: sealed under the kit key, then removed.
    match &x.kits {
        Some(s) => {
            let n = front::migrate_offers(&front::offers_dir(), s);
            if n > 0 {
                ctx.log(format!("front offers: sealed {n} plain offers"));
            }
        }
        None => ctx.log(format!("WARNING no kit key at {} (KITS_KEY): sealed front offers can't be read", kit::key_path().display())),
    }
    // Test zZEC to front with, as the house LPs get theirs: the test token's faucet, once, while
    // we hold none (FAUCET=0: never; a real zZEC has no faucet and the call just fails).
    if ctx.view(ctx.zzec, IToken::balanceOfCall(ctx.evm.from))?.is_zero() && env("FAUCET", "1") != "0" {
        ctx.try_send("faucet tzZEC (to front with)", ctx.zzec, IToken::faucetCall {}, U256::ZERO);
    }
    // The kit's bounded approval (slice 2): the capital, never U256::MAX; an older unlimited
    // approval is brought down to it here. Re-approved before a front that it no longer covers.
    let me = ctx.evm.from;
    let (allowance, balance) = (ctx.view(ctx.zzec, IToken::allowanceCall { owner: me, spender: ctx.escrow })?, ctx.view(ctx.zzec, IToken::balanceOfCall(me))?);
    let cap = front::approval_cap(x.pricing.capital_zat, balance);
    ctx.log(format!("fronter: bounded approval: the escrow may pull at most {cap} tzat ({}; `front-revoke` sets it to 0)", if x.pricing.capital_zat.is_some() { "FRONT_CAPITAL_ZAT" } else { "the balance at start: set FRONT_CAPITAL_ZAT" }));
    if allowance != cap {
        x.send_metered(ctx, "approve", None, &format!("approve escrow for {cap} tzat (the capital cap; was {allowance})"), ctx.zzec, IToken::approveCall { spender: ctx.escrow, amount: cap });
    }
    // DECISIONS 2026-12-09: between rounds, new offers and their payments on our node are
    // watched every FRONT_WATCH_MS (1000; 0: off, the round's INTERVAL only).
    let watch_ms: u64 = env("FRONT_WATCH_MS", "1000").parse().context("FRONT_WATCH_MS")?;
    if watch_ms > 0 {
        ctx.log(format!("fronter: between rounds, the offers and their payments on our Zcash node are looked at every {watch_ms} ms: a front goes out as soon as the payment qualifies"));
    }
    loop {
        if let Err(e) = x.round(ctx) {
            ctx.log(format!("round failed: {}", short(&e.to_string())));
        }
        if watch_ms == 0 {
            std::thread::sleep(Duration::from_secs(ctx.interval));
        } else if let Err(e) = x.watch_between(ctx, ctx.interval, Duration::from_millis(watch_ms)) {
            ctx.log(format!("watch failed: {}", short(&e.to_string())));
        }
    }
}

// ------------------------------------------------------------------ holder one-shots

/// `front-quote FILL`: the payout, the escrow's floor, and our own model's price.
pub fn quote(ctx: &Ctx, fill_id: U256) -> Result<()> {
    let share = ctx.view(ctx.escrow, IEscrow::premiumShareBpsCall {})?;
    let max_bps = crate::reward_cap(ctx)?;
    let window = ctx.view(ctx.escrow, IEscrow::challengeWindowCall {})?;
    let f = ctx.fill(fill_id)?;
    ensure!(f.status == FILL_RESERVED, "fill #{fill_id} is not live");
    let t = terms(ctx, fill_id, share, max_bps, None)?;
    let p = Pricing::from_env(ctx.evm.chain_id()?)?;
    let risk = Risk { secs_left: secs_left(ctx, fill_id, &f, window)?, lane: f.lane, claim: ClaimState::of(f.claimStatus), has_opening: true, confs: None };
    println!("fill #{fill_id}: payout {} tzat; the escrow refuses a price below {} tzat ({max_bps} bps under the payout: Cap A)", t.base, t.floor);
    println!("this worker's rate (the per-route table, config/fronter-rates-v0.1.json): {}", p.describe());
    match p.discount_bps(&risk) {
        Ok(d) => {
            let max = front::max_price(t.base, d, share, !t.fronted, t.to_holder);
            println!("this worker's pricing: {d} bps discount (about {} s to settlement) -> it would pay up to {max} tzat{}", risk.secs_left, if max < t.floor { " (below the floor: no front)" } else { "" });
            if let Some(c) = p.ceiling_for(&risk).filter(|_| !t.fronted) {
                println!("its ceiling: at most {c} bps -> it pays at least {} tzat whatever the offer asks", front::ceiling_price(t.base, c).max(t.floor));
            }
        }
        Err(why) => println!("this worker's pricing: no front ({why})"),
    }
    println!("the protocol takes {share} bps of the first front's spread at settlement");
    Ok(())
}

/// `front-offer FILL MIN_OUT [--fronter 0x…] [--ttl SECS] [--kit PATH]`.
pub fn offer(ctx: &Ctx, args: &[String]) -> Result<()> {
    let flag = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned();
    let fill_id: U256 = args.first().context("usage: front-offer FILL MIN_OUT_ZAT [--fronter 0x…] [--ttl SECS] [--kit PATH]")?.parse().context("FILL")?;
    let min_out: U256 = args.get(1).context("MIN_OUT_ZAT")?.parse().context("MIN_OUT_ZAT")?;
    let me = ctx.evm.from;
    let f = ctx.fill(fill_id)?;
    ensure!(f.status == FILL_RESERVED, "fill #{fill_id} is not live");
    ensure!(ctx.view(ctx.escrow, IEscrow::payoutHolderCall { fillId: fill_id })? == me, "we are not the payout holder of fill #{fill_id}");
    let share = ctx.view(ctx.escrow, IEscrow::premiumShareBpsCall {})?;
    let max_bps = crate::reward_cap(ctx)?;
    let t = terms(ctx, fill_id, share, max_bps, None)?;
    ensure!(min_out >= t.floor, "minOut {min_out} is below the escrow's floor {} ({max_bps} bps under the payout {}, Cap A): no fronter could pay it", t.floor, t.base);
    ensure!(min_out <= t.base, "minOut {min_out} is above the payout {}", t.base);
    if f.claimStatus == CL_NONE {
        let claimant = ctx.view(ctx.escrow, IEscrow::claimantCall { fillId: fill_id })?;
        ensure!(claimant == me, "fill #{fill_id} is sponsored by {claimant} and has no claim yet: v0.08 needs its consent, or claim it first with the fallback claim (claimWithSig) once its head start passes");
    }
    let kit = match flag("--kit") {
        Some(p) => Some(kit::ClaimKit::from_json(&serde_json::from_slice(&std::fs::read(&p).with_context(|| p.clone())?)?)?),
        None => kit::read(&kit::dir(), fill_id),
    };
    if f.claimStatus == CL_NONE && kit.is_none() {
        bail!("fill #{fill_id} has no claim yet: attach its claim kit (--kit PATH) so the fronter can claim");
    }
    let now = ctx.now()?;
    let mut nonces = crate::intents::NonceBook::open(&ctx.name)?;
    let nonce = nonces.next(|w| ctx.view(ctx.escrow, IEscrow::nonceBitmapCall { owner: me, word: w }))?;
    let fronter: Address = flag("--fronter").unwrap_or_else(|| Address::ZERO.to_string()).parse().context("--fronter")?;
    let ttl: u64 = flag("--ttl").unwrap_or_else(|| "900".into()).parse()?;
    let auth = FrontAuth { fillId: fill_id, fronter, asset: ctx.zzec, minOut: min_out, nonce, deadline: U256::from(now + ttl) };
    let mut o = Offer { chain: ctx.evm.chain_id()?, escrow: ctx.escrow, holder: me, auth, holder_sig: Bytes::new(), claimant_sig: Bytes::new(), kit };
    o.holder_sig = ctx.sign_digest(o.digest())?.to_vec().into();
    let p = front::post_offer(&front::offers_dir(), &o, &kit::sealer_at(&kit::key_path(), true)?.context("kit key")?)?;
    println!("front offer for fill #{fill_id}: at least {min_out} tzat of the {} tzat payout, nonce {nonce}, until {}: {}", t.base, now + ttl, p.display());
    ctx.note("front-offer", serde_json::json!({"fill": fill_id.to_string(), "minOut": min_out.to_string(), "nonce": nonce.to_string()}));
    Ok(())
}

/// The house LP's own offer (LP_FRONT_EVERY, house traffic only): right after its claim on
/// `fill_id` lands, it sells the pending payout for `ask_bps` under the payout (never below the
/// escrow's floor), any fronter, until `ttl` seconds from now. The offer carries the claim kit `k`
/// with the payer's dispute opening (a Lane P front needs it), sealed under the kit key `s` into
/// FRONT_OFFERS, as `front-offer` writes it. Returns (the file, minOut, the payout).
pub fn house_offer(ctx: &Ctx, nonces: &mut crate::intents::NonceBook, fill_id: U256, k: &kit::ClaimKit, ask_bps: u16, ttl: u64, s: &crate::journal::Sealer) -> Result<(std::path::PathBuf, U256, U256)> {
    let me = ctx.evm.from;
    ensure!(ctx.view(ctx.escrow, IEscrow::payoutHolderCall { fillId: fill_id })? == me, "we are not the payout holder of fill #{fill_id}");
    let share = ctx.view(ctx.escrow, IEscrow::premiumShareBpsCall {})?;
    let t = terms(ctx, fill_id, share, crate::reward_cap(ctx)?, None)?;
    let min_out = front::ask_price(t.base, t.floor, ask_bps);
    let nonce = nonces.next(|w| ctx.view(ctx.escrow, IEscrow::nonceBitmapCall { owner: me, word: w }))?;
    let auth = FrontAuth { fillId: fill_id, fronter: Address::ZERO, asset: ctx.zzec, minOut: min_out, nonce, deadline: U256::from(ctx.now()? + ttl) };
    let mut o = Offer { chain: ctx.evm.chain_id()?, escrow: ctx.escrow, holder: me, auth, holder_sig: Bytes::new(), claimant_sig: Bytes::new(), kit: Some(k.clone()) };
    o.holder_sig = ctx.sign_digest(o.digest())?.to_vec().into();
    let p = front::post_offer(&front::offers_dir(), &o, s)?;
    Ok((p, min_out, t.base))
}

/// `front-cancel NONCE…`: cancel unused offers (and intents) by their nonces.
pub fn cancel(ctx: &Ctx, args: &[String]) -> Result<()> {
    let nonces: Vec<U256> = args.iter().map(|n| n.parse()).collect::<std::result::Result<_, _>>().context("nonces")?;
    ensure!(!nonces.is_empty(), "usage: front-cancel NONCE…");
    for (w, mask) in crate::intents::invalidate_masks(&nonces) {
        ensure!(ctx.try_send(&format!("invalidate nonce word {w} mask {mask:#x}"), ctx.escrow, IEscrowExt::invalidateNoncesCall { wordPos: w, mask }, U256::ZERO), "invalidateNonces failed");
    }
    Ok(())
}

/// `front-revoke`: the escrow's zZEC allowance back to 0 (before retiring a fronter key, or
/// after a stop: the escrow can then pull nothing from it). A later `fronter` start approves the
/// capital again.
pub fn revoke(ctx: &Ctx) -> Result<()> {
    let me = ctx.evm.from;
    let a = ctx.view(ctx.zzec, IToken::allowanceCall { owner: me, spender: ctx.escrow })?;
    if a.is_zero() {
        println!("the escrow's zZEC allowance is already 0");
        return Ok(());
    }
    ensure!(ctx.try_send(&format!("revoke the escrow's zZEC allowance ({a} tzat)"), ctx.zzec, IToken::approveCall { spender: ctx.escrow, amount: U256::ZERO }, U256::ZERO), "approve(escrow, 0) failed");
    println!("the escrow's zZEC allowance: {a} -> 0");
    Ok(())
}
