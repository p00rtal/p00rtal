//! Fast fills: the fronting bot and the holder's offers (escrow v0.05+, `contracts/README.md`
//! "Fast fills (`front`)"; v0.08 removed the no-consent front).
//!
//! **Holder side** (the beneficiary, or an LP selling its own pending payout):
//! - `front-offer FILL MIN_OUT_ZAT [--fronter 0x…] [--ttl SECS] [--kit PATH]` signs EIP-712
//!   `Front(fillId, holder, fronter, asset, minOut, nonce, deadline)` with the hot key (a nonce
//!   from the bitmap, src/intents.rs) and writes the offer to `FRONT_OFFERS` (a directory;
//!   default `fronts` next to STATE), with the claim kit (src/kit.rs) when the fill has no
//!   claim yet, and the payer's dispute opening for Lanes P/Z.
//! - **At rest** (BD1q): an offer carries the kit and the opening, so its file
//!   (`front-<fill>-<12 hex>.p00rk`) is sealed under the kit key like the kits themselves
//!   (holder and fronter are different hot keys), with its name bound in. A plain
//!   `front-….json` from before is sealed and removed when read; offers go with their fill
//!   after the 4-day buffer (src/prune.rs, [`OfferFiles`]).
//! - `front-quote FILL` prints the payout, the escrow's price floor (Cap A, `rewardPremiumCapBps`, below the
//!   payout) and what this worker's own pricing would pay.
//! - `front-cancel NONCE…` cancels unused offers (`invalidateNonces`).
//! - A sponsored fill can't be sold before its claim without the sponsor's signature (M-1): a
//!   beneficiary whose sponsor withholds claims with `claimWithSig` first (src/fallback.rs)
//!   and sells after.
//!
//! **Fronter side** (`fronter` role): reads offers, re-checks everything against the chain and
//! its own Zcash view, prices the fill from the time left and its risk, capped by the escrow's
//! floor, buys with `front`, then holds the claim right: it claims with the kit, keeps the
//! payer's dispute opening **sealed** (src/journal.rs, the opening store) and hands it to the
//! dispute verifier if challenged (the inbox accepts the current claimant, C-4), answers, and
//! finalizes once the v0.08 queue slot opens.
//!
//! **Pricing** (bps of the payout; DECISIONS 2026-12-08, "Fronter liquidity"): the route's rate
//! from the per-route table (src/rates.rs: the model's fee floor + 5 bps; `FRONT_RATE_BPS`
//! overrides it) + `FRONT_UNCLAIMED_BPS` (50) when no claim is posted + `FRONT_SHIELDED_BPS` (25)
//! for an unproven Lane P/Z claim. It replaces the flat 25 bps + 5 bps a started hour
//! (`FRONT_BASE_BPS`, `FRONT_HOURLY_BPS`, refused at start since). The route is the chain's
//! bridge route (`bridge-in-base`, or `bridge-in-arb` on Arbitrum; `FRONT_ROUTE`), the stage
//! `mainnet` on mainnet chain ids and `testnet` elsewhere (`FRONT_STAGE`). The fronter refuses a
//! challenged fill and a shielded one without a verified opening. The price it pays is the
//! larger of the signed `minOut` and the escrow's floor, if that still leaves its discount after
//! the protocol's front-spread share.
//!
//! **Ceiling (D5)**, on by default on mainnet only (`FRONT_CEILING` 1/0): the route's
//! `ceiling_bps` (the model's three-fronter price; `FRONT_CEILING_BPS`) plus the same risk terms
//! is the most it takes, so it pays at least `payout × (1 − that)` whatever the offer asks.
//! **Caps (D3):** the value it fronts in any 24 hours stays within the route's day cap, and the
//! value against one Zcash checkpoint (the root its claims rest on) within the per-root cap
//! (`FRONT_DAY_CAP_ZAT`, `FRONT_ROOT_CAP_ZAT`; by default the table's USD caps at the model's
//! ZEC price).
//!
//! **Floor guard (K6, the fronter kit's slice 2):** off the local chain ids a `FRONT_RATE_BPS`
//! below the route's `floor_bps` (rounded up) is refused at start, a `FRONT_RATES` override can
//! raise a floor but never lower it, and every priced offer is checked again: the discount kept
//! after the protocol's share is at least the floor ([`Pricing::floor_holds`]).
//! **Bounded approval:** the escrow's zZEC allowance is at most `FRONT_CAPITAL_ZAT` (else the
//! balance when it approves), re-approved only when a front needs it ([`approval_for`]); never
//! `U256::MAX`. `front-revoke` sets it to 0.

use alloy_primitives::{Address, B256, Bytes, U256};
use anyhow::{Context, Result, anyhow, ensure};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

use crate::FrontAuth;
use crate::journal::{Sealer, read_sealed};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimState {
    None,
    Pending,
    Proven,
    Challenged,
}

impl ClaimState {
    pub fn of(status: u8) -> Self {
        match status {
            crate::CL_PENDING => ClaimState::Pending,
            crate::CL_CHALLENGED => ClaimState::Challenged,
            crate::CL_PROVEN => ClaimState::Proven,
            _ => ClaimState::None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Pricing {
    /// The route and stage this fronter prices (src/rates.rs).
    pub route: String,
    pub stage: crate::rates::Stage,
    /// The route's rate: the least discount we take, before the risk terms.
    pub rate_bps: u32,
    /// K6's guard: the least discount any front may keep after the protocol's share (the
    /// table's floor, rounded up; on the local chain ids the rate when that is lower). Checked
    /// at start and again on every priced offer.
    pub min_bps: u32,
    /// D5: the most we take (before the risk terms), when we quote a ceiling.
    pub ceiling_bps: Option<u32>,
    pub unclaimed_bps: u32,
    pub shielded_bps: u32,
    /// The confirmation tier's premium (`FRONT_TIER_BPS`, an internal record
    /// §4): (least confirmations, bps) for early fronts, sorted by confirmations; an early front
    /// at c confirmations takes the entry with the most confirmations ≤ c (none: 0).
    pub tier_bps: Vec<(u32, u32)>,
    /// The `final` tier's premium: a front of a posted claim.
    pub final_tier_bps: u32,
    /// The largest single front (zat).
    pub max_zat: u128,
    /// The fronting capital (`FRONT_CAPITAL_ZAT`): the most the escrow's zZEC allowance ever
    /// is (the kit's bounded approval) and the largest front. None: the balance at approval time.
    pub capital_zat: Option<u128>,
    /// D3: value fronted in any 24 hours, and against one checkpoint (zat).
    pub day_cap_zat: u128,
    pub root_cap_zat: u128,
}

#[derive(Clone, Copy, Debug)]
pub struct Risk {
    pub secs_left: u64,
    pub lane: u8,
    pub claim: ClaimState,
    /// We hold the payer's opening and checked it (Lanes P/Z).
    pub has_opening: bool,
    /// An early front (src/early.rs): the payment's confirmations on our node. None: a front of
    /// a posted claim (or a proven kit), the `final` tier.
    pub confs: Option<u32>,
}

impl Pricing {
    /// The pricing on `chain`: its row of the rate table, then the env's overrides.
    pub fn from_env(chain: u64) -> Result<Self> {
        Self::from_vars(chain, &crate::rates::Table::from_env()?, |k| std::env::var(k).ok())
    }

    pub fn from_vars(chain: u64, table: &crate::rates::Table, var: impl Fn(&str) -> Option<String>) -> Result<Self> {
        use crate::rates::Stage;
        let var = |k: &str| var(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        for k in ["FRONT_BASE_BPS", "FRONT_HOURLY_BPS"] {
            ensure!(
                var(k).is_none(),
                "{k} is gone: the flat 25 bps + 5 bps an hour is replaced by the per-route rate table (src/rates.rs, config/fronter-rates-v0.1.json; FRONT_RATE_BPS overrides the route's rate)"
            );
        }
        let num = |k: &str| -> Result<Option<u128>> { var(k).map(|v| v.parse::<u128>().with_context(|| k.to_string())).transpose() };
        let bps = |k: &str, d: u32| -> Result<u32> { Ok(num(k)?.map(u32::try_from).transpose().with_context(|| k.to_string())?.unwrap_or(d)) };
        let stage = match var("FRONT_STAGE") {
            Some(s) => Stage::parse(&s).context("FRONT_STAGE")?,
            None => Stage::of_chain(chain),
        };
        ensure!(Stage::of_chain(chain) != Stage::Mainnet || stage == Stage::Mainnet, "FRONT_STAGE={} on mainnet chain {chain}: a mainnet chain takes the mainnet rates", stage.name());
        let route = var("FRONT_ROUTE").unwrap_or_else(|| crate::rates::bridge_route(chain).to_string());
        let row = table.get(stage, &route, "zZEC").with_context(|| format!("no {} rate for route {route} (zZEC) in the rate table", stage.name()))?;
        let rate_bps = bps("FRONT_RATE_BPS", row.rate_bps)?;
        // K6 (DECISIONS 2026-12-08, the fronter kit): never below the table's floor, except on
        // the local chain ids (the sim and rehearsals may price at anything).
        let local = crate::auditview::LOCAL_CHAINS.contains(&chain);
        let min_bps = match row.min_rate_bps() {
            Some(f) if !local => {
                ensure!(
                    rate_bps >= f,
                    "FRONT_RATE_BPS={rate_bps} is below the {} {route} floor of {f} bps (config/fronter-rates-v0.1.json floor_bps, rounded up; K6): a front there loses money at 10 %/yr",
                    stage.name()
                );
                f
            }
            Some(f) => f.min(rate_bps),
            None if local => 0,
            None => anyhow::bail!("the {} {route} row has no floor_bps: the floor guard (K6) can't hold off the local chain ids", stage.name()),
        };
        let ceiling_on = match var("FRONT_CEILING").as_deref() {
            None => stage == Stage::Mainnet,
            Some("1") => true,
            Some("0") => false,
            Some(o) => anyhow::bail!("FRONT_CEILING must be 0 or 1, not {o:?}"),
        };
        let ceiling = bps("FRONT_CEILING_BPS", row.ceiling_bps)?;
        let tiers = parse_tiers(var("FRONT_TIER_BPS").as_deref().unwrap_or(""))?;
        ensure!(rate_bps < 10_000 && ceiling < 10_000, "a rate or a ceiling of 10000 bps is the whole payout");
        ensure!(!ceiling_on || ceiling >= rate_bps, "the ceiling ({ceiling} bps) is below the rate ({rate_bps} bps): no front could be priced");
        Ok(Self {
            route,
            stage,
            rate_bps,
            min_bps,
            ceiling_bps: ceiling_on.then_some(ceiling),
            unclaimed_bps: bps("FRONT_UNCLAIMED_BPS", 50)?,
            shielded_bps: bps("FRONT_SHIELDED_BPS", 25)?,
            tier_bps: tiers.0,
            final_tier_bps: tiers.1,
            max_zat: num("FRONT_MAX_ZAT")?.unwrap_or(u128::MAX),
            capital_zat: num("FRONT_CAPITAL_ZAT")?,
            day_cap_zat: num("FRONT_DAY_CAP_ZAT")?.unwrap_or_else(|| table.usd_to_zat(row.day_cap_usd)),
            root_cap_zat: num("FRONT_ROOT_CAP_ZAT")?.unwrap_or_else(|| table.usd_to_zat(row.root_cap_usd)),
        })
    }

    /// The line a start or a quote logs.
    pub fn describe(&self) -> String {
        let ceiling = self.ceiling_bps.map(|c| format!(", at most {c} bps (ceiling) + the same"));
        let tiers = if self.tier_bps.is_empty() && self.final_tier_bps == 0 {
            String::new()
        } else {
            let early: Vec<String> = self.tier_bps.iter().map(|(c, b)| format!("{b} at {c}+ confs")).collect();
            format!(" + tier ({}{}final {})", early.join(", "), if early.is_empty() { "" } else { ", " }, self.final_tier_bps)
        };
        format!(
            "{} {}: {} bps + {} unclaimed + {} unproven shielded{tiers}{}; at most {} tzat fronted in 24 h and {} tzat against one checkpoint",
            self.stage.name(),
            self.route,
            self.rate_bps,
            self.unclaimed_bps,
            self.shielded_bps,
            ceiling.unwrap_or_default(),
            self.day_cap_zat,
            self.root_cap_zat
        )
    }

    /// K6's guard on one priced offer: the discount kept after paying `price` for `base`
    /// (after the protocol's share on a first front; a re-front receives `to_holder_now`) must
    /// be at least the floor. A second check behind `max_price`, so a pricing bug or an override
    /// can never front below the floor.
    pub fn floor_holds(&self, base: U256, price: U256, share_bps: u16, first: bool, to_holder_now: U256) -> Result<(), String> {
        let got = received(base, price, share_bps, first, to_holder_now);
        let kept = got.saturating_sub(price);
        let need = (base * U256::from(self.min_bps)).div_ceil(U256::from(10_000u32));
        if kept < need {
            return Err(format!("below the floor: paying {price} keeps {kept} zat of {base}, under the route's floor of {} bps (K6)", self.min_bps));
        }
        Ok(())
    }

    /// The confirmation tier's premium (`FRONT_TIER_BPS`) for an early front at `confs`, or the
    /// `final` tier's (None).
    pub fn tier_for(&self, confs: Option<u32>) -> u32 {
        match confs {
            None => self.final_tier_bps,
            Some(c) => self.tier_bps.iter().rev().find(|(k, _)| *k <= c).map(|(_, b)| *b).unwrap_or(0),
        }
    }

    /// The risk terms on top of the route's rate.
    fn risk_bps(&self, r: &Risk) -> u32 {
        let mut d = self.tier_for(r.confs);
        if r.claim == ClaimState::None {
            d += self.unclaimed_bps;
        }
        if r.lane != crate::LANE_T && r.claim != ClaimState::Proven {
            d += self.shielded_bps;
        }
        d
    }

    /// D5: the most discount we take on this fill (the ceiling plus the risk terms), if we quote one.
    pub fn ceiling_for(&self, r: &Risk) -> Option<u32> {
        self.ceiling_bps.map(|c| c.saturating_add(self.risk_bps(r)).min(10_000))
    }

    /// The discount we need (bps of the payout), or why we won't front at all.
    pub fn discount_bps(&self, r: &Risk) -> Result<u32, &'static str> {
        let shielded = r.lane != crate::LANE_T;
        match r.claim {
            ClaimState::Challenged => return Err("challenged: the fill may be slashed"),
            c if shielded && c != ClaimState::Proven && !r.has_opening => return Err("shielded fill without the payer's dispute opening"),
            _ => {}
        }
        Ok(self.rate_bps.saturating_add(self.risk_bps(r)))
    }
}

/// `FRONT_TIER_BPS`: `confs=bps` pairs and `final=bps`, comma-separated (`0=11,1=11,3=11,final=0`);
/// empty: no tier premium (today's pricing). Returns (early tiers sorted by confirmations, final).
pub fn parse_tiers(s: &str) -> Result<(Vec<(u32, u32)>, u32)> {
    let mut early: Vec<(u32, u32)> = Vec::new();
    let mut fin = None;
    for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (k, v) = part.split_once('=').with_context(|| format!("FRONT_TIER_BPS: {part:?} is not key=bps"))?;
        let v: u32 = v.trim().parse().with_context(|| format!("FRONT_TIER_BPS: {part:?}"))?;
        ensure!(v < 10_000, "FRONT_TIER_BPS: {v} bps is the whole payout");
        match k.trim() {
            "final" => {
                ensure!(fin.is_none(), "FRONT_TIER_BPS: final twice");
                fin = Some(v);
            }
            c => {
                let c: u32 = c.parse().with_context(|| format!("FRONT_TIER_BPS: {c:?} is neither a number of confirmations nor `final`"))?;
                ensure!(c <= 100 && !early.iter().any(|(k, _)| *k == c), "FRONT_TIER_BPS: tier {c} repeated or above 100 confirmations");
                early.push((c, v));
            }
        }
    }
    early.sort();
    Ok((early, fin.unwrap_or(0)))
}

/// The payout `front`'s price cap is measured on (`payout` in `P00rtalEscrowExt.front`: the
/// holder's payout after the intent fee, before the front-spread share), from the public
/// `settlementAmounts`: `toHolder + extraShare − (the intent fee's share)`. `to_executor` is the
/// intent fee net of its share, so the share is recovered from it.
pub fn front_base(to_holder: U256, to_executor: U256, extra_share: U256, share_bps: u16) -> U256 {
    let fee_share = fee_share_from_net(to_executor, share_bps);
    to_holder + extra_share.saturating_sub(fee_share)
}

/// The protocol's share `floor(fee × s / 10⁴)` of an intent fee whose net is `net`. Two fees
/// can share a net (99 and 100 at 15% both net 85); this takes the smaller, so `front_base`
/// may read the payout 1 zat high: our floor is then never below the escrow's, and we pay at
/// most 1 zat more than the model asks.
pub fn fee_share_from_net(net: U256, share_bps: u16) -> U256 {
    if net.is_zero() || share_bps == 0 {
        return U256::ZERO;
    }
    let s = U256::from(share_bps);
    let bps = U256::from(10_000u32);
    let one = U256::from(1u8);
    let net_of = |fee: U256| fee - fee * s / bps;
    let mut fee = (net * bps).div_ceil(bps - s.min(U256::from(9_999u32)));
    while fee > net && net_of(fee - one) >= net {
        fee -= one;
    }
    while net_of(fee) < net {
        fee += one;
    }
    fee * s / bps
}

/// The escrow's price floor: `payout − payout × A / 10⁴`, with A = `rewardPremiumCapBps` (Cap A,
/// v0.10; `maxPremiumBps` before, when there was one cap).
pub fn floor_price(base: U256, cap_a_bps: u16) -> U256 {
    base - base * U256::from(cap_a_bps) / U256::from(10_000u32)
}

/// The most we pay for a `discount` of `base`. A first front pays the protocol
/// `share × (base − price)` at settlement out of our payout, so the price must leave the
/// discount after that; a re-front's base is the first price, so what we receive is fixed
/// (`to_holder_now`).
pub fn max_price(base: U256, discount_bps: u32, share_bps: u16, first: bool, to_holder_now: U256) -> U256 {
    let bps = U256::from(10_000u32);
    let need = (base * U256::from(discount_bps)).div_ceil(bps);
    if first {
        // received − price = (base − price)(1 − s) ≥ need
        let keep = bps - U256::from(share_bps.min(9_999));
        base.saturating_sub((need * bps).div_ceil(keep))
    } else {
        to_holder_now.saturating_sub(need)
    }
}

/// The house LP's asking price for its own pending payout (LP_FRONT_ASK_BPS): `ask_bps` under
/// the payout, never below the escrow's floor (Cap A, where no fronter could pay) and never above
/// the payout.
pub fn ask_price(base: U256, floor: U256, ask_bps: u16) -> U256 {
    let ask = base - base * U256::from(ask_bps.min(10_000)) / U256::from(10_000u32);
    ask.max(floor).min(base)
}

/// Whether the house LP offers its `n`-th own claim (1-based, counted since its start) for a
/// front: one in `every`, the first one included so a short run sees a front early; 0: never.
pub fn house_pick(n: u64, every: u64) -> bool {
    every > 0 && n > 0 && (n - 1) % every == 0
}

/// What we would receive at settlement after paying `price` (first front), or `to_holder_now`.
pub fn received(base: U256, price: U256, share_bps: u16, first: bool, to_holder_now: U256) -> U256 {
    if !first {
        return to_holder_now;
    }
    base - base.saturating_sub(price) * U256::from(share_bps) / U256::from(10_000u32)
}

/// The least we pay when we quote a ceiling of `ceiling_bps` (D5): `payout × (1 − ceiling)`.
pub fn ceiling_price(base: U256, ceiling_bps: u32) -> U256 {
    base - base * U256::from(ceiling_bps.min(10_000)) / U256::from(10_000u32)
}

/// The bounded approval's ceiling: the capital (FRONT_CAPITAL_ZAT), else the balance now.
pub fn approval_cap(capital: Option<u128>, balance: U256) -> U256 {
    capital.map(U256::from).unwrap_or(balance)
}

/// The kit's bounded approval (slice 2) before paying `pay`: Ok(None) when the escrow's current
/// `allowance` covers it and is within the cap; Ok(Some(cap)) to approve exactly the cap (the
/// allowance is short, or above the cap, as an older unlimited approval is); Err when `pay`
/// itself is above the cap. Never more than the cap.
pub fn approval_for(pay: U256, allowance: U256, capital: Option<u128>, balance: U256) -> Result<Option<U256>, String> {
    let cap = approval_cap(capital, balance);
    if pay > cap {
        return Err(format!("the price {pay} is above the approval cap {cap} (FRONT_CAPITAL_ZAT, else the balance)"));
    }
    if allowance >= pay && allowance <= cap {
        return Ok(None);
    }
    Ok(Some(cap))
}

/// The price to pay for an offer signed at `min_out`: at least the escrow's floor and `least`
/// (our ceiling's price, D5; zero without one), at most our own maximum and our balance.
pub fn decide(min_out: U256, floor: U256, least: U256, max: U256, balance: U256, max_zat: u128) -> Result<U256, String> {
    let asked = min_out.max(floor);
    let pay = asked.max(least);
    if pay > max {
        return Err(if least > asked {
            format!("our ceiling's price {pay} zat leaves less than our rate after the protocol's share (at most {max})")
        } else {
            format!("unprofitable: the offer needs {pay} zat, our price is at most {max}")
        });
    }
    if pay > U256::from(max_zat) {
        return Err(format!("above FRONT_MAX_ZAT ({pay} zat)"));
    }
    if pay > balance {
        return Err(format!("zZEC balance {balance} below the price {pay}"));
    }
    Ok(pay)
}

// ------------------------------------------------------------------ offers

/// A signed front offer, as it travels from the holder to fronters.
#[derive(Clone)]
pub struct Offer {
    pub chain: u64,
    pub escrow: Address,
    pub holder: Address,
    pub auth: FrontAuth,
    pub holder_sig: Bytes,
    /// A `reserveFor` sponsor's consent, while no claim is posted.
    pub claimant_sig: Bytes,
    pub kit: Option<crate::kit::ClaimKit>,
}

impl Offer {
    pub fn digest(&self) -> B256 {
        crate::intents::front_digest(self.chain, self.escrow, &self.auth, self.holder)
    }

    pub fn verify(&self) -> Result<()> {
        let got = crate::evmkey::recover(self.digest(), &self.holder_sig).context("bad holder signature")?;
        ensure!(got == self.holder, "the offer is signed by {got}, not the holder {}", self.holder);
        if let Some(k) = &self.kit {
            ensure!(k.fill_id == self.auth.fillId, "the claim kit is for another fill");
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        let a = &self.auth;
        json!({
            "v": 1, "chain": self.chain, "escrow": self.escrow.to_string(), "holder": self.holder.to_string(),
            "auth": {"fillId": a.fillId.to_string(), "fronter": a.fronter.to_string(), "asset": a.asset.to_string(), "minOut": a.minOut.to_string(), "nonce": a.nonce.to_string(), "deadline": a.deadline.to_string()},
            "holderSig": self.holder_sig.to_string(), "claimantSig": self.claimant_sig.to_string(),
            "kit": self.kit.as_ref().map(|k| k.to_json()),
        })
    }

    pub fn from_json(v: &Value) -> Result<Self> {
        ensure!(v["v"].as_u64() == Some(1), "unknown offer version");
        let p = |o: &Value, k: &str| -> Result<String> { Ok(o[k].as_str().with_context(|| format!("{k}: missing"))?.to_string()) };
        let a = &v["auth"];
        let num = |k: &str| -> Result<U256> { p(a, k)?.parse().map_err(|_| anyhow!("{k}")) };
        let auth = FrontAuth { fillId: num("fillId")?, fronter: p(a, "fronter")?.parse()?, asset: p(a, "asset")?.parse()?, minOut: num("minOut")?, nonce: num("nonce")?, deadline: num("deadline")? };
        Ok(Self {
            chain: v["chain"].as_u64().context("chain")?,
            escrow: p(v, "escrow")?.parse()?,
            holder: p(v, "holder")?.parse()?,
            auth,
            holder_sig: p(v, "holderSig")?.parse().map_err(|_| anyhow!("holderSig"))?,
            claimant_sig: v["claimantSig"].as_str().unwrap_or("0x").parse().map_err(|_| anyhow!("claimantSig"))?,
            kit: v.get("kit").filter(|k| !k.is_null()).map(crate::kit::ClaimKit::from_json).transpose()?,
        })
    }
}

pub fn offers_dir() -> PathBuf {
    std::env::var("FRONT_OFFERS").map(PathBuf::from).unwrap_or_else(|_| Path::new(&crate::env("STATE", "sim/state/eth.json")).with_file_name("fronts"))
}

/// An offer's file name without its extension: `front-<fill>-<12 hex of its digest>` (also the
/// intent endpoint's id for it, src/intentapi.rs).
pub fn offer_stem(o: &Offer) -> String {
    format!("front-{}-{}", o.auth.fillId, &o.digest().to_string()[2..14])
}

fn offer_aad(stem: &str) -> Vec<u8> {
    format!("p00rtal-front-v1/{stem}").into_bytes()
}

/// Writes `o` to `dir` sealed under the kit key `s` (`<stem>.p00rk`, mode 0640).
pub fn post_offer(dir: &Path, o: &Offer, s: &Sealer) -> Result<PathBuf> {
    let stem = offer_stem(o);
    crate::kit::write_shared(dir, &format!("{stem}.p00rk"), s, &offer_aad(&stem), o.to_json().to_string().as_bytes())
}

/// The offers in `dir`, sorted by file. Sealed ones open with the kit key `s`; a plain one from
/// before BD1q is read, and with `s` at hand sealed under the same name and removed (its path is
/// then the sealed file's).
pub fn scan_offers(dir: &Path, s: Option<&Sealer>) -> Vec<(PathBuf, Result<Offer>)> {
    let Ok(rd) = std::fs::read_dir(dir) else { return vec![] };
    let mut v: Vec<_> = rd
        .flatten()
        .map(|d| d.path())
        .filter_map(|p| {
            let stem = p.file_stem()?.to_str()?.to_string();
            match p.extension()?.to_str()? {
                "p00rk" => Some((p.clone(), open_sealed(&p, &stem, s))),
                "json" => {
                    let o = std::fs::read(&p).map_err(anyhow::Error::from).and_then(|b| Offer::from_json(&serde_json::from_slice(&b)?));
                    match (o, s) {
                        (Ok(o), Some(s)) => {
                            let sealed = dir.join(format!("{stem}.p00rk"));
                            let moved = crate::kit::write_shared(dir, &format!("{stem}.p00rk"), s, &offer_aad(&stem), o.to_json().to_string().as_bytes())
                                .and_then(|_| crate::prune::remove_migrated(&p));
                            Some(if moved.is_ok() { (sealed, Ok(o)) } else { (p, Ok(o)) })
                        }
                        (o, _) => Some((p, o)),
                    }
                }
                _ => None,
            }
        })
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

fn open_sealed(p: &Path, stem: &str, s: Option<&Sealer>) -> Result<Offer> {
    let s = s.context("sealed under the kit key, and there is none here (KITS_KEY)")?;
    let pt = read_sealed(p, s, &offer_aad(stem))?.context("gone")?;
    let o = Offer::from_json(&serde_json::from_slice(&pt)?)?;
    ensure!(offer_stem(&o) == stem, "the offer is not the one its file name says");
    Ok(o)
}

/// Seals every plain offer in `dir` (a start's migration). Returns how many.
pub fn migrate_offers(dir: &Path, s: &Sealer) -> usize {
    let plain = |d: &Path| std::fs::read_dir(d).map(|rd| rd.flatten().filter(|e| e.path().extension().is_some_and(|x| x == "json")).count()).unwrap_or(0);
    let before = plain(dir);
    scan_offers(dir, Some(s));
    before - plain(dir)
}

/// The offers of a directory as a prunable store (src/prune.rs): every file of a gone fill
/// (`front-<fill>-…`: the offer, sealed or plain, a bought one's `.done`, the endpoint's `.status`)
/// is deleted.
pub struct OfferFiles {
    pub dir: PathBuf,
}

impl OfferFiles {
    fn entries(&self) -> Vec<(String, PathBuf)> {
        let Ok(rd) = std::fs::read_dir(&self.dir) else { return vec![] };
        rd.flatten()
            .filter_map(|e| {
                let p = e.path();
                let (fill, _) = p.file_name()?.to_str()?.strip_prefix("front-")?.split_once('-')?;
                (!fill.is_empty() && fill.bytes().all(|b| b.is_ascii_digit())).then(|| (fill.to_string(), p.clone()))
            })
            .collect()
    }
}

impl crate::prune::FillStore for OfferFiles {
    fn fills(&self) -> Result<std::collections::BTreeSet<String>> {
        Ok(self.entries().into_iter().map(|(f, _)| f).collect())
    }
    fn drop_fills(&mut self, gone: &std::collections::BTreeSet<String>) -> Result<usize> {
        let mut n = 0;
        for (f, p) in self.entries() {
            if gone.contains(&f) {
                crate::prune::remove_migrated(&p)?;
                n += 1;
            }
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evmkey::HotKey;

    fn vars(kv: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: std::collections::BTreeMap<String, String> = kv.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        move |k| m.get(k).cloned()
    }

    fn pricing(chain: u64, kv: &[(&str, &str)]) -> Result<Pricing> {
        Pricing::from_vars(chain, &crate::rates::Table::defaults(), vars(kv))
    }

    /// The local chain's defaults: the testnet bridge-in-base row (7 bps, no ceiling).
    fn p() -> Pricing {
        pricing(31_337, &[]).unwrap()
    }

    #[test]
    fn discount_is_the_routes_rate_plus_the_risk() {
        let r = |secs, lane, claim, has_opening| Risk { secs_left: secs, lane, claim, has_opening, confs: None };
        assert_eq!(p().discount_bps(&r(3600, crate::LANE_T, ClaimState::Pending, false)), Ok(7));
        assert_eq!(p().discount_bps(&r(5 * 86_400, crate::LANE_T, ClaimState::Pending, false)), Ok(7), "no hourly term: the route's delay is in its rate");
        assert_eq!(p().discount_bps(&r(3600, crate::LANE_T, ClaimState::None, false)), Ok(57), "unclaimed is riskier");
        assert_eq!(p().discount_bps(&r(3600, crate::LANE_P, ClaimState::Pending, true)), Ok(32), "unproven shielded");
        assert_eq!(p().discount_bps(&r(3600, crate::LANE_P, ClaimState::Proven, false)), Ok(7), "a proven claim needs no opening");
        assert!(p().discount_bps(&r(3600, crate::LANE_P, ClaimState::Pending, false)).is_err(), "no opening, no front");
        assert!(p().discount_bps(&r(60, crate::LANE_T, ClaimState::Challenged, false)).is_err());
    }

    #[test]
    fn the_tier_premium_is_added_per_confirmations_and_off_by_default() {
        let early = |c| Risk { secs_left: 3600, lane: crate::LANE_P, claim: ClaimState::None, has_opening: true, confs: Some(c) };
        let fin = Risk { secs_left: 1200, lane: crate::LANE_P, claim: ClaimState::Pending, has_opening: true, confs: None };
        // today: no FRONT_TIER_BPS, the same discounts as before (7 + 50 + 25; 7 + 25)
        assert_eq!(p().discount_bps(&early(0)), Ok(82));
        assert_eq!(p().discount_bps(&fin), Ok(32));
        let t = pricing(31_337, &[("FRONT_TIER_BPS", "3=11, 0=15,1=12,final=2")]).unwrap();
        assert_eq!(t.tier_bps, vec![(0, 15), (1, 12), (3, 11)]);
        assert_eq!(t.discount_bps(&early(0)), Ok(97), "0-conf pays most");
        assert_eq!(t.discount_bps(&early(1)), Ok(94));
        assert_eq!(t.discount_bps(&early(2)), Ok(94), "between tiers: the shallower tier's premium");
        assert_eq!(t.discount_bps(&early(6)), Ok(93));
        assert_eq!(t.discount_bps(&fin), Ok(34), "final: its own premium");
        assert!(t.describe().contains("tier (15 at 0+ confs, 12 at 1+ confs, 11 at 3+ confs, final 2)"), "{}", t.describe());
        // a tier list without 0: an early front below its first tier takes none
        let t = pricing(31_337, &[("FRONT_TIER_BPS", "3=11")]).unwrap();
        assert_eq!(t.tier_for(Some(0)), 0);
        assert_eq!(t.tier_for(None), 0);
        for bad in ["0", "x=1", "0=1,0=2", "final=1,final=2", "0=10000", "101=1", "-1=2"] {
            assert!(pricing(31_337, &[("FRONT_TIER_BPS", bad)]).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_rate_comes_from_the_routes_row() {
        let a = p();
        assert_eq!((a.stage, a.route.as_str(), a.rate_bps, a.ceiling_bps), (crate::rates::Stage::Testnet, "bridge-in-base", 7, None), "testnet: no ceiling by default");
        // Caps: the table's USD at the model's ZEC price ($37,745 and $1,573 at $749.84).
        assert_eq!((a.day_cap_zat, a.root_cap_zat), (5_033_740_531, 209_778_085));
        let arb = pricing(421_614, &[]).unwrap();
        assert_eq!((arb.route.as_str(), arb.rate_bps), ("bridge-in-arb", 9));
        let main = pricing(8453, &[]).unwrap();
        assert_eq!((main.stage, main.rate_bps, main.ceiling_bps), (crate::rates::Stage::Mainnet, 8, Some(22)), "mainnet: the N = 3 price as a ceiling (D5)");
        assert_eq!(pricing(42_161, &[]).unwrap().rate_bps, 12);
        // Overrides.
        let o = pricing(84_532, &[("FRONT_RATE_BPS", "10"), ("FRONT_CEILING", "1"), ("FRONT_CEILING_BPS", "20"), ("FRONT_DAY_CAP_ZAT", "500"), ("FRONT_ROOT_CAP_ZAT", "50")]).unwrap();
        assert_eq!((o.rate_bps, o.ceiling_bps, o.day_cap_zat, o.root_cap_zat), (10, Some(20), 500, 50));
        assert_eq!(pricing(8453, &[("FRONT_CEILING", "0")]).unwrap().ceiling_bps, None);
        assert_eq!(pricing(31_337, &[("FRONT_STAGE", "mainnet")]).unwrap().rate_bps, 8, "a rehearsal of the mainnet rates");
        assert_eq!(pricing(31_337, &[("FRONT_ROUTE", "bridge-in-arb"), ("FRONT_RATE_BPS", " ")]).unwrap().rate_bps, 9, "blank is unset");
        // Refusals at start.
        assert!(pricing(31_337, &[("FRONT_BASE_BPS", "25")]).unwrap_err().to_string().contains("per-route rate table"), "the old flat fee is refused, not silently ignored");
        assert!(pricing(31_337, &[("FRONT_HOURLY_BPS", "5")]).is_err());
        assert!(pricing(8453, &[("FRONT_STAGE", "testnet")]).is_err(), "never the test rates on a mainnet chain");
        assert!(pricing(31_337, &[("FRONT_ROUTE", "sepolia")]).is_err(), "no such route");
        assert!(pricing(8453, &[("FRONT_RATE_BPS", "30")]).unwrap_err().to_string().contains("below the rate"), "a ceiling below the rate");
        assert!(pricing(31_337, &[("FRONT_CEILING", "yes")]).is_err());
        assert!(pricing(31_337, &[("FRONT_RATE_BPS", "10000")]).is_err());
        assert!(p().describe().contains("testnet bridge-in-base: 7 bps"), "{}", p().describe());
    }

    /// K6 (slice 2): a rate below the table's floor is refused at start off the local chain ids,
    /// and every priced offer is checked against the floor again.
    #[test]
    fn a_rate_below_the_floor_is_refused() {
        // Testnet bridge-in-base: floor 1.3 bps -> 2; Arbitrum Sepolia 3.0 -> 3; Base 2.8 -> 3.
        let e = pricing(84_532, &[("FRONT_RATE_BPS", "1")]).unwrap_err().to_string();
        assert!(e.contains("below the testnet bridge-in-base floor of 2 bps"), "{e}");
        assert_eq!(pricing(84_532, &[("FRONT_RATE_BPS", "2")]).unwrap().min_bps, 2, "exactly at the floor starts");
        assert!(pricing(421_614, &[("FRONT_RATE_BPS", "2")]).is_err());
        assert!(pricing(8453, &[("FRONT_RATE_BPS", "2"), ("FRONT_CEILING", "0")]).is_err());
        assert!(pricing(8453, &[("FRONT_RATE_BPS", "0"), ("FRONT_CEILING", "0")]).is_err(), "0 is below every floor");
        assert_eq!(pricing(8453, &[]).unwrap().min_bps, 3);
        // The local chain ids may price below it (sim, rehearsals); the guard is then the rate.
        for c in crate::auditview::LOCAL_CHAINS {
            assert_eq!(pricing(c, &[("FRONT_RATE_BPS", "1")]).unwrap().min_bps, 1, "chain {c}");
        }
        assert_eq!(p().min_bps, 2, "local, default rate: the floor");
        // An override may not lower the floor below the committed table's.
        let mut t = crate::rates::Table::defaults();
        t.overlay(crate::rates::Table::parse(r#"{"rows": [{"stage": "testnet", "route": "bridge-in-base", "asset": "zZEC", "floor_bps": 0, "rate_bps": 1, "ceiling_bps": 9, "day_cap_usd": 100, "root_cap_usd": 10}]}"#).unwrap());
        assert!(Pricing::from_vars(84_532, &t, vars(&[])).unwrap_err().to_string().contains("floor of 2 bps"));
        // Per quote: a price that keeps less than the floor after the 15% share is refused.
        let g = pricing(84_532, &[("FRONT_RATE_BPS", "2")]).unwrap();
        let base = U256::from(10_000_000u64);
        let ok = max_price(base, 2, 1500, true, base);
        assert!(g.floor_holds(base, ok, 1500, true, base).is_ok());
        // max_price rounds its way (1 zat of slack here); 2 zat more keeps 1,999 of the 2,000 needed.
        assert!(g.floor_holds(base, ok + U256::from(1u8), 1500, true, base).is_ok());
        assert!(g.floor_holds(base, ok + U256::from(2u8), 1500, true, base).unwrap_err().contains("below the floor"));
        assert!(g.floor_holds(base, base, 1500, true, base).is_err(), "no discount at all");
        // A re-front receives the fixed payout: the floor is measured on it.
        assert!(g.floor_holds(base, U256::from(9_998_000u64), 1500, false, base).is_ok());
        assert!(g.floor_holds(base, U256::from(9_998_001u64), 1500, false, base).is_err());
    }

    /// Slice 2: the escrow's zZEC allowance is never above the capital cap (it was U256::MAX).
    #[test]
    fn an_approval_is_never_above_the_cap() {
        let z = |n: u64| U256::from(n);
        let cap = Some(150_000_000u128); // 1.5 tzZEC
        assert_eq!(approval_for(z(10_000_000), z(0), cap, z(999_000_000)), Ok(Some(z(150_000_000))), "first front: approve the cap, not the balance");
        assert_eq!(approval_for(z(10_000_000), z(50_000_000), cap, z(0)), Ok(None), "covered: no approval");
        assert_eq!(approval_for(z(10_000_000), z(9_999_999), cap, z(0)), Ok(Some(z(150_000_000))), "runs low: re-approve the cap");
        assert_eq!(approval_for(z(10_000_000), U256::MAX, cap, z(0)), Ok(Some(z(150_000_000))), "an old unlimited approval is brought down");
        assert!(approval_for(z(150_000_001), z(0), cap, U256::MAX).is_err(), "a price above the cap is refused");
        assert_eq!(approval_for(z(5), z(0), None, z(70)), Ok(Some(z(70))), "no cap set: the balance");
        assert!(approval_for(z(71), z(0), None, z(70)).is_err());
        // Every combination: whatever it approves is at most the cap, and covers the price.
        let vals = [0u64, 1, 9_999_999, 10_000_000, 150_000_000, 150_000_001, u64::MAX];
        for pay in vals {
            for allowance in vals.iter().map(|v| z(*v)).chain([U256::MAX]) {
                for capital in [None, Some(0u128), Some(150_000_000)] {
                    for balance in vals {
                        let c = approval_cap(capital, z(balance));
                        match approval_for(z(pay), allowance, capital, z(balance)) {
                            Ok(Some(t)) => assert!(t <= c && t >= z(pay), "{pay} {allowance} {capital:?} {balance}"),
                            Ok(None) => assert!(allowance <= c && allowance >= z(pay)),
                            Err(_) => assert!(z(pay) > c),
                        }
                    }
                }
            }
        }
        assert_eq!(pricing(84_532, &[("FRONT_CAPITAL_ZAT", "150000000")]).unwrap().capital_zat, cap);
        assert_eq!(p().capital_zat, None);
    }

    /// D5: with a ceiling the house pays at least `payout × (1 − (ceiling + risk))`, more than a
    /// low `minOut` asks, and refuses when that leaves less than its rate after the spread share.
    #[test]
    fn a_ceiling_lifts_the_price_to_the_quote() {
        let base = U256::from(10_000_000u64); // 0.1 test zZEC
        let floor = floor_price(base, 100);
        let main = pricing(8453, &[]).unwrap();
        let claimed = Risk { secs_left: 3600, lane: crate::LANE_T, claim: ClaimState::Pending, has_opening: false, confs: None };
        assert_eq!(main.ceiling_for(&claimed), Some(22));
        let least = ceiling_price(base, main.ceiling_for(&claimed).unwrap());
        assert_eq!(least, U256::from(9_978_000u64));
        let max = max_price(base, main.discount_bps(&claimed).unwrap(), 1500, true, base);
        // A 10% ask (minOut 9,000,000, below Cap A's floor here) is paid the ceiling's price.
        assert_eq!(decide(U256::from(9_000_000u64), floor, least, max, U256::MAX, u128::MAX), Ok(least));
        // An ask above the ceiling's price is paid as asked.
        assert_eq!(decide(U256::from(9_990_000u64), floor, least, max, U256::MAX, u128::MAX), Ok(U256::from(9_990_000u64)));
        // Unclaimed: the ceiling moves with the same risk terms.
        let unclaimed = Risk { claim: ClaimState::None, ..claimed };
        assert_eq!(main.ceiling_for(&unclaimed), Some(72));
        // A ceiling that leaves less than the rate after the 15% share is refused, never paid at a loss.
        let tight = pricing(8453, &[("FRONT_RATE_BPS", "20"), ("FRONT_CEILING_BPS", "21")]).unwrap();
        let least = ceiling_price(base, tight.ceiling_for(&claimed).unwrap());
        let max = max_price(base, tight.discount_bps(&claimed).unwrap(), 1500, true, base);
        assert!(decide(U256::ZERO, floor, least, max, U256::MAX, u128::MAX).unwrap_err().contains("ceiling"));
        assert_eq!(p().ceiling_for(&claimed), None, "no ceiling on the testnet by default");
    }

    #[test]
    fn house_asks_its_discount_within_the_floor_and_the_payout() {
        let base = U256::from(1_000_000u64);
        let floor = floor_price(base, 500);
        assert_eq!(ask_price(base, floor, 100), U256::from(990_000u64), "1% under the payout");
        assert_eq!(ask_price(base, floor, 900), floor, "never below the escrow's floor");
        assert_eq!(ask_price(base, floor, 0), base, "never above the payout");
        assert_eq!(ask_price(base, floor, u16::MAX), floor);
        // The default fronter (32 bps for an unproven Lane P claim on the test bridge route) pays a 1% ask.
        let max = max_price(base, p().discount_bps(&Risk { secs_left: 1200, lane: crate::LANE_P, claim: ClaimState::Pending, has_opening: true, confs: None }).unwrap(), 1500, true, base);
        assert_eq!(decide(ask_price(base, floor, 100), floor, U256::ZERO, max, base, u128::MAX), Ok(U256::from(990_000u64)));
    }

    #[test]
    fn house_offers_one_claim_in_every() {
        let picked: Vec<u64> = (1..=12).filter(|n| house_pick(*n, 4)).collect();
        assert_eq!(picked, vec![1, 5, 9], "one in 4, the first included");
        assert!((1..=100).all(|n| !house_pick(n, 0)), "0: off");
        assert!((1..=5).all(|n| house_pick(n, 1)));
        assert!(!house_pick(0, 4));
    }

    #[test]
    fn price_leaves_the_discount_after_the_spread_share() {
        let base = U256::from(100_000_000u64); // 1 ZEC payout
        let max = max_price(base, 100, 1500, true, base);
        // (base − price)(1 − 0.15) ≥ 1% of base
        let got = received(base, max, 1500, true, base) - max;
        assert!(got >= U256::from(1_000_000u64), "{got}");
        assert!(received(base, max + U256::from(2u8), 1500, true, base) - (max + U256::from(2u8)) < U256::from(1_000_000u64), "the largest such price");
        // the escrow's floor at 5%
        let floor = floor_price(base, 500);
        assert_eq!(floor, U256::from(95_000_000u64));
        assert_eq!(decide(U256::from(90_000_000u64), floor, U256::ZERO, max, U256::MAX, u128::MAX), Ok(floor), "pay at least the floor");
        assert_eq!(decide(U256::from(98_000_000u64), floor, U256::ZERO, max, U256::MAX, u128::MAX), Ok(U256::from(98_000_000u64)));
        assert!(decide(U256::from(99_500_000u64), floor, U256::ZERO, max, U256::MAX, u128::MAX).unwrap_err().contains("unprofitable"));
        assert!(decide(U256::from(98_000_000u64), floor, U256::ZERO, max, U256::from(1u8), u128::MAX).unwrap_err().contains("balance"));
        // a discount above the cap can't be bought: the floor is above our maximum
        let max_big = max_price(base, 800, 1500, true, base);
        assert!(decide(U256::ZERO, floor, U256::ZERO, max_big, U256::MAX, u128::MAX).is_err());
        // re-front: the base doesn't move, we receive today's toHolder
        let to_holder = U256::from(99_000_000u64);
        assert_eq!(max_price(base, 100, 1500, false, to_holder), U256::from(98_000_000u64));
    }

    #[test]
    fn front_base_recovers_the_intent_fee_share() {
        // intent fee 9_998 at 15%: share 1_499, net 8_499; spread share 300
        // 9_999 and 10_000 both net 8_500: the smaller share
        assert_eq!(fee_share_from_net(U256::from(8_500u32), 1500), U256::from(1_499u32));
        assert_eq!(fee_share_from_net(U256::from(8_499u32), 1500), U256::from(1_499u32));
        assert_eq!(fee_share_from_net(U256::ZERO, 1500), U256::ZERO);
        for fee in [1u32, 8, 99, 1_001, 123_457] /* fees whose net is unique */ {
            let share = fee * 1500 / 10_000;
            assert_eq!(fee_share_from_net(U256::from(fee - share), 1500), U256::from(share), "fee {fee}");
        }
        // 100 nets 85 like 99 does: the smaller share (payout read at most 1 zat high)
        assert_eq!(fee_share_from_net(U256::from(85u32), 1500), U256::from(14u32));
        for fee in 1u32..3_000 {
            let share = fee * 1500 / 10_000;
            let got: u32 = fee_share_from_net(U256::from(fee - share), 1500).to();
            assert!(got == share || got + 1 == share, "fee {fee}: {got} vs {share}");
        }
        assert_eq!(front_base(U256::from(1_000u32), U256::from(8_499u32), U256::from(1_799u32), 1500), U256::from(1_300u32));
    }

    #[test]
    fn offer_roundtrip_and_signature() {
        let k = HotKey::from_bytes(&[0x55; 32]);
        let auth = FrontAuth { fillId: U256::from(3), fronter: Address::ZERO, asset: Address::repeat_byte(0x2e), minOut: U256::from(99), nonce: U256::from(257), deadline: U256::from(2_000_000_000u64) };
        let mut o = Offer { chain: 31337, escrow: Address::repeat_byte(0xe5), holder: k.address, auth, holder_sig: Bytes::new(), claimant_sig: Bytes::new(), kit: None };
        o.holder_sig = Bytes::copy_from_slice(&crate::ticket::sign(&k, o.digest()).unwrap());
        o.verify().unwrap();
        let back = Offer::from_json(&o.to_json()).unwrap();
        back.verify().unwrap();
        let mut t = o.to_json();
        t["auth"]["minOut"] = json!("98");
        assert!(Offer::from_json(&t).unwrap().verify().is_err(), "minOut is signed");
        let mut t = o.to_json();
        t["holder"] = json!(Address::repeat_byte(1).to_string());
        assert!(Offer::from_json(&t).unwrap().verify().is_err(), "the holder is signed");
    }

    /// BD1q: an offer carries the claim kit with the payer's opening, so it is sealed under the
    /// kit key, its name bound in; a plain offer from before is sealed and removed when read;
    /// a gone fill's offer files all go.
    #[test]
    fn offers_are_sealed_under_the_kit_key() {
        use crate::prune::FillStore;
        let d = std::env::temp_dir().join(format!("p00r-front-seal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let kits = crate::kit::sealer_at(&d.join("kits.key"), true).unwrap().unwrap();
        let k = HotKey::from_bytes(&[0x55; 32]);
        let tag = B256::repeat_byte(5);
        let opening = "11".repeat(64);
        let offer = |fill: u64| {
            let kit = crate::kit::ClaimKit { fill_id: U256::from(fill), checkpoint_id: 4, lane: 1, tag, data: Bytes::from(vec![1, 2]), dispute: Some(json!({"fillId": fill.to_string(), "tag": tag.to_string(), "txid": "ab".repeat(32), "opening": opening})) };
            let auth = FrontAuth { fillId: U256::from(fill), fronter: Address::ZERO, asset: Address::repeat_byte(0x2e), minOut: U256::from(99), nonce: U256::from(fill), deadline: U256::from(2_000_000_000u64) };
            let mut o = Offer { chain: 31337, escrow: Address::repeat_byte(0xe5), holder: k.address, auth, holder_sig: Bytes::new(), claimant_sig: Bytes::new(), kit: Some(kit) };
            o.holder_sig = Bytes::copy_from_slice(&crate::ticket::sign(&k, o.digest()).unwrap());
            o
        };
        let fronts = d.join("fronts");
        let p = post_offer(&fronts, &offer(3), &kits).unwrap();
        assert_eq!(p.extension().unwrap(), "p00rk");
        assert_eq!(p.file_stem().unwrap().to_str().unwrap(), offer_stem(&offer(3)));
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(!text.contains(&opening) && !text.contains(&"ab".repeat(32)) && !text.contains("holderSig"), "nothing in clear");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o640);
        }
        let got = scan_offers(&fronts, Some(&kits));
        assert_eq!(got.len(), 1);
        let o = got[0].1.as_ref().unwrap();
        o.verify().unwrap();
        assert_eq!(o.kit.as_ref().unwrap().dispute.as_ref().unwrap()["opening"], json!(opening));
        // Without the kit key, or under another one, the offer is unreadable (skipped, not trusted).
        assert!(scan_offers(&fronts, None)[0].1.is_err());
        let other = crate::kit::sealer_at(&d.join("other.key"), true).unwrap().unwrap();
        assert!(scan_offers(&fronts, Some(&other))[0].1.is_err());
        // Renamed to another offer's name: refused (the name is bound in).
        let renamed = fronts.join(format!("{}.p00rk", offer_stem(&offer(4))));
        std::fs::rename(&p, &renamed).unwrap();
        assert!(scan_offers(&fronts, Some(&kits))[0].1.is_err());
        std::fs::rename(&renamed, &p).unwrap();
        // A plain offer from before: read, sealed under the same name, removed.
        let plain = fronts.join(format!("{}.json", offer_stem(&offer(5))));
        std::fs::write(&plain, offer(5).to_json().to_string()).unwrap();
        assert!(scan_offers(&fronts, None).iter().any(|(q, o)| q == &plain && o.is_ok()), "without the key a plain offer is still read, and left");
        assert!(plain.exists());
        assert_eq!(migrate_offers(&fronts, &kits), 1);
        assert!(!plain.exists());
        let got = scan_offers(&fronts, Some(&kits));
        assert_eq!(got.iter().map(|(q, o)| (q.extension().unwrap().to_str().unwrap().to_string(), o.is_ok())).collect::<Vec<_>>(), vec![("p00rk".to_string(), true); 2]);
        // Retention: every file of a gone fill goes (the offer, a bought one's .done, a .status).
        std::fs::write(fronts.join(format!("{}.status", offer_stem(&offer(3)))), "{}").unwrap();
        std::fs::write(fronts.join(format!("{}.done", offer_stem(&offer(5)))), "x").unwrap();
        let mut store = OfferFiles { dir: fronts.clone() };
        assert_eq!(store.fills().unwrap(), ["3", "5"].iter().map(|x| x.to_string()).collect());
        assert_eq!(store.drop_fills(&["3".to_string()].into()).unwrap(), 2);
        assert_eq!(store.fills().unwrap(), ["5"].iter().map(|x| x.to_string()).collect());
        std::fs::remove_dir_all(d).unwrap();
    }
}
