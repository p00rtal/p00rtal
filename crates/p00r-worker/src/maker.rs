//! The **`maker` role**: an automatic RFQ maker in a p00l (`an internal record`
//! §3 and §7; DECISIONS 2026-12-05 "p00l liquidity design accepted", item 1). **Test networks
//! only** (it refuses every mainnet chain id, as the swap desk). Stage: local testing; phase 1:
//! no on-chain rewards, unpaid.
//!
//! **What it is.** The S0 desk's protocol and code (src/swapdesk.rs: `POST /v1/swap` quote and
//! settle; the taker pays A by a private transfer, the maker pays B back by its own private
//! transfer from its own p00l notes, through the `pool-house` wallet), with a policy in place of
//! the house's fixed spreads:
//! - **the accept list is the configuration** (`MAKER_ACCEPT`): the assets it quotes, each with
//!   inventory bounds; a pair outside it is refused (`not_accepted`);
//! - **30 s quotes** (`MAKER_QUOTE_SECS`) around the **reference price** (src/refprice.rs); when
//!   the reference fails closed the maker stops quoting (`reference_halt`), like the desk;
//! - **a half-spread per pair** (`MAKER_SPREADS`, default `MAKER_SPREAD_BPS`), **skewed toward the
//!   inventory it wants** (`MAKER_SKEW_BPS`): an asset's want is 1/2 minus its fill between its
//!   bounds, and the spread on A -> B moves by skew x (want(B) - want(A)): it charges less to take
//!   an asset it is short of, more to pay out one it is short of;
//! - **the largest quote** (`MAKER_MAX_QUOTE_USD`): fixed, below its inventory, so refusals reveal
//!   no more than that (model §3);
//! - **inventory bounds**: it refuses a quote that would take an asset above its maximum
//!   (`inventory_full`) or pay one below its minimum (`inventory_low`);
//! - **re-use of earned assets**: what a taker pays arrives as a note of A in the maker's wallet
//!   and is inventory at once (no transaction); the maker rebalances outside only past its bounds,
//!   by hand in this phase.
//!
//! **Privacy.** A quote names the maker's pool address to the requester, as S0 does for the house;
//! nothing else. Logs carry a request tag, the operation and the outcome: never a code, an
//! address, a note or an amount. The payout is a private transfer built by the wallet as it is
//! today; until the wallet's asset fix lands (DECISIONS 2026-12-05, "The p00l wallet stops naming
//! a transfer's asset"), each payout's calldata names its asset, as every S0 swap does.

use crate::swapdesk::{Asset, Refusal};
use alloy_primitives::U256;
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::collections::HashMap;

/// A maker's quote lifetime by default (model §2.2: 30 s).
pub const QUOTE_SECS: u64 = 30;

/// Inventory bounds of one accepted asset, in base units.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Bounds {
    pub min: u128,
    pub max: u128,
}

/// The accept list and the pricing rules.
#[derive(Clone, Debug, PartialEq)]
pub struct Policy {
    pub accept: HashMap<String, Bounds>,
    /// Unordered pair ("A/B", A < B by symbol) to its half-spread in bps.
    pub spreads: HashMap<String, u32>,
    pub spread_bps: u32,
    pub skew_bps: u32,
    /// USD at 18 decimals.
    pub max_quote_usd: U256,
}

fn pair_key(a: &str, b: &str) -> String {
    if a < b { format!("{a}/{b}") } else { format!("{b}/{a}") }
}

impl Policy {
    /// `MAKER_ACCEPT` (`SYM:MIN:MAX,…`, in each asset's units), `MAKER_SPREADS` (`A/B=BPS,…`),
    /// `MAKER_SPREAD_BPS` (30), `MAKER_SKEW_BPS` (10), `MAKER_MAX_QUOTE_USD` (500).
    pub fn from_env(assets: &[Asset], get: &dyn Fn(&str) -> Option<String>) -> Result<Self> {
        let mut accept = HashMap::new();
        for item in get("MAKER_ACCEPT").context("set MAKER_ACCEPT (the accept list: SYM:MIN:MAX,… in each asset's units)")?.split(',').map(str::trim).filter(|i| !i.is_empty()) {
            let p: Vec<&str> = item.split(':').collect();
            anyhow::ensure!(p.len() == 3, "MAKER_ACCEPT: {item}: SYM:MIN:MAX");
            let a = assets.iter().find(|a| a.symbol == p[0]).with_context(|| format!("MAKER_ACCEPT: {} is not one of the p00l's assets", p[0]))?;
            let min = crate::budget::parse_units(p[1], a.decimals).with_context(|| format!("MAKER_ACCEPT: {item}: MIN"))?;
            let max = crate::budget::parse_units(p[2], a.decimals).with_context(|| format!("MAKER_ACCEPT: {item}: MAX"))?;
            anyhow::ensure!(min < max, "MAKER_ACCEPT: {item}: MIN below MAX");
            anyhow::ensure!(accept.insert(a.symbol.clone(), Bounds { min, max }).is_none(), "MAKER_ACCEPT: {} twice", a.symbol);
        }
        anyhow::ensure!(accept.len() >= 2, "MAKER_ACCEPT: at least two assets");
        let bps = |k: &str, d: u32| -> Result<u32> {
            let v: u32 = get(k).map(|v| v.trim().parse()).transpose().with_context(|| format!("{k}: whole bps"))?.unwrap_or(d);
            anyhow::ensure!(v < 5_000, "{k}: below 5,000 bps");
            Ok(v)
        };
        let spread_bps = bps("MAKER_SPREAD_BPS", 30)?;
        let skew_bps = bps("MAKER_SKEW_BPS", 10)?;
        let mut spreads = HashMap::new();
        for item in get("MAKER_SPREADS").unwrap_or_default().split(',').map(str::trim).filter(|i| !i.is_empty()) {
            let (pair, v) = item.split_once('=').context("MAKER_SPREADS: A/B=BPS")?;
            let (a, b) = pair.split_once('/').context("MAKER_SPREADS: A/B=BPS")?;
            anyhow::ensure!(accept.contains_key(a.trim()) && accept.contains_key(b.trim()) && a.trim() != b.trim(), "MAKER_SPREADS: {pair}: two accepted assets");
            let v: u32 = v.trim().parse().context("MAKER_SPREADS: whole bps")?;
            anyhow::ensure!(v < 5_000, "MAKER_SPREADS: below 5,000 bps");
            spreads.insert(pair_key(a.trim(), b.trim()), v);
        }
        let max_quote_usd = U256::from(crate::budget::parse_units(&get("MAKER_MAX_QUOTE_USD").unwrap_or_else(|| "500".into()), 18).context("MAKER_MAX_QUOTE_USD: USD")?);
        anyhow::ensure!(max_quote_usd > U256::ZERO, "MAKER_MAX_QUOTE_USD: above 0");
        Ok(Policy { accept, spreads, spread_bps, skew_bps, max_quote_usd })
    }

    pub fn accepts(&self, a: &str, b: &str) -> bool {
        a != b && self.accept.contains_key(a) && self.accept.contains_key(b)
    }

    /// The pair's half-spread before skew.
    pub fn spread(&self, a: &str, b: &str) -> u32 {
        self.spreads.get(&pair_key(a, b)).copied().unwrap_or(self.spread_bps)
    }

    /// How much the maker wants more of `sym`: 1/2 at its minimum, 0 half-way, -1/2 at its maximum.
    pub fn want(&self, sym: &str, held: u128) -> f64 {
        let Some(b) = self.accept.get(sym) else { return 0.0 };
        let fill = (held.saturating_sub(b.min) as f64 / (b.max - b.min) as f64).clamp(0.0, 1.0);
        0.5 - fill
    }

    /// The half-spread on a quote taking `a` and paying `b`, skewed by the inventories held (base
    /// units): within [0, 2 x spread], rounded up (in the maker's favour).
    pub fn quoted_spread(&self, a: &str, b: &str, held_a: u128, held_b: u128) -> u32 {
        let s = self.spread(a, b) as f64;
        let skewed = s + self.skew_bps as f64 * (self.want(b, held_b) - self.want(a, held_a));
        skewed.clamp(0.0, 2.0 * s).ceil() as u32
    }

    /// The inventory bounds after a fill: `a` held plus what comes in at most its maximum, `b`
    /// held less what goes out at least its minimum.
    pub fn check_inventory(&self, a: &str, b: &str, held_a: u128, held_b: u128, amount_in: u128, amount_out: u128) -> std::result::Result<(), Refusal> {
        let (ba, bb) = (self.accept[a], self.accept[b]);
        if held_a.saturating_add(amount_in) > ba.max {
            return Err("inventory_full");
        }
        if held_b < amount_out || held_b - amount_out < bb.min {
            return Err("inventory_low");
        }
        Ok(())
    }

    /// For `GET /v1/swap/desk`: the accept list and the rules, never the inventory.
    pub fn describe(&self) -> Value {
        let mut assets: Vec<&String> = self.accept.keys().collect();
        assets.sort();
        json!({
            "accepts": assets, "spreadBps": self.spread_bps, "pairSpreadsBps": self.spreads, "skew": format!("up to {} bps toward the inventory it wants", self.skew_bps),
            "largestQuoteUsd": crate::swapdesk::usd_text(self.max_quote_usd), "note": "an automatic RFQ maker on a test network: 30 s quotes around a reference price that fails closed",
        })
    }
}

#[cfg(test)]
mod tests;
