//! What a visitor signs as an intent's `maxFee`, and the rung it signs as `ethZatRung`.
//!
//! An executor pays the gas of a gasless intent and takes a fee in zZEC, at most the signed
//! `maxFee`; the escrow routes `premiumShareBps` of the fee to the protocol. There is no oracle:
//! the client prices gas with its own price of ETH in zatoshi (`zat_per_eth`), as the worker's
//! executor does (`crates/p00r-worker/src/intents.rs`, the same arithmetic).
//!
//! On an L1 chain the escrow also caps the fee by the call's gas (A15, `feeCapFor`): the signed
//! rung is the ETH price that cap uses, rounded up to the R10 ladder. On the rollups (the Base
//! test network included) the cap is off, and `maxFee` alone bounds the fee.

use alloy_primitives::U256;

/// The R10 ladder's mantissas (×100): rung `i` is `R10[i % 10] × 10^(i / 10) / 100` zat an ETH.
pub const R10: [u128; 10] = [100, 125, 160, 200, 250, 315, 400, 500, 630, 800];
/// `_FEE_CAP_M0_BPS`: the cap's multiplier.
pub const FEE_CAP_M0_BPS: u128 = 13_000;
/// The headroom a signer puts on `maxFee` over today's cost (k = 1.25, DECISIONS 2026-11-26).
pub const MAX_FEE_HEADROOM_BPS: u16 = 2_500;

/// Gas an executor spends per action, with headroom (the worker's figures, `contracts/README.md`
/// gas tables). A reserve intent's executor also claims and finalizes; a fallback claim's
/// executor also finalizes.
pub mod gas {
    pub const OPEN: u64 = 300_000;
    pub const WITHDRAW: u64 = 120_000;
    pub const RESERVE: u64 = 240_000;
    pub const CLAIM: u64 = 300_000;
    pub const FINALIZE: u64 = 300_000;
    /// What a reserve intent's `maxFee` pays for: the reservation, the claim and the finalize.
    pub const RESERVE_ALL: u64 = RESERVE + CLAIM + FINALIZE;
    /// What a claim intent's `maxFee` pays for: the claim and the finalize.
    pub const CLAIM_ALL: u64 = CLAIM + FINALIZE;
}

/// Rung `r`'s rate, in hundredths of a zat an ETH (exact; rungs past 76 saturate).
pub fn rung_rate100(r: u8) -> u128 {
    R10[(r % 10) as usize].saturating_mul(10u128.saturating_pow((r / 10) as u32))
}

/// The rung to sign for a price of `zat_per_eth`: the lowest rung at or above it.
pub fn rung_for(zat_per_eth: u128) -> u8 {
    let want = zat_per_eth.saturating_mul(100);
    (0..=u8::MAX).find(|&r| rung_rate100(r) >= want).unwrap_or(u8::MAX)
}

/// The escrow's `feeCapFor(gas, price, rung)` with the cap on, in zat:
/// `ceil(gas × price × rate × m0 / ((1 − share) × 10^18 × 100))`. `price_wei` is already
/// `min(gasPrice, basefee + tip)`.
pub fn fee_cap(gas: u64, price_wei: u128, rung: u8, share_bps: u16) -> U256 {
    let num = U256::from(gas) * U256::from(price_wei) * U256::from(rung_rate100(rung)) * U256::from(FEE_CAP_M0_BPS);
    let den = U256::from(10_000u128 - share_bps.min(9_999) as u128) * U256::from(10u128.pow(18)) * U256::from(100u8);
    num.div_ceil(den)
}

/// What the executor keeps of `fee`: the escrow routes `floor(fee × share / 10⁴)` to the protocol.
pub fn net_of_share(fee: u128, share_bps: u16) -> u128 {
    fee - fee * share_bps as u128 / 10_000
}

/// `gas × wei_per_gas` in zat at `zat_per_eth`, rounded up.
pub fn cost_zat(gas: u64, wei_per_gas: u128, zat_per_eth: u128) -> u128 {
    let wei = U256::from(gas) * U256::from(wei_per_gas);
    (wei * U256::from(zat_per_eth)).div_ceil(U256::from(10u128.pow(18))).saturating_to()
}

/// An executor's price: its ETH price, its margin over cost and its floor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeModel {
    /// zatoshi per ETH (1 ZEC = 10^8 zat).
    pub zat_per_eth: u128,
    pub margin_bps: u16,
    pub min_fee: u128,
}

impl FeeModel {
    /// The worker's defaults: 100 ZEC an ETH, a 20% margin, no floor.
    pub const DEFAULT: FeeModel = FeeModel { zat_per_eth: 100 * 100_000_000, margin_bps: 2_000, min_fee: 0 };

    /// The least fee (zat) whose net of the protocol's share covers cost plus margin, for `gas`
    /// at `wei_per_gas`.
    pub fn want(&self, gas: u64, wei_per_gas: u128, share_bps: u16) -> u128 {
        let cost = cost_zat(gas, wei_per_gas, self.zat_per_eth);
        let want_net = (cost * (10_000 + self.margin_bps as u128)).div_ceil(10_000).max(self.min_fee);
        let keep = 10_000 - share_bps.min(9_999) as u128;
        let mut fee = (want_net * 10_000).div_ceil(keep);
        while fee > 0 && net_of_share(fee - 1, share_bps) >= want_net {
            fee -= 1;
        }
        while net_of_share(fee, share_bps) < want_net {
            fee += 1;
        }
        fee
    }

    /// The rung this model's price signs.
    pub fn rung(&self) -> u8 {
        rung_for(self.zat_per_eth)
    }
}

/// The `maxFee` (zat) to sign for an action of `gas` at today's `wei_per_gas`: the executor's
/// want under `model`, plus `headroom_bps` for price moves (use [`MAX_FEE_HEADROOM_BPS`]).
/// `cap` bounds it: for a reserve or claim intent the escrow refuses a fee above the fill's
/// payout (pass the payout less any integrator fee), for an open or withdraw pass what the
/// visitor will pay at most. Returns `None` when even the want is above `cap`: no executor
/// would take the intent, so the client should say so instead of signing it.
pub fn suggest_max_fee(model: &FeeModel, gas: u64, wei_per_gas: u128, share_bps: u16, headroom_bps: u16, cap: u128) -> Option<u128> {
    let want = model.want(gas, wei_per_gas, share_bps);
    if want > cap {
        return None;
    }
    Some((want * (10_000 + headroom_bps as u128)).div_ceil(10_000).min(cap))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ladder() {
        assert_eq!(rung_rate100(0), 100);
        assert_eq!(rung_rate100(9), 800);
        assert_eq!(rung_rate100(10), 1_000);
        // 100 ZEC an ETH = 1e10 zat: 1e12 hundredths, rung 100 (R10[0] x 10^10)
        assert_eq!(rung_for(10_000_000_000), 100);
        assert_eq!(rung_for(10_000_000_001), 101);
        assert_eq!(rung_for(0), 0);
        assert_eq!(rung_for(u128::MAX), u8::MAX);
        for r in 0..120u8 {
            assert!(rung_rate100(r) < rung_rate100(r + 1), "the ladder rises at {r}");
            if rung_rate100(r) % 100 == 0 {
                assert_eq!(rung_for(rung_rate100(r) / 100), r, "a price on rung {r} signs rung {r}");
            }
        }
    }

    #[test]
    fn the_want_is_the_least_fee_that_nets_cost_and_margin() {
        let m = FeeModel::DEFAULT;
        for (gas, price, share) in [(300_000u64, 1_000_000_000u128, 1_500u16), (120_000, 7, 0), (840_000, 3_000_000_000, 3_000), (1, 1, 9_999)] {
            let fee = m.want(gas, price, share);
            let want_net = (cost_zat(gas, price, m.zat_per_eth) * 12_000).div_ceil(10_000);
            assert!(net_of_share(fee, share) >= want_net);
            assert!(fee == 0 || net_of_share(fee - 1, share) < want_net);
        }
        // 300k gas at 1 gwei = 3e14 wei = 3e-4 ETH; at 100 ZEC an ETH that is 3e6 zat; +20% = 3.6e6,
        // and fee - floor(fee x 0.15) >= 3.6e6 first at 4,235,295.
        assert_eq!(m.want(300_000, 1_000_000_000, 1_500), 4_235_293);
        assert_eq!(suggest_max_fee(&m, 300_000, 1_000_000_000, 1_500, MAX_FEE_HEADROOM_BPS, u128::MAX), Some(5_294_117));
        assert_eq!(suggest_max_fee(&m, 300_000, 1_000_000_000, 1_500, MAX_FEE_HEADROOM_BPS, 5_000_000), Some(5_000_000));
        assert_eq!(suggest_max_fee(&m, 300_000, 1_000_000_000, 1_500, MAX_FEE_HEADROOM_BPS, 4_000_000), None);
    }

    #[test]
    fn the_cap_rounds_up() {
        // 100,000 gas at 1 gwei, rung 100 (1e10 zat an ETH), no share: 1e14 wei x 1e10 x 1.3 / 1e18 = 1.3e6
        assert_eq!(fee_cap(100_000, 1_000_000_000, 100, 0), U256::from(1_300_000u64));
        assert_eq!(fee_cap(1, 1, 0, 0), U256::from(1u8));
        assert_eq!(fee_cap(0, 1, 0, 0), U256::ZERO);
    }
}
