//! The escrow's order and intent types (`contracts/src/P00rtalEscrowBase.sol`), as plain data,
//! and the rules the contract checks on them. A client checks before it signs, so a visitor is
//! told why at once instead of by a revert.

use crate::error::{Error, Result, invalid};
use alloy_primitives::{Address, B256, U256};

/// `Order.direction` 0: the locker locks zZEC and wants shielded ZEC (a visitor's **exit**).
pub const DIRECTION_EXIT: u8 = 0;
/// `Order.direction` 1: the locker is an LP offering zZEC; a visitor **enters** by reserving a
/// fill of it and paying shielded ZEC.
pub const DIRECTION_ENTRY: u8 = 1;
/// `_MAX_FILLS_PER_ORDER`: an order's receiver tree has 256 one-time receivers.
pub const MAX_FILLS_PER_ORDER: u64 = 256;
/// `_MAX_INTEGRATOR_BPS`.
pub const MAX_INTEGRATOR_BPS: u16 = 50;
/// A fill's lane: 0 transparent (Lane T), 1 shielded (Lane P).
pub const LANE_T: u8 = 0;
pub const LANE_P: u8 = 1;

/// An offer of zZEC against ZEC. Its id is its EIP-712 hash in the escrow's domain
/// ([`crate::eip712::Deployment::order_id`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Order {
    pub direction: u8,
    pub locker: Address,
    /// Zero for an open offer, or the one address that may fill it.
    pub taker: Address,
    /// zZEC base units (1 = 1 zatoshi).
    pub amount: U256,
    pub min_fill: U256,
    /// Root of the order's 256 one-time receivers. Never reused across orders.
    pub recv_root: B256,
    /// Unix seconds.
    pub expiry: u64,
    pub nonce: U256,
    pub agent: Address,
}

impl Order {
    /// The contract's `BadOrder` rules that need no chain state (`_open`), at time `now` for the
    /// escrow at `escrow`.
    pub fn validate(&self, now: u64, escrow: Address) -> Result<()> {
        if self.direction > 1 {
            return invalid("direction", "0 (exit) or 1 (entry)");
        }
        if self.amount.is_zero() {
            return invalid("amount", "zero");
        }
        if self.min_fill.is_zero() || self.min_fill > self.amount || self.min_fill > U256::from(u64::MAX) {
            return invalid("minFill", "between 1 and the amount, below 2^64");
        }
        // min_fill < 2^64, so the product cannot overflow.
        if self.min_fill * U256::from(MAX_FILLS_PER_ORDER) < self.amount {
            return invalid("minFill", "256 fills of it must cover the amount");
        }
        if self.recv_root.is_zero() {
            return invalid("recvRoot", "zero");
        }
        if self.expiry <= now {
            return Err(Error::Expired);
        }
        if self.taker == escrow {
            return invalid("taker", "the escrow itself");
        }
        Ok(())
    }
}

/// A premium that moves linearly from `start_bps` to `end_bps` over `duration` seconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PremiumSchedule {
    pub start_bps: u16,
    pub end_bps: u16,
    pub duration: u32,
}

impl PremiumSchedule {
    /// A fixed premium (no ramp).
    pub fn fixed(bps: u16) -> Self {
        Self { start_bps: bps, end_bps: bps, duration: 0 }
    }

    /// `BadPremium`: both ends at most the escrow's `maxPremiumBps` (read from the chain by the
    /// caller), and no ramp of zero length.
    pub fn validate(&self, max_premium_bps: u16) -> Result<()> {
        if self.start_bps > max_premium_bps || self.end_bps > max_premium_bps {
            return invalid("premium", "above the escrow's maximum");
        }
        if self.duration == 0 && self.start_bps != self.end_bps {
            return invalid("premium", "a ramp needs a duration");
        }
        Ok(())
    }
}

/// The envelope every gasless intent ends with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Intent {
    /// The most the executor may take, in zZEC base units.
    pub max_fee: U256,
    /// Zero: any executor may submit.
    pub executor: Address,
    /// A bit of the signer's nonce bitmap ([`crate::nonce`]). Used once.
    pub nonce: U256,
    /// Unix seconds; the contract refuses the intent after it.
    pub deadline: U256,
    /// Rotation start (0: none).
    pub open_after: u64,
    pub integrator: Address,
    pub integrator_bps: u16,
    /// The signer's price of 1 ETH in zatoshi, as a rung of the R10 ladder (the L1 fee cap).
    pub eth_zat_rung: u8,
}

impl Intent {
    /// No rotation, no integrator.
    pub fn simple(max_fee: U256, executor: Address, nonce: U256, deadline: u64, eth_zat_rung: u8) -> Self {
        Self { max_fee, executor, nonce, deadline: U256::from(deadline), open_after: 0, integrator: Address::ZERO, integrator_bps: 0, eth_zat_rung }
    }

    /// The contract's checks on the envelope itself: the integrator fee and the deadline at `now`.
    pub fn validate(&self, now: u64) -> Result<()> {
        if self.integrator_bps > MAX_INTEGRATOR_BPS {
            return invalid("integratorBps", "above 50 bps");
        }
        if self.integrator.is_zero() && self.integrator_bps != 0 {
            return invalid("integratorBps", "a fee needs an integrator");
        }
        if U256::from(now) > self.deadline {
            return Err(Error::Expired);
        }
        Ok(())
    }
}

/// `reserveWithSig`: the beneficiary asks a sponsor to reserve a fill for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReserveIntent {
    pub order_id: B256,
    pub amount: U256,
    pub beneficiary: Address,
    pub premium_bps: u16,
}

/// `withdrawZzecWithSig`: move the owner's escrow credit to `to`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WithdrawIntent {
    pub owner: Address,
    pub to: Address,
    pub amount: U256,
}

/// `claimWithSig`: the beneficiary's fallback claim. `data_hash` is the keccak of the claim data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimIntent {
    pub fill_id: U256,
    pub checkpoint_id: u64,
    pub lane: u8,
    pub payment_tag: B256,
    pub data_hash: B256,
}

/// `front`: the payout holder offers its fill's payout to a fronter for at least `min_out` now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrontAuth {
    pub fill_id: U256,
    /// Zero: any fronter.
    pub fronter: Address,
    pub asset: Address,
    pub min_out: U256,
    pub nonce: U256,
    pub deadline: U256,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn order() -> Order {
        Order { direction: DIRECTION_EXIT, locker: Address::repeat_byte(1), taker: Address::ZERO, amount: U256::from(10_000_000u64), min_fill: U256::from(2_500_000u64), recv_root: B256::repeat_byte(4), expiry: 2_000, nonce: U256::from(9), agent: Address::ZERO }
    }

    #[test]
    fn order_rules_follow_the_contract() {
        let e = Address::repeat_byte(0xe5);
        order().validate(1_999, e).unwrap();
        assert_eq!(order().validate(2_000, e), Err(Error::Expired), "expiry must be after now");
        let bad = |f: fn(&mut Order)| {
            let mut o = order();
            f(&mut o);
            o.validate(1_000, Address::repeat_byte(0xe5))
        };
        assert!(bad(|o| o.direction = 2).is_err());
        assert!(bad(|o| o.amount = U256::ZERO).is_err());
        assert!(bad(|o| o.min_fill = U256::ZERO).is_err());
        assert!(bad(|o| o.min_fill = o.amount + U256::from(1)).is_err());
        assert!(bad(|o| o.recv_root = B256::ZERO).is_err());
        assert!(bad(|o| o.taker = Address::repeat_byte(0xe5)).is_err());
        // 256 fills of minFill must cover the amount: 39,062 x 256 < 10,000,000 <= 39,063 x 256
        assert!(bad(|o| o.min_fill = U256::from(39_062u64)).is_err());
        assert!(bad(|o| o.min_fill = U256::from(39_063u64)).is_ok());
        // minFill is a uint64 in the order's state
        assert!(bad(|o| {
            o.amount = U256::MAX;
            o.min_fill = U256::from(u64::MAX) + U256::from(1);
        })
        .is_err());
    }

    #[test]
    fn premium_and_intent_rules() {
        PremiumSchedule::fixed(300).validate(300).unwrap();
        assert!(PremiumSchedule::fixed(301).validate(300).is_err());
        assert!(PremiumSchedule { start_bps: 100, end_bps: 50, duration: 0 }.validate(300).is_err());
        PremiumSchedule { start_bps: 100, end_bps: 50, duration: 60 }.validate(300).unwrap();

        let mut i = Intent::simple(U256::from(5), Address::ZERO, U256::from(1), 1_000, 99);
        i.validate(1_000).unwrap();
        assert_eq!(i.validate(1_001), Err(Error::Expired));
        i.integrator_bps = 1;
        assert!(i.validate(0).is_err(), "a fee with no integrator");
        i.integrator = Address::repeat_byte(3);
        i.integrator_bps = MAX_INTEGRATOR_BPS;
        i.validate(0).unwrap();
        i.integrator_bps = MAX_INTEGRATOR_BPS + 1;
        assert!(i.validate(0).is_err());
    }
}
