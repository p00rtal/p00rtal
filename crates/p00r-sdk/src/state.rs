//! Reading the chain's answers: the escrow's order and fill state, its events, and the plain
//! word answers of the views in [`crate::calldata::view`]. The caller fetches the bytes
//! (`eth_call`, `eth_getLogs`, a receipt's logs); the SDK only decodes them.
//!
//! Decoding never trusts the source: a malformed answer is an error, never a guess, and a log
//! with a topic the SDK does not know is `Ok(None)`, so a caller can feed it every log of the
//! escrow's address.

use crate::abi::{IEscrow, IToken};
use crate::calldata::sdk_order;
use crate::error::{Error, Result, malformed};
use crate::order::Order;
use alloc::vec::Vec;
use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_sol_types::{SolCall, SolEvent};

/// `FillStatus` in the contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FillStatus {
    None,
    /// Waiting for its claim, or a claim is pending.
    Reserved,
    Settled,
    /// Expired, slashed, voided or released unserved: the zZEC went back to the offer or locker.
    Released,
}

/// `ClaimStatus` in the contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimStatus {
    None,
    Pending,
    Challenged,
    Proven,
}

impl FillStatus {
    fn from_u8(v: u8) -> Result<Self> {
        Ok(match v {
            0 => Self::None,
            1 => Self::Reserved,
            2 => Self::Settled,
            3 => Self::Released,
            _ => return malformed("status", "not a FillStatus"),
        })
    }
}

impl ClaimStatus {
    fn from_u8(v: u8) -> Result<Self> {
        Ok(match v {
            0 => Self::None,
            1 => Self::Pending,
            2 => Self::Challenged,
            3 => Self::Proven,
            _ => return malformed("claimStatus", "not a ClaimStatus"),
        })
    }
}

/// `getOrder(id)`: an order as the escrow holds it. A never-opened id has `locker` zero.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderState {
    pub locker: Address,
    pub taker: Address,
    pub expiry: u64,
    pub cancelled: bool,
    /// Receivers handed out so far (the next fill's leaf). 256 means full.
    pub next_leaf: u16,
    pub direction: u8,
    pub agent: Address,
    pub min_fill: u64,
    /// Unreserved zZEC still in the offer.
    pub available: U256,
    pub recv_root: B256,
}

/// Where an order stands at time `now`, for a visitor's screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderPhase {
    /// No such order.
    Unknown,
    /// Open to new fills.
    Open,
    /// Cancelled by its locker.
    Cancelled,
    /// Past its expiry: no new fills.
    Expired,
    /// Every receiver used, or nothing left to fill.
    Exhausted,
}

impl OrderState {
    pub fn phase(&self, now: u64) -> OrderPhase {
        if self.locker.is_zero() {
            OrderPhase::Unknown
        } else if self.cancelled {
            OrderPhase::Cancelled
        } else if now > self.expiry {
            OrderPhase::Expired
        } else if self.next_leaf as u64 >= crate::order::MAX_FILLS_PER_ORDER || self.available.is_zero() {
            OrderPhase::Exhausted
        } else {
            OrderPhase::Open
        }
    }
}

/// `getFill(fillId)`. A never-reserved id has status [`FillStatus::None`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FillState {
    pub order_id: B256,
    pub amount: U256,
    /// Posts the bonds and claims (the sponsor of a `reserveWithSig`).
    pub filler: Address,
    pub reserve_tip: u32,
    /// The Zcash height the payment must be mined by.
    pub h_pay: u32,
    pub h_proof: u32,
    /// Receives the zZEC (unless fronted: see `payoutHolder`).
    pub beneficiary: Address,
    pub backstop: u64,
    /// The fill's receiver in the order's tree.
    pub leaf_index: u16,
    pub status: FillStatus,
    pub claim_status: ClaimStatus,
    pub lane: u8,
    pub checkpoint_id: u64,
    pub posted_at: u64,
    pub challenged_at: u64,
    pub challenger: Address,
    pub challenger_committed: bool,
    pub leaf_sent: bool,
    pub payment_tag: B256,
    pub data_hash: B256,
}

/// Decodes the answer to [`crate::calldata::view::get_order`].
pub fn decode_order(ret: &[u8]) -> Result<OrderState> {
    let o = IEscrow::getOrderCall::abi_decode_returns_validate(ret).map_err(|_| Error::Malformed { field: "getOrder", why: "not an OrderState" })?;
    Ok(OrderState { locker: o.locker, taker: o.taker, expiry: o.expiry, cancelled: o.cancelled, next_leaf: o.nextLeaf, direction: o.direction, agent: o.agent, min_fill: o.minFill, available: o.available, recv_root: o.recvRoot })
}

/// Decodes the answer to [`crate::calldata::view::get_fill`].
pub fn decode_fill(ret: &[u8]) -> Result<FillState> {
    let f = IEscrow::getFillCall::abi_decode_returns_validate(ret).map_err(|_| Error::Malformed { field: "getFill", why: "not a Fill" })?;
    Ok(FillState {
        order_id: f.orderId,
        amount: f.amount,
        filler: f.filler,
        reserve_tip: f.reserveTip,
        h_pay: f.hPay,
        h_proof: f.hProof,
        beneficiary: f.beneficiary,
        backstop: f.backstop,
        leaf_index: f.leafIndex,
        status: FillStatus::from_u8(f.status)?,
        claim_status: ClaimStatus::from_u8(f.claimStatus)?,
        lane: f.lane,
        checkpoint_id: f.checkpointId,
        posted_at: f.postedAt,
        challenged_at: f.challengedAt,
        challenger: f.challenger,
        challenger_committed: f.challengerCommitted,
        leaf_sent: f.leafSent,
        payment_tag: f.paymentTag,
        data_hash: f.dataHash,
    })
}

/// One 32-byte word as a `uint256` (`nonceBitmap`, `zzecCredit`, `balanceOf`, `nonces`, …).
pub fn decode_u256(ret: &[u8]) -> Result<U256> {
    let w: [u8; 32] = ret.try_into().map_err(|_| Error::Malformed { field: "answer", why: "not one 32-byte word" })?;
    Ok(U256::from_be_bytes(w))
}

/// One word as a `bytes32` (`domainSeparator`, `orderId`, `frontDigest`, `fillBinding`, …).
pub fn decode_b256(ret: &[u8]) -> Result<B256> {
    let w: [u8; 32] = ret.try_into().map_err(|_| Error::Malformed { field: "answer", why: "not one 32-byte word" })?;
    Ok(B256::from(w))
}

/// One word as an `address` (the upper 12 bytes must be zero).
pub fn decode_address(ret: &[u8]) -> Result<Address> {
    let w = decode_b256(ret)?;
    if w[..12].iter().any(|b| *b != 0) {
        return malformed("answer", "not an address");
    }
    Ok(Address::from_slice(&w[12..]))
}

/// One word as a small unsigned integer of at most `bits` bits (`maxPremiumBps`, `tipHeight`, …).
pub fn decode_small(ret: &[u8], bits: usize) -> Result<u64> {
    let v = decode_u256(ret)?;
    if v.bit_len() > bits.min(64) {
        return malformed("answer", "out of range");
    }
    Ok(v.to::<u64>())
}

/// The escrow's and the token's events, decoded. Only the fields a client acts on are kept;
/// [`crate::abi`] has the full event types.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    OrderOpened { order_id: B256, order: Order },
    OrderCancelled { order_id: B256, returned: U256 },
    OrderPremium { order_id: B256, start_bps: u16, end_bps: u16, duration: u32, locker_pays: bool },
    FillReserved { fill_id: U256, order_id: B256, filler: Address, beneficiary: Address, amount: U256, leaf_index: u16, h_pay: u32, h_proof: u32 },
    LeafSent { fill_id: U256 },
    ReleasedUnserved { fill_id: U256, by: Address },
    ClaimPosted { fill_id: U256, checkpoint_id: u64, lane: u8, payment_tag: B256, data: Bytes },
    ClaimChallenged { fill_id: U256, challenger: Address },
    ClaimProven { fill_id: U256, responder: Address },
    ClaimSlashed { fill_id: U256, challenger: Address },
    ClaimVoided { fill_id: U256, settled_fill: U256 },
    ClaimDropped { fill_id: U256, checkpoint_id: u64 },
    FillSettled { fill_id: U256, to_holder: U256 },
    FillReleased { fill_id: U256, slashed: bool },
    FillFronted { fill_id: U256, fronter: Address },
    FallbackClaimed { fill_id: U256, executor: Address },
    IntentExecuted { signer: Address, executor: Address, nonce: U256, fee: U256 },
    NoncesInvalidated { owner: Address, word_pos: U256, mask: U256 },
    Withdrawn { from: Address, to: Address, eth: U256, zzec: U256 },
    /// Token: `Transfer`.
    Transfer { from: Address, to: Address, value: U256 },
    /// Token: `Approval`.
    Approval { owner: Address, spender: Address, value: U256 },
}

/// The topics [`decode_log`] knows: the escrow's (for an `eth_getLogs` filter on its address)
/// and the token's two.
pub fn escrow_topics() -> Vec<B256> {
    alloc::vec![
        IEscrow::OrderOpened::SIGNATURE_HASH,
        IEscrow::OrderCancelled::SIGNATURE_HASH,
        IEscrow::OrderPremium::SIGNATURE_HASH,
        IEscrow::FillReserved::SIGNATURE_HASH,
        IEscrow::LeafSent::SIGNATURE_HASH,
        IEscrow::ReleasedUnserved::SIGNATURE_HASH,
        IEscrow::ClaimPosted::SIGNATURE_HASH,
        IEscrow::ClaimChallenged::SIGNATURE_HASH,
        IEscrow::ClaimProven::SIGNATURE_HASH,
        IEscrow::ClaimSlashed::SIGNATURE_HASH,
        IEscrow::ClaimVoided::SIGNATURE_HASH,
        IEscrow::ClaimDropped::SIGNATURE_HASH,
        IEscrow::FillSettled::SIGNATURE_HASH,
        IEscrow::FillReleased::SIGNATURE_HASH,
        IEscrow::FillFronted::SIGNATURE_HASH,
        IEscrow::FallbackClaimed::SIGNATURE_HASH,
        IEscrow::IntentExecuted::SIGNATURE_HASH,
        IEscrow::NoncesInvalidated::SIGNATURE_HASH,
        IEscrow::Withdrawn::SIGNATURE_HASH,
    ]
}

/// Decodes one log (its topics and data). `Ok(None)`: a topic the SDK does not decode. `Err`: a
/// known topic whose log does not decode (a lying or broken source).
pub fn decode_log(topics: &[B256], data: &[u8]) -> Result<Option<Event>> {
    let Some(t0) = topics.first() else { return Ok(None) };
    macro_rules! dec {
        ($ev:ty) => {
            <$ev>::decode_raw_log_validate(topics.iter().copied(), data).map_err(|_| Error::Malformed { field: "log", why: "does not decode as its event" })?
        };
    }
    let t = *t0;
    Ok(Some(if t == IEscrow::OrderOpened::SIGNATURE_HASH {
        let e = dec!(IEscrow::OrderOpened);
        Event::OrderOpened { order_id: e.orderId, order: sdk_order(&e.order) }
    } else if t == IEscrow::OrderCancelled::SIGNATURE_HASH {
        let e = dec!(IEscrow::OrderCancelled);
        Event::OrderCancelled { order_id: e.orderId, returned: e.returned }
    } else if t == IEscrow::OrderPremium::SIGNATURE_HASH {
        let e = dec!(IEscrow::OrderPremium);
        Event::OrderPremium { order_id: e.orderId, start_bps: e.startBps, end_bps: e.endBps, duration: e.duration, locker_pays: e.lockerPays }
    } else if t == IEscrow::FillReserved::SIGNATURE_HASH {
        let e = dec!(IEscrow::FillReserved);
        Event::FillReserved { fill_id: e.fillId, order_id: e.orderId, filler: e.filler, beneficiary: e.beneficiary, amount: e.amount, leaf_index: e.leafIndex, h_pay: e.hPay, h_proof: e.hProof }
    } else if t == IEscrow::LeafSent::SIGNATURE_HASH {
        Event::LeafSent { fill_id: dec!(IEscrow::LeafSent).fillId }
    } else if t == IEscrow::ReleasedUnserved::SIGNATURE_HASH {
        let e = dec!(IEscrow::ReleasedUnserved);
        Event::ReleasedUnserved { fill_id: e.fillId, by: e.by }
    } else if t == IEscrow::ClaimPosted::SIGNATURE_HASH {
        let e = dec!(IEscrow::ClaimPosted);
        Event::ClaimPosted { fill_id: e.fillId, checkpoint_id: e.checkpointId, lane: e.lane, payment_tag: e.paymentTag, data: e.data }
    } else if t == IEscrow::ClaimChallenged::SIGNATURE_HASH {
        let e = dec!(IEscrow::ClaimChallenged);
        Event::ClaimChallenged { fill_id: e.fillId, challenger: e.challenger }
    } else if t == IEscrow::ClaimProven::SIGNATURE_HASH {
        let e = dec!(IEscrow::ClaimProven);
        Event::ClaimProven { fill_id: e.fillId, responder: e.responder }
    } else if t == IEscrow::ClaimSlashed::SIGNATURE_HASH {
        let e = dec!(IEscrow::ClaimSlashed);
        Event::ClaimSlashed { fill_id: e.fillId, challenger: e.challenger }
    } else if t == IEscrow::ClaimVoided::SIGNATURE_HASH {
        let e = dec!(IEscrow::ClaimVoided);
        Event::ClaimVoided { fill_id: e.fillId, settled_fill: e.settledFill }
    } else if t == IEscrow::ClaimDropped::SIGNATURE_HASH {
        let e = dec!(IEscrow::ClaimDropped);
        Event::ClaimDropped { fill_id: e.fillId, checkpoint_id: e.checkpointId }
    } else if t == IEscrow::FillSettled::SIGNATURE_HASH {
        let e = dec!(IEscrow::FillSettled);
        Event::FillSettled { fill_id: e.fillId, to_holder: e.toBeneficiary }
    } else if t == IEscrow::FillReleased::SIGNATURE_HASH {
        let e = dec!(IEscrow::FillReleased);
        Event::FillReleased { fill_id: e.fillId, slashed: e.slashed }
    } else if t == IEscrow::FillFronted::SIGNATURE_HASH {
        let e = dec!(IEscrow::FillFronted);
        Event::FillFronted { fill_id: e.fillId, fronter: e.fronter }
    } else if t == IEscrow::FallbackClaimed::SIGNATURE_HASH {
        let e = dec!(IEscrow::FallbackClaimed);
        Event::FallbackClaimed { fill_id: e.fillId, executor: e.executor }
    } else if t == IEscrow::IntentExecuted::SIGNATURE_HASH {
        let e = dec!(IEscrow::IntentExecuted);
        Event::IntentExecuted { signer: e.signer, executor: e.executor, nonce: e.nonce, fee: e.fee }
    } else if t == IEscrow::NoncesInvalidated::SIGNATURE_HASH {
        let e = dec!(IEscrow::NoncesInvalidated);
        Event::NoncesInvalidated { owner: e.owner, word_pos: e.wordPos, mask: e.mask }
    } else if t == IEscrow::Withdrawn::SIGNATURE_HASH {
        let e = dec!(IEscrow::Withdrawn);
        Event::Withdrawn { from: e.from, to: e.to, eth: e.eth, zzec: e.zzec }
    } else if t == IToken::Transfer::SIGNATURE_HASH {
        let e = dec!(IToken::Transfer);
        Event::Transfer { from: e.from, to: e.to, value: e.value }
    } else if t == IToken::Approval::SIGNATURE_HASH {
        let e = dec!(IToken::Approval);
        Event::Approval { owner: e.owner, spender: e.spender, value: e.value }
    } else {
        return Ok(None);
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_decode_strictly() {
        let mut w = [0u8; 32];
        w[31] = 7;
        assert_eq!(decode_u256(&w).unwrap(), U256::from(7));
        assert_eq!(decode_small(&w, 16).unwrap(), 7);
        assert!(decode_u256(&w[1..]).is_err());
        w[0] = 1;
        assert!(decode_small(&w, 64).is_err());
        assert!(decode_address(&w).is_err());
    }

    #[test]
    fn a_bad_status_is_refused() {
        // `Fill` is 20 static words; `status` is the 10th, `claimStatus` the 11th.
        let mut f = alloc::vec![0u8; 20 * 32];
        f[9 * 32 + 31] = 4;
        assert!(decode_fill(&f).is_err());
        f[9 * 32 + 31] = 2;
        f[10 * 32 + 31] = 3;
        assert!(decode_fill(&f[..19 * 32]).is_err(), "short");
        let d = decode_fill(&f).unwrap();
        assert_eq!((d.status, d.claim_status), (FillStatus::Settled, ClaimStatus::Proven));
    }

    #[test]
    fn unknown_topics_are_none_and_bad_logs_are_errors() {
        assert_eq!(decode_log(&[B256::repeat_byte(1)], &[]).unwrap(), None);
        assert_eq!(decode_log(&[], &[]).unwrap(), None);
        // a FillSettled log with no indexed fill id
        assert!(decode_log(&[IEscrow::FillSettled::SIGNATURE_HASH], &[0u8; 32]).is_err());
        let fill = B256::from(U256::from(9).to_be_bytes::<32>());
        let e = decode_log(&[IEscrow::FillSettled::SIGNATURE_HASH, fill], &U256::from(5).to_be_bytes::<32>()).unwrap();
        assert_eq!(e, Some(Event::FillSettled { fill_id: U256::from(9), to_holder: U256::from(5) }));
    }

    #[test]
    fn phases() {
        let mut o = OrderState { locker: Address::repeat_byte(1), taker: Address::ZERO, expiry: 100, cancelled: false, next_leaf: 0, direction: 0, agent: Address::ZERO, min_fill: 1, available: U256::from(5), recv_root: B256::repeat_byte(2) };
        assert_eq!(o.phase(100), OrderPhase::Open);
        assert_eq!(o.phase(101), OrderPhase::Expired);
        o.next_leaf = 256;
        assert_eq!(o.phase(0), OrderPhase::Exhausted);
        o.cancelled = true;
        assert_eq!(o.phase(0), OrderPhase::Cancelled);
        o.locker = Address::ZERO;
        assert_eq!(o.phase(0), OrderPhase::Unknown);
    }
}
