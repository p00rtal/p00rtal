//! Calldata for every call a visitor's client sends or hands to an executor. The caller's
//! transport puts it in a transaction (`to` is the escrow, the token or the registry, as each
//! function says) or in an `eth_call`; the SDK sends nothing.
//!
//! | Who sends | Calls |
//! |---|---|
//! | the visitor, paying gas | [`approve`], [`open`], [`open_with_premium`], [`cancel`], [`reclaim_expired`], [`withdraw_zzec`], [`withdraw_eth`], [`invalidate_nonces`] |
//! | anyone, for the visitor (no ETH needed by the visitor) | [`permit`], [`register`], [`submit`] (an envelope's `openWithSig`, `reserveWithSig`, `withdrawZzecWithSig` or `claimWithSig`), [`front`], [`release_unserved`] |
//! | a filler or LP | [`reserve`], [`reserve_for`], [`claim`], [`finalize_claim`], [`mark_leaf_sent`] |
//!
//! Reads (`eth_call` to the escrow, the token or the light client) are in [`view`], with their
//! decoders in [`crate::state`].

use crate::abi::{IEscrow, IRegistry, IToken};
use crate::eip712::Permit;
use crate::envelope::{Action, Envelope};
use crate::error::{Result, invalid};
use crate::key::Signature;
use crate::order::{ClaimIntent, FrontAuth, Intent, Order, PremiumSchedule, ReserveIntent, WithdrawIntent};
use crate::registry::Registration;
use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_sol_types::SolCall;

fn enc<C: SolCall>(c: C) -> Bytes {
    Bytes::from(c.abi_encode())
}

pub(crate) fn sol_order(o: &Order) -> IEscrow::Order {
    IEscrow::Order { direction: o.direction, locker: o.locker, taker: o.taker, amount: o.amount, minFill: o.min_fill, recvRoot: o.recv_root, expiry: o.expiry, nonce: o.nonce, agent: o.agent }
}

pub(crate) fn sdk_order(o: &IEscrow::Order) -> Order {
    Order { direction: o.direction, locker: o.locker, taker: o.taker, amount: o.amount, min_fill: o.minFill, recv_root: o.recvRoot, expiry: o.expiry, nonce: o.nonce, agent: o.agent }
}

fn sol_premium(p: &PremiumSchedule) -> IEscrow::PremiumSchedule {
    IEscrow::PremiumSchedule { startBps: p.start_bps, endBps: p.end_bps, duration: p.duration }
}

fn sol_intent(i: &Intent) -> IEscrow::Intent {
    IEscrow::Intent { maxFee: i.max_fee, executor: i.executor, nonce: i.nonce, deadline: i.deadline, openAfter: i.open_after, integrator: i.integrator, integratorBps: i.integrator_bps, ethZatRung: i.eth_zat_rung }
}

fn sol_reserve(r: &ReserveIntent) -> IEscrow::ReserveIntent {
    IEscrow::ReserveIntent { orderId: r.order_id, amount: r.amount, beneficiary: r.beneficiary, premiumBps: r.premium_bps }
}

fn sol_withdraw(w: &WithdrawIntent) -> IEscrow::WithdrawIntent {
    IEscrow::WithdrawIntent { owner: w.owner, to: w.to, amount: w.amount }
}

fn sol_claim(c: &ClaimIntent) -> IEscrow::ClaimIntent {
    IEscrow::ClaimIntent { fillId: c.fill_id, checkpointId: c.checkpoint_id, lane: c.lane, paymentTag: c.payment_tag, dataHash: c.data_hash }
}

fn sol_front(a: &FrontAuth) -> IEscrow::FrontAuth {
    IEscrow::FrontAuth { fillId: a.fill_id, fronter: a.fronter, asset: a.asset, minOut: a.min_out, nonce: a.nonce, deadline: a.deadline }
}

fn sig_bytes(s: &Signature) -> Bytes {
    Bytes::copy_from_slice(s.as_bytes())
}

// ------------------------------------------------------------------ the token (to: the token)

/// `approve(spender, value)`.
pub fn approve(spender: Address, value: U256) -> Bytes {
    enc(IToken::approveCall { spender, value })
}

/// `transfer(to, value)`.
pub fn transfer(to: Address, value: U256) -> Bytes {
    enc(IToken::transferCall { to, value })
}

/// `permit(owner, spender, value, deadline, v, r, s)` with the owner's signature over
/// [`crate::eip712::Token::permit_digest`]. Anyone may send it.
pub fn permit(p: &Permit, sig: &Signature) -> Bytes {
    let b = sig.as_bytes();
    enc(IToken::permitCall { owner: p.owner, spender: p.spender, value: p.value, deadline: p.deadline, v: b[64], r: B256::from_slice(&b[..32]), s: B256::from_slice(&b[32..64]) })
}

// ------------------------------------------------------------------ the registry (to: the registry)

/// `register(workerKey, claimCommitment, nonce, deadline, sig)`. Anyone may send it.
pub fn register(r: &Registration) -> Bytes {
    enc(IRegistry::registerCall { workerKey: r.worker_key, claimCommitment: r.claim_commitment, nonce: r.nonce, deadline: r.deadline, sig: sig_bytes(&r.sig) })
}

// ------------------------------------------------------------------ the escrow (to: the escrow)

/// `open(o)`: a 1:1 order, sent by its locker.
pub fn open(o: &Order) -> Bytes {
    enc(IEscrow::openCall { o: sol_order(o) })
}

/// `openWithPremium(o, p)`, sent by its locker.
pub fn open_with_premium(o: &Order, p: &PremiumSchedule) -> Bytes {
    enc(IEscrow::openWithPremiumCall { o: sol_order(o), p: sol_premium(p) })
}

/// `cancel(id)`: only the order's locker. Unreserved zZEC goes to the locker's escrow credit.
pub fn cancel(order_id: B256) -> Bytes {
    enc(IEscrow::cancelCall { id: order_id })
}

/// `reclaimExpired(id)`: anyone, after the order's expiry.
pub fn reclaim_expired(order_id: B256) -> Bytes {
    enc(IEscrow::reclaimExpiredCall { id: order_id })
}

/// `withdrawZzec(to)`: the caller's whole zZEC credit to `to`.
pub fn withdraw_zzec(to: Address) -> Bytes {
    enc(IEscrow::withdrawZzecCall { to })
}

/// `withdrawEth(to)`: the caller's whole ETH credit (returned bonds) to `to`.
pub fn withdraw_eth(to: Address) -> Bytes {
    enc(IEscrow::withdrawEthCall { to })
}

/// `invalidateNonces(wordPos, mask)`: cancels the caller's own signed intents and front offers
/// (one call per word: [`crate::nonce::invalidate_masks`]).
pub fn invalidate_nonces(word_pos: U256, mask: U256) -> Bytes {
    enc(IEscrow::invalidateNoncesCall { wordPos: word_pos, mask })
}

/// `reserve(id, amount, hPay)`: the caller fills for itself (value: `fillBond`).
pub fn reserve(order_id: B256, amount: U256, h_pay: u32) -> Bytes {
    enc(IEscrow::reserveCall { id: order_id, amount, hPay: h_pay })
}

/// `reserveFor(id, amount, beneficiary, hPay)`: a sponsor fills for `beneficiary` (value: `fillBond`).
pub fn reserve_for(order_id: B256, amount: U256, beneficiary: Address, h_pay: u32) -> Bytes {
    enc(IEscrow::reserveForCall { id: order_id, amount, beneficiary, hPay: h_pay })
}

/// `claim(fillId, checkpointId, lane, paymentTag, data)`: the fill's claimant.
pub fn claim(fill_id: U256, checkpoint_id: u64, lane: u8, payment_tag: B256, data: &[u8]) -> Bytes {
    enc(IEscrow::claimCall { fillId: fill_id, checkpointId: checkpoint_id, lane, paymentTag: payment_tag, data: Bytes::copy_from_slice(data) })
}

/// `finalizeClaim(fillId)`: anyone, once the claim's window has passed.
pub fn finalize_claim(fill_id: U256) -> Bytes {
    enc(IEscrow::finalizeClaimCall { fillId: fill_id })
}

/// `markLeafSent(fillId)`: the order's agent.
pub fn mark_leaf_sent(fill_id: U256) -> Bytes {
    enc(IEscrow::markLeafSentCall { fillId: fill_id })
}

/// `front(a, amountOut, holderSig, claimantSig)`, sent by the fronter. `holder_sig` is the payout
/// holder's over [`crate::eip712::Deployment::front_digest`]; `claimant_sig` is the sponsor's over
/// the same digest, or `None` when the claimant is the holder or the fronter itself.
pub fn front(a: &FrontAuth, amount_out: U256, holder_sig: &Signature, claimant_sig: Option<&Signature>) -> Bytes {
    enc(IEscrow::frontCall { a: sol_front(a), amountOut: amount_out, holderSig: sig_bytes(holder_sig), claimantSig: claimant_sig.map(sig_bytes).unwrap_or_default() })
}

/// `releaseUnserved(fillId, nonce, deadline, sig)`. Sent by the beneficiary itself (`sig`:
/// `None`), or by the fill's sponsor with the beneficiary's signature over
/// [`crate::eip712::Deployment::release_unserved_digest`].
pub fn release_unserved(fill_id: U256, nonce: U256, deadline: U256, sig: Option<&Signature>) -> Bytes {
    enc(IEscrow::releaseUnservedCall { fillId: fill_id, nonce, deadline, sig: sig.map(sig_bytes).unwrap_or_default() })
}

/// What an executor sends to carry out a signed envelope, asking `fee` (at most the intent's
/// `maxFee`). A reserve needs `h_pay`, the Zcash height the payment must be mined by, which the
/// executor picks (the contract checks it against the light client's tip); the others take `None`.
/// The value to attach: `fillBond` for a reserve and for a claim, nothing otherwise.
pub fn submit(e: &Envelope, fee: U256, h_pay: Option<u32>) -> Result<Bytes> {
    if fee > e.intent.max_fee {
        return invalid("fee", "above the intent's maxFee");
    }
    let (i, sig) = (sol_intent(&e.intent), sig_bytes(&e.sig));
    Ok(match (&e.action, h_pay) {
        (Action::Open { order, premium }, None) => enc(IEscrow::openWithSigCall { o: sol_order(order), p: sol_premium(premium), i, fee, sig }),
        (Action::Reserve(r), Some(h)) => enc(IEscrow::reserveWithSigCall { r: sol_reserve(r), hPay: h, i, fee, sig }),
        (Action::Withdraw(w), None) => enc(IEscrow::withdrawZzecWithSigCall { w: sol_withdraw(w), i, fee, sig }),
        (Action::Claim { claim, data }, None) => enc(IEscrow::claimWithSigCall { c: sol_claim(claim), data: data.clone(), i, fee, sig }),
        (Action::Reserve(_), None) => return invalid("hPay", "a reserve needs the payment height"),
        _ => return invalid("hPay", "only a reserve takes a payment height"),
    })
}

/// Reads (`eth_call`). Each returns the calldata; decode the answer with the matching function in
/// [`crate::state`] or with `abi::…Call::abi_decode_returns`.
pub mod view {
    use super::*;
    use crate::abi::ILightClient;

    /// Escrow: `getOrder(id)` ([`crate::state::decode_order`]).
    pub fn get_order(order_id: B256) -> Bytes {
        enc(IEscrow::getOrderCall { id: order_id })
    }
    /// Escrow: `getFill(fillId)` ([`crate::state::decode_fill`]).
    pub fn get_fill(fill_id: U256) -> Bytes {
        enc(IEscrow::getFillCall { fillId: fill_id })
    }
    /// Escrow: `orderId(o)`.
    pub fn order_id(o: &Order) -> Bytes {
        enc(IEscrow::orderIdCall { o: sol_order(o) })
    }
    /// Escrow: `frontDigest(a, holder)`.
    pub fn front_digest(a: &FrontAuth, holder: Address) -> Bytes {
        enc(IEscrow::frontDigestCall { a: sol_front(a), holder })
    }
    /// Escrow: `domainSeparator()`.
    pub fn domain_separator() -> Bytes {
        enc(IEscrow::domainSeparatorCall {})
    }
    /// Escrow: `nonceBitmap(owner, word)`: the word [`crate::nonce::pick`] takes.
    pub fn nonce_bitmap(owner: Address, word: U256) -> Bytes {
        enc(IEscrow::nonceBitmapCall { owner, word })
    }
    /// Escrow: `zzecCredit(owner)`.
    pub fn zzec_credit(owner: Address) -> Bytes {
        enc(IEscrow::zzecCreditCall { owner })
    }
    /// Escrow: `ethCredit(owner)`.
    pub fn eth_credit(owner: Address) -> Bytes {
        enc(IEscrow::ethCreditCall { owner })
    }
    /// Escrow: `maxPremiumBps()`, which [`crate::order::PremiumSchedule::validate`] takes.
    pub fn max_premium_bps() -> Bytes {
        enc(IEscrow::maxPremiumBpsCall {})
    }
    /// Escrow: `premiumShareBps()`, which the fee functions in [`crate::fee`] take.
    pub fn premium_share_bps() -> Bytes {
        enc(IEscrow::premiumShareBpsCall {})
    }
    /// Escrow: `feeCapParams()`: whether the L1 fee cap is on, and its tip allowance.
    pub fn fee_cap_params() -> Bytes {
        enc(IEscrow::feeCapParamsCall {})
    }
    /// Escrow: `feeCapFor(gasUsed, gasPrice, rung)`.
    pub fn fee_cap_for(gas_used: U256, gas_price: U256, rung: u8) -> Bytes {
        enc(IEscrow::feeCapForCall { gasUsed: gas_used, gasPrice: gas_price, rung })
    }
    /// Escrow: `fillBinding(fillId)`: what the Zcash payment must carry (Lane T: its `OP_RETURN`).
    pub fn fill_binding(fill_id: U256) -> Bytes {
        enc(IEscrow::fillBindingCall { fillId: fill_id })
    }
    /// Escrow: `zZEC()`.
    pub fn zzec() -> Bytes {
        enc(IEscrow::zZECCall {})
    }
    /// Escrow: `lightClient()`.
    pub fn light_client() -> Bytes {
        enc(IEscrow::lightClientCall {})
    }
    /// Token: `nonces(owner)`: the permit's nonce.
    pub fn permit_nonce(owner: Address) -> Bytes {
        enc(IToken::noncesCall { owner })
    }
    /// Token: `balanceOf(owner)`.
    pub fn balance_of(owner: Address) -> Bytes {
        enc(IToken::balanceOfCall { owner })
    }
    /// Token: `allowance(owner, spender)`.
    pub fn allowance(owner: Address, spender: Address) -> Bytes {
        enc(IToken::allowanceCall { owner, spender })
    }
    /// Token: `DOMAIN_SEPARATOR()`.
    pub fn token_domain_separator() -> Bytes {
        enc(IToken::DOMAIN_SEPARATORCall {})
    }
    /// Registry: `recordOf(workerKey)`.
    pub fn record_of(worker_key: Address) -> Bytes {
        enc(IRegistry::recordOfCall { workerKey: worker_key })
    }
    /// Light client: `tipHeight()`.
    pub fn tip_height() -> Bytes {
        enc(ILightClient::tipHeightCall {})
    }
}

/// The private pool (`PrivatePoolLazyRoot`) and its `DepositRelay`. The notes, the proof and the
/// public inputs come from the pool module (`crates/p00r-pool-wasm`); these only encode them.
pub mod pool {
    use super::*;
    use crate::abi::{IDepositRelay, IPrivatePool};
    use crate::eip712::SignedDeposit;
    use alloy_primitives::aliases::U96;

    fn sol_deposit(d: &SignedDeposit) -> IDepositRelay::SignedDeposit {
        IDepositRelay::SignedDeposit { owner: d.owner, pool: d.pool, assetId: d.asset_id, amount: d.amount, fee: d.fee, p: d.p, executor: d.executor, nonce: d.nonce, deadline: d.deadline }
    }

    /// To the pool: `deposit(assetId, amount, p, ciphertext)`, sent by the depositor (who has
    /// approved the pool for `amount` of the asset's token).
    pub fn deposit(asset_id: u32, amount: U96, p: U256, ciphertext: &[u8]) -> Bytes {
        enc(IPrivatePool::depositCall { assetId: asset_id, amount, p, ciphertext: Bytes::copy_from_slice(ciphertext) })
    }

    /// To the pool: `transact(t, e)`, sent by `e.executor` (or anyone when it is zero) with
    /// `gasDrop + foldTip` wei attached.
    pub fn transact(t: IPrivatePool::TxArgs, e: IPrivatePool::ExtData) -> Bytes {
        enc(IPrivatePool::transactCall { t, e })
    }

    /// To the pool: `foldRoot()`; anyone may send it.
    pub fn fold_root() -> Bytes {
        enc(IPrivatePool::foldRootCall {})
    }

    /// To the relay: `depositFor(d, ciphertext, sig, permit)`, sent by `d.executor` (or anyone
    /// when it is zero). `sig` is the owner's over [`crate::eip712::DepositRelay::deposit_digest`].
    /// `permit`: the token permit for the relay as `(value, deadline, owner's signature)` over
    /// [`crate::eip712::Token::permit_digest`], or `None` when the owner has approved the relay.
    pub fn deposit_for(d: &SignedDeposit, ciphertext: &[u8], sig: &Signature, permit: Option<(U256, U256, &Signature)>) -> Bytes {
        let pm = match permit {
            Some((value, deadline, s)) => {
                let b = s.as_bytes();
                IDepositRelay::Permit { value, deadline, v: b[64], r: B256::from_slice(&b[..32]), s: B256::from_slice(&b[32..64]) }
            }
            None => IDepositRelay::Permit { value: U256::ZERO, deadline: U256::ZERO, v: 0, r: B256::ZERO, s: B256::ZERO },
        };
        enc(IDepositRelay::depositForCall { d: sol_deposit(d), ciphertext: Bytes::copy_from_slice(ciphertext), sig: sig_bytes(sig), pm })
    }

    /// Pool: `currentRoot()` (the latest folded root and its ring slot).
    pub fn current_root() -> Bytes {
        enc(IPrivatePool::currentRootCall {})
    }
    /// Pool: `foldedSize()`.
    pub fn folded_size() -> Bytes {
        enc(IPrivatePool::foldedSizeCall {})
    }
    /// Pool: `pendingLeaves()`.
    pub fn pending_leaves() -> Bytes {
        enc(IPrivatePool::pendingLeavesCall {})
    }
    /// Pool: `assetToken(assetId)`.
    pub fn asset_token(asset_id: U256) -> Bytes {
        enc(IPrivatePool::assetTokenCall { assetId: asset_id })
    }
    /// Pool: `minDeposit(assetId)`.
    pub fn min_deposit(asset_id: U256) -> Bytes {
        enc(IPrivatePool::minDepositCall { assetId: asset_id })
    }
    /// Pool: `totals(assetId)`.
    pub fn totals(asset_id: U256) -> Bytes {
        enc(IPrivatePool::totalsCall { assetId: asset_id })
    }
    /// Pool: `nullifierSpent(nullifier)`.
    pub fn nullifier_spent(nullifier: U256) -> Bytes {
        enc(IPrivatePool::nullifierSpentCall { nullifier })
    }
    /// Relay: `nonceUsed(owner, nonce)`.
    pub fn relay_nonce_used(owner: Address, nonce: U256) -> Bytes {
        enc(IDepositRelay::nonceUsedCall { owner, nonce })
    }
    /// Relay: `digestOf(d, ciphertext)`, the contract's own [`crate::eip712::DepositRelay::deposit_digest`].
    pub fn relay_digest_of(d: &SignedDeposit, ciphertext: &[u8]) -> Bytes {
        enc(IDepositRelay::digestOfCall { d: sol_deposit(d), ciphertext: Bytes::copy_from_slice(ciphertext) })
    }
}
