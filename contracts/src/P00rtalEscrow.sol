// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {IWorkRewards} from "./interfaces/IWorkRewards.sol";
import {IZcashProofVerifier} from "./interfaces/IZcashProofVerifier.sol";
import {ZcashLightClient} from "./ZcashLightClient.sol";
import {P00rtalEscrowBase} from "./P00rtalEscrowBase.sol";
import {P00rtalEscrowExt} from "./P00rtalEscrowExt.sol";
import {PowBudget} from "./lib/PowBudget.sol";
import {ZcashSubsidy} from "./lib/ZcashSubsidy.sol";
import {RelayerRotation} from "./RelayerRotation.sol";
import {EscrowRows} from "./lib/EscrowRows.sol";

/// @title P00rtalEscrow: a P2P zZEC <-> ZEC marketplace settled by Zcash payment proofs.
/// @notice How it works:
/// 1. **Offer.** A locker locks zZEC: "pay ZEC to my one-time receivers (`recvRoot`), get
///    zZEC 1:1 minus the protocol fee". Both directions use this one primitive:
///    - EVM → ZEC: a user locks zZEC and ZEC liquidity providers fill it.
///    - ZEC → EVM: EVM LPs post standing zZEC offers and ZEC holders fill them.
///    `recvRoot` is the root of a depth-8 Merkle tree of **one fresh receiver per fill**
///    (256 leaves). The tree's hash is lane-specific (see `IZcashProofVerifier`): Poseidon over
///    Orchard receivers for shielded lanes, keccak over t-addresses for Lane T. The locker picks
///    the lane of its receivers and announces it with the off-chain quote.
/// 2. **Reserve.** A filler reserves part (or all) of an offer before paying, so concurrent
///    fillers never pay for the same zZEC. It posts two bonds: a fixed ETH anti-spam bond
///    (`fillBond`) and a zZEC bond of `fillBondBps` of the fill (`fillZzecBond`), so the bond
///    grows with what a false claim could take, in the fill's own unit (no oracle). The fill gets
///    the order's next receiver leaf (`leafIndex`, never reused, at most `MAX_FILLS_PER_ORDER`
///    per order) and the filler's payment deadline `hPay`, which it picks from the Zcash head it
///    sees, within `[tip + minPayLead, tip + maxPayWindow]` of the light-client tip (the tip
///    lags the head by hours of blocks). `reserveFor` lets a sponsor (a worker) post both bonds,
///    pay the gas and claim for a `beneficiary` who gets the zZEC: a Zcash wallet user can then
///    fill without holding ETH or zZEC.
/// 3. **Pay.** The filler pays ZEC to receiver `leafIndex` and should set the payment's
///    `nExpiryHeight <= hPay` (ZIP 203), so that a late payment can't be mined. The contract
///    enforces only the mined height (see the verified statement below): a payment mined after
///    `hPay` doesn't count. A payer that sets its own expiry, such as a wallet paying a ZIP 321
///    link with ZIP 218's default of 120 blocks past the target height, can exceed `hPay`;
///    such a payment can still be mined after `hPay`, and the claim then fails. Sponsors give
///    those payers a pay-by height of `hPay - 120 - margin` (WORKERS-IDENTITY-AND-SDK-v0.1 §6).
/// 4. **Claim.** The filler claims, anchored on any finalized checkpoint, and the claim takes
///    its places in the C-5 queues (a full cap delays it, never refuses it). Watchers verify the payment off-chain (Lane P: the payer's Halo2
///    proof; Lane T: transparent tx) and may challenge. A challenged claim needs a validity proof
///    (SP1) within `respondWindow`, or else within the late window `lateRespondWindow` (C-1);
///    without one it is slashed and the zZEC goes back to the offer. A sponsor that hasn't
///    claimed `sponsorHeadStart` after the closing checkpoint loses the claim to the
///    beneficiary's signed fallback claim (`claimWithSig`, C-3).
/// 5. **Settle.** A claim's payment tag is checked and recorded only when the claim settles, so
///    a claim citing someone else's payment can't block the honest claim (see `finalizeClaim`).
///    A claim settles only once the light client's proven work covers its place in the
///    anchor-capacity queue, and no sooner than its slot in the settle-time queue (C-5, v0.08:
///    deep reorgs; see `_queue`).
///
/// Premiums (`openWithPremium`): an order may price its zZEC up to `maxPremiumBps` (a deploy
/// parameter, Cap B, at most 25%) above 1:1, in zZEC (no oracle). The party taking liquidity pays it to
/// the LP, chosen by `direction`:
/// - 0 (the locker wants ZEC, an on-demand order): the locker pays. A fill of `amount` ZEC takes
///   `amount + premium` of the offer and the payout gets the LP's part on top;
/// - 1 (the locker is an LP's standing offer): the filler side pays. The payout is `amount` minus
///   the fee minus the premium, and the locker gets the LP's part.
/// `premiumShareBps` of every premium, front spread and intent fee goes to the protocol and is
/// routed exactly like the fee (header pool, treasury up to its cap); only the fee and the
/// premium share count for fill points.
///
/// Fronting and gasless intents live in the extension (`P00rtalEscrowExt`), reached through
/// this contract's fallback at this address: see `P00rtalEscrowBase`.
///
/// The verified statement binds every value that matters:
/// - order, fill amount, the fill's own receiver (`recvRoot` leaf `leafIndex`);
/// - claimant (= filler) and beneficiary, through `fillBinding`, so a copied claim is false;
/// - a payment tag, unique per Zcash payment: one tag settles at most one fill
///   (`paymentTagFill`, written at settlement, never at claim time);
/// - mined height in [reserveTip, min(hPay, anchor - confirmations)] (audit H-1).
///
/// Treasury cap (TOKENOMICS §10): the treasury's half of the protocol fee is capped per 30-day
/// epoch at `treasuryCapPerEpoch` zZEC base units. The excess goes to `overflow`: the light
/// client itself by default, where it joins the header pool (which drains to checkpoint
/// posters), or another contract, which pulls it with `withdrawZzec`. No buyback or burn of
/// $p00r exists (DECISIONS 2026-11-26).
///
/// Forfeits (TOKENOMICS: no forfeited value to a party of the dispute). A bond lost by a fault
/// never goes to someone who could be the faulting party:
/// - expired fill, a voided unproven claim, or a sponsor that withheld its claim: the ETH bond
///   is burned (`burnedEth`, kept here forever) and the zZEC bond goes to the header pool. The
///   locker is made whole only on its zZEC, which goes back to the offer;
/// - slashed claim: half of each bond to the challenger, the rest burned (ETH) or to the header
///   pool (zZEC). The slashed poster also forfeits its pending rewards (light client fee shares,
///   `WorkerRewards` points).
///
/// Work points: if `rewards` is set (it must match the light client's), settled fills (the
/// fill's bond owner, with the fee paid, unless it or the beneficiary is the locker) and slashed
/// claims (the poster as slashed, the challenger with the burned value) are reported to it. A
/// failing hook never blocks the escrow.
///
/// No oracle (1 ZEC = 1 zZEC nominal), no owner, no upgrade. The entry switch, if one is set, can
/// pause new entries only (orders, reservations, fronts): never a claim, a dispute, a refund or
/// a withdrawal.
contract P00rtalEscrow is P00rtalEscrowBase {
    using SafeERC20 for IERC20;

    /// @notice The extension this escrow delegates unknown selectors to (front, intents).
    /// Deployed before it with the same parameters; immutable.
    address public immutable extension;

    /// @param ext a `P00rtalEscrowExt` built with the same `p` (checked through its `paramsHash`).
    constructor(Params memory p, address ext) P00rtalEscrowBase(p) {
        if (
            address(p.zZEC) == address(0) || address(p.lightClient) == address(0) || address(p.verifier) == address(0)
                || p.treasury == address(0) || p.protocolFeeBps > _PROTOCOL_FEE_CAP_BPS || p.fillBond == 0
                || p.challengerBond == 0 || p.challengeWindow == 0 || p.respondWindow == 0
                || p.confirmations < p.lightClient.depth() || p.challengerBondGas > _MAX_BOND_GAS
                || p.claimGrace < p.challengeWindow + p.respondWindow || p.maxFill == 0 || p.maxFill > type(uint64).max
                || p.fillBondBps > _MAX_FILL_BOND_BPS || p.minPayLead < p.lightClient.depth()
                || p.maxPayWindow < p.minPayLead
                || p.fillBackstopDelay < p.claimGrace + p.challengeWindow + p.respondWindow + p.lateRespondWindow
                || address(p.lightClient.zZEC()) != address(p.zZEC)
                || address(p.lightClient.verifier()) != address(p.verifier) || p.lightClient.treasury() != p.treasury
                || IERC20Metadata(address(p.zZEC)).decimals() != 8 || p.treasuryCapPerEpoch == 0
                || p.overflow == address(0) || address(p.lightClient.rewards()) != address(p.rewards)
                || p.allowedLanes == 0 || p.allowedLanes > _ALL_LANES || p.premiumShareBps > _MAX_PREMIUM_SHARE_BPS
                || p.sponsorHeadStart == 0 || p.sponsorHeadStart + p.challengeWindow >= p.claimGrace
                || (p.anchorCapBps > 0 && p.subsidyZat == 0)
                || (p.settleCapPerHour > 0 && p.settleCapPerHour < p.maxFill) || p.maxPremiumBps > _PREMIUM_BPS_LIMIT
                || p.rewardPremiumCapBps > p.maxPremiumBps || p.rewardPremiumCapBps > _REWARD_PREMIUM_CAP_LIMIT
                || p.exitDiscountBps > _BPS
                || (p.exitDiscountBps > 0
                    && (p.exitDiscountThresholdBps == 0
                        || uint256(
                                    p.exitDiscountThresholdBps < p.rewardPremiumCapBps
                                        ? p.exitDiscountThresholdBps
                                        : p.rewardPremiumCapBps
                                ) * p.premiumShareBps < uint256(p.exitDiscountBps) * p.protocolFeeBps))
                || p.initialFillCap == 0 || p.initialFillCap > p.maxFill
                || (p.initialFillCap < p.maxFill
                    && (p.governance == address(0) || p.fillCapDelay < _MIN_FILL_CAP_DELAY)) || ext.code.length == 0
                || P00rtalEscrowExt(ext).paramsHash() != keccak256(abi.encode(p))
        ) revert BadParams();
        // v0.11: κ is the chain's PoW budget row (exact on public chains, <= the total elsewhere).
        PowBudget.requireEscrow(block.chainid, p.anchorCapBps);
        // v0.11 schedule: every rate it reaches is >= 1 zat (s0 >= 2^(MAX_HALVINGS + 1)), the light
        // client ends within MAX_HALVINGS intervals of hNext, and an interval holds `depth` (so every
        // height a queue reads, up to maxHeight + depth, is one the model is exact on).
        if (
            p.subsidyZat > 0
                && (p.subsidyZat < 2 ** (ZcashSubsidy.MAX_HALVINGS + 1) || p.halvingInterval < p.lightClient.depth()
                    || p.lightClient.maxHeight()
                        > uint256(p.nextHalvingHeight) + ZcashSubsidy.MAX_HALVINGS * p.halvingInterval)
        ) revert BadParams();
        // v0.11 step 5: the agent's wait is set; the L1 fee cap (A15) is on with the chain's A on
        // Ethereum and Sepolia, and off on the rollups.
        if (p.leafWait == 0 || !EscrowRows.feeCap(block.chainid, p.feeCapOn, p.feeCapTipWei)) revert BadParams();
        // R6's mutual binding by construction: the escrow builds its own rotation (its first
        // CREATE, so no deployer nonce moves), naming itself as the rotation's `escrow`, at the
        // address the extensions were given as `rotation`. STEP and B0 follow the chain's row.
        // B19: it takes the light client's worker gate (0 on every deploy but the demo).
        RotationConfig memory rc = p.rotationConfig;
        bool rot = address(p.rotation) != address(0);
        if (!EscrowRows.rotation(block.chainid, rot, rc.step, rc.rampB0Bps)) revert BadParams();
        if (
            rot
                && address(
                        new RelayerRotation(
                            address(this), rc.step, rc.bond, rc.joinDelay, rc.rampB0Bps, p.lightClient.workerGate()
                        )
                    ) != address(p.rotation)
        ) revert BadParams();
        extension = ext;
    }


    /// @dev Every selector the core doesn't define runs in the extension, on this contract's
    /// storage, balance and address. The target is immutable; nothing here is upgradeable.
    fallback() external payable {
        address ext = extension;
        // Memory-safe: it only uses memory past the free memory pointer, and never returns.
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            calldatacopy(ptr, 0, calldatasize())
            let ok := delegatecall(gas(), ext, ptr, calldatasize(), 0, 0)
            returndatacopy(ptr, 0, returndatasize())
            switch ok
            case 0 { revert(ptr, returndatasize()) }
            default { return(ptr, returndatasize()) }
        }
    }

    // ------------------------------------------------------------------ offers

    /// @notice The locker may cancel at any time. Unreserved zZEC is returned at once, and zZEC
    /// in live fills comes back as those fills are released.
    function cancel(bytes32 id) external {
        OrderState storage o = _orders[id];
        if (msg.sender != o.locker) revert NotLocker();
        o.cancelled = true;
        _returnAvailable(id, o);
    }

    /// @notice Anyone may return the unreserved zZEC of an expired offer to its locker.
    function reclaimExpired(bytes32 id) external {
        OrderState storage o = _orders[id];
        if (o.locker == address(0) || block.timestamp <= o.expiry) revert TooEarly();
        o.cancelled = true;
        _returnAvailable(id, o);
    }

    function _returnAvailable(bytes32 id, OrderState storage o) internal {
        uint256 amount = o.available;
        o.available = 0;
        _totalLocked -= amount;
        _creditZzec(o.locker, amount);
        emit OrderCancelled(id, amount);
    }

    // ------------------------------------------------------------------ fills

    /// @notice Reserve `amount` of offer `id` for yourself: you post the bonds (`fillBond` ETH
    /// as `msg.value`, `fillZzecBond(amount)` zZEC pulled from you), pay ZEC with
    /// `nExpiryHeight <= hPay`, claim and receive the zZEC. Pick `hPay` from the Zcash head you
    /// see plus the blocks you need to get the payment mined; it must lie in
    /// `[tip + minPayLead, tip + maxPayWindow]`.
    function reserve(bytes32 id, uint256 amount, uint32 hPay) external payable nonReentrant returns (uint256) {
        return _reserve(id, amount, msg.sender, hPay);
    }

    /// @notice Sponsored fill: the caller (a worker) posts both bonds, pays the gas and claims;
    /// `beneficiary` receives the zZEC minus the protocol fee. The bonds are the caller's exactly
    /// as in `reserve`: back to it on settlement, forfeited on expiry, a false claim, or a claim
    /// withheld past `sponsorHeadStart` (then the beneficiary claims itself, `claimWithSig`).
    /// The caller trusts the beneficiary's side to pay the ZEC (it loses the bonds otherwise; the
    /// locker gains nothing from that), so sponsors charge a fee and cap sizes. A
    /// taker-restricted offer accepts the taker as either the caller or the beneficiary.
    function reserveFor(bytes32 id, uint256 amount, address beneficiary, uint32 hPay)
        external
        payable
        nonReentrant
        returns (uint256)
    {
        return _reserve(id, amount, beneficiary, hPay);
    }

    /// @notice Post a claim (only `claimant(fillId)`). The tag is not reserved here: any number
    /// of pending claims may cite the same tag, and only the first to settle counts it
    /// (`finalizeClaim`). A tag that has already settled is refused.
    function claim(uint256 fillId, uint64 checkpointId, uint8 lane, bytes32 paymentTag, bytes calldata data)
        external
        nonReentrant
    {
        if (msg.sender != _claimant(fillId)) revert NotFiller();
        _postClaim(fillId, checkpointId, lane, paymentTag, data, true);
    }

    /// @notice Any watcher may challenge, including a locker who cannot decrypt the note, with
    /// at least `challengeBond()` (the whole value is the bond). The v0.11 seat rule: committed
    /// if `commitChallenge` saw `keccak256(abi.encode(SCOPE_CLAIM, fillId, challenger, salt))` in
    /// an earlier block. An uncommitted challenge is accepted (it earns nothing on a slash), and a
    /// committed caller may take its seat within stage 1: the old bond is credited back and
    /// `challengedAt` stays. A committed seat is final.
    function challengeClaim(uint256 fillId, bytes32 salt) external payable {
        Fill storage f = _fills[fillId];
        uint256 at = _challengeCommit[keccak256(abi.encode(_SCOPE_CLAIM, fillId, msg.sender, salt))];
        bool committed = at != 0 && at < block.number;
        ClaimStatus cs = f.claimStatus;
        if (cs == ClaimStatus.Pending) {
            if (block.timestamp >= f.postedAt + _challengeWindow) revert WindowClosed();
        } else if (cs != ClaimStatus.Challenged || f.challengerCommitted || !committed) {
            revert BadStatus();
        } else if (block.timestamp > f.challengedAt + _respondWindow) {
            revert WindowClosed();
        }
        if (msg.value < _challengeBond()) revert BadBond();
        if (cs == ClaimStatus.Pending) {
            f.claimStatus = ClaimStatus.Challenged;
            f.challengedAt = uint64(block.timestamp);
        } else {
            _creditEth(f.challenger, _claimChallengeBond[fillId]); // the takeover: the old bond back
        }
        f.challenger = msg.sender;
        f.challengerCommitted = committed;
        _claimChallengeBond[fillId] = msg.value;
        emit ClaimChallenged(fillId, msg.sender);
    }

    /// @notice Anyone may answer a challenge with a validity proof, in the respond window or the
    /// late window after it (C-1). The challenger's bond (audit M-3) goes to the responder only if
    /// it committed to the answer in an earlier block (`commitResponse` with
    /// `keccak256(abi.encode(fillId, responder, keccak256(proof)))`, audit L-6); otherwise to the
    /// claim's poster, so a copied proof earns its copier nothing. No work points: answering your
    /// own challenge would be free points.
    function respondClaim(uint256 fillId, bytes calldata proof) external {
        Fill storage f = _fills[fillId];
        if (f.claimStatus != ClaimStatus.Challenged) revert BadStatus();
        if (block.timestamp > f.challengedAt + _respondWindow + _lateRespondWindow) revert WindowClosed();
        if (!_verifier.verifyPayment(
                _paymentStatement(fillId, f.checkpointId, f.lane, f.paymentTag, f.dataHash), proof
            )) {
            revert InvalidProof();
        }
        f.claimStatus = ClaimStatus.Proven;
        uint256 chBond = _claimChallengeBond[fillId];
        delete _claimChallengeBond[fillId];
        address payee = msg.sender;
        uint256 at = _responseCommit[keccak256(abi.encode(fillId, msg.sender, keccak256(proof)))];
        if (at == 0 || at >= block.number) {
            payee = _rights[fillId].claimedBy;
            if (payee == address(0)) payee = f.filler;
        }
        _creditEth(payee, chBond);
        emit ClaimProven(fillId, payee);
    }

    /// @notice No proof in either stage → reverse: the fill is released back to the offer and
    /// the bonds are slashed: half of each to a committed challenger (plus its own bond back), the
    /// rest burned (ETH) or to the header pool (zZEC); an uncommitted challenger gets its own bond
    /// back only (v0.11). Whoever posted the claim (the filler, the fronter, or the fallback
    /// executor) forfeits its pending rewards. A fronted fill pays its holder nothing.
    function slashClaim(uint256 fillId) external nonReentrant {
        Fill storage f = _fills[fillId];
        if (f.claimStatus != ClaimStatus.Challenged) revert BadStatus();
        if (block.timestamp <= f.challengedAt + _respondWindow + _lateRespondWindow) revert WindowOpen();
        (address challenger, address liar, uint256 burned, uint256 toPool, bool paid) = _slash(fillId);
        _release(fillId);
        emit FillReleased(fillId, true);
        _slashHooks(challenger, liar, burned, toPool, paid);
    }

    /// @notice Settle a proven claim, or a pending one whose challenge window has passed. Anyone
    /// may call. The payment tag is recorded here, so it settles at most one fill. If the tag
    /// has already settled another fill, this claim is voided instead: the fill is released to
    /// the offer, and the bonds are
    /// - forfeited, as for an expired fill, if the claim is unproven (ETH burned, zZEC to the
    ///   header pool; never to the locker, who could be the squatter). Its statement can only be
    ///   true if the claim that settled was false and unchallenged, so a squatter pays what an
    ///   abandoned reservation pays and gains nothing. An honest claimant can still recover its
    ///   bonds by getting its claim proven within its own challenge window;
    /// - back to their owner if the claim was proven: it lost only to another fill's claim.
    /// A settlement waits (C-5) until the light client's proven work covers the claim's place in
    /// the anchor-capacity queue (`AnchorCapReached`) and its settle-time slot has begun
    /// (`SettleCapReached`); see `claimSlot`. A waiting claim keeps its fill alive.
    function finalizeClaim(uint256 fillId) external nonReentrant {
        Fill storage f = _fills[fillId];
        bool ready = f.claimStatus == ClaimStatus.Proven
            || (f.claimStatus == ClaimStatus.Pending && block.timestamp >= f.postedAt + _challengeWindow);
        if (!ready || f.status != FillStatus.Reserved) revert BadStatus();
        // v0.11 R2-09: a claim anchored above the retired client's `lastGood` never settles. It
        // is dropped; the fill keeps its bonds and may be claimed again or expire.
        if (!_lightClient.isAnchorUsable(f.checkpointId)) {
            f.claimStatus = ClaimStatus.None;
            emit ClaimDropped(fillId, f.checkpointId);
            return;
        }

        Rights storage r = _rights[fillId];
        // The fill's bonds: the filler's, or the fallback executor's once it replaced them.
        address bondOwner = r.fallbackClaim ? r.claimedBy : f.filler;
        uint256 zBond = _fillZzecBond(f.amount);
        _totalFillBonds -= zBond;
        uint256 settledFill = _paymentTagFill[f.paymentTag];
        if (settledFill != 0) {
            bool proven = f.claimStatus == ClaimStatus.Proven;
            f.claimStatus = ClaimStatus.None;
            if (proven) {
                _creditEth(bondOwner, _fillBond);
                _creditZzec(bondOwner, zBond);
            } else {
                _forfeitBonds(fillId, zBond);
            }
            _release(fillId);
            emit ClaimVoided(fillId, settledFill, proven);
            emit FillReleased(fillId, false);
            return;
        }
        ClaimSlot memory q = _claimSlot[fillId];
        if (q.capEnd > _capacityAt(_lightClient.capHeight() + _lcDepth)) revert AnchorCapReached();
        if (block.timestamp < q.notBefore) revert SettleCapReached();
        _paymentTagFill[f.paymentTag] = fillId;
        f.status = FillStatus.Settled;
        (
            uint256 toHolder,
            uint256 toLocker,
            uint256 fee,
            uint256 premium,
            uint256 share,
            uint256 toExecutor,
            uint256 spreadShare,
            uint256 feeShare
        ) = _amounts(fillId);
        address locker = _orders[f.orderId].locker;
        address holder = _payoutHolder(fillId);
        uint256 routed = fee + spreadShare + feeShare;
        IntegratorFee memory g = _integratorFee[fillId];
        // The fill took amount (+ a locker-paid premium) from its offer; all of it is paid out here.
        _totalLocked -= toHolder + toLocker + routed + toExecutor + g.amount;
        if (g.amount != 0) _payIntegrator(g.to, g.amount);
        // The premium, front-spread and intent-fee shares are routed exactly like the protocol
        // fee (pool / treasury cap); only the fee and the premium share count for points.
        _creditZzec(holder, toHolder);
        _creditZzec(locker, toLocker);
        _route(routed);
        _creditEth(bondOwner, _fillBond);
        _creditZzec(bondOwner, zBond + toExecutor);
        emit FillSettled(fillId, toHolder);
        if (premium > 0) {
            emit PremiumSettled(fillId, _premiums[f.orderId].lockerPays ? holder : locker, premium - share, share);
        }
        if (spreadShare > 0) emit FrontSpreadShared(fillId, spreadShare);
        if (feeShare > 0) emit IntentFeeShared(bondOwner, feeShare);
        if (bondOwner != locker && f.beneficiary != locker) {
            _reward(abi.encodeCall(IWorkRewards.onFillSettled, (bondOwner, fee)));
        }
    }

    /// @notice A fill with no live claim, once claims are closed, is released: its zZEC goes back
    /// to the offer. Its bonds are forfeited to nobody who could have caused the expiry (ETH
    /// burned, zZEC to the header pool), so a locker gains nothing from a fill that never pays
    /// (sponsor drain, block stuffing, squatting its own offer).
    function expireFill(uint256 fillId) external {
        Fill storage f = _fills[fillId];
        if (f.status != FillStatus.Reserved || f.claimStatus != ClaimStatus.None) revert BadStatus();
        if (!_claimsClosed(fillId)) revert TooEarly();
        uint256 zBond = _fillZzecBond(f.amount);
        _totalFillBonds -= zBond;
        _forfeitBonds(fillId, zBond);
        _release(fillId);
        emit FillReleased(fillId, false);
    }

    /// @notice Permissionless: push the accumulated header-pool share to the light client.
    function flushPool() external nonReentrant {
        uint256 amount = _poolDue;
        if (amount == 0) return;
        _poolDue = 0;
        _zZEC.forceApprove(address(_lightClient), amount);
        _lightClient.fundPool(amount);
        emit PoolFlushed(amount);
    }

    // ------------------------------------------------------------------ withdrawals (audit L-1)

    function withdrawEth(address payable to) external nonReentrant {
        if (to == address(0)) revert ZeroAddress();
        uint256 e = _ethCredit[msg.sender];
        _ethCredit[msg.sender] = 0;
        _totalEthCredit -= e;
        if (e > 0) {
            (bool ok,) = to.call{value: e}("");
            if (!ok) revert EthTransferFailed();
        }
        emit Withdrawn(msg.sender, to, e, 0);
    }

    function withdrawZzec(address to) external nonReentrant {
        if (to == address(0) || to == address(this)) revert ZeroAddress(); // audit I-6
        uint256 z = _zzecCredit[msg.sender];
        _zzecCredit[msg.sender] = 0;
        _totalZzecCredit -= z;
        if (z > 0) _zZEC.safeTransfer(to, z);
        emit Withdrawn(msg.sender, to, 0, z);
    }

    // ------------------------------------------------------------------ views

    function getOrder(bytes32 id) external view returns (OrderState memory) {
        return _orders[id];
    }

    function getFill(uint256 fillId) external view returns (Fill memory) {
        return _fills[fillId];
    }

    function orderId(Order calldata o) external view returns (bytes32) {
        return _orderId(o);
    }

    /// @notice Premium of a fill of `amount` at `bps`, rounded down.
    function premiumFor(uint256 amount, uint16 bps) external pure returns (uint256) {
        return _premiumFor(amount, bps);
    }

    /// @notice The zZEC bond of a fill of `amount`: `fillBondBps` of it, rounded down.
    function fillZzecBond(uint256 amount) external view returns (uint256) {
        return _fillZzecBond(amount);
    }

    /// @notice What a payment proof is bound to: chain, escrow, fill, claimant (filler) and
    /// beneficiary. Lane P: a public input of the payer's Halo2 proof (as two 128-bit limbs), and
    /// written into the paying output's memo (the memo rule, checked in disputes; see
    /// `IZcashProofVerifier`). Lane T: pushed by an `OP_RETURN` output of the payment. A
    /// fallback claim (C-3) keeps it: it names the original filler.
    function fillBinding(uint256 fillId) external view returns (bytes32) {
        return _fillBinding(fillId);
    }

    /// @notice True once a new claim for the fill is no longer accepted.
    function claimsClosed(uint256 fillId) external view returns (bool) {
        return _claimsClosed(fillId);
    }

    /// @notice The address the fill's payout goes to: the beneficiary until it is fronted.
    function payoutHolder(uint256 fillId) external view returns (address) {
        return _payoutHolder(fillId);
    }

    /// @notice The only address that may post the fill's claim with `claim`: the filler until it
    /// is fronted. (The beneficiary's fallback claim, `claimWithSig`, is the one exception.)
    function claimant(uint256 fillId) external view returns (address) {
        return _claimant(fillId);
    }

    /// @notice What a challenge must post now: `challengerBond`, or more when gas is high, so the
    /// bond always pays a responder's gas (`challengerBondGas` gas at the current base fee).
    function challengeBond() external view returns (uint256) {
        return _challengeBond();
    }

    /// @notice The anchor-capacity scale (C-5): κ × S(`height`) zat, S the cumulative subsidy of the
    /// v0.11 schedule (`ZcashSubsidy`). A claim settles once
    /// `capacityAt(capHeight + depth)` reaches its `capEnd` (see `claimSlot`).
    function capacityAt(uint256 height) external view returns (uint256) {
        return _capacityAt(height);
    }

    /// @notice The live claim of `fillId`'s places in the C-5 queues: it settles once
    /// `capacityAt(lightClient.capHeight() + depth) >= capEnd` and `block.timestamp >= notBefore`
    /// (`capHeight` is the tip until a retirement; v0.11.1 item 53 (d)).
    function claimSlot(uint256 fillId) external view returns (uint256 capEnd, uint256 notBefore) {
        ClaimSlot memory q = _claimSlot[fillId];
        return (q.capEnd, q.notBefore);
    }

    /// @notice The ends of the two C-5 queues: the next claim starts at or after them.
    function queueEnds() external view returns (uint256 capQueue, uint256 slotEnd) {
        return (_capQueue, _slotEnd);
    }

    /// @notice The statement a claim on `fillId`, anchored at `checkpointId`, asserts.
    function paymentStatement(uint256 fillId, uint64 checkpointId, uint8 lane, bytes32 paymentTag, bytes32 dataHash)
        external
        view
        returns (IZcashProofVerifier.PaymentStatement memory)
    {
        return _paymentStatement(fillId, checkpointId, lane, paymentTag, dataHash);
    }

    /// @notice What settling `fillId` pays now:
    /// - `toHolder` to the payout holder, after the intent fee and the front-spread share;
    /// - `toLocker` to the locker (the LP's premium on a direction-1 offer);
    /// - `fee`, the protocol fee plus the premium share (routed to the header pool and the
    ///   treasury, and the base of the filler's points);
    /// - `premium` and its protocol `share` (part of `fee`);
    /// - `toExecutor`, the intent fee (reserve or fallback claim) net of its protocol share, to
    ///   the fill's bond owner (its executor);
    /// - `extraShare`, the protocol's share of a fronted fill's spread plus its share of the
    ///   intent fee, routed like `fee` but not counted for points.
    /// `toHolder + toLocker + fee + toExecutor + extraShare` is the zZEC the fill took from its
    /// offer.
    ///
    /// The front spread is the payout (after the intent fee) minus what the **first** fronter
    /// paid the original holder, floored at 0. The share is `premiumShareBps` of it, rounded
    /// down, and comes out of the final holder's payout. Re-fronts don't move the base, so
    /// reselling to a sybil at the payout can't shrink it; later fronters price it in.
    function settlementAmounts(uint256 fillId)
        external
        view
        returns (
            uint256 toHolder,
            uint256 toLocker,
            uint256 fee,
            uint256 premium,
            uint256 share,
            uint256 toExecutor,
            uint256 extraShare
        )
    {
        uint256 spreadShare;
        (toHolder, toLocker, fee, premium, share, toExecutor, spreadShare, extraShare) = _amounts(fillId);
        extraShare += spreadShare;
    }

    // ------------------------------------------------------------------ parameters and state

    /// @dev The base keeps these internal so only the core carries their getters (EIP-170).

    function ORDER_TYPEHASH() external pure returns (bytes32) {
        return _ORDER_TYPEHASH;
    }

    function FRONT_TYPEHASH() external pure returns (bytes32) {
        return _FRONT_TYPEHASH;
    }

    function LANE_T() external pure returns (uint8) {
        return _LANE_T;
    }

    function LANE_P() external pure returns (uint8) {
        return _LANE_P;
    }

    function LANE_Z() external pure returns (uint8) {
        return _LANE_Z;
    }

    function ALL_LANES() external pure returns (uint8) {
        return _ALL_LANES;
    }

    function SHIELDED_LANES() external pure returns (uint8) {
        return _SHIELDED_LANES;
    }

    function BPS() external pure returns (uint256) {
        return _BPS;
    }

    function PROTOCOL_FEE_CAP_BPS() external pure returns (uint16) {
        return _PROTOCOL_FEE_CAP_BPS;
    }

    function PROTOCOL_FEE_TO_TREASURY_BPS() external pure returns (uint256) {
        return _PROTOCOL_FEE_TO_TREASURY_BPS;
    }

    function SLASH_TO_CHALLENGER_BPS() external pure returns (uint256) {
        return _SLASH_TO_CHALLENGER_BPS;
    }

    function MAX_FILL_BOND_BPS() external pure returns (uint16) {
        return _MAX_FILL_BOND_BPS;
    }

    function PREMIUM_BPS_LIMIT() external pure returns (uint16) {
        return _PREMIUM_BPS_LIMIT;
    }

    function REWARD_PREMIUM_CAP_LIMIT() external pure returns (uint16) {
        return _REWARD_PREMIUM_CAP_LIMIT;
    }

    function MAX_PREMIUM_SHARE_BPS() external pure returns (uint16) {
        return _MAX_PREMIUM_SHARE_BPS;
    }

    function MAX_CLAIM_DATA() external pure returns (uint256) {
        return _MAX_CLAIM_DATA;
    }

    function TREASURY_CAP_EPOCH() external pure returns (uint256) {
        return _TREASURY_CAP_EPOCH;
    }

    function REWARDS_HOOK_GAS() external pure returns (uint256) {
        return _REWARDS_HOOK_GAS;
    }

    function RECV_TREE_DEPTH() external pure returns (uint256) {
        return _RECV_TREE_DEPTH;
    }

    function MAX_FILLS_PER_ORDER() external pure returns (uint256) {
        return _MAX_FILLS_PER_ORDER;
    }

    function PALLAS_P() external pure returns (uint256) {
        return _PALLAS_P;
    }

    function zZEC() external view returns (IERC20) {
        return _zZEC;
    }

    function lightClient() external view returns (ZcashLightClient) {
        return _lightClient;
    }

    function verifier() external view returns (IZcashProofVerifier) {
        return _verifier;
    }

    function treasury() external view returns (address) {
        return _treasury;
    }

    function protocolFeeBps() external view returns (uint16) {
        return _protocolFeeBps;
    }

    function fillBond() external view returns (uint256) {
        return _fillBond;
    }

    function fillBondBps() external view returns (uint16) {
        return _fillBondBps;
    }

    function challengerBond() external view returns (uint256) {
        return _challengerBond;
    }

    function challengeWindow() external view returns (uint64) {
        return _challengeWindow;
    }

    function respondWindow() external view returns (uint64) {
        return _respondWindow;
    }

    function lateRespondWindow() external view returns (uint64) {
        return _lateRespondWindow;
    }

    function claimGrace() external view returns (uint64) {
        return _claimGrace;
    }

    function confirmations() external view returns (uint32) {
        return _confirmations;
    }

    function minPayLead() external view returns (uint32) {
        return _minPayLead;
    }

    function maxPayWindow() external view returns (uint32) {
        return _maxPayWindow;
    }

    function fillBackstopDelay() external view returns (uint64) {
        return _fillBackstopDelay;
    }

    function maxFill() external view returns (uint256) {
        return _maxFill;
    }

    function treasuryCapPerEpoch() external view returns (uint256) {
        return _treasuryCapPerEpoch;
    }

    function overflow() external view returns (address) {
        return _overflow;
    }

    function rewards() external view returns (IWorkRewards) {
        return _rewards;
    }

    function allowedLanes() external view returns (uint8) {
        return _allowedLanes;
    }

    function capStart() external view returns (uint256) {
        return _capStart;
    }

    function premiumShareBps() external view returns (uint16) {
        return _premiumShareBps;
    }

    /// @notice Cap B: the largest premium an order may set (v0.10: up to 25%).
    function maxPremiumBps() external view returns (uint16) {
        return _maxPremiumBps;
    }

    /// @notice Cap A (v0.10): the premium bps shared with the protocol and counted for fill
    /// points, and the largest front spread; any premium above it goes to the LP alone.
    function rewardPremiumCapBps() external view returns (uint16) {
        return _rewardPremiumCapBps;
    }

    function exitDiscountThresholdBps() external view returns (uint16) {
        return _exitDiscountThresholdBps;
    }

    function exitDiscountBps() external view returns (uint16) {
        return _exitDiscountBps;
    }

    /// @notice The current per-fill limit (`reserve*` refuses more); at most `maxFill`.
    function fillCap() external view returns (uint256) {
        return _fillCap;
    }

    function sponsorHeadStart() external view returns (uint64) {
        return _sponsorHeadStart;
    }

    function anchorCapBps() external view returns (uint16) {
        return _anchorCapBps;
    }

    /// @notice s0: the subsidy below `nextHalvingHeight` (v0.11; the schedule's other views are the
    /// extension's).
    function subsidyZat() external view returns (uint64) {
        return _s0;
    }

    function settleCapPerHour() external view returns (uint256) {
        return _settleCapPerHour;
    }

    function challengerBondGas() external view returns (uint256) {
        return _challengerBondGas;
    }

    function nonceBitmap(address k0, uint256 k1) external view returns (uint256) {
        return _nonceBitmap[k0][k1];
    }

    function nextFillId() external view returns (uint256) {
        return _nextFillId;
    }

    function recvRootUsed(bytes32 k0) external view returns (bool) {
        return _recvRootUsed[k0];
    }

    function paymentTagFill(bytes32 k0) external view returns (uint256) {
        return _paymentTagFill[k0];
    }

    function zzecCredit(address k0) external view returns (uint256) {
        return _zzecCredit[k0];
    }

    function ethCredit(address k0) external view returns (uint256) {
        return _ethCredit[k0];
    }

    function totalZzecCredit() external view returns (uint256) {
        return _totalZzecCredit;
    }

    function totalEthCredit() external view returns (uint256) {
        return _totalEthCredit;
    }

    function totalLocked() external view returns (uint256) {
        return _totalLocked;
    }

    function totalFillBonds() external view returns (uint256) {
        return _totalFillBonds;
    }

    function burnedEth() external view returns (uint256) {
        return _burnedEth;
    }

    function poolDue() external view returns (uint256) {
        return _poolDue;
    }

    function treasuryTaken(uint256 k0) external view returns (uint256) {
        return _treasuryTaken[k0];
    }

    function claimChallengeBond(uint256 k0) external view returns (uint256) {
        return _claimChallengeBond[k0];
    }

    function responseCommit(bytes32 k0) external view returns (uint256) {
        return _responseCommit[k0];
    }

    /// @notice True if the light client lets this escrow forfeit a slashed claimant's fee shares.
    function forfeitsFeeShares() external view returns (bool) {
        return _forfeitsFeeShares();
    }
}
