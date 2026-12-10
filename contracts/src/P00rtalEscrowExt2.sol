// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {P00rtalEscrowBase, ICapStart} from "./P00rtalEscrowBase.sol";
import {ZcashSubsidy} from "./lib/ZcashSubsidy.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

/// @title P00rtalEscrowExt2: the escrow's second extension (v0.11 step 5).
/// @notice Runs only by `delegatecall` from `P00rtalEscrowExt`'s fallback, itself running by
/// `delegatecall` from the escrow, so it acts on the escrow's storage and balance, at the escrow's
/// address and in its EIP-712 domain. Call these functions **on the escrow**; called here directly
/// they revert (`NotDelegated`). It holds fronting, the receiver release (§2.3.5), the nonce bitmap's
/// invalidation, the disputes' commitments, the fill cap's governance and the views, which moved
/// out of the first extension to keep it under EIP-170.
contract P00rtalEscrowExt2 is P00rtalEscrowBase {
    using SafeERC20 for IERC20;

    /// @dev §2.3.5: the beneficiary lets its sponsor release an unserved fill.
    bytes32 internal constant RELEASE_UNSERVED_TYPEHASH =
        keccak256("ReleaseUnserved(uint256 fillId,uint256 nonce,uint256 deadline)");

    /// @notice `keccak256(abi.encode(p))` of the parameters it was built with (checked by the first
    /// extension's deployer through the escrow's own check).
    bytes32 public immutable paramsHash;
    address private immutable _self;

    constructor(Params memory p) P00rtalEscrowBase(p) {
        paramsHash = keccak256(abi.encode(p));
        _self = address(this);
    }

    modifier onlyDelegated() {
        if (address(this) == _self) revert NotDelegated();
        _;
    }

    function _capStartAt() internal view override returns (uint256) {
        return ICapStart(address(this)).capStart();
    }

    // ------------------------------------------------------------------ fronting

    /// @notice The EIP-712 digest the payout holder signs to offer `a` (see `front`).
    function frontDigest(FrontAuth calldata a, address holder) public view returns (bytes32) {
        return _hashTypedDataV4(
            keccak256(abi.encode(_FRONT_TYPEHASH, a.fillId, holder, a.fronter, a.asset, a.minOut, a.nonce, a.deadline))
        );
    }

    /// @notice Fast fill: buy a live fill's payout now. The caller pays `amountOut` (at least the
    /// signed `minOut`) of its own zZEC straight to the current payout holder, and becomes the
    /// payout holder and the fill's only claimant. At settlement the payout goes to it.
    ///
    /// Authorization: `holderSig` by the current payout holder over `frontDigest(a, holder)`
    /// (EOA ECDSA only; a contract holder can't sell). While no claim is posted, a claimant other
    /// than the holder (a `reserveFor` sponsor) gives up its claim right, and its bonds then back
    /// the fronter's claim: it must be the caller or sign the same digest (`claimantSig`). There
    /// is no sale without it (audit M-1: the fronter's false claim would pay a sybil challenger
    /// out of the sponsor's bonds). A beneficiary whose sponsor withholds claims first
    /// (`claimWithSig`, which forfeits the sponsor's bonds) and sells after.
    ///
    /// Refused once the fill is settled, released (slashed, voided, expired) or doomed (claims
    /// closed with no claim; a challenge past both respond stages), after `deadline`, for a used
    /// or revoked nonce, and by the holder itself. Re-fronting is allowed: only the current holder
    /// can sign, so an earlier holder's signature is dead once it has sold.
    ///
    /// The price is at least the payout less `maxPremiumBps` (the front spread is a premium by
    /// another name, and capped like one). The spread is shared like a premium: at settlement `premiumShareBps` of (payout - the
    /// first front's `amountOut`) goes to the protocol, out of the final holder's payout (see
    /// `settlementAmounts`).
    ///
    /// Risk is the fronter's: if the fill is slashed, voided or expires, the payout is never made
    /// and nothing is refunded. Verify the payment (and any posted claim) before fronting, and
    /// be ready to claim and to answer a challenge (for Lanes P and Z that needs the payer's
    /// dispute opening).
    function front(FrontAuth calldata a, uint256 amountOut, bytes calldata holderSig, bytes calldata claimantSig)
        external
        onlyDelegated
        nonReentrant
    {
        _entryGate();
        if (block.timestamp > a.deadline) revert SignatureExpired();
        if (a.fronter != address(0) && a.fronter != msg.sender) revert NotFronter();
        if (a.asset != address(_zZEC)) revert BadAsset();
        if (amountOut < a.minOut) revert BadAmount();
        uint256 fillId = a.fillId;
        Fill storage f = _fills[fillId];
        if (f.status != FillStatus.Reserved) revert BadStatus();
        ClaimStatus cs = f.claimStatus;
        if (cs == ClaimStatus.None
                ? _claimsClosed(fillId)
                : (cs == ClaimStatus.Challenged
                        && block.timestamp > f.challengedAt + _respondWindow + _lateRespondWindow)) revert TooLate();
        address holder = _payoutHolder(fillId);
        if (msg.sender == holder) revert NotFronter();
        bytes32 digest = frontDigest(a, holder);
        if (!_validSig(holder, digest, holderSig)) revert BadSignature();
        Rights storage r = _rights[fillId];
        if (cs == ClaimStatus.None) {
            address c = _claimant(fillId);
            if (c != holder && c != msg.sender && !_validSig(c, digest, claimantSig)) revert BadSignature();
        }

        // The front spread is capped at Cap A (`rewardPremiumCapBps`, v0.10), not Cap B: at most
        // that far below the payout. A fronter's price is not a negotiated premium.
        (uint256 payout,,,,,, uint256 spreadShare,) = _amounts(fillId);
        payout += spreadShare;
        if (amountOut < payout - (payout * _rewardPremiumCapBps) / _BPS) revert BadAmount();

        _useNonce(holder, a.nonce);
        // The first sale fixes the front spread's base: what the original holder received.
        if (r.holder == address(0)) r.firstPaid = amountOut < type(uint96).max ? uint96(amountOut) : type(uint96).max;
        r.holder = msg.sender;
        emit FillFronted(fillId, msg.sender);
        if (amountOut > 0) {
            uint256 before = _zZEC.balanceOf(holder);
            _zZEC.safeTransferFrom(msg.sender, holder, amountOut);
            if (_zZEC.balanceOf(holder) - before != amountOut) revert TransferAmountMismatch();
        }
    }

    /// @notice The order's agent marks the fill's receiver leaf as sent to the payer, within
    /// `leafWait` of the reservation and before any claim. Then `releaseUnserved` is closed.
    function markLeafSent(uint256 fillId) external onlyDelegated {
        Fill storage f = _fills[fillId];
        if (msg.sender != _orders[f.orderId].agent) revert NotAgent(); // agent 0: never msg.sender
        if (f.status != FillStatus.Reserved || f.claimStatus != ClaimStatus.None || f.leafSent) revert BadStatus();
        if (block.timestamp > f.backstop - _fillBackstopDelay + _leafWait) revert TooLate();
        f.leafSent = true;
        emit LeafSent(fillId);
    }

    /// @notice Release a fill whose agent never marked its leaf sent, after `leafWait`: the payer
    /// never got a receiver, so nobody paid. The fill is Released, its zZEC goes back to the offer
    /// (or the locker), and both bonds go back to the filler; the leaf stays used. Callers: the
    /// beneficiary (the filler itself on a direct reserve), or the sponsor of a `reserveFor` with
    /// the beneficiary's EIP-712 `ReleaseUnserved` (a payer who already paid is never cut off). Not
    /// for a fronted fill: its payout was sold.
    function releaseUnserved(uint256 fillId, uint256 nonce, uint256 deadline, bytes calldata sig)
        external
        onlyDelegated
        nonReentrant
    {
        Fill storage f = _fills[fillId];
        if (
            _orders[f.orderId].agent == address(0) || f.leafSent || f.status != FillStatus.Reserved
                || f.claimStatus != ClaimStatus.None || _rights[fillId].holder != address(0)
        ) revert BadStatus();
        if (block.timestamp <= f.backstop - _fillBackstopDelay + _leafWait) revert TooEarly();
        address b = f.beneficiary;
        if (msg.sender != b) {
            if (msg.sender != f.filler) revert NotFiller();
            if (block.timestamp > deadline) revert SignatureExpired();
            bytes32 d = _hashTypedDataV4(keccak256(abi.encode(RELEASE_UNSERVED_TYPEHASH, fillId, nonce, deadline)));
            if (!_validSig(b, d, sig)) revert BadSignature();
            _useNonce(b, nonce);
        }
        uint256 zBond = _fillZzecBond(f.amount);
        _totalFillBonds -= zBond;
        _creditEth(f.filler, _fillBond);
        _creditZzec(f.filler, zBond);
        _release(fillId);
        emit ReleasedUnserved(fillId, msg.sender);
        emit FillReleased(fillId, false);
    }

    /// @notice Commit to answering a challenged claim (audit L-6): `c` is
    /// `keccak256(abi.encode(fillId, responder, keccak256(proof)))`. A `respondClaim` by
    /// `responder` with that proof in a later block earns the challenger's bond; one without a
    /// prior commitment pays it to the claim's poster. A commitment is kept from its first block.
    function commitResponse(bytes32 c) external onlyDelegated {
        if (_responseCommit[c] == 0) _responseCommit[c] = block.number;
    }

    /// @notice Commit to a claim challenge before revealing it (v0.11): `c` is
    /// `keccak256(abi.encode(SCOPE_CLAIM, fillId, challenger, salt))`. Only a `challengeClaim`
    /// in a later block counts as committed. Kept from its first block.
    function commitChallenge(bytes32 c) external onlyDelegated {
        if (_challengeCommit[c] == 0) _challengeCommit[c] = block.number;
    }

    /// @notice The block `commitChallenge` first saw `c` in (0 = never).
    function challengeCommit(bytes32 c) external view returns (uint256) {
        return _challengeCommit[c];
    }

    /// @notice The claim challenges' commit-reveal scope.
    // forge-lint: disable-next-line(mixed-case-function)
    function SCOPE_CLAIM() external pure returns (bytes32) {
        return _SCOPE_CLAIM;
    }

    /// @notice Cancel your own front offers and intents: sets the `mask` bits of your nonce word
    /// `wordPos` (nonces `wordPos * 256 + bit`). Only ever your own: no call burns another
    /// signer's nonce without executing its signed front or intent.
    function invalidateNonces(uint256 wordPos, uint256 mask) external onlyDelegated {
        _nonceBitmap[msg.sender][wordPos] |= mask;
        emit NoncesInvalidated(msg.sender, wordPos, mask);
    }

    /// @notice True once `holder`'s front nonce `nonce` is used or invalidated.
    function frontNonceUsed(address holder, uint256 nonce) external view returns (bool) {
        return _nonceBitmap[holder][nonce >> 8] & (1 << (nonce & 0xff)) != 0;
    }

    /// @notice When the beneficiary of `fillId` may claim it itself (`claimWithSig`): the first
    /// finalized checkpoint above `hProof` plus `sponsorHeadStart`. 0 while no such checkpoint
    /// exists.
    function fallbackOpensAt(uint256 fillId) external view returns (uint256) {
        return _fallbackOpensAt(fillId);
    }

    /// @notice Governance queues a raise of the per-fill limit to `cap`: above the current one,
    /// at most `MAX_FILL_CAP_STEP` times it, at most `maxFill`. It runs after `fillCapDelay`
    /// (`executeFillCap`). The only power governance has here: it can't lower the cap, and it
    /// touches no fill, offer, bond or parameter.
    function queueFillCap(uint256 cap) external onlyDelegated {
        if (msg.sender != _governance) revert NotGovernance();
        if (_fillCapEta != 0) revert AlreadyQueued();
        _checkFillCap(cap);
        uint64 eta = uint64(block.timestamp) + _fillCapDelay;
        _pendingFillCap = cap;
        _fillCapEta = eta;
        emit FillCapQueued(cap, eta);
    }

    function cancelFillCap() external onlyDelegated {
        if (msg.sender != _governance) revert NotGovernance();
        if (_fillCapEta == 0) revert NothingQueued();
        emit FillCapCancelled(_pendingFillCap);
        _pendingFillCap = 0;
        _fillCapEta = 0;
    }

    /// @notice Anyone may run a queued raise once its delay has passed, within `FILL_CAP_GRACE`.
    function executeFillCap() external onlyDelegated {
        uint64 eta = _fillCapEta;
        if (eta == 0) revert NothingQueued();
        if (block.timestamp < eta) revert TooEarly();
        if (block.timestamp > uint256(eta) + _FILL_CAP_GRACE) revert Expired();
        uint256 cap = _pendingFillCap;
        _checkFillCap(cap);
        emit FillCapRaised(_fillCap, cap);
        _fillCap = cap;
        _pendingFillCap = 0;
        _fillCapEta = 0;
    }

    function _checkFillCap(uint256 cap) internal view {
        uint256 cur = _fillCap;
        if (cap <= cur || cap > _maxFill || cap > cur * _MAX_FILL_CAP_STEP) revert BadFillCap();
    }

    /// @notice A queued fill-cap raise (`eta` 0: none).
    function pendingFillCap() external view returns (uint256 cap, uint64 eta) {
        return (_pendingFillCap, _fillCapEta);
    }

    function governance() external view returns (address) {
        return _governance;
    }

    function fillCapDelay() external view returns (uint64) {
        return _fillCapDelay;
    }

    /// @notice Split of a shared amount (a front spread, an intent fee, or a premium up to Cap A):
    /// the protocol's `share` (rounded down) and the rest, so the two always sum to `premium`.
    /// A fill's premium above Cap A is not shared: see `settlementAmounts` (v0.10).
    function premiumSplit(uint256 premium) external view returns (uint256 toLp, uint256 share) {
        share = _shareOf(premium);
        toLp = premium - share;
    }

    /// @notice The order's premium now (its schedule at this block) and who pays it.
    function orderPremium(bytes32 id) external view returns (uint16 bps, bool lockerPays) {
        PremiumTerms memory t = _premiums[id];
        return (_bpsAt(t, block.timestamp), t.lockerPays);
    }

    /// @notice v0.11 §2.3.3: the order's schedule and its bps at time `t`.
    function premiumSchedule(bytes32 id) external view returns (PremiumTerms memory) {
        return _premiums[id];
    }

    function premiumAt(bytes32 id, uint256 t) external view returns (uint16) {
        return _bpsAt(_premiums[id], t);
    }

    /// @notice A15: the most an executor may take for a call of `gasUsed` gas (all in) at `gasPrice`,
    /// at rate rung `rung`; unbounded where the cap is off.
    function feeCapFor(uint256 gasUsed, uint256 gasPrice, uint8 rung) external view returns (uint256) {
        if (!_feeCapOn) return type(uint256).max;
        uint256 price = block.basefee + _feeCapTip;
        if (gasPrice < price) price = gasPrice;
        uint256 num = gasUsed * price * ((_R10 >> (16 * (rung % 10))) & 0xffff) * 10 ** (rung / 10) * _FEE_CAP_M0_BPS;
        uint256 den = (_BPS - _premiumShareBps) * 1e18 * 100;
        return (num + den - 1) / den;
    }

    function feeCapParams() external view returns (bool on, uint256 tipWei) {
        return (_feeCapOn, _feeCapTip);
    }

    function rotation() external view returns (address) {
        return address(_rotation);
    }

    function leafWait() external view returns (uint64) {
        return _leafWait;
    }

    function integratorFeeOf(uint256 fillId) external view returns (address to, uint256 amount) {
        IntegratorFee memory g = _integratorFee[fillId];
        return (g.to, g.amount);
    }

    /// @notice The largest fill `amount` order `id` can still take now (its `available` covers the
    /// amount plus a locker-paid premium at the schedule's current bps).
    function reservable(bytes32 id) external view returns (uint256 a) {
        PremiumTerms memory t = _premiums[id];
        uint256 avail = _orders[id].available;
        if (!t.lockerPays) return avail;
        uint16 bps = _bpsAt(t, block.timestamp);
        a = (avail * _BPS) / (_BPS + bps);
        if (_gross(true, bps, a + 1) <= avail) a += 1; // floor rounding can admit one more unit, never two
    }

    /// @notice v0.11 subsidy schedule: the first height at s0 / 2 (`subsidyZat` is s0).
    function nextHalvingHeight() external view returns (uint32) {
        return _hNext;
    }

    /// @notice v0.11 subsidy schedule: blocks between halvings from `nextHalvingHeight` on.
    function halvingInterval() external view returns (uint32) {
        return _halvingInterval;
    }

    /// @notice The modelled subsidy of Zcash block `height` (zat): what the settle rate scales by.
    function subsidyAt(uint256 height) external view returns (uint256) {
        return ZcashSubsidy.subsidyAt(height, _s0, _hNext, _halvingInterval);
    }

    function treasuryEpoch() external view returns (uint256) {
        return (block.timestamp - _capStartAt()) / _TREASURY_CAP_EPOCH;
    }

    function domainSeparator() external view returns (bytes32) {
        return _domainSeparatorV4();
    }
}
