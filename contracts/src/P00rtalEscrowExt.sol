// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {P00rtalEscrowBase, ICapStart} from "./P00rtalEscrowBase.sol";
import {P00rtalEscrowExt2} from "./P00rtalEscrowExt2.sol";

/// @title P00rtalEscrowExt: fronting, gasless intents and nonces for `P00rtalEscrow`.
/// @notice Runs only by `delegatecall` from the escrow (its fallback), so every
/// function here acts on the escrow's storage and balance, at the escrow's address and in its
/// EIP-712 domain. Call these functions **on the escrow**; called on this contract directly they
/// revert (`NotDelegated`). See `P00rtalEscrowBase` for the split.
///
/// Fronting (`front`): the payout of a live fill can be sold for zZEC now. A fronter pays the
/// current payout holder at least the `minOut` it signed (EIP-712; EOA ECDSA only, v0.11
/// §2.3.11) and takes over the payout **and the right to claim**. `beneficiary`, and so
/// `fillBinding` and the Zcash memo, never change. The fronter carries the fill's risk: a slashed,
/// voided or expired fill pays nobody, so it must verify the payment before it fronts.
///
/// Gasless intents (`openWithSig`, `reserveWithSig`, `withdrawZzecWithSig`, `claimWithSig`): the
/// user signs an EIP-712 intent (the action and its parameters, `maxFee` in zZEC, an optional
/// `executor`, a nonce from the same Permit2-style bitmap as `front`, a deadline). Any worker
/// submits it, pays the gas (and, for a reserve or a claim, posts the bonds) and takes the fee
/// it asks, at most `maxFee`, from the action's own zZEC flow, minus the protocol's
/// `premiumShareBps` share of it (B10: an intent fee can't carry an unshared LP margin). No
/// oracle: the worker judges off-chain whether the fee covers its gas; on L1 (A15) the fee is also
/// capped by the call's gas at min(tx.gasprice, basefee + A) and the signed rate rung. The direct
/// calls (`open`, `reserve`, `withdrawZzec`) always remain.

contract P00rtalEscrowExt is P00rtalEscrowBase {
    using SafeERC20 for IERC20;

    /// @dev EIP-712, domain "0.0.11" (v0.11 §2.3.9, the type freeze). The nested `Order` and
    /// `PremiumSchedule` follow the primary type in name order. Every intent ends with the same
    /// envelope: `uint256 maxFee,address executor,uint256 nonce,uint256 deadline,uint64 openAfter,address integrator,uint16 integratorBps,uint8 ethZatRung`.
    bytes32 internal constant OPEN_INTENT_TYPEHASH = keccak256(
        "OpenIntent(Order order,PremiumSchedule premium,uint256 maxFee,address executor,uint256 nonce,uint256 deadline,uint64 openAfter,address integrator,uint16 integratorBps,uint8 ethZatRung)Order(uint8 direction,address locker,address taker,uint256 amount,uint256 minFill,bytes32 recvRoot,uint64 expiry,uint256 nonce,address agent)PremiumSchedule(uint16 startBps,uint16 endBps,uint32 duration)"
    );
    bytes32 internal constant PREMIUM_SCHEDULE_TYPEHASH = keccak256("PremiumSchedule(uint16 startBps,uint16 endBps,uint32 duration)");
    bytes32 internal constant RESERVE_INTENT_TYPEHASH = keccak256(
        "ReserveIntent(bytes32 orderId,uint256 amount,address beneficiary,uint16 premiumBps,uint256 maxFee,address executor,uint256 nonce,uint256 deadline,uint64 openAfter,address integrator,uint16 integratorBps,uint8 ethZatRung)"
    );
    bytes32 internal constant WITHDRAW_INTENT_TYPEHASH = keccak256(
        "WithdrawIntent(address owner,address to,uint256 amount,uint256 maxFee,address executor,uint256 nonce,uint256 deadline,uint64 openAfter,address integrator,uint16 integratorBps,uint8 ethZatRung)"
    );
    bytes32 internal constant CLAIM_INTENT_TYPEHASH = keccak256(
        "ClaimIntent(uint256 fillId,uint64 checkpointId,uint8 lane,bytes32 paymentTag,bytes32 dataHash,uint256 maxFee,address executor,uint256 nonce,uint256 deadline,uint64 openAfter,address integrator,uint16 integratorBps,uint8 ethZatRung)"
    );

    /// @notice `keccak256(abi.encode(p))` of the parameters this extension was built with. The
    /// escrow refuses an extension whose parameters differ from its own.
    bytes32 public immutable paramsHash;
    address private immutable _ext;

    /// @notice The second extension (v0.11 step 5, EIP-170): fronting, receiver release, nonces, disputes'
    /// commitments, the fill cap's governance and the views. Deployed here with the same parameters,
    /// so the deployer's nonces (and the deploy's address arithmetic) are unchanged.
    address public immutable ext2;

    constructor(Params memory p) P00rtalEscrowBase(p) {
        paramsHash = keccak256(abi.encode(p));
        _ext = address(this);
        ext2 = address(new P00rtalEscrowExt2(p));
    }

    /// @dev Selectors this extension doesn't have go on to `ext2`, still in the escrow's context.
    fallback() external {
        if (address(this) == _ext) revert NotDelegated(); // never on its own storage
        address x = ext2;
        // Memory-safe: it only uses memory past the free memory pointer, and never returns.
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            calldatacopy(ptr, 0, calldatasize())
            let ok := delegatecall(gas(), x, ptr, calldatasize(), 0, 0)
            returndatacopy(ptr, 0, returndatasize())
            switch ok
            case 0 { revert(ptr, returndatasize()) }
            default { return(ptr, returndatasize()) }
        }
    }

    /// @dev Called on this contract directly, a state change would act on the extension's own
    /// (empty, unused) storage and could strand tokens sent to it.
    modifier onlyDelegated() {
        if (address(this) == _ext) revert NotDelegated();
        _;
    }

    // ------------------------------------------------------------------ offers

    /// @notice Open an offer at 1:1 (no premium).
    function open(Order calldata o) external onlyDelegated nonReentrant returns (bytes32) {
        if (msg.sender != o.locker) revert NotLocker();
        return _open(o, PremiumSchedule(0, 0, 0));
    }

    /// @notice Open an offer with a premium schedule (v0.11 §2.3.3): linear from `p.startBps` to
    /// `p.endBps` over `p.duration` seconds from now, then held; both ends at most `maxPremiumBps`
    /// (Cap B), and `duration = 0` is a fixed premium (`startBps == endBps`). Paid by the locker if
    /// `o.direction == 0` and by the filler side if it is 1. A fill's premium is the schedule at its
    /// reservation. The order id is the same as `open`'s: a nonce opens one order. Only the
    /// premium up to `rewardPremiumCapBps` (Cap A) is shared and counted for points.
    function openWithPremium(Order calldata o, PremiumSchedule calldata p)
        external
        onlyDelegated
        nonReentrant
        returns (bytes32)
    {
        if (msg.sender != o.locker) revert NotLocker();
        return _open(o, p);
    }

    // ------------------------------------------------------------------ gasless intents

    /// @notice Gasless `openWithPremium`: the locker signs the EIP-712 `OpenIntent` (o, p, i)
    /// and any worker (or `i.executor` only) submits it. The escrow pulls `o.amount` from the
    /// locker into the offer and `fee` (at most `i.maxFee`) from the locker: the protocol's share
    /// of it is routed like the fee, the rest goes to the caller. The locker needs an allowance
    /// of `o.amount + i.maxFee` plus the integrator fee, `o.amount × i.integratorBps / 10⁴` (an
    /// EIP-2612 permit the worker submits first, if zZEC has one, needs no ETH either). A
    /// self-opened order with the same id makes this revert (`OrderExists`) without using the nonce.
    function openWithSig(
        Order calldata o,
        PremiumSchedule calldata p,
        Intent calldata i,
        uint256 fee,
        bytes calldata sig
    ) external onlyDelegated nonReentrant returns (bytes32 id) {
        uint256 g0 = gasleft();
        _useIntent(o.locker, _openIntentDigest(o, p, i), i, fee, sig);
        id = _open(o, p);
        uint256 share = _shareOf(fee);
        uint256 integ = (o.amount * i.integratorBps) / _BPS; // §2.3.4: on top, from the locker
        // `o.locker` signed this intent (checked above) for a fee of at most `i.maxFee`.
        // slither-disable-next-line arbitrary-send-erc20
        if (fee > share) _zZEC.safeTransferFrom(o.locker, msg.sender, fee - share);
        uint256 kept = share + integ;
        if (kept > 0) {
            uint256 before = _zZEC.balanceOf(address(this));
            // slither-disable-next-line arbitrary-send-erc20
            _zZEC.safeTransferFrom(o.locker, address(this), kept);
            if (_zZEC.balanceOf(address(this)) - before != kept) revert TransferAmountMismatch();
            if (share > 0) {
                _route(share);
                emit IntentFeeShared(msg.sender, share);
            }
            if (integ > 0) _payIntegrator(i.integrator, integ);
        }
        _checkFeeCap(g0, i, fee);
    }

    /// @notice Gasless fill: `reserveFor` authorized by the beneficiary's signature over
    /// the EIP-712 `ReserveIntent` (r, i), with an on-chain fee. The caller is the filler exactly as in
    /// `reserveFor` (it posts both bonds, picks `hPay`, claims, gets its bonds back) and, if the
    /// fill settles on its claim, takes `fee` (at most `i.maxFee`, at most the payout) out of the
    /// payout, minus the protocol's share. A released fill, or one the beneficiary had to claim
    /// itself (`claimWithSig`), pays it nothing. The signed `premiumBps` is a bound on the order's
    /// schedule now (below).
    ///
    /// The fee's only bound is the signed `maxFee` (and the payout), never A15's per-call cap: it
    /// also pays the claim and the finalize, two later transactions `gasleft()` here can't see
    /// (v0.11.1 item 87). The SDK signs `maxFee` for all three.
    ///
    /// The beneficiary pays ZEC only after the reservation, so it checks the fill first: the
    /// filler and an `hPay` it can still meet. If the filler withholds the claim, the beneficiary
    /// claims itself after `sponsorHeadStart` (`claimWithSig`).
    function reserveWithSig(ReserveIntent calldata r, uint32 hPay, Intent calldata i, uint256 fee, bytes calldata sig)
        external
        payable
        onlyDelegated
        nonReentrant
        returns (uint256 fillId)
    {
        // §2.3.3: the signed bps is a bound: the beneficiary's minimum (direction 0, the locker
        // pays it) or the paying side's maximum (direction 1).
        uint16 b = _bpsAt(_premiums[r.orderId], block.timestamp);
        if (_orders[r.orderId].direction == 0 ? b < r.premiumBps : b > r.premiumBps) revert BadPremium();
        _useIntent(r.beneficiary, _reserveIntentDigest(r, i), i, fee, sig);
        fillId = _reserve(r.orderId, r.amount, r.beneficiary, hPay);
        _setIntentFee(fillId, fee, i);
    }

    /// @notice Gasless withdrawal: `w.owner` signs the EIP-712 `WithdrawIntent` (w, i); any worker (or
    /// `i.executor` only) moves `w.amount` of the owner's zZEC credit out, `w.amount - fee` to
    /// `w.to` and `fee` (at most `i.maxFee`) minus the protocol's share to itself. Reverts,
    /// without using the nonce, if the credit is short (e.g. the owner already withdrew it itself).
    function withdrawZzecWithSig(WithdrawIntent calldata w, Intent calldata i, uint256 fee, bytes calldata sig)
        external
        onlyDelegated
        nonReentrant
    {
        uint256 g0 = gasleft();
        if (w.to == address(0)) revert ZeroAddress();
        uint256 integ = (w.amount * i.integratorBps) / _BPS; // §2.3.4: from the amount
        if (fee + integ > w.amount) revert FeeTooHigh();
        _useIntent(w.owner, _withdrawIntentDigest(w, i), i, fee, sig);
        uint256 c = _zzecCredit[w.owner];
        if (w.amount > c) revert BadAmount();
        _zzecCredit[w.owner] = c - w.amount;
        _totalZzecCredit -= w.amount;
        uint256 share = _shareOf(fee);
        uint256 out = w.amount - fee - integ;
        if (out > 0) _zZEC.safeTransfer(w.to, out);
        if (fee > share) _zZEC.safeTransfer(msg.sender, fee - share);
        if (share > 0) {
            _route(share);
            emit IntentFeeShared(msg.sender, share);
        }
        if (integ > 0) _payIntegrator(i.integrator, integ);
        emit Withdrawn(w.owner, w.to, 0, out);
        _checkFeeCap(g0, i, fee);
    }

    /// @notice The beneficiary's fallback claim (C-3). A sponsored fill (filler ≠ beneficiary,
    /// never fronted) whose sponsor hasn't claimed by `fallbackOpensAt(fillId)` (the first
    /// finalized checkpoint above `hProof`, plus `sponsorHeadStart`) can be claimed by its
    /// beneficiary: it signs the EIP-712 `ClaimIntent` (c, i) and any worker submits it with the
    /// claim `data` (`keccak256(data) == c.dataHash`), posting fresh bonds (`fillBond` ETH as
    /// `msg.value` and the zZEC bond). The executor becomes the claim's poster and the fill's bond
    /// owner: its bonds come back at settlement with `fee` (net of the protocol's share) out of
    /// the payout, and are slashed 50/50 if the claim is false. `fillBinding`, the memo and the
    /// statement are unchanged (they name the original filler).
    ///
    /// The sponsor never profits from withholding, and the beneficiary's side never profits from
    /// the sponsor's bonds:
    /// - with no live claim (it withheld), its bonds are forfeited now as on expiry (ETH burned,
    ///   zZEC to the header pool) and its intent fee lapses;
    /// - with its claim challenged and unanswered past `respondWindow` (a withheld opening, or a
    ///   bogus claim to block this one), the beneficiary may replace it. The sponsor's claim is
    ///   not slashed (audit M-2: the challenger may be the beneficiary's sybil, and the late
    ///   window hasn't run): its bonds are forfeited as on expiry, the challenger gets only its
    ///   own bond back, and nobody earns dispute points. A sponsor of a Lane P/Z fill should hold
    ///   the payer's opening before it claims, so it can answer in the first stage;
    /// - a pending or proven sponsor claim can't be replaced: it settles and pays the
    ///   beneficiary.
    ///
    /// As for a reserve intent, the fee is bounded by the signed `maxFee` alone (it pays the
    /// finalize too), and it replaces the reserve intent's: the beneficiary signed both.
    function claimWithSig(
        ClaimIntent calldata c,
        bytes calldata data,
        Intent calldata i,
        uint256 fee,
        bytes calldata sig
    ) external payable onlyDelegated nonReentrant {
        uint256 fillId = c.fillId;
        Fill storage f = _fills[fillId];
        Rights storage r = _rights[fillId];
        if (f.status != FillStatus.Reserved || r.holder != address(0) || r.fallbackClaim || f.filler == f.beneficiary) {
            revert BadStatus();
        }
        if (keccak256(data) != c.dataHash) revert BadData();
        uint256 opens = _fallbackOpensAt(fillId);
        if (opens == 0 || block.timestamp < opens) revert TooEarly();
        _useIntent(f.beneficiary, _claimIntentDigest(c, i), i, fee, sig);

        ClaimStatus cs = f.claimStatus;
        if (cs == ClaimStatus.Challenged) {
            if (block.timestamp <= f.challengedAt + _respondWindow) revert TooEarly();
            uint256 chBond = _claimChallengeBond[fillId];
            delete _claimChallengeBond[fillId];
            _creditEth(f.challenger, chBond);
            f.claimStatus = ClaimStatus.None;
        } else if (cs != ClaimStatus.None) {
            revert BadStatus();
        }
        uint256 zBond = _fillZzecBond(f.amount);
        _totalFillBonds -= zBond;
        _forfeitBonds(fillId, zBond);
        _takeBonds(f.amount);
        r.fallbackClaim = true;
        r.executorFee = 0;
        _setIntentFee(fillId, fee, i);
        // A replaced claim was posted while claims were open; the fallback may follow it.
        _postClaim(fillId, c.checkpointId, c.lane, c.paymentTag, data, cs == ClaimStatus.None);
        r.claimedBy = msg.sender;
        emit FallbackClaimed(fillId, msg.sender);
    }

    /// @dev Records the executor's fee, which the fill's bond owner takes from the payout at
    /// settlement, and (§2.3.4) the integrator's. Both are checked against the payout at the full
    /// protocol fee, so they always fit. A claim intent that names an integrator replaces the
    /// reserve intent's; one that names none keeps it.
    function _setIntentFee(uint256 fillId, uint256 fee, Intent calldata i) internal {
        uint256 amount = _fills[fillId].amount;
        uint256 integ = (amount * i.integratorBps) / _BPS;
        // forge-lint: disable-next-line(unsafe-typecast) -- <= amount * 50 / 10^4 < 2^64
        if (integ != 0) _integratorFee[fillId] = IntegratorFee(i.integrator, uint88(integ));
        else integ = _integratorFee[fillId].amount;
        if (fee == 0 && integ == 0) return;
        (bool lp, uint16 bps) = _fillPremium(fillId);
        (uint256 toHolder,,,,) = _payout(lp, bps, amount);
        if (fee + integ > toHolder) revert FeeTooHigh();
        // forge-lint: disable-next-line(unsafe-typecast) -- <= toHolder < 2^65
        _rights[fillId].executorFee = uint88(fee);
    }

    /// @dev A15: on L1 the executor's fee is at most what the call's gas costs at the capped price.
    /// Open and withdraw intents only: each is the executor's one transaction.
    function _checkFeeCap(uint256 g0, Intent calldata i, uint256 fee) internal view {
        if (fee > _feeCap(g0, i.ethZatRung)) revert FeeTooHigh();
    }

    /// @dev The envelope every v0.11 intent ends with (its fields' encoding, in type order).
    function _env(Intent calldata i) internal pure returns (bytes memory) {
        return abi.encode(
            i.maxFee, i.executor, i.nonce, i.deadline, i.openAfter, i.integrator, i.integratorBps, i.ethZatRung
        );
    }

    function _openIntentDigest(Order calldata o, PremiumSchedule calldata p, Intent calldata i)
        internal
        view
        returns (bytes32)
    {
        bytes32 ph = keccak256(abi.encode(PREMIUM_SCHEDULE_TYPEHASH, p.startBps, p.endBps, p.duration));
        return _hashTypedDataV4(keccak256(bytes.concat(abi.encode(OPEN_INTENT_TYPEHASH, _orderHash(o), ph), _env(i))));
    }

    function _reserveIntentDigest(ReserveIntent calldata r, Intent calldata i) internal view returns (bytes32) {
        return _hashTypedDataV4(
            keccak256(
                bytes.concat(
                    abi.encode(RESERVE_INTENT_TYPEHASH, r.orderId, r.amount, r.beneficiary, r.premiumBps), _env(i)
                )
            )
        );
    }

    function _withdrawIntentDigest(WithdrawIntent calldata w, Intent calldata i) internal view returns (bytes32) {
        return _hashTypedDataV4(
            keccak256(bytes.concat(abi.encode(WITHDRAW_INTENT_TYPEHASH, w.owner, w.to, w.amount), _env(i)))
        );
    }

    function _claimIntentDigest(ClaimIntent calldata c, Intent calldata i) internal view returns (bytes32) {
        return _hashTypedDataV4(
            keccak256(
                bytes.concat(
                    abi.encode(CLAIM_INTENT_TYPEHASH, c.fillId, c.checkpointId, c.lane, c.paymentTag, c.dataHash),
                    _env(i)
                )
            )
        );
    }

    /// @dev The core's `capStart` (audit L-2): this contract was deployed earlier, so its own
    /// immutable would put intent-fee shares into a later treasury epoch than the core's.
    function _capStartAt() internal view override returns (uint256) {
        return ICapStart(address(this)).capStart();
    }

    /// @dev Checks a gasless intent and uses its nonce. The whole action reverts if anything after
    /// it fails, so the nonce is used only if the action succeeds.
    function _useIntent(address signer, bytes32 digest, Intent calldata i, uint256 fee, bytes calldata sig) internal {
        if (block.timestamp > i.deadline) revert SignatureExpired();
        if (i.executor != address(0) && i.executor != msg.sender) revert NotExecutor();
        if (fee > i.maxFee) revert FeeTooHigh();
        if (i.integratorBps > _MAX_INTEGRATOR_BPS || (i.integrator == address(0) && i.integratorBps != 0)) {
            revert BadIntegrator();
        }
        if (!_validSig(signer, digest, sig)) revert BadSignature();
        _useNonce(signer, i.nonce);
        emit IntentExecuted(signer, msg.sender, i.nonce, fee);
        // R6 (§2.3.12): an `executor = 0` intent with `openAfter` set goes through the rotation: its
        // step holders first, then the open race, with misses recorded. Skipped when `openAfter == 0`
        // (the rotation would return at once) and when the chain has no rotation.
        if (i.executor == address(0) && i.openAfter != 0 && address(_rotation) != address(0)) {
            _rotation.checkAndRecord(digest, i.openAfter, msg.sender, fee, i.maxFee);
        }
    }

}
