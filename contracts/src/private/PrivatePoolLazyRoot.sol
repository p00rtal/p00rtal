// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IPoolVerifier} from "./IPoolVerifier.sol";
import {PrivatePool} from "./PrivatePool.sol";
import {IWorkRewards} from "../interfaces/IWorkRewards.sol";
import {IEntrySwitch} from "../interfaces/IEntrySwitch.sol";

interface IFoldRefund {
    function refund(address to, uint256 gasUsed, uint256 kind, uint256 prepaid) external returns (uint256);
}

interface IFoldRewardsPool {
    function pool() external view returns (address);
}

/// @title PrivatePoolLazyRoot (v0.2 prototype, v0.11 fold credit)
/// @notice LOCAL TESTING PROTOTYPE. Unaudited; nothing here holds value. The v0.1 pool with a lazy
/// root: `deposit` and `transact` insert their leaves into the frontier (about one hash a leaf,
/// amortized) but no longer fold the frontier into a new root. Anyone may call `foldRoot`, which
/// folds the current frontier and records the root, exactly as v0.1 did after every transaction.
/// A note becomes spendable at the first fold after its insertion. Numbers and the option study:
/// docs/records/BENCH-private-pool-v0.2.md (Study 3).
/// @dev What does not change: the circuit, the verifier, the proofs, every check in `transact`, the
/// leaf positions and the frontier. What changes: `Deposited.rootSeq` / `Transacted.rootSeq` are
/// the latest *folded* root (which does not yet include the new leaves); a wallet waits for a
/// `RootFolded` with `size > leafIndex` and builds its path over the first `size` leaves.
/// - `foldRoot` takes no input, so no caller can choose a root, include a subset or skip a leaf;
///   a keeper can only delay, and anyone can fold at full cost.
/// - It reverts `NothingToFold` when no leaf arrived since the last fold, so the 256-root ring can
///   only rotate as fast as leaves arrive (each costing a deposit or a proof).
///
/// v0.11 (SPEC-contracts-v0.11 §2.10, items 31, 32, 34):
/// - **Credited folds (count trigger).** A fold is credited when at least `CREDIT_LEAVES` (26,
///   13 transactions) are pending, or the oldest pending leaf is at least `tMax` old (immutable
///   per chain: L1 12 h, Base 8 h, Arbitrum 48 h). It earns `rewards.onFoldSlot(keeper, hours
///   since the last credited fold, capped at tMax)` in the checkpoint kind, so a chain pays at
///   most 168 points a week. `foldCredited` is the race-safe call: it reverts `NotCreditable`
///   instead of folding uncredited.
/// - **Fold tip.** A transaction may attach `foldTip` wei (bound by `extHash`; `msg.value ==
///   gasDrop + foldTip`). Tips accrue in `foldPot`; a credited fold credits the whole pot to its
///   keeper (pull: `claimTips`). `stats(day)` counts paying transactions and credited folds, so
///   the SDK can set the divisor; the pool reads no price and sets no minimum tip.
/// - **Fold gas.** A credited fold then asks the `refundPool` only for its gas less the pot it was
///   paid (`prepaid`), so gas is never paid twice; at most one refunded fold per block.
/// - **Switch.** `deposit` refuses while the switch pauses the CHAIN scope; `transact` never does.
/// - Hooks are called with fixed gas and no return data copied; a failing hook never blocks a fold.
contract PrivatePoolLazyRoot is PrivatePool {
    /// @notice Pending leaves that make a fold credited (13 two-leaf transactions).
    uint256 public constant CREDIT_LEAVES = 26;
    uint256 public constant MAX_T_MAX = 48 hours;
    uint256 public constant HOOK_GAS = 100_000;
    uint256 public constant REFUND_GAS = 150_000;
    /// @notice Gas the in-call measure misses: the refund call itself, dispatch and calldata.
    /// Measured from a cold state (`FoldCredit.t`, test_refund_overhead_measured): 24,356 + 64 in
    /// the steady state; the very first refund of a pool costs about 38,000 more (zero-to-nonzero
    /// counters), once.
    uint256 public constant REFUND_OVERHEAD = 25_000;
    uint256 public constant REFUND_KIND = 0;
    uint256 public constant STATS_PERIOD = 1 days;
    uint8 internal constant _SWITCH_CHAIN = 1; // EntrySwitch mask: SCOPE_CHAIN

    struct FoldConfig {
        address rewards; // WorkerRewards (0 = none); must name this pool as its `pool`
        address refundPool; // RefundPool with this pool as a caller (0 = none; may be predicted)
        address entrySwitch; // EntrySwitch (0 = none)
        uint256 tMax; // seconds: the age that credits a fold of any size, 1 h .. 48 h
        // Audit v0.11 M-3: the least deposit per asset, in asset-id order (empty: no minimum, 1
        // base unit); each 1 .. its deposit cap.
        uint256[] minDeposits;
    }

    struct DayStats {
        uint128 payingTxs; // transactions with a nonzero fold tip
        uint128 creditedFolds;
    }

    /// @notice Leaves covered by the latest recorded root (packs into the slot of `size`, `rootSeq`).
    uint64 public foldedSize;
    /// @notice When the oldest pending leaf arrived (same slot; meaningful while leaves pend).
    uint64 public firstPendingAt;

    address public immutable rewards;
    address public immutable refundPool;
    address public immutable entrySwitch;
    uint256 public immutable tMax;
    uint256 internal immutable minDeposit1;
    uint256 internal immutable minDeposit2;
    uint256 internal immutable minDeposit3;
    uint256 internal immutable minDeposit4;

    /// @notice Tips not yet credited to a keeper (wei).
    uint128 public foldPot;
    uint64 public lastCreditedAt;
    uint64 public lastRefundBlock;
    /// @notice Tips credited to keepers, and how much of that they claimed (P3).
    uint256 public tipsCredited;
    uint256 public tipsClaimed;
    mapping(address keeper => uint256) public tipsOwed;
    mapping(uint256 day => DayStats) public stats;

    event RootFolded(uint256 indexed rootSeq, uint256 root, uint256 size);
    event FoldCredited(address indexed keeper, uint256 points, uint256 tips);
    event FoldHookFailed(bytes4 selector);
    event TipsClaimed(address indexed keeper, address indexed to, uint256 amount);

    error NothingToFold();
    error NotCreditable();
    error EntriesPaused();
    error HookGas();
    error NothingOwed();
    error TipTransferFailed();

    constructor(
        IPoolVerifier verifier_,
        IERC20[] memory tokens,
        uint256[] memory depositCaps,
        uint256[] memory poolCaps,
        FoldConfig memory f
    ) PrivatePool(verifier_, tokens, depositCaps, poolCaps) {
        if (f.tMax < 1 hours || f.tMax > MAX_T_MAX) revert BadConfig();
        if (f.rewards != address(0) && IFoldRewardsPool(f.rewards).pool() != address(this)) revert BadConfig();
        uint256 n = tokens.length;
        uint256[4] memory m = [uint256(1), 1, 1, 1];
        if (f.minDeposits.length != 0) {
            if (f.minDeposits.length != n) revert BadConfig();
            for (uint256 i; i < n; ++i) {
                if (f.minDeposits[i] == 0 || f.minDeposits[i] > depositCaps[i]) revert BadConfig();
                m[i] = f.minDeposits[i];
            }
        }
        minDeposit1 = m[0];
        minDeposit2 = m[1];
        minDeposit3 = m[2];
        minDeposit4 = m[3];
        rewards = f.rewards;
        refundPool = f.refundPool;
        entrySwitch = f.entrySwitch;
        tMax = f.tMax;
        lastCreditedAt = uint64(block.timestamp);
    }

    /// @notice Folds the frontier of the current tree into its root and records it. Permissionless.
    /// Credited (points, the pot, the refund) when `creditable()`.
    function foldRoot() external nonReentrant returns (uint256 seq, uint256 root) {
        return _fold(false);
    }

    /// @notice As `foldRoot`, but reverts `NotCreditable` unless the fold is credited: a keeper's
    /// race-safe call (a fold someone else made first reverts cheaply).
    function foldCredited() external nonReentrant returns (uint256 seq, uint256 root) {
        return _fold(true);
    }

    /// @notice Pull the tips credited to the caller, to `to`.
    function claimTips(address payable to) external nonReentrant {
        uint256 a = tipsOwed[msg.sender];
        if (a == 0) revert NothingOwed();
        tipsOwed[msg.sender] = 0;
        tipsClaimed += a;
        emit TipsClaimed(msg.sender, to, a);
        (bool ok,) = to.call{value: a}("");
        if (!ok) revert TipTransferFailed();
    }

    /// @notice Leaves inserted since the last fold (not yet spendable).
    function pendingLeaves() external view returns (uint256) {
        return size - foldedSize;
    }

    /// @notice Whether a fold now would be credited: 26 pending leaves, or the oldest one tMax old.
    function creditable() public view returns (bool) {
        uint256 pending = size - foldedSize;
        return pending >= CREDIT_LEAVES || (pending > 0 && block.timestamp >= uint256(firstPendingAt) + tMax);
    }

    /// @notice The points a credited fold would earn now.
    function foldPoints() public view returns (uint256 pts) {
        pts = (block.timestamp - lastCreditedAt) / 1 hours;
        uint256 cap = tMax / 1 hours;
        if (pts > cap) pts = cap;
    }

    function _fold(bool mustCredit) internal returns (uint256 seq, uint256 root) {
        uint256 g0 = gasleft();
        uint256 n = size;
        if (n == foldedSize) revert NothingToFold();
        bool credited = creditable();
        if (mustCredit && !credited) revert NotCreditable();
        seq = super._pushRoot(n);
        foldedSize = uint64(n);
        root = roots[seq % ROOT_HISTORY];
        emit RootFolded(seq, root, n);
        if (credited) _credit(g0);
    }

    /// @dev Points, the pot and the refund of a credited fold. Enough gas is required for both
    /// hooks, so a keeper can't starve them to reset the clock for nothing; with neither hook set
    /// (the demo pools) there is nothing to starve, so nothing is held back (audit v0.11 I-30).
    function _credit(uint256 g0) internal {
        if (
            (rewards != address(0) || refundPool != address(0))
                && gasleft() < (HOOK_GAS + REFUND_GAS) * 64 / 63 + 30_000
        ) revert HookGas();
        uint256 pts = foldPoints();
        lastCreditedAt = uint64(block.timestamp);
        stats[block.timestamp / STATS_PERIOD].creditedFolds += 1;
        uint256 pot = foldPot;
        if (pot != 0) {
            foldPot = 0;
            tipsCredited += pot;
            tipsOwed[msg.sender] += pot;
        }
        emit FoldCredited(msg.sender, pts, pot);
        if (rewards != address(0) && pts != 0) {
            _hook(rewards, HOOK_GAS, abi.encodeCall(IWorkRewards.onFoldSlot, (msg.sender, pts)));
        }
        if (refundPool != address(0) && block.number != lastRefundBlock) {
            lastRefundBlock = uint64(block.number);
            uint256 used = g0 - gasleft() + REFUND_OVERHEAD;
            _hook(refundPool, REFUND_GAS, abi.encodeCall(IFoldRefund.refund, (msg.sender, used, REFUND_KIND, pot)));
        }
    }

    /// @dev A fixed-gas call that copies no return data; a failure is logged, never propagated.
    function _hook(address target, uint256 gas_, bytes memory data) internal {
        bool ok;
        assembly ("memory-safe") {
            ok := call(gas_, target, 0, add(data, 0x20), mload(data), 0, 0)
        }
        // forge-lint: disable-next-line(unsafe-typecast)
        if (!ok) emit FoldHookFailed(bytes4(data)); // data is an abi.encodeCall: >= 4 bytes
    }

    function _minDeposit(uint256 id) internal view override returns (uint256) {
        if (id == 1) return minDeposit1;
        if (id == 2) return minDeposit2;
        if (id == 3) return minDeposit3;
        return minDeposit4;
    }

    /// @dev The switch's CHAIN scope gates deposits only (fail-open with no switch).
    function _beforeDeposit() internal view override {
        if (entrySwitch != address(0) && !IEntrySwitch(entrySwitch).isOpen(_SWITCH_CHAIN)) revert EntriesPaused();
    }

    function _onFoldTip(uint256 tip) internal override {
        // forge-lint: disable-next-line(unsafe-typecast) -- tips are uint96; 2^128 wei is never reached
        foldPot += uint128(tip);
        stats[block.timestamp / STATS_PERIOD].payingTxs += 1;
    }

    /// @dev Lazy: record the new size only (and when the first pending leaf arrived). Returns the
    /// latest folded root's sequence number.
    function _pushRoot(uint256 n) internal override returns (uint256 seq) {
        if (size == foldedSize) firstPendingAt = uint64(block.timestamp);
        size = uint64(n);
        return rootSeq;
    }
}
