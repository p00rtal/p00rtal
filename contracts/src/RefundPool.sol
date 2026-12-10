// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/// @title RefundPool: the gas refunds of protocol keepers (SPEC-contracts-v0.11 §2.8, item 33).
/// @notice One per chain. It holds ETH that anyone may add (`receive`), and pays it out only to
/// up to `MAX_CALLERS` immutable callers' keepers (in v0.11 the private pool, for folds: the
/// shortfall its tip doesn't cover), each within its own per-call gas cap and its own cap per
/// 30-day epoch. A later `DrillBoard` ships with a new RefundPool: callers never change.
///
/// `refund(to, gasUsed, kind, prepaid)` pays
///   (min(gasUsed, gasCap) + (to == tx.origin ? 21,000 : 0)) × min(tx.gasprice, basefee + tipCap)
///   + l1Allowance(kind) − prepaid (0 if negative),
/// cut to what the caller's epoch cap and the free balance leave. `prepaid` is what the caller
/// already paid the keeper for the same work (the pool's fold tips, v0.11 step 6), so the gas is
/// never paid twice. The L1 data fee is a fixed
/// per-kind allowance set at deploy from measured receipts (0 on L1): no oracle, no address to pin.
/// It returns what it paid (0 when empty or capped) and never reverts an authorised caller. The
/// counters are written first, then the ETH is pushed with a fixed stipend and no return data
/// copied; a refused push is credited for a pull `claim`. The caps count this contract's own
/// payments, never its balance, so force-fed ETH (selfdestruct, coinbase) only adds to what can
/// be paid within the same caps.
///
/// The one exit: the fee Safe may `withdraw` the free balance, only to itself (credits stay for
/// their owners). No owner, no pause, no upgrade.
contract RefundPool is ReentrancyGuard {
    struct CallerCap {
        address caller;
        uint64 gasCap; // the most gas one call refunds
        uint128 epochCap; // wei paid at most per 30-day epoch
    }

    uint256 public constant MAX_CALLERS = 4;
    uint256 public constant KINDS = 4;
    uint256 public constant EPOCH = 30 days;
    uint256 public constant INTRINSIC_GAS = 21_000;
    /// @notice Gas forwarded with a push, on top of the 2,300 stipend a value call carries.
    uint256 public constant PUSH_GAS = 5_000;

    address public immutable feeSafe;
    /// @notice The most priority fee per gas a refund pays above the base fee.
    uint256 public immutable tipCap;
    uint256 public immutable callerCount;
    address internal immutable _c0;
    address internal immutable _c1;
    address internal immutable _c2;
    address internal immutable _c3;
    uint256 internal immutable _gasCaps; // 4 × 64 bits, caller i at bits [64 i, 64 i + 64)
    uint256 internal immutable _epochCaps01; // 2 × 128 bits: callers 0 and 1
    uint256 internal immutable _epochCaps23; // callers 2 and 3
    uint256 internal immutable _l1Allowances; // 4 × 64 bits: wei per kind

    struct Usage {
        uint64 epoch;
        uint192 paid;
    }

    mapping(address => Usage) internal _usage;
    /// @notice Refunds whose push was refused, waiting for `claim`.
    mapping(address => uint256) public owed;
    uint256 public totalOwed;
    /// @notice ETH in through `receive` (force-fed ETH is not counted).
    uint256 public totalReceived;
    /// @notice ETH out to keepers: pushes plus claims.
    uint256 public totalPaid;
    uint256 public totalWithdrawn;

    event ToppedUp(address indexed from, uint256 amount);
    event Refunded(address indexed caller, address indexed to, uint256 kind, uint256 amount, bool pushed);
    event Claimed(address indexed by, address indexed to, uint256 amount);
    event Withdrawn(uint256 amount);

    error BadParams();
    error NotCaller();
    error NotFeeSafe();
    error NothingOwed();
    error ZeroAddress();
    error EthTransferFailed();

    /// @param callers 1..MAX_CALLERS distinct non-zero callers, each with gasCap > 0 and epochCap > 0
    /// @param l1Allowances wei per kind (the L1 data fee of that kind's transaction; 0 on L1)
    constructor(address feeSafe_, uint256 tipCap_, CallerCap[] memory callers, uint64[KINDS] memory l1Allowances) {
        uint256 n = callers.length;
        if (feeSafe_ == address(0) || tipCap_ > type(uint64).max || n == 0 || n > MAX_CALLERS) revert BadParams();
        address[MAX_CALLERS] memory who;
        uint256 gasCaps;
        uint256[2] memory caps;
        for (uint256 i; i < n; ++i) {
            CallerCap memory c = callers[i];
            if (c.caller == address(0) || c.gasCap == 0 || c.epochCap == 0) revert BadParams();
            for (uint256 j; j < i; ++j) {
                if (who[j] == c.caller) revert BadParams();
            }
            who[i] = c.caller;
            gasCaps |= uint256(c.gasCap) << (64 * i);
            caps[i / 2] |= uint256(c.epochCap) << (128 * (i % 2));
        }
        uint256 allowances;
        for (uint256 k; k < KINDS; ++k) {
            allowances |= uint256(l1Allowances[k]) << (64 * k);
        }
        feeSafe = feeSafe_;
        tipCap = tipCap_;
        callerCount = n;
        _c0 = who[0];
        _c1 = who[1];
        _c2 = who[2];
        _c3 = who[3];
        _gasCaps = gasCaps;
        _epochCaps01 = caps[0];
        _epochCaps23 = caps[1];
        _l1Allowances = allowances;
    }

    receive() external payable {
        totalReceived += msg.value;
        emit ToppedUp(msg.sender, msg.value);
    }

    /// @notice An authorised caller refunds its keeper `to` for `gasUsed` gas of work of `kind`,
    /// less `prepaid` wei the caller already paid it for that work. Returns the wei paid or
    /// credited (0 when empty, capped, covered by `prepaid` or `to` is 0).
    function refund(address to, uint256 gasUsed, uint256 kind, uint256 prepaid)
        external
        nonReentrant
        returns (uint256 amount)
    {
        uint256 i = _index(msg.sender); // reverts NotCaller: an unauthorised caller is never paid
        if (to == address(0) || to == address(this)) return 0;
        uint256 g = gasCap(i);
        if (gasUsed > g) gasUsed = g;
        if (to == tx.origin) gasUsed += INTRINSIC_GAS; // the keeper sent the transaction itself
        uint256 price = tx.gasprice;
        uint256 ceil = block.basefee + tipCap;
        if (price > ceil) price = ceil;
        amount = gasUsed * price + l1Allowance(kind);
        amount = amount > prepaid ? amount - prepaid : 0;
        Usage memory u = _usage[msg.sender];
        uint64 e = uint64(block.timestamp / EPOCH);
        if (u.epoch != e) {
            u.epoch = e;
            u.paid = 0;
        }
        uint256 room = epochCap(i) - u.paid;
        if (amount > room) amount = room;
        uint256 free = address(this).balance - totalOwed;
        if (amount > free) amount = free;
        if (amount == 0) return 0;
        // forge-lint: disable-next-line(unsafe-typecast) -- paid + amount <= epochCap < 2^128
        u.paid += uint192(amount);
        _usage[msg.sender] = u;
        bool ok;
        assembly ("memory-safe") {
            // A fixed stipend and no return data copied (evm-audit-dos: return bombs, gas griefing).
            ok := call(PUSH_GAS, to, amount, 0, 0, 0, 0)
        }
        if (ok) {
            totalPaid += amount;
        } else {
            owed[to] += amount;
            totalOwed += amount;
        }
        emit Refunded(msg.sender, to, kind, amount, ok);
    }

    /// @notice Pull a refund whose push was refused, to `to`.
    function claim(address payable to) external nonReentrant {
        if (to == address(0) || to == address(this)) revert ZeroAddress();
        uint256 a = owed[msg.sender];
        if (a == 0) revert NothingOwed();
        owed[msg.sender] = 0;
        totalOwed -= a;
        totalPaid += a;
        emit Claimed(msg.sender, to, a);
        (bool ok,) = to.call{value: a}("");
        if (!ok) revert EthTransferFailed();
    }

    /// @notice The decided emergency exit: the fee Safe takes the free balance, only to itself.
    function withdraw() external nonReentrant {
        if (msg.sender != feeSafe) revert NotFeeSafe();
        uint256 a = address(this).balance - totalOwed;
        totalWithdrawn += a;
        emit Withdrawn(a);
        (bool ok,) = feeSafe.call{value: a}("");
        if (!ok) revert EthTransferFailed();
    }

    // ------------------------------------------------------------------ views

    function callerAt(uint256 i) public view returns (address) {
        if (i == 0) return _c0;
        if (i == 1) return _c1;
        if (i == 2) return _c2;
        if (i == 3) return _c3;
        return address(0);
    }

    function isCaller(address a) external view returns (bool) {
        return a != address(0) && (a == _c0 || a == _c1 || a == _c2 || a == _c3);
    }

    function gasCap(uint256 i) public view returns (uint256) {
        return i < MAX_CALLERS ? uint64(_gasCaps >> (64 * i)) : 0;
    }

    function epochCap(uint256 i) public view returns (uint256) {
        if (i >= MAX_CALLERS) return 0;
        return uint128((i < 2 ? _epochCaps01 : _epochCaps23) >> (128 * (i % 2)));
    }

    /// @notice The fixed L1 data-fee allowance of `kind` (0 for a kind past KINDS).
    function l1Allowance(uint256 kind) public view returns (uint256) {
        return kind < KINDS ? uint64(_l1Allowances >> (64 * kind)) : 0;
    }

    /// @notice What `caller` was paid in the current epoch.
    function paidThisEpoch(address caller) external view returns (uint256) {
        Usage memory u = _usage[caller];
        return u.epoch == block.timestamp / EPOCH ? u.paid : 0;
    }

    function _index(address a) internal view returns (uint256) {
        if (a != address(0)) {
            if (a == _c0) return 0;
            if (a == _c1) return 1;
            if (a == _c2) return 2;
            if (a == _c3) return 3;
        }
        revert NotCaller();
    }
}
