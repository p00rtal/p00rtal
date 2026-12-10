// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {RefundPool} from "../src/RefundPool.sol";
import {Refuser, ForceFeeder} from "./RefundPool.t.sol";

/// Drives RefundPool with top-ups, force-fed ETH, refunds by its callers (to keepers, refusing
/// contracts and themselves as tx.origin), refunds attempted by strangers, pulls, the fee Safe's
/// withdrawals and time. Built for `fail_on_revert`: a stranger's refund is expected to revert.
contract RefundPoolHandler is Test {
    RefundPool internal pool;
    address internal feeSafe;
    address[2] internal callers;
    address[3] internal keepers;
    Refuser internal refuser;
    address internal constant STRANGER = address(0x57);

    // Ghost accounting: everything in (forced ETH included), out, and per caller and epoch.
    uint256 public ghostIn;
    uint256 public ghostPaid;
    uint256 public ghostWithdrawn;
    mapping(address => mapping(uint256 => uint256)) public paidIn; // caller => epoch => wei
    uint256 public strangerPaid;
    uint256 public maxOverCap; // the most any caller's epoch went past its cap (must stay 0)

    string[] public names;
    mapping(bytes32 => uint256) public calls;
    mapping(bytes32 => uint256) public noops;

    constructor(RefundPool p, address safe, address c0, address c1) {
        pool = p;
        feeSafe = safe;
        callers = [c0, c1];
        refuser = new Refuser();
        keepers = [address(0xE1), address(0xE2), address(refuser)];
        vm.deal(address(this), 1e9 ether);
        string[7] memory n = ["topUp", "forceFeed", "refund", "stranger", "claim", "withdraw", "warp"];
        for (uint256 i; i < n.length; ++i) {
            names.push(n[i]);
        }
    }

    function nameCount() external view returns (uint256) {
        return names.length;
    }

    function keeper(uint256 i) external view returns (address) {
        return keepers[i];
    }

    function _call(string memory n) internal {
        calls[keccak256(bytes(n))]++;
    }

    function _noop(string memory n) internal {
        noops[keccak256(bytes(n))]++;
    }

    function topUp(uint256 amount) external {
        _call("topUp");
        amount = bound(amount, 1, 5 ether);
        (bool ok,) = address(pool).call{value: amount}("");
        require(ok);
        ghostIn += amount;
    }

    /// selfdestruct, or a coinbase payment (vm.deal on top of the balance).
    function forceFeed(uint256 amount, bool coinbase) external {
        _call("forceFeed");
        amount = bound(amount, 1, 2 ether);
        if (coinbase) vm.deal(address(pool), address(pool).balance + amount);
        else new ForceFeeder{value: amount}(payable(address(pool)));
        ghostIn += amount;
    }

    function refund(uint256 c, uint256 k, uint256 gasUsed, uint256 kind, uint256 basefee, uint256 tip, bool self)
        external
    {
        _call("refund");
        address caller = callers[c % 2];
        address to = keepers[k % 3];
        basefee = bound(basefee, 0, 200 gwei);
        vm.fee(basefee);
        vm.txGasPrice(basefee + bound(tip, 0, 20 gwei));
        uint256 g = bound(gasUsed, 0, 2_000_000);
        uint256 owedBefore = pool.owed(to);
        uint256 balBefore = to.balance;
        kind = bound(kind, 0, 5); // bound() logs through the console: not inside the prank
        if (self && to != address(refuser)) vm.prank(caller, to);
        else vm.prank(caller);
        uint256 a = pool.refund(to, g, kind, 0);
        if (a == 0) _noop("refund");
        uint256 e = block.timestamp / pool.EPOCH();
        uint256 p = paidIn[caller][e] + a;
        paidIn[caller][e] = p;
        uint256 cap = pool.epochCap(c % 2);
        if (p > cap && p - cap > maxOverCap) maxOverCap = p - cap;
        if (to.balance - balBefore == a && a > 0) ghostPaid += a; // pushed
        else require(pool.owed(to) - owedBefore == a, "neither pushed nor credited");
        // The gas price stays for the fuzzer's next call, whose gas would then move ETH outside the handler.
        vm.fee(0);
        vm.txGasPrice(0);
    }

    /// R3: a stranger's refund reverts.
    function stranger(uint256 gasUsed) external {
        _call("stranger");
        uint256 before = address(pool).balance;
        gasUsed = bound(gasUsed, 0, 1_000_000);
        vm.prank(STRANGER, STRANGER);
        vm.expectRevert(RefundPool.NotCaller.selector);
        pool.refund(STRANGER, gasUsed, 0, 0);
        strangerPaid += before - address(pool).balance;
    }

    /// The refusing keeper pulls its credit; with none yet, it is first refunded (a push it refuses).
    function claim(uint256 seed, uint256 gasUsed) external {
        _call("claim");
        uint256 a = pool.owed(address(refuser));
        if (a == 0) {
            gasUsed = bound(gasUsed, 21_000, 400_000);
            vm.fee(1 gwei);
            vm.txGasPrice(2 gwei);
            vm.prank(callers[0]);
            uint256 got = pool.refund(address(refuser), gasUsed, 0, 0);
            vm.fee(0);
            vm.txGasPrice(0);
            uint256 e = block.timestamp / pool.EPOCH();
            paidIn[callers[0]][e] += got;
            uint256 cap = pool.epochCap(0);
            if (paidIn[callers[0]][e] > cap && paidIn[callers[0]][e] - cap > maxOverCap) {
                maxOverCap = paidIn[callers[0]][e] - cap;
            }
            a = pool.owed(address(refuser));
            if (a == 0) return _noop("claim"); // empty or capped
        }
        refuser.pull(pool, payable(address(uint160(0xD000 + seed % 4))));
        ghostPaid += a;
    }

    function withdraw() external {
        _call("withdraw");
        uint256 free = address(pool).balance - pool.totalOwed();
        if (free == 0) return _noop("withdraw");
        vm.prank(feeSafe);
        pool.withdraw();
        ghostWithdrawn += free;
    }

    function warp(uint256 dt) external {
        _call("warp");
        vm.warp(block.timestamp + bound(dt, 1 hours, 20 days));
    }
}

contract RefundPoolInvariants is Test {
    RefundPool internal pool;
    RefundPoolHandler internal h;
    address internal feeSafe = makeAddr("fee-safe");
    address internal c0 = makeAddr("private-pool");
    address internal c1 = makeAddr("drill-path");

    function setUp() public {
        vm.warp(1_800_000_000);
        RefundPool.CallerCap[] memory c = new RefundPool.CallerCap[](2);
        c[0] = RefundPool.CallerCap(c0, 400_000, 0.5 ether);
        c[1] = RefundPool.CallerCap(c1, 150_000, 0.05 ether);
        pool = new RefundPool(feeSafe, 2 gwei, c, [uint64(0), 1e12, 2e13, 3e14]);
        h = new RefundPoolHandler(pool, feeSafe, c0, c1);
        targetContract(address(h));
    }

    /// R1: paid per 30-day epoch never passes a caller's cap, and the contract's own counter agrees.
    function invariant_R1_epoch_caps() public view {
        assertEq(h.maxOverCap(), 0, "R1: a caller paid past its cap");
        uint256 e = block.timestamp / pool.EPOCH();
        assertEq(pool.paidThisEpoch(c0), h.paidIn(c0, e));
        assertEq(pool.paidThisEpoch(c1), h.paidIn(c1, e));
    }

    /// R2: balance + paid + withdrawn == everything that came in (forced ETH included), and the
    /// contract's counters match the ghost's.
    function invariant_R2_conservation() public view {
        assertEq(address(pool).balance + h.ghostPaid() + h.ghostWithdrawn(), h.ghostIn(), "R2");
        assertEq(pool.totalPaid(), h.ghostPaid());
        assertEq(pool.totalWithdrawn(), h.ghostWithdrawn());
        uint256 owed;
        for (uint256 i; i < 3; ++i) {
            owed += pool.owed(h.keeper(i));
        }
        assertEq(owed, pool.totalOwed(), "credits are the total owed");
        assertGe(address(pool).balance, pool.totalOwed(), "credits are held");
    }

    /// R3: no stranger was ever paid.
    function invariant_R3_only_callers_are_paid() public view {
        assertEq(h.strangerPaid(), 0);
    }

    function afterInvariant() external {
        if (!vm.envOr("P00R_INV_STATS", false)) return;
        uint256 n = h.nameCount();
        for (uint256 i; i < n; ++i) {
            string memory a = h.names(i);
            bytes32 key = keccak256(bytes(a));
            vm.writeLine(
                "out/inv-stats.txt",
                string.concat("RefundPoolInvariants ", a, " ", vm.toString(h.calls(key)), " ", vm.toString(h.noops(key)))
            );
        }
    }
}
