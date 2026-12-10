// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {RefundPool} from "../src/RefundPool.sol";

/// Refuses every push; pulls its credit to another address.
contract Refuser {
    receive() external payable {
        revert("no");
    }

    function pull(RefundPool p, address payable to) external {
        p.claim(to);
    }
}

/// Burns every gas unit it is given.
contract GasBurner {
    receive() external payable {
        while (true) {}
    }
}

/// Returns 100 KB, so a caller that copied it would pay for the memory.
contract ReturnBomb {
    receive() external payable {
        assembly {
            return(0, 100000)
        }
    }
}

/// Force-feeds ETH: selfdestruct in the constructor sends it without a call (Cancun keeps that).
contract ForceFeeder {
    constructor(address payable to) payable {
        selfdestruct(to);
    }
}

/// A caller as the spec has callers do: try/catch with a gas cap, never failing itself.
contract CallerShim {
    RefundPool public pool;
    uint256 public lastPaid;
    bool public lastOk;

    function set(RefundPool p) external {
        pool = p;
    }

    function work(address keeper, uint256 gasUsed, uint256 kind, uint256 gasCap) external {
        try pool.refund{gas: gasCap}(keeper, gasUsed, kind, 0) returns (uint256 a) {
            lastPaid = a;
            lastOk = true;
        } catch {
            lastPaid = 0;
            lastOk = false;
        }
    }
}

/// SPEC-contracts-v0.11 §2.8: RefundPool (item 33), units and fuzz; invariants in
/// `RefundPoolInvariants`.
contract RefundPoolTest is Test {
    RefundPool internal pool;
    address internal feeSafe = makeAddr("fee-safe");
    address internal poolCaller = makeAddr("private-pool");
    address internal drill = makeAddr("drill-path");
    address internal keeper = makeAddr("keeper");
    address internal stranger = makeAddr("stranger");
    uint256 internal constant TIP_CAP = 2 gwei;
    uint64 internal constant GAS_CAP = 300_000;
    uint128 internal constant EPOCH_CAP = 1 ether;
    uint64 internal constant DRILL_GAS_CAP = 100_000;
    uint128 internal constant DRILL_CAP = 0.1 ether;

    function _caps() internal view returns (RefundPool.CallerCap[] memory c) {
        c = new RefundPool.CallerCap[](2);
        c[0] = RefundPool.CallerCap(poolCaller, GAS_CAP, EPOCH_CAP);
        c[1] = RefundPool.CallerCap(drill, DRILL_GAS_CAP, DRILL_CAP);
    }

    function _allow() internal pure returns (uint64[4] memory a) {
        a = [uint64(0), 1e12, 2e12, 3e12];
    }

    function setUp() public {
        vm.warp(1_800_000_000);
        pool = new RefundPool(feeSafe, TIP_CAP, _caps(), _allow());
        vm.deal(address(this), 100 ether);
        (bool ok,) = address(pool).call{value: 10 ether}("");
        assertTrue(ok);
        vm.fee(10 gwei);
        vm.txGasPrice(11 gwei);
    }

    function _refund(address caller, address to, uint256 gasUsed, uint256 kind) internal returns (uint256) {
        vm.prank(caller);
        return pool.refund(to, gasUsed, kind, 0);
    }

    // ------------------------------------------------------------------ constructor

    function test_constructor_refusals() public {
        RefundPool.CallerCap[] memory c = _caps();
        vm.expectRevert(RefundPool.BadParams.selector);
        new RefundPool(address(0), TIP_CAP, c, _allow());
        vm.expectRevert(RefundPool.BadParams.selector);
        new RefundPool(feeSafe, uint256(type(uint64).max) + 1, c, _allow());
        new RefundPool(feeSafe, type(uint64).max, c, _allow()); // the exact limit deploys
        vm.expectRevert(RefundPool.BadParams.selector);
        new RefundPool(feeSafe, TIP_CAP, new RefundPool.CallerCap[](0), _allow());
        RefundPool.CallerCap[] memory five = new RefundPool.CallerCap[](5);
        for (uint256 i; i < 5; ++i) {
            five[i] = RefundPool.CallerCap(address(uint160(0x100 + i)), 1, 1);
        }
        vm.expectRevert(RefundPool.BadParams.selector);
        new RefundPool(feeSafe, TIP_CAP, five, _allow());
        RefundPool.CallerCap[] memory four = new RefundPool.CallerCap[](4);
        for (uint256 i; i < 4; ++i) {
            four[i] = five[i];
        }
        RefundPool p4 = new RefundPool(feeSafe, TIP_CAP, four, _allow()); // MAX_CALLERS deploys
        assertEq(p4.callerAt(3), address(0x103));
        four[3].caller = four[0].caller; // a duplicate
        vm.expectRevert(RefundPool.BadParams.selector);
        new RefundPool(feeSafe, TIP_CAP, four, _allow());
        c[1].caller = address(0);
        vm.expectRevert(RefundPool.BadParams.selector);
        new RefundPool(feeSafe, TIP_CAP, c, _allow());
        c = _caps();
        c[0].gasCap = 0;
        vm.expectRevert(RefundPool.BadParams.selector);
        new RefundPool(feeSafe, TIP_CAP, c, _allow());
        c = _caps();
        c[1].epochCap = 0;
        vm.expectRevert(RefundPool.BadParams.selector);
        new RefundPool(feeSafe, TIP_CAP, c, _allow());
    }

    function test_packed_immutables_round_trip() public view {
        assertEq(pool.callerCount(), 2);
        assertEq(pool.callerAt(0), poolCaller);
        assertEq(pool.callerAt(1), drill);
        assertEq(pool.callerAt(2), address(0));
        assertEq(pool.gasCap(0), GAS_CAP);
        assertEq(pool.gasCap(1), DRILL_GAS_CAP);
        assertEq(pool.epochCap(0), EPOCH_CAP);
        assertEq(pool.epochCap(1), DRILL_CAP);
        assertEq(pool.epochCap(2), 0);
        for (uint256 k; k < 4; ++k) {
            assertEq(pool.l1Allowance(k), _allow()[k]);
        }
        assertEq(pool.l1Allowance(4), 0);
        assertTrue(pool.isCaller(drill));
        assertFalse(pool.isCaller(address(0)));
        assertFalse(pool.isCaller(stranger));
    }

    // ------------------------------------------------------------------ the amount

    /// v0.11 step 6: `prepaid` (the fold tips the keeper already got) comes off the gross, intrinsic
    /// gas and L1 allowance included; covered work is paid nothing and uses none of the cap.
    function test_prepaid_comes_off_the_gross() public {
        vm.prank(poolCaller, keeper);
        uint256 a = pool.refund(keeper, 100_000, 3, 1e14);
        assertEq(a, 121_000 * 11 gwei + 3e12 - 1e14);
        assertEq(pool.paidThisEpoch(poolCaller), a);
        vm.prank(poolCaller, keeper);
        assertEq(pool.refund(keeper, 100_000, 3, 121_000 * 11 gwei + 3e12), 0, "exactly covered");
        vm.prank(poolCaller);
        assertEq(pool.refund(keeper, 100_000, 0, 1 ether), 0, "over-covered");
        assertEq(pool.paidThisEpoch(poolCaller), a, "no cap used");
        assertEq(keeper.balance, a);
    }

    function testFuzz_prepaid_never_pays_twice(uint256 gasUsed, uint256 prepaid) public {
        gasUsed = bound(gasUsed, 0, GAS_CAP);
        prepaid = bound(prepaid, 0, 1 ether);
        vm.prank(poolCaller);
        uint256 a = pool.refund(keeper, gasUsed, 1, prepaid);
        uint256 gross = gasUsed * 11 gwei + 1e12;
        assertEq(a, gross > prepaid ? gross - prepaid : 0);
        assertLe(a + (prepaid < gross ? prepaid : gross), gross);
    }

    function test_refund_formula() public {
        // Another sender: no intrinsic gas; price = gasprice (11 gwei <= basefee + tip cap).
        uint256 a = _refund(poolCaller, keeper, 100_000, 0);
        assertEq(a, 100_000 * 11 gwei);
        assertEq(keeper.balance, a, "pushed");
        // The keeper sent the transaction: + 21,000.
        vm.prank(poolCaller, keeper);
        a = pool.refund(keeper, 100_000, 0, 0);
        assertEq(a, 121_000 * 11 gwei);
        // A tip above the cap is cut: price = basefee + 2 gwei.
        vm.txGasPrice(50 gwei);
        a = _refund(poolCaller, keeper, 100_000, 0);
        assertEq(a, 100_000 * 12 gwei);
        // The kind's L1 allowance is added; an unknown kind adds nothing.
        vm.txGasPrice(11 gwei);
        assertEq(_refund(poolCaller, keeper, 100_000, 3), 100_000 * 11 gwei + 3e12);
        assertEq(_refund(poolCaller, keeper, 100_000, 9), 100_000 * 11 gwei);
        // A zero or self recipient is refused quietly.
        assertEq(_refund(poolCaller, address(0), 100_000, 0), 0);
        assertEq(_refund(poolCaller, address(pool), 100_000, 0), 0);
    }

    /// The per-call gas cap: the nearest valid value, the exact limit and the first beyond it.
    function test_per_call_gas_cap_boundaries() public {
        assertEq(_refund(drill, keeper, DRILL_GAS_CAP - 1, 0), (DRILL_GAS_CAP - 1) * 11 gwei);
        assertEq(_refund(drill, keeper, DRILL_GAS_CAP, 0), DRILL_GAS_CAP * 11 gwei);
        assertEq(_refund(drill, keeper, DRILL_GAS_CAP + 1, 0), DRILL_GAS_CAP * 11 gwei);
        assertEq(_refund(drill, keeper, type(uint256).max, 0), DRILL_GAS_CAP * 11 gwei);
    }

    /// R1: a caller is paid at most its cap per 30-day epoch; the cap fills exactly, then pays 0,
    /// and the next epoch starts again. Callers' caps are separate.
    function test_epoch_cap_fills_exactly_then_resets() public {
        uint256 per = DRILL_GAS_CAP * 11 gwei; // 0.0011 ether
        uint256 paid;
        uint256 n;
        while (paid < DRILL_CAP) {
            paid += _refund(drill, keeper, DRILL_GAS_CAP, 0);
            ++n;
        }
        assertEq(paid, DRILL_CAP, "the last refund is cut to the room left");
        assertEq(n, DRILL_CAP / per + 1);
        assertEq(pool.paidThisEpoch(drill), DRILL_CAP);
        assertEq(_refund(drill, keeper, DRILL_GAS_CAP, 0), 0, "capped: 0, no revert");
        assertGt(_refund(poolCaller, keeper, 100_000, 0), 0, "another caller's cap is its own");
        // The next epoch.
        vm.warp((block.timestamp / 30 days + 1) * 30 days);
        assertEq(pool.paidThisEpoch(drill), 0);
        assertEq(_refund(drill, keeper, DRILL_GAS_CAP, 0), per);
    }

    function test_an_empty_pool_pays_zero_and_never_reverts() public {
        RefundPool p = new RefundPool(feeSafe, TIP_CAP, _caps(), _allow());
        vm.prank(poolCaller);
        assertEq(p.refund(keeper, 100_000, 1, 0), 0);
        // A little ETH: the refund is cut to it.
        (bool ok,) = address(p).call{value: 1 gwei}("");
        assertTrue(ok);
        vm.prank(poolCaller);
        assertEq(p.refund(keeper, 100_000, 1, 0), 1 gwei);
        assertEq(address(p).balance, 0);
    }

    /// R3: an unauthorised caller reverts and is never paid.
    function test_an_unauthorised_caller_is_never_paid() public {
        uint256 before = address(pool).balance;
        address[3] memory who = [stranger, feeSafe, address(0)];
        for (uint256 k; k < 3; ++k) {
            vm.prank(who[k]);
            vm.expectRevert(RefundPool.NotCaller.selector);
            pool.refund(who[k], 100_000, 0, 0);
        }
        assertEq(address(pool).balance, before);
        assertEq(pool.totalPaid(), 0);
    }

    // ------------------------------------------------------------------ push and pull

    function test_a_refused_push_is_credited_and_pulled() public {
        Refuser r = new Refuser();
        uint256 a = _refund(poolCaller, address(r), 100_000, 0);
        assertEq(a, 100_000 * 11 gwei);
        assertEq(pool.owed(address(r)), a);
        assertEq(pool.totalOwed(), a);
        assertEq(pool.totalPaid(), 0);
        address payable dest = payable(makeAddr("dest"));
        vm.expectRevert(RefundPool.ZeroAddress.selector);
        r.pull(pool, payable(address(0)));
        vm.expectRevert(RefundPool.ZeroAddress.selector);
        r.pull(pool, payable(address(pool)));
        r.pull(pool, dest);
        assertEq(dest.balance, a);
        assertEq(pool.owed(address(r)), 0);
        assertEq(pool.totalPaid(), a);
        vm.expectRevert(RefundPool.NothingOwed.selector);
        r.pull(pool, dest);
    }

    /// A recipient that burns gas or returns a bomb costs the caller at most the push's gas
    /// (PUSH_GAS plus the 2,300 stipend) above a recipient that refuses at once, and its refund
    /// is credited.
    function test_hostile_recipients_cost_the_caller_little() public {
        address[3] memory to = [address(new Refuser()), address(new GasBurner()), address(new ReturnBomb())];
        uint256 base;
        for (uint256 k; k < 3; ++k) {
            uint256 g = gasleft();
            uint256 a = _refund(poolCaller, to[k], 100_000, 0);
            uint256 used = g - gasleft();
            assertGt(a, 0);
            assertEq(pool.owed(to[k]), a, "credited");
            if (k == 0) base = used;
            else assertLe(used, base + pool.PUSH_GAS() + 2_300, "PUSH_GAS bounds the push");
            emit log_named_uint("refund gas, credited path", used);
        }
    }

    /// A caller in try/catch with a gas cap never fails, whatever the pool's state.
    function test_a_caller_in_try_catch_never_fails() public {
        CallerShim shim = new CallerShim();
        RefundPool.CallerCap[] memory c = new RefundPool.CallerCap[](1);
        c[0] = RefundPool.CallerCap(address(shim), GAS_CAP, 0.001 ether);
        RefundPool p = new RefundPool(feeSafe, TIP_CAP, c, _allow());
        shim.set(p);
        shim.work(keeper, 100_000, 0, 150_000); // empty
        assertTrue(shim.lastOk());
        assertEq(shim.lastPaid(), 0);
        (bool ok,) = address(p).call{value: 1 ether}("");
        assertTrue(ok);
        shim.work(keeper, 100_000, 0, 150_000);
        assertEq(shim.lastPaid(), 0.001 ether, "cut to the epoch cap");
        shim.work(keeper, 100_000, 0, 150_000);
        assertEq(shim.lastPaid(), 0, "capped");
        shim.work(keeper, 100_000, 0, 1_000); // too little gas: the catch path, no revert
        assertFalse(shim.lastOk());
        shim.work(address(new GasBurner()), 100_000, 0, 150_000);
        assertTrue(shim.lastOk());
    }

    // ------------------------------------------------------------------ force-feeding and exit

    /// Force-fed ETH (selfdestruct, coinbase) is not counted as received and moves no cap.
    function test_force_fed_eth_moves_no_cap() public {
        new ForceFeeder{value: 5 ether}(payable(address(pool)));
        vm.deal(address(pool), address(pool).balance + 1 ether); // a coinbase payment
        assertEq(address(pool).balance, 16 ether);
        assertEq(pool.totalReceived(), 10 ether, "only receive() counts");
        uint256 paid;
        for (uint256 i; i < 200; ++i) {
            paid += _refund(drill, keeper, DRILL_GAS_CAP, 0);
        }
        assertEq(paid, DRILL_CAP, "the cap is the cap");
        // R2 with the forced ETH counted in: balance + paid + withdrawn == everything that came in.
        assertEq(address(pool).balance + pool.totalPaid() + pool.totalWithdrawn(), 16 ether);
    }

    function test_withdraw_only_by_the_fee_safe_to_itself_keeping_credits() public {
        Refuser r = new Refuser();
        uint256 owedR = _refund(poolCaller, address(r), 100_000, 0);
        vm.prank(stranger);
        vm.expectRevert(RefundPool.NotFeeSafe.selector);
        pool.withdraw();
        vm.prank(poolCaller);
        vm.expectRevert(RefundPool.NotFeeSafe.selector);
        pool.withdraw();
        uint256 free = address(pool).balance - owedR;
        vm.prank(feeSafe);
        pool.withdraw();
        assertEq(feeSafe.balance, free);
        assertEq(address(pool).balance, owedR, "credits stay for their owners");
        assertEq(_refund(poolCaller, keeper, 100_000, 0), 0, "nothing free to pay");
        address payable dest = payable(makeAddr("dest"));
        r.pull(pool, dest);
        assertEq(dest.balance, owedR);
        assertEq(address(pool).balance, 0);
        assertEq(pool.totalWithdrawn(), free);
    }

    // ------------------------------------------------------------------ fuzz

    /// The amount is exactly min(formula, room, free) for every input in its domain.
    function testFuzz_refund_is_the_formula_cut_to_room_and_balance(
        uint256 gasUsed,
        uint256 basefee,
        uint256 gasprice,
        uint256 kind,
        bool selfSent,
        uint256 fund
    ) public {
        basefee = bound(basefee, 0, 1_000 gwei);
        gasprice = bound(gasprice, basefee, 2_000 gwei);
        kind = bound(kind, 0, 6);
        fund = bound(fund, 0, 2 ether);
        RefundPool p = new RefundPool(feeSafe, TIP_CAP, _caps(), _allow());
        (bool ok,) = address(p).call{value: fund}("");
        assertTrue(ok);
        vm.fee(basefee);
        vm.txGasPrice(gasprice);
        // gasUsed stays unbounded on purpose: the per-call cap is part of what is tested.
        uint256 g = (gasUsed > GAS_CAP ? GAS_CAP : gasUsed) + (selfSent ? 21_000 : 0);
        uint256 price = gasprice < basefee + TIP_CAP ? gasprice : basefee + TIP_CAP;
        uint256 exact = g * price + (kind < 4 ? _allow()[kind] : 0);
        if (exact > EPOCH_CAP) exact = EPOCH_CAP;
        if (exact > fund) exact = fund;
        if (selfSent) vm.prank(poolCaller, keeper);
        else vm.prank(poolCaller);
        uint256 a = p.refund(keeper, gasUsed, kind, 0);
        assertEq(a, exact);
        assertEq(p.paidThisEpoch(poolCaller), a);
        assertEq(address(p).balance + p.totalPaid(), fund);
    }
}
