// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {Base} from "./Base.t.sol";
import {P00rtalEscrow} from "../src/P00rtalEscrow.sol";
import {P00rtalEscrowBase} from "../src/P00rtalEscrowBase.sol";
import {deployEscrow} from "../script/EscrowDeploy.sol";
import {IZcashProofVerifier} from "../src/interfaces/IZcashProofVerifier.sol";
import {IWorkRewards} from "../src/interfaces/IWorkRewards.sol";

contract TreasuryCapTest is Base {
    uint16 internal constant FEE = 100; // 1%: a 200 ZEC fill pays 2 ZEC fee, 1 ZEC treasury share
    uint256 internal salt;

    function _escP(uint256 cap, address overflow_) internal view returns (P00rtalEscrowBase.Params memory p) {
        p = _escParams(FEE, 7, 1_500);
        p.treasuryCapPerEpoch = cap;
        p.overflow = overflow_;
    }

    function _esc(uint256 cap, address overflow_) internal returns (P00rtalEscrow) {
        return deployEscrow(_escP(cap, overflow_));
    }

    function _fill(uint256 amount) internal {
        deal(address(token), user, amount);
        bytes32 id = _open(_order(user, amount, _minFillFor(amount)));
        uint256 f = _reserve(lp, id, amount);
        uint64 cp = _anchorFor(f);
        vm.prank(lp);
        escrow.claim(f, cp, 1, _ftag(keccak256(abi.encode("tag", ++salt))), hex"c0ffee");
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        escrow.finalizeClaim(f);
    }

    function _split(uint256 cap) internal returns (uint256 toTreasury, uint256 toOverflow) {
        escrow = _esc(cap, overflowSink);
        _fill(200e8);
        return (escrow.zzecCredit(treasury), escrow.zzecCredit(overflowSink));
    }

    /// Treasury share is exactly 1e8. Cap one below, at, and one above that boundary.
    function test_cap_boundary_splits_exactly() public {
        (uint256 tr, uint256 ov) = _split(1e8 - 1);
        assertEq(tr, 1e8 - 1);
        assertEq(ov, 1);
        (tr, ov) = _split(1e8);
        assertEq(tr, 1e8);
        assertEq(ov, 0);
        (tr, ov) = _split(1e8 + 1);
        assertEq(tr, 1e8);
        assertEq(ov, 0);
        assertEq(escrow.treasuryTaken(0), 1e8);
        assertEq(escrow.poolDue(), 1e8, "the header-pool half is never capped");
    }

    function test_cap_accumulates_within_epoch_and_resets_after_30_days() public {
        escrow = _esc(1.5e8, overflowSink);
        _fill(200e8);
        _fill(200e8);
        assertEq(escrow.zzecCredit(treasury), 1.5e8);
        assertEq(escrow.zzecCredit(overflowSink), 0.5e8);
        assertEq(_x2().treasuryEpoch(), 0);
        vm.warp(escrow.capStart() + 30 days);
        assertEq(_x2().treasuryEpoch(), 1);
        _fill(200e8);
        assertEq(escrow.zzecCredit(treasury), 2.5e8, "fresh cap in the new epoch");
        assertEq(escrow.zzecCredit(overflowSink), 0.5e8);
        // The overflow contract pulls its credit like any creditor.
        vm.prank(overflowSink);
        escrow.withdrawZzec(overflowSink);
        assertEq(token.balanceOf(overflowSink), 0.5e8);
    }

    function test_overflow_to_header_pool_when_overflow_is_light_client() public {
        escrow = _esc(0.25e8, address(lc));
        _fill(200e8);
        assertEq(escrow.zzecCredit(treasury), 0.25e8);
        assertEq(escrow.zzecCredit(address(lc)), 0);
        assertEq(escrow.poolDue(), 1e8 + 0.75e8);
        uint256 before = lc.pool();
        escrow.flushPool();
        assertEq(lc.pool() - before, 1.75e8);
    }

    function testFuzz_cap_conserves_value(uint256 cap, uint256 a1, uint256 a2) public {
        cap = bound(cap, 1, 10e8);
        a1 = bound(a1, 1, MAX_FILL);
        a2 = bound(a2, 1, MAX_FILL);
        escrow = _esc(cap, overflowSink);
        _fill(a1);
        _fill(a2);
        uint256 tr = escrow.zzecCredit(treasury);
        uint256 ov = escrow.zzecCredit(overflowSink);
        uint256 f1 = (a1 * FEE) / 10_000;
        uint256 f2 = (a2 * FEE) / 10_000;
        assertLe(tr, cap);
        assertEq(tr + ov, f1 / 2 + f2 / 2, "treasury + overflow = the treasury half");
        assertEq(tr, f1 / 2 + f2 / 2 < cap ? f1 / 2 + f2 / 2 : cap);
        // The LP's credit holds its zZEC bonds too (returned on settlement).
        assertEq(escrow.zzecCredit(lp) - _zb(a1) - _zb(a2) + tr + ov + escrow.poolDue(), a1 + a2, "value conserved");
        assertEq(escrow.totalFillBonds(), 0);
        assertEq(token.balanceOf(address(escrow)), escrow.totalLocked() + escrow.totalZzecCredit() + escrow.poolDue());
    }

    function test_constructor_checks() public {
        _expectBadParams(_escP(0, overflowSink));
        _expectBadParams(_escP(1, address(0)));
    }
}
