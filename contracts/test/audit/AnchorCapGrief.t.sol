// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Base} from "../Base.t.sol";
import {P00rtalEscrowBase} from "../../src/P00rtalEscrowBase.sol";
import {deployEscrow} from "../../script/EscrowDeploy.sol";

/// Audit v0.07 H-1 / M-3 (r2 PoCs), as regressions for v0.08. In v0.07 the C-5 per-anchor cap
/// was charged at claim time, so a locker filling every new anchor with its own true self-fills
/// made a victim's paid claim revert until claims closed, and the fill expired. The hourly cap
/// was first come, first served. v0.08 queues both caps (FIFO, assigned at post time): a full cap
/// delays a claim and never refuses it, and a waiting claim keeps its fill alive. Mainnet-like
/// parameters: 25 bps fee, κ = 0.5, subsidy 0.52 ZEC, 25 s blocks (144 blocks per hourly
/// checkpoint), maxFill = fillCap = 10 ZEC, settle rate 37.5 ZEC per hour.
contract AnchorCapGriefTest is Base {
    bytes internal constant DATA = hex"c0ffee";
    address internal mallory = makeAddr("mallory"); // locker of the victim's order + self-filler
    address internal vic = makeAddr("vic"); // honest ZEC payer
    uint256 internal constant FILL = 10e8;
    uint32 internal constant BLOCKS_PER_CP = 144; // one hour of 25 s blocks

    function setUp() public override {
        super.setUp();
        P00rtalEscrowBase.Params memory p = _escParams(25, 7, PREMIUM_SHARE_BPS);
        p.anchorCapBps = 5_000;
        p.subsidyZat = 52_083_333;
        p.maxFill = FILL;
        p.initialFillCap = FILL;
        p.settleCapPerHour = (5_000 * 144 * uint256(52_083_333)) / 10_000; // 37.5 ZEC, the deploy formula
        escrow = deployEscrow(p);
        deal(address(token), mallory, 1_000e8);
        deal(address(token), vic, 100e8);
        vm.deal(mallory, 10 ether);
        vm.deal(vic, 1 ether);
    }

    function _claim(address who, uint256 f, uint64 cp, bytes32 tag) internal {
        _markPaymentTrue(f, cp, 1, tag, DATA); // every claim here is TRUE (real self-payments)
        vm.prank(who);
        escrow.claim(f, cp, 1, tag, DATA);
    }

    function _capNow() internal view returns (uint256) {
        return escrow.capacityAt(uint256(lc.tipHeight()) + DEPTH);
    }

    /// H-1 fixed: mallory squats the first anchor (and the queue far past it) with 40 true
    /// self-fills; vic's paid claim is still accepted, waits in the queue, survives claimsClosed and
    /// settles once the tip has grown, and the squat bought mallory nothing but delay.
    function test_anchorCap_squat_delays_but_never_expires_paid_fill() public {
        _checkpoint(GENESIS + BLOCKS_PER_CP);
        bytes32 victimOrder = _open(_order(mallory, FILL, 1e8));
        bytes32 own = _open(_order(mallory, 400e8, 2e8));
        uint256 vf = _reserve(vic, victimOrder, FILL);
        uint256[] memory a = new uint256[](40);
        for (uint256 i; i < 40; ++i) {
            a[i] = _reserve(mallory, own, FILL);
        }
        uint32 h = escrow.getFill(vf).hPay + CONF;
        uint64 cp = _checkpoint(h);
        for (uint256 i; i < 40; ++i) {
            _claim(mallory, a[i], cp, _ftag(keccak256(abi.encode("m", i)))); // atomically with the finalize
        }
        (uint256 q,) = escrow.queueEnds();
        assertGt(q, _capNow() + FILL, "the queue is far past what this tip covers");

        _claim(vic, vf, cp, _ftag("vic")); // v0.07: AnchorCapReached
        (uint256 vEnd,) = escrow.claimSlot(vf);
        assertEq(vEnd, q + FILL, "behind every squatting claim");

        // Claims close; the waiting claim keeps the fill alive.
        while (!escrow.claimsClosed(vf)) {
            h += BLOCKS_PER_CP;
            _checkpoint(h);
        }
        vm.expectRevert(P00rtalEscrowBase.BadStatus.selector);
        escrow.expireFill(vf);
        if (_capNow() < vEnd) {
            vm.expectRevert(P00rtalEscrowBase.AnchorCapReached.selector);
            escrow.finalizeClaim(vf);
        }
        while (_capNow() < vEnd) {
            h += BLOCKS_PER_CP;
            _checkpoint(h);
        }
        vm.warp(vm.getBlockTimestamp() + 1 days); // past every settle-time slot
        escrow.finalizeClaim(vf);
        assertEq(uint8(escrow.getFill(vf).status), uint8(P00rtalEscrowBase.FillStatus.Settled));
        assertGt(escrow.zzecCredit(vic), 0, "vic is paid");
    }

    /// M-3 fixed: mallory's three claims, posted after vic's, can't take vic's settle-time slot by
    /// finalizing first at the top of an hour.
    function test_settleCap_fifo_not_monopolised_by_self_fills() public {
        _checkpoint(GENESIS + BLOCKS_PER_CP);
        bytes32 own = _open(_order(mallory, 40e8, 2e8));
        bytes32 honestOrder = _open(_order(lp, FILL, 1e8));
        uint256[] memory a = new uint256[](4);
        for (uint256 i; i < 4; ++i) {
            a[i] = _reserve(mallory, own, FILL);
        }
        uint256 hf = _reserve(vic, honestOrder, FILL);
        uint32 h = escrow.getFill(hf).hPay + CONF;
        uint64 cp1 = _checkpoint(h);
        _claim(vic, hf, cp1, _ftag("v"));
        uint64 cp2 = _checkpoint(h + BLOCKS_PER_CP);
        _claim(mallory, a[1], cp2, _ftag("m1"));
        _claim(mallory, a[2], cp2, _ftag("m2"));
        _claim(mallory, a[3], cp2, _ftag("m3"));
        (, uint256 vNb) = escrow.claimSlot(hf);
        for (uint256 i = 1; i < 4; ++i) {
            (, uint256 nb) = escrow.claimSlot(a[i]);
            assertGt(nb, vNb, "every later claim's slot is after vic's");
        }
        (uint256 q,) = escrow.queueEnds();
        while (_capNow() < q) _checkpoint(lc.tipHeight() + BLOCKS_PER_CP);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        vm.warp(((vm.getBlockTimestamp() / 1 hours) + 1) * 1 hours);
        escrow.finalizeClaim(a[1]);
        escrow.finalizeClaim(a[2]);
        escrow.finalizeClaim(a[3]);
        escrow.finalizeClaim(hf); // v0.07: SettleCapReached for the rest of the hour
        assertEq(uint8(escrow.getFill(hf).status), uint8(P00rtalEscrowBase.FillStatus.Settled));
    }
}
