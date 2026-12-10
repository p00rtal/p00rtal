// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {R3Lib} from "../../src/registry/R3Lib.sol";
import {CheckpointRelay} from "../../src/registry/CheckpointRelay.sol";
import {CheckpointMirror} from "../../src/registry/CheckpointMirror.sol";
import {MirrorBase} from "./MirrorBase.sol";

/// Regression tests for the AI pre-audit of 2026-12-07 (AUDIT-ethskills-r3-2026-12-07), R-1: each
/// is the reviewer's PoC (`ops/audit-r3a.nRZ7`, `R3aMirrorPoc.t.sol`) with its exploit now failing.
contract AuditR3MirrorTest is MirrorBase {
    address internal ben = makeAddr("ben");

    function setUp() public {
        _deploy();
        _live();
    }

    /// R-1 M-1: the retirement carries `lastGood`'s checkpoint, so a claim between the last mirrored
    /// final below it and `lastGood` anchors on the L2 as it does on L1.
    function test_M1_lastGood_is_carried_by_the_retirement() public {
        uint64 id1 = _final(10); // h 110
        uint64 id2 = _final(10); // h 120, skipped by the relayer
        uint64 id3 = _final(10); // h 130, later found faulty
        assertTrue(_pushRun(B, id1, ben));
        assertTrue(_pushRun(B, id3, ben));
        lc.retire(2, id2); // FORK: lastGood = id2
        assertTrue(_run(B, _queueRetirement(B)));

        vm.chainId(B);
        assertTrue(mb.getEntry(id2).set, "lastGood stored off the tip history");
        assertTrue(mb.isAnchorUsable(id2));
        assertFalse(mb.isAnchorUsable(id3));
        (bool found, uint64 id, uint64 at) = mb.firstFinalAbove(115);
        assertTrue(found, "the L2 has the anchor L1 has");
        assertEq(id, id2);
        assertEq(at, block.timestamp);
        (found, id,) = mb.firstFinalAbove(105);
        assertTrue(found && id == id1, "below a mirrored final, as before");
        (found,,) = mb.firstFinalAbove(120);
        assertFalse(found, "nothing usable above lastGood");
        assertEq(mb.tipId(), id3, "the history is unchanged");
        (uint32 h, bytes32 bh,) = mb.finalCheckpoint(id2);
        assertEq(h, 120);
        assertEq(bh, keccak256(abi.encode("hash", id2)));
        assertEq(mb.anchorBlocks(id2), lc.anchorBlocks(id2));
        assertEq(mb.capHeight(), 120 + mb.RETIRE_GRACE_BLOCKS());
    }

    /// M-1, lagging mirror: `lastGood` above the mirrored tip extends the history.
    function test_M1_lastGood_above_the_tip_extends_the_history() public {
        uint64 id1 = _final(10);
        uint64 id2 = _final(10);
        _final(10);
        assertTrue(_pushRun(A, id1, ben));
        lc.retire(1, id2);
        assertTrue(_run(A, _queueRetirement(A)));
        vm.chainId(A);
        assertEq(ma.tipId(), id2);
        assertEq(ma.tipHistoryLength(), 2);
        (bool found, uint64 id,) = ma.firstFinalAbove(115);
        assertTrue(found && id == id2);
    }

    /// M-1: a `lastGood` L1 cannot anchor on (not final) travels as the record alone.
    function test_M1_unusable_lastGood_sends_the_record_only() public {
        uint64 id1 = _final(10);
        assertTrue(_pushRun(B, id1, ben));
        lc.retireAt(1, 99, GEN_H + 15); // not a final
        assertTrue(_run(B, _queueRetirement(B)));
        vm.chainId(B);
        assertEq(mb.retireKind(), 1);
        assertFalse(mb.getEntry(99).set);
    }

    /// R-1 M-2: the first accepted retirement is paid from the pool; a later one is not.
    function test_M2_first_retirement_is_paid() public {
        _fundPool(B, 1_000_000);
        uint64 id1 = _final(10);
        uint64 bad = _final(500);
        assertTrue(_pushRun(B, id1, ben));
        assertTrue(_pushRun(B, bad, ben));
        lc.retire(1, id1);
        vm.chainId(B);
        uint256 poolBefore = mb.pool();
        uint256 creditBefore = mb.credit(keeper);
        assertTrue(_run(B, _queueRetirement(B)));
        vm.chainId(B);
        uint256 pay = poolBefore * EPOCH_BPS / 10_000;
        if (pay > PUSH_CAP) pay = PUSH_CAP;
        assertGt(pay, 0);
        assertEq(mb.credit(keeper), creditBefore + pay, "the retirement push earns like a push");
        assertEq(mb.pool(), poolBefore - pay);
        assertTrue(mb.retired());
        assertFalse(mb.isAnchorUsable(bad));
        // A second retirement message is ignored and unpaid.
        assertTrue(_run(B, _queueRetirement(B)));
        vm.chainId(B);
        assertEq(mb.credit(keeper), creditBefore + pay);
    }

    /// M-2: once L1 has retired, a routine checkpoint push carries the retirement.
    function test_M2_a_routine_push_carries_the_retirement() public {
        _fundPool(A, 1_000_000);
        uint64 id1 = _final(10);
        uint64 bad = _final(500);
        assertTrue(_pushRun(A, id1, ben));
        assertTrue(_pushRun(A, bad, ben));
        lc.retire(1, id1);
        // The keeper's hourly push names some id; the relay sends the retirement instead.
        assertTrue(_pushRun(A, id1, ben));
        vm.chainId(A);
        assertEq(ma.retireKind(), 1);
        assertTrue(ma.retired());
        assertFalse(ma.isAnchorUsable(bad));
        assertGt(ma.credit(ben), 0);
    }

    /// R-1 L-1: a mirror that is not live, or live without a tip, reports retired (the escrow's
    /// entries wait), refuses pool funding until live, and sweeps its pool to the treasury once ended.
    function test_L1_not_live_is_closed_and_refuses_funding() public {
        vm.chainId(B);
        CheckpointMirror dead = new CheckpointMirror(_cfg(B, address(relay), address(tokB), escrowB));
        assertFalse(dead.live());
        assertTrue(dead.retired(), "entries wait for a live mirror with a tip");
        tokB.mint(address(this), 5_000);
        tokB.approve(address(dead), 5_000);
        vm.expectRevert(CheckpointMirror.NotLive.selector);
        dead.fundPool(5_000);
        vm.expectRevert(CheckpointMirror.NotEnded.selector);
        dead.sweepPool();
        // `mb` is live but holds no checkpoint yet: closed too, and funding is taken.
        assertTrue(mb.live());
        assertTrue(mb.retired());
        vm.chainId(L1);
        assertTrue(_pushRun(B, _final(10), ben));
        vm.chainId(B);
        assertFalse(mb.retired(), "open once a checkpoint is mirrored");
    }

    function test_L1_pool_sweeps_to_the_treasury_once_ended() public {
        _fundPool(B, 1_000_000);
        uint64 id1 = _final(10);
        assertTrue(_pushRun(B, id1, ben));
        vm.chainId(B);
        vm.expectRevert(CheckpointMirror.NotEnded.selector);
        mb.sweepPool();
        lc.retire(1, id1);
        assertTrue(_run(B, _queueRetirement(B)));
        vm.chainId(B);
        uint256 p = mb.pool();
        uint256 c = mb.credit(keeper);
        assertGt(p, 0);
        mb.sweepPool();
        assertEq(mb.pool(), 0);
        assertEq(tokB.balanceOf(treasury), p);
        assertEq(mb.credit(keeper), c, "earned credit stays");
        assertEq(tokB.balanceOf(address(mb)), mb.totalCredit(), "pool + credits = balance");
    }

    /// L-2 stays as documented (build record deviation 1): successor ids are refused.
    function test_L2_successor_ids_still_refused() public {
        uint64 sid = (uint64(1) << 56) | 1;
        vm.chainId(L1);
        vm.prank(keeper);
        vm.expectRevert(CheckpointRelay.BadId.selector);
        relay.push(B, sid, ben, MIN_GAS, 0, 0);
        assertTrue(R3Lib.aliasOf(address(relay)) != address(relay));
    }
}
