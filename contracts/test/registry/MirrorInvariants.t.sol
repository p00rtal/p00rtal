// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {R3Lib} from "../../src/registry/R3Lib.sol";
import {CheckpointMirror} from "../../src/registry/CheckpointMirror.sol";
import {ZZecL2} from "../../src/registry/ZZecL2.sol";
import {MirrorBase} from "./MirrorBase.sol";
import {QueueOpPortal, MockLightClient} from "./LaneMocks.sol";

/// The mirror under a random L1 light client (finals, one retirement) and random message
/// delivery on both rollup paths: delayed, reordered, duplicated, lost, back-dated by the L2
/// sequencer, forged by other senders; the relay pool funded, paid, withdrawn and forfeited.
contract MirrorHandler is MirrorBase {
    struct Arrival {
        uint64 l1Time;
        uint64 l2Time;
    }

    mapping(uint256 => mapping(uint64 => Arrival)) internal _arrival; // dest => id => times
    mapping(uint256 => mapping(uint256 => uint64)) internal _queuedId; // dest => queue index => id
    mapping(uint256 => mapping(uint256 => uint64)) internal _queuedTime;
    uint256 public vForged;
    uint256 public calls;

    constructor() {
        _deploy();
        _live();
        _fundPool(B, 5_000_000);
        _fundPool(A, 5_000_000);
    }

    function _d(uint256 x) internal pure returns (uint256) {
        return x % 2 == 0 ? B : A;
    }

    function m(uint256 d) external view returns (CheckpointMirror) {
        return _m(d);
    }

    function tok(uint256 d) external view returns (ZZecL2) {
        return _tok(d);
    }

    function lightClient() external view returns (MockLightClient) {
        return lc;
    }

    function arrival(uint256 d, uint64 id) external view returns (uint64, uint64) {
        Arrival memory a = _arrival[d][id];
        return (a.l1Time, a.l2Time);
    }

    // ---------------------------------------------------------------- L1

    function finalizeNext(uint32 gap) external {
        calls++;
        if (lc.retireKind() != 0) return;
        uint32 h = lc.heightOf(lc.tipId());
        gap = uint32(bound(gap, 1, 500));
        if (uint256(h) + gap >= MAX_H) return;
        _final(gap);
    }

    function retire(uint256 seed) external {
        calls++;
        if (lc.retireKind() != 0 || lastId == 0 || seed % 8 != 0) return; // rare: one in eight tries
        lc.retire(1, uint64(seed % (lastId + 1)));
    }

    // ---------------------------------------------------------------- pushes and delivery

    function push(uint256 d, uint256 idSeed, uint256 ben) external {
        calls++;
        d = _d(d);
        uint64 id = uint64(idSeed % (lastId + 1));
        if (!lc.isAnchorUsable(id)) return;
        uint256 q = _queuePush(d, id, address(uint160(0xBE00 + ben % 3)));
        _queuedId[d][q] = id + 1; // 0 = not a checkpoint push
        _queuedTime[d][q] = uint64(block.timestamp);
    }

    /// The keeper's usual job: push the newest usable final and run it at once.
    function pushRunLatest(uint256 d, uint256 ben) external {
        calls++;
        d = _d(d);
        uint64 id = lc.tipId();
        if (lc.retireKind() != 0) (id,) = lc.lastGood();
        uint256 q = _queuePush(d, id, address(uint160(0xBE00 + ben % 3)));
        uint64 t = uint64(block.timestamp);
        CheckpointMirror mm = _m(d);
        (uint256 len, bool had) = _before(mm);
        if (_run(d, q)) _recordNew(d, mm, len, had, t);
    }

    function pushRetirement(uint256 d) external {
        calls++;
        d = _d(d);
        if (lc.retireKind() == 0) return;
        uint256 q = _queueRetirement(d);
        _queuedTime[d][q] = uint64(block.timestamp);
    }

    /// The history length, and whether L1's `lastGood` is already stored (a retirement message
    /// stores it, off the history when below the tip: audit R-1 M-1).
    function _before(CheckpointMirror mm) internal view returns (uint256 len, bool had) {
        len = mm.tipHistoryLength();
        if (lc.retireKind() != 0) {
            (uint64 g,) = lc.lastGood();
            had = mm.getEntry(g).set;
        } else {
            had = true;
        }
    }

    function _recordNew(uint256 d, CheckpointMirror mm, uint256 len, bool had, uint64 l1t) internal {
        if (mm.tipHistoryLength() == len + 1) {
            _arrival[d][mm.tipId()] = Arrival(l1t, uint64(block.timestamp));
        } else if (!had) {
            (uint64 g,) = lc.lastGood();
            if (mm.getEntry(g).set) _arrival[d][g] = Arrival(l1t, uint64(block.timestamp));
        }
    }

    /// Run queued message `q`, its L2 block stamped `back` seconds behind (a back-dated sequencer).
    function run(uint256 d, uint256 q, uint256 back) external {
        calls++;
        d = _d(d);
        uint256 n = d == B ? portal.length() : inbox.length();
        if (n == 0) return;
        q %= n;
        if (d == B && portal.message(q).done) return;
        uint256 t = block.timestamp;
        uint256 b = bound(back, 0, 24 hours);
        if (b > t) b = t;
        vm.warp(t - b);
        CheckpointMirror mm = _m(d);
        (uint256 len, bool had) = _before(mm);
        if (_run(d, q)) _recordNew(d, mm, len, had, _queuedTime[d][q]);
        vm.warp(t);
    }

    function runStarved(uint256 d, uint256 q) external {
        calls++;
        d = _d(d);
        if (d == B) {
            uint256 n = portal.length();
            if (n == 0) return;
            q %= n;
            QueueOpPortal.Message memory msg_ = portal.message(q);
            if (msg_.done) return;
            portal.markDone(q);
            vm.chainId(B);
            vm.prank(msg_.from);
            (bool ok,) = msg_.to.call{gas: 25_000}(msg_.data);
            ok;
            vm.chainId(L1);
        } else {
            uint256 n = inbox.length();
            if (n == 0) return;
            _redeem(inbox, q % n, A, 25_000);
        }
    }

    function forge(uint256 d, uint256 who, uint32 height) external {
        calls++;
        d = _d(d);
        address[3] memory c =
            [address(relay), address(uint160(R3Lib.aliasOf(address(relay))) + 1), address(uint160(who | 1))];
        address caller = c[who % 3];
        if (caller == R3Lib.aliasOf(address(relay))) return;
        CheckpointMirror mm = _m(d);
        vm.chainId(d);
        vm.prank(caller);
        try mm.receiveCheckpoint(99_999, height, bytes32(0), bytes32(0), 1, 0, caller) {
            vForged++;
        } catch {}
        vm.prank(caller);
        try mm.receiveRetirement(1, 0, 0, 0, CheckpointMirror.Entry(0, 0, 0, 0, false, 0, 0), caller) {
            vForged++;
        } catch {}
        vm.chainId(L1);
    }

    // ---------------------------------------------------------------- the pool

    function fund(uint256 d, uint96 amount) external {
        calls++;
        _fundPool(_d(d), bound(amount, 0, 1e9));
    }

    function withdraw(uint256 d, uint256 ben) external {
        calls++;
        d = _d(d);
        address who = address(uint160(0xBE00 + ben % 3));
        vm.chainId(d);
        vm.prank(who);
        _m(d).withdraw(who);
        vm.chainId(L1);
    }

    function forfeit(uint256 d, uint256 ben) external {
        calls++;
        d = _d(d);
        vm.chainId(d);
        vm.prank(d == B ? escrowB : escrowA);
        _m(d).forfeitFeeShares(address(uint160(0xBE00 + ben % 3)));
        vm.chainId(L1);
    }

    function warp(uint256 dt) external {
        calls++;
        vm.warp(block.timestamp + bound(dt, 1, 2 days));
    }
}

/// Gate L-31's property suite: 256 runs × 64 calls (profile r3).
contract MirrorInvariantsTest is StdInvariant, Test {
    MirrorHandler internal h;
    uint256 internal constant B = R3Lib.BASE_SEPOLIA;
    uint256 internal constant A = R3Lib.ARBITRUM_SEPOLIA;

    function setUp() public {
        h = new MirrorHandler();
        targetContract(address(h));
        bytes4[] memory sel = new bytes4[](12);
        sel[0] = MirrorHandler.finalizeNext.selector;
        sel[1] = MirrorHandler.retire.selector;
        sel[2] = MirrorHandler.push.selector;
        sel[3] = MirrorHandler.pushRetirement.selector;
        sel[4] = MirrorHandler.run.selector;
        sel[5] = MirrorHandler.runStarved.selector;
        sel[6] = MirrorHandler.forge.selector;
        sel[7] = MirrorHandler.fund.selector;
        sel[8] = MirrorHandler.withdraw.selector;
        sel[9] = MirrorHandler.forfeit.selector;
        sel[10] = MirrorHandler.warp.selector;
        sel[11] = MirrorHandler.pushRunLatest.selector;
        targetSelector(FuzzSelector(address(h), sel));
    }

    function _each(function(uint256) internal view f) internal view {
        f(B);
        f(A);
    }

    /// Every mirrored checkpoint is an L1 final with the same height, hash, root and anchorBlocks;
    /// heights strictly increase along the mirror's history.
    function invariant_mirror_is_a_sublist_of_L1_finals() public view {
        _each(_sublist);
    }

    function _sublist(uint256 d) internal view {
        CheckpointMirror mm = h.m(d);
        MockLightClient lc = h.lightClient();
        uint256 n = mm.tipHistoryLength();
        uint256 seen;
        uint32 prev;
        bool first = true;
        for (uint64 id; id <= 70; ++id) {
            CheckpointMirror.Entry memory e = mm.getEntry(id);
            if (!e.set) continue;
            assertTrue(lc.isFinal(id));
            (uint32 hh, bytes32 bh, bytes32 root) = lc.finalCheckpoint(id);
            assertEq(e.height, hh);
            assertEq(e.blockHash, bh);
            assertEq(e.ironwoodRoot, root);
            assertEq(e.anchorBlocks, lc.anchorBlocks(id));
            if (!first) assertGt(e.height, prev, "ids and heights rise together");
            (prev, first) = (e.height, false);
            seen++;
        }
        // Every history id was visited; the one stored entry off the history is the retirement's
        // `lastGood` (audit R-1 M-1).
        if (seen != n) {
            assertEq(seen, n + 1, "at most one entry off the history");
            assertTrue(mm.retireKind() != 0);
            (uint64 g,) = mm.lastGood();
            assertTrue(mm.getEntry(g).set);
        }
    }

    /// `finalizedAt = max(L2 time at arrival, L1 push time)`: a back-dated L2 block never moves it earlier.
    function invariant_finalizedAt_is_max_of_times() public view {
        _each(_times);
    }

    function _times(uint256 d) internal view {
        CheckpointMirror mm = h.m(d);
        for (uint64 id; id <= 70; ++id) {
            CheckpointMirror.Entry memory e = mm.getEntry(id);
            if (!e.set) continue;
            (uint64 l1t, uint64 l2t) = h.arrival(d, id);
            assertEq(e.l1Time, l1t);
            assertEq(e.finalizedAt, l1t > l2t ? l1t : l2t);
            assertGe(e.finalizedAt, e.l1Time);
        }
    }

    /// Once the retirement is mirrored, nothing above L1's `lastGood` anchors.
    function invariant_retirement_bounds_anchors() public view {
        _each(_retired);
    }

    function _retired(uint256 d) internal view {
        CheckpointMirror mm = h.m(d);
        if (mm.retireKind() == 0) return;
        (uint64 lgId, uint32 lgH) = h.lightClient().lastGood();
        (uint64 mId, uint32 mH) = mm.lastGood();
        assertEq(mId, lgId);
        assertEq(mH, lgH);
        for (uint64 id; id <= 70; ++id) {
            CheckpointMirror.Entry memory e = mm.getEntry(id);
            if (e.set && e.height > lgH) assertFalse(mm.isAnchorUsable(id));
        }
        (bool found, uint64 fid,) = mm.firstFinalAbove(0);
        if (found) assertLe(mm.getEntry(fid).height, lgH);
        assertLe(mm.capHeight(), uint256(lgH) + 144);
    }

    /// One line per run (`out/inv-stats.txt`): what the run exercised.
    function afterInvariant() public {
        CheckpointMirror b = h.m(B);
        CheckpointMirror a = h.m(A);
        vm.writeLine(
            "./out/inv-stats.txt",
            string.concat(
                "Mirror calls=", vm.toString(h.calls()), " l1Finals=", vm.toString(uint256(h.lightClient().tipId())),
                " mirrored=", vm.toString(b.tipHistoryLength() + a.tipHistoryLength()), " retiredL1=",
                vm.toString(uint256(h.lightClient().retireKind())), " retiredMirrors=",
                vm.toString(uint256(b.retireKind()) + a.retireKind()), " credits=",
                vm.toString(b.totalCredit() + a.totalCredit())
            )
        );
    }

    function invariant_only_the_aliased_relay_writes() public view {
        assertEq(h.vForged(), 0);
    }

    /// The pool's token balance is exactly pool + unwithdrawn credits.
    function invariant_relay_pool_conservation() public view {
        _each(_pool);
    }

    function _pool(uint256 d) internal view {
        CheckpointMirror mm = h.m(d);
        assertEq(h.tok(d).balanceOf(address(mm)), mm.pool() + mm.totalCredit());
    }
}
