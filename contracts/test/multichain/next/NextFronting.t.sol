// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {console2} from "forge-std/Test.sol";
import {R3Lib} from "../../../src/registry/R3Lib.sol";
import {L1ToL2} from "../../../src/registry/L1ToL2.sol";
import {P00lLib} from "../../../src/multichain/P00lLib.sol";
import {PrivatePoolV2XF} from "../../../src/multichain/next/PrivatePoolV2XF.sol";
import {P00lOutboxF} from "../../../src/multichain/next/P00lOutboxF.sol";
import {P00lInboxF} from "../../../src/multichain/next/P00lInboxF.sol";
import {P00lHubL1F} from "../../../src/multichain/next/P00lHubL1F.sol";
import {RootMsgF, P00lLibF, IP00lHubF} from "../../../src/multichain/next/P00lLibF.sol";
import {MockDisputeGame} from "../../../src/multichain/next/P00lMocksF.sol";
import {NextBase} from "./NextBase.sol";

/// DESIGN-root-fronting-v0.1 §11, items 1–8 and 10 (9 is NextFrontingFuzz / NextFrontingInvariants),
/// and the audit's next-version fixes MC-02, MC-04, MC-05 where they touch these contracts.
contract NextFrontingTest is NextBase {
    function setUp() public {
        _deploy();
    }

    /// One user exit A -> B of 100 units of asset 0 and 1 unit of asset 1, pushed; returns the OP item.
    function _userExits() internal returns (uint256 q) {
        _exit(A, 0, D0c, 1000);
        _exit(A, 1, D1b, 10);
        q = _push(A, CARRIER);
    }

    function _bal(uint256 c, uint256 ai, address a) internal returns (uint256) {
        vm.chainId(c);
        return tk[c][ai].balanceOf(a);
    }

    // ------------------------------------------------------------------ 1. happy path

    function test_1_happyPath() public {
        _seedFronter(3);
        uint256 f0 = _bal(B, 0, FRONTER);
        uint256 f1 = _bal(B, 1, FRONTER);
        assertEq(f0, 3 * D0c);
        uint256 q = _userExits();
        RootMsgF memory m = _provisional(q);
        uint256 k = _front(m);
        P00lInboxF.Segment memory s = inbox[B].segment(0, k);
        assertEq(s.delta[0], D0c, "delta 0");
        assertEq(s.delta[1], D1b, "delta 1");
        assertEq(s.feeDelta[0], uint256(D0c) * BPS_AB0 / 10_000, "front fee 0 (28 bps)");
        assertEq(s.feeDelta[1], uint256(D1b) * BPS_AB1 / 10_000, "front fee 1 (38 bps)");
        assertEq(_bal(B, 0, FRONTER), f0 - D0c, "fronter paid delta 0");
        // A claim under the fronted root, claimDelay + ringStep later, withdraws.
        _claim(B, 0, D0c, USER);
        _claim(B, 1, D1b, USER);
        assertEq(_bal(B, 0, USER), D0c, "user claimed on B before the canonical root");
        _checkSupply(0);
        _checkSupply(1);
        // Days later the canonical root arrives and settles the segment.
        vm.warp(vm.getBlockTimestamp() + 5 days);
        uint256 carrier0 = _bal(B, 0, CARRIER);
        assertTrue(_deliver(_finalizeForward(q)), "canonical delivery");
        assertEq(uint8(inbox[B].segment(0, k).status), uint8(P00lInboxF.Status.Settled), "settled");
        assertEq(_bal(B, 0, FRONTER), f0 + s.feeDelta[0], "fronter repaid delta + front fee");
        assertEq(_bal(B, 1, FRONTER), f1 + s.feeDelta[1], "fronter repaid delta + front fee (1)");
        assertEq(_bal(B, 0, CARRIER), carrier0 + 1000, "carriers paid the carry fee, not the front fee");
        P00lInboxF.Book memory b = inbox[B].bookOf(0);
        assertEq(b.fronterRepaid[0], D0c);
        assertEq(b.poolMinted[0], 3 * D0c, "the p00l minted only the seed, not the fronted range");
        _checkSupply(0);
        _checkSupply(1);
    }

    // ------------------------------------------------------------------ 2. not before provenance

    function test_2_frontNeedsProvisional() public {
        _seedFronter(1);
        uint256 q = _userExits();
        RootMsgF memory m = _msgOf(q);
        vm.chainId(B);
        vm.prank(FRONTER);
        vm.expectRevert(P00lInboxF.NoProvisional.selector);
        inbox[B].front(m);
    }

    function test_2_provisionalOnlyFromHub() public {
        uint256 q = _userExits();
        RootMsgF memory m = _msgOf(q);
        vm.chainId(B);
        vm.prank(STRANGER);
        vm.expectRevert(P00lInboxF.NotRouteSender.selector);
        inbox[B].receiveProvisional(m, PROVER);
        // Not the hub itself either (an L1 address appears aliased on the L2).
        vm.prank(address(hub));
        vm.expectRevert(P00lInboxF.NotRouteSender.selector);
        inbox[B].receiveProvisional(m, PROVER);
        // RF-05: from the hub, but proven by an address that is not listed: ignored, nothing stored.
        vm.prank(R3Lib.aliasOf(address(hub)));
        inbox[B].receiveProvisional(m, STRANGER);
        (, uint64 at,,,) = inbox[B].provisional(0, m.leafCount);
        assertEq(at, 0, "a stranger's proof is not stored");
        vm.prank(R3Lib.aliasOf(address(hub)));
        inbox[B].receiveProvisional(m, PROVER);
        (, at,,,) = inbox[B].provisional(0, m.leafCount);
        assertGt(at, 0);
    }

    function test_2_relayNeedsProof() public {
        uint256 q = _userExits();
        RootMsgF memory m = _msgOf(q);
        Msg memory w = queue[q];
        vm.chainId(L1);
        vm.expectRevert(P00lHubL1F.NotProven.selector);
        hub.relayProven(m, w.nonce, w.gasLimit, PROVER, MIN_GAS, 0, 0);
        _prove(q, address(game));
        // Another prover, nonce or gas limit, or another message: another hash, never proven.
        vm.expectRevert(P00lHubL1F.NotProven.selector);
        hub.relayProven(m, w.nonce, w.gasLimit, STRANGER, MIN_GAS, 0, 0);
        vm.expectRevert(P00lHubL1F.NotProven.selector);
        hub.relayProven(m, w.nonce + 1, w.gasLimit, PROVER, MIN_GAS, 0, 0);
        vm.expectRevert(P00lHubL1F.NotProven.selector);
        hub.relayProven(m, w.nonce, w.gasLimit + 1, PROVER, MIN_GAS, 0, 0);
        RootMsgF memory forged = _msgOf(q);
        forged.burnedOut[0] += 1;
        vm.expectRevert(P00lHubL1F.NotProven.selector);
        hub.relayProven(forged, w.nonce, w.gasLimit, PROVER, MIN_GAS, 0, 0);
        hub.relayProven(m, w.nonce, w.gasLimit, PROVER, MIN_GAS, 0, 0);
    }

    function test_2_relayRefusesOtherGameTypeAndLostGame() public {
        uint256 q = _userExits();
        RootMsgF memory m = _msgOf(q);
        Msg memory w = queue[q];
        vm.chainId(A);
        MockDisputeGame other = new MockDisputeGame(GAME_TYPE + 1);
        vm.chainId(L1);
        _prove(q, address(other));
        vm.expectRevert(P00lHubL1F.GameNotRespected.selector);
        hub.relayProven(m, w.nonce, w.gasLimit, PROVER, MIN_GAS, 0, 0);
        _prove(q, address(game));
        game.setStatus(CHALLENGER_WINS);
        vm.expectRevert(P00lHubL1F.GameLost.selector);
        hub.relayProven(m, w.nonce, w.gasLimit, PROVER, MIN_GAS, 0, 0);
        game.setStatus(DEFENDER_WINS);
        hub.relayProven(m, w.nonce, w.gasLimit, PROVER, MIN_GAS, 0, 0);
        game.setStatus(IN_PROGRESS);
        hub.relayProven(m, w.nonce, w.gasLimit, PROVER, MIN_GAS, 0, 0);
    }

    function test_2_relayOpSourcesOnly() public {
        // B (Arbitrum-like) has no proven stage: its roots are never relayed provisionally.
        vm.chainId(B);
        RootMsgF memory m = outbox[B].message(A);
        m.pusher = CARRIER;
        vm.chainId(L1);
        vm.expectRevert(P00lHubL1F.NotOpSource.selector);
        hub.relayProven(m, 0, MIN_GAS, PROVER, MIN_GAS, 0, 0);
    }

    // ------------------------------------------------------------------ 3. the list

    function test_3_onlyListedFronter() public {
        _seedFronter(1);
        RootMsgF memory m = _provisional(_userExits());
        vm.chainId(B);
        vm.prank(STRANGER);
        vm.expectRevert(P00lInboxF.NotFronter.selector);
        inbox[B].front(m);
        // RF2-02: the watcher key proves and kills but never fronts.
        vm.prank(PROVER);
        vm.expectRevert(P00lInboxF.NotFronter.selector);
        inbox[B].front(m);
        assertTrue(inbox[B].isFronter(FRONTER));
        assertFalse(inbox[B].isFronter(PROVER));
        assertEq(inbox[B].watcher(), PROVER);
        assertFalse(inbox[B].isFronter(STRANGER));
        assertFalse(inbox[B].isFronter(address(0)));
    }

    // ------------------------------------------------------------------ 4. caps

    function test_4_rootCap() public {
        _seedFronter(5);
        // Δ = 2 × 100 + 1 units = 201,000,000: one wei above ROOT_CAP0.
        _exit(A, 0, D0c, 0);
        _exit(A, 0, D0c, 0);
        _exit(A, 0, D0a, 0);
        RootMsgF memory m = _provisional(_push(A, CARRIER));
        vm.chainId(B);
        vm.prank(FRONTER);
        vm.expectRevert(P00lInboxF.RootCapExceeded.selector);
        inbox[B].front(m);
    }

    function test_4_rootCapExactlyAtCap() public {
        _seedFronter(3);
        _exit(A, 0, D0c, 0);
        _exit(A, 0, D0c, 0);
        RootMsgF memory m = _provisional(_push(A, CARRIER));
        uint256 k = _front(m);
        assertEq(inbox[B].segment(0, k).delta[0], 2 * D0c, "200 units fronted under a 201-unit cap");
    }

    function test_4_rootCapPerAsset() public {
        _seedFronter(5);
        // Asset 1: 3 units > ROOT_CAP1 (2), asset 0 well under its cap.
        _exit(A, 0, D0b, 0);
        _exit(A, 1, D1b, 0);
        _exit(A, 1, D1b, 0);
        _exit(A, 1, D1b, 0);
        RootMsgF memory m = _provisional(_push(A, CARRIER));
        vm.chainId(B);
        vm.prank(FRONTER);
        vm.expectRevert(P00lInboxF.RootCapExceeded.selector);
        inbox[B].front(m);
    }

    function test_4_dayWindow() public {
        _seedFronter(7);
        uint256 t = vm.getBlockTimestamp();
        for (uint256 r; r < 2; ++r) {
            _exit(A, 0, D0c, 0);
            _exit(A, 0, D0c, 0);
            _front(_provisional(_push(A, CARRIER)));
        }
        assertEq(inbox[B].windowSum(0, 0), 4 * D0c, "400 units in the window");
        _exit(A, 0, D0c, 0);
        _exit(A, 0, D0c, 0);
        RootMsgF memory m = _provisional(_push(A, CARRIER));
        vm.chainId(B);
        vm.prank(FRONTER);
        vm.expectRevert(P00lInboxF.DayCapExceeded.selector);
        inbox[B].front(m);
        // RF-06: the window rolls by the hour. 24 h later the first hour's 400 units are still in the
        // current hour and the 24 before: refused; once that hour has left the window: fronted.
        vm.warp(t + 1 days);
        vm.chainId(B);
        vm.prank(FRONTER);
        vm.expectRevert(P00lInboxF.DayCapExceeded.selector);
        inbox[B].front(m);
        vm.warp((t / 1 hours + 25) * 1 hours);
        vm.prank(FRONTER);
        inbox[B].front(m);
        assertEq(inbox[B].windowSum(0, 0), 2 * D0c, "the first hour's fronts left the window");
    }

    function test_4_dayWindowPerAssetAndRoute() public {
        _seedFronter(7);
        // Fill asset 0's window on B.
        _exit(A, 0, D0c, 0);
        _exit(A, 0, D0c, 0);
        _front(_provisional(_push(A, CARRIER)));
        _exit(A, 0, D0c, 0);
        _exit(A, 0, D0c, 0);
        _front(_provisional(_push(A, CARRIER)));
        // Asset 1 has its own window on the same route.
        _exit(A, 1, D1b, 0);
        _exit(A, 1, D1b, 0);
        uint256 k = _front(_provisional(_push(A, CARRIER)));
        assertEq(inbox[B].segment(0, k).delta[1], 2 * D1b);
        assertEq(inbox[B].windowSum(0, 1), 2 * D1b);
        // A's inbox (route B -> A) has its own window: untouched.
        assertEq(inbox[A].windowSum(0, 0), 0);
        // Fronting on A (a provisional root as the hub would relay it; B is not an OP source, so the
        // hub never does: the window is per route all the same).
        vm.chainId(A);
        vm.prank(HOLDER);
        tk[A][0].transfer(FRONTER, D0c);
        vm.prank(FRONTER);
        tk[A][0].approve(address(inbox[A]), type(uint256).max);
        _exit(B, 0, D0c, 0);
        uint256 q = _push(B, CARRIER);
        RootMsgF memory m = _msgOf(q);
        vm.chainId(A);
        vm.prank(R3Lib.aliasOf(address(hub)));
        inbox[A].receiveProvisional(m, PROVER);
        vm.prank(R3Lib.aliasOf(address(hub)));
        inbox[A].receiveProvisional(m, FRONTER);
        vm.prank(FRONTER);
        inbox[A].front(m);
        assertEq(inbox[A].windowSum(0, 0), D0c, "A's window counts only its route");
        assertEq(inbox[B].windowSum(0, 0), 4 * D0c);
    }

    // ------------------------------------------------------------------ 5. cumulative roots

    function test_5_cumulativeFrontsPullTheDifference() public {
        _seedFronter(3);
        _exit(A, 0, D0c, 0);
        uint256 q1 = _push(A, CARRIER);
        uint256 k1 = _front(_provisional(q1));
        _exit(A, 0, D0c, 0);
        _exit(A, 0, D0b, 0);
        uint256 q2 = _push(A, CARRIER);
        uint256 f0 = _bal(B, 0, FRONTER);
        uint256 k2 = _front(_provisional(q2));
        assertEq(inbox[B].segment(0, k2).delta[0], D0c + D0b, "only the difference");
        assertEq(inbox[B].segment(0, k2).base[0], inbox[B].segment(0, k1).base[0] + D0c);
        assertEq(_bal(B, 0, FRONTER), f0 - D0c - D0b);
        // The canonical root of each count settles its own segment.
        assertTrue(_deliver(_finalizeForward(q1)));
        assertTrue(_deliver(_finalizeForward(q2)));
        assertEq(uint8(inbox[B].segment(0, k1).status), uint8(P00lInboxF.Status.Settled));
        assertEq(uint8(inbox[B].segment(0, k2).status), uint8(P00lInboxF.Status.Settled));
        assertEq(inbox[B].bookOf(0).fronterRepaid[0], 2 * D0c + D0b);
        assertEq(inbox[B].bookOf(0).poolMinted[0], 3 * D0c, "seed only");
        _checkSupply(0);
    }

    function test_5_frontRaceSecondReverts() public {
        _seedFronter(1);
        RootMsgF memory m = _provisional(_userExits());
        _front(m);
        vm.chainId(B);
        vm.prank(FRONTER);
        vm.expectRevert(P00lInboxF.NotAbove.selector);
        inbox[B].front(m);
    }

    function test_5_canonicalAboveFrontedMintsOnlyTheRest() public {
        _seedFronter(2);
        _exit(A, 0, D0c, 0);
        uint256 q1 = _push(A, CARRIER);
        uint256 k1 = _front(_provisional(q1));
        _exit(A, 0, D0b, 0);
        uint256 q2 = _push(A, CARRIER);
        // The canonical root at the higher count arrives first: the p00l is minted only what no
        // fronter put in (10 units); the segment's range waits for its own count.
        uint256 minted0 = inbox[B].bookOf(0).poolMinted[0];
        assertTrue(_deliver(_finalizeForward(q2)));
        assertEq(inbox[B].bookOf(0).poolMinted[0] - minted0, D0b);
        assertEq(uint8(inbox[B].segment(0, k1).status), uint8(P00lInboxF.Status.Open));
        (,, uint256 unsettled) = _supplyCheck(0);
        assertEq(unsettled, D0c + uint256(D0c) * BPS_AB0 / 10_000, "owed to the open segment");
        _checkSupply(0);
        // 7. the stale canonical at the segment's count still settles it.
        assertTrue(_deliver(_finalizeForward(q1)));
        assertEq(uint8(inbox[B].segment(0, k1).status), uint8(P00lInboxF.Status.Settled));
        (,, unsettled) = _supplyCheck(0);
        assertEq(unsettled, 0);
        _checkSupply(0);
    }

    // ------------------------------------------------------------------ 6. mismatch, write-off

    /// A forged root: a withdrawal "proven" against a game that will lose (the mock portal proves
    /// anything) by both keys (RF2-05: the two-key failure), relayed and fronted. The canonical root at
    /// its count has another content.
    function _forgedFront() internal returns (uint256 k, uint256 qTrue, RootMsgF memory forged) {
        _exit(A, 0, D0c, 0);
        qTrue = _push(A, CARRIER);
        forged = _msgOf(qTrue);
        forged.root = forged.root ^ 1;
        assertTrue(_forgeBoth(forged, qTrue, 1000));
        k = _front(forged);
    }

    function test_6_mismatchFailsSegmentAndMintsCanonicalToPool() public {
        _seedFronter(2);
        uint256 f0 = _bal(B, 0, FRONTER);
        (uint256 k,uint256 qTrue,) = _forgedFront();
        assertEq(_bal(B, 0, FRONTER), f0 - D0c);
        vm.chainId(B);
        uint256 pool0 = tk[B][0].balanceOf(address(pool[B]));
        assertTrue(_deliver(_finalizeForward(qTrue)));
        P00lInboxF.Segment memory s = inbox[B].segment(0, k);
        assertEq(uint8(s.status), uint8(P00lInboxF.Status.Failed), "failed on another content");
        assertEq(_bal(B, 0, FRONTER), f0 - D0c, "the fronter's loss: delta, at most the root cap");
        assertLe(s.delta[0], ROOT_CAP0);
        vm.chainId(B);
        assertEq(tk[B][0].balanceOf(address(pool[B])) - pool0, D0c, "the canonical value minted to the p00l");
        assertEq(inbox[B].bookOf(0).failedMinted[0], D0c);
        // RF-01: the forged root is revoked in the p00l.
        assertEq(pool[B].foreignRootState(0, s.root), pool[B].ROOT_REVOKED(), "the forged root is revoked");
        // writeOff on a failed segment: not open.
        vm.warp(vm.getBlockTimestamp() + 15 days);
        vm.expectRevert(P00lInboxF.NotOpen.selector);
        inbox[B].writeOff(0, k);
        _checkSupply(0);
    }

    function test_6_conflictingProvisionalsCannotBeFronted() public {
        _seedFronter(2);
        _exit(A, 0, D0c, 0);
        uint256 q = _push(A, CARRIER);
        RootMsgF memory m = _provisional(q);
        RootMsgF memory forged = _msgOf(q);
        forged.root ^= 1;
        vm.chainId(B);
        // RF-05: a stranger's proof of another content is ignored: the count stays frontable.
        vm.prank(R3Lib.aliasOf(address(hub)));
        inbox[B].receiveProvisional(forged, STRANGER);
        (,, bool conflicted,,) = inbox[B].provisional(0, m.leafCount);
        assertFalse(conflicted, "a stranger cannot mark a count conflicted");
        // A listed prover's other content: one of the two is not the source's, neither is fronted.
        vm.prank(R3Lib.aliasOf(address(hub)));
        inbox[B].receiveProvisional(forged, PROVER);
        vm.prank(FRONTER);
        vm.expectRevert(P00lInboxF.Conflicted.selector);
        inbox[B].front(m);
        // A second push of the same state by another carrier has the same content: no conflict.
        RootMsgF memory again = _msgOf(q);
        again.pusher = STRANGER;
        assertEq(P00lLibF.contentHash(again), P00lLibF.contentHash(m));
    }

    function test_6_otherPusherSameContentSettles() public {
        _seedFronter(1);
        _exit(A, 0, D0c, 0);
        uint256 q1 = _push(A, CARRIER);
        uint256 k = _front(_provisional(q1));
        // Another carrier pushes the same state; its canonical copy arrives: same content, settles.
        uint256 q2 = _push(A, STRANGER);
        assertTrue(_deliver(q2));
        RootMsgF memory m2 = _msgOf(q2);
        vm.chainId(L1);
        uint256 r = queue.length;
        hub.forward(m2, STRANGER, MIN_GAS, 0, 0);
        _collect();
        assertTrue(_deliver(r));
        assertEq(uint8(inbox[B].segment(0, k).status), uint8(P00lInboxF.Status.Settled));
    }

    function test_6_writeOffAfterTimeoutOnly() public {
        _seedFronter(1);
        _exit(A, 0, D0c, 0);
        uint256 q = _push(A, CARRIER);
        uint256 k = _front(_provisional(q));
        uint256 t = inbox[B].segment(0, k).at;
        vm.warp(t + 14 days - 1);
        vm.chainId(B);
        vm.prank(STRANGER);
        vm.expectRevert(P00lInboxF.TooEarly.selector);
        inbox[B].writeOff(0, k);
        vm.warp(t + 14 days);
        vm.chainId(B);
        vm.prank(STRANGER);
        inbox[B].writeOff(0, k);
        assertEq(uint8(inbox[B].segment(0, k).status), uint8(P00lInboxF.Status.WrittenOff));
        assertEq(inbox[B].bookOf(0).failedLoss[0], D0c);
        assertEq(pool[B].foreignRootState(0, inbox[B].segment(0, k).root), pool[B].ROOT_REVOKED(), "root revoked");
        vm.expectRevert(P00lInboxF.NotOpen.selector);
        inbox[B].writeOff(0, k);
        // RF-07: the write-off is not final. The late canonical root, with the segment's content,
        // settles it: the fronter is repaid Δ + its front fee, once; the p00l is minted nothing more
        // (it holds the fronter's Δ); the loss is taken back.
        uint256 f0 = _bal(B, 0, FRONTER);
        assertTrue(_deliver(_finalizeForward(q)));
        assertEq(uint8(inbox[B].segment(0, k).status), uint8(P00lInboxF.Status.Settled));
        assertEq(_bal(B, 0, FRONTER), f0 + D0c + uint256(D0c) * BPS_AB0 / 10_000, "repaid late, once");
        assertEq(inbox[B].bookOf(0).poolMinted[0], D0c, "the seed only: the range is the fronter's");
        assertEq(inbox[B].bookOf(0).failedLoss[0], 0);
        _checkSupply(0);
    }

    // ------------------------------------------------------------------ 7. stale canonical (also in test_5)

    function test_7_staleCanonicalSettles() public {
        _seedFronter(2);
        _exit(A, 0, D0c, 0);
        uint256 q1 = _push(A, CARRIER);
        uint256 k = _front(_provisional(q1));
        _exit(A, 0, D0c, 0);
        uint256 q2 = _push(A, CARRIER);
        assertTrue(_deliver(_finalizeForward(q2)));
        uint64 acc = inbox[B].stateOf(0).leafCount;
        assertGt(acc, inbox[B].segment(0, k).leafCount);
        uint256 f0 = _bal(B, 0, FRONTER);
        vm.recordLogs();
        assertTrue(_deliver(_finalizeForward(q1)));
        assertEq(inbox[B].stateOf(0).leafCount, acc, "not accepted again");
        assertEq(_bal(B, 0, FRONTER), f0 + D0c + uint256(D0c) * BPS_AB0 / 10_000);
    }

    // ------------------------------------------------------------------ 8. pause

    function test_8_pauseStopsExitsOnly_MC04() public {
        _seedFronter(1);
        _exit(A, 0, D0c, 0);
        uint256 q = _push(A, CARRIER);
        sw.set(true);
        vm.chainId(L1);
        uint256 r = queue.length;
        (bool paused, uint64 seq) = hub.pushPauseAll(MIN_GAS, 0, 0);
        _collect();
        assertTrue(paused);
        assertEq(queue.length, r + 2, "one pause message to each spoke");
        assertTrue(_deliver(r));
        assertTrue(_deliver(r + 1));
        vm.chainId(A);
        assertTrue(outbox[A].pausedFlag());
        assertEq(outbox[A].pauseSeq(), seq);
        vm.chainId(B);
        assertTrue(outbox[B].pausedFlag());
        assertEq(outbox[B].pauseSeq(), seq, "one sequence for both");
        // Exits refuse in part 1.
        vm.chainId(A);
        (uint256 root, uint256 ri) = pool[A].currentRoot();
        PrivatePoolV2XF.TxArgs memory t = _txArgs(root, ri, ids[A][0]);
        uint96 ff = uint96(outbox[A].frontFeeOf(0, D0c));
        PrivatePoolV2XF.ExtData memory e = _ext(address(outbox[A]), D0c + ff, 0);
        PrivatePoolV2XF.Exit memory x = PrivatePoolV2XF.Exit(B, address(pool[B]), _fresh(), 0, ff);
        t.proof = abi.encode("p1");
        vm.prank(RELAYER);
        vm.expectRevert(P00lOutboxF.ExitsPaused.selector);
        pool[A].transactPart1Exit(t, _head(e), x);
        // Relay, front, claim and settle go through.
        uint256 k = _front(_provisional(q));
        _claim(B, 0, D0c, USER);
        assertTrue(_deliver(_finalizeForward(q)));
        assertEq(uint8(inbox[B].segment(0, k).status), uint8(P00lInboxF.Status.Settled));
        // Push the open state again: both resume.
        sw.set(false);
        vm.chainId(L1);
        r = queue.length;
        hub.pushPauseAll(MIN_GAS, 0, 0);
        _collect();
        assertTrue(_deliver(r));
        assertTrue(_deliver(r + 1));
        vm.chainId(A);
        assertFalse(outbox[A].pausedFlag());
        vm.chainId(B);
        assertFalse(outbox[B].pausedFlag());
    }

    // ------------------------------------------------------------------ front fees (§3.3)

    function test_frontFeeIsTheRouteRate() public {
        vm.chainId(A);
        assertEq(outbox[A].frontFeeOf(0, D0c), 280_000);
        assertEq(outbox[A].frontFeeOf(1, D1b), 3_800);
        vm.chainId(B);
        assertEq(outbox[B].frontFeeOf(0, D0c), 110_000);
        // An exit naming another front fee is refused in part 1.
        vm.chainId(A);
        (uint256 root, uint256 ri) = pool[A].currentRoot();
        PrivatePoolV2XF.TxArgs memory t = _txArgs(root, ri, ids[A][0]);
        PrivatePoolV2XF.ExtData memory e = _ext(address(outbox[A]), D0c + 1, 0);
        PrivatePoolV2XF.Exit memory x = PrivatePoolV2XF.Exit(B, address(pool[B]), _fresh(), 0, 1);
        t.proof = abi.encode("p1");
        vm.prank(RELAYER);
        vm.expectRevert(P00lOutboxF.BadFrontFee.selector);
        pool[A].transactPart1Exit(t, _head(e), x);
    }

    function test_exitHashBindsFrontFee() public {
        vm.chainId(A);
        PrivatePoolV2XF.ExtData memory e = _ext(address(outbox[A]), D0c + 280_000, 0);
        PrivatePoolV2XF.Exit memory x = PrivatePoolV2XF.Exit(B, address(pool[B]), 7, 0, 280_000);
        uint256 h1 = pool[A].exitHashHead(_head(e), x);
        x.frontFee = 0;
        assertTrue(pool[A].exitHashHead(_head(e), x) != h1, "the front fee is in the preimage");
        assertEq(pool[A].EXIT_TAG(), keccak256("p00rtal-p00l-exit-v2"));
    }

    function test_unfrontedFrontFeesGoToCarriers() public {
        _exit(A, 0, D0c, 0);
        vm.chainId(B);
        uint256 c0 = tk[B][0].balanceOf(CARRIER);
        _carry(A);
        vm.chainId(B);
        assertEq(tk[B][0].balanceOf(CARRIER) - c0, 280_000, "pusher + forwarder: both CARRIER");
        _checkSupply(0);
    }

    // ------------------------------------------------------------------ MC-02, MC-05

    /// A fresh p00l on A whose outbox (or inbox) is this contract's next creation.
    function _poolFor(bool forOutbox) internal returns (address p) {
        vm.chainId(A);
        address next = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
        p = address(_newPool(A, forOutbox ? next : address(1), forOutbox ? address(1) : next));
    }

    function _bTargets() internal view returns (address[5] memory) {
        return [address(tk[B][0]), address(tk[B][1]), address(pool[B]), address(outbox[B]), address(inbox[B])];
    }

    function test_MC02_noRouteToOrFromHubChain() public {
        P00lOutboxF.Config memory cfg = _outConfig(A, B, _bTargets(), address(hub));
        cfg.pool = _poolFor(true);
        cfg.route.destChainId = L1;
        vm.expectRevert(P00lOutboxF.WrongChain.selector);
        new P00lOutboxF(cfg);
        P00lInboxF.Config memory ic = _inConfig(A, B, _poolFor(false), address(outbox[B]), address(hub));
        ic.r0.srcChainId = L1;
        vm.expectRevert(P00lInboxF.WrongChain.selector);
        new P00lInboxF(ic);
        // No outbox or inbox on the hub chain.
        vm.chainId(L1);
        vm.expectRevert(P00lOutboxF.WrongChain.selector);
        new P00lOutboxF(cfg);
        vm.expectRevert(P00lInboxF.WrongChain.selector);
        new P00lInboxF(ic);
    }

    function test_MC05_homeChainCrossCheck() public {
        P00lInboxF.Config memory ic = _inConfig(A, B, _poolFor(false), address(outbox[B]), address(hub));
        ic.homeChainId = B; // the p00l's assets say A
        vm.expectRevert(P00lInboxF.WrongHome.selector);
        new P00lInboxF(ic);
        P00lOutboxF.Config memory cfg = _outConfig(A, B, _bTargets(), address(hub));
        cfg.pool = _poolFor(true);
        cfg.homeChainId = B;
        vm.expectRevert(P00lOutboxF.WrongHome.selector);
        new P00lOutboxF(cfg);
        // A message naming another home is refused by the inbox.
        _exit(A, 0, D0c, 0);
        uint256 q = _push(A, CARRIER);
        RootMsgF memory m = _msgOf(q);
        assertEq(m.homeChainId, A);
        m.homeChainId = B;
        vm.chainId(B);
        vm.prank(R3Lib.aliasOf(address(hub)));
        vm.expectRevert(P00lInboxF.WrongHome.selector);
        inbox[B].receiveRoot(m);
    }

    function test_hubRefusesBadConfigAndValue() public {
        vm.chainId(L1);
        P00lHubL1F.Spoke memory s0 =
            P00lHubL1F.Spoke(A, address(outbox[A]), address(inbox[A]), P00lLib.L2_OP, address(portal), L1ToL2.MOCK, address(r3), MIN_GAS);
        P00lHubL1F.Spoke memory s1 =
            P00lHubL1F.Spoke(L1, address(outbox[B]), address(inbox[B]), P00lLib.L2_ARB, address(arbBridge), L1ToL2.MOCK, address(r3), MIN_GAS);
        vm.expectRevert(P00lHubL1F.WrongChain.selector);
        new P00lHubL1F(P00lHubL1F.Config(address(sw), s0, s1));
        vm.expectRevert(P00lHubL1F.BadValue.selector);
        hub.pushPauseAll{value: 1}(MIN_GAS, 0, 0);
    }

    // ------------------------------------------------------------------ 10. gas

    function test_10_gas() public {
        _seedFronter(3);
        // relayProven, front (two assets), the canonical accept that settles, writeOff.
        uint256 q = _userExits();
        // RF2-05: the fronter's own proof first; the watcher's relay is measured.
        _provisionalBy(q, FRONTER);
        _prove(q, address(game));
        Msg memory w = queue[q];
        RootMsgF memory m = _msgOf(q);
        vm.chainId(L1);
        uint256 g = gasleft();
        hub.relayProven(m, w.nonce, w.gasLimit, PROVER, MIN_GAS, 0, 0);
        uint256 gRelay = g - gasleft();
        _collect();
        assertTrue(_deliver(queue.length - 1));
        vm.chainId(B);
        g = gasleft();
        vm.prank(FRONTER);
        uint256 k = inbox[B].front(m);
        uint256 gFront2 = g - gasleft();

        uint256 r = _finalizeForward(q);
        Msg memory c = queue[r];
        vm.chainId(B);
        vm.prank(R3Lib.aliasOf(c.from));
        g = gasleft();
        (bool ok,) = c.to.call(c.data);
        uint256 gSettle = g - gasleft();
        assertTrue(ok);
        _collect();
        assertEq(uint8(inbox[B].segment(0, k).status), uint8(P00lInboxF.Status.Settled));

        // One asset fronted, then a canonical accept with no segment (the baseline), then writeOff.
        _exit(A, 0, D0c, 0);
        uint256 q2 = _push(A, CARRIER);
        RootMsgF memory m2 = _provisional(q2);
        vm.chainId(B);
        g = gasleft();
        vm.prank(FRONTER);
        uint256 k2 = inbox[B].front(m2);
        uint256 gFront1 = g - gasleft();
        _exit(A, 0, D0c, 0);
        uint256 q3 = _push(A, CARRIER);
        r = _finalizeForward(q3);
        c = queue[r];
        vm.chainId(B);
        vm.prank(R3Lib.aliasOf(c.from));
        g = gasleft();
        (ok,) = c.to.call(c.data);
        uint256 gAccept = g - gasleft();
        assertTrue(ok);
        _collect();
        // RF2-01: the canonical count passed k2: its expiry fails it at once (the covered range to the
        // p00l). A kill of a fresh open segment, by the watcher, also fails it at once.
        vm.warp(vm.getBlockTimestamp() + 14 days);
        vm.chainId(B);
        g = gasleft();
        inbox[B].writeOff(0, k2);
        uint256 gWriteOff = g - gasleft();
        _exit(A, 0, D0c, 0);
        uint256 k3 = _front(_provisional(_push(A, CARRIER)));
        vm.chainId(B);
        vm.prank(PROVER);
        g = gasleft();
        inbox[B].writeOff(0, k3);
        uint256 gKill = g - gasleft();
        assertEq(uint8(inbox[B].segment(0, k3).status), uint8(P00lInboxF.Status.Failed), "a kill is final");

        console2.log("gas relayProven (L1, mock portal + mock messenger)", gRelay);
        console2.log("gas front, two assets", gFront2);
        console2.log("gas front, one asset", gFront1);
        console2.log("gas canonical accept + settle (two assets)", gSettle);
        console2.log("gas canonical accept, no segment, one asset (baseline)", gAccept);
        console2.log("gas writeOff, expiry of a passed segment (fails, range to the p00l)", gWriteOff);
        console2.log("gas writeOff, the watcher's kill of the latest segment (fails, counts back)", gKill);
    }
}
