// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {P00lInboxF} from "../../../src/multichain/next/P00lInboxF.sol";
import {RootMsgF, IP00lHubF} from "../../../src/multichain/next/P00lLibF.sol";
import {NextBase} from "./NextBase.sol";

/// DESIGN-root-fronting-v0.1 §11 item 9 (fuzz): the caps, settlement in any order with drops, a forged
/// root's bounded loss, and the front fee. 1,000 runs each (the multichain profile).
contract NextFrontingFuzzTest is NextBase {
    function setUp() public {
        _deploy();
    }

    /// Any mix of exits fronted as one root: the front lands exactly when Δ of each asset is within its
    /// root cap and the window, and then pulls exactly Δ.
    function testFuzz_frontWithinCaps(uint8 n0, uint8 n1) public {
        n0 = uint8(bound(n0, 0, 25)); // up to 250 units of asset 0 in 10-unit exits
        n1 = uint8(bound(n1, 0, 25)); // up to 2.5 units of asset 1 in 0.1-unit exits
        vm.assume(n0 + n1 > 0);
        _seedFronter(3);
        for (uint256 i; i < n0; ++i) {
            _exit(A, 0, D0b, 0);
        }
        for (uint256 i; i < n1; ++i) {
            _exit(A, 1, D1a, 0);
        }
        RootMsgF memory m = _provisional(_push(A, CARRIER));
        uint256 d0 = uint256(n0) * D0b;
        uint256 d1 = uint256(n1) * D1a;
        vm.chainId(B);
        uint256 b0 = tk[B][0].balanceOf(FRONTER);
        vm.prank(FRONTER);
        if (d0 > ROOT_CAP0 || d1 > ROOT_CAP1) {
            vm.expectRevert(P00lInboxF.RootCapExceeded.selector);
            inbox[B].front(m);
            return;
        }
        uint256 k = inbox[B].front(m);
        P00lInboxF.Segment memory s = inbox[B].segment(0, k);
        assertEq(s.delta[0], d0);
        assertEq(s.delta[1], d1);
        assertEq(b0 - tk[B][0].balanceOf(FRONTER), d0);
        _checkSupply(0);
        _checkSupply(1);
    }

    /// Three fronted roots; their canonical messages arrive in any order, any of them dropped; the
    /// rest are written off after the timeout. The fronter is repaid exactly the settled segments' Δ
    /// and front fees, loses exactly the others' Δ, each at most the root cap; supply holds throughout.
    function testFuzz_settleAnyOrder(uint256 seed) public {
        _seedFronter(4);
        uint256[3] memory q;
        uint256[3] memory k;
        for (uint256 r; r < 3; ++r) {
            _exit(A, 0, r == 1 ? D0b : D0c, 0);
            if ((seed >> (r + 40)) & 1 == 1) _exit(A, 1, D1a, 0);
            q[r] = _push(A, CARRIER);
            k[r] = _front(_provisional(q[r]));
        }
        uint256 f0 = _bal(B, 0, FRONTER);
        // A permutation of the three, and a drop mask.
        uint256[3] memory order = [uint256(0), 1, 2];
        for (uint256 i = 2; i > 0; --i) {
            uint256 j = (seed >> (8 * i)) % (i + 1);
            (order[i], order[j]) = (order[j], order[i]);
        }
        uint256 expectRepaid;
        for (uint256 i; i < 3; ++i) {
            uint256 r = order[i];
            if ((seed >> (32 + r)) & 1 == 1) continue; // dropped
            assertTrue(_deliver(_finalizeForward(q[r])));
            P00lInboxF.Segment memory s = inbox[B].segment(0, k[r]);
            assertEq(uint8(s.status), uint8(P00lInboxF.Status.Settled), "a matching canonical settles");
            expectRepaid += uint256(s.delta[0]) + s.feeDelta[0];
            _checkSupply(0);
            _checkSupply(1);
        }
        assertEq(_bal(B, 0, FRONTER) - f0, expectRepaid, "repaid the settled segments, once each");
        vm.warp(vm.getBlockTimestamp() + 14 days);
        uint256 loss;
        for (uint256 r; r < 3; ++r) {
            P00lInboxF.Segment memory s = inbox[B].segment(0, k[r]);
            if (s.status != P00lInboxF.Status.Open) continue;
            inbox[B].writeOff(0, k[r]);
            assertLe(s.delta[0], ROOT_CAP0, "a written-off root's loss is within the root cap");
            loss += s.delta[0];
        }
        assertEq(inbox[B].bookOf(0).failedLoss[0], loss);
        assertEq(_bal(B, 0, FRONTER) - f0, expectRepaid, "nothing paid on a write-off");
        _checkSupply(0);
        _checkSupply(1);
    }

    /// A forged provisional root (a withdrawal proven against a game that later loses; the mock
    /// portal proves anything) with inflated burns, fronted by the listed fronter. The canonical root
    /// at its count has another content: the segment fails; the fronter's loss is its Δ, at most the
    /// root cap; the p00l holds at least the canonical value; supply holds.
    function testFuzz_forgedRootLossBounded(uint96 inflate, bool alsoAsset1) public {
        _seedFronter(3);
        _exit(A, 0, D0c, 0);
        if (alsoAsset1) _exit(A, 1, D1b, 0);
        uint256 qTrue = _push(A, CARRIER);
        RootMsgF memory forged = _msgOf(qTrue);
        inflate = uint96(bound(inflate, 0, 2 * D0c));
        forged.burnedOut[0] += inflate;
        forged.root = forged.root ^ (uint256(1) << 64);
        assertTrue(_forgeBoth(forged, qTrue, 77));
        uint256 f0 = _bal(B, 0, FRONTER);
        vm.chainId(B);
        vm.prank(FRONTER);
        if (uint256(D0c) + inflate > ROOT_CAP0) {
            vm.expectRevert(P00lInboxF.RootCapExceeded.selector);
            inbox[B].front(forged);
            return;
        }
        uint256 k = inbox[B].front(forged);
        // An attacker's claim under the forged root draws the whole fronted Δ.
        _claim(B, 0, uint96(D0c) + inflate, STRANGER);
        assertTrue(_deliver(_finalizeForward(qTrue)));
        P00lInboxF.Segment memory s = inbox[B].segment(0, k);
        assertEq(uint8(s.status), uint8(P00lInboxF.Status.Failed));
        uint256 lost = f0 - _bal(B, 0, FRONTER);
        assertEq(lost, uint256(D0c) + inflate, "the fronter lost its delta");
        assertLe(lost, ROOT_CAP0, "within the root cap");
        // The canonical value is in the p00l for the honest note, although the forged claim drew Δ.
        P00lInboxF.Book memory b = inbox[B].bookOf(0);
        assertEq(uint256(b.failedMinted[0]), D0c, "the canonical value minted to the p00l");
        vm.chainId(B);
        assertGe(pool[B].totals(ids[B][0]), D0c, "the honest note is backed");
        _checkSupply(0);
        _checkSupply(1);
    }

    /// The front fee is the route's rate × v for every denomination, in the exit hash, burned and summed.
    function testFuzz_frontFeeSummed(uint8 picks) public {
        uint96[3] memory dens = [D0a, D0b, D0c];
        uint256 sum;
        for (uint256 i; i < 4; ++i) {
            uint96 v = dens[(picks >> (2 * i)) % 3];
            _exit(A, 0, v, 0);
            sum += uint256(v) * BPS_AB0 / 10_000;
        }
        vm.chainId(A);
        assertEq(outbox[A].frontFeesOut(B, 0), sum);
        assertEq(outbox[A].message(B).frontFeesOut[0], sum);
        _checkSupply(0);
    }

    function _bal(uint256 c, uint256 ai, address a) internal returns (uint256) {
        vm.chainId(c);
        return tk[c][ai].balanceOf(a);
    }
}
