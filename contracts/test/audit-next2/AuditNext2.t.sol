// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {P00lInboxF} from "../../src/multichain/next/P00lInboxF.sol";
import {P00lHubL1F} from "../../src/multichain/next/P00lHubL1F.sol";
import {PrivatePoolV2XF} from "../../src/multichain/next/PrivatePoolV2XF.sol";
import {RootMsgF} from "../../src/multichain/next/P00lLibF.sol";
import {MockAnchorStateRegistry} from "../../src/multichain/next/P00lMocksF.sol";
import {NextBase} from "../multichain/next/NextBase.sol";

/// Regression tests for the second review of root-level fronting
/// (an internal record; fixes in the round-2 section of
/// an internal record). Each test is the review's proof of
/// concept (`a7ad4c09f`), rewritten to assert the opposite outcome under the fix. A "forged" root is a
/// root message proven on L1 against an invalid game; since RF2-05 a front needs the fronter's **and**
/// the watcher's proofs of the same content, so a forged front below is proven by both FRONTER and
/// PROVER (the watcher key): both of the house's stacks fooled, the §5 trust assumption failing twice.
/// `FOUNDRY_PROFILE=multichain FOUNDRY_TEST=test/audit-next2 forge test --match-path 'test/audit-next2/*'`.
contract AuditNext2Test is NextBase {
    function setUp() public {
        _deploy();
    }

    // ------------------------------------------------------------------ helpers

    function _totals(uint256 ai) internal returns (uint256) {
        vm.chainId(B);
        return pool[B].totals(ids[B][ai]);
    }

    function _ringIndex() internal returns (uint256 ri) {
        vm.chainId(B);
        (, ri,) = pool[B].currentForeignRoot(0);
    }

    function _frontRefused(RootMsgF memory m, bytes4 err) internal {
        vm.chainId(B);
        vm.prank(FRONTER);
        vm.expectRevert(err);
        inbox[B].front(m);
    }

    function _kill(uint256 k) internal {
        vm.chainId(B);
        vm.prank(PROVER);
        inbox[B].writeOff(0, k);
    }

    /// The honest route notes of asset 0 on B not yet claimed: burned on A for B since the start, less
    /// what the house fronter claimed when it was seeded (`seeded` units).
    function _honestOutstanding0(uint256 seeded) internal returns (uint256) {
        vm.chainId(A);
        return uint256(outbox[A].burnedOut(B, 0)) - seeded;
    }

    // ------------------------------------------------------------------ RF2-01

    /// RF2-01 (a), fixed: a front more than `MAX_COUNT_GAP` leaves above the accepted and fronted counts
    /// is refused (the PoC's 2^24); one inside the gap, killed by the watcher, gives the fronted count
    /// back at once, so the honest root at the source's next count is fronted and settles.
    function test_RF2_01_farCountRefusedAndKillGivesFrontingBack() public {
        _seedFronter(2);
        _exit(A, 0, D0c, 0);
        uint256 q = _push(A, CARRIER);
        vm.chainId(B);
        uint64 accepted = inbox[B].stateOf(0).leafCount;
        RootMsgF memory far = _msgOf(q);
        far.leafCount = uint64(1 << 24);
        far.root ^= 1;
        assertTrue(_forgeBoth(far, q, 1000), "stored (both keys fooled)");
        _frontRefused(far, P00lInboxF.TooFarAhead.selector);
        RootMsgF memory edge = _msgOf(q);
        edge.leafCount = accepted + inbox[B].MAX_COUNT_GAP() + 1;
        edge.root ^= 2;
        assertTrue(_forgeBoth(edge, q, 2000));
        _frontRefused(edge, P00lInboxF.TooFarAhead.selector);
        RootMsgF memory forged = _msgOf(q);
        forged.leafCount = accepted + inbox[B].MAX_COUNT_GAP();
        forged.root ^= 4;
        assertTrue(_forgeBoth(forged, q, 3000));
        uint256 k = _front(forged);
        _kill(k);
        vm.chainId(B);
        assertEq(uint8(inbox[B].segmentStatus(0, k)), uint8(P00lInboxF.Status.Failed), "a kill is final");
        assertEq(inbox[B].stateOf(0).frontedCount, 0, "the fronted count given back");
        assertEq(inbox[B].stateOf(0).frontedIn[0], inbox[B].segment(0, k).base[0], "the fronted sums given back");

        // The honest root at the source's count: fronted at once, settled by its canonical root.
        uint256 k1 = _front(_provisional(q));
        assertTrue(_deliver(_finalizeForward(q)), "canonical");
        assertEq(uint8(inbox[B].segmentStatus(0, k1)), uint8(P00lInboxF.Status.Settled));
        // Later honest roots: fronted and settled as usual.
        for (uint256 i; i < 2; ++i) {
            _exit(A, 0, D0b, 0);
            uint256 q2 = _push(A, CARRIER);
            uint256 k2 = _front(_provisional(q2));
            assertTrue(_deliver(_finalizeForward(q2)), "canonical");
            assertEq(uint8(inbox[B].segmentStatus(0, k2)), uint8(P00lInboxF.Status.Settled));
        }
        // Every unit of the canonical burns minted once; the forged Δ (the fronter's loss) stays in the p00l.
        P00lInboxF.Book memory b = inbox[B].bookOf(0);
        assertEq(uint256(b.poolMinted[0]) + b.fronterRepaid[0] + b.failedMinted[0], inbox[B].stateOf(0).burnedOut[0]);
        assertEq(_totals(0), _honestOutstanding0(2 * D0c) + D0c, "the honest notes plus the forged delta");
        _checkSupply(0);
    }

    /// RF2-01 (b), fixed (the watcher's kill): a forged front at a count the source passes without a
    /// push, claimed under before the watcher notices, then killed. The kill fails it at once and gives
    /// the fronted sums back, so the canonical roots mint its range to the p00l: the honest notes are
    /// backed (300 units for 300; the PoC left 200).
    function test_RF2_01_skippedCountKilledRangeMintedToThePool() public {
        _seedFronter(1); // 100 units of asset 0 carried and claimed by FRONTER: B's p00l holds 0
        _exit(A, 0, D0c, 0);
        uint256 q = _push(A, CARRIER); // count n, honest: 200 units burned
        RootMsgF memory forged = _msgOf(q);
        forged.leafCount += 1; // n + 1: the source will pass it without a push
        forged.root ^= 1;
        assertTrue(_forgeBoth(forged, q, 1000));
        uint256 k = _front(forged); // Δ = 100 units (the honest sums at n)
        uint256 ri = _ringIndex();
        vm.chainId(B);
        vm.warp(pool[B].claimableAt(0, ri));
        assertTrue(_tryClaimUnder(B, 0, D0c, STRANGER, forged.root, ri), "the forged claim draws delta");
        _kill(k);
        assertTrue(_deliver(_finalizeForward(q)));
        _exit(A, 0, D0c, 0);
        _exit(A, 0, D0c, 0);
        _carry(A);
        vm.chainId(B);
        assertEq(uint8(inbox[B].segmentStatus(0, k)), uint8(P00lInboxF.Status.Failed), "resolved");
        uint256 outstanding = _honestOutstanding0(D0c); // 400 burned - 100 seeded = 300 units of notes
        assertEq(outstanding, 3 * uint256(D0c));
        assertEq(_totals(0), outstanding, "the p00l holds 300 for 300 of honest notes");
        P00lInboxF.Book memory b = inbox[B].bookOf(0);
        assertEq(uint256(b.poolMinted[0]) + b.fronterRepaid[0] + b.failedMinted[0], inbox[B].stateOf(0).burnedOut[0]);
        _checkSupply(0);
    }

    /// RF2-01 (b), fixed (no watcher: a stranger's expiry after 14 days): the expired segment waits for
    /// a canonical root; the first one above its count covers it and fails it, minting its range to the
    /// p00l.
    function test_RF2_01_skippedCountExpiredFailsWhenCovered() public {
        _seedFronter(1);
        _exit(A, 0, D0c, 0);
        uint256 q = _push(A, CARRIER);
        RootMsgF memory forged = _msgOf(q);
        forged.leafCount += 1;
        forged.root ^= 1;
        assertTrue(_forgeBoth(forged, q, 1000));
        uint256 k = _front(forged);
        uint256 ri = _ringIndex();
        vm.chainId(B);
        vm.warp(pool[B].claimableAt(0, ri));
        assertTrue(_tryClaimUnder(B, 0, D0c, STRANGER, forged.root, ri));
        vm.warp(vm.getBlockTimestamp() + 14 days);
        vm.chainId(B);
        vm.prank(STRANGER);
        inbox[B].writeOff(0, k);
        assertEq(uint8(inbox[B].segmentStatus(0, k)), uint8(P00lInboxF.Status.WrittenOff), "an expiry is not final");
        assertTrue(_deliver(_finalizeForward(q))); // count n: below the segment, nothing to resolve
        assertEq(uint8(inbox[B].segmentStatus(0, k)), uint8(P00lInboxF.Status.WrittenOff));
        _exit(A, 0, D0c, 0);
        _exit(A, 0, D0c, 0);
        _carry(A); // count n + 2: covers the segment
        vm.chainId(B);
        assertEq(uint8(inbox[B].segmentStatus(0, k)), uint8(P00lInboxF.Status.Failed), "covered: failed");
        assertEq(inbox[B].bookOf(0).failedMinted[0], D0c, "its range minted to the p00l");
        assertEq(_totals(0), _honestOutstanding0(D0c), "the p00l holds the honest notes");
        _checkSupply(0);
    }

    /// RF2-01 (b): a canonical root above a forged segment whose top burned sum exceeds the canonical
    /// sums contradicts it: the segment fails without a root at its own count and without a write-off.
    function test_RF2_01_laterCanonicalContradictionFails() public {
        _seedFronter(3);
        _exit(A, 0, D0c, 0);
        uint256 q = _push(A, CARRIER);
        RootMsgF memory forged = _msgOf(q);
        forged.leafCount += 1; // skipped
        forged.burnedOut[0] += D0c; // inflated
        forged.root ^= 1;
        assertTrue(_forgeBoth(forged, q, 1000));
        uint256 k = _front(forged);
        assertTrue(_deliver(_finalizeForward(q)));
        _exit(A, 0, D0b, 0);
        _exit(A, 0, D0b, 0);
        _carry(A); // count n + 2: 20 units above n, below the forged top (100 above n)
        vm.chainId(B);
        assertEq(uint8(inbox[B].segmentStatus(0, k)), uint8(P00lInboxF.Status.Failed), "contradicted: failed");
        assertEq(pool[B].foreignRootState(0, forged.root), pool[B].ROOT_REVOKED(), "revoked");
        assertEq(inbox[B].stateOf(0).frontedCount, 0, "fronting given back");
        // The next honest root is fronted (no BadRoot: the inflated high-water is gone).
        _exit(A, 0, D0b, 0);
        uint256 k2 = _front(_provisional(_push(A, CARRIER)));
        assertEq(inbox[B].segment(0, k2).delta[0], D0b);
        _checkSupply(0);
    }

    /// RF2-01 (c), fixed: the front-fee delta is capped at Δ × `MAX_FRONT_FEE_BPS` / 10,000 (the PoC's
    /// 10^30 is refused). A forged front within the cap, killed, gives the fronted fees back: honest
    /// fronts go on and unfronted front fees reach the carriers again.
    function test_RF2_01_frontFeeDeltaCapped() public {
        _seedFronter(4);
        _exit(A, 0, D0c, 0);
        uint256 q = _push(A, CARRIER);
        assertTrue(_deliver(_finalizeForward(q)));
        _exit(A, 0, D0c, 0);
        uint256 q1 = _push(A, CARRIER);
        RootMsgF memory forged = _msgOf(q1);
        forged.leafCount += 10; // counts the source never pushes in this test
        forged.root ^= 1;
        forged.burnedOut[0] = _msgOf(q).burnedOut[0] + 1; // Δ = 1 wei
        forged.frontFeesOut[0] += 1e30;
        assertTrue(_forgeBoth(forged, q1, 1000));
        _frontRefused(forged, P00lInboxF.FeeCapExceeded.selector);
        // Within the cap: Δ = 100 units, fee delta 1.5 units (the honest one is 0.28).
        RootMsgF memory f2 = _msgOf(q1);
        f2.leafCount += 11; // another count: the first forged content holds count + 10
        f2.root ^= 2;
        f2.frontFeesOut[0] = _msgOf(q).frontFeesOut[0] + uint128(uint256(D0c) * 150 / 10_000);
        assertTrue(_forgeBoth(f2, q1, 2000));
        uint256 k = _front(f2);
        _kill(k);
        vm.chainId(B);
        assertEq(inbox[B].stateOf(0).frontedFees[0], _msgOf(q).frontFeesOut[0], "the fronted fees given back");
        assertTrue(_deliver(_finalizeForward(q1)));
        vm.chainId(B);
        uint128 carrierBefore = inbox[B].bookOf(0).carrierFees[0];
        for (uint256 i; i < 2; ++i) {
            _exit(A, 0, D0c, 0);
            uint256 q2 = _push(A, CARRIER);
            uint256 k2 = _front(_provisional(q2));
            assertTrue(_deliver(_finalizeForward(q2)));
            assertEq(uint8(inbox[B].segmentStatus(0, k2)), uint8(P00lInboxF.Status.Settled));
        }
        // An unfronted push: its front fee goes to the carriers.
        _exit(A, 0, D0c, 0);
        _carry(A);
        vm.chainId(B);
        assertEq(
            inbox[B].bookOf(0).carrierFees[0] - carrierBefore, outbox[A].frontFeeOf(0, D0c), "the carriers paid again"
        );
        _checkSupply(0);
    }

    // ------------------------------------------------------------------ RF2-06 (coordinator, same round)

    /// RF2-06: the p00l revokes by root value. A forged front that copies the honest root of count n at
    /// count n + 1, killed after root n is accepted canonically, must not revoke root n: honest claims
    /// under it go on. A front of a root already accepted canonically is refused.
    function test_RF2_06_killNeverRevokesACanonicalRoot() public {
        _seedFronter(1);
        _exit(A, 0, D0c, 0);
        uint256 q = _push(A, CARRIER);
        RootMsgF memory forged = _msgOf(q);
        forged.leafCount += 1; // the same root, another count
        assertTrue(_forgeBoth(forged, q, 1000));
        uint256 k = _front(forged);
        assertTrue(_deliver(_finalizeForward(q))); // root n accepted canonically (its flag cleared)
        vm.chainId(B);
        assertTrue(inbox[B].canonicalRoot(0, forged.root));
        assertEq(pool[B].foreignRootState(0, forged.root), 0);
        _kill(k);
        vm.chainId(B);
        assertEq(uint8(inbox[B].segmentStatus(0, k)), uint8(P00lInboxF.Status.Failed));
        assertEq(pool[B].foreignRootState(0, forged.root), 0, "the canonical root is not revoked");
        (, uint256 ri,) = pool[B].currentForeignRoot(0);
        vm.warp(vm.getBlockTimestamp() + CLAIM_WAIT);
        assertTrue(_tryClaimUnder(B, 0, D0c, USER, forged.root, ri), "honest claims under it go on");
        // A front of a canonical root at a new count: refused.
        RootMsgF memory again = _msgOf(q);
        again.leafCount += 2;
        assertTrue(_forgeBoth(again, q, 2000));
        _frontRefused(again, P00lInboxF.BadRoot.selector);
        _checkSupply(0);
    }

    // ------------------------------------------------------------------ RF2-02

    /// RF2-02, fixed: two roles. The watcher key cannot front; a fronter key's proof alone (or the
    /// watcher's alone) cannot be fronted; the watcher's kill of an honest segment is final (the
    /// fronter's Δ stays in the p00l, its range is minted there by the canonical root) and the honest
    /// root's claims reopen when its own canonical root arrives (the same tree).
    function test_RF2_02_rolesSplit() public {
        _seedFronter(2);
        vm.chainId(B);
        vm.prank(FRONTER);
        tk[B][0].transfer(PROVER, D0c);
        vm.prank(PROVER);
        tk[B][0].approve(address(inbox[B]), type(uint256).max);
        _exit(A, 0, D0c, 0);
        uint256 q = _push(A, CARRIER);
        RootMsgF memory m = _provisionalBy(q, PROVER);
        _frontRefused(m, P00lInboxF.NeedsBothProofs.selector);
        _provisionalBy(q, FRONTER);
        vm.chainId(B);
        vm.prank(PROVER);
        vm.expectRevert(P00lInboxF.NotFronter.selector);
        inbox[B].front(m);
        assertFalse(inbox[B].isFronter(PROVER), "the watcher key is not a fronter");
        uint256 k = _front(m);
        uint256 ri = _ringIndex();
        _kill(k);
        vm.chainId(B);
        vm.warp(vm.getBlockTimestamp() + 2 hours + RING_STEP);
        assertFalse(_tryClaimUnder(B, 0, D0c, USER, m.root, ri), "revoked by the kill");
        assertTrue(_deliver(_finalizeForward(q)));
        assertEq(uint8(inbox[B].segmentStatus(0, k)), uint8(P00lInboxF.Status.Failed), "the kill stands");
        vm.warp(vm.getBlockTimestamp() + CLAIM_WAIT);
        (, uint256 ri2,) = pool[B].currentForeignRoot(0);
        assertTrue(_tryClaimUnder(B, 0, D0c, USER, m.root, ri2), "the canonical root reopens the claim");
        _checkSupply(0);
    }

    // ------------------------------------------------------------------ RF2-03

    /// RF2-03, fixed: no version pin. After an in-place upgrade of the source's portal (another
    /// `version()`) the relay and the front go on. A registry the portal no longer names fails closed
    /// (`PortalChanged`: fronting pauses); the canonical path carries on.
    function test_RF2_03_portalUpgradeKeepsFronting() public {
        _seedFronter(1);
        _exit(A, 0, D0c, 0);
        uint256 q = _push(A, CARRIER);
        vm.chainId(L1);
        vm.mockCall(address(portal), abi.encodeWithSignature("version()"), abi.encode("6.1.0"));
        uint256 k = _front(_provisional(q));
        assertTrue(_deliver(_finalizeForward(q)));
        assertEq(uint8(inbox[B].segmentStatus(0, k)), uint8(P00lInboxF.Status.Settled));
        // The registry moves: relays refused, canonical still carried.
        _exit(A, 0, D0c, 0);
        uint256 q2 = _push(A, CARRIER);
        _prove(q2, address(game));
        vm.chainId(L1);
        MockAnchorStateRegistry moved = new MockAnchorStateRegistry(GAME_TYPE);
        vm.mockCall(address(portal), abi.encodeWithSignature("anchorStateRegistry()"), abi.encode(address(moved)));
        Msg memory w = queue[q2];
        RootMsgF memory m2 = _msgOf(q2);
        vm.expectRevert(P00lHubL1F.PortalChanged.selector);
        hub.relayProven(m2, w.nonce, w.gasLimit, PROVER, MIN_GAS, 0, 0);
        assertTrue(_deliver(_finalizeForward(q2)), "the canonical path still carries");
        _checkSupply(0);
    }

    // ------------------------------------------------------------------ RF2-04

    /// RF2-04, fixed: part 2 reads the revocation again. A claim begun under a fronted root just before
    /// the watcher kills it cannot complete (`RootRevoked`); the p00l keeps its balance.
    function test_RF2_04_revocationStopsABegunClaim() public {
        _seedFronter(1);
        for (uint256 i; i < 5; ++i) {
            _exit(A, 0, D0c, 0);
        }
        _carry(A);
        uint256 held0 = _totals(0);
        _exit(A, 0, D0c, 0);
        uint256 q = _push(A, CARRIER);
        RootMsgF memory forged = _msgOf(q);
        forged.leafCount += 9;
        forged.root ^= 1;
        assertTrue(_forgeBoth(forged, q, 1000));
        uint256 k = _front(forged);
        uint256 ri = _ringIndex();
        vm.chainId(B);
        vm.warp(pool[B].claimableAt(0, ri));
        PrivatePoolV2XF p = pool[B];
        uint96 v = uint96(held0 + D0c);
        PrivatePoolV2XF.TxArgs memory t = _txArgs(forged.root, ri, ids[B][0]);
        PrivatePoolV2XF.ExtData memory e = _ext(STRANGER, v, 0);
        bytes memory part1 = abi.encode("part1", ++ctr);
        t.proof = part1;
        PrivatePoolV2XF.ExtHead memory h = _head(e);
        bytes memory state = p.part1State(t, h, p.extHashHead(h));
        vm.prank(RELAYER);
        p.transactPart1(t, h);
        vm.warp(vm.getBlockTimestamp() + 30);
        _kill(k);
        assertEq(p.foreignRootState(0, forged.root), p.ROOT_REVOKED());
        t.proof = abi.encode(keccak256(part1));
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2XF.RootRevoked.selector);
        p.transactPart2(t, e, state);
        assertEq(_totals(0), held0 + D0c, "nothing drawn");
    }

    // ------------------------------------------------------------------ RF2-05

    /// RF2-05, fixed: a forged root at a future count proven by one key (the fronter's stack fooled,
    /// or the watcher's) cannot be fronted: a front needs both proofs of the same content. The
    /// watcher's honest proofs at other counts are what it proves; the forged count never gets its
    /// proof, so nothing is fronted and nothing drawn.
    function test_RF2_05_futureCountNeedsBothKeys() public {
        _seedFronter(1);
        for (uint256 i; i < 5; ++i) {
            _exit(A, 0, D0c, 0);
        }
        _carry(A);
        uint256 held0 = _totals(0);
        _exit(A, 0, D0c, 0);
        uint256 q = _push(A, CARRIER);
        RootMsgF memory forged = _msgOf(q);
        forged.leafCount += 20;
        forged.root ^= 1;
        assertTrue(_forgeProven(forged, q, 1000, FRONTER), "the fronter's fooled proof is stored");
        _frontRefused(forged, P00lInboxF.NeedsBothProofs.selector);
        RootMsgF memory other = _msgOf(q);
        other.leafCount += 21;
        other.root ^= 2;
        assertTrue(_forgeProven(other, q, 2000, PROVER), "the watcher's fooled proof is stored");
        _frontRefused(other, P00lInboxF.NeedsBothProofs.selector);
        // The watcher proves every pushed count: the honest roots are frontable, the forged ones never.
        _provisional(q);
        _exit(A, 0, D0c, 0);
        _provisional(_push(A, CARRIER));
        vm.chainId(B);
        assertFalse(inbox[B].frontable(0, forged.leafCount));
        assertTrue(inbox[B].frontable(0, _msgOf(q).leafCount));
        assertEq(inbox[B].segmentCount(0), 0, "nothing forged fronted");
        assertEq(_totals(0), held0, "nothing drawn");
    }
}
