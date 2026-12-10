// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {R3Lib} from "../../src/registry/R3Lib.sol";
import {P00lInboxF} from "../../src/multichain/next/P00lInboxF.sol";
import {P00lHubL1F} from "../../src/multichain/next/P00lHubL1F.sol";
import {PrivatePoolV2XF} from "../../src/multichain/next/PrivatePoolV2XF.sol";
import {RootMsgF, IP00lHubF} from "../../src/multichain/next/P00lLibF.sol";
import {MockDisputeGame, MockAnchorStateRegistry} from "../../src/multichain/next/P00lMocksF.sol";
import {NextBase} from "../multichain/next/NextBase.sol";

/// The registry after an in-place upgrade: same storage, another `version()` (RF-03 pinned the version;
/// RF2-03 dropped the pin: the hub must keep relaying).
contract RegistryUpgraded is MockAnchorStateRegistry {
    constructor(uint32 t) MockAnchorStateRegistry(t) {}

    function version() external pure override returns (string memory) {
        return "3.8.0";
    }
}

/// A registry whose getters revert (RF-03: the hub fails closed).
contract RegistryBroken {
    fallback() external {
        revert("broken");
    }
}

/// Regression tests for the pre-audit of the next multichain version with root-level fronting
/// (2026-12-08, an internal record, an internal record;
/// fixes in an internal record). Each test is the
/// finding's proof of concept (`6bea850b4`), rewritten to assert the opposite outcome under the fix.
/// A "forged" root is a root message proven on L1 against an invalid game (the mock portal proves
/// anything, as a real portal does against an output root nobody has challenged yet). Since RF2-05 a
/// front needs the fronter's and the watcher's proofs, so the forged roots below are proven by both
/// FRONTER and PROVER (both of the house's stacks fooled: the §5 trust assumption failing twice); the
/// honest ones by both too. Second-round changes of expectation are marked "RF2-".
/// `FOUNDRY_PROFILE=multichain FOUNDRY_TEST=test/audit-next forge test`.
contract AuditNextTest is NextBase {
    function setUp() public {
        _deploy();
    }

    // ------------------------------------------------------------------ helpers

    function _bal(uint256 c, uint256 ai, address a) internal returns (uint256) {
        vm.chainId(c);
        return tk[c][ai].balanceOf(a);
    }

    function _totals(uint256 ai) internal returns (uint256) {
        vm.chainId(B);
        return pool[B].totals(ids[B][ai]);
    }

    /// Prove `f` on L1 by `prover` as if `qRef`'s outbox had passed it (nonce offset `off`), against
    /// `g`, relay and deliver it as provisional on B; returns whether the delivery succeeded.
    function _forgeBy(RootMsgF memory f, uint256 qRef, uint256 off, address g, address prover) internal returns (bool) {
        Msg memory w = queue[qRef];
        vm.chainId(L1);
        vm.prank(prover);
        portal.prove(w.nonce + off, w.from, w.to, w.gasLimit, abi.encodeCall(IP00lHubF.receiveFromL2, (f)), g);
        uint256 r = queue.length;
        hub.relayProven(f, w.nonce + off, w.gasLimit, prover, MIN_GAS, 0, 0);
        _collect();
        return _deliver(r);
    }

    function _forge(RootMsgF memory f, uint256 qRef, uint256 off) internal {
        assertTrue(_forgeBy(f, qRef, off, address(game), PROVER), "forged provisional delivered (watcher)");
        assertTrue(_forgeBy(f, qRef, off, address(game), FRONTER), "forged provisional delivered (fronter)");
    }

    /// `n` exits of 100 units of asset 0 from A, pushed, proven, relayed and fronted on B.
    function _frontNext(uint256 n) internal returns (uint256 k) {
        for (uint256 i; i < n; ++i) {
            _exit(A, 0, D0c, 0);
        }
        k = _front(_provisional(_push(A, CARRIER)));
    }

    function _frontNextRefused(uint256 n, bytes4 err) internal {
        for (uint256 i; i < n; ++i) {
            _exit(A, 0, D0c, 0);
        }
        RootMsgF memory m = _provisional(_push(A, CARRIER));
        vm.chainId(B);
        vm.prank(FRONTER);
        vm.expectRevert(err);
        inbox[B].front(m);
    }

    /// The forged root fronted last on B: its ring index and when claims under it would open.
    function _ringIndex() internal returns (uint256 ri) {
        vm.chainId(B);
        (, ri,) = pool[B].currentForeignRoot(0);
    }

    // ------------------------------------------------------------------ RF-01

    /// RF-01 (fix): a forged root fronted by the listed fronter waits `FRONTED_CLAIM_DELAY` (2 h); the
    /// honest provisional root at its count, relayed by the watcher within that time, conflicts with it
    /// and the inbox revokes it in the p00l: no claim under it ever draws, in any asset. The canonical
    /// root later fails the segment; the honest notes stay backed.
    function test_RF01_forgedRootRevokedByTheConflictBeforeAnyClaim() public {
        _seedFronter(1);
        for (uint256 i; i < 5; ++i) {
            _exit(A, 0, D0c, 0);
            _exit(A, 1, D1b, 0);
        }
        _carry(A);
        uint256 held0 = _totals(0);
        uint256 held1 = _totals(1);
        _exit(A, 0, D0c, 0);
        uint256 qTrue = _push(A, CARRIER);
        RootMsgF memory forged = _msgOf(qTrue);
        forged.root ^= 1;
        _forge(forged, qTrue, 1000);
        uint256 k = _front(forged);
        uint256 ri = _ringIndex();
        vm.chainId(B);
        assertEq(pool[B].foreignRootState(0, forged.root), pool[B].ROOT_FRONTED());
        uint64 at = inbox[B].segment(0, k).at;
        assertEq(pool[B].claimableAt(0, ri), at + 2 hours + RING_STEP, "a fronted root waits 2 h");
        // 610 s later (the canonical claim age): too young.
        vm.warp(at + CLAIM_WAIT);
        assertFalse(_tryClaimUnder(B, 0, uint96(held0 + D0c), STRANGER, forged.root, ri), "too young");
        // 72 min after the front the watcher's honest provisional root at the same count arrives.
        vm.warp(at + 72 minutes);
        _provisional(qTrue);
        assertTrue(inbox[B].segment(0, k).suspended, "suspended");
        assertEq(pool[B].foreignRootState(0, forged.root), pool[B].ROOT_REVOKED(), "revoked");
        assertEq(pool[B].claimableAt(0, ri), type(uint256).max);
        vm.warp(at + 2 hours + RING_STEP);
        vm.chainId(B);
        uint256 p1 = _ctrPeek();
        PrivatePoolV2XF.TxArgs memory t = _txArgs(forged.root, ri, ids[B][0]);
        PrivatePoolV2XF.ExtData memory e = _ext(STRANGER, uint96(held0), 0);
        t.proof = abi.encode("part1", p1);
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2XF.RootRevoked.selector);
        pool[B].transactPart1(t, _head(e));
        assertFalse(_tryClaimUnder(B, 1, uint96(held1), STRANGER, forged.root, ri), "asset 1: refused too");
        // The canonical root at that count: the segment fails, the root stays revoked.
        assertTrue(_deliver(_finalizeForward(qTrue)));
        assertEq(uint8(inbox[B].segment(0, k).status), uint8(P00lInboxF.Status.Failed));
        assertEq(pool[B].foreignRootState(0, forged.root), pool[B].ROOT_REVOKED());
        assertEq(_bal(B, 0, STRANGER) + _bal(B, 1, STRANGER), 0, "nothing drawn");
        // Honest notes: 6 x 100 units, 5 x 1 unit; the p00l holds them (and the fronter's lost Δ).
        assertEq(_totals(0), held0 + 2 * uint256(D0c));
        assertEq(_totals(1), held1);
    }

    function _ctrPeek() internal returns (uint256) {
        return ++ctr;
    }

    /// RF-01 (fix): without the watcher's conflict (the remaining exposure: a claim once the 2 h have
    /// passed draws on the whole p00l), the failure of the segment revokes the root: the claim of asset
    /// 1 after `SegmentFailed`, which the audited code allowed, is refused.
    function test_RF01_failureRevokesTheForgedRoot() public {
        _seedFronter(1);
        for (uint256 i; i < 5; ++i) {
            _exit(A, 0, D0c, 0);
            _exit(A, 1, D1b, 0);
        }
        _carry(A);
        uint256 held1 = _totals(1);
        _exit(A, 0, D0c, 0);
        uint256 qTrue = _push(A, CARRIER);
        RootMsgF memory forged = _msgOf(qTrue);
        forged.root ^= 1;
        _forge(forged, qTrue, 1000);
        uint256 k = _front(forged);
        uint256 ri = _ringIndex();
        vm.chainId(B);
        vm.warp(pool[B].claimableAt(0, ri));
        // The remaining exposure, measured: with no conflict, a claim 2 h + ringStep after the front draws.
        assertTrue(_tryClaimUnder(B, 0, D0c, STRANGER, forged.root, ri), "claimable after 2 h without a conflict");
        assertTrue(_deliver(_finalizeForward(qTrue)));
        assertEq(uint8(inbox[B].segment(0, k).status), uint8(P00lInboxF.Status.Failed));
        vm.chainId(B);
        assertEq(pool[B].foreignRoots(0, ri % 64), forged.root, "still in the ring");
        assertEq(pool[B].foreignRootState(0, forged.root), pool[B].ROOT_REVOKED(), "but revoked");
        assertFalse(_tryClaimUnder(B, 1, uint96(held1), STRANGER, forged.root, ri), "asset 1 after the failure: refused");
        assertEq(_totals(1), held1);
    }

    /// RF-01 (fix): a listed key's write-off is the kill switch, any time: the watcher's, for a forged
    /// root at a count the source never pushed (no honest proof can ever conflict with it), or the
    /// fronter's, on an alarm from outside the list (`ProvisionalIgnored`). It revokes the root at once.
    /// RF2-01 changed the outcome: a kill is final (Failed, not WrittenOff), and the latest segment
    /// gives the fronted count back, so the next honest root is fronted at once.
    function test_RF01_watcherWriteOffRevokesAtOnce() public {
        _seedFronter(1);
        _exit(A, 0, D0c, 0);
        uint256 q = _push(A, CARRIER);
        RootMsgF memory forged = _msgOf(q);
        forged.leafCount += 7; // a count the source never pushes
        forged.root ^= 1;
        _forge(forged, q, 1000);
        uint256 k = _front(forged);
        vm.chainId(B);
        vm.prank(STRANGER);
        vm.expectRevert(P00lInboxF.TooEarly.selector);
        inbox[B].writeOff(0, k);
        vm.prank(PROVER);
        inbox[B].writeOff(0, k);
        assertEq(pool[B].foreignRootState(0, forged.root), pool[B].ROOT_REVOKED());
        assertEq(uint8(inbox[B].segment(0, k).status), uint8(P00lInboxF.Status.Failed), "RF2-01: a kill is final");
        assertEq(inbox[B].stateOf(0).frontedCount, 0, "RF2-01: the fronted count given back");
    }

    /// RF-01/RF-07: the fronter's write-off of a forged root at a pushed count, then the conflicting
    /// canonical root: its range minted to the p00l once, the loss booked once. RF2-01 changed the path:
    /// the fronter's write-off of its own segment is a kill, final at once (Failed); as the latest
    /// segment it gives the fronted sums back, so the canonical accept mints the range to the p00l
    /// (`poolMinted`, not `failedMinted`), and the canonical root at its count finds it resolved.
    function test_RF01_fronterWriteOffThenCanonicalFails() public {
        _seedFronter(1);
        _exit(A, 0, D0c, 0);
        uint256 q = _push(A, CARRIER);
        RootMsgF memory forged = _msgOf(q);
        forged.root ^= 1;
        _forge(forged, q, 1000);
        uint256 k = _front(forged);
        vm.chainId(B);
        uint128 pm0 = inbox[B].bookOf(0).poolMinted[0];
        vm.prank(FRONTER);
        inbox[B].writeOff(0, k);
        assertEq(pool[B].foreignRootState(0, forged.root), pool[B].ROOT_REVOKED());
        assertEq(uint8(inbox[B].segment(0, k).status), uint8(P00lInboxF.Status.Failed), "RF2-01: final at once");
        // The conflicting canonical root later: the range minted to the p00l once, by the accept.
        assertTrue(_deliver(_finalizeForward(q)));
        assertEq(uint8(inbox[B].segment(0, k).status), uint8(P00lInboxF.Status.Failed));
        assertEq(inbox[B].bookOf(0).failedMinted[0], 0);
        assertEq(inbox[B].bookOf(0).poolMinted[0] - pm0, D0c, "the range minted to the p00l once");
        assertEq(inbox[B].bookOf(0).failedLoss[0], D0c, "the loss booked once");
        _checkSupply(0);
    }

    /// RF-01 (c), as designed: an inflated forged front holds the fronted high-water, so honest fronts
    /// below it are refused until the canonical root at its count fails it (liveness only, at most the
    /// canonical delay); then the fronted sums go back and the honest root is fronted.
    function test_RF01_inflatedForgedFrontStallEndsAtItsFailure() public {
        _seedFronter(3);
        _exit(A, 0, D0c, 0);
        uint256 q1 = _push(A, CARRIER);
        RootMsgF memory forged = _msgOf(q1);
        forged.burnedOut[0] += D0c;
        forged.root ^= 1;
        _forge(forged, q1, 1000);
        _front(forged);
        _exit(A, 0, D0b, 0);
        uint256 q2 = _push(A, CARRIER);
        RootMsgF memory m2 = _provisional(q2);
        vm.chainId(B);
        vm.prank(FRONTER);
        vm.expectRevert(P00lInboxF.BadRoot.selector);
        inbox[B].front(m2);
        assertTrue(_deliver(_finalizeForward(q1))); // the forged segment fails (the latest)
        uint256 k2 = _front(m2);
        assertEq(inbox[B].segment(0, k2).delta[0], D0b, "only the honest 10 units above the canonical 100");
        assertTrue(_deliver(_finalizeForward(q2)));
        assertEq(uint8(inbox[B].segment(0, k2).status), uint8(P00lInboxF.Status.Settled));
        _checkSupply(0);
    }

    // ------------------------------------------------------------------ RF-02

    /// RF-02 (fix): a failed segment that is not the latest keeps its uncovered range owed to the p00l,
    /// minted when the canonical sums pass it. The audited code left the honest notes short by 100 units
    /// (200 for 300); now the p00l holds all 300.
    function test_RF02_failedEarlierSegmentRangeMintedWhenCovered() public {
        _seedFronter(4);
        assertEq(_totals(0), 0);
        _exit(A, 0, D0c, 0);
        uint256 q1 = _push(A, CARRIER);
        RootMsgF memory forged = _msgOf(q1);
        forged.burnedOut[0] += D0c;
        forged.root ^= 1;
        _forge(forged, q1, 1000);
        uint256 k0 = _front(forged); // Δ1 = 200 units
        uint256 ri = _ringIndex();
        vm.chainId(B);
        vm.warp(pool[B].claimableAt(0, ri));
        // No conflict reached it: claims under the forged root draw its Δ (the best case of §5).
        assertTrue(_tryClaimUnder(B, 0, 2 * D0c, STRANGER, forged.root, ri));
        _exit(A, 0, D0c, 0);
        _exit(A, 0, D0c, 0);
        uint256 q2 = _push(A, CARRIER);
        _front(_provisional(q2)); // Δ2 = 100 units
        assertTrue(_deliver(_finalizeForward(q1))); // fails segment 0 (not the latest): 100 now, 100 owed
        assertEq(inbox[B].owedOf(0, k0)[0], D0c, "100 units owed to the p00l");
        assertTrue(_deliver(_finalizeForward(q2))); // the sums pass the owed range; segment 1 settles
        assertEq(inbox[B].owedOf(0, k0)[0], 0);
        assertEq(uint8(inbox[B].segment(0, 0).status), uint8(P00lInboxF.Status.Failed));
        assertEq(uint8(inbox[B].segment(0, 1).status), uint8(P00lInboxF.Status.Settled));
        assertEq(_totals(0), 3 * uint256(D0c), "the three honest notes of 100 units are backed");
        // Every unit of the canonical burns minted once (to the p00l or the fronter): nothing in flight.
        P00lInboxF.Book memory b = inbox[B].bookOf(0);
        uint256 canon = inbox[B].mintedIn(0, 0);
        assertEq(uint256(b.poolMinted[0]) + b.fronterRepaid[0] + b.failedMinted[0], canon);
        _checkSupply(0);
    }

    /// RF-02 (fix), the other order: the honest canonical root first, then the forged count's; and the
    /// owed range by `sweep` when the canonical root that passes it came earlier.
    function test_RF02_owedRangeAnyOrder() public {
        _seedFronter(4);
        _exit(A, 0, D0c, 0);
        uint256 q1 = _push(A, CARRIER);
        RootMsgF memory forged = _msgOf(q1);
        forged.burnedOut[0] += D0c;
        forged.root ^= 1;
        _forge(forged, q1, 1000);
        uint256 k0 = _front(forged);
        uint256 ri = _ringIndex();
        vm.chainId(B);
        vm.warp(pool[B].claimableAt(0, ri));
        assertTrue(_tryClaimUnder(B, 0, 2 * D0c, STRANGER, forged.root, ri));
        _exit(A, 0, D0c, 0);
        _exit(A, 0, D0c, 0);
        uint256 q2 = _push(A, CARRIER);
        _front(_provisional(q2));
        assertTrue(_deliver(_finalizeForward(q2))); // C = 300 units: settles segment 1
        assertTrue(_deliver(_finalizeForward(q1))); // stale; fails segment 0 with its whole range covered
        assertEq(inbox[B].owedOf(0, k0)[0], 0);
        assertEq(_totals(0), 3 * uint256(D0c));
        vm.expectRevert(P00lInboxF.NothingOwed.selector);
        inbox[B].sweep(0, k0);
        _checkSupply(0);
    }

    // ------------------------------------------------------------------ RF-03

    /// RF-03 (fix): a withdrawal proven against a blacklisted game is not relayed (`isGameProper`).
    function test_RF03_relayProvenRefusesABlacklistedGame() public {
        MockAnchorStateRegistry reg = MockAnchorStateRegistry(portal.anchorStateRegistry());
        _exit(A, 0, D0c, 0);
        uint256 q = _push(A, CARRIER);
        _prove(q, address(game));
        reg.blacklist(address(game));
        Msg memory w = queue[q];
        RootMsgF memory m = _msgOf(q);
        vm.chainId(L1);
        vm.expectRevert(P00lHubL1F.GameNotProper.selector);
        hub.relayProven(m, w.nonce, w.gasLimit, PROVER, MIN_GAS, 0, 0);
    }

    /// RF-03 (fix): retired games and a paused system are refused too; a game of another type is not
    /// respected; a lost game is refused.
    function test_RF03_relayProvenRefusesRetiredPausedUnrespectedLost() public {
        MockAnchorStateRegistry reg = MockAnchorStateRegistry(portal.anchorStateRegistry());
        _exit(A, 0, D0c, 0);
        uint256 q = _push(A, CARRIER);
        Msg memory w = queue[q];
        RootMsgF memory m = _msgOf(q);
        _prove(q, address(game));
        vm.chainId(L1);
        reg.setPaused(true);
        vm.expectRevert(P00lHubL1F.GameNotProper.selector);
        hub.relayProven(m, w.nonce, w.gasLimit, PROVER, MIN_GAS, 0, 0);
        reg.setPaused(false);
        vm.warp(vm.getBlockTimestamp() + 1);
        reg.retire();
        vm.expectRevert(P00lHubL1F.GameNotProper.selector);
        hub.relayProven(m, w.nonce, w.gasLimit, PROVER, MIN_GAS, 0, 0);
        // A game created after the retirement, of another type: proper, not respected.
        vm.warp(vm.getBlockTimestamp() + 1);
        MockDisputeGame other = new MockDisputeGame(GAME_TYPE + 1);
        _prove(q, address(other));
        vm.chainId(L1);
        vm.expectRevert(P00lHubL1F.GameNotRespected.selector);
        hub.relayProven(m, w.nonce, w.gasLimit, PROVER, MIN_GAS, 0, 0);
        MockDisputeGame fresh = new MockDisputeGame(GAME_TYPE);
        _prove(q, address(fresh));
        vm.chainId(L1);
        fresh.setStatus(CHALLENGER_WINS);
        vm.expectRevert(P00lHubL1F.GameLost.selector);
        hub.relayProven(m, w.nonce, w.gasLimit, PROVER, MIN_GAS, 0, 0);
        fresh.setStatus(DEFENDER_WINS);
        hub.relayProven(m, w.nonce, w.gasLimit, PROVER, MIN_GAS, 0, 0);
    }

    /// RF-03 (fix), as changed by RF2-03: the registry's address is pinned at construction and re-read
    /// from the portal on each relay; a registry the portal no longer names fails (`PortalChanged`); an
    /// in-place upgrade (another `version()`, the same address) keeps relaying (the version pin is
    /// gone); a registry whose getters revert fails closed (`BadRead`).
    function test_RF03_registryPinnedAndReadsFailClosed() public {
        address reg = portal.anchorStateRegistry();
        _exit(A, 0, D0c, 0);
        uint256 q = _push(A, CARRIER);
        _prove(q, address(game));
        Msg memory w = queue[q];
        RootMsgF memory m = _msgOf(q);
        vm.chainId(L1);
        uint256 snap = vm.snapshotState();
        vm.etch(reg, address(new RegistryUpgraded(GAME_TYPE)).code);
        hub.relayProven(m, w.nonce, w.gasLimit, PROVER, MIN_GAS, 0, 0);
        vm.revertToState(snap);
        MockAnchorStateRegistry moved = new MockAnchorStateRegistry(GAME_TYPE);
        vm.mockCall(address(portal), abi.encodeWithSignature("anchorStateRegistry()"), abi.encode(address(moved)));
        vm.expectRevert(P00lHubL1F.PortalChanged.selector);
        hub.relayProven(m, w.nonce, w.gasLimit, PROVER, MIN_GAS, 0, 0);
        vm.clearMockedCalls();
        vm.revertToState(snap);
        vm.etch(reg, address(new RegistryBroken()).code);
        vm.expectRevert(P00lHubL1F.BadRead.selector);
        hub.relayProven(m, w.nonce, w.gasLimit, PROVER, MIN_GAS, 0, 0);
        vm.revertToState(snap);
        hub.relayProven(m, w.nonce, w.gasLimit, PROVER, MIN_GAS, 0, 0);
    }

    // ------------------------------------------------------------------ RF-04

    /// RF-04 (fix): the route's ids are pinned: a provisional message naming asset 0 in two slots is
    /// refused on arrival (the delivery fails), so nothing above the root cap can be fronted.
    function test_RF04_duplicateIdsRefused() public {
        _seedFronter(5);
        _exit(A, 0, D0c, 0);
        uint256 q = _push(A, CARRIER);
        RootMsgF memory f = _msgOf(q);
        f.burnedOut[0] += D0c;
        f.dstAssetIds[1] = f.dstAssetIds[0];
        f.burnedOut[1] += 2 * D0c;
        f.root ^= 1;
        assertFalse(_forgeBy(f, q, 1000, address(game), FRONTER), "refused on arrival");
        vm.chainId(B);
        vm.prank(FRONTER);
        vm.expectRevert(P00lInboxF.BadRoot.selector);
        inbox[B].front(f);
        assertEq(inbox[B].routeAssetIds(0)[0], ids[B][0]);
        assertEq(inbox[B].routeAssetIds(0)[1], ids[B][1]);
    }

    /// RF-04 (fix): a renamed slot is refused the same way, and a failure mints each slot's range in the
    /// route's own id: asset 0 at most its burns, asset 1 its range.
    function test_RF04_renamedSlotRefusedAndFailureMintsTheRightAsset() public {
        _seedFronter(2);
        _exit(A, 0, D0c, 0);
        _exit(A, 1, D1b, 0);
        uint256 q = _push(A, CARRIER);
        RootMsgF memory f = _msgOf(q);
        f.dstAssetIds[1] = f.dstAssetIds[0];
        f.root ^= 1;
        assertFalse(_forgeBy(f, q, 1000, address(game), FRONTER), "a renamed slot is refused");
        // A forged root with the route's ids (another tree) fronted, then failed by the canonical root.
        RootMsgF memory g = _msgOf(q);
        g.root ^= 2;
        _forge(g, q, 2000);
        _front(g);
        vm.chainId(B);
        uint256 s0 = tk[B][0].totalSupply();
        uint256 s1 = tk[B][1].totalSupply();
        assertTrue(_deliver(_finalizeForward(q)));
        vm.chainId(B);
        assertEq(tk[B][0].totalSupply() - s0, D0c, "asset 0: its own range (the front fee goes to nobody)");
        assertEq(tk[B][1].totalSupply() - s1, D1b, "asset 1: its own range");
    }

    // ------------------------------------------------------------------ RF-05

    /// RF-05 (fix): a stranger's proofs (at the same count before the honest root, and ahead of time at
    /// the next count) never reach the store: both honest roots are fronted.
    function test_RF05_strangersProofsCannotBlockFronting() public {
        _seedFronter(2);
        vm.chainId(L1);
        MockDisputeGame own = new MockDisputeGame(GAME_TYPE);
        _exit(A, 0, D0c, 0);
        uint256 q = _push(A, CARRIER);
        RootMsgF memory f = _msgOf(q);
        f.root ^= 1;
        assertTrue(_forgeBy(f, q, 1000, address(own), STRANGER));
        RootMsgF memory m = _provisional(q);
        (,, bool conflicted,,) = inbox[B].provisional(0, m.leafCount);
        assertFalse(conflicted);
        _front(m);
        RootMsgF memory g = _msgOf(q);
        g.leafCount += 1;
        g.burnedOut[0] += D0c;
        g.root ^= 2;
        assertTrue(_forgeBy(g, q, 2000, address(own), STRANGER));
        _exit(A, 0, D0c, 0);
        RootMsgF memory m2 = _provisional(_push(A, CARRIER));
        assertEq(m2.leafCount, g.leafCount);
        uint256 k2 = _front(m2);
        assertEq(inbox[B].segment(0, k2).leafCount, g.leafCount, "fronted despite the stranger");
    }

    // ------------------------------------------------------------------ RF-06

    /// RF-06 (fix): the rolling window: 500 units fronted by the last second of t0's day; one second
    /// later nothing more (the audited window took 500 more); 25 hours after t0's hour, only what left.
    function test_RF06_anyTwentyFourHoursWithinTheDayCap() public {
        _seedFronter(10);
        uint256 f0 = _bal(B, 0, FRONTER);
        uint256 t0 = vm.getBlockTimestamp();
        _frontNext(1);
        vm.warp(t0 + 1 days - 1);
        _frontNext(2);
        _frontNext(2);
        assertEq(f0 - _bal(B, 0, FRONTER), DAY_CAP0);
        vm.warp(t0 + 1 days);
        _frontNextRefused(1, P00lInboxF.DayCapExceeded.selector);
        // The hour of t0 leaves the window at its 25th hour: its 100 units free up, not more (the
        // refused exit's root is fronted now; one more is refused).
        vm.warp((t0 / 1 hours + 25) * 1 hours);
        _frontNext(0);
        _frontNextRefused(1, P00lInboxF.DayCapExceeded.selector);
        assertEq(f0 - _bal(B, 0, FRONTER), DAY_CAP0 + uint256(D0c));
        assertEq(inbox[B].windowSum(0, 0), DAY_CAP0, "the window: exactly the day cap");
    }

    // ------------------------------------------------------------------ RF-07

    /// RF-07 (fix): two honest segments written off at 14 days by a stranger, their canonical roots a
    /// moment later: both settle, the fronter is repaid Δ + front fees once each, the p00l holds exactly
    /// the notes, nothing stays in flight, the carrier gets no front fee.
    function test_RF07_lateCanonicalStillSettlesOnce() public {
        _seedFronter(2);
        _exit(A, 0, D0c, 0);
        uint256 q1 = _push(A, CARRIER);
        uint256 k1 = _front(_provisional(q1));
        _exit(A, 0, D0c, 0);
        uint256 q2 = _push(A, CARRIER);
        uint256 k2 = _front(_provisional(q2));
        vm.warp(vm.getBlockTimestamp() + 14 days);
        vm.chainId(B);
        vm.startPrank(STRANGER);
        inbox[B].writeOff(0, k1);
        inbox[B].writeOff(0, k2);
        vm.stopPrank();
        uint256 f0 = _bal(B, 0, FRONTER);
        uint256 c0 = _bal(B, 0, CARRIER);
        assertTrue(_deliver(_finalizeForward(q1)));
        assertTrue(_deliver(_finalizeForward(q2)));
        uint256 fee = outbox[A].frontFeeOf(0, D0c);
        assertEq(_bal(B, 0, FRONTER) - f0, 2 * (uint256(D0c) + fee), "repaid late, once each");
        assertEq(_bal(B, 0, CARRIER), c0, "no front fee to the carrier");
        assertEq(_totals(0), 2 * uint256(D0c), "the p00l holds the two notes, no surplus");
        P00lInboxF.Book memory b = inbox[B].bookOf(0);
        uint256 canon = inbox[B].mintedIn(0, 0);
        assertEq(uint256(b.poolMinted[0]) + b.fronterRepaid[0] + b.failedMinted[0], canon, "nothing in flight");
        assertEq(b.failedLoss[0], 0);
        // A third settlement of the same count does nothing.
        assertTrue(_deliver(_finalizeForwardAgain(q2)));
        assertEq(_bal(B, 0, FRONTER) - f0, 2 * (uint256(D0c) + fee));
        _checkSupply(0);
    }

    function _finalizeForwardAgain(uint256 q) internal returns (uint256 r) {
        RootMsgF memory m = _msgOf(q);
        vm.chainId(L1);
        r = queue.length;
        hub.forward(m, m.pusher, MIN_GAS, 0, 0);
        _collect();
    }

    /// Fixture: the aliased hub is the only `receiveProvisional` sender.
    function test_fixture_provisionalNeedsTheHub() public {
        _exit(A, 0, D0c, 0);
        RootMsgF memory m = _msgOf(_push(A, CARRIER));
        vm.chainId(B);
        vm.expectRevert(P00lInboxF.NotRouteSender.selector);
        inbox[B].receiveProvisional(m, PROVER);
        vm.prank(R3Lib.aliasOf(address(hub)));
        inbox[B].receiveProvisional(m, PROVER);
    }
}
