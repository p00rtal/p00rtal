// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {RetireBase} from "./BurnMintRetire.t.sol";
import {BurnMint} from "../src/BurnMint.sol";
import {ZcashLightClient} from "../src/ZcashLightClient.sol";

/// v0.11 R2-09 in the light client: the permissionless faults, `retireOnBurnSpend`, and what a
/// retired client still allows (SPEC-contracts-v0.11 §2.3, item 9).
contract LightClientRetireTest is RetireBase {
    function test_conflict_needs_two_proven_disagreeing_siblings() public {
        uint64 parent = _tipId();
        uint32 h = tipH + 30;
        uint64 a = _postAs(h, "A");
        uint64 b = _postAs(h, "B");
        uint64 c = _postAs(h + 1, "C");
        _prove(a);
        vm.expectRevert(ZcashLightClient.NotRetirable.selector);
        _retire(a, b); // only one proven
        _prove(b);
        vm.expectRevert(ZcashLightClient.NotRetirable.selector);
        _retire(a, a);
        _prove(c);
        vm.expectRevert(ZcashLightClient.NotRetirable.selector);
        _retire(a, c); // different heights
        _retire(a, b);
        (uint64 lg,) = lc.lastGood();
        assertEq(lg, parent);
        assertEq(lc.retireKind(), 1);
        assertTrue(lc.retired());
        vm.expectRevert(ZcashLightClient.AlreadyRetired.selector);
        _retire(a, b);
    }

    function test_conflict_ancestor_is_found_across_finals() public {
        // a finalizes and the chain grows on it; b is a sibling of a that was proven too.
        uint64 parent = _tipId();
        uint32 h = tipH + 30;
        uint64 a = _postAs(h, "A");
        uint64 b = _postAs(h, "B");
        _prove(a);
        _prove(b);
        vm.warp(vm.getBlockTimestamp() + CP_WINDOW);
        lc.finalizeCheckpoint(a);
        tipH = h;
        _advance(20);
        uint64 top = _advance(20);
        uint64 d = _postAs(tipH + 10, "D");
        uint64 e = _postAs(tipH + 10, "E");
        _prove(d);
        _prove(e);
        _retire(d, e); // their parent is `top`
        (uint64 lg,) = lc.lastGood();
        assertEq(lg, top);
        assertTrue(lc.isAnchorUsable(a), "a is below lastGood");
        assertFalse(lc.isAnchorUsable(b), "never final");
        parent;
    }

    // ------------------------------------------------ v0.11.1 items 116, 117: the conflict lock

    /// Two proven siblings 40 blocks above the tip, the second posted `gap` after the first.
    /// Nothing finalizes. Returns both, the height and the second post's time.
    function _pair(uint256 gap) internal returns (uint64 a, uint64 b, uint32 h, uint256 tb) {
        h = tipH + 40;
        a = _postAs(h, "A");
        vm.warp(vm.getBlockTimestamp() + gap);
        b = _postAs(h, "B");
        tb = vm.getBlockTimestamp();
        _prove(a);
        _prove(b);
    }

    /// Whether `retire(CONFLICT, (a, b))` would pass now. The state is put back either way; a
    /// refusal must be `NotRetirable`.
    function _retires(uint64 a, uint64 b) internal returns (bool ok) {
        uint256 snap = vm.snapshotState();
        try lc.retire(1, abi.encode(a, b), "") {
            ok = true;
            assertEq(lc.retireKind(), 1);
        } catch (bytes memory err) {
            assertEq(bytes4(err), ZcashLightClient.NotRetirable.selector);
        }
        vm.revertToState(snap);
    }

    /// Admission: the second post is the conflict's record, and it counts only within one
    /// challenge window of the first (the last second, the limit, the first second past it).
    function test_admission_boundary_is_one_challenge_window() public {
        uint256 snap = vm.snapshotState();
        uint256[3] memory gaps = [uint256(CP_WINDOW) - 1, CP_WINDOW, uint256(CP_WINDOW) + 1];
        bool[3] memory want = [true, true, false];
        for (uint256 i; i < 3; ++i) {
            (uint64 a, uint64 b,,) = _pair(gaps[i]);
            assertEq(_retires(a, b), want[i], "a, b");
            assertEq(_retires(b, a), want[i], "b, a");
            vm.revertToState(snap);
        }
    }

    function testFuzz_admission_is_one_challenge_window(uint256 gap, bool swap) public {
        gap = bound(gap, 0, 4 * uint256(CP_WINDOW));
        (uint64 a, uint64 b,,) = _pair(gap);
        if (swap) (a, b) = (b, a);
        assertEq(_retires(a, b), gap <= CP_WINDOW);
    }

    /// A sibling posted too late is never a conflict: not at once, not later, and the client
    /// stays live.
    function test_a_late_sibling_never_retires() public {
        (uint64 a, uint64 b,, uint256 tb) = _pair(uint256(CP_WINDOW) + 1);
        uint256 w = lc.conflictWindow();
        uint256[4] memory at = [tb, tb + CP_WINDOW, tb + w, tb + w + 1];
        for (uint256 i; i < 4; ++i) {
            vm.warp(at[i]);
            assertFalse(_retires(a, b));
        }
        assertFalse(lc.retired());
    }

    /// Resolution: the window runs from the second post, to the second. A pair admitted in time
    /// still retires long after the admission window has closed.
    function test_resolution_boundary_runs_from_the_second_post() public {
        uint64 parent = _tipId();
        uint256 t0 = vm.getBlockTimestamp();
        (uint64 a, uint64 b,, uint256 tb) = _pair(uint256(CP_WINDOW) - 1);
        uint256 w = lc.conflictWindow();
        assertEq(tb, t0 + CP_WINDOW - 1);
        vm.warp(tb + w - 1);
        assertTrue(_retires(a, b));
        vm.warp(tb + w + 1);
        assertFalse(_retires(a, b));
        assertFalse(_retires(b, a));
        vm.warp(tb + w); // later than the first post + w: the clock is the second post's
        assertGt(vm.getBlockTimestamp(), t0 + w);
        _retire(b, a);
        (uint64 lg,) = lc.lastGood();
        assertEq(lg, parent);
    }

    function testFuzz_resolution_runs_from_the_second_post(uint256 gap, uint256 wait, bool swap) public {
        uint256 w = lc.conflictWindow();
        gap = bound(gap, 0, CP_WINDOW);
        wait = bound(wait, 0, 2 * w);
        (uint64 a, uint64 b,, uint256 tb) = _pair(gap);
        if (swap) (a, b) = (b, a);
        vm.warp(tb + wait);
        assertEq(_retires(a, b), wait <= w);
    }

    /// Nothing moves the deadline: not a refused call, not a repeated one, not a third sibling,
    /// not a proof that lands late. It is the second post's time plus the window.
    function test_no_call_moves_the_deadline() public {
        uint32 h = tipH + 40;
        uint64 a = _postAs(h, "A");
        uint64 b = _postAs(h, "B");
        uint256 tb = vm.getBlockTimestamp();
        uint256 w = lc.conflictWindow();
        _prove(a);
        for (uint256 i; i < 3; ++i) {
            vm.expectRevert(ZcashLightClient.NotRetirable.selector);
            _retire(a, b); // b is not proven yet
        }
        vm.warp(tb + CP_WINDOW / 2);
        uint64 c = _postAs(h, "C"); // a third sibling, in time for both
        _prove(c);
        vm.warp(tb + w);
        _prove(b); // the last second
        assertTrue(_retires(a, b));
        vm.warp(tb + w + 1);
        assertFalse(_retires(a, b));
        assertFalse(_retires(b, a));
        // The pairs with c have their own clock, c's post; it ends the same way.
        assertTrue(_retires(a, c));
        vm.warp(tb + CP_WINDOW / 2 + w + 1);
        assertFalse(_retires(a, c));
        assertFalse(_retires(b, c));
        assertFalse(lc.retired());
    }

    /// An open pair pauses and blocks nothing: mints are claimed and land, checkpoints are posted
    /// and finalize, before and after its window runs out unused.
    function test_an_open_conflict_pair_pauses_nothing() public {
        uint64 good = _tipId();
        (uint64 a, uint64 b, uint32 h, uint256 tb) = _pair(0);
        assertTrue(_retires(a, b), "the pair is open");
        _minted(alice, 2e7, good, "during");
        lc.finalizeCheckpoint(a); // a day on: its window has run
        tipH = h;
        uint64 top = _advance(20);
        _minted(alice, 3e7, top, "on a later anchor");
        vm.warp(tb + lc.conflictWindow() + 1);
        assertFalse(_retires(a, b), "the window ran out");
        assertFalse(lc.retired());
        top = _advance(20);
        _minted(alice, 1e7, top, "after");
        assertEq(zz.balanceOf(alice), 6e7);
        assertTrue(lc.isAnchorUsable(a));
        vm.prank(cpPoster);
        lc.withdrawEth(payable(cpPoster));
    }

    /// A pair is a fact of one client's storage. Its ids name nothing in a successor, and the
    /// same two blocks posted there sit at the conflict floor (item 93).
    function test_a_pair_of_one_generation_is_useless_in_a_successor() public {
        (uint64 a, uint64 b, uint32 h,) = _pair(0);
        _retire(a, b);
        ZcashLightClient s = lc.spawnSuccessor();
        vm.expectRevert(ZcashLightClient.NotRetirable.selector);
        s.retire(1, abi.encode(a, b), "");
        vm.startPrank(cpPoster);
        uint64 a2 = s.postCheckpoint{value: s.postBond(h)}(h, keccak256("A2"), keccak256("rA"), h);
        uint64 b2 = s.postCheckpoint{value: s.postBond(h)}(h, keccak256("B2"), keccak256("rB"), h);
        vm.stopPrank();
        rv.setTrue(rv.checkpointKey(s.checkpointStatement(a2)), true);
        rv.setTrue(rv.checkpointKey(s.checkpointStatement(b2)), true);
        s.proveCheckpoint(a2, PROOF);
        s.proveCheckpoint(b2, PROOF);
        vm.expectRevert(ZcashLightClient.NotRetirable.selector);
        s.retire(1, abi.encode(a2, b2), "");
        assertFalse(s.retired());
    }

    /// The attack of review A1: an old pair (one final, the chain long grown on it) would move
    /// `lastGood` back to the pair's parent. Past the window it is refused.
    function test_an_old_conflict_pair_is_refused() public {
        uint256 w = lc.conflictWindow();
        assertEq(w, 74 hours, "2 x 1 h + 6 h + 66 h");
        uint256 t0 = vm.getBlockTimestamp();
        (uint64 a, uint64 b,) = _conflict(40); // both posted at t0; a is final
        lc.finalizeCheckpoint(b); // a lost sibling: stale, its proof flag kept
        uint64 top;
        for (uint256 i; i < 80; ++i) {
            top = _advance(20); // 80 h of checkpoints on a
        }
        assertGt(vm.getBlockTimestamp(), t0 + w);
        vm.expectRevert(ZcashLightClient.NotRetirable.selector);
        _retire(a, b);
        vm.expectRevert(ZcashLightClient.NotRetirable.selector);
        _retire(b, a);
        assertFalse(lc.retired());
        assertEq(_tipId(), top);
        assertTrue(lc.isAnchorUsable(top));
    }

    /// The same with the sibling left pending and proven only now, in the retirement's own block:
    /// the pair's age is its posts', which a late proof does not move.
    function test_a_sibling_proven_late_does_not_refresh_an_old_pair() public {
        uint256 t0 = vm.getBlockTimestamp();
        uint32 h = tipH + 40;
        uint64 a = _postAs(h, "A");
        uint64 b = _postAs(h, "B");
        _prove(a);
        vm.warp(t0 + CP_WINDOW);
        lc.finalizeCheckpoint(a);
        tipH = h;
        vm.warp(t0 + lc.conflictWindow() + 1);
        _prove(b); // accepted: a pending checkpoint is provable at any age
        vm.expectRevert(ZcashLightClient.NotRetirable.selector);
        _retire(a, b);
        assertFalse(lc.retired());
    }

    /// The honest worst case fits, inside the contract's floor: the forged sibling is posted
    /// first, the watcher posts its own at the end of the challenge window, and that one's proof
    /// is held back by a challenge at the end of its window, answered at the end of both respond
    /// stages.
    function test_a_conflict_proven_as_late_as_the_windows_allow_still_retires() public {
        uint64 parent = _tipId();
        uint256 t0 = vm.getBlockTimestamp();
        uint32 h = tipH + 40;
        uint64 a = _postAs(h, "A");
        _prove(a);
        vm.warp(t0 + CP_WINDOW - 1);
        uint64 b = _postAs(h, "B");
        uint256 tb = vm.getBlockTimestamp();
        vm.warp(tb + CP_WINDOW - 1);
        uint256 bond = lc.challengeBond();
        vm.deal(address(this), bond);
        lc.challengeCheckpoint{value: bond}(b, bytes32(0));
        vm.warp(vm.getBlockTimestamp() + RESPOND + LATE - 1);
        rv.setTrue(rv.checkpointKey(lc.checkpointStatement(b)), true);
        lc.respondCheckpoint(b, PROOF);
        assertLt(vm.getBlockTimestamp() - tb, uint256(CP_WINDOW) + RESPOND + LATE, "inside the contract's floor");
        _retire(a, b);
        (uint64 lg,) = lc.lastGood();
        assertEq(lg, parent);
    }

    /// A client older than the window still retires on a fresh conflict at its tip.
    function test_a_fresh_conflict_at_the_tip_of_an_old_client_retires() public {
        for (uint256 i; i < 80; ++i) {
            _advance(20);
        }
        (uint64 a, uint64 b, uint64 parent) = _conflict(40);
        _retire(a, b);
        (uint64 lg,) = lc.lastGood();
        assertEq(lg, parent);
        assertEq(lc.retireKind(), 1);
    }

    /// A successor is a copy of the root's code, immutables included: it has the same window.
    function test_a_successor_has_the_conflict_window() public {
        (uint64 a, uint64 b,) = _conflict(40);
        _retire(a, b);
        ZcashLightClient s = lc.spawnSuccessor();
        assertEq(s.conflictWindow(), lc.conflictWindow());
        assertEq(s.conflictWindow(), 74 hours);
        assertEq(s.challengeWindow(), lc.challengeWindow());
    }

    /// The constructor's floor and ceiling: the dispute path of the second post, and two
    /// challenge windows over it.
    function test_constructor_bounds_the_conflict_window() public {
        ZcashLightClient.Params memory p = _lcParams();
        uint64 lo = CP_WINDOW + RESPOND + LATE;
        uint64 hi = 3 * CP_WINDOW + RESPOND + LATE;
        uint64[4] memory bad = [uint64(0), lo - 1, hi + 1, type(uint64).max];
        for (uint256 i; i < 4; ++i) {
            p.conflictWindow = bad[i];
            vm.expectRevert(ZcashLightClient.BadParams.selector);
            new ZcashLightClient(p, GENESIS, keccak256("g"), keccak256("r"));
        }
        p.conflictWindow = lo;
        assertEq(new ZcashLightClient(p, GENESIS, keccak256("g"), keccak256("r")).conflictWindow(), 73 hours);
        p.conflictWindow = hi;
        assertEq(new ZcashLightClient(p, GENESIS, keccak256("g"), keccak256("r")).conflictWindow(), 75 hours);
    }

    function testFuzz_constructor_bounds_the_conflict_window(uint64 cw, uint64 rw, uint64 lrw, uint256 w) public {
        ZcashLightClient.Params memory p = _lcParams();
        p.challengeWindow = uint64(bound(cw, 1, 60 days));
        p.respondWindow = uint64(bound(rw, 1, 60 days));
        p.lateRespondWindow = uint64(bound(lrw, 0, 60 days));
        uint256 lo = uint256(p.challengeWindow) + p.respondWindow + p.lateRespondWindow;
        uint256 hi = lo + 2 * uint256(p.challengeWindow);
        w = bound(w, lo - 1, hi + 1);
        p.conflictWindow = uint64(w);
        if (w < lo || w > hi) vm.expectRevert(ZcashLightClient.BadParams.selector);
        new ZcashLightClient(p, GENESIS, keccak256("g"), keccak256("r"));
    }

    function test_fork_fails_closed_without_a_proof() public {
        uint64 anc = _tipId();
        uint64 exc = _advance(30);
        bytes memory data = abi.encode(anc, exc, tipH + 5, keccak256("fork"), uint256(tipH + 50));
        vm.expectRevert(ZcashLightClient.InvalidProof.selector);
        lc.retire(2, data, PROOF);
        vm.expectRevert(ZcashLightClient.NotRetirable.selector); // not heavier than the tip
        lc.retire(2, abi.encode(anc, exc, tipH + 5, keccak256("fork"), uint256(tipH)), PROOF);
        vm.expectRevert(ZcashLightClient.NotRetirable.selector); // excluded not above the ancestor
        lc.retire(2, abi.encode(exc, anc, tipH + 5, keccak256("fork"), uint256(tipH + 50)), PROOF);
        rv.setForkOk(true);
        lc.retire(2, data, PROOF);
        (uint64 lg,) = lc.lastGood();
        assertEq(lg, anc);
        assertFalse(lc.isAnchorUsable(exc));
    }

    function test_sunset_at_the_last_height() public {
        vm.expectRevert(ZcashLightClient.NotRetirable.selector);
        lc.retire(4, "", "");
        assertFalse(lc.retired());
        _advance(MAX_HEIGHT - 1 - tipH);
        assertTrue(lc.retired(), "retired() holds at the sunset with nothing recorded");
        assertEq(lc.retireKind(), 0);
        lc.retire(4, "", "");
        assertEq(lc.retireKind(), 4);
    }

    function test_unknown_kind_and_burn_spend_bounds() public {
        vm.expectRevert(ZcashLightClient.NotRetirable.selector);
        lc.retire(0, "", "");
        vm.expectRevert(ZcashLightClient.NotRetirable.selector);
        lc.retire(3, "", ""); // BURN_SPEND has its own entry
        uint64 tip = _tipId();
        uint32 start = bm.startHeight();
        vm.expectRevert(ZcashLightClient.NotRetirable.selector);
        lc.retireOnBurnSpend(keccak256("nf"), tipH + 1, tip, ""); // above its anchor
        vm.expectRevert(ZcashLightClient.NotRetirable.selector);
        lc.retireOnBurnSpend(keccak256("nf"), start, tip, ""); // not after the mint's start
        uint64 pending = _post(tipH + 5);
        vm.expectRevert(ZcashLightClient.NotRetirable.selector);
        lc.retireOnBurnSpend(keccak256("nf"), tipH, pending, ""); // anchor not final
    }

    function test_retired_client_refuses_posts_but_runs_disputes() public {
        (uint64 a, uint64 b,) = _conflict(40);
        uint64 open = _post(tipH + 5); // a pending checkpoint at retirement
        _retire(a, b);
        uint256 bond = lc.postBond(tipH + 10);
        vm.prank(cpPoster);
        vm.expectRevert(ZcashLightClient.AlreadyRetired.selector);
        lc.postCheckpoint{value: bond}(tipH + 10, keccak256("x"), keccak256("y"), tipH + 10);
        // The open checkpoint still runs its course: it finalizes, but anchors nothing.
        vm.warp(vm.getBlockTimestamp() + CP_WINDOW);
        lc.finalizeCheckpoint(open);
        assertFalse(lc.isAnchorUsable(open));
        vm.prank(cpPoster);
        lc.withdrawEth(payable(cpPoster));
    }
}

/// X9 under a sequence that retires mid-way: claims and finalizes on random anchors, checkpoints
/// grow, the client retires once (CONFLICT); afterwards nothing new anchors above `lastGood`.
contract RetireHandler is Test {
    LightClientX9 internal s;

    string[] public names;
    mapping(bytes32 => uint256) public calls;
    mapping(bytes32 => uint256) public noops;

    constructor(LightClientX9 s_) {
        s = s_;
        string[4] memory n = ["advance", "claim", "finalize", "retire"];
        for (uint256 i; i < n.length; ++i) {
            names.push(n[i]);
        }
    }

    function nameCount() external view returns (uint256) {
        return names.length;
    }

    function _call(string memory n) internal {
        calls[keccak256(bytes(n))]++;
    }

    function _noop(string memory n) internal {
        noops[keccak256(bytes(n))]++;
    }

    function advance(uint32 blocks) external {
        _call("advance");
        if (!s.hAdvance(uint32(bound(blocks, 20, 60)))) _noop("advance");
    }

    function claim(uint256 anchor, uint256 amount) external {
        _call("claim");
        if (!s.hClaim(anchor, bound(amount, 1e6, 1e7))) _noop("claim");
    }

    function finalize(uint256 pick) external {
        _call("finalize");
        if (!s.hFinalize(pick)) _noop("finalize");
    }

    function retire(uint256 r) external {
        _call("retire");
        if (!s.hRetire(r)) _noop("retire");
    }
}

/// The X9 suite runs the sequence through the fixture's helpers (it owns the deployment).
contract LightClientX9 is RetireBase {
    RetireHandler internal h;
    uint64[] internal finals;
    uint256[] internal open;
    uint256 public anchoredAboveAfter; // claims accepted or mints made above lastGood after retirement
    uint256 public retiredAt; // block of the retirement

    function setUp() public override {
        super.setUp();
        finals.push(_tipId());
        h = new RetireHandler(this);
        targetContract(address(h));
        vm.deal(address(this), 1_000 ether);
    }

    /// Grow the chain; once retired, a post must revert (a probe of X9).
    function hAdvance(uint32 blocks) external returns (bool) {
        ++steps;
        if (lc.retired()) {
            _probePost(blocks);
            return true;
        }
        finals.push(_advance(blocks));
        return true;
    }

    function _probePost(uint32 blocks) internal {
        uint32 hh = tipH + blocks;
        uint256 bond = lc.postBond(hh);
        vm.prank(cpPoster);
        try lc.postCheckpoint{value: bond}(hh, keccak256(abi.encode("p", hh)), keccak256(abi.encode("r", hh)), hh) {
            ++anchoredAboveAfter;
        } catch {}
    }

    /// A claim on a random final checkpoint; after the retirement it must revert unless its anchor
    /// is usable (v0.11.1 item 95 (b): at or below `lastGood` it is taken, and later credited).
    function hClaim(uint256 anchor, uint256 amount) external returns (bool) {
        ++steps;
        uint64 cp = finals[anchor % finals.length];
        if (lc.retired()) {
            bool usable = lc.isAnchorUsable(cp);
            vm.prank(poster);
            try bm.claimMint{value: BOND}(cp, 1, alice, amount, 7, _tag(keccak256(abi.encode(open.length, amount))), PROOF) returns (
                uint256 id
            ) {
                if (usable) open.push(id);
                else ++anchoredAboveAfter;
            } catch {}
            return true; // a probe: entries above lastGood stop
        }
        open.push(_claim(poster, cp, 1, alice, amount, 7, _tag(keccak256(abi.encode(open.length, amount, cp)))));
        return true;
    }

    /// Finalize a random open claim once its window has run; a mint above lastGood after the
    /// retirement breaks X9.
    function hFinalize(uint256 pick) external returns (bool) {
        ++steps;
        _pruneStranded();
        if (open.length == 0) {
            if (lc.retired()) return _probeClosed(pick);
            this.hClaim(pick, 1e6 + (pick % 1e7));
        }
        uint256 i = pick % open.length;
        uint256 id = open[i];
        BurnMint.Mint memory m = bm.getMint(id);
        if (vm.getBlockTimestamp() < m.postedAt + WINDOW) vm.warp(m.postedAt + WINDOW);
        if (m.status == BurnMint.Status.Queued) {
            // Wait for the daily bucket; grow the chain for the PoW queue while the client lives.
            (bool anchorOk, bool dayOk) = bm.mintReady(id);
            if (!dayOk) vm.warp(vm.getBlockTimestamp() + 2 days);
            for (uint256 k; k < 8 && !anchorOk && !lc.retired(); ++k) {
                finals.push(_advance(60));
                (anchorOk,) = bm.mintReady(id);
            }
        }
        if (bm.epoch() != 0 && bm.snapBlock() == vm.getBlockNumber()) vm.roll(vm.getBlockNumber() + 1);
        bool ok;
        try bm.finalizeMint(id) returns (bool minted) {
            ok = true;
            if (minted && lc.retired() && !lc.isAnchorUsable(m.checkpointId)) ++anchoredAboveAfter;
        } catch {}
        BurnMint.Status st = bm.getMint(id).status;
        if (st == BurnMint.Status.Minted || st == BurnMint.Status.Voided) {
            closed.push(id);
            open[i] = open[open.length - 1];
            open.pop();
        }
        return ok;
    }

    uint256 internal steps; // handler calls so far in this run
    uint256[] internal closed; // minted or voided
    uint256 public remints; // a closed record that minted again (B3's ground; must stay 0)

    /// After retirement with nothing open: finalize a stranded or closed record again. A stranded
    /// one still can't land (its anchor capacity never comes); a closed one must not mint twice.
    function _probeClosed(uint256 pick) internal returns (bool) {
        uint256 n = stranded.length + closed.length;
        if (n == 0) return false;
        uint256 k = pick % n;
        bool st = k < stranded.length;
        uint256 id = st ? stranded[k] : closed[k - stranded.length];
        if (bm.epoch() != 0 && bm.snapBlock() == vm.getBlockNumber()) vm.roll(vm.getBlockNumber() + 1);
        try bm.finalizeMint(id) returns (bool minted) {
            if (minted) {
                if (st) ++strandedMinted;
                else ++remints;
            }
        } catch {}
        return true;
    }

    /// Mints queued behind the PoW cap at retirement, anchored at or below `lastGood`: the tip no
    /// longer grows, so their anchor capacity never comes (spec v0.11.1). Kept aside and counted.
    uint256[] internal stranded;
    uint256 public strandedZat;

    function _pruneStranded() internal {
        if (!lc.retired() || bm.epoch() == 0) return;
        for (uint256 i = open.length; i > 0; --i) {
            uint256 id = open[i - 1];
            BurnMint.Mint memory m = bm.getMint(id);
            if (m.status != BurnMint.Status.Queued || !lc.isAnchorUsable(m.checkpointId)) continue;
            (bool anchorOk,) = bm.mintReady(id);
            if (anchorOk) continue;
            stranded.push(id);
            strandedZat += m.amount;
            open[i - 1] = open[open.length - 1];
            open.pop();
        }
    }

    uint256 public strandedMinted;

    /// Retire once (one call in four while live: two proven siblings above the tip); otherwise
    /// grow the chain, or once retired probe a post.
    function hRetire(uint256 r) external returns (bool) {
        ++steps;
        if (lc.retired()) {
            _probePost(25);
            return true;
        }
        // Not in the run's first half (depth 64), so the sequence builds state first.
        if (r % 4 != 0 || steps < 32) {
            finals.push(_advance(25));
            return true;
        }
        (uint64 a, uint64 b,) = _conflict(25);
        finals.push(a);
        // Two claims in flight at the retirement: one on the forged sibling, one on `lastGood`.
        open.push(_claim(poster, a, 1, alice, 2e6, 7, _tag(keccak256(abi.encode("fa", steps)))));
        open.push(_claim(poster, finals[finals.length - 2], 1, alice, 2e6, 7, _tag(keccak256(abi.encode("fb", steps)))));
        _retire(a, b);
        retiredAt = block.number;
        return true;
    }

    /// X9: after the retirement no claim anchors and no mint lands above `lastGood`.
    function invariant_X9_nothing_new_above_last_good() public view {
        assertEq(anchoredAboveAfter, 0, "X9");
        assertEq(remints, 0, "a closed record minted again");
    }

    /// B1 with v0.11's terms, through the retirement.
    function invariant_B1_supply() public view {
        _supplyHolds();
    }

    function afterInvariant() external {
        if (!vm.envOr("P00R_INV_STATS", false)) return;
        uint256 n = h.nameCount();
        for (uint256 i; i < n; ++i) {
            string memory act = h.names(i);
            bytes32 key = keccak256(bytes(act));
            vm.writeLine(
                "out/inv-stats.txt",
                string.concat("LightClientX9 ", act, " ", vm.toString(h.calls(key)), " ", vm.toString(h.noops(key)))
            );
        }
        vm.writeLine(
            "out/inv-stats.txt",
            string.concat(
                "LightClientX9 #stranded ", vm.toString(stranded.length), " mints, ", vm.toString(strandedZat),
                " zat queued behind the PoW cap at retirement (",
                vm.toString(strandedMinted), " later minted)"
            )
        );
    }
}
