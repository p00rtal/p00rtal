// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Hashes} from "@openzeppelin/contracts/utils/cryptography/Hashes.sol";
import {EntrySwitch} from "../src/EntrySwitch.sol";
import {WorkRootPublisher} from "../src/WorkRootPublisher.sol";
import {IWorkRoot} from "../src/interfaces/IEntrySwitch.sol";

contract MockSwitchMint {
    uint256 public triggers;

    function onSwitchTrigger() external {
        ++triggers;
    }
}

/// Voters, their weight tree (sorted-pair keccak, as OpenZeppelin's `MerkleProof`) and ballots.
abstract contract SwitchFixture is Test {
    EntrySwitch internal sw;
    WorkRootPublisher internal roots;
    MockSwitchMint internal mint;
    address internal safe = makeAddr("switch-safe");
    address internal publisher = makeAddr("publisher");

    uint256 internal constant N = 8;
    uint256[N] internal pk;
    address[N] internal voter;
    uint256[N] internal weight;
    bytes32[N] internal leaves;
    bytes32 internal root;
    uint256 internal total;

    function _setUpSwitch() internal {
        vm.warp(1_800_000_000);
        for (uint256 i; i < N; ++i) {
            pk[i] = 0xA11CE + i;
            voter[i] = vm.addr(pk[i]);
            weight[i] = (i + 1) * 100; // 100..800, total 3,600
            total += weight[i];
            leaves[i] = keccak256(bytes.concat(keccak256(abi.encode(voter[i], weight[i]))));
        }
        root = _root();
        roots = new WorkRootPublisher(publisher);
        vm.prank(publisher);
        roots.publish(1, root, total);
        mint = new MockSwitchMint();
        sw = new EntrySwitch(safe, roots, address(mint));
    }

    function _root() internal view returns (bytes32) {
        bytes32[] memory lvl = new bytes32[](N);
        for (uint256 i; i < N; ++i) {
            lvl[i] = leaves[i];
        }
        for (uint256 w = N; w > 1; w /= 2) {
            for (uint256 i; i < w / 2; ++i) {
                lvl[i] = Hashes.commutativeKeccak256(lvl[2 * i], lvl[2 * i + 1]);
            }
        }
        return lvl[0];
    }

    function _proof(uint256 idx) internal view returns (bytes32[] memory p) {
        p = new bytes32[](3);
        bytes32[] memory lvl = new bytes32[](N);
        for (uint256 i; i < N; ++i) {
            lvl[i] = leaves[i];
        }
        uint256 k;
        for (uint256 w = N; w > 1; w /= 2) {
            p[k++] = lvl[idx ^ 1];
            for (uint256 i; i < w / 2; ++i) {
                lvl[i] = Hashes.commutativeKeccak256(lvl[2 * i], lvl[2 * i + 1]);
            }
            idx /= 2;
        }
    }

    function _ballot(uint256 i, uint8 scope, uint8 round, bool support)
        internal
        view
        returns (EntrySwitch.BallotIn memory b)
    {
        uint32 tid = sw.scopeState(scope).triggerId;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk[i], sw.ballotDigest(scope, tid, round, support));
        b = EntrySwitch.BallotIn({
            support: support, weight: weight[i], sig: abi.encodePacked(r, s, v), proof: _proof(i)
        });
    }

    function _cast(uint8 scope, uint8 round, uint256[] memory who, bool support) internal returns (uint256) {
        EntrySwitch.BallotIn[] memory b = new EntrySwitch.BallotIn[](who.length);
        for (uint256 i; i < who.length; ++i) {
            b[i] = _ballot(who[i], scope, round, support);
        }
        return sw.castBallots(scope, round, b);
    }

    function _one(uint256 i) internal pure returns (uint256[] memory w) {
        w = new uint256[](1);
        w[0] = i;
    }

    function _two(uint256 i, uint256 j) internal pure returns (uint256[] memory w) {
        w = new uint256[](2);
        (w[0], w[1]) = (i, j);
    }

    function _trigger(uint8 scope) internal {
        vm.prank(safe);
        sw.trigger(scope, keccak256("advisory"));
    }

    function _lift(uint8 scope) internal {
        vm.prank(safe);
        sw.lift(scope);
    }

    function _left(uint8 scope) internal view returns (uint256 left) {
        (left,) = sw.budget(scope);
    }
}

contract EntrySwitchTest is SwitchFixture {
    uint8 internal constant CHAIN = 0;
    uint8 internal constant MINT = 1;
    uint8 internal constant ZCASH = 2;

    function setUp() public {
        _setUpSwitch();
    }

    function test_trigger_pauses_its_scope_for_w0_then_fails_open() public {
        assertTrue(sw.isOpen(7));
        _trigger(CHAIN);
        assertFalse(sw.isOpen(1));
        assertTrue(sw.isOpen(2 | 4), "the other scopes stay open");
        assertFalse(sw.isOpen(1 | 4));
        vm.warp(vm.getBlockTimestamp() + 24 hours - 1);
        assertFalse(sw.isOpen(1));
        vm.warp(vm.getBlockTimestamp() + 1);
        assertTrue(sw.isOpen(1), "no ratification: open at W0");
        assertEq(sw.pauseClock(1), 24 hours);
    }

    function test_only_the_safe_triggers_and_lifts() public {
        vm.expectRevert(EntrySwitch.NotSafe.selector);
        sw.trigger(CHAIN, 0);
        _trigger(CHAIN);
        vm.expectRevert(EntrySwitch.NotSafe.selector);
        sw.lift(CHAIN);
    }

    function test_bad_scopes_refused() public {
        vm.prank(safe);
        vm.expectRevert(EntrySwitch.BadScope.selector);
        sw.trigger(3, 0);
        EntrySwitch noMint = new EntrySwitch(safe, roots, address(0));
        vm.prank(safe);
        vm.expectRevert(EntrySwitch.BadScope.selector);
        noMint.trigger(MINT, 0);
    }

    /// T4: any number of triggers, each cut to the 24 h budget left; a spent budget refuses the
    /// Safe until 30 days after its last unratified pause ended.
    function test_t4_each_trigger_is_cut_to_the_budget_left() public {
        _trigger(ZCASH);
        vm.prank(safe);
        vm.expectRevert(EntrySwitch.Paused.selector);
        sw.trigger(ZCASH, 0);
        vm.warp(vm.getBlockTimestamp() + 6 hours);
        _lift(ZCASH);
        assertEq(_left(ZCASH), 18 hours);
        _trigger(ZCASH); // straight away: no 30-day wait
        assertEq(sw.scopeState(ZCASH).pausedUntil, vm.getBlockTimestamp() + 18 hours, "cut to the budget left");
        vm.warp(vm.getBlockTimestamp() + 10 hours);
        _lift(ZCASH);
        _trigger(ZCASH);
        assertEq(sw.scopeState(ZCASH).pausedUntil, vm.getBlockTimestamp() + 8 hours);
        assertEq(sw.scopeState(ZCASH).triggerId, 3);
        vm.warp(vm.getBlockTimestamp() + 8 hours); // runs to its end: the budget is spent
        uint256 end = vm.getBlockTimestamp();
        assertEq(sw.pauseClock(4), 24 hours);
        (uint256 left, uint256 refillAt) = sw.budget(ZCASH);
        assertEq(left, 0);
        assertEq(refillAt, end + 30 days);
        vm.prank(safe);
        vm.expectRevert(EntrySwitch.TooSoon.selector);
        sw.trigger(ZCASH, 0);
        _trigger(CHAIN); // another scope is free
        vm.warp(end + 30 days - 1);
        vm.prank(safe);
        vm.expectRevert(EntrySwitch.TooSoon.selector);
        sw.trigger(ZCASH, 0);
        vm.warp(end + 30 days);
        _trigger(ZCASH);
        assertEq(sw.scopeState(ZCASH).pausedUntil, end + 30 days + 24 hours, "refilled: a whole W0 again");
    }

    /// The T4p gap, closed: a budget spent at the end of one "period" can't be spent again at the
    /// start of the next. It refills 30 days after its last unratified pause ended, not 30 days
    /// after its first trigger.
    function test_t4_refill_counts_from_the_last_unratified_end() public {
        uint256 t0 = vm.getBlockTimestamp();
        _trigger(CHAIN);
        vm.warp(t0 + 1 hours);
        _lift(CHAIN);
        vm.warp(t0 + 29 days);
        _trigger(CHAIN);
        assertEq(sw.scopeState(CHAIN).pausedUntil, t0 + 29 days + 23 hours);
        uint256 end = t0 + 29 days + 23 hours;
        assertEq(sw.pauseClock(1), 1 hours, "the decoy's hour; the second pause just started");
        vm.warp(t0 + 30 days + 1 hours); // a period counted from the first trigger would refill here
        vm.prank(safe);
        vm.expectRevert(EntrySwitch.TooSoon.selector);
        sw.trigger(CHAIN, 0);
        vm.warp(end + 30 days - 1);
        vm.prank(safe);
        vm.expectRevert(EntrySwitch.TooSoon.selector);
        sw.trigger(CHAIN, 0);
        vm.warp(end + 30 days);
        _trigger(CHAIN);
        assertEq(sw.pauseClock(1), 24 hours, "the first budget's 24 h, and the refill's pause just started");
    }

    /// R: a ratified pause lasts 7 days from its trigger and a renewed one 14, each cut to the
    /// room the trigger saw (14 days less the days booked in the 31 before it). Only its
    /// unratified part spends the 24 h budget.
    function test_r_ratified_pause_is_cut_to_the_room_and_spends_its_unratified_part() public {
        uint256 t0 = vm.getBlockTimestamp();
        _trigger(MINT); // a decoy, lifted after 5 h
        vm.warp(t0 + 5 hours);
        _lift(MINT);
        vm.warp(t0 + 2 days);
        _trigger(MINT);
        uint256 t1 = vm.getBlockTimestamp();
        assertEq(sw.scopeState(MINT).pausedUntil, t1 + 19 hours, "cut to the budget left");
        assertEq(sw.scopeState(MINT).room, 14 days - 5 hours, "the decoy's 5 h booked");
        vm.warp(t1 + 2 hours);
        _cast(MINT, 0, _two(6, 7), true);
        sw.ratify(MINT);
        assertEq(sw.scopeState(MINT).pausedUntil, t1 + 7 days, "7 days: the room is larger");
        _cast(MINT, 1, _two(6, 7), true);
        sw.renew(MINT);
        assertEq(sw.scopeState(MINT).pausedUntil, t1 + 14 days - 5 hours, "14 days cut to the room");
        vm.warp(t1 + 14 days);
        assertEq(sw.pauseClock(2), 14 days, "14 days in all");
        (uint256 left, uint256 refillAt) = sw.budget(MINT);
        assertEq(left, 0, "no room");
        // the decoy's day and the next must leave the 31-day window
        uint256 d0 = t0 / 1 days;
        // the budget (5 h + the 2 h unratified) refills 30 days after the ratification; the room
        // is 24 h again once days d0, d0 + 2 and d0 + 3 have left the 31 (at day d0 + 34)
        assertEq(refillAt, (d0 + 34) * 1 days);
        vm.warp(refillAt - 1);
        (left,) = sw.budget(MINT);
        assertEq(left, 21 hours, "14 d less 13 d 3 h");
        vm.warp(refillAt);
        (left,) = sw.budget(MINT);
        assertEq(left, 24 hours);
        _trigger(MINT);
        assertEq(sw.scopeState(MINT).pausedUntil, refillAt + 24 hours);
    }

    /// Lifting a ratified pause early keeps it ratified and doesn't close the budget: a trigger
    /// right after gets the budget left (all of it when ratified at once).
    function test_r_lifting_a_ratified_pause_leaves_the_budget_open() public {
        _trigger(CHAIN);
        _cast(CHAIN, 0, _two(6, 7), true);
        sw.ratify(CHAIN);
        uint256 ratifiedAt = vm.getBlockTimestamp();
        vm.warp(ratifiedAt + 2 days);
        _lift(CHAIN);
        assertTrue(sw.scopeState(CHAIN).stage == EntrySwitch.Stage.Ratified);
        assertTrue(sw.isOpen(1));
        vm.expectRevert(EntrySwitch.VotingClosed.selector);
        sw.renew(CHAIN);
        (uint256 left, uint256 refillAt) = sw.budget(CHAIN);
        assertEq(left, 24 hours);
        assertEq(refillAt, 0);
        _trigger(CHAIN);
        assertEq(sw.scopeState(CHAIN).pausedUntil, ratifiedAt + 3 days);
        assertEq(sw.scopeState(CHAIN).room, 12 days, "the 2 ratified days booked");
    }

    /// R's bound with the voters: a 14-day incident, then the next ratified pause is cut so that
    /// no 30-day window holds more than 14 days, however soon it comes.
    function test_r_a_second_incident_is_cut_to_the_window() public {
        uint256 t0 = vm.getBlockTimestamp(); // 8 h into its day
        _trigger(ZCASH);
        _cast(ZCASH, 0, _two(6, 7), true);
        sw.ratify(ZCASH);
        _cast(ZCASH, 1, _two(6, 7), true);
        sw.renew(ZCASH);
        vm.warp(t0 + 14 days);
        vm.prank(safe);
        vm.expectRevert(EntrySwitch.TooSoon.selector);
        sw.trigger(ZCASH, 0);
        (, uint256 refillAt) = sw.budget(ZCASH);
        uint256 d0 = t0 / 1 days;
        // the first two days (16 h + 24 h) must leave the window: day d0 + 2 is its first, at d0 + 32
        assertEq(refillAt, (d0 + 32) * 1 days);
        vm.warp(refillAt);
        _trigger(ZCASH);
        assertEq(sw.scopeState(ZCASH).room, 1 days + 16 hours, "14 d less days d0+2 .. d0+14 (12 d 8 h)");
        _cast(ZCASH, 0, _two(6, 7), true);
        sw.ratify(ZCASH);
        assertEq(sw.scopeState(ZCASH).pausedUntil, refillAt + 1 days + 16 hours, "cut to the room");
        // the window [t0 + 14 d - 30 d + ..]: the record of both pauses
        uint256 e1 = t0 + 14 days;
        uint256 s2 = refillAt;
        uint256 e2 = refillAt + 1 days + 16 hours;
        uint256 w = e2 - 30 days; // the window that ends with the second pause
        assertLe((e1 - w) + (e2 - s2), 14 days, "at most 14 days in that window");
    }

    /// Ratified decoys (MODEL-switch-ratification §3): each ratified by mistake at 12 h and lifted
    /// at 3 days, fired as soon as a trigger would pause 12 h. Under R a scope takes 2 and the mint
    /// path 4; the rule as built took 1 and 2, because one ratification closed the budget.
    function test_r_ratified_decoys_to_disarm_the_mint_path_is_4() public {
        uint8[2] memory path = [MINT, ZCASH];
        uint256 n;
        for (uint256 k; k < 2; ++k) {
            uint8 sc = path[k];
            while (_left(sc) >= 12 hours) {
                uint256 t = vm.getBlockTimestamp();
                _trigger(sc);
                vm.warp(t + 12 hours - 1);
                _cast(sc, 0, _two(6, 7), true);
                sw.ratify(sc);
                vm.warp(t + 3 days);
                _lift(sc);
                ++n;
                assertLe(n, 4);
            }
        }
        assertEq(n, 4);
        assertLt(_left(MINT), 12 hours);
        assertLt(_left(ZCASH), 12 hours);
    }

    /// The founder's decoy case (MODEL-v011-findings §2.3): decoy false alarms, each lifted 6 h
    /// after its trigger, needed to leave the mint path (MINT and ZCASH) with no trigger. As built
    /// before T4 (one trigger per scope per 30 days) it took 2: one a scope. Under T4 it takes 8.
    function test_t4_decoys_to_disarm_the_mint_path_at_6h_lifts_is_8() public {
        uint8[2] memory path = [MINT, ZCASH];
        uint256 decoys;
        for (uint256 k; k < 2; ++k) {
            uint8 sc = path[k];
            while (_left(sc) > 0) {
                assertTrue(decoys < 8, "disarmed later than 8 decoys");
                _trigger(sc);
                vm.warp(vm.getBlockTimestamp() + 6 hours);
                if (!sw.isOpen(uint8(1) << sc)) _lift(sc);
                ++decoys;
                if (decoys == 7) assertEq(_left(ZCASH), 6 hours, "after 7 the mint path still pauses 6 h");
            }
        }
        assertEq(decoys, 8);
        vm.prank(safe);
        vm.expectRevert(EntrySwitch.TooSoon.selector);
        sw.trigger(MINT, 0);
        vm.prank(safe);
        vm.expectRevert(EntrySwitch.TooSoon.selector);
        sw.trigger(ZCASH, 0);
        _trigger(CHAIN); // the escrows' own scope is untouched
        assertEq(sw.pauseClock(2 | 4), 48 hours, "each scope's whole budget");
    }

    /// Decoys a scope needs at lift time L, whatever L: ceil(24 h / L), all within 30 days of each
    /// other; the scope's pause never passes 24 h.
    function testFuzz_t4_decoys_per_scope(uint256 lift, uint256 gap) public {
        lift = bound(lift, 1 minutes, 24 hours);
        gap = bound(gap, 0, 29 days);
        uint256 want = (24 hours + lift - 1) / lift;
        uint256 n;
        while (_left(ZCASH) > 0) {
            _trigger(ZCASH);
            vm.warp(vm.getBlockTimestamp() + lift);
            if (!sw.isOpen(4)) _lift(ZCASH);
            ++n;
            vm.warp(vm.getBlockTimestamp() + gap / want); // gaps well under 30 days
        }
        assertEq(n, want);
        assertEq(sw.pauseClock(4), 24 hours);
    }

    function test_lift_only_shortens() public {
        _trigger(CHAIN);
        vm.warp(vm.getBlockTimestamp() + 3 hours);
        _lift(CHAIN);
        assertTrue(sw.isOpen(1));
        assertEq(sw.pauseClock(1), 3 hours);
        vm.prank(safe);
        vm.expectRevert(EntrySwitch.NotPaused.selector);
        sw.lift(CHAIN);
        vm.expectRevert(EntrySwitch.VotingClosed.selector);
        sw.ratify(CHAIN); // a lifted trigger can't be ratified
        vm.warp(vm.getBlockTimestamp() + 1 days);
        assertEq(sw.pauseClock(1), 3 hours, "the clock stopped at the lift");
    }

    function test_ratify_needs_quorum_and_a_majority() public {
        _trigger(CHAIN);
        // voter 0 alone: 100 of 3,600 = 2.8% < 10%
        assertEq(_cast(CHAIN, 0, _one(0), true), 1);
        vm.expectRevert(EntrySwitch.NoQuorum.selector);
        sw.ratify(CHAIN);
        // + voter 1 against (200): cast 300 = 8.3%
        _cast(CHAIN, 0, _one(1), false);
        vm.expectRevert(EntrySwitch.NoQuorum.selector);
        sw.ratify(CHAIN);
        // + voter 2 for (300): cast 600 >= 360; yes 400 of 600 > half
        _cast(CHAIN, 0, _one(2), true);
        sw.ratify(CHAIN);
        assertEq(sw.scopeState(CHAIN).pausedUntil, vm.getBlockTimestamp() + 7 days);
        vm.warp(vm.getBlockTimestamp() + 7 days - 1);
        assertFalse(sw.isOpen(1));
        vm.warp(vm.getBlockTimestamp() + 1);
        assertTrue(sw.isOpen(1));
    }

    function test_majority_rule_for_chain_and_a_third_for_mint() public {
        // yes 300 (voter 2), no 500 (voter 4): 37.5% for, quorum met
        _trigger(CHAIN);
        _cast(CHAIN, 0, _one(2), true);
        _cast(CHAIN, 0, _one(4), false);
        assertFalse(sw.passes(CHAIN, 0), "a minority can't continue a CHAIN pause");
        _trigger(MINT);
        _cast(MINT, 0, _one(2), true);
        _cast(MINT, 0, _one(4), false);
        assertTrue(sw.passes(MINT, 0), "a third continues a MINT pause");
        sw.ratify(MINT);
        assertEq(mint.triggers(), 1, "the MINT trigger took the snapshot");
    }

    function test_renew_is_a_second_vote_to_14_days() public {
        _trigger(ZCASH);
        _cast(ZCASH, 0, _two(6, 7), true);
        sw.ratify(ZCASH);
        vm.expectRevert(EntrySwitch.NoQuorum.selector);
        sw.renew(ZCASH); // round 1 has no ballots yet
        assertEq(_cast(ZCASH, 1, _two(6, 7), true), 2, "the same voters vote again in round 1");
        sw.renew(ZCASH);
        uint40 t0 = sw.scopeState(ZCASH).triggerAt;
        assertEq(sw.scopeState(ZCASH).pausedUntil, t0 + 14 days);
        vm.expectRevert(EntrySwitch.VotingClosed.selector);
        sw.renew(ZCASH);
        vm.warp(t0 + 14 days);
        assertTrue(sw.isOpen(4));
        assertEq(sw.pauseClock(4), 14 days);
    }

    function test_ratify_after_w0_is_too_late() public {
        _trigger(CHAIN);
        EntrySwitch.BallotIn[] memory b = new EntrySwitch.BallotIn[](1);
        b[0] = _ballot(7, CHAIN, 0, true);
        vm.warp(vm.getBlockTimestamp() + 24 hours);
        vm.expectRevert(EntrySwitch.VotingClosed.selector);
        sw.castBallots(CHAIN, 0, b);
        vm.expectRevert(EntrySwitch.VotingClosed.selector);
        sw.ratify(CHAIN);
    }

    function test_bad_repeated_and_foreign_ballots_are_skipped() public {
        _trigger(CHAIN);
        EntrySwitch.BallotIn[] memory b = new EntrySwitch.BallotIn[](5);
        b[0] = _ballot(7, CHAIN, 0, true);
        b[1] = _ballot(7, CHAIN, 0, true); // repeated
        b[2] = _ballot(6, CHAIN, 0, true);
        b[2].weight += 1; // a weight not in the root
        b[3] = _ballot(5, CHAIN, 0, true);
        b[3].sig = hex"00"; // not a signature
        b[4] = _ballot(4, ZCASH, 0, true); // signed for another scope: recovers someone else
        assertEq(sw.castBallots(CHAIN, 0, b), 1);
        (,, uint256[2] memory yes,) = sw.vote(CHAIN, 1);
        assertEq(yes[0], 800);
    }

    function test_a_ballot_does_not_replay_across_triggers_or_chains() public {
        _trigger(CHAIN);
        EntrySwitch.BallotIn[] memory b = new EntrySwitch.BallotIn[](1);
        b[0] = _ballot(7, CHAIN, 0, true);
        vm.warp(vm.getBlockTimestamp() + 1 hours);
        _lift(CHAIN);
        _trigger(CHAIN); // trigger 2, on the budget left
        assertEq(sw.castBallots(CHAIN, 0, b), 0, "trigger 1's ballot");
        bytes32 d = sw.ballotDigest(CHAIN, 2, 0, true);
        vm.chainId(8453);
        assertTrue(sw.ballotDigest(CHAIN, 2, 0, true) != d, "the domain binds the chain");
    }

    function test_no_root_no_ratification() public {
        EntrySwitch bare = new EntrySwitch(safe, new WorkRootPublisher(publisher), address(0));
        vm.prank(safe);
        bare.trigger(CHAIN, 0);
        vm.expectRevert(EntrySwitch.VotingClosed.selector);
        bare.castBallots(CHAIN, 0, new EntrySwitch.BallotIn[](0));
        vm.expectRevert(EntrySwitch.NoQuorum.selector);
        bare.ratify(CHAIN);
    }

    function test_root_is_the_one_at_the_trigger() public {
        _trigger(CHAIN);
        vm.prank(publisher);
        roots.publish(2, keccak256("another root"), 1);
        _cast(CHAIN, 0, _two(6, 7), true);
        sw.ratify(CHAIN); // counted against epoch 1's root and weight
        (bytes32 r, uint256 t,,) = sw.vote(CHAIN, 1);
        assertEq(r, root);
        assertEq(t, total);
    }

    function test_pause_clock_sums_the_mask_and_never_falls() public {
        _trigger(CHAIN);
        vm.warp(vm.getBlockTimestamp() + 2 hours);
        _trigger(ZCASH);
        vm.warp(vm.getBlockTimestamp() + 1 hours);
        assertEq(sw.pauseClock(1), 3 hours);
        assertEq(sw.pauseClock(4), 1 hours);
        assertEq(sw.pauseClock(1 | 4), 4 hours);
        assertEq(sw.pauseClock(2), 0);
        _lift(CHAIN);
        uint256 c = sw.pauseClock(1 | 4);
        vm.warp(vm.getBlockTimestamp() + 1);
        assertEq(sw.pauseClock(1 | 4), c + 1, "ZCASH still runs, CHAIN stopped");
    }

    /// The griefing bound (RESEARCH-thorchain §3.5): a Safe that triggers a scope whenever it may,
    /// never ratified, pauses it 24 h and then waits 30 days for the refill: 24 h in every 31
    /// days, 3.23% (one trigger per 30 days gave 3.33%).
    function test_griefing_safe_downtime_is_one_day_in_31() public {
        uint256 t0 = vm.getBlockTimestamp();
        for (uint256 m; m < 12; ++m) {
            _trigger(CHAIN);
            vm.warp(vm.getBlockTimestamp() + 24 hours);
            (, uint256 refillAt) = sw.budget(CHAIN);
            vm.warp(refillAt);
        }
        uint256 paused = sw.pauseClock(1);
        uint256 span = vm.getBlockTimestamp() - t0;
        assertEq(paused, 12 * 24 hours);
        assertEq(span, 12 * 31 days);
        assertEq((paused * 10_000) / span, 322, "3.23% of the time");
    }

    /// Ballot weights and orders: any order of the same ballots gives the same tally; the rule's
    /// edge is exact.
    function testFuzz_tally_is_order_free(uint256 seed, uint256 mask) public {
        mask = bound(mask, 1, (1 << N) - 1);
        _trigger(MINT);
        uint256[] memory who = new uint256[](N);
        uint256 n;
        for (uint256 i; i < N; ++i) {
            if ((mask >> i) & 1 == 1) who[n++] = i;
        }
        // a seeded shuffle
        for (uint256 i = n; i > 1; --i) {
            uint256 j = uint256(keccak256(abi.encode(seed, i))) % i;
            (who[i - 1], who[j]) = (who[j], who[i - 1]);
        }
        uint256 yes;
        uint256 cast;
        EntrySwitch.BallotIn[] memory b = new EntrySwitch.BallotIn[](n);
        for (uint256 i; i < n; ++i) {
            bool sup = (uint256(keccak256(abi.encode(seed, "s", who[i]))) & 1) == 1;
            b[i] = _ballot(who[i], MINT, 0, sup);
            cast += weight[who[i]];
            if (sup) yes += weight[who[i]];
        }
        assertEq(sw.castBallots(MINT, 0, b), n);
        bool want = cast * 10_000 >= total * 1_000 && yes * 3 >= cast;
        assertEq(sw.passes(MINT, 0), want);
    }
}

/// The ring's two internal functions, exposed.
contract RingProbe is EntrySwitch {
    constructor(address safe_, IWorkRoot roots_) EntrySwitch(safe_, roots_, address(0)) {}

    function book(uint256[4] memory r, uint256 a, uint256 e, uint256 now_) external pure returns (uint256[4] memory) {
        _book(r, a, e, now_);
        return r;
    }

    function in31(uint256[4] memory r, uint256 t) external pure returns (uint256) {
        return _in31(r, t);
    }
}

contract EntrySwitchRingTest is SwitchFixture {
    RingProbe internal probe;

    function setUp() public {
        _setUpSwitch();
        probe = new RingProbe(safe, roots);
    }

    /// Up to 12 disjoint pauses in order, each booked at the next one's start: the ring's sum for
    /// the 31 days up to any time equals the plain sum of their overlap with those days.
    function testFuzz_r_ring_equals_a_plain_sum(uint256 seed, uint256 probeAt) public view {
        uint256[4] memory r;
        uint256 t = 1_800_000_000 + (seed % 1 days);
        uint256[12] memory a;
        uint256[12] memory e;
        uint256 n = 1 + (seed >> 8) % 12;
        for (uint256 k; k < n; ++k) {
            t += uint256(keccak256(abi.encode(seed, k, "gap"))) % 20 days;
            a[k] = t;
            t += 1 + uint256(keccak256(abi.encode(seed, k, "len"))) % 14 days;
            e[k] = t;
        }
        for (uint256 k; k < n; ++k) {
            uint256 next = k + 1 < n ? a[k + 1] : e[k];
            r = probe.book(r, a[k], e[k], next); // booked when the next trigger comes
        }
        uint256 at = e[n - 1] + bound(probeAt, 0, 40 days);
        uint256 lo = (at / 1 days) * 1 days;
        lo = lo > 30 days ? lo - 30 days : 0;
        uint256 want;
        for (uint256 k; k < n; ++k) {
            uint256 x = a[k] > lo ? a[k] : lo;
            uint256 y = e[k] < at ? e[k] : at;
            if (y > x) want += y - x;
        }
        assertEq(probe.in31(r, at), want);
    }

    /// A counter last written 32 days or more before is not read as the day's.
    function test_r_stale_counters_read_as_zero() public view {
        uint256[4] memory r;
        uint256 d = 20_000;
        r = probe.book(r, d * 1 days, d * 1 days + 3 hours, d * 1 days + 3 hours);
        assertEq(probe.in31(r, d * 1 days + 4 hours), 3 hours);
        assertEq(probe.in31(r, (d + 30) * 1 days), 3 hours, "day d is still in the 31");
        assertEq(probe.in31(r, (d + 31) * 1 days), 0, "day d has left");
        assertEq(probe.in31(r, (d + 32) * 1 days), 0, "counter d % 32 is day d + 32's slot, its tag is d's");
    }
}

/// Every pause each scope has had, read from the switch after every action, and the T4 bounds
/// measured on that record independently of the switch's budget fields: the most paused time
/// and the most unratified time in any 30-day window.
abstract contract PauseRecord is SwitchFixture {
    uint256 internal constant WINDOW = 30 days;
    mapping(uint8 => uint256[]) internal _start;
    mapping(uint8 => uint256[]) internal _end;
    /// where the unratified part ends: the ratification, or the end for an unratified pause
    mapping(uint8 => uint256[]) internal _unratEnd;

    uint256 public maxPause; // the longest pause of one trigger (S1)
    uint256[3] public maxIn30; // the most paused seconds of a scope in any 30-day window (S5)
    uint256[3] public maxUnratifiedIn30; // the most unratified paused seconds in any 30 days (S2)
    uint256 public clockFell; // S3
    uint256 public clockOff; // pauseClock against the record
    uint256 public missed; // a trigger the record didn't see
    uint256 public roomOff; // R: a trigger's room against the record's 31 days
    uint256[8] internal _lastClock;

    function _record() internal {
        for (uint8 sc; sc < 3; ++sc) {
            EntrySwitch.ScopeState memory s = sw.scopeState(sc);
            uint256 n = _start[sc].length;
            if (s.triggerId == 0) continue;
            if (s.triggerId > n + 1) ++missed;
            if (s.triggerId > n) {
                _start[sc].push(s.triggerAt);
                _end[sc].push(s.pausedUntil);
                _unratEnd[sc].push(s.pausedUntil);
                n++;
                if (s.triggerId == n) _roomCheck(sc, s);
            }
            bool ratified = s.stage == EntrySwitch.Stage.Ratified || s.stage == EntrySwitch.Stage.Renewed;
            _end[sc][n - 1] = s.pausedUntil;
            if (!ratified) _unratEnd[sc][n - 1] = s.pausedUntil;
            else if (_unratEnd[sc][n - 1] > vm.getBlockTimestamp()) _unratEnd[sc][n - 1] = _ratifiedAt(sc, n - 1);
            if (s.pausedUntil - s.triggerAt > maxPause) maxPause = s.pausedUntil - s.triggerAt;
            _windows(sc);
            _clock(sc);
        }
        for (uint8 m = 1; m < 8; ++m) {
            uint256 c = sw.pauseClock(m);
            if (c < _lastClock[m]) ++clockFell;
            _lastClock[m] = c;
        }
    }

    /// Set by the handler in the block it ratifies (the record reads the state only after).
    mapping(uint8 => mapping(uint256 => uint256)) internal _ratAt;

    function _ratifiedAt(uint8 sc, uint256 k) internal view returns (uint256) {
        uint256 r = _ratAt[sc][k + 1];
        return r == 0 ? vm.getBlockTimestamp() : r;
    }

    /// The windows that can hold the last pause: their worst case starts at a pause's start or
    /// ends at a pause's end (the paused time in [w, w + 30 d) is piecewise linear in w).
    function _windows(uint8 sc) internal {
        uint256 n = _start[sc].length;
        uint256 lo = n - 1;
        while (lo > 0 && _end[sc][lo - 1] + WINDOW > _start[sc][n - 1]) --lo;
        for (uint256 c = lo; c < n; ++c) {
            _window(sc, _start[sc][c], lo, n);
            if (_end[sc][c] > WINDOW) _window(sc, _end[sc][c] - WINDOW, lo, n);
            if (_unratEnd[sc][c] > WINDOW) _window(sc, _unratEnd[sc][c] - WINDOW, lo, n);
        }
    }

    function _window(uint8 sc, uint256 w, uint256 lo, uint256 n) internal {
        uint256 all;
        uint256 unr;
        for (uint256 k = lo; k < n; ++k) {
            uint256 a = _start[sc][k] > w ? _start[sc][k] : w;
            uint256 b = _end[sc][k] < w + WINDOW ? _end[sc][k] : w + WINDOW;
            if (b > a) all += b - a;
            uint256 bu = _unratEnd[sc][k] < w + WINDOW ? _unratEnd[sc][k] : w + WINDOW;
            if (bu > a) unr += bu - a;
        }
        if (all > maxIn30[sc]) maxIn30[sc] = all;
        if (unr > maxUnratifiedIn30[sc]) maxUnratifiedIn30[sc] = unr;
    }

    /// R, checked against the record at every new trigger: its room is 14 days less the paused
    /// seconds of the earlier pauses in the 31 whole days up to the trigger (an equality).
    function _roomCheck(uint8 sc, EntrySwitch.ScopeState memory s) internal {
        uint256 t = s.triggerAt;
        uint256 lo = (t / 1 days) * 1 days;
        lo = lo > 30 days ? lo - 30 days : 0;
        uint256 sum;
        for (uint256 k; k + 1 < _start[sc].length; ++k) {
            uint256 x = _start[sc][k] > lo ? _start[sc][k] : lo;
            uint256 y = _end[sc][k] < t ? _end[sc][k] : t;
            if (y > x) sum += y - x;
        }
        uint256 want = sum >= 14 days ? 0 : 14 days - sum;
        if (s.room != want) ++roomOff;
    }

    /// pauseClock(scope) == the paused seconds on the record so far (an equality).
    function _clock(uint8 sc) internal {
        uint256 t;
        uint256 now_ = vm.getBlockTimestamp();
        for (uint256 k; k < _start[sc].length; ++k) {
            uint256 e = _end[sc][k] < now_ ? _end[sc][k] : now_;
            t += e - _start[sc][k];
        }
        if (sw.pauseClock(uint8(1) << sc) != t) ++clockOff;
    }

    function pauses(uint8 sc) external view returns (uint256) {
        return _start[sc].length;
    }
}

/// S1, S2, S3 and S5 under a Safe that triggers and lifts at will, relayers, ratifications,
/// renewals and time. Built for `fail_on_revert`: every action does something allowed, or is
/// counted as a skip.
contract SwitchHandler is PauseRecord {
    string[] public names;
    mapping(bytes32 => uint256) public calls;
    mapping(bytes32 => uint256) public noops;

    constructor() {
        _setUpSwitch();
        string[6] memory n = ["trigger", "lift", "cast", "ratify", "renew", "warp"];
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

    /// The Safe triggers the scope as soon as it may (waiting if it must): the griefing Safe.
    function trigger(uint8 scope) external {
        _call("trigger");
        _triggerNow(uint8(bound(scope, 0, 2)));
        _record();
    }

    /// Waits until the scope may be triggered again (its pause over, its budget not spent or
    /// closed), then triggers it.
    function _triggerNow(uint8 scope) internal {
        uint256 until = sw.scopeState(scope).pausedUntil;
        if (until > vm.getBlockTimestamp()) vm.warp(until);
        (uint256 left, uint256 refillAt) = sw.budget(scope);
        if (left == 0) vm.warp(refillAt);
        _record();
        _trigger(scope);
        _record();
    }

    /// A scope in `ok`'s state, from `from` on; if none, `make` brings scope `from % 3` there.
    function _ensure(
        uint8 from,
        function(EntrySwitch.ScopeState memory) view returns (bool) ok,
        function(uint8) internal make
    ) internal returns (uint8 sc) {
        sc = _pick(from, ok);
        if (sc == 3) {
            sc = uint8(uint256(from) % 3);
            make(sc);
        }
    }

    /// Every voter for: quorum and every rule pass unless "no" ballots already outweigh.
    function _ratifyNow(uint8 sc) internal {
        if (!_ratifiable(sw.scopeState(sc))) _triggerNow(sc);
        _cast(sc, 0, _subset(255), true);
        if (sw.passes(sc, 0)) _ratify(sc);
    }

    function _ratify(uint8 sc) internal {
        _ratAt[sc][sw.scopeState(sc).triggerId] = vm.getBlockTimestamp();
        sw.ratify(sc);
        _record();
    }

    /// The first scope at or after `from` (mod 3) that `ok` accepts, or 3.
    function _pick(uint8 from, function(EntrySwitch.ScopeState memory) view returns (bool) ok)
        internal
        view
        returns (uint8)
    {
        for (uint8 k; k < 3; ++k) {
            uint8 sc = uint8((uint256(from) + k) % 3);
            if (ok(sw.scopeState(sc))) return sc;
        }
        return 3;
    }

    function _paused(EntrySwitch.ScopeState memory s) internal view returns (bool) {
        return vm.getBlockTimestamp() < s.pausedUntil;
    }

    function _voting(EntrySwitch.ScopeState memory s) internal view returns (bool) {
        return vm.getBlockTimestamp() < s.pausedUntil
            && (s.stage == EntrySwitch.Stage.Triggered || s.stage == EntrySwitch.Stage.Ratified);
    }

    function _ratifiable(EntrySwitch.ScopeState memory s) internal view returns (bool) {
        return vm.getBlockTimestamp() < s.pausedUntil && s.stage == EntrySwitch.Stage.Triggered;
    }

    function _renewable(EntrySwitch.ScopeState memory s) internal view returns (bool) {
        return vm.getBlockTimestamp() < s.pausedUntil && s.stage == EntrySwitch.Stage.Ratified;
    }

    /// The Safe lifts a paused scope (one is triggered first if none is), after `after` seconds.
    function lift(uint8 scope, uint256 after_) external {
        _call("lift");
        uint8 sc = _ensure(scope, _paused, _triggerNow);
        uint256 until = sw.scopeState(sc).pausedUntil;
        uint256 to = vm.getBlockTimestamp() + bound(after_, 0, 30 hours);
        if (to < until) vm.warp(to);
        if (vm.getBlockTimestamp() >= until) {
            _record();
            return _noop("lift");
        }
        _lift(sc);
        _record();
    }

    /// A relayer posts a random subset's ballots on a scope that is voting (one is triggered if
    /// none is).
    function cast(uint8 scope, uint256 mask, bool support) external {
        _call("cast");
        uint8 sc = _ensure(scope, _voting, _triggerNow);
        uint8 round = sw.scopeState(sc).stage == EntrySwitch.Stage.Triggered ? 0 : 1;
        _cast(sc, round, _subset(bound(mask, 1, 255)), support);
        _record();
    }

    /// The voters ratify: a random subset votes for (enough or not), then `ratify` if it passes.
    function ratify(uint8 scope, uint256 mask) external {
        _call("ratify");
        uint8 sc = _ensure(scope, _ratifiable, _triggerNow);
        _cast(sc, 0, _subset(bound(mask, 1, 255) | 0x80), true); // the heaviest voter: quorum
        if (!sw.passes(sc, 0)) return _noop("ratify");
        _ratify(sc);
    }

    function renew(uint8 scope, uint256 mask) external {
        _call("renew");
        uint8 sc = _ensure(scope, _renewable, _ratifyNow);
        if (!_renewable(sw.scopeState(sc))) return _noop("renew");
        _cast(sc, 1, _subset(bound(mask, 1, 255) | 0x80), true);
        if (!sw.passes(sc, 1)) return _noop("renew");
        sw.renew(sc);
        _record();
    }

    function _subset(uint256 mask) internal pure returns (uint256[] memory who) {
        uint256 n;
        for (uint256 i; i < N; ++i) {
            if ((mask >> i) & 1 == 1) ++n;
        }
        who = new uint256[](n);
        n = 0;
        for (uint256 i; i < N; ++i) {
            if ((mask >> i) & 1 == 1) who[n++] = i;
        }
    }

    function warp(uint256 dt) external {
        _call("warp");
        vm.warp(vm.getBlockTimestamp() + bound(dt, 1, 10 days));
        _record();
    }

    function switchAddr() external view returns (EntrySwitch) {
        return sw;
    }
}

contract EntrySwitchInvariants is Test {
    SwitchHandler internal h;

    function setUp() public {
        h = new SwitchHandler();
        targetContract(address(h));
    }

    /// S1: no trigger pauses for more than 14 days.
    function invariant_S1_at_most_14_days_a_trigger() public view {
        assertLe(h.maxPause(), 14 days, "S1");
    }

    /// S2 (T4): unratified pause, the Safe's alone, is at most 24 h of any 30-day window, even
    /// with ratified pauses between.
    function invariant_S2_unratified_at_most_a_day_in_any_30() public view {
        for (uint256 sc; sc < 3; ++sc) {
            assertLe(h.maxUnratifiedIn30(sc), 24 hours, "S2");
        }
    }

    /// S5 (T4): with the voters, at most 14 paused days in any 30-day window.
    function invariant_S5_at_most_14_days_in_any_30() public view {
        for (uint256 sc; sc < 3; ++sc) {
            assertLe(h.maxIn30(sc), 14 days, "S5");
        }
    }

    /// R: every trigger's room is 14 days less the record's paused seconds in the 31 whole days
    /// before it, so the switch's day ring neither loses nor invents a paused second.
    function invariant_R_room_matches_the_record() public view {
        assertEq(h.roomOff(), 0, "R");
    }

    /// S3: pauseClock never falls, for every mask, and equals the record's paused time.
    function invariant_S3_clock_is_monotone_and_exact() public view {
        assertEq(h.clockFell(), 0, "S3");
        assertEq(h.clockOff(), 0, "clock == record");
        assertEq(h.missed(), 0, "every trigger recorded");
    }

    function afterInvariant() external {
        if (!vm.envOr("P00R_INV_STATS", false)) return;
        uint256 n = h.nameCount();
        for (uint256 i; i < n; ++i) {
            string memory act = h.names(i);
            bytes32 key = keccak256(bytes(act));
            vm.writeLine(
                "out/inv-stats.txt",
                string.concat(
                    "EntrySwitchInvariants ", act, " ", vm.toString(h.calls(key)), " ", vm.toString(h.noops(key))
                )
            );
        }
    }
}

/// The Safe alone (no voter ever ratifies): it tries to trigger at any time, lifts decoys at any
/// moment and lets pauses run. The bound: at most 24 h paused in any 30-day window, per scope.
contract SafeOnlyHandler is PauseRecord {
    string[] public names;
    mapping(bytes32 => uint256) public calls;
    mapping(bytes32 => uint256) public noops;
    uint256 public refusedWithBudget; // a trigger refused although the budget had room

    constructor() {
        _setUpSwitch();
        string[4] memory n = ["tryTrigger", "decoy", "lift", "warp"];
        for (uint256 i; i < n.length; ++i) {
            names.push(n[i]);
        }
    }

    function nameCount() external view returns (uint256) {
        return names.length;
    }

    function _hit(string memory n, bool noop) internal {
        calls[keccak256(bytes(n))]++;
        if (noop) noops[keccak256(bytes(n))]++;
    }

    /// The Safe sends a trigger now, allowed or not; a refusal is the contract doing its job.
    function tryTrigger(uint8 scope) external {
        uint8 sc = uint8(bound(scope, 0, 2));
        bool paused = !sw.isOpen(uint8(1) << sc);
        uint256 left = _left(sc);
        vm.prank(safe);
        try sw.trigger(sc, 0) {
            _hit("tryTrigger", false);
        } catch {
            if (!paused && left > 0) ++refusedWithBudget;
            _hit("tryTrigger", true);
        }
        _record();
    }

    /// A decoy: triggered as soon as allowed, lifted `after` seconds later (if still paused).
    function decoy(uint8 scope, uint256 after_, uint256 gap) external {
        uint8 sc = uint8(bound(scope, 0, 2));
        uint256 until = sw.scopeState(sc).pausedUntil;
        if (until > vm.getBlockTimestamp()) vm.warp(until);
        vm.warp(vm.getBlockTimestamp() + bound(gap, 0, 40 days));
        (uint256 left, uint256 refillAt) = sw.budget(sc);
        if (left == 0) vm.warp(refillAt);
        _record();
        _trigger(sc);
        _record();
        vm.warp(vm.getBlockTimestamp() + bound(after_, 1, 30 hours));
        if (!sw.isOpen(uint8(1) << sc)) _lift(sc);
        _record();
        _hit("decoy", false);
    }

    function lift(uint8 scope) external {
        uint8 sc = uint8(bound(scope, 0, 2));
        if (sw.isOpen(uint8(1) << sc)) {
            (uint256 left,) = sw.budget(sc);
            if (left == 0) return _hit("lift", true);
            _trigger(sc);
            _record();
            vm.warp(vm.getBlockTimestamp() + 1);
        }
        _lift(sc);
        _record();
        _hit("lift", false);
    }

    function warp(uint256 dt) external {
        vm.warp(vm.getBlockTimestamp() + bound(dt, 1, 40 days));
        _record();
        _hit("warp", false);
    }
}

contract EntrySwitchSafeInvariants is Test {
    SafeOnlyHandler internal h;

    function setUp() public {
        h = new SafeOnlyHandler();
        targetContract(address(h));
    }

    /// The decided bound: the Safe alone pauses a scope at most 1 day in any 30-day window.
    function invariant_safe_alone_at_most_a_day_in_any_30() public view {
        for (uint256 sc; sc < 3; ++sc) {
            assertLe(h.maxIn30(sc), 24 hours, "the Safe alone");
            assertEq(h.maxIn30(sc), h.maxUnratifiedIn30(sc), "nothing was ratified");
        }
    }

    /// The budget refuses only what T4 refuses, and the clock matches the record.
    function invariant_refusals_and_clock() public view {
        assertEq(h.refusedWithBudget(), 0, "a trigger refused with budget left");
        assertEq(h.roomOff(), 0, "R");
        assertEq(h.clockFell(), 0, "S3");
        assertEq(h.clockOff(), 0, "clock == record");
        assertEq(h.missed(), 0, "every trigger recorded");
    }

    function afterInvariant() external {
        if (!vm.envOr("P00R_INV_STATS", false)) return;
        uint256 n = h.nameCount();
        for (uint256 i; i < n; ++i) {
            string memory act = h.names(i);
            bytes32 key = keccak256(bytes(act));
            vm.writeLine(
                "out/inv-stats.txt",
                string.concat(
                    "EntrySwitchSafeInvariants ", act, " ", vm.toString(h.calls(key)), " ", vm.toString(h.noops(key))
                )
            );
        }
    }
}
