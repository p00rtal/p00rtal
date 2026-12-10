// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Base} from "./Base.t.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ZcashLightClient} from "../src/ZcashLightClient.sol";
import {IZcashProofVerifier} from "../src/interfaces/IZcashProofVerifier.sol";

contract Token18 is ERC20 {
    constructor() ERC20("x", "x") {}
}

contract ZcashLightClientTest is Base {
    address internal attacker = makeAddr("attacker");

    function setUp() public override {
        late = LATE;
        buffer = 4 days; // >= challenge + both respond stages, so a slash still reaches last week's shares
        super.setUp();
        vm.deal(attacker, 100 ether);
    }

    function _challenge(uint64 id) internal {
        uint256 b = lc.challengeBond();
        _commitCpChallenge(watcher, id);
        vm.prank(watcher);
        lc.challengeCheckpoint{value: b}(id, CH_SALT);
    }

    function _fundPool(uint256 amount) internal {
        vm.startPrank(user);
        token.approve(address(lc), amount);
        lc.fundPool(amount);
        vm.stopPrank();
    }

    function _weeks(uint256 a) internal pure returns (uint256[] memory w) {
        w = new uint256[](1);
        w[0] = a;
    }

    function test_unchallenged_checkpoint_finalizes_and_extends_tip() public {
        uint64 id = _post(worker, GENESIS + 100);
        vm.expectRevert(ZcashLightClient.BadStatus.selector);
        lc.finalizeCheckpoint(id);
        _finalizeAfterWindow(id);
        assertEq(lc.tipHeight(), GENESIS + 100);
        assertEq(lc.tipId(), id);
        assertEq(lc.ethCredit(worker), CP_BOND);
        assertEq(lc.checkpoint(id).finalizedAt, vm.getBlockTimestamp());
        assertEq(lc.chainWork(id), GENESIS + 100);
        assertEq(lc.anchorBlocks(id), 100);
        assertEq(lc.anchorBlocks(0), 0);
    }

    function test_must_extend_tip_and_stay_below_maxHeight() public {
        vm.startPrank(worker);
        vm.expectRevert(ZcashLightClient.BadHeight.selector);
        lc.postCheckpoint{value: CP_BOND}(GENESIS, keccak256("x"), bytes32(0), GENESIS + 1);
        vm.expectRevert(ZcashLightClient.BadHeight.selector);
        lc.postCheckpoint{value: CP_BOND}(MAX_HEIGHT, keccak256("x"), bytes32(0), MAX_HEIGHT); // new rules
        vm.stopPrank();
        _post(worker, MAX_HEIGHT - 1);
    }

    /// C-5: chain work must grow past the parent's and fit in 128 bits.
    function test_work_must_exceed_parent() public {
        vm.startPrank(worker);
        vm.expectRevert(ZcashLightClient.BadWork.selector);
        lc.postCheckpoint{value: CP_BOND}(GENESIS + 1, keccak256("x"), bytes32(0), GENESIS);
        vm.expectRevert(ZcashLightClient.BadWork.selector);
        lc.postCheckpoint{value: CP_BOND}(GENESIS + 1, keccak256("x"), bytes32(0), type(uint128).max);
        vm.stopPrank();
    }

    /// SP1 research §7: a checkpoint covers at most `maxSpan` blocks past its parent.
    function test_span_cap() public {
        ZcashLightClient.Params memory p = _lcParams();
        p.maxSpan = 576;
        lc = new ZcashLightClient(p, GENESIS, GENESIS_HASH, keccak256("root-genesis"));
        vm.prank(worker);
        vm.expectRevert(ZcashLightClient.BadHeight.selector);
        lc.postCheckpoint{value: CP_BOND}(GENESIS + 577, keccak256("x"), bytes32(0), GENESIS + 577);
        _post(worker, GENESIS + 576);
    }

    function test_wrong_bond_reverts() public {
        vm.prank(worker);
        vm.expectRevert(ZcashLightClient.BadBond.selector);
        lc.postCheckpoint{value: CP_BOND - 1}(GENESIS + 1, keccak256("x"), bytes32(0), GENESIS + 1);
    }

    /// C-1: a challenge is slashable only after both stages; one second before, it is not.
    function test_false_checkpoint_slashed_only_after_both_stages() public {
        uint64 id = _post(attacker, GENESIS + 50);
        _challenge(id);
        vm.warp(vm.getBlockTimestamp() + RESPOND + 1);
        vm.expectRevert(ZcashLightClient.WindowOpen.selector);
        lc.slashCheckpoint(id); // stage 2: not yet
        vm.warp(vm.getBlockTimestamp() + LATE - 1);
        vm.expectRevert(ZcashLightClient.WindowOpen.selector);
        lc.slashCheckpoint(id);
        vm.warp(vm.getBlockTimestamp() + 1);
        lc.slashCheckpoint(id);
        assertEq(lc.ethCredit(watcher), CP_BOND / 2 + CP_CH_BOND, "half the bond + its own back");
        assertEq(lc.ethCredit(attacker), 0);
        assertEq(lc.burnedEth(), CP_BOND - CP_BOND / 2, "the rest burned");
        assertEq(address(lc).balance, lc.totalEthCredit() + lc.burnedEth());
        assertEq(lc.tipHeight(), GENESIS, "tip unchanged");
        vm.expectRevert(ZcashLightClient.BadStatus.selector);
        lc.finalizeCheckpoint(id);
    }

    /// C-1: a late answer (stage 2) is paid exactly like an on-time one, and the honest poster
    /// keeps its bond.
    function test_late_answer_in_stage_two_pays_like_on_time() public {
        uint64 id = _post(worker, GENESIS + 50);
        _challenge(id);
        _markCheckpointTrue(id);
        vm.warp(vm.getBlockTimestamp() + RESPOND + LATE); // the last second of stage 2
        address prover = makeAddr("prover");
        _commitCheckpointAnswer(prover, id, hex"01"); // audit L-6
        vm.prank(prover);
        lc.respondCheckpoint(id, hex"01");
        assertEq(lc.ethCredit(prover), CP_CH_BOND, "responder paid the challenger's bond");
        lc.finalizeCheckpoint(id);
        assertEq(lc.ethCredit(worker), CP_BOND, "poster bond back");
        assertEq(lc.tipId(), id);
    }

    function test_answer_after_both_stages_refused() public {
        uint64 id = _post(worker, GENESIS + 50);
        _challenge(id);
        _markCheckpointTrue(id);
        vm.warp(vm.getBlockTimestamp() + DISPUTE + 1);
        vm.expectRevert(ZcashLightClient.WindowClosed.selector);
        lc.respondCheckpoint(id, hex"01");
    }

    /// D-1 phase 1: no instant finality. A self-challenge answered at once still waits out the
    /// challenge window, so watchers keep their full window to counter-post.
    function test_self_challenge_and_answer_does_not_skip_window() public {
        uint64 id = _post(worker, GENESIS + 50);
        uint256 b = lc.challengeBond();
        _commitCpChallenge(worker, id);
        vm.prank(worker);
        lc.challengeCheckpoint{value: b}(id, CH_SALT);
        _markCheckpointTrue(id);
        vm.prank(worker);
        lc.respondCheckpoint(id, hex"01");
        vm.expectRevert(ZcashLightClient.BadStatus.selector);
        lc.finalizeCheckpoint(id);
        vm.warp(vm.getBlockTimestamp() + WINDOW - 1);
        vm.expectRevert(ZcashLightClient.BadStatus.selector);
        lc.finalizeCheckpoint(id);
        vm.warp(vm.getBlockTimestamp() + 1);
        lc.finalizeCheckpoint(id);
    }

    /// D-1: the statement binds both works and the time bound (postedAt + timeSlack).
    function test_statement_binds_work_and_time() public {
        uint64 id = _post(worker, GENESIS + 50);
        IZcashProofVerifier.CheckpointStatement memory s = lc.checkpointStatement(id);
        assertEq(s.parentChainWork, GENESIS);
        assertEq(s.chainWork, GENESIS + 50);
        assertEq(s.maxTime, vm.getBlockTimestamp() + TIME_SLACK);
        assertEq(s.depth, DEPTH);
    }

    // ---------------------------------------------------------------- fork choice

    /// The "finalize + post tip+1" stall: a lighter sibling posted first cannot finalize ahead
    /// of a heavier live sibling.
    function test_most_work_sibling_wins_against_tip_plus_one_stall() public {
        address staller = makeAddr("staller");
        vm.deal(staller, 1 ether);
        uint64 low = _post(staller, GENESIS + 1);
        vm.warp(vm.getBlockTimestamp() + 10 minutes);
        uint64 high = _post(worker, GENESIS + 144); // displaces: the doubled bond
        assertEq(lc.leader(0), high);
        assertEq(lc.bondOf(high), CP_BOND * 2);

        vm.warp(vm.getBlockTimestamp() + WINDOW - 10 minutes); // low is mature, high is not
        vm.expectRevert(ZcashLightClient.NotLeader.selector);
        lc.finalizeCheckpoint(low);

        vm.warp(vm.getBlockTimestamp() + 10 minutes);
        lc.finalizeCheckpoint(high);
        lc.finalizeCheckpoint(low);
        assertEq(lc.tipHeight(), GENESIS + 144);
        assertEq(uint8(lc.checkpoint(low).status), uint8(ZcashLightClient.Status.Stale));
        assertEq(lc.ethCredit(staller), CP_BOND, "stale bond returned");
        assertEq(lc.ethCredit(worker), CP_BOND * 2, "the takeover bond returned");
    }

    /// C-5: the leader is the most work, not the highest block: a long low-work fork loses.
    function test_leader_is_most_work_not_highest() public {
        uint64 heavy = _postWork(worker, GENESIS + 100, GENESIS + 10_000);
        uint64 tall = _postWork(attacker, GENESIS + 900, GENESIS + 5_000);
        assertEq(lc.leader(0), heavy);
        assertEq(lc.bondOf(tall), CP_BOND, "a non-leading post pays the base bond");
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        vm.expectRevert(ZcashLightClient.NotLeader.selector);
        lc.finalizeCheckpoint(tall);
        lc.finalizeCheckpoint(heavy);
        assertEq(lc.tipId(), heavy);
    }

    /// C-5: a challenged heavier leader blocks during stage 1; after it, the heaviest proven
    /// sibling (a watcher's counter-post, proven) finalizes. An unproven sibling never does.
    function test_counter_post_proven_finalizes_after_stage_one() public {
        uint64 honest = _post(worker, GENESIS + 100);
        uint64 forged = _postWork(attacker, GENESIS + 120, GENESIS + 900_000);
        assertEq(lc.leader(0), forged);
        _challenge(forged);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        vm.expectRevert(ZcashLightClient.NotLeader.selector);
        lc.finalizeCheckpoint(honest); // unproven

        // The honest poster proves its own checkpoint (a self-challenge).
        uint256 b = lc.challengeBond();
        vm.prank(worker);
        vm.expectRevert(ZcashLightClient.WindowClosed.selector);
        lc.challengeCheckpoint{value: b}(honest, bytes32(0)); // its window is over: it can't be challenged now
        // ... so a counter-post does it: a fresh honest post can't lead (less work) but can be proven.
        uint64 counter = _postWork(watcher, GENESIS + 110, GENESIS + 110);
        _commitCpChallenge(watcher, counter);
        vm.prank(watcher);
        lc.challengeCheckpoint{value: b}(counter, CH_SALT);
        _markCheckpointTrue(counter);
        lc.respondCheckpoint(counter, hex"01");
        assertEq(lc.provenLeader(0), counter);

        vm.warp(vm.getBlockTimestamp() + WINDOW);
        vm.expectRevert(ZcashLightClient.NotLeader.selector);
        lc.finalizeCheckpoint(counter); // forged is still in stage 1
        vm.warp(lc.checkpoint(forged).challengedAt + RESPOND + 1);
        lc.finalizeCheckpoint(counter);
        assertEq(lc.tipId(), counter);
        vm.warp(vm.getBlockTimestamp() + LATE);
        lc.slashCheckpoint(forged);
        assertEq(
            lc.ethCredit(watcher),
            CP_BOND + CP_BOND * 2 / 2 + CP_CH_BOND + CP_CH_BOND,
            "counter bond, half the forged bond, its challenge bond, and (as the counter's poster) the"
            " bond of its self-challenge, answered without a commitment (audit L-6)"
        );
    }

    /// The stall bound: each live-leader displacement doubles the next one's bond, up to 64×.
    function test_takeover_bond_doubles_and_caps() public {
        uint256 w = GENESIS + 1;
        _postWork(worker, GENESIS + 1, w);
        for (uint256 i = 1; i <= 8; ++i) {
            uint256 expect = CP_BOND << (i < 6 ? i : 6);
            assertEq(lc.postBond(w + i), expect);
            _postWork(attacker, GENESIS + 1, w + i);
        }
        assertEq(lc.takeovers(0), 8);
        assertEq(lc.postBond(GENESIS), CP_BOND, "a post that doesn't lead pays the base bond");
    }

    function test_rejected_leader_replaced_by_next_post() public {
        uint64 forged = _postWork(attacker, GENESIS + 100, GENESIS + 900_000);
        _challenge(forged);
        vm.warp(vm.getBlockTimestamp() + DISPUTE + 1);
        lc.slashCheckpoint(forged);
        assertEq(lc.penalty(), 1, "a slash is a stall round (audit M-4)");
        assertEq(lc.postBond(GENESIS + 100), CP_BOND * 2, "no takeover premium, only the stall penalty");
        uint64 honest = _post(worker, GENESIS + 100);
        assertEq(lc.leader(0), honest);
        _finalizeAfterWindow(honest);
        assertEq(lc.tipId(), honest);
    }

    /// The challenge bond scales with the base fee: it always covers `challengerBondGas` gas.
    function test_challenge_bond_scales_with_basefee() public {
        ZcashLightClient.Params memory p = _lcParams();
        p.challengerBondGas = 800_000;
        lc = new ZcashLightClient(p, GENESIS, GENESIS_HASH, keccak256("root-genesis"));
        vm.fee(1 gwei);
        assertEq(lc.challengeBond(), CP_CH_BOND, "the floor below 6.25 gwei");
        vm.fee(100 gwei);
        assertEq(lc.challengeBond(), 800_000 * 100 gwei);
        uint64 id = _post(worker, GENESIS + 10);
        vm.prank(watcher);
        vm.expectRevert(ZcashLightClient.BadBond.selector);
        lc.challengeCheckpoint{value: CP_CH_BOND}(id, bytes32(0));
        _commitCpChallenge(watcher, id);
        vm.prank(watcher);
        lc.challengeCheckpoint{value: 0.08 ether}(id, CH_SALT);
        assertEq(lc.challengeBondOf(id), 0.08 ether);
        _markCheckpointTrue(id);
        _commitCheckpointAnswer(user, id, hex"01");
        vm.prank(user);
        lc.respondCheckpoint(id, hex"01");
        assertEq(lc.ethCredit(user), 0.08 ether, "the responder gets what the challenger posted");
    }

    function test_firstFinalAbove() public {
        (bool found,,) = lc.firstFinalAbove(GENESIS);
        assertFalse(found);
        uint64 a = _checkpoint(GENESIS + 10);
        uint256 ta = vm.getBlockTimestamp();
        uint64 b = _checkpoint(GENESIS + 500);
        uint64 id;
        uint64 at;
        (found, id, at) = lc.firstFinalAbove(GENESIS + 9);
        assertTrue(found);
        assertEq(id, a);
        assertEq(at, ta);
        (found, id,) = lc.firstFinalAbove(GENESIS + 10);
        assertEq(id, b);
        (found,,) = lc.firstFinalAbove(GENESIS + 500);
        assertFalse(found);
    }

    // ---------------------------------------------------------------- header pool (B3)

    /// B3: a checkpoint covering n blocks takes pool × n / poolDrainBlocks, at most epochBps of
    /// the pool, so the pool always drains to posters and never strands value.
    function test_header_reward_drains_by_blocks_and_epoch_cap() public {
        _fundPool(100e8);
        _checkpoint(GENESIS + 100);
        uint256 first = (uint256(100e8) * 100) / 24_192;
        assertEq(lc.feeSharePending(worker, 0), first);
        assertEq(lc.zzecCredit(worker), 0, "pending, not withdrawable");
        uint256 poolNow = lc.pool();
        _checkpoint(GENESIS + 100 + 24_192); // a week of blocks: capped at 10% of the pool
        assertEq(lc.feeSharePending(worker, 0), first + poolNow / 10);
        assertEq(
            token.balanceOf(address(lc)),
            lc.pool() + lc.totalZzecCredit() + lc.totalFeeSharePending(),
            "custody == pool + credits + pending"
        );
    }

    /// B3: steady posting drains the pool geometrically: after a week of blocks posted in
    /// 144-block checkpoints, about 1 - 1/e of the pool has gone to posters.
    function test_pool_drains_over_a_week_of_blocks() public {
        _fundPool(100e8);
        uint32 h = GENESIS;
        for (uint256 i; i < 168; ++i) {
            h += 144;
            _checkpoint(h);
        }
        uint256 paid = lc.totalFeeSharePending() + lc.totalZzecCredit();
        assertApproxEqRel(paid, uint256(100e8) - (uint256(100e8) * 3679) / 10_000, 0.01e18);
    }

    /// Fee shares of week w are withdrawable from week end + disputeBuffer, not one second before.
    function test_fee_shares_release_after_week_and_buffer() public {
        _fundPool(100e8);
        _checkpoint(GENESIS + 100);
        uint256 share = lc.feeSharePending(worker, 0);
        uint256 w = lc.payoutWeek();
        assertEq(lc.feeSharesReleaseAt(w), lc.payoutStart() + (w + 1) * 7 days + buffer);
        vm.warp(lc.feeSharesReleaseAt(w) - 1);
        vm.expectRevert(ZcashLightClient.TooEarly.selector);
        lc.releaseFeeShares(worker, _weeks(w));
        vm.warp(lc.feeSharesReleaseAt(w));
        lc.releaseFeeShares(watcher, _weeks(w)); // anyone may call; it pays the account only
        lc.releaseFeeShares(worker, _weeks(w));
        assertEq(lc.zzecCredit(worker), share);
        assertEq(lc.zzecCredit(watcher), 0);
        assertEq(lc.totalFeeSharePending(), 0);
        lc.releaseFeeShares(worker, _weeks(w)); // idempotent
        assertEq(lc.zzecCredit(worker), share);
        vm.prank(worker);
        lc.withdrawZzec(worker);
        assertEq(token.balanceOf(address(lc)), lc.pool());
    }

    /// A checkpoint slash forfeits the liar's pending fee shares (this week and the previous
    /// one while in its buffer) back to the pool, and it earns none for the rest of the week.
    function test_checkpoint_slash_forfeits_fee_shares() public {
        _fundPool(100e8);
        _checkpoint(GENESIS + 100); // week 0
        vm.warp(lc.payoutStart() + 7 days + 1); // week 1, week 0 in its buffer
        _checkpoint(GENESIS + 150);
        uint256 pending = lc.feeSharePending(worker, 0) + lc.feeSharePending(worker, 1);
        assertGt(pending, 0);
        uint256 poolBefore = lc.pool();
        uint64 id = _post(worker, GENESIS + 200);
        _challenge(id);
        vm.warp(vm.getBlockTimestamp() + DISPUTE + 1);
        lc.slashCheckpoint(id);
        assertEq(lc.totalFeeSharePending(), 0);
        assertEq(lc.pool(), poolBefore + pending, "back to the pool");
        _checkpoint(GENESIS + 250); // the rest of the week earns nothing
        assertEq(lc.feeSharePending(worker, 1), 0);
        vm.warp(lc.feeSharesReleaseAt(1));
        lc.releaseFeeShares(worker, _weeks(1));
        assertEq(lc.zzecCredit(worker), 0);
    }

    /// Past its buffer, a week's shares are safe: a later slash takes only the running week.
    function test_slash_after_buffer_keeps_released_week() public {
        _fundPool(100e8);
        _checkpoint(GENESIS + 100); // week 0
        uint256 share = lc.feeSharePending(worker, 0);
        vm.warp(lc.feeSharesReleaseAt(0));
        uint64 id = _post(worker, GENESIS + 200);
        _challenge(id);
        vm.warp(vm.getBlockTimestamp() + DISPUTE + 1);
        lc.slashCheckpoint(id);
        lc.releaseFeeShares(worker, _weeks(0));
        assertEq(lc.zzecCredit(worker), share);
    }

    /// Only the escrow named at construction may forfeit fee shares.
    function test_forfeitFeeShares_only_escrow() public {
        vm.expectRevert(ZcashLightClient.NotEscrow.selector);
        lc.forfeitFeeShares(worker);
        vm.prank(address(escrow)); // Base deploys the light client with escrow = 0
        vm.expectRevert(ZcashLightClient.NotEscrow.selector);
        lc.forfeitFeeShares(worker);
    }

    function testFuzz_reward_never_exceeds_pool(uint256 funded, uint32 jump) public {
        funded = bound(funded, 0, 1_000e8);
        jump = uint32(bound(jump, 1, MAX_HEIGHT - GENESIS - 1));
        deal(address(token), user, funded);
        _fundPool(funded);
        _checkpoint(GENESIS + jump);
        assertLe(lc.feeSharePending(worker, 0), funded / 10);
        assertEq(lc.pool() + lc.feeSharePending(worker, 0), funded);
    }

    /// C-5 / C-1 invariant at unit scale: whatever the order of posts, challenges and answers,
    /// a checkpoint never finalizes before its own challenge window has passed.
    function testFuzz_finality_never_skips_challenge_window(uint8 steps, uint256 seed) public {
        steps = uint8(bound(steps, 1, 12));
        uint64[] memory ids = new uint64[](steps);
        uint256 work = GENESIS;
        for (uint256 i; i < steps; ++i) {
            uint256 r = uint256(keccak256(abi.encode(seed, i)));
            work += 1 + (r % 50);
            ids[i] = _postWork(r % 2 == 0 ? worker : attacker, uint32(GENESIS + 1 + (r % 300)), work);
            if (r % 3 == 0) {
                _challenge(ids[i]);
                if (r % 5 == 0) {
                    _markCheckpointTrue(ids[i]);
                    lc.respondCheckpoint(ids[i], hex"01");
                }
            }
            vm.warp(vm.getBlockTimestamp() + (r % 40) * 1 minutes);
            for (uint256 j; j <= i; ++j) {
                try lc.finalizeCheckpoint(ids[j]) {
                    ZcashLightClient.Checkpoint memory c = lc.checkpoint(ids[j]);
                    if (c.status == ZcashLightClient.Status.Final) {
                        assertGe(c.finalizedAt, c.postedAt + WINDOW, "finalized inside its window");
                    }
                } catch {}
            }
        }
    }

    function test_split_withdrawals() public {
        _checkpoint(GENESIS + 10);
        address payable cold = payable(makeAddr("cold"));
        vm.prank(worker);
        lc.withdrawEth(cold);
        assertEq(cold.balance, CP_BOND);
        assertEq(lc.ethCredit(worker), 0);
    }

    function _expectBad(ZcashLightClient.Params memory p) internal {
        vm.expectRevert(ZcashLightClient.BadParams.selector);
        new ZcashLightClient(p, GENESIS, GENESIS_HASH, keccak256("r"));
    }

    function test_constructor_rejects_bad_params() public {
        ZcashLightClient.Params memory p = _lcParams();
        p.maxHeight = GENESIS;
        _expectBad(p); // maxHeight <= genesis
        p.maxHeight = MAX_HEIGHT;
        p.epochBps = 10_001;
        _expectBad(p);
        p.epochBps = 1;
        vm.expectRevert(ZcashLightClient.BadParams.selector);
        new ZcashLightClient(p, GENESIS, GENESIS_HASH, bytes32(0)); // zero genesis root
        p.zZEC = IERC20(address(new Token18()));
        _expectBad(p); // not 8 decimals (audit L-2)
        p.zZEC = token;
        p.disputeBuffer = 7 days + 1; // longer than a payout week
        _expectBad(p);
        p.disputeBuffer = 7 days;
        p.poolDrainBlocks = 0;
        _expectBad(p);
        p.poolDrainBlocks = 1;
        p.timeSlack = 0;
        _expectBad(p);
        p.timeSlack = 1;
        p.maxSpan = 0;
        _expectBad(p);
        p.maxSpan = 1;
        p.genesisChainWork = 0;
        _expectBad(p);
        p.genesisChainWork = type(uint128).max;
        _expectBad(p);
        p.genesisChainWork = 1;
        // A 64× takeover bond times the 64× stall penalty (audit M-4) must fit.
        p.checkpointBond = (uint256(type(uint96).max) >> 12) + 1;
        _expectBad(p);
        p.checkpointBond = uint256(type(uint96).max) >> 12;
        p.challengerBond = (uint256(type(uint96).max) >> 6) + 1;
        _expectBad(p);
        p.challengerBond = CP_CH_BOND;
        p.challengerBondGas = 10_000_001; // audit I-8
        _expectBad(p);
        p.challengerBondGas = 10_000_000;
        new ZcashLightClient(p, GENESIS, GENESIS_HASH, keccak256("r"));
    }
}
