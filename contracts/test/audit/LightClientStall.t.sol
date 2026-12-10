// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Base} from "../Base.t.sol";
import {ZcashLightClient} from "../../src/ZcashLightClient.sol";

/// Audit v0.07 M-4 / L-1 / L-6 (r3 PoCs), as regressions for v0.08:
/// - M-4 (a): a bogus first post with near-max work could never be displaced, so no doubling
///   applied and the tip moved at prover speed for one base bond per round. v0.08 bounds the
///   claimed work per block (`maxBlockWork`) and escalates every stall round (`penalty`);
/// - M-4 (b): a 1-block self-proven sibling finalized around an honest leader proven in stage 2.
///   v0.08 makes that round escalate the bonds too (and the deploy sizes the GPU proof to stage 1);
/// - L-1: a rejected leader was never recomputed, so a lighter post led over a heavier live
///   sibling. v0.08 adds `claimLead`;
/// - L-6: the responder's reward is bound to a prior commitment.
contract LightClientStallTest is Base {
    address internal mallory = makeAddr("mallory");
    address internal honest = makeAddr("honest");

    function setUp() public override {
        late = LATE;
        super.setUp();
        vm.deal(mallory, 100 ether);
        vm.deal(honest, 100 ether);
    }

    function _challengeCp(address who, uint64 id) internal {
        uint256 b = lc.challengeBond();
        _commitCpChallenge(who, id);
        vm.prank(who);
        lc.challengeCheckpoint{value: b}(id, CH_SALT);
    }

    /// A light client whose chain work grows by at most `perBlock` per block (the tests' work is
    /// the height, so 1 per block).
    function _boundedLc(uint256 perBlock) internal {
        ZcashLightClient.Params memory p = _lcParams();
        p.maxBlockWork = perBlock;
        lc = new ZcashLightClient(p, GENESIS, GENESIS_HASH, keccak256("root-genesis"));
    }

    /// M-4 (a): with `maxBlockWork`, the max-work bogus post is refused, and the heaviest bogus
    /// post allowed (a full per-block bound on a 1-block span) is out-worked by an honest span, so
    /// the honest post displaces it (paying the doubling) instead of waiting for a prover.
    function test_maxBlockWork_refuses_max_work_post() public {
        _boundedLc(2);
        uint64 parent = lc.tipId();
        uint32 ph = lc.tipHeight();
        uint256 maxWork = type(uint128).max - 1;
        vm.prank(mallory);
        vm.expectRevert(ZcashLightClient.BadWork.selector);
        lc.postCheckpoint{value: CP_BOND}(ph + 1, keccak256("x"), keccak256("r"), maxWork);
        uint64 bogus = _postWork(mallory, ph + 1, ph + 2); // +2 work for 1 block: the bound
        vm.prank(mallory);
        vm.expectRevert(ZcashLightClient.BadWork.selector);
        lc.postCheckpoint{value: CP_BOND}(ph + 1, keccak256("y"), keccak256("r"), ph + 3);
        uint64 h = _postWork(honest, ph + 576, ph + 576);
        assertEq(lc.leader(parent), h, "the honest span out-works the bogus post");
        assertEq(lc.bondOf(h), CP_BOND * 2);
        _finalizeAfterWindow(h);
        assertEq(lc.tipId(), h);
        assertEq(uint8(lc.checkpoint(bogus).status), uint8(ZcashLightClient.Status.Pending));
    }

    /// M-4 (a) without the work bound (test chains): each stall round raises `penalty`, so the
    /// attacker's next first post and every challenge cost double, up to 2^MAX_PENALTY.
    function test_stall_rounds_escalate_bonds() public {
        uint256 maxWork = type(uint128).max - 1;
        uint256 paid;
        for (uint256 round; round < 3; ++round) {
            uint32 ph = lc.tipHeight();
            uint256 bond = lc.postBond(maxWork);
            assertEq(bond, CP_BOND << (2 * round), "the attacker's first post doubles twice per round");
            paid += bond;
            uint64 bogus = _postWork(mallory, ph + 1, maxWork);
            uint64 h = _postWork(honest, ph + 576, ph + 576);
            _challengeCp(watcher, bogus);
            _challengeCp(honest, h);
            uint256 t0 = vm.getBlockTimestamp();
            vm.warp(t0 + 3 hours); // a GPU proof, inside stage 1
            _markCheckpointTrue(h);
            vm.prank(honest);
            lc.respondCheckpoint(h, hex"01");
            vm.warp(t0 + RESPOND + 1);
            lc.finalizeCheckpoint(h); // around the challenged leader: a stall round
            assertEq(lc.penalty(), 2 * round + 1);
            vm.warp(t0 + RESPOND + LATE + 1);
            lc.slashCheckpoint(bogus);
            assertEq(lc.penalty(), 2 * round + 2);
        }
        assertEq(lc.challengeBond(), CP_CH_BOND << 6, "challenges are dearer too, capped at 2^MAX_PENALTY");
        assertEq(lc.penalty(), lc.MAX_PENALTY());
        // Clean rounds bring it back down, one per never-challenged leader.
        for (uint256 i; i < 6; ++i) {
            _finalizeAfterWindow(_post(honest, lc.tipHeight() + 100));
        }
        assertEq(lc.penalty(), 0);
        assertEq(lc.postBond(uint256(lc.tipHeight()) + 1), CP_BOND);
        assertGt(paid, 0);
    }

    /// M-4 (b): the tiny self-proven sibling still finalizes after the honest leader's stage 1, but
    /// the round raises the penalty (the deploy now sizes the GPU proof to stage 1, so an honest
    /// prover answers inside it).
    function test_tinyProvenSibling_round_escalates() public {
        uint64 parent = lc.tipId();
        uint32 ph = lc.tipHeight();
        uint64 tiny = _postWork(mallory, ph + 1, ph + 1);
        uint64 h = _postWork(honest, ph + 576, ph + 576);
        assertEq(lc.leader(parent), h);
        _challengeCp(mallory, h);
        _challengeCp(mallory, tiny);
        _markCheckpointTrue(tiny);
        vm.prank(mallory);
        lc.respondCheckpoint(tiny, hex"01");
        vm.warp(vm.getBlockTimestamp() + RESPOND + 1);
        lc.finalizeCheckpoint(tiny);
        assertEq(lc.penalty(), 1);
        assertEq(lc.challengeBond(), CP_CH_BOND * 2, "the next round's challenge costs double");
    }

    /// L-1: the honest A was displaced in the last second of its window, then the bogus leader was
    /// rejected. A lighter post may lead for a moment, but A (heavier, live) takes the lead back
    /// with `claimLead` and finalizes.
    function test_rejected_leader_recomputed_by_claimLead() public {
        uint64 parent = lc.tipId();
        uint32 ph = lc.tipHeight();
        uint64 a = _postWork(honest, ph + 100, ph + 100);
        vm.warp(vm.getBlockTimestamp() + WINDOW - 1);
        uint64 bogus = _postWork(mallory, ph + 101, type(uint128).max - 1);
        vm.warp(vm.getBlockTimestamp() + 1);
        _challengeCp(watcher, bogus);
        vm.expectRevert(ZcashLightClient.NotLeader.selector);
        lc.claimLead(a); // the leader is live and heavier
        vm.warp(vm.getBlockTimestamp() + RESPOND + LATE + 1);
        lc.slashCheckpoint(bogus);
        uint64 lighter = _postWork(mallory, ph + 50, ph + 50);
        assertEq(lc.leader(parent), lighter);
        lc.claimLead(a);
        assertEq(lc.leader(parent), a, "the heavier live sibling leads again");
        vm.expectRevert(ZcashLightClient.NotLeader.selector);
        lc.claimLead(lighter); // lighter than a live leader
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        vm.expectRevert(ZcashLightClient.NotLeader.selector);
        lc.finalizeCheckpoint(lighter);
        lc.finalizeCheckpoint(a);
        assertEq(lc.tipId(), a);
        vm.expectRevert(ZcashLightClient.BadStatus.selector);
        lc.claimLead(lighter); // no longer under the tip
    }

    /// L-1: `claimLead` refuses a rejected candidate, and a lead claim is free.
    function test_claimLead_rules() public {
        uint32 ph = lc.tipHeight();
        uint64 x = _postWork(mallory, ph + 10, ph + 10);
        vm.expectRevert(ZcashLightClient.NotLeader.selector);
        lc.claimLead(x); // already the leader
        vm.expectRevert(ZcashLightClient.BadStatus.selector);
        lc.claimLead(0);
        _challengeCp(watcher, x);
        vm.warp(vm.getBlockTimestamp() + RESPOND + LATE + 1);
        lc.slashCheckpoint(x);
        vm.expectRevert(ZcashLightClient.BadStatus.selector);
        lc.claimLead(x);
    }

    /// L-6: a copied answer pays the poster, a committed one pays the responder.
    function test_respond_reward_bound_to_commitment() public {
        uint32 ph = lc.tipHeight();
        uint64 id = _post(honest, ph + 10);
        _challengeCp(watcher, id);
        _markCheckpointTrue(id);
        bytes memory proof = hex"01";
        address copier = makeAddr("copier");
        uint256 b = lc.challengeBondOf(id);
        bytes32 c = keccak256(abi.encode(id, copier, keccak256(proof)));
        vm.prank(copier);
        lc.commitResponse(c); // same block as the answer: doesn't count
        vm.prank(copier);
        lc.respondCheckpoint(id, proof);
        assertEq(lc.ethCredit(copier), 0, "a same-block (or no) commitment earns nothing");
        assertEq(lc.ethCredit(honest), b, "the poster gets the challenger's bond");

        uint64 id2 = _post(honest, ph + 11);
        _challengeCp(watcher, id2);
        _markCheckpointTrue(id2);
        address prover = makeAddr("prover");
        vm.prank(prover);
        lc.commitResponse(keccak256(abi.encode(id2, prover, keccak256(proof))));
        vm.roll(block.number + 1);
        vm.prank(prover);
        lc.respondCheckpoint(id2, proof);
        assertEq(lc.ethCredit(prover), lc.challengeBondOf(id2), "the committed responder is paid");
    }
}
