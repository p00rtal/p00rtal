// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {V07Test} from "../V07.t.sol";
import {P00rtalEscrowBase} from "../../src/P00rtalEscrowBase.sol";
import {deployEscrow} from "../../script/EscrowDeploy.sol";
import {IntentDigests} from "../IntentDigests.sol";

/// Audit v0.07 M-1 / M-2 / H-1 (r1, r2, r4 PoCs), as regressions for v0.08:
/// - M-1: a no-consent `front` left the sponsor's bonds backing the buyer's claim, so a bogus
///   claim and a sybil challenge paid the beneficiary's coalition half of them. v0.08 drops the
///   no-consent front: the beneficiary claims first (`claimWithSig`, forfeiting the sponsor's
///   bonds to nobody) and sells after;
/// - M-2: `claimWithSig` slashed a challenged sponsor claim right after stage 1, paying half the
///   honest sponsor's bonds to the beneficiary's sybil challenger. v0.08 forfeits them to nobody
///   and returns the challenger only its own bond.
contract FallbackGriefTest is V07Test {
    address internal carol = makeAddr("carol"); // the beneficiary's sybil (challenger)

    function setUp() public override {
        super.setUp();
        vm.deal(carol, 10 ether);
    }

    /// M-1 (r1 R1-01 path A, r4 R4-01): ben never pays. Past the head start it can't sell the fill
    /// to its sybil without the sponsor, so the bogus-claim-and-self-slash path is closed; on
    /// expiry the sponsor's bonds are burned and pooled, never paid to the coalition.
    function test_R1_01_noConsentFront_refused_bonds_never_reach_coalition() public {
        uint256 amount = 20e8;
        uint256 f = _reserveFor(worker, _open(_order(lp, 50e8, 1e8)), amount, ben);
        _checkpoint(escrow.getFill(f).hProof + 1);
        vm.warp(vm.getBlockTimestamp() + WINDOW); // the sponsor's head start is over
        (uint256 payout,,,,,,) = escrow.settlementAmounts(f);
        P00rtalEscrowBase.FrontAuth memory a = P00rtalEscrowBase.FrontAuth({
            fillId: f,
            fronter: bob,
            asset: address(token),
            minOut: payout,
            nonce: 1,
            deadline: vm.getBlockTimestamp() + 1 days
        });
        bytes memory sig = _sign(benKey, _x2().frontDigest(a, ben));
        vm.prank(bob);
        vm.expectRevert(P00rtalEscrowBase.BadSignature.selector);
        _x2().front(a, payout, sig, "");
        assertEq(escrow.claimant(f), worker, "the sponsor keeps its claim right");

        vm.warp(vm.getBlockTimestamp() + GRACE + 1);
        uint256 burned0 = escrow.burnedEth();
        escrow.expireFill(f);
        assertEq(escrow.burnedEth(), burned0 + FILL_BOND);
        assertEq(escrow.ethCredit(carol) + escrow.zzecCredit(carol) + escrow.zzecCredit(bob), 0);
        _custodyExact();
    }

    /// M-1 inverse (r4 R4-01b): a consented front still works, and the sponsor's signature is
    /// what puts its bonds behind the buyer's claim.
    function test_R4_01b_consented_front_still_allowed() public {
        uint256 f = _reserveFor(worker, _open(_order(lp, 50e8, 1e8)), 1e8, ben);
        (uint256 payout,,,,,,) = escrow.settlementAmounts(f);
        P00rtalEscrowBase.FrontAuth memory a = P00rtalEscrowBase.FrontAuth({
            fillId: f,
            fronter: bob,
            asset: address(token),
            minOut: payout,
            nonce: 2,
            deadline: vm.getBlockTimestamp() + 1 days
        });
        bytes32 d = _x2().frontDigest(a, ben);
        (, uint256 workerKey) = makeAddrAndKey("worker");
        vm.prank(bob);
        _x2().front(a, payout, _sign(benKey, d), _sign(workerKey, d));
        assertEq(escrow.claimant(f), bob);
    }

    /// M-2 (r1 R1-01 path B, r2, r4 R4-02): the sponsor's claim is true, ben's sybil challenges it
    /// and ben withholds the opening. After stage 1 ben's fallback replaces it, but nobody is paid
    /// out of the sponsor's bonds: they are burned and pooled, the sybil gets its own bond back.
    function test_R1_01_withheld_opening_fallback_pays_sybil_nothing() public {
        uint256 amount = 20e8;
        (uint256 f, uint64 cp, P00rtalEscrowBase.ClaimIntent memory c, bytes32 tag) = _sponsored(amount);
        _markPaymentTrue(f, cp, 1, tag, DATA);
        vm.prank(worker);
        escrow.claim(f, cp, 1, tag, DATA);
        uint256 chb = escrow.challengeBond();
        _commitClaimChallenge(carol, f);
        vm.prank(carol);
        escrow.challengeClaim{value: chb}(f, CH_SALT);
        vm.warp(vm.getBlockTimestamp() + RESPOND + 1);

        P00rtalEscrowBase.Intent memory i = _intent(0, 1);
        bytes memory sig = _sign(benKey, IntentDigests.claim(escrow, c, i));
        uint256 burned0 = escrow.burnedEth();
        uint256 pool0 = escrow.poolDue();
        vm.prank(relayer);
        _x().claimWithSig{value: FILL_BOND}(c, DATA, i, 0, sig);
        assertEq(escrow.ethCredit(carol), chb, "the sybil: only its own bond back");
        assertEq(escrow.zzecCredit(carol), 0, "the sybil: none of the sponsor's zZEC bond");
        assertEq(escrow.burnedEth(), burned0 + FILL_BOND);
        assertEq(escrow.poolDue(), pool0 + _zb(amount));

        vm.prank(worker);
        vm.expectRevert(P00rtalEscrowBase.BadStatus.selector);
        escrow.respondClaim(f, hex"01"); // the sponsor's claim is gone
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        escrow.finalizeClaim(f);
        assertGt(escrow.zzecCredit(ben), 0, "ben still gets the payout");
        _custodyExact();
    }

    /// M-2, stage 1: the sponsor may still answer, so no replacement yet.
    function test_fallback_waits_for_stage_one() public {
        (uint256 f, uint64 cp, P00rtalEscrowBase.ClaimIntent memory c, bytes32 tag) = _sponsored(1e8);
        vm.prank(worker);
        escrow.claim(f, cp, 1, tag, DATA);
        _commitClaimChallenge(carol, f);
        vm.prank(carol);
        escrow.challengeClaim{value: escrow.challengeBond()}(f, CH_SALT);
        vm.warp(vm.getBlockTimestamp() + RESPOND);
        P00rtalEscrowBase.Intent memory i = _intent(0, 1);
        bytes memory sig = _sign(benKey, IntentDigests.claim(escrow, c, i));
        vm.prank(relayer);
        vm.expectRevert(P00rtalEscrowBase.TooEarly.selector);
        _x().claimWithSig{value: FILL_BOND}(c, DATA, i, 0, sig);
    }

    /// H-1 (r1 R1-02): the griefing locker's own true fills land first on each anchor. In v0.07 the
    /// LP's claim reverted and its fill expired; now it queues and settles.
    function test_R1_02_anchor_saturation_queues_honest_claim() public {
        P00rtalEscrowBase.Params memory p = _escParams(FEE_BPS, 7, PREMIUM_SHARE_BPS);
        p.anchorCapBps = 5_000;
        p.subsidyZat = 0.05e8;
        escrow = deployEscrow(p);
        vm.prank(lp);
        token.approve(address(escrow), type(uint256).max);
        bytes32 id = _open(_order(user, 10e8, 1e8)); // user = griefing locker
        uint256 victim = _reserve(lp, id, 1e8);
        uint256 g1 = _reserve(user, id, 1.8e8);
        uint64 cp1 = _anchorFor(victim);
        _markPaymentTrue(g1, cp1, 1, _ftag("g1"), DATA);
        vm.prank(user);
        escrow.claim(g1, cp1, 1, _ftag("g1"), DATA);
        bytes32 tag = _ftag("victim");
        _markPaymentTrue(victim, cp1, 1, tag, DATA);
        vm.prank(lp);
        escrow.claim(victim, cp1, 1, tag, DATA); // v0.07: AnchorCapReached
        _checkpoint(escrow.getFill(victim).hProof + 1); // the closing checkpoint
        vm.warp(vm.getBlockTimestamp() + GRACE + 1);
        assertTrue(escrow.claimsClosed(victim));
        vm.expectRevert(P00rtalEscrowBase.BadStatus.selector);
        escrow.expireFill(victim);
        escrow.finalizeClaim(g1);
        (uint256 end,) = escrow.claimSlot(victim);
        while (escrow.capacityAt(uint256(lc.tipHeight()) + DEPTH) < end) _checkpoint(lc.tipHeight() + 10);
        escrow.finalizeClaim(victim);
        assertGt(escrow.zzecCredit(lp), 0, "the honest filler is paid and gets its bonds back");
        assertEq(escrow.ethCredit(lp), FILL_BOND);
        _custodyExact();
    }
}
