// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Base} from "./Base.t.sol";
import {P00rtalEscrow} from "../src/P00rtalEscrow.sol";
import {P00rtalEscrowBase} from "../src/P00rtalEscrowBase.sol";
import {P00rtalEscrowExt} from "../src/P00rtalEscrowExt.sol";
import {P00rtalEscrowExt2} from "../src/P00rtalEscrowExt2.sol";
import {deployEscrow} from "../script/EscrowDeploy.sol";
import {IntentDigests} from "./IntentDigests.sol";

/// v0.07 settlement safety: the two-stage response window (C-1), the beneficiary's fallback claim
/// (C-3), the anchor and hourly caps (C-5), shared intent fees (B10), the gas-scaled challenge
/// bond, the premium cap as a parameter, the per-fill exit discount, the front-spread cap, the
/// governance-raised fill cap, and the escrow / extension split.
contract V07Test is Base {
    bytes internal constant DATA = hex"c0ffee";
    address internal relayer = makeAddr("relayer");
    address internal bob = makeAddr("bob");
    address internal gov = makeAddr("gov");
    address internal ben;
    uint256 internal benKey;

    function setUp() public virtual override {
        late = LATE;
        super.setUp();
        (ben, benKey) = makeAddrAndKey("ben");
        vm.deal(relayer, 10 ether);
        deal(address(token), relayer, 100e8);
        deal(address(token), bob, 100e8);
        vm.prank(relayer);
        token.approve(address(escrow), type(uint256).max);
        vm.prank(bob);
        token.approve(address(escrow), type(uint256).max);
    }

    function _custodyExact() internal view {
        assertEq(
            token.balanceOf(address(escrow)),
            escrow.totalLocked() + escrow.totalZzecCredit() + escrow.poolDue() + escrow.totalFillBonds(),
            "custody"
        );
    }

    function _sign(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s_) = vm.sign(key, digest);
        return abi.encodePacked(r, s_, v);
    }

    function _shr(uint256 x) internal view returns (uint256) {
        return (x * escrow.premiumShareBps()) / 10_000;
    }

    function _challenge(uint256 f) internal {
        uint256 b = escrow.challengeBond();
        _commitClaimChallenge(watcher, f);
        vm.prank(watcher);
        escrow.challengeClaim{value: b}(f, CH_SALT);
    }

    // ---------------------------------------------------------------- C-1

    /// An answer in stage 2 settles the claim and pays the responder exactly as on time.
    function test_claim_late_answer_in_stage_two_settles() public {
        uint256 f = _reserve(lp, _open(_order(user, 10e8, 1e8)), 2e8);
        uint64 cp = _anchorFor(f);
        bytes32 tag = _ftag("late");
        _markPaymentTrue(f, cp, 1, tag, DATA);
        vm.prank(lp);
        escrow.claim(f, cp, 1, tag, DATA);
        _challenge(f);
        vm.warp(vm.getBlockTimestamp() + RESPOND + 1);
        vm.expectRevert(P00rtalEscrowBase.WindowOpen.selector);
        escrow.slashClaim(f); // stage 2: no slash yet
        vm.warp(vm.getBlockTimestamp() + LATE - 1); // the last second of stage 2
        _commitClaimAnswer(bob, f, hex"01");
        vm.prank(bob);
        escrow.respondClaim(f, hex"01");
        assertEq(escrow.ethCredit(bob), CL_CH_BOND, "the late responder gets the challenger's bond");
        escrow.finalizeClaim(f);
        assertEq(escrow.ethCredit(lp), FILL_BOND, "the filler's bond back");
        assertEq(escrow.zzecCredit(lp) > 0, true);
        _custodyExact();
    }

    function test_claim_slash_only_after_both_stages() public {
        uint256 f = _reserve(lp, _open(_order(user, 10e8, 1e8)), 2e8);
        uint64 cp = _anchorFor(f);
        vm.prank(lp);
        escrow.claim(f, cp, 1, _ftag("lie"), DATA);
        _challenge(f);
        vm.warp(vm.getBlockTimestamp() + DISPUTE);
        vm.expectRevert(P00rtalEscrowBase.WindowOpen.selector);
        escrow.slashClaim(f);
        vm.warp(vm.getBlockTimestamp() + 1);
        escrow.slashClaim(f);
        vm.expectRevert(P00rtalEscrowBase.BadStatus.selector);
        escrow.respondClaim(f, hex"01");
    }

    /// The challenge bond scales with the base fee, and the responder gets what was posted.
    function test_claim_challenge_bond_scales_with_basefee() public {
        P00rtalEscrowBase.Params memory p = _escParams(FEE_BPS, 7, PREMIUM_SHARE_BPS);
        p.challengerBondGas = 800_000;
        escrow = deployEscrow(p);
        vm.fee(1 gwei);
        assertEq(escrow.challengeBond(), CL_CH_BOND);
        vm.fee(50 gwei);
        assertEq(escrow.challengeBond(), 0.04 ether);
        uint256 f = _reserve(lp, _open(_order(user, 10e8, 1e8)), 1e8);
        uint64 cp = _anchorFor(f);
        bytes32 tag = _ftag("g");
        _markPaymentTrue(f, cp, 1, tag, DATA);
        vm.prank(lp);
        escrow.claim(f, cp, 1, tag, DATA);
        vm.prank(watcher);
        vm.expectRevert(P00rtalEscrowBase.BadBond.selector);
        escrow.challengeClaim{value: CL_CH_BOND}(f, bytes32(0));
        _commitClaimChallenge(watcher, f);
        vm.prank(watcher);
        escrow.challengeClaim{value: 0.05 ether}(f, CH_SALT);
        assertEq(escrow.claimChallengeBond(f), 0.05 ether);
        _commitClaimAnswer(bob, f, hex"01");
        vm.prank(bob);
        escrow.respondClaim(f, hex"01");
        assertEq(escrow.ethCredit(bob), 0.05 ether);
        assertEq(escrow.claimChallengeBond(f), 0);
    }

    // ---------------------------------------------------------------- C-3 fallback claim

    /// A sponsored fill for `ben`, a closing checkpoint above hProof, and ben's signed claim.
    function _sponsored(uint256 amount)
        internal
        returns (uint256 f, uint64 cp, P00rtalEscrowBase.ClaimIntent memory c, bytes32 tag)
    {
        f = _reserveFor(worker, _open(_order(lp, 50e8, 1e8)), amount, ben);
        cp = _checkpoint(escrow.getFill(f).hProof + 1);
        tag = _ftag(keccak256(abi.encode("ben-pay", f)));
        c = P00rtalEscrowBase.ClaimIntent({
            fillId: f, checkpointId: cp, lane: 1, paymentTag: tag, dataHash: keccak256(DATA)
        });
    }

    function _intent(uint256 maxFee, uint256 n) internal view returns (P00rtalEscrowBase.Intent memory) {
        return P00rtalEscrowBase.Intent({
            maxFee: maxFee, executor: relayer, nonce: n, deadline: vm.getBlockTimestamp() + 1 days, openAfter: 0, integrator: address(0), integratorBps: 0, ethZatRung: 0
        });
    }

    function _fallback(P00rtalEscrowBase.ClaimIntent memory c, P00rtalEscrowBase.Intent memory i, uint256 fee)
        internal
    {
        bytes memory sig = _sign(benKey, IntentDigests.claim(escrow, c, i));
        vm.prank(relayer);
        _x().claimWithSig{value: FILL_BOND}(c, DATA, i, fee, sig);
    }

    /// N-1: the sponsor withholds the claim; after its head start ben claims through an executor.
    /// The sponsor's bonds are forfeited as on expiry; the executor's settle back with its fee.
    function test_fallback_claim_after_head_start_settles_for_beneficiary() public {
        (uint256 f, uint64 cp, P00rtalEscrowBase.ClaimIntent memory c, bytes32 tag) = _sponsored(2e8);
        _markPaymentTrue(f, cp, 1, tag, DATA);
        bytes32 binding = escrow.fillBinding(f);
        uint256 fee = 0.002e8;
        P00rtalEscrowBase.Intent memory i = _intent(fee, 1);
        bytes memory sig = _sign(benKey, IntentDigests.claim(escrow, c, i));
        assertEq(_x2().fallbackOpensAt(f), vm.getBlockTimestamp() + WINDOW);
        vm.prank(relayer);
        vm.expectRevert(P00rtalEscrowBase.TooEarly.selector);
        _x().claimWithSig{value: FILL_BOND}(c, DATA, i, fee, sig);

        vm.warp(vm.getBlockTimestamp() + WINDOW);
        uint256 burned0 = escrow.burnedEth();
        uint256 pool0 = escrow.poolDue();
        vm.prank(relayer);
        _x().claimWithSig{value: FILL_BOND}(c, DATA, i, fee, sig);
        assertEq(escrow.burnedEth(), burned0 + FILL_BOND, "the sponsor's ETH bond burned");
        assertEq(escrow.poolDue(), pool0 + _zb(2e8), "its zZEC bond to the header pool");
        assertEq(escrow.totalFillBonds(), _zb(2e8), "the executor's bonds replace them");
        assertEq(uint8(escrow.getFill(f).claimStatus), uint8(P00rtalEscrowBase.ClaimStatus.Pending));
        assertTrue(_x2().frontNonceUsed(ben, 1));
        _custodyExact();

        (uint256 toHolder,,,,, uint256 toExecutor, uint256 extra) = escrow.settlementAmounts(f);
        assertEq(toExecutor, fee - _shr(fee));
        assertEq(extra, _shr(fee), "B10: the fallback fee is shared too");
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        escrow.finalizeClaim(f);
        assertEq(escrow.zzecCredit(ben), toHolder);
        assertEq(escrow.zzecCredit(relayer), _zb(2e8) + toExecutor);
        assertEq(escrow.ethCredit(relayer), FILL_BOND);
        assertEq(escrow.ethCredit(worker), 0, "the withholding sponsor gets nothing back");
        assertEq(escrow.zzecCredit(worker), 0);
        assertEq(escrow.fillBinding(f), binding, "fillBinding unchanged");
        assertEq(escrow.getFill(f).beneficiary, ben);
        _custodyExact();
    }

    /// The sponsor posts a bogus claim to block ben's; once its challenge is past stage 1, ben's
    /// fallback replaces it, even after claims would otherwise have closed. v0.08 (audit M-2): the
    /// sponsor's bonds are forfeited as on expiry, not slashed: the challenger, who may be ben's
    /// sybil, gets only its own bond back.
    function test_fallback_supersedes_unanswered_sponsor_claim() public {
        (uint256 f, uint64 cp, P00rtalEscrowBase.ClaimIntent memory c, bytes32 tag) = _sponsored(2e8);
        _markPaymentTrue(f, cp, 1, tag, DATA);
        vm.prank(worker);
        escrow.claim(f, cp, 1, _ftag("bogus"), hex"bad0");
        _challenge(f);
        vm.warp(vm.getBlockTimestamp() + RESPOND);
        P00rtalEscrowBase.Intent memory i = _intent(0, 1);
        bytes memory sig = _sign(benKey, IntentDigests.claim(escrow, c, i));
        vm.prank(relayer);
        vm.expectRevert(P00rtalEscrowBase.TooEarly.selector);
        _x().claimWithSig{value: FILL_BOND}(c, DATA, i, 0, sig); // stage 1: the sponsor may still answer

        vm.warp(vm.getBlockTimestamp() + 1 hours + 1); // past stage 1 and past the claim grace
        assertTrue(escrow.claimsClosed(f));
        uint256 burned0 = escrow.burnedEth();
        uint256 pool0 = escrow.poolDue();
        vm.prank(relayer);
        _x().claimWithSig{value: FILL_BOND}(c, DATA, i, 0, sig);
        assertEq(escrow.ethCredit(watcher), CL_CH_BOND, "the challenger's own bond only");
        assertEq(escrow.zzecCredit(watcher), 0);
        assertEq(escrow.burnedEth(), burned0 + FILL_BOND, "the sponsor's ETH bond burned");
        assertEq(escrow.poolDue(), pool0 + _zb(2e8), "its zZEC bond to the header pool");
        assertEq(escrow.claimChallengeBond(f), 0);
        assertEq(escrow.getFill(f).paymentTag, tag);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        escrow.finalizeClaim(f);
        assertGt(escrow.zzecCredit(ben), 0);
        assertEq(escrow.ethCredit(worker), 0);
        _custodyExact();
    }

    /// A pending or proven sponsor claim can't be replaced: it settles and pays the beneficiary.
    function test_fallback_refused_over_pending_or_proven_claim() public {
        (uint256 f, uint64 cp, P00rtalEscrowBase.ClaimIntent memory c, bytes32 tag) = _sponsored(1e8);
        _markPaymentTrue(f, cp, 1, tag, DATA);
        vm.prank(worker);
        escrow.claim(f, cp, 1, tag, DATA);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        P00rtalEscrowBase.Intent memory i = _intent(0, 1);
        bytes memory sig = _sign(benKey, IntentDigests.claim(escrow, c, i));
        vm.prank(relayer);
        vm.expectRevert(P00rtalEscrowBase.BadStatus.selector);
        _x().claimWithSig{value: FILL_BOND}(c, DATA, i, 0, sig);
    }

    /// Wrong data, a self-filled fill, or a signer other than the beneficiary: refused.
    function test_fallback_input_rules() public {
        (uint256 f,, P00rtalEscrowBase.ClaimIntent memory c,) = _sponsored(1e8);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        P00rtalEscrowBase.Intent memory i = _intent(0, 1);
        bytes memory sig = _sign(benKey, IntentDigests.claim(escrow, c, i));
        vm.startPrank(relayer);
        vm.expectRevert(P00rtalEscrowBase.BadData.selector);
        _x().claimWithSig{value: FILL_BOND}(c, hex"00", i, 0, sig);
        (, uint256 otherKey) = makeAddrAndKey("other");
        bytes memory bad = _sign(otherKey, IntentDigests.claim(escrow, c, i));
        vm.expectRevert(P00rtalEscrowBase.BadSignature.selector);
        _x().claimWithSig{value: FILL_BOND}(c, DATA, i, 0, bad);
        vm.expectRevert(P00rtalEscrowBase.BadBond.selector);
        _x().claimWithSig{value: 0}(c, DATA, i, 0, sig);
        vm.stopPrank();
        assertEq(f, c.fillId);

        // A self-filled fill (filler = beneficiary) has no sponsor to fall back from.
        vm.deal(ben, 1 ether);
        deal(address(token), ben, 10e8);
        uint256 g = _reserve(ben, _open(_order(lp, 50e8, 1e8)), 1e8);
        c.fillId = g;
        bytes memory sg = _sign(benKey, IntentDigests.claim(escrow, c, _intent(0, 2)));
        vm.prank(relayer);
        vm.expectRevert(P00rtalEscrowBase.BadStatus.selector);
        _x().claimWithSig{value: FILL_BOND}(c, DATA, _intent(0, 2), 0, sg);
    }

    /// A false fallback claim slashes the executor that posted it, not the sponsor.
    function test_false_fallback_claim_slashes_the_executor() public {
        (uint256 f,, P00rtalEscrowBase.ClaimIntent memory c,) = _sponsored(1e8);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        _fallback(c, _intent(0, 1), 0); // never marked true
        _challenge(f);
        vm.warp(vm.getBlockTimestamp() + DISPUTE + 1);
        escrow.slashClaim(f);
        assertEq(escrow.ethCredit(watcher), FILL_BOND / 2 + CL_CH_BOND);
        assertEq(escrow.ethCredit(relayer), 0);
        assertEq(escrow.totalFillBonds(), 0);
        _custodyExact();
    }

    /// v0.08 (audit M-1): ben can't sell without the sponsor's signature while no claim is
    /// posted, head start or not (its bonds would back the buyer's claim). It claims first
    /// (`claimWithSig`, forfeiting the sponsor's bonds) and sells after.
    function test_beneficiary_fronts_only_after_its_fallback_claim() public {
        (uint256 f, uint64 cp, P00rtalEscrowBase.ClaimIntent memory c, bytes32 tag) = _sponsored(1e8);
        _markPaymentTrue(f, cp, 1, tag, DATA);
        (uint256 payout,,,,,,) = escrow.settlementAmounts(f);
        P00rtalEscrowBase.FrontAuth memory a = P00rtalEscrowBase.FrontAuth({
            fillId: f,
            fronter: bob,
            asset: address(token),
            minOut: payout,
            nonce: 9,
            deadline: vm.getBlockTimestamp() + 1 days
        });
        bytes memory sig = _sign(benKey, _x2().frontDigest(a, ben));
        vm.prank(bob);
        vm.expectRevert(P00rtalEscrowBase.BadSignature.selector);
        _x2().front(a, payout, sig, ""); // the sponsor's head start
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        vm.prank(bob);
        vm.expectRevert(P00rtalEscrowBase.BadSignature.selector);
        _x2().front(a, payout, sig, ""); // past it: still no sale without the sponsor
        _fallback(c, _intent(0, 1), 0); // ben claims through the relayer
        vm.prank(bob);
        _x2().front(a, payout, sig, "");
        assertEq(escrow.claimant(f), bob);
        assertEq(escrow.payoutHolder(f), bob);
        assertEq(escrow.ethCredit(worker), 0, "the sponsor's bonds were forfeited, not handed to bob's claim");
    }

    // ---------------------------------------------------------------- C-5 caps

    /// v0.08 (audit H-1): a full anchor cap never refuses a claim. The second claim takes the next
    /// place in the anchor-capacity queue and waits; it settles once the tip has grown enough.
    function test_anchor_cap_queues_and_waits() public {
        P00rtalEscrowBase.Params memory p = _escParams(FEE_BPS, 7, PREMIUM_SHARE_BPS);
        p.anchorCapBps = 5_000;
        p.subsidyZat = 0.1e8;
        escrow = deployEscrow(p);
        bytes32 id = _open(_order(user, 10e8, 1e8));
        uint256 f1 = _reserve(lp, id, 2e8);
        uint256 f2 = _reserve(lp, id, 2e8);
        uint64 cp = _anchorFor(f1);
        uint256 parentHeight = lc.checkpoint(cp).height - lc.anchorBlocks(cp);
        uint256 one = escrow.capacityAt(lc.tipHeight() + DEPTH) - escrow.capacityAt(parentHeight);
        assertEq(one, (5_000 * (uint256(lc.anchorBlocks(cp)) + DEPTH) * 0.1e8) / 10_000, "v0.07's per-anchor cap");
        assertTrue(one >= 2e8 && one < 4e8, "one fill fits, two don't");
        vm.startPrank(lp);
        escrow.claim(f1, cp, 1, _ftag("a"), DATA);
        escrow.claim(f2, cp, 1, _ftag("b"), DATA); // accepted: it queues
        vm.stopPrank();
        (uint256 end1,) = escrow.claimSlot(f1);
        (uint256 end2,) = escrow.claimSlot(f2);
        assertEq(end1, escrow.capacityAt(parentHeight) + 2e8);
        assertEq(end2, end1 + 2e8);
        (uint256 q,) = escrow.queueEnds();
        assertEq(q, end2);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        escrow.finalizeClaim(f1);
        vm.expectRevert(P00rtalEscrowBase.AnchorCapReached.selector);
        escrow.finalizeClaim(f2);
        vm.expectRevert(P00rtalEscrowBase.BadStatus.selector);
        escrow.expireFill(f2); // a waiting claim keeps its fill alive
        while (escrow.capacityAt(lc.tipHeight() + DEPTH) < end2) _checkpoint(lc.tipHeight() + 20);
        escrow.finalizeClaim(f2);
        assertEq(uint8(escrow.getFill(f2).status), uint8(P00rtalEscrowBase.FillStatus.Settled));
    }

    /// v0.08 (audit M-3): the settle-time queue is FIFO by posting. Each claim takes
    /// amount / settleCapPerHour of the clock from the queue's end, so one posted later can't
    /// take an earlier claim's slot by finalizing at the top of an hour.
    function test_settle_queue_is_fifo() public {
        P00rtalEscrowBase.Params memory p = _escParams(FEE_BPS, 7, PREMIUM_SHARE_BPS);
        p.maxFill = 5e8;
        p.initialFillCap = 5e8;
        p.settleCapPerHour = 5e8;
        escrow = deployEscrow(p);
        bytes32 id = _open(_order(user, 30e8, 1e8));
        uint256[4] memory f;
        for (uint256 i; i < 4; ++i) {
            f[i] = _reserve(lp, id, 5e8);
        }
        uint64 cp = _anchorFor(f[0]);
        uint256 t0 = vm.getBlockTimestamp();
        vm.startPrank(lp);
        for (uint256 i; i < 3; ++i) {
            escrow.claim(f[i], cp, 1, _ftag(bytes32(i + 1)), DATA);
        }
        vm.stopPrank();
        for (uint256 i; i < 3; ++i) {
            (, uint256 nb) = escrow.claimSlot(f[i]);
            assertEq(nb, t0 + i * 1 hours, "one hour of the clock per 5 ZEC, in posting order");
        }
        vm.warp(t0 + 1 hours + 1);
        vm.prank(lp);
        escrow.claim(f[3], cp, 1, _ftag(bytes32(uint256(4))), DATA); // a latecomer
        (, uint256 nb3) = escrow.claimSlot(f[3]);
        assertEq(nb3, t0 + 3 hours, "behind every earlier claim");
        escrow.finalizeClaim(f[0]);
        escrow.finalizeClaim(f[1]);
        vm.expectRevert(P00rtalEscrowBase.SettleCapReached.selector);
        escrow.finalizeClaim(f[2]);
        vm.warp(t0 + 2 hours + 10 minutes); // the latecomer's own challenge window has passed too
        escrow.finalizeClaim(f[2]);
        vm.expectRevert(P00rtalEscrowBase.SettleCapReached.selector);
        escrow.finalizeClaim(f[3]);
        vm.warp(t0 + 3 hours);
        escrow.finalizeClaim(f[3]);
    }

    // ---------------------------------------------------------------- premiums, fronts, exits

    function test_max_premium_is_a_parameter() public {
        P00rtalEscrowBase.Params memory p = _escParams(FEE_BPS, 7, PREMIUM_SHARE_BPS);
        p.maxPremiumBps = 2_501; // v0.10: Cap B's immutable limit is 25% (was 10%)
        _expectBadParams(p);
        p.maxPremiumBps = 1_000;
        escrow = deployEscrow(p);
        assertEq(escrow.maxPremiumBps(), 1_000);
        P00rtalEscrowBase.Order memory o = _order(user, 10e8, 1e8);
        vm.startPrank(user);
        token.approve(address(escrow), type(uint256).max);
        _x().openWithPremium(o, IntentDigests.fixedSchedule(1_000));
        o = _order(user, 10e8, 1e8);
        vm.expectRevert(P00rtalEscrowBase.BadPremium.selector);
        _x().openWithPremium(o, IntentDigests.fixedSchedule(1_001));
        vm.stopPrank();
    }

    /// The front spread is capped like a premium: the price is at least the payout less
    /// rewardPremiumCapBps (Cap A since v0.10; here A = B = 5%).
    function test_front_price_capped_at_max_premium() public {
        (address alice, uint256 aliceKey) = makeAddrAndKey("alice");
        deal(address(token), alice, 10e8);
        vm.deal(alice, 1 ether);
        uint256 f = _reserve(alice, _open(_order(lp, 50e8, 1e8)), 2e8);
        (uint256 payout,,,,,,) = escrow.settlementAmounts(f);
        uint256 floor_ = payout - (payout * escrow.rewardPremiumCapBps()) / 10_000;
        P00rtalEscrowBase.FrontAuth memory a = P00rtalEscrowBase.FrontAuth({
            fillId: f,
            fronter: bob,
            asset: address(token),
            minOut: floor_ - 1,
            nonce: 1,
            deadline: vm.getBlockTimestamp() + 1 days
        });
        bytes memory sig = _sign(aliceKey, _x2().frontDigest(a, alice));
        vm.prank(bob);
        vm.expectRevert(P00rtalEscrowBase.BadAmount.selector);
        _x2().front(a, floor_ - 1, sig, "");
        vm.prank(bob);
        _x2().front(a, floor_, sig, "");
        assertEq(escrow.payoutHolder(f), bob);
    }

    /// The exit discount applies per fill, on direction 0 only, when the fill's own premium is at
    /// least the threshold; the constructor refuses a gameable threshold.
    function test_exit_discount_per_fill() public {
        P00rtalEscrowBase.Params memory p = _escParams(FEE_BPS, 7, PREMIUM_SHARE_BPS);
        p.exitDiscountBps = 5_000;
        p.exitDiscountThresholdBps = 99; // 99 x 1500 < 5000 x 30: a self-fill would gain
        _expectBadParams(p);
        p.exitDiscountThresholdBps = 100; // 100 x 1500 = 5000 x 30
        escrow = deployEscrow(p);
        vm.startPrank(user);
        token.approve(address(escrow), type(uint256).max);
        P00rtalEscrowBase.Order memory o = _order(user, 10e8, 1e8);
        o.direction = 0;
        bytes32 at = _x().openWithPremium(o, IntentDigests.fixedSchedule(100));
        o = _order(user, 10e8, 1e8);
        o.direction = 0;
        bytes32 below = _x().openWithPremium(o, IntentDigests.fixedSchedule(99));
        vm.stopPrank();
        vm.startPrank(lp);
        token.approve(address(escrow), type(uint256).max);
        bytes32 lpAt = _x().openWithPremium(_order(lp, 10e8, 1e8), IntentDigests.fixedSchedule(500)); // direction 1: not an exit
        vm.stopPrank();
        uint256 full = (1e8 * uint256(FEE_BPS)) / 10_000;
        (,, uint256 fee,, uint256 share,,) = escrow.settlementAmounts(_reserve(lp, at, 1e8));
        assertEq(fee - share, full - full / 2, "half the fee off at the threshold");
        assertGe(share, full / 2, "the premium share covers the waived fee");
        (,, fee,, share,,) = escrow.settlementAmounts(_reserve(lp, below, 1e8));
        assertEq(fee - share, full, "below the threshold: the full fee");
        (,, fee,, share,,) = escrow.settlementAmounts(_reserve(user, lpAt, 1e8));
        assertEq(fee - share, full, "direction 1: the full fee");
    }

    /// Fuzz: whatever the exit discount and threshold the constructor accepts, a self-fill at
    /// the threshold pays the protocol at least as much as without the discount and premium.
    function testFuzz_exit_discount_never_profitable(uint16 d, uint16 t, uint256 amount) public {
        d = uint16(bound(d, 1, 10_000));
        t = uint16(bound(t, 1, 500));
        amount = bound(amount, 1e6, MAX_FILL);
        P00rtalEscrowBase.Params memory p = _escParams(FEE_BPS, 7, PREMIUM_SHARE_BPS);
        p.exitDiscountBps = d;
        p.exitDiscountThresholdBps = t;
        if (uint256(t) * PREMIUM_SHARE_BPS < uint256(d) * FEE_BPS) {
            _expectBadParams(p);
            return;
        }
        escrow = deployEscrow(p);
        deal(address(token), user, 2 * MAX_FILL);
        vm.startPrank(user);
        token.approve(address(escrow), type(uint256).max);
        P00rtalEscrowBase.Order memory o = _order(user, amount + amount / 10, _minFillFor(amount + amount / 10));
        o.direction = 0;
        bytes32 id = _x().openWithPremium(o, IntentDigests.fixedSchedule(t));
        vm.stopPrank();
        (,, uint256 fee,,,,) = escrow.settlementAmounts(_reserve(lp, id, amount));
        // What the pair loses to the protocol with the discount vs. a plain fill: never less,
        // up to one unit of rounding per term.
        assertGe(fee + 2, (amount * FEE_BPS) / 10_000);
    }

    // ---------------------------------------------------------------- fill cap (governance)

    function _capped() internal returns (P00rtalEscrowBase.Params memory p) {
        p = _escParams(FEE_BPS, 7, PREMIUM_SHARE_BPS);
        p.governance = gov;
        p.fillCapDelay = 7 days;
        p.initialFillCap = 0.01e8;
        escrow = deployEscrow(p);
    }

    function test_fill_cap_rises_only_by_governance_after_timelock() public {
        _capped();
        assertEq(escrow.fillCap(), 0.01e8);
        bytes32 id = _open(_order(user, 1e8, 0.005e8));
        uint32 h = _hPay();
        vm.prank(lp);
        token.approve(address(escrow), type(uint256).max);
        vm.prank(lp);
        vm.expectRevert(P00rtalEscrowBase.BadAmount.selector);
        escrow.reserve{value: FILL_BOND}(id, 0.01e8 + 1, h);
        _reserve(lp, id, 0.01e8);

        vm.expectRevert(P00rtalEscrowBase.NotGovernance.selector);
        _x2().queueFillCap(0.1e8);
        vm.startPrank(gov);
        vm.expectRevert(P00rtalEscrowBase.BadFillCap.selector);
        _x2().queueFillCap(0.1e8 + 1); // more than 10x
        vm.expectRevert(P00rtalEscrowBase.BadFillCap.selector);
        _x2().queueFillCap(0.01e8); // not a raise
        _x2().queueFillCap(0.1e8);
        vm.expectRevert(P00rtalEscrowBase.AlreadyQueued.selector);
        _x2().queueFillCap(0.05e8);
        vm.stopPrank();
        (uint256 cap, uint64 eta) = _x2().pendingFillCap();
        assertEq(cap, 0.1e8);
        assertEq(eta, vm.getBlockTimestamp() + 7 days);
        vm.expectRevert(P00rtalEscrowBase.TooEarly.selector);
        _x2().executeFillCap();
        vm.warp(eta);
        _x2().executeFillCap(); // anyone
        assertEq(escrow.fillCap(), 0.1e8);

        // Cancel, expiry, and the hard maximum.
        vm.prank(gov);
        _x2().queueFillCap(1e8);
        vm.prank(gov);
        _x2().cancelFillCap();
        vm.expectRevert(P00rtalEscrowBase.NothingQueued.selector);
        _x2().executeFillCap();
        vm.prank(gov);
        _x2().queueFillCap(1e8);
        vm.warp(vm.getBlockTimestamp() + 7 days + 14 days + 1);
        vm.expectRevert(P00rtalEscrowBase.Expired.selector);
        _x2().executeFillCap();
        vm.prank(gov);
        _x2().cancelFillCap();
        vm.prank(gov);
        _x2().queueFillCap(1e8);
        vm.warp(vm.getBlockTimestamp() + 7 days);
        _x2().executeFillCap();
        for (uint256 c = 10e8; c <= 100e8; c *= 10) {
            vm.prank(gov);
            _x2().queueFillCap(c);
            vm.warp(vm.getBlockTimestamp() + 7 days);
            _x2().executeFillCap();
        }
        assertEq(escrow.fillCap(), 100e8);
        vm.prank(gov);
        _x2().queueFillCap(MAX_FILL); // 5x: allowed
        vm.prank(gov);
        _x2().cancelFillCap();
        vm.prank(gov);
        vm.expectRevert(P00rtalEscrowBase.BadFillCap.selector);
        _x2().queueFillCap(MAX_FILL + 1); // never above maxFill
    }

    function test_fill_cap_constructor_rules() public {
        P00rtalEscrowBase.Params memory p = _escParams(FEE_BPS, 7, PREMIUM_SHARE_BPS);
        p.initialFillCap = 0;
        _expectBadParams(p);
        p.initialFillCap = MAX_FILL + 1;
        _expectBadParams(p);
        p.initialFillCap = 1e8; // below maxFill: needs governance and a >= 1 day timelock
        _expectBadParams(p);
        p.governance = gov;
        p.fillCapDelay = 1 days - 1;
        _expectBadParams(p);
        p.fillCapDelay = 1 days;
        assertEq(deployEscrow(p).fillCap(), 1e8);
    }

    // ---------------------------------------------------------------- gas probes (EIP-7623)

    /// A Lane P-sized claim: `abi.encode("p00rtal-laneP-v1", proof)` with a 4,960 B Halo2 proof
    /// (BENCH-p00r-payment), 5,120 B of data; then a challenge answered with a 356 B SP1 Groth16
    /// proof (4 + 32 x 11). The mock verifier ignores the proof bytes: add ~270k for Groth16.
    function test_gas_probe_lane_p_claim_and_respond() public {
        uint256 f = _reserve(lp, _open(_order(user, 10e8, 1e8)), 1e8);
        uint64 cp = _anchorFor(f);
        bytes memory proof = new bytes(4_960);
        for (uint256 k; k < 4_960; k += 32) {
            bytes32 w = keccak256(abi.encode(k));
            assembly ("memory-safe") {
                mstore(add(add(proof, 32), k), w)
            }
        }
        bytes memory data = abi.encode("p00rtal-laneP-v1", proof);
        assertEq(data.length, 5_120);
        bytes32 tag = _ftag("p");
        _markPaymentTrue(f, cp, 1, tag, data);
        vm.prank(lp);
        escrow.claim(f, cp, 1, tag, data);
        _challenge(f);
        vm.prank(bob);
        escrow.respondClaim(f, new bytes(356));
    }

    function test_gas_probe_respond_checkpoint() public {
        uint64 id = _post(worker, lc.tipHeight() + 100);
        uint256 b = lc.challengeBond();
        _commitCpChallenge(watcher, id);
        vm.prank(watcher);
        lc.challengeCheckpoint{value: b}(id, CH_SALT);
        _markCheckpointTrue(id);
        vm.prank(bob);
        lc.respondCheckpoint(id, new bytes(356));
    }

    function test_gas_probe_claim_with_sig() public {
        (uint256 f, uint64 cp, P00rtalEscrowBase.ClaimIntent memory c, bytes32 tag) = _sponsored(1e8);
        _markPaymentTrue(f, cp, 1, tag, DATA);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        _fallback(c, _intent(0.001e8, 1), 0.001e8);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        escrow.finalizeClaim(f);
    }

    // ---------------------------------------------------------------- the split

    function test_extension_refuses_direct_calls() public {
        P00rtalEscrowExt ext = P00rtalEscrowExt(escrow.extension());
        P00rtalEscrowBase.Order memory o = _order(user, 10e8, 1e8);
        vm.prank(user);
        vm.expectRevert(P00rtalEscrowBase.NotDelegated.selector);
        ext.open(o);
        vm.expectRevert(P00rtalEscrowBase.NotDelegated.selector);
        P00rtalEscrowExt2(address(ext)).invalidateNonces(0, 1);
    }

    function test_escrow_refuses_an_extension_with_other_params() public {
        P00rtalEscrowBase.Params memory p = _escParams(FEE_BPS, 7, PREMIUM_SHARE_BPS);
        P00rtalEscrowBase.Params memory q = _escParams(FEE_BPS, 7, PREMIUM_SHARE_BPS);
        q.protocolFeeBps = FEE_BPS + 1;
        address x = address(new P00rtalEscrowExt(q));
        vm.expectRevert(P00rtalEscrowBase.BadParams.selector);
        new P00rtalEscrow(p, x);
        vm.expectRevert(P00rtalEscrowBase.BadParams.selector);
        new P00rtalEscrow(p, address(0xdead)); // no code
    }

    /// The extension signs in the escrow's EIP-712 domain (verifyingContract = the escrow).
    function test_extension_domain_is_the_escrow() public view {
        bytes32 expected = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("p00rtal-escrow"),
                keccak256("0.0.11"),
                block.chainid,
                address(escrow)
            )
        );
        assertEq(_x2().domainSeparator(), expected);
    }

    /// Plain ETH sent to the escrow is refused (no receive; the fallback forwards it to the
    /// extension, which has none either).
    function test_plain_eth_refused() public {
        vm.prank(user);
        (bool ok,) = address(escrow).call{value: 1}("");
        assertFalse(ok);
    }
}
