// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Base} from "./Base.t.sol";
import {P00rtalEscrow} from "../src/P00rtalEscrow.sol";
import {P00rtalEscrowBase} from "../src/P00rtalEscrowBase.sol";
import {deployEscrow} from "../script/EscrowDeploy.sol";
import {IZcashProofVerifier} from "../src/interfaces/IZcashProofVerifier.sol";
import {IWorkRewards} from "../src/interfaces/IWorkRewards.sol";

contract P00rtalEscrowTest is Base {
    bytes internal constant PROOF = hex"01";
    bytes internal constant DATA = hex"c0ffee";
    address internal lp2 = makeAddr("lp2");

    function setUp() public override {
        super.setUp();
        vm.deal(lp2, 100 ether);
        deal(address(token), lp2, 100e8);
    }

    function _tag(uint256 i) internal pure returns (bytes32) {
        return _ftag(keccak256(abi.encode("note", i)));
    }

    /// Closing checkpoint (first above hProof) finalized; returns its finalization time.
    function _close(uint256 fillId) internal returns (uint256) {
        _checkpoint(escrow.getFill(fillId).hProof + 1);
        return vm.getBlockTimestamp();
    }

    // ---------------------------------------------------------------- marketplace happy paths

    /// EVM user wants ZEC: locks 3 zZEC, two ZEC LPs fill 2 + 1, each with its own payment.
    function test_two_lps_partially_fill_one_order() public {
        bytes32 id = _open(_order(user, 3e8, 1e8));
        uint256 f1 = _reserve(lp, id, 2e8);
        uint256 f2 = _reserve(lp2, id, 1e8);
        assertEq(escrow.getOrder(id).available, 0);

        uint64 cp = _anchorFor(f2);
        vm.prank(lp);
        escrow.claim(f1, cp, 1, _tag(1), DATA);
        vm.prank(lp2);
        escrow.claim(f2, cp, 0, _tag(2), DATA);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        escrow.finalizeClaim(f1);
        escrow.finalizeClaim(f2);

        uint256 fee1 = (2e8 * uint256(FEE_BPS)) / 10_000;
        uint256 fee2 = (1e8 * uint256(FEE_BPS)) / 10_000;
        assertEq(escrow.zzecCredit(lp), 2e8 - fee1 + _zb(2e8), "zZEC + its zZEC bond back");
        assertEq(escrow.zzecCredit(lp2), 1e8 - fee2 + _zb(1e8));
        assertEq(_zb(2e8), 0.1e8, "5% bond");
        assertEq(escrow.totalFillBonds(), 0);
        assertEq(escrow.zzecCredit(treasury), fee1 / 2 + fee2 / 2);
        assertEq(escrow.poolDue(), (fee1 - fee1 / 2) + (fee2 - fee2 / 2));
        assertEq(escrow.ethCredit(lp), FILL_BOND, "bond back");
        assertEq(escrow.totalLocked(), 0);

        uint256 poolBefore = lc.pool();
        escrow.flushPool();
        assertEq(lc.pool() - poolBefore, (fee1 - fee1 / 2) + (fee2 - fee2 / 2), "audit M-6: pull-based pool");

        address cold = makeAddr("cold");
        vm.prank(lp);
        escrow.withdrawZzec(cold); // audit L-1
        assertEq(token.balanceOf(cold), 2e8 - fee1 + _zb(2e8));
    }

    function test_LaneZ_proven_immediately() public {
        bytes32 id = _open(_order(lp, 5e8, 1e8)); // LP standing offer, ZEC holder fills
        uint256 f = _reserve(user, id, 1e8);
        uint64 cp = _anchorFor(f);
        _markPaymentTrue(f, cp, 2, _tag(1), PROOF);
        vm.prank(user);
        escrow.claim(f, cp, 2, _tag(1), PROOF);
        escrow.finalizeClaim(f);
        assertEq(uint8(escrow.getFill(f).status), uint8(P00rtalEscrowBase.FillStatus.Settled));
        assertEq(escrow.getOrder(id).available, 4e8, "rest of the offer stays open");
    }

    function test_statement_fields() public {
        bytes32 id = _open(_order(user, 1e8, 1e8));
        uint32 tip = lc.tipHeight();
        uint256 f = _reserve(lp, id, 1e8);
        uint64 cp = _anchorFor(f);
        IZcashProofVerifier.PaymentStatement memory s = escrow.paymentStatement(f, cp, 2, _tag(1), keccak256(PROOF));
        assertEq(s.orderId, id);
        assertEq(s.fillId, f);
        assertEq(s.minHeight, tip, "lower bound = tip at reservation");
        assertEq(s.maxHeight, tip + PAY_WINDOW, "hPay");
        assertEq(s.claimant, lp);
        assertEq(s.beneficiary, lp, "reserve: the filler is the beneficiary");
        assertEq(s.fillBinding, escrow.fillBinding(f));
        assertEq(s.recvRoot, escrow.getOrder(id).recvRoot);
        assertEq(s.leafIndex, 0);
        assertEq(s.paymentTag, _tag(1));
        assertEq(s.anchorBlockHash, keccak256(abi.encode("blk", tip + PAY_WINDOW + CONF)));
        assertEq(s.dataHash, bytes32(0), "lane Z: no self-referential data hash");
        assertTrue(escrow.fillBinding(f) != bytes32(0));
    }

    // ---------------------------------------------------------------- per-fill receivers (Lane P binding)

    /// Regression (RESEARCH-appliedzcash "Lane P binds the order, not the fill"): one note
    /// (one paymentTag) can settle at most one fill, even for two fills of the same amount on
    /// the same order, and even if the dispute verifier would accept both statements.
    function test_one_note_cannot_settle_two_fills_same_amount_same_order() public {
        bytes32 id = _open(_order(user, 2e8, 1e8));
        uint256 f1 = _reserve(lp, id, 1e8);
        uint256 f2 = _reserve(lp2, id, 1e8);
        uint64 cp = _anchorFor(f2);
        bytes32 tag = _tag(7);

        // Each fill has its own receiver leaf and its own binding: one payer proof can't fit both.
        IZcashProofVerifier.PaymentStatement memory s1 = escrow.paymentStatement(f1, cp, 1, tag, keccak256(DATA));
        IZcashProofVerifier.PaymentStatement memory s2 = escrow.paymentStatement(f2, cp, 1, tag, keccak256(DATA));
        assertEq(s1.recvRoot, s2.recvRoot);
        assertEq(s1.amount, s2.amount);
        assertTrue(s1.leafIndex != s2.leafIndex, "distinct receivers");
        assertTrue(s1.fillBinding != s2.fillBinding, "distinct bindings");
        assertTrue(verifier.paymentKey(s1) != verifier.paymentKey(s2), "distinct attested statements");

        // Worst case: the verifier would attest both statements (e.g. the locker duplicated a leaf).
        _markPaymentTrue(f1, cp, 1, tag, DATA);
        _markPaymentTrue(f2, cp, 1, tag, DATA);
        vm.startPrank(lp2);
        // The same field element in a non-canonical encoding (tag + p) is refused.
        vm.expectRevert(P00rtalEscrowBase.BadPaymentTag.selector);
        escrow.claim(f2, cp, 1, bytes32(uint256(tag) + PALLAS_P), DATA);
        escrow.claim(f2, cp, 1, tag, DATA); // pending claims don't reserve the tag...
        vm.stopPrank();
        vm.prank(lp);
        escrow.claim(f1, cp, 1, tag, DATA);

        vm.warp(vm.getBlockTimestamp() + WINDOW);
        escrow.finalizeClaim(f1); // ...settlement does: f1 settles first
        assertEq(escrow.paymentTagFill(tag), f1);
        escrow.finalizeClaim(f2); // f2's claim is voided, the fill released
        assertEq(uint8(escrow.getFill(f2).status), uint8(P00rtalEscrowBase.FillStatus.Released));
        assertEq(escrow.paymentTagFill(tag), f1, "settled once");
        assertEq(escrow.zzecCredit(lp2), 0);
        assertEq(escrow.ethCredit(user), 0, "unproven duplicate: bonds forfeited, never to the locker");
        assertEq(escrow.burnedEth(), FILL_BOND);

        uint256 f3 = _reserve(lp2, id, 1e8);
        uint64 cp3 = _anchorFor(f3);
        vm.prank(lp2);
        vm.expectRevert(P00rtalEscrowBase.PaymentTagUsed.selector);
        escrow.claim(f3, cp3, 1, tag, DATA); // a settled tag is refused at claim time
    }

    /// A proof for one fill's statement does not answer a challenge on a sibling fill.
    function test_statement_of_one_fill_does_not_prove_another() public {
        bytes32 id = _open(_order(user, 2e8, 1e8));
        uint256 f1 = _reserve(lp, id, 1e8);
        uint256 f2 = _reserve(lp, id, 1e8);
        uint64 cp = _anchorFor(f2);
        _markPaymentTrue(f1, cp, 1, _tag(2), DATA); // the note really paid f1's receiver
        vm.prank(lp);
        escrow.claim(f2, cp, 1, _tag(2), DATA); // ...claimed for f2
        _commitClaimChallenge(watcher, f2);
        vm.prank(watcher);
        escrow.challengeClaim{value: CL_CH_BOND}(f2, CH_SALT);
        vm.expectRevert(P00rtalEscrowBase.InvalidProof.selector);
        escrow.respondClaim(f2, PROOF);
        vm.warp(vm.getBlockTimestamp() + RESPOND + 1);
        escrow.slashClaim(f2);
        // f1 can still settle with its own note.
        vm.prank(lp);
        escrow.claim(f1, cp, 1, _tag(2), DATA);
        _commitClaimChallenge(watcher, f1);
        vm.prank(watcher);
        escrow.challengeClaim{value: CL_CH_BOND}(f1, CH_SALT);
        escrow.respondClaim(f1, PROOF);
        escrow.finalizeClaim(f1);
        assertEq(uint8(escrow.getFill(f1).status), uint8(P00rtalEscrowBase.FillStatus.Settled));
    }

    /// Leaves are assigned in order per offer, never reused (not even after a release), and
    /// carried into the statement.
    function test_leaf_assignment() public {
        bytes32 a = _open(_order(user, 5e8, 1e8));
        bytes32 b = _open(_order(lp, 5e8, 1e8));
        uint256 a0 = _reserve(lp, a, 1e8);
        uint256 b0 = _reserve(user, b, 1e8);
        uint256 a1 = _reserve(lp2, a, 1e8);
        assertEq(escrow.getFill(a0).leafIndex, 0);
        assertEq(escrow.getFill(a1).leafIndex, 1);
        assertEq(escrow.getFill(b0).leafIndex, 0, "per-order counter");
        assertEq(escrow.getOrder(a).nextLeaf, 2);

        _closeClaims(a1);
        escrow.expireFill(a1); // released: zZEC back to the offer, leaf 1 stays spent
        assertEq(escrow.getOrder(a).available, 4e8);
        uint256 a2 = _reserve(lp2, a, 1e8);
        assertEq(escrow.getFill(a2).leafIndex, 2, "a released leaf is never reassigned");

        uint64 cp = _anchorFor(a2);
        IZcashProofVerifier.PaymentStatement memory st = escrow.paymentStatement(a2, cp, 1, _tag(1), 0);
        assertEq(st.leafIndex, 2);
        assertEq(st.recvRoot, escrow.getOrder(a).recvRoot);
        assertEq(st.fillBinding, escrow.fillBinding(a2));
    }

    /// After MAX_FILLS_PER_ORDER fills (released ones included) the offer takes no more. With
    /// minFill * 256 >= amount, only released fills can leave liquidity behind a full order.
    function test_order_full_after_256_fills() public {
        uint256 max = escrow.MAX_FILLS_PER_ORDER();
        assertEq(max, 256);
        bytes32 id = _open(_order(user, 512, 2));
        uint256 first = _reserve(lp, id, 2);
        _closeClaims(first);
        escrow.expireFill(first); // released: its 2 back to the offer, leaf 0 stays spent
        uint256 last;
        for (uint256 i = 1; i < max; ++i) {
            last = _reserve(lp, id, 2);
        }
        assertEq(escrow.getFill(last).leafIndex, max - 1);
        assertEq(escrow.getOrder(id).available, 2, "liquidity left");
        uint32 h = _hPay();
        vm.prank(lp);
        vm.expectRevert(P00rtalEscrowBase.OrderFull.selector);
        escrow.reserve{value: FILL_BOND}(id, 2, h);

        _closeClaims(last);
        escrow.expireFill(last); // a release does not free a leaf
        vm.prank(lp2);
        vm.expectRevert(P00rtalEscrowBase.OrderFull.selector);
        escrow.reserve{value: FILL_BOND}(id, 2, h);
        // The locker gets its liquidity out by cancelling (and re-offers under a new root).
        vm.prank(user);
        escrow.cancel(id);
        assertEq(escrow.zzecCredit(user), 4);
    }

    /// Shielded tags must be canonical field elements; Lane T takes any nonzero bytes32.
    function test_shielded_tag_must_be_canonical() public {
        bytes32 id = _open(_order(user, 3e8, 1e8));
        uint256 f = _reserve(lp, id, 1e8);
        uint256 g = _reserve(lp, id, 1e8);
        uint64 cp = _anchorFor(g);
        vm.startPrank(lp);
        vm.expectRevert(P00rtalEscrowBase.BadPaymentTag.selector);
        escrow.claim(f, cp, 1, bytes32(PALLAS_P), DATA);
        vm.expectRevert(P00rtalEscrowBase.BadPaymentTag.selector);
        escrow.claim(f, cp, 2, bytes32(PALLAS_P + 5), PROOF);
        escrow.claim(f, cp, 1, bytes32(PALLAS_P - 1), DATA); // largest canonical value
        escrow.claim(g, cp, 0, bytes32(type(uint256).max), DATA); // Lane T: keccak tag
        vm.stopPrank();
    }

    // ---------------------------------------------------------------- sponsored fills (reserveFor)

    /// A worker sponsors a wallet user's fill: the user gets the zZEC, the worker posts and gets
    /// back both bonds (the wallet user holds neither ETH nor zZEC).
    function test_reserveFor_beneficiary_gets_zzec_sponsor_gets_bond() public {
        address wallet = makeAddr("wallet-user");
        bytes32 id = _open(_order(user, 3e8, 1e8));
        uint256 workerZzec = token.balanceOf(worker);
        uint256 f = _reserveFor(worker, id, 2e8, wallet);
        assertEq(workerZzec - token.balanceOf(worker), _zb(2e8), "the sponsor posts the zZEC bond");
        P00rtalEscrowBase.Fill memory fill = escrow.getFill(f);
        assertEq(fill.filler, worker);
        assertEq(fill.beneficiary, wallet);

        uint64 cp = _anchorFor(f);
        vm.prank(wallet);
        vm.expectRevert(P00rtalEscrowBase.NotFiller.selector);
        escrow.claim(f, cp, 1, _tag(1), DATA); // the beneficiary can't claim; the sponsor does
        vm.prank(worker);
        escrow.claim(f, cp, 1, _tag(1), DATA);
        IZcashProofVerifier.PaymentStatement memory st = escrow.paymentStatement(f, cp, 1, _tag(1), keccak256(DATA));
        assertEq(st.claimant, worker);
        assertEq(st.beneficiary, wallet);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        uint256 workerEth = escrow.ethCredit(worker);
        escrow.finalizeClaim(f);

        uint256 fee = (2e8 * uint256(FEE_BPS)) / 10_000;
        assertEq(escrow.zzecCredit(wallet), 2e8 - fee, "beneficiary gets the zZEC minus the fee");
        assertEq(escrow.zzecCredit(worker), _zb(2e8), "sponsor gets only its zZEC bond back");
        assertEq(escrow.ethCredit(worker) - workerEth, FILL_BOND, "bond back to the sponsor");
        assertEq(escrow.ethCredit(wallet), 0);
        vm.prank(wallet);
        escrow.withdrawZzec(wallet);
        assertEq(token.balanceOf(wallet), 2e8 - fee);
    }

    /// The binding commits to the beneficiary: the same fill id for another beneficiary (or
    /// for the sponsor itself) has another binding, and so another statement.
    function test_reserveFor_binding_differs_per_beneficiary() public {
        bytes32 id = _open(_order(user, 3e8, 1e8));
        address alice = makeAddr("alice");
        address bob = makeAddr("bob");
        uint256 snap = vm.snapshotState();
        uint256 fa = _reserveFor(worker, id, 1e8, alice);
        bytes32 ba = escrow.fillBinding(fa);
        vm.revertToState(snap);
        uint256 fb = _reserveFor(worker, id, 1e8, bob);
        bytes32 bb = escrow.fillBinding(fb);
        vm.revertToState(snap);
        uint256 fs = _reserve(worker, id, 1e8);
        bytes32 bs = escrow.fillBinding(fs);
        assertEq(fa, fb);
        assertEq(fa, fs);
        assertTrue(ba != bb && ba != bs && bb != bs);
        assertEq(bs, keccak256(abi.encode("p00rtal-fill", block.chainid, address(escrow), fs, worker, worker)));
        assertEq(ba, keccak256(abi.encode("p00rtal-fill", block.chainid, address(escrow), fa, worker, alice)));
    }

    /// Sponsor drain: a beneficiary colluding with the locker never pays. The sponsor's bonds are
    /// forfeited to nobody (ETH burned, zZEC to the header pool), so the locker gains nothing.
    function test_reserveFor_bonds_forfeited_on_expiry_and_slash() public {
        address wallet = makeAddr("wallet-user");
        bytes32 id = _open(_order(user, 2e8, 1e8));
        // Expired: the payer never paid.
        uint256 f = _reserveFor(worker, id, 1e8, wallet);
        _closeClaims(f);
        escrow.expireFill(f);
        assertEq(escrow.ethCredit(user), 0, "the locker gets no bond");
        assertEq(escrow.zzecCredit(user), 0);
        assertEq(escrow.ethCredit(worker), 0);
        assertEq(escrow.burnedEth(), FILL_BOND);
        assertEq(escrow.poolDue(), _zb(1e8), "zZEC bond to the header pool");
        assertEq(escrow.getOrder(id).available, 2e8, "the locker's zZEC is back on offer");

        // Slashed: a false claim. The sponsor's bond is slashed; the beneficiary gets nothing.
        uint256 g = _reserveFor(worker, id, 1e8, wallet);
        uint64 cp = _anchorFor(g);
        vm.prank(worker);
        escrow.claim(g, cp, 1, _tag(3), DATA);
        _commitClaimChallenge(watcher, g);
        vm.prank(watcher);
        escrow.challengeClaim{value: CL_CH_BOND}(g, CH_SALT);
        vm.warp(vm.getBlockTimestamp() + RESPOND + 1);
        escrow.slashClaim(g);
        assertEq(escrow.ethCredit(watcher), FILL_BOND / 2 + CL_CH_BOND);
        assertEq(escrow.zzecCredit(watcher), _zb(1e8) / 2);
        assertEq(escrow.burnedEth(), FILL_BOND + FILL_BOND / 2);
        assertEq(escrow.poolDue(), _zb(1e8) + (_zb(1e8) - _zb(1e8) / 2));
        assertEq(escrow.ethCredit(worker), 0);
        assertEq(escrow.zzecCredit(wallet), 0);
        assertEq(escrow.getOrder(id).available, 2e8, "fill back to the offer");
    }

    function test_reserveFor_rules() public {
        P00rtalEscrowBase.Order memory o = _order(user, 3e8, 1e8);
        o.taker = lp2;
        bytes32 id = _open(o);
        uint32 h = _hPay();
        vm.startPrank(worker);
        token.approve(address(escrow), type(uint256).max);
        vm.expectRevert(P00rtalEscrowBase.BadBeneficiary.selector);
        escrow.reserveFor{value: FILL_BOND}(id, 1e8, address(0), h);
        vm.expectRevert(P00rtalEscrowBase.BadBeneficiary.selector);
        escrow.reserveFor{value: FILL_BOND}(id, 1e8, address(escrow), h);
        vm.expectRevert(P00rtalEscrowBase.NotTaker.selector);
        escrow.reserveFor{value: FILL_BOND}(id, 1e8, lp, h);
        vm.expectRevert(P00rtalEscrowBase.BadBond.selector);
        escrow.reserveFor{value: FILL_BOND - 1}(id, 1e8, lp2, h);
        escrow.reserveFor{value: FILL_BOND}(id, 1e8, lp2, h); // the taker as beneficiary
        vm.stopPrank();
        _reserveFor(lp2, id, 1e8, lp); // the taker as sponsor
    }

    // ---------------------------------------------------------------- fill rules

    function test_reserve_rules() public {
        P00rtalEscrowBase.Order memory o = _order(user, 3e8, 1e8);
        bytes32 id = _open(o);
        uint32 h = _hPay();
        vm.startPrank(lp);
        token.approve(address(escrow), type(uint256).max);
        vm.expectRevert(P00rtalEscrowBase.BadBond.selector);
        escrow.reserve{value: FILL_BOND - 1}(id, 1e8, h);
        vm.expectRevert(P00rtalEscrowBase.BadAmount.selector);
        escrow.reserve{value: FILL_BOND}(id, 1e8 - 1, h); // below minFill
        vm.expectRevert(P00rtalEscrowBase.BadAmount.selector);
        escrow.reserve{value: FILL_BOND}(id, 3e8 + 1, h);
        escrow.reserve{value: FILL_BOND}(id, 25e7, h);
        escrow.reserve{value: FILL_BOND}(id, 5e7, h); // remainder below minFill is allowed whole
        vm.stopPrank();
    }

    /// The zZEC bond is pulled from the filler: no allowance (or no balance), no reservation.
    function test_reserve_needs_the_zzec_bond() public {
        bytes32 id = _open(_order(user, 3e8, 1e8));
        uint32 h = _hPay();
        vm.startPrank(lp);
        token.approve(address(escrow), _zb(1e8) - 1);
        vm.expectRevert();
        escrow.reserve{value: FILL_BOND}(id, 1e8, h);
        token.approve(address(escrow), _zb(1e8));
        uint256 f = escrow.reserve{value: FILL_BOND}(id, 1e8, h);
        vm.stopPrank();
        assertEq(escrow.totalFillBonds(), _zb(1e8));
        assertEq(token.balanceOf(address(escrow)), 3e8 + _zb(1e8));
        assertEq(escrow.getFill(f).filler, lp);
    }

    /// hPay is the filler's: any height in [tip + minPayLead, tip + maxPayWindow], and the
    /// statement's window is [tip, hPay].
    function test_hPay_bounds_exact() public {
        _checkpoint(GENESIS + 500);
        bytes32 id = _open(_order(user, 4e8, 1e8));
        uint32 tip = lc.tipHeight();
        vm.startPrank(lp);
        token.approve(address(escrow), type(uint256).max);
        vm.expectRevert(P00rtalEscrowBase.BadPayHeight.selector);
        escrow.reserve{value: FILL_BOND}(id, 1e8, tip + MIN_PAY_LEAD - 1);
        vm.expectRevert(P00rtalEscrowBase.BadPayHeight.selector);
        escrow.reserve{value: FILL_BOND}(id, 1e8, tip + MAX_PAY_WINDOW + 1);
        vm.expectRevert(P00rtalEscrowBase.BadPayHeight.selector);
        escrow.reserve{value: FILL_BOND}(id, 1e8, tip); // in the past
        uint256 lo = escrow.reserve{value: FILL_BOND}(id, 1e8, tip + MIN_PAY_LEAD);
        uint256 hi = escrow.reserve{value: FILL_BOND}(id, 1e8, tip + MAX_PAY_WINDOW);
        vm.stopPrank();
        assertEq(escrow.getFill(lo).hPay, tip + MIN_PAY_LEAD);
        assertEq(escrow.getFill(hi).hPay, tip + MAX_PAY_WINDOW);
        assertEq(escrow.getFill(hi).hProof, tip + MAX_PAY_WINDOW + CONF);
        uint64 cp = _checkpoint(tip + MAX_PAY_WINDOW + CONF);
        IZcashProofVerifier.PaymentStatement memory s = escrow.paymentStatement(hi, cp, 1, _tag(1), 0);
        assertEq(s.minHeight, tip);
        assertEq(s.maxHeight, tip + MAX_PAY_WINDOW);
    }

    /// Fuzz the whole hPay domain: accepted iff inside the bounds, and then stored as given.
    function testFuzz_hPay_domain(uint32 lead) public {
        lead = uint32(bound(lead, 0, MAX_PAY_WINDOW + 50));
        bytes32 id = _open(_order(user, 1e8, 1e8));
        uint32 tip = lc.tipHeight();
        vm.startPrank(lp);
        token.approve(address(escrow), type(uint256).max);
        bool ok = lead >= MIN_PAY_LEAD && lead <= MAX_PAY_WINDOW;
        if (!ok) vm.expectRevert(P00rtalEscrowBase.BadPayHeight.selector);
        uint256 f = escrow.reserve{value: FILL_BOND}(id, 1e8, tip + lead);
        vm.stopPrank();
        if (ok) assertEq(escrow.getFill(f).hPay, tip + lead);
    }

    function test_taker_restricted_order() public {
        P00rtalEscrowBase.Order memory o = _order(user, 1e8, 1e8);
        o.taker = lp;
        bytes32 id = _open(o);
        uint32 h = _hPay();
        vm.prank(lp2);
        vm.expectRevert(P00rtalEscrowBase.NotTaker.selector);
        escrow.reserve{value: FILL_BOND}(id, 1e8, h);
        _reserve(lp, id, 1e8);
    }

    function test_only_filler_can_claim() public {
        bytes32 id = _open(_order(user, 1e8, 1e8));
        uint256 f = _reserve(lp, id, 1e8);
        uint64 cp = _anchorFor(f);
        vm.prank(lp2);
        vm.expectRevert(P00rtalEscrowBase.NotFiller.selector);
        escrow.claim(f, cp, 1, _tag(1), DATA);
    }

    /// One Zcash payment can settle only one fill: the tag is recorded at settlement.
    function test_payment_tag_single_use() public {
        bytes32 id = _open(_order(user, 3e8, 1e8));
        uint256 f1 = _reserve(lp, id, 1e8);
        uint256 f2 = _reserve(lp, id, 1e8);
        uint256 f3 = _reserve(lp, id, 1e8);
        uint64 cp = _anchorFor(f3);
        vm.startPrank(lp);
        escrow.claim(f1, cp, 1, _tag(7), DATA);
        escrow.claim(f2, cp, 1, _tag(7), DATA);
        vm.stopPrank();
        assertEq(escrow.paymentTagFill(_tag(7)), 0, "a claim reserves nothing");
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        escrow.finalizeClaim(f2);
        escrow.finalizeClaim(f1);
        assertEq(escrow.paymentTagFill(_tag(7)), f2);
        assertEq(uint8(escrow.getFill(f1).status), uint8(P00rtalEscrowBase.FillStatus.Released));
        vm.prank(lp);
        vm.expectRevert(P00rtalEscrowBase.PaymentTagUsed.selector);
        escrow.claim(f3, cp, 1, _tag(7), DATA);
    }

    function test_cancel_returns_unreserved_and_live_fill_still_settles() public {
        bytes32 id = _open(_order(user, 3e8, 1e8));
        uint256 f = _reserve(lp, id, 1e8);
        vm.prank(user);
        escrow.cancel(id);
        assertEq(escrow.zzecCredit(user), 2e8);
        uint32 h = _hPay();
        vm.prank(lp2);
        vm.expectRevert(P00rtalEscrowBase.OrderClosed.selector);
        escrow.reserve{value: FILL_BOND}(id, 1e8, h);

        uint64 cp = _anchorFor(f);
        vm.prank(lp);
        escrow.claim(f, cp, 1, _tag(1), DATA);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        escrow.finalizeClaim(f);
        assertEq(escrow.zzecCredit(lp), 1e8 - (1e8 * uint256(FEE_BPS)) / 10_000 + _zb(1e8), "LP who paid is still paid");
    }

    function test_reclaim_expired_offer() public {
        P00rtalEscrowBase.Order memory o = _order(lp, 5e8, 1e8);
        bytes32 id = _open(o);
        vm.expectRevert(P00rtalEscrowBase.TooEarly.selector);
        escrow.reclaimExpired(id);
        vm.warp(o.expiry + 1);
        escrow.reclaimExpired(id);
        assertEq(escrow.zzecCredit(lp), 5e8);
    }

    // ---------------------------------------------------------------- disputes / reversal

    /// No proof → reverse: the zZEC goes back to the offer for the next filler.
    function test_false_claim_slashed_and_fill_returns_to_offer() public {
        bytes32 id = _open(_order(user, 1e8, 1e8));
        address attacker = makeAddr("attacker");
        vm.deal(attacker, 1 ether);
        deal(address(token), attacker, 1e8);
        uint256 f = _reserve(attacker, id, 1e8);
        uint64 cp = _anchorFor(f);
        vm.prank(attacker);
        escrow.claim(f, cp, 1, _tag(1), DATA);

        _commitClaimChallenge(watcher, f);
        vm.prank(watcher);
        escrow.challengeClaim{value: CL_CH_BOND}(f, CH_SALT);
        vm.expectRevert(P00rtalEscrowBase.BadStatus.selector);
        escrow.finalizeClaim(f);
        vm.warp(vm.getBlockTimestamp() + RESPOND);
        vm.expectRevert(P00rtalEscrowBase.WindowOpen.selector);
        escrow.slashClaim(f);
        vm.warp(vm.getBlockTimestamp() + 1);
        escrow.slashClaim(f);

        // Half of each bond to the challenger; the rest burned (ETH) or to the header pool (zZEC).
        assertEq(escrow.ethCredit(watcher), FILL_BOND / 2 + CL_CH_BOND);
        assertEq(escrow.zzecCredit(watcher), _zb(1e8) / 2);
        assertEq(escrow.ethCredit(treasury), 0, "no party of the dispute, nor the treasury");
        assertEq(escrow.burnedEth(), FILL_BOND / 2);
        assertEq(escrow.poolDue(), _zb(1e8) - _zb(1e8) / 2);
        assertEq(escrow.ethCredit(attacker) + escrow.zzecCredit(attacker), 0);
        assertEq(address(escrow).balance, escrow.totalEthCredit() + escrow.burnedEth());
        assertEq(escrow.getOrder(id).available, 1e8, "back on the market");
        assertEq(escrow.paymentTagFill(_tag(1)), 0, "tag never reserved");
        _reserve(lp, id, 1e8); // honest LP can fill now
    }

    /// Audit M-3: a third-party responder earns the challenger's bond.
    function test_challenged_claim_proven_by_third_party() public {
        bytes32 id = _open(_order(user, 1e8, 1e8));
        uint256 f = _reserve(lp, id, 1e8);
        uint64 cp = _anchorFor(f);
        vm.prank(lp);
        escrow.claim(f, cp, 1, _tag(1), DATA);
        _commitClaimChallenge(watcher, f);
        vm.prank(watcher);
        escrow.challengeClaim{value: CL_CH_BOND}(f, CH_SALT);
        vm.expectRevert(P00rtalEscrowBase.InvalidProof.selector);
        escrow.respondClaim(f, PROOF);

        _markPaymentTrue(f, cp, 1, _tag(1), DATA);
        address prover = makeAddr("prover");
        _commitClaimAnswer(prover, f, PROOF); // audit L-6: a committed responder is paid
        vm.prank(prover);
        escrow.respondClaim(f, PROOF);
        assertEq(escrow.ethCredit(prover), CL_CH_BOND, "responder paid");
        escrow.finalizeClaim(f);
        assertEq(uint8(escrow.getFill(f).status), uint8(P00rtalEscrowBase.FillStatus.Settled));
    }

    function test_respond_and_challenge_windows() public {
        bytes32 id = _open(_order(user, 2e8, 1e8));
        uint256 f1 = _reserve(lp, id, 1e8);
        uint256 f2 = _reserve(lp, id, 1e8);
        uint64 cp = _anchorFor(f2);
        vm.startPrank(lp);
        escrow.claim(f1, cp, 1, _tag(1), DATA);
        escrow.claim(f2, cp, 1, _tag(2), DATA);
        vm.stopPrank();
        _commitClaimChallenge(watcher, f1);
        vm.prank(watcher);
        escrow.challengeClaim{value: CL_CH_BOND}(f1, CH_SALT);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        vm.prank(watcher);
        vm.expectRevert(P00rtalEscrowBase.WindowClosed.selector);
        escrow.challengeClaim{value: CL_CH_BOND}(f2, bytes32(0));
        _markPaymentTrue(f1, cp, 1, _tag(1), DATA);
        vm.warp(vm.getBlockTimestamp() + RESPOND);
        vm.expectRevert(P00rtalEscrowBase.WindowClosed.selector);
        escrow.respondClaim(f1, PROOF);
    }

    // ---------------------------------------------------------------- deadlines (audit H-1)

    /// A single checkpoint jumping far past hProof must not strand an on-time payment.
    function test_tip_jump_past_hProof_still_claimable() public {
        bytes32 id = _open(_order(user, 1e8, 1e8));
        uint256 f = _reserve(lp, id, 1e8);
        uint64 jump = _checkpoint(escrow.getFill(f).hProof + 5_000);
        uint256 at = vm.getBlockTimestamp();
        assertEq(escrow.paymentStatement(f, jump, 1, _tag(1), 0).maxHeight, escrow.getFill(f).hPay);

        vm.warp(at + GRACE);
        vm.expectRevert(P00rtalEscrowBase.TooEarly.selector);
        escrow.expireFill(f);
        vm.prank(lp);
        escrow.claim(f, jump, 1, _tag(1), DATA); // last second of grace
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        escrow.finalizeClaim(f);
        assertEq(uint8(escrow.getFill(f).status), uint8(P00rtalEscrowBase.FillStatus.Settled));
    }

    function test_unclaimed_fill_expires_bonds_forfeited() public {
        bytes32 id = _open(_order(user, 1e8, 1e8));
        uint256 f = _reserve(lp, id, 1e8);
        uint64 cp = _anchorFor(f);
        uint256 at = _close(f);
        vm.warp(at + GRACE + 1);
        vm.prank(lp);
        vm.expectRevert(P00rtalEscrowBase.TooLate.selector);
        escrow.claim(f, cp, 1, _tag(1), DATA);
        escrow.expireFill(f);
        assertEq(escrow.ethCredit(user), 0, "the locker is made whole on its zZEC only");
        assertEq(escrow.burnedEth(), FILL_BOND);
        assertEq(escrow.poolDue(), _zb(1e8));
        assertEq(escrow.totalFillBonds(), 0);
        assertEq(escrow.getOrder(id).available, 1e8);
    }

    function test_backstop_expires_fill_when_light_client_stalls() public {
        bytes32 id = _open(_order(user, 1e8, 1e8));
        uint256 f = _reserve(lp, id, 1e8);
        vm.warp(escrow.getFill(f).backstop);
        vm.expectRevert(P00rtalEscrowBase.TooEarly.selector);
        escrow.expireFill(f);
        _closeClaims(f);
        escrow.expireFill(f);
        vm.prank(user);
        escrow.cancel(id);
        assertEq(escrow.zzecCredit(user), 1e8);
    }

    function test_released_fill_after_cancel_goes_to_locker() public {
        bytes32 id = _open(_order(user, 1e8, 1e8));
        uint256 f = _reserve(lp, id, 1e8);
        vm.prank(user);
        escrow.cancel(id);
        _closeClaims(f);
        escrow.expireFill(f);
        assertEq(escrow.zzecCredit(user), 1e8);
        assertEq(escrow.totalLocked(), 0);
    }

    function test_anchor_too_shallow_rejected() public {
        bytes32 id = _open(_order(user, 1e8, 1e8));
        uint256 f = _reserve(lp, id, 1e8);
        vm.startPrank(lp);
        vm.expectRevert(P00rtalEscrowBase.TooEarly.selector);
        escrow.claim(f, 0, 1, _tag(1), DATA); // genesis anchor predates the reservation
        vm.stopPrank();
        uint64 shallow = _checkpoint(GENESIS + CONF - 1);
        vm.prank(lp);
        vm.expectRevert(P00rtalEscrowBase.TooEarly.selector);
        escrow.claim(f, shallow, 1, _tag(1), DATA);
    }

    function test_shallow_anchor_caps_maxHeight_below_hPay() public {
        bytes32 id = _open(_order(user, 1e8, 1e8));
        uint256 f = _reserve(lp, id, 1e8);
        uint64 cp = _checkpoint(escrow.getFill(f).hPay);
        assertEq(escrow.paymentStatement(f, cp, 1, _tag(1), 0).maxHeight, escrow.getFill(f).hPay - CONF);
    }

    /// Audit M-5: no fill whose closing checkpoint would need a height at or past maxHeight.
    function test_no_reservation_near_maxHeight() public {
        bytes32 id = _open(_order(user, 1e8, 1e8));
        _checkpoint(MAX_HEIGHT - PAY_WINDOW - 2 * CONF);
        uint32 h = _hPay();
        vm.prank(lp);
        vm.expectRevert(P00rtalEscrowBase.OrderClosed.selector);
        escrow.reserve{value: FILL_BOND}(id, 1e8, h);
    }

    // ---------------------------------------------------------------- open() validation

    function test_open_rejects_bad_orders() public {
        P00rtalEscrowBase.Order memory o = _order(user, 1e8, 1e8);
        vm.prank(lp);
        vm.expectRevert(P00rtalEscrowBase.NotLocker.selector);
        _x().open(o);

        P00rtalEscrowBase.Order memory b = _order(user, 0, 0);
        _expectBadOrder(b);
        b = _order(user, 1e8, 0);
        _expectBadOrder(b);
        b = _order(user, 1e8, 2e8);
        _expectBadOrder(b);
        b = _order(user, 1e8, 1e8);
        b.direction = 2;
        _expectBadOrder(b);
        b = _order(user, 1e8, 1e8);
        b.recvRoot = bytes32(0);
        _expectBadOrder(b);
        b = _order(user, 1e8, 1e8);
        b.expiry = uint64(vm.getBlockTimestamp());
        _expectBadOrder(b);
        // minFill * 256 >= amount: one below the limit fails, the limit passes.
        b = _order(user, 256e6 + 1, 1e6);
        _expectBadOrder(b);
        _open(_order(user, 256e6, 1e6));
        _open(_order(user, 256e6 + 1, 1e6 + 1));
    }

    function _expectBadOrder(P00rtalEscrowBase.Order memory o) internal {
        vm.startPrank(o.locker);
        token.approve(address(escrow), o.amount);
        vm.expectRevert(P00rtalEscrowBase.BadOrder.selector);
        _x().open(o);
        vm.stopPrank();
    }

    /// Receiver replay: a receiver tree backs one order only, whoever the locker. A locker's second
    /// address can't re-open the tree of an order an LP has paid into (it would get the same leaf,
    /// and the locker, who decrypts the note, could prove the LP's payment for its own fill).
    function test_recvRoot_unique_globally_blocks_receiver_replay() public {
        P00rtalEscrowBase.Order memory o1 = _order(user, 1e8, 1e8);
        bytes32 id1 = _open(o1);
        _reserve(lp, id1, 1e8); // leaf 0, the LP pays it
        address sybil = makeAddr("sybil");
        deal(address(token), sybil, 1e8);
        P00rtalEscrowBase.Order memory o2 = _order(sybil, 1e8, 1e8);
        o2.recvRoot = o1.recvRoot;
        vm.startPrank(sybil);
        token.approve(address(escrow), 1e8);
        vm.expectRevert(P00rtalEscrowBase.RecvRootUsed.selector);
        _x().open(o2);
        vm.stopPrank();
        assertTrue(escrow.recvRootUsed(o1.recvRoot));

        // The same locker can't reuse it either, not even after cancelling.
        vm.prank(user);
        escrow.cancel(id1);
        P00rtalEscrowBase.Order memory again = _order(user, 1e8, 1e8);
        again.recvRoot = o1.recvRoot;
        vm.startPrank(user);
        token.approve(address(escrow), 1e8);
        vm.expectRevert(P00rtalEscrowBase.RecvRootUsed.selector);
        _x().open(again);
        vm.stopPrank();
    }

    /// The trade-off (audit M-2 reopened as DoS only): a squatter front-running `open` with a
    /// victim's root makes the victim's open revert. It steals nothing (the squatter's own zZEC
    /// would buy ZEC paid to the victim's receivers); the victim re-opens under a fresh root.
    function test_recvRoot_squat_is_dos_only() public {
        P00rtalEscrowBase.Order memory victim = _order(user, 1e8, 1e8);
        address squatter = makeAddr("squatter");
        deal(address(token), squatter, 1);
        P00rtalEscrowBase.Order memory sq = _order(squatter, 1, 1);
        sq.recvRoot = victim.recvRoot;
        bytes32 sqId = _open(sq);
        vm.startPrank(user);
        token.approve(address(escrow), 1e8);
        vm.expectRevert(P00rtalEscrowBase.RecvRootUsed.selector);
        _x().open(victim);
        vm.stopPrank();
        victim.recvRoot = keccak256("fresh salt"); // new receivers, new root
        _open(victim);
        vm.prank(squatter);
        escrow.cancel(sqId);
        assertEq(escrow.zzecCredit(squatter), 1, "squatter only gets its lock back");
    }

    function test_orderId_bound_to_chain_and_contract() public {
        P00rtalEscrowBase.Order memory o = _order(user, 1e8, 1e8);
        bytes32 a = escrow.orderId(o);
        P00rtalEscrow other = _deployEscrow(FEE_BPS);
        assertTrue(other.orderId(o) != a, "different contract");
        vm.chainId(421614);
        assertTrue(escrow.orderId(o) != a, "different chain");
    }

    function test_unknown_lane_and_oversized_data_revert() public {
        bytes32 id = _open(_order(user, 1e8, 1e8));
        uint256 f = _reserve(lp, id, 1e8);
        uint64 cp = _anchorFor(f);
        vm.startPrank(lp);
        vm.expectRevert(P00rtalEscrowBase.BadLane.selector);
        escrow.claim(f, cp, 3, _tag(1), DATA);
        vm.expectRevert(P00rtalEscrowBase.DataTooLarge.selector);
        escrow.claim(f, cp, 1, _tag(1), new bytes(64 * 1024 + 1));
        vm.stopPrank();
    }

    function test_claim_on_unfinalized_checkpoint_reverts() public {
        bytes32 id = _open(_order(user, 1e8, 1e8));
        uint256 f = _reserve(lp, id, 1e8);
        uint64 pending = _post(worker, escrow.getFill(f).hPay + CONF);
        vm.prank(lp);
        vm.expectRevert();
        escrow.claim(f, pending, 1, _tag(1), DATA);
    }

    function test_constructor_checks() public {
        _expectBadParams(_escParams(101, 7, 1_500));
        _deployEscrow(100);
    }

    function _params() internal view returns (P00rtalEscrowBase.Params memory p) {
        p = _escParams(FEE_BPS, 7, 1_500);
    }

    /// Timing consistency: an honest claim outlives any one dispute (claimGrace >= challenge +
    /// respond), hPay bounds are ordered and never below the checkpoint depth, the zZEC bond is
    /// bounded. Each boundary: one below fails, the limit passes.
    function test_constructor_timing_and_bond_bounds() public {
        P00rtalEscrowBase.Params memory p = _params();
        p.claimGrace = WINDOW + RESPOND - 1;
        _expectBadParams(p);
        p.claimGrace = WINDOW + RESPOND;
        deployEscrow(p);

        p = _params();
        p.minPayLead = DEPTH - 1;
        _expectBadParams(p);
        p.minPayLead = DEPTH;
        deployEscrow(p);
        p.maxPayWindow = DEPTH - 1;
        _expectBadParams(p);
        p.maxPayWindow = DEPTH;
        deployEscrow(p);

        p = _params();
        p.fillBondBps = 5_001;
        _expectBadParams(p);
        p.fillBondBps = 5_000;
        deployEscrow(p);
        p.fillBondBps = 0; // testnets: ETH bond only
        P00rtalEscrow zero = deployEscrow(p);
        assertEq(zero.fillZzecBond(10e8), 0);

        p = _params();
        p.fillBackstopDelay = GRACE + WINDOW + RESPOND + late - 1;
        _expectBadParams(p);
    }

    // ---------------------------------------------------------------- fuzz: conservation

    /// Any fillBondBps: each path moves the zZEC bond exactly once (settle and proven-void: back
    /// to the filler; slash: half to the challenger, half to the pool; expiry: all to the pool)
    /// and custody stays exact throughout.
    function testFuzz_fill_bond_bps_paths_conserve(uint16 bps, uint256 amount, uint8 path) public {
        bps = uint16(bound(bps, 0, 5_000));
        amount = bound(amount, 1, MAX_FILL);
        path = uint8(bound(path, 0, 2));
        P00rtalEscrowBase.Params memory p = _params();
        p.fillBondBps = bps;
        escrow = deployEscrow(p);
        deal(address(token), user, amount);
        uint256 zb = (amount * bps) / 10_000;
        assertEq(escrow.fillZzecBond(amount), zb);
        bytes32 id = _open(_order(user, amount, amount));
        uint256 lpBefore = token.balanceOf(lp);
        uint256 f = _reserve(lp, id, amount);
        assertEq(lpBefore - token.balanceOf(lp), zb);
        assertEq(escrow.totalFillBonds(), zb);
        uint64 cp = _anchorFor(f);
        if (path == 0) {
            bytes32 tag = _tag(1);
            _markPaymentTrue(f, cp, 1, tag, hex"aa");
            vm.prank(lp);
            escrow.claim(f, cp, 1, tag, hex"aa");
            vm.warp(vm.getBlockTimestamp() + WINDOW);
            escrow.finalizeClaim(f);
            uint256 fee = (amount * uint256(FEE_BPS)) / 10_000;
            assertEq(escrow.zzecCredit(lp), amount - fee + zb);
        } else if (path == 1) {
            vm.prank(lp);
            escrow.claim(f, cp, 1, _tag(2), hex"aa");
            _commitClaimChallenge(watcher, f);
            vm.prank(watcher);
            escrow.challengeClaim{value: CL_CH_BOND}(f, CH_SALT);
            vm.warp(vm.getBlockTimestamp() + RESPOND + 1);
            escrow.slashClaim(f);
            assertEq(escrow.zzecCredit(watcher), zb / 2);
            assertEq(escrow.poolDue(), zb - zb / 2);
        } else {
            _closeClaims(f);
            escrow.expireFill(f);
            assertEq(escrow.poolDue(), zb);
        }
        assertEq(escrow.totalFillBonds(), 0);
        assertEq(
            token.balanceOf(address(escrow)),
            escrow.totalLocked() + escrow.totalZzecCredit() + escrow.poolDue() + escrow.totalFillBonds()
        );
        assertEq(address(escrow).balance, escrow.totalEthCredit() + escrow.burnedEth());
    }

    function testFuzz_settlement_conserves_value(uint256 amount, uint256 part, uint16 feeBps) public {
        amount = bound(amount, 2, MAX_FILL);
        part = bound(part, _minFillFor(amount), amount - 1);
        feeBps = uint16(bound(feeBps, 0, 100));
        escrow = _deployEscrow(feeBps);
        deal(address(token), user, amount);

        bytes32 id = _open(_order(user, amount, _minFillFor(amount)));
        uint256 f = _reserve(lp, id, part);
        uint64 cp = _anchorFor(f);
        vm.prank(lp);
        escrow.claim(f, cp, 1, _tag(1), DATA);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        escrow.finalizeClaim(f);
        vm.prank(user);
        escrow.cancel(id);

        // The LP's credit also holds its zZEC bond, posted from its own balance and returned.
        uint256 distributed = escrow.zzecCredit(lp) - _zb(part) + escrow.zzecCredit(user) + escrow.zzecCredit(treasury)
            + escrow.poolDue();
        assertEq(distributed, amount, "value conserved");
        assertEq(escrow.totalFillBonds(), 0);
        assertEq(token.balanceOf(address(escrow)), escrow.totalZzecCredit() + escrow.poolDue());
        assertEq(escrow.totalLocked(), 0);
    }
}
