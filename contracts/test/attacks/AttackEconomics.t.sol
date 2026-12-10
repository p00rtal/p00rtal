// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {Base} from "../Base.t.sol";
import {P00rtalEscrow} from "../../src/P00rtalEscrow.sol";
import {P00rtalEscrowBase} from "../../src/P00rtalEscrowBase.sol";
import {deployEscrow} from "../../script/EscrowDeploy.sol";
import {IZcashProofVerifier} from "../../src/interfaces/IZcashProofVerifier.sol";
import {IWorkRewards} from "../../src/interfaces/IWorkRewards.sol";

/// @notice Economic claims from `tools/econ/attacks.py`, checked with exact balances against the
/// current escrow (settlement-time tag uniqueness, forfeits routed away from every party of a
/// dispute). The escrow uses the deploy defaults (script/Deploy.s.sol) with the mainnet lane
/// set (P|Z = 6): 0.02 ETH + 5% zZEC fill bonds, 0.02 ETH challenger bonds, claimGrace 7 h,
/// hPay in [tip + 154, tip + 440].
///
/// Each re-checked attack asserts the attacker's net value change is negative (or zero with
/// gas still paid): forfeited bonds are burned or pooled, never paid to the locker.
///
/// The mock verifier is a truth table, so each test says why a statement it marks true is true
/// in the real system.
contract AttackEconomicsTest is Base {
    bytes internal constant DATA = hex"c0ffee"; // a Lane P proof blob, as watchers see it
    bytes internal constant PROOF = hex"01"; // an SP1 proof

    uint256 internal constant D_FILL_BOND = 0.02 ether;
    uint16 internal constant D_FILL_BOND_BPS = 500;
    uint256 internal constant D_CH_BOND = 0.02 ether;
    uint16 internal constant D_FEE_BPS = 25;
    uint256 internal constant D_MAX_FILL = 10e8;

    address internal sybil = makeAddr("sybil"); // a second address of the locker
    address internal colluder = makeAddr("colluder");

    function setUp() public override {
        super.setUp();
        P00rtalEscrowBase.Params memory p = _escParams(D_FEE_BPS, 6, 1_500); // mainnet lanes: shielded only
        p.fillBond = D_FILL_BOND;
        p.fillBondBps = D_FILL_BOND_BPS;
        p.challengerBond = D_CH_BOND;
        p.challengeWindow = 1 hours;
        p.respondWindow = 6 hours;
        p.claimGrace = 7 hours;
        p.confirmations = 24;
        p.minPayLead = 154;
        p.maxPayWindow = 440;
        p.maxFill = D_MAX_FILL;
        p.initialFillCap = D_MAX_FILL;
        p.treasuryCapPerEpoch = 25e8;
        p.overflow = address(lc);
        escrow = deployEscrow(p);
        vm.deal(sybil, 10 ether);
        vm.deal(colluder, 10 ether);
        deal(address(token), sybil, 100e8);
    }

    function _res(address filler, bytes32 id, uint256 amount) internal returns (uint256 f) {
        f = _reserve(filler, id, amount);
    }

    function _copy(P00rtalEscrowBase.Order memory o, address locker, uint256 n)
        internal
        pure
        returns (P00rtalEscrowBase.Order memory c)
    {
        c = P00rtalEscrowBase.Order({
            direction: 1,
            locker: locker,
            taker: address(0),
            amount: o.amount,
            minFill: o.minFill,
            recvRoot: o.recvRoot, // the same receiver tree
            expiry: o.expiry,
            nonce: n,
            agent: address(0)
        });
    }

    function _fee(uint256 amount) internal pure returns (uint256) {
        return (amount * D_FEE_BPS) / 10_000;
    }

    // ------------------------------------------------------------------ 1. receiver replay

    /// Was high: `recvRootUsed` was keyed by (locker, recvRoot), so a second address of the locker
    /// could open an order with the SAME receiver tree. Fill B on that order got the same leaf (0)
    /// and the same amount as the honest fill A.
    ///
    /// Why B's statement would be true: the Lane P circuit witnesses `fill_binding` freely and only
    /// constrains it to the instance (crates/p00r-payment-circuit/src/lib.rs:15-17, 408-415). The
    /// note does not commit to it. The locker is the receiver: it decrypts the note (rseed, value,
    /// d, pk_d) and knows the salt, so it can prove the LP's note for ANY fill whose
    /// (recvRoot, leafIndex, amount) match, including B.
    ///
    /// Fixed: `recvRootUsed` is global, so the sybil's `open` reverts, and the LP's claim settles.
    /// (Theft before the fix: LP -10 ZEC and -0.02 ETH bond; locker + sybil +10 ZEC, +0.02 ETH,
    /// +0.005 ETH watcher bond, -0.025 zZEC fee.) The fresh-root variant below is closed by the memo rule.
    function test_replay_sybil_order_with_same_recvRoot_steals_lp_payment() public {
        P00rtalEscrowBase.Order memory o1 = _order(user, D_MAX_FILL, 1e8); // user = locker
        bytes32 id1 = _open(o1);
        uint256 a = _res(lp, id1, D_MAX_FILL); // honest LP, leaf 0
        bytes32 tag = _ftag(keccak256("lp-note")); // LP pays 10 ZEC to leaf 0 of recvRoot

        // The locker sees the note (trial decryption) and reacts with a sybil order on the same root.
        P00rtalEscrowBase.Order memory o2 = _copy(o1, sybil, 999);
        vm.startPrank(sybil);
        token.approve(address(escrow), o2.amount);
        vm.expectRevert(P00rtalEscrowBase.RecvRootUsed.selector);
        _x().open(o2);
        vm.stopPrank();

        uint64 cp = _anchorFor(a);
        _markPaymentTrue(a, cp, 1, tag, DATA); // the LP's own proof
        vm.prank(lp);
        escrow.claim(a, cp, 1, tag, DATA);
        vm.warp(vm.getBlockTimestamp() + 1 hours);
        escrow.finalizeClaim(a);
        vm.prank(user);
        escrow.cancel(id1);

        // Exact outcome: a fair trade.
        assertEq(escrow.paymentTagFill(tag), a);
        assertEq(escrow.zzecCredit(lp), D_MAX_FILL - _fee(D_MAX_FILL) + _zb(D_MAX_FILL), "LP gets its zZEC");
        assertEq(escrow.ethCredit(lp), D_FILL_BOND, "LP's bond back");
        assertEq(escrow.ethCredit(user), 0, "locker takes no bond");
        assertEq(escrow.zzecCredit(user), 0, "locker's zZEC went to the LP");
        assertEq(escrow.zzecCredit(sybil), 0);
        assertEq(escrow.ethCredit(sybil), 0);
        assertEq(token.balanceOf(sybil), 100e8, "the sybil never locked anything");
    }

    /// Same attack, Lane Z: the sybil's claim would have been proven up front and settled in the
    /// same block, so the LP's later claim was refused outright and the fill expired. Fixed the
    /// same way: the sybil can't open the order, and the LP's claim is accepted and settles.
    function test_replay_laneZ_settles_first_lp_cannot_even_claim() public {
        P00rtalEscrowBase.Order memory o1 = _order(user, D_MAX_FILL, 1e8);
        bytes32 id1 = _open(o1);
        uint256 a = _res(lp, id1, D_MAX_FILL);
        bytes32 tag = _ftag(keccak256("lp-note-2"));
        P00rtalEscrowBase.Order memory o2 = _copy(o1, sybil, 1000);
        vm.startPrank(sybil);
        token.approve(address(escrow), o2.amount);
        vm.expectRevert(P00rtalEscrowBase.RecvRootUsed.selector);
        _x().open(o2);
        vm.stopPrank();

        uint64 cp = _anchorFor(a);
        _markPaymentTrue(a, cp, 1, tag, DATA);
        vm.prank(lp);
        escrow.claim(a, cp, 1, tag, DATA); // no longer PaymentTagUsed
        vm.warp(vm.getBlockTimestamp() + 1 hours);
        escrow.finalizeClaim(a);
        assertEq(uint8(escrow.getFill(a).status), uint8(P00rtalEscrowBase.FillStatus.Settled));
        assertEq(escrow.zzecCredit(lp), D_MAX_FILL - _fee(D_MAX_FILL) + _zb(D_MAX_FILL));
        assertEq(escrow.ethCredit(lp), D_FILL_BOND);
    }

    /// Was KNOWN OPEN (the global recvRoot doesn't stop it): the escrow sees only the root, never
    /// the leaves. The locker builds a FRESH tree that holds the LP's leaf (g_d, pk_d, salt) at the
    /// index its sybil fill gets, so the root is new and `open` accepts it. The circuit only checks
    /// that the leaf is in `recvRoot` at `leafIndex`, and `fill_binding` is free, so the sybil's
    /// Halo2 proof verifies: watchers see a valid Lane P claim.
    ///
    /// Fixed by the memo rule (IZcashProofVerifier, crates/p00r-memo): the LP wrote
    /// `fill_memo(fillBinding(a))` into the paying output, and the dispute-path statement requires
    /// the memo of the output with `cmx` to carry the statement's own binding. B's binding is
    /// another fill's, so B's statement is false (the mock leaves it unmarked) and nobody can answer
    /// a challenge on it. The LP challenges any claim citing a tag it paid on another fill, so:
    /// the sybil is slashed (half of both bonds to the LP), the LP settles, and the sybil gets only
    /// its order's liquidity back.
    function test_replay_same_leaf_in_fresh_root_slashed_by_memo_rule() public {
        P00rtalEscrowBase.Order memory o1 = _order(user, D_MAX_FILL, 1e8);
        bytes32 id1 = _open(o1);
        uint256 a = _res(lp, id1, D_MAX_FILL);
        bytes32 tag = _ftag(keccak256("lp-note-5"));
        P00rtalEscrowBase.Order memory o2 = _copy(o1, sybil, 1001);
        o2.recvRoot = keccak256("fresh tree, LP's leaf at index 0"); // a new root, the same leaf
        vm.startPrank(sybil);
        token.approve(address(escrow), o2.amount);
        bytes32 id2 = _x().open(o2);
        vm.stopPrank();
        uint256 b = _res(sybil, id2, D_MAX_FILL);
        uint64 cp = _anchorFor(a);
        _markPaymentTrue(a, cp, 1, tag, DATA); // only the LP's statement holds under the memo rule

        // The sybil claims first, with its own (valid) Halo2 re-proof of the LP's note.
        vm.prank(sybil);
        escrow.claim(b, cp, 1, tag, hex"c0ffee02");
        vm.prank(lp);
        escrow.claim(a, cp, 1, tag, DATA); // accepted: tags are not reserved at claim time
        _commitClaimChallenge(lp, b);
        vm.prank(lp); // the LP paid this tag for fill a, so it challenges fill b
        escrow.challengeClaim{value: D_CH_BOND}(b, CH_SALT);

        vm.warp(vm.getBlockTimestamp() + 1 hours);
        escrow.finalizeClaim(a); // unchallenged: settles, and records the tag for fill a
        // No proof exists for B's statement: the memo names fill a.
        vm.prank(sybil);
        vm.expectRevert(P00rtalEscrowBase.InvalidProof.selector);
        escrow.respondClaim(b, PROOF);
        vm.warp(vm.getBlockTimestamp() + 6 hours);
        escrow.slashClaim(b);
        vm.prank(sybil);
        escrow.cancel(id2); // its liquidity back, nothing else

        assertEq(escrow.paymentTagFill(tag), a, "the LP's fill holds the tag");
        assertEq(uint8(escrow.getFill(a).status), uint8(P00rtalEscrowBase.FillStatus.Settled));
        assertEq(uint8(escrow.getFill(b).status), uint8(P00rtalEscrowBase.FillStatus.Released));
        uint256 zb = _zb(D_MAX_FILL);
        assertEq(
            escrow.zzecCredit(lp), D_MAX_FILL - _fee(D_MAX_FILL) + zb + zb / 2, "fill + own bond + half the sybil's"
        );
        assertEq(
            escrow.ethCredit(lp),
            D_FILL_BOND + D_FILL_BOND / 2 + D_CH_BOND,
            "own bond + half the sybil's + challenger bond"
        );
        assertEq(escrow.burnedEth(), D_FILL_BOND / 2);
        assertEq(escrow.ethCredit(sybil), 0, "the sybil lost its ETH bond");
        assertEq(escrow.zzecCredit(sybil), D_MAX_FILL, "only its own order's zZEC back");
        assertEq(token.balanceOf(sybil), 100e8 - D_MAX_FILL - zb, "and its zZEC bond is gone");
        assertEq(escrow.zzecCredit(user), 0, "the honest locker's zZEC went to the LP");
        assertEq(escrow.ethCredit(user), 0);
        assertEq(escrow.ethCredit(treasury), 0);
    }

    /// The same replay on Lane Z (proven up front): the SP1 payment guest checks the memo rule,
    /// so no proof exists for the sybil's statement and its claim reverts. The LP settles.
    function test_replay_same_leaf_in_fresh_root_laneZ_has_no_proof() public {
        P00rtalEscrowBase.Order memory o1 = _order(user, D_MAX_FILL, 1e8);
        bytes32 id1 = _open(o1);
        uint256 a = _res(lp, id1, D_MAX_FILL);
        bytes32 tag = _ftag(keccak256("lp-note-6"));
        P00rtalEscrowBase.Order memory o2 = _copy(o1, sybil, 1002);
        o2.recvRoot = keccak256("another fresh tree, LP's leaf at index 0");
        vm.startPrank(sybil);
        token.approve(address(escrow), o2.amount);
        bytes32 id2 = _x().open(o2);
        vm.stopPrank();
        uint256 b = _res(sybil, id2, D_MAX_FILL);
        uint64 cp = _anchorFor(a);
        _markPaymentTrue(a, cp, 1, tag, DATA);

        vm.prank(sybil);
        vm.expectRevert(P00rtalEscrowBase.InvalidProof.selector);
        escrow.claim(b, cp, 2, tag, PROOF);
        vm.prank(lp);
        escrow.claim(a, cp, 1, tag, DATA);
        vm.warp(vm.getBlockTimestamp() + 1 hours);
        escrow.finalizeClaim(a);

        assertEq(escrow.paymentTagFill(tag), a);
        assertEq(escrow.zzecCredit(lp), D_MAX_FILL - _fee(D_MAX_FILL) + _zb(D_MAX_FILL));
        assertEq(escrow.ethCredit(lp), D_FILL_BOND);
        assertEq(
            uint8(escrow.getFill(b).claimStatus),
            uint8(P00rtalEscrowBase.ClaimStatus.None),
            "no claim on the sybil fill"
        );
    }

    // ------------------------------------------------------------------ 2. squatting after the fix

    /// The fix works when one watcher is online: a false squat on the locker's own order is
    /// slashed, and the honest claim settles 1h after it was posted.
    function test_locker_squat_fails_after_fix_exact_balances() public {
        bytes32 id = _open(_order(user, 11e8, 1e8));
        uint256 h = _res(lp, id, D_MAX_FILL);
        uint256 s = _res(user, id, 1e8); // the locker's own squatter fill (leaf 1)
        bytes32 tag = _ftag(keccak256("lp-note-3"));
        uint64 cp = _anchorFor(h);
        _markPaymentTrue(h, cp, 1, tag, DATA); // only the LP's statement is true

        vm.prank(user);
        escrow.claim(s, cp, 1, tag, DATA); // false: the note pays leaf 0, not leaf 1
        vm.prank(lp);
        escrow.claim(h, cp, 1, tag, DATA); // accepted: no tag reservation at claim time
        _commitClaimChallenge(watcher, s);
        vm.prank(watcher);
        escrow.challengeClaim{value: D_CH_BOND}(s, CH_SALT);
        vm.warp(vm.getBlockTimestamp() + 1 hours);
        escrow.finalizeClaim(h);
        vm.warp(vm.getBlockTimestamp() + 6 hours);
        escrow.slashClaim(s);

        assertEq(escrow.zzecCredit(lp), D_MAX_FILL - _fee(D_MAX_FILL) + _zb(D_MAX_FILL));
        assertEq(escrow.ethCredit(lp), D_FILL_BOND);
        assertEq(escrow.ethCredit(watcher), D_FILL_BOND / 2 + D_CH_BOND);
        assertEq(escrow.zzecCredit(watcher), _zb(1e8) / 2);
        assertEq(escrow.ethCredit(treasury), 0);
        assertEq(escrow.burnedEth(), D_FILL_BOND / 2);
        assertEq(escrow.ethCredit(user), 0, "locker lost its 0.02 ETH bond");
        assertEq(escrow.zzecCredit(user), 0, "and its 0.05 zZEC bond");
    }

    /// Was self-dealing: an unchallenged false squat that loses the race is voided, and its bond
    /// went to the order's locker, i.e. the squatter itself on its own order: a free try. Now the
    /// bonds are forfeited to nobody, so every try costs the squatter 0.02 ETH + 5% zZEC.
    function test_voided_squat_bonds_forfeited_not_returned_to_squatting_locker() public {
        bytes32 id = _open(_order(user, 11e8, 1e8));
        uint256 h = _res(lp, id, D_MAX_FILL);
        uint256 s = _res(user, id, 1e8);
        bytes32 tag = _ftag(keccak256("lp-note-4"));
        uint64 cp = _anchorFor(h);
        _markPaymentTrue(h, cp, 1, tag, DATA);
        vm.prank(lp);
        escrow.claim(h, cp, 1, tag, DATA);
        vm.prank(user);
        escrow.claim(s, cp, 1, tag, DATA); // posted after the LP's: can't settle first
        vm.warp(vm.getBlockTimestamp() + 1 hours);
        uint256 poolBefore = escrow.poolDue();
        escrow.finalizeClaim(h);
        uint256 feeShare = escrow.poolDue() - poolBefore;
        escrow.finalizeClaim(s); // nobody challenged: voided, bonds forfeited
        assertEq(escrow.ethCredit(user), 0, "the squatter gets nothing back");
        assertEq(escrow.zzecCredit(user), 0);
        assertEq(escrow.burnedEth(), D_FILL_BOND);
        assertEq(escrow.poolDue() - poolBefore - feeShare, _zb(1e8), "zZEC bond to the header pool");
    }

    // ------------------------------------------------------------------ 3. sponsor drain

    /// `reserveFor`: the sponsor posts both bonds. If the beneficiary colludes with the locker
    /// and never pays, the bonds used to go to the locker at expiry: 0.02 ETH per sponsored try
    /// for free. Now they are forfeited to nobody, so the colluders gain nothing and the locker
    /// pays the gas to recycle its liquidity: net-negative. (The sponsor's loss is its own risk;
    /// it prices it in with an off-chain fee.)
    function test_sponsor_drain_gains_colluding_locker_nothing() public {
        bytes32 id = _open(_order(user, D_MAX_FILL, 1e8));
        uint256 sponsorZ = token.balanceOf(worker);
        uint256 f = _reserveFor(worker, id, D_MAX_FILL, colluder);
        _checkpoint(escrow.getFill(f).hProof + 1); // closing checkpoint, finalized
        vm.warp(vm.getBlockTimestamp() + 7 hours + 1);
        uint256 userEth = user.balance;
        vm.prank(user, user);
        uint256 g = gasleft();
        escrow.expireFill(f);
        g -= gasleft();
        assertGt(g, 0, "the locker pays gas to get its liquidity back");
        assertEq(escrow.ethCredit(user) + escrow.zzecCredit(user), 0, "locker earns nothing");
        assertEq(escrow.ethCredit(colluder) + escrow.zzecCredit(colluder), 0, "beneficiary earns nothing");
        assertEq(user.balance, userEth);
        assertEq(escrow.burnedEth(), D_FILL_BOND, "the sponsor's ETH bond is burned");
        assertEq(escrow.poolDue(), _zb(D_MAX_FILL), "its zZEC bond funds the header pool");
        assertEq(sponsorZ - token.balanceOf(worker), _zb(D_MAX_FILL));
        assertEq(escrow.getOrder(id).available, D_MAX_FILL, "liquidity is back, nothing more");
    }

    /// Block stuffing: the LP pays near hPay, the locker stuffs Zcash blocks so the payment
    /// expires unmined (nExpiryHeight <= hPay), and the fill expires. The locker used to get the
    /// LP's bond, which paid for the stuffing; now it gets nothing back for it.
    function test_block_stuffing_locker_gains_nothing() public {
        bytes32 id = _open(_order(user, D_MAX_FILL, 1e8));
        uint256 f = _res(lp, id, D_MAX_FILL);
        _checkpoint(escrow.getFill(f).hProof + 1);
        vm.warp(vm.getBlockTimestamp() + 7 hours + 1);
        escrow.expireFill(f);
        vm.prank(user);
        escrow.cancel(id);
        assertEq(escrow.ethCredit(user), 0, "no bond to offset the stuffing cost");
        assertEq(escrow.zzecCredit(user), D_MAX_FILL, "the locker is made whole on its zZEC only");
        assertEq(escrow.burnedEth(), D_FILL_BOND);
    }

    /// Self-challenge refund: a filler challenging its own false claim gets only the challenger's
    /// half of its bonds back (and its challenger bond), so it loses exactly half of each.
    function test_self_challenge_refund_loses_half_of_both_bonds() public {
        bytes32 id = _open(_order(user, D_MAX_FILL, 1e8));
        uint256 ethBefore = sybil.balance;
        uint256 zBefore = token.balanceOf(sybil);
        uint256 f = _res(sybil, id, D_MAX_FILL);
        uint64 cp = _anchorFor(f);
        vm.prank(sybil);
        escrow.claim(f, cp, 1, _ftag("false"), DATA);
        // committed (v0.11: the attacker's best case; uncommitted, its half is burned too), so the seat
        // is final and forecloses honest challengers
        _commitClaimChallenge(sybil, f);
        vm.prank(sybil);
        escrow.challengeClaim{value: D_CH_BOND}(f, CH_SALT);
        vm.warp(vm.getBlockTimestamp() + 6 hours + 1);
        escrow.slashClaim(f);
        vm.startPrank(sybil);
        escrow.withdrawEth(payable(sybil));
        escrow.withdrawZzec(sybil);
        vm.stopPrank();
        assertEq(ethBefore - sybil.balance, D_FILL_BOND / 2, "net -0.01 ETH");
        assertEq(zBefore - token.balanceOf(sybil), _zb(D_MAX_FILL) - _zb(D_MAX_FILL) / 2, "net -0.25 zZEC");
        assertEq(escrow.getOrder(id).available, D_MAX_FILL);
    }

    /// A griefing challenge on an honest claim: any prover answers and takes the 0.02 ETH
    /// challenger bond; the griefer loses it all and the claim settles.
    function test_griefing_challenge_pays_the_prover() public {
        bytes32 id = _open(_order(user, D_MAX_FILL, 1e8));
        uint256 f = _res(lp, id, D_MAX_FILL);
        uint64 cp = _anchorFor(f);
        bytes32 tag = _ftag("honest");
        _markPaymentTrue(f, cp, 1, tag, DATA);
        vm.prank(lp);
        escrow.claim(f, cp, 1, tag, DATA);
        _commitClaimChallenge(colluder, f);
        vm.prank(colluder);
        escrow.challengeClaim{value: D_CH_BOND}(f, CH_SALT);
        address prover = makeAddr("prover");
        _commitClaimAnswer(prover, f, PROOF); // audit L-6
        vm.prank(prover);
        escrow.respondClaim(f, PROOF);
        escrow.finalizeClaim(f);
        assertEq(escrow.ethCredit(prover), D_CH_BOND);
        assertEq(escrow.ethCredit(colluder), 0);
        assertEq(uint8(escrow.getFill(f).status), uint8(P00rtalEscrowBase.FillStatus.Settled));
    }

    // ------------------------------------------------------------------ 4. leaf exhaustion

    /// Was: 256 reservations of a 1-zat minFill bricked the order (`nextLeaf` never goes back) and
    /// stranded the rest. Now `open` requires minFill * 256 >= amount, so 256 real fills always
    /// cover the offer, and the abandoned variant burns the griefer's bonds instead of paying
    /// the locker: 256 x (0.02 ETH + 5% of minFill) for a few hours of held liquidity.
    function test_leaf_exhaustion_cost_and_effect() public {
        address g = makeAddr("griefer");
        vm.deal(g, 10 ether);
        deal(address(token), g, 100e8);
        P00rtalEscrowBase.Order memory tiny = _order(user, 100e8, 1); // minFill = 1 zatoshi
        vm.startPrank(user);
        token.approve(address(escrow), tiny.amount);
        vm.expectRevert(P00rtalEscrowBase.BadOrder.selector);
        _x().open(tiny);
        vm.stopPrank();

        uint256 minFill = _minFillFor(100e8);
        bytes32 id = _open(_order(user, 100e8, minFill));
        uint256 gasBefore = gasleft();
        uint256 last;
        for (uint256 i; i < 256; ++i) {
            last = _reserve(g, id, minFill);
        }
        uint256 gasUsed = gasBefore - gasleft();
        emit log_named_uint("gas for 256 reservations", gasUsed);
        assertEq(escrow.getOrder(id).available, 0, "256 fills of minFill cover the whole offer");
        assertEq(g.balance, 10 ether - 256 * D_FILL_BOND);
        assertEq(100e8 - token.balanceOf(g), 256 * _zb(minFill));
        // Abandoned: every bond is forfeited to nobody; the locker gets its zZEC back.
        vm.warp(uint256(escrow.getFill(last).backstop) + 1);
        for (uint256 f = last - 255; f <= last; ++f) {
            escrow.expireFill(f);
        }
        assertEq(escrow.ethCredit(user), 0);
        assertEq(escrow.burnedEth(), 256 * D_FILL_BOND);
        assertEq(escrow.poolDue(), 256 * _zb(minFill));
        vm.prank(user);
        escrow.cancel(id);
        assertEq(escrow.zzecCredit(user), 100e8, "no zZEC stranded");
    }
}
