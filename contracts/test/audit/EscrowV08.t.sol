// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {V07Test} from "../V07.t.sol";
import {P00rtalEscrow} from "../../src/P00rtalEscrow.sol";
import {P00rtalEscrowBase} from "../../src/P00rtalEscrowBase.sol";
import {P00rtalEscrowExt} from "../../src/P00rtalEscrowExt.sol";
import {P00rtalEscrowExt2} from "../../src/P00rtalEscrowExt2.sol";
import {ZcashLightClient} from "../../src/ZcashLightClient.sol";
import {IntentDigests} from "../IntentDigests.sol";

/// Audit v0.07 L-2 / L-6 / I-6 / I-8 / I-10, as regressions for v0.08.
contract EscrowV08Test is V07Test {
    /// L-2 (r5): the extension is deployed a transaction (here: a day) before the core, so its own
    /// `_capStart` is earlier. It now reads the core's, so Ext-routed intent-fee shares land in
    /// the core's treasury epoch, and `treasuryEpoch()` agrees with `capStart()`.
    function test_L2_capStart_one_epoch_grid() public {
        P00rtalEscrowBase.Params memory p = _escParams(FEE_BPS, 7, PREMIUM_SHARE_BPS);
        P00rtalEscrowExt ext = new P00rtalEscrowExt(p);
        vm.warp(vm.getBlockTimestamp() + 1 days);
        escrow = new P00rtalEscrow(p, address(ext));
        uint256 start = escrow.capStart();
        assertEq(start, vm.getBlockTimestamp());
        // The last second of the core's first epoch: the Ext's own clock would already be in epoch 1.
        vm.warp(start + escrow.TREASURY_CAP_EPOCH() - 1);
        assertEq(_x2().treasuryEpoch(), 0, "the extension uses the core's epoch grid");

        // An Ext-routed share (a withdraw intent's fee) counts in the core's epoch 0.
        deal(address(token), ben, 10e8);
        bytes32 id = _open(_order(ben, 2e8, 1e8));
        vm.prank(ben);
        escrow.cancel(id); // a 2 ZEC credit to withdraw
        P00rtalEscrowBase.WithdrawIntent memory w = P00rtalEscrowBase.WithdrawIntent({owner: ben, to: bob, amount: 2e8});
        P00rtalEscrowBase.Intent memory i = _intent(1e8, 5);
        bytes memory sig = _sign(benKey, IntentDigests.withdraw(escrow, w, i));
        vm.prank(relayer);
        _x().withdrawZzecWithSig(w, i, 1e8, sig);
        uint256 share = (uint256(1e8) * PREMIUM_SHARE_BPS) / 10_000;
        assertEq(escrow.treasuryTaken(0), share / 2, "the treasury half of the share, in the core's epoch 0");
        assertEq(escrow.treasuryTaken(1), 0);
    }

    /// L-6: a claim's answer earns the challenger's bond only for a responder that committed in an
    /// earlier block; a copied answer pays the claim's poster.
    function test_L6_claim_answer_bound_to_commitment() public {
        uint256 f = _reserve(lp, _open(_order(user, 10e8, 1e8)), 2e8);
        uint64 cp = _anchorFor(f);
        bytes32 tag = _ftag("l6");
        _markPaymentTrue(f, cp, 1, tag, DATA);
        vm.prank(lp);
        escrow.claim(f, cp, 1, tag, DATA);
        _challenge(f);
        address copier = makeAddr("copier");
        vm.prank(copier);
        _x2().commitResponse(keccak256(abi.encode(f, copier, keccak256(hex"01")))); // same block: void
        vm.prank(copier);
        escrow.respondClaim(f, hex"01");
        assertEq(escrow.ethCredit(copier), 0, "the copier earns nothing");
        assertEq(escrow.ethCredit(lp), CL_CH_BOND, "the poster gets the challenger's bond");
    }

    /// L-6: a commitment keeps its first block (a later write can't push it back).
    function test_L6_commitment_keeps_first_block() public {
        bytes32 c = keccak256("c");
        _x2().commitResponse(c);
        uint256 at = escrow.responseCommit(c);
        vm.roll(block.number + 5);
        _x2().commitResponse(c);
        assertEq(escrow.responseCommit(c), at);
        P00rtalEscrowExt ext = P00rtalEscrowExt(escrow.extension());
        vm.expectRevert(P00rtalEscrowBase.NotDelegated.selector);
        P00rtalEscrowExt2(address(ext)).commitResponse(c);
    }

    /// I-6: a zZEC withdrawal to 0 or to the escrow itself (which would strand it) is refused.
    function test_I6_withdraw_to_self_or_zero_refused() public {
        bytes32 id = _open(_order(user, 2e8, 1e8));
        vm.startPrank(user);
        escrow.cancel(id);
        vm.expectRevert(P00rtalEscrowBase.ZeroAddress.selector);
        escrow.withdrawZzec(address(0));
        vm.expectRevert(P00rtalEscrowBase.ZeroAddress.selector);
        escrow.withdrawZzec(address(escrow));
        escrow.withdrawZzec(user);
        vm.stopPrank();
        vm.expectRevert(ZcashLightClient.ZeroAddress.selector);
        lc.withdrawZzec(address(lc));
    }

    /// I-8 and I-10: the challenge bond's gas multiplier is bounded, and a payment must be at least
    /// as deep under its anchor as the light client's depth.
    function test_I8_I10_constructor_bounds() public {
        P00rtalEscrowBase.Params memory p = _escParams(FEE_BPS, 7, PREMIUM_SHARE_BPS);
        p.challengerBondGas = 10_000_001;
        _expectBadParams(p);
        p.challengerBondGas = 10_000_000;
        p.confirmations = DEPTH - 1;
        _expectBadParams(p);
        p.confirmations = DEPTH;
        address x = address(new P00rtalEscrowExt(p));
        new P00rtalEscrow(p, x);
    }

    /// I-9: the EIP-712 domain version is the contracts' version (v0.11's type freeze: "0.0.11").
    function test_I9_domain_version() public view {
        (, string memory name, string memory version,,,,) = _x().eip712Domain();
        assertEq(name, "p00rtal-escrow");
        assertEq(version, "0.0.11");
    }
}
