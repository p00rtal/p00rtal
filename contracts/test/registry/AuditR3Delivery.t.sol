// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {MintDelivery} from "../../src/registry/MintDelivery.sol";
import {IBurnMintView} from "../../src/registry/interfaces/IBurnMintView.sol";
import {DeliveryBase} from "./DeliveryBase.sol";
import {MockSuccessorBurnMint} from "./LaneMocks.sol";

/// Regression tests for the AI pre-audit of 2026-12-07 (AUDIT-ethskills-r3-2026-12-07), R-2 L-1
/// (the reviewer's `PocDeliveryGrief.t.sol`, its grief now failing) and F-1's batch path.
contract AuditR3DeliveryTest is DeliveryBase {
    address internal batcher = makeAddr("batcher");

    function setUp() public {
        _deployDelivery();
    }

    /// L-1: a griefer delivers one item of a 20-item batch first; the batch still delivers the
    /// other 19 (the done item skipped, no fee, no leaf), and a batch of done items alone reverts.
    function test_L1_frontrun_item_is_skipped_not_reverting_the_batch() public {
        uint256 n = 20;
        uint256[] memory ids = new uint256[](n);
        MintDelivery.Opening[] memory os = new MintDelivery.Opening[](n);
        for (uint256 k; k < n; ++k) {
            os[k] = _op(DA, makeAddr(string(abi.encode("r", k))), address(0), bytes32(k));
            ids[k] = _mintFor(os[k], 5_000_000);
        }
        address griefer = makeAddr("griefer");
        md.deliverMints(DA, _one(ids[n - 1]), _oneOp(os[n - 1]), griefer);
        assertEq(zzec.balanceOf(griefer), DFEE);
        uint64 seq0 = l1.seq();
        uint256 locked0 = l1.burnedOut(DA);
        uint256 g = gasleft();
        md.deliverMints(DA, ids, os, batcher);
        emit log_named_uint("gas, 20-item call with 1 item skipped", g - gasleft());
        assertEq(zzec.balanceOf(batcher), 19 * uint256(DFEE), "fees for the 19 delivered");
        assertEq(l1.burnedOut(DA) - locked0, 19 * (5_000_000 - uint256(DFEE)));
        assertEq(l1.seq(), seq0 + 19, "19 leaves");
        assertEq(zzec.balanceOf(address(md)), 0);
        vm.expectRevert(MintDelivery.Done.selector);
        md.deliverMints(DA, ids, os, batcher);
    }

    function test_L1_batch_items_skip_too() public {
        IBurnMintView.MintItem[] memory items = new IBurnMintView.MintItem[](3);
        MintDelivery.Opening[] memory os = new MintDelivery.Opening[](3);
        uint256[] memory idx = new uint256[](3);
        for (uint256 k; k < 3; ++k) {
            os[k] = _op(DA, makeAddr(string(abi.encode("b", k))), address(0), bytes32(k));
            items[k].recipient = address(md);
            items[k].amount = 4_000_000;
            items[k].nonce = md.nonceOf(os[k]);
            idx[k] = k;
        }
        uint256 b = bm.mintBatch(items);
        uint256[] memory one = new uint256[](1);
        one[0] = 1;
        MintDelivery.Opening[] memory o1 = new MintDelivery.Opening[](1);
        o1[0] = os[1];
        md.deliverBatch(DA, b, items, one, o1, makeAddr("griefer"));
        md.deliverBatch(DA, b, items, idx, os, batcher);
        assertEq(zzec.balanceOf(batcher), 2 * uint256(DFEE));
        assertTrue(md.batchItemDone(b, 0) && md.batchItemDone(b, 2));
        vm.expectRevert(MintDelivery.Done.selector);
        md.deliverBatch(DA, b, items, idx, os, batcher);
    }

    /// F-1, batches: credited items vote and claim in the successor's zZEC; an item voided by a
    /// retirement (no credit behind it) is refused, so it never takes others' credit.
    function test_F1_credited_batch_items_and_voided_ones() public {
        bm.takeSnapshot();
        vm.roll(vm.getBlockNumber() + 1);
        address p0 = makeAddr("p0");
        address p1 = makeAddr("p1");
        IBurnMintView.MintItem[] memory items = new IBurnMintView.MintItem[](2);
        MintDelivery.Opening memory o0 = _op(DA, makeAddr("r0"), p0, "c0");
        MintDelivery.Opening memory o1 = _op(DA, makeAddr("r1"), p1, "c1");
        (items[0].recipient, items[0].amount, items[0].nonce, items[0].checkpointId) = (address(md), 6e6, md.nonceOf(o0), 1);
        (items[1].recipient, items[1].amount, items[1].nonce, items[1].checkpointId) = (address(md), 9e6, md.nonceOf(o1), 2);
        bm.setUnusable(2); // the retirement voids item 1 (anchor above lastGood)
        uint256 b = bm.creditBatch(items);
        assertEq(bm.successorCredit(address(md)), 6e6);

        MockSuccessorBurnMint s = new MockSuccessorBurnMint(address(bm));
        vm.prank(p1);
        vm.expectRevert(MintDelivery.NotMinted.selector);
        md.voteBatchItem(b, items, 1, o1, address(s));
        vm.prank(p0);
        md.voteBatchItem(b, items, 0, o0, address(s));
        vm.warp(block.timestamp + md.MOVE_DELAY());
        md.moveCredit(address(s));
        vm.prank(p0);
        md.claimCreditBatchItem(b, items, 0, o0);
        assertEq(s.token().balanceOf(p0), 6e6);
        vm.prank(p1);
        vm.expectRevert(MintDelivery.NotMinted.selector);
        md.claimCreditBatchItem(b, items, 1, o1);

        // A credit that arrives after the move goes to the same successor on the next claim.
        MintDelivery.Opening memory o2 = _op(DA, makeAddr("r2"), p1, "c2");
        uint256 id = bm.creditOne(address(md), 2e6, md.nonceOf(o2));
        vm.prank(p1);
        md.claimCreditMint(id, o2);
        assertEq(s.token().balanceOf(p1), 2e6);
        assertEq(s.token().balanceOf(address(md)), 0);
    }
}
