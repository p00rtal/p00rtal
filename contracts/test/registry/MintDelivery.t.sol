// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {R3Lib} from "../../src/registry/R3Lib.sol";
import {ZZecRegistryL1} from "../../src/registry/ZZecRegistryL1.sol";
import {ZZecRegistryL2} from "../../src/registry/ZZecRegistryL2.sol";
import {MintDelivery} from "../../src/registry/MintDelivery.sol";
import {IBurnMintView} from "../../src/registry/interfaces/IBurnMintView.sol";
import {DeliveryBase} from "./DeliveryBase.sol";
import {MockBurnMint} from "./LaneMocks.sol";

/// Gate L-32 (DESIGN-l1-mirror §5), with Q2 (A+ delivers through the registry): the opening
/// checks, the bitmap, single and batch items, both fallbacks, the snapshot edge, and the 1:1
/// accounting I1–I4 end to end through the registry to the L2.
contract MintDeliveryTest is DeliveryBase {
    address internal carol = makeAddr("carol"); // the L2 recipient
    address internal dave = makeAddr("dave"); // the L1 fallback
    address internal batcher = makeAddr("batcher");
    address internal pusher = makeAddr("pusher");

    function setUp() public {
        _deployDelivery();
    }

    function test_constructor_refusals() public {
        vm.chainId(DA);
        vm.expectRevert(MintDelivery.WrongChain.selector);
        new MintDelivery(IBurnMintView(address(bm)), l1);
        vm.chainId(L1);
        vm.expectRevert(MintDelivery.BadParams.selector);
        new MintDelivery(IBurnMintView(makeAddr("no code")), l1);
        MockBurnMint other = new MockBurnMint(); // another token than the registry's
        vm.expectRevert(MintDelivery.BadParams.selector);
        new MintDelivery(IBurnMintView(address(other)), l1);
        assertEq(address(md.zZEC()), address(zzec));
    }

    /// A copy (a memory struct assignment aliases).
    function _cp(MintDelivery.Opening memory o) internal pure returns (MintDelivery.Opening memory) {
        return MintDelivery.Opening(o.l2ChainId, o.l2Recipient, o.fee, o.relayFee, o.deadline, o.l1Fallback, o.salt);
    }

    function test_size_keeps_the_eip170_margin() public view {
        assertLe(address(md).code.length, 24_576 - 1_024, "MintDelivery");
    }

    function test_nonce_binds_every_field() public view {
        MintDelivery.Opening memory o = _op(DA, carol, dave, "s");
        uint256 n = md.nonceOf(o);
        MintDelivery.Opening memory p = _cp(o);
        p.l2ChainId = DB;
        assertTrue(md.nonceOf(p) != n);
        p = _op(DA, dave, dave, "s");
        assertTrue(md.nonceOf(p) != n);
        p = _cp(o);
        p.fee += 1;
        assertTrue(md.nonceOf(p) != n);
        p = _cp(o);
        p.relayFee += 1;
        assertTrue(md.nonceOf(p) != n);
        p = _cp(o);
        p.deadline += 1;
        assertTrue(md.nonceOf(p) != n);
        p = _cp(o);
        p.l1Fallback = carol;
        assertTrue(md.nonceOf(p) != n);
        p = _cp(o);
        p.salt = "t";
        assertTrue(md.nonceOf(p) != n);
        // The burn's memo binds the nonce to this chain, BurnMint, MintDelivery and the amount.
        assertTrue(bm.mintBinding(address(md), 2e6, n) != bm.mintBinding(address(md), 2e6 + 1, n));
    }

    /// One burn delivered to an L2: the batcher earns `fee` on L1, the registry locks the rest,
    /// the pusher earns `relayFee` on the L2 and the committed recipient gets the remainder.
    function test_single_end_to_end_and_supply() public {
        MintDelivery.Opening memory o = _op(DA, carol, dave, "s");
        uint256 id = _mintFor(o, 3e6);
        assertEq(zzec.balanceOf(address(md)), 3e6);
        _deliverOne(DA, id, o, 3e6, batcher); // anyone delivers; the fee goes to `feeTo`
        assertEq(zzec.balanceOf(batcher), DFEE);
        assertEq(zzec.balanceOf(address(md)), 0);
        assertEq(l1.burnedOut(DA), 3e6 - DFEE);
        assertTrue(md.mintDone(id));

        uint32 pid = _pushDeliver(DA, pusher);
        _mint(pusher, DA, pid, sentLeaves[DA][0]);
        assertEq(ta.balanceOf(carol), 3e6 - DFEE - FEE);
        assertEq(ta.balanceOf(pusher), FEE);
        // I1 and the cross-chain supply: Σ = what BurnMint minted.
        assertEq(zzec.totalSupply(), bm.totalMinted());
        assertEq(zzec.totalSupply(), zzec.balanceOf(batcher) + l1.locked());
        assertEq(l1.locked(), ta.totalSupply() + l2a.inFlightSeen());
        // It moves once.
        vm.expectRevert(MintDelivery.Done.selector);
        md.deliverMints(DA, _one(id), _oneOp(o), batcher);
    }

    function test_opening_and_item_refusals() public {
        MintDelivery.Opening memory o = _op(DA, carol, dave, "s");
        uint256 id = _mintFor(o, 3e6);
        uint256[] memory ids = _one(id);

        vm.expectRevert(MintDelivery.NotMinted.selector);
        md.deliverMints(DA, _one(99), _oneOp(o), batcher);
        uint256 elsewhere = bm.mintOne(carol, 3e6, md.nonceOf(o)); // minted to carol, not here
        vm.expectRevert(MintDelivery.NotMinted.selector);
        md.deliverMints(DA, _one(elsewhere), _oneOp(o), batcher);

        MintDelivery.Opening memory w = _cp(o);
        w.l2Recipient = batcher; // a batcher redirecting the item
        vm.expectRevert(MintDelivery.BadOpening.selector);
        md.deliverMints(DA, ids, _oneOp(w), batcher);
        w = _cp(o);
        w.fee = 1e6; // a bigger fee than committed
        vm.expectRevert(MintDelivery.BadOpening.selector);
        md.deliverMints(DA, ids, _oneOp(w), batcher);
        vm.expectRevert(MintDelivery.BadOpening.selector); // delivered to the other L2
        md.deliverMints(DB, ids, _oneOp(o), batcher);
        vm.expectRevert(MintDelivery.BadParams.selector);
        md.deliverMints(DA, ids, _oneOp(o), address(0));
        vm.expectRevert(MintDelivery.BadParams.selector);
        md.deliverMints(DA, new uint256[](0), new MintDelivery.Opening[](0), batcher);
        vm.expectRevert(MintDelivery.BadParams.selector);
        md.deliverMints(DA, ids, new MintDelivery.Opening[](2), batcher);

        MintDelivery.Opening memory big = _opening(DA, carol, 3e6, FEE, uint64(block.timestamp + 1), dave, "b");
        uint256 idBig = _mintFor(big, 3e6);
        vm.expectRevert(MintDelivery.BadOpening.selector); // fee >= amount
        md.deliverMints(DA, _one(idBig), _oneOp(big), batcher);

        md.deliverMints(DA, ids, _oneOp(o), batcher);
        assertEq(zzec.balanceOf(address(md)), 3e6, "only big is left");
    }

    function test_batch_items_and_bitmap_across_words() public {
        uint256 n = 300;
        IBurnMintView.MintItem[] memory items = new IBurnMintView.MintItem[](n);
        MintDelivery.Opening[] memory os = new MintDelivery.Opening[](n);
        for (uint256 i; i < n; ++i) {
            os[i] = _op(DA, address(uint160(0xC000 + i)), dave, bytes32(i));
            items[i] = IBurnMintView.MintItem(address(md), 2e6 + i, md.nonceOf(os[i]), 1, bytes32(0), uint16(i), bytes32(i));
        }
        items[7].recipient = carol; // one item of the batch went elsewhere
        uint256 b = bm.mintBatch(items);

        uint256[] memory idx = new uint256[](4);
        (idx[0], idx[1], idx[2], idx[3]) = (0, 255, 256, 299);
        MintDelivery.Opening[] memory sel = new MintDelivery.Opening[](4);
        uint256[] memory amts = new uint256[](4);
        for (uint256 k; k < 4; ++k) {
            sel[k] = os[idx[k]];
            amts[k] = 2e6 + idx[k];
        }
        uint64 seq0 = l1.seq();
        md.deliverBatch(DA, b, items, idx, sel, batcher);
        _recordDelivered(DA, seq0, 0, sel, amts);
        assertTrue(md.batchItemDone(b, 255) && md.batchItemDone(b, 256) && md.batchItemDone(b, 299));
        assertFalse(md.batchItemDone(b, 1));
        assertEq(zzec.balanceOf(batcher), 4 * DFEE);
        assertEq(l1.leafCountOf(DA), 4);

        vm.expectRevert(MintDelivery.Done.selector);
        md.deliverBatch(DA, b, items, _one(256), _oneOp(os[256]), batcher);
        vm.expectRevert(MintDelivery.NotMinted.selector);
        md.deliverBatch(DA, b, items, _one(7), _oneOp(os[7]), batcher);
        vm.expectRevert(MintDelivery.BadItems.selector);
        md.deliverBatch(DA, b, items, _one(300), _oneOp(os[0]), batcher);
        IBurnMintView.MintItem[] memory forged = items;
        forged[1].amount += 1;
        vm.expectRevert(MintDelivery.BadItems.selector);
        md.deliverBatch(DA, b, forged, _one(1), _oneOp(os[1]), batcher);
        forged[1].amount -= 1;
        vm.expectRevert(MintDelivery.BadOpening.selector);
        md.deliverBatch(DA, b, items, _one(1), _oneOp(os[2]), batcher);

        uint256 q = bm.queueBatch(items);
        vm.expectRevert(MintDelivery.NotMinted.selector);
        md.deliverBatch(DA, q, items, _one(1), _oneOp(os[1]), batcher);

        // The four delivered leaves mint on the L2 under one root.
        uint32 pid = _pushDeliver(DA, pusher);
        for (uint256 k; k < 4; ++k) {
            _mint(pusher, DA, pid, sentLeaves[DA][k]);
        }
        assertEq(ta.balanceOf(address(uint160(0xC000 + 299))), 2e6 + 299 - DFEE - FEE);
    }

    function test_fallback_release() public {
        MintDelivery.Opening memory o = _op(DA, carol, dave, "s");
        uint256 id = _mintFor(o, 3e6);
        vm.prank(dave);
        vm.expectRevert(MintDelivery.TooEarly.selector);
        md.releaseMint(id, o);
        vm.warp(o.deadline + 1);
        vm.prank(carol);
        vm.expectRevert(MintDelivery.NotFallback.selector);
        md.releaseMint(id, o);
        vm.prank(dave);
        md.releaseMint(id, o);
        assertEq(zzec.balanceOf(dave), 3e6, "the full amount, no fee");
        vm.expectRevert(MintDelivery.Done.selector);
        md.deliverMints(DA, _one(id), _oneOp(o), batcher);

        // No fallback: no L1 exit, delivery only (still allowed after the deadline).
        MintDelivery.Opening memory n = _op(DA, carol, address(0), "n");
        n.deadline = uint64(block.timestamp);
        uint256 id2 = _mintFor(n, 3e6);
        vm.warp(block.timestamp + 10);
        vm.prank(address(0));
        vm.expectRevert(MintDelivery.NotFallback.selector);
        md.releaseMint(id2, n);
        md.deliverMints(DA, _one(id2), _oneOp(n), batcher);
        vm.prank(dave);
        vm.expectRevert(MintDelivery.NotFallback.selector);
        md.releaseMint(id2, n);
    }

    function test_fallback_release_of_a_batch_item() public {
        MintDelivery.Opening memory o = _op(DB, carol, dave, "s");
        IBurnMintView.MintItem[] memory items = new IBurnMintView.MintItem[](2);
        items[0] = IBurnMintView.MintItem(address(md), 4e6, md.nonceOf(o), 1, bytes32(0), 0, "t0");
        items[1] = IBurnMintView.MintItem(carol, 1e6, 0, 1, bytes32(0), 1, "t1");
        uint256 b = bm.mintBatch(items);
        vm.warp(o.deadline + 1);
        vm.prank(dave);
        md.releaseBatchItem(b, items, 0, o);
        assertEq(zzec.balanceOf(dave), 4e6);
        vm.prank(dave);
        vm.expectRevert(MintDelivery.Done.selector);
        md.releaseBatchItem(b, items, 0, o);
    }

    /// An opening the registry refuses (under the minimum transfer, a relay fee under the floor,
    /// the switch's CHAIN scope) cannot be delivered; the fallback still works after the deadline.
    function test_registry_refusals_leave_the_fallback() public {
        MintDelivery.Opening memory small = _op(DA, carol, dave, "small");
        uint256 id = _mintFor(small, MIN_TRANSFER + DFEE - 1);
        vm.expectRevert(ZZecRegistryL1.BelowMinTransfer.selector);
        md.deliverMints(DA, _one(id), _oneOp(small), batcher);

        MintDelivery.Opening memory cheap = _opening(DA, carol, DFEE, FEE - 1, uint64(block.timestamp + 1 days), dave, "c");
        uint256 id2 = _mintFor(cheap, 3e6);
        vm.expectRevert(ZZecRegistryL1.FeeBelowFloor.selector);
        md.deliverMints(DA, _one(id2), _oneOp(cheap), batcher);

        MintDelivery.Opening memory ok = _op(DA, carol, dave, "ok");
        uint256 id3 = _mintFor(ok, 3e6);
        sw.setPaused(1);
        vm.expectRevert(ZZecRegistryL1.EntriesPaused.selector);
        md.deliverMints(DA, _one(id3), _oneOp(ok), batcher);
        sw.setPaused(0);
        md.deliverMints(DA, _one(id3), _oneOp(ok), batcher);

        vm.warp(block.timestamp + 2 days);
        vm.startPrank(dave);
        md.releaseMint(id, small);
        md.releaseMint(id2, cheap);
        vm.stopPrank();
        assertEq(zzec.balanceOf(dave), MIN_TRANSFER + DFEE - 1 + 3e6);
        assertEq(zzec.balanceOf(address(md)), 0);
    }

    /// The snapshot edge: an item minted before it is real zZEC but the registry no longer sends
    /// (I-R12), so it leaves by the fallback; an item `BurnMint` only credited never counts.
    function test_snapshot_edge() public {
        MintDelivery.Opening memory o = _op(DA, carol, dave, "s");
        uint256 id = _mintFor(o, 3e6);
        vm.roll(vm.getBlockNumber() + 1);
        bm.takeSnapshot();
        vm.expectRevert(ZZecRegistryL1.Snapshotted.selector);
        md.deliverMints(DA, _one(id), _oneOp(o), batcher);
        vm.roll(vm.getBlockNumber() + 1);
        MintDelivery.Opening memory late = _op(DA, carol, dave, "late");
        uint256 credited = bm.creditOne(address(md), 3e6, md.nonceOf(late));
        vm.warp(o.deadline + 1);
        vm.startPrank(dave);
        vm.expectRevert(MintDelivery.NotMinted.selector);
        md.releaseMint(credited, late);
        md.releaseMint(id, o);
        vm.stopPrank();
        assertEq(zzec.balanceOf(dave), 3e6);
    }

    /// Value split (10,000 runs): a valid opening moves exactly `amount` out of MintDelivery:
    /// `fee` to the batcher and `amount − fee` into the registry's leaf; an invalid one moves nothing.
    /// forge-config: default.fuzz.runs = 10000
    /// forge-config: r3.fuzz.runs = 10000
    function testFuzz_delivery_value_split(uint64 amount, uint64 fee, uint64 relayFee, bool toB) public {
        uint256 dest = toB ? DB : DA;
        amount = uint64(bound(amount, 1, 1e15));
        MintDelivery.Opening memory o =
            _opening(dest, carol, fee, relayFee, uint64(block.timestamp + 1 days), dave, bytes32(uint256(amount)));
        uint256 id = _mintFor(o, amount);
        uint256 locked0 = l1.burnedOut(dest);
        bool valid = fee < amount && amount - fee >= MIN_TRANSFER && relayFee >= FEE && relayFee < amount - fee;
        if (!valid) {
            vm.expectRevert();
            md.deliverMints(dest, _one(id), _oneOp(o), batcher);
            assertEq(zzec.balanceOf(address(md)), amount);
            assertFalse(md.mintDone(id));
            return;
        }
        uint64 seq0 = l1.seq();
        md.deliverMints(dest, _one(id), _oneOp(o), batcher);
        assertEq(zzec.balanceOf(address(md)), 0);
        assertEq(zzec.balanceOf(batcher), fee);
        assertEq(l1.burnedOut(dest) - locked0, amount - fee);
        assertEq(l1.seq(), seq0 + 1);
        assertEq(zzec.totalSupply(), bm.totalMinted());
        assertEq(zzec.totalSupply(), zzec.balanceOf(batcher) + l1.locked());
    }
}
