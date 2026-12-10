// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {console2} from "forge-std/console2.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {BurnMintBase} from "./BurnMintBase.sol";
import {BurnMint} from "../src/BurnMint.sol";
import {ZZEC} from "../src/ZZEC.sol";
import {ZcashLightClient} from "../src/ZcashLightClient.sol";
import {LaneZVerifier, ISP1Verifier} from "../src/LaneZVerifier.sol";
import {IZcashProofVerifier} from "../src/interfaces/IZcashProofVerifier.sol";
import {MockZcashProofVerifier} from "./mocks/MockZcashProofVerifier.sol";
import {C8TreeRef} from "./C8TreeRef.sol";

/// SP1 stand-in that accepts every proof: isolates the adapter's and the mint's own gas.
contract NullSP1 is ISP1Verifier {
    function verifyProof(bytes32, bytes calldata, bytes calldata) external pure {}
}

/// v0.11 C-2, C-3, C-8 (SPEC-contracts-v0.11 §2.4.3): the lean batch mint, unit tests.
contract BurnMintBatchTest is BurnMintBase {
    function _three(uint256 amount) internal view returns (BurnMint.MintItem[] memory items) {
        items = new BurnMint.MintItem[](3);
        for (uint256 i; i < 3; ++i) {
            items[i] = _item(address(uint160(0xA000 + i)), amount, i + 1, _tag(keccak256(abi.encode("b3", i, amount))));
        }
    }

    // ------------------------------------------------------------------ covered and uncovered

    function test_a_covered_batch_mints_in_the_same_call() public {
        BurnMint.MintItem[] memory items = _three(0.2e8);
        bytes32 oldSlot = bm.tagSlot();
        assertEq(bm.C8_EMPTY_ROOT(), C8TreeRef.root(new uint256[](0)), "the empty root is the reference tree's");
        assertEq(oldSlot, _slot(bm.C8_EMPTY_ROOT(), 1), "the empty set: the sentinel alone");
        bytes32 nr = _nextRoot(3);
        (uint256 id, bool minted) = _batch(mallory, items); // anyone may submit; no bond
        assertEq(id, 1);
        assertTrue(minted);
        for (uint256 i; i < 3; ++i) {
            assertEq(zz.balanceOf(items[i].recipient), 0.2e8);
        }
        assertEq(bm.tagSlot(), _slot(nr, 4), "B4: the slot moves to (newRoot, size + N)");
        BurnMint.Batch memory b = bm.getBatch(id);
        assertEq(uint8(b.status), uint8(BurnMint.BatchStatus.Minted));
        assertEq(b.mintedBlock, vm.getBlockNumber());
        assertEq(b.itemsHash, keccak256(abi.encode(items)));
        assertEq(b.dayEnd, bm.dayQueue());
        assertEq(b.anchorEnd, bm.anchorQueue());
        assertEq(bm.totalBurned(), 0.6e8);
        assertEq(bm.totalMinted(), 0.6e8);
        assertEq(address(bm).balance, 0, "no bond taken");
        _supplyHolds();
    }

    function test_an_uncovered_batch_waits_and_a_stranger_finalizes_it() public {
        BurnMint.MintItem[] memory items = _three(0.5e8); // 1.5 ZEC against a 1 ZEC bucket
        (uint256 id, bool minted) = _batch(poster, items);
        assertFalse(minted);
        assertEq(uint8(bm.getBatch(id).status), uint8(BurnMint.BatchStatus.Queued));
        assertEq(bm.getBatch(id).mintedBlock, 0);
        assertEq(bm.totalQueued(), 1.5e8);
        vm.expectRevert(BurnMint.DailyCapReached.selector);
        bm.finalizeBatch(id, items);
        vm.warp(vm.getBlockTimestamp() + 12 hours);
        // The items must be the batch's own.
        BurnMint.MintItem[] memory other = _three(0.5e8);
        other[2].recipient = mallory;
        vm.expectRevert(BurnMint.BadItems.selector);
        bm.finalizeBatch(id, other);
        vm.expectRevert(BurnMint.BadItems.selector);
        bm.finalizeBatch(id, _items1(items[0]));
        vm.prank(makeAddr("stranger"));
        bm.finalizeBatch(id, items);
        assertEq(uint8(bm.getBatch(id).status), uint8(BurnMint.BatchStatus.Minted));
        assertEq(zz.balanceOf(items[2].recipient), 0.5e8);
        vm.expectRevert(BurnMint.BadStatus.selector);
        bm.finalizeBatch(id, items);
        vm.expectRevert(BurnMint.BadStatus.selector);
        bm.finalizeBatch(99, items);
        _supplyHolds();
    }

    /// The PoW queue binds a batch as it binds a single mint: the anchor's parent capacity is
    /// the floor, and the tip must cover the last item's end.
    function test_the_pow_queue_binds_a_batch() public {
        // A fresh checkpoint 10 blocks above the tip: its parent is the tip, so 10 + depth blocks
        // of PoW cover its burns (κ 25%: about 2.6 ZEC).
        uint64 cp = _advance(10);
        BurnMint.Params memory p = _params();
        assertEq(bm.dailyMintCap(), p.initialDailyMintCap);
        _raiseCap(100e8);
        uint256 room = bm.capacityAt(uint256(lc.tipHeight()) + DEPTH) - bm.capacityAt(lc.tipHeight() - 10);
        BurnMint.MintItem[] memory items = new BurnMint.MintItem[](2);
        items[0] = _itemAt(bm, alice, room / 2, 1, cp, _tag("pow0"));
        items[1] = _itemAt(bm, alice, room / 2 + 2, 2, cp, _tag("pow1"));
        (uint256 id, bool minted) = _batch(poster, items);
        assertFalse(minted, "one zat past the PoW room");
        vm.expectRevert(BurnMint.AnchorCapReached.selector);
        bm.finalizeBatch(id, items);
        _advance(1);
        bm.finalizeBatch(id, items);
        assertEq(zz.balanceOf(alice), items[0].amount + items[1].amount);
    }

    /// Items on two checkpoints: each takes its own anchor's floor, and the places equal those of
    /// the same burns accepted one by one (FIFO, monotone), so the last item's ends cover the batch.
    function test_places_follow_each_items_anchor() public {
        uint64 c1 = _tipId();
        uint64 c2 = _advance(50);
        _raiseCap(100e8);
        uint256 aq = bm.anchorQueue();
        uint256 dq = bm.dayQueue();
        uint256 d = bm.dayCapacity();
        uint256 floorD = d > bm.dailyMintCap() ? d - bm.dailyMintCap() : 0;
        uint256[2] memory floors =
            [bm.capacityAt(uint256(GENESIS)), bm.capacityAt(uint256(lc.tipHeight()) - lc.anchorBlocks(c2))];
        BurnMint.MintItem[] memory items = new BurnMint.MintItem[](4);
        items[0] = _itemAt(bm, alice, 1e8, 1, c2, _tag("m0"));
        items[1] = _itemAt(bm, alice, 2e8, 2, c1, _tag("m1"));
        items[2] = _itemAt(bm, alice, 3e8, 3, c1, _tag("m2"));
        items[3] = _itemAt(bm, alice, 4e8, 4, c2, _tag("m3"));
        uint256[4] memory which = [uint256(1), 0, 0, 1];
        for (uint256 i; i < 4; ++i) {
            uint256 f = floors[which[i]];
            aq = (f > aq ? f : aq) + items[i].amount;
            dq = (floorD > dq ? floorD : dq) + items[i].amount;
        }
        (uint256 id,) = _batch(poster, items);
        assertEq(bm.anchorQueue(), aq);
        assertEq(bm.dayQueue(), dq);
        assertEq(bm.getBatch(id).anchorEnd, aq);
        assertEq(bm.getBatch(id).dayEnd, dq);
    }

    /// A Lane P single mint after a batch queues behind it in both queues.
    function test_a_single_mint_after_a_batch_queues_behind_it() public {
        (uint256 id,) = _batch(poster, _three(0.5e8));
        uint256 c = _claim(alice, 0.1e8, _tag("after"));
        _real(c);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        bm.finalizeMint(c);
        BurnMint.Mint memory m = bm.getMint(c);
        assertGt(m.dayEnd, bm.getBatch(id).dayEnd);
        assertGt(m.anchorEnd, bm.getBatch(id).anchorEnd);
    }

    // ------------------------------------------------------------------ C-8: the one tag set

    /// B5: a batch on any other set reverts StaleRoot before the verifier runs, and cheaply.
    function test_a_stale_batch_reverts_before_the_verifier() public {
        BurnMint.MintItem[] memory items = _three(0.1e8);
        bytes32 nr = _nextRoot(3);
        _proveBatch(items, nr);
        bytes4 sel = IZcashProofVerifier.verifyPayments.selector;
        bytes32[3] memory roots = [keccak256("another root"), c8Root, c8Root];
        uint64[3] memory sizes = [c8Size, c8Size + 1, c8Size - 1];
        // Over the rest of this test the verifier is never called (no successful batch follows).
        vm.expectCall(address(verifier), abi.encodeWithSelector(sel), 0);
        for (uint256 k; k < 3; ++k) {
            uint256 g = gasleft();
            vm.prank(poster);
            vm.expectRevert(BurnMint.StaleRoot.selector);
            bm.claimMints(items, sizes[k], roots[k], nr, PROOF);
            uint256 used = g - gasleft();
            assertLt(used, 40_000, "a stale batch costs under 40k");
            if (k == 0) console2.log("a stale 3-item batch, execution gas", used);
        }
        assertEq(bm.tagSlot(), _slot(c8Root, c8Size), "B4: a refused batch moves nothing");
    }

    /// Two provers on one set: the first lands, the second reverts StaleRoot and must re-prove on
    /// the new set (its own tags only; a tag the first inserted is no longer new there).
    function test_racing_batches_serialize() public {
        BurnMint.MintItem[] memory a = _three(0.1e8);
        BurnMint.MintItem[] memory b = new BurnMint.MintItem[](2);
        b[0] = _item(bob(), 0.1e8, 9, _tag("race-b0"));
        b[1] = _item(bob(), 0.1e8, 10, _tag("race-b1"));
        bytes32 rootA = keccak256("A");
        bytes32 rootB = keccak256("B");
        bytes32 r0 = c8Root;
        uint64 s0 = c8Size;
        _proveBatch(a, rootA);
        _proveBatch(b, rootB);
        vm.prank(poster);
        bm.claimMints(a, s0, r0, rootA, PROOF);
        vm.prank(mallory);
        vm.expectRevert(BurnMint.StaleRoot.selector);
        bm.claimMints(b, s0, r0, rootB, PROOF);
        // Re-proven on A's set.
        c8Root = rootA;
        c8Size = s0 + 3;
        (, bool minted) = _batch(mallory, b);
        assertTrue(minted);
        assertEq(zz.balanceOf(bob()), 0.2e8);
        // A's own proof can't land twice: its old set is gone.
        vm.prank(poster);
        vm.expectRevert(BurnMint.StaleRoot.selector);
        bm.claimMints(a, s0, r0, rootA, PROOF);
    }

    function bob() internal returns (address) {
        return makeAddr("bob");
    }

    /// A proof for another step (another new root, or the same tags from another set) fails.
    function test_the_proof_binds_the_step() public {
        BurnMint.MintItem[] memory items = _three(0.1e8);
        bytes32 nr = _nextRoot(3);
        _proveBatch(items, nr);
        vm.startPrank(poster);
        vm.expectRevert(BurnMint.InvalidProof.selector);
        bm.claimMints(items, c8Size, c8Root, keccak256("a lie"), PROOF);
        // Reordered items: other statements, other tag order.
        BurnMint.MintItem[] memory swapped = _three(0.1e8);
        (swapped[0], swapped[1]) = (items[1], items[0]);
        vm.expectRevert(BurnMint.InvalidProof.selector);
        bm.claimMints(swapped, c8Size, c8Root, nr, PROOF);
        vm.expectRevert(BurnMint.InvalidProof.selector);
        bm.claimMints(items, c8Size, c8Root, nr, ""); // the mock wants a proof
        vm.stopPrank();
        assertEq(bm.tagSlot(), _slot(c8Root, c8Size), "nothing moved");
        assertEq(bm.nextBatchId(), 1);
    }

    /// Where Lane P stays (test chains), the batch also checks and marks the per-tag map, so a
    /// tag mints once across both paths (B3).
    function test_lane_p_and_batches_share_one_tag_set() public {
        // A Lane P mint first: a batch with its tag is refused before the verifier.
        bytes32 t1 = _tag("shared-1");
        uint256 c = _claim(alice, 0.1e8, t1);
        _real(c);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        bm.finalizeMint(c);
        BurnMint.MintItem[] memory items = _items1(_item(alice, 0.1e8, 7, t1));
        _proveBatch(items, _nextRoot(1));
        vm.prank(poster);
        vm.expectRevert(BurnMint.PaymentTagUsed.selector);
        bm.claimMints(items, c8Size, c8Root, _nextRoot(1), PROOF);
        // A batch mint first: a later Lane P claim is refused, and one already pending is voided.
        bytes32 t2 = _tag("shared-2");
        bytes32 t3 = _tag("shared-3");
        uint256 pend = _claim(alice, 0.1e8, t3); // honest, unproven, pending
        _real(pend);
        uint256 pendProven = _claim(poster, _tipId(), 1, alice, 0.1e8, 8, t3); // another claim, proven
        _real(pendProven);
        _challenge(pendProven);
        vm.prank(poster);
        bm.respondMint(pendProven, PROOF);
        BurnMint.MintItem[] memory two = new BurnMint.MintItem[](2);
        two[0] = _item(alice, 0.1e8, 11, t2);
        two[1] = _item(alice, 0.1e8, 12, t3);
        (uint256 bid,) = _batch(poster, two);
        assertEq(bm.mintOfTag(t2), bm.BATCH_TAG() | bid);
        uint64 cpNow = _tipId(); // read before the prank: expectRevert takes the next call
        vm.prank(poster);
        vm.expectRevert(BurnMint.PaymentTagUsed.selector);
        bm.claimMint{value: BOND}(cpNow, 1, alice, 0.1e8, 13, t2, PROOF);
        uint256 burned = bm.burnedEth();
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        assertFalse(bm.finalizeMint(pend));
        assertEq(uint8(_status(pend)), uint8(BurnMint.Status.Voided));
        assertEq(bm.burnedEth(), burned + BOND, "unproven: no claim record to compare, the bond is burned");
        uint256 credit = bm.ethCredit(poster);
        assertFalse(bm.finalizeMint(pendProven));
        assertEq(uint8(_status(pendProven)), uint8(BurnMint.Status.Voided));
        assertEq(bm.ethCredit(poster), credit + BOND, "proven: the bond comes back");
        assertEq(zz.balanceOf(alice), 0.3e8, "t1 by Lane P, t2 and t3 by the batch: each once");
        _supplyHolds();
    }

    // ------------------------------------------------------------------ inputs and C-3

    function test_batch_input_checks() public {
        uint64 cp = _tipId();
        BurnMint.MintItem memory ok = _item(alice, 1, 1, _tag("in"));
        vm.startPrank(poster);
        vm.expectRevert(BurnMint.BadBatch.selector);
        bm.claimMints(new BurnMint.MintItem[](0), c8Size, c8Root, keccak256("x"), PROOF);
        vm.expectRevert(BurnMint.BadBatch.selector);
        bm.claimMints(new BurnMint.MintItem[](257), c8Size, c8Root, keccak256("x"), PROOF);
        BurnMint.MintItem memory it = _copy(ok); // a copy: memory structs alias
        it.paymentTag = 0;
        _expectItem(it, BurnMint.BadPaymentTag.selector);
        it = _copy(ok);
        it.paymentTag = bytes32(PALLAS_P);
        _expectItem(it, BurnMint.BadPaymentTag.selector);
        it = _copy(ok);
        it.amount = 0;
        _expectItem(it, BurnMint.BadAmount.selector);
        it = _copy(ok);
        it.amount = MAX_MINT + 1;
        _expectItem(it, BurnMint.BadAmount.selector);
        address[3] memory bad = [address(0), address(bm), address(zz)];
        for (uint256 k; k < 3; ++k) {
            it = _copy(ok);
            it.recipient = bad[k];
            _expectItem(it, BurnMint.BadRecipient.selector);
        }
        it = _copy(ok);
        it.ironwoodRoot = keccak256("not the checkpoint's root");
        _expectItem(it, BurnMint.BadItems.selector);
        it = _copy(ok);
        it.leafIndex = 1;
        _expectItem(it, BurnMint.BadItems.selector);
        it = _copy(ok);
        it.checkpointId = cp + 1; // not posted: not final
        _expectItem(it, ZcashLightClient.NotFinal.selector);
        vm.expectRevert(BurnMint.InvalidProof.selector); // never proven
        bm.claimMints(_items1(ok), c8Size, c8Root, keccak256("x"), PROOF);
        vm.stopPrank();
        // A pending checkpoint is not final either.
        uint64 pending = _post(tipH + 5);
        it = _copy(ok);
        it.checkpointId = pending;
        vm.prank(poster);
        vm.expectRevert(ZcashLightClient.NotFinal.selector);
        bm.claimMints(_items1(it), c8Size, c8Root, keccak256("x"), PROOF);
    }

    function _copy(BurnMint.MintItem memory a) internal pure returns (BurnMint.MintItem memory b) {
        b = BurnMint.MintItem(a.recipient, a.amount, a.nonce, a.checkpointId, a.ironwoodRoot, a.leafIndex, a.paymentTag);
    }

    function _expectItem(BurnMint.MintItem memory it, bytes4 err) internal {
        BurnMint.MintItem[] memory items = new BurnMint.MintItem[](2);
        items[0] = _item(alice, 1, 99, _tag("first-ok"));
        items[1] = it;
        vm.expectRevert(err);
        bm.claimMints(items, c8Size, c8Root, keccak256("x"), PROOF);
    }

    /// The anchor must hold a confirmed burn: `CONF` blocks above the deployment tip.
    function test_a_batch_anchor_too_shallow() public {
        _deploy(_params());
        uint64 cp = _advance(CONF - 1);
        BurnMint.MintItem[] memory items = _items1(_itemAt(bm, alice, 1, 1, cp, _tag("sh")));
        vm.prank(poster);
        vm.expectRevert(BurnMint.TooEarly.selector);
        bm.claimMints(items, c8Size, c8Root, keccak256("x"), PROOF);
        cp = _advance(1);
        _batch(poster, _items1(_itemAt(bm, alice, 1, 1, cp, _tag("sh"))));
    }

    /// v0.11: single claims are Lane P only; a Lane Z mint is a batch (C-8's one path).
    function test_single_lane_z_claims_are_refused() public {
        uint64 cpNow = _tipId();
        vm.prank(poster);
        vm.expectRevert(BurnMint.LaneNotAllowed.selector);
        bm.claimMint{value: BOND}(cpNow, 2, alice, 1, 1, _tag("z"), PROOF);
        // And a Lane P-only deployment takes no batch.
        BurnMint.Params memory p = _params();
        p.allowedLanes = 2;
        _deploy(p);
        _advance(100);
        BurnMint.MintItem[] memory items = _items1(_item(alice, 1, 1, _tag("p-only")));
        vm.prank(poster);
        vm.expectRevert(BurnMint.BadBatch.selector);
        bm.claimMints(items, c8Size, c8Root, keccak256("x"), PROOF);
    }

    /// C-3: a Lane Z-only deployment takes `confirmations == depth`; with Lane P, at least depth.
    function test_c3_lane_z_only_confirmations_equal_depth() public {
        BurnMint.Params memory p = _params();
        p.allowedLanes = 4;
        uint32[3] memory bad = [DEPTH - 1, DEPTH + 1, CONF];
        for (uint256 k; k < 3; ++k) {
            p.confirmations = bad[k];
            _expectBadDeploy(p);
        }
        p.confirmations = DEPTH;
        _deploy(p);
        assertEq(bm.confirmations(), DEPTH);
        // Inclusion at a final checkpoint is then the whole promise: a batch on the deployment
        // tip's next final checkpoint `DEPTH` above mints.
        uint64 cp = _advance(DEPTH);
        (, bool minted) = _batch(poster, _items1(_itemAt(bm, alice, 1e7, 1, cp, _tag("c3"))));
        assertTrue(minted);
        p = _params(); // Lane P + Z: CONF > DEPTH stays allowed (the Lane P statement proves heights)
        _deploy(p);
        assertEq(bm.confirmations(), CONF);
    }

    function _expectBadDeploy(BurnMint.Params memory p) internal {
        uint256 n = vm.getNonce(address(this));
        ZZEC t = new ZZEC(computeCreateAddress(address(this), n + 2));
        ZcashLightClient.Params memory lp = _lcParams();
        lp.zZEC = IERC20(address(t));
        ZcashLightClient l = new ZcashLightClient(lp, GENESIS, keccak256("g"), keccak256("r"));
        p.zZEC = t;
        p.lightClient = l;
        p.verifier = verifier;
        vm.expectRevert(BurnMint.BadParams.selector);
        new BurnMint(p);
    }

    // ------------------------------------------------------------------ helpers

    function _raiseCap(uint256 cap) internal {
        uint256 cur = bm.dailyMintCap();
        while (cur < cap) {
            uint256 next = cur * 10 > cap ? cap : cur * 10;
            vm.prank(governance);
            bm.queueDailyMintCap(next);
            vm.warp(vm.getBlockTimestamp() + DELAY);
            bm.executeDailyMintCap();
            cur = next;
        }
        // Keep the checkpoint tip usable after the warps.
    }
}

/// Gas of the lean path, with the real Lane Z adapter over an SP1 that accepts everything: the
/// mint's and the adapter's own gas, without the Groth16 verify (274,160 gas, MODEL-proof-batching
/// §1.2, [S]). Recorded in the spec (v0.11.1).
contract BurnMintBatchGas is BurnMintBase {
    LaneZVerifier internal z;

    function setUp() public override {
        vm.warp(1_800_000_000);
        MockZcashProofVerifier inner = new MockZcashProofVerifier();
        z = new LaneZVerifier(new NullSP1(), keccak256("vkey"), inner);
        verifier = inner;
        uint256 n = vm.getNonce(address(this));
        zz = new ZZEC(computeCreateAddress(address(this), n + 2));
        ZcashLightClient.Params memory lp = _lcParams();
        lp.verifier = z;
        lc = new ZcashLightClient(lp, GENESIS, keccak256("genesis"), keccak256("root-genesis"));
        tipH = GENESIS;
        BurnMint.Params memory p = _params();
        p.zZEC = zz;
        p.lightClient = lc;
        p.verifier = z;
        p.allowedLanes = 4; // mainnet's: Lane Z only
        p.confirmations = DEPTH;
        p.initialDailyMintCap = DAY_MAX;
        bm = new BurnMint(p);
        c8Root = bm.C8_EMPTY_ROOT();
        c8Size = 1;
        vm.deal(cpPoster, 100 ether);
        _advance(100);
    }

    function _run(uint256 n, bool fresh) internal returns (uint256 perItem, uint256 total) {
        BurnMint.MintItem[] memory items = new BurnMint.MintItem[](n);
        for (uint256 i; i < n; ++i) {
            address r = fresh ? address(uint160(uint256(keccak256(abi.encode("fresh", n, i))))) : alice;
            items[i] = _item(r, 1_000 + i, i, _tag(keccak256(abi.encode("gas", n, i, fresh))));
        }
        bytes32 nr = keccak256(abi.encode("gas-root", n, fresh));
        bytes memory data = abi.encodeCall(BurnMint.claimMints, (items, c8Size, c8Root, nr, new bytes(260)));
        _coolAll();
        uint256 g = gasleft();
        (bool ok, bytes memory ret) = address(bm).call(data);
        // A transaction's `to` is warm from the start: take back the cold account access.
        uint256 exec = g - gasleft() - 2_600;
        assertTrue(ok);
        (, bool minted) = abi.decode(ret, (uint256, bool));
        assertTrue(minted);
        c8Root = nr;
        c8Size += uint64(n);
        // The transaction: 21,000 + calldata (EIP-2028, a 260 B Groth16 proof) + execution +
        // the Groth16 verify (274,160 [S], the model's; NullSP1 here).
        uint256 cd;
        for (uint256 i; i < data.length; ++i) {
            cd += data[i] == 0 ? 4 : 16;
        }
        total = 21_000 + cd + exec + 274_160;
        perItem = total / n;
        console2.log("  execution, calldata", exec, cd);
    }

    /// Every slot and account the call touches cold, as in a transaction of its own (one test is
    /// one transaction, so earlier calls would warm them).
    function _coolAll() internal {
        vm.cool(address(bm));
        vm.cool(address(zz));
        vm.cool(address(lc));
        vm.cool(address(z));
        vm.cool(address(z.sp1()));
    }

    function test_gas_lean_batch_by_size() public {
        deal(address(zz), alice, 1); // an existing balance for the warm-recipient rows
        // The deployment's first batch also writes its counters from zero (about 100k once):
        // measured apart, so the rows below are a running mint's.
        console2.log("first batch of the deployment (N 1, existing recipient)");
        _run(1, false);
        uint256[5] memory ns = [uint256(1), 16, 64, 128, 256];
        for (uint256 k; k < ns.length; ++k) {
            console2.log("N", ns[k]);
            (uint256 pf, uint256 tf) = _run(ns[k], true);
            console2.log("  fresh recipients: tx total, per item", tf, pf);
            (uint256 pw, uint256 tw) = _run(ns[k], false);
            console2.log("  one existing recipient: tx total, per item", tw, pw);
        }
    }

    function test_gas_finalize_batch() public {
        BurnMint.Params memory p = _params();
        assertGt(p.maxDailyMintCap, 0);
        BurnMint.MintItem[] memory items = new BurnMint.MintItem[](64);
        for (uint256 i; i < 64; ++i) {
            items[i] = _item(address(uint160(0xF000 + i)), 1e8, i, _tag(keccak256(abi.encode("fin", i))));
        }
        bytes32 nr = keccak256("fin-root");
        (uint256 id, bool minted) = bm.claimMints(items, c8Size, c8Root, nr, hex"01");
        assertFalse(minted); // 64 ZEC against the PoW room of one checkpoint
        _advance(400);
        _coolAll();
        uint256 g = gasleft();
        bm.finalizeBatch(id, items);
        console2.log("finalizeBatch, N 64: execution gas (cold, without the 2,600 of `to`)", g - gasleft() - 2_600);
    }
}
