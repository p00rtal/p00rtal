// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {RetireBase} from "../BurnMintRetire.t.sol";
import {ZcashLightClient} from "../../src/ZcashLightClient.sol";
import {BurnMint} from "../../src/BurnMint.sol";
import {ZZEC} from "../../src/ZZEC.sol";
import {R3Lib} from "../../src/registry/R3Lib.sol";
import {ZZecRegistryL1} from "../../src/registry/ZZecRegistryL1.sol";
import {R3MockMessenger} from "../../src/registry/R3MockMessenger.sol";
import {MintDelivery} from "../../src/registry/MintDelivery.sol";
import {IBurnMintView} from "../../src/registry/interfaces/IBurnMintView.sol";

/// Regression tests for the AI pre-audit of 2026-12-07 (AUDIT-ethskills-r3-2026-12-07), R-2 F-1 to
/// F-3, against the REAL `BurnMint`, `ZcashLightClient`, `EntrySwitch` and `ZZEC`: each is the
/// reviewer's PoC (`ops/audit-r3b.lEKL`, `PocSnapshotDelivery.t.sol`) with its exploit now failing.
contract AuditR3SnapshotTest is RetireBase {
    ZZecRegistryL1 internal reg;
    MintDelivery internal md;
    address internal fb = makeAddr("l1-fallback");
    address internal l2Recipient = makeAddr("l2-recipient");
    address internal batcher = makeAddr("batcher");

    function setUp() public override {
        super.setUp();
        R3MockMessenger mm = new R3MockMessenger();
        ZZecRegistryL1.Route memory r0 = ZZecRegistryL1.Route(
            R3Lib.LOCAL_L2_A, makeAddr("regA"), makeAddr("tokA"), ZZecRegistryL1.Kind.MOCK, address(mm), 6_000, 200_000
        );
        ZZecRegistryL1.Route memory r1 = ZZecRegistryL1.Route(
            R3Lib.LOCAL_L2_B, makeAddr("regB"), makeAddr("tokB"), ZZecRegistryL1.Kind.MOCK, address(mm), 6_000, 200_000
        );
        reg = new ZZecRegistryL1(ZZecRegistryL1.Config(zz, address(0), r0, r1, 1_000_000, uint64(vm.getBlockTimestamp())));
        md = new MintDelivery(IBurnMintView(address(bm)), reg);
    }

    function _open(address fallback_, bytes32 salt) internal view returns (MintDelivery.Opening memory) {
        return MintDelivery.Opening(
            R3Lib.LOCAL_L2_A, l2Recipient, 20_000, 6_000, uint64(vm.getBlockTimestamp() + 1 days), fallback_, salt
        );
    }

    function _claimTo(MintDelivery.Opening memory o, uint256 amount, bytes32 seed) internal returns (uint256 id) {
        id = _claim(poster, _tipId(), 1, address(md), amount, md.nonceOf(o), _tag(seed));
    }

    /// A successor generation migrating from `bm`'s epoch 1 (as `BurnMintRetireTest._successor`).
    function _successor() internal returns (BurnMint s, ZZEC t) {
        BurnMint.Params memory p = _params();
        p.predecessor = bm;
        p.predecessorEpoch = 1;
        uint256 n = vm.getNonce(address(this));
        t = new ZZEC(computeCreateAddress(address(this), n + 2));
        ZcashLightClient.Params memory lp = _lcParams();
        lp.zZEC = IERC20(address(t));
        lp.burnMint = computeCreateAddress(address(this), n + 2);
        p.lightClient = new ZcashLightClient(lp, GENESIS, keccak256("genesis"), keccak256("root-genesis"));
        p.zZEC = t;
        p.verifier = verifier;
        s = new BurnMint(p);
    }

    function _one(uint256 x) internal pure returns (uint256[] memory a) {
        a = new uint256[](1);
        a[0] = x;
    }

    function _oneOp(MintDelivery.Opening memory o) internal pure returns (MintDelivery.Opening[] memory a) {
        a = new MintDelivery.Opening[](1);
        a[0] = o;
    }

    /// F-1: an A+ claim in flight at the snapshot is credited to `MintDelivery`; its payees vote the
    /// successor in, the credit moves there, and the payee takes the successor's zZEC.
    function test_F1_credit_after_snapshot_moves_to_the_successor() public {
        MintDelivery.Opening memory o = _open(fb, "inflight");
        MintDelivery.Opening memory o2 = _open(address(0), "inflight-2"); // no fallback: the recipient
        uint256 id = _claimTo(o, 3e7, "inflight");
        uint256 id2 = _claimTo(o2, 1e7, "inflight-2");
        vm.warp(vm.getBlockTimestamp() + WINDOW - 1 hours);
        _trigger(1); // MINT: the snapshot
        vm.warp(vm.getBlockTimestamp() + 2 days);
        vm.roll(vm.getBlockNumber() + 1);
        assertTrue(bm.finalizeMint(id));
        assertTrue(bm.finalizeMint(id2));
        assertEq(bm.successorCredit(address(md)), 4e7, "credited to MintDelivery");

        // Delivery and the L1 release still refuse a credited item (no zZEC arrived).
        vm.expectRevert(MintDelivery.NotMinted.selector);
        md.deliverMints(R3Lib.LOCAL_L2_A, _one(id), _oneOp(o), batcher);

        (BurnMint s, ZZEC t) = _successor();
        // Only an item's payee votes, once.
        vm.prank(mallory);
        vm.expectRevert(MintDelivery.NotFallback.selector);
        md.voteMint(id, o, address(s));
        vm.prank(fb);
        md.voteMint(id, o, address(s));
        vm.prank(fb);
        vm.expectRevert(MintDelivery.BadSuccessor.selector);
        md.voteMint(id, o, address(s));
        assertEq(md.votes(address(s)), 3e7);
        // Not before MOVE_DELAY; nor to a candidate without a majority.
        vm.expectRevert(MintDelivery.TooEarly.selector);
        md.moveCredit(address(s));
        vm.warp(vm.getBlockTimestamp() + md.MOVE_DELAY());
        vm.expectRevert(MintDelivery.NoMajority.selector);
        md.moveCredit(makeAddr("fake"));
        // 3e7 of 4e7 is a majority: anyone moves it.
        md.moveCredit(address(s));
        assertEq(md.successor(), address(s));
        assertEq(bm.successorCredit(address(md)), 0);
        assertEq(t.balanceOf(address(md)), 4e7);
        vm.expectRevert(MintDelivery.BadSuccessor.selector);
        md.moveCredit(makeAddr("other"));

        vm.prank(fb);
        md.claimCreditMint(id, o);
        assertEq(t.balanceOf(fb), 3e7);
        vm.prank(fb);
        vm.expectRevert(MintDelivery.Done.selector);
        md.claimCreditMint(id, o);
        // F-3: with no fallback, the L2 recipient's own address takes it after the snapshot.
        vm.prank(l2Recipient);
        md.claimCreditMint(id2, o2);
        assertEq(t.balanceOf(l2Recipient), 1e7);
        assertEq(t.balanceOf(address(md)), 0);
        assertEq(s.creditMinted(), 4e7);
    }

    /// F-1: a fake successor (not naming this generation) is refused even with a majority.
    function test_F1_fake_successor_refused() public {
        MintDelivery.Opening memory o = _open(fb, "fake");
        uint256 id = _claimTo(o, 3e7, "fake");
        vm.warp(vm.getBlockTimestamp() + WINDOW - 1 hours);
        _trigger(1);
        vm.warp(vm.getBlockTimestamp() + 2 days + 14 days);
        vm.roll(vm.getBlockNumber() + 1);
        assertTrue(bm.finalizeMint(id));
        address fake = address(new FakeSuccessor());
        vm.prank(fb);
        md.voteMint(id, o, fake);
        vm.expectRevert(MintDelivery.BadSuccessor.selector);
        md.moveCredit(fake);
        assertEq(bm.successorCredit(address(md)), 3e7, "the credit stays where it was");
    }

    /// F-2: a mint finalized in the snapshot's own block, before it, is real zZEC: the fallback
    /// takes it.
    function test_F2_mint_in_the_snapshot_block_is_released() public {
        MintDelivery.Opening memory o = _open(fb, "sameblock");
        uint256 id = _claimTo(o, 3e7, "sameblock");
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        assertTrue(bm.finalizeMint(id)); // block N
        _trigger(1); // block N: the snapshot
        assertEq(bm.snapshotInfo().snapBlock, vm.getBlockNumber());
        assertEq(bm.getMint(id).mintedBlock, vm.getBlockNumber());
        vm.roll(vm.getBlockNumber() + 1);
        vm.warp(uint256(o.deadline) + 1);
        vm.prank(fb);
        md.releaseMint(id, o);
        assertEq(zz.cleanBalanceOf(fb), 3e7);
        assertEq(zz.balanceOf(address(md)), 0);
    }

    /// F-3: minted before the snapshot, undelivered, no fallback: after the snapshot the committed
    /// L2 recipient's address takes it on L1 (after the deadline); nobody else can.
    function test_F3_no_fallback_exits_to_the_recipient_after_snapshot() public {
        MintDelivery.Opening memory o = _open(address(0), "nofb");
        uint256 id = _claimTo(o, 3e7, "nofb");
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        assertTrue(bm.finalizeMint(id));
        // Before the snapshot there is no L1 exit without a fallback (D4).
        vm.warp(uint256(o.deadline) + 1);
        vm.prank(l2Recipient);
        vm.expectRevert(MintDelivery.NotFallback.selector);
        md.releaseMint(id, o);
        vm.roll(vm.getBlockNumber() + 1);
        _trigger(1);
        vm.roll(vm.getBlockNumber() + 1);
        vm.expectRevert(ZZecRegistryL1.Snapshotted.selector);
        md.deliverMints(R3Lib.LOCAL_L2_A, _one(id), _oneOp(o), batcher);
        vm.prank(mallory);
        vm.expectRevert(MintDelivery.NotFallback.selector);
        md.releaseMint(id, o);
        vm.prank(l2Recipient);
        md.releaseMint(id, o);
        assertEq(zz.cleanBalanceOf(l2Recipient), 3e7, "clean: it can migrate");
    }
}

/// Claims to be a successor of nobody in particular.
contract FakeSuccessor {
    function predecessor() external pure returns (address) {
        return address(0xbad);
    }

    function zZEC() external pure returns (address) {
        return address(0xbad);
    }

    function creditIn(address, uint256) external {}
}
