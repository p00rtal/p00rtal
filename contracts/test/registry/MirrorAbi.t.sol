// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {ZcashLightClient} from "../../src/ZcashLightClient.sol";
import {BurnMint} from "../../src/BurnMint.sol";
import {CheckpointMirror} from "../../src/registry/CheckpointMirror.sol";
import {ILightClientSource} from "../../src/registry/interfaces/IMirror.sol";
import {IBurnMintView} from "../../src/registry/interfaces/IBurnMintView.sol";
import {MirrorBase} from "./MirrorBase.sol";

/// The ABI the escrow and `MintDelivery` rely on, checked against the real contracts' types:
/// - the mirror answers every light-client call the escrow makes (DESIGN-l1-mirror §1.1: 8 reads at
///   deploy, 8 per fill, 2 writes) when called *through `ZcashLightClient`'s type*, so the escrow's
///   compiled decoder reads it unchanged;
/// - `CheckpointRelay`'s source interface has the light client's selectors;
/// - `IBurnMintView`'s structs decode `BurnMint`'s own encodings field for field, and its items hash
///   equals `BurnMint`'s `keccak256(abi.encode(items))`.
contract MirrorAbiTest is MirrorBase {
    function setUp() public {
        _deploy();
        _live();
    }

    function test_escrow_reads_the_mirror_through_the_light_client_type() public {
        uint64 a = _final(10);
        uint64 b = _final(20);
        assertTrue(_pushRun(B, a, keeper));
        assertTrue(_pushRun(B, b, keeper));
        _fundPool(B, 1_000);
        vm.chainId(B);
        ZcashLightClient v = ZcashLightClient(address(mb));

        // At deploy.
        assertEq(v.depth(), DEPTH);
        assertEq(v.maxHeight(), MAX_H);
        assertEq(address(v.zZEC()), address(tokB));
        assertEq(address(v.verifier()), verifier);
        assertEq(v.treasury(), treasury);
        assertEq(address(v.rewards()), address(0));
        assertEq(v.workerGate(), address(0));
        assertEq(v.escrow(), escrowB);
        // Per fill.
        assertEq(v.tipFor(keeper), GEN_H + 30);
        assertEq(v.tipHeight(), GEN_H + 30);
        (bool found, uint64 id, uint64 at) = v.firstFinalAbove(GEN_H + 5);
        assertTrue(found);
        assertEq(id, a);
        assertEq(at, mb.getEntry(a).finalizedAt);
        (uint32 h, bytes32 bh, bytes32 root) = v.finalCheckpoint(b);
        assertEq(h, GEN_H + 30);
        assertEq(bh, keccak256(abi.encode("hash", b)));
        assertEq(root, keccak256(abi.encode("root", b)));
        assertEq(v.anchorBlocks(b), 20);
        assertTrue(v.isAnchorUsable(a));
        assertEq(v.capHeight(), GEN_H + 30);
        assertFalse(v.retired());
        // The two writes.
        tokB.mint(address(this), 500);
        tokB.approve(address(mb), 500);
        v.fundPool(500);
        assertEq(mb.pool(), 1_500);
        vm.prank(escrowB);
        v.forfeitFeeShares(keeper);
        vm.chainId(L1);
    }

    function test_selectors_match_the_light_client() public view {
        ZcashLightClient lcT = ZcashLightClient(address(0));
        assertEq(ILightClientSource.depth.selector, lcT.depth.selector);
        assertEq(ILightClientSource.maxHeight.selector, lcT.maxHeight.selector);
        assertEq(ILightClientSource.finalCheckpoint.selector, lcT.finalCheckpoint.selector);
        assertEq(ILightClientSource.anchorBlocks.selector, lcT.anchorBlocks.selector);
        assertEq(ILightClientSource.isAnchorUsable.selector, lcT.isAnchorUsable.selector);
        assertEq(ILightClientSource.retireKind.selector, lcT.retireKind.selector);
        assertEq(ILightClientSource.lastGood.selector, lcT.lastGood.selector);
        assertEq(CheckpointMirror.tipFor.selector, lcT.tipFor.selector);
        assertEq(CheckpointMirror.firstFinalAbove.selector, lcT.firstFinalAbove.selector);
        assertEq(CheckpointMirror.capHeight.selector, lcT.capHeight.selector);
        assertEq(CheckpointMirror.retired.selector, lcT.retired.selector);
        assertEq(CheckpointMirror.fundPool.selector, lcT.fundPool.selector);
        assertEq(CheckpointMirror.forfeitFeeShares.selector, lcT.forfeitFeeShares.selector);
    }

    function test_burnmint_view_structs_decode_burnmints_encodings() public view {
        BurnMint bmT = BurnMint(address(0));
        assertEq(IBurnMintView.getMint.selector, bmT.getMint.selector);
        assertEq(IBurnMintView.getBatch.selector, bmT.getBatch.selector);
        assertEq(IBurnMintView.snapshotInfo.selector, bmT.snapshotInfo.selector);
        assertEq(IBurnMintView.mintBinding.selector, bmT.mintBinding.selector);
        assertEq(IBurnMintView.zZEC.selector, bmT.zZEC.selector);

        BurnMint.Mint memory m;
        m.poster = address(0x11);
        m.postedAt = 22;
        m.lane = 3;
        m.status = BurnMint.Status.Minted;
        m.recipient = address(0x44);
        m.checkpointId = 55;
        m.mintedBlock = 66;
        m.challenger = address(0x77);
        m.challengedAt = 88;
        m.challengerCommitted = true;
        m.amount = 99;
        m.nonce = 1010;
        m.paymentTag = bytes32("tag");
        m.dataHash = bytes32("data");
        m.anchorEnd = 1212;
        m.dayEnd = 1313;
        IBurnMintView.Mint memory v = abi.decode(abi.encode(m), (IBurnMintView.Mint));
        assertEq(v.poster, m.poster);
        assertEq(v.status, 5);
        assertEq(v.recipient, m.recipient);
        assertEq(v.mintedBlock, 66);
        assertEq(v.amount, 99);
        assertEq(v.nonce, 1010);
        assertEq(v.dayEnd, 1313);
        assertEq(keccak256(abi.encode(v)), keccak256(abi.encode(m)));

        BurnMint.Batch memory b = BurnMint.Batch(bytes32("h"), 1, 2, 3, BurnMint.BatchStatus.Minted);
        IBurnMintView.Batch memory vb = abi.decode(abi.encode(b), (IBurnMintView.Batch));
        assertEq(vb.status, 2);
        assertEq(vb.mintedBlock, 3);

        BurnMint.MintItem[] memory items = new BurnMint.MintItem[](2);
        items[0] = BurnMint.MintItem(address(0xAA), 1e6, 7, 8, bytes32("r"), 9, bytes32("t"));
        items[1] = BurnMint.MintItem(address(0xBB), 2e6, 70, 80, bytes32("r2"), 90, bytes32("t2"));
        IBurnMintView.MintItem[] memory vi = abi.decode(abi.encode(items), (IBurnMintView.MintItem[]));
        assertEq(keccak256(abi.encode(vi)), keccak256(abi.encode(items)), "the batch items hash");
    }
}
