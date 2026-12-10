// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {console2} from "forge-std/console2.sol";
import {EscrowSwitchBase} from "./EscrowSwitch.t.sol";
import {P00rtalEscrowBase} from "../src/P00rtalEscrowBase.sol";
import {ZcashLightClient} from "../src/ZcashLightClient.sol";

/// v0.11.1 items 53 (d) and 84 (SPEC-contracts-v0.11 items 93-96): after a fault retirement the
/// escrow's light client spawns a copy of itself from `lastGood`, a payment no anchor at or below
/// `lastGood` could prove settles on the copy's checkpoints through the root, and the PoW
/// capacity stops at `lastGood + 144` (or the latest successor's own, if higher).
contract ReproofTest is EscrowSwitchBase {
    bytes internal constant PROOF = hex"01";
    bytes internal constant PROOF_CP = hex"01";
    uint64 internal constant GEN1 = uint64(1) << 56;

    // ---------------------------------------------------------------- helpers on any client

    function _postOn(ZcashLightClient c, uint32 height, bytes32 salt) internal returns (uint64 id) {
        uint256 bond = c.postBond(height);
        vm.prank(worker);
        id = c.postCheckpoint{value: bond}(
            height, keccak256(abi.encode("blk", height, salt)), keccak256(abi.encode("root", height, salt)), height
        );
    }

    function _proveOn(ZcashLightClient c, uint64 id) internal {
        verifier.setTrue(verifier.checkpointKey(c.checkpointStatement(id)), true);
        c.proveCheckpoint(id, PROOF_CP);
    }

    function _finalOn(ZcashLightClient c, uint64 id) internal {
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        c.finalizeCheckpoint(id);
    }

    /// Two proven siblings at `h` above `c`'s tip, then CONFLICT: `lastGood` is the tip.
    function _conflictOn(ZcashLightClient c, uint32 h) internal returns (uint64 a, uint64 b) {
        a = _postOn(c, h, "A");
        b = _postOn(c, h, "B");
        _proveOn(c, a);
        _proveOn(c, b);
        c.retire(1, abi.encode(a, b), "");
    }

    function _status(uint256 f) internal view returns (uint8) {
        return uint8(escrow.getFill(f).status);
    }

    // ---------------------------------------------------------------- item 84: the re-proof

    function test_a_payment_above_last_good_settles_on_a_successor() public {
        (, uint256 f) = _fill();
        uint64 good = lc.tipId();
        uint32 h = escrow.getFill(f).hPay + CONF;
        _conflictOn(lc, h);
        (uint64 lg,) = lc.lastGood();
        assertEq(lg, good);
        // As built, stranded: no anchor at or below lastGood holds the payment, and a successor
        // id names nothing yet.
        vm.startPrank(lp);
        vm.expectRevert(P00rtalEscrowBase.TooEarly.selector);
        escrow.claim(f, good, 1, _tag(7), DATA);
        vm.expectRevert(ZcashLightClient.NotFinal.selector);
        escrow.claim(f, GEN1 | 1, 1, _tag(7), DATA);
        vm.stopPrank();
        assertFalse(lc.isAnchorUsable(GEN1 | 1));
        // The claims stay open: nothing usable is final above hProof.
        vm.expectRevert(P00rtalEscrowBase.TooEarly.selector);
        escrow.expireFill(f);

        uint256 g0 = gasleft();
        ZcashLightClient s = lc.spawnSuccessor();
        console2.log("gas: spawnSuccessor", g0 - gasleft());
        assertEq(s.root(), address(lc));
        assertEq(address(s).codehash, address(lc).codehash, "the same code, immutables included");
        assertEq(address(s.verifier()), address(lc.verifier()));
        ZcashLightClient.Checkpoint memory a = lc.checkpoint(good);
        ZcashLightClient.Checkpoint memory b = s.checkpoint(0);
        assertEq(b.height, a.height);
        assertEq(b.blockHash, a.blockHash);
        assertEq(b.ironwoodRoot, a.ironwoodRoot);
        assertEq(s.chainWork(0), lc.chainWork(good));
        assertEq(uint8(b.status), uint8(ZcashLightClient.Status.Final));
        assertEq(lc.successorCount(), 1);
        (ZcashLightClient s1, uint32 from) = lc.successor(1);
        assertEq(address(s1), address(s));
        assertEq(from, a.height);

        uint64 sid = _postOn(s, h, "A");
        _finalOn(s, sid);
        uint64 gid = GEN1 | sid;
        assertTrue(lc.isAnchorUsable(gid));
        (uint32 ah,,) = lc.finalCheckpoint(gid);
        assertEq(ah, h);
        assertEq(lc.anchorBlocks(gid), h - a.height);
        (bool found, uint64 fid,) = lc.firstFinalAbove(escrow.getFill(f).hPay);
        assertTrue(found);
        assertEq(fid, gid, "the first usable final above hProof is the successor's");

        vm.prank(lp);
        g0 = gasleft();
        escrow.claim(f, gid, 1, _tag(7), DATA);
        console2.log("gas: claim on a successor anchor (call)", g0 - gasleft());
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        g0 = gasleft();
        escrow.finalizeClaim(f);
        console2.log("gas: finalizeClaim on a successor anchor (call)", g0 - gasleft());
        assertEq(_status(f), uint8(P00rtalEscrowBase.FillStatus.Settled));
    }

    function test_a_challenged_claim_on_a_successor_anchor_is_proven() public {
        (, uint256 f) = _fill();
        uint32 h = escrow.getFill(f).hPay + CONF;
        _conflictOn(lc, h);
        ZcashLightClient s = lc.spawnSuccessor();
        uint64 gid = GEN1 | _postOn(s, h, "A");
        _finalOn(s, gid & ((uint64(1) << 56) - 1));
        bytes32 tag = _tag(9);
        vm.prank(lp);
        escrow.claim(f, gid, 1, tag, DATA);
        uint256 cb = escrow.challengeBond();
        _commitClaimChallenge(watcher, f);
        vm.prank(watcher);
        escrow.challengeClaim{value: cb}(f, CH_SALT);
        // The statement reads the successor's anchor (height, hash, Ironwood root) through the root.
        P00rtalEscrowBase.Fill memory fl = escrow.getFill(f);
        assertEq(fl.checkpointId, gid);
        _markPaymentTrue(f, gid, 1, tag, DATA);
        _commitClaimAnswer(lp, f, PROOF);
        vm.prank(lp);
        escrow.respondClaim(f, PROOF);
        escrow.finalizeClaim(f);
        assertEq(_status(f), uint8(P00rtalEscrowBase.FillStatus.Settled));
    }

    /// A claim on a successor's checkpoint above that successor's own `lastGood` is dropped at
    /// finalize, as on the root, and the fill settles on generation 2.
    function test_a_retired_successor_drops_its_bad_anchors() public {
        (, uint256 f) = _fill();
        uint32 h = escrow.getFill(f).hPay + CONF;
        _conflictOn(lc, h);
        ZcashLightClient s = lc.spawnSuccessor();
        // x finalizes; its proven sibling z, above the floor (h), then retires the successor at
        // their common ancestor, the genesis.
        uint64 x = _postOn(s, h + 1, "X");
        uint64 z = _postOn(s, h + 1, "Z");
        _proveOn(s, x);
        _proveOn(s, z);
        _finalOn(s, x);
        vm.prank(lp);
        escrow.claim(f, GEN1 | x, 1, _tag(3), DATA);
        s.retire(1, abi.encode(x, z), "");
        assertFalse(lc.isAnchorUsable(GEN1 | x));
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        escrow.finalizeClaim(f);
        assertEq(uint8(escrow.getFill(f).claimStatus), uint8(P00rtalEscrowBase.ClaimStatus.None), "dropped");
        assertEq(_status(f), uint8(P00rtalEscrowBase.FillStatus.Reserved));
        // Generation 2 starts at the same lastGood, with the floor at h + 1.
        ZcashLightClient s2 = lc.spawnSuccessor();
        assertEq(s2.conflictFloor(), h + 1);
        uint64 y = _postOn(s2, h + 3, "Y");
        _finalOn(s2, y);
        vm.prank(lp);
        escrow.claim(f, (uint64(2) << 56) | y, 1, _tag(3), DATA);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        escrow.finalizeClaim(f);
        assertEq(_status(f), uint8(P00rtalEscrowBase.FillStatus.Settled));
    }

    function test_claims_close_only_on_a_usable_final() public {
        (, uint256 f) = _fill();
        uint32 hp = escrow.getFill(f).hPay;
        uint32 h = hp + CONF;
        // a finalizes above lastGood, then CONFLICT with its proven sibling b.
        uint64 a = _postOn(lc, h, "A");
        uint64 b = _postOn(lc, h, "B");
        _proveOn(lc, a);
        _proveOn(lc, b);
        _finalOn(lc, a);
        lc.retire(1, abi.encode(a, b), "");
        // As built, `a` closed the claims claimGrace after it finalized; now it doesn't count.
        (bool found,,) = lc.firstFinalAbove(hp);
        assertFalse(found, "a final above lastGood can't anchor a claim");
        vm.warp(vm.getBlockTimestamp() + GRACE + 1);
        vm.expectRevert(P00rtalEscrowBase.TooEarly.selector);
        escrow.expireFill(f);
        // A successor's final above hProof closes them claimGrace later.
        ZcashLightClient s = lc.spawnSuccessor();
        uint64 sid = _postOn(s, h, "A");
        _finalOn(s, sid);
        (found,,) = lc.firstFinalAbove(escrow.getFill(f).hProof);
        assertFalse(found, "not above hProof yet");
        uint64 sid2 = _postOn(s, escrow.getFill(f).hProof + 1, "A2");
        _finalOn(s, sid2);
        (found,,) = lc.firstFinalAbove(escrow.getFill(f).hProof);
        assertTrue(found);
        vm.warp(vm.getBlockTimestamp() + escrow.claimGrace() + 1);
        assertTrue(escrow.claimsClosed(f));
        escrow.expireFill(f);
        assertEq(_status(f), uint8(P00rtalEscrowBase.FillStatus.Released));
    }

    // ---------------------------------------------------------------- the spawn's rules

    function test_spawn_rules() public {
        vm.expectRevert(ZcashLightClient.NotRetirable.selector);
        lc.spawnSuccessor(); // not retired
        vm.expectRevert(ZcashLightClient.BadStatus.selector);
        lc.initSuccessor(1, bytes32(uint256(1)), bytes32(uint256(1)), 1, 0); // a deployed client
        uint32 h = lc.tipHeight() + 30;
        _conflictOn(lc, h);
        ZcashLightClient s = lc.spawnSuccessor();
        vm.expectRevert(ZcashLightClient.BadStatus.selector);
        s.initSuccessor(1, bytes32(uint256(1)), bytes32(uint256(1)), 1, 0); // it has a genesis
        vm.expectRevert(ZcashLightClient.NotRetirable.selector);
        lc.spawnSuccessor(); // the latest generation is live
        vm.expectRevert(ZcashLightClient.NotRetirable.selector);
        s.spawnSuccessor(); // only a root spawns
        assertEq(s.conflictFloor(), h);
        assertEq(lc.retirement().conflictHeight, h);
        // The floor: a CONFLICT at or below it is refused (the same fork, reused).
        uint64 a = _postOn(s, h, "A");
        uint64 b = _postOn(s, h, "B");
        _proveOn(s, a);
        _proveOn(s, b);
        vm.expectRevert(ZcashLightClient.NotRetirable.selector);
        s.retire(1, abi.encode(a, b), "");
        // Above it, the successor retires and generation 2 starts at its lastGood.
        _finalOn(s, a);
        (uint64 c,) = _conflictOn(s, h + 5);
        c;
        ZcashLightClient s2 = lc.spawnSuccessor();
        (ZcashLightClient g2, uint32 from2) = lc.successor(2);
        assertEq(address(g2), address(s2));
        assertEq(from2, h, "generation 2 starts at the successor's lastGood (a)");
        assertEq(s2.conflictFloor(), h + 5);
        uint64 x = _postOn(s2, h + 7, "A2");
        _finalOn(s2, x);
        uint64 gid2 = (uint64(2) << 56) | x;
        assertTrue(lc.isAnchorUsable(gid2));
        (uint32 xh,,) = lc.finalCheckpoint(gid2);
        assertEq(xh, h + 7);
        assertFalse(lc.isAnchorUsable((uint64(3) << 56) | x), "no generation 3");
        // The search picks the generation whose range holds h.
        (bool found, uint64 id,) = lc.firstFinalAbove(h - 1);
        assertTrue(found);
        assertEq(id, GEN1 | a, "generation 1 holds (lastGood, a]");
        (found, id,) = lc.firstFinalAbove(h);
        assertEq(id, gid2, "generation 2 holds (a, ...)");
    }

    function test_no_successor_after_a_sunset() public {
        uint64 top = _checkpoint(MAX_HEIGHT - 1);
        top;
        assertTrue(lc.retired());
        vm.expectRevert(ZcashLightClient.NotRetirable.selector);
        lc.spawnSuccessor();
        lc.retire(4, "", "");
        vm.expectRevert(ZcashLightClient.NotRetirable.selector);
        lc.spawnSuccessor();
        assertEq(lc.capHeight(), uint256(MAX_HEIGHT - 1) + lc.RETIRE_GRACE_BLOCKS(), "the sunset's grace");
    }

    function testFuzz_a_successor_id_needs_a_successor(uint64 id) public {
        id = uint64(bound(id, uint256(GEN1), type(uint64).max));
        assertFalse(lc.isAnchorUsable(id));
        vm.expectRevert(ZcashLightClient.NotFinal.selector);
        lc.finalCheckpoint(id);
        vm.expectRevert(ZcashLightClient.NotFinal.selector);
        lc.anchorBlocks(id);
    }

    // ---------------------------------------------------------------- item 53 (d): capHeight

    function test_cap_height_grace_then_the_successor() public {
        assertEq(lc.capHeight(), lc.tipHeight(), "the tip before a retirement");
        uint32 t0 = lc.tipHeight();
        // A forged sibling finalizes 200 blocks up, then CONFLICT: the tip is 200 above lastGood.
        uint64 a = _postOn(lc, t0 + 200, "A");
        uint64 b = _postOn(lc, t0 + 200, "B");
        _proveOn(lc, a);
        _proveOn(lc, b);
        _finalOn(lc, a);
        lc.retire(1, abi.encode(a, b), "");
        assertEq(lc.tipHeight(), t0 + 200);
        assertEq(lc.capHeight(), uint256(t0) + 144, "lastGood + 144, not the tip");
        ZcashLightClient s = lc.spawnSuccessor();
        assertEq(lc.capHeight(), uint256(t0) + 144, "a fresh successor's tip is lastGood");
        _finalOn(s, _postOn(s, t0 + 300, "S"));
        assertEq(lc.capHeight(), uint256(t0) + 300, "the successor's finalized tip");
    }
}
