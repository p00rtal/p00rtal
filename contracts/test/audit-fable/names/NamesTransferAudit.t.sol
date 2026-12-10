// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

// audit-fable, area NAMES (2026-12-09): invariant N4, the next deploy's `transfer()` (it clears
// the payment records). Built alone, without the STARK verifier:
//   cd contracts && FOUNDRY_PROFILE=names FOUNDRY_SRC=test/audit-fable/names \
//     FOUNDRY_TEST=test/audit-fable/names FOUNDRY_SCRIPT=test/audit-fable/names \
//     FOUNDRY_OUT=out/audit-fable-names FOUNDRY_CACHE_PATH=cache/audit-fable-names \
//     ../../ops/forge-slot.sh forge test -j2 -vv
// Every test passes on the current code: the invariant holds for what is tried here.

import {Vm} from "forge-std/Vm.sol";
import {RegistryBase} from "../../names/P00rNameRegistry.t.sol";
import {P00rNameRegistry} from "../../../src/names/P00rNameRegistry.sol";

/// An ERC-1271 owner (a stand-in for a Safe) whose answer its test sets.
contract Owner1271 {
    bytes4 public answer = 0x1626ba7e;

    function set(bytes4 a) external {
        answer = a;
    }

    function isValidSignature(bytes32, bytes calldata) external view returns (bytes4) {
        return answer;
    }
}

contract NamesTransferAudit is RegistryBase {
    bytes32 internal constant RECORD_SET_T = keccak256("RecordSet(bytes32,uint32,bytes32,address,bytes,bytes)");
    bytes32 internal constant TRANSFERRED_T = keccak256("Transferred(bytes32,address,uint32)");

    function setUp() public {
        _setUpRegistry(true, false);
    }

    function _full(bytes32 lh) internal returns (P00rNameRegistry.Fields memory f) {
        f = _fields(aliceKey);
        f.evmOptIn = alice;
        f.resolverRef = hex"0102e301";
        reg.update(lh, f, _updateAuth(ALICE_K, lh, f, reg.recordOf(lh).nonce + 1));
    }

    function _assertEmpty(bytes32 lh) internal view {
        P00rNameRegistry.Record memory r = reg.recordOf(lh);
        assertEq(r.p00lAddrHash, bytes32(0));
        assertEq(r.evmOptIn, address(0));
        assertEq(r.extHash, bytes32(0));
    }

    /// Nobody but the owner wipes a record through `transfer`: every refused call leaves the
    /// record, its nonce and its block as they were.
    function test_auditFable_names_refusedTransfersKeepTheRecord() public {
        bytes32 lh = _claim(ALICE_K, "oucan");
        _full(lh);
        bytes32 before = keccak256(abi.encode(reg.recordOf(lh)));
        vm.roll(block.number + 7);
        // bob's signature
        P00rNameRegistry.Auth memory a = _transferAuth(BOB_K, lh, bob, 3);
        vm.expectRevert(P00rNameRegistry.BadSignature.selector);
        reg.transfer(lh, bob, a);
        // alice's signature for another new owner
        a = _transferAuth(ALICE_K, lh, bob, 3);
        vm.expectRevert(P00rNameRegistry.BadSignature.selector);
        reg.transfer(lh, relay, a);
        // alice's signature at another nonce (4), sent as 4 and as 3
        a = _transferAuth(ALICE_K, lh, bob, 4);
        vm.expectRevert(P00rNameRegistry.StaleNonce.selector);
        reg.transfer(lh, bob, a);
        a.nonce = 3;
        vm.expectRevert(P00rNameRegistry.BadSignature.selector);
        reg.transfer(lh, bob, a);
        // alice's Update-to-empty signature (the executor's clearSig) is no transfer
        P00rNameRegistry.Fields memory e;
        a = _updateAuth(ALICE_K, lh, e, 3);
        vm.expectRevert(P00rNameRegistry.BadSignature.selector);
        reg.transfer(lh, bob, a);
        // alice's transfer signature is no update either (it cannot be sent as the clear)
        a = _transferAuth(ALICE_K, lh, bob, 3);
        vm.expectRevert(P00rNameRegistry.BadSignature.selector);
        reg.update(lh, e, a);
        // a high-s twin of alice's good signature
        a = _transferAuth(ALICE_K, lh, bob, 3);
        (bytes32 r, bytes32 s, uint8 v) = _split(a.sig);
        P00rNameRegistry.Auth memory hi = a;
        hi.sig = abi.encodePacked(
            r, bytes32(0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141 - uint256(s)), v == 27 ? uint8(28) : uint8(27)
        );
        vm.expectRevert(P00rNameRegistry.BadSignature.selector);
        reg.transfer(lh, bob, hi);
        // v as 0/1 (what the executor's intake turns into 27/28 before it queues)
        P00rNameRegistry.Auth memory v01 = a;
        v01.sig = abi.encodePacked(r, s, uint8(v - 27));
        vm.expectRevert(P00rNameRegistry.BadSignature.selector);
        reg.transfer(lh, bob, v01);
        assertEq(keccak256(abi.encode(reg.recordOf(lh))), before, "untouched");
        // expired (in its grace): no transfer, the record kept for a renewal
        uint256 t = uint256(reg.recordOf(lh).expires) + 1;
        vm.warp(t);
        dl = uint64(t + 1 hours);
        a = _transferAuth(ALICE_K, lh, bob, 3);
        vm.expectRevert(P00rNameRegistry.NotActive.selector);
        reg.transfer(lh, bob, a);
        assertEq(keccak256(abi.encode(reg.recordOf(lh))), before, "untouched in grace");
    }

    /// What a reader sees after a transfer: in the transfer's block, the label's last RecordSet is
    /// empty and at the record's nonce, emitted by the registry after the Transferred; also when
    /// an update came first in the same block, and when the client still sends the clear first.
    function test_auditFable_names_eventsAreWhatReadersExpect() public {
        bytes32 lh = _claim(ALICE_K, "oucan");
        vm.roll(block.number + 3);
        // one block: alice's full update (2), then the transfer (3)
        vm.recordLogs();
        _full(lh);
        reg.transfer(lh, bob, _transferAuth(ALICE_K, lh, bob, 3));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 3);
        assertEq(logs[1].topics[0], TRANSFERRED_T);
        assertEq(abi.decode(logs[1].data, (uint32)), 3);
        _assertClear(logs[2], lh, 3);
        _assertEmpty(lh);
        assertEq(reg.recordOf(lh).updatedBlock, block.number);
        assertEq(reg.recordOf(lh).nonce, 3);
        // bob renews: the record's nonce moves on, the set's does not; still empty
        vm.roll(block.number + 3);
        reg.renew(lh, _renewAuth(BOB_K, lh, 4));
        _assertEmpty(lh);
        // a client of the live build: the clear (an empty update at 5), then the transfer at 6
        P00rNameRegistry.Fields memory mine = _fields(0);
        reg.update(lh, mine, _updateAuth(BOB_K, lh, mine, 5));
        vm.roll(block.number + 3);
        P00rNameRegistry.Fields memory e;
        P00rNameRegistry.Auth memory clear = _updateAuth(BOB_K, lh, e, 6);
        P00rNameRegistry.Auth memory move = _auth(BOB_K, keccak256(abi.encode(TRANSFER_T, lh, alice, _gen(lh), uint32(7), dl)), 7);
        // the transfer alone, before its clear: refused (nonce), nothing cleared
        vm.expectRevert(P00rNameRegistry.StaleNonce.selector);
        reg.transfer(lh, alice, move);
        assertEq(reg.recordOf(lh).extHash, _ext(mine));
        vm.recordLogs();
        reg.update(lh, e, clear);
        reg.transfer(lh, alice, move);
        logs = vm.getRecordedLogs();
        assertEq(logs.length, 3);
        _assertClear(logs[0], lh, 6);
        _assertClear(logs[2], lh, 7);
        assertEq(reg.ownerOf(lh), alice);
        _assertEmpty(lh);
        // a transfer to oneself clears too (the owner's own doing)
        P00rNameRegistry.Fields memory f = _full(lh);
        assertEq(reg.recordOf(lh).p00lAddrHash, f.p00lAddrHash);
        reg.transfer(lh, alice, _transferAuth(ALICE_K, lh, alice, 9));
        _assertEmpty(lh);
    }

    /// A transfer signed under one claim does not move (or clear) the label's next claim.
    function test_auditFable_names_transferOfAnEarlierClaimIsDead() public {
        bytes32 lh = _claim(ALICE_K, "oucan");
        // alice signs a transfer to bob at nonce 3 under generation 1, and keeps it
        P00rNameRegistry.Auth memory kept = _auth(ALICE_K, keccak256(abi.encode(TRANSFER_T, lh, bob, uint32(1), uint32(3), dl)), 3);
        reg.release(lh, _releaseAuth(ALICE_K, lh, 2));
        _claim(ALICE_K, "oucan");
        assertEq(reg.recordOf(lh).nonce, 3);
        assertEq(reg.recordOf(lh).generation, 2);
        kept.nonce = 4;
        vm.expectRevert(P00rNameRegistry.BadSignature.selector);
        reg.transfer(lh, bob, kept);
        assertEq(reg.recordOf(lh).p00lAddrHash, aliceKey);
    }

    /// An ERC-1271 owner: its answer is read at the call, by the magic value exactly; a later
    /// "no" does not undo a transfer, an earlier "yes" does not outlive the nonce.
    function test_auditFable_names_erc1271Owner() public {
        Owner1271 safe = new Owner1271();
        bytes32 lh = _claim(ALICE_K, "oucan");
        reg.transfer(lh, address(safe), _transferAuth(ALICE_K, lh, address(safe), 2));
        P00rNameRegistry.Fields memory f = _fields(aliceKey);
        P00rNameRegistry.Auth memory a = P00rNameRegistry.Auth({nonce: 3, deadline: dl, sig: hex"01"});
        safe.set(0x1626ba7f);
        vm.expectRevert(P00rNameRegistry.BadSignature.selector);
        reg.update(lh, f, a);
        safe.set(0x1626ba7e);
        reg.update(lh, f, a);
        // the same bytes again: the nonce is spent
        vm.expectRevert(P00rNameRegistry.StaleNonce.selector);
        reg.update(lh, f, a);
        a.nonce = 4;
        reg.transfer(lh, bob, a);
        assertEq(reg.ownerOf(lh), bob);
        _assertEmpty(lh);
        // the contract no longer owns it: its yes moves nothing
        a.nonce = 5;
        vm.expectRevert(P00rNameRegistry.BadSignature.selector);
        reg.transfer(lh, address(safe), a);
    }

    function _assertClear(Vm.Log memory l, bytes32 lh, uint32 nonce) internal view {
        assertEq(l.emitter, address(reg));
        assertEq(l.topics[0], RECORD_SET_T);
        assertEq(l.topics[1], lh);
        (uint32 n, bytes32 p, address e, bytes memory z, bytes memory r) = abi.decode(l.data, (uint32, bytes32, address, bytes, bytes));
        assertEq(n, nonce);
        assertEq(p, bytes32(0));
        assertEq(e, address(0));
        assertEq(z.length + r.length, 0);
    }

    function _split(bytes memory sig) internal pure returns (bytes32 r, bytes32 s, uint8 v) {
        assembly {
            r := mload(add(sig, 0x20))
            s := mload(add(sig, 0x40))
            v := byte(0, mload(add(sig, 0x60)))
        }
    }
}
