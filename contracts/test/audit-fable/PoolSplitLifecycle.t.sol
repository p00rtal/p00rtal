// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

// audit_fable_pool: the p00l's own split state machine (AUDIT-SCOPE §4.5, §4.7) on the REAL
// `PrivatePoolV2Split`, with a mock verifier (see PoolAuditBase.sol: accepts every proof, binds
// the public values to the state). These tests PASS on the reviewed code: they are the runnable
// evidence behind the "holds" verdicts of docs/records/audit-fable/area-POOL.md.
import {PoolAuditBase} from "./PoolAuditBase.sol";
import {PrivatePoolV2Split} from "../../src/private/v2/PrivatePoolV2Split.sol";
import {PrivatePoolV2} from "../../src/private/v2/PrivatePoolV2.sol";

contract PoolSplitLifecycleTest is PoolAuditBase {
    uint256 internal nfA;
    uint256 internal nfB;
    uint256 internal nfC;

    function setUp() public override {
        super.setUp();
        nfA = _digest("nf-a");
        nfB = _digest("nf-b");
        nfC = _digest("nf-c");
    }

    function test_audit_fable_pool_transactIsSplitOnly() public {
        PrivatePoolV2.TxArgs memory t = _args("p1", nfA, nfB, 1);
        PrivatePoolV2.ExtData memory e = _ext(bob, relayer, 5000, 10, 0);
        vm.prank(relayer);
        vm.expectRevert(PrivatePoolV2Split.SplitOnly.selector);
        pool.transact(t, e);
    }

    function test_audit_fable_pool_executorRequiredInBothParts() public {
        PrivatePoolV2.TxArgs memory t = _args("p1", nfA, nfB, 1);
        // No "anyone" mode: executor 0 is refused, and so is any sender but the executor.
        PrivatePoolV2.ExtData memory e0 = _ext(bob, address(0), 5000, 10, 0);
        vm.prank(relayer);
        vm.expectRevert(PrivatePoolV2.NotExecutor.selector);
        pool.transactPart1(t, _head(e0));
        PrivatePoolV2.ExtData memory e = _ext(bob, relayer, 5000, 10, 0);
        vm.prank(charlie);
        vm.expectRevert(PrivatePoolV2.NotExecutor.selector);
        pool.transactPart1(t, _head(e));
        (, bytes memory state) = _part1(relayer, t, e);
        vm.prank(charlie);
        vm.expectRevert(PrivatePoolV2.NotExecutor.selector);
        pool.transactPart2(t, e, state);
        // charlie names itself: other extHash, so other public values than the state's.
        PrivatePoolV2.ExtData memory ec = _ext(charlie, charlie, 5000, 10, 0);
        vm.prank(charlie);
        vm.expectRevert(PrivatePoolV2Split.NoPending.selector); // key = keccak(seed, charlie)
        pool.transactPart2(t, ec, state);
    }

    /// Part 2 recomputes extHash from the full ExtData: any other field than part 1's is refused
    /// (by the verifier's public-values check, which the mock keeps).
    function test_audit_fable_pool_part2CannotChangeExtData() public {
        PrivatePoolV2.TxArgs memory t = _args("p1", nfA, nfB, 1);
        PrivatePoolV2.ExtData memory e = _ext(bob, relayer, 5000, 10, 0);
        (, bytes memory state) = _part1(relayer, t, e);

        PrivatePoolV2.ExtData memory x = _ext(relayer, relayer, 5000, 10, 0); // recipient
        vm.prank(relayer);
        vm.expectRevert(bytes("mock: public values"));
        pool.transactPart2(t, x, state);
        x = _ext(bob, relayer, 10, 5000, 0); // fee and amount swapped: same outflow, other extHash
        vm.prank(relayer);
        vm.expectRevert(bytes("mock: public values"));
        pool.transactPart2(t, x, state);
        x = _ext(bob, relayer, 5000, 10, 0);
        x.ciphertext0 = new bytes(1697); // another ciphertext
        vm.prank(relayer);
        vm.expectRevert(bytes("mock: public values"));
        pool.transactPart2(t, x, state);
        // Other commitments or another root than part 1's.
        PrivatePoolV2.TxArgs memory t2 = _args("p1", nfA, nfB, 1);
        t2.commitments[1] = _digest("stolen output");
        vm.prank(relayer);
        vm.expectRevert(bytes("mock: public values"));
        pool.transactPart2(t2, e, state);
        // Other nullifiers: no entry.
        t2 = _args("p1", nfA, nfC, 1);
        vm.prank(relayer);
        vm.expectRevert(PrivatePoolV2Split.NoPending.selector);
        pool.transactPart2(t2, e, state);

        vm.prank(relayer);
        pool.transactPart2(t, e, state);
        assertEq(token.balanceOf(bob), 5000);
        assertEq(token.balanceOf(relayer), 10);
        assertEq(pool.totals(1), 1e9 - 5010);
        assertTrue(pool.nullifierSpent(nfA) && pool.nullifierSpent(nfB));
        assertEq(pool.lockedUntil(nfA), 0);
        // The key is zero again, but the nullifiers are spent.
        vm.prank(relayer);
        vm.expectRevert(PrivatePoolV2.NullifierSpent.selector);
        pool.transactPart1(t, _head(e));
    }

    /// The lock's last block is `until`: part 2 lands in it, another part 1 and clearExpired are
    /// refused in it; one block later it is the reverse. No block where two things are allowed.
    function test_audit_fable_pool_lockBoundaries() public {
        PrivatePoolV2.TxArgs memory t = _args("p1", nfA, nfB, 1);
        PrivatePoolV2.ExtData memory e = _ext(bob, relayer, 5000, 10, 0);
        (bytes32 key, bytes memory state) = _part1(relayer, t, e);
        // (Read from the p00l: under via-IR a test's own `block.number` is not reliable after vm.roll.)
        uint256 until = pool.lockedUntil(nfA);
        assertEq(until, 1030);
        assertEq(pool.lockedUntil(nfB), until);

        // Another proof of the same notes (even sharing one nullifier, in either position).
        PrivatePoolV2.TxArgs memory o = _args("p2", nfC, nfA, 1);
        PrivatePoolV2.ExtData memory eo = _ext(bob, charlie, 5000, 10, 0);
        vm.roll(until);
        vm.prank(charlie);
        vm.expectRevert(PrivatePoolV2Split.NullifierLocked.selector);
        pool.transactPart1(o, _head(eo));
        vm.expectRevert(PrivatePoolV2Split.NotExpired.selector);
        pool.clearExpired(key, keccak256(state), nfA, nfB, until);
        // Wrong `until` cannot clear early.
        vm.expectRevert(PrivatePoolV2Split.NoPending.selector);
        pool.clearExpired(key, keccak256(state), nfA, nfB, 1029);

        uint256 snap = vm.snapshotState();
        vm.prank(relayer);
        pool.transactPart2(t, e, state); // lands in the last block
        vm.revertToState(snap);

        vm.roll(until + 1);
        vm.prank(relayer);
        vm.expectRevert(PrivatePoolV2Split.Expired.selector);
        pool.transactPart2(t, e, state);
        // The same proof never locks again, cleared or not.
        vm.prank(relayer);
        vm.expectRevert(PrivatePoolV2Split.KeyUsed.selector);
        pool.transactPart1(t, _head(e));
        pool.clearExpired(key, keccak256(state), nfA, nfB, until);
        assertEq(pool.pending(key), bytes32(uint256(1)));
        assertEq(pool.lockedUntil(nfA), 0);
        vm.prank(relayer);
        vm.expectRevert(PrivatePoolV2Split.KeyUsed.selector);
        pool.transactPart1(t, _head(e));
        vm.prank(relayer);
        vm.expectRevert(PrivatePoolV2Split.NoPending.selector);
        pool.transactPart2(t, e, state);
        vm.expectRevert(PrivatePoolV2Split.NoPending.selector);
        pool.clearExpired(key, keccak256(state), nfA, nfB, until);
    }

    /// A stale entry A and a later entry B over a shared nullifier: A cannot finish under B's
    /// lock, clearing A leaves B's lock, and B finishes.
    function test_audit_fable_pool_staleEntryVersusLaterLock() public {
        PrivatePoolV2.TxArgs memory a = _args("p1", nfA, nfB, 1);
        PrivatePoolV2.ExtData memory ea = _ext(bob, relayer, 5000, 10, 0);
        (bytes32 keyA, bytes memory stateA) = _part1(relayer, a, ea);
        uint256 untilA = pool.lockedUntil(nfA);
        assertEq(untilA, 1030);
        vm.roll(1031);
        PrivatePoolV2.TxArgs memory b = _args("p2", nfA, nfC, 1);
        PrivatePoolV2.ExtData memory eb = _ext(bob, charlie, 7000, 0, 0);
        (, bytes memory stateB) = _part1(charlie, b, eb);
        uint256 untilB = pool.lockedUntil(nfC);
        assertEq(untilB, 1061);

        vm.prank(relayer);
        vm.expectRevert(PrivatePoolV2Split.NoPending.selector);
        pool.transactPart2(a, ea, stateA);
        pool.clearExpired(keyA, keccak256(stateA), nfA, nfB, untilA);
        assertEq(pool.lockedUntil(nfA), untilB, "B's lock stays");
        assertEq(pool.lockedUntil(nfB), 0);
        vm.prank(charlie);
        pool.transactPart2(b, eb, stateB);
        assertTrue(pool.nullifierSpent(nfA) && pool.nullifierSpent(nfC) && !pool.nullifierSpent(nfB));
    }

    function test_audit_fable_pool_part1CheapChecks() public {
        PrivatePoolV2.ExtData memory e = _ext(bob, relayer, 5000, 10, 0);
        PrivatePoolV2.TxArgs memory t = _args("p1", nfA, nfA, 1);
        vm.startPrank(relayer);
        vm.expectRevert(PrivatePoolV2.NullifierSpent.selector); // nf0 == nf1
        pool.transactPart1(t, _head(e));
        // A second encoding of nfA: lane 0 plus p (when it fits in 32 bits).
        uint256 lane0 = nfA & 0xffffffff;
        if (lane0 + P < 1 << 32) {
            t = _args("p1", nfA + P, nfB, 1);
            vm.expectRevert(PrivatePoolV2.NonCanonical.selector);
            pool.transactPart1(t, _head(e));
        }
        t = _args("p1", nfA, nfB, 1);
        t.commitments[0] = P << 224; // top lane = p
        vm.expectRevert(PrivatePoolV2.NonCanonical.selector);
        pool.transactPart1(t, _head(e));
        t = _args("p1", nfA, nfB, 1);
        t.root = 0;
        t.rootIndex = 7; // an empty ring slot
        vm.expectRevert(PrivatePoolV2.UnknownRoot.selector);
        pool.transactPart1(t, _head(e));
        t = _args("p1", nfA, nfB, 2); // not a registered asset
        vm.expectRevert(PrivatePoolV2.UnknownAsset.selector);
        pool.transactPart1(t, _head(e));
        t = _args("p1", nfA, nfB, 1);
        t.slotAssets[1] = 1; // slot 1 has no outflow
        vm.expectRevert(PrivatePoolV2.AssetNamed.selector);
        pool.transactPart1(t, _head(e));
        PrivatePoolV2.ExtData memory big = _ext(bob, relayer, type(uint96).max, 1, 0);
        t = _args("p1", nfA, nfB, 1);
        vm.expectRevert(PrivatePoolV2.BadAmount.selector); // outflow 2^96
        pool.transactPart1(t, _head(big));
        big = _ext(bob, relayer, 5000, 10, 0);
        big.feeSlot = 2;
        vm.expectRevert(PrivatePoolV2.BadFeeSlot.selector);
        pool.transactPart1(t, _head(big));
        vm.stopPrank();
    }

    function test_audit_fable_pool_canonicalBoundaries() public view {
        for (uint256 i; i < 8; ++i) {
            assertTrue(pool.isCanonical((P - 1) << (32 * i)));
            assertFalse(pool.isCanonical(P << (32 * i)));
            assertFalse(pool.isCanonical(uint256(0xffffffff) << (32 * i)));
        }
        assertTrue(pool.isCanonical(0));
    }

    /// extHashHead(h) == extHash(e) for the same data, every lane below p, and the 58 public
    /// values are the call's own arguments in the AIR's order (pv_t in air.rs).
    function testFuzz_audit_fable_pool_extHashAndPublicValues(
        address recipient,
        address executor,
        uint96 w0,
        uint96 w1,
        uint96 fee,
        bool slot,
        uint96 gasDrop,
        uint64 va,
        uint64 dl,
        bytes32 salt
    ) public view {
        PrivatePoolV2.ExtData memory e;
        e.recipient = recipient;
        e.executor = executor;
        e.withdraw0 = w0;
        e.withdraw1 = w1;
        e.fee = fee;
        e.feeSlot = slot ? 1 : 0;
        e.gasDrop = gasDrop;
        e.validAfter = va;
        e.deadline = dl;
        e.ciphertext0 = abi.encodePacked(salt, new bytes(1153));
        e.ciphertext1 = abi.encodePacked(new bytes(1153), salt);
        uint256 d = pool.extHash(e);
        assertEq(pool.extHashHead(_head(e)), d);
        assertTrue(pool.isCanonical(d));
        // The reference: big-endian word i of the keccak, mod p, in lane i.
        bytes32 k = keccak256(
            abi.encode(
                block.chainid, address(pool), recipient, executor, uint256(w0), uint256(w1), uint256(fee),
                uint256(e.feeSlot), uint256(gasDrop), uint256(va), uint256(dl), keccak256(e.ciphertext0),
                keccak256(e.ciphertext1)
            )
        );
        for (uint256 i; i < 8; ++i) {
            uint256 word = uint32(bytes4(k << (32 * i)));
            assertEq((d >> (32 * i)) & 0xffffffff, word % P);
        }

        PrivatePoolV2.TxArgs memory t = _args("pv", nfA, nfB, 1);
        t.slotAssets = [uint32(1), uint32(1)];
        uint256 out0 = uint256(w0) % (1 << 96);
        uint256 out1 = uint256(w1) % (1 << 96);
        uint256[] memory v = pool.publicValues(t, out0, out1, d);
        assertEq(v.length, 58);
        for (uint256 i; i < 8; ++i) {
            assertEq(v[i], (t.root >> (32 * i)) & 0xffffffff);
            assertEq(v[8 + i], (nfA >> (32 * i)) & 0xffffffff);
            assertEq(v[16 + i], (nfB >> (32 * i)) & 0xffffffff);
            assertEq(v[24 + i], (t.commitments[0] >> (32 * i)) & 0xffffffff);
            assertEq(v[32 + i], (t.commitments[1] >> (32 * i)) & 0xffffffff);
            assertEq(v[50 + i], (d >> (32 * i)) & 0xffffffff);
        }
        assertEq(v[40], out0 == 0 ? 0 : 1);
        assertEq(v[45], out1 == 0 ? 0 : 1);
        assertEq(v[41] + (v[42] << 24) + (v[43] << 48) + (v[44] << 72), out0);
        assertEq(v[46] + (v[47] << 24) + (v[48] << 48) + (v[49] << 72), out1);
        for (uint256 q; q < 4; ++q) {
            assertLt(v[41 + q], 1 << 24);
            assertLt(v[46 + q], 1 << 24);
        }
    }
}
