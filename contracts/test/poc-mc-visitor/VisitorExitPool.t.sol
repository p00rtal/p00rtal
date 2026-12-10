// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {PrivatePoolV2X} from "../../src/multichain/PrivatePoolV2X.sol";
import {VisitorBase} from "./VisitorBase.sol";

/// The exit's visitor-reachable paths on the p00l with the real P2 verifier: every field of a
/// part 1 or a part 2 changed (a relayer or a front-runner substituting the exit's route, amounts,
/// recipient, executor, deadline, ciphertexts, `pB`, `carryFee`, the asset), part 2's proof and
/// state, the two exits' parts swapped, an exit finished as a withdrawal, front-running, replay on
/// the same address on another chain. Each must revert; the honest parts must still land after.
/// AI pre-audit hygiene (AUDIT-ethskills-multichain-visitor-2026-12-08), not a professional audit.
contract VisitorExitPool is VisitorBase {
    function setUp() public {
        _setUpVisitor();
        _visitorDeposits();
        vm.chainId(A);
    }

    function _key(uint8 k) internal pure returns (string memory) {
        return k % 2 == 0 ? "e1" : "e2";
    }

    function test_honestExitControl() public {
        _run(pool[A], _spendOf("e1"));
        _run(pool[A], _spendOf("e2"));
        assertEq(outbox[A].leafCountOf(B), 2);
    }

    /// (a, pool level) Part 1 with one field changed: refused (no lock taken).
    function testFuzz_exitPart1Field(uint8 k, uint8 f, uint256 val) public {
        Spend memory s = _spendOf(_key(k));
        address sender = _mutHead(s.t1, s.h, s.x, true, f, val);
        assertFalse(_p1(pool[A], s, sender), "a changed part 1 landed");
        // Nothing locked: the honest exit lands.
        _run(pool[A], _spendOf(_key(k)));
    }

    /// The relayer-substitution attack: honest part 1, then part 2 with one field changed.
    function testFuzz_exitPart2Field(uint8 k, uint8 f, uint256 val) public {
        Spend memory s = _spendOf(_key(k));
        (bool ok, bytes memory st) = _part1(pool[A], s, VISITOR);
        assertTrue(ok);
        Spend memory m = _spendOf(_key(k));
        address sender = _mutData(m.t2, m.e, m.x, true, f, val);
        assertFalse(_part2(pool[A], m, st, sender), "a changed part 2 landed");
        assertTrue(_part2(pool[A], s, st, VISITOR), "the honest part 2 after");
    }

    /// (b, pool level) Part 2's proof bytes.
    function testFuzz_exitPart2Proof(uint8 k, uint256 pos, uint256 x) public {
        Spend memory s = _spendOf(_key(k));
        (bool ok, bytes memory st) = _part1(pool[A], s, VISITOR);
        assertTrue(ok);
        bytes memory honest = s.t2.proof;
        s.t2.proof = _flip(honest, pos, x);
        assertFalse(_part2(pool[A], s, st, VISITOR));
        s.t2.proof = honest;
        assertTrue(_part2(pool[A], s, st, VISITOR));
    }

    /// (c, pool level) Part 1's state.
    function testFuzz_exitPart2State(uint8 k, uint256 pos, uint256 x) public {
        Spend memory s = _spendOf(_key(k));
        (bool ok, bytes memory st) = _part1(pool[A], s, VISITOR);
        assertTrue(ok);
        assertFalse(_part2(pool[A], s, _flip(st, pos, x), VISITOR));
        assertTrue(_part2(pool[A], s, st, VISITOR));
    }

    /// (d) Both part 1s land (same executor), then every cross combination of part 2: refused;
    /// the honest part 2s then land.
    function test_exitSwapParts() public {
        Spend memory s1 = _spendOf("e1");
        Spend memory s2 = _spendOf("e2");
        (bool ok1, bytes memory st1) = _part1(pool[A], s1, VISITOR);
        (bool ok2, bytes memory st2) = _part1(pool[A], s2, VISITOR);
        assertTrue(ok1 && ok2);
        // E2's arguments and proof on E1's state; E1's arguments on E2's state.
        assertFalse(_part2(pool[A], s2, st1, VISITOR), "E2 on E1's state");
        assertFalse(_part2(pool[A], s1, st2, VISITOR), "E1 on E2's state");
        // E1's arguments with E2's part 2 proof (either state).
        Spend memory m = _spendOf("e1");
        m.t2.proof = s2.t2.proof;
        assertFalse(_part2(pool[A], m, st1, VISITOR), "E1 args, E2 part 2");
        assertFalse(_part2(pool[A], m, st2, VISITOR), "E1 args, E2 part 2, E2 state");
        // E1's proof with E2's exit tuple and ExtData (pB of the other visitor).
        m = _spendOf("e1");
        (m.e, m.x) = (s2.e, s2.x);
        assertFalse(_part2(pool[A], m, st1, VISITOR), "E1 proof, E2 ExtData and Exit");
        assertTrue(_part2(pool[A], s1, st1, VISITOR));
        assertTrue(_part2(pool[A], s2, st2, VISITOR));
    }

    /// An exit's part 1, finished as an ordinary part 2 (to the visitor's own recipient): refused.
    function test_exitFinishedAsWithdrawal() public {
        Spend memory s = _spendOf("e1");
        (bool ok, bytes memory st) = _part1(pool[A], s, VISITOR);
        assertTrue(ok);
        PrivatePoolV2X p = pool[A];
        PrivatePoolV2X.ExtData memory e = s.e;
        vm.prank(VISITOR);
        vm.expectRevert(PrivatePoolV2X.BadRecipient.selector);
        p.transactPart2(s.t2, e, st);
        e.recipient = MALLORY;
        vm.prank(VISITOR);
        (ok,) = address(p).call(abi.encodeCall(p.transactPart2, (s.t2, e, st)));
        assertFalse(ok, "the exit's proof paid out as a withdrawal");
        assertTrue(_part2(p, _spendOf("e1"), st, VISITOR));
    }

    /// Front-running: a stranger cannot send the visitor's part 1 or part 2.
    function test_exitFrontRun() public {
        Spend memory s = _spendOf("e1");
        PrivatePoolV2X p = pool[A];
        vm.prank(MALLORY);
        vm.expectRevert(PrivatePoolV2X.NotExecutor.selector);
        p.transactPart1Exit(s.t1, s.h, s.x);
        (bool ok, bytes memory st) = _part1(p, s, VISITOR);
        assertTrue(ok);
        vm.prank(MALLORY);
        vm.expectRevert(PrivatePoolV2X.NotExecutor.selector);
        p.transactPart2Exit(s.t2, s.e, s.x, st);
        // As the executor named but with the stranger's key: the pending entry is the sender's.
        Spend memory m = _spendOf("e1");
        m.e.executor = MALLORY;
        assertFalse(_part2(p, m, st, MALLORY));
        assertTrue(_part2(p, s, st, VISITOR));
    }

    /// Replay: a landed exit again (refused: spent); the same calls on the same p00l address
    /// under another chain id (the public spokes share every multichain address): refused by the
    /// proof (`extHash` binds `block.chainid`), although the root is there.
    function test_exitReplay() public {
        Spend memory s = _spendOf("e1");
        vm.chainId(B);
        assertFalse(_p1(pool[A], s, VISITOR), "another chain id");
        vm.chainId(A);
        _run(pool[A], s);
        assertFalse(_p1(pool[A], _spendOf("e1"), VISITOR), "a landed exit again");
    }

    /// The claim delay with real proofs: refused until the slot's first write is
    /// `claimDelay + ringStep` old, then the claim lands.
    function test_claimWaitsForTheDelay() public {
        _run(pool[A], _spendOf("e1"));
        _run(pool[A], _spendOf("e2"));
        _carry(A, B);
        vm.chainId(B);
        (,, uint64 at) = pool[B].currentForeignRoot(0);
        Spend memory s = _claimSpend("c1");
        vm.warp(uint256(at) + CLAIM_WAIT - 1);
        vm.prank(VISITOR);
        vm.expectRevert(PrivatePoolV2X.RootTooYoung.selector);
        pool[B].transactPart1(s.t1, s.h);
        vm.warp(uint256(at) + CLAIM_WAIT);
        _run(pool[B], s);
    }

    /// The executor's release, or an expired lock cleared: the same proof cannot be sent again
    /// by that executor (`KeyUsed`); the wallet proves anew (design: "a part 1 whose lock lapsed
    /// becomes a new attempt with a new proof").
    function test_releasedProofIsSpentForItsExecutor() public {
        Spend memory s = _spendOf("e1");
        PrivatePoolV2X p = pool[A];
        bytes memory st = _state(p, s);
        assertTrue(_p1(p, s, VISITOR));
        (uint256 nf0, uint256 nf1) = (s.t1.nullifiers[0], s.t1.nullifiers[1]);
        uint256 until = p.lockedUntil(nf0);
        bytes32 seed;
        assembly ("memory-safe") {
            seed := mload(add(st, 0x20))
        }
        vm.prank(VISITOR);
        p.release(seed, keccak256(st), nf0, nf1, until);
        vm.prank(VISITOR);
        vm.expectRevert(PrivatePoolV2X.KeyUsed.selector);
        p.transactPart1Exit(s.t1, s.h, s.x);
    }
}
