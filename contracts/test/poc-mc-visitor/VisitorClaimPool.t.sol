// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {PrivatePoolV2X} from "../../src/multichain/PrivatePoolV2X.sol";
import {VisitorBase} from "./VisitorBase.sol";

/// The claim's visitor-reachable paths on the destination p00l with the real P2 verifier, after
/// both exits landed and their route root was carried A -> hub -> B and aged: field changes at
/// either part, part 2's proof and state, the two claims' parts swapped, a double claim, the
/// claim delay, the unbound `rootIndex`. AI pre-audit hygiene
/// (AUDIT-ethskills-multichain-visitor-2026-12-08), not a professional audit.
contract VisitorClaimPool is VisitorBase {
    function setUp() public {
        _setUpVisitor();
        _visitorDeposits();
        _landExitsAndCarry();
        vm.chainId(B);
    }

    function _key(uint8 k) internal pure returns (string memory) {
        return k % 2 == 0 ? "c1" : "c2";
    }

    function test_honestClaimControl() public {
        _run(pool[B], _claimSpend("c1"));
        _run(pool[B], _claimSpend("c2"));
        assertEq(tk[B][0].balanceOf(PAID1), _num(".value"));
    }

    function testFuzz_claimPart1Field(uint8 k, uint8 f, uint256 val) public {
        Spend memory s = _claimSpend(_key(k));
        address sender = _mutHead(s.t1, s.h, s.x, false, f, val);
        assertFalse(_p1(pool[B], s, sender), "a changed part 1 landed");
        _run(pool[B], _claimSpend(_key(k)));
    }

    function testFuzz_claimPart2Field(uint8 k, uint8 f, uint256 val) public {
        Spend memory s = _claimSpend(_key(k));
        (bool ok, bytes memory st) = _part1(pool[B], s, VISITOR);
        assertTrue(ok);
        Spend memory m = _claimSpend(_key(k));
        address sender = _mutData(m.t2, m.e, m.x, false, f, val);
        assertFalse(_part2(pool[B], m, st, sender), "a changed part 2 landed");
        assertTrue(_part2(pool[B], s, st, VISITOR), "the honest part 2 after");
    }

    function testFuzz_claimPart2Proof(uint8 k, uint256 pos, uint256 x) public {
        Spend memory s = _claimSpend(_key(k));
        (bool ok, bytes memory st) = _part1(pool[B], s, VISITOR);
        assertTrue(ok);
        bytes memory honest = s.t2.proof;
        s.t2.proof = _flip(honest, pos, x);
        assertFalse(_part2(pool[B], s, st, VISITOR));
        s.t2.proof = honest;
        assertTrue(_part2(pool[B], s, st, VISITOR));
    }

    function testFuzz_claimPart2State(uint8 k, uint256 pos, uint256 x) public {
        Spend memory s = _claimSpend(_key(k));
        (bool ok, bytes memory st) = _part1(pool[B], s, VISITOR);
        assertTrue(ok);
        assertFalse(_part2(pool[B], s, _flip(st, pos, x), VISITOR));
        assertTrue(_part2(pool[B], s, st, VISITOR));
    }

    /// Both claims' part 1s (same executor, same root), then the crossed part 2s: refused.
    function test_claimSwapParts() public {
        Spend memory s1 = _claimSpend("c1");
        Spend memory s2 = _claimSpend("c2");
        (bool ok1, bytes memory st1) = _part1(pool[B], s1, VISITOR);
        (bool ok2, bytes memory st2) = _part1(pool[B], s2, VISITOR);
        assertTrue(ok1 && ok2);
        assertFalse(_part2(pool[B], s2, st1, VISITOR), "C2 on C1's state");
        assertFalse(_part2(pool[B], s1, st2, VISITOR), "C1 on C2's state");
        Spend memory m = _claimSpend("c1");
        m.t2.proof = s2.t2.proof;
        assertFalse(_part2(pool[B], m, st1, VISITOR), "C1 args, C2 part 2");
        // C1's proof paying C2's recipient (a relayer redirecting a payout).
        m = _claimSpend("c1");
        m.e = s2.e;
        assertFalse(_part2(pool[B], m, st1, VISITOR), "C1 proof, C2 ExtData");
        assertTrue(_part2(pool[B], s1, st1, VISITOR));
        assertTrue(_part2(pool[B], s2, st2, VISITOR));
    }

    /// A claimed route note cannot be claimed again (its nullifier), nor the exits replayed here.
    function test_claimTwice() public {
        _run(pool[B], _claimSpend("c1"));
        assertFalse(_p1(pool[B], _claimSpend("c1"), VISITOR), "a second claim");
        // An exit's calls on the destination p00l: its root is not B's.
        assertFalse(_p1(pool[B], _spendOf("e1"), VISITOR));
    }

    /// `rootIndex` is not a public value: any word that names the same slot (junk in the bits
    /// `_checkRoot` ignores) carries the same claim. Harmless (the root is checked against the
    /// slot it names), recorded as informational.
    function test_claimRootIndexIsNotBound() public {
        Spend memory s = _claimSpend("c1");
        uint256 ri = s.t1.rootIndex;
        uint256 junk = ri | (uint256(0xdead) << 140) | (uint256(7) << 64) | (FOREIGN_FLAG_ROUTE_JUNK);
        s.t1.rootIndex = junk;
        s.t2.rootIndex = junk + 64 * 5;
        _run(pool[B], s);
        assertEq(tk[B][0].balanceOf(PAID1), _num(".value"));
    }

    uint256 internal constant FOREIGN_FLAG_ROUTE_JUNK = uint256(1) << 200;
}
