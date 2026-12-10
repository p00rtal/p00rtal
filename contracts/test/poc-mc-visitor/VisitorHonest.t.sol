// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {VisitorBase} from "./VisitorBase.sol";

/// The unmutated fixture lands: both exits (real P2 proofs) on A, the route root carried to B,
/// both claims (real P2 proofs) on B, paid out. The baseline every mutation is measured against.
contract VisitorHonest is VisitorBase {
    function setUp() public {
        _setUpVisitor();
        _visitorDeposits();
    }

    function test_dumpInputs() public view {
        _dumpInputs();
    }

    function test_honestExitsThenClaims() public {
        Spend memory e1 = _spendOf("e1");
        (uint256 root,) = pool[A].currentRoot();
        assertEq(e1.t1.root, root, "the fixture's root is A's");
        uint256 v = _num(".value");
        _landExitsAndCarry();
        assertEq(outbox[A].leafCountOf(B), 2);
        assertEq(outbox[A].burnedOut(B, 0), 2 * v);
        Spend memory c1 = _claimSpend("c1");
        Spend memory c2 = _claimSpend("c2");
        _run(pool[B], c1);
        _run(pool[B], c2);
        assertEq(tk[B][0].balanceOf(PAID1), v);
        assertEq(tk[B][0].balanceOf(PAID2), v);
        assertTrue(pool[B].nullifierSpent(_num(".c1.nullifier")));
    }
}
