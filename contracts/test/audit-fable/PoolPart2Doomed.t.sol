// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

// audit_fable_pool: reproducer of F-POOL-01 (docs/records/audit-fable/). The REAL
// `PrivatePoolV2Split` with a mock verifier that accepts every proof (PoolAuditBase.sol): the
// issue is in the p00l's own order of checks and payments, not in the proofs.
//
// The relayer is paid only in part 2, and several of part 2's conditions are not checked (or
// cannot be checked) in part 1, or are in the hands of the proof's owner between the two
// transactions. A part 1 then lands (the relayer pays its gas: the larger half of a STARK
// verification plus ~70 kB of calldata), its part 2 can never land, the relayer gets nothing,
// and the proof is burnt (`KeyUsed`).
import {PoolAuditBase} from "./PoolAuditBase.sol";
import {PrivatePoolV2Split} from "../../src/private/v2/PrivatePoolV2Split.sol";
import {PrivatePoolV2} from "../../src/private/v2/PrivatePoolV2.sol";

/// The recipient the note's owner controls: takes ether until its owner says otherwise.
contract AfSwitchRecipient {
    address internal immutable owner = msg.sender;
    bool public closed;

    function close() external {
        require(msg.sender == owner);
        closed = true;
    }

    receive() external payable {
        require(!closed, "closed");
    }
}

contract PoolPart2DoomedTest is PoolAuditBase {
    /// Case 1: the owner switches its recipient between the parts (gasDrop != 0).
    function test_audit_fable_pool_ownerMakesPart2FailAfterPart1() public {
        vm.prank(alice);
        AfSwitchRecipient rcpt = new AfSwitchRecipient();
        PrivatePoolV2.TxArgs memory t = _args("p1", _digest("nf-a"), _digest("nf-b"), 1);
        PrivatePoolV2.ExtData memory e = _ext(address(rcpt), relayer, 5000, 1000, 1 wei);
        vm.deal(relayer, 1 ether);

        // The relayer's simulation of both halves before it sends anything: all fine.
        bytes memory state = pool.part1State(t, _head(e));
        pool.checkPart2(t, e, state);

        vm.prank(relayer);
        bytes32 key = pool.transactPart1(t, _head(e)); // the relayer's gas is spent here
        uint256 until = pool.lockedUntil(_digest("nf-a"));
        assertEq(until, 1030);

        vm.prank(alice);
        rcpt.close(); // one cheap transaction from the owner

        vm.prank(relayer);
        vm.expectRevert(PrivatePoolV2.GasDropFailed.selector);
        pool.transactPart2{value: 1 wei}(t, e, state);

        assertEq(token.balanceOf(relayer), 0, "no fee was paid for part 1");
        assertEq(pool.lockedUntil(_digest("nf-a")), until);
        // After the lock the proof is burnt: the relayer cannot try again even if the recipient reopens.
        vm.roll(until + 1);
        vm.prank(relayer);
        vm.expectRevert(PrivatePoolV2Split.KeyUsed.selector);
        pool.transactPart1(t, _head(e));
        assertEq(pool.pending(key) != 0, true);
    }

    /// Case 2: part 1 does not look at the withdraw reserve; part 2 refuses (`ReserveFloor`).
    /// The tree's size is set by a storage write here (15,728,640 leaves cannot be inserted in a
    /// test); slot 283 holds `size` (low 64 bits) and `rootSeq`.
    function test_audit_fable_pool_part1IgnoresReserveFloor() public {
        uint256 depositLeaves = pool.DEPOSIT_LEAVES();
        uint256 word = uint256(vm.load(address(pool), bytes32(SIZE_SLOT)));
        assertEq(uint64(word), pool.size(), "slot 283 is size");
        vm.store(address(pool), bytes32(SIZE_SLOT), bytes32((word >> 64 << 64) | depositLeaves));
        assertEq(pool.size(), depositLeaves);

        // A private transfer: no outflow but the relayer's fee, below the asset's minimum (1000).
        PrivatePoolV2.TxArgs memory t = _args("p1", _digest("nf-a"), _digest("nf-b"), 1);
        PrivatePoolV2.ExtData memory e = _ext(address(0), relayer, 0, 999, 0);
        (, bytes memory state) = _part1(relayer, t, e); // accepted, locks
        assertEq(pool.lockedUntil(_digest("nf-a")), 1030);
        vm.prank(relayer);
        vm.expectRevert(PrivatePoolV2.ReserveFloor.selector);
        pool.transactPart2(t, e, state);
    }

    /// Case 3: part 1 sees only the ciphertexts' hashes: a hash of a ciphertext of a length the
    /// p00l refuses is accepted in part 1 and can never pass part 2 (`BadCiphertext`).
    function test_audit_fable_pool_part1CannotSeeCiphertextLength() public {
        PrivatePoolV2.TxArgs memory t = _args("p1", _digest("nf-a"), _digest("nf-b"), 1);
        PrivatePoolV2.ExtData memory e = _ext(bob, relayer, 5000, 1000, 0);
        e.ciphertext0 = new bytes(1184);
        (, bytes memory state) = _part1(relayer, t, e);
        vm.prank(relayer);
        vm.expectRevert(PrivatePoolV2.BadCiphertext.selector);
        pool.transactPart2(t, e, state);
    }
}
