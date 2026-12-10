// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, Vm, console2} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {TestAsset} from "../../src/TestAsset.sol";
import {PoolStarkVerifierP2} from "../../src/stark/PoolStarkVerifierP2.sol";
import {StarkVerifier5} from "../../src/stark/StarkVerifier5.sol";
import {PrivatePoolV2, IPoolStarkVerifier} from "../../src/private/v2/PrivatePoolV2.sol";
import {PrivatePoolV2Split} from "../../src/private/v2/PrivatePoolV2Split.sol";

/// The P2 two-transaction pool (DECISIONS 2026-12-07, an internal record §7; local
/// testing): real P2 proofs from `crates/p00r-pool-stark` cut in two by
/// `p00r_stark::calldata::split_calldata_zk`, through `PrivatePoolV2Split` and
/// `PoolStarkVerifierP2`. The honest path (a transfer and a withdrawal), each part's size and
/// gas, and the attacks on the split: part 1 replayed by another sender, part 2 from another
/// sender, part 2 with another proof's half or a forged state, part 2 after expiry, a double spend
/// during the lock, lock griefing (bounded: one lock per proof), a reorg of part 1, fee
/// front-running, and the one-transaction `transact` refused.
///
/// Fixtures: `test/fixtures/stark/pool-v2-split`, made for this test's pool address with the
/// relayer as `executor` by
///   cd crates/p00r-pool-stark && cargo run --offline -j2 --release --features params-p2 --bin poolgen -- \
///     fixtures ../../contracts/test/fixtures/stark/pool-v2-split 31337 \
///     0xc7183455a4C133Ae270771860664b6B7ec320bB1 0x00000000000000000000000000000000000beef1 \
///     0x000000000000000000000000000000000005e1a7
/// (the pool is this contract's 5th creation; `test_fixtureAddress` checks it).
contract PrivatePoolV2SplitTest is Test {
    string constant DIR = "test/fixtures/stark/pool-v2-split/";
    address constant RECIPIENT = address(0xbeef1);
    address constant ALICE = address(0xa11ce);
    address constant RELAYER = address(0x5e1a7);
    address constant OTHER = address(0x0ffe4);
    /// The signed transaction around the call (nonce, fees, gas, to, value, chain id, empty
    /// access list, signature, length prefixes): 116 B, measured by the Base Sepolia probe
    /// (RECORD-p2-local-rehearsal-2026-12-06, addendum).
    uint256 constant ENVELOPE = 116;
    /// The target of an internal record §2 for each signed transaction.
    uint256 constant TARGET = 120_000;

    TestAsset t1;
    TestAsset t2;
    address hasher;
    PoolStarkVerifierP2 verifier;
    PrivatePoolV2Split pool;
    string json;

    function setUp() public {
        t1 = new TestAsset("test one", "ONE", 6, address(this), type(uint96).max);
        t2 = new TestAsset("test two", "TWO", 6, address(this), type(uint96).max);
        // Built by `forge build` (test/p2split/HasherArtifact.sol): `forge test --match-contract`
        // compiles only what the test imports, and importing the hasher (compiled without via-IR)
        // would pull the test into its compilation unit.
        hasher = deployCode("out/p2split-build/Poseidon2BB24Hasher.sol/Poseidon2BB24Hasher.json");
        verifier = new PoolStarkVerifierP2();
        IERC20[] memory toks = new IERC20[](2);
        toks[0] = t1;
        toks[1] = t2;
        uint256[] memory dc = new uint256[](2);
        dc[0] = 1e12;
        dc[1] = 1e12;
        uint256[] memory pc = new uint256[](2);
        pc[0] = 1e13;
        pc[1] = 1e13;
        uint256[] memory md = new uint256[](2);
        md[0] = 1e5;
        md[1] = 1e5;
        pool = new PrivatePoolV2Split(IPoolStarkVerifier(address(verifier)), hasher, toks, dc, pc, md);
        json = vm.readFile(string.concat(DIR, "scenario.json"));
        t1.mint(ALICE, 1e12);
        t2.mint(ALICE, 1e12);
        vm.startPrank(ALICE);
        t1.approve(address(pool), type(uint256).max);
        t2.approve(address(pool), type(uint256).max);
        vm.stopPrank();
        vm.roll(1000);
    }

    // ------------------------------------------------------------------ helpers

    function _u(string memory key) internal view returns (uint256) {
        return vm.parseJsonUint(json, string.concat(".", key));
    }

    function _ct(uint8 b) internal pure returns (bytes memory c) {
        c = new bytes(1185);
        for (uint256 i; i < c.length; ++i) {
            c[i] = bytes1(b);
        }
    }

    function _deposits() internal {
        for (uint256 i; i < 3; ++i) {
            string memory k = string.concat("d", vm.toString(i), "_");
            vm.prank(ALICE);
            (uint256 cm,) = pool.deposit(uint32(_u(string.concat(k, "asset"))), uint96(_u(string.concat(k, "amount"))), _u(string.concat(k, "p")), _ct(9));
            assertEq(cm, _u(string.concat(k, "cm")), "on-chain commitment = the prover's");
        }
    }

    /// A fixture's arguments as the wallet sends them (`slotAssets` 0 where nothing leaves), with
    /// `t.proof` = the part asked (1, 2, or 0: the one-transaction calldata).
    function _args(string memory name, uint256 part)
        internal
        view
        returns (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e)
    {
        string memory k = string.concat(name, "_");
        t.proof = vm.readFileBinary(string.concat(DIR, name, part == 0 ? ".bin" : part == 1 ? ".p1" : ".p2"));
        t.root = _u(string.concat(k, "root"));
        t.rootIndex = _u(string.concat(k, "rootSeq")) % 256;
        t.nullifiers = [_u(string.concat(k, "nf0")), _u(string.concat(k, "nf1"))];
        t.commitments = [_u(string.concat(k, "cm0")), _u(string.concat(k, "cm1"))];
        t.slotAssets = [uint32(_u(string.concat(k, "slot0"))), uint32(_u(string.concat(k, "slot1")))];
        e.recipient = vm.parseJsonAddress(json, string.concat(".", k, "recipient"));
        e.executor = vm.parseJsonAddress(json, ".executor");
        e.withdraw0 = uint96(_u(string.concat(k, "withdraw0")));
        e.withdraw1 = uint96(_u(string.concat(k, "withdraw1")));
        e.fee = uint96(_u(string.concat(k, "fee")));
        e.feeSlot = uint8(_u(string.concat(k, "feeSlot")));
        e.deadline = uint64(_u(string.concat(k, "deadline")));
        e.ciphertext0 = _ct(1);
        e.ciphertext1 = _ct(2);
    }

    function _head(PrivatePoolV2.ExtData memory e) internal pure returns (PrivatePoolV2Split.ExtHead memory h) {
        h = PrivatePoolV2Split.ExtHead({
            recipient: e.recipient,
            executor: e.executor,
            withdraw0: e.withdraw0,
            withdraw1: e.withdraw1,
            fee: e.fee,
            feeSlot: e.feeSlot,
            gasDrop: e.gasDrop,
            validAfter: e.validAfter,
            deadline: e.deadline,
            ciphertextHash0: keccak256(e.ciphertext0),
            ciphertextHash1: keccak256(e.ciphertext1)
        });
    }

    /// Part 1 from `from`; returns the state part 2 needs (from the verifier, as the relayer
    /// reads it with an eth_call before sending) and the execution gas.
    function _part1(string memory name, address from) internal returns (bytes memory state, uint256 used) {
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args(name, 1);
        state = _state(name);
        vm.prank(from);
        uint256 g = gasleft();
        pool.transactPart1(t, _head(e));
        used = g - gasleft();
    }

    function _state(string memory name) internal view returns (bytes memory) {
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args(name, 1);
        uint256 out0 = uint256(e.withdraw0) + (e.feeSlot == 0 ? e.fee : 0);
        uint256 out1 = uint256(e.withdraw1) + (e.feeSlot == 1 ? e.fee : 0);
        return verifier.verifyPart1(t.proof, pool.publicValues(t, out0, out1, pool.extHash(e)));
    }

    function _part2(string memory name, address from, bytes memory state) internal returns (uint256 used) {
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args(name, 2);
        vm.prank(from);
        uint256 g = gasleft();
        pool.transactPart2(t, e, state);
        used = g - gasleft();
    }

    function _calldataGas(bytes memory input) internal pure returns (uint256 gas164, uint256 floor) {
        uint256 nz;
        for (uint256 i; i < input.length; ++i) {
            if (input[i] != 0) {
                gas164 += 16;
                ++nz;
            } else {
                gas164 += 4;
            }
        }
        floor = 10 * (4 * nz + (input.length - nz));
    }

    /// The signed transaction's size and gas for one part; asserts the size target.
    function _report(string memory what, bytes memory input, uint256 exec) internal pure returns (uint256 txGas) {
        (uint256 g164, uint256 floor) = _calldataGas(input);
        txGas = 21_000 + g164 + exec;
        if (txGas < 21_000 + floor) txGas = 21_000 + floor;
        console2.log(what);
        console2.log("  signed transaction bytes (calldata + 116)", input.length + ENVELOPE);
        console2.log("  execution gas (in-test call)", exec);
        console2.log("  transaction gas", txGas);
        assertLe(input.length + ENVELOPE, TARGET, "a part over the 120,000-byte target");
    }

    function _key(bytes memory state, address from) internal pure returns (bytes32 seed, bytes32 key) {
        assembly ("memory-safe") {
            seed := mload(add(state, 0x20))
        }
        key = keccak256(abi.encode(seed, from));
    }

    // ------------------------------------------------------------------ shape

    function test_fixtureAddress() public view {
        assertEq(address(pool), vm.parseJsonAddress(json, ".pool"), "regenerate the fixtures for this pool address");
        assertEq(vm.parseJsonAddress(json, ".executor"), RELAYER);
        assertEq(verifier.NUM_QUERIES(), 46);
        assertEq(pool.LOCK_BLOCKS(), 30);
    }

    function test_extHashHeadIsExtHash() public view {
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args("withdraw", 1);
        assertEq(pool.extHashHead(_head(e)), pool.extHash(e));
        assertEq(keccak256(pool.part1State(t, _head(e))), keccak256(_state("withdraw")), "part1State = verifyPart1");
    }

    // ------------------------------------------------------------------ honest

    function test_honestSplitTransferAndWithdraw() public {
        _deposits();
        uint256 sum1;
        uint256 sum2;
        // Transfer: part 1, part 2 one block later.
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args("transfer", 1);
        (bytes memory state, uint256 g1) = _part1("transfer", RELAYER);
        sum1 += _report("transfer part 1", abi.encodeCall(PrivatePoolV2Split.transactPart1, (t, _head(e))), g1);
        (, bytes32 key) = _key(state, RELAYER);
        assertTrue(pool.pending(key) != 0, "an entry");
        assertEq(pool.lockedUntil(t.nullifiers[0]), block.number + 30);
        vm.roll(block.number + 1);
        uint256 g2 = _part2("transfer", RELAYER, state);
        (t, e) = _args("transfer", 2);
        sum2 += _report("transfer part 2", abi.encodeCall(PrivatePoolV2Split.transactPart2, (t, e, state)), g2);
        assertTrue(pool.nullifierSpent(t.nullifiers[0]) && pool.nullifierSpent(t.nullifiers[1]));
        assertEq(pool.pending(key), 0, "the entry deleted");
        assertEq(pool.lockedUntil(t.nullifiers[0]), 0, "the lock deleted");
        (uint256 root,) = pool.currentRoot();
        assertEq(root, _u("withdraw_root"), "root after the transfer");

        // Withdrawal: the recipient and the relayer are paid in part 2.
        (t, e) = _args("withdraw", 1);
        (state, g1) = _part1("withdraw", RELAYER);
        sum1 += _report("withdraw part 1", abi.encodeCall(PrivatePoolV2Split.transactPart1, (t, _head(e))), g1);
        assertEq(t2.balanceOf(RELAYER), 0, "nothing paid in part 1");
        vm.roll(block.number + 1);
        g2 = _part2("withdraw", RELAYER, state);
        (t, e) = _args("withdraw", 2);
        sum2 += _report("withdraw part 2", abi.encodeCall(PrivatePoolV2Split.transactPart2, (t, e, state)), g2);
        assertEq(t2.balanceOf(RECIPIENT), e.withdraw0, "recipient paid");
        assertEq(t2.balanceOf(RELAYER), e.fee, "relayer paid its fee");
        assertEq(pool.size(), 7);
        console2.log("mean transaction gas, part 1 / part 2 / both", sum1 / 2, sum2 / 2, (sum1 + sum2) / 2);
        // The one-transaction calldata, for comparison (refused in this pool).
        (t, e) = _args("withdraw", 0);
        console2.log("one-transaction signed bytes (refused here)", abi.encodeCall(PrivatePoolV2.transact, (t, e)).length + ENVELOPE);
    }

    /// The relayer's preflight views: `checkPart2` accepts the honest half and refuses another
    /// state; part 2's gas above `checkPart2`'s is the pool's effects (the relayer's
    /// `SPLIT_PART2_OVERHEAD` must cover it).
    function test_checkPart2AndPart2Overhead() public {
        _deposits();
        (bytes memory state,) = _part1("transfer", RELAYER);
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args("transfer", 2);
        uint256 g = gasleft();
        pool.checkPart2(t, e, state);
        uint256 view2 = g - gasleft();
        bytes memory other = _state("withdraw");
        vm.expectRevert(StarkVerifier5.SplitStateMismatch.selector);
        pool.checkPart2(t, e, other);
        vm.roll(block.number + 1);
        uint256 g2 = _part2("transfer", RELAYER, state);
        console2.log("checkPart2 gas, transactPart2 gas, overhead", view2, g2, g2 - view2);
        assertLt(g2 - view2, 650_000, "part 2 effects above its verification");
    }

    // ------------------------------------------------------------------ attacks

    /// `transact` in one transaction is refused: nothing spends a note outside the two parts.
    function test_oneTransactionTransactIsRefused() public {
        _deposits();
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args("transfer", 0);
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2Split.SplitOnly.selector);
        pool.transact(t, e);
    }

    /// Part 1 replayed by another sender: the proof binds `executor` (the relayer), so another
    /// sender is refused before any verification, and an `ExtHead` naming no executor is refused.
    function test_part1ReplayByAnotherSenderIsRefused() public {
        _deposits();
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args("transfer", 1);
        vm.prank(OTHER);
        vm.expectRevert(PrivatePoolV2.NotExecutor.selector);
        pool.transactPart1(t, _head(e));
        // Naming the copier as executor changes extHash: the proof no longer verifies.
        PrivatePoolV2Split.ExtHead memory h = _head(e);
        h.executor = OTHER;
        vm.prank(OTHER);
        vm.expectRevert();
        pool.transactPart1(t, h);
        h.executor = address(0);
        vm.prank(OTHER);
        vm.expectRevert(PrivatePoolV2.NotExecutor.selector);
        pool.transactPart1(t, h);
        // The relayer's own part 1 is unaffected.
        _part1("transfer", RELAYER);
    }

    /// The transfer done (so the withdrawal's root is the pool's).
    function _transferDone() internal {
        _deposits();
        (bytes memory state,) = _part1("transfer", RELAYER);
        vm.roll(block.number + 1);
        _part2("transfer", RELAYER, state);
    }

    /// Part 2 from a different sender (fee front-running): refused (not the executor; and the
    /// entry is filed under part 1's sender); the fee goes only to the relayer, in its part 2.
    function test_part2FromAnotherSenderIsRefused() public {
        _transferDone();
        (bytes memory state,) = _part1("withdraw", RELAYER);
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args("withdraw", 2);
        vm.prank(OTHER);
        vm.expectRevert(PrivatePoolV2.NotExecutor.selector);
        pool.transactPart2(t, e, state);
        assertEq(t2.balanceOf(OTHER), 0);
        _part2("withdraw", RELAYER, state);
        assertEq(t2.balanceOf(RELAYER), e.fee, "the relayer, and only it, is paid");
    }

    /// Part 2 with another proof's half, a forged state, changed ExtData or other nullifiers: each
    /// refused; the honest part 2 then lands.
    function test_part2WithAnotherHalfOrStateIsRefused() public {
        _deposits();
        (bytes memory state,) = _part1("transfer", RELAYER);
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args("transfer", 2);
        // (a) Part 2 of another proof of the same spend (transferAgain): its upper half opens
        // other indices of other trees than the state's.
        PrivatePoolV2.TxArgs memory ta = _copyArgs(t);
        ta.proof = vm.readFileBinary(string.concat(DIR, "transferAgain.p2"));
        vm.prank(RELAYER);
        vm.expectRevert();
        pool.transactPart2(ta, e, state);
        // (b) Part 2 of another statement (the withdrawal's).
        ta.proof = vm.readFileBinary(string.concat(DIR, "withdraw.p2"));
        vm.prank(RELAYER);
        vm.expectRevert();
        pool.transactPart2(ta, e, state);
        // (c) This proof's part 2, one bit changed.
        ta.proof = vm.readFileBinary(string.concat(DIR, "transfer.p2"));
        ta.proof[ta.proof.length / 2] ^= 0x01;
        vm.prank(RELAYER);
        vm.expectRevert();
        pool.transactPart2(ta, e, state);
        // (d) The state forged (any one word): no such entry.
        for (uint256 w = 0; w < state.length / 32; ++w) {
            bytes memory s2 = bytes.concat(state);
            s2[32 * w + 31] ^= 0x01;
            vm.prank(RELAYER);
            vm.expectRevert(PrivatePoolV2Split.NoPending.selector);
            pool.transactPart2(t, e, s2);
        }
        // (e) Another proof's state (transferAgain's), never begun: no such entry.
        bytes memory other = _state("transferAgain");
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2Split.NoPending.selector);
        pool.transactPart2(t, e, other);
        // (f) The ExtData changed (another ciphertext): extHash, so the public values, differ.
        PrivatePoolV2.ExtData memory e2 = _copyExt(e);
        e2.ciphertext1 = _ct(3);
        vm.prank(RELAYER);
        vm.expectRevert(StarkVerifier5.SplitStateMismatch.selector);
        pool.transactPart2(t, e2, state);
        // (g) The nullifiers swapped: not the entry's.
        PrivatePoolV2.TxArgs memory t3 = _copyArgs(t);
        t3.nullifiers = [t.nullifiers[1], t.nullifiers[0]];
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2Split.NoPending.selector);
        pool.transactPart2(t3, e, state);
        // (h) A commitment changed: the public values differ from part 1's.
        t3 = _copyArgs(t);
        t3.commitments[0] = t.commitments[1];
        vm.prank(RELAYER);
        vm.expectRevert(StarkVerifier5.SplitStateMismatch.selector);
        pool.transactPart2(t3, e, state);
        // The honest part 2.
        _part2("transfer", RELAYER, state);
    }

    function _copyArgs(PrivatePoolV2.TxArgs memory t) internal pure returns (PrivatePoolV2.TxArgs memory c) {
        c.proof = bytes.concat(t.proof);
        c.root = t.root;
        c.rootIndex = t.rootIndex;
        c.nullifiers = [t.nullifiers[0], t.nullifiers[1]];
        c.commitments = [t.commitments[0], t.commitments[1]];
        c.slotAssets = [t.slotAssets[0], t.slotAssets[1]];
    }

    function _copyExt(PrivatePoolV2.ExtData memory e) internal pure returns (PrivatePoolV2.ExtData memory c) {
        c = PrivatePoolV2.ExtData({
            recipient: e.recipient,
            executor: e.executor,
            withdraw0: e.withdraw0,
            withdraw1: e.withdraw1,
            fee: e.fee,
            feeSlot: e.feeSlot,
            gasDrop: e.gasDrop,
            validAfter: e.validAfter,
            deadline: e.deadline,
            ciphertext0: bytes.concat(e.ciphertext0),
            ciphertext1: bytes.concat(e.ciphertext1)
        });
    }

    /// Part 2 after the lock: refused; the entry can then be cleared by anyone (the locks' storage
    /// refunded), the same proof can never lock again, and the note is free for another proof.
    function test_part2AfterExpiryAndTheLockBound() public {
        _deposits();
        (bytes memory state,) = _part1("transfer", RELAYER);
        (, bytes32 key) = _key(state, RELAYER);
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args("transfer", 2);
        uint256 until = pool.lockedUntil(t.nullifiers[0]);
        assertEq(until, block.number + 30);
        assertEq(pool.lockedUntil(t.nullifiers[1]), until);
        // Clearing before the end is refused.
        vm.expectRevert(PrivatePoolV2Split.NotExpired.selector);
        pool.clearExpired(key, keccak256(state), t.nullifiers[0], t.nullifiers[1], until);
        // Part 2 in the lock's last block lands (shown on a snapshot); one block later it does not.
        uint256 snap = vm.snapshotState();
        vm.roll(until);
        _part2("transfer", RELAYER, state);
        vm.revertToState(snap);
        vm.roll(until + 1);
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2Split.Expired.selector);
        pool.transactPart2(t, e, state);
        // The same proof cannot lock the note again: a relayer that never sends part 2 holds a
        // note for at most LOCK_BLOCKS per proof the owner gave it.
        (PrivatePoolV2.TxArgs memory t1p, PrivatePoolV2.ExtData memory e1) = _args("transfer", 1);
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2Split.KeyUsed.selector);
        pool.transactPart1(t1p, _head(e1));
        // Anyone clears it; the key stays used.
        vm.prank(OTHER);
        uint256 g = gasleft();
        pool.clearExpired(key, keccak256(state), t.nullifiers[0], t.nullifiers[1], until);
        console2.log("clearExpired execution gas (refunds not counted)", g - gasleft());
        assertEq(pool.lockedUntil(t.nullifiers[0]), 0);
        assertEq(pool.pending(key), bytes32(uint256(1)));
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2Split.KeyUsed.selector);
        pool.transactPart1(t1p, _head(e1));
        vm.expectRevert(PrivatePoolV2Split.NoPending.selector);
        pool.clearExpired(key, keccak256(state), t.nullifiers[0], t.nullifiers[1], until);
        // Another proof of the same spend (the owner's, proved again) goes through.
        (bytes memory state2,) = _part1("transferAgain", RELAYER);
        vm.roll(block.number + 1);
        _part2("transferAgain", RELAYER, state2);
        assertTrue(pool.nullifierSpent(t.nullifiers[0]));
    }

    /// After expiry, a second proof of the same spend locks the note; the first proof's part 2,
    /// though its own state and nullifiers are presented, finds no entry (the lock's end is the
    /// second's), and clearing the first does not touch the second's locks.
    function test_aStaleEntryCannotUseALaterLock() public {
        _deposits();
        (bytes memory state,) = _part1("transfer", RELAYER);
        (, bytes32 key) = _key(state, RELAYER);
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args("transfer", 2);
        uint256 until = pool.lockedUntil(t.nullifiers[0]);
        vm.roll(until + 1);
        _part1("transferAgain", RELAYER);
        uint256 until2 = pool.lockedUntil(t.nullifiers[0]);
        assertEq(until2, until + 31);
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2Split.NoPending.selector);
        pool.transactPart2(t, e, state);
        pool.clearExpired(key, keccak256(state), t.nullifiers[0], t.nullifiers[1], until);
        assertEq(pool.lockedUntil(t.nullifiers[0]), until2, "the later lock is kept");
    }

    /// A double spend during the lock: another part 1 spending a locked nullifier is refused
    /// (before verification), up to the lock's last block, as is `transact`; once part 2 lands,
    /// the nullifiers are spent.
    function test_doubleSpendDuringTheLockIsRefused() public {
        _deposits();
        (bytes memory state,) = _part1("transfer", RELAYER);
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args("transferAgain", 1);
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2Split.NullifierLocked.selector);
        pool.transactPart1(t, _head(e));
        // The unbalanced proof spends the same two notes.
        (PrivatePoolV2.TxArgs memory tu, PrivatePoolV2.ExtData memory eu) = _args("unbalanced", 1);
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2Split.NullifierLocked.selector);
        pool.transactPart1(tu, _head(eu));
        vm.roll(block.number + 30);
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2Split.NullifierLocked.selector);
        pool.transactPart1(t, _head(e));
        (PrivatePoolV2.TxArgs memory t0, PrivatePoolV2.ExtData memory e0) = _args("transfer", 0);
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2Split.SplitOnly.selector);
        pool.transact(t0, e0);
        _part2("transfer", RELAYER, state);
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2.NullifierSpent.selector);
        pool.transactPart1(t, _head(e));
    }

    /// The unbalanced proof (outputs one more than inputs) is refused by the split, as by the one
    /// transaction verifier: in part 1 or in part 2.
    function test_unbalancedProofIsRefusedSplit() public {
        _deposits();
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args("unbalanced", 1);
        vm.prank(RELAYER);
        try pool.transactPart1(t, _head(e)) {
            (PrivatePoolV2.TxArgs memory tp, PrivatePoolV2.ExtData memory ep) = _args("unbalanced", 2);
            bytes memory state = _state("unbalanced");
            vm.prank(RELAYER);
            vm.expectRevert();
            pool.transactPart2(tp, ep, state);
            console2.log("unbalanced: part 1 passed, part 2 refused");
        } catch (bytes memory err) {
            console2.log("unbalanced: part 1 refused");
            console2.logBytes(err);
        }
        assertFalse(pool.nullifierSpent(t.nullifiers[0]));
    }

    /// A reorg drops part 1: part 2 (the same sender's next nonce, so never mined without it)
    /// finds no entry; part 1 included again, in a later block, and part 2 lands (part 2 takes
    /// no block number: the lock's end is read from storage).
    function test_reorgOfPart1() public {
        _deposits();
        uint256 snap = vm.snapshotState();
        (bytes memory state,) = _part1("transfer", RELAYER);
        vm.revertToState(snap);
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args("transfer", 2);
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2Split.NoPending.selector);
        pool.transactPart2(t, e, state);
        vm.roll(block.number + 5);
        _part1("transfer", RELAYER);
        vm.roll(block.number + 1);
        _part2("transfer", RELAYER, state);
        assertTrue(pool.nullifierSpent(t.nullifiers[0]));
    }

    /// Part 1 checks what `transact` checks before verifying (the window, the root, the
    /// nullifiers, canonical encodings, the asset slots); part 2 its gas drop and ciphertexts.
    function test_cheapChecks() public {
        _deposits();
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args("transfer", 1);
        PrivatePoolV2Split.ExtHead memory h = _head(e);
        h.deadline = uint64(block.timestamp - 1);
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2.OutsideWindow.selector);
        pool.transactPart1(t, h);
        PrivatePoolV2.TxArgs memory tm = _copyArgs(t);
        tm.root = t.root + 1;
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2.UnknownRoot.selector);
        pool.transactPart1(tm, _head(e));
        tm = _copyArgs(t);
        tm.nullifiers[1] = t.nullifiers[0];
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2.NullifierSpent.selector);
        pool.transactPart1(tm, _head(e));
        tm = _copyArgs(t);
        tm.slotAssets[0] = 1;
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2.AssetNamed.selector);
        pool.transactPart1(tm, _head(e));
        tm = _copyArgs(t);
        tm.nullifiers[0] = t.nullifiers[0] | 0xffffffff;
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2.NonCanonical.selector);
        pool.transactPart1(tm, _head(e));
        (bytes memory state,) = _part1("transfer", RELAYER);
        (t, e) = _args("transfer", 2);
        vm.deal(RELAYER, 1 ether);
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2.BadGasDrop.selector);
        pool.transactPart2{value: 1}(t, e, state);
        e.ciphertext0 = new bytes(10);
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2.BadCiphertext.selector);
        pool.transactPart2(t, e, state);
    }
}
