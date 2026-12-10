// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, console2} from "forge-std/Test.sol";
import {PrivatePoolV2, IPoolStarkVerifier} from "../../../src/private/v2/PrivatePoolV2.sol";
import {PrivatePoolV2Split} from "../../../src/private/v2/PrivatePoolV2Split.sol";
import {TestAsset} from "../../../src/TestAsset.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IP2Split} from "./IP2Split.sol";

/// AUDIT-ethskills-multichain-visitor-2026-12-08: a mechanical copy of test/p2split/P2SplitStateMachine.t.sol
/// (at 46600472b) whose only changes are: the verifier deployed from the 308f9baa artifact
/// (`deployCode("out/mcpilot/PoolStarkVerifierP2.json")`, the same CREATE from this contract, so the
/// pool is still its 5th creation; PoolStarkVerifierP2.sol, StarkVerifier5.sol and BabyBear5.sol are
/// unchanged since 308f9baa), the selector `SplitStateMismatch()` spelled out, the hasher read from the
/// multichain build, and the names. It never compiles a STARK verifier.
/// The split's state machine (an internal record §3; local testing): the
/// reviewer's scenarios that `PrivatePoolV2Split.t.sol` does not already pin, on the same real P2
/// fixtures and the same pool address (its set-up and helpers copied, so the pool is again this
/// contract's 5th creation; the three deposits are made in `setUp`). New here:
/// - cross-chain and cross-pool replay of part 1, and a chain change between the parts;
/// - part 1 leaves nothing spendable or usable (nullifiers, leaves, root, totals, balances);
/// - the expiry/finalize race, fuzzed over the block of part 2: exactly one of part 2 and
///   `clearExpired` can succeed in any block;
/// - splicing across two proofs of the same spend (every state x half pairing; only the live
///   entry's own pair lands), which also covers an adaptive choice of the second half;
/// - an invariant run over random parts, senders, clears and block rolls (`SplitHandler`).
contract P2SplitStateMachineArtifactTest is Test {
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
    IP2Split verifier;
    PrivatePoolV2Split pool;
    SplitHandler handler;
    string json;

    function setUp() public {
        t1 = new TestAsset("test one", "ONE", 6, address(this), type(uint96).max);
        t2 = new TestAsset("test two", "TWO", 6, address(this), type(uint96).max);
        // Built by `forge build` (test/p2split/HasherArtifact.sol): `forge test --match-contract`
        // compiles only what the test imports, and importing the hasher (compiled without via-IR)
        // would pull the test into its compilation unit.
        hasher = deployCode("out/multichain-build/Poseidon2BB24Hasher.sol/Poseidon2BB24Hasher.json");
        verifier = IP2Split(deployCode("out/mcpilot/PoolStarkVerifierP2.json"));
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
        _deposits();
        handler = new SplitHandler(this, pool, t1, t2);
        targetContract(address(handler));
        bytes4[] memory sel = new bytes4[](4);
        sel[0] = SplitHandler.part1.selector;
        sel[1] = SplitHandler.part2.selector;
        sel[2] = SplitHandler.clear.selector;
        sel[3] = SplitHandler.roll.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: sel}));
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

    // ------------------------------------------------------------------ helpers for the handler

    function args(string memory name, uint256 part)
        external
        view
        returns (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e)
    {
        return _args(name, part);
    }

    function head(PrivatePoolV2.ExtData memory e) external pure returns (PrivatePoolV2Split.ExtHead memory) {
        return _head(e);
    }

    function stateOf(string memory name) external view returns (bytes memory) {
        return _state(name);
    }

    function test_fixtureAddress() public view {
        assertEq(address(pool), vm.parseJsonAddress(json, ".pool"));
    }

    // ------------------------------------------------------------------ replay across chains and pools

    /// Part 1 sent on another chain id (the same pool address, e.g. a CREATE2 twin): `extHash`
    /// binds `block.chainid`, so the public values differ and the proof fails before any lock.
    function test_crossChainReplayOfPart1IsRefused() public {
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args("transfer", 1);
        vm.chainId(8453);
        vm.prank(RELAYER);
        vm.expectRevert();
        pool.transactPart1(t, _head(e));
        assertEq(pool.lockedUntil(t.nullifiers[0]), 0, "nothing locked");
        vm.chainId(31337);
        _part1("transfer", RELAYER);
    }

    /// Part 1 landed on this chain, then part 2 presented where `block.chainid` differs: the
    /// public values' hash in the state no longer matches (`SplitStateMismatch`).
    function test_chainChangeBetweenThePartsIsRefused() public {
        (bytes memory state,) = _part1("transfer", RELAYER);
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args("transfer", 2);
        vm.chainId(421614);
        vm.roll(vm.getBlockNumber() + 1);
        vm.prank(RELAYER);
        vm.expectRevert(bytes4(keccak256("SplitStateMismatch()")));
        pool.transactPart2(t, e, state);
        vm.chainId(31337);
        _part2("transfer", RELAYER, state);
    }

    /// Part 1 sent to another split pool on the same chain (same verifier, same tokens): `extHash`
    /// binds the pool's address. The other pool has the deposits' root too, so only the binding
    /// refuses it.
    function test_otherPoolSameChainIsRefused() public {
        IERC20[] memory toks = new IERC20[](2);
        toks[0] = t1;
        toks[1] = t2;
        uint256[] memory caps = new uint256[](2);
        caps[0] = 1e13;
        caps[1] = 1e13;
        uint256[] memory md = new uint256[](2);
        md[0] = 1e5;
        md[1] = 1e5;
        PrivatePoolV2Split twin = new PrivatePoolV2Split(IPoolStarkVerifier(address(verifier)), hasher, toks, caps, caps, md);
        vm.startPrank(ALICE);
        t1.approve(address(twin), type(uint256).max);
        t2.approve(address(twin), type(uint256).max);
        for (uint256 i; i < 3; ++i) {
            string memory k = string.concat("d", vm.toString(i), "_");
            twin.deposit(uint32(_u(string.concat(k, "asset"))), uint96(_u(string.concat(k, "amount"))), _u(string.concat(k, "p")), _ct(9));
        }
        vm.stopPrank();
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args("transfer", 1);
        (uint256 twinRoot,) = twin.currentRoot();
        assertEq(twinRoot, t.root, "same root in the twin");
        vm.prank(RELAYER);
        vm.expectRevert();
        twin.transactPart1(t, _head(e));
        assertEq(twin.lockedUntil(t.nullifiers[0]), 0);
    }

    // ------------------------------------------------------------------ nothing usable before part 2

    /// After part 1 nothing a spend changes has changed: no nullifier spent, no leaf, no root,
    /// totals and balances unchanged, no fee paid; the outputs are not in the tree (a spend of them
    /// names an unknown root); deposits by others still work.
    function test_part1LeavesNothingSpendable() public {
        (PrivatePoolV2.TxArgs memory t,) = _args("transfer", 1);
        uint64 size0 = pool.size();
        (uint256 root0,) = pool.currentRoot();
        uint256 tot1 = pool.totals(1);
        uint256 tot2 = pool.totals(2);
        uint256 bal1 = t1.balanceOf(address(pool));
        uint256 bal2 = t2.balanceOf(address(pool));
        _part1("transfer", RELAYER);
        assertFalse(pool.nullifierSpent(t.nullifiers[0]) || pool.nullifierSpent(t.nullifiers[1]), "not consumed");
        assertEq(pool.size(), size0, "no leaf");
        (uint256 root1,) = pool.currentRoot();
        assertEq(root1, root0, "no root");
        assertEq(pool.totals(1), tot1);
        assertEq(pool.totals(2), tot2);
        assertEq(t1.balanceOf(address(pool)), bal1);
        assertEq(t2.balanceOf(address(pool)), bal2);
        assertEq(t1.balanceOf(RELAYER) + t2.balanceOf(RELAYER), 0, "no fee in part 1");
        // The transfer's outputs are spent by the withdrawal, whose root exists only after part 2.
        (PrivatePoolV2.TxArgs memory tw, PrivatePoolV2.ExtData memory ew) = _args("withdraw", 1);
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2.UnknownRoot.selector);
        pool.transactPart1(tw, _head(ew));
        // A deposit by someone else during the lock lands.
        vm.prank(ALICE);
        pool.deposit(1, 1e5, _u("d0_p"), _ct(9));
        assertEq(pool.size(), size0 + 1);
    }

    // ------------------------------------------------------------------ the expiry / finalize race

    /// For any block from part 1's to 60 blocks later: part 2 lands iff the block is at most
    /// `until`, `clearExpired` succeeds iff it is after `until`; never both, never neither.
    /// forge-config: default.fuzz.runs = 24
    /// forge-config: p2split.fuzz.runs = 24
    function testFuzz_expiryVersusFinalizeRace(uint8 k) public {
        k = uint8(bound(k, 0, 60));
        (bytes memory state,) = _part1("transfer", RELAYER);
        (, bytes32 key) = _key(state, RELAYER);
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args("transfer", 2);
        uint256 until = pool.lockedUntil(t.nullifiers[0]);
        uint256 b0 = vm.getBlockNumber(); // via-IR caches `block.number` across vm.roll
        vm.roll(b0 + k);
        uint256 snap = vm.snapshotState();
        vm.prank(RELAYER);
        bool p2ok;
        try pool.transactPart2(t, e, state) {
            p2ok = true;
        } catch {}
        vm.revertToState(snap);
        bool clearOk;
        try pool.clearExpired(key, keccak256(state), t.nullifiers[0], t.nullifiers[1], until) {
            clearOk = true;
        } catch {}
        assertEq(p2ok, b0 + k <= until, "part 2 lands exactly through until");
        assertEq(clearOk, b0 + k > until, "clear only after until");
        assertTrue(p2ok != clearOk, "exactly one");
    }

    // ------------------------------------------------------------------ splicing across proofs

    /// Two proofs of the same spend: the first begun and expired, the second begun (live). Every
    /// pairing of {state of 1, state of 2} with {upper half of 1, upper half of 2}: only the live
    /// entry's own pair lands. A second half chosen after seeing the challenges (the other
    /// proof's half, valid for its own transcript) is refused.
    function test_splicingAcrossProofsOfTheSameSpend() public {
        (bytes memory stateA,) = _part1("transfer", RELAYER);
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args("transfer", 2);
        vm.roll(pool.lockedUntil(t.nullifiers[0]) + 1);
        (bytes memory stateB,) = _part1("transferAgain", RELAYER);
        bytes[2] memory states = [stateA, stateB];
        bytes[2] memory halves = [
            vm.readFileBinary(string.concat(DIR, "transfer.p2")),
            vm.readFileBinary(string.concat(DIR, "transferAgain.p2"))
        ];
        uint256 landed;
        for (uint256 s; s < 2; ++s) {
            for (uint256 h; h < 2; ++h) {
                uint256 snap = vm.snapshotState();
                PrivatePoolV2.TxArgs memory tt = _copyArgs(t);
                tt.proof = halves[h];
                vm.prank(RELAYER);
                try pool.transactPart2(tt, e, states[s]) {
                    ++landed;
                    assertTrue(s == 1 && h == 1, "only the live entry's own half lands");
                } catch {}
                vm.revertToState(snap);
            }
        }
        assertEq(landed, 1);
    }

    // ------------------------------------------------------------------ invariants

    /// No part 2 ever landed after its lock, from a sender other than the executor, or twice for
    /// the same notes (transfer and transferAgain spend the same two notes).
    /// forge-config: default.invariant.runs = 10
    /// forge-config: default.invariant.depth = 16
    /// forge-config: p2split.invariant.runs = 10
    /// forge-config: p2split.invariant.depth = 16
    function invariant_splitStateMachine() public view {
        assertEq(handler.lateOrForeignLanding(), 0, "a part 2 landed late or from a non-executor");
        assertLe(handler.landedTransfer() + handler.landedTransferAgain(), 1, "the same notes spent twice");
        assertLe(handler.landedWithdraw(), 1);
        // Leaves: the 3 deposits, then 2 a landed spend.
        uint256 spends = handler.landedTransfer() + handler.landedTransferAgain() + handler.landedWithdraw();
        assertEq(pool.size(), 3 + 2 * spends, "leaves only from landed part 2s");
        // Conservation: the pool holds exactly its totals.
        assertEq(t1.balanceOf(address(pool)), pool.totals(1));
        assertEq(t2.balanceOf(address(pool)), pool.totals(2));
        // Nobody but the executor was ever paid.
        assertEq(t1.balanceOf(OTHER) + t2.balanceOf(OTHER), 0);
        // A spent nullifier carries no live lock.
        (PrivatePoolV2.TxArgs memory t,) = this.args("transfer", 1);
        if (pool.nullifierSpent(t.nullifiers[0])) assertEq(pool.lockedUntil(t.nullifiers[0]), 0);
    }

    /// What the run exercised (so a pass is not a run where nothing landed).
    function afterInvariant() public view {
        console2.log("part 1 landed / part 2 landed / clears / refused part 2s",
            handler.part1Landed(), handler.landedTransfer() + handler.landedTransferAgain() + handler.landedWithdraw(),
            handler.cleared());
        console2.log("  refused part 2s", handler.part2Refused());
    }
}

/// Random parts 1 and 2 (three fixtures, two senders), clears and block rolls against the real
/// split pool. Records what landed and whether any part 2 landed outside the rules.
contract SplitHandler is Test {
    P2SplitStateMachineArtifactTest immutable suite;
    PrivatePoolV2Split immutable pool;
    TestAsset immutable t1;
    TestAsset immutable t2;
    address constant RELAYER = address(0x5e1a7);
    address constant OTHER = address(0x0ffe4);

    uint256 public landedTransfer;
    uint256 public landedTransferAgain;
    uint256 public landedWithdraw;
    uint256 public lateOrForeignLanding;
    uint256 public part1Landed;
    uint256 public part2Refused;
    uint256 public cleared;
    mapping(uint256 => bytes) states;
    mapping(uint256 => uint256) untilOf;

    constructor(P2SplitStateMachineArtifactTest s, PrivatePoolV2Split p, TestAsset a, TestAsset b) {
        suite = s;
        pool = p;
        t1 = a;
        t2 = b;
    }

    function _name(uint256 w) internal pure returns (string memory) {
        w = w % 3;
        return w == 0 ? "transfer" : w == 1 ? "transferAgain" : "withdraw";
    }

    /// `sel % 4 == 0`: from OTHER (a copier), else from the executor.
    function part1(uint256 w, uint8 sel) external {
        w = w % 3;
        bool other = sel % 4 == 0;
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = suite.args(_name(w), 1);
        // The head first: an external call in the arguments would consume the prank.
        PrivatePoolV2Split.ExtHead memory h = suite.head(e);
        vm.prank(other ? OTHER : RELAYER);
        try pool.transactPart1(t, h) {
            states[w] = suite.stateOf(_name(w));
            untilOf[w] = pool.lockedUntil(t.nullifiers[0]);
            ++part1Landed;
        } catch {}
    }

    /// `sel % 4 == 0`: from OTHER; `sel % 3 == 0`: with another fixture's state (a splice).
    function part2(uint256 w, uint8 sel, uint256 stateOf) external {
        w = w % 3;
        bool other = sel % 4 == 0;
        // Prefer a fixture that has begun, so part 2s are tried often.
        for (uint256 i; i < 3 && states[w].length == 0; ++i) {
            w = (w + 1) % 3;
        }
        stateOf = sel % 3 == 0 ? stateOf % 3 : w;
        bytes memory state = states[stateOf];
        if (state.length == 0) return;
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = suite.args(_name(w), 2);
        address from = other ? OTHER : RELAYER;
        vm.prank(from);
        try pool.transactPart2(t, e, state) {
            if (from != RELAYER || vm.getBlockNumber() > untilOf[w] || stateOf != w) ++lateOrForeignLanding;
            if (w == 0) ++landedTransfer;
            else if (w == 1) ++landedTransferAgain;
            else ++landedWithdraw;
        } catch {
            ++part2Refused;
        }
    }

    function clear(uint256 w) external {
        w = w % 3;
        bytes memory state = states[w];
        if (state.length == 0) return;
        bytes32 seed;
        assembly ("memory-safe") {
            seed := mload(add(state, 0x20))
        }
        (PrivatePoolV2.TxArgs memory t,) = suite.args(_name(w), 1);
        try pool.clearExpired(keccak256(abi.encode(seed, RELAYER)), keccak256(state), t.nullifiers[0], t.nullifiers[1], untilOf[w]) {
            ++cleared;
        } catch {}
    }

    function roll(uint8 k) external {
        // Mostly a few blocks; one roll in five jumps up to 39 (past a lock).
        vm.roll(vm.getBlockNumber() + (k % 5 == 0 ? k % 40 : k % 4));
    }
}
