// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, Vm, console2} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {TestAsset} from "../../src/TestAsset.sol";
import {StarkVerifier} from "../../src/stark/StarkVerifier.sol";
import {PoolStarkVerifier} from "../../src/stark/PoolStarkVerifier.sol";
import {PrivatePoolV2, IPoolStarkVerifier} from "../../src/private/v2/PrivatePoolV2.sol";

/// PQ13 (gate PQ-G13, local testing): the pool with hash-based proofs. Deposits compute their
/// commitments on chain; a transfer and a withdrawal are accepted with real STARK proofs from
/// `crates/p00r-pool-stark`; mutated proofs, wrong nullifiers, double spends, non-canonical
/// encodings, an unbalanced transfer and a wrong asset are refused.
///
/// Fixtures: `test/fixtures/stark/pool-v2`, made for this test's pool address by
///   crates/p00r-pool-stark/target/release/poolgen fixtures contracts/test/fixtures/stark/pool-v2 \
///     31337 0xc7183455a4C133Ae270771860664b6B7ec320bB1 0x00000000000000000000000000000000000beef1
/// (the pool is this contract's 5th creation; `test_fixtureAddress` checks it).
contract PrivatePoolV2Test is Test {
    uint256 constant P = 2013265921;
    string constant DIR = "test/fixtures/stark/pool-v2/";
    address constant RECIPIENT = address(0xbeef1);
    address constant ALICE = address(0xa11ce);
    address constant RELAYER = address(0x5e1a7);

    // Proof shape (zero-knowledge): width 393, quotient round of 68 columns (16 masked chunks
    // and a 4-column randomizer), 4 salt words a leaf, n = 7, D = n + 4 = 11.
    uint256 constant W = 393;
    uint256 constant QW = 68;
    uint256 constant S = 4;
    uint256 constant N = 7;
    uint256 constant D = 11;

    TestAsset t1;
    TestAsset t2;
    address hasher;
    PoolStarkVerifier verifier;
    PrivatePoolV2 pool;
    string json;

    function setUp() public {
        t1 = new TestAsset("test one", "ONE", 6, address(this), type(uint96).max);
        t2 = new TestAsset("test two", "TWO", 6, address(this), type(uint96).max);
        hasher = deployCode("Poseidon2BB24Hasher.sol:Poseidon2BB24Hasher");
        verifier = new PoolStarkVerifier();
        IERC20[] memory toks = new IERC20[](2);
        toks[0] = t1;
        toks[1] = t2;
        uint256[] memory dc = new uint256[](2);
        dc[0] = 1e12;
        dc[1] = 1e12;
        uint256[] memory pc = new uint256[](2);
        pc[0] = 1e13;
        pc[1] = 1e13;
        // Audit v0.12 R-B-L2: a minimum deposit per asset (0.1 unit; the fixture's deposits are
        // 0.3, 0.5 and 10 units).
        uint256[] memory md = new uint256[](2);
        md[0] = 1e5;
        md[1] = 1e5;
        pool = new PrivatePoolV2(IPoolStarkVerifier(address(verifier)), hasher, toks, dc, pc, md);
        json = vm.readFile(string.concat(DIR, "scenario.json"));
        t1.mint(ALICE, 1e12);
        t2.mint(ALICE, 1e12);
        vm.startPrank(ALICE);
        t1.approve(address(pool), type(uint256).max);
        t2.approve(address(pool), type(uint256).max);
        vm.stopPrank();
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

    function _deposits() internal returns (uint256 gasTotal) {
        for (uint256 i; i < 3; ++i) {
            string memory k = string.concat("d", vm.toString(i), "_");
            uint32 asset = uint32(_u(string.concat(k, "asset")));
            uint96 amount = uint96(_u(string.concat(k, "amount")));
            uint256 p = _u(string.concat(k, "p"));
            bytes memory ct = _ct(9);
            vm.prank(ALICE);
            uint256 g = gasleft();
            (uint256 cm, uint256 leaf) = pool.deposit(asset, amount, p, ct);
            gasTotal += g - gasleft();
            assertEq(cm, _u(string.concat(k, "cm")), "on-chain commitment = the prover's");
            assertEq(leaf, i);
        }
    }

    /// The fixture's transaction as the wallet sends it: `slotAssets[i]` is 0 for a slot with no
    /// outflow (audit v0.12 R-B-I1: the pool refuses a named asset there). Fixtures made before
    /// `poolgen` wrote the public assets name the witness's slot assets; they are zeroed here.
    function _args(string memory name)
        internal
        view
        returns (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e)
    {
        (t, e) = _fixtureArgs(name);
        if (uint256(e.withdraw0) + (e.feeSlot == 0 ? e.fee : 0) == 0) t.slotAssets[0] = 0;
        if (uint256(e.withdraw1) + (e.feeSlot == 1 ? e.fee : 0) == 0) t.slotAssets[1] = 0;
    }

    /// The fixture's arguments exactly as `scenario.json` names them.
    function _fixtureArgs(string memory name)
        internal
        view
        returns (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e)
    {
        string memory k = string.concat(name, "_");
        t.proof = vm.readFileBinary(string.concat(DIR, name, ".bin"));
        t.root = _u(string.concat(k, "root"));
        t.rootIndex = _u(string.concat(k, "rootSeq")) % 256;
        t.nullifiers = [_u(string.concat(k, "nf0")), _u(string.concat(k, "nf1"))];
        t.commitments = [_u(string.concat(k, "cm0")), _u(string.concat(k, "cm1"))];
        t.slotAssets = [uint32(_u(string.concat(k, "slot0"))), uint32(_u(string.concat(k, "slot1")))];
        e.recipient = vm.parseJsonAddress(json, string.concat(".", k, "recipient"));
        e.withdraw0 = uint96(_u(string.concat(k, "withdraw0")));
        e.withdraw1 = uint96(_u(string.concat(k, "withdraw1")));
        e.fee = uint96(_u(string.concat(k, "fee")));
        e.feeSlot = uint8(_u(string.concat(k, "feeSlot")));
        e.deadline = uint64(_u(string.concat(k, "deadline")));
        e.ciphertext0 = _ct(1);
        e.ciphertext1 = _ct(2);
    }

    /// Calldata gas under the 16/4 rule and EIP-7623's floor token count of the call's input.
    function _calldataGas(bytes memory input) internal pure returns (uint256 gas164, uint256 nonzero) {
        for (uint256 i; i < input.length; ++i) {
            if (input[i] != 0) {
                gas164 += 16;
                ++nonzero;
            } else {
                gas164 += 4;
            }
        }
    }

    function _transact(PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) internal returns (uint256 used) {
        vm.prank(RELAYER);
        uint256 g = gasleft();
        pool.transact(t, e);
        used = g - gasleft();
    }

    function _report(string memory what, PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e, uint256 exec)
        internal
        pure
    {
        bytes memory input = abi.encodeCall(PrivatePoolV2.transact, (t, e));
        (uint256 g164, uint256 nz) = _calldataGas(input);
        uint256 zero = input.length - nz;
        uint256 tx164 = 21_000 + g164 + exec;
        uint256 floor = 21_000 + 10 * (4 * nz + zero);
        console2.log(what);
        console2.log("  execution gas (in-test call)", exec);
        console2.log("  input bytes / proof bytes", input.length, t.proof.length);
        console2.log("  tx gas 16/4 rule", tx164);
        console2.log("  tx gas EIP-7623 (max of 16/4 and floor)", tx164 > floor ? tx164 : floor);
    }

    /// The transfer proof's first row (its smallest query index's trace row). Format v2: the
    /// offsets follow from the transcript's query indices; `poolgen fixtures` writes them
    /// (`transfer_layout`, `p00r_stark::calldata::Layout::json`).
    function _q0() internal view returns (uint256) {
        return _u("transfer_layout.rows");
    }

    /// The transfer proof's first FRI sibling value of layer `i` (a pair with one queried position).
    function _friSibling(uint256 i) internal view returns (uint256) {
        require(_u(string.concat("transfer_layout.fri_sibling_counts[", vm.toString(i), "]")) > 0, "no sibling value there");
        return _u(string.concat("transfer_layout.fri_siblings[", vm.toString(i), "]"));
    }

    function _bumpU32(bytes memory b, uint256 off) internal pure {
        uint256 x;
        for (uint256 k = 0; k < 4; ++k) {
            x = (x << 8) | uint8(b[off + k]);
        }
        x = (x + 1) % P;
        for (uint256 k = 0; k < 4; ++k) {
            b[off + k] = bytes1(uint8(x >> (8 * (3 - k))));
        }
    }

    // ------------------------------------------------------------------ shape

    function test_fixtureAddress() public view {
        assertEq(address(pool), vm.parseJsonAddress(json, ".pool"), "regenerate the fixtures for this pool address");
        assertEq(block.chainid, _u("chainId"));
    }

    function test_verifierShape() public view {
        assertEq(verifier.WIDTH(), W);
        assertEq(verifier.LOG_QUOTIENT_DEGREE(), 3);
        assertEq(verifier.NUM_PUBLIC_VALUES(), 58);
        assertEq(verifier.LOG_BLOWUP(), 4);
        assertEq(verifier.NUM_QUERIES(), 21);
        assertEq(verifier.POW_BITS(), 16);
        assertEq(verifier.MAX_DEGREE_BITS(), N);
        assertEq(_u("transfer_layout.len"), _u("transfer_proofBytes"));
        assertEq(vm.readFileBinary(string.concat(DIR, "transfer.bin")).length, _u("transfer_proofBytes"));
    }

    // ------------------------------------------------------------------ honest

    function test_honestDepositTransferWithdraw() public {
        uint256 dg = _deposits();
        console2.log("deposit: execution gas, average of 3 (in-test call)", dg / 3);
        (uint256 root,) = pool.currentRoot();
        assertEq(root, _u("transfer_root"), "root after the deposits");

        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args("transfer");
        uint256 g = _transact(t, e);
        _report("transfer (2 in, 2 out, no outflow)", t, e, g);
        assertTrue(pool.nullifierSpent(t.nullifiers[0]) && pool.nullifierSpent(t.nullifiers[1]));
        (root,) = pool.currentRoot();
        assertEq(root, _u("withdraw_root"), "root after the transfer");

        (t, e) = _args("withdraw");
        uint256 before = t2.balanceOf(RECIPIENT);
        g = _transact(t, e);
        _report("withdraw (1 in + dummy, fee to the relayer)", t, e, g);
        assertEq(t2.balanceOf(RECIPIENT) - before, e.withdraw0, "recipient paid");
        assertEq(t2.balanceOf(RELAYER), e.fee, "relayer paid its fee");
        assertEq(pool.totals(2), 10_000_000 - 100_000);
        assertEq(pool.size(), 7);
    }

    // ------------------------------------------------------------------ naming no asset

    /// DECISIONS 2026-12-05 ("The p00l wallet stops naming a transfer's asset"): the pool reads
    /// `slotAssets[i]` only for a slot with an outflow, and the proof binds each slot's asset
    /// privately. Audit v0.12 R-B-I1: a slot with no outflow must name no asset, so neither a
    /// wallet regression nor a relayer can put the asset back in the calldata: the fixture's
    /// own calldata (it names [1, 2]) is refused `AssetNamed`, and the same transfer with
    /// `slotAssets` [0, 0] is accepted, and nothing it puts on chain names an asset: its
    /// calldata's `slotAssets` words are 0, its only log is `Transacted` (no asset field, no
    /// indexed topic), and no token moves.
    function test_privateTransferWithZeroSlotAssetsIsAcceptedAndNamesNoAsset() public {
        _deposits();
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _fixtureArgs("transfer");
        assertEq(e.withdraw0 + e.withdraw1 + e.fee, 0, "no outflow: a private transfer");
        assertTrue(t.slotAssets[0] != 0 && t.slotAssets[1] != 0, "the fixture names both assets");
        vm.expectRevert(PrivatePoolV2.AssetNamed.selector);
        _transact(t, e);
        t.slotAssets = [uint32(1), uint32(0)];
        vm.expectRevert(PrivatePoolV2.AssetNamed.selector);
        _transact(t, e);
        t.slotAssets = [uint32(0), uint32(2)];
        vm.expectRevert(PrivatePoolV2.AssetNamed.selector);
        _transact(t, e);
        t.slotAssets = [uint32(0), uint32(0)];
        bytes memory cd = abi.encodeCall(PrivatePoolV2.transact, (t, e));
        uint256 tOff;
        assembly {
            tOff := mload(add(cd, 36)) // the first head word after the selector
        }
        uint256 s0;
        uint256 s1;
        assembly {
            let base := add(add(cd, 36), tOff)
            s0 := mload(add(base, 224)) // TxArgs word 7: slotAssets[0]
            s1 := mload(add(base, 256)) // word 8: slotAssets[1]
        }
        assertEq(s0 + s1, 0, "the calldata's slotAssets words are 0");
        uint256 b1 = t1.balanceOf(address(pool));
        uint256 b2 = t2.balanceOf(address(pool));
        vm.recordLogs();
        _transact(t, e);
        assertTrue(pool.nullifierSpent(t.nullifiers[0]) && pool.nullifierSpent(t.nullifiers[1]), "accepted: the STARK verified");
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1, "one log: Transacted; no token Transfer");
        assertEq(logs[0].emitter, address(pool));
        assertEq(logs[0].topics.length, 1, "no indexed field");
        assertEq(logs[0].topics[0], PrivatePoolV2.Transacted.selector);
        (uint256 n0, uint256 n1, uint256 c0, uint256 c1, uint256 first,,,) =
            abi.decode(logs[0].data, (uint256, uint256, uint256, uint256, uint256, uint256, bytes, bytes));
        assertEq(n0, t.nullifiers[0]);
        assertEq(n1, t.nullifiers[1]);
        assertEq(c0, t.commitments[0]);
        assertEq(c1, t.commitments[1]);
        assertEq(first, 3);
        assertEq(t1.balanceOf(address(pool)), b1, "asset 1 did not move");
        assertEq(t2.balanceOf(address(pool)), b2, "asset 2 did not move");
        assertEq(pool.totals(1) + pool.totals(2), 500_000 + 300_000 + 10_000_000, "totals unchanged");

        // The withdrawal: its outflow names asset 2 (it leaves the pool, in public); slot 1 has no
        // outflow, so naming asset 1 there (as the fixture does) is refused, and 0 is accepted.
        (t, e) = _fixtureArgs("withdraw");
        assertEq(e.withdraw1, 0);
        assertEq(e.feeSlot, 0);
        assertEq(t.slotAssets[1], 1, "the fixture names slot 1's asset");
        vm.expectRevert(PrivatePoolV2.AssetNamed.selector);
        _transact(t, e);
        t.slotAssets[1] = 0;
        _transact(t, e);
        assertEq(t2.balanceOf(RECIPIENT), e.withdraw0, "recipient paid in asset 2");
    }

    // ------------------------------------------------------------------ refused

    function _afterDeposits() internal returns (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) {
        _deposits();
        (t, e) = _args("transfer");
    }

    function test_refuses_mutatedQueryOpening() public {
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _afterDeposits();
        _bumpU32(t.proof, _q0());
        vm.expectRevert(abi.encodeWithSelector(StarkVerifier.QueryOpeningMismatch.selector, 0));
        _transact(t, e);
    }

    function test_refuses_mutatedFriFold() public {
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _afterDeposits();
        _bumpU32(t.proof, _friSibling(3));
        vm.expectRevert(abi.encodeWithSelector(StarkVerifier.FriFoldMismatch.selector, 3));
        _transact(t, e);
    }

    function test_refuses_mutatedPublicInput_relayerFee() public {
        // The relayer raises its fee by 1 (and the recipient's slot does not change): extHash moves.
        _deposits();
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args("withdraw");
        // The withdrawal's root is the one after the transfer: land the transfer first.
        (PrivatePoolV2.TxArgs memory tt, PrivatePoolV2.ExtData memory te) = _args("transfer");
        _transact(tt, te);
        e.fee += 1;
        vm.expectRevert(StarkVerifier.OodEvaluationMismatch.selector);
        _transact(t, e);
        e.fee -= 1;
        e.recipient = address(0xbad);
        vm.expectRevert(StarkVerifier.OodEvaluationMismatch.selector);
        _transact(t, e);
    }

    function test_refuses_wrongNullifier() public {
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _afterDeposits();
        t.nullifiers[0] ^= 1; // lane 0's low bit: still canonical
        assertTrue(pool.isCanonical(t.nullifiers[0]));
        vm.expectRevert(StarkVerifier.OodEvaluationMismatch.selector);
        _transact(t, e);
    }

    function test_refuses_doubleSpend() public {
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _afterDeposits();
        _transact(t, e);
        vm.expectRevert(PrivatePoolV2.NullifierSpent.selector);
        _transact(t, e);
    }

    function test_refuses_nonCanonicalEncoding() public {
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _afterDeposits();
        // nf0 with lane 0 + p: the same field element, another uint256. Accepting it would give the
        // note a second spent-set key.
        uint256 lane0 = t.nullifiers[0] & 0xffffffff;
        assertLt(lane0 + P, 1 << 32, "fixture lane fits a second encoding");
        PrivatePoolV2.TxArgs memory t2_ = t;
        t2_.nullifiers[0] = t.nullifiers[0] + P;
        vm.expectRevert(PrivatePoolV2.NonCanonical.selector);
        _transact(t2_, e);
        // The verifier refuses it on its own as well.
        uint256[] memory pv = pool.publicValues(t2_, 0, 0, pool.extHash(e));
        vm.expectRevert(StarkVerifier.NonCanonical.selector);
        verifier.verifyTransact(t2_.proof, pv);
        // And a deposit's recipient part.
        vm.prank(ALICE);
        vm.expectRevert(PrivatePoolV2.NonCanonical.selector);
        pool.deposit(1, 1e6, P, _ct(9));
    }

    function test_refuses_unbalancedTransfer() public {
        _deposits();
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args("unbalanced");
        vm.expectRevert();
        _transact(t, e);
        assertFalse(pool.nullifierSpent(t.nullifiers[0]));
    }

    function test_refuses_wrongAsset() public {
        // The withdrawal spends asset 2; claiming slot 0 holds asset 1 would pay out asset 1.
        _deposits();
        (PrivatePoolV2.TxArgs memory tt, PrivatePoolV2.ExtData memory te) = _args("transfer");
        _transact(tt, te);
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args("withdraw");
        t.slotAssets[0] = 1;
        vm.expectRevert(StarkVerifier.OodEvaluationMismatch.selector);
        _transact(t, e);
    }

    function test_refuses_unknownRootAndWrongCommitment() public {
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _afterDeposits();
        PrivatePoolV2.TxArgs memory bad = t;
        bad.commitments[1] ^= 1;
        vm.expectRevert(StarkVerifier.OodEvaluationMismatch.selector);
        _transact(bad, e);
        bad = t;
        bad.root ^= 1;
        vm.expectRevert(PrivatePoolV2.UnknownRoot.selector);
        _transact(bad, e);
    }

    function test_publicValuesAndExtHashMatchTheProver() public {
        _deposits();
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args("transfer");
        // Every lane canonical, the layout of `pv_t`: a real proof verifies against them directly.
        uint256[] memory pv = pool.publicValues(t, 0, 0, pool.extHash(e));
        assertEq(pv.length, 58);
        bytes memory proof = t.proof;
        uint256 g = gasleft();
        assertTrue(verifier.verifyTransact(proof, pv));
        console2.log("verifyTransact alone: execution gas (in-test call)", g - gasleft());
        bytes memory input = abi.encodePacked(uint256(1), uint256(2), uint256(1));
        g = gasleft();
        (bool ok, bytes memory out) = hasher.staticcall(input);
        console2.log("one tree hash by staticcall (cold): execution gas", g - gasleft());
        assertTrue(ok && out.length == 32);
        g = gasleft();
        (ok,) = hasher.staticcall(input);
        console2.log("one tree hash by staticcall (warm): execution gas", g - gasleft());
    }
}
