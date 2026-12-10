// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, console2} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {PrivatePoolV2, IPoolStarkVerifier} from "../../src/private/v2/PrivatePoolV2.sol";
import {TestAsset} from "../../src/TestAsset.sol";
import {DeployPoolV2} from "../../script/private/DeployPoolV2.s.sol";
import {PoolCt} from "./PoolCt.sol";

/// A stand-in STARK verifier (R-B's PoC's `MockStark`): the pool takes an interface, and the real
/// verifier is the ~8.5 GB via-IR build. `mode` 0: accept (returns true); 1: return false without
/// reverting; 2: revert.
contract MockStarkV012 is IPoolStarkVerifier {
    uint256 public mode;

    function setMode(uint256 m) external {
        mode = m;
    }

    function verifyTransact(bytes calldata, uint256[] calldata) external view returns (bool) {
        if (mode == 2) revert("bad proof");
        return mode == 0;
    }

    function NUM_PUBLIC_VALUES() external pure returns (uint256) {
        return 58;
    }
}

/// Exposes `DeployPoolV2`'s env readers (audit v0.12 R-B-I4, R-B-L2).
contract DeployPoolV2Harness is DeployPoolV2 {
    function caps(string memory key, uint256 n, uint256 dflt) external view returns (uint256[] memory) {
        return _caps(key, n, dflt);
    }

    function minDeposits(uint256[] memory dc) external view returns (uint256[] memory) {
        return _minDeposits(dc);
    }
}

/// Audit v0.12 (reviewer R-B, the p00ls), batch 1 of the fixes: each of R-B's PoCs
/// (`an internal record`) turned into a test the attack now fails, and
/// one test per Info fix taken. The pool's STARK verifier is stood in for (the pool takes an
/// interface); the hasher is the real generated `Poseidon2BB24Hasher`.
contract PrivatePoolV2AuditTest is Test {
    /// size | rootSeq: slot 283 (totals 0, nullifierSpent 1, roots 2..257, sideNodes 258..282).
    uint256 internal constant SLOT_SIZE = 283;
    uint256 internal constant TREE = 1 << 24;
    uint256 internal constant P = 2013265921;
    uint256 internal constant MIN = 1e6; // 1 unit of a 6-decimal test asset

    TestAsset internal tokA;
    TestAsset internal tokB;
    address internal hasher;
    MockStarkV012 internal v;
    PrivatePoolV2 internal pool;
    address internal alice = address(0xA11CE);
    address internal griefer = address(0xBAD);
    address internal relayer = address(0x5E1A);
    uint256 internal nfCounter = 1000;

    function setUp() public {
        tokA = new TestAsset("A", "A", 6, address(this), type(uint96).max);
        tokB = new TestAsset("B", "B", 6, address(this), type(uint96).max);
        hasher = deployCode("Poseidon2BB24Hasher.sol:Poseidon2BB24Hasher");
        v = new MockStarkV012();
        (IERC20[] memory t, uint256[] memory dc, uint256[] memory pc, uint256[] memory md) = _config();
        pool = new PrivatePoolV2(IPoolStarkVerifier(address(v)), hasher, t, dc, pc, md);
    }

    function _config()
        internal
        view
        returns (IERC20[] memory t, uint256[] memory dc, uint256[] memory pc, uint256[] memory md)
    {
        t = new IERC20[](2);
        t[0] = tokA;
        t[1] = tokB;
        dc = new uint256[](2);
        pc = new uint256[](2);
        md = new uint256[](2);
        (dc[0], dc[1], pc[0], pc[1], md[0], md[1]) = (1e12, 1e12, 1e13, 1e13, MIN, MIN);
    }

    function _setSize(uint256 n) internal {
        uint256 w = uint256(vm.load(address(pool), bytes32(SLOT_SIZE)));
        w = (w & ~uint256(type(uint64).max)) | n;
        vm.store(address(pool), bytes32(SLOT_SIZE), bytes32(w));
        assertEq(pool.size(), n);
    }

    function _deposit(TestAsset tok, uint32 asset, address who, uint96 amount) internal returns (uint256 gasUsed) {
        tok.mint(who, amount);
        vm.startPrank(who);
        tok.approve(address(pool), amount);
        uint256 g = gasleft();
        pool.deposit(asset, amount, 12345, PoolCt.CT);
        gasUsed = g - gasleft();
        vm.stopPrank();
    }

    function _args() internal returns (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) {
        (uint256 root, uint256 idx) = pool.currentRoot();
        (t.root, t.rootIndex) = (root, idx);
        t.nullifiers = [++nfCounter, ++nfCounter];
        t.commitments = [uint256(7), uint256(8)];
        e.deadline = uint64(block.timestamp + 1);
        e.ciphertext0 = PoolCt.CT;
        e.ciphertext1 = PoolCt.CT;
    }

    function _withdrawArgs(uint96 amount) internal returns (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) {
        (t, e) = _args();
        t.slotAssets = [uint32(1), 0];
        e.recipient = alice;
        e.withdraw0 = amount;
    }

    // ------------------------------------------------------------------ R-B-L1

    /// `test_RB_L1_v2_ignoresVerifierFalse` inverted: a verifier that answers `false` (instead of
    /// reverting) no longer lets an unproven withdrawal through; the pool reverts `InvalidProof`
    /// and keeps the tokens. A reverting verifier's error still propagates.
    function test_v012_L1_verifierFalseIsRefused() public {
        _deposit(tokA, 1, alice, 1000e6);
        v.setMode(1);
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _withdrawArgs(1000e6);
        e.recipient = griefer;
        vm.prank(griefer);
        vm.expectRevert(PrivatePoolV2.InvalidProof.selector);
        pool.transact(t, e);
        assertEq(tokA.balanceOf(griefer), 0, "nothing taken");
        assertEq(tokA.balanceOf(address(pool)), 1000e6);
        assertFalse(pool.nullifierSpent(t.nullifiers[0]));
        v.setMode(2);
        vm.prank(griefer);
        vm.expectRevert(bytes("bad proof"));
        pool.transact(t, e);
        v.setMode(0);
        vm.prank(griefer);
        pool.transact(t, e);
        assertEq(tokA.balanceOf(griefer), 1000e6, "accepted when the verifier says true");
    }

    // ------------------------------------------------------------------ R-B-M1 (the contract floor)

    /// `test_RB_M1_v2_dummyTransactsTakeTheWithdrawReserve` inverted: at the deposit limit, a
    /// griefer's zero-value transaction (no recipient, no outflow, no fee; two dummy inputs prove
    /// it with no note) is refused `ReserveFloor` and takes no reserve leaf, at the start of the
    /// reserve and at its last two leaves; Alice's withdrawal still lands at the last two leaves.
    function test_v012_M1_reserveRefusesZeroValueTransactions() public {
        _deposit(tokA, 1, alice, 1000e6);
        uint256 limit = pool.DEPOSIT_LEAVES();
        _setSize(limit);
        vm.prank(alice);
        vm.expectRevert(PrivatePoolV2.TreeFull.selector);
        pool.deposit(1, uint96(MIN), 1, PoolCt.CT);
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args();
        vm.prank(griefer);
        vm.expectRevert(PrivatePoolV2.ReserveFloor.selector);
        pool.transact(t, e);
        assertEq(pool.size(), limit, "no reserve leaf taken");
        _setSize(TREE - 2);
        (t, e) = _args();
        vm.prank(griefer);
        vm.expectRevert(PrivatePoolV2.ReserveFloor.selector);
        pool.transact(t, e);
        assertEq(pool.size(), TREE - 2);

        (t, e) = _withdrawArgs(1000e6);
        pool.transact(t, e);
        assertEq(tokA.balanceOf(alice), 1000e6, "Alice's withdrawal took the last two leaves");
        assertEq(pool.size(), TREE);
        (t, e) = _withdrawArgs(uint96(MIN));
        vm.expectRevert(PrivatePoolV2.TreeFull.selector);
        pool.transact(t, e);
    }

    /// In the reserve the floor is the outflowing slot's asset minimum: min - 1 refused, two slots
    /// each under the minimum refused, a withdrawal or a relayer fee of the minimum lands. Below the
    /// deposit limit a zero-outflow transaction (a private transfer) is accepted as before.
    function test_v012_M1_reserveFloorIsTheAssetsMinimum() public {
        _deposit(tokA, 1, alice, 1000e6);
        _deposit(tokB, 2, alice, 1000e6);
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args();
        pool.transact(t, e);
        assertEq(pool.size(), 4, "a private transfer below the limit");

        _setSize(pool.DEPOSIT_LEAVES());
        (t, e) = _withdrawArgs(uint96(MIN - 1));
        vm.expectRevert(PrivatePoolV2.ReserveFloor.selector);
        pool.transact(t, e);
        t.slotAssets = [uint32(1), 2];
        e.withdraw0 = uint96(MIN / 2);
        e.withdraw1 = uint96(MIN / 2);
        vm.expectRevert(PrivatePoolV2.ReserveFloor.selector);
        pool.transact(t, e);
        e.withdraw0 = 0;
        e.withdraw1 = uint96(MIN);
        t.slotAssets = [uint32(0), 2];
        pool.transact(t, e);
        assertEq(tokB.balanceOf(alice), MIN);
        // A relayer fee of the minimum alone (a transfer paying its relayer) also lands.
        (t, e) = _args();
        t.slotAssets = [uint32(1), 0];
        e.fee = uint96(MIN);
        vm.prank(relayer);
        pool.transact(t, e);
        assertEq(tokA.balanceOf(relayer), MIN);
        assertEq(pool.size(), pool.DEPOSIT_LEAVES() + 4);
    }

    // ------------------------------------------------------------------ R-B-L2

    /// `test_RB_L2_v2_rootRingEvictionByDustDeposits` inverted: a one-unit deposit is refused, and
    /// so is min - 1, so evicting an in-flight proof's root now takes 256 deposits of at least the
    /// minimum each (256 units here, at the deploy default of a millionth of the deposit cap).
    function test_v012_L2_dustDepositsAreRefused() public {
        tokA.mint(griefer, 1e12);
        vm.startPrank(griefer);
        tokA.approve(address(pool), type(uint256).max);
        vm.expectRevert(PrivatePoolV2.BadAmount.selector);
        pool.deposit(1, 1, 1, PoolCt.CT);
        vm.expectRevert(PrivatePoolV2.BadAmount.selector);
        pool.deposit(1, uint96(MIN - 1), 1, PoolCt.CT);
        vm.expectRevert(PrivatePoolV2.BadAmount.selector);
        pool.deposit(1, 0, 1, PoolCt.CT);
        pool.deposit(1, uint96(MIN), 1, PoolCt.CT);
        vm.stopPrank();
        assertEq(pool.minDeposit(1), MIN);
        assertEq(pool.minDeposit(2), MIN);
        vm.expectRevert(PrivatePoolV2.UnknownAsset.selector);
        pool.minDeposit(3);
        console2.log("value one root-ring rotation now locks in the pool (base units)", 256 * pool.minDeposit(1));
    }

    /// The minimums' configuration: empty (1 base unit each), or one per asset in 1 .. its deposit
    /// cap; zero, above the cap, or the wrong count is refused.
    function test_v012_L2_minDepositConfig() public {
        (IERC20[] memory t, uint256[] memory dc, uint256[] memory pc,) = _config();
        uint256[][4] memory bad;
        bad[0] = new uint256[](2); // zeros
        bad[1] = new uint256[](2);
        (bad[1][0], bad[1][1]) = (1, 1e12 + 1); // above the deposit cap
        bad[2] = new uint256[](1); // one short
        bad[2][0] = 1;
        bad[3] = new uint256[](3); // one too many
        (bad[3][0], bad[3][1], bad[3][2]) = (1, 1, 1);
        for (uint256 i; i < 4; ++i) {
            vm.expectRevert(PrivatePoolV2.BadConfig.selector);
            new PrivatePoolV2(IPoolStarkVerifier(address(v)), hasher, t, dc, pc, bad[i]);
        }
        PrivatePoolV2 p = new PrivatePoolV2(IPoolStarkVerifier(address(v)), hasher, t, dc, pc, new uint256[](0));
        assertEq(p.minDeposit(1), 1, "no minimum unless the deploy sets one");
        uint256[] memory md = new uint256[](2);
        (md[0], md[1]) = (1e12, 7);
        p = new PrivatePoolV2(IPoolStarkVerifier(address(v)), hasher, t, dc, pc, md);
        assertEq(p.minDeposit(1), 1e12, "the cap itself is allowed");
        assertEq(p.minDeposit(2), 7);
    }

    // ------------------------------------------------------------------ Info

    /// R-B-I1: a slot with no outflow must name no asset (the proof does not bind it there), so a
    /// relayer can't add the moved asset back to a private transfer's calldata.
    function test_v012_I1_noOutflowSlotNamesNoAsset() public {
        _deposit(tokA, 1, alice, 1000e6);
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args();
        t.slotAssets = [uint32(1), 0];
        vm.expectRevert(PrivatePoolV2.AssetNamed.selector);
        pool.transact(t, e);
        t.slotAssets = [uint32(0), 1];
        vm.expectRevert(PrivatePoolV2.AssetNamed.selector);
        pool.transact(t, e);
        // An unknown id is refused the same way (it is not read, only refused).
        t.slotAssets = [uint32(0), 99];
        vm.expectRevert(PrivatePoolV2.AssetNamed.selector);
        pool.transact(t, e);
        // A withdrawal names its outflowing slot's asset and 0 in the other slot.
        (t, e) = _withdrawArgs(uint96(MIN));
        t.slotAssets[1] = 2;
        vm.expectRevert(PrivatePoolV2.AssetNamed.selector);
        pool.transact(t, e);
        t.slotAssets[1] = 0;
        pool.transact(t, e);
        assertEq(tokA.balanceOf(alice), MIN);
    }

    /// R-B-I3 (v0.11 I-32): one token under two asset ids is refused at deploy.
    function test_v012_I3_duplicateTokenRefused() public {
        (IERC20[] memory t, uint256[] memory dc, uint256[] memory pc, uint256[] memory md) = _config();
        t[1] = tokA;
        vm.expectRevert(PrivatePoolV2.BadConfig.selector);
        new PrivatePoolV2(IPoolStarkVerifier(address(v)), hasher, t, dc, pc, md);
    }

    /// R-B-I5 (v0.11 L-9): the pool itself as recipient is refused (its totals would drop while
    /// the tokens stayed, stranded).
    function test_v012_I5_poolAsRecipientRefused() public {
        _deposit(tokA, 1, alice, 1000e6);
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _withdrawArgs(1000e6);
        e.recipient = address(pool);
        vm.expectRevert(PrivatePoolV2.BadRecipient.selector);
        pool.transact(t, e);
        assertEq(pool.totals(1), 1000e6);
    }

    /// R-B-I2: the hasher takes a tag below p only, so `t` and `t + p` no longer hash alike
    /// (`test_RB_I_tagNotCanonical` inverted); the spec vectors still match.
    function test_v012_I2_hasherTagBelowP() public view {
        (bool ok, bytes memory r) = hasher.staticcall(abi.encode(uint256(0), uint256(0), uint256(1)));
        assertTrue(ok);
        assertEq(abi.decode(r, (uint256)), 0x469d7311562db8c73c9b1f9570d837556b013e60666d27c93c3114350d0d4d1d);
        (ok,) = hasher.staticcall(abi.encode(uint256(0), uint256(0), uint256(1 + P)));
        assertFalse(ok, "tag + p refused");
        (ok,) = hasher.staticcall(abi.encode(uint256(0), uint256(0), P));
        assertFalse(ok, "tag p refused");
        (ok, r) = hasher.staticcall(abi.encode(uint256(0), uint256(0), P - 1));
        assertTrue(ok, "tag p - 1 taken");
        (ok,) = hasher.staticcall(abi.encode(uint256(P), uint256(0), uint256(1)));
        assertFalse(ok, "a non-canonical lane is still refused");
        // R-B's independent vectors (poseidon2_bb24_vectors.py).
        (ok, r) = hasher.staticcall(
            abi.encode(
                0x4740cb9f05f66bd81c4c68c80658f14e32c66d0a4af3057a49de826707eb1878, uint256(0), uint256(1)
            )
        );
        assertEq(abi.decode(r, (uint256)), 0x3df5f078026f13312009c1af77a827e746831cc96d62be6c6d5a968e72221b1c);
        (ok, r) = hasher.staticcall(
            abi.encode(
                0x7800000000000000000000000000000000000000000000000000000078000000,
                uint256(0x7800000000000000),
                uint256(7)
            )
        );
        assertEq(abi.decode(r, (uint256)), 0x67adc6106672c54b0fd2c57563d32845601c4e6a02c763265f08eb53771e58e5);
    }

    /// R-B-I4: `DeployPoolV2._caps` refuses a list of another length than the tokens (it used to
    /// panic on a shorter one and cut a longer one); unset gives the default. The minimum deposits
    /// default to a millionth of each deposit cap, at least 1 (R-B-L2's deploy wiring).
    function test_v012_I4_deployCapsLengthChecked() public {
        DeployPoolV2Harness h = new DeployPoolV2Harness();
        uint256[] memory c = h.caps("POOLV2_V012_NEVER_SET", 3, 5);
        assertEq(c.length, 3);
        assertEq(c[2], 5);
        vm.setEnv("POOLV2_V012_CAPS", "1,2");
        vm.expectRevert(bytes("POOLV2_V012_CAPS: one per token"));
        h.caps("POOLV2_V012_CAPS", 3, 5);
        vm.setEnv("POOLV2_V012_CAPS", "1,2,3,4");
        vm.expectRevert(bytes("POOLV2_V012_CAPS: one per token"));
        h.caps("POOLV2_V012_CAPS", 3, 5);
        vm.setEnv("POOLV2_V012_CAPS", "1,2,3");
        c = h.caps("POOLV2_V012_CAPS", 3, 5);
        assertEq(c[0] + c[1] + c[2], 6);

        uint256[] memory dc = new uint256[](4);
        (dc[0], dc[1], dc[2], dc[3]) = (100e8, 1_000_000e6, 10e8, 999_999);
        vm.setEnv("POOLV2_MIN_DEPOSITS", "");
        uint256[] memory md = h.minDeposits(dc);
        assertEq(md[0], 1e4, "test zZEC 0.0001");
        assertEq(md[1], 1e6, "pUSD 1");
        assertEq(md[2], 1e3, "pBTC 0.00001");
        assertEq(md[3], 1, "at least 1");
        vm.setEnv("POOLV2_MIN_DEPOSITS", "1,2");
        vm.expectRevert(bytes("POOLV2_MIN_DEPOSITS: one per token"));
        h.minDeposits(dc);
        vm.setEnv("POOLV2_MIN_DEPOSITS", "");
    }
}
