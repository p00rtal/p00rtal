// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, Vm} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {PrivatePool} from "../../src/private/PrivatePool.sol";
import {PrivatePoolLazyRoot} from "../../src/private/PrivatePoolLazyRoot.sol";
import {PoolTransactVerifier} from "../../src/private/PoolTransactVerifier.sol";
import {PoolNoteFixtures as N} from "./PoolNoteFixtures.sol";
import {PoolTestToken} from "./PoolTestTokens.sol";

/// Note encryption v2 (PQ1: X25519 + ML-KEM-768) on the lazy-root pool (local testing): the restore
/// scenario's real ciphertexts and real proofs land, every event carries its output's exact
/// ciphertext (what a restored wallet scans), the public totals equal the sum of the restored
/// wallets' balances, and the pool refuses any ciphertext that is not 1,185 or 1,697 bytes (v1's 97
/// and 609 included). The wallet side of the same run is
/// crates/p00r-pool-notes (tests/restore.rs; bench/e2e-anvil.sh replays it on anvil).
contract PoolNoteRestoreTest is Test {
    PrivatePoolLazyRoot internal pool;
    uint256 internal d;
    uint256 internal t;

    bytes32 internal constant DEPOSITED = keccak256("Deposited(uint256,uint256,uint256,uint256,uint256,bytes)");
    bytes32 internal constant TRANSACTED =
        keccak256("Transacted(uint256,uint256,uint256,uint256,uint256,uint256,bytes,bytes)");

    function setUp() public {
        vm.chainId(N.CHAIN_ID);
        PoolTestToken zzec = new PoolTestToken("Test zZEC (unbacked)", "tzZEC", 8);
        PoolTestToken p00r = new PoolTestToken("Test p00r (unbacked)", "tp00r", 18);
        IERC20[] memory tokens = new IERC20[](2);
        tokens[0] = zzec;
        tokens[1] = p00r;
        uint256[] memory dc = new uint256[](2);
        dc[0] = 10e8;
        dc[1] = 1_000_000e18;
        uint256[] memory pc = new uint256[](2);
        pc[0] = 2_000e8;
        pc[1] = 100_000_000e18;
        deployCodeTo(
            "PrivatePoolLazyRoot.sol:PrivatePoolLazyRoot",
            abi.encode(
                new PoolTransactVerifier(),
                tokens,
                dc,
                pc,
                PrivatePoolLazyRoot.FoldConfig(address(0), address(0), address(0), 12 hours, new uint256[](0))
            ),
            N.POOL
        );
        pool = PrivatePoolLazyRoot(N.POOL);
        zzec.mint(N.DEPOSITOR, 100e8);
        p00r.mint(N.DEPOSITOR, 1_000e18);
        vm.startPrank(N.DEPOSITOR);
        zzec.approve(N.POOL, type(uint256).max);
        p00r.approve(N.POOL, type(uint256).max);
        vm.stopPrank();
    }

    /// Runs the scenario's steps until transact `stopAt` is next (type(uint256).max: all).
    function _replay(uint256 stopAt) internal {
        for (uint256 i; i < N.STEPS.length; ++i) {
            uint8 k = uint8(N.STEPS[i]);
            if (k == 2 && t == stopAt) return;
            if (k == 0) {
                N.Deposit memory x = N.deposit(d++);
                vm.prank(N.DEPOSITOR);
                (uint256 cm, uint256 leaf) = pool.deposit(x.assetId, x.amount, x.p, x.ciphertext);
                assertEq(cm, x.commitment, "deposit commitment == the wallet's");
                assertEq(leaf, x.leafIndex);
            } else if (k == 1) {
                vm.prank(address(uint160(0xF01D)));
                pool.foldRoot();
            } else {
                N.Transact memory x = N.transact(t++);
                vm.prank(N.RELAYER);
                pool.transact(x.args, x.ext);
            }
        }
    }

    function test_restore_scenario_lands_with_real_ciphertexts() public {
        vm.recordLogs();
        _replay(type(uint256).max);
        assertEq(d, N.DEPOSITS);
        assertEq(t, N.TRANSACTS);
        assertEq(pool.totals(1), N.TOTAL1, "totals == the restored wallets' balances (asset 1)");
        assertEq(pool.totals(2), N.TOTAL2, "totals == the restored wallets' balances (asset 2)");
        assertEq(pool.size(), N.LEAVES);
        assertEq(pool.pendingLeaves(), 0);
        (uint256 root,) = pool.currentRoot();
        assertEq(root, N.FINAL_ROOT, "folded root == the wallet's tree");

        // Every output's ciphertext is in its event, byte for byte, in leaf order.
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 nd;
        uint256 nt;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter != N.POOL) continue;
            if (logs[i].topics[0] == DEPOSITED) {
                (,,,, bytes memory ct) = abi.decode(logs[i].data, (uint256, uint256, uint256, uint256, bytes));
                N.Deposit memory x = N.deposit(nd++);
                assertEq(keccak256(ct), keccak256(x.ciphertext), "Deposited carries the ciphertext");
                assertEq(ct.length, pool.CT_LEN());
            } else if (logs[i].topics[0] == TRANSACTED) {
                (,,,, uint256 first,, bytes memory c0, bytes memory c1) =
                    abi.decode(logs[i].data, (uint256, uint256, uint256, uint256, uint256, uint256, bytes, bytes));
                N.Transact memory x = N.transact(nt++);
                assertEq(first, x.firstLeaf);
                assertEq(keccak256(c0), keccak256(x.ext.ciphertext0), "Transacted carries ciphertext0");
                assertEq(keccak256(c1), keccak256(x.ext.ciphertext1), "Transacted carries ciphertext1");
            }
        }
        assertEq(nd, N.DEPOSITS);
        assertEq(nt, N.TRANSACTS);
    }

    function test_memo_output_is_1697_bytes_and_lands() public {
        bool seen;
        for (uint256 i; i < N.TRANSACTS; ++i) {
            N.Transact memory x = N.transact(i);
            if (x.ext.ciphertext0.length == pool.CT_LEN_MEMO()) seen = true;
            assertTrue(x.ext.ciphertext0.length == 1185 || x.ext.ciphertext0.length == 1697);
            assertEq(x.ext.ciphertext1.length, 1185);
        }
        assertTrue(seen, "the scenario has a memo output");
        _replay(type(uint256).max); // and it lands
    }

    /// Around both v2 lengths, and v1's two lengths.
    function _lengths() internal pure returns (uint256[10] memory) {
        return [uint256(0), 1, 32, 97, 609, 1184, 1186, 1120, 1696, 1698];
    }

    function test_deposit_refuses_other_ciphertext_lengths() public {
        N.Deposit memory x = N.deposit(0);
        uint256[10] memory bad = _lengths();
        vm.startPrank(N.DEPOSITOR);
        for (uint256 i; i < bad.length; ++i) {
            vm.expectRevert(PrivatePool.BadCiphertext.selector);
            pool.deposit(x.assetId, x.amount, x.p, new bytes(bad[i]));
        }
        pool.deposit(x.assetId, x.amount, x.p, new bytes(1185));
        pool.deposit(x.assetId, x.amount, x.p, new bytes(1697));
        vm.stopPrank();
        assertEq(pool.size(), 2);
    }

    function test_transact_refuses_other_ciphertext_lengths() public {
        _replay(1);
        N.Transact memory x = N.transact(1);
        uint256[10] memory bad = _lengths();
        bytes memory c0 = x.ext.ciphertext0;
        bytes memory c1 = x.ext.ciphertext1;
        vm.startPrank(N.RELAYER);
        for (uint256 i; i < bad.length; ++i) {
            x.ext.ciphertext0 = new bytes(bad[i]);
            x.ext.ciphertext1 = c1;
            vm.expectRevert(PrivatePool.BadCiphertext.selector);
            pool.transact(x.args, x.ext);
            x.ext.ciphertext0 = c0;
            x.ext.ciphertext1 = new bytes(bad[i]);
            vm.expectRevert(PrivatePool.BadCiphertext.selector);
            pool.transact(x.args, x.ext);
        }
        // A right-length ciphertext that is not the proven one fails the proof (extHash binds it).
        x.ext.ciphertext0 = c0;
        x.ext.ciphertext1 = c1;
        x.ext.ciphertext1[50] ^= 0x01;
        vm.expectRevert(PrivatePool.InvalidProof.selector);
        pool.transact(x.args, x.ext);
        x.ext.ciphertext1[50] ^= 0x01;
        pool.transact(x.args, x.ext);
        vm.stopPrank();
    }
}
