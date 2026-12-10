// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {PrivatePool} from "../../src/private/PrivatePool.sol";
import {PoolTransactVerifier} from "../../src/private/PoolTransactVerifier.sol";
import {IPoolVerifier} from "../../src/private/IPoolVerifier.sol";
import {Poseidon2T3} from "./Poseidon2T3.sol";
import {Poseidon2T3Code} from "../../src/private/Poseidon2T3Code.sol";
import {PoolFixtures as F} from "./PoolFixtures.sol";
import {PoolTestToken} from "./PoolTestTokens.sol";
import {PoolCt} from "./PoolCt.sol";

/// Shared setup: the real (dev-setup) verifier, two tokens, the pool deployed at the fixtures'
/// address, and the WARM warm-up deposits, so the fixtures' real proofs apply. Local testing only.
abstract contract PoolBase is Test {
    PrivatePool internal pool;
    PoolTestToken internal zzec;
    PoolTestToken internal p00r;
    IPoolVerifier internal verifier;

    uint256 internal constant DEPOSIT_CAP_ZEC = 10e8; // 10 ZEC per deposit (the design's note cap)
    uint256 internal constant POOL_CAP_ZEC = 2_000e8;
    uint256 internal constant DEPOSIT_CAP_P00R = 1_000_000e18;
    uint256 internal constant POOL_CAP_P00R = 100_000_000e18;
    bytes internal constant DEPOSIT_CT = PoolCt.CT;

    function _deployPool(IPoolVerifier v) internal {
        IERC20[] memory tokens = new IERC20[](2);
        tokens[0] = zzec;
        tokens[1] = p00r;
        uint256[] memory dc = new uint256[](2);
        dc[0] = DEPOSIT_CAP_ZEC;
        dc[1] = DEPOSIT_CAP_P00R;
        uint256[] memory pc = new uint256[](2);
        pc[0] = POOL_CAP_ZEC;
        pc[1] = POOL_CAP_P00R;
        deployCodeTo("PrivatePool.sol:PrivatePool", abi.encode(v, tokens, dc, pc), F.POOL);
        pool = PrivatePool(F.POOL);
    }

    function setUp() public virtual {
        vm.chainId(F.CHAIN_ID);
        zzec = new PoolTestToken("Test zZEC (unbacked)", "tzZEC", 8);
        p00r = new PoolTestToken("Test p00r (unbacked)", "tp00r", 18);
        verifier = new PoolTransactVerifier();
        _deployPool(verifier);
        zzec.mint(F.ALICE, 1_000e8);
        p00r.mint(F.ALICE, 1_000e18);
        vm.startPrank(F.ALICE);
        zzec.approve(address(pool), type(uint256).max);
        p00r.approve(address(pool), type(uint256).max);
        for (uint256 k; k < F.WARM; ++k) {
            pool.deposit(1, 1, k + 1, PoolCt.CT);
        }
        vm.stopPrank();
    }

    function _depositFixtures() internal {
        vm.startPrank(F.ALICE);
        for (uint256 i; i < F.DEPOSITS; ++i) {
            F.Deposit memory d = F.deposit(i);
            (uint256 cm,) = pool.deposit(d.assetId, d.amount, d.p, DEPOSIT_CT);
            assertEq(cm, d.commitment, "deposit commitment (Rust == Solidity)");
            (uint256 root,) = pool.currentRoot();
            assertEq(root, d.rootAfter, "root after deposit");
        }
        vm.stopPrank();
    }

    function _send(F.Transact memory t) internal {
        vm.deal(t.sender, t.sender.balance + t.ext.gasDrop);
        vm.prank(t.sender);
        pool.transact{value: t.ext.gasDrop}(t.args, t.ext);
    }

    function _run(uint256 upTo) internal {
        _depositFixtures();
        for (uint256 i; i < upTo; ++i) {
            _send(F.transact(i));
        }
    }

    function _assertTotalsMatchBalances() internal view {
        assertEq(pool.totals(1), zzec.balanceOf(address(pool)), "zZEC totals == balance");
        assertEq(pool.totals(2), p00r.balanceOf(address(pool)), "p00r totals == balance");
        assertEq(address(pool).balance, 0, "the pool never keeps ETH");
    }
}

contract PrivatePoolFixturesTest is PoolBase {
    function test_poseidon2_matches_rust_vectors() public view {
        address h = pool.hasher();
        for (uint256 i; i < F.KATS; ++i) {
            uint256[4] memory v = F.kat(i);
            assertEq(Poseidon2T3.hash(v[0], v[1], v[2]), v[3], "Yul reference");
            assertEq(Poseidon2T3Code.hash(h, v[0], v[1], v[2]), v[3], "pool's bytecode hasher");
        }
    }

    /// The pool's bytecode hasher equals the Yul reference on any reduced input and any tag.
    function testFuzz_bytecode_hasher_matches_yul(uint256 a, uint256 b, uint256 tag) public view {
        uint256 r = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;
        a = bound(a, 0, r - 1);
        b = bound(b, 0, r - 1);
        tag = bound(tag, 0, r - 1);
        assertEq(Poseidon2T3Code.hash(pool.hasher(), a, b, tag), Poseidon2T3.hash(a, b, tag));
    }

    function test_hasher_code_is_the_generated_runtime() public view {
        bytes memory init = Poseidon2T3Code.INIT;
        bytes memory rt = new bytes(init.length - 10);
        for (uint256 i; i < rt.length; ++i) {
            rt[i] = init[i + 10];
        }
        assertEq(pool.hasher().code, rt);
    }

    function test_warm_root_matches_rust_tree() public view {
        (uint256 root, uint256 idx) = pool.currentRoot();
        assertEq(root, F.WARM_ROOT);
        assertEq(idx, F.WARM % pool.ROOT_HISTORY());
        assertEq(pool.size(), F.WARM);
    }

    /// The whole scenario with real proofs: deposits, a relayed transfer, withdraw-with-gas, a
    /// two-asset transfer with the fee in $p00r, a self-submitted withdraw.
    function test_scenario_with_real_proofs() public {
        _depositFixtures();
        uint256 relayerZ = zzec.balanceOf(F.RELAYER);
        uint256 relayerP = p00r.balanceOf(F.RELAYER);
        for (uint256 i; i < F.TRANSACTS; ++i) {
            F.Transact memory t = F.transact(i);
            _send(t);
            (uint256 root,) = pool.currentRoot();
            assertEq(root, t.rootAfter, t.label);
            assertTrue(pool.nullifierSpent(t.args.nullifiers[0]) && pool.nullifierSpent(t.args.nullifiers[1]));
            _assertTotalsMatchBalances();
        }
        // Public boundary flows, exactly as signed.
        assertEq(zzec.balanceOf(F.RELAYER) - relayerZ, 100_000 + 200_000, "relayer zZEC fees");
        assertEq(p00r.balanceOf(F.RELAYER) - relayerP, 5e18, "relayer $p00r fee");
        assertEq(zzec.balanceOf(F.RECIPIENT), 550_000_000 + 49_800_000, "withdrawn");
        assertEq(F.RECIPIENT.balance, F.GAS_DROP, "gas drop delivered");
        // What stays in the pool: the warm-up + Carol's 1.999 zZEC; Alice's 95 $p00r.
        assertEq(pool.totals(1), F.WARM + 199_900_000);
        assertEq(pool.totals(2), 95e18);
        assertEq(pool.size(), F.WARM + F.DEPOSITS + 2 * F.TRANSACTS);
    }

    function test_double_spend_reverts() public {
        _run(1);
        F.Transact memory t = F.transact(0);
        vm.prank(t.sender);
        vm.expectRevert(PrivatePool.NullifierSpent.selector);
        pool.transact(t.args, t.ext);
    }

    function test_same_nullifier_twice_in_one_tx_reverts() public {
        _depositFixtures();
        F.Transact memory t = F.transact(0);
        t.args.nullifiers[1] = t.args.nullifiers[0];
        vm.prank(t.sender);
        vm.expectRevert(PrivatePool.NullifierSpent.selector);
        pool.transact(t.args, t.ext);
    }

    function test_root_replay_after_eviction_reverts() public {
        _run(1);
        // T2's root is the root after T1; push ROOT_HISTORY more roots to evict it.
        vm.startPrank(F.ALICE);
        for (uint256 k; k < pool.ROOT_HISTORY(); ++k) {
            pool.deposit(1, 1, 7, PoolCt.CT);
        }
        vm.stopPrank();
        F.Transact memory t = F.transact(1);
        vm.deal(t.sender, 1 ether);
        vm.prank(t.sender);
        vm.expectRevert(PrivatePool.UnknownRoot.selector);
        pool.transact{value: t.ext.gasDrop}(t.args, t.ext);
    }

    function test_root_still_valid_within_history() public {
        _run(1);
        vm.startPrank(F.ALICE);
        for (uint256 k; k < pool.ROOT_HISTORY() - 1; ++k) {
            pool.deposit(1, 1, 7, PoolCt.CT);
        }
        vm.stopPrank();
        _send(F.transact(1));
        _assertTotalsMatchBalances();
    }

    function test_unknown_or_zero_root_reverts() public {
        _depositFixtures();
        F.Transact memory t = F.transact(0);
        t.args.root = 12345;
        vm.prank(t.sender);
        vm.expectRevert(PrivatePool.UnknownRoot.selector);
        pool.transact(t.args, t.ext);
        t.args.root = 0;
        t.args.rootIndex = 255; // an unwritten ring slot holds 0
        vm.prank(t.sender);
        vm.expectRevert(PrivatePool.UnknownRoot.selector);
        pool.transact(t.args, t.ext);
    }

    /// Every ExtData field is bound: changing any one (and paying accordingly) fails the proof.
    function test_relayer_cannot_change_any_bound_field() public {
        _depositFixtures();
        for (uint256 k; k < 9; ++k) {
            F.Transact memory t = F.transact(0);
            if (k == 0) t.ext.fee += 1;
            if (k == 1) t.ext.recipient = address(0xBEEF);
            if (k == 2) t.ext.withdraw0 = 1;
            if (k == 3) t.ext.ciphertext0[0] ^= 0x01; // same length, one bit flipped
            if (k == 4) t.ext.ciphertext1[96] ^= 0x80;
            if (k == 5) t.ext.deadline -= 1;
            if (k == 6) t.ext.validAfter = 1;
            if (k == 7) {
                t.ext.feeSlot = 1;
                t.args.slotAssets[1] = 1;
            }
            if (k == 8) t.args.commitments[1] += 1;
            if (k == 2) t.ext.recipient = address(0xBEEF);
            vm.prank(t.sender);
            vm.expectRevert(PrivatePool.InvalidProof.selector);
            pool.transact(t.args, t.ext);
        }
        // The untouched transaction still lands.
        _send(F.transact(0));
    }

    function test_gas_drop_amount_is_bound() public {
        _run(1);
        F.Transact memory t = F.transact(1);
        // The relayer attaches less than signed.
        vm.deal(t.sender, 1 ether);
        vm.prank(t.sender);
        vm.expectRevert(PrivatePool.BadGasDrop.selector);
        pool.transact{value: t.ext.gasDrop - 1}(t.args, t.ext);
        // Or changes the signed amount to match what it attaches.
        t.ext.gasDrop -= 1;
        vm.prank(t.sender);
        vm.expectRevert(PrivatePool.InvalidProof.selector);
        pool.transact{value: t.ext.gasDrop}(t.args, t.ext);
    }

    function test_named_executor_only() public {
        _depositFixtures();
        F.Transact memory t = F.transact(0);
        vm.prank(address(0xBAD));
        vm.expectRevert(PrivatePool.NotExecutor.selector);
        pool.transact(t.args, t.ext);
    }

    function test_open_relay_pays_whoever_lands_it() public {
        _run(1);
        F.Transact memory t = F.transact(1); // executor = 0
        address other = address(0xA11CE);
        vm.deal(other, 1 ether);
        vm.prank(other);
        pool.transact{value: t.ext.gasDrop}(t.args, t.ext);
        assertEq(zzec.balanceOf(other), t.ext.fee);
    }

    function test_outside_window_reverts() public {
        _depositFixtures();
        F.Transact memory t = F.transact(0);
        vm.warp(uint256(t.ext.deadline) + 1);
        vm.prank(t.sender);
        vm.expectRevert(PrivatePool.OutsideWindow.selector);
        pool.transact(t.args, t.ext);
    }

    /// A reverted transaction pays the relayer nothing; the same one landing pays the signed fee.
    function test_relayer_paid_only_on_success() public {
        _depositFixtures();
        F.Transact memory t = F.transact(0);
        uint256 before = zzec.balanceOf(F.RELAYER);
        t.ext.fee += 1;
        vm.prank(t.sender);
        vm.expectRevert(PrivatePool.InvalidProof.selector);
        pool.transact(t.args, t.ext);
        assertEq(zzec.balanceOf(F.RELAYER), before);
        _send(F.transact(0));
        assertEq(zzec.balanceOf(F.RELAYER), before + 100_000);
    }

    function test_proof_for_another_pool_or_chain_fails() public {
        _depositFixtures();
        F.Transact memory t = F.transact(0);
        vm.chainId(1);
        vm.prank(t.sender);
        vm.expectRevert(PrivatePool.InvalidProof.selector);
        pool.transact(t.args, t.ext);
    }

    function test_verifier_rejects_inputs_outside_field() public view {
        F.Transact memory t = F.transact(0);
        uint256[8] memory input;
        input[0] = type(uint256).max;
        assertFalse(verifier.verifyProof(t.args.proof, input));
    }
}
