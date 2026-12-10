// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {PrivatePoolV2X, IPoolStarkVerifier} from "../../src/multichain/PrivatePoolV2X.sol";
import {P00lLib} from "../../src/multichain/P00lLib.sol";
import {MultichainBase} from "./MultichainBase.sol";

/// Step A (DESIGN-multichain-p00ls-v0.1 §2.3, §2.5; DECISIONS 2026-12-07 items 5 and 6): asset ids
/// bound to chain and p00l, the lock window per chain (seconds, never past the deadline, released
/// by its executor), and the inbound entry points only the inbox may call. The two-part spend's
/// other rules are `PrivatePoolV2Split`'s, unchanged here and tested in test/p2split.
contract PrivatePoolV2XTest is MultichainBase {
    uint256 internal constant P = 2013265921;

    function setUp() public {
        _deployAll();
    }

    // ------------------------------------------------------------------ asset ids (§2.3)

    function test_assetIdsAreTheFormulaAndDifferPerChain() public view {
        for (uint256 k; k < 3; ++k) {
            uint256 c = chains[k];
            uint32[4] memory got = pool[c].assetIds();
            for (uint256 i; i < 2; ++i) {
                assertEq(got[i], P00lLib.assetId(c, address(pool[c]), address(tk[c][i])), "formula");
                assertGe(got[i], 1);
                assertLe(got[i], P - 2);
                assertEq(pool[c].assetToken(got[i]), address(tk[c][i]), "id -> token");
            }
            assertEq(got[2], 0);
            assertEq(got[3], 0);
        }
        assertTrue(ids[L1][0] != ids[A][0] && ids[A][0] != ids[B][0] && ids[L1][0] != ids[B][0], "per chain");
    }

    /// The same p00l address and token on two chains still gives two ids (the CREATE2 case).
    function testFuzz_assetIdBoundToChain(address p, address t, uint64 c1, uint64 c2) public pure {
        vm.assume(c1 != c2);
        uint32 a = P00lLib.assetId(c1, p, t);
        uint32 b = P00lLib.assetId(c2, p, t);
        assertGe(a, 1);
        assertLe(a, P - 2);
        // Distinct with probability 1 − 1/(p − 2); a collision would be a keccak finding.
        assertTrue(a != b);
    }

    function test_ids1to4AreNotAssets() public {
        vm.chainId(L1);
        for (uint32 id = 1; id <= 4; ++id) {
            vm.expectRevert(PrivatePoolV2X.UnknownAsset.selector);
            pool[L1].assetToken(id);
        }
        vm.prank(HOLDER);
        vm.expectRevert(PrivatePoolV2X.UnknownAsset.selector);
        pool[L1].deposit(1, 1e6, 7, new bytes(1185));
    }

    /// §2.3's linking case: the same deposit (asset, amount, recipient part, leaf index) on two
    /// chains gives two different commitments, so two different nullifiers.
    function test_sameDepositOnTwoChainsGivesTwoCommitments() public {
        // A and B have empty trees: the deposit lands at leaf 0 on both. Fund USER through the hub.
        uint256 p = 0x1234;
        uint256[2] memory cm;
        uint256[2] memory cs = [A, B];
        for (uint256 j; j < 2; ++j) {
            uint256 c = cs[j];
            vm.chainId(c);
            vm.prank(address(inbox[c]));
            tk[c][0].mint(USER, 1e6);
            vm.startPrank(USER);
            tk[c][0].approve(address(pool[c]), 1e6);
            (uint256 commitment, uint256 leaf) = pool[c].deposit(ids[c][0], 1e6, p, new bytes(1185));
            vm.stopPrank();
            assertEq(leaf, 0);
            cm[j] = commitment;
        }
        assertTrue(cm[0] != cm[1], "commitments differ across chains");
    }

    // ------------------------------------------------------------------ constructor bounds

    function test_constructorRefusesBadLockAndDelayAndChains() public {
        vm.chainId(A);
        vm.expectRevert(PrivatePoolV2X.BadConfig.selector);
        _poolWith(11, 0);
        vm.expectRevert(PrivatePoolV2X.BadConfig.selector);
        _poolWith(601, 0);
        vm.expectRevert(PrivatePoolV2X.BadConfig.selector);
        _poolWith(60, 7 days + 1);
        _poolWith(12, 0);
        _poolWith(600, 7 days);
        uint256[4] memory mainnets = [uint256(1), 8453, 42161, 10];
        for (uint256 i; i < 4; ++i) {
            vm.chainId(mainnets[i]);
            vm.expectRevert(PrivatePoolV2X.BadConfig.selector);
            _poolWith(60, 0);
        }
    }

    function _poolWith(uint256 lock, uint256 delay) internal returns (PrivatePoolV2X) {
        IERC20[] memory toks = new IERC20[](1);
        toks[0] = IERC20(address(tk[A][0]));
        uint256[] memory one = new uint256[](1);
        one[0] = 1e9;
        return new PrivatePoolV2X(
            IPoolStarkVerifier(address(verifier)), hasher, toks, one, one, one, lock, delay, address(0), address(0)
        );
    }

    function test_poolFitsTheCodeSizeLimit() public view {
        assertLe(address(pool[L1]).code.length, 24_576, "EIP-170");
    }

    // ------------------------------------------------------------------ the lock window (§2.5)

    function _begin(uint256 c, uint64 deadline)
        internal
        returns (PrivatePoolV2X.TxArgs memory t, PrivatePoolV2X.ExtData memory e, bytes memory state, bytes32 seed)
    {
        vm.chainId(c);
        (uint256 root, uint256 ri) = pool[c].currentRoot();
        t = _txArgs(root, ri, ids[c][0]);
        e = _ext(USER, 1e6, 0);
        e.deadline = deadline;
        bytes memory part1 = abi.encode("p1", ++ctr);
        t.proof = part1;
        seed = keccak256(part1);
        PrivatePoolV2X.ExtHead memory h = _head(e);
        state = pool[c].part1State(t, h, pool[c].extHashHead(h));
        vm.prank(RELAYER);
        pool[c].transactPart1(t, h);
        t.proof = abi.encode(seed);
    }

    /// Withdrawals need a funded p00l: the hub's has the faucet's float.
    function test_lockIsSecondsAndPerChain() public {
        uint64 far = uint64(T0 + 1 days);
        (PrivatePoolV2X.TxArgs memory t,,,) = _begin(L1, far);
        assertEq(pool[L1].lockSeconds(), 120);
        assertEq(pool[L1].lockedUntil(t.nullifiers[0]), T0 + 120, "hub: 120 s");
        assertEq(pool[A].lockSeconds(), 60);
        assertEq(pool[B].lockSeconds(), 60);
    }

    function test_lockNeverPastTheDeadline() public {
        (PrivatePoolV2X.TxArgs memory t,,,) = _begin(L1, uint64(T0 + 10));
        assertEq(pool[L1].lockedUntil(t.nullifiers[0]), T0 + 10, "until = min(now + lock, deadline)");
    }

    function test_lockRefusesAnotherPart1AndExpires() public {
        (PrivatePoolV2X.TxArgs memory t, PrivatePoolV2X.ExtData memory e, bytes memory state,) =
            _begin(L1, uint64(T0 + 1 days));
        // Another proof over the same notes while locked.
        bytes memory p2 = t.proof;
        t.proof = abi.encode("other", ++ctr);
        PrivatePoolV2X.ExtHead memory h = _head(e);
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2X.NullifierLocked.selector);
        pool[L1].transactPart1(t, h);
        t.proof = p2;
        // Part 2 after the lock: refused; anyone clears; another proof then spends.
        vm.warp(T0 + 121);
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2X.Expired.selector);
        pool[L1].transactPart2(t, e, state);
        vm.warp(T0 + 120);
        vm.expectRevert(PrivatePoolV2X.NotExpired.selector);
        pool[L1].clearExpired(
            keccak256(abi.encode(bytes32(_word0(state)), RELAYER)),
            keccak256(state),
            t.nullifiers[0],
            t.nullifiers[1],
            T0 + 120
        );
        vm.warp(T0 + 121);
        pool[L1].clearExpired(
            keccak256(abi.encode(bytes32(_word0(state)), RELAYER)),
            keccak256(state),
            t.nullifiers[0],
            t.nullifiers[1],
            T0 + 120
        );
        assertEq(pool[L1].lockedUntil(t.nullifiers[0]), 0, "lock freed");
    }

    function _word0(bytes memory b) internal pure returns (uint256 w) {
        assembly ("memory-safe") {
            w := mload(add(b, 32))
        }
    }

    function test_executorReleasesItsOwnEntryEarly() public {
        (PrivatePoolV2X.TxArgs memory t, PrivatePoolV2X.ExtData memory e, bytes memory state, bytes32 seed) =
            _begin(L1, uint64(T0 + 1 days));
        uint256 until = T0 + 120;
        // Someone else cannot (the key includes the sender).
        vm.prank(USER);
        vm.expectRevert(PrivatePoolV2X.NoPending.selector);
        pool[L1].release(seed, keccak256(state), t.nullifiers[0], t.nullifiers[1], until);
        vm.prank(RELAYER);
        pool[L1].release(seed, keccak256(state), t.nullifiers[0], t.nullifiers[1], until);
        assertEq(pool[L1].lockedUntil(t.nullifiers[0]), 0, "released before until");
        // The same proof never lands nor locks again.
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2X.NoPending.selector);
        pool[L1].transactPart2(t, e, state);
    }

    function test_honestWithdrawalOnTheHub() public {
        (PrivatePoolV2X.TxArgs memory t, PrivatePoolV2X.ExtData memory e, bytes memory state,) =
            _begin(L1, uint64(T0 + 1 days));
        vm.prank(RELAYER);
        pool[L1].transactPart2(t, e, state);
        assertEq(tk[L1][0].balanceOf(USER), 1e6);
        assertTrue(pool[L1].nullifierSpent(t.nullifiers[0]));
        assertEq(tk[L1][0].balanceOf(address(pool[L1])), pool[L1].totals(ids[L1][0]), "solvent");
    }

    // ------------------------------------------------------------------ inbound entry points

    function test_inboundEntryPointsAreTheInboxs() public {
        vm.chainId(A);
        vm.expectRevert(PrivatePoolV2X.NotInbox.selector);
        pool[A].recordForeignRoot(0, 5, 1);
        vm.expectRevert(PrivatePoolV2X.NotInbox.selector);
        pool[A].creditInbound(ids[A][0], 1);
        vm.startPrank(address(inbox[A]));
        vm.expectRevert(PrivatePoolV2X.BadConfig.selector);
        pool[A].recordForeignRoot(2, 5, 1); // only two inbound routes
        vm.expectRevert(PrivatePoolV2X.BadConfig.selector);
        pool[A].recordForeignRoot(0, P, 1); // non-canonical root
        vm.expectRevert(PrivatePoolV2X.UnknownAsset.selector);
        pool[A].creditInbound(1, 1);
        // Exempt from the cap (1e13): an arrival never reverts on it.
        pool[A].creditInbound(ids[A][0], 2e13);
        vm.stopPrank();
        assertEq(pool[A].totals(ids[A][0]), 2e13);
    }

    function test_claimNeedsAKnownForeignRootOldEnough() public {
        vm.chainId(A);
        vm.prank(address(inbox[A]));
        pool[A].recordForeignRoot(0, 77, 3);
        (uint256 root, uint256 ri, uint64 at) = pool[A].currentForeignRoot(0);
        assertEq(root, 77);
        assertEq(at, T0);
        PrivatePoolV2X.TxArgs memory t = _txArgs(root, ri, 0);
        PrivatePoolV2X.ExtData memory e = _ext(address(0), 0, 0);
        PrivatePoolV2X.ExtHead memory h = _head(e);
        t.proof = hex"01";
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2X.RootTooYoung.selector);
        pool[A].transactPart1(t, h);
        vm.warp(T0 + CLAIM_WAIT - 1);
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2X.RootTooYoung.selector);
        pool[A].transactPart1(t, h);
        // Wrong root, other route, a route out of range: unknown.
        vm.warp(T0 + CLAIM_WAIT);
        t.root = 78;
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2X.UnknownRoot.selector);
        pool[A].transactPart1(t, h);
        t.root = 77;
        t.rootIndex = ri | (uint256(1) << 128);
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2X.UnknownRoot.selector);
        pool[A].transactPart1(t, h);
        t.rootIndex = ri | (uint256(5) << 128);
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2X.UnknownRoot.selector);
        pool[A].transactPart1(t, h);
        // The local ring never answers for a foreign root.
        t.rootIndex = ri & ~pool[A].FOREIGN_FLAG();
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2X.UnknownRoot.selector);
        pool[A].transactPart1(t, h);
        t.rootIndex = ri;
        vm.prank(RELAYER);
        pool[A].transactPart1(t, h);
    }
}
