// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, console2} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {PrivatePool} from "../../src/private/PrivatePool.sol";
import {PrivatePoolLazyRoot} from "../../src/private/PrivatePoolLazyRoot.sol";
import {PoolTransactVerifier} from "../../src/private/PoolTransactVerifier.sol";
import {IPoolVerifier} from "../../src/private/IPoolVerifier.sol";
import {Poseidon2T3} from "./Poseidon2T3.sol";
import {PoolFixtures as F} from "./PoolFixtures.sol";
import {PoolTestToken} from "./PoolTestTokens.sol";
import {MockPoolVerifier} from "./MockPoolVerifier.sol";
import {PoolCt} from "./PoolCt.sol";

uint256 constant R_LAZY = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;

/// @notice TEST ONLY: the lazy pool's tree internals (reference checks and the gas sweep).
contract PoolLazyTreeHarness is PrivatePoolLazyRoot {
    constructor(IPoolVerifier v, IERC20[] memory t, uint256[] memory dc, uint256[] memory pc)
        PrivatePoolLazyRoot(v, t, dc, pc, PrivatePoolLazyRoot.FoldConfig(address(0), address(0), address(0), 12 hours, new uint256[](0)))
    {}

    function insertLeaf(uint256 leaf) external {
        uint256 n = size;
        _insert(leaf, n);
        _pushRoot(n + 1);
    }

    function insertPairLeaves(uint256 a, uint256 b) external {
        uint256 n = size;
        _insertPair(a, b, n);
        _pushRoot(n + 2);
    }

    /// @dev Bench only: a tree of `n` leaves with every frontier and ring slot nonzero (steady
    /// state), `pending` of them not yet folded. Values are arbitrary field elements.
    function benchSetSize(uint64 n, uint64 pending) external {
        for (uint256 l; l <= DEPTH; ++l) {
            sideNodes[l] = l + 1;
        }
        for (uint256 i; i < ROOT_HISTORY; ++i) {
            roots[i] = i + 1;
        }
        size = n;
        foldedSize = n - pending;
        rootSeq = 1000;
    }
}

/// A gas-drop recipient that tries to fold from inside `transact` (it must be refused).
contract FoldingRecipient {
    bool public tried;
    bool public refused;

    receive() external payable {
        tried = true;
        try PrivatePoolLazyRoot(msg.sender).foldRoot() {}
        catch (bytes memory err) {
            refused = bytes4(err) == ReentrancyGuardTransient.ReentrancyGuardReentrantCall.selector;
        }
    }
}

/// The lazy pool with the real (dev-setup) verifier at the fixtures' address: the fixtures' real
/// proofs land when the pool is folded after every operation, so roots and ring slots match v0.1.
contract PrivatePoolLazyRootTest is Test {
    PrivatePoolLazyRoot internal pool;
    PoolTestToken internal zzec;
    PoolTestToken internal p00r;
    bytes internal constant DEPOSIT_CT = PoolCt.CT;

    function setUp() public {
        vm.chainId(F.CHAIN_ID);
        zzec = new PoolTestToken("Test zZEC (unbacked)", "tzZEC", 8);
        p00r = new PoolTestToken("Test p00r (unbacked)", "tp00r", 18);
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
            F.POOL
        );
        pool = PrivatePoolLazyRoot(F.POOL);
        zzec.mint(F.ALICE, 1_000e8);
        p00r.mint(F.ALICE, 1_000e18);
        vm.startPrank(F.ALICE);
        zzec.approve(address(pool), type(uint256).max);
        p00r.approve(address(pool), type(uint256).max);
        for (uint256 k; k < F.WARM; ++k) {
            pool.deposit(1, 1, k + 1, PoolCt.CT);
            pool.foldRoot();
        }
        vm.stopPrank();
    }

    function _send(F.Transact memory t) internal {
        vm.deal(t.sender, t.sender.balance + t.ext.gasDrop);
        vm.prank(t.sender);
        pool.transact{value: t.ext.gasDrop}(t.args, t.ext);
    }

    function _deposits(bool foldEach) internal {
        vm.startPrank(F.ALICE);
        for (uint256 i; i < F.DEPOSITS; ++i) {
            F.Deposit memory d = F.deposit(i);
            (uint256 cm,) = pool.deposit(d.assetId, d.amount, d.p, DEPOSIT_CT);
            assertEq(cm, d.commitment);
            if (foldEach) {
                (, uint256 root) = pool.foldRoot();
                assertEq(root, d.rootAfter, "folded root == v0.1's root after the same deposit");
            }
        }
        vm.stopPrank();
    }

    function test_warm_root_matches_rust_tree() public view {
        (uint256 root, uint256 idx) = pool.currentRoot();
        assertEq(root, F.WARM_ROOT);
        assertEq(idx, F.WARM % pool.ROOT_HISTORY());
        assertEq(pool.foldedSize(), F.WARM);
        assertEq(pool.pendingLeaves(), 0);
    }

    /// The fixtures' scenario with real proofs, folding after each operation (anyone may fold).
    function test_scenario_with_real_proofs_and_folds() public {
        _deposits(true);
        for (uint256 i; i < F.TRANSACTS; ++i) {
            F.Transact memory t = F.transact(i);
            _send(t);
            assertEq(pool.pendingLeaves(), 2);
            vm.prank(address(uint160(0xF01D + i)));
            (, uint256 root) = pool.foldRoot();
            assertEq(root, t.rootAfter, t.label);
            assertEq(pool.totals(1), zzec.balanceOf(address(pool)));
            assertEq(pool.totals(2), p00r.balanceOf(address(pool)));
        }
        assertEq(pool.size(), F.WARM + F.DEPOSITS + 2 * F.TRANSACTS);
        assertEq(pool.foldedSize(), pool.size());
    }

    /// I2: deposit and transact never record a root; only foldRoot does.
    function test_deposit_and_transact_record_no_root() public {
        (uint256 r0, uint256 i0) = pool.currentRoot();
        uint64 seq0 = pool.rootSeq();
        _deposits(false);
        (uint256 r1, uint256 i1) = pool.currentRoot();
        assertEq(r1, r0);
        assertEq(i1, i0);
        assertEq(pool.rootSeq(), seq0);
        assertEq(pool.pendingLeaves(), F.DEPOSITS);
    }

    /// I5 then I4: a note is not spendable before the fold that covers it, and is right after.
    function test_unfolded_notes_not_spendable_until_folded() public {
        _deposits(false);
        F.Transact memory t = F.transact(0);
        vm.prank(t.sender);
        vm.expectRevert(PrivatePool.UnknownRoot.selector);
        pool.transact(t.args, t.ext);
        // Folding once covers all three deposits: the root equals the root after the third one,
        // but it sits in a different ring slot than v0.1's (one fold, not three), so the fixture's
        // ring hint no longer matches. Fold-per-op keeps it aligned (previous test); here we only
        // check the folded root covers every pending leaf.
        (, uint256 root) = pool.foldRoot();
        assertEq(root, F.deposit(F.DEPOSITS - 1).rootAfter);
        assertEq(pool.pendingLeaves(), 0);
    }

    /// I3 + I8: anyone can fold; a fold with nothing new reverts (the ring cannot be spun).
    function testFuzz_fold_is_permissionless_and_idempotent(address caller) public {
        vm.assume(caller != address(0));
        vm.prank(F.ALICE);
        pool.deposit(1, 1, 12345, PoolCt.CT);
        vm.prank(caller);
        pool.foldRoot();
        vm.prank(caller);
        vm.expectRevert(PrivatePoolLazyRoot.NothingToFold.selector);
        pool.foldRoot();
    }

    /// I9: foldRoot cannot run inside transact (a gas-drop recipient that tries is refused).
    function test_fold_inside_transact_is_refused() public {
        _deposits(true);
        _send(F.transact(0));
        pool.foldRoot();
        F.Transact memory t = F.transact(1); // withdraw-with-gas to F.RECIPIENT
        FoldingRecipient impl = new FoldingRecipient();
        vm.etch(F.RECIPIENT, address(impl).code);
        _send(t);
        assertTrue(FoldingRecipient(payable(F.RECIPIENT)).tried(), "recipient was called");
        assertTrue(FoldingRecipient(payable(F.RECIPIENT)).refused(), "reentrant fold refused");
        assertEq(pool.pendingLeaves(), 2);
    }
}

/// The lazy tree against a naive LeanIMT, and the gas sweep (mock verifier).
contract PrivatePoolLazyTreeTest is Test {
    PoolLazyTreeHarness internal h;

    function setUp() public {
        IERC20[] memory t = new IERC20[](1);
        t[0] = new PoolTestToken("x", "x", 8);
        uint256[] memory c = new uint256[](1);
        c[0] = 1e20;
        h = new PoolLazyTreeHarness(new MockPoolVerifier(), t, c, c);
    }

    function _naiveRoot(uint256[] memory leaves, uint256 n) internal pure returns (uint256) {
        uint256[] memory level = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            level[i] = leaves[i];
        }
        while (n > 1) {
            uint256 m = (n + 1) / 2;
            for (uint256 i; i < m; ++i) {
                level[i] = 2 * i + 1 < n ? Poseidon2T3.hash(level[2 * i], level[2 * i + 1], 1) : level[2 * i];
            }
            n = m;
        }
        return level[0];
    }

    /// I1 + I6: whatever the interleaving of inserts and folds, every recorded root is the LeanIMT
    /// root of all leaves inserted before that fold (no subset, no reordering).
    function testFuzz_lazy_tree_matches_naive(uint256 seed, uint8 steps) public {
        steps = uint8(bound(steps, 1, 40));
        uint256[] memory leaves = new uint256[](2 * uint256(steps));
        uint256 n;
        for (uint256 s; s < steps; ++s) {
            uint256 a = uint256(keccak256(abi.encode(seed, s, 0))) % R_LAZY;
            uint256 r = uint256(keccak256(abi.encode(seed, s)));
            if (r % 2 == 0) {
                leaves[n++] = a;
                h.insertLeaf(a);
            } else {
                uint256 b = uint256(keccak256(abi.encode(seed, s, 1))) % R_LAZY;
                leaves[n++] = a;
                leaves[n++] = b;
                h.insertPairLeaves(a, b);
            }
            if ((r >> 8) % 3 == 0 || s + 1 == steps) {
                (, uint256 root) = h.foldRoot();
                assertEq(root, _naiveRoot(leaves, n), "folded root == naive root of every leaf so far");
                assertEq(h.foldedSize(), n);
                assertEq(h.pendingLeaves(), 0);
            } else {
                assertEq(h.foldedSize() + h.pendingLeaves(), n);
            }
        }
    }

    /// Gas: the per-transaction tree cost without the fold, the fold alone, and v0.1's sum, by
    /// tree size (cold storage, as in a fresh transaction; averaged like PoolGasBenchTest).
    function test_bench_lazy_tree_gas_vs_size() public {
        uint256 a = uint256(keccak256("leaf a")) % R_LAZY;
        uint256 b = uint256(keccak256("leaf b")) % R_LAZY;
        for (uint256 k = 4; k <= 22; k += 2) {
            uint256 sumPair;
            uint256 sumLeaf;
            uint256 sumFold;
            uint256 maxFold;
            for (uint256 j; j < 32; ++j) {
                uint256 n = ((1 << k) + uint256(keccak256(abi.encode(k, j))) % (1 << k)) & ~uint256(1);
                h.benchSetSize(uint64(n), 0);
                vm.cool(address(h));
                uint256 g = gasleft();
                h.insertPairLeaves(a, b);
                sumPair += g - gasleft();
                vm.cool(address(h));
                g = gasleft();
                h.foldRoot();
                uint256 f = g - gasleft();
                sumFold += f;
                if (f > maxFold) maxFold = f;
                h.benchSetSize(uint64(n + 1), 0);
                vm.cool(address(h));
                g = gasleft();
                h.insertLeaf(a);
                sumLeaf += g - gasleft();
            }
            console2.log("log2 size", k);
            console2.log("  lazy: insert pair, insert one (avg):", sumPair / 32, sumLeaf / 32);
            console2.log("  fold (avg, max):", sumFold / 32, maxFold);
        }
    }

    /// I3 (bounded): the most expensive fold (2^24 - 1 leaves: 24 frontier nodes, 23 hashes) fits
    /// easily in a block, so a fold can always be paid for.
    function test_worst_case_fold_gas() public {
        h.benchSetSize(uint64((1 << 24) - 1), 1);
        vm.cool(address(h));
        uint256 g = gasleft();
        h.foldRoot();
        uint256 used = g - gasleft();
        console2.log("worst-case fold gas (2^24 - 1 leaves):", used);
        assertLt(used, 300_000);
    }
}

/// Handler: random deposits, mock-verified transacts and folds by random actors, with ghost
/// copies of every leaf and every unspent note value.
contract LazyPoolHandler is Test {
    PrivatePoolLazyRoot internal pool;
    PoolTestToken internal t1;
    PoolTestToken internal t2;
    address[3] internal actors = [address(0x3001), address(0x3002), address(0x3003)];
    uint256[] public leafList;
    uint256 public ghost1;
    uint256 public ghost2;
    uint256 public folds;
    uint256 public foldFailures;
    uint256 public spends;
    uint256 internal nonce;

    constructor(PrivatePoolLazyRoot p, PoolTestToken a, PoolTestToken b) {
        pool = p;
        t1 = a;
        t2 = b;
        for (uint256 i; i < 3; ++i) {
            a.mint(actors[i], 1e30);
            b.mint(actors[i], 1e30);
            vm.startPrank(actors[i]);
            a.approve(address(p), type(uint256).max);
            b.approve(address(p), type(uint256).max);
            vm.stopPrank();
        }
    }

    function leafCount() external view returns (uint256) {
        return leafList.length;
    }

    function leafAt(uint256 i) external view returns (uint256) {
        return leafList[i];
    }

    function _fresh() internal returns (uint256) {
        return uint256(keccak256(abi.encode("lazy-handler", ++nonce))) % R_LAZY;
    }

    function deposit(uint256 actor, bool second, uint96 amount) external {
        uint32 asset = second ? 2 : 1;
        uint256 cap = second ? 1_000_000e18 : 10e8;
        uint256 room = (second ? 100_000_000e18 : 2_000e8) - pool.totals(asset);
        if (room == 0) return;
        amount = uint96(bound(amount, 1, cap < room ? cap : room));
        vm.prank(actors[actor % 3]);
        (uint256 cm,) = pool.deposit(asset, amount, _fresh(), PoolCt.CT);
        leafList.push(cm);
        if (second) ghost2 += amount;
        else ghost1 += amount;
    }

    function transact(uint256 actor, uint96 w0, uint96 w1, uint96 fee, bool feeSlot1) external {
        (uint256 root, uint256 idx) = pool.currentRoot();
        if (root == 0) return; // nothing folded yet: nothing is spendable
        w0 = uint96(bound(w0, 0, ghost1));
        w1 = uint96(bound(w1, 0, ghost2));
        fee = uint96(bound(fee, 0, feeSlot1 ? ghost2 - w1 : ghost1 - w0));
        PrivatePool.ExtData memory e;
        e.recipient = actors[(actor % 3 + 1) % 3];
        e.withdraw0 = w0;
        e.withdraw1 = w1;
        e.fee = fee;
        e.feeSlot = feeSlot1 ? 1 : 0;
        e.deadline = uint64(block.timestamp + 1);
        e.ciphertext0 = PoolCt.CT;
        e.ciphertext1 = PoolCt.CT;
        PrivatePool.TxArgs memory t;
        (t.root, t.rootIndex) = (root, idx);
        t.slotAssets = [uint32(1), 2];
        t.nullifiers = [_fresh(), _fresh()];
        t.commitments = [_fresh(), _fresh()];
        vm.prank(actors[actor % 3]);
        pool.transact(t, e);
        leafList.push(t.commitments[0]);
        leafList.push(t.commitments[1]);
        ghost1 -= w0 + (feeSlot1 ? 0 : fee);
        ghost2 -= w1 + (feeSlot1 ? fee : 0);
        spends++;
    }

    /// Anyone folds; it must succeed whenever a leaf is pending (no stuck notes).
    function fold(uint256 actor) external {
        bool pending = pool.size() > pool.foldedSize();
        vm.prank(address(uint160(0x4000 + actor % 97)));
        try pool.foldRoot() {
            folds++;
            if (!pending) foldFailures++; // a fold with nothing pending must not succeed
        } catch {
            if (pending) foldFailures++;
        }
    }
}

contract PrivatePoolLazyRootInvariantTest is Test {
    PrivatePoolLazyRoot internal pool;
    PoolTestToken internal zzec;
    PoolTestToken internal p00r;
    LazyPoolHandler internal handler;

    function setUp() public {
        zzec = new PoolTestToken("Test zZEC (unbacked)", "tzZEC", 8);
        p00r = new PoolTestToken("Test p00r (unbacked)", "tp00r", 18);
        IERC20[] memory t = new IERC20[](2);
        t[0] = zzec;
        t[1] = p00r;
        uint256[] memory dc = new uint256[](2);
        dc[0] = 10e8;
        dc[1] = 1_000_000e18;
        uint256[] memory pc = new uint256[](2);
        pc[0] = 2_000e8;
        pc[1] = 100_000_000e18;
        pool = new PrivatePoolLazyRoot(
            new MockPoolVerifier(), t, dc, pc, PrivatePoolLazyRoot.FoldConfig(address(0), address(0), address(0), 12 hours, new uint256[](0))
        );
        handler = new LazyPoolHandler(pool, zzec, p00r);
        targetContract(address(handler));
    }

    function _naiveRoot(uint256 n) internal view returns (uint256) {
        uint256[] memory level = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            level[i] = handler.leafAt(i);
        }
        while (n > 1) {
            uint256 m = (n + 1) / 2;
            for (uint256 i; i < m; ++i) {
                level[i] = 2 * i + 1 < n ? Poseidon2T3.hash(level[2 * i], level[2 * i + 1], 1) : level[2 * i];
            }
            n = m;
        }
        return level[0];
    }

    /// forge-config: default.invariant.fail-on-revert = true
    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 48
    function invariant_lazy_root_is_the_folded_prefix_and_accounting_holds() public view {
        uint256 n = pool.size();
        uint256 folded = pool.foldedSize();
        assertEq(n, handler.leafCount(), "one leaf per note, in order");
        assertLe(folded, n, "never folds past the tree");
        (uint256 root,) = pool.currentRoot();
        if (folded == 0) assertEq(root, 0, "no root before the first fold");
        else assertEq(root, _naiveRoot(folded), "the latest root is the naive root of the folded prefix");
        assertEq(handler.foldFailures(), 0, "fold succeeds iff a leaf is pending");
        assertEq(pool.totals(1), zzec.balanceOf(address(pool)), "zZEC totals == balance");
        assertEq(pool.totals(2), p00r.balanceOf(address(pool)), "p00r totals == balance");
        assertEq(pool.totals(1), handler.ghost1(), "zZEC totals == unspent notes");
        assertEq(pool.totals(2), handler.ghost2(), "p00r totals == unspent notes");
    }

    /// The run exercised all three actions (the invariant is not vacuous).
    function afterInvariant() public view {
        assertGt(handler.spends(), 0, "some spends landed");
        assertGt(handler.folds(), 0, "some folds landed");
    }
}
