// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {PrivatePool} from "../../src/private/PrivatePool.sol";
import {IPoolVerifier} from "../../src/private/IPoolVerifier.sol";
import {Poseidon2T3} from "./Poseidon2T3.sol";
import {MockPoolVerifier} from "./MockPoolVerifier.sol";
import {PoolTestToken, FeeOnTransferToken} from "./PoolTestTokens.sol";
import {PoolTreeHarness} from "./PoolTreeHarness.sol";
import {PoolCt} from "./PoolCt.sol";

uint256 constant R_FIELD = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;

/// Accounting tests with a verifier that accepts every in-field proof: they check what the
/// contract does with the public data (totals, payouts, caps, the tree, replay state). Whether a
/// proof can exist is the circuit's job (crates/p00r-pool-circuit tests, PrivatePool.t.sol).
abstract contract MockPoolBase is Test {
    PrivatePool internal pool;
    PoolTestToken internal zzec;
    PoolTestToken internal p00r;
    MockPoolVerifier internal mock;
    uint256 internal constant DEPOSIT_CAP_ZEC = 10e8;
    uint256 internal constant POOL_CAP_ZEC = 2_000e8;
    uint256 internal constant DEPOSIT_CAP_P00R = 1_000_000e18;
    uint256 internal constant POOL_CAP_P00R = 100_000_000e18;
    uint256 internal nonce;

    function _config() internal view returns (IERC20[] memory t, uint256[] memory dc, uint256[] memory pc) {
        t = new IERC20[](2);
        t[0] = zzec;
        t[1] = p00r;
        dc = new uint256[](2);
        dc[0] = DEPOSIT_CAP_ZEC;
        dc[1] = DEPOSIT_CAP_P00R;
        pc = new uint256[](2);
        pc[0] = POOL_CAP_ZEC;
        pc[1] = POOL_CAP_P00R;
    }

    function setUp() public virtual {
        zzec = new PoolTestToken("Test zZEC (unbacked)", "tzZEC", 8);
        p00r = new PoolTestToken("Test p00r (unbacked)", "tp00r", 18);
        mock = new MockPoolVerifier();
        (IERC20[] memory t, uint256[] memory dc, uint256[] memory pc) = _config();
        pool = new PrivatePool(mock, t, dc, pc);
    }

    function _fund(address who, uint256 z, uint256 p) internal {
        zzec.mint(who, z);
        p00r.mint(who, p);
        vm.startPrank(who);
        zzec.approve(address(pool), type(uint256).max);
        p00r.approve(address(pool), type(uint256).max);
        vm.stopPrank();
    }

    function _fresh() internal returns (uint256) {
        return uint256(keccak256(abi.encode("p00rtal-test", ++nonce))) % R_FIELD;
    }

    /// A mock-verified transact with fresh nullifiers and commitments.
    function _tx(uint32 a0, uint32 a1) internal view returns (PrivatePool.TxArgs memory t) {
        (t.root, t.rootIndex) = pool.currentRoot();
        t.slotAssets = [a0, a1];
    }

    function _ext(address recipient, uint96 w0, uint96 w1, uint96 fee, uint8 feeSlot)
        internal
        view
        returns (PrivatePool.ExtData memory e)
    {
        e.recipient = recipient;
        e.withdraw0 = w0;
        e.withdraw1 = w1;
        e.fee = fee;
        e.feeSlot = feeSlot;
        e.deadline = uint64(block.timestamp + 1 hours);
        e.ciphertext0 = PoolCt.CT;
        e.ciphertext1 = PoolCt.CT;
    }

    function _send(PrivatePool.TxArgs memory t, PrivatePool.ExtData memory e) internal {
        t.nullifiers = [_fresh(), _fresh()];
        t.commitments = [_fresh(), _fresh()];
        pool.transact{value: e.gasDrop}(t, e);
    }
}

contract PrivatePoolAccountingTest is MockPoolBase {
    address internal constant USER = address(0x1001);
    address internal constant RELAYER = address(0x1002);
    address internal constant TO = address(0x1003);

    function setUp() public override {
        super.setUp();
        _fund(USER, 10_000e8, 10_000_000e18);
    }

    function test_constructor_rejects_bad_config() public {
        (IERC20[] memory t, uint256[] memory dc, uint256[] memory pc) = _config();
        vm.expectRevert(PrivatePool.BadConfig.selector);
        new PrivatePool(IPoolVerifier(address(0)), t, dc, pc);
        dc[0] = 0;
        vm.expectRevert(PrivatePool.BadConfig.selector);
        new PrivatePool(mock, t, dc, pc);
        dc[0] = 1 << 96;
        vm.expectRevert(PrivatePool.BadConfig.selector);
        new PrivatePool(mock, t, dc, pc);
        dc[0] = DEPOSIT_CAP_ZEC;
        pc[0] = DEPOSIT_CAP_ZEC - 1;
        vm.expectRevert(PrivatePool.BadConfig.selector);
        new PrivatePool(mock, t, dc, pc);
    }

    /// Deposits at every boundary: 0, 1, the cap, the cap + 1.
    function testFuzz_deposit_amounts(uint96 amount) public {
        amount = uint96(bound(amount, 0, DEPOSIT_CAP_ZEC + 1));
        vm.prank(USER);
        if (amount == 0 || amount > DEPOSIT_CAP_ZEC) {
            vm.expectRevert(PrivatePool.BadAmount.selector);
            pool.deposit(1, amount, 7, PoolCt.CT);
            return;
        }
        pool.deposit(1, amount, 7, PoolCt.CT);
        assertEq(pool.totals(1), amount);
        assertEq(zzec.balanceOf(address(pool)), amount);
    }

    function test_deposit_boundaries() public {
        vm.startPrank(USER);
        vm.expectRevert(PrivatePool.BadAmount.selector);
        pool.deposit(1, uint96(DEPOSIT_CAP_ZEC + 1), 7, PoolCt.CT);
        pool.deposit(1, uint96(DEPOSIT_CAP_ZEC), 7, PoolCt.CT);
        vm.expectRevert(PrivatePool.UnknownAsset.selector);
        pool.deposit(0, 1, 7, PoolCt.CT);
        vm.expectRevert(PrivatePool.UnknownAsset.selector);
        pool.deposit(3, 1, 7, PoolCt.CT);
        vm.expectRevert(PrivatePool.NotInField.selector);
        pool.deposit(1, 1, R_FIELD, PoolCt.CT);
        pool.deposit(1, 1, R_FIELD - 1, PoolCt.CT);
        vm.stopPrank();
    }

    function test_pool_cap() public {
        vm.startPrank(USER);
        for (uint256 i; i < POOL_CAP_ZEC / DEPOSIT_CAP_ZEC; ++i) {
            pool.deposit(1, uint96(DEPOSIT_CAP_ZEC), 7, PoolCt.CT);
        }
        vm.expectRevert(PrivatePool.PoolCapExceeded.selector);
        pool.deposit(1, 1, 7, PoolCt.CT);
        vm.stopPrank();
        assertEq(pool.totals(1), POOL_CAP_ZEC);
    }

    function test_fee_on_transfer_token_rejected() public {
        FeeOnTransferToken fot = new FeeOnTransferToken();
        IERC20[] memory t = new IERC20[](1);
        t[0] = fot;
        uint256[] memory c = new uint256[](1);
        c[0] = 1e24;
        PrivatePool p = new PrivatePool(mock, t, c, c);
        fot.mint(USER, 1e20);
        vm.startPrank(USER);
        fot.approve(address(p), type(uint256).max);
        vm.expectRevert(PrivatePool.FeeOnTransfer.selector);
        p.deposit(1, 1e18, 7, PoolCt.CT);
        vm.stopPrank();
    }

    /// Fee and withdrawal bounds: any (withdraw, fee) the pool holds is paid exactly; more reverts.
    function testFuzz_fee_and_withdraw_bounds(uint96 held, uint96 w, uint96 fee, bool feeInSlot1) public {
        held = uint96(bound(held, 1, DEPOSIT_CAP_ZEC));
        w = uint96(bound(w, 0, uint256(held) + 1));
        fee = uint96(bound(fee, 0, uint256(held) + 1));
        vm.prank(USER);
        pool.deposit(1, held, 7, PoolCt.CT);
        PrivatePool.ExtData memory e = feeInSlot1 ? _ext(TO, w, 0, fee, 1) : _ext(TO, w, 0, fee, 0);
        PrivatePool.TxArgs memory t = _tx(1, 1);
        vm.prank(RELAYER);
        if (uint256(w) + fee > held) {
            vm.expectRevert(); // totals underflow: the pool never pays more than it holds
            _send(t, e);
            return;
        }
        _send(t, e);
        assertEq(zzec.balanceOf(TO), w);
        assertEq(zzec.balanceOf(RELAYER), fee);
        assertEq(pool.totals(1), held - w - fee);
        assertEq(pool.totals(1), zzec.balanceOf(address(pool)));
    }

    function test_bad_fee_slot_and_missing_recipient() public {
        vm.prank(USER);
        pool.deposit(1, 100, 7, PoolCt.CT);
        PrivatePool.ExtData memory e = _ext(TO, 0, 0, 1, 2);
        PrivatePool.TxArgs memory t = _tx(1, 1);
        vm.expectRevert(PrivatePool.BadFeeSlot.selector);
        _send(t, e);
        e = _ext(address(0), 1, 0, 0, 0);
        vm.expectRevert(PrivatePool.NoRecipient.selector);
        _send(t, e);
        e = _ext(TO, 0, 0, 1, 0);
        t.slotAssets = [uint32(9), 0];
        vm.expectRevert(PrivatePool.UnknownAsset.selector);
        _send(t, e);
    }

    function test_rejected_proof_reverts_and_changes_nothing() public {
        vm.prank(USER);
        pool.deposit(1, 100, 7, PoolCt.CT);
        mock.setAccept(false);
        PrivatePool.ExtData memory e = _ext(TO, 50, 0, 1, 0);
        PrivatePool.TxArgs memory t = _tx(1, 1);
        uint64 size = pool.size();
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePool.InvalidProof.selector);
        _send(t, e);
        assertEq(pool.size(), size);
        assertEq(pool.totals(1), 100);
        assertEq(zzec.balanceOf(RELAYER), 0);
    }

    function test_gas_drop_to_reverting_recipient_reverts() public {
        vm.prank(USER);
        pool.deposit(1, 100, 7, PoolCt.CT);
        PrivatePool.ExtData memory e = _ext(address(this), 10, 0, 1, 0); // this test has no receive()
        e.gasDrop = 1 gwei;
        PrivatePool.TxArgs memory t = _tx(1, 1);
        vm.deal(address(this), 1 ether);
        vm.expectRevert(PrivatePool.GasDropFailed.selector);
        _send(t, e);
    }

    function test_hidden_slot_reads_no_asset() public {
        vm.prank(USER);
        pool.deposit(2, 1e18, 7, PoolCt.CT);
        // Slot 0 has no outflow: its asset id is not even checked (the circuit forces pa = 0).
        PrivatePool.ExtData memory e = _ext(TO, 0, 0, 1e15, 1);
        PrivatePool.TxArgs memory t = _tx(0, 2);
        _send(t, e);
        assertEq(p00r.balanceOf(address(this)), 1e15);
        assertEq(pool.totals(2), 1e18 - 1e15);
    }
}

/// The pool's tree against a naive LeanIMT built level by level.
contract PoolTreeTest is MockPoolBase {
    PoolTreeHarness internal h;

    function setUp() public override {
        super.setUp();
        (IERC20[] memory t, uint256[] memory dc, uint256[] memory pc) = _config();
        h = new PoolTreeHarness(mock, t, dc, pc);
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

    function testFuzz_tree_matches_naive(uint256 seed, uint8 steps) public {
        steps = uint8(bound(steps, 1, 40));
        uint256[] memory leaves = new uint256[](2 * uint256(steps));
        uint256 n;
        for (uint256 s; s < steps; ++s) {
            uint256 a = uint256(keccak256(abi.encode(seed, s, 0))) % R_FIELD;
            uint256 root;
            if (uint256(keccak256(abi.encode(seed, s))) % 2 == 0) {
                leaves[n++] = a;
                root = h.insertLeaf(a);
            } else {
                uint256 b = uint256(keccak256(abi.encode(seed, s, 1))) % R_FIELD;
                leaves[n++] = a;
                leaves[n++] = b;
                root = h.insertPairLeaves(a, b);
            }
            assertEq(root, _naiveRoot(leaves, n));
        }
    }
}

/// Handler for the stateful invariant: random deposits and mock-verified transacts over two
/// assets, with a ghost ledger of unspent note values per asset.
contract PoolHandler is Test {
    PrivatePool internal pool;
    PoolTestToken[3] internal tokens; // index 1, 2
    address[3] internal actors = [address(0x2001), address(0x2002), address(0x2003)];
    uint256 public ghostNotes1;
    uint256 public ghostNotes2;
    uint256 public leaves;
    uint256 public calls;
    uint256 public landed;
    uint256 internal nonce;

    constructor(PrivatePool p, PoolTestToken a, PoolTestToken b) {
        pool = p;
        tokens[1] = a;
        tokens[2] = b;
        for (uint256 i; i < 3; ++i) {
            a.mint(actors[i], 1e30);
            b.mint(actors[i], 1e30);
            vm.startPrank(actors[i]);
            a.approve(address(p), type(uint256).max);
            b.approve(address(p), type(uint256).max);
            vm.stopPrank();
        }
    }

    function _fresh() internal returns (uint256) {
        return uint256(keccak256(abi.encode("handler", ++nonce))) % R_FIELD;
    }

    function deposit(uint256 actor, bool second, uint96 amount) external {
        uint32 asset = second ? 2 : 1;
        uint256 cap = second ? 1_000_000e18 : 10e8;
        uint256 room = (second ? 100_000_000e18 : 2_000e8) - pool.totals(asset);
        if (room == 0) return;
        calls++;
        amount = uint96(bound(amount, 1, cap < room ? cap : room));
        vm.prank(actors[actor % 3]);
        pool.deposit(asset, amount, _fresh(), PoolCt.CT);
        if (second) ghostNotes2 += amount;
        else ghostNotes1 += amount;
        leaves += 1;
        landed++;
    }

    /// Spends value from the ghost ledger: some leaves through withdraw0/withdraw1 and the fee,
    /// the rest stays in the two new notes. A gas drop is attached half the time.
    function transact(uint256 actor, uint96 w0, uint96 w1, uint96 fee, bool feeSlot1, bool gas) external {
        if (pool.size() == 0) return;
        calls++;
        uint256 h1 = ghostNotes1;
        uint256 h2 = ghostNotes2;
        w0 = uint96(bound(w0, 0, h1));
        w1 = uint96(bound(w1, 0, h2));
        uint256 roomFee = feeSlot1 ? h2 - w1 : h1 - w0;
        fee = uint96(bound(fee, 0, roomFee));
        PrivatePool.ExtData memory e;
        e.recipient = actors[(actor % 3 + 1) % 3];
        e.withdraw0 = w0;
        e.withdraw1 = w1;
        e.fee = fee;
        e.feeSlot = feeSlot1 ? 1 : 0;
        e.gasDrop = gas ? 1e15 : 0;
        e.deadline = uint64(block.timestamp + 1);
        e.ciphertext0 = PoolCt.CT;
        e.ciphertext1 = PoolCt.CT;
        PrivatePool.TxArgs memory t;
        (t.root, t.rootIndex) = pool.currentRoot();
        t.slotAssets = [uint32(1), 2];
        t.nullifiers = [_fresh(), _fresh()];
        t.commitments = [_fresh(), _fresh()];
        address relayer = actors[actor % 3];
        vm.deal(relayer, e.gasDrop);
        vm.prank(relayer);
        pool.transact{value: e.gasDrop}(t, e);
        ghostNotes1 -= w0 + (feeSlot1 ? 0 : fee);
        ghostNotes2 -= w1 + (feeSlot1 ? fee : 0);
        leaves += 2;
        landed++;
    }
}

contract PrivatePoolInvariantTest is MockPoolBase {
    PoolHandler internal handler;

    function setUp() public override {
        super.setUp();
        handler = new PoolHandler(pool, zzec, p00r);
        targetContract(address(handler));
    }

    /// forge-config: default.invariant.fail-on-revert = true
    function invariant_totals_equal_balances_and_notes() public view {
        assertEq(pool.totals(1), zzec.balanceOf(address(pool)), "zZEC totals == balance");
        assertEq(pool.totals(2), p00r.balanceOf(address(pool)), "p00r totals == balance");
        assertEq(pool.totals(1), handler.ghostNotes1(), "zZEC totals == unspent notes");
        assertEq(pool.totals(2), handler.ghostNotes2(), "p00r totals == unspent notes");
        assertEq(address(pool).balance, 0, "no ETH kept");
        assertEq(pool.size(), handler.leaves(), "one leaf per note");
        assertEq(handler.landed(), handler.calls(), "every handler call lands");
    }
}
