// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, console2} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {PrivatePool} from "../../src/private/PrivatePool.sol";
import {PrivatePoolLazyRoot} from "../../src/private/PrivatePoolLazyRoot.sol";
import {PoolTransactVerifier} from "../../src/private/PoolTransactVerifier.sol";
import {IPoolVerifier} from "../../src/private/IPoolVerifier.sol";
import {TestZZECClosed} from "../../src/TestZZEC.sol";
import {TestAsset} from "../../src/TestAsset.sol";
import {DeployTestAssets} from "../../script/DeployTestAssets.s.sol";
import {DeployDemoPool} from "../../script/private/DeployDemoPool.s.sol";
import {PoolFixtures as F} from "./PoolFixtures.sol";
import {MockPoolVerifier} from "./MockPoolVerifier.sol";
import {PoolCt} from "./PoolCt.sol";

/// The demo's four assets, deployed as on the Base test network: the closed test zZEC (2,100
/// supply) and the three mock assets with their mint caps (item 121). Asset ids 1 to 4.
abstract contract DemoAssets is Test {
    IERC20[4] internal tok;
    address internal house = makeAddr("house");

    function _assets() internal {
        tok[0] = new TestZZECClosed(house, 2_100e8);
        DeployTestAssets.Spec[3] memory s = new DeployTestAssets().specs();
        for (uint256 i; i < 3; ++i) {
            tok[i + 1] = new TestAsset(s[i].name, s[i].symbol, s[i].decimals, address(this), s[i].mintCap);
        }
    }

    function _list() internal view returns (IERC20[] memory t) {
        t = new IERC20[](4);
        for (uint256 i; i < 4; ++i) {
            t[i] = tok[i];
        }
    }

    /// `amount` of asset `id` to `to`: test zZEC from the house's supply, the others minted in
    /// calls of at most the cap.
    function _fund(uint256 id, address to, uint256 amount) internal {
        if (id == 1) {
            vm.prank(house);
            tok[0].transfer(to, amount);
            return;
        }
        TestAsset a = TestAsset(address(tok[id - 1]));
        while (amount != 0) {
            uint256 m = amount < a.mintCap() ? amount : a.mintCap();
            a.mint(to, m);
            amount -= m;
        }
    }
}

/// Item 122: where the demo pool may deploy, and the deploy script end to end on chain id 84532.
contract DemoPoolDeployTest is DemoAssets {
    DeployDemoPool internal s;

    function setUp() public {
        s = new DeployDemoPool();
    }

    function test_where_it_may_deploy() public view {
        // Local and private ids, flag or not.
        assertTrue(s.allowed(31337, false));
        assertTrue(s.allowed(31338, false));
        // Audit v0.11 L-1: the gate is closed. An id nobody named is refused, flag or not (a
        // value-bearing chain missing from the mainnet list, or another public test network).
        uint256[4] memory unknown = [uint256(424242), 1882206322, 7001, 2 ** 32];
        for (uint256 i; i < 4; ++i) {
            assertFalse(s.allowed(unknown[i], false), "an unnamed id");
            assertFalse(s.allowed(unknown[i], true), "an unnamed id, with the flag");
        }
        // A private chain only when PRIVATE_CHAIN_ID names it, and never a known public id named so.
        assertTrue(s.allowed(1882206322, false, 1882206322), "the named private chain");
        assertFalse(s.allowed(1882206322, false, 1882206323), "another id named");
        uint256[4] memory pub = [uint256(1), 8453, 11155111, 421614];
        for (uint256 i; i < 4; ++i) {
            assertFalse(s.allowed(pub[i], true, pub[i]), "a public id can't be named private");
        }
        assertTrue(s.allowed(31337, false, 1882206322), "local ids whatever is named");
        // The Base test network only with DEMO_DEV_SETUP=1.
        assertFalse(s.allowed(84532, false));
        assertTrue(s.allowed(84532, true));
        // Every other public test network, flag or not (Ethereum Sepolia among them).
        uint256[3] memory tn = [uint256(11155111), 421614, 11155420];
        for (uint256 i; i < 3; ++i) {
            assertFalse(s.allowed(tn[i], false));
            assertFalse(s.allowed(tn[i], true));
        }
        // Mainnets, flag or not.
        uint256[6] memory mn = [uint256(1), 8453, 42161, 42170, 10, 137];
        for (uint256 i; i < 6; ++i) {
            assertFalse(s.allowed(mn[i], false));
            assertFalse(s.allowed(mn[i], true));
        }
    }

    /// The flag opens 84532 and nothing else: any id other than 84532 gets the same answer
    /// with and without it.
    function testFuzz_the_flag_opens_only_84532(uint256 id) public view {
        id = bound(id, 0, type(uint64).max);
        if (id == 84532) return;
        assertEq(s.allowed(id, true), s.allowed(id, false));
    }

    /// The deploy script and its dry run on 84532, in one test on purpose: vm.setEnv changes the
    /// forge process's environment, which tests running on other threads share, so two tests
    /// that switch DEMO_DEV_SETUP raced (L-02 at -j6 saw the gate refuse a run this test had
    /// just opened). Every test that sets DEMO_* lives here, in sequence.
    function test_deploy_script_on_84532() public {
        _deployScriptOn84532();
        _dryRunOn84532();
    }

    function _deployScriptOn84532() internal {
        _assets();
        (uint256[] memory dc, uint256[] memory pc) = s.demoCaps();
        string memory tokens = string.concat(
            vm.toString(address(tok[0])),
            ",",
            vm.toString(address(tok[1])),
            ",",
            vm.toString(address(tok[2])),
            ",",
            vm.toString(address(tok[3]))
        );
        vm.setEnv("DEMO_POOL_TOKENS", tokens);
        vm.setEnv("DEMO_POOL_DEPOSIT_CAPS", _csv(dc));
        vm.setEnv("DEMO_POOL_CAPS", _csv(pc));

        // Refused without the flag on 84532, and with it on a mainnet id and on Ethereum Sepolia.
        vm.chainId(84532);
        vm.setEnv("DEMO_DEV_SETUP", "0");
        vm.expectRevert(bytes(GATE));
        s.run();
        vm.setEnv("DEMO_DEV_SETUP", "1");
        uint256[3] memory refused = [uint256(8453), 1, 11155111];
        for (uint256 i; i < 3; ++i) {
            vm.chainId(refused[i]);
            vm.expectRevert(bytes(GATE));
            s.run();
        }

        vm.chainId(84532);
        DeployDemoPool.Deployed memory d = s.run();
        PrivatePoolLazyRoot pool = d.pool;
        assertEq(pool.assetCount(), 4);
        for (uint256 i; i < 4; ++i) {
            assertEq(address(pool.assetToken(i + 1)), address(tok[i]));
        }
        assertEq(d.verifier.code, address(new PoolTransactVerifier()).code, "the dev verifier");
        assertEq(address(pool.verifier()), d.verifier);
        assertEq(pool.tMax(), 8 hours, "the Base row");
        assertEq(pool.rewards(), address(0), "no fold points on the demo");
        assertEq(pool.refundPool(), address(0));
        assertGt(address(d.relay).code.length, 0, "a DepositRelay");
        // The caps, at the limit and one unit beyond, for each asset (a house tranche).
        for (uint256 i; i < 4; ++i) {
            _fund(i + 1, house, dc[i] + 1);
            vm.startPrank(house);
            tok[i].approve(address(pool), dc[i] + 1);
            vm.expectRevert(PrivatePool.BadAmount.selector);
            // forge-lint: disable-next-line(unsafe-typecast) -- the demo caps are below 2^96
            pool.deposit(uint32(i + 1), uint96(dc[i] + 1), 7, PoolCt.CT);
            // forge-lint: disable-next-line(unsafe-typecast)
            pool.deposit(uint32(i + 1), uint96(dc[i]), 7, PoolCt.CT);
            vm.stopPrank();
            assertEq(pool.totals(i + 1), dc[i]);
        }
        // Audit v0.11 M-3 (demo fix): a minimum deposit per asset, a millionth of its cap by
        // default (about 1 pUSD at the tranche ratios), so tree leaves are not 1 base unit each.
        for (uint256 i; i < 4; ++i) {
            uint256 min = dc[i] / 1_000_000;
            _fund(i + 1, house, min);
            vm.startPrank(house);
            tok[i].approve(address(pool), min);
            vm.expectRevert(PrivatePool.BadAmount.selector);
            pool.deposit(uint32(i + 1), 1, 7, PoolCt.CT);
            vm.expectRevert(PrivatePool.BadAmount.selector);
            // forge-lint: disable-next-line(unsafe-typecast) -- below the deposit cap
            pool.deposit(uint32(i + 1), uint96(min - 1), 7, PoolCt.CT);
            // forge-lint: disable-next-line(unsafe-typecast)
            pool.deposit(uint32(i + 1), uint96(min), 7, PoolCt.CT);
            vm.stopPrank();
        }

        // Item 123: by default one comparison pool per token, one asset each, the same verifier
        // and fold settings, each its own contract and hasher.
        assertEq(d.compare.length, 4, "one comparison pool per token by default");
        for (uint256 i; i < 4; ++i) {
            PrivatePoolLazyRoot c = d.compare[i];
            assertEq(c.assetCount(), 1);
            assertEq(address(c.assetToken(1)), address(tok[i]));
            assertEq(address(c.verifier()), d.verifier, "the same verifier");
            assertEq(c.tMax(), 8 hours);
            assertEq(c.rewards(), address(0));
            assertEq(c.refundPool(), address(0));
            assertTrue(address(c) != address(pool) && c.hasher() != pool.hasher());
        }
        // The deploy JSON labels each pool.
        vm.createDir("./out/deploy", true);
        vm.setEnv("DEMO_OUT", "./out/deploy/demo-pools-test.json");
        d = s.run();
        string memory j = vm.readFile("./out/deploy/demo-pools-test.json");
        assertEq(vm.parseJsonUint(j, ".chainId"), 84532);
        assertEq(vm.parseJsonAddress(j, ".visitorsPool.address"), address(d.pool));
        assertEq(vm.parseJsonString(j, ".visitorsPool.label"), "visitors' pool (four assets)");
        for (uint256 i; i < 4; ++i) {
            string memory p = string.concat(".comparisonPools[", vm.toString(i), "]");
            assertEq(vm.parseJsonAddress(j, string.concat(p, ".address")), address(d.compare[i]));
            assertEq(vm.parseJsonAddress(j, string.concat(p, ".token")), address(tok[i]));
            assertEq(
                vm.parseJsonString(j, string.concat(p, ".label")),
                "comparison pool (single asset, test data; not the visitors' pool)"
            );
        }
        assertEq(vm.parseJsonString(j, ".comparisonPools[2].symbol"), "pBTC");
        vm.setEnv("DEMO_OUT", "");
        // The list: none, a subset (in its own order), a token not in the visitors' pool, a token twice.
        vm.setEnv("DEMO_COMPARE_TOKENS", "none");
        assertEq(s.run().compare.length, 0);
        vm.setEnv("DEMO_COMPARE_TOKENS", string.concat(vm.toString(address(tok[3])), " , ", vm.toString(address(tok[0]))));
        d = s.run();
        assertEq(d.compare.length, 2);
        assertEq(address(d.compare[0].assetToken(1)), address(tok[3]));
        assertEq(address(d.compare[1].assetToken(1)), address(tok[0]));
        vm.setEnv("DEMO_COMPARE_TOKENS", vm.toString(makeAddr("not in the pool")));
        vm.expectRevert(bytes("DEMO_COMPARE_TOKENS: not a token of DEMO_POOL_TOKENS"));
        s.run();
        vm.setEnv("DEMO_COMPARE_TOKENS", string.concat(vm.toString(address(tok[1])), ",", vm.toString(address(tok[1]))));
        vm.expectRevert(bytes("DEMO_COMPARE_TOKENS: a token twice"));
        s.run();
        // The gate is the same with comparison pools listed.
        vm.setEnv("DEMO_COMPARE_TOKENS", "all");
        vm.setEnv("DEMO_DEV_SETUP", "0");
        vm.expectRevert(bytes(GATE));
        s.run();
        vm.setEnv("DEMO_DEV_SETUP", "1");
        vm.setEnv("DEMO_COMPARE_TOKENS", "");

        // A token listed twice, a token with no code, five tokens: refused.
        vm.setEnv("DEMO_POOL_TOKENS", string.concat(vm.toString(address(tok[0])), ",", vm.toString(address(tok[0]))));
        vm.expectRevert(bytes("DEMO_POOL_TOKENS: a token twice"));
        s.run();
        vm.setEnv("DEMO_POOL_TOKENS", vm.toString(makeAddr("no code")));
        vm.expectRevert(bytes("DEMO_POOL_TOKENS: a token has no code"));
        s.run();
        vm.setEnv("DEMO_POOL_TOKENS", string.concat(tokens, ",", vm.toString(address(tok[0]))));
        vm.expectRevert(bytes("DEMO_POOL_TOKENS: 1 to 4 tokens"));
        s.run();

        vm.setEnv("DEMO_DEV_SETUP", "0");
        vm.setEnv("DEMO_POOL_TOKENS", "");
        vm.setEnv("DEMO_POOL_DEPOSIT_CAPS", "");
        vm.setEnv("DEMO_POOL_CAPS", "");
    }

    /// The dry run the docs give (`--sig 'dryRun()' --chain-id 84532`): it deploys and deposits
    /// in the simulation only, refuses any other chain id, and needs the flag.
    function _dryRunOn84532() internal {
        vm.chainId(84532);
        vm.setEnv("DEMO_DEV_SETUP", "1");
        DeployDemoPool.Deployed memory d = s.dryRun();
        assertEq(d.pool.assetCount(), 4);
        assertEq(d.pool.pendingLeaves(), 0, "folded");
        assertEq(d.pool.size(), 4);
        vm.chainId(31337);
        vm.expectRevert(bytes("dryRun: --chain-id 84532"));
        s.dryRun();
        vm.chainId(84532);
        vm.setEnv("DEMO_DEV_SETUP", "0");
        vm.expectRevert(bytes(GATE));
        s.dryRun();
    }

    /// One pool for the four assets against one pool per asset (the deploy's execution gas).
    function test_one_pool_or_four_gas() public {
        _assets();
        (uint256[] memory dc, uint256[] memory pc) = s.demoCaps();
        IPoolVerifier v = new PoolTransactVerifier();
        PrivatePoolLazyRoot.FoldConfig memory f = PrivatePoolLazyRoot.FoldConfig(address(0), address(0), address(0), 8 hours, new uint256[](0));
        uint256 g = gasleft();
        PrivatePoolLazyRoot one = new PrivatePoolLazyRoot(v, _list(), dc, pc, f);
        uint256 gOne = g - gasleft();
        g = gasleft();
        for (uint256 i; i < 4; ++i) {
            IERC20[] memory t1 = new IERC20[](1);
            t1[0] = tok[i];
            uint256[] memory d1 = new uint256[](1);
            d1[0] = dc[i];
            uint256[] memory p1 = new uint256[](1);
            p1[0] = pc[i];
            new PrivatePoolLazyRoot(v, t1, d1, p1, f);
        }
        uint256 gFour = g - gasleft();
        console2.log("one 4-asset pool, deploy gas", gOne);
        console2.log("four 1-asset pools, deploy gas", gFour);
        console2.log("pool runtime bytes", address(one).code.length);
        assertGt(gFour, 3 * gOne, "each pool deploys its own hasher and code");
    }

    string internal constant GATE =
        "demo pool: local chain ids, the private chain PRIVATE_CHAIN_ID names, or 84532 with DEMO_DEV_SETUP=1 (the insecure dev setup)";

    function _csv(uint256[] memory a) internal pure returns (string memory c) {
        for (uint256 i; i < a.length; ++i) {
            c = i == 0 ? vm.toString(a[i]) : string.concat(c, ",", vm.toString(a[i]));
        }
    }
}

/// Item 122: the 4-asset demo pool with the dev verifier accepts the circuit's real proofs (the
/// generator's scenario: assets 1 and 2; a transfer, two withdrawals and a fee paid in asset 2).
/// The fixtures bind chain id 31337 and the pool's address, not the tokens, so the demo's tokens
/// stand in for the generator's; their amounts are the generator's base units.
contract DemoPoolRealProofTest is DemoAssets {
    PrivatePoolLazyRoot internal pool;

    function setUp() public {
        vm.chainId(F.CHAIN_ID);
        _assets();
        uint256[] memory dc = new uint256[](4);
        uint256[] memory pc = new uint256[](4);
        (dc[0], pc[0]) = (100e8, 2_100e8);
        // The generator's asset 2 deposit is 100e18 base units (it had 18 decimals).
        (dc[1], pc[1]) = (1_000e18, 10_000e18);
        (dc[2], pc[2]) = (10e8, 100e8);
        (dc[3], pc[3]) = (600e18, 5_000e18);
        deployCodeTo(
            "PrivatePoolLazyRoot.sol:PrivatePoolLazyRoot",
            abi.encode(
                new PoolTransactVerifier(),
                _list(),
                dc,
                pc,
                PrivatePoolLazyRoot.FoldConfig(address(0), address(0), address(0), 8 hours, new uint256[](0))
            ),
            F.POOL
        );
        pool = PrivatePoolLazyRoot(F.POOL);
        _fund(1, F.ALICE, 1_000e8);
        deal(address(tok[1]), F.ALICE, 1_000e18, true);
        vm.startPrank(F.ALICE);
        tok[0].approve(address(pool), type(uint256).max);
        tok[1].approve(address(pool), type(uint256).max);
        for (uint256 k; k < F.WARM; ++k) {
            pool.deposit(1, 1, k + 1, PoolCt.CT);
            pool.foldRoot();
        }
        vm.stopPrank();
    }

    function test_real_proofs_in_the_four_asset_pool() public {
        (uint256 root,) = pool.currentRoot();
        assertEq(root, F.WARM_ROOT);
        vm.startPrank(F.ALICE);
        for (uint256 i; i < F.DEPOSITS; ++i) {
            F.Deposit memory d = F.deposit(i);
            (uint256 cm,) = pool.deposit(d.assetId, d.amount, d.p, PoolCt.CT);
            assertEq(cm, d.commitment);
            (, root) = pool.foldRoot();
            assertEq(root, d.rootAfter);
        }
        vm.stopPrank();
        for (uint256 i; i < F.TRANSACTS; ++i) {
            F.Transact memory t = F.transact(i);
            vm.deal(t.sender, t.sender.balance + t.ext.gasDrop);
            vm.prank(t.sender);
            pool.transact{value: t.ext.gasDrop}(t.args, t.ext);
            (, root) = pool.foldRoot();
            assertEq(root, t.rootAfter, t.label);
            for (uint256 a; a < 4; ++a) {
                assertEq(pool.totals(a + 1), tok[a].balanceOf(address(pool)), "totals == balance");
            }
        }
        assertGt(tok[0].balanceOf(F.RECIPIENT), 0, "a test zZEC withdrawal landed");
        assertGt(tok[1].balanceOf(F.RELAYER), 0, "a fee in asset 2 landed");
    }
}

/// Item 122: a deposit, a private transfer and a withdrawal of each of the four assets, with the
/// demo's caps. The verifier is the test-only mock (it accepts every in-field proof): this checks
/// the pool's accounting per asset id, not the circuit (real proofs: the contract above and
/// crates/p00r-pool-circuit). A forged proof is exactly what the mock stands for, which is also
/// what the insecure dev setup allows anyone on the demo.
contract DemoPoolAssetsTest is DemoAssets {
    PrivatePoolLazyRoot internal pool;
    address internal visitor = makeAddr("visitor");
    address internal recipient = makeAddr("recipient");
    address internal relayer = makeAddr("relayer");
    uint256 internal nf = 1000;

    function setUp() public {
        _assets();
        (uint256[] memory dc, uint256[] memory pc) = new DeployDemoPool().demoCaps();
        pool = new PrivatePoolLazyRoot(
            new MockPoolVerifier(),
            _list(),
            dc,
            pc,
            PrivatePoolLazyRoot.FoldConfig(address(0), address(0), address(0), 8 hours, new uint256[](0))
        );
    }

    function _ext(address to, uint96 w, uint96 fee) internal view returns (PrivatePool.ExtData memory e) {
        e.recipient = to;
        e.withdraw0 = w;
        e.fee = fee;
        e.validAfter = uint64(block.timestamp);
        e.deadline = uint64(block.timestamp + 1 hours);
        e.ciphertext0 = PoolCt.CT;
        e.ciphertext1 = PoolCt.CT;
    }

    function _tx(uint32 asset) internal returns (PrivatePool.TxArgs memory t) {
        (t.root, t.rootIndex) = pool.currentRoot();
        t.nullifiers = [++nf, ++nf];
        t.commitments = [++nf, ++nf];
        t.slotAssets = [asset, 0];
    }

    /// For each asset: deposit, fold, a private transfer (nothing leaves, so the slot's asset is
    /// not public), a withdrawal with a relayer fee in the same asset. Totals equal balances at
    /// every step, and no other asset's total moves.
    function testFuzz_deposit_transfer_withdraw_each_asset(uint256 seed) public {
        (uint256[] memory dc,) = new DeployDemoPool().demoCaps();
        for (uint32 a = 1; a <= 4; ++a) {
            // At least the pool's minimum deposit (audit M-3), which is above the 3 this test needs.
            uint256 lo = pool.minDeposit(a) > 3 ? pool.minDeposit(a) : 3;
            uint256 amount = bound(uint256(keccak256(abi.encode(seed, a))), lo, dc[a - 1]);
            _fund(a, visitor, amount);
            uint256[4] memory before = _totals();

            vm.startPrank(visitor);
            tok[a - 1].approve(address(pool), amount);
            // forge-lint: disable-next-line(unsafe-typecast) -- amount <= the deposit cap < 2^96
            pool.deposit(a, uint96(amount), uint256(a) + 100, PoolCt.CT);
            vm.stopPrank();
            pool.foldRoot();
            assertEq(pool.totals(a), before[a - 1] + amount, "deposit credited");
            assertEq(tok[a - 1].balanceOf(visitor), 0);

            // A private transfer: two notes in, two out, no outflow.
            PrivatePool.TxArgs memory t = _tx(a);
            vm.prank(relayer);
            pool.transact(t, _ext(address(0), 0, 0));
            pool.foldRoot();
            assertTrue(pool.nullifierSpent(t.nullifiers[0]) && pool.nullifierSpent(t.nullifiers[1]));
            assertEq(pool.totals(a), before[a - 1] + amount, "a transfer moves no total");

            // A withdrawal of most of it, with a fee of 1 base unit to the relayer.
            uint96 w = uint96(amount - 2);
            t = _tx(a);
            vm.prank(relayer);
            pool.transact(t, _ext(recipient, w, 1));
            assertEq(tok[a - 1].balanceOf(recipient), w, "the recipient got this asset");
            assertEq(tok[a - 1].balanceOf(relayer), 1, "the fee in this asset");
            assertEq(pool.totals(a), before[a - 1] + 1, "one unit stays");
            uint256[4] memory after_ = _totals();
            for (uint256 i; i < 4; ++i) {
                assertEq(after_[i], tok[i].balanceOf(address(pool)), "totals == balance");
                if (i != a - 1) assertEq(after_[i], before[i], "no other asset moved");
            }
        }
    }

    /// A withdrawal can't take more of an asset than its total, even with a proof the verifier
    /// accepts (as anyone can forge under the dev setup): each asset's loss is bounded by its own
    /// deposits, and the other assets are untouched.
    function test_a_forged_withdrawal_is_bounded_by_its_asset() public {
        _fund(2, visitor, 1_000e6);
        _fund(4, visitor, 1e18);
        vm.startPrank(visitor);
        tok[1].approve(address(pool), 1_000e6);
        pool.deposit(2, 1_000e6, 5, PoolCt.CT);
        tok[3].approve(address(pool), 1e18);
        pool.deposit(4, 1e18, 6, PoolCt.CT);
        vm.stopPrank();
        pool.foldRoot();
        PrivatePool.TxArgs memory t = _tx(2);
        vm.expectRevert(); // arithmetic underflow of totals[2]
        pool.transact(t, _ext(recipient, 1_000e6 + 1, 0));
        t = _tx(3);
        vm.expectRevert(); // asset 3 holds nothing
        pool.transact(t, _ext(recipient, 1, 0));
        assertEq(pool.totals(2), 1_000e6);
        assertEq(pool.totals(4), 1e18);
    }

    function _totals() internal view returns (uint256[4] memory t) {
        for (uint256 i; i < 4; ++i) {
            t[i] = pool.totals(i + 1);
        }
    }
}

/// The deploy script's internal steps, for tests that must not touch the process environment.
contract DemoPoolHarness is DeployDemoPool {
    function deploy(IERC20[] memory tokens, uint256[] memory dc, uint256[] memory pc, address v)
        external
        returns (Deployed memory d)
    {
        d = _deploy(tokens, dc, pc, defaultMinDeposits(dc), v, address(0), 8 hours);
    }

    function deployCompare(
        address v,
        IERC20[] memory tokens,
        uint256[] memory dc,
        uint256[] memory pc,
        uint256[] memory idx
    ) external returns (PrivatePoolLazyRoot[] memory) {
        return _deployCompare(v, tokens, dc, pc, defaultMinDeposits(dc), idx, address(0), 8 hours);
    }
}

/// Item 123 (roadmap B5a): the single-asset comparison pools beside the visitors' pool. A deposit,
/// a private transfer and a withdrawal in each, with the test-only mock verifier (any proof
/// passes; the pool's accounting is what is tested, as in `DemoPoolAssetsTest`), and the list.
contract DemoComparePoolsTest is DemoAssets {
    DemoPoolHarness internal h;
    PrivatePoolLazyRoot[] internal cmp;
    address internal visitor = makeAddr("visitor");
    address internal recipient = makeAddr("recipient");
    address internal relayer = makeAddr("relayer");
    uint256 internal nf = 5000;

    function setUp() public {
        _assets();
        h = new DemoPoolHarness();
        (uint256[] memory dc, uint256[] memory pc) = h.demoCaps();
        PrivatePoolLazyRoot[] memory c =
            h.deployCompare(address(new MockPoolVerifier()), _list(), dc, pc, h.compareIndices(_list(), ""));
        for (uint256 i; i < c.length; ++i) {
            cmp.push(c[i]);
        }
    }

    function _ext(address to, uint96 w, uint96 fee) internal view returns (PrivatePool.ExtData memory e) {
        e.recipient = to;
        e.withdraw0 = w;
        e.fee = fee;
        e.validAfter = uint64(block.timestamp);
        e.deadline = uint64(block.timestamp + 1 hours);
        e.ciphertext0 = PoolCt.CT;
        e.ciphertext1 = PoolCt.CT;
    }

    function _tx(PrivatePoolLazyRoot p) internal returns (PrivatePool.TxArgs memory t) {
        (t.root, t.rootIndex) = p.currentRoot();
        t.nullifiers = [++nf, ++nf];
        t.commitments = [++nf, ++nf];
        t.slotAssets = [uint32(1), 0];
    }

    /// For each comparison pool (asset id 1 in each): deposit, fold, a private transfer, a
    /// withdrawal with a relayer fee. Totals equal balances at every step, and no other
    /// comparison pool's total moves.
    function testFuzz_deposit_transfer_withdraw_each_comparison_pool(uint256 seed) public {
        (uint256[] memory dc,) = h.demoCaps();
        assertEq(cmp.length, 4);
        for (uint256 i; i < 4; ++i) {
            PrivatePoolLazyRoot p = cmp[i];
            assertEq(address(p.assetToken(1)), address(tok[i]));
            // At least the pool's minimum deposit (audit M-3), which is above the 3 this test needs.
            uint256 lo = p.minDeposit(1) > 3 ? p.minDeposit(1) : 3;
            uint256 amount = bound(uint256(keccak256(abi.encode(seed, i))), lo, dc[i]);
            _fund(i + 1, visitor, amount);
            uint256[4] memory before = _totals();

            vm.startPrank(visitor);
            tok[i].approve(address(p), amount);
            // forge-lint: disable-next-line(unsafe-typecast) -- amount <= the deposit cap < 2^96
            p.deposit(1, uint96(amount), i + 100, PoolCt.CT);
            vm.stopPrank();
            p.foldRoot();
            assertEq(p.totals(1), amount, "deposit credited");

            PrivatePool.TxArgs memory t = _tx(p);
            vm.prank(relayer);
            p.transact(t, _ext(address(0), 0, 0));
            p.foldRoot();
            assertTrue(p.nullifierSpent(t.nullifiers[0]) && p.nullifierSpent(t.nullifiers[1]));
            assertEq(p.totals(1), amount, "a transfer moves no total");

            uint96 w = uint96(amount - 2);
            t = _tx(p);
            vm.prank(relayer);
            p.transact(t, _ext(recipient, w, 1));
            assertEq(tok[i].balanceOf(recipient), w, "the recipient got this asset");
            assertEq(tok[i].balanceOf(relayer), 1, "the fee in this asset");
            assertEq(p.totals(1), 1, "one unit stays");
            uint256[4] memory after_ = _totals();
            for (uint256 k; k < 4; ++k) {
                assertEq(after_[k], tok[k].balanceOf(address(cmp[k])), "totals == balance");
                if (k != i) assertEq(after_[k], before[k], "no other comparison pool moved");
            }
        }
    }

    /// Each comparison pool takes its token's deposit cap from the visitors' pool (at the limit
    /// and one beyond) and holds no second asset.
    function test_comparison_pool_caps_and_one_asset() public {
        (uint256[] memory dc,) = h.demoCaps();
        for (uint256 i; i < 4; ++i) {
            PrivatePoolLazyRoot p = cmp[i];
            _fund(i + 1, house, dc[i] + 1);
            vm.startPrank(house);
            tok[i].approve(address(p), dc[i] + 1);
            vm.expectRevert(PrivatePool.BadAmount.selector);
            // forge-lint: disable-next-line(unsafe-typecast) -- the demo caps are below 2^96
            p.deposit(1, uint96(dc[i] + 1), 7, PoolCt.CT);
            vm.expectRevert();
            // forge-lint: disable-next-line(unsafe-typecast)
            p.deposit(2, uint96(dc[i]), 7, PoolCt.CT);
            // forge-lint: disable-next-line(unsafe-typecast)
            p.deposit(1, uint96(dc[i]), 7, PoolCt.CT);
            vm.stopPrank();
            assertEq(p.totals(1), dc[i]);
        }
    }

    function test_compare_list() public {
        IERC20[] memory t = _list();
        uint256[] memory idx = h.compareIndices(t, "");
        assertEq(idx.length, 4);
        for (uint256 i; i < 4; ++i) {
            assertEq(idx[i], i);
        }
        assertEq(h.compareIndices(t, " all ").length, 4);
        assertEq(h.compareIndices(t, "none").length, 0);
        idx = h.compareIndices(t, string.concat(vm.toString(address(tok[2])), ",", vm.toString(address(tok[1]))));
        assertEq(idx.length, 2);
        assertEq(idx[0], 2);
        assertEq(idx[1], 1);
        vm.expectRevert(bytes("DEMO_COMPARE_TOKENS: not a token of DEMO_POOL_TOKENS"));
        h.compareIndices(t, vm.toString(makeAddr("other")));
        vm.expectRevert(bytes("DEMO_COMPARE_TOKENS: a token twice"));
        h.compareIndices(t, string.concat(vm.toString(address(tok[0])), ",", vm.toString(address(tok[0]))));
    }

    /// The whole set's deploy gas (execution only): the dev verifier, the visitors' pool, the
    /// relay, and the four comparison pools.
    function test_whole_set_deploy_gas() public {
        (uint256[] memory dc, uint256[] memory pc) = h.demoCaps();
        uint256 g = gasleft();
        DeployDemoPool.Deployed memory d = h.deploy(_list(), dc, pc, address(0));
        uint256 gVisitors = g - gasleft();
        g = gasleft();
        PrivatePoolLazyRoot[] memory c = h.deployCompare(d.verifier, _list(), dc, pc, h.compareIndices(_list(), ""));
        uint256 gCompare = g - gasleft();
        console2.log("verifier + visitors' pool + relay, deploy gas", gVisitors);
        console2.log("4 comparison pools, deploy gas", gCompare);
        console2.log("the whole set, deploy gas", gVisitors + gCompare);
        assertEq(c.length, 4);
        assertGt(gCompare, 2 * gVisitors, "four pools, each with its hasher");
    }

    function _totals() internal view returns (uint256[4] memory t) {
        for (uint256 i; i < 4; ++i) {
            t[i] = cmp[i].totals(1);
        }
    }
}
