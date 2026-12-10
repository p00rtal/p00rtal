// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Script, console2} from "forge-std/Script.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {PrivatePoolLazyRoot} from "../../src/private/PrivatePoolLazyRoot.sol";
import {PoolTransactVerifier} from "../../src/private/PoolTransactVerifier.sol";
import {IPoolVerifier} from "../../src/private/IPoolVerifier.sol";
import {DepositRelay} from "../../src/private/DepositRelay.sol";
import {KnownChains} from "../../src/lib/KnownChains.sol";
import {TestZZECClosed} from "../../src/TestZZEC.sol";
import {TestAsset} from "../../src/TestAsset.sol";
import {DeployTestAssets} from "../DeployTestAssets.s.sol";

/// @notice The demo's shielded private pool (roadmap B5, spec v0.11.1 item 122): one lazy-root pool
/// holding test zZEC, pUSD, pBTC and pETH (asset ids 1 to 4, `PrivatePool.MAX_ASSETS` = 4), and a
/// `DepositRelay` for relayed first deposits. No public pool: the four stay plain ERC-20s outside.
///
/// **INSECURE DEV SETUP.** With no DEMO_POOL_VERIFIER it deploys `PoolTransactVerifier`, whose Groth16
/// keys come from a seeded RNG: anyone can forge a proof and take every note. The founder accepted
/// that for mock assets with no value on the demo, if the page says so (DECISIONS 2026-11-30, F6).
///
/// **Where.** A closed list (audit v0.11 L-1): the local ids (anvil 31337 and 31338); a private
/// chain only when PRIVATE_CHAIN_ID names it (and it is no known mainnet or public test network);
/// the Base test network (84532) only with DEMO_DEV_SETUP=1. Every other id is refused, flag or
/// not: every known mainnet, the other public test networks (Ethereum Sepolia among them) and any
/// id nobody named, which may be a value-bearing chain missing from the mainnet list.
///
/// **Comparison pools** (roadmap B5a, spec item 123). Beside the visitors' four-asset pool, one
/// single-asset `PrivatePoolLazyRoot` per token of DEMO_COMPARE_TOKENS, with that token's caps from
/// the visitors' pool and the same verifier and fold settings. They exist for test data (anonymity
/// set, gas and use per asset; one pool against four), not for visitors: the script output and the
/// deploy JSON label each one "comparison pool". Default (unset, empty or `all`): one per token of
/// DEMO_POOL_TOKENS; `none`: no comparison pool; otherwise a comma-separated subset of
/// DEMO_POOL_TOKENS, none twice.
///
/// The fold settings: no `WorkerRewards` (the demo pays no fold points) and no `RefundPool`; the
/// house keeper folds (`foldRoot`), and a note is spendable at the first fold after it.
///
/// **Minimum deposits** (audit v0.11 M-3, the demo fix): a deposit below its asset's minimum is
/// refused, so leaves of the 2^24-leaf tree are not 1 base unit each; with the pool's own 2^20
/// leaves held back for transactions, a tree filled by deposits still takes every withdrawal.
/// DEMO_POOL_MIN_DEPOSITS (base units, one per token, each 1 .. its deposit cap); unset or empty:
/// a millionth of each deposit cap (at least 1), about 1 pUSD at the demo's tranche ratios.
///
/// Env: DEMO_POOL_TOKENS (comma-separated, 1 to 4 ERC-20s with code, asset ids in that order; the demo:
/// test zZEC, pUSD, pBTC, pETH), DEMO_POOL_DEPOSIT_CAPS and DEMO_POOL_CAPS (base units, one per token; each
/// below 2^96, a pool cap at least its deposit cap), DEMO_POOL_VERIFIER (optional: a verifier with
/// code; unset deploys the dev one), DEMO_POOL_ENTRY_SWITCH (optional: the stack's EntrySwitch, which
/// can then pause deposits), DEMO_POOL_T_MAX (seconds, 1 h to 48 h; default 8 h, the Base row),
/// DEMO_DEV_SETUP (1 on 84532), DEMO_COMPARE_TOKENS (above), DEMO_POOL_MIN_DEPOSITS (above),
/// PRIVATE_CHAIN_ID (the private chain allowed, as in Deploy.s.sol), DEMO_OUT (optional: write the
/// addresses as JSON there, under ./deployments or ./out/deploy). The demo's values: infra/demo/demo-deploy.env.example.
///
///   forge script script/private/DeployDemoPool.s.sol --tc DeployDemoPool --rpc-url $RPC   # simulate
///   DEMO_DEV_SETUP=1 forge script script/private/DeployDemoPool.s.sol --tc DeployDemoPool \
///     --sig 'dryRun()' --chain-id 84532                                           # no RPC
contract DeployDemoPool is Script {
    uint256 internal constant BASE_SEPOLIA = 84532;

    string internal constant VISITORS_LABEL = "visitors' pool (four assets)";
    string internal constant COMPARE_LABEL = "comparison pool (single asset, test data; not the visitors' pool)";

    struct Deployed {
        PrivatePoolLazyRoot pool; // the visitors' pool
        address verifier;
        DepositRelay relay;
        PrivatePoolLazyRoot[] compare; // the comparison pools, one asset each (asset id 1)
    }

    /// @notice Whether the demo pool may deploy on `chainId`, with no private chain named.
    function allowed(uint256 chainId, bool demoDevSetup) public pure returns (bool) {
        return allowed(chainId, demoDevSetup, 0);
    }

    /// @notice Whether the demo pool may deploy on `chainId` (audit v0.11 L-1: a closed list).
    /// @param privateChainId PRIVATE_CHAIN_ID (0: none): the one private chain id allowed.
    function allowed(uint256 chainId, bool demoDevSetup, uint256 privateChainId) public pure returns (bool) {
        if (KnownChains.isLocal(chainId)) return true;
        if (chainId == BASE_SEPOLIA) return demoDevSetup;
        return privateChainId != 0 && chainId == privateChainId && !KnownChains.isKnownMainnet(chainId)
            && !KnownChains.isPublicTestnet(chainId);
    }

    function run() external returns (Deployed memory d) {
        _gate();
        IERC20[] memory tokens = _tokens(vm.envAddress("DEMO_POOL_TOKENS", ","));
        uint256[] memory dc = vm.envUint("DEMO_POOL_DEPOSIT_CAPS", ",");
        uint256[] memory pc = vm.envUint("DEMO_POOL_CAPS", ",");
        uint256[] memory md = _minDeposits(dc);
        address v = vm.envOr("DEMO_POOL_VERIFIER", address(0));
        if (v != address(0)) require(v.code.length != 0, "DEMO_POOL_VERIFIER has no code");
        address sw = vm.envOr("DEMO_POOL_ENTRY_SWITCH", address(0));
        if (sw != address(0)) require(sw.code.length != 0, "DEMO_POOL_ENTRY_SWITCH has no code");
        uint256 tMax = vm.envOr("DEMO_POOL_T_MAX", uint256(8 hours));
        uint256[] memory cmp = compareIndices(tokens, vm.envOr("DEMO_COMPARE_TOKENS", string("")));
        vm.startBroadcast();
        d = _deploy(tokens, dc, pc, md, v, sw, tMax);
        d.compare = _deployCompare(d.verifier, tokens, dc, pc, md, cmp, sw, tMax);
        vm.stopBroadcast();
        _log(d, tokens);
        string memory out = vm.envOr("DEMO_OUT", string(""));
        if (bytes(out).length != 0) _writeOut(out, d, tokens);
    }

    /// @notice Which tokens of the visitors' pool get a comparison pool, as indices into `tokens`:
    /// "" or "all" every one, "none" no one, else a comma-separated subset of `tokens` (none twice).
    function compareIndices(IERC20[] memory tokens, string memory list) public pure returns (uint256[] memory idx) {
        string memory l = vm.trim(list);
        bytes32 h = keccak256(bytes(l));
        if (h == keccak256("") || h == keccak256("all")) {
            idx = new uint256[](tokens.length);
            for (uint256 i; i < tokens.length; ++i) {
                idx[i] = i;
            }
            return idx;
        }
        if (h == keccak256("none")) return new uint256[](0);
        string[] memory parts = vm.split(l, ",");
        idx = new uint256[](parts.length);
        for (uint256 i; i < parts.length; ++i) {
            address a = vm.parseAddress(vm.trim(parts[i]));
            uint256 j;
            while (j < tokens.length && address(tokens[j]) != a) {
                ++j;
            }
            require(j < tokens.length, "DEMO_COMPARE_TOKENS: not a token of DEMO_POOL_TOKENS");
            for (uint256 k; k < i; ++k) {
                require(idx[k] != j, "DEMO_COMPARE_TOKENS: a token twice");
            }
            idx[i] = j;
        }
    }

    /// @notice A dry run with no RPC and no broadcast (`--chain-id 84532`): stand-ins for the four
    /// tokens (the closed test zZEC with 2,100 of supply and the three mock assets, holder and
    /// minter a stand-in house contract) are created in the simulation, then the pool with the
    /// demo's caps, then one deposit of each asset and a fold. It never calls `startBroadcast`, so
    /// even `--broadcast` sends nothing, and it refuses to run in a broadcast context besides.
    function dryRun() external returns (Deployed memory d) {
        require(
            !vm.isContext(VmSafe.ForgeContext.ScriptBroadcast) && !vm.isContext(VmSafe.ForgeContext.ScriptResume),
            "dryRun never broadcasts"
        );
        require(block.chainid == BASE_SEPOLIA, "dryRun: --chain-id 84532");
        _gate();
        DryRunHouse house = new DryRunHouse();
        IERC20[] memory tokens = new IERC20[](4);
        tokens[0] = new TestZZECClosed(address(house), 2_100e8);
        DeployTestAssets.Spec[3] memory s = new DeployTestAssets().specs();
        for (uint256 i; i < 3; ++i) {
            tokens[i + 1] = new TestAsset(s[i].name, s[i].symbol, s[i].decimals, address(house), s[i].mintCap);
        }
        (uint256[] memory dc, uint256[] memory pc) = demoCaps();
        uint256[] memory md = defaultMinDeposits(dc);
        uint256 g = gasleft();
        d = _deploy(tokens, dc, pc, md, address(0), address(0), 8 hours);
        console2.log("deploy gas (verifier + pool + hasher + relay, execution only)", g - gasleft());
        console2.log("pool runtime bytes", address(d.pool).code.length);
        g = gasleft();
        d.compare = _deployCompare(d.verifier, tokens, dc, pc, md, compareIndices(tokens, ""), address(0), 8 hours);
        console2.log("deploy gas, 4 comparison pools (each with its hasher, execution only)", g - gasleft());
        // One deposit of each asset at its cap (a house tranche), then a fold.
        for (uint256 i; i < 4; ++i) {
            console2.log("deposit gas, asset", i + 1, house.seed(d.pool, tokens[i], i + 1, dc[i]));
        }
        g = gasleft();
        d.pool.foldRoot();
        console2.log("fold gas (4 leaves)", g - gasleft());
        for (uint256 i; i < 4; ++i) {
            require(d.pool.totals(i + 1) == dc[i] && tokens[i].balanceOf(address(d.pool)) == dc[i], "dry run totals");
        }
        _log(d, tokens);
    }

    /// @notice The demo's caps, asset ids 1 to 4 (test zZEC, pUSD, pBTC, pETH), in base units.
    /// A deposit cap is one house tranche (the mock assets' mint cap, item 121; 100 test zZEC). A
    /// pool cap is the seed with room: test zZEC 2,100 (its whole supply), pUSD 20,000,000 (the
    /// 6,000,000 seed plus 6,000 visitors x 1,000), pBTC 100 (seed 60), pETH 5,000 (seed 3,600).
    function demoCaps() public pure returns (uint256[] memory dc, uint256[] memory pc) {
        dc = new uint256[](4);
        pc = new uint256[](4);
        (dc[0], pc[0]) = (100e8, 2_100e8);
        (dc[1], pc[1]) = (1_000_000e6, 20_000_000e6);
        (dc[2], pc[2]) = (10e8, 100e8);
        (dc[3], pc[3]) = (600e18, 5_000e18);
    }

    /// @notice The default minimum deposits: a millionth of each deposit cap, at least 1 (test zZEC
    /// 0.0001, pUSD 1, pBTC 0.00001, pETH 0.0006 at the demo's caps).
    function defaultMinDeposits(uint256[] memory dc) public pure returns (uint256[] memory md) {
        md = new uint256[](dc.length);
        for (uint256 i; i < dc.length; ++i) {
            md[i] = dc[i] / 1_000_000 == 0 ? 1 : dc[i] / 1_000_000;
        }
    }

    /// DEMO_POOL_MIN_DEPOSITS, one per token (the pool checks each against its deposit cap), or
    /// the defaults.
    function _minDeposits(uint256[] memory dc) internal view returns (uint256[] memory md) {
        if (bytes(vm.envOr("DEMO_POOL_MIN_DEPOSITS", string(""))).length == 0) return defaultMinDeposits(dc);
        md = vm.envUint("DEMO_POOL_MIN_DEPOSITS", ",");
        require(md.length == dc.length, "DEMO_POOL_MIN_DEPOSITS: one per token");
    }

    function _gate() internal view {
        require(
            allowed(block.chainid, vm.envOr("DEMO_DEV_SETUP", uint256(0)) == 1, vm.envOr("PRIVATE_CHAIN_ID", uint256(0))),
            "demo pool: local chain ids, the private chain PRIVATE_CHAIN_ID names, or 84532 with DEMO_DEV_SETUP=1 (the insecure dev setup)"
        );
    }

    function _deploy(
        IERC20[] memory tokens,
        uint256[] memory dc,
        uint256[] memory pc,
        uint256[] memory md,
        address v,
        address sw,
        uint256 tMax
    ) internal returns (Deployed memory d) {
        d.verifier = v != address(0) ? v : address(new PoolTransactVerifier());
        d.pool = new PrivatePoolLazyRoot(
            IPoolVerifier(d.verifier),
            tokens,
            dc,
            pc,
            PrivatePoolLazyRoot.FoldConfig({
                rewards: address(0), refundPool: address(0), entrySwitch: sw, tMax: tMax, minDeposits: md
            })
        );
        d.relay = new DepositRelay();
        require(d.pool.assetCount() == tokens.length, "asset count readback");
        for (uint256 i; i < tokens.length; ++i) {
            require(address(d.pool.assetToken(i + 1)) == address(tokens[i]), "asset readback");
        }
    }

    /// One single-asset pool per index, sharing the verifier; the token's caps from the visitors' pool.
    function _deployCompare(
        address verifier,
        IERC20[] memory tokens,
        uint256[] memory dc,
        uint256[] memory pc,
        uint256[] memory md,
        uint256[] memory idx,
        address sw,
        uint256 tMax
    ) internal returns (PrivatePoolLazyRoot[] memory c) {
        c = new PrivatePoolLazyRoot[](idx.length);
        for (uint256 i; i < idx.length; ++i) {
            IERC20[] memory t1 = new IERC20[](1);
            t1[0] = tokens[idx[i]];
            uint256[] memory d1 = new uint256[](1);
            d1[0] = dc[idx[i]];
            uint256[] memory p1 = new uint256[](1);
            p1[0] = pc[idx[i]];
            uint256[] memory m1 = new uint256[](1);
            m1[0] = md[idx[i]];
            c[i] = new PrivatePoolLazyRoot(
                IPoolVerifier(verifier),
                t1,
                d1,
                p1,
                PrivatePoolLazyRoot.FoldConfig({
                    rewards: address(0), refundPool: address(0), entrySwitch: sw, tMax: tMax, minDeposits: m1
                })
            );
            require(c[i].assetCount() == 1 && c[i].assetToken(1) == t1[0], "comparison pool readback");
        }
    }

    function _tokens(address[] memory a) internal view returns (IERC20[] memory t) {
        require(a.length != 0 && a.length <= 4, "DEMO_POOL_TOKENS: 1 to 4 tokens");
        t = new IERC20[](a.length);
        for (uint256 i; i < a.length; ++i) {
            require(a[i].code.length != 0, "DEMO_POOL_TOKENS: a token has no code");
            for (uint256 j; j < i; ++j) {
                require(a[j] != a[i], "DEMO_POOL_TOKENS: a token twice");
            }
            t[i] = IERC20(a[i]);
        }
    }

    function _log(Deployed memory d, IERC20[] memory tokens) internal view {
        console2.log(string.concat("PrivatePoolLazyRoot, ", VISITORS_LABEL), address(d.pool));
        console2.log("verifier           ", d.verifier);
        console2.log("DepositRelay       ", address(d.relay));
        for (uint256 i; i < tokens.length; ++i) {
            console2.log("asset", i + 1, address(tokens[i]));
        }
        for (uint256 i; i < d.compare.length; ++i) {
            IERC20 t = d.compare[i].assetToken(1);
            console2.log(string.concat(COMPARE_LABEL, ", ", _symbol(t)), address(d.compare[i]));
            console2.log("  its asset 1", address(t));
        }
    }

    function _symbol(IERC20 t) internal view returns (string memory) {
        try IERC20Metadata(address(t)).symbol() returns (string memory s) {
            return s;
        } catch {
            return "?";
        }
    }

    /// The addresses as JSON at `path`: the visitors' pool and each comparison pool, each labelled.
    function _writeOut(string memory path, Deployed memory d, IERC20[] memory tokens) internal {
        address[] memory ta = new address[](tokens.length);
        for (uint256 i; i < tokens.length; ++i) {
            ta[i] = address(tokens[i]);
        }
        vm.serializeString("visitors", "label", VISITORS_LABEL);
        vm.serializeAddress("visitors", "address", address(d.pool));
        string memory visitors = vm.serializeAddress("visitors", "tokens", ta);
        string[] memory cmp = new string[](d.compare.length);
        for (uint256 i; i < d.compare.length; ++i) {
            string memory k = string.concat("compare", vm.toString(i));
            IERC20 t = d.compare[i].assetToken(1);
            vm.serializeString(k, "label", COMPARE_LABEL);
            vm.serializeString(k, "symbol", _symbol(t));
            vm.serializeAddress(k, "address", address(d.compare[i]));
            cmp[i] = vm.serializeAddress(k, "token", address(t));
        }
        string memory r = "demoPools";
        vm.serializeUint(r, "chainId", block.chainid);
        vm.serializeString(r, "devSetup", "INSECURE dev setup: the verifier's keys come from a seeded RNG");
        vm.serializeAddress(r, "verifier", d.verifier);
        vm.serializeAddress(r, "depositRelay", address(d.relay));
        vm.serializeString(r, "visitorsPool", visitors);
        string memory json = vm.serializeString(r, "comparisonPools", cmp);
        vm.writeJson(json, path);
    }
}

/// @notice The dry run's stand-in house: it holds the stand-in test zZEC, mints the stand-in mock
/// assets and deposits a tranche of each (simulation only; a script may not rely on its own
/// address).
contract DryRunHouse {
    /// @return gasUsed The deposit's execution gas.
    function seed(PrivatePoolLazyRoot pool, IERC20 token, uint256 assetId, uint256 amount)
        external
        returns (uint256 gasUsed)
    {
        if (assetId > 1) TestAsset(address(token)).mint(address(this), amount);
        token.approve(address(pool), amount);
        uint256 g = gasleft();
        // forge-lint: disable-next-line(unsafe-typecast) -- the demo caps are below 2^96 (constructor)
        pool.deposit(uint32(assetId), uint96(amount), assetId, new bytes(1185));
        gasUsed = g - gasleft();
    }
}
