// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Script, console2} from "forge-std/Script.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {PoolStarkVerifier} from "../../src/stark/PoolStarkVerifier.sol";
import {PrivatePoolV2, IPoolStarkVerifier} from "../../src/private/v2/PrivatePoolV2.sol";
import {PrivatePoolV2Split} from "../../src/private/v2/PrivatePoolV2Split.sol";
import {TestAsset} from "../../src/TestAsset.sol";
import {DepositRelay} from "../../src/private/DepositRelay.sol";
import {KnownChains} from "../../src/lib/KnownChains.sol";

/// The getters `DeployPoolV2` reads from a verifier it did not deploy (POOLV2_VERIFIER): both
/// `PoolStarkVerifier` and `PoolStarkVerifierP2` have them.
interface IPoolVerifierParams {
    function POOL_TRANSACT_AIR_ID() external view returns (uint256);
    function NUM_QUERIES() external view returns (uint256);
    function NUM_PUBLIC_VALUES() external view returns (uint256);
}

/// @title DeployPoolV2
/// @notice PQ13 (gate PQ-G13): the proof of concept's private pool with hash-based proofs only. It
/// deploys `Poseidon2BB24Hasher`, `PoolStarkVerifier` (PQ9's STARK verifier with the pool's
/// transact AIR) and `PrivatePoolV2`, and **not** the Groth16 pool or its development-key
/// verifier (`PrivatePoolLazyRoot`, `PoolTransactVerifier`): this script imports neither, and it
/// checks that the pool's verifier is the STARK one. Replaces `DeployDemoPool.s.sol`'s visitors'
/// pool on 84532 (DECISIONS 2026-12-04: deposits computed on chain, no proof).
///
/// Where: Base Sepolia (84532), a local anvil (31337, 31338), or the one private chain that
/// PRIVATE_CHAIN_ID names (the container rehearsal's anvil, 1882206322; as `DeployDemoPool`, never
/// a known mainnet or public test network id). Every other chain id is refused. Local testing /
/// the 84532 test network only: unaudited, test assets with no value.
///
/// Env: POOLV2_TOKENS (comma-separated ERC-20s with code, asset ids 1.. in that order; the demo's
/// test zZEC, pUSD, pBTC, pETH), or POOLV2_TEST_TOKENS=1 to deploy two fresh `TestAsset`s whose
/// minter is the sender (the dry run); POOLV2_DEPOSIT_CAPS / POOLV2_CAPS (base units, one per
/// token; default 1e12 / 1e13); POOLV2_MIN_DEPOSITS (base units, one per token, each 1 .. its
/// deposit cap; default a millionth of each deposit cap, at least 1, as `DeployDemoPool`: audit
/// v0.12 R-B-L2, and the floor a transaction must move out once the tree is in its withdraw
/// reserve, R-B-M1); POOLV2_OUT (default out/deploy/pool-v2-<chainid>.json);
/// POOLV2_DEPOSIT_RELAY=1 also deploys a `DepositRelay` (relayed first deposits for a visitor with
/// no ETH: an EIP-712 Deposit and the token's permit, ECDSA only, no proof; it works with any pool
/// that has `deposit` and `assetToken`), as the web app's gate does (web/app/run-pool.sh). Off by
/// default, so the dry run's deploy is unchanged. POOLV2_VERIFIER=<address> (unset by default)
/// deploys no verifier and points the pool at that one instead: a `PoolStarkVerifierP2`
/// (configuration P2 of ROADMAP-post-quantum-v0.3 §4) already deployed by
/// `script/DeployPoolStarkVerifierP2.s.sol`; the script checks it has code, the pool's AIR id, 58
/// public values and 21 or 46 queries (today's parameters or P2's). POOLV2_SPLIT=1 (unset by
/// default; needs a P2 POOLV2_VERIFIER) deploys `PrivatePoolV2Split` instead: transfers and
/// withdrawals in two transactions, each under the 131,072-byte transaction limit (DECISIONS
/// 2026-12-07, an internal record).
///
/// From contracts/, the founder's command (the only broadcast to a real network):
///   POOLV2_TOKENS=<t1,t2,t3,t4> forge script script/private/DeployPoolV2.s.sol:DeployPoolV2 \
///     --rpc-url https://sepolia.base.org --account <ACCOUNT> --sender <ADDRESS> --broadcast --slow -v
/// The dry run (scripts/pq13/dry-run.sh) runs the same script against a plain local anvil on
/// chain id 84532.
contract DeployPoolV2 is Script {
    struct Deployed {
        address hasher;
        address verifier;
        PrivatePoolV2 pool;
        IERC20[] tokens;
        address depositRelay;
    }

    /// @notice Whether the pool may deploy on `chainId`, with no private chain named.
    function allowed(uint256 chainId) public pure returns (bool) {
        return allowed(chainId, 0);
    }

    /// @notice Whether the pool may deploy on `chainId` (a closed list, as `DeployDemoPool`'s).
    /// @param privateChainId PRIVATE_CHAIN_ID (0: none): the one private chain id allowed.
    function allowed(uint256 chainId, uint256 privateChainId) public pure returns (bool) {
        if (chainId == 84532 || KnownChains.isLocal(chainId)) return true;
        return privateChainId != 0 && chainId == privateChainId && !KnownChains.isKnownMainnet(chainId)
            && !KnownChains.isPublicTestnet(chainId);
    }

    function run() external returns (Deployed memory d) {
        require(
            allowed(block.chainid, vm.envOr("PRIVATE_CHAIN_ID", uint256(0))),
            "PoolV2: Base Sepolia (84532), a local anvil, or the private chain PRIVATE_CHAIN_ID names"
        );
        bool testTokens = vm.envOr("POOLV2_TEST_TOKENS", false);
        bytes memory hasherCode = vm.getCode("Poseidon2BB24Hasher.sol:Poseidon2BB24Hasher");

        vm.startBroadcast();
        address sender = msg.sender;
        if (testTokens) {
            d.tokens = new IERC20[](2);
            d.tokens[0] = new TestAsset("p00rtal pool test one", "PT1", 6, sender, type(uint96).max);
            d.tokens[1] = new TestAsset("p00rtal pool test two", "PT2", 6, sender, type(uint96).max);
        } else {
            address[] memory t = vm.envAddress("POOLV2_TOKENS", ",");
            d.tokens = new IERC20[](t.length);
            for (uint256 i; i < t.length; ++i) {
                require(t[i].code.length != 0, "POOLV2_TOKENS: no code");
                d.tokens[i] = IERC20(t[i]);
            }
        }
        address h;
        assembly ("memory-safe") {
            h := create(0, add(hasherCode, 0x20), mload(hasherCode))
        }
        require(h != address(0), "PoolV2: hasher");
        d.hasher = h;
        address given = vm.envOr("POOLV2_VERIFIER", address(0));
        if (given == address(0)) {
            d.verifier = address(new PoolStarkVerifier());
        } else {
            require(given.code.length != 0, "POOLV2_VERIFIER: no code");
            d.verifier = given;
        }
        uint256[] memory dc = _caps("POOLV2_DEPOSIT_CAPS", d.tokens.length, 1e12);
        bool split = vm.envOr("POOLV2_SPLIT", false);
        require(!split || given != address(0), "POOLV2_SPLIT: needs POOLV2_VERIFIER (P2)");
        if (split) {
            d.pool = new PrivatePoolV2Split(
                IPoolStarkVerifier(d.verifier), h, d.tokens, dc, _caps("POOLV2_CAPS", d.tokens.length, 1e13),
                _minDeposits(dc)
            );
        } else {
            d.pool = new PrivatePoolV2(
                IPoolStarkVerifier(d.verifier), h, d.tokens, dc, _caps("POOLV2_CAPS", d.tokens.length, 1e13),
                _minDeposits(dc)
            );
        }
        if (vm.envOr("POOLV2_DEPOSIT_RELAY", false)) d.depositRelay = address(new DepositRelay());
        vm.stopBroadcast();

        require(address(d.pool.verifier()) == d.verifier, "PoolV2: the pool's verifier is the STARK one");
        IPoolVerifierParams v = IPoolVerifierParams(d.verifier);
        uint256 q = v.NUM_QUERIES();
        require(
            v.POOL_TRANSACT_AIR_ID() == 0x70747831 && v.NUM_PUBLIC_VALUES() == 58
                && (given == address(0) ? q == 21 : (q == 21 || q == 46)) && (!split || q == 46),
            "PoolV2: verifier"
        );
        console2.log("hash-based pool (PQ13); no Groth16 pool, no development-key verifier");
        console2.log("  Poseidon2BB24Hasher", d.hasher);
        console2.log(q == 46 ? "  PoolStarkVerifierP2" : "  PoolStarkVerifier  ", d.verifier);
        console2.log(split ? "  PrivatePoolV2Split " : "  PrivatePoolV2      ", address(d.pool));
        _write(d);
    }

    /// @notice The default minimum deposits: a millionth of each deposit cap, at least 1 (as
    /// `DeployDemoPool.defaultMinDeposits`: test zZEC 0.0001, pUSD 1, pBTC 0.00001, pETH 0.0006 at
    /// the demo's caps).
    function defaultMinDeposits(uint256[] memory dc) public pure returns (uint256[] memory md) {
        md = new uint256[](dc.length);
        for (uint256 i; i < dc.length; ++i) {
            md[i] = dc[i] / 1_000_000 == 0 ? 1 : dc[i] / 1_000_000;
        }
    }

    /// POOLV2_MIN_DEPOSITS, one per token (the pool checks each against its deposit cap), or the
    /// defaults.
    function _minDeposits(uint256[] memory dc) internal view returns (uint256[] memory md) {
        if (bytes(vm.envOr("POOLV2_MIN_DEPOSITS", string(""))).length == 0) return defaultMinDeposits(dc);
        md = vm.envUint("POOLV2_MIN_DEPOSITS", ",");
        require(md.length == dc.length, "POOLV2_MIN_DEPOSITS: one per token");
    }

    /// One amount per token from `key`, or `dflt` for each when unset (audit v0.12 R-B-I4: a list
    /// of another length is refused, not cut or read past).
    function _caps(string memory key, uint256 n, uint256 dflt) internal view returns (uint256[] memory c) {
        uint256[] memory e = vm.envOr(key, ",", new uint256[](0));
        require(e.length == 0 || e.length == n, string.concat(key, ": one per token"));
        c = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            c[i] = e.length == 0 ? dflt : e[i];
        }
    }

    function _write(Deployed memory d) internal {
        string memory k = "poolv2";
        vm.serializeUint(k, "chainId", block.chainid);
        vm.serializeAddress(k, "hasher", d.hasher);
        vm.serializeAddress(k, "verifier", d.verifier);
        address[] memory toks = new address[](d.tokens.length);
        for (uint256 i; i < toks.length; ++i) {
            toks[i] = address(d.tokens[i]);
        }
        vm.serializeAddress(k, "tokens", toks);
        vm.serializeBool(k, "groth16Pool", false);
        vm.serializeBool(k, "split", vm.envOr("POOLV2_SPLIT", false));
        vm.serializeAddress(k, "depositRelay", d.depositRelay);
        string memory json = vm.serializeAddress(k, "pool", address(d.pool));
        string memory out =
            vm.envOr("POOLV2_OUT", string.concat("out/deploy/pool-v2-", vm.toString(block.chainid), ".json"));
        vm.writeJson(json, out);
    }
}
