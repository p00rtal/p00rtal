// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Script, console2} from "forge-std/Script.sol";
import {StarkVerifier} from "../../src/stark/StarkVerifier.sol";
import {PrivatePoolV2} from "../../src/private/v2/PrivatePoolV2.sol";
import {TestAsset} from "../../src/TestAsset.sol";
import {KnownChains} from "../../src/lib/KnownChains.sol";

/// @title PoolV2Smoke
/// @notice PQ13, local testing: after `DeployPoolV2` with POOLV2_TEST_TOKENS=1, runs the scenario
/// of `crates/p00r-pool-stark/src/scenario.rs` against the deployed pool: three deposits (the pool
/// computes the commitments), a transfer and a withdrawal with real STARK proofs made for this
/// pool's address and chain (`poolgen fixtures`). Between the deposits and the transfer it
/// simulates (no transaction) the three refused mutations: a query opening, a FRI fold, a public
/// input (the relayer's fee). Runs where `DeployPoolV2` deploys (audit v0.12 R-B-I4): 84532, the
/// local ids (31337, 31338) and the one private chain PRIVATE_CHAIN_ID names; the dry run only.
///
/// Env: POOLV2_FIXTURE (the directory `poolgen fixtures` wrote, with a trailing slash).
contract PoolV2Smoke is Script {
    uint256 constant P = 2013265921;
    uint256 constant W = 393;
    // Zero-knowledge shape: a quotient round of 68 columns (16 masked chunks, a 4-column
    // randomizer), 4 salt words a leaf.
    uint256 constant QW = 68;
    uint256 constant S = 4;
    uint256 constant N = 7;
    uint256 constant D = 11;

    string dir;
    string json;

    function run() external {
        uint256 named = vm.envOr("PRIVATE_CHAIN_ID", uint256(0));
        require(
            block.chainid == 84532 || KnownChains.isLocal(block.chainid)
                || (named != 0 && block.chainid == named && !KnownChains.isKnownMainnet(block.chainid)
                    && !KnownChains.isPublicTestnet(block.chainid)),
            "PoolV2Smoke: 84532, a local anvil, or the private chain PRIVATE_CHAIN_ID names"
        );
        dir = vm.envString("POOLV2_FIXTURE");
        json = vm.readFile(string.concat(dir, "scenario.json"));
        PrivatePoolV2 pool = PrivatePoolV2(vm.parseJsonAddress(json, ".pool"));
        require(_u("chainId") == block.chainid, "fixture chain");

        vm.startBroadcast();
        for (uint256 i; i < 3; ++i) {
            string memory k = string.concat("d", vm.toString(i), "_");
            uint32 asset = uint32(_u(string.concat(k, "asset")));
            uint96 amount = uint96(_u(string.concat(k, "amount")));
            TestAsset tok = TestAsset(address(pool.assetToken(asset)));
            tok.mint(msg.sender, amount);
            tok.approve(address(pool), amount);
            (uint256 cm,) = pool.deposit(asset, amount, _u(string.concat(k, "p")), _ct(9));
            require(cm == _u(string.concat(k, "cm")), "on-chain commitment = the prover's");
        }
        vm.stopBroadcast();

        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args("transfer");
        bytes memory good = t.proof;
        t.proof = _bump(good, _q0());
        _expect(pool, t, e, abi.encodeWithSelector(StarkVerifier.QueryOpeningMismatch.selector, 0), "query opening");
        t.proof = _bump(good, _friSibling(3));
        _expect(pool, t, e, abi.encodeWithSelector(StarkVerifier.FriFoldMismatch.selector, 3), "FRI fold");
        t.proof = good;
        // The relayer adds a fee of 1 in slot 0, naming that slot's asset (the scenario's asset 1):
        // the outflow and extHash change, so the proof no longer matches.
        e.fee = 1;
        e.recipient = address(0xbeef1);
        t.slotAssets[0] = 1;
        _expect(pool, t, e, abi.encodeWithSelector(StarkVerifier.OodEvaluationMismatch.selector), "public input (fee)");
        (t, e) = _args("transfer");

        vm.startBroadcast();
        pool.transact(t, e);
        (t, e) = _args("withdraw");
        pool.transact(t, e);
        vm.stopBroadcast();
        console2.log("PoolV2Smoke: 3 deposits, a transfer and a withdrawal landed; 3 mutations refused");
    }

    function _expect(
        PrivatePoolV2 pool,
        PrivatePoolV2.TxArgs memory t,
        PrivatePoolV2.ExtData memory e,
        bytes memory want,
        string memory what
    ) internal {
        (bool ok, bytes memory ret) = address(pool).call(abi.encodeCall(PrivatePoolV2.transact, (t, e)));
        require(!ok && keccak256(ret) == keccak256(want), string.concat("mutation not refused as expected: ", what));
        console2.log("refused, as expected:", what);
    }

    function _u(string memory key) internal view returns (uint256) {
        return vm.parseJsonUint(json, string.concat(".", key));
    }

    function _ct(uint8 b) internal pure returns (bytes memory c) {
        c = new bytes(1185);
        for (uint256 i; i < c.length; ++i) {
            c[i] = bytes1(b);
        }
    }

    function _args(string memory name)
        internal
        view
        returns (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e)
    {
        string memory k = string.concat(name, "_");
        t.proof = vm.readFileBinary(string.concat(dir, name, ".bin"));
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

    function _bump(bytes memory src, uint256 off) internal pure returns (bytes memory b) {
        b = bytes.concat(src);
        uint256 x;
        for (uint256 k = 0; k < 4; ++k) {
            x = (x << 8) | uint8(b[off + k]);
        }
        x = (x + 1) % P;
        for (uint256 k = 0; k < 4; ++k) {
            b[off + k] = bytes1(uint8(x >> (8 * (3 - k))));
        }
    }
}
