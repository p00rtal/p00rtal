// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Script, console2} from "forge-std/Script.sol";
import {FibStarkVerifier} from "../src/stark/FibStarkVerifier.sol";
import {StarkVerifier} from "../src/stark/StarkVerifier.sol";

/// @title DeployStarkVerifier
/// @notice PQ9 (gate PQ-G9): deploys the hash-based STARK verifier on Base Sepolia (84532) as a
/// side deploy beside the proof of concept's contracts (it touches none of them), then sends one
/// `verifyAndLog` with the committed fixture proof, so the receipt records the gas and calldata.
/// The three mutations (a query opening, a FRI fold, a public input) are checked by simulation in
/// the same run and printed; the founder's checklist repeats them with `cast call` against the
/// deployed address (an internal record §6).
///
/// Run from contracts/. The founder's command (the only broadcast to a real network):
///   forge script script/DeployStarkVerifier.s.sol:DeployStarkVerifier \
///     --rpc-url https://sepolia.base.org --account <ACCOUNT> --sender <ADDRESS> --broadcast --slow -v
/// A dry run against a local anvil started with `--chain-id 84532` uses the same command with
/// `--rpc-url http://127.0.0.1:<port>` (scripts/pq9/dry-run.sh).
///
/// Refuses any chain but 84532 (Base Sepolia, or an anvil with that chain id) and 31337.
/// Env: STARK_FIXTURE (default test/fixtures/stark/fib-n10/), STARK_OUT_DIR (default
/// deployments; created if missing; the dry run sets out/deploy). Writes
/// <STARK_OUT_DIR>/pq9-stark-verifier-<chainid>.json.
contract DeployStarkVerifier is Script {
    // The parameters of crates/p00r-stark's PARAMS and the fixture: one lane, blowup 16 (log 4),
    // 21 queries, 16 grinding bits; traces up to 2^20 rows.
    uint256 constant LANES = 1;
    uint256 constant LOG_BLOWUP = 4;
    uint256 constant NUM_QUERIES = 21;
    uint256 constant POW_BITS = 16;
    uint256 constant MAX_DEGREE_BITS = 20;
    uint256 constant P = 2013265921;

    function run() external returns (FibStarkVerifier v) {
        require(block.chainid == 84532 || block.chainid == 31337, "PQ9: Base Sepolia (84532) or a local anvil only");
        string memory dir = vm.envOr("STARK_FIXTURE", string("test/fixtures/stark/fib-n10/"));
        bytes memory proof = vm.readFileBinary(string.concat(dir, "proof.bin"));
        uint256[] memory pubs = vm.parseJsonUintArray(vm.readFile(string.concat(dir, "meta.json")), ".public_values");

        vm.startBroadcast();
        v = new FibStarkVerifier(LANES, LOG_BLOWUP, NUM_QUERIES, POW_BITS, MAX_DEGREE_BITS);
        v.verifyAndLog(proof, pubs);
        vm.stopBroadcast();

        // Simulated checks (no transaction): the real proof holds, each mutation reverts with its error.
        require(v.verify(proof, pubs), "PQ9: the fixture must verify");
        bytes4 e1 = _errorOf(v, _mutateQueryOpening(proof), pubs);
        bytes4 e2 = _errorOf(v, _mutateFriFold(proof, vm.readFile(string.concat(dir, "meta.json"))), pubs);
        uint256[] memory badPubs = new uint256[](pubs.length);
        for (uint256 i = 0; i < pubs.length; ++i) {
            badPubs[i] = pubs[i];
        }
        badPubs[2] = (badPubs[2] + 1) % P;
        bytes4 e3 = _errorOf(v, proof, badPubs);
        require(e1 == StarkVerifier.QueryOpeningMismatch.selector, "PQ9: query-opening mutation");
        require(e2 == StarkVerifier.FriFoldMismatch.selector, "PQ9: FRI-fold mutation");
        require(e3 == StarkVerifier.OodEvaluationMismatch.selector, "PQ9: public-input mutation");

        console2.log("FibStarkVerifier:", address(v));
        console2.log("chain id:", block.chainid);
        console2.log("proof calldata bytes:", proof.length);
        console2.log("mutations refused: QueryOpeningMismatch, FriFoldMismatch, OodEvaluationMismatch");

        string memory outDir = vm.envOr("STARK_OUT_DIR", string("deployments"));
        vm.createDir(outDir, true);
        string memory out = string.concat(outDir,"/pq9-stark-verifier-", vm.toString(block.chainid), ".json");
        string memory k = "pq9";
        vm.serializeUint(k, "chainId", block.chainid);
        vm.serializeUint(k, "proofBytes", proof.length);
        vm.serializeBytes32(k, "proofHash", keccak256(proof));
        vm.serializeUint(k, "logBlowup", LOG_BLOWUP);
        vm.serializeUint(k, "numQueries", NUM_QUERIES);
        vm.serializeUint(k, "powBits", POW_BITS);
        string memory json = vm.serializeAddress(k, "FibStarkVerifier", address(v));
        vm.writeJson(json, out);
    }

    function _errorOf(FibStarkVerifier v, bytes memory proof, uint256[] memory pubs) internal view returns (bytes4 sel) {
        try v.verify(proof, pubs) returns (bool) {
            return bytes4(0);
        } catch (bytes memory reason) {
            if (reason.length >= 4) sel = bytes4(reason);
        }
    }

    function _firstQuery(bytes memory proof) internal pure returns (uint256 off, uint256 n, uint256 d) {
        n = uint8(proof[0]);
        d = n + LOG_BLOWUP;
        off = 1 + 32 + 32 + 16 * (2 * 2 * LANES + 4) + 32 * n + 16 + 4;
    }

    /// The first row's first trace value (the smallest query index's), plus one.
    function _mutateQueryOpening(bytes memory proof) internal pure returns (bytes memory bad) {
        bad = bytes.concat(proof);
        (uint256 off,,) = _firstQuery(bad);
        _addOne(bad, off);
    }

    /// The first sibling value of FRI layer 3 (coefficient 3), plus one. Format v2: its offset
    /// follows from the transcript's query indices; the fixture's meta.json has it
    /// (`layout.fri_siblings`, written by `p00r-stark prove`).
    function _mutateFriFold(bytes memory proof, string memory meta) internal pure returns (bytes memory bad) {
        bad = bytes.concat(proof);
        require(vm.parseJsonUint(meta, ".layout.fri_sibling_counts[3]") > 0, "PQ9: no sibling value in layer 3");
        _addOne(bad, vm.parseJsonUint(meta, ".layout.fri_siblings[3]") + 12);
    }

    function _addOne(bytes memory b, uint256 off) internal pure {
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
