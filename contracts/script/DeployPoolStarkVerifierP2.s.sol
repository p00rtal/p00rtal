// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Script, console2} from "forge-std/Script.sol";
import {PoolStarkVerifierP2} from "../src/stark/PoolStarkVerifierP2.sol";
import {StarkVerifier5} from "../src/stark/StarkVerifier5.sol";

/// @title DeployPoolStarkVerifierP2
/// @notice Configuration P2's pool verifier (ROADMAP-post-quantum-v0.3 §4: BabyBear^5, 46 queries,
/// 20 grinding bits), for `web/app/run-pool.sh` under POOL_PARAMS=p2 and the first half of
/// `infra/evm-private/basetest.sh`'s `poolp2` step on Base Sepolia (84532). Not broadcast to 84532
/// yet. It deploys `PoolStarkVerifierP2` alone (a side
/// deploy: no pool, nothing else touched), sends one `verifyAndLog` with an honest P2 transact
/// proof (base 0 of `test/fixtures/stark/differential-p2`), so the receipt records gas and
/// calldata, then checks by simulation that a flipped trace-row word, a flipped FRI tail byte and
/// a changed public value are refused.
///
/// Run from contracts/. In-process simulation, nothing sent anywhere:
///   forge script script/DeployPoolStarkVerifierP2.s.sol:DeployPoolStarkVerifierP2 -vv
/// A later dry run on a local anvil started with `--chain-id 84532` adds `--rpc-url
/// http://127.0.0.1:<port> --broadcast`; Base Sepolia itself is the founder's decision.
///
/// Refuses any chain but 84532 and 31337. Env: P2_FIXTURE (default
/// test/fixtures/stark/differential-p2/base-0), P2_OUT_DIR (default out/deploy), P2_LOG_PROOF
/// (default true). P2_LOG_PROOF=false sends no `verifyAndLog`: its calldata (143,172 B) is over the
/// 131,072-byte transaction limit Base Sepolia's RPCs enforce (RECORD-p2-local-rehearsal-2026-12-06,
/// addendum), so `basetest.sh deploy poolp2` deploys the verifier alone; the honest proof and the
/// three mutations are still checked, by simulation only. Writes
/// <P2_OUT_DIR>/p2-pool-verifier-<chainid>.json (with `proofLogged`).
contract DeployPoolStarkVerifierP2 is Script {
    uint256 constant P = 2013265921;
    /// The first trace row's offset: the header with 20-byte extension elements.
    uint256 constant O_Q0 = 65 + 20 * (393 + 115 + 85) + 32 * 8 + 20 + 4;

    function run() external returns (PoolStarkVerifierP2 v) {
        require(block.chainid == 84532 || block.chainid == 31337, "P2: Base Sepolia (84532) or a local anvil only");
        string memory f = vm.envOr("P2_FIXTURE", string("test/fixtures/stark/differential-p2/base-0"));
        bytes memory proof = vm.readFileBinary(string.concat(f, ".bin"));
        bytes memory raw = vm.readFileBinary(string.concat(f, ".pv"));
        uint256[] memory pv = new uint256[](raw.length / 32);
        for (uint256 i = 0; i < pv.length; ++i) {
            bytes32 w;
            assembly ("memory-safe") {
                w := mload(add(add(raw, 0x20), mul(i, 32)))
            }
            pv[i] = uint256(w);
        }

        bool logProof = vm.envOr("P2_LOG_PROOF", true);
        vm.startBroadcast();
        v = new PoolStarkVerifierP2();
        if (logProof) v.verifyAndLog(proof, pv);
        vm.stopBroadcast();

        require(v.verifyTransact(proof, pv), "P2: the fixture must verify");
        bytes memory bad = bytes.concat(proof);
        bad[O_Q0 + 3] = bytes1(uint8(bad[O_Q0 + 3]) ^ 1);
        require(_refused(v, bad, pv) == StarkVerifier5.QueryOpeningMismatch.selector, "P2: row mutation");
        bad = bytes.concat(proof);
        bad[bad.length - 1] = bytes1(uint8(bad[bad.length - 1]) ^ 1);
        require(_refused(v, bad, pv) != bytes4(0), "P2: FRI tail mutation");
        pv[3] = (pv[3] + 1) % P;
        require(_refused(v, proof, pv) == StarkVerifier5.OodEvaluationMismatch.selector, "P2: public value mutation");

        console2.log("PoolStarkVerifierP2:", address(v));
        console2.log("chain id:", block.chainid);
        console2.log("proof calldata bytes:", proof.length);

        string memory outDir = vm.envOr("P2_OUT_DIR", string("out/deploy"));
        vm.createDir(outDir, true);
        string memory k = "p2";
        vm.serializeUint(k, "chainId", block.chainid);
        vm.serializeUint(k, "proofBytes", proof.length);
        vm.serializeBytes32(k, "proofHash", keccak256(proof));
        vm.serializeBool(k, "proofLogged", logProof);
        string memory json = vm.serializeAddress(k, "PoolStarkVerifierP2", address(v));
        vm.writeJson(json, string.concat(outDir, "/p2-pool-verifier-", vm.toString(block.chainid), ".json"));
    }

    function _refused(PoolStarkVerifierP2 v, bytes memory proof, uint256[] memory pv) internal view returns (bytes4 sel) {
        try v.verifyTransact(proof, pv) returns (bool) {
            return bytes4(0);
        } catch (bytes memory reason) {
            if (reason.length >= 4) sel = bytes4(reason);
        }
    }
}
