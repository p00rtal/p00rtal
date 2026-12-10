// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, console2} from "forge-std/Test.sol";
import {PoolStarkVerifier} from "../../src/stark/PoolStarkVerifier.sol";

/// Measures `_evalConstraints` alone (the generated program) on a real proof's openings.
contract PoolStarkVerifierEvalHarness is PoolStarkVerifier {
    function evalOnly(bytes calldata proof, uint256[] calldata pv) external view returns (uint256 acc, uint256 used) {
        uint256 off;
        assembly {
            off := add(proof.offset, 65)
        }
        uint256 g = gasleft();
        acc = _evalConstraints(off, off + 16 * 393, pv, 1 << 96, 2 << 96, 3 << 96, 5 << 96);
        used = g - gasleft();
    }
}

/// PQ13: where a transact verification's gas goes (local testing).
contract PoolStarkVerifierGasTest is Test {
    function test_evalConstraintsGas() public {
        PoolStarkVerifierEvalHarness h = new PoolStarkVerifierEvalHarness();
        bytes memory proof = vm.readFileBinary("test/fixtures/stark/pool-v2/transfer.bin");
        uint256[] memory pv = new uint256[](58);
        (, uint256 used) = h.evalOnly(proof, pv);
        console2.log("_evalConstraints alone: gas", used);
    }
}
