// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {IPoolVerifier} from "../../src/private/IPoolVerifier.sol";

/// @notice TEST ONLY: accepts every proof whose inputs are in the field. Used by the fuzz and
/// invariant tests of the pool's accounting; the circuit's own soundness is tested in
/// crates/p00r-pool-circuit and by the real-proof fixture tests.
contract MockPoolVerifier is IPoolVerifier {
    uint256 internal constant R = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;
    bool public accept = true;

    function setAccept(bool a) external {
        accept = a;
    }

    function verifyProof(uint256[8] calldata, uint256[8] calldata input) external view returns (bool) {
        for (uint256 i; i < 8; ++i) {
            if (input[i] >= R) return false;
        }
        return accept;
    }
}
