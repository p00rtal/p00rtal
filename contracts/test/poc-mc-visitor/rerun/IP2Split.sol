// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

/// `PoolStarkVerifierP2`'s split entry point the state-machine suite calls, so the suite runs on the
/// 308f9baa artifact (deployCode) instead of compiling the verifier (never compiled on the shared PC).
interface IP2Split {
    function verifyPart1(bytes calldata part1, uint256[] calldata publicValues) external view returns (bytes memory);
}
