// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

/// @title IPoolVerifier
/// @notice A proof verifier for the private pool's transact circuit (8 public inputs:
/// root, nf0, nf1, cm0, cm1, slot0, slot1, extHash). Local testing only.
interface IPoolVerifier {
    function verifyProof(uint256[8] calldata proof, uint256[8] calldata input) external view returns (bool);
}
