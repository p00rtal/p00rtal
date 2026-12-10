// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IZcashProofVerifier} from "../../src/interfaces/IZcashProofVerifier.sol";

/// @notice Test-only verifier backed by a truth table: a statement verifies iff the test marked
/// its exact hash true and the proof is non-empty. Stands in for the SP1 dispute verifier.
contract MockZcashProofVerifier is IZcashProofVerifier {
    mapping(bytes32 => bool) public isTrue;

    function checkpointKey(CheckpointStatement memory s) public pure returns (bytes32) {
        return keccak256(abi.encode("cp", s));
    }

    function paymentKey(PaymentStatement memory s) public pure returns (bytes32) {
        return keccak256(abi.encode("pay", s));
    }

    function setTrue(bytes32 key, bool value) external {
        isTrue[key] = value;
    }

    function verifyCheckpoint(CheckpointStatement calldata s, bytes calldata proof) external view returns (bool) {
        return proof.length > 0 && isTrue[checkpointKey(s)];
    }

    function verifyPayment(PaymentStatement calldata s, bytes calldata proof) external view returns (bool) {
        return proof.length > 0 && isTrue[paymentKey(s)];
    }

    function paymentsKey(PaymentStatement[] memory s, C8Values memory v) public pure returns (bytes32) {
        return keccak256(abi.encode("pays", s, v));
    }

    /// A batch verifies iff the test marked its exact (statements, tag-set step) hash true.
    function verifyPayments(PaymentStatement[] calldata s, C8Values calldata v, bytes calldata proof)
        external
        view
        returns (bool)
    {
        return proof.length > 0 && isTrue[paymentsKey(s, v)];
    }
}
