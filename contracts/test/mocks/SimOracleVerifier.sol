// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IZcashProofVerifier} from "../../src/interfaces/IZcashProofVerifier.sol";

/// @notice SIMULATION ONLY. Models a sound validity-proof verifier (SP1) for the local sim.
/// Only `oracle` (the sim's desktop prover, which checks every statement against its own
/// zebrad before attesting) can mark statements true. Never deploy outside local anvil.
/// For Lanes P/Z the oracle also applies the memo rule (`IZcashProofVerifier`) with the opening
/// from the claimant's dispute response (crates/p00r-worker/src/dispute.rs); it never sees an
/// opening for an unchallenged claim.
contract SimOracleVerifier is IZcashProofVerifier {
    address public immutable oracle;
    mapping(bytes32 => bool) public isTrue;

    event Attested(bytes32 indexed key);

    error NotOracle();

    constructor(address oracle_) {
        oracle = oracle_;
    }

    function checkpointKey(CheckpointStatement memory s) public pure returns (bytes32) {
        return keccak256(abi.encode("cp", s));
    }

    function paymentKey(PaymentStatement memory s) public pure returns (bytes32) {
        return keccak256(abi.encode("pay", s));
    }

    function attest(bytes32 key) external {
        if (msg.sender != oracle) revert NotOracle();
        isTrue[key] = true;
        emit Attested(key);
    }

    function verifyCheckpoint(CheckpointStatement calldata s, bytes calldata proof) external view returns (bool) {
        return proof.length > 0 && isTrue[checkpointKey(s)];
    }

    function verifyPayment(PaymentStatement calldata s, bytes calldata proof) external view returns (bool) {
        return proof.length > 0 && isTrue[paymentKey(s)];
    }

    /// v0.11: a mint batch's key; the oracle attests it after checking every burn and the
    /// tag-set step (`sim/fast/c8tree.py`) off chain, as the guest would.
    function paymentsKey(PaymentStatement[] memory s, C8Values memory v) public pure returns (bytes32) {
        return keccak256(abi.encode("pays", s, v));
    }

    function verifyPayments(PaymentStatement[] calldata s, C8Values calldata v, bytes calldata proof)
        external
        view
        returns (bool)
    {
        return proof.length > 0 && isTrue[paymentsKey(s, v)];
    }
}
