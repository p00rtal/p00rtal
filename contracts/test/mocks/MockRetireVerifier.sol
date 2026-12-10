// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {MockZcashProofVerifier} from "./MockZcashProofVerifier.sol";
import {IZcashRetireVerifier} from "../../src/interfaces/IZcashRetireVerifier.sol";

/// The truth-table mock plus the two retirement statements (R2-09), each switched on by the test.
contract MockRetireVerifier is MockZcashProofVerifier, IZcashRetireVerifier {
    bool public forkOk;
    bool public spendOk;

    function setForkOk(bool v) external {
        forkOk = v;
    }

    function setSpendOk(bool v) external {
        spendOk = v;
    }

    function forkKey(ForkStatement memory s) public pure returns (bytes32) {
        return keccak256(abi.encode(s));
    }

    function spendKey(BurnSpendStatement memory s) public pure returns (bytes32) {
        return keccak256(abi.encode(s));
    }

    function verifyFork(ForkStatement calldata s, bytes calldata) external view returns (bool) {
        s;
        return forkOk;
    }

    function verifyBurnSpend(BurnSpendStatement calldata s, bytes calldata) external view returns (bool) {
        s;
        return spendOk;
    }
}
