// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, console2} from "forge-std/Test.sol";
import {PoolStarkVerifierP2} from "../../src/stark/PoolStarkVerifierP2.sol";

/// The one-transaction P2 verification's gas over the 14 base proofs of the P2 differential corpus
/// (6 honest, 8 prover-built v + p): run before and after the split was added to `StarkVerifier5`,
/// so the record can show the single path did not change cost (RECORD-p2-split).
contract P2SingleGasTest is Test {
    string constant DIR = "test/fixtures/stark/differential-p2/";
    uint256 constant BASES = 14;

    PoolStarkVerifierP2 v;

    function setUp() public {
        v = new PoolStarkVerifierP2();
    }

    function _pv(bytes memory raw) internal pure returns (uint256[] memory pv) {
        pv = new uint256[](raw.length / 32);
        for (uint256 i = 0; i < pv.length; ++i) {
            bytes32 w;
            assembly ("memory-safe") {
                w := mload(add(add(raw, 0x20), mul(i, 32)))
            }
            pv[i] = uint256(w);
        }
    }

    function test_singleVerifyGas() public view {
        uint256 sum;
        for (uint256 i = 0; i < BASES; ++i) {
            bytes memory cd = vm.readFileBinary(string.concat(DIR, "base-", vm.toString(i), ".bin"));
            uint256[] memory pv = _pv(vm.readFileBinary(string.concat(DIR, "base-", vm.toString(i), ".pv")));
            bytes memory data = abi.encodeCall(PoolStarkVerifierP2.verifyTransact, (cd, pv));
            address target = address(v);
            uint256 g = gasleft();
            (bool ok,) = target.staticcall(data);
            uint256 used = g - gasleft();
            assertTrue(ok, "a base proof verifies");
            sum += used;
            console2.log("single verify gas, base", i, used);
        }
        console2.log("single verify gas, mean of 14", sum / BASES);
    }
}
