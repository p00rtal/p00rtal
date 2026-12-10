// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, console2} from "forge-std/Test.sol";
import {PoolStarkVerifierP2} from "../../src/stark/PoolStarkVerifierP2.sol";
import {StarkVerifier5} from "../../src/stark/StarkVerifier5.sol";

/// Configuration P2 (ROADMAP-post-quantum-v0.3 §4, local testing): transact proofs made by the
/// Rust prover built with `params-p2` (the honest base proofs of the P2 differential corpus,
/// `test/fixtures/stark/differential-p2/base-{0..5}`) verify in `PoolStarkVerifierP2`; single
/// flipped bits in each part of the proof and changed public values are refused; and the gas,
/// the calldata and the contract sizes are measured. The full mutation campaign is
/// `PoolVerifierDifferentialP2.t.sol`.
contract PoolStarkVerifierP2Test is Test {
    string constant DIR = "test/fixtures/stark/differential-p2/";
    uint256 constant HONEST = 6;
    uint256 constant P = 2013265921;
    // The calldata header (`crates/p00r-stark/src/calldata.rs`, zk shape, 20-byte elements):
    // degree byte, two roots, 20 x (393 + 115 + 85) out-of-domain values, 8 FRI roots, the final
    // value, the grinding witness.
    uint256 constant O_OOD = 65;
    uint256 constant O_FRI = O_OOD + 20 * (393 + 115 + 85);
    uint256 constant O_FINAL = O_FRI + 32 * 8;
    uint256 constant O_POW = O_FINAL + 20;
    uint256 constant O_Q0 = O_POW + 4;
    uint256 constant TRACE_ROW = 4 * (393 + 4);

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

    function _load(uint256 i) internal view returns (bytes memory cd, uint256[] memory pv) {
        cd = vm.readFileBinary(string.concat(DIR, "base-", vm.toString(i), ".bin"));
        pv = _pv(vm.readFileBinary(string.concat(DIR, "base-", vm.toString(i), ".pv")));
    }

    /// The transaction's calldata gas for `data` (EIP-2028: 16 a nonzero byte, 4 a zero byte) and
    /// the EIP-7623 floor (10 a token, a nonzero byte 4 tokens).
    function _calldataGas(bytes memory data) internal pure returns (uint256 std, uint256 floor) {
        uint256 zeros;
        for (uint256 i = 0; i < data.length; ++i) {
            if (data[i] == 0) zeros++;
        }
        uint256 nz = data.length - zeros;
        std = 16 * nz + 4 * zeros;
        floor = 10 * (4 * nz + zeros);
    }

    function test_honestP2ProofsVerify() public view {
        uint256 sumGas;
        uint256 sumLen;
        uint256 sumTx;
        for (uint256 i = 0; i < HONEST; ++i) {
            (bytes memory cd, uint256[] memory pv) = _load(i);
            assertEq(uint8(cd[0]), 8, "256 rows");
            // The call's data is built before the measurement, so the gas below is the verifier's
            // execution (and the call's own overhead, about 2.6 k), not this test's ABI encoding.
            bytes memory txData = abi.encodeCall(PoolStarkVerifierP2.verifyTransact, (cd, pv));
            address target = address(v);
            uint256 g = gasleft();
            (bool ok, bytes memory ret) = target.staticcall(txData);
            uint256 used = g - gasleft();
            assertTrue(ok && abi.decode(ret, (bool)), "an honest P2 proof verifies");
            (uint256 cdGas, uint256 floor) = _calldataGas(txData);
            // A transaction calling verifyTransact alone: 21,000 + calldata + execution.
            uint256 txGas = 21_000 + cdGas + used;
            if (txGas < 21_000 + floor) txGas = 21_000 + floor;
            console2.log(
                string.concat(
                    "P2 base ", vm.toString(i), ": proof ", vm.toString(cd.length), " B, tx calldata ",
                    vm.toString(txData.length), " B (", vm.toString(cdGas), " gas), verify gas ",
                    vm.toString(used), ", tx gas ", vm.toString(txGas)
                )
            );
            assertLt(txGas, 16_777_216, "under the EIP-7825 transaction gas cap");
            sumGas += used;
            sumLen += cd.length;
            sumTx += txGas;
        }
        console2.log("P2 mean: verify gas", sumGas / HONEST, "proof bytes", sumLen / HONEST);
        console2.log("P2 mean: tx gas (verifyTransact alone)", sumTx / HONEST);
    }

    function test_sizes() public {
        uint256 init = type(PoolStarkVerifierP2).creationCode.length;
        uint256 runtime = address(v).code.length;
        console2.log("PoolStarkVerifierP2 initcode", init, "runtime", runtime);
        // The constructor also deploys the constraint program's data contract(s).
        uint256 g = gasleft();
        new PoolStarkVerifierP2();
        console2.log("PoolStarkVerifierP2 deploy execution gas (with its data contracts)", g - gasleft());
        assertLe(init, 49_152, "EIP-3860 initcode limit");
        assertLe(runtime, 24_576, "EIP-170 code limit");
    }

    function _refused(bytes memory cd, uint256[] memory pv) internal view returns (bool refused, bytes4 sel) {
        (bool ok, bytes memory ret) = address(v).staticcall(abi.encodeCall(PoolStarkVerifierP2.verifyTransact, (cd, pv)));
        refused = !ok;
        if (ret.length >= 4) {
            assembly ("memory-safe") {
                sel := mload(add(ret, 0x20))
            }
        }
    }

    function _flipRefused(bytes memory cd0, uint256[] memory pv, uint256 off, uint256 bit, string memory what) internal view {
        bytes memory cd = bytes.concat(cd0);
        cd[off] = bytes1(uint8(cd[off]) ^ uint8(1 << bit));
        (bool refused, bytes4 sel) = _refused(cd, pv);
        console2.log(string.concat(what, " (byte ", vm.toString(off), "): ", refused ? "refused " : "ACCEPTED ", vm.toString(bytes32(sel))));
        assertTrue(refused, what);
    }

    /// One flipped bit in each part of the proof: header, out-of-domain values, FRI roots, the
    /// final value, the grinding witness, the rows, the multi-proofs, the FRI part's tail.
    function test_flippedBitsAreRefused() public view {
        (bytes memory cd, uint256[] memory pv) = _load(0);
        uint256 len = cd.length;
        _flipRefused(cd, pv, 0, 0, "degree byte");
        _flipRefused(cd, pv, 1, 3, "trace root");
        _flipRefused(cd, pv, 33, 7, "quotient root");
        _flipRefused(cd, pv, O_OOD + 3, 0, "OOD trace value at zeta");
        _flipRefused(cd, pv, O_OOD + 20 * 115 + 19, 1, "OOD trace value at zeta*g");
        _flipRefused(cd, pv, O_OOD + 20 * (393 + 115) + 2, 4, "OOD quotient chunk");
        _flipRefused(cd, pv, O_FRI - 1, 0, "OOD randomizer");
        _flipRefused(cd, pv, O_FRI + 5, 2, "FRI root 0");
        _flipRefused(cd, pv, O_FINAL - 1, 0, "FRI root 7");
        _flipRefused(cd, pv, O_FINAL + 3, 0, "final value");
        _flipRefused(cd, pv, O_POW + 3, 0, "grinding witness");
        _flipRefused(cd, pv, O_Q0 + 3, 0, "first trace row word");
        _flipRefused(cd, pv, O_Q0 + TRACE_ROW - 1, 0, "first trace row salt");
        _flipRefused(cd, pv, O_Q0 + TRACE_ROW + 3, 5, "first quotient row word");
        _flipRefused(cd, pv, len / 2, 0, "middle byte (multi-proofs)");
        _flipRefused(cd, pv, len - 40, 6, "FRI tail");
        _flipRefused(cd, pv, len - 1, 0, "last byte");
    }

    function test_publicValuesAreBound() public view {
        (bytes memory cd, uint256[] memory pv) = _load(0);
        for (uint256 i = 0; i < pv.length; i += 7) {
            uint256[] memory q = new uint256[](pv.length);
            for (uint256 j = 0; j < pv.length; ++j) {
                q[j] = pv[j];
            }
            q[i] = (q[i] + 1) % P;
            (bool refused,) = _refused(cd, q);
            assertTrue(refused, "a changed public value");
        }
        uint256[] memory shorter = new uint256[](pv.length - 1);
        (bool r2,) = _refused(cd, shorter);
        assertTrue(r2, "public values count");
        uint256[] memory big = new uint256[](pv.length);
        for (uint256 j = 0; j < pv.length; ++j) {
            big[j] = pv[j];
        }
        big[0] += P;
        (bool r3, bytes4 sel) = _refused(cd, big);
        assertTrue(r3 && sel == StarkVerifier5.NonCanonical.selector, "a non-canonical public value");
    }

    /// A degree-4 (PQ9 / PQ13 default) shape is refused: the degree byte pins 2^8 rows.
    function test_otherHeightRefused() public view {
        (bytes memory cd, uint256[] memory pv) = _load(0);
        cd[0] = bytes1(uint8(7));
        (bool refused, bytes4 sel) = _refused(cd, pv);
        assertTrue(refused && sel == StarkVerifier5.InvalidProofShape.selector);
    }

    /// Audit R-3 I-1 (the reviewer's `test_poc_E_verifyDoesNotPinHeight`, its exploit now failing):
    /// `verify` and `verifyAndLog` pin 2^8 rows too, so no entry point takes a shorter trace (whose
    /// blinding rows would fall short of zero knowledge). Every n in 1..7 is a shape error at once.
    function test_everyEntryPointPinsTheHeight() public {
        (bytes memory cd, uint256[] memory pv) = _load(0);
        for (uint256 n = 1; n < 8; ++n) {
            cd[0] = bytes1(uint8(n));
            (bool ok, bytes memory ret) = address(v).staticcall(abi.encodeCall(StarkVerifier5.verify, (cd, pv)));
            assertTrue(!ok && bytes4(ret) == StarkVerifier5.InvalidProofShape.selector, "verify pins n = 8");
            (ok, ret) = address(v).call(abi.encodeCall(StarkVerifier5.verifyAndLog, (cd, pv)));
            assertTrue(!ok && bytes4(ret) == StarkVerifier5.InvalidProofShape.selector, "verifyAndLog pins n = 8");
        }
        cd[0] = bytes1(uint8(8));
        assertTrue(v.verify(cd, pv), "the honest height still verifies through verify");
    }
}
