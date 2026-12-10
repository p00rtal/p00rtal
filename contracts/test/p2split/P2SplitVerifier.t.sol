// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, console2} from "forge-std/Test.sol";
import {PoolStarkVerifierP2} from "../../src/stark/PoolStarkVerifierP2.sol";
import {StarkVerifier5} from "../../src/stark/StarkVerifier5.sol";

/// The split verifier (`verifyPart1`, `verifyPart2`) on the 14 base proofs of the P2 corpus (6
/// honest, 8 prover-built v + p) cut by `split_calldata_zk` (base-K.p1, base-K.p2 from `verdiff
/// split`): every one verifies in two parts; the gas of each part against the one-transaction
/// verification of the same proof; and a state changed in any word, with its hash recomputed
/// (a caller that did not bind the hash), is refused by part 2 itself.
contract P2SplitVerifierTest is Test {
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

    function _load(uint256 i) internal view returns (bytes memory cd, bytes memory p1, bytes memory p2, uint256[] memory pv) {
        string memory f = string.concat(DIR, "base-", vm.toString(i));
        cd = vm.readFileBinary(string.concat(f, ".bin"));
        p1 = vm.readFileBinary(string.concat(f, ".p1"));
        p2 = vm.readFileBinary(string.concat(f, ".p2"));
        pv = _pv(vm.readFileBinary(string.concat(f, ".pv")));
    }

    function _call(bytes memory data) internal view returns (bool ok, bytes memory ret, uint256 used) {
        address target = address(v);
        uint256 g = gasleft();
        (ok, ret) = target.staticcall(data);
        used = g - gasleft();
    }

    function test_basesVerifyInTwoParts() public view {
        uint256[3] memory sum;
        for (uint256 i = 0; i < BASES; ++i) {
            (bytes memory cd, bytes memory p1, bytes memory p2, uint256[] memory pv) = _load(i);
            (bool ok, bytes memory ret, uint256 g0) = _call(abi.encodeCall(PoolStarkVerifierP2.verifyTransact, (cd, pv)));
            assertTrue(ok, "one transaction");
            uint256 g1;
            (ok, ret, g1) = _call(abi.encodeCall(StarkVerifier5.verifyPart1, (p1, pv)));
            assertTrue(ok, "part 1");
            bytes memory state = abi.decode(ret, (bytes));
            assertEq(state.length, 32 * (10 + 2 * 8), "26 words");
            uint256 g2;
            (ok, ret, g2) = _call(abi.encodeCall(StarkVerifier5.verifyPart2, (keccak256(state), state, p2, pv)));
            assertTrue(ok, "part 2");
            console2.log(string.concat(
                "base ", vm.toString(i), ": calldata ", vm.toString(cd.length), " B -> parts ", vm.toString(p1.length), " + ",
                vm.toString(p2.length), " B; verify gas one tx ", vm.toString(g0), ", part 1 ", vm.toString(g1), ", part 2 ",
                vm.toString(g2)
            ));
            sum[0] += g0;
            sum[1] += g1;
            sum[2] += g2;
        }
        console2.log("mean verify gas: one tx, part 1, part 2", sum[0] / BASES, sum[1] / BASES, sum[2] / BASES);
        console2.log("mean split overhead (part 1 + part 2 - one tx)", (sum[1] + sum[2] - sum[0]) / BASES);
    }

    /// Part 2 refuses a state not bound to the hash it is given, and a state changed in any of its
    /// 26 words even with a matching hash (so the binding is the caller's, and every word counts).
    function test_part2RefusesAnyChangedState() public view {
        (,, bytes memory p2, uint256[] memory pv) = _load(0);
        (, bytes memory p1,,) = _load(0);
        bytes memory state = v.verifyPart1(p1, pv);
        (bool ok,,) = _call(abi.encodeCall(StarkVerifier5.verifyPart2, (bytes32(0), state, p2, pv)));
        assertFalse(ok, "a hash that is not the state's");
        for (uint256 w = 0; w < state.length / 32; ++w) {
            for (uint256 bit = 0; bit < 2; ++bit) {
                bytes memory s2 = bytes.concat(state);
                // bit 0 of the word, then a bit inside a field element's top coefficient
                if (bit == 0) s2[32 * w + 31] ^= 0x01;
                else s2[32 * w + 15] ^= 0x01;
                (ok,,) = _call(abi.encodeCall(StarkVerifier5.verifyPart2, (keccak256(s2), s2, p2, pv)));
                assertFalse(ok, string.concat("state word ", vm.toString(w), " changed"));
            }
        }
        // Truncated and extended states; another public value.
        bytes memory s3 = new bytes(state.length - 32);
        for (uint256 k = 0; k < s3.length; ++k) s3[k] = state[k];
        (ok,,) = _call(abi.encodeCall(StarkVerifier5.verifyPart2, (keccak256(s3), s3, p2, pv)));
        assertFalse(ok, "short state");
        bytes memory s4 = bytes.concat(state, bytes32(0));
        (ok,,) = _call(abi.encodeCall(StarkVerifier5.verifyPart2, (keccak256(s4), s4, p2, pv)));
        assertFalse(ok, "long state");
        pv[7] = (pv[7] + 1) % 2013265921;
        (ok,,) = _call(abi.encodeCall(StarkVerifier5.verifyPart2, (keccak256(state), state, p2, pv)));
        assertFalse(ok, "other public values");
    }

    /// The state is a function of the proof and its public values only: part 1 run twice gives the
    /// same bytes, and two proofs of one corpus differ in their seed (the key's first half).
    function test_stateIsDeterministic() public view {
        (, bytes memory p1, , uint256[] memory pv) = _load(0);
        bytes memory a = v.verifyPart1(p1, pv);
        bytes memory b = v.verifyPart1(p1, pv);
        assertEq(keccak256(a), keccak256(b));
        (, bytes memory q1, , uint256[] memory qv) = _load(1);
        bytes memory c = v.verifyPart1(q1, qv);
        assertTrue(bytes32(a) != bytes32(c));
    }
}
