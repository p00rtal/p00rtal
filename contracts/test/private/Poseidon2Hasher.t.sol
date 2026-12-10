// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, console2} from "forge-std/Test.sol";
import {Poseidon2T3} from "./Poseidon2T3.sol";
import {Poseidon2T3Code} from "../../src/private/Poseidon2T3Code.sol";
import {Poseidon2T3CodeV01} from "./Poseidon2T3CodeV01.sol";

/// External entry points so a test can expect the library's revert.
contract HasherProbe {
    address public immutable v2 = Poseidon2T3Code.deploy();
    address public immutable v1 = Poseidon2T3CodeV01.deploy();

    function hash(uint256 a, uint256 b, uint256 tag) external view returns (uint256) {
        return Poseidon2T3Code.hash(v2, a, b, tag);
    }

    function hashV01(uint256 a, uint256 b, uint256 tag) external view returns (uint256) {
        return Poseidon2T3Code.hash(v1, a, b, tag);
    }

    /// Raw call with arbitrary calldata: (success, return data).
    function raw(address h, bytes calldata data) external view returns (bool ok, bytes memory ret) {
        (ok, ret) = h.staticcall(data);
    }
}

/// Correctness and safety of the pool's Poseidon2 bytecode hasher (v0.2), local testing:
/// - the generated vectors (`test/golden/poseidon2-t3-vectors.json`: 256 random, every pool tag,
///   all 343 triples of the edge values 0, 1, 2, (p-1)/2, 2^128, p-2, p-1), against v0.2, the
///   v0.1 bytecode and the solc-compiled Yul reference;
/// - fuzzed canonical inputs: v0.2 == Yul == v0.1;
/// - non-canonical inputs (any word >= p, in any slot) and calldata of the wrong length revert;
/// - the warm-call gas of v0.2 vs v0.1.
contract Poseidon2HasherTest is Test {
    uint256 internal constant R = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;
    HasherProbe internal probe;
    string internal json;

    function setUp() public {
        probe = new HasherProbe();
        json = vm.readFile("test/golden/poseidon2-t3-vectors.json");
    }

    function test_vectors_file() public view {
        assertEq(vm.parseJsonUint(json, ".p"), R, "the field");
        uint256[] memory a = vm.parseJsonUintArray(json, ".a");
        uint256[] memory b = vm.parseJsonUintArray(json, ".b");
        uint256[] memory t = vm.parseJsonUintArray(json, ".tag");
        uint256[] memory o = vm.parseJsonUintArray(json, ".out");
        uint256 n = vm.parseJsonUint(json, ".count");
        assertEq(n, 607);
        assertEq(a.length, n);
        assertEq(o.length, n);
        for (uint256 i; i < n; ++i) {
            assertEq(probe.hash(a[i], b[i], t[i]), o[i], "v0.2 bytecode");
            assertEq(probe.hashV01(a[i], b[i], t[i]), o[i], "v0.1 bytecode");
            assertEq(Poseidon2T3.hash(a[i], b[i], t[i]), o[i], "Yul reference");
        }
    }

    function test_noncanonical_words_revert_in_every_slot() public {
        uint256[] memory w = vm.parseJsonUintArray(json, ".must_revert_words");
        assertEq(w.length, 7);
        address h = probe.v2();
        for (uint256 i; i < w.length; ++i) {
            assertGe(w[i], R);
            for (uint256 slot; slot < 3; ++slot) {
                uint256[3] memory x = [uint256(1), 2, 3];
                x[slot] = w[i];
                (bool ok, bytes memory ret) = probe.raw(h, abi.encode(x[0], x[1], x[2]));
                assertFalse(ok, "raw call must fail");
                assertEq(ret.length, 0, "empty revert data");
                vm.expectRevert(Poseidon2T3Code.HashCallFailed.selector);
                probe.hash(x[0], x[1], x[2]);
            }
        }
        // p - 1 is canonical: accepted in every slot, and equal to the reference.
        assertEq(probe.hash(R - 1, R - 1, R - 1), Poseidon2T3.hash(R - 1, R - 1, R - 1));
    }

    function test_calldata_length_must_be_96() public view {
        address h = probe.v2();
        bytes memory ok96 = abi.encode(uint256(1), uint256(2), uint256(3));
        (bool ok,) = probe.raw(h, ok96);
        assertTrue(ok);
        uint256[7] memory lens = [uint256(0), 1, 32, 64, 95, 97, 128];
        for (uint256 i; i < lens.length; ++i) {
            bytes memory c = new bytes(lens[i]);
            for (uint256 j; j < c.length && j < 96; ++j) {
                c[j] = ok96[j];
            }
            (ok,) = probe.raw(h, c);
            assertFalse(ok, "wrong calldata length accepted");
        }
    }

    /// forge-config: default.fuzz.runs = 10000
    function testFuzz_canonical_v02_equals_yul_and_v01(uint256 a, uint256 b, uint256 tag) public view {
        a = bound(a, 0, R - 1);
        b = bound(b, 0, R - 1);
        tag = bound(tag, 0, R - 1);
        uint256 want = Poseidon2T3.hash(a, b, tag);
        assertEq(probe.hash(a, b, tag), want);
        assertEq(probe.hashV01(a, b, tag), want);
    }

    /// forge-config: default.fuzz.runs = 4096
    function testFuzz_noncanonical_reverts(uint256 a, uint256 b, uint256 tag, uint8 slot, uint256 bad) public {
        uint256[3] memory x = [bound(a, 0, R - 1), bound(b, 0, R - 1), bound(tag, 0, R - 1)];
        x[slot % 3] = bound(bad, R, type(uint256).max);
        vm.expectRevert(Poseidon2T3Code.HashCallFailed.selector);
        probe.hash(x[0], x[1], x[2]);
    }

    function test_gas_v02_vs_v01() public view {
        uint256 a = uint256(keccak256("a")) % R;
        uint256 b = uint256(keccak256("b")) % R;
        address h2 = probe.v2();
        address h1 = probe.v1();
        // Warm both accounts, then measure the call as the pool makes it (library wrapper, warm).
        Poseidon2T3Code.hash(h2, a, b, 1);
        Poseidon2T3Code.hash(h1, a, b, 1);
        uint256 g = gasleft();
        Poseidon2T3Code.hash(h2, a, b, 1);
        uint256 g2 = g - gasleft();
        g = gasleft();
        Poseidon2T3Code.hash(h1, a, b, 1);
        uint256 g1 = g - gasleft();
        console2.log("bytecode hasher, warm call incl. wrapper: v0.2", g2);
        console2.log("bytecode hasher, warm call incl. wrapper: v0.1", g1);
        console2.log("runtime bytes v0.2 / v0.1", h2.code.length, h1.code.length);
        assertLt(g2, g1);
    }
}
