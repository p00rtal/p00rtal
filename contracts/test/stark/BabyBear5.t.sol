// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, console2} from "forge-std/Test.sol";
import {BabyBear5 as F} from "../../src/stark/BabyBear5.sol";

/// `BabyBear5` (F_p[x] / (x^5 - 2), configuration P2) against known answers from Plonky3's
/// `BinomialExtensionField<BabyBear, 5>`, written by
///   cd crates/p00r-pool-stark && cargo run --offline --release --features params-p2 --bin poolgen -- \
///       ext5-vectors ../../contracts/test/fixtures/stark/babybear5/vectors.bin
/// Per vector 12 words: a, b, s, k, e, a + b, a - b, a b, a s, 1/a, a^(2^k), a x^e (special values
/// first: 0, 1, x, x^4, all coefficients p - 1, then 120 random pairs).
contract BabyBear5Test is Test {
    uint256 constant P = 2013265921;

    function _w(bytes memory b, uint256 i) internal pure returns (uint256 x) {
        assembly ("memory-safe") {
            x := mload(add(add(b, 0x20), mul(i, 0x20)))
        }
    }

    function test_knownAnswersFromRust() public view {
        bytes memory v = vm.readFileBinary("test/fixtures/stark/babybear5/vectors.bin");
        uint256 n = v.length / (12 * 32);
        assertEq(v.length, n * 12 * 32, "whole vectors");
        assertGt(n, 100, "vectors");
        for (uint256 i = 0; i < n; ++i) {
            uint256 o = 12 * i;
            uint256 a = _w(v, o);
            uint256 b = _w(v, o + 1);
            uint256 s = _w(v, o + 2);
            uint256 k = _w(v, o + 3);
            uint256 e = _w(v, o + 4);
            assertTrue(F.isCanonical(a) && F.isCanonical(b), "canonical inputs");
            assertEq(F.add(a, b), _w(v, o + 5), "add");
            assertEq(F.sub(a, b), _w(v, o + 6), "sub");
            assertEq(F.mul(a, b), _w(v, o + 7), "mul");
            assertEq(F.mul(b, a), _w(v, o + 7), "mul commutes");
            assertEq(F.mulBase(a, s), _w(v, o + 8), "mulBase");
            assertEq(F.inv(a), _w(v, o + 9), "inv");
            assertEq(F.mul(a, F.inv(a)), F.ONE, "a / a");
            assertEq(F.pow2k(a, k), _w(v, o + 10), "pow2k");
            assertEq(F.mulMonomial(a, e), _w(v, o + 11), "mulMonomial");
        }
    }

    function test_inverseOfZeroReverts() public {
        vm.expectRevert(F.ZeroDivision.selector);
        this.invExt(0);
    }

    function invExt(uint256 a) external pure returns (uint256) {
        return F.inv(a);
    }

    function test_canonicalBounds() public pure {
        assertTrue(F.isCanonical((P - 1) << 128 | (P - 1)));
        assertFalse(F.isCanonical(P << 128));
        assertFalse(F.isCanonical(P << 96));
        assertFalse(F.isCanonical(P << 64));
        assertFalse(F.isCanonical(P << 32));
        assertFalse(F.isCanonical(P));
        assertFalse(F.isCanonical(1 << 160), "nothing above bit 159");
    }

    /// Frobenius: phi^5 = id and phi(a b) = phi(a) phi(b).
    function testFuzz_frobenius(uint256 a, uint256 b) public pure {
        a = _canon(a);
        b = _canon(b);
        uint256 x = a;
        for (uint256 k = 0; k < 5; ++k) {
            x = F.frobenius(x, 1);
        }
        assertEq(x, a, "phi^5");
        assertEq(F.frobenius(F.mul(a, b), 1), F.mul(F.frobenius(a, 1), F.frobenius(b, 1)), "phi is a ring map");
        assertEq(F.frobenius(a, 3), F.frobenius(F.frobenius(a, 1), 2), "phi^3");
        assertEq(F.frobenius(a, 4), F.frobenius(F.frobenius(a, 2), 2), "phi^4");
    }

    function testFuzz_inverse(uint256 a) public pure {
        a = _canon(a);
        vm.assume(a != 0);
        assertEq(F.mul(a, F.inv(a)), F.ONE);
    }

    function _canon(uint256 a) internal pure returns (uint256 r) {
        for (uint256 i = 0; i < 5; ++i) {
            r |= (((a >> (32 * i)) & 0xffffffff) % P) << (32 * i);
        }
    }

    function test_gas() public view {
        uint256 a = (11 << 128) | (22 << 96) | (33 << 64) | (44 << 32) | 55;
        uint256 b = (P - 1) << 128 | (P - 2);
        uint256 g = gasleft();
        uint256 r = F.mul(a, b);
        uint256 gm = g - gasleft();
        g = gasleft();
        r = F.inv(r);
        uint256 gi = g - gasleft();
        console2.log("BabyBear5 mul gas", gm, "inv gas", gi);
    }
}
