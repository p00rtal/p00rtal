// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @title BabyBear4
/// @notice Arithmetic in BabyBear (p = 2^31 - 2^27 + 1) and its degree-4 extension
/// F_p[x] / (x^4 - 11), the field of `crates/p00r-stark` (Plonky3's `BinomialExtensionField<
/// BabyBear, 4>`). PQ9, local testing, unaudited.
///
/// An extension element is packed in one word as it lies in calldata: four canonical 32-bit
/// coefficients, big-endian, coefficient 0 in bits 96..127 (`c0 << 96 | c1 << 64 | c2 << 32 | c3`).
/// So `shr(128, calldataload(off))` reads one, and `shl(128, e)` writes the 16 bytes the transcript
/// observes. Every function takes canonical inputs and returns canonical outputs.
library BabyBear4 {
    uint256 internal constant P = 2013265921;
    /// The extension's non-residue: x^4 = 11.
    uint256 internal constant W = 11;
    /// BabyBear's multiplicative generator (the coset shift of every LDE).
    uint256 internal constant GENERATOR = 31;
    /// The 2^27-th root of unity Plonky3 uses (`two_adic_generator(27)`); every smaller one is a
    /// square of it.
    uint256 internal constant G27 = 0x1a427a41;
    uint256 internal constant ONE = 1 << 96;
    uint256 internal constant M32 = 0xffffffff;

    error ZeroDivision();

    function c0(uint256 a) internal pure returns (uint256) {
        return a >> 96;
    }

    function fromBase(uint256 s) internal pure returns (uint256) {
        return s << 96;
    }

    /// True if every coefficient is below p (and nothing sits above bit 127).
    function isCanonical(uint256 a) internal pure returns (bool ok) {
        assembly ("memory-safe") {
            ok := and(
                and(lt(shr(96, a), P), lt(and(shr(64, a), M32), P)),
                and(and(lt(and(shr(32, a), M32), P), lt(and(a, M32), P)), lt(shr(96, a), 0x100000000))
            )
        }
    }

    function add(uint256 a, uint256 b) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := or(
                or(shl(96, addmod(shr(96, a), shr(96, b), P)), shl(64, addmod(and(shr(64, a), M32), and(shr(64, b), M32), P))),
                or(shl(32, addmod(and(shr(32, a), M32), and(shr(32, b), M32), P)), addmod(and(a, M32), and(b, M32), P))
            )
        }
    }

    function sub(uint256 a, uint256 b) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := or(
                or(
                    shl(96, addmod(shr(96, a), sub(P, shr(96, b)), P)),
                    shl(64, addmod(and(shr(64, a), M32), sub(P, and(shr(64, b), M32)), P))
                ),
                or(
                    shl(32, addmod(and(shr(32, a), M32), sub(P, and(shr(32, b), M32)), P)),
                    addmod(and(a, M32), sub(P, and(b, M32)), P)
                )
            )
        }
    }

    function mul(uint256 a, uint256 b) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            let a0 := shr(96, a)
            let a1 := and(shr(64, a), M32)
            let a2 := and(shr(32, a), M32)
            let a3 := and(a, M32)
            let b0 := shr(96, b)
            let b1 := and(shr(64, b), M32)
            let b2 := and(shr(32, b), M32)
            let b3 := and(b, M32)
            // Every product is below 2^62 and every sum below 2^68: no reduction until the end.
            let r0 := mod(add(mul(a0, b0), mul(W, add(add(mul(a1, b3), mul(a2, b2)), mul(a3, b1)))), P)
            let r1 := mod(add(add(mul(a0, b1), mul(a1, b0)), mul(W, add(mul(a2, b3), mul(a3, b2)))), P)
            let r2 := mod(add(add(add(mul(a0, b2), mul(a1, b1)), mul(a2, b0)), mul(W, mul(a3, b3))), P)
            let r3 := mod(add(add(add(mul(a0, b3), mul(a1, b2)), mul(a2, b1)), mul(a3, b0)), P)
            r := or(or(shl(96, r0), shl(64, r1)), or(shl(32, r2), r3))
        }
    }

    function mulBase(uint256 a, uint256 s) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := or(
                or(shl(96, mulmod(shr(96, a), s, P)), shl(64, mulmod(and(shr(64, a), M32), s, P))),
                or(shl(32, mulmod(and(shr(32, a), M32), s, P)), mulmod(and(a, M32), s, P))
            )
        }
    }

    /// a * x^e for e in 0..3 (the monomial basis element x^e), used to recombine quotient chunks.
    function mulMonomial(uint256 a, uint256 e) internal pure returns (uint256 r) {
        r = a;
        for (uint256 i = 0; i < e; ++i) {
            // (c0, c1, c2, c3) * x = (W c3, c0, c1, c2)
            r = (mulmodBase(r & M32, W) << 96) | (r >> 32);
        }
    }

    function mulmodBase(uint256 a, uint256 b) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := mulmod(a, b, P)
        }
    }

    /// a^(p-2) mod p; reverts on 0.
    function invBase(uint256 a) internal pure returns (uint256 r) {
        if (a % P == 0) revert ZeroDivision();
        assembly ("memory-safe") {
            // p - 2 = 0x77ffffff, square-and-multiply from the top bit.
            let e := 0x77ffffff
            r := 1
            for { let i := 31 } gt(i, 0) { i := sub(i, 1) } {
                r := mulmod(r, r, P)
                if and(shr(sub(i, 1), e), 1) { r := mulmod(r, a, P) }
            }
        }
    }

    /// The inverse in F_p[x]/(x^4 - W). With y = x^2: a = A + x B, A = a0 + a2 y, B = a1 + a3 y;
    /// a (A - x B) = A^2 - y B^2 = n0 + n1 y, whose inverse is (n0 - n1 y) / (n0^2 - W n1^2).
    function inv(uint256 a) internal pure returns (uint256 r) {
        uint256 a0 = a >> 96;
        uint256 a1 = (a >> 64) & M32;
        uint256 a2 = (a >> 32) & M32;
        uint256 a3 = a & M32;
        uint256 n0;
        uint256 n1;
        assembly ("memory-safe") {
            // n0 = a0^2 + W a2^2 - 2 W a1 a3
            n0 := addmod(addmod(mulmod(a0, a0, P), mulmod(W, mulmod(a2, a2, P), P), P), sub(P, mulmod(mul(2, W), mulmod(a1, a3, P), P)), P)
            // n1 = 2 a0 a2 - a1^2 - W a3^2
            n1 := addmod(mulmod(2, mulmod(a0, a2, P), P), sub(P, addmod(mulmod(a1, a1, P), mulmod(W, mulmod(a3, a3, P), P), P)), P)
        }
        uint256 d = addmod(mulmod(n0, n0, P), P - mulmod(W, mulmod(n1, n1, P), P), P);
        uint256 dInv = invBase(d);
        uint256 m0 = mulmod(n0, dInv, P);
        uint256 m1 = mulmod(P - n1, dInv, P) % P;
        assembly ("memory-safe") {
            // (a0 + a2 y - x (a1 + a3 y)) (m0 + m1 y)
            let r0 := addmod(mulmod(a0, m0, P), mulmod(W, mulmod(a2, m1, P), P), P)
            let r2 := addmod(mulmod(a0, m1, P), mulmod(a2, m0, P), P)
            let r1 := mod(sub(P, addmod(mulmod(a1, m0, P), mulmod(W, mulmod(a3, m1, P), P), P)), P)
            let r3 := mod(sub(P, addmod(mulmod(a1, m1, P), mulmod(a3, m0, P), P)), P)
            r := or(or(shl(96, r0), shl(64, r1)), or(shl(32, r2), r3))
        }
    }

    /// a^(2^k) by k squarings.
    function pow2k(uint256 a, uint256 k) internal pure returns (uint256 r) {
        r = a;
        for (uint256 i = 0; i < k; ++i) {
            r = mul(r, r);
        }
    }

    /// Plonky3's `two_adic_generator(bits)`: G27 squared 27 - bits times.
    function twoAdicGenerator(uint256 bits) internal pure returns (uint256 g) {
        g = G27;
        for (uint256 i = bits; i < 27; ++i) {
            g = mulmod(g, g, P);
        }
    }
}
