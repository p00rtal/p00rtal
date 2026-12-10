// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @title BabyBear5
/// @notice Arithmetic in BabyBear (p = 2^31 - 2^27 + 1) and its degree-5 extension
/// F_p[x] / (x^5 - 2), the challenge field of `crates/p00r-stark` built with its `ext5` feature
/// (Plonky3's `BinomialExtensionField<BabyBear, 5>`; configuration P2 of
/// ROADMAP-post-quantum-v0.3 §4). Local testing, unaudited.
///
/// An extension element is packed in one word as it lies in calldata: five canonical 32-bit
/// coefficients, big-endian, coefficient 0 in bits 128..159
/// (`c0 << 128 | c1 << 96 | c2 << 64 | c3 << 32 | c4`). So `shr(96, calldataload(off))` reads one
/// (20 bytes), and `shl(96, e)` writes the 20 bytes the transcript observes. Every function takes
/// canonical inputs and returns canonical outputs.
library BabyBear5 {
    uint256 internal constant P = 2013265921;
    /// The extension's non-residue: x^5 = 2.
    uint256 internal constant W = 2;
    /// BabyBear's multiplicative generator (the coset shift of every LDE).
    uint256 internal constant GENERATOR = 31;
    /// The 2^27-th root of unity Plonky3 uses (`two_adic_generator(27)`); every smaller one is a
    /// square of it.
    uint256 internal constant G27 = 0x1a427a41;
    uint256 internal constant ONE = 1 << 128;
    uint256 internal constant M32 = 0xffffffff;
    /// Z = W^((p - 1) / 5), a primitive 5th root of unity (`dth_root` in `p3-baby-bear`): the
    /// Frobenius map x -> x^p sends x to Z x, so it scales coefficient i by Z^i.
    uint256 internal constant Z1 = 815036133;
    uint256 internal constant Z2 = 609564788;
    uint256 internal constant Z3 = 1956349769;
    uint256 internal constant Z4 = 645581151;

    error ZeroDivision();

    function c0(uint256 a) internal pure returns (uint256) {
        return a >> 128;
    }

    function fromBase(uint256 s) internal pure returns (uint256) {
        return s << 128;
    }

    /// True if every coefficient is below p (and nothing sits above bit 159).
    function isCanonical(uint256 a) internal pure returns (bool ok) {
        assembly ("memory-safe") {
            ok := and(
                and(and(lt(shr(128, a), P), lt(and(shr(96, a), M32), P)), and(lt(and(shr(64, a), M32), P), lt(and(shr(32, a), M32), P))),
                and(lt(and(a, M32), P), lt(shr(128, a), 0x100000000))
            )
        }
    }

    function add(uint256 a, uint256 b) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := or(
                or(
                    or(shl(128, addmod(shr(128, a), shr(128, b), P)), shl(96, addmod(and(shr(96, a), M32), and(shr(96, b), M32), P))),
                    or(shl(64, addmod(and(shr(64, a), M32), and(shr(64, b), M32), P)), shl(32, addmod(and(shr(32, a), M32), and(shr(32, b), M32), P)))
                ),
                addmod(and(a, M32), and(b, M32), P)
            )
        }
    }

    /// @dev a - b. Precondition (audit R-3 I-4): every coefficient of `b` is canonical (< p).
    /// `P - b_i` wraps mod 2^256 for b_i >= p, and 2^256 mod p != 0, so a non-canonical `b` gives a
    /// wrong result rather than a revert. Every caller in `StarkVerifier5` and the generated
    /// `fsub` passes canonical operands (opened values, final value and FRI siblings are checked
    /// by `isCanonical`; challenges, row sums and constants are reduced).
    function sub(uint256 a, uint256 b) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := or(
                or(
                    or(
                        shl(128, addmod(shr(128, a), sub(P, shr(128, b)), P)),
                        shl(96, addmod(and(shr(96, a), M32), sub(P, and(shr(96, b), M32)), P))
                    ),
                    or(
                        shl(64, addmod(and(shr(64, a), M32), sub(P, and(shr(64, b), M32)), P)),
                        shl(32, addmod(and(shr(32, a), M32), sub(P, and(shr(32, b), M32)), P))
                    )
                ),
                addmod(and(a, M32), sub(P, and(b, M32)), P)
            )
        }
    }

    /// The product in F_p[x]/(x^5 - 2): r_k = sum_{i + j = k} a_i b_j + 2 sum_{i + j = k + 5} a_i b_j.
    function mul(uint256 a, uint256 b) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            let a0 := shr(128, a)
            let a1 := and(shr(96, a), M32)
            let a2 := and(shr(64, a), M32)
            let a3 := and(shr(32, a), M32)
            let a4 := and(a, M32)
            let b0 := shr(128, b)
            let b1 := and(shr(96, b), M32)
            let b2 := and(shr(64, b), M32)
            let b3 := and(shr(32, b), M32)
            let b4 := and(b, M32)
            // Every product is below 2^62 and every sum below 2^66: no reduction until the end.
            r := shl(128, mod(add(mul(a0, b0), shl(1, add(add(mul(a1, b4), mul(a2, b3)), add(mul(a3, b2), mul(a4, b1))))), P))
            r := or(r, shl(96, mod(add(add(mul(a0, b1), mul(a1, b0)), shl(1, add(add(mul(a2, b4), mul(a3, b3)), mul(a4, b2)))), P)))
            r := or(r, shl(64, mod(add(add(add(mul(a0, b2), mul(a1, b1)), mul(a2, b0)), shl(1, add(mul(a3, b4), mul(a4, b3)))), P)))
            r := or(r, shl(32, mod(add(add(add(mul(a0, b3), mul(a1, b2)), add(mul(a2, b1), mul(a3, b0))), shl(1, mul(a4, b4))), P)))
            r := or(r, mod(add(add(add(mul(a0, b4), mul(a1, b3)), add(mul(a2, b2), mul(a3, b1))), mul(a4, b0)), P))
        }
    }

    function mulBase(uint256 a, uint256 s) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := or(
                or(
                    or(shl(128, mulmod(shr(128, a), s, P)), shl(96, mulmod(and(shr(96, a), M32), s, P))),
                    or(shl(64, mulmod(and(shr(64, a), M32), s, P)), shl(32, mulmod(and(shr(32, a), M32), s, P)))
                ),
                mulmod(and(a, M32), s, P)
            )
        }
    }

    /// a * x^e for e in 0..4 (the monomial basis element x^e), used to recombine quotient chunks.
    function mulMonomial(uint256 a, uint256 e) internal pure returns (uint256 r) {
        r = a;
        for (uint256 i = 0; i < e; ++i) {
            // (c0, c1, c2, c3, c4) * x = (W c4, c0, c1, c2, c3)
            r = (mulmodBase(r & M32, W) << 128) | (r >> 32);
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

    /// The Frobenius map applied k times (k in 1..4): coefficient i times Z^(i k).
    /// @dev Precondition (audit R-3 I-4): k in 1..4. Any other k is taken as 4 (no revert);
    /// `StarkVerifier5` calls it with k = 1 and 2 only.
    function frobenius(uint256 a, uint256 k) internal pure returns (uint256 r) {
        (uint256 z1, uint256 z2, uint256 z3, uint256 z4) = k == 1
            ? (Z1, Z2, Z3, Z4)
            : k == 2 ? (Z2, Z4, Z1, Z3) : k == 3 ? (Z3, Z1, Z4, Z2) : (Z4, Z3, Z2, Z1);
        assembly ("memory-safe") {
            r := or(
                or(
                    or(and(a, shl(128, M32)), shl(96, mulmod(and(shr(96, a), M32), z1, P))),
                    or(shl(64, mulmod(and(shr(64, a), M32), z2, P)), shl(32, mulmod(and(shr(32, a), M32), z3, P)))
                ),
                mulmod(and(a, M32), z4, P)
            )
        }
    }

    /// The inverse in F_p[x]/(x^5 - W), with the Frobenius maps phi^k (a -> a^(p^k)): the product
    /// c = phi(a) phi^2(a) phi^3(a) phi^4(a) is a^(r - 1) for r = (p^5 - 1) / (p - 1), so a c is
    /// the norm N(a), a base element, and a^-1 = c / N(a). c is phi(a) phi^2(a), then that times
    /// its own phi^2: two products. Reverts on 0.
    function inv(uint256 a) internal pure returns (uint256 r) {
        uint256 b = mul(frobenius(a, 1), frobenius(a, 2));
        uint256 c = mul(b, frobenius(b, 2));
        // N(a) = (a c)_0 = a0 c0 + W (a1 c4 + a2 c3 + a3 c2 + a4 c1)
        uint256 n;
        assembly ("memory-safe") {
            n := mod(
                add(
                    mul(shr(128, a), shr(128, c)),
                    shl(
                        1,
                        add(
                            add(mul(and(shr(96, a), M32), and(c, M32)), mul(and(shr(64, a), M32), and(shr(32, c), M32))),
                            add(mul(and(shr(32, a), M32), and(shr(64, c), M32)), mul(and(a, M32), and(shr(96, c), M32)))
                        )
                    )
                ),
                P
            )
        }
        r = mulBase(c, invBase(n));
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
