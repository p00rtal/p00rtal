// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {StarkVerifier} from "../../src/stark/StarkVerifier.sol";
import {BabyBear4 as F} from "../../src/stark/BabyBear4.sol";

/// Exposes the two gas-saving helpers (PQ13 savings A and B) with any input.
contract PackingHarness is StarkVerifier {
    constructor() StarkVerifier(1, 1, 1, 0, 0, 4, 1, 0, 8, false) {}

    function _evalConstraints(uint256, uint256, uint256[] calldata, uint256, uint256, uint256, uint256)
        internal
        pure
        override
        returns (uint256)
    {
        return 0;
    }

    /// `_dotRow` over the u32 row at `row` with powers `pows` laid out by `_storePacked`.
    function dotRow(uint256[] calldata pows, bytes calldata row) external pure returns (uint256 r) {
        uint256 n = pows.length;
        uint256 apows;
        assembly ("memory-safe") {
            apows := mload(0x40)
            mstore(0x40, add(apows, shl(6, n)))
        }
        for (uint256 k = 0; k < n; ++k) {
            _storePacked(apows, k, pows[k]);
        }
        uint256 off;
        assembly ("memory-safe") {
            off := row.offset
        }
        r = _dotRow(apows, 0, off, row.length / 4);
    }

    /// `_lazySum` over the 16-byte extension elements at `ys`; also returns the packed powers it
    /// stored, read back word by word.
    function lazySum(bytes calldata ys, uint256 pw, uint256 a)
        external
        pure
        returns (uint256 sum, uint256 next, uint256[] memory stored)
    {
        uint256 n = ys.length / 16;
        stored = new uint256[](2 * n);
        uint256 off;
        uint256 st;
        assembly ("memory-safe") {
            off := ys.offset
            st := add(stored, 0x20)
        }
        (sum, next) = _lazySum(off, n, pw, a, st);
    }
}

/// PQ13 savings A (packed powers in `_dotRow`) and B (lazy reduction in `_reducePrep`): the
/// results equal a term-by-term reduced reference at boundary values (0, 1, p - 1, p, values
/// near 2^31 and 2^32, the largest 32-bit word) and at the largest accumulations the bounds in
/// `StarkVerifier.sol` allow to be tested here. Local testing.
contract StarkVerifierPackingTest is Test {
    uint256 constant P = 2013265921;
    uint256 constant M32 = 0xffffffff;
    PackingHarness h;

    function setUp() public {
        h = new PackingHarness();
    }

    function _pack(uint256 a0, uint256 a1, uint256 a2, uint256 a3) internal pure returns (uint256) {
        return (a0 << 96) | (a1 << 64) | (a2 << 32) | a3;
    }

    /// The reference: each product reduced, each sum reduced.
    function _refDot(uint256[] memory pows, bytes memory row) internal pure returns (uint256 r) {
        for (uint256 k = 0; k < pows.length; ++k) {
            uint256 v = (uint256(uint8(row[4 * k])) << 24) | (uint256(uint8(row[4 * k + 1])) << 16)
                | (uint256(uint8(row[4 * k + 2])) << 8) | uint256(uint8(row[4 * k + 3]));
            r = F.add(r, F.mulBase(pows[k], v % P));
        }
    }

    function _refLazy(bytes memory ys, uint256 pw, uint256 a) internal pure returns (uint256 sum, uint256 next) {
        uint256 n = ys.length / 16;
        for (uint256 k = 0; k < n; ++k) {
            uint256 y;
            for (uint256 b = 0; b < 16; ++b) {
                y = (y << 8) | uint8(ys[16 * k + b]);
            }
            sum = F.add(sum, F.mul(pw, y));
            pw = F.mul(pw, a);
        }
        next = pw;
    }

    function _row(uint256 n, uint256 v) internal pure returns (bytes memory row) {
        row = new bytes(4 * n);
        for (uint256 k = 0; k < n; ++k) {
            for (uint256 b = 0; b < 4; ++b) {
                row[4 * k + b] = bytes1(uint8(v >> (8 * (3 - b))));
            }
        }
    }

    function _pows(uint256 n, uint256 e) internal pure returns (uint256[] memory pows) {
        pows = new uint256[](n);
        for (uint256 k = 0; k < n; ++k) {
            pows[k] = e;
        }
    }

    // ---- A: _dotRow --------------------------------------------------------------------------

    /// Every row value and power coefficient at a boundary, for counts that hit both loops
    /// (multiples of 8 and remainders).
    function test_dotRow_boundaries() public view {
        uint256[9] memory vals = [uint256(0), 1, P - 1, P, P + 1, 1 << 31, (1 << 32) - 2, M32, 0x7fffffff];
        uint256[5] memory coefs = [uint256(0), 1, P - 1, P - 2, 1 << 30];
        uint256[6] memory counts = [uint256(1), 7, 8, 9, 68, 393];
        for (uint256 i = 0; i < vals.length; ++i) {
            for (uint256 j = 0; j < coefs.length; ++j) {
                uint256 e = _pack(coefs[j], coefs[(j + 1) % 5], coefs[(j + 2) % 5], coefs[(j + 3) % 5]);
                for (uint256 c = 0; c < counts.length; ++c) {
                    uint256[] memory pows = _pows(counts[c], e);
                    bytes memory row = _row(counts[c], vals[i]);
                    assertEq(h.dotRow(pows, row), _refDot(pows, row));
                }
            }
        }
    }

    /// The largest accumulation per lane: every row value 2^32 - 1 (not canonical: the verifier
    /// does not check query rows), every power coefficient p - 1, 8,192 terms (20x the pool's
    /// 393). A lane's exact sum is 8192 (2^32 - 1)(p - 1) < 2^76, far below the 2^128 lane.
    function test_dotRow_maxAccumulation() public view {
        uint256 n = 8192;
        uint256 e = _pack(P - 1, P - 1, P - 1, P - 1);
        uint256[] memory pows = _pows(n, e);
        bytes memory row = _row(n, M32);
        uint256 r = h.dotRow(pows, row);
        assertEq(r, _refDot(pows, row));
        // closed form: n (2^32 - 1)(p - 1) mod p in every coefficient
        uint256 lane = mulmod(mulmod(n, M32, P), P - 1, P);
        assertEq(r, _pack(lane, lane, lane, lane));
        // and the bound in the comment: count * 2^63 < 2^128 for count < 2^65
        assertLt(n * (M32 * (P - 1)), uint256(1) << 128);
    }

    /// Distinct coefficients land in distinct lanes (a lane swap would pass the uniform tests).
    function test_dotRow_lanesDistinct() public view {
        uint256[] memory pows = new uint256[](9);
        for (uint256 k = 0; k < 9; ++k) {
            pows[k] = _pack(1 + k, 100 + k, 10_000 + k, P - 1 - k);
        }
        bytes memory row = _row(9, 3);
        assertEq(h.dotRow(pows, row), _refDot(pows, row));
    }

    function testFuzz_dotRow(uint256 seed, uint8 count) public view {
        uint256 n = uint256(count) + 1;
        uint256[] memory pows = new uint256[](n);
        bytes memory row = new bytes(4 * n);
        for (uint256 k = 0; k < n; ++k) {
            uint256 hsh = uint256(keccak256(abi.encode(seed, k)));
            pows[k] = _pack(hsh % P, (hsh >> 64) % P, (hsh >> 128) % P, (hsh >> 192) % P);
            uint256 v = uint32(hsh >> 32);
            for (uint256 b = 0; b < 4; ++b) {
                row[4 * k + b] = bytes1(uint8(v >> (8 * (3 - b))));
            }
        }
        assertEq(h.dotRow(pows, row), _refDot(pows, row));
    }

    // ---- B: _lazySum -------------------------------------------------------------------------

    function _ys(uint256 n, uint256 y) internal pure returns (bytes memory ys) {
        ys = new bytes(16 * n);
        for (uint256 k = 0; k < n; ++k) {
            for (uint256 b = 0; b < 16; ++b) {
                ys[16 * k + b] = bytes1(uint8(y >> (8 * (15 - b))));
            }
        }
    }

    function _checkLazy(bytes memory ys, uint256 pw, uint256 a) internal view {
        (uint256 s, uint256 nx, uint256[] memory st) = h.lazySum(ys, pw, a);
        (uint256 rs, uint256 rn) = _refLazy(ys, pw, a);
        assertEq(s, rs, "sum");
        assertEq(nx, rn, "next power");
        // the stored powers are pw * a^k in _storePacked's layout
        uint256 p = pw;
        for (uint256 k = 0; k < st.length / 2; ++k) {
            assertEq(st[2 * k], ((p >> 96) << 128) | ((p >> 32) & M32), "packed word 0");
            assertEq(st[2 * k + 1], (((p >> 64) & M32) << 128) | (p & M32), "packed word 1");
            p = F.mul(p, a);
        }
    }

    function test_lazySum_boundaries() public view {
        uint256[6] memory cs = [uint256(0), 1, P - 1, P - 2, 1 << 30, 11];
        uint256[3] memory counts = [uint256(1), 4, 68];
        for (uint256 i = 0; i < cs.length; ++i) {
            for (uint256 j = 0; j < cs.length; ++j) {
                uint256 y = _pack(cs[i], cs[j], cs[(i + j) % 6], cs[(i + 1) % 6]);
                uint256 pw = _pack(cs[j], cs[(j + 2) % 6], cs[i], cs[(j + 3) % 6]);
                uint256 a = _pack(cs[(i + 3) % 6], cs[j], 1, cs[(i + 4) % 6]);
                _checkLazy(_ys(counts[(i + j) % 3], y), pw, a);
            }
        }
    }

    /// The largest accumulation: pw = (p - 1)(1, 1, 1, 1) and a = 1, so every power stays
    /// p - 1 in every coefficient; every y coefficient 2^32 - 1 (above what `_commitPhase`
    /// admits: the bound does not rely on that check). 4,096 terms (4.8x the pool's 854).
    /// Lane u0's exact sum is 4096 * 34 (2^32 - 1)(p - 1) < 2^82, far below 2^256.
    function test_lazySum_maxAccumulation() public view {
        uint256 n = 4096;
        uint256 pw = _pack(P - 1, P - 1, P - 1, P - 1);
        bytes memory ys = _ys(n, _pack(M32, M32, M32, M32));
        (uint256 s, uint256 nx,) = h.lazySum(ys, pw, F.ONE);
        (uint256 rs, uint256 rn) = _refLazy(ys, pw, F.ONE);
        assertEq(s, rs);
        assertEq(nx, pw);
        assertEq(rn, pw);
        // closed form for u3 (4 products a term) and u0 (34)
        uint256 prod = mulmod(M32, P - 1, P);
        assertEq(s & M32, mulmod(mulmod(n, 4, P), prod, P));
        assertEq(s >> 96, mulmod(mulmod(n, 34, P), prod, P));
        // and the bound in the comment: one term < 34 * 2^63 < 2^69, 2^187 terms before 2^256
        assertLt(34 * M32 * (P - 1), uint256(1) << 69);
    }

    /// A canonical run at the pool's real count (854 terms) with a non-trivial alpha.
    function test_lazySum_poolCount() public view {
        uint256 a = _pack(123456789, 987654321, 55555, 7);
        bytes memory ys = new bytes(16 * 854);
        for (uint256 k = 0; k < 854; ++k) {
            uint256 hsh = uint256(keccak256(abi.encode(k)));
            uint256 y = _pack(hsh % P, (hsh >> 64) % P, (hsh >> 128) % P, (hsh >> 192) % P);
            for (uint256 b = 0; b < 16; ++b) {
                ys[16 * k + b] = bytes1(uint8(y >> (8 * (15 - b))));
            }
        }
        _checkLazy(ys, F.ONE, a);
    }

    function testFuzz_lazySum(uint256 seed, uint8 count) public view {
        uint256 n = uint256(count) % 40 + 1;
        bytes memory ys = new bytes(16 * n);
        for (uint256 k = 0; k < n; ++k) {
            uint256 hsh = uint256(keccak256(abi.encode(seed, k)));
            uint256 y = _pack(hsh % P, (hsh >> 64) % P, (hsh >> 128) % P, (hsh >> 192) % P);
            for (uint256 b = 0; b < 16; ++b) {
                ys[16 * k + b] = bytes1(uint8(y >> (8 * (15 - b))));
            }
        }
        uint256 x = uint256(keccak256(abi.encode(seed)));
        _checkLazy(ys, _pack(x % P, (x >> 64) % P, (x >> 128) % P, (x >> 192) % P), _pack((x >> 32) % P, 3, P - 1, (x >> 96) % P));
    }
}
