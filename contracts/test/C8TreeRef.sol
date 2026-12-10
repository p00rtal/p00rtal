// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// A Solidity reference of the C-8 tag set (SPEC-contracts-v0.11 §2.4.3), in memory, for small sets:
/// the indexed Merkle tree of `sim/fast/c8tree.py` (depth 32, SHA-256 of 64 bytes, leaf
/// (value, nextValue), sentinel (0, 2^256 - 1) at leaf 0). Test-only: the contract keeps one slot.
library C8TreeRef {
    uint256 internal constant DEPTH = 32;
    uint256 internal constant MAXV = type(uint256).max;

    function h(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(a, b));
    }

    /// The root after inserting `tags` in order into the empty set (reverts on a member or 0).
    function root(uint256[] memory tags) internal pure returns (bytes32) {
        uint256 n = tags.length + 1;
        uint256[] memory v = new uint256[](n); // leaf i's value: the sentinel, then the tags
        for (uint256 i = 1; i < n; ++i) {
            uint256 t = tags[i - 1];
            require(t != 0 && t != MAXV, "C8TreeRef: no low leaf");
            for (uint256 j; j < i; ++j) {
                require(v[j] != t, "C8TreeRef: a member");
            }
            v[i] = t;
        }
        bytes32[] memory level = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            uint256 next = MAXV; // the smallest member above v[i]
            for (uint256 j; j < n; ++j) {
                if (v[j] > v[i] && v[j] < next) next = v[j];
            }
            level[i] = h(bytes32(v[i]), bytes32(next));
        }
        bytes32 zero; // the empty subtree at this level
        for (uint256 d; d < DEPTH; ++d) {
            uint256 m = (n + 1) / 2;
            bytes32[] memory up = new bytes32[](m);
            for (uint256 i; i < m; ++i) {
                bytes32 l = level[2 * i];
                bytes32 r = 2 * i + 1 < n ? level[2 * i + 1] : zero;
                up[i] = h(l, r);
            }
            level = up;
            n = m;
            zero = h(zero, zero);
        }
        return level[0];
    }
}
