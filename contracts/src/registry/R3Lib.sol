// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @title R3Lib: the zZEC registry's leaf, positional Merkle tree, sender alias and transfer id
/// @notice SPEC-registry-r3-v0.1 §2.6. Shared by `ZZecRegistryL1` (insert, root) and
/// `ZZecRegistryL2` (verify, alias), and tested against `sim/fast/r3tree.py`.
/// - **Leaf:** `keccak256(bytes.concat(keccak256(abi.encode(LEAF_TAG, …))))`, a double hash (as the
///   `EntrySwitch` leaves), so no 64-byte internal node can pass as a leaf.
/// - **Tree:** depth 24, positional: node = `keccak256(left ‖ right)`, the side taken from the bits
///   of the leaf's index (never sorted pairs); an empty leaf is `bytes32(0)`, `z[k+1] = H(z[k], z[k])`.
///   A leaf opens only at its own index, and its index is inside the leaf.
/// - **Capacity:** `MAX_LEAVES = 2^24 − 1`, as the deposit contract's `2^depth − 1`: the incremental
///   branch of `DEPTH` slots cannot hold the root of a completely full tree (spec question 1 of
///   this build: the spec's `leafCount < 2^24` read as `leafCount < 2^24 − 1`).
/// Not audited; local testing only.
library R3Lib {
    uint256 internal constant DEPTH = 24;
    uint256 internal constant MAX_LEAVES = (1 << DEPTH) - 1;
    bytes32 internal constant LEAF_TAG = keccak256("p00rtal-r3-leaf-v1");
    /// The L1 → L2 sender offset both rollups apply to a contract's address (DESIGN-multichain §1.4).
    uint160 internal constant ALIAS_OFFSET = uint160(0x1111000000000000000000000000000000001111);

    /// One move, as recorded on L1 and opened on its destination.
    struct Leaf {
        uint64 seq;
        uint64 leafIndex;
        uint256 srcChainId;
        address srcRegistry;
        uint256 destChainId;
        address destRegistry;
        address recipient;
        uint64 amount;
        uint64 relayFee;
    }

    function leafHash(Leaf memory l) internal pure returns (bytes32) {
        return keccak256(
            bytes.concat(
                keccak256(
                    abi.encode(
                        LEAF_TAG,
                        l.seq,
                        l.leafIndex,
                        l.srcChainId,
                        l.srcRegistry,
                        l.destChainId,
                        l.destRegistry,
                        l.recipient,
                        l.amount,
                        l.relayFee
                    )
                )
            )
        );
    }

    function node(bytes32 left, bytes32 right) internal pure returns (bytes32 h) {
        assembly ("memory-safe") {
            mstore(0x00, left)
            mstore(0x20, right)
            h := keccak256(0x00, 0x40)
        }
    }

    /// Insert `leaf` at index `i` (the current count, `i < MAX_LEAVES`): write it, or the subtree
    /// it completes, at the first level whose bit of `i` is 0. Exactly one slot is written.
    function insert(bytes32[24] storage branch, uint256 i, bytes32 leaf) internal {
        bytes32 n = leaf;
        for (uint256 level; level < DEPTH; ++level) {
            if ((i >> level) & 1 == 0) {
                branch[level] = n;
                return;
            }
            n = node(branch[level], n);
        }
        // Unreachable for i < MAX_LEAVES: some bit below DEPTH is 0.
        revert();
    }

    /// The root of the first `count` leaves, from the branch and the zero hashes.
    function root(bytes32[24] storage branch, uint256 count) internal view returns (bytes32 n) {
        bytes32 z; // the empty subtree at this level
        for (uint256 level; level < DEPTH; ++level) {
            if ((count >> level) & 1 == 1) n = node(branch[level], n);
            else n = node(n, z);
            z = node(z, z);
        }
    }

    /// Whether `leaf` opens at index `i` under `root` with the 24 siblings of `path` (leaf level first).
    function verify(bytes32 root_, bytes32 leaf, uint256 i, bytes32[24] calldata path) internal pure returns (bool) {
        if (i > MAX_LEAVES) return false;
        bytes32 n = leaf;
        for (uint256 level; level < DEPTH; ++level) {
            if ((i >> level) & 1 == 1) n = node(path[level], n);
            else n = node(n, path[level]);
        }
        return n == root_;
    }

    /// The address an L1 contract `a` appears as on the L2 (wraps at 2^160).
    function aliasOf(address a) internal pure returns (address) {
        unchecked {
            return address(uint160(a) + ALIAS_OFFSET);
        }
    }

    /// The decision's (source chain, source registry, sequence).
    function transferId(uint256 srcChainId, address srcRegistry, uint64 seq) internal pure returns (bytes32) {
        return keccak256(abi.encode(srcChainId, srcRegistry, seq));
    }

    // ---------------------------------------------------------------- the route table (§2.3)

    uint256 internal constant ETHEREUM = 1;
    uint256 internal constant BASE = 8453;
    uint256 internal constant ARBITRUM = 42161;
    uint256 internal constant SEPOLIA = 11155111;
    uint256 internal constant BASE_SEPOLIA = 84532;
    uint256 internal constant ARBITRUM_SEPOLIA = 421614;
    /// The local-fast profile: its L1 anvil (A) and its two other anvils (C, B), as `sim/fast`.
    uint256 internal constant LOCAL_L1 = 31337;
    uint256 internal constant LOCAL_L2_A = 31338;
    uint256 internal constant LOCAL_L2_B = 3133731;

    /// Whether `l2` is one of the two destinations of the source `l1`.
    function isPair(uint256 l1, uint256 l2) internal pure returns (bool) {
        if (l1 == ETHEREUM) return l2 == BASE || l2 == ARBITRUM;
        if (l1 == SEPOLIA) return l2 == BASE_SEPOLIA || l2 == ARBITRUM_SEPOLIA;
        if (l1 == LOCAL_L1) return l2 == LOCAL_L2_A || l2 == LOCAL_L2_B;
        return false;
    }

    function isLocal(uint256 id) internal pure returns (bool) {
        return id == LOCAL_L1 || id == LOCAL_L2_A || id == LOCAL_L2_B;
    }

    function isOpStack(uint256 id) internal pure returns (bool) {
        return id == BASE || id == BASE_SEPOLIA;
    }

    function isArbitrum(uint256 id) internal pure returns (bool) {
        return id == ARBITRUM || id == ARBITRUM_SEPOLIA;
    }
}
