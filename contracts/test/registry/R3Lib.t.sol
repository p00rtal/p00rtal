// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {R3Lib} from "../../src/registry/R3Lib.sol";
import {R3Paths} from "./R3Base.sol";

/// The library's storage half, as the L1 registry uses it, with a setter for the full-depth edge.
contract R3TreeHarness {
    bytes32[24] internal branch;
    uint256 public count;

    function insert(bytes32 leaf) external {
        require(count < R3Lib.MAX_LEAVES, "full");
        R3Lib.insert(branch, count, leaf);
        count++;
    }

    function root() external view returns (bytes32) {
        return R3Lib.root(branch, count);
    }

    function force(bytes32[24] calldata b, uint256 c) external {
        branch = b;
        count = c;
    }

    function verify(bytes32 r, bytes32 leaf, uint256 i, bytes32[24] calldata p) external pure returns (bool) {
        return R3Lib.verify(r, leaf, i, p);
    }
}

/// Gate L-33 (spec R-01): R3Lib against the Python reference `sim/fast/r3tree.py`
/// (`contracts/test/golden/r3-tree.json`), and the edge cases of spec §5.1.
contract R3LibTest is Test {
    R3TreeHarness internal t;
    string internal j;
    bytes32[] internal leaves;

    function setUp() public {
        t = new R3TreeHarness();
        j = vm.readFile("test/golden/r3-tree.json");
    }

    function _leaf(uint256 i) internal pure returns (bytes32) {
        return keccak256(abi.encode(i));
    }

    function test_leafTag_and_emptyRoot_match_the_python_reference() public view {
        assertEq(R3Lib.LEAF_TAG, vm.parseJsonBytes32(j, ".leafTag"));
        assertEq(t.root(), vm.parseJsonBytes32(j, ".emptyRoot"));
    }

    /// R-01: 10,000 inserts, one at a time; the root at every checkpoint equals the reference's
    /// (every count 0..69, 2^k − 1, 2^k, 2^k + 1 up to 2^13 + 1, every 97th, and 10,000).
    function test_R01_roots_match_the_python_reference_over_10000_inserts() public {
        uint256 n = vm.parseJsonUint(j, ".n");
        assertEq(n, 10_000);
        uint256[] memory counts = vm.parseJsonUintArray(j, ".counts");
        bytes32[] memory roots = vm.parseJsonBytes32Array(j, ".roots");
        assertEq(counts.length, roots.length);
        uint256 c;
        assertEq(counts[0], 0);
        assertEq(t.root(), roots[0]);
        for (uint256 i; i < n; ++i) {
            t.insert(_leaf(i));
            if (c + 1 < counts.length && counts[c + 1] == i + 1) {
                ++c;
                assertEq(t.root(), roots[c], "root at checkpoint");
            }
        }
        assertEq(c + 1, counts.length, "every checkpoint seen");
        assertEq(t.root(), vm.parseJsonBytes32(j, ".finalRoot"));
    }

    /// R-01: the reference's paths of the final tree open under R3Lib.verify, only at their index,
    /// and equal the paths the tests' own level-by-level builder gives.
    function test_R01_paths_match_the_python_reference() public view {
        bytes32 finalRoot = vm.parseJsonBytes32(j, ".finalRoot");
        uint256[] memory idx = vm.parseJsonUintArray(j, ".pathIndices");
        // All 25 levels of the 10,000-leaf tree, built once.
        bytes32[][] memory lv = new bytes32[][](25);
        lv[0] = new bytes32[](10_000);
        for (uint256 i; i < 10_000; ++i) {
            lv[0][i] = _leaf(i);
        }
        bytes32 z;
        bytes32[25] memory zs;
        for (uint256 k; k < 24; ++k) {
            zs[k] = z;
            uint256 n = lv[k].length;
            lv[k + 1] = new bytes32[]((n + 1) / 2);
            for (uint256 i; i < lv[k + 1].length; ++i) {
                lv[k + 1][i] = R3Lib.node(lv[k][2 * i], 2 * i + 1 < n ? lv[k][2 * i + 1] : z);
            }
            z = R3Lib.node(z, z);
        }
        assertEq(lv[24][0], finalRoot, "the test's own builder agrees");
        for (uint256 k; k < idx.length; ++k) {
            bytes32[] memory pp = vm.parseJsonBytes32Array(j, string.concat(".paths[", vm.toString(k), "]"));
            bytes32[24] memory p;
            for (uint256 l; l < 24; ++l) {
                p[l] = pp[l];
                uint256 sib = (idx[k] >> l) ^ 1;
                assertEq(sib < lv[l].length ? lv[l][sib] : zs[l], p[l], "same path");
            }
            assertTrue(t.verify(finalRoot, _leaf(idx[k]), idx[k], p), "opens at its index");
            assertFalse(t.verify(finalRoot, _leaf(idx[k]), idx[k] ^ 1, p), "not at a neighbour's index");
            assertFalse(t.verify(finalRoot, _leaf(idx[k]), idx[k] + (1 << 23), p), "not at a far index");
        }
    }

    /// R-01: the leaf hash (double keccak of the ABI encoding with the tag) equals the reference's.
    function test_R01_leafHash_matches_the_python_reference() public view {
        uint256[] memory s = vm.parseJsonUintArray(j, ".leafSeq");
        uint256[] memory li = vm.parseJsonUintArray(j, ".leafIndex");
        uint256[] memory sc = vm.parseJsonUintArray(j, ".leafSrcChainId");
        address[] memory sr = vm.parseJsonAddressArray(j, ".leafSrcRegistry");
        uint256[] memory dc = vm.parseJsonUintArray(j, ".leafDestChainId");
        address[] memory dr = vm.parseJsonAddressArray(j, ".leafDestRegistry");
        address[] memory rc = vm.parseJsonAddressArray(j, ".leafRecipient");
        uint256[] memory am = vm.parseJsonUintArray(j, ".leafAmount");
        uint256[] memory fe = vm.parseJsonUintArray(j, ".leafRelayFee");
        bytes32[] memory hs = vm.parseJsonBytes32Array(j, ".leafHash");
        assertEq(hs.length, 8);
        for (uint256 k; k < hs.length; ++k) {
            R3Lib.Leaf memory l = R3Lib.Leaf(
                uint64(s[k]), uint64(li[k]), sc[k], sr[k], dc[k], dr[k], rc[k], uint64(am[k]), uint64(fe[k])
            );
            assertEq(R3Lib.leafHash(l), hs[k]);
        }
    }

    /// R-01: the alias offset, its edges and the wraparound at 2^160, against the reference.
    function test_R01_alias_matches_the_python_reference() public view {
        address[] memory a = vm.parseJsonAddressArray(j, ".aliasIn");
        address[] memory b = vm.parseJsonAddressArray(j, ".aliasOut");
        for (uint256 k; k < a.length; ++k) {
            assertEq(R3Lib.aliasOf(a[k]), b[k]);
        }
        assertEq(R3Lib.aliasOf(address(type(uint160).max)), address(uint160(0x1111000000000000000000000000000000001110)));
    }

    /// The full-depth edge (spec §5.1: 2^24 − 1 with a mocked count): a tree of equal leaves, whose
    /// branch is the complete-subtree hashes, gives the reference's recursive roots at 2^23 ± 1 and
    /// at 2^24 − 2 and 2^24 − 1.
    function test_R01_full_depth_edge_matches_the_python_reference() public {
        bytes32 lf = vm.parseJsonBytes32(j, ".fullLeaf");
        uint256[] memory counts = vm.parseJsonUintArray(j, ".uniformCounts");
        bytes32[] memory roots = vm.parseJsonBytes32Array(j, ".uniformRoots");
        bytes32[24] memory full; // full[k]: a complete height-k subtree of `lf`
        full[0] = lf;
        for (uint256 k = 1; k < 24; ++k) {
            full[k] = R3Lib.node(full[k - 1], full[k - 1]);
        }
        for (uint256 c; c < counts.length; ++c) {
            t.force(full, counts[c]);
            assertEq(t.root(), roots[c], "uniform root");
        }
        // From 2^24 − 2 leaves, the last insert completes the tree; then the capacity is reached.
        t.force(full, R3Lib.MAX_LEAVES - 1);
        t.insert(lf);
        assertEq(t.count(), R3Lib.MAX_LEAVES);
        assertEq(t.root(), roots[counts.length - 1]);
        vm.expectRevert(bytes("full"));
        t.insert(lf);
    }

    /// Small trees: 0, 1, 2, 3 leaves by hand.
    function test_small_trees_by_hand() public {
        bytes32 z = bytes32(0);
        bytes32[25] memory zs;
        for (uint256 k; k < 24; ++k) {
            zs[k + 1] = R3Lib.node(zs[k], zs[k]);
        }
        assertEq(t.root(), zs[24]);
        bytes32 a = _leaf(0);
        bytes32 b = _leaf(1);
        bytes32 c = _leaf(2);
        t.insert(a);
        bytes32 n = R3Lib.node(a, z);
        for (uint256 k = 1; k < 24; ++k) {
            n = R3Lib.node(n, zs[k]);
        }
        assertEq(t.root(), n);
        t.insert(b);
        t.insert(c);
        n = R3Lib.node(R3Lib.node(a, b), R3Lib.node(c, z));
        for (uint256 k = 2; k < 24; ++k) {
            n = R3Lib.node(n, zs[k]);
        }
        assertEq(t.root(), n);
    }

    /// A 64-byte internal node cannot pass as a leaf: the tree's level-1 node of leaves 0 and 1,
    /// presented with the remaining 23 siblings and any 24th, does not open at index 0.
    function test_internal_node_is_not_a_leaf() public {
        for (uint256 i; i < 4; ++i) {
            leaves.push(_leaf(i));
            t.insert(_leaf(i));
        }
        bytes32 r = t.root();
        bytes32[24] memory p = R3Paths.path(leaves, 4, 0);
        bytes32 inner = R3Lib.node(leaves[0], leaves[1]);
        bytes32[24] memory q;
        for (uint256 k; k < 23; ++k) {
            q[k] = p[k + 1];
        }
        for (uint256 i; i < 2; ++i) {
            assertFalse(t.verify(r, inner, i, q));
            assertFalse(t.verify(r, inner, i, p));
        }
        assertTrue(t.verify(r, leaves[0], 0, p));
        assertFalse(t.verify(r, leaves[0], R3Lib.MAX_LEAVES + 1, p), "index above capacity");
    }

    /// Fuzz: the incremental root equals the level-by-level root for random counts, and every
    /// leaf's path opens only at its own index; one flipped bit anywhere fails.
    function testFuzz_incremental_equals_rebuild_and_flips_fail(uint8 n8, uint256 seed, uint8 flipLevel, uint8 flipBit)
        public
    {
        uint256 n = bound(n8, 1, 80);
        for (uint256 i; i < n; ++i) {
            bytes32 l = keccak256(abi.encode(seed, i));
            leaves.push(l);
            t.insert(l);
        }
        bytes32 r = t.root();
        assertEq(r, R3Paths.rootOf(leaves, n));
        uint256 pick = seed % n;
        bytes32[24] memory p = R3Paths.path(leaves, n, pick);
        assertTrue(t.verify(r, leaves[pick], pick, p));
        p[flipLevel % 24] ^= bytes32(uint256(1) << (flipBit));
        assertFalse(t.verify(r, leaves[pick], pick, p), "BadProof on a flipped bit");
    }
}
