// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {C8TreeRef} from "./C8TreeRef.sol";

/// The differential check of C-8's tree: the Python reference's golden vectors
/// (`sim/fast/c8tree.py golden`) against the Solidity reference, and BurnMint's empty root.
contract C8TreeTest is Test {
    function _golden() internal view returns (bytes32 empty, bytes32[] memory tags, bytes32[] memory roots) {
        string memory j = vm.readFile("test/golden/c8-tree.json");
        empty = vm.parseJsonBytes32(j, ".emptyRoot");
        tags = vm.parseJsonBytes32Array(j, ".tags");
        roots = vm.parseJsonBytes32Array(j, ".roots");
    }

    function test_empty_root_is_burnmints() public view {
        (bytes32 empty,,) = _golden();
        assertEq(C8TreeRef.root(new uint256[](0)), empty, "Solidity reference != Python reference");
        // BurnMint.C8_EMPTY_ROOT (read from a deployment in `BurnMintBatch.t`).
        assertEq(empty, 0x5090117958d3d77d600950040afe124519c9ad34e1e2152e8e358e3ee5e3ccc8);
    }

    /// Every root of the golden sequence: one insertion at a time, edges and SHA-derived tags.
    function test_roots_match_the_python_reference() public view {
        (, bytes32[] memory tags, bytes32[] memory roots) = _golden();
        assertEq(tags.length, roots.length);
        assertGt(tags.length, 20);
        for (uint256 k; k < tags.length; ++k) {
            uint256[] memory prefix = new uint256[](k + 1);
            for (uint256 i; i <= k; ++i) {
                prefix[i] = uint256(tags[i]);
            }
            assertEq(C8TreeRef.root(prefix), roots[k], string.concat("root after insertion ", vm.toString(k)));
        }
    }

    /// The order of insertion changes the root (the batch order is part of the proof), not the set.
    function test_order_changes_the_root() public pure {
        uint256[] memory a = new uint256[](3);
        uint256[] memory b = new uint256[](3);
        (a[0], a[1], a[2]) = (3, 1, 2);
        (b[0], b[1], b[2]) = (1, 2, 3);
        assertTrue(C8TreeRef.root(a) != C8TreeRef.root(b));
    }
}
