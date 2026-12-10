// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {PrivatePool} from "../../src/private/PrivatePool.sol";
import {IPoolVerifier} from "../../src/private/IPoolVerifier.sol";

/// @notice TEST ONLY: exposes the pool's tree internals (reference checks and the gas-vs-size sweep).
contract PoolTreeHarness is PrivatePool {
    constructor(IPoolVerifier v, IERC20[] memory t, uint256[] memory dc, uint256[] memory pc)
        PrivatePool(v, t, dc, pc)
    {}

    function insertLeaf(uint256 leaf) external returns (uint256 root) {
        uint256 n = size;
        _insert(leaf, n);
        uint256 seq = _pushRoot(n + 1);
        root = roots[seq % ROOT_HISTORY];
    }

    function insertPairLeaves(uint256 a, uint256 b) external returns (uint256 root) {
        uint256 n = size;
        _insertPair(a, b, n);
        uint256 seq = _pushRoot(n + 2);
        root = roots[seq % ROOT_HISTORY];
    }

    /// @dev Bench only: pretend the tree has `n` leaves, with every frontier slot and ring slot
    /// nonzero (steady state: no zero-to-nonzero writes). Values are arbitrary field elements.
    function benchSetSize(uint64 n) external {
        for (uint256 l; l <= DEPTH; ++l) {
            sideNodes[l] = l + 1;
        }
        for (uint256 i; i < ROOT_HISTORY; ++i) {
            roots[i] = i + 1;
        }
        size = n;
        rootSeq = 1000;
    }
}
