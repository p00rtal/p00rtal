// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @title EscrowRows: the escrow's per-chain rows for the v0.11 step 5 parameters.
/// @notice Checked by the escrow constructor, the same way as κ (`PowBudget`): exact on the public
/// chains, any value on local and private chain ids.
library EscrowRows {
    /// @notice A15's row: the L1 fee cap is on with the tip allowance A = 0.2 gwei on Ethereum and
    /// 1 gwei on Sepolia, and off on Base, Arbitrum and their testnets.
    function feeCap(uint256 id, bool on, uint256 tip) internal pure returns (bool) {
        if (id == 1) return on && tip == 200_000_000;
        if (id == 11_155_111) return on && tip == 1_000_000_000;
        if (_rollup(id)) return !on;
        return !on || tip > 0;
    }

    /// @notice R6's row (§2.3.12): every public chain runs a rotation (`on`), with STEP 105 s on
    /// Ethereum and Sepolia, 75 s on the rollups, and no ramp anywhere (B0 10,000: the L1 ramp was
    /// dropped with A15). A local or private chain may run none, or any.
    function rotation(uint256 id, bool on, uint256 step, uint256 b0) internal pure returns (bool) {
        if (id == 1 || id == 11_155_111) return on && step == 105 && b0 == 10_000;
        if (_rollup(id)) return on && step == 75 && b0 == 10_000;
        return true;
    }

    function _rollup(uint256 id) private pure returns (bool) {
        return id == 8453 || id == 84_532 || id == 42_161 || id == 421_614;
    }
}
