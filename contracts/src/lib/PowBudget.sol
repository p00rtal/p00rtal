// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {KnownChains} from "./KnownChains.sol";

/// @title PowBudget: the per-chain PoW slices κ, asserted by chain id (v0.11, spec §2.0 and §4.1).
/// @notice Every queue that settles value against the light client's proof of work takes a slice κ of the Zcash
/// subsidy: a fork forged from height h can anchor at most κ × (S(tip + depth) - S(h)) + maxFill through it.
/// Across all queues Σκ ≤ `TOTAL_BPS` (decided 2026-11-25: 0.6 of the subsidy, under the miners' 80% with a
/// margin). The split is M3, the planned mainnet setting (DECISIONS 2026-11-25; spec v0.11.1 items 25 and 41): the
/// L1 row's queue is two slices, the L1 escrow 3,624 and BurnMint 501 (sized to the 90-ZEC top daily mint cap);
/// Base 1,500; Arbitrum One 375. Σ = 6,000. (The decided split before M3: 2,838 / 1,112 / 1,640 / 410.)
///
/// The constructors call it, so a wrong κ can't deploy on a public chain even from a hand-written script:
/// - a chain with a row (the three mainnets and their public testnets) takes exactly its row;
/// - any other known mainnet or public testnet has no row and is refused (OP Mainnet, Arbitrum Nova, OP
///   Sepolia, ...);
/// - local (anvil) and private chain ids take any slice up to `TOTAL_BPS`; the deploy harness assigns them the
///   mainnet roles (`POW_ROLE`) and checks the sum across its chains.
library PowBudget {
    uint256 internal constant TOTAL_BPS = 6_000;

    /// A known public chain with no budget row: nothing may anchor value there.
    error NoBudgetRow();
    /// κ differs from the chain's row, or exceeds the total on a local or private chain.
    error WrongSlice();

    /// @notice The row of `chainId`: the escrow's and the mint's slice, and whether it has one.
    function row(uint256 chainId) internal pure returns (uint16 escrowBps, uint16 mintBps, bool known) {
        if (chainId == 1 || chainId == 11155111) return (3_624, 501, true);
        if (chainId == 8453 || chainId == 84532) return (1_500, 0, true);
        if (chainId == 42161 || chainId == 421614) return (375, 0, true);
        return (0, 0, false);
    }

    /// @notice True on a chain id that is neither a known mainnet nor a public testnet (anvil or private).
    function isLocalOrPrivate(uint256 chainId) internal pure returns (bool) {
        return !KnownChains.isKnownMainnet(chainId) && !KnownChains.isPublicTestnet(chainId);
    }

    /// @notice Both slices of a deploy on `chainId` (the deploy script: escrow and mint together).
    function requireRow(uint256 chainId, uint256 escrowBps, uint256 mintBps) internal pure {
        (uint16 e, uint16 m, bool known) = row(chainId);
        if (known) {
            if (escrowBps != e || mintBps != m) revert WrongSlice();
        } else if (!isLocalOrPrivate(chainId)) {
            revert NoBudgetRow();
        } else if (escrowBps + mintBps > TOTAL_BPS) {
            revert WrongSlice();
        }
    }

    /// @notice The escrow's slice (its constructor). 0 (no anchor queue) only off the public chains.
    function requireEscrow(uint256 chainId, uint256 escrowBps) internal pure {
        (uint16 e,, bool known) = row(chainId);
        if (known) {
            if (escrowBps != e) revert WrongSlice();
        } else if (!isLocalOrPrivate(chainId)) {
            revert NoBudgetRow();
        } else if (escrowBps > TOTAL_BPS) {
            revert WrongSlice();
        }
    }

    /// @notice The mint's slice (its constructor): only a row with a mint slice, or a local or private chain.
    function requireMint(uint256 chainId, uint256 mintBps) internal pure {
        (, uint16 m, bool known) = row(chainId);
        if (known) {
            if (m == 0 || mintBps != m) revert WrongSlice();
        } else if (!isLocalOrPrivate(chainId)) {
            revert NoBudgetRow();
        } else if (mintBps > TOTAL_BPS) {
            revert WrongSlice();
        }
    }
}
