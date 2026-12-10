// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @title KnownChains: the chain ids that deploys and test-only contracts classify (audit M-5).
/// @notice One list, shared by `Deploy.s.sol` and `PreBetaAttestedVerifier`. The mainnet list is
/// a denylist for test-only contracts, so it is broad: every public EVM mainnet with real value
/// we know of. The deploy script is closed besides: an id it doesn't know is refused unless it is
/// named as a private chain (`PRIVATE_CHAIN_ID`), and a known id can't be.
library KnownChains {
    /// Ethereum L1 (the first mainnet target).
    function isL1(uint256 id) internal pure returns (bool) {
        return id == 1;
    }

    /// Arbitrum One and Nova: windows >= 29 h (DESIGN-multichain §2).
    function isArbitrum(uint256 id) internal pure returns (bool) {
        return id == 42161 || id == 42170;
    }

    /// Base (windows >= 15 h). v0.11: no longer an OP Stack chain (Azul), so its own predicate; its
    /// forced-inclusion bound is re-read from Base's current docs before any deploy there.
    function isBase(uint256 id) internal pure returns (bool) {
        return id == 8453;
    }

    /// OP Mainnet, an OP Stack chain with a 12 h sequencing window (windows >= 15 h). It has no PoW budget
    /// row (`PowBudget`), so nothing that anchors value deploys there; the predicate is for windows only.
    function isOptimism(uint256 id) internal pure returns (bool) {
        return id == 10;
    }

    /// The mainnets a deploy has a window rule for. "Supported" means only that: it is where the
    /// mainnet rules apply, not the list of chains that deploy. OP Mainnet and Arbitrum Nova pass
    /// here and are then refused by the budget table (`PowBudget`: no row).
    function isSupportedMainnet(uint256 id) internal pure returns (bool) {
        return isL1(id) || isArbitrum(id) || isBase(id) || isOptimism(id);
    }

    /// Every public mainnet we know of, the supported ones included.
    function isKnownMainnet(uint256 id) internal pure returns (bool) {
        return isSupportedMainnet(id) || id == 25 || id == 56 || id == 100 || id == 130 || id == 137 || id == 146
            || id == 169 || id == 204 || id == 250 || id == 252 || id == 288 || id == 324 || id == 480 || id == 1088
            || id == 1101 || id == 1135 || id == 1284 || id == 1329 || id == 1868 || id == 2020 || id == 2741
            || id == 5000 || id == 7560 || id == 33139 || id == 34443 || id == 42220 || id == 43114 || id == 57073
            || id == 59144 || id == 60808 || id == 80094 || id == 81457 || id == 167000 || id == 534352 || id == 7777777
            || id == 1313161554;
    }

    /// The public testnets of the supported mainnets: Sepolia, Arbitrum Sepolia, Base Sepolia, OP
    /// Sepolia.
    function isPublicTestnet(uint256 id) internal pure returns (bool) {
        return id == 11155111 || id == 421614 || id == 84532 || id == 11155420;
    }

    /// Local dev chains (anvil, and the sim's second anvil).
    function isLocal(uint256 id) internal pure returns (bool) {
        return id == 31337 || id == 31338;
    }
}
