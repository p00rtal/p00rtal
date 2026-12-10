// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";

/// @title ZZecL2: p00rtal's zZEC on an L2 (Base, Arbitrum), minted only by the L2 registry
/// @notice SPEC-registry-r3-v0.1 §2.5. 8 decimals: one base unit is one zatoshi. It is created
/// by `mint` alone, callable by `minter` alone, the destination's `ZZecRegistryL2`, fixed
/// at deployment; that registry mints only a leaf under a root pushed by the L1 registry.
/// - no owner, no admin, no pause, no upgrade, no blocklist, no burn;
/// - no clean-balance tracking: no L1 zZEC moves here after `ZZEC`'s snapshot (I-R12);
/// - EIP-2612 permit with the domain ("zZEC", "1"), as `ZZEC`.
/// `ZZecRegistryL2` checks at deployment that it is this token's minter, so a mispredicted minter
/// leaves a token nobody can mint, never one somebody else can.
/// Not audited; local testing only.
contract ZZecL2 is ERC20Permit {
    /// @notice The one address that may mint: the L2 registry.
    address public immutable minter;

    error NotMinter();
    error ZeroMinter();

    constructor(address minter_) ERC20("zZEC", "zZEC") ERC20Permit("zZEC") {
        if (minter_ == address(0)) revert ZeroMinter();
        minter = minter_;
    }

    function decimals() public pure override returns (uint8) {
        return 8;
    }

    /// @notice Mint `amount` zatoshi to `to`. Only the L2 registry, for a leaf it opened.
    function mint(address to, uint256 amount) external {
        if (msg.sender != minter) revert NotMinter();
        _mint(to, amount);
    }
}
