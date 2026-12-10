// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC4626} from "@openzeppelin/contracts/interfaces/IERC4626.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {IP00lAction} from "./IP00lAction.sol";

/// @title Erc4626Action: supply to, or redeem from, any ERC-4626 vault.
/// @notice LOCAL TESTING PROTOTYPE (docs/RESEARCH-p00ls-composability-aave-v0.1.md §5). For Aave v3
/// the vault is a static (non-rebasing) aToken wrapper, an ERC-4626 whose share price grows with
/// the reserve's liquidity index; a raw aToken rebases and does not fit a p00l note (§3.2).
/// `data = abi.encode(vault, supply)`:
/// - `supply = true`: `tokenIn` is the vault's asset; `deposit(amountIn)` mints shares
///   (`tokenOut` = the vault) to the router.
/// - `supply = false`: `tokenIn` is the vault's share; `redeem(amountIn)` pays the asset
///   (`tokenOut`) to the router.
/// No owner, no storage; leaves no allowance behind.
contract Erc4626Action is IP00lAction {
    using SafeERC20 for IERC20;

    error WrongTokens();

    function act(address tokenIn, address tokenOut, uint256 amountIn, bytes calldata data) external {
        (address vault, bool supply) = abi.decode(data, (address, bool));
        address asset = IERC4626(vault).asset();
        if (supply) {
            if (tokenIn != asset || tokenOut != vault) revert WrongTokens();
            IERC20(tokenIn).forceApprove(vault, amountIn);
            IERC4626(vault).deposit(amountIn, msg.sender);
            IERC20(tokenIn).forceApprove(vault, 0);
        } else {
            if (tokenIn != vault || tokenOut != asset) revert WrongTokens();
            IERC4626(vault).redeem(amountIn, msg.sender, address(this));
        }
    }
}
