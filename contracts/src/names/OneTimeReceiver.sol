// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

/// @notice What a one-time receiver asks its factory while it is being created.
interface IOneTimeReceiverFactory {
    /// @return token The ERC-20 to move (0: ETH only).
    /// @return to Where the token and all ETH go.
    function pending() external view returns (address token, address to);
}

/// @title OneTimeReceiver: an ephemeral forwarder, alive for one transaction.
/// @notice LOCAL TESTING PROTOTYPE (docs/DESIGN-p00rnames-v0.2.md §6). Its address is
/// `CREATE2(factory, salt, keccak256(this creation code))`, so it is known before anything is
/// deployed and anyone can pay it like any 0x address. The factory creates it only inside `sweep`
/// or `recover`; the constructor moves the named token's whole balance and then all ETH (by
/// `selfdestruct`) to the factory's chosen destination. Created and destroyed in the same
/// transaction, the account is removed (EIP-6780), so between sweeps the address holds no code and
/// a plain 21,000-gas ETH transfer to it still works, and the same address can be swept again later.
/// No runtime code, no storage, no parameters: the creation code is the same for every receiver.
contract OneTimeReceiver {
    using SafeERC20 for IERC20;

    constructor() {
        (address token, address to) = IOneTimeReceiverFactory(msg.sender).pending();
        if (token != address(0)) {
            uint256 b = IERC20(token).balanceOf(address(this));
            if (b != 0) IERC20(token).safeTransfer(to, b);
        }
        // EIP-6780: created in this transaction, so the account is deleted at its end.
        selfdestruct(payable(to));
    }
}
