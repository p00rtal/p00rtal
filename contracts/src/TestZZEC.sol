// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";

/// @title TestZZEC — UNBACKED testnet stand-in for zZEC.
/// @notice Not redeemable for anything. 8 decimals (1 unit = 1 zatoshi). No owner, no admin:
/// anyone may draw from the faucet once per day. Never deploy this as the real asset. It has the
/// real zZEC's EIP-2612 permit (spec v0.11.1 item 107), so relayed flows test the same way.
/// `TestZZECClosed` below is the same token with the faucet shut (the public demo, item 118).
contract TestZZEC is ERC20Permit {
    uint256 public constant FAUCET_AMOUNT = 10e8; // 10 tzZEC
    uint256 public constant FAUCET_COOLDOWN = 1 days;

    mapping(address => uint256) public lastFaucet;

    error FaucetCooldown(uint256 availableAt);
    error FaucetClosed();

    constructor() ERC20("Test zZEC (unbacked testnet)", "tzZEC") ERC20Permit("Test zZEC (unbacked testnet)") {}

    function decimals() public pure override returns (uint8) {
        return 8;
    }

    /// @notice Whether `faucet()` pays: true here, false in `TestZZECClosed`.
    function faucetOpen() public pure virtual returns (bool) {
        return true;
    }

    function faucet() external {
        if (!faucetOpen()) revert FaucetClosed();
        uint256 last = lastFaucet[msg.sender];
        if (last != 0 && block.timestamp < last + FAUCET_COOLDOWN) {
            revert FaucetCooldown(last + FAUCET_COOLDOWN);
        }
        lastFaucet[msg.sender] = block.timestamp;
        _mint(msg.sender, FAUCET_AMOUNT);
    }
}

/// @title TestZZECClosed — TestZZEC with no open faucet and a fixed supply.
/// @notice For the code-gated public demo (spec v0.11.1 item 118): a visitor's test zZEC comes only
/// from our faucet service, which gates it by an invite code, so nobody can drain the house float
/// by calling `faucet()` from fresh addresses. The whole supply is minted once, at construction,
/// to `holder` (the deployer, who funds the house workers, the faucet service and the pools).
/// Nothing can mint afterwards: no owner, no minter, no admin. Same name, symbol, decimals and
/// permit as TestZZEC; still unbacked and worth nothing.
contract TestZZECClosed is TestZZEC {
    error BadParams();

    constructor(address holder, uint256 supply) {
        if (holder == address(0) || supply == 0) revert BadParams();
        _mint(holder, supply);
    }

    function faucetOpen() public pure override returns (bool) {
        return false;
    }
}
