// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";

/// @title TestAsset — a mock asset for the public demo (pUSD, pBTC, pETH). It has no value.
/// @notice One contract, deployed once per asset with its own name, symbol and decimals (spec
/// v0.11.1 item 119). The name says "(no value)" so every wallet and explorer shows it.
/// - **Minting:** only `minter`, set at construction and never changed: the faucet service's key.
///   At most `mintCap` base units a call (spec v0.11.1 item 121), also immutable. It turns a units
///   slip into a revert (1,000 pUSD written for 18 decimals is 10^12 times too much); it does not
///   bound a key that mints in a loop. No owner beyond that, no upgrade, no pause, no blocklist,
///   no fee on transfer, no burn hook.
/// - **EIP-2612 permit**, as TestZZEC and ZZEC have, so a web client can be gasless later.
/// - **Never enters the escrow:** the escrow moves only the zZEC fixed at its construction
///   (`P00rtalEscrowBase.zZEC`, immutable); it has no token parameter anywhere.
/// Test networks only: `script/DeployTestAssets.s.sol` refuses mainnet ids.
contract TestAsset is ERC20Permit {
    address public immutable minter;
    /// @notice The most one `mint` call may create, in this token's base units.
    uint256 public immutable mintCap;
    uint8 private immutable _decimals;

    error NotMinter();
    error BadParams();
    error MintCapExceeded();

    constructor(string memory name_, string memory symbol_, uint8 decimals_, address minter_, uint256 mintCap_)
        ERC20(name_, symbol_)
        ERC20Permit(name_)
    {
        if (minter_ == address(0) || decimals_ > 18 || bytes(symbol_).length == 0 || mintCap_ == 0) {
            revert BadParams();
        }
        minter = minter_;
        mintCap = mintCap_;
        _decimals = decimals_;
    }

    function decimals() public view override returns (uint8) {
        return _decimals;
    }

    /// @notice Mint `amount` base units to `to`, at most `mintCap`. Only the minter (the faucet's key).
    function mint(address to, uint256 amount) external {
        if (msg.sender != minter) revert NotMinter();
        if (amount > mintCap) revert MintCapExceeded();
        _mint(to, amount);
    }
}
