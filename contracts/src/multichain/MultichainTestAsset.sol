// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";
import {P00lLib} from "./P00lLib.sol";

/// @title MultichainTestAsset: a test asset that moves between the multichain p00ls (no value)
/// @notice DESIGN-multichain-p00ls-v0.1 §3.2 "Tokens", DECISIONS 2026-12-07 item 1 (test assets move
/// in step B; zZEC stays out). One contract per asset per chain, at the same address on the three
/// test chains: deployed by one fresh deployer key with the same nonce sequence on each chain
/// (CREATE), so the address does not depend on the constructor's arguments and `minter` can be
/// each chain's inbox, itself at one address on all three (audit R1-07: CREATE2 cannot do this,
/// the inbox's arguments differ per chain). The outboxes require these same addresses on the
/// public test chains (R1-03):
/// - a **fixed supply** minted once, at construction, on the asset's **home chain** (`homeChainId`,
///   the same on the three chains), to `holder` (the faucet); nothing at construction elsewhere.
///   The pilot's default runs Sepolia as a hub only, with no p00l and so no asset there (DESIGN,
///   "v0.1 amendment: Sepolia as hub only (2026-12-08)": a p00l's create exceeds Sepolia's
///   per-transaction gas cap): the home is Base Sepolia (the local OP-like spoke). With an L1 p00l
///   (`MCP_L1_POOL=1`, local only) the home is the hub chain, as in v0.1;
/// - **`mint` only by `minter`**, immutable: that chain's `P00lInbox`, which mints only a route's
///   burned delta (I-M2);
/// - **`burn`** by any holder of its own balance (the outbox burns each exit);
/// - EIP-2612 permit, as `TestAsset`.
/// So supply on the chains plus what is burned and not yet minted equals the fixed supply (I-M1),
/// whichever chain is home. Refuses every chain id but the test profiles' (never mainnet). The name
/// should say "(no value)". No owner, upgrade, pause, blocklist or fee on transfer. Not audited; local testing
/// and the public test chains only.
contract MultichainTestAsset is ERC20Permit {
    address public immutable minter;
    uint256 public immutable fixedSupply;
    /// @notice The one chain where `fixedSupply` was minted, at construction.
    uint256 public immutable homeChainId;
    uint8 private immutable _decimals;

    error WrongChain();
    error BadParams();
    error NotMinter();

    constructor(
        string memory name_,
        string memory symbol_,
        uint8 decimals_,
        address minter_,
        address holder,
        uint256 fixedSupply_,
        uint256 homeChainId_
    ) ERC20(name_, symbol_) ERC20Permit(name_) {
        uint256 id = block.chainid;
        if (!P00lLib.isTestChain(id)) revert WrongChain();
        // The home is a chain of this profile (this one or another): never a mainnet id, never a
        // chain of the other profile.
        if (homeChainId_ != id && !P00lLib.samePair(id, homeChainId_)) revert WrongChain();
        if (minter_ == address(0) || holder == address(0) || fixedSupply_ == 0 || decimals_ > 18) revert BadParams();
        if (bytes(symbol_).length == 0) revert BadParams();
        minter = minter_;
        fixedSupply = fixedSupply_;
        homeChainId = homeChainId_;
        _decimals = decimals_;
        if (id == homeChainId_) _mint(holder, fixedSupply_);
    }

    function decimals() public view override returns (uint8) {
        return _decimals;
    }

    /// @notice Only the inbox: a route's burned delta, to its p00l or its carriers.
    function mint(address to, uint256 amount) external {
        if (msg.sender != minter) revert NotMinter();
        _mint(to, amount);
    }

    /// @notice Burn `amount` of the caller's balance.
    function burn(uint256 amount) external {
        _burn(msg.sender, amount);
    }
}
