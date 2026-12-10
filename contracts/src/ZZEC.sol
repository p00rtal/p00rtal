// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";

/// @title ZZEC: canonical zZEC, minted only against proven burns of ZEC.
/// @notice 8 decimals: one base unit is one zatoshi. The only way to create zZEC is `mint`, and
/// its only caller is `minter`, the `BurnMint` contract, fixed at deployment. Nothing else:
/// - no owner, no admin, no pause, no upgrade, no blocklist;
/// - no burn: exits never burn zZEC (an LP buys it back for ZEC and resells it), so the supply
///   only ever rises, by exactly what `BurnMint` proves was burned (BLACKPAPER §5.7);
/// - minted only on Ethereum L1 (and its test and private chains). An L2 holds this token only
///   through its native bridge and never mints (DECISIONS, multichain B + D).
/// `BurnMint` checks at deployment that it is this token's minter, so a mispredicted minter
/// address leaves a token nobody can mint, never one somebody else can.
///
/// **v0.11: clean balances (the successor snapshot, item 7).** Once `BurnMint` takes its one
/// snapshot (`snapshot`, one per generation), every balance held at that moment is clean, and
/// zZEC minted later is not. Transfers move clean value first: `min(value, clean of the sender)`
/// goes to the receiver as clean. A successor generation migrates only clean zZEC
/// (`cleanBalanceOf`), so value minted after the snapshot (a forger's, say) can't be laundered
/// into the next generation by passing it around. Clean is kept in a side mapping, filled in
/// lazily on an account's first balance change after the snapshot, so OpenZeppelin's `ERC20`
/// core stays as audited; before the snapshot the only cost is one read of `epoch`.
///
/// **EIP-2612 permit (decided 2026-11-29; spec v0.11.1 item 107).** OpenZeppelin's `ERC20Permit`,
/// domain ("zZEC", "1"): an owner approves by an EIP-712 signature, so a relayer can pull zZEC for
/// a user with no ETH (an exit's approve, a relayed deposit). ECDSA only (`ECDSA.recover`): no
/// ERC-1271, so a contract can't permit. Nonces are per owner and sequential; a permit moves no
/// value, and the pull after it is an ordinary `transferFrom` (clean value first).
contract ZZEC is ERC20Permit {
    /// @notice The one address that may mint: the burn-mint contract.
    address public immutable minter;

    /// @notice 0 until the snapshot, then 1 (one snapshot per generation).
    uint32 public epoch;
    /// @notice `totalSupply()` at the snapshot: the clean total, forever (no burn path).
    uint256 public snapSupply;

    /// @dev An account's clean balance, valid while `epoch` equals the current one. An older
    /// record (never touched since the snapshot) reads as the whole balance.
    struct CleanRec {
        uint128 clean;
        uint32 epoch;
    }

    mapping(address => CleanRec) internal _clean;

    event Snapshot(uint32 epoch, uint256 supply);

    error NotMinter();
    error ZeroMinter();
    error AlreadySnapshot();

    constructor(address minter_) ERC20("zZEC", "zZEC") ERC20Permit("zZEC") {
        if (minter_ == address(0)) revert ZeroMinter();
        minter = minter_;
    }

    function decimals() public pure override returns (uint8) {
        return 8;
    }

    /// @notice Mint `amount` zatoshi of zZEC to `to`. Only the burn-mint contract, for a burn it
    /// accepted and queued (or, in a successor, for clean zZEC migrated from its predecessor).
    function mint(address to, uint256 amount) external {
        if (msg.sender != minter) revert NotMinter();
        _mint(to, amount);
    }

    /// @notice Open the clean-balance epoch (only the minter, once): every balance now is clean.
    function snapshot() external {
        if (msg.sender != minter) revert NotMinter();
        if (epoch != 0) revert AlreadySnapshot();
        epoch = 1;
        uint256 supply = totalSupply();
        snapSupply = supply;
        emit Snapshot(1, supply);
    }

    /// @notice The part of `a`'s balance that was held at the snapshot (all of it before one).
    function cleanBalanceOf(address a) public view returns (uint256) {
        uint32 e = epoch;
        if (e == 0) return balanceOf(a);
        CleanRec memory r = _clean[a];
        return r.epoch < e ? balanceOf(a) : r.clean;
    }

    /// @dev Clean-first transfers once an epoch is open; mints add no clean. Records are filled
    /// in before the balances move, so an untouched account's clean is its snapshot balance.
    /// A self-transfer takes and gives back the same clean amount.
    function _update(address from, address to, uint256 value) internal override {
        uint32 e = epoch;
        if (e != 0) {
            uint256 m;
            if (from != address(0)) {
                uint256 c = cleanBalanceOf(from);
                m = value < c ? value : c;
                // c <= balanceOf(from) <= totalSupply < 2^128 (zat).
                // forge-lint: disable-next-line(unsafe-typecast)
                _clean[from] = CleanRec(uint128(c - m), e);
            }
            if (to != address(0)) {
                // forge-lint: disable-next-line(unsafe-typecast)
                _clean[to] = CleanRec(uint128(cleanBalanceOf(to) + m), e);
            }
        }
        super._update(from, to, value);
    }
}
