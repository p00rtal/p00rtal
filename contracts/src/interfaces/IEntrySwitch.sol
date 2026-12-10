// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @notice v0.11 items 8 and 9: what the entry-checking contracts read from the chain's
/// `EntrySwitch`. Scopes are bits of a mask: CHAIN 1, MINT 2, ZCASH 4.
interface IEntrySwitch {
    /// True unless a scope in `mask` is paused now.
    function isOpen(uint8 mask) external view returns (bool);

    /// Cumulative paused seconds, summed over the scopes in `mask`. Non-decreasing.
    function pauseClock(uint8 mask) external view returns (uint256);
}

/// @notice The mint side of a MINT trigger: the snapshot, in the trigger's transaction.
interface ISwitchMint {
    function onSwitchTrigger() external;
}

/// @notice The weighted-voter root a ratification counts against (§7.4). In v0.11 a
/// publisher-only registry (`WorkRootPublisher`) through the private-chain invite-only beta.
interface IWorkRoot {
    function latestEpoch() external view returns (uint64);

    /// `root` of `keccak256(bytes.concat(keccak256(abi.encode(identity, weight))))` leaves, the
    /// sum of their weights, and whether the root can no longer change.
    function rootOf(uint64 epoch) external view returns (bytes32 root, uint256 totalWeight, bool final_);
}
