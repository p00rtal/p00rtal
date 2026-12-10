// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IWorkRoot} from "./interfaces/IEntrySwitch.sol";

/// @title WorkRootPublisher: the publisher-only voter root (§7.4 option (a)).
/// @notice One fixed publisher posts each epoch's root of weighted identities, final at once.
/// Decided 2026-11-25 for every stage through the private-chain invite-only beta, where a bad
/// root can defer no real value: the worst it does is ratify a pause (downtime up to 14 days a
/// trigger, no funds lost) or withhold ratification (the pause lifts at W0, the default). The
/// dispute-window root (option (b)) replaces it before the public testnet. No admin beyond the
/// publisher, no upgrade.
contract WorkRootPublisher is IWorkRoot {
    struct Root {
        bytes32 root;
        uint256 totalWeight;
    }

    address public immutable publisher;
    uint64 public latestEpoch;
    mapping(uint64 => Root) internal _roots;

    event RootPublished(uint64 indexed epoch, bytes32 root, uint256 totalWeight);

    error NotPublisher();
    error BadRoot();
    error ZeroAddress();

    constructor(address publisher_) {
        if (publisher_ == address(0)) revert ZeroAddress();
        publisher = publisher_;
    }

    /// @notice Publish the root of `epoch`, after every earlier one. Final when posted.
    function publish(uint64 epoch, bytes32 root, uint256 totalWeight) external {
        if (msg.sender != publisher) revert NotPublisher();
        if (epoch <= latestEpoch || root == bytes32(0) || totalWeight == 0) revert BadRoot();
        latestEpoch = epoch;
        _roots[epoch] = Root(root, totalWeight);
        emit RootPublished(epoch, root, totalWeight);
    }

    function rootOf(uint64 epoch) external view returns (bytes32 root, uint256 totalWeight, bool final_) {
        Root storage r = _roots[epoch];
        return (r.root, r.totalWeight, r.root != bytes32(0));
    }
}
