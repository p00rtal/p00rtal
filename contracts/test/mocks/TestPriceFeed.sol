// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title TestPriceFeed: a TEST FEED for local chains only (roadmap B5c, stage gate L-22)
/// @notice Not a price source. It has the read side of Chainlink's AggregatorV3Interface
/// (`decimals`, `description`, `version`, `latestRoundData`, `getRoundData`) so the swap desk
/// (`p00r-worker swap-desk`) reads it exactly as it reads the official feeds on the Base test
/// network, whose addresses stay configuration (DESIGN-house-quotes-v0.1.md §1). Its owner sets
/// any answer and any `updatedAt`, so the gate can show a fresh, a stale and a missing price.
/// Never deploy it where a price matters; its description says "TEST FEED".
contract TestPriceFeed {
    uint8 public immutable decimals;
    string public description;
    uint256 public constant version = 4;
    address public immutable owner;

    struct Round {
        int256 answer;
        uint256 startedAt;
        uint256 updatedAt;
    }

    uint80 public latestRound;
    mapping(uint80 => Round) internal rounds;

    error NotOwner();
    error NoRound();

    constructor(uint8 decimals_, string memory description_) {
        decimals = decimals_;
        description = string.concat("TEST FEED (no value): ", description_);
        owner = msg.sender;
    }

    /// @notice A new round with `answer` updated at `updatedAt` (any time, past or future).
    function push(int256 answer, uint256 updatedAt) external {
        if (msg.sender != owner) revert NotOwner();
        uint80 id = latestRound + 1;
        latestRound = id;
        rounds[id] = Round(answer, updatedAt, updatedAt);
    }

    /// @notice A round with `answer` updated now.
    function pushNow(int256 answer) external {
        if (msg.sender != owner) revert NotOwner();
        uint80 id = latestRound + 1;
        latestRound = id;
        rounds[id] = Round(answer, block.timestamp, block.timestamp);
    }

    function getRoundData(uint80 id) public view returns (uint80, int256, uint256, uint256, uint80) {
        if (id == 0 || id > latestRound) revert NoRound();
        Round memory r = rounds[id];
        return (id, r.answer, r.startedAt, r.updatedAt, id);
    }

    /// @notice Before any push: all zeros (as a feed with no round), which the desk refuses.
    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80) {
        if (latestRound == 0) return (0, 0, 0, 0, 0);
        return getRoundData(latestRound);
    }
}
