// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {LocalOnly} from "../P00lMocks.sol";
import {P00lLibF} from "./P00lLibF.sol";

/// @title The OP portal's prove stage on the local-fast anvils (DESIGN-root-fronting-v0.1 §11)
/// @notice `MockOpPortalProven` is `MockOpPortal` with the withdrawal hash of the real portal
/// (`Hashing.hashWithdrawal`, value 0) and a **prove** step: a harness records
/// `provenWithdrawals[hash][prover] = (game, now)` against a `MockDisputeGame`, as the real portal's
/// `proveWithdrawalTransaction` does after checking the output root proof (not checked here: local
/// only). `finalize` runs the message as the real portal's finalization (the hub reads `l2Sender`),
/// with no wait and no proof. The game's type and status are set by the harness. Audit RF-03: the portal
/// reports `version()` 6.0.0 and its `anchorStateRegistry()` (a `MockAnchorStateRegistry` it deploys,
/// 3.7.0), the versions read on Sepolia for Base Sepolia's portal. Every constructor refuses a chain id
/// outside the local-fast profile. Local testing only.
contract MockOpPortalProven is LocalOnly {
    address internal constant DEFAULT_L2_SENDER = 0x000000000000000000000000000000000000dEaD;

    struct Proven {
        address game;
        uint64 timestamp;
    }

    address public l2Sender = DEFAULT_L2_SENDER;
    uint32 public immutable respectedGameType;
    address public immutable anchorStateRegistry;
    mapping(bytes32 => mapping(address => Proven)) internal _proven;
    mapping(bytes32 => bool) public finalized;

    event WithdrawalProven(bytes32 indexed withdrawalHash, address indexed prover, address game);
    event WithdrawalFinalized(bytes32 indexed withdrawalHash, bool success);

    error AlreadyFinalized();

    constructor(uint32 respectedGameType_) {
        respectedGameType = respectedGameType_;
        anchorStateRegistry = address(new MockAnchorStateRegistry(respectedGameType_));
    }

    function version() external pure virtual returns (string memory) {
        return "6.0.0";
    }

    function provenWithdrawals(bytes32 h, address prover) external view returns (address, uint64) {
        Proven memory p = _proven[h][prover];
        return (p.game, p.timestamp);
    }

    /// The harness's proof of a passed message against `game` (the caller is the prover).
    function prove(uint256 nonce, address sender, address target, uint256 gasLimit, bytes calldata data, address game)
        external
        returns (bytes32 h)
    {
        h = P00lLibF.opWithdrawalHash(nonce, sender, target, 0, gasLimit, data);
        _proven[h][msg.sender] = Proven(game, uint64(block.timestamp));
        emit WithdrawalProven(h, msg.sender, game);
    }

    /// The harness's finalization (no proof, no wait: local only). As the real portal, a failed call
    /// is finalized all the same and cannot be retried.
    function finalize(uint256 nonce, address sender, address target, uint256 gasLimit, bytes calldata data)
        external
        returns (bool success)
    {
        bytes32 h = P00lLibF.opWithdrawalHash(nonce, sender, target, 0, gasLimit, data);
        if (finalized[h]) revert AlreadyFinalized();
        finalized[h] = true;
        l2Sender = sender;
        (success,) = target.call{gas: gasLimit}(data);
        l2Sender = DEFAULT_L2_SENDER;
        emit WithdrawalFinalized(h, success);
    }
}

/// @notice The `AnchorStateRegistry` getters the hub reads (audit RF-03), as `AnchorStateRegistry` 3.7.0
/// defines them, over harness-set facts: `isGameProper` = not blacklisted, not retired (created after
/// `retirementTimestamp`), not paused (every mock game counts as registered); `isGameRespected` = of the
/// respected type (a mock game's type never changes, so "when created" is "now"). Local testing only.
contract MockAnchorStateRegistry is LocalOnly {
    uint32 public respectedGameType;
    uint64 public retirementTimestamp;
    bool public paused;
    mapping(address game => bool) public isGameBlacklisted;

    constructor(uint32 respectedGameType_) {
        respectedGameType = respectedGameType_;
    }

    function version() external pure virtual returns (string memory) {
        return "3.7.0";
    }

    function blacklist(address game) external {
        isGameBlacklisted[game] = true;
    }

    /// Games created at or before now become retired (`updateRetirementTimestamp`).
    function retire() external {
        retirementTimestamp = uint64(block.timestamp);
    }

    function setPaused(bool p) external {
        paused = p;
    }

    function isGameRetired(address game) public view returns (bool) {
        return MockDisputeGame(game).createdAt() <= retirementTimestamp;
    }

    function isGameProper(address game) external view returns (bool) {
        return !isGameBlacklisted[game] && !isGameRetired(game) && !paused;
    }

    function isGameRespected(address game) external view returns (bool) {
        return MockDisputeGame(game).gameType() == respectedGameType;
    }
}

/// @notice A dispute game's getters, set by the harness (0 IN_PROGRESS, 1 CHALLENGER_WINS,
/// 2 DEFENDER_WINS). Local testing only.
contract MockDisputeGame is LocalOnly {
    uint32 public gameType;
    uint8 public status;
    uint64 public immutable createdAt;

    constructor(uint32 gameType_) {
        gameType = gameType_;
        createdAt = uint64(block.timestamp);
    }

    function setStatus(uint8 s) external {
        status = s;
    }
}
