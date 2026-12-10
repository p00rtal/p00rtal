// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {KnownChains} from "./lib/KnownChains.sol";

/// @notice What the gated contracts read (roadmap B19, stage gate P-03).
interface IWorkerGate {
    function isWorker(address key) external view returns (bool);
}

/// @title WorkerGate: the demo's closed list of worker keys (roadmap B19, stage gate P-03).
/// @notice DECISIONS 2026-11-30 ("nobody outside joins as a worker"): on the code-gated demo only
/// the house's keys reserve fills (`P00rtalEscrow`, every reserve path), post checkpoints
/// (`ZcashLightClient.postCheckpoint`, successors included) and take relayer turns
/// (`RelayerRotation.join`). The list is the deploy's `HOUSE_KEYS` and `ADVERSARY_KEYS` (the
/// drill keys post false checkpoints, so they are admitted; DECISIONS 2026-11-30, F16), fixed
/// here at construction: no owner, no admin, no way to add or remove a key. A later stage opens
/// the gate by deploying without one (stage gate I-08), never by changing this contract.
/// Challenges, claims, finalizes, withdrawals, cancels and the private pools stay open to anyone.
/// Refused on every known mainnet id (`KnownChains.isKnownMainnet`), as `Deploy.s.sol` refuses
/// `HOUSE_KEYS` there. Not audited; local testing only.
contract WorkerGate is IWorkerGate {
    /// @notice True for each key of the list.
    mapping(address => bool) public isWorker;
    /// @notice How many keys the list holds.
    uint256 public immutable count;

    event WorkerKey(address indexed key);

    error BadParams();
    error MainnetChain();

    /// @param keys the house's worker keys and the drill keys: none zero, no repeats, at least one.
    constructor(address[] memory keys) {
        if (KnownChains.isKnownMainnet(block.chainid)) revert MainnetChain();
        if (keys.length == 0) revert BadParams();
        for (uint256 i; i < keys.length; ++i) {
            address k = keys[i];
            if (k == address(0) || isWorker[k]) revert BadParams();
            isWorker[k] = true;
            emit WorkerKey(k);
        }
        count = keys.length;
    }
}
