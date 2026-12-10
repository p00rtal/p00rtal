// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @notice What `CheckpointRelay` reads from the L1 `ZcashLightClient` (the same selectors; checked
/// against the real contract in `MirrorAbi.t.sol`).
interface ILightClientSource {
    function depth() external view returns (uint32);

    function maxHeight() external view returns (uint32);

    function finalCheckpoint(uint64 id) external view returns (uint32 height, bytes32 blockHash, bytes32 ironwoodRoot);

    function anchorBlocks(uint64 id) external view returns (uint32);

    function isAnchorUsable(uint64 id) external view returns (bool);

    function retireKind() external view returns (uint8);

    function lastGood() external view returns (uint64 id, uint32 height);
}

/// @notice The three messages `CheckpointRelay` sends to a `CheckpointMirror` (DESIGN-l1-mirror §1.2).
interface ICheckpointMirror {
    /// `CheckpointMirror.Entry`, field for field (the retirement's `lastGood` checkpoint).
    struct Entry {
        uint32 height;
        uint32 anchorBlocks;
        uint64 finalizedAt;
        uint64 l1Time;
        bool set;
        bytes32 blockHash;
        bytes32 ironwoodRoot;
    }

    function receiveGenesis(address l1LightClient, uint32 depth, uint32 maxHeight) external;

    function receiveCheckpoint(
        uint64 id,
        uint32 height,
        bytes32 blockHash,
        bytes32 ironwoodRoot,
        uint32 anchorBlocks,
        uint64 l1Time,
        address beneficiary
    ) external;

    function receiveRetirement(
        uint8 kind,
        uint64 lastGoodId,
        uint32 lastGoodHeight,
        uint64 l1Time,
        Entry calldata lastGoodCheckpoint,
        address beneficiary
    ) external;
}
