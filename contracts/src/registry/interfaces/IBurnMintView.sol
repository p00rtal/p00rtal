// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @notice The `BurnMint` getters `MintDelivery` reads (DESIGN-l1-mirror §2.1). The structs copy
/// `BurnMint`'s field for field, so the ABI is the same; `MirrorAbi.t.sol` decodes a real
/// `BurnMint`'s return data into them to check it.
interface IBurnMintView {
    /// `BurnMint.Status`: None, Pending, Challenged, Proven, Queued, Minted (5), Slashed, Voided.
    struct Mint {
        address poster;
        uint64 postedAt;
        uint8 lane;
        uint8 status;
        address recipient;
        uint64 checkpointId;
        uint32 mintedBlock;
        address challenger;
        uint64 challengedAt;
        bool challengerCommitted;
        uint256 amount;
        uint256 nonce;
        bytes32 paymentTag;
        bytes32 dataHash;
        uint128 anchorEnd;
        uint128 dayEnd;
    }

    struct MintItem {
        address recipient;
        uint256 amount;
        uint256 nonce;
        uint64 checkpointId;
        bytes32 ironwoodRoot;
        uint16 leafIndex;
        bytes32 paymentTag;
    }

    /// `BurnMint.BatchStatus`: None, Queued, Minted (2).
    struct Batch {
        bytes32 itemsHash;
        uint112 anchorEnd;
        uint96 dayEnd;
        uint40 mintedBlock;
        uint8 status;
    }

    struct Snap {
        uint32 epoch;
        uint40 snapBlock;
        uint40 snapTime;
        uint64 lastMintId;
        uint64 lastBatchId;
    }

    function zZEC() external view returns (address);

    function getMint(uint256 id) external view returns (Mint memory);

    function getBatch(uint256 batchId) external view returns (Batch memory);

    function snapshotInfo() external view returns (Snap memory);

    function mintBinding(address recipient, uint256 amount, uint256 nonce) external view returns (bytes32);

    /// Audit R-2 F-1: what `MintDelivery` needs to move its credit (items finalized after the
    /// snapshot) to a successor generation, and to tell a credited batch item from a voided one.
    function successorCredit(address account) external view returns (uint256);

    function moveCredit(address to) external;

    function lightClient() external view returns (address);

    /// A successor generation's: the generation it migrates from.
    function predecessor() external view returns (address);
}

/// `ZcashLightClient.isAnchorUsable` (a retirement voids a batch's items above `lastGood`).
interface IAnchorUsable {
    function isAnchorUsable(uint64 id) external view returns (bool);
}
