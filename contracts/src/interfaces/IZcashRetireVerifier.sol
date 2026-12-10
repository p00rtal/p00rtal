// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @notice v0.11 R2-09: the two provable faults that retire a light client and need a guest.
/// The light client's verifier may implement them; one that does not (every v0.11 verifier
/// until the header and inclusion guests exist) makes both triggers fail closed: a call that
/// reverts or returns false is no proof, so nothing retires.
interface IZcashRetireVerifier {
    /// FORK: a valid Zcash branch from the finalized `ancestorHash` at `ancestorHeight` to
    /// `forkHash` at `forkHeight`, with cumulative chain work `forkChainWork` (> `minChainWork`,
    /// the light client's tip), whose block at `excludedHeight` is not `excludedHash`, a
    /// finalized checkpoint above the ancestor. The light client then finalized a branch Zcash
    /// does not follow.
    struct ForkStatement {
        uint32 ancestorHeight;
        bytes32 ancestorHash;
        uint32 excludedHeight;
        bytes32 excludedHash;
        uint256 minChainWork;
        uint32 forkHeight;
        bytes32 forkHash;
        uint256 forkChainWork;
    }

    /// BURN_SPEND: a note paid to the burn address of `burnDomain` (receiver tree
    /// `burnRecvRoot`) was spent: its nullifier `nullifier` is in the block at `spendHeight`, on
    /// the chain of the finalized checkpoint at `anchorHeight` (`anchorBlockHash`). A burn
    /// address is unspendable by construction, so a spend shows the burns were not burns.
    struct BurnSpendStatement {
        bytes32 burnDomain;
        bytes32 burnRecvRoot;
        bytes32 nullifier;
        uint32 spendHeight;
        uint32 anchorHeight;
        bytes32 anchorBlockHash;
    }

    function verifyFork(ForkStatement calldata s, bytes calldata proof) external view returns (bool);

    function verifyBurnSpend(BurnSpendStatement calldata s, bytes calldata proof) external view returns (bool);
}

/// @notice The burn address a BURN_SPEND statement names (BurnMint's immutables).
interface IBurnAddress {
    function burnDomain() external view returns (bytes32);
    function burnRecvRoot() external view returns (bytes32);
    /// @notice The light-client tip at the mint's deployment: the lowest burn height it accepts.
    function startHeight() external view returns (uint32);
}
