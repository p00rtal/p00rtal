// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {BurnMint} from "./BurnMint.sol";
import {ZcashLightClient} from "./ZcashLightClient.sol";

/// @title BurnMintTally
/// @notice v0.11 items 10 and 11 (SPEC-contracts-v0.11 §2.4.5): once the light client has retired,
/// the honest share of what one BurnMint generation minted before its snapshot. A record counts
/// once, as honest if its anchor is at or below the client's `lastGood`, else forged. A successor
/// mints `x × honestRate / 1e18` for `x` clean zZEC migrated (`BurnMint.migrate`).
/// @dev Kept apart from the mint for size (EIP-170). It holds no funds and no role: it reads the
/// mint's records and the client's `lastGood`, and every call is permissionless. One per mint,
/// created by its constructor (`BurnMint.tally`).
contract BurnMintTally {
    uint256 internal constant RATE_ONE = 1e18;

    BurnMint public immutable mint;
    ZcashLightClient public immutable lightClient;

    /// @notice zZEC minted before the snapshot, tallied so far.
    uint256 public honestMinted;
    uint256 public forgedMinted;
    /// @dev One bit per tallied claim or batch id, 256 to a slot (one cold write per 256 ids).
    mapping(uint256 => uint256) internal _mintBits;
    mapping(uint256 => uint256) internal _batchBits;

    event Tallied(uint256 honestMinted, uint256 forgedMinted);

    error NotRetired();
    error NoSnapshot();
    error TallyIncomplete();
    error BadItems();

    /// @dev Created by the mint's constructor (no call back into it here: it has no code yet).
    constructor(BurnMint mint_, ZcashLightClient lightClient_) {
        mint = mint_;
        lightClient = lightClient_;
    }

    /// @notice Tally claims minted before the snapshot. Bounded by the caller.
    function tallyHonest(uint256[] calldata ids) external {
        (uint32 good, uint256 sb) = _gate();
        (uint256 hon, uint256 forg) = (honestMinted, forgedMinted);
        for (uint256 i; i < ids.length; ++i) {
            uint256 id = ids[i];
            uint256 bit = 1 << (id & 255);
            uint256 w = _mintBits[id >> 8];
            if (w & bit != 0) continue;
            BurnMint.Mint memory m = mint.getMint(id);
            if (m.status != BurnMint.Status.Minted || m.mintedBlock > sb) continue;
            _mintBits[id >> 8] = w | bit;
            (uint32 h,,) = lightClient.finalCheckpoint(m.checkpointId);
            if (h <= good) hon += m.amount;
            else forg += m.amount;
        }
        _set(hon, forg);
    }

    /// @notice Tally batches minted before the snapshot, item by item (each batch's items passed
    /// back, checked against the hash the mint stored).
    function tallyBatches(uint256[] calldata ids, BurnMint.MintItem[][] calldata items) external {
        (uint32 good, uint256 sb) = _gate();
        if (ids.length != items.length) revert BadItems();
        (uint256 hon, uint256 forg) = (honestMinted, forgedMinted);
        for (uint256 i; i < ids.length; ++i) {
            uint256 id = ids[i];
            uint256 bit = 1 << (id & 255);
            uint256 w = _batchBits[id >> 8];
            if (w & bit != 0) continue;
            BurnMint.Batch memory b = mint.getBatch(id);
            if (b.status != BurnMint.BatchStatus.Minted || b.mintedBlock > sb) continue;
            BurnMint.MintItem[] calldata its = items[i];
            if (keccak256(abi.encode(its)) != b.itemsHash) revert BadItems();
            _batchBits[id >> 8] = w | bit;
            for (uint256 j; j < its.length; ++j) {
                (uint32 h,,) = lightClient.finalCheckpoint(its[j].checkpointId);
                if (h <= good) hon += its[j].amount;
                else forg += its[j].amount;
            }
        }
        _set(hon, forg);
    }

    /// @dev Retired, with the mint's snapshot taken (this call takes it if no call has yet).
    function _gate() internal returns (uint32 good, uint256 sb) {
        if (!lightClient.retired()) revert NotRetired();
        if (mint.epoch() == 0) mint.snapshotOnRetire();
        (, good) = lightClient.lastGood();
        sb = mint.snapBlock();
    }

    function _set(uint256 hon, uint256 forg) internal {
        (honestMinted, forgedMinted) = (hon, forg);
        emit Tallied(hon, forg);
    }

    /// @notice Whether claim `id` (or batch `id`) is tallied.
    function mintTallied(uint256 id) external view returns (bool) {
        return _mintBits[id >> 8] & (1 << (id & 255)) != 0;
    }

    function batchTallied(uint256 id) external view returns (bool) {
        return _batchBits[id >> 8] & (1 << (id & 255)) != 0;
    }

    /// @notice Whether every record minted before the snapshot is tallied.
    function tallyComplete() public view returns (bool) {
        return honestMinted + forgedMinted == mint.snapTotalMinted();
    }

    /// @notice What a successor mints per clean zZEC migrated (1e18 = one for one): one for one
    /// unless the client has retired; then the honest supply over the snapshot's supply, once the
    /// tally is complete (zZEC the mint took in by migration counts as honest). Reverts before
    /// the snapshot.
    function honestRate() external view returns (uint256) {
        if (mint.epoch() == 0) revert NoSnapshot();
        uint256 supply = mint.snapSupply();
        if (!lightClient.retired() || supply == 0) return RATE_ONE;
        if (!tallyComplete()) revert TallyIncomplete();
        return ((honestMinted + supply - mint.snapTotalMinted()) * RATE_ONE) / supply;
    }
}
