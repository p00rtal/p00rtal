// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @notice Point hooks called by the light client, the escrow and the private pool when verified
/// work completes. The implementation (`WorkerRewards`) accepts each call only from its immutable
/// source and never reverts for it. The callers also wrap every call so a failing hook can't
/// block the protocol.
///
/// Every value-linked hook passes the value in the unit it was paid or burned in (wei of ETH,
/// zatoshi of zZEC). The implementation converts it to points at fixed nominal prices, so
/// points are never worth more than a fixed share of the value behind them (no oracle).
interface IWorkRewards {
    /// A checkpoint finalized; `newBlocks` Zcash blocks were newly covered.
    function onCheckpointFinalized(address poster, uint256 newBlocks) external;

    /// A false checkpoint or a false claim was slashed and `challenger` caught it. `burnedWei`
    /// and `burnedZat` are what the liar lost to nobody: the part of its bonds that went
    /// neither back to it nor to the challenger (ETH burned, zZEC to the header pool).
    function onDisputeWon(address challenger, uint256 burnedWei, uint256 burnedZat) external;

    /// A fill settled; `feePaid` is the protocol fee that fill paid, in zZEC base units.
    function onFillSettled(address filler, uint256 feePaid) external;

    /// `offender` was slashed (its checkpoint or its claim). Its rewards that are not yet
    /// claimable are forfeited back to the pool.
    function onSlashed(address offender) external;

    /// v0.11 (light client): `prover` gave the first valid proof of a pending checkpoint
    /// (`proveCheckpoint`), committed in an earlier block; `newBlocks` is what it covers, at most 288.
    function onProven(address prover, uint256 newBlocks) external;

    /// v0.11 (private pool): `keeper` made a credited fold; `points` is the hours since the last
    /// credited fold, capped at the pool's T_max.
    function onFoldSlot(address keeper, uint256 points) external;
}
