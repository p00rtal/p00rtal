// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @notice The root message of a route in the next multichain version (DESIGN-root-fronting-v0.1
/// §3.3): `RootMsg` (DESIGN-multichain-p00ls-v0.1 §3.2) plus
/// - `frontFeesOut[i]`: Σ front fees of asset i into this route (burned on the source with `v`, minted
///   on the destination to the fronter of the root that covers them, or to the carriers when no
///   fronter fronted them);
/// - `homeChainId`: the chain where the route's test assets minted their fixed supply (audit MC-05:
///   the source outbox checks its assets' `homeChainId`, the destination inbox its own, and the inbox
///   refuses a message whose home differs, so two spokes that both minted the fixed supply can never
///   carry a root between them).
/// Every other field as in `RootMsg`.
struct RootMsgF {
    uint256 srcChainId;
    address srcOutbox;
    uint256 destChainId;
    address destPool;
    uint256 homeChainId;
    uint256 root;
    uint64 leafCount;
    uint32[4] dstAssetIds;
    uint128[4] burnedOut;
    uint128[4] feesOut;
    uint128[4] frontFeesOut;
    address pusher;
    address forwarder;
}

/// @notice The destination side of a route (`P00lInboxF`): the canonical root (finalized on L1,
/// forwarded) and the provisional one (proven on L1 by `prover`, relayed by the hub's `relayProven`;
/// audit RF-05/RF2-05: the inbox stores it only when `prover` is a listed fronter or the watcher, and a
/// front needs both proofs of the same content).
interface IP00lInboxF {
    function receiveRoot(RootMsgF calldata m) external;
    function receiveProvisional(RootMsgF calldata m, address prover) external;
}

/// @notice What `P00lInboxF` calls on its p00l besides `IP00lPool` (audit RF-01): a fronted root enters
/// the ring flagged (claims under it wait `FRONTED_CLAIM_DELAY`), and the inbox revokes or restores it.
interface IP00lPoolFronting {
    function recordFrontedRoot(uint8 route, uint256 root, uint64 leafCount) external;
    function setForeignRootState(uint8 route, uint256 root, uint8 state) external;
}

/// @notice The hub's L2 → L1 receiver (`P00lHubL1F`).
interface IP00lHubF {
    function receiveFromL2(RootMsgF calldata m) external;
}

/// @notice OP Stack `OptimismPortal2`'s getters the hub reads (DESIGN-root-fronting §3.1; audit RF-03).
/// Read on Sepolia for Base Sepolia's portal (6.0.0, RECORD-base-sepolia-portal-reads-2026-12-08):
/// `provenWithdrawals(bytes32, address) returns (IDisputeGame, uint64)`, `anchorStateRegistry()`. The
/// hub reads every one of them with a low-level call that fails closed; no version is read (RF2-03).
interface IOpPortalProven {
    function provenWithdrawals(bytes32 withdrawalHash, address proofSubmitter)
        external
        view
        returns (address disputeGameProxy, uint64 timestamp);
    function anchorStateRegistry() external view returns (address);
}

/// @notice OP Stack `AnchorStateRegistry` (3.7.0 on Base Sepolia's portal): `isGameProper` (registered
/// by the factory, not blacklisted, not retired, the system not paused) and `isGameRespected` (of the
/// respected type when created), as the portal's own `proveWithdrawalTransaction` requires them.
interface IAnchorStateRegistryLite {
    function isGameProper(address game) external view returns (bool);
    function isGameRespected(address game) external view returns (bool);
}

/// @notice OP Stack `IDisputeGame`'s getters the hub reads. `status`: 0 IN_PROGRESS,
/// 1 CHALLENGER_WINS, 2 DEFENDER_WINS.
interface IDisputeGameLite {
    function gameType() external view returns (uint32);
    function status() external view returns (uint8);
}

/// @title P00lLibF: the next version's message hashes
library P00lLibF {
    /// keccak of a root message with `forwarder` cleared (what the hub records on arrival).
    function msgHash(RootMsgF memory m) internal pure returns (bytes32) {
        address f = m.forwarder;
        m.forwarder = address(0);
        bytes32 h = keccak256(abi.encode(m));
        m.forwarder = f;
        return h;
    }

    /// keccak of a root message's **content**: every field but `pusher` and `forwarder`. The source
    /// outbox's tree and sums at one `leafCount` are deterministic, so two messages of one route at one
    /// count with different contents mean one of them is not the source's (a forged provisional root);
    /// two pushes of the same state by different carriers have the same content. Fronted segments
    /// settle on content, so a second push at the same count (another pusher) cannot fail a segment.
    function contentHash(RootMsgF memory m) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                m.srcChainId,
                m.srcOutbox,
                m.destChainId,
                m.destPool,
                m.homeChainId,
                m.root,
                m.leafCount,
                m.dstAssetIds,
                m.burnedOut,
                m.feesOut,
                m.frontFeesOut
            )
        );
    }

    /// The OP Stack withdrawal hash (`Hashing.hashWithdrawal`): `keccak256(abi.encode(nonce, sender,
    /// target, value, gasLimit, data))`.
    function opWithdrawalHash(uint256 nonce, address sender, address target, uint256 value, uint256 gasLimit, bytes memory data)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(nonce, sender, target, value, gasLimit, data));
    }
}
