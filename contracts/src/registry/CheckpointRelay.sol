// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {R3Lib} from "./R3Lib.sol";
import {L1ToL2} from "./L1ToL2.sol";
import {ILightClientSource, ICheckpointMirror} from "./interfaces/IMirror.sol";

/// @title CheckpointRelay: the L1 checkpoint mirror's Ethereum side
/// @notice DESIGN-l1-mirror-and-batched-delivery-v0.1 §1.2 (D1: a push on both L2s). Reads a
/// *final* checkpoint of the L1 `ZcashLightClient` and sends it, through the rollup's own L1 → L2
/// path (`L1ToL2`), to the `CheckpointMirror` of each of its two L2s, where the escrow reads it.
/// - `push(dest, id, beneficiary, …)`: a checkpoint the light client calls usable as an anchor
///   (final, and at or below `lastGood` once retired), with its height, hash, Ironwood root,
///   `anchorBlocks` as L1 computed it, and this block's timestamp; `beneficiary` is paid by the
///   L2 relay pool (D2) if the push is accepted there.
/// - `pushRetirement(dest, beneficiary, …)`: the light client's retirement record, once it has one,
///   with `lastGood`'s checkpoint when L1 can anchor on it (audit R-1 M-1); the first one a mirror
///   accepts pays `beneficiary` from its relay pool (R-1 M-2). Once L1 has retired, `push` sends
///   the retirement instead of the checkpoint, so a routine push carries it too (R-1 M-2).
/// - `pushGenesis(dest, …)`: the light client's address, `depth` and `maxHeight`; the mirror is
///   unusable until they match its own (an L2 cannot read L1 at deployment).
/// - Successor-encoded ids (`(k << 56) | id`) are refused in v0.1: the mirror follows the root
///   generation only and freezes at `lastGood` after a retirement (the build record's deviation 1).
/// Permissionless: anyone pushes and pays the L1 gas (and on Arbitrum the ticket's ETH, to the
/// wei). Pushes never pause. No owner, no admin, no upgrade, no setter; it never holds ETH or tokens.
/// Not audited; local testing only.
contract CheckpointRelay {
    enum Kind {
        MOCK,
        OP_PORTAL,
        ARB_INBOX
    }

    struct Route {
        uint256 destChainId;
        address mirror;
        Kind kind;
        address messenger;
        uint64 minL2Gas;
    }

    /// Ids above this are successor-encoded (`ZcashLightClient._LOCAL_ID`).
    uint64 public constant LOCAL_ID_MAX = (uint64(1) << 56) - 1;

    ILightClientSource public immutable lightClient;

    uint256 internal immutable _r0Dest;
    address internal immutable _r0Mirror;
    Kind internal immutable _r0Kind;
    address internal immutable _r0Messenger;
    uint64 internal immutable _r0MinL2Gas;

    uint256 internal immutable _r1Dest;
    address internal immutable _r1Mirror;
    Kind internal immutable _r1Kind;
    address internal immutable _r1Messenger;
    uint64 internal immutable _r1MinL2Gas;

    event GenesisPushed(uint256 indexed destChainId, uint32 depth, uint32 maxHeight);
    event CheckpointPushed(
        uint256 indexed destChainId, uint64 indexed id, uint32 height, uint32 anchorBlocks, address beneficiary
    );
    event RetirementPushed(uint256 indexed destChainId, uint8 kind, uint64 lastGoodId, uint32 lastGoodHeight);

    error WrongChain();
    error BadParams();
    error BadRoute();
    error BadId();
    error NotUsable();
    error NotRetired();

    constructor(ILightClientSource lightClient_, Route memory route0, Route memory route1) {
        uint256 id = block.chainid;
        if (id != R3Lib.ETHEREUM && id != R3Lib.SEPOLIA && id != R3Lib.LOCAL_L1) revert WrongChain();
        if (address(lightClient_).code.length == 0) revert BadParams();
        _checkRoute(route0);
        _checkRoute(route1);
        if (route0.destChainId == route1.destChainId) revert BadParams();
        lightClient = lightClient_;
        (_r0Dest, _r0Mirror, _r0Kind, _r0Messenger, _r0MinL2Gas) =
            (route0.destChainId, route0.mirror, route0.kind, route0.messenger, route0.minL2Gas);
        (_r1Dest, _r1Mirror, _r1Kind, _r1Messenger, _r1MinL2Gas) =
            (route1.destChainId, route1.mirror, route1.kind, route1.messenger, route1.minL2Gas);
    }

    function _checkRoute(Route memory r) internal view {
        if (!R3Lib.isPair(block.chainid, r.destChainId)) revert WrongChain();
        if (r.mirror == address(0) || r.messenger == address(0) || r.minL2Gas == 0) revert BadParams();
        L1ToL2.checkKind(uint8(r.kind), r.destChainId);
        bytes32 pin = _pinnedCodeHash(r.kind, r.destChainId, r.messenger);
        if (pin == bytes32(0) || r.messenger.codehash != pin) revert BadParams();
    }

    /// @dev As `ZZecRegistryL1._pinnedCodeHash`: `virtual` only so a test can run the public kinds'
    /// paths against mocks; a deployment uses this body.
    function _pinnedCodeHash(Kind kind, uint256 destChainId, address messenger)
        internal
        view
        virtual
        returns (bytes32)
    {
        return L1ToL2.pinnedCodeHash(uint8(kind), block.chainid, destChainId, messenger);
    }

    // ---------------------------------------------------------------- pushes

    /// @notice Send the light client's address, `depth` and `maxHeight` to `destChainId`'s mirror.
    function pushGenesis(
        uint256 destChainId,
        address refund,
        uint64 l2GasLimit,
        uint256 maxSubmissionCost,
        uint256 maxFeePerGas
    ) external payable {
        ILightClientSource lc = lightClient;
        uint32 d = lc.depth();
        uint32 m = lc.maxHeight();
        _send(
            destChainId,
            refund,
            l2GasLimit,
            maxSubmissionCost,
            maxFeePerGas,
            abi.encodeCall(ICheckpointMirror.receiveGenesis, (address(lc), d, m))
        );
        emit GenesisPushed(destChainId, d, m);
    }

    /// @notice Send final checkpoint `id` to `destChainId`'s mirror, naming `beneficiary` for the
    /// L2 relay pool's payment (also the Arbitrum refund address). Once the light client has
    /// retired, this sends its retirement record instead (`pushRetirement`), whatever `id`.
    /// `beneficiary` must be an address its owner controls on the L2: the mirror pays it as given,
    /// while Arbitrum aliases a refund address that is an L1 contract (audit R-1 I-1).
    function push(
        uint256 destChainId,
        uint64 id,
        address beneficiary,
        uint64 l2GasLimit,
        uint256 maxSubmissionCost,
        uint256 maxFeePerGas
    ) external payable {
        if (id > LOCAL_ID_MAX) revert BadId();
        if (beneficiary == address(0)) revert BadParams();
        ILightClientSource lc = lightClient;
        if (lc.retireKind() != 0) {
            _pushRetirement(destChainId, beneficiary, l2GasLimit, maxSubmissionCost, maxFeePerGas);
            return;
        }
        // Final (a reverting read refuses too).
        if (!lc.isAnchorUsable(id)) revert NotUsable();
        (uint32 h, bytes32 bh, bytes32 root) = lc.finalCheckpoint(id);
        uint32 ab = lc.anchorBlocks(id);
        _send(
            destChainId,
            beneficiary,
            l2GasLimit,
            maxSubmissionCost,
            maxFeePerGas,
            abi.encodeCall(
                ICheckpointMirror.receiveCheckpoint, (id, h, bh, root, ab, uint64(block.timestamp), beneficiary)
            )
        );
        emit CheckpointPushed(destChainId, id, h, ab, beneficiary);
    }

    /// @notice Send the light client's retirement record to `destChainId`'s mirror, naming
    /// `beneficiary` for the pool's payment of the first accepted one (also the refund address).
    function pushRetirement(
        uint256 destChainId,
        address beneficiary,
        uint64 l2GasLimit,
        uint256 maxSubmissionCost,
        uint256 maxFeePerGas
    ) external payable {
        _pushRetirement(destChainId, beneficiary, l2GasLimit, maxSubmissionCost, maxFeePerGas);
    }

    function _pushRetirement(
        uint256 destChainId,
        address beneficiary,
        uint64 l2GasLimit,
        uint256 maxSubmissionCost,
        uint256 maxFeePerGas
    ) internal {
        ILightClientSource lc = lightClient;
        uint8 kind = lc.retireKind();
        if (kind == 0) revert NotRetired();
        (uint64 gid, uint32 gh) = lc.lastGood();
        ICheckpointMirror.Entry memory g;
        // `lastGood`'s checkpoint, if L1 anchors on it (M-1); else the record alone.
        if (gid <= LOCAL_ID_MAX && lc.isAnchorUsable(gid)) {
            (g.height, g.blockHash, g.ironwoodRoot) = lc.finalCheckpoint(gid);
            g.anchorBlocks = lc.anchorBlocks(gid);
            g.set = g.height == gh;
        }
        _send(
            destChainId,
            beneficiary,
            l2GasLimit,
            maxSubmissionCost,
            maxFeePerGas,
            abi.encodeCall(
                ICheckpointMirror.receiveRetirement, (kind, gid, gh, uint64(block.timestamp), g, beneficiary)
            )
        );
        emit RetirementPushed(destChainId, kind, gid, gh);
    }

    function _send(
        uint256 destChainId,
        address refund,
        uint64 l2GasLimit,
        uint256 maxSubmissionCost,
        uint256 maxFeePerGas,
        bytes memory data
    ) internal {
        Route memory r = _route(destChainId);
        if (refund == address(0) || l2GasLimit < r.minL2Gas) revert BadParams();
        L1ToL2.checkValue(uint8(r.kind), l2GasLimit, maxSubmissionCost, maxFeePerGas);
        L1ToL2.send(
            uint8(r.kind), r.messenger, destChainId, r.mirror, l2GasLimit, maxSubmissionCost, maxFeePerGas, refund, data
        );
    }

    // ---------------------------------------------------------------- views

    function _route(uint256 destChainId) internal view returns (Route memory) {
        if (destChainId == _r0Dest) return Route(_r0Dest, _r0Mirror, _r0Kind, _r0Messenger, _r0MinL2Gas);
        if (destChainId == _r1Dest) return Route(_r1Dest, _r1Mirror, _r1Kind, _r1Messenger, _r1MinL2Gas);
        revert BadRoute();
    }

    function routes() external view returns (Route[2] memory rs) {
        rs[0] = _route(_r0Dest);
        rs[1] = _route(_r1Dest);
    }
}
