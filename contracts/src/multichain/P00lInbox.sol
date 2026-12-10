// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {R3Lib} from "../registry/R3Lib.sol";
import {RootMsg, P00lLib, IP00lPool, IMultichainAsset} from "./P00lLib.sol";

/// @title P00lInbox: a p00l's destination side of its inbound routes (DESIGN-multichain-p00ls-v0.1 §3.2)
/// @notice Two inbound routes (the other two chains of the profile), or one: with Sepolia as a hub
/// only (the pilot's default since the v0.1 amendment of 2026-12-08), a spoke's only inbound route is
/// from the other spoke, and `r1.srcChainId` is 0 (unused). A root message is accepted only
/// - from the route's authenticated sender: on a spoke, the aliased source outbox for a route from the
///   hub chain (path (i)) and the aliased hub for a route from the other spoke (path (ii) then (i));
///   on the hub chain, the hub itself (path (ii));
/// - for its own route (source chain and outbox pinned) and its own p00l (I-M3: no route from this
///   chain, so no p00l accepts its own outbox's roots);
/// - with a larger `leafCount` than the last accepted; a stale or duplicated message is ignored
///   without reverting (I-M5), so a late delivery completes and is gone.
/// On acceptance, in one call: the root goes into the p00l's foreign ring for the route; the
/// `burnedOut` delta of each asset is minted to the p00l and credited (`creditInbound`, exempt from
/// the cap); the `feesOut` delta is minted to the carriers: all of it to the pusher on path (i), 10 %
/// to the pusher and 90 % to the forwarder when the hub forwarded (§3.10). Mints are never more than
/// the source burned (I-M2): `mintedIn` equals the latest accepted `burnedOut`, which only grows.
/// Fees are paid when the destination accepts the batch (pay per accepted batch: a stale push earns
/// nothing). On path (ii) the hub keeps the forward exclusive to the named pusher for 1 h after
/// arrival (`P00lHubL1.FORWARD_EXCLUSIVE`, audit R1-01), so the 90 % share pays the carrier who
/// proved and finalized its own message.
/// **A slot whose id this p00l does not list** is skipped (`SlotUnlisted`), not reverted: its
/// cumulative sums are not advanced (its value stays in flight, I-M1), and the root and the route's
/// other assets go on (audit R1-04: one bad slot no longer freezes the route). The skipped slot's
/// route notes are inert here: a claim keeps a note's asset (per-slot conservation in the proof),
/// and nothing withdraws or exits an id the p00l does not list. A listed id whose token's `minter`
/// is not this inbox still reverts: accepting the root without the mint would leave claimable notes
/// with no tokens behind them.
/// No owner, admin, pause, upgrade or setter; every address is immutable (I-M7). Never paused
/// (I-M6). Not audited; local testing only.
contract P00lInbox {
    struct InRoute {
        uint256 srcChainId;
        address srcOutbox;
    }

    struct RouteState {
        uint64 leafCount;
        uint64 acceptedAt;
        uint32 accepted;
        uint128[4] burnedOut;
        uint128[4] feesOut;
    }

    address public immutable pool;
    address public immutable hub;
    uint256 internal immutable _src0;
    address internal immutable _out0;
    address internal immutable _sender0;
    uint256 internal immutable _src1;
    address internal immutable _out1;
    address internal immutable _sender1;

    mapping(uint256 route => RouteState) internal _state;

    event RootAccepted(
        uint8 indexed route, uint256 root, uint64 leafCount, address pusher, address forwarder, uint64 acceptedAt
    );
    event RootStale(uint8 indexed route, uint256 root, uint64 leafCount);
    event CarryFeePaid(uint8 indexed route, uint32 assetId, address payee, uint256 amount);
    /// @notice Slot `slot` of route `route` names an id this p00l does not list: skipped.
    event SlotUnlisted(uint8 indexed route, uint256 slot, uint32 assetId, uint128 burnedOut, uint128 feesOut);

    error WrongChain();
    error BadParams();
    error UnknownRoute();
    error NotRouteSender();
    error WrongDestination();
    error BadRoot();

    constructor(address pool_, address hub_, InRoute memory r0, InRoute memory r1) {
        uint256 id = block.chainid;
        if (!P00lLib.isTestChain(id)) revert WrongChain();
        if (pool_ == address(0) || hub_ == address(0) || IP00lPool(pool_).inbox() != address(this)) revert BadParams();
        bool two = r1.srcChainId != 0;
        if (!P00lLib.samePair(id, r0.srcChainId) || (two && !P00lLib.samePair(id, r1.srcChainId))) revert WrongChain();
        if (r0.srcChainId == r1.srcChainId || r0.srcOutbox == address(0) || (two && r1.srcOutbox == address(0))) {
            revert BadParams();
        }
        // The public test chains: every multichain address is the same on the three chains (one
        // deployer key, the same nonce sequence, CREATE), so a source outbox is at this p00l's
        // outbox's address (audit R1-04: a wrong `srcOutbox` cannot be configured there).
        if (!R3Lib.isLocal(id)) {
            address own = IP00lPool(pool_).outbox();
            if (r0.srcOutbox != own || (two && r1.srcOutbox != own)) revert BadParams();
        }
        pool = pool_;
        hub = hub_;
        (_src0, _out0, _sender0) = (r0.srcChainId, r0.srcOutbox, _senderOf(r0, hub_));
        if (two) (_src1, _out1, _sender1) = (r1.srcChainId, r1.srcOutbox, _senderOf(r1, hub_));
    }

    /// The account a route's messages arrive from on this chain.
    function _senderOf(InRoute memory r, address hub_) internal view returns (address) {
        if (P00lLib.isHub(block.chainid)) return hub_; // path (ii): the hub calls directly
        if (P00lLib.isHub(r.srcChainId)) return R3Lib.aliasOf(r.srcOutbox); // path (i)
        return R3Lib.aliasOf(hub_); // path (ii) then (i): forwarded by the hub
    }

    /// @notice A route root, from the route's messenger (see the contract's notice).
    function receiveRoot(RootMsg calldata m) external {
        uint8 route;
        address sender;
        // 0 names the unused second route of a one-route inbox: never a route.
        if (m.srcChainId == 0) revert UnknownRoute();
        if (m.srcChainId == _src0 && m.srcOutbox == _out0) {
            (route, sender) = (0, _sender0);
        } else if (m.srcChainId == _src1 && m.srcOutbox == _out1) {
            (route, sender) = (1, _sender1);
        } else {
            revert UnknownRoute();
        }
        if (msg.sender != sender) revert NotRouteSender();
        if (m.destChainId != block.chainid || m.destPool != pool) revert WrongDestination();
        RouteState storage st = _state[route];
        if (m.leafCount <= st.leafCount) {
            emit RootStale(route, m.root, m.leafCount);
            return;
        }
        if (m.leafCount > 1 << 24 || m.pusher == address(0)) revert BadRoot();
        uint128[4] memory dB;
        uint128[4] memory dF;
        address[4] memory token;
        uint32[4] memory listed = IP00lPool(pool).assetIds();
        for (uint256 i; i < 4; ++i) {
            if (m.burnedOut[i] < st.burnedOut[i] || m.feesOut[i] < st.feesOut[i]) revert BadRoot();
            dB[i] = m.burnedOut[i] - st.burnedOut[i];
            dF[i] = m.feesOut[i] - st.feesOut[i];
            if (dB[i] == 0 && dF[i] == 0) continue;
            uint32 aid = m.dstAssetIds[i];
            if (aid == 0 || (aid != listed[0] && aid != listed[1] && aid != listed[2] && aid != listed[3])) {
                // R1-04: skipped, sums not advanced (the value stays in flight).
                emit SlotUnlisted(route, i, aid, m.burnedOut[i], m.feesOut[i]);
                (dB[i], dF[i]) = (0, 0);
                continue;
            }
            token[i] = IP00lPool(pool).assetToken(aid);
            st.burnedOut[i] = m.burnedOut[i];
            st.feesOut[i] = m.feesOut[i];
        }
        st.leafCount = m.leafCount;
        st.acceptedAt = uint64(block.timestamp);
        st.accepted += 1;
        emit RootAccepted(route, m.root, m.leafCount, m.pusher, m.forwarder, uint64(block.timestamp));

        IP00lPool(pool).recordForeignRoot(route, m.root, m.leafCount);
        for (uint256 i; i < 4; ++i) {
            uint32 aid = m.dstAssetIds[i];
            if (dB[i] != 0) {
                IMultichainAsset(token[i]).mint(pool, dB[i]);
                IP00lPool(pool).creditInbound(aid, dB[i]);
            }
            if (dF[i] != 0) _payFees(route, aid, token[i], dF[i], m.pusher, m.forwarder);
        }
    }

    function _payFees(uint8 route, uint32 aid, address token, uint256 fee, address pusher, address forwarder) internal {
        if (forwarder == address(0)) {
            IMultichainAsset(token).mint(pusher, fee);
            emit CarryFeePaid(route, aid, pusher, fee);
            return;
        }
        uint256 toPusher = fee * P00lLib.PUSHER_SHARE_BPS / 10_000;
        if (toPusher != 0) {
            IMultichainAsset(token).mint(pusher, toPusher);
            emit CarryFeePaid(route, aid, pusher, toPusher);
        }
        IMultichainAsset(token).mint(forwarder, fee - toPusher);
        emit CarryFeePaid(route, aid, forwarder, fee - toPusher);
    }

    // ---------------------------------------------------------------- views

    /// @notice The route index of `(srcChainId, srcOutbox)`, its authenticated sender.
    function routeOf(uint256 srcChainId) external view returns (uint8 route, address srcOutbox, address sender) {
        if (srcChainId == 0) revert UnknownRoute();
        if (srcChainId == _src0) return (0, _out0, _sender0);
        if (srcChainId == _src1) return (1, _out1, _sender1);
        revert UnknownRoute();
    }

    function stateOf(uint8 route) external view returns (RouteState memory) {
        return _state[route];
    }

    /// @notice Cumulative value minted to the p00l from route `route`, asset slot `i` (= the latest
    /// accepted `burnedOut`, I-M2).
    function mintedIn(uint8 route, uint256 i) external view returns (uint128) {
        return _state[route].burnedOut[i];
    }

    function feesMinted(uint8 route, uint256 i) external view returns (uint128) {
        return _state[route].feesOut[i];
    }
}
