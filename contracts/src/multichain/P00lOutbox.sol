// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IEntrySwitch} from "../interfaces/IEntrySwitch.sol";
import {R3Lib} from "../registry/R3Lib.sol";
import {L1ToL2} from "../registry/L1ToL2.sol";
import {
    RootMsg,
    P00lLib,
    IP00lInbox,
    IP00lHub,
    IP00lPool,
    IMultichainAsset,
    IL2ToL1MessagePasser,
    IArbSys
} from "./P00lLib.sol";

/// @title P00lOutbox: a p00l's route trees and root pushes (DESIGN-multichain-p00ls-v0.1 §3.2–§3.4)
/// @notice One per p00l, two routes (the other two chains of the profile), or one: with Sepolia as a
/// hub only (no p00l there, the pilot's default since the v0.1 amendment of 2026-12-08), a spoke's
/// only route is to the other spoke, and `route1.destChainId` is 0 (unused; no chain id is 0). The
/// p00l's exit part 2 sends `v + carryFee` here and calls `record`, which:
/// 1. burns `v + carryFee` (the multichain test asset's holder burn; the carry fee is burned too and
///    minted to the carriers on the destination, so I-M1 holds without a balance here);
/// 2. computes the route note `cm_x = h(av(dstAssetId, v), h(pB, rho_x, R), CM)` with
///    `rho_x = [leafIndex, routeTag, 0, …]` and the destination's id of the asset, derived on chain
///    (`P00lLib.assetId(destChainId, destPool, destination token)`, audit R1-03/R1-04);
/// 3. inserts it in the route's Poseidon2 tree (depth 24, the p00l's lean format, through the
///    p00l's hasher) and adds `v` and `carryFee` to the route's cumulative `burnedOut` / `feesOut`;
/// 4. emits `Exited`.
/// `push` sends a route's cumulative root to the destination (permissionless, never paused, I-M6):
/// - from the hub chain (Sepolia, local L1) through `L1ToL2` (the R3 rails, path (i)) to the
///   destination's inbox;
/// - from a spoke (Base Sepolia, Arbitrum Sepolia, local L2s) through the rollup's own L2 → L1 path
///   (`L2ToL1MessagePasser.initiateWithdrawal`, `ArbSys.sendTxToL1`; path (ii)) to the hub, which
///   delivers or forwards.
/// **Exits only** read a pause, in their part 1 only (`checkExit`; a begun exit finishes): the L1
/// `EntrySwitch` (CHAIN scope) on the hub chain, the flag the hub pushes from it on a spoke. **Fixed denominations** (DECISIONS item 3): an exit's `v` must be one
/// of its asset's (at most three) denominations, immutable.
/// No owner, admin, pause of its own, upgrade or setter; every address is immutable (I-M7). The
/// route state is written only by `record`. Not audited; local testing only.
contract P00lOutbox {
    struct Route {
        uint256 destChainId;
        address destPool;
        /// @dev The destination's inbox (hub-chain outbox only: the message target; a spoke's
        /// messages go to the hub).
        address destInbox;
        /// @dev Hub chain: an `L1ToL2` kind. Spoke: `P00lLib.L2_OP` or `P00lLib.L2_ARB`.
        uint8 kind;
        address messenger;
        uint64 minGas;
        /// @dev The destination chain's token of each of this p00l's assets (0: not listed here).
        /// The route's asset ids are derived from it on chain, never taken as a table (audit
        /// R1-03/R1-04). On the public test chains every multichain address is the same on the three
        /// chains (one fresh deployer key, the same nonce sequence on each, CREATE: R1-07), so the
        /// constructor requires `dstTokens[i]` = this p00l's own token i and `destPool` = this p00l:
        /// a swapped or foreign entry cannot be configured. The local-fast harness simulates the
        /// three chains in one EVM, where addresses must differ; there the entries are checked for
        /// shape only.
        address[4] dstTokens;
    }

    /// @notice A route as the outbox uses it: the derived destination ids in place of the tokens.
    struct RouteInfo {
        uint256 destChainId;
        address destPool;
        address destInbox;
        uint8 kind;
        address messenger;
        uint64 minGas;
        /// @dev `P00lLib.assetId(destChainId, destPool, dstTokens[i])`; 0 for an unlisted slot.
        uint32[4] dstAssetIds;
    }

    struct Config {
        address pool;
        /// @dev The Sepolia hub (a spoke's L2 → L1 target and pause sender); unused on the hub chain.
        address hub;
        /// @dev The L1 switch, hub chain only (0 allowed on the local-fast L1).
        address entrySwitch;
        Route route0;
        /// @dev `destChainId` 0: no second route (every other field ignored).
        Route route1;
        /// @dev Per asset (the p00l's order), up to three denominations; 0 marks an unused one.
        uint96[3][4] denominations;
    }

    struct RouteState {
        uint64 leafCount;
        uint128[4] burnedOut;
        uint128[4] feesOut;
    }

    uint256 public constant DEPTH = 24;
    uint256 public constant MAX_LEAVES = 1 << DEPTH;
    uint256 internal constant TAG_NODE = 1;
    uint256 internal constant TAG_R = 5;
    uint256 internal constant TAG_CM = 6;
    uint256 internal constant M32 = 0xffffffff;
    uint8 internal constant _SWITCH_CHAIN = 1;

    address public immutable pool;
    address public immutable hasher;
    address public immutable hub;
    address public immutable entrySwitch;
    bool public immutable onHub;
    address internal immutable _aliasedHub;
    address internal immutable _t0;
    address internal immutable _t1;
    address internal immutable _t2;
    address internal immutable _t3;
    /// @dev Three 85-bit denominations per asset, packed.
    uint256 internal immutable _den0;
    uint256 internal immutable _den1;
    uint256 internal immutable _den2;
    uint256 internal immutable _den3;

    uint256 internal immutable _r0Dest;
    address internal immutable _r0Pool;
    address internal immutable _r0Inbox;
    uint8 internal immutable _r0Kind;
    address internal immutable _r0Messenger;
    uint64 internal immutable _r0MinGas;
    uint128 internal immutable _r0Ids;
    uint256 internal immutable _r0Tag;

    uint256 internal immutable _r1Dest;
    address internal immutable _r1Pool;
    address internal immutable _r1Inbox;
    uint8 internal immutable _r1Kind;
    address internal immutable _r1Messenger;
    uint64 internal immutable _r1MinGas;
    uint128 internal immutable _r1Ids;
    uint256 internal immutable _r1Tag;

    mapping(uint256 destChainId => RouteState) internal _state;
    mapping(uint256 destChainId => uint256[DEPTH + 1]) internal _side;
    /// @notice A spoke's copy of the L1 switch (pushed by the hub), and its sequence.
    bool public pausedFlag;
    uint64 public pauseSeq;

    event Exited(
        uint256 indexed destChainId,
        uint64 leafIndex,
        uint256 commitment,
        uint32 dstAssetId,
        uint256 value,
        uint256 carryFee,
        bytes ciphertext
    );
    event RootPushed(uint256 indexed destChainId, uint256 root, uint64 leafCount, address pusher);
    event PauseReceived(bool paused, uint64 seq);

    error BadParams();
    error WrongChain();
    error NotPool();
    error UnknownRoute();
    error ExitsPaused();
    error NotDenomination();
    error NotCarried();
    error NonCanonical();
    error TreeFull();
    error BadValue();
    error NotHub();
    error HashFailed();

    constructor(Config memory c) {
        uint256 id = block.chainid;
        if (!P00lLib.isTestChain(id)) revert WrongChain();
        if (c.pool == address(0) || IP00lPool(c.pool).outbox() != address(this)) revert BadParams();
        bool hubChain = P00lLib.isHub(id);
        if (hubChain) {
            if (c.entrySwitch == address(0) && id != R3Lib.LOCAL_L1) revert BadParams();
        } else if (c.hub == address(0) || c.entrySwitch != address(0)) {
            revert BadParams();
        }
        if (c.route0.destChainId == c.route1.destChainId) revert BadParams();
        pool = c.pool;
        hasher = IP00lPool(c.pool).hasher();
        hub = c.hub;
        entrySwitch = c.entrySwitch;
        onHub = hubChain;
        _aliasedHub = R3Lib.aliasOf(c.hub);

        uint32[4] memory ids = IP00lPool(c.pool).assetIds();
        address[4] memory toks;
        for (uint256 i; i < 4; ++i) {
            if (ids[i] != 0) toks[i] = IP00lPool(c.pool).assetToken(ids[i]);
        }
        (_t0, _t1, _t2, _t3) = (toks[0], toks[1], toks[2], toks[3]);
        _den0 = _packDen(c.denominations[0], ids[0] != 0);
        _den1 = _packDen(c.denominations[1], ids[1] != 0);
        _den2 = _packDen(c.denominations[2], ids[2] != 0);
        _den3 = _packDen(c.denominations[3], ids[3] != 0);

        Route memory r = c.route0;
        _r0Ids = _packIds(_checkRoute(r, toks, c.pool, hubChain));
        (_r0Dest, _r0Pool, _r0Inbox, _r0Kind, _r0Messenger, _r0MinGas) =
            (r.destChainId, r.destPool, r.destInbox, r.kind, r.messenger, r.minGas);
        _r0Tag = P00lLib.routeTag(id, address(this), r.destChainId, r.destPool);
        r = c.route1;
        if (r.destChainId != 0) {
            _r1Ids = _packIds(_checkRoute(r, toks, c.pool, hubChain));
            (_r1Dest, _r1Pool, _r1Inbox, _r1Kind, _r1Messenger, _r1MinGas) =
                (r.destChainId, r.destPool, r.destInbox, r.kind, r.messenger, r.minGas);
            _r1Tag = P00lLib.routeTag(id, address(this), r.destChainId, r.destPool);
        }
    }

    /// Checks a route and returns its destination ids, derived on chain (audit R1-03/R1-04).
    function _checkRoute(Route memory r, address[4] memory srcTokens, address pool_, bool hubChain)
        internal
        view
        returns (uint32[4] memory dstIds)
    {
        uint256 id = block.chainid;
        if (!P00lLib.samePair(id, r.destChainId)) revert WrongChain();
        if (r.destPool == address(0) || r.messenger == address(0) || r.minGas == 0) revert BadParams();
        bool sameAddresses = !R3Lib.isLocal(id);
        if (sameAddresses && r.destPool != pool_) revert BadParams();
        for (uint256 i; i < 4; ++i) {
            address t = r.dstTokens[i];
            if ((srcTokens[i] == address(0)) != (t == address(0))) revert BadParams();
            if (t == address(0)) continue;
            if (sameAddresses && t != srcTokens[i]) revert BadParams();
            uint32 d = P00lLib.assetId(r.destChainId, r.destPool, t);
            for (uint256 j; j < i; ++j) {
                if (dstIds[j] == d) revert BadParams();
            }
            dstIds[i] = d;
        }
        if (hubChain) {
            // Path (i): the R3 rails, pinned as for the registry.
            if (r.destInbox == address(0)) revert BadParams();
            L1ToL2.checkKind(r.kind, r.destChainId);
            bytes32 pin = L1ToL2.pinnedCodeHash(r.kind, id, r.destChainId, r.messenger);
            if (pin == bytes32(0) || r.messenger.codehash != pin) revert BadParams();
        } else {
            // Path (ii): the rollup's own L2 → L1 messenger, at its fixed address on the public
            // test chains; any contract on the local-fast L2s (the mocks).
            if (r.kind == P00lLib.L2_OP) {
                if (!R3Lib.isLocal(id) && (!R3Lib.isOpStack(id) || r.messenger != P00lLib.OP_L2_TO_L1)) {
                    revert BadParams();
                }
            } else if (r.kind == P00lLib.L2_ARB) {
                if (!R3Lib.isLocal(id) && (!R3Lib.isArbitrum(id) || r.messenger != P00lLib.ARB_SYS)) {
                    revert BadParams();
                }
            } else {
                revert BadParams();
            }
            if (R3Lib.isLocal(id) && r.messenger.code.length == 0) revert BadParams();
        }
    }

    // ---------------------------------------------------------------- exits (the p00l only)

    /// @notice An exit's part 1 checks, as a view: the pause, then `checkRoute`. The p00l calls it
    /// in part 1 so a refused exit never locks its notes. The pause is read here only (DECISIONS
    /// 2026-12-08 item 5, audit R2-05): an exit whose part 1 landed was accepted, and its part 2
    /// (`record`) finishes even if the switch closes in between.
    function checkExit(uint256 destChainId, address destPool, uint256 assetIndex, uint256 v, uint256 carryFee, uint256 pB)
        external
        view
    {
        if (!exitsOpen()) revert ExitsPaused();
        checkRoute(destChainId, destPool, assetIndex, v, carryFee, pB);
    }

    /// @notice The checks `record` makes, as a view, without the pause: the route is known, the
    /// asset carried, `v` a denomination, `pB` canonical, the route tree not full. The p00l calls
    /// it in an exit's part 2 and in `checkPart2Exit`.
    function checkRoute(uint256 destChainId, address destPool, uint256 assetIndex, uint256 v, uint256, uint256 pB)
        public
        view
    {
        (RouteInfo memory r,) = _route(destChainId);
        if (r.destPool != destPool) revert UnknownRoute();
        if (assetIndex >= 4 || r.dstAssetIds[assetIndex] == 0) revert NotCarried();
        if (!_isDenomination(assetIndex, v)) revert NotDenomination();
        if (!_canonical(pB)) revert NonCanonical();
        // Part 1 refuses a full route tree too, so it never locks notes part 2 must refuse (R1-06).
        if (_state[destChainId].leafCount >= MAX_LEAVES) revert TreeFull();
    }

    /// @notice Burn, insert the route note, account (§3.2). Only the p00l, in an exit's part 2,
    /// after it sent `v + carryFee` here.
    function record(
        uint256 destChainId,
        address destPool,
        uint256 assetIndex,
        uint256 v,
        uint256 carryFee,
        uint256 pB,
        bytes calldata ciphertext
    ) external {
        if (msg.sender != pool) revert NotPool();
        checkRoute(destChainId, destPool, assetIndex, v, carryFee, pB);
        (RouteInfo memory r, uint256 tag) = _route(destChainId);
        RouteState storage st = _state[destChainId];
        uint64 i = st.leafCount;
        if (i >= MAX_LEAVES) revert TreeFull();
        uint32 dstId = r.dstAssetIds[assetIndex];
        uint256 cm = _hash(_av(dstId, v), _hash(pB, uint256(i) | (tag << 32), TAG_R), TAG_CM);
        _insert(_side[destChainId], cm, i);
        st.leafCount = i + 1;
        st.burnedOut[assetIndex] += uint128(v);
        st.feesOut[assetIndex] += uint128(carryFee);
        emit Exited(destChainId, i, cm, dstId, v, carryFee, ciphertext);
        IMultichainAsset(_token(assetIndex)).burn(v + carryFee);
    }

    // ---------------------------------------------------------------- push

    /// @notice Send route `destChainId`'s cumulative root (permissionless, never paused).
    /// `beneficiary` is the pusher paid on the destination (§3.10). Hub chain: value 0 for an OP
    /// deposit and the mock, exactly the ticket's cost for an Arbitrum retryable (`L1ToL2`). Spoke:
    /// value 0; `gasLimit` is the L1 execution gas of the withdrawal (OP) and is ignored by Arbitrum.
    function push(
        uint256 destChainId,
        address beneficiary,
        uint64 gasLimit,
        uint256 maxSubmissionCost,
        uint256 maxFeePerGas
    ) external payable returns (RootMsg memory m) {
        (RouteInfo memory r,) = _route(destChainId);
        if (beneficiary == address(0) || gasLimit < r.minGas) revert BadParams();
        m = message(destChainId);
        m.pusher = beneficiary;
        if (onHub) {
            L1ToL2.checkValue(r.kind, gasLimit, maxSubmissionCost, maxFeePerGas);
            L1ToL2.send(
                r.kind,
                r.messenger,
                destChainId,
                r.destInbox,
                gasLimit,
                maxSubmissionCost,
                maxFeePerGas,
                beneficiary,
                abi.encodeCall(IP00lInbox.receiveRoot, (m))
            );
        } else {
            if (msg.value != 0) revert BadValue();
            bytes memory data = abi.encodeCall(IP00lHub.receiveFromL2, (m));
            if (r.kind == P00lLib.L2_OP) IL2ToL1MessagePasser(r.messenger).initiateWithdrawal(hub, gasLimit, data);
            else IArbSys(r.messenger).sendTxToL1(hub, data);
        }
        emit RootPushed(destChainId, m.root, m.leafCount, beneficiary);
    }

    /// @notice The L1 switch's state, pushed by the hub over path (i); newer sequences only.
    function receivePause(bool paused, uint64 seq) external {
        if (onHub || msg.sender != _aliasedHub) revert NotHub();
        if (seq <= pauseSeq) return;
        pauseSeq = seq;
        pausedFlag = paused;
        emit PauseReceived(paused, seq);
    }

    // ---------------------------------------------------------------- views

    /// @notice Whether new exits are accepted (the only thing a pause stops, I-M6).
    function exitsOpen() public view returns (bool) {
        if (onHub) return entrySwitch == address(0) || IEntrySwitch(entrySwitch).isOpen(_SWITCH_CHAIN);
        return !pausedFlag;
    }

    /// @notice Route `destChainId`'s root message as `push` would send it (pusher unset).
    function message(uint256 destChainId) public view returns (RootMsg memory m) {
        (RouteInfo memory r,) = _route(destChainId);
        RouteState storage st = _state[destChainId];
        m.srcChainId = block.chainid;
        m.srcOutbox = address(this);
        m.destChainId = destChainId;
        m.destPool = r.destPool;
        m.leafCount = st.leafCount;
        m.root = _root(_side[destChainId], st.leafCount);
        m.dstAssetIds = r.dstAssetIds;
        m.burnedOut = st.burnedOut;
        m.feesOut = st.feesOut;
    }

    function rootOf(uint256 destChainId) external view returns (uint256) {
        _route(destChainId);
        return _root(_side[destChainId], _state[destChainId].leafCount);
    }

    function leafCountOf(uint256 destChainId) external view returns (uint64) {
        return _state[destChainId].leafCount;
    }

    function burnedOut(uint256 destChainId, uint256 assetIndex) external view returns (uint128) {
        return _state[destChainId].burnedOut[assetIndex];
    }

    function feesOut(uint256 destChainId, uint256 assetIndex) external view returns (uint128) {
        return _state[destChainId].feesOut[assetIndex];
    }

    function routeTagOf(uint256 destChainId) external view returns (uint256 tag) {
        (, tag) = _route(destChainId);
    }

    function routeOf(uint256 destChainId) external view returns (RouteInfo memory r) {
        (r,) = _route(destChainId);
    }

    /// @notice Asset `assetIndex`'s denominations (0: unused).
    function denominations(uint256 assetIndex) external view returns (uint256[3] memory d) {
        uint256 w = _den(assetIndex);
        for (uint256 k; k < 3; ++k) {
            d[k] = (w >> (85 * k)) & ((1 << 85) - 1);
        }
    }

    // ---------------------------------------------------------------- internals

    function _route(uint256 destChainId) internal view returns (RouteInfo memory r, uint256 tag) {
        // 0 names the unused second route of a one-route outbox: never a route.
        if (destChainId == 0) revert UnknownRoute();
        if (destChainId == _r0Dest) {
            r = RouteInfo(_r0Dest, _r0Pool, _r0Inbox, _r0Kind, _r0Messenger, _r0MinGas, _unpackIds(_r0Ids));
            return (r, _r0Tag);
        }
        if (destChainId == _r1Dest) {
            r = RouteInfo(_r1Dest, _r1Pool, _r1Inbox, _r1Kind, _r1Messenger, _r1MinGas, _unpackIds(_r1Ids));
            return (r, _r1Tag);
        }
        revert UnknownRoute();
    }

    function _token(uint256 i) internal view returns (address) {
        if (i == 0) return _t0;
        if (i == 1) return _t1;
        if (i == 2) return _t2;
        return _t3;
    }

    function _den(uint256 i) internal view returns (uint256) {
        if (i == 0) return _den0;
        if (i == 1) return _den1;
        if (i == 2) return _den2;
        if (i == 3) return _den3;
        return 0;
    }

    function _isDenomination(uint256 i, uint256 v) internal view returns (bool) {
        if (v == 0) return false;
        uint256 w = _den(i);
        for (uint256 k; k < 3; ++k) {
            if ((w >> (85 * k)) & ((1 << 85) - 1) == v) return true;
        }
        return false;
    }

    /// Listed assets need at least one denomination; each below 2^85 (and so below the proof's
    /// 2^96 outflow bound); unlisted ones none.
    function _packDen(uint96[3] memory d, bool listed) internal pure returns (uint256 w) {
        bool any;
        for (uint256 k; k < 3; ++k) {
            if (d[k] >= 1 << 85) revert BadParams();
            if (d[k] != 0) any = true;
            w |= uint256(d[k]) << (85 * k);
        }
        if (any != listed) revert BadParams();
    }

    function _packIds(uint32[4] memory ids) internal pure returns (uint128 w) {
        for (uint256 i; i < 4; ++i) {
            w |= uint128(uint256(ids[i]) << (32 * i));
        }
    }

    function _unpackIds(uint128 w) internal pure returns (uint32[4] memory ids) {
        for (uint256 i; i < 4; ++i) {
            ids[i] = uint32(w >> (32 * i));
        }
    }

    function _canonical(uint256 d) internal pure returns (bool) {
        for (uint256 i; i < 8; ++i) {
            if ((d >> (32 * i)) & M32 >= P00lLib.P) return false;
        }
        return true;
    }

    function _av(uint256 asset, uint256 value) internal pure returns (uint256 d) {
        d = asset;
        for (uint256 q; q < 4; ++q) {
            d |= ((value >> (24 * q)) & 0xffffff) << (32 * (q + 1));
        }
    }

    /// The p00l's lean incremental tree (`PrivatePoolV2._insert`).
    function _insert(uint256[DEPTH + 1] storage side, uint256 leaf, uint256 index) internal {
        uint256 node = leaf;
        uint256 l;
        while ((index >> l) & 1 == 1) {
            node = _hash(side[l], node, TAG_NODE);
            unchecked {
                ++l;
            }
        }
        side[l] = node;
    }

    /// The p00l's root of the first `n` leaves (`PrivatePoolV2._pushRoot`); 0 for none.
    function _root(uint256[DEPTH + 1] storage side, uint256 n) internal view returns (uint256 acc) {
        bool started;
        for (uint256 l; (n >> l) != 0; ++l) {
            if ((n >> l) & 1 == 1) {
                uint256 s = side[l];
                if (started) {
                    acc = _hash(s, acc, TAG_NODE);
                } else {
                    acc = s;
                    started = true;
                }
            }
        }
    }

    function _hash(uint256 a, uint256 b, uint256 tag) internal view returns (uint256 r) {
        address hs = hasher;
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, a)
            mstore(add(m, 32), b)
            mstore(add(m, 64), tag)
            let ok := staticcall(gas(), hs, m, 96, m, 32)
            if iszero(and(ok, eq(returndatasize(), 32))) {
                mstore(0, 0x832d9905) // HashFailed()
                revert(28, 4)
            }
            r := mload(m)
        }
    }
}
