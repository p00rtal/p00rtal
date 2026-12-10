// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {R3Lib} from "../../registry/R3Lib.sol";
import {P00lLib, IP00lPool, IMultichainAsset, IL2ToL1MessagePasser, IArbSys} from "../P00lLib.sol";
import {RootMsgF, IP00lHubF} from "./P00lLibF.sol";

/// @notice The asset's home, read at construction (audit MC-05).
interface IHomeChain {
    function homeChainId() external view returns (uint256);
}

/// @title P00lOutboxF: the next version's spoke outbox, with front fees (DESIGN-root-fronting-v0.1 §3.3)
/// @notice A versioned copy of `P00lOutbox` (deployed, immutable, untouched) for the **next multichain
/// version**, which runs p00ls on the two spokes only (the hub chain is a hub: DESIGN-multichain-p00ls
/// "v0.1 amendment: Sepolia as hub only"). Changes:
/// - **Front fees** (§3.3; DECISIONS 2026-12-08 "Root-level fronting" (2)): an exit burns
///   `v + carryFee + frontFee`; `frontFee` must equal `v × frontFeeBps / 10,000` of its route and asset,
///   immutable (the worker's rate table, `config/fronter-rates-v0.1.json`), so the fee is a function of
///   the public `v` and adds no fingerprint (§8). The route sums it in `frontFeesOut`, which the root
///   message carries.
/// - **Spoke only, no route to the hub chain** (audit MC-02): the constructor refuses the hub chain,
///   and every route's destination must be the other spoke; an exit can never burn on a route the hub
///   would not forward.
/// - **`homeChainId`** (audit MC-05): every asset of the p00l must name the same home, a spoke of this
///   profile, given at construction; the root message carries it and the destination inbox refuses a
///   different one.
/// - Path (ii) only (`L2ToL1MessagePasser`, `ArbSys`); the pause is the hub's pushed flag (I-M6: exits
///   only, read in part 1).
/// One route (to the other spoke). Fixed denominations, the lean Poseidon2 route tree, `record` and
/// `push` as `P00lOutbox`. No owner, admin, pause of its own, upgrade or setter; every address and rate
/// is immutable (I-M7). Not audited; local testing only.
contract P00lOutboxF {
    struct Route {
        uint256 destChainId;
        address destPool;
        /// @dev `P00lLib.L2_OP` or `P00lLib.L2_ARB`.
        uint8 kind;
        address messenger;
        uint64 minGas;
        /// @dev The destination chain's token of each of this p00l's assets (0: not listed there).
        address[4] dstTokens;
        /// @dev Per asset, the front fee in basis points of `v` (≤ `MAX_FRONT_FEE_BPS`).
        uint16[4] frontFeeBps;
    }

    struct Config {
        address pool;
        address hub;
        uint256 homeChainId;
        Route route;
        uint96[3][4] denominations;
    }

    struct RouteState {
        uint64 leafCount;
        uint128[4] burnedOut;
        uint128[4] feesOut;
        uint128[4] frontFeesOut;
    }

    uint256 public constant DEPTH = 24;
    uint256 public constant MAX_LEAVES = 1 << DEPTH;
    /// @notice The largest front fee rate a deployment may set: 150 bps, above the rate table's highest
    /// mainnet ceiling (129 bps, Arbitrum -> Base pBTC). Audit RF2-01: the destination inbox refuses a
    /// front whose fee delta exceeds its burned delta at this rate (`P00lInboxF.MAX_FRONT_FEE_BPS`, the
    /// same value), so a route rate above it would make the route's honest roots unfrontable.
    uint256 public constant MAX_FRONT_FEE_BPS = 150;
    uint256 internal constant TAG_NODE = 1;
    uint256 internal constant TAG_R = 5;
    uint256 internal constant TAG_CM = 6;
    uint256 internal constant M32 = 0xffffffff;

    address public immutable pool;
    address public immutable hasher;
    address public immutable hub;
    uint256 public immutable homeChainId;
    address internal immutable _aliasedHub;
    address internal immutable _t0;
    address internal immutable _t1;
    address internal immutable _t2;
    address internal immutable _t3;
    uint256 internal immutable _den0;
    uint256 internal immutable _den1;
    uint256 internal immutable _den2;
    uint256 internal immutable _den3;

    uint256 public immutable destChainId;
    address public immutable destPool;
    uint8 internal immutable _kind;
    address internal immutable _messenger;
    uint64 internal immutable _minGas;
    uint128 internal immutable _ids;
    /// @dev Four 16-bit rates.
    uint64 internal immutable _bps;
    uint256 internal immutable _tag;

    RouteState internal _state;
    uint256[DEPTH + 1] internal _side;
    bool public pausedFlag;
    uint64 public pauseSeq;

    event Exited(
        uint256 indexed destChainId,
        uint64 leafIndex,
        uint256 commitment,
        uint32 dstAssetId,
        uint256 value,
        uint256 carryFee,
        uint256 frontFee,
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
    error BadFrontFee();
    error WrongHome();

    constructor(Config memory c) {
        uint256 id = block.chainid;
        // MC-02: p00ls on the spokes only; the hub chain runs no p00l and no outbox.
        if (!P00lLib.isSpoke(id)) revert WrongChain();
        if (c.pool == address(0) || c.hub == address(0) || IP00lPool(c.pool).outbox() != address(this)) {
            revert BadParams();
        }
        // MC-05: the home is a spoke of this profile, and every asset of the p00l names it.
        if (!P00lLib.isSpoke(c.homeChainId) || (c.homeChainId != id && !P00lLib.samePair(id, c.homeChainId))) {
            revert WrongHome();
        }
        pool = c.pool;
        hasher = IP00lPool(c.pool).hasher();
        hub = c.hub;
        homeChainId = c.homeChainId;
        _aliasedHub = R3Lib.aliasOf(c.hub);

        uint32[4] memory ids = IP00lPool(c.pool).assetIds();
        address[4] memory toks;
        for (uint256 i; i < 4; ++i) {
            if (ids[i] == 0) continue;
            toks[i] = IP00lPool(c.pool).assetToken(ids[i]);
            if (IHomeChain(toks[i]).homeChainId() != c.homeChainId) revert WrongHome();
        }
        (_t0, _t1, _t2, _t3) = (toks[0], toks[1], toks[2], toks[3]);
        _den0 = _packDen(c.denominations[0], ids[0] != 0);
        _den1 = _packDen(c.denominations[1], ids[1] != 0);
        _den2 = _packDen(c.denominations[2], ids[2] != 0);
        _den3 = _packDen(c.denominations[3], ids[3] != 0);

        Route memory r = c.route;
        _ids = _packIds(_checkRoute(r, toks, c.pool));
        uint64 bps;
        for (uint256 i; i < 4; ++i) {
            if (r.frontFeeBps[i] > MAX_FRONT_FEE_BPS || (toks[i] == address(0) && r.frontFeeBps[i] != 0)) {
                revert BadParams();
            }
            bps |= uint64(r.frontFeeBps[i]) << (16 * i);
        }
        _bps = bps;
        (destChainId, destPool, _kind, _messenger, _minGas) = (r.destChainId, r.destPool, r.kind, r.messenger, r.minGas);
        _tag = P00lLib.routeTag(id, address(this), r.destChainId, r.destPool);
    }

    /// Checks the route and returns its destination ids, derived on chain (audit R1-03/R1-04).
    function _checkRoute(Route memory r, address[4] memory srcTokens, address pool_)
        internal
        view
        returns (uint32[4] memory dstIds)
    {
        uint256 id = block.chainid;
        // MC-02: the destination is the other spoke, never the hub chain.
        if (!P00lLib.isSpoke(r.destChainId) || !P00lLib.samePair(id, r.destChainId)) revert WrongChain();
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
        if (r.kind == P00lLib.L2_OP) {
            if (!R3Lib.isLocal(id) && (!R3Lib.isOpStack(id) || r.messenger != P00lLib.OP_L2_TO_L1)) revert BadParams();
        } else if (r.kind == P00lLib.L2_ARB) {
            if (!R3Lib.isLocal(id) && (!R3Lib.isArbitrum(id) || r.messenger != P00lLib.ARB_SYS)) revert BadParams();
        } else {
            revert BadParams();
        }
        if (R3Lib.isLocal(id) && r.messenger.code.length == 0) revert BadParams();
    }

    // ---------------------------------------------------------------- exits (the p00l only)

    /// @notice An exit's part 1 checks, as a view: the pause, then `checkRoute`.
    function checkExit(
        uint256 destChainId_,
        address destPool_,
        uint256 assetIndex,
        uint256 v,
        uint256 carryFee,
        uint256 frontFee,
        uint256 pB
    ) external view {
        if (pausedFlag) revert ExitsPaused();
        checkRoute(destChainId_, destPool_, assetIndex, v, carryFee, frontFee, pB);
    }

    /// @notice The checks `record` makes, without the pause: the route, the asset carried, `v` a
    /// denomination, `frontFee` the route's rate × `v`, `pB` canonical, the route tree not full.
    function checkRoute(
        uint256 destChainId_,
        address destPool_,
        uint256 assetIndex,
        uint256 v,
        uint256,
        uint256 frontFee,
        uint256 pB
    ) public view {
        if (destChainId_ == 0 || destChainId_ != destChainId || destPool_ != destPool) revert UnknownRoute();
        if (assetIndex >= 4 || _unpackIds(_ids)[assetIndex] == 0) revert NotCarried();
        if (!_isDenomination(assetIndex, v)) revert NotDenomination();
        if (frontFee != frontFeeOf(assetIndex, v)) revert BadFrontFee();
        if (!_canonical(pB)) revert NonCanonical();
        if (_state.leafCount >= MAX_LEAVES) revert TreeFull();
    }

    /// @notice Burn, insert the route note, account. Only the p00l, in an exit's part 2, after it sent
    /// `v + carryFee + frontFee` here.
    function record(
        uint256 destChainId_,
        address destPool_,
        uint256 assetIndex,
        uint256 v,
        uint256 carryFee,
        uint256 frontFee,
        uint256 pB,
        bytes calldata ciphertext
    ) external {
        if (msg.sender != pool) revert NotPool();
        checkRoute(destChainId_, destPool_, assetIndex, v, carryFee, frontFee, pB);
        RouteState storage st = _state;
        uint64 i = st.leafCount;
        uint32 dstId = _unpackIds(_ids)[assetIndex];
        uint256 cm = _hash(_av(dstId, v), _hash(pB, uint256(i) | (_tag << 32), TAG_R), TAG_CM);
        _insert(cm, i);
        st.leafCount = i + 1;
        st.burnedOut[assetIndex] += uint128(v);
        st.feesOut[assetIndex] += uint128(carryFee);
        st.frontFeesOut[assetIndex] += uint128(frontFee);
        emit Exited(destChainId_, i, cm, dstId, v, carryFee, frontFee, ciphertext);
        IMultichainAsset(_token(assetIndex)).burn(v + carryFee + frontFee);
    }

    // ---------------------------------------------------------------- push

    /// @notice Send the route's cumulative root to the hub over the rollup's L2 → L1 path
    /// (permissionless, never paused). `gasLimit` is the L1 execution gas of an OP withdrawal (the
    /// hub's `relayProven` recomputes the withdrawal's hash with it); ignored by Arbitrum.
    function push(uint256 destChainId_, address beneficiary, uint64 gasLimit) external returns (RootMsgF memory m) {
        if (destChainId_ == 0 || destChainId_ != destChainId) revert UnknownRoute();
        if (beneficiary == address(0) || gasLimit < _minGas) revert BadParams();
        m = message(destChainId_);
        m.pusher = beneficiary;
        bytes memory data = abi.encodeCall(IP00lHubF.receiveFromL2, (m));
        if (_kind == P00lLib.L2_OP) IL2ToL1MessagePasser(_messenger).initiateWithdrawal(hub, gasLimit, data);
        else IArbSys(_messenger).sendTxToL1(hub, data);
        emit RootPushed(destChainId_, m.root, m.leafCount, beneficiary);
    }

    /// @notice The L1 switch's state, pushed by the hub; newer sequences only.
    function receivePause(bool paused, uint64 seq) external {
        if (msg.sender != _aliasedHub) revert NotHub();
        if (seq <= pauseSeq) return;
        pauseSeq = seq;
        pausedFlag = paused;
        emit PauseReceived(paused, seq);
    }

    // ---------------------------------------------------------------- views

    function exitsOpen() external view returns (bool) {
        return !pausedFlag;
    }

    /// @notice The front fee of an exit of `v` of asset `assetIndex`: `v × frontFeeBps / 10,000`.
    function frontFeeOf(uint256 assetIndex, uint256 v) public view returns (uint256) {
        return v * frontFeeBpsOf(assetIndex) / 10_000;
    }

    function frontFeeBpsOf(uint256 assetIndex) public view returns (uint256) {
        if (assetIndex >= 4) return 0;
        return (_bps >> (16 * assetIndex)) & 0xffff;
    }

    /// @notice The route's root message as `push` would send it (pusher unset).
    function message(uint256 destChainId_) public view returns (RootMsgF memory m) {
        if (destChainId_ == 0 || destChainId_ != destChainId) revert UnknownRoute();
        RouteState storage st = _state;
        m.srcChainId = block.chainid;
        m.srcOutbox = address(this);
        m.destChainId = destChainId_;
        m.destPool = destPool;
        m.homeChainId = homeChainId;
        m.leafCount = st.leafCount;
        m.root = _root(st.leafCount);
        m.dstAssetIds = _unpackIds(_ids);
        m.burnedOut = st.burnedOut;
        m.feesOut = st.feesOut;
        m.frontFeesOut = st.frontFeesOut;
    }

    function leafCountOf(uint256) external view returns (uint64) {
        return _state.leafCount;
    }

    function burnedOut(uint256, uint256 assetIndex) external view returns (uint128) {
        return _state.burnedOut[assetIndex];
    }

    function feesOut(uint256, uint256 assetIndex) external view returns (uint128) {
        return _state.feesOut[assetIndex];
    }

    function frontFeesOut(uint256, uint256 assetIndex) external view returns (uint128) {
        return _state.frontFeesOut[assetIndex];
    }

    function routeTag() external view returns (uint256) {
        return _tag;
    }

    function dstAssetIds() external view returns (uint32[4] memory) {
        return _unpackIds(_ids);
    }

    function denominations(uint256 assetIndex) external view returns (uint256[3] memory d) {
        uint256 w = _den(assetIndex);
        for (uint256 k; k < 3; ++k) {
            d[k] = (w >> (85 * k)) & ((1 << 85) - 1);
        }
    }

    // ---------------------------------------------------------------- internals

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

    function _insert(uint256 leaf, uint256 index) internal {
        uint256 node = leaf;
        uint256 l;
        while ((index >> l) & 1 == 1) {
            node = _hash(_side[l], node, TAG_NODE);
            unchecked {
                ++l;
            }
        }
        _side[l] = node;
    }

    function _root(uint256 n) internal view returns (uint256 acc) {
        bool started;
        for (uint256 l; (n >> l) != 0; ++l) {
            if ((n >> l) & 1 == 1) {
                uint256 s = _side[l];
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
