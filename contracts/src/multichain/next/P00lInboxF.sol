// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {R3Lib} from "../../registry/R3Lib.sol";
import {P00lLib, IP00lPool, IMultichainAsset} from "../P00lLib.sol";
import {RootMsgF, P00lLibF, IP00lInboxF, IP00lPoolFronting} from "./P00lLibF.sol";

/// @notice The asset's home, read at construction (audit MC-05).
interface IHomeChainOf {
    function homeChainId() external view returns (uint256);
}

/// @title P00lInboxF: the next version's inbox, with root-level fronting (DESIGN-root-fronting-v0.1 §3.2)
/// @notice A new inbox for the **next multichain version** (the deployed `P00lInbox` is immutable and
/// untouched). One inbound route per p00l in the spoke-only topology, or two; never from the hub chain
/// (audit MC-02). Canonical roots (finalized on L1, forwarded by the hub) are accepted as `P00lInbox`
/// accepts them; on top of that, a route root can be **fronted** (DECISIONS 2026-12-08, "Root-level
/// fronting" and "Fronter liquidity" D2/D3). Every route's `dstAssetIds` are **pinned** at construction
/// (audit RF-04: listed in the p00l, no duplicates); a message naming other ids is refused (`BadRoot`).
///
/// - **Two roles** (audit RF2-02), fixed at construction: the **fronters** (`fronters[2]`; the public
///   testnet lists the house fronter, DESIGN §5) front, prove and relay; the **watcher** (one key, never
///   a fronter) proves and relays every pushed count from its own nodes, and writes off (kills) any
///   segment; it cannot front.
/// - **`receiveProvisional(m, prover)`**, the aliased hub only (its `relayProven`: the root's OP
///   withdrawal is proven on L1 by `prover` against a proper, respected, not-lost game). Audit RF-05: only
///   a **listed fronter's or the watcher's proof** is stored; any other prover's message is ignored with
///   an event (a stranger can neither block nor suspend fronting). Stored by content hash at
///   `m.leafCount` if that count is above the accepted count, with which role proved it (audit RF2-05:
///   a front needs **both**, the fronter's and the watcher's proof of the same content, so a forged
///   front needs both keys, or both stacks, to fail). Two different contents at one count mark the count
///   **conflicted** (one of them is not the source's): an unfronted count can no longer be fronted; at a
///   **fronted** count (audit RF-01: recorded, not dropped as stale) the segment is **suspended** and
///   its root **revoked** in the p00l when the two roots differ. No ring write, no mint.
/// - **`front(m)`**, a **listed fronter** only (never the watcher): `m` must be the stored provisional
///   content at its count, proven by a fronter and by the watcher (RF2-05), above every accepted and
///   fronted count and at most `MAX_COUNT_GAP` leaves above them (RF2-01). For each asset slot,
///   `Δ = m.burnedOut − max(canonical burnedOut, fronted burnedOut)` is pulled from the fronter into the
///   p00l (`transferFrom`) and credited (`creditInbound`); the root enters the p00l's foreign ring flagged
///   **fronted** (`recordFrontedRoot`: claims under it wait the p00l's `FRONTED_CLAIM_DELAY`, 2 h); a
///   **segment** records the count, the content, the root, Δ, its base and its front-fee delta. Checks:
///   **Δ ≤ `rootCap`** of the asset (a fronter's loss on one root is at most this), and **Σ Δ in any 24 h
///   ≤ `dayCap`** of the asset on this route (audit RF-06: a rolling sum over 25 hourly buckets, so any
///   24 h, indeed any 24 h aligned to the hour plus the current hour, is within the cap), and the
///   **front-fee delta ≤ Δ × `MAX_FRONT_FEE_BPS` / 10,000** per slot (RF2-01: the outbox's own bound,
///   which every honest root meets).
/// - **`receiveRoot(m)`** (canonical), as `P00lInbox`, with one change to the mint: the p00l is minted
///   only the burned value **above** what the canonical and the fronted roots already put in it
///   (`m.burnedOut − max(canonical, fronted)`); front fees above what was fronted go to the carriers as
///   carry fees do. Then, if an open or written-off segment sits at `m.leafCount` (also when `m` is stale
///   for acceptance: I-M5's "ignore" no longer applies to a settling message):
///   - same content: the segment **settles**: Δ + its front-fee delta are minted to its fronter (also
///     after a write-off: audit RF-07, exactly once);
///   - other content: the segment **fails** (the fronted root was not the source's): its root is
///     revoked in the p00l (RF-01).
///   Failed segments' ranges not yet covered by the canonical sums are minted to the p00l as the sums
///   pass them (audit RF-02: `_sweepOwed`, also `sweep` by anyone). Audit RF2-01: every canonical accept
///   also checks the unresolved segments it **passed** (counts below its own, up to `MAX_SCAN`, also
///   `scan` by anyone): one whose top burned sum exceeds the canonical sums in any slot is not the
///   source's and **fails**; a written-off one the canonical sums cover **fails** too (its range is
///   minted to the p00l); an open one waits for its own count's root (it may be late).
/// - **`writeOff(route, k)`** (audit RF-07, RF2-01, RF2-02). A **kill** (the watcher, on any segment, or
///   the segment's own fronter, at any time) is final: the root is revoked, Δ is the fronter's loss and
///   the segment **fails** at once (its range goes to the p00l as the canonical sums cover it; a latest
///   segment also gives the fronted count and sums back, so fronting goes on). An **expiry** (anyone,
///   `SETTLE_TIMEOUT` = 14 days after the front, DECISIONS (3)) revokes the root and books the loss but
///   **mints nothing**: the canonical root at its count still settles it (Δ repaid, the loss reversed)
///   or fails it, unless a canonical root above its count covers or contradicts it first (it fails); an
///   expiry of a segment the canonical sums already passed fails it at once.
/// A failed segment's Δ is the fronter's loss. The canonical value of its range is minted to the p00l
/// as the canonical sums cover it (so the p00l holds the canonical value even if claims under the
/// fronted root drew the fronter's Δ); its front fees are minted to nobody.
///
/// Accounting (per route and slot): `poolMinted + fronterRepaid + failedMinted ≤ canonical burnedOut`
/// (mints never exceed the source's burns, I-M2); every unit of the canonical burns is minted once:
/// to the p00l, or to the fronter of the settled segment that covers it; each segment settles or fails
/// once (an expiry is not final; a kill is). When the latest live segment fails, the fronted count and
/// sums go back to what they were before its front (RF2-01), so one forged front cannot end fronting.
/// No owner, admin, pause, upgrade or setter; every address, fronter, route id and cap is immutable
/// (I-M7). Never paused (I-M6). Not audited; local testing only.
contract P00lInboxF is IP00lInboxF {
    using SafeERC20 for IERC20;

    struct InRoute {
        uint256 srcChainId;
        address srcOutbox;
        /// @dev RF-04: the source outbox's `dstAssetIds` (each listed in the p00l or 0, no duplicates).
        uint32[4] dstAssetIds;
    }

    struct Config {
        address pool;
        address hub;
        uint256 homeChainId;
        InRoute r0;
        /// @dev `srcChainId` 0: one route.
        InRoute r1;
        /// @dev The listed fronters (front, prove, relay; RF-05); `fronters[0]` required (the house), 0
        /// for an unused slot.
        address[2] fronters;
        /// @dev RF2-02/RF2-05: the watcher (proves, relays, kills; never fronts). Required, not a fronter.
        address watcher;
        /// @dev Per asset of the p00l (its `assetIds()` order), token units: Δ of one fronted root, and
        /// Σ Δ fronted per route in any 24 hours. 0 for an unlisted asset; a listed asset with `rootCap`
        /// 0 cannot be fronted.
        uint128[4] rootCap;
        uint128[4] dayCap;
    }

    struct RouteState {
        /// @dev Canonical: the last accepted count, when, how many.
        uint64 leafCount;
        uint64 acceptedAt;
        uint32 accepted;
        /// @dev The latest live fronted count (RF2-01: back to the previous one when its segment fails).
        uint64 frontedCount;
        /// @dev Canonical cumulative sums accepted (`burnedOut` = mintedIn's bound, I-M2).
        uint128[4] burnedOut;
        uint128[4] feesOut;
        uint128[4] frontFeesOut;
        /// @dev The fronted roots' cumulative sums (the latest fronted provisional's).
        uint128[4] frontedIn;
        uint128[4] frontedFees;
    }

    /// @dev Value counters per route and slot, for the accounting checks.
    struct Book {
        uint128[4] poolMinted;
        uint128[4] frontedSum;
        uint128[4] fronterRepaid;
        /// @dev Failed segments' ranges minted to the p00l (at the failure and by later sweeps).
        uint128[4] failedMinted;
        /// @dev Δ of the failed and written-off segments (a late settlement takes it back).
        uint128[4] failedLoss;
        /// @dev Carry fees and unfronted front fees minted to carriers; front fees minted to fronters.
        uint128[4] carrierFees;
        uint128[4] fronterFees;
    }

    struct Provisional {
        bytes32 content;
        uint64 at;
        bool conflicted;
        /// @dev RF2-05: the content was proven by a listed fronter, and by the watcher.
        bool byFronter;
        bool byWatcher;
    }

    enum Status {
        None,
        Open,
        Settled,
        Failed,
        WrittenOff
    }

    struct Segment {
        uint64 leafCount;
        uint64 at;
        Status status;
        /// @dev RF-01: a conflicting provisional root arrived; the root is revoked.
        bool suspended;
        address fronter;
        /// @dev RF2-01: `frontedCount` before this front (restored when this segment fails as the latest).
        uint64 prevCount;
        bytes32 content;
        /// @dev The fronted root (RF-01: revoked by root in the p00l).
        uint256 root;
        uint128[4] base;
        uint128[4] delta;
        uint128[4] feeDelta;
    }

    /// @notice Anyone may write an open segment off this long after its front (DECISIONS (3): about
    /// twice the slowest route, Arbitrum One's 6.4 days); a listed key at any time. Not final (RF-07).
    uint256 public constant SETTLE_TIMEOUT = 14 days;
    /// @notice RF-06: the day cap's rolling window, in hourly buckets: the current hour and the 24 before.
    uint256 public constant WINDOW_BUCKETS = 25;
    /// @notice RF-02: failed segments with a range still to mint, swept on every canonical accept;
    /// more wait for `sweep`.
    uint256 public constant MAX_OWED = 4;
    /// @notice RF2-01: the largest front fee rate an honest root can carry (`P00lOutboxF.MAX_FRONT_FEE_BPS`):
    /// per slot, a front's fee delta × 10,000 ≤ its Δ × this (a sum of rounded-down fees never exceeds the
    /// rate times the sum of the transfers).
    uint256 public constant MAX_FRONT_FEE_BPS = 150;
    /// @notice RF2-01: a front's count is at most this many leaves above the accepted and fronted counts.
    /// Counts are leaves (exits), not pushes. At the model's $100k/day the route carries ~12 transfers/h
    /// (~6 a 30-min root), so 4,096 leaves is ~14 days of route volume: an honest fronter that pauses (a
    /// spent day cap: 24 h) stays within it up to ~170 transfers/h, and the canonical count alone covers
    /// the canonical lag (5-6.4 days) up to ~27-34 transfers/h. A forged front (both keys failing) lies at
    /// most 4,096 exits ahead of the frontier, so the canonical sums pass and resolve it.
    uint64 public constant MAX_COUNT_GAP = 4096;
    /// @notice RF2-01: passed segments a canonical accept checks; more wait for the next or for `scan`.
    uint256 public constant MAX_SCAN = 8;
    /// @dev The p00l's `foreignRootState` values the inbox writes (`PrivatePoolV2XF.ROOT_REVOKED`, 0).
    uint8 internal constant _REVOKED = 2;
    uint8 internal constant _RESTORED = 0;

    address public immutable pool;
    address public immutable hub;
    uint256 public immutable homeChainId;
    address public immutable fronter0;
    address public immutable fronter1;
    address public immutable watcher;
    uint256 internal immutable _src0;
    address internal immutable _out0;
    address internal immutable _sender0;
    uint256 internal immutable _src1;
    address internal immutable _out1;
    address internal immutable _sender1;
    address internal immutable _aliasedHub;
    /// @dev The p00l's ids, the routes' pinned ids (RF-04) and the caps, packed: four 32-bit ids; per
    /// asset two 128-bit caps.
    uint128 internal immutable _poolIds;
    uint128 internal immutable _rids0;
    uint128 internal immutable _rids1;
    uint256 internal immutable _cap0;
    uint256 internal immutable _cap1;
    uint256 internal immutable _cap2;
    uint256 internal immutable _cap3;

    mapping(uint256 route => RouteState) internal _state;
    mapping(uint256 route => Book) internal _book;
    mapping(uint256 route => mapping(uint64 leafCount => Provisional)) public provisional;
    mapping(uint256 route => Segment[]) internal _segs;
    /// @dev Segment index + 1 at a count (0: none).
    mapping(uint256 route => mapping(uint64 leafCount => uint256)) public segmentAt;
    /// @dev RF-06, per route and asset of the p00l: Σ Δ of the live buckets (128 bits) and the hour of
    /// the last front (above), and the buckets (hour << 128 | Σ Δ fronted in that hour).
    mapping(uint256 route => mapping(uint256 j => uint256)) internal _win;
    mapping(uint256 route => mapping(uint256 j => uint256[WINDOW_BUCKETS])) internal _bucket;
    /// @dev RF-02: per failed segment, the part of its range per slot not yet minted to the p00l, and
    /// the segments (index + 1) the canonical accept sweeps.
    mapping(uint256 route => mapping(uint256 k => uint128[4])) internal _owedLeft;
    mapping(uint256 route => uint64[MAX_OWED]) internal _owed;
    /// @dev RF2-01: segments below this index are resolved or were checked against a canonical root
    /// above their count.
    mapping(uint256 route => uint256) public scanCursor;
    /// @notice RF2-06: the roots accepted canonically on each route. The p00l's revocation is by root
    /// value, so a segment carrying a canonical root (a forged front that copies one) never revokes it,
    /// and a front of a canonical root is refused.
    mapping(uint256 route => mapping(uint256 root => bool)) public canonicalRoot;

    event RootAccepted(
        uint8 indexed route, uint256 root, uint64 leafCount, address pusher, address forwarder, uint64 acceptedAt
    );
    event RootStale(uint8 indexed route, uint256 root, uint64 leafCount);
    event CarryFeePaid(uint8 indexed route, uint32 assetId, address payee, uint256 amount);
    event SlotUnlisted(uint8 indexed route, uint256 slot, uint32 assetId, uint128 burnedOut, uint128 feesOut);
    event ProvisionalStored(uint8 indexed route, uint64 leafCount, bytes32 content);
    event ProvisionalStale(uint8 indexed route, uint64 leafCount);
    event ProvisionalConflict(uint8 indexed route, uint64 leafCount, bytes32 stored, bytes32 received);
    /// @notice RF-05: a provisional root proven by an address that is not a listed fronter (an alarm for
    /// the house when its content differs from the stored one; never stored).
    event ProvisionalIgnored(uint8 indexed route, uint64 leafCount, bytes32 content, address prover);
    /// @notice RF2-05: a listed key's proof of the stored content at `leafCount` (`byWatcher`: the
    /// watcher's; else a fronter's). A front needs one of each.
    event ProvisionalProven(uint8 indexed route, uint64 leafCount, bytes32 content, address prover, bool byWatcher);
    event Fronted(uint8 indexed route, uint256 indexed segment, uint64 leafCount, address fronter, uint128[4] delta);
    event SegmentSettled(uint8 indexed route, uint256 indexed segment, address fronter, uint128[4] repaid, uint128[4] fees);
    event SegmentFailed(uint8 indexed route, uint256 indexed segment, bool writtenOff, uint128[4] mintedToPool);
    event SegmentSuspended(uint8 indexed route, uint256 indexed segment, bytes32 conflicting);
    event SegmentWrittenOff(uint8 indexed route, uint256 indexed segment, address by);
    event OwedMinted(uint8 indexed route, uint256 indexed segment, uint128[4] mintedToPool);
    event OwedUnlisted(uint8 indexed route, uint256 indexed segment);

    error WrongChain();
    error BadParams();
    error UnknownRoute();
    error NotRouteSender();
    error WrongDestination();
    error BadRoot();
    error WrongHome();
    error NotFronter();
    error NoProvisional();
    error Conflicted();
    error NotAbove();
    error NothingToFront();
    error NotListed();
    error RootCapExceeded();
    error DayCapExceeded();
    error NotOpen();
    error TooEarly();
    error NothingOwed();
    /// @notice RF2-05: the count's content lacks the fronter's or the watcher's proof.
    error NeedsBothProofs();
    /// @notice RF2-01: the count is more than `MAX_COUNT_GAP` above the accepted and fronted counts.
    error TooFarAhead();
    /// @notice RF2-01: a slot's front-fee delta exceeds its Δ at `MAX_FRONT_FEE_BPS`.
    error FeeCapExceeded();

    constructor(Config memory c) {
        uint256 id = block.chainid;
        // MC-02: p00ls on the spokes only; no inbound route from the hub chain.
        if (!P00lLib.isSpoke(id)) revert WrongChain();
        if (c.pool == address(0) || c.hub == address(0) || IP00lPool(c.pool).inbox() != address(this)) revert BadParams();
        bool two = c.r1.srcChainId != 0;
        if (!_spokePair(id, c.r0.srcChainId) || (two && !_spokePair(id, c.r1.srcChainId))) revert WrongChain();
        if (c.r0.srcChainId == c.r1.srcChainId || c.r0.srcOutbox == address(0) || (two && c.r1.srcOutbox == address(0))) {
            revert BadParams();
        }
        if (!R3Lib.isLocal(id)) {
            address own = IP00lPool(c.pool).outbox();
            if (c.r0.srcOutbox != own || (two && c.r1.srcOutbox != own)) revert BadParams();
        }
        // MC-05: the home is a spoke of this profile, and every asset of the p00l names it.
        if (!P00lLib.isSpoke(c.homeChainId) || (c.homeChainId != id && !P00lLib.samePair(id, c.homeChainId))) {
            revert WrongHome();
        }
        if (c.fronters[0] == address(0) || c.fronters[0] == c.fronters[1]) revert BadParams();
        if (c.watcher == address(0) || c.watcher == c.fronters[0] || c.watcher == c.fronters[1]) revert BadParams();
        uint32[4] memory ids = IP00lPool(c.pool).assetIds();
        uint256[4] memory caps;
        for (uint256 j; j < 4; ++j) {
            if (ids[j] == 0) {
                if (c.rootCap[j] != 0 || c.dayCap[j] != 0) revert BadParams();
                continue;
            }
            if (IHomeChainOf(IP00lPool(c.pool).assetToken(ids[j])).homeChainId() != c.homeChainId) revert WrongHome();
            if (c.rootCap[j] > c.dayCap[j]) revert BadParams();
            caps[j] = uint256(c.rootCap[j]) | (uint256(c.dayCap[j]) << 128);
        }
        pool = c.pool;
        hub = c.hub;
        homeChainId = c.homeChainId;
        (fronter0, fronter1, watcher) = (c.fronters[0], c.fronters[1], c.watcher);
        _aliasedHub = R3Lib.aliasOf(c.hub);
        (_src0, _out0, _sender0) = (c.r0.srcChainId, c.r0.srcOutbox, _aliasedHub);
        if (two) (_src1, _out1, _sender1) = (c.r1.srcChainId, c.r1.srcOutbox, _aliasedHub);
        uint128 w = _pack(ids);
        _poolIds = w;
        // RF-04: off the local anvils the source outbox is this p00l's address with the same tokens, so
        // its ids are this p00l's ids in this p00l's order.
        bool same = !R3Lib.isLocal(id);
        _rids0 = _pinIds(ids, c.r0.dstAssetIds, same ? w : 0);
        if (two) _rids1 = _pinIds(ids, c.r1.dstAssetIds, same ? w : 0);
        (_cap0, _cap1, _cap2, _cap3) = (caps[0], caps[1], caps[2], caps[3]);
    }

    function _spokePair(uint256 a, uint256 b) internal pure returns (bool) {
        return P00lLib.isSpoke(b) && P00lLib.samePair(a, b);
    }

    /// RF-04: a route's ids, each listed in the p00l or 0, no duplicates, at least one; equal to `must`
    /// when it is not 0.
    function _pinIds(uint32[4] memory poolIds, uint32[4] memory r, uint128 must) internal pure returns (uint128 w) {
        for (uint256 i; i < 4; ++i) {
            if (r[i] == 0) continue;
            if (!_listed(poolIds, r[i])) revert BadParams();
            for (uint256 j; j < i; ++j) {
                if (r[j] == r[i]) revert BadParams();
            }
        }
        w = _pack(r);
        if (w == 0 || (must != 0 && w != must)) revert BadParams();
    }

    // ---------------------------------------------------------------- provisional (relayed proven roots)

    /// @inheritdoc IP00lInboxF
    function receiveProvisional(RootMsgF calldata m, address prover) external {
        uint8 route = _routeOf(m);
        if (msg.sender != _aliasedHub) revert NotRouteSender();
        _checkDest(m);
        bytes32 h = P00lLibF.contentHash(m);
        // RF-05: only a listed fronter's or the watcher's proof counts; a stranger's is an alarm, never
        // state.
        bool byWatcher = prover != address(0) && prover == watcher;
        if (!byWatcher && !_isFronter(prover)) {
            emit ProvisionalIgnored(route, m.leafCount, h, prover);
            return;
        }
        _checkIds(route, m);
        RouteState storage st = _state[route];
        // RF-01: a count at or below the fronted one is still recorded (a conflict there is the alarm);
        // only a canonically accepted count is stale.
        if (m.leafCount <= st.leafCount) {
            emit ProvisionalStale(route, m.leafCount);
            return;
        }
        if (m.leafCount > 1 << 24) revert BadRoot();
        Provisional storage p = provisional[route][m.leafCount];
        if (p.at == 0) {
            (p.content, p.at) = (h, uint64(block.timestamp));
            emit ProvisionalStored(route, m.leafCount, h);
        }
        if (p.content == h) {
            // RF2-05: record which role proved it (once each).
            if (byWatcher ? p.byWatcher : p.byFronter) return;
            if (byWatcher) p.byWatcher = true;
            else p.byFronter = true;
            emit ProvisionalProven(route, m.leafCount, h, prover, byWatcher);
            return;
        }
        if (!p.conflicted) {
            p.conflicted = true;
            emit ProvisionalConflict(route, m.leafCount, p.content, h);
        }
        // RF-01: a fronted root with another content at its count: suspend it (revoke its root) unless
        // the two roots are the same tree (then only the sums differ: the fronter's risk, not the p00l's).
        uint256 k1 = segmentAt[route][m.leafCount];
        if (k1 == 0) return;
        Segment storage s = _segs[route][k1 - 1];
        if (s.suspended || s.root == m.root || (s.status != Status.Open && s.status != Status.WrittenOff)) return;
        s.suspended = true;
        emit SegmentSuspended(route, k1 - 1, h);
        if (s.status == Status.Open) _revoke(route, s.root);
    }

    // ---------------------------------------------------------------- front

    /// @notice Front the provisional root `m` (its full message, as relayed; proven by a fronter and by
    /// the watcher): pull Δ per asset from the caller (a listed fronter, who approved this inbox) into
    /// the p00l, credit it, and put the root in the p00l's foreign ring, flagged fronted. Returns the
    /// segment's index.
    function front(RootMsgF calldata m) external returns (uint256 k) {
        if (!_isFronter(msg.sender)) revert NotFronter();
        uint8 route = _routeOf(m);
        _checkDest(m);
        _checkIds(route, m);
        Provisional storage p = provisional[route][m.leafCount];
        if (p.at == 0) revert NoProvisional();
        if (p.conflicted) revert Conflicted();
        bytes32 h = P00lLibF.contentHash(m);
        if (p.content != h) revert NoProvisional();
        if (!p.byFronter || !p.byWatcher) revert NeedsBothProofs();
        // RF2-06: a canonical root is claimable already; flagging it fronted would only delay it.
        if (canonicalRoot[route][m.root]) revert BadRoot();
        RouteState storage st = _state[route];
        uint64 above = st.leafCount > st.frontedCount ? st.leafCount : st.frontedCount;
        if (m.leafCount <= above) revert NotAbove();
        if (m.leafCount > above + MAX_COUNT_GAP) revert TooFarAhead();

        Segment memory s;
        s.leafCount = m.leafCount;
        s.at = uint64(block.timestamp);
        s.status = Status.Open;
        s.fronter = msg.sender;
        s.prevCount = st.frontedCount;
        s.content = h;
        s.root = m.root;
        uint32[4] memory poolIds = _unpack(_poolIds);
        uint256[4] memory poolIndex;
        uint256 hour = block.timestamp / 1 hours;
        bool any;
        for (uint256 i; i < 4; ++i) {
            uint128 hw = _max(st.burnedOut[i], st.frontedIn[i]);
            uint128 fhw = _max(st.frontFeesOut[i], st.frontedFees[i]);
            // Cumulative: a root below what is already accepted or fronted is not the source's.
            if (m.burnedOut[i] < hw || m.frontFeesOut[i] < fhw) revert BadRoot();
            s.base[i] = hw;
            s.delta[i] = m.burnedOut[i] - hw;
            s.feeDelta[i] = m.frontFeesOut[i] - fhw;
            // RF2-01: the fee delta is bounded by the burned delta at the highest honest rate.
            if (uint256(s.feeDelta[i]) * 10_000 > uint256(s.delta[i]) * MAX_FRONT_FEE_BPS) revert FeeCapExceeded();
            if (s.delta[i] == 0 && s.feeDelta[i] == 0) continue;
            // RF-04: the ids are the route's (pinned, no duplicates), so each asset has one slot.
            uint256 j = _poolIndex(poolIds, m.dstAssetIds[i]);
            poolIndex[i] = j;
            uint256 cap = _cap(j);
            uint128 rootCap = uint128(cap);
            if (rootCap == 0) revert NotListed();
            if (s.delta[i] > rootCap) revert RootCapExceeded();
            if (s.delta[i] == 0) continue;
            _windowAdd(route, j, s.delta[i], cap >> 128, hour);
            any = true;
        }
        if (!any) revert NothingToFront();
        st.frontedCount = m.leafCount;
        st.frontedIn = m.burnedOut;
        st.frontedFees = m.frontFeesOut;
        Book storage b = _book[route];
        for (uint256 i; i < 4; ++i) {
            b.frontedSum[i] += s.delta[i];
        }
        k = _segs[route].length;
        _segs[route].push(s);
        segmentAt[route][m.leafCount] = k + 1;
        emit Fronted(route, k, m.leafCount, msg.sender, s.delta);

        IP00lPoolFronting(pool).recordFrontedRoot(route, m.root, m.leafCount);
        for (uint256 i; i < 4; ++i) {
            if (s.delta[i] == 0) continue;
            uint32 aid = poolIds[poolIndex[i]];
            IERC20(IP00lPool(pool).assetToken(aid)).safeTransferFrom(msg.sender, pool, s.delta[i]);
            IP00lPool(pool).creditInbound(aid, s.delta[i]);
        }
    }

    /// RF-06: add `d` to the rolling 25-bucket sum of route `route`, asset `j`, at hour `hour`; the sum
    /// (every front of the current hour and the 24 before) must stay within `dayCap`.
    function _windowAdd(uint8 route, uint256 j, uint128 d, uint256 dayCap, uint256 hour) internal {
        uint256 sum = _rolled(route, j, hour);
        sum += d;
        if (sum > dayCap) revert DayCapExceeded();
        _win[route][j] = (hour << 128) | sum;
        uint256 slot = hour % WINDOW_BUCKETS;
        uint256 bk = _bucket[route][j][slot];
        uint256 held = bk >> 128 == hour ? uint128(bk) : 0;
        _bucket[route][j][slot] = (hour << 128) | (held + d);
    }

    /// The rolling sum at `hour`: the stored sum less the buckets that left the window since the last
    /// front (each hour's bucket is evicted once, when the window passes it).
    function _rolled(uint8 route, uint256 j, uint256 hour) internal view returns (uint256 sum) {
        uint256 wv = _win[route][j];
        sum = uint128(wv);
        uint256 last = wv >> 128;
        if (sum == 0 || hour == last) return sum;
        if (hour - last >= WINDOW_BUCKETS) return 0;
        for (uint256 x = last + 1; x <= hour; ++x) {
            if (x < WINDOW_BUCKETS) continue;
            uint256 bk = _bucket[route][j][x % WINDOW_BUCKETS];
            if (bk >> 128 == x - WINDOW_BUCKETS) sum -= uint128(bk);
        }
    }

    // ---------------------------------------------------------------- canonical roots, settlement

    /// @inheritdoc IP00lInboxF
    function receiveRoot(RootMsgF calldata m) external {
        uint8 route = _routeOf(m);
        if (msg.sender != (route == 0 ? _sender0 : _sender1)) revert NotRouteSender();
        _checkDest(m);
        _checkIds(route, m);
        RouteState storage st = _state[route];
        if (m.leafCount > st.leafCount) {
            _accept(route, st, m);
        } else {
            emit RootStale(route, m.root, m.leafCount);
        }
        uint256 k1 = segmentAt[route][m.leafCount];
        if (k1 == 0) return;
        Status status = _segs[route][k1 - 1].status;
        if (status != Status.Open && status != Status.WrittenOff) return;
        if (_segs[route][k1 - 1].content == P00lLibF.contentHash(m)) _settle(route, k1 - 1);
        else _fail(route, k1 - 1, m.root);
    }

    function _accept(uint8 route, RouteState storage st, RootMsgF calldata m) internal {
        if (m.leafCount > 1 << 24 || m.pusher == address(0)) revert BadRoot();
        uint128[4] memory dPool;
        uint128[4] memory dFee;
        address[4] memory token;
        uint32[4] memory listed = _unpack(_poolIds);
        for (uint256 i; i < 4; ++i) {
            if (m.burnedOut[i] < st.burnedOut[i] || m.feesOut[i] < st.feesOut[i] || m.frontFeesOut[i] < st.frontFeesOut[i])
            {
                revert BadRoot();
            }
            uint128 dB = m.burnedOut[i] - st.burnedOut[i];
            uint128 dF = m.feesOut[i] - st.feesOut[i];
            uint128 dFF = m.frontFeesOut[i] - st.frontFeesOut[i];
            if (dB == 0 && dF == 0 && dFF == 0) continue;
            uint32 aid = m.dstAssetIds[i];
            if (aid == 0 || !_listed(listed, aid)) {
                // R1-04: skipped, sums not advanced (the value stays in flight).
                emit SlotUnlisted(route, i, aid, m.burnedOut[i], m.feesOut[i]);
                continue;
            }
            token[i] = IP00lPool(pool).assetToken(aid);
            // The p00l already holds what the canonical and fronted roots put there: mint above it.
            uint128 hw = _max(st.burnedOut[i], st.frontedIn[i]);
            if (m.burnedOut[i] > hw) dPool[i] = m.burnedOut[i] - hw;
            // Front fees above the fronted roots' were fronted by no one: the carriers'.
            uint128 fhw = _max(st.frontFeesOut[i], st.frontedFees[i]);
            dFee[i] = dF + (m.frontFeesOut[i] > fhw ? m.frontFeesOut[i] - fhw : 0);
            st.burnedOut[i] = m.burnedOut[i];
            st.feesOut[i] = m.feesOut[i];
            st.frontFeesOut[i] = m.frontFeesOut[i];
            _book[route].poolMinted[i] += dPool[i];
            _book[route].carrierFees[i] += dFee[i];
        }
        st.leafCount = m.leafCount;
        st.acceptedAt = uint64(block.timestamp);
        canonicalRoot[route][m.root] = true;
        st.accepted += 1;
        emit RootAccepted(route, m.root, m.leafCount, m.pusher, m.forwarder, uint64(block.timestamp));

        IP00lPool(pool).recordForeignRoot(route, m.root, m.leafCount);
        for (uint256 i; i < 4; ++i) {
            uint32 aid = m.dstAssetIds[i];
            if (dPool[i] != 0) {
                IMultichainAsset(token[i]).mint(pool, dPool[i]);
                IP00lPool(pool).creditInbound(aid, dPool[i]);
            }
            if (dFee[i] != 0) _payFees(route, aid, token[i], dFee[i], m.pusher, m.forwarder);
        }
        _scan(route);
        _sweepOwed(route);
    }

    /// RF2-01: check the unresolved segments the canonical count has passed (up to `MAX_SCAN` from the
    /// cursor). Unresolved segments are in count order (a new front is above every live count, and a
    /// failed latest one gives the count back), so the scan stops at the first one above the count. A
    /// passed segment whose top burned sum exceeds the canonical sums in a slot is not the source's
    /// (the sums are cumulative): it fails. A passed written-off one is covered: it fails (its range to
    /// the p00l). A passed open one waits for its own count's root, which may come late (stale).
    function _scan(uint8 route) internal {
        Segment[] storage segs = _segs[route];
        RouteState storage st = _state[route];
        uint256 n = segs.length;
        uint256 k = scanCursor[route];
        if (k >= n) return;
        uint256 end = n - k > MAX_SCAN ? k + MAX_SCAN : n;
        uint64 c = st.leafCount;
        for (; k < end; ++k) {
            Segment storage s = segs[k];
            Status status = s.status;
            if (status != Status.Open && status != Status.WrittenOff) continue;
            if (s.leafCount > c) break;
            if (s.leafCount == c) continue; // the canonical root at its count settles or fails it
            bool bad = status == Status.WrittenOff;
            for (uint256 i; i < 4 && !bad; ++i) {
                bad = st.burnedOut[i] < s.base[i] + s.delta[i];
            }
            if (bad) _fail(route, k, 0);
        }
        scanCursor[route] = k;
    }

    /// @notice RF2-01: run the passed-segment check of the canonical accept again (anyone), for
    /// segments beyond the `MAX_SCAN` it checks.
    function scan(uint8 route) external {
        if (route > 1) revert UnknownRoute();
        _scan(route);
    }

    /// The canonical content at the segment's count matched: Δ + its front fees to the fronter (also
    /// after a write-off, RF-07: the loss is taken back), and a revoked root restored.
    function _settle(uint8 route, uint256 k) internal {
        Segment storage s = _segs[route][k];
        RouteState storage st = _state[route];
        // The canonical sums must cover the segment (cumulative and the same source: always, for a
        // matching content; checked so a mint never exceeds what was accepted).
        for (uint256 i; i < 4; ++i) {
            if (st.burnedOut[i] < s.base[i] + s.delta[i]) return;
        }
        bool late = s.status == Status.WrittenOff;
        bool revoked = late || s.suspended;
        s.status = Status.Settled;
        Book storage b = _book[route];
        uint128[4] memory delta = s.delta;
        uint128[4] memory fees = s.feeDelta;
        address fronter = s.fronter;
        for (uint256 i; i < 4; ++i) {
            b.fronterRepaid[i] += delta[i];
            b.fronterFees[i] += fees[i];
            if (late) b.failedLoss[i] -= delta[i];
        }
        emit SegmentSettled(route, k, fronter, delta, fees);
        if (revoked) IP00lPoolFronting(pool).setForeignRootState(route, s.root, _RESTORED);
        uint32[4] memory ids = _routeIds(route);
        for (uint256 i; i < 4; ++i) {
            if (delta[i] == 0 && fees[i] == 0) continue;
            // A slot with a nonzero Δ or fee was checked listed at the front.
            IMultichainAsset(IP00lPool(pool).assetToken(ids[i])).mint(fronter, uint256(delta[i]) + fees[i]);
        }
    }

    /// The segment is not the source's (the canonical content at its count differs, a canonical root
    /// above it contradicts or covers it, or a kill): Δ is the fronter's loss; the part of its range the
    /// canonical sums cover is minted to the p00l now, the rest as they pass it (RF-02); the root is
    /// revoked unless it is the canonical root `canonRoot` (RF-01).
    function _fail(uint8 route, uint256 k, uint256 canonRoot) internal {
        Segment storage s = _segs[route][k];
        RouteState storage st = _state[route];
        bool writtenOff = s.status == Status.WrittenOff;
        bool revoked = writtenOff || s.suspended;
        s.status = Status.Failed;
        Book storage b = _book[route];
        uint128[4] memory toPool;
        // The latest live segment (RF2-01: the fronted count is its count; no unresolved segment sits
        // above it): the fronted count and sums go back to what they were before its front, so the
        // canonical roots mint the rest of its range to the p00l as they arrive and fronting goes on.
        // An earlier one: a later segment sits on its top, so the rest of its range is owed to the p00l
        // (RF-02).
        bool last = st.frontedCount == s.leafCount;
        bool owed;
        for (uint256 i; i < 4; ++i) {
            uint128 top = s.base[i] + s.delta[i];
            uint128 covered = st.burnedOut[i] < top ? st.burnedOut[i] : top;
            if (covered < s.base[i]) covered = s.base[i];
            toPool[i] = covered - s.base[i];
            b.failedMinted[i] += toPool[i];
            if (!writtenOff) b.failedLoss[i] += s.delta[i];
            if (last) {
                st.frontedIn[i] = s.base[i];
                // The fees before its front, or (saturated) below the canonical fees when a failed
                // segment above had based its fees on them: `max(canonical, fronted)` is the same.
                uint128 ff = st.frontedFees[i];
                st.frontedFees[i] = ff > s.feeDelta[i] ? ff - s.feeDelta[i] : 0;
            } else if (top > covered) {
                _owedLeft[route][k][i] = top - covered;
                owed = true;
            }
        }
        if (last) st.frontedCount = s.prevCount;
        emit SegmentFailed(route, k, writtenOff, toPool);
        if (canonRoot != s.root) {
            if (!revoked) _revoke(route, s.root);
        } else if (revoked) {
            IP00lPoolFronting(pool).setForeignRootState(route, s.root, _RESTORED);
        }
        if (owed) _listOwed(route, k);
        _mintToPool(route, toPool);
    }

    /// @notice Write segment `k` off: its root is revoked and Δ booked as the fronter's loss.
    /// - A **kill** (RF2-01/RF2-02): the watcher (any segment) or the segment's own fronter, at any time,
    ///   on an open or expired segment. Final: the segment fails now (`_fail`: the covered part of its
    ///   range minted to the p00l, the rest as the canonical sums pass it; a latest segment gives the
    ///   fronted count and sums back, so fronting goes on). The watcher's judgment that the root is not
    ///   the source's; an honest segment killed by mistake is the fronter's loss.
    /// - An **expiry** (RF-07): anyone, `SETTLE_TIMEOUT` after the front, on an open segment. Mints
    ///   nothing: the canonical root at its count still settles it (Δ repaid) or fails it, unless a
    ///   canonical root above its count covers or contradicts it first (`_scan`: it fails); a segment the
    ///   canonical count has already passed fails at once.
    function writeOff(uint8 route, uint256 k) external {
        if (k >= _segs[route].length) revert NotOpen();
        Segment storage s = _segs[route][k];
        Status status = s.status;
        bool kill = msg.sender == watcher || msg.sender == s.fronter;
        if (status != Status.Open && (!kill || status != Status.WrittenOff)) revert NotOpen();
        if (!kill && block.timestamp < uint256(s.at) + SETTLE_TIMEOUT) revert TooEarly();
        if (status == Status.Open) {
            s.status = Status.WrittenOff;
            Book storage b = _book[route];
            for (uint256 i; i < 4; ++i) {
                b.failedLoss[i] += s.delta[i];
            }
            emit SegmentWrittenOff(route, k, msg.sender);
            if (!s.suspended) _revoke(route, s.root);
        }
        if (kill || s.leafCount < _state[route].leafCount) _fail(route, k, 0);
    }

    /// @notice RF-02: mint to the p00l the part of failed segment `k`'s range the canonical sums now
    /// cover (anyone; the canonical accept does it for up to `MAX_OWED` segments).
    function sweep(uint8 route, uint256 k) external {
        if (k >= _segs[route].length || !_hasOwed(route, k)) revert NothingOwed();
        if (_sweepOne(route, k)) {
            uint64[MAX_OWED] storage l = _owed[route];
            for (uint256 x; x < MAX_OWED; ++x) {
                if (l[x] == k + 1) l[x] = 0;
            }
        }
    }

    function _hasOwed(uint8 route, uint256 k) internal view returns (bool) {
        uint128[4] storage left = _owedLeft[route][k];
        return left[0] != 0 || left[1] != 0 || left[2] != 0 || left[3] != 0;
    }

    function _listOwed(uint8 route, uint256 k) internal {
        uint64[MAX_OWED] storage l = _owed[route];
        for (uint256 x; x < MAX_OWED; ++x) {
            if (l[x] == 0) {
                l[x] = uint64(k + 1);
                return;
            }
        }
        emit OwedUnlisted(route, k);
    }

    /// The listed failed segments' covered ranges, minted; finished ones leave the list.
    function _sweepOwed(uint8 route) internal {
        uint64[MAX_OWED] memory l = _owed[route];
        bool changed;
        for (uint256 x; x < MAX_OWED; ++x) {
            if (l[x] == 0) continue;
            if (_sweepOne(route, l[x] - 1)) {
                l[x] = 0;
                changed = true;
            }
        }
        if (changed) _owed[route] = l;
    }

    /// Mints segment `k`'s owed range up to the canonical sums; true when nothing is left.
    function _sweepOne(uint8 route, uint256 k) internal returns (bool done) {
        Segment storage s = _segs[route][k];
        RouteState storage st = _state[route];
        uint128[4] storage left = _owedLeft[route][k];
        uint128[4] memory toPool;
        bool any;
        done = true;
        for (uint256 i; i < 4; ++i) {
            uint128 l = left[i];
            if (l == 0) continue;
            uint128 top = s.base[i] + s.delta[i];
            uint128 from = top - l;
            if (st.burnedOut[i] > from) {
                uint128 to = st.burnedOut[i] < top ? st.burnedOut[i] : top;
                toPool[i] = to - from;
                left[i] = l - toPool[i];
                _book[route].failedMinted[i] += toPool[i];
                any = true;
            }
            if (left[i] != 0) done = false;
        }
        if (!any) return done;
        emit OwedMinted(route, k, toPool);
        _mintToPool(route, toPool);
    }

    /// RF-01 revocation of a fronted root in the p00l, never of a root accepted canonically (RF2-06).
    function _revoke(uint8 route, uint256 root) internal {
        if (!canonicalRoot[route][root]) IP00lPoolFronting(pool).setForeignRootState(route, root, _REVOKED);
    }

    function _mintToPool(uint8 route, uint128[4] memory amounts) internal {
        uint32[4] memory ids = _routeIds(route);
        for (uint256 i; i < 4; ++i) {
            if (amounts[i] == 0) continue;
            IMultichainAsset(IP00lPool(pool).assetToken(ids[i])).mint(pool, amounts[i]);
            IP00lPool(pool).creditInbound(ids[i], amounts[i]);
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

    // ---------------------------------------------------------------- internals

    function _routeOf(RootMsgF calldata m) internal view returns (uint8) {
        if (m.srcChainId == 0) revert UnknownRoute();
        if (m.srcChainId == _src0 && m.srcOutbox == _out0) return 0;
        if (m.srcChainId == _src1 && m.srcOutbox == _out1) return 1;
        revert UnknownRoute();
    }

    function _checkDest(RootMsgF calldata m) internal view {
        if (m.destChainId != block.chainid || m.destPool != pool) revert WrongDestination();
        if (m.homeChainId != homeChainId) revert WrongHome();
    }

    /// RF-04: the message names the route's pinned ids.
    function _checkIds(uint8 route, RootMsgF calldata m) internal view {
        if (_pack(m.dstAssetIds) != (route == 0 ? _rids0 : _rids1)) revert BadRoot();
    }

    function _routeIds(uint8 route) internal view returns (uint32[4] memory) {
        return _unpack(route == 0 ? _rids0 : _rids1);
    }

    function _isFronter(address a) internal view returns (bool) {
        return a != address(0) && (a == fronter0 || a == fronter1);
    }

    function _cap(uint256 j) internal view returns (uint256) {
        if (j == 0) return _cap0;
        if (j == 1) return _cap1;
        if (j == 2) return _cap2;
        return _cap3;
    }

    function _poolIndex(uint32[4] memory ids, uint32 aid) internal pure returns (uint256) {
        if (aid != 0) {
            for (uint256 j; j < 4; ++j) {
                if (ids[j] == aid) return j;
            }
        }
        revert NotListed();
    }

    function _listed(uint32[4] memory ids, uint32 aid) internal pure returns (bool) {
        return aid == ids[0] || aid == ids[1] || aid == ids[2] || aid == ids[3];
    }

    function _pack(uint32[4] memory ids) internal pure returns (uint128 w) {
        for (uint256 i; i < 4; ++i) {
            w |= uint128(uint256(ids[i]) << (32 * i));
        }
    }

    function _unpack(uint128 w) internal pure returns (uint32[4] memory ids) {
        for (uint256 i; i < 4; ++i) {
            ids[i] = uint32(w >> (32 * i));
        }
    }

    function _max(uint128 a, uint128 b) internal pure returns (uint128) {
        return a > b ? a : b;
    }

    // ---------------------------------------------------------------- views

    function routeOf(uint256 srcChainId) external view returns (uint8 route, address srcOutbox, address sender) {
        if (srcChainId == 0) revert UnknownRoute();
        if (srcChainId == _src0) return (0, _out0, _sender0);
        if (srcChainId == _src1) return (1, _out1, _sender1);
        revert UnknownRoute();
    }

    /// @notice RF-04: route `route`'s pinned destination ids.
    function routeAssetIds(uint8 route) external view returns (uint32[4] memory) {
        return _routeIds(route);
    }

    function stateOf(uint8 route) external view returns (RouteState memory) {
        return _state[route];
    }

    function bookOf(uint8 route) external view returns (Book memory) {
        return _book[route];
    }

    function segment(uint8 route, uint256 k) external view returns (Segment memory) {
        return _segs[route][k];
    }

    /// @notice Segment `k`'s status: 0 none, 1 open, 2 settled, 3 failed, 4 written off.
    function segmentStatus(uint8 route, uint256 k) external view returns (Status) {
        if (k >= _segs[route].length) return Status.None;
        return _segs[route][k].status;
    }

    function segmentCount(uint8 route) external view returns (uint256) {
        return _segs[route].length;
    }

    /// @notice RF-02: failed segment `k`'s range per slot not yet minted to the p00l.
    function owedOf(uint8 route, uint256 k) external view returns (uint128[4] memory) {
        return _owedLeft[route][k];
    }

    function isFronter(address a) external view returns (bool) {
        return _isFronter(a);
    }

    /// @notice RF2-05: whether the content stored at `leafCount` has both proofs and no conflict (a
    /// fronter may front it if the count is above the accepted and fronted counts).
    function frontable(uint8 route, uint64 leafCount) external view returns (bool) {
        Provisional storage p = provisional[route][leafCount];
        return p.at != 0 && !p.conflicted && p.byFronter && p.byWatcher;
    }

    /// @notice Per asset of the p00l: (rootCap, dayCap).
    function capsOf(uint256 j) external view returns (uint128 rootCap, uint128 dayCap) {
        uint256 c = _cap(j);
        return (uint128(c), uint128(c >> 128));
    }

    /// @notice RF-06: Σ Δ fronted on route `route` in asset `j` of the p00l over the current hour and
    /// the 24 before (what the day cap bounds now).
    function windowSum(uint8 route, uint256 j) external view returns (uint128) {
        return uint128(_rolled(route, j, block.timestamp / 1 hours));
    }

    /// @notice The canonical burned value accepted on route `route`, slot `i` (the bound of every
    /// mint of value, I-M2).
    function mintedIn(uint8 route, uint256 i) external view returns (uint128) {
        return _state[route].burnedOut[i];
    }

    function feesMinted(uint8 route, uint256 i) external view returns (uint128) {
        return _state[route].feesOut[i];
    }
}
