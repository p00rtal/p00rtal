// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {IWorkerGate} from "./WorkerGate.sol";

/// @title RelayerRotation
/// @notice v0.11 (SPEC-contracts-v0.11 §2.17 (a), R6 decided 2026-11-25; items 49–51): bonded
/// rotation of `executor = 0` intents. One per escrow.
/// - **Holders.** An intent with `openAfter ≠ 0` rotates through R = 3 steps of `STEP` seconds from
///   `t0 = openAfter − R × STEP`. Step j's holder is the j-th distinct eligible member met walking
///   `slot[keccak256(abi.encode(digest, i)) mod n(t0)]` for i = 0 … MAX_PROBES − 1. Eligible: the
///   slot is occupied, was active at t0 (`activeFrom ≤ t0 ≤ activeUntil`), and its member has
///   fewer than `MISS_SKIP` misses. A step without a holder is open. Before t0 nobody executes;
///   from `openAfter` anyone does.
/// - **Stable holders (item 50).** Slots never move; an exit leaves a vacant slot that a later
///   join reuses; an append is allowed only `R × STEP` after the last change, and a rotation uses
///   the roster length at its t0 (`nPrev` or `nCur`). A joiner is active `JOIN_DELAY` later.
/// - **Misses (item 51, decided: rule (e) plus `ping()`).** When step j's holder executes, the
///   holders of steps 0 … j − 1 gain a miss; after `openAfter`, all three holders other than the
///   executor do. A holder is excused when the fee taken is above the fee cap at the end of its own
///   step (the L1 ramp; never on the rollups, where the cap is `maxFee`). The executor's count
///   resets. A skipped member (`misses == MISS_SKIP`) may `ping()`: its count clears and it is
///   eligible again `JOIN_DELAY` later, so no rotation in flight sees it change. Nobody is slashed.
/// - **Bonds.** `join` takes `BOND`; `leave`, then `exit` after `EXIT_DELAY`, returns it (pushed,
///   or owed for `withdraw` if the push fails). Never paused.
/// - **The ramp (Q5).** Before `openAfter`, `checkAndRecord` refuses a fee above `capAt(now)`;
///   the escrow passes the fee and `maxFee`, so the ramp's numbers live here, not in the extension.
///   No public chain uses it: every row of `EscrowRows` sets B0 to 10,000, where the cap is
///   `maxFee` from t0. Only a local or private deploy can set a lower B0.
/// Not audited; local testing only. The escrow side is built (`openAfter` in the intent, the call
/// to `checkAndRecord` from `_useIntent`, the mutual address check).
contract RelayerRotation is ReentrancyGuardTransient {
    struct Slot {
        address member;
        uint8 misses;
        uint40 activeFrom;
        uint40 activeUntil;
    }

    struct Roster {
        uint16 nPrev;
        uint16 nCur;
        uint40 changedAt;
    }

    uint256 public constant R = 3;
    uint256 public constant MISS_SKIP = 3;
    uint256 public constant MAX_SLOTS = 256;
    uint256 public constant MAX_PROBES = 12;
    uint256 public constant EXIT_DELAY = 7 days;
    uint256 public constant BPS = 10_000;
    uint256 public constant PUSH_GAS = 10_000;
    uint40 internal constant _OPEN_END = type(uint40).max;

    address public immutable escrow;
    uint256 public immutable STEP;
    uint256 public immutable BOND;
    uint256 public immutable JOIN_DELAY;
    /// @notice The fee cap's start at t0, in bps of `maxFee`: 10,000 (no ramp) on every public
    /// chain's row (`EscrowRows`).
    uint256 public immutable RAMP_B0_BPS;
    /// @notice Roadmap B19 (stage gate P-03): the demo's worker gate, copied from the light client
    /// by the escrow that builds this rotation; only its keys `join` (0: anyone with the bond).
    address public immutable GATE;

    Slot[] internal _slots;
    uint16[] internal _vacant;
    Roster public roster;
    /// @notice slot index + 1 of each member (0 = none).
    mapping(address => uint256) public slotOf;
    mapping(address => uint256) public owed;
    uint256 public members; // joined, not exited
    uint256 public totalOwed;

    event Joined(address indexed member, uint256 slot, uint40 activeFrom);
    event Left(address indexed member, uint256 slot);
    event Exited(address indexed member, uint256 slot, bool pushed);
    event Missed(address indexed member, uint8 misses);
    event Pinged(address indexed member, uint40 activeFrom);

    error BadConfig();
    error BadBond();
    error NotEoa();
    error AlreadyMember();
    error NotMember();
    error RosterBusy();
    error RosterFull();
    error StillActive();
    error TooEarly();
    error NotSkipped();
    error NotEscrow();
    error NotYetOpen();
    error NotHolder();
    error AboveRamp();
    error NothingOwed();
    error TransferFailed();
    error NotWorker();

    /// @param escrow_ The escrow that calls `checkAndRecord` (may be predicted: compared only).
    /// @param gate_ The light client's `workerGate` (B19; 0 = none).
    constructor(address escrow_, uint256 step, uint256 bond, uint256 joinDelay, uint256 rampB0Bps, address gate_) {
        if (escrow_ == address(0) || step == 0 || bond == 0 || joinDelay < R * step || rampB0Bps > BPS) {
            revert BadConfig();
        }
        escrow = escrow_;
        STEP = step;
        BOND = bond;
        JOIN_DELAY = joinDelay;
        RAMP_B0_BPS = rampB0Bps;
        GATE = gate_;
    }

    // ------------------------------------------------------------------ membership

    /// @notice Bond in and take a vacant slot (n unchanged) or append one (n grows; at most one
    /// change per `R × STEP`). Active `JOIN_DELAY` from now. Only a key that signs transactions.
    function join() external payable nonReentrant {
        if (msg.value != BOND) revert BadBond();
        if (msg.sender != tx.origin) revert NotEoa();
        if (GATE != address(0) && !IWorkerGate(GATE).isWorker(msg.sender)) revert NotWorker();
        if (slotOf[msg.sender] != 0) revert AlreadyMember();
        uint40 from = uint40(block.timestamp + JOIN_DELAY);
        uint256 idx;
        uint256 v = _vacant.length;
        if (v != 0) {
            idx = _vacant[v - 1];
            _vacant.pop();
        } else {
            Roster memory r = roster;
            if (block.timestamp < uint256(r.changedAt) + R * STEP && r.changedAt != 0) revert RosterBusy();
            if (_slots.length >= MAX_SLOTS) revert RosterFull();
            idx = _slots.length;
            _slots.push();
            // forge-lint: disable-next-line(unsafe-typecast) -- <= MAX_SLOTS
            roster = Roster({nPrev: r.nCur, nCur: uint16(idx + 1), changedAt: uint40(block.timestamp)});
        }
        _slots[idx] = Slot({member: msg.sender, misses: 0, activeFrom: from, activeUntil: _OPEN_END});
        slotOf[msg.sender] = idx + 1;
        members += 1;
        emit Joined(msg.sender, idx, from);
    }

    /// @notice Stop being eligible now; the bond is free `EXIT_DELAY` later.
    function leave() external {
        uint256 i = slotOf[msg.sender];
        if (i == 0) revert NotMember();
        Slot storage s = _slots[i - 1];
        if (s.activeUntil != _OPEN_END) revert NotMember(); // already left
        s.activeUntil = uint40(block.timestamp);
        emit Left(msg.sender, i - 1);
    }

    /// @notice After `leave` + `EXIT_DELAY`: the bond back and the slot vacant.
    function exit() external nonReentrant {
        uint256 i = slotOf[msg.sender];
        if (i == 0) revert NotMember();
        Slot storage s = _slots[i - 1];
        if (s.activeUntil == _OPEN_END) revert StillActive();
        if (block.timestamp < uint256(s.activeUntil) + EXIT_DELAY) revert TooEarly();
        delete _slots[i - 1];
        // forge-lint: disable-next-line(unsafe-typecast) -- < MAX_SLOTS
        _vacant.push(uint16(i - 1));
        slotOf[msg.sender] = 0;
        members -= 1;
        uint256 b = BOND;
        bool ok;
        address to = msg.sender;
        assembly ("memory-safe") {
            ok := call(PUSH_GAS, to, b, 0, 0, 0, 0)
        }
        if (!ok) {
            owed[to] += b;
            totalOwed += b;
        }
        emit Exited(to, i - 1, ok);
    }

    function withdraw(address payable to) external nonReentrant {
        uint256 a = owed[msg.sender];
        if (a == 0) revert NothingOwed();
        owed[msg.sender] = 0;
        totalOwed -= a;
        (bool ok,) = to.call{value: a}("");
        if (!ok) revert TransferFailed();
    }

    /// @notice A skipped member clears its count; it is eligible again `JOIN_DELAY` from now
    /// (so every rotation already in flight keeps its holders).
    function ping() external {
        uint256 i = slotOf[msg.sender];
        if (i == 0) revert NotMember();
        Slot storage s = _slots[i - 1];
        if (s.activeUntil != _OPEN_END) revert NotMember();
        if (s.misses < MISS_SKIP) revert NotSkipped();
        uint40 from = uint40(block.timestamp + JOIN_DELAY);
        s.misses = 0;
        s.activeFrom = from;
        emit Pinged(msg.sender, from);
    }

    // ------------------------------------------------------------------ rotation

    /// @notice The roster length a rotation starting at `t0` uses. One earlier length is kept, so
    /// the answer is the length at `t0` only when `t0` is after the change before the last one
    /// (always true for a rotation that ends after the last change).
    function rosterAt(uint256 t0) public view returns (uint256) {
        Roster memory r = roster;
        return t0 <= r.changedAt ? r.nPrev : r.nCur;
    }

    function t0Of(uint256 openAfter) public view returns (uint256) {
        uint256 span = R * STEP;
        return openAfter > span ? openAfter - span : 0;
    }

    /// @notice The three holders of an intent's steps (0 = an open step).
    function holders(bytes32 digest, uint256 openAfter) public view returns (address[3] memory h) {
        (h,) = _holders(digest, t0Of(openAfter), R);
    }

    function holderOf(bytes32 digest, uint256 openAfter, uint256 step) external view returns (address) {
        if (step >= R) return address(0);
        return holders(digest, openAfter)[step];
    }

    /// @notice The fee cap at time `t` for an intent: `maxFee × (B0 + (10⁴ − B0) × (t − t0) / (R ×
    /// STEP)) / 10⁴` inside the rotation; `maxFee` from `openAfter`.
    function capAt(uint256 openAfter, uint256 maxFee, uint256 t) public view returns (uint256) {
        uint256 t0 = t0Of(openAfter);
        if (t >= openAfter) return maxFee;
        uint256 dt = t > t0 ? t - t0 : 0;
        return (maxFee * (RAMP_B0_BPS + ((BPS - RAMP_B0_BPS) * dt) / (R * STEP))) / BPS;
    }

    /// @notice Only the escrow, for an `executor = 0` intent it is about to execute (a no-op when
    /// `openAfter == 0`, Q6): before t0 refuses everyone, before `openAfter` refuses an executor who
    /// isn't the current step's holder (Q1) and a fee above the ramp (Q5); then records misses.
    function checkAndRecord(bytes32 digest, uint256 openAfter, address executor, uint256 fee, uint256 maxFee)
        external
    {
        if (msg.sender != escrow) revert NotEscrow();
        if (openAfter == 0) return;
        uint256 t0 = t0Of(openAfter);
        if (block.timestamp < t0) revert NotYetOpen();
        // In step j only the holders of steps 0 … j are needed: the walk stops there (fewer cold reads).
        uint256 upTo = block.timestamp < openAfter ? (block.timestamp - t0) / STEP : R;
        (address[3] memory h, uint256[3] memory idx) = _holders(digest, t0, upTo < R ? upTo + 1 : R);
        uint256 e; // the executor's slot + 1, if known
        if (upTo < R) {
            address hj = h[upTo];
            if (hj != address(0)) {
                if (executor != hj) revert NotHolder();
                e = idx[upTo] + 1;
            }
            if (fee > capAt(openAfter, maxFee, block.timestamp)) revert AboveRamp();
        }
        // v0.11.1 item 114: the roster keeps one earlier length, right for any t0 after the change
        // before the last one. Appends are at least R × STEP apart, so that holds unless the last
        // change came at or after this rotation's end; such an intent records no miss (its
        // holders can't be told), and the executor's count still resets.
        if (t0 + R * STEP <= roster.changedAt) upTo = 0;
        for (uint256 k; k < upTo; ++k) {
            if (h[k] == address(0) || h[k] == executor) continue;
            // Rule (e): excused when the fee taken is above the cap at the last second of step k.
            if (fee > capAt(openAfter, maxFee, t0 + (k + 1) * STEP - 1)) continue;
            Slot storage s = _slots[idx[k]];
            if (s.misses < MISS_SKIP) {
                s.misses += 1;
                emit Missed(s.member, s.misses);
            }
        }
        if (e == 0) e = slotOf[executor];
        if (e != 0 && _slots[e - 1].misses != 0) _slots[e - 1].misses = 0;
    }

    /// @dev The first `want` holders (want ≤ R). A slot is one word: member (bits 0–159), misses
    /// (160–167), activeFrom (168–207), activeUntil (208–247); read raw, since `at < n(t0) ≤ length`
    /// (slots never shrink), which spares the array's length read.
    function _holders(bytes32 digest, uint256 t0, uint256 want)
        internal
        view
        returns (address[3] memory h, uint256[3] memory idx)
    {
        uint256 n = rosterAt(t0);
        if (n == 0) return (h, idx);
        uint256 base;
        assembly ("memory-safe") {
            mstore(0x00, _slots.slot)
            base := keccak256(0x00, 0x20)
        }
        uint256 found;
        for (uint256 i; i < MAX_PROBES && found < want; ++i) {
            uint256 at = uint256(keccak256(abi.encode(digest, i))) % n;
            uint256 w;
            assembly ("memory-safe") {
                w := sload(add(base, at))
            }
            address member = address(uint160(w));
            if (member == address(0) || uint8(w >> 160) >= MISS_SKIP) continue;
            // A leave at t0 keeps the rotation (activeUntil == t0 is still active).
            if (uint40(w >> 168) > t0 || t0 > uint40(w >> 208)) continue;
            bool dup;
            for (uint256 k; k < found; ++k) {
                if (idx[k] == at) dup = true;
            }
            if (dup) continue;
            (h[found], idx[found]) = (member, at);
            found++;
        }
    }

    // ------------------------------------------------------------------ views

    function slot(uint256 i) external view returns (Slot memory) {
        return _slots[i];
    }

    function slotCount() external view returns (uint256) {
        return _slots.length;
    }

    function vacantCount() external view returns (uint256) {
        return _vacant.length;
    }
}
