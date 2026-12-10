// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {IEntrySwitch, ISwitchMint, IWorkRoot} from "./interfaces/IEntrySwitch.sol";

/// @title EntrySwitch: pause new entries, never exits (v0.11 items 8 and 9).
/// @notice One per chain. A Safe transaction pauses the entries of one scope for at most `W0`
/// (24 h). The pause lifts by itself (fail-open) unless the weighted voters of the latest work
/// root ratify it in time: then it lasts 7 days from the trigger, and a second vote may renew it
/// to 14 days, the most any trigger pauses. The Safe may lift a pause early, never lengthen it.
///
/// The trigger rule (T4, decided 2026-11-26, with rule R, decided 2026-11-29; spec v0.11.1
/// items 48 and 106). Each scope has a budget of `BUDGET` (24 h) of unratified pause:
/// - the Safe may trigger any number of times; each trigger's pause is cut to the budget left;
/// - the budget refills `REFILL` (30 days) after its last unratified pause ended. A ratification
///   ends a pause's unratified part, and that part is what the pause spends of the budget;
/// - R, the rolling cap: a scope is paused at most `MAX_PAUSE` (14 days) in the 31 whole days up
///   to now. Every trigger is cut to that room too, and a ratified or renewed pause lasts at most
///   7 or 14 days from its trigger, cut to the room the trigger saw. A ratification no longer
///   closes the budget.
/// So the Safe alone pauses a scope at most 24 h in any 30-day window (S2), and with the voters
/// at most 14 days in any 30-day window (S5, R). Closed pauses are booked by day in a ring of 32
/// day counters per scope (four slots).
///
/// Scopes (bits of a mask): CHAIN (1), escrow entries, H locks and fills, pool deposits; MINT
/// (2), BurnMint claims and finalize, L1 only; ZCASH (4), new offers, reserves and mints that
/// depend on Zcash. The contracts that check entries read `isOpen(mask)`. The escrow extends a
/// fill's EVM-clock deadlines by the paused time since its reservation (`pauseClock`), so a
/// pause never shortens anyone's time. No exit, withdrawal, dispute or refund reads this
/// contract (S4). A MINT trigger takes BurnMint's snapshot in the same transaction.
///
/// Ballots are EIP-712 `Ballot(scope, triggerId, round, support)`, ECDSA-signed by the
/// identity's EOA (no contract signatures). The weight is the leaf
/// `keccak256(bytes.concat(keccak256(abi.encode(identity, weight))))` of the root copied at the
/// trigger. Anyone may relay ballots; one per identity per round. Quorum is 10% of the root's
/// weight cast; continuing needs a majority of the weight cast, or a third for MINT.
/// No owner beyond the Safe, no upgrade, no alarm hooks.
contract EntrySwitch is IEntrySwitch, EIP712 {
    uint8 public constant SCOPE_CHAIN = 0;
    uint8 public constant SCOPE_MINT = 1;
    uint8 public constant SCOPE_ZCASH = 2;
    uint8 public constant N_SCOPES = 3;
    /// @notice The longest unratified pause, and each scope's unratified budget (T4).
    uint40 public constant W0 = 24 hours;
    uint40 public constant BUDGET = 24 hours;
    uint40 public constant RATIFIED_PAUSE = 7 days;
    uint40 public constant MAX_PAUSE = 14 days;
    /// @notice A budget refills this long after its last unratified pause ended (T4).
    uint40 public constant REFILL = 30 days;
    uint256 public constant QUORUM_BPS = 1_000;
    uint256 public constant BPS = 10_000;

    bytes32 public constant BALLOT_TYPEHASH =
        keccak256("Ballot(uint8 scope,uint32 triggerId,uint8 round,bool support)");

    enum Stage {
        None,
        Triggered, // paused until triggerAt + the budget left, unless ratified
        Ratified, // paused until triggerAt + 7 d - used, unless renewed (a lift keeps this stage)
        Renewed, // paused until triggerAt + 14 d - used (a lift keeps this stage)
        Lifted // the Safe lifted an unratified pause early
    }

    /// @dev One slot per scope (248 bits). `clockBase`: paused seconds of the scope's earlier
    /// triggers. `used`: the unratified seconds the budget spent before the current trigger.
    /// `lastEnd`: when the budget's last unratified pause ended (a ratification ends it too).
    /// `room`: R's room when the current trigger was sent (at most 14 days).
    struct ScopeState {
        uint40 triggerAt;
        uint40 pausedUntil;
        uint40 clockBase;
        uint32 triggerId;
        Stage stage;
        uint24 used;
        uint40 lastEnd;
        uint24 room;
    }

    struct Vote {
        bytes32 root; // copied from the work root at the trigger
        uint256 totalWeight;
        uint256[2] yes; // per round (0: ratify, 1: renew)
        uint256[2] no;
    }

    struct BallotIn {
        bool support;
        uint256 weight;
        bytes sig;
        bytes32[] proof;
    }

    address public immutable safe;
    IWorkRoot public immutable roots;
    /// @notice The chain's BurnMint (0: none, and the MINT scope can't be triggered).
    address public immutable mint;

    mapping(uint8 => ScopeState) internal _scopes;
    /// keccak256(abi.encode(scope, triggerId)) => the vote of that trigger
    mapping(bytes32 => Vote) internal _votes;
    /// keccak256(abi.encode(scope, triggerId, round, identity)) => voted
    mapping(bytes32 => bool) public voted;
    /// R: per scope, 32 day counters of 32 bits, eight a slot. Counter `d % 32` holds day `d`'s
    /// paused seconds (17 bits) under the tag `d % 2^15` (15 bits); a counter whose tag isn't the
    /// day's reads as 0. A false match needs a counter left 32,768 days, and only overcounts.
    mapping(uint8 => uint256[4]) internal _ring;

    event Triggered(uint8 indexed scope, uint32 indexed triggerId, bytes32 advisoryHash, uint64 pausedUntil);
    event BallotCast(
        uint8 indexed scope,
        uint32 indexed triggerId,
        uint8 round,
        address indexed identity,
        bool support,
        uint256 weight
    );
    event PauseExtended(uint8 indexed scope, uint32 indexed triggerId, Stage stage, uint64 pausedUntil);
    event Lifted(uint8 indexed scope, uint32 indexed triggerId, uint64 at);

    error NotSafe();
    error BadScope();
    error Paused();
    error NotPaused();
    /// @notice The scope's budget is spent, or closed by a ratified pause, until it refills.
    error TooSoon();
    error VotingClosed();
    error NoQuorum();
    error ZeroAddress();

    constructor(address safe_, IWorkRoot roots_, address mint_) EIP712("p00rtal-entry-switch", "0.0.11") {
        if (safe_ == address(0) || address(roots_) == address(0)) revert ZeroAddress();
        safe = safe_;
        roots = roots_;
        mint = mint_;
    }

    // ------------------------------------------------------------------ the Safe

    /// @notice Pause `scope`'s entries for what is left of its 24 h unratified budget. Only the
    /// Safe; not while the scope is paused, and not while its budget is spent or closed. A MINT
    /// trigger takes BurnMint's snapshot.
    function trigger(uint8 scope, bytes32 advisoryHash) external {
        if (msg.sender != safe) revert NotSafe();
        if (scope >= N_SCOPES || (scope == SCOPE_MINT && mint == address(0))) revert BadScope();
        ScopeState memory s = _scopes[scope];
        uint40 now_ = uint40(block.timestamp);
        if (now_ < s.pausedUntil) revert Paused();
        uint256[4] memory r = _ring[scope];
        if (s.triggerAt != 0) {
            _book(r, s.triggerAt, s.pausedUntil, now_);
            _ring[scope] = r;
        }
        uint40 left = _settle(s, now_);
        uint40 room = _room(r, now_);
        if (room < left) left = room;
        if (left == 0) revert TooSoon();
        s.room = uint24(room);
        s.triggerAt = now_;
        s.pausedUntil = now_ + left;
        s.triggerId += 1;
        s.stage = Stage.Triggered;
        _scopes[scope] = s;
        Vote storage v = _votes[keccak256(abi.encode(scope, s.triggerId))];
        uint64 e = roots.latestEpoch();
        if (e != 0) {
            (bytes32 root, uint256 total, bool fin) = roots.rootOf(e);
            if (fin) (v.root, v.totalWeight) = (root, total);
        }
        emit Triggered(scope, s.triggerId, advisoryHash, s.pausedUntil);
        if (scope == SCOPE_MINT) ISwitchMint(mint).onSwitchTrigger();
    }

    /// @dev Close the scope's last trigger (fully elapsed) into the clock and the budget, refill
    /// the budget if it is due at `now_`, and return what is left of it.
    function _settle(ScopeState memory s, uint40 now_) internal pure returns (uint40) {
        if (s.triggerAt != 0) {
            uint40 ran = s.pausedUntil - s.triggerAt;
            s.clockBase += ran;
            if (s.stage == Stage.Ratified || s.stage == Stage.Renewed) {
                s.used += uint24(s.lastEnd - s.triggerAt); // its unratified part; lastEnd is the ratification
            } else {
                s.used += uint24(ran); // <= the budget left at its trigger
                s.lastEnd = s.pausedUntil;
            }
        }
        if (now_ >= uint256(s.lastEnd) + REFILL) s.used = 0;
        return BUDGET - s.used;
    }

    /// @dev R: add the closed pause [a, e) to its days' counters. Days before the 31 that end at
    /// `now_` are skipped: no window that matters holds them.
    function _book(uint256[4] memory r, uint256 a, uint256 e, uint256 now_) internal pure {
        uint256 d0 = now_ / 1 days;
        if (d0 > 30 && a < (d0 - 30) * 1 days) a = (d0 - 30) * 1 days;
        while (a < e) {
            uint256 d = a / 1 days;
            uint256 end = (d + 1) * 1 days;
            if (end > e) end = e;
            uint256 i = d % 32;
            uint256 sh = (i % 8) * 32;
            uint256 w = r[i / 8];
            uint256 c = (w >> sh) & 0xffffffff;
            uint256 secs = ((c >> 17) == (d & 0x7fff) ? c & 0x1ffff : 0) + (end - a); // <= 1 day < 2^17
            r[i / 8] = (w & ~(uint256(0xffffffff) << sh)) | ((((d & 0x7fff) << 17) | secs) << sh);
            a = end;
        }
    }

    /// @dev R: the paused seconds booked in the 31 whole days up to `t` (they hold every 30-day
    /// window that ends at `t`).
    function _in31(uint256[4] memory r, uint256 t) internal pure returns (uint256 sum) {
        uint256 d = t / 1 days;
        for (uint256 k; k <= 30 && k <= d; ++k) {
            uint256 dd = d - k; // _dayOf, inlined (it runs at every trigger)
            uint256 i = dd % 32;
            uint256 c = (r[i / 8] >> ((i % 8) * 32)) & 0xffffffff;
            if ((c >> 17) == (dd & 0x7fff)) sum += c & 0x1ffff;
        }
    }

    /// @dev R: day `dd`'s booked seconds (0 if its counter holds another day).
    function _dayOf(uint256[4] memory r, uint256 dd) internal pure returns (uint256) {
        uint256 i = dd % 32;
        uint256 c = (r[i / 8] >> ((i % 8) * 32)) & 0xffffffff;
        return (c >> 17) == (dd & 0x7fff) ? c & 0x1ffff : 0;
    }

    /// @dev R: what is left of the 14 days at `t`.
    function _room(uint256[4] memory r, uint256 t) internal pure returns (uint40) {
        uint256 sum = _in31(r, t);
        return sum >= MAX_PAUSE ? 0 : uint40(MAX_PAUSE - sum);
    }

    /// @notice End `scope`'s pause now. Only the Safe; it can only shorten a pause. A ratified
    /// pause lifted early stays ratified: only its unratified part spent the budget.
    function lift(uint8 scope) external {
        if (msg.sender != safe) revert NotSafe();
        ScopeState storage s = _scopes[scope];
        uint40 now_ = uint40(block.timestamp);
        if (now_ >= s.pausedUntil) revert NotPaused();
        s.pausedUntil = now_;
        if (s.stage == Stage.Triggered) s.stage = Stage.Lifted;
        emit Lifted(scope, s.triggerId, now_);
    }

    // ------------------------------------------------------------------ the voters

    /// @notice Relay ballots for the current trigger of `scope`: round 0 while it waits for
    /// ratification, round 1 while ratified. Invalid, unproven or repeated ballots are skipped
    /// (a relayer's batch can't be griefed by one bad entry). Returns the ballots counted.
    function castBallots(uint8 scope, uint8 round, BallotIn[] calldata b) external returns (uint256 counted) {
        if (scope >= N_SCOPES || round > 1) revert BadScope();
        ScopeState memory s = _scopes[scope];
        Stage want = round == 0 ? Stage.Triggered : Stage.Ratified;
        if (s.stage != want || block.timestamp >= s.pausedUntil) revert VotingClosed();
        Vote storage v = _votes[keccak256(abi.encode(scope, s.triggerId))];
        bytes32 root = v.root;
        if (root == bytes32(0)) revert VotingClosed();
        for (uint256 i; i < b.length; ++i) {
            BallotIn calldata x = b[i];
            bytes32 digest =
                _hashTypedDataV4(keccak256(abi.encode(BALLOT_TYPEHASH, scope, s.triggerId, round, x.support)));
            (address id, ECDSA.RecoverError err,) = ECDSA.tryRecover(digest, x.sig);
            if (err != ECDSA.RecoverError.NoError) continue;
            bytes32 key = keccak256(abi.encode(scope, s.triggerId, round, id));
            if (voted[key]) continue;
            bytes32 leaf = keccak256(bytes.concat(keccak256(abi.encode(id, x.weight))));
            if (!MerkleProof.verifyCalldata(x.proof, root, leaf)) continue;
            voted[key] = true;
            if (x.support) v.yes[round] += x.weight;
            else v.no[round] += x.weight;
            ++counted;
            emit BallotCast(scope, s.triggerId, round, id, x.support, x.weight);
        }
    }

    /// @notice Ratify `scope`'s pause before it lifts: paused until the trigger + 7 days, cut to
    /// R's room at the trigger. Its unratified part ends now.
    function ratify(uint8 scope) external {
        _extend(scope, 0, Stage.Triggered, Stage.Ratified, RATIFIED_PAUSE);
    }

    /// @notice Renew a ratified pause before it ends (a second vote): until the trigger + 14
    /// days, cut to the same room.
    function renew(uint8 scope) external {
        _extend(scope, 1, Stage.Ratified, Stage.Renewed, MAX_PAUSE);
    }

    function _extend(uint8 scope, uint8 round, Stage from, Stage to, uint40 span) internal {
        if (scope >= N_SCOPES) revert BadScope();
        ScopeState storage s = _scopes[scope];
        if (s.stage != from || block.timestamp >= s.pausedUntil) revert VotingClosed();
        if (!passes(scope, round)) revert NoQuorum();
        s.stage = to;
        // the pause runs to triggerAt + min(budget left, room) and span >= 7 d > 24 h, so this
        // only lengthens it; room <= 14 d less the days booked before the trigger (R)
        uint40 room = s.room;
        s.pausedUntil = s.triggerAt + (span < room ? span : room);
        if (round == 0) s.lastEnd = uint40(block.timestamp);
        emit PauseExtended(scope, s.triggerId, to, s.pausedUntil);
    }

    /// @notice Whether round `round` of `scope`'s current trigger meets quorum and the rule.
    function passes(uint8 scope, uint8 round) public view returns (bool) {
        Vote storage v = _votes[keccak256(abi.encode(scope, _scopes[scope].triggerId))];
        uint256 yes = v.yes[round];
        uint256 cast = yes + v.no[round];
        if (v.totalWeight == 0 || cast * BPS < v.totalWeight * QUORUM_BPS) return false;
        return scope == SCOPE_MINT ? yes * 3 >= cast : yes * 2 > cast;
    }

    // ------------------------------------------------------------------ views

    function isOpen(uint8 mask) external view returns (bool) {
        for (uint8 i; i < N_SCOPES; ++i) {
            if ((mask >> i) & 1 != 0 && block.timestamp < _scopes[i].pausedUntil) return false;
        }
        return true;
    }

    function pauseClock(uint8 mask) external view returns (uint256 t) {
        for (uint8 i; i < N_SCOPES; ++i) {
            if ((mask >> i) & 1 == 0) continue;
            ScopeState memory s = _scopes[i];
            t += s.clockBase;
            if (s.triggerAt != 0) {
                uint256 end = block.timestamp < s.pausedUntil ? block.timestamp : s.pausedUntil;
                t += end - s.triggerAt;
            }
        }
    }

    /// @notice `scope`'s budget once its current pause (if any) is over, at t = max(now, its
    /// end): `left`, the pause a trigger at t would get (0: spent, or no room under R), and
    /// `refillAt`, when a trigger gets a whole 24 h again if nothing else pauses (0: it does now).
    function budget(uint8 scope) external view returns (uint256 left, uint256 refillAt) {
        ScopeState memory s = _scopes[scope];
        uint256[4] memory r = _ring[scope];
        uint40 t = uint40(block.timestamp);
        if (s.pausedUntil > t) t = s.pausedUntil;
        if (s.triggerAt != 0) _book(r, s.triggerAt, s.pausedUntil, t);
        uint40 b = _settle(s, t);
        uint40 room = _room(r, t);
        left = room < b ? room : b;
        if (left == BUDGET) return (left, 0);
        if (b < BUDGET) refillAt = uint256(s.lastEnd) + REFILL;
        if (room < BUDGET) {
            // nothing is booked after t's day d: each day on drops day d + j - 31 from the sum
            uint256 d = t / 1 days;
            uint256 sum = _in31(r, t);
            uint256 j;
            while (sum > MAX_PAUSE - BUDGET && j < 31) {
                ++j; // ends by j = 31, when the window holds no booked day
                if (d + j >= 31) sum -= _dayOf(r, d + j - 31);
            }
            if ((d + j) * 1 days > refillAt) refillAt = (d + j) * 1 days;
        }
    }

    function scopeState(uint8 scope) external view returns (ScopeState memory) {
        return _scopes[scope];
    }

    function vote(uint8 scope, uint32 triggerId)
        external
        view
        returns (bytes32 root, uint256 totalWeight, uint256[2] memory yes, uint256[2] memory no)
    {
        Vote storage v = _votes[keccak256(abi.encode(scope, triggerId))];
        return (v.root, v.totalWeight, v.yes, v.no);
    }

    /// @notice The EIP-712 digest an identity signs for its ballot.
    function ballotDigest(uint8 scope, uint32 triggerId, uint8 round, bool support) external view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(BALLOT_TYPEHASH, scope, triggerId, round, support)));
    }
}
