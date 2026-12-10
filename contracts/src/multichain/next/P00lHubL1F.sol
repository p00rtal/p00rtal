// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IEntrySwitch} from "../../interfaces/IEntrySwitch.sol";
import {R3Lib} from "../../registry/R3Lib.sol";
import {L1ToL2} from "../../registry/L1ToL2.sol";
import {
    P00lLib,
    IP00lOutboxPause,
    IOptimismPortalL2Sender,
    IArbBridge,
    IArbOutbox,
    IArbInboxBridge
} from "../P00lLib.sol";
import {
    RootMsgF,
    P00lLibF,
    IP00lInboxF,
    IP00lHubF,
    IOpPortalProven,
    IAnchorStateRegistryLite,
    IDisputeGameLite
} from "./P00lLibF.sol";

interface IArbInboxRetryable {
    function createRetryableTicket(
        address to,
        uint256 l2CallValue,
        uint256 maxSubmissionCost,
        address excessFeeRefundAddress,
        address callValueRefundAddress,
        uint256 gasLimit,
        uint256 maxFeePerGas,
        bytes calldata data
    ) external payable returns (uint256);
}

/// @title P00lHubL1F: the next version's hub, with `relayProven` and the pause to both spokes
/// @notice A versioned copy of `P00lHubL1` (deployed, immutable, untouched) for the **next multichain
/// version**, hub only (no p00l on the hub chain). As `P00lHubL1`: `receiveFromL2` records an
/// authenticated, finalized L2 → L1 root message; `forward` sends it to the other spoke's inbox over the
/// R3 rails (exclusive to the message's pusher for `FORWARD_EXCLUSIVE`, audit R1-01). New:
/// - **`relayProven`** (DESIGN-root-fronting-v0.1 §3.1): a root message pushed by an **OP** spoke's
///   outbox, once its withdrawal is **proven** on L1 (not yet finalized), is relayed to the destination
///   inbox as **provisional** (`receiveProvisional`). The hub recomputes the withdrawal hash of
///   `(nonce, sender = the source outbox, target = this hub, value 0, gasLimit,
///   data = receiveFromL2(m))` and reads the portal's `provenWithdrawals(hash, prover)`: the record must
///   exist, and its dispute game must pass the checks the portal's own `proveWithdrawalTransaction`
///   makes (audit RF-03): the portal's `AnchorStateRegistry` says `isGameProper(game)` (registered by
///   the factory, not blacklisted, not retired, the system not paused) and `isGameRespected(game)` (of
///   the respected type when created), and the game is not `CHALLENGER_WINS`. Every portal, registry
///   and game read is a low-level call that **fails closed** (a revert, a short or malformed answer
///   reverts `BadRead`). The registry's **address** is read from the portal at construction and
///   pinned; every relay re-reads the portal's `anchorStateRegistry()` and reverts `PortalChanged` if it
///   moved (audit RF2-03: no version-string pin, so an OP release that upgrades the portal or registry
///   implementations in place keeps fronting alive; the three semantic reads above still fail closed).
///   A registry **move** fails closed for good: fronting on that route pauses (this hub is immutable),
///   the canonical path (`receiveFromL2`, `forward`) carries on. The inbox receives the prover with
///   the message (audit RF-05 and RF2-05: it stores only a listed fronter's or the watcher's proof, and
///   a front needs both). Permissionless, never paused
///   (I-M6), carries no value of its own and mints nothing; the inbox decides what a provisional root
///   may do (only a listed fronter may front it). **OP sources only**: an Arbitrum L2 → L1 message has
///   no proven stage visible on L1.
/// - **`pushPauseAll`** (audit MC-04): the switch's CHAIN scope, read once, to both spokes' outboxes in
///   one transaction with one sequence, so a pause reaches both together.
/// - Spoke-only topology (audit MC-02): no local inbox; both spokes must be spokes of this profile.
/// Holds no value. No owner, admin, pause of its own, upgrade or setter; every address is immutable
/// (I-M7). Mainnet ids are refused. Not audited; local testing only.
contract P00lHubL1F is IP00lHubF {
    struct Spoke {
        uint256 chainId;
        address outbox;
        address inbox;
        uint8 l2ToL1Kind;
        /// @dev The L1 caller of `receiveFromL2` and, for an OP spoke, the portal `relayProven` reads.
        address l1Receiver;
        uint8 l1ToL2Kind;
        address l1ToL2Messenger;
        uint64 minGas;
    }

    struct Config {
        address entrySwitch;
        Spoke spoke0;
        Spoke spoke1;
    }

    uint8 internal constant _SWITCH_CHAIN = 1;
    uint8 internal constant _CHALLENGER_WINS = 1;
    uint256 public constant FORWARD_EXCLUSIVE = 1 hours;

    address public immutable entrySwitch;

    uint256 internal immutable _s0Chain;
    address internal immutable _s0Outbox;
    address internal immutable _s0Inbox;
    uint8 internal immutable _s0InKind;
    address internal immutable _s0Receiver;
    uint8 internal immutable _s0OutKind;
    address internal immutable _s0Messenger;
    uint64 internal immutable _s0MinGas;

    uint256 internal immutable _s1Chain;
    address internal immutable _s1Outbox;
    address internal immutable _s1Inbox;
    uint8 internal immutable _s1InKind;
    address internal immutable _s1Receiver;
    uint8 internal immutable _s1OutKind;
    address internal immutable _s1Messenger;
    uint64 internal immutable _s1MinGas;

    /// @dev Audit RF-03/RF2-03, per OP spoke (0 for an Arbitrum one): the portal's `AnchorStateRegistry`,
    /// read at construction.
    address internal immutable _s0Registry;
    address internal immutable _s1Registry;

    mapping(bytes32 msgHash => uint64) public arrivedAt;
    uint64 public pauseSeq;

    event Arrived(bytes32 indexed msgHash, uint256 indexed srcChainId, uint256 indexed destChainId, uint64 leafCount);
    event Forwarded(bytes32 indexed msgHash, uint256 indexed destChainId, address forwarder);
    event ProvenRelayed(
        bytes32 indexed msgHash, uint256 indexed destChainId, uint64 leafCount, address game, address relayer
    );
    event PausePushed(uint256 indexed spokeChainId, bool paused, uint64 seq);

    error WrongChain();
    error BadParams();
    error NotMessenger();
    error WrongSender();
    error NotArrived();
    error UnknownSpoke();
    error BadValue();
    error Exclusive();
    /// @notice `relayProven` from a spoke whose L2 → L1 path has no proven stage (Arbitrum).
    error NotOpSource();
    error NotProven();
    error GameNotRespected();
    error GameLost();
    /// @notice RF-03: the registry says the game is not proper (blacklisted, retired, unregistered or
    /// the system paused).
    error GameNotProper();
    /// @notice RF-03: a portal, registry or game read reverted or returned a malformed answer.
    error BadRead();
    /// @notice RF2-03: the portal's `anchorStateRegistry()` is no longer the registry pinned at
    /// construction (fronting on that route pauses; the canonical path is unaffected).
    error PortalChanged();

    constructor(Config memory c) {
        uint256 id = block.chainid;
        if (!P00lLib.isHub(id)) revert WrongChain();
        if (c.entrySwitch == address(0) && id != R3Lib.LOCAL_L1) revert BadParams();
        if (c.spoke0.chainId == c.spoke1.chainId) revert BadParams();
        if (id != R3Lib.LOCAL_L1 && (c.spoke0.outbox != c.spoke1.outbox || c.spoke0.inbox != c.spoke1.inbox)) {
            revert BadParams();
        }
        _checkSpoke(c.spoke0);
        _checkSpoke(c.spoke1);
        entrySwitch = c.entrySwitch;
        Spoke memory s = c.spoke0;
        (_s0Chain, _s0Outbox, _s0Inbox, _s0InKind, _s0Receiver, _s0OutKind, _s0Messenger, _s0MinGas) =
            (s.chainId, s.outbox, s.inbox, s.l2ToL1Kind, s.l1Receiver, s.l1ToL2Kind, s.l1ToL2Messenger, s.minGas);
        s = c.spoke1;
        (_s1Chain, _s1Outbox, _s1Inbox, _s1InKind, _s1Receiver, _s1OutKind, _s1Messenger, _s1MinGas) =
            (s.chainId, s.outbox, s.inbox, s.l2ToL1Kind, s.l1Receiver, s.l1ToL2Kind, s.l1ToL2Messenger, s.minGas);
        _s0Registry = _pinPortal(c.spoke0);
        _s1Registry = _pinPortal(c.spoke1);
    }

    /// RF-03/RF2-03: an OP spoke's portal registry, read now (fail closed: a revert, a malformed answer
    /// or a registry without code reverts).
    function _pinPortal(Spoke memory s) internal view returns (address registry) {
        if (s.l2ToL1Kind != P00lLib.L2_OP) return address(0);
        registry = _readAddress(s.l1Receiver, abi.encodeCall(IOpPortalProven.anchorStateRegistry, ()));
        if (registry.code.length == 0) revert BadRead();
    }

    function _checkSpoke(Spoke memory s) internal view {
        uint256 id = block.chainid;
        if (!P00lLib.samePair(id, s.chainId) || !P00lLib.isSpoke(s.chainId)) revert WrongChain();
        if (s.outbox == address(0) || s.inbox == address(0) || s.l1Receiver == address(0) || s.minGas == 0) {
            revert BadParams();
        }
        if (s.l2ToL1Kind == P00lLib.L2_OP) {
            if (id == R3Lib.SEPOLIA && (!R3Lib.isOpStack(s.chainId) || s.l1Receiver != L1ToL2.BASE_SEPOLIA_PORTAL)) {
                revert BadParams();
            }
        } else if (s.l2ToL1Kind == P00lLib.L2_ARB) {
            if (
                id == R3Lib.SEPOLIA
                    && (
                        !R3Lib.isArbitrum(s.chainId)
                            || s.l1Receiver != IArbInboxBridge(L1ToL2.ARB_SEPOLIA_INBOX).bridge()
                    )
            ) revert BadParams();
        } else {
            revert BadParams();
        }
        if (s.l1Receiver.code.length == 0) revert BadParams();
        L1ToL2.checkKind(s.l1ToL2Kind, s.chainId);
        bytes32 pin = L1ToL2.pinnedCodeHash(s.l1ToL2Kind, id, s.chainId, s.l1ToL2Messenger);
        if (pin == bytes32(0) || s.l1ToL2Messenger.codehash != pin) revert BadParams();
    }

    // ---------------------------------------------------------------- receive (L2 → L1, finalized)

    function receiveFromL2(RootMsgF calldata m) external {
        Spoke memory s;
        if (msg.sender == _s0Receiver) s = _spoke(0);
        else if (msg.sender == _s1Receiver) s = _spoke(1);
        else revert NotMessenger();
        address l2Sender = s.l2ToL1Kind == P00lLib.L2_OP
            ? IOptimismPortalL2Sender(msg.sender).l2Sender()
            : IArbOutbox(IArbBridge(msg.sender).activeOutbox()).l2ToL1Sender();
        if (l2Sender != s.outbox || m.srcOutbox != s.outbox || m.srcChainId != s.chainId || m.forwarder != address(0))
        {
            revert WrongSender();
        }
        bytes32 h = P00lLibF.msgHash(m);
        if (arrivedAt[h] == 0) arrivedAt[h] = uint64(block.timestamp);
        emit Arrived(h, m.srcChainId, m.destChainId, m.leafCount);
    }

    // ---------------------------------------------------------------- forward (canonical)

    /// @notice Deliver a received (finalized) message to the other spoke's inbox, `forwarder` named.
    /// The `L1ToL2` value rule (0 for an OP deposit and the mock; exactly the ticket's cost for a
    /// retryable).
    function forward(
        RootMsgF calldata m,
        address forwarder,
        uint64 gasLimit,
        uint256 maxSubmissionCost,
        uint256 maxFeePerGas
    ) external payable {
        RootMsgF memory f = m;
        f.forwarder = address(0);
        bytes32 h = keccak256(abi.encode(f));
        uint256 at = arrivedAt[h];
        if (at == 0) revert NotArrived();
        if (forwarder == address(0)) revert BadParams();
        if (forwarder != m.pusher && block.timestamp < at + FORWARD_EXCLUSIVE) revert Exclusive();
        f.forwarder = forwarder;
        Spoke memory s = _spokeOf(m.destChainId);
        if (gasLimit < s.minGas) revert BadParams();
        L1ToL2.checkValue(s.l1ToL2Kind, gasLimit, maxSubmissionCost, maxFeePerGas);
        L1ToL2.send(
            s.l1ToL2Kind,
            s.l1ToL2Messenger,
            s.chainId,
            s.inbox,
            gasLimit,
            maxSubmissionCost,
            maxFeePerGas,
            forwarder,
            abi.encodeCall(IP00lInboxF.receiveRoot, (f))
        );
        emit Forwarded(h, m.destChainId, forwarder);
    }

    // ---------------------------------------------------------------- relay a proven root (provisional)

    /// @notice Relay `m`, pushed by an OP spoke's outbox as the L2 → L1 withdrawal with `nonce` and
    /// `withdrawalGasLimit` (the outbox's `push` argument), proven on L1 by `prover`, to its destination
    /// inbox as provisional. Anyone; the value rule of `forward`; the refund goes to the caller.
    function relayProven(
        RootMsgF calldata m,
        uint256 nonce,
        uint256 withdrawalGasLimit,
        address prover,
        uint64 gasLimit,
        uint256 maxSubmissionCost,
        uint256 maxFeePerGas
    ) external payable {
        Spoke memory src = _spokeOf(m.srcChainId);
        if (src.l2ToL1Kind != P00lLib.L2_OP) revert NotOpSource();
        if (m.srcOutbox != src.outbox || m.forwarder != address(0)) revert WrongSender();
        Spoke memory dst = _spokeOf(m.destChainId);
        if (dst.chainId == src.chainId || gasLimit < dst.minGas) revert BadParams();
        bytes32 wh = P00lLibF.opWithdrawalHash(
            nonce, src.outbox, address(this), 0, withdrawalGasLimit, abi.encodeCall(IP00lHubF.receiveFromL2, (m))
        );
        address game = _checkProven(src, wh, prover);
        L1ToL2.checkValue(dst.l1ToL2Kind, gasLimit, maxSubmissionCost, maxFeePerGas);
        L1ToL2.send(
            dst.l1ToL2Kind,
            dst.l1ToL2Messenger,
            dst.chainId,
            dst.inbox,
            gasLimit,
            maxSubmissionCost,
            maxFeePerGas,
            msg.sender,
            abi.encodeCall(IP00lInboxF.receiveProvisional, (m, prover))
        );
        emit ProvenRelayed(P00lLibF.msgHash(m), m.destChainId, m.leafCount, game, msg.sender);
    }

    /// RF-03: the proven record of `wh` by `prover` on `src`'s portal, and its game's standing as the
    /// portal's own prove step requires it; every read fails closed. RF2-03: the portal must still name
    /// the registry pinned at construction. Returns the game.
    function _checkProven(Spoke memory src, bytes32 wh, address prover) internal view returns (address game) {
        address portal = src.l1Receiver;
        address registry = _readAddress(portal, abi.encodeCall(IOpPortalProven.anchorStateRegistry, ()));
        if (registry != (src.chainId == _s0Chain ? _s0Registry : _s1Registry)) revert PortalChanged();
        (bool ok, bytes memory r) = portal.staticcall(abi.encodeCall(IOpPortalProven.provenWithdrawals, (wh, prover)));
        if (!ok || r.length < 64) revert BadRead();
        (uint256 g, uint256 at) = abi.decode(r, (uint256, uint256));
        if (g >> 160 != 0 || at >> 64 != 0) revert BadRead();
        game = address(uint160(g));
        if (at == 0 || game == address(0)) revert NotProven();
        if (game.code.length == 0) revert BadRead();
        if (!_readBool(registry, abi.encodeCall(IAnchorStateRegistryLite.isGameProper, (game)))) revert GameNotProper();
        if (!_readBool(registry, abi.encodeCall(IAnchorStateRegistryLite.isGameRespected, (game)))) {
            revert GameNotRespected();
        }
        uint256 status = _readWord(game, abi.encodeCall(IDisputeGameLite.status, ()));
        if (status > 2) revert BadRead();
        if (status == _CHALLENGER_WINS) revert GameLost();
    }

    /// One 32-byte word from a static call; any revert or short answer reverts `BadRead`.
    function _readWord(address target, bytes memory data) internal view returns (uint256 w) {
        (bool ok, bytes memory r) = target.staticcall(data);
        if (!ok || r.length < 32) revert BadRead();
        w = abi.decode(r, (uint256));
    }

    function _readBool(address target, bytes memory data) internal view returns (bool) {
        uint256 w = _readWord(target, data);
        if (w > 1) revert BadRead();
        return w == 1;
    }

    function _readAddress(address target, bytes memory data) internal view returns (address) {
        uint256 w = _readWord(target, data);
        if (w >> 160 != 0) revert BadRead();
        return address(uint160(w));
    }

    // ---------------------------------------------------------------- pause

    /// @notice The switch's CHAIN scope, as it is now, to one spoke's outbox. Anyone.
    function pushPause(uint256 spokeChainId, uint64 gasLimit, uint256 maxSubmissionCost, uint256 maxFeePerGas)
        external
        payable
        returns (bool paused, uint64 seq)
    {
        Spoke memory s = _spokeOf(spokeChainId);
        if (gasLimit < s.minGas) revert BadParams();
        L1ToL2.checkValue(s.l1ToL2Kind, gasLimit, maxSubmissionCost, maxFeePerGas);
        paused = _paused();
        seq = ++pauseSeq;
        _sendPause(s, gasLimit, maxSubmissionCost, maxFeePerGas, msg.value, paused, seq);
    }

    /// @notice MC-04: the switch's CHAIN scope, read once, to both spokes in one transaction, one
    /// sequence. `msg.value` is exactly the sum of each spoke's `L1ToL2` value (0 for an OP deposit and
    /// the mock; `maxSubmissionCost + gasLimit × maxFeePerGas` for an Arbitrum retryable); the retryable
    /// parameters apply to whichever spoke is reached by an Arbitrum inbox.
    function pushPauseAll(uint64 gasLimit, uint256 maxSubmissionCost, uint256 maxFeePerGas)
        external
        payable
        returns (bool paused, uint64 seq)
    {
        Spoke memory s0 = _spoke(0);
        Spoke memory s1 = _spoke(1);
        if (gasLimit < s0.minGas || gasLimit < s1.minGas) revert BadParams();
        uint256 v0 = _valueOf(s0.l1ToL2Kind, gasLimit, maxSubmissionCost, maxFeePerGas);
        uint256 v1 = _valueOf(s1.l1ToL2Kind, gasLimit, maxSubmissionCost, maxFeePerGas);
        if (msg.value != v0 + v1) revert BadValue();
        paused = _paused();
        seq = ++pauseSeq;
        _sendPause(s0, gasLimit, maxSubmissionCost, maxFeePerGas, v0, paused, seq);
        _sendPause(s1, gasLimit, maxSubmissionCost, maxFeePerGas, v1, paused, seq);
    }

    function _paused() internal view returns (bool) {
        return entrySwitch != address(0) && !IEntrySwitch(entrySwitch).isOpen(_SWITCH_CHAIN);
    }

    function _valueOf(uint8 kind, uint64 gasLimit, uint256 maxSubmissionCost, uint256 maxFeePerGas)
        internal
        pure
        returns (uint256)
    {
        return kind == L1ToL2.ARB_INBOX ? maxSubmissionCost + uint256(gasLimit) * maxFeePerGas : 0;
    }

    /// `L1ToL2.send` with an explicit value (two sends in one call).
    function _sendPause(
        Spoke memory s,
        uint64 gasLimit,
        uint256 maxSubmissionCost,
        uint256 maxFeePerGas,
        uint256 value,
        bool paused,
        uint64 seq
    ) internal {
        bytes memory data = abi.encodeCall(IP00lOutboxPause.receivePause, (paused, seq));
        if (s.l1ToL2Kind == L1ToL2.ARB_INBOX) {
            IArbInboxRetryable(s.l1ToL2Messenger).createRetryableTicket{value: value}(
                s.outbox, 0, maxSubmissionCost, msg.sender, msg.sender, gasLimit, maxFeePerGas, data
            );
        } else {
            // OP deposit or the mock: no value (`L1ToL2.send` reads none for these kinds).
            L1ToL2.send(s.l1ToL2Kind, s.l1ToL2Messenger, s.chainId, s.outbox, gasLimit, 0, 0, msg.sender, data);
        }
        emit PausePushed(s.chainId, paused, seq);
    }

    // ---------------------------------------------------------------- views

    function arrived(bytes32 msgHash) external view returns (bool) {
        return arrivedAt[msgHash] != 0;
    }

    function spokeOf(uint256 chainId) external view returns (Spoke memory) {
        return _spokeOf(chainId);
    }

    function _spokeOf(uint256 chainId) internal view returns (Spoke memory) {
        if (chainId != 0 && chainId == _s0Chain) return _spoke(0);
        if (chainId != 0 && chainId == _s1Chain) return _spoke(1);
        revert UnknownSpoke();
    }

    function _spoke(uint256 i) internal view returns (Spoke memory) {
        if (i == 0) {
            return Spoke(_s0Chain, _s0Outbox, _s0Inbox, _s0InKind, _s0Receiver, _s0OutKind, _s0Messenger, _s0MinGas);
        }
        return Spoke(_s1Chain, _s1Outbox, _s1Inbox, _s1InKind, _s1Receiver, _s1OutKind, _s1Messenger, _s1MinGas);
    }
}
