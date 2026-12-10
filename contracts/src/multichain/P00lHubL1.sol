// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IEntrySwitch} from "../interfaces/IEntrySwitch.sol";
import {R3Lib} from "../registry/R3Lib.sol";
import {L1ToL2} from "../registry/L1ToL2.sol";
import {
    RootMsg,
    P00lLib,
    IP00lInbox,
    IP00lOutboxPause,
    IOptimismPortalL2Sender,
    IArbBridge,
    IArbOutbox,
    IArbInboxBridge
} from "./P00lLib.sol";

/// @title P00lHubL1: the Sepolia hub of the multichain p00ls (DESIGN-multichain-p00ls-v0.1 §3.4, §4.2)
/// @notice Receives route roots from the two spokes' outboxes through each rollup's own L2 → L1 path,
/// and delivers them:
/// - **Receive** (`receiveFromL2`): called by Base's `OptimismPortal` during
///   `finalizeWithdrawalTransaction` (checks `msg.sender == portal` and `portal.l2Sender()` is the
///   Base outbox), or by Arbitrum's bridge during `Outbox.executeTransaction` (checks `msg.sender ==
///   bridge` and `bridge.activeOutbox().l2ToL1Sender()` is the Arbitrum outbox). It only records the
///   message's hash, so it never reverts for an authenticated message: an OP withdrawal whose call
///   fails is finalized all the same and could not be retried.
/// - **Forward** (`forward`, anyone, any number of times): a recorded message, with `forwarder` set
///   to the caller's choice, to the hub chain's inbox directly or to the other spoke's inbox over
///   the R3 rails (`L1ToL2`). **Hub only** (the pilot's default since the v0.1 amendment of
///   2026-12-08: a p00l's create, 25.8 M gas, exceeds Sepolia's 16,777,216 per-transaction cap):
///   `localInbox` is 0, the hub chain has no p00l, and a message for it is never forwarded. The
///   forwarder pays the L1 gas and is paid 90 % of the batch's carry fees on the destination; a second forward of the same root is stale there and earns nothing.
///   **For `FORWARD_EXCLUSIVE` (1 h) after the message first arrived, `forwarder` must be the
///   message's own `pusher`** (DESIGN §3.10, R3's I-R8 rule; audit R1-01): the carrier that pushed on
///   the L2 and proved and finalized its own message is paid the whole fee, and a copy of its
///   forward pays it, not the copier. Anyone may send that forward; after the hour, anyone may name
///   any forwarder (liveness if the pusher stops). A competing carrier must push, prove and finalize
///   a message of its own: equal work, first arrival wins.
/// - **Pause** (`pushPause`, anyone): the L1 `EntrySwitch`'s CHAIN scope, read now and sent to a
///   spoke's outbox with a fresh sequence, so the spoke's exits stop and resume with the switch
///   (I-M6: exits only).
/// Holds no value: ETH sent with a forward is checked to the wei and passed to the messenger in the
/// same call. No owner, admin, pause of its own, upgrade or setter; every address is immutable
/// (I-M7). Mainnet ids are refused. Not audited; local testing only.
contract P00lHubL1 {
    struct Spoke {
        uint256 chainId;
        /// @dev The spoke's outbox: the L2 sender to authenticate, and the pause target.
        address outbox;
        /// @dev The spoke's inbox: the forward target.
        address inbox;
        /// @dev How its messages arrive: `P00lLib.L2_OP` (portal) or `P00lLib.L2_ARB` (bridge).
        uint8 l2ToL1Kind;
        /// @dev The L1 caller of `receiveFromL2`: the OP portal or the Arbitrum bridge.
        address l1Receiver;
        /// @dev How the hub reaches it: an `L1ToL2` kind and messenger.
        uint8 l1ToL2Kind;
        address l1ToL2Messenger;
        uint64 minGas;
    }

    struct Config {
        address entrySwitch;
        /// @dev The hub chain's own inbox; 0 when the hub chain has no p00l (hub only).
        address localInbox;
        Spoke spoke0;
        Spoke spoke1;
    }

    uint8 internal constant _SWITCH_CHAIN = 1;
    /// @notice How long after arrival only the message's pusher may be named as its forwarder.
    uint256 public constant FORWARD_EXCLUSIVE = 1 hours;

    address public immutable entrySwitch;
    address public immutable localInbox;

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

    /// @notice When a message (hash with `forwarder` cleared) first arrived from a spoke; 0: never.
    mapping(bytes32 msgHash => uint64) public arrivedAt;
    uint64 public pauseSeq;

    event Arrived(bytes32 indexed msgHash, uint256 indexed srcChainId, uint256 indexed destChainId, uint64 leafCount);
    event Forwarded(bytes32 indexed msgHash, uint256 indexed destChainId, address forwarder);
    event PausePushed(uint256 indexed spokeChainId, bool paused, uint64 seq);

    error WrongChain();
    error BadParams();
    error NotMessenger();
    error WrongSender();
    error NotArrived();
    error UnknownSpoke();
    error BadValue();
    /// @notice Inside `FORWARD_EXCLUSIVE` a forwarder other than the message's pusher.
    error Exclusive();

    constructor(Config memory c) {
        uint256 id = block.chainid;
        if (!P00lLib.isHub(id)) revert WrongChain();
        if (c.entrySwitch == address(0) && id != R3Lib.LOCAL_L1) revert BadParams();
        if (c.spoke0.chainId == c.spoke1.chainId) revert BadParams();
        // The public test chains: every multichain address is the same on the chains that have it
        // (one deployer key, the same nonce sequence, CREATE; audit R1-04/R1-07), the hub chain's
        // inbox too when there is one.
        if (
            id != R3Lib.LOCAL_L1
                && (
                    c.spoke0.outbox != c.spoke1.outbox || c.spoke0.inbox != c.spoke1.inbox
                        || (c.localInbox != address(0) && c.localInbox != c.spoke0.inbox)
                )
        ) revert BadParams();
        _checkSpoke(c.spoke0);
        _checkSpoke(c.spoke1);
        entrySwitch = c.entrySwitch;
        localInbox = c.localInbox;
        Spoke memory s = c.spoke0;
        (_s0Chain, _s0Outbox, _s0Inbox, _s0InKind, _s0Receiver, _s0OutKind, _s0Messenger, _s0MinGas) =
            (s.chainId, s.outbox, s.inbox, s.l2ToL1Kind, s.l1Receiver, s.l1ToL2Kind, s.l1ToL2Messenger, s.minGas);
        s = c.spoke1;
        (_s1Chain, _s1Outbox, _s1Inbox, _s1InKind, _s1Receiver, _s1OutKind, _s1Messenger, _s1MinGas) =
            (s.chainId, s.outbox, s.inbox, s.l2ToL1Kind, s.l1Receiver, s.l1ToL2Kind, s.l1ToL2Messenger, s.minGas);
    }

    function _checkSpoke(Spoke memory s) internal view {
        uint256 id = block.chainid;
        if (!P00lLib.samePair(id, s.chainId) || !P00lLib.isSpoke(s.chainId)) revert WrongChain();
        if (s.outbox == address(0) || s.inbox == address(0) || s.l1Receiver == address(0) || s.minGas == 0) {
            revert BadParams();
        }
        // The L1 receiver: pinned on Sepolia (Base Sepolia's portal; Arbitrum Sepolia's bridge, read
        // from the pinned delayed inbox), any contract on the local-fast L1 (the mocks).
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
        // The way out to it: the R3 rails, pinned as for the registry.
        L1ToL2.checkKind(s.l1ToL2Kind, s.chainId);
        bytes32 pin = L1ToL2.pinnedCodeHash(s.l1ToL2Kind, id, s.chainId, s.l1ToL2Messenger);
        if (pin == bytes32(0) || s.l1ToL2Messenger.codehash != pin) revert BadParams();
    }

    // ---------------------------------------------------------------- receive (L2 → L1)

    /// @notice A spoke outbox's root message, delivered by its rollup's L2 → L1 path.
    function receiveFromL2(RootMsg calldata m) external {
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
        bytes32 h = P00lLib.msgHash(m);
        if (arrivedAt[h] == 0) arrivedAt[h] = uint64(block.timestamp);
        emit Arrived(h, m.srcChainId, m.destChainId, m.leafCount);
    }

    // ---------------------------------------------------------------- forward

    /// @notice Deliver a received message with `forwarder` as the forwarding carrier. To the hub
    /// chain: value 0, a direct call (refused, `UnknownSpoke`, when the hub chain has no p00l). To a
    /// spoke: the `L1ToL2` value rule (0 for an OP deposit and the mock; exactly the ticket's cost
    /// for a retryable, refunds to `forwarder`).
    function forward(
        RootMsg calldata m,
        address forwarder,
        uint64 gasLimit,
        uint256 maxSubmissionCost,
        uint256 maxFeePerGas
    ) external payable {
        RootMsg memory f = m;
        f.forwarder = address(0);
        bytes32 h = keccak256(abi.encode(f));
        uint256 at = arrivedAt[h];
        if (at == 0) revert NotArrived();
        if (forwarder == address(0)) revert BadParams();
        if (forwarder != m.pusher && block.timestamp < at + FORWARD_EXCLUSIVE) revert Exclusive();
        f.forwarder = forwarder;
        if (m.destChainId == block.chainid) {
            if (localInbox == address(0)) revert UnknownSpoke();
            if (msg.value != 0) revert BadValue();
            IP00lInbox(localInbox).receiveRoot(f);
        } else {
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
                abi.encodeCall(IP00lInbox.receiveRoot, (f))
            );
        }
        emit Forwarded(h, m.destChainId, forwarder);
    }

    // ---------------------------------------------------------------- pause

    /// @notice Send the L1 switch's CHAIN scope, as it is now, to spoke `spokeChainId`'s outbox.
    /// Anyone; the value rule of `forward`.
    function pushPause(uint256 spokeChainId, uint64 gasLimit, uint256 maxSubmissionCost, uint256 maxFeePerGas)
        external
        payable
        returns (bool paused, uint64 seq)
    {
        Spoke memory s = _spokeOf(spokeChainId);
        if (gasLimit < s.minGas) revert BadParams();
        L1ToL2.checkValue(s.l1ToL2Kind, gasLimit, maxSubmissionCost, maxFeePerGas);
        paused = entrySwitch != address(0) && !IEntrySwitch(entrySwitch).isOpen(_SWITCH_CHAIN);
        seq = ++pauseSeq;
        L1ToL2.send(
            s.l1ToL2Kind,
            s.l1ToL2Messenger,
            s.chainId,
            s.outbox,
            gasLimit,
            maxSubmissionCost,
            maxFeePerGas,
            msg.sender,
            abi.encodeCall(IP00lOutboxPause.receivePause, (paused, seq))
        );
        emit PausePushed(spokeChainId, paused, seq);
    }

    // ---------------------------------------------------------------- views

    /// @notice Whether a message (hash with `forwarder` cleared) has arrived.
    function arrived(bytes32 msgHash) external view returns (bool) {
        return arrivedAt[msgHash] != 0;
    }

    function spokeOf(uint256 chainId) external view returns (Spoke memory) {
        return _spokeOf(chainId);
    }

    function _spokeOf(uint256 chainId) internal view returns (Spoke memory) {
        if (chainId == _s0Chain) return _spoke(0);
        if (chainId == _s1Chain) return _spoke(1);
        revert UnknownSpoke();
    }

    function _spoke(uint256 i) internal view returns (Spoke memory) {
        if (i == 0) {
            return Spoke(_s0Chain, _s0Outbox, _s0Inbox, _s0InKind, _s0Receiver, _s0OutKind, _s0Messenger, _s0MinGas);
        }
        return Spoke(_s1Chain, _s1Outbox, _s1Inbox, _s1InKind, _s1Receiver, _s1OutKind, _s1Messenger, _s1MinGas);
    }
}
