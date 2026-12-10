// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {ZZEC} from "../ZZEC.sol";
import {IEntrySwitch} from "../interfaces/IEntrySwitch.sol";
import {R3Lib} from "./R3Lib.sol";
import {L1ToL2} from "./L1ToL2.sol";
import {IZZecRegistryL2} from "./interfaces/IR3.sol";

/// @title ZZecRegistryL1: the zZEC registry's Ethereum side (R3, Ethereum → Base and Arbitrum)
/// @notice SPEC-registry-r3-v0.1 §2.3. Locks L1 zZEC and records each move as a leaf of its
/// destination's append-only Merkle tree (depth 24); `push` sends a destination's root, leaf count
/// and cumulative `burnedOut` through that rollup's own L1 → L2 path, where `ZZecRegistryL2` mints
/// each leaf by its Merkle path.
/// - **Routes.** Exactly two, immutable: 1 → {8453, 42161}, 11155111 → {84532, 421614}, or the
///   local-fast L1 → its two other anvils. Base takes an `OptimismPortal` deposit, Arbitrum a
///   retryable, local-fast the `R3MockMessenger`, all through `L1ToL2` (shared with the
///   checkpoint relay). Each messenger's address and code hash are pinned (`L1ToL2`): the
///   public testnet's (Sepolia → Base Sepolia, Arbitrum Sepolia) since the R3 pilot; mainnet's
///   are not pinned, so a mainnet route is refused.
/// - **A sink.** `ZZEC` has no burn, so a move locks its zZEC here. Nothing ever leaves: there is
///   no function that moves zZEC or ETH out (I-R4). No way back in v0.1 (DECISIONS 2026-12-06, Q1).
/// - **The switch.** `send` and `sendMany` check the L1 `EntrySwitch`'s CHAIN scope (as H's
///   locks); `push` never does (I-R11). No send once `ZZEC` took its snapshot (I-R12).
/// - **Containment.** No function reads any L2 state (I-R10): its external reads are the
///   token and the switch, nothing else.
/// - No owner, no admin, no pause of its own, no upgrade, no setter, no rescue.
/// Not audited; local testing only.
contract ZZecRegistryL1 {
    enum Kind {
        MOCK,
        OP_PORTAL,
        ARB_INBOX
    }

    struct Route {
        uint256 destChainId;
        address destRegistry;
        address destToken;
        Kind kind;
        address messenger;
        uint64 minRelayFee;
        uint64 minL2Gas;
    }

    struct Config {
        ZZEC zZEC;
        address entrySwitch; // 0 only on the local-fast profile
        Route route0;
        Route route1;
        uint64 minTransfer; // zat
        uint64 openAt; // sends refused before it (the opening drill, §2.8)
    }

    struct Item {
        address recipient;
        uint64 amount;
        uint64 relayFee;
    }

    /// Per destination: leaves so far and the cumulative zat locked toward it (fees included).
    struct Dest {
        uint64 leafCount;
        uint128 burnedOut;
    }

    uint256 public constant DEPTH = R3Lib.DEPTH;
    bytes32 public constant LEAF_TAG = R3Lib.LEAF_TAG;
    uint8 internal constant _SWITCH_CHAIN = 1;
    /// The relay-fee floor of every profile (Q6) and the minimum transfer per profile (Q5), zat.
    uint64 public constant FEE_FLOOR = 6_000;
    uint64 public constant MIN_TRANSFER_MAINNET = 5_000_000; // 0.05 zZEC
    uint64 public constant MIN_TRANSFER_TEST = 1_000_000; // 0.01 zZEC

    ZZEC public immutable zZEC;
    address public immutable entrySwitch;
    uint64 public immutable minTransfer;
    uint64 public immutable openAt;

    uint256 internal immutable _r0Dest;
    address internal immutable _r0Registry;
    address internal immutable _r0Token;
    Kind internal immutable _r0Kind;
    address internal immutable _r0Messenger;
    uint64 internal immutable _r0MinFee;
    uint64 internal immutable _r0MinL2Gas;

    uint256 internal immutable _r1Dest;
    address internal immutable _r1Registry;
    address internal immutable _r1Token;
    Kind internal immutable _r1Kind;
    address internal immutable _r1Messenger;
    uint64 internal immutable _r1MinFee;
    uint64 internal immutable _r1MinL2Gas;

    /// The next global sequence number.
    uint64 public seq;
    mapping(uint256 => Dest) internal _dest;
    mapping(uint256 => bytes32[24]) internal _branch;

    event Sent(
        bytes32 indexed transferId,
        uint64 indexed seq,
        uint256 indexed destChainId,
        uint64 leafIndex,
        address recipient,
        uint64 amount,
        uint64 relayFee,
        bytes32 leaf
    );
    event RootPushed(
        uint256 indexed destChainId, bytes32 root, uint64 leafCount, uint128 burnedOut, address beneficiary
    );

    error WrongChain();
    error BadParams();
    error BadRoute();
    error NotOpen();
    error EntriesPaused();
    error Snapshotted();
    error BadRecipient();
    error BelowMinTransfer();
    error FeeBelowFloor();
    error FeeNotBelowAmount();
    error TreeFull();
    error TransferFailed();
    error BadValue();

    constructor(Config memory c) {
        uint256 id = block.chainid;
        if (id != R3Lib.ETHEREUM && id != R3Lib.SEPOLIA && id != R3Lib.LOCAL_L1) revert WrongChain();
        if (address(c.zZEC) == address(0)) revert BadParams();
        if (c.entrySwitch == address(0) && id != R3Lib.LOCAL_L1) revert BadParams();
        _checkRoute(c.route0, c.minTransfer);
        _checkRoute(c.route1, c.minTransfer);
        if (c.route0.destChainId == c.route1.destChainId) revert BadParams();
        if (c.minTransfer < (id == R3Lib.ETHEREUM ? MIN_TRANSFER_MAINNET : MIN_TRANSFER_TEST)) revert BadParams();
        if (c.openAt < block.timestamp) revert BadParams();
        if (c.zZEC.epoch() != 0) revert Snapshotted();

        zZEC = c.zZEC;
        entrySwitch = c.entrySwitch;
        minTransfer = c.minTransfer;
        openAt = c.openAt;
        (_r0Dest, _r0Registry, _r0Token, _r0Kind, _r0Messenger, _r0MinFee, _r0MinL2Gas) = (
            c.route0.destChainId,
            c.route0.destRegistry,
            c.route0.destToken,
            c.route0.kind,
            c.route0.messenger,
            c.route0.minRelayFee,
            c.route0.minL2Gas
        );
        (_r1Dest, _r1Registry, _r1Token, _r1Kind, _r1Messenger, _r1MinFee, _r1MinL2Gas) = (
            c.route1.destChainId,
            c.route1.destRegistry,
            c.route1.destToken,
            c.route1.kind,
            c.route1.messenger,
            c.route1.minRelayFee,
            c.route1.minL2Gas
        );
    }

    function _checkRoute(Route memory r, uint64 minTransfer_) internal view {
        if (!R3Lib.isPair(block.chainid, r.destChainId)) revert WrongChain();
        if (r.destRegistry == address(0) || r.destToken == address(0) || r.messenger == address(0)) {
            revert BadParams();
        }
        L1ToL2.checkKind(uint8(r.kind), r.destChainId);
        bytes32 pin = _pinnedCodeHash(r.kind, r.destChainId, r.messenger);
        if (pin == bytes32(0) || r.messenger.codehash != pin) revert BadParams();
        if (r.minRelayFee < FEE_FLOOR || minTransfer_ <= r.minRelayFee || r.minL2Gas == 0) revert BadParams();
    }

    /// @dev The messenger code hash per kind, destination and messenger address, pinned from the
    /// rollups' docs and read on chain at build time (no invented addresses or hashes, SPEC v0.11
    /// §1.1): Sepolia → Base Sepolia and Arbitrum Sepolia only (`L1ToL2.pinnedCodeHash`); mainnet
    /// routes are refused until pinned. `virtual` only so a test can exercise the public kinds'
    /// code paths on a local EVM; a deployment uses this body.
    function _pinnedCodeHash(Kind kind, uint256 destChainId, address messenger)
        internal
        view
        virtual
        returns (bytes32)
    {
        return L1ToL2.pinnedCodeHash(uint8(kind), block.chainid, destChainId, messenger);
    }

    // ---------------------------------------------------------------- sends

    /// @notice Lock `amount` zat of zZEC and record a move of it to `recipient` on `destChainId`;
    /// `relayFee` of it goes to whoever relays (§3.3). Needs this contract's allowance.
    function send(uint256 destChainId, address recipient, uint64 amount, uint64 relayFee)
        external
        returns (uint64 s, bytes32 transferId)
    {
        (s, transferId) = _send(destChainId, recipient, amount, relayFee);
        _pull(amount);
    }

    /// @notice `send` after an EIP-2612 permit of `amount` from the caller to this contract. A permit
    /// already used (a copied signature submitted first) does not block the send if the allowance
    /// is there.
    function sendWithPermit(
        uint256 destChainId,
        address recipient,
        uint64 amount,
        uint64 relayFee,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s_
    ) external returns (uint64 s, bytes32 transferId) {
        try zZEC.permit(msg.sender, address(this), amount, deadline, v, r, s_) {} catch {}
        (s, transferId) = _send(destChainId, recipient, amount, relayFee);
        _pull(amount);
    }

    /// @notice Several moves to one destination, one pull of the total. Each item is checked as in
    /// `send`; one `Sent` per item. Returns the first item's sequence number.
    function sendMany(uint256 destChainId, Item[] calldata items) external returns (uint64 firstSeq) {
        uint256 n = items.length;
        if (n == 0) revert BadParams();
        firstSeq = seq;
        uint256 total;
        for (uint256 k; k < n; ++k) {
            Item calldata it = items[k];
            _send(destChainId, it.recipient, it.amount, it.relayFee);
            total += it.amount;
        }
        _pull(total);
    }

    function _send(uint256 destChainId, address recipient, uint64 amount, uint64 relayFee)
        internal
        returns (uint64 s, bytes32 transferId)
    {
        if (block.timestamp < openAt) revert NotOpen();
        if (entrySwitch != address(0) && !IEntrySwitch(entrySwitch).isOpen(_SWITCH_CHAIN)) revert EntriesPaused();
        if (zZEC.epoch() != 0) revert Snapshotted();
        Route memory r = _route(destChainId);
        if (recipient == address(0) || recipient == r.destRegistry || recipient == r.destToken) revert BadRecipient();
        if (amount < minTransfer) revert BelowMinTransfer();
        if (relayFee < r.minRelayFee) revert FeeBelowFloor();
        if (relayFee >= amount) revert FeeNotBelowAmount();
        Dest storage d = _dest[destChainId];
        uint64 i = d.leafCount;
        if (i >= R3Lib.MAX_LEAVES) revert TreeFull();

        s = seq++;
        d.leafCount = i + 1;
        d.burnedOut += amount;
        bytes32 leaf = R3Lib.leafHash(
            R3Lib.Leaf({
                seq: s,
                leafIndex: i,
                srcChainId: block.chainid,
                srcRegistry: address(this),
                destChainId: destChainId,
                destRegistry: r.destRegistry,
                recipient: recipient,
                amount: amount,
                relayFee: relayFee
            })
        );
        R3Lib.insert(_branch[destChainId], i, leaf);
        transferId = R3Lib.transferId(block.chainid, address(this), s);
        emit Sent(transferId, s, destChainId, i, recipient, amount, relayFee, leaf);
    }

    /// @dev The one interaction of a send, last: the token is `ZZEC`, fixed at deployment.
    function _pull(uint256 amount) internal {
        if (!zZEC.transferFrom(msg.sender, address(this), amount)) revert TransferFailed();
    }

    // ---------------------------------------------------------------- push

    /// @notice Send `destChainId`'s current root, leaf count and `burnedOut` to its L2 registry,
    /// naming `beneficiary` as the pusher (paid the relay fees of the leaves this root covers
    /// first, §3.3). Permissionless, never paused, allowed before `openAt`, and with no new leaves.
    /// Value: 0 for a deposit and the mock; exactly `maxSubmissionCost + l2GasLimit × maxFeePerGas`
    /// for a retryable (the registry never holds ETH).
    function push(
        uint256 destChainId,
        address beneficiary,
        uint64 l2GasLimit,
        uint256 maxSubmissionCost,
        uint256 maxFeePerGas
    ) external payable {
        Route memory r = _route(destChainId);
        if (beneficiary == address(0) || l2GasLimit < r.minL2Gas) revert BadParams();
        L1ToL2.checkValue(uint8(r.kind), l2GasLimit, maxSubmissionCost, maxFeePerGas);
        Dest memory d = _dest[destChainId];
        bytes32 root = R3Lib.root(_branch[destChainId], d.leafCount);
        bytes memory data = abi.encodeCall(
            IZZecRegistryL2.receiveRoot,
            (root, d.leafCount, d.burnedOut, uint64(block.number), uint64(block.timestamp), beneficiary)
        );
        L1ToL2.send(
            uint8(r.kind),
            r.messenger,
            destChainId,
            r.destRegistry,
            l2GasLimit,
            maxSubmissionCost,
            maxFeePerGas,
            beneficiary,
            data
        );
        emit RootPushed(destChainId, root, d.leafCount, d.burnedOut, beneficiary);
    }

    // ---------------------------------------------------------------- views

    function _route(uint256 destChainId) internal view returns (Route memory) {
        if (destChainId == _r0Dest) {
            return Route(_r0Dest, _r0Registry, _r0Token, _r0Kind, _r0Messenger, _r0MinFee, _r0MinL2Gas);
        }
        if (destChainId == _r1Dest) {
            return Route(_r1Dest, _r1Registry, _r1Token, _r1Kind, _r1Messenger, _r1MinFee, _r1MinL2Gas);
        }
        revert BadRoute();
    }

    function routes() external view returns (Route[2] memory rs) {
        rs[0] = _route(_r0Dest);
        rs[1] = _route(_r1Dest);
    }

    function rootOf(uint256 destChainId) external view returns (bytes32) {
        _route(destChainId);
        return R3Lib.root(_branch[destChainId], _dest[destChainId].leafCount);
    }

    function leafCountOf(uint256 destChainId) external view returns (uint64) {
        return _dest[destChainId].leafCount;
    }

    /// @notice Cumulative zat locked toward `destChainId` (fees included). The same ABI on every chain.
    function burnedOut(uint256 destChainId) external view returns (uint128) {
        return _dest[destChainId].burnedOut;
    }

    /// @notice Always 0 in v0.1: nothing comes back to L1 through the registry.
    function mintedIn(uint256) external pure returns (uint128) {
        return 0;
    }

    /// @notice zZEC minted on this chain from burned ZEC (`BurnMint`, plus what migrated in).
    function mintedFromZec() external view returns (uint256) {
        return zZEC.totalSupply();
    }

    /// @notice Σ over both routes of `burnedOut`.
    function locked() external view returns (uint256) {
        return uint256(_dest[_r0Dest].burnedOut) + _dest[_r1Dest].burnedOut;
    }

    function transferIdOf(uint64 s) external view returns (bytes32) {
        return R3Lib.transferId(block.chainid, address(this), s);
    }
}
