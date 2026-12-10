// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {R3Lib} from "./R3Lib.sol";
import {IZZecL2} from "./interfaces/IR3.sol";

/// @title ZZecRegistryL2: the zZEC registry's destination side (Base, Arbitrum)
/// @notice SPEC-registry-r3-v0.1 §2.4. Accepts roots only from the aliased L1 registry (a Base
/// deposit or an Arbitrum retryable sent by `ZZecRegistryL1.push`; the mock messenger's harness on
/// local-fast) and mints `ZZecL2` for each leaf opened under one of them.
/// - **Ranges in arrival order.** Each accepted root covers the leaves `[from, to)` it added, so the
///   ranges are contiguous and disjoint whatever the messenger does: a lost message's leaves fall
///   into the next root, an older message arriving late is stale and ignored (I-R6).
/// - **One mint per transfer.** The consumed bitmap is keyed by `seq`: the source is one pinned
///   registry on one pinned chain, so `seq` and the transfer id are one-to-one (I-R5).
/// - **Never more than what was locked.** `mintedIn + amount ≤ latestBurnedOut` on every mint (I-R1):
///   a bug in this contract's Merkle check under honest roots mints at most the zZEC in flight (I-R10).
/// - **Payees (I-R8).** `amount − relayFee` to the leaf's recipient; `relayFee` to the covering push's
///   beneficiary while `block.timestamp < arrivedAt + exclusive`, or whenever the beneficiary mints;
///   after the window, to the caller.
/// - `receiveRoot` and `mint` are permissionless (the first by the rollup's aliasing), read no
///   switch and have no deadline (I-R9, I-R11).
/// - No owner, admin, pause, upgrade, burn or outbound message.
/// Not audited; local testing only.
contract ZZecRegistryL2 {
    struct Push {
        bytes32 root;
        uint64 from;
        uint64 to;
        uint64 arrivedAt;
        uint64 l1Block;
        address beneficiary;
        uint128 burnedOut;
    }

    uint256 public constant DEPTH = R3Lib.DEPTH;
    bytes32 public constant LEAF_TAG = R3Lib.LEAF_TAG;

    uint256 public immutable srcChainId;
    address public immutable l1Registry;
    address public immutable aliasedL1Registry;
    IZZecL2 public immutable token;
    /// The covering pusher's window, seconds (1 h on mainnet and the public testnet, Q11).
    uint64 public immutable exclusive;

    /// Leaves covered by accepted roots.
    uint64 public coveredUpTo;
    /// `burnedOut` of the latest accepted root.
    uint128 public latestBurnedOut;
    uint128 internal _mintedIn;
    /// Accepted roots; ids start at 1.
    uint32 public pushCount;
    mapping(uint32 => Push) internal _pushes;
    mapping(uint256 => uint256) internal _consumedWord;

    event RootReceived(
        uint32 indexed pushId,
        bytes32 root,
        uint64 from,
        uint64 to,
        uint128 burnedOut,
        address beneficiary,
        uint64 l1Block,
        uint64 arrivedAt
    );
    event RootStale(bytes32 root, uint64 leafCount);
    event Minted(
        bytes32 indexed transferId,
        uint64 indexed seq,
        address indexed recipient,
        uint64 amount,
        uint64 relayFee,
        address feePayee,
        uint32 pushId
    );

    error WrongChain();
    error BadParams();
    error NotL1Registry();
    error BadRoot();
    error UnknownPush();
    error OutOfRange();
    error WrongSource();
    error WrongDestination();
    error BadProof();
    error AlreadyMinted();
    error OverBurned();

    constructor(uint256 srcChainId_, address l1Registry_, IZZecL2 token_, uint64 exclusive_) {
        if (!R3Lib.isPair(srcChainId_, block.chainid)) revert WrongChain();
        if (l1Registry_ == address(0) || exclusive_ == 0) revert BadParams();
        if (token_.minter() != address(this)) revert BadParams();
        srcChainId = srcChainId_;
        l1Registry = l1Registry_;
        aliasedL1Registry = R3Lib.aliasOf(l1Registry_);
        token = token_;
        exclusive = exclusive_;
    }

    // ---------------------------------------------------------------- roots

    /// @notice A root of the L1 registry's tree for this chain, delivered by the rollup's L1 → L2
    /// path. A root that adds no leaves is stale (an event, no revert, so a late or duplicated
    /// message completes and is gone); the first root is accepted even if empty (the opening drill).
    function receiveRoot(
        bytes32 root,
        uint64 leafCount,
        uint128 burnedOut_,
        uint64 l1Block,
        uint64 l1Time,
        address beneficiary
    ) external {
        if (msg.sender != aliasedL1Registry) revert NotL1Registry();
        uint64 from = coveredUpTo;
        uint32 id = pushCount;
        if (id != 0 && leafCount <= from) {
            emit RootStale(root, leafCount);
            return;
        }
        if (burnedOut_ < latestBurnedOut || leafCount > R3Lib.MAX_LEAVES || beneficiary == address(0)) revert BadRoot();
        unchecked {
            id += 1;
        }
        uint64 arrivedAt = uint64(block.timestamp) > l1Time ? uint64(block.timestamp) : l1Time;
        pushCount = id;
        _pushes[id] = Push(root, from, leafCount, arrivedAt, l1Block, beneficiary, burnedOut_);
        coveredUpTo = leafCount;
        latestBurnedOut = burnedOut_;
        emit RootReceived(id, root, from, leafCount, burnedOut_, beneficiary, l1Block, arrivedAt);
    }

    // ---------------------------------------------------------------- mints

    /// @notice Mint `leaf` under accepted root `pushId`. Permissionless; any failed check reverts.
    function mint(uint32 pushId, R3Lib.Leaf calldata leaf, bytes32[24] calldata path) external {
        Push memory p = _pushOf(pushId);
        _mint(pushId, p, leaf, path);
    }

    /// @notice Several leaves under one root; any failing item reverts the whole call.
    function mintMany(uint32 pushId, R3Lib.Leaf[] calldata leaves, bytes32[24][] calldata paths) external {
        uint256 n = leaves.length;
        if (n == 0 || n != paths.length) revert BadParams();
        Push memory p = _pushOf(pushId);
        for (uint256 k; k < n; ++k) {
            _mint(pushId, p, leaves[k], paths[k]);
        }
    }

    function _pushOf(uint32 pushId) internal view returns (Push memory p) {
        if (pushId == 0 || pushId > pushCount) revert UnknownPush();
        p = _pushes[pushId];
    }

    function _mint(uint32 pushId, Push memory p, R3Lib.Leaf calldata leaf, bytes32[24] calldata path) internal {
        if (leaf.leafIndex < p.from || leaf.leafIndex >= p.to) revert OutOfRange();
        if (leaf.srcChainId != srcChainId || leaf.srcRegistry != l1Registry) revert WrongSource();
        if (leaf.destChainId != block.chainid || leaf.destRegistry != address(this)) revert WrongDestination();
        if (!_verify(p.root, R3Lib.leafHash(leaf), leaf.leafIndex, path)) revert BadProof();
        uint64 s = leaf.seq;
        uint256 bit = uint256(1) << (s & 255);
        uint256 word = _consumedWord[s >> 8];
        if (word & bit != 0) revert AlreadyMinted();
        uint128 minted = _mintedIn + leaf.amount;
        if (minted > latestBurnedOut) revert OverBurned();

        _consumedWord[s >> 8] = word | bit;
        _mintedIn = minted;

        // The L1 registry guarantees relayFee < amount; checked math keeps a bad leaf from wrapping.
        address payee = (block.timestamp < uint256(p.arrivedAt) + exclusive || msg.sender == p.beneficiary)
            ? p.beneficiary
            : msg.sender;
        token.mint(leaf.recipient, leaf.amount - leaf.relayFee);
        token.mint(payee, leaf.relayFee);
        emit Minted(
            R3Lib.transferId(srcChainId, l1Registry, s), s, leaf.recipient, leaf.amount, leaf.relayFee, payee, pushId
        );
    }

    /// @dev The Merkle check. `virtual` only so the invariant suite's broken-verifier handler can
    /// show the in-flight bound (I-R10); a deployment uses this body.
    function _verify(bytes32 root, bytes32 leaf, uint256 i, bytes32[24] calldata path)
        internal
        view
        virtual
        returns (bool)
    {
        return R3Lib.verify(root, leaf, i, path);
    }

    // ---------------------------------------------------------------- views

    /// @notice Cumulative zat minted from `src` (fees included); 0 for any other source.
    function mintedIn(uint256 src) external view returns (uint128) {
        return src == srcChainId ? _mintedIn : 0;
    }

    /// @notice Always 0 in v0.1: nothing leaves an L2 through the registry. Same ABI as on L1.
    function burnedOut(uint256) external pure returns (uint128) {
        return 0;
    }

    /// @notice Always 0: no chain but Ethereum mints from burned ZEC.
    function mintedFromZec() external pure returns (uint256) {
        return 0;
    }

    /// @notice zZEC locked on L1 for this chain, as of the latest root, not yet minted here.
    function inFlightSeen() external view returns (uint128) {
        return latestBurnedOut - _mintedIn;
    }

    function consumed(uint64 s) external view returns (bool) {
        return _consumedWord[s >> 8] & (uint256(1) << (s & 255)) != 0;
    }

    function transferIdOf(uint64 s) external view returns (bytes32) {
        return R3Lib.transferId(srcChainId, l1Registry, s);
    }

    function getPush(uint32 id) external view returns (Push memory) {
        return _pushes[id];
    }
}
