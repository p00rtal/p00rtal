// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {R3Lib} from "./R3Lib.sol";
import {ZZecRegistryL1} from "./ZZecRegistryL1.sol";
import {IBurnMintView, IAnchorUsable} from "./interfaces/IBurnMintView.sol";

/// @title MintDelivery: A+, L1 mints delivered to an L2 through the zZEC registry
/// @notice DESIGN-l1-mirror-and-batched-delivery-v0.1 §2 with DECISIONS 2026-12-06 D3, D4 and Q2:
/// A+ delivers through the registry (`ZZecRegistryL1.sendMany`), so there is no distributor and no
/// canonical deposit, and the L2 recipient receives the registry's `ZZecL2`.
/// - **No `BurnMint` change (D3).** The user burns with `recipient = MintDelivery` and
///   `nonce = nonceOf(opening)`, the hash of the L2 chain, the L2 recipient, the batcher's `fee`,
///   the leaf's `relayFee`, the `deadline`, the L1 fallback and a salt. The memo carries only the
///   mint binding, so the destination stays hidden until someone opens the commitment.
/// - **Only what really arrived.** An item counts only if `BurnMint` minted it to this contract:
///   a Lane P claim in status `Minted`, or an item of a `Minted` batch re-supplied in calldata and
///   checked against the batch's `itemsHash`; and, once `BurnMint` took its snapshot, only if it
///   minted at or before the snapshot's block (after it `BurnMint` credits a successor instead).
/// - **Anyone delivers** any opened item, at any time, alone or with others to the same L2: the
///   items go into one `sendMany`, each as a leaf of `amount − fee` to the committed L2 recipient
///   with the committed `relayFee`; the caller's `feeTo` gets the `fee`s in L1 zZEC. Items already
///   moved are skipped, so one front-run item does not revert a batch (audit R-2 L-1).
/// - **The fallback (D4).** After the committed `deadline`, the item's payee alone may take the
///   full amount on L1 (`release`): the committed `l1Fallback`; with none, once `BurnMint` took its
///   snapshot (the registry then refuses every send), the committed `l2Recipient`, at the same
///   address on L1 (audit R-2 F-3). Nobody can send an item anywhere else.
/// - **Credited items (audit R-2 F-1, DESIGN §2.6).** An item `BurnMint` finalized after its
///   snapshot is credited to this contract (`successorCredit`), not minted. Their payees vote,
///   weighted by amount, for a successor generation (`vote*`); from `MOVE_DELAY` after the
///   snapshot, once one candidate holds more than half of the pending credit, anyone moves the
///   credit there (`moveCredit`: to that successor
///   only, again for later credits), and each payee takes its item in the successor's zZEC
///   (`claimCredit*`). No admin picks the successor.
/// - Each item moves once (a bitmap per batch, a flag per claim); a delivery, a release and a
///   credit claim race, the first wins.
/// An opening the registry refuses (an amount under its minimum, a fee under its floor, a paused
/// registry) cannot be delivered; with `l1Fallback = 0` it then stays here until a snapshot: the
/// client checks an opening against the registry before the burn.
/// No owner, no admin, no pause, no upgrade, no setter.
/// Not audited; local testing only.
contract MintDelivery {
    using SafeERC20 for IERC20;

    struct Opening {
        uint256 l2ChainId;
        address l2Recipient;
        uint64 fee; // zat to the deliverer, in L1 zZEC
        uint64 relayFee; // zat to the registry's pusher, inside the leaf
        uint64 deadline; // the fallback opens after it (D4: the client's default is the mint + 24 h)
        address l1Fallback; // 0: no L1 exit before a snapshot; after one, the L2 recipient's address
        bytes32 salt;
    }

    uint8 internal constant _MINTED = 5; // BurnMint.Status.Minted
    uint8 internal constant _BATCH_MINTED = 2; // BurnMint.BatchStatus.Minted
    /// The first credit move waits this long after the snapshot (F-1).
    uint256 public constant MOVE_DELAY = 14 days;

    IBurnMintView public immutable burnMint;
    IERC20 public immutable zZEC;
    ZZecRegistryL1 public immutable registry;

    mapping(uint256 => bool) public mintDone;
    mapping(uint256 => mapping(uint256 => uint256)) internal _batchDone;

    /// The successor generation the credit moves to (0 until a vote carries), and its zZEC.
    address public successor;
    IERC20 public successorZZEC;
    /// Credited amount voting for each candidate successor; whether an item (by key) voted.
    mapping(address => uint256) public votes;
    mapping(bytes32 => bool) public voted;

    event Delivered(
        bytes32 indexed key, uint256 indexed destChainId, address indexed l2Recipient, uint256 amount, uint64 fee
    );
    event Released(bytes32 indexed key, address indexed to, uint256 amount);
    event Voted(bytes32 indexed key, address indexed candidate, uint256 amount);
    event CreditMoved(address indexed successor, uint256 amount);
    event CreditClaimed(bytes32 indexed key, address indexed to, uint256 amount);

    error WrongChain();
    error BadParams();
    error NotMinted();
    error BadItems();
    error BadOpening();
    error Done();
    error TooEarly();
    error NotFallback();
    error NoMajority();
    error BadSuccessor();

    constructor(IBurnMintView burnMint_, ZZecRegistryL1 registry_) {
        uint256 id = block.chainid;
        if (id != R3Lib.ETHEREUM && id != R3Lib.SEPOLIA && id != R3Lib.LOCAL_L1) revert WrongChain();
        if (address(burnMint_).code.length == 0 || address(registry_).code.length == 0) revert BadParams();
        address t = burnMint_.zZEC();
        if (t == address(0) || address(registry_.zZEC()) != t) revert BadParams();
        burnMint = burnMint_;
        registry = registry_;
        zZEC = IERC20(t);
    }

    /// @notice The `nonce` a burn to this contract carries for `o`.
    function nonceOf(Opening calldata o) public pure returns (uint256) {
        return uint256(
            keccak256(
                abi.encode(
                    "p00rtal-deliver-v1", o.l2ChainId, o.l2Recipient, o.fee, o.relayFee, o.deadline, o.l1Fallback, o.salt
                )
            )
        );
    }

    // ---------------------------------------------------------------- delivery

    /// @notice Deliver Lane P claims `mintIds`, opened by `openings`, to `destChainId`. Claims
    /// already moved are skipped; reverts `Done` if none is left.
    function deliverMints(uint256 destChainId, uint256[] calldata mintIds, Opening[] calldata openings, address feeTo)
        external
    {
        uint256 n = mintIds.length;
        if (n == 0 || n != openings.length || feeTo == address(0)) revert BadParams();
        ZZecRegistryL1.Item[] memory items = new ZZecRegistryL1.Item[](n);
        uint256 fees;
        uint256 sent;
        uint256 m;
        for (uint256 k; k < n; ++k) {
            uint256 amount = _takeMint(mintIds[k], openings[k], true);
            if (amount == 0) continue; // already moved (L-1)
            (items[m++], fees, sent) = _item(destChainId, openings[k], amount, fees, sent);
            emit Delivered(
                _mintKey(mintIds[k]), destChainId, openings[k].l2Recipient, amount, openings[k].fee
            );
        }
        _send(destChainId, items, m, sent, fees, feeTo);
    }

    /// @notice Deliver items `indexes` of minted batch `batchId` (its items re-supplied as `items`).
    /// Items already moved are skipped; reverts `Done` if none is left.
    function deliverBatch(
        uint256 destChainId,
        uint256 batchId,
        IBurnMintView.MintItem[] calldata items,
        uint256[] calldata indexes,
        Opening[] calldata openings,
        address feeTo
    ) external {
        uint256 n = indexes.length;
        if (n == 0 || n != openings.length || feeTo == address(0)) revert BadParams();
        _checkBatch(batchId, items);
        ZZecRegistryL1.Item[] memory out = new ZZecRegistryL1.Item[](n);
        uint256 fees;
        uint256 sent;
        uint256 m;
        for (uint256 k; k < n; ++k) {
            uint256 amount = _takeBatchItem(batchId, items, indexes[k], openings[k], true);
            if (amount == 0) continue; // already moved (L-1)
            (out[m++], fees, sent) = _item(destChainId, openings[k], amount, fees, sent);
            emit Delivered(
                _batchKey(batchId, indexes[k]), destChainId, openings[k].l2Recipient, amount, openings[k].fee
            );
        }
        _send(destChainId, out, m, sent, fees, feeTo);
    }

    function _item(uint256 destChainId, Opening calldata o, uint256 amount, uint256 fees, uint256 sent)
        internal
        pure
        returns (ZZecRegistryL1.Item memory it, uint256, uint256)
    {
        if (o.l2ChainId != destChainId || amount > type(uint64).max || o.fee >= amount) revert BadOpening();
        uint64 net = uint64(amount) - o.fee;
        it = ZZecRegistryL1.Item({recipient: o.l2Recipient, amount: net, relayFee: o.relayFee});
        return (it, fees + o.fee, sent + net);
    }

    /// @dev Sends the first `m` items; none (every item already moved) reverts `Done`.
    function _send(
        uint256 destChainId,
        ZZecRegistryL1.Item[] memory items,
        uint256 m,
        uint256 sent,
        uint256 fees,
        address feeTo
    ) internal {
        if (m == 0) revert Done();
        assembly ("memory-safe") {
            mstore(items, m) // shrink to the items taken (m <= the allocated length)
        }
        zZEC.forceApprove(address(registry), sent);
        registry.sendMany(destChainId, items);
        if (fees > 0) zZEC.safeTransfer(feeTo, fees);
    }

    // ---------------------------------------------------------------- the fallback

    /// @notice After `o.deadline`, the item's payee takes Lane P claim `mintId` whole, on L1.
    function releaseMint(uint256 mintId, Opening calldata o) external {
        address to = _checkFallback(o);
        uint256 amount = _takeMint(mintId, o, false);
        zZEC.safeTransfer(to, amount);
        emit Released(_mintKey(mintId), to, amount);
    }

    /// @notice After `o.deadline`, the item's payee takes item `index` of minted batch `batchId`.
    function releaseBatchItem(
        uint256 batchId,
        IBurnMintView.MintItem[] calldata items,
        uint256 index,
        Opening calldata o
    ) external {
        address to = _checkFallback(o);
        _checkBatch(batchId, items);
        uint256 amount = _takeBatchItem(batchId, items, index, o, false);
        zZEC.safeTransfer(to, amount);
        emit Released(_batchKey(batchId, index), to, amount);
    }

    function _checkFallback(Opening calldata o) internal view returns (address to) {
        to = _payee(o);
        if (to == address(0) || msg.sender != to) revert NotFallback();
        if (block.timestamp <= o.deadline) revert TooEarly();
    }

    /// @dev Who may take an item on L1: the committed fallback; with none, once `BurnMint` took its
    /// snapshot (no send can leave any more), the committed L2 recipient at the same address on L1
    /// (F-3: an EOA's own key; a contract recipient with no code of its own on L1 cannot act).
    function _payee(Opening calldata o) internal view returns (address) {
        if (o.l1Fallback != address(0)) return o.l1Fallback;
        return burnMint.snapshotInfo().epoch != 0 ? o.l2Recipient : address(0);
    }

    // ---------------------------------------------------------------- credited items (F-1)

    /// @notice The payee of credited Lane P claim `mintId` votes for successor `to`, with its amount.
    function voteMint(uint256 mintId, Opening calldata o, address to) external {
        _vote(_mintKey(mintId), _creditedMint(mintId, o), to);
    }

    /// @notice The payee of credited item `index` of batch `batchId` votes for successor `to`.
    function voteBatchItem(
        uint256 batchId,
        IBurnMintView.MintItem[] calldata items,
        uint256 index,
        Opening calldata o,
        address to
    ) external {
        _vote(_batchKey(batchId, index), _creditedBatchItem(batchId, items, index, o), to);
    }

    function _vote(bytes32 key, uint256 amount, address to) internal {
        if (to == address(0) || successor != address(0) || voted[key]) revert BadSuccessor();
        voted[key] = true;
        votes[to] += amount;
        emit Voted(key, to, amount);
    }

    /// @notice Move this contract's pending `BurnMint` credit to successor `to`. The first time, `to`
    /// must hold more than half of that credit in votes, name this generation as its predecessor and
    /// have a zZEC of its own; afterwards only that successor. The successor must mint exactly the
    /// credit here. Permissionless.
    function moveCredit(address to) public {
        address s = successor;
        uint256 c = burnMint.successorCredit(address(this));
        if (s == address(0)) {
            // The items in flight at the snapshot finalize first, so a small early credit cannot
            // carry the vote alone.
            if (block.timestamp < uint256(burnMint.snapshotInfo().snapTime) + MOVE_DELAY) revert TooEarly();
            if (to == address(0) || votes[to] * 2 <= c) revert NoMajority();
            if (to.code.length == 0 || IBurnMintView(to).predecessor() != address(burnMint)) revert BadSuccessor();
            address t = IBurnMintView(to).zZEC();
            if (t == address(0) || t == address(zZEC)) revert BadSuccessor();
            successor = to;
            successorZZEC = IERC20(t);
        } else if (to != s) {
            revert BadSuccessor();
        }
        IERC20 st = successorZZEC;
        uint256 before = st.balanceOf(address(this));
        burnMint.moveCredit(to); // reverts on no credit
        if (st.balanceOf(address(this)) - before != c) revert BadSuccessor();
        emit CreditMoved(to, c);
    }

    /// @notice The payee takes credited Lane P claim `mintId` whole, in the successor's zZEC.
    function claimCreditMint(uint256 mintId, Opening calldata o) external {
        uint256 amount = _creditedMint(mintId, o);
        mintDone[mintId] = true;
        _payCredit(_mintKey(mintId), amount);
    }

    /// @notice The payee takes credited item `index` of batch `batchId` whole, in the successor's zZEC.
    function claimCreditBatchItem(
        uint256 batchId,
        IBurnMintView.MintItem[] calldata items,
        uint256 index,
        Opening calldata o
    ) external {
        uint256 amount = _creditedBatchItem(batchId, items, index, o);
        _batchDone[batchId][index >> 8] |= uint256(1) << (index & 255);
        _payCredit(_batchKey(batchId, index), amount);
    }

    function _payCredit(bytes32 key, uint256 amount) internal {
        address s = successor;
        if (s == address(0)) revert NoMajority();
        if (burnMint.successorCredit(address(this)) != 0) moveCredit(s); // credits that came later
        successorZZEC.safeTransfer(msg.sender, amount);
        emit CreditClaimed(key, msg.sender, amount);
    }

    /// @dev Lane P claim `id`: credited here for `o` (finalized after the snapshot's block), not yet
    /// moved, and the caller is its payee. Returns its amount.
    function _creditedMint(uint256 id, Opening calldata o) internal view returns (uint256) {
        IBurnMintView.Mint memory m = burnMint.getMint(id);
        if (m.status != _MINTED || m.recipient != address(this) || !_afterSnapshot(m.mintedBlock)) revert NotMinted();
        if (m.nonce != nonceOf(o)) revert BadOpening();
        if (mintDone[id]) revert Done();
        if (msg.sender != _payee(o)) revert NotFallback();
        return m.amount;
    }

    /// @dev Item `i` of batch `batchId`: credited here for `o`, not voided by a retirement (its anchor
    /// still usable: `BurnMint` voids items above `lastGood`, and a retirement is final), not yet
    /// moved, and the caller is its payee. An item credited before a later retirement made its
    /// anchor unusable stays here: the safe side (never paid from others' credit).
    function _creditedBatchItem(
        uint256 batchId,
        IBurnMintView.MintItem[] calldata items,
        uint256 i,
        Opening calldata o
    ) internal view returns (uint256) {
        IBurnMintView.Batch memory b = burnMint.getBatch(batchId);
        if (b.status != _BATCH_MINTED || !_afterSnapshot(b.mintedBlock)) revert NotMinted();
        if (keccak256(abi.encode(items)) != b.itemsHash || i >= items.length) revert BadItems();
        IBurnMintView.MintItem calldata it = items[i];
        if (it.recipient != address(this)) revert NotMinted();
        if (!IAnchorUsable(burnMint.lightClient()).isAnchorUsable(it.checkpointId)) revert NotMinted();
        if (it.nonce != nonceOf(o)) revert BadOpening();
        if (_batchDone[batchId][i >> 8] & (uint256(1) << (i & 255)) != 0) revert Done();
        if (msg.sender != _payee(o)) revert NotFallback();
        return it.amount;
    }

    // ---------------------------------------------------------------- items

    /// @dev Checks Lane P claim `id` minted here for `o`, marks it, returns its amount. `skipDone`:
    /// a claim already moved returns 0 instead of reverting `Done`.
    function _takeMint(uint256 id, Opening calldata o, bool skipDone) internal returns (uint256) {
        IBurnMintView.Mint memory m = burnMint.getMint(id);
        if (m.status != _MINTED || m.recipient != address(this) || !_beforeSnapshot(m.mintedBlock)) {
            revert NotMinted();
        }
        if (m.nonce != nonceOf(o)) revert BadOpening();
        if (mintDone[id]) {
            if (skipDone) return 0;
            revert Done();
        }
        mintDone[id] = true;
        return m.amount;
    }

    function _checkBatch(uint256 batchId, IBurnMintView.MintItem[] calldata items) internal view {
        IBurnMintView.Batch memory b = burnMint.getBatch(batchId);
        if (b.status != _BATCH_MINTED || !_beforeSnapshot(b.mintedBlock)) revert NotMinted();
        if (keccak256(abi.encode(items)) != b.itemsHash) revert BadItems();
    }

    /// @dev After `_checkBatch`: item `i` was minted here for `o`; marks it, returns its amount
    /// (0 if already moved and `skipDone`).
    function _takeBatchItem(
        uint256 batchId,
        IBurnMintView.MintItem[] calldata items,
        uint256 i,
        Opening calldata o,
        bool skipDone
    ) internal returns (uint256) {
        if (i >= items.length) revert BadItems();
        IBurnMintView.MintItem calldata it = items[i];
        if (it.recipient != address(this)) revert NotMinted();
        if (it.nonce != nonceOf(o)) revert BadOpening();
        uint256 bit = uint256(1) << (i & 255);
        uint256 word = _batchDone[batchId][i >> 8];
        if (word & bit != 0) {
            if (skipDone) return 0;
            revert Done();
        }
        _batchDone[batchId][i >> 8] = word | bit;
        return it.amount;
    }

    /// @dev Minted (not credited): no snapshot yet, or minted at or before its block. `BurnMint`
    /// refuses mints in the snapshot's own block once it is taken, so `mintedBlock <= snapBlock`
    /// means "before it" (audit R-2 F-2: `<` locked a mint made earlier in that block).
    function _beforeSnapshot(uint256 mintedBlock) internal view returns (bool) {
        IBurnMintView.Snap memory s = burnMint.snapshotInfo();
        return mintedBlock != 0 && (s.epoch == 0 || mintedBlock <= s.snapBlock);
    }

    /// @dev Credited (not minted): finalized in a block after the snapshot's.
    function _afterSnapshot(uint256 mintedBlock) internal view returns (bool) {
        IBurnMintView.Snap memory s = burnMint.snapshotInfo();
        return s.epoch != 0 && mintedBlock > s.snapBlock;
    }

    function _mintKey(uint256 id) internal pure returns (bytes32) {
        return keccak256(abi.encode("mint", id));
    }

    function _batchKey(uint256 batchId, uint256 i) internal pure returns (bytes32) {
        return keccak256(abi.encode("batch", batchId, i));
    }

    // ---------------------------------------------------------------- views

    function batchItemDone(uint256 batchId, uint256 i) external view returns (bool) {
        return _batchDone[batchId][i >> 8] & (uint256(1) << (i & 255)) != 0;
    }
}
