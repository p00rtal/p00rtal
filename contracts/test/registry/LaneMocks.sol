// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {R3Lib} from "../../src/registry/R3Lib.sol";
import {ZZEC} from "../../src/ZZEC.sol";
import {CheckpointRelay} from "../../src/registry/CheckpointRelay.sol";
import {ZZecRegistryL1} from "../../src/registry/ZZecRegistryL1.sol";
import {ILightClientSource} from "../../src/registry/interfaces/IMirror.sol";
import {IBurnMintView} from "../../src/registry/interfaces/IBurnMintView.sol";

/// Test-only: an OP Stack portal's L1 → L2 queue. As the portal (the OP deposit spec), a contract
/// sender is aliased (`from = sender + 0x1111…1111`); a sender that is the transaction's origin is
/// not. A deposit executes once on the L2: if its call reverts it is gone (no retry), and the L2
/// side never sees anything but `from`, `to`, the gas limit and the data.
contract QueueOpPortal {
    struct Message {
        address from;
        address to;
        uint64 gasLimit;
        bytes data;
        bool done;
    }

    Message[] internal _q;

    function depositTransaction(address to, uint256 value, uint64 gasLimit, bool isCreation, bytes calldata data)
        external
        payable
    {
        require(value == 0 && msg.value == 0 && !isCreation, "mock portal: value/creation unused");
        address from = msg.sender == tx.origin ? msg.sender : R3Lib.aliasOf(msg.sender);
        _q.push(Message(from, to, gasLimit, data, false));
    }

    function length() external view returns (uint256) {
        return _q.length;
    }

    function message(uint256 i) external view returns (Message memory) {
        return _q[i];
    }

    function markDone(uint256 i) external {
        _q[i].done = true;
    }
}

/// Test-only: Arbitrum's delayed inbox and its retryables. As the inbox, a contract sender is
/// aliased, and so are refund addresses that are L1 contracts. The ticket is auto-redeemed once with
/// its gas limit; if that call reverts the ticket stays redeemable by anyone until `LIFETIME`
/// after its creation [U: the 7-day lifetime is re-read from Arbitrum's docs before code].
contract QueueArbInbox {
    uint256 public constant LIFETIME = 7 days;

    struct Ticket {
        address from;
        address to;
        uint256 gasLimit;
        uint256 maxSubmissionCost;
        uint256 maxFeePerGas;
        address excessRefund;
        address callValueRefund;
        uint256 deposit;
        uint64 createdAt;
        bytes data;
        bool redeemed;
    }

    Ticket[] internal _q;

    function createRetryableTicket(
        address to,
        uint256 l2CallValue,
        uint256 maxSubmissionCost,
        address excessFeeRefundAddress,
        address callValueRefundAddress,
        uint256 gasLimit,
        uint256 maxFeePerGas,
        bytes calldata data
    ) external payable returns (uint256) {
        require(l2CallValue == 0, "mock inbox: no call value");
        require(msg.value >= maxSubmissionCost + gasLimit * maxFeePerGas, "mock inbox: insufficient value");
        address from = msg.sender == tx.origin ? msg.sender : R3Lib.aliasOf(msg.sender);
        _q.push(
            Ticket(
                from,
                to,
                gasLimit,
                maxSubmissionCost,
                maxFeePerGas,
                _refund(excessFeeRefundAddress),
                _refund(callValueRefundAddress),
                msg.value,
                uint64(block.timestamp),
                data,
                false
            )
        );
        return _q.length - 1;
    }

    function _refund(address a) internal view returns (address) {
        return a.code.length > 0 ? R3Lib.aliasOf(a) : a;
    }

    function length() external view returns (uint256) {
        return _q.length;
    }

    function ticket(uint256 i) external view returns (Ticket memory) {
        return _q[i];
    }

    function markRedeemed(uint256 i) external {
        _q[i].redeemed = true;
    }
}

/// Test-only: the light client's read surface, set by hand with `ZcashLightClient`'s semantics:
/// finals are on one chain, `finalCheckpoint`/`anchorBlocks` revert unless final, and once retired
/// only finals at or below `lastGood` are usable as anchors.
contract MockLightClient is ILightClientSource {
    struct Cp {
        uint32 height;
        uint32 anchorBlocks;
        bytes32 blockHash;
        bytes32 ironwoodRoot;
        bool fin;
    }

    error NotFinal();

    uint32 public depth;
    uint32 public maxHeight;
    mapping(uint64 => Cp) internal _cps;
    uint64 public tipId;
    uint8 public retireKind;
    uint64 internal _lgId;
    uint32 internal _lgH;

    constructor(uint32 depth_, uint32 maxHeight_, uint32 genesisHeight) {
        depth = depth_;
        maxHeight = maxHeight_;
        _cps[0] = Cp(genesisHeight, 0, keccak256(abi.encode("genesis")), keccak256(abi.encode("root0")), true);
    }

    /// Finalize checkpoint `id` (> tip) at `height` (> the tip's), its parent the tip.
    function finalize(uint64 id, uint32 height, bytes32 bh, bytes32 root) external {
        Cp memory t = _cps[tipId];
        require(id > tipId && height > t.height && height < maxHeight, "mock lc: not above tip");
        _cps[id] = Cp(height, height - t.height, bh, root, true);
        tipId = id;
    }

    function retire(uint8 kind, uint64 lastGoodId) external {
        require(retireKind == 0 && kind != 0 && _cps[lastGoodId].fin, "mock lc: retire");
        retireKind = kind;
        (_lgId, _lgH) = (lastGoodId, _cps[lastGoodId].height);
    }

    /// A retirement whose `lastGood` is not a final (as the real client's burn-spend kind may record).
    function retireAt(uint8 kind, uint64 lastGoodId, uint32 height) external {
        require(retireKind == 0 && kind != 0 && !_cps[lastGoodId].fin, "mock lc: retireAt");
        retireKind = kind;
        (_lgId, _lgH) = (lastGoodId, height);
    }

    function finalCheckpoint(uint64 id) external view returns (uint32, bytes32, bytes32) {
        Cp memory c = _cps[id];
        if (!c.fin) revert NotFinal();
        return (c.height, c.blockHash, c.ironwoodRoot);
    }

    function anchorBlocks(uint64 id) external view returns (uint32) {
        Cp memory c = _cps[id];
        if (!c.fin) revert NotFinal();
        return c.anchorBlocks;
    }

    function isAnchorUsable(uint64 id) external view returns (bool) {
        Cp memory c = _cps[id];
        return c.fin && (retireKind == 0 || c.height <= _lgH);
    }

    function lastGood() external view returns (uint64, uint32) {
        if (retireKind != 0) return (_lgId, _lgH);
        return (tipId, _cps[tipId].height);
    }

    function heightOf(uint64 id) external view returns (uint32) {
        return _cps[id].height;
    }

    function isFinal(uint64 id) external view returns (bool) {
        return _cps[id].fin;
    }
}

/// Test-only: the relay with the public kinds pinned to the queue mocks above.
contract CheckpointRelayPinned is CheckpointRelay {
    constructor(ILightClientSource lc, Route memory r0, Route memory r1) CheckpointRelay(lc, r0, r1) {}

    function _pinnedCodeHash(Kind kind, uint256 destChainId, address messenger)
        internal
        view
        override
        returns (bytes32)
    {
        if (kind == Kind.OP_PORTAL) return keccak256(type(QueueOpPortal).runtimeCode);
        if (kind == Kind.ARB_INBOX) return keccak256(type(QueueArbInbox).runtimeCode);
        return super._pinnedCodeHash(kind, destChainId, messenger);
    }
}

/// Test-only: the L1 registry with the public kinds pinned to the queue mocks above.
contract ZZecRegistryL1Queued is ZZecRegistryL1 {
    constructor(Config memory c) ZZecRegistryL1(c) {}

    function _pinnedCodeHash(Kind kind, uint256 destChainId, address messenger)
        internal
        view
        override
        returns (bytes32)
    {
        if (kind == Kind.OP_PORTAL) return keccak256(type(QueueOpPortal).runtimeCode);
        if (kind == Kind.ARB_INBOX) return keccak256(type(QueueArbInbox).runtimeCode);
        return super._pinnedCodeHash(kind, destChainId, messenger);
    }
}

/// Test-only: `BurnMint`'s getters, with its minting rules reduced to what `MintDelivery` reads:
/// a Lane P claim or a batch is minted to its recipients (real `ZZEC` mints, this contract its
/// minter) in a block before any snapshot; after the snapshot it is credited, not minted.
contract MockBurnMint is IBurnMintView {
    ZZEC public immutable token;
    mapping(uint256 => Mint) internal _mints;
    mapping(uint256 => Batch) internal _batches;
    Snap internal _snap;
    uint256 public nextId = 1;
    uint256 public nextBatchId = 1;
    uint256 public totalMinted;

    constructor() {
        token = new ZZEC(address(this));
    }

    function zZEC() external view returns (address) {
        return address(token);
    }

    function mintOne(address recipient, uint256 amount, uint256 nonce) external returns (uint256 id) {
        id = nextId++;
        Mint storage m = _mints[id];
        (m.recipient, m.amount, m.nonce, m.lane) = (recipient, amount, nonce, 1);
        if (_snap.epoch == 0) {
            (m.status, m.mintedBlock) = (5, uint32(block.number));
            totalMinted += amount;
            token.mint(recipient, amount);
        } else {
            m.status = 4; // queued: after the snapshot a successor is credited instead
        }
    }

    /// A Lane P claim minted after the snapshot: `BurnMint` marks it Minted but only credits it.
    function creditOne(address recipient, uint256 amount, uint256 nonce) external returns (uint256 id) {
        require(_snap.epoch != 0, "mock bm: no snapshot");
        id = nextId++;
        Mint storage m = _mints[id];
        (m.recipient, m.amount, m.nonce, m.status, m.mintedBlock) =
            (recipient, amount, nonce, 5, uint32(block.number));
        successorCredit[recipient] += amount;
    }

    /// A batch minted after the snapshot: credited, items on an unusable anchor voided (no credit).
    function creditBatch(MintItem[] calldata items) external returns (uint256 id) {
        require(_snap.epoch != 0, "mock bm: no snapshot");
        id = nextBatchId++;
        _batches[id] = Batch(keccak256(abi.encode(items)), 0, 0, uint40(block.number), 2);
        for (uint256 i; i < items.length; ++i) {
            if (!unusable[items[i].checkpointId]) successorCredit[items[i].recipient] += items[i].amount;
        }
    }

    // `BurnMint`'s credit move, reduced: the successor mints the caller's whole credit to it.
    mapping(address => uint256) public successorCredit;
    mapping(uint64 => bool) public unusable;

    function moveCredit(address to) external {
        uint256 c = successorCredit[msg.sender];
        require(c != 0, "mock bm: no credit");
        successorCredit[msg.sender] = 0;
        MockSuccessorBurnMint(to).creditIn(msg.sender, c);
    }

    function predecessor() external pure returns (address) {
        return address(0);
    }

    /// The mock is its own light client (`isAnchorUsable`).
    function lightClient() external view returns (address) {
        return address(this);
    }

    function isAnchorUsable(uint64 id) external view returns (bool) {
        return !unusable[id];
    }

    function setUnusable(uint64 id) external {
        unusable[id] = true;
    }

    function mintBatch(MintItem[] calldata items) external returns (uint256 id) {
        id = nextBatchId++;
        _batches[id] = Batch(keccak256(abi.encode(items)), 0, 0, uint40(block.number), 2);
        if (_snap.epoch == 0) {
            for (uint256 i; i < items.length; ++i) {
                totalMinted += items[i].amount;
                token.mint(items[i].recipient, items[i].amount);
            }
        }
    }

    /// A batch recorded but not yet minted (status Queued).
    function queueBatch(MintItem[] calldata items) external returns (uint256 id) {
        id = nextBatchId++;
        _batches[id] = Batch(keccak256(abi.encode(items)), 0, 0, 0, 1);
    }

    function takeSnapshot() external {
        require(_snap.epoch == 0, "mock bm: snapshot");
        _snap = Snap(1, uint40(block.number), uint40(block.timestamp), uint64(nextId - 1), uint64(nextBatchId - 1));
        token.snapshot();
    }

    function getMint(uint256 id) external view returns (Mint memory) {
        return _mints[id];
    }

    function getBatch(uint256 batchId) external view returns (Batch memory) {
        return _batches[batchId];
    }

    function snapshotInfo() external view returns (Snap memory) {
        return _snap;
    }

    function mintBinding(address recipient, uint256 amount, uint256 nonce) external view returns (bytes32) {
        return keccak256(abi.encode("p00rtal-mint", block.chainid, address(this), recipient, amount, nonce));
    }
}

/// Test-only: a successor generation that mints its own zZEC for the predecessor's credit moves.
contract MockSuccessorBurnMint {
    ZZEC public immutable token;
    address public immutable predecessor;

    constructor(address predecessor_) {
        predecessor = predecessor_;
        token = new ZZEC(address(this));
    }

    function zZEC() external view returns (address) {
        return address(token);
    }

    function creditIn(address account, uint256 c) external {
        require(msg.sender == predecessor, "mock successor: not the predecessor");
        token.mint(account, c);
    }
}

/// Test-only: a worker gate with a list.
contract MockWorkerGate {
    mapping(address => bool) public isWorker;

    function set(address a, bool on) external {
        isWorker[a] = on;
    }
}

/// Delivery of the queue mocks' messages on their destination, as each rollup would: a call from
/// the message's (aliased) sender on the destination chain id, with the message's gas limit.
abstract contract Lanes is Test {
    /// Execute OP deposit `i` of `portal` on `dest`. A deposit runs once: a revert loses it.
    function _runDeposit(QueueOpPortal portal, uint256 i, uint256 dest) internal returns (bool ok) {
        QueueOpPortal.Message memory m = portal.message(i);
        require(!m.done, "lanes: deposit already ran");
        portal.markDone(i);
        uint256 home = block.chainid;
        vm.chainId(dest);
        vm.prank(m.from);
        (ok,) = m.to.call{gas: m.gasLimit}(m.data);
        vm.chainId(home);
    }

    /// Redeem Arbitrum ticket `i` of `inbox` on `dest` (the auto-redeem, or a manual one) with `gas`.
    /// A failed redeem leaves it redeemable; one past its lifetime cannot run.
    function _redeem(QueueArbInbox inbox, uint256 i, uint256 dest, uint256 gas) internal returns (bool ok) {
        QueueArbInbox.Ticket memory t = inbox.ticket(i);
        if (t.redeemed || block.timestamp > t.createdAt + inbox.LIFETIME()) return false;
        uint256 home = block.chainid;
        vm.chainId(dest);
        vm.prank(t.from);
        (ok,) = t.to.call{gas: gas}(t.data);
        vm.chainId(home);
        if (ok) inbox.markRedeemed(i);
    }

    function _autoRedeem(QueueArbInbox inbox, uint256 i, uint256 dest) internal returns (bool) {
        return _redeem(inbox, i, dest, inbox.ticket(i).gasLimit);
    }
}
