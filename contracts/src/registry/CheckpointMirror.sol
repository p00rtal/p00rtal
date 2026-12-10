// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {R3Lib} from "./R3Lib.sol";

/// @title CheckpointMirror: the L1 checkpoint mirror's L2 side (Base, Arbitrum)
/// @notice DESIGN-l1-mirror-and-batched-delivery-v0.1 §1.2, §1.5, §1.6, §1.8. Holds the final
/// Zcash checkpoints `CheckpointRelay` pushed from the L1 `ZcashLightClient`, and answers the light
/// client's read calls the escrow makes, with the same selectors and return types, so an
/// unchanged `P00rtalEscrow` deploys on the L2 with this contract as its `lightClient`.
/// - **Only the aliased relay** may write (`R3Lib.aliasOf(relay)`: the OP portal and the Arbitrum
///   inbox both alias an L1 contract sender). It trusts what the L2's zZEC already trusts: L1 and
///   the rollup's message path. It copies L1's verdicts, it never decides one.
/// - **Genesis first.** Nothing is stored until a genesis message names the L1 light client,
///   `depth` and `maxHeight` this contract was built with; a mismatch reverts and the mirror stays
///   unusable (a mispredicted deployment fails closed).
/// - **Monotone.** A checkpoint is stored only above the mirrored tip's height; an older or equal
///   one is ignored with an event (no revert: a late or duplicated message completes and is gone).
///   Every L1 final lies on one chain, so the mirrored list is a sub-list of L1's, and
///   `firstFinalAbove(h)` returns the first *mirrored* final above `h`.
/// - **`anchorBlocks` as L1 computed it,** never "height minus the previous mirrored height": a gap
///   in the mirror would otherwise count more proof-of-work behind a checkpoint than it has.
/// - **`finalizedAt = max(L2 time, L1 push time)`** (§1.5): a back-dated sequencer cannot shorten a
///   claimant's grace.
/// - **Retirement** (§1.6): once the relay pushes the L1 retirement, only checkpoints at or below
///   `lastGood` anchor (`isAnchorUsable`, `firstFinalAbove`), `capHeight` stops at
///   `min(tip, lastGood) + RETIRE_GRACE_BLOCKS`, and no checkpoint above `lastGood` is taken. v0.1 follows the
///   root generation only: successors' checkpoints are not mirrored (build record, deviation 1).
///   The retirement carries `lastGood`'s own checkpoint, stored if missing, so a claim between the
///   last mirrored final below it and `lastGood` still finds its anchor (audit R-1 M-1). The first
///   accepted retirement is paid from the relay pool like a push (R-1 M-2); once the mirror has
///   ended, the pool's remainder goes to `treasury` (`sweepPool`, R-1 L-1).
/// - **Closed until it has a tip** (R-1 L-1): `retired()` is true while the mirror is not live or
///   holds no checkpoint, so the escrow takes no entry against tip 0; `fundPool` waits for genesis.
/// - **The relay pool** (D2, relayer proposal 2): the escrow's header-pool share (`fundPool`) pays
///   each accepted push `pool × newBlocks / poolDrainBlocks`, at most `epochBps` of the pool and at
///   most `pushCap` (about a push's cost + 10 %), as a credit its beneficiary withdraws.
///   `forfeitFeeShares` (the escrow, for a slashed claimant) returns that account's unwithdrawn
///   credit to the pool; its L1 fee shares are out of reach (§1.8, an audit-scope gap).
/// No owner, no admin, no pause, no upgrade, no setter.
/// Not audited; local testing only.
contract CheckpointMirror {
    using SafeERC20 for IERC20;

    struct Config {
        uint256 srcChainId; // the L1: 1, 11155111 or the local-fast 31337
        address relay; // the L1 CheckpointRelay
        address l1LightClient; // the L1 ZcashLightClient the relay reads (checked by genesis)
        uint32 depth;
        uint32 maxHeight;
        IERC20 zZEC; // the L2's zZEC (ZZecL2, Q2)
        address verifier;
        address treasury;
        address rewards;
        address workerGate;
        address escrow; // the L2 escrow (predicted); 0 refuses every forfeit
        uint256 poolDrainBlocks;
        uint16 epochBps;
        uint256 pushCap; // zat, the most one push is paid
    }

    struct Entry {
        uint32 height;
        uint32 anchorBlocks;
        uint64 finalizedAt;
        uint64 l1Time;
        bool set;
        bytes32 blockHash;
        bytes32 ironwoodRoot;
    }

    struct Retirement {
        uint8 kind;
        uint64 lastGoodId;
        uint32 lastGoodHeight;
    }

    uint256 public constant RETIRE_GRACE_BLOCKS = 144; // as ZcashLightClient
    uint64 public constant LOCAL_ID_MAX = (uint64(1) << 56) - 1;
    uint16 internal constant _BPS = 10_000;

    uint256 public immutable srcChainId;
    address public immutable relay;
    address public immutable aliasedRelay;
    address public immutable l1LightClient;
    uint32 public immutable depth;
    uint32 public immutable maxHeight;
    IERC20 public immutable zZEC;
    address public immutable verifier;
    address public immutable treasury;
    address public immutable rewards;
    address public immutable workerGate;
    address public immutable escrow;
    uint256 public immutable poolDrainBlocks;
    uint16 public immutable epochBps;
    uint256 public immutable pushCap;

    /// The genesis message matched this contract's own values.
    bool public live;
    /// Whether any checkpoint is mirrored, and the latest (the mirrored tip).
    bool public hasTip;
    uint64 public tipId;
    Retirement internal _retirement;
    mapping(uint64 => Entry) internal _entries;
    /// Mirrored ids in increasing height (the mirror's tip history).
    uint64[] internal _history;

    uint256 public pool;
    mapping(address => uint256) public credit;
    uint256 public totalCredit;

    event Live(address l1LightClient, uint32 depth, uint32 maxHeight);
    event CheckpointMirrored(
        uint64 indexed id, uint32 height, uint32 anchorBlocks, uint64 finalizedAt, address beneficiary, uint256 paid
    );
    event CheckpointStale(uint64 indexed id, uint32 height);
    event RetirementMirrored(uint8 kind, uint64 lastGoodId, uint32 lastGoodHeight, address beneficiary, uint256 paid);
    event PoolSwept(address indexed to, uint256 amount);
    event PoolFunded(address indexed from, uint256 amount);
    event CreditForfeited(address indexed account, uint256 amount);
    event Withdrawn(address indexed account, address indexed to, uint256 amount);

    error WrongChain();
    error BadParams();
    error NotRelay();
    error NotLive();
    error BadGenesis();
    error BadCheckpoint();
    error NotFinal();
    error NotEscrow();
    error NotWorker();
    error TransferAmountMismatch();
    error NotEnded();

    constructor(Config memory c) {
        if (!R3Lib.isPair(c.srcChainId, block.chainid)) revert WrongChain();
        if (
            c.relay == address(0) || c.l1LightClient == address(0) || address(c.zZEC) == address(0)
                || c.verifier == address(0) || c.treasury == address(0) || c.depth == 0 || c.maxHeight <= c.depth
                || c.poolDrainBlocks == 0 || c.epochBps == 0 || c.epochBps > _BPS || c.pushCap == 0
        ) revert BadParams();
        srcChainId = c.srcChainId;
        relay = c.relay;
        aliasedRelay = R3Lib.aliasOf(c.relay);
        l1LightClient = c.l1LightClient;
        depth = c.depth;
        maxHeight = c.maxHeight;
        zZEC = c.zZEC;
        verifier = c.verifier;
        treasury = c.treasury;
        rewards = c.rewards;
        workerGate = c.workerGate;
        escrow = c.escrow;
        poolDrainBlocks = c.poolDrainBlocks;
        epochBps = c.epochBps;
        pushCap = c.pushCap;
    }

    modifier onlyRelay() {
        if (msg.sender != aliasedRelay) revert NotRelay();
        _;
    }

    // ---------------------------------------------------------------- messages from L1

    /// @notice The relay's genesis message. Reverts unless it matches this contract's values.
    function receiveGenesis(address l1LightClient_, uint32 depth_, uint32 maxHeight_) external onlyRelay {
        if (l1LightClient_ != l1LightClient || depth_ != depth || maxHeight_ != maxHeight) revert BadGenesis();
        if (live) return;
        live = true;
        emit Live(l1LightClient_, depth_, maxHeight_);
    }

    /// @notice A final checkpoint of the L1 light client. Stored if above the mirrored tip (and at or
    /// below `lastGood` once retired); otherwise ignored with `CheckpointStale`.
    function receiveCheckpoint(
        uint64 id,
        uint32 height,
        bytes32 blockHash,
        bytes32 ironwoodRoot,
        uint32 anchorBlocks_,
        uint64 l1Time,
        address beneficiary
    ) external onlyRelay {
        if (!live) revert NotLive();
        // Never from the honest relay (it refuses these): defence in depth.
        if (id > LOCAL_ID_MAX || height >= maxHeight || beneficiary == address(0)) revert BadCheckpoint();
        Retirement memory r = _retirement;
        if (
            (r.kind != 0 && height > r.lastGoodHeight) || (hasTip && height <= _entries[tipId].height)
                || _entries[id].set
        ) {
            emit CheckpointStale(id, height);
            return;
        }
        uint256 newBlocks = hasTip ? height - _entries[tipId].height : 0;
        uint64 at = uint64(block.timestamp) > l1Time ? uint64(block.timestamp) : l1Time;
        _entries[id] = Entry({
            height: height,
            anchorBlocks: anchorBlocks_,
            finalizedAt: at,
            l1Time: l1Time,
            set: true,
            blockHash: blockHash,
            ironwoodRoot: ironwoodRoot
        });
        _history.push(id);
        tipId = id;
        hasTip = true;

        uint256 p = pool;
        uint256 pay = p * newBlocks / poolDrainBlocks;
        uint256 epochCap = p * epochBps / _BPS;
        if (pay > epochCap) pay = epochCap;
        if (pay > pushCap) pay = pushCap;
        if (pay > 0) {
            pool = p - pay;
            credit[beneficiary] += pay;
            totalCredit += pay;
        }
        emit CheckpointMirrored(id, height, anchorBlocks_, at, beneficiary, pay);
    }

    /// @notice The L1 light client's retirement record, with `lastGood`'s checkpoint `g` when L1 can
    /// anchor on it (`g.set`, `g.height == lastGoodHeight`; its `finalizedAt` and `l1Time` are
    /// ignored). The first one counts and is paid from the pool to `beneficiary` (0: no pay);
    /// later ones are ignored.
    function receiveRetirement(
        uint8 kind,
        uint64 lastGoodId,
        uint32 lastGoodHeight,
        uint64 l1Time,
        Entry calldata g,
        address beneficiary
    ) external onlyRelay {
        if (!live) revert NotLive();
        if (kind == 0) revert BadCheckpoint();
        if (_retirement.kind != 0) return;
        _retirement = Retirement(kind, lastGoodId, lastGoodHeight);
        if (
            g.set && g.height == lastGoodHeight && lastGoodId <= LOCAL_ID_MAX && lastGoodHeight < maxHeight
                && !_entries[lastGoodId].set
        ) {
            uint64 at = uint64(block.timestamp) > l1Time ? uint64(block.timestamp) : l1Time;
            _entries[lastGoodId] = Entry({
                height: lastGoodHeight,
                anchorBlocks: g.anchorBlocks,
                finalizedAt: at,
                l1Time: l1Time,
                set: true,
                blockHash: g.blockHash,
                ironwoodRoot: g.ironwoodRoot
            });
            // Above the tip it extends the history; below it `firstFinalAbove` answers it (M-1).
            if (!hasTip || lastGoodHeight > _entries[tipId].height) {
                _history.push(lastGoodId);
                tipId = lastGoodId;
                hasTip = true;
            }
        }
        uint256 pay;
        if (beneficiary != address(0)) {
            uint256 p = pool;
            pay = p * epochBps / _BPS;
            if (pay > pushCap) pay = pushCap;
            if (pay > 0) {
                pool = p - pay;
                credit[beneficiary] += pay;
                totalCredit += pay;
            }
        }
        emit RetirementMirrored(kind, lastGoodId, lastGoodHeight, beneficiary, pay);
    }

    // ---------------------------------------------------------------- the relay pool (D2)

    /// @notice Add `amount` of zZEC to the relay pool (the escrow's `flushPool`; anyone may).
    function fundPool(uint256 amount) external {
        if (!live) revert NotLive(); // R-1 L-1: a mirror that never goes live would never pay it out
        uint256 before = zZEC.balanceOf(address(this));
        zZEC.safeTransferFrom(msg.sender, address(this), amount);
        if (zZEC.balanceOf(address(this)) - before != amount) revert TransferAmountMismatch();
        pool += amount;
        emit PoolFunded(msg.sender, amount);
    }

    /// @notice The escrow reports a slashed claimant: its unwithdrawn relay-pool credit returns to
    /// the pool. Its L1 fee shares are not reachable from here (DESIGN §1.8).
    function forfeitFeeShares(address account) external {
        if (msg.sender != escrow || escrow == address(0)) revert NotEscrow();
        uint256 c = credit[account];
        if (c == 0) return;
        credit[account] = 0;
        totalCredit -= c;
        pool += c;
        emit CreditForfeited(account, c);
    }

    /// @notice Once the mirror has ended (a retirement recorded, or its tip at the last height), no
    /// push is paid any more: the pool's remainder goes to `treasury`. Permissionless; credits
    /// already earned stay withdrawable.
    function sweepPool() external {
        if (!live || !hasTip || (_retirement.kind == 0 && _entries[tipId].height < maxHeight - 1)) revert NotEnded();
        uint256 p = pool;
        pool = 0;
        if (p > 0) zZEC.safeTransfer(treasury, p);
        emit PoolSwept(treasury, p);
    }

    function withdraw(address to) external {
        if (to == address(0) || to == address(this)) revert BadParams();
        uint256 c = credit[msg.sender];
        credit[msg.sender] = 0;
        totalCredit -= c;
        if (c > 0) zZEC.safeTransfer(to, c);
        emit Withdrawn(msg.sender, to, c);
    }

    // ---------------------------------------------------------------- the escrow's reads

    /// @notice The mirrored tip's height (0 before any checkpoint). It lags L1's tip: L1's tip may
    /// be pending, the mirror holds only finals.
    function tipHeight() public view returns (uint32) {
        return hasTip ? _entries[tipId].height : 0;
    }

    /// @notice `tipHeight()` for the escrow's reserve paths: reverts `NotWorker` when a worker gate
    /// is set and `worker` is not on it (as the L1 light client, B19).
    function tipFor(address worker) external view returns (uint32) {
        _gate(worker);
        return tipHeight();
    }

    function _gate(address who) internal view {
        address g = workerGate;
        if (g == address(0)) return;
        bool ok;
        assembly ("memory-safe") {
            mstore(0x00, shl(224, 0xaa156645)) // isWorker(address)
            mstore(0x04, who)
            ok := staticcall(gas(), g, 0x00, 0x24, 0x00, 0x20)
            ok := and(ok, and(gt(returndatasize(), 0x1f), eq(mload(0x00), 1)))
        }
        if (!ok) revert NotWorker();
    }

    /// @notice Height, block hash and Ironwood root of a mirrored final. Reverts if not mirrored.
    function finalCheckpoint(uint64 id) external view returns (uint32 height, bytes32 blockHash, bytes32 ironwoodRoot) {
        Entry storage e = _entries[id];
        if (!e.set) revert NotFinal();
        return (e.height, e.blockHash, e.ironwoodRoot);
    }

    /// @notice Zcash blocks the checkpoint covers past its L1 parent, as L1 computed it.
    function anchorBlocks(uint64 id) external view returns (uint32) {
        Entry storage e = _entries[id];
        if (!e.set) revert NotFinal();
        return e.anchorBlocks;
    }

    /// @notice The first mirrored final with height > `h` that can anchor a claim, if any. Once
    /// retired, finals above `lastGood` do not count, and `lastGood` itself answers when the first
    /// mirrored final above `h` lies above it (M-1: it may sit off the tip history).
    function firstFinalAbove(uint32 h) external view returns (bool found, uint64 id, uint64 finalizedAt) {
        uint256 lo;
        uint256 hi = _history.length;
        while (lo < hi) {
            uint256 mid = (lo + hi) / 2;
            if (_entries[_history[mid]].height > h) hi = mid;
            else lo = mid + 1;
        }
        Retirement memory r = _retirement;
        if (lo < _history.length) {
            id = _history[lo];
            Entry storage e = _entries[id];
            if (r.kind == 0 || e.height <= r.lastGoodHeight) return (true, id, e.finalizedAt);
        }
        if (r.kind != 0 && h < r.lastGoodHeight) {
            Entry storage g = _entries[r.lastGoodId];
            if (g.set) return (true, r.lastGoodId, g.finalizedAt);
        }
        return (false, 0, 0);
    }

    /// @notice Whether `id` may anchor something new: mirrored, and at or below `lastGood` once retired.
    function isAnchorUsable(uint64 id) external view returns (bool) {
        Entry storage e = _entries[id];
        Retirement memory r = _retirement;
        return e.set && (r.kind == 0 || e.height <= r.lastGoodHeight);
    }

    /// @notice The height the PoW capacity runs to, before `depth`: the mirrored tip (lagging L1's,
    /// so tighter, never looser), plus the grace at the last height; once retired
    /// `min(tip, lastGood) + RETIRE_GRACE_BLOCKS`.
    function capHeight() external view returns (uint256 h) {
        h = tipHeight();
        Retirement memory r = _retirement;
        if (r.kind == 0) {
            if (h + 1 >= maxHeight) h += RETIRE_GRACE_BLOCKS;
            return h;
        }
        if (r.lastGoodHeight < h) h = r.lastGoodHeight;
        h += RETIRE_GRACE_BLOCKS;
    }

    /// @notice True once the L1 retirement is mirrored or the tip reached the last height; also
    /// while the mirror is not live or holds no checkpoint (R-1 L-1: the escrow's entries wait).
    function retired() public view returns (bool) {
        return !hasTip || _retirement.kind != 0 || _entries[tipId].height >= maxHeight - 1;
    }

    function retireKind() external view returns (uint8) {
        return _retirement.kind;
    }

    /// @notice The recorded `lastGood` once retired, else the mirrored tip.
    function lastGood() external view returns (uint64 id, uint32 height) {
        Retirement memory r = _retirement;
        if (r.kind != 0) return (r.lastGoodId, r.lastGoodHeight);
        return (tipId, tipHeight());
    }

    function getEntry(uint64 id) external view returns (Entry memory) {
        return _entries[id];
    }

    function tipHistoryLength() external view returns (uint256) {
        return _history.length;
    }
}
