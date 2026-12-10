// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IZcashProofVerifier} from "./interfaces/IZcashProofVerifier.sol";
import {IZcashRetireVerifier, IBurnAddress} from "./interfaces/IZcashRetireVerifier.sol";
import {IWorkRewards} from "./interfaces/IWorkRewards.sol";
import {KnownChains} from "./lib/KnownChains.sol";

/// @title ZcashLightClient: optimistic Zcash checkpoints with validity-proof disputes.
/// @notice How it works:
/// - Anyone posts a checkpoint (height, block hash, Ironwood root, cumulative chain work)
///   extending the current tip, with an ETH bond. Posters should post `depth` blocks below the
///   Zcash head. A checkpoint covers at most `maxSpan` blocks, so a dispute proof stays provable
///   inside the respond windows.
/// - Watchers verify natively off-chain and may challenge within `challengeWindow`.
/// - A challenged checkpoint needs a validity proof. The responder, whoever it is, earns the
///   challenger's bond. Two stages (C-1): `respondWindow`, then `lateRespondWindow`, in which
///   anyone may still answer. Only after both is the checkpoint slashed: half the poster's bond
///   goes to the challenger, half is burned (kept here forever, `burnedEth`), so a poster that
///   catches its own lie always loses half its bond. An unanswered challenge shows only that
///   nobody proved the checkpoint in time, so the late window gives honest posters 72 h (at the
///   defaults) instead of 6 h.
/// - The challenger bond follows gas: `challengeBond()` is the larger of `challengerBond` and
///   `challengerBondGas × block.basefee`, so a responder is paid at any gas price (no oracle).
/// - Commit-reveal challenges (v0.11): a challenger's share of a slash goes only to a challenger
///   that committed `keccak256(abi.encode(SCOPE_CP, id, challenger, salt))` (`commitChallenge`)
///   in an earlier block. An uncommitted challenge is accepted (a censored commit must never
///   stop one) but its share is burned, and a committed challenger may take its seat within
///   stage 1. So a copy of a challenge lifted from the mempool earns nothing.
/// - A pending checkpoint may be proven before any challenge (`proveCheckpoint`); the first
///   proof of a prover committed in an earlier block reports its blocks to the rewards hook.
///
/// Fork choice (D-1 phase 1, C-5), among the siblings of the tip:
/// - the **leader** is the sibling with the most cumulative chain work (ties: the earlier id),
///   not the highest. Honest watchers counter-post: on a lighter leader they post their own
///   chain's heavier checkpoint instead of challenging a valid one;
/// - **no fast finality:** a checkpoint finalizes only after `postedAt + challengeWindow`, even
///   if proven (N-5: a forker could challenge itself, answer and finalize in one block);
/// - only the leader finalizes. A challenged leader blocks its siblings during its first stage;
///   once its first stage is over (or it is rejected), the heaviest **proven** sibling
///   (`provenLeader`) may finalize instead. A lighter fork can then win only by out-proving the
///   honest chain while every prover is offline for `respondWindow`;
/// - displacing a live leader costs a doubling bond (`postBond`, up to 2^MAX_BOND_DOUBLINGS
///   times `checkpointBond`), so restarting the first stage with ever-heavier bogus claims
///   stalls the client only at exponential cost;
/// - a post may claim at most `maxBlockWork` per block it covers (audit M-4), so a bogus
///   max-work post can't make every honest sibling unbeatable;
/// - stall rounds escalate (audit M-4): every slash, and every finalization that had to wait out
///   a challenged leader's first stage, raises `penalty` by one (up to MAX_PENALTY), and each
///   clean, never-challenged leader finalization lowers it by one. Post bonds are multiplied by
///   2^penalty and challenge bonds by 2^min(penalty, challengePenaltyCap) (roadmap A12d: the
///   demo caps it so lead griefing can't price the house out), so a stall that repeats costs its
///   attacker double each round, while honest posters and challengers get their bonds back;
/// - a live sibling heavier than the leader, or any live sibling once the leader is out
///   (rejected or stale), may take the lead with `claimLead` (audit L-1), so the most-work
///   sibling is never stranded behind a slashed leader.
///
/// Header-pool rewards are fee shares (the pool is funded by the protocol fee), so they follow
/// the worker payout delay: a reward earned in payout week `w` is credited to a pending ledger
/// and becomes withdrawable `disputeBuffer` after the week ends (`releaseFeeShares`). A poster
/// slashed before then, here or as a claimant in the escrow (`forfeitFeeShares`), forfeits its
/// pending shares, and those it would still earn that week, back to the pool. The pool drains
/// to posters only: each checkpoint takes `pool × newBlocks / poolDrainBlocks` (at most
/// `epochBps` of the pool), so the pool keeps draining whatever the inflow (audit B3). What is
/// left when the client retires stays here: a successor's pool starts empty (item 96).
///
/// Every finalized checkpoint records `finalizedAt`, and the tip history is kept so the escrow
/// can find the first finalized checkpoint above a height (audit H-1).
///
/// Assumptions:
/// - At least one honest watcher.
/// - A sound verifier with pinned vkeys (it proves the chain work and the time bound).
/// - Windows longer than the chain's forced-inclusion delay.
///
/// OPEN (D-1 phase 3): the SP1 header guest, and with it the FORK and BURN_SPEND proofs, which
/// fail closed until their guests exist. Recovery from a wrong branch that finalized is built:
/// `retire` and `spawnSuccessor` below (v0.11 R2-09, items 84 and 96).
///
/// Work points: if `rewards` is set, finalized checkpoints (poster) and slashed checkpoints
/// (the poster is reported as slashed; the challenger with the burned value) are reported to
/// it. `address(0)` disables the hook. A failing hook never blocks the light client (see
/// `_reward`).
///
/// No owner, no pause, no upgrade. Valid strictly below `maxHeight` (the next network upgrade).
contract ZcashLightClient is ReentrancyGuard {
    using SafeERC20 for IERC20;

    enum Status {
        None,
        Pending,
        Challenged,
        Proven,
        Final,
        Rejected,
        Stale
    }

    struct Checkpoint {
        uint32 height;
        uint64 parentId;
        uint64 postedAt;
        uint64 challengedAt;
        uint64 finalizedAt;
        Status status;
        address poster;
        address challenger;
        bool challengerCommitted; // v0.11: the seat's challenger committed in an earlier block
        bytes32 blockHash;
        bytes32 ironwoodRoot;
    }

    /// @dev Kept apart from `Checkpoint` so `checkpoint(id)` kept its ABI (v0.11 adds only
    /// `challengerCommitted` there, in the slot that holds `challenger`).
    struct Meta {
        uint128 chainWork; // cumulative chain work at the block (Zcash `chainwork`)
        uint96 challengeBond; // what its challenger posted
        uint8 bondShift; // the poster's bond is checkpointBond << bondShift
        bool proven; // v0.11 R2-09: the verifier held its statement true (kept when it goes Stale)
    }

    struct Params {
        IERC20 zZEC;
        IZcashProofVerifier verifier;
        address treasury; // the protocol-fee Safe; the escrow checks both contracts share it
        uint32 maxHeight;
        uint32 depth;
        uint256 checkpointBond;
        uint256 challengerBond; // the floor of `challengeBond()`
        uint64 challengeWindow;
        uint64 respondWindow;
        uint256 poolDrainBlocks; // a checkpoint takes pool × newBlocks / poolDrainBlocks (B3)
        uint16 epochBps; // max share of the pool paid for one checkpoint
        IWorkRewards rewards; // $p00r work points hook; address(0) disables it
        uint64 disputeBuffer; // fee shares of a week are withdrawable this long after it ends
        address escrow; // the escrow allowed to forfeit a slashed claimant's fee shares (0 = none)
        uint64 lateRespondWindow; // C-1: stage 2, after respondWindow, before any slash
        uint64 timeSlack; // C-5: headers may be dated at most this long after the post
        uint32 maxSpan; // most blocks a checkpoint may cover past its parent
        uint256 challengerBondGas; // challengeBond() >= this × block.basefee
        uint256 genesisChainWork; // cumulative chain work at the genesis block
        uint256 maxBlockWork; // most chain work one block may add (audit M-4); 0 = unbounded (test chains)
        address burnMint; // v0.11 R2-09: the BurnMint that may retire this client on a burn spend (0 = none)
        uint64 conflictWindow; // v0.11.1 item 117: a CONFLICT retires at most this long after the pair's second post
        uint8 challengePenaltyCap; // A12d: challenge bonds double at most this many times (<= MAX_PENALTY)
        address workerGate; // B19: the demo's `WorkerGate` (0 = open; refused on mainnet ids)
    }

    uint256 public constant BPS = 10_000;
    /// @notice Half a slashed bond goes to the challenger, half is burned: never more to a party
    /// of the dispute than the liar loses to nobody.
    uint256 public constant SLASH_TO_CHALLENGER_BPS = 5_000;
    /// @notice Payout week for fee shares (header-pool rewards).
    uint256 public constant PAYOUT_WEEK = 7 days;
    /// @notice Gas forwarded to the rewards hook. Callers must leave at least this much, so a
    /// caller can't starve the hook and erase someone else's points.
    uint256 public constant REWARDS_HOOK_GAS = 100_000;
    /// @notice A post that displaces a live leader pays `checkpointBond` doubled once per earlier
    /// displacement under the same parent, up to this many doublings (64×).
    uint8 public constant MAX_BOND_DOUBLINGS = 6;
    /// @notice The stall penalty's ceiling: bonds are at most 2^MAX_PENALTY times their base (on top
    /// of the takeover doublings for a post).
    uint8 public constant MAX_PENALTY = 6;
    /// @notice The most gas a challenge bond may be scaled by (`challengerBondGas`, audit I-8).
    uint256 public constant MAX_BOND_GAS = 10_000_000;
    /// v0.11 commit-reveal scopes: a commitment for one kind of call can't be replayed as another.
    bytes32 public constant SCOPE_CP = keccak256("p00rtal.challenge.checkpoint.v1");
    bytes32 public constant SCOPE_PROVE = keccak256("p00rtal.prove.checkpoint.v1");
    /// The most blocks one proactive proof reports to the rewards hook (a day of Zcash blocks).
    uint256 public constant MAX_PROVEN_BLOCKS = 288;

    /// @notice v0.11 R2-09 retirement kinds (`retire`, `retireOnBurnSpend`).
    uint8 public constant RETIRE_CONFLICT = 1;
    uint8 public constant RETIRE_FORK = 2;
    uint8 public constant RETIRE_BURN_SPEND = 3;
    uint8 public constant RETIRE_SUNSET = 4;
    /// @notice The most `parentId` steps a CONFLICT walk takes to the common ancestor.
    uint256 public constant MAX_WALK = 64;
    /// @notice v0.11.1 item 53 (d): once retired, the PoW capacity stops this many blocks past
    /// `lastGood` (`capHeight`), or at the latest successor's own, if higher.
    uint256 public constant RETIRE_GRACE_BLOCKS = 144;
    /// @notice v0.11.1 item 84: the most successors a root spawns. Checkpoint `id` of successor k
    /// is named `(k << 56) | id` through the root.
    uint256 public constant MAX_SUCCESSORS = 255;
    uint64 internal constant _LOCAL_ID = (uint64(1) << 56) - 1;

    IERC20 public immutable zZEC;
    IZcashProofVerifier public immutable verifier;
    address public immutable treasury;
    uint32 public immutable maxHeight;
    uint32 public immutable depth;
    uint256 public immutable checkpointBond;
    uint256 public immutable challengerBond;
    uint64 public immutable challengeWindow;
    uint64 public immutable respondWindow;
    uint64 public immutable lateRespondWindow;
    /// @notice v0.11.1 item 117, the resolution window: a CONFLICT retires this client only up to
    /// this long after the younger checkpoint of the pair was posted, and only if that post came
    /// at most `challengeWindow` after the older one (the admission window: a sibling can be
    /// posted only until the first may finalize). So `lastGood` never falls further back than
    /// the tip of `challengeWindow + conflictWindow` ago. Between
    /// `challengeWindow + respondWindow + lateRespondWindow` (the latest the younger one can be
    /// proven: challenged at the end of its window, answered at the end of both respond stages)
    /// and two challenge windows more.
    uint64 public immutable conflictWindow;
    uint64 public immutable timeSlack;
    uint32 public immutable maxSpan;
    uint256 public immutable challengerBondGas;
    uint256 public immutable poolDrainBlocks;
    uint16 public immutable epochBps;
    IWorkRewards public immutable rewards;
    uint64 public immutable disputeBuffer;
    address public immutable escrow;
    uint256 public immutable payoutStart;
    uint256 public immutable maxBlockWork;
    /// @notice The most times a challenge bond doubles with `penalty` (roadmap A12d; at most
    /// MAX_PENALTY, which mainnet deploys keep). Post bonds still double up to MAX_PENALTY, so a
    /// griefer who leads every tip with a bounded false claim forfeits up to 2^MAX_PENALTY ×
    /// `checkpointBond` a round while the house's challenge bonds, locked both respond stages, stay
    /// bounded by `challengerBond` × 2^challengePenaltyCap.
    uint8 public immutable challengePenaltyCap;
    /// @notice v0.11 R2-09: the BurnMint whose burn address a BURN_SPEND names (`retireOnBurnSpend`).
    address public immutable burnMint;
    /// @notice Roadmap B19 (stage gate P-03): the demo's closed worker list, 0 everywhere else.
    /// When set, only its keys post checkpoints here and in every successor (a copy of this code),
    /// reserve fills on the escrow (`tipFor`) and join its relayer rotation. Refused on mainnet ids.
    address public immutable workerGate;

    mapping(uint64 => Checkpoint) internal _checkpoints;
    mapping(uint64 => Meta) internal _meta;
    uint64 public nextId;
    uint64 public tipId;
    /// @notice Most-work live child per parent (fork choice; ties: the earlier id).
    mapping(uint64 => uint64) public leader;
    /// @notice Most-work proven child per parent (0 = none). It may finalize once the leader is
    /// out or past the first stage of its challenge.
    mapping(uint64 => uint64) public provenLeader;
    /// @notice How many posts displaced a live leader under this parent (the bond doubles each time).
    mapping(uint64 => uint256) public takeovers;
    /// @notice Finalized tips in order (heights strictly increasing).
    uint64[] internal _tipHistory;

    uint256 public pool;
    mapping(address => uint256) public ethCredit;
    mapping(address => uint256) public zzecCredit;
    uint256 public totalZzecCredit;
    uint256 public totalEthCredit;
    /// @notice Header-pool rewards earned per (poster, payout week), not yet withdrawable.
    mapping(address => mapping(uint256 => uint256)) public feeSharePending;
    uint256 public totalFeeSharePending;
    /// @notice 1 + the last payout week in which the key was slashed (0 = never).
    mapping(address => uint256) public slashedWeek;
    /// @notice ETH burned by slashes. It stays in this contract; nothing can move it.
    uint256 public burnedEth;
    /// @notice The stall penalty (audit M-4): bonds are scaled by 2^penalty.
    uint8 public penalty;

    /// @dev v0.11 R2-09, one slot: the fault that retired this client (0: none recorded), the
    /// last checkpoint still usable as an anchor, and the height of the CONFLICT pair (0 for
    /// other kinds), which becomes the next successor's conflict floor (item 84).
    struct Retirement {
        uint8 kind;
        uint64 lastGoodId;
        uint32 lastGoodHeight;
        uint32 conflictHeight;
    }

    Retirement internal _retirement;

    /// @dev v0.11.1 item 84: a successor and the height its genesis sits at (the `lastGood` of
    /// the generation before it), one slot.
    struct Generation {
        ZcashLightClient lc;
        uint32 from;
    }

    /// @dev The root's successors, oldest first (generation k is `_generations[k - 1]`).
    Generation[] internal _generations;
    /// @notice The root that spawned this client (0 on a root, which alone may spawn).
    address public root;
    /// @notice A CONFLICT on this client must be at a height above this (item 84: the height of
    /// the conflict that retired its predecessor, so one fork can't retire every successor).
    uint32 public conflictFloor;
    /// @notice A responder's commitment `keccak256(abi.encode(id, responder, keccak256(proof)))` and
    /// the block it was made in (audit L-6).
    mapping(bytes32 => uint256) public responseCommit;
    /// v0.11: challenge commitments (`commitChallenge`): the block each was first seen in.
    mapping(bytes32 => uint256) public challengeCommit;

    event PoolFunded(address indexed from, uint256 amount);
    event CheckpointPosted(
        uint64 indexed id,
        uint64 indexed parentId,
        uint32 height,
        bytes32 blockHash,
        bytes32 ironwoodRoot,
        address poster
    );
    /// @dev The checkpoint's claimed cumulative chain work and the bond it posted.
    event CheckpointWork(uint64 indexed id, uint256 chainWork, uint256 bond, bool leads);
    event CheckpointChallenged(uint64 indexed id, address challenger);
    event CheckpointProven(uint64 indexed id, address responder);
    event CheckpointRejected(uint64 indexed id, address challenger);
    event CheckpointFinalized(uint64 indexed id, uint32 height, uint256 reward);
    event CheckpointStale(uint64 indexed id);
    event LeadClaimed(uint64 indexed parentId, uint64 indexed id);
    event PenaltyChanged(uint8 penalty);
    event Withdrawn(address indexed from, address indexed to, uint256 eth, uint256 zzec);
    event RewardsHookFailed(bytes4 selector);
    event FeeSharesReleased(address indexed account, uint256 indexed week, uint256 amount);
    event FeeSharesForfeited(address indexed account, uint256 amount);
    event Retired(uint8 indexed kind, uint64 lastGoodId, uint32 height);
    event SuccessorSpawned(uint256 indexed generation, address successor, uint32 fromHeight);

    error BadParams();
    error BadBond();
    error BadHeight();
    error BadWork();
    error BadStatus();
    error NotLeader();
    error WindowClosed();
    error WindowOpen();
    error InvalidProof();
    error NotFinal();
    error TransferAmountMismatch();
    error EthTransferFailed();
    error ZeroAddress();
    error HookGas();
    error NotEscrow();
    error TooEarly();
    error AlreadyRetired();
    error NotRetirable();
    error WalkTooLong();
    error NotBurnMint();
    error NotWorker();

    constructor(Params memory p, uint32 genesisHeight, bytes32 genesisHash, bytes32 genesisIronwoodRoot) {
        if (
            address(p.zZEC) == address(0) || address(p.verifier) == address(0) || p.treasury == address(0)
                || p.maxHeight <= genesisHeight || genesisHash == bytes32(0) || genesisIronwoodRoot == bytes32(0)
                || p.challengeWindow == 0 || p.respondWindow == 0 || p.epochBps == 0 || p.epochBps > BPS
                || p.checkpointBond == 0 || p.challengerBond == 0 || p.depth == 0 || p.disputeBuffer > PAYOUT_WEEK
                || IERC20Metadata(address(p.zZEC)).decimals() != 8 || p.poolDrainBlocks == 0 || p.timeSlack == 0
                || p.maxSpan == 0 || p.genesisChainWork == 0 || p.genesisChainWork >= type(uint128).max
                || p.checkpointBond > type(uint96).max >> (MAX_BOND_DOUBLINGS + MAX_PENALTY)
                || p.challengerBond > type(uint96).max >> MAX_PENALTY || p.challengerBondGas > MAX_BOND_GAS
                || p.conflictWindow < uint256(p.challengeWindow) + p.respondWindow + p.lateRespondWindow
                || p.conflictWindow > 3 * uint256(p.challengeWindow) + p.respondWindow + p.lateRespondWindow
                || p.challengePenaltyCap > MAX_PENALTY
                || (p.workerGate != address(0)
                    && (p.workerGate.code.length == 0 || KnownChains.isKnownMainnet(block.chainid)))
        ) revert BadParams();

        zZEC = p.zZEC;
        verifier = p.verifier;
        treasury = p.treasury;
        maxHeight = p.maxHeight;
        depth = p.depth;
        checkpointBond = p.checkpointBond;
        challengerBond = p.challengerBond;
        challengeWindow = p.challengeWindow;
        respondWindow = p.respondWindow;
        lateRespondWindow = p.lateRespondWindow;
        conflictWindow = p.conflictWindow;
        timeSlack = p.timeSlack;
        maxSpan = p.maxSpan;
        challengerBondGas = p.challengerBondGas;
        poolDrainBlocks = p.poolDrainBlocks;
        epochBps = p.epochBps;
        rewards = p.rewards;
        disputeBuffer = p.disputeBuffer;
        escrow = p.escrow;
        payoutStart = block.timestamp;
        maxBlockWork = p.maxBlockWork;
        burnMint = p.burnMint;
        challengePenaltyCap = p.challengePenaltyCap;
        workerGate = p.workerGate;

        _genesis(genesisHeight, genesisHash, genesisIronwoodRoot, p.genesisChainWork);
    }

    function _genesis(uint32 height, bytes32 blockHash, bytes32 ironwoodRoot, uint256 work) internal {
        _checkpoints[0] = Checkpoint({
            height: height,
            parentId: 0,
            postedAt: uint64(block.timestamp),
            challengedAt: 0,
            finalizedAt: uint64(block.timestamp),
            status: Status.Final,
            poster: address(0),
            challenger: address(0),
            challengerCommitted: false,
            blockHash: blockHash,
            ironwoodRoot: ironwoodRoot
        });
        // forge-lint: disable-next-line(unsafe-typecast)
        _meta[0].chainWork = uint128(work); // the constructor's check, or a final checkpoint's own
        _tipHistory.push(0);
        nextId = 1;
        emit CheckpointFinalized(0, height, 0);
    }

    // ------------------------------------------------------------------ header pool

    function fundPool(uint256 amount) external nonReentrant {
        uint256 before = zZEC.balanceOf(address(this));
        zZEC.safeTransferFrom(msg.sender, address(this), amount);
        if (zZEC.balanceOf(address(this)) - before != amount) revert TransferAmountMismatch();
        pool += amount;
        emit PoolFunded(msg.sender, amount);
    }

    // ------------------------------------------------------------------ checkpoints

    /// @notice Post a checkpoint extending the tip. `work` is the block's cumulative chain
    /// work (zebrad `getblock` `chainwork`), which the dispute proof attests. It must exceed the
    /// tip's by at most `maxBlockWork` per block covered. The bond is `postBond(work)`:
    /// `checkpointBond`, doubled per earlier takeover if this post displaces a live leader, and
    /// doubled `penalty` more times.
    function postCheckpoint(uint32 height, bytes32 blockHash, bytes32 ironwoodRoot, uint256 work)
        external
        payable
        returns (uint64 id)
    {
        _gate(msg.sender);
        uint64 parentId = tipId;
        uint32 parentHeight = _checkpoints[parentId].height;
        bool badHeight = height <= parentHeight || height >= maxHeight || height - parentHeight > maxSpan;
        if (badHeight || blockHash == bytes32(0)) revert BadHeight();
        if (_retirement.kind != 0) revert AlreadyRetired(); // R2-09: no new checkpoints
        uint256 parentWork = _meta[parentId].chainWork;
        if (
            work <= parentWork || work >= type(uint128).max
                || (maxBlockWork > 0 && work - parentWork > uint256(height - parentHeight) * maxBlockWork)
        ) revert BadWork();
        (bool leads, bool displaces, uint8 shift) = _takeover(parentId, work);
        shift += penalty;
        if (msg.value != checkpointBond << shift) revert BadBond();

        id = nextId++;
        _checkpoints[id] = Checkpoint({
            height: height,
            parentId: parentId,
            postedAt: uint64(block.timestamp),
            challengedAt: 0,
            finalizedAt: 0,
            status: Status.Pending,
            poster: msg.sender,
            challenger: address(0),
            challengerCommitted: false,
            blockHash: blockHash,
            ironwoodRoot: ironwoodRoot
        });
        _meta[id] = Meta({chainWork: uint128(work), challengeBond: 0, bondShift: shift, proven: false});
        if (leads) {
            leader[parentId] = id;
            if (displaces) ++takeovers[parentId];
        }
        emit CheckpointPosted(id, parentId, height, blockHash, ironwoodRoot, msg.sender);
        emit CheckpointWork(id, work, msg.value, leads);
    }

    /// @notice The bond a checkpoint with cumulative chain work `work` must post now (extending the current tip).
    function postBond(uint256 work) external view returns (uint256) {
        (,, uint8 shift) = _takeover(tipId, work);
        return checkpointBond << (shift + penalty);
    }

    /// @dev Whether a post with `work` under `parentId` leads, whether it displaces a live leader,
    /// and its bond shift (doubled per earlier displacement, capped).
    function _takeover(uint64 parentId, uint256 work) internal view returns (bool leads, bool displaces, uint8 shift) {
        uint64 cur = leader[parentId];
        Status s = _checkpoints[cur].status;
        if (cur == 0 || _out(s)) return (true, false, 0);
        if (work <= _meta[cur].chainWork) return (false, false, 0);
        uint256 t = takeovers[parentId] + 1;
        return (true, true, uint8(t < MAX_BOND_DOUBLINGS ? t : MAX_BOND_DOUBLINGS));
    }

    function _out(Status s) internal pure returns (bool) {
        return s == Status.Rejected || s == Status.Stale;
    }

    /// @notice Make `id` the leader of its parent (audit L-1): allowed for a live sibling (pending,
    /// challenged or proven) under the tip that is heavier than the leader, or any live sibling
    /// once the leader is out (rejected or stale). Free and bond-neutral: `id` posted its bond, and
    /// a heavier sibling that doesn't lead exists only after a leader was replaced by a lighter
    /// post while out. A post after a rejected leader therefore can't strand a heavier sibling.
    function claimLead(uint64 id) external {
        Checkpoint storage cp = _checkpoints[id];
        Status s = cp.status;
        uint64 parentId = cp.parentId;
        if (id == 0 || parentId != tipId || !(s == Status.Pending || s == Status.Challenged || s == Status.Proven)) {
            revert BadStatus();
        }
        uint64 cur = leader[parentId];
        if (cur == id || !(_out(_checkpoints[cur].status) || _meta[id].chainWork > _meta[cur].chainWork)) {
            revert NotLeader();
        }
        leader[parentId] = id;
        emit LeadClaimed(parentId, id);
    }

    /// @notice What a challenge must post now: `challengerBond`, or more when gas is high, so the
    /// bond always pays a responder's gas (`challengerBondGas` gas at the current base fee); then
    /// doubled `penalty` times (audit M-4), at most `challengePenaltyCap` times (roadmap A12d).
    function challengeBond() public view returns (uint256 b) {
        b = challengerBondGas * block.basefee;
        if (b < challengerBond) b = challengerBond;
        uint8 n = penalty;
        b <<= n < challengePenaltyCap ? n : challengePenaltyCap;
    }

    /// @notice Commit to a challenge before revealing it (v0.11): `c` is
    /// `keccak256(abi.encode(SCOPE_CP, id, challenger, salt))`. Kept from its first block.
    function commitChallenge(bytes32 c) external {
        if (challengeCommit[c] == 0) challengeCommit[c] = block.number;
    }

    /// @notice Challenge a pending checkpoint with at least `challengeBond()` (the whole value is
    /// the bond: it goes to a responder, or back to the challenger on a slash). The seat rule
    /// (v0.11): the challenge counts as committed if `commitChallenge` saw its commitment in an
    /// earlier block (on Arbitrum `block.number` is L1's, so the reveal waits for the next L1
    /// block). An uncommitted challenge is accepted, and a committed caller may take its seat
    /// within stage 1: the old challenger's bond is credited back and `challengedAt` stays, so the
    /// defender's windows don't move. A committed seat is final.
    function challengeCheckpoint(uint64 id, bytes32 salt) external payable {
        Checkpoint storage cp = _checkpoints[id];
        uint256 at = challengeCommit[keccak256(abi.encode(SCOPE_CP, id, msg.sender, salt))];
        bool committed = at != 0 && at < block.number;
        Status s = cp.status;
        if (s == Status.Pending) {
            if (block.timestamp >= cp.postedAt + challengeWindow) revert WindowClosed();
        } else if (s != Status.Challenged || cp.challengerCommitted || !committed) {
            revert BadStatus();
        } else if (block.timestamp > cp.challengedAt + respondWindow) {
            revert WindowClosed();
        }
        if (msg.value < challengeBond() || msg.value > type(uint96).max) revert BadBond();
        Meta storage m = _meta[id];
        if (s == Status.Pending) {
            cp.status = Status.Challenged;
            cp.challengedAt = uint64(block.timestamp);
        } else {
            _creditEth(cp.challenger, m.challengeBond); // the takeover: the old seat's bond back
        }
        cp.challenger = msg.sender;
        cp.challengerCommitted = committed;
        m.challengeBond = uint96(msg.value);
        emit CheckpointChallenged(id, msg.sender);
    }

    /// @notice The statement a dispute proof for checkpoint `id` attests.
    function checkpointStatement(uint64 id) public view returns (IZcashProofVerifier.CheckpointStatement memory) {
        Checkpoint storage cp = _checkpoints[id];
        Checkpoint storage parent = _checkpoints[cp.parentId];
        return IZcashProofVerifier.CheckpointStatement({
            parentHeight: parent.height,
            parentHash: parent.blockHash,
            height: cp.height,
            blockHash: cp.blockHash,
            ironwoodRoot: cp.ironwoodRoot,
            depth: depth,
            parentChainWork: _meta[cp.parentId].chainWork,
            chainWork: _meta[id].chainWork,
            maxTime: cp.postedAt + timeSlack
        });
    }

    /// @notice Commit to answering a challenged checkpoint (audit L-6): `c` is
    /// `keccak256(abi.encode(id, responder, keccak256(proof)))`. Kept from its first block.
    function commitResponse(bytes32 c) external {
        if (responseCommit[c] == 0) responseCommit[c] = block.number;
    }

    /// @notice Anyone may respond with a validity proof, in either stage. The challenger's bond
    /// (audit M-3) goes to the responder if it committed to this answer in an earlier block
    /// (`commitResponse`, audit L-6), else to the checkpoint's poster, so a copied proof earns
    /// its copier nothing. No work points: answering your own challenge would otherwise be free
    /// points.
    function respondCheckpoint(uint64 id, bytes calldata proof) external {
        Checkpoint storage cp = _checkpoints[id];
        if (cp.status != Status.Challenged) revert BadStatus();
        if (block.timestamp > cp.challengedAt + respondWindow + lateRespondWindow) revert WindowClosed();
        if (!verifier.verifyCheckpoint(checkpointStatement(id), proof)) revert InvalidProof();
        _proven(cp, id);
        address payee = msg.sender;
        uint256 at = responseCommit[keccak256(abi.encode(id, msg.sender, keccak256(proof)))];
        if (at == 0 || at >= block.number) payee = cp.poster;
        _creditEth(payee, _meta[id].challengeBond);
        emit CheckpointProven(id, payee);
    }

    /// @notice Prove a pending checkpoint before any challenge (v0.11): it becomes Proven, so it
    /// can no longer be challenged, and finalizes at its window's end as before. The proof earns
    /// its prover `rewards.onProven` (at most MAX_PROVEN_BLOCKS) only if the prover committed
    /// `keccak256(abi.encode(SCOPE_PROVE, id, prover, keccak256(proof)))` with `commitResponse` in
    /// an earlier block; an uncommitted proof is accepted and earns nothing, so a copied proof
    /// earns its copier nothing.
    function proveCheckpoint(uint64 id, bytes calldata proof) external {
        Checkpoint storage cp = _checkpoints[id];
        if (cp.status != Status.Pending) revert BadStatus();
        if (!verifier.verifyCheckpoint(checkpointStatement(id), proof)) revert InvalidProof();
        _proven(cp, id);
        emit CheckpointProven(id, msg.sender);
        uint256 at = responseCommit[keccak256(abi.encode(SCOPE_PROVE, id, msg.sender, keccak256(proof)))];
        if (at != 0 && at < block.number) {
            uint256 newBlocks = cp.height - _checkpoints[cp.parentId].height;
            if (newBlocks > MAX_PROVEN_BLOCKS) newBlocks = MAX_PROVEN_BLOCKS;
            _reward(abi.encodeCall(IWorkRewards.onProven, (msg.sender, newBlocks)));
        }
    }

    /// @dev Marks `id` proven and keeps its parent's heaviest proven sibling.
    function _proven(Checkpoint storage cp, uint64 id) internal {
        cp.status = Status.Proven;
        _meta[id].proven = true;
        uint64 parentId = cp.parentId;
        uint64 pl = provenLeader[parentId];
        if (pl == 0 || _meta[id].chainWork > _meta[pl].chainWork) provenLeader[parentId] = id;
    }

    /// @notice No proof in either stage → slashed: half the poster's bond to a committed
    /// challenger (plus its own bond back), half burned. An uncommitted challenger (v0.11) gets
    /// only its own bond back; its half is burned too, and it earns no points. The poster forfeits
    /// its pending fee shares and $p00r points.
    function slashCheckpoint(uint64 id) external {
        Checkpoint storage cp = _checkpoints[id];
        if (cp.status != Status.Challenged) revert BadStatus();
        if (block.timestamp <= cp.challengedAt + respondWindow + lateRespondWindow) revert WindowOpen();
        cp.status = Status.Rejected;
        uint256 bond = bondOf(id);
        bool committed = cp.challengerCommitted;
        uint256 toChallenger = committed ? (bond * SLASH_TO_CHALLENGER_BPS) / BPS : 0;
        uint256 burned = bond - toChallenger;
        address challenger = cp.challenger;
        address poster = cp.poster;
        _creditEth(challenger, toChallenger + _meta[id].challengeBond);
        burnedEth += burned;
        _forfeit(poster);
        _setPenalty(penalty + 1);
        emit CheckpointRejected(id, challenger);
        _reward(abi.encodeCall(IWorkRewards.onSlashed, (poster)));
        if (committed) _reward(abi.encodeCall(IWorkRewards.onDisputeWon, (challenger, burned, 0)));
    }

    /// @notice Finalize a pending or proven checkpoint after its challenge window (never sooner,
    /// proven or not). Only the parent's leader may; once the leader is out or its challenge is
    /// past the first stage, the heaviest proven sibling may instead.
    function finalizeCheckpoint(uint64 id) external {
        Checkpoint storage cp = _checkpoints[id];
        if (
            !(cp.status == Status.Proven || cp.status == Status.Pending)
                || block.timestamp < cp.postedAt + challengeWindow
        ) revert BadStatus();

        uint64 parentId = cp.parentId;
        if (parentId != tipId) {
            // A sibling finalized first; this one no longer extends the tip. Bond returned.
            cp.status = Status.Stale;
            _creditEth(cp.poster, bondOf(id));
            emit CheckpointStale(id);
            return;
        }
        uint64 l = leader[parentId];
        if (l != id) {
            Checkpoint storage lead = _checkpoints[l];
            Status ls = lead.status;
            bool past1 = ls == Status.Challenged && block.timestamp > lead.challengedAt + respondWindow;
            if (!(_out(ls) || past1) || provenLeader[parentId] != id) revert NotLeader();
            // A stall round: the tip waited out a challenged leader's first stage.
            if (past1) _setPenalty(penalty + 1);
        } else if (cp.challengedAt == 0 && penalty > 0) {
            _setPenalty(penalty - 1); // a clean round
        }

        _creditEth(cp.poster, bondOf(id));
        cp.status = Status.Final;
        cp.finalizedAt = uint64(block.timestamp);
        uint32 newBlocks = cp.height - _checkpoints[parentId].height;
        tipId = id;
        _tipHistory.push(id);

        // B3: the pool drains to posters only, in proportion to the blocks covered, so it never
        // strands value. At most `epochBps` of the pool per checkpoint.
        uint256 p = pool;
        uint256 reward = (p * newBlocks) / poolDrainBlocks;
        uint256 cap = (p * epochBps) / BPS;
        if (reward > cap) reward = cap;
        uint256 w = payoutWeek();
        if (slashedWeek[cp.poster] == w + 1) reward = 0; // slashed this week: earns nothing more in it
        if (reward > 0) {
            pool = p - reward;
            feeSharePending[cp.poster][w] += reward;
            totalFeeSharePending += reward;
        }
        emit CheckpointFinalized(id, cp.height, reward);
        _reward(abi.encodeCall(IWorkRewards.onCheckpointFinalized, (cp.poster, newBlocks)));
    }

    // ------------------------------------------------------------------ fee shares (payout delay)

    /// @notice Move `account`'s fee shares of the given payout weeks, once withdrawable, to its
    /// credit. Anyone may call: the shares only ever go to `account`.
    function releaseFeeShares(address account, uint256[] calldata payoutWeeks) external {
        uint256 amount;
        for (uint256 i; i < payoutWeeks.length; ++i) {
            uint256 w = payoutWeeks[i];
            if (block.timestamp < feeSharesReleaseAt(w)) revert TooEarly();
            uint256 a = feeSharePending[account][w];
            if (a == 0) continue;
            feeSharePending[account][w] = 0;
            amount += a;
            emit FeeSharesReleased(account, w, a);
        }
        if (amount > 0) {
            totalFeeSharePending -= amount;
            zzecCredit[account] += amount;
            totalZzecCredit += amount;
        }
    }

    /// @notice The escrow reports a slashed claimant: its pending fee shares go back to the pool.
    function forfeitFeeShares(address account) external {
        if (msg.sender != escrow || escrow == address(0)) revert NotEscrow();
        _forfeit(account);
    }

    /// @dev Forfeits the running week (and what it would still earn in it) and, during its
    /// dispute buffer, the previous week. `disputeBuffer <= PAYOUT_WEEK`, so nothing older is
    /// pending.
    function _forfeit(address account) internal {
        uint256 w = payoutWeek();
        slashedWeek[account] = w + 1;
        uint256 amount = feeSharePending[account][w];
        feeSharePending[account][w] = 0;
        if (w > 0 && block.timestamp < feeSharesReleaseAt(w - 1)) {
            amount += feeSharePending[account][w - 1];
            feeSharePending[account][w - 1] = 0;
        }
        if (amount > 0) {
            totalFeeSharePending -= amount;
            pool += amount;
            emit FeeSharesForfeited(account, amount);
        }
    }

    function payoutWeek() public view returns (uint256) {
        return (block.timestamp - payoutStart) / PAYOUT_WEEK;
    }

    /// @notice When the fee shares of payout week `w` become withdrawable.
    function feeSharesReleaseAt(uint256 w) public view returns (uint256) {
        return payoutStart + (w + 1) * PAYOUT_WEEK + disputeBuffer;
    }

    // ------------------------------------------------------------------ withdrawals (audit L-1)

    function withdrawEth(address payable to) external nonReentrant {
        if (to == address(0)) revert ZeroAddress();
        uint256 e = ethCredit[msg.sender];
        ethCredit[msg.sender] = 0;
        totalEthCredit -= e;
        if (e > 0) {
            (bool ok,) = to.call{value: e}("");
            if (!ok) revert EthTransferFailed();
        }
        emit Withdrawn(msg.sender, to, e, 0);
    }

    function withdrawZzec(address to) external nonReentrant {
        if (to == address(0) || to == address(this)) revert ZeroAddress(); // audit I-6
        uint256 z = zzecCredit[msg.sender];
        zzecCredit[msg.sender] = 0;
        totalZzecCredit -= z;
        if (z > 0) zZEC.safeTransfer(to, z);
        emit Withdrawn(msg.sender, to, 0, z);
    }

    // ------------------------------------------------------------------ views

    function tipHeight() external view returns (uint32) {
        return _checkpoints[tipId].height;
    }

    /// @notice `tipHeight()` for the escrow's reserve paths, which pass the filler (B19): reverts
    /// `NotWorker` when a worker gate is set and `worker` is not on it.
    function tipFor(address worker) external view returns (uint32) {
        _gate(worker);
        return _checkpoints[tipId].height;
    }

    /// @dev B19: with a gate, only its keys pass. `IWorkerGate.isWorker(who)` by hand (the size
    /// floor): anything but a 32-byte true, a revert or an address with no code included, refuses.
    function _gate(address who) internal view {
        address g = workerGate;
        if (g == address(0)) return;
        bool ok;
        assembly ("memory-safe") {
            mstore(0x00, shl(224, 0xaa156645)) // isWorker(address)
            mstore(0x04, who)
            // Yul evaluates arguments right to left: the call first, then its output is read.
            ok := staticcall(gas(), g, 0x00, 0x24, 0x00, 0x20)
            ok := and(ok, and(gt(returndatasize(), 0x1f), eq(mload(0x00), 1)))
        }
        if (!ok) revert NotWorker();
    }

    function checkpoint(uint64 id) external view returns (Checkpoint memory) {
        return _checkpoints[id];
    }

    /// @notice The cumulative chain work checkpoint `id` claims (proven if it was challenged).
    function chainWork(uint64 id) external view returns (uint256) {
        return _meta[id].chainWork;
    }

    /// @notice The ETH bond checkpoint `id` posted.
    function bondOf(uint64 id) public view returns (uint256) {
        return checkpointBond << _meta[id].bondShift;
    }

    /// @notice What the challenger of checkpoint `id` posted (0 if unchallenged).
    function challengeBondOf(uint64 id) external view returns (uint256) {
        return _meta[id].challengeBond;
    }

    /// @notice Height, block hash and Ironwood root of a finalized checkpoint. All finalized
    /// checkpoints lie on one chain from genesis. Reverts if not final.
    /// v0.11.1 item 84: an id `(k << 56) | id` reads successor k.
    function finalCheckpoint(uint64 id) external view returns (uint32 height, bytes32 blockHash, bytes32 ironwoodRoot) {
        if (id > _LOCAL_ID) return _successorOf(id).finalCheckpoint(id & _LOCAL_ID);
        Checkpoint storage cp = _checkpoints[id];
        if (cp.status != Status.Final) revert NotFinal();
        return (cp.height, cp.blockHash, cp.ironwoodRoot);
    }

    /// @notice Zcash blocks a finalized checkpoint covers past its parent (0 for genesis): the
    /// proof-of-work behind it, which bounds what may settle against it (the escrow's anchor cap).
    function anchorBlocks(uint64 id) external view returns (uint32) {
        if (id > _LOCAL_ID) return _successorOf(id).anchorBlocks(id & _LOCAL_ID);
        Checkpoint storage cp = _checkpoints[id];
        if (cp.status != Status.Final) revert NotFinal();
        return id == 0 ? 0 : cp.height - _checkpoints[cp.parentId].height;
    }

    /// @notice The first finalized checkpoint with height > `h` that can anchor a claim, if any
    /// (binary search over the tip history). v0.11.1 item 84: once a fault retired this client,
    /// its finals above `lastGood` don't count; above it, the successor whose range holds `h`
    /// answers (its id comes back as `(k << 56) | id`).
    function firstFinalAbove(uint32 h) external view returns (bool found, uint64 id, uint64 finalizedAt) {
        (found, id) = _firstFinalAbove(h);
        Retirement memory r = _retirement;
        if (r.kind != 0 && !(found && _checkpoints[id].height <= r.lastGoodHeight)) {
            // The generations' genesis heights never decrease: the last one at or below h.
            uint256 lo;
            uint256 hi = _generations.length;
            while (lo < hi) {
                uint256 mid = (lo + hi) / 2;
                if (_generations[mid].from > h) hi = mid;
                else lo = mid + 1;
            }
            if (lo == 0) return (false, 0, 0);
            (found, id, finalizedAt) = _generations[lo - 1].lc.firstFinalAbove(h);
            // forge-lint: disable-next-line(unsafe-typecast)
            if (found) id |= uint64(lo << 56); // lo <= MAX_SUCCESSORS
            return (found, id, finalizedAt);
        }
        if (found) finalizedAt = _checkpoints[id].finalizedAt;
    }

    /// @notice v0.11.1 item 53 (d): the height the PoW capacity runs to, before `depth`. The tip
    /// until a retirement; then `lastGood + RETIRE_GRACE_BLOCKS` (at the sunset, the tip's), or
    /// the latest successor's own `capHeight`, if higher.
    function capHeight() external view returns (uint256 h) {
        Retirement memory r = _retirement;
        if (r.kind == 0) {
            h = _checkpoints[tipId].height;
            if (h + 1 >= maxHeight) h += RETIRE_GRACE_BLOCKS;
            return h;
        }
        h = uint256(r.lastGoodHeight) + RETIRE_GRACE_BLOCKS;
        uint256 n = _generations.length;
        if (n != 0) {
            uint256 t = _generations[n - 1].lc.capHeight();
            if (t > h) h = t;
        }
    }

    /// @notice Successor `k` (1-based) and the height its genesis sits at.
    function successor(uint256 k) external view returns (ZcashLightClient lc, uint32 from) {
        Generation memory g = _generations[k - 1];
        return (g.lc, g.from);
    }

    function successorCount() external view returns (uint256) {
        return _generations.length;
    }

    /// @notice The retirement record: the kind (0: none), `lastGood` and the CONFLICT's height.
    function retirement() external view returns (Retirement memory) {
        return _retirement;
    }

    function _successorOf(uint64 id) internal view returns (ZcashLightClient) {
        uint256 k = id >> 56;
        if (k > _generations.length) revert NotFinal();
        return _generations[k - 1].lc;
    }

    function _firstFinalAbove(uint32 h) internal view returns (bool, uint64) {
        uint256 lo = 0;
        uint256 hi = _tipHistory.length;
        while (lo < hi) {
            uint256 mid = (lo + hi) / 2;
            if (_checkpoints[_tipHistory[mid]].height > h) hi = mid;
            else lo = mid + 1;
        }
        if (lo == _tipHistory.length) return (false, 0);
        return (true, _tipHistory[lo]);
    }


    // ------------------------------------------------------------------ retirement (v0.11 R2-09)

    /// @notice Retire this client on a provable fault. Permissionless; once only. Afterwards no
    /// checkpoint can be posted, and `isAnchorUsable` holds only up to `lastGood`. Every dispute,
    /// finalize and withdrawal path stays open.
    /// - CONFLICT (`data` = two ids): two checkpoints the verifier held true at one height, with
    ///   a different block hash or Ironwood root, posted at most `challengeWindow` apart, the
    ///   younger one at most `conflictWindow` ago. `lastGood` is their common ancestor, found by
    ///   walking `parentId` at most `MAX_WALK` steps. Any other conflict retires only through FORK.
    /// - FORK (`data` = ancestor id, excluded id, fork height, fork hash, fork chain work): the
    ///   verifier proves a heavier valid branch from the finalized ancestor that excludes the
    ///   finalized checkpoint above it (`IZcashRetireVerifier`). `lastGood` is the ancestor.
    /// - SUNSET (no data): the tip is at `maxHeight - 1`, the last height a checkpoint may take.
    /// BURN_SPEND has its own entry (`retireOnBurnSpend`): its statement names `burnMint`'s address.
    function retire(uint8 kind, bytes calldata data, bytes calldata proof) external {
        uint64 good;
        uint32 at;
        if (kind == RETIRE_CONFLICT) {
            (good, at) = _conflict(data);
        } else if (kind == RETIRE_FORK) {
            good = _fork(data, proof);
        } else if (kind == RETIRE_SUNSET) {
            if (_checkpoints[tipId].height < maxHeight - 1) revert NotRetirable();
            good = tipId;
        } else {
            revert NotRetirable();
        }
        _retire(kind, good, at);
    }

    /// @notice BURN_SPEND (v0.11 R2-09): a proof that a note paid to `burnMint`'s burn address was
    /// spent, included by `spendHeight` in the chain below final checkpoint `anchorId`. Permissionless.
    /// `lastGood` is the parent of the first final checkpoint at or above the spend (the tip if
    /// none). Fails closed while the verifier has no inclusion guest. The mint takes its snapshot
    /// on its next call (`snapshotOnRetire`, or the first finalize or tally).
    function retireOnBurnSpend(bytes32 nullifier, uint32 spendHeight, uint64 anchorId, bytes calldata proof)
        external
    {
        address m = burnMint;
        if (m == address(0)) revert NotBurnMint();
        Checkpoint storage a = _checkpoints[anchorId];
        if (a.status != Status.Final || spendHeight <= IBurnAddress(m).startHeight() || spendHeight > a.height) {
            revert NotRetirable();
        }
        IZcashRetireVerifier.BurnSpendStatement memory st = IZcashRetireVerifier.BurnSpendStatement({
            burnDomain: IBurnAddress(m).burnDomain(),
            burnRecvRoot: IBurnAddress(m).burnRecvRoot(),
            nullifier: nullifier,
            spendHeight: spendHeight,
            anchorHeight: a.height,
            anchorBlockHash: a.blockHash
        });
        try IZcashRetireVerifier(address(verifier)).verifyBurnSpend(st, proof) returns (bool ok) {
            if (!ok) revert InvalidProof();
        } catch {
            revert InvalidProof();
        }
        (bool found, uint64 f) = _firstFinalAbove(spendHeight - 1);
        _retire(RETIRE_BURN_SPEND, found ? _checkpoints[f].parentId : tipId, 0);
    }

    function _retire(uint8 kind, uint64 good, uint32 at) internal {
        if (_retirement.kind != 0) revert AlreadyRetired();
        uint32 h = _checkpoints[good].height;
        _retirement = Retirement(kind, good, h, at);
        emit Retired(kind, good, h);
    }

    // ------------------------------------------------------------------ successors (v0.11.1 item 84)

    /// @notice After a fault retirement of the latest generation (this root, or its newest
    /// successor), deploy a copy of this client's own code, so every immutable (the verifier,
    /// the depth, the windows, the bonds, `maxHeight`) is the same, with that generation's
    /// `lastGood` as its genesis. Permissionless; a root only; not after a sunset. Claims on
    /// payments above `lastGood` then anchor on the copy's checkpoints, read through this root.
    function spawnSuccessor() external nonReentrant returns (ZcashLightClient s) {
        uint256 n = _generations.length;
        if (root != address(0) || n == MAX_SUCCESSORS) revert NotRetirable();
        ZcashLightClient last = n == 0 ? this : _generations[n - 1].lc;
        Retirement memory r = last.retirement();
        if (r.kind == 0 || r.kind == RETIRE_SUNSET) revert NotRetirable();
        Checkpoint memory g = last.checkpoint(r.lastGoodId);
        uint32 floor = last.conflictFloor();
        if (r.conflictHeight > floor) floor = r.conflictHeight;
        // The init code: PUSH2 size, DUP1, PUSH1 12, PUSH1 0, CODECOPY, PUSH1 0, RETURN, then
        // this contract's runtime code (immutables included).
        assembly ("memory-safe") {
            let size := extcodesize(address())
            let ptr := mload(0x40)
            mstore(ptr, or(or(shl(248, 0x61), shl(232, size)), shl(160, 0x80600c6000396000f3)))
            extcodecopy(address(), add(ptr, 12), 0, size)
            s := create(0, ptr, add(size, 12))
        }
        if (address(s) == address(0)) revert BadParams();
        _generations.push(Generation(s, g.height));
        s.initSuccessor(g.height, g.blockHash, g.ironwoodRoot, last.chainWork(r.lastGoodId), floor);
        emit SuccessorSpawned(n + 1, address(s), g.height);
    }

    /// @notice The genesis of a copy made by `spawnSuccessor` (its root calls it in the same
    /// transaction). Refused once there is a genesis, so never on a deployed client.
    function initSuccessor(uint32 height, bytes32 blockHash, bytes32 ironwoodRoot, uint256 work, uint32 floor)
        external
    {
        if (nextId != 0) revert BadStatus();
        root = msg.sender;
        conflictFloor = floor;
        _genesis(height, blockHash, ironwoodRoot, work);
    }

    /// @dev Two proven checkpoints at one height that disagree; their common ancestor. Item 117:
    /// the second post is the conflict's record. It must come within `challengeWindow` of the
    /// first (admission), and the retirement within `conflictWindow` of it (resolution). Both
    /// clocks read `postedAt`, written once at the post, so no call moves a deadline: not a late
    /// proof, not a repeated call. The ancestor is the older post's parent: the tip at most
    /// `challengeWindow + conflictWindow` ago.
    function _conflict(bytes calldata data) internal view returns (uint64 pa, uint32 at) {
        (uint64 a, uint64 b) = abi.decode(data, (uint64, uint64));
        Checkpoint storage ca = _checkpoints[a];
        Checkpoint storage cb = _checkpoints[b];
        at = ca.height;
        (uint256 older, uint256 younger) = (ca.postedAt, cb.postedAt);
        if (older > younger) (older, younger) = (younger, older);
        if (
            a == b || !_meta[a].proven || !_meta[b].proven || at != cb.height || at <= conflictFloor
                || (ca.blockHash == cb.blockHash && ca.ironwoodRoot == cb.ironwoodRoot)
                || younger - older > challengeWindow || block.timestamp > younger + conflictWindow
        ) revert NotRetirable();
        pa = ca.parentId;
        uint64 pb = cb.parentId;
        // Parents are final (a checkpoint extends the tip), and finals lie on one chain: step the
        // higher one down until they meet.
        for (uint256 i; pa != pb; ++i) {
            if (i == MAX_WALK) revert WalkTooLong();
            if (_checkpoints[pa].height >= _checkpoints[pb].height) pa = _checkpoints[pa].parentId;
            else pb = _checkpoints[pb].parentId;
        }
    }

    /// @dev A proven heavier branch that excludes a finalized checkpoint; the ancestor it leaves from.
    function _fork(bytes calldata data, bytes calldata proof) internal view returns (uint64) {
        (uint64 anc, uint64 exc, uint32 forkHeight, bytes32 forkHash, uint256 forkWork) =
            abi.decode(data, (uint64, uint64, uint32, bytes32, uint256));
        Checkpoint storage a = _checkpoints[anc];
        Checkpoint storage x = _checkpoints[exc];
        uint256 tipWork = _meta[tipId].chainWork;
        if (
            a.status != Status.Final || x.status != Status.Final || x.height <= a.height || forkHeight < x.height
                || forkWork <= tipWork
        ) revert NotRetirable();
        IZcashRetireVerifier.ForkStatement memory s = IZcashRetireVerifier.ForkStatement({
            ancestorHeight: a.height,
            ancestorHash: a.blockHash,
            excludedHeight: x.height,
            excludedHash: x.blockHash,
            minChainWork: tipWork,
            forkHeight: forkHeight,
            forkHash: forkHash,
            forkChainWork: forkWork
        });
        // Fail closed: a verifier without the guest (or out of gas) proves nothing.
        try IZcashRetireVerifier(address(verifier)).verifyFork(s, proof) returns (bool ok) {
            if (!ok) revert InvalidProof();
        } catch {
            revert InvalidProof();
        }
        return anc;
    }

    /// @notice Whether the client is retired: a recorded fault, or the sunset (the tip at the
    /// last height a checkpoint may take).
    function retired() public view returns (bool) {
        return _retirement.kind != 0 || _checkpoints[tipId].height >= maxHeight - 1;
    }

    /// @notice The fault that retired the client (0: none recorded).
    function retireKind() external view returns (uint8) {
        return _retirement.kind;
    }

    /// @notice The last checkpoint usable as an anchor: the recorded one once retired, else the tip.
    function lastGood() external view returns (uint64 id, uint32 height) {
        Retirement memory r = _retirement;
        if (r.kind != 0) return (r.lastGoodId, r.lastGoodHeight);
        return (tipId, _checkpoints[tipId].height);
    }

    /// @notice Whether a contract may still anchor something new at `id`: final, and at or below
    /// `lastGood` once retired.
    function isAnchorUsable(uint64 id) external view returns (bool) {
        if (id > _LOCAL_ID) {
            uint256 k = id >> 56;
            return k <= _generations.length && _generations[k - 1].lc.isAnchorUsable(id & _LOCAL_ID);
        }
        Checkpoint storage cp = _checkpoints[id];
        Retirement memory r = _retirement;
        return cp.status == Status.Final && (r.kind == 0 || cp.height <= r.lastGoodHeight);
    }

    function tipHistoryLength() external view returns (uint256) {
        return _tipHistory.length;
    }

    function _setPenalty(uint256 p) internal {
        uint8 n = p > MAX_PENALTY ? MAX_PENALTY : uint8(p);
        if (n == penalty) return;
        penalty = n;
        emit PenaltyChanged(n);
    }

    function _creditEth(address to, uint256 amount) internal {
        ethCredit[to] += amount;
        totalEthCredit += amount;
    }

    /// @dev Reports work to the rewards hook, after all state changes. The call gets a fixed gas
    /// budget and the caller must leave enough for it (63/64 rule), so a caller can't make it
    /// run out of gas on purpose. A reverting hook is logged and ignored: points are a bonus, and
    /// the light client must stay live whatever the hook does.
    function _reward(bytes memory data) internal {
        if (address(rewards) == address(0)) return;
        if (gasleft() < REWARDS_HOOK_GAS + REWARDS_HOOK_GAS / 63 + 5_000) revert HookGas();
        address target = address(rewards);
        uint256 hookGas = REWARDS_HOOK_GAS;
        bool ok;
        // No return data is copied, so a hook can't return-bomb the caller.
        assembly ("memory-safe") {
            ok := call(hookGas, target, 0, add(data, 0x20), mload(data), 0, 0)
        }
        // forge-lint: disable-next-line(unsafe-typecast)
        if (!ok) emit RewardsHookFailed(bytes4(data)); // data is an abi.encodeCall: >= 4 bytes
    }
}
