// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {IEntrySwitch, ISwitchMint} from "./interfaces/IEntrySwitch.sol";
import {IZcashProofVerifier} from "./interfaces/IZcashProofVerifier.sol";
import {ZcashLightClient} from "./ZcashLightClient.sol";
import {BurnMintTally} from "./BurnMintTally.sol";
import {ZZEC} from "./ZZEC.sol";
import {KnownChains} from "./lib/KnownChains.sol";
import {PowBudget} from "./lib/PowBudget.sol";
import {ZcashSubsidy} from "./lib/ZcashSubsidy.sol";

/// @title BurnMint: proof-of-burn issuance of zZEC (BLACKPAPER §5.7).
/// @notice The only way zZEC is created. A user pays ZEC on Zcash to this deployment's burn
/// address, a shielded Ironwood address that nobody can spend from, with a memo that binds the EVM
/// recipient, the amount and a nonce. Anyone then claims the mint with the same Lane P statement
/// a fill uses, the burn address standing in for the fill's receiver, anchored on a finalized
/// light-client checkpoint. After the dispute window the burn is accepted, takes its places in two
/// FIFO queues, and mints exactly its amount (1 zatoshi = 1 zZEC base unit) to the bound recipient.
///
/// **The burn address** (per chain, deployment and pool, so one burn can never mint twice).
/// `burnDomain = keccak256(abi.encode("p00rtal-burn-v1", chainid, address(this), pool))`. Off
/// chain (`p00r-payment-circuit` `burn`): `ak = GroupHash^P("p00rtal-burn-v1-ak", domain)` (a
/// point whose discrete log nobody knows; negated if its ỹ bit is 1), `nk` and `rivk` derived
/// publicly from the same domain, the full viewing key `(ak, nk, rivk)`, and the address at
/// diversifier index 0. `burnRecvRoot` is the depth-8 receiver tree with that address (salt 0) at
/// leaf 0 and zeros elsewhere. Spending a note needs a RedPallas signature under `ak + [α]G`, so
/// the spending key `dlog(ak)`: unspendable under the discrete-log assumption on Pallas, **not**
/// quantum-safe. The viewing key is public, so anyone can decrypt every burn (amount and memo),
/// watch for a nullifier of a burn note (an alarm that should never fire), and answer a challenge.
/// This contract cannot check the Poseidon derivation itself: `burnRecvRoot` is published with
/// `burnDomain()` and anyone recomputes one from the other before burning.
///
/// **The mint binding.** `mintBinding = keccak256(abi.encode("p00rtal-mint", chainid, this,
/// recipient, amount, nonce))` takes the place of `fillBinding` in the statement and in the memo
/// rule (`0xFF ‖ "p0f" ‖ 0x01 ‖ binding ‖ 0^475`). The tag differs from "p00rtal-fill", so no
/// fill binding is a mint binding. A memo made for another chain or deployment, or naming another
/// recipient, amount or nonce, makes the statement false.
///
/// **Disputes**, as for an escrow claim: a mint claim is optimistic. The poster posts `mintBond`
/// (ETH; at genesis no zZEC exists to bond). Any watcher challenges within `challengeWindow` with
/// `challengeBond()`; anyone answers with a validity proof in the respond window or the late
/// window after it (C-1); unanswered, the claim is slashed: half the bond to the challenger, half
/// burned (`burnedEth`). A committed responder (L-6) earns the challenger's bond, otherwise the
/// poster does. A Lane Z claim proves up front. The anchor must be final: a pending, stale
/// (orphaned) or rejected checkpoint is refused (`NotFinal`).
///
/// **Acceptance and the queues.** A claim is accepted by `finalizeMint` once it is proven, or
/// its window passed unchallenged. Only then is its payment tag recorded (one note mints once;
/// a claim is never blocked by a squatter's pending claim) and only then does it take queue
/// places, so false claims, slashed or voided, never take capacity (a griefer can't fill the
/// queue with claims it never meant to win). Two queues, both FIFO, neither ever refuses:
/// - **per checkpoint (PoW)**: as the escrow's anchor cap, `[start, start + amount)` with
///   `start >= capacityAt(anchor's parent height)`, minted once `capacityAt(tip + depth)` reaches
///   the end. A fork forged from height h mints at most κ × the subsidy its blocks had to mine;
/// - **daily**: `[start, start + amount)` on the clock capacity `dayCapacity()`, which grows at
///   `dailyMintCap` per day from one day's cap at deployment, with `start >= dayCapacity() -
///   dailyMintCap` (a bucket one day deep). Burns accepted from time a and minted by time b total
///   at most `dayCapacity(b) - dayCapacity(a) + dailyMintCap`.
/// `dailyMintCap` only rises: governance queues a raise (at most ×10, at most `maxDailyMintCap`),
/// anyone runs it after `mintCapDelay` and within 14 days, exactly as the escrow's `fillCap`.
///
/// **The invariant.** `zZEC.totalSupply() == totalMinted()`, and `totalBurned() == totalMinted()
/// + totalQueued()`: every zZEC is one zatoshi of an accepted burn, and every accepted burn mints
/// once. Off chain, the ZEC at the burn address (public viewing key) is at least `totalBurned()`;
/// unclaimed burns make up the difference. Exits never burn zZEC and lending never mints.
///
/// Fail closed: minted only on Ethereum L1 and its testnet (Sepolia), anvil and private chains;
/// refused on L2s and every other known mainnet. On L1 the light client must bound work per block
/// (M-4) and the verifier must not be the pre-beta attester contract. Mainnet also waits for D-1
/// (the SP1 header guest): the deploy script pins the verifier's code hash.
///
/// **v0.11: the lean batch mint (C-2, C-3, C-8).** Lane Z mints come only in batches:
/// `claimMints` takes up to `MAX_BATCH` burns under one validity proof and mints them in the same
/// call when both queues have room (else anyone runs `finalizeBatch` later). The deployment keeps
/// one tag set, an indexed Merkle tree the proof extends (`C8Values`), in one slot `tagSlot =
/// keccak256(abi.encode(root, size))`, with no root history: a batch proven on any other root
/// reverts `StaleRoot` before the verifier runs. Single claims (`claimMint`) are Lane P only, on
/// test chains; there each batch also checks and marks the per-tag mapping, so a tag mints once
/// across both paths. C-3: the guest proves inclusion at a final checkpoint, not a height, so a
/// Lane Z-only deployment takes `confirmations == lightClient.depth()`, the burial a final
/// checkpoint already has.
///
/// **v0.11: the snapshot, retirement and migration (items 7, 8, 10, 11).** One snapshot per
/// generation: the chain's `EntrySwitch` takes it on a MINT trigger (`onSwitchTrigger`), or the
/// first call after the light client retires does (lazily, before anything else; a call that
/// takes it does nothing more). It records the totals and opens zZEC's clean balances. No
/// claim and no mint finalizes while the switch pauses MINT or ZCASH. After retirement there
/// are no new claims; a claim or queued mint anchored above the client's `lastGood` is voided
/// (a queued amount leaves `totalQueued` into `voidedOnRetire`), the rest still mint. Anyone may
/// then tally the records minted before the snapshot into honest and forged by their anchors, in
/// this generation's `tally` (`BurnMintTally`, created here). Its `honestRate` sets what a
/// successor generation (`predecessor`) mints for each clean zZEC migrated into it (`migrate`),
/// locked here for good.
///
/// No owner, no admin pause, no upgrade. The one privileged role is `governance`, which can
/// only raise `dailyMintCap` through the timelock.
contract BurnMint is ReentrancyGuard, ISwitchMint {
    enum Status {
        None,
        Pending, // posted, in its challenge window
        Challenged,
        Proven, // validity proof verified (a challenge answered, or Lane Z)
        Queued, // accepted: tag recorded, queue places taken, waiting for capacity
        Minted,
        Slashed,
        Voided // its payment tag was accepted for another claim first
    }

    struct Mint {
        address poster;
        uint64 postedAt;
        uint8 lane;
        Status status;
        address recipient;
        uint64 checkpointId;
        uint32 mintedBlock; // v0.11: the block it minted in (0 until then); BurnMint is L1-only
        address challenger;
        uint64 challengedAt;
        bool challengerCommitted; // v0.11: committed in an earlier block (paid on a slash)
        uint256 amount;
        uint256 nonce;
        bytes32 paymentTag;
        bytes32 dataHash;
        uint128 anchorEnd; // end of its interval in the PoW queue (zat of `capacityAt`)
        uint128 dayEnd; // end of its interval in the daily queue (zat of `dayCapacity`)
    }

    /// @notice v0.11 C-2: one burn of a batch (the burn address is leaf `BURN_LEAF`, and
    /// `ironwoodRoot` must be the checkpoint's root).
    struct MintItem {
        address recipient;
        uint256 amount;
        uint256 nonce;
        uint64 checkpointId;
        bytes32 ironwoodRoot;
        uint16 leafIndex;
        bytes32 paymentTag;
    }

    enum BatchStatus {
        None,
        Queued, // accepted: tags in the set, queue places taken, waiting for capacity
        Minted
    }

    /// @notice A batch record, two slots. The queue places are monotone inside a batch, so the
    /// last item's ends cover it; the hash lets `finalizeBatch` (and a successor) take the items
    /// back from calldata.
    struct Batch {
        bytes32 itemsHash; // keccak256(abi.encode(items))
        uint112 anchorEnd;
        uint96 dayEnd;
        uint40 mintedBlock;
        BatchStatus status;
    }

    struct Params {
        ZZEC zZEC; // the token this contract mints; its `minter` must be this contract
        ZcashLightClient lightClient;
        IZcashProofVerifier verifier; // the light client's
        uint8 pool; // POOL_IRONWOOD
        bytes32 burnRecvRoot; // receiver tree of the burn address, derived from `burnDomain`
        uint8 allowedLanes; // bit LANE_P (2), LANE_Z (4); shielded only
        uint32 confirmations; // >= the light client's depth
        uint256 mintBond; // ETH posted with a claim
        uint256 challengerBond; // the floor of `challengeBond()`
        uint256 challengerBondGas; // challengeBond() >= this × basefee
        uint64 challengeWindow;
        uint64 respondWindow;
        uint64 lateRespondWindow;
        uint256 maxMint; // the largest single burn that can mint (zat)
        uint16 anchorCapBps; // κ of the PoW queue: the chain's mint slice (v0.11 `PowBudget`)
        uint64 subsidyZat; // s0: the Zcash block subsidy below `nextHalvingHeight`
        uint32 nextHalvingHeight; // v0.11: hNext, the first height at s0 / 2 (`ZcashSubsidy`)
        uint32 halvingInterval; // v0.11: blocks between halvings from hNext on
        uint256 initialDailyMintCap; // zat per day at launch
        uint256 maxDailyMintCap; // immutable ceiling of `dailyMintCap`
        address governance; // may only raise `dailyMintCap`, after `mintCapDelay`
        uint64 mintCapDelay;
        IEntrySwitch entrySwitch; // v0.11: the chain's switch (0 = none: local tests only)
        BurnMint predecessor; // v0.11: the generation this one migrates from (0 = none)
        uint32 predecessorEpoch; // its snapshot epoch, checked at deployment
        address batchLeader; // v0.11.1 item 32: lands `claimMints` at any time (0 = anyone, always)
        uint64 leaderSilence; // others land once the tag set is this old (0 iff no leader; <= 7 days)
    }

    uint8 public constant POOL_IRONWOOD = 1;
    uint8 public constant LANE_P = 1;
    uint8 public constant LANE_Z = 2;
    uint8 public constant SHIELDED_LANES = 6;
    /// @notice The burn address is leaf 0 of `burnRecvRoot` (the other leaves are zero).
    uint16 public constant BURN_LEAF = 0;
    uint256 public constant BPS = 10_000;
    uint256 public constant SLASH_TO_CHALLENGER_BPS = 5_000;
    /// @notice v0.11 commit-reveal: a mint challenge's commitment is
    /// `keccak256(abi.encode(SCOPE_MINT, id, challenger, salt))`.
    bytes32 public constant SCOPE_MINT = keccak256("p00rtal.challenge.mint.v1");
    uint256 public constant MAX_CLAIM_DATA = 64 * 1024;
    uint256 public constant MIN_MINT_CAP_DELAY = 1 days;
    uint256 public constant MINT_CAP_GRACE = 14 days;
    uint256 public constant MAX_MINT_CAP_STEP = 10;
    uint256 public constant MAX_BOND_GAS = 10_000_000;
    uint256 public constant PALLAS_P = 0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001;
    /// @notice v0.11 C-2: the most burns one batch takes (the Lane Z guest's `MAX_BATCH`).
    uint256 public constant MAX_BATCH = 256;
    /// @notice v0.11 C-8: the root of the empty tag set, the depth-32 tree holding only the
    /// sentinel leaf (0, 2^256 - 1) (`sim/fast/c8tree.py empty`; checked in `C8Tree.t`).
    bytes32 public constant C8_EMPTY_ROOT = 0x5090117958d3d77d600950040afe124519c9ad34e1e2152e8e358e3ee5e3ccc8;
    /// @notice v0.11: where Lane P stays, `mintOfTag` marks a batch-minted tag `BATCH_TAG | batchId`.
    uint256 public constant BATCH_TAG = 1 << 255;
    /// @notice v0.11: the switch scopes that stop claims and mints, MINT (2) and ZCASH (4).
    uint8 public constant SWITCH_MASK = 2 | 4;
    uint8 public constant RETIRE_BURN_SPEND = 3;
    uint256 public constant RATE_ONE = 1e18;

    ZZEC public immutable zZEC;
    ZcashLightClient public immutable lightClient;
    IZcashProofVerifier public immutable verifier;
    uint8 public immutable pool;
    bytes32 public immutable burnDomain;
    bytes32 public immutable burnRecvRoot;
    uint8 public immutable allowedLanes;
    uint32 public immutable confirmations;
    uint32 public immutable startHeight; // the light-client tip at deployment: the burns' min height
    uint32 internal immutable _lcDepth;
    uint256 public immutable mintBond;
    uint256 public immutable challengerBond;
    uint256 public immutable challengerBondGas;
    uint64 public immutable challengeWindow;
    uint64 public immutable respondWindow;
    uint64 public immutable lateRespondWindow;
    uint256 public immutable maxMint;
    /// @notice v0.11.1 item 32 (h): the batch leader, and how long the tag set must sit still
    /// before anyone else may land a batch. A non-leader batch resets the clock too, so it lands
    /// at most once per `leaderSilence`: a griefer can't keep the leader's batches out.
    address public immutable batchLeader;
    uint64 public immutable leaderSilence;
    uint16 public immutable anchorCapBps;
    uint64 public immutable subsidyZat;
    /// @notice v0.11 subsidy schedule: s0 (`subsidyZat`) below this height, halving from it.
    uint32 public immutable nextHalvingHeight;
    uint32 public immutable halvingInterval;
    uint256 public immutable maxDailyMintCap;
    address public immutable governance;
    uint64 public immutable mintCapDelay;
    IEntrySwitch public immutable entrySwitch;
    BurnMint public immutable predecessor;
    /// @notice v0.11: this generation's tally (`BurnMintTally`), created here.
    BurnMintTally public immutable tally;
    uint32 public immutable predecessorEpoch;
    ZZEC public immutable predecessorZZEC;

    mapping(uint256 => Mint) internal _mints;
    uint256 public nextId = 1;
    /// @notice The accepted mint of a payment tag (0 = none). Written at acceptance, never at claim.
    /// v0.11: only Lane P mints and, where Lane P is allowed, batches (`BATCH_TAG | batchId`) write
    /// it; on a Lane Z-only deployment the tag set lives in `tagSlot` alone.
    mapping(bytes32 => uint256) public mintOfTag;

    /// @notice ZEC proven burned: the sum of every accepted burn (queued or minted).
    uint256 public totalBurned;
    /// @notice zZEC minted for accepted burns; `zZEC.totalSupply() == totalMinted + migrated`.
    uint256 public totalMinted;

    /// @notice End of the PoW queue (zat of `capacityAt`).
    uint256 public anchorQueue;
    /// @notice End of the daily queue (zat of `dayCapacity`).
    uint256 public dayQueue;

    /// @notice The daily mint rate (zat per day): starts at `initialDailyMintCap`, only rises.
    uint256 public dailyMintCap;
    uint256 internal _dayAcc; // dayCapacity at `_dayAccAt`
    uint64 internal _dayAccAt;
    uint256 internal _pendingCap;
    uint64 internal _capEta;

    mapping(address => uint256) public ethCredit;
    uint256 public totalEthCredit;
    /// @notice ETH burned by slashes and forfeits. It stays here; nothing can move it.
    uint256 public burnedEth;
    /// @notice What the live challenge of a claim posted.
    mapping(uint256 => uint256) public challengeBondOf;
    /// @notice `keccak256(abi.encode(id, responder, keccak256(proof)))` => the block it was made in.
    mapping(bytes32 => uint256) public responseCommit;
    /// @notice v0.11: a challenger's commitment (`commitChallenge`) => the block it was made in.
    mapping(bytes32 => uint256) public challengeCommit;

    /// @notice v0.11 C-8: keccak256(abi.encode(root, size)) of the deployment's tag set.
    bytes32 public tagSlot;
    uint64 public nextBatchId = 1;
    /// @notice v0.11.1 item 32: when the tag set last moved (a batch landed), or the deployment.
    uint64 public rootMovedAt;
    mapping(uint256 => Batch) internal _batches;

    /// @dev v0.11 item 7: the one snapshot of this generation, one slot.
    struct Snap {
        uint32 epoch; // 0 until the snapshot, then 1
        uint40 snapBlock;
        uint40 snapTime;
        uint64 lastMintId; // the last claim id and batch id at the snapshot
        uint64 lastBatchId;
    }

    Snap internal _snap;
    /// @notice `totalMinted` and `totalQueued()` at the snapshot.
    uint128 public snapTotalMinted;
    uint128 public snapTotalQueued;
    /// @notice zZEC's supply at the snapshot: `snapTotalMinted` plus what had migrated in.
    uint256 public snapSupply;
    /// @notice Accepted burns voided because their anchor lies above the client's `lastGood`.
    uint256 public voidedOnRetire;
    /// @notice zZEC minted here by `migrate` (new units), and the predecessor's zZEC locked here.
    uint256 public migrated;
    uint256 public migratedIn;
    /// @notice v0.11.1 item 95 (b): mints finalized after the snapshot are credited here instead
    /// (zZEC minted then would be unclean and could not migrate); `moveCredit` mints each credit
    /// once in a successor generation. `totalCredited` counts every credit (also in `totalMinted`).
    mapping(address => uint256) public successorCredit;
    uint256 public totalCredited;
    /// @notice Credits a predecessor moved in and this generation minted (at most its `totalCredited`).
    uint256 public creditMinted;

    event BurnAddress(bytes32 indexed burnDomain, uint8 pool, bytes32 burnRecvRoot, uint256 chainId);
    event MintClaimed(
        uint256 indexed id,
        address indexed poster,
        address indexed recipient,
        uint256 amount,
        uint256 nonce,
        uint64 checkpointId,
        uint8 lane,
        bytes32 paymentTag,
        bytes data
    );
    event MintChallenged(uint256 indexed id, address indexed challenger);
    event MintProven(uint256 indexed id, address indexed payee);
    event MintSlashed(uint256 indexed id, address indexed challenger, uint256 burnedEth);
    event MintVoided(uint256 indexed id, uint256 indexed acceptedId, bool bondReturned);
    /// @notice A burn is accepted: the supply dashboard's "proven burned" side.
    event MintQueued(
        uint256 indexed id,
        bytes32 indexed paymentTag,
        uint256 amount,
        uint256 anchorEnd,
        uint256 dayEnd,
        uint256 totalBurned
    );
    /// @notice zZEC minted: the dashboard's supply side.
    event Minted(uint256 indexed id, address indexed recipient, uint256 amount, uint256 totalMinted);
    /// @notice v0.11: a batch accepted. `tags` in item order rebuild the tag set (`size` leaves
    /// under `newRoot`); the items themselves are in the transaction's calldata.
    event MintBatch(
        uint256 indexed batchId,
        address indexed submitter,
        uint256 size,
        bytes32 newRoot,
        uint256 amount,
        uint256 anchorEnd,
        uint256 dayEnd,
        uint256 totalBurned,
        bytes32[] tags
    );
    /// @notice v0.11: every item of a batch minted (zZEC's `Transfer`s name each recipient).
    event BatchMinted(uint256 indexed batchId, uint256 amount, uint256 totalMinted);
    event DailyMintCapQueued(uint256 cap, uint64 eta);
    event DailyMintCapCancelled(uint256 cap);
    event DailyMintCapRaised(uint256 from, uint256 to);
    event Withdrawn(address indexed from, address indexed to, uint256 eth);
    event Snapshot(uint32 epoch, uint256 snapBlock, uint256 totalMinted, uint256 totalQueued, bool onRetire);
    event VoidedOnRetire(uint256 indexed id, bool batch, uint256 amount);
    event Migrated(address indexed account, uint256 oldAmount, uint256 newAmount);
    event CreditMoved(address indexed account, address indexed to, uint256 amount);

    error BadParams();
    error WrongChain();
    error TrustedVerifier();
    error BadBond();
    error LaneNotAllowed();
    error BadRecipient();
    error BadAmount();
    error BadPaymentTag();
    error PaymentTagUsed();
    error DataTooLarge();
    error TooEarly();
    error InvalidProof();
    error BadStatus();
    error WindowClosed();
    error WindowOpen();
    error AnchorCapReached();
    error DailyCapReached();
    error NotGovernance();
    error BadMintCap();
    error AlreadyQueued();
    error NothingQueued();
    error Expired();
    error ZeroAddress();
    error EthTransferFailed();
    /// v0.10 (R2-03): Ethereum mainnet mints by validity proof only (Lane Z).
    error LanePOnMainnet();
    /// v0.11 C-8: the batch was proven on another tag set than the current one.
    error StaleRoot();
    error NotLeader();
    error BadBatch();
    error BadItems();
    error Retired();
    error EntriesPaused();
    error NotSwitch();
    error NoPredecessor();
    error MigrationCap();

    constructor(Params memory p) {
        uint256 id = block.chainid;
        // zZEC is minted only on L1 (B + D): L1, Sepolia, anvil and private chains.
        if (!(KnownChains.isL1(id) || id == 11155111 || KnownChains.isLocal(id)
                    || (!KnownChains.isKnownMainnet(id) && !KnownChains.isPublicTestnet(id)))) revert WrongChain();
        ZcashLightClient lc = p.lightClient;
        if (
            address(p.zZEC) == address(0) || address(lc) == address(0) || address(p.verifier) == address(0)
                || p.zZEC.minter() != address(this) || p.zZEC.decimals() != 8 || address(lc.zZEC()) != address(p.zZEC)
                || address(lc.verifier()) != address(p.verifier) || p.pool != POOL_IRONWOOD || p.burnRecvRoot == 0
                || uint256(p.burnRecvRoot) >= PALLAS_P || p.allowedLanes == 0 || p.allowedLanes & ~SHIELDED_LANES != 0
                || p.confirmations < lc.depth() || p.mintBond == 0 || p.challengerBond == 0
                || p.challengerBondGas > MAX_BOND_GAS || p.challengeWindow == 0 || p.respondWindow == 0
                || p.maxMint == 0 || p.maxMint > type(uint64).max || p.anchorCapBps == 0 || p.anchorCapBps > BPS
                || p.subsidyZat == 0 || p.initialDailyMintCap == 0 || p.initialDailyMintCap > p.maxDailyMintCap
                || p.maxDailyMintCap > type(uint64).max
                || (p.initialDailyMintCap < p.maxDailyMintCap
                    && (p.governance == address(0) || p.mintCapDelay < MIN_MINT_CAP_DELAY))
        ) revert BadParams();
        // v0.11: κ is the chain's mint slice (only the L1 rows have one; local and private chains take
        // up to the total), and the schedule holds every height the queue reads (see the escrow).
        PowBudget.requireMint(id, p.anchorCapBps);
        if (
            p.subsidyZat < 2 ** (ZcashSubsidy.MAX_HALVINGS + 1) || p.halvingInterval < lc.depth()
                || lc.maxHeight() > uint256(p.nextHalvingHeight) + ZcashSubsidy.MAX_HALVINGS * p.halvingInterval
        ) revert BadParams();
        // v0.11 C-3: the guest proves inclusion at a final checkpoint, not the burn's height, so a
        // Lane Z-only mint can promise only the burial a final checkpoint has: its depth.
        if (p.allowedLanes == 1 << LANE_Z && p.confirmations != lc.depth()) revert BadParams();
        // v0.11 item 7: a successor names a predecessor that took its snapshot, in that epoch.
        if (address(p.predecessor) != address(0)) {
            if (
                p.predecessorEpoch == 0 || p.predecessor.epoch() != p.predecessorEpoch || p.predecessor.snapBlock() == 0
                    || address(p.predecessor.zZEC()) == address(p.zZEC)
            ) revert BadParams();
        } else if (p.predecessorEpoch != 0) {
            revert BadParams();
        }
        entrySwitch = p.entrySwitch;
        tally = new BurnMintTally(this, lc);
        predecessor = p.predecessor;
        predecessorEpoch = p.predecessorEpoch;
        predecessorZZEC = address(p.predecessor) == address(0) ? ZZEC(address(0)) : p.predecessor.zZEC();
        if (KnownChains.isL1(id)) {
            // v0.10 (R2-03): no optimistic (Lane P) mints on Ethereum mainnet; testnets, local and
            // private chains keep it.
            if (p.allowedLanes & (1 << LANE_P) != 0) revert LanePOnMainnet();
            // D-1 / M-4: the light client bounds the work a checkpoint may claim per block.
            if (lc.maxBlockWork() == 0) revert BadParams();
            // The pre-beta attester verifier can't be deployed on a mainnet; refuse anything that
            // answers its ABI anyway.
            (bool ok, bytes memory r) = address(p.verifier).staticcall(abi.encodeWithSignature("expiresAt()"));
            if (ok && r.length == 32) revert TrustedVerifier();
        }
        zZEC = p.zZEC;
        lightClient = lc;
        verifier = p.verifier;
        pool = p.pool;
        burnDomain = keccak256(abi.encode("p00rtal-burn-v1", id, address(this), p.pool));
        burnRecvRoot = p.burnRecvRoot;
        allowedLanes = p.allowedLanes;
        confirmations = p.confirmations;
        startHeight = lc.tipHeight();
        _lcDepth = lc.depth();
        mintBond = p.mintBond;
        challengerBond = p.challengerBond;
        challengerBondGas = p.challengerBondGas;
        challengeWindow = p.challengeWindow;
        respondWindow = p.respondWindow;
        lateRespondWindow = p.lateRespondWindow;
        maxMint = p.maxMint;
        anchorCapBps = p.anchorCapBps;
        subsidyZat = p.subsidyZat;
        nextHalvingHeight = p.nextHalvingHeight;
        halvingInterval = p.halvingInterval;
        maxDailyMintCap = p.maxDailyMintCap;
        governance = p.governance;
        mintCapDelay = p.mintCapDelay;
        dailyMintCap = p.initialDailyMintCap;
        _dayAcc = p.initialDailyMintCap; // the bucket starts full: one day's cap
        _dayAccAt = uint64(block.timestamp);
        tagSlot = keccak256(abi.encode(C8_EMPTY_ROOT, uint256(1))); // the sentinel alone
        if ((p.batchLeader == address(0)) != (p.leaderSilence == 0) || p.leaderSilence > 7 days) revert BadParams();
        batchLeader = p.batchLeader;
        leaderSilence = p.leaderSilence;
        rootMovedAt = uint64(block.timestamp);
        emit BurnAddress(burnDomain, p.pool, p.burnRecvRoot, id);
    }

    // ------------------------------------------------------------------ claims

    /// @notice Claim the mint of a burn: a note of exactly `amount` zatoshi paid to the burn
    /// address, mined at least `confirmations` below the final checkpoint `checkpointId`, whose
    /// memo carries `mintBinding(recipient, amount, nonce)`. `paymentTag` is the note's one-time
    /// tag, `data` the Lane P proof for watchers. Anyone may post it, with `mintBond`; the zZEC
    /// always goes to `recipient`. v0.11: Lane P only (`lane` 1); Lane Z mints go through
    /// `claimMints`, the one path into the tag set (C-8).
    function claimMint(
        uint64 checkpointId,
        uint8 lane,
        address recipient,
        uint256 amount,
        uint256 nonce,
        bytes32 paymentTag,
        bytes calldata data
    ) external payable nonReentrant returns (uint256 id) {
        if (_entryGate() && !lightClient.isAnchorUsable(checkpointId)) revert Retired();
        if (msg.value != mintBond) revert BadBond();
        if (lane != LANE_P || (allowedLanes >> LANE_P) & 1 == 0) revert LaneNotAllowed();
        if (recipient == address(0) || recipient == address(this) || recipient == address(zZEC)) revert BadRecipient();
        if (amount == 0 || amount > maxMint) revert BadAmount();
        // Shielded tags are Poseidon(TAG_DOMAIN, psi, cmx): one canonical encoding per note.
        if (paymentTag == bytes32(0) || uint256(paymentTag) >= PALLAS_P) revert BadPaymentTag();
        if (mintOfTag[paymentTag] != 0) revert PaymentTagUsed();
        if (data.length > MAX_CLAIM_DATA) revert DataTooLarge();

        id = nextId++;
        Mint storage m = _mints[id];
        m.poster = msg.sender;
        m.postedAt = uint64(block.timestamp);
        m.lane = lane;
        m.recipient = recipient;
        m.checkpointId = checkpointId;
        m.amount = amount;
        m.nonce = nonce;
        m.paymentTag = paymentTag;
        m.dataHash = keccak256(data);
        IZcashProofVerifier.PaymentStatement memory s = _statement(m, id); // NotFinal unless final
        if (s.maxHeight < s.minHeight) revert TooEarly(); // the anchor can't hold a confirmed burn yet
        m.status = Status.Pending;
        emit MintClaimed(id, msg.sender, recipient, amount, nonce, checkpointId, lane, paymentTag, data);
    }

    /// @notice v0.11 C-2 + C-8, the lean batch mint: `items` (1..MAX_BATCH Lane Z burns) under one
    /// validity proof that also inserts their tags, in item order, into the tag set: from
    /// (`oldRoot`, `oldSize`), which must be the current set, to `newRoot`. Accepted burns take
    /// their places in both queues as `finalizeMint` would; if every place is covered now the batch
    /// mints in this call (`minted`), else anyone may `finalizeBatch` it later. Anyone may submit
    /// (the prover or the minter, for the mint fee); no bond, as the proof settles the claim.
    function claimMints(
        MintItem[] calldata items,
        uint64 oldSize,
        bytes32 oldRoot,
        bytes32 newRoot,
        bytes calldata proof
    ) external nonReentrant returns (uint256 batchId, bool minted) {
        // Cheap checks first (evm-audit-dos): a batch on a stale root costs its sender little.
        if (keccak256(abi.encode(oldRoot, oldSize)) != tagSlot) revert StaleRoot();
        // v0.11.1 item 32 (h): no leader means `leaderSilence == 0`, so this never binds.
        if (msg.sender != batchLeader && block.timestamp < uint256(rootMovedAt) + leaderSilence) revert NotLeader();
        // v0.11.1 item 111: a batch can mint in this call, so it takes the mints' gate. The call
        // that takes the lazy snapshot lands nothing (the tag set did not move: the same proof
        // lands later), and no batch lands in the snapshot's own block.
        (bool go, bool ret) = _finalizeGate(); // after a retirement `_anchor` takes usable anchors only
        if (!go) return (0, false);
        uint256 n = items.length;
        if (n == 0 || n > MAX_BATCH || (allowedLanes >> LANE_Z) & 1 == 0) revert BadBatch();
        batchId = nextBatchId++;
        IZcashProofVerifier.PaymentStatement[] memory s = new IZcashProofVerifier.PaymentStatement[](n);
        bytes32[] memory tags = new bytes32[](n);
        (uint256 aEnd, uint256 dEnd, uint256 sum) = _batchItems(items, s, tags, batchId);
        if (!verifier.verifyPayments(s, IZcashProofVerifier.C8Values(oldRoot, oldSize, newRoot), proof)) {
            revert InvalidProof();
        }
        uint256 size = uint256(oldSize) + n;
        tagSlot = keccak256(abi.encode(newRoot, size));
        rootMovedAt = uint64(block.timestamp);
        anchorQueue = aEnd;
        dayQueue = dEnd;
        uint256 burned = totalBurned + sum;
        totalBurned = burned;
        minted = aEnd <= _anchorCapacity() && dEnd <= dayCapacity();
        _batches[batchId] = Batch({
            itemsHash: keccak256(abi.encode(items)),
            anchorEnd: SafeCast.toUint112(aEnd),
            dayEnd: SafeCast.toUint96(dEnd),
            mintedBlock: minted ? SafeCast.toUint40(block.number) : 0,
            status: minted ? BatchStatus.Minted : BatchStatus.Queued
        });
        emit MintBatch(batchId, msg.sender, size, newRoot, sum, aEnd, dEnd, burned, tags);
        if (minted) _mintBatch(batchId, items, ret);
    }

    /// @notice Mint a queued batch once both queues cover its last item. Permissionless: the
    /// caller passes the batch's items back (checked against the stored hash).
    /// v0.11: after retirement, items anchored above `lastGood` are voided and the rest mint.
    function finalizeBatch(uint256 batchId, MintItem[] calldata items) external nonReentrant {
        (bool go, bool ret) = _finalizeGate();
        if (!go) return;
        Batch storage b = _batches[batchId];
        if (b.status != BatchStatus.Queued) revert BadStatus();
        if (keccak256(abi.encode(items)) != b.itemsHash) revert BadItems();
        if (b.anchorEnd > _anchorCapacity()) revert AnchorCapReached();
        if (b.dayEnd > dayCapacity()) revert DailyCapReached();
        b.status = BatchStatus.Minted;
        b.mintedBlock = SafeCast.toUint40(block.number);
        _mintBatch(batchId, items, ret);
    }

    /// @dev The per-item checks, statements and queue places of a batch (written by the caller
    /// after the proof). One checkpoint read per run of items on the same checkpoint.
    function _batchItems(
        MintItem[] calldata items,
        IZcashProofVerifier.PaymentStatement[] memory s,
        bytes32[] memory tags,
        uint256 batchId
    ) internal returns (uint256 aq, uint256 dq, uint256 sum) {
        aq = anchorQueue;
        dq = dayQueue;
        uint256 dFloor = dayCapacity(); // the daily queue's bucket, one day deep
        dFloor = dFloor > dailyMintCap ? dFloor - dailyMintCap : 0;
        bool laneP = (allowedLanes >> LANE_P) & 1 != 0;
        Anchor memory a;
        for (uint256 i; i < items.length; ++i) {
            MintItem calldata it = items[i];
            bytes32 tag = it.paymentTag;
            uint256 amount = it.amount;
            address r = it.recipient;
            if (tag == bytes32(0) || uint256(tag) >= PALLAS_P) revert BadPaymentTag();
            if (amount == 0 || amount > maxMint) revert BadAmount();
            if (r == address(0) || r == address(this) || r == address(zZEC)) revert BadRecipient();
            if (i == 0 || it.checkpointId != a.id) a = _anchor(it.checkpointId);
            if (it.ironwoodRoot != a.root || it.leafIndex != BURN_LEAF) revert BadItems();
            if (laneP) {
                // Test chains: one tag set across both paths (C-8 §3, the second mint path).
                if (mintOfTag[tag] != 0) revert PaymentTagUsed();
                mintOfTag[tag] = BATCH_TAG | batchId;
            }
            s[i] = IZcashProofVerifier.PaymentStatement({
                orderId: burnDomain,
                fillId: 0, // no claim id: a proof can be made before the batch exists
                recvRoot: burnRecvRoot,
                leafIndex: BURN_LEAF,
                amount: amount,
                minHeight: startHeight,
                maxHeight: a.height - confirmations,
                claimant: r,
                beneficiary: r,
                fillBinding: mintBinding(r, amount, it.nonce),
                paymentTag: tag,
                anchorHeight: a.height,
                anchorBlockHash: a.blockHash,
                ironwoodRoot: a.root,
                lane: LANE_Z,
                dataHash: bytes32(0)
            });
            tags[i] = tag;
            aq = (a.parentCap > aq ? a.parentCap : aq) + amount;
            dq = (dFloor > dq ? dFloor : dq) + amount;
            sum += amount;
        }
    }

    struct Anchor {
        uint64 id;
        uint32 height;
        bytes32 blockHash;
        bytes32 root;
        uint256 parentCap; // capacityAt(the anchor's parent): the PoW queue's floor
    }

    /// @dev A final checkpoint as a batch item's anchor (NotFinal unless final).
    function _anchor(uint64 id) internal view returns (Anchor memory a) {
        if (lightClient.retired() && !lightClient.isAnchorUsable(id)) revert Retired();
        (uint32 h, bytes32 bh, bytes32 root) = lightClient.finalCheckpoint(id);
        if (uint256(h) < uint256(startHeight) + confirmations) revert TooEarly();
        a = Anchor(id, h, bh, root, capacityAt(uint256(h) - lightClient.anchorBlocks(id)));
    }

    /// @dev Effects first (`totalMinted`, `voidedOnRetire`), then the token's mints; the token is
    /// immutable. `ret`: the client is retired, so items on anchors above `lastGood` are voided.
    function _mintBatch(uint256 batchId, MintItem[] calldata items, bool ret) internal {
        uint256 n = items.length;
        bool[] memory voided = new bool[](n);
        (uint256 sum, uint256 lost, uint64 last, bool ok) = (0, 0, 0, true);
        for (uint256 i; i < n; ++i) {
            if (ret && (i == 0 || items[i].checkpointId != last)) {
                last = items[i].checkpointId;
                ok = lightClient.isAnchorUsable(last);
            }
            if (ok) sum += items[i].amount;
            else (voided[i], lost) = (true, lost + items[i].amount);
        }
        uint256 t = totalMinted + sum;
        totalMinted = t;
        if (lost > 0) {
            voidedOnRetire += lost;
            emit VoidedOnRetire(batchId, true, lost);
        }
        emit BatchMinted(batchId, sum, t);
        for (uint256 i; i < n; ++i) {
            if (!voided[i]) _pay(items[i].recipient, items[i].amount, ret);
        }
    }

    /// @notice Commit to a challenge before revealing it (v0.11): `c` is
    /// `keccak256(abi.encode(SCOPE_MINT, id, challenger, salt))`. Kept from its first block.
    function commitChallenge(bytes32 c) external {
        if (challengeCommit[c] == 0) challengeCommit[c] = block.number;
    }

    /// @notice Any watcher may challenge a pending claim within its window, with at least
    /// `challengeBond()` (the whole value is the bond). The v0.11 seat rule: committed if
    /// `commitChallenge` saw its commitment in an earlier block. An uncommitted challenge is
    /// accepted (it earns nothing on a slash), and a committed caller may take its seat within
    /// stage 1: the old bond is credited back and `challengedAt` stays. A committed seat is final.
    function challengeMint(uint256 id, bytes32 salt) external payable {
        Mint storage m = _mints[id];
        uint256 at = challengeCommit[keccak256(abi.encode(SCOPE_MINT, id, msg.sender, salt))];
        bool committed = at != 0 && at < block.number;
        Status s = m.status;
        if (s == Status.Pending) {
            if (block.timestamp >= m.postedAt + challengeWindow) revert WindowClosed();
        } else if (s != Status.Challenged || m.challengerCommitted || !committed) {
            revert BadStatus();
        } else if (block.timestamp > m.challengedAt + respondWindow) {
            revert WindowClosed();
        }
        if (msg.value < challengeBond()) revert BadBond();
        if (s == Status.Pending) {
            m.status = Status.Challenged;
            m.challengedAt = uint64(block.timestamp);
        } else {
            _creditEth(m.challenger, challengeBondOf[id]); // the takeover: the old bond back
        }
        m.challenger = msg.sender;
        m.challengerCommitted = committed;
        challengeBondOf[id] = msg.value;
        emit MintChallenged(id, msg.sender);
    }

    /// @notice Commit to an answer before giving it (audit L-6): `c = keccak256(abi.encode(id,
    /// responder, keccak256(proof)))`. Only an answer committed in an earlier block earns the bond.
    function commitResponse(bytes32 c) external {
        if (responseCommit[c] == 0) responseCommit[c] = block.number;
    }

    /// @notice Anyone may answer a challenge with a validity proof, in either stage (C-1). The
    /// burn address's viewing key is public, so any prover can open the note and its memo.
    function respondMint(uint256 id, bytes calldata proof) external {
        Mint storage m = _mints[id];
        if (m.status != Status.Challenged) revert BadStatus();
        if (block.timestamp > m.challengedAt + respondWindow + lateRespondWindow) revert WindowClosed();
        if (!verifier.verifyPayment(_statement(m, id), proof)) revert InvalidProof();
        m.status = Status.Proven;
        uint256 chBond = challengeBondOf[id];
        delete challengeBondOf[id];
        address payee = msg.sender;
        uint256 at = responseCommit[keccak256(abi.encode(id, msg.sender, keccak256(proof)))];
        if (at == 0 || at >= block.number) payee = m.poster; // a copied proof earns its copier nothing
        _creditEth(payee, chBond);
        emit MintProven(id, payee);
    }

    /// @notice No proof in either stage: half the poster's bond to a committed challenger (plus
    /// its own bond back), half burned; an uncommitted challenger (v0.11) gets its own bond back
    /// and the whole poster's bond is burned. The claim is dead; its tag stays free for an honest
    /// claim.
    function slashMint(uint256 id) external {
        Mint storage m = _mints[id];
        if (m.status != Status.Challenged) revert BadStatus();
        if (block.timestamp <= m.challengedAt + respondWindow + lateRespondWindow) revert WindowOpen();
        m.status = Status.Slashed;
        uint256 toChallenger = m.challengerCommitted ? (mintBond * SLASH_TO_CHALLENGER_BPS) / BPS : 0;
        uint256 burned = mintBond - toChallenger;
        uint256 chBond = challengeBondOf[id];
        delete challengeBondOf[id];
        _creditEth(m.challenger, toChallenger + chBond);
        burnedEth += burned;
        emit MintSlashed(id, m.challenger, burned);
    }

    /// @notice Accept a proven claim, or a pending one past its window, and mint it once both
    /// queues have room. Anyone may call, as often as needed. Acceptance records the payment tag
    /// (a claim whose tag was already accepted is voided: its bond comes back if it was proven or
    /// is an exact copy of the accepted claim, and is burned otherwise), takes the claim's queue
    /// places and returns its bond. A queued mint waits (`AnchorCapReached`, `DailyCapReached`),
    /// never expires. Returns whether this call minted.
    /// v0.11: paused under MINT or ZCASH; after retirement a claim or queued mint anchored above
    /// `lastGood` is voided instead (a claim's bond comes back).
    function finalizeMint(uint256 id) external nonReentrant returns (bool minted) {
        (bool go, bool ret) = _finalizeGate();
        if (!go) return false;
        Mint storage m = _mints[id];
        Status st = m.status;
        bool ready = st == Status.Proven || (st == Status.Pending && block.timestamp >= m.postedAt + challengeWindow);
        if (ret && (ready || st == Status.Queued) && !lightClient.isAnchorUsable(m.checkpointId)) {
            m.status = Status.Voided;
            if (st == Status.Queued) voidedOnRetire += m.amount;
            else _creditEth(m.poster, mintBond);
            emit VoidedOnRetire(id, false, m.amount);
            return false;
        }
        if (ready) {
            if (!_accept(m, id, st == Status.Proven)) return false;
            if (m.anchorEnd > _anchorCapacity() || m.dayEnd > dayCapacity()) return false;
        } else if (st == Status.Queued) {
            if (m.anchorEnd > _anchorCapacity()) revert AnchorCapReached();
            if (m.dayEnd > dayCapacity()) revert DailyCapReached();
        } else {
            revert BadStatus();
        }
        m.status = Status.Minted;
        m.mintedBlock = SafeCast.toUint32(block.number);
        uint256 amount = m.amount;
        uint256 t = totalMinted + amount;
        totalMinted = t;
        emit Minted(id, m.recipient, amount, t);
        _pay(m.recipient, amount, ret);
        return true;
    }

    /// @dev Records the tag and the queue places; false if the claim was voided instead.
    function _accept(Mint storage m, uint256 id, bool proven) internal returns (bool) {
        bytes32 tag = m.paymentTag;
        uint256 other = mintOfTag[tag];
        if (other != 0) {
            // v0.11: a tag a batch minted (`BATCH_TAG`) has no claim record to compare with, so
            // only a proven claim gets its bond back then.
            bool back = proven;
            if (other < BATCH_TAG) {
                Mint storage o = _mints[other];
                back = back || (o.recipient == m.recipient && o.amount == m.amount && o.nonce == m.nonce);
            }
            m.status = Status.Voided;
            if (back) _creditEth(m.poster, mintBond);
            else burnedEth += mintBond;
            emit MintVoided(id, other, back);
            return false;
        }
        mintOfTag[tag] = id;
        uint256 amount = m.amount;
        // PoW queue: from the capacity behind the anchor's parent (as the escrow's anchor cap).
        uint64 cp = m.checkpointId;
        (uint32 h,,) = lightClient.finalCheckpoint(cp);
        uint256 start = capacityAt(uint256(h) - lightClient.anchorBlocks(cp));
        if (start < anchorQueue) start = anchorQueue;
        uint256 aEnd = start + amount;
        anchorQueue = aEnd;
        // Daily queue: a bucket one day deep.
        uint256 cap = dailyMintCap;
        uint256 d = dayCapacity();
        start = d > cap ? d - cap : 0;
        if (start < dayQueue) start = dayQueue;
        uint256 dEnd = start + amount;
        dayQueue = dEnd;
        // Both < 2^128: capacityAt(2^32) < 2^110, and dayCapacity grows < 2^64 zat a day.
        // forge-lint: disable-next-line(unsafe-typecast)
        m.anchorEnd = uint128(aEnd);
        // forge-lint: disable-next-line(unsafe-typecast)
        m.dayEnd = uint128(dEnd);
        m.status = Status.Queued;
        uint256 burned = totalBurned + amount;
        totalBurned = burned;
        _creditEth(m.poster, mintBond);
        emit MintQueued(id, tag, amount, aEnd, dEnd, burned);
        return true;
    }

    // ------------------------------------------------------------------ daily cap (governance)

    /// @notice Governance queues a raise of `dailyMintCap` to `cap`: above the current one, at
    /// most `MAX_MINT_CAP_STEP` times it, at most `maxDailyMintCap`. It runs after `mintCapDelay`.
    function queueDailyMintCap(uint256 cap) external {
        if (msg.sender != governance) revert NotGovernance();
        if (_capEta != 0) revert AlreadyQueued();
        _checkCap(cap);
        uint64 eta = uint64(block.timestamp) + mintCapDelay;
        _pendingCap = cap;
        _capEta = eta;
        emit DailyMintCapQueued(cap, eta);
    }

    function cancelDailyMintCap() external {
        if (msg.sender != governance) revert NotGovernance();
        if (_capEta == 0) revert NothingQueued();
        emit DailyMintCapCancelled(_pendingCap);
        _pendingCap = 0;
        _capEta = 0;
    }

    /// @notice Anyone may run a queued raise once its delay has passed, within `MINT_CAP_GRACE`.
    function executeDailyMintCap() external {
        uint64 eta = _capEta;
        if (eta == 0) revert NothingQueued();
        if (block.timestamp < eta) revert TooEarly();
        if (block.timestamp > uint256(eta) + MINT_CAP_GRACE) revert Expired();
        uint256 cap = _pendingCap;
        _checkCap(cap);
        _dayAcc = dayCapacity(); // the capacity accrued at the old rate is kept
        _dayAccAt = uint64(block.timestamp);
        emit DailyMintCapRaised(dailyMintCap, cap);
        dailyMintCap = cap;
        _pendingCap = 0;
        _capEta = 0;
    }

    function _checkCap(uint256 cap) internal view {
        uint256 cur = dailyMintCap;
        if (cap <= cur || cap > maxDailyMintCap || cap > cur * MAX_MINT_CAP_STEP) revert BadMintCap();
    }


    // ------------------------------------------------------------------ v0.11: snapshot, retirement, migration

    /// @dev Claims: refused while the switch pauses MINT or ZCASH. `ret`: the client is retired, so
    /// the caller takes only usable anchors (item 95 (b): a successor's, or one at or below `lastGood`).
    function _entryGate() internal view returns (bool ret) {
        ret = lightClient.retired();
        if (address(entrySwitch) != address(0) && !entrySwitch.isOpen(SWITCH_MASK)) revert EntriesPaused();
    }

    /// @dev Mint, or after the snapshot (or a retirement) credit for a successor generation.
    function _pay(address to, uint256 amount, bool ret) internal {
        if (ret || _snap.epoch != 0) {
            successorCredit[to] += amount;
            totalCredited += amount;
        } else {
            zZEC.mint(to, amount);
        }
    }

    /// @notice Move the caller's whole credit to `to`, a successor generation, which mints it once
    /// (`creditIn`). The caller picks `to`, as with `migrate`: a wrong one only loses their credit.
    function moveCredit(BurnMint to) external nonReentrant {
        uint256 c = successorCredit[msg.sender];
        if (c == 0) revert BadAmount();
        successorCredit[msg.sender] = 0;
        emit CreditMoved(msg.sender, address(to), c);
        to.creditIn(msg.sender, c);
    }

    /// @notice The predecessor's `moveCredit`: mint `c` zZEC to `account`, once per credit.
    function creditIn(address account, uint256 c) external {
        if (msg.sender != address(predecessor)) revert NoPredecessor(); // never 0: no predecessor refuses all
        creditMinted += c;
        zZEC.mint(account, c);
    }

    /// @dev Mints: `go` false if this call took the lazy snapshot (it then does nothing more);
    /// refused in the snapshot's own block (so `mintedBlock <= snapBlock` means "before it") and
    /// while the switch pauses MINT or ZCASH. `ret`: the client is retired.
    function _finalizeGate() internal returns (bool go, bool ret) {
        ret = lightClient.retired();
        Snap memory sn = _snap;
        if (sn.epoch == 0) {
            if (ret) {
                _takeSnapshot(true);
                return (false, true);
            }
        } else if (sn.snapBlock == block.number) {
            revert TooEarly();
        }
        if (address(entrySwitch) != address(0) && !entrySwitch.isOpen(SWITCH_MASK)) revert EntriesPaused();
        go = true;
    }

    function _takeSnapshot(bool onRetire) internal {
        uint256 tm = totalMinted;
        uint256 tq = totalQueued();
        _snap = Snap({
            epoch: 1,
            snapBlock: SafeCast.toUint40(block.number),
            snapTime: SafeCast.toUint40(block.timestamp),
            lastMintId: SafeCast.toUint64(nextId - 1),
            lastBatchId: SafeCast.toUint64(nextBatchId - 1)
        });
        snapTotalMinted = SafeCast.toUint128(tm);
        snapTotalQueued = SafeCast.toUint128(tq);
        snapSupply = tm + migrated;
        emit Snapshot(1, block.number, tm, tq, onRetire);
        zZEC.snapshot();
    }

    /// @notice The switch's MINT trigger takes the snapshot in its transaction (once per
    /// generation; a later trigger only pauses).
    function onSwitchTrigger() external {
        if (msg.sender != address(entrySwitch) || address(entrySwitch) == address(0)) revert NotSwitch();
        if (_snap.epoch == 0) _takeSnapshot(false);
    }

    /// @notice Take the snapshot once the client has retired, if no call has yet. Permissionless.
    function snapshotOnRetire() external {
        if (_snap.epoch != 0 || !lightClient.retired()) revert BadStatus();
        _takeSnapshot(true);
    }

    /// @notice Migrate `x` clean zZEC of the predecessor into this generation: they are locked
    /// here for good, and `x × honestRate / 1e18` new zZEC are minted to the caller. Needs the
    /// predecessor's zZEC approved. The total stays within the predecessor's honest supply.
    function migrate(uint256 x) external nonReentrant returns (uint256 out) {
        BurnMint p = predecessor;
        if (address(p) == address(0)) revert NoPredecessor();
        ZZEC old = predecessorZZEC;
        if (x == 0 || x > old.cleanBalanceOf(msg.sender) || old.epoch() != predecessorEpoch) revert BadAmount();
        uint256 rate = p.tally().honestRate();
        out = (x * rate) / RATE_ONE;
        uint256 m = migrated + out;
        if (m > (p.snapSupply() * rate) / RATE_ONE) revert MigrationCap();
        migrated = m;
        migratedIn += x;
        emit Migrated(msg.sender, x, out);
        if (!old.transferFrom(msg.sender, address(this), x)) revert BadAmount();
        if (out > 0) zZEC.mint(msg.sender, out);
    }

    function epoch() external view returns (uint32) {
        return _snap.epoch;
    }

    function snapBlock() external view returns (uint256) {
        return _snap.snapBlock;
    }

    function snapshotInfo() external view returns (Snap memory) {
        return _snap;
    }

    // ------------------------------------------------------------------ ETH

    function withdrawEth(address payable to) external nonReentrant {
        if (to == address(0) || to == address(this)) revert ZeroAddress();
        uint256 e = ethCredit[msg.sender];
        ethCredit[msg.sender] = 0;
        totalEthCredit -= e;
        emit Withdrawn(msg.sender, to, e);
        if (e > 0) {
            (bool ok,) = to.call{value: e}("");
            if (!ok) revert EthTransferFailed();
        }
    }

    function _creditEth(address to, uint256 amount) internal {
        ethCredit[to] += amount;
        totalEthCredit += amount;
    }

    // ------------------------------------------------------------------ views

    /// @notice What the burn's memo must carry for this mint (the memo rule's binding).
    function mintBinding(address recipient, uint256 amount, uint256 nonce) public view returns (bytes32) {
        return keccak256(abi.encode("p00rtal-mint", block.chainid, address(this), recipient, amount, nonce));
    }

    /// @notice The statement claim `id` asserts (the same Lane P statement as a fill's, with the
    /// burn address as receiver and the mint binding as `fillBinding`).
    function mintStatement(uint256 id) external view returns (IZcashProofVerifier.PaymentStatement memory) {
        Mint storage m = _mints[id];
        if (m.status == Status.None) revert BadStatus();
        return _statement(m, id);
    }

    function _statement(Mint storage m, uint256 id)
        internal
        view
        returns (IZcashProofVerifier.PaymentStatement memory s)
    {
        (uint32 h, bytes32 blockHash, bytes32 root) = lightClient.finalCheckpoint(m.checkpointId);
        uint8 lane = m.lane;
        s = IZcashProofVerifier.PaymentStatement({
            orderId: burnDomain,
            fillId: id,
            recvRoot: burnRecvRoot,
            leafIndex: BURN_LEAF,
            amount: m.amount,
            minHeight: startHeight,
            maxHeight: h > confirmations ? h - confirmations : 0,
            claimant: m.recipient,
            beneficiary: m.recipient,
            fillBinding: mintBinding(m.recipient, m.amount, m.nonce),
            paymentTag: m.paymentTag,
            anchorHeight: h,
            anchorBlockHash: blockHash,
            ironwoodRoot: root,
            lane: lane,
            dataHash: m.dataHash // v0.11: single claims are Lane P
        });
    }

    /// @notice Accepted burns waiting for capacity (v0.11: less those voided on retirement).
    function totalQueued() public view returns (uint256) {
        return totalBurned - totalMinted - voidedOnRetire;
    }

    function getMint(uint256 id) external view returns (Mint memory) {
        return _mints[id];
    }

    function getBatch(uint256 batchId) external view returns (Batch memory) {
        return _batches[batchId];
    }

    function challengeBond() public view returns (uint256 b) {
        b = challengerBondGas * block.basefee;
        if (b < challengerBond) b = challengerBond;
    }

    /// @notice The PoW scale, as the escrow's: κ × S(`height`) (zat), S the cumulative subsidy of the v0.11
    /// schedule (`ZcashSubsidy`).
    function capacityAt(uint256 height) public view returns (uint256) {
        return ZcashSubsidy.capacity(height, anchorCapBps, subsidyZat, nextHalvingHeight, halvingInterval);
    }

    function _anchorCapacity() internal view returns (uint256) {
        return capacityAt(lightClient.capHeight() + _lcDepth); // v0.11.1 item 53 (d)
    }

    /// @notice The daily queue's clock capacity now: one day's cap at deployment plus
    /// `dailyMintCap` per day since (each rate for its own time).
    function dayCapacity() public view returns (uint256) {
        return _dayAcc + ((block.timestamp - _dayAccAt) * dailyMintCap) / 1 days;
    }

    /// @notice Whether a queued mint has room in each queue now.
    function mintReady(uint256 id) external view returns (bool anchorOk, bool dayOk) {
        Mint storage m = _mints[id];
        return (m.anchorEnd <= _anchorCapacity(), m.dayEnd <= dayCapacity());
    }

    /// @notice A queued `dailyMintCap` raise (`eta` 0: none).
    function pendingDailyMintCap() external view returns (uint256 cap, uint64 eta) {
        return (_pendingCap, _capEta);
    }
}
