// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {IZcashProofVerifier} from "./interfaces/IZcashProofVerifier.sol";
import {ZcashLightClient} from "./ZcashLightClient.sol";
import {IWorkRewards} from "./interfaces/IWorkRewards.sol";
import {IEntrySwitch} from "./interfaces/IEntrySwitch.sol";
import {ZcashSubsidy} from "./lib/ZcashSubsidy.sol";

/// @dev The core's getter, read by the extension through its own address (the core's).
interface ICapStart {
    function capStart() external view returns (uint256);
}

/// @dev The escrow's view of `RelayerRotation` (§2.17 (a)): the step holders of an `executor = 0`
/// intent before its `openAfter`, and the misses after.
interface IRotationHook {
    function checkAndRecord(bytes32 digest, uint256 openAfter, address executor, uint256 fee, uint256 maxFee)
        external;
}

/// @title P00rtalEscrowBase: the escrow's types, parameters, storage and shared logic.
/// @notice The escrow is two contracts with one storage and one address (v0.07 split, EIP-170):
/// - `P00rtalEscrow`, the core: offers, fills, claims, disputes, settlement, withdrawals. It
///   holds every token and every bond;
/// - `P00rtalEscrowExt`, the extension: `front`, the gasless intents (open, reserve, withdraw,
///   and the beneficiary's fallback claim), nonces and some views. It is deployed first, with
///   the same parameters (the core checks `paramsHash`), and the core forwards every selector it
///   doesn't know to it with `delegatecall`, so the extension runs on the core's storage, balance
///   and address (`address(this)`, the EIP-712 domain and `msg.sender` are the core's). Its
///   address is immutable (`extension`), there is no upgrade path, and called directly it
///   refuses every state change (`NotDelegated`).
/// Both inherit this contract, so the storage layout is one declaration, and every internal
/// function either needs is compiled into whichever uses it. See `P00rtalEscrow` for the
/// protocol itself.
abstract contract P00rtalEscrowBase is EIP712, ReentrancyGuard {
    using SafeERC20 for IERC20;

    // ------------------------------------------------------------------ types

    /// @dev `direction`: 0 = the locker wants ZEC (it pays any premium), 1 = the locker is an LP
    /// selling zZEC (the filler side pays any premium). Without a premium it is a UI tag only.
    struct Order {
        uint8 direction;
        address locker;
        address taker; // 0 = anyone may fill
        uint256 amount; // zZEC offered (zatoshi units, 8 decimals)
        uint256 minFill;
        bytes32 recvRoot; // Merkle root of the locker's one-time per-fill Zcash receivers
        uint64 expiry; // EVM time: no new reservations after this
        uint256 nonce;
        address agent; // v0.11 receiver release (§2.3.5): marks a leaf sent; 0 = none
    }

    struct OrderState {
        address locker;
        address taker;
        uint64 expiry;
        bool cancelled;
        uint16 nextLeaf; // next receiver leaf to assign; leaves are never reused
        uint8 direction; // v0.11: 0 = the locker pays a premium; the reserve bound's sense
        address agent; // v0.11 §2.3.5
        uint64 minFill; // v0.11: < 2^64, packed with `agent`
        uint256 available; // unreserved zZEC
        bytes32 recvRoot;
    }

    enum FillStatus {
        None,
        Reserved, // waiting for the claim (or an active claim pending)
        Settled,
        Released // expired or slashed: zZEC back to the offer / locker
    }

    enum ClaimStatus {
        None,
        Pending,
        Challenged,
        Proven
    }

    /// @dev Field order packs 8 slots (as in v0.03): reserve writes slots 0-3, a claim one
    /// fresh slot (status, lane, anchor, time) plus tag and data hash, a challenge the rest.
    struct Fill {
        bytes32 orderId;
        uint256 amount;
        address filler; // posts the bond, claims, gets the bond back (the sponsor for reserveFor)
        uint32 reserveTip;
        uint32 hPay;
        uint32 hProof;
        address beneficiary; // receives the zZEC (= filler for reserve)
        uint64 backstop;
        uint16 leafIndex; // the fill's receiver in the order's recvRoot
        FillStatus status;
        // active claim (at most one at a time; a slashed claim releases the fill)
        ClaimStatus claimStatus;
        uint8 lane;
        uint64 checkpointId;
        uint64 postedAt;
        uint64 challengedAt;
        address challenger;
        bool challengerCommitted; // v0.11: committed in an earlier block (paid on a slash)
        bool leafSent; // v0.11 §2.3.5: the order's agent sent the fill's receiver leaf
        bytes32 paymentTag;
        bytes32 dataHash;
    }

    /// @dev An order's premium. Stored only for premium orders (`openWithPremium`, `bps > 0`).
    /// @dev v0.11 §2.3.3: a linear schedule from `startBps` to `endBps` over `[start, start + duration]`,
    /// then held. One slot. `start` is the open block's time.
    struct PremiumTerms {
        uint16 startBps; // <= maxPremiumBps
        uint16 endBps; // <= maxPremiumBps
        uint32 duration; // 0 = fixed (startBps == endBps)
        uint40 start;
        bool lockerPays; // direction 0
    }

    /// @dev What a locker signs and passes: the schedule without its start.
    /// @dev R6 (§2.3.12): the `RelayerRotation` the escrow builds in its constructor.
    struct RotationConfig {
        uint256 step; // STEP, seconds
        uint256 bond; // wei
        uint256 joinDelay; // >= 3 x STEP
        uint256 rampB0Bps; // the cap at a rotation's t0 (10,000 = no ramp)
    }

    struct PremiumSchedule {
        uint16 startBps;
        uint16 endBps;
        uint32 duration;
    }

    /// @dev v0.11 §2.3.4: an intent's integrator fee owed at settlement (reserve and claim intents).
    struct IntegratorFee {
        address to;
        uint88 amount;
    }

    /// @dev Who holds a fill after `front`. `holder` = 0: never fronted (payout to the
    /// beneficiary, claims by the filler). `claimedBy` = 0: the filler posted the live claim.
    /// `fallbackClaim`: the live claim is the beneficiary's fallback claim (`claimWithSig`), so
    /// the fill's bonds are `claimedBy`'s (the sponsor's were forfeited).
    /// Amounts fit in 88 bits: `maxFill` < 2^64 (constructor), so every payout is < 2^65.
    struct Rights {
        address holder; // payout recipient and the only claimant once set
        uint96 firstPaid; // what the first fronter paid the original holder (the front spread's base)
        address claimedBy; // poster of the live claim, if not the filler (forfeits on a slash)
        uint88 executorFee; // intent fee the bond owner takes from the payout at settlement
        bool fallbackClaim;
    }

    /// @notice A payout holder's signed offer to sell a fill's payout (and its claim right).
    /// `fronter = 0`: anyone may take it. `asset` must be the payout asset (`zZEC`). `nonce` is the
    /// holder's: a Permit2-style unordered bitmap nonce, single-use (`nonceBitmap`).
    struct FrontAuth {
        uint256 fillId;
        address fronter;
        address asset;
        uint256 minOut;
        uint256 nonce;
        uint256 deadline;
    }

    /// @notice The envelope every gasless intent shares. `maxFee`: the most zZEC the executor
    /// may take. `executor = 0`: any submitter. `nonce`: the signer's bitmap nonce, the same
    /// space as `front` (one bit serves one signed message, whichever action it is).
    struct Intent {
        uint256 maxFee;
        address executor;
        uint256 nonce;
        uint256 deadline;
        // v0.11 ("0.0.11")
        uint64 openAfter; // R6: the rotation's end for `executor = 0`; 0 = the open race at once
        address integrator; // §2.3.4: 0 = none
        uint16 integratorBps; // <= MAX_INTEGRATOR_BPS; 0 when integrator = 0
        uint8 ethZatRung; // A15: the zat price of 1 ETH at signing, an R10 rung (the L1 fee cap's rate)
    }

    /// @notice A ZEC holder's signed fill: reserve `amount` of `orderId` for `beneficiary` (the
    /// signer), at the order's `premiumBps` (must match). The executor becomes the filler: it
    /// posts both bonds, claims, gets its bonds back and its fee out of the payout at settlement.
    struct ReserveIntent {
        bytes32 orderId;
        uint256 amount;
        address beneficiary;
        uint16 premiumBps;
    }

    /// @notice `owner` withdraws `amount` of its zZEC credit to `to`, minus the executor's fee.
    struct WithdrawIntent {
        address owner;
        address to;
        uint256 amount;
    }

    /// @notice A sponsored fill's beneficiary claims it itself (C-3): the claim the sponsor
    /// withheld. `dataHash` is `keccak256(data)` of the claim data the executor submits.
    struct ClaimIntent {
        uint256 fillId;
        uint64 checkpointId;
        uint8 lane;
        bytes32 paymentTag;
        bytes32 dataHash;
    }

    /// @dev A posted claim's places in the two C-5 queues (v0.08, audit H-1 / M-3): it may settle
    /// once the light client's proven capacity reaches `capEnd` and the clock reaches `notBefore`.
    struct ClaimSlot {
        uint128 capEnd; // end of its interval in the anchor-capacity queue (zat); 0 = cap off
        uint64 notBefore; // start of its interval in the settle-time queue; 0 = cap off
    }

    struct Params {
        IERC20 zZEC;
        ZcashLightClient lightClient;
        IZcashProofVerifier verifier;
        address treasury;
        uint16 protocolFeeBps;
        uint256 fillBond; // ETH, fixed per fill (anti-spam)
        uint16 fillBondBps; // zZEC bond, share of the fill (0 allowed on testnets)
        uint256 challengerBond; // the floor of `_challengeBond()`
        uint64 challengeWindow;
        uint64 respondWindow;
        uint64 claimGrace;
        uint32 confirmations;
        uint32 minPayLead; // hPay >= tip + minPayLead (>= the light client's depth)
        uint32 maxPayWindow; // hPay <= tip + maxPayWindow
        uint64 fillBackstopDelay; // EVM seconds after reservation when the fill may expire regardless
        uint256 maxFill;
        uint256 treasuryCapPerEpoch; // zZEC base units per 30-day epoch (25 ZEC = 25e8)
        address overflow; // receives the treasury share above the cap
        IWorkRewards rewards; // must equal lightClient.rewards(); address(0) disables it
        uint8 allowedLanes; // bitmask of claimable lanes: bit LANE_T (1), LANE_P (2), LANE_Z (4)
        uint16 premiumShareBps; // protocol share of every premium (<= MAX_PREMIUM_SHARE_BPS)
        // v0.07
        uint64 lateRespondWindow; // C-1: stage 2 of a claim dispute, before any slash
        uint64 sponsorHeadStart; // C-3: the sponsor's exclusive claim time after the closing checkpoint
        uint16 anchorCapBps; // C-5: κ; checked against the chain's PoW budget row (v0.11 `PowBudget`)
        uint64 subsidyZat; // C-5: s0, the Zcash block subsidy below `nextHalvingHeight`, zatoshi per block
        uint32 nextHalvingHeight; // v0.11: hNext, the first height at s0 / 2 (`ZcashSubsidy`)
        uint32 halvingInterval; // v0.11: blocks between halvings from hNext on
        uint256 settleCapPerHour; // C-5: settle rate of the settle-time queue, zZEC per hour; 0 disables it
        uint256 challengerBondGas; // _challengeBond() >= this × block.basefee
        uint16 maxPremiumBps; // Cap B: largest premium an order may set (<= PREMIUM_BPS_LIMIT)
        uint16 exitDiscountThresholdBps; // an exit fill with at least this premium gets the discount
        uint16 exitDiscountBps; // share of the protocol fee waived on such a fill; 0 = off
        address governance; // the governance Safe: may only raise `fillCap`, after `fillCapDelay`
        uint64 fillCapDelay; // timelock of a fill-cap raise (>= MIN_FILL_CAP_DELAY)
        uint256 initialFillCap; // the per-fill limit at launch (<= maxFill)
        // v0.10
        uint16 rewardPremiumCapBps; // Cap A: premium shared and counted for points; front spread (<= B)
        // v0.11
        IEntrySwitch entrySwitch; // items 8, 9: the chain's switch (0 = none: local tests only)
        IRotationHook rotation; // R6: the escrow's RelayerRotation, its first CREATE (0 = off: `openAfter` ignored)
        RotationConfig rotationConfig; // R6: the rotation's constructor arguments (ignored when off)
        uint64 leafWait; // §2.3.5: the agent's time to mark a leaf sent, from the reservation
        uint256 feeCapTipWei; // A15: the tip allowance A (wei a gas)
        bool feeCapOn; // A15: the L1 fee cap (L1 chains only)
    }

    bytes32 internal constant _ORDER_TYPEHASH = keccak256(
        "Order(uint8 direction,address locker,address taker,uint256 amount,uint256 minFill,bytes32 recvRoot,uint64 expiry,uint256 nonce,address agent)"
    );

    /// @dev `holder` is the payout holder that signs; it is bound so two holders' offers never share
    /// a digest.
    /// The domain binds the chain id and this escrow (`verifyingContract`).
    bytes32 internal constant _FRONT_TYPEHASH = keccak256(
        "Front(uint256 fillId,address holder,address fronter,address asset,uint256 minOut,uint256 nonce,uint256 deadline)"
    );

    uint8 internal constant _LANE_T = 0; // transparent payment (public witness)
    uint8 internal constant _LANE_P = 1; // shielded payment, payer's Halo2 proof (watcher-verified)
    uint8 internal constant _LANE_Z = 2; // validity proof up front
    uint8 internal constant _ALL_LANES = 7; // (1 << LANE_T) | (1 << LANE_P) | (1 << LANE_Z)
    uint8 internal constant _SHIELDED_LANES = 6; // (1 << LANE_P) | (1 << LANE_Z)

    uint256 internal constant _BPS = 10_000;
    uint16 internal constant _PROTOCOL_FEE_CAP_BPS = 100;
    uint256 internal constant _PROTOCOL_FEE_TO_TREASURY_BPS = 5_000; // rest → header pool
    /// @notice A slashed claim's bonds: this share to the challenger, the rest burned (ETH) or to
    /// the header pool (zZEC). At most half, so catching your own lie always loses money.
    uint256 internal constant _SLASH_TO_CHALLENGER_BPS = 5_000;
    /// @notice v0.11 commit-reveal: a claim challenge's commitment is
    /// `keccak256(abi.encode(_SCOPE_CLAIM, fillId, challenger, salt))`.
    bytes32 internal constant _SCOPE_CLAIM = keccak256("p00rtal.challenge.claim.v1");
    uint16 internal constant _MAX_FILL_BOND_BPS = 5_000;
    /// @notice The most any deployment's `maxPremiumBps` (Cap B) may be: 25% above 1:1 (v0.10).
    uint16 internal constant _PREMIUM_BPS_LIMIT = 2_500;
    /// @notice The most any deployment's `rewardPremiumCapBps` (Cap A) may be: 10% (v0.10).
    uint16 internal constant _REWARD_PREMIUM_CAP_LIMIT = 1_000;
    /// @notice Largest protocol share of a premium: the LP always keeps at least 70% of it.
    uint16 internal constant _MAX_PREMIUM_SHARE_BPS = 3_000;
    uint256 internal constant _MAX_CLAIM_DATA = 64 * 1024;
    uint256 internal constant _TREASURY_CAP_EPOCH = 30 days;
    uint256 internal constant _REWARDS_HOOK_GAS = 100_000;
    /// @notice Depth of an order's receiver tree: one leaf per fill, so 256 fills per order.
    uint256 internal constant _RECV_TREE_DEPTH = 8;
    uint256 internal constant _MAX_FILLS_PER_ORDER = 2 ** _RECV_TREE_DEPTH;
    /// @notice Pallas base-field modulus. Shielded (Lane P/Z) tags are field elements, encoded
    /// big-endian; only the canonical encoding (< p) is accepted, so one note has exactly one tag.
    /// @notice The least timelock a fill-cap raise may have (as `EmissionSchedule`'s).
    uint256 internal constant _MIN_FILL_CAP_DELAY = 1 days;
    /// @notice A queued raise must run within this long after its eta, or it is void.
    uint256 internal constant _FILL_CAP_GRACE = 14 days;
    /// @notice One raise multiplies the cap by at most this.
    uint256 internal constant _MAX_FILL_CAP_STEP = 10;
    /// @notice The most gas a challenge bond may be scaled by (`challengerBondGas`, audit I-8).
    uint256 internal constant _MAX_BOND_GAS = 10_000_000;
    uint16 internal constant _MAX_INTEGRATOR_BPS = 50; // §2.3.4
    uint256 internal constant _INTEGRATOR_PROTOCOL_SHARE_BPS = 1_500; // §2.3.4: booked as protocol fee
    uint256 internal constant _FEE_CAP_M0_BPS = 13_000; // A15: m0
    /// @dev A15: the gas the call's own `gasleft()` misses: the 21,000 intrinsic gas and the core's
    /// dispatch into the extension. Calldata is added at 16 gas a byte.
    uint256 internal constant _FEE_CAP_GAS_BASE = 25_000;
    /// @dev A15: the R10 ladder's mantissas, 16 bits each: 100, 125, 160, 200, 250, 315, 400, 500, 630, 800.
    uint256 internal constant _R10 = 0x0000_0320_0276_01f4_0190_013b_00fa_00c8_00a0_007d_0064;
    uint256 internal constant _PALLAS_P = 0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001;

    IERC20 internal immutable _zZEC;
    ZcashLightClient internal immutable _lightClient;
    IZcashProofVerifier internal immutable _verifier;
    address internal immutable _treasury;
    uint16 internal immutable _protocolFeeBps;
    uint256 internal immutable _fillBond;
    uint16 internal immutable _fillBondBps;
    uint256 internal immutable _challengerBond;
    uint64 internal immutable _challengeWindow;
    uint64 internal immutable _respondWindow;
    uint64 internal immutable _lateRespondWindow;
    uint64 internal immutable _claimGrace;
    uint32 internal immutable _confirmations;
    uint32 internal immutable _minPayLead;
    uint32 internal immutable _maxPayWindow;
    uint64 internal immutable _fillBackstopDelay;
    uint256 internal immutable _maxFill;
    uint256 internal immutable _treasuryCapPerEpoch;
    address internal immutable _overflow;
    IWorkRewards internal immutable _rewards;
    /// @notice Lanes `claim` accepts: bit `1 << lane` set. Fixed per deployment (e.g. shielded only).
    uint8 internal immutable _allowedLanes;
    uint256 internal immutable _capStart;
    /// @notice Share of every premium, front spread and intent fee that is routed like the
    /// protocol fee; the LP or executor keeps the rest.
    uint16 internal immutable _premiumShareBps;
    uint16 internal immutable _maxPremiumBps;
    /// @notice Cap A (v0.10): the premium bps above which nothing more is shared with the protocol
    /// or counted for fill points; also the largest front spread. The LP keeps all above it.
    uint16 internal immutable _rewardPremiumCapBps;
    uint16 internal immutable _exitDiscountThresholdBps;
    uint16 internal immutable _exitDiscountBps;
    address internal immutable _governance;
    uint64 internal immutable _fillCapDelay;
    uint64 internal immutable _sponsorHeadStart;
    /// @dev v0.11 items 8, 9: the chain's EntrySwitch (0 = none) and the scopes the escrow's
    /// entries obey, CHAIN (1) and ZCASH (4).
    IEntrySwitch internal immutable _switch;
    uint8 internal constant _SWITCH_MASK = 1 | 4;
    uint16 internal immutable _anchorCapBps;
    /// @dev The subsidy schedule (v0.11): s0 below `_hNext`, halving every `_halvingInterval` blocks from it.
    uint64 internal immutable _s0;
    uint32 internal immutable _hNext;
    uint32 internal immutable _halvingInterval;
    uint256 internal immutable _settleCapPerHour;
    uint256 internal immutable _challengerBondGas;
    /// @dev The light client's checkpoint depth (blocks on top of an anchor, part of its work).
    uint32 internal immutable _lcDepth;
    IRotationHook internal immutable _rotation;
    uint64 internal immutable _leafWait;
    uint256 internal immutable _feeCapTip;
    bool internal immutable _feeCapOn;

    mapping(bytes32 => OrderState) internal _orders;
    mapping(uint256 => Fill) internal _fills;
    mapping(bytes32 => PremiumTerms) internal _premiums;
    mapping(uint256 => Rights) internal _rights;
    /// @notice Front and intent nonces, Permit2-style: bit `nonce & 0xff` of word `nonce >> 8` is
    /// set once the signer's nonce is used or invalidated by the signer itself.
    mapping(address => mapping(uint256 => uint256)) internal _nonceBitmap;
    uint256 internal _nextFillId = 1;
    /// @notice Permanent and global: a receiver tree backs at most one order, whoever the locker.
    /// Keying it per locker (audit M-2) let a locker's second address re-open the same tree and
    /// make a true claim of an LP's payment for its own fill (receiver replay). A squatter can
    /// now front-run `open` with a victim's root: DoS only, as the squatter's order pays the
    /// victim's receivers, and the victim re-opens under a fresh salt.
    mapping(bytes32 => bool) internal _recvRootUsed;
    /// @notice The fill a payment tag settled (0 = none yet). Permanent: each Zcash payment
    /// (note / outpoint) settles at most one fill. Written only by `finalizeClaim`, so pending
    /// claims never reserve a tag and a squatter can't block the honest claim.
    mapping(bytes32 => uint256) internal _paymentTagFill;

    mapping(address => uint256) internal _zzecCredit;
    mapping(address => uint256) internal _ethCredit;
    uint256 internal _totalZzecCredit;
    uint256 internal _totalEthCredit;
    /// @notice zZEC held for open offers and live fills.
    uint256 internal _totalLocked;
    /// @notice zZEC bonds of live fills.
    uint256 internal _totalFillBonds;
    /// @notice ETH burned by forfeits. It stays in this contract; nothing can move it.
    uint256 internal _burnedEth;
    /// @notice Header-pool share waiting for `flushPool` (audit M-6).
    uint256 internal _poolDue;
    /// @notice Treasury fee share credited per 30-day epoch (counts toward the cap).
    mapping(uint256 => uint256) internal _treasuryTaken;
    /// @notice What the live challenge of a claim posted (0 = none).
    mapping(uint256 => uint256) internal _claimChallengeBond;
    /// @notice Each fill's live claim's places in the C-5 queues (v0.08).
    mapping(uint256 => ClaimSlot) internal _claimSlot;
    /// @notice A responder's commitment `keccak256(abi.encode(fillId, responder, keccak256(proof)))`
    /// and the block it was made in (audit L-6): only a committed responder earns the bond.
    mapping(bytes32 => uint256) internal _responseCommit;
    /// @notice The current per-fill limit: starts at `initialFillCap`, only ever rises, never
    /// above `maxFill` (`queueFillCap` / `executeFillCap`).
    uint256 internal _fillCap;
    uint256 internal _pendingFillCap;
    uint64 internal _fillCapEta;
    /// @notice End of the anchor-capacity queue, in zat of `capacityAt` (C-5, v0.08).
    uint256 internal _capQueue;
    /// @notice End of the settle-time queue (C-5, v0.08).
    uint256 internal _slotEnd;
    /// @notice v0.11: a challenger's commitment (`commitChallenge`) and the block it was made in.
    /// Last, so every earlier slot keeps its number (core and extension share this layout).
    mapping(bytes32 => uint256) internal _challengeCommit;
    /// @dev v0.11 item 10: the switch's `pauseClock` when the fill was reserved (written only if
    /// non-zero). After `_challengeCommit`, for the same reason.
    mapping(uint256 => uint256) internal _pauseStamp;
    /// @dev v0.11 §2.3.4: written only when a reserve or claim intent names an integrator.
    mapping(uint256 => IntegratorFee) internal _integratorFee;

    // ------------------------------------------------------------------ events

    event OrderOpened(bytes32 indexed orderId, Order order);
    event OrderCancelled(bytes32 indexed orderId, uint256 returned);
    event OrderPremium(bytes32 indexed orderId, uint16 startBps, uint16 endBps, uint32 duration, bool lockerPays);
    event IntegratorPaid(address indexed integrator, uint256 fee, uint256 share);
    event LeafSent(uint256 indexed fillId);
    event ReleasedUnserved(uint256 indexed fillId, address indexed by);
    event FillReserved(
        uint256 indexed fillId,
        bytes32 indexed orderId,
        address filler,
        address beneficiary,
        uint256 amount,
        uint16 leafIndex,
        uint32 hPay,
        uint32 hProof
    );
    /// @dev `data` is published for watchers: Lane P proof + public inputs, Lane T tx data, Lane Z proof.
    event ClaimPosted(uint256 indexed fillId, uint64 checkpointId, uint8 lane, bytes32 paymentTag, bytes data);
    event ClaimChallenged(uint256 indexed fillId, address challenger);
    /// @dev `responder` is who earned the challenger's bond: the committed responder, else the
    /// claim's poster (audit L-6).
    event ClaimProven(uint256 indexed fillId, address responder);
    /// @dev A claim's places in the C-5 queues (see `claimSlot`).
    event ClaimQueued(uint256 indexed fillId, uint256 capEnd, uint256 notBefore);
    event ClaimSlashed(uint256 indexed fillId, address challenger);
    /// @dev `toBeneficiary` goes to the payout holder (`payoutHolder`): the beneficiary unless fronted.
    event FillSettled(uint256 indexed fillId, uint256 toBeneficiary);
    /// @dev A premium fill settled: `toLp` to the LP (the payout holder for direction 0, the
    /// locker for direction 1), `share` routed with the protocol fee.
    event PremiumSettled(uint256 indexed fillId, address indexed lp, uint256 toLp, uint256 share);
    /// @dev Only the new holder: the caller of the transaction. The price is the zZEC `Transfer`
    /// of the same transaction and the previous holder is already public, so the event adds no
    /// linkage of its own.
    event FillFronted(uint256 indexed fillId, address indexed fronter);
    event NoncesInvalidated(address indexed owner, uint256 indexed wordPos, uint256 mask);
    /// @dev A gasless intent of `signer` ran with its `nonce`; `executor` submitted it for `fee`.
    event IntentExecuted(address indexed signer, address indexed executor, uint256 nonce, uint256 fee);
    /// @dev The protocol's share of a fronted fill's spread (payout - first front price).
    event FrontSpreadShared(uint256 indexed fillId, uint256 share);
    /// @dev The protocol's share of an intent fee (B10), routed like the protocol fee.
    event IntentFeeShared(address indexed executor, uint256 share);
    /// @dev The beneficiary's fallback claim replaced the sponsor's withheld (or unanswered) claim.
    event FallbackClaimed(uint256 indexed fillId, address indexed executor);
    event FillReleased(uint256 indexed fillId, bool slashed);
    /// @dev The claim's tag had already settled `settledFill`; the fill is released. The bonds go
    /// back to the filler if the claim was proven (`bondReturned`), else they are forfeited.
    event ClaimVoided(uint256 indexed fillId, uint256 indexed settledFill, bool bondReturned);
    event ClaimDropped(uint256 indexed fillId, uint64 checkpointId);
    event PoolFlushed(uint256 amount);
    event TreasuryOverflow(uint256 indexed capEpoch, uint256 amount);
    event RewardsHookFailed(bytes4 selector);
    /// @dev A fault's bonds: `burnedEth` ETH burned, `toPool` zZEC to the header pool.
    event BondsForfeited(uint256 indexed fillId, uint256 burnedEth, uint256 toPool);
    event Withdrawn(address indexed from, address indexed to, uint256 eth, uint256 zzec);
    event FillCapQueued(uint256 cap, uint64 eta);
    event FillCapCancelled(uint256 cap);
    event FillCapRaised(uint256 from, uint256 to);

    // ------------------------------------------------------------------ errors

    error BadParams();
    error BadOrder();
    error NotLocker();
    error NotTaker();
    error NotFiller();
    error OrderExists();
    error OrderClosed();
    error RecvRootUsed();
    error PaymentTagUsed();
    error BadPaymentTag();
    error OrderFull();
    error BadBeneficiary();
    error BadAmount();
    error BadStatus();
    error BadLane();
    error LaneNotAllowed();
    error BadBond();
    error DataTooLarge();
    error TooEarly();
    error TooLate();
    error EntriesPaused();
    error Retired();
    error WindowClosed();
    error WindowOpen();
    error InvalidProof();
    error TransferAmountMismatch();
    error EthTransferFailed();
    error ZeroAddress();
    error HookGas();
    error BadPayHeight();
    error BadPremium();
    error NotFronter();
    error BadSignature();
    error BadAsset();
    error NonceUsed();
    error SignatureExpired();
    error NotExecutor();
    error FeeTooHigh();
    error AnchorCapReached();
    error SettleCapReached();
    error BadData();
    error NotDelegated();
    error NotGovernance();
    error BadFillCap();
    error NothingQueued();
    error AlreadyQueued();
    error Expired();
    error BadIntegrator();
    error NotAgent();

    /// @dev Only assigns. The core's constructor validates the parameters (`P00rtalEscrow`) and
    /// that its extension was built with the same ones.
    constructor(Params memory p) EIP712("p00rtal-escrow", "0.0.11") {
        _zZEC = p.zZEC;
        _lightClient = p.lightClient;
        _verifier = p.verifier;
        _treasury = p.treasury;
        _protocolFeeBps = p.protocolFeeBps;
        _fillBond = p.fillBond;
        _fillBondBps = p.fillBondBps;
        _challengerBond = p.challengerBond;
        _challengeWindow = p.challengeWindow;
        _respondWindow = p.respondWindow;
        _lateRespondWindow = p.lateRespondWindow;
        _claimGrace = p.claimGrace;
        _confirmations = p.confirmations;
        _minPayLead = p.minPayLead;
        _maxPayWindow = p.maxPayWindow;
        _fillBackstopDelay = p.fillBackstopDelay;
        _maxFill = p.maxFill;
        _treasuryCapPerEpoch = p.treasuryCapPerEpoch;
        _overflow = p.overflow;
        _rewards = p.rewards;
        _allowedLanes = p.allowedLanes;
        _capStart = block.timestamp;
        _premiumShareBps = p.premiumShareBps;
        _maxPremiumBps = p.maxPremiumBps;
        _rewardPremiumCapBps = p.rewardPremiumCapBps;
        _exitDiscountThresholdBps = p.exitDiscountThresholdBps;
        _exitDiscountBps = p.exitDiscountBps;
        _governance = p.governance;
        _fillCapDelay = p.fillCapDelay;
        _fillCap = p.initialFillCap;
        _sponsorHeadStart = p.sponsorHeadStart;
        _switch = p.entrySwitch;
        _anchorCapBps = p.anchorCapBps;
        _s0 = p.subsidyZat;
        _hNext = p.nextHalvingHeight;
        _halvingInterval = p.halvingInterval;
        _settleCapPerHour = p.settleCapPerHour;
        _challengerBondGas = p.challengerBondGas;
        _lcDepth = p.lightClient.depth();
        _rotation = p.rotation;
        _leafWait = p.leafWait;
        _feeCapTip = p.feeCapTipWei;
        _feeCapOn = p.feeCapOn;
    }

    /// @notice True if the light client lets this escrow forfeit a slashed claimant's fee shares
    /// (it names this escrow, `lc.escrow()`). Read live, so it is right in the extension too.
    function _forfeitsFeeShares() internal view returns (bool) {
        return _lightClient.escrow() == address(this);
    }

    // ------------------------------------------------------------------ shared views

    function _orderId(Order calldata o) internal view returns (bytes32) {
        return _hashTypedDataV4(_orderHash(o));
    }

    /// @notice Premium of a fill of `amount` at `bps`, rounded down.
    function _premiumFor(uint256 amount, uint16 bps) internal pure returns (uint256) {
        return (amount * bps) / _BPS;
    }

    /// @notice The zZEC bond of a fill of `amount`: `fillBondBps` of it, rounded down.
    function _fillZzecBond(uint256 amount) internal view returns (uint256) {
        return (amount * _fillBondBps) / _BPS;
    }

    /// @notice What a payment proof is bound to: chain, escrow, fill, claimant (filler) and
    /// beneficiary. Lane P: a public input of the payer's Halo2 proof (as two 128-bit limbs), and
    /// written into the paying output's memo (the memo rule, checked in disputes; see
    /// `IZcashProofVerifier`). Lane T: pushed by an `OP_RETURN` output of the payment. A
    /// fallback claim (C-3) keeps it: it names the original filler.
    function _fillBinding(uint256 fillId) internal view returns (bytes32) {
        Fill storage f = _fills[fillId];
        return keccak256(abi.encode("p00rtal-fill", block.chainid, address(this), fillId, f.filler, f.beneficiary));
    }

    /// @notice True once a new claim for the fill is no longer accepted.
    /// v0.11: both EVM-clock deadlines run late by the switch's paused time since the reservation.
    function _claimsClosed(uint256 fillId) internal view returns (bool) {
        Fill storage f = _fills[fillId];
        uint256 ext = _pauseExt(fillId);
        if (block.timestamp > f.backstop + ext) return true;
        (bool found,, uint64 at) = _lightClient.firstFinalAbove(f.hProof);
        return found && block.timestamp > uint256(at) + _claimGrace + ext;
    }

    /// @dev v0.11 items 8-10: entries stop once the light client retires or while the switch
    /// pauses CHAIN or ZCASH. No exit, claim, dispute or withdrawal path calls this.
    function _entryGate() internal view {
        if (_lightClient.retired()) revert Retired();
        if (address(_switch) != address(0) && !_switch.isOpen(_SWITCH_MASK)) revert EntriesPaused();
    }

    function _pauseClock() internal view returns (uint256) {
        return address(_switch) == address(0) ? 0 : _switch.pauseClock(_SWITCH_MASK);
    }

    /// @dev Seconds the switch paused this escrow's scopes since `fillId` was reserved.
    function _pauseExt(uint256 fillId) internal view returns (uint256) {
        return address(_switch) == address(0) ? 0 : _switch.pauseClock(_SWITCH_MASK) - _pauseStamp[fillId];
    }

    /// @notice The statement a claim on `fillId`, anchored at `checkpointId`, asserts.
    function _paymentStatement(uint256 fillId, uint64 checkpointId, uint8 lane, bytes32 paymentTag, bytes32 dataHash)
        internal
        view
        returns (IZcashProofVerifier.PaymentStatement memory s)
    {
        Fill storage f = _fills[fillId];
        (uint32 h, bytes32 blockHash, bytes32 root) = _lightClient.finalCheckpoint(checkpointId);
        uint32 depthCap = h > _confirmations ? h - _confirmations : 0;
        s = IZcashProofVerifier.PaymentStatement({
            orderId: f.orderId,
            fillId: fillId,
            recvRoot: _orders[f.orderId].recvRoot,
            leafIndex: f.leafIndex,
            amount: f.amount,
            minHeight: f.reserveTip,
            maxHeight: f.hPay < depthCap ? f.hPay : depthCap,
            claimant: f.filler,
            beneficiary: f.beneficiary,
            fillBinding: _fillBinding(fillId),
            paymentTag: paymentTag,
            anchorHeight: h,
            anchorBlockHash: blockHash,
            ironwoodRoot: root,
            lane: lane,
            dataHash: lane == _LANE_Z ? bytes32(0) : dataHash
        });
    }

    /// @dev `settlementAmounts`, with the spread share and the intent-fee share apart.
    function _amounts(uint256 fillId)
        internal
        view
        returns (
            uint256 toHolder,
            uint256 toLocker,
            uint256 fee,
            uint256 premium,
            uint256 share,
            uint256 toExecutor,
            uint256 spreadShare,
            uint256 feeShare
        )
    {
        Fill storage f = _fills[fillId];
        (bool lp, uint16 bps) = _fillPremium(fillId);
        (toHolder, toLocker, fee, premium, share) = _payout(lp, bps, f.amount);
        Rights storage r = _rights[fillId];
        // Both <= the payout before them together (checked when they are set).
        uint256 intentFee = r.executorFee;
        toHolder -= intentFee + _integratorFee[fillId].amount;
        feeShare = _shareOf(intentFee);
        toExecutor = intentFee - feeShare;
        uint256 paid = r.firstPaid;
        if (r.holder != address(0) && toHolder > paid) {
            spreadShare = _shareOf(toHolder - paid);
            toHolder -= spreadShare;
        }
    }

    /// @dev A fill's split before intent fees and fronts. An exit fill (direction 0: the locker
    /// pays the premium to get ZEC) whose own premium is at least `exitDiscountThresholdBps` pays
    /// `exitDiscountBps` less of the protocol fee: scarce exit liquidity clears cheaper. The
    /// constructor makes the premium share of that premium at least the fee waived, so a
    /// self-fill at the threshold to earn the discount costs more than it saves. Only the premium
    /// up to Cap A (`rewardPremiumCapBps`) is shared; the LP keeps the rest (v0.10).
    function _payout(bool lockerPays, uint16 bps, uint256 amount)
        internal
        view
        returns (uint256 toHolder, uint256 toLocker, uint256 fee, uint256 premium, uint256 share)
    {
        uint256 protocolFee = (amount * _protocolFeeBps) / _BPS;
        if (lockerPays && _exitDiscountBps > 0 && bps >= _exitDiscountThresholdBps) {
            protocolFee -= (protocolFee * _exitDiscountBps) / _BPS;
        }
        premium = _premiumFor(amount, bps);
        // v0.10: the share (and so the fee counted for points) stops growing at Cap A.
        share = _shareOf(bps > _rewardPremiumCapBps ? _premiumFor(amount, _rewardPremiumCapBps) : premium);
        uint256 toLp = premium - share;
        fee = protocolFee + share;
        if (lockerPays) {
            toHolder = amount - protocolFee + toLp;
        } else {
            toHolder = amount - protocolFee - premium;
            toLocker = toLp;
        }
    }

    /// @dev The protocol's share of a premium, a front spread or an intent fee, rounded down.
    /// @notice v0.11 §2.3.3: the schedule's bps at `t`, linear over `[start, start + duration]` and held
    /// after; rounded toward `startBps`. Always between the two ends, so <= Cap B.
    function _bpsAt(PremiumTerms memory t, uint256 time) internal pure returns (uint16) {
        uint256 a = t.startBps;
        uint256 b = t.endBps;
        if (time <= t.start || a == b) return t.startBps;
        uint256 dt = time - t.start;
        if (dt >= t.duration) return t.endBps;
        // forge-lint: disable-next-line(unsafe-typecast) -- between a and b, both uint16
        return uint16(b > a ? a + ((b - a) * dt) / t.duration : a - ((a - b) * dt) / t.duration);
    }

    /// @notice A fill's premium side and bps: the order's schedule at the fill's reservation
    /// (`backstop - fillBackstopDelay`), so nothing more is stored per fill.
    function _fillPremium(uint256 fillId) internal view returns (bool lockerPays, uint16 bps) {
        Fill storage f = _fills[fillId];
        PremiumTerms memory t = _premiums[f.orderId];
        return (t.lockerPays, _bpsAt(t, f.backstop - _fillBackstopDelay));
    }

    /// @notice v0.11 §2.3.4: pay an integrator fee held by the escrow: 15% (rounded up) is booked as
    /// protocol fee (`_route`), the rest is credited to the integrator (pull).
    function _payIntegrator(address to, uint256 amount) internal {
        uint256 share = (amount * _INTEGRATOR_PROTOCOL_SHARE_BPS + _BPS - 1) / _BPS;
        _route(share);
        _creditZzec(to, amount - share);
        emit IntegratorPaid(to, amount, share);
    }

    function _shareOf(uint256 x) internal view returns (uint256) {
        return (x * _premiumShareBps) / _BPS;
    }

    /// @notice The address the fill's payout goes to: the beneficiary until it is fronted.
    function _payoutHolder(uint256 fillId) internal view returns (address h) {
        h = _rights[fillId].holder;
        if (h == address(0)) h = _fills[fillId].beneficiary;
    }

    /// @notice The only address that may post the fill's claim with `claim`: the filler until it
    /// is fronted. (The beneficiary's fallback claim, `claimWithSig`, is the one exception.)
    function _claimant(uint256 fillId) internal view returns (address c) {
        c = _rights[fillId].holder;
        if (c == address(0)) c = _fills[fillId].filler;
    }

    /// @notice What a challenge must post now: `challengerBond`, or more when gas is high, so the
    /// bond always pays a responder's gas (`challengerBondGas` gas at the current base fee).
    function _challengeBond() internal view returns (uint256 b) {
        b = _challengerBondGas * block.basefee;
        if (b < _challengerBond) b = _challengerBond;
    }

    // ------------------------------------------------------------------ shared internals

    function _orderHash(Order calldata o) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                _ORDER_TYPEHASH,
                o.direction,
                o.locker,
                o.taker,
                o.amount,
                o.minFill,
                o.recvRoot,
                o.expiry,
                o.nonce,
                o.agent
            )
        );
    }

    function _open(Order calldata o, PremiumSchedule memory p) internal returns (bytes32 id) {
        _entryGate();
        if (
            p.startBps > _maxPremiumBps || p.endBps > _maxPremiumBps
                || (p.duration == 0 && p.startBps != p.endBps)
        ) revert BadPremium();
        if (
            o.direction > 1 || o.amount == 0 || o.minFill == 0 || o.minFill > o.amount || o.recvRoot == bytes32(0)
                || o.minFill > type(uint64).max
                || o.expiry <= block.timestamp || o.taker == address(this)
                // 256 fills of minFill always cover the offer, so tiny fills can't strand it.
                || o.minFill * _MAX_FILLS_PER_ORDER < o.amount
        ) revert BadOrder();
        if (_recvRootUsed[o.recvRoot]) revert RecvRootUsed();
        id = _orderId(o);
        if (_orders[id].locker != address(0)) revert OrderExists();

        _recvRootUsed[o.recvRoot] = true;
        bool premium = p.startBps != 0 || p.endBps != 0;
        if (premium) {
            _premiums[id] = PremiumTerms({
                startBps: p.startBps,
                endBps: p.endBps,
                duration: p.duration,
                start: uint40(block.timestamp),
                lockerPays: o.direction == 0
            });
        }
        _orders[id] = OrderState({
            locker: o.locker,
            taker: o.taker,
            expiry: o.expiry,
            cancelled: false,
            nextLeaf: 0,
            direction: o.direction,
            agent: o.agent,
            // forge-lint: disable-next-line(unsafe-typecast) -- checked above
            minFill: uint64(o.minFill),
            available: o.amount,
            recvRoot: o.recvRoot
        });
        _totalLocked += o.amount;
        uint256 before = _zZEC.balanceOf(address(this));
        // `o.locker` is the caller (`open*`) or the verified signer of the order (`openWithSig`).
        // slither-disable-next-line arbitrary-send-erc20
        _zZEC.safeTransferFrom(o.locker, address(this), o.amount);
        if (_zZEC.balanceOf(address(this)) - before != o.amount) revert TransferAmountMismatch();
        emit OrderOpened(id, o);
        if (premium) emit OrderPremium(id, p.startBps, p.endBps, p.duration, o.direction == 0);
    }

    function _reserve(bytes32 id, uint256 amount, address beneficiary, uint32 hPay) internal returns (uint256 fillId) {
        _entryGate();
        if (beneficiary == address(0) || beneficiary == address(this)) revert BadBeneficiary();
        OrderState storage o = _orders[id];
        if (o.locker == address(0) || o.cancelled || block.timestamp > o.expiry) revert OrderClosed();
        if (o.taker != address(0) && msg.sender != o.taker && beneficiary != o.taker) revert NotTaker();
        uint16 leaf = o.nextLeaf;
        if (leaf >= _MAX_FILLS_PER_ORDER) revert OrderFull();
        PremiumTerms memory t = _premiums[id];
        uint16 bps = _bpsAt(t, block.timestamp);
        uint256 gross = _gross(t.lockerPays, bps, amount);
        // A remainder below minFill may be taken whole: the largest amount it still covers (a
        // locker-paid premium rounds down, so up to 1 base unit may stay unfillable as dust).
        if (
            amount == 0 || gross > o.available || amount > _fillCap
                || (amount < o.minFill && _gross(t.lockerPays, bps, amount + 1) <= o.available)
        ) {
            revert BadAmount();
        }
        // B19: the light client refuses a filler off the demo's worker gate (no gate: open).
        uint32 tip = _lightClient.tipFor(msg.sender);
        // hPay > tip, so minHeight (= tip) <= maxHeight in every statement of this fill.
        if (uint256(hPay) < uint256(tip) + _minPayLead || uint256(hPay) > uint256(tip) + _maxPayWindow) {
            revert BadPayHeight();
        }
        uint32 hProof = hPay + _confirmations;
        if (uint256(hProof) + _confirmations >= _lightClient.maxHeight()) revert OrderClosed(); // audit M-5

        o.available -= gross;
        o.nextLeaf = leaf + 1;
        fillId = _nextFillId++;
        Fill storage f = _fills[fillId];
        f.orderId = id;
        f.amount = amount;
        f.filler = msg.sender;
        f.reserveTip = tip;
        f.hPay = hPay;
        f.hProof = hProof;
        f.beneficiary = beneficiary;
        f.backstop = uint64(block.timestamp) + _fillBackstopDelay;
        f.leafIndex = leaf;
        f.status = FillStatus.Reserved;
        uint256 clock = _pauseClock();
        if (clock != 0) _pauseStamp[fillId] = clock;
        _takeBonds(amount);
        emit FillReserved(fillId, id, msg.sender, beneficiary, amount, leaf, hPay, hProof);
    }

    /// @dev The fill's zZEC (with a locker-paid premium) goes back to the offer, or to the locker
    /// if the offer is closed. A fronted fill's holder gets nothing.
    /// @dev v0.11: in the base, so the extension's `releaseUnserved` shares it.
    function _release(uint256 fillId) internal {
        Fill storage f = _fills[fillId];
        f.status = FillStatus.Released;
        OrderState storage o = _orders[f.orderId];
        (bool lp, uint16 bps) = _fillPremium(fillId);
        uint256 gross = _gross(lp, bps, f.amount);
        if (o.cancelled || block.timestamp > o.expiry) {
            _totalLocked -= gross;
            _creditZzec(o.locker, gross);
        } else {
            o.available += gross;
        }
    }

    /// v0.11: late by the switch's paused time since the reservation, like every fill deadline.
    function _fallbackOpensAt(uint256 fillId) internal view returns (uint256) {
        (bool found,, uint64 at) = _lightClient.firstFinalAbove(_fills[fillId].hProof);
        return found ? uint256(at) + _sponsorHeadStart + _pauseExt(fillId) : 0;
    }

    /// @dev Flips the nonce's bit; reverts if it was already set (Permit2 `_useUnorderedNonce`).
    function _useNonce(address holder, uint256 nonce) internal {
        uint256 bit = 1 << (nonce & 0xff);
        uint256 flipped = _nonceBitmap[holder][nonce >> 8] ^= bit;
        if (flipped & bit == 0) revert NonceUsed();
    }

    /// @dev EOA ECDSA only (v0.11 §2.3.11, decided): no ERC-1271, and a signer's code is never
    /// read, so an EIP-7702 EOA (which has code) still signs with its own key. OZ `ECDSA` refuses
    /// malleable (high-s) signatures and `address(0)` recoveries.
    function _validSig(address signer, bytes32 digest, bytes calldata sig) internal pure returns (bool) {
        (address rec, ECDSA.RecoverError err,) = ECDSA.tryRecover(digest, sig);
        return err == ECDSA.RecoverError.NoError && rec == signer;
    }

    /// @dev The caller posts a fill's bonds: `fillBond` ETH as `msg.value` and the zZEC bond.
    function _takeBonds(uint256 amount) internal {
        if (msg.value != _fillBond) revert BadBond();
        uint256 zBond = _fillZzecBond(amount);
        if (zBond > 0) {
            _totalFillBonds += zBond;
            uint256 before = _zZEC.balanceOf(address(this));
            _zZEC.safeTransferFrom(msg.sender, address(this), zBond);
            if (_zZEC.balanceOf(address(this)) - before != zBond) revert TransferAmountMismatch();
        }
    }

    /// @dev zZEC a fill of `amount` takes from its offer: the amount plus a locker-paid premium.
    function _gross(bool lockerPays, uint16 bps, uint256 amount) internal pure returns (uint256) {
        return lockerPays ? amount + _premiumFor(amount, bps) : amount;
    }

    /// @dev Records a claim (the checks on who may post it are the caller's). The tag is not
    /// reserved: only the first claim to settle counts it (`finalizeClaim`). The caps never refuse
    /// a claim (audit H-1): it takes the next places in the C-5 queues and waits there to settle.
    function _postClaim(
        uint256 fillId,
        uint64 checkpointId,
        uint8 lane,
        bytes32 paymentTag,
        bytes calldata data,
        bool checkClosed
    ) internal {
        Fill storage f = _fills[fillId];
        if (f.status != FillStatus.Reserved || f.claimStatus != ClaimStatus.None) revert BadStatus();
        if (lane > _LANE_Z) revert BadLane();
        if ((_allowedLanes >> lane) & 1 == 0) revert LaneNotAllowed();
        if (data.length > _MAX_CLAIM_DATA) revert DataTooLarge();
        if (paymentTag == bytes32(0) || _paymentTagFill[paymentTag] != 0) revert PaymentTagUsed();
        // Shielded tags (Lanes P, Z) are Poseidon(TAG_DOMAIN, psi, cmx): one canonical encoding per note.
        if (lane != _LANE_T && uint256(paymentTag) >= _PALLAS_P) revert BadPaymentTag();
        if (checkClosed && _claimsClosed(fillId)) revert TooLate();

        bytes32 dataHash = keccak256(data);
        IZcashProofVerifier.PaymentStatement memory s =
            _paymentStatement(fillId, checkpointId, lane, paymentTag, dataHash);
        if (s.maxHeight < s.minHeight) revert TooEarly(); // anchor can't hold a confirmed payment yet
        if (!_lightClient.isAnchorUsable(checkpointId)) revert Retired(); // above `lastGood` (R2-09)
        _queue(fillId, s.anchorHeight - _lightClient.anchorBlocks(checkpointId), f.amount);

        ClaimStatus status = ClaimStatus.Pending;
        if (lane == _LANE_Z) {
            if (!_verifier.verifyPayment(s, data)) revert InvalidProof();
            status = ClaimStatus.Proven;
        }
        f.claimStatus = status;
        f.lane = lane;
        f.checkpointId = checkpointId;
        f.postedAt = uint64(block.timestamp);
        f.paymentTag = paymentTag;
        f.dataHash = dataHash;
        if (msg.sender != f.filler) _rights[fillId].claimedBy = msg.sender;
        emit ClaimPosted(fillId, checkpointId, lane, paymentTag, data);
        if (status == ClaimStatus.Proven) emit ClaimProven(fillId, msg.sender);
    }

    /// @notice The anchor-capacity scale (C-5, D-1 phase 2): κ × S(`height`), in zat, so no oracle.
    /// S is the subsidy schedule's cumulative subsidy (v0.11 `ZcashSubsidy`: halvings from the height),
    /// so `capacityAt(b) - capacityAt(a)` is κ of the subsidy blocks a..b had to mine.
    function _capacityAt(uint256 height) internal view returns (uint256) {
        return ZcashSubsidy.capacity(height, _anchorCapBps, _s0, _hNext, _halvingInterval);
    }

    /// @dev Gives a new claim of `amount` its places in the two C-5 queues (v0.08). Both are FIFO
    /// and O(1), and neither ever refuses a claim, so a full cap delays an honest claim but can't
    /// make it miss its grace (audit H-1) or lose a race at the top of an hour (audit M-3).
    /// - Anchor capacity. A claim anchored on a checkpoint whose parent is at `parentHeight` takes
    ///   the interval [start, start + amount) with start = max(queue end, capacityAt(parentHeight)),
    ///   and settles only once capacityAt(tip + depth) reaches its end. The intervals are disjoint,
    ///   so what settles against checkpoints above any height h is at most capacityAt(tip + depth)
    ///   - capacityAt(h): κ of the subsidy the blocks from h to the tip (and `depth` on top) had
    ///   to mine. A fork forged from h gets no more, however many checkpoints it is cut into.
    /// - Settle time. The claim takes the next amount / rate of the clock from max(now, queue end)
    ///   and settles no sooner than that slot's start, so any span T settles at most T × rate +
    ///   maxFill (the deep-reorg bound of v0.07's hourly cap). v0.11: the rate is settleCapPerHour
    ///   × subsidyAt(tip) / s0, so the hourly bound halves with the subsidy (without it, it would
    ///   double relative to the PoW after a halving).
    /// A claim that later fails keeps its places (they are not reused): a cap filled with false
    /// claims costs their slashed bonds, and one filled with true self-fills their fees.
    function _queue(uint256 fillId, uint256 parentHeight, uint256 amount) internal {
        ClaimSlot memory q;
        if (_anchorCapBps > 0) {
            uint256 start = _capacityAt(parentHeight);
            if (start < _capQueue) start = _capQueue;
            _capQueue = start + amount;
            // < 2^128: capacityAt(2^32) < 2^98, and the amounts queued past it are each < 2^64.
            // forge-lint: disable-next-line(unsafe-typecast)
            q.capEnd = uint128(start + amount);
        }
        if (_settleCapPerHour > 0) {
            uint256 t = _slotEnd < block.timestamp ? block.timestamp : _slotEnd;
            // rate = cap × subsidyAt(tip) / s0 (no scaling without a schedule): the slot is
            // ceil(amount × 1 h × s0 / (cap × subsidyAt(tip))). subsidyAt > 0: s0 >= 2^5 (constructor).
            uint256 num = amount * 1 hours;
            uint256 den = _settleCapPerHour;
            if (_s0 > 0) {
                num *= _s0;
                den *= ZcashSubsidy.subsidyAt(_lightClient.tipHeight(), _s0, _hNext, _halvingInterval);
            }
            _slotEnd = t + (num + den - 1) / den;
            // forge-lint: disable-next-line(unsafe-typecast)
            q.notBefore = uint64(t); // a timestamp: at most now + (2^64 x 1 h / maxFill) per claim
        }
        _claimSlot[fillId] = q;
        emit ClaimQueued(fillId, q.capEnd, q.notBefore);
    }

    /// @dev Slashes the live, challenged claim: half of each bond to a committed challenger (plus
    /// its own bond back), the rest burned (ETH) or to the header pool (zZEC). An uncommitted
    /// challenger (v0.11) gets only its own bond back: its halves go where the rest goes, and it
    /// is returned as `paid = false` (no points). The poster forfeits its pending rewards. The fill
    /// itself is left to the caller (released, or claimed again).
    function _slash(uint256 fillId)
        internal
        returns (address challenger, address liar, uint256 burned, uint256 toPool, bool paid)
    {
        Fill storage f = _fills[fillId];
        f.claimStatus = ClaimStatus.None;
        challenger = f.challenger;
        paid = f.challengerCommitted;
        liar = _rights[fillId].claimedBy;
        if (liar == address(0)) liar = f.filler;
        uint256 share = paid ? _SLASH_TO_CHALLENGER_BPS : 0;
        uint256 toChallenger = (_fillBond * share) / _BPS;
        uint256 zBond = _fillZzecBond(f.amount);
        uint256 zToChallenger = (zBond * share) / _BPS;
        burned = _fillBond - toChallenger;
        toPool = zBond - zToChallenger;
        _totalFillBonds -= zBond;
        uint256 chBond = _claimChallengeBond[fillId];
        delete _claimChallengeBond[fillId];
        _creditEth(challenger, toChallenger + chBond);
        _creditZzec(challenger, zToChallenger);
        _burnedEth += burned;
        _poolDue += toPool;
        emit ClaimSlashed(fillId, challenger);
        emit BondsForfeited(fillId, burned, toPool);
    }

    /// @dev After the slash's state changes: the liar's fee shares and points, the catcher's points
    /// (a committed catcher only, v0.11).
    function _slashHooks(address challenger, address liar, uint256 burned, uint256 toPool, bool paid) internal {
        if (_forfeitsFeeShares()) _lightClient.forfeitFeeShares(liar);
        _reward(abi.encodeCall(IWorkRewards.onSlashed, (liar)));
        if (paid) _reward(abi.encodeCall(IWorkRewards.onDisputeWon, (challenger, burned, toPool)));
    }

    /// @dev The whole ETH bond is burned and the zZEC bond goes to the header pool.
    function _forfeitBonds(uint256 fillId, uint256 zBond) internal {
        _burnedEth += _fillBond;
        _poolDue += zBond;
        emit BondsForfeited(fillId, _fillBond, zBond);
    }

    /// @dev Routes protocol zZEC like the fee: half to the header pool, half to the treasury up
    /// to its cap (the excess to `overflow`).
    /// @notice A15, L1 only: the most an intent's executor may take, in zZEC, for a call that began
    /// with `g0 = gasleft()`: ceil(gas x min(tx.gasprice, basefee + A) x rate x m0 / (1 - share)) / 1e18,
    /// with the rate read from the signed R10 rung. Off (unbounded) on the rollups.
    function _feeCap(uint256 g0, uint8 rung) internal view returns (uint256) {
        if (!_feeCapOn) return type(uint256).max;
        uint256 gasUsed = g0 - gasleft() + _FEE_CAP_GAS_BASE + 16 * msg.data.length;
        uint256 price = block.basefee + _feeCapTip;
        if (tx.gasprice < price) price = tx.gasprice;
        // rate = mantissa x 10^(rung / 10) / 100 zat an ETH; the / 100 is folded into the divisor.
        uint256 rate = ((_R10 >> (16 * (rung % 10))) & 0xffff) * 10 ** (rung / 10);
        uint256 num = gasUsed * price * rate * _FEE_CAP_M0_BPS;
        uint256 den = (_BPS - _premiumShareBps) * 1e18 * 100;
        return (num + den - 1) / den;
    }

    function _route(uint256 amount) internal {
        uint256 toTreasury = (amount * _PROTOCOL_FEE_TO_TREASURY_BPS) / _BPS;
        _poolDue += amount - toTreasury;
        _creditTreasury(toTreasury);
    }

    /// @dev Credits the treasury up to the remaining cap of the current 30-day epoch; the excess
    /// goes to `overflow` (the header pool if `overflow` is the light client).
    function _creditTreasury(uint256 amount) internal {
        uint256 ep = (block.timestamp - _capStartAt()) / _TREASURY_CAP_EPOCH;
        uint256 taken = _treasuryTaken[ep];
        uint256 room = _treasuryCapPerEpoch > taken ? _treasuryCapPerEpoch - taken : 0;
        uint256 toTreasury = amount < room ? amount : room;
        uint256 excess = amount - toTreasury;
        if (toTreasury > 0) {
            _treasuryTaken[ep] = taken + toTreasury;
            _creditZzec(_treasury, toTreasury);
        }
        if (excess > 0) {
            if (_overflow == address(_lightClient)) _poolDue += excess;
            else _creditZzec(_overflow, excess);
            emit TreasuryOverflow(ep, excess);
        }
    }

    /// @dev When the treasury-cap epochs start: the core's deploy time. The extension, deployed
    /// earlier, reads the core's (audit L-2), so both route into the same epoch.
    function _capStartAt() internal view virtual returns (uint256) {
        return _capStart;
    }

    function _creditZzec(address to, uint256 amount) internal {
        if (amount == 0) return;
        _zzecCredit[to] += amount;
        _totalZzecCredit += amount;
    }

    function _creditEth(address to, uint256 amount) internal {
        _ethCredit[to] += amount;
        _totalEthCredit += amount;
    }

    /// @dev Same rule as `ZcashLightClient._reward`: fixed gas, caller must leave enough,
    /// failures are logged and ignored.
    function _reward(bytes memory data) internal {
        if (address(_rewards) == address(0)) return;
        if (gasleft() < _REWARDS_HOOK_GAS + _REWARDS_HOOK_GAS / 63 + 5_000) revert HookGas();
        address target = address(_rewards);
        uint256 hookGas = _REWARDS_HOOK_GAS;
        bool ok;
        // No return data is copied, so a hook can't return-bomb the caller.
        assembly ("memory-safe") {
            ok := call(hookGas, target, 0, add(data, 0x20), mload(data), 0, 0)
        }
        // forge-lint: disable-next-line(unsafe-typecast)
        if (!ok) emit RewardsHookFailed(bytes4(data)); // data is an abi.encodeCall: >= 4 bytes
    }
}
