// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {P00lLib} from "../P00lLib.sol";

/// @notice The P2 verifier's entry points the p00l calls (`PoolStarkVerifierP2`, `StarkVerifier5`);
/// the same ABI as `IPoolStarkVerifier` and `IPoolStarkVerifierSplit`, declared here so this
/// contract's build never imports the deployed P2 p00l's sources.
interface IPoolStarkVerifier {
    function NUM_PUBLIC_VALUES() external view returns (uint256);
}

interface IPoolStarkVerifierSplit {
    function verifyPart1(bytes calldata part1, uint256[] calldata publicValues) external view returns (bytes memory state);
    function verifyPart2(bytes32 stateHash, bytes calldata state, bytes calldata part2, uint256[] calldata publicValues)
        external
        view;
}

/// @notice The outbox calls the p00l makes (`P00lOutboxF`: an exit carries a front fee).
interface IP00lOutboxFForPool {
    function checkExit(
        uint256 destChainId,
        address destPool,
        uint256 assetIndex,
        uint256 v,
        uint256 carryFee,
        uint256 frontFee,
        uint256 pB
    ) external view;
    function checkRoute(
        uint256 destChainId,
        address destPool,
        uint256 assetIndex,
        uint256 v,
        uint256 carryFee,
        uint256 frontFee,
        uint256 pB
    ) external view;
    function record(
        uint256 destChainId,
        address destPool,
        uint256 assetIndex,
        uint256 v,
        uint256 carryFee,
        uint256 frontFee,
        uint256 pB,
        bytes calldata ciphertext
    ) external;
}

/// @title PrivatePoolV2XF: the next multichain p00l, `PrivatePoolV2X` with the exit's front fee
/// @notice **Next multichain version** (DESIGN-root-fronting-v0.1 §3.3; DECISIONS 2026-12-08, "Root-level
/// fronting" (2)). A versioned copy of the deployed `PrivatePoolV2X` (immutable; untouched). The
/// changes are the exit's `frontFee`, next to `carryFee`, and the fronted roots' flags:
/// - `Exit.frontFee`; part 2 of an exit sends `v + carryFee + frontFee` to the outbox, which burns all
///   three and sums the front fee per route (`P00lOutboxF`);
/// - `extHash`'s exit words are `(EXIT_TAG, destChainId, destPool, pB, carryFee, frontFee)` under a new
///   tag (`p00rtal-p00l-exit-v2`), so a v1 exit hash never verifies here. The proof binds `extHash` as 8
///   lanes whatever its preimage: **no AIR, prover or verifier change**. The wallet reads the hash from
///   `exitHashHead` (the pilot's driver does; the WASM module computes no exit preimage today);
/// - the outbox interface (`IP00lOutboxFForPool`) passes the front fee;
/// - **fronted roots** (audit RF-01): the inbox writes a fronted root with `recordFrontedRoot`, which
///   flags it `ROOT_FRONTED`: a claim under it waits `FRONTED_CLAIM_DELAY` (2 h) instead of
///   `claimDelay`, the time the honest provisional root at the same count needs to arrive and conflict
///   (DESIGN-root-fronting §5). The inbox **revokes** a fronted root (`setForeignRootState`,
///   `ROOT_REVOKED`: no claim under it) when its segment fails, is written off, or meets a conflicting
///   provisional root, and restores it when its segment settles; a canonical `recordForeignRoot` of
///   the same root clears either flag (the canonical tree is the source's). Audit RF2-04: part 2
///   reads the revocation again, so a claim begun under a fronted root before its revocation cannot
///   complete after it (one storage read for a foreign root).
/// Everything below is `PrivatePoolV2X`'s notice, unchanged.
///
/// LOCAL TESTING PROTOTYPE. Unaudited; nothing here holds value. A new p00l version for the
/// three test chains (Sepolia, Base Sepolia, Arbitrum Sepolia). The 84532 p00l
/// (`PrivatePoolV2Split` 0x801df9e6…3096) and its sources are not changed: this contract repeats
/// `PrivatePoolV2` and `PrivatePoolV2Split` (deposit, the two-part spend, the tree, the ring) with
/// the changes below, instead of inheriting them, because inheriting would need their internals
/// (`_asset`, the lock constant, the root check) made `virtual`, a source change to the deployed P2
/// whose tests build the full STARK verifier.
///
/// Changes from `PrivatePoolV2Split` (DECISIONS 2026-12-07, "Multichain p00ls design answers"):
/// - **Asset ids bound to chain and p00l (§2.3, item 6):** `assetId(token) = 1 + keccak("p00rtal-p00l-
///   asset-v1", chainid, this, token) mod (p − 2)`, fixed at construction, distinct (checked); a
///   commitment made on one chain never equals one made on another. `assetIds()` lists them.
/// - **Lock window per chain (§2.5, item 5), from the P2 review's numbers** (REVIEW-p2-soundness-
///   and-split-v0.1 §4, proposals 1–3): the lock is in seconds, `lockSeconds` set at construction
///   (60 s Base Sepolia and Arbitrum Sepolia, 120 s Sepolia; bounded to [12, 600]), and never past
///   the spend's own deadline: `until = min(now + lockSeconds, deadline)`. `block.timestamp` is each
///   chain's own clock, where `block.number` on Arbitrum is Sepolia's. The executor may release its
///   own entry before `until` (`release`).
/// - **Exits (§3.2):** `transactPart1Exit` / `transactPart2Exit`, a split spend whose outflow in slot
///   0 (`v + carryFee`) goes to the outbox; `extHash`'s preimage gains `(EXIT_TAG, destChainId,
///   destPool, pB, carryFee)`; part 2 then calls `outbox.record`, which burns and inserts the route
///   note. No AIR or prover change: the proof binds `extHash` as 8 lanes whatever its preimage.
/// - **Claims (§3.2):** an ordinary split spend whose `rootIndex` has its top bit set names a root
///   in the **foreign ring** of an inbound route, written only by the inbox; the root must be at
///   least `claimDelay` seconds old (the contract's part of the claim delay, item 4). The ring
///   advances at most one slot per `ringStep = ceil(claimDelay / 61)` seconds; a root that arrives
///   sooner overwrites the newest slot (roots are cumulative) and keeps its first-write time, so
///   the ring always holds a claimable root once one has arrived `claimDelay + ringStep` ago
///   (audit R1-02/R2-01: a flood of roots cannot starve claims). A claim needs the slot's
///   first write `claimDelay + ringStep` old, so every root in it is at least `claimDelay` old
///   since its own arrival (DECISIONS 2026-12-08 item 4; `_checkRoot`).
/// - **Inbound credit:** `creditInbound(asset, amount)`, inbox only, exempt from `poolCap` (an
///   arrival never reverts on the cap, §3.8). The cap bounds the **deposit-backed** share
///   (`totals − inboundHeld`), so arrivals never block deposits (audit R2-02); outflows draw on
///   `inboundHeld` first.
/// - **Ordinary spends refuse the outbox and the inbox as recipient** (audit R2-03: tokens sent
///   there would be stranded); only an exit pays the outbox.
/// - `checkPart2` / `checkPart2Exit`: the relayer's part 2 preflight, as `PrivatePoolV2Split`
///   (audit R2-04).
/// - No one-transaction `transact`. No owner, admin, pause, upgrade or setter; every address and
///   parameter is immutable. Pauses (the L1 switch, the hub's pushed flag) stop new exits only, in
///   the outbox (I-M6), read in an exit's part 1 only: a begun exit finishes; deposits, spends, claims and withdrawals read no switch.
contract PrivatePoolV2XF is ReentrancyGuardTransient {
    using SafeERC20 for IERC20;

    uint256 internal constant P = 2013265921;
    uint256 internal constant M32 = 0xffffffff;
    uint256 public constant DEPTH = 24;
    uint256 public constant ROOT_HISTORY = 256;
    uint256 public constant WITHDRAW_RESERVE = 1 << 20;
    uint256 public constant DEPOSIT_LEAVES = (1 << DEPTH) - WITHDRAW_RESERVE;
    uint256 public constant MAX_ASSETS = 4;
    uint256 public constant NUM_PUBLIC_VALUES = 58;
    uint256 internal constant TAG_NODE = 1;
    uint256 internal constant TAG_R = 5;
    uint256 internal constant TAG_CM = 6;
    uint256 public constant CT_LEN = 1185;
    uint256 public constant CT_LEN_MEMO = 1697;
    /// @notice Bounds of the per-chain lock window, seconds.
    uint256 public constant MIN_LOCK = 12;
    uint256 public constant MAX_LOCK = 600;
    /// @notice The longest claim delay a deployment may set (the mainnet default's wait is the
    /// wallet's random part; the contract only enforces a root's minimum age).
    uint256 public constant MAX_CLAIM_DELAY = 7 days;
    /// @notice Inbound routes (three chains: at most two sources) and the roots kept per route.
    uint256 public constant MAX_INBOUND = 2;
    uint256 public constant FOREIGN_HISTORY = 64;
    /// @notice `rootIndex` with this bit names the foreign ring: route in bits [128, 136), slot in
    /// the low bits (mod FOREIGN_HISTORY).
    uint256 public constant FOREIGN_FLAG = 1 << 255;
    /// @notice RF-01: a fronted (not yet settled) root's claim age. The honest provisional root at the
    /// same count is proven 20-60 min after the push and relayed in 5-12 min (DESIGN-root-fronting §4),
    /// so it lands at most ~72 min after the push, and a front comes after its own relay: 2 h leaves
    /// that conflict about 48 min of margin before the first claim. A canonical root waits `claimDelay`.
    /// Since RF2-05 a front needs the watcher's own proof of the same content, so this margin is a
    /// second line: a revocation inside it also stops a begun claim (RF2-04, read in part 2).
    uint256 public constant FRONTED_CLAIM_DELAY = 2 hours;
    /// @notice `foreignRootState` values: 0 canonical (or settled), fronted, revoked.
    uint8 public constant ROOT_FRONTED = 1;
    uint8 public constant ROOT_REVOKED = 2;
    /// @notice The exit's extra words in `extHash`'s preimage.
    bytes32 public constant EXIT_TAG = keccak256("p00rtal-p00l-exit-v2");
    bytes32 internal constant USED = bytes32(uint256(1));

    struct TxArgs {
        bytes proof;
        uint256 root;
        uint256 rootIndex;
        uint256[2] nullifiers;
        uint256[2] commitments;
        uint32[2] slotAssets;
    }

    struct ExtData {
        address recipient;
        address executor;
        uint96 withdraw0;
        uint96 withdraw1;
        uint96 fee;
        uint8 feeSlot;
        uint96 gasDrop;
        uint64 validAfter;
        uint64 deadline;
        bytes ciphertext0;
        bytes ciphertext1;
    }

    struct ExtHead {
        address recipient;
        address executor;
        uint96 withdraw0;
        uint96 withdraw1;
        uint96 fee;
        uint8 feeSlot;
        uint96 gasDrop;
        uint64 validAfter;
        uint64 deadline;
        bytes32 ciphertextHash0;
        bytes32 ciphertextHash1;
    }

    /// @notice An exit's route and destination note part (§3.2). `v = withdraw0 − carryFee − frontFee`.
    struct Exit {
        uint256 destChainId;
        address destPool;
        /// @dev The destination owner's recipient part `h(pk, blinding, P)`, a packed digest.
        uint256 pB;
        uint96 carryFee;
        /// @dev The fronter's fee (DESIGN-root-fronting §3.3): the route's rate × `v`, checked by the
        /// outbox, so it is a function of the public `v` and adds no fingerprint.
        uint96 frontFee;
    }

    IPoolStarkVerifier public immutable verifier;
    address public immutable hasher;
    /// @notice The route outbox (0: no exits) and the inbox (0: no claims, no inbound credit).
    address public immutable outbox;
    address public immutable inbox;
    uint256 public immutable lockSeconds;
    uint256 public immutable claimDelay;
    /// @notice The foreign ring's minimum seconds between two slots: ceil(claimDelay / 61).
    uint256 public immutable ringStep;
    uint256 public immutable assetCount;
    IERC20 internal immutable token1;
    IERC20 internal immutable token2;
    IERC20 internal immutable token3;
    IERC20 internal immutable token4;
    uint32 internal immutable id1;
    uint32 internal immutable id2;
    uint32 internal immutable id3;
    uint32 internal immutable id4;
    uint256 internal immutable depositCap1;
    uint256 internal immutable depositCap2;
    uint256 internal immutable depositCap3;
    uint256 internal immutable depositCap4;
    uint256 internal immutable poolCap1;
    uint256 internal immutable poolCap2;
    uint256 internal immutable poolCap3;
    uint256 internal immutable poolCap4;
    uint256 internal immutable minDeposit1;
    uint256 internal immutable minDeposit2;
    uint256 internal immutable minDeposit3;
    uint256 internal immutable minDeposit4;

    mapping(uint256 assetId => uint256) public totals;
    /// @notice The part of `totals` that inbound credit brought and no outflow has drawn yet; the
    /// rest is deposit-backed and bounded by `poolCap` (audit R2-02).
    mapping(uint256 assetId => uint256) public inboundHeld;
    mapping(uint256 nullifier => bool) public nullifierSpent;
    uint256[ROOT_HISTORY] public roots;
    uint256[DEPTH + 1] internal sideNodes;
    uint64 public size;
    uint64 public rootSeq;
    mapping(bytes32 key => bytes32) public pending;
    /// @notice The last second a nullifier is locked through.
    mapping(uint256 nullifier => uint256) public lockedUntil;
    /// @notice Per inbound route: carried roots, their arrival time and leaf count, and a sequence.
    mapping(uint256 route => uint256[FOREIGN_HISTORY]) public foreignRoots;
    mapping(uint256 route => uint64[FOREIGN_HISTORY]) public foreignAt;
    mapping(uint256 route => uint64) public foreignSeq;
    /// @notice RF-01: per route and root, 0 (canonical), `ROOT_FRONTED` or `ROOT_REVOKED`; written by the
    /// inbox only.
    mapping(uint256 route => mapping(uint256 root => uint8)) public foreignRootState;

    event Deposited(
        uint256 indexed assetId, uint256 amount, uint256 commitment, uint256 leafIndex, uint256 rootSeq, bytes ciphertext
    );
    event Transacted(
        uint256 nullifier0,
        uint256 nullifier1,
        uint256 commitment0,
        uint256 commitment1,
        uint256 firstLeafIndex,
        uint256 rootSeq,
        bytes ciphertext0,
        bytes ciphertext1
    );
    event TransactBegun(bytes32 indexed key, uint256 nullifier0, uint256 nullifier1, uint256 until, bytes32 stateHash);
    event PendingCleared(bytes32 indexed key);
    event ForeignRoot(uint256 indexed route, uint256 seq, uint256 root, uint64 leafCount);
    event InboundCredited(uint256 indexed assetId, uint256 amount);
    event ForeignRootState(uint256 indexed route, uint256 root, uint8 state);

    error UnknownAsset();
    error BadConfig();
    error BadAmount();
    error NonCanonical();
    error PoolCapExceeded();
    error FeeOnTransfer();
    error TreeFull();
    error OutsideWindow();
    error NotExecutor();
    error BadGasDrop();
    error UnknownRoot();
    error NullifierSpent();
    error BadFeeSlot();
    error NoRecipient();
    error GasDropFailed();
    error BadCiphertext();
    error HashFailed();
    error AssetNamed();
    error BadRecipient();
    error ReserveFloor();
    error NullifierLocked();
    error KeyUsed();
    error NoPending();
    error Expired();
    error NotExpired();
    /// @notice A claim under a carried root younger than `claimDelay` (its slot's first write
    /// younger than `claimDelay + ringStep`).
    error RootTooYoung();
    /// @notice RF-01: a claim under a fronted root the inbox revoked.
    error RootRevoked();
    /// @notice Not the inbox / no outbox.
    error NotInbox();
    error NoOutbox();
    /// @notice An exit's `ExtData` does not have the exit's shape (recipient the outbox, slot 0 only,
    /// no gas drop, `withdraw0 > carryFee + frontFee`).
    error BadExit();

    constructor(
        IPoolStarkVerifier verifier_,
        address hasher_,
        IERC20[] memory tokens,
        uint256[] memory depositCaps,
        uint256[] memory poolCaps,
        uint256[] memory minDeposits,
        uint256 lockSeconds_,
        uint256 claimDelay_,
        address outbox_,
        address inbox_
    ) {
        uint256 n = tokens.length;
        if (!P00lLib.isTestChain(block.chainid)) revert BadConfig();
        if (address(verifier_).code.length == 0 || hasher_.code.length == 0 || n == 0 || n > MAX_ASSETS) {
            revert BadConfig();
        }
        if (verifier_.NUM_PUBLIC_VALUES() != NUM_PUBLIC_VALUES) revert BadConfig();
        if (depositCaps.length != n || poolCaps.length != n || minDeposits.length != n) revert BadConfig();
        if (lockSeconds_ < MIN_LOCK || lockSeconds_ > MAX_LOCK || claimDelay_ > MAX_CLAIM_DELAY) revert BadConfig();
        uint32[4] memory ids;
        for (uint256 i; i < n; ++i) {
            if (address(tokens[i]) == address(0) || depositCaps[i] == 0 || depositCaps[i] >= 1 << 96) {
                revert BadConfig();
            }
            if (poolCaps[i] < depositCaps[i] || poolCaps[i] >= 1 << 96) revert BadConfig();
            if (minDeposits[i] == 0 || minDeposits[i] > depositCaps[i]) revert BadConfig();
            ids[i] = P00lLib.assetId(block.chainid, address(this), address(tokens[i]));
            for (uint256 j; j < i; ++j) {
                if (address(tokens[j]) == address(tokens[i]) || ids[j] == ids[i]) revert BadConfig();
            }
        }
        verifier = verifier_;
        hasher = hasher_;
        outbox = outbox_;
        inbox = inbox_;
        lockSeconds = lockSeconds_;
        claimDelay = claimDelay_;
        // ceil(claimDelay / 61): 61 steps cover claimDelay, so the slot 62 behind the newest is
        // at least claimDelay + ringStep old, the age `_checkRoot` asks of a slot's first write.
        ringStep = (claimDelay_ + FOREIGN_HISTORY - 4) / (FOREIGN_HISTORY - 3);
        assetCount = n;
        (id1, id2, id3, id4) = (ids[0], ids[1], ids[2], ids[3]);
        token1 = tokens[0];
        depositCap1 = depositCaps[0];
        poolCap1 = poolCaps[0];
        minDeposit1 = minDeposits[0];
        token2 = n > 1 ? tokens[1] : IERC20(address(0));
        depositCap2 = n > 1 ? depositCaps[1] : 0;
        poolCap2 = n > 1 ? poolCaps[1] : 0;
        minDeposit2 = n > 1 ? minDeposits[1] : 0;
        token3 = n > 2 ? tokens[2] : IERC20(address(0));
        depositCap3 = n > 2 ? depositCaps[2] : 0;
        poolCap3 = n > 2 ? poolCaps[2] : 0;
        minDeposit3 = n > 2 ? minDeposits[2] : 0;
        token4 = n > 3 ? tokens[3] : IERC20(address(0));
        depositCap4 = n > 3 ? depositCaps[3] : 0;
        poolCap4 = n > 3 ? poolCaps[3] : 0;
        minDeposit4 = n > 3 ? minDeposits[3] : 0;
    }

    // ------------------------------------------------------------------ deposit

    /// @notice As `PrivatePoolV2.deposit`, with this p00l's hashed asset ids.
    function deposit(uint32 assetId, uint96 amount, uint256 p, bytes calldata ciphertext)
        external
        nonReentrant
        returns (uint256 commitment, uint256 leafIndex)
    {
        (IERC20 token, uint256 depositCap, uint256 poolCap, uint256 minDep) = _asset(assetId);
        if (amount < minDep || amount > depositCap) revert BadAmount();
        if (!_canonical(p)) revert NonCanonical();
        _checkCiphertext(ciphertext);
        uint256 total = totals[assetId] + amount;
        if (total - inboundHeld[assetId] > poolCap) revert PoolCapExceeded();
        leafIndex = size;
        if (leafIndex + 1 > DEPOSIT_LEAVES) revert TreeFull();
        commitment = _hash(_av(assetId, amount), _hash(p, leafIndex, TAG_R), TAG_CM);
        totals[assetId] = total;
        _insert(commitment, leafIndex);
        uint256 seq = _pushRoot(leafIndex + 1);
        emit Deposited(assetId, amount, commitment, leafIndex, seq, ciphertext);

        uint256 before = token.balanceOf(address(this));
        token.safeTransferFrom(msg.sender, address(this), amount);
        if (token.balanceOf(address(this)) - before != amount) revert FeeOnTransfer();
    }

    // ------------------------------------------------------------------ spends (transfer, withdrawal, claim)

    /// @notice Part 1 of a transfer, withdrawal or claim (a claim names a foreign root).
    function transactPart1(TxArgs calldata t, ExtHead calldata h) external nonReentrant returns (bytes32 key) {
        _notRoute(h.recipient);
        key = _part1(t, h, extHashHead(h));
    }

    /// @notice Part 2 of a transfer, withdrawal or claim.
    function transactPart2(TxArgs calldata t, ExtData calldata e, bytes calldata state) external payable nonReentrant {
        _notRoute(e.recipient);
        (IERC20 tok0, IERC20 tok1) = _part2(t, e, state, extHash(e));
        if (e.withdraw0 != 0) tok0.safeTransfer(e.recipient, e.withdraw0);
        if (e.withdraw1 != 0) tok1.safeTransfer(e.recipient, e.withdraw1);
        _payRelayer(e, tok0, tok1);
        if (e.gasDrop != 0) {
            (bool ok,) = e.recipient.call{value: e.gasDrop}("");
            if (!ok) revert GasDropFailed();
        }
    }

    // ------------------------------------------------------------------ exits

    /// @notice Part 1 of an exit to another chain's p00l (§3.2).
    function transactPart1Exit(TxArgs calldata t, ExtHead calldata h, Exit calldata x)
        external
        nonReentrant
        returns (bytes32 key)
    {
        _checkExit(t, h.recipient, h.withdraw0, h.withdraw1, h.gasDrop, x, true);
        key = _part1(t, h, exitHashHead(h, x));
    }

    /// @notice Part 2 of an exit: the spend's effects, `v + carryFee + frontFee` to the outbox, the relayer's
    /// fee, then `outbox.record` (burn, route note, `Exited`). `e.ciphertext1` is the destination
    /// owner's note ciphertext (output 1 is a zero-value note that needs none).
    function transactPart2Exit(TxArgs calldata t, ExtData calldata e, Exit calldata x, bytes calldata state)
        external
        nonReentrant
    {
        _checkExit(t, e.recipient, e.withdraw0, e.withdraw1, e.gasDrop, x, false);
        (IERC20 tok0, IERC20 tok1) = _part2(t, e, state, exitHash(e, x));
        tok0.safeTransfer(outbox, e.withdraw0);
        _payRelayer(e, tok0, tok1);
        IP00lOutboxFForPool(outbox).record(
            x.destChainId,
            x.destPool,
            _assetIndex(t.slotAssets[0]),
            uint256(e.withdraw0) - x.carryFee - x.frontFee,
            x.carryFee,
            x.frontFee,
            x.pB,
            e.ciphertext1
        );
    }

    // ------------------------------------------------------------------ inbound (inbox only)

    /// @notice A carried (canonical) route root (§3.2, "Inbox"): written in route `route`'s ring; a
    /// fronted or revoked flag on the same root is cleared (RF-01: the canonical tree is the source's).
    function recordForeignRoot(uint8 route, uint256 root, uint64 leafCount) external {
        _recordForeign(route, root, leafCount);
        if (foreignRootState[route][root] != 0) {
            delete foreignRootState[route][root];
            emit ForeignRootState(route, root, 0);
        }
    }

    /// @notice RF-01: a fronted route root, written in the ring flagged `ROOT_FRONTED` (claims under it
    /// wait `FRONTED_CLAIM_DELAY`).
    function recordFrontedRoot(uint8 route, uint256 root, uint64 leafCount) external {
        _recordForeign(route, root, leafCount);
        foreignRootState[route][root] = ROOT_FRONTED;
        emit ForeignRootState(route, root, ROOT_FRONTED);
    }

    /// @notice RF-01: the inbox revokes a fronted root (`ROOT_REVOKED`) or restores it (0: its segment
    /// settled on the canonical content).
    function setForeignRootState(uint8 route, uint256 root, uint8 state) external {
        if (msg.sender != inbox || inbox == address(0)) revert NotInbox();
        if (route >= MAX_INBOUND || state > ROOT_REVOKED) revert BadConfig();
        foreignRootState[route][root] = state;
        emit ForeignRootState(route, root, state);
    }

    function _recordForeign(uint8 route, uint256 root, uint64 leafCount) internal {
        if (msg.sender != inbox || inbox == address(0)) revert NotInbox();
        if (route >= MAX_INBOUND || root == 0 || !_canonical(root)) revert BadConfig();
        uint64 seq = foreignSeq[route];
        uint256 slot = seq % FOREIGN_HISTORY;
        // R1-02/R2-01: within `ringStep` of the newest slot's first write, overwrite it (the newer
        // root covers every leaf of the older; a slot that young is not claimable yet) and keep
        // its time; otherwise advance. Slots are first written at least `ringStep` apart, so the
        // slot 62 behind the newest is always at least 62 steps >= claimDelay + ringStep old.
        if (seq == 0 || block.timestamp >= uint256(foreignAt[route][slot]) + ringStep) {
            seq += 1;
            foreignSeq[route] = seq;
            slot = seq % FOREIGN_HISTORY;
            foreignAt[route][slot] = uint64(block.timestamp);
        }
        foreignRoots[route][slot] = root;
        emit ForeignRoot(route, seq, root, leafCount);
    }

    /// @notice Tokens the inbox minted to this p00l for a route's burned value: credited to
    /// `totals`, exempt from `poolCap` (caps bound deposits; an arrival never reverts on them).
    function creditInbound(uint256 assetId, uint256 amount) external {
        if (msg.sender != inbox || inbox == address(0)) revert NotInbox();
        _asset(assetId);
        totals[assetId] += amount;
        inboundHeld[assetId] += amount;
        emit InboundCredited(assetId, amount);
    }

    // ------------------------------------------------------------------ locks

    /// @notice Clears an entry whose lock has passed (anyone), as `PrivatePoolV2Split`.
    function clearExpired(bytes32 key, bytes32 stateHash, uint256 nf0, uint256 nf1, uint256 until) external {
        if (pending[key] != _entry(stateHash, nf0, nf1, until)) revert NoPending();
        if (block.timestamp <= until) revert NotExpired();
        _clear(key, nf0, nf1, until);
    }

    /// @notice The executor releases its own entry before its lock ends (REVIEW-p2 §4 proposal 3):
    /// an honest relayer whose part 2 cannot land frees the notes at once. The key stays used.
    function release(bytes32 seed, bytes32 stateHash, uint256 nf0, uint256 nf1, uint256 until) external {
        bytes32 key = keccak256(abi.encode(seed, msg.sender));
        if (pending[key] != _entry(stateHash, nf0, nf1, until)) revert NoPending();
        _clear(key, nf0, nf1, until);
    }

    // ------------------------------------------------------------------ views

    /// @notice The 58 public values, as `PrivatePoolV2.publicValues`.
    function publicValues(TxArgs calldata t, uint256 out0, uint256 out1, uint256 ext)
        public
        pure
        returns (uint256[] memory v)
    {
        v = new uint256[](NUM_PUBLIC_VALUES);
        _lanes(v, 0, t.root);
        _lanes(v, 8, t.nullifiers[0]);
        _lanes(v, 16, t.nullifiers[1]);
        _lanes(v, 24, t.commitments[0]);
        _lanes(v, 32, t.commitments[1]);
        v[40] = out0 == 0 ? 0 : t.slotAssets[0];
        _limbs(v, 41, out0);
        v[45] = out1 == 0 ? 0 : t.slotAssets[1];
        _limbs(v, 46, out1);
        _lanes(v, 50, ext);
    }

    /// @notice `PrivatePoolV2.extHash`'s 13-word preimage.
    function extHash(ExtData calldata e) public view returns (uint256) {
        return _digest(keccak256(_preimage(_head(e))));
    }

    function extHashHead(ExtHead calldata h) public view returns (uint256) {
        return _digest(keccak256(_preimage(h)));
    }

    /// @notice An exit's `extHash`: the 13 words, then `(EXIT_TAG, destChainId, destPool, pB, carryFee,
    /// frontFee)`.
    function exitHash(ExtData calldata e, Exit calldata x) public view returns (uint256) {
        return _digest(keccak256(bytes.concat(_preimage(_head(e)), _exitWords(x))));
    }

    function exitHashHead(ExtHead calldata h, Exit calldata x) public view returns (uint256) {
        return _digest(keccak256(bytes.concat(_preimage(h), _exitWords(x))));
    }

    /// @notice What part 1 stores the hash of (the relayer's preflight; not used on chain).
    function part1State(TxArgs calldata t, ExtHead calldata h, uint256 ext) external view returns (bytes memory) {
        (uint256 out0, uint256 out1,,) = _outflows(t, h.recipient, h.withdraw0, h.withdraw1, h.fee, h.feeSlot, h.gasDrop);
        return IPoolStarkVerifierSplit(address(verifier)).verifyPart1(t.proof, publicValues(t, out0, out1, ext));
    }

    /// @notice Part 2's verification alone (no entry, no lock, no effects), as
    /// `PrivatePoolV2Split.checkPart2`: the relayer checks both halves and prices part 2 with
    /// `eth_estimateGas` of this before it sends part 1 (audit R2-04); not used on chain.
    function checkPart2(TxArgs calldata t, ExtData calldata e, bytes calldata state) external view {
        _notRoute(e.recipient);
        (uint256 out0, uint256 out1,,) = _outflows(t, e.recipient, e.withdraw0, e.withdraw1, e.fee, e.feeSlot, e.gasDrop);
        IPoolStarkVerifierSplit(address(verifier)).verifyPart2(
            keccak256(state), state, t.proof, publicValues(t, out0, out1, extHash(e))
        );
    }

    /// @notice An exit's part 2 preflight: the exit's checks (the route, the outbox's `checkRoute`;
    /// like part 2, not the pause) and part 2's verification under `exitHash`; no effects.
    function checkPart2Exit(TxArgs calldata t, ExtData calldata e, Exit calldata x, bytes calldata state)
        external
        view
    {
        _checkExit(t, e.recipient, e.withdraw0, e.withdraw1, e.gasDrop, x, false);
        (uint256 out0, uint256 out1,,) = _outflows(t, e.recipient, e.withdraw0, e.withdraw1, e.fee, e.feeSlot, e.gasDrop);
        IPoolStarkVerifierSplit(address(verifier)).verifyPart2(
            keccak256(state), state, t.proof, publicValues(t, out0, out1, exitHash(e, x))
        );
    }

    function currentRoot() external view returns (uint256 root, uint256 rootIndex) {
        rootIndex = rootSeq % ROOT_HISTORY;
        root = roots[rootIndex];
    }

    /// @notice The latest carried root of inbound route `route` and the `rootIndex` a claim names.
    function currentForeignRoot(uint8 route) external view returns (uint256 root, uint256 rootIndex, uint64 at) {
        uint256 slot = foreignSeq[route] % FOREIGN_HISTORY;
        root = foreignRoots[route][slot];
        at = foreignAt[route][slot];
        rootIndex = FOREIGN_FLAG | (uint256(route) << 128) | slot;
    }

    function assetToken(uint256 assetId) external view returns (address token) {
        (IERC20 t,,,) = _asset(assetId);
        token = address(t);
    }

    /// @notice This p00l's asset ids, in its token order (0 for an unlisted slot).
    function assetIds() external view returns (uint32[4] memory) {
        return [id1, id2, id3, id4];
    }

    function minDeposit(uint256 assetId) external view returns (uint256 m) {
        (,,, m) = _asset(assetId);
    }

    function isCanonical(uint256 d) external pure returns (bool) {
        return _canonical(d);
    }

    // ------------------------------------------------------------------ internals: the two parts

    function _part1(TxArgs calldata t, ExtHead calldata h, uint256 ext) internal returns (bytes32 key) {
        _window(h.validAfter, h.deadline, h.executor);
        uint256 nf0 = t.nullifiers[0];
        uint256 nf1 = t.nullifiers[1];
        if (!_canonical(nf0) || !_canonical(nf1) || !_canonical(t.commitments[0]) || !_canonical(t.commitments[1])) {
            revert NonCanonical();
        }
        _checkRoot(t.root, t.rootIndex);
        if (nf0 == nf1 || nullifierSpent[nf0] || nullifierSpent[nf1]) revert NullifierSpent();
        if (lockedUntil[nf0] >= block.timestamp || lockedUntil[nf1] >= block.timestamp) revert NullifierLocked();
        (uint256 out0, uint256 out1,,) = _outflows(t, h.recipient, h.withdraw0, h.withdraw1, h.fee, h.feeSlot, h.gasDrop);

        bytes memory state =
            IPoolStarkVerifierSplit(address(verifier)).verifyPart1(t.proof, publicValues(t, out0, out1, ext));

        bytes32 stateHash = keccak256(state);
        bytes32 seed;
        assembly ("memory-safe") {
            seed := mload(add(state, 0x20))
        }
        key = keccak256(abi.encode(seed, msg.sender));
        if (pending[key] != 0) revert KeyUsed();
        uint256 until = block.timestamp + lockSeconds;
        if (until > h.deadline) until = h.deadline;
        pending[key] = _entry(stateHash, nf0, nf1, until);
        lockedUntil[nf0] = until;
        lockedUntil[nf1] = until;
        emit TransactBegun(key, nf0, nf1, until, stateHash);
    }

    /// Part 2's checks and effects; the caller does the interactions.
    function _part2(TxArgs calldata t, ExtData calldata e, bytes calldata state, uint256 ext)
        internal
        returns (IERC20 tok0, IERC20 tok1)
    {
        _window(e.validAfter, e.deadline, e.executor);
        if (msg.value != e.gasDrop) revert BadGasDrop();
        _checkCiphertext(e.ciphertext0);
        _checkCiphertext(e.ciphertext1);
        uint256 nf0 = t.nullifiers[0];
        uint256 nf1 = t.nullifiers[1];
        if (state.length < 32) revert NoPending();
        bytes32 key = keccak256(abi.encode(bytes32(state[:32]), msg.sender));
        bytes32 stateHash = keccak256(state);
        uint256 until = lockedUntil[nf0];
        if (until == 0 || pending[key] != _entry(stateHash, nf0, nf1, until)) revert NoPending();
        if (block.timestamp > until) revert Expired();
        if (nullifierSpent[nf0] || nullifierSpent[nf1]) revert NullifierSpent();
        // RF2-04: a fronted root revoked since part 1 stops the claim (part 1 checked the rest).
        if (t.rootIndex & FOREIGN_FLAG != 0 && foreignRootState[(t.rootIndex >> 128) & 0xff][t.root] == ROOT_REVOKED) {
            revert RootRevoked();
        }
        uint256 out0;
        uint256 out1;
        (out0, out1, tok0, tok1) = _outflows(t, e.recipient, e.withdraw0, e.withdraw1, e.fee, e.feeSlot, e.gasDrop);
        uint256 first = size;
        if (first >= DEPOSIT_LEAVES && !_movesMin(out0, t.slotAssets[0]) && !_movesMin(out1, t.slotAssets[1])) {
            revert ReserveFloor();
        }

        IPoolStarkVerifierSplit(address(verifier)).verifyPart2(stateHash, state, t.proof, publicValues(t, out0, out1, ext));

        delete pending[key];
        delete lockedUntil[nf0];
        delete lockedUntil[nf1];
        nullifierSpent[nf0] = true;
        nullifierSpent[nf1] = true;
        if (first + 2 > 1 << DEPTH) revert TreeFull();
        _insertPair(t.commitments[0], t.commitments[1], first);
        uint256 seq = _pushRoot(first + 2);
        if (out0 != 0) _draw(t.slotAssets[0], out0);
        if (out1 != 0) _draw(t.slotAssets[1], out1);
        emit Transacted(nf0, nf1, t.commitments[0], t.commitments[1], first, seq, e.ciphertext0, e.ciphertext1);
    }

    /// An outflow: off `totals`, and off `inboundHeld` first (R2-02).
    function _draw(uint256 assetId, uint256 out) internal {
        totals[assetId] -= out;
        uint256 held = inboundHeld[assetId];
        if (held != 0) inboundHeld[assetId] = held > out ? held - out : 0;
    }

    /// An ordinary spend never pays the outbox or the inbox (R2-03): neither can move a token
    /// balance, so the tokens would be stranded. Exits pay the outbox through `_checkExit` only.
    function _notRoute(address recipient) internal view {
        if (recipient != address(0) && (recipient == outbox || recipient == inbox)) revert BadRecipient();
    }

    function _payRelayer(ExtData calldata e, IERC20 tok0, IERC20 tok1) internal {
        if (e.fee != 0) (e.feeSlot == 0 ? tok0 : tok1).safeTransfer(msg.sender, e.fee);
    }

    /// The root a spend names: this p00l's ring, or (top bit) an inbound route's foreign ring, at
    /// least `claimDelay` old since its own arrival.
    ///
    /// A foreign slot keeps its first-write time `at`, and a root overwrites it only while
    /// `now < at + ringStep`, so every root in the slot arrived before `at + ringStep`. Asking
    /// `now >= at + claimDelay + ringStep` therefore makes each root's own age at least
    /// `claimDelay` (DECISIONS 2026-12-08 item 4, audit R1-02/R2-01). Chosen over a per-root
    /// arrival time, which is exact but costs a second timestamp per slot and one more storage
    /// write per carried root; this check costs nothing and over-waits by less than one `ringStep`
    /// (1/61 of the delay: 10 s of 600 s).
    function _checkRoot(uint256 root, uint256 rootIndex) internal view {
        if (root == 0) revert UnknownRoot();
        if (rootIndex & FOREIGN_FLAG == 0) {
            if (roots[rootIndex % ROOT_HISTORY] != root) revert UnknownRoot();
            return;
        }
        uint256 route = (rootIndex >> 128) & 0xff;
        uint256 slot = rootIndex % FOREIGN_HISTORY;
        if (route >= MAX_INBOUND || foreignRoots[route][slot] != root) revert UnknownRoot();
        uint8 state = foreignRootState[route][root];
        if (state == ROOT_REVOKED) revert RootRevoked();
        if (block.timestamp < uint256(foreignAt[route][slot]) + _claimAge(state) + ringStep) revert RootTooYoung();
    }

    /// RF-01: a fronted root waits the longer of `claimDelay` and `FRONTED_CLAIM_DELAY`.
    function _claimAge(uint8 state) internal view returns (uint256) {
        return state == ROOT_FRONTED && claimDelay < FRONTED_CLAIM_DELAY ? FRONTED_CLAIM_DELAY : claimDelay;
    }

    /// @notice When a claim under the root in route `route`'s ring slot `slot` opens (`type(uint256).max`
    /// for an empty slot or a revoked root).
    function claimableAt(uint8 route, uint256 slot) external view returns (uint256) {
        slot %= FOREIGN_HISTORY;
        uint256 root = foreignRoots[route][slot];
        uint8 state = foreignRootState[route][root];
        if (root == 0 || state == ROOT_REVOKED) return type(uint256).max;
        return uint256(foreignAt[route][slot]) + _claimAge(state) + ringStep;
    }

    /// An exit's shape, then the outbox's checks of its route (known, a listed denomination, the
    /// tree not full). Part 1 (`part1`) also reads the pause (`checkExit`); part 2 and its
    /// preflight do not (`checkRoute`), so an exit whose part 1 landed always finishes
    /// (DECISIONS 2026-12-08 item 5, audit R2-05).
    function _checkExit(
        TxArgs calldata t,
        address recipient,
        uint96 withdraw0,
        uint96 withdraw1,
        uint96 gasDrop,
        Exit calldata x,
        bool part1
    ) internal view {
        if (outbox == address(0)) revert NoOutbox();
        uint256 fees = uint256(x.carryFee) + x.frontFee;
        if (recipient != outbox || withdraw1 != 0 || gasDrop != 0 || withdraw0 <= fees) revert BadExit();
        uint256 ai = _assetIndex(t.slotAssets[0]);
        uint256 v = uint256(withdraw0) - fees;
        if (part1) {
            IP00lOutboxFForPool(outbox).checkExit(x.destChainId, x.destPool, ai, v, x.carryFee, x.frontFee, x.pB);
        } else {
            IP00lOutboxFForPool(outbox).checkRoute(x.destChainId, x.destPool, ai, v, x.carryFee, x.frontFee, x.pB);
        }
    }

    function _entry(bytes32 stateHash, uint256 nf0, uint256 nf1, uint256 until) internal pure returns (bytes32) {
        return keccak256(abi.encode(stateHash, nf0, nf1, until));
    }

    function _clear(bytes32 key, uint256 nf0, uint256 nf1, uint256 until) internal {
        pending[key] = USED;
        if (lockedUntil[nf0] == until) delete lockedUntil[nf0];
        if (lockedUntil[nf1] == until) delete lockedUntil[nf1];
        emit PendingCleared(key);
    }

    function _window(uint64 validAfter, uint64 deadline, address executor) internal view {
        if (block.timestamp < validAfter || block.timestamp > deadline) revert OutsideWindow();
        if (executor == address(0) || msg.sender != executor) revert NotExecutor();
    }

    function _outflows(
        TxArgs calldata t,
        address recipient,
        uint96 withdraw0,
        uint96 withdraw1,
        uint96 fee,
        uint8 feeSlot,
        uint96 gasDrop
    ) internal view returns (uint256 out0, uint256 out1, IERC20 tok0, IERC20 tok1) {
        if (feeSlot > 1) revert BadFeeSlot();
        if (recipient == address(0) && (withdraw0 != 0 || withdraw1 != 0 || gasDrop != 0)) revert NoRecipient();
        if (recipient == address(this)) revert BadRecipient();
        out0 = uint256(withdraw0) + (feeSlot == 0 ? fee : 0);
        out1 = uint256(withdraw1) + (feeSlot == 1 ? fee : 0);
        if (out0 >= 1 << 96 || out1 >= 1 << 96) revert BadAmount();
        if (out0 != 0) (tok0,,,) = _asset(t.slotAssets[0]);
        else if (t.slotAssets[0] != 0) revert AssetNamed();
        if (out1 != 0) (tok1,,,) = _asset(t.slotAssets[1]);
        else if (t.slotAssets[1] != 0) revert AssetNamed();
    }

    function _head(ExtData calldata e) internal pure returns (ExtHead memory) {
        return ExtHead(
            e.recipient,
            e.executor,
            e.withdraw0,
            e.withdraw1,
            e.fee,
            e.feeSlot,
            e.gasDrop,
            e.validAfter,
            e.deadline,
            keccak256(e.ciphertext0),
            keccak256(e.ciphertext1)
        );
    }

    function _preimage(ExtHead memory h) internal view returns (bytes memory) {
        return abi.encode(
            block.chainid,
            address(this),
            h.recipient,
            h.executor,
            h.withdraw0,
            h.withdraw1,
            h.fee,
            h.feeSlot,
            h.gasDrop,
            h.validAfter,
            h.deadline,
            h.ciphertextHash0,
            h.ciphertextHash1
        );
    }

    function _exitWords(Exit calldata x) internal pure returns (bytes memory) {
        return abi.encode(EXIT_TAG, x.destChainId, x.destPool, x.pB, x.carryFee, x.frontFee);
    }

    /// Big-endian 32-bit word i of `h`, mod p, in lane i (`note::bytes_to_digest`).
    function _digest(bytes32 hh) internal pure returns (uint256 d) {
        uint256 h = uint256(hh);
        for (uint256 i; i < 8; ++i) {
            d |= (((h >> (224 - 32 * i)) & M32) % P) << (32 * i);
        }
    }

    // ------------------------------------------------------------------ internals: assets, tree, hash

    function _asset(uint256 id) internal view returns (IERC20 token, uint256 depositCap, uint256 poolCap, uint256 minDep) {
        if (id != 0) {
            if (id == id1) return (token1, depositCap1, poolCap1, minDeposit1);
            if (id == id2) return (token2, depositCap2, poolCap2, minDeposit2);
            if (id == id3) return (token3, depositCap3, poolCap3, minDeposit3);
            if (id == id4) return (token4, depositCap4, poolCap4, minDeposit4);
        }
        revert UnknownAsset();
    }

    function _assetIndex(uint256 id) internal view returns (uint256) {
        if (id != 0) {
            if (id == id1) return 0;
            if (id == id2) return 1;
            if (id == id3) return 2;
            if (id == id4) return 3;
        }
        revert UnknownAsset();
    }

    function _movesMin(uint256 out, uint256 asset) internal view returns (bool) {
        if (out == 0) return false;
        (,,, uint256 m) = _asset(asset);
        return out >= m;
    }

    function _canonical(uint256 d) internal pure returns (bool ok) {
        ok = true;
        for (uint256 i; i < 8; ++i) {
            if ((d >> (32 * i)) & M32 >= P) return false;
        }
    }

    function _lanes(uint256[] memory v, uint256 at, uint256 d) internal pure {
        for (uint256 i; i < 8; ++i) {
            v[at + i] = (d >> (32 * i)) & M32;
        }
    }

    function _limbs(uint256[] memory v, uint256 at, uint256 x) internal pure {
        for (uint256 q; q < 4; ++q) {
            v[at + q] = (x >> (24 * q)) & 0xffffff;
        }
    }

    function _av(uint256 asset, uint256 value) internal pure returns (uint256 d) {
        d = asset;
        for (uint256 q; q < 4; ++q) {
            d |= ((value >> (24 * q)) & 0xffffff) << (32 * (q + 1));
        }
    }

    function _checkCiphertext(bytes calldata c) internal pure {
        if (c.length != CT_LEN && c.length != CT_LEN_MEMO) revert BadCiphertext();
    }

    function _insert(uint256 leaf, uint256 index) internal {
        uint256 node = leaf;
        uint256 l;
        while ((index >> l) & 1 == 1) {
            node = _hash(sideNodes[l], node, TAG_NODE);
            unchecked {
                ++l;
            }
        }
        sideNodes[l] = node;
    }

    function _insertPair(uint256 a, uint256 b, uint256 index) internal {
        if (index & 1 == 1) {
            _insert(a, index);
            _insert(b, index + 1);
            return;
        }
        uint256 node = _hash(a, b, TAG_NODE);
        uint256 l = 1;
        while ((index >> l) & 1 == 1) {
            node = _hash(sideNodes[l], node, TAG_NODE);
            unchecked {
                ++l;
            }
        }
        sideNodes[l] = node;
    }

    function _pushRoot(uint256 n) internal returns (uint256 seq) {
        uint256 acc;
        bool started;
        for (uint256 l; (n >> l) != 0; ++l) {
            if ((n >> l) & 1 == 1) {
                uint256 s = sideNodes[l];
                if (started) {
                    acc = _hash(s, acc, TAG_NODE);
                } else {
                    acc = s;
                    started = true;
                }
            }
        }
        seq = rootSeq + 1;
        roots[seq % ROOT_HISTORY] = acc;
        size = uint64(n);
        rootSeq = uint64(seq);
    }

    function _hash(uint256 a, uint256 b, uint256 tag) internal view returns (uint256 r) {
        address hs = hasher;
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, a)
            mstore(add(m, 32), b)
            mstore(add(m, 64), tag)
            let ok := staticcall(gas(), hs, m, 96, m, 32)
            if iszero(and(ok, eq(returndatasize(), 32))) {
                mstore(0, 0x832d9905) // HashFailed()
                revert(28, 4)
            }
            r := mload(m)
        }
    }
}
