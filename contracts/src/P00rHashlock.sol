// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {IEntrySwitch} from "./interfaces/IEntrySwitch.sol";

/// @title P00rHashlock (H)
/// @notice v0.11 (SPEC-contracts-v0.11 §2.11, DESIGN-evm-bridging §6.2): a hashlocked zZEC swap
/// between two chains. One contract per chain serves both roles; an order is a source order on
/// `srcChain` and a destination order on `dstChain`, under the same id.
/// - **Source.** The user locks `amountIn` (`lock`, or `lockWithSig` submitted by anyone).
///   `claim(o, s)` pays `o.bridger` before `t1`; `refund(o)` pays `o.user` from `t1`.
/// - **Destination.** `fill(o)` holds `amountOut` and the ETH `dropWei + tipWei`; only `o.bridger`
///   before `exclusiveUntil`. `release(o, s)` pays `o.receiver` the zZEC and the drop, the caller
///   the tip, and announces (ERC-5564) before `t2`; `reclaim(o)` pays `o.bridger` from `t2`.
/// - **Payees (R9).** Every payee is an order field, except the release tip, which goes to the
///   caller and is at most `TIP_MAX`: a copier of `s` can take only that tip.
/// - **Timelocks.** `t1 − t2 ≥ GAP[dst]` on the source; `t2 − now ≥ DECIDE + F_SELF` at the fill.
///   A lock after the signed `lockBy` reverts (v0.11.1 item 77): a late submitter of a signed
///   order can't lock the user's zZEC once no fill is possible.
/// - **Caps.** A per-order cap that governance may only raise, through a timelock (as the
///   escrow's fill cap), up to `CAP_MAX`; Σ open locks ≤ `MAX_OPEN`.
/// - **The switch.** `lock`, `lockWithSig` and `fill` check the CHAIN scope; `claim`, `refund`,
///   `release` and `reclaim` never do (exits never pause).
/// - **Signatures.** EOA ECDSA only (EIP-712); no ERC-1271.
/// Not audited; local testing only.
contract P00rHashlock is EIP712, ReentrancyGuardTransient {
    using SafeERC20 for IERC20;

    struct Order {
        uint64 srcChain;
        uint64 dstChain;
        address user;
        address bridger;
        uint96 amountIn;
        uint96 amountOut;
        uint96 dropWei;
        uint96 tipWei;
        bytes32 hash; // sha256(s), s a 32-byte preimage
        address receiver;
        bytes ephemeralPubKey;
        uint8 viewTag;
        uint64 t1;
        uint64 t2;
        uint64 exclusiveUntil;
        uint64 lockBy; // the last second a lock may happen (signed: item 77)
        uint256 nonce;
    }

    struct Config {
        IERC20 zzec;
        address announcer; // 0: no announcement
        bytes32 announcerCodehash;
        address entrySwitch; // 0: no switch
        address governance;
        uint64 capDelay;
        uint256[] dstChains; // the destinations this chain sends to, with their GAP
        uint256[] gaps;
        uint256 fSelf; // this chain's finality time F
        uint256 decide; // the user's decision time before a reveal
        uint256 capMax;
        uint256 initialCap;
        uint256 maxOpen;
        uint256 tipMax;
    }

    enum State {
        None,
        Locked,
        Claimed,
        Refunded,
        Filled,
        Released,
        Reclaimed
    }

    bytes32 public constant ORDER_TYPEHASH = keccak256(
        "Order(uint64 srcChain,uint64 dstChain,address user,address bridger,uint96 amountIn,uint96 amountOut,"
        "uint96 dropWei,uint96 tipWei,bytes32 hash,address receiver,bytes ephemeralPubKey,uint8 viewTag,"
        "uint64 t1,uint64 t2,uint64 exclusiveUntil,uint64 lockBy,uint256 nonce)"
    );
    uint8 internal constant _SWITCH_CHAIN = 1;
    uint256 public constant MAX_ROUTES = 4;
    uint256 public constant MAX_CAP_STEP = 10;
    uint256 public constant CAP_GRACE = 14 days;
    uint256 public constant SCHEME_ID = 1; // ERC-5564: secp256k1 with view tags
    uint256 public constant ANNOUNCE_GAS = 60_000;
    uint256 public constant PUSH_GAS = 10_000;
    /// @notice The most a value call can cost the caller before the callee runs (cold account,
    /// value transfer, a new account).
    uint256 internal constant _CALL_BASE = 40_000;

    IERC20 public immutable zzec;
    address public immutable announcer;
    address public immutable entrySwitch;
    address public immutable governance;
    uint64 public immutable capDelay;
    uint256 public immutable F_SELF;
    uint256 public immutable DECIDE;
    uint256 public immutable CAP_MAX;
    uint256 public immutable MAX_OPEN;
    uint256 public immutable TIP_MAX;
    uint256 internal immutable _routes;
    uint256 internal immutable _d0;
    uint256 internal immutable _d1;
    uint256 internal immutable _d2;
    uint256 internal immutable _d3;
    uint256 internal immutable _g0;
    uint256 internal immutable _g1;
    uint256 internal immutable _g2;
    uint256 internal immutable _g3;

    mapping(bytes32 id => State) public state;
    /// @notice Permit2-style nonce bitmaps: bit `nonce & 255` of word `nonce >> 8`.
    mapping(address user => mapping(uint256 word => uint256)) public nonceBitmap;
    /// @notice ETH whose push was refused, for `withdrawEth`.
    mapping(address => uint256) public owedEth;
    uint256 public totalOwedEth;
    uint256 public openLocks;
    uint256 public openFillsZzec;
    uint256 public openFillsWei;
    uint256 public fillCap;
    uint256 public pendingCap;
    uint64 public capEta;

    event Locked(bytes32 indexed id, Order o);
    event Claimed(bytes32 indexed id, bytes32 s);
    event Refunded(bytes32 indexed id);
    event Filled(bytes32 indexed id, address indexed filler, Order o);
    event Released(bytes32 indexed id, bytes32 s, address indexed caller);
    event Reclaimed(bytes32 indexed id);
    event NonceInvalidated(address indexed user, uint256 word, uint256 mask);
    event EthOwed(address indexed to, uint256 amount);
    event CapQueued(uint256 cap, uint64 eta);
    event CapRaised(uint256 from, uint256 to);

    error BadConfig();
    error BadRoute();
    error BadOrder();
    error BadTimes();
    error AboveCap();
    error OpenFull();
    error EntriesPaused();
    error BadSignature();
    error NotUser();
    error NotBridger();
    error NonceUsed();
    error BadState();
    error BadPreimage();
    error TooEarly();
    error TooLate();
    error BadValue();
    error NotGovernance();
    error BadCap();
    error AlreadyQueued();
    error NothingQueued();
    error NothingOwed();
    error EthTransferFailed();
    error LowGas();

    constructor(Config memory c) EIP712("P00rHashlock", "0.0.11") {
        uint256 n = c.dstChains.length;
        if (
            address(c.zzec) == address(0) || c.governance == address(0) || n == 0 || n > MAX_ROUTES
                || c.gaps.length != n || c.initialCap == 0 || c.initialCap > c.capMax || c.maxOpen < c.initialCap
                || c.fSelf == 0 || c.decide == 0
        ) revert BadConfig();
        if (c.announcer != address(0) && c.announcer.codehash != c.announcerCodehash) revert BadConfig();
        uint256[4] memory d;
        uint256[4] memory g;
        for (uint256 i; i < n; ++i) {
            if (c.dstChains[i] == 0 || c.dstChains[i] == block.chainid || c.gaps[i] == 0) revert BadConfig();
            for (uint256 j; j < i; ++j) {
                if (d[j] == c.dstChains[i]) revert BadConfig();
            }
            (d[i], g[i]) = (c.dstChains[i], c.gaps[i]);
        }
        (_d0, _d1, _d2, _d3) = (d[0], d[1], d[2], d[3]);
        (_g0, _g1, _g2, _g3) = (g[0], g[1], g[2], g[3]);
        _routes = n;
        zzec = c.zzec;
        announcer = c.announcer;
        entrySwitch = c.entrySwitch;
        governance = c.governance;
        capDelay = c.capDelay;
        F_SELF = c.fSelf;
        DECIDE = c.decide;
        CAP_MAX = c.capMax;
        MAX_OPEN = c.maxOpen;
        TIP_MAX = c.tipMax;
        fillCap = c.initialCap;
    }

    // ------------------------------------------------------------------ views

    function orderId(Order calldata o) public pure returns (bytes32) {
        return keccak256(abi.encode(o));
    }

    /// @notice The EIP-712 digest the user signs for `lockWithSig`.
    function lockDigest(Order calldata o) public view returns (bytes32) {
        bytes32 h = keccak256(
            bytes.concat(
                abi.encode(
                    ORDER_TYPEHASH, o.srcChain, o.dstChain, o.user, o.bridger, o.amountIn, o.amountOut, o.dropWei
                ),
                abi.encode(
                    o.tipWei,
                    o.hash,
                    o.receiver,
                    keccak256(o.ephemeralPubKey),
                    o.viewTag,
                    o.t1,
                    o.t2,
                    o.exclusiveUntil,
                    o.lockBy,
                    o.nonce
                )
            )
        );
        return _hashTypedDataV4(h);
    }

    /// @notice The minimum `t1 − t2` for orders to `dst`; 0 = not a route from here.
    function gapOf(uint256 dst) public view returns (uint256) {
        if (dst == 0) return 0;
        if (dst == _d0) return _g0;
        if (_routes > 1 && dst == _d1) return _g1;
        if (_routes > 2 && dst == _d2) return _g2;
        if (_routes > 3 && dst == _d3) return _g3;
        return 0;
    }

    function nonceUsed(address user, uint256 nonce) external view returns (bool) {
        return nonceBitmap[user][nonce >> 8] & (1 << (nonce & 255)) != 0;
    }

    // ------------------------------------------------------------------ source

    function lock(Order calldata o) external nonReentrant returns (bytes32 id) {
        if (msg.sender != o.user) revert NotUser();
        return _lock(o);
    }

    /// @notice Anyone submits the user's signed order (the bridger, repaid inside its spread).
    function lockWithSig(Order calldata o, bytes calldata sig) external nonReentrant returns (bytes32 id) {
        (address signer, ECDSA.RecoverError err,) = ECDSA.tryRecover(lockDigest(o), sig);
        if (err != ECDSA.RecoverError.NoError || signer != o.user) revert BadSignature();
        return _lock(o);
    }

    function _lock(Order calldata o) internal returns (bytes32 id) {
        if (o.srcChain != block.chainid || o.dstChain == block.chainid) revert BadRoute();
        uint256 gap = gapOf(o.dstChain);
        if (gap == 0) revert BadRoute();
        _checkOrder(o);
        if (o.t2 <= block.timestamp || uint256(o.t1) < uint256(o.t2) + gap) revert BadTimes();
        if (block.timestamp > o.lockBy) revert TooLate();
        if (o.amountIn > fillCap) revert AboveCap();
        if (openLocks + o.amountIn > MAX_OPEN) revert OpenFull();
        _entriesOpen();
        id = orderId(o);
        if (state[id] != State.None) revert BadState();
        uint256 word = o.nonce >> 8;
        uint256 bit = 1 << (o.nonce & 255);
        if (nonceBitmap[o.user][word] & bit != 0) revert NonceUsed();
        nonceBitmap[o.user][word] |= bit;
        state[id] = State.Locked;
        openLocks += o.amountIn;
        emit Locked(id, o);
        zzec.safeTransferFrom(o.user, address(this), o.amountIn);
    }

    /// @notice Anyone, with the preimage, before `t1`: pays `o.bridger`.
    function claim(Order calldata o, bytes32 s) external nonReentrant {
        bytes32 id = orderId(o);
        if (state[id] != State.Locked) revert BadState();
        if (block.timestamp >= o.t1) revert TooLate();
        if (sha256(abi.encodePacked(s)) != o.hash) revert BadPreimage();
        state[id] = State.Claimed;
        openLocks -= o.amountIn;
        emit Claimed(id, s);
        zzec.safeTransfer(o.bridger, o.amountIn);
    }

    /// @notice Anyone, from `t1`: pays `o.user` back.
    function refund(Order calldata o) external nonReentrant {
        bytes32 id = orderId(o);
        if (state[id] != State.Locked) revert BadState();
        if (block.timestamp < o.t1) revert TooEarly();
        state[id] = State.Refunded;
        openLocks -= o.amountIn;
        emit Refunded(id);
        zzec.safeTransfer(o.user, o.amountIn);
    }

    /// @notice The user cancels signed orders not yet locked: sets `mask` in word `word`.
    function invalidateNonces(uint256 word, uint256 mask) external {
        nonceBitmap[msg.sender][word] |= mask;
        emit NonceInvalidated(msg.sender, word, mask);
    }

    // ------------------------------------------------------------------ destination

    /// @notice The bridger's side: `amountOut` zZEC from the caller, and `dropWei + tipWei` ETH.
    /// Only `o.bridger` before `exclusiveUntil`. Either way, `reclaim` pays `o.bridger` (R9).
    function fill(Order calldata o) external payable nonReentrant returns (bytes32 id) {
        if (o.dstChain != block.chainid || o.srcChain == block.chainid) revert BadRoute();
        _checkOrder(o);
        if (block.timestamp < o.exclusiveUntil && msg.sender != o.bridger) revert NotBridger();
        if (uint256(o.t2) < block.timestamp + DECIDE + F_SELF) revert BadTimes();
        if (o.amountOut > fillCap) revert AboveCap();
        if (msg.value != uint256(o.dropWei) + o.tipWei) revert BadValue();
        _entriesOpen();
        id = orderId(o);
        if (state[id] != State.None) revert BadState();
        state[id] = State.Filled;
        openFillsZzec += o.amountOut;
        openFillsWei += msg.value;
        emit Filled(id, msg.sender, o);
        zzec.safeTransferFrom(msg.sender, address(this), o.amountOut);
    }

    /// @notice Anyone, with the preimage, before `t2`: pays `o.receiver` the zZEC and the drop,
    /// the caller the tip, and announces the stealth payment.
    function release(Order calldata o, bytes32 s) external nonReentrant {
        bytes32 id = orderId(o);
        if (state[id] != State.Filled) revert BadState();
        if (block.timestamp >= o.t2) revert TooLate();
        if (sha256(abi.encodePacked(s)) != o.hash) revert BadPreimage();
        state[id] = State.Released;
        openFillsZzec -= o.amountOut;
        openFillsWei -= uint256(o.dropWei) + o.tipWei;
        emit Released(id, s, msg.sender);
        zzec.safeTransfer(o.receiver, o.amountOut);
        _pushEth(o.receiver, o.dropWei);
        _pushEth(msg.sender, o.tipWei);
        _announce(o);
    }

    /// @notice Anyone, from `t2`: pays `o.bridger` the zZEC and the ETH back.
    function reclaim(Order calldata o) external nonReentrant {
        bytes32 id = orderId(o);
        if (state[id] != State.Filled) revert BadState();
        if (block.timestamp < o.t2) revert TooEarly();
        state[id] = State.Reclaimed;
        openFillsZzec -= o.amountOut;
        openFillsWei -= uint256(o.dropWei) + o.tipWei;
        emit Reclaimed(id);
        zzec.safeTransfer(o.bridger, o.amountOut);
        _pushEth(o.bridger, uint256(o.dropWei) + o.tipWei);
    }

    function withdrawEth(address payable to) external nonReentrant {
        uint256 a = owedEth[msg.sender];
        if (a == 0) revert NothingOwed();
        owedEth[msg.sender] = 0;
        totalOwedEth -= a;
        (bool ok,) = to.call{value: a}("");
        if (!ok) revert EthTransferFailed();
    }

    // ------------------------------------------------------------------ the cap

    /// @notice Governance queues a raise of the per-order cap: above the current one, at most
    /// `MAX_CAP_STEP` times it, at most `CAP_MAX`. It can never lower it.
    function queueCap(uint256 cap) external {
        if (msg.sender != governance) revert NotGovernance();
        if (capEta != 0) revert AlreadyQueued();
        _checkCap(cap);
        uint64 eta = uint64(block.timestamp) + capDelay;
        (pendingCap, capEta) = (cap, eta);
        emit CapQueued(cap, eta);
    }

    /// @notice Anyone runs a queued raise once its delay has passed, within `CAP_GRACE`.
    function executeCap() external {
        uint64 eta = capEta;
        if (eta == 0) revert NothingQueued();
        if (block.timestamp < eta) revert TooEarly();
        uint256 cap = pendingCap;
        (pendingCap, capEta) = (0, 0);
        if (block.timestamp > uint256(eta) + CAP_GRACE) return; // expired: dropped
        _checkCap(cap);
        emit CapRaised(fillCap, cap);
        fillCap = cap;
    }

    // ------------------------------------------------------------------ internals

    function _checkOrder(Order calldata o) internal view {
        if (
            o.user == address(0) || o.bridger == address(0) || o.receiver == address(0) || o.hash == bytes32(0)
                || o.amountIn == 0 || o.amountOut == 0 || o.tipWei > TIP_MAX
        ) revert BadOrder();
    }

    function _checkCap(uint256 cap) internal view {
        uint256 cur = fillCap;
        if (cap <= cur || cap > CAP_MAX || cap > cur * MAX_CAP_STEP) revert BadCap();
    }

    function _entriesOpen() internal view {
        if (entrySwitch != address(0) && !IEntrySwitch(entrySwitch).isOpen(_SWITCH_CHAIN)) revert EntriesPaused();
    }

    /// @dev A fixed-gas push that copies no return data; a refused push is owed for `withdrawEth`.
    /// A caller can't starve it (the 63/64 rule) to turn a push into a debt: too little gas reverts.
    function _pushEth(address to, uint256 amount) internal {
        if (amount == 0) return;
        if (gasleft() < _CALL_BASE + (PUSH_GAS * 64) / 63) revert LowGas();
        bool ok;
        assembly ("memory-safe") {
            ok := call(PUSH_GAS, to, amount, 0, 0, 0, 0)
        }
        if (!ok) {
            owedEth[to] += amount;
            totalOwedEth += amount;
            emit EthOwed(to, amount);
        }
    }

    /// @dev ERC-5564 `announce`, fixed gas, its failure ignored: a release never waits on a broken
    /// announcer. A copier of `s` can't starve it (the 63/64 rule) to hide the payment from the
    /// receiver's scan: too little gas reverts the release.
    function _announce(Order calldata o) internal {
        address a = announcer;
        if (a == address(0)) return;
        if (gasleft() < _CALL_BASE + (ANNOUNCE_GAS * 64) / 63) revert LowGas();
        bytes memory data = abi.encodeWithSignature(
            "announce(uint256,address,bytes,bytes)", SCHEME_ID, o.receiver, o.ephemeralPubKey, abi.encodePacked(o.viewTag)
        );
        assembly ("memory-safe") {
            pop(call(ANNOUNCE_GAS, a, 0, add(data, 0x20), mload(data), 0, 0))
        }
    }
}
