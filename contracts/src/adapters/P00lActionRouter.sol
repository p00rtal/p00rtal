// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {OneTimeReceiver, IOneTimeReceiverFactory} from "../names/OneTimeReceiver.sol";
import {IP00lDeposit} from "../names/OneTimeReceiverFactory.sol";
import {IP00lAction} from "./IP00lAction.sol";

/// @title P00lActionRouter: a p00l exit that takes one step in another protocol and comes back.
/// @notice LOCAL TESTING PROTOTYPE, unaudited (docs/RESEARCH-p00ls-composability-aave-v0.1.md §5).
/// The p00l's exits cannot call a contract with data (`transactPart2` only transfers to
/// `recipient`), and need not: the recipient is an **intent address**,
/// `CREATE2(this, hashStruct(Intent), keccak256(OneTimeReceiver creation code))`. An `Intent` names
/// the chain, the p00l, the asset that leaves, the action and the keccak256 of its data, the asset
/// that comes back and its least amount (`minOut`), a deadline, and the new note's recipient part
/// `p` and template ciphertext. The proof binds `recipient` through `extHash`, so the exit is
/// bound to the intent, and changing any field changes the address. Then:
/// - **`execute`** (anyone, by the deadline): the intent address's balance of the input moves
///   here (the one-time receiver), the caller keeps `feeBps` of it, the rest goes to the action,
///   and what comes back (at least `minOut`) becomes **one p00l deposit with exactly `p` and that
///   ciphertext**. Nobody can redirect it; a copy of the transaction only moves who earns the fee.
/// - **`bounce`** (anyone, after the deadline): the input goes back into the same p00l as a note
///   to the same `p`, for when the protocol is paused or frozen, or the rate moved under `minOut`.
///   No key is needed to get the value back, and nothing leaves the p00l's world to an address.
/// This is the same construction as `OneTimeReceiverFactory` (p00rnames), with an action between
/// the receiver and the deposit. No owner, no admin, no pause, no upgrade; holds nothing between
/// transactions.
contract P00lActionRouter is IOneTimeReceiverFactory, ReentrancyGuardTransient {
    using SafeERC20 for IERC20;

    bytes32 public constant INTENT_TYPEHASH = keccak256(
        "Intent(uint256 chainId,address pool,uint32 assetIn,address action,bytes32 dataHash,uint32 assetOut,uint256 minOut,uint64 deadline,uint256 p,bytes32 ctHash,uint16 feeBps)"
    );
    /// @notice The highest executor fee an intent may name: 1 %.
    uint16 public constant MAX_FEE_BPS = 100;
    uint256 internal constant BPS = 10_000;

    struct Intent {
        uint256 chainId;
        address pool;
        /// @dev The p00l asset id the exit pays out (the action's input).
        uint32 assetIn;
        address action;
        /// @dev keccak256 of the action's `data`.
        bytes32 dataHash;
        /// @dev The p00l asset id the action's output is deposited as.
        uint32 assetOut;
        /// @dev The least output, in `assetOut` base units, after the fee.
        uint256 minOut;
        /// @dev Last second `execute` may run; `bounce` only after it.
        uint64 deadline;
        /// @dev The new note's recipient part `h(pk, blinding, P)`, a packed 8-lane digest.
        uint256 p;
        /// @dev keccak256 of the template note ciphertext every deposit of this intent sends.
        bytes32 ctHash;
        uint16 feeBps;
    }

    bytes32 public immutable RECEIVER_CODE_HASH;

    address internal transient _pendingToken;

    event Executed(
        address indexed intentAddress,
        address indexed action,
        uint256 amountIn,
        uint256 amountOut,
        uint256 fee,
        uint256 commitment,
        uint256 leafIndex,
        address executor
    );
    event Bounced(address indexed intentAddress, uint256 amount, uint256 fee, uint256 commitment, uint256 leafIndex);

    error WrongChain();
    error FeeTooHigh();
    error WrongCiphertext();
    error WrongData();
    error SameAsset();
    error Expired();
    error NotExpired();
    error NothingToMove();
    error BelowMinOut();
    error TooMuch();
    error PoolDidNotPull();

    constructor() {
        RECEIVER_CODE_HASH = keccak256(type(OneTimeReceiver).creationCode);
    }

    // ------------------------------------------------------------------ addresses

    function saltOf(Intent calldata it) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                INTENT_TYPEHASH,
                it.chainId,
                it.pool,
                it.assetIn,
                it.action,
                it.dataHash,
                it.assetOut,
                it.minOut,
                it.deadline,
                it.p,
                it.ctHash,
                it.feeBps
            )
        );
    }

    /// @notice The intent's address: the exit's `recipient` (deployed or not; it never holds code
    /// after a transaction).
    function addressOf(Intent calldata it) public view returns (address) {
        return address(
            uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), saltOf(it), RECEIVER_CODE_HASH))))
        );
    }

    /// @inheritdoc IOneTimeReceiverFactory
    function pending() external view returns (address token, address to) {
        return (_pendingToken, _pendingToken == address(0) ? address(0) : address(this));
    }

    // ------------------------------------------------------------------ execute / bounce

    /// @notice Run the intent: the input at its address, through the action, back into the p00l
    /// as one note to `it.p`. Anyone may call, until `it.deadline`.
    function execute(Intent calldata it, bytes calldata data, bytes calldata ct)
        external
        nonReentrant
        returns (uint256 amountOut, uint256 commitment, uint256 leafIndex)
    {
        _checkIntent(it, ct);
        if (keccak256(data) != it.dataHash) revert WrongData();
        if (block.timestamp > it.deadline) revert Expired();
        if (it.assetIn == it.assetOut) revert SameAsset();
        IERC20 tokenIn = IERC20(IP00lDeposit(it.pool).assetToken(it.assetIn));
        IERC20 tokenOut = IERC20(IP00lDeposit(it.pool).assetToken(it.assetOut));

        uint256 amountIn = _pull(it, tokenIn);
        uint256 fee = amountIn * it.feeBps / BPS;
        uint256 net = amountIn - fee;

        uint256 outBefore = tokenOut.balanceOf(address(this));
        tokenIn.safeTransfer(it.action, net);
        IP00lAction(it.action).act(address(tokenIn), address(tokenOut), net, data);
        amountOut = tokenOut.balanceOf(address(this)) - outBefore;
        if (amountOut < it.minOut || amountOut == 0) revert BelowMinOut();

        (commitment, leafIndex) = _deposit(it, tokenOut, it.assetOut, amountOut, ct);
        if (fee != 0) tokenIn.safeTransfer(msg.sender, fee);
        emit Executed(addressOf(it), it.action, amountIn, amountOut, fee, commitment, leafIndex, msg.sender);
    }

    /// @notice After the deadline: the input at the intent's address goes back into the p00l as
    /// one note of `it.assetIn` to `it.p` (the caller keeps `feeBps`). Anyone may call.
    function bounce(Intent calldata it, bytes calldata ct)
        external
        nonReentrant
        returns (uint256 commitment, uint256 leafIndex)
    {
        _checkIntent(it, ct);
        if (block.timestamp <= it.deadline) revert NotExpired();
        IERC20 tokenIn = IERC20(IP00lDeposit(it.pool).assetToken(it.assetIn));
        uint256 amount = _pull(it, tokenIn);
        uint256 fee = amount * it.feeBps / BPS;
        (commitment, leafIndex) = _deposit(it, tokenIn, it.assetIn, amount - fee, ct);
        if (fee != 0) tokenIn.safeTransfer(msg.sender, fee);
        emit Bounced(addressOf(it), amount - fee, fee, commitment, leafIndex);
    }

    // ------------------------------------------------------------------ internals

    function _checkIntent(Intent calldata it, bytes calldata ct) internal view {
        if (it.chainId != block.chainid) revert WrongChain();
        if (it.feeBps > MAX_FEE_BPS) revert FeeTooHigh();
        if (keccak256(ct) != it.ctHash) revert WrongCiphertext();
    }

    /// Move the intent address's whole balance of `token` here (create and destroy its receiver).
    function _pull(Intent calldata it, IERC20 token) internal returns (uint256 amount) {
        uint256 before = token.balanceOf(address(this));
        _pendingToken = address(token);
        new OneTimeReceiver{salt: saltOf(it)}();
        _pendingToken = address(0);
        amount = token.balanceOf(address(this)) - before;
        if (amount == 0) revert NothingToMove();
    }

    /// One p00l deposit of exactly `amount`; the pool must pull exactly that; no allowance left.
    function _deposit(Intent calldata it, IERC20 token, uint32 assetId, uint256 amount, bytes calldata ct)
        internal
        returns (uint256 commitment, uint256 leafIndex)
    {
        if (amount > type(uint96).max) revert TooMuch();
        uint256 held = token.balanceOf(address(this));
        token.forceApprove(it.pool, amount);
        // forge-lint: disable-next-line(unsafe-typecast) -- checked against uint96 above
        (commitment, leafIndex) = IP00lDeposit(it.pool).deposit(assetId, uint96(amount), it.p, ct);
        if (token.balanceOf(address(this)) + amount != held) revert PoolDidNotPull();
        token.forceApprove(it.pool, 0);
    }
}
