// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {OneTimeReceiver, IOneTimeReceiverFactory} from "./OneTimeReceiver.sol";

/// @notice The p00l deposit path (`PrivatePoolV2`, `PrivatePoolV2Split`, `PrivatePoolV2X`).
interface IP00lDeposit {
    function deposit(uint32 assetId, uint96 amount, uint256 p, bytes calldata ciphertext)
        external
        returns (uint256 commitment, uint256 leafIndex);
    function assetToken(uint256 assetId) external view returns (address);
}

/// @notice WETH9's wrap.
interface IWrappedEth {
    function deposit() external payable;
}

/// @title OneTimeReceiverFactory: fresh 0x addresses that pay into a p00l note.
/// @notice LOCAL TESTING PROTOTYPE. Design: docs/DESIGN-p00rnames-v0.2.md §6. A `Receiver` names a
/// chain, a p00l, the note's recipient part `p = h(pk, blinding, P)` (the owner's key, hidden by a
/// fresh blinding), the hash of a fixed note ciphertext, a recovery key and a fee rate. Its address
/// is `CREATE2(this, hashStruct(Receiver), keccak256(OneTimeReceiver creation code))`: changing any
/// field changes the address. So:
/// - **`sweep` is permissionless and cannot redirect.** Anyone holding the `Receiver` (and its
///   ciphertext) may call it; the balance becomes one p00l deposit with exactly that `p` and that
///   ciphertext, and the pool itself computes `cm = h(av, h(p, leafIndex, R), CM)` from the public
///   amount: nothing amount-dependent has to be known when the address is made. The caller earns
///   `feeBps` of the amount (at most 1 %), in the swept asset. A copy of the transaction only moves
///   who earns the fee.
/// - **The note ciphertext is a template** made with the address: plaintext `0x03 ‖ asset 0 ‖ value 0
///   ‖ rseed`, encrypted (ML-KEM-768 + X25519) to the owner's p00l address; the owner's wallet takes
///   the asset and amount from the `Deposited` event and checks the commitment (§6.3).
/// - **ETH**: if `weth` is set and the p00l lists it, a sweep naming that asset wraps the ETH too.
///   ETH that arrives with another asset's sweep is held here for the receiver (`heldEth`) until a
///   WETH sweep or a recovery.
/// - **`recover`**: the recovery key's EIP-712 `Recover` signature moves one token's balance, all
///   ETH and the held ETH to an address it names. For what no p00l takes: unlisted or
///   fee-on-transfer tokens, amounts outside the p00l's limits, ETH without WETH, a payment on the
///   wrong chain (recovery does not check `chainId`, so it works wherever this factory has the same
///   address).
/// No owner, no admin, no pause, no upgrade. Holds nothing between transactions but `heldEth`.
contract OneTimeReceiverFactory is IOneTimeReceiverFactory, EIP712, ReentrancyGuardTransient {
    using SafeERC20 for IERC20;

    bytes32 public constant RECEIVER_TYPEHASH =
        keccak256("Receiver(uint256 chainId,address pool,uint256 p,bytes32 ctHash,address recovery,uint16 feeBps)");
    bytes32 public constant RECOVER_TYPEHASH =
        keccak256("Recover(address receiver,address token,address to,uint64 nonce,uint64 deadline)");
    /// @notice The highest sweep fee a receiver may name: 1 %.
    uint16 public constant MAX_FEE_BPS = 100;
    uint256 internal constant BPS = 10_000;

    struct Receiver {
        uint256 chainId;
        address pool;
        /// @dev The note's recipient part, a packed 8-lane BabyBear digest.
        uint256 p;
        /// @dev keccak256 of the template ciphertext (1,185 or 1,697 bytes) every sweep sends.
        bytes32 ctHash;
        /// @dev The EOA whose `Recover` signature releases what cannot be swept.
        address recovery;
        uint16 feeBps;
    }

    /// @notice WETH9 for ETH sweeps (0: ETH is only recoverable).
    address public immutable weth;
    /// @notice keccak256 of `OneTimeReceiver`'s creation code.
    bytes32 public immutable RECEIVER_CODE_HASH;

    mapping(address receiver => uint256) public heldEth;
    mapping(address receiver => uint64) public recoverNonce;

    address internal transient _pendingToken;
    address internal transient _pendingTo;

    event Swept(
        address indexed receiver,
        uint32 indexed assetId,
        uint256 amount,
        uint256 fee,
        uint256 commitment,
        uint256 leafIndex,
        address sweeper
    );
    event EthHeld(address indexed receiver, uint256 amount);
    event Recovered(address indexed receiver, address token, address to, uint256 tokenAmount, uint256 ethAmount);

    error WrongChain();
    error FeeTooHigh();
    error WrongCiphertext();
    error NothingToSweep();
    error TooMuch();
    error Expired();
    error StaleNonce();
    error BadSignature();
    error BadParams();
    error EthSendFailed();
    error PoolDidNotPull();

    constructor(address weth_) EIP712("p00rtal-one-time-receiver", "1") {
        if (weth_ != address(0) && weth_.code.length == 0) revert BadParams();
        weth = weth_;
        RECEIVER_CODE_HASH = keccak256(type(OneTimeReceiver).creationCode);
    }

    // ------------------------------------------------------------------ addresses

    /// @notice The CREATE2 salt of a receiver: its EIP-712 struct hash.
    function saltOf(Receiver calldata r) public pure returns (bytes32) {
        return keccak256(abi.encode(RECEIVER_TYPEHASH, r.chainId, r.pool, r.p, r.ctHash, r.recovery, r.feeBps));
    }

    /// @notice The receiver's 0x address (deployed or not).
    function addressOf(Receiver calldata r) public view returns (address) {
        return address(
            uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), saltOf(r), RECEIVER_CODE_HASH))))
        );
    }

    /// @inheritdoc IOneTimeReceiverFactory
    function pending() external view returns (address token, address to) {
        return (_pendingToken, _pendingTo);
    }

    // ------------------------------------------------------------------ sweep

    /// @notice Deposit the receiver's whole balance of `assetId`'s token (and, for the WETH asset,
    /// its ETH) into `r.pool` as one note with recipient part `r.p` and ciphertext `ct`; pay the
    /// caller `r.feeBps` of it. Anyone may call.
    function sweep(Receiver calldata r, uint32 assetId, bytes calldata ct)
        external
        nonReentrant
        returns (uint256 commitment, uint256 leafIndex, uint256 fee)
    {
        if (r.chainId != block.chainid) revert WrongChain();
        if (r.feeBps > MAX_FEE_BPS) revert FeeTooHigh();
        if (keccak256(ct) != r.ctHash) revert WrongCiphertext();
        address token = IP00lDeposit(r.pool).assetToken(assetId);
        address recv = addressOf(r);

        uint256 tokenBefore = IERC20(token).balanceOf(address(this));
        uint256 ethBefore = address(this).balance;
        _open(r, token, address(this));
        uint256 amount = IERC20(token).balanceOf(address(this)) - tokenBefore;
        uint256 eth = address(this).balance - ethBefore;

        if (eth != 0) {
            heldEth[recv] += eth;
            emit EthHeld(recv, eth);
        }
        if (token == weth && weth != address(0)) {
            uint256 h = heldEth[recv];
            if (h != 0) {
                heldEth[recv] = 0;
                IWrappedEth(weth).deposit{value: h}();
                amount += h;
            }
        }
        if (amount == 0) revert NothingToSweep();
        fee = amount * r.feeBps / BPS;
        uint256 net = amount - fee;
        if (net > type(uint96).max) revert TooMuch();

        // F-02 (audit 2026-12-08): the pool must pull exactly `net`, and no allowance outlives the
        // call. A pool that does not pull reverts the sweep: the funds stay at the receiver's
        // address, in `recover`'s reach.
        uint256 held = IERC20(token).balanceOf(address(this));
        IERC20(token).forceApprove(r.pool, net);
        // forge-lint: disable-next-line(unsafe-typecast) -- checked against uint96 above
        (commitment, leafIndex) = IP00lDeposit(r.pool).deposit(assetId, uint96(net), r.p, ct);
        if (IERC20(token).balanceOf(address(this)) + net != held) revert PoolDidNotPull();
        IERC20(token).forceApprove(r.pool, 0);
        if (fee != 0) IERC20(token).safeTransfer(msg.sender, fee);
        emit Swept(recv, assetId, net, fee, commitment, leafIndex, msg.sender);
    }

    // ------------------------------------------------------------------ recover

    /// @notice What `r.recovery` signs to release `token` (0: ETH only) and all ETH to `to`.
    function recoverDigest(address receiver, address token, address to, uint64 nonce, uint64 deadline)
        public
        view
        returns (bytes32)
    {
        return _hashTypedDataV4(keccak256(abi.encode(RECOVER_TYPEHASH, receiver, token, to, nonce, deadline)));
    }

    /// @notice Release `token`'s balance, all ETH at the address and its held ETH to `to`, on the
    /// recovery key's signature. Anyone may submit it. Works on any chain this factory lives on.
    function recover(Receiver calldata r, address token, address to, uint64 nonce, uint64 deadline, bytes calldata sig)
        external
        nonReentrant
    {
        address recv = addressOf(r);
        // F-01 (audit 2026-12-08): never to the receiver itself (EIP-6780 self-beneficiary burns its ETH).
        if (to == address(0) || to == address(this) || to == recv) revert BadParams();
        if (block.timestamp > deadline) revert Expired();
        if (nonce <= recoverNonce[recv]) revert StaleNonce();
        (address s, ECDSA.RecoverError err,) = ECDSA.tryRecover(recoverDigest(recv, token, to, nonce, deadline), sig);
        if (err != ECDSA.RecoverError.NoError || s != r.recovery || s == address(0)) revert BadSignature();
        recoverNonce[recv] = nonce;

        uint256 tokenAmount = token == address(0) ? 0 : IERC20(token).balanceOf(recv);
        uint256 ethAmount = recv.balance;
        _open(r, token, to);
        uint256 h = heldEth[recv];
        if (h != 0) {
            heldEth[recv] = 0;
            ethAmount += h;
            (bool ok,) = to.call{value: h}("");
            if (!ok) revert EthSendFailed();
        }
        emit Recovered(recv, token, to, tokenAmount, ethAmount);
    }

    // ------------------------------------------------------------------ internals

    /// Create the receiver for one transaction: it moves `token` and its ETH to `to` and is gone.
    function _open(Receiver calldata r, address token, address to) internal {
        _pendingToken = token;
        _pendingTo = to;
        new OneTimeReceiver{salt: saltOf(r)}();
        _pendingToken = address(0);
        _pendingTo = address(0);
    }
}
