// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {IERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Permit.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";

/// @dev The part of a private pool (`PrivatePool`, `PrivatePoolLazyRoot`) the relay uses.
interface IPoolDeposit {
    function deposit(uint32 assetId, uint96 amount, uint256 p, bytes calldata ciphertext)
        external
        returns (uint256 commitment, uint256 leafIndex);
    function assetToken(uint256 assetId) external view returns (IERC20 token);
}

/// @title DepositRelay: a relayed first deposit into a private pool, the pool unchanged.
/// @notice For a user with no ETH (decided 2026-11-29, `MODEL-contract-options-v0.1.md` c1';
/// spec v0.11.1 item 108). The owner signs two EIP-712 messages with its EOA key: a `Deposit`
/// to this contract, and the token's EIP-2612 permit for amount + fee. Any relayer sends one
/// transaction: the relay pulls amount + fee from the owner, deposits `amount` into the pool as
/// itself (the note is the owner's: the pool binds it to `p`, not to the sender) and pays the
/// relayer `fee` of the same token. The owner's signature fixes the pool, asset, amount, fee,
/// note, ciphertext, executor and deadline, so the relayer chooses nothing.
///
/// - ECDSA only (`ECDSA.tryRecover`): no ERC-1271, no smart accounts, no paymaster.
/// - It holds nothing between transactions: every call ends with the relay's balance of the
///   token where it began, or reverts.
/// - No owner, no pause, no upgrade, no fee of its own. The pool's entry checks (its switch
///   scope, caps, the field and ciphertext checks) apply unchanged: the relay is just a depositor.
/// - The permit is tried, not required: a permit someone already used (front-run) leaves the
///   allowance it set, and a token without a permit needs the owner's `approve`.
contract DepositRelay is EIP712, ReentrancyGuardTransient {
    using SafeERC20 for IERC20;

    struct SignedDeposit {
        address owner;
        address pool;
        uint32 assetId;
        uint96 amount;
        uint96 fee;
        uint256 p;
        address executor; // 0: any relayer
        uint256 nonce; // a bit in the owner's bitmap, any order
        uint64 deadline;
    }

    struct Permit {
        uint256 value; // 0: no permit
        uint256 deadline;
        uint8 v;
        bytes32 r;
        bytes32 s;
    }

    bytes32 public constant DEPOSIT_TYPEHASH = keccak256(
        "Deposit(address owner,address pool,uint32 assetId,uint96 amount,uint96 fee,uint256 p,bytes32 ciphertext,address executor,uint256 nonce,uint64 deadline)"
    );

    /// owner => word => used nonce bits (nonce >> 8 selects the word, nonce & 255 the bit)
    mapping(address => mapping(uint256 => uint256)) public nonceBitmap;

    event RelayedDeposit(
        address indexed owner,
        address indexed pool,
        uint32 assetId,
        uint96 amount,
        uint96 fee,
        address indexed relayer,
        uint256 nonce,
        uint256 commitment
    );
    event NoncesInvalidated(address indexed owner, uint256 word, uint256 mask);

    error Expired();
    error NotExecutor();
    error BadSignature();
    error NonceUsed();
    error BadBalance();

    constructor() EIP712("p00rtal-deposit-relay", "0.0.11") {}

    /// @notice Deposit for `d.owner` as it signed. Only `d.executor` when set; before
    /// `d.deadline`; each nonce once. Returns the pool's note commitment and leaf index.
    function depositFor(SignedDeposit calldata d, bytes calldata ciphertext, bytes calldata sig, Permit calldata pm)
        external
        nonReentrant
        returns (uint256 commitment, uint256 leafIndex)
    {
        if (block.timestamp > d.deadline) revert Expired();
        if (d.executor != address(0) && msg.sender != d.executor) revert NotExecutor();
        (address rec, ECDSA.RecoverError err,) = ECDSA.tryRecover(_digest(d, keccak256(ciphertext)), sig);
        if (err != ECDSA.RecoverError.NoError || rec != d.owner) revert BadSignature();
        uint256 bit = 1 << (d.nonce & 255);
        uint256 word = nonceBitmap[d.owner][d.nonce >> 8];
        if (word & bit != 0) revert NonceUsed();
        nonceBitmap[d.owner][d.nonce >> 8] = word | bit;

        IERC20 t = IPoolDeposit(d.pool).assetToken(d.assetId);
        if (pm.value != 0) {
            // a front-run permit has already set the allowance; the pull below decides
            try IERC20Permit(address(t)).permit(d.owner, address(this), pm.value, pm.deadline, pm.v, pm.r, pm.s) {}
                catch {}
        }
        uint256 before = t.balanceOf(address(this));
        uint256 total = uint256(d.amount) + d.fee;
        t.safeTransferFrom(d.owner, address(this), total);
        if (t.balanceOf(address(this)) - before != total) revert BadBalance();
        t.forceApprove(d.pool, d.amount);
        (commitment, leafIndex) = IPoolDeposit(d.pool).deposit(d.assetId, d.amount, d.p, ciphertext);
        t.forceApprove(d.pool, 0);
        if (d.fee != 0) t.safeTransfer(msg.sender, d.fee);
        if (t.balanceOf(address(this)) != before) revert BadBalance();
        emit RelayedDeposit(d.owner, d.pool, d.assetId, d.amount, d.fee, msg.sender, d.nonce, commitment);
    }

    /// @notice Burn nonces before they are used (the owner's own transaction; it needs ETH).
    function invalidateNonces(uint256 word, uint256 mask) external {
        nonceBitmap[msg.sender][word] |= mask;
        emit NoncesInvalidated(msg.sender, word, mask);
    }

    /// @notice Whether `owner`'s `nonce` is used.
    function nonceUsed(address owner, uint256 nonce) external view returns (bool) {
        return nonceBitmap[owner][nonce >> 8] & (1 << (nonce & 255)) != 0;
    }

    /// @notice The EIP-712 digest the owner signs for `d` with this ciphertext.
    function digestOf(SignedDeposit calldata d, bytes calldata ciphertext) external view returns (bytes32) {
        return _digest(d, keccak256(ciphertext));
    }

    function _digest(SignedDeposit calldata d, bytes32 ct) internal view returns (bytes32) {
        return _hashTypedDataV4(
            keccak256(
                abi.encode(
                    DEPOSIT_TYPEHASH,
                    d.owner,
                    d.pool,
                    d.assetId,
                    d.amount,
                    d.fee,
                    d.p,
                    ct,
                    d.executor,
                    d.nonce,
                    d.deadline
                )
            )
        );
    }
}
