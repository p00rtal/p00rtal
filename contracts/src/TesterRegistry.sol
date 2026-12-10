// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {ClaimCommitment} from "./lib/ClaimCommitment.sol";

/// @title TesterRegistry: worker keys commit to a hidden mainnet claim address (Sepolia).
/// @notice Each worker key keeps one record: `claimCommitment = keccak256(abi.encode(claimAddress,
/// salt))`. Registration alone earns nothing: the mainnet amounts come from measured work keyed by
/// the worker key, computed off-chain with house bots excluded (TOKENOMICS §7). The registry only
/// tells us where a key's reward goes, without telling anyone (us included) the address before the
/// claim reveals it in `TestnetCommitClaim`.
///
/// - **Anyone submits.** The record is authorised by an EIP-712 signature of `workerKey`, so the
///   worker, our relay or the applicant can send the transaction; the signer needs no Sepolia ETH.
/// - **Newest nonce wins.** An update needs a strictly higher `nonce` than the stored one, so the
///   final record is the highest-nonce signature submitted, whatever the order of submission.
///   Signing `nonce = type(uint64).max` therefore seals the record early.
/// - **Frozen at `freezeAt`.** No record changes from then on; the state is the airdrop snapshot.
/// - **EOA keys only** (`ecrecover`, low-s, no ERC-1271): worker keys are the hot keys that sign
///   check-ins and fills, and the work stats are keyed by them. EIP-7702 delegated EOAs still sign.
/// - **Optionally a shielded address too** (item 120): the commitment may fold a shielded Zcash
///   address into its salt (`commitmentOfBoth`); the record is the same 32 bytes, so nobody can
///   tell from the chain whether one was left. Either address may be absent.
/// - No owner, no upgrade, no ETH, no contact data, IPs, or Zcash addresses in the clear.
contract TesterRegistry is EIP712 {
    bytes32 public constant REGISTER_TYPEHASH =
        keccak256("Register(address workerKey,bytes32 claimCommitment,uint64 nonce,uint64 deadline)");

    uint64 public immutable freezeAt;

    struct Record {
        bytes32 claimCommitment;
        uint64 nonce;
    }

    mapping(address workerKey => Record) internal _records;
    /// @notice Published house keys: they can't register.
    mapping(address workerKey => bool) public isExcluded;
    uint256 public immutable excludedCount;

    /// @notice One per accepted signature. The latest event of a key (highest `nonce`) is its record.
    event Registered(address indexed workerKey, bytes32 indexed claimCommitment, uint64 nonce);
    event ExcludedKey(address indexed workerKey);

    error BadParams();
    error Frozen();
    error Expired();
    error StaleNonce();
    error BadSignature();
    error Excluded();

    constructor(uint64 freezeAt_, address[] memory excluded_) EIP712("p00rtal-tester-registry", "1") {
        if (freezeAt_ <= block.timestamp) revert BadParams();
        freezeAt = freezeAt_;
        for (uint256 i; i < excluded_.length; ++i) {
            if (excluded_[i] == address(0)) revert BadParams();
            isExcluded[excluded_[i]] = true;
            emit ExcludedKey(excluded_[i]);
        }
        excludedCount = excluded_.length;
    }

    /// @notice Set `workerKey`'s commitment, authorised by `sig` (EIP-712 `Register`, signed by
    /// `workerKey`). Callable by anyone until `freezeAt`.
    function register(address workerKey, bytes32 claimCommitment, uint64 nonce, uint64 deadline, bytes calldata sig)
        external
    {
        if (block.timestamp >= freezeAt) revert Frozen();
        if (block.timestamp > deadline) revert Expired();
        if (workerKey == address(0) || claimCommitment == bytes32(0)) revert BadParams();
        if (isExcluded[workerKey]) revert Excluded();
        Record storage r = _records[workerKey];
        if (nonce <= r.nonce) revert StaleNonce();
        (address signer, ECDSA.RecoverError err,) =
            ECDSA.tryRecover(registerDigest(workerKey, claimCommitment, nonce, deadline), sig);
        if (err != ECDSA.RecoverError.NoError || signer != workerKey) revert BadSignature();
        r.claimCommitment = claimCommitment;
        r.nonce = nonce;
        emit Registered(workerKey, claimCommitment, nonce);
    }

    /// @notice The current record of `workerKey` (zero if it never registered).
    function recordOf(address workerKey) external view returns (bytes32 claimCommitment, uint64 nonce) {
        Record storage r = _records[workerKey];
        return (r.claimCommitment, r.nonce);
    }

    /// @notice The EIP-712 digest `workerKey` signs (bound to this chain id and this contract).
    function registerDigest(address workerKey, bytes32 claimCommitment, uint64 nonce, uint64 deadline)
        public
        view
        returns (bytes32)
    {
        return _hashTypedDataV4(keccak256(abi.encode(REGISTER_TYPEHASH, workerKey, claimCommitment, nonce, deadline)));
    }

    // forge-lint: disable-next-line(mixed-case-function) -- the conventional EIP-712 getter name
    function DOMAIN_SEPARATOR() external view returns (bytes32) {
        return _domainSeparatorV4();
    }

    /// @notice Helper for clients: the commitment to `claimAddress` under `salt`.
    function commitmentOf(address claimAddress, bytes32 salt) external pure returns (bytes32) {
        return ClaimCommitment.commit(claimAddress, salt);
    }

    /// @notice Helper for clients (item 120): the commitment to `claimAddress` and a shielded
    /// address (its string's bytes) under `salt`. Empty `shieldedAddress` = `commitmentOf`; no EVM
    /// address = `claimAddress` 0. The EVM claim reveals `shieldedSaltOf(salt, shieldedAddress)`.
    function commitmentOfBoth(address claimAddress, bytes calldata shieldedAddress, bytes32 salt)
        external
        pure
        returns (bytes32)
    {
        return ClaimCommitment.commitBoth(claimAddress, shieldedAddress, salt);
    }

    /// @notice The salt the EVM claim reveals when a shielded address is committed too.
    function shieldedSaltOf(bytes32 salt, bytes calldata shieldedAddress) external pure returns (bytes32) {
        return ClaimCommitment.shieldedSalt(salt, shieldedAddress);
    }

    function frozen() external view returns (bool) {
        return block.timestamp >= freezeAt;
    }
}
