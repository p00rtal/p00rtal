// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

/// @title P00lKeyRegistry: where a short p00l address's ML-KEM-768 key is published, and which
/// p00l address a plain 0x address receives at.
/// @notice A p00l address version 5 (`docs/DESIGN-p00l-address-v5-v0.1.md`) is 97 bytes:
/// `0x05 ‖ pk ‖ kpk ‖ ekHash`, the owner key notes commit to, the X25519 key, and a 32-byte hash of
/// the ML-KEM-768 encapsulation key `ek` (1,184 bytes), `ekHash = keccak256("p00rPool_EKhash5" ‖ ek)`.
/// A sender needs `ek` itself (note encryption is hybrid: ML-KEM-768 + X25519), so it is published
/// here once, as event data, and every sender checks it against the hash it holds.
///
/// - **Publishing is content-addressed and open to anyone.** `publish` takes the three fields and
///   `ek`, checks the hash, and emits `KeyPublished` with `ek`, indexed by `addrHash`, the
///   keccak256 of the 97 address bytes. Storage keeps only the block it was published in
///   (`publishedAt`), so a sender finds the event with one bounded `eth_getLogs` (that block, that
///   topic). A key is published once; a second `publish` of the same address reverts.
/// - **A 0x address names its p00l address by its own signature.** `register` takes the owner's
///   EIP-712 `P00lKey` signature (`{owner, pk, kpk, ekHash, nonce, deadline}`); anyone may submit
///   it (the house executor does, so the owner needs no ETH). `registerSelf` is the same from the
///   owner's own transaction. The key is published in the same call if it is not yet (`ek` may be
///   empty when it is). Storage per owner: the address hash and the nonce, two slots.
/// - **Newest nonce wins** (as `TesterRegistry`): an update needs a strictly higher `nonce`, so a
///   signature is used once and the final record is the highest nonce submitted, in any order.
///   Rotation is a new signature with a higher nonce; there is no deletion.
/// - **What it does not check.** `ek` passing FIPS 203's encapsulation-key check is the sender's
///   (the p00l module refuses a key that fails it); here only the length and the hash.
///   Registering marks the 0x address publicly as a p00l user; what it receives stays private.
/// - **EOA keys only** (`ecrecover`, low-s, no ERC-1271). No owner, no admin, no upgrade, no ETH.
contract P00lKeyRegistry is EIP712 {
    bytes32 public constant P00L_KEY_TYPEHASH =
        keccak256("P00lKey(address owner,bytes32 pk,bytes32 kpk,bytes32 ekHash,uint64 nonce,uint64 deadline)");
    /// @notice The domain tag of `ekHash`: 16 ASCII bytes, prefixed to `ek`.
    bytes16 public constant EK_HASH_TAG = "p00rPool_EKhash5";
    /// @notice ML-KEM-768's encapsulation key length (FIPS 203).
    uint256 public constant EK_LEN = 1184;
    /// @notice The p00l address version this registry serves.
    uint8 public constant ADDRESS_VERSION = 5;
    /// BabyBear's modulus: each 32-bit lane of `pk` is below it.
    uint256 private constant P = 2013265921;

    struct Owner {
        bytes32 addrHash;
        uint64 nonce;
    }

    /// @notice The block a version-5 address's key was published in (0: not published).
    mapping(bytes32 addrHash => uint64) public publishedAt;
    mapping(address owner => Owner) internal _owners;

    /// @notice One per published key: the address's fields and the full ML-KEM-768 key.
    event KeyPublished(bytes32 indexed addrHash, bytes32 pk, bytes32 kpk, bytes32 ekHash, bytes ek);
    /// @notice One per accepted registration: `owner` now receives at the address `addrHash`.
    event Registered(address indexed owner, bytes32 indexed addrHash, uint64 nonce);

    error BadParams();
    error BadKeyLength();
    error WrongHash();
    error AlreadyPublished();
    error NotPublished();
    error Expired();
    error StaleNonce();
    error BadSignature();

    constructor() EIP712("p00rtal-p00l-key-registry", "1") {}

    // ------------------------------------------------------------------ hashes

    /// @notice `keccak256("p00rPool_EKhash5" ‖ ek)`: the hash a version-5 address carries.
    function ekHashOf(bytes calldata ek) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(EK_HASH_TAG, ek));
    }

    /// @notice keccak256 of the 97 bytes of the version-5 address `0x05 ‖ pk ‖ kpk ‖ ekHash`.
    function addrHashOf(bytes32 pk, bytes32 kpk, bytes32 ekHash) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(ADDRESS_VERSION, pk, kpk, ekHash));
    }

    /// @notice What `owner` signs for `register`.
    function p00lKeyDigest(address owner, bytes32 pk, bytes32 kpk, bytes32 ekHash, uint64 nonce, uint64 deadline)
        public
        view
        returns (bytes32)
    {
        return _hashTypedDataV4(keccak256(abi.encode(P00L_KEY_TYPEHASH, owner, pk, kpk, ekHash, nonce, deadline)));
    }

    // ------------------------------------------------------------------ writes

    /// @notice Publish the ML-KEM-768 key of the version-5 address `(pk, kpk, ekHash)`. Anyone.
    function publish(bytes32 pk, bytes32 kpk, bytes32 ekHash, bytes calldata ek) external returns (bytes32 addrHash) {
        addrHash = _fields(pk, kpk, ekHash);
        if (publishedAt[addrHash] != 0) revert AlreadyPublished();
        _publish(addrHash, pk, kpk, ekHash, ek);
    }

    /// @notice Record, on `owner`'s EIP-712 `P00lKey` signature, that `owner` receives at the
    /// version-5 address `(pk, kpk, ekHash)`; publishes `ek` if the address is not yet (else `ek`
    /// may be empty). Callable by anyone until `deadline`.
    function register(
        address owner,
        bytes32 pk,
        bytes32 kpk,
        bytes32 ekHash,
        bytes calldata ek,
        uint64 deadline,
        uint64 nonce,
        bytes calldata sig
    ) external returns (bytes32 addrHash) {
        if (block.timestamp > deadline) revert Expired();
        if (owner == address(0)) revert BadParams();
        (address signer, ECDSA.RecoverError err,) =
            ECDSA.tryRecover(p00lKeyDigest(owner, pk, kpk, ekHash, nonce, deadline), sig);
        if (err != ECDSA.RecoverError.NoError || signer != owner) revert BadSignature();
        return _register(owner, pk, kpk, ekHash, ek, nonce);
    }

    /// @notice `register` from the owner's own transaction (no signature).
    function registerSelf(bytes32 pk, bytes32 kpk, bytes32 ekHash, bytes calldata ek, uint64 nonce)
        external
        returns (bytes32)
    {
        return _register(msg.sender, pk, kpk, ekHash, ek, nonce);
    }

    // ------------------------------------------------------------------ reads

    /// @notice The version-5 address `owner` registered (`addrHash` 0: none), the block its key
    /// was published in, and the registration's nonce.
    function keyOf(address owner) external view returns (bytes32 addrHash, uint64 publishedBlock, uint64 nonce) {
        Owner storage o = _owners[owner];
        return (o.addrHash, publishedAt[o.addrHash], o.nonce);
    }

    /// @notice The EIP-712 domain separator (chain id and this contract).
    // forge-lint: disable-next-line(mixed-case-function)
    function DOMAIN_SEPARATOR() external view returns (bytes32) {
        return _domainSeparatorV4();
    }

    // ------------------------------------------------------------------ internals

    function _register(address owner, bytes32 pk, bytes32 kpk, bytes32 ekHash, bytes calldata ek, uint64 nonce)
        internal
        returns (bytes32 addrHash)
    {
        Owner storage o = _owners[owner];
        if (nonce <= o.nonce) revert StaleNonce();
        addrHash = _fields(pk, kpk, ekHash);
        if (publishedAt[addrHash] == 0) _publish(addrHash, pk, kpk, ekHash, ek);
        else if (ek.length != 0 && ekHashOf(ek) != ekHash) revert WrongHash();
        o.addrHash = addrHash;
        o.nonce = nonce;
        emit Registered(owner, addrHash, nonce);
    }

    /// The address hash of well-formed fields: `pk`'s eight lanes canonical, nothing zero.
    function _fields(bytes32 pk, bytes32 kpk, bytes32 ekHash) internal pure returns (bytes32) {
        if (kpk == 0 || ekHash == 0 || pk == 0) revert BadParams();
        uint256 w = uint256(pk);
        for (uint256 i; i < 8; ++i) {
            if ((w >> (32 * i)) & 0xffffffff >= P) revert BadParams();
        }
        return addrHashOf(pk, kpk, ekHash);
    }

    function _publish(bytes32 addrHash, bytes32 pk, bytes32 kpk, bytes32 ekHash, bytes calldata ek) internal {
        if (ek.length == 0) revert NotPublished();
        if (ek.length != EK_LEN) revert BadKeyLength();
        if (ekHashOf(ek) != ekHash) revert WrongHash();
        // forge-lint: disable-next-line(unsafe-typecast) -- block numbers fit 64 bits
        publishedAt[addrHash] = uint64(block.number);
        emit KeyPublished(addrHash, pk, kpk, ekHash, ek);
    }
}
