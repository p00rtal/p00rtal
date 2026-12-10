// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @title ClaimCommitment: the hiding commitment to a mainnet claim address.
/// @notice `commit(claimAddress, salt) = keccak256(abi.encode(claimAddress, salt))`. It hides the
/// address only if `salt` is 32 bytes of fresh randomness; a guessable salt lets anyone test every
/// known mainnet address against it. `TesterRegistry` stores it and `TestnetCommitClaim` opens it,
/// both through this function, so the encoding cannot drift between them.
///
/// **A shielded address too** (spec v0.11.1 item 120). A tester may also commit to a shielded
/// Zcash address by folding it into the salt: `commit(claimAddress, shieldedSalt(salt, z))`. The
/// EVM claim then reveals `claimAddress` and the derived salt only; the shielded address stays
/// hidden until its owner opens it by showing `salt` and `z`. Either part may be absent: no
/// shielded address is today's commitment (`z` empty), and no EVM address is `claimAddress = 0`
/// (registrable, never claimable on chain: `TestnetCommitClaim` refuses address 0).
library ClaimCommitment {
    /// Domain tag of the derived salt, so it can never equal a salt chosen for another purpose.
    bytes32 internal constant SHIELDED_TAG = keccak256("p00rtal-claim-shielded-v1");

    function commit(address claimAddress, bytes32 salt) internal pure returns (bytes32) {
        return keccak256(abi.encode(claimAddress, salt));
    }

    /// @notice The salt that binds `shieldedAddress` (its encoded string's bytes, e.g. "u1…" or
    /// "zs1…", lowercase as Bech32m and Bech32 print it) to `salt`.
    function shieldedSalt(bytes32 salt, bytes memory shieldedAddress) internal pure returns (bytes32) {
        return keccak256(abi.encode(SHIELDED_TAG, salt, keccak256(shieldedAddress)));
    }

    /// @notice The commitment to both addresses; an empty `shieldedAddress` gives `commit`.
    function commitBoth(address claimAddress, bytes memory shieldedAddress, bytes32 salt)
        internal
        pure
        returns (bytes32)
    {
        if (shieldedAddress.length == 0) return commit(claimAddress, salt);
        return commit(claimAddress, shieldedSalt(salt, shieldedAddress));
    }
}
