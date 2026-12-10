// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {P00lLib} from "../../src/multichain/P00lLib.sol";

/// @title PilotSplitVerifier: the multichain pilot's STAND-IN for the P2 split verifier (NOT A VERIFIER)
/// @notice MULTICHAIN PILOT AND LOCAL TESTING ONLY (an internal record §2). The
/// multichain p00ls take the P2 verifier's address at construction (`PoolStarkVerifierP2`, the same
/// ABI as the 84532 p00l's). The pilot cannot use it yet:
/// - the wallet module (`p00r-pool-wasm`) does not compute the hashed asset ids nor an exit's
///   `extHash` preimage (RECORD-multichain-contracts-2026-12-07 §4), so no real P2 proof can be made
///   for a multichain p00l today;
/// - the P2 verifier exists only on Base Sepolia; deploying it on Sepolia and Arbitrum Sepolia is a
///   separate via-IR build (~9.5 GB) and two size probes (DESIGN-multichain-p00ls-v0.1 §2.4).
/// So the pilot measures the messaging (exits, route trees, pushes, the hub, inboxes, claims,
/// supply) with this stand-in, and the real proofs come with a later p00l generation.
///
/// What it keeps of P2 (as the tests' `MockSplitVerifier`): part 1 returns
/// `state = (seed = keccak(part1), keccak(publicValues))`; part 2 checks the state's hash, that its
/// public values are part 1's, and that `part2 == abi.encode(seed)`. The p00l's own checks (the
/// pending entry, the executor, the lock, the public values: root, nullifiers, commitments,
/// outflows, `extHash`) therefore run as with the real verifier. What it does NOT check is the
/// statement (note ownership, membership under the root, value conservation).
///
/// So nobody but the pilot's operator can spend from a pilot p00l: **part 1 is accepted only when
/// the transaction's origin is `operator`** (the pilot relayer key). Without that, anyone could
/// spend any pilot p00l's test assets on a public chain. The assets have no value and a fixed
/// supply. No owner, no setter. Refused on every chain id but the three test chains and the
/// local-fast anvils (never mainnet).
contract PilotSplitVerifier {
    /// @notice The P2 split verifier's public-value count (`PrivatePoolV2X` checks it).
    uint256 public constant NUM_PUBLIC_VALUES = 58;
    /// @notice Says what this is, for anyone reading the chain.
    string public constant WHAT = "p00rtal multichain pilot: stand-in, NOT a STARK verifier; operator-only spends";

    address public immutable operator;

    error WrongChain();
    error BadOperator();
    error NotOperator();
    error BadPart1();
    error BadPart2();

    constructor(address operator_) {
        if (!P00lLib.isTestChain(block.chainid)) revert WrongChain();
        if (operator_ == address(0)) revert BadOperator();
        operator = operator_;
    }

    function verifyPart1(bytes calldata part1, uint256[] calldata pv) external view returns (bytes memory) {
        // solhint-disable-next-line avoid-tx-origin
        if (tx.origin != operator) revert NotOperator();
        if (part1.length == 0 || pv.length != NUM_PUBLIC_VALUES) revert BadPart1();
        return abi.encode(keccak256(part1), keccak256(abi.encode(pv)));
    }

    function verifyPart2(bytes32 stateHash, bytes calldata state, bytes calldata part2, uint256[] calldata pv)
        external
        pure
    {
        if (keccak256(state) != stateHash) revert BadPart2();
        (bytes32 seed, bytes32 pvh) = abi.decode(state, (bytes32, bytes32));
        if (pvh != keccak256(abi.encode(pv)) || keccak256(part2) != keccak256(abi.encode(seed))) revert BadPart2();
    }
}
