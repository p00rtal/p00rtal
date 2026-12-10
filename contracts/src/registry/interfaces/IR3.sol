// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @notice The one message the L1 registry sends: its tree for one destination (spec §2.3 `push`).
interface IZZecRegistryL2 {
    function receiveRoot(
        bytes32 root,
        uint64 leafCount,
        uint128 burnedOut,
        uint64 l1Block,
        uint64 l1Time,
        address beneficiary
    ) external;
}

/// @notice The L1 side of an OP Stack chain's L1 → L2 path (Base): a deposit transaction. The
/// signature is the portal's documented ABI; its address and code hash are pinned from the
/// rollup's docs before any public deploy (spec §6.2 step 9).
interface IOptimismPortal {
    function depositTransaction(address to, uint256 value, uint64 gasLimit, bool isCreation, bytes calldata data)
        external
        payable;
}

/// @notice The L1 side of Arbitrum's L1 → L2 path: a retryable ticket. The signature is the
/// delayed inbox's documented ABI, re-read before any public deploy (spec §2.3, marked [U]).
interface IArbInbox {
    function createRetryableTicket(
        address to,
        uint256 l2CallValue,
        uint256 maxSubmissionCost,
        address excessFeeRefundAddress,
        address callValueRefundAddress,
        uint256 gasLimit,
        uint256 maxFeePerGas,
        bytes calldata data
    ) external payable returns (uint256);
}

/// @notice Local testing only (spec §2.7): emits the message; a harness delivers it on the
/// destination as the aliased L1 registry.
interface IR3MockMessenger {
    function send(uint256 destChainId, address to, bytes calldata data) external;
}

/// @notice What the L2 registry needs from its token.
interface IZZecL2 {
    function minter() external view returns (address);

    function mint(address to, uint256 amount) external;
}
