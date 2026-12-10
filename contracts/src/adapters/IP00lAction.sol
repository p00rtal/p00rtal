// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @title IP00lAction: one step a p00l exit takes in another protocol before it re-enters a p00l.
/// @notice LOCAL TESTING PROTOTYPE (docs/RESEARCH-p00ls-composability-aave-v0.1.md §5). The router
/// (`P00lActionRouter`) sends `amountIn` of `tokenIn` to the action, calls `act`, and counts what
/// arrived back in `tokenOut` by its own balance (it never trusts a return value). An action:
/// - holds nothing between transactions (anything left in it is anyone's to take);
/// - sends every unit of `tokenOut` it produces to `msg.sender`;
/// - reverts when the protocol refuses (paused, frozen, capped): the router then reverts too, and
///   the exit's funds wait at the intent's address until a later `execute` or the `bounce`.
/// `data` is the action's own parameters (a vault, a route); the intent commits to its keccak256,
/// so nobody can change it after the exit is proven.
interface IP00lAction {
    function act(address tokenIn, address tokenOut, uint256 amountIn, bytes calldata data) external;
}
