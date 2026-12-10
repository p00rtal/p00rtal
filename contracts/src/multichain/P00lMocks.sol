// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {R3Lib} from "../registry/R3Lib.sol";

/// @title The rollups' L2 → L1 paths on the local-fast anvils (DESIGN-multichain-p00ls-v0.1 §4.3)
/// @notice Each L2 side emits the message; a harness proves nothing and "finalizes" it on the L1
/// through the matching L1 side, which reproduces the one property the hub relies on: during the
/// call, the L1 caller names the L2 sender (`l2Sender()` / `activeOutbox().l2ToL1Sender()`).
/// - OP: `MockL2ToL1MessagePasser` (L2) and `MockOpPortal` (L1). As the real portal, a failed call is
///   finalized anyway (`success = false`) and cannot be replayed.
/// - Arbitrum: `MockArbSys` (L2) and `MockArbBridge` + `MockArbOutbox` (L1). As the real outbox, a
///   failed call reverts and the message can be executed again.
/// Every constructor refuses a chain id outside the local-fast profile. Local testing only.
abstract contract LocalOnly {
    error WrongChain();

    constructor() {
        if (!R3Lib.isLocal(block.chainid)) revert WrongChain();
    }
}

contract MockL2ToL1MessagePasser is LocalOnly {
    uint256 public nonce;

    event MessagePassed(uint256 indexed nonce, address indexed sender, address indexed target, uint256 gasLimit, bytes data);

    function initiateWithdrawal(address target, uint256 gasLimit, bytes calldata data) external payable {
        emit MessagePassed(nonce++, msg.sender, target, gasLimit, data);
    }
}

contract MockOpPortal is LocalOnly {
    address internal constant DEFAULT_L2_SENDER = 0x000000000000000000000000000000000000dEaD;
    address public l2Sender = DEFAULT_L2_SENDER;
    mapping(bytes32 => bool) public finalized;

    event WithdrawalFinalized(bytes32 indexed withdrawalHash, bool success);

    error AlreadyFinalized();

    /// The harness's finalization of a passed message (no proof, no game: local only). `gasLimit`
    /// stands for the message's own gas limit (a message sent with too little fails here, is
    /// finalized all the same, and cannot be retried, as on OP).
    function finalize(uint256 nonce, address sender, address target, uint256 gasLimit, bytes calldata data)
        external
        returns (bool success)
    {
        bytes32 h = keccak256(abi.encode(nonce, sender, target, data));
        if (finalized[h]) revert AlreadyFinalized();
        finalized[h] = true;
        l2Sender = sender;
        (success,) = target.call{gas: gasLimit}(data);
        l2Sender = DEFAULT_L2_SENDER;
        emit WithdrawalFinalized(h, success);
    }
}

contract MockArbSys is LocalOnly {
    uint256 public nonce;

    event L2ToL1Tx(uint256 indexed position, address indexed caller, address indexed destination, bytes data);

    function sendTxToL1(address destination, bytes calldata data) external payable returns (uint256 id) {
        id = nonce++;
        emit L2ToL1Tx(id, msg.sender, destination, data);
    }
}

contract MockArbBridge is LocalOnly {
    address public activeOutbox;
    address public immutable outbox;

    error NotOutbox();

    constructor(address outbox_) {
        outbox = outbox_;
    }

    function executeCall(address to, bytes calldata data) external returns (bool success, bytes memory ret) {
        if (msg.sender != outbox) revert NotOutbox();
        activeOutbox = outbox;
        (success, ret) = to.call(data);
        activeOutbox = address(0);
    }
}

contract MockArbOutbox is LocalOnly {
    address public l2ToL1Sender;
    MockArbBridge public bridge;
    mapping(uint256 => bool) public spent;

    error AlreadySpent();
    error ExecutionFailed();
    error BridgeSet();

    function setBridge(MockArbBridge b) external {
        if (address(bridge) != address(0)) revert BridgeSet();
        bridge = b;
    }

    /// The harness's execution of a sent message once "confirmed" (no proof: local only).
    function executeTransaction(uint256 position, address sender, address to, bytes calldata data) external {
        if (spent[position]) revert AlreadySpent();
        l2ToL1Sender = sender;
        (bool ok,) = bridge.executeCall(to, data);
        l2ToL1Sender = address(0);
        if (!ok) revert ExecutionFailed();
        spent[position] = true;
    }
}
