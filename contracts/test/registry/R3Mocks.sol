// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {ZZecRegistryL1} from "../../src/registry/ZZecRegistryL1.sol";
import {ZZecRegistryL2} from "../../src/registry/ZZecRegistryL2.sol";
import {IZZecL2} from "../../src/registry/interfaces/IR3.sol";

/// Test-only: the CHAIN/MINT/ZCASH scopes of an `EntrySwitch`, set by hand.
contract MockEntrySwitch {
    uint8 public pausedMask;

    function setPaused(uint8 mask) external {
        pausedMask = mask;
    }

    function isOpen(uint8 mask) external view returns (bool) {
        return pausedMask & mask == 0;
    }

    function pauseClock(uint8) external pure returns (uint256) {
        return 0;
    }
}

/// Test-only: an `OptimismPortal`'s deposit entry point; it records the last deposit.
contract MockOptimismPortal {
    address public lastTo;
    uint256 public lastValue;
    uint64 public lastGasLimit;
    bool public lastIsCreation;
    bytes public lastData;
    address public lastFrom;
    uint256 public deposits;

    function depositTransaction(address to, uint256 value, uint64 gasLimit, bool isCreation, bytes calldata data)
        external
        payable
    {
        (lastTo, lastValue, lastGasLimit, lastIsCreation, lastData, lastFrom) =
            (to, value, gasLimit, isCreation, data, msg.sender);
        deposits++;
    }
}

/// Test-only: Arbitrum's delayed inbox `createRetryableTicket`; it records the last ticket and keeps
/// the ETH (as the inbox's bridge would).
contract MockArbInbox {
    address public lastTo;
    uint256 public lastL2CallValue;
    uint256 public lastMaxSubmissionCost;
    address public lastExcessRefund;
    address public lastCallValueRefund;
    uint256 public lastGasLimit;
    uint256 public lastMaxFeePerGas;
    bytes public lastData;
    uint256 public lastMsgValue;
    uint256 public tickets;

    function createRetryableTicket(
        address to,
        uint256 l2CallValue,
        uint256 maxSubmissionCost,
        address excessFeeRefundAddress,
        address callValueRefundAddress,
        uint256 gasLimit,
        uint256 maxFeePerGas,
        bytes calldata data
    ) external payable returns (uint256) {
        lastTo = to;
        lastL2CallValue = l2CallValue;
        lastMaxSubmissionCost = maxSubmissionCost;
        lastExcessRefund = excessFeeRefundAddress;
        lastCallValueRefund = callValueRefundAddress;
        lastGasLimit = gasLimit;
        lastMaxFeePerGas = maxFeePerGas;
        lastData = data;
        lastMsgValue = msg.value;
        return ++tickets;
    }
}

/// Test-only: the L1 registry with the public messengers' code hashes pinned to the mocks above, so
/// the OP_PORTAL and ARB_INBOX paths run on a local EVM. The production contract pins none yet.
contract ZZecRegistryL1Pinned is ZZecRegistryL1 {
    constructor(Config memory c) ZZecRegistryL1(c) {}

    function _pinnedCodeHash(Kind kind, uint256 destChainId, address messenger)
        internal
        view
        override
        returns (bytes32)
    {
        if (kind == Kind.OP_PORTAL) return keccak256(type(MockOptimismPortal).runtimeCode);
        if (kind == Kind.ARB_INBOX) return keccak256(type(MockArbInbox).runtimeCode);
        return super._pinnedCodeHash(kind, destChainId, messenger);
    }
}

/// Test-only (I-R10's bound): an L2 registry whose Merkle check accepts anything.
contract BrokenVerifierRegistryL2 is ZZecRegistryL2 {
    constructor(uint256 src, address l1, IZZecL2 token_, uint64 excl) ZZecRegistryL2(src, l1, token_, excl) {}

    function _verify(bytes32, bytes32, uint256, bytes32[24] calldata) internal pure override returns (bool) {
        return true;
    }
}
