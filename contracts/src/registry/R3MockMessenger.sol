// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {R3Lib} from "./R3Lib.sol";

/// @title R3MockMessenger: the registry's L1 → L2 path on the local-fast anvils (spec §2.7)
/// @notice Emits each message; the harness delivers it on the destination anvil by impersonating
/// `R3Lib.aliasOf(msg.sender)`, so `ZZecRegistryL2` runs its production sender check. The harness
/// may drop, delay, duplicate or reorder messages. Refused at deployment on every chain id but the
/// local-fast profile's, and `ZZecRegistryL1` takes the MOCK kind only on its local L1 id.
/// Local testing only.
contract R3MockMessenger {
    uint256 public nonce;

    event MockMessage(uint256 indexed nonce, uint256 indexed destChainId, address indexed to, address from, bytes data);

    error WrongChain();

    constructor() {
        if (!R3Lib.isLocal(block.chainid)) revert WrongChain();
    }

    function send(uint256 destChainId, address to, bytes calldata data) external {
        emit MockMessage(nonce++, destChainId, to, msg.sender, data);
    }
}
