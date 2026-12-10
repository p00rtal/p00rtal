// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {P00rtalEscrow} from "../src/P00rtalEscrow.sol";
import {P00rtalEscrowBase} from "../src/P00rtalEscrowBase.sol";
import {P00rtalEscrowExt} from "../src/P00rtalEscrowExt.sol";

/// @notice Deploys the escrow in its two transactions: the extension (nonce n), then the core
/// (nonce n + 1), which checks the extension was built with the same parameters.
function deployEscrow(P00rtalEscrowBase.Params memory p) returns (P00rtalEscrow) {
    return new P00rtalEscrow(p, address(new P00rtalEscrowExt(p)));
}
