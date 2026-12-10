// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, console2} from "forge-std/Test.sol";

/// @notice TEST ONLY: the `Transacted` event's shape with and without its ciphertexts. Each function
/// measures its own `emit` (memory copy + LOG), so the call's overhead is not counted.
contract CtEmitter {
    event WithCt(uint256 a, uint256 b, uint256 c, uint256 d, uint256 e, uint256 f, bytes c0, bytes c1);
    event NoCt(uint256 a, uint256 b, uint256 c, uint256 d, uint256 e, uint256 f);

    function withEvent(bytes calldata c0, bytes calldata c1) external returns (uint256 g) {
        g = gasleft();
        emit WithCt(1, 2, 3, 4, 5, 6, c0, c1);
        g -= gasleft();
    }

    function calldataOnly(bytes calldata, bytes calldata) external returns (uint256 g) {
        g = gasleft();
        emit NoCt(1, 2, 3, 4, 5, 6);
        g -= gasleft();
    }
}

/// Note encryption's on-chain cost per output (local testing; BENCH-private-pool-v0.3 §4), v1 (97 and
/// 609 bytes) and v2 (1,185 and 1,697, DESIGN-pq-notes-v0.1): the event's share, measured, and the
/// calldata's, from the bytes (EIP-2028: 16 gas a nonzero byte, 4
/// a zero byte). "Calldata-only" keeps the ciphertexts in the transaction input and out of the
/// event; a wallet would then read every pool transaction's input instead of the logs.
contract PoolCtGasTest is Test {
    CtEmitter internal e = new CtEmitter();

    function _ct(uint256 len, uint256 salt) internal pure returns (bytes memory c) {
        c = new bytes(len);
        for (uint256 i; i < len; i += 32) {
            bytes32 w = keccak256(abi.encode(salt, i));
            for (uint256 j; j < 32 && i + j < len; ++j) {
                c[i + j] = w[j];
            }
        }
    }

    /// The ABI tail of one `bytes` argument (offset word, length word, data padded to 32 bytes).
    function _calldataGas(bytes memory c) internal pure returns (uint256 g) {
        bytes memory enc = abi.encode(c);
        for (uint256 i; i < enc.length; ++i) {
            g += enc[i] == 0 ? 4 : 16;
        }
    }

    function test_gas_per_output_event_vs_calldata_only() public {
        uint256[5] memory lens = [uint256(0), 97, 609, 1185, 1697];
        uint256 base = e.withEvent("", "");
        uint256 none = e.calldataOnly("", "");
        console2.log("emit with two empty ct", base, "emit without ct", none);
        for (uint256 i = 1; i < lens.length; ++i) {
            bytes memory c0 = _ct(lens[i], 0);
            bytes memory c1 = _ct(lens[i], 1);
            uint256 w = e.withEvent(c0, c1);
            uint256 n = e.calldataOnly(c0, c1);
            uint256 perOutEvent = (w - base) / 2;
            uint256 perOutCalldata = (_calldataGas(c0) + _calldataGas(c1) - 2 * _calldataGas("")) / 2;
            console2.log("ct bytes", lens[i]);
            console2.log("  event gas per output (copy + LOG data)", perOutEvent);
            console2.log("  calldata gas per output (ABI tail, EIP-2028)", perOutCalldata);
            console2.log("  calldata-only: event gas per output", (n - none) / 2);
            // LOG data is 8 gas a byte of the padded data (the length word is there when empty too),
            // plus the copy and memory expansion (about 6 gas a word).
            uint256 padded = (lens[i] + 31) / 32 * 32;
            assertGe(perOutEvent, 8 * padded);
            assertLe(perOutEvent, 8 * padded + 8 * (padded / 32) + 100);
            assertEq(n, none, "calldata-only: the event does not grow");
        }
    }
}
