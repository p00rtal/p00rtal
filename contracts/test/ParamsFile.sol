// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Vm.sol";

/// @notice Reads an `infra/evm-private/params/*.env` file as `basetest.sh` sources it: `KEY=VALUE`
/// lines, comments and blank lines skipped, one pair of double quotes stripped. A pure file read
/// (foundry.toml grants read access to that directory), so tests that only look up a value never
/// touch the process-wide env.
library ParamsFile {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    string internal constant BASETEST = "../infra/evm-private/params/basetest.env";
    string internal constant BASETEST_15H = "../infra/evm-private/params/basetest-15h.env";

    /// Every `KEY=VALUE` pair of the file, in order.
    function pairs(string memory path) internal view returns (string[] memory keys, string[] memory values) {
        string[] memory lines = vm.split(vm.readFile(path), "\n");
        keys = new string[](lines.length);
        values = new string[](lines.length);
        uint256 n;
        for (uint256 i; i < lines.length; ++i) {
            string memory l = vm.trim(lines[i]);
            bytes memory b = bytes(l);
            if (b.length == 0 || b[0] == "#" || !vm.contains(l, "=")) continue;
            uint256 eq = vm.indexOf(l, "=");
            bytes memory k = new bytes(eq);
            bytes memory v = new bytes(b.length - eq - 1);
            for (uint256 j; j < eq; ++j) {
                k[j] = b[j];
            }
            for (uint256 j; j < v.length; ++j) {
                v[j] = b[eq + 1 + j];
            }
            keys[n] = string(k);
            values[n] = vm.replace(string(v), "\"", "");
            ++n;
        }
        assembly ("memory-safe") {
            mstore(keys, n)
            mstore(values, n)
        }
    }

    /// The value of `key` in the file ("" if the file doesn't set it).
    function get(string memory path, string memory key) internal view returns (string memory) {
        (string[] memory keys, string[] memory values) = pairs(path);
        for (uint256 i; i < keys.length; ++i) {
            if (keccak256(bytes(keys[i])) == keccak256(bytes(key))) return values[i];
        }
        return "";
    }

    /// Sets every pair of the file in the process env (callers own the env: see DeployScript.t.sol).
    function load(string memory path) internal {
        (string[] memory keys, string[] memory values) = pairs(path);
        for (uint256 i; i < keys.length; ++i) {
            vm.setEnv(keys[i], values[i]);
        }
    }
}
