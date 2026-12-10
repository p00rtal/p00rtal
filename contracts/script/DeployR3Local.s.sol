// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Script, console2} from "forge-std/Script.sol";
import {ZZEC} from "../src/ZZEC.sol";
import {R3Lib} from "../src/registry/R3Lib.sol";
import {ZZecL2} from "../src/registry/ZZecL2.sol";
import {ZZecRegistryL1} from "../src/registry/ZZecRegistryL1.sol";
import {ZZecRegistryL2} from "../src/registry/ZZecRegistryL2.sol";
import {R3MockMessenger} from "../src/registry/R3MockMessenger.sol";
import {IZZecL2} from "../src/registry/interfaces/IR3.sol";

/// @notice LOCAL TESTING ONLY: the zZEC registry (R3) on the local-fast anvils (spec §2.8), with the
/// mock messenger. L1 is anvil 31337; the destinations are 31338 and 3133731. Every other chain id
/// is refused, so this script cannot deploy on a public network; the public routes are not pinned
/// in `ZZecRegistryL1` anyway. The deployer is anvil's dev account `R3_DEPLOYER_INDEX` (default 0)
/// of its public test mnemonic, derived in memory.
///
/// The L2s are deployed first and name the L1 registry's predicted address (CREATE from the L1
/// deployer's nonce: the messenger, then the registry); the L1 step refuses if the prediction no
/// longer holds, and checks both L2 deployments through their RPCs before it deploys.
///
///   1. forge script script/DeployR3Local.s.sol --rpc-url http://127.0.0.1:<L1> --sig "predict()"
///   2. forge script script/DeployR3Local.s.sol --rpc-url http://127.0.0.1:<L2 A> --sig "l2(address)" <predicted> --broadcast
///      (and the same on L2 B)
///   3. R3_EXPECT_L1=<predicted> R3_RPC_A=… R3_RPC_B=… forge script script/DeployR3Local.s.sol --rpc-url http://127.0.0.1:<L1> \
///        --sig "l1(address,address,address,address,address,address)" <zZEC> <switch|0> <regA> <tokA> <regB> <tokB> --broadcast
contract DeployR3Local is Script {
    string internal constant MNEMONIC = "test test test test test test test test test test test junk";
    uint64 internal constant MIN_TRANSFER = 1_000_000; // 0.01 zZEC (Q5, local-fast and public testnet)
    uint64 internal constant MIN_RELAY_FEE = 6_000; // Q6
    uint64 internal constant MIN_L2_GAS = 200_000; // [U] until R-08 measures it

    function _key() internal view returns (uint256) {
        return vm.deriveKey(MNEMONIC, uint32(vm.envOr("R3_DEPLOYER_INDEX", uint256(0))));
    }

    function deployer() public view returns (address) {
        return vm.addr(_key());
    }

    /// The L1 registry's address if `l1` runs next on this (L1) chain.
    function predict() public view returns (address a) {
        require(block.chainid == R3Lib.LOCAL_L1, "r3 local: L1 is anvil 31337");
        a = vm.computeCreateAddress(deployer(), vm.getNonce(deployer()) + 1);
        console2.log("predicted ZZecRegistryL1:", a);
    }

    /// On a destination anvil: the token, minted only by the registry deployed right after it.
    function l2(address l1Registry) public returns (ZZecL2 token, ZZecRegistryL2 reg) {
        require(block.chainid == R3Lib.LOCAL_L2_A || block.chainid == R3Lib.LOCAL_L2_B, "r3 local: L2 is 31338 or 3133731");
        address d = deployer();
        uint64 exclusive = uint64(vm.envOr("R3_EXCLUSIVE", uint256(60))); // 1 h scaled for local-fast
        vm.startBroadcast(_key());
        address predicted = vm.computeCreateAddress(d, vm.getNonce(d) + 1);
        token = new ZZecL2(predicted);
        reg = new ZZecRegistryL2(R3Lib.LOCAL_L1, l1Registry, IZZecL2(address(token)), exclusive);
        vm.stopBroadcast();
        require(address(reg) == predicted && token.minter() == address(reg), "r3 local: L2 prediction");
        console2.log("ZZecL2:", address(token));
        console2.log("ZZecRegistryL2:", address(reg));
    }

    /// On the L1 anvil: the mock messenger and the registry naming both destinations.
    function l1(address zzec, address entrySwitch, address regA, address tokA, address regB, address tokB)
        public
        returns (ZZecRegistryL1 reg)
    {
        require(block.chainid == R3Lib.LOCAL_L1, "r3 local: L1 is anvil 31337");
        // The address the L2 step was given; refused if the deployer's nonce moved since.
        address expected = vm.envAddress("R3_EXPECT_L1");
        require(predict() == expected, "r3 local: L1 prediction no longer holds");
        string memory rpcA = vm.envOr("R3_RPC_A", string(""));
        string memory rpcB = vm.envOr("R3_RPC_B", string(""));
        if (bytes(rpcA).length != 0 && bytes(rpcB).length != 0) {
            uint256 home = vm.activeFork();
            _checkL2(rpcA, R3Lib.LOCAL_L2_A, regA, tokA, expected);
            _checkL2(rpcB, R3Lib.LOCAL_L2_B, regB, tokB, expected);
            vm.selectFork(home);
        } else {
            console2.log("R3_RPC_A / R3_RPC_B unset: the L2 deployments are not checked");
        }
        uint256 openDelay = vm.envOr("R3_OPEN_DELAY", uint256(30)); // seconds on local-fast
        vm.startBroadcast(_key());
        R3MockMessenger m = new R3MockMessenger();
        reg = new ZZecRegistryL1(
            ZZecRegistryL1.Config(
                ZZEC(zzec),
                entrySwitch,
                ZZecRegistryL1.Route(
                    R3Lib.LOCAL_L2_A, regA, tokA, ZZecRegistryL1.Kind.MOCK, address(m), MIN_RELAY_FEE, MIN_L2_GAS
                ),
                ZZecRegistryL1.Route(
                    R3Lib.LOCAL_L2_B, regB, tokB, ZZecRegistryL1.Kind.MOCK, address(m), MIN_RELAY_FEE, MIN_L2_GAS
                ),
                MIN_TRANSFER,
                uint64(block.timestamp + openDelay)
            )
        );
        vm.stopBroadcast();
        require(address(reg) == expected, "r3 local: L1 landed elsewhere");
        console2.log("R3MockMessenger:", address(m));
        console2.log("ZZecRegistryL1:", address(reg));
    }

    function _checkL2(string memory rpc, uint256 id, address reg, address tok, address l1Registry) internal {
        vm.createSelectFork(rpc);
        require(block.chainid == id, "r3 local: wrong L2 rpc");
        ZZecRegistryL2 r = ZZecRegistryL2(reg);
        require(r.l1Registry() == l1Registry && r.srcChainId() == R3Lib.LOCAL_L1, "r3 local: L2 names another L1");
        require(address(r.token()) == tok && ZZecL2(tok).minter() == reg, "r3 local: L2 token");
    }
}
