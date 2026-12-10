// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Script, console2} from "forge-std/Script.sol";
import {P00lKeyRegistry} from "../src/P00lKeyRegistry.sol";

/// @notice Deploys `P00lKeyRegistry` on the Base test network (84532, the demo's network) or on a
/// local anvil (31337) for rehearsal. Every other id is refused, every mainnet id among them. It
/// takes no parameter: no owner, no admin, no upgrade, no ETH.
///
///   forge script script/DeployKeyRegistry.s.sol --rpc-url $BASE_TEST_RPC   # simulate
contract DeployKeyRegistry is Script {
    uint256 internal constant BASE_SEPOLIA = 84532;
    uint256 internal constant ANVIL = 31337;

    function run() external returns (P00lKeyRegistry reg) {
        require(block.chainid == BASE_SEPOLIA || block.chainid == ANVIL, "keyreg deploy: Base Sepolia or anvil only");
        vm.startBroadcast();
        reg = new P00lKeyRegistry();
        vm.stopBroadcast();

        require(reg.ADDRESS_VERSION() == 5, "address version readback");
        require(reg.EK_LEN() == 1184, "key length readback");
        require(reg.EK_HASH_TAG() == bytes16("p00rPool_EKhash5"), "hash tag readback");
        console2.log("P00lKeyRegistry  ", address(reg));
        console2.log("chain id         ", block.chainid);
        console2.logBytes32(reg.DOMAIN_SEPARATOR());
    }
}
