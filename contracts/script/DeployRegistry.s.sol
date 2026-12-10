// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Script, console2} from "forge-std/Script.sol";
import {TesterRegistry} from "../src/TesterRegistry.sol";

/// @notice Deploys `TesterRegistry` on Sepolia (chain id 11155111), on the Base test network
/// (84532, the demo's network: DECISIONS 2026-11-30 F12, spec v0.11.1 item 121), or on a local
/// anvil (31337) for rehearsal. Every other id is refused, every mainnet id among them. Its
/// parameters are the freeze time and the published house keys, which can't register (so they
/// never get a testnet claim leaf).
/// Env: FREEZE_AT (unix seconds, required). It must be in the future and at most 2 years away,
/// and should be well before the network's planned sunset, since the frozen state is the snapshot.
/// HOUSE_KEYS (comma-separated): every worker key we run, the same list as the testnet stack's
/// `HOUSE_KEYS`. It can't be changed after deployment. Required on the Base test network (84532,
/// audit v0.11 I-20: the demo's house runs every worker) and on Sepolia (roadmap A12d, DECISIONS
/// 2026-12-01 F20: any public network, where a house key left out could register and earn a testnet
/// claim leaf for good); optional on anvil only.
///
///   FREEZE_AT=... forge script script/DeployRegistry.s.sol --rpc-url $SEPOLIA_RPC            # simulate
///   FREEZE_AT=... forge script script/DeployRegistry.s.sol --rpc-url $SEPOLIA_RPC --broadcast --verify --account deployer
contract DeployRegistry is Script {
    uint256 internal constant SEPOLIA = 11155111;
    uint256 internal constant BASE_SEPOLIA = 84532;
    uint256 internal constant ANVIL = 31337;

    function run() external returns (TesterRegistry reg) {
        require(
            block.chainid == SEPOLIA || block.chainid == BASE_SEPOLIA || block.chainid == ANVIL,
            "registry deploy: Sepolia, Base Sepolia or anvil only"
        );
        uint256 freezeAt = vm.envUint("FREEZE_AT");
        require(freezeAt > block.timestamp, "FREEZE_AT is in the past");
        require(freezeAt <= block.timestamp + 730 days, "FREEZE_AT more than 2 years away");

        address[] memory house = _addrList("HOUSE_KEYS");
        require(
            block.chainid == ANVIL || house.length > 0,
            "HOUSE_KEYS is required on Sepolia and 84532 (every house worker key)"
        );

        vm.startBroadcast();
        // forge-lint: disable-next-line(unsafe-typecast) -- bounded to now + 2 years above
        reg = new TesterRegistry(uint64(freezeAt), house);
        vm.stopBroadcast();

        require(reg.freezeAt() == freezeAt, "freezeAt readback");
        require(reg.excludedCount() == house.length, "house list readback");
        console2.log("TesterRegistry   ", address(reg));
        console2.log("chain id         ", block.chainid);
        console2.log("freezeAt         ", freezeAt);
        console2.log("house keys       ", house.length);
        console2.logBytes32(reg.DOMAIN_SEPARATOR());
    }

    /// A comma-separated address list; unset or empty means none.
    function _addrList(string memory k) internal view returns (address[] memory) {
        if (bytes(vm.envOr(k, string(""))).length == 0) return new address[](0);
        return vm.envAddress(k, ",");
    }
}
