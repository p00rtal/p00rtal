// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Script, console2} from "forge-std/Script.sol";
import {TesterBadge} from "../src/TesterBadge.sol";

/// @notice Deploys `TesterBadge` on the Base test network (84532, the demo's network) or on a local
/// anvil (31337) for rehearsal. Every other id is refused, every mainnet id among them. Its
/// parameters, all immutable: the stage's name the badges show, the time minting closes, and the
/// published house keys, which can neither sign nor receive a badge.
/// Env: CLOSE_AT (unix seconds, required): in the future and at most 2 years away.
/// BADGE_STAGE (default "private testnet"): 1 to 31 printable ASCII bytes, no `"` or `\`.
/// HOUSE_KEYS (comma-separated): every key we run. Required on 84532, optional on anvil only.
///
///   CLOSE_AT=... HOUSE_KEYS=... forge script script/DeployBadge.s.sol --rpc-url $BASE_TEST_RPC   # simulate
contract DeployBadge is Script {
    uint256 internal constant BASE_SEPOLIA = 84532;
    uint256 internal constant ANVIL = 31337;

    function run() external returns (TesterBadge badge) {
        require(block.chainid == BASE_SEPOLIA || block.chainid == ANVIL, "badge deploy: Base Sepolia or anvil only");
        uint256 closeAt = vm.envUint("CLOSE_AT");
        require(closeAt > block.timestamp, "CLOSE_AT is in the past");
        require(closeAt <= block.timestamp + 730 days, "CLOSE_AT more than 2 years away");
        string memory stage = vm.envOr("BADGE_STAGE", string("private testnet"));

        address[] memory house = _addrList("HOUSE_KEYS");
        require(block.chainid == ANVIL || house.length > 0, "HOUSE_KEYS is required on 84532 (every house key)");

        vm.startBroadcast();
        // forge-lint: disable-next-line(unsafe-typecast) -- bounded to now + 2 years above
        badge = new TesterBadge(stage, uint64(closeAt), house);
        vm.stopBroadcast();

        require(badge.closeAt() == closeAt, "closeAt readback");
        require(badge.excludedCount() == house.length, "house list readback");
        require(keccak256(bytes(badge.stage())) == keccak256(bytes(stage)), "stage readback");
        for (uint256 i; i < house.length; ++i) {
            require(badge.isExcluded(house[i]), "house key readback");
        }
        console2.log("TesterBadge      ", address(badge));
        console2.log("chain id         ", block.chainid);
        console2.log("stage            ", stage);
        console2.log("closeAt          ", closeAt);
        console2.log("house keys       ", house.length);
        console2.logBytes32(badge.DOMAIN_SEPARATOR());
    }

    /// A comma-separated address list; unset or empty means none.
    function _addrList(string memory k) internal view returns (address[] memory) {
        if (bytes(vm.envOr(k, string(""))).length == 0) return new address[](0);
        return vm.envAddress(k, ",");
    }
}
