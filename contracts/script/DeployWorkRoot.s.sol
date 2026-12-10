// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Script, console2} from "forge-std/Script.sol";
import {DisputeWindowRoot} from "../src/DisputeWindowRoot.sol";
import {KnownChains} from "../src/lib/KnownChains.sol";

/// @notice Deploys the dispute-window root (spec v0.11.1 item 124), the `WORK_ROOTS` that
/// `Deploy.s.sol` requires on mainnet and the public testnets. Deploy it first, then pass its
/// address to `Deploy.s.sol` as WORK_ROOTS.
/// Env: ROOT_POSTER (required: the address that posts epoch roots; never SWITCH_SAFE, item 112),
///   SWITCH_SAFE (if set, checked against ROOT_POSTER), ROOT_DISPUTE_WINDOW (seconds, default
///   7 days, GOVERNANCE-v0.2 §3.8; at least 7 days on mainnet and the public testnets, which also
///   outlasts Base's 15 h and Arbitrum's 29 h forced inclusion), ROOT_DISPUTE_BOND (wei, default
///   0.02 ETH, the challenger bonds' value; burned by each dispute).
contract DeployWorkRoot is Script {
    uint64 internal constant PUBLIC_MIN_WINDOW = 7 days;

    function run() external returns (DisputeWindowRoot r) {
        address poster = vm.envAddress("ROOT_POSTER");
        address safe = vm.envOr("SWITCH_SAFE", address(0));
        uint256 window = vm.envOr("ROOT_DISPUTE_WINDOW", uint256(PUBLIC_MIN_WINDOW));
        uint256 bond = vm.envOr("ROOT_DISPUTE_BOND", uint256(0.02 ether));
        check(block.chainid, poster, safe, window, bond);
        vm.startBroadcast();
        // forge-lint: disable-next-line(unsafe-typecast) -- bounded by check()
        r = new DisputeWindowRoot(poster, uint64(window), bond);
        vm.stopBroadcast();
        console2.log("DisputeWindowRoot", address(r));
        console2.log("poster           ", poster);
        console2.log("dispute window   ", window);
        console2.log("dispute bond     ", bond);
    }

    function check(uint256 chainId, address poster, address safe, uint256 window, uint256 bond) public pure {
        require(poster != address(0), "ROOT_POSTER is zero");
        require(poster != safe, "ROOT_POSTER must differ from SWITCH_SAFE (a Safe could ratify its own pause)");
        require(bond > 0, "ROOT_DISPUTE_BOND: at least 1 wei");
        require(window > 0 && window <= type(uint64).max, "ROOT_DISPUTE_WINDOW: 1..2^64-1 s");
        bool publicChain = KnownChains.isSupportedMainnet(chainId) || KnownChains.isPublicTestnet(chainId);
        require(!publicChain || window >= PUBLIC_MIN_WINDOW, "ROOT_DISPUTE_WINDOW: at least 7 days on public chains");
    }
}
