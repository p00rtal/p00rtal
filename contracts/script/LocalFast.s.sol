// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Script} from "forge-std/Script.sol";
import {SimOracleVerifier} from "../test/mocks/SimOracleVerifier.sol";
import {MockPoolVerifier} from "../test/private/MockPoolVerifier.sol";
import {KnownChains} from "../src/lib/KnownChains.sol";

/// @notice LOCAL TESTING ONLY. A one-key stand-in for the treasury, governance and grants Safes
/// (Deploy.s.sol requires code at all three), as infra/evm-private's OperatorAccount.
contract LocalAccount {
    address public immutable owner;

    error NotOwner();
    error CallFailed(bytes reason);

    constructor(address owner_) {
        owner = owner_;
    }

    receive() external payable {}

    function exec(address to, uint256 value, bytes calldata data) external returns (bytes memory ret) {
        if (msg.sender != owner) revert NotOwner();
        bool ok;
        (ok, ret) = to.call{value: value}(data);
        if (!ok) revert CallFailed(ret);
    }
}

/// @notice LOCAL TESTING ONLY (`scripts/local-fast.sh`, `sim/fast/harness.py`). Deploys what
/// `Deploy.s.sol` needs and the harness can't get from the worker: the sim verifier and the three
/// stand-in Safes. Every protocol actor (premiums, gasless intents, the fallback claim, `front`)
/// is a `p00r-worker` role now; the harness drives the rest with plain dev-account calls.
///
/// Refuses every chain id but anvil's and the one PRIVATE_CHAIN_ID names (never a known public
/// id). Accounts are anvil's dev accounts from its public test mnemonic; keys are derived in
/// memory to sign the deploy transactions and are never printed.
///
///   setup(out):  the sim verifier (oracle = dev account 2) and three LocalAccounts owned by dev
///                account 1 (treasury, governance, grants), from dev account 0; addresses to `out`.
contract LocalFast is Script {
    string internal constant MNEMONIC = "test test test test test test test test test test test junk";

    function _guard() internal view {
        uint256 id = block.chainid;
        require(!KnownChains.isKnownMainnet(id) && !KnownChains.isPublicTestnet(id), "local-fast: refused here");
        require(KnownChains.isLocal(id) || vm.envOr("PRIVATE_CHAIN_ID", uint256(0)) == id, "local-fast: local only");
    }

    function _key(uint256 i) internal pure returns (uint256) {
        require(i < 64, "local-fast: dev account index");
        // forge-lint: disable-next-line(unsafe-typecast) -- i < 64
        return vm.deriveKey(MNEMONIC, uint32(i));
    }

    function _who(uint256 i) internal pure returns (address) {
        return vm.addr(_key(i));
    }

    function setup(string calldata out) external {
        _guard();
        vm.startBroadcast(_key(0));
        SimOracleVerifier verifier = new SimOracleVerifier(_who(2));
        LocalAccount treasury = new LocalAccount(_who(1));
        LocalAccount governance = new LocalAccount(_who(1));
        LocalAccount grants = new LocalAccount(_who(1));
        vm.stopBroadcast();
        // v0.11 step 6: the private pool's test verifier (accepts every in-field proof), from
        // account 37 so the deployer's nonces, which Deploy.s.sol predicts, are unchanged.
        vm.startBroadcast(_key(37));
        MockPoolVerifier poolVerifier = new MockPoolVerifier();
        vm.stopBroadcast();
        string memory k = "setup";
        vm.serializeAddress(k, "poolVerifier", address(poolVerifier));
        vm.serializeAddress(k, "verifier", address(verifier));
        vm.serializeAddress(k, "treasury", address(treasury));
        vm.serializeAddress(k, "governance", address(governance));
        vm.writeJson(vm.serializeAddress(k, "grants", address(grants)), out);
    }
}
