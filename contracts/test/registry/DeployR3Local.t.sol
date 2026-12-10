// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {ZZEC} from "../../src/ZZEC.sol";
import {R3Lib} from "../../src/registry/R3Lib.sol";
import {ZZecL2} from "../../src/registry/ZZecL2.sol";
import {ZZecRegistryL1} from "../../src/registry/ZZecRegistryL1.sol";
import {ZZecRegistryL2} from "../../src/registry/ZZecRegistryL2.sol";
import {DeployR3Local} from "../../script/DeployR3Local.s.sol";

/// Gate L-37 (spec R-05): the local deploy script's predictions, its chain refusals, and the
/// EIP-170 margin (≥ 1,024 B under 24,576) of every registry contract. The three anvils share one
/// EVM here, so each chain uses its own dev account (on real anvils nonces are per chain).
contract DeployR3LocalTest is Test {
    DeployR3Local internal s;

    function setUp() public {
        s = new DeployR3Local();
    }

    function test_R05_predicted_addresses_and_sizes() public {
        vm.chainId(R3Lib.LOCAL_L1);
        vm.setEnv("R3_DEPLOYER_INDEX", "0");
        ZZEC zzec = new ZZEC(address(this));
        address predicted = s.predict();

        vm.chainId(R3Lib.LOCAL_L2_A);
        vm.setEnv("R3_DEPLOYER_INDEX", "1");
        (ZZecL2 ta, ZZecRegistryL2 ra) = s.l2(predicted);
        vm.chainId(R3Lib.LOCAL_L2_B);
        vm.setEnv("R3_DEPLOYER_INDEX", "2");
        (ZZecL2 tb, ZZecRegistryL2 rb) = s.l2(predicted);

        vm.chainId(R3Lib.LOCAL_L1);
        vm.setEnv("R3_DEPLOYER_INDEX", "0");
        vm.setEnv("R3_EXPECT_L1", vm.toString(predicted));
        ZZecRegistryL1 l1 = s.l1(address(zzec), address(0), address(ra), address(ta), address(rb), address(tb));
        assertEq(address(l1), predicted);
        assertEq(ra.aliasedL1Registry(), R3Lib.aliasOf(address(l1)));
        assertEq(ta.minter(), address(ra));
        assertEq(tb.minter(), address(rb));
        ZZecRegistryL1.Route[2] memory rs = l1.routes();
        assertEq(rs[0].destRegistry, address(ra));
        assertEq(rs[1].destToken, address(tb));
        assertEq(l1.minTransfer(), 1_000_000);
        assertEq(rs[0].minRelayFee, 6_000);

        uint256 limit = 24_576 - 1_024;
        assertLe(address(l1).code.length, limit, "ZZecRegistryL1 size");
        assertLe(address(ra).code.length, limit, "ZZecRegistryL2 size");
        assertLe(address(ta).code.length, limit, "ZZecL2 size");
        emit log_named_uint("ZZecRegistryL1 runtime bytes", address(l1).code.length);
        emit log_named_uint("ZZecRegistryL2 runtime bytes", address(ra).code.length);
        emit log_named_uint("ZZecL2 runtime bytes", address(ta).code.length);
    }

    function test_R05_refuses_public_and_unknown_chains() public {
        uint256[5] memory ids = [uint256(1), 11155111, 84532, 421614, 8453];
        for (uint256 k; k < ids.length; ++k) {
            vm.chainId(ids[k]);
            vm.expectRevert(bytes("r3 local: L1 is anvil 31337"));
            s.predict();
            vm.expectRevert(bytes("r3 local: L2 is 31338 or 3133731"));
            s.l2(address(1));
        }
    }

    /// The L1 step refuses when the deployer's nonce moved since the prediction.
    function test_R05_L1_refuses_a_stale_prediction() public {
        vm.chainId(R3Lib.LOCAL_L1);
        vm.setEnv("R3_DEPLOYER_INDEX", "0");
        ZZEC zzec = new ZZEC(address(this));
        address predicted = s.predict();
        vm.chainId(R3Lib.LOCAL_L2_A);
        vm.setEnv("R3_DEPLOYER_INDEX", "1");
        (ZZecL2 ta, ZZecRegistryL2 ra) = s.l2(predicted);
        vm.chainId(R3Lib.LOCAL_L2_B);
        vm.setEnv("R3_DEPLOYER_INDEX", "2");
        (ZZecL2 tb, ZZecRegistryL2 rb) = s.l2(predicted);
        vm.chainId(R3Lib.LOCAL_L1);
        vm.setEnv("R3_DEPLOYER_INDEX", "0");
        vm.setEnv("R3_EXPECT_L1", vm.toString(predicted));
        vm.setNonce(s.deployer(), vm.getNonce(s.deployer()) + 1); // someone used the deployer
        // The registry would land elsewhere while the L2s name the predicted address: refused.
        vm.expectRevert(bytes("r3 local: L1 prediction no longer holds"));
        s.l1(address(zzec), address(0), address(ra), address(ta), address(rb), address(tb));
    }
}
