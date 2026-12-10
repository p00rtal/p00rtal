// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {TestZZEC, TestZZECClosed} from "../src/TestZZEC.sol";

/// v0.11.1 item 118: the demo's zZEC stand-in has no open faucet and a fixed supply; the open
/// TestZZEC that the sims and tests use is unchanged.
contract TestZZECClosedTest is Test {
    address internal constant HOUSE = address(0xA11CE);
    uint256 internal constant SUPPLY = 10_000e8;

    function test_closed_faucet_refuses_everyone(address caller, uint256 later) public {
        TestZZECClosed z = new TestZZECClosed(HOUSE, SUPPLY);
        later = bound(later, 0, 3650 days);
        vm.warp(block.timestamp + later);
        vm.prank(caller);
        vm.expectRevert(TestZZEC.FaucetClosed.selector);
        z.faucet();
        assertEq(z.totalSupply(), SUPPLY, "nothing minted");
    }

    function test_supply_is_fixed_and_held_by_the_holder(uint256 supply) public {
        supply = bound(supply, 1, type(uint128).max);
        TestZZECClosed z = new TestZZECClosed(HOUSE, supply);
        assertEq(z.balanceOf(HOUSE), supply);
        assertEq(z.totalSupply(), supply);
        assertFalse(z.faucetOpen());
        assertEq(z.decimals(), 8);
        assertEq(z.symbol(), "tzZEC");
    }

    function test_constructor_refuses_zero_holder_or_supply() public {
        vm.expectRevert(TestZZECClosed.BadParams.selector);
        new TestZZECClosed(address(0), SUPPLY);
        vm.expectRevert(TestZZECClosed.BadParams.selector);
        new TestZZECClosed(HOUSE, 0);
    }

    /// The open token keeps its faucet: once a day, 10 tzZEC (what the sims rely on).
    function test_open_token_still_pays_once_a_day() public {
        TestZZEC z = new TestZZEC();
        assertTrue(z.faucetOpen());
        vm.warp(1_000_000);
        vm.prank(HOUSE);
        z.faucet();
        assertEq(z.balanceOf(HOUSE), 10e8);
        vm.prank(HOUSE);
        vm.expectRevert(abi.encodeWithSelector(TestZZEC.FaucetCooldown.selector, uint256(1_000_000 + 1 days)));
        z.faucet();
    }

    /// The closed token keeps the EIP-2612 permit (relayed flows in the demo).
    function test_closed_token_has_permit() public {
        uint256 pk = 0xA11CE5;
        address owner = vm.addr(pk);
        TestZZECClosed z = new TestZZECClosed(owner, SUPPLY);
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 structHash = keccak256(
            abi.encode(
                keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"),
                owner,
                address(this),
                1e8,
                z.nonces(owner),
                deadline
            )
        );
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(pk, keccak256(abi.encodePacked("\x19\x01", z.DOMAIN_SEPARATOR(), structHash)));
        z.permit(owner, address(this), 1e8, deadline, v, r, s);
        assertEq(z.allowance(owner, address(this)), 1e8);
    }
}
