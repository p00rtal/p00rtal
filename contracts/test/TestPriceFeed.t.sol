// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {TestPriceFeed} from "./mocks/TestPriceFeed.sol";

/// The swap desk's local test feed (roadmap B5c, L-22) answers like an official aggregator.
contract TestPriceFeedTest is Test {
    TestPriceFeed f;

    function setUp() public {
        vm.warp(1_000_000);
        f = new TestPriceFeed(8, "ETH / USD");
    }

    function test_labelled_and_empty_before_a_push() public view {
        assertEq(f.decimals(), 8);
        assertEq(f.description(), "TEST FEED (no value): ETH / USD");
        (uint80 id, int256 a,, uint256 u, uint80 air) = f.latestRoundData();
        assertEq(id, 0);
        assertEq(a, 0);
        assertEq(u, 0);
        assertEq(air, 0);
    }

    function test_rounds() public {
        f.pushNow(1656_66000000);
        f.push(1700_00000000, block.timestamp - 1600);
        (uint80 id, int256 a,, uint256 u, uint80 air) = f.latestRoundData();
        assertEq(id, 2);
        assertEq(a, 1700_00000000);
        assertEq(u, block.timestamp - 1600);
        assertEq(air, id);
        (, a,, u,) = f.getRoundData(1);
        assertEq(a, 1656_66000000);
        assertEq(u, block.timestamp);
        vm.expectRevert(TestPriceFeed.NoRound.selector);
        f.getRoundData(3);
    }

    function test_only_owner_pushes() public {
        vm.prank(address(0xBEEF));
        vm.expectRevert(TestPriceFeed.NotOwner.selector);
        f.pushNow(1);
    }
}
