// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {TrailingCredit} from "../src/lib/TrailingCredit.sol";

contract TrailingHarness {
    using TrailingCredit for TrailingCredit.Data;

    uint256 public immutable start;
    TrailingCredit.Data internal d;

    constructor() {
        start = block.timestamp;
    }

    function add(uint256 amount) external {
        d.add(start, amount);
    }

    function get() external view returns (uint256) {
        return TrailingCredit.get(d, start, block.timestamp);
    }
}

contract TrailingCreditTest is Test {
    uint256 internal constant W = 365 days;
    TrailingHarness internal h;
    uint256 internal t0;

    function setUp() public {
        vm.warp(1_700_000_000);
        t0 = vm.getBlockTimestamp();
        h = new TrailingHarness();
    }

    /// Exact inside the window; the previous window fades linearly; gone after two windows.
    function test_window_shape() public {
        h.add(100);
        vm.warp(t0 + W - 1);
        assertEq(h.get(), 100, "the current window counts in full");
        h.add(20);
        vm.warp(t0 + W);
        assertEq(h.get(), 120, "a new window starts with the whole previous one");
        vm.warp(t0 + W + W / 4);
        assertEq(h.get(), 90, "then fades with the time left");
        h.add(5);
        assertEq(h.get(), 95);
        vm.warp(t0 + 2 * W);
        assertEq(h.get(), 5);
        vm.warp(t0 + 3 * W);
        assertEq(h.get(), 0, "nothing older than two windows");
        h.add(7);
        assertEq(h.get(), 7, "a skipped window leaves no previous");
    }

    function test_saturates() public {
        h.add(type(uint112).max);
        h.add(1);
        assertEq(h.get(), type(uint112).max);
    }

    /// Against a reference: with bookings at random times, the estimate always lies between the
    /// exact sum of the current fixed window and the exact sum of the last two fixed windows.
    function testFuzz_bounded_by_exact_sums(uint256[6] memory amts, uint256[6] memory gaps) public {
        uint256[6] memory at;
        uint256 t = t0;
        for (uint256 i; i < 6; ++i) {
            t += bound(gaps[i], 0, 200 days);
            amts[i] = bound(amts[i], 0, 1e30);
            vm.warp(t);
            h.add(amts[i]);
            at[i] = t;
        }
        uint256 now_ = t + bound(gaps[0] ^ gaps[5], 0, 400 days);
        vm.warp(now_);
        uint256 twoWindows;
        uint256 curStart = t0 + ((now_ - t0) / W) * W;
        for (uint256 i; i < 6; ++i) {
            if (at[i] >= curStart - (curStart >= t0 + W ? W : 0)) twoWindows += amts[i];
        }
        uint256 got = h.get();
        assertLe(got, twoWindows, "never counts more than the last two fixed windows");
        // Amounts booked in the current fixed window are always counted in full.
        uint256 cur;
        for (uint256 i; i < 6; ++i) {
            if (at[i] >= curStart) cur += amts[i];
        }
        assertGe(got, cur);
    }
}
