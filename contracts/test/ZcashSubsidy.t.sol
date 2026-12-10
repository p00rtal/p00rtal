// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {ZcashSubsidy} from "../src/lib/ZcashSubsidy.sol";

/// v0.11 §2.0 / §4.2: the subsidy from the height. Golden vectors from `tools/econ/subsidy.py export`
/// (the same model in Python, its rows checked against the pinned zebrad's `getblocksubsidy` by
/// `scripts/zebrad-subsidy.sh`), the zebrad answers themselves, and properties against an independent
/// per-segment reference across the whole accepted domain.
contract ZcashSubsidyTest is Test {
    string internal constant GOLDEN = "test/golden/zcash-subsidy.json";
    string internal constant ZEBRAD = "test/golden/zcash-subsidy-zebrad.json";

    // ------------------------------------------------------------------ reference

    /// S(h) segment by segment: [0, hNext) at s0, then [hNext + (k - 1)I, hNext + kI) at s0 >> k, with no
    /// cap on k (the library walks MAX_HALVINGS whole intervals, then one more at the next rate).
    function _sRef(uint256 h, uint256 s0, uint256 hNext, uint256 interval) internal pure returns (uint256 s) {
        if (interval == 0) return h * s0;
        uint256 lo;
        uint256 hi = hNext;
        uint256 rate = s0;
        for (uint256 k = 1;; ++k) {
            if (h <= hi) return s + (h - lo) * rate;
            s += (hi - lo) * rate;
            lo = hi;
            hi += interval;
            rate = k < 256 ? s0 >> k : 0;
        }
    }

    /// The last height the model is exact on: one interval past the MAX_HALVINGS whole ones.
    function _exactEnd(uint256 hNext, uint256 interval) internal pure returns (uint256) {
        return hNext + (ZcashSubsidy.MAX_HALVINGS + 1) * interval;
    }

    function _schedule(uint256 s0, uint256 hNext, uint256 interval)
        internal
        pure
        returns (uint256, uint256, uint256)
    {
        // The deploy domain: s0 < 2^64, heights and intervals < 2^32 (constructors: s0 >= 2^5, interval >= 1).
        return (bound(s0, 32, type(uint64).max), bound(hNext, 0, type(uint32).max), bound(interval, 1, type(uint32).max));
    }

    // ------------------------------------------------------------------ golden vectors

    function test_golden_vectors() public view {
        string memory j = vm.readFile(GOLDEN);
        assertEq(vm.parseJsonUint(j, ".maxHalvings"), ZcashSubsidy.MAX_HALVINGS, "the model's walk length");
        uint256 checked;
        for (uint256 n; n < 2; ++n) {
            string memory k = string.concat(".networks[", vm.toString(n), "]");
            uint256 s0 = vm.parseJsonUint(j, string.concat(k, ".s0"));
            uint256 hNext = vm.parseJsonUint(j, string.concat(k, ".hNext"));
            uint256 interval = vm.parseJsonUint(j, string.concat(k, ".interval"));
            uint256[] memory hs = vm.parseJsonUintArray(j, string.concat(k, ".heights"));
            uint256[] memory sub = vm.parseJsonUintArray(j, string.concat(k, ".subsidy"));
            string[] memory cum = vm.parseJsonStringArray(j, string.concat(k, ".cumulative"));
            assertEq(hs.length, sub.length);
            assertEq(hs.length, cum.length);
            assertGt(hs.length, 20);
            for (uint256 i; i < hs.length; ++i) {
                assertEq(ZcashSubsidy.subsidyAt(hs[i], s0, hNext, interval), sub[i], "subsidyAt");
                assertEq(ZcashSubsidy.cumulative(hs[i], s0, hNext, interval), vm.parseUint(cum[i]), "cumulative");
                ++checked;
            }
        }
        assertEq(checked, 56);
    }

    /// The rows themselves, as the deploy pins them (`Deploy.s.sol` `_scheduleRow`).
    function test_golden_rows() public view {
        string memory j = vm.readFile(GOLDEN);
        assertEq(vm.parseJsonString(j, ".networks[0].name"), "mainnet");
        assertEq(vm.parseJsonUint(j, ".networks[0].s0"), 52_083_333);
        assertEq(vm.parseJsonUint(j, ".networks[0].hNext"), 6_132_390);
        assertEq(vm.parseJsonUint(j, ".networks[0].interval"), 5_040_000);
        assertEq(vm.parseJsonString(j, ".networks[1].name"), "testnet");
        assertEq(vm.parseJsonUint(j, ".networks[1].s0"), 52_083_333);
        assertEq(vm.parseJsonUint(j, ".networks[1].hNext"), 4_497_948);
        assertEq(vm.parseJsonUint(j, ".networks[1].interval"), 5_040_000);
    }

    /// zebrad's own `getblocksubsidy` answers (offline, the pinned image): every height from NU7 on matches
    /// `subsidyAt`; the one height below NU7 (75 s blocks) is out of the model's domain and is skipped.
    function test_zebrad_answers() public view {
        string memory g = vm.readFile(GOLDEN);
        string memory z = vm.readFile(ZEBRAD);
        string[2] memory nets = ["mainnet", "testnet"];
        uint256 checked;
        for (uint256 n; n < 2; ++n) {
            string memory k = string.concat(".networks[", vm.toString(n), "]");
            uint256 nu7 = vm.parseJsonUint(g, string.concat(k, ".nu7"));
            uint256 s0 = vm.parseJsonUint(g, string.concat(k, ".s0"));
            uint256 hNext = vm.parseJsonUint(g, string.concat(k, ".hNext"));
            uint256 interval = vm.parseJsonUint(g, string.concat(k, ".interval"));
            string[] memory keys = vm.parseJsonKeys(z, string.concat(".", nets[n]));
            assertGt(keys.length, 5);
            for (uint256 i; i < keys.length; ++i) {
                uint256 h = vm.parseUint(keys[i]);
                uint256 want = vm.parseJsonUint(z, string.concat(".", nets[n], "['", keys[i], "']"));
                if (h < nu7) continue;
                assertEq(ZcashSubsidy.subsidyAt(h, s0, hNext, interval), want, "zebrad getblocksubsidy");
                ++checked;
            }
        }
        assertGe(checked, 16);
    }

    // ------------------------------------------------------------------ units

    function test_mainnet_boundaries() public pure {
        uint256 s0 = 52_083_333;
        uint256 hn = 6_132_390;
        uint256 iv = 5_040_000;
        assertEq(ZcashSubsidy.subsidyAt(hn - 1, s0, hn, iv), s0);
        assertEq(ZcashSubsidy.subsidyAt(hn, s0, hn, iv), 26_041_666);
        assertEq(ZcashSubsidy.subsidyAt(hn + iv - 1, s0, hn, iv), 26_041_666);
        assertEq(ZcashSubsidy.subsidyAt(hn + iv, s0, hn, iv), 13_020_833);
        // The cumulative's step across the boundary is the block's subsidy.
        assertEq(ZcashSubsidy.cumulative(hn + 1, s0, hn, iv) - ZcashSubsidy.cumulative(hn, s0, hn, iv), 26_041_666);
        assertEq(ZcashSubsidy.cumulative(hn, s0, hn, iv) - ZcashSubsidy.cumulative(hn - 1, s0, hn, iv), s0);
    }

    /// interval 0 is "no halving" in both functions (constructors refuse it when s0 > 0).
    function test_interval_zero_is_constant() public pure {
        assertEq(ZcashSubsidy.cumulative(10, 7, 3, 0), 70);
        assertEq(ZcashSubsidy.subsidyAt(10, 7, 3, 0), 7);
        assertEq(ZcashSubsidy.cumulative(10, 0, 3, 5), 0);
        assertEq(ZcashSubsidy.subsidyAt(1e9, 0, 3, 5), 0);
    }

    /// s0 = 2^5 is the least the constructors take: every rate the model reaches, the tail's included, is >= 1.
    function test_least_s0_keeps_every_rate_positive() public pure {
        uint256 s0 = 2 ** (ZcashSubsidy.MAX_HALVINGS + 1);
        uint256 end = _exactEnd(100, 10);
        assertEq(ZcashSubsidy.subsidyAt(end - 1, s0, 100, 10), 1);
        assertEq(ZcashSubsidy.subsidyAt(end - 1, s0 - 1, 100, 10), 0, "one below: the tail rate is 0");
    }

    /// Past the exact domain the library keeps the tail rate (an overstatement only there, and every
    /// user keeps its reads inside the domain: constructors check maxHeight + depth against it).
    function test_past_the_domain_is_the_tail_rate() public pure {
        uint256 end = _exactEnd(100, 10);
        assertEq(ZcashSubsidy.cumulative(end, 1e8, 100, 10), _sRef(end, 1e8, 100, 10), "exact at the end");
        assertGt(ZcashSubsidy.cumulative(end + 10, 1e8, 100, 10), _sRef(end + 10, 1e8, 100, 10));
    }

    // ------------------------------------------------------------------ properties

    /// S(h + 1) - S(h) == subsidyAt(h) at every height of the exact domain, for every accepted schedule.
    function testFuzz_step_is_the_block_subsidy(uint256 h, uint256 s0, uint256 hNext, uint256 interval) public pure {
        (s0, hNext, interval) = _schedule(s0, hNext, interval);
        h = bound(h, 0, _exactEnd(hNext, interval) - 1);
        assertEq(
            ZcashSubsidy.cumulative(h + 1, s0, hNext, interval) - ZcashSubsidy.cumulative(h, s0, hNext, interval),
            ZcashSubsidy.subsidyAt(h, s0, hNext, interval)
        );
    }

    /// The same at the segment edges: the last block of each rate and the first of the next.
    function testFuzz_step_at_every_boundary(uint256 k, uint256 s0, uint256 hNext, uint256 interval) public pure {
        (s0, hNext, interval) = _schedule(s0, hNext, interval);
        k = bound(k, 0, ZcashSubsidy.MAX_HALVINGS + 1);
        uint256 b = hNext + k * interval; // the first block at s0 >> (k + 1)
        if (b > 0) {
            assertEq(
                ZcashSubsidy.cumulative(b, s0, hNext, interval) - ZcashSubsidy.cumulative(b - 1, s0, hNext, interval),
                k == 0 ? s0 : s0 >> k
            );
        }
        if (b < _exactEnd(hNext, interval)) {
            assertEq(ZcashSubsidy.subsidyAt(b, s0, hNext, interval), s0 >> (k + 1));
        }
    }

    /// The library equals the per-segment reference on the whole exact domain.
    function testFuzz_matches_the_reference(uint256 h, uint256 s0, uint256 hNext, uint256 interval) public pure {
        (s0, hNext, interval) = _schedule(s0, hNext, interval);
        h = bound(h, 0, _exactEnd(hNext, interval));
        assertEq(ZcashSubsidy.cumulative(h, s0, hNext, interval), _sRef(h, s0, hNext, interval));
    }

    /// Non-decreasing everywhere (the FIFO bound of every queue relies on it), inside the domain or not.
    function testFuzz_monotone(uint256 a, uint256 b, uint256 s0, uint256 hNext, uint256 interval) public pure {
        (s0, hNext, interval) = _schedule(s0, hNext, interval);
        a = bound(a, 0, type(uint64).max);
        b = bound(b, a, type(uint64).max);
        assertLe(ZcashSubsidy.cumulative(a, s0, hNext, interval), ZcashSubsidy.cumulative(b, s0, hNext, interval));
        assertGe(ZcashSubsidy.subsidyAt(a, s0, hNext, interval), ZcashSubsidy.subsidyAt(b, s0, hNext, interval));
    }

    /// A span's capacity never exceeds the un-halved rate's, and halves with each halving: what a queue of
    /// slice κ opens over [a, b) is within one zat of κ × (S(b) - S(a)) / 10,000.
    function testFuzz_capacity_is_the_slice_of_S(uint256 a, uint256 b, uint256 kBps, uint256 s0, uint256 hNext, uint256 iv)
        public
        pure
    {
        (s0, hNext, iv) = _schedule(s0, hNext, iv);
        kBps = bound(kBps, 0, 10_000);
        uint256 end = _exactEnd(hNext, iv);
        a = bound(a, 0, end);
        b = bound(b, a, end);
        uint256 ds = _sRef(b, s0, hNext, iv) - _sRef(a, s0, hNext, iv);
        uint256 dc = ZcashSubsidy.capacity(b, kBps, s0, hNext, iv) - ZcashSubsidy.capacity(a, kBps, s0, hNext, iv);
        assertLe(dc, (kBps * ds) / 10_000 + 1);
        assertGe(dc + 1, (kBps * ds) / 10_000);
        assertLe(ds, (b - a) * s0);
    }
}
