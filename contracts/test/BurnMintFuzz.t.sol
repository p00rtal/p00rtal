// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {BurnMintBase} from "./BurnMintBase.sol";
import {BurnMint} from "../src/BurnMint.sol";

/// Fuzzed caps and queues: random burn sizes, arrival times, raises and chain growth.
contract BurnMintFuzz is BurnMintBase {
    /// The daily queue: whatever arrives when, the mints accepted from any acceptance on fit the
    /// daily capacity since then plus one day's cap, places are FIFO, and every burn mints once
    /// the capacity reaches its place (never refused).
    function testFuzz_daily_queue(uint64[8] memory amounts, uint32[8] memory gaps, uint8 raiseAt) public {
        uint256 n = amounts.length;
        uint256[] memory ids = new uint256[](n);
        uint256[] memory capAt = new uint256[](n);
        uint256 prevEnd;
        for (uint256 i; i < n; ++i) {
            vm.warp(vm.getBlockTimestamp() + bound(gaps[i], 0, 3 days));
            uint256 cur = bm.dailyMintCap();
            if (i == raiseAt % n && cur < DAY_MAX) {
                uint256 next = cur * 10 > DAY_MAX ? DAY_MAX : cur * 10;
                vm.prank(governance);
                bm.queueDailyMintCap(next);
                vm.warp(vm.getBlockTimestamp() + DELAY);
                bm.executeDailyMintCap();
            }
            _advance(200); // keep the PoW queue out of the way
            uint256 amount = bound(amounts[i], 1, MAX_MINT);
            ids[i] = _claim(alice, amount, _tag(bytes32(i + 1)));
            vm.warp(vm.getBlockTimestamp() + WINDOW);
            capAt[i] = bm.dayCapacity();
            bm.finalizeMint(ids[i]); // accepts, mints if there is room
            BurnMint.Mint memory m = bm.getMint(ids[i]);
            assertGt(m.dayEnd, prevEnd, "FIFO");
            prevEnd = m.dayEnd;
            _checkDayBound(ids, capAt, i + 1);
        }
        // Drain: every burn mints, in order, once the clock reaches it.
        vm.warp(vm.getBlockTimestamp() + 90 days);
        _advance(400);
        for (uint256 i; i < n; ++i) {
            if (bm.getMint(ids[i]).status == BurnMint.Status.Queued) assertTrue(bm.finalizeMint(ids[i]));
        }
        assertEq(bm.totalQueued(), 0);
        assertEq(zz.totalSupply(), bm.totalBurned(), "drained: supply == burned");
    }

    function _checkDayBound(uint256[] memory ids, uint256[] memory capAt, uint256 n) internal view {
        uint256 dayNow = bm.dayCapacity();
        uint256 cap = bm.dailyMintCap();
        for (uint256 k; k < n; ++k) {
            uint256 sum;
            for (uint256 j = k; j < n; ++j) {
                if (bm.getMint(ids[j]).status == BurnMint.Status.Minted) sum += bm.getMint(ids[j]).amount;
            }
            assertLe(sum, dayNow - capAt[k] + cap, "daily cap exceeded");
        }
    }

    /// The PoW queue: mints anchored on checkpoints above any height fit κ × the subsidy of the
    /// blocks proven above it (plus the depth).
    function testFuzz_pow_queue(uint64[6] memory amounts, uint16[6] memory spans) public {
        BurnMint.Params memory p = _params();
        p.initialDailyMintCap = DAY_MAX; // the daily cap out of the way
        p.anchorCapBps = 100; // κ 1%: 0.0052 ZEC a block, so the PoW queue binds
        _deploy(p);
        uint256 n = amounts.length;
        uint256[] memory ids = new uint256[](n);
        uint256[] memory parent = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            uint32 span = uint32(bound(spans[i], CONF, 2_000)); // a confirmed burn fits the anchor
            uint32 parentH = tipH;
            uint64 cp = _advance(span);
            ids[i] = _claim(poster, cp, 1, alice, bound(amounts[i], 1, MAX_MINT), i, _tag(bytes32(i + 7)));
            parent[i] = parentH;
            vm.warp(vm.getBlockTimestamp() + WINDOW);
            bm.finalizeMint(ids[i]);
            for (uint256 j; j <= i; ++j) {
                if (bm.getMint(ids[j]).status == BurnMint.Status.Queued) {
                    try bm.finalizeMint(ids[j]) {} catch {}
                }
            }
            uint256 powNow = bm.capacityAt(uint256(lc.tipHeight()) + DEPTH);
            for (uint256 k; k <= i; ++k) {
                uint256 sum;
                for (uint256 j; j <= i; ++j) {
                    BurnMint.Mint memory m = bm.getMint(ids[j]);
                    if (m.status == BurnMint.Status.Minted && parent[j] >= parent[k]) sum += m.amount;
                }
                assertLe(sum, powNow - bm.capacityAt(parent[k]), "PoW cap exceeded");
            }
        }
        _supplyHolds();
    }

    /// The raise rule, as `fillCap`'s: above the current cap, at most ×10, at most the max.
    function testFuzz_raise_rule(uint256 cap) public {
        cap = bound(cap, 0, DAY_MAX * 2);
        bool ok = cap > DAY0 && cap <= DAY0 * 10 && cap <= DAY_MAX;
        vm.prank(governance);
        if (!ok) vm.expectRevert(BurnMint.BadMintCap.selector);
        bm.queueDailyMintCap(cap);
        if (ok) {
            vm.warp(vm.getBlockTimestamp() + DELAY);
            bm.executeDailyMintCap();
            assertEq(bm.dailyMintCap(), cap);
        }
    }

    /// The daily capacity is continuous and monotone across raises, and grows at the cap in force.
    function testFuzz_day_capacity_continuous(uint32 t1, uint32 t2, uint8 mult) public {
        vm.warp(vm.getBlockTimestamp() + bound(t1, 0, 365 days));
        uint256 before = bm.dayCapacity();
        uint256 cap = DAY0 * bound(mult, 2, 10);
        vm.prank(governance);
        bm.queueDailyMintCap(cap);
        vm.warp(vm.getBlockTimestamp() + DELAY);
        uint256 atRaise = bm.dayCapacity();
        assertEq(atRaise, before + (uint256(DELAY) * DAY0) / 1 days);
        bm.executeDailyMintCap();
        assertEq(bm.dayCapacity(), atRaise, "continuous at the raise");
        uint256 dt = bound(t2, 0, 365 days);
        vm.warp(vm.getBlockTimestamp() + dt);
        assertEq(bm.dayCapacity(), atRaise + (dt * cap) / 1 days);
    }
}
