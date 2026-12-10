// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {PowBudget} from "../src/lib/PowBudget.sol";
import {KnownChains} from "../src/lib/KnownChains.sol";

/// External entry points, so a test can expect the library's reverts.
contract PowBudgetProbe {
    function escrow(uint256 id, uint256 e) external pure {
        PowBudget.requireEscrow(id, e);
    }

    function mint(uint256 id, uint256 m) external pure {
        PowBudget.requireMint(id, m);
    }

    function both(uint256 id, uint256 e, uint256 m) external pure {
        PowBudget.requireRow(id, e, m);
    }
}

/// v0.11 §2.0 / §4.1 (X1): the per-chain PoW budget table, asserted by chain id.
contract PowBudgetTest is Test {
    PowBudgetProbe internal p = new PowBudgetProbe();

    uint256[6] internal rowIds = [uint256(1), 11155111, 8453, 84532, 42161, 421614];
    /// Known public chains with no row (v0.11 item 17, plus every other known mainnet and testnet).
    uint256[6] internal noRow = [uint256(10), 42170, 11155420, 137, 56, 43114];
    /// Local (anvil) and private ids (the pre-beta's and the harness's chain B).
    uint256[4] internal local = [uint256(31337), 31338, 1882206322, 3133731];

    /// The decided split (DECISIONS 2026-11-25; the M3 rows, the planned mainnet setting): the three mainnet
    /// rows sum to exactly 6,000, and each
    /// public testnet takes its mainnet's row.
    function test_rows_sum_to_the_budget() public pure {
        (uint16 le, uint16 lm, bool lk) = PowBudget.row(1);
        (uint16 be, uint16 bm, bool bk) = PowBudget.row(8453);
        (uint16 ae, uint16 am, bool ak) = PowBudget.row(42161);
        assertTrue(lk && bk && ak);
        assertEq(uint256(le) + lm + be + bm + ae + am, PowBudget.TOTAL_BPS);
        assertEq(PowBudget.TOTAL_BPS, 6_000);
        assertEq(keccak256(abi.encode(le, lm, be, bm, ae, am)), keccak256(abi.encode(3_624, 501, 1_500, 0, 375, 0)));
        uint256[2][3] memory pairs = [[uint256(1), 11155111], [uint256(8453), 84532], [uint256(42161), 421614]];
        for (uint256 i; i < 3; ++i) {
            (uint16 e0, uint16 m0,) = PowBudget.row(pairs[i][0]);
            (uint16 e1, uint16 m1, bool k1) = PowBudget.row(pairs[i][1]);
            assertTrue(k1);
            assertEq(e0, e1);
            assertEq(m0, m1);
        }
    }

    /// Every row chain takes exactly its row: the row passes, one bps either way is refused.
    function test_escrow_rows_exact() public {
        for (uint256 i; i < rowIds.length; ++i) {
            (uint16 e,,) = PowBudget.row(rowIds[i]);
            p.escrow(rowIds[i], e);
            vm.expectRevert(PowBudget.WrongSlice.selector);
            p.escrow(rowIds[i], e + 1);
            vm.expectRevert(PowBudget.WrongSlice.selector);
            p.escrow(rowIds[i], e - 1);
            vm.expectRevert(PowBudget.WrongSlice.selector);
            p.escrow(rowIds[i], 0); // no "off" on a public chain
        }
    }

    function test_no_row_refused() public {
        for (uint256 i; i < noRow.length; ++i) {
            assertFalse(PowBudget.isLocalOrPrivate(noRow[i]));
            vm.expectRevert(PowBudget.NoBudgetRow.selector);
            p.escrow(noRow[i], 0);
            vm.expectRevert(PowBudget.NoBudgetRow.selector);
            p.mint(noRow[i], 1);
            vm.expectRevert(PowBudget.NoBudgetRow.selector);
            p.both(noRow[i], 0, 0);
        }
    }

    /// Local and private ids: any slice up to the total, the total itself included, one past it refused.
    function test_local_up_to_the_total() public {
        for (uint256 i; i < local.length; ++i) {
            assertTrue(PowBudget.isLocalOrPrivate(local[i]));
            p.escrow(local[i], 0);
            p.escrow(local[i], 6_000);
            vm.expectRevert(PowBudget.WrongSlice.selector);
            p.escrow(local[i], 6_001);
            p.mint(local[i], 6_000);
            vm.expectRevert(PowBudget.WrongSlice.selector);
            p.mint(local[i], 6_001);
            p.both(local[i], 5_499, 501);
            vm.expectRevert(PowBudget.WrongSlice.selector);
            p.both(local[i], 5_500, 501);
        }
    }

    /// The mint has a slice only on the L1 rows; the L2 rows (mint slice 0) refuse any mint, 0 included.
    function test_mint_only_on_the_l1_rows() public {
        p.mint(1, 501);
        p.mint(11155111, 501);
        vm.expectRevert(PowBudget.WrongSlice.selector);
        p.mint(1, 502);
        vm.expectRevert(PowBudget.WrongSlice.selector);
        p.mint(1, 500);
        uint256[4] memory l2 = [uint256(8453), 84532, 42161, 421614];
        for (uint256 i; i < l2.length; ++i) {
            vm.expectRevert(PowBudget.WrongSlice.selector);
            p.mint(l2[i], 0);
            vm.expectRevert(PowBudget.WrongSlice.selector);
            p.mint(l2[i], 501);
        }
        // The deploy's pair check: the row exactly, both slices.
        p.both(1, 3_624, 501);
        p.both(8453, 1_500, 0);
        vm.expectRevert(PowBudget.WrongSlice.selector);
        p.both(1, 3_624, 0);
        vm.expectRevert(PowBudget.WrongSlice.selector);
        p.both(8453, 1_500, 1);
    }

    /// X1 for any chain id and slice: what passes is at most the total, and on a known public chain it is
    /// that chain's row.
    function testFuzz_whatever_passes_is_in_budget(uint256 id, uint256 e, uint256 m) public view {
        id = bound(id, 0, 2 ** 40);
        if (id % 3 == 0) id = rowIds[id % rowIds.length]; // reach the rows often
        e = bound(e, 0, 20_000);
        m = bound(m, 0, 20_000);
        (uint16 re, uint16 rm, bool known) = PowBudget.row(id);
        try p.escrow(id, e) {
            assertLe(e, PowBudget.TOTAL_BPS);
            if (!PowBudget.isLocalOrPrivate(id)) assertTrue(known && e == re);
        } catch {}
        try p.both(id, e, m) {
            assertLe(e + m, PowBudget.TOTAL_BPS);
            if (!PowBudget.isLocalOrPrivate(id)) assertTrue(known && e == re && m == rm);
        } catch {}
        // A row chain is a known public chain (never "local").
        if (known) assertTrue(KnownChains.isKnownMainnet(id) || KnownChains.isPublicTestnet(id));
    }
}
