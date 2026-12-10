// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {RetireBase} from "./BurnMintRetire.t.sol";
import {BurnMint} from "../src/BurnMint.sol";
import {ZZEC} from "../src/ZZEC.sol";
import {ZcashLightClient} from "../src/ZcashLightClient.sol";
import {EntrySwitch} from "../src/EntrySwitch.sol";
import {WorkRootPublisher} from "../src/WorkRootPublisher.sol";
import {IEntrySwitch} from "../src/interfaces/IEntrySwitch.sol";

/// B8 / X6 over three chained generations: Σ migrated into each successor stays within its
/// predecessor's `snapSupply × honestRate`, and the third generation within the first's, for
/// any holders, fractions and order of calls; with or without a retirement in the first.
contract MigrationChainTest is RetireBase {
    struct Gen {
        BurnMint m;
        ZZEC t;
        EntrySwitch s;
    }

    address internal carol = makeAddr("carol");

    /// A generation with its own switch, token, light client and mint, migrating from `pred`.
    function _gen(BurnMint pred) internal returns (Gen memory g) {
        BurnMint.Params memory p = _params();
        p.predecessor = pred;
        p.predecessorEpoch = 1;
        uint256 n = vm.getNonce(address(this));
        address mintAt = computeCreateAddress(address(this), n + 4);
        g.s = new EntrySwitch(safe, new WorkRootPublisher(makeAddr("publisher")), mintAt); // n, n + 1
        g.t = new ZZEC(mintAt); // n + 2
        ZcashLightClient.Params memory lp = _lcParams();
        lp.zZEC = IERC20(address(g.t));
        lp.burnMint = mintAt;
        p.lightClient = new ZcashLightClient(lp, GENESIS, keccak256("genesis"), keccak256("root-genesis")); // n + 3
        p.zZEC = g.t;
        p.verifier = verifier;
        p.entrySwitch = IEntrySwitch(address(g.s));
        g.m = new BurnMint(p); // n + 4
        assertEq(address(g.m), mintAt);
    }

    /// Every holder migrates a seeded fraction of its clean balance in two calls, in seeded order.
    function _migrateAll(BurnMint to, ZZEC from, address[3] memory who, uint256 seed) internal {
        for (uint256 round; round < 2; ++round) {
            for (uint256 k; k < 3; ++k) {
                address a = who[(k + (seed % 3) + round) % 3];
                uint256 c = from.cleanBalanceOf(a);
                uint256 x = bound(uint256(keccak256(abi.encode(seed, round, k))), 0, c);
                vm.startPrank(a);
                from.approve(address(to), type(uint256).max);
                if (x == 0) {
                    vm.expectRevert(BurnMint.BadAmount.selector);
                    to.migrate(x);
                } else {
                    to.migrate(x);
                }
                vm.stopPrank();
            }
        }
        // More than a clean balance never migrates.
        address b = who[seed % 3];
        uint256 over = from.cleanBalanceOf(b) + 1;
        vm.prank(b);
        vm.expectRevert(BurnMint.BadAmount.selector);
        to.migrate(over);
    }

    function testFuzz_B8_three_generations(uint256 seed, bool retire1, uint64 a0, uint64 a1, uint64 a2) public {
        address[3] memory who = [alice, mallory, carol];
        uint64 good = _tipId();
        uint256[] memory ids = new uint256[](4);
        ids[0] = _minted(alice, bound(a0, 1e6, 3e7), good, "g1-a");
        ids[1] = _minted(mallory, bound(a1, 1e6, 3e7), good, "g1-m");
        ids[2] = _minted(carol, bound(a2, 1e6, 3e7), good, "g1-c");
        if (retire1) {
            (uint64 a, uint64 b,) = _conflict(50);
            ids[3] = _minted(mallory, 2e7, a, "g1-forged");
            _retire(a, b);
            bm.tally().tallyHonest(ids);
            assertTrue(bm.tally().tallyComplete());
            assertLt(bm.tally().honestRate(), 1e18);
        } else {
            _trigger(1);
            assertEq(bm.tally().honestRate(), 1e18);
        }
        uint256 rate1 = bm.tally().honestRate();
        uint256 bound1 = (bm.snapSupply() * rate1) / 1e18;

        Gen memory g2 = _gen(bm);
        _migrateAll(g2.m, zz, who, seed);
        assertLe(g2.m.migrated(), bound1, "B8: generation 2");
        assertEq(g2.t.totalSupply(), g2.m.totalMinted() + g2.m.migrated(), "B1: generation 2");
        assertEq(zz.balanceOf(address(g2.m)), g2.m.migratedIn(), "locked in generation 2");

        vm.prank(safe);
        g2.s.trigger(1, 0); // generation 2's snapshot
        assertEq(g2.m.snapSupply(), g2.m.migrated(), "migrated-in counts in its supply");
        assertEq(g2.m.tally().honestRate(), 1e18);

        Gen memory g3 = _gen(g2.m);
        _migrateAll(g3.m, g2.t, who, seed >> 8);
        assertLe(g3.m.migrated(), g2.m.snapSupply(), "B8: generation 3");
        assertLe(g3.m.migrated(), bound1, "B8: generation 3 within generation 1's bound");
        assertEq(g3.t.totalSupply(), g3.m.migrated());
    }
}
