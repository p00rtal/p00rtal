// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {ZZEC} from "../src/ZZEC.sol";

/// v0.11 item 7: clean balances (SPEC-contracts-v0.11 §2.5).
contract ZZECTest is Test {
    ZZEC internal z;
    address internal minter = makeAddr("minter");
    address internal a = makeAddr("a");
    address internal b = makeAddr("b");
    address internal c = makeAddr("c");

    function setUp() public {
        z = new ZZEC(minter);
    }

    function _mint(address to, uint256 v) internal {
        vm.prank(minter);
        z.mint(to, v);
    }

    function _snap() internal {
        vm.prank(minter);
        z.snapshot();
    }

    function test_before_the_snapshot_clean_is_the_balance() public {
        _mint(a, 100);
        vm.prank(a);
        z.transfer(b, 30);
        assertEq(z.cleanBalanceOf(a), 70);
        assertEq(z.cleanBalanceOf(b), 30);
        assertEq(z.epoch(), 0);
    }

    function test_snapshot_only_the_minter_and_once() public {
        vm.expectRevert(ZZEC.NotMinter.selector);
        z.snapshot();
        _mint(a, 5);
        _snap();
        assertEq(z.epoch(), 1);
        assertEq(z.snapSupply(), 5);
        vm.prank(minter);
        vm.expectRevert(ZZEC.AlreadySnapshot.selector);
        z.snapshot();
    }

    function test_mints_after_the_snapshot_are_not_clean() public {
        _mint(a, 100);
        _snap();
        _mint(a, 40);
        _mint(b, 7);
        assertEq(z.balanceOf(a), 140);
        assertEq(z.cleanBalanceOf(a), 100);
        assertEq(z.cleanBalanceOf(b), 0);
    }

    function test_transfers_move_clean_first() public {
        _mint(a, 100);
        _snap();
        _mint(a, 50); // a: 150, clean 100
        vm.prank(a);
        z.transfer(b, 120); // all 100 clean go first, then 20 unclean
        assertEq(z.cleanBalanceOf(a), 0);
        assertEq(z.cleanBalanceOf(b), 100);
        vm.prank(b);
        z.transfer(c, 110); // b: 120, clean 100 -> c gets 100 clean + 10 unclean
        assertEq(z.cleanBalanceOf(b), 0);
        assertEq(z.cleanBalanceOf(c), 100);
        assertEq(z.balanceOf(b), 10);
    }

    function test_untouched_account_reads_its_snapshot_balance() public {
        _mint(a, 100);
        _mint(b, 9);
        _snap();
        vm.prank(a);
        z.transfer(c, 1);
        assertEq(z.cleanBalanceOf(b), 9, "never touched since the snapshot");
        _mint(b, 4); // the first touch fills the record from the balance before it
        assertEq(z.cleanBalanceOf(b), 9);
        assertEq(z.balanceOf(b), 13);
    }

    function test_self_and_zero_transfers_keep_clean() public {
        _mint(a, 100);
        _snap();
        _mint(a, 10);
        vm.startPrank(a);
        z.transfer(a, 105);
        assertEq(z.cleanBalanceOf(a), 100);
        z.transfer(b, 0);
        vm.stopPrank();
        assertEq(z.cleanBalanceOf(a), 100);
        assertEq(z.cleanBalanceOf(b), 0);
    }

    function test_transfer_from_moves_the_owners_clean() public {
        _mint(a, 100);
        _snap();
        vm.prank(a);
        z.approve(c, 60);
        vm.prank(c);
        z.transferFrom(a, b, 60);
        assertEq(z.cleanBalanceOf(a), 40);
        assertEq(z.cleanBalanceOf(b), 60);
        assertEq(z.cleanBalanceOf(c), 0);
    }

    function test_a_failed_transfer_changes_nothing() public {
        _mint(a, 10);
        _snap();
        vm.prank(a);
        vm.expectRevert();
        z.transfer(b, 11);
        assertEq(z.cleanBalanceOf(a), 10);
        assertEq(z.cleanBalanceOf(b), 0);
    }

    /// Z1 and Z2 over fuzzed transfer and mint sequences across the snapshot.
    function testFuzz_clean_is_conserved(uint256 seed, uint8 snapAt, uint8 steps) public {
        address[3] memory who = [a, b, c];
        _mint(a, 1_000);
        steps = uint8(bound(steps, 1, 40));
        snapAt = uint8(bound(snapAt, 0, steps));
        for (uint256 i; i < steps; ++i) {
            if (i == snapAt) _snap();
            uint256 r = uint256(keccak256(abi.encode(seed, i)));
            address from = who[r % 3];
            address to = who[(r >> 8) % 3];
            if ((r >> 16) % 4 == 0) {
                _mint(to, bound(r >> 24, 1, 500));
            } else {
                uint256 v = bound(r >> 24, 0, z.balanceOf(from));
                vm.prank(from);
                z.transfer(to, v);
            }
            uint256 sum;
            for (uint256 k; k < 3; ++k) {
                assertLe(z.cleanBalanceOf(who[k]), z.balanceOf(who[k]), "Z1");
                sum += z.cleanBalanceOf(who[k]);
            }
            assertEq(sum, z.epoch() == 0 ? z.totalSupply() : z.snapSupply(), "Z2");
        }
    }
}

/// Handler for Z1-Z3: four actors (one only ever receives post-snapshot mints, the "forger"),
/// mints, transfers in both directions, `transferFrom`, self-transfers and the one snapshot.
/// Built for `fail_on_revert`.
contract ZZECHandler is Test {
    ZZEC internal z;
    address internal minter;
    address[4] internal actors;
    uint256 public snapped;
    uint256 public maxCleanAfter; // the most Σ clean ever read after the snapshot

    string[] public names;
    mapping(bytes32 => uint256) public calls;
    mapping(bytes32 => uint256) public noops;

    constructor(ZZEC z_, address minter_, address[4] memory actors_) {
        z = z_;
        minter = minter_;
        actors = actors_;
        string[5] memory n = ["mint", "transfer", "transferFrom", "selfTransfer", "snapshotOrForge"];
        for (uint256 i; i < n.length; ++i) {
            names.push(n[i]);
        }
    }

    function nameCount() external view returns (uint256) {
        return names.length;
    }

    function actor(uint256 i) external view returns (address) {
        return actors[i];
    }

    function _call(string memory n) internal {
        calls[keccak256(bytes(n))]++;
    }

    function _noop(string memory n) internal {
        noops[keccak256(bytes(n))]++;
    }

    function mint(uint256 to, uint256 v) external {
        _call("mint");
        v = bound(v, 1, 1e14);
        vm.prank(minter);
        z.mint(actors[bound(to, 0, 3)], v);
        _track();
    }

    function transfer(uint256 from, uint256 to, uint256 v) external {
        _call("transfer");
        address f = actors[bound(from, 0, 3)];
        address t = actors[bound(to, 0, 3)];
        v = bound(v, 0, z.balanceOf(f));
        vm.prank(f);
        z.transfer(t, v);
        _track();
    }

    function transferFrom(uint256 from, uint256 to, uint256 spender, uint256 v) external {
        _call("transferFrom");
        address f = actors[bound(from, 0, 3)];
        address t = actors[bound(to, 0, 3)];
        address s = actors[bound(spender, 0, 3)];
        v = bound(v, 0, z.balanceOf(f));
        vm.prank(f);
        z.approve(s, v);
        vm.prank(s);
        z.transferFrom(f, t, v);
        _track();
    }

    function selfTransfer(uint256 who, uint256 v) external {
        _call("selfTransfer");
        address f = actors[bound(who, 0, 3)];
        v = bound(v, 0, z.balanceOf(f));
        vm.prank(f);
        z.transfer(f, v);
        _track();
    }

    /// The one snapshot; once taken, a mint to the forger (value the next generation must refuse).
    function snapshotOrForge(uint256 v) external {
        _call("snapshotOrForge");
        if (z.epoch() != 0) {
            vm.prank(minter);
            z.mint(actors[3], bound(v, 1, 1e14));
            return _track();
        }
        vm.prank(minter);
        z.snapshot();
        snapped = 1;
        _track();
    }

    function cleanSum() public view returns (uint256 s) {
        for (uint256 i; i < 4; ++i) {
            s += z.cleanBalanceOf(actors[i]);
        }
    }

    function _track() internal {
        if (z.epoch() == 0) return;
        uint256 s = cleanSum();
        if (s > maxCleanAfter) maxCleanAfter = s;
    }
}

contract ZZECInvariants is Test {
    ZZEC internal z;
    ZZECHandler internal h;
    address internal minter = makeAddr("minter");

    function setUp() public {
        z = new ZZEC(minter);
        address[4] memory act = [makeAddr("a"), makeAddr("b"), makeAddr("c"), makeAddr("forger")];
        vm.startPrank(minter);
        z.mint(act[0], 1e12);
        z.mint(act[1], 5e11);
        vm.stopPrank();
        h = new ZZECHandler(z, minter, act);
        targetContract(address(h));
    }

    /// Z1: clean never exceeds the balance.
    function invariant_Z1_clean_within_balance() public view {
        for (uint256 i; i < 4; ++i) {
            assertLe(z.cleanBalanceOf(h.actor(i)), z.balanceOf(h.actor(i)), "Z1");
        }
    }

    /// Z2: Σ clean == the supply at the snapshot (nothing burns), an equality; before it, the supply.
    function invariant_Z2_clean_sum() public view {
        assertEq(h.cleanSum(), z.epoch() == 0 ? z.totalSupply() : z.snapSupply(), "Z2");
    }

    /// Z3: clean is never created after the snapshot: the largest Σ clean ever read is the snapshot's.
    function invariant_Z3_no_new_clean() public view {
        if (z.epoch() != 0) assertEq(h.maxCleanAfter(), z.snapSupply(), "Z3");
    }

    function afterInvariant() external {
        if (!vm.envOr("P00R_INV_STATS", false)) return;
        uint256 n = h.nameCount();
        for (uint256 i; i < n; ++i) {
            string memory act = h.names(i);
            bytes32 key = keccak256(bytes(act));
            vm.writeLine(
                "out/inv-stats.txt",
                string.concat("ZZECInvariants ", act, " ", vm.toString(h.calls(key)), " ", vm.toString(h.noops(key)))
            );
        }
    }
}
