// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {console2} from "forge-std/console2.sol";
import {BurnMintBase} from "./BurnMintBase.sol";
import {BurnMint} from "../src/BurnMint.sol";
import {ZZEC} from "../src/ZZEC.sol";
import {ZcashLightClient} from "../src/ZcashLightClient.sol";

/// v0.11.1 item 32, option (h) (SPEC-contracts-v0.11 items 100-103): a batch leader lands
/// `claimMints` at any time; anyone else lands only once the tag set has sat still for
/// `leaderSilence`, and that landing restarts the clock. So a griefer's batch of 1 can't spoil
/// the leader's proof, and a dead leader stalls batches for at most `leaderSilence`.
contract BatchLeaderTest is BurnMintBase {
    address internal leader = makeAddr("batch-leader");
    uint64 internal constant SILENCE = 1 days;

    function setUp() public override {
        super.setUp();
        BurnMint.Params memory p = _params();
        p.batchLeader = leader;
        p.leaderSilence = SILENCE;
        _deploy(p);
        _advance(100); // about an hour of checkpoint windows: the set is younger than SILENCE
    }

    function _one(bytes32 seed) internal view returns (BurnMint.MintItem[] memory) {
        return _items1(_item(alice, 0.01e8, uint256(seed), _tag(seed)));
    }

    function test_the_leader_lands_at_any_time_and_others_wait_for_the_silence() public {
        assertEq(bm.batchLeader(), leader);
        assertEq(bm.leaderSilence(), SILENCE);
        BurnMint.MintItem[] memory items = _one("m1");
        bytes32 nr = _nextRoot(1);
        _proveBatch(items, nr);
        vm.prank(mallory);
        vm.expectRevert(BurnMint.NotLeader.selector);
        bm.claimMints(items, c8Size, c8Root, nr, PROOF);
        _batch(leader, _one("l1"));
        _batch(leader, _one("l2")); // back to back
        assertEq(bm.rootMovedAt(), vm.getBlockTimestamp());
        // A non-leader lands once the set is SILENCE old, and that landing restarts the clock.
        vm.warp(uint256(bm.rootMovedAt()) + SILENCE - 1);
        items = _one("m2");
        nr = _nextRoot(1);
        _proveBatch(items, nr);
        vm.prank(mallory);
        vm.expectRevert(BurnMint.NotLeader.selector);
        bm.claimMints(items, c8Size, c8Root, nr, PROOF);
        vm.warp(vm.getBlockTimestamp() + 1);
        _batch(mallory, items);
        items = _one("m3");
        nr = _nextRoot(1);
        _proveBatch(items, nr);
        vm.prank(mallory);
        vm.expectRevert(BurnMint.NotLeader.selector);
        bm.claimMints(items, c8Size, c8Root, nr, PROOF);
        _batch(leader, _one("l3")); // the leader isn't held back by the fallback
        _supplyHolds();
    }

    /// The attack (item 32): the leader proves a batch of 10 on the current set, and a griefer
    /// lands a batch of 1 first. As built, the leader's batch reverts `StaleRoot`; now the
    /// griefer's reverts and the leader's lands.
    function test_a_griefer_cannot_spoil_the_leaders_batch() public {
        BurnMint.MintItem[] memory big = new BurnMint.MintItem[](10);
        for (uint256 i; i < 10; ++i) {
            big[i] = _item(address(uint160(0xB000 + i)), 0.01e8, 100 + i, _tag(keccak256(abi.encode("big", i))));
        }
        bytes32 bigRoot = _nextRoot(10);
        _proveBatch(big, bigRoot);
        BurnMint.MintItem[] memory g = _one("grief");
        bytes32 gRoot = _nextRoot(1);
        _proveBatch(g, gRoot);
        vm.prank(mallory);
        vm.expectRevert(BurnMint.NotLeader.selector);
        bm.claimMints(g, c8Size, c8Root, gRoot, PROOF);
        vm.prank(leader);
        (uint256 id, bool minted) = bm.claimMints(big, c8Size, c8Root, bigRoot, PROOF);
        assertEq(id, 1);
        assertTrue(minted);
        _supplyHolds();
    }

    /// No leader (the default in every profile): anyone lands back to back, as before.
    function test_no_leader_is_todays_behaviour() public {
        _deploy(_params());
        _advance(100);
        assertEq(bm.batchLeader(), address(0));
        assertEq(bm.leaderSilence(), 0);
        _batch(mallory, _one("a"));
        _batch(poster, _one("b"));
        _batch(mallory, _one("c"));
        assertEq(bm.nextBatchId(), 4);
    }

    function test_leader_params() public {
        BurnMint.Params memory p = _params();
        p.batchLeader = leader; // and no silence
        assertFalse(_tryDeploy(p));
        p = _params();
        p.leaderSilence = 1 hours; // and no leader
        assertFalse(_tryDeploy(p));
        p.batchLeader = leader;
        p.leaderSilence = 7 days + 1;
        assertFalse(_tryDeploy(p));
        p.leaderSilence = 7 days;
        assertTrue(_tryDeploy(p));
    }

    /// The gas the check and the packed clock add to a batch of 1. Each run is a fresh
    /// deployment, cooled, measured in both orders, so neither run inherits warm state.
    function test_gas_of_a_batch_of_one_with_and_without_a_leader() public {
        uint256 a1 = _measure(true);
        uint256 b1 = _measure(false);
        uint256 b2 = _measure(false);
        uint256 a2 = _measure(true);
        console2.log("gas: claimMints N=1, leader set (call), runs 1 and 4", a1, a2);
        console2.log("gas: claimMints N=1, no leader (call), runs 2 and 3", b1, b2);
    }

    function _measure(bool withLeader) internal returns (uint256 used) {
        BurnMint.Params memory p = _params();
        if (withLeader) {
            p.batchLeader = leader;
            p.leaderSilence = SILENCE;
        }
        _deploy(p);
        _advance(100);
        BurnMint.MintItem[] memory items = _one("g1");
        bytes32 nr = _nextRoot(1);
        _proveBatch(items, nr);
        _coolAll();
        vm.prank(leader);
        uint256 g0 = gasleft();
        bm.claimMints(items, c8Size, c8Root, nr, PROOF);
        used = g0 - gasleft();
    }

    /// One test is one transaction: cool every account a batch touches, so both runs start cold.
    function _coolAll() internal {
        vm.cool(address(bm));
        vm.cool(address(lc));
        vm.cool(address(zz));
        vm.cool(address(verifier));
        vm.cool(alice);
    }

    function _tryDeploy(BurnMint.Params memory p) internal returns (bool) {
        uint256 n = vm.getNonce(address(this));
        ZZEC z = new ZZEC(computeCreateAddress(address(this), n + 2));
        zz = z; // `_lcParams` names the suite's token
        ZcashLightClient.Params memory lp = _lcParams();
        lp.burnMint = computeCreateAddress(address(this), n + 2);
        ZcashLightClient l = new ZcashLightClient(lp, GENESIS, keccak256("genesis"), keccak256("root-genesis"));
        p.zZEC = z;
        p.lightClient = l;
        p.verifier = verifier;
        try new BurnMint(p) returns (BurnMint) {
            return true;
        } catch (bytes memory e) {
            assertEq(bytes4(e), BurnMint.BadParams.selector);
            return false;
        }
    }
}
