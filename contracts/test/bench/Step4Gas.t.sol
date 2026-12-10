// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {console2} from "forge-std/console2.sol";
import {RetireBase} from "../BurnMintRetire.t.sol";
import {SwitchFixture} from "../EntrySwitch.t.sol";
import {EscrowSwitchBase} from "../EscrowSwitch.t.sol";
import {Base} from "../Base.t.sol";
import {EntrySwitch} from "../../src/EntrySwitch.sol";
import {BurnMintTally} from "../../src/BurnMintTally.sol";

/// v0.11 build step 4 gas (execution gas, `forge test --match-path test/bench/Step4Gas.t.sol -vv`).
/// Each figure is one call measured with `gasleft()`, every account it touches cooled first
/// (`vm.cool`, as in a fresh transaction) unless noted; the spec's step-4 gas table quotes these.
contract Step4GasSwitch is SwitchFixture {
    function _cool() internal {
        vm.cool(address(sw));
        vm.cool(address(roots));
        vm.cool(address(mint));
    }

    function setUp() public {
        _setUpSwitch();
    }

    function test_gas_switch() public {
        _cool();
        uint256 g = gasleft();
        _trigger(0);
        console2.log("EntrySwitch.trigger(CHAIN):", g - gasleft());
        EntrySwitch.BallotIn[] memory one = new EntrySwitch.BallotIn[](1);
        one[0] = _ballot(7, 0, 0, true);
        _cool();
        g = gasleft();
        sw.castBallots(0, 0, one);
        console2.log("EntrySwitch.castBallots, 1 ballot:", g - gasleft());
        EntrySwitch.BallotIn[] memory six = new EntrySwitch.BallotIn[](6);
        for (uint256 i; i < 6; ++i) {
            six[i] = _ballot(i, 0, 0, true);
        }
        _cool();
        g = gasleft();
        sw.castBallots(0, 0, six);
        console2.log("EntrySwitch.castBallots, 6 ballots:", g - gasleft());
        _trigger(2);
        _cool();
        g = gasleft();
        sw.ratify(0);
        console2.log("EntrySwitch.ratify:", g - gasleft());
        _cool();
        vm.prank(safe);
        g = gasleft();
        sw.lift(2);
        console2.log("EntrySwitch.lift:", g - gasleft());
        _cool();
        g = gasleft();
        sw.isOpen(5);
        console2.log("EntrySwitch.isOpen (view, warm):", g - gasleft());
        _cool();
        g = gasleft();
        sw.pauseClock(5);
        console2.log("EntrySwitch.pauseClock (view, warm):", g - gasleft());
    }

    /// T4 (v0.11.1 item 48): a trigger cut to the budget left, a ratification shortened by the
    /// budget's earlier unratified time, the renewal, and the `budget` view.
    function test_gas_switch_t4() public {
        bytes32 adv = keccak256("advisory");
        _trigger(0);
        vm.warp(vm.getBlockTimestamp() + 1 hours);
        _lift(0);
        vm.warp(vm.getBlockTimestamp() + 1 days);
        _cool();
        vm.prank(safe);
        uint256 g = gasleft();
        sw.trigger(0, adv);
        console2.log("EntrySwitch.trigger(CHAIN), cut to the 23 h left:", g - gasleft());
        _cast(0, 0, _two(6, 7), true);
        _cool();
        g = gasleft();
        sw.ratify(0);
        console2.log("EntrySwitch.ratify, shortened by 1 h:", g - gasleft());
        _cast(0, 1, _two(6, 7), true);
        _cool();
        g = gasleft();
        sw.renew(0);
        console2.log("EntrySwitch.renew:", g - gasleft());
        _cool();
        g = gasleft();
        sw.budget(0);
        console2.log("EntrySwitch.budget (view):", g - gasleft());
    }
}

contract Step4GasMint is RetireBase {
    function _cool() internal {
        vm.cool(address(bm));
        vm.cool(address(bm.tally()));
        vm.cool(address(zz));
        vm.cool(address(lc));
        vm.cool(address(sw));
        vm.cool(address(rv));
    }

    function test_gas_mint_paths() public {
        uint64 cp = _tipId();
        _cool();
        uint256 g = gasleft();
        uint256 id = _claim(poster, cp, 1, alice, 2e7, 7, _tag("g1"));
        console2.log("BurnMint.claimMint (with the switch and retirement gates):", g - gasleft());
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        _cool();
        g = gasleft();
        bm.finalizeMint(id);
        console2.log("BurnMint.finalizeMint (gates, mintedBlock):", g - gasleft());
        _cool();
        vm.prank(alice);
        g = gasleft();
        zz.transfer(mallory, 1e6);
        console2.log("ZZEC.transfer before the snapshot:", g - gasleft());
        _cool();
        vm.prank(safe);
        g = gasleft();
        sw.trigger(1, 0);
        console2.log("EntrySwitch.trigger(MINT) with the snapshot:", g - gasleft());
        _cool();
        vm.prank(alice);
        g = gasleft();
        zz.transfer(mallory, 1e6);
        console2.log("ZZEC.transfer after the snapshot (both records filled):", g - gasleft());
        _cool();
        vm.prank(alice);
        g = gasleft();
        zz.transfer(mallory, 1e6);
        console2.log("ZZEC.transfer after the snapshot (records warm-filled):", g - gasleft());
    }

    function test_gas_retire_tally_migrate() public {
        uint64 good = _tipId();
        uint256[] memory ids = new uint256[](16);
        for (uint256 i; i < 16; ++i) {
            ids[i] = _minted(i % 2 == 0 ? alice : mallory, 1e6, good, keccak256(abi.encode("t", i)));
        }
        (uint64 a, uint64 b,) = _conflict(50);
        _cool();
        uint256 g = gasleft();
        _retire(a, b);
        console2.log("ZcashLightClient.retire(CONFLICT), siblings of the tip:", g - gasleft());
        uint256[] memory one = new uint256[](1);
        one[0] = ids[0];
        BurnMintTally tl = bm.tally();
        _cool();
        g = gasleft();
        tl.tallyHonest(one);
        console2.log("BurnMintTally.tallyHonest, 1 id (takes the lazy snapshot):", g - gasleft());
        uint256[] memory rest = new uint256[](15);
        for (uint256 i; i < 15; ++i) {
            rest[i] = ids[i + 1];
        }
        _cool();
        g = gasleft();
        tl.tallyHonest(rest);
        console2.log("BurnMintTally.tallyHonest, 15 ids:", g - gasleft());
    }
}

contract Step4GasEscrow is EscrowSwitchBase {
    function _cool() internal {
        vm.cool(address(escrow));
        vm.cool(address(sw));
        vm.cool(address(lc));
        vm.cool(address(token));
    }

    function test_gas_escrow_entries() public {
        (bytes32 id,) = _fill(); // warms the token and the order path
        uint32 h = _hPay();
        _cool();
        vm.startPrank(lp);
        uint256 g = gasleft();
        escrow.reserve{value: FILL_BOND}(id, 1e8, h);
        console2.log("escrow.reserve with the switch, clock 0 (no stamp):", g - gasleft());
        vm.stopPrank();
        _trigger(0);
        vm.warp(vm.getBlockTimestamp() + 1 hours);
        vm.prank(safe);
        sw.lift(0);
        (bytes32 id2,) = _fill();
        _cool();
        vm.startPrank(lp);
        g = gasleft();
        escrow.reserve{value: FILL_BOND}(id2, 1e8, h);
        console2.log("escrow.reserve with the switch, clock > 0 (stamp written):", g - gasleft());
        vm.stopPrank();
    }
}

contract Step4GasEscrowNoSwitch is Base {
    function _cool() internal {
        vm.cool(address(escrow));
        vm.cool(address(lc));
        vm.cool(address(token));
    }

    function test_gas_escrow_reserve_without_switch() public {
        bytes32 id = _open(_order(user, 4e8, 1e8));
        _reserve(lp, id, 1e8);
        uint32 h = _hPay();
        _cool();
        vm.startPrank(lp);
        uint256 g = gasleft();
        escrow.reserve{value: FILL_BOND}(id, 1e8, h);
        console2.log("escrow.reserve without a switch (retired() only):", g - gasleft());
        vm.stopPrank();
    }
}
