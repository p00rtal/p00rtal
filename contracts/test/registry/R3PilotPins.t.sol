// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {ZZEC} from "../../src/ZZEC.sol";
import {R3Lib} from "../../src/registry/R3Lib.sol";
import {L1ToL2} from "../../src/registry/L1ToL2.sol";
import {ZZecRegistryL1} from "../../src/registry/ZZecRegistryL1.sol";
import {CheckpointRelay} from "../../src/registry/CheckpointRelay.sol";
import {ILightClientSource} from "../../src/registry/interfaces/IMirror.sol";
import {R3Base} from "./R3Base.sol";
import {MockLightClient} from "./LaneMocks.sol";
import {MockEntrySwitch} from "./R3Mocks.sol";
import {PilotOperated, PilotBurnMint, PilotLightClient} from "../../script/r3pilot/PilotStandIns.sol";

/// The public-testnet messenger pins of the R3 pilot (spec §6.2 step 9; an internal record
/// §1): the production `ZZecRegistryL1` and `CheckpointRelay` (no test override) accept exactly the
/// pinned Base Sepolia portal and Arbitrum Sepolia inbox, at their addresses and with the proxies'
/// runtime code read from Sepolia on 2026-12-06 (test/fixtures/r3pilot/*.hex), and refuse every other
/// address, code, chain or kind. Offline: the code is etched from the fixtures; the fork dry run
/// (infra/r3-pilot/r3-pilot.sh dry-run) checks the same constructors against Sepolia itself.
contract R3PilotPinsTest is R3Base {
    bytes internal portalCode;
    bytes internal inboxCode;

    function setUp() public {
        vm.warp(1_800_000_000);
        portalCode = vm.parseBytes(vm.trim(vm.readFile("test/fixtures/r3pilot/base-sepolia-portal-proxy.hex")));
        inboxCode = vm.parseBytes(vm.trim(vm.readFile("test/fixtures/r3pilot/arb-sepolia-inbox-proxy.hex")));
        zzec = new ZZEC(address(this));
        sw = new MockEntrySwitch();
    }

    function _cfg(address portal, address inbox) internal returns (ZZecRegistryL1.Config memory c) {
        c.zZEC = zzec;
        c.entrySwitch = address(sw);
        c.route0 = ZZecRegistryL1.Route(
            R3Lib.BASE_SEPOLIA, makeAddr("regB"), makeAddr("tokB"), ZZecRegistryL1.Kind.OP_PORTAL, portal, FEE, MIN_L2_GAS
        );
        c.route1 = ZZecRegistryL1.Route(
            R3Lib.ARBITRUM_SEPOLIA, makeAddr("regA"), makeAddr("tokA"), ZZecRegistryL1.Kind.ARB_INBOX, inbox, FEE, MIN_L2_GAS
        );
        c.minTransfer = MIN_TRANSFER;
        c.openAt = uint64(block.timestamp + 7200);
    }

    function _etchReal() internal {
        vm.etch(L1ToL2.BASE_SEPOLIA_PORTAL, portalCode);
        vm.etch(L1ToL2.ARB_SEPOLIA_INBOX, inboxCode);
    }

    function test_fixtures_hash_to_the_pins() public view {
        assertEq(keccak256(portalCode), L1ToL2.BASE_SEPOLIA_PORTAL_CODEHASH, "portal proxy code");
        assertEq(keccak256(inboxCode), L1ToL2.ARB_SEPOLIA_INBOX_CODEHASH, "inbox proxy code");
        assertEq(portalCode.length, 2059);
        assertEq(inboxCode.length, 2147);
    }

    function test_registry_accepts_the_pinned_messengers_on_sepolia() public {
        vm.chainId(R3Lib.SEPOLIA);
        _etchReal();
        ZZecRegistryL1 reg = new ZZecRegistryL1(_cfg(L1ToL2.BASE_SEPOLIA_PORTAL, L1ToL2.ARB_SEPOLIA_INBOX));
        ZZecRegistryL1.Route[2] memory rs = reg.routes();
        assertEq(rs[0].messenger, L1ToL2.BASE_SEPOLIA_PORTAL);
        assertEq(rs[1].messenger, L1ToL2.ARB_SEPOLIA_INBOX);
    }

    function test_registry_refuses_the_same_code_at_another_address() public {
        vm.chainId(R3Lib.SEPOLIA);
        _etchReal();
        address fakePortal = makeAddr("fakePortal");
        address fakeInbox = makeAddr("fakeInbox");
        vm.etch(fakePortal, portalCode);
        vm.etch(fakeInbox, inboxCode);
        vm.expectRevert(ZZecRegistryL1.BadParams.selector);
        new ZZecRegistryL1(_cfg(fakePortal, L1ToL2.ARB_SEPOLIA_INBOX));
        vm.expectRevert(ZZecRegistryL1.BadParams.selector);
        new ZZecRegistryL1(_cfg(L1ToL2.BASE_SEPOLIA_PORTAL, fakeInbox));
        // Arbitrum's bridge proxy has the inbox proxy's code hash: the address pin is what tells them apart.
        address bridge = 0x38f918D0E9F1b721EDaA41302E399fa1B79333a9;
        vm.etch(bridge, inboxCode);
        vm.expectRevert(ZZecRegistryL1.BadParams.selector);
        new ZZecRegistryL1(_cfg(L1ToL2.BASE_SEPOLIA_PORTAL, bridge));
    }

    function test_registry_refuses_other_code_at_the_pinned_address() public {
        vm.chainId(R3Lib.SEPOLIA);
        _etchReal();
        vm.etch(L1ToL2.BASE_SEPOLIA_PORTAL, hex"00");
        vm.expectRevert(ZZecRegistryL1.BadParams.selector);
        new ZZecRegistryL1(_cfg(L1ToL2.BASE_SEPOLIA_PORTAL, L1ToL2.ARB_SEPOLIA_INBOX));
        _etchReal();
        vm.etch(L1ToL2.ARB_SEPOLIA_INBOX, portalCode); // swapped
        vm.expectRevert(ZZecRegistryL1.BadParams.selector);
        new ZZecRegistryL1(_cfg(L1ToL2.BASE_SEPOLIA_PORTAL, L1ToL2.ARB_SEPOLIA_INBOX));
    }

    function test_registry_refuses_swapped_kinds_and_mainnet() public {
        vm.chainId(R3Lib.SEPOLIA);
        _etchReal();
        // The portal named for Arbitrum and the inbox for Base: kinds and pins both refuse.
        ZZecRegistryL1.Config memory c = _cfg(L1ToL2.BASE_SEPOLIA_PORTAL, L1ToL2.ARB_SEPOLIA_INBOX);
        (c.route0.messenger, c.route1.messenger) = (L1ToL2.ARB_SEPOLIA_INBOX, L1ToL2.BASE_SEPOLIA_PORTAL);
        vm.expectRevert(ZZecRegistryL1.BadParams.selector);
        new ZZecRegistryL1(c);
        // Mainnet stays unpinned: the same messengers etched at the same addresses on chain 1 refuse.
        vm.chainId(R3Lib.ETHEREUM);
        c = _cfg(L1ToL2.BASE_SEPOLIA_PORTAL, L1ToL2.ARB_SEPOLIA_INBOX);
        c.route0.destChainId = R3Lib.BASE;
        c.route1.destChainId = R3Lib.ARBITRUM;
        c.minTransfer = 5_000_000;
        vm.expectRevert(ZZecRegistryL1.BadParams.selector);
        new ZZecRegistryL1(c);
    }

    function test_relay_accepts_the_pinned_messengers_and_refuses_others() public {
        vm.chainId(R3Lib.SEPOLIA);
        _etchReal();
        MockLightClient lc = new MockLightClient(10, 4_000_000, 3_000_000);
        CheckpointRelay.Route memory rb = CheckpointRelay.Route(
            R3Lib.BASE_SEPOLIA, makeAddr("mirrorB"), CheckpointRelay.Kind.OP_PORTAL, L1ToL2.BASE_SEPOLIA_PORTAL, MIN_L2_GAS
        );
        CheckpointRelay.Route memory ra = CheckpointRelay.Route(
            R3Lib.ARBITRUM_SEPOLIA, makeAddr("mirrorA"), CheckpointRelay.Kind.ARB_INBOX, L1ToL2.ARB_SEPOLIA_INBOX, MIN_L2_GAS
        );
        CheckpointRelay relay = new CheckpointRelay(ILightClientSource(address(lc)), rb, ra);
        assertEq(relay.routes()[0].messenger, L1ToL2.BASE_SEPOLIA_PORTAL);
        address fake = makeAddr("fake");
        vm.etch(fake, portalCode);
        rb.messenger = fake;
        vm.expectRevert(CheckpointRelay.BadParams.selector);
        new CheckpointRelay(ILightClientSource(address(lc)), rb, ra);
    }

    function test_stand_ins_are_operator_only_and_sepolia_only() public {
        vm.chainId(R3Lib.SEPOLIA);
        address op = makeAddr("operator");
        PilotBurnMint bm = new PilotBurnMint(op);
        PilotLightClient lc = new PilotLightClient(op, 10, 4_000_000, 3_000_000);
        assertEq(ZZEC(bm.zZEC()).minter(), address(bm));
        vm.expectRevert(PilotOperated.NotOperator.selector);
        bm.mintOne(address(this), 1e8, 1);
        vm.expectRevert(PilotOperated.NotOperator.selector);
        lc.finalize(1, 3_000_010, bytes32(uint256(1)), bytes32(uint256(2)));
        vm.expectRevert(PilotOperated.NotOperator.selector);
        lc.retire(1, 0);
        vm.startPrank(op);
        bm.mintOne(address(this), 1e8, 1);
        lc.finalize(1, 3_000_010, bytes32(uint256(1)), bytes32(uint256(2)));
        vm.stopPrank();
        assertEq(ZZEC(bm.zZEC()).balanceOf(address(this)), 1e8);
        assertEq(bm.getMint(1).status, 5);
        (uint32 h,,) = lc.finalCheckpoint(1);
        assertEq(h, 3_000_010);
        assertEq(lc.anchorBlocks(1), 10);
        vm.chainId(R3Lib.BASE_SEPOLIA);
        vm.expectRevert(PilotOperated.WrongChain.selector);
        new PilotBurnMint(op);
        vm.chainId(R3Lib.ETHEREUM);
        vm.expectRevert(PilotOperated.WrongChain.selector);
        new PilotLightClient(op, 10, 4_000_000, 3_000_000);
    }
}

