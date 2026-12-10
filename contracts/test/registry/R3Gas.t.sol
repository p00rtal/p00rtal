// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {console2} from "forge-std/console2.sol";
import {R3Lib} from "../../src/registry/R3Lib.sol";
import {ZZecRegistryL1} from "../../src/registry/ZZecRegistryL1.sol";
import {ZZecRegistryL2} from "../../src/registry/ZZecRegistryL2.sol";
import {R3Base} from "./R3Base.sol";
import {MockOptimismPortal, MockArbInbox, ZZecRegistryL1Pinned} from "./R3Mocks.sol";

/// The gas table of lock (send), push, receive and mint, local EVM (cancun), timing irrelevant.
/// Run with `--isolate` (`forge test --match-contract R3GasTest --isolate -vv`): every call is then
/// its own transaction, with cold accounts and slots, and the "execution gas" column is already the
/// transaction's gas (21,000 base and calldata included; ignore the last column). Without
/// `--isolate` the calls share one transaction and the column is warm execution gas only. These replace none of
/// the spec's [U] figures by themselves: gate U-20 (R-08) measures on the public testnet.
contract R3GasTest is R3Base {
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal pusher = makeAddr("pusher");

    function setUp() public {
        vm.warp(1_800_000_000);
        _deployAll(0);
        _fund(alice, 10_000e8);
    }

    function _cd(bytes memory data) internal pure returns (uint256 g) {
        for (uint256 i; i < data.length; ++i) {
            g += data[i] == 0 ? 4 : 16;
        }
    }

    function _row(string memory name, uint256 exec, bytes memory data) internal pure {
        uint256 cd = _cd(data);
        console2.log(string.concat("| ", name, " | ", vm.toString(exec), " | ", vm.toString(cd), " | ", vm.toString(exec + cd + 21_000), " |"));
    }

    function _sendGas(uint256 dest, address to, uint64 amt) internal returns (uint256 g) {
        vm.prank(alice);
        g = gasleft();
        l1.send(dest, to, amt, FEE);
        g -= gasleft();
    }

    function test_gas_table() public {
        console2.log("| call | execution gas | calldata gas | tx total |");
        console2.log("|---|---:|---:|---:|");
        bytes memory cdSend = abi.encodeCall(ZZecRegistryL1.send, (DA, bob, 2e6, FEE));
        // send: the first ever (fresh seq, dest slot, branch slot, registry balance), then steady.
        _row("send, first ever (all slots fresh)", _sendGas(DA, bob, 2e6), cdSend);
        _row("send, first to the 2nd destination", _sendGas(DB, bob, 2e6), cdSend);
        uint256 sum;
        for (uint256 k; k < 64; ++k) {
            sum += _sendGas(DA, bob, 2e6);
        }
        _row("send, steady (mean of 64)", sum / 64, cdSend);
        // sendMany: 1 item and 11 items; the extra item is the difference / 10.
        ZZecRegistryL1.Item[] memory one = new ZZecRegistryL1.Item[](1);
        one[0] = ZZecRegistryL1.Item(bob, 2e6, FEE);
        ZZecRegistryL1.Item[] memory eleven = new ZZecRegistryL1.Item[](11);
        for (uint256 k; k < 11; ++k) {
            eleven[k] = ZZecRegistryL1.Item(bob, 2e6, FEE);
        }
        vm.prank(alice);
        uint256 g1 = gasleft();
        l1.sendMany(DA, one);
        g1 -= gasleft();
        vm.prank(alice);
        uint256 g11 = gasleft();
        l1.sendMany(DA, eleven);
        g11 -= gasleft();
        _row("sendMany, 1 item", g1, abi.encodeCall(ZZecRegistryL1.sendMany, (DA, one)));
        _row("sendMany, 11 items", g11, abi.encodeCall(ZZecRegistryL1.sendMany, (DA, eleven)));
        console2.log("sendMany, each extra item (execution):", (g11 - g1) / 10);
        // push, mock messenger.
        bytes memory cdPush = abi.encodeCall(ZZecRegistryL1.push, (DA, pusher, MIN_L2_GAS, 0, 0));
        vm.prank(pusher);
        uint256 gp = gasleft();
        l1.push(DA, pusher, MIN_L2_GAS, 0, 0);
        gp -= gasleft();
        _row("push, mock messenger (root of 77 leaves)", gp, cdPush);
    }

    /// Push through the OP and Arbitrum adapters (the mocks record every field in storage, so these
    /// include ~6 fresh 20,000-gas writes of the mock that a real portal or inbox does not make).
    function test_gas_push_public_kinds() public {
        vm.chainId(R3Lib.SEPOLIA);
        MockOptimismPortal portal = new MockOptimismPortal();
        MockArbInbox inbox = new MockArbInbox();
        ZZecRegistryL1.Config memory c = _config(address(sw), openAt);
        c.route0 = ZZecRegistryL1.Route(
            R3Lib.BASE_SEPOLIA, address(0xB1), address(0xB2), ZZecRegistryL1.Kind.OP_PORTAL, address(portal), FEE, MIN_L2_GAS
        );
        c.route1 = ZZecRegistryL1.Route(
            R3Lib.ARBITRUM_SEPOLIA, address(0xA1), address(0xA2), ZZecRegistryL1.Kind.ARB_INBOX, address(inbox), FEE, MIN_L2_GAS
        );
        ZZecRegistryL1 r = new ZZecRegistryL1Pinned(c);
        vm.prank(alice);
        zzec.approve(address(r), type(uint256).max);
        for (uint256 k; k < 10; ++k) {
            vm.prank(alice);
            r.send(R3Lib.BASE_SEPOLIA, bob, 2e6, FEE);
            vm.prank(alice);
            r.send(R3Lib.ARBITRUM_SEPOLIA, bob, 2e6, FEE);
        }
        vm.prank(pusher);
        uint256 g = gasleft();
        r.push(R3Lib.BASE_SEPOLIA, pusher, 300_000, 0, 0);
        g -= gasleft();
        _row("push, OP portal adapter (mock portal)", g, abi.encodeCall(ZZecRegistryL1.push, (R3Lib.BASE_SEPOLIA, pusher, 300_000, 0, 0)));
        vm.deal(pusher, 1 ether);
        uint256 v = 1e12 + 300_000 * 1e8;
        vm.prank(pusher);
        g = gasleft();
        r.push{value: v}(R3Lib.ARBITRUM_SEPOLIA, pusher, 300_000, 1e12, 1e8);
        g -= gasleft();
        _row(
            "push, Arbitrum inbox adapter (mock inbox)",
            g,
            abi.encodeCall(ZZecRegistryL1.push, (R3Lib.ARBITRUM_SEPOLIA, pusher, 300_000, 1e12, 1e8))
        );
    }

    function test_gas_receive_and_mint() public {
        for (uint256 k; k < 300; ++k) {
            _send(alice, DA, bob, 2e6, FEE);
        }
        bytes memory m = _push(pusher, DA, pusher);
        address al = R3Lib.aliasOf(address(l1));
        vm.chainId(DA);
        vm.prank(al);
        uint256 g = gasleft();
        (bool ok,) = address(l2a).call(m);
        g -= gasleft();
        require(ok);
        console2.log("| call | execution gas | calldata gas | tx total |");
        console2.log("|---|---:|---:|---:|");
        _row("receiveRoot, first root", g, m);
        vm.chainId(L1);
        for (uint256 k; k < 3; ++k) {
            _send(alice, DA, bob, 2e6, FEE);
        }
        m = _push(pusher, DA, pusher);
        vm.chainId(DA);
        vm.prank(al);
        g = gasleft();
        (ok,) = address(l2a).call(m);
        g -= gasleft();
        require(ok);
        _row("receiveRoot, later root", g, m);
        vm.prank(al);
        g = gasleft();
        (ok,) = address(l2a).call(m);
        g -= gasleft();
        _row("receiveRoot, stale duplicate", g, m);
        vm.chainId(L1);

        // mint: the first of a bitmap word, fresh recipient and payee balances; then steady.
        R3Lib.Leaf memory lf = sentLeaves[DA][0];
        bytes32[24] memory p = _pathFor(DA, 1, 0);
        bytes memory cdMint = abi.encodeCall(ZZecRegistryL2.mint, (1, lf, p));
        vm.chainId(DA);
        vm.prank(pusher);
        g = gasleft();
        l2a.mint(1, lf, p);
        g -= gasleft();
        _row("mint, first (fresh word, fresh balances)", g, cdMint);
        uint256 sum;
        for (uint256 k = 1; k < 65; ++k) {
            lf = sentLeaves[DA][k];
            vm.chainId(L1);
            p = _pathFor(DA, 1, k);
            vm.chainId(DA);
            vm.prank(pusher);
            g = gasleft();
            l2a.mint(1, lf, p);
            sum += g - gasleft();
        }
        _row("mint, steady (mean of 64)", sum / 64, cdMint);
        // mintMany of 10 (leaves 65..74).
        R3Lib.Leaf[] memory ls = new R3Lib.Leaf[](10);
        bytes32[24][] memory ps = new bytes32[24][](10);
        vm.chainId(L1);
        for (uint256 k; k < 10; ++k) {
            ls[k] = sentLeaves[DA][65 + k];
            ps[k] = _pathFor(DA, 1, 65 + k);
        }
        vm.chainId(DA);
        vm.prank(pusher);
        g = gasleft();
        l2a.mintMany(1, ls, ps);
        g -= gasleft();
        _row("mintMany, 10 leaves", g, abi.encodeCall(ZZecRegistryL2.mintMany, (1, ls, ps)));
        vm.chainId(L1);
        assertEq(l2a.mintedIn(L1), 75 * 2e6);
    }
}
