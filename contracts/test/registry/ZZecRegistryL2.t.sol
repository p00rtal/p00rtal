// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {R3Lib} from "../../src/registry/R3Lib.sol";
import {ZZecL2} from "../../src/registry/ZZecL2.sol";
import {ZZecRegistryL2} from "../../src/registry/ZZecRegistryL2.sol";
import {IZZecRegistryL2, IZZecL2} from "../../src/registry/interfaces/IR3.sol";
import {R3Base} from "./R3Base.sol";

/// Gate L-35 (spec R-03): `ZZecRegistryL2`, every check of spec §2.4 in its order, the arrival-
/// order ranges under dropped, duplicated and reordered messages, the payee rule at the window's
/// edges, and the fuzz of spec §5.2; named after the invariant each test pins (I-R1, I-R3, I-R5,
/// I-R6, I-R7, I-R8, I-R9, I-R11).
contract ZZecRegistryL2Test is R3Base {
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal carol = makeAddr("carol");
    address internal pusher = makeAddr("pusher");
    address internal bot = makeAddr("bot");

    event RootStale(bytes32 root, uint64 leafCount);
    event Minted(
        bytes32 indexed transferId,
        uint64 indexed seq,
        address indexed recipient,
        uint64 amount,
        uint64 relayFee,
        address feePayee,
        uint32 pushId
    );

    function setUp() public {
        vm.warp(1_800_000_000);
        _deployAll(0);
        _fund(alice, 1_000e8);
    }

    // ---------------------------------------------------------------- constructor

    function test_ctor_refusals() public {
        vm.chainId(DA);
        address me = address(this);
        ZZecL2 t = new ZZecL2(vm.computeCreateAddress(me, vm.getNonce(me) + 1));
        vm.expectRevert(ZZecRegistryL2.WrongChain.selector); // DA is not paired with Sepolia
        new ZZecRegistryL2(R3Lib.SEPOLIA, address(l1), IZZecL2(address(t)), EXCL);
        t = new ZZecL2(vm.computeCreateAddress(me, vm.getNonce(me) + 1));
        vm.expectRevert(ZZecRegistryL2.BadParams.selector);
        new ZZecRegistryL2(L1, address(0), IZZecL2(address(t)), EXCL);
        t = new ZZecL2(vm.computeCreateAddress(me, vm.getNonce(me) + 1));
        vm.expectRevert(ZZecRegistryL2.BadParams.selector);
        new ZZecRegistryL2(L1, address(l1), IZZecL2(address(t)), 0);
        // A token whose minter is someone else (a mispredicted address) is refused.
        t = new ZZecL2(address(0xdead));
        vm.expectRevert(ZZecRegistryL2.BadParams.selector);
        new ZZecRegistryL2(L1, address(l1), IZZecL2(address(t)), EXCL);
        vm.chainId(L1); // an L1 id is no destination
        t = new ZZecL2(vm.computeCreateAddress(me, vm.getNonce(me) + 1));
        vm.expectRevert(ZZecRegistryL2.WrongChain.selector);
        new ZZecRegistryL2(L1, address(l1), IZZecL2(address(t)), EXCL);
        assertEq(l2a.aliasedL1Registry(), R3Lib.aliasOf(address(l1)));
        assertEq(l2a.srcChainId(), L1);
        assertEq(address(l2a.token()), address(ta));
    }

    // ---------------------------------------------------------------- receiveRoot

    function _rr(bytes32 root, uint64 n, uint128 bo, uint64 l1Time, address ben) internal pure returns (bytes memory) {
        return abi.encodeCall(IZZecRegistryL2.receiveRoot, (root, n, bo, 7, l1Time, ben));
    }

    /// I-R6/I-R7: only the aliased L1 registry; the L1 registry itself (unaliased) and anyone else fail.
    function test_IR6_receiveRoot_only_from_the_aliased_L1_registry() public {
        bytes memory m = _rr(bytes32(uint256(1)), 1, 1e6, 0, pusher);
        vm.chainId(DA);
        address[3] memory who = [address(l1), pusher, R3Lib.aliasOf(pusher)];
        for (uint256 k; k < 3; ++k) {
            vm.prank(who[k]);
            (bool ok, bytes memory ret) = address(l2a).call(m);
            assertFalse(ok);
            assertEq(bytes4(ret), ZZecRegistryL2.NotL1Registry.selector);
        }
        vm.prank(R3Lib.aliasOf(address(l1)));
        (bool ok2,) = address(l2a).call(m);
        assertTrue(ok2);
    }

    function test_IR6_stale_duplicate_and_reordered_messages() public {
        _send(alice, DA, bob, 2e6, FEE);
        bytes memory m1 = _push(pusher, DA, pusher); // covers 1
        _send(alice, DA, bob, 2e6, FEE);
        _send(alice, DA, bob, 2e6, FEE);
        bytes memory m3 = _push(pusher, DA, pusher); // covers 3
        _deliver(DA, m3); // m1 lost or late: m3 covers [0, 3)
        ZZecRegistryL2.Push memory p = l2a.getPush(1);
        assertEq(p.from, 0);
        assertEq(p.to, 3);
        bytes32 r1 = _rootIn(m1);
        vm.expectEmit(address(l2a));
        emit RootStale(r1, 1);
        _deliver(DA, m1); // the older one arrives: stale, no revert
        _deliver(DA, m3); // a duplicate: stale
        assertEq(l2a.pushCount(), 1);
        assertEq(l2a.coveredUpTo(), 3);
        _send(alice, DA, bob, 2e6, FEE);
        _pushDeliver(DA, pusher);
        p = l2a.getPush(2);
        assertEq(p.from, 3);
        assertEq(p.to, 4);
        assertEq(l2a.latestBurnedOut(), 8e6);
        // Every leaf mints under the push that covers it.
        for (uint64 i; i < 4; ++i) {
            _mint(bot, DA, _coveringPush(DA, i), sentLeaves[DA][i]);
        }
        assertEq(l2a.inFlightSeen(), 0);
    }

    function _rootIn(bytes memory m) internal pure returns (bytes32 r) {
        assembly ("memory-safe") {
            r := mload(add(m, 0x24))
        }
    }

    function test_receiveRoot_BadRoot() public {
        address al = R3Lib.aliasOf(address(l1));
        vm.chainId(DA);
        vm.startPrank(al);
        l2a.receiveRoot(bytes32(uint256(1)), 2, 5e6, 0, 0, pusher);
        vm.expectRevert(ZZecRegistryL2.BadRoot.selector); // burnedOut went down
        l2a.receiveRoot(bytes32(uint256(2)), 3, 5e6 - 1, 0, 0, pusher);
        vm.expectRevert(ZZecRegistryL2.BadRoot.selector); // more leaves than the tree holds
        l2a.receiveRoot(bytes32(uint256(2)), uint64(R3Lib.MAX_LEAVES) + 1, 6e6, 0, 0, pusher);
        vm.expectRevert(ZZecRegistryL2.BadRoot.selector); // no beneficiary
        l2a.receiveRoot(bytes32(uint256(2)), 3, 6e6, 0, 0, address(0));
        l2a.receiveRoot(bytes32(uint256(2)), uint64(R3Lib.MAX_LEAVES), 6e6, 0, 0, pusher);
        vm.stopPrank();
        assertEq(l2a.coveredUpTo(), R3Lib.MAX_LEAVES);
    }

    /// `arrivedAt = max(L2 time, L1 push time)`: a back-dated sequencer cannot shorten the window.
    function test_arrivedAt_is_the_later_of_L2_and_L1_time() public {
        address al = R3Lib.aliasOf(address(l1));
        vm.chainId(DA);
        vm.prank(al);
        l2a.receiveRoot(bytes32(uint256(1)), 1, 1e6, 0, uint64(block.timestamp + 500), pusher);
        assertEq(l2a.getPush(1).arrivedAt, block.timestamp + 500);
        vm.prank(al);
        l2a.receiveRoot(bytes32(uint256(1)), 2, 2e6, 0, uint64(block.timestamp - 500), pusher);
        assertEq(l2a.getPush(2).arrivedAt, block.timestamp);
    }

    // ---------------------------------------------------------------- mint

    /// Every refusal of `mint`, in the spec's order.
    function test_mint_checks_in_order() public {
        R3Lib.Leaf memory a0 = _send(alice, DA, bob, 2e6, FEE);
        R3Lib.Leaf memory b0 = _send(alice, DB, bob, 2e6, FEE);
        uint32 id = _pushDeliver(DA, pusher);
        _pushDeliver(DB, pusher);
        bytes32[24] memory p = _pathFor(DA, id, 0);
        vm.chainId(DA);
        vm.expectRevert(ZZecRegistryL2.UnknownPush.selector);
        l2a.mint(0, a0, p);
        vm.expectRevert(ZZecRegistryL2.UnknownPush.selector);
        l2a.mint(2, a0, p);
        R3Lib.Leaf memory x = _copy(a0);
        x.leafIndex = 1;
        vm.expectRevert(ZZecRegistryL2.OutOfRange.selector);
        l2a.mint(id, x, p);
        x = _copy(a0);
        x.srcChainId = R3Lib.SEPOLIA;
        vm.expectRevert(ZZecRegistryL2.WrongSource.selector);
        l2a.mint(id, x, p);
        x = _copy(a0);
        x.srcRegistry = address(0xbeef);
        vm.expectRevert(ZZecRegistryL2.WrongSource.selector);
        l2a.mint(id, x, p);
        // A Base leaf on Arbitrum (I-R5: it names its destination chain and registry).
        vm.expectRevert(ZZecRegistryL2.WrongDestination.selector);
        l2a.mint(id, b0, p);
        x = _copy(a0);
        x.destRegistry = address(l2b);
        vm.expectRevert(ZZecRegistryL2.WrongDestination.selector);
        l2a.mint(id, x, p);
        x = _copy(a0);
        x.amount += 1;
        vm.expectRevert(ZZecRegistryL2.BadProof.selector);
        l2a.mint(id, x, p);
        x = _copy(a0);
        x.recipient = carol;
        vm.expectRevert(ZZecRegistryL2.BadProof.selector);
        l2a.mint(id, x, p);
        l2a.mint(id, a0, p);
        vm.expectRevert(ZZecRegistryL2.AlreadyMinted.selector);
        l2a.mint(id, a0, p);
        vm.chainId(L1);
    }

    function _copy(R3Lib.Leaf memory l) internal pure returns (R3Lib.Leaf memory) {
        return R3Lib.Leaf(
            l.seq, l.leafIndex, l.srcChainId, l.srcRegistry, l.destChainId, l.destRegistry, l.recipient, l.amount, l.relayFee
        );
    }

    /// I-R1: a root that carries less `burnedOut` than its leaves (impossible from the honest L1
    /// registry) still cannot mint past it: `OverBurned`.
    function test_IR1_OverBurned_caps_mints_at_latestBurnedOut() public {
        R3Lib.Leaf memory a0 = _send(alice, DA, bob, 2e6, FEE);
        R3Lib.Leaf memory a1 = _send(alice, DA, carol, 3e6, FEE);
        bytes32 root = l1.rootOf(DA);
        vm.chainId(DA);
        vm.prank(R3Lib.aliasOf(address(l1)));
        l2a.receiveRoot(root, 2, 4e6, 0, 0, pusher); // forged short burnedOut
        vm.chainId(L1);
        _mint(bot, DA, 1, a0);
        bytes32[24] memory p = _pathFor(DA, 1, 1);
        vm.chainId(DA);
        vm.expectRevert(ZZecRegistryL2.OverBurned.selector);
        l2a.mint(1, a1, p);
        assertLe(l2a.mintedIn(L1), l2a.latestBurnedOut());
        assertLe(l2a.latestBurnedOut(), l1.burnedOut(DA));
    }

    /// I-R8 at the window's edges: in the window the fee goes to the covering push's beneficiary,
    /// whoever mints; from `arrivedAt + exclusive` to the caller; the beneficiary itself always.
    function test_IR8_payee_rule_at_the_window_edges() public {
        R3Lib.Leaf[4] memory lf;
        for (uint256 k; k < 4; ++k) {
            lf[k] = _send(alice, DA, bob, 1e7, 10_000);
        }
        uint32 id = _pushDeliver(DA, pusher);
        uint64 arr = l2a.getPush(id).arrivedAt;
        vm.warp(arr + EXCL - 1);
        bytes32 tid0 = l2a.transferIdOf(0);
        bytes32[24] memory p0 = _pathFor(DA, id, 0);
        vm.chainId(DA);
        vm.expectEmit(address(l2a));
        emit Minted(tid0, 0, bob, 1e7, 10_000, pusher, id);
        vm.prank(bot);
        l2a.mint(id, lf[0], p0);
        vm.chainId(L1);
        assertEq(ta.balanceOf(pusher), 10_000);
        assertEq(ta.balanceOf(bob), 1e7 - 10_000);
        assertEq(ta.balanceOf(bot), 0);
        vm.warp(arr + EXCL);
        _mint(bot, DA, id, lf[1]);
        assertEq(ta.balanceOf(bot), 10_000);
        _mint(pusher, DA, id, lf[2]); // the beneficiary after the window
        assertEq(ta.balanceOf(pusher), 20_000);
        _mint(bob, DA, id, lf[3]); // the recipient's own leaf after the window: all of it
        assertEq(ta.balanceOf(bob), 4e7 - 30_000);
        assertEq(ta.totalSupply(), 4e7);
    }

    /// I-R9: the recipient can always push and mint its own leaf; in the window the fee still
    /// goes to the pusher (here the recipient itself).
    function test_IR9_recipient_self_push_and_mint() public {
        R3Lib.Leaf memory a0 = _send(alice, DB, carol, 5e6, FEE);
        uint32 id = _pushDeliver(DB, carol);
        _mint(carol, DB, id, a0);
        assertEq(tb.balanceOf(carol), 5e6);
    }

    /// I-R9 and I-R11: pushes and mints are permissionless and read no switch: with every scope
    /// paused, a stranger pushes and mints and the outcome is the same as with the switch open.
    function test_IR11_push_and_mint_ignore_the_switch() public {
        R3Lib.Leaf memory a0 = _send(alice, DA, bob, 5e6, FEE);
        R3Lib.Leaf memory a1 = _send(alice, DA, bob, 5e6, FEE);
        sw.setPaused(7);
        uint32 id = _pushDeliver(DA, bot);
        _mint(bot, DA, id, a0);
        sw.setPaused(0);
        _mint(bot, DA, id, a1);
        assertEq(ta.balanceOf(bot), 2 * FEE);
        assertEq(ta.balanceOf(bob), 2 * (5e6 - FEE));
    }

    /// I-R7: a mint needs a root the route's messenger delivered: a push computed on L1 but not
    /// delivered gives nothing to mint against.
    function test_IR7_no_mint_before_delivery() public {
        R3Lib.Leaf memory a0 = _send(alice, DA, bob, 5e6, FEE);
        _push(pusher, DA, pusher); // not delivered
        bytes32[24] memory p;
        vm.chainId(DA);
        vm.expectRevert(ZZecRegistryL2.UnknownPush.selector);
        l2a.mint(1, a0, p);
        vm.chainId(L1);
    }

    /// I-R3: the token's supply is the registry's `mintedIn`, fees included; only the registry mints.
    function test_IR3_supply_equals_mintedIn_and_only_the_registry_mints() public {
        for (uint256 k; k < 5; ++k) {
            _send(alice, DB, bob, uint64(2e6 + k), FEE);
        }
        uint32 id = _pushDeliver(DB, pusher);
        for (uint256 k; k < 5; ++k) {
            _mint(bot, DB, id, sentLeaves[DB][k]);
        }
        assertEq(tb.totalSupply(), l2b.mintedIn(L1));
        assertEq(l2b.mintedIn(L1), l1.burnedOut(DB));
        assertEq(l2b.mintedIn(999), 0);
        assertEq(l2b.burnedOut(L1), 0);
        assertEq(l2b.mintedFromZec(), 0);
        vm.expectRevert(ZZecL2.NotMinter.selector);
        tb.mint(bot, 1);
    }

    function test_mintMany() public {
        for (uint256 k; k < 3; ++k) {
            _send(alice, DA, bob, 2e6, FEE);
        }
        uint32 id = _pushDeliver(DA, pusher);
        R3Lib.Leaf[] memory ls = new R3Lib.Leaf[](3);
        bytes32[24][] memory ps = new bytes32[24][](3);
        for (uint256 k; k < 3; ++k) {
            ls[k] = sentLeaves[DA][k];
            ps[k] = _pathFor(DA, id, k);
        }
        vm.chainId(DA);
        vm.expectRevert(ZZecRegistryL2.BadParams.selector);
        l2a.mintMany(id, ls, new bytes32[24][](2));
        vm.expectRevert(ZZecRegistryL2.BadParams.selector);
        l2a.mintMany(id, new R3Lib.Leaf[](0), new bytes32[24][](0));
        ls[2].amount += 1; // one bad item reverts all
        vm.expectRevert(ZZecRegistryL2.BadProof.selector);
        l2a.mintMany(id, ls, ps);
        ls[2].amount -= 1;
        l2a.mintMany(id, ls, ps);
        assertEq(l2a.mintedIn(L1), 6e6);
        for (uint64 k; k < 3; ++k) {
            assertTrue(l2a.consumed(k));
        }
        vm.chainId(L1);
    }

    // ---------------------------------------------------------------- fuzz (spec §5.2)

    /// I-R5: random sends to both destinations at and around the limits, random push points;
    /// every leaf mints exactly once on its own destination and fails on the other.
    /// forge-config: default.fuzz.runs = 10000
    /// forge-config: r3.fuzz.runs = 10000
    function testFuzz_IR5_every_leaf_mints_once_on_its_own_destination(uint256 seed, uint8 n8) public {
        uint256 n = bound(n8, 1, 24);
        for (uint256 k; k < n; ++k) {
            uint256 r = uint256(keccak256(abi.encode(seed, k)));
            uint256 dest = r & 1 == 0 ? DA : DB;
            uint64 amt = uint64(MIN_TRANSFER + (r >> 8) % 3); // at and just above the minimum
            uint64 fee = uint64(FEE + (r >> 16) % 3); // at and just above the floor
            _send(alice, dest, address(uint160(0x5000 + k)), amt, fee);
            if ((r >> 24) % 3 == 0) _pushDeliver(dest, pusher);
        }
        _pushDeliver(DA, pusher);
        _pushDeliver(DB, pusher);
        uint256[2] memory ds = [DA, DB];
        for (uint256 d; d < 2; ++d) {
            uint256 dest = ds[d];
            uint256 other = ds[1 - d];
            for (uint256 i; i < sentLeaves[dest].length; ++i) {
                R3Lib.Leaf memory lf = sentLeaves[dest][i];
                uint32 id = _coveringPush(dest, lf.leafIndex);
                bytes32[24] memory p = _pathFor(dest, id, lf.leafIndex);
                // On the other destination: refused (any push id there).
                if (_l2(other).pushCount() > 0) {
                    vm.chainId(other);
                    vm.expectRevert();
                    _l2(other).mint(1, lf, p);
                }
                vm.chainId(dest);
                _l2(dest).mint(id, lf, p);
                vm.expectRevert(ZZecRegistryL2.AlreadyMinted.selector);
                _l2(dest).mint(id, lf, p);
                vm.chainId(L1);
            }
            assertEq(_l2(dest).mintedIn(L1), l1.burnedOut(dest));
            assertEq(_tok(dest).totalSupply(), l1.burnedOut(dest));
        }
    }

    /// BadProof on random paths and flipped bits of a valid one.
    function testFuzz_random_paths_fail(bytes32[24] memory junk, uint8 level, uint8 bit) public {
        R3Lib.Leaf memory a0 = _send(alice, DA, bob, 2e6, FEE);
        _send(alice, DA, bob, 2e6, FEE);
        uint32 id = _pushDeliver(DA, pusher);
        bytes32[24] memory p = _pathFor(DA, id, 0);
        vm.chainId(DA);
        vm.expectRevert(ZZecRegistryL2.BadProof.selector);
        l2a.mint(id, a0, junk);
        p[level % 24] ^= bytes32(uint256(1) << bit);
        vm.expectRevert(ZZecRegistryL2.BadProof.selector);
        l2a.mint(id, a0, p);
        vm.chainId(L1);
    }

    /// I-R8: random callers and times; the fee goes to exactly one of {beneficiary, caller} by the
    /// rule, the rest to the recipient, and nobody else is paid.
    /// forge-config: default.fuzz.runs = 10000
    /// forge-config: r3.fuzz.runs = 10000
    function testFuzz_IR8_payee_rule(address caller, uint32 dt, uint64 fee) public {
        vm.assume(caller != address(0) && caller != bob && caller != address(this) && caller != address(vm));
        assumeNotPrecompile(caller);
        fee = uint64(bound(fee, FEE, 1e6 - 1));
        R3Lib.Leaf memory a0 = _send(alice, DA, bob, 1e6, fee);
        uint32 id = _pushDeliver(DA, pusher);
        uint64 arr = l2a.getPush(id).arrivedAt;
        vm.warp(uint256(arr) + dt);
        _mint(caller, DA, id, a0);
        bool inWindow = uint256(dt) < EXCL;
        address payee = (inWindow || caller == pusher) ? pusher : caller;
        assertEq(ta.balanceOf(payee), fee);
        assertEq(ta.balanceOf(bob), 1e6 - fee);
        if (payee != caller) assertEq(ta.balanceOf(caller), 0);
        assertEq(ta.totalSupply(), 1e6);
    }
}
