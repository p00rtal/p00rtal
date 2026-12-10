// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {ZZEC} from "../../src/ZZEC.sol";
import {R3Lib} from "../../src/registry/R3Lib.sol";
import {ZZecRegistryL1} from "../../src/registry/ZZecRegistryL1.sol";
import {IZZecRegistryL2} from "../../src/registry/interfaces/IR3.sol";
import {R3Base, R3Paths} from "./R3Base.sol";
import {MockOptimismPortal, MockArbInbox, ZZecRegistryL1Pinned} from "./R3Mocks.sol";

/// Gate L-34 (spec R-02), the L1 half: every check of spec §2.3 in its order, its events, the
/// constructor refusals, the opening drill, the push's value rule and messenger calldata per kind,
/// and the L1-side invariants (I-R4, I-R10's source scan, I-R11, I-R12).
contract ZZecRegistryL1Test is R3Base {
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal relayer = makeAddr("relayer");

    event Sent(
        bytes32 indexed transferId,
        uint64 indexed seq,
        uint256 indexed destChainId,
        uint64 leafIndex,
        address recipient,
        uint64 amount,
        uint64 relayFee,
        bytes32 leaf
    );
    event RootPushed(
        uint256 indexed destChainId, bytes32 root, uint64 leafCount, uint128 burnedOut, address beneficiary
    );
    event RootReceived(
        uint32 indexed pushId,
        bytes32 root,
        uint64 from,
        uint64 to,
        uint128 burnedOut,
        address beneficiary,
        uint64 l1Block,
        uint64 arrivedAt
    );

    function setUp() public {
        vm.warp(1_800_000_000);
        _deployAll(0);
        _fund(alice, 100e8);
    }

    // ---------------------------------------------------------------- constructor

    function _expectCtorRevert(ZZecRegistryL1.Config memory c, bytes4 err) internal {
        vm.expectRevert(err);
        new ZZecRegistryL1(c);
    }

    function test_ctor_refuses_an_unknown_source_chain() public {
        ZZecRegistryL1.Config memory c = _config(address(sw), openAt);
        vm.chainId(5);
        _expectCtorRevert(c, ZZecRegistryL1.WrongChain.selector);
        vm.chainId(R3Lib.LOCAL_L2_A); // an L2 id is not a source
        _expectCtorRevert(c, ZZecRegistryL1.WrongChain.selector);
    }

    function test_ctor_refuses_a_route_outside_the_pair_table() public {
        ZZecRegistryL1.Config memory c = _config(address(sw), openAt);
        c.route0.destChainId = R3Lib.BASE; // 31337 pairs only with 31338 and 3133731
        _expectCtorRevert(c, ZZecRegistryL1.WrongChain.selector);
        c = _config(address(sw), openAt);
        c.route1.destChainId = DA; // the same destination twice
        _expectCtorRevert(c, ZZecRegistryL1.BadParams.selector);
    }

    function test_ctor_refuses_mock_on_a_public_id() public {
        vm.chainId(R3Lib.SEPOLIA);
        ZZecRegistryL1.Config memory c = _config(address(sw), openAt);
        c.route0.destChainId = R3Lib.BASE_SEPOLIA;
        c.route1.destChainId = R3Lib.ARBITRUM_SEPOLIA;
        _expectCtorRevert(c, ZZecRegistryL1.BadParams.selector);
    }

    function test_ctor_refuses_the_public_kinds_while_unpinned() public {
        vm.chainId(R3Lib.SEPOLIA);
        MockOptimismPortal portal = new MockOptimismPortal();
        MockArbInbox inbox = new MockArbInbox();
        ZZecRegistryL1.Config memory c = _publicConfig(address(portal), address(inbox));
        _expectCtorRevert(c, ZZecRegistryL1.BadParams.selector); // production: no pin yet
        new ZZecRegistryL1Pinned(c); // the same config with the test pins deploys
    }

    function test_ctor_refuses_a_kind_on_the_wrong_rollup_and_a_wrong_code_hash() public {
        vm.chainId(R3Lib.SEPOLIA);
        MockOptimismPortal portal = new MockOptimismPortal();
        MockArbInbox inbox = new MockArbInbox();
        ZZecRegistryL1.Config memory c = _publicConfig(address(portal), address(inbox));
        c.route0.kind = ZZecRegistryL1.Kind.ARB_INBOX; // Base by retryable
        vm.expectRevert(ZZecRegistryL1.BadParams.selector);
        new ZZecRegistryL1Pinned(c);
        c = _publicConfig(address(portal), address(inbox));
        c.route1.messenger = address(portal); // the inbox's pin, the portal's code
        vm.expectRevert(ZZecRegistryL1.BadParams.selector);
        new ZZecRegistryL1Pinned(c);
        vm.chainId(L1);
        c = _config(address(sw), openAt);
        c.route0.messenger = address(zzec); // MOCK kind, not the mock's code
        _expectCtorRevert(c, ZZecRegistryL1.BadParams.selector);
    }

    function test_ctor_refuses_zero_addresses_and_bad_limits() public {
        ZZecRegistryL1.Config memory c;
        c = _config(address(sw), openAt);
        c.route0.destRegistry = address(0);
        _expectCtorRevert(c, ZZecRegistryL1.BadParams.selector);
        c = _config(address(sw), openAt);
        c.route1.destToken = address(0);
        _expectCtorRevert(c, ZZecRegistryL1.BadParams.selector);
        c = _config(address(sw), openAt);
        c.route0.messenger = address(0);
        _expectCtorRevert(c, ZZecRegistryL1.BadParams.selector);
        c = _config(address(sw), openAt);
        c.zZEC = ZZEC(address(0));
        _expectCtorRevert(c, ZZecRegistryL1.BadParams.selector);
        c = _config(address(sw), openAt);
        c.route0.minRelayFee = FEE - 1; // under the 6,000-zat floor
        _expectCtorRevert(c, ZZecRegistryL1.BadParams.selector);
        c = _config(address(sw), openAt);
        c.route1.minRelayFee = MIN_TRANSFER; // minTransfer must exceed minRelayFee
        _expectCtorRevert(c, ZZecRegistryL1.BadParams.selector);
        c = _config(address(sw), openAt);
        c.minTransfer = MIN_TRANSFER - 1; // under 0.01 zZEC
        _expectCtorRevert(c, ZZecRegistryL1.BadParams.selector);
        c = _config(address(sw), openAt);
        c.route0.minL2Gas = 0;
        _expectCtorRevert(c, ZZecRegistryL1.BadParams.selector);
        c = _config(address(sw), uint64(block.timestamp - 1)); // openAt in the past
        _expectCtorRevert(c, ZZecRegistryL1.BadParams.selector);
        new ZZecRegistryL1(_config(address(0), openAt)); // no switch: local-fast only
    }

    function test_ctor_mainnet_needs_005_zzec_and_a_switch() public {
        vm.chainId(R3Lib.ETHEREUM);
        MockOptimismPortal portal = new MockOptimismPortal();
        MockArbInbox inbox = new MockArbInbox();
        ZZecRegistryL1.Config memory c = _publicConfig(address(portal), address(inbox));
        c.route0.destChainId = R3Lib.BASE;
        c.route1.destChainId = R3Lib.ARBITRUM;
        vm.expectRevert(ZZecRegistryL1.BadParams.selector); // 0.01 on mainnet
        new ZZecRegistryL1Pinned(c);
        c.minTransfer = 5_000_000;
        c.entrySwitch = address(0);
        vm.expectRevert(ZZecRegistryL1.BadParams.selector); // no switch on a public id
        new ZZecRegistryL1Pinned(c);
        c.entrySwitch = address(sw);
        new ZZecRegistryL1Pinned(c);
    }

    /// I-R12 at deployment: a token whose snapshot was taken is refused.
    function test_IR12_ctor_refuses_a_snapshotted_token() public {
        zzec.snapshot();
        _expectCtorRevert(_config(address(sw), openAt), ZZecRegistryL1.Snapshotted.selector);
    }

    function _publicConfig(address portal, address inbox) internal view returns (ZZecRegistryL1.Config memory c) {
        c = _config(address(sw), openAt);
        c.route0 = ZZecRegistryL1.Route(
            R3Lib.BASE_SEPOLIA, address(0xB1), address(0xB2), ZZecRegistryL1.Kind.OP_PORTAL, portal, FEE, MIN_L2_GAS
        );
        c.route1 = ZZecRegistryL1.Route(
            R3Lib.ARBITRUM_SEPOLIA, address(0xA1), address(0xA2), ZZecRegistryL1.Kind.ARB_INBOX, inbox, FEE, MIN_L2_GAS
        );
    }

    // ---------------------------------------------------------------- send

    /// Every refusal of `send`, in the spec's order: with all of them true at once, each fix
    /// reveals the next one.
    function test_send_checks_in_order() public {
        vm.chainId(L1);
        uint64 later = uint64(block.timestamp + 100);
        ZZecRegistryL1 r = new ZZecRegistryL1(_config(address(sw), later));
        vm.prank(alice);
        zzec.approve(address(r), type(uint256).max);
        sw.setPaused(CHAIN);
        // NotOpen
        vm.prank(alice);
        vm.expectRevert(ZZecRegistryL1.NotOpen.selector);
        r.send(999, address(0), 0, 0);
        vm.warp(later);
        vm.prank(alice);
        vm.expectRevert(ZZecRegistryL1.EntriesPaused.selector);
        r.send(999, address(0), 0, 0);
        sw.setPaused(0);
        uint256 snap = vm.snapshotState();
        zzec.snapshot();
        vm.prank(alice);
        vm.expectRevert(ZZecRegistryL1.Snapshotted.selector);
        r.send(999, address(0), 0, 0);
        vm.revertToState(snap);
        vm.prank(alice);
        vm.expectRevert(ZZecRegistryL1.BadRoute.selector);
        r.send(999, address(0), 0, 0);
        vm.startPrank(alice);
        vm.expectRevert(ZZecRegistryL1.BadRecipient.selector);
        r.send(DA, address(0), 0, 0);
        vm.expectRevert(ZZecRegistryL1.BadRecipient.selector);
        r.send(DA, address(l2a), 0, 0); // the destination registry
        vm.expectRevert(ZZecRegistryL1.BadRecipient.selector);
        r.send(DA, address(ta), 0, 0); // the destination token
        vm.expectRevert(ZZecRegistryL1.BelowMinTransfer.selector);
        r.send(DA, bob, MIN_TRANSFER - 1, 0);
        vm.expectRevert(ZZecRegistryL1.FeeBelowFloor.selector);
        r.send(DA, bob, MIN_TRANSFER, FEE - 1);
        vm.expectRevert(ZZecRegistryL1.FeeNotBelowAmount.selector);
        r.send(DA, bob, MIN_TRANSFER, MIN_TRANSFER);
        vm.stopPrank();
        // TreeFull: the destination's count at capacity (slot 1: the `_dest` mapping).
        vm.store(address(r), keccak256(abi.encode(DA, uint256(1))), bytes32(R3Lib.MAX_LEAVES));
        assertEq(r.leafCountOf(DA), R3Lib.MAX_LEAVES);
        vm.prank(alice);
        vm.expectRevert(ZZecRegistryL1.TreeFull.selector);
        r.send(DA, bob, MIN_TRANSFER, FEE);
        // The other destination still takes sends.
        vm.prank(alice);
        r.send(DB, bob, MIN_TRANSFER, FEE);
        // TransferFailed is unreachable with `ZZEC` (it reverts on a short allowance itself).
        vm.prank(bob);
        vm.expectRevert();
        r.send(DB, bob, MIN_TRANSFER, FEE);
    }

    function test_send_records_the_leaf_and_emits_Sent() public {
        uint64 amount = 2e7;
        R3Lib.Leaf memory lf = _leafOf(0, 0, DA, bob, amount, FEE);
        bytes32 tid = R3Lib.transferId(L1, address(l1), 0);
        vm.expectEmit(address(l1));
        emit Sent(tid, 0, DA, 0, bob, amount, FEE, R3Lib.leafHash(lf));
        vm.prank(alice);
        (uint64 s, bytes32 id) = l1.send(DA, bob, amount, FEE);
        assertEq(s, 0);
        assertEq(id, tid);
        assertEq(l1.transferIdOf(0), tid);
        assertEq(l1.seq(), 1);
        assertEq(l1.leafCountOf(DA), 1);
        assertEq(l1.burnedOut(DA), amount);
        assertEq(l1.locked(), amount);
        assertEq(zzec.balanceOf(address(l1)), amount);
        sentHashes[DA].push(R3Lib.leafHash(lf));
        assertEq(l1.rootOf(DA), R3Paths.rootOf(sentHashes[DA], 1));
        // seq is global: the next send to the other destination gets seq 1, leaf index 0.
        vm.prank(alice);
        (s,) = l1.send(DB, bob, amount, FEE);
        assertEq(s, 1);
        assertEq(l1.leafCountOf(DB), 1);
        assertEq(l1.mintedIn(DA), 0);
        assertEq(l1.mintedFromZec(), zzec.totalSupply());
        vm.expectRevert(ZZecRegistryL1.BadRoute.selector);
        l1.rootOf(999);
    }

    /// The opening drill (spec §2.8): before `openAt` a send is refused and an empty push reaches
    /// the L2 as push 1 with range [0, 0); then sends open.
    function test_opening_drill() public {
        vm.chainId(L1);
        // A fresh stack opening in 2 h.
        _deployAll(2 hours);
        _fund(alice, 1e8);
        vm.prank(alice);
        vm.expectRevert(ZZecRegistryL1.NotOpen.selector);
        l1.send(DA, bob, MIN_TRANSFER, FEE);
        bytes memory m = _push(relayer, DA, relayer);
        vm.expectEmit(address(l2a));
        emit RootReceived(1, l1.rootOf(DA), 0, 0, 0, relayer, uint64(block.number), uint64(block.timestamp));
        _deliver(DA, m);
        _deliver(DB, _push(relayer, DB, relayer));
        assertEq(l2a.pushCount(), 1);
        assertEq(l2b.pushCount(), 1);
        vm.warp(openAt);
        vm.prank(alice);
        l1.send(DA, bob, MIN_TRANSFER, FEE);
    }

    function test_sendMany_totals_events_and_tree_equal_single_sends() public {
        ZZecRegistryL1.Item[] memory items = new ZZecRegistryL1.Item[](3);
        items[0] = ZZecRegistryL1.Item(bob, 2e6, FEE);
        items[1] = ZZecRegistryL1.Item(alice, 3e6, 7_000);
        items[2] = ZZecRegistryL1.Item(relayer, 1e6, FEE);
        uint256 before = zzec.balanceOf(alice);
        for (uint256 k; k < 3; ++k) {
            R3Lib.Leaf memory lf = _leafOf(uint64(k), uint64(k), DA, items[k].recipient, items[k].amount, items[k].relayFee);
            sentHashes[DA].push(R3Lib.leafHash(lf));
            vm.expectEmit(address(l1));
            emit Sent(R3Lib.transferId(L1, address(l1), uint64(k)), uint64(k), DA, uint64(k), lf.recipient, lf.amount, lf.relayFee, sentHashes[DA][k]);
        }
        vm.prank(alice);
        uint64 first = l1.sendMany(DA, items);
        assertEq(first, 0);
        assertEq(before - zzec.balanceOf(alice), 6e6);
        assertEq(l1.burnedOut(DA), 6e6);
        assertEq(l1.rootOf(DA), R3Paths.rootOf(sentHashes[DA], 3));
        // An empty list, and one bad item, revert the whole call.
        vm.prank(alice);
        vm.expectRevert(ZZecRegistryL1.BadParams.selector);
        l1.sendMany(DA, new ZZecRegistryL1.Item[](0));
        items[1].relayFee = FEE - 1;
        vm.prank(alice);
        vm.expectRevert(ZZecRegistryL1.FeeBelowFloor.selector);
        l1.sendMany(DA, items);
        assertEq(l1.leafCountOf(DA), 3);
    }

    /// Fuzz (spec §5.2): `sendMany` with 1–256 items gives the same tree, counters and total as the
    /// same items sent one by one.
    /// forge-config: default.fuzz.runs = 10000
    /// forge-config: r3.fuzz.runs = 10000
    function testFuzz_sendMany_equals_single_sends(uint256 seed, uint16 n16) public {
        uint256 n = bound(n16, 1, 256);
        ZZecRegistryL1.Item[] memory items = new ZZecRegistryL1.Item[](n);
        uint256 total;
        for (uint256 k; k < n; ++k) {
            uint64 amt = uint64(MIN_TRANSFER + uint256(keccak256(abi.encode(seed, k))) % 1e7);
            uint64 fee = uint64(FEE + uint256(keccak256(abi.encode(seed, k, 1))) % 1000);
            items[k] = ZZecRegistryL1.Item(address(uint160(0x1000 + k)), amt, fee);
            total += amt;
        }
        uint256 snap = vm.snapshotState();
        vm.prank(alice);
        l1.sendMany(DB, items);
        bytes32 rootMany = l1.rootOf(DB);
        for (uint256 k; k < n; ++k) {
            sentHashes[DB].push(
                R3Lib.leafHash(_leafOf(uint64(k), uint64(k), DB, items[k].recipient, items[k].amount, items[k].relayFee))
            );
        }
        assertEq(rootMany, R3Paths.rootOf(sentHashes[DB], n), "the relayer's tree from the items");
        // The same items, one by one, on the same stack before the batch.
        vm.revertToState(snap);
        for (uint256 k; k < n; ++k) {
            vm.prank(alice);
            l1.send(DB, items[k].recipient, items[k].amount, items[k].relayFee);
        }
        assertEq(l1.rootOf(DB), rootMany);
        assertEq(l1.burnedOut(DB), total);
        assertEq(l1.leafCountOf(DB), n);
    }

    function test_sendWithPermit_and_a_copied_permit_does_not_block() public {
        (address owner, uint256 pk) = makeAddrAndKey("owner");
        zzec.mint(owner, 1e8);
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = _permitDigest(owner, address(l1), 2e6, zzec.nonces(owner), deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        // Someone submits the signed permit first.
        zzec.permit(owner, address(l1), 2e6, deadline, v, r, s);
        vm.prank(owner);
        l1.sendWithPermit(DA, bob, 2e6, FEE, deadline, v, r, s);
        assertEq(zzec.balanceOf(address(l1)), 2e6);
        // A fresh permit, used once by the send itself.
        digest = _permitDigest(owner, address(l1), 3e6, zzec.nonces(owner), deadline);
        (v, r, s) = vm.sign(pk, digest);
        vm.prank(owner);
        l1.sendWithPermit(DB, bob, 3e6, FEE, deadline, v, r, s);
        assertEq(l1.locked(), 5e6);
        // No permit and no allowance: the pull fails.
        vm.prank(owner);
        vm.expectRevert();
        l1.sendWithPermit(DB, bob, 3e6, FEE, deadline, v, r, s);
    }

    function _permitDigest(address owner, address spender, uint256 value, uint256 nonce, uint256 deadline)
        internal
        view
        returns (bytes32)
    {
        bytes32 structHash = keccak256(
            abi.encode(
                keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"),
                owner,
                spender,
                value,
                nonce,
                deadline
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", zzec.DOMAIN_SEPARATOR(), structHash));
    }

    // ---------------------------------------------------------------- push

    function test_push_checks_and_mock_message() public {
        vm.prank(alice);
        l1.send(DA, bob, 2e6, FEE);
        vm.expectRevert(ZZecRegistryL1.BadRoute.selector);
        l1.push(999, relayer, MIN_L2_GAS, 0, 0);
        vm.expectRevert(ZZecRegistryL1.BadParams.selector);
        l1.push(DA, address(0), MIN_L2_GAS, 0, 0);
        vm.expectRevert(ZZecRegistryL1.BadParams.selector);
        l1.push(DA, relayer, MIN_L2_GAS - 1, 0, 0);
        vm.deal(relayer, 1 ether);
        vm.prank(relayer);
        vm.expectRevert(ZZecRegistryL1.BadValue.selector);
        l1.push{value: 1}(DA, relayer, MIN_L2_GAS, 0, 0);
        bytes32 root = l1.rootOf(DA);
        vm.expectEmit(address(l1));
        emit RootPushed(DA, root, 1, 2e6, relayer);
        bytes memory m = _push(relayer, DA, relayer);
        assertEq(
            m,
            abi.encodeCall(
                IZZecRegistryL2.receiveRoot,
                (root, 1, 2e6, uint64(block.number), uint64(block.timestamp), relayer)
            )
        );
        // A push with no new leaves is allowed (re-push after a lost message).
        _push(relayer, DA, relayer);
        assertEq(messenger.nonce(), 2);
    }

    function test_push_op_portal_calldata_and_zero_value() public {
        (ZZecRegistryL1 r, MockOptimismPortal portal,) = _publicStack();
        vm.prank(alice);
        r.send(R3Lib.BASE_SEPOLIA, bob, 2e6, FEE);
        vm.deal(relayer, 1 ether);
        vm.prank(relayer);
        vm.expectRevert(ZZecRegistryL1.BadValue.selector);
        r.push{value: 1}(R3Lib.BASE_SEPOLIA, relayer, MIN_L2_GAS, 0, 0);
        vm.prank(relayer);
        r.push(R3Lib.BASE_SEPOLIA, relayer, 300_000, 0, 0);
        assertEq(portal.lastTo(), address(0xB1));
        assertEq(portal.lastValue(), 0);
        assertEq(portal.lastGasLimit(), 300_000);
        assertFalse(portal.lastIsCreation());
        assertEq(portal.lastFrom(), address(r));
        assertEq(
            portal.lastData(),
            abi.encodeCall(
                IZZecRegistryL2.receiveRoot,
                (r.rootOf(R3Lib.BASE_SEPOLIA), 1, 2e6, uint64(block.number), uint64(block.timestamp), relayer)
            )
        );
    }

    /// The retryable's value is exact; the registry keeps no ETH (I-R4).
    function test_push_arb_inbox_exact_value_and_ticket_fields() public {
        (ZZecRegistryL1 r,, MockArbInbox inbox) = _publicStack();
        uint256 dest = R3Lib.ARBITRUM_SEPOLIA;
        vm.prank(alice);
        r.send(dest, bob, 2e6, FEE);
        uint256 sub = 1e12;
        uint64 gl = 300_000;
        uint256 fee = 1e8;
        uint256 v = sub + uint256(gl) * fee;
        vm.deal(relayer, 1 ether);
        vm.startPrank(relayer);
        vm.expectRevert(ZZecRegistryL1.BadValue.selector);
        r.push{value: v - 1}(dest, relayer, gl, sub, fee);
        vm.expectRevert(ZZecRegistryL1.BadValue.selector);
        r.push{value: v + 1}(dest, relayer, gl, sub, fee);
        r.push{value: v}(dest, relayer, gl, sub, fee);
        vm.stopPrank();
        assertEq(inbox.lastTo(), address(0xA1));
        assertEq(inbox.lastL2CallValue(), 0);
        assertEq(inbox.lastMaxSubmissionCost(), sub);
        assertEq(inbox.lastExcessRefund(), relayer);
        assertEq(inbox.lastCallValueRefund(), relayer);
        assertEq(inbox.lastGasLimit(), gl);
        assertEq(inbox.lastMaxFeePerGas(), fee);
        assertEq(inbox.lastMsgValue(), v);
        assertEq(address(inbox).balance, v);
        assertEq(address(r).balance, 0);
        assertEq(
            inbox.lastData(),
            abi.encodeCall(
                IZZecRegistryL2.receiveRoot,
                (r.rootOf(dest), 1, 2e6, uint64(block.number), uint64(block.timestamp), relayer)
            )
        );
    }

    function _publicStack() internal returns (ZZecRegistryL1 r, MockOptimismPortal portal, MockArbInbox inbox) {
        vm.chainId(R3Lib.SEPOLIA);
        portal = new MockOptimismPortal();
        inbox = new MockArbInbox();
        r = new ZZecRegistryL1Pinned(_publicConfig(address(portal), address(inbox)));
        vm.prank(alice);
        zzec.approve(address(r), type(uint256).max);
        ZZecRegistryL1.Route[2] memory rs = r.routes();
        assertEq(rs[0].destChainId, R3Lib.BASE_SEPOLIA);
        assertEq(uint8(rs[1].kind), uint8(ZZecRegistryL1.Kind.ARB_INBOX));
    }

    // ---------------------------------------------------------------- invariants (unit form)

    /// I-R4: no function moves zZEC or ETH out of the L1 registry. A source scan: one token call
    /// moves value, the pull into it; one ETH send, the retryable's exact value.
    function test_IR4_source_scan_no_outbound_transfer() public view {
        // The registry and its one messenger adapter (`L1ToL2`), read as one source.
        string memory src =
            string.concat(vm.readFile("src/registry/ZZecRegistryL1.sol"), vm.readFile("src/registry/L1ToL2.sol"));
        assertEq(_count(src, ".transfer("), 0);
        assertEq(_count(src, ".transferFrom("), 1);
        assertEq(_count(src, "transferFrom(msg.sender, address(this)"), 1);
        assertEq(_count(src, ".approve("), 0);
        assertEq(_count(src, ".call{"), 0);
        assertEq(_count(src, ".call("), 0);
        assertEq(_count(src, "delegatecall"), 0);
        assertEq(_count(src, "selfdestruct"), 0);
        assertEq(_count(src, "{value:"), 1);
        assertEq(_count(src, "{value: msg.value}"), 1);
    }

    /// I-R4, dynamic: after sends to both destinations and pushes, the registry holds exactly
    /// Σ burnedOut and no ETH; a direct transfer only raises the balance above it.
    function test_IR4_balance_covers_burnedOut() public {
        for (uint256 k; k < 6; ++k) {
            vm.prank(alice);
            l1.send(k % 2 == 0 ? DA : DB, bob, uint64(MIN_TRANSFER + k), FEE);
        }
        _push(relayer, DA, relayer);
        assertEq(zzec.balanceOf(address(l1)), uint256(l1.burnedOut(DA)) + l1.burnedOut(DB));
        vm.prank(alice);
        zzec.transfer(address(l1), 5);
        assertGe(zzec.balanceOf(address(l1)), l1.locked());
        assertEq(address(l1).balance, 0);
    }

    /// I-R10: no L1 function reads L2 state. Its external calls go to the token, the switch and
    /// the messenger; the L2 interface appears only to encode the message.
    function test_IR10_source_scan_reads_no_L2_state() public view {
        string memory reg = vm.readFile("src/registry/ZZecRegistryL1.sol");
        string memory lib = vm.readFile("src/registry/L1ToL2.sol");
        string memory src = string.concat(reg, lib);
        assertEq(_count(src, "IZZecRegistryL2("), 0);
        assertEq(_count(src, "ZZecRegistryL2("), 0);
        assertEq(_count(src, "IZZecRegistryL2.receiveRoot"), 1);
        assertEq(_count(src, "staticcall"), 0);
        assertEq(_count(src, "IEntrySwitch(entrySwitch).isOpen"), 1);
        // The registry's one messenger call goes through the adapter, whose three paths only send.
        assertEq(_count(reg, "L1ToL2.send("), 1);
        assertEq(_count(lib, "IOptimismPortal(messenger).depositTransaction"), 1);
        assertEq(_count(lib, "IArbInbox(messenger).createRetryableTicket"), 1);
        assertEq(_count(lib, "IR3MockMessenger(messenger).send"), 1);
        assertEq(_count(lib, "view returns"), 0);
    }

    /// I-R11: the CHAIN scope stops `send` and `sendMany` only; `push` works with every scope on.
    function test_IR11_switch_stops_sends_only() public {
        vm.prank(alice);
        l1.send(DA, bob, 2e6, FEE);
        sw.setPaused(7);
        vm.startPrank(alice);
        vm.expectRevert(ZZecRegistryL1.EntriesPaused.selector);
        l1.send(DA, bob, 2e6, FEE);
        ZZecRegistryL1.Item[] memory items = new ZZecRegistryL1.Item[](1);
        items[0] = ZZecRegistryL1.Item(bob, 2e6, FEE);
        vm.expectRevert(ZZecRegistryL1.EntriesPaused.selector);
        l1.sendMany(DA, items);
        vm.stopPrank();
        bytes memory paused = _push(relayer, DA, relayer);
        sw.setPaused(6); // MINT and ZCASH only: CHAIN open
        vm.prank(alice);
        l1.send(DB, bob, 2e6, FEE);
        sw.setPaused(0);
        bytes memory open = _push(relayer, DA, relayer);
        assertEq(paused, open, "the same push with every scope on or off");
    }

    /// I-R12: no send once `ZZEC` took its snapshot; pushes go on.
    function test_IR12_no_send_after_snapshot() public {
        vm.prank(alice);
        l1.send(DA, bob, 2e6, FEE);
        zzec.snapshot();
        vm.startPrank(alice);
        vm.expectRevert(ZZecRegistryL1.Snapshotted.selector);
        l1.send(DA, bob, 2e6, FEE);
        ZZecRegistryL1.Item[] memory items = new ZZecRegistryL1.Item[](1);
        items[0] = ZZecRegistryL1.Item(bob, 2e6, FEE);
        vm.expectRevert(ZZecRegistryL1.Snapshotted.selector);
        l1.sendMany(DB, items);
        vm.stopPrank();
        _deliver(DA, _push(relayer, DA, relayer));
        assertEq(l2a.coveredUpTo(), 1);
    }

    /// I-R5 (L1 half): every send takes a fresh global seq, exactly one leaf per seq.
    /// forge-config: default.fuzz.runs = 10000
    /// forge-config: r3.fuzz.runs = 10000
    function testFuzz_IR5_seq_is_global_and_unique(uint8 n8, uint256 seed) public {
        uint256 n = bound(n8, 1, 40);
        for (uint256 k; k < n; ++k) {
            uint256 dest = uint256(keccak256(abi.encode(seed, k))) % 2 == 0 ? DA : DB;
            uint64 c = l1.leafCountOf(dest);
            vm.prank(alice);
            (uint64 s, bytes32 id) = l1.send(dest, bob, MIN_TRANSFER, FEE);
            assertEq(s, k);
            assertEq(id, R3Lib.transferId(L1, address(l1), uint64(k)));
            assertEq(l1.leafCountOf(dest), c + 1);
        }
        assertEq(uint256(l1.leafCountOf(DA)) + l1.leafCountOf(DB), n);
        assertEq(l1.seq(), n);
    }

    function _count(string memory s, string memory pat) internal pure returns (uint256) {
        return vm.split(s, pat).length - 1;
    }
}
