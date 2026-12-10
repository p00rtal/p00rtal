// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Test.sol";
import {R3Lib} from "../../src/registry/R3Lib.sol";
import {L1ToL2} from "../../src/registry/L1ToL2.sol";
import {R3MockMessenger} from "../../src/registry/R3MockMessenger.sol";
import {CheckpointRelay} from "../../src/registry/CheckpointRelay.sol";
import {CheckpointMirror} from "../../src/registry/CheckpointMirror.sol";
import {ICheckpointMirror, ILightClientSource} from "../../src/registry/interfaces/IMirror.sol";
import {MirrorBase} from "./MirrorBase.sol";
import {QueueOpPortal, QueueArbInbox, MockLightClient, MockWorkerGate, CheckpointRelayPinned} from "./LaneMocks.sol";

/// Gate L-31 (DESIGN-l1-mirror §5): the relay and the mirror. Monotone heights, L1's
/// `anchorBlocks`, the `max(time)` rule, retirement, the genesis check, the aliasing refusal, the
/// relay pool (D2), and both rollup paths (an OP deposit, an Arbitrum retryable) on queue mocks.
contract CheckpointMirrorTest is MirrorBase {
    function setUp() public {
        _deploy();
    }

    // ---------------------------------------------------------------- constructors

    function test_relay_constructor_refusals() public {
        CheckpointRelay.Route memory rb =
            CheckpointRelay.Route(B, address(mb), CheckpointRelay.Kind.OP_PORTAL, address(portal), MIN_GAS);
        CheckpointRelay.Route memory ra =
            CheckpointRelay.Route(A, address(ma), CheckpointRelay.Kind.ARB_INBOX, address(inbox), MIN_GAS);
        ILightClientSource src = ILightClientSource(address(lc));

        vm.chainId(B); // not an L1
        vm.expectRevert(CheckpointRelay.WrongChain.selector);
        new CheckpointRelayPinned(src, rb, ra);
        vm.chainId(L1);
        vm.expectRevert(CheckpointRelay.BadParams.selector); // no code at the light client
        new CheckpointRelayPinned(ILightClientSource(makeAddr("eoa")), rb, ra);
        vm.expectRevert(CheckpointRelay.BadParams.selector); // the same destination twice
        new CheckpointRelayPinned(src, rb, rb);

        CheckpointRelay.Route memory bad = _cp(rb);
        bad.kind = CheckpointRelay.Kind.ARB_INBOX; // a retryable to Base
        vm.expectRevert(L1ToL2.BadParams.selector);
        new CheckpointRelayPinned(src, bad, ra);
        bad = _cp(rb);
        bad.kind = CheckpointRelay.Kind.MOCK; // the mock on a public L1
        vm.expectRevert(L1ToL2.BadParams.selector);
        new CheckpointRelayPinned(src, bad, ra);
        bad = _cp(rb);
        bad.messenger = address(inbox); // the wrong code at the portal's address
        vm.expectRevert(CheckpointRelay.BadParams.selector);
        new CheckpointRelayPinned(src, bad, ra);
        bad = _cp(rb);
        bad.mirror = address(0);
        vm.expectRevert(CheckpointRelay.BadParams.selector);
        new CheckpointRelayPinned(src, bad, ra);
        bad = _cp(rb);
        bad.minL2Gas = 0;
        vm.expectRevert(CheckpointRelay.BadParams.selector);
        new CheckpointRelayPinned(src, bad, ra);
        bad = _cp(rb);
        bad.destChainId = R3Lib.BASE; // mainnet Base from Sepolia
        vm.expectRevert(CheckpointRelay.WrongChain.selector);
        new CheckpointRelayPinned(src, bad, ra);

        // The production relay pins no public messenger yet: every public route is refused.
        vm.expectRevert(CheckpointRelay.BadParams.selector);
        new CheckpointRelay(src, rb, ra);
    }

    /// A copy (a memory struct assignment aliases).
    function _cp(CheckpointRelay.Route memory r) internal pure returns (CheckpointRelay.Route memory) {
        return CheckpointRelay.Route(r.destChainId, r.mirror, r.kind, r.messenger, r.minL2Gas);
    }

    function test_relay_mock_kind_on_local_only() public {
        vm.chainId(R3Lib.LOCAL_L1);
        R3MockMessenger m = new R3MockMessenger();
        CheckpointRelay r = new CheckpointRelay(
            ILightClientSource(address(lc)),
            CheckpointRelay.Route(R3Lib.LOCAL_L2_A, address(mb), CheckpointRelay.Kind.MOCK, address(m), MIN_GAS),
            CheckpointRelay.Route(R3Lib.LOCAL_L2_B, address(ma), CheckpointRelay.Kind.MOCK, address(m), MIN_GAS)
        );
        assertEq(address(r.lightClient()), address(lc));
    }

    function test_mirror_constructor_refusals() public {
        CheckpointMirror.Config memory c = _cfg(B, address(relay), address(tokB), escrowB);
        vm.chainId(A + 1);
        vm.expectRevert(CheckpointMirror.WrongChain.selector);
        new CheckpointMirror(c);
        vm.chainId(B);
        c.srcChainId = R3Lib.ETHEREUM; // Base Sepolia does not pair with mainnet
        vm.expectRevert(CheckpointMirror.WrongChain.selector);
        new CheckpointMirror(c);
        c = _cfg(B, address(relay), address(tokB), escrowB);
        c.relay = address(0);
        vm.expectRevert(CheckpointMirror.BadParams.selector);
        new CheckpointMirror(c);
        c = _cfg(B, address(relay), address(tokB), escrowB);
        c.maxHeight = c.depth;
        vm.expectRevert(CheckpointMirror.BadParams.selector);
        new CheckpointMirror(c);
        c = _cfg(B, address(relay), address(tokB), escrowB);
        c.epochBps = 10_001;
        vm.expectRevert(CheckpointMirror.BadParams.selector);
        new CheckpointMirror(c);
        c = _cfg(B, address(relay), address(tokB), escrowB);
        c.pushCap = 0;
        vm.expectRevert(CheckpointMirror.BadParams.selector);
        new CheckpointMirror(c);
        c = _cfg(B, address(relay), address(tokB), escrowB);
        c.verifier = address(0);
        vm.expectRevert(CheckpointMirror.BadParams.selector);
        new CheckpointMirror(c);
        vm.chainId(L1);
    }

    /// SPEC v0.11 §2.15: each contract keeps at least 1,024 B of EIP-170 margin.
    function test_sizes_keep_the_eip170_margin() public view {
        assertLe(address(mb).code.length, 24_576 - 1_024, "CheckpointMirror");
        assertLe(address(relay).code.length, 24_576 - 1_024, "CheckpointRelay (pinned test build)");
    }

    // ---------------------------------------------------------------- genesis

    function test_genesis_gates_everything_and_must_match() public {
        uint64 id = _final(10);
        uint256 q = _queuePush(B, id, keeper);
        vm.chainId(B);
        vm.prank(R3Lib.aliasOf(address(relay)));
        vm.expectRevert(CheckpointMirror.NotLive.selector);
        mb.receiveCheckpoint(id, 110, bytes32(0), bytes32(0), 10, 0, keeper);
        vm.chainId(L1);
        assertFalse(_run(B, q), "a checkpoint before genesis fails");

        // A genesis naming another light client, depth or max height reverts: the mirror stays dark.
        vm.chainId(B);
        vm.startPrank(R3Lib.aliasOf(address(relay)));
        vm.expectRevert(CheckpointMirror.BadGenesis.selector);
        mb.receiveGenesis(makeAddr("other lc"), DEPTH, MAX_H);
        vm.expectRevert(CheckpointMirror.BadGenesis.selector);
        mb.receiveGenesis(address(lc), DEPTH + 1, MAX_H);
        vm.expectRevert(CheckpointMirror.BadGenesis.selector);
        mb.receiveGenesis(address(lc), DEPTH, MAX_H - 1);
        vm.stopPrank();
        assertFalse(mb.live());

        _live();
        assertTrue(mb.live() && ma.live());
        assertTrue(_run(B, _queueGenesis(B)), "a second genesis is a no-op");
        assertTrue(_pushRun(B, id, keeper));
        assertTrue(mb.isAnchorUsable(id));
    }

    // ---------------------------------------------------------------- aliasing

    function test_only_the_aliased_relay_writes() public {
        _live();
        address al = R3Lib.aliasOf(address(relay));
        vm.chainId(B);
        // The relay's own address, unaliased (a contract at the same address on the L2).
        vm.prank(address(relay));
        vm.expectRevert(CheckpointMirror.NotRelay.selector);
        mb.receiveCheckpoint(1, 110, bytes32(0), bytes32(0), 10, 0, keeper);
        // Anyone else.
        vm.prank(keeper);
        vm.expectRevert(CheckpointMirror.NotRelay.selector);
        mb.receiveRetirement(1, 0, 100, 0, _noGood(), keeper);
        vm.prank(address(uint160(al) + 1));
        vm.expectRevert(CheckpointMirror.NotRelay.selector);
        mb.receiveGenesis(address(lc), DEPTH, MAX_H);
        vm.chainId(L1);

        // Another L1 contract through the real path is aliased to its own address: refused.
        Forger f = new Forger();
        f.deposit(portal, address(mb), abi.encodeCall(ICheckpointMirror.receiveRetirement, (1, 0, 100, 0, _noGoodI(), keeper)));
        assertEq(portal.message(portal.length() - 1).from, R3Lib.aliasOf(address(f)));
        assertFalse(_runDeposit(portal, portal.length() - 1, B));
        // An L1 EOA deposit is not aliased; it arrives as the EOA: refused.
        vm.prank(keeper, keeper);
        portal.depositTransaction(
            address(mb), 0, MIN_GAS, false, abi.encodeCall(ICheckpointMirror.receiveRetirement, (1, 0, 100, 0, _noGoodI(), keeper))
        );
        assertEq(portal.message(portal.length() - 1).from, keeper);
        assertFalse(_runDeposit(portal, portal.length() - 1, B));
        // The same through Arbitrum's inbox.
        vm.deal(address(f), 1 ether);
        f.ticket(inbox, address(ma), abi.encodeCall(ICheckpointMirror.receiveRetirement, (1, 0, 100, 0, _noGoodI(), keeper)));
        assertFalse(_autoRedeem(inbox, inbox.length() - 1, A));
        assertEq(mb.retireKind() + ma.retireKind(), 0);
    }

    function test_alias_offset_and_wraparound() public pure {
        assertEq(R3Lib.aliasOf(address(0)), address(0x1111000000000000000000000000000000001111));
        assertEq(
            R3Lib.aliasOf(address(type(uint160).max)),
            address(0x1111000000000000000000000000000000001110)
        );
    }

    // ---------------------------------------------------------------- checkpoints

    function test_push_copies_L1_and_reads_answer_like_L1() public {
        _live();
        uint64 a = _final(10);
        uint64 b = _final(25);
        assertTrue(_pushRun(B, a, keeper));
        assertTrue(_pushRun(B, b, keeper));
        (uint32 h, bytes32 bh, bytes32 root) = mb.finalCheckpoint(b);
        (uint32 h1, bytes32 bh1, bytes32 root1) = lc.finalCheckpoint(b);
        assertEq(h, h1);
        assertEq(bh, bh1);
        assertEq(root, root1);
        assertEq(mb.anchorBlocks(b), 25);
        assertEq(mb.tipHeight(), GEN_H + 35);
        assertEq(mb.tipFor(keeper), GEN_H + 35);
        (bool found, uint64 id,) = mb.firstFinalAbove(GEN_H + 10);
        assertTrue(found);
        assertEq(id, b);
        (found,,) = mb.firstFinalAbove(GEN_H + 35);
        assertFalse(found);
        assertEq(mb.capHeight(), GEN_H + 35);
        assertFalse(mb.retired());
        (uint64 lgId, uint32 lgH) = mb.lastGood();
        assertEq(lgId, b);
        assertEq(lgH, GEN_H + 35);
        // The escrow's deploy-time reads.
        assertEq(mb.depth(), DEPTH);
        assertEq(mb.maxHeight(), MAX_H);
        assertEq(address(mb.zZEC()), address(tokB));
        assertEq(mb.verifier(), verifier);
        assertEq(mb.treasury(), treasury);
        assertEq(mb.rewards(), address(0));
        assertEq(mb.workerGate(), address(0));
        assertEq(mb.escrow(), escrowB);
        vm.expectRevert(CheckpointMirror.NotFinal.selector);
        mb.finalCheckpoint(99);
        vm.expectRevert(CheckpointMirror.NotFinal.selector);
        mb.anchorBlocks(99);
    }

    /// A gap in the mirror never inflates `anchorBlocks`: L1's value (blocks past L1's parent) is kept.
    function test_anchorBlocks_is_L1s_across_a_gap() public {
        _live();
        uint64 a = _final(10);
        _final(20); // never pushed
        uint64 c = _final(30);
        assertTrue(_pushRun(B, a, keeper));
        assertTrue(_pushRun(B, c, keeper));
        assertEq(mb.anchorBlocks(c), 30, "not 50");
        assertEq(mb.tipHistoryLength(), 2);
    }

    function test_monotone_older_equal_and_duplicate_are_stale() public {
        _live();
        uint64 a = _final(10);
        uint64 b = _final(10);
        uint256 qa = _queuePush(B, a, keeper);
        uint256 qb = _queuePush(B, b, keeper);
        uint256 qb2 = _queuePush(B, b, keeper);
        // Reordered: b first, then the older a and a duplicate of b, both ignored (no revert).
        assertTrue(_run(B, qb));
        vm.recordLogs();
        assertTrue(_run(B, qa));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertEq(logs[0].emitter, address(mb));
        assertEq(logs[0].topics[0], CheckpointMirror.CheckpointStale.selector);
        assertEq(logs[0].topics[1], bytes32(uint256(a)));
        assertTrue(_run(B, qb2));
        assertEq(mb.tipHistoryLength(), 1);
        assertFalse(mb.isAnchorUsable(a));
        assertEq(mb.tipId(), b);
    }

    function test_relay_refusals() public {
        _live();
        vm.startPrank(keeper);
        vm.expectRevert(CheckpointRelay.NotUsable.selector); // not final on L1
        relay.push(B, 7, keeper, MIN_GAS, 0, 0);
        vm.expectRevert(CheckpointRelay.BadId.selector); // successor-encoded: not in v0.1
        relay.push(B, (uint64(1) << 56) | 1, keeper, MIN_GAS, 0, 0);
        vm.expectRevert(CheckpointRelay.BadParams.selector);
        relay.push(B, 0, address(0), MIN_GAS, 0, 0);
        vm.expectRevert(CheckpointRelay.BadRoute.selector);
        relay.push(R3Lib.BASE, 0, keeper, MIN_GAS, 0, 0);
        vm.expectRevert(CheckpointRelay.BadParams.selector);
        relay.push(B, 0, keeper, MIN_GAS - 1, 0, 0);
        vm.expectRevert(L1ToL2.BadValue.selector); // a deposit carries no ETH
        relay.push{value: 1}(B, 0, keeper, MIN_GAS, 0, 0);
        vm.expectRevert(L1ToL2.BadValue.selector); // a retryable carries exactly its cost
        relay.push{value: _arbValue() - 1}(A, 0, keeper, MIN_GAS, MAX_SUB, MAX_FEE);
        vm.expectRevert(L1ToL2.BadValue.selector);
        relay.push{value: _arbValue() + 1}(A, 0, keeper, MIN_GAS, MAX_SUB, MAX_FEE);
        vm.expectRevert(CheckpointRelay.NotRetired.selector);
        relay.pushRetirement(B, keeper, MIN_GAS, 0, 0);
        vm.expectRevert(CheckpointRelay.BadParams.selector);
        relay.pushGenesis(B, address(0), MIN_GAS, 0, 0);
        vm.stopPrank();
        assertEq(address(relay).balance, 0);
    }

    /// The message each path carries, decoded: the OP deposit and the retryable's parameters.
    function test_messages_on_both_paths() public {
        _live();
        uint64 a = _final(12);
        vm.warp(5_000);
        _queuePush(B, a, keeper);
        QueueOpPortal.Message memory m = portal.message(portal.length() - 1);
        assertEq(m.to, address(mb));
        assertEq(m.gasLimit, MIN_GAS);
        assertEq(m.from, R3Lib.aliasOf(address(relay)));
        assertEq(
            m.data,
            abi.encodeCall(
                ICheckpointMirror.receiveCheckpoint,
                (a, GEN_H + 12, keccak256(abi.encode("hash", a)), keccak256(abi.encode("root", a)), 12, 5_000, keeper)
            )
        );
        _queuePush(A, a, keeper);
        QueueArbInbox.Ticket memory t = inbox.ticket(inbox.length() - 1);
        assertEq(t.to, address(ma));
        assertEq(t.gasLimit, MIN_GAS);
        assertEq(t.maxSubmissionCost, MAX_SUB);
        assertEq(t.maxFeePerGas, MAX_FEE);
        assertEq(t.deposit, _arbValue());
        assertEq(t.excessRefund, keeper);
        assertEq(t.callValueRefund, keeper);
        assertEq(t.from, R3Lib.aliasOf(address(relay)));
        assertEq(address(relay).balance, 0, "the relay never holds ETH");
    }

    // ---------------------------------------------------------------- time (§1.5)

    /// A sequencer that stamps the L2 block 24 h behind L1 cannot move `finalizedAt` earlier.
    function test_finalizedAt_is_max_of_L2_time_and_L1_push_time() public {
        _live();
        uint64 a = _final(10);
        vm.warp(1_000_000);
        uint256 q = _queuePush(A, a, keeper); // L1 time 1,000,000
        vm.warp(1_000_000 - 24 hours); // the back-dated L2 block
        assertTrue(_run(A, q));
        (,, uint64 at) = ma.firstFinalAbove(GEN_H);
        assertEq(at, 1_000_000);

        uint64 b = _final(10);
        vm.warp(2_000_000);
        q = _queuePush(B, b, keeper);
        vm.warp(2_000_000 + 600); // a normal delivery 10 min later
        assertTrue(_run(B, q));
        assertEq(mb.getEntry(b).finalizedAt, 2_000_600);
        assertEq(mb.getEntry(b).l1Time, 2_000_000);
    }

    // ---------------------------------------------------------------- retirement (§1.6)

    function test_retirement_freezes_at_lastGood() public {
        _live();
        uint64 a = _final(10);
        uint64 b = _final(10);
        uint64 c = _final(10); // the forged one
        assertTrue(_pushRun(B, a, keeper));
        assertTrue(_pushRun(B, c, keeper)); // mirrored before the retirement arrives
        lc.retire(1, a); // lastGood = a; b is final and good but was never mirrored
        // After the L1 retirement a push of any id carries the retirement (audit R-1 M-2).
        vm.prank(keeper);
        relay.push(B, c, keeper, MIN_GAS, 0, 0);
        QueueOpPortal.Message memory msg_ = portal.message(portal.length() - 1);
        assertEq(bytes4(msg_.data), ICheckpointMirror.receiveRetirement.selector);

        assertTrue(_run(B, portal.length() - 1));
        assertTrue(mb.retired());
        assertEq(mb.retireKind(), 1);
        assertTrue(mb.isAnchorUsable(a));
        assertFalse(mb.isAnchorUsable(c), "above lastGood");
        (bool found,,) = mb.firstFinalAbove(GEN_H + 10);
        assertFalse(found, "c does not count");
        (found,,) = mb.firstFinalAbove(GEN_H);
        assertTrue(found);
        assertEq(mb.capHeight(), GEN_H + 10 + 144);
        (uint64 lg, uint32 lgh) = mb.lastGood();
        assertEq(lg, a);
        assertEq(lgh, GEN_H + 10);
        // A later retirement message is ignored; a checkpoint above lastGood is stale.
        assertTrue(_run(B, _queueRetirement(B)));
        vm.chainId(B);
        vm.prank(R3Lib.aliasOf(address(relay)));
        mb.receiveCheckpoint(9, GEN_H + 500, bytes32(0), bytes32(0), 10, 0, keeper);
        vm.chainId(L1);
        assertFalse(mb.isAnchorUsable(9));
        b;
    }

    function test_retirement_before_checkpoints_keeps_those_at_or_below_lastGood() public {
        _live();
        uint64 a = _final(10);
        uint64 b = _final(10);
        lc.retire(1, b);
        assertTrue(_run(A, _queueRetirement(A)));
        // The retirement carried lastGood's checkpoint (audit R-1 M-1): b is the tip.
        assertTrue(ma.isAnchorUsable(b));
        assertEq(ma.tipId(), b);
        assertEq(ma.capHeight(), GEN_H + 20 + 144, "min(tip, lastGood) + grace");
        (bool found, uint64 id,) = ma.firstFinalAbove(GEN_H);
        assertTrue(found && id == b);
        // A checkpoint below lastGood that arrives late (sent before the retirement) is stale.
        vm.chainId(A);
        vm.prank(R3Lib.aliasOf(address(relay)));
        ma.receiveCheckpoint(a, GEN_H + 10, bytes32(0), bytes32(0), 10, 0, keeper);
        vm.chainId(L1);
        assertFalse(ma.isAnchorUsable(a));
    }

    function test_retired_at_the_last_height() public {
        _live();
        lastId = 1;
        lc.finalize(1, MAX_H - 1, bytes32("h"), bytes32("r"));
        assertTrue(_pushRun(B, 1, keeper));
        assertTrue(mb.retired());
        assertEq(mb.capHeight(), MAX_H - 1 + 144);
        // A height at or above maxHeight is refused outright (never from the honest relay).
        vm.chainId(B);
        vm.prank(R3Lib.aliasOf(address(relay)));
        vm.expectRevert(CheckpointMirror.BadCheckpoint.selector);
        mb.receiveCheckpoint(2, MAX_H, bytes32(0), bytes32(0), 1, 0, keeper);
        vm.prank(R3Lib.aliasOf(address(relay)));
        vm.expectRevert(CheckpointMirror.BadCheckpoint.selector);
        mb.receiveCheckpoint(uint64(1) << 56, MAX_H - 1, bytes32(0), bytes32(0), 1, 0, keeper);
        vm.chainId(L1);
    }

    // ---------------------------------------------------------------- the rollups' failure modes

    /// Arbitrum: an auto-redeem that runs out of gas leaves the ticket redeemable; a manual redeem
    /// later works; a later ticket that arrives first makes it stale; a lapsed ticket never runs.
    function test_arbitrum_failed_auto_redeem_manual_redeem_and_lapse() public {
        _live();
        uint64 a = _final(10);
        uint64 b = _final(10);
        uint256 qa = _queuePush(A, a, keeper);
        assertFalse(_redeem(inbox, qa, A, 30_000), "auto-redeem out of gas");
        assertEq(ma.tipHistoryLength(), 0);
        assertTrue(_redeem(inbox, qa, A, MIN_GAS), "manual redeem");
        assertEq(ma.tipId(), a);

        uint256 qb = _queuePush(A, b, keeper);
        uint64 c = _final(10);
        uint256 qc = _queuePush(A, c, keeper);
        assertTrue(_autoRedeem(inbox, qc, A));
        assertTrue(_redeem(inbox, qb, A, MIN_GAS), "older ticket: completes as stale");
        assertEq(ma.tipId(), c);

        uint64 d = _final(10);
        uint256 qd = _queuePush(A, d, keeper);
        vm.warp(block.timestamp + 7 days + 1);
        assertFalse(_redeem(inbox, qd, A, MIN_GAS), "lapsed");
        uint64 e = _final(10);
        assertTrue(_pushRun(A, e, keeper), "the next push supersedes it");
        assertEq(ma.tipId(), e);
    }

    /// OP: a deposit whose call reverts (gas too low for the work) is gone; the next push covers it.
    function test_op_lost_deposit_is_covered_by_the_next() public {
        _live();
        uint64 a = _final(10);
        vm.chainId(L1);
        vm.prank(keeper);
        relay.push(B, a, keeper, MIN_GAS, 0, 0);
        uint256 q = portal.length() - 1;
        // Simulate the L2 running it with too little gas: the deposit is consumed, nothing stored.
        QueueOpPortal.Message memory m = portal.message(q);
        portal.markDone(q);
        vm.chainId(B);
        vm.prank(m.from);
        (bool ok,) = m.to.call{gas: 20_000}(m.data);
        vm.chainId(L1);
        assertFalse(ok);
        uint64 b = _final(10);
        assertTrue(_pushRun(B, b, keeper));
        (bool found, uint64 id,) = mb.firstFinalAbove(GEN_H);
        assertTrue(found);
        assertEq(id, b);
    }

    // ---------------------------------------------------------------- the worker gate (B19)

    function test_tipFor_follows_the_worker_gate() public {
        MockWorkerGate g = new MockWorkerGate();
        CheckpointMirror.Config memory c = _cfg(B, address(relay), address(tokB), escrowB);
        c.workerGate = address(g);
        vm.chainId(B);
        CheckpointMirror m = new CheckpointMirror(c);
        vm.expectRevert(CheckpointMirror.NotWorker.selector);
        m.tipFor(keeper);
        g.set(keeper, true);
        assertEq(m.tipFor(keeper), 0);
        assertEq(m.tipHeight(), 0);
        vm.chainId(L1);
    }

    // ---------------------------------------------------------------- the relay pool (D2)

    function test_relay_pool_pays_pushes_with_caps_and_forfeits() public {
        _live();
        _fundPool(B, 1_000_000);
        address other = makeAddr("other");
        uint64 a = _final(10);
        assertTrue(_pushRun(B, a, keeper));
        assertEq(mb.credit(keeper), 0, "the first push has no blocks to pay for");
        uint64 b = _final(30);
        assertTrue(_pushRun(B, b, keeper));
        // min(1e6 × 30 / 1000, 1e6 × 5 %, 50,000) = 30,000
        assertEq(mb.credit(keeper), 30_000);
        assertEq(mb.pool(), 970_000);
        uint64 c = _final(200);
        assertTrue(_pushRun(B, c, other));
        // min(970,000 × 200 / 1000 = 194,000; 48,500; 50,000) = 48,500 (the epoch cap)
        assertEq(mb.credit(other), 48_500);
        _fundPool(B, 100_000_000);
        uint64 d = _final(200);
        assertTrue(_pushRun(B, d, other));
        assertEq(mb.credit(other), 48_500 + 50_000, "the per-push cap");

        vm.chainId(B);
        assertEq(tokB.balanceOf(address(mb)), mb.pool() + mb.totalCredit());
        vm.expectRevert(CheckpointMirror.NotEscrow.selector);
        mb.forfeitFeeShares(other);
        uint256 poolBefore = mb.pool();
        vm.prank(escrowB);
        mb.forfeitFeeShares(other);
        assertEq(mb.credit(other), 0);
        assertEq(mb.pool(), poolBefore + 98_500);
        vm.prank(keeper);
        mb.withdraw(keeper);
        assertEq(tokB.balanceOf(keeper), 30_000);
        vm.prank(keeper);
        vm.expectRevert(CheckpointMirror.BadParams.selector);
        mb.withdraw(address(mb));
        assertEq(tokB.balanceOf(address(mb)), mb.pool() + mb.totalCredit());
        vm.chainId(L1);
    }

    function test_forfeit_refused_with_no_escrow() public {
        CheckpointMirror.Config memory c = _cfg(B, address(relay), address(tokB), address(0));
        vm.chainId(B);
        CheckpointMirror m = new CheckpointMirror(c);
        vm.prank(address(0));
        vm.expectRevert(CheckpointMirror.NotEscrow.selector);
        m.forfeitFeeShares(keeper);
        vm.chainId(L1);
    }

    // ---------------------------------------------------------------- fuzz

    /// The pool pays exactly min(pool × newBlocks / drain, pool × epochBps, pushCap) and the token
    /// balance always equals pool + credits (value path: 10,000 runs).
    /// forge-config: default.fuzz.runs = 10000
    /// forge-config: r3.fuzz.runs = 10000
    function testFuzz_pool_pay_rule_and_conservation(uint96 fund, uint32 gap1, uint32 gap2, uint8 who) public {
        _live();
        gap1 = uint32(bound(gap1, 1, 100_000));
        gap2 = uint32(bound(gap2, 1, 100_000));
        _fundPool(B, fund);
        address ben = address(uint160(0x1000 + uint256(who)));
        assertTrue(_pushRun(B, _final(gap1), ben));
        uint256 p = mb.pool();
        assertEq(p, fund);
        assertTrue(_pushRun(B, _final(gap2), ben));
        uint256 want = p * gap2 / DRAIN;
        if (want > p * EPOCH_BPS / 10_000) want = p * EPOCH_BPS / 10_000;
        if (want > PUSH_CAP) want = PUSH_CAP;
        assertEq(mb.credit(ben), want);
        assertEq(mb.pool(), p - want);
        assertEq(tokB.balanceOf(address(mb)), mb.pool() + mb.totalCredit());
    }

    /// `firstFinalAbove` over a mirrored sub-list (random gaps, random skipped pushes) equals a
    /// linear scan, and its id is always a mirrored one strictly above `h`.
    function testFuzz_firstFinalAbove_matches_scan(uint256 seed, uint32 h) public {
        _live();
        uint64[] memory mirrored = new uint64[](24);
        uint256 n;
        for (uint256 k; k < 24; ++k) {
            uint32 gap = uint32(uint256(keccak256(abi.encode(seed, k))) % 50) + 1;
            uint64 id = _final(gap);
            if (uint256(keccak256(abi.encode(seed, k, "push"))) % 3 != 0) {
                assertTrue(_pushRun(B, id, keeper));
                mirrored[n++] = id;
            }
        }
        h = uint32(bound(h, 0, GEN_H + 24 * 51));
        (bool found, uint64 got,) = mb.firstFinalAbove(h);
        bool want;
        uint64 wantId;
        for (uint256 k; k < n; ++k) {
            if (lc.heightOf(mirrored[k]) > h) {
                (want, wantId) = (true, mirrored[k]);
                break;
            }
        }
        assertEq(found, want);
        assertEq(got, wantId);
    }
}

/// Test-only: an L1 contract other than the relay that writes to the rollups' paths.
contract Forger {
    function deposit(QueueOpPortal p, address to, bytes calldata data) external {
        p.depositTransaction(to, 0, 300_000, false, data);
    }

    function ticket(QueueArbInbox i, address to, bytes calldata data) external {
        i.createRetryableTicket{value: 1e12 + 300_000 * 1e8}(to, 0, 1e12, address(this), address(this), 300_000, 1e8, data);
    }
}
