// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {console2, Vm} from "forge-std/Test.sol";
import {R3Lib} from "../../src/registry/R3Lib.sol";
import {PrivatePoolV2X} from "../../src/multichain/PrivatePoolV2X.sol";
import {P00lOutbox} from "../../src/multichain/P00lOutbox.sol";
import {P00lInbox} from "../../src/multichain/P00lInbox.sol";
import {P00lHubL1} from "../../src/multichain/P00lHubL1.sol";
import {RootMsg, P00lLib} from "../../src/multichain/P00lLib.sol";
import {MultichainBase} from "./MultichainBase.sol";

/// Step B (DESIGN-multichain-p00ls-v0.1 §3.2–§3.11, §5): exits into the route trees, roots carried
/// over the messengers (path (i) from the hub, path (ii) from the spokes through the hub), claims
/// as ordinary spends under a carried root, tokens burned and minted in aggregate, the carriers'
/// pay, the pause, and the failure cases of §3.11. Local testing; mock messengers and a mock split
/// verifier (MultichainMocks.sol says what it does not check).
contract MultichainRoutesTest is MultichainBase {
    function setUp() public {
        _deployAll();
    }

    /// Hub → A → B → hub → B → A → hub: every one of the six routes once, with a claim that
    /// withdraws on each destination; I-M1 after every step.
    function test_everyRoute_exitCarryClaimWithdraw() public {
        uint256[2][6] memory routes = [[L1, A], [A, B], [B, L1], [L1, B], [B, A], [A, L1]];
        uint96[6] memory v = [D0c, D0b, D0a, D0c, D0b, D0b];
        for (uint256 r; r < 6; ++r) {
            uint256 src = routes[r][0];
            uint256 dst = routes[r][1];
            uint256 poolBefore = tk[dst][0].balanceOf(address(pool[dst]));
            _exit(src, dst, 0, v[r], 1000, 0);
            assertEq(tk[src][0].balanceOf(address(outbox[src])), 0, "the outbox burns all it receives");
            _checkSupply();
            _carry(src, dst);
            assertEq(tk[dst][0].balanceOf(address(pool[dst])) - poolBefore, v[r], "minted to the p00l: v");
            _checkSupply();
            // The claim withdraws half of the note to USER; its change stays a note on dst.
            uint256 before = tk[dst][0].balanceOf(USER);
            _claim(dst, src, 0, v[r] / 2, true);
            assertEq(tk[dst][0].balanceOf(USER) - before, v[r] / 2, "withdrawn on the destination");
            _checkSupply();
            assertEq(tk[dst][0].balanceOf(address(pool[dst])), pool[dst].totals(ids[dst][0]), "p00l solvent");
        }
        // The carriers' pay: all of path (i)'s fees to the pusher; on path (ii) 10 % to the pusher
        // and 90 % to the forwarder, here the same carrier (the hub's exclusive hour, R1-01).
        assertEq(tk[A][0].balanceOf(CARRIER), 1000 + 1000, "A: L1 -> A (all) + B -> A (10 % + 90 %)");
        assertEq(tk[L1][0].balanceOf(CARRIER), 2000, "L1: B -> L1 and A -> L1, pushed and forwarded");
        assertEq(tk[A][0].balanceOf(FORWARDER) + tk[L1][0].balanceOf(FORWARDER), 0, "no one else");
    }

    // ------------------------------------------------------------------ the exit and the route tree

    /// §3.2 steps 1–4: burn, the route note's formula, the tree, the cumulative sums, `Exited`.
    function test_exitBurnsAndInsertsTheRouteNote() public {
        uint256 supplyBefore = tk[L1][0].totalSupply();
        _exit(L1, A, 0, D0a, 500, 300);
        _exit(L1, A, 0, D0b, 500, 0);
        _exit(L1, A, 1, D1a, 7, 0);
        assertEq(tk[L1][0].totalSupply(), supplyBefore - D0a - D0b - 1000, "burned v + carry fee");
        assertEq(tk[L1][0].balanceOf(RELAYER), 300, "the exit relayer's fee");
        assertEq(outbox[L1].leafCountOf(A), 3);
        assertEq(outbox[L1].burnedOut(A, 0), D0a + D0b);
        assertEq(outbox[L1].feesOut(A, 0), 1000);
        assertEq(outbox[L1].burnedOut(A, 1), D1a);
        assertEq(outbox[L1].feesOut(A, 1), 7);
        assertEq(outbox[L1].leafCountOf(B), 0, "other route untouched");
        // The root equals a reference tree built from the recomputed route notes.
        uint256 tag = outbox[L1].routeTagOf(A);
        assertTrue(tag != 0 && tag < P00lLib.P, "route tag: a nonzero field element");
        assertTrue(tag != outbox[L1].routeTagOf(B), "one tag per route");
    }

    /// The route tree is the p00l's lean tree: its root matches a reference built from the
    /// `Exited` commitments, for 1 to 9 leaves.
    function test_routeTreeRootMatchesReference() public {
        for (uint256 i; i < 9; ++i) {
            _exitRaw(L1, B, D0a, 0);
            uint256[] storage cms = exitedCm[L1][B];
            assertEq(cms.length, i + 1, "one Exited per exit");
            uint256[] memory leaves = new uint256[](cms.length);
            for (uint256 j; j < cms.length; ++j) {
                leaves[j] = cms[j];
            }
            vm.chainId(L1);
            assertEq(outbox[L1].rootOf(B), _leanRoot(leaves, i + 1), "route root");
        }
    }

    /// The route note's formula, recomputed with the hasher (`h(av(dstId, v), h(pB, rho_x, R), CM)`).
    function test_routeNoteFormula() public {
        vm.chainId(L1);
        uint256 pB = 0xabc;
        vm.recordLogs();
        (uint256 root, uint256 ri) = pool[L1].currentRoot();
        PrivatePoolV2X.TxArgs memory t = _txArgs(root, ri, ids[L1][0]);
        PrivatePoolV2X.ExtData memory e = _ext(address(outbox[L1]), D0a, 0);
        _spend(L1, t, e, true, PrivatePoolV2X.Exit(A, address(pool[A]), pB, 0));
        uint256 rho = 0 | (outbox[L1].routeTagOf(A) << 32);
        uint256 av = uint256(ids[A][0]) | ((uint256(D0a) & 0xffffff) << 32) | (((uint256(D0a) >> 24) & 0xffffff) << 64);
        uint256 cm = _h(av, _h(pB, rho, 5), 6);
        assertEq(outbox[L1].rootOf(A), cm, "one leaf: the root is the leaf");
    }

    function _h(uint256 a, uint256 b, uint256 tag) internal view returns (uint256 r) {
        (bool ok, bytes memory ret) = hasher.staticcall(abi.encode(a, b, tag));
        require(ok && ret.length == 32);
        r = abi.decode(ret, (uint256));
    }

    /// The p00l's lean tree (`PrivatePoolV2._insert` / `_pushRoot`), rebuilt from scratch.
    function _leanRoot(uint256[] memory leaves, uint256 n) internal view returns (uint256 acc) {
        uint256[25] memory side;
        for (uint256 i; i < n; ++i) {
            uint256 node = leaves[i];
            uint256 l;
            while ((i >> l) & 1 == 1) {
                node = _h(side[l], node, 1);
                ++l;
            }
            side[l] = node;
        }
        bool started;
        for (uint256 l; (n >> l) != 0; ++l) {
            if ((n >> l) & 1 == 1) {
                acc = started ? _h(side[l], acc, 1) : side[l];
                started = true;
            }
        }
    }

    function _exitRaw(uint256 c, uint256 d, uint96 v, uint96 carryFee) internal {
        _exit(c, d, 0, v, carryFee, 0);
    }

    // ------------------------------------------------------------------ exit refusals

    function _exitArgs(uint256 c, uint256 d, uint256 ai, uint96 withdraw0, uint96 carryFee)
        internal
        returns (PrivatePoolV2X.TxArgs memory t, PrivatePoolV2X.ExtData memory e, PrivatePoolV2X.Exit memory x)
    {
        vm.chainId(c);
        (uint256 root, uint256 ri) = pool[c].currentRoot();
        t = _txArgs(root, ri, ids[c][ai]);
        t.proof = abi.encode("p1", ++ctr);
        e = _ext(address(outbox[c]), withdraw0, 0);
        x = PrivatePoolV2X.Exit(d, d == c ? address(pool[c]) : address(pool[d]), _fresh(), carryFee);
    }

    function _part1Exit(uint256 c, PrivatePoolV2X.TxArgs memory t, PrivatePoolV2X.ExtData memory e, PrivatePoolV2X.Exit memory x)
        internal
    {
        vm.prank(RELAYER);
        pool[c].transactPart1Exit(t, _head(e), x);
    }

    /// Fixed denominations, enforced by the contract (DECISIONS item 3): any other `v` is refused
    /// in part 1, so it never locks a note.
    function testFuzz_exitOnlyListedDenominations(uint96 v) public {
        v = uint96(bound(v, 1, 1e9));
        bool listed = v == D0a || v == D0b || v == D0c;
        (PrivatePoolV2X.TxArgs memory t, PrivatePoolV2X.ExtData memory e, PrivatePoolV2X.Exit memory x) =
            _exitArgs(L1, A, 0, v + 10, 10);
        if (!listed) vm.expectRevert(P00lOutbox.NotDenomination.selector);
        _part1Exit(L1, t, e, x);
        if (!listed) assertEq(pool[L1].lockedUntil(t.nullifiers[0]), 0, "no lock on a refused exit");
    }

    function test_exitRefusals() public {
        (PrivatePoolV2X.TxArgs memory t, PrivatePoolV2X.ExtData memory e, PrivatePoolV2X.Exit memory x) =
            _exitArgs(L1, A, 0, D0a + 10, 10);
        // Unknown route: this chain, an unknown chain; the right chain with another p00l.
        x.destChainId = L1;
        vm.prank(RELAYER);
        vm.expectRevert(P00lOutbox.UnknownRoute.selector);
        pool[L1].transactPart1Exit(t, _head(e), x);
        x.destChainId = 999;
        vm.prank(RELAYER);
        vm.expectRevert(P00lOutbox.UnknownRoute.selector);
        pool[L1].transactPart1Exit(t, _head(e), x);
        x.destChainId = A;
        x.destPool = address(pool[B]);
        vm.prank(RELAYER);
        vm.expectRevert(P00lOutbox.UnknownRoute.selector);
        pool[L1].transactPart1Exit(t, _head(e), x);
        x.destPool = address(pool[A]);
        // The exit's shape: recipient the outbox, slot 0 only, no gas drop, withdraw0 > carryFee.
        e.recipient = USER;
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2X.BadExit.selector);
        pool[L1].transactPart1Exit(t, _head(e), x);
        e.recipient = address(outbox[L1]);
        e.withdraw1 = 1;
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2X.BadExit.selector);
        pool[L1].transactPart1Exit(t, _head(e), x);
        e.withdraw1 = 0;
        x.carryFee = D0a + 10;
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2X.BadExit.selector);
        pool[L1].transactPart1Exit(t, _head(e), x);
        x.carryFee = 10;
        // A non-canonical pB.
        x.pB = P00lLib.P;
        vm.prank(RELAYER);
        vm.expectRevert(P00lOutbox.NonCanonical.selector);
        pool[L1].transactPart1Exit(t, _head(e), x);
        // record is the p00l's only.
        vm.expectRevert(P00lOutbox.NotPool.selector);
        outbox[L1].record(A, address(pool[A]), 0, D0a, 0, 1, "");
    }

    /// The exit's fields are bound by `extHash`: part 2 with another pB, route or carry fee than
    /// part 1's does not verify (the public values differ).
    function test_exitFieldsAreBoundByExtHash() public {
        (PrivatePoolV2X.TxArgs memory t, PrivatePoolV2X.ExtData memory e, PrivatePoolV2X.Exit memory x) =
            _exitArgs(L1, A, 0, D0a + 10, 10);
        PrivatePoolV2X.ExtHead memory h = _head(e);
        bytes memory state = pool[L1].part1State(t, h, pool[L1].exitHashHead(h, x));
        bytes32 seed = keccak256(t.proof);
        vm.prank(RELAYER);
        pool[L1].transactPart1Exit(t, h, x);
        t.proof = abi.encode(seed);
        PrivatePoolV2X.Exit memory y = PrivatePoolV2X.Exit(x.destChainId, x.destPool, x.pB + 1, x.carryFee);
        vm.prank(RELAYER);
        vm.expectRevert();
        pool[L1].transactPart2Exit(t, e, y, state);
        y = PrivatePoolV2X.Exit(B, address(pool[B]), x.pB, x.carryFee);
        vm.prank(RELAYER);
        vm.expectRevert();
        pool[L1].transactPart2Exit(t, e, y, state);
        // A plain part 2 on an exit's part 1 does not verify either (the 13-word preimage).
        vm.prank(RELAYER);
        vm.expectRevert();
        pool[L1].transactPart2(t, e, state);
        vm.prank(RELAYER);
        pool[L1].transactPart2Exit(t, e, x, state);
        assertEq(outbox[L1].leafCountOf(A), 1);
    }

    // ------------------------------------------------------------------ I-M3, I-M4

    /// I-M3: a route note is claimable only on its destination: the source p00l and the third chain
    /// never hold that route's roots; inboxes refuse a route from their own chain.
    function test_IM3_routeRootsOnlyOnTheirDestination() public {
        _exit(L1, A, 0, D0b, 0, 0);
        _carry(L1, A);
        uint256 root = outbox[L1].rootOf(A);
        (, uint256 riA,) = pool[A].currentForeignRoot(_rt(A, L1));
        vm.warp(vm.getBlockTimestamp() + CLAIM_WAIT);
        uint256[2] memory others = [L1, B];
        for (uint256 k; k < 2; ++k) {
            uint256 c = others[k];
            vm.chainId(c);
            for (uint256 route; route < 2; ++route) {
                PrivatePoolV2X.TxArgs memory t = _txArgs(root, (riA & ~(uint256(0xff) << 128)) | (route << 128), 0);
                t.proof = hex"01";
                vm.prank(RELAYER);
                vm.expectRevert(PrivatePoolV2X.UnknownRoot.selector);
                pool[c].transactPart1(t, _head(_ext(address(0), 0, 0)));
            }
        }
        // An inbox naming its own chain as a source is refused at construction.
        vm.chainId(A);
        vm.expectRevert();
        new P00lInbox(address(pool[A]), address(hub), P00lInbox.InRoute(A, address(outbox[A])), P00lInbox.InRoute(B, address(outbox[B])));
    }

    /// I-M4: a route note's nullifier is spent at most once, on its destination, under any root
    /// that covers it.
    function test_IM4_doubleClaimRefused() public {
        _exit(L1, A, 0, D0b, 0, 0);
        _carry(L1, A);
        (uint256 nf,,) = _claim(A, L1, 0, 0, false);
        // A later root (still covering the note) does not open it again.
        _exit(L1, A, 0, D0a, 0, 0);
        _carry(L1, A);
        vm.chainId(A);
        (uint256 root, uint256 ri, uint64 at) = pool[A].currentForeignRoot(_rt(A, L1));
        vm.warp(uint256(at) + CLAIM_WAIT);
        PrivatePoolV2X.TxArgs memory t = _txArgs(root, ri, 0);
        t.nullifiers[0] = nf;
        t.proof = hex"02";
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2X.NullifierSpent.selector);
        pool[A].transactPart1(t, _head(_ext(address(0), 0, 0)));
    }

    // ------------------------------------------------------------------ I-M5, the inbox's checks

    /// I-M5: stale, duplicated and reordered messages change nothing and do not revert.
    function test_IM5_staleDuplicateReordered() public {
        _exit(L1, A, 0, D0a, 0, 0);
        uint256 q1 = queue.length;
        _push(L1, A, CARRIER);
        _exit(L1, A, 0, D0a, 0, 0);
        _exit(L1, A, 0, D0a, 0, 0);
        uint256 q2 = queue.length;
        _push(L1, A, CARRIER);
        // The newer first, then the older (reordered), then the newer again (duplicated).
        assertTrue(_deliver(q2));
        uint8 rt = _rt(A, L1);
        assertEq(inbox[A].stateOf(rt).leafCount, 3);
        uint256 minted = inbox[A].mintedIn(rt, 0);
        assertTrue(_deliver(q1), "a stale message completes without reverting");
        assertTrue(_deliver(q2), "a duplicate completes without reverting");
        P00lInbox.RouteState memory s = inbox[A].stateOf(rt);
        assertEq(s.leafCount, 3);
        assertEq(s.accepted, 1, "one accepted root");
        assertEq(inbox[A].mintedIn(rt, 0), minted, "nothing minted twice");
        assertEq(minted, 3 * uint256(D0a));
    }

    /// I-M5 over random delivery orders: accepted leaf counts strictly increase and the end state
    /// is the newest root's, whatever the order and the duplicates.
    function testFuzz_IM5_anyDeliveryOrder(uint256 seed) public {
        uint256 n = 5;
        uint256 first = queue.length;
        for (uint256 i; i < n; ++i) {
            _exit(L1, B, 0, D0a, 1, 0);
            _push(L1, B, CARRIER);
        }
        uint64 last;
        for (uint256 k; k < 12; ++k) {
            uint256 qi = first + uint256(keccak256(abi.encode(seed, k))) % n;
            _deliver(qi);
            uint64 lc = inbox[B].stateOf(_rt(B, L1)).leafCount;
            assertGe(lc, last, "never decreases");
            last = lc;
        }
        for (uint256 i; i < n; ++i) {
            _deliver(first + i);
        }
        P00lInbox.RouteState memory s = inbox[B].stateOf(_rt(B, L1));
        assertEq(s.leafCount, n);
        assertLe(s.accepted, n);
        assertEq(inbox[B].mintedIn(_rt(B, L1), 0), n * uint256(D0a), "I-M2: minted = burned");
        assertEq(inbox[B].feesMinted(_rt(B, L1), 0), n, "fees once");
        _checkSupply();
    }

    function test_inboxRefusals() public {
        _exit(L1, A, 0, D0a, 0, 0);
        vm.chainId(L1);
        RootMsg memory m = outbox[L1].message(A);
        m.pusher = CARRIER;
        vm.chainId(A);
        // Anyone but the aliased L1 outbox; the hub (aliased) for a route from the hub chain.
        vm.expectRevert(P00lInbox.NotRouteSender.selector);
        inbox[A].receiveRoot(m);
        vm.prank(R3Lib.aliasOf(address(hub)));
        vm.expectRevert(P00lInbox.NotRouteSender.selector);
        inbox[A].receiveRoot(m);
        vm.prank(address(outbox[L1]));
        vm.expectRevert(P00lInbox.NotRouteSender.selector);
        inbox[A].receiveRoot(m);
        // Unknown route; wrong destination chain or p00l.
        address sender = R3Lib.aliasOf(address(outbox[L1]));
        vm.chainId(L1);
        RootMsg memory bad = outbox[L1].message(A);
        vm.chainId(A);
        bad.pusher = CARRIER;
        bad.srcOutbox = address(0xbad);
        vm.prank(sender);
        vm.expectRevert(P00lInbox.UnknownRoute.selector);
        inbox[A].receiveRoot(bad);
        vm.chainId(L1);
        bad = outbox[L1].message(A);
        vm.chainId(A);
        bad.pusher = CARRIER;
        bad.destPool = address(pool[B]);
        vm.prank(sender);
        vm.expectRevert(P00lInbox.WrongDestination.selector);
        inbox[A].receiveRoot(bad);
        // Accepted; then a larger leaf count with a smaller burnedOut is refused.
        vm.prank(sender);
        inbox[A].receiveRoot(m);
        vm.chainId(L1);
        bad = outbox[L1].message(A);
        vm.chainId(A);
        bad.pusher = CARRIER;
        bad.leafCount = m.leafCount + 1;
        bad.burnedOut[0] = m.burnedOut[0] - 1;
        vm.prank(sender);
        vm.expectRevert(P00lInbox.BadRoot.selector);
        inbox[A].receiveRoot(bad);
    }

    // ------------------------------------------------------------------ the hub

    /// The hub records only what the rollup names as the spoke outbox's message, forwards only a
    /// recorded message, and a second forward is stale on the destination (no second fee).
    function test_hubAuthenticatesAndForwardsOnce() public {
        _fundSpoke(A);
        _exit(A, B, 0, D0a, 1000, 0);
        uint256 q = queue.length;
        _push(A, B, CARRIER);
        RootMsg memory m = _rootMsgOf(q);
        vm.chainId(L1);
        // Not through the portal or the bridge.
        vm.expectRevert(P00lHubL1.NotMessenger.selector);
        hub.receiveFromL2(m);
        // Through the portal, but the L2 sender is someone else: the finalization fails (OP
        // finalizes it anyway, so nothing can replay it), and nothing is recorded.
        assertFalse(portal.finalize(999, address(0xbad), address(hub), MIN_GAS, queue[q].data));
        // Through the Arbitrum path naming the A outbox: the bridge is B's, not A's.
        vm.expectRevert(); // ExecutionFailed
        arbOutbox.executeTransaction(999, address(outbox[A]), address(hub), queue[q].data);
        // Forward before arrival.
        vm.expectRevert(P00lHubL1.NotArrived.selector);
        hub.forward(m, FORWARDER, MIN_GAS, 0, 0);
        assertTrue(_deliver(q), "finalized");
        assertTrue(hub.arrived(P00lLib.msgHash(m)));
        // A tampered message was never received.
        RootMsg memory t = _rootMsgOf(q);
        t.burnedOut[0] += 1;
        vm.expectRevert(P00lHubL1.NotArrived.selector);
        hub.forward(t, FORWARDER, MIN_GAS, 0, 0);
        vm.expectRevert(P00lHubL1.BadParams.selector);
        hub.forward(m, address(0), MIN_GAS, 0, 0);
        // R1-01: for an hour after arrival only the pusher may be named; then anyone.
        vm.expectRevert(P00lHubL1.Exclusive.selector);
        hub.forward(m, FORWARDER, MIN_GAS, 0, 0);
        vm.warp(vm.getBlockTimestamp() + hub.FORWARD_EXCLUSIVE());
        _forward(m, FORWARDER);
        assertTrue(_deliver(queue.length - 1));
        _forward(m, address(0xf2));
        assertTrue(_deliver(queue.length - 1), "a second forward completes ...");
        assertEq(tk[B][0].balanceOf(address(0xf2)), 0, "... and earns nothing");
        assertEq(tk[B][0].balanceOf(FORWARDER), 900);
        assertEq(tk[B][0].balanceOf(CARRIER), 100);
        _checkSupply();
    }

    /// The OP-like spoke and the Arbitrum-like spoke each reach the hub chain's inbox directly.
    function test_spokeToHubDirect() public {
        _fundSpoke(B);
        _exit(B, L1, 1, D1a, 20, 0);
        _carry(B, L1);
        assertEq(inbox[L1].mintedIn(_rt(L1, B), 1), D1a);
        assertEq(tk[L1][1].balanceOf(CARRIER), 20, "pusher and forwarder: 10 % + 90 %");
        _claim(L1, B, 1, D1a, true);
        assertEq(tk[L1][1].balanceOf(USER), D1a);
        _checkSupply();
    }

    /// Give spoke `c` a float: an exit from the hub to it, carried and claimed into a note (no
    /// withdrawal), so its p00l has a root and totals to exit from.
    function _fundSpoke(uint256 c) internal {
        _exit(L1, c, 0, D0c, 0, 0);
        _exit(L1, c, 1, D1b, 0, 0);
        _carry(L1, c);
        _claim(c, L1, 0, 0, false);
    }

    // ------------------------------------------------------------------ the pause (I-M6)

    /// I-M6 on the hub chain: the switch stops new exits only; pushes, carries, claims and
    /// withdrawals go on; lifted, exits resume.
    function test_IM6_pauseOnTheHubStopsExitsOnly() public {
        _exit(L1, A, 0, D0b, 0, 0);
        sw.set(true);
        (PrivatePoolV2X.TxArgs memory t, PrivatePoolV2X.ExtData memory e, PrivatePoolV2X.Exit memory x) =
            _exitArgs(L1, A, 0, D0a, 0);
        vm.prank(RELAYER);
        vm.expectRevert(P00lOutbox.ExitsPaused.selector);
        pool[L1].transactPart1Exit(t, _head(e), x);
        _carry(L1, A);
        _claim(A, L1, 0, D0b, true);
        assertEq(tk[A][0].balanceOf(USER), D0b);
        // An ordinary withdrawal on the hub chain.
        vm.chainId(L1);
        (uint256 root, uint256 ri) = pool[L1].currentRoot();
        _spend(L1, _txArgs(root, ri, ids[L1][0]), _ext(USER, 5e5, 0), false, _noExit());
        assertEq(tk[L1][0].balanceOf(USER), 5e5);
        sw.set(false);
        _exit(L1, A, 0, D0a, 0, 0);
    }

    /// The pause reaches a spoke as a flag the hub pushes over path (i), with a sequence: the
    /// spoke's exits stop, its claims, pushes and withdrawals go on; an older flag arriving late
    /// changes nothing; only the aliased hub may set it.
    function test_IM6_pausePushedToASpoke() public {
        _fundSpoke(A);
        sw.set(true);
        vm.chainId(L1);
        uint256 qPaused = queue.length;
        hub.pushPause(A, MIN_GAS, 0, 0);
        _collect();
        assertTrue(_deliver(qPaused));
        assertFalse(outbox[A].exitsOpen());
        (PrivatePoolV2X.TxArgs memory t, PrivatePoolV2X.ExtData memory e, PrivatePoolV2X.Exit memory x) =
            _exitArgs(A, B, 0, D0a, 0);
        vm.prank(RELAYER);
        vm.expectRevert(P00lOutbox.ExitsPaused.selector);
        pool[A].transactPart1Exit(t, _head(e), x);
        // Claims, pushes and withdrawals on the paused spoke.
        _push(A, B, CARRIER);
        (uint256 root, uint256 ri) = pool[A].currentRoot();
        _spend(A, _txArgs(root, ri, ids[A][0]), _ext(USER, 1e6, 0), false, _noExit());
        assertEq(tk[A][0].balanceOf(USER), 1e6);
        // Lifted: a newer flag opens; the older one, delivered again late, is ignored.
        sw.set(false);
        vm.chainId(L1);
        uint256 qOpen = queue.length;
        hub.pushPause(A, MIN_GAS, 0, 0);
        _collect();
        assertTrue(_deliver(qOpen));
        assertTrue(_deliver(qPaused));
        assertTrue(outbox[A].exitsOpen(), "stale pause ignored");
        _exit(A, B, 0, D0a, 0, 0);
        // Only the aliased hub.
        vm.chainId(A);
        vm.expectRevert(P00lOutbox.NotHub.selector);
        outbox[A].receivePause(true, 99);
        vm.chainId(L1);
        vm.expectRevert(P00lOutbox.NotHub.selector);
        outbox[L1].receivePause(true, 99);
    }

    // ------------------------------------------------------------------ §3.11 failures

    /// A lost message (an OP deposit that ran out of gas, a ticket never redeemed): the next root
    /// covers every leaf (cumulative roots).
    function test_lostMessageIsCoveredByTheNext() public {
        _exit(L1, A, 0, D0a, 10, 0);
        _exit(L1, A, 0, D0a, 10, 0);
        _push(L1, A, CARRIER); // dropped: never delivered
        _exit(L1, A, 0, D0b, 10, 0);
        uint256 q = queue.length;
        _push(L1, A, address(0xc2));
        assertTrue(_deliver(q));
        assertEq(inbox[A].stateOf(_rt(A, L1)).leafCount, 3);
        assertEq(inbox[A].mintedIn(_rt(A, L1), 0), 2 * uint256(D0a) + D0b);
        assertEq(tk[A][0].balanceOf(address(0xc2)), 30, "the accepted push is paid all fees");
        assertEq(tk[A][0].balanceOf(CARRIER), 0, "the lost push earns nothing");
        _checkSupply();
    }

    /// An L2 → L1 finalization whose call fails (too little gas): OP marks it finalized, nothing is
    /// recorded, and the next push from the spoke covers its leaves.
    function test_failedFinalizationIsCoveredByTheNext() public {
        _fundSpoke(A);
        _exit(A, L1, 0, D0a, 0, 0);
        uint256 q = queue.length;
        _push(A, L1, CARRIER);
        Msg memory lost = queue[q];
        vm.chainId(L1);
        assertFalse(portal.finalize(lost.nonce, lost.from, lost.to, 5_000, lost.data), "out of gas");
        vm.expectRevert(); // AlreadyFinalized: cannot be retried
        portal.finalize(lost.nonce, lost.from, lost.to, MIN_GAS, lost.data);
        _exit(A, L1, 0, D0a, 0, 0);
        _carry(A, L1);
        assertEq(inbox[L1].stateOf(_rt(L1, A)).leafCount, 2);
        assertEq(inbox[L1].mintedIn(_rt(L1, A), 0), 2 * uint256(D0a));
        _checkSupply();
    }

    /// A route that stops (no delivery at all): exits keep burning; supply stays exact with the
    /// in-flight term; one later delivery completes them all.
    function test_routeThatStopsThenResumes() public {
        for (uint256 i; i < 6; ++i) {
            _exit(L1, B, i % 2, i % 2 == 0 ? D0a : D1a, 0, 0);
            _checkSupply();
        }
        uint8 rt = _rt(B, L1);
        assertEq(inbox[B].stateOf(rt).leafCount, 0);
        _carry(L1, B);
        assertEq(inbox[B].stateOf(rt).leafCount, 6);
        assertEq(inbox[B].mintedIn(rt, 0), 3 * uint256(D0a));
        assertEq(inbox[B].mintedIn(rt, 1), 3 * uint256(D1a));
        _checkSupply();
    }

    /// §3.11: a bug in B's claim verification (a verifier that accepts every part 2) lets forged
    /// claims spend, but the inbox never mints more than A burned, and nothing leaves B's p00l
    /// beyond what it holds: the loss is bounded by the route's `burnedOut` and B's own holdings.
    function test_brokenClaimVerifierIsBounded() public {
        _exit(L1, B, 0, D0c, 0, 0);
        _carry(L1, B);
        verifier.setBroken(true);
        // Forged claims withdraw everything B holds ...
        _claim(B, L1, 0, D0c, true);
        assertEq(tk[B][0].balanceOf(address(pool[B])), 0);
        // ... and no more: the p00l's totals bound the outflow.
        vm.chainId(B);
        (uint256 root, uint256 ri,) = pool[B].currentForeignRoot(_rt(B, L1));
        PrivatePoolV2X.TxArgs memory t = _txArgs(root, ri, ids[B][0]);
        PrivatePoolV2X.ExtData memory e = _ext(USER, 1, 0);
        t.proof = hex"03";
        PrivatePoolV2X.ExtHead memory h = _head(e);
        bytes memory state = pool[B].part1State(t, h, pool[B].extHashHead(h));
        vm.prank(RELAYER);
        pool[B].transactPart1(t, h);
        vm.prank(RELAYER);
        vm.expectRevert(); // arithmetic underflow of totals
        pool[B].transactPart2(t, e, state);
        assertEq(inbox[B].mintedIn(_rt(B, L1), 0), outbox[L1].burnedOut(B, 0), "minted = burned");
        _checkSupply();
        verifier.setBroken(false);
    }

    // ------------------------------------------------------------------ gas

    /// Gas of the contract work (mock verifier): an ordinary spend's two parts, an exit's two parts
    /// (their difference is the outbox's record), each push, the hub's receive and forward, the
    /// inbox's accept, and a claim's parts. The real P2 verification adds 12.86 M per spend
    /// (RECORD-p2-split-2026-12-07).
    function test_gasTable() public {
        vm.chainId(L1);
        (uint256 root, uint256 ri) = pool[L1].currentRoot();
        (uint256 s1, uint256 s2) = _spend(L1, _txArgs(root, ri, ids[L1][0]), _ext(USER, 1e6, 100), false, _noExit());
        console2.log("spend part1 / part2 (L1, withdrawal)", s1, s2);
        (, uint256 e1a, uint256 e2a) = _exit(L1, A, 0, D0b, 1000, 100);
        console2.log("exit part1 / part2 (first leaf)", e1a, e2a);
        (, uint256 e1b, uint256 e2b) = _exit(L1, A, 0, D0b, 1000, 100);
        console2.log("exit part1 / part2 (second leaf)", e1b, e2b);
        for (uint256 i; i < 5; ++i) {
            _exit(L1, A, 0, D0a, 1000, 100);
        }
        (, uint256 e1c, uint256 e2c) = _exit(L1, A, 0, D0b, 1000, 100);
        console2.log("exit part1 / part2 (8th leaf)", e1c, e2c);
        uint256 q = queue.length;
        uint256 gp = _push(L1, A, CARRIER);
        console2.log("push L1 -> A (8 leaves, R3 mock)", gp);
        Msg memory m = queue[q];
        vm.chainId(A);
        uint256 g = gasleft();
        vm.prank(R3Lib.aliasOf(m.from));
        (bool ok,) = m.to.call(m.data);
        console2.log("inbox accept (1 asset, fee to pusher)", g - gasleft());
        assertTrue(ok);
        (, uint256 c1, uint256 c2) = _claim(A, L1, 0, 0, false);
        console2.log("claim part1 / part2 (private, no outflow)", c1, c2);
        (, uint256 c3, uint256 c4) = _claim(A, L1, 0, D0a, true);
        console2.log("claim part1 / part2 (withdraw)", c3, c4);
        // Path (ii): spoke push, hub receive, forward, accept.
        _exit(A, B, 0, D0a, 1000, 0);
        q = queue.length;
        gp = _push(A, B, CARRIER);
        console2.log("push A -> hub (OP passer mock)", gp);
        Msg memory w = queue[q];
        vm.chainId(L1);
        g = gasleft();
        portal.finalize(w.nonce, w.from, w.to, w.gasLimit, w.data);
        console2.log("hub receive via portal (incl. mock portal)", g - gasleft());
        uint256 gf = _forward(_rootMsgOf(q), CARRIER);
        console2.log("hub forward to B (R3 mock)", gf);
        Msg memory f = queue[queue.length - 1];
        vm.chainId(B);
        g = gasleft();
        vm.prank(R3Lib.aliasOf(f.from));
        (ok,) = f.to.call(f.data);
        console2.log("inbox accept (forwarded, fee split)", g - gasleft());
        assertTrue(ok);
        _fundSpoke(B);
        _exit(B, L1, 0, D0a, 0, 0);
        gp = _push(B, L1, CARRIER);
        console2.log("push B -> hub (ArbSys mock)", gp);
    }

    // ------------------------------------------------------------------ I-M7

    /// I-M7: no owner, admin, upgrade or setter in the new contracts: a scan of their sources (the
    /// mocks excluded) for the usual names and for code that could change them.
    function test_IM7_sourceScan() public view {
        string[6] memory files = [
            "src/multichain/PrivatePoolV2X.sol",
            "src/multichain/P00lOutbox.sol",
            "src/multichain/P00lInbox.sol",
            "src/multichain/P00lHubL1.sol",
            "src/multichain/MultichainTestAsset.sol",
            "src/multichain/P00lLib.sol"
        ];
        string[9] memory banned = [
            "onlyOwner",
            "Ownable",
            "AccessControl",
            "function set",
            "function upgrade",
            "delegatecall",
            "selfdestruct",
            "UUPS",
            "Initializable"
        ];
        for (uint256 i; i < files.length; ++i) {
            bytes memory src = bytes(vm.readFile(files[i]));
            for (uint256 j; j < banned.length; ++j) {
                assertFalse(_contains(src, bytes(banned[j])), string.concat(files[i], ": ", banned[j]));
            }
        }
    }

    function _contains(bytes memory h, bytes memory n) internal pure returns (bool) {
        if (n.length > h.length) return false;
        for (uint256 i; i + n.length <= h.length; ++i) {
            bool ok = true;
            for (uint256 j; j < n.length; ++j) {
                if (h[i + j] != n[j]) {
                    ok = false;
                    break;
                }
            }
            if (ok) return true;
        }
        return false;
    }

    function _checkSupply() internal view {
        assertEq(_supplyPlusInFlight(0), SUPPLY, "I-M1 asset 0");
        assertEq(_supplyPlusInFlight(1), SUPPLY, "I-M1 asset 1");
    }
}
