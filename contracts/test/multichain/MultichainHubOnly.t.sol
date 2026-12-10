// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {console2} from "forge-std/Test.sol";
import {R3Lib} from "../../src/registry/R3Lib.sol";
import {PrivatePoolV2X} from "../../src/multichain/PrivatePoolV2X.sol";
import {P00lOutbox} from "../../src/multichain/P00lOutbox.sol";
import {P00lInbox} from "../../src/multichain/P00lInbox.sol";
import {P00lHubL1} from "../../src/multichain/P00lHubL1.sol";
import {MultichainTestAsset} from "../../src/multichain/MultichainTestAsset.sol";
import {RootMsg, P00lLib} from "../../src/multichain/P00lLib.sol";
import {MultichainBase} from "./MultichainBase.sol";

/// The pilot's default topology since the v0.1 amendment of 2026-12-08 (DESIGN-multichain-p00ls-v0.1,
/// "v0.1 amendment: Sepolia as hub only"): the hub chain (L1, "Sepolia") runs `P00lHubL1` only, with
/// no p00l and no inbox; the p00ls are on A ("Base Sepolia") and B ("Arbitrum Sepolia"), each with
/// one route out (to the other spoke) and one in (from it), every root carried L2 -> L1 -> L2 through
/// the hub; the test assets' fixed supply is minted once, on A. Local testing; mock messengers and
/// a mock split verifier.
contract MultichainHubOnlyTest is MultichainBase {
    function setUp() public {
        _deployHubOnly();
    }

    function _checkSupply() internal view {
        assertEq(_supplyPlusInFlight(0), SUPPLY, "I-M1 asset 0: supply on A + B + in flight");
        assertEq(_supplyPlusInFlight(1), SUPPLY, "I-M1 asset 1");
    }

    /// No p00l, no asset and no inbox on the hub chain; the hub has no local inbox; each spoke has
    /// exactly one route each way, to and from the other spoke.
    function test_topology() public {
        assertEq(address(pool[L1]), address(0));
        assertEq(hub.localInbox(), address(0), "the hub chain has no inbox");
        assertEq(hub.spokeOf(A).inbox, address(inbox[A]));
        assertEq(hub.spokeOf(B).outbox, address(outbox[B]));
        uint256[2] memory sp = [A, B];
        for (uint256 i; i < 2; ++i) {
            uint256 c = sp[i];
            uint256 o = sp[1 - i];
            vm.chainId(c);
            assertEq(outbox[c].routeOf(o).destPool, address(pool[o]), "the route to the other spoke");
            vm.expectRevert(P00lOutbox.UnknownRoute.selector);
            outbox[c].routeOf(L1);
            vm.expectRevert(P00lOutbox.UnknownRoute.selector);
            outbox[c].routeOf(0);
            (uint8 rt, address src,) = inbox[c].routeOf(o);
            assertEq(rt, 0, "the only inbound route is route 0");
            assertEq(src, address(outbox[o]));
            vm.expectRevert(P00lInbox.UnknownRoute.selector);
            inbox[c].routeOf(L1);
            vm.expectRevert(P00lInbox.UnknownRoute.selector);
            inbox[c].routeOf(0);
            // The fixed supply: minted once, on A (the home), none on B.
            assertEq(tk[c][0].homeChainId(), A);
            assertEq(tk[c][0].totalSupply(), c == A ? SUPPLY : 0, "minted once, on A");
        }
        _checkSupply();
    }

    /// Journey 1 (Base -> Arbitrum): deposit on A, exit to B, push (OP L2 -> L1), the hub receives
    /// and forwards (path (i) to B), claim and withdraw on B. Journey 2 (Arbitrum -> Base): exit B's
    /// claimed note back to A (Arbitrum L2 -> L1), forward, claim and withdraw on A. I-M1 after
    /// every step; the carriers' pay (10 % pusher, 90 % forwarder, one carrier here).
    function test_journeys_baseToArbitrumAndBack() public {
        // Journey 1. The float on A is the faucet's deposit (setUp); the operator deposits more.
        vm.chainId(A);
        vm.prank(HOLDER);
        tk[A][0].transfer(USER, 5e8);
        vm.startPrank(USER);
        tk[A][0].approve(address(pool[A]), 5e8);
        pool[A].deposit(ids[A][0], 5e8, _fresh(), new bytes(1185));
        vm.stopPrank();
        _checkSupply();

        (,, uint256 g2) = _exit(A, B, 0, D0c, 1000, 0);
        assertEq(outbox[A].leafCountOf(B), 1);
        assertEq(tk[A][0].balanceOf(address(outbox[A])), 0, "the outbox burns all it receives");
        _checkSupply();
        console2.log("exit A -> B, part 2 gas", g2);
        uint256 q = queue.length;
        _push(A, B, CARRIER);
        assertEq(queue[q].kind, K_OP, "A's push is an OP L2 -> L1 withdrawal to the hub");
        assertEq(queue[q].to, address(hub));
        assertTrue(_deliver(q), "the hub receives A's root");
        RootMsg memory m = _rootMsgOf(q);
        assertEq(m.destChainId, B);
        assertTrue(hub.arrived(P00lLib.msgHash(m)));
        _checkSupply();
        _forward(m, CARRIER);
        uint256 last = queue.length - 1;
        assertEq(queue[last].kind, K_L1L2, "the forward is an L1 -> L2 message to B");
        assertEq(queue[last].dest, B);
        assertTrue(_deliver(last), "B's inbox accepts the forwarded root");
        assertEq(tk[B][0].balanceOf(address(pool[B])), D0c, "minted to B's p00l: v");
        assertEq(tk[B][0].balanceOf(CARRIER), 1000, "carry fee: 10 % pusher + 90 % forwarder");
        _checkSupply();
        uint256 before = tk[B][0].balanceOf(USER);
        _claim(B, A, 0, D0c / 2, true);
        assertEq(tk[B][0].balanceOf(USER) - before, D0c / 2, "withdrawn on B");
        _checkSupply();

        // Journey 2: the change on B (D0c / 2 in the p00l) goes back to A.
        uint256 poolA = tk[A][0].balanceOf(address(pool[A]));
        _exit(B, A, 0, D0b, 500, 0);
        _checkSupply();
        q = queue.length;
        _push(B, A, CARRIER);
        assertEq(queue[q].kind, K_ARB, "B's push is an Arbitrum L2 -> L1 message to the hub");
        assertTrue(_deliver(q), "the hub receives B's root");
        _forward(_rootMsgOf(q), CARRIER);
        assertTrue(_deliver(queue.length - 1), "A's inbox accepts the forwarded root");
        assertEq(tk[A][0].balanceOf(address(pool[A])) - poolA, D0b, "minted to A's p00l: v");
        _checkSupply();
        before = tk[A][0].balanceOf(USER);
        _claim(A, B, 0, D0b, true);
        assertEq(tk[A][0].balanceOf(USER) - before, D0b, "withdrawn on A");
        _checkSupply();
        assertEq(tk[A][0].balanceOf(address(pool[A])), pool[A].totals(ids[A][0]), "A solvent");
        assertEq(tk[B][0].balanceOf(address(pool[B])), pool[B].totals(ids[B][0]), "B solvent");
        assertEq(address(hub).balance, 0, "the hub holds nothing");
    }

    /// An exit to the hub chain is refused in part 1 (no route), so no note is ever locked for it.
    function test_exitToTheHubChainRefused() public {
        vm.chainId(A);
        (uint256 root, uint256 ri) = pool[A].currentRoot();
        PrivatePoolV2X.TxArgs memory t = _txArgs(root, ri, ids[A][0]);
        t.proof = abi.encode("p1", ++ctr);
        PrivatePoolV2X.ExtData memory e = _ext(address(outbox[A]), D0a + 10, 0);
        PrivatePoolV2X.Exit memory x = PrivatePoolV2X.Exit(L1, address(0xdead), _fresh(), 10);
        vm.prank(RELAYER);
        vm.expectRevert(P00lOutbox.UnknownRoute.selector);
        pool[A].transactPart1Exit(t, _head(e), x);
    }

    /// A message for the hub chain (none can be pushed: no spoke routes there) is never forwarded:
    /// with no local inbox the hub refuses it, `UnknownSpoke`.
    function test_hubNeverForwardsToItself() public {
        RootMsg memory m;
        m.srcChainId = A;
        m.srcOutbox = address(outbox[A]);
        m.destChainId = L1;
        m.destPool = address(0xdead);
        m.leafCount = 1;
        m.pusher = CARRIER;
        vm.chainId(L1);
        bool ok = portal.finalize(77, address(outbox[A]), address(hub), 300_000, abi.encodeCall(hub.receiveFromL2, (m)));
        assertTrue(ok, "recorded on arrival (the hub never reverts an authenticated message)");
        vm.expectRevert(P00lHubL1.UnknownSpoke.selector);
        hub.forward(m, CARRIER, MIN_GAS, 0, 0);
    }

    /// The one-route constructors: a missing first route is refused; the unused second one is 0.
    function test_oneRouteConstructors() public {
        vm.chainId(A);
        // An outbox with only its second route set: refused (the first route must exist).
        PrivatePoolV2X p2 = _newPool(A, vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1), address(0));
        P00lOutbox.Config memory cfg;
        cfg.pool = address(p2);
        cfg.hub = address(hub);
        cfg.route1 = _routeTo(B);
        cfg.denominations[0] = [D0a, D0b, D0c];
        cfg.denominations[1] = [D1a, D1b, uint96(0)];
        vm.expectRevert(P00lOutbox.WrongChain.selector);
        new P00lOutbox(cfg);
        // An inbox with no first inbound route: refused.
        PrivatePoolV2X p3 = _newPool(A, address(0), vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1));
        vm.expectRevert(P00lInbox.WrongChain.selector);
        new P00lInbox(address(p3), address(hub), P00lInbox.InRoute(0, address(0)), P00lInbox.InRoute(B, address(outbox[B])));
        // A root naming source chain 0 never matches the unused route.
        RootMsg memory m;
        vm.prank(address(0));
        vm.expectRevert(P00lInbox.UnknownRoute.selector);
        inbox[A].receiveRoot(m);
    }

    function _routeTo(uint256 d) internal view returns (P00lOutbox.Route memory r) {
        r.destChainId = d;
        r.destPool = address(pool[d]);
        r.destInbox = address(inbox[d]);
        r.kind = P00lLib.L2_OP;
        r.messenger = address(passer);
        r.minGas = MIN_GAS;
        r.dstTokens = [address(tk[d][0]), address(tk[d][1]), address(0), address(0)];
    }

    /// The asset's home must be a chain of the same profile; a mint happens on the home only.
    function test_assetHomeChain() public {
        vm.chainId(B);
        MultichainTestAsset t = new MultichainTestAsset("t (no value)", "T", 6, address(1), HOLDER, 7, A);
        assertEq(t.totalSupply(), 0, "not the home: nothing minted");
        t = new MultichainTestAsset("t (no value)", "T", 6, address(1), HOLDER, 7, B);
        assertEq(t.balanceOf(HOLDER), 7, "the home: minted once");
        vm.expectRevert(MultichainTestAsset.WrongChain.selector);
        new MultichainTestAsset("t (no value)", "T", 6, address(1), HOLDER, 7, R3Lib.BASE_SEPOLIA);
        vm.expectRevert(MultichainTestAsset.WrongChain.selector);
        new MultichainTestAsset("t (no value)", "T", 6, address(1), HOLDER, 7, 1);
    }

    /// Random exits both ways, carried or not, claimed or not: I-M1 holds after every step.
    function testFuzz_supplyHoldsAcrossTwoSpokes(uint256 seed) public {
        for (uint256 i; i < 6; ++i) {
            uint256 r = uint256(keccak256(abi.encode(seed, i)));
            (uint256 c, uint256 d) = r % 2 == 0 ? (A, B) : (B, A);
            uint96[3] memory dens = [D0a, D0b, D0c];
            uint96 v = dens[(r >> 8) % 3];
            vm.chainId(c);
            // B spends only once it has a note tree (a claim) and the tokens; else from A's float.
            (uint256 root,) = pool[c].currentRoot();
            if (root == 0 || pool[c].totals(ids[c][0]) < uint256(v) + 100) (c, d) = (A, B);
            _exit(c, d, 0, v, 100, 0);
            _checkSupply();
            if ((r >> 16) % 3 != 0) {
                _carry(c, d);
                _checkSupply();
                if ((r >> 24) % 2 == 0) {
                    _claim(d, c, 0, v, true);
                    _checkSupply();
                }
            }
        }
    }
}
