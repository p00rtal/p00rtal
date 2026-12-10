// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {R3Lib} from "../../src/registry/R3Lib.sol";
import {PrivatePoolV2X, IPoolStarkVerifier} from "../../src/multichain/PrivatePoolV2X.sol";
import {P00lOutbox} from "../../src/multichain/P00lOutbox.sol";
import {P00lInbox} from "../../src/multichain/P00lInbox.sol";
import {P00lHubL1} from "../../src/multichain/P00lHubL1.sol";
import {MultichainTestAsset} from "../../src/multichain/MultichainTestAsset.sol";
import {RootMsg, P00lLib} from "../../src/multichain/P00lLib.sol";
import {MultichainBase} from "./MultichainBase.sol";

/// Fuzz tests on every external entry point of the new contracts that takes an amount, a root, a
/// denomination, a chain id or a delay (1,000 runs in the multichain profile).
contract MultichainFuzzTest is MultichainBase {
    function setUp() public {
        _deployAll();
    }

    // ------------------------------------------------------------------ amounts

    /// `deposit`: accepted iff minimum ≤ amount ≤ deposit cap; the p00l stays solvent.
    function testFuzz_depositAmount(uint96 amount) public {
        vm.chainId(L1);
        bool ok = amount >= 1e3 && amount <= 1e12;
        vm.prank(HOLDER);
        if (!ok) vm.expectRevert(PrivatePoolV2X.BadAmount.selector);
        pool[L1].deposit(ids[L1][1], amount, _fresh(), new bytes(1185));
        assertEq(tk[L1][1].balanceOf(address(pool[L1])), pool[L1].totals(ids[L1][1]));
    }

    /// An exit's value (a denomination), carry fee and relayer fee: burned exactly, accounted per
    /// route, supply conserved (I-M1).
    function testFuzz_exitAmounts(uint8 di, uint96 carryFee, uint96 fee, bool toB) public {
        uint96[3] memory dens = [D0a, D0b, D0c];
        uint96 v = dens[di % 3];
        carryFee = uint96(bound(carryFee, 0, 1e9));
        fee = uint96(bound(fee, 0, 1e9));
        uint256 d = toB ? B : A;
        uint256 supply = tk[L1][0].totalSupply();
        _exit(L1, d, 0, v, carryFee, fee);
        assertEq(tk[L1][0].totalSupply(), supply - v - carryFee, "burned v + carry fee");
        assertEq(tk[L1][0].balanceOf(RELAYER), fee, "relayer paid in part 2");
        assertEq(outbox[L1].burnedOut(d, 0), v);
        assertEq(outbox[L1].feesOut(d, 0), carryFee);
        assertEq(_supplyPlusInFlight(0), SUPPLY);
    }

    /// Denominations: any `v` not listed is refused (asset 1 lists 0.1 and 1 unit only).
    function testFuzz_exitDenominationAsset1(uint96 v) public {
        v = uint96(bound(v, 1, 1e10));
        (PrivatePoolV2X.TxArgs memory t, PrivatePoolV2X.ExtData memory e, PrivatePoolV2X.Exit memory x) =
            _args(L1, A, 1, v);
        if (v != D1a && v != D1b) vm.expectRevert(P00lOutbox.NotDenomination.selector);
        vm.prank(RELAYER);
        pool[L1].transactPart1Exit(t, _head(e), x);
    }

    function _args(uint256 c, uint256 d, uint256 ai, uint96 v)
        internal
        returns (PrivatePoolV2X.TxArgs memory t, PrivatePoolV2X.ExtData memory e, PrivatePoolV2X.Exit memory x)
    {
        vm.chainId(c);
        (uint256 root, uint256 ri) = pool[c].currentRoot();
        t = _txArgs(root, ri, ids[c][ai]);
        t.proof = abi.encode("p1", ++ctr);
        e = _ext(address(outbox[c]), v, 0);
        x = PrivatePoolV2X.Exit(d, address(pool[d]), _fresh(), 0);
    }

    // ------------------------------------------------------------------ chain ids

    /// `Exit.destChainId`: only the two routes of the source.
    function testFuzz_exitDestChainId(uint256 d) public {
        (PrivatePoolV2X.TxArgs memory t, PrivatePoolV2X.ExtData memory e, PrivatePoolV2X.Exit memory x) =
            _args(L1, A, 0, D0a);
        x.destChainId = d;
        if (d == A) x.destPool = address(pool[A]);
        else if (d == B) x.destPool = address(pool[B]);
        if (d != A && d != B) vm.expectRevert(P00lOutbox.UnknownRoute.selector);
        vm.prank(RELAYER);
        pool[L1].transactPart1Exit(t, _head(e), x);
    }

    /// Every new contract refuses every chain id but the test profiles' (mainnet never).
    function testFuzz_deployOnlyOnTestChains(uint64 id) public {
        vm.assume(id != 0);
        vm.chainId(id);
        bool test = P00lLib.isTestChain(id);
        if (!test) vm.expectRevert(MultichainTestAsset.WrongChain.selector);
        new MultichainTestAsset("x (no value)", "X", 6, address(1), address(2), 1, id);
        IERC20[] memory toks = new IERC20[](1);
        toks[0] = IERC20(address(tk[L1][0]));
        uint256[] memory one = new uint256[](1);
        one[0] = 1e9;
        if (!test) vm.expectRevert(PrivatePoolV2X.BadConfig.selector);
        new PrivatePoolV2X(IPoolStarkVerifier(address(verifier)), hasher, toks, one, one, one, 60, 0, address(0), address(0));
    }

    /// The inbox: an unknown source chain or outbox is refused; a known one only from its sender.
    function testFuzz_inboxSourceAndSender(uint256 srcChain, address srcOutbox, address sender) public {
        vm.chainId(L1);
        RootMsg memory m = outbox[L1].message(A);
        m.pusher = CARRIER;
        m.srcChainId = srcChain;
        m.srcOutbox = srcOutbox;
        vm.chainId(A);
        bool known = (srcChain == L1 && srcOutbox == address(outbox[L1])) || (srcChain == B && srcOutbox == address(outbox[B]));
        address good = srcChain == L1 ? R3Lib.aliasOf(address(outbox[L1])) : R3Lib.aliasOf(address(hub));
        vm.prank(sender);
        if (!known) vm.expectRevert(P00lInbox.UnknownRoute.selector);
        else if (sender != good) vm.expectRevert(P00lInbox.NotRouteSender.selector);
        inbox[A].receiveRoot(m);
    }

    // ------------------------------------------------------------------ roots

    /// A claim under a fuzzed (root, rootIndex): refused unless it names a carried root in its
    /// slot of its route's ring (or a local root in the local ring).
    function testFuzz_claimRootAndIndex(uint256 root, uint256 rootIndex) public {
        _exit(L1, A, 0, D0b, 0, 0);
        _carry(L1, A);
        vm.chainId(A);
        vm.warp(vm.getBlockTimestamp() + CLAIM_WAIT);
        (uint256 good, uint256 gi,) = pool[A].currentForeignRoot(_rt(A, L1));
        bool isForeign = rootIndex & pool[A].FOREIGN_FLAG() != 0;
        bool known = root != 0
            && (
                isForeign
                    ? ((rootIndex >> 128) & 0xff) == ((gi >> 128) & 0xff) && rootIndex % 64 == gi % 64 && root == good
                    : false // A's local ring is empty (no deposit, no spend yet)
            );
        PrivatePoolV2X.TxArgs memory t = _txArgs(root % P00lLib.P, rootIndex, 0);
        t.root = root % P00lLib.P;
        known = known && t.root == root;
        t.proof = hex"01";
        vm.prank(RELAYER);
        if (!known) vm.expectRevert(PrivatePoolV2X.UnknownRoot.selector);
        pool[A].transactPart1(t, _head(_ext(address(0), 0, 0)));
    }

    /// Fuzzed root messages from the right sender: accepted iff `leafCount` grows; the mint is
    /// exactly the `burnedOut` delta; a shrinking `burnedOut` is refused; stale ones change nothing.
    function testFuzz_receiveRootMonotone(uint64[4] memory counts, uint64[4] memory adds, uint256[4] memory roots)
        public
    {
        vm.chainId(A);
        address sender = R3Lib.aliasOf(address(outbox[L1]));
        uint8 rt = _rt(A, L1);
        uint128 burned;
        for (uint256 i; i < 4; ++i) {
            uint64 lc = uint64(bound(counts[i], 0, 1 << 24));
            burned += uint128(bound(adds[i], 0, 1e12));
            RootMsg memory m;
            m.srcChainId = L1;
            m.srcOutbox = address(outbox[L1]);
            m.destChainId = A;
            m.destPool = address(pool[A]);
            m.root = (roots[i] % (P00lLib.P - 1)) + 1;
            m.leafCount = lc;
            m.dstAssetIds = [ids[A][0], ids[A][1], uint32(0), uint32(0)];
            m.burnedOut[0] = burned;
            m.pusher = CARRIER;
            P00lInbox.RouteState memory before = inbox[A].stateOf(rt);
            uint256 poolBal = tk[A][0].balanceOf(address(pool[A]));
            vm.prank(sender);
            inbox[A].receiveRoot(m);
            P00lInbox.RouteState memory afterS = inbox[A].stateOf(rt);
            if (lc > before.leafCount) {
                assertEq(afterS.leafCount, lc);
                assertEq(tk[A][0].balanceOf(address(pool[A])) - poolBal, burned - before.burnedOut[0], "delta minted");
            } else {
                assertEq(afterS.leafCount, before.leafCount, "stale: unchanged");
                assertEq(tk[A][0].balanceOf(address(pool[A])), poolBal, "stale: no mint");
                assertEq(afterS.accepted, before.accepted);
            }
        }
        // A larger count with a smaller burnedOut: refused.
        P00lInbox.RouteState memory s = inbox[A].stateOf(rt);
        if (s.burnedOut[0] > 0 && s.leafCount < (1 << 24)) {
            RootMsg memory m;
            m.srcChainId = L1;
            m.srcOutbox = address(outbox[L1]);
            m.destChainId = A;
            m.destPool = address(pool[A]);
            m.root = 9;
            m.leafCount = s.leafCount + 1;
            m.dstAssetIds = [ids[A][0], ids[A][1], uint32(0), uint32(0)];
            m.burnedOut[0] = s.burnedOut[0] - 1;
            m.pusher = CARRIER;
            vm.prank(sender);
            vm.expectRevert(P00lInbox.BadRoot.selector);
            inbox[A].receiveRoot(m);
        }
    }

    /// The hub forwards only the exact message it received: any changed field is not arrived.
    function testFuzz_hubForwardsOnlyWhatArrived(uint8 field, uint256 delta) public {
        // Below 2^63, so `leafCount + delta` cannot overflow uint64 (a run found 1 + (2^64 - 1)).
        delta = bound(delta, 1, type(uint64).max >> 1);
        _fundSpoke(A);
        _exit(A, B, 0, D0a, 10, 0);
        uint256 q = queue.length;
        _push(A, B, CARRIER);
        assertTrue(_deliver(q));
        RootMsg memory m = _rootMsgOf(q);
        uint256 f = field % 7;
        if (f == 0) m.srcChainId += delta;
        else if (f == 1) m.destChainId += delta;
        else if (f == 2) m.root += delta;
        else if (f == 3) m.leafCount += uint64(delta);
        else if (f == 4) m.burnedOut[0] += uint128(delta);
        else if (f == 5) m.feesOut[0] += uint128(delta);
        else m.pusher = address(uint160(m.pusher) + uint160(delta));
        vm.chainId(L1);
        vm.expectRevert(P00lHubL1.NotArrived.selector);
        hub.forward(m, FORWARDER, MIN_GAS, 0, 0);
    }

    function _fundSpoke(uint256 c) internal {
        _exit(L1, c, 0, D0c, 0, 0);
        _carry(L1, c);
        _claim(c, L1, 0, 0, false);
    }

    /// The carry-fee split of a forwarded root: pusher 10 %, forwarder the rest, nothing lost.
    function testFuzz_forwardedFeeSplit(uint96 carryFee) public {
        carryFee = uint96(bound(carryFee, 0, D0c - D0a)); // B's float is D0c
        _fundSpoke(B);
        _exit(B, A, 0, D0a, carryFee, 0);
        // Pushed by CARRIER, forwarded by FORWARDER after the pusher's exclusive hour (R1-01).
        uint256 q = queue.length;
        _push(B, A, CARRIER);
        assertTrue(_deliver(q));
        vm.warp(vm.getBlockTimestamp() + hub.FORWARD_EXCLUSIVE());
        _forward(_rootMsgOf(q), FORWARDER);
        assertTrue(_deliver(queue.length - 1));
        assertEq(tk[A][0].balanceOf(CARRIER), uint256(carryFee) / 10, "pusher 10 %");
        assertEq(tk[A][0].balanceOf(FORWARDER), carryFee - uint256(carryFee) / 10, "forwarder 90 %");
        assertEq(_supplyPlusInFlight(0), SUPPLY);
    }

    // ------------------------------------------------------------------ delays

    /// The claim delay: a carried root that opened its slot is usable only `claimDelay + ringStep`
    /// seconds after its arrival (so an overwriting root, `claimDelay` after its own).
    function testFuzz_claimDelay(uint256 dt) public {
        dt = bound(dt, 0, 3 * CLAIM_DELAY);
        _exit(L1, A, 0, D0b, 0, 0);
        _carry(L1, A);
        vm.chainId(A);
        (uint256 root, uint256 ri, uint64 at) = pool[A].currentForeignRoot(_rt(A, L1));
        vm.warp(uint256(at) + dt);
        PrivatePoolV2X.TxArgs memory t = _txArgs(root, ri, 0);
        t.proof = hex"01";
        vm.prank(RELAYER);
        if (dt < CLAIM_WAIT) vm.expectRevert(PrivatePoolV2X.RootTooYoung.selector);
        pool[A].transactPart1(t, _head(_ext(address(0), 0, 0)));
    }

    /// The constructor's lock and delay bounds, and the lock = min(now + lock, deadline).
    function testFuzz_lockWindowAndDeadline(uint256 lock, uint256 delay, uint64 dl) public {
        lock = bound(lock, 0, 1000);
        delay = bound(delay, 0, 8 days);
        vm.chainId(L1);
        IERC20[] memory toks = new IERC20[](1);
        toks[0] = IERC20(address(tk[L1][0]));
        uint256[] memory one = new uint256[](1);
        one[0] = 1e9;
        bool ok = lock >= 12 && lock <= 600 && delay <= 7 days;
        if (!ok) {
            vm.expectRevert(PrivatePoolV2X.BadConfig.selector);
            new PrivatePoolV2X(IPoolStarkVerifier(address(verifier)), hasher, toks, one, one, one, lock, delay, address(0), address(0));
            return;
        }
        PrivatePoolV2X p = new PrivatePoolV2X(
            IPoolStarkVerifier(address(verifier)), hasher, toks, one, one, one, lock, delay, address(0), address(0)
        );
        vm.startPrank(HOLDER);
        tk[L1][0].approve(address(p), 1e9);
        p.deposit(P00lLib.assetId(L1, address(p), address(tk[L1][0])), 1e9, 5, new bytes(1185));
        vm.stopPrank();
        (uint256 root, uint256 ri) = p.currentRoot();
        PrivatePoolV2X.TxArgs memory t = _txArgs(root, ri, 0);
        t.proof = hex"01";
        PrivatePoolV2X.ExtData memory e = _ext(address(0), 0, 0);
        uint256 nowT = vm.getBlockTimestamp();
        e.deadline = uint64(bound(dl, nowT, nowT + 2000));
        vm.prank(RELAYER);
        p.transactPart1(t, _head(e));
        uint256 want = nowT + lock < e.deadline ? nowT + lock : e.deadline;
        assertEq(p.lockedUntil(t.nullifiers[0]), want);
    }

    /// The pushed pause: only a newer sequence changes the flag.
    function testFuzz_pauseSequence(uint64 s1, uint64 s2, bool p1, bool p2) public {
        vm.chainId(A);
        vm.startPrank(R3Lib.aliasOf(address(hub)));
        outbox[A].receivePause(p1, s1);
        outbox[A].receivePause(p2, s2);
        vm.stopPrank();
        bool want;
        if (s2 > s1) want = p2;
        else if (s1 > 0) want = p1;
        else want = s2 > 0 ? p2 : false;
        assertEq(outbox[A].pausedFlag(), want);
    }
}
