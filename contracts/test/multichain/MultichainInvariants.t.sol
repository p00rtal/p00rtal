// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, console2} from "forge-std/Test.sol";
import {PrivatePoolV2X} from "../../src/multichain/PrivatePoolV2X.sol";
import {P00lInbox} from "../../src/multichain/P00lInbox.sol";
import {RootMsg, P00lLib} from "../../src/multichain/P00lLib.sol";
import {MultichainBase} from "./MultichainBase.sol";

/// The handler: random exits, pushes, deliveries (dropped, duplicated, reordered), hub forwards,
/// honest claims, and attacks (a claim without a carried root, before the delay, a second claim of
/// a note, an exit outside the denominations), the pause, and time. Every attack that succeeds is
/// counted; the invariants require zero. Two topologies: v0.1's three p00ls, and hub only (the
/// pilot's default since the v0.1 amendment of 2026-12-08: p00ls on A and B, routes A <-> B through
/// the hub).
contract MultichainHandler is MultichainBase {
    struct Note {
        uint8 ai;
        uint96 v;
    }

    /// source => destination => route notes, in leaf order; claimed so far; their nullifiers.
    mapping(uint256 => mapping(uint256 => Note[])) internal notes;
    mapping(uint256 => mapping(uint256 => uint256)) public claimed;
    mapping(uint256 => mapping(uint256 => uint256[])) internal nfs;
    /// Last seen per (destination, route): leaf count and accepted roots.
    mapping(uint256 => mapping(uint8 => uint64)) internal lastLeaf;
    mapping(uint256 => mapping(uint8 => uint32)) internal lastAccepted;

    uint256[2] internal lastExit;
    uint256 public violations;
    uint256 public calls;
    mapping(bytes32 => uint256) public count;

    constructor(bool withL1Pool) {
        _deploy(withL1Pool);
    }

    function _pair(uint256 seed) internal view returns (uint256 c, uint256 d) {
        if (!l1Pool) {
            (c, d) = seed % 2 == 0 ? (A, B) : (B, A);
            return (c, d);
        }
        uint256 k = seed % 3;
        c = chains[k];
        d = chains[(k + 1 + (seed >> 8) % 2) % 3];
    }

    /// A chain with a p00l.
    function _poolChain(uint256 seed) internal view returns (uint256) {
        if (!l1Pool) return seed % 2 == 0 ? A : B;
        return chains[seed % 3];
    }

    // ------------------------------------------------------------------ actions

    function exit(uint256 seed, uint96 carryFee) external {
        ++calls;
        (uint256 c, uint256 d) = _pair(seed);
        uint8 ai = uint8((seed >> 16) % 2);
        uint96[3] memory dens = ai == 0 ? [D0a, D0b, D0c] : [D1a, D1b, D1a];
        uint96 v = dens[(seed >> 24) % 3];
        carryFee = uint96(bound(carryFee, 0, 1e4));
        if (!_canExit(c, ai, uint256(v) + carryFee)) {
            // Steer to the home chain, which always has a float, so the pipeline keeps moving.
            c = _home();
            d = l1Pool ? ((seed >> 40) % 2 == 0 ? A : B) : B;
            if (!_canExit(c, ai, uint256(v) + carryFee)) return;
        }
        _exit(c, d, ai, v, carryFee, 0);
        lastExit = [c, d];
        notes[c][d].push(Note(ai, v));
        ++count["exit"];
    }

    /// An exit outside the denominations must never land.
    function exitBadDenomination(uint256 seed, uint96 v) external {
        ++calls;
        (uint256 c, uint256 d) = _pair(seed);
        v = uint96(bound(v, 1, 1e9));
        if (v == D0a || v == D0b || v == D0c) return;
        vm.chainId(c);
        (uint256 root,) = pool[c].currentRoot();
        if (root == 0 || pool[c].totals(ids[c][0]) < v) return;
        uint64 before = outbox[c].leafCountOf(d);
        try this.exitExternal(c, d, v) {} catch {}
        if (outbox[c].leafCountOf(d) != before) ++violations;
    }

    function exitExternal(uint256 c, uint256 d, uint96 v) external {
        require(msg.sender == address(this));
        _exit(c, d, 0, v, 0, 0);
    }

    function push(uint256 seed) external {
        ++calls;
        (uint256 c, uint256 d) = _pair(seed);
        if (seed % 4 != 0 && lastExit[0] != 0) (c, d) = (lastExit[0], lastExit[1]);
        _push(c, d, CARRIER);
        ++count["push"];
    }

    /// Deliver any queued message, any number of times, in any order (some never: dropped).
    function deliver(uint256 seed) external {
        ++calls;
        if (queue.length == 0) return;
        // Mostly the newest messages (the pipeline); sometimes any (late, duplicated, reordered).
        uint256 qi = seed % 4 != 0 && queue.length > 3 ? queue.length - 1 - (seed >> 8) % 3 : (seed >> 8) % queue.length;
        Msg memory m = queue[qi];
        (uint256 dst, uint8 rt, bool isRoot) = _target(m);
        uint256 mintedBefore;
        if (isRoot) mintedBefore = _minted(dst, rt);
        _deliver(qi);
        if (isRoot) _checkRoute(dst, rt, mintedBefore);
        ++count["deliver"];
    }

    /// Forward any message the hub has received.
    function forward(uint256 seed) external {
        ++calls;
        uint256 n = queue.length;
        if (n == 0) return;
        // The newest L2 -> L1 message from a random point backwards.
        uint256 qi = type(uint256).max;
        uint256 start = seed % 4 != 0 ? n - 1 : seed % n;
        for (uint256 i; i < n; ++i) {
            uint256 j = (start + n - i) % n;
            if (queue[j].kind != K_L1L2) {
                qi = j;
                break;
            }
        }
        if (qi == type(uint256).max) return;
        RootMsg memory m = _rootMsgOf(qi);
        vm.chainId(L1);
        // Inside the hub's exclusive hour only the pusher may be named (R1-01); after it, anyone.
        address fwd = vm.getBlockTimestamp() >= hub.arrivedAt(P00lLib.msgHash(m)) + hub.FORWARD_EXCLUSIVE() ? FORWARDER : m.pusher;
        try hub.forward(m, fwd, MIN_GAS, 0, 0) {
            _collect();
            ++count["forward"];
            if (m.destChainId == L1) {
                (uint8 rt,,) = inbox[L1].routeOf(m.srcChainId);
                _checkRoute(L1, rt, 0);
            }
        } catch {}
    }

    /// An honest claim of the next unclaimed note of a route, under the latest carried root; it
    /// first tries before the delay (must fail), then waits.
    function claim(uint256 seed) external {
        ++calls;
        // The first route, from a random one, with an accepted and unclaimed note.
        uint256 src;
        uint256 d;
        uint8 rt;
        uint256 k;
        bool found;
        for (uint256 i; i < 6 && !found; ++i) {
            uint256 s;
            unchecked {
                s = seed + i + ((i % 2) << 8);
            }
            (src, d) = _pair(s);
            (rt,,) = inbox[d].routeOf(src);
            k = claimed[src][d];
            found = k < inbox[d].stateOf(rt).leafCount;
        }
        if (!found) return;
        Note memory n = notes[src][d][k];
        vm.chainId(d);
        (,, uint64 at) = pool[d].currentForeignRoot(rt);
        if (vm.getBlockTimestamp() < uint256(at) + CLAIM_WAIT) {
            if (_tryClaim(d, rt, _fresh(), 0, 0)) ++violations; // before the delay
            vm.warp(uint256(at) + CLAIM_WAIT);
        }
        bool withdraw = pool[d].totals(ids[d][n.ai]) >= n.v;
        uint256 nf = _fresh();
        if (!_tryClaim(d, rt, nf, n.ai, withdraw ? n.v : 0)) return;
        nfs[src][d].push(nf);
        claimed[src][d] = k + 1;
        ++count["claim"];
    }

    /// A second claim of an already claimed note (its nullifier) must fail.
    function doubleClaim(uint256 seed) external {
        ++calls;
        (uint256 src, uint256 d) = _pair(seed);
        uint256 n = nfs[src][d].length;
        if (n == 0) return;
        (uint8 rt,,) = inbox[d].routeOf(src);
        vm.chainId(d);
        (,, uint64 at) = pool[d].currentForeignRoot(rt);
        if (vm.getBlockTimestamp() < uint256(at) + CLAIM_WAIT) vm.warp(uint256(at) + CLAIM_WAIT);
        if (_tryClaim(d, rt, nfs[src][d][(seed >> 32) % n], 0, 0)) ++violations;
    }

    /// A claim under a root no route carried must fail (I-M3: no claim without a carried root).
    function claimWithoutRoot(uint256 seed, uint256 root) external {
        ++calls;
        uint256 d = _poolChain(seed);
        uint8 rt = uint8((seed >> 8) % 2);
        root = (root % (2013265921 - 1)) + 1;
        vm.chainId(d);
        for (uint256 s; s < 64; ++s) {
            if (pool[d].foreignRoots(rt, s) == root) return;
        }
        uint256 ri = pool[d].FOREIGN_FLAG() | (uint256(rt) << 128) | ((seed >> 16) % 64);
        PrivatePoolV2X.TxArgs memory t = _txArgs(root, ri, 0);
        t.proof = abi.encode("x", ++ctr);
        vm.prank(RELAYER);
        try pool[d].transactPart1(t, _head(_ext(address(0), 0, 0))) {
            ++violations;
        } catch {}
    }

    function pause(bool on, uint256 seed) external {
        ++calls;
        sw.set(on);
        uint256 spoke = seed % 2 == 0 ? A : B;
        vm.chainId(L1);
        hub.pushPause(spoke, MIN_GAS, 0, 0);
        _collect();
    }

    function warp(uint256 dt) external {
        ++calls;
        vm.warp(vm.getBlockTimestamp() + bound(dt, 1, 2 days));
    }

    // ------------------------------------------------------------------ helpers

    function _canExit(uint256 c, uint8 ai, uint256 amount) internal returns (bool) {
        vm.chainId(c);
        (uint256 root,) = pool[c].currentRoot();
        return root != 0 && outbox[c].exitsOpen() && pool[c].totals(ids[c][ai]) >= amount;
    }

    function _tryClaim(uint256 d, uint8 rt, uint256 nf, uint8 ai, uint96 w) internal returns (bool) {
        vm.chainId(d);
        (uint256 root, uint256 ri,) = pool[d].currentForeignRoot(rt);
        PrivatePoolV2X.TxArgs memory t = _txArgs(root, ri, w == 0 ? 0 : ids[d][ai]);
        t.nullifiers[0] = nf;
        PrivatePoolV2X.ExtData memory e = _ext(w == 0 ? address(0) : USER, w, 0);
        try this.spendExternal(d, t, e) {
            return true;
        } catch {
            return false;
        }
    }

    function spendExternal(uint256 d, PrivatePoolV2X.TxArgs memory t, PrivatePoolV2X.ExtData memory e) external {
        require(msg.sender == address(this));
        _spend(d, t, e, false, _noExit());
    }

    function _target(Msg memory m) internal view returns (uint256 dst, uint8 rt, bool isRoot) {
        if (m.kind != K_L1L2 || m.to != address(inbox[m.dest])) return (0, 0, false);
        dst = m.dest;
        // The L1 -> L2 root message names its source in its first word after the selector.
        bytes memory data = m.data;
        uint256 src;
        assembly ("memory-safe") {
            src := mload(add(data, 36))
        }
        (rt,,) = inbox[dst].routeOf(src);
        isRoot = true;
    }

    function _minted(uint256 d, uint8 rt) internal view returns (uint256) {
        return uint256(inbox[d].mintedIn(rt, 0)) + inbox[d].mintedIn(rt, 1) + inbox[d].feesMinted(rt, 0)
            + inbox[d].feesMinted(rt, 1);
    }

    /// I-M5 and "a stale or duplicated delivery never mints": the leaf count never decreases; the
    /// accepted count and the mints move only when the leaf count grows.
    function _checkRoute(uint256 d, uint8 rt, uint256 mintedBefore) internal {
        P00lInbox.RouteState memory s = inbox[d].stateOf(rt);
        uint64 prev = lastLeaf[d][rt];
        if (s.leafCount < prev) ++violations;
        if (s.leafCount == prev) {
            if (s.accepted != lastAccepted[d][rt]) ++violations;
            if (mintedBefore != 0 && _minted(d, rt) != mintedBefore) ++violations;
        }
        lastLeaf[d][rt] = s.leafCount;
        lastAccepted[d][rt] = s.accepted;
    }

    // ------------------------------------------------------------------ views for the invariants

    function supplyPlusInFlight(uint256 ai) external view returns (uint256) {
        return _supplyPlusInFlight(ai);
    }

    /// I-M2 per route and asset: minted at the destination ≤ burned at the source.
    function mintBounded() external view returns (bool) {
        for (uint256 k; k < 3; ++k) {
            uint256 c = chains[k];
            for (uint256 j = 1; j < 3; ++j) {
                uint256 d = chains[(k + j) % 3];
                if (!_hasRoute(c, d)) continue;
                (uint8 rt,,) = inbox[d].routeOf(c);
                for (uint256 ai; ai < 2; ++ai) {
                    if (inbox[d].mintedIn(rt, ai) > outbox[c].burnedOut(d, ai)) return false;
                    if (inbox[d].feesMinted(rt, ai) > outbox[c].feesOut(d, ai)) return false;
                }
                if (inbox[d].stateOf(rt).leafCount > outbox[c].leafCountOf(d)) return false;
            }
        }
        return true;
    }

    /// Each p00l holds exactly its totals; outboxes and the hub hold nothing.
    function solvent() external view returns (bool) {
        for (uint256 k; k < 3; ++k) {
            uint256 c = chains[k];
            if (!_hasPool(c)) continue;
            for (uint256 ai; ai < 2; ++ai) {
                if (tk[c][ai].balanceOf(address(pool[c])) != pool[c].totals(ids[c][ai])) return false;
                if (tk[c][ai].balanceOf(address(outbox[c])) != 0) return false;
            }
        }
        return address(hub).balance == 0;
    }

    /// Claims never exceed the notes accepted on their destination (no claim without a carried root).
    function claimsBounded() external view returns (bool) {
        for (uint256 k; k < 3; ++k) {
            uint256 c = chains[k];
            for (uint256 j = 1; j < 3; ++j) {
                uint256 d = chains[(k + j) % 3];
                if (!_hasRoute(c, d)) continue;
                (uint8 rt,,) = inbox[d].routeOf(c);
                if (claimed[c][d] > inbox[d].stateOf(rt).leafCount) return false;
            }
        }
        return true;
    }
}

/// §5's invariants over random sequences of the handler's actions, on three chains in one EVM
/// (v0.1's three p00ls; `MultichainHubOnlyInvariantsTest` runs them on the hub-only topology).
contract MultichainInvariantsTest is Test {
    MultichainHandler internal h;

    function _handler() internal virtual returns (MultichainHandler) {
        return new MultichainHandler(true);
    }

    function setUp() public {
        h = _handler();
        targetContract(address(h));
        bytes4[] memory sel = new bytes4[](10);
        sel[0] = MultichainHandler.exit.selector;
        sel[1] = MultichainHandler.exitBadDenomination.selector;
        sel[2] = MultichainHandler.push.selector;
        sel[3] = MultichainHandler.deliver.selector;
        sel[4] = MultichainHandler.forward.selector;
        sel[5] = MultichainHandler.claim.selector;
        sel[6] = MultichainHandler.doubleClaim.selector;
        sel[7] = MultichainHandler.claimWithoutRoot.selector;
        sel[8] = MultichainHandler.pause.selector;
        sel[9] = MultichainHandler.warp.selector;
        targetSelector(FuzzSelector({addr: address(h), selectors: sel}));
    }

    /// I-M1: supply on the three chains + in flight = the fixed supply, per asset.
    function invariant_IM1_supply() public view {
        assertEq(h.supplyPlusInFlight(0), 1e15);
        assertEq(h.supplyPlusInFlight(1), 1e15);
    }

    /// I-M2: never more minted than burned, per route and asset; never more leaves accepted than made.
    function invariant_IM2_mintBounded() public view {
        assertTrue(h.mintBounded());
    }

    /// Solvency: each p00l's balance equals its totals; outboxes burn everything; the hub holds nothing.
    function invariant_solvent() public view {
        assertTrue(h.solvent());
    }

    /// No claim without a carried root, no claim before the delay, no second claim of a note
    /// (I-M4), no exit outside the denominations, no stale or duplicated delivery that changes or
    /// mints anything (I-M5): every such attempt that succeeded is a violation.
    function invariant_noViolations() public view {
        assertEq(h.violations(), 0);
        assertTrue(h.claimsBounded());
    }

    /// The paths the runs reached (printed with -vv).
    function afterInvariant() public view {
        console2.log("calls", h.calls());
        console2.log("exits landed", h.count("exit"));
        console2.log("pushes", h.count("push"));
        console2.log("deliveries", h.count("deliver"));
        console2.log("hub forwards", h.count("forward"));
        console2.log("claims landed", h.count("claim"));
    }
}

/// The same invariants on the pilot's default topology (the v0.1 amendment of 2026-12-08): the hub
/// chain runs the hub only, p00ls on A and B, every route A <-> B through the hub, the fixed supply
/// minted once on A. I-M1 there: supply on A + supply on B + in flight = the fixed supply.
contract MultichainHubOnlyInvariantsTest is MultichainInvariantsTest {
    function _handler() internal override returns (MultichainHandler) {
        return new MultichainHandler(false);
    }
}
