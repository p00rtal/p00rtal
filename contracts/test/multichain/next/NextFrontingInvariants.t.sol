// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, console2} from "forge-std/Test.sol";
import {P00lInboxF} from "../../../src/multichain/next/P00lInboxF.sol";
import {RootMsgF, IP00lHubF} from "../../../src/multichain/next/P00lLibF.sol";
import {NextBase} from "./NextBase.sol";

/// The handler (DESIGN-root-fronting-v0.1 §11 item 9): random exits both ways, pushes, proofs and
/// provisional relays (by the watcher key or the fronter key, one at a time: RF2-05 needs both before a
/// front), fronts by the listed fronter, forged provisional roots (a withdrawal proven against a game
/// that loses, by both keys: the two-key failure) at the latest pushed count, at a count the source
/// will pass without a push, or at a future count (RF2-01; beyond `MAX_COUNT_GAP` refused), fronted too
/// and drained of their Δ by a stranger's claim once claimable (unless revoked first, RF-01),
/// canonical deliveries in any order with duplicates and drops, honest claims, write-offs (the
/// fronter's or the watcher's kill, or a stranger's expiry after the timeout), and time. Expected refusals (a front at a count already fronted or accepted, a conflicted count, a
/// write-off too early) are caught and counted by reason, so the run's revert count is what is left.
/// Honest notes on B are tracked (RF-02): every exit A -> B adds its `v`; honest claims and B's exits
/// spend them; `settleAllAndCheck` delivers every canonical root at the end of a run and compares.
contract NextFrontingHandler is NextBase {
    uint256[] internal opItems;
    uint256[] internal provItems;
    mapping(uint256 => bool) internal finalizedItem;
    mapping(bytes32 => uint256) public count;
    mapping(bytes4 => uint256) public refused;
    bytes4[] internal reasons;
    /// Honest notes on B per asset: Σ v of A's exits after the seed, Σ honest draws (claims, B's exits);
    /// the stranger's draws under forged roots.
    uint256[2] public honestIn;
    uint256[2] public honestOut;
    uint256[2] public forgedDrawn;
    /// Forged segments (index + 1), for the watcher's end-of-run kill.
    uint256[] internal forgedSegs;

    constructor() {
        _deploy();
        _seedFronter(10);
    }

    function _refuse(bytes memory err) internal {
        bytes4 r = err.length >= 4 ? bytes4(err) : bytes4(0);
        if (refused[r] == 0) reasons.push(r);
        ++refused[r];
    }

    function _exitA(uint256 ai, uint96 v, uint96 carryFee) internal {
        _exit(A, ai, v, carryFee);
        honestIn[ai] += v;
    }

    function exitA(uint256 seed, uint96 carryFee) external {
        uint256 ai = seed % 2;
        uint96 v = ai == 0 ? [D0a, D0b, D0c][(seed >> 8) % 3] : [D1a, D1b, D1a][(seed >> 8) % 3];
        _exitA(ai, v, uint96(bound(carryFee, 0, 1e4)));
        ++count["exitA"];
    }

    /// An honest exit from B spends honest notes only (and only what the p00l holds).
    function exitB(uint256 seed) external {
        uint256 ai = seed % 2;
        uint96 v = ai == 0 ? [D0a, D0b, D0a][(seed >> 8) % 3] : D1a;
        vm.chainId(B);
        uint256 draw = uint256(v) + outbox[B].frontFeeOf(ai, v);
        if (honestIn[ai] - honestOut[ai] < draw || pool[B].totals(ids[B][ai]) < draw) {
            ++count["exitBSkipped"];
            return;
        }
        _exit(B, ai, v, 0);
        honestOut[ai] += draw;
        ++count["exitB"];
    }

    function pushA(bool otherPusher) external {
        opItems.push(_push(A, otherPusher ? RELAYER : CARRIER));
        ++count["pushA"];
    }

    /// B -> A, canonical only (no proven stage on an Arbitrum-like source).
    function carryB() external {
        _carry(B);
        ++count["carryB"];
    }

    /// One key's proof of a random push (the watcher's or the fronter's: RF2-05 needs both).
    function provisional(uint256 seed) external {
        if (opItems.length == 0) return;
        uint256 q = opItems[seed % opItems.length];
        address who = (seed >> 128) & 1 == 0 ? PROVER : FRONTER;
        _proveAs(q, address(game), who);
        uint256 r = _relayAs(q, who);
        if (_deliver(r)) provItems.push(q);
        ++count["provisional"];
    }

    function _tryFront(RootMsgF memory m) internal returns (bool) {
        vm.chainId(B);
        vm.prank(FRONTER);
        try inbox[B].front(m) {
            ++count["front"];
            return true;
        } catch (bytes memory err) {
            _refuse(err);
            return false;
        }
    }

    function front(uint256 seed) external {
        if (provItems.length == 0) return;
        _tryFront(_msgOf(provItems[seed % provItems.length]));
    }

    /// The house's flow in one step: an exit on A, the push, its proof and relay, the front.
    function exitAndFront(uint256 seed) external {
        uint256 ai = seed % 2;
        _exitA(ai, ai == 0 ? [D0a, D0b, D0c][(seed >> 8) % 3] : [D1a, D1b, D1a][(seed >> 8) % 3], 0);
        uint256 q = _push(A, CARRIER);
        opItems.push(q);
        _provisional(q);
        provItems.push(q);
        _tryFront(_msgOf(q));
    }

    /// A forged root: the latest pushed message with its root changed and, maybe, asset 0's burns
    /// inflated, at that count, at a count the source may pass without a push (+1 to +3), or at a future
    /// count (+4 to +5,000: RF2-01 refuses beyond `MAX_COUNT_GAP`); proven by both fooled keys (RF2-05)
    /// against the (mock) game, relayed, fronted. Once claimable, a stranger's claim under it draws its
    /// Δ of asset 0 (refused if it was revoked).
    function forgedFront(uint256 seed, uint96 inflate) external {
        if (opItems.length == 0) return;
        uint256 q = opItems[opItems.length - 1];
        RootMsgF memory f = _msgOf(q);
        f.root = f.root ^ (uint256(1) << (32 * (1 + seed % 6)));
        f.burnedOut[0] += uint128(bound(inflate, 0, D0c));
        uint256 mode = (seed >> 16) % 3;
        if (mode == 1) f.leafCount += uint64(1 + (seed >> 24) % 3);
        else if (mode == 2) f.leafCount += uint64(4 + (seed >> 24) % 4997);
        if (!_forgeBoth(f, q, 1e9 + seed % 1e6)) return;
        if (!_tryFront(f)) return;
        ++count["forgedFront"];
        ++count[mode == 0 ? bytes32("forgedAtPush") : mode == 1 ? bytes32("forgedSkipped") : bytes32("forgedFuture")];
        vm.chainId(B);
        uint256 k = inbox[B].segmentCount(0) - 1;
        forgedSegs.push(k + 1);
        uint128 d = inbox[B].segment(0, k).delta[0];
        (, uint256 ri,) = pool[B].currentForeignRoot(0);
        uint256 opens = pool[B].claimableAt(0, ri);
        if (d == 0 || opens == type(uint256).max) return;
        if (vm.getBlockTimestamp() < opens) vm.warp(opens);
        if (_tryClaimUnder(B, 0, uint96(d), STRANGER, f.root, ri)) {
            forgedDrawn[0] += d;
            ++count["forgedDrawn"];
        } else {
            ++count["forgedClaimRefused"];
        }
    }

    /// The canonical message of a random push: finalized (once), forwarded, delivered; a second call
    /// on the same item is a duplicate (stale or settling).
    function canonical(uint256 seed) external {
        if (opItems.length == 0) return;
        _canonicalItem(opItems[seed % opItems.length]);
        ++count["canonical"];
    }

    function _canonicalItem(uint256 q) internal {
        if (!finalizedItem[q]) {
            _deliver(q);
            finalizedItem[q] = true;
        }
        RootMsgF memory m = _msgOf(q);
        vm.chainId(L1);
        uint256 r = queue.length;
        hub.forward(m, m.pusher, MIN_GAS, 0, 0);
        _collect();
        _deliver(r);
    }

    /// An honest claim on B: under the newest claimable root, of honest notes only.
    function claimB(uint256 seed) external {
        vm.chainId(B);
        uint256 ai = seed % 2;
        uint256 have = pool[B].totals(ids[B][ai]);
        uint256 mine = honestIn[ai] - honestOut[ai];
        if (have > mine) have = mine;
        if (have == 0) return;
        uint96 v = uint96(bound(seed >> 8, 1, have));
        (uint256 root, uint256 ri, uint256 opens) = _claimable();
        if (opens == type(uint256).max) {
            ++count["claimNoRoot"];
            return;
        }
        if (vm.getBlockTimestamp() < opens) vm.warp(opens);
        if (_tryClaimUnder(B, ai, v, USER, root, ri)) {
            honestOut[ai] += v;
            ++count["claimB"];
        } else {
            ++count["claimRefused"];
        }
    }

    function _claimable() internal view returns (uint256 root, uint256 ri, uint256 opens) {
        (root, ri,) = pool[B].currentForeignRoot(0);
        opens = pool[B].claimableAt(0, ri);
        for (uint256 back = 1; opens == type(uint256).max && back < 64; ++back) {
            ri = (ri & ~uint256(63)) | ((ri % 64 + 63) % 64);
            root = pool[B].foreignRoots(0, ri % 64);
            opens = pool[B].claimableAt(0, ri % 64);
        }
    }

    /// A write-off of a random segment: a kill by its fronter or the watcher (any time, final), or an
    /// expiry by a stranger (after the timeout).
    function writeOff(uint256 seed, uint8 who) external {
        uint256 n = inbox[B].segmentCount(0);
        if (n == 0) return;
        vm.chainId(B);
        vm.prank([FRONTER, PROVER, STRANGER][who % 3]);
        try inbox[B].writeOff(0, seed % n) {
            ++count["writeOff"];
        } catch (bytes memory err) {
            _refuse(err);
        }
    }

    function warp(uint32 secs) external {
        vm.warp(vm.getBlockTimestamp() + bound(secs, 1, 3 days));
    }

    // ------------------------------------------------------------------ end of a run

    /// RF-02's and RF2-01's invariant: every canonical root delivered (each push finalized and
    /// forwarded, then the outbox's latest state carried); 14 days later a stranger expires every open
    /// segment (one the canonical count passed fails at once: its range to the p00l); the watcher kills
    /// the forged segments still unresolved (counts the source never reached: no canonical root can
    /// resolve them, the watcher's off-chain rebuild does); failed ranges swept. The p00l on B holds at
    /// least the honest notes still unspent, per asset, however the forged roots were drained.
    function settleAllAndCheck() external {
        for (uint256 i; i < opItems.length; ++i) {
            _canonicalItem(opItems[i]);
        }
        _carry(A);
        vm.chainId(B);
        uint256 n = inbox[B].segmentCount(0);
        vm.warp(vm.getBlockTimestamp() + 15 days);
        for (uint256 k; k < n; ++k) {
            if (inbox[B].segmentStatus(0, k) != P00lInboxF.Status.Open) continue;
            vm.prank(STRANGER);
            inbox[B].writeOff(0, k);
            ++count["expiredLate"];
        }
        for (uint256 i; i < forgedSegs.length; ++i) {
            P00lInboxF.Status st = inbox[B].segmentStatus(0, forgedSegs[i] - 1);
            if (st != P00lInboxF.Status.WrittenOff) continue;
            vm.prank(PROVER);
            inbox[B].writeOff(0, forgedSegs[i] - 1);
            ++count["killedLate"];
        }
        for (uint256 k; k < n; ++k) {
            try inbox[B].sweep(0, k) {
                ++count["sweptLate"];
            } catch {}
        }
        for (uint256 ai; ai < 2; ++ai) {
            uint256 held = tk[B][ai].balanceOf(address(pool[B]));
            assertGe(held, honestIn[ai] - honestOut[ai], "the p00l holds the honest notes");
            assertGe(pool[B].totals(ids[B][ai]), honestIn[ai] - honestOut[ai], "the p00l's totals cover the honest notes");
        }
        _checkSupply(0);
        _checkSupply(1);
    }

    // ------------------------------------------------------------------ checks (views)

    function checkSupply(uint256 ai) external view {
        _checkSupply(ai);
    }

    /// Mints of value never exceed the canonical burns; the p00l received at least them; the fronter
    /// is repaid at most what it fronted; each segment's Δ is within the root cap; the fronter's loss
    /// is exactly its failed and written-off segments' Δ.
    function checkBook(uint256 ai) external view {
        P00lInboxF.RouteState memory st = inbox[B].stateOf(0);
        P00lInboxF.Book memory b = inbox[B].bookOf(0);
        uint256 canon = st.burnedOut[ai];
        assertLe(uint256(b.poolMinted[ai]) + b.fronterRepaid[ai] + b.failedMinted[ai], canon, "mints <= canonical burns");
        assertGe(uint256(b.poolMinted[ai]) + b.frontedSum[ai] + b.failedMinted[ai], canon, "the p00l got >= the canonical burns");
        assertLe(b.fronterRepaid[ai], b.frontedSum[ai], "repaid <= fronted");
        uint256 n = inbox[B].segmentCount(0);
        uint256 settled;
        uint256 lost;
        uint256 open;
        uint128 cap = ai == 0 ? ROOT_CAP0 : ROOT_CAP1;
        for (uint256 k; k < n; ++k) {
            P00lInboxF.Segment memory s = inbox[B].segment(0, k);
            assertLe(s.delta[ai], cap, "every fronted root within the root cap");
            if (s.status == P00lInboxF.Status.Settled) settled += s.delta[ai];
            else if (s.status == P00lInboxF.Status.Open) open += s.delta[ai];
            else lost += s.delta[ai];
        }
        assertEq(b.fronterRepaid[ai], settled, "repaid exactly the settled segments, once each");
        assertEq(b.failedLoss[ai], lost, "lost exactly the failed and written-off segments' delta");
        assertEq(uint256(b.frontedSum[ai]), settled + lost + open);
    }

    function statuses() external view returns (uint256 open, uint256 settled, uint256 failed, uint256 writtenOff) {
        uint256 n = inbox[B].segmentCount(0);
        for (uint256 k; k < n; ++k) {
            P00lInboxF.Status s = inbox[B].segment(0, k).status;
            if (s == P00lInboxF.Status.Open) ++open;
            else if (s == P00lInboxF.Status.Settled) ++settled;
            else if (s == P00lInboxF.Status.Failed) ++failed;
            else ++writtenOff;
        }
    }

    function refusals() external view returns (bytes4[] memory r, uint256[] memory c) {
        r = reasons;
        c = new uint256[](r.length);
        for (uint256 i; i < r.length; ++i) {
            c[i] = refused[r[i]];
        }
    }
}

contract NextFrontingInvariantsTest is Test {
    NextFrontingHandler internal h;

    function setUp() public {
        h = new NextFrontingHandler();
        targetContract(address(h));
        bytes4[] memory s = new bytes4[](15);
        s[0] = h.exitA.selector;
        s[1] = h.exitA.selector;
        s[2] = h.exitB.selector;
        s[3] = h.pushA.selector;
        s[4] = h.carryB.selector;
        s[5] = h.provisional.selector;
        s[6] = h.front.selector;
        s[7] = h.forgedFront.selector;
        s[8] = h.canonical.selector;
        s[9] = h.canonical.selector;
        s[10] = h.claimB.selector;
        s[11] = h.writeOff.selector;
        s[12] = h.warp.selector;
        s[13] = h.exitAndFront.selector;
        s[14] = h.exitAndFront.selector;
        targetSelector(FuzzSelector({addr: address(h), selectors: s}));
    }

    /// I-M1 with fronting: supply + in flight + fronted-unsettled = the fixed supply, and
    /// fronted-unsettled is within the unsettled segments.
    function invariant_supply() public view {
        h.checkSupply(0);
        h.checkSupply(1);
    }

    /// The new I-M2 and the fronter's bounded loss.
    function invariant_book() public view {
        h.checkBook(0);
        h.checkBook(1);
    }

    /// Coverage, per run (printed with -vv): actions that landed, refusals by reason, and segments by
    /// status; then RF-02's end-of-run invariant (every canonical root delivered: the p00l on B holds at
    /// least the honest notes still unspent, however forged roots were drained).
    function afterInvariant() public {
        (uint256 open, uint256 settled, uint256 failed, uint256 writtenOff) = h.statuses();
        console2.log("fronts %d, forged fronts %d, canonical %d", h.count("front"), h.count("forgedFront"), h.count("canonical"));
        console2.log("forged drawn %d, forged claims refused %d", h.count("forgedDrawn"), h.count("forgedClaimRefused"));
        console2.log("segments open %d, settled %d, failed %d", open, settled, failed);
        console2.log("written off %d", writtenOff);
        (bytes4[] memory r, uint256[] memory c) = h.refusals();
        string memory line = string.concat(
            "front=", vm.toString(h.count("front")), " forged=", vm.toString(h.count("forgedFront")),
            " drawn=", vm.toString(h.count("forgedDrawn")), " forgedRefused=", vm.toString(h.count("forgedClaimRefused")),
            " claims=", vm.toString(h.count("claimB")), " writeOff=", vm.toString(h.count("writeOff"))
        );
        line = string.concat(
            line, " atPush=", vm.toString(h.count("forgedAtPush")), " skipped=", vm.toString(h.count("forgedSkipped")),
            " future=", vm.toString(h.count("forgedFuture"))
        );
        line = string.concat(
            line, " open=", vm.toString(open), " settled=", vm.toString(settled), " failed=", vm.toString(failed),
            " writtenOff=", vm.toString(writtenOff)
        );
        for (uint256 i; i < r.length; ++i) {
            console2.log("refused", vm.toString(abi.encodePacked(r[i])), c[i]);
            line = string.concat(line, " ", vm.toString(abi.encodePacked(r[i])), "=", vm.toString(c[i]));
        }
        h.settleAllAndCheck();
        line = string.concat(
            line, " expiredLate=", vm.toString(h.count("expiredLate")), " killedLate=", vm.toString(h.count("killedLate"))
        );
        // `NEXT_INV_STATS=1`: one line a run in out/inv-stats.txt (the refusal review in the fixes record).
        if (vm.envOr("NEXT_INV_STATS", false)) vm.writeLine("./out/inv-stats.txt", line);
    }

    /// The handler's actions in a fixed order: each lands, and segments end settled and failed.
    function test_handlerSmoke() public {
        h.exitA(0, 0);
        h.exitA(1 | (1 << 8), 0);
        h.pushA(false);
        h.provisional(0);
        h.front(0); // refused: the watcher's proof only (RF2-05)
        h.provisional(1 << 128);
        h.front(0);
        h.exitA(2 << 8, 0);
        h.pushA(true);
        h.forgedFront(1, 1e6);
        h.canonical(0);
        h.canonical(1);
        h.claimB(5 << 8);
        h.exitB(0);
        h.carryB();
        h.warp(3 days);
        (uint256 open, uint256 settled, uint256 failed,) = h.statuses();
        assertEq(open, 0);
        assertEq(settled, 1, "the honest front settled");
        assertEq(failed, 1, "the forged front failed");
        assertEq(h.count("forgedDrawn"), 1, "the stranger drew the forged delta (no conflict reached it in time)");
        h.checkSupply(0);
        h.checkSupply(1);
        h.checkBook(0);
        h.checkBook(1);
        h.settleAllAndCheck();
    }
}
