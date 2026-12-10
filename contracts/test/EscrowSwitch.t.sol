// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Base} from "./Base.t.sol";
import {P00rtalEscrow} from "../src/P00rtalEscrow.sol";
import {P00rtalEscrowBase} from "../src/P00rtalEscrowBase.sol";
import {ZcashLightClient} from "../src/ZcashLightClient.sol";
import {EntrySwitch} from "../src/EntrySwitch.sol";
import {WorkRootPublisher} from "../src/WorkRootPublisher.sol";
import {IEntrySwitch} from "../src/interfaces/IEntrySwitch.sol";
import {deployEscrow} from "../script/EscrowDeploy.sol";
import {MockSwitchMint} from "./EntrySwitch.t.sol";

/// v0.11 items 8 and 9 in the escrow: the switch's CHAIN and ZCASH scopes stop entries only,
/// deadlines run late by the paused time, and a retired client anchors nothing new above
/// `lastGood` (SPEC-contracts-v0.11 §2.2).
abstract contract EscrowSwitchBase is Base {
    EntrySwitch internal sw;
    address internal safe = makeAddr("switch-safe");
    bytes internal constant DATA = hex"c0ffee";

    function setUp() public virtual override {
        vm.warp(1_800_000_000);
        super.setUp();
        sw = new EntrySwitch(safe, new WorkRootPublisher(makeAddr("publisher")), address(new MockSwitchMint()));
        P00rtalEscrowBase.Params memory p = _escParams(FEE_BPS, 7, PREMIUM_SHARE_BPS);
        p.entrySwitch = IEntrySwitch(address(sw));
        escrow = deployEscrow(p);
        _checkpoint(GENESIS + 50);
    }

    function _trigger(uint8 scope) internal {
        vm.prank(safe);
        sw.trigger(scope, 0);
    }

    function _tag(uint256 i) internal pure returns (bytes32) {
        return _ftag(keccak256(abi.encode("switch-tag", i)));
    }

    /// A fill of 1 ZEC by `lp` on a fresh offer of `user`'s.
    function _fill() internal returns (bytes32 id, uint256 f) {
        id = _open(_order(user, 2e8, 1e8));
        f = _reserve(lp, id, 1e8);
    }
}

contract EscrowSwitchTest is EscrowSwitchBase {
    function test_chain_and_zcash_stop_entries_mint_does_not() public {
        P00rtalEscrowBase.Order memory o = _order(user, 2e8, 1e8);
        bytes32 id = _open(o);
        _trigger(0); // CHAIN
        P00rtalEscrowBase.Order memory o2 = _order(user, 2e8, 1e8);
        vm.startPrank(user);
        token.approve(address(escrow), o2.amount);
        vm.expectRevert(P00rtalEscrowBase.EntriesPaused.selector);
        _x().open(o2);
        vm.stopPrank();
        uint32 h = _hPay();
        vm.prank(lp);
        vm.expectRevert(P00rtalEscrowBase.EntriesPaused.selector);
        escrow.reserve{value: FILL_BOND}(id, 1e8, h);
        vm.prank(safe);
        sw.lift(0);
        _trigger(2); // ZCASH
        vm.prank(lp);
        vm.expectRevert(P00rtalEscrowBase.EntriesPaused.selector);
        escrow.reserve{value: FILL_BOND}(id, 1e8, h);
        vm.prank(safe);
        sw.lift(2);
        _trigger(1); // MINT: not the escrow's scope
        _reserve(lp, id, 1e8);
    }

    function test_exits_run_under_the_pause() public {
        (bytes32 id, uint256 f) = _fill();
        (, uint256 f2) = _fill();
        uint64 cp = _anchorFor(f);
        _trigger(0);
        _trigger(2);
        // Claim, finalize, expire, cancel and withdraw all run.
        vm.prank(lp);
        escrow.claim(f, cp, 1, _tag(1), DATA);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        escrow.finalizeClaim(f);
        assertEq(uint8(escrow.getFill(f).status), uint8(P00rtalEscrowBase.FillStatus.Settled));
        vm.prank(user);
        escrow.cancel(id);
        vm.prank(lp);
        escrow.withdrawZzec(lp);
        vm.prank(lp);
        escrow.withdrawEth(payable(lp));
        vm.prank(user);
        escrow.withdrawZzec(user);
        // f2 expires on its extended backstop: each scope paused W0 and stopped, and the mask's clock
        // sums its scopes (2 days).
        vm.warp(escrow.getFill(f2).backstop + 2 days + 1);
        escrow.expireFill(f2);
    }

    /// E5: deadlines run late by the paused time since the reservation; a later fill does not.
    function test_deadlines_extend_by_the_paused_time() public {
        (, uint256 f) = _fill();
        uint64 back = escrow.getFill(f).backstop;
        vm.warp(vm.getBlockTimestamp() + 1 days);
        _trigger(0);
        vm.warp(vm.getBlockTimestamp() + 5 hours);
        vm.prank(safe);
        sw.lift(0);
        (, uint256 g) = _fill();
        uint64 backG = escrow.getFill(g).backstop;
        vm.warp(back + 1);
        assertFalse(escrow.claimsClosed(f), "f runs 5 hours late");
        vm.expectRevert(P00rtalEscrowBase.TooEarly.selector);
        escrow.expireFill(f);
        vm.warp(back + 5 hours + 1);
        assertTrue(escrow.claimsClosed(f));
        escrow.expireFill(f);
        vm.warp(backG + 1);
        assertTrue(escrow.claimsClosed(g), "reserved after the pause: no extension");
    }

    function test_the_fallback_opens_late_by_the_paused_time() public {
        (, uint256 f) = _fill();
        _checkpoint(escrow.getFill(f).hProof + 1);
        uint256 opens = _x2().fallbackOpensAt(f);
        _trigger(2);
        vm.warp(vm.getBlockTimestamp() + 2 hours);
        assertEq(_x2().fallbackOpensAt(f), opens + 2 hours);
    }
}

/// R2-09 in the escrow.
contract EscrowRetireTest is EscrowSwitchBase {
    function _postAs(uint32 height, bytes32 salt) internal returns (uint64 id) {
        uint256 bond = lc.postBond(height);
        vm.prank(worker);
        id = lc.postCheckpoint{value: bond}(
            height, keccak256(abi.encode("blk", height, salt)), keccak256(abi.encode("root", height, salt)), height
        );
    }

    function _proveCp(uint64 id) internal {
        _markCheckpointTrue(id);
        lc.proveCheckpoint(id, PROOF_CP);
    }

    bytes internal constant PROOF_CP = hex"01";

    function test_retired_client_stops_entries_drops_bad_anchors_and_settles_good_ones() public {
        (bytes32 id, uint256 f) = _fill();
        uint64 good = _anchorFor(f);
        // Two proven siblings above `good`; one finalizes and an LP claims on it.
        uint32 h = lc.tipHeight() + 20;
        uint64 a = _postAs(h, "A");
        uint64 b = _postAs(h, "B");
        _proveCp(a);
        _proveCp(b);
        _finalizeAfterWindow(a);
        vm.prank(lp);
        escrow.claim(f, a, 1, _tag(7), DATA);
        lc.retire(1, abi.encode(a, b), "");
        // No new entry.
        P00rtalEscrowBase.Order memory o = _order(user, 2e8, 1e8);
        vm.startPrank(user);
        token.approve(address(escrow), o.amount);
        vm.expectRevert(P00rtalEscrowBase.Retired.selector);
        _x().open(o);
        vm.stopPrank();
        uint32 hp = _hPay();
        vm.prank(lp);
        vm.expectRevert(P00rtalEscrowBase.Retired.selector);
        escrow.reserve{value: FILL_BOND}(id, 1e8, hp);
        // The claim on `a` is dropped at finalize; the fill keeps its bonds.
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        escrow.finalizeClaim(f);
        assertEq(uint8(escrow.getFill(f).claimStatus), uint8(P00rtalEscrowBase.ClaimStatus.None));
        assertEq(uint8(escrow.getFill(f).status), uint8(P00rtalEscrowBase.FillStatus.Reserved));
        // A new claim above lastGood is refused; on `good` it settles (same tag: not consumed).
        vm.prank(lp);
        vm.expectRevert(P00rtalEscrowBase.Retired.selector);
        escrow.claim(f, a, 1, _tag(7), DATA);
        vm.prank(lp);
        escrow.claim(f, good, 1, _tag(7), DATA);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        escrow.finalizeClaim(f);
        assertEq(uint8(escrow.getFill(f).status), uint8(P00rtalEscrowBase.FillStatus.Settled));
    }
}

/// E4 (exits never depend on the switch) and X8 (entries stop): every exit runs twice from the
/// same state, once with `isOpen` answering false for every mask, and must give the same result
/// and the same state; every entry tried under the mocked pause must revert.
contract EscrowSwitchHandler is Test {
    EscrowSwitchE4 internal s;

    string[] public names;
    mapping(bytes32 => uint256) public calls;
    mapping(bytes32 => uint256) public noops;

    constructor(EscrowSwitchE4 s_) {
        s = s_;
        string[8] memory n = ["open", "reserve", "claim", "finalize", "expire", "cancel", "withdraw", "warp"];
        for (uint256 i; i < n.length; ++i) {
            names.push(n[i]);
        }
    }

    function nameCount() external view returns (uint256) {
        return names.length;
    }

    function _call(string memory n) internal {
        calls[keccak256(bytes(n))]++;
    }

    function _noop(string memory n) internal {
        noops[keccak256(bytes(n))]++;
    }

    function open(uint256 amount) external {
        _call("open");
        if (!s.hOpen(bound(amount, 1e8, 5e8))) _noop("open");
    }

    function reserve(uint256 pick, uint256 amount) external {
        _call("reserve");
        if (!s.hReserve(pick, amount)) _noop("reserve");
    }

    function claim(uint256 pick) external {
        _call("claim");
        if (!s.hClaim(pick)) _noop("claim");
    }

    function finalize(uint256 pick) external {
        _call("finalize");
        if (!s.hFinalize(pick)) _noop("finalize");
    }

    function expire(uint256 pick) external {
        _call("expire");
        if (!s.hExpire(pick)) _noop("expire");
    }

    function cancel(uint256 pick) external {
        _call("cancel");
        if (!s.hCancel(pick)) _noop("cancel");
    }

    function withdraw(uint256 who) external {
        _call("withdraw");
        s.hWithdraw(who);
    }

    function warp(uint256 dt) external {
        _call("warp");
        s.hWarp(bound(dt, 1 minutes, 2 days));
    }
}

contract EscrowSwitchE4 is EscrowSwitchBase {
    EscrowSwitchHandler internal h;
    bytes32[] internal orders;
    uint256[] internal fills;
    uint256 public diffs; // E4 violations
    uint256 public entryLeaks; // X8 violations
    uint256 public effBelowStored; // E5 violations
    uint256 internal tagN;

    function setUp() public override {
        super.setUp();
        h = new EscrowSwitchHandler(this);
        targetContract(address(h));
        deal(address(token), user, 1e15);
        deal(address(token), lp, 1e15);
        vm.deal(lp, 1e6 ether);
    }

    // ------------------------------------------------------------------ the differential

    function _stateHash(uint256 f) internal view returns (bytes32) {
        P00rtalEscrowBase.Fill memory fl = escrow.getFill(f);
        return keccak256(
            abi.encode(
                token.balanceOf(address(escrow)),
                token.balanceOf(user),
                token.balanceOf(lp),
                address(lp).balance,
                escrow.zzecCredit(user),
                escrow.zzecCredit(lp),
                escrow.ethCredit(lp),
                escrow.totalLocked(),
                escrow.totalFillBonds(),
                fl.status,
                fl.claimStatus
            )
        );
    }

    /// Runs `data` as `who` twice from the same state (first with every scope mocked paused),
    /// counts any difference, and keeps the unpaused run's state.
    function _twice(address who, bytes memory data, uint256 f) internal returns (bool ok) {
        uint256 snap = vm.snapshotState();
        vm.mockCall(address(sw), abi.encodeWithSelector(IEntrySwitch.isOpen.selector), abi.encode(false));
        vm.prank(who);
        (bool ok1, bytes memory r1) = address(escrow).call(data);
        bytes32 s1 = _stateHash(f);
        vm.clearMockedCalls();
        vm.revertToStateAndDelete(snap);
        vm.prank(who);
        bytes memory r2;
        (ok, r2) = address(escrow).call(data);
        if (ok != ok1 || keccak256(r1) != keccak256(r2) || s1 != _stateHash(f)) ++diffs;
    }

    /// An entry under the mocked pause must revert (X8); then it runs unpaused.
    function _entry(address who, bytes memory data, uint256 value) internal returns (bool ok, bytes memory r) {
        vm.mockCall(address(sw), abi.encodeWithSelector(IEntrySwitch.isOpen.selector), abi.encode(false));
        vm.prank(who);
        (bool leaked,) = address(escrow).call{value: value}(data);
        vm.clearMockedCalls();
        if (leaked) {
            ++entryLeaks;
            return (false, "");
        }
        vm.prank(who);
        (ok, r) = address(escrow).call{value: value}(data);
    }

    // ------------------------------------------------------------------ actions

    /// The Safe lifts whatever is paused (before an entry the sequence wants to make).
    function _liftAll() internal {
        for (uint8 sc; sc < 3; sc += 2) {
            if (vm.getBlockTimestamp() < sw.scopeState(sc).pausedUntil) {
                vm.prank(safe);
                sw.lift(sc);
            }
        }
    }

    function _openNow(uint256 amount) internal returns (bool) {
        P00rtalEscrowBase.Order memory o = _order(user, amount, 1e8);
        vm.prank(user);
        token.approve(address(escrow), amount);
        (bool ok, bytes memory r) = _entry(user, abi.encodeCall(_x().open, (o)), 0);
        if (ok) orders.push(abi.decode(r, (bytes32)));
        return ok;
    }

    function hOpen(uint256 amount) external returns (bool) {
        _liftAll();
        return _openNow(amount);
    }

    /// An order with room for a 1 ZEC fill (a new one if none has).
    function _roomy(uint256 pick) internal returns (bool found, bytes32 id) {
        for (uint256 k; k < orders.length; ++k) {
            id = orders[(pick % orders.length + k) % orders.length];
            P00rtalEscrowBase.OrderState memory o = escrow.getOrder(id);
            if (!o.cancelled && o.expiry > vm.getBlockTimestamp() && o.available >= 1e8 && o.nextLeaf < 255) {
                return (true, id);
            }
        }
        if (!_openNow(3e8)) return (false, 0);
        return (true, orders[orders.length - 1]);
    }

    function _reserveNow(uint256 pick, uint256 amount) internal returns (bool ok, uint256 f) {
        _liftAll();
        (bool found, bytes32 id) = _roomy(pick);
        if (!found) return (false, 0);
        amount = bound(amount, 1e8, escrow.getOrder(id).available);
        vm.prank(lp);
        token.approve(address(escrow), type(uint256).max);
        bytes memory r;
        (ok, r) = _entry(lp, abi.encodeCall(escrow.reserve, (id, amount, _hPay())), FILL_BOND);
        if (ok) {
            f = abi.decode(r, (uint256));
            fills.push(f);
        }
    }

    function hReserve(uint256 pick, uint256 amount) external returns (bool ok) {
        (ok,) = _reserveNow(pick, amount);
    }

    /// The first fill from `pick` with `claim` as its claim status, reserved and (for a new claim)
    /// still open to claims.
    function _fillWith(uint256 pick, P00rtalEscrowBase.ClaimStatus claim, bool open_) internal view returns (bool, uint256) {
        for (uint256 k; k < fills.length; ++k) {
            uint256 f = fills[(pick % fills.length + k) % fills.length];
            P00rtalEscrowBase.Fill memory fl = escrow.getFill(f);
            if (fl.status != P00rtalEscrowBase.FillStatus.Reserved || fl.claimStatus != claim) continue;
            if (open_ && escrow.claimsClosed(f)) continue;
            return (true, f);
        }
        return (false, 0);
    }

    function _claimNow(uint256 pick) internal returns (bool ok, uint256 f) {
        bool found;
        (found, f) = _fillWith(pick, P00rtalEscrowBase.ClaimStatus.None, true);
        if (!found) (found, f) = _reserveNow(pick, 1e8);
        if (!found) return (false, 0);
        P00rtalEscrowBase.Fill memory fl = escrow.getFill(f);
        uint64 cp = lc.tipHeight() >= fl.hPay + CONF ? lc.tipId() : _anchorFor(f);
        _check(f);
        ok = _twice(lp, abi.encodeCall(escrow.claim, (f, cp, 1, _tag(++tagN), DATA)), f);
    }

    function hClaim(uint256 pick) external returns (bool ok) {
        (ok,) = _claimNow(pick);
    }

    function hFinalize(uint256 pick) external returns (bool) {
        (bool found, uint256 f) = _fillWith(pick, P00rtalEscrowBase.ClaimStatus.Pending, false);
        if (!found) (found, f) = _claimNow(pick);
        if (!found) return false;
        uint256 at = escrow.getFill(f).postedAt + WINDOW;
        if (vm.getBlockTimestamp() < at) vm.warp(at);
        _check(f);
        return _twice(address(this), abi.encodeCall(escrow.finalizeClaim, (f)), f);
    }

    /// Expire an unclaimed fill: time runs (paused or not) until its claims close.
    function hExpire(uint256 pick) external returns (bool) {
        (bool found, uint256 f) = _fillWith(pick, P00rtalEscrowBase.ClaimStatus.None, false);
        if (!found) (found, f) = _reserveNow(pick, 1e8);
        if (!found) return false;
        uint256 back = escrow.getFill(f).backstop;
        if (vm.getBlockTimestamp() <= back) vm.warp(back + 1);
        for (uint256 i; i < 40 && !escrow.claimsClosed(f); ++i) {
            _check(f);
            vm.warp(vm.getBlockTimestamp() + 1 days);
        }
        _check(f);
        return _twice(address(this), abi.encodeCall(escrow.expireFill, (f)), f);
    }

    function hCancel(uint256 pick) external returns (bool) {
        (bool found, bytes32 id) = _roomy(pick);
        if (!found) return false;
        return _twice(user, abi.encodeCall(escrow.cancel, (id)), fills.length == 0 ? 0 : fills[0]);
    }

    function hWithdraw(uint256 who) external {
        address a = who % 2 == 0 ? user : lp;
        _twice(a, abi.encodeCall(escrow.withdrawZzec, (a)), fills.length == 0 ? 0 : fills[0]);
        _twice(a, abi.encodeCall(escrow.withdrawEth, (payable(a))), fills.length == 0 ? 0 : fills[0]);
    }

    /// Now and then the Safe triggers a scope for real, then time passes (so the clock moves).
    function hWarp(uint256 dt) external {
        uint8 sc = dt % 2 == 0 ? 0 : 2;
        EntrySwitch.ScopeState memory st = sw.scopeState(sc);
        (uint256 left,) = sw.budget(sc); // T4: whatever is left of the scope's 24 h budget
        if (dt % 3 == 0 && vm.getBlockTimestamp() >= st.pausedUntil && left > 0) _trigger(sc);
        vm.warp(vm.getBlockTimestamp() + dt);
        vm.roll(block.number + 1);
        for (uint256 i; i < fills.length; ++i) {
            _check(fills[i]);
        }
    }

    /// E5: the effective backstop is never before the stored one.
    function _check(uint256 f) internal {
        P00rtalEscrowBase.Fill memory fl = escrow.getFill(f);
        if (fl.status != P00rtalEscrowBase.FillStatus.Reserved) return;
        if (vm.getBlockTimestamp() <= fl.backstop && escrow.claimsClosed(f)) {
            // closed before the stored backstop is allowed only by the hProof grace rule
            (bool found,, uint64 at) = lc.firstFinalAbove(fl.hProof);
            if (!found || vm.getBlockTimestamp() <= uint256(at) + GRACE) ++effBelowStored;
        }
    }

    function invariant_E4_exits_never_depend_on_the_switch() public view {
        assertEq(diffs, 0, "E4");
    }

    function invariant_X8_entries_stop() public view {
        assertEq(entryLeaks, 0, "X8");
    }

    function invariant_E5_effective_deadlines_at_least_stored() public view {
        assertEq(effBelowStored, 0, "E5");
    }

    function afterInvariant() external {
        if (!vm.envOr("P00R_INV_STATS", false)) return;
        uint256 n = h.nameCount();
        for (uint256 i; i < n; ++i) {
            string memory act = h.names(i);
            bytes32 key = keccak256(bytes(act));
            vm.writeLine(
                "out/inv-stats.txt",
                string.concat("EscrowSwitchE4 ", act, " ", vm.toString(h.calls(key)), " ", vm.toString(h.noops(key)))
            );
        }
    }
}
