// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Base} from "./Base.t.sol";
import {TestZZEC} from "../src/TestZZEC.sol";
import {ZcashLightClient} from "../src/ZcashLightClient.sol";
import {MockZcashProofVerifier} from "./mocks/MockZcashProofVerifier.sol";
import {P00rtalEscrow} from "../src/P00rtalEscrow.sol";
import {P00rtalEscrowBase} from "../src/P00rtalEscrowBase.sol";
import {P00rtalEscrowExt} from "../src/P00rtalEscrowExt.sol";
import {P00rtalEscrowExt2} from "../src/P00rtalEscrowExt2.sol";
import {IntentDigests} from "./IntentDigests.sol";

/// v0.11 build step 5's handler (E3, E6-E8, item 87), built for `fail_on_revert`: every action
/// checks its preconditions and skips (counted) instead of reverting. Premium schedules in both
/// directions, orders with and without an agent, sponsored and gasless reservations with an
/// integrator, the agent's mark, the receiver release (by the beneficiary, or by the sponsor with
/// its signature), true Lane P settlements, cancels and withdrawals.
contract S5Handler is Test {
    uint256 internal constant PALLAS_P = 0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001;
    bytes internal constant DATA = hex"c0ffee";

    TestZZEC internal token;
    ZcashLightClient internal lc;
    P00rtalEscrow internal escrow;
    MockZcashProofVerifier internal verifier;

    address[4] public actors;
    uint256[4] internal keys;
    address public agent = makeAddr("s5-agent");
    address public relayer = makeAddr("s5-relayer");
    address public integ = makeAddr("s5-integrator");

    bytes32[] public orders;
    uint256[] public fills;
    mapping(uint256 => uint256) internal grossOf; // the zZEC a fill took from its offer
    mapping(uint256 => uint256) internal integOf; // a reserve intent's signed integrator fee
    mapping(uint256 => uint256) internal feeOf; // a reserve intent's executor fee
    uint256 internal n;
    uint64 internal lastCp;
    uint32 internal lastCpHeight;

    // Ghosts: each must stay 0.
    uint256 public bpsOutside; // E6: a fill's bps outside its schedule's ends
    uint256 public integMismatch; // E7: an integrator credit other than fee - ceil(15%)
    uint256 public releaseMismatch; // E8: a release that didn't return both bonds and the gross
    uint256 public markedReleased; // E8: a release of a fill the agent marked `leafSent`
    uint256 public markedTried;
    uint256 public feeMismatch; // item 87: a settlement that took other than the signed fees
    uint256 public released;
    uint256 public fresh; // fills the release and the mark had to make
    uint256 public settled;

    mapping(bytes32 => uint256) public calls;
    mapping(bytes32 => uint256) public skips;
    string[] public names;

    constructor(TestZZEC t, ZcashLightClient l, P00rtalEscrow e, MockZcashProofVerifier v) {
        token = t;
        lc = l;
        escrow = e;
        verifier = v;
        for (uint256 i; i < 4; ++i) {
            (address a, uint256 k) = makeAddrAndKey(string(abi.encode("s5-actor", i)));
            actors[i] = a;
            keys[i] = k;
            _fund(a);
        }
        _fund(relayer);
        vm.deal(address(this), 1_000 ether); // checkpoint bonds
        string[11] memory nm = [
            "open",
            "openIntent",
            "reserveFor",
            "reserveIntent",
            "markLeafSent",
            "releaseUnserved",
            "settle",
            "cancel",
            "withdraw",
            "warp",
            "checkpoint"
        ];
        for (uint256 i; i < nm.length; ++i) {
            names.push(nm[i]);
        }
    }

    function _fund(address a) internal {
        vm.deal(a, 1_000 ether);
        deal(address(token), a, 1_000_000e8);
        vm.prank(a);
        token.approve(address(escrow), type(uint256).max);
    }

    function nameCount() external view returns (uint256) {
        return names.length;
    }

    function _hit(string memory name, bool skip) internal {
        calls[keccak256(bytes(name))]++;
        if (skip) skips[keccak256(bytes(name))]++;
    }

    function _x() internal view returns (P00rtalEscrowExt) {
        return P00rtalEscrowExt(address(escrow));
    }

    function _x2() internal view returns (P00rtalEscrowExt2) {
        return P00rtalEscrowExt2(address(escrow));
    }

    function _sig(uint256 key, bytes32 d) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, d);
        return abi.encodePacked(r, s, v);
    }

    function _ceil15(uint256 x) internal pure returns (uint256) {
        return (x * 1_500 + 9_999) / 10_000;
    }

    // ------------------------------------------------------------------ orders

    function _order(uint256 a, uint256 amount, bool dir0, bool withAgent)
        internal
        returns (P00rtalEscrowBase.Order memory)
    {
        ++n;
        return P00rtalEscrowBase.Order({
            direction: dir0 ? 0 : 1,
            locker: actors[a % 4],
            taker: address(0),
            amount: amount,
            minFill: (amount + 255) / 256,
            recvRoot: keccak256(abi.encode("s5-recv", n)),
            expiry: uint64(vm.getBlockTimestamp() + 3 days),
            nonce: n,
            agent: withAgent ? agent : address(0)
        });
    }

    function _schedule(uint16 s, uint16 e, uint32 d) internal view returns (P00rtalEscrowBase.PremiumSchedule memory) {
        uint16 cap = escrow.maxPremiumBps();
        s = uint16(bound(s, 0, cap));
        e = uint16(bound(e, 0, cap));
        d = uint32(bound(d, 0, 2 days));
        if (d == 0) e = s;
        return P00rtalEscrowBase.PremiumSchedule(s, e, d);
    }

    function open(uint256 a, uint256 amount, uint16 s, uint16 e, uint32 d, bool dir0, bool withAgent) external {
        P00rtalEscrowBase.Order memory o = _order(a, bound(amount, 1e8, 20e8), dir0, withAgent);
        P00rtalEscrowBase.PremiumSchedule memory p = _schedule(s, e, d); // before the prank: it reads
        vm.prank(o.locker);
        orders.push(_x().openWithPremium(o, p));
        _hit("open", false);
    }

    /// A gasless open naming the integrator: it is paid at once, 15% (rounded up) to the protocol.
    function openIntent(uint256 a, uint256 amount, uint16 s, uint16 e, uint32 d, uint16 bps, uint256 fee) external {
        P00rtalEscrowBase.Order memory o = _order(a, bound(amount, 1e8, 20e8), true, false);
        P00rtalEscrowBase.PremiumSchedule memory p = _schedule(s, e, d);
        bps = uint16(bound(bps, 0, 50));
        fee = bound(fee, 0, 1e6);
        P00rtalEscrowBase.Intent memory i = _intent(fee, bps);
        bytes memory sig = _sig(keys[a % 4], IntentDigests.open(escrow, o, p, i));
        uint256 c0 = escrow.zzecCredit(integ);
        vm.prank(relayer);
        orders.push(_x().openWithSig(o, p, i, fee, sig));
        uint256 cut = (o.amount * bps) / 10_000;
        if (escrow.zzecCredit(integ) - c0 != cut - _ceil15(cut)) integMismatch++;
        _hit("openIntent", false);
    }

    function _intent(uint256 maxFee, uint16 bps) internal returns (P00rtalEscrowBase.Intent memory) {
        return P00rtalEscrowBase.Intent({
            maxFee: maxFee,
            executor: address(0),
            nonce: ++n,
            deadline: vm.getBlockTimestamp() + 1 hours,
            openAfter: 0,
            integrator: integ,
            integratorBps: bps,
            ethZatRung: 0
        });
    }

    /// An open order with room for a fill, from `oi` on; the fill's bounds.
    function _live(uint256 oi) internal view returns (bool ok, bytes32 id, uint256 lo, uint256 hi) {
        uint256 len = orders.length;
        for (uint256 k; k < len; ++k) {
            id = orders[(oi % len + k) % len];
            P00rtalEscrowBase.OrderState memory st = escrow.getOrder(id);
            if (st.cancelled || vm.getBlockTimestamp() > st.expiry || st.nextLeaf >= 256) continue;
            lo = st.minFill;
            hi = _x2().reservable(id);
            uint256 cap = escrow.fillCap();
            if (hi > cap) hi = cap;
            if (hi >= lo) return (true, id, lo, hi);
        }
        return (false, bytes32(0), 0, 0);
    }

    function _hPay() internal view returns (uint32) {
        return lc.tipHeight() + escrow.minPayLead();
    }

    /// Records the fill and checks E6: its bps lies between its schedule's ends.
    function _track(uint256 f, bytes32 id, uint256 avail0) internal {
        fills.push(f);
        grossOf[f] = avail0 - escrow.getOrder(id).available;
        P00rtalEscrowBase.PremiumTerms memory t = _x2().premiumSchedule(id);
        uint16 b = _x2().premiumAt(id, vm.getBlockTimestamp());
        (uint16 lo, uint16 hi) = t.startBps < t.endBps ? (t.startBps, t.endBps) : (t.endBps, t.startBps);
        if (b < lo || b > hi || hi > escrow.maxPremiumBps()) bpsOutside++;
    }

    function reserveFor(uint256 oi, uint256 amount, uint256 sp, uint256 ben) external {
        (bool ok, bytes32 id, uint256 lo, uint256 hi) = _live(oi);
        if (!ok) return _hit("reserveFor", true);
        amount = bound(amount, lo, hi);
        uint256 avail0 = escrow.getOrder(id).available;
        uint32 h = _hPay();
        uint256 bond = escrow.fillBond();
        vm.prank(actors[sp % 4]);
        uint256 f = escrow.reserveFor{value: bond}(id, amount, actors[ben % 4], h);
        _track(f, id, avail0);
        _hit("reserveFor", false);
    }

    /// A gasless reservation: the beneficiary signs the schedule's current bps as its bound, an
    /// integrator fee and maxFee; the relayer posts the bonds and asks a fee up to maxFee.
    function reserveIntent(uint256 oi, uint256 amount, uint256 ben, uint16 bps, uint256 maxFee, uint256 fee)
        external
    {
        (bool ok, bytes32 id, uint256 lo, uint256 hi) = _live(oi);
        if (!ok) return _hit("reserveIntent", true);
        amount = bound(amount, lo, hi);
        bps = uint16(bound(bps, 0, 50));
        maxFee = bound(maxFee, 0, amount / 100); // with the integrator's 0.5%, under any payout
        fee = bound(fee, 0, maxFee);
        (uint16 now_,) = _x2().orderPremium(id);
        P00rtalEscrowBase.ReserveIntent memory r = P00rtalEscrowBase.ReserveIntent({
            orderId: id, amount: amount, beneficiary: actors[ben % 4], premiumBps: now_
        });
        P00rtalEscrowBase.Intent memory i = _intent(maxFee, bps);
        bytes memory sig = _sig(keys[ben % 4], IntentDigests.reserve(escrow, r, i));
        uint256 avail0 = escrow.getOrder(id).available;
        uint32 h = _hPay();
        uint256 bond = escrow.fillBond();
        vm.prank(relayer);
        uint256 f = _x().reserveWithSig{value: bond}(r, h, i, fee, sig);
        _track(f, id, avail0);
        integOf[f] = (amount * bps) / 10_000;
        feeOf[f] = fee;
        _hit("reserveIntent", false);
    }

    // ------------------------------------------------------------------ the receiver release

    function _reservedAt(P00rtalEscrowBase.Fill memory fl) internal view returns (uint256) {
        return fl.backstop - escrow.fillBackstopDelay();
    }

    /// A reserved fill, unclaimed and unmarked, of an order with an agent, from `fi` on; with
    /// `inWait`, one still inside its leaf wait (the agent's mark is refused after it).
    function _unserved(uint256 fi, bool inWait) internal view returns (bool, uint256) {
        uint256 len = fills.length;
        uint256 w = _x2().leafWait();
        for (uint256 k; k < len; ++k) {
            uint256 f = fills[(fi % len + k) % len];
            P00rtalEscrowBase.Fill memory fl = escrow.getFill(f);
            if (
                fl.status == P00rtalEscrowBase.FillStatus.Reserved && fl.claimStatus == P00rtalEscrowBase.ClaimStatus.None
                    && !fl.leafSent && escrow.getOrder(fl.orderId).agent != address(0)
                    && (!inWait || vm.getBlockTimestamp() <= _reservedAt(fl) + w)
            ) return (true, f);
        }
        return (false, 0);
    }

    /// A fresh sponsored fill of a fresh agent order, for when the run has none to act on (the
    /// warps and checkpoints soon take every fill past its few-second leaf wait).
    function _freshFill(uint256 a) internal returns (uint256 f) {
        a %= 4;
        P00rtalEscrowBase.Order memory o = _order(a, 2e8, a < 2, true);
        vm.prank(o.locker);
        bytes32 id = _x().openWithPremium(o, P00rtalEscrowBase.PremiumSchedule(0, 0, 0));
        orders.push(id);
        uint256 amount = _x2().reservable(id);
        uint256 cap = escrow.fillCap();
        if (amount > cap) amount = cap;
        uint256 avail0 = escrow.getOrder(id).available;
        uint32 h = _hPay();
        uint256 bond = escrow.fillBond();
        vm.prank(actors[(a + 1) % 4]);
        f = escrow.reserveFor{value: bond}(id, amount, actors[(a + 2) % 4], h);
        _track(f, id, avail0);
        fresh++;
    }

    function markLeafSent(uint256 fi) external {
        (bool ok, uint256 f) = _unserved(fi, true);
        if (!ok) f = _freshFill(fi);
        vm.prank(agent);
        _x2().markLeafSent(f);
        _hit("markLeafSent", false);
    }

    /// E8: the filler gets both bonds back and the offer (or a closed order's locker) the gross.
    function releaseUnserved(uint256 fi, bool bySponsor) external {
        _tryMarked(fi);
        (bool ok, uint256 f) = _unserved(fi, false);
        if (!ok) f = _freshFill(fi);
        P00rtalEscrowBase.Fill memory fl = escrow.getFill(f);
        uint256 opens = _reservedAt(fl) + _x2().leafWait() + 1;
        if (vm.getBlockTimestamp() < opens) vm.warp(opens);
        P00rtalEscrowBase.OrderState memory st = escrow.getOrder(fl.orderId);
        bool closed = st.cancelled || vm.getBlockTimestamp() > st.expiry;
        uint256 e0 = escrow.ethCredit(fl.filler);
        uint256 z0 = escrow.zzecCredit(fl.filler);
        uint256 l0 = escrow.zzecCredit(st.locker);
        if (bySponsor && fl.filler != fl.beneficiary && _keyOf(fl.beneficiary) != 0) {
            uint256 nonce = 1e15 + (++n);
            uint256 dl = vm.getBlockTimestamp() + 1 hours;
            bytes memory sig = _sig(_keyOf(fl.beneficiary), IntentDigests.releaseUnserved(escrow, f, nonce, dl));
            vm.prank(fl.filler);
            _x2().releaseUnserved(f, nonce, dl, sig);
        } else {
            vm.prank(fl.beneficiary);
            _x2().releaseUnserved(f, 0, 0, "");
        }
        uint256 zb = escrow.fillZzecBond(fl.amount);
        uint256 g = grossOf[f];
        bool same = closed && st.locker == fl.filler;
        if (escrow.ethCredit(fl.filler) - e0 != escrow.fillBond()) releaseMismatch++;
        if (escrow.zzecCredit(fl.filler) - z0 != zb + (same ? g : 0)) releaseMismatch++;
        if (closed && !same && escrow.zzecCredit(st.locker) - l0 != g) releaseMismatch++;
        if (!closed && escrow.getOrder(fl.orderId).available - st.available != g) releaseMismatch++;
        released++;
        _hit("releaseUnserved", false);
    }

    /// E8's second half: a marked fill, past its leaf wait, can't be released by its beneficiary.
    function _tryMarked(uint256 fi) internal {
        uint256 len = fills.length;
        for (uint256 k; k < len; ++k) {
            uint256 f = fills[(fi % len + k) % len];
            P00rtalEscrowBase.Fill memory fl = escrow.getFill(f);
            if (
                fl.status != P00rtalEscrowBase.FillStatus.Reserved || fl.claimStatus != P00rtalEscrowBase.ClaimStatus.None
                    || !fl.leafSent || vm.getBlockTimestamp() <= _reservedAt(fl) + _x2().leafWait()
            ) continue;
            markedTried++;
            vm.prank(fl.beneficiary);
            try _x2().releaseUnserved(f, 0, 0, "") {
                markedReleased++;
            } catch {}
            return;
        }
    }

    function _keyOf(address a) internal view returns (uint256) {
        for (uint256 i; i < 4; ++i) {
            if (actors[i] == a) return keys[i];
        }
        return 0;
    }

    // ------------------------------------------------------------------ settlement

    function _post(uint32 h) internal {
        uint256 bond = lc.postBond(h);
        lastCp = lc.postCheckpoint{value: bond}(h, keccak256(abi.encode("s5-b", h)), keccak256(abi.encode("s5-r", h)), h);
        lastCpHeight = h;
        vm.warp(vm.getBlockTimestamp() + lc.challengeWindow());
        lc.finalizeCheckpoint(lastCp);
    }

    /// A finalized checkpoint above the tip (claims of fills it passes close after the grace).
    function checkpoint(uint256 blocks) external {
        uint32 h = lc.tipHeight() + uint32(bound(blocks, 1, 60));
        if (h >= 2_000_000) return _hit("checkpoint", true);
        _post(h);
        _hit("checkpoint", false);
    }

    /// A true Lane P claim by the fill's claimant, settled after the window. Item 86: the
    /// beneficiary's payout is net of exactly the signed fees, the integrator's credit is
    /// fee - ceil(15%), and the executor's is its bond plus fee - share.
    function settle(uint256 fi) external {
        uint256 len = fills.length;
        uint256 f;
        bool ok;
        for (uint256 k; k < len && !ok; ++k) {
            f = fills[(fi % len + k) % len];
            P00rtalEscrowBase.Fill memory g = escrow.getFill(f);
            ok = g.status == P00rtalEscrowBase.FillStatus.Reserved && g.claimStatus == P00rtalEscrowBase.ClaimStatus.None
                && !escrow.claimsClosed(f);
        }
        if (!ok) return _hit("settle", true);
        P00rtalEscrowBase.Fill memory fl = escrow.getFill(f);
        uint32 need = fl.hPay + escrow.confirmations();
        if (lastCpHeight < need) {
            if (need <= lc.tipHeight() || need >= 2_000_000) return _hit("settle", true);
            _post(need);
            if (escrow.claimsClosed(f)) return _hit("settle", true);
        }
        bytes32 tag = bytes32(uint256(keccak256(abi.encode("s5-tag", f))) % PALLAS_P);
        verifier.setTrue(verifier.paymentKey(escrow.paymentStatement(f, lastCp, 1, tag, keccak256(DATA))), true);
        vm.prank(escrow.claimant(f));
        escrow.claim(f, lastCp, 1, tag, DATA);
        (uint256 toHolder,,,,, uint256 toExec,) = escrow.settlementAmounts(f);
        uint256 i0 = escrow.zzecCredit(integ);
        uint256 r0 = escrow.zzecCredit(relayer);
        vm.warp(vm.getBlockTimestamp() + escrow.challengeWindow());
        escrow.finalizeClaim(f);
        settled++;
        uint256 cut = integOf[f];
        if (escrow.zzecCredit(integ) - i0 != cut - _ceil15(cut)) integMismatch++;
        if (fl.filler == relayer) {
            uint256 fee = feeOf[f];
            if (toExec != fee - (fee * escrow.premiumShareBps()) / 10_000) feeMismatch++;
            if (escrow.zzecCredit(relayer) - r0 != escrow.fillZzecBond(fl.amount) + toExec) feeMismatch++;
            (uint256 bare,,,,) = _payoutBefore(f);
            if (toHolder + fee + cut != bare) feeMismatch++;
        }
        _hit("settle", false);
    }

    /// The fill's payout before intent fees: the settlement amounts with them added back are what a
    /// plain fill of the same terms pays (a direct check against the schedule and the protocol fee).
    function _payoutBefore(uint256 f) internal view returns (uint256, uint256, uint256, uint256, uint256) {
        P00rtalEscrowBase.Fill memory fl = escrow.getFill(f);
        (, bool lockerPays) = _x2().orderPremium(fl.orderId);
        uint16 b = _x2().premiumAt(fl.orderId, _reservedAt(fl));
        uint256 protocolFee = (fl.amount * escrow.protocolFeeBps()) / 10_000;
        uint256 premium = (fl.amount * b) / 10_000;
        uint256 capA = escrow.rewardPremiumCapBps();
        uint256 shared = b > capA ? (fl.amount * capA) / 10_000 : premium;
        uint256 share = (shared * escrow.premiumShareBps()) / 10_000;
        uint256 toHolder = lockerPays ? fl.amount - protocolFee + premium - share : fl.amount - protocolFee - premium;
        return (toHolder, protocolFee, premium, share, b);
    }

    // ------------------------------------------------------------------ the rest

    function cancel(uint256 oi) external {
        uint256 len = orders.length;
        for (uint256 k; k < len; ++k) {
            bytes32 id = orders[(oi % len + k) % len];
            P00rtalEscrowBase.OrderState memory st = escrow.getOrder(id);
            if (!st.cancelled) {
                vm.prank(st.locker);
                escrow.cancel(id);
                return _hit("cancel", false);
            }
        }
        _hit("cancel", true);
    }

    /// The first of the actors, the relayer and the integrator, from `a` on, with a credit.
    function withdraw(uint256 a) external {
        address[6] memory who = [actors[0], actors[1], actors[2], actors[3], relayer, integ];
        for (uint256 k; k < 6; ++k) {
            address w = who[(a % 6 + k) % 6];
            bool z = escrow.zzecCredit(w) != 0;
            bool eth = escrow.ethCredit(w) != 0;
            if (!z && !eth) continue;
            vm.startPrank(w);
            if (z) escrow.withdrawZzec(w);
            if (eth) escrow.withdrawEth(payable(w));
            vm.stopPrank();
            return _hit("withdraw", false);
        }
        _hit("withdraw", true);
    }

    function warp(uint256 s) external {
        vm.warp(vm.getBlockTimestamp() + bound(s, 1, 6 hours));
        vm.roll(block.number + 1);
        _hit("warp", false);
    }
}

contract S5Invariants is Base {
    S5Handler internal h;

    function setUp() public override {
        late = LATE;
        capA = 500; // v0.10: premiums up to Cap B = 25% are negotiable, Cap A = 5% is shared
        capB = 2_500;
        super.setUp();
        h = new S5Handler(token, lc, escrow, verifier);
        targetContract(address(h));
        bytes4[] memory sel = new bytes4[](11);
        sel[0] = S5Handler.open.selector;
        sel[1] = S5Handler.openIntent.selector;
        sel[2] = S5Handler.reserveFor.selector;
        sel[3] = S5Handler.reserveIntent.selector;
        sel[4] = S5Handler.markLeafSent.selector;
        sel[5] = S5Handler.releaseUnserved.selector;
        sel[6] = S5Handler.settle.selector;
        sel[7] = S5Handler.cancel.selector;
        sel[8] = S5Handler.withdraw.selector;
        sel[9] = S5Handler.warp.selector;
        sel[10] = S5Handler.checkpoint.selector;
        targetSelector(FuzzSelector({addr: address(h), selectors: sel}));
    }

    /// E3: the escrow holds exactly the locked offers, the credits, the pool's due and the bonds,
    /// with schedules, integrator fees and receiver releases all running.
    function invariant_E3_custody_exact() public view {
        assertEq(
            token.balanceOf(address(escrow)),
            escrow.totalLocked() + escrow.totalZzecCredit() + escrow.poolDue() + escrow.totalFillBonds()
        );
    }

    /// E6 (bps between the ends, under Cap B), E7 (the integrator's split), E8 (a release never
    /// forfeits) and item 87 (no reserve intent takes more than its signed fees).
    function invariant_E6_E7_E8_item87() public view {
        assertEq(h.bpsOutside(), 0, "E6");
        assertEq(h.integMismatch(), 0, "E7");
        assertEq(h.releaseMismatch(), 0, "E8");
        assertEq(h.markedReleased(), 0, "E8: a marked fill");
        assertEq(h.feeMismatch(), 0, "item 87");
    }

    function afterInvariant() external {
        if (!vm.envOr("P00R_INV_STATS", false)) return;
        uint256 n = h.nameCount();
        for (uint256 i; i < n; ++i) {
            string memory act = h.names(i);
            bytes32 key = keccak256(bytes(act));
            vm.writeLine(
                "out/inv-stats.txt",
                string.concat("S5Invariants ", act, " ", vm.toString(h.calls(key)), " ", vm.toString(h.skips(key)))
            );
        }
        vm.writeLine(
            "out/inv-stats.txt",
            string.concat(
                "S5Invariants # released ",
                vm.toString(h.released()),
                " settled ",
                vm.toString(h.settled()),
                " fresh ",
                vm.toString(h.fresh()),
                " marked-tried ",
                vm.toString(h.markedTried())
            )
        );
    }
}
