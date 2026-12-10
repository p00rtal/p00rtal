// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Base} from "./Base.t.sol";
import {ZZEC} from "../src/ZZEC.sol";
import {BurnMint} from "../src/BurnMint.sol";
import {ZcashLightClient} from "../src/ZcashLightClient.sol";
import {P00rtalEscrow} from "../src/P00rtalEscrow.sol";
import {P00rtalEscrowBase} from "../src/P00rtalEscrowBase.sol";
import {P00rtalEscrowExt} from "../src/P00rtalEscrowExt.sol";
import {IZcashProofVerifier} from "../src/interfaces/IZcashProofVerifier.sol";
import {IEntrySwitch} from "../src/interfaces/IEntrySwitch.sol";
import {PowBudget} from "../src/lib/PowBudget.sol";
import {MockZcashProofVerifier} from "./mocks/MockZcashProofVerifier.sol";
import {deployEscrow} from "../script/EscrowDeploy.sol";

/// The schedule both sides use, and an independent reference for S and the block subsidy: segment by
/// segment, with no cap on the halvings (the library walks four whole intervals, then the next rate).
abstract contract HalvingRef {
    uint256 internal constant S0 = 5e7; // scaled: 0.5 ZEC a block, so the queues bind within a run
    uint32 internal constant GEN = 1_000_000;
    uint32 internal constant H_NEXT = GEN + 300;
    uint32 internal constant IV = 400;
    uint32 internal constant LC_MAX = H_NEXT + 4 * IV; // every height read is in the exact domain
    uint32 internal constant LC_DEPTH = 10;
    /// The three queues on one anchor: the "L1" escrow, a second escrow with Base's and Arbitrum's slices
    /// together, and BurnMint. Σ = 6,000 (X1's limit).
    uint16 internal constant K0 = 3_624;
    uint16 internal constant K1 = 1_875;
    uint16 internal constant KM = 501;
    /// The spec's sunset grace (v0.11.1 item 53 (d): "At a sunset, the tip + 144"), not read from the client.
    uint256 internal constant SUNSET_GRACE = 144;

    function _sRef(uint256 h) internal pure returns (uint256 s) {
        uint256 lo;
        uint256 hi = H_NEXT;
        uint256 rate = S0;
        for (uint256 k = 1;; ++k) {
            if (h <= hi) return s + (h - lo) * rate;
            s += (hi - lo) * rate;
            lo = hi;
            hi += IV;
            rate = S0 >> k;
        }
    }

    function _subRef(uint256 h) internal pure returns (uint256) {
        return h < H_NEXT ? S0 : S0 >> (1 + (h - H_NEXT) / IV);
    }

    function _capRef(uint256 kBps, uint256 h) internal pure returns (uint256) {
        return (kBps * _sRef(h)) / 10_000;
    }

    /// The height the PoW capacity runs to (before depth), from the spec: the tip, and at the sunset (tip >=
    /// maxHeight - 1, where `retired()` reads true and checkpoints stop) the tip + SUNSET_GRACE. The escrows and
    /// BurnMint gate settlement on `capacityAt(lc.capHeight() + depth)`, not on the tip: a bound taken at the tip
    /// alone is 144 blocks of κ × subsidy too tight once a run reaches the sunset (the L-02 failure at 26d584c4).
    function _capHeightRef(uint256 tip) internal pure returns (uint256) {
        return tip + 1 >= LC_MAX ? tip + SUNSET_GRACE : tip;
    }
}

/// Drives two escrows and BurnMint on one light client across halvings: honest fills, an adversary flooding
/// the queues with its own true self-fills, honest burns, a keeper finalizing, checkpoints and time. Every
/// action is guarded so it never reverts (`[profile.handlers]` runs it with `fail_on_revert`); a guarded
/// no-op is counted, and `afterInvariant` writes the counts to `out/inv-stats.txt`.
contract HalvingHandler is Test, HalvingRef {
    uint256 internal constant PALLAS_P = 0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001;
    bytes internal constant DATA = hex"c0ffee";

    ZcashLightClient public lc;
    ZZEC public zz;
    MockZcashProofVerifier internal verifier;
    BurnMint public bm;
    P00rtalEscrow[2] public esc;
    uint256[2] internal kappa;
    uint256[2] internal cap;
    address[3] public actors;
    address public adv = makeAddr("adversary");
    address internal poster = makeAddr("poster");
    uint256 internal salt;

    struct Item {
        uint8 q; // 0, 1: escrows; 2: BurnMint
        uint256 amount;
        uint256 parent;
    }

    Item[] internal settled;
    uint256[][2] internal pending;
    mapping(uint256 => uint256)[2] internal parentOf;
    uint256[] internal mints;
    mapping(uint256 => uint256) internal mintParent;

    uint256[2] public ghostCap;
    uint256[2] public ghostSlot;
    uint256 public ghostMint;
    uint256[2] internal lastCap;
    uint256[2] internal lastSlot;
    uint256 internal lastMint;
    bool public decreased;
    /// Finalizations refused because a claim's place was not covered yet: the bounds bind in the run.
    uint256 public anchorWaits;
    uint256 public slotWaits;

    string[] public names;
    mapping(bytes32 => uint256) public calls;
    mapping(bytes32 => uint256) public noops;

    constructor(ZcashLightClient l, BurnMint m, P00rtalEscrow e0, P00rtalEscrow e1, MockZcashProofVerifier v) {
        lc = l;
        zz = ZZEC(address(l.zZEC()));
        bm = m;
        esc = [e0, e1];
        kappa = [uint256(e0.anchorCapBps()), e1.anchorCapBps()];
        cap = [e0.settleCapPerHour(), e1.settleCapPerHour()];
        verifier = v;
        for (uint256 i; i < 3; ++i) {
            actors[i] = makeAddr(string(abi.encode("halving-actor", i)));
        }
        address[5] memory all = [actors[0], actors[1], actors[2], adv, poster];
        for (uint256 i; i < all.length; ++i) {
            vm.deal(all[i], 1e9 ether);
            deal(address(zz), all[i], 1e15);
            vm.startPrank(all[i]);
            zz.approve(address(e0), type(uint256).max);
            zz.approve(address(e1), type(uint256).max);
            vm.stopPrank();
        }
        string[6] memory n = ["advance", "fill", "flood", "burn", "finalize", "warp"];
        for (uint256 i; i < n.length; ++i) {
            names.push(n[i]);
        }
    }

    // ------------------------------------------------------------------ bookkeeping

    function _call(string memory n) internal {
        calls[keccak256(bytes(n))]++;
    }

    function _noop(string memory n) internal {
        noops[keccak256(bytes(n))]++;
    }

    function nameCount() external view returns (uint256) {
        return names.length;
    }

    function settledCount() external view returns (uint256) {
        return settled.length;
    }

    function settledAt(uint256 i) external view returns (uint8, uint256, uint256) {
        Item memory it = settled[i];
        return (it.q, it.amount, it.parent);
    }

    /// E2: after every action, no queue end is below where it was.
    function _checkQueues() internal {
        for (uint256 q; q < 2; ++q) {
            (uint256 c, uint256 s) = esc[q].queueEnds();
            if (c < lastCap[q] || s < lastSlot[q]) decreased = true;
            lastCap[q] = c;
            lastSlot[q] = s;
        }
        uint256 a = bm.anchorQueue();
        if (a < lastMint) decreased = true;
        lastMint = a;
    }

    function _wait(bytes memory r) internal {
        if (r.length < 4) return;
        bytes4 sel = bytes4(r);
        if (sel == P00rtalEscrowBase.AnchorCapReached.selector || sel == BurnMint.AnchorCapReached.selector) {
            anchorWaits++;
        } else if (sel == P00rtalEscrowBase.SettleCapReached.selector) {
            slotWaits++;
        }
    }

    function _parent(uint64 cp) internal view returns (uint256) {
        (uint32 h,,) = lc.finalCheckpoint(cp);
        return uint256(h) - lc.anchorBlocks(cp);
    }

    function _checkpoint(uint32 h) internal returns (uint64 id) {
        uint256 bond = lc.postBond(h);
        vm.prank(poster);
        id = lc.postCheckpoint{value: bond}(h, keccak256(abi.encode("blk", h)), keccak256(abi.encode("root", h)), h);
        vm.warp(block.timestamp + lc.challengeWindow());
        lc.finalizeCheckpoint(id);
    }

    function _tag() internal returns (bytes32 t) {
        t = bytes32(uint256(keccak256(abi.encode("halving-tag", ++salt))) % (PALLAS_P - 1) + 1);
    }

    function _open(P00rtalEscrow x, address locker, uint256 amount) internal returns (bytes32) {
        P00rtalEscrowBase.Order memory o = P00rtalEscrowBase.Order({
            direction: 1,
            locker: locker,
            taker: address(0),
            amount: amount,
            minFill: amount,
            recvRoot: keccak256(abi.encode("recv", ++salt)),
            expiry: uint64(block.timestamp + 7 days),
            nonce: salt,
            agent: address(0)
        });
        vm.prank(locker);
        return P00rtalEscrowExt(address(x)).open(o);
    }

    function _reserve(P00rtalEscrow x, address filler, bytes32 oid, uint256 amount, uint32 hPay)
        internal
        returns (uint256 f)
    {
        uint256 bond = x.fillBond();
        vm.prank(filler);
        f = x.reserve{value: bond}(oid, amount, hPay);
    }

    /// A true claim of fill `f` at checkpoint `cp`, and the ghost queues it must take (from the reference).
    function _claim(uint256 q, address filler, uint256 f, uint64 cp, uint256 amount) internal {
        P00rtalEscrow x = esc[q];
        bytes32 tag = _tag();
        verifier.setTrue(verifier.paymentKey(x.paymentStatement(f, cp, 1, tag, keccak256(DATA))), true);
        vm.prank(filler);
        x.claim(f, cp, 1, tag, DATA);
        uint256 parent = _parent(cp);
        parentOf[q][f] = parent;
        pending[q].push(f);
        uint256 start = _capRef(kappa[q], parent);
        if (start < ghostCap[q]) start = ghostCap[q];
        ghostCap[q] = start + amount;
        uint256 t = ghostSlot[q] < block.timestamp ? block.timestamp : ghostSlot[q];
        uint256 num = amount * 1 hours * S0;
        uint256 den = cap[q] * _subRef(lc.tipHeight());
        ghostSlot[q] = t + (num + den - 1) / den;
    }

    // ------------------------------------------------------------------ actions

    /// A checkpoint 1..40 blocks above the tip (the light client's end is the schedule's limit).
    function advance(uint256 blocks) external {
        _call("advance");
        uint256 h = uint256(lc.tipHeight()) + bound(blocks, 1, 40);
        if (h >= LC_MAX) return _noop("advance"); // postCheckpoint refuses height >= maxHeight
        _checkpoint(uint32(h));
        _checkQueues();
    }

    /// An honest fill: a locker's order, another actor's reservation and payment, its claim at the first
    /// checkpoint that confirms the payment.
    function fill(uint256 e, uint256 a, uint256 amountSeed) external {
        _call("fill");
        uint256 q = e % 2;
        P00rtalEscrow x = esc[q];
        uint32 hPay = lc.tipHeight() + x.minPayLead();
        uint32 hA = hPay + x.confirmations();
        // reserve refuses hProof + confirmations >= maxHeight (audit M-5), hProof = hA here
        if (uint256(hA) + x.confirmations() >= LC_MAX) return _noop("fill");
        uint256 amount = bound(amountSeed, 1e6, x.maxFill());
        a %= 3;
        address filler = actors[(a + 1) % 3];
        bytes32 oid = _open(x, actors[a], amount);
        uint256 f = _reserve(x, filler, oid, amount, hPay);
        _claim(q, filler, f, _checkpoint(hA), amount);
        _checkQueues();
    }

    /// The adversary fills its own orders with real self-payments, up to four at the largest size on one
    /// anchor, to push the honest claims back in the queues.
    function flood(uint256 e, uint256 nSeed) external {
        _call("flood");
        uint256 q = e % 2;
        P00rtalEscrow x = esc[q];
        uint32 hPay = lc.tipHeight() + x.minPayLead();
        uint32 hA = hPay + x.confirmations();
        if (uint256(hA) + x.confirmations() >= LC_MAX) return _noop("flood");
        uint256 n = bound(nSeed, 1, 4);
        uint256 amount = x.maxFill();
        uint256[] memory fs = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            fs[i] = _reserve(x, adv, _open(x, adv, amount), amount, hPay);
        }
        uint64 cp = _checkpoint(hA);
        for (uint256 i; i < n; ++i) {
            _claim(q, adv, fs[i], cp, amount);
        }
        _checkQueues();
    }

    /// An honest burn claimed at the tip (Lane P; unchallenged, it is accepted after the window).
    function burn(uint256 amountSeed, uint256 r) external {
        _call("burn");
        uint256 amount = bound(amountSeed, 1, bm.maxMint());
        uint256 bond = bm.mintBond();
        uint64 cp = lc.tipId();
        bytes32 tag = _tag();
        vm.prank(poster);
        uint256 id = bm.claimMint{value: bond}(cp, 1, actors[r % 3], amount, ++salt, tag, hex"01");
        mints.push(id);
        _checkQueues();
    }

    /// A keeper comes by after up to 2 h and finalizes whatever is ready, in every queue.
    function finalize(uint256 dt, uint256 seed) external {
        _call("finalize");
        vm.warp(block.timestamp + bound(dt, 0, 2 hours));
        // A new block each time: at the sunset the first finalizeMint takes BurnMint's snapshot, and the mints
        // refuse the snapshot's own block (`TooEarly`), so without a roll nothing would finalize after it.
        vm.roll(block.number + 1);
        bool any;
        for (uint256 q; q < 2; ++q) {
            uint256[] storage p = pending[q];
            uint256 n = p.length;
            for (uint256 k; k < n && p.length > 0; ++k) {
                uint256 i = (seed % p.length + k) % p.length;
                uint256 f = p[i];
                try esc[q].finalizeClaim(f) {
                    if (esc[q].getFill(f).status == P00rtalEscrowBase.FillStatus.Settled) {
                        settled.push(Item(uint8(q), esc[q].getFill(f).amount, parentOf[q][f]));
                    }
                    p[i] = p[p.length - 1];
                    p.pop();
                    any = true;
                } catch (bytes memory r) {
                    _wait(r);
                }
            }
        }
        uint256 m = mints.length;
        for (uint256 k; k < m && mints.length > 0; ++k) {
            uint256 i = (seed % mints.length + k) % mints.length;
            uint256 id = mints[i];
            BurnMint.Status before = bm.getMint(id).status;
            try bm.finalizeMint(id) {
                BurnMint.Mint memory mm = bm.getMint(id);
                // Accepted in this call: it left Pending / Proven for Queued or Minted. Not "anything but
                // Voided": at the sunset (a retirement) the first finalizeMint only takes the snapshot and
                // returns false, the mint still Pending, with no queue place taken (the L-02 failure at
                // 26d584c4: the ghost took one burn's amount the contract never queued).
                bool accepted = mm.status == BurnMint.Status.Queued || mm.status == BurnMint.Status.Minted;
                if (before != BurnMint.Status.Queued && accepted) {
                    // Accepted now: the PoW place, from the reference.
                    uint256 parent = _parent(mm.checkpointId);
                    mintParent[id] = parent;
                    uint256 start = _capRef(KM, parent);
                    if (start < ghostMint) start = ghostMint;
                    ghostMint = start + mm.amount;
                }
                if (mm.status == BurnMint.Status.Minted) {
                    settled.push(Item(2, mm.amount, mintParent[id]));
                }
                if (mm.status == BurnMint.Status.Minted || mm.status == BurnMint.Status.Voided) {
                    mints[i] = mints[mints.length - 1];
                    mints.pop();
                }
                if (mm.status != before) any = true;
            } catch (bytes memory r) {
                _wait(r);
            }
        }
        if (!any) _noop("finalize");
        _checkQueues();
    }

    function warp(uint256 dt) external {
        _call("warp");
        vm.warp(block.timestamp + bound(dt, 1, 1 days));
        _checkQueues();
    }
}

/// The deployment and the checks of `HalvingInvariants`, without its `invariant_` entry points.
abstract contract HalvingSetup is Base, HalvingRef {
    HalvingHandler internal hh;
    BurnMint internal bm;
    P00rtalEscrow internal e0;
    P00rtalEscrow internal e1;
    ZZEC internal zz;

    function setUp() public override {
        vm.warp(1_800_000_000);
        verifier = new MockZcashProofVerifier();
        uint256 n = vm.getNonce(address(this));
        zz = new ZZEC(computeCreateAddress(address(this), n + 2)); // n
        ZcashLightClient.Params memory lp_ = _lcParams();
        lp_.zZEC = zz;
        lp_.maxHeight = LC_MAX;
        // 10-minute checkpoint windows: the clock runs slower than the blocks, so the settle slots bind too.
        lp_.challengeWindow = 10 minutes;
        // Item 117: the conflict window follows the challenge window (the deploy default).
        lp_.conflictWindow = 2 * lp_.challengeWindow + lp_.respondWindow + lp_.lateRespondWindow;
        lc = new ZcashLightClient(lp_, GEN, GENESIS_HASH, keccak256("root-genesis")); // n + 1
        bm = new BurnMint(_mintParams()); // n + 2
        e0 = deployEscrow(_esc(K0));
        // The second escrow at the least settle cap the constructor takes (maxFill an hour), so its slots bind.
        P00rtalEscrowBase.Params memory p1 = _esc(K1);
        p1.settleCapPerHour = p1.maxFill;
        e1 = deployEscrow(p1);
        hh = new HalvingHandler(lc, bm, e0, e1, MockZcashProofVerifier(address(verifier)));
        vm.deal(address(this), 1 ether);
        // A first final checkpoint, 200 blocks under the halving, so burns can confirm.
        uint256 bond = lc.postBond(GEN + 100);
        uint64 first = lc.postCheckpoint{value: bond}(GEN + 100, keccak256("first"), keccak256("first-root"), GEN + 100);
        vm.warp(block.timestamp + lc.challengeWindow());
        lc.finalizeCheckpoint(first);
        targetContract(address(hh));
    }

    function _mintParams() internal view returns (BurnMint.Params memory) {
        return BurnMint.Params({
            zZEC: zz,
            lightClient: lc,
            verifier: IZcashProofVerifier(address(verifier)),
            pool: 1,
            burnRecvRoot: bytes32(uint256(0x42)),
            allowedLanes: 6,
            confirmations: CONF,
            mintBond: 0.02 ether,
            challengerBond: 0.02 ether,
            challengerBondGas: 0,
            challengeWindow: WINDOW,
            respondWindow: RESPOND,
            lateRespondWindow: LATE,
            maxMint: 1e8,
            anchorCapBps: KM,
            subsidyZat: uint64(S0),
            nextHalvingHeight: H_NEXT,
            halvingInterval: IV,
            initialDailyMintCap: 200e8,
            maxDailyMintCap: 200e8,
            governance: address(0),
            mintCapDelay: 0,
            entrySwitch: IEntrySwitch(address(0)),
            predecessor: BurnMint(address(0)),
            predecessorEpoch: 0,
            batchLeader: address(0),
            leaderSilence: 0
        });
    }

    function _esc(uint16 k) internal view returns (P00rtalEscrowBase.Params memory p) {
        p = _escParams(FEE_BPS, 7, PREMIUM_SHARE_BPS);
        p.zZEC = zz;
        p.lightClient = lc;
        p.anchorCapBps = k;
        p.subsidyZat = uint64(S0);
        p.nextHalvingHeight = H_NEXT;
        p.halvingInterval = IV;
        p.maxFill = 1e8;
        p.initialFillCap = 1e8;
        p.settleCapPerHour = (uint256(k) * 144 * S0) / 10_000; // the deploy formula at 25 s blocks
    }

    function _kOf(uint8 q) internal pure returns (uint256) {
        return q == 0 ? K0 : q == 1 ? K1 : KM;
    }

    function _capAt(uint8 q, uint256 x) internal view returns (uint256) {
        return q == 0 ? e0.capacityAt(x) : q == 1 ? e1.capacityAt(x) : bm.capacityAt(x);
    }

    /// Where the queues' capacity runs to now: `capacityAt(capHeight + depth)`, the gate of `finalizeClaim`
    /// and `finalizeMint`, with capHeight from the spec (`_capHeightRef`), not read back from the client.
    function _xNow() internal view returns (uint256) {
        return _capHeightRef(lc.tipHeight()) + LC_DEPTH;
    }

    function _capNow(uint8 q) internal view returns (uint256) {
        return _capAt(q, _xNow());
    }

    function _checkX1() internal view {
        assertEq(uint256(e0.anchorCapBps()) + e1.anchorCapBps() + bm.anchorCapBps(), PowBudget.TOTAL_BPS);
    }

    function _checkE2() internal view {
        assertFalse(hh.decreased(), "a queue end decreased");
    }

    function _checkQueues() internal view {
        (uint256 c0, uint256 s0_) = e0.queueEnds();
        (uint256 c1, uint256 s1) = e1.queueEnds();
        assertEq(c0, hh.ghostCap(0), "escrow 0 anchor queue");
        assertEq(s0_, hh.ghostSlot(0), "escrow 0 settle slot");
        assertEq(c1, hh.ghostCap(1), "escrow 1 anchor queue");
        assertEq(s1, hh.ghostSlot(1), "escrow 1 settle slot");
        assertEq(bm.anchorQueue(), hh.ghostMint(), "the mint's PoW queue");
    }

    /// capacityAt == κ × S_ref at the tip and at the capacity height; and the client's capHeight is the spec's.
    function _checkCapacity() internal view {
        uint256 tip = lc.tipHeight();
        assertEq(lc.capHeight(), _capHeightRef(tip), "capHeight != the tip (+ 144 at the sunset)");
        for (uint8 q; q < 3; ++q) {
            assertEq(_capAt(q, tip + LC_DEPTH), _capRef(_kOf(q), tip + LC_DEPTH), "capacityAt != kappa x S_ref");
            assertEq(_capNow(q), _capRef(_kOf(q), _xNow()), "capacityAt != kappa x S_ref at capHeight");
        }
    }

    /// E1 (escrows) and B6 (BurnMint), per queue, and X2 over the three.
    function _checkForkBound() internal view {
        uint256 n = hh.settledCount();
        uint256 sNow = _sRef(_xNow());
        uint256 kSum = uint256(K0) + K1 + KM;
        for (uint256 k; k < n; ++k) {
            (uint8 qk,, uint256 h) = hh.settledAt(k);
            uint256 perQ;
            uint256 all;
            for (uint256 j; j < n; ++j) {
                (uint8 qj, uint256 amt, uint256 pj) = hh.settledAt(j);
                if (pj < h) continue;
                all += amt;
                if (qj == qk) perQ += amt;
            }
            assertLe(perQ, _capNow(qk) - _capRef(_kOf(qk), h), "E1 / B6: settled above the PoW above h");
            assertLe(all, (kSum * (sNow - _sRef(h))) / 10_000 + 3, "X2: the queues together above sum-kappa");
        }
    }
}

/// v0.11 §3 X1 / X2 with §2.1 E1, E2 and §2.6 B6, across halvings: one light client (the mock anchor) feeds
/// two escrows and BurnMint, with the next halving 200 blocks above the first checkpoint and four more
/// within the light client's end.
/// - X1: Σκ over the three queues == 6,000.
/// - E2: no queue end ever decreases; and each equals the ghost the handler computes from the reference
///   (an equality: places from κ × S_ref(parent), slots from ceil(amount × 1 h × s0 / (cap × subsidyAt(tip)))).
/// - capacityAt == κ × S_ref / 10^4 at the tip (an equality).
/// - E1 / B6 per queue: what settled against parents at or above any settled parent h is at most
///   capacity(tip + depth) - capacity(h) (the spec's bound adds maxFill; it holds without it).
/// - X2 across the queues: the same sum over all three is at most Σκ × (S(tip + depth) - S(h)) / 10^4 plus one
///   zat of floor per queue (again below the spec's + Σ maxFill).
/// "tip" in E1 / B6 / X2 is the capacity height `_capHeightRef`: the tip, or the tip + 144 at the sunset.
/// The setup and the checks live in `HalvingSetup` so `HalvingReplay.t.sol` replays fixed sequences on them.
contract HalvingInvariants is HalvingSetup {
    function invariant_X1_budget_sum() public view {
        _checkX1();
    }

    function invariant_E2_queue_ends_never_decrease() public view {
        _checkE2();
    }

    function invariant_queue_ends_equal_the_reference() public view {
        _checkQueues();
    }

    function invariant_capacity_equals_the_reference() public view {
        _checkCapacity();
    }

    /// E1 (escrows) and B6 (BurnMint), per queue, and X2 over the three.
    function invariant_E1_B6_X2_fork_bound() public view {
        _checkForkBound();
    }

    function afterInvariant() external {
        if (!vm.envOr("P00R_INV_STATS", false)) return;
        uint256 n = hh.nameCount();
        for (uint256 i; i < n; ++i) {
            string memory a = hh.names(i);
            bytes32 key = keccak256(bytes(a));
            vm.writeLine(
                "out/inv-stats.txt",
                string.concat("HalvingInvariants ", a, " ", vm.toString(hh.calls(key)), " ", vm.toString(hh.noops(key)))
            );
        }
        uint256 tip = lc.tipHeight();
        vm.writeLine(
            "out/inv-stats.txt",
            string.concat(
                "HalvingInvariants #run settled=",
                vm.toString(hh.settledCount()),
                " halvings=",
                vm.toString(tip < H_NEXT ? 0 : 1 + (tip - H_NEXT) / IV),
                " anchorWaits=",
                vm.toString(hh.anchorWaits()),
                " slotWaits=",
                vm.toString(hh.slotWaits())
            )
        );
    }
}
