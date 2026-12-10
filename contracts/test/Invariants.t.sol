// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Base} from "./Base.t.sol";
import {TestZZEC} from "../src/TestZZEC.sol";
import {ZcashLightClient} from "../src/ZcashLightClient.sol";
import {P00rtalEscrow} from "../src/P00rtalEscrow.sol";
import {P00rtalEscrowBase} from "../src/P00rtalEscrowBase.sol";
import {P00rtalEscrowExt} from "../src/P00rtalEscrowExt.sol";
import {P00rtalEscrowExt2} from "../src/P00rtalEscrowExt2.sol";
import {IntentDigests} from "./IntentDigests.sol";
import {MockZcashProofVerifier} from "./mocks/MockZcashProofVerifier.sol";
import {IZcashProofVerifier} from "../src/interfaces/IZcashProofVerifier.sol";

/// Drives random sequences of protocol actions. Bounded inputs; reverts are tolerated.
contract Handler is Test {
    uint256 internal constant PALLAS_P = 0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001;
    TestZZEC internal token;
    ZcashLightClient internal lc;
    P00rtalEscrow internal escrow;
    MockZcashProofVerifier internal verifier;

    address[] public actors;
    mapping(address => uint256) internal keyOf;
    bytes32[] public orderIds;
    uint256[] public fillIds;
    uint64[] public cpIds;
    uint256 internal salt;

    mapping(uint256 => bool) public everSettled;
    mapping(uint256 => bool) public everReleased;
    mapping(bytes32 => uint256) public tagSettledCount;
    bytes32[] public tags;
    uint256 public settleCount;
    /// Set if two fills of one order ever got the same receiver leaf.
    bool public leafReused;
    /// Set if a claim was refused with `PaymentTagUsed` while its tag had settled no fill: the
    /// payment-tag squatting bug (a pending claim blocking another claim of the same payment).
    bool public tagBlockedWhileUnsettled;
    uint256 public squatCount;
    uint256 public voidCount;
    mapping(bytes32 => mapping(uint16 => bool)) internal leafTaken;
    /// Every checkpoint posted (finalized, rejected, stale or live), for exact ETH custody.
    uint64[] public allCps;
    uint256 public lcSlashCount;
    /// v0.11 seat rule: slashes that paid a committed / an uncommitted challenger, takeovers, and
    /// any slash whose payout to the challenger differed from the rule (must stay 0).
    uint256 public committedSlashes;
    uint256 public uncommittedSlashes;
    uint256 public takeoverCount;
    uint256 public slashPayMismatch;
    uint256 public feeReleaseCount;
    uint256 public frontCount;
    /// Each fill's beneficiary and binding as reserved: they must never change (front included).
    mapping(uint256 => address) public beneficiaryAtReserve;
    mapping(uint256 => bytes32) public bindingAtReserve;
    /// Gasless intents: every (signer, nonce) an intent or front used, and the last intent's
    /// calldata, which `replayIntent` re-submits (it must never succeed).
    address[] public usedSigner;
    uint256[] public usedNonce;
    bytes internal lastIntentCall;
    uint256 internal lastIntentValue;
    uint256 public intentCount;
    bool public nonceReused;
    /// C-1: set if a claim was ever slashed while its answer window (stage 1 + stage 2) was open,
    /// or an answer inside that window was refused for timing.
    bool public slashedInsideWindow;
    bool public answerRefusedInsideWindow;
    uint256 public lateAnswerCount;
    /// v0.10 premium-cap split: set if a settled fill's protocol share (and so its points base)
    /// was not the share of the premium at min(bps, A), or a front ever paid below the A floor.
    bool public shareNotCappedAtA;
    bool public frontBelowCapA;
    uint256 public settledAboveA;

    function _x() internal view returns (P00rtalEscrowExt) {
        return P00rtalEscrowExt(address(escrow));
    }

    /// The second extension's functions (release, nonces, governance, views), at the escrow.
    function _x2() internal view returns (P00rtalEscrowExt2) {
        return P00rtalEscrowExt2(address(escrow));
    }

    constructor(TestZZEC t, ZcashLightClient l, P00rtalEscrow e, MockZcashProofVerifier v) {
        token = t;
        lc = l;
        escrow = e;
        verifier = v;
        for (uint256 i; i < 4; ++i) {
            (address a, uint256 k) = makeAddrAndKey(string(abi.encode("actor", i)));
            actors.push(a);
            keyOf[a] = k;
            vm.deal(a, 1_000 ether);
            deal(address(token), a, 1_000_000e8);
            vm.startPrank(a);
            token.approve(address(escrow), type(uint256).max);
            token.approve(address(lc), type(uint256).max);
            vm.stopPrank();
        }
        vm.prank(actors[0]);
        lc.fundPool(10e8); // so finalized checkpoints earn fee shares
    }

    /// A payment deadline in (and sometimes just outside) [tip + minPayLead, tip + maxPayWindow].
    function _hPay(uint256 seed) internal view returns (uint32) {
        uint256 lead = bound(seed, uint256(escrow.minPayLead()) - 1, uint256(escrow.maxPayWindow()) + 1);
        return lc.tipHeight() + uint32(lead);
    }

    function _actor(uint256 s) internal view returns (address) {
        return actors[s % actors.length];
    }

    function open(uint256 a, uint256 amount, uint256 minFill) external {
        _openOrder(a, amount, minFill, 0);
    }

    /// An order with a premium (up to Cap B, 25% in this suite); direction `a % 2` decides who pays it.
    function openPremium(uint256 a, uint256 amount, uint256 minFill, uint16 bps) external {
        _openOrder(a, amount, minFill, uint16(bound(bps, 1, escrow.maxPremiumBps())));
    }

    function _openOrder(uint256 a, uint256 amount, uint256 minFill, uint16 bps) internal {
        address locker = _actor(a);
        amount = bound(amount, 1, 100e8);
        minFill = bound(minFill, (amount + 255) / 256, amount); // 256 fills of minFill cover the offer
        P00rtalEscrowBase.Order memory o = P00rtalEscrowBase.Order({
            direction: uint8(a % 2),
            locker: locker,
            taker: address(0),
            amount: amount,
            minFill: minFill,
            recvRoot: keccak256(abi.encode("r", ++salt)),
            expiry: uint64(vm.getBlockTimestamp() + 2 days),
            nonce: salt,
            agent: address(0)
        });
        vm.prank(locker);
        try _x().openWithPremium(o, IntentDigests.fixedSchedule(bps)) returns (bytes32 id) {
            orderIds.push(id);
        } catch {}
    }

    function _sign(address signer, bytes32 d) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s_) = vm.sign(keyOf[signer], d);
        return abi.encodePacked(r, s_, v);
    }

    function _intent(uint256 maxFee, uint256 ex, address sub) internal returns (P00rtalEscrowBase.Intent memory) {
        return P00rtalEscrowBase.Intent({
            maxFee: maxFee,
            executor: ex % 3 == 0 ? sub : address(0),
            nonce: ++salt,
            deadline: vm.getBlockTimestamp() + 1 hours, openAfter: 0, integrator: address(0), integratorBps: 0, ethZatRung: 0
        });
    }

    /// Submits `data` as `sub`; on success records the nonce and the call for `replayIntent`.
    function _submit(address sub, address signer, uint256 n, uint256 value, bytes memory data)
        internal
        returns (bool ok, bytes memory ret)
    {
        vm.prank(sub);
        (ok, ret) = address(escrow).call{value: value}(data);
        if (!ok) return (ok, ret);
        intentCount++;
        usedSigner.push(signer);
        usedNonce.push(n);
        lastIntentCall = data;
        lastIntentValue = value;
    }

    /// Gasless open: actor `a` signs an order (with premium `bps`), actor `sub` submits it for `fee`.
    function openIntent(uint256 a, uint256 sub, uint256 amount, uint256 minFill, uint16 bps, uint256 fee, uint256 ex)
        external
    {
        address locker = _actor(a);
        address submitter = _actor(sub);
        amount = bound(amount, 1, 100e8);
        minFill = bound(minFill, (amount + 255) / 256, amount);
        bps = uint16(bound(bps, 0, escrow.maxPremiumBps()));
        fee = bound(fee, 0, 1e6);
        P00rtalEscrowBase.Order memory o = P00rtalEscrowBase.Order({
            direction: uint8(a % 2),
            locker: locker,
            taker: address(0),
            amount: amount,
            minFill: minFill,
            recvRoot: keccak256(abi.encode("r", ++salt)),
            expiry: uint64(vm.getBlockTimestamp() + 2 days),
            nonce: salt,
            agent: address(0)
        });
        P00rtalEscrowBase.Intent memory i = _intent(fee + (ex % 2), ex, submitter);
        bytes memory sig = _sign(locker, IntentDigests.open(escrow, o, bps, i));
        (bool ok, bytes memory ret) =
            _submit(submitter, locker, i.nonce, 0, abi.encodeCall(_x().openWithSig, (o, IntentDigests.fixedSchedule(bps), i, fee, sig)));
        if (ok) orderIds.push(abi.decode(ret, (bytes32)));
    }

    /// Gasless fill: actor `ben` signs, actor `sub` reserves for it (posting the bonds) for `fee`.
    function reserveIntent(uint256 oi, uint256 ben, uint256 sub, uint256 amount, uint256 fee, uint256 ex) external {
        if (orderIds.length == 0) return;
        bytes32 id = orderIds[oi % orderIds.length];
        uint256 avail = _x2().reservable(id);
        if (avail == 0) return;
        uint256 minFill = escrow.getOrder(id).minFill;
        amount = bound(amount, minFill < avail ? minFill : avail, avail);
        fee = bound(fee, 0, amount / 50);
        address b = _actor(ben);
        address submitter = _actor(sub);
        (uint16 bps,) = _x2().orderPremium(id);
        P00rtalEscrowBase.ReserveIntent memory r =
            P00rtalEscrowBase.ReserveIntent({orderId: id, amount: amount, beneficiary: b, premiumBps: bps});
        P00rtalEscrowBase.Intent memory i = _intent(fee, ex, submitter);
        bytes memory sig = _sign(b, IntentDigests.reserve(escrow, r, i));
        uint32 h = _hPay(amount ^ ben);
        (bool ok, bytes memory ret) =
            _submit(submitter, b, i.nonce, escrow.fillBond(), abi.encodeCall(_x().reserveWithSig, (r, h, i, fee, sig)));
        if (ok) _track(abi.decode(ret, (uint256)));
    }

    /// Gasless withdrawal of part of actor `who`'s credit to actor `to`, submitted by `sub`.
    function withdrawIntent(uint256 who, uint256 sub, uint256 to, uint256 amount, uint256 fee, uint256 ex) external {
        address owner = _actor(who);
        address submitter = _actor(sub);
        uint256 c = escrow.zzecCredit(owner);
        amount = bound(amount, 0, c + 1); // sometimes one unit more than the credit
        fee = bound(fee, 0, amount);
        P00rtalEscrowBase.WithdrawIntent memory w =
            P00rtalEscrowBase.WithdrawIntent({owner: owner, to: _actor(to), amount: amount});
        P00rtalEscrowBase.Intent memory i = _intent(fee, ex, submitter);
        bytes memory sig = _sign(owner, IntentDigests.withdraw(escrow, w, i));
        _submit(submitter, owner, i.nonce, 0, abi.encodeCall(_x().withdrawZzecWithSig, (w, i, fee, sig)));
    }

    /// Re-submits the last successful intent, from any actor: it must always revert.
    function replayIntent(uint256 sub) external {
        if (lastIntentCall.length == 0) return;
        vm.prank(_actor(sub));
        (bool ok,) = address(escrow).call{value: lastIntentValue}(lastIntentCall);
        if (ok) nonceReused = true;
    }

    /// Nonce cancellation by a third party never touches another signer's bits.
    function invalidateOthers(uint256 who, uint256 word, uint256 mask) external {
        vm.prank(_actor(who));
        _x2().invalidateNonces(bound(word, 0, 3), mask);
    }

    function usedCount() external view returns (uint256) {
        return usedSigner.length;
    }

    function cancel(uint256 oi) external {
        if (orderIds.length == 0) return;
        bytes32 id = orderIds[oi % orderIds.length];
        vm.prank(escrow.getOrder(id).locker);
        try escrow.cancel(id) {} catch {}
    }

    function reclaim(uint256 oi) external {
        if (orderIds.length == 0) return;
        try escrow.reclaimExpired(orderIds[oi % orderIds.length]) {} catch {}
    }

    function reserve(uint256 oi, uint256 who, uint256 amount) external {
        if (orderIds.length == 0) return;
        bytes32 id = orderIds[oi % orderIds.length];
        uint256 avail = _x2().reservable(id);
        if (avail == 0) return;
        uint256 minFill = escrow.getOrder(id).minFill;
        amount = bound(amount, minFill < avail ? minFill : avail, avail);
        uint256 bond = escrow.fillBond();
        uint32 h = _hPay(amount ^ who);
        vm.prank(_actor(who));
        try escrow.reserve{value: bond}(id, amount, h) returns (uint256 f) {
            _track(f);
        } catch {}
    }

    /// Sponsored fill: actor `who` posts the bond and claims; actor `ben` gets the zZEC.
    function reserveFor(uint256 oi, uint256 who, uint256 ben, uint256 amount) external {
        if (orderIds.length == 0) return;
        bytes32 id = orderIds[oi % orderIds.length];
        uint256 avail = _x2().reservable(id);
        if (avail == 0) return;
        uint256 minFill = escrow.getOrder(id).minFill;
        amount = bound(amount, minFill < avail ? minFill : avail, avail);
        uint256 bond = escrow.fillBond();
        uint32 h = _hPay(amount ^ ben);
        vm.prank(_actor(who));
        try escrow.reserveFor{value: bond}(id, amount, _actor(ben), h) returns (uint256 f) {
            _track(f);
        } catch {}
    }

    function _track(uint256 f) internal {
        fillIds.push(f);
        P00rtalEscrowBase.Fill memory fill = escrow.getFill(f);
        if (leafTaken[fill.orderId][fill.leafIndex]) leafReused = true;
        leafTaken[fill.orderId][fill.leafIndex] = true;
        beneficiaryAtReserve[f] = fill.beneficiary;
        bindingAtReserve[f] = escrow.fillBinding(f);
    }

    /// Fast fill: actor `who` buys fill `fi`'s payout from its current holder for `out` (up to
    /// the payout), with the holder's (and, before a claim, a sponsor's) signature.
    /// The A floor of a first front (`P00rtalEscrowExt2.front`): never fronted, the payout has no
    /// spread share yet, so the floor is the payout less A. Re-fronts return 0 (not checked here).
    function _frontFloorA(uint256 f) internal view returns (uint256) {
        if (escrow.payoutHolder(f) != escrow.getFill(f).beneficiary) return 0;
        (uint256 payout,,,,,,) = escrow.settlementAmounts(f);
        return payout - (payout * escrow.rewardPremiumCapBps()) / 10_000;
    }

    function frontFill(uint256 fi, uint256 who, uint256 out) external {
        if (fillIds.length == 0) return;
        uint256 f = fillIds[fi % fillIds.length];
        address fronter = _actor(who);
        address holder = escrow.payoutHolder(f);
        if (fronter == holder) return;
        (uint256 payout,,,,,,) = escrow.settlementAmounts(f);
        out = bound(out, 0, payout + 1e6); // sometimes above the payout (no spread share)
        P00rtalEscrowBase.FrontAuth memory a = P00rtalEscrowBase.FrontAuth({
            fillId: f,
            fronter: fronter,
            asset: address(token),
            minOut: out,
            nonce: ++salt,
            deadline: vm.getBlockTimestamp() + 1 hours
        });
        bytes32 d = _x2().frontDigest(a, holder);
        (uint8 v, bytes32 r, bytes32 s_) = vm.sign(keyOf[holder], d);
        bytes memory hs = abi.encodePacked(r, s_, v);
        (v, r, s_) = vm.sign(keyOf[escrow.claimant(f)], d);
        bytes memory cs = abi.encodePacked(r, s_, v);
        uint256 floorA = _frontFloorA(f);
        vm.prank(fronter);
        try _x2().front(a, out, hs, cs) {
            if (out < floorA) frontBelowCapA = true;
            frontCount++;
            usedSigner.push(holder);
            usedNonce.push(a.nonce);
        } catch {}
    }

    function advance(uint256 blocks, uint256 secs) external {
        blocks = bound(blocks, 1, 80);
        vm.warp(vm.getBlockTimestamp() + bound(secs, 0, 30 minutes));
        uint32 h = lc.tipHeight() + uint32(blocks);
        if (h >= 2_000_000) return;
        uint256 bond = lc.postBond(h); // read before prank: a view call would consume it
        vm.prank(actors[0]);
        uint64 id =
            lc.postCheckpoint{value: bond}(h, keccak256(abi.encode("b", h)), keccak256(abi.encode("root", h)), h);
        allCps.push(id);
        cpIds.push(id);
        vm.warp(vm.getBlockTimestamp() + lc.challengeWindow());
        lc.finalizeCheckpoint(id);
    }

    /// A checkpoint by `who` (actor 0 is the one earning fee shares), challenged by `ch`. True:
    /// answered and finalized. False: slashed, so `who` forfeits its pending fee shares.
    function cpDispute(uint256 who, uint256 ch, uint256 blocks, bool truthful) external {
        uint32 h = lc.tipHeight() + uint32(bound(blocks, 1, 80));
        if (h >= 2_000_000) return;
        uint256 bond = lc.postBond(h);
        uint256 chBond = lc.challengeBond();
        address poster = who % 2 == 0 ? actors[0] : _actor(who);
        vm.prank(poster);
        uint64 id =
            lc.postCheckpoint{value: bond}(h, keccak256(abi.encode("b", h)), keccak256(abi.encode("root", h)), h);
        allCps.push(id);
        // v0.11: committed or not (by the challenger's parity); an uncommitted seat may be taken over
        // by a committed caller in stage 1.
        _cpChallenge(id, _actor(ch), ch % 2 == 0, chBond);
        if (ch % 3 == 1 && !lc.checkpoint(id).challengerCommitted) {
            _cpChallenge(id, _actor(ch + 2), true, lc.challengeBond());
            takeoverCount++;
        }
        if (truthful) {
            verifier.setTrue(verifier.checkpointKey(lc.checkpointStatement(id)), true);
            vm.prank(_actor(ch + 1));
            lc.respondCheckpoint(id, hex"01");
            vm.warp(vm.getBlockTimestamp() + lc.challengeWindow());
            lc.finalizeCheckpoint(id);
            cpIds.push(id);
        } else {
            vm.warp(vm.getBlockTimestamp() + lc.respondWindow() + lc.lateRespondWindow() + 1);
            ZcashLightClient.Checkpoint memory c = lc.checkpoint(id);
            uint256 expected = lc.challengeBondOf(id) + (c.challengerCommitted ? lc.bondOf(id) / 2 : 0);
            uint256 before = lc.ethCredit(c.challenger);
            lc.slashCheckpoint(id);
            lcSlashCount++;
            if (c.challengerCommitted) committedSlashes++;
            else uncommittedSlashes++;
            if (lc.ethCredit(c.challenger) - before != expected) slashPayMismatch++;
        }
    }

    function _cpChallenge(uint64 id, address who, bool committed, uint256 value) internal {
        bytes32 s = keccak256(abi.encode("salt", id, who));
        if (committed) {
            bytes32 c = keccak256(abi.encode(lc.SCOPE_CP(), id, who, s)); // before the prank
            vm.prank(who);
            lc.commitChallenge(c);
            vm.roll(vm.getBlockNumber() + 1);
        }
        vm.prank(who);
        lc.challengeCheckpoint{value: value}(id, s);
    }

    /// Withdraw-ready fee shares of the last two payout weeks move to the poster's credit.
    function releaseFees(uint256 who, uint256 secs) external {
        vm.warp(vm.getBlockTimestamp() + bound(secs, 0, 4 days));
        uint256 w = lc.payoutWeek();
        if (w == 0) return;
        uint256[] memory ws = new uint256[](w > 1 ? 2 : 1);
        ws[0] = w - 1;
        if (w > 1) ws[1] = w - 2;
        try lc.releaseFeeShares(_actor(who), ws) {
            feeReleaseCount++;
        } catch {}
        vm.prank(_actor(who));
        lc.withdrawZzec(_actor(who));
    }

    function claim(uint256 fi, uint256 ci, uint8 lane, uint256 tagSeed, bool markTrue) external {
        if (fillIds.length == 0 || cpIds.length == 0) return;
        uint256 f = fillIds[fi % fillIds.length];
        // Mostly the newest anchor (deep enough), sometimes a random older one (often too shallow).
        uint64 cp = ci % 4 == 0 ? cpIds[ci % cpIds.length] : cpIds[cpIds.length - 1];
        lane = uint8(bound(lane, 0, 2));
        bytes32 tag = bytes32(uint256(keccak256(abi.encode("tag", tagSeed % 16))) % PALLAS_P); // small space → collisions get exercised
        bytes memory data = abi.encode(salt);
        if (markTrue) {
            try escrow.paymentStatement(f, cp, lane, tag, keccak256(data)) returns (
                IZcashProofVerifier.PaymentStatement memory st
            ) {
                verifier.setTrue(verifier.paymentKey(st), true);
            } catch {}
        }
        _claim(f, cp, lane, tag, data);
    }

    /// Claims as the filler; flags a `PaymentTagUsed` refusal of a tag that hasn't settled.
    function _claim(uint256 f, uint64 cp, uint8 lane, bytes32 tag, bytes memory data) internal returns (bool ok) {
        vm.prank(escrow.claimant(f));
        try escrow.claim(f, cp, lane, tag, data) {
            ok = true;
        } catch (bytes memory err) {
            if (bytes4(err) == P00rtalEscrowBase.PaymentTagUsed.selector && escrow.paymentTagFill(tag) == 0) {
                tagBlockedWhileUnsettled = true;
            }
        }
    }

    /// Squatting: claim fill `fi` citing the tag of another fill's claim (pending or settled).
    /// With `markTrue` the mock verifier attests the squatter's statement too (worst case: an
    /// unsound verifier or a duplicated leaf), so proven duplicates are exercised.
    function squat(uint256 fi, uint256 vi, uint256 ci, bool markTrue) external {
        if (fillIds.length < 2 || cpIds.length == 0) return;
        uint256 f = fillIds[fi % fillIds.length];
        P00rtalEscrowBase.Fill memory victim = escrow.getFill(fillIds[vi % fillIds.length]);
        if (victim.paymentTag == bytes32(0)) return;
        uint64 cp = ci % 4 == 0 ? cpIds[ci % cpIds.length] : cpIds[cpIds.length - 1];
        bytes memory data = abi.encode("squat", salt);
        if (markTrue) {
            try escrow.paymentStatement(f, cp, victim.lane, victim.paymentTag, keccak256(data)) returns (
                IZcashProofVerifier.PaymentStatement memory st
            ) {
                verifier.setTrue(verifier.paymentKey(st), true);
            } catch {}
        }
        if (_claim(f, cp, victim.lane, victim.paymentTag, data)) squatCount++;
    }

    /// Directed: reserve part of an open offer, advance to a deep-enough anchor, claim (true or not).
    function lifecycle(uint256 oi, uint256 who, uint8 lane, uint256 tagSeed, bool markTrue) external {
        if (orderIds.length == 0) return;
        bytes32 id = orderIds[oi % orderIds.length];
        uint256 avail = _x2().reservable(id);
        if (avail == 0) return;
        uint256 bond = escrow.fillBond();
        uint32 hp = _hPay(tagSeed);
        vm.prank(_actor(who));
        try escrow.reserve{value: bond}(id, avail, hp) returns (uint256 f) {
            _track(f);
            uint32 h = escrow.getFill(f).hPay + escrow.confirmations();
            if (h >= 2_000_000) return;
            uint256 cpBond = lc.postBond(h);
            vm.prank(actors[0]);
            uint64 cp =
                lc.postCheckpoint{value: cpBond}(h, keccak256(abi.encode("b", h)), keccak256(abi.encode("root", h)), h);
            allCps.push(cp);
            vm.warp(vm.getBlockTimestamp() + lc.challengeWindow());
            lc.finalizeCheckpoint(cp);
            cpIds.push(cp);
            lane = uint8(bound(lane, 0, 2));
            bytes32 tag = bytes32(uint256(keccak256(abi.encode("tag", tagSeed % 16))) % PALLAS_P);
            bytes memory data = abi.encode(salt);
            if (markTrue) {
                verifier.setTrue(verifier.paymentKey(escrow.paymentStatement(f, cp, lane, tag, keccak256(data))), true);
            }
            _claim(f, cp, lane, tag, data);
        } catch {}
    }

    /// Directed fast fill: reserve, anchor, front to another actor, which claims (true or not)
    /// and, with `settleNow`, settles after the challenge window.
    function frontLifecycle(uint256 oi, uint256 who, uint256 fr, uint256 tagSeed, bool markTrue, bool settleNow)
        external
    {
        if (orderIds.length == 0) return;
        bytes32 id = orderIds[oi % orderIds.length];
        uint256 avail = _x2().reservable(id);
        if (avail == 0) return;
        address filler = _actor(who);
        address fronter = _actor(fr);
        if (filler == fronter) fronter = _actor(fr + 1);
        uint256 bond = escrow.fillBond();
        uint32 hp = _hPay(tagSeed);
        vm.prank(filler);
        try escrow.reserve{value: bond}(id, avail, hp) returns (uint256 f) {
            _track(f);
            uint32 h = escrow.getFill(f).hPay + escrow.confirmations();
            if (h >= 2_000_000) return;
            uint256 cpBond = lc.postBond(h);
            vm.prank(actors[0]);
            uint64 cp =
                lc.postCheckpoint{value: cpBond}(h, keccak256(abi.encode("b", h)), keccak256(abi.encode("root", h)), h);
            allCps.push(cp);
            vm.warp(vm.getBlockTimestamp() + lc.challengeWindow());
            lc.finalizeCheckpoint(cp);
            cpIds.push(cp);
            (uint256 payout,,,,,,) = escrow.settlementAmounts(f);
            P00rtalEscrowBase.FrontAuth memory a = P00rtalEscrowBase.FrontAuth({
                fillId: f,
                fronter: fronter,
                asset: address(token),
                minOut: payout - payout / 100,
                nonce: ++salt,
                deadline: vm.getBlockTimestamp()
            });
            (uint8 v, bytes32 r, bytes32 s_) = vm.sign(keyOf[filler], _x2().frontDigest(a, filler));
            vm.prank(fronter);
            _x2().front(a, a.minOut, abi.encodePacked(r, s_, v), "");
            frontCount++;
            usedSigner.push(filler);
            usedNonce.push(a.nonce);
            bytes32 tag = bytes32(uint256(keccak256(abi.encode("front-tag", ++salt))) % PALLAS_P);
            bytes memory data = abi.encode(salt);
            if (markTrue) {
                verifier.setTrue(verifier.paymentKey(escrow.paymentStatement(f, cp, 1, tag, keccak256(data))), true);
            }
            if (!_claim(f, cp, 1, tag, data) || !settleNow) return;
            vm.warp(vm.getBlockTimestamp() + escrow.challengeWindow());
            this.finalize(fillIds.length - 1);
        } catch {}
    }

    /// Directed squat: two fills on one offer (honest, squatter), a deep anchor, then both claim
    /// the honest payment's tag in either order. The honest statement is true; the squatter's is
    /// false unless `squatTrue` (worst-case verifier). Later actions challenge/settle/void them.
    function squatLifecycle(uint256 oi, uint256 who, uint256 sq, uint8 lane, bool squatFirst, bool squatTrue) external {
        if (orderIds.length == 0) return;
        bytes32 id = orderIds[oi % orderIds.length];
        P00rtalEscrowBase.OrderState memory o = escrow.getOrder(id);
        uint256 avail = _x2().reservable(id);
        if (avail < 2 * o.minFill || avail < 2) return;
        uint256 bond = escrow.fillBond();
        uint256 half = avail / 2;
        uint32 hp = lc.tipHeight() + escrow.maxPayWindow();
        vm.prank(_actor(who));
        try escrow.reserve{value: bond}(id, half, hp) returns (uint256 hf) {
            _track(hf);
            vm.prank(_actor(sq));
            try escrow.reserve{value: bond}(id, _x2().reservable(id), hp) returns (uint256 sf) {
                _track(sf);
                uint32 hgt = escrow.getFill(sf).hPay + escrow.confirmations();
                if (hgt >= 2_000_000) return;
                uint256 cpBond = lc.postBond(hgt);
                vm.prank(actors[0]);
                uint64 cp = lc.postCheckpoint{value: cpBond}(
                    hgt, keccak256(abi.encode("b", hgt)), keccak256(abi.encode("root", hgt)), hgt
                );
                allCps.push(cp);
                vm.warp(vm.getBlockTimestamp() + lc.challengeWindow());
                lc.finalizeCheckpoint(cp);
                cpIds.push(cp);
                lane = uint8(bound(lane, 0, 2));
                bytes32 tag = bytes32(uint256(keccak256(abi.encode("squat-tag", ++salt))) % PALLAS_P);
                bytes memory hd = abi.encode("honest", salt);
                bytes memory sd = abi.encode("squat", salt);
                verifier.setTrue(verifier.paymentKey(escrow.paymentStatement(hf, cp, lane, tag, keccak256(hd))), true);
                if (squatTrue) {
                    verifier.setTrue(
                        verifier.paymentKey(escrow.paymentStatement(sf, cp, lane, tag, keccak256(sd))), true
                    );
                }
                if (squatFirst && _claim(sf, cp, lane, tag, sd)) squatCount++;
                _claim(hf, cp, lane, tag, hd);
                if (!squatFirst && _claim(sf, cp, lane, tag, sd)) squatCount++;
            } catch {}
        } catch {}
    }

    function challenge(uint256 fi, uint256 who) external {
        if (fillIds.length == 0) return;
        uint256 bond = escrow.challengeBond();
        uint256 f = fillIds[fi % fillIds.length];
        address a = _actor(who);
        // v0.11: even actors commit first (one block earlier), odd ones don't; a committed call on an
        // uncommitted seat in stage 1 is a takeover.
        bytes32 s = keccak256(abi.encode("salt", f, a));
        if (who % 2 == 0) {
            bytes32 c = keccak256(abi.encode(_x2().SCOPE_CLAIM(), f, a, s)); // before the prank
            vm.prank(a);
            _x2().commitChallenge(c);
            vm.roll(vm.getBlockNumber() + 1);
        }
        P00rtalEscrowBase.ClaimStatus was = escrow.getFill(f).claimStatus;
        vm.prank(a);
        try escrow.challengeClaim{value: bond}(f, s) {
            if (was == P00rtalEscrowBase.ClaimStatus.Challenged) takeoverCount++;
        } catch {}
    }

    function respond(uint256 fi, uint256 who) external {
        if (fillIds.length == 0) return;
        uint256 f = fillIds[fi % fillIds.length];
        P00rtalEscrowBase.Fill memory fill = escrow.getFill(f);
        bool open = fill.claimStatus == P00rtalEscrowBase.ClaimStatus.Challenged
            && vm.getBlockTimestamp() <= fill.challengedAt + escrow.respondWindow() + escrow.lateRespondWindow();
        vm.prank(_actor(who));
        try escrow.respondClaim(f, hex"01") {
            if (vm.getBlockTimestamp() > fill.challengedAt + escrow.respondWindow()) lateAnswerCount++;
        } catch (bytes memory err) {
            if (open && bytes4(err) == P00rtalEscrowBase.WindowClosed.selector) answerRefusedInsideWindow = true;
        }
    }

    function slash(uint256 fi, uint256 secs) external {
        if (fillIds.length == 0) return;
        vm.warp(vm.getBlockTimestamp() + bound(secs, 0, 80 hours));
        uint256 f = fillIds[fi % fillIds.length];
        P00rtalEscrowBase.Fill memory pre = escrow.getFill(f);
        uint64 at = pre.challengedAt;
        // v0.11: the challenger gets its own bond back, plus half of each fill bond only if committed.
        uint256 zb = escrow.totalFillBonds();
        uint256 eth0 = escrow.ethCredit(pre.challenger);
        uint256 z0 = escrow.zzecCredit(pre.challenger);
        uint256 chBond = escrow.claimChallengeBond(f);
        uint256 locked0 = escrow.totalLocked();
        bool chIsLocker = escrow.getOrder(pre.orderId).locker == pre.challenger;
        try escrow.slashClaim(f) {
            everReleased[f] = true;
            if (vm.getBlockTimestamp() <= at + escrow.respondWindow() + escrow.lateRespondWindow()) {
                slashedInsideWindow = true;
            }
            zb -= escrow.totalFillBonds(); // this fill's zZEC bond
            bool c = pre.challengerCommitted;
            if (c) committedSlashes++;
            else uncommittedSlashes++;
            uint256 eth = chBond + (c ? escrow.fillBond() / 2 : 0);
            // A challenger that is also the order's locker gets the released zZEC back too when the
            // order is cancelled or expired (`_release` unlocks it to the locker's credit).
            uint256 z = (c ? zb / 2 : 0) + (chIsLocker ? locked0 - escrow.totalLocked() : 0);
            if (escrow.ethCredit(pre.challenger) - eth0 != eth || escrow.zzecCredit(pre.challenger) - z0 != z) {
                slashPayMismatch++;
            }
        } catch {}
    }

    function finalize(uint256 fi) external {
        if (fillIds.length == 0) return;
        uint256 f = fillIds[fi % fillIds.length];
        (,,, uint256 premium, uint256 share,,) = escrow.settlementAmounts(f);
        try escrow.finalizeClaim(f) {
            P00rtalEscrowBase.Fill memory fill = escrow.getFill(f);
            if (fill.status == P00rtalEscrowBase.FillStatus.Settled) _checkShare(fill, premium, share);
            if (fill.status == P00rtalEscrowBase.FillStatus.Released) {
                everReleased[f] = true; // voided: its tag had settled another fill
                voidCount++;
                return;
            }
            everSettled[f] = true;
            settleCount++;
            if (tagSettledCount[fill.paymentTag] == 0) tags.push(fill.paymentTag);
            tagSettledCount[fill.paymentTag]++;
        } catch {}
    }

    function _checkShare(P00rtalEscrowBase.Fill memory fill, uint256 premium, uint256 share) internal {
        (uint16 bps,) = _x2().orderPremium(fill.orderId);
        uint16 capA = escrow.rewardPremiumCapBps();
        uint256 b = bps < capA ? bps : capA;
        uint256 want = (((fill.amount * b) / 10_000) * escrow.premiumShareBps()) / 10_000;
        if (share != want || premium != (fill.amount * bps) / 10_000) shareNotCappedAtA = true;
        if (bps > capA) settledAboveA++;
    }

    function expire(uint256 fi, uint256 secs) external {
        if (fillIds.length == 0) return;
        vm.warp(vm.getBlockTimestamp() + bound(secs, 0, 1 days));
        uint256 f = fillIds[fi % fillIds.length];
        try escrow.expireFill(f) {
            everReleased[f] = true;
        } catch {}
    }

    function withdraw(uint256 who) external {
        address a = _actor(who);
        vm.prank(a);
        escrow.withdrawEth(payable(a));
        vm.prank(a);
        escrow.withdrawZzec(a);
    }

    function flush() external {
        escrow.flushPool();
    }

    function fillCount() external view returns (uint256) {
        return fillIds.length;
    }

    function tagCount() external view returns (uint256) {
        return tags.length;
    }

    function allCpCount() external view returns (uint256) {
        return allCps.length;
    }
}

contract EscrowInvariants is Base {
    Handler internal h;
    uint256 internal systemZzec;

    function setUp() public override {
        late = LATE; // C-1 on: answers may land in stage 2
        capA = 500; // v0.10: premiums up to Cap B = 25% are negotiable, Cap A = 5% is shared
        capB = 2_500;
        super.setUp();
        h = new Handler(token, lc, escrow, verifier);
        targetContract(address(h));
        systemZzec = _systemZzec();
    }

    /// zZEC held by the actors, the escrow and the light client: nothing mints or burns it and
    /// no handler action sends it anywhere else, so every move (fronts included) is internal.
    function _systemZzec() internal view returns (uint256 t) {
        for (uint256 i; i < 4; ++i) {
            t += token.balanceOf(h.actors(i));
        }
        t += token.balanceOf(address(escrow)) + token.balanceOf(address(lc));
    }

    /// Total zZEC is conserved: a front moves exactly what it pays, from fronter to holder.
    /// v0.10: the routed share (the points base) never counts a premium above Cap A, and no
    /// front ever pays below the A floor, with premiums up to Cap B.
    function invariant_premium_share_and_front_capped_at_a() public view {
        assertFalse(h.shareNotCappedAtA(), "a settled share above the share at A");
        assertFalse(h.frontBelowCapA(), "a front below the A floor");
    }

    function invariant_total_zzec_conserved() public view {
        assertEq(_systemZzec(), systemZzec);
    }

    /// A fill's beneficiary, and so its binding (the Zcash memo), never change, fronted or not.
    function invariant_beneficiary_and_binding_never_change() public view {
        uint256 n = h.fillCount();
        for (uint256 i; i < n; ++i) {
            uint256 f = h.fillIds(i);
            assertEq(escrow.getFill(f).beneficiary, h.beneficiaryAtReserve(f));
            assertEq(escrow.fillBinding(f), h.bindingAtReserve(f));
        }
    }

    /// Every nonce an intent or front used stays used, and no intent ran twice.
    function invariant_nonces_never_reusable() public view {
        assertFalse(h.nonceReused());
        uint256 n = h.usedCount();
        for (uint256 i; i < n; ++i) {
            assertTrue(_x2().frontNonceUsed(h.usedSigner(i), h.usedNonce(i)));
        }
    }

    uint256 internal runsWithSettle;

    function afterInvariant() external {
        if (h.settleCount() > 0) runsWithSettle++;
        if (vm.envOr("P00R_INV_STATS", false)) {
            vm.writeLine(
                "out/inv-stats.txt",
                string.concat(
                    vm.toString(h.settleCount()),
                    " settled, ",
                    vm.toString(h.squatCount()),
                    " squats, ",
                    vm.toString(h.voidCount()),
                    " voided, ",
                    vm.toString(h.lcSlashCount()),
                    " checkpoint slashes, ",
                    vm.toString(h.feeReleaseCount()),
                    " fee-share releases, ",
                    vm.toString(h.frontCount()),
                    " fronts, ",
                    vm.toString(h.intentCount()),
                    " intents, ",
                    vm.toString(h.committedSlashes()),
                    " committed and ",
                    vm.toString(h.uncommittedSlashes()),
                    " uncommitted slashes, ",
                    vm.toString(h.takeoverCount()),
                    " takeovers"
                )
            );
        }
    }

    /// zZEC held by the escrow always equals open locks + unwithdrawn credits + the header-pool
    /// share + the zZEC bonds of live fills (no leak, no shortfall), and the bond total is exactly
    /// the sum of the live fills' bonds.
    function invariant_zzec_custody_exact() public view {
        assertEq(
            token.balanceOf(address(escrow)),
            escrow.totalLocked() + escrow.totalZzecCredit() + escrow.poolDue() + escrow.totalFillBonds()
        );
        uint256 live;
        uint256 n = h.fillCount();
        for (uint256 i; i < n; ++i) {
            P00rtalEscrowBase.Fill memory f = escrow.getFill(h.fillIds(i));
            if (f.status == P00rtalEscrowBase.FillStatus.Reserved) live += escrow.fillZzecBond(f.amount);
        }
        assertEq(escrow.totalFillBonds(), live);
    }

    /// ETH held by the escrow covers credits plus bonds of live claims.
    function invariant_eth_solvent() public view {
        assertGe(address(escrow).balance, escrow.totalEthCredit() + escrow.burnedEth());
    }

    /// Light-client zZEC custody: pool + credits + fee shares waiting for their payout week.
    function invariant_lc_custody() public view {
        assertEq(token.balanceOf(address(lc)), lc.pool() + lc.totalZzecCredit() + lc.totalFeeSharePending());
        assertGe(address(lc).balance, lc.totalEthCredit() + lc.burnedEth());
    }

    /// Light-client ETH is exact: credits + burned + the bonds of every live checkpoint (and of
    /// its open challenge). A bond paid twice, lost, or burned and paid shows here.
    function invariant_lc_eth_custody_exact() public view {
        uint256 live;
        uint256 n = h.allCpCount();
        for (uint256 i; i < n; ++i) {
            ZcashLightClient.Status st = lc.checkpoint(h.allCps(i)).status;
            uint64 id = h.allCps(i);
            if (st == ZcashLightClient.Status.Pending || st == ZcashLightClient.Status.Proven) {
                live += lc.bondOf(id);
            } else if (st == ZcashLightClient.Status.Challenged) {
                live += lc.bondOf(id) + lc.challengeBondOf(id);
            }
        }
        assertEq(address(lc).balance, lc.totalEthCredit() + lc.burnedEth() + live);
    }

    /// A fill is never both settled and released, and settled fills stay settled.
    function invariant_single_outcome_per_fill() public view {
        uint256 n = h.fillCount();
        for (uint256 i; i < n; ++i) {
            uint256 f = h.fillIds(i);
            assertFalse(h.everSettled(f) && h.everReleased(f));
            if (h.everSettled(f)) {
                assertEq(uint8(escrow.getFill(f).status), uint8(P00rtalEscrowBase.FillStatus.Settled));
            }
        }
    }

    /// Each fill of an order pays its own receiver: leaves are never assigned twice.
    function invariant_leaf_assigned_once() public view {
        assertFalse(h.leafReused());
    }

    /// One Zcash payment never settles two fills, and the escrow's record names that fill.
    function invariant_payment_settles_once() public view {
        uint256 n = h.tagCount();
        for (uint256 i; i < n; ++i) {
            bytes32 tag = h.tags(i);
            assertEq(h.tagSettledCount(tag), 1);
            uint256 f = escrow.paymentTagFill(tag);
            assertEq(uint8(escrow.getFill(f).status), uint8(P00rtalEscrowBase.FillStatus.Settled));
            assertEq(escrow.getFill(f).paymentTag, tag);
        }
        uint256 m = h.fillCount();
        for (uint256 i; i < m; ++i) {
            uint256 f = h.fillIds(i);
            if (h.everSettled(f)) assertEq(escrow.paymentTagFill(escrow.getFill(f).paymentTag), f);
        }
    }

    /// A pending claim never blocks another claim of the same payment (tag squatting).
    function invariant_pending_claim_never_blocks_tag() public view {
        assertFalse(h.tagBlockedWhileUnsettled());
    }

    /// ETH held equals credits plus the bonds still at stake: each live fill's bond and each
    /// open challenge's bond. Exact, so a bond lost or paid twice on any path (void included) shows.
    /// C-1: no claim is slashed while an answer may still land (stage 1 + stage 2), and no answer
    /// inside that window is refused for timing. So an honest claim answered in time is never slashed.
    function invariant_no_slash_inside_answer_window() public view {
        assertFalse(h.slashedInsideWindow(), "slashed inside stage 1 + stage 2");
        assertFalse(h.answerRefusedInsideWindow(), "an in-window answer was refused");
    }

    /// C-5 / N-5: no checkpoint finalizes before its own challenge window has passed (no fast
    /// finality from a self-challenge answered at once).
    function invariant_finality_never_skips_challenge_window() public view {
        uint256 n = h.allCpCount();
        for (uint256 i; i < n; ++i) {
            ZcashLightClient.Checkpoint memory c = lc.checkpoint(h.allCps(i));
            if (c.status == ZcashLightClient.Status.Final) {
                assertGe(c.finalizedAt, c.postedAt + lc.challengeWindow(), "finalized inside its window");
            }
        }
    }

    // v0.08: the C-5 queues replaced the per-checkpoint anchored value; their invariants run with
    // the caps on in test/audit/QueueInvariants.t.sol.

    /// v0.11 seat rule (§2.2.6 (a)): every slash, of a claim or a checkpoint, paid its challenger its
    /// own bond back plus half of each bond only if the challenger had committed.
    function invariant_slash_pays_only_a_committed_challenger() public view {
        assertEq(h.slashPayMismatch(), 0);
    }

    function invariant_eth_custody_exact() public view {
        uint256 live;
        uint256 n = h.fillCount();
        for (uint256 i; i < n; ++i) {
            P00rtalEscrowBase.Fill memory f = escrow.getFill(h.fillIds(i));
            if (f.status != P00rtalEscrowBase.FillStatus.Reserved) continue;
            live += escrow.fillBond();
            if (f.claimStatus == P00rtalEscrowBase.ClaimStatus.Challenged) {
                live += escrow.claimChallengeBond(h.fillIds(i));
            }
        }
        assertEq(address(escrow).balance, escrow.totalEthCredit() + escrow.burnedEth() + live);
    }
}
