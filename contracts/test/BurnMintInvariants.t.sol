// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {BurnMintBase} from "./BurnMintBase.sol";
import {ZZEC} from "../src/ZZEC.sol";
import {BurnMint} from "../src/BurnMint.sol";
import {ZcashLightClient} from "../src/ZcashLightClient.sol";
import {MockZcashProofVerifier} from "./mocks/MockZcashProofVerifier.sol";

/// Drives the mint with real burns, lies (new tags and swapped recipients), exact copies,
/// challenges of honest claims and their answers, slashes, finalizations, checkpoints, cap raises
/// and time. Watchers are honest: every lie is challenged as soon as it is posted.
contract BurnMintHandler is Test {
    BurnMint internal bm;
    ZcashLightClient internal lc;
    MockZcashProofVerifier internal verifier;
    address internal governance;

    address internal constant POSTER = address(0xB0B);
    address internal constant WATCHER = address(0xCA7);
    address internal constant LIAR = address(0xBAD);
    /// v0.11: a second watcher that takes an uncommitted seat over with a commitment.
    address internal constant TAKER = address(0xCA8);
    bytes32 internal constant CH_SALT = keccak256("p00rtal.test.challenge.salt");
    uint256 public committedSlashes;
    uint256 public uncommittedSlashes;
    uint256 public takeovers;
    /// Slashes whose payout to the challenger differed from the seat rule (must stay 0).
    uint256 public slashPayMismatch;
    uint32 internal tipH;
    uint256 internal nonceSeq;

    uint256[] public ids;
    mapping(uint256 => bool) public honest; // the claim's statement is true
    // Ghost Zcash: the real burns, by payment tag.
    bytes32[] public realTags;
    mapping(bytes32 => uint256) public realAmount;
    mapping(bytes32 => address) public realRecipient;
    mapping(bytes32 => uint256) public realNonce;
    uint256 public realBurned;
    // Acceptance order and what the queues looked like then.
    uint256[] public accepted;
    mapping(uint256 => uint256) public dayCapAtAccept;
    mapping(uint256 => uint256) public parentHeight;

    constructor(BurnMint bm_, MockZcashProofVerifier v, address gov) {
        bm = bm_;
        lc = bm_.lightClient();
        verifier = v;
        governance = gov;
        tipH = lc.tipHeight();
        vm.deal(POSTER, 1e9 ether);
        vm.deal(WATCHER, 1e9 ether);
        vm.deal(LIAR, 1e9 ether);
        vm.deal(TAKER, 1e9 ether);
        vm.deal(address(this), 1e9 ether);
    }

    function _commitMintChallenge(address who, uint256 id) internal {
        bytes32 c = keccak256(abi.encode(bm.SCOPE_MINT(), id, who, CH_SALT)); // before the prank
        vm.prank(who);
        bm.commitChallenge(c);
        vm.roll(vm.getBlockNumber() + 1);
    }

    function idCount() external view returns (uint256) {
        return ids.length;
    }

    function acceptedCount() external view returns (uint256) {
        return accepted.length;
    }

    function realCount() external view returns (uint256) {
        return realTags.length;
    }

    function _claim(address who, address recipient, uint256 amount, uint256 nonce, bytes32 tag)
        internal
        returns (uint256 id)
    {
        uint64 cp = lc.tipId();
        uint256 bond = bm.mintBond();
        vm.prank(who);
        id = bm.claimMint{value: bond}(cp, 1, recipient, amount, nonce, tag, hex"01");
        ids.push(id);
    }

    function _markTrue(uint256 id) internal {
        verifier.setTrue(verifier.paymentKey(bm.mintStatement(id)), true);
        honest[id] = true;
    }

    // ------------------------------------------------------------------ actions

    /// A real burn on Zcash, claimed honestly.
    function burn(uint256 amountSeed, uint256 recipientSeed) external {
        uint256 amount = bound(amountSeed, 1, bm.maxMint());
        address recipient = address(uint160(bound(recipientSeed, 1, 8) + 0x1000));
        bytes32 tag = bytes32(uint256(keccak256(abi.encode("tag", realTags.length))) % (bm.PALLAS_P() - 1) + 1);
        uint256 nonce = ++nonceSeq;
        realTags.push(tag);
        realAmount[tag] = amount;
        realRecipient[tag] = recipient;
        realNonce[tag] = nonce;
        realBurned += amount;
        uint256 id = _claim(POSTER, recipient, amount, nonce, tag);
        _markTrue(id);
    }

    /// A false claim: a note that was never burned, or a real burn to the liar (memo swapped).
    /// The watcher challenges it at once.
    function lie(uint256 amountSeed, uint256 tagSeed, bool swap) external {
        uint256 amount = bound(amountSeed, 1, bm.maxMint());
        bytes32 tag;
        if (swap && realTags.length > 0) {
            tag = realTags[tagSeed % realTags.length];
            if (bm.mintOfTag(tag) != 0) return; // refused anyway
            amount = realAmount[tag];
        } else {
            tag = bytes32(uint256(keccak256(abi.encode("fake", tagSeed))) % (bm.PALLAS_P() - 1) + 1);
            if (realAmount[tag] != 0 || bm.mintOfTag(tag) != 0) return;
        }
        uint256 id = _claim(LIAR, LIAR, amount, ++nonceSeq, tag);
        uint256 b = bm.challengeBond();
        // v0.11: two in three challenges committed; an uncommitted seat is taken over half the time.
        bool commit = tagSeed % 3 != 0;
        if (commit) _commitMintChallenge(WATCHER, id);
        vm.prank(WATCHER);
        bm.challengeMint{value: b}(id, CH_SALT);
        if (!commit && tagSeed % 2 == 0) {
            _commitMintChallenge(TAKER, id);
            uint256 tb = bm.challengeBond(); // read before the prank: a view call would take it
            vm.prank(TAKER);
            bm.challengeMint{value: tb}(id, CH_SALT);
            takeovers++;
        }
    }

    /// An exact copy of an honest claim (a true statement for another claim id).
    function copy(uint256 seed) external {
        if (realTags.length == 0) return;
        bytes32 tag = realTags[seed % realTags.length];
        if (bm.mintOfTag(tag) != 0) return;
        uint256 id = _claim(LIAR, realRecipient[tag], realAmount[tag], realNonce[tag], tag);
        _markTrue(id);
    }

    /// A griefer challenges an honest pending claim.
    function challengeHonest(uint256 seed) external {
        if (ids.length == 0) return;
        uint256 id = ids[seed % ids.length];
        BurnMint.Mint memory m = bm.getMint(id);
        if (!honest[id] || m.status != BurnMint.Status.Pending || block.timestamp >= m.postedAt + bm.challengeWindow())
        {
            return;
        }
        uint256 b = bm.challengeBond();
        _commitMintChallenge(LIAR, id);
        vm.prank(LIAR);
        bm.challengeMint{value: b}(id, CH_SALT);
    }

    function respond(uint256 seed) external {
        if (ids.length == 0) return;
        uint256 id = ids[seed % ids.length];
        BurnMint.Mint memory m = bm.getMint(id);
        if (m.status != BurnMint.Status.Challenged) return;
        if (block.timestamp > m.challengedAt + bm.respondWindow() + bm.lateRespondWindow()) return;
        if (!honest[id]) {
            vm.expectRevert(BurnMint.InvalidProof.selector);
        }
        bm.respondMint(id, hex"01");
    }

    function slash(uint256 seed) external {
        if (ids.length == 0) return;
        uint256 id = ids[seed % ids.length];
        BurnMint.Mint memory m = bm.getMint(id);
        if (m.status != BurnMint.Status.Challenged) return;
        if (block.timestamp <= m.challengedAt + bm.respondWindow() + bm.lateRespondWindow()) return;
        uint256 expected = bm.challengeBondOf(id) + (m.challengerCommitted ? bm.mintBond() / 2 : 0);
        uint256 before = bm.ethCredit(m.challenger);
        bm.slashMint(id);
        if (m.challengerCommitted) committedSlashes++;
        else uncommittedSlashes++;
        if (bm.ethCredit(m.challenger) - before != expected) slashPayMismatch++;
    }

    /// A keeper: tries to finalize every claim, starting at a random one.
    function finalize(uint256 seed) external {
        uint256 n = ids.length;
        for (uint256 k; k < n; ++k) {
            _finalize(ids[(seed % n + k) % n]);
        }
    }

    function _finalize(uint256 id) internal {
        BurnMint.Status before = bm.getMint(id).status;
        if (before != BurnMint.Status.Pending && before != BurnMint.Status.Proven && before != BurnMint.Status.Queued) {
            return;
        }
        uint256 dayCap = bm.dayCapacity();
        try bm.finalizeMint(id) {
            BurnMint.Mint memory m = bm.getMint(id);
            if (before != BurnMint.Status.Queued && m.status != BurnMint.Status.Voided) {
                accepted.push(id);
                dayCapAtAccept[id] = dayCap;
                (uint32 h,,) = lc.finalCheckpoint(m.checkpointId);
                parentHeight[id] = h - lc.anchorBlocks(m.checkpointId);
            }
        } catch {}
    }

    function warp(uint256 dt) external {
        vm.warp(block.timestamp + bound(dt, 1, 2 days));
    }

    function advance(uint256 blocks) external {
        uint32 n = uint32(bound(blocks, 1, 400));
        tipH += n;
        uint256 bond = lc.postBond(tipH);
        uint64 id = lc.postCheckpoint{value: bond}(
            tipH, keccak256(abi.encode("b", tipH)), keccak256(abi.encode("r", tipH)), tipH
        );
        vm.warp(block.timestamp + lc.challengeWindow());
        lc.finalizeCheckpoint(id);
    }

    function raise(uint256 stepSeed) external {
        uint256 cur = bm.dailyMintCap();
        uint256 cap = cur * bound(stepSeed, 2, 10);
        if (cap > bm.maxDailyMintCap()) cap = bm.maxDailyMintCap();
        if (cap <= cur) return;
        (, uint64 eta) = bm.pendingDailyMintCap();
        if (eta != 0) return;
        vm.prank(governance);
        bm.queueDailyMintCap(cap);
        vm.warp(block.timestamp + bm.mintCapDelay());
        bm.executeDailyMintCap();
    }
}

contract BurnMintInvariants is BurnMintBase {
    BurnMintHandler internal h;

    function setUp() public override {
        super.setUp();
        h = new BurnMintHandler(bm, verifier, governance);
        targetContract(address(h));
        bytes4[] memory sel = new bytes4[](10);
        sel[0] = BurnMintHandler.burn.selector;
        sel[1] = BurnMintHandler.lie.selector;
        sel[2] = BurnMintHandler.copy.selector;
        sel[3] = BurnMintHandler.challengeHonest.selector;
        sel[4] = BurnMintHandler.respond.selector;
        sel[5] = BurnMintHandler.slash.selector;
        sel[6] = BurnMintHandler.finalize.selector;
        sel[7] = BurnMintHandler.warp.selector;
        sel[8] = BurnMintHandler.advance.selector;
        sel[9] = BurnMintHandler.raise.selector;
        targetSelector(FuzzSelector({addr: address(h), selectors: sel}));
    }

    /// supply == minted, burned == minted + queued, and burned <= the ZEC really burned.
    function invariant_supply_equals_burned() public view {
        _supplyHolds();
        assertLe(bm.totalBurned(), h.realBurned(), "accepted more than was burned");
    }

    /// Each real burn mints at most once, exactly its amount, to its memo's recipient; nothing
    /// else ever mints.
    function invariant_no_double_mint() public view {
        uint256 n = h.idCount();
        uint256 sum;
        for (uint256 i; i < n; ++i) {
            BurnMint.Mint memory m = bm.getMint(h.ids(i));
            if (m.status != BurnMint.Status.Minted && m.status != BurnMint.Status.Queued) continue;
            assertEq(bm.mintOfTag(m.paymentTag), h.ids(i), "two accepted claims for one tag");
            assertEq(m.amount, h.realAmount(m.paymentTag), "minted another amount than burned");
            assertEq(m.recipient, h.realRecipient(m.paymentTag), "minted to someone the memo doesn't name");
            if (m.status == BurnMint.Status.Minted) sum += m.amount;
        }
        assertEq(sum, bm.totalMinted());
    }

    /// The caps: mints accepted from any acceptance on, and minted, fit the daily capacity since
    /// then plus one day's cap; and mints anchored above any height fit κ of the PoW above it.
    function invariant_caps_never_exceeded() public view {
        uint256 n = h.acceptedCount();
        uint256 dayNow = bm.dayCapacity();
        uint256 cap = bm.dailyMintCap();
        uint256 powNow = bm.capacityAt(uint256(lc.tipHeight()) + DEPTH);
        for (uint256 k; k < n; ++k) {
            uint256 idk = h.accepted(k);
            uint256 sumDay;
            uint256 sumPow;
            for (uint256 j = k; j < n; ++j) {
                BurnMint.Mint memory m = bm.getMint(h.accepted(j));
                if (m.status == BurnMint.Status.Minted) sumDay += m.amount;
            }
            for (uint256 j; j < n; ++j) {
                uint256 idj = h.accepted(j);
                BurnMint.Mint memory m = bm.getMint(idj);
                if (m.status == BurnMint.Status.Minted && h.parentHeight(idj) >= h.parentHeight(idk)) {
                    sumPow += m.amount;
                }
            }
            assertLe(sumDay, dayNow - h.dayCapAtAccept(idk) + cap, "daily cap exceeded");
            assertLe(sumPow, powNow - bm.capacityAt(h.parentHeight(idk)), "PoW cap exceeded");
        }
    }

    /// FIFO: places grow in acceptance order, so a later mint is never ready before an earlier one.
    function invariant_fifo_order() public view {
        uint256 n = h.acceptedCount();
        uint256 dayNow = bm.dayCapacity();
        uint256 powNow = bm.capacityAt(uint256(lc.tipHeight()) + DEPTH);
        uint256 prevA;
        uint256 prevD;
        bool laterMinted;
        for (uint256 k = n; k > 0; --k) {
            BurnMint.Mint memory m = bm.getMint(h.accepted(k - 1));
            if (laterMinted) {
                assertLe(m.anchorEnd, powNow, "an earlier mint blocked while a later one minted");
                assertLe(m.dayEnd, dayNow, "an earlier mint blocked while a later one minted");
            }
            if (m.status == BurnMint.Status.Minted) laterMinted = true;
        }
        for (uint256 k; k < n; ++k) {
            BurnMint.Mint memory m = bm.getMint(h.accepted(k));
            assertGt(m.anchorEnd, prevA, "PoW places out of order");
            assertGt(m.dayEnd, prevD, "daily places out of order");
            prevA = m.anchorEnd;
            prevD = m.dayEnd;
        }
        assertEq(bm.anchorQueue(), prevA);
        assertEq(bm.dayQueue(), prevD);
    }

    /// ETH: the contract holds every credit, bond and live challenge, plus what was burned.
    function invariant_eth_solvent() public view {
        assertGe(address(bm).balance, bm.totalEthCredit() + bm.burnedEth(), "insolvent");
    }

    /// v0.11 seat rule: a slash pays the challenger half the mint bond only when it committed.
    function invariant_slash_pays_only_a_committed_challenger() public view {
        assertEq(h.slashPayMismatch(), 0);
    }

    /// Seat-rule coverage per run, as a note line for `tools/stats/invgate.py` (P00R_INV_STATS=true).
    function afterInvariant() external {
        if (!vm.envOr("P00R_INV_STATS", false)) return;
        vm.writeLine(
            "out/inv-stats.txt",
            string.concat(
                "BurnMintInvariants #seats committedSlashes=",
                vm.toString(h.committedSlashes()),
                " uncommittedSlashes=",
                vm.toString(h.uncommittedSlashes()),
                " takeovers=",
                vm.toString(h.takeovers())
            )
        );
    }

    /// ETH is exact: credits + burned + the bonds of every live claim and its live challenge. A
    /// takeover's refunded bond, paid twice or lost, shows here.
    function invariant_eth_custody_exact() public view {
        uint256 live;
        uint256 n = h.idCount();
        for (uint256 i; i < n; ++i) {
            uint256 id = h.ids(i);
            BurnMint.Status st = bm.getMint(id).status;
            if (st == BurnMint.Status.Pending || st == BurnMint.Status.Proven) live += bm.mintBond();
            else if (st == BurnMint.Status.Challenged) live += bm.mintBond() + bm.challengeBondOf(id);
        }
        assertEq(address(bm).balance, bm.totalEthCredit() + bm.burnedEth() + live);
    }
}
