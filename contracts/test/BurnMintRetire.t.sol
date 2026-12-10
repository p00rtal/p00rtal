// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {BurnMintBase} from "./BurnMintBase.sol";
import {BurnMint} from "../src/BurnMint.sol";
import {BurnMintTally} from "../src/BurnMintTally.sol";
import {ZZEC} from "../src/ZZEC.sol";
import {ZcashLightClient} from "../src/ZcashLightClient.sol";
import {EntrySwitch} from "../src/EntrySwitch.sol";
import {WorkRootPublisher} from "../src/WorkRootPublisher.sol";
import {IEntrySwitch} from "../src/interfaces/IEntrySwitch.sol";
import {MockRetireVerifier} from "./mocks/MockRetireVerifier.sol";

/// v0.11 items 7, 8, 10, 11: the snapshot, the switch's MINT and ZCASH scopes, retirement's
/// effects, the honest tally and migration into a successor (SPEC-contracts-v0.11 §2.4.4–2.4.6).
abstract contract RetireBase is BurnMintBase {
    MockRetireVerifier internal rv;
    EntrySwitch internal sw;
    address internal safe = makeAddr("switch-safe");

    function setUp() public virtual override {
        vm.warp(1_800_000_000);
        rv = new MockRetireVerifier();
        verifier = rv;
        uint256 n0 = vm.getNonce(address(this));
        WorkRootPublisher roots = new WorkRootPublisher(makeAddr("publisher")); // n0
        sw = new EntrySwitch(safe, roots, computeCreateAddress(address(this), n0 + 4)); // n0 + 1
        BurnMint.Params memory p = _params();
        p.entrySwitch = IEntrySwitch(address(sw));
        _deploy(p); // token n0 + 2, light client n0 + 3, mint n0 + 4
        assertEq(address(bm), computeCreateAddress(address(this), n0 + 4));
        vm.deal(poster, 100 ether);
        vm.deal(mallory, 100 ether);
        vm.deal(watcher, 100 ether);
        vm.deal(cpPoster, 100 ether);
        _advance(100);
    }

    /// A checkpoint at `height` with its own hash and root (a sibling of another at that height).
    function _postAs(uint32 height, bytes32 salt) internal returns (uint64 id) {
        uint256 bond = lc.postBond(height);
        vm.prank(cpPoster);
        id = lc.postCheckpoint{value: bond}(
            height, keccak256(abi.encode("blk", height, salt)), keccak256(abi.encode("root", height, salt)), height
        );
    }

    function _prove(uint64 id) internal {
        rv.setTrue(rv.checkpointKey(lc.checkpointStatement(id)), true);
        lc.proveCheckpoint(id, PROOF);
    }

    /// Two proven siblings `blocks` above the tip; the first finalizes. Returns both and their parent.
    function _conflict(uint32 blocks) internal returns (uint64 a, uint64 b, uint64 parent) {
        parent = _tipId();
        uint32 h = tipH + blocks;
        a = _postAs(h, "A");
        b = _postAs(h, "B");
        _prove(a);
        _prove(b);
        vm.warp(vm.getBlockTimestamp() + CP_WINDOW);
        lc.finalizeCheckpoint(a);
        tipH = h;
    }

    function _retire(uint64 a, uint64 b) internal {
        lc.retire(1, abi.encode(a, b), ""); // CONFLICT (a literal: `expectRevert` catches the next call)
    }

    /// A Lane P mint of `amount` to `to` on checkpoint `cp`, accepted and minted.
    function _minted(address to, uint256 amount, uint64 cp, bytes32 tag) internal returns (uint256 id) {
        id = _claim(poster, cp, 1, to, amount, 7, _tag(tag));
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        assertTrue(bm.finalizeMint(id));
    }

    /// A Lane P claim on the tip that must revert with `sel` (the tip is read first, since
    /// `expectRevert` catches the next call).
    function _claimReverts(bytes4 sel, address r, uint256 amount, bytes32 tag) internal {
        uint64 cp = _tipId();
        vm.prank(poster);
        vm.expectRevert(sel);
        bm.claimMint{value: BOND}(cp, 1, r, amount, 7, tag, PROOF);
    }

    function _trigger(uint8 scope) internal {
        vm.prank(safe);
        sw.trigger(scope, keccak256("advisory"));
    }
}

contract BurnMintRetireTest is RetireBase {
    // ------------------------------------------------------------------ the switch (B9)

    function test_mint_trigger_takes_the_snapshot_and_pauses_claims_and_mints() public {
        uint256 m1 = _minted(alice, 2e7, _tipId(), "m1");
        uint256 q = _claim(alice, 3e7, _tag("q"));
        vm.warp(vm.getBlockTimestamp() + WINDOW - 1 hours); // q's window has an hour left
        _trigger(1); // MINT
        uint256 t0 = vm.getBlockTimestamp();
        BurnMint.Snap memory sn = bm.snapshotInfo();
        assertEq(sn.epoch, 1);
        assertEq(sn.snapBlock, block.number);
        assertEq(sn.lastMintId, q);
        assertEq(bm.snapTotalMinted(), 2e7);
        assertEq(bm.snapTotalQueued(), 0, "q is not yet accepted");
        assertEq(bm.snapSupply(), 2e7);
        assertEq(zz.epoch(), 1, "zZEC opened its clean epoch");
        assertEq(zz.cleanBalanceOf(alice), 2e7);
        assertEq(uint8(_status(m1)), uint8(BurnMint.Status.Minted));
        // Claims and mints stop; challenges, responses and withdrawals run.
        _claimReverts(BurnMint.EntriesPaused.selector, alice, 1e7, _tag("late"));
        _challenge(q);
        assertEq(uint8(_status(q)), uint8(BurnMint.Status.Challenged), "challenges run under the pause");
        _real(q);
        bm.respondMint(q, PROOF);
        vm.expectRevert(BurnMint.EntriesPaused.selector);
        bm.finalizeMint(q);
        vm.prank(poster);
        bm.withdrawEth(payable(poster));
        // W0 passes unratified: mints resume, and no second snapshot ever.
        vm.warp(t0 + 1 days);
        assertTrue(bm.finalizeMint(q));
        assertEq(zz.cleanBalanceOf(alice), 2e7);
        assertEq(zz.balanceOf(alice), 2e7, "after the snapshot: credited, not minted (item 95 (b))");
        assertEq(bm.successorCredit(alice), 3e7);
        vm.warp(t0 + 1 days + 30 days); // T4: the budget refills 30 days after the pause ended
        vm.roll(block.number + 1);
        _trigger(1);
        assertEq(bm.snapshotInfo().snapBlock, sn.snapBlock);
        _supplyHolds();
    }

    function test_zcash_scope_also_stops_mints_but_takes_no_snapshot() public {
        uint256 q = _claim(alice, 3e7, _tag("q"));
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        _trigger(2); // ZCASH
        assertEq(bm.epoch(), 0);
        vm.expectRevert(BurnMint.EntriesPaused.selector);
        bm.finalizeMint(q);
        _trigger(0); // CHAIN: not BurnMint's scope
        vm.prank(safe);
        sw.lift(2);
        assertTrue(bm.finalizeMint(q));
    }

    function test_only_the_switch_takes_the_trigger_snapshot() public {
        vm.expectRevert(BurnMint.NotSwitch.selector);
        bm.onSwitchTrigger();
        vm.expectRevert(BurnMint.BadStatus.selector);
        bm.snapshotOnRetire(); // not retired
    }

    // ------------------------------------------------------------------ retirement and the tally

    function test_retirement_voids_above_last_good_and_mints_the_rest() public {
        uint64 good = _tipId();
        uint256 honestQ = _claim(alice, 2e7, _tag("honest-queued"));
        (uint64 a, uint64 b, uint64 parent) = _conflict(50);
        assertEq(parent, good);
        uint256 forgedP = _claim(poster, a, 1, mallory, 3e7, 7, _tag("forged-pending"));
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        _retire(a, b);
        (uint64 lg, uint32 lgh) = lc.lastGood();
        assertEq(lg, good);
        assertTrue(lc.isAnchorUsable(good));
        assertFalse(lc.isAnchorUsable(a));
        // No new claims above lastGood (item 95 (b): at or below it they are taken, and credited).
        _claimReverts(BurnMint.Retired.selector, alice, 1e7, _tag("new"));
        // The first call takes the lazy snapshot and does nothing more.
        assertFalse(bm.finalizeMint(honestQ));
        assertEq(bm.epoch(), 1);
        assertEq(uint8(_status(honestQ)), uint8(BurnMint.Status.Pending));
        vm.expectRevert(BurnMint.TooEarly.selector);
        bm.finalizeMint(honestQ); // the snapshot's own block
        vm.roll(block.number + 1);
        assertTrue(bm.finalizeMint(honestQ), "anchored at lastGood: mints");
        uint256 credit = bm.ethCredit(poster);
        assertFalse(bm.finalizeMint(forgedP));
        assertEq(uint8(_status(forgedP)), uint8(BurnMint.Status.Voided), "anchored above lastGood");
        assertEq(bm.ethCredit(poster), credit + BOND, "its bond comes back");
        assertEq(lgh, lc.checkpoint(good).height);
        _supplyHolds();
    }

    function test_a_queued_mint_above_last_good_moves_to_voided_on_retire() public {
        (uint64 a, uint64 b,) = _conflict(50);
        // Room in the PoW queue only for the first; the second waits queued.
        uint256 q1 = _claim(poster, a, 1, alice, 4e7, 7, _tag("q1"));
        uint256 q2 = _claim(poster, a, 1, alice, 9e7, 8, _tag("q2"));
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        assertTrue(bm.finalizeMint(q1));
        assertFalse(bm.finalizeMint(q2), "queued: the daily bucket is short");
        assertEq(uint8(_status(q2)), uint8(BurnMint.Status.Queued));
        _retire(a, b);
        bm.snapshotOnRetire();
        vm.roll(block.number + 1);
        assertEq(bm.snapTotalQueued(), 9e7);
        assertFalse(bm.finalizeMint(q2));
        assertEq(bm.voidedOnRetire(), 9e7);
        assertEq(bm.totalQueued(), 0);
        _supplyHolds();
    }

    /// v0.11.1 (open): retirement freezes the tip, so the PoW queue's capacity stops growing. An
    /// honest mint queued behind it (anchored at `lastGood`) can then never land in this
    /// generation; it stays in `totalQueued` (B2 holds) and outside `honestRate`.
    /// v0.11.1 item 53 (d): the capacity runs to lastGood + 144 after a retirement, so a mint
    /// queued just past the PoW room lands. Item 95 (b): it lands after the snapshot, so it is
    /// credited for the successor generation instead of minting unclean zZEC here.
    function test_retirement_grace_lands_an_honest_mint_behind_the_pow_cap() public {
        uint64 good = _advance(1); // a fresh anchor: its queue starts one block behind the tip
        uint256 start = bm.capacityAt(tipH - lc.anchorBlocks(good));
        if (start < bm.anchorQueue()) start = bm.anchorQueue();
        uint256 room = bm.capacityAt(uint256(tipH) + lc.depth()) - start; // 11 blocks' worth
        // The PoW room exceeds one day's bucket, so it fills over two days: 0.9 of a day's cap
        // mints, then the rest of the room plus 0.01 ZEC queues behind the PoW cap.
        uint256 first = (bm.dailyMintCap() * 9) / 10;
        uint256 q0 = _claim(poster, good, 1, alice, first, 6, _tag("first"));
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        assertTrue(bm.finalizeMint(q0));
        uint256 amount = room - first + 1e6;
        assertLe(amount, bm.dailyMintCap(), "the day bucket must not be what binds");
        uint256 q = _claim(poster, good, 1, alice, amount, 7, _tag("stranded"));
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        assertFalse(bm.finalizeMint(q));
        (bool anchorOk, bool dayOk) = bm.mintReady(q);
        assertFalse(anchorOk);
        assertTrue(dayOk);
        // CONFLICT on two proven siblings one block above, neither final: the tip stays at `good`.
        uint64 a = _postAs(tipH + 1, "A");
        uint64 b = _postAs(tipH + 1, "B");
        _prove(a);
        _prove(b);
        _retire(a, b);
        (uint64 lg,) = lc.lastGood();
        assertEq(lg, good);
        assertTrue(lc.isAnchorUsable(good));
        bm.snapshotOnRetire();
        assertEq(bm.snapTotalQueued(), amount);
        vm.roll(vm.getBlockNumber() + 1);
        uint256 short = bm.getMint(q).anchorEnd - bm.capacityAt(uint256(lc.tipHeight()) + lc.depth());
        assertEq(short, 1e6, "short by exactly the overshoot at the tip");
        assertEq(lc.capHeight(), uint256(tipH) + lc.RETIRE_GRACE_BLOCKS());
        uint256 bal0 = zz.balanceOf(alice);
        assertTrue(bm.finalizeMint(q), "the grace covers it");
        assertEq(bm.totalQueued(), 0);
        assertEq(bm.voidedOnRetire(), 0, "not voided: its anchor is usable");
        assertEq(zz.balanceOf(alice), bal0, "after the snapshot: no unclean zZEC here");
        assertEq(bm.successorCredit(alice), amount, "credited for the successor");
        assertEq(bm.totalCredited(), amount);
        _supplyHolds();
        (BurnMint s, ZZEC t) = _successor();
        vm.prank(alice);
        bm.moveCredit(s);
        assertEq(t.balanceOf(alice), amount, "minted once in the successor");
        assertEq(s.creditMinted(), amount);
        _supplyHolds();
    }

    /// Past the grace it still waits: the queue's end is above capacityAt(lastGood + 144 + depth).
    function test_retirement_strands_a_mint_past_the_grace() public {
        uint64 good = _advance(1);
        uint256 start = bm.capacityAt(tipH - lc.anchorBlocks(good));
        if (start < bm.anchorQueue()) start = bm.anchorQueue();
        uint256 graceRoom = bm.capacityAt(uint256(tipH) + lc.RETIRE_GRACE_BLOCKS() + lc.depth()) - start;
        uint256 cap = bm.dailyMintCap();
        if (bm.maxMint() < cap) cap = bm.maxMint();
        // Fill the room up to the grace in claims of at most a day's bucket, then queue 0.01 ZEC
        // past it (each claim's queue end is cumulative).
        uint256 left = graceRoom;
        uint256 i;
        while (left + 1e6 > cap) {
            uint256 q0 = _claim(poster, good, 1, alice, cap, uint64(100 + i), _tag(bytes32(100 + i)));
            vm.warp(vm.getBlockTimestamp() + 1 days);
            bm.finalizeMint(q0);
            left -= cap;
            ++i;
        }
        uint256 q = _claim(poster, good, 1, alice, left + 1e6, 7, _tag("past"));
        vm.warp(vm.getBlockTimestamp() + 1 days);
        assertFalse(bm.finalizeMint(q), "queued");
        uint64 a = _postAs(tipH + 1, "A");
        uint64 b = _postAs(tipH + 1, "B");
        _prove(a);
        _prove(b);
        _retire(a, b);
        bm.snapshotOnRetire();
        vm.roll(vm.getBlockNumber() + 1);
        vm.warp(vm.getBlockTimestamp() + 365 days);
        vm.expectRevert(BurnMint.AnchorCapReached.selector);
        bm.finalizeMint(q);
        uint256 short = bm.getMint(q).anchorEnd - bm.capacityAt(lc.capHeight() + lc.depth());
        assertEq(short, 1e6, "short by exactly the overshoot past the grace");
        _supplyHolds();
    }

    function test_tally_to_completion_and_the_honest_rate() public {
        uint64 good = _tipId();
        uint256 h1 = _minted(alice, 2e7, good, "h1");
        uint256 h2 = _minted(alice, 3e7, good, "h2");
        (uint64 a, uint64 b,) = _conflict(50);
        uint256 f1 = _minted(mallory, 5e7, a, "f1");
        // A batch: one item on the good checkpoint, one on the forged one.
        BurnMint.MintItem[] memory items = new BurnMint.MintItem[](2);
        items[0] = _itemAt(bm, alice, 1e7, 9, good, _tag("bh"));
        items[1] = _itemAt(bm, mallory, 1e7, 9, a, _tag("bf"));
        vm.warp(vm.getBlockTimestamp() + 1 days); // refill the daily bucket
        (uint256 bid, bool minted) = _batch(poster, items);
        assertTrue(minted);
        BurnMintTally tl = bm.tally();
        vm.expectRevert(BurnMintTally.NotRetired.selector);
        tl.tallyHonest(new uint256[](0));
        _retire(a, b);
        uint256[] memory ids = new uint256[](4);
        (ids[0], ids[1], ids[2], ids[3]) = (h1, h2, f1, f1); // a repeat counts once
        tl.tallyHonest(ids);
        assertEq(tl.honestMinted(), 5e7);
        assertEq(tl.forgedMinted(), 5e7);
        assertFalse(tl.tallyComplete());
        vm.expectRevert(BurnMintTally.TallyIncomplete.selector);
        tl.honestRate();
        uint256[] memory bids = new uint256[](1);
        bids[0] = bid;
        BurnMint.MintItem[][] memory its = new BurnMint.MintItem[][](1);
        its[0] = items;
        tl.tallyBatches(bids, its);
        assertTrue(tl.tallyComplete());
        assertEq(tl.honestMinted(), 6e7);
        assertEq(tl.forgedMinted(), 6e7);
        assertEq(tl.honestRate(), 0.5e18);
        tl.tallyBatches(bids, its); // counted once
        assertEq(tl.honestMinted() + tl.forgedMinted(), bm.snapTotalMinted());
    }

    function test_burn_spend_retires_at_the_anchor() public {
        _advance(20);
        _advance(20);
        uint64 tip = _tipId();
        uint32 at = tipH - 30;
        vm.expectRevert(ZcashLightClient.InvalidProof.selector);
        lc.retireOnBurnSpend(keccak256("nf"), at, tip, PROOF); // no inclusion guest yet
        rv.setSpendOk(true);
        lc.retireOnBurnSpend(keccak256("nf"), at, tip, PROOF);
        assertEq(lc.retireKind(), 3);
        (, uint32 lgh) = lc.lastGood();
        assertLt(lgh, at, "the last final checkpoint below the spend");
        assertEq(bm.epoch(), 0, "the mint snapshots on its next call");
        bm.snapshotOnRetire();
        assertEq(bm.epoch(), 1);
    }

    // ------------------------------------------------------------------ migration (B8)

    /// A successor generation's params: its own token and light client (the mint next), migrating
    /// from `bm`'s epoch 1.
    function _successorParams() internal returns (BurnMint.Params memory p) {
        p = _params();
        p.predecessor = bm;
        p.predecessorEpoch = 1;
        uint256 n = vm.getNonce(address(this));
        ZZEC t = new ZZEC(computeCreateAddress(address(this), n + 2)); // n
        ZcashLightClient.Params memory lp = _lcParams();
        lp.zZEC = IERC20(address(t));
        lp.burnMint = computeCreateAddress(address(this), n + 2);
        p.lightClient = new ZcashLightClient(lp, GENESIS, keccak256("genesis"), keccak256("root-genesis")); // n + 1
        p.zZEC = t;
        p.verifier = verifier;
    }

    function _successor() internal returns (BurnMint s, ZZEC t) {
        BurnMint.Params memory p = _successorParams();
        s = new BurnMint(p); // n + 2
        t = p.zZEC;
    }

    function test_successor_needs_the_predecessors_snapshot() public {
        BurnMint.Params memory p = _successorParams();
        vm.expectRevert(BurnMint.BadParams.selector);
        new BurnMint(p); // bm has no snapshot yet
        p = _successorParams();
        p.predecessor = BurnMint(address(0));
        vm.expectRevert(BurnMint.BadParams.selector);
        new BurnMint(p); // an epoch with no predecessor
        _trigger(1);
        p = _successorParams();
        p.predecessorEpoch = 2;
        vm.expectRevert(BurnMint.BadParams.selector);
        new BurnMint(p); // not the epoch it took
        p = _successorParams();
        assertEq(address(new BurnMint(p).predecessorZZEC()), address(zz));
    }

    function test_migrate_clean_at_rate_one_after_a_switch_snapshot() public {
        _minted(alice, 4e7, _tipId(), "m");
        _trigger(1);
        vm.warp(vm.getBlockTimestamp() + 1 days);
        vm.roll(block.number + 1);
        _minted(alice, 1e7, _tipId(), "late"); // not clean
        (BurnMint s, ZZEC t) = _successor();
        vm.startPrank(alice);
        zz.approve(address(s), type(uint256).max);
        vm.expectRevert(BurnMint.BadAmount.selector);
        s.migrate(4e7 + 1); // more than its clean balance
        assertEq(s.migrate(3e7), 3e7);
        assertEq(s.migrate(1e7), 1e7);
        vm.expectRevert(BurnMint.BadAmount.selector);
        s.migrate(1); // what's left is unclean
        vm.stopPrank();
        assertEq(t.balanceOf(alice), 4e7);
        assertEq(zz.balanceOf(address(s)), 4e7, "locked in the successor");
        assertEq(s.migrated(), 4e7);
        assertEq(t.totalSupply(), s.totalMinted() + s.migrated());
        vm.expectRevert(BurnMint.NoPredecessor.selector);
        bm.migrate(1);
    }

    function test_migrate_after_retirement_at_the_honest_rate() public {
        uint64 good = _tipId();
        uint256 h = _minted(alice, 6e7, good, "h");
        (uint64 a, uint64 b,) = _conflict(50);
        uint256 f = _minted(mallory, 2e7, a, "f");
        _retire(a, b);
        uint256[] memory ids = new uint256[](2);
        (ids[0], ids[1]) = (h, f);
        bm.tally().tallyHonest(ids);
        assertEq(bm.tally().honestRate(), 0.75e18);
        (BurnMint s, ZZEC t) = _successor();
        vm.prank(alice);
        zz.approve(address(s), type(uint256).max);
        vm.prank(mallory);
        zz.approve(address(s), type(uint256).max);
        vm.prank(alice);
        assertEq(s.migrate(6e7), 4.5e7);
        vm.prank(mallory);
        assertEq(s.migrate(2e7), 1.5e7, "the forger's clean share is diluted, not refused");
        assertEq(s.migrated(), 6e7);
        assertLe(s.migrated(), (bm.snapSupply() * bm.tally().honestRate()) / 1e18, "B8");
        assertEq(t.totalSupply(), 6e7);
    }

    // ------------------------------------------------------------------ v0.11.1 item 95 (b)

    function test_a_claim_after_retirement_on_last_good_is_credited_and_moves_once() public {
        uint64 good = _tipId();
        (uint64 a, uint64 b,) = _conflict(50);
        _retire(a, b);
        bm.snapshotOnRetire();
        vm.roll(block.number + 1);
        uint256 id = _claim(poster, good, 1, alice, 2e7, 7, _tag("late"));
        vm.prank(poster);
        vm.expectRevert(BurnMint.Retired.selector);
        bm.claimMint{value: BOND}(a, 1, alice, 1e7, 8, _tag("forged-branch"), PROOF);
        vm.warp(vm.getBlockTimestamp() + WINDOW);
        assertTrue(bm.finalizeMint(id));
        assertEq(zz.balanceOf(alice), 0);
        assertEq(bm.successorCredit(alice), 2e7);
        _supplyHolds();
        (BurnMint s, ZZEC t) = _successor();
        vm.expectRevert(BurnMint.NoPredecessor.selector);
        s.creditIn(alice, 1); // only the predecessor
        vm.prank(address(bm));
        vm.expectRevert(BurnMint.NoPredecessor.selector);
        bm.creditIn(alice, 1); // bm has no predecessor
        vm.prank(mallory);
        vm.expectRevert(BurnMint.BadAmount.selector);
        bm.moveCredit(s); // no credit
        vm.prank(alice);
        bm.moveCredit(s);
        vm.prank(alice);
        vm.expectRevert(BurnMint.BadAmount.selector);
        bm.moveCredit(s); // once
        assertEq(t.balanceOf(alice), 2e7);
        assertEq(s.creditMinted(), bm.totalCredited(), "B8: credit mints <= the predecessor's credits");
        assertEq(t.totalSupply(), s.totalMinted() + s.migrated() + s.creditMinted() - s.totalCredited());
    }

    /// The forged-claim bound (item 95 (b)): with no successor, everything finalized after a
    /// retirement on an anchor at or below `lastGood` fits in the 144-block grace's PoW room, so
    /// a forged claim queued there credits at most that room; 3.76 ZEC at mainnet's BurnMint row.
    function testFuzz_post_retirement_credits_stay_within_the_grace(uint256 seed, uint8 n) public {
        uint256 kappa1 = 501; // PowBudget: Ethereum's BurnMint share
        assertApproxEqAbs((144 * uint256(SUBSIDY) * kappa1) / 10_000, 3.76e8, 0.01e8, "3.76 ZEC");
        uint64 good = _advance(1);
        uint64 a = _postAs(tipH + 1, "A");
        uint64 b = _postAs(tipH + 1, "B");
        _prove(a);
        _prove(b);
        _retire(a, b);
        bm.snapshotOnRetire();
        vm.roll(block.number + 1);
        uint256 lg = lc.checkpoint(good).height;
        uint256 grace = bm.capacityAt(lg + lc.RETIRE_GRACE_BLOCKS() + lc.depth())
            - bm.capacityAt(lg + lc.depth());
        assertApproxEqAbs(grace, (144 * uint256(SUBSIDY) * _kappa()) / 10_000, 144, "the room is 144 blocks at kappa");
        uint256 start = bm.capacityAt(tipH - lc.anchorBlocks(good));
        if (start < bm.anchorQueue()) start = bm.anchorQueue();
        uint256 room = bm.capacityAt(lc.capHeight() + lc.depth()) - start;
        assertEq(room, grace + (bm.capacityAt(lg + lc.depth()) - start), "the room it had, plus the grace");
        uint256 cap = bm.dailyMintCap();
        if (bm.maxMint() < cap) cap = bm.maxMint();
        n = uint8(bound(n, 1, 24));
        uint256[] memory ids = new uint256[](n);
        uint256 sum;
        for (uint256 i; i < n; ++i) {
            uint256 amt = bound(uint256(keccak256(abi.encode(seed, i))), 1e6, cap);
            ids[i] = _claim(poster, good, 1, mallory, amt, 100 + i, _tag(keccak256(abi.encode(seed, i, "t"))));
        }
        for (uint256 i; i < n; ++i) {
            vm.warp(vm.getBlockTimestamp() + 1 days);
            if (bm.getMint(ids[i]).status == BurnMint.Status.Queued) {
                try bm.finalizeMint(ids[i]) returns (bool) {} catch {}
            } else {
                bm.finalizeMint(ids[i]);
            }
            if (bm.getMint(ids[i]).status == BurnMint.Status.Minted) sum += bm.getMint(ids[i]).amount;
        }
        assertEq(bm.totalCredited(), sum, "every post-retirement finalize is a credit");
        assertEq(zz.balanceOf(mallory), 0, "and no zZEC in this generation");
        assertLe(bm.totalCredited(), room, "within the PoW room up to lastGood + 144");
        _supplyHolds();
    }

    // ------------------------------------------------------------------ v0.11.1 item 111: batches and the lazy snapshot

    /// A batch sent after the retirement, before any call took the snapshot, takes the snapshot
    /// and lands nothing. Before item 111 it landed as a credit that the snapshot then counted:
    /// `snapSupply` stood above the zZEC that exists, and migration could mint the difference.
    function test_a_batch_after_retirement_takes_the_snapshot_and_lands_nothing() public {
        uint64 good = _tipId();
        uint256 h = _minted(alice, 4e7, good, "h");
        (uint64 a, uint64 b,) = _conflict(50);
        uint256 f = _minted(mallory, 4e7, a, "f");
        vm.warp(vm.getBlockTimestamp() + 1 days); // refill the daily bucket
        _retire(a, b);
        assertEq(bm.epoch(), 0, "no call has taken the snapshot yet");
        BurnMint.MintItem[] memory items = _items1(_itemAt(bm, alice, 2e7, 9, good, _tag("late")));
        bytes32 nr = _nextRoot(1);
        _proveBatch(items, nr);
        bytes32 slot = bm.tagSlot();
        vm.prank(poster);
        (uint256 bid, bool minted) = bm.claimMints(items, c8Size, c8Root, nr, PROOF);
        assertEq(bid, 0, "no batch id: nothing landed");
        assertFalse(minted);
        assertEq(bm.epoch(), 1, "the call took the snapshot");
        assertEq(bm.tagSlot(), slot, "the tag set did not move, so the proof stays valid");
        assertEq(bm.nextBatchId(), 1);
        assertEq(bm.totalBurned(), 8e7);
        assertEq(bm.totalCredited(), 0);
        assertEq(bm.snapTotalMinted(), 8e7);
        assertEq(bm.snapSupply(), zz.totalSupply(), "the snapshot's supply is the zZEC that exists");
        // The same proof lands in a later block, as a credit outside the snapshot.
        vm.roll(vm.getBlockNumber() + 1);
        (bid, minted) = _batch(poster, items);
        assertTrue(minted);
        assertGt(bm.getBatch(bid).mintedBlock, bm.snapBlock());
        assertEq(bm.successorCredit(alice), 2e7);
        assertEq(bm.snapSupply(), zz.totalSupply());
        // The tally skips the late batch, and the rate is the honest half of the real supply.
        BurnMintTally tl = bm.tally();
        uint256[] memory ids = new uint256[](2);
        (ids[0], ids[1]) = (h, f);
        tl.tallyHonest(ids);
        uint256[] memory bids = new uint256[](1);
        bids[0] = bid;
        BurnMint.MintItem[][] memory its = new BurnMint.MintItem[][](1);
        its[0] = items;
        tl.tallyBatches(bids, its);
        assertFalse(tl.batchTallied(bid), "minted after the snapshot: not in the tally");
        assertTrue(tl.tallyComplete());
        assertEq(tl.honestRate(), 0.5e18);
        assertEq((bm.snapSupply() * tl.honestRate()) / 1e18, 4e7, "the migration cap is the honest zZEC");
        _supplyHolds();
    }

    /// A batch in the snapshot's own block is refused, as a finalize is. Before item 111 it
    /// landed with `mintedBlock == snapBlock`: the tally counted it and `snapTotalMinted` did not,
    /// so the tally could never complete and `honestRate()` reverted for good.
    function test_a_batch_in_the_snapshots_block_is_refused_and_the_tally_completes() public {
        uint64 good = _tipId();
        uint256 h = _minted(alice, 4e7, good, "h");
        (uint64 a, uint64 b,) = _conflict(50);
        vm.warp(vm.getBlockTimestamp() + 1 days); // refill the daily bucket
        _retire(a, b);
        bm.snapshotOnRetire();
        BurnMint.MintItem[] memory items = _items1(_itemAt(bm, alice, 2e7, 9, good, _tag("same-block")));
        bytes32 nr = _nextRoot(1);
        _proveBatch(items, nr);
        vm.prank(poster);
        vm.expectRevert(BurnMint.TooEarly.selector);
        bm.claimMints(items, c8Size, c8Root, nr, PROOF);
        vm.roll(vm.getBlockNumber() + 1);
        (uint256 bid, bool minted) = _batch(poster, items);
        assertTrue(minted);
        assertGt(bm.getBatch(bid).mintedBlock, bm.snapBlock());
        BurnMintTally tl = bm.tally();
        uint256[] memory ids = new uint256[](1);
        ids[0] = h;
        tl.tallyHonest(ids);
        uint256[] memory bids = new uint256[](1);
        bids[0] = bid;
        BurnMint.MintItem[][] memory its = new BurnMint.MintItem[][](1);
        its[0] = items;
        tl.tallyBatches(bids, its);
        assertEq(tl.honestMinted() + tl.forgedMinted(), bm.snapTotalMinted(), "every record before the snapshot");
        assertTrue(tl.tallyComplete());
        assertEq(tl.honestRate(), 1e18);
        _supplyHolds();
    }
}
