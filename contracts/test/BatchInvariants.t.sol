// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {BurnMintBase} from "./BurnMintBase.sol";
import {BatchHelpers} from "./BatchHelpers.sol";
import {ZZEC} from "../src/ZZEC.sol";
import {BurnMint} from "../src/BurnMint.sol";
import {ZcashLightClient} from "../src/ZcashLightClient.sol";
import {IZcashProofVerifier} from "../src/interfaces/IZcashProofVerifier.sol";
import {MockC8Verifier} from "./mocks/MockC8Verifier.sol";

/// v0.11 C-2 + C-8 (SPEC-contracts-v0.11 §2.4.7; MODEL-proof-batching § C-8 §3): batches with new
/// tags, racing batches on one set, replays of minted tags, batches proven on old sets, and (where
/// Lane P stays) single claims of the same burns, through `MockC8Verifier`, a guest with a ghost tag
/// set. Built for `fail_on_revert`: every refusal the handler provokes is expected (`expectRevert`),
/// and a guard that skips counts as a no-op for `tools/stats/invgate.py`.
contract BatchHandler is Test, BatchHelpers {
    BurnMint internal bm;
    ZcashLightClient internal lc;
    MockC8Verifier internal v;
    ZZEC internal zz;
    address internal governance;
    bool internal immutable laneP;

    address internal constant SUBMITTER = address(0x5B);
    address internal constant RIVAL = address(0x5C);
    address internal constant POSTER = address(0xB0B);
    address[4] internal actors = [address(0xA1), address(0xA2), address(0xA3), address(0xA4)];

    // The ghost tag set and its history.
    bytes32 public root;
    uint64 public size;
    bytes32[] internal oldRoots;
    uint64[] internal oldSizes;
    uint256 internal tagSeq;
    mapping(bytes32 => uint256) public acceptCount; // accepted across both paths
    mapping(bytes32 => bool) internal inSet; // accepted by a batch: a member of the ghost set
    uint256 public maxAccept;
    bytes32[] internal accepted;

    // Accepted groups (a batch, or one Lane P claim) in acceptance order.
    struct Group {
        bool batch;
        uint256 id;
        uint256 amount;
        uint256 dayCapAtAccept;
    }

    Group[] internal groups;
    // Per item: its group and its anchor's parent height (the PoW queue's floor).
    uint256[] internal itemGroup;
    uint256[] internal itemAmount;
    uint32[] internal itemParent;
    uint32[] public parents; // distinct parent heights seen
    mapping(uint32 => bool) internal seenParent;

    mapping(uint256 => BurnMint.MintItem[]) internal itemsOf;
    uint256[] internal queued; // batch ids not yet minted
    mapping(address => uint256) public expected; // zZEC each actor must hold
    uint256 public ghostBurned;
    uint256 public ghostMinted;

    // Lane P claims (where allowed).
    uint256[] internal claims;
    bytes32[] internal pendingP; // tags claimed by Lane P, not accepted anywhere yet

    uint64[] internal cps; // final checkpoints usable as anchors
    uint32 internal tipH;

    uint256 public races;
    uint256 public replays;
    uint256 public stales;
    uint256 public pVoided;

    string[] public names;
    mapping(bytes32 => uint256) public calls;
    mapping(bytes32 => uint256) public noops;

    constructor(BurnMint bm_, MockC8Verifier v_, address gov) {
        bm = bm_;
        lc = bm_.lightClient();
        v = v_;
        zz = bm_.zZEC();
        governance = gov;
        laneP = (bm_.allowedLanes() >> bm_.LANE_P()) & 1 != 0;
        root = bm_.C8_EMPTY_ROOT();
        size = 1;
        tipH = lc.tipHeight();
        cps.push(lc.tipId());
        vm.deal(POSTER, 1e9 ether);
        vm.deal(address(this), 1e9 ether);
        string[8] memory n = ["batch", "race", "replay", "stale", "laneP", "warp", "advance", "raise"];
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

    // ------------------------------------------------------------------ building batches

    function _newTag() internal returns (bytes32) {
        return bytes32(uint256(keccak256(abi.encode("batch-tag", ++tagSeq))) % (bm.PALLAS_P() - 1) + 1);
    }

    /// A real burn of `tag` on the ghost chain, and its item on checkpoint `cp`.
    function _burnItem(bytes32 tag, uint256 amount, address r, uint64 cp) internal returns (BurnMint.MintItem memory it) {
        uint256 nonce = uint256(keccak256(abi.encode("nonce", tag)));
        it = _itemAt(bm, r, amount, nonce, cp, tag);
        v.burn(tag, amount, bm.mintBinding(r, amount, nonce));
    }

    function _items(uint256 n, uint256 amtSeed, uint256 rSeed, uint256 cpSeed)
        internal
        returns (BurnMint.MintItem[] memory items, bytes32[] memory tags)
    {
        items = new BurnMint.MintItem[](n);
        tags = new bytes32[](n);
        uint64 cp = cps[cpSeed % cps.length];
        for (uint256 i; i < n; ++i) {
            // Now and then the burn a Lane P claim is pending on (one tag set across both paths: B3).
            bytes32 tag = i == 0 && amtSeed % 3 == 0 ? _popPending() : bytes32(0);
            if (tag != bytes32(0)) {
                items[i] = _burnItemP(tag);
            } else {
                tag = _newTag();
                uint256 amount = bound(uint256(keccak256(abi.encode(amtSeed, i))), 1e5, 0.4e8);
                items[i] = _burnItem(tag, amount, actors[(rSeed % 4 + i) % 4], cp);
            }
            tags[i] = tag;
        }
    }

    /// The newest Lane P tag still unaccepted anywhere (0 if none).
    function _popPending() internal returns (bytes32) {
        while (pendingP.length > 0) {
            bytes32 t = pendingP[pendingP.length - 1];
            pendingP.pop();
            if (isP[t]) return t;
        }
        return bytes32(0);
    }

    // A pending Lane P claim's burn has its own recipient, amount and nonce: the batch item copies them.
    mapping(bytes32 => BurnMint.MintItem) internal pItem;
    mapping(bytes32 => bool) internal isP;

    function _burnItemP(bytes32 tag) internal view returns (BurnMint.MintItem memory it) {
        BurnMint.MintItem memory p = pItem[tag];
        it = _itemAt(bm, p.recipient, p.amount, p.nonce, cps[cps.length - 1], tag);
    }

    /// Submits a batch proven by the ghost guest from the current set; records it.
    function _land(address who, BurnMint.MintItem[] memory items, bytes32[] memory tags) internal {
        bytes32 nr = v.step(root, tags);
        uint256 dayCap = bm.dayCapacity();
        vm.prank(who);
        (uint256 id, bool minted) = bm.claimMints(items, size, root, nr, hex"01");
        oldRoots.push(root);
        oldSizes.push(size);
        root = nr;
        size += uint64(items.length);
        uint256 sum;
        uint256 g = groups.length;
        for (uint256 i; i < items.length; ++i) {
            BurnMint.MintItem memory it = items[i];
            itemsOf[id].push(it);
            sum += it.amount;
            uint256 c = ++acceptCount[it.paymentTag];
            if (c > maxAccept) maxAccept = c;
            accepted.push(it.paymentTag);
            inSet[it.paymentTag] = true;
            itemGroup.push(g);
            itemAmount.push(it.amount);
            (uint32 h,,) = lc.finalCheckpoint(it.checkpointId);
            uint32 ph = h - lc.anchorBlocks(it.checkpointId);
            itemParent.push(ph);
            if (!seenParent[ph]) {
                seenParent[ph] = true;
                parents.push(ph);
            }
            isP[it.paymentTag] = false;
        }
        groups.push(Group(true, id, sum, dayCap));
        ghostBurned += sum;
        if (minted) _credit(id);
        else queued.push(id);
    }

    function _credit(uint256 id) internal {
        BurnMint.MintItem[] storage items = itemsOf[id];
        for (uint256 i; i < items.length; ++i) {
            expected[items[i].recipient] += items[i].amount;
            ghostMinted += items[i].amount;
        }
    }

    // ------------------------------------------------------------------ actions

    /// An honest batch of 1..6 new burns on one of the usable checkpoints.
    function batch(uint256 nSeed, uint256 amtSeed, uint256 rSeed, uint256 cpSeed) external {
        _call("batch");
        (BurnMint.MintItem[] memory items, bytes32[] memory tags) =
            _items(bound(nSeed, 1, 6), amtSeed, rSeed, cpSeed);
        _land(SUBMITTER, items, tags);
    }

    /// Two provers on the same set, possibly sharing a burn: one lands, the other reverts
    /// StaleRoot, then re-proves only what is still new.
    function race(uint256 seed, bool overlap) external {
        _call("race");
        (BurnMint.MintItem[] memory a, bytes32[] memory ta) = _items(bound(seed, 1, 4), seed, seed >> 8, seed >> 16);
        (BurnMint.MintItem[] memory b, bytes32[] memory tb) =
            _items(bound(seed >> 24, 1, 4), seed >> 32, seed >> 40, seed >> 48);
        if (overlap) {
            b[0] = a[0];
            tb[0] = ta[0];
        }
        bytes32 r0 = root;
        uint64 s0 = size;
        bytes32 rb = v.step(r0, tb); // B's proof, on the set A is about to change
        _land(SUBMITTER, a, ta);
        vm.prank(RIVAL);
        vm.expectRevert(BurnMint.StaleRoot.selector);
        bm.claimMints(b, s0, r0, rb, hex"01");
        races++;
        if (overlap) {
            if (b.length == 1) return;
            BurnMint.MintItem[] memory b2 = new BurnMint.MintItem[](b.length - 1);
            bytes32[] memory tb2 = new bytes32[](b.length - 1);
            for (uint256 i = 1; i < b.length; ++i) {
                b2[i - 1] = b[i];
                tb2[i - 1] = tb[i];
            }
            // The shared burn is a member now: the guest refuses it.
            vm.expectRevert(abi.encodeWithSelector(MockC8Verifier.NotNew.selector, tb[0]));
            v.step(root, tb);
            _land(RIVAL, b2, tb2);
        } else {
            _land(RIVAL, b, tb);
        }
    }

    /// A burn that already minted, in a later batch: the guest refuses it, and a forged step
    /// (or, where Lane P stays, the per-tag map) stops the contract.
    function replay(uint256 seed) external {
        _call("replay");
        if (accepted.length == 0) return _noop("replay");
        bytes32 tag = accepted[seed % accepted.length];
        bytes32[] memory t = new bytes32[](1);
        t[0] = tag;
        bytes32 nr = keccak256(abi.encode("forged", seed));
        if (inSet[tag]) {
            vm.expectRevert(abi.encodeWithSelector(MockC8Verifier.NotNew.selector, tag));
            v.step(root, t);
        } else {
            // Minted by Lane P: not in the tree, so the guest proves it new. The per-tag map
            // (where Lane P stays) is what stops it (C-8 §3, the second mint path).
            nr = v.step(root, t);
        }
        BurnMint.MintItem[] memory items = new BurnMint.MintItem[](1);
        items[0] = _itemAt(bm, actors[seed % 4], 1e5, seed, cps[cps.length - 1], tag);
        vm.prank(RIVAL);
        vm.expectRevert(laneP ? BurnMint.PaymentTagUsed.selector : BurnMint.InvalidProof.selector);
        bm.claimMints(items, size, root, nr, hex"01");
        replays++;
    }

    /// A batch of new burns proven on an older set: StaleRoot, before the verifier.
    function stale(uint256 seed, uint256 amtSeed) external {
        _call("stale");
        if (oldRoots.length == 0) return _noop("stale");
        uint256 k = seed % oldRoots.length;
        (BurnMint.MintItem[] memory items, bytes32[] memory tags) = _items(1 + seed % 3, amtSeed, seed, seed);
        bytes32 nr = v.step(oldRoots[k], tags); // valid in the ghost: the tags are new there too
        vm.prank(RIVAL);
        vm.expectRevert(BurnMint.StaleRoot.selector);
        bm.claimMints(items, oldSizes[k], oldRoots[k], nr, hex"01");
        stales++;
        // Those burns are real and unminted: claim them later through a batch or Lane P.
        if (laneP) {
            for (uint256 i; i < items.length; ++i) {
                _pend(items[i]);
            }
        }
    }

    /// Lane P (test chains): a single claim of a new burn, or of one a batch minted (refused).
    function laneP_(uint256 amtSeed, uint256 rSeed, bool again) external {
        _call("laneP");
        if (!laneP) return _noop("laneP");
        if (again && accepted.length > 0) {
            bytes32 used = accepted[amtSeed % accepted.length];
            uint256 bond = bm.mintBond();
            uint64 cp = lc.tipId(); // before the prank: it takes the next call
            vm.prank(POSTER);
            vm.expectRevert(BurnMint.PaymentTagUsed.selector);
            bm.claimMint{value: bond}(cp, 1, actors[0], 1e5, 1, used, hex"01");
            return;
        }
        bytes32 tag = _newTag();
        uint256 amount = bound(amtSeed, 1e5, 0.4e8);
        address r = actors[rSeed % 4];
        BurnMint.MintItem memory it = _burnItem(tag, amount, r, lc.tipId());
        _pend(it);
    }

    function _pend(BurnMint.MintItem memory it) internal {
        uint256 bond = bm.mintBond();
        uint64 cp = lc.tipId();
        vm.prank(POSTER);
        uint256 id = bm.claimMint{value: bond}(cp, 1, it.recipient, it.amount, it.nonce, it.paymentTag, hex"01");
        claims.push(id);
        pItem[it.paymentTag] = it;
        isP[it.paymentTag] = true;
        pendingP.push(it.paymentTag);
    }

    /// A keeper after time or a checkpoint moved: every queued batch and every live Lane P claim,
    /// from a random start. (Run from `warp` and `advance`, so it never idles as an action.)
    function _sweep(uint256 seed) internal {
        uint256 n = queued.length;
        uint256 done;
        for (uint256 k; k < n; ++k) {
            uint256 j = (seed % n + k) % n;
            uint256 id = queued[j];
            if (id == 0) continue;
            try bm.finalizeBatch(id, itemsOf[id]) {
                _credit(id);
                queued[j] = 0;
                done++;
            } catch {}
        }
        uint256 m = claims.length;
        for (uint256 k; k < m; ++k) {
            uint256 id = claims[(seed % m + k) % m];
            BurnMint.Status before = bm.getMint(id).status;
            if (before != BurnMint.Status.Pending && before != BurnMint.Status.Queued) continue;
            uint256 dayCap = bm.dayCapacity();
            try bm.finalizeMint(id) returns (bool minted) {
                BurnMint.Mint memory c = bm.getMint(id);
                if (before == BurnMint.Status.Pending) {
                    if (c.status == BurnMint.Status.Voided) {
                        pVoided++;
                        continue;
                    }
                    _acceptP(id, c, dayCap);
                }
                if (minted) {
                    expected[c.recipient] += c.amount;
                    ghostMinted += c.amount;
                }
                done++;
            } catch {}
        }
        swept += done;
    }

    uint256 public swept; // batches and claims finalized by the keeper sweeps

    function _acceptP(uint256 id, BurnMint.Mint memory c, uint256 dayCap) internal {
        uint256 cnt = ++acceptCount[c.paymentTag];
        if (cnt > maxAccept) maxAccept = cnt;
        accepted.push(c.paymentTag);
        isP[c.paymentTag] = false;
        itemGroup.push(groups.length);
        itemAmount.push(c.amount);
        (uint32 h,,) = lc.finalCheckpoint(c.checkpointId);
        uint32 ph = h - lc.anchorBlocks(c.checkpointId);
        itemParent.push(ph);
        if (!seenParent[ph]) {
            seenParent[ph] = true;
            parents.push(ph);
        }
        groups.push(Group(false, id, c.amount, dayCap));
        ghostBurned += c.amount;
    }

    function warp(uint256 dt) external {
        _call("warp");
        vm.warp(block.timestamp + bound(dt, 1 hours, 2 days));
        _sweep(dt);
    }

    function advance(uint256 blocks) external {
        _call("advance");
        uint32 n = uint32(bound(blocks, 1, 400));
        tipH += n;
        uint256 bond = lc.postBond(tipH);
        uint64 id = lc.postCheckpoint{value: bond}(
            tipH, keccak256(abi.encode("b", tipH)), keccak256(abi.encode("r", tipH)), tipH
        );
        vm.warp(block.timestamp + lc.challengeWindow());
        lc.finalizeCheckpoint(id);
        cps.push(id);
        _sweep(blocks);
    }

    function raise(uint256 stepSeed) external {
        _call("raise");
        uint256 cur = bm.dailyMintCap();
        // Small steps (x1.1 to x2), so a run rarely reaches the top cap and keeps raising.
        uint256 cap = cur + bound(stepSeed, cur / 10, cur);
        if (cap > bm.maxDailyMintCap()) cap = bm.maxDailyMintCap();
        (, uint64 eta) = bm.pendingDailyMintCap();
        if (cap <= cur || eta != 0) return _noop("raise");
        vm.prank(governance);
        bm.queueDailyMintCap(cap);
        vm.warp(block.timestamp + bm.mintCapDelay());
        bm.executeDailyMintCap();
    }

    // ------------------------------------------------------------------ views for the invariants

    function groupCount() external view returns (uint256) {
        return groups.length;
    }

    function group(uint256 i) external view returns (bool, uint256, uint256, uint256) {
        Group storage g = groups[i];
        return (g.batch, g.id, g.amount, g.dayCapAtAccept);
    }

    function itemCount() external view returns (uint256) {
        return itemGroup.length;
    }

    function item(uint256 i) external view returns (uint256, uint256, uint32) {
        return (itemGroup[i], itemAmount[i], itemParent[i]);
    }

    function parentCount() external view returns (uint256) {
        return parents.length;
    }

    function actor(uint256 i) external view returns (address) {
        return actors[i];
    }

    function queuedSum() external view returns (uint256 s) {
        for (uint256 k; k < queued.length; ++k) {
            uint256 id = queued[k];
            if (id == 0) continue;
            BurnMint.MintItem[] storage items = itemsOf[id];
            for (uint256 i; i < items.length; ++i) {
                s += items[i].amount;
            }
        }
        for (uint256 k; k < claims.length; ++k) {
            BurnMint.Mint memory c = bm.getMint(claims[k]);
            if (c.status == BurnMint.Status.Queued) s += c.amount;
        }
    }
}

/// A mint on the ghost guest (`MockC8Verifier`), with `lanes` (Lane Z only: `confirmations == depth`).
abstract contract C8Setup is BurnMintBase {
    MockC8Verifier internal v;

    function _deployC8(uint8 lanes) internal {
        vm.warp(1_800_000_000);
        uint256 n = vm.getNonce(address(this));
        v = new MockC8Verifier(0x5090117958d3d77d600950040afe124519c9ad34e1e2152e8e358e3ee5e3ccc8);
        zz = new ZZEC(computeCreateAddress(address(this), n + 3)); // v at n, zz n+1, lc n+2, bm n+3
        ZcashLightClient.Params memory lp = _lcParams();
        lp.verifier = v;
        lc = new ZcashLightClient(lp, GENESIS, keccak256("genesis"), keccak256("root-genesis"));
        tipH = GENESIS;
        BurnMint.Params memory p = _params();
        p.zZEC = zz;
        p.lightClient = lc;
        p.verifier = v;
        p.allowedLanes = lanes;
        if (lanes == 4) p.confirmations = DEPTH; // C-3
        bm = new BurnMint(p);
        assertEq(bm.C8_EMPTY_ROOT(), v.emptyRoot());
        c8Root = v.emptyRoot();
        c8Size = 1;
        vm.deal(cpPoster, 100 ether);
        _advance(100);
    }
}

/// The invariants, on a deployment with Lane P and Lane Z (a test chain: both paths, one tag set).
contract BatchInvariants is C8Setup {
    BatchHandler internal h;

    function _lanes() internal pure virtual returns (uint8) {
        return 6;
    }

    function setUp() public override {
        _deployC8(_lanes());
        h = new BatchHandler(bm, v, governance);
        targetContract(address(h));
        bool p_ = _lanes() & 2 != 0;
        bytes4[] memory sel = new bytes4[](p_ ? 8 : 7);
        sel[0] = BatchHandler.batch.selector;
        sel[1] = BatchHandler.race.selector;
        sel[2] = BatchHandler.replay.selector;
        sel[3] = BatchHandler.stale.selector;
        sel[4] = BatchHandler.warp.selector;
        sel[5] = BatchHandler.advance.selector;
        sel[6] = BatchHandler.raise.selector;
        if (p_) sel[7] = BatchHandler.laneP_.selector;
        targetSelector(FuzzSelector({addr: address(h), selectors: sel}));
    }

    /// B1, and B2 as an equality against the ghost: every accepted zatoshi is burned, minted or
    /// queued, exactly.
    function invariant_B1_B2_supply_and_queue() public view {
        assertEq(zz.totalSupply(), bm.totalMinted(), "B1");
        assertEq(bm.totalBurned(), h.ghostBurned(), "B2: burned != accepted");
        assertEq(bm.totalMinted(), h.ghostMinted(), "B2: minted != the ghost's");
        assertEq(bm.totalQueued(), h.queuedSum(), "B2: queued != the queued batches and claims");
    }

    /// B3: no tag is accepted twice, and nobody holds zZEC the ghost didn't mint to it.
    function invariant_B3_one_mint_per_tag() public view {
        assertLe(h.maxAccept(), 1, "B3: a tag accepted twice");
        uint256 held;
        for (uint256 i; i < 4; ++i) {
            address a = h.actor(i);
            assertEq(zz.balanceOf(a), h.expected(a), "B3: a balance the ghost didn't mint");
            held += zz.balanceOf(a);
        }
        assertEq(held, zz.totalSupply());
    }

    /// B4: the slot is the ghost set's, moved only by accepted batches.
    function invariant_B4_tag_slot() public view {
        assertEq(bm.tagSlot(), _slot(h.root(), h.size()), "B4");
    }

    /// B7: mints accepted from any acceptance on, and minted, fit the daily capacity since then
    /// plus one day's cap; and (B6) minted items above any anchor's parent fit κ of the PoW above it.
    function invariant_B7_daily_and_pow_bounds() public view {
        uint256 ng = h.groupCount();
        uint256 dayNow = bm.dayCapacity();
        uint256 cap = bm.dailyMintCap();
        uint256 suffix; // minted in groups k..ng-1
        bool[] memory mintedG = new bool[](ng);
        for (uint256 k = ng; k > 0; --k) {
            (bool isBatch, uint256 id, uint256 amount, uint256 dayAt) = h.group(k - 1);
            bool m = isBatch
                ? bm.getBatch(id).status == BurnMint.BatchStatus.Minted
                : bm.getMint(id).status == BurnMint.Status.Minted;
            mintedG[k - 1] = m;
            if (m) suffix += amount;
            assertLe(suffix, dayNow - dayAt + cap, "B7: daily cap exceeded");
        }
        uint256 powNow = bm.capacityAt(uint256(lc.tipHeight()) + DEPTH);
        uint256 np = h.parentCount();
        uint256 ni = h.itemCount();
        for (uint256 q; q < np; ++q) {
            uint32 hq = h.parents(q);
            uint256 sum;
            for (uint256 i; i < ni; ++i) {
                (uint256 g, uint256 amount, uint32 ph) = h.item(i);
                if (mintedG[g] && ph >= hq) sum += amount;
            }
            assertLe(sum, powNow - bm.capacityAt(hq), "B6: PoW cap exceeded");
        }
    }

    function afterInvariant() external {
        if (!vm.envOr("P00R_INV_STATS", false)) return;
        string memory suite = _lanes() == 4 ? "BatchInvariantsLaneZ " : "BatchInvariants ";
        uint256 n = h.nameCount();
        for (uint256 i; i < n; ++i) {
            string memory a = h.names(i);
            if (_lanes() == 4 && keccak256(bytes(a)) == keccak256("laneP")) continue;
            bytes32 key = keccak256(bytes(a));
            vm.writeLine(
                "out/inv-stats.txt",
                string.concat(suite, a, " ", vm.toString(h.calls(key)), " ", vm.toString(h.noops(key)))
            );
        }
        vm.writeLine(
            "out/inv-stats.txt",
            string.concat(
                suite,
                "#run races=",
                vm.toString(h.races()),
                " replays=",
                vm.toString(h.replays()),
                " stales=",
                vm.toString(h.stales()),
                " lanePVoided=",
                vm.toString(h.pVoided()),
                " groups=",
                vm.toString(h.groupCount()),
                " swept=",
                vm.toString(h.swept())
            )
        );
    }
}

/// The same on mainnet's shape: Lane Z only, `confirmations == depth` (C-3), no per-tag map.
contract BatchInvariantsLaneZ is BatchInvariants {
    function _lanes() internal pure override returns (uint8) {
        return 4;
    }
}

/// Fuzz (MODEL-proof-batching § C-8 §3): tag sets drawn with repeats from a small universe, and
/// pairs of batches proven in sequence but submitted in either order, on mainnet's shape.
contract BatchFuzz is C8Setup {
    function setUp() public override {
        _deployC8(4);
    }

    /// Five batches of 1..4 tags from an 8-tag universe. A batch with a member or a repeat is
    /// refused by the guest; forged anyway, the contract refuses it. Each tag mints at most once,
    /// and the supply is exactly the distinct tags' amounts.
    function testFuzz_repeated_tags_mint_once(uint256 seed) public {
        bytes32[8] memory universe;
        for (uint256 i; i < 8; ++i) {
            universe[i] = _tag(keccak256(abi.encode("universe", i)));
            v.burn(universe[i], 1e6 + i, bm.mintBinding(alice, 1e6 + i, i));
        }
        bool[8] memory minted;
        uint256 supply;
        for (uint256 b; b < 5; ++b) {
            uint256 s = uint256(keccak256(abi.encode(seed, b)));
            uint256 n = 1 + s % 4;
            BurnMint.MintItem[] memory items = new BurnMint.MintItem[](n);
            bytes32[] memory tags = new bytes32[](n);
            bool fresh = true;
            for (uint256 i; i < n; ++i) {
                uint256 u = (s >> (8 * (i + 1))) % 8;
                items[i] = _item(alice, 1e6 + u, u, universe[u]);
                tags[i] = universe[u];
                if (minted[u]) fresh = false;
                for (uint256 j; j < i; ++j) {
                    if (tags[j] == tags[i]) fresh = false;
                }
            }
            if (!fresh) {
                vm.expectRevert(); // NotNew: the guest panics on a member or a repeat
                v.step(c8Root, tags);
                vm.expectRevert(BurnMint.InvalidProof.selector);
                bm.claimMints(items, c8Size, c8Root, keccak256(abi.encode("forged", b)), hex"01");
                continue;
            }
            bytes32 nr = v.step(c8Root, tags);
            bm.claimMints(items, c8Size, c8Root, nr, hex"01");
            c8Root = nr;
            c8Size += uint64(n);
            for (uint256 i; i < n; ++i) {
                uint256 u = (s >> (8 * (i + 1))) % 8;
                minted[u] = true;
                supply += 1e6 + u;
            }
        }
        assertEq(bm.totalBurned(), supply);
        assertEq(bm.tagSlot(), _slot(c8Root, c8Size));
    }

    /// A then B, proven in sequence (B on A's set): submitted B first, B is stale; A lands, then B.
    /// Racing (both on the same set): whichever lands first wins, the other is stale.
    function testFuzz_reordered_and_racing_batches(uint256 seed, bool bFirst, bool sameSet) public {
        uint256 na = 1 + seed % 3;
        uint256 nb = 1 + (seed >> 8) % 3;
        BurnMint.MintItem[] memory a = new BurnMint.MintItem[](na);
        BurnMint.MintItem[] memory b = new BurnMint.MintItem[](nb);
        bytes32[] memory ta = new bytes32[](na);
        bytes32[] memory tb = new bytes32[](nb);
        for (uint256 i; i < na; ++i) {
            ta[i] = _tag(keccak256(abi.encode("A", seed, i)));
            a[i] = _item(alice, 1e6, i, ta[i]);
            v.burn(ta[i], 1e6, bm.mintBinding(alice, 1e6, i));
        }
        for (uint256 i; i < nb; ++i) {
            tb[i] = _tag(keccak256(abi.encode("B", seed, i)));
            b[i] = _item(bob, 2e6, i, tb[i]);
            v.burn(tb[i], 2e6, bm.mintBinding(bob, 2e6, i));
        }
        bytes32 r0 = c8Root;
        uint64 s0 = c8Size;
        bytes32 ra = v.step(r0, ta);
        bytes32 rbOld = sameSet ? r0 : ra;
        uint64 sbOld = sameSet ? s0 : s0 + uint64(na);
        bytes32 rb = v.step(rbOld, tb);
        if (bFirst && !sameSet) {
            vm.expectRevert(BurnMint.StaleRoot.selector);
            bm.claimMints(b, sbOld, rbOld, rb, hex"01");
        }
        if (bFirst && sameSet) {
            bm.claimMints(b, s0, r0, rb, hex"01");
            vm.expectRevert(BurnMint.StaleRoot.selector);
            bm.claimMints(a, s0, r0, ra, hex"01");
            assertEq(bm.tagSlot(), _slot(rb, s0 + nb));
            return;
        }
        bm.claimMints(a, s0, r0, ra, hex"01");
        if (sameSet) {
            vm.expectRevert(BurnMint.StaleRoot.selector);
            bm.claimMints(b, s0, r0, rb, hex"01");
            assertEq(bm.tagSlot(), _slot(ra, s0 + na));
            return;
        }
        bm.claimMints(b, sbOld, rbOld, rb, hex"01");
        assertEq(bm.tagSlot(), _slot(rb, s0 + na + nb));
        assertEq(bm.totalBurned(), na * 1e6 + nb * 2e6);
    }

    address internal bob = makeAddr("bob");
}
