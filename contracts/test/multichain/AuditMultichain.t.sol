// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {R3Lib} from "../../src/registry/R3Lib.sol";
import {L1ToL2} from "../../src/registry/L1ToL2.sol";
import {R3MockMessenger} from "../../src/registry/R3MockMessenger.sol";
import {PrivatePoolV2X, IPoolStarkVerifier} from "../../src/multichain/PrivatePoolV2X.sol";
import {P00lOutbox} from "../../src/multichain/P00lOutbox.sol";
import {P00lInbox} from "../../src/multichain/P00lInbox.sol";
import {P00lHubL1} from "../../src/multichain/P00lHubL1.sol";
import {MultichainTestAsset} from "../../src/multichain/MultichainTestAsset.sol";
import {RootMsg, P00lLib} from "../../src/multichain/P00lLib.sol";
import {
    MockL2ToL1MessagePasser,
    MockOpPortal,
    MockArbSys,
    MockArbBridge,
    MockArbOutbox
} from "../../src/multichain/P00lMocks.sol";
import {MockSplitVerifier, MockSwitch} from "./MultichainMocks.sol";
import {MultichainBase} from "./MultichainBase.sol";

/// Regression tests of the ethskills multichain audit (an internal record
/// 2026-12-08.md), each built from its PoC in test/poc-mc-r1 or test/poc-mc-r2: the exploit now
/// fails. Local testing only (mock messengers, mock split verifier).
contract AuditMultichainTest is MultichainBase {
    address internal constant ATTACKER = address(0xa77ac);

    function setUp() public {
        _deployAll();
    }

    // ------------------------------------------------------------------ helpers

    function _fundA() internal {
        _exit(L1, A, 0, D0c, 0, 0);
        _exit(L1, A, 1, D1b, 0, 0);
        _carry(L1, A);
        _claim(A, L1, 0, 0, false);
    }

    /// A slot of route `route`'s ring on `c` whose root is nonzero, at least `minRoot` (the tests'
    /// synthetic roots grow), and claimable now.
    function _claimable(PrivatePoolV2X p, uint8 route, uint256 minRoot)
        internal
        view
        returns (bool ok, uint256 root, uint256 ri)
    {
        uint256 d = p.claimDelay() + p.ringStep();
        for (uint256 s; s < 64; ++s) {
            uint256 r = p.foreignRoots(route, s);
            if (r != 0 && r >= minRoot && vm.getBlockTimestamp() >= uint256(p.foreignAt(route, s)) + d) {
                return (true, r, p.FOREIGN_FLAG() | (uint256(route) << 128) | s);
            }
        }
    }

    function _claimPart1(uint256 c, uint256 root, uint256 ri) internal {
        vm.chainId(c);
        PrivatePoolV2X.TxArgs memory t = _txArgs(root, ri, 0);
        t.proof = abi.encode("claim", ++ctr);
        vm.prank(RELAYER);
        pool[c].transactPart1(t, _head(_ext(address(0), 0, 0)));
    }

    /// `_deployAll` again with the hub chain's route to A naming `slot1` as the destination token
    /// of asset slot 1 (the R1 PoC's `_redeploy`, on the new route field).
    function _redeployL1ToA(address slot1) internal {
        vm.chainId(L1);
        verifier = new MockSplitVerifier();
        sw = new MockSwitch();
        r3 = new R3MockMessenger();
        portal = new MockOpPortal();
        arbOutbox = new MockArbOutbox();
        arbBridge = new MockArbBridge(address(arbOutbox));
        arbOutbox.setBridge(arbBridge);
        vm.chainId(A);
        passer = new MockL2ToL1MessagePasser();
        vm.chainId(B);
        arbSys = new MockArbSys();
        uint256 n = vm.getNonce(address(this));
        address[5][3] memory at;
        for (uint256 k; k < 3; ++k) {
            for (uint256 j; j < 5; ++j) {
                at[k][j] = vm.computeCreateAddress(address(this), n + 5 * k + j);
            }
            ids[chains[k]] =
                [P00lLib.assetId(chains[k], at[k][2], at[k][0]), P00lLib.assetId(chains[k], at[k][2], at[k][1])];
        }
        address hubAt = vm.computeCreateAddress(address(this), n + 15);
        for (uint256 k; k < 3; ++k) {
            uint256 c = chains[k];
            vm.chainId(c);
            tk[c][0] = new MultichainTestAsset("mUSD multichain (no value)", "mUSD", 6, at[k][4], HOLDER, SUPPLY, L1);
            tk[c][1] = new MultichainTestAsset("mBTC multichain (no value)", "mBTC", 8, at[k][4], HOLDER, SUPPLY, L1);
            pool[c] = _newPool(c, at[k][3], at[k][4]);
            P00lOutbox.Config memory cfg = _outConfig(k, at, hubAt);
            if (c == L1) cfg.route0.dstTokens = [at[1][0], slot1, address(0), address(0)];
            outbox[c] = new P00lOutbox(cfg);
            inbox[c] = new P00lInbox(
                address(pool[c]),
                hubAt,
                P00lInbox.InRoute(chains[(k + 1) % 3], at[(k + 1) % 3][3]),
                P00lInbox.InRoute(chains[(k + 2) % 3], at[(k + 2) % 3][3])
            );
        }
        vm.chainId(L1);
        hub = new P00lHubL1(
            P00lHubL1.Config({
                entrySwitch: address(sw),
                localInbox: address(inbox[L1]),
                spoke0: P00lHubL1.Spoke(A, at[1][3], at[1][4], P00lLib.L2_OP, address(portal), L1ToL2.MOCK, address(r3), MIN_GAS),
                spoke1: P00lHubL1.Spoke(B, at[2][3], at[2][4], P00lLib.L2_ARB, address(arbBridge), L1ToL2.MOCK, address(r3), MIN_GAS)
            })
        );
        assertEq(address(hub), hubAt, "hub address");
        delete queue;
        vm.recordLogs();
        vm.startPrank(HOLDER);
        tk[L1][0].approve(address(pool[L1]), type(uint256).max);
        tk[L1][1].approve(address(pool[L1]), type(uint256).max);
        pool[L1].deposit(ids[L1][0], 1e11, _fresh(), new bytes(1185));
        pool[L1].deposit(ids[L1][1], 1e11, _fresh(), new bytes(1185));
        vm.stopPrank();
    }

    // ------------------------------------------------------------------ R1-01: forward front-run

    /// R1-01 (PoC `test_R1_01_forwardFrontRunTakesForwarderShare`): the copier's forward naming
    /// itself is refused inside the hour; a copy naming the pusher pays the pusher; the carrier that
    /// pushed, proved and finalized is paid the whole fee.
    function test_R1_01_forwardCopyCannotTakeTheShare() public {
        _fundA();
        _exit(A, L1, 0, D0a, 1000, 0);
        uint256 q = queue.length;
        _push(A, L1, CARRIER);
        RootMsg memory m = _rootMsgOf(q);
        assertTrue(_deliver(q), "finalized by the carrier");
        vm.chainId(L1);
        vm.prank(ATTACKER);
        vm.expectRevert(P00lHubL1.Exclusive.selector);
        hub.forward(m, ATTACKER, MIN_GAS, 0, 0);
        // Just before the hour ends: still refused.
        vm.warp(vm.getBlockTimestamp() + hub.FORWARD_EXCLUSIVE() - 1);
        vm.prank(ATTACKER);
        vm.expectRevert(P00lHubL1.Exclusive.selector);
        hub.forward(m, ATTACKER, MIN_GAS, 0, 0);
        // The attacker's copy of the carrier's own forward lands first: it pays the carrier.
        vm.prank(ATTACKER);
        hub.forward(m, CARRIER, MIN_GAS, 0, 0);
        _forward(m, CARRIER); // the carrier's, stale
        assertEq(tk[L1][0].balanceOf(CARRIER), 1000, "the carrier: 10 % + 90 %");
        assertEq(tk[L1][0].balanceOf(ATTACKER), 0, "the copier: nothing");
        assertEq(_supplyPlusInFlight(0), SUPPLY);
    }

    /// R1-01, liveness: after the hour anyone may forward naming itself (90 %); a later arrival of
    /// the same message does not restart the hour.
    function test_R1_01_afterTheHourAnyoneForwards() public {
        _fundA();
        _exit(A, L1, 0, D0a, 1000, 0);
        uint256 q = queue.length;
        _push(A, L1, CARRIER);
        RootMsg memory m = _rootMsgOf(q);
        assertTrue(_deliver(q));
        vm.chainId(L1);
        uint64 at = hub.arrivedAt(P00lLib.msgHash(m));
        assertEq(at, vm.getBlockTimestamp());
        vm.warp(vm.getBlockTimestamp() + hub.FORWARD_EXCLUSIVE());
        _forward(m, FORWARDER);
        assertEq(tk[L1][0].balanceOf(FORWARDER), 900, "forwarder 90 %");
        assertEq(tk[L1][0].balanceOf(CARRIER), 100, "pusher 10 %");
        assertEq(hub.arrivedAt(P00lLib.msgHash(m)), at, "first arrival kept");
    }

    // ------------------------------------------------------------------ R1-02 / R2-01: ring starvation

    /// R2-01 (PoC `test_R2_01_foreignRingStarvesClaims`): one root a second for three claim delays.
    /// From `claimDelay + ringStep` after the victim's root on, every second the ring holds a root that covers
    /// the victim's note and is old enough; claims are made under it along the way.
    function test_R2_01_floodEverySecondKeepsAClaimableRoot() public {
        vm.chainId(A);
        PrivatePoolV2X p = pool[A];
        uint8 route = _rt(A, L1);
        assertEq(p.ringStep(), RING_STEP, "ceil(600 / 61)");
        uint256 t0 = vm.getBlockTimestamp();
        vm.prank(address(inbox[A]));
        p.recordForeignRoot(route, 1000, 1); // the victim's note
        uint256 claims;
        for (uint256 k = 1; k <= 3 * CLAIM_DELAY; ++k) {
            vm.warp(t0 + k);
            vm.prank(address(inbox[A]));
            p.recordForeignRoot(route, 1000 + k, uint64(1 + k));
            (bool ok, uint256 root, uint256 ri) = _claimable(p, route, 1000);
            if (k < CLAIM_WAIT) {
                assertFalse(ok, "nothing is claimable before the delay");
                continue;
            }
            assertTrue(ok, "a claimable root covers the victim");
            if (k % 97 == 0) {
                _claimPart1(A, root, ri);
                ++claims;
            }
        }
        // 1,800 roots took at most one slot per 10 s.
        assertLe(p.foreignSeq(route), 3 * CLAIM_DELAY / 10 + 1, "rate-limited advance");
        assertGt(claims, 10);
        emit log_named_uint("claims made under the flood", claims);
    }

    /// R2-01 end to end (PoC `test_R2_01_realExitsStarveClaims`): 130 real exits L1 -> A, each
    /// pushed and delivered 9 s apart. From `claimDelay + ringStep` after the victim's root, a claimable root
    /// that covers the victim is always in the ring, and the victim claims under it mid-flood.
    function test_R2_01_realExitsNoLongerStarveClaims() public {
        uint8 route = _rt(A, L1);
        _exit(L1, A, 0, D0b, 0, 0);
        _carry(L1, A);
        uint256 t0 = vm.getBlockTimestamp();
        bool claimed;
        for (uint256 k; k < 130; ++k) {
            vm.warp(vm.getBlockTimestamp() + 9);
            _exit(L1, A, 0, D0a, 0, 0);
            _carry(L1, A);
            // The ring was empty before the victim: every root in it covers the victim's note.
            (bool ok, uint256 root, uint256 ri) = _claimable(pool[A], route, 1);
            if (vm.getBlockTimestamp() >= t0 + CLAIM_WAIT) {
                assertTrue(ok, "a claimable root");
                if (!claimed) {
                    _claimPart1(A, root, ri);
                    claimed = true;
                }
            }
        }
        assertTrue(claimed, "the victim claimed during the flood");
        assertLt(pool[A].foreignSeq(route), 131, "fewer slots than roots");
        assertEq(_supplyPlusInFlight(0), SUPPLY);
    }

    /// R1-02 (PoC `test_R1_02_rootFloodBlocksAllClaimsOnRoute`): 64 roots in one block after the
    /// honest note's delay all land in one new slot; the honest root stays claimable.
    function test_R1_02_floodInOneBlockKeepsTheHonestRoot() public {
        _exit(L1, A, 0, D0b, 0, 0);
        _carry(L1, A);
        vm.warp(vm.getBlockTimestamp() + CLAIM_WAIT);
        for (uint256 i; i < 64; ++i) {
            _exit(L1, A, 1, D1a, 0, 0);
            _carry(L1, A);
        }
        uint8 route = _rt(A, L1);
        assertEq(pool[A].foreignSeq(route), 2, "the honest slot, then one slot for the flood");
        (bool ok, uint256 root, uint256 ri) = _claimable(pool[A], route, 1);
        assertTrue(ok);
        assertEq(ri & 63, 1, "the honest root's slot");
        _claimPart1(A, root, ri);
        assertEq(inbox[A].mintedIn(route, 1), 64 * uint256(D1a));
    }

    /// The ring under any arrival pattern and any claim delay: once the first root is
    /// `claimDelay + ringStep` old, a claimable root that covers it is always in the ring.
    /// forge-config: multichain.fuzz.runs = 256
    function testFuzz_ringAlwaysHasAClaimableRoot(uint256 seed, uint256 delay) public {
        delay = bound(delay, 0, 7 days);
        vm.chainId(A);
        IERC20[] memory toks = new IERC20[](1);
        toks[0] = IERC20(address(tk[A][0]));
        uint256[] memory one = new uint256[](1);
        one[0] = 1e12;
        uint256[] memory md = new uint256[](1);
        md[0] = 1;
        PrivatePoolV2X p = new PrivatePoolV2X(
            IPoolStarkVerifier(address(verifier)), hasher, toks, one, one, md, 60, delay, address(0), address(this)
        );
        uint256 step = p.ringStep();
        assertEq(step, (delay + 60) / 61);
        uint256 t0 = vm.getBlockTimestamp();
        p.recordForeignRoot(0, 1000, 1);
        for (uint256 k = 1; k <= 300; ++k) {
            uint256 r = uint256(keccak256(abi.encode(seed, k)));
            // Mostly floods (gap 0 .. step), sometimes a pause of up to two delays.
            uint256 gap = r % 8 == 0 ? (r >> 8) % (2 * delay + 1) : (r >> 8) % (step + 1);
            vm.warp(vm.getBlockTimestamp() + gap);
            p.recordForeignRoot(0, 1000 + k, uint64(1 + k));
            if (vm.getBlockTimestamp() < t0 + delay + step) continue;
            (bool ok,,) = _claimable(p, 0, 1000);
            assertTrue(ok, "claimable root");
        }
    }

    /// Decision 4 (DECISIONS 2026-12-08): a root that overwrote a slot keeps the slot's first-write
    /// time, yet it cannot be claimed under before `claimDelay` has passed since its own arrival.
    /// Before the fix it was claimable `claimDelay` after the slot's first write, up to one
    /// `ringStep` early.
    function test_D4_overwritingRootWaitsItsOwnClaimDelay() public {
        vm.chainId(A);
        PrivatePoolV2X p = pool[A];
        uint8 route = _rt(A, L1);
        uint256 t0 = vm.getBlockTimestamp();
        vm.prank(address(inbox[A]));
        p.recordForeignRoot(route, 1000, 1); // opens a slot at t0
        uint256 t1 = t0 + RING_STEP - 1; // the latest second that still overwrites
        vm.warp(t1);
        vm.prank(address(inbox[A]));
        p.recordForeignRoot(route, 1001, 2);
        (uint256 root, uint256 ri, uint64 at) = p.currentForeignRoot(route);
        assertEq(p.foreignSeq(route), 1, "overwritten, not advanced");
        assertEq(root, 1001);
        assertEq(at, t0, "the slot keeps its first-write time");
        PrivatePoolV2X.TxArgs memory t = _txArgs(root, ri, 0);
        PrivatePoolV2X.ExtHead memory h = _head(_ext(address(0), 0, 0));
        t.proof = abi.encode("d4", ++ctr);
        // The old bound (first write + claimDelay, which the root reached 9 s early), the last
        // second before the root's own claimDelay, and the last second before the new bound:
        // all refused.
        uint256[3] memory early = [t0 + CLAIM_DELAY, t1 + CLAIM_DELAY - 1, t0 + CLAIM_WAIT - 1];
        for (uint256 i; i < 3; ++i) {
            vm.warp(early[i]);
            vm.prank(RELAYER);
            vm.expectRevert(PrivatePoolV2X.RootTooYoung.selector);
            p.transactPart1(t, h);
        }
        // At first write + claimDelay + ringStep (here one second after the root's own
        // claimDelay): accepted.
        vm.warp(t0 + CLAIM_WAIT);
        assertGe(vm.getBlockTimestamp(), t1 + CLAIM_DELAY, "the root's own age is claimDelay");
        vm.prank(RELAYER);
        p.transactPart1(t, h);
    }

    // ------------------------------------------------------------------ R1-03 / R1-04: route assets

    /// R1-03: the outbox derives each destination id from the destination's token; on the harness
    /// they equal the destination p00l's own list.
    function test_R1_03_destinationIdsAreDerivedOnChain() public {
        for (uint256 k; k < 3; ++k) {
            uint256 c = chains[k];
            vm.chainId(c);
            for (uint256 j = 1; j < 3; ++j) {
                uint256 d = chains[(k + j) % 3];
                P00lOutbox.RouteInfo memory r = outbox[c].routeOf(d);
                uint32[4] memory theirs = pool[d].assetIds();
                for (uint256 i; i < 4; ++i) {
                    assertEq(r.dstAssetIds[i], theirs[i], "the destination's id");
                }
            }
        }
    }

    function _publicPool(address outboxAt, address inboxAt, MultichainTestAsset[2] memory t)
        internal
        returns (PrivatePoolV2X)
    {
        IERC20[] memory toks = new IERC20[](2);
        toks[0] = IERC20(address(t[0]));
        toks[1] = IERC20(address(t[1]));
        uint256[] memory caps = new uint256[](2);
        caps[0] = 1e12;
        caps[1] = 1e12;
        uint256[] memory md = new uint256[](2);
        md[0] = 1;
        md[1] = 1;
        return new PrivatePoolV2X(
            IPoolStarkVerifier(address(verifier)), hasher, toks, caps, caps, md, 60, CLAIM_DELAY, outboxAt, inboxAt
        );
    }

    function _publicRoute(uint256 dest, address destPool, address[4] memory dst)
        internal
        pure
        returns (P00lOutbox.Route memory r)
    {
        r.destChainId = dest;
        r.destPool = destPool;
        r.kind = P00lLib.L2_OP;
        r.messenger = P00lLib.OP_L2_TO_L1;
        r.minGas = MIN_GAS;
        r.dstTokens = dst;
    }

    /// Deploys a p00l and its outbox on Base Sepolia's id with both routes naming `dst` and
    /// `destPool` (0: the p00l itself); returns whether the outbox's constructor accepted.
    function _publicOutbox(MultichainTestAsset[2] memory t, address[4] memory dst, address destPool)
        internal
        returns (bool ok, P00lOutbox o)
    {
        uint256 n = vm.getNonce(address(this));
        address outAt = vm.computeCreateAddress(address(this), n + 1);
        PrivatePoolV2X p = _publicPool(outAt, address(0x1b0c), t);
        P00lOutbox.Config memory cfg;
        cfg.pool = address(p);
        cfg.hub = address(0x4ab);
        address dp = destPool == address(0) ? address(p) : destPool;
        cfg.route0 = _publicRoute(R3Lib.SEPOLIA, dp, dst);
        cfg.route1 = _publicRoute(R3Lib.ARBITRUM_SEPOLIA, dp, dst);
        cfg.denominations[0] = [D0a, D0b, D0c];
        cfg.denominations[1] = [D1a, D1b, uint96(0)];
        try this.newOutbox(cfg) returns (P00lOutbox x) {
            (ok, o) = (true, x);
        } catch (bytes memory err) {
            assertEq(bytes4(err), P00lOutbox.BadParams.selector, "refused as BadParams");
        }
    }

    function newOutbox(P00lOutbox.Config memory cfg) external returns (P00lOutbox) {
        return new P00lOutbox(cfg);
    }

    /// R1-03 (PoC `test_R1_03_swappedDstIdsMintTheWrongAsset`): on the public test chains a route
    /// must name this p00l's own tokens and address (one deployer, the same nonces on the three
    /// chains): swapped tokens, a foreign token or another p00l address cannot be configured, and
    /// the ids are the destination's formula for the same token.
    function test_R1_03_publicChainsRefuseASwappedOrForeignTable() public {
        vm.chainId(R3Lib.BASE_SEPOLIA);
        MultichainTestAsset[2] memory t = [
            new MultichainTestAsset("mUSD multichain (no value)", "mUSD", 6, address(0x1b0c), HOLDER, SUPPLY, R3Lib.SEPOLIA),
            new MultichainTestAsset("mBTC multichain (no value)", "mBTC", 8, address(0x1b0c), HOLDER, SUPPLY, R3Lib.SEPOLIA)
        ];
        (bool ok,) = _publicOutbox(t, [address(t[1]), address(t[0]), address(0), address(0)], address(0));
        assertFalse(ok, "swapped tokens refused");
        (ok,) = _publicOutbox(t, [address(t[0]), address(0xf0e1), address(0), address(0)], address(0));
        assertFalse(ok, "a foreign token refused");
        (ok,) = _publicOutbox(t, [address(t[0]), address(0), address(0), address(0)], address(0));
        assertFalse(ok, "a listed slot left out refused");
        (ok,) = _publicOutbox(t, [address(t[0]), address(t[1]), address(0), address(0)], address(0xd00d));
        assertFalse(ok, "another destination p00l address refused");
        P00lOutbox o;
        (ok, o) = _publicOutbox(t, [address(t[0]), address(t[1]), address(0), address(0)], address(0));
        assertTrue(ok, "the same tokens and p00l address");
        P00lOutbox.RouteInfo memory r = o.routeOf(R3Lib.SEPOLIA);
        assertEq(r.dstAssetIds[0], P00lLib.assetId(R3Lib.SEPOLIA, o.pool(), address(t[0])));
        assertEq(r.dstAssetIds[1], P00lLib.assetId(R3Lib.SEPOLIA, o.pool(), address(t[1])));
    }

    /// R1-04: on the public test chains the inbox's source outboxes must be at its own p00l's
    /// outbox address (the same on the three chains).
    function test_R1_04_publicInboxRefusesAnotherSourceOutbox() public {
        vm.chainId(R3Lib.ARBITRUM_SEPOLIA);
        MultichainTestAsset[2] memory t = [
            new MultichainTestAsset("mUSD multichain (no value)", "mUSD", 6, address(0x1b0c), HOLDER, SUPPLY, R3Lib.SEPOLIA),
            new MultichainTestAsset("mBTC multichain (no value)", "mBTC", 8, address(0x1b0c), HOLDER, SUPPLY, R3Lib.SEPOLIA)
        ];
        address own = address(0x0b0c);
        uint256 n = vm.getNonce(address(this));
        PrivatePoolV2X p = _publicPool(own, vm.computeCreateAddress(address(this), n + 1), t);
        vm.expectRevert(P00lInbox.BadParams.selector);
        new P00lInbox(
            address(p), address(0x4ab), P00lInbox.InRoute(R3Lib.SEPOLIA, own), P00lInbox.InRoute(R3Lib.BASE_SEPOLIA, address(0xbad))
        );
        n = vm.getNonce(address(this));
        p = _publicPool(own, vm.computeCreateAddress(address(this), n + 1), t);
        P00lInbox inb = new P00lInbox(
            address(p), address(0x4ab), P00lInbox.InRoute(R3Lib.SEPOLIA, own), P00lInbox.InRoute(R3Lib.BASE_SEPOLIA, own)
        );
        (, address src,) = inb.routeOf(R3Lib.BASE_SEPOLIA);
        assertEq(src, own);
    }

    /// R1-04 (PoC `test_R1_04_unlistedDstIdFreezesTheRouteForever`, local harness): a route slot
    /// whose destination token A's p00l does not list is skipped; the route stays live for the
    /// other asset, the skipped value stays in flight (I-M1), and its notes on A are inert.
    function test_R1_04_unlistedSlotIsSkippedTheRouteLives() public {
        address bogus = address(0xb0905);
        _redeployL1ToA(bogus);
        vm.chainId(L1);
        uint32 badId = outbox[L1].routeOf(A).dstAssetIds[1];
        assertEq(badId, P00lLib.assetId(A, address(pool[A]), bogus));
        _exit(L1, A, 0, D0c, 0, 0);
        _exit(L1, A, 1, D1b, 7, 0);
        uint256 q = queue.length;
        _push(L1, A, CARRIER);
        assertTrue(_deliver(q), "delivered, not reverted");
        uint8 route = _rt(A, L1);
        assertEq(inbox[A].stateOf(route).leafCount, 2, "the root is accepted");
        assertEq(inbox[A].mintedIn(route, 1), 0, "the unlisted slot is not minted ...");
        assertEq(inbox[A].feesMinted(route, 1), 0, "... nor its fees");
        assertEq(_supplyPlusInFlight(1), SUPPLY, "I-M1: the skipped value stays in flight");
        // Later exits keep flowing.
        for (uint256 i; i < 3; ++i) {
            _exit(L1, A, 0, D0a, 0, 0);
            _carry(L1, A);
        }
        assertEq(inbox[A].stateOf(route).leafCount, 5, "the route is live");
        assertEq(_supplyPlusInFlight(0), SUPPLY);
        // A claim that would withdraw the unlisted asset on A is refused (the notes are inert).
        vm.chainId(A);
        (uint256 root, uint256 ri,) = pool[A].currentForeignRoot(route);
        vm.warp(vm.getBlockTimestamp() + CLAIM_WAIT);
        PrivatePoolV2X.TxArgs memory t = _txArgs(root, ri, badId);
        t.proof = abi.encode("p1", ++ctr);
        vm.prank(RELAYER);
        vm.expectRevert(PrivatePoolV2X.UnknownAsset.selector);
        pool[A].transactPart1(t, _head(_ext(USER, D1b, 0)));
    }

    // ------------------------------------------------------------------ R1-06: TreeFull in part 1

    /// R1-06 (PoC `test_R1_06_checkExitMissesTreeFull`): at 2^24 route leaves part 1 refuses the
    /// exit, so no note is locked.
    function test_R1_06_partOneRefusesAFullRouteTree() public {
        _exit(L1, A, 0, D0a, 0, 0);
        vm.chainId(L1);
        bytes32 slot = keccak256(abi.encode(A, uint256(0)));
        vm.store(address(outbox[L1]), slot, bytes32(uint256(1 << 24)));
        (uint256 root, uint256 ri) = pool[L1].currentRoot();
        PrivatePoolV2X.TxArgs memory t = _txArgs(root, ri, ids[L1][0]);
        PrivatePoolV2X.ExtData memory e = _ext(address(outbox[L1]), D0a, 0);
        PrivatePoolV2X.Exit memory x = PrivatePoolV2X.Exit(A, address(pool[A]), _fresh(), 0);
        t.proof = abi.encode("part1", ++ctr);
        vm.prank(RELAYER);
        vm.expectRevert(P00lOutbox.TreeFull.selector);
        pool[L1].transactPart1Exit(t, _head(e), x);
        assertEq(pool[L1].lockedUntil(t.nullifiers[0]), 0, "nothing locked");
    }

    // ------------------------------------------------------------------ R2-02: inbound and the cap

    /// R2-02 (PoC `test_R2_02_inboundAtCapBlocksDeposits`): inbound credit at the cap no longer
    /// blocks deposits; the cap still bounds the deposit-backed share; outflows draw on inbound
    /// credit first.
    function test_R2_02_inboundDoesNotBlockDeposits() public {
        vm.chainId(A);
        PrivatePoolV2X p = pool[A];
        uint32 aid = ids[A][0];
        vm.startPrank(address(inbox[A]));
        tk[A][0].mint(address(p), 1e13);
        p.creditInbound(aid, 1e13);
        tk[A][0].mint(USER, 1e13);
        vm.stopPrank();
        assertEq(p.inboundHeld(aid), 1e13);
        vm.startPrank(USER);
        tk[A][0].approve(address(p), type(uint256).max);
        p.deposit(aid, 1e6, _fresh(), new bytes(1185));
        for (uint256 i; i < 9; ++i) {
            p.deposit(aid, 1e12, _fresh(), new bytes(1185));
        }
        // Deposit-backed: 9e12 + 1e6; one more 1e12 would pass the 1e13 cap.
        vm.expectRevert(PrivatePoolV2X.PoolCapExceeded.selector);
        p.deposit(aid, 1e12, _fresh(), new bytes(1185));
        p.deposit(aid, 1e12 - 1e6, _fresh(), new bytes(1185));
        vm.stopPrank();
        assertEq(p.totals(aid) - p.inboundHeld(aid), 1e13, "deposit-backed share at the cap");
        // A withdrawal draws on inbound credit first: the deposit budget does not grow.
        (uint256 root, uint256 ri) = p.currentRoot();
        _spend(A, _txArgs(root, ri, aid), _ext(USER, 1e12, 0), false, _noExit());
        assertEq(p.inboundHeld(aid), 9e12);
        assertEq(p.totals(aid) - p.inboundHeld(aid), 1e13);
        vm.prank(USER);
        vm.expectRevert(PrivatePoolV2X.PoolCapExceeded.selector);
        p.deposit(aid, 1e6, _fresh(), new bytes(1185));
        assertEq(tk[A][0].balanceOf(address(p)), p.totals(aid), "solvent");
    }

    // ------------------------------------------------------------------ R2-03: recipient the outbox

    /// R2-03 (PoC `test_R2_03_plainWithdrawalToOutboxStrandsTokens`): an ordinary spend naming the
    /// outbox or the inbox as recipient is refused in part 1, part 2 and the preflight.
    function test_R2_03_ordinarySpendToOutboxOrInboxRefused() public {
        vm.chainId(L1);
        address[2] memory bad = [address(outbox[L1]), address(inbox[L1])];
        for (uint256 i; i < 2; ++i) {
            (uint256 root, uint256 ri) = pool[L1].currentRoot();
            PrivatePoolV2X.TxArgs memory t = _txArgs(root, ri, ids[L1][0]);
            PrivatePoolV2X.ExtData memory e = _ext(bad[i], D0b, 0);
            t.proof = abi.encode("p1", ++ctr);
            vm.prank(RELAYER);
            vm.expectRevert(PrivatePoolV2X.BadRecipient.selector);
            pool[L1].transactPart1(t, _head(e));
            vm.prank(RELAYER);
            vm.expectRevert(PrivatePoolV2X.BadRecipient.selector);
            pool[L1].transactPart2(t, e, abi.encode(keccak256(t.proof), bytes32(0)));
            vm.expectRevert(PrivatePoolV2X.BadRecipient.selector);
            pool[L1].checkPart2(t, e, hex"00");
        }
        assertEq(tk[L1][0].balanceOf(address(outbox[L1])), 0);
        // The exit path still pays the outbox (and burns it all).
        _exit(L1, A, 0, D0b, 0, 0);
        assertEq(tk[L1][0].balanceOf(address(outbox[L1])), 0);
        assertEq(outbox[L1].leafCountOf(A), 1);
    }

    // ------------------------------------------------------------------ R2-04: part 2 preflight

    /// R2-04 (PoC `test_R2_04_noCheckPart2Preflight`): `checkPart2` and `checkPart2Exit` verify
    /// part 2 before part 1 is sent, with no effects; a bad half or a refused route fails there.
    function test_R2_04_checkPart2PreflightsBothKinds() public {
        vm.chainId(L1);
        PrivatePoolV2X p = pool[L1];
        (uint256 root, uint256 ri) = p.currentRoot();
        // An ordinary withdrawal.
        PrivatePoolV2X.TxArgs memory t = _txArgs(root, ri, ids[L1][0]);
        PrivatePoolV2X.ExtData memory e = _ext(USER, 1e6, 0);
        bytes memory part1 = abi.encode("p1", ++ctr);
        t.proof = part1;
        bytes memory state = p.part1State(t, _head(e), p.extHashHead(_head(e)));
        t.proof = abi.encode(keccak256(part1));
        p.checkPart2(t, e, state);
        t.proof = hex"02";
        vm.expectRevert(MockSplitVerifier.BadPart2.selector);
        p.checkPart2(t, e, state);
        // The preflight changed nothing: both parts land.
        t.proof = part1;
        vm.prank(RELAYER);
        p.transactPart1(t, _head(e));
        t.proof = abi.encode(keccak256(part1));
        vm.prank(RELAYER);
        p.transactPart2(t, e, state);
        assertEq(tk[L1][0].balanceOf(USER), 1e6);

        // An exit.
        (root, ri) = p.currentRoot();
        t = _txArgs(root, ri, ids[L1][0]);
        e = _ext(address(outbox[L1]), D0a + 10, 0);
        PrivatePoolV2X.Exit memory x = PrivatePoolV2X.Exit(A, address(pool[A]), _fresh(), 10);
        part1 = abi.encode("p1", ++ctr);
        t.proof = part1;
        state = p.part1State(t, _head(e), p.exitHashHead(_head(e), x));
        t.proof = abi.encode(keccak256(part1));
        p.checkPart2Exit(t, e, x, state);
        // A copy: `y = x` would alias the memory struct and change `x` too.
        PrivatePoolV2X.Exit memory y = PrivatePoolV2X.Exit(x.destChainId, address(0xd00d), x.pB, x.carryFee);
        vm.expectRevert(P00lOutbox.UnknownRoute.selector);
        p.checkPart2Exit(t, e, y, state);
        y = PrivatePoolV2X.Exit(A, address(pool[A]), x.pB + 1, 10);
        vm.expectRevert(MockSplitVerifier.BadPart2.selector);
        p.checkPart2Exit(t, e, y, state); // another pB: another exitHash
        // Paused: part 2 reads no pause (decision 5), so its preflight agrees and passes.
        sw.set(true);
        assertFalse(outbox[L1].exitsOpen());
        p.checkPart2Exit(t, e, x, state);
    }

    // ------------------------------------------------------------------ decision 5 (R2-05)

    /// Part 1 of an exit of `D0a` from `c` to `d`; returns what its part 2 needs.
    function _exitPart1(uint256 c, uint256 d)
        internal
        returns (PrivatePoolV2X.TxArgs memory t, PrivatePoolV2X.ExtData memory e, PrivatePoolV2X.Exit memory x, bytes memory state)
    {
        vm.chainId(c);
        (uint256 root, uint256 ri) = pool[c].currentRoot();
        t = _txArgs(root, ri, ids[c][0]);
        e = _ext(address(outbox[c]), D0a, 0);
        x = PrivatePoolV2X.Exit(d, address(pool[d]), _fresh(), 0);
        bytes memory part1 = abi.encode("d5", ++ctr);
        t.proof = part1;
        state = pool[c].part1State(t, _head(e), pool[c].exitHashHead(_head(e), x));
        vm.prank(RELAYER);
        pool[c].transactPart1Exit(t, _head(e), x);
        t.proof = abi.encode(keccak256(part1));
    }

    /// A new exit's part 1 on `c` while paused: refused.
    function _part1Refused(uint256 c, uint256 d) internal {
        vm.chainId(c);
        (uint256 root, uint256 ri) = pool[c].currentRoot();
        PrivatePoolV2X.TxArgs memory t = _txArgs(root, ri, ids[c][0]);
        PrivatePoolV2X.ExtData memory e = _ext(address(outbox[c]), D0a, 0);
        PrivatePoolV2X.Exit memory x = PrivatePoolV2X.Exit(d, address(pool[d]), _fresh(), 0);
        t.proof = abi.encode("d5-new", ++ctr);
        vm.prank(RELAYER);
        vm.expectRevert(P00lOutbox.ExitsPaused.selector);
        pool[c].transactPart1Exit(t, _head(e), x);
    }

    /// Decision 5 (DECISIONS 2026-12-08, audit R2-05): the pause is read in an exit's part 1 only.
    /// An exit whose part 1 landed finishes with part 2 after the pause (its preflight agrees); a
    /// new exit's part 1 is refused while paused. On the hub chain (the switch) and on a spoke
    /// (the pushed flag). Before the fix part 2 reverted with `ExitsPaused`.
    function test_D5_begunExitFinishesWhilePaused() public {
        // The hub chain.
        (PrivatePoolV2X.TxArgs memory t, PrivatePoolV2X.ExtData memory e, PrivatePoolV2X.Exit memory x, bytes memory state) =
            _exitPart1(L1, A);
        sw.set(true);
        assertFalse(outbox[L1].exitsOpen());
        _part1Refused(L1, A);
        vm.chainId(L1);
        pool[L1].checkPart2Exit(t, e, x, state);
        uint64 before = outbox[L1].leafCountOf(A);
        vm.prank(RELAYER);
        pool[L1].transactPart2Exit(t, e, x, state);
        assertEq(outbox[L1].leafCountOf(A), before + 1, "the begun exit's route note");
        _part1Refused(L1, A); // still paused for new exits
        assertEq(_supplyPlusInFlight(0), SUPPLY);

        // A spoke: part 1 on A, then the hub pushes the pause to A.
        sw.set(false);
        _fundA();
        (t, e, x, state) = _exitPart1(A, B);
        sw.set(true);
        vm.chainId(L1);
        uint256 q = queue.length;
        hub.pushPause(A, MIN_GAS, 0, 0);
        _collect();
        assertTrue(_deliver(q));
        assertFalse(outbox[A].exitsOpen());
        _part1Refused(A, B);
        vm.chainId(A);
        pool[A].checkPart2Exit(t, e, x, state);
        before = outbox[A].leafCountOf(B);
        vm.prank(RELAYER);
        pool[A].transactPart2Exit(t, e, x, state);
        assertEq(outbox[A].leafCountOf(B), before + 1, "the spoke's begun exit");
        assertEq(_supplyPlusInFlight(0), SUPPLY);
    }
}
