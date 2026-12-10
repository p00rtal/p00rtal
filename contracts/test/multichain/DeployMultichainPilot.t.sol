// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, console2} from "forge-std/Test.sol";
import {R3Lib} from "../../src/registry/R3Lib.sol";
import {R3MockMessenger} from "../../src/registry/R3MockMessenger.sol";
import {EntrySwitch} from "../../src/EntrySwitch.sol";
import {PilotWorkRoot} from "../../script/r3pilot/PilotStandIns.sol";
import {PrivatePoolV2X} from "../../src/multichain/PrivatePoolV2X.sol";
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
import {DeployMultichainPilot} from "../../script/DeployMultichainPilot.s.sol";
import {PilotSplitVerifier} from "../../script/mcpilot/PilotSplitVerifier.sol";
import {McJourney} from "../../script/mcpilot/McJourney.s.sol";

/// The multichain pilot's deploy script end to end, in process (FOUNDRY_PROFILE=multichain), on the
/// local-fast chain ids with the messengers mocked as the multichain tests do: the env entry points
/// `deploy()` on both spokes then the hub, `check()` on each, the JSON per chain, then the wiring
/// invariants: every route's authenticated sender (accepted from it, refused from anyone else), the
/// pause (only the switch's Safe closes it, only the aliased hub pushes it to a spoke), asset ids
/// bound to chain and p00l, the supply minted once on its home chain, and the refusals (a second
/// deploy, a moved nonce, public chains with two deployers or two nonces, an L1 p00l on Sepolia).
/// The default layout is the v0.1 amendment's (2026-12-08): the hub chain runs the hub only, the
/// p00ls are on the two spokes, the supply is minted on the OP-like spoke; `test_l1PoolLayout`
/// deploys v0.1's three p00ls (MCP_L1_POOL=1, local only). The runtime size of every contract is
/// checked against each chain's measured create cost and EIP-7825's per-transaction cap. The three
/// chains share one EVM here, so each chain has its own deployer (`MCP_DEPLOYER_<id>`, local
/// profile only); on the anvils and the public chains one deployer at one nonce gives one address set.
contract DeployMultichainPilotTest is Test {
    /// Creation cost per runtime byte, measured on the live chains by `mc-pilot.sh probe`
    /// (eth_estimateGas of initcodes returning N zero bytes, read only, through Tor, 2026-12-08;
    /// DESIGN-multichain-p00ls-v0.1, "v0.1 amendment: Sepolia as hub only"): Sepolia about 1,555
    /// gas a byte (16,610 B: 25,830,750 gas; 9,662 B: 15,113,611), Base Sepolia and Arbitrum Sepolia
    /// about 205 (the p00l: 3.4 M).
    uint256 internal constant SEPOLIA_GAS_PER_BYTE = 1555;
    uint256 internal constant L2_GAS_PER_BYTE = 205;
    /// EIP-7825: the most gas one transaction may use.
    uint256 internal constant TX_GAS_CAP = 16_777_216;
    /// The pilot's rule for every contract created on Sepolia (the cap allows ~10.7 kB; 10,000 B
    /// keeps 1.2 M gas for the constructor and the estimate's error).
    uint256 internal constant SEPOLIA_MAX_RUNTIME = 10_000;
    /// EIP-170.
    uint256 internal constant MAX_CODE = 24_576;

    uint256 internal constant L1 = R3Lib.LOCAL_L1;
    uint256 internal constant A = R3Lib.LOCAL_L2_A;
    uint256 internal constant B = R3Lib.LOCAL_L2_B;
    string internal constant OUT = "out/mcpilot/test";

    DeployMultichainPilot internal s;
    address internal d0 = makeAddr("mc deployer hub");
    address internal d1 = makeAddr("mc deployer A");
    address internal d2 = makeAddr("mc deployer B");
    address internal op = makeAddr("mc operator");
    R3MockMessenger internal r3;
    MockOpPortal internal portal;
    MockArbOutbox internal arbOutbox;
    MockArbBridge internal arbBridge;
    MockL2ToL1MessagePasser internal passer;
    MockArbSys internal arbSys;
    DeployMultichainPilot.Addrs[3] internal at;
    uint256[3] internal chains = [L1, A, B];

    function setUp() public {
        s = new DeployMultichainPilot();
        vm.chainId(L1);
        r3 = new R3MockMessenger();
        portal = new MockOpPortal();
        arbOutbox = new MockArbOutbox();
        arbBridge = new MockArbBridge(address(arbOutbox));
        arbOutbox.setBridge(arbBridge);
        vm.chainId(A);
        passer = new MockL2ToL1MessagePasser();
        vm.chainId(B);
        arbSys = new MockArbSys();

    }

    /// The env is process-wide and forge runs tests in parallel: every step that reads or writes it
    /// (and the JSON files) runs inside one test, in order.
    function _deployAll() internal {
        vm.setEnv("MCP_DEPLOYER", vm.toString(d0));
        vm.setEnv("MCP_DEPLOYER_31338", vm.toString(d1));
        vm.setEnv("MCP_DEPLOYER_3133731", vm.toString(d2));
        vm.setEnv("MCP_NONCE", "0");
        vm.setEnv("MCP_OPERATOR", vm.toString(op));
        vm.setEnv("MCP_LOCK_HUB", "120");
        vm.setEnv("MCP_LOCK_OP", "60");
        vm.setEnv("MCP_LOCK_ARB", "60");
        vm.setEnv("MCP_CLAIM_DELAY", "600");
        vm.setEnv("MCP_MIN_GAS_TO_L2", "400000");
        vm.setEnv("MCP_MIN_GAS_TO_L1", "100000");
        vm.setEnv("MCP_LOCAL_R3", vm.toString(address(r3)));
        vm.setEnv("MCP_LOCAL_PORTAL", vm.toString(address(portal)));
        vm.setEnv("MCP_LOCAL_ARB_OUTBOX", vm.toString(address(arbOutbox)));
        vm.setEnv("MCP_LOCAL_ARB_BRIDGE", vm.toString(address(arbBridge)));
        vm.setEnv("MCP_LOCAL_PASSER", vm.toString(address(passer)));
        vm.setEnv("MCP_LOCAL_ARBSYS", vm.toString(address(arbSys)));
        vm.setEnv("MCP_OUT_DIR", OUT);
        for (uint256 k; k < 3; ++k) {
            string memory f = s.outPath(chains[k]);
            if (vm.exists(f)) vm.removeFile(f);
        }

        // Spokes first, then the hub (as on the public chains).
        vm.chainId(A);
        at[1] = s.deploy();
        vm.chainId(B);
        at[2] = s.deploy();
        vm.chainId(L1);
        at[0] = s.deploy();
    }

    function test_deployScriptEndToEnd() public {
        _deployAll();
        _deploysAsPredictedAndWritesTheJson();
        _runtimeSizesFitEachChain();
        _eachRouteAcceptsOnlyItsAuthenticatedSender();
        _assetIdsBoundToChainAndP00l();
        _supplyMintedOnceOnItsHome();
        _standInVerifierIsOperatorOnly();
        _perChainOverridesAreLocalOnly();
        _pauseRoles();
        _refusesASecondDeploy();
    }

    /// Every contract the default plan creates on the hub chain (Sepolia) is at most 10,000 B of
    /// runtime and fits under the per-transaction cap at Sepolia's measured cost a byte; every
    /// contract on the spokes fits at the L2s' cost. The p00l does not fit on Sepolia: the reason
    /// the hub chain runs the hub only.
    function _runtimeSizesFitEachChain() internal {
        address[3] memory hubSet = [at[0].workRoot, at[0].entrySwitch, at[0].hub];
        string[3] memory hubNames = ["PilotWorkRoot", "EntrySwitch", "P00lHubL1"];
        for (uint256 i; i < 3; ++i) {
            uint256 n = hubSet[i].code.length;
            assertGt(n, 0, "deployed on the hub chain");
            console2.log(string.concat("Sepolia: ", hubNames[i], " runtime B, est. create gas"), n, n * SEPOLIA_GAS_PER_BYTE);
            assertLe(n, SEPOLIA_MAX_RUNTIME, "a Sepolia contract above 10,000 B of runtime");
            assertLe(n * SEPOLIA_GAS_PER_BYTE, TX_GAS_CAP, "a Sepolia create above the per-transaction cap");
        }
        // Nothing else on the hub chain: its deployer sent the hub set only.
        assertEq(vm.getNonce(d0), 3, "three transactions on the hub chain");
        assertEq(at[0].pool.code.length, 0, "no p00l on the hub chain");
        address[8] memory spokeSet = [
            at[1].hasher, at[1].verifier, at[1].tokens[0], at[1].tokens[1], at[1].tokens[2], at[1].pool, at[1].outbox, at[1].inbox
        ];
        uint256 largest;
        for (uint256 i; i < 8; ++i) {
            uint256 n = spokeSet[i].code.length;
            assertGt(n, 0, "deployed on the spoke");
            assertLe(n, MAX_CODE, "EIP-170");
            assertLe(n * L2_GAS_PER_BYTE, TX_GAS_CAP, "an L2 create above the per-transaction cap");
            if (n > largest) largest = n;
        }
        uint256 p00l = at[1].pool.code.length;
        console2.log("spokes: PrivatePoolV2X runtime B, est. create gas on an L2", p00l, p00l * L2_GAS_PER_BYTE);
        console2.log("spokes: P00lOutbox, P00lInbox runtime B", at[1].outbox.code.length, at[1].inbox.code.length);
        console2.log("spokes: hasher, verifier stand-in, asset runtime B", at[1].hasher.code.length, at[1].verifier.code.length);
        console2.log("spokes: asset runtime B", at[1].tokens[0].code.length);
        assertEq(largest, p00l, "the p00l is the largest contract");
        assertGt(p00l * SEPOLIA_GAS_PER_BYTE, TX_GAS_CAP, "the p00l would not fit on Sepolia (why it is hub only)");
    }

    function _perChainOverridesAreLocalOnly() internal {
        vm.setEnv("MCP_DEPLOYER_84532", vm.toString(d1));
        vm.chainId(R3Lib.SEPOLIA);
        vm.expectRevert(bytes("mc pilot: per-chain deployers or nonces are for the local profile only"));
        s.planFromEnv();
        vm.setEnv("MCP_DEPLOYER_84532", "");
    }

    function _plan() internal returns (DeployMultichainPilot.Plan memory p) {
        vm.chainId(L1);
        p = s.planFromEnv();
    }

    function _deploysAsPredictedAndWritesTheJson() internal {
        DeployMultichainPilot.Plan memory p = _plan();
        assertFalse(p.l1Pool, "the default: the hub chain runs the hub only");
        assertEq(s.homeOf(p), A, "the assets' home: the OP-like spoke");
        for (uint256 k; k < 3; ++k) {
            vm.chainId(chains[k]);
            DeployMultichainPilot.Addrs memory want = s.predict(p, k);
            assertEq(at[k].hub, want.hub, "hub named");
            assertEq(vm.getNonce(p.deployers[k]), s.txCount(p, k), "one nonce per contract or padding, no other transaction");
            s.check();
            string memory j = vm.readFile(s.outPath(chains[k]));
            assertEq(vm.parseJsonAddress(j, ".P00lHubL1"), at[0].hub);
            assertFalse(vm.parseJsonBool(j, ".confirmed"), "the script never confirms its own broadcast");
            assertFalse(vm.parseJsonBool(j, ".l1Pool"));
            assertEq(vm.parseJsonUint(j, ".homeChainId"), A);
            uint256[] memory ids = vm.parseJsonUintArray(j, ".assetIds");
            if (k == 0) {
                assertFalse(vm.parseJsonBool(j, ".hasP00l"));
                assertFalse(vm.keyExistsJson(j, ".PrivatePoolV2X"), "no p00l in the hub chain's JSON");
                assertEq(ids.length, 0);
                continue;
            }
            assertEq(at[k].pool, want.pool, "p00l");
            assertEq(at[k].outbox, want.outbox, "outbox");
            assertEq(at[k].inbox, want.inbox, "inbox");
            assertEq(vm.parseJsonAddress(j, ".PrivatePoolV2X"), at[k].pool);
            assertEq(vm.parseJsonAddress(j, ".P00lInbox"), at[k].inbox);
            assertEq(ids.length, 3);
            assertEq(ids[0], PrivatePoolV2X(at[k].pool).assetIds()[0]);
        }
        // Hub only: 3 transactions on the hub chain (the hub set), 11 on each spoke (3 padding + 8).
        assertEq(s.txCount(p, 0), 3);
        assertEq(s.txCount(p, 1), 11);
        assertEq(s.txCount(p, 2), 11);
        p.l1Pool = true;
        assertEq(s.txCount(p, 0), 11, "with an L1 p00l: 11 on the hub chain too");
    }

    /// Each inbound route takes roots from its authenticated sender only. Hub only: a spoke's one
    /// inbound route is from the other spoke, through the aliased hub.
    function _eachRouteAcceptsOnlyItsAuthenticatedSender() internal {
        DeployMultichainPilot.Plan memory p = _plan();
        for (uint256 k = 1; k < 3; ++k) {
            vm.chainId(chains[k]);
            P00lInbox ib = P00lInbox(at[k].inbox);
            vm.expectRevert(P00lInbox.UnknownRoute.selector);
            ib.routeOf(L1);
            {
                uint256 sk = k == 1 ? 2 : 1;
                (uint8 route, address srcOutbox, address sender) = ib.routeOf(chains[sk]);
                assertEq(route, 0, "the one inbound route");
                address want = R3Lib.aliasOf(at[0].hub);
                assertEq(sender, want, "authenticated sender");
                assertEq(sender, s.expectedSender(p, k, sk));
                assertEq(srcOutbox, at[sk].outbox);
                RootMsg memory m;
                m.srcChainId = chains[sk];
                m.srcOutbox = at[sk].outbox;
                m.destChainId = chains[k];
                m.destPool = at[k].pool;
                m.pusher = op;
                // Anyone else: refused. The unaliased source outbox: refused.
                vm.prank(makeAddr("stranger"));
                vm.expectRevert(P00lInbox.NotRouteSender.selector);
                ib.receiveRoot(m);
                vm.prank(at[sk].outbox);
                vm.expectRevert(P00lInbox.NotRouteSender.selector);
                ib.receiveRoot(m);
                // The sender: accepted (an empty root is stale: nothing minted, no revert).
                vm.prank(sender);
                ib.receiveRoot(m);
                assertEq(ib.stateOf(route).leafCount, 0);
            }
        }
        // The hub's L2 receivers: the portal for the OP spoke, the bridge for the Arbitrum spoke.
        vm.chainId(L1);
        P00lHubL1 hub = P00lHubL1(at[0].hub);
        assertEq(hub.spokeOf(A).l1Receiver, address(portal));
        assertEq(hub.spokeOf(B).l1Receiver, address(arbBridge));
        assertEq(hub.spokeOf(A).outbox, at[1].outbox);
        assertEq(hub.spokeOf(B).inbox, at[2].inbox);
        RootMsg memory bad;
        bad.srcChainId = A;
        bad.srcOutbox = at[1].outbox;
        vm.prank(makeAddr("stranger"));
        vm.expectRevert(P00lHubL1.NotMessenger.selector);
        hub.receiveFromL2(bad);
        // Through the portal from another L2 sender: the hub refuses (`WrongSender`), the portal
        // finalizes the failed call for good, nothing arrives.
        (bool ok,) = address(portal).call(
            abi.encodeCall(portal.finalize, (1, makeAddr("not the outbox"), address(hub), 200_000, abi.encodeCall(hub.receiveFromL2, (bad))))
        );
        assertTrue(ok, "the portal finalizes a failed call for good");
        assertEq(hub.arrivedAt(P00lLib.msgHash(bad)), 0, "nothing arrived");
    }

    /// The pause: only the switch's Safe (the deployer) closes it; only the aliased hub pushes it to a
    /// spoke; it stops exits only.
    function _pauseRoles() internal {
        vm.chainId(L1);
        EntrySwitch sw = EntrySwitch(at[0].entrySwitch);
        assertEq(sw.safe(), d0, "the deployer stands in for the Safe");
        assertTrue(sw.isOpen(1));
        vm.prank(op);
        vm.expectRevert(EntrySwitch.NotSafe.selector);
        sw.trigger(0, bytes32(0));
        vm.prank(d0);
        sw.trigger(0, keccak256("mc pilot pause drill"));
        assertFalse(sw.isOpen(1), "the switch's CHAIN scope closes");

        // The hub pushes the switch's state to a spoke; the spoke takes it from the aliased hub only.
        vm.recordLogs();
        (bool paused, uint64 seq) = P00lHubL1(at[0].hub).pushPause(A, 400_000, 0, 0);
        assertTrue(paused);
        assertEq(seq, 1);
        vm.chainId(A);
        P00lOutbox ob = P00lOutbox(at[1].outbox);
        vm.prank(makeAddr("stranger"));
        vm.expectRevert(P00lOutbox.NotHub.selector);
        ob.receivePause(true, 1);
        vm.prank(at[0].hub);
        vm.expectRevert(P00lOutbox.NotHub.selector);
        ob.receivePause(true, 1);
        vm.prank(R3Lib.aliasOf(at[0].hub));
        ob.receivePause(true, 1);
        assertFalse(ob.exitsOpen(), "the spoke's exits stop");
        // A push (never paused) still goes out on the spoke (to the other spoke, through the hub).
        vm.prank(op);
        ob.push(B, op, 100_000, 0, 0);
    }

    function _assetIdsBoundToChainAndP00l() internal {
        for (uint256 k = 1; k < 3; ++k) {
            vm.chainId(chains[k]);
            uint32[4] memory ids = PrivatePoolV2X(at[k].pool).assetIds();
            uint256 dk = k == 1 ? 2 : 1;
            for (uint256 i; i < 3; ++i) {
                assertEq(ids[i], P00lLib.assetId(chains[k], at[k].pool, at[k].tokens[i]), "the formula");
                assertGt(ids[i], 4, "never a 84532 id 1-4");
                // The same token and p00l addresses on another chain give another id.
                assertTrue(ids[i] != P00lLib.assetId(chains[dk], at[k].pool, at[k].tokens[i]));
                uint32 dst = P00lOutbox(at[k].outbox).routeOf(chains[dk]).dstAssetIds[i];
                assertEq(dst, P00lLib.assetId(chains[dk], at[dk].pool, at[dk].tokens[i]), "route id = destination's");
            }
            vm.expectRevert(P00lOutbox.UnknownRoute.selector);
            P00lOutbox(at[k].outbox).routeOf(L1);
        }
    }

    /// Hub only: minted once, on the OP-like spoke (Base Sepolia on the public chains), to the operator.
    function _supplyMintedOnceOnItsHome() internal {
        DeployMultichainPilot.Asset[3] memory as_ = s.assets();
        for (uint256 k = 1; k < 3; ++k) {
            vm.chainId(chains[k]);
            for (uint256 i; i < 3; ++i) {
                MultichainTestAsset t = MultichainTestAsset(at[k].tokens[i]);
                assertEq(t.fixedSupply(), as_[i].supply);
                assertEq(t.homeChainId(), A);
                assertEq(t.totalSupply(), k == 1 ? as_[i].supply : 0, "minted once, on A");
                assertEq(t.balanceOf(op), k == 1 ? as_[i].supply : 0, "to the operator");
                assertEq(t.minter(), at[k].inbox);
                vm.prank(d0);
                vm.expectRevert(MultichainTestAsset.NotMinter.selector);
                t.mint(d0, 1);
            }
        }
        vm.chainId(A);
        assertEq(PilotSplitVerifier(at[1].verifier).operator(), op);
        assertEq(PilotSplitVerifier(at[1].verifier).NUM_PUBLIC_VALUES(), 58);
    }

    function _refusesASecondDeploy() internal {
        vm.chainId(A);
        // The nonce moved (and code sits at the predicted addresses).
        vm.expectRevert(bytes("mc pilot: the deployer's nonce moved since the plan"));
        s.deploy();
        // A confirmed JSON refuses before anything else.
        vm.writeJson("true", s.outPath(A), ".confirmed");
        vm.expectRevert(bytes("mc pilot: the JSON says this chain is already deployed"));
        s.deploy();
        // Code at the predicted addresses refuses even at the planned nonce.
        DeployMultichainPilot.Plan memory p = _plan();
        vm.chainId(B);
        vm.setNonceUnsafe(d2, 0);
        vm.expectRevert(bytes("mc pilot: already deployed on this chain (code at a predicted address)"));
        s.deployChain(p, 2);
    }

    function test_publicChainsNeedOneDeployerAndOneNonce() public {
        DeployMultichainPilot.Plan memory p;
        p.chains = s.chainsOf(R3Lib.SEPOLIA);
        p.deployers = [d0, d1, d2];
        p.operator = op;
        p.minGasToL2 = 400_000;
        p.minGasToL1 = 100_000;
        vm.expectRevert(bytes("mc pilot: one deployer on the three chains"));
        s.checkPlan(p);
        p.deployers = [d0, d0, d0];
        p.nonces = [uint64(0), 0, 1];
        vm.expectRevert(bytes("mc pilot: the same starting nonce on the three chains"));
        s.checkPlan(p);
        p.nonces = [uint64(3), 3, 3];
        s.checkPlan(p);
        // The v0.1 amendment: no L1 p00l on Sepolia (its create exceeds the per-transaction cap).
        p.l1Pool = true;
        vm.expectRevert(bytes("mc pilot: no L1 p00l on Sepolia (its create exceeds the per-transaction gas cap)"));
        s.checkPlan(p);
        p.l1Pool = false;
        p.operator = d0;
        vm.expectRevert(bytes("mc pilot: the deployer and the operator must be two keys"));
        s.checkPlan(p);
        // Mainnet ids: no profile.
        vm.chainId(1);
        vm.expectRevert(bytes("mc pilot: not a test chain of the pilot (11155111, 84532, 421614) or local-fast"));
        s.chainsOf(1);
    }

    /// The stand-in verifier takes part 1 from the operator only, and keeps P2's binding in part 2.
    function _standInVerifierIsOperatorOnly() internal {
        vm.chainId(A);
        PilotSplitVerifier v = PilotSplitVerifier(at[1].verifier);
        uint256[] memory pv = new uint256[](58);
        vm.prank(op, makeAddr("someone else"));
        vm.expectRevert(PilotSplitVerifier.NotOperator.selector);
        v.verifyPart1(hex"01", pv);
        vm.prank(op, op);
        bytes memory state = v.verifyPart1(hex"01", pv);
        v.verifyPart2(keccak256(state), state, abi.encode(keccak256(hex"01")), pv);
        vm.expectRevert(PilotSplitVerifier.BadPart2.selector);
        v.verifyPart2(keccak256(state), state, abi.encode(keccak256(hex"02")), pv);
        vm.chainId(1);
        vm.expectRevert(PilotSplitVerifier.WrongChain.selector);
        new PilotSplitVerifier(op);
    }

    /// v0.1's layout (MCP_L1_POOL=1, local only), from a plan built in memory (no env: tests run in
    /// parallel): 11 transactions on each chain, a p00l on the hub chain too, two routes per p00l,
    /// the hub's local inbox set, the supply minted once on the hub chain.
    function test_l1PoolLayout() public {
        DeployMultichainPilot.Plan memory p;
        p.chains = [L1, A, B];
        p.deployers = [makeAddr("v01 hub"), makeAddr("v01 A"), makeAddr("v01 B")];
        p.operator = op;
        p.lockSeconds = [uint256(120), 60, 60];
        p.claimDelay = 600;
        p.minGasToL2 = 400_000;
        p.minGasToL1 = 100_000;
        p.local = true;
        p.l1Pool = true;
        (p.r3Mock, p.portalMock, p.arbOutboxMock, p.arbBridgeMock) =
            (address(r3), address(portal), address(arbOutbox), address(arbBridge));
        (p.passerMock, p.arbSysMock) = (address(passer), address(arbSys));
        DeployMultichainPilot.Addrs[3] memory a;
        uint256[3] memory order = [uint256(1), 2, 0];
        for (uint256 i; i < 3; ++i) {
            uint256 k = order[i];
            vm.chainId(chains[k]);
            a[k] = s.deployChain(p, k);
            assertEq(vm.getNonce(p.deployers[k]), 11, "11 transactions on each chain");
        }
        for (uint256 k; k < 3; ++k) {
            vm.chainId(chains[k]);
            s.checkChain(p, k, false);
            P00lOutbox ob = P00lOutbox(a[k].outbox);
            assertEq(ob.routeOf(chains[(k + 1) % 3]).destPool, a[(k + 1) % 3].pool);
            assertEq(ob.routeOf(chains[(k + 2) % 3]).destPool, a[(k + 2) % 3].pool);
            assertEq(MultichainTestAsset(a[k].tokens[0]).totalSupply(), k == 0 ? s.assets()[0].supply : 0, "minted on the hub chain");
        }
        vm.chainId(L1);
        assertEq(P00lHubL1(a[0].hub).localInbox(), a[0].inbox);
        assertTrue(PilotWorkRoot(a[0].workRoot).latestEpoch() == 0);
    }

    function _visitorPlan(address va, address vb) internal returns (DeployMultichainPilot.Plan memory p) {
        p.chains = [L1, A, B];
        p.deployers = [makeAddr("vis hub"), makeAddr("vis A"), makeAddr("vis B")];
        p.operator = op;
        p.lockSeconds = [uint256(120), 60, 60];
        p.claimDelay = 600;
        p.minGasToL2 = 400_000;
        p.minGasToL1 = 100_000;
        p.local = true;
        (p.r3Mock, p.portalMock, p.arbOutboxMock, p.arbBridgeMock) =
            (address(r3), address(portal), address(arbOutbox), address(arbBridge));
        (p.passerMock, p.arbSysMock) = (address(passer), address(arbSys));
        p.p2Verifiers = [address(0), va, vb];
    }

    /// The visitor profile (DESIGN-multichain-visitor-p00ls-v0.1): both spokes' p00ls take an
    /// existing P2 verifier (here a mock with its interface that verifies the P2 fixture's public
    /// values only), N+4 is a padding transfer so every address is the stand-in layout's, the
    /// fixture check runs before anything is sent, and half-set or wrong verifiers are refused.
    function test_visitorProfile() public {
        uint256[] memory pv = _fixturePv();
        vm.chainId(A);
        MockP2Verifier va = new MockP2Verifier(keccak256(abi.encode(pv)));
        vm.chainId(B);
        MockP2Verifier vb = new MockP2Verifier(keccak256(abi.encode(pv)));
        DeployMultichainPilot.Plan memory p = _visitorPlan(address(va), address(vb));
        assertTrue(s.realProofs(p));
        DeployMultichainPilot.Addrs[3] memory a;
        uint256[3] memory order = [uint256(1), 2, 0];
        for (uint256 i; i < 3; ++i) {
            uint256 k = order[i];
            vm.chainId(chains[k]);
            a[k] = s.deployChain(p, k);
            assertEq(vm.getNonce(p.deployers[k]), s.txCount(p, k), "the stand-in profile's transaction count");
        }
        for (uint256 k = 1; k < 3; ++k) {
            vm.chainId(chains[k]);
            s.checkChain(p, k, false);
            address want = k == 1 ? address(va) : address(vb);
            assertEq(address(PrivatePoolV2X(a[k].pool).verifier()), want, "the p00l takes the P2 verifier");
            assertEq(a[k].pool, vm.computeCreateAddress(p.deployers[k], 8), "N+8 as in the stand-in layout");
            assertEq(a[k].verifier, want);
            // Nothing was created at N+4 (the padding).
            assertEq(vm.computeCreateAddress(p.deployers[k], 4).code.length, 0, "no stand-in at N+4");
        }

        // Refusals: one spoke only; the fixture skipped on a public chain; a stand-in, a mock of
        // another configuration and a verifier that fails the fixture, each before anything is sent.
        DeployMultichainPilot.Plan memory q = _visitorPlan(address(va), address(0));
        vm.expectRevert(bytes("mc pilot: MCP_P2_VERIFIER_<id> on every chain with a p00l, or on none"));
        s.checkPlan(q);
        q = _visitorPlan(address(va), address(vb));
        (q.local, q.skipFixture) = (false, true);
        q.deployers = [p.deployers[0], p.deployers[0], p.deployers[0]];
        vm.expectRevert(bytes("mc pilot: the P2 fixture check runs on every public chain"));
        s.checkPlan(q);
        q = _visitorPlan(address(va), address(vb));
        vm.chainId(A);
        PilotSplitVerifier standIn = new PilotSplitVerifier(op);
        vm.expectRevert(bytes("mc pilot: the verifier has no POOL_TRANSACT_AIR_ID()"));
        s.checkP2Verifier(q, address(standIn));
        MockP2Verifier p1 = new MockP2Verifier(keccak256(abi.encode(pv)));
        p1.setQueries(21);
        vm.expectRevert(bytes("mc pilot: not configuration P2"));
        s.checkP2Verifier(q, address(p1));
        MockP2Verifier wrongPv = new MockP2Verifier(keccak256("another statement"));
        vm.expectRevert(bytes("mc pilot: the P2 fixture does not verify"));
        s.checkP2Verifier(q, address(wrongPv));
        // A public chain also pins the data contract (the mock deployed none).
        q.local = false;
        vm.expectRevert(bytes("mc pilot: the P2 verifier's data contract differs"));
        s.checkP2Verifier(q, address(va));
        // Local only, for a mock: MCP_P2_FIXTURE=none skips the fixture.
        q.local = true;
        q.skipFixture = true;
        s.checkP2Verifier(q, address(wrongPv));
    }

    function _fixturePv() internal view returns (uint256[] memory pv) {
        bytes memory raw = vm.readFileBinary("test/fixtures/stark/differential-p2/base-0.pv");
        pv = new uint256[](raw.length / 32);
        for (uint256 i; i < pv.length; ++i) {
            bytes32 w;
            assembly ("memory-safe") {
                w := mload(add(add(raw, 0x20), mul(i, 32)))
            }
            pv[i] = uint256(w);
        }
    }

    /// mc-pilot.sh local's journey script (built with this profile through this import) refuses
    /// every chain id but the local-fast anvils': the live scenario is a separate driver.
    function test_journeyIsLocalOnly() public {
        McJourney j = new McJourney();
        uint256[4] memory ids = [uint256(R3Lib.SEPOLIA), R3Lib.BASE_SEPOLIA, R3Lib.ARBITRUM_SEPOLIA, 1];
        for (uint256 k; k < ids.length; ++k) {
            vm.chainId(ids[k]);
            vm.expectRevert(bytes("mc journey: local-fast anvils only"));
            j.deposit(0, 1);
        }
    }
}

/// `PoolStarkVerifierP2`'s interface as the deploy script reads it (parameters, the split entry
/// points, `verifyTransact`), for the visitor profile's in-process test: it "verifies" exactly
/// one statement's public values (the P2 fixture's), so the script's fixture check and its
/// changed-public-value refusal both run. NOT a verifier.
contract MockP2Verifier {
    uint256 public constant NUM_PUBLIC_VALUES = 58;
    uint256 public constant POOL_TRANSACT_AIR_ID = 1886681137;
    uint256 public constant CONFIG_LOG_BLOWUP = 4;
    uint256 public constant CONFIG_POW_BITS = 20;
    uint256 public CONFIG_NUM_QUERIES = 46;
    bytes32 internal immutable pvHash;

    constructor(bytes32 pvHash_) {
        pvHash = pvHash_;
    }

    function setQueries(uint256 q) external {
        CONFIG_NUM_QUERIES = q;
    }

    function verifyTransact(bytes calldata, uint256[] calldata pv) external view returns (bool) {
        require(keccak256(abi.encode(pv)) == pvHash, "mock P2: not the fixture");
        return true;
    }

    function verifyPart1(bytes calldata part1, uint256[] calldata pv) external pure returns (bytes memory) {
        return abi.encode(keccak256(part1), keccak256(abi.encode(pv)));
    }

    function verifyPart2(bytes32 stateHash, bytes calldata state, bytes calldata, uint256[] calldata pv) external pure {
        require(keccak256(state) == stateHash, "mock P2: state");
        (, bytes32 pvh) = abi.decode(state, (bytes32, bytes32));
        require(pvh == keccak256(abi.encode(pv)), "mock P2: public values");
    }
}
