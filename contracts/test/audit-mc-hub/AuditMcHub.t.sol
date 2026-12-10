// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {EntrySwitch} from "../../src/EntrySwitch.sol";
import {IWorkRoot} from "../../src/interfaces/IEntrySwitch.sol";
import {PilotWorkRoot} from "../../script/r3pilot/PilotStandIns.sol";
import {DeployMultichainPilot} from "../../script/DeployMultichainPilot.s.sol";
import {PrivatePoolV2X} from "../../src/multichain/PrivatePoolV2X.sol";
import {P00lOutbox} from "../../src/multichain/P00lOutbox.sol";
import {P00lInbox} from "../../src/multichain/P00lInbox.sol";
import {P00lHubL1} from "../../src/multichain/P00lHubL1.sol";
import {MultichainTestAsset} from "../../src/multichain/MultichainTestAsset.sol";
import {RootMsg, P00lLib} from "../../src/multichain/P00lLib.sol";
import {MultichainBase} from "../multichain/MultichainBase.sol";

contract Anything {}

/// PoCs for the hub-only multichain change (commit cb2c3825; audit 2026-12-08,
/// an internal record). The pilot's contracts are deployed and immutable, so no contract
/// changed: MC-02 to MC-05 still show the behaviour (the deploy script's checks and the runbook
/// guard it for the pilot; the contract fixes are listed for the next multichain version in
/// DESIGN-multichain-p00ls-v0.1). MC-01 is fixed in `mc-pilot.sh` (the Sepolia step's multiplier
/// 105 and an EIP-7825 refusal before any broadcast): its PoC keeps the arithmetic at 125 and
/// `test_MC01_theSepoliaStepMultiplierFits` asserts the fix's.
/// `FOUNDRY_PROFILE=multichain FOUNDRY_TEST=test/audit-mc-hub forge test`.
contract AuditMcHubTest is MultichainBase {
    uint256 internal constant TX_GAS_CAP = 16_777_216;
    /// The probe's measured eth_estimateGas of EntrySwitch's create on Sepolia (RUNBOOK §5).
    uint256 internal constant ENTRY_SWITCH_SEPOLIA_GAS = 15_113_611;
    uint256 internal constant SEPOLIA_GAS_PER_BYTE = 1555;
    /// mc-pilot.sh's default `--gas-estimate-multiplier` on a live broadcast at the audit (`MCP_GAS_MULT`).
    uint256 internal constant GAS_MULT = 125;
    /// Since the fix: the Sepolia step's default (`MCP_GAS_MULT_HUB`).
    uint256 internal constant GAS_MULT_HUB = 105;
    /// What EntrySwitch's create used on Sepolia in the pilot's deploy (RECORD-multichain-pilot-deploy).
    uint256 internal constant ENTRY_SWITCH_SEPOLIA_USED = 15_167_410;

    function setUp() public {
        _deployHubOnly();
    }

    // ------------------------------------------------------------------ MC-01

    /// MC-01 (Medium, deploy liveness): the live hub step sends with `--skip-simulation
    /// --gas-estimate-multiplier 125`, so forge sets each transaction's gas limit to 1.25 x the
    /// node's estimate. EntrySwitch's create is estimated at 15,113,611 gas on Sepolia: its limit
    /// would be 18,892,013, above EIP-7825's 16,777,216, and Sepolia refuses the transaction after
    /// PilotWorkRoot (N+0) has landed. Local anvils do not enforce the cap, so the local runs pass.
    function test_MC01_entrySwitchGasLimitAtTheDefaultMultiplierExceedsTheCap() public {
        assertLe(ENTRY_SWITCH_SEPOLIA_GAS, TX_GAS_CAP, "the create itself fits");
        assertGt(ENTRY_SWITCH_SEPOLIA_GAS * GAS_MULT / 100, TX_GAS_CAP, "its 1.25x gas limit does not");
        assertEq(TX_GAS_CAP * 100 / ENTRY_SWITCH_SEPOLIA_GAS, 111, "the largest multiplier that fits: 111");
        // From the runtime the script deploys, at the probe's per-byte rate: the same verdict.
        vm.chainId(L1);
        EntrySwitch es = new EntrySwitch(address(this), IWorkRoot(address(new PilotWorkRoot())), address(0));
        uint256 rt = address(es).code.length;
        assertGt(rt * SEPOLIA_GAS_PER_BYTE * GAS_MULT / 100, TX_GAS_CAP, "runtime x 1,555 x 1.25 > cap");
    }

    /// MC-01, the fix: at the Sepolia step's multiplier (105) the probe's estimate and the gas the
    /// pilot's EntrySwitch create actually used both stay under the cap; mc-pilot.sh refuses any
    /// step whose estimate x multiplier is over it (mc_local.py `cap`, before any broadcast).
    function test_MC01_theSepoliaStepMultiplierFits() public pure {
        assertLe(ENTRY_SWITCH_SEPOLIA_GAS * GAS_MULT_HUB / 100, TX_GAS_CAP, "probe estimate x 1.05 fits");
        assertLe(ENTRY_SWITCH_SEPOLIA_USED * GAS_MULT_HUB / 100, TX_GAS_CAP, "measured use x 1.05 fits");
        assertGt(ENTRY_SWITCH_SEPOLIA_USED * GAS_MULT / 100, TX_GAS_CAP, "x 1.25 would not have");
    }

    // ------------------------------------------------------------------ MC-02

    /// MC-02 (Low): nothing on chain knows the hub chain has no p00l. A spoke outbox still accepts a
    /// route to the hub chain (only the deploy script's check refuses it), and the hub records such a
    /// message from an authenticated spoke outbox and then refuses to forward it forever
    /// (`UnknownSpoke`): an exit on that route burns its value with no way back.
    function test_MC02_spokeOutboxAcceptsARouteToTheHubOnlyHubChain() public {
        vm.chainId(A);
        uint256 n = vm.getNonce(address(this));
        PrivatePoolV2X p2 = _newPool(A, vm.computeCreateAddress(address(this), n + 1), address(0));
        P00lOutbox.Config memory cfg;
        cfg.pool = address(p2);
        cfg.hub = address(hub);
        cfg.route0 = _routeTo(B, address(pool[B]), address(inbox[B]), [address(tk[B][0]), address(tk[B][1])]);
        // The hub chain: no p00l there (the address holds no code), no inbox.
        cfg.route1 = _routeTo(L1, address(0xdead), address(0), [address(0x1111), address(0x2222)]);
        cfg.denominations[0] = [D0a, D0b, D0c];
        cfg.denominations[1] = [D1a, D1b, uint96(0)];
        P00lOutbox ob = new P00lOutbox(cfg);
        assertEq(ob.routeOf(L1).destChainId, L1, "a route to the hub-only hub chain is accepted");
        ob.checkExit(L1, address(0xdead), 0, D0a, 0, 1); // an exit on it passes part 1's checks

        // What the hub does with a message for itself from an authenticated spoke outbox.
        RootMsg memory m;
        m.srcChainId = A;
        m.srcOutbox = address(outbox[A]);
        m.destChainId = L1;
        m.destPool = address(0xdead);
        m.leafCount = 1;
        m.burnedOut[0] = D0a;
        m.pusher = CARRIER;
        vm.chainId(L1);
        assertTrue(portal.finalize(91, address(outbox[A]), address(hub), 300_000, abi.encodeCall(hub.receiveFromL2, (m))));
        assertTrue(hub.arrived(P00lLib.msgHash(m)), "recorded");
        vm.warp(block.timestamp + hub.FORWARD_EXCLUSIVE() + 1);
        vm.expectRevert(P00lHubL1.UnknownSpoke.selector);
        hub.forward(m, CARRIER, MIN_GAS, 0, 0);
    }

    function _routeTo(uint256 d, address destPool, address destInbox, address[2] memory toks)
        internal
        view
        returns (P00lOutbox.Route memory r)
    {
        r.destChainId = d;
        r.destPool = destPool;
        r.destInbox = destInbox;
        r.kind = P00lLib.L2_OP;
        r.messenger = address(passer);
        r.minGas = MIN_GAS;
        r.dstTokens = [toks[0], toks[1], address(0), address(0)];
    }

    // ------------------------------------------------------------------ MC-03

    /// MC-03 (Info): on the hub chain the deployer's nonces N+3 .. N+10 stay unused, and they are
    /// the spokes' p00l-set addresses. Any later create by that key on Sepolia (it is also the
    /// switch's Safe stand-in, so it keeps transacting there) puts other code at the spokes' p00l,
    /// outbox or inbox address on L1. Nothing trusts those L1 addresses today.
    function test_MC03_hubChainNoncesOfThePoolSetStayFree() public {
        DeployMultichainPilot s = new DeployMultichainPilot();
        DeployMultichainPilot.Plan memory p;
        address d = makeAddr("one deployer");
        p.chains = [L1, A, B];
        p.deployers = [d, d, d];
        p.nonces = [uint64(0), 0, 0];
        p.local = true;
        DeployMultichainPilot.Addrs memory a1 = s.predict(p, 1);
        DeployMultichainPilot.Addrs memory a0 = s.predict(p, 0);
        assertEq(a0.outbox, a1.outbox, "one address set");
        assertEq(s.txCount(p, 0), 3, "the hub step uses N .. N+2 only");
        vm.chainId(L1);
        vm.setNonce(d, 9);
        vm.prank(d);
        address other = address(new Anything());
        assertEq(other, a1.outbox, "another contract at the spokes' outbox address, on L1");
        // Today no spoke trusts it: the only inbound route on a spoke is from the other spoke.
        vm.chainId(A);
        vm.expectRevert(P00lInbox.UnknownRoute.selector);
        inbox[A].routeOf(L1);
    }

    // ------------------------------------------------------------------ MC-04

    /// MC-04 (Info, R1-05 now universal): with no p00l on the hub chain no exit reads the switch
    /// directly. Closing it stops nothing until a push lands on each spoke, one spoke at a time.
    function test_MC04_closedSwitchStopsNoExitUntilEachSpokeIsPushed() public {
        sw.set(true);
        vm.chainId(A);
        assertTrue(outbox[A].exitsOpen(), "A still open");
        _exit(A, B, 0, D0a, 0, 0);
        vm.chainId(B);
        assertTrue(outbox[B].exitsOpen(), "B still open");
        vm.chainId(L1);
        hub.pushPause(A, MIN_GAS, 0, 0);
        _collect();
        assertTrue(_deliver(queue.length - 1));
        vm.chainId(A);
        assertFalse(outbox[A].exitsOpen(), "A closed once its push lands");
        vm.chainId(B);
        assertTrue(outbox[B].exitsOpen(), "B open until its own push lands");
    }

    // ------------------------------------------------------------------ MC-05

    /// MC-05 (Info): `homeChainId` is a per-chain constructor argument and CREATE addresses do not
    /// depend on arguments, so two spokes given different homes both mint (double supply) and two
    /// given a third chain mint nothing. Only the deploy script's checks (one `homeOf`, `fresh`
    /// supply per chain) keep I-M1.
    function test_MC05_homeChainIsNotCheckedAcrossChains() public {
        vm.chainId(A);
        MultichainTestAsset ta = new MultichainTestAsset("t (no value)", "T", 6, address(1), HOLDER, 7, A);
        vm.chainId(B);
        MultichainTestAsset tb = new MultichainTestAsset("t (no value)", "T", 6, address(1), HOLDER, 7, B);
        assertEq(ta.totalSupply() + tb.totalSupply(), 14, "the fixed supply minted twice");
    }
}
