// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Script, console2} from "forge-std/Script.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {R3Lib} from "../../src/registry/R3Lib.sol";
import {L1ToL2} from "../../src/registry/L1ToL2.sol";
import {R3MockMessenger} from "../../src/registry/R3MockMessenger.sol";
import {P00lLib} from "../../src/multichain/P00lLib.sol";
import {MultichainTestAsset} from "../../src/multichain/MultichainTestAsset.sol";
import {
    MockL2ToL1MessagePasser, MockArbSys, MockArbBridge, MockArbOutbox
} from "../../src/multichain/P00lMocks.sol";
import {PrivatePoolV2XF, IPoolStarkVerifier} from "../../src/multichain/next/PrivatePoolV2XF.sol";
import {P00lOutboxF} from "../../src/multichain/next/P00lOutboxF.sol";
import {P00lInboxF} from "../../src/multichain/next/P00lInboxF.sol";
import {P00lHubL1F} from "../../src/multichain/next/P00lHubL1F.sol";
import {MockOpPortalProven, MockDisputeGame} from "../../src/multichain/next/P00lMocksF.sol";
import {PilotSplitVerifier} from "./PilotSplitVerifier.sol";

/// @notice LOCAL TESTING ONLY: the next multichain version's root-level fronting on three plain anvils
/// (infra/multichain-pilot/mc-front-local.sh; DESIGN-root-fronting-v0.1 §11, the local slice). The hub
/// chain (31337) runs `P00lHubL1F` and the mocked messengers (the OP portal with a prove stage, a
/// dispute game, the Arbitrum outbox and bridge, the R3 mock); A (31338, OP-like) and B (3133731,
/// Arbitrum-like) each run the hasher, the verifier stand-in (`PilotSplitVerifier`: operator-only
/// spends), two test assets (fixed supply on A, to the operator), `PrivatePoolV2XF`, `P00lOutboxF`,
/// `P00lInboxF`. Every address is predicted from fresh anvil keys: the deployer's nonces 0..6 on each
/// spoke (the same addresses on A and B) and 0 on the hub chain; the mocks from a second key, so the
/// deployer's nonces stay equal. B's inbox lists one fronter (`MCF_FRONTER`, the house). Each function
/// is one step; the shell relays the mocked messengers. Refused on every chain id but the local-fast
/// profile's.
contract McFrontLocal is Script {
    uint256 internal constant CT = 1185;
    uint256 internal constant A = R3Lib.LOCAL_L2_A;
    uint256 internal constant B = R3Lib.LOCAL_L2_B;
    uint256 internal constant SUPPLY = 1e15;
    uint64 internal constant MIN_GAS = 200_000;
    uint32 internal constant GAME_TYPE = 0;

    struct Spoke {
        address hasher;
        address verifier;
        address tk0;
        address tk1;
        address pool;
        address outbox;
        address inbox;
    }

    struct Mocks {
        address r3;
        address portal;
        address game;
        address arbOutbox;
        address arbBridge;
        address passer;
        address arbSys;
    }

    uint256 internal _ctr;

    function _local() internal view {
        require(R3Lib.isLocal(block.chainid), "mc front: local-fast anvils only");
    }

    function _deployer() internal view returns (address) {
        return vm.envAddress("MCF_DEPLOYER");
    }

    function _op() internal view returns (address) {
        return vm.envAddress("MCF_OPERATOR");
    }

    /// The spoke set: the deployer's nonces 0..6 on A and on B.
    function spoke() public view returns (Spoke memory s) {
        address d = _deployer();
        s.hasher = vm.computeCreateAddress(d, 0);
        s.verifier = vm.computeCreateAddress(d, 1);
        s.tk0 = vm.computeCreateAddress(d, 2);
        s.tk1 = vm.computeCreateAddress(d, 3);
        s.pool = vm.computeCreateAddress(d, 4);
        s.outbox = vm.computeCreateAddress(d, 5);
        s.inbox = vm.computeCreateAddress(d, 6);
    }

    function hub() public view returns (address) {
        return vm.computeCreateAddress(_deployer(), 0);
    }

    function mocks() public view returns (Mocks memory m) {
        address k = vm.envAddress("MCF_MOCK");
        m.r3 = vm.computeCreateAddress(k, 0);
        m.portal = vm.computeCreateAddress(k, 1);
        m.game = vm.computeCreateAddress(k, 2);
        m.arbOutbox = vm.computeCreateAddress(k, 3);
        m.arbBridge = vm.computeCreateAddress(k, 4);
        m.passer = vm.computeCreateAddress(k, 0);
        m.arbSys = vm.computeCreateAddress(k, 0);
    }

    // ------------------------------------------------------------------ deploy

    /// The mocked messengers on this chain, from `MCF_MOCK`.
    function deployMocks() external {
        _local();
        Mocks memory w = mocks();
        vm.startBroadcast(vm.envAddress("MCF_MOCK"));
        if (block.chainid == R3Lib.LOCAL_L1) {
            require(address(new R3MockMessenger()) == w.r3, "r3");
            require(address(new MockOpPortalProven(GAME_TYPE)) == w.portal, "portal");
            require(address(new MockDisputeGame(GAME_TYPE)) == w.game, "game");
            MockArbOutbox o = new MockArbOutbox();
            MockArbBridge b = new MockArbBridge(address(o));
            require(address(o) == w.arbOutbox && address(b) == w.arbBridge, "arb");
            o.setBridge(b);
        } else if (block.chainid == A) {
            require(address(new MockL2ToL1MessagePasser()) == w.passer, "passer");
        } else {
            require(address(new MockArbSys()) == w.arbSys, "arbsys");
        }
        vm.stopBroadcast();
    }

    /// The p00l set on spoke A or B.
    function deploySpoke() external {
        _local();
        require(block.chainid == A || block.chainid == B, "mc front: a spoke");
        Spoke memory s = spoke();
        uint256 other = block.chainid == A ? B : A;
        require(vm.getNonce(_deployer()) == 0, "mc front: the deployer must be fresh");
        bytes memory hc = vm.getCode("out/multichain-build/Poseidon2BB24Hasher.sol/Poseidon2BB24Hasher.json");
        vm.startBroadcast(_deployer());
        address h;
        assembly ("memory-safe") {
            h := create(0, add(hc, 0x20), mload(hc))
        }
        require(h == s.hasher, "hasher");
        require(address(new PilotSplitVerifier(_op())) == s.verifier, "verifier");
        new MultichainTestAsset("mUSD multichain (no value)", "mUSD", 6, s.inbox, _op(), SUPPLY, A);
        new MultichainTestAsset("mBTC multichain (no value)", "mBTC", 8, s.inbox, _op(), SUPPLY, A);
        IERC20[] memory toks = new IERC20[](2);
        toks[0] = IERC20(s.tk0);
        toks[1] = IERC20(s.tk1);
        uint256[] memory dc = new uint256[](2);
        (dc[0], dc[1]) = (1e12, 1e12);
        uint256[] memory pc = new uint256[](2);
        (pc[0], pc[1]) = (1e13, 1e13);
        uint256[] memory md = new uint256[](2);
        (md[0], md[1]) = (1e3, 1e3);
        PrivatePoolV2XF p =
            new PrivatePoolV2XF(IPoolStarkVerifier(s.verifier), s.hasher, toks, dc, pc, md, 60, 600, s.outbox, s.inbox);
        require(address(p) == s.pool, "pool");

        P00lOutboxF.Config memory oc;
        oc.pool = s.pool;
        oc.hub = hub();
        oc.homeChainId = A;
        oc.route.destChainId = other;
        oc.route.destPool = s.pool;
        oc.route.kind = block.chainid == A ? P00lLib.L2_OP : P00lLib.L2_ARB;
        oc.route.messenger = block.chainid == A ? mocks().passer : mocks().arbSys;
        oc.route.minGas = MIN_GAS;
        oc.route.dstTokens = [s.tk0, s.tk1, address(0), address(0)];
        // config/fronter-rates-v0.1.json, testnet: base-arb pUSD 28, pBTC 38 bps; arb-base 11, 18.
        oc.route.frontFeeBps = block.chainid == A ? [uint16(28), 38, 0, 0] : [uint16(11), 18, 0, 0];
        oc.denominations[0] = [uint96(1e6), 1e7, 1e8];
        oc.denominations[1] = [uint96(1e5), 1e6, 0];
        require(address(new P00lOutboxF(oc)) == s.outbox, "outbox");

        P00lInboxF.Config memory ic;
        ic.pool = s.pool;
        ic.hub = hub();
        ic.homeChainId = A;
        // RF-04: the other spoke's outbox names this p00l's tokens (the same addresses) in its order.
        ic.r0 = P00lInboxF.InRoute(other, s.outbox, p.assetIds());
        // RF2-02/RF2-05: two roles. MCF_FRONTER fronts (and proves and relays its own proof); the watcher
        // (MCF_WATCHER, the front watcher's own key: crates/p00r-worker/src/front_watch_it.rs; else the
        // operator) proves and relays every pushed count and kills, never fronts. A front needs both proofs.
        ic.fronters = [vm.envAddress("MCF_FRONTER"), address(0)];
        ic.watcher = vm.envOr("MCF_WATCHER", vm.envAddress("MCF_OPERATOR"));
        // Testnet caps (MODEL-fronter-liquidity; config/fronter-rates-v0.1.json, base-arb pUSD): a root
        // $1,019, a day $24,460 (mUSD at $1). mBTC: local values, 0.05 and 1.2 units.
        ic.rootCap = [uint128(1019e6), 5e6, 0, 0];
        ic.dayCap = [uint128(24_460e6), 120e6, 0, 0];
        require(address(new P00lInboxF(ic)) == s.inbox, "inbox");
        vm.stopBroadcast();
        console2.log("spoke set on", block.chainid, "pool", s.pool);
    }

    function deployHub() external {
        _local();
        require(block.chainid == R3Lib.LOCAL_L1, "mc front: the hub chain");
        Spoke memory s = spoke();
        Mocks memory w = mocks();
        vm.startBroadcast(_deployer());
        P00lHubL1F h = new P00lHubL1F(
            P00lHubL1F.Config({
                entrySwitch: address(0),
                spoke0: P00lHubL1F.Spoke(A, s.outbox, s.inbox, P00lLib.L2_OP, w.portal, L1ToL2.MOCK, w.r3, MIN_GAS),
                spoke1: P00lHubL1F.Spoke(B, s.outbox, s.inbox, P00lLib.L2_ARB, w.arbBridge, L1ToL2.MOCK, w.r3, MIN_GAS)
            })
        );
        vm.stopBroadcast();
        require(address(h) == hub(), "hub");
        console2.log("hub", address(h));
    }

    // ------------------------------------------------------------------ journey steps (the operator)

    function _fresh() internal returns (uint256) {
        ++_ctr;
        return (_ctr & 0xffff) | ((block.number & 0x3fffffff) << 32) | (uint256(0x5eed) << 64)
            | ((block.timestamp & 0x3fffffff) << 96) | ((block.chainid & 0x3fffffff) << 128);
    }

    function _ext(address recipient, uint96 withdraw0) internal view returns (PrivatePoolV2XF.ExtData memory e) {
        e = PrivatePoolV2XF.ExtData({
            recipient: recipient,
            executor: _op(),
            withdraw0: withdraw0,
            withdraw1: 0,
            fee: 0,
            feeSlot: 0,
            gasDrop: 0,
            validAfter: 0,
            deadline: uint64(block.timestamp + 1 days),
            ciphertext0: new bytes(CT),
            ciphertext1: new bytes(CT)
        });
    }

    function _spend(PrivatePoolV2XF p, PrivatePoolV2XF.TxArgs memory t, PrivatePoolV2XF.ExtData memory e, bool isExit, PrivatePoolV2XF.Exit memory x)
        internal
    {
        bytes memory part1 = abi.encode("p00rtal mc front part 1 (stand-in)", _fresh());
        t.proof = part1;
        PrivatePoolV2XF.ExtHead memory h = PrivatePoolV2XF.ExtHead(
            e.recipient, e.executor, e.withdraw0, 0, 0, 0, 0, 0, e.deadline, keccak256(e.ciphertext0), keccak256(e.ciphertext1)
        );
        vm.startBroadcast(_op());
        uint256 ext = isExit ? p.exitHashHead(h, x) : p.extHashHead(h);
        bytes memory state = p.part1State(t, h, ext);
        if (isExit) p.transactPart1Exit(t, h, x);
        else p.transactPart1(t, h);
        t.proof = abi.encode(keccak256(part1));
        if (isExit) p.transactPart2Exit(t, e, x, state);
        else p.transactPart2(t, e, state);
        vm.stopBroadcast();
    }

    function _args(uint256 root, uint256 rootIndex, uint32 asset0) internal returns (PrivatePoolV2XF.TxArgs memory t) {
        t.root = root;
        t.rootIndex = rootIndex;
        t.nullifiers = [_fresh(), _fresh()];
        t.commitments = [_fresh(), _fresh()];
        t.slotAssets = [asset0, uint32(0)];
    }

    function deposit(uint256 ai, uint96 amount) external {
        _local();
        Spoke memory s = spoke();
        PrivatePoolV2XF p = PrivatePoolV2XF(s.pool);
        vm.startBroadcast(_op());
        IERC20(ai == 0 ? s.tk0 : s.tk1).approve(s.pool, amount);
        p.deposit(p.assetIds()[ai], amount, _fresh(), new bytes(CT));
        vm.stopBroadcast();
    }

    /// An exit of `v` of asset `ai` to the other spoke, with the route's front fee and `carryFee`.
    function exit(uint256 ai, uint96 v, uint96 carryFee) external {
        _local();
        Spoke memory s = spoke();
        PrivatePoolV2XF p = PrivatePoolV2XF(s.pool);
        P00lOutboxF o = P00lOutboxF(s.outbox);
        uint256 dest = block.chainid == A ? B : A;
        uint96 ff = uint96(o.frontFeeOf(ai, v));
        (uint256 root, uint256 ri) = p.currentRoot();
        PrivatePoolV2XF.TxArgs memory t = _args(root, ri, p.assetIds()[ai]);
        PrivatePoolV2XF.ExtData memory e = _ext(s.outbox, v + carryFee + ff);
        PrivatePoolV2XF.Exit memory x = PrivatePoolV2XF.Exit(dest, s.pool, _fresh(), carryFee, ff);
        uint64 before = o.leafCountOf(dest);
        _spend(p, t, e, true, x);
        require(o.leafCountOf(dest) == before + 1, "mc front: no route leaf");
        console2.log("exit: v", v, "front fee", ff);
    }

    function push() external {
        _local();
        P00lOutboxF o = P00lOutboxF(spoke().outbox);
        vm.startBroadcast(_op());
        o.push(block.chainid == A ? B : A, _op(), MIN_GAS);
        vm.stopBroadcast();
    }

    /// A claim on this spoke under the newest root of its inbound route, `v` of asset `ai` to `to`
    /// (a fronted root waits `FRONTED_CLAIM_DELAY`, a revoked one never opens: audit RF-01).
    function claim(uint256 ai, uint96 v, address to) external {
        _local();
        PrivatePoolV2XF p = PrivatePoolV2XF(spoke().pool);
        (uint256 root, uint256 ri,) = p.currentForeignRoot(0);
        require(root != 0, "mc front: no carried root");
        uint256 opens = p.claimableAt(0, ri);
        require(opens != type(uint256).max, "mc front: the root is revoked");
        require(block.timestamp >= opens, "mc front: the root is too young");
        PrivatePoolV2XF.TxArgs memory t = _args(root, ri, p.assetIds()[ai]);
        PrivatePoolV2XF.Exit memory none;
        _spend(p, t, _ext(to, v), false, none);
        console2.log("claimed", v);
    }

    /// Read only, across the three anvils (MCF_RPC_<id>): per asset, Σ supply on A and B + in flight
    /// (burned at a source, not accepted canonically at its destination) + fronted-unsettled
    /// (accepted, not yet minted) = the fixed supply; and the inbox's book (mints of value <= the
    /// canonical burns; the fronter repaid exactly the settled segments).
    function supply() external {
        uint256[2] memory cs = [A, B];
        uint256[2] memory forks;
        for (uint256 k; k < 2; ++k) {
            forks[k] = vm.createFork(vm.envString(string.concat("MCF_RPC_", vm.toString(cs[k]))));
        }
        Spoke memory s = spoke();
        for (uint256 ai; ai < 2; ++ai) {
            address tk = ai == 0 ? s.tk0 : s.tk1;
            uint256 total;
            uint256 inFlight;
            uint256 unsettled;
            for (uint256 k; k < 2; ++k) {
                vm.selectFork(forks[k]);
                total += IERC20(tk).totalSupply();
                P00lOutboxF o = P00lOutboxF(s.outbox);
                uint256 d = cs[1 - k];
                uint256 burned = uint256(o.burnedOut(d, ai)) + o.feesOut(d, ai) + o.frontFeesOut(d, ai);
                vm.selectFork(forks[1 - k]);
                P00lInboxF ib = P00lInboxF(s.inbox);
                P00lInboxF.RouteState memory st = ib.stateOf(0);
                P00lInboxF.Book memory b = ib.bookOf(0);
                uint256 accepted = uint256(st.burnedOut[ai]) + st.feesOut[ai] + st.frontFeesOut[ai];
                uint256 minted = uint256(b.poolMinted[ai]) + b.fronterRepaid[ai] + b.failedMinted[ai] + b.carrierFees[ai]
                    + b.fronterFees[ai];
                require(uint256(b.poolMinted[ai]) + b.fronterRepaid[ai] + b.failedMinted[ai] <= st.burnedOut[ai], "I-M2");
                inFlight += burned - accepted;
                unsettled += accepted - minted;
            }
            console2.log(string.concat("asset ", vm.toString(ai), ": supply on A + B"), total);
            console2.log("  in flight", inFlight);
            console2.log("  fronted-unsettled", unsettled);
            require(total + inFlight + unsettled == SUPPLY, "I-M1: supply + in flight + fronted-unsettled != fixed");
            console2.log("  I-M1 holds: supply + in flight + fronted-unsettled = fixed supply", SUPPLY);
        }
    }
}
