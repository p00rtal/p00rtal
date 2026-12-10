// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Script, console2} from "forge-std/Script.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ZZEC} from "../src/ZZEC.sol";
import {EntrySwitch} from "../src/EntrySwitch.sol";
import {IWorkRoot} from "../src/interfaces/IEntrySwitch.sol";
import {R3Lib} from "../src/registry/R3Lib.sol";
import {L1ToL2} from "../src/registry/L1ToL2.sol";
import {ZZecL2} from "../src/registry/ZZecL2.sol";
import {ZZecRegistryL1} from "../src/registry/ZZecRegistryL1.sol";
import {ZZecRegistryL2} from "../src/registry/ZZecRegistryL2.sol";
import {CheckpointRelay} from "../src/registry/CheckpointRelay.sol";
import {CheckpointMirror} from "../src/registry/CheckpointMirror.sol";
import {MintDelivery} from "../src/registry/MintDelivery.sol";
import {IZZecL2} from "../src/registry/interfaces/IR3.sol";
import {ILightClientSource} from "../src/registry/interfaces/IMirror.sol";
import {IBurnMintView} from "../src/registry/interfaces/IBurnMintView.sol";
import {PilotBurnMint, PilotLightClient, PilotWorkRoot} from "./r3pilot/PilotStandIns.sol";

/// @notice THE R3 PILOT (stage: public-testnet-gate measurement run on test chains): the registry, the
/// checkpoint mirror and A+ on Sepolia (11155111) → Base Sepolia (84532) and Arbitrum Sepolia
/// (421614), over the rollups' real messengers (Base's `OptimismPortal`, Arbitrum's delayed inbox,
/// pinned in `L1ToL2`), with stand-ins for the Zcash side only (`PilotBurnMint`, `PilotLightClient`;
/// an internal record §2). Separate from the private testnet's 84532 escrow: nothing here
/// names or reads the live escrow, pool, light client or any of their keys.
///
/// Run through infra/r3-pilot/r3-pilot.sh only (it signs with P00R_R3_DEPLOYER's temporary keystore,
/// checks the chain list and the deployer's nonces, and dry-runs on a local fork first):
///   1. on each L2: `l2()`, naming the L1 contracts predicted from the deployer's Sepolia nonce;
///   2. on Sepolia: `l1()`, after reading both L2 deployments back through their RPCs.
/// Every address is a CREATE from the deployer at a nonce checked here; a moved nonce refuses.
///
/// Environment (all set by r3-pilot.sh from infra/r3-pilot/params.env and the L2 records):
///   R3P_DEPLOYER       the deployer's address (P00R_R3_DEPLOYER's)
///   R3P_L1_NONCE       the deployer's Sepolia nonce the L1 step will start from
///   R3P_NONCE          the deployer's nonce on the chain this step runs on, as planned (refused if moved)
///   R3P_EXCLUSIVE, R3P_MIN_L2_GAS, R3P_OPEN_DELAY, R3P_LC_DEPTH, R3P_LC_MAX_HEIGHT, R3P_LC_GENESIS,
///   R3P_POOL_DRAIN_BLOCKS, R3P_EPOCH_BPS, R3P_PUSH_CAP           the pilot's parameters
///   R3P_BASE_TOKEN, R3P_BASE_REG, R3P_BASE_MIRROR, R3P_ARB_TOKEN, R3P_ARB_REG, R3P_ARB_MIRROR (l1 only)
///   R3P_RPC_BASE, R3P_RPC_ARB  (l1 only) where the L2 deployments are read back before L1 deploys
contract DeployR3Pilot is Script {
    uint64 internal constant MIN_TRANSFER = 1_000_000; // 0.01 zZEC: public testnet (Q5)
    uint64 internal constant MIN_RELAY_FEE = 6_000; // Q6
    uint8 internal constant SCOPE_CHAIN = 0;

    struct L1Addrs {
        address burnMint;
        address zzec;
        address lightClient;
        address workRoot;
        address entrySwitch;
        address registry;
        address relay;
        address delivery;
    }

    struct L2Addrs {
        address token;
        address registry;
        address mirror;
    }

    function _deployer() internal view returns (address) {
        return vm.envAddress("R3P_DEPLOYER");
    }

    /// The L1 contracts `l1()` creates, in its order, from the deployer's Sepolia nonce `n`.
    function predictL1(address d, uint64 n) public pure returns (L1Addrs memory a) {
        a.burnMint = vm.computeCreateAddress(d, n);
        a.zzec = vm.computeCreateAddress(a.burnMint, 1); // PilotBurnMint's own first CREATE
        a.lightClient = vm.computeCreateAddress(d, n + 1);
        a.workRoot = vm.computeCreateAddress(d, n + 2);
        a.entrySwitch = vm.computeCreateAddress(d, n + 3);
        a.registry = vm.computeCreateAddress(d, n + 4);
        a.relay = vm.computeCreateAddress(d, n + 5);
        a.delivery = vm.computeCreateAddress(d, n + 6);
    }

    /// The L2 contracts `l2()` creates, in its order, from the deployer's nonce `n` on that L2.
    function predictL2(address d, uint64 n) public pure returns (L2Addrs memory a) {
        a.token = vm.computeCreateAddress(d, n);
        a.registry = vm.computeCreateAddress(d, n + 1);
        a.mirror = vm.computeCreateAddress(d, n + 2);
    }

    function _checkNonce(address d) internal view returns (uint64 n) {
        n = uint64(vm.envUint("R3P_NONCE"));
        require(vm.getNonce(d) == n, "r3 pilot: the deployer's nonce moved since the plan");
    }

    function _mirrorConfig(L1Addrs memory p, address token, address d)
        internal
        view
        returns (CheckpointMirror.Config memory c)
    {
        c.srcChainId = R3Lib.SEPOLIA;
        c.relay = p.relay;
        c.l1LightClient = p.lightClient;
        c.depth = uint32(vm.envUint("R3P_LC_DEPTH"));
        c.maxHeight = uint32(vm.envUint("R3P_LC_MAX_HEIGHT"));
        c.zZEC = IERC20(token);
        // No escrow reads this mirror in the pilot: the verifier and treasury fields only have to be
        // nonzero; the deployer is named so nothing points at the private testnet's contracts.
        c.verifier = d;
        c.treasury = d;
        c.rewards = address(0);
        c.workerGate = address(0);
        c.escrow = address(0); // 0 refuses every forfeit
        c.poolDrainBlocks = vm.envUint("R3P_POOL_DRAIN_BLOCKS");
        c.epochBps = uint16(vm.envUint("R3P_EPOCH_BPS"));
        c.pushCap = vm.envUint("R3P_PUSH_CAP");
    }

    // ---------------------------------------------------------------- step 1: each L2

    function l2() external returns (L2Addrs memory a) {
        require(
            block.chainid == R3Lib.BASE_SEPOLIA || block.chainid == R3Lib.ARBITRUM_SEPOLIA,
            "r3 pilot: l2() runs on 84532 or 421614 only"
        );
        address d = _deployer();
        uint64 n = _checkNonce(d);
        L1Addrs memory p = predictL1(d, uint64(vm.envUint("R3P_L1_NONCE")));
        L2Addrs memory want = predictL2(d, n);
        uint64 exclusive = uint64(vm.envUint("R3P_EXCLUSIVE"));

        vm.startBroadcast(d);
        ZZecL2 token = new ZZecL2(want.registry);
        ZZecRegistryL2 reg = new ZZecRegistryL2(R3Lib.SEPOLIA, p.registry, IZZecL2(address(token)), exclusive);
        CheckpointMirror mirror = new CheckpointMirror(_mirrorConfig(p, address(token), d));
        vm.stopBroadcast();

        a = L2Addrs(address(token), address(reg), address(mirror));
        require(a.token == want.token && a.registry == want.registry && a.mirror == want.mirror, "r3 pilot: L2 prediction");
        require(token.minter() == a.registry && reg.l1Registry() == p.registry, "r3 pilot: L2 wiring");
        require(reg.aliasedL1Registry() == R3Lib.aliasOf(p.registry) && mirror.aliasedRelay() == R3Lib.aliasOf(p.relay), "r3 pilot: alias");
        console2.log("chain", block.chainid);
        console2.log("ZZecL2", a.token);
        console2.log("ZZecRegistryL2", a.registry);
        console2.log("CheckpointMirror", a.mirror);
        console2.log("names L1 ZZecRegistryL1 (predicted)", p.registry);
        console2.log("names L1 CheckpointRelay (predicted)", p.relay);
        console2.log("names L1 light client stand-in (predicted)", p.lightClient);
    }

    // ---------------------------------------------------------------- step 2: Sepolia

    function _route(uint256 dest, address reg, address tok, ZZecRegistryL1.Kind kind, address m)
        internal
        view
        returns (ZZecRegistryL1.Route memory)
    {
        return ZZecRegistryL1.Route(dest, reg, tok, kind, m, MIN_RELAY_FEE, uint64(vm.envUint("R3P_MIN_L2_GAS")));
    }

    function _readL2(string memory rpc, uint256 id, L2Addrs memory a, L1Addrs memory p) internal {
        vm.createSelectFork(rpc);
        require(block.chainid == id, "r3 pilot: an L2 RPC answers another chain");
        ZZecRegistryL2 r = ZZecRegistryL2(a.registry);
        CheckpointMirror m = CheckpointMirror(a.mirror);
        require(a.registry.code.length != 0 && a.token.code.length != 0 && a.mirror.code.length != 0, "r3 pilot: L2 code missing");
        require(r.l1Registry() == p.registry && r.srcChainId() == R3Lib.SEPOLIA, "r3 pilot: L2 registry names another L1");
        require(address(r.token()) == a.token && ZZecL2(a.token).minter() == a.registry, "r3 pilot: L2 token");
        require(r.exclusive() == uint64(vm.envUint("R3P_EXCLUSIVE")) && r.pushCount() == 0, "r3 pilot: L2 registry state");
        require(m.relay() == p.relay && m.l1LightClient() == p.lightClient && address(m.zZEC()) == a.token, "r3 pilot: mirror wiring");
        require(m.depth() == uint32(vm.envUint("R3P_LC_DEPTH")) && m.maxHeight() == uint32(vm.envUint("R3P_LC_MAX_HEIGHT")), "r3 pilot: mirror params");
    }

    function l1() external returns (L1Addrs memory a) {
        require(block.chainid == R3Lib.SEPOLIA, "r3 pilot: l1() runs on 11155111 only");
        address d = _deployer();
        uint64 n = _checkNonce(d);
        require(n == uint64(vm.envUint("R3P_L1_NONCE")), "r3 pilot: R3P_L1_NONCE is not this nonce");
        L1Addrs memory p = predictL1(d, n);
        L2Addrs memory b = L2Addrs(vm.envAddress("R3P_BASE_TOKEN"), vm.envAddress("R3P_BASE_REG"), vm.envAddress("R3P_BASE_MIRROR"));
        L2Addrs memory r = L2Addrs(vm.envAddress("R3P_ARB_TOKEN"), vm.envAddress("R3P_ARB_REG"), vm.envAddress("R3P_ARB_MIRROR"));

        // Both L2 deployments, read back where they live, before anything is sent on L1.
        uint256 home = vm.activeFork();
        _readL2(vm.envString("R3P_RPC_BASE"), R3Lib.BASE_SEPOLIA, b, p);
        _readL2(vm.envString("R3P_RPC_ARB"), R3Lib.ARBITRUM_SEPOLIA, r, p);
        vm.selectFork(home);
        // The rollups' messengers, as pinned (the constructors check them again).
        require(L1ToL2.BASE_SEPOLIA_PORTAL.codehash == L1ToL2.BASE_SEPOLIA_PORTAL_CODEHASH, "r3 pilot: Base portal code changed");
        require(L1ToL2.ARB_SEPOLIA_INBOX.codehash == L1ToL2.ARB_SEPOLIA_INBOX_CODEHASH, "r3 pilot: Arbitrum inbox code changed");

        uint64 openAt = uint64(block.timestamp + vm.envUint("R3P_OPEN_DELAY"));
        uint64 minL2Gas = uint64(vm.envUint("R3P_MIN_L2_GAS"));
        vm.startBroadcast(d);
        PilotBurnMint bm = new PilotBurnMint(d);
        PilotLightClient lc = new PilotLightClient(
            d,
            uint32(vm.envUint("R3P_LC_DEPTH")),
            uint32(vm.envUint("R3P_LC_MAX_HEIGHT")),
            uint32(vm.envUint("R3P_LC_GENESIS"))
        );
        PilotWorkRoot wr = new PilotWorkRoot();
        // The real EntrySwitch; the deployer stands in for its Safe (no voters: pauses are unratified).
        EntrySwitch sw = new EntrySwitch(d, IWorkRoot(address(wr)), address(0));
        ZZecRegistryL1 reg = new ZZecRegistryL1(
            ZZecRegistryL1.Config(
                bm.token(),
                address(sw),
                _route(R3Lib.BASE_SEPOLIA, b.registry, b.token, ZZecRegistryL1.Kind.OP_PORTAL, L1ToL2.BASE_SEPOLIA_PORTAL),
                _route(R3Lib.ARBITRUM_SEPOLIA, r.registry, r.token, ZZecRegistryL1.Kind.ARB_INBOX, L1ToL2.ARB_SEPOLIA_INBOX),
                MIN_TRANSFER,
                openAt
            )
        );
        CheckpointRelay relay = new CheckpointRelay(
            ILightClientSource(address(lc)),
            CheckpointRelay.Route(R3Lib.BASE_SEPOLIA, b.mirror, CheckpointRelay.Kind.OP_PORTAL, L1ToL2.BASE_SEPOLIA_PORTAL, minL2Gas),
            CheckpointRelay.Route(R3Lib.ARBITRUM_SEPOLIA, r.mirror, CheckpointRelay.Kind.ARB_INBOX, L1ToL2.ARB_SEPOLIA_INBOX, minL2Gas)
        );
        MintDelivery del = new MintDelivery(IBurnMintView(address(bm)), reg);
        vm.stopBroadcast();

        a = L1Addrs(address(bm), address(bm.token()), address(lc), address(wr), address(sw), address(reg), address(relay), address(del));
        require(
            a.burnMint == p.burnMint && a.zzec == p.zzec && a.lightClient == p.lightClient && a.workRoot == p.workRoot
                && a.entrySwitch == p.entrySwitch && a.registry == p.registry && a.relay == p.relay && a.delivery == p.delivery,
            "r3 pilot: L1 landed elsewhere than the L2s name"
        );
        require(ZZEC(a.zzec).minter() == a.burnMint && sw.isOpen(1), "r3 pilot: L1 wiring");
        console2.log("PilotBurnMint", a.burnMint);
        console2.log("ZZEC (pilot)", a.zzec);
        console2.log("PilotLightClient", a.lightClient);
        console2.log("PilotWorkRoot", a.workRoot);
        console2.log("EntrySwitch", a.entrySwitch);
        console2.log("ZZecRegistryL1", a.registry);
        console2.log("CheckpointRelay", a.relay);
        console2.log("MintDelivery", a.delivery);
        console2.log("openAt", openAt);
    }
}
