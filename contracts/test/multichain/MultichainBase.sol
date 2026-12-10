// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, Vm} from "forge-std/Test.sol";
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

/// Three chains in one EVM, as the R3 tests: the local-fast L1 (31337, the hub, "Sepolia"), A
/// (31338, an OP-like spoke, "Base Sepolia": L2 → L1 through a mock `L2ToL1MessagePasser` and
/// portal) and B (3133731, an Arbitrum-like spoke, "Arbitrum Sepolia": a mock `ArbSys`, bridge and
/// outbox). `vm.chainId` switches the chain a call runs on. L1 → L2 messages go through
/// `R3MockMessenger` and are delivered as the aliased sender (the production check); L2 → L1
/// messages are finalized through the mock portal or executed through the mock Arbitrum outbox,
/// which name the L2 sender during the call. The harness reads every message from the logs into one
/// queue and can deliver, drop, duplicate or reorder them.
/// Two topologies: `_deployAll()`, v0.1's three p00ls (an L1 p00l too; `MCP_L1_POOL=1`), and
/// `_deployHubOnly()`, the pilot's default since the v0.1 amendment of 2026-12-08: the hub chain runs
/// the hub only, the p00ls are on A and B with one route each way (A <-> B through the hub), and the
/// test assets' fixed supply is minted once on A.
abstract contract MultichainBase is Test {
    uint256 internal constant L1 = R3Lib.LOCAL_L1;
    uint256 internal constant A = R3Lib.LOCAL_L2_A;
    uint256 internal constant B = R3Lib.LOCAL_L2_B;
    address internal constant HOLDER = address(0x401de4);
    address internal constant RELAYER = address(0x5e1a7);
    address internal constant CARRIER = address(0xca441e4);
    address internal constant FORWARDER = address(0xf04a4d);
    address internal constant USER = address(0x05e4);
    uint256 internal constant SUPPLY = 1e15;
    uint64 internal constant MIN_GAS = 200_000;
    uint256 internal constant CLAIM_DELAY = 600;
    /// The ring step at that delay, ceil(600 / 61), and the age a fresh slot needs before a claim
    /// under it: `claimDelay + ringStep` (DECISIONS 2026-12-08 item 4).
    uint256 internal constant RING_STEP = 10;
    uint256 internal constant CLAIM_WAIT = CLAIM_DELAY + RING_STEP;
    uint256 internal constant T0 = 1_000_000;
    /// Denominations: asset 0 (6 decimals) 1, 10, 100 units; asset 1: 0.1, 1 unit.
    uint96 internal constant D0a = 1e6;
    uint96 internal constant D0b = 1e7;
    uint96 internal constant D0c = 1e8;
    uint96 internal constant D1a = 1e5;
    uint96 internal constant D1b = 1e6;

    uint8 internal constant K_L1L2 = 0;
    uint8 internal constant K_OP = 1;
    uint8 internal constant K_ARB = 2;

    struct Msg {
        uint8 kind;
        uint256 nonce;
        address from;
        address to;
        uint256 dest;
        uint256 gasLimit;
        bytes data;
    }

    address internal hasher;
    MockSplitVerifier internal verifier;
    MockSwitch internal sw;
    R3MockMessenger internal r3;
    MockOpPortal internal portal;
    MockArbOutbox internal arbOutbox;
    MockArbBridge internal arbBridge;
    MockL2ToL1MessagePasser internal passer;
    MockArbSys internal arbSys;
    P00lHubL1 internal hub;

    uint256[3] internal chains;
    mapping(uint256 chain => MultichainTestAsset[2]) internal tk;
    mapping(uint256 chain => PrivatePoolV2X) internal pool;
    mapping(uint256 chain => P00lOutbox) internal outbox;
    mapping(uint256 chain => P00lInbox) internal inbox;
    mapping(uint256 chain => uint32[2]) internal ids;

    /// True: v0.1's three p00ls; false: hub only (no p00l on L1).
    bool internal l1Pool;

    Msg[] internal queue;
    /// Route notes from the `Exited` events: source => destination => commitments in leaf order.
    mapping(uint256 => mapping(uint256 => uint256[])) internal exitedCm;
    uint256 internal ctr;

    // ------------------------------------------------------------------ deployment

    function _deployAll() internal {
        _deploy(true);
    }

    function _deployHubOnly() internal {
        _deploy(false);
    }

    /// Whether chain `c` has a p00l (A and B always; L1 with an L1 p00l).
    function _hasPool(uint256 c) internal view returns (bool) {
        return address(pool[c]) != address(0);
    }

    /// Whether the route `c` -> `d` exists (hub only: A <-> B).
    function _hasRoute(uint256 c, uint256 d) internal view returns (bool) {
        return c != d && _hasPool(c) && _hasPool(d);
    }

    /// Where the test assets' fixed supply is minted, once: the hub chain with an L1 p00l, else A.
    function _home() internal view returns (uint256) {
        return l1Pool ? L1 : A;
    }

    /// Plan indices of chain index `k`'s routes (3: none), as the deploy script's `peersOf` with
    /// v0.1's order kept for the L1-p00l topology.
    function _peers(uint256 k) internal view returns (uint256[2] memory) {
        if (l1Pool) return [(k + 1) % 3, (k + 2) % 3];
        return [k == 1 ? uint256(2) : 1, 3];
    }

    function _deploy(bool withL1Pool) internal {
        l1Pool = withL1Pool;
        chains = [L1, A, B];
        vm.warp(T0);
        vm.chainId(L1);
        hasher = deployCode("out/multichain-build/Poseidon2BB24Hasher.sol/Poseidon2BB24Hasher.json");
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
        uint256 slot;
        for (uint256 k; k < 3; ++k) {
            if (k == 0 && !withL1Pool) continue;
            for (uint256 j; j < 5; ++j) {
                at[k][j] = vm.computeCreateAddress(address(this), n + 5 * slot + j);
            }
            ids[chains[k]] = [
                P00lLib.assetId(chains[k], at[k][2], at[k][0]),
                P00lLib.assetId(chains[k], at[k][2], at[k][1])
            ];
            ++slot;
        }
        address hubAt = vm.computeCreateAddress(address(this), n + 5 * slot);

        for (uint256 k; k < 3; ++k) {
            if (k == 0 && !withL1Pool) continue;
            uint256 c = chains[k];
            vm.chainId(c);
            uint256 home = withL1Pool ? L1 : A;
            tk[c][0] = new MultichainTestAsset("mUSD multichain (no value)", "mUSD", 6, at[k][4], HOLDER, SUPPLY, home);
            tk[c][1] = new MultichainTestAsset("mBTC multichain (no value)", "mBTC", 8, at[k][4], HOLDER, SUPPLY, home);
            pool[c] = _newPool(c, at[k][3], at[k][4]);
            outbox[c] = new P00lOutbox(_outConfig(k, at, hubAt));
            uint256[2] memory pe = _peers(k);
            inbox[c] = new P00lInbox(
                address(pool[c]),
                hubAt,
                P00lInbox.InRoute(chains[pe[0]], at[pe[0]][3]),
                pe[1] == 3 ? P00lInbox.InRoute(0, address(0)) : P00lInbox.InRoute(chains[pe[1]], at[pe[1]][3])
            );
            assertEq(address(inbox[c]), at[k][4], "inbox address");
        }
        vm.chainId(L1);
        hub = new P00lHubL1(
            P00lHubL1.Config({
                entrySwitch: address(sw),
                localInbox: withL1Pool ? address(inbox[L1]) : address(0),
                spoke0: P00lHubL1.Spoke(A, at[1][3], at[1][4], P00lLib.L2_OP, address(portal), L1ToL2.MOCK, address(r3), MIN_GAS),
                spoke1: P00lHubL1.Spoke(B, at[2][3], at[2][4], P00lLib.L2_ARB, address(arbBridge), L1ToL2.MOCK, address(r3), MIN_GAS)
            })
        );
        assertEq(address(hub), hubAt, "hub address");
        vm.recordLogs();

        // The faucet's float on the home chain: a first deposit, so the p00l has a root to spend under.
        uint256 h = _home();
        vm.chainId(h);
        vm.startPrank(HOLDER);
        tk[h][0].approve(address(pool[h]), type(uint256).max);
        tk[h][1].approve(address(pool[h]), type(uint256).max);
        pool[h].deposit(ids[h][0], 1e11, _fresh(), new bytes(1185));
        pool[h].deposit(ids[h][1], 1e11, _fresh(), new bytes(1185));
        vm.stopPrank();
    }

    function _newPool(uint256 c, address out, address inb) internal returns (PrivatePoolV2X) {
        IERC20[] memory toks = new IERC20[](2);
        toks[0] = IERC20(address(tk[c][0]));
        toks[1] = IERC20(address(tk[c][1]));
        uint256[] memory dc = new uint256[](2);
        dc[0] = 1e12;
        dc[1] = 1e12;
        uint256[] memory pc = new uint256[](2);
        pc[0] = 1e13;
        pc[1] = 1e13;
        uint256[] memory md = new uint256[](2);
        md[0] = 1e3;
        md[1] = 1e3;
        return new PrivatePoolV2X(
            IPoolStarkVerifier(address(verifier)), hasher, toks, dc, pc, md, _lockOf(c), CLAIM_DELAY, out, inb
        );
    }

    /// The P2 review's numbers (REVIEW-p2-soundness-and-split-v0.1 §4): 120 s on the hub, 60 s on L2s.
    function _lockOf(uint256 c) internal pure returns (uint256) {
        return c == L1 ? 120 : 60;
    }

    function _outConfig(uint256 k, address[5][3] memory at, address hubAt)
        internal
        view
        returns (P00lOutbox.Config memory cfg)
    {
        uint256 c = chains[k];
        cfg.pool = at[k][2];
        cfg.hub = c == L1 ? address(0) : hubAt;
        cfg.entrySwitch = c == L1 ? address(sw) : address(0);
        uint256[2] memory pe = _peers(k);
        cfg.route0 = _outRoute(c, pe[0], at);
        if (pe[1] != 3) cfg.route1 = _outRoute(c, pe[1], at);
        cfg.denominations[0] = [D0a, D0b, D0c];
        cfg.denominations[1] = [D1a, D1b, uint96(0)];
    }

    function _outRoute(uint256 c, uint256 dk, address[5][3] memory at) internal view returns (P00lOutbox.Route memory r) {
        uint256 d = chains[dk];
        r.destChainId = d;
        r.destPool = at[dk][2];
        r.destInbox = at[dk][4];
        if (c == L1) {
            r.kind = L1ToL2.MOCK;
            r.messenger = address(r3);
        } else if (c == A) {
            r.kind = P00lLib.L2_OP;
            r.messenger = address(passer);
        } else {
            r.kind = P00lLib.L2_ARB;
            r.messenger = address(arbSys);
        }
        r.minGas = MIN_GAS;
        // The destination's tokens: the outbox derives the ids (audit R1-03/R1-04).
        r.dstTokens = [at[dk][0], at[dk][1], address(0), address(0)];
    }

    // ------------------------------------------------------------------ spends

    function _fresh() internal returns (uint256) {
        return ++ctr | (uint256(0x5eed) << 32);
    }

    function _cts() internal pure returns (bytes memory c0, bytes memory c1) {
        c0 = new bytes(1185);
        c1 = new bytes(1185);
    }

    function _head(PrivatePoolV2X.ExtData memory e) internal pure returns (PrivatePoolV2X.ExtHead memory) {
        return PrivatePoolV2X.ExtHead(
            e.recipient,
            e.executor,
            e.withdraw0,
            e.withdraw1,
            e.fee,
            e.feeSlot,
            e.gasDrop,
            e.validAfter,
            e.deadline,
            keccak256(e.ciphertext0),
            keccak256(e.ciphertext1)
        );
    }

    function _ext(address recipient, uint96 withdraw0, uint96 fee) internal view returns (PrivatePoolV2X.ExtData memory e) {
        (bytes memory c0, bytes memory c1) = _cts();
        e = PrivatePoolV2X.ExtData({
            recipient: recipient,
            executor: RELAYER,
            withdraw0: withdraw0,
            withdraw1: 0,
            fee: fee,
            feeSlot: 0,
            gasDrop: 0,
            validAfter: 0,
            deadline: uint64(vm.getBlockTimestamp() + 1 days),
            ciphertext0: c0,
            ciphertext1: c1
        });
    }

    function _txArgs(uint256 root, uint256 rootIndex, uint32 asset0) internal returns (PrivatePoolV2X.TxArgs memory t) {
        t.root = root;
        t.rootIndex = rootIndex;
        t.nullifiers = [_fresh(), _fresh()];
        t.commitments = [_fresh(), _fresh()];
        t.slotAssets = [asset0, uint32(0)];
    }

    /// Both parts of a spend or an exit from RELAYER; returns the gas of each part.
    function _spend(
        uint256 c,
        PrivatePoolV2X.TxArgs memory t,
        PrivatePoolV2X.ExtData memory e,
        bool isExit,
        PrivatePoolV2X.Exit memory x
    ) internal returns (uint256 g1, uint256 g2) {
        vm.chainId(c);
        PrivatePoolV2X p = pool[c];
        bytes memory part1 = abi.encode("part1", ++ctr);
        t.proof = part1;
        PrivatePoolV2X.ExtHead memory h = _head(e);
        uint256 ext = isExit ? p.exitHashHead(h, x) : p.extHashHead(h);
        bytes memory state = p.part1State(t, h, ext);
        uint256 g = gasleft();
        vm.prank(RELAYER);
        if (isExit) p.transactPart1Exit(t, h, x);
        else p.transactPart1(t, h);
        g1 = g - gasleft();
        t.proof = abi.encode(keccak256(part1));
        g = gasleft();
        vm.prank(RELAYER);
        if (isExit) p.transactPart2Exit(t, e, x, state);
        else p.transactPart2(t, e, state);
        g2 = g - gasleft();
        _collect();
    }

    function _noExit() internal pure returns (PrivatePoolV2X.Exit memory x) {}

    /// An exit of `v` (+ `carryFee`) of asset slot `ai` from chain `c` to chain `d`'s p00l; the
    /// relayer's fee `fee` in the same asset. Returns the route leaf index.
    function _exit(uint256 c, uint256 d, uint256 ai, uint96 v, uint96 carryFee, uint96 fee)
        internal
        returns (uint64 leaf, uint256 g1, uint256 g2)
    {
        vm.chainId(c);
        leaf = outbox[c].leafCountOf(d);
        (uint256 root, uint256 ri) = pool[c].currentRoot();
        PrivatePoolV2X.TxArgs memory t = _txArgs(root, ri, ids[c][ai]);
        PrivatePoolV2X.ExtData memory e = _ext(address(outbox[c]), v + carryFee, fee);
        PrivatePoolV2X.Exit memory x = PrivatePoolV2X.Exit(d, address(pool[d]), _fresh(), carryFee);
        (g1, g2) = _spend(c, t, e, true, x);
    }

    /// A claim on `d` under the latest root carried from `src`: spends one route note (the mock
    /// verifier stands in for the membership proof) and, if `withdraw`, withdraws `v` of asset
    /// slot `ai` to USER. Returns the route note's nullifier.
    function _claim(uint256 d, uint256 src, uint256 ai, uint96 v, bool withdraw)
        internal
        returns (uint256 nf, uint256 g1, uint256 g2)
    {
        vm.chainId(d);
        (uint8 route,,) = inbox[d].routeOf(src);
        (uint256 root, uint256 ri, uint64 at) = pool[d].currentForeignRoot(route);
        if (vm.getBlockTimestamp() < uint256(at) + CLAIM_WAIT) vm.warp(uint256(at) + CLAIM_WAIT);
        PrivatePoolV2X.TxArgs memory t = _txArgs(root, ri, withdraw ? ids[d][ai] : 0);
        nf = t.nullifiers[0];
        PrivatePoolV2X.ExtData memory e = _ext(withdraw ? USER : address(0), withdraw ? v : 0, 0);
        (g1, g2) = _spend(d, t, e, false, _noExit());
    }

    /// The inbox route index on `d` of the route from `src`.
    function _rt(uint256 d, uint256 src) internal view returns (uint8 route) {
        (route,,) = inbox[d].routeOf(src);
    }

    // ------------------------------------------------------------------ messages

    function _collect() internal {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bytes32 tMock = keccak256("MockMessage(uint256,uint256,address,address,bytes)");
        bytes32 tOp = keccak256("MessagePassed(uint256,address,address,uint256,bytes)");
        bytes32 tArb = keccak256("L2ToL1Tx(uint256,address,address,bytes)");
        bytes32 tExited = keccak256("Exited(uint256,uint64,uint256,uint32,uint256,uint256,bytes)");
        for (uint256 i; i < logs.length; ++i) {
            Vm.Log memory l = logs[i];
            if (l.topics.length == 0) continue;
            if (l.topics[0] == tExited) {
                for (uint256 k; k < 3; ++k) {
                    if (l.emitter == address(outbox[chains[k]])) {
                        (, uint256 cm,,,,) = abi.decode(l.data, (uint64, uint256, uint32, uint256, uint256, bytes));
                        exitedCm[chains[k]][uint256(l.topics[1])].push(cm);
                    }
                }
                continue;
            }
            if (l.emitter == address(r3) && l.topics[0] == tMock) {
                (address from, bytes memory data) = abi.decode(l.data, (address, bytes));
                queue.push(
                    Msg(
                        K_L1L2,
                        uint256(l.topics[1]),
                        from,
                        address(uint160(uint256(l.topics[3]))),
                        uint256(l.topics[2]),
                        0,
                        data
                    )
                );
            } else if (l.emitter == address(passer) && l.topics[0] == tOp) {
                (uint256 gasLimit, bytes memory data) = abi.decode(l.data, (uint256, bytes));
                queue.push(
                    Msg(
                        K_OP,
                        uint256(l.topics[1]),
                        address(uint160(uint256(l.topics[2]))),
                        address(uint160(uint256(l.topics[3]))),
                        L1,
                        gasLimit,
                        data
                    )
                );
            } else if (l.emitter == address(arbSys) && l.topics[0] == tArb) {
                bytes memory data = abi.decode(l.data, (bytes));
                queue.push(
                    Msg(
                        K_ARB,
                        uint256(l.topics[1]),
                        address(uint160(uint256(l.topics[2]))),
                        address(uint160(uint256(l.topics[3]))),
                        L1,
                        0,
                        data
                    )
                );
            }
        }
    }

    /// Deliver queue item `qi` (it stays in the queue: a second call is a duplicate).
    function _deliver(uint256 qi) internal returns (bool ok) {
        Msg memory m = queue[qi];
        if (m.kind == K_L1L2) {
            vm.chainId(m.dest);
            vm.prank(R3Lib.aliasOf(m.from));
            (ok,) = m.to.call(m.data);
        } else if (m.kind == K_OP) {
            vm.chainId(L1);
            try portal.finalize(m.nonce, m.from, m.to, m.gasLimit, m.data) returns (bool s) {
                ok = s;
            } catch {
                ok = false;
            }
        } else {
            vm.chainId(L1);
            try arbOutbox.executeTransaction(m.nonce, m.from, m.to, m.data) {
                ok = true;
            } catch {
                ok = false;
            }
        }
        _collect();
    }

    /// The RootMsg inside an L2 → L1 queue item (`receiveFromL2(m)` calldata).
    function _rootMsgOf(uint256 qi) internal view returns (RootMsg memory m) {
        bytes memory data = queue[qi].data;
        bytes memory args = new bytes(data.length - 4);
        for (uint256 i; i < args.length; ++i) {
            args[i] = data[i + 4];
        }
        m = abi.decode(args, (RootMsg));
    }

    /// Push route src → d naming CARRIER and carry it all the way. On path (ii) CARRIER also
    /// forwards: inside the hub's exclusive hour only the message's pusher may be named (R1-01).
    function _carry(uint256 src, uint256 d) internal {
        uint256 q = queue.length;
        _push(src, d, CARRIER);
        if (src == L1) {
            assertTrue(_deliver(q), "L1 -> L2 delivery");
            return;
        }
        assertTrue(_deliver(q), "L2 -> L1 finalization");
        _forward(_rootMsgOf(q), CARRIER);
        if (d != L1) assertTrue(_deliver(queue.length - 1), "hub -> L2 delivery");
    }

    function _push(uint256 src, uint256 d, address beneficiary) internal returns (uint256 gas) {
        vm.chainId(src);
        uint256 g = gasleft();
        outbox[src].push(d, beneficiary, MIN_GAS, 0, 0);
        gas = g - gasleft();
        _collect();
    }

    function _forward(RootMsg memory m, address fwd) internal returns (uint256 gas) {
        vm.chainId(L1);
        uint256 g = gasleft();
        hub.forward(m, fwd, MIN_GAS, 0, 0);
        gas = g - gasleft();
        _collect();
    }

    // ------------------------------------------------------------------ supply (I-M1)

    /// Σ supply on the chains with a p00l + Σ over routes (burned at the source − minted at the
    /// destination).
    function _supplyPlusInFlight(uint256 ai) internal view returns (uint256 s) {
        for (uint256 k; k < 3; ++k) {
            if (_hasPool(chains[k])) s += tk[chains[k]][ai].totalSupply();
        }
        for (uint256 k; k < 3; ++k) {
            uint256 c = chains[k];
            for (uint256 j = 1; j < 3; ++j) {
                uint256 d = chains[(k + j) % 3];
                if (!_hasRoute(c, d)) continue;
                (uint8 route,,) = inbox[d].routeOf(c);
                uint256 burned = uint256(outbox[c].burnedOut(d, ai)) + outbox[c].feesOut(d, ai);
                uint256 minted = uint256(inbox[d].mintedIn(route, ai)) + inbox[d].feesMinted(route, ai);
                s += burned - minted;
            }
        }
    }
}
