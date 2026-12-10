// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, Vm} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {R3Lib} from "../../../src/registry/R3Lib.sol";
import {L1ToL2} from "../../../src/registry/L1ToL2.sol";
import {R3MockMessenger} from "../../../src/registry/R3MockMessenger.sol";
import {P00lLib} from "../../../src/multichain/P00lLib.sol";
import {MultichainTestAsset} from "../../../src/multichain/MultichainTestAsset.sol";
import {
    MockL2ToL1MessagePasser, MockArbSys, MockArbBridge, MockArbOutbox
} from "../../../src/multichain/P00lMocks.sol";
import {PrivatePoolV2XF, IPoolStarkVerifier} from "../../../src/multichain/next/PrivatePoolV2XF.sol";
import {P00lOutboxF} from "../../../src/multichain/next/P00lOutboxF.sol";
import {P00lInboxF} from "../../../src/multichain/next/P00lInboxF.sol";
import {P00lHubL1F} from "../../../src/multichain/next/P00lHubL1F.sol";
import {RootMsgF, P00lLibF, IP00lHubF} from "../../../src/multichain/next/P00lLibF.sol";
import {MockOpPortalProven, MockDisputeGame} from "../../../src/multichain/next/P00lMocksF.sol";
import {MockSplitVerifier, MockSwitch} from "../MultichainMocks.sol";

/// The next multichain version (root-level fronting, DESIGN-root-fronting-v0.1) in one EVM, hub only:
/// the local-fast L1 (31337) runs `P00lHubL1F`; A (31338, OP-like: a mock `L2ToL1MessagePasser` and a
/// portal with a prove stage) and B (3133731, Arbitrum-like) run `PrivatePoolV2XF`, `P00lOutboxF` and
/// `P00lInboxF`, one route each way. The test assets' fixed supply is minted once on A (home). A is the
/// OP source, so A -> B ("b2a" in the pilot's words: Base -> Arbitrum) is the fronted direction. Messages
/// are read from the logs into one queue, as `MultichainBase`.
abstract contract NextBase is Test {
    uint256 internal constant L1 = R3Lib.LOCAL_L1;
    uint256 internal constant A = R3Lib.LOCAL_L2_A;
    uint256 internal constant B = R3Lib.LOCAL_L2_B;
    address internal constant HOLDER = address(0x401de4);
    address internal constant RELAYER = address(0x5e1a7);
    address internal constant CARRIER = address(0xca441e4);
    address internal constant FRONTER = address(0xf407e4);
    address internal constant STRANGER = address(0x57a4);
    address internal constant PROVER = address(0x9407e4);
    address internal constant USER = address(0x05e4);
    uint256 internal constant SUPPLY = 1e15;
    uint64 internal constant MIN_GAS = 200_000;
    uint256 internal constant CLAIM_DELAY = 600;
    uint256 internal constant RING_STEP = 10;
    uint256 internal constant CLAIM_WAIT = CLAIM_DELAY + RING_STEP;
    uint256 internal constant T0 = 1_000_000;
    uint32 internal constant GAME_TYPE = 0;
    uint8 internal constant IN_PROGRESS = 0;
    uint8 internal constant CHALLENGER_WINS = 1;
    uint8 internal constant DEFENDER_WINS = 2;
    /// Denominations: asset 0 (6 decimals) 1, 10, 100 units; asset 1: 0.1, 1 unit.
    uint96 internal constant D0a = 1e6;
    uint96 internal constant D0b = 1e7;
    uint96 internal constant D0c = 1e8;
    uint96 internal constant D1a = 1e5;
    uint96 internal constant D1b = 1e6;
    /// Front fee rates (config/fronter-rates-v0.1.json, testnet): A -> B as base-arb (pUSD 28, pBTC
    /// 38 bps), B -> A as arb-base (pUSD 11, pBTC 18 bps).
    uint16 internal constant BPS_AB0 = 28;
    uint16 internal constant BPS_AB1 = 38;
    uint16 internal constant BPS_BA0 = 11;
    uint16 internal constant BPS_BA1 = 18;
    /// Caps on B's inbox: one wei below 201 units of asset 0 (so Δ = 2 × 100 + 1 units is one wei above),
    /// 500 units a day; asset 1: 2 and 5 units.
    uint128 internal constant ROOT_CAP0 = 201e6 - 1;
    uint128 internal constant DAY_CAP0 = 500e6;
    uint128 internal constant ROOT_CAP1 = 2e6;
    uint128 internal constant DAY_CAP1 = 5e6;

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
    MockOpPortalProven internal portal;
    MockDisputeGame internal game;
    MockArbOutbox internal arbOutbox;
    MockArbBridge internal arbBridge;
    MockL2ToL1MessagePasser internal passer;
    MockArbSys internal arbSys;
    P00lHubL1F internal hub;

    mapping(uint256 chain => MultichainTestAsset[2]) internal tk;
    mapping(uint256 chain => PrivatePoolV2XF) internal pool;
    mapping(uint256 chain => P00lOutboxF) internal outbox;
    mapping(uint256 chain => P00lInboxF) internal inbox;
    mapping(uint256 chain => uint32[2]) internal ids;

    Msg[] internal queue;
    uint256 internal ctr;

    // ------------------------------------------------------------------ deployment

    function _deploy() internal {
        vm.warp(T0);
        vm.chainId(L1);
        hasher = deployCode("out/multichain-build/Poseidon2BB24Hasher.sol/Poseidon2BB24Hasher.json");
        verifier = new MockSplitVerifier();
        sw = new MockSwitch();
        r3 = new R3MockMessenger();
        portal = new MockOpPortalProven(GAME_TYPE);
        game = new MockDisputeGame(GAME_TYPE);
        arbOutbox = new MockArbOutbox();
        arbBridge = new MockArbBridge(address(arbOutbox));
        arbOutbox.setBridge(arbBridge);
        vm.chainId(A);
        passer = new MockL2ToL1MessagePasser();
        vm.chainId(B);
        arbSys = new MockArbSys();

        uint256 n = vm.getNonce(address(this));
        address[5][2] memory at;
        uint256[2] memory cs = [A, B];
        for (uint256 k; k < 2; ++k) {
            for (uint256 j; j < 5; ++j) {
                at[k][j] = vm.computeCreateAddress(address(this), n + 5 * k + j);
            }
            ids[cs[k]] = [P00lLib.assetId(cs[k], at[k][2], at[k][0]), P00lLib.assetId(cs[k], at[k][2], at[k][1])];
        }
        address hubAt = vm.computeCreateAddress(address(this), n + 10);
        for (uint256 k; k < 2; ++k) {
            uint256 c = cs[k];
            uint256 o = 1 - k;
            vm.chainId(c);
            tk[c][0] = new MultichainTestAsset("mUSD multichain (no value)", "mUSD", 6, at[k][4], HOLDER, SUPPLY, A);
            tk[c][1] = new MultichainTestAsset("mBTC multichain (no value)", "mBTC", 8, at[k][4], HOLDER, SUPPLY, A);
            pool[c] = _newPool(c, at[k][3], at[k][4]);
            outbox[c] = new P00lOutboxF(_outConfig(c, cs[o], at[o], hubAt));
            inbox[c] = new P00lInboxF(_inConfig(c, cs[o], at[k][2], at[o][3], hubAt));
            assertEq(address(inbox[c]), at[k][4], "inbox address");
        }
        vm.chainId(L1);
        hub = new P00lHubL1F(
            P00lHubL1F.Config({
                entrySwitch: address(sw),
                spoke0: P00lHubL1F.Spoke(A, at[0][3], at[0][4], P00lLib.L2_OP, address(portal), L1ToL2.MOCK, address(r3), MIN_GAS),
                spoke1: P00lHubL1F.Spoke(B, at[1][3], at[1][4], P00lLib.L2_ARB, address(arbBridge), L1ToL2.MOCK, address(r3), MIN_GAS)
            })
        );
        assertEq(address(hub), hubAt, "hub address");
        vm.recordLogs();

        vm.chainId(A);
        vm.startPrank(HOLDER);
        tk[A][0].approve(address(pool[A]), type(uint256).max);
        tk[A][1].approve(address(pool[A]), type(uint256).max);
        pool[A].deposit(ids[A][0], 1e11, _fresh(), new bytes(1185));
        pool[A].deposit(ids[A][1], 1e11, _fresh(), new bytes(1185));
        vm.stopPrank();
    }

    function _newPool(uint256 c, address out, address inb) internal returns (PrivatePoolV2XF) {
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
        return new PrivatePoolV2XF(IPoolStarkVerifier(address(verifier)), hasher, toks, dc, pc, md, 60, CLAIM_DELAY, out, inb);
    }

    function _outConfig(uint256 c, uint256 d, address[5] memory dAt, address hubAt)
        internal
        view
        returns (P00lOutboxF.Config memory cfg)
    {
        cfg.pool = address(pool[c]);
        cfg.hub = hubAt;
        cfg.homeChainId = A;
        cfg.route.destChainId = d;
        cfg.route.destPool = dAt[2];
        if (c == A) {
            cfg.route.kind = P00lLib.L2_OP;
            cfg.route.messenger = address(passer);
            cfg.route.frontFeeBps = [BPS_AB0, BPS_AB1, 0, 0];
        } else {
            cfg.route.kind = P00lLib.L2_ARB;
            cfg.route.messenger = address(arbSys);
            cfg.route.frontFeeBps = [BPS_BA0, BPS_BA1, 0, 0];
        }
        cfg.route.minGas = MIN_GAS;
        cfg.route.dstTokens = [dAt[0], dAt[1], address(0), address(0)];
        cfg.denominations[0] = [D0a, D0b, D0c];
        cfg.denominations[1] = [D1a, D1b, uint96(0)];
    }

    /// The inbox of `c`: one route from `src`, whose outbox names `c`'s two tokens in its p00l's order
    /// (RF-04: pinned). Listed: FRONTER (the house fronter: fronts, proves, relays) and, in its own role,
    /// PROVER (the house's watcher key: proves, relays, kills; never fronts; RF2-02). A front needs both
    /// keys' proofs of the same content (RF2-05).
    function _inConfig(uint256 c, uint256 src, address poolAt, address srcOutbox, address hubAt)
        internal
        view
        returns (P00lInboxF.Config memory cfg)
    {
        cfg.pool = poolAt;
        cfg.hub = hubAt;
        cfg.homeChainId = A;
        cfg.r0 = P00lInboxF.InRoute(src, srcOutbox, [ids[c][0], ids[c][1], uint32(0), uint32(0)]);
        cfg.fronters = [FRONTER, address(0)];
        cfg.watcher = PROVER;
        cfg.rootCap = [ROOT_CAP0, ROOT_CAP1, 0, 0];
        cfg.dayCap = [DAY_CAP0, DAY_CAP1, 0, 0];
    }

    // ------------------------------------------------------------------ spends

    function _fresh() internal returns (uint256) {
        return ++ctr | (uint256(0x5eed) << 32);
    }

    function _head(PrivatePoolV2XF.ExtData memory e) internal pure returns (PrivatePoolV2XF.ExtHead memory) {
        return PrivatePoolV2XF.ExtHead(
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

    function _ext(address recipient, uint96 withdraw0, uint96 fee) internal view returns (PrivatePoolV2XF.ExtData memory e) {
        e = PrivatePoolV2XF.ExtData({
            recipient: recipient,
            executor: RELAYER,
            withdraw0: withdraw0,
            withdraw1: 0,
            fee: fee,
            feeSlot: 0,
            gasDrop: 0,
            validAfter: 0,
            deadline: uint64(vm.getBlockTimestamp() + 1 days),
            ciphertext0: new bytes(1185),
            ciphertext1: new bytes(1185)
        });
    }

    function _txArgs(uint256 root, uint256 rootIndex, uint32 asset0) internal returns (PrivatePoolV2XF.TxArgs memory t) {
        t.root = root;
        t.rootIndex = rootIndex;
        t.nullifiers = [_fresh(), _fresh()];
        t.commitments = [_fresh(), _fresh()];
        t.slotAssets = [asset0, uint32(0)];
    }

    function _spend(
        uint256 c,
        PrivatePoolV2XF.TxArgs memory t,
        PrivatePoolV2XF.ExtData memory e,
        bool isExit,
        PrivatePoolV2XF.Exit memory x
    ) internal {
        vm.chainId(c);
        PrivatePoolV2XF p = pool[c];
        bytes memory part1 = abi.encode("part1", ++ctr);
        t.proof = part1;
        PrivatePoolV2XF.ExtHead memory h = _head(e);
        uint256 ext = isExit ? p.exitHashHead(h, x) : p.extHashHead(h);
        bytes memory state = p.part1State(t, h, ext);
        vm.prank(RELAYER);
        if (isExit) p.transactPart1Exit(t, h, x);
        else p.transactPart1(t, h);
        t.proof = abi.encode(keccak256(part1));
        vm.prank(RELAYER);
        if (isExit) p.transactPart2Exit(t, e, x, state);
        else p.transactPart2(t, e, state);
        _collect();
    }

    /// A claim on `d` of `v` of slot `ai` to `to` under the named foreign root (route 0), now (no warp);
    /// false when part 1 refuses it (an unknown, young or revoked root, or too little in the p00l).
    function _tryClaimUnder(uint256 d, uint256 ai, uint96 v, address to, uint256 root, uint256 ri)
        internal
        returns (bool)
    {
        vm.chainId(d);
        PrivatePoolV2XF p = pool[d];
        if (p.totals(ids[d][ai]) < v) return false;
        PrivatePoolV2XF.TxArgs memory t = _txArgs(root, ri, ids[d][ai]);
        PrivatePoolV2XF.ExtData memory e = _ext(to, v, 0);
        bytes memory part1 = abi.encode("part1", ++ctr);
        t.proof = part1;
        PrivatePoolV2XF.ExtHead memory h = _head(e);
        bytes memory state = p.part1State(t, h, p.extHashHead(h));
        vm.prank(RELAYER);
        try p.transactPart1(t, h) {}
        catch {
            return false;
        }
        t.proof = abi.encode(keccak256(part1));
        vm.prank(RELAYER);
        p.transactPart2(t, e, state);
        _collect();
        return true;
    }

    /// An exit of `v` of asset slot `ai` from `c` to the other spoke, with the route's front fee and
    /// `carryFee`. Returns the route leaf index.
    function _exit(uint256 c, uint256 ai, uint96 v, uint96 carryFee) internal returns (uint64 leaf) {
        uint256 d = c == A ? B : A;
        vm.chainId(c);
        leaf = outbox[c].leafCountOf(d);
        uint96 ff = uint96(outbox[c].frontFeeOf(ai, v));
        (uint256 root, uint256 ri) = pool[c].currentRoot();
        PrivatePoolV2XF.TxArgs memory t = _txArgs(root, ri, ids[c][ai]);
        PrivatePoolV2XF.ExtData memory e = _ext(address(outbox[c]), v + carryFee + ff, 0);
        PrivatePoolV2XF.Exit memory x = PrivatePoolV2XF.Exit(d, address(pool[d]), _fresh(), carryFee, ff);
        _spend(c, t, e, true, x);
    }

    /// A claim on `d` under the latest root of the route from the other spoke that is not revoked,
    /// once it is old enough (`claimDelay`, or `FRONTED_CLAIM_DELAY` for a fronted root: RF-01),
    /// withdrawing `v` of slot `ai` to `to` (the mock verifier stands in for membership and conservation).
    function _claim(uint256 d, uint256 ai, uint96 v, address to) internal {
        vm.chainId(d);
        (uint256 root, uint256 ri,) = pool[d].currentForeignRoot(0);
        uint256 opens = pool[d].claimableAt(0, ri);
        for (uint256 back = 1; opens == type(uint256).max && back < 64; ++back) {
            ri = (ri & ~uint256(63)) | ((ri % 64 + 63) % 64);
            root = pool[d].foreignRoots(0, ri % 64);
            opens = pool[d].claimableAt(0, ri % 64);
        }
        require(opens != type(uint256).max, "no claimable root");
        if (vm.getBlockTimestamp() < opens) vm.warp(opens);
        PrivatePoolV2XF.TxArgs memory t = _txArgs(root, ri, ids[d][ai]);
        PrivatePoolV2XF.ExtData memory e = _ext(to, v, 0);
        PrivatePoolV2XF.Exit memory none;
        _spend(d, t, e, false, none);
    }

    // ------------------------------------------------------------------ messages

    function _collect() internal {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bytes32 tMock = keccak256("MockMessage(uint256,uint256,address,address,bytes)");
        bytes32 tOp = keccak256("MessagePassed(uint256,address,address,uint256,bytes)");
        bytes32 tArb = keccak256("L2ToL1Tx(uint256,address,address,bytes)");
        for (uint256 i; i < logs.length; ++i) {
            Vm.Log memory l = logs[i];
            if (l.topics.length == 0) continue;
            if (l.emitter == address(r3) && l.topics[0] == tMock) {
                (address from, bytes memory data) = abi.decode(l.data, (address, bytes));
                queue.push(
                    Msg(K_L1L2, uint256(l.topics[1]), from, address(uint160(uint256(l.topics[3]))), uint256(l.topics[2]), 0, data)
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

    /// Deliver queue item `qi` (an L1 -> L2 message as the aliased sender; an L2 -> L1 one finalized).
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

    function _msgOf(uint256 qi) internal view returns (RootMsgF memory m) {
        bytes memory data = queue[qi].data;
        bytes memory args = new bytes(data.length - 4);
        for (uint256 i; i < args.length; ++i) {
            args[i] = data[i + 4];
        }
        m = abi.decode(args, (RootMsgF));
    }

    /// Push the route from `src` naming `pusher`; returns the L2 -> L1 queue index.
    function _push(uint256 src, address pusher) internal returns (uint256 q) {
        q = queue.length;
        vm.chainId(src);
        outbox[src].push(src == A ? B : A, pusher, MIN_GAS);
        _collect();
        assertEq(queue.length, q + 1, "one L2 -> L1 message");
    }

    /// Prove L2 -> L1 item `q` (OP) against `game` as PROVER (the watcher).
    function _prove(uint256 q, address g) internal {
        _proveAs(q, g, PROVER);
    }

    function _proveAs(uint256 q, address g, address who) internal {
        Msg memory m = queue[q];
        vm.chainId(L1);
        vm.prank(who);
        portal.prove(m.nonce, m.from, m.to, m.gasLimit, m.data, g);
    }

    /// `relayProven` of OP item `q` with PROVER's proof; returns the L1 -> L2 queue index of the
    /// provisional message.
    function _relay(uint256 q) internal returns (uint256 r) {
        r = _relayAs(q, PROVER);
    }

    function _relayAs(uint256 q, address prover) internal returns (uint256 r) {
        Msg memory m = queue[q];
        vm.chainId(L1);
        r = queue.length;
        hub.relayProven(_msgOf(q), m.nonce, m.gasLimit, prover, MIN_GAS, 0, 0);
        _collect();
    }

    /// One key's proof of item `q`, relayed and delivered.
    function _provisionalBy(uint256 q, address who) internal returns (RootMsgF memory pm) {
        _proveAs(q, address(game), who);
        assertTrue(_deliver(_relayAs(q, who)), "provisional delivery");
        pm = _msgOf(q);
    }

    /// A root message `f` that the source never passed, "proven" on L1 by `prover` as the withdrawal of
    /// item `qRef`'s outbox with nonce `qRef`'s + `off` (the mock portal proves anything), relayed and
    /// delivered as provisional. True when the inbox call succeeded.
    function _forgeProven(RootMsgF memory f, uint256 qRef, uint256 off, address prover) internal returns (bool) {
        Msg memory w = queue[qRef];
        vm.chainId(L1);
        vm.prank(prover);
        portal.prove(w.nonce + off, w.from, w.to, w.gasLimit, abi.encodeCall(IP00lHubF.receiveFromL2, (f)), address(game));
        uint256 r = queue.length;
        hub.relayProven(f, w.nonce + off, w.gasLimit, prover, MIN_GAS, 0, 0);
        _collect();
        return _deliver(r);
    }

    /// RF2-05: a forged root needs both keys (or both stacks) fooled: the watcher's and the fronter's
    /// proofs of `f`.
    function _forgeBoth(RootMsgF memory f, uint256 qRef, uint256 off) internal returns (bool) {
        return _forgeProven(f, qRef, off, PROVER) && _forgeProven(f, qRef, off, FRONTER);
    }

    /// RF2-05: the watcher's and the fronter's proofs of item `q`, each relayed and delivered on its
    /// destination (a front needs both).
    function _provisional(uint256 q) internal returns (RootMsgF memory pm) {
        _provisionalBy(q, PROVER);
        pm = _provisionalBy(q, FRONTER);
    }

    /// Finalize item `q` on L1 and forward it (CARRIER, the pusher, inside the exclusive hour); returns
    /// the L1 -> L2 queue index of the canonical message (not delivered).
    function _finalizeForward(uint256 q) internal returns (uint256 r) {
        assertTrue(_deliver(q), "L2 -> L1 finalization");
        RootMsgF memory m = _msgOf(q);
        vm.chainId(L1);
        r = queue.length;
        hub.forward(m, m.pusher, MIN_GAS, 0, 0);
        _collect();
    }

    /// Canonical carry, all the way.
    function _carry(uint256 src) internal {
        uint256 q = _push(src, CARRIER);
        assertTrue(_deliver(_finalizeForward(q)), "canonical delivery");
    }

    function _front(RootMsgF memory m) internal returns (uint256 k) {
        vm.chainId(m.destChainId);
        vm.prank(FRONTER);
        k = inbox[m.destChainId].front(m);
    }

    /// The house fronter's inventory on B, by the canonical route (DECISIONS D1: the house seeds):
    /// `n` exits of 100 units of asset 0 and `n` of 1 unit of asset 1 from A, carried, claimed on B to
    /// FRONTER, who approves B's inbox.
    function _seedFronter(uint256 n) internal {
        for (uint256 i; i < n; ++i) {
            _exit(A, 0, D0c, 0);
            _exit(A, 1, D1b, 0);
        }
        _carry(A);
        _claim(B, 0, uint96(n) * D0c, FRONTER);
        _claim(B, 1, uint96(n) * D1b, FRONTER);
        vm.chainId(B);
        vm.startPrank(FRONTER);
        tk[B][0].approve(address(inbox[B]), type(uint256).max);
        tk[B][1].approve(address(inbox[B]), type(uint256).max);
        vm.stopPrank();
    }

    // ------------------------------------------------------------------ supply

    /// Σ supply on A and B + in flight (burned at the source, not accepted canonically at the
    /// destination) + fronted-unsettled (accepted canonically, not yet minted: owed to open segments,
    /// or a failed segment's range that no mint covers). Equal to the fixed supply (I-M1 with fronting).
    function _supplyCheck(uint256 ai)
        internal
        view
        returns (uint256 supply, uint256 inFlight, uint256 unsettled)
    {
        supply = tk[A][ai].totalSupply() + tk[B][ai].totalSupply();
        uint256[2] memory cs = [A, B];
        for (uint256 k; k < 2; ++k) {
            uint256 c = cs[k];
            uint256 d = cs[1 - k];
            P00lInboxF.RouteState memory st = inbox[d].stateOf(0);
            P00lInboxF.Book memory b = inbox[d].bookOf(0);
            uint256 burned = uint256(outbox[c].burnedOut(d, ai)) + outbox[c].feesOut(d, ai) + outbox[c].frontFeesOut(d, ai);
            uint256 accepted = uint256(st.burnedOut[ai]) + st.feesOut[ai] + st.frontFeesOut[ai];
            inFlight += burned - accepted;
            uint256 minted = uint256(b.poolMinted[ai]) + b.fronterRepaid[ai] + b.failedMinted[ai] + b.carrierFees[ai]
                + b.fronterFees[ai];
            unsettled += accepted - minted;
        }
    }

    /// The invariant's identity and its bounds: supply + in flight + fronted-unsettled = the fixed
    /// supply; fronted-unsettled ≤ Σ over unsettled segments (open or failed) of Δ + front-fee delta.
    function _checkSupply(uint256 ai) internal view {
        (uint256 supply, uint256 inFlight, uint256 unsettled) = _supplyCheck(ai);
        assertEq(supply + inFlight + unsettled, SUPPLY, "supply + in flight + fronted-unsettled = fixed supply");
        uint256 bound;
        uint256[2] memory cs = [A, B];
        for (uint256 k; k < 2; ++k) {
            P00lInboxF ib = inbox[cs[k]];
            uint256 n = ib.segmentCount(0);
            for (uint256 s; s < n; ++s) {
                P00lInboxF.Segment memory g = ib.segment(0, s);
                if (g.status != P00lInboxF.Status.Settled) bound += uint256(g.delta[ai]) + g.feeDelta[ai];
            }
        }
        assertLe(unsettled, bound, "fronted-unsettled within the unsettled segments");
    }
}
