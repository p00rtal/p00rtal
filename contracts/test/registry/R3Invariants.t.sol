// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {R3Lib} from "../../src/registry/R3Lib.sol";
import {ZZecRegistryL1} from "../../src/registry/ZZecRegistryL1.sol";
import {ZZecRegistryL2} from "../../src/registry/ZZecRegistryL2.sol";
import {IZZecL2} from "../../src/registry/interfaces/IR3.sol";
import {R3Base} from "./R3Base.sol";
import {BrokenVerifierRegistryL2} from "./R3Mocks.sol";

/// The three chains in one EVM (spec §5.3): L1 and both L2s, a real `ZZEC` whose minter is this
/// handler, and an in-process messenger queue that delivers by `vm.prank(alias)`. Actions: mint L1
/// zZEC, send, sendMany, donate to the registry, push, deliver / drop / duplicate / reorder a queued
/// message, mint, mint a copied or misrouted leaf, warp, toggle the switch, take the snapshot.
/// Every expected outcome is checked here; a wrong one bumps a violation counter the suite asserts
/// is 0 (the suite runs with `fail_on_revert = false`).
contract R3Handler is R3Base {
    address[3] internal actors;
    uint256[2] internal dests;

    struct Msg {
        uint256 dest;
        bytes data;
    }

    Msg[] internal queue;

    // Ghosts.
    uint256 public ghostMintedL1;
    uint256 public ghostDonated;
    mapping(uint256 => uint256) public ghostSent;
    mapping(uint256 => uint256) public ghostMinted;
    mapping(uint256 => uint256) public ghostFees;
    mapping(uint256 => bool) public ghostSeqMinted;
    mapping(uint256 => uint64) internal lastCovered;
    mapping(uint256 => uint128) internal lastBurned;

    // Violations (each must stay 0), named by the invariant they would break.
    uint256 public vIR5; // a double or misrouted mint succeeded
    uint256 public vIR6; // coveredUpTo / latestBurnedOut went down, or an honest delivery reverted
    uint256 public vIR8; // a payee other than the rule's was paid
    uint256 public vIR9; // a push or an expected mint failed
    uint256 public vIR11; // a send passed while paused
    uint256 public vIR12; // a send passed after the snapshot
    uint256 public vSend; // a valid send failed while open

    uint256 public calls;
    uint256 public mints;
    uint256 public deliveries;

    constructor() {
        vm.warp(1_800_000_000);
        _deployAll(0);
        actors = [makeAddr("actor0"), makeAddr("actor1"), makeAddr("actor2")];
        dests = [DA, DB];
        for (uint256 k; k < 3; ++k) {
            _fundGhost(actors[k], 50e8);
        }
    }

    function _fundGhost(address who, uint256 amount) internal {
        _fund(who, amount);
        ghostMintedL1 += amount;
    }

    function actor(uint256 k) external view returns (address) {
        return actors[k];
    }

    function l1Reg() external view returns (ZZecRegistryL1) {
        return l1;
    }

    function l2Reg(uint256 d) external view returns (ZZecRegistryL2) {
        return _l2(d);
    }

    function tokenL2(uint256 d) external view returns (IZZecL2) {
        return IZZecL2(address(_tok(d)));
    }

    function zZEC() external view returns (address) {
        return address(zzec);
    }

    function leafCount(uint256 d) external view returns (uint256) {
        return sentLeaves[d].length;
    }

    // ---------------------------------------------------------------- actions

    function mintL1(uint256 a, uint256 amount) external {
        calls++;
        _fundGhost(actors[a % 3], bound(amount, 1, 20e8));
    }

    function donate(uint256 a, uint256 amount) external {
        calls++;
        address who = actors[a % 3];
        amount = bound(amount, 0, zzec.balanceOf(who) / 100);
        vm.prank(who);
        zzec.transfer(address(l1), amount);
        ghostDonated += amount;
    }

    function _blocked() internal view returns (bool paused, bool snap) {
        paused = sw.pausedMask() & CHAIN != 0;
        snap = zzec.epoch() != 0;
    }

    function send(uint256 a, uint256 d, uint256 r, uint256 amount, uint256 fee) external {
        calls++;
        address who = actors[a % 3];
        uint256 dest = dests[d % 2];
        address to = actors[r % 3];
        uint256 bal = zzec.balanceOf(who);
        if (bal < MIN_TRANSFER) return;
        uint64 amt = uint64(bound(amount, MIN_TRANSFER, bal > 5e8 ? 5e8 : bal));
        uint64 f = uint64(bound(fee, FEE, FEE + 50_000));
        (bool paused, bool snap) = _blocked();
        uint64 idx = l1.leafCountOf(dest);
        vm.prank(who);
        try l1.send(dest, to, amt, f) returns (uint64 s, bytes32) {
            if (paused) vIR11++;
            if (snap) vIR12++;
            _record(s, idx, dest, to, amt, f);
        } catch {
            if (!paused && !snap) vSend++;
        }
    }

    function sendMany(uint256 a, uint256 d, uint256 n, uint256 seed) external {
        calls++;
        address who = actors[a % 3];
        uint256 dest = dests[d % 2];
        n = bound(n, 1, 6);
        if (zzec.balanceOf(who) < n * 2e7) return;
        ZZecRegistryL1.Item[] memory items = new ZZecRegistryL1.Item[](n);
        for (uint256 k; k < n; ++k) {
            uint256 x = uint256(keccak256(abi.encode(seed, k)));
            items[k] = ZZecRegistryL1.Item(actors[x % 3], uint64(MIN_TRANSFER + (x >> 8) % 1e7), uint64(FEE + (x >> 40) % 1e4));
        }
        (bool paused, bool snap) = _blocked();
        uint64 idx = l1.leafCountOf(dest);
        vm.prank(who);
        try l1.sendMany(dest, items) returns (uint64 first) {
            if (paused) vIR11++;
            if (snap) vIR12++;
            for (uint256 k; k < n; ++k) {
                _record(first + uint64(k), idx + uint64(k), dest, items[k].recipient, items[k].amount, items[k].relayFee);
            }
        } catch {
            if (!paused && !snap) vSend++;
        }
    }

    function _record(uint64 s, uint64 idx, uint256 dest, address to, uint64 amt, uint64 f) internal {
        R3Lib.Leaf memory lf = _leafOf(s, idx, dest, to, amt, f);
        sentLeaves[dest].push(lf);
        sentHashes[dest].push(R3Lib.leafHash(lf));
        ghostSent[dest] += amt;
    }

    function push(uint256 d, uint256 a) external {
        calls++;
        uint256 dest = dests[d % 2];
        address who = actors[a % 3];
        vm.recordLogs();
        vm.prank(who);
        try l1.push(dest, who, MIN_L2_GAS, 0, 0) {
            Vm.Log[] memory logs = vm.getRecordedLogs();
            for (uint256 i; i < logs.length; ++i) {
                if (logs[i].emitter == address(messenger)) {
                    (, bytes memory data) = abi.decode(logs[i].data, (address, bytes));
                    queue.push(Msg(dest, data));
                }
            }
        } catch {
            vIR9++;
        }
    }

    /// Deliver any queued message (so out of order); it stays queued, so it may be delivered again.
    function deliver(uint256 q) external {
        calls++;
        if (queue.length == 0) return;
        Msg memory m = queue[q % queue.length];
        ZZecRegistryL2 r = _l2(m.dest);
        vm.chainId(m.dest);
        vm.prank(R3Lib.aliasOf(address(l1)));
        (bool ok,) = address(r).call(m.data);
        vm.chainId(L1);
        if (!ok) vIR6++;
        deliveries++;
        if (r.coveredUpTo() < lastCovered[m.dest] || r.latestBurnedOut() < lastBurned[m.dest]) vIR6++;
        lastCovered[m.dest] = r.coveredUpTo();
        lastBurned[m.dest] = r.latestBurnedOut();
    }

    /// Drop a queued message (a lost deposit or an unredeemed retryable).
    function drop(uint256 q) external {
        calls++;
        if (queue.length == 0) return;
        uint256 i = q % queue.length;
        queue[i] = queue[queue.length - 1];
        queue.pop();
    }

    function mint(uint256 d, uint256 i, uint256 c) external {
        calls++;
        uint256 dest = dests[d % 2];
        uint256 n = sentLeaves[dest].length;
        if (n == 0) return;
        ZZecRegistryL2 r = _l2(dest);
        // The first covered, unminted leaf from a random start (so most calls mint).
        R3Lib.Leaf memory lf;
        uint32 id;
        // Nothing covered and unminted yet: an honest relayer pushes and the rollup delivers now.
        if (r.coveredUpTo() < n && c % 2 == 0) {
            _pushDeliver(dest, actors[c % 3]);
            lastCovered[dest] = r.coveredUpTo();
            lastBurned[dest] = r.latestBurnedOut();
        }
        for (uint256 k; k < n; ++k) {
            lf = sentLeaves[dest][(i % n + k) % n];
            if (lf.leafIndex < r.coveredUpTo() && !r.consumed(lf.seq)) {
                id = _coveringPush(dest, lf.leafIndex);
                break;
            }
        }
        if (id == 0) return;
        address caller = c % 4 == 3 ? lf.recipient : actors[c % 3];
        bytes32[24] memory p = _pathFor(dest, id, lf.leafIndex);
        ZZecRegistryL2.Push memory ps = r.getPush(id);
        address payee = (block.timestamp < uint256(ps.arrivedAt) + EXCL || caller == ps.beneficiary) ? ps.beneficiary : caller;
        IZZecL2 t = IZZecL2(address(_tok(dest)));
        uint256 recBefore = _bal(t, lf.recipient);
        uint256 payBefore = _bal(t, payee);
        uint256 supBefore = _sup(t);
        vm.chainId(dest);
        vm.prank(caller);
        try r.mint(id, lf, p) {
            vm.chainId(L1);
            if (ghostSeqMinted[lf.seq]) vIR5++;
            ghostSeqMinted[lf.seq] = true;
            ghostMinted[dest] += lf.amount;
            ghostFees[dest] += lf.relayFee;
            mints++;
            // I-R8: the recipient gets amount − fee, the payee the fee, nobody else anything.
            if (_sup(t) - supBefore != lf.amount) vIR8++;
            if (payee == lf.recipient) {
                if (_bal(t, lf.recipient) - recBefore != lf.amount) vIR8++;
            } else {
                if (_bal(t, lf.recipient) - recBefore != lf.amount - lf.relayFee) vIR8++;
                if (_bal(t, payee) - payBefore != lf.relayFee) vIR8++;
            }
        } catch {
            vm.chainId(L1);
            vIR9++;
        }
    }

    /// A minted leaf again (a copier), and any leaf on the other destination: both must fail.
    function mintCopiedOrMisrouted(uint256 d, uint256 i, uint256 a) external {
        calls++;
        uint256 dest = dests[d % 2];
        uint256 other = dest == DA ? DB : DA;
        uint256 n = sentLeaves[dest].length;
        if (n == 0) return;
        R3Lib.Leaf memory lf = sentLeaves[dest][i % n];
        address caller = actors[a % 3];
        uint32 id = _coveringPush(dest, lf.leafIndex);
        if (id != 0 && _l2(dest).consumed(lf.seq)) {
            bytes32[24] memory p = _pathFor(dest, id, lf.leafIndex);
            vm.chainId(dest);
            vm.prank(caller);
            try _l2(dest).mint(id, lf, p) {
                vIR5++;
            } catch {}
            vm.chainId(L1);
        }
        uint32 oid = _l2(other).pushCount();
        if (oid != 0) {
            bytes32[24] memory p2;
            if (id != 0) p2 = _pathFor(dest, id, lf.leafIndex);
            vm.chainId(other);
            vm.prank(caller);
            try _l2(other).mint(oid, lf, p2) {
                vIR5++;
            } catch {}
            vm.chainId(L1);
        }
    }

    function warp(uint256 dt) external {
        calls++;
        vm.warp(block.timestamp + bound(dt, 1, 3 * EXCL));
    }

    function toggleSwitch(uint256 mask) external {
        calls++;
        sw.setPaused(uint8(mask % 8));
    }

    /// The generation's snapshot, rarely (1 in 16 calls of this action).
    function snapshot(uint256 x) external {
        calls++;
        if (x % 16 != 0 || zzec.epoch() != 0) return;
        zzec.snapshot();
    }

    function _bal(IZZecL2 t, address a) internal view returns (uint256) {
        return ZZecTokenView(address(t)).balanceOf(a);
    }

    function _sup(IZZecL2 t) internal view returns (uint256) {
        return ZZecTokenView(address(t)).totalSupply();
    }

    function circL1() external view returns (uint256 s) {
        for (uint256 k; k < 3; ++k) {
            s += zzec.balanceOf(actors[k]);
        }
    }
}

interface ZZecTokenView {
    function balanceOf(address) external view returns (uint256);
    function totalSupply() external view returns (uint256);
}

/// Gate L-36 (spec R-04): the cross-chain invariant suite, one invariant function per I-R id.
contract R3InvariantsTest is Test {
    R3Handler internal h;
    uint256 internal constant DA = R3Lib.LOCAL_L2_A;
    uint256 internal constant DB = R3Lib.LOCAL_L2_B;

    function setUp() public {
        h = new R3Handler();
        targetContract(address(h));
        // Weighted: sends, pushes, deliveries and mints often enough that most runs mint.
        bytes4[] memory sel = new bytes4[](18);
        sel[0] = R3Handler.mintL1.selector;
        sel[1] = R3Handler.send.selector;
        sel[2] = R3Handler.send.selector;
        sel[3] = R3Handler.sendMany.selector;
        sel[4] = R3Handler.push.selector;
        sel[5] = R3Handler.push.selector;
        sel[6] = R3Handler.deliver.selector;
        sel[7] = R3Handler.deliver.selector;
        sel[8] = R3Handler.deliver.selector;
        sel[9] = R3Handler.drop.selector;
        sel[10] = R3Handler.mint.selector;
        sel[11] = R3Handler.mint.selector;
        sel[12] = R3Handler.mint.selector;
        sel[13] = R3Handler.mintCopiedOrMisrouted.selector;
        sel[14] = R3Handler.warp.selector;
        sel[15] = R3Handler.toggleSwitch.selector;
        sel[16] = R3Handler.snapshot.selector;
        sel[17] = R3Handler.donate.selector;
        targetSelector(FuzzSelector(address(h), sel));
    }

    function _l1() internal view returns (ZZecRegistryL1) {
        return h.l1Reg();
    }

    /// I-R1: per route, mintedIn ≤ latestBurnedOut ≤ L1.burnedOut.
    function invariant_IR1_mintedIn_le_latestBurnedOut_le_burnedOut() public view {
        uint256[2] memory ds = [DA, DB];
        for (uint256 k; k < 2; ++k) {
            ZZecRegistryL2 r = h.l2Reg(ds[k]);
            assertLe(r.mintedIn(R3Lib.LOCAL_L1), r.latestBurnedOut());
            assertLe(r.latestBurnedOut(), _l1().burnedOut(ds[k]));
        }
    }

    /// I-R2: total L1 supply = L1 circulation + donations held by the registry + Σ L2 supplies +
    /// Σ in flight, against the ghost total minted; in flight ≥ 0 (I-R1).
    function invariant_IR2_ghost_supply_equation() public view {
        uint256 total = ZZecTokenView(h.zZEC()).totalSupply();
        assertEq(total, h.ghostMintedL1());
        uint256 l2s;
        uint256 inflight;
        uint256[2] memory ds = [DA, DB];
        for (uint256 k; k < 2; ++k) {
            uint256 minted = h.l2Reg(ds[k]).mintedIn(R3Lib.LOCAL_L1);
            uint256 bo = _l1().burnedOut(ds[k]);
            assertGe(bo, minted);
            inflight += bo - minted;
            l2s += ZZecTokenView(address(h.tokenL2(ds[k]))).totalSupply();
            assertEq(bo, h.ghostSent(ds[k]), "burnedOut = ghost sent");
        }
        assertEq(total, h.circL1() + h.ghostDonated() + l2s + inflight);
    }

    /// I-R3: each ZZecL2's supply is its registry's mintedIn, exactly, fees included.
    function invariant_IR3_L2_supply_equals_mintedIn() public view {
        uint256[2] memory ds = [DA, DB];
        for (uint256 k; k < 2; ++k) {
            uint256 sup = ZZecTokenView(address(h.tokenL2(ds[k]))).totalSupply();
            assertEq(sup, h.l2Reg(ds[k]).mintedIn(R3Lib.LOCAL_L1));
            assertEq(sup, h.ghostMinted(ds[k]));
        }
    }

    /// I-R4: the registry holds at least Σ burnedOut (exactly that plus donations), and no ETH.
    function invariant_IR4_registry_balance_covers_burnedOut() public view {
        uint256 bal = ZZecTokenView(h.zZEC()).balanceOf(address(_l1()));
        assertGe(bal, _l1().locked());
        assertEq(bal, _l1().locked() + h.ghostDonated());
        assertEq(address(_l1()).balance, 0);
    }

    /// I-R5: no transfer id minted twice or on the wrong destination.
    function invariant_IR5_one_mint_per_transfer_id() public view {
        assertEq(h.vIR5(), 0);
        assertEq(_l1().seq(), h.leafCount(DA) + h.leafCount(DB));
    }

    /// I-R6: ranges [from, to) contiguous and disjoint, covering [0, coveredUpTo); monotone counters.
    function invariant_IR6_ranges_contiguous_and_monotone() public view {
        assertEq(h.vIR6(), 0);
        uint256[2] memory ds = [DA, DB];
        for (uint256 k; k < 2; ++k) {
            ZZecRegistryL2 r = h.l2Reg(ds[k]);
            uint32 n = r.pushCount();
            uint64 prev;
            for (uint32 id = 1; id <= n; ++id) {
                ZZecRegistryL2.Push memory p = r.getPush(id);
                assertEq(p.from, prev);
                assertGe(p.to, p.from);
                if (id > 1) assertGt(p.to, p.from);
                prev = p.to;
            }
            assertEq(prev, r.coveredUpTo());
            assertLe(r.coveredUpTo(), _l1().leafCountOf(ds[k]));
        }
    }

    /// I-R8: every mint paid the recipient and the rule's payee, nobody else.
    function invariant_IR8_payees() public view {
        assertEq(h.vIR8(), 0);
    }

    /// I-R9: pushes always go through; a covered, unminted leaf always mints.
    function invariant_IR9_liveness() public view {
        assertEq(h.vIR9(), 0);
        assertEq(h.vSend(), 0);
    }

    /// I-R11: the switch stops sends only.
    function invariant_IR11_switch_stops_sends_only() public view {
        assertEq(h.vIR11(), 0);
    }

    /// I-R12: no send after the snapshot.
    function invariant_IR12_no_send_after_snapshot() public view {
        assertEq(h.vIR12(), 0);
    }

    function afterInvariant() public {
        emit log_named_uint("handler calls", h.calls());
        emit log_named_uint("deliveries", h.deliveries());
        emit log_named_uint("mints", h.mints());
        emit log_named_uint("leaves A", h.leafCount(DA));
        emit log_named_uint("leaves B", h.leafCount(DB));
    }
}

// ---------------------------------------------------------------- I-R10: a broken L2 verifier

/// The same three chains, but route A's L2 registry accepts any Merkle path. A forger mints made-up
/// leaves on A; the honest flow goes on. The damage stays within what is in flight on A.
contract R3BrokenHandler is R3Base {
    address internal user = makeAddr("user");
    address internal forger = makeAddr("forger");
    uint256 public forged;

    constructor() {
        vm.warp(1_800_000_000);
        _deployAll(0);
        _fund(user, 1_000e8);
    }

    function _newL2(uint256 dest, address l1Addr, address token) internal override returns (ZZecRegistryL2) {
        if (dest == DA) return new BrokenVerifierRegistryL2(L1, l1Addr, IZZecL2(token), EXCL);
        return super._newL2(dest, l1Addr, token);
    }

    function l1Reg() external view returns (ZZecRegistryL1) {
        return l1;
    }

    function l2Reg(uint256 d) external view returns (ZZecRegistryL2) {
        return _l2(d);
    }

    function tokenL2(uint256 d) external view returns (address) {
        return address(_tok(d));
    }

    function send(uint256 d, uint256 amount) external {
        uint256 dest = d % 2 == 0 ? DA : DB;
        _send(user, dest, user, uint64(bound(amount, MIN_TRANSFER, 3e8)), FEE);
    }

    function pushDeliver(uint256 d) external {
        uint256 dest = d % 2 == 0 ? DA : DB;
        _deliver(dest, _push(user, dest, user));
    }

    /// A made-up leaf on A: right source and destination, an index in the push's range, any seq,
    /// recipient and amount, a junk path.
    function forge(uint32 pushSeed, uint64 seq, uint64 amount, uint64 fee) external {
        ZZecRegistryL2 r = l2a;
        uint32 n = r.pushCount();
        if (n == 0) return;
        uint32 id = uint32(bound(pushSeed, 1, n));
        ZZecRegistryL2.Push memory p = r.getPush(id);
        if (p.to == p.from) return;
        amount = uint64(bound(amount, 1, 1_000e8));
        fee = uint64(bound(fee, 0, amount));
        R3Lib.Leaf memory lf = R3Lib.Leaf(seq, p.from, L1, address(l1), DA, address(r), forger, amount, fee);
        bytes32[24] memory junk;
        vm.chainId(DA);
        vm.prank(forger);
        try r.mint(id, lf, junk) {
            forged += amount;
        } catch {}
        vm.chainId(L1);
    }

    function honestMint(uint256 i) external {
        uint256 n = sentLeaves[DB].length;
        if (n == 0) return;
        R3Lib.Leaf memory lf = sentLeaves[DB][i % n];
        uint32 id = _coveringPush(DB, lf.leafIndex);
        if (id == 0 || l2b.consumed(lf.seq)) return;
        _mint(user, DB, id, lf);
    }
}

/// Gate L-36 (spec R-04), the broken-verifier handler: I-R10's bound.
contract R3BrokenVerifierInvariantsTest is Test {
    R3BrokenHandler internal h;
    uint256 internal constant DA = R3Lib.LOCAL_L2_A;
    uint256 internal constant DB = R3Lib.LOCAL_L2_B;

    function setUp() public {
        h = new R3BrokenHandler();
        targetContract(address(h));
        bytes4[] memory sel = new bytes4[](4);
        sel[0] = R3BrokenHandler.send.selector;
        sel[1] = R3BrokenHandler.pushDeliver.selector;
        sel[2] = R3BrokenHandler.forge.selector;
        sel[3] = R3BrokenHandler.honestMint.selector;
        targetSelector(FuzzSelector(address(h), sel));
    }

    /// I-R10: with a broken Merkle check on A, A's supply never exceeds what L1 locked for A (the
    /// damage is at most the zZEC in flight); route B and L1 are untouched.
    function invariant_IR10_broken_verifier_bounded_by_in_flight() public view {
        ZZecRegistryL1 l1 = h.l1Reg();
        uint256 supA = ZZecTokenView(h.tokenL2(DA)).totalSupply();
        assertLe(supA, l1.burnedOut(DA));
        assertLe(h.l2Reg(DA).mintedIn(R3Lib.LOCAL_L1), h.l2Reg(DA).latestBurnedOut());
        uint256 supB = ZZecTokenView(h.tokenL2(DB)).totalSupply();
        assertEq(supB, h.l2Reg(DB).mintedIn(R3Lib.LOCAL_L1));
        assertLe(supB, l1.burnedOut(DB));
    }
}
