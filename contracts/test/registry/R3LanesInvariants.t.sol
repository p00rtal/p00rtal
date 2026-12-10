// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {ZZEC} from "../../src/ZZEC.sol";
import {R3Lib} from "../../src/registry/R3Lib.sol";
import {ZZecL2} from "../../src/registry/ZZecL2.sol";
import {ZZecRegistryL1} from "../../src/registry/ZZecRegistryL1.sol";
import {ZZecRegistryL2} from "../../src/registry/ZZecRegistryL2.sol";
import {IZZecL2} from "../../src/registry/interfaces/IR3.sol";
import {R3Paths} from "./R3Base.sol";
import {MockEntrySwitch} from "./R3Mocks.sol";
import {Lanes, QueueOpPortal, QueueArbInbox, ZZecRegistryL1Queued} from "./LaneMocks.sol";

/// The registry on the public testnet's route shape (Sepolia → Base Sepolia by an OP deposit,
/// → Arbitrum Sepolia by a retryable), with queue mocks that alias their L1 sender as the rollups
/// do, plus a second, unpinned L1 registry (a "rogue" peer) and direct forgeries. Messages are
/// delivered, delayed, reordered, lost (a deposit that reverts, a ticket whose auto-redeem fails and
/// later lapses) and redeemed by hand.
contract R3LanesHandler is Lanes {
    uint256 internal constant L1 = R3Lib.SEPOLIA;
    uint256 internal constant B = R3Lib.BASE_SEPOLIA;
    uint256 internal constant A = R3Lib.ARBITRUM_SEPOLIA;
    uint64 internal constant MIN = 1_000_000;
    uint64 internal constant FEE = 6_000;
    uint64 internal constant GAS = 300_000;
    uint256 internal constant SUB = 1e12;
    uint256 internal constant GWEI = 1e8;

    ZZEC public zzec;
    MockEntrySwitch internal sw;
    QueueOpPortal public portal;
    QueueArbInbox public inbox;
    ZZecRegistryL1 public l1;
    ZZecRegistryL1 public rogue;
    ZZecRegistryL2 public rb;
    ZZecRegistryL2 public ra;
    ZZecL2 public tb;
    ZZecL2 public ta;
    address[4] internal actors;

    mapping(uint256 => R3Lib.Leaf[]) internal leaves;
    mapping(uint256 => bytes32[]) internal hashes;
    mapping(uint64 => uint256) public mintCount; // by seq
    mapping(uint256 => mapping(bytes32 => bool)) public pushedRoot; // roots the pinned registry sent
    uint256 public seqs;

    uint256 public vDouble; // a transfer id minted twice
    uint256 public vMisroute; // a record naming another chain or registry minted
    uint256 public vPeer; // a root from an unpinned L1 registry accepted
    uint256 public vAlias; // a root from an unaliased sender accepted
    uint256 public calls;
    uint256 public nMints;
    uint256 public nMisrouteTries;
    uint256 public nRogue;
    uint256 public nForged;

    constructor() {
        vm.chainId(L1);
        sw = new MockEntrySwitch();
        zzec = new ZZEC(address(this));
        portal = new QueueOpPortal();
        inbox = new QueueArbInbox();
        uint64 n = vm.getNonce(address(this));
        address l1Addr = vm.computeCreateAddress(address(this), n + 4);
        vm.chainId(B);
        tb = new ZZecL2(vm.computeCreateAddress(address(this), n + 1));
        rb = new ZZecRegistryL2(L1, l1Addr, IZZecL2(address(tb)), 3600);
        vm.chainId(A);
        ta = new ZZecL2(vm.computeCreateAddress(address(this), n + 3));
        ra = new ZZecRegistryL2(L1, l1Addr, IZZecL2(address(ta)), 3600);
        vm.chainId(L1);
        l1 = new ZZecRegistryL1Queued(_cfg());
        require(address(l1) == l1Addr, "predicted");
        rogue = new ZZecRegistryL1Queued(_cfg()); // same routes, not the L2s' pinned peer
        for (uint256 k; k < 4; ++k) {
            actors[k] = address(uint160(0xA11CE + k));
            vm.deal(actors[k], 1e6 ether);
            zzec.mint(actors[k], 1_000e8);
            vm.startPrank(actors[k]);
            zzec.approve(address(l1), type(uint256).max);
            zzec.approve(address(rogue), type(uint256).max);
            vm.stopPrank();
        }
    }

    function _cfg() internal view returns (ZZecRegistryL1.Config memory) {
        return ZZecRegistryL1.Config(
            zzec,
            address(sw),
            ZZecRegistryL1.Route(B, address(rb), address(tb), ZZecRegistryL1.Kind.OP_PORTAL, address(portal), FEE, GAS),
            ZZecRegistryL1.Route(A, address(ra), address(ta), ZZecRegistryL1.Kind.ARB_INBOX, address(inbox), FEE, GAS),
            MIN,
            uint64(block.timestamp)
        );
    }

    function _d(uint256 x) internal pure returns (uint256) {
        return x % 2 == 0 ? B : A;
    }

    function _l2(uint256 d) public view returns (ZZecRegistryL2) {
        return d == B ? rb : ra;
    }

    function tok(uint256 d) public view returns (ZZecL2) {
        return d == B ? tb : ta;
    }

    // ---------------------------------------------------------------- actions

    function send(uint256 a, uint256 d, uint256 r, uint64 amount, uint64 fee) external {
        calls++;
        d = _d(d);
        address from = actors[a % 4];
        amount = uint64(bound(amount, MIN, 20e8));
        fee = uint64(bound(fee, FEE, 50_000));
        address to = address(uint160(0xBEEF + (r % 5)));
        uint64 idx = l1.leafCountOf(d);
        vm.prank(from);
        (uint64 s,) = l1.send(d, to, amount, fee);
        R3Lib.Leaf memory lf = R3Lib.Leaf(s, idx, L1, address(l1), d, address(_l2(d)), to, amount, fee);
        leaves[d].push(lf);
        hashes[d].push(R3Lib.leafHash(lf));
        seqs++;
    }

    function push(uint256 d, uint256 a) external {
        calls++;
        d = _d(d);
        address who = actors[a % 4];
        pushedRoot[d][l1.rootOf(d)] = true;
        vm.prank(who);
        if (d == B) l1.push(B, who, GAS, 0, 0);
        else l1.push{value: SUB + GAS * GWEI}(A, who, GAS, SUB, GWEI);
    }

    /// Run queued message `q` (any order: delays and reorders); a deposit runs once.
    function run(uint256 d, uint256 q) external {
        calls++;
        d = _d(d);
        if (d == B) {
            uint256 n = portal.length();
            if (n == 0) return;
            q %= n;
            if (portal.message(q).done) return;
            _runDeposit(portal, q, B);
        } else {
            uint256 n = inbox.length();
            if (n == 0) return;
            _autoRedeem(inbox, q % n, A);
        }
    }

    /// A deposit lost to a revert, or an auto-redeem that runs out of gas (the ticket stays).
    function runStarved(uint256 d, uint256 q) external {
        calls++;
        d = _d(d);
        if (d == B) {
            uint256 n = portal.length();
            if (n == 0) return;
            q %= n;
            QueueOpPortal.Message memory m = portal.message(q);
            if (m.done) return;
            portal.markDone(q);
            vm.chainId(B);
            vm.prank(m.from);
            (bool ok,) = m.to.call{gas: 25_000}(m.data);
            ok;
            vm.chainId(L1);
        } else {
            uint256 n = inbox.length();
            if (n == 0) return;
            _redeem(inbox, q % n, A, 25_000);
        }
    }

    function mint(uint256 d, uint256 i, uint256 c) external {
        calls++;
        d = _d(d);
        uint256 n = leaves[d].length;
        if (n == 0) return;
        R3Lib.Leaf memory lf = leaves[d][i % n];
        uint32 pid = _covering(d, lf.leafIndex);
        if (pid == 0) return;
        bool was = _l2(d).consumed(lf.seq);
        bytes32[24] memory p = R3Paths.path(hashes[d], _l2(d).getPush(pid).to, lf.leafIndex);
        vm.chainId(d);
        vm.prank(actors[c % 4]);
        try _l2(d).mint(pid, lf, p) {
            mintCount[lf.seq]++;
            nMints++;
            if (was) vDouble++;
        } catch {}
        vm.chainId(L1);
    }

    /// The liveness path: push, run that message at once, mint every covered leaf not yet minted.
    function pushRunMint(uint256 d, uint256 a) external {
        d = _d(d);
        this.push(d, a);
        if (d == B) _runDeposit(portal, portal.length() - 1, B);
        else _autoRedeem(inbox, inbox.length() - 1, A);
        uint32 pid = _l2(d).pushCount();
        if (pid == 0) return;
        ZZecRegistryL2.Push memory p = _l2(d).getPush(pid);
        for (uint64 i = p.from; i < p.to; ++i) {
            R3Lib.Leaf memory lf = leaves[d][i];
            bytes32[24] memory path = R3Paths.path(hashes[d], p.to, i);
            vm.chainId(d);
            vm.prank(actors[a % 4]);
            try _l2(d).mint(pid, lf, path) {
                mintCount[lf.seq]++;
                nMints++;
            } catch {}
            vm.chainId(L1);
        }
    }

    /// A leaf of one destination opened on the other one, under each of its roots.
    function mintMisrouted(uint256 d, uint256 i) external {
        calls++;
        d = _d(d);
        uint256 other = d == B ? A : B;
        uint256 n = leaves[d].length;
        uint32 pc = _l2(other).pushCount();
        if (n == 0 || pc == 0) return;
        R3Lib.Leaf memory lf = leaves[d][i % n];
        bytes32[24] memory p = R3Paths.path(hashes[d], leaves[d].length, lf.leafIndex);
        nMisrouteTries += pc;
        vm.chainId(other);
        for (uint32 pid = 1; pid <= pc; ++pid) {
            try _l2(other).mint(pid, lf, p) {
                vMisroute++;
            } catch {}
        }
        vm.chainId(L1);
    }

    /// The unpinned registry sends and pushes through the same rollup paths; its message is aliased
    /// to its own address and must be refused.
    function roguePush(uint256 d, uint256 a) external {
        calls++;
        d = _d(d);
        address who = actors[a % 4];
        nRogue++;
        vm.startPrank(who);
        rogue.send(d, who, 5e8, FEE);
        uint32 before = _l2(d).pushCount();
        if (d == B) {
            rogue.push(B, who, GAS, 0, 0);
            vm.stopPrank();
            _runDeposit(portal, portal.length() - 1, B);
        } else {
            rogue.push{value: SUB + GAS * GWEI}(A, who, GAS, SUB, GWEI);
            vm.stopPrank();
            _autoRedeem(inbox, inbox.length() - 1, A);
        }
        if (_l2(d).pushCount() != before) vPeer++;
    }

    /// `receiveRoot` called directly by someone other than the alias (the L1 registry's own address
    /// unaliased, an address one off the alias, a random caller).
    function forgeRoot(uint256 d, uint256 who, bytes32 root, uint64 count) external {
        calls++;
        d = _d(d);
        address[3] memory c = [address(l1), address(uint160(R3Lib.aliasOf(address(l1))) + 1), address(uint160(who))];
        address caller = c[who % 3];
        if (caller == R3Lib.aliasOf(address(l1))) return;
        nForged++;
        vm.chainId(d);
        vm.prank(caller);
        try _l2(d).receiveRoot(root, count, type(uint128).max, 0, 0, caller) {
            vAlias++;
        } catch {}
        vm.chainId(L1);
    }

    function warp(uint256 dt) external {
        calls++;
        vm.warp(block.timestamp + bound(dt, 1, 3 days));
    }

    function _covering(uint256 d, uint64 index) internal view returns (uint32) {
        ZZecRegistryL2 r = _l2(d);
        uint32 n = r.pushCount();
        for (uint32 id = 1; id <= n; ++id) {
            ZZecRegistryL2.Push memory p = r.getPush(id);
            if (index >= p.from && index < p.to) return id;
        }
        return 0;
    }

    // ---------------------------------------------------------------- views for the invariants

    function circL1() external view returns (uint256 s) {
        for (uint256 k; k < 4; ++k) {
            s += zzec.balanceOf(actors[k]);
        }
        s += zzec.balanceOf(address(rogue));
    }

    function leafCount(uint256 d) external view returns (uint256) {
        return leaves[d].length;
    }

    function leafSeq(uint256 d, uint256 i) external view returns (uint64) {
        return leaves[d][i].seq;
    }
}

/// Invariants of the registry on the rollups' route shape (OP deposit, Arbitrum retryable, with
/// aliasing): supply across chains, one mint per transfer id, misrouted records refused, only the
/// pinned peer, only its alias. 256 runs × 64 calls (profile r3).
contract R3LanesInvariantsTest is StdInvariant, Test {
    R3LanesHandler internal h;
    uint256 internal constant L1 = R3Lib.SEPOLIA;
    uint256 internal constant B = R3Lib.BASE_SEPOLIA;
    uint256 internal constant A = R3Lib.ARBITRUM_SEPOLIA;

    function setUp() public {
        h = new R3LanesHandler();
        targetContract(address(h));
        bytes4[] memory sel = new bytes4[](9);
        sel[0] = R3LanesHandler.send.selector;
        sel[1] = R3LanesHandler.push.selector;
        sel[2] = R3LanesHandler.run.selector;
        sel[3] = R3LanesHandler.runStarved.selector;
        sel[4] = R3LanesHandler.mint.selector;
        sel[5] = R3LanesHandler.mintMisrouted.selector;
        sel[6] = R3LanesHandler.roguePush.selector;
        sel[7] = R3LanesHandler.forgeRoot.selector;
        sel[8] = R3LanesHandler.pushRunMint.selector;
        targetSelector(FuzzSelector(address(h), sel));
    }

    function _inflight(uint256 d) internal view returns (uint256) {
        return uint256(h.l1().burnedOut(d)) - h._l2(d).mintedIn(L1);
    }

    /// Σ circulating on the three chains = mintedFromZec − in flight (nothing is burned back to ZEC
    /// in v0.1, ZZEC has no burn), and each L2's supply is exactly what it minted.
    function invariant_supply_across_chains() public view {
        uint256 circ = h.circL1() + h.tok(B).totalSupply() + h.tok(A).totalSupply();
        assertEq(circ, h.l1().mintedFromZec() - _inflight(B) - _inflight(A));
        assertEq(h.zzec().totalSupply(), h.l1().mintedFromZec());
        assertEq(h.tok(B).totalSupply(), h.rb().mintedIn(L1));
        assertEq(h.tok(A).totalSupply(), h.ra().mintedIn(L1));
    }

    /// Per route mintedIn ≤ latestBurnedOut ≤ burnedOut (I-R1).
    function invariant_IR1_per_route() public view {
        assertLe(h.rb().mintedIn(L1), h.rb().latestBurnedOut());
        assertLe(h.rb().latestBurnedOut(), h.l1().burnedOut(B));
        assertLe(h.ra().mintedIn(L1), h.ra().latestBurnedOut());
        assertLe(h.ra().latestBurnedOut(), h.l1().burnedOut(A));
    }

    function invariant_no_transfer_id_consumed_twice() public view {
        assertEq(h.vDouble(), 0);
        for (uint256 k; k < 2; ++k) {
            uint256 d = k == 0 ? B : A;
            uint256 n = h.leafCount(d);
            for (uint256 i; i < n; ++i) {
                uint64 s = h.leafSeq(d, i);
                assertLe(h.mintCount(s), 1);
                assertEq(h.mintCount(s) == 1, h._l2(d).consumed(s));
            }
        }
    }

    function invariant_record_naming_another_chain_refused() public view {
        assertEq(h.vMisroute(), 0);
    }

    /// Every root an L2 holds is one the pinned L1 registry pushed to it; the rogue peer's never is.
    function invariant_only_pinned_peer() public view {
        assertEq(h.vPeer(), 0);
        for (uint256 k; k < 2; ++k) {
            uint256 d = k == 0 ? B : A;
            uint32 n = h._l2(d).pushCount();
            for (uint32 id = 1; id <= n; ++id) {
                assertTrue(h.pushedRoot(d, h._l2(d).getPush(id).root));
            }
        }
    }

    function invariant_aliasing_checked() public view {
        assertEq(h.vAlias(), 0);
    }

    /// One line per run (`out/inv-stats.txt`): what the run exercised.
    function afterInvariant() public {
        vm.writeLine(
            "./out/inv-stats.txt",
            string.concat(
                "R3Lanes calls=", vm.toString(h.calls()), " leaves=",
                vm.toString(h.leafCount(B) + h.leafCount(A)), " roots=",
                vm.toString(uint256(h.rb().pushCount()) + h.ra().pushCount()), " mints=", vm.toString(h.nMints()),
                " misrouteTries=", vm.toString(h.nMisrouteTries()), " rogue=", vm.toString(h.nRogue()),
                " forged=", vm.toString(h.nForged())
            )
        );
    }

    function invariant_registry_balance_covers_locked() public view {
        assertEq(h.zzec().balanceOf(address(h.l1())), h.l1().locked());
        assertEq(address(h.l1()).balance, 0);
    }
}
