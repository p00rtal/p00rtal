// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test, console} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {RelayerRotation} from "../src/RelayerRotation.sol";

/// Refuses ETH (a 7702 EOA whose code reverts): its bond push is owed instead.
contract RotRefuser {
    receive() external payable {
        revert("no");
    }
}

abstract contract RotBase is Test {
    uint256 internal constant STEP = 105;
    uint256 internal constant SPAN = 3 * STEP;
    uint256 internal constant BOND = 0.01 ether;
    uint256 internal constant JOIN_DELAY = 1 hours;
    RelayerRotation internal rot;
    address internal escrow = makeAddr("escrow");
    address[] internal mem;

    function _deploy(uint256 step, uint256 b0) internal returns (RelayerRotation r) {
        r = new RelayerRotation(escrow, step, BOND, JOIN_DELAY, b0, address(0));
    }

    function _who(uint256 i) internal pure returns (address) {
        return address(uint160(0x10000 + i));
    }

    /// Appends `n` members, R × STEP apart (the roster's append rule), then waits until all are active.
    function _joinMany(RelayerRotation r, uint256 n) internal {
        uint256 span = 3 * r.STEP();
        for (uint256 i; i < n; ++i) {
            address m = _who(mem.length);
            vm.deal(m, 1 ether);
            vm.prank(m, m);
            r.join{value: BOND}();
            mem.push(m);
            vm.warp(vm.getBlockTimestamp() + span);
        }
        vm.warp(vm.getBlockTimestamp() + JOIN_DELAY);
    }

    function _exec(RelayerRotation r, bytes32 d, uint256 openAfter, address who, uint256 fee, uint256 maxFee) internal {
        vm.prank(escrow);
        r.checkAndRecord(d, openAfter, who, fee, maxFee);
    }

    function _misses(RelayerRotation r, address m) internal view returns (uint8) {
        return r.slot(r.slotOf(m) - 1).misses;
    }

    /// A digest whose step-0 holder is `m` (searched over a counter).
    function _digestFor(RelayerRotation r, address m, uint256 openAfter, uint256 salt) internal view returns (bytes32 d) {
        for (uint256 i; i < 10_000; ++i) {
            d = keccak256(abi.encode("digest", salt, i));
            if (r.holderOf(d, openAfter, 0) == m) return d;
        }
        revert("no digest");
    }
}

contract RelayerRotationTest is RotBase {
    function setUp() public {
        vm.warp(1_800_000_000);
        rot = _deploy(STEP, 5_000);
        _joinMany(rot, 5);
    }

    /// Every step boundary: before t0 nobody (NotYetOpen); at t0 and up to t0 + STEP − 1 only step
    /// 0's holder; at t0 + STEP step 1's holder (step 0's gains a miss); from openAfter anyone.
    function test_step_boundaries() public {
        uint256 oa = vm.getBlockTimestamp() + 1_000;
        uint256 t0 = oa - SPAN;
        bytes32 d = keccak256("intent-1");
        address[3] memory h = rot.holders(d, oa);
        assertTrue(h[0] != address(0) && h[1] != address(0) && h[2] != address(0));
        assertTrue(h[0] != h[1] && h[1] != h[2] && h[0] != h[2], "three different members");
        address stranger = makeAddr("stranger");
        vm.warp(t0 - 1);
        vm.prank(escrow);
        vm.expectRevert(RelayerRotation.NotYetOpen.selector);
        rot.checkAndRecord(d, oa, h[0], 1, 100);
        vm.warp(t0);
        vm.prank(escrow);
        vm.expectRevert(RelayerRotation.NotHolder.selector);
        rot.checkAndRecord(d, oa, h[1], 50, 100);
        vm.warp(t0 + STEP - 1);
        vm.prank(escrow);
        vm.expectRevert(RelayerRotation.NotHolder.selector);
        rot.checkAndRecord(d, oa, stranger, 50, 100);
        vm.warp(t0 + STEP);
        _exec(rot, d, oa, h[1], 50, 100);
        assertEq(_misses(rot, h[0]), 1, "step 0's holder missed");
        assertEq(_misses(rot, h[2]), 0);
        // From openAfter anyone executes; the three holders other than the executor gain a miss.
        bytes32 d2 = keccak256("intent-2");
        address[3] memory g = rot.holders(d2, oa);
        vm.warp(oa);
        uint8[3] memory before;
        for (uint256 k; k < 3; ++k) {
            before[k] = _misses(rot, g[k]);
        }
        _exec(rot, d2, oa, stranger, 50, 100);
        for (uint256 k; k < 3; ++k) {
            assertEq(_misses(rot, g[k]), before[k] + 1);
        }
    }

    /// The executor's count resets; a member skipped after MISS_SKIP misses is no holder; ping
    /// clears it and it is eligible again JOIN_DELAY later (not for rotations already in flight).
    function test_skip_after_three_misses_and_ping() public {
        address m = mem[0];
        uint256 oa = vm.getBlockTimestamp() + 1_000;
        vm.expectRevert(RelayerRotation.NotSkipped.selector);
        vm.prank(m);
        rot.ping();
        for (uint256 i; i < 3; ++i) {
            bytes32 d = _digestFor(rot, m, oa, i);
            address h1 = rot.holderOf(d, oa, 1);
            vm.warp(oa - SPAN + STEP);
            _exec(rot, d, oa, h1, 50, 100);
        }
        assertEq(_misses(rot, m), 3);
        for (uint256 i; i < 50; ++i) {
            address[3] memory h = rot.holders(keccak256(abi.encode("after", i)), oa);
            assertTrue(h[0] != m && h[1] != m && h[2] != m, "skipped");
        }
        vm.prank(m);
        rot.ping();
        assertEq(_misses(rot, m), 0);
        // Still out of this rotation (t0 before its new activeFrom), back for one after it.
        for (uint256 i; i < 50; ++i) {
            address[3] memory h = rot.holders(keccak256(abi.encode("after", i)), oa);
            assertTrue(h[0] != m && h[1] != m && h[2] != m, "not in flight");
        }
        uint256 later = vm.getBlockTimestamp() + JOIN_DELAY + SPAN;
        _digestFor(rot, m, later, 99); // reverts if m is never a holder
        // A holder that executes resets its own count: give mem[1] a miss, then let it execute.
        address w = mem[1];
        bytes32 d4 = _digestFor(rot, w, later, 11);
        vm.warp(later - SPAN + STEP);
        _exec(rot, d4, later, rot.holderOf(d4, later, 1), 50, 100);
        assertEq(_misses(rot, w), 1);
        uint256 later2 = later + 1_000;
        bytes32 d5 = _digestFor(rot, w, later2, 12);
        vm.warp(later2 - SPAN);
        _exec(rot, d5, later2, w, 50, 100);
        assertEq(_misses(rot, w), 0, "reset");
    }

    /// The L1 ramp: maxFee / 2 at t0, linear to maxFee at openAfter; a fee above it is refused.
    /// Rule (e): a holder is excused when the fee is above the cap at its step's last second.
    function test_ramp_and_rule_e() public {
        uint256 oa = vm.getBlockTimestamp() + 1_000;
        uint256 t0 = oa - SPAN;
        assertEq(rot.capAt(oa, 10_000, t0), 5_000);
        assertEq(rot.capAt(oa, 10_000, t0 + SPAN / 2), 5_000 + 5_000 * (SPAN / 2) / SPAN);
        assertEq(rot.capAt(oa, 10_000, oa), 10_000);
        bytes32 d = keccak256("ramp");
        address[3] memory h = rot.holders(d, oa);
        vm.warp(t0 + STEP); // step 1
        uint256 cap = rot.capAt(oa, 10_000, t0 + STEP);
        vm.prank(escrow);
        vm.expectRevert(RelayerRotation.AboveRamp.selector);
        rot.checkAndRecord(d, oa, h[1], cap + 1, 10_000);
        // The fee is above step 0's last-second cap: step 0's holder is excused.
        uint256 cap0 = rot.capAt(oa, 10_000, t0 + STEP - 1);
        assertGt(cap, cap0);
        _exec(rot, d, oa, h[1], cap0 + 1, 10_000);
        assertEq(_misses(rot, h[0]), 0, "excused");
        // At or below it, not excused.
        bytes32 d2 = keccak256("ramp-2");
        address[3] memory g = rot.holders(d2, oa);
        uint8 m0 = _misses(rot, g[0]);
        _exec(rot, d2, oa, g[1], cap0, 10_000);
        assertEq(_misses(rot, g[0]), m0 + 1);
    }

    /// The rollups (B0 = 10,000): the cap is maxFee throughout, so nobody is ever excused.
    function test_rollup_has_no_ramp() public {
        RelayerRotation r = _deploy(75, 10_000);
        _joinMany(r, 3);
        uint256 oa = vm.getBlockTimestamp() + 1_000;
        assertEq(r.capAt(oa, 777, oa - 225), 777);
        assertEq(r.capAt(oa, 777, oa - 1), 777);
    }

    function test_join_leave_exit_reuse() public {
        address m = mem[2];
        uint256 n = rot.slotCount();
        vm.prank(m);
        rot.leave();
        vm.expectRevert(RelayerRotation.TooEarly.selector);
        vm.prank(m);
        rot.exit();
        vm.warp(vm.getBlockTimestamp() + 7 days);
        uint256 b0 = m.balance;
        vm.prank(m);
        rot.exit();
        assertEq(m.balance - b0, BOND);
        assertEq(rot.slotOf(m), 0);
        assertEq(rot.vacantCount(), 1);
        // A new member reuses the vacant slot: n unchanged, and no RosterBusy however soon.
        address j = makeAddr("joiner");
        vm.deal(j, 1 ether);
        vm.prank(j, j);
        rot.join{value: BOND}();
        assertEq(rot.slotCount(), n);
        assertEq(rot.slotOf(j), 3);
        // An append right after another one is RosterBusy.
        address k = makeAddr("k");
        address l = makeAddr("l");
        vm.deal(k, 1 ether);
        vm.deal(l, 1 ether);
        vm.prank(k, k);
        rot.join{value: BOND}();
        vm.prank(l, l);
        vm.expectRevert(RelayerRotation.RosterBusy.selector);
        rot.join{value: BOND}();
        vm.warp(vm.getBlockTimestamp() + SPAN);
        vm.prank(l, l);
        rot.join{value: BOND}();
        assertEq(address(rot).balance, BOND * rot.members());
    }

    function test_refusals() public {
        RotRefuser c = new RotRefuser();
        vm.deal(address(c), 1 ether);
        vm.prank(address(c), makeAddr("origin"));
        vm.expectRevert(RelayerRotation.NotEoa.selector);
        rot.join{value: BOND}();
        address m = makeAddr("m");
        vm.deal(m, 1 ether);
        vm.prank(m, m);
        vm.expectRevert(RelayerRotation.BadBond.selector);
        rot.join{value: BOND - 1}();
        vm.prank(mem[0], mem[0]);
        vm.expectRevert(RelayerRotation.AlreadyMember.selector);
        rot.join{value: BOND}();
        vm.expectRevert(RelayerRotation.NotEscrow.selector);
        rot.checkAndRecord(bytes32(0), 1, address(0), 0, 0);
        vm.expectRevert(RelayerRotation.BadConfig.selector);
        new RelayerRotation(escrow, STEP, BOND, 3 * STEP - 1, 5_000, address(0));
        vm.expectRevert(RelayerRotation.BadConfig.selector);
        new RelayerRotation(address(0), STEP, BOND, JOIN_DELAY, 5_000, address(0));
    }

    /// (Q6) openAfter = 0 is a no-op: no check, no miss, at any time.
    /// The escrow's added cost, measured from a cold state (as a fresh transaction finds the
    /// rotation): the external call, the holder walk and the misses. Logged for the spec.
    function test_gas_from_cold() public {
        uint256 oa = vm.getBlockTimestamp() + SPAN;
        uint256[4] memory g;
        // Step 0, its holder: no miss.
        bytes32 d = keccak256("gas-0");
        address h0 = rot.holderOf(d, oa, 0);
        g[0] = _coldExec(d, oa, h0, 50);
        // Step 2, its holder: steps 0 and 1 gain a miss.
        bytes32 d2 = keccak256("gas-2");
        address[3] memory h = rot.holders(d2, oa);
        vm.warp(oa - SPAN + 2 * STEP);
        g[1] = _coldExec(d2, oa, h[2], 50);
        // The open race: three misses.
        bytes32 d3 = keccak256("gas-3");
        vm.warp(oa);
        g[2] = _coldExec(d3, oa, makeAddr("racer"), 50);
        // openAfter = 0 (v0.10).
        g[3] = _coldExec(d3, 0, makeAddr("racer"), 50);
        console.log("rotation gas from cold: step0 %d, step2+2 misses %d", g[0], g[1]);
        console.log("rotation gas from cold: open race+3 misses %d, openAfter=0 %d", g[2], g[3]);
        assertLt(g[0], 40_000);
        assertLt(g[3], 5_000);
    }

    function _coldExec(bytes32 d, uint256 oa, address who, uint256 fee) internal returns (uint256 used) {
        vm.cool(address(rot));
        vm.prank(escrow);
        used = gasleft();
        rot.checkAndRecord(d, oa, who, fee, 100);
        used -= gasleft();
    }

    function test_openAfter_zero_is_v010() public {
        uint8[5] memory before;
        for (uint256 i; i < 5; ++i) {
            before[i] = _misses(rot, mem[i]);
        }
        _exec(rot, keccak256("zero"), 0, makeAddr("anyone"), 1e18, 1);
        for (uint256 i; i < 5; ++i) {
            assertEq(_misses(rot, mem[i]), before[i]);
        }
    }

    /// A bond push a member refuses (a 7702 EOA with code) is owed and withdrawn.
    function test_refused_push_is_owed() public {
        address m = mem[4];
        vm.prank(m);
        rot.leave();
        vm.warp(vm.getBlockTimestamp() + 7 days);
        vm.etch(m, address(new RotRefuser()).code);
        vm.prank(m);
        rot.exit();
        assertEq(rot.owed(m), BOND);
        assertEq(address(rot).balance, BOND * rot.members() + rot.totalOwed());
        address payable to = payable(makeAddr("to"));
        vm.prank(m);
        rot.withdraw(to);
        assertEq(to.balance, BOND);
        assertEq(rot.totalOwed(), 0);
    }

    /// (Q2, unit) Holders of an intent in rotation don't move through a leave, an exit, a reuse
    /// and an append.
    function test_holders_stable_through_churn() public {
        uint256 oa = vm.getBlockTimestamp() + SPAN;
        bytes32 d = keccak256("churn");
        address[3] memory h = rot.holders(d, oa);
        address leaver = mem[0] == h[0] || mem[0] == h[1] || mem[0] == h[2] ? mem[0] : mem[1];
        vm.prank(leaver);
        rot.leave();
        address j = makeAddr("j2");
        vm.deal(j, 1 ether);
        vm.prank(j, j);
        rot.join{value: BOND}(); // an append: the roster was last changed long ago
        vm.warp(vm.getBlockTimestamp() + STEP);
        address[3] memory g = rot.holders(d, oa);
        for (uint256 k; k < 3; ++k) {
            assertEq(g[k], h[k]);
        }
    }

    /// Fixed-seed first-step shares within 3.5 points of 1/n (n = 5, 4,000 digests: sd 0.63 points).
    function test_first_step_shares() public view {
        uint256 oa = vm.getBlockTimestamp() + 1_000;
        uint256[5] memory c;
        for (uint256 i; i < 4_000; ++i) {
            address h0 = rot.holderOf(keccak256(abi.encode("share", i)), oa, 0);
            c[rot.slotOf(h0) - 1]++;
        }
        for (uint256 k; k < 5; ++k) {
            assertApproxEqAbs(c[k], 800, 140);
        }
    }

    /// Fuzz: any digest and roster size gives distinct non-zero holders, or open steps only at
    /// the end (a walk that ran out of probes).
    function testFuzz_holders_distinct(bytes32 d, uint256 n) public {
        n = bound(n, 1, 12);
        RelayerRotation r = _deploy(STEP, 5_000);
        delete mem;
        _joinMany(r, n);
        address[3] memory h = r.holders(d, vm.getBlockTimestamp() + 1_000);
        bool open;
        for (uint256 k; k < 3; ++k) {
            if (h[k] == address(0)) {
                open = true;
                continue;
            }
            assertFalse(open, "an open step only after the found ones");
            for (uint256 j; j < k; ++j) {
                assertTrue(h[j] != h[k]);
            }
        }
        if (n < 3) assertEq(h[2], address(0));
    }

    function _append(string memory name) internal returns (address j) {
        j = makeAddr(name);
        vm.deal(j, 1 ether);
        vm.prank(j, j);
        rot.join{value: BOND}();
    }

    function _missedLogs() internal returns (uint256 n) {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] == RelayerRotation.Missed.selector) ++n;
        }
    }

    /// v0.11.1 item 114: the roster keeps one earlier length. An intent whose rotation started
    /// before the earlier of two appends, executed after the later one, read the wrong length and
    /// gave misses to members that were not its holders. Such an intent now records no miss.
    function test_no_miss_when_the_roster_changed_twice_since_t0() public {
        uint256 oa = vm.getBlockTimestamp() + SPAN; // t0 = now, with 5 slots
        bytes32[] memory ds = new bytes32[](16);
        address[3][] memory before = new address[3][](16);
        for (uint256 i; i < 16; ++i) {
            ds[i] = keccak256(abi.encode("old-intent", i));
            before[i] = rot.holders(ds[i], oa);
        }
        vm.warp(vm.getBlockTimestamp() + 1);
        _append("j6"); // 6 slots; the earlier length is 5
        vm.warp(vm.getBlockTimestamp() + SPAN);
        _append("j7"); // 7 slots; the earlier length is now 6, and 5 is gone
        uint256 changedAt = vm.getBlockTimestamp();
        assertGe(changedAt, oa);
        assertEq(rot.rosterAt(oa - SPAN), 6, "the length at t0 was 5");
        // The lost length changes the holders the contract computes for some of these intents.
        uint256 moved;
        for (uint256 i; i < 16; ++i) {
            address[3] memory now_ = rot.holders(ds[i], oa);
            if (now_[0] != before[i][0] || now_[1] != before[i][1] || now_[2] != before[i][2]) ++moved;
        }
        assertGt(moved, 0, "some holders are computed wrong");
        address stranger = makeAddr("stranger");
        vm.recordLogs();
        for (uint256 i; i < 16; ++i) {
            _exec(rot, ds[i], oa, stranger, 50, 100);
        }
        assertEq(_missedLogs(), 0, "no miss on a roster the contract no longer knows");
        for (uint256 i; i < mem.length; ++i) {
            assertEq(_misses(rot, mem[i]), 0);
        }
        // At the edge, openAfter == the last change: t0 is the earlier change's second, when the
        // roster still had the lost length. Skipped too.
        _exec(rot, keccak256("edge"), changedAt, stranger, 50, 100);
        assertEq(_missedLogs(), 0);
        // One second later t0 is after the earlier change, the kept length is right, and the
        // rule runs as before: every holder other than the executor gains a miss.
        bytes32 d = keccak256("fresh");
        address[3] memory h = rot.holders(d, changedAt + 1);
        assertTrue(h[0] != address(0) && h[1] != address(0) && h[2] != address(0));
        vm.warp(changedAt + 1);
        _exec(rot, d, changedAt + 1, stranger, 50, 100);
        assertEq(_missedLogs(), 3);
        for (uint256 k; k < 3; ++k) {
            assertEq(_misses(rot, h[k]), 1);
        }
    }

    /// The executor's own count still resets on an intent that records no miss.
    function test_executor_resets_on_an_intent_with_a_lost_roster() public {
        address w = mem[1];
        uint256 oa0 = vm.getBlockTimestamp() + 1_000;
        bytes32 d0 = _digestFor(rot, w, oa0, 21);
        vm.warp(oa0 - SPAN + STEP);
        _exec(rot, d0, oa0, rot.holderOf(d0, oa0, 1), 50, 100);
        assertEq(_misses(rot, w), 1);
        uint256 oa = vm.getBlockTimestamp() + SPAN;
        _append("j6");
        vm.warp(vm.getBlockTimestamp() + SPAN);
        _append("j7");
        _exec(rot, keccak256("old"), oa, w, 50, 100);
        assertEq(_misses(rot, w), 0, "reset");
    }
}

/// The escrow's side, members joining, leaving, exiting and pinging, and griefers who withhold
/// (profile `handlers`, fail_on_revert): Q1–Q6.
contract RotHandler is RotBase {
    struct Intent {
        bytes32 d;
        uint256 oa;
        address[3] snap;
        uint256 ver;
    }

    Intent[] internal live;
    uint256 public missVer;
    uint256 public q1Violations;
    uint256 public q2Violations;
    uint256 public q5Violations;
    uint256 public missMismatches;
    uint256 public honestPenalized;
    uint256 public grieferMisses;
    /// Execute path only (not the forced skips): steps a griefer withheld before the executing
    /// one, and how many of those gave it a miss.
    uint256 public grieferWithheld;
    uint256 public grieferCaught;
    uint256 public bondsIn;
    uint256 public bondsOut;
    uint256 internal seq;
    uint256 internal immutable griefers;
    uint256 internal constant ACTORS = 8;
    mapping(bytes32 => uint256) public calls;
    mapping(bytes32 => uint256) public noops;
    string[] public names;

    constructor(uint256 nGriefers, uint256 b0) {
        vm.warp(1_800_000_000);
        griefers = nGriefers;
        escrow = address(this);
        rot = _deploy(STEP, b0);
        _joinMany(rot, 4);
        bondsIn = 4 * BOND;
        string[7] memory n = ["join", "leave", "exit", "ping", "post", "execute", "warp"];
        for (uint256 i; i < 7; ++i) {
            names.push(n[i]);
        }
    }

    function nameCount() external view returns (uint256) {
        return names.length;
    }

    function rotation() external view returns (RelayerRotation) {
        return rot;
    }

    function _hit(string memory n, bool noop) internal {
        calls[keccak256(bytes(n))]++;
        if (noop) noops[keccak256(bytes(n))]++;
    }

    function _isGriefer(address a) internal view returns (bool) {
        if (uint160(a) < 0x10000) return false;
        return uint160(a) - 0x10000 < griefers;
    }

    /// Q2: every intent inside its rotation keeps its holders unless a miss changed since its snapshot.
    function _checkStable() internal {
        uint256 now_ = vm.getBlockTimestamp();
        for (uint256 i; i < live.length; ++i) {
            Intent storage it = live[i];
            if (now_ >= it.oa) continue;
            address[3] memory h = rot.holders(it.d, it.oa);
            if (now_ >= it.oa - SPAN && it.ver == missVer) {
                for (uint256 k; k < 3; ++k) {
                    if (h[k] != it.snap[k]) q2Violations++;
                }
            }
            (it.snap, it.ver) = (h, missVer);
        }
    }

    function join(uint256 a) external {
        address m;
        for (uint256 k; k < ACTORS; ++k) {
            address c = _who((a % ACTORS + k) % ACTORS);
            if (rot.slotOf(c) == 0) {
                m = c;
                break;
            }
        }
        if (m == address(0)) return _hit("join", true);
        (,, uint40 changedAt) = rot.roster();
        // An append waits out the roster rule (time passes; the rule is tested in the units).
        if (rot.vacantCount() == 0 && changedAt != 0 && vm.getBlockTimestamp() < changedAt + SPAN) {
            vm.warp(uint256(changedAt) + SPAN);
            _checkStable();
        }
        vm.deal(m, BOND);
        vm.prank(m, m);
        rot.join{value: BOND}();
        bondsIn += BOND;
        _checkStable();
        _hit("join", false);
    }

    function _findMember(uint256 a, bool left, bool skipped) internal view returns (address m) {
        for (uint256 k; k < ACTORS; ++k) {
            address c = _who((a % ACTORS + k) % ACTORS);
            uint256 i = rot.slotOf(c);
            if (i == 0) continue;
            RelayerRotation.Slot memory s = rot.slot(i - 1);
            if ((s.activeUntil != type(uint40).max) != left) continue;
            if (skipped && s.misses < 3) continue;
            return c;
        }
    }

    function leave(uint256 a) external {
        address m = _findMember(a, false, false);
        if (m == address(0)) return _hit("leave", true);
        vm.prank(m);
        rot.leave();
        _checkStable();
        _hit("leave", false);
    }

    function exit(uint256 a) external {
        address m = _findMember(a, true, false);
        if (m == address(0)) return _hit("exit", true);
        uint256 i = rot.slotOf(m);
        uint256 due = uint256(rot.slot(i - 1).activeUntil) + 7 days;
        if (vm.getBlockTimestamp() < due) {
            vm.warp(due);
            _checkStable();
        }
        uint256 b0 = m.balance;
        vm.prank(m);
        rot.exit();
        bondsOut += m.balance - b0;
        _checkStable();
        _hit("exit", false);
    }

    /// An active, eligible member (a griefer first), driven to MISS_SKIP: it holds step 0 of
    /// fresh intents and withholds; step 1 executes at the ramp's floor.
    function _forceSkip(uint256 a) internal returns (address m) {
        uint256 now_ = vm.getBlockTimestamp();
        for (uint256 pass; pass < 2 && m == address(0); ++pass) {
            for (uint256 k; k < ACTORS; ++k) {
                address c = _who((a % ACTORS + k) % ACTORS);
                uint256 i = rot.slotOf(c);
                if (i == 0 || (pass == 0 && !_isGriefer(c))) continue;
                RelayerRotation.Slot memory s = rot.slot(i - 1);
                if (s.activeUntil == type(uint40).max && s.activeFrom <= now_ && s.misses < 3) {
                    m = c;
                    break;
                }
            }
        }
        if (m == address(0)) return m;
        uint256 maxFee = 1e18;
        while (rot.slot(rot.slotOf(m) - 1).misses < 3) {
            uint256 oa = vm.getBlockTimestamp() + SPAN;
            bytes32 d;
            for (uint256 x; x < 400; ++x) {
                bytes32 c = keccak256(abi.encode("skip", seq++));
                if (rot.holderOf(c, oa, 0) == m) {
                    d = c;
                    break;
                }
            }
            if (d == bytes32(0)) return address(0);
            vm.warp(vm.getBlockTimestamp() + STEP);
            _checkStable();
            address[3] memory hh = rot.holders(d, oa);
            address e = hh[1] == address(0) ? makeAddr("open-step") : hh[1];
            uint256 fee = (maxFee * rot.RAMP_B0_BPS()) / 10_000;
            uint8[3] memory b4 = _missesOf(hh);
            rot.checkAndRecord(d, oa, e, fee, maxFee);
            // The rule's equality holds here too; step 0 was withheld on purpose (startStep 1).
            _checkMisses(
                Intent({d: d, oa: oa, snap: hh, ver: missVer}), hh, b4, e, fee, maxFee, vm.getBlockTimestamp(), 1
            );
            missVer++;
            _checkStable();
        }
    }

    /// A skipped member pings (one is made if none is). No snapshot refresh around the ping
    /// itself: a ping must not move an in-flight holder.
    function ping(uint256 a) external {
        address m = _findMember(a, false, true);
        if (m == address(0)) m = _forceSkip(a);
        if (m == address(0)) return _hit("ping", true);
        vm.prank(m);
        rot.ping();
        _checkStable();
        _hit("ping", false);
    }

    function post(uint256 delay) external {
        if (live.length >= 12) {
            live[0] = live[live.length - 1];
            live.pop();
        }
        uint256 oa = vm.getBlockTimestamp() + bound(delay, SPAN, SPAN + 2 hours);
        bytes32 d = keccak256(abi.encode("intent", seq++));
        live.push(Intent({d: d, oa: oa, snap: rot.holders(d, oa), ver: missVer}));
        _hit("post", false);
    }

    /// The escrow executes intent `i` from a time in or after its rotation. The relayers need a
    /// fee of `want`: an honest holder executes at the first second of its step where the ramp's
    /// cap reaches it (grid of 15 s and each step's last second), a griefer always withholds; an
    /// open step or the open race executes as soon as the cap allows. Then every recorded miss is
    /// checked against the rule, and an honest holder that had its chance is never given one.
    function execute(uint256 i, uint256 at, uint256 maxFee, uint256 wantBps) external {
        if (live.length == 0) return _hit("execute", true);
        uint256 idx = i % live.length;
        Intent memory it = live[idx];
        uint256 t0 = it.oa - SPAN;
        uint256 when = t0 + bound(at, 0, SPAN + 120);
        if (when > vm.getBlockTimestamp()) vm.warp(when);
        _checkStable();
        maxFee = bound(maxFee, 1e6, 1e18);
        uint256 want = (maxFee * bound(wantBps, 3_000, 10_000)) / 10_000;
        uint256 t = vm.getBlockTimestamp();
        uint256 startStep = t < it.oa ? (t - t0) / STEP : 3;
        address[3] memory h = rot.holders(it.d, it.oa);
        address who;
        while (t < it.oa) {
            uint256 j = (t - t0) / STEP;
            uint256 end = t0 + (j + 1) * STEP;
            if (rot.capAt(it.oa, maxFee, t) >= want) {
                if (h[j] == address(0)) {
                    who = makeAddr("open-step");
                    break;
                }
                if (!_isGriefer(h[j])) {
                    who = h[j];
                    break;
                }
            }
            t = t + 15 < end - 1 ? t + 15 : (t < end - 1 ? end - 1 : end);
            vm.warp(t);
            _checkStable();
        }
        if (t >= it.oa) who = _who(griefers + (uint256(it.d) % (ACTORS - griefers))); // the open race
        // Q1 and Q5, negatively: a non-holder before openAfter, and a fee above the ramp.
        if (t < it.oa) {
            uint256 cap = rot.capAt(it.oa, maxFee, t);
            if (h[(t - t0) / STEP] != address(0)) {
                try rot.checkAndRecord(it.d, it.oa, makeAddr("intruder"), want, maxFee) {
                    q1Violations++;
                } catch {}
            }
            if (cap < maxFee) {
                try rot.checkAndRecord(it.d, it.oa, who, cap + 1, maxFee) {
                    q5Violations++;
                } catch {}
            }
        }
        uint8[3] memory before = _missesOf(h);
        rot.checkAndRecord(it.d, it.oa, who, want, maxFee);
        _checkMisses(it, h, before, who, want, maxFee, t, startStep);
        _countGriefers(h, before, who, t < it.oa ? (t - t0) / STEP : 3, startStep);
        missVer++;
        live[idx] = live[live.length - 1];
        live.pop();
        _checkStable();
        _hit("execute", false);
    }

    function _countGriefers(address[3] memory h, uint8[3] memory before, address who, uint256 upTo, uint256 from)
        internal
    {
        uint8[3] memory got = _missesOf(h);
        for (uint256 k = from; k < upTo; ++k) {
            if (h[k] == address(0) || h[k] == who || !_isGriefer(h[k]) || before[k] >= 3) continue;
            grieferWithheld++;
            if (got[k] > before[k]) grieferCaught++;
        }
    }

    function _missesOf(address[3] memory h) internal view returns (uint8[3] memory m) {
        for (uint256 k; k < 3; ++k) {
            uint256 s = h[k] == address(0) ? 0 : rot.slotOf(h[k]);
            if (s != 0) m[k] = rot.slot(s - 1).misses;
        }
    }

    /// The rule, as an equality: holder k of a step before the executing one (all three after
    /// openAfter) gains a miss iff it is not the executor and the fee is at most the cap at its
    /// step's last second; the executor's count is 0.
    function _checkMisses(
        Intent memory it,
        address[3] memory h,
        uint8[3] memory before,
        address who,
        uint256 fee,
        uint256 maxFee,
        uint256 t,
        uint256 startStep
    ) internal {
        uint256 t0 = it.oa - SPAN;
        uint256 upTo = t < it.oa ? (t - t0) / STEP : 3;
        // v0.11.1 item 114: no miss once the roster changed at or after openAfter.
        (,, uint40 changedAt) = rot.roster();
        if (it.oa <= changedAt) upTo = 0;
        uint8[3] memory got = _missesOf(h);
        for (uint256 k; k < 3; ++k) {
            if (h[k] == address(0) || rot.slotOf(h[k]) == 0) continue;
            uint8 want_ = before[k];
            if (h[k] == who) {
                want_ = 0;
            } else if (k < upTo && fee <= rot.capAt(it.oa, maxFee, t0 + (k + 1) * STEP - 1) && want_ < 3) {
                want_ = before[k] + 1;
            }
            if (got[k] != want_) missMismatches++;
            if (got[k] > before[k] && k >= startStep && !_isGriefer(h[k])) honestPenalized++;
            if (got[k] > before[k] && _isGriefer(h[k])) grieferMisses++;
        }
    }

    function warp(uint256 s) external {
        vm.warp(vm.getBlockTimestamp() + bound(s, 1, 2 * STEP));
        _checkStable();
        _hit("warp", false);
    }
}

abstract contract RotInvariantsBase is Test {
    RotHandler internal h;

    function _make(uint256 griefers) internal {
        h = new RotHandler(griefers, 5_000);
        targetContract(address(h));
        bytes4[] memory sel = new bytes4[](7);
        sel[0] = RotHandler.join.selector;
        sel[1] = RotHandler.leave.selector;
        sel[2] = RotHandler.exit.selector;
        sel[3] = RotHandler.ping.selector;
        sel[4] = RotHandler.post.selector;
        sel[5] = RotHandler.execute.selector;
        sel[6] = RotHandler.warp.selector;
        targetSelector(FuzzSelector({addr: address(h), selectors: sel}));
    }

    function invariant_Q1_Q2_Q5() public view {
        assertEq(h.q1Violations(), 0, "Q1");
        assertEq(h.q2Violations(), 0, "Q2");
        assertEq(h.q5Violations(), 0, "Q5");
    }

    /// The miss rule (item 51, rule (e)) as an equality on every execution, and an honest holder
    /// that had its step is never given a miss.
    function invariant_miss_rule() public view {
        assertEq(h.missMismatches(), 0, "rule");
        assertEq(h.honestPenalized(), 0, "honest");
    }

    /// (Q3) balance == BOND × members not exited + Σ pull credits; and bonds in − out == balance.
    function invariant_Q3_bonds() public view {
        RelayerRotation r = h.rotation();
        assertEq(address(r).balance, r.BOND() * r.members() + r.totalOwed());
        assertEq(address(r).balance, h.bondsIn() - h.bondsOut());
    }

    /// (Q4) misses <= MISS_SKIP.
    function invariant_Q4_misses() public view {
        RelayerRotation r = h.rotation();
        uint256 n = r.slotCount();
        for (uint256 i; i < n; ++i) {
            assertLe(r.slot(i).misses, r.MISS_SKIP());
        }
    }

    function _label() internal pure virtual returns (string memory);

    function afterInvariant() external {
        if (!vm.envOr("P00R_INV_STATS", false)) return;
        // How often rule (e) caught a withholding griefer (a gate note line, not an action).
        vm.writeLine(
            "out/inv-stats.txt",
            string.concat(
                _label(), " #ghost withheld ", vm.toString(h.grieferWithheld()), " caught ", vm.toString(h.grieferCaught())
            )
        );
        uint256 n = h.nameCount();
        for (uint256 i; i < n; ++i) {
            string memory act = h.names(i);
            bytes32 key = keccak256(bytes(act));
            vm.writeLine(
                "out/inv-stats.txt",
                string.concat(_label(), " ", act, " ", vm.toString(h.calls(key)), " ", vm.toString(h.noops(key)))
            );
        }
    }
}

/// 2 of 8 actors withhold (25%).
contract RotInvariants25 is RotInvariantsBase {
    function setUp() public {
        _make(2);
    }

    function _label() internal pure override returns (string memory) {
        return "RotInvariants25";
    }
}

/// 4 of 8 actors withhold (50%).
contract RotInvariants50 is RotInvariantsBase {
    function setUp() public {
        _make(4);
    }

    function _label() internal pure override returns (string memory) {
        return "RotInvariants50";
    }
}
