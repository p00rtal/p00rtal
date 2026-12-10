// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {WatchRegistry} from "../src/WatchRegistry.sol";

contract WrRefuser {
    receive() external payable {
        revert("no");
    }
}

/// A token-shaped caller: it tries to bond with something other than plain ETH.
contract WrTokenish {
    function tryBond(WatchRegistry reg, address key, bytes calldata sig) external returns (bool ok) {
        (ok,) = address(reg).call(abi.encodeWithSignature("register(address,bytes)", key, sig));
    }
}

abstract contract WrBase is Test {
    uint256 internal constant BOND = 0.02 ether;
    WatchRegistry internal reg;

    function _sig(uint256 key, bytes32 structHash) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, reg.digest(structHash));
        return abi.encodePacked(r, s, v);
    }

    function _verdict(uint256 key, bytes32 statement, bool valid) internal view returns (bytes memory) {
        return _sig(key, keccak256(abi.encode(reg.VERDICT_TYPEHASH(), statement, valid)));
    }

    /// Two opposite verdicts on one statement: the slash proof.
    function _equivocation(uint256 key, bytes32 statement) internal view returns (bytes memory) {
        return abi.encode(statement, _verdict(key, statement, true), _verdict(key, statement, false));
    }

    function _register(uint256 key, address owner) internal {
        bytes memory ks = _sig(key, keccak256(abi.encode(reg.REGISTER_TYPEHASH(), owner)));
        vm.deal(owner, owner.balance + BOND);
        vm.prank(owner, owner);
        reg.register{value: BOND}(vm.addr(key), ks);
    }
}

contract WatchRegistryTest is WrBase {
    uint256 internal watchKey = 0xBEEF;
    address internal key;
    address internal owner = makeAddr("watch-owner");
    address internal catcher = makeAddr("catcher");
    address internal copier = makeAddr("copier");

    function setUp() public {
        vm.warp(1_800_000_000);
        reg = new WatchRegistry(BOND);
        key = vm.addr(watchKey);
        _register(watchKey, owner);
    }

    function test_register_holds_exactly_the_bond_and_reports_it() public view {
        (uint256 bond, WatchRegistry.Status st, uint40 since, uint40 leftAt) = reg.bondOf(key);
        assertEq(bond, BOND);
        assertEq(uint8(st), uint8(WatchRegistry.Status.Active));
        assertEq(since, vm.getBlockTimestamp());
        assertEq(leftAt, 0);
        assertEq(reg.watcher(key).owner, owner);
        assertEq(address(reg).balance, BOND);
        (bond,,,) = reg.bondOf(address(0xDEAD));
        assertEq(bond, 0);
    }

    function test_equivocation_with_commit_pays_half_and_burns_half() public {
        bytes32 statement = keccak256("checkpoint 7 on chain 8453");
        bytes memory proof = _equivocation(watchKey, statement);
        (bool ok, bytes32 st) = reg.verify(key, proof);
        assertTrue(ok);
        assertEq(st, statement);
        bytes32 salt = keccak256("salt");
        vm.prank(catcher);
        reg.commitSlash(reg.slashCommitment(catcher, key, proof, salt));
        vm.roll(vm.getBlockNumber() + 1);
        vm.prank(catcher);
        reg.slash(key, proof, salt);
        assertEq(catcher.balance, BOND / 2);
        assertEq(reg.totalBurned(), BOND / 2);
        (uint256 bond, WatchRegistry.Status s,,) = reg.bondOf(key);
        assertEq(bond, 0, "a slashed key holds no bond for the policy");
        assertEq(uint8(s), uint8(WatchRegistry.Status.Slashed));
        // (K2) a second proof against the same key reverts
        bytes memory second = _equivocation(watchKey, keccak256("another"));
        vm.expectRevert(WatchRegistry.NotActive.selector);
        reg.slash(key, second, salt);
        // the owner can no longer leave or exit
        vm.prank(owner);
        vm.expectRevert(WatchRegistry.NotActive.selector);
        reg.leave(key);
    }

    function test_copied_slash_earns_nothing_and_same_block_commit_pays_nothing() public {
        bytes memory proof = _equivocation(watchKey, keccak256("s"));
        bytes32 salt = keccak256("s");
        vm.prank(catcher);
        reg.commitSlash(reg.slashCommitment(catcher, key, proof, salt));
        vm.roll(vm.getBlockNumber() + 1);
        vm.prank(copier);
        reg.slash(key, proof, salt);
        assertEq(copier.balance, 0);
        assertEq(reg.totalBurned(), BOND);
        vm.prank(catcher);
        vm.expectRevert(WatchRegistry.NotActive.selector);
        reg.slash(key, proof, salt);
        // a commitment in the slash's own block pays nothing
        uint256 k2 = 0xCAFE;
        _register(k2, makeAddr("owner-2"));
        bytes memory p2 = _equivocation(k2, keccak256("t"));
        vm.startPrank(catcher);
        reg.commitSlash(reg.slashCommitment(catcher, vm.addr(k2), p2, salt));
        reg.slash(vm.addr(k2), p2, salt);
        vm.stopPrank();
        assertEq(catcher.balance, 0);
        assertEq(reg.totalBurned(), 2 * BOND);
    }

    /// (K4) Only two opposite verdicts on one statement, both by the registered key, verify.
    function test_bad_proofs() public {
        bytes32 a = keccak256("a");
        bytes32 b = keccak256("b");
        (bool ok,) = reg.verify(key, abi.encode(a, _verdict(watchKey, a, true), _verdict(watchKey, a, true)));
        assertFalse(ok, "the same verdict twice");
        (ok,) = reg.verify(key, abi.encode(a, _verdict(watchKey, a, true), _verdict(watchKey, b, false)));
        assertFalse(ok, "two statements");
        (ok,) = reg.verify(key, _equivocation(0xD00D, a));
        assertFalse(ok, "another key");
        (ok,) = reg.verify(key, abi.encode(a, _verdict(watchKey, a, false), _verdict(watchKey, a, true)));
        assertFalse(ok, "the signatures swapped");
        (ok,) = reg.verify(key, hex"0102");
        assertFalse(ok, "too short");
        // a high-s copy of a valid signature is refused (OpenZeppelin ECDSA)
        bytes memory good = _verdict(watchKey, a, true);
        bytes32 r;
        bytes32 s;
        assembly ("memory-safe") {
            r := mload(add(good, 32))
            s := mload(add(good, 64))
        }
        uint8 v = uint8(good[64]);
        bytes32 sHigh = bytes32(0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141 - uint256(s));
        bytes memory malleable = abi.encodePacked(r, sHigh, v == 27 ? uint8(28) : uint8(27));
        (ok,) = reg.verify(key, abi.encode(a, malleable, _verdict(watchKey, a, false)));
        assertFalse(ok, "high s");
        vm.expectRevert(WatchRegistry.BadProof.selector);
        reg.slash(key, abi.encode(a, good, good), bytes32(0));
    }

    /// A verdict signed for one registry (or chain) is not a proof in another.
    function test_verdicts_bind_the_registry_and_the_chain() public {
        bytes memory proof = _equivocation(watchKey, keccak256("x"));
        WatchRegistry other = new WatchRegistry(BOND);
        bytes memory ks = _sig(watchKey, keccak256(abi.encode(reg.REGISTER_TYPEHASH(), owner)));
        // the key's registration signature for `reg` doesn't register it in `other`
        vm.deal(owner, BOND);
        vm.prank(owner, owner);
        vm.expectRevert(WatchRegistry.BadKey.selector);
        other.register{value: BOND}(key, ks);
        (bool ok,) = other.verify(key, proof);
        assertFalse(ok);
        vm.chainId(8453);
        (ok,) = reg.verify(key, proof);
        assertFalse(ok, "the domain binds the chain");
    }

    function test_leave_exit_after_the_delay_and_slash_while_leaving() public {
        vm.prank(owner);
        reg.leave(key);
        (, WatchRegistry.Status st,, uint40 leftAt) = reg.bondOf(key);
        assertEq(uint8(st), uint8(WatchRegistry.Status.Leaving));
        assertEq(leftAt, vm.getBlockTimestamp());
        vm.warp(vm.getBlockTimestamp() + 7 days - 1);
        vm.prank(owner);
        vm.expectRevert(WatchRegistry.TooEarly.selector);
        reg.exit(key);
        // still slashable while leaving
        uint256 k2 = 0xCAFE;
        address o2 = makeAddr("owner-2");
        _register(k2, o2);
        vm.prank(o2);
        reg.leave(vm.addr(k2));
        reg.slash(vm.addr(k2), _equivocation(k2, keccak256("x")), bytes32(0));
        vm.warp(vm.getBlockTimestamp() + 1);
        uint256 b0 = owner.balance;
        vm.prank(owner);
        reg.exit(key);
        assertEq(owner.balance - b0, BOND, "the whole bond comes back");
        (uint256 bond, WatchRegistry.Status s2,,) = reg.bondOf(key);
        assertEq(uint8(s2), uint8(WatchRegistry.Status.Exited));
        assertEq(bond, BOND, "an exited key's bond backed its active time: the policy's last period");
        bytes memory late = _equivocation(watchKey, keccak256("late"));
        vm.expectRevert(WatchRegistry.NotActive.selector);
        reg.slash(key, late, bytes32(0));
        vm.prank(owner);
        vm.expectRevert(WatchRegistry.NotActive.selector);
        reg.exit(key);
        assertEq(reg.totalHeld() + reg.totalToCatchers() + reg.totalBurned() + reg.totalReturned(), reg.totalIn());
    }

    function test_register_refusals() public {
        uint256 k = 0xF00D;
        address o = makeAddr("o");
        vm.deal(o, 1 ether);
        bytes memory ks = _sig(k, keccak256(abi.encode(reg.REGISTER_TYPEHASH(), o)));
        WrRefuser c = new WrRefuser();
        vm.deal(address(c), 1 ether);
        vm.prank(address(c), o);
        vm.expectRevert(WatchRegistry.NotEoa.selector);
        reg.register{value: BOND}(vm.addr(k), ks);
        vm.prank(o, o);
        vm.expectRevert(WatchRegistry.BadBond.selector);
        reg.register{value: BOND - 1}(vm.addr(k), ks);
        vm.prank(o, o);
        vm.expectRevert(WatchRegistry.BadBond.selector);
        reg.register{value: BOND + 1}(vm.addr(k), ks);
        vm.prank(o, o);
        vm.expectRevert(WatchRegistry.BadKey.selector);
        reg.register{value: BOND}(address(0), ks);
        // a key's signature over another owner (a squatter replaying it) is refused
        address squatter = makeAddr("squatter");
        vm.deal(squatter, 1 ether);
        vm.prank(squatter, squatter);
        vm.expectRevert(WatchRegistry.BadKey.selector);
        reg.register{value: BOND}(vm.addr(k), ks);
        vm.prank(o, o);
        reg.register{value: BOND}(vm.addr(k), ks);
        vm.prank(o, o);
        vm.expectRevert(WatchRegistry.Registered_.selector);
        reg.register{value: BOND}(vm.addr(k), ks);
        vm.prank(squatter);
        vm.expectRevert(WatchRegistry.NotOwner.selector);
        reg.leave(vm.addr(k));
        vm.expectRevert(WatchRegistry.BadBond.selector);
        new WatchRegistry(0);
    }

    /// Plain ETH only: no `receive`, no token path. A bare transfer reverts, and a call that
    /// carries no ETH (as a token-paying caller would) is refused.
    function test_plain_eth_only() public {
        address payable r = payable(address(reg));
        vm.deal(address(this), 1 ether);
        (bool ok,) = r.call{value: BOND}("");
        assertFalse(ok, "no receive");
        (ok,) = r.call{value: BOND}(abi.encodeWithSignature("deposit()"));
        assertFalse(ok, "no fallback");
        uint256 k = 0xF00D;
        WrTokenish t = new WrTokenish();
        bytes memory ks = _sig(k, keccak256(abi.encode(reg.REGISTER_TYPEHASH(), address(t))));
        vm.prank(address(t), address(t));
        assertFalse(t.tryBond(reg, vm.addr(k), ks), "no ETH, no bond");
        assertEq(address(reg).balance, BOND);
    }

    function test_refused_push_is_owed() public {
        vm.prank(owner);
        reg.leave(key);
        vm.warp(vm.getBlockTimestamp() + 7 days);
        vm.etch(owner, address(new WrRefuser()).code);
        vm.prank(owner);
        reg.exit(key);
        assertEq(reg.owed(owner), BOND);
        assertEq(address(reg).balance, reg.totalHeld() + reg.totalBurned() + reg.totalOwed());
        address payable to = payable(makeAddr("to"));
        vm.prank(owner);
        reg.withdraw(to);
        assertEq(to.balance, BOND);
        vm.prank(owner);
        vm.expectRevert(WatchRegistry.NothingOwed.selector);
        reg.withdraw(to);
    }

    /// Force-fed ETH (a selfdestruct or a coinbase payment) changes no counter and pays no one.
    function test_force_fed_eth_is_outside_the_counters() public {
        vm.deal(address(reg), address(reg).balance + 1 ether);
        assertEq(reg.totalHeld(), BOND);
        vm.prank(owner);
        reg.leave(key);
        vm.warp(vm.getBlockTimestamp() + 7 days);
        uint256 b0 = owner.balance;
        vm.prank(owner);
        reg.exit(key);
        assertEq(owner.balance - b0, BOND);
        assertEq(address(reg).balance, 1 ether);
    }

    /// Fuzz: any statement and any salt; a committed catcher gets exactly half, never more.
    function testFuzz_slash_split(bytes32 statement, bytes32 salt, bool committed, uint256 gap) public {
        bytes memory proof = _equivocation(watchKey, statement);
        if (committed) {
            vm.prank(catcher);
            reg.commitSlash(reg.slashCommitment(catcher, key, proof, salt));
            vm.roll(vm.getBlockNumber() + bound(gap, 1, 10_000));
        }
        vm.prank(catcher);
        reg.slash(key, proof, salt);
        assertEq(catcher.balance, committed ? BOND / 2 : 0);
        assertEq(reg.totalToCatchers() + reg.totalBurned(), BOND);
        assertLe(reg.totalToCatchers(), BOND / 2);
    }
}

/// Registrations, leaves, exits, withdrawals, commits, honest and copied slashes, bad proofs and
/// force-fed ETH (profile `handlers`, fail_on_revert): K1–K5.
contract WrHandler is WrBase {
    uint256 internal constant MAX_KEYS = 48;
    uint256 internal constant KEY0 = 0xB000;
    uint256 public keyCount;
    mapping(address => uint256) public slashes;
    mapping(address => uint8) public lastStatus;
    uint256 public backwards; // a status that moved backwards (K2)
    uint256 public maxPaid;
    uint256 public badAccepted;
    uint256 public wrongAccepted; // a bond other than exactly BOND accepted (K5)
    uint256 public forced; // ETH force-fed into the registry
    mapping(bytes32 => uint256) public calls;
    mapping(bytes32 => uint256) public noops;
    string[] public names;

    constructor() {
        reg = new WatchRegistry(BOND);
        for (; keyCount < 3; ++keyCount) {
            _register(KEY0 + keyCount, _ownerOf(keyCount));
        }
        _statuses();
        string[8] memory n = ["register", "leave", "exit", "withdraw", "slash", "badProof", "force", "warp"];
        for (uint256 i; i < n.length; ++i) {
            names.push(n[i]);
        }
    }

    function registry() external view returns (WatchRegistry) {
        return reg;
    }

    function nameCount() external view returns (uint256) {
        return names.length;
    }

    function keyAddr(uint256 i) external pure returns (address) {
        return vm.addr(KEY0 + i);
    }

    function _hit(string memory n, bool noop) internal {
        calls[keccak256(bytes(n))]++;
        if (noop) noops[keccak256(bytes(n))]++;
        _statuses();
    }

    /// K2: Active -> Leaving -> Exited, or Active/Leaving -> Slashed; never back.
    function _statuses() internal {
        for (uint256 i; i < keyCount; ++i) {
            address k = vm.addr(KEY0 + i);
            uint8 s = uint8(reg.watcher(k).status);
            uint8 p = lastStatus[k];
            bool fine = s == p || (p == 0 && s == 1) || (p == 1 && (s == 2 || s == 3)) || (p == 2 && (s == 3 || s == 4));
            if (!fine) ++backwards;
            lastStatus[k] = s;
        }
    }

    function _ownerOf(uint256 i) internal pure returns (address) {
        return address(uint160(0x60000 + i));
    }

    function _find(uint256 a, WatchRegistry.Status st) internal view returns (bool, uint256) {
        uint256 n = keyCount;
        for (uint256 k; k < n; ++k) {
            uint256 i = (a % n + k) % n;
            if (reg.watcher(vm.addr(KEY0 + i)).status == st) return (true, i);
        }
        return (false, 0);
    }

    function _live(uint256 a) internal view returns (bool, uint256) {
        (bool ok, uint256 i) = _find(a, WatchRegistry.Status.Active);
        if (ok) return (ok, i);
        return _find(a, WatchRegistry.Status.Leaving);
    }

    function _fresh() internal returns (bool ok, uint256 i) {
        if (keyCount >= MAX_KEYS) return (false, 0);
        i = keyCount++;
        _register(KEY0 + i, _ownerOf(i));
        _statuses();
        return (true, i);
    }

    /// A new key: first with one wei too little or too much (K5: refused), then with exactly BOND.
    function register(uint256 a) external {
        if (keyCount < MAX_KEYS) {
            uint256 k = KEY0 + keyCount;
            address o = _ownerOf(keyCount);
            bytes memory ks = _sig(k, keccak256(abi.encode(reg.REGISTER_TYPEHASH(), o)));
            uint256 v = a % 2 == 0 ? BOND - 1 : BOND + 1;
            vm.deal(o, o.balance + v);
            vm.prank(o, o);
            try reg.register{value: v}(vm.addr(k), ks) {
                wrongAccepted++;
            } catch {}
        }
        (bool ok,) = _fresh();
        _hit("register", !ok);
    }

    function leave(uint256 a) external {
        (bool ok, uint256 i) = _find(a, WatchRegistry.Status.Active);
        if (!ok) (ok, i) = _fresh();
        if (!ok) return _hit("leave", true);
        vm.prank(_ownerOf(i));
        reg.leave(vm.addr(KEY0 + i));
        _hit("leave", false);
    }

    /// Exit a leaving key after its delay (an active one leaves first); some owners refuse the
    /// push, and their bond is owed.
    function exit(uint256 a, bool refuse) external {
        _hit("exit", !_exit(a, refuse));
    }

    function _exit(uint256 a, bool refuse) internal returns (bool) {
        (bool ok, uint256 i) = _find(a, WatchRegistry.Status.Leaving);
        if (!ok) {
            (ok, i) = _find(a, WatchRegistry.Status.Active);
            if (!ok) (ok, i) = _fresh();
            if (!ok) return false;
            vm.prank(_ownerOf(i));
            reg.leave(vm.addr(KEY0 + i));
            _statuses();
        }
        uint256 due = uint256(reg.watcher(vm.addr(KEY0 + i)).leftAt) + 7 days;
        if (vm.getBlockTimestamp() < due) vm.warp(due);
        if (refuse && _ownerOf(i).code.length == 0) vm.etch(_ownerOf(i), type(WrRefuser).runtimeCode);
        vm.prank(_ownerOf(i));
        reg.exit(vm.addr(KEY0 + i));
        _statuses();
        return true;
    }

    /// Withdraw an owed bond; if none is owed, an owner that refuses its push exits first.
    function withdraw(uint256 a) external {
        if (!_anyOwed()) _exit(a, true);
        for (uint256 k; k < keyCount; ++k) {
            address o = _ownerOf((a % keyCount + k) % keyCount);
            if (reg.owed(o) == 0) continue;
            vm.prank(o);
            reg.withdraw(payable(address(uint160(0x70000 + (a % 64)))));
            return _hit("withdraw", false);
        }
        _hit("withdraw", true);
    }

    function _anyOwed() internal view returns (bool) {
        for (uint256 k; k < keyCount; ++k) {
            if (reg.owed(_ownerOf(k)) != 0) return true;
        }
        return false;
    }

    /// A valid equivocation, committed (then slashed a block later) or sent bare by a copier.
    function slash(uint256 a, bytes32 statement, bool committed) external {
        (bool ok, uint256 i) = _live(a);
        if (!ok) (ok, i) = _fresh();
        if (!ok) return _hit("slash", true);
        address k = vm.addr(KEY0 + i);
        bytes memory proof = _equivocation(KEY0 + i, statement);
        address c = address(uint160(0x50000 + (a % 64)));
        bytes32 salt = keccak256(abi.encode(a));
        if (committed) {
            vm.prank(c);
            reg.commitSlash(reg.slashCommitment(c, k, proof, salt));
            vm.roll(vm.getBlockNumber() + 1);
        }
        uint256 c0 = c.balance + reg.owed(c);
        vm.prank(c);
        reg.slash(k, proof, salt);
        uint256 got = c.balance + reg.owed(c) - c0;
        if (got > maxPaid) maxPaid = got;
        slashes[k]++;
        _hit("slash", false);
    }

    /// (K4) A proof by another key, one verdict twice, or two statements must be refused.
    function badProof(uint256 a, bytes32 statement) external {
        (bool ok, uint256 i) = _live(a);
        if (!ok) (ok, i) = _fresh();
        if (!ok) return _hit("badProof", true);
        address k = vm.addr(KEY0 + i);
        bytes memory proof;
        if (a % 3 == 0) proof = _equivocation(KEY0 + 100 + i, statement);
        else if (a % 3 == 1) {
            proof = abi.encode(statement, _verdict(KEY0 + i, statement, true), _verdict(KEY0 + i, statement, true));
        } else {
            proof = abi.encode(
                statement, _verdict(KEY0 + i, statement, true), _verdict(KEY0 + i, ~statement, false)
            );
        }
        try reg.slash(k, proof, bytes32(0)) {
            badAccepted++;
        } catch {}
        _hit("badProof", false);
    }

    function force(uint256 amount) external {
        amount = bound(amount, 1, 1 ether);
        vm.deal(address(reg), address(reg).balance + amount);
        forced += amount;
        _hit("force", false);
    }

    function warp(uint256 s) external {
        vm.warp(vm.getBlockTimestamp() + bound(s, 1, 3 days));
        vm.roll(vm.getBlockNumber() + 1);
        _hit("warp", false);
    }
}

contract WrInvariants is Test {
    WrHandler internal h;

    function setUp() public {
        vm.warp(1_800_000_000);
        h = new WrHandler();
        targetContract(address(h));
        bytes4[] memory sel = new bytes4[](8);
        sel[0] = WrHandler.register.selector;
        sel[1] = WrHandler.leave.selector;
        sel[2] = WrHandler.exit.selector;
        sel[3] = WrHandler.withdraw.selector;
        sel[4] = WrHandler.slash.selector;
        sel[5] = WrHandler.badProof.selector;
        sel[6] = WrHandler.force.selector;
        sel[7] = WrHandler.warp.selector;
        targetSelector(FuzzSelector({addr: address(h), selectors: sel}));
    }

    /// (K1) held + to catchers + burned + returned == in; and custody: the balance is held + burned
    /// + owed + whatever was force-fed (equalities).
    function invariant_K1_bonds() public view {
        WatchRegistry r = h.registry();
        assertEq(r.totalHeld() + r.totalToCatchers() + r.totalBurned() + r.totalReturned(), r.totalIn());
        assertEq(address(r).balance, r.totalHeld() + r.totalBurned() + r.totalOwed() + h.forced());
    }

    /// (K2) one slash per key and statuses only move forward; (K3) a catcher's share <= 50%;
    /// (K4) no bad proof passed.
    function invariant_K2_K3_K4() public view {
        WatchRegistry r = h.registry();
        uint256 n = h.keyCount();
        for (uint256 i; i < n; ++i) {
            assertLe(h.slashes(h.keyAddr(i)), 1);
        }
        assertEq(h.backwards(), 0);
        assertLe(h.maxPaid(), r.BOND() / 2);
        assertEq(h.badAccepted(), 0);
    }

    /// (K5) every bond is exactly BOND: what went in is BOND per registered key.
    function invariant_K5_exact_bonds() public view {
        WatchRegistry r = h.registry();
        assertEq(h.wrongAccepted(), 0, "only exactly BOND");
        assertEq(r.totalIn(), h.keyCount() * r.BOND());
        uint256 live;
        uint256 n = h.keyCount();
        for (uint256 i; i < n; ++i) {
            (uint256 b, WatchRegistry.Status s,,) = r.bondOf(h.keyAddr(i));
            if (s == WatchRegistry.Status.Active || s == WatchRegistry.Status.Leaving) live += b;
        }
        assertEq(live, r.totalHeld(), "bondOf agrees with the held total");
    }

    function afterInvariant() external {
        if (!vm.envOr("P00R_INV_STATS", false)) return;
        uint256 n = h.nameCount();
        for (uint256 i; i < n; ++i) {
            string memory act = h.names(i);
            bytes32 key = keccak256(bytes(act));
            vm.writeLine(
                "out/inv-stats.txt",
                string.concat("WrInvariants ", act, " ", vm.toString(h.calls(key)), " ", vm.toString(h.noops(key)))
            );
        }
    }
}
