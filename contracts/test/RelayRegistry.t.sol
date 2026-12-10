// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {RelayRegistry} from "../src/RelayRegistry.sol";

contract RrRefuser {
    receive() external payable {
        revert("no");
    }
}

/// A relay's log: a perfect binary tree of depth `depthOf(size)`, padded with zero items.
abstract contract RrBase is Test {
    uint256 internal constant BOND = 0.1 ether;
    RelayRegistry internal reg;

    function _leaf(bytes32 item) internal pure returns (bytes32) {
        return keccak256(bytes.concat(bytes1(0x00), item));
    }

    function _node(bytes32 l, bytes32 r) internal pure returns (bytes32) {
        return keccak256(bytes.concat(bytes1(0x01), l, r));
    }

    function _levels(bytes32[] memory items) internal view returns (bytes32[][] memory lv) {
        uint256 d = reg.depthOf(items.length);
        lv = new bytes32[][](d + 1);
        uint256 w = 1 << d;
        lv[0] = new bytes32[](w);
        for (uint256 i; i < w; ++i) {
            lv[0][i] = _leaf(i < items.length ? items[i] : bytes32(0));
        }
        for (uint256 k = 1; k <= d; ++k) {
            w >>= 1;
            lv[k] = new bytes32[](w);
            for (uint256 i; i < w; ++i) {
                lv[k][i] = _node(lv[k - 1][2 * i], lv[k - 1][2 * i + 1]);
            }
        }
    }

    function _root(bytes32[] memory items) internal view returns (bytes32) {
        bytes32[][] memory lv = _levels(items);
        return lv[lv.length - 1][0];
    }

    function _path(bytes32[] memory items, uint256 idx) internal view returns (bytes32[] memory p) {
        bytes32[][] memory lv = _levels(items);
        p = new bytes32[](lv.length - 1);
        for (uint256 k; k < p.length; ++k) {
            p[k] = lv[k][(idx >> k) ^ 1];
        }
    }

    function _items(uint256 n, uint256 salt) internal pure returns (bytes32[] memory it) {
        it = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            it[i] = keccak256(abi.encode("item", salt, i));
        }
    }

    function _sig(uint256 key, bytes32 structHash) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, reg.digest(structHash));
        return abi.encodePacked(r, s, v);
    }

    function _receiptSig(uint256 key, bytes32 item, uint64 seq) internal view returns (bytes memory) {
        return _sig(key, keccak256(abi.encode(reg.RECEIPT_TYPEHASH(), item, seq)));
    }

    function _headSig(uint256 key, uint64 size, bytes32 root) internal view returns (bytes memory) {
        return _sig(key, keccak256(abi.encode(reg.HEAD_TYPEHASH(), size, root)));
    }

    function _register(uint256 key, address owner) internal {
        bytes memory ks = _sig(key, keccak256(abi.encode(reg.REGISTER_TYPEHASH(), owner)));
        vm.deal(owner, owner.balance + BOND);
        vm.prank(owner, owner);
        reg.register{value: BOND}(vm.addr(key), ks);
    }

    /// An omission: the relay receipted `item` at `seq`, and its head of `items` holds another
    /// item there.
    function _omission(uint256 key, bytes32[] memory items, uint64 seq, bytes32 item)
        internal
        view
        returns (bytes memory)
    {
        uint64 size = uint64(items.length);
        bytes32 root = _root(items);
        return abi.encode(
            uint8(1),
            item,
            seq,
            _receiptSig(key, item, seq),
            size,
            root,
            _headSig(key, size, root),
            items[seq],
            _path(items, seq)
        );
    }

    function _equivocation(uint256 key, uint64 size, bytes32 a, bytes32 b) internal view returns (bytes memory) {
        return abi.encode(uint8(2), size, a, _headSig(key, size, a), b, _headSig(key, size, b));
    }
}

contract RelayRegistryTest is RrBase {
    uint256 internal relayKey = 0xBEEF;
    address internal relayAddr;
    address internal owner = makeAddr("relay-owner");
    address internal catcher = makeAddr("catcher");
    address internal copier = makeAddr("copier");

    function setUp() public {
        reg = new RelayRegistry(BOND);
        relayAddr = vm.addr(relayKey);
        _register(relayKey, owner);
    }

    function test_omission_with_commit_pays_half_and_burns_half() public {
        bytes32[] memory items = _items(5, 1);
        bytes memory proof = _omission(relayKey, items, 3, keccak256("the receipted item"));
        assertEq(reg.verify(relayAddr, proof), 1);
        bytes32 salt = keccak256("salt");
        vm.prank(catcher);
        reg.commitSlash(reg.slashCommitment(catcher, relayAddr, proof, salt));
        vm.roll(block.number + 1);
        uint256 c0 = catcher.balance;
        vm.prank(catcher);
        reg.slash(relayAddr, proof, salt);
        assertEq(catcher.balance - c0, BOND / 2);
        assertEq(reg.totalBurned(), BOND / 2);
        assertEq(uint8(reg.relay(relayAddr).status), uint8(RelayRegistry.Status.Slashed));
        // (Y2) A second proof against the same relay reverts.
        bytes memory second = _equivocation(relayKey, 5, keccak256("a"), keccak256("b"));
        vm.expectRevert(RelayRegistry.NotActive.selector);
        reg.slash(relayAddr, second, salt);
    }

    function test_copied_slash_earns_nothing() public {
        bytes32[] memory items = _items(8, 2);
        bytes memory proof = _omission(relayKey, items, 0, keccak256("x"));
        bytes32 salt = keccak256("s");
        vm.prank(catcher);
        reg.commitSlash(reg.slashCommitment(catcher, relayAddr, proof, salt));
        vm.roll(block.number + 1);
        vm.prank(copier);
        reg.slash(relayAddr, proof, salt);
        assertEq(copier.balance, 0);
        assertEq(reg.totalBurned(), BOND);
        assertEq(reg.totalToCatchers(), 0);
        vm.prank(catcher);
        vm.expectRevert(RelayRegistry.NotActive.selector);
        reg.slash(relayAddr, proof, salt);
    }

    function test_commit_in_the_same_block_pays_nothing() public {
        bytes memory proof = _equivocation(relayKey, 4, keccak256("a"), keccak256("b"));
        bytes32 salt = keccak256("s");
        vm.startPrank(catcher);
        reg.commitSlash(reg.slashCommitment(catcher, relayAddr, proof, salt));
        reg.slash(relayAddr, proof, salt);
        vm.stopPrank();
        assertEq(catcher.balance, 0);
        assertEq(reg.totalBurned(), BOND);
    }

    function test_equivocation() public {
        assertEq(reg.verify(relayAddr, _equivocation(relayKey, 9, keccak256("a"), keccak256("b"))), 2);
        assertEq(reg.verify(relayAddr, _equivocation(relayKey, 9, keccak256("a"), keccak256("a"))), 0);
        // Two heads of different sizes are no equivocation: the proof binds one size to both.
        bytes memory p = abi.encode(
            uint8(2),
            uint64(9),
            keccak256("a"),
            _headSig(relayKey, 9, keccak256("a")),
            keccak256("b"),
            _headSig(relayKey, 10, keccak256("b"))
        );
        assertEq(reg.verify(relayAddr, p), 0);
    }

    /// (Y4) Proofs that don't verify: a forged key, a wrong sequence, the same item, a short path.
    function test_bad_proofs() public {
        bytes32[] memory items = _items(6, 3);
        bytes32 item = keccak256("receipted");
        assertEq(reg.verify(relayAddr, _omission(0xD00D, items, 2, item)), 0, "another key");
        // A receipt for seq 2 against the leaf at seq 3.
        uint64 size = 6;
        bytes32 root = _root(items);
        bytes memory wrongSeq = abi.encode(
            uint8(1),
            item,
            uint64(2),
            _receiptSig(relayKey, item, 2),
            size,
            root,
            _headSig(relayKey, size, root),
            items[3],
            _path(items, 3)
        );
        assertEq(reg.verify(relayAddr, wrongSeq), 0, "wrong seq");
        // The receipted item is the leaf: no omission.
        assertEq(reg.verify(relayAddr, _omission(relayKey, items, 2, items[2])), 0, "same item");
        // A receipt past the head.
        bytes memory past = abi.encode(
            uint8(1),
            item,
            uint64(6),
            _receiptSig(relayKey, item, 6),
            size,
            root,
            _headSig(relayKey, size, root),
            bytes32(0),
            _path(items, 6)
        );
        assertEq(reg.verify(relayAddr, past), 0, "seq >= size");
        // A path one level short (an inner node posing as the root).
        bytes32[] memory p = _path(items, 2);
        bytes32[] memory shortP = new bytes32[](p.length - 1);
        for (uint256 i; i < shortP.length; ++i) {
            shortP[i] = p[i];
        }
        bytes memory short_ = abi.encode(
            uint8(1),
            item,
            uint64(2),
            _receiptSig(relayKey, item, 2),
            size,
            root,
            _headSig(relayKey, size, root),
            items[2],
            shortP
        );
        assertEq(reg.verify(relayAddr, short_), 0, "short path");
        assertEq(reg.verify(relayAddr, hex"01"), 0, "too short");
        assertEq(reg.verify(relayAddr, abi.encode(uint8(3))), 0, "unknown kind");
        vm.expectRevert(RelayRegistry.BadProof.selector);
        reg.slash(relayAddr, wrongSeq, bytes32(0));
    }

    function test_leave_exit_after_the_delay_and_slash_while_leaving() public {
        vm.prank(owner);
        reg.leave(relayAddr);
        vm.warp(vm.getBlockTimestamp() + 7 days - 1);
        vm.prank(owner);
        vm.expectRevert(RelayRegistry.TooEarly.selector);
        reg.exit(relayAddr);
        // Still slashable while leaving.
        uint256 k2 = 0xCAFE;
        _register(k2, makeAddr("owner-2"));
        vm.prank(makeAddr("owner-2"));
        reg.leave(vm.addr(k2));
        reg.slash(vm.addr(k2), _equivocation(k2, 3, keccak256("a"), keccak256("b")), bytes32(0));
        vm.warp(vm.getBlockTimestamp() + 1);
        uint256 b0 = owner.balance;
        vm.prank(owner);
        reg.exit(relayAddr);
        assertEq(owner.balance - b0, BOND);
        bytes memory late = _equivocation(relayKey, 3, keccak256("a"), keccak256("b"));
        vm.expectRevert(RelayRegistry.NotActive.selector);
        reg.slash(relayAddr, late, bytes32(0));
        assertEq(reg.totalHeld() + reg.totalToCatchers() + reg.totalBurned() + reg.totalReturned(), reg.totalIn());
    }

    function test_register_refusals() public {
        uint256 k = 0xF00D;
        address o = makeAddr("o");
        vm.deal(o, 1 ether);
        bytes memory ks = _sig(k, keccak256(abi.encode(reg.REGISTER_TYPEHASH(), o)));
        RrRefuser c = new RrRefuser();
        vm.deal(address(c), 1 ether);
        vm.prank(address(c), o);
        vm.expectRevert(RelayRegistry.NotEoa.selector);
        reg.register{value: BOND}(vm.addr(k), ks);
        vm.prank(o, o);
        vm.expectRevert(RelayRegistry.BadBond.selector);
        reg.register{value: BOND - 1}(vm.addr(k), ks);
        // A key signed over another owner (a squatter replaying it) is refused.
        address squatter = makeAddr("squatter");
        vm.deal(squatter, 1 ether);
        vm.prank(squatter, squatter);
        vm.expectRevert(RelayRegistry.BadKey.selector);
        reg.register{value: BOND}(vm.addr(k), ks);
        vm.prank(o, o);
        reg.register{value: BOND}(vm.addr(k), ks);
        vm.prank(o, o);
        vm.expectRevert(RelayRegistry.Registered_.selector);
        reg.register{value: BOND}(vm.addr(k), ks);
        vm.prank(squatter);
        vm.expectRevert(RelayRegistry.NotOwner.selector);
        reg.leave(vm.addr(k));
    }

    function test_refused_push_is_owed() public {
        address o = owner;
        vm.prank(o);
        reg.leave(relayAddr);
        vm.warp(vm.getBlockTimestamp() + 7 days);
        vm.etch(o, address(new RrRefuser()).code);
        vm.prank(o);
        reg.exit(relayAddr);
        assertEq(reg.owed(o), BOND);
        assertEq(address(reg).balance, reg.totalHeld() + reg.totalBurned() + reg.totalOwed());
        address payable to = payable(makeAddr("to"));
        vm.prank(o);
        reg.withdraw(to);
        assertEq(to.balance, BOND);
    }

    /// Fuzz: any log size, any sequence and any receipted item other than the leaf verifies;
    /// one flipped path element never does.
    function testFuzz_merkle_paths(uint256 n, uint256 seq, uint256 flip, bytes32 item) public view {
        n = bound(n, 1, 70);
        seq = bound(seq, 0, n - 1);
        bytes32[] memory items = _items(n, n);
        if (item == items[seq]) item = ~item;
        bytes memory proof = _omission(relayKey, items, uint64(seq), item);
        assertEq(reg.verify(relayAddr, proof), 1);
        bytes32[] memory p = _path(items, seq);
        bytes32 root = _root(items);
        assertEq(reg.merkleRoot(items[seq], seq, p), root);
        if (p.length == 0) return;
        p[bound(flip, 0, p.length - 1)] ^= bytes32(uint256(1));
        assertTrue(reg.merkleRoot(items[seq], seq, p) != root);
    }

    function test_depth() public view {
        assertEq(reg.depthOf(1), 0);
        assertEq(reg.depthOf(2), 1);
        assertEq(reg.depthOf(3), 2);
        assertEq(reg.depthOf(4), 2);
        assertEq(reg.depthOf(5), 3);
        assertEq(reg.depthOf(type(uint64).max), 64);
    }
}

/// Registrations, leaves, exits, commits, honest and copied slashes and bad proofs (profile
/// `handlers`, fail_on_revert): Y1–Y4.
contract RrHandler is RrBase {
    uint256 internal constant MAX_KEYS = 48;
    uint256 internal constant KEY0 = 0xA000;
    /// Keys made so far; a key registers once, ever, so each registration uses a new one.
    uint256 public keyCount;
    mapping(address => uint256) public slashes;
    uint256 public maxPaid;
    uint256 public badAccepted;
    mapping(bytes32 => uint256) public calls;
    mapping(bytes32 => uint256) public noops;
    string[] public names;

    constructor() {
        reg = new RelayRegistry(BOND);
        for (; keyCount < 3; ++keyCount) {
            _register(KEY0 + keyCount, _ownerOf(keyCount));
        }
        string[6] memory n = ["register", "leave", "exit", "slash", "badProof", "warp"];
        for (uint256 i; i < 6; ++i) {
            names.push(n[i]);
        }
    }

    function registry() external view returns (RelayRegistry) {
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
    }

    function _ownerOf(uint256 i) internal pure returns (address) {
        return address(uint160(0x40000 + i));
    }

    function _findStatus(uint256 a, RelayRegistry.Status st) internal view returns (bool, uint256) {
        uint256 n = keyCount;
        for (uint256 k; k < n; ++k) {
            uint256 i = (a % n + k) % n;
            if (reg.relay(vm.addr(KEY0 + i)).status == st) return (true, i);
        }
        return (false, 0);
    }

    function _live(uint256 a) internal view returns (bool, uint256) {
        (bool ok, uint256 i) = _findStatus(a, RelayRegistry.Status.Active);
        if (ok) return (ok, i);
        return _findStatus(a, RelayRegistry.Status.Leaving);
    }

    function register(uint256) external {
        if (keyCount >= MAX_KEYS) return _hit("register", true);
        uint256 i = keyCount++;
        _register(KEY0 + i, _ownerOf(i));
        _hit("register", false);
    }

    function leave(uint256 a) external {
        (bool ok, uint256 i) = _findStatus(a, RelayRegistry.Status.Active);
        if (!ok) {
            if (keyCount >= MAX_KEYS) return _hit("leave", true);
            i = keyCount++;
            _register(KEY0 + i, _ownerOf(i));
        }
        vm.prank(_ownerOf(i));
        reg.leave(vm.addr(KEY0 + i));
        _hit("leave", false);
    }

    function exit(uint256 a) external {
        (bool ok, uint256 i) = _findStatus(a, RelayRegistry.Status.Leaving);
        if (!ok) {
            // None leaving: an active relay leaves first (a fresh one registers if none is active).
            (ok, i) = _findStatus(a, RelayRegistry.Status.Active);
            if (!ok) {
                if (keyCount >= MAX_KEYS) return _hit("exit", true);
                i = keyCount++;
                _register(KEY0 + i, _ownerOf(i));
            }
            vm.prank(_ownerOf(i));
            reg.leave(vm.addr(KEY0 + i));
        }
        uint256 due = uint256(reg.relay(vm.addr(KEY0 + i)).leftAt) + 7 days;
        if (vm.getBlockTimestamp() < due) vm.warp(due);
        vm.prank(_ownerOf(i));
        reg.exit(vm.addr(KEY0 + i));
        _hit("exit", false);
    }

    /// A valid proof, committed (then slashed a block later) or sent bare by a copier.
    function slash(uint256 a, uint256 n, bool committed) external {
        (bool ok, uint256 i) = _live(a);
        if (!ok) return _hit("slash", true);
        address r = vm.addr(KEY0 + i);
        bytes32[] memory items = _items(bound(n, 1, 9), a);
        bytes memory proof = n % 2 == 0
            ? _omission(KEY0 + i, items, uint64(n % items.length), keccak256(abi.encode("receipt", a)))
            : _equivocation(KEY0 + i, uint64(n), keccak256(abi.encode("a", a)), keccak256(abi.encode("b", a)));
        address c = address(uint160(0x50000 + (a % 64)));
        bytes32 salt = keccak256(abi.encode(a));
        if (committed) {
            vm.prank(c);
            reg.commitSlash(reg.slashCommitment(c, r, proof, salt));
            vm.roll(block.number + 1);
        }
        uint256 c0 = c.balance + reg.owed(c);
        vm.prank(c);
        reg.slash(r, proof, salt);
        uint256 got = c.balance + reg.owed(c) - c0;
        if (got > maxPaid) maxPaid = got;
        slashes[r]++;
        _hit("slash", false);
    }

    /// (Y4) A proof signed by another key, or a non-omission, must be refused.
    function badProof(uint256 a, uint256 n) external {
        (bool ok, uint256 i) = _live(a);
        if (!ok) return _hit("badProof", true);
        address r = vm.addr(KEY0 + i);
        bytes32[] memory items = _items(bound(n, 1, 9), a);
        uint64 seq = uint64(n % items.length);
        bytes memory proof = n % 2 == 0
            ? _omission(KEY0 + 100 + i, items, seq, keccak256("x")) // another key
            : _omission(KEY0 + i, items, seq, items[seq]); // the receipted item is the leaf
        try reg.slash(r, proof, bytes32(0)) {
            badAccepted++;
        } catch {}
        _hit("badProof", false);
    }

    function warp(uint256 s) external {
        vm.warp(vm.getBlockTimestamp() + bound(s, 1, 3 days));
        vm.roll(block.number + 1);
        _hit("warp", false);
    }
}

contract RrInvariants is Test {
    RrHandler internal h;

    function setUp() public {
        h = new RrHandler();
        targetContract(address(h));
        bytes4[] memory sel = new bytes4[](6);
        sel[0] = RrHandler.register.selector;
        sel[1] = RrHandler.leave.selector;
        sel[2] = RrHandler.exit.selector;
        sel[3] = RrHandler.slash.selector;
        sel[4] = RrHandler.badProof.selector;
        sel[5] = RrHandler.warp.selector;
        targetSelector(FuzzSelector({addr: address(h), selectors: sel}));
    }

    /// (Y1) held + to catchers + burned + returned == in; and the balance is held + burned + owed.
    function invariant_Y1_bonds() public view {
        RelayRegistry r = h.registry();
        assertEq(r.totalHeld() + r.totalToCatchers() + r.totalBurned() + r.totalReturned(), r.totalIn());
        assertEq(address(r).balance, r.totalHeld() + r.totalBurned() + r.totalOwed());
    }

    /// (Y2) At most one slash per relay; (Y3) a catcher's share <= 50%; (Y4) no bad proof passed.
    function invariant_Y2_Y3_Y4() public view {
        RelayRegistry r = h.registry();
        uint256 n = h.keyCount();
        for (uint256 i; i < n; ++i) {
            assertLe(h.slashes(h.keyAddr(i)), 1);
        }
        assertLe(h.maxPaid(), r.BOND() / 2);
        assertEq(h.badAccepted(), 0);
    }

    function afterInvariant() external {
        if (!vm.envOr("P00R_INV_STATS", false)) return;
        uint256 n = h.nameCount();
        for (uint256 i; i < n; ++i) {
            string memory act = h.names(i);
            bytes32 key = keccak256(bytes(act));
            vm.writeLine(
                "out/inv-stats.txt",
                string.concat("RrInvariants ", act, " ", vm.toString(h.calls(key)), " ", vm.toString(h.noops(key)))
            );
        }
    }
}
