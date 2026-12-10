// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {P00rHashlock} from "../src/P00rHashlock.sol";

contract HlToken is ERC20 {
    constructor() ERC20("zZEC", "zZEC") {}

    function decimals() public pure override returns (uint8) {
        return 8;
    }

    function mint(address to, uint256 a) external {
        _mint(to, a);
    }
}

/// An ERC-5564 announcer stand-in: emits the standard's event, as the singleton does, and counts.
contract HlAnnouncer {
    uint256 public count;

    event Announcement(
        uint256 indexed schemeId,
        address indexed stealthAddress,
        address indexed caller,
        bytes ephemeralPubKey,
        bytes metadata
    );

    function announce(uint256 schemeId, address stealth, bytes calldata epk, bytes calldata metadata) external {
        count++;
        emit Announcement(schemeId, stealth, msg.sender, epk, metadata);
    }
}

contract HlSwitch {
    bool public open = true;

    function set(bool o) external {
        open = o;
    }

    function isOpen(uint8 mask) external view returns (bool) {
        return mask != 1 || open;
    }
}

/// Refuses ETH: its pushes are owed instead.
contract HlRefuser {
    receive() external payable {
        revert("no");
    }
}

/// Two chains in one EVM: H on "L1" (id 1001) and H on "Base" (id 1002), switched by vm.chainId.
abstract contract HlBase is Test {
    uint64 internal constant L1 = 1001;
    uint64 internal constant BASE = 1002;
    uint256 internal constant GAP = 8 hours;
    uint256 internal constant F_SELF = 20 minutes;
    uint256 internal constant DECIDE = 10 minutes;
    uint256 internal constant TIP_MAX = 0.001 ether;
    HlToken internal tokL1;
    HlToken internal tokBase;
    HlAnnouncer internal ann;
    HlSwitch internal swL1;
    HlSwitch internal swBase;
    P00rHashlock internal hL1;
    P00rHashlock internal hBase;
    address internal gov = makeAddr("gov");
    uint256 internal userKey = 0xA11CE;
    address internal user;
    address internal bridger = makeAddr("bridger");
    address internal receiver = makeAddr("stealth-receiver");
    bytes32 internal constant S = keccak256("the preimage");

    function _cfg(HlToken t, HlSwitch sw, uint256 dst) internal view returns (P00rHashlock.Config memory c) {
        c.zzec = IERC20(address(t));
        c.announcer = address(ann);
        c.announcerCodehash = address(ann).codehash;
        c.entrySwitch = address(sw);
        c.governance = gov;
        c.capDelay = 2 days;
        c.dstChains = new uint256[](1);
        c.dstChains[0] = dst;
        c.gaps = new uint256[](1);
        c.gaps[0] = GAP;
        c.fSelf = F_SELF;
        c.decide = DECIDE;
        c.capMax = 100e8;
        c.initialCap = 10e8;
        c.maxOpen = 25e8;
        c.tipMax = TIP_MAX;
    }

    function setUp() public virtual {
        vm.warp(1_800_000_000);
        user = vm.addr(userKey);
        ann = new HlAnnouncer();
        tokL1 = new HlToken();
        tokBase = new HlToken();
        swL1 = new HlSwitch();
        swBase = new HlSwitch();
        vm.chainId(L1);
        hL1 = new P00rHashlock(_cfg(tokL1, swL1, BASE));
        vm.chainId(BASE);
        hBase = new P00rHashlock(_cfg(tokBase, swBase, L1));
        tokL1.mint(user, 1_000e8);
        tokBase.mint(bridger, 1_000e8);
        vm.prank(user);
        tokL1.approve(address(hL1), type(uint256).max);
        vm.prank(bridger);
        tokBase.approve(address(hBase), type(uint256).max);
        vm.deal(bridger, 10 ether);
    }

    function _order(uint256 nonce) internal view returns (P00rHashlock.Order memory o) {
        uint64 now_ = uint64(vm.getBlockTimestamp());
        o.srcChain = L1;
        o.dstChain = BASE;
        o.user = user;
        o.bridger = bridger;
        o.amountIn = 1e8;
        o.amountOut = 0.999e8;
        o.dropWei = 0.0005 ether;
        o.tipWei = 0.0001 ether;
        o.hash = sha256(abi.encodePacked(S));
        o.receiver = receiver;
        o.ephemeralPubKey = hex"02aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
        o.viewTag = 0x5a;
        o.t2 = now_ + 6 hours;
        o.t1 = o.t2 + uint64(GAP);
        o.exclusiveUntil = now_ + 30 minutes;
        o.lockBy = now_ + 10 minutes;
        o.nonce = nonce;
    }

    function _sign(P00rHashlock.Order memory o) internal returns (bytes memory) {
        vm.chainId(L1);
        (uint8 v, bytes32 r, bytes32 s_) = vm.sign(userKey, hL1.lockDigest(o));
        return abi.encodePacked(r, s_, v);
    }

    function _lock(P00rHashlock.Order memory o) internal returns (bytes32 id) {
        vm.chainId(L1);
        vm.prank(user);
        id = hL1.lock(o);
    }

    function _fill(P00rHashlock.Order memory o) internal returns (bytes32 id) {
        vm.chainId(BASE);
        vm.prank(bridger);
        id = hBase.fill{value: uint256(o.dropWei) + o.tipWei}(o);
    }
}

contract P00rHashlockTest is HlBase {
    address internal relayer = makeAddr("relayer");

    /// The happy path: lock on L1, fill on Base, a relayer releases (receiver paid, tip to the
    /// relayer, announced), anyone claims on L1 for the bridger. One id on both chains.
    function test_round_trip_pays_every_order_field() public {
        P00rHashlock.Order memory o = _order(1);
        bytes32 id = _lock(o);
        assertEq(_fill(o), id);
        assertEq(hL1.openLocks(), 1e8);
        vm.chainId(BASE);
        vm.expectEmit(address(ann));
        emit HlAnnouncer.Announcement(1, receiver, address(hBase), o.ephemeralPubKey, abi.encodePacked(uint8(0x5a)));
        vm.prank(relayer);
        hBase.release(o, S);
        assertEq(tokBase.balanceOf(receiver), o.amountOut);
        assertEq(receiver.balance, o.dropWei);
        assertEq(relayer.balance, o.tipWei, "the tip goes to the caller");
        assertEq(ann.count(), 1);
        vm.chainId(L1);
        vm.prank(makeAddr("anyone"));
        hL1.claim(o, S);
        assertEq(tokL1.balanceOf(bridger), o.amountIn, "claim pays o.bridger whoever calls");
        assertEq(uint8(hL1.state(id)), uint8(P00rHashlock.State.Claimed));
        assertEq(uint8(hBase.state(id)), uint8(P00rHashlock.State.Released));
        assertEq(hL1.openLocks(), 0);
    }

    /// (H3, R9) A copier of `s` can take only the tip: every other payee is an order field.
    function testFuzz_copier_takes_only_the_tip(uint160 seed) public {
        address copier = address(uint160(bound(seed, 0x30000, 0x3ffff))); // plain EOAs, none an order field
        P00rHashlock.Order memory o = _order(2);
        _lock(o);
        _fill(o);
        vm.chainId(BASE);
        uint256 before = copier.balance;
        vm.prank(copier);
        hBase.release(o, S);
        assertEq(copier.balance - before, o.tipWei);
        assertEq(tokBase.balanceOf(copier), 0);
        vm.chainId(L1);
        vm.prank(copier);
        hL1.claim(o, S);
        assertEq(tokL1.balanceOf(copier), 0);
        assertLe(o.tipWei, hBase.TIP_MAX());
    }

    function test_lock_with_sig_by_anyone_and_nonce_once() public {
        P00rHashlock.Order memory o = _order(7);
        bytes memory sig = _sign(o);
        vm.prank(bridger);
        bytes32 id = hL1.lockWithSig(o, sig);
        assertEq(uint8(hL1.state(id)), uint8(P00rHashlock.State.Locked));
        // The same nonce in another order is refused.
        P00rHashlock.Order memory o2 = _order(7);
        o2.amountIn = 2e8;
        bytes memory sig2 = _sign(o2);
        vm.expectRevert(P00rHashlock.NonceUsed.selector);
        hL1.lockWithSig(o2, sig2);
        // A signature by someone else, or over another order, is refused.
        P00rHashlock.Order memory o3 = _order(8);
        vm.expectRevert(P00rHashlock.BadSignature.selector);
        hL1.lockWithSig(o3, sig);
        // A cancelled nonce can't lock.
        vm.prank(user);
        hL1.invalidateNonces(0, 1 << 9);
        P00rHashlock.Order memory o4 = _order(9);
        bytes memory sig4 = _sign(o4);
        vm.expectRevert(P00rHashlock.NonceUsed.selector);
        hL1.lockWithSig(o4, sig4);
    }

    /// Item 77: a lock after the signed `lockBy` reverts, by the user or by anyone holding the
    /// signature; at `lockBy` itself it still locks.
    function test_lock_after_lock_by_refused() public {
        P00rHashlock.Order memory o = _order(11);
        bytes memory sig = _sign(o);
        vm.warp(uint256(o.lockBy) + 1);
        vm.prank(bridger);
        vm.expectRevert(P00rHashlock.TooLate.selector);
        hL1.lockWithSig(o, sig);
        vm.prank(user);
        vm.expectRevert(P00rHashlock.TooLate.selector);
        hL1.lock(o);
        // The nonce is still free: the user may sign a fresh order with it.
        assertFalse(hL1.nonceUsed(user, 11));
        vm.warp(o.lockBy);
        vm.prank(bridger);
        bytes32 id = hL1.lockWithSig(o, sig);
        assertEq(uint8(hL1.state(id)), uint8(P00rHashlock.State.Locked));
    }

    /// `lockBy` is signed: changing it breaks the signature.
    function test_lock_by_is_signed() public {
        P00rHashlock.Order memory o = _order(12);
        bytes memory sig = _sign(o);
        o.lockBy += 1 hours;
        vm.expectRevert(P00rHashlock.BadSignature.selector);
        hL1.lockWithSig(o, sig);
    }

    /// The lock digest from the type string alone (as `eth_signTypedData_v4` builds it), so the
    /// contract's type hash and field order are checked too.
    function test_lock_digest_matches_the_type_string() public {
        P00rHashlock.Order memory o = _order(13);
        bytes32 th = keccak256(
            "Order(uint64 srcChain,uint64 dstChain,address user,address bridger,uint96 amountIn,uint96 amountOut,uint96 dropWei,uint96 tipWei,bytes32 hash,address receiver,bytes ephemeralPubKey,uint8 viewTag,uint64 t1,uint64 t2,uint64 exclusiveUntil,uint64 lockBy,uint256 nonce)"
        );
        assertEq(hL1.ORDER_TYPEHASH(), th);
        bytes32 sh = keccak256(
            bytes.concat(
                abi.encode(th, o.srcChain, o.dstChain, o.user, o.bridger, o.amountIn, o.amountOut, o.dropWei),
                abi.encode(
                    o.tipWei,
                    o.hash,
                    o.receiver,
                    keccak256(o.ephemeralPubKey),
                    o.viewTag,
                    o.t1,
                    o.t2,
                    o.exclusiveUntil,
                    o.lockBy,
                    o.nonce
                )
            )
        );
        bytes32 ds = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("P00rHashlock"),
                keccak256("0.0.11"),
                block.chainid,
                address(hL1)
            )
        );
        assertEq(hL1.lockDigest(o), keccak256(abi.encodePacked("\x19\x01", ds, sh)));
    }

    /// Fuzz: a lock at `t` passes iff t <= lockBy (all else valid).
    function testFuzz_lock_by(uint256 lockBy, uint256 t) public {
        P00rHashlock.Order memory o = _order(14);
        uint256 now_ = vm.getBlockTimestamp();
        o.lockBy = uint64(bound(lockBy, now_, now_ + 2 hours));
        t = bound(t, now_, now_ + 3 hours);
        vm.warp(t);
        vm.chainId(L1);
        vm.prank(user);
        if (t > o.lockBy) vm.expectRevert(P00rHashlock.TooLate.selector);
        else if (uint256(o.t2) <= t) vm.expectRevert(P00rHashlock.BadTimes.selector);
        hL1.lock(o);
    }

    /// The timelocks: t1 − t2 ≥ GAP at the lock, t2 − now ≥ DECIDE + F_SELF at the fill; claim
    /// and release before their deadline, refund and reclaim from it.
    function test_timelocks_and_the_exits() public {
        P00rHashlock.Order memory o = _order(3);
        o.t1 = o.t2 + uint64(GAP) - 1;
        vm.chainId(L1);
        vm.prank(user);
        vm.expectRevert(P00rHashlock.BadTimes.selector);
        hL1.lock(o);
        o = _order(3);
        _lock(o);
        vm.warp(uint256(o.t2) - DECIDE - F_SELF + 1);
        vm.chainId(BASE);
        vm.prank(bridger);
        vm.expectRevert(P00rHashlock.BadTimes.selector);
        hBase.fill{value: uint256(o.dropWei) + o.tipWei}(o);
        vm.warp(uint256(o.t2) - DECIDE - F_SELF);
        _fill(o);
        // Nobody reveals: reclaim at t2 pays the bridger, refund at t1 pays the user.
        vm.chainId(BASE);
        vm.expectRevert(P00rHashlock.TooEarly.selector);
        hBase.reclaim(o);
        vm.warp(o.t2);
        vm.expectRevert(P00rHashlock.TooLate.selector);
        hBase.release(o, S);
        uint256 b0 = bridger.balance;
        hBase.reclaim(o);
        assertEq(bridger.balance - b0, uint256(o.dropWei) + o.tipWei);
        assertEq(tokBase.balanceOf(bridger), 1_000e8);
        vm.chainId(L1);
        vm.expectRevert(P00rHashlock.TooEarly.selector);
        hL1.refund(o);
        vm.warp(o.t1);
        vm.expectRevert(P00rHashlock.TooLate.selector);
        hL1.claim(o, S);
        hL1.refund(o);
        assertEq(tokL1.balanceOf(user), 1_000e8);
        // (H2) Each side ended once.
        vm.expectRevert(P00rHashlock.BadState.selector);
        hL1.refund(o);
        vm.chainId(BASE);
        vm.expectRevert(P00rHashlock.BadState.selector);
        hBase.reclaim(o);
    }

    function test_exclusive_window_then_open() public {
        P00rHashlock.Order memory o = _order(4);
        _lock(o);
        address other = makeAddr("other-filler");
        tokBase.mint(other, 10e8);
        vm.deal(other, 1 ether);
        vm.chainId(BASE);
        vm.startPrank(other);
        tokBase.approve(address(hBase), type(uint256).max);
        vm.expectRevert(P00rHashlock.NotBridger.selector);
        hBase.fill{value: uint256(o.dropWei) + o.tipWei}(o);
        vm.warp(o.exclusiveUntil);
        hBase.fill{value: uint256(o.dropWei) + o.tipWei}(o);
        vm.stopPrank();
        // R9: a reclaim still pays o.bridger, not the filler.
        vm.warp(o.t2);
        hBase.reclaim(o);
        assertEq(tokBase.balanceOf(bridger), 1_000e8 + o.amountOut);
    }

    function test_caps_open_sum_and_the_ramp() public {
        P00rHashlock.Order memory o = _order(5);
        o.amountIn = 10e8 + 1;
        vm.chainId(L1);
        vm.prank(user);
        vm.expectRevert(P00rHashlock.AboveCap.selector);
        hL1.lock(o);
        // (H1) Σ open locks <= MAX_OPEN (25 zZEC): two of 10 pass, a third of 10 does not.
        for (uint256 i; i < 2; ++i) {
            o = _order(10 + i);
            o.amountIn = 10e8;
            _lock(o);
        }
        o = _order(12);
        o.amountIn = 10e8;
        vm.prank(user);
        vm.expectRevert(P00rHashlock.OpenFull.selector);
        hL1.lock(o);
        // The ramp: only governance, only up, at most 10x, after the delay.
        vm.expectRevert(P00rHashlock.NotGovernance.selector);
        hL1.queueCap(20e8);
        vm.startPrank(gov);
        vm.expectRevert(P00rHashlock.BadCap.selector);
        hL1.queueCap(10e8);
        vm.expectRevert(P00rHashlock.BadCap.selector);
        hL1.queueCap(101e8);
        hL1.queueCap(20e8);
        vm.stopPrank();
        vm.expectRevert(P00rHashlock.TooEarly.selector);
        hL1.executeCap();
        vm.warp(vm.getBlockTimestamp() + 2 days);
        hL1.executeCap();
        assertEq(hL1.fillCap(), 20e8);
    }

    /// The switch gates lock and fill only; claim, refund, release and reclaim always run.
    function test_switch_gates_entries_only() public {
        P00rHashlock.Order memory o = _order(6);
        _lock(o);
        _fill(o);
        swL1.set(false);
        swBase.set(false);
        P00rHashlock.Order memory o2 = _order(60);
        vm.chainId(L1);
        vm.prank(user);
        vm.expectRevert(P00rHashlock.EntriesPaused.selector);
        hL1.lock(o2);
        vm.chainId(BASE);
        vm.prank(bridger);
        vm.expectRevert(P00rHashlock.EntriesPaused.selector);
        hBase.fill{value: uint256(o.dropWei) + o.tipWei}(o2);
        hBase.release(o, S);
        vm.chainId(L1);
        hL1.claim(o, S);
    }

    function test_refusals() public {
        P00rHashlock.Order memory o = _order(20);
        vm.chainId(BASE); // a lock on the wrong chain
        vm.prank(user);
        vm.expectRevert(P00rHashlock.BadRoute.selector);
        hBase.lock(o);
        vm.chainId(L1);
        vm.prank(bridger);
        vm.expectRevert(P00rHashlock.NotUser.selector);
        hL1.lock(o);
        o.tipWei = uint96(TIP_MAX + 1);
        vm.prank(user);
        vm.expectRevert(P00rHashlock.BadOrder.selector);
        hL1.lock(o);
        o = _order(21);
        _lock(o);
        vm.chainId(BASE);
        vm.prank(bridger);
        vm.expectRevert(P00rHashlock.BadValue.selector);
        hBase.fill{value: o.dropWei}(o);
        _fill(o);
        vm.expectRevert(P00rHashlock.BadPreimage.selector);
        hBase.release(o, keccak256("wrong"));
        vm.chainId(L1);
        vm.expectRevert(P00rHashlock.BadPreimage.selector);
        hL1.claim(o, keccak256("wrong"));
    }

    function test_refused_push_is_owed() public {
        HlRefuser r = new HlRefuser();
        P00rHashlock.Order memory o = _order(30);
        o.receiver = address(r);
        _lock(o);
        _fill(o);
        vm.chainId(BASE);
        vm.prank(relayer);
        hBase.release(o, S);
        assertEq(hBase.owedEth(address(r)), o.dropWei);
        assertEq(hBase.totalOwedEth(), o.dropWei);
        assertEq(tokBase.balanceOf(address(r)), o.amountOut);
    }

    /// Fuzz over the timelocks: a lock passes iff t2 is ahead and t1 − t2 >= GAP; a fill iff
    /// t2 − now >= DECIDE + F_SELF.
    function testFuzz_timelocks(uint256 life, uint256 gap, uint256 wait) public {
        P00rHashlock.Order memory o = _order(40);
        life = bound(life, 0, 3 days);
        gap = bound(gap, 0, 2 * GAP);
        o.t2 = uint64(vm.getBlockTimestamp() + life);
        o.t1 = o.t2 + uint64(gap);
        vm.chainId(L1);
        vm.prank(user);
        if (life == 0 || gap < GAP) {
            vm.expectRevert(P00rHashlock.BadTimes.selector);
            hL1.lock(o);
            return;
        }
        hL1.lock(o);
        wait = bound(wait, 0, life);
        vm.warp(vm.getBlockTimestamp() + wait);
        vm.chainId(BASE);
        vm.prank(bridger);
        if (life - wait < DECIDE + F_SELF) vm.expectRevert(P00rHashlock.BadTimes.selector);
        hBase.fill{value: uint256(o.dropWei) + o.tipWei}(o);
    }

    /// An announcer that reverts never blocks a release.
    function test_failing_announcer_does_not_block() public {
        vm.etch(address(ann), address(new HlRefuser()).code);
        P00rHashlock.Order memory o = _order(41);
        _lock(o);
        _fill(o);
        vm.chainId(BASE);
        vm.prank(relayer);
        hBase.release(o, S);
        assertEq(tokBase.balanceOf(receiver), o.amountOut);
    }

    /// A copier of `s` can't starve the announcement (or a push) with a tight gas limit: at every
    /// limit a release either reverts or announces and pays in full.
    function test_starved_release_reverts() public {
        P00rHashlock.Order memory o = _order(42);
        _lock(o);
        _fill(o);
        vm.chainId(BASE);
        bool released;
        for (uint256 g = 60_000; g < 500_000; g += 2_000) {
            vm.prank(relayer);
            try hBase.release{gas: g}(o, S) {
                released = true;
                break;
            } catch {}
        }
        assertTrue(released);
        assertEq(ann.count(), 1, "announced");
        assertEq(receiver.balance, o.dropWei, "pushed, not owed");
        assertEq(hBase.totalOwedEth(), 0);
    }

    function test_constructor_refusals() public {
        vm.chainId(L1);
        P00rHashlock.Config memory c = _cfg(tokL1, swL1, BASE);
        c.announcerCodehash = keccak256("another");
        vm.expectRevert(P00rHashlock.BadConfig.selector);
        new P00rHashlock(c);
        c = _cfg(tokL1, swL1, L1); // a route to itself
        vm.expectRevert(P00rHashlock.BadConfig.selector);
        new P00rHashlock(c);
        c = _cfg(tokL1, swL1, BASE);
        c.initialCap = c.capMax + 1;
        vm.expectRevert(P00rHashlock.BadConfig.selector);
        new P00rHashlock(c);
    }
}

/// Random orders, locks, fills, releases, claims, refunds and reclaims across both chains and
/// time (profile `handlers`, fail_on_revert): H1–H3.
contract HlHandler is HlBase {
    P00rHashlock.Order[] internal orders;
    mapping(bytes32 => uint256) public endsSrc;
    mapping(bytes32 => uint256) public endsDst;
    uint256 public payeeViolations;
    uint256 public capViolations;
    uint256 internal nextNonce = 1000;
    mapping(bytes32 => uint256) public calls;
    mapping(bytes32 => uint256) public noops;
    string[] public names;
    address internal constant RELAYERS = address(0x20000);

    constructor() {
        setUp();
        string[7] memory n = ["lock", "fill", "release", "claim", "refund", "reclaim", "warp"];
        for (uint256 i; i < 7; ++i) {
            names.push(n[i]);
        }
    }

    function nameCount() external view returns (uint256) {
        return names.length;
    }

    function orderCount() external view returns (uint256) {
        return orders.length;
    }

    function idAt(uint256 i) external view returns (bytes32) {
        return keccak256(abi.encode(orders[i]));
    }

    function locks() external view returns (P00rHashlock, P00rHashlock, HlToken, HlToken) {
        return (hL1, hBase, tokL1, tokBase);
    }

    function _hit(string memory n, bool noop) internal {
        calls[keccak256(bytes(n))]++;
        if (noop) noops[keccak256(bytes(n))]++;
    }

    /// The first order from `i` on whose state on `h` is `st` and that is still in time for the
    /// action: `by` 0 = any time, 1 = fillable (t2 − now >= DECIDE + F_SELF), 2 = before t2,
    /// 3 = before t1 (found = false if none).
    function _find(uint256 i, P00rHashlock h, P00rHashlock.State st, uint256 by)
        internal
        view
        returns (bool found, P00rHashlock.Order memory o, bytes32 id)
    {
        uint256 n = orders.length;
        uint256 t = vm.getBlockTimestamp();
        for (uint256 k; k < n; ++k) {
            o = orders[(i % n + k) % n];
            if (by == 1 && o.t2 < t + DECIDE + F_SELF) continue;
            if (by == 2 && t >= o.t2) continue;
            if (by == 3 && t >= o.t1) continue;
            id = keccak256(abi.encode(o));
            if (h.state(id) == st) return (true, o, id);
        }
    }

    /// A fresh 1-zZEC order locked now (and filled if `filled`), for an action that found none.
    function _prepare(bool filled) internal returns (bool ok, P00rHashlock.Order memory o, bytes32 id) {
        vm.chainId(L1);
        if (hL1.openLocks() + 1e8 > hL1.MAX_OPEN()) return (false, o, id);
        o = _order(nextNonce++);
        vm.prank(user);
        id = hL1.lock(o);
        orders.push(o);
        if (filled) {
            vm.chainId(BASE);
            vm.prank(bridger);
            hBase.fill{value: uint256(o.dropWei) + o.tipWei}(o);
        }
        ok = true;
    }

    function lock(uint256 amount, uint256 life) external {
        P00rHashlock.Order memory o = _order(nextNonce++);
        o.amountIn = uint96(bound(amount, 1, 10e8));
        o.amountOut = o.amountIn;
        o.t2 = uint64(vm.getBlockTimestamp() + bound(life, DECIDE + F_SELF + 1 hours, 2 days));
        o.t1 = o.t2 + uint64(GAP);
        vm.chainId(L1);
        if (hL1.openLocks() + o.amountIn > hL1.MAX_OPEN()) {
            // (H1) The cap must refuse it.
            vm.prank(user);
            try hL1.lock(o) {
                capViolations++;
            } catch {}
            return _hit("lock", false);
        }
        vm.prank(user);
        hL1.lock(o);
        orders.push(o);
        _hit("lock", false);
    }

    function fill(uint256 i) external {
        vm.chainId(BASE);
        (bool ok, P00rHashlock.Order memory o,) = _find(i, hBase, P00rHashlock.State.None, 1);
        if (!ok) {
            (ok, o,) = _prepare(false);
            if (!ok) return _hit("fill", true);
            vm.chainId(BASE);
        }
        vm.prank(bridger);
        hBase.fill{value: uint256(o.dropWei) + o.tipWei}(o);
        _hit("fill", false);
    }

    function release(uint256 i, uint256 caller) external {
        vm.chainId(BASE);
        (bool ok, P00rHashlock.Order memory o, bytes32 id) = _find(i, hBase, P00rHashlock.State.Filled, 2);
        if (!ok) {
            (ok, o, id) = _prepare(true);
            if (!ok) return _hit("release", true);
            vm.chainId(BASE);
        }
        address c = address(uint160(bound(caller, uint160(RELAYERS), uint160(RELAYERS) + 0xffff)));
        uint256 r0 = tokBase.balanceOf(o.receiver);
        uint256 d0 = o.receiver.balance;
        uint256 c0 = c.balance;
        vm.prank(c);
        hBase.release(o, S);
        if (tokBase.balanceOf(o.receiver) - r0 != o.amountOut || o.receiver.balance - d0 != o.dropWei) {
            payeeViolations++;
        }
        if (c.balance - c0 != o.tipWei || tokBase.balanceOf(c) != 0) payeeViolations++;
        endsDst[id]++;
        _hit("release", false);
    }

    function claim(uint256 i, uint256 caller) external {
        vm.chainId(L1);
        (bool ok, P00rHashlock.Order memory o, bytes32 id) = _find(i, hL1, P00rHashlock.State.Locked, 3);
        if (!ok) {
            (ok, o, id) = _prepare(false);
            if (!ok) return _hit("claim", true);
        }
        address c = address(uint160(bound(caller, uint160(RELAYERS), uint160(RELAYERS) + 0xffff)));
        uint256 b0 = tokL1.balanceOf(o.bridger);
        vm.prank(c);
        hL1.claim(o, S);
        if (tokL1.balanceOf(o.bridger) - b0 != o.amountIn || tokL1.balanceOf(c) != 0) payeeViolations++;
        endsSrc[id]++;
        _hit("claim", false);
    }

    function refund(uint256 i) external {
        vm.chainId(L1);
        (bool ok, P00rHashlock.Order memory o, bytes32 id) = _find(i, hL1, P00rHashlock.State.Locked, 0);
        if (!ok) {
            (ok, o, id) = _prepare(false);
            if (!ok) return _hit("refund", true);
        }
        if (vm.getBlockTimestamp() < o.t1) vm.warp(o.t1);
        uint256 u0 = tokL1.balanceOf(o.user);
        hL1.refund(o);
        if (tokL1.balanceOf(o.user) - u0 != o.amountIn) payeeViolations++;
        endsSrc[id]++;
        _hit("refund", false);
    }

    function reclaim(uint256 i) external {
        vm.chainId(BASE);
        (bool ok, P00rHashlock.Order memory o, bytes32 id) = _find(i, hBase, P00rHashlock.State.Filled, 0);
        if (!ok) {
            (ok, o, id) = _prepare(true);
            if (!ok) return _hit("reclaim", true);
            vm.chainId(BASE);
        }
        if (vm.getBlockTimestamp() < o.t2) vm.warp(o.t2);
        uint256 b0 = tokBase.balanceOf(o.bridger);
        uint256 e0 = o.bridger.balance;
        hBase.reclaim(o);
        if (tokBase.balanceOf(o.bridger) - b0 != o.amountOut || o.bridger.balance - e0 != uint256(o.dropWei) + o.tipWei)
        {
            payeeViolations++;
        }
        endsDst[id]++;
        _hit("reclaim", false);
    }

    function warp(uint256 secs) external {
        vm.warp(vm.getBlockTimestamp() + bound(secs, 1 minutes, 12 hours));
        _hit("warp", false);
    }
}

contract HlInvariants is Test {
    HlHandler internal h;

    function setUp() public {
        h = new HlHandler();
        targetContract(address(h));
        bytes4[] memory sel = new bytes4[](7);
        sel[0] = HlHandler.lock.selector;
        sel[1] = HlHandler.fill.selector;
        sel[2] = HlHandler.release.selector;
        sel[3] = HlHandler.claim.selector;
        sel[4] = HlHandler.refund.selector;
        sel[5] = HlHandler.reclaim.selector;
        sel[6] = HlHandler.warp.selector;
        targetSelector(FuzzSelector({addr: address(h), selectors: sel}));
    }

    /// (H1) Σ open locks <= MAX_OPEN; the token each side holds equals its open sum, and the
    /// destination's ETH equals its open drops and tips plus what it owes.
    function invariant_H1_open_bounded_and_held() public view {
        (P00rHashlock src, P00rHashlock dst, HlToken ts, HlToken td) = h.locks();
        assertLe(src.openLocks(), src.MAX_OPEN());
        assertEq(h.capViolations(), 0);
        assertEq(ts.balanceOf(address(src)), src.openLocks());
        assertEq(td.balanceOf(address(dst)), dst.openFillsZzec());
        assertEq(address(dst).balance, dst.openFillsWei() + dst.totalOwedEth());
    }

    /// (H2) Each order ends at most once per side; (H3) every payee was the order's field, and a
    /// caller got the tip only.
    function invariant_H2_H3_ends_and_payees() public view {
        assertEq(h.payeeViolations(), 0);
        uint256 n = h.orderCount();
        for (uint256 i; i < n; ++i) {
            bytes32 id = h.idAt(i);
            assertLe(h.endsSrc(id), 1);
            assertLe(h.endsDst(id), 1);
        }
    }

    function afterInvariant() external {
        if (!vm.envOr("P00R_INV_STATS", false)) return;
        uint256 n = h.nameCount();
        for (uint256 i; i < n; ++i) {
            string memory act = h.names(i);
            bytes32 key = keccak256(bytes(act));
            vm.writeLine(
                "out/inv-stats.txt",
                string.concat("HlInvariants ", act, " ", vm.toString(h.calls(key)), " ", vm.toString(h.noops(key)))
            );
        }
    }
}
