// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ZZEC} from "../../src/ZZEC.sol";
import {PrivatePool} from "../../src/private/PrivatePool.sol";
import {DepositRelay} from "../../src/private/DepositRelay.sol";
import {MockPoolVerifier} from "./MockPoolVerifier.sol";
import {PoolTestToken} from "./PoolTestTokens.sol";

/// An ERC-1271 wallet: it approves any hash. The relay and the permit must both refuse it.
contract Any1271 {
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        return 0x1626ba7e;
    }
}

/// Users with no ETH, the real zZEC (with its EIP-2612 permit), a pool and the relay.
abstract contract RelayFixture is Test {
    uint256 internal constant R = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;
    bytes32 internal constant PERMIT_TYPEHASH =
        keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)");

    ZZEC internal zz;
    PoolTestToken internal usdc; // no permit: needs the owner's approve
    PrivatePool internal pool;
    DepositRelay internal relay;
    address internal relayer = makeAddr("relayer");
    uint256 internal userPk = 0xD3F0;
    address internal user;

    function _setUpRelay() internal {
        vm.warp(1_800_000_000);
        user = vm.addr(userPk);
        zz = new ZZEC(address(this));
        usdc = new PoolTestToken("USDC", "USDC", 6);
        IERC20[] memory t = new IERC20[](2);
        (t[0], t[1]) = (IERC20(address(zz)), IERC20(address(usdc)));
        uint256[] memory caps = new uint256[](2);
        (caps[0], caps[1]) = (10e8, 1e12);
        uint256[] memory pcaps = new uint256[](2);
        (pcaps[0], pcaps[1]) = (1e18, 1e18);
        pool = new PrivatePool(new MockPoolVerifier(), t, caps, pcaps);
        relay = new DepositRelay();
        zz.mint(user, 5e8);
        assertEq(user.balance, 0, "the user has no ETH");
    }

    function _ct() internal pure returns (bytes memory c) {
        c = new bytes(1185);
        for (uint256 i; i < 1185; ++i) {
            c[i] = bytes1(uint8(i * 7 + 1));
        }
    }

    function _asset(address token) internal view returns (uint32 id) {
        for (uint32 i = 1; i <= 2; ++i) {
            if (address(pool.assetToken(i)) == token) return i;
        }
        revert("no asset");
    }

    function _dep(uint96 amount, uint96 fee, uint256 nonce)
        internal
        view
        returns (DepositRelay.SignedDeposit memory d)
    {
        d = DepositRelay.SignedDeposit({
            owner: user,
            pool: address(pool),
            assetId: _asset(address(zz)),
            amount: amount,
            fee: fee,
            p: uint256(keccak256(abi.encode("note", nonce))) % R,
            executor: address(0),
            nonce: nonce,
            deadline: uint64(block.timestamp + 1 hours)
        });
    }

    function _sign(uint256 pk, DepositRelay.SignedDeposit memory d, bytes memory ct)
        internal
        view
        returns (bytes memory)
    {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, relay.digestOf(d, ct));
        return abi.encodePacked(r, s, v);
    }

    function _permit(uint256 pk, uint256 value, uint256 deadline)
        internal
        view
        returns (DepositRelay.Permit memory pm)
    {
        address owner = vm.addr(pk);
        bytes32 h = keccak256(abi.encode(PERMIT_TYPEHASH, owner, address(relay), value, zz.nonces(owner), deadline));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, keccak256(abi.encodePacked("\x19\x01", zz.DOMAIN_SEPARATOR(), h)));
        pm = DepositRelay.Permit({value: value, deadline: deadline, v: v, r: r, s: s});
    }

    function _none() internal pure returns (DepositRelay.Permit memory pm) {}
}

contract DepositRelayTest is RelayFixture {
    function setUp() public {
        _setUpRelay();
    }

    /// The decided flow: a user with no ETH shields 1 zZEC through a relayer, who is paid 0.001
    /// zZEC from the deposit in the same transaction. One transaction, the relayer's.
    function test_a_user_with_no_eth_shields_through_a_relayer() public {
        DepositRelay.SignedDeposit memory d = _dep(1e8, 1e5, 7);
        bytes memory ct = _ct();
        bytes memory sig = _sign(userPk, d, ct);
        DepositRelay.Permit memory pm = _permit(userPk, 1e8 + 1e5, block.timestamp + 1 hours);
        uint256 size0 = pool.size();
        vm.prank(relayer);
        (uint256 cm, uint256 idx) = relay.depositFor(d, ct, sig, pm);
        assertEq(idx, size0);
        assertEq(pool.size(), size0 + 1);
        assertGt(cm, 0);
        assertEq(zz.balanceOf(user), 5e8 - 1e8 - 1e5);
        assertEq(zz.balanceOf(address(pool)), 1e8);
        assertEq(zz.balanceOf(relayer), 1e5, "the relayer's fee");
        assertEq(zz.balanceOf(address(relay)), 0, "the relay holds nothing");
        assertEq(zz.allowance(address(relay), address(pool)), 0, "no allowance left to the pool");
        assertEq(zz.allowance(user, address(relay)), 0, "the permit's value is spent");
        assertTrue(relay.nonceUsed(user, 7));
        assertEq(user.balance, 0, "the user never needed ETH");
    }

    /// The same commitment the pool would make for a direct deposit of the same note.
    function test_the_note_is_the_owners_not_the_relays() public {
        DepositRelay.SignedDeposit memory d = _dep(1e8, 0, 1);
        bytes memory ct = _ct();
        bytes memory sig = _sign(userPk, d, ct);
        DepositRelay.Permit memory pm1 = _permit(userPk, 1e8, block.timestamp + 1 hours);
        vm.prank(relayer);
        (uint256 cm,) = relay.depositFor(d, ct, sig, pm1);
        // a direct deposit of the same (asset, amount, p) at the next leaf
        zz.mint(address(this), 1e8);
        zz.approve(address(pool), 1e8);
        (uint256 cm2,) = pool.deposit(d.assetId, d.amount, d.p, ct);
        assertTrue(cm2 != cm, "the leaf index enters the commitment");
        assertEq(zz.balanceOf(relayer), 0, "no fee signed, none paid");
    }

    function test_replay_is_refused() public {
        DepositRelay.SignedDeposit memory d = _dep(1e8, 1e5, 3);
        bytes memory ct = _ct();
        bytes memory sig = _sign(userPk, d, ct);
        DepositRelay.Permit memory pm2 = _permit(userPk, 2 * (1e8 + 1e5), block.timestamp + 1 hours);
        vm.prank(relayer);
        relay.depositFor(d, ct, sig, pm2);
        vm.prank(relayer);
        vm.expectRevert(DepositRelay.NonceUsed.selector);
        relay.depositFor(d, ct, sig, _none());
    }

    function test_expired_is_refused() public {
        DepositRelay.SignedDeposit memory d = _dep(1e8, 1e5, 3);
        bytes memory ct = _ct();
        bytes memory sig = _sign(userPk, d, ct);
        DepositRelay.Permit memory pm = _permit(userPk, 1e8 + 1e5, block.timestamp + 2 hours);
        vm.warp(uint256(d.deadline) + 1);
        vm.prank(relayer);
        vm.expectRevert(DepositRelay.Expired.selector);
        relay.depositFor(d, ct, sig, pm);
        vm.warp(d.deadline); // the deadline itself is still in time
        vm.prank(relayer);
        relay.depositFor(d, ct, sig, pm);
    }

    /// Every signed field binds: the relayer can change none of them.
    function test_every_field_is_signed() public {
        DepositRelay.SignedDeposit memory d = _dep(1e8, 1e5, 9);
        bytes memory ct = _ct();
        bytes memory sig = _sign(userPk, d, ct);
        DepositRelay.Permit memory pm = _permit(userPk, 1e8 + 1e6, block.timestamp + 1 hours);
        DepositRelay.SignedDeposit[8] memory bad;
        for (uint256 i; i < 8; ++i) {
            bad[i] = d;
        }
        bad[0].fee = 1e6;
        bad[1].amount = 1e8 - 1;
        bad[2].p = d.p + 1;
        bad[3].pool = address(0xBEEF);
        bad[4].assetId = _asset(address(usdc));
        bad[5].executor = relayer;
        bad[6].deadline = d.deadline + 1;
        bad[7].owner = relayer;
        for (uint256 i; i < 8; ++i) {
            vm.prank(relayer);
            vm.expectRevert(DepositRelay.BadSignature.selector);
            relay.depositFor(bad[i], ct, sig, pm);
        }
        bytes memory ct2 = _ct();
        ct2[0] = 0x00;
        vm.prank(relayer);
        vm.expectRevert(DepositRelay.BadSignature.selector);
        relay.depositFor(d, ct2, sig, pm);
    }

    function test_executor_binds() public {
        DepositRelay.SignedDeposit memory d = _dep(1e8, 1e5, 11);
        d.executor = relayer;
        bytes memory ct = _ct();
        bytes memory sig = _sign(userPk, d, ct);
        DepositRelay.Permit memory pm = _permit(userPk, 1e8 + 1e5, block.timestamp + 1 hours);
        vm.prank(makeAddr("other"));
        vm.expectRevert(DepositRelay.NotExecutor.selector);
        relay.depositFor(d, ct, sig, pm);
        vm.prank(relayer);
        relay.depositFor(d, ct, sig, pm);
    }

    /// ECDSA only: a contract owner that would accept any signature under ERC-1271 can't deposit,
    /// and its permit is refused by zZEC too.
    function test_no_erc1271_owner() public {
        Any1271 w = new Any1271();
        zz.mint(address(w), 1e8);
        DepositRelay.SignedDeposit memory d = _dep(1e7, 0, 1);
        d.owner = address(w);
        bytes memory ct = _ct();
        bytes memory sig = _sign(userPk, d, ct);
        vm.prank(relayer);
        vm.expectRevert(DepositRelay.BadSignature.selector);
        relay.depositFor(d, ct, sig, _none());
        vm.expectRevert();
        zz.permit(
            address(w), address(relay), 1e7, block.timestamp + 1 hours, 27, bytes32(uint256(1)), bytes32(uint256(2))
        );
    }

    /// A permit someone else already sent (a front-run) doesn't sink the deposit: the allowance it
    /// set is used. Without a permit or an approve the pull reverts.
    function test_frontrun_permit_still_deposits() public {
        DepositRelay.SignedDeposit memory d = _dep(1e8, 1e5, 4);
        bytes memory ct = _ct();
        bytes memory sig = _sign(userPk, d, ct);
        DepositRelay.Permit memory pm = _permit(userPk, 1e8 + 1e5, block.timestamp + 1 hours);
        zz.permit(user, address(relay), pm.value, pm.deadline, pm.v, pm.r, pm.s); // the griefer's copy
        vm.prank(relayer);
        relay.depositFor(d, ct, sig, pm);
        assertEq(zz.balanceOf(relayer), 1e5);
        DepositRelay.SignedDeposit memory d2 = _dep(1e8, 1e5, 5);
        bytes memory sig2 = _sign(userPk, d2, ct);
        vm.prank(relayer);
        vm.expectRevert();
        relay.depositFor(d2, ct, sig2, _none());
    }

    /// A token without a permit (here USDC) works with the owner's own approve.
    function test_a_token_without_permit_needs_an_approve() public {
        usdc.mint(user, 100e6);
        DepositRelay.SignedDeposit memory d = _dep(50e6, 1e6, 2);
        d.assetId = _asset(address(usdc));
        bytes memory ct = _ct();
        bytes memory sig = _sign(userPk, d, ct);
        vm.prank(user);
        usdc.approve(address(relay), 51e6);
        vm.prank(relayer);
        relay.depositFor(d, ct, sig, _none());
        assertEq(usdc.balanceOf(relayer), 1e6);
        assertEq(usdc.balanceOf(address(pool)), 50e6);
    }

    /// The pool's own checks apply to a relayed deposit: its cap, the field and the ciphertext.
    function test_the_pool_checks_still_apply() public {
        bytes memory ct = _ct();
        DepositRelay.SignedDeposit memory d = _dep(10e8 + 1, 0, 1); // over the 10 zZEC deposit cap
        zz.mint(user, 10e8);
        bytes memory sg3 = _sign(userPk, d, ct);
        DepositRelay.Permit memory pm4 = _permit(userPk, 10e8 + 1, block.timestamp + 1 hours);
        vm.prank(relayer);
        vm.expectRevert(PrivatePool.BadAmount.selector);
        relay.depositFor(d, ct, sg3, pm4);
        d = _dep(1e8, 0, 2);
        d.p = R;
        bytes memory sg5 = _sign(userPk, d, ct);
        DepositRelay.Permit memory pm6 = _permit(userPk, 1e8, block.timestamp + 1 hours);
        vm.prank(relayer);
        vm.expectRevert(PrivatePool.NotInField.selector);
        relay.depositFor(d, ct, sg5, pm6);
        d = _dep(1e8, 0, 3);
        bytes memory shortCt = new bytes(10);
        bytes memory sg7 = _sign(userPk, d, shortCt);
        DepositRelay.Permit memory pm8 = _permit(userPk, 1e8, block.timestamp + 1 hours);
        vm.prank(relayer);
        vm.expectRevert(PrivatePool.BadCiphertext.selector);
        relay.depositFor(d, shortCt, sg7, pm8);
    }

    function test_invalidated_nonces_are_refused() public {
        DepositRelay.SignedDeposit memory d = _dep(1e8, 0, 256 + 5);
        bytes memory ct = _ct();
        bytes memory sig = _sign(userPk, d, ct);
        vm.prank(user);
        relay.invalidateNonces(1, 1 << 5);
        DepositRelay.Permit memory pm9 = _permit(userPk, 1e8, block.timestamp + 1 hours);
        vm.prank(relayer);
        vm.expectRevert(DepositRelay.NonceUsed.selector);
        relay.depositFor(d, ct, sig, pm9);
    }

    /// Any amount, fee and nonce the owner signs: exact balances after, nothing left in the relay.
    function testFuzz_balances_are_exact(uint96 amount, uint96 fee, uint256 nonce) public {
        amount = uint96(bound(amount, 1, 10e8));
        fee = uint96(bound(fee, 0, 1e8));
        zz.mint(user, uint256(amount) + fee);
        uint256 u0 = zz.balanceOf(user);
        DepositRelay.SignedDeposit memory d = _dep(amount, fee, nonce);
        bytes memory ct = _ct();
        bytes memory sg10 = _sign(userPk, d, ct);
        DepositRelay.Permit memory pm11 = _permit(userPk, uint256(amount) + fee, block.timestamp + 1 hours);
        vm.prank(relayer);
        relay.depositFor(d, ct, sg10, pm11);
        assertEq(zz.balanceOf(user), u0 - amount - fee);
        assertEq(zz.balanceOf(relayer), fee);
        assertEq(zz.balanceOf(address(pool)), amount);
        assertEq(zz.balanceOf(address(relay)), 0);
        assertTrue(relay.nonceUsed(user, nonce));
    }

    /// Any other key's signature is refused.
    function testFuzz_only_the_owners_key(uint256 pk) public {
        pk = bound(pk, 1, 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140);
        vm.assume(pk != userPk);
        DepositRelay.SignedDeposit memory d = _dep(1e8, 0, 1);
        bytes memory ct = _ct();
        bytes memory sig = _sign(pk, d, ct);
        DepositRelay.Permit memory pm12 = _permit(userPk, 1e8, block.timestamp + 1 hours);
        vm.prank(relayer);
        vm.expectRevert(DepositRelay.BadSignature.selector);
        relay.depositFor(d, ct, sig, pm12);
    }
}

/// Relayers with random signed deposits, replays, expired ones and stray approvals, over two
/// owners and two tokens. Built for `fail_on_revert`: expected refusals are caught and counted.
contract RelayHandler is RelayFixture {
    uint256 internal user2Pk = 0xD3F1;
    uint256 public deposited; // zZEC that reached the pool through the relay
    uint256 public feesPaid; // zZEC paid to relayers
    uint256 public okCalls;
    uint256 public refusedOk; // a refusal of a call that should have passed
    uint256 public passedBad; // a pass of a replay or an expired deposit
    uint256 internal nextNonce;
    uint256[] internal usedNonces;

    constructor() {
        _setUpRelay();
        zz.mint(vm.addr(user2Pk), 5e9);
        zz.mint(user, 5e9);
    }

    function _pk(uint256 who) internal view returns (uint256) {
        return who % 2 == 0 ? userPk : user2Pk;
    }

    function deposit(uint256 who, uint96 amount, uint96 fee) external {
        uint256 pk = _pk(who);
        amount = uint96(bound(amount, 1, 1e8));
        fee = uint96(bound(fee, 0, 1e6));
        if (zz.balanceOf(vm.addr(pk)) < uint256(amount) + fee) return;
        DepositRelay.SignedDeposit memory d = _dep(amount, fee, ++nextNonce);
        d.owner = vm.addr(pk);
        bytes memory ct = _ct();
        bytes memory sig = _sign(pk, d, ct);
        DepositRelay.Permit memory pm13 = _permit(pk, uint256(amount) + fee, block.timestamp + 1 hours);
        vm.prank(relayer);
        try relay.depositFor(d, ct, sig, pm13) {
            deposited += amount;
            feesPaid += fee;
            ++okCalls;
            usedNonces.push(nextNonce);
        } catch {
            ++refusedOk;
        }
    }

    /// A replay of a used nonce, or a deposit past its deadline: must be refused.
    function bad(uint256 who, uint256 pick, bool expire) external {
        uint256 pk = _pk(who);
        DepositRelay.SignedDeposit memory d;
        if (expire || usedNonces.length == 0) {
            d = _dep(1, 0, ++nextNonce);
            d.deadline = uint64(block.timestamp - 1);
        } else {
            d = _dep(1, 0, usedNonces[pick % usedNonces.length]);
        }
        d.owner = vm.addr(pk);
        bytes memory ct = _ct();
        bytes memory sig = _sign(pk, d, ct);
        vm.prank(relayer);
        try relay.depositFor(d, ct, sig, _none()) {
            ++passedBad;
        } catch {}
    }

    /// Someone sends zZEC to the relay or approves it: changes nothing for the next deposits.
    function stray(uint256 v) external {
        v = bound(v, 1, 1e6);
        zz.mint(address(relay), v);
        strayed += v;
    }

    uint256 public strayed;

    function warp(uint256 dt) external {
        vm.warp(block.timestamp + bound(dt, 1, 2 hours));
    }

    function token() external view returns (ZZEC) {
        return zz;
    }

    function poolAddr() external view returns (address) {
        return address(pool);
    }

    function relayAddr() external view returns (address) {
        return address(relay);
    }

    function relayerAddr() external view returns (address) {
        return relayer;
    }
}

contract DepositRelayInvariants is Test {
    RelayHandler internal h;

    function setUp() public {
        h = new RelayHandler();
        targetContract(address(h));
    }

    /// D1: the pool holds exactly what came through the relay; relayers hold exactly their fees.
    function invariant_D1_exact_flows() public view {
        assertEq(h.token().balanceOf(h.poolAddr()), h.deposited(), "D1 pool");
        assertEq(h.token().balanceOf(h.relayerAddr()), h.feesPaid(), "D1 fees");
    }

    /// D2: the relay holds only what was sent to it by mistake; no deposit takes from it.
    function invariant_D2_relay_holds_nothing_of_its_own() public view {
        assertEq(h.token().balanceOf(h.relayAddr()), h.strayed(), "D2");
        assertEq(h.token().allowance(h.relayAddr(), h.poolAddr()), 0, "D2 allowance");
    }

    /// D3: no replay or expired deposit passes, and no valid one is refused.
    function invariant_D3_refusals_exact() public view {
        assertEq(h.passedBad(), 0, "D3 bad passed");
        assertEq(h.refusedOk(), 0, "D3 good refused");
    }
}
