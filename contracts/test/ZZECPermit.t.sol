// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {ERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {ZZEC} from "../src/ZZEC.sol";

/// A contract wallet that accepts any signature under ERC-1271. zZEC's permit must refuse it.
contract Wallet1271 {
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        return 0x1626ba7e;
    }
}

/// EIP-2612 on the mainnet zZEC (decided 2026-11-29; spec v0.11.1 item 107): OpenZeppelin's
/// `ERC20Permit`, ECDSA only.
abstract contract PermitFixture is Test {
    bytes32 internal constant PERMIT_TYPEHASH =
        keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)");
    uint256 internal constant N_HALF = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
    uint256 internal constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    ZZEC internal z;
    address internal minter = makeAddr("minter");

    function _digest(address owner, address spender, uint256 value, uint256 nonce, uint256 deadline)
        internal
        view
        returns (bytes32)
    {
        bytes32 h = keccak256(abi.encode(PERMIT_TYPEHASH, owner, spender, value, nonce, deadline));
        return keccak256(abi.encodePacked("\x19\x01", z.DOMAIN_SEPARATOR(), h));
    }

    function _sign(uint256 pk, address spender, uint256 value, uint256 deadline)
        internal
        view
        returns (uint8 v, bytes32 r, bytes32 s)
    {
        address owner = vm.addr(pk);
        return vm.sign(pk, _digest(owner, spender, value, z.nonces(owner), deadline));
    }
}

contract ZZECPermitTest is PermitFixture {
    uint256 internal pk = 0xA11CE;
    address internal owner;
    address internal spender = makeAddr("relay");

    function setUp() public {
        vm.warp(1_800_000_000);
        z = new ZZEC(minter);
        owner = vm.addr(pk);
        vm.prank(minter);
        z.mint(owner, 10e8);
    }

    function test_domain_is_zzec_version_1_on_this_chain() public view {
        (, string memory name, string memory version, uint256 chainId, address vc,,) = z.eip712Domain();
        assertEq(name, "zZEC");
        assertEq(version, "1");
        assertEq(chainId, block.chainid);
        assertEq(vc, address(z));
        assertEq(z.nonces(owner), 0);
    }

    /// The permit sets the allowance, the spender pulls; the owner sends no transaction.
    function test_permit_then_pull() public {
        (uint8 v, bytes32 r, bytes32 s) = _sign(pk, spender, 3e8, block.timestamp + 1 hours);
        vm.prank(makeAddr("anyone")); // a relayer submits it
        z.permit(owner, spender, 3e8, block.timestamp + 1 hours, v, r, s);
        assertEq(z.allowance(owner, spender), 3e8);
        assertEq(z.nonces(owner), 1);
        vm.prank(spender);
        z.transferFrom(owner, spender, 3e8);
        assertEq(z.balanceOf(spender), 3e8);
        assertEq(z.allowance(owner, spender), 0);
    }

    function test_replay_is_refused() public {
        uint256 dl = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = _sign(pk, spender, 3e8, dl);
        z.permit(owner, spender, 3e8, dl, v, r, s);
        vm.prank(spender);
        z.transferFrom(owner, spender, 3e8);
        // the same signature again: the nonce moved, so it recovers some other address
        vm.expectRevert();
        z.permit(owner, spender, 3e8, dl, v, r, s);
        assertEq(z.allowance(owner, spender), 0, "no second allowance");
    }

    function test_expired_deadline_is_refused() public {
        uint256 dl = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = _sign(pk, spender, 3e8, dl);
        vm.warp(dl + 1);
        vm.expectRevert(abi.encodeWithSelector(ERC20Permit.ERC2612ExpiredSignature.selector, dl));
        z.permit(owner, spender, 3e8, dl, v, r, s);
        vm.warp(dl); // the deadline itself is still in time
        z.permit(owner, spender, 3e8, dl, v, r, s);
        assertEq(z.allowance(owner, spender), 3e8);
    }

    /// A signature for another spender, value or deadline recovers another address.
    function test_every_field_binds() public {
        uint256 dl = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = _sign(pk, spender, 3e8, dl);
        vm.expectRevert();
        z.permit(owner, makeAddr("thief"), 3e8, dl, v, r, s);
        vm.expectRevert();
        z.permit(owner, spender, 3e8 + 1, dl, v, r, s);
        vm.expectRevert();
        z.permit(owner, spender, 3e8, dl + 1, v, r, s);
        vm.expectRevert();
        z.permit(makeAddr("other"), spender, 3e8, dl, v, r, s);
    }

    /// No ERC-1271: a contract owner can't permit, whatever its isValidSignature says.
    function test_no_contract_signatures() public {
        Wallet1271 w = new Wallet1271();
        vm.prank(minter);
        z.mint(address(w), 1e8);
        uint256 dl = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, _digest(address(w), spender, 1e8, 0, dl));
        vm.expectRevert();
        z.permit(address(w), spender, 1e8, dl, v, r, s);
        assertEq(z.allowance(address(w), spender), 0);
    }

    /// A high-s twin of a valid signature is refused (ECDSA's malleability check).
    function test_high_s_is_refused() public {
        uint256 dl = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = _sign(pk, spender, 3e8, dl);
        bytes32 s2 = bytes32(N - uint256(s));
        assertGt(uint256(s2), N_HALF);
        vm.expectRevert(abi.encodeWithSelector(ECDSA.ECDSAInvalidSignatureS.selector, s2));
        z.permit(owner, spender, 3e8, dl, v == 27 ? 28 : 27, r, s2);
    }

    /// The domain binds the chain: a signature made for chain 1 fails on another chain id.
    function test_chain_binds() public {
        uint256 dl = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = _sign(pk, spender, 3e8, dl);
        vm.chainId(block.chainid + 1);
        vm.expectRevert();
        z.permit(owner, spender, 3e8, dl, v, r, s);
    }

    /// Clean value moves the same after a permit (item 7): the pull takes clean first.
    function test_clean_balances_unchanged_by_permit() public {
        vm.prank(minter);
        z.snapshot();
        vm.prank(minter);
        z.mint(owner, 1e8); // not clean
        (uint8 v, bytes32 r, bytes32 s) = _sign(pk, spender, 10e8, block.timestamp + 1 hours);
        z.permit(owner, spender, 10e8, block.timestamp + 1 hours, v, r, s);
        assertEq(z.cleanBalanceOf(owner), 10e8);
        vm.prank(spender);
        z.transferFrom(owner, spender, 10e8);
        assertEq(z.cleanBalanceOf(spender), 10e8, "clean first");
        assertEq(z.cleanBalanceOf(owner), 0);
        assertEq(z.balanceOf(owner), 1e8);
    }

    function testFuzz_permit_any_key_value_deadline(uint256 key, uint256 value, uint256 ahead) public {
        key = bound(key, 1, N - 1);
        ahead = bound(ahead, 0, 365 days);
        address o = vm.addr(key);
        uint256 dl = block.timestamp + ahead;
        uint256 n0 = z.nonces(o);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, _digest(o, spender, value, n0, dl));
        z.permit(o, spender, value, dl, v, r, s);
        assertEq(z.allowance(o, spender), value);
        assertEq(z.nonces(o), n0 + 1);
    }

    function testFuzz_other_keys_are_refused(uint256 key) public {
        key = bound(key, 1, N - 1);
        vm.assume(key != pk);
        uint256 dl = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, _digest(owner, spender, 1e8, 0, dl));
        vm.expectRevert();
        z.permit(owner, spender, 1e8, dl, v, r, s);
    }
}

/// Permits, replays, expired permits and pulls by random keys; built for `fail_on_revert`.
contract PermitHandler is PermitFixture {
    uint256[3] internal pks = [uint256(0xB0B1), 0xB0B2, 0xB0B3];
    address internal spender = address(0x5EED);
    mapping(address => uint256) public permits; // successful permits per owner
    uint256 public passedBad;
    uint256 public refusedGood;
    uint256 public pulled;
    uint256 public minted;

    struct Last {
        uint256 value;
        uint256 deadline;
        uint8 v;
        bytes32 r;
        bytes32 s;
        bool set;
    }

    mapping(uint256 => Last) internal _last;

    constructor() {
        vm.warp(1_800_000_000);
        z = new ZZEC(minter);
        for (uint256 i; i < 3; ++i) {
            vm.prank(minter);
            z.mint(vm.addr(pks[i]), 1e12);
            minted += 1e12;
        }
    }

    function permit(uint256 who, uint256 value, uint256 ahead) external {
        uint256 i = who % 3;
        value = bound(value, 0, 1e12);
        uint256 dl = block.timestamp + bound(ahead, 0, 3 days);
        (uint8 v, bytes32 r, bytes32 s) = _sign(pks[i], spender, value, dl);
        try z.permit(vm.addr(pks[i]), spender, value, dl, v, r, s) {
            permits[vm.addr(pks[i])]++;
            _last[i] = Last(value, dl, v, r, s, true);
        } catch {
            ++refusedGood;
        }
    }

    /// The last permit of `who` sent again: must be refused.
    function replay(uint256 who) external {
        uint256 i = who % 3;
        Last memory l = _last[i];
        if (!l.set) return;
        try z.permit(vm.addr(pks[i]), spender, l.value, l.deadline, l.v, l.r, l.s) {
            ++passedBad;
        } catch {}
    }

    /// A fresh permit signed with a deadline already past: must be refused.
    function expired(uint256 who, uint256 late) external {
        uint256 i = who % 3;
        uint256 dl = block.timestamp - bound(late, 1, 1 days);
        (uint8 v, bytes32 r, bytes32 s) = _sign(pks[i], spender, 1, dl);
        try z.permit(vm.addr(pks[i]), spender, 1, dl, v, r, s) {
            ++passedBad;
        } catch {}
    }

    function pull(uint256 who, uint256 v) external {
        address o = vm.addr(pks[who % 3]);
        uint256 a = z.allowance(o, spender);
        uint256 b = z.balanceOf(o);
        v = bound(v, 0, a < b ? a : b);
        vm.prank(spender);
        z.transferFrom(o, spender, v);
        pulled += v;
    }

    function warp(uint256 dt) external {
        vm.warp(block.timestamp + bound(dt, 1, 1 days));
    }

    function ownerAt(uint256 i) external view returns (address) {
        return vm.addr(pks[i]);
    }

    function token() external view returns (ZZEC) {
        return z;
    }

    function spenderAddr() external view returns (address) {
        return spender;
    }
}

contract ZZECPermitInvariants is Test {
    PermitHandler internal h;

    function setUp() public {
        h = new PermitHandler();
        targetContract(address(h));
    }

    /// P1: an owner's nonce counts exactly its successful permits (nothing else moves it).
    function invariant_P1_nonce_counts_permits() public view {
        for (uint256 i; i < 3; ++i) {
            address o = h.ownerAt(i);
            assertEq(h.token().nonces(o), h.permits(o), "P1");
        }
    }

    /// P2: no replayed or expired permit passes; no valid one is refused.
    function invariant_P2_refusals_exact() public view {
        assertEq(h.passedBad(), 0, "P2 bad passed");
        assertEq(h.refusedGood(), 0, "P2 good refused");
    }

    /// P3: permits move no value: the spender holds exactly what it pulled, the supply is minted.
    function invariant_P3_permits_move_no_value() public view {
        assertEq(h.token().balanceOf(h.spenderAddr()), h.pulled(), "P3");
        assertEq(h.token().totalSupply(), h.minted(), "P3 supply");
    }
}
