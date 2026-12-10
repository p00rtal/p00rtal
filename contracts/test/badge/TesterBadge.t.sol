// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {Base64} from "@openzeppelin/contracts/utils/Base64.sol";
import {TesterBadge} from "../../src/TesterBadge.sol";
import {DeployBadge} from "../../script/DeployBadge.s.sol";

/// Signs with an EIP-712 digest computed here from the spec, not with the contract's own helper,
/// so a wrong domain or type string in the contract fails the tests instead of agreeing with them.
abstract contract BadgeSigner is Test {
    uint256 internal constant SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant BADGE_TYPEHASH =
        keccak256("Badge(address recipient,bytes32 feedbackHash,uint256 referrer,uint64 deadline,uint64 nonce)");

    function _digest(uint256 chainId, address badge, address to, bytes32 fb, uint64 deadline, uint64 nonce)
        internal
        pure
        returns (bytes32)
    {
        return _digestRef(chainId, badge, to, fb, 0, deadline, nonce);
    }

    function _digestRef(
        uint256 chainId,
        address badge,
        address to,
        bytes32 fb,
        uint256 ref,
        uint64 deadline,
        uint64 nonce
    ) internal pure returns (bytes32) {
        bytes32 domain = keccak256(
            abi.encode(DOMAIN_TYPEHASH, keccak256("p00rtal-tester-badge"), keccak256("1"), chainId, badge)
        );
        return keccak256(
            abi.encodePacked("\x19\x01", domain, keccak256(abi.encode(BADGE_TYPEHASH, to, fb, ref, deadline, nonce)))
        );
    }

    function _sig(uint256 pk, address badge, address to, bytes32 fb, uint64 deadline, uint64 nonce)
        internal
        view
        returns (bytes memory)
    {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, _digest(block.chainid, badge, to, fb, deadline, nonce));
        return abi.encodePacked(r, s, v);
    }

    function _sigRef(uint256 pk, address badge, address to, bytes32 fb, uint256 ref, uint64 deadline, uint64 nonce)
        internal
        view
        returns (bytes memory)
    {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, _digestRef(block.chainid, badge, to, fb, ref, deadline, nonce));
        return abi.encodePacked(r, s, v);
    }

    function _pk(uint256 seed) internal pure returns (uint256) {
        return bound(seed, 1, SECP256K1_N - 1);
    }
}

/// Exposes the date helper.
contract BadgeHarness is TesterBadge {
    constructor(uint64 closeAt_) TesterBadge("private testnet", closeAt_, new address[](0)) {}

    function date(uint256 t) external pure returns (string memory) {
        return _date(t);
    }
}

contract TesterBadgeTest is BadgeSigner {
    TesterBadge internal b;
    uint256 internal constant PK = 0xA11CE;
    address internal signer;
    address internal to = makeAddr("new address of the tester");
    address internal house = makeAddr("house key");
    address internal relay = makeAddr("relay");
    uint64 internal closeAt;
    uint64 internal dl;
    bytes32 internal constant FB = keccak256("the swap took 4 minutes; the second step was unclear");

    event Minted(
        uint256 indexed tokenId,
        address indexed recipient,
        address indexed signer,
        bytes32 feedbackHash,
        uint256 referrer
    );
    event Transfer(address indexed from, address indexed to, uint256 indexed tokenId);
    event Locked(uint256 tokenId);

    function setUp() public {
        vm.warp(1_700_000_000); // 2023-11-14T22:13:20Z
        vm.roll(1234);
        closeAt = uint64(block.timestamp + 90 days);
        dl = uint64(block.timestamp + 1 hours);
        address[] memory ex = new address[](1);
        ex[0] = house;
        b = new TesterBadge("private testnet", closeAt, ex);
        signer = vm.addr(PK);
    }

    function _mint(uint256 pk, address r, bytes32 fb, uint64 nonce) internal returns (uint256) {
        bytes memory sig = _sig(pk, address(b), r, fb, dl, nonce);
        vm.prank(relay);
        return b.mint(r, fb, 0, dl, nonce, sig);
    }

    // ---- minting ----

    function test_anyone_submits_and_the_badge_is_minted() public {
        bytes memory sig = _sig(PK, address(b), to, FB, dl, 7);
        vm.expectEmit(address(b));
        emit Transfer(address(0), to, 1);
        vm.expectEmit(address(b));
        emit Locked(1);
        vm.expectEmit(address(b));
        emit Minted(1, to, signer, FB, 0);
        vm.prank(relay);
        uint256 g = gasleft();
        uint256 id = b.mint(to, FB, 0, dl, 7, sig);
        g -= gasleft();
        console2.log("mint gas (with feedback hash, measured in the test)", g);
        assertEq(id, 1);
        assertEq(b.ownerOf(1), to);
        assertEq(b.balanceOf(to), 1);
        assertEq(b.balanceOf(signer), 0);
        assertEq(b.badgeOf(to), 1);
        assertEq(b.badgeBySigner(signer), 1);
        assertEq(b.totalSupply(), 1);
        assertTrue(b.locked(1));
        TesterBadge.Badge memory x = b.badge(1);
        assertEq(x.owner, to);
        assertEq(x.signer, signer);
        assertEq(x.mintedAt, 1_700_000_000);
        assertEq(x.mintedBlock, 1234);
        assertEq(x.feedbackHash, FB);
    }

    function test_the_digest_is_the_spec() public view {
        assertEq(b.badgeDigest(to, FB, 0, dl, 3), _digest(block.chainid, address(b), to, FB, dl, 3));
        assertEq(b.BADGE_TYPEHASH(), BADGE_TYPEHASH);
    }

    function test_the_recipient_may_be_the_signer() public {
        _mint(PK, signer, bytes32(0), 1);
        assertEq(b.ownerOf(1), signer);
        assertEq(b.badgeBySigner(signer), 1);
    }

    function test_one_badge_per_signer_whatever_the_nonce() public {
        _mint(PK, to, FB, 1);
        bytes memory sig = _sig(PK, address(b), makeAddr("other"), FB, dl, 2);
        vm.expectRevert(TesterBadge.SignerHasBadge.selector);
        b.mint(makeAddr("other"), FB, 0, dl, 2, sig);
        // the same signature again
        sig = _sig(PK, address(b), to, FB, dl, 1);
        vm.expectRevert(TesterBadge.SignerHasBadge.selector);
        b.mint(to, FB, 0, dl, 1, sig);
    }

    function test_one_badge_per_recipient() public {
        _mint(PK, to, FB, 1);
        bytes memory sig = _sig(0xB0B, address(b), to, bytes32(0), dl, 1);
        vm.expectRevert(TesterBadge.RecipientHasBadge.selector);
        b.mint(to, bytes32(0), 0, dl, 1, sig);
        assertEq(_mint(0xB0B, makeAddr("bob's new address"), bytes32(0), 1), 2);
    }

    function test_house_keys_neither_sign_nor_receive() public {
        address[] memory ex = new address[](2);
        ex[0] = vm.addr(0xB0B);
        ex[1] = house;
        b = new TesterBadge("private testnet", closeAt, ex);
        assertEq(b.excludedCount(), 2);
        bytes memory sig = _sig(0xB0B, address(b), to, bytes32(0), dl, 1);
        vm.expectRevert(TesterBadge.Excluded.selector);
        b.mint(to, bytes32(0), 0, dl, 1, sig);
        sig = _sig(PK, address(b), house, bytes32(0), dl, 1);
        vm.expectRevert(TesterBadge.Excluded.selector);
        b.mint(house, bytes32(0), 0, dl, 1, sig);
    }

    function test_closed_at_closeAt_and_badges_stay() public {
        _mint(PK, to, FB, 1);
        vm.warp(closeAt - 1);
        assertFalse(b.closed());
        vm.warp(closeAt);
        assertTrue(b.closed());
        dl = closeAt + 1 hours;
        bytes memory sig = _sig(0xB0B, address(b), makeAddr("x"), bytes32(0), dl, 1);
        vm.expectRevert(TesterBadge.Closed.selector);
        b.mint(makeAddr("x"), bytes32(0), 0, dl, 1, sig);
        assertEq(b.ownerOf(1), to);
    }

    function test_expired_zero_recipient_bad_signatures() public {
        bytes memory sig = _sig(PK, address(b), to, FB, dl, 1);
        vm.warp(uint256(dl) + 1);
        vm.expectRevert(TesterBadge.Expired.selector);
        b.mint(to, FB, 0, dl, 1, sig);
        vm.warp(dl);
        sig = _sig(PK, address(b), address(0), FB, dl, 1);
        vm.expectRevert(TesterBadge.BadParams.selector);
        b.mint(address(0), FB, 0, dl, 1, sig);
        vm.expectRevert(TesterBadge.BadSignature.selector);
        b.mint(to, FB, 0, dl, 1, hex"1234");
        // high s is refused
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(PK, _digest(block.chainid, address(b), to, FB, dl, 1));
        bytes memory high = abi.encodePacked(r, bytes32(SECP256K1_N - uint256(s)), v == 27 ? uint8(28) : uint8(27));
        vm.expectRevert(TesterBadge.BadSignature.selector);
        b.mint(to, FB, 0, dl, 1, high);
    }

    /// The message names no signer: a signature over other fields (or for another deployment)
    /// recovers to some other key, which is a different (unused) signer. That is why the executor
    /// checks the recovered key's activity before it sends anything.
    function test_a_changed_field_is_another_signer() public {
        bytes memory sig = _sig(PK, address(b), to, FB, dl, 1);
        uint256 id = b.mint(to, bytes32(uint256(1)), 0, dl, 1, sig);
        assertTrue(b.badge(id).signer != signer);
        assertEq(b.badgeBySigner(signer), 0);
    }

    // ---- referrals: one level, a count only ----

    function _mintRef(uint256 pk, address r, uint256 ref) internal returns (uint256) {
        bytes memory sig = _sigRef(pk, address(b), r, bytes32(0), ref, dl, 1);
        vm.prank(relay);
        return b.mint(r, bytes32(0), ref, dl, 1, sig);
    }

    function test_a_referrer_is_counted_one_level_only() public {
        assertEq(_mint(PK, to, FB, 1), 1);
        bytes memory sig = _sigRef(0xB0B, address(b), makeAddr("bob"), bytes32(0), 1, dl, 1);
        vm.expectEmit(address(b));
        emit Minted(2, makeAddr("bob"), vm.addr(0xB0B), bytes32(0), 1);
        b.mint(makeAddr("bob"), bytes32(0), 1, dl, 1, sig);
        assertEq(b.referralCount(1), 1);
        assertEq(b.badge(2).referrer, 1);
        // carol is invited by bob: bob's count only; badge 1's stays at 1 (no levels)
        assertEq(_mintRef(0xCA401, makeAddr("carol"), 2), 3);
        assertEq(b.referralCount(2), 1);
        assertEq(b.referralCount(1), 1);
        // any number of mints may name the same badge
        assertEq(_mintRef(0xD0D, makeAddr("dave"), 1), 4);
        assertEq(b.referralCount(1), 2);
        assertEq(b.referralCount(4), 0);
        assertEq(b.badge(1).referrer, 0);
    }

    function test_referrer_refusals() public {
        // no such badge yet (ids start at 1; 1 is not minted)
        bytes memory sig = _sigRef(PK, address(b), to, bytes32(0), 1, dl, 1);
        vm.expectRevert(TesterBadge.BadReferrer.selector);
        b.mint(to, bytes32(0), 1, dl, 1, sig);
        _mint(PK, to, FB, 1);
        sig = _sigRef(0xB0B, address(b), makeAddr("bob"), bytes32(0), 2, dl, 1);
        vm.expectRevert(TesterBadge.BadReferrer.selector);
        b.mint(makeAddr("bob"), bytes32(0), 2, dl, 1, sig);
        sig = _sigRef(0xB0B, address(b), makeAddr("bob"), bytes32(0), uint256(type(uint32).max) + 1, dl, 1);
        vm.expectRevert(TesterBadge.BadReferrer.selector);
        b.mint(makeAddr("bob"), bytes32(0), uint256(type(uint32).max) + 1, dl, 1, sig);
        // the referrer is signed: changing it is another (unused) signer, not the same one
        sig = _sigRef(0xB0B, address(b), makeAddr("bob"), bytes32(0), 0, dl, 1);
        uint256 id = b.mint(makeAddr("bob"), bytes32(0), 1, dl, 1, sig);
        assertTrue(b.badge(id).signer != vm.addr(0xB0B));
    }

    function testFuzz_referral_counts_sum_to_referred_mints(uint8 n, uint256 seed) public {
        n = uint8(bound(n, 1, 24));
        uint256 referred;
        for (uint256 i = 1; i <= n; ++i) {
            uint256 ref = i == 1 ? 0 : uint256(keccak256(abi.encode(seed, i))) % i; // 0 .. i-1
            _mintRef(0x1000 + i, address(uint160(0x5000 + i)), ref);
            if (ref != 0) ++referred;
        }
        uint256 sum;
        for (uint256 i = 1; i <= n; ++i) {
            sum += b.referralCount(i);
        }
        assertEq(sum, referred);
    }

    // ---- non-transferable ----

    function test_every_transfer_and_approval_reverts() public {
        _mint(PK, to, FB, 1);
        vm.startPrank(to);
        vm.expectRevert(TesterBadge.NonTransferable.selector);
        b.transferFrom(to, relay, 1);
        vm.expectRevert(TesterBadge.NonTransferable.selector);
        b.safeTransferFrom(to, relay, 1);
        vm.expectRevert(TesterBadge.NonTransferable.selector);
        b.safeTransferFrom(to, relay, 1, "");
        vm.expectRevert(TesterBadge.NonTransferable.selector);
        b.approve(relay, 1);
        vm.expectRevert(TesterBadge.NonTransferable.selector);
        b.setApprovalForAll(relay, true);
        vm.stopPrank();
        assertEq(b.getApproved(1), address(0));
        assertFalse(b.isApprovedForAll(to, relay));
        assertEq(b.ownerOf(1), to);
    }

    function testFuzz_transfers_always_revert(address from, address dest, uint256 id, bytes calldata data) public {
        _mint(PK, to, FB, 1);
        vm.startPrank(from);
        vm.expectRevert(TesterBadge.NonTransferable.selector);
        b.transferFrom(from, dest, id);
        vm.expectRevert(TesterBadge.NonTransferable.selector);
        b.safeTransferFrom(from, dest, id, data);
        vm.expectRevert(TesterBadge.NonTransferable.selector);
        b.approve(dest, id);
        vm.stopPrank();
        assertEq(b.ownerOf(1), to);
    }

    function test_interfaces_and_reads() public {
        assertTrue(b.supportsInterface(0x01ffc9a7));
        assertTrue(b.supportsInterface(0x80ac58cd));
        assertTrue(b.supportsInterface(0x5b5e139f));
        assertTrue(b.supportsInterface(0xb45a3c0e)); // ERC-5192
        assertFalse(b.supportsInterface(0x780e9d63)); // no enumerable
        assertFalse(b.supportsInterface(0xffffffff));
        assertEq(b.name(), "p00rtal tester badge");
        assertEq(b.stage(), "private testnet");
        vm.expectRevert(TesterBadge.NoSuchBadge.selector);
        b.ownerOf(1);
        vm.expectRevert(TesterBadge.NoSuchBadge.selector);
        b.locked(1);
        vm.expectRevert(TesterBadge.NoSuchBadge.selector);
        b.tokenURI(0);
        vm.expectRevert(TesterBadge.BadParams.selector);
        b.balanceOf(address(0));
    }

    // ---- tokenURI ----

    function test_tokenURI_is_on_chain_json_without_image() public {
        _mint(PK, to, FB, 1);
        _mint(0xB0B, makeAddr("b"), bytes32(0), 1);
        string memory desc =
            "A p00rtal tester badge (private testnet). It can't be sold or moved and has no value. Nothing is promised.";
        string memory head =
            '[{"trait_type":"stage","value":"private testnet"},{"trait_type":"minted","value":"2023-11-14"},{"trait_type":"block","display_type":"number","value":1234}';
        string memory one = string.concat(
            '{"name":"p00rtal tester #1","description":"',
            desc,
            '","attributes":',
            head,
            ',{"trait_type":"feedback hash","value":"',
            vm.toString(FB),
            '"}]}'
        );
        string memory two =
            string.concat('{"name":"p00rtal tester #2","description":"', desc, '","attributes":', head, "]}");
        assertEq(b.tokenURI(1), string.concat("data:application/json;base64,", Base64.encode(bytes(one))));
        assertEq(b.tokenURI(2), string.concat("data:application/json;base64,", Base64.encode(bytes(two))));
        assertFalse(vm.contains(one, "image"));
        // the JSON parses, with the fields named
        assertEq(vm.parseJsonString(one, ".name"), "p00rtal tester #1");
        assertEq(vm.parseJsonString(one, ".attributes[3].value"), vm.toString(FB));
        assertEq(vm.parseJsonUint(two, ".attributes[2].value"), 1234);
        // a referred badge shows its inviter
        _mintRef(0xC0C, makeAddr("c"), 1);
        string memory three = string.concat(
            '{"name":"p00rtal tester #3","description":"',
            desc,
            '","attributes":',
            head,
            ',{"trait_type":"invited by","value":"#1"}]}'
        );
        assertEq(b.tokenURI(3), string.concat("data:application/json;base64,", Base64.encode(bytes(three))));
    }

    function testFuzz_date_matches_a_reference(uint256 t) public {
        t = bound(t, 0, 253402300799); // to 9999-12-31
        BadgeHarness h = new BadgeHarness(uint64(block.timestamp + 1));
        (uint256 y, uint256 m, uint256 d) = _civil(t / 86400);
        string memory want = string.concat(
            vm.toString(y), "-", m < 10 ? "0" : "", vm.toString(m), "-", d < 10 ? "0" : "", vm.toString(d)
        );
        assertEq(h.date(t), want);
    }

    function test_date_known_values() public {
        BadgeHarness h = new BadgeHarness(uint64(block.timestamp + 1));
        assertEq(h.date(0), "1970-01-01");
        assertEq(h.date(951782400), "2000-02-29");
        assertEq(h.date(1765152000), "2025-12-08");
        assertEq(h.date(1796774399), "2026-12-08");
    }

    /// A different algorithm (BokkyPooBah's `_daysToDate`, Fliegel and Van Flandern).
    /// `days_` is bounded by the caller (to year 9999), and the results are positive there.
    function _civil(uint256 days_) internal pure returns (uint256 y, uint256 m, uint256 d) {
        // forge-lint: disable-next-line(unsafe-typecast)
        int256 L = int256(days_) + 68569 + 2440588;
        int256 N = 4 * L / 146097;
        L = L - (146097 * N + 3) / 4;
        int256 Y = 4000 * (L + 1) / 1461001;
        L = L - 1461 * Y / 4 + 31;
        int256 M = 80 * L / 2447;
        int256 D = L - 2447 * M / 80;
        L = M / 11;
        M = M + 2 - 12 * L;
        Y = 100 * (N - 49) + Y + L;
        // forge-lint: disable-next-line(unsafe-typecast)
        return (uint256(Y), uint256(M), uint256(D));
    }

    // ---- fuzz ----

    function testFuzz_one_per_signer_and_recipient(uint256 s1, uint256 s2, address r1, address r2, bytes32 fb) public {
        uint256 a = _pk(s1);
        uint256 c = _pk(s2);
        vm.assume(a != c && r1 != address(0) && r2 != address(0) && r1 != r2 && r1 != house && r2 != house);
        assertEq(_mint(a, r1, fb, 1), 1);
        assertEq(b.badgeBySigner(vm.addr(a)), 1);
        bytes memory sig = _sig(a, address(b), r2, fb, dl, 2);
        vm.expectRevert(TesterBadge.SignerHasBadge.selector);
        b.mint(r2, fb, 0, dl, 2, sig);
        sig = _sig(c, address(b), r1, fb, dl, 1);
        vm.expectRevert(TesterBadge.RecipientHasBadge.selector);
        b.mint(r1, fb, 0, dl, 1, sig);
        assertEq(_mint(c, r2, fb, 9), 2);
        assertEq(b.totalSupply(), 2);
        assertEq(b.ownerOf(2), r2);
    }

    // ---- constructor ----

    function test_constructor_refusals() public {
        vm.expectRevert(TesterBadge.BadParams.selector);
        new TesterBadge("private testnet", uint64(block.timestamp), new address[](0));
        string[5] memory bad = ["", "0123456789012345678901234567890x", 'a"b', "a\\b", "a\nb"];
        for (uint256 i; i < bad.length; ++i) {
            vm.expectRevert(TesterBadge.BadParams.selector);
            new TesterBadge(bad[i], closeAt, new address[](0));
        }
        address[] memory ex = new address[](1);
        vm.expectRevert(TesterBadge.BadParams.selector);
        new TesterBadge("private testnet", closeAt, ex);
        // 31 bytes is the longest stage
        assertEq(
            bytes(new TesterBadge("0123456789012345678901234567890", closeAt, ex = new address[](0)).stage()).length, 31
        );
    }

    // ---- deploy script ----

    /// One test: the environment is the process's, shared by tests running in parallel.
    function test_deploy_script() public {
        vm.chainId(31337);
        vm.setEnv("CLOSE_AT", vm.toString(block.timestamp + 60 days));
        vm.setEnv("HOUSE_KEYS", string.concat(vm.toString(house), ",", vm.toString(relay)));
        vm.setEnv("BADGE_STAGE", "private testnet");
        TesterBadge d = new DeployBadge().run();
        assertEq(d.closeAt(), block.timestamp + 60 days);
        assertEq(d.excludedCount(), 2);
        assertTrue(d.isExcluded(house) && d.isExcluded(relay));
        assertEq(d.stage(), "private testnet");
        // refusals
        vm.chainId(1);
        vm.setEnv("CLOSE_AT", vm.toString(block.timestamp + 60 days));
        vm.setEnv("HOUSE_KEYS", vm.toString(house));
        DeployBadge s = new DeployBadge();
        vm.expectRevert(bytes("badge deploy: Base Sepolia or anvil only"));
        s.run();
        vm.chainId(84532);
        vm.setEnv("HOUSE_KEYS", "");
        vm.expectRevert(bytes("HOUSE_KEYS is required on 84532 (every house key)"));
        s.run();
        vm.setEnv("HOUSE_KEYS", vm.toString(house));
        vm.setEnv("CLOSE_AT", vm.toString(block.timestamp + 731 days));
        vm.expectRevert(bytes("CLOSE_AT more than 2 years away"));
        s.run();
    }
}
