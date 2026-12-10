// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {NamesBase, MockEns} from "./NamesBase.sol";
import {P00lKeyRegistry} from "../../src/P00lKeyRegistry.sol";
import {P00rNameRegistry, IP00lKeyPublished} from "../../src/names/P00rNameRegistry.sol";
import {IEnsOwnerSource, EnsOwnerStandIn} from "../../src/names/EnsOwnerSource.sol";

/// Signs from the type strings written here (the design's), not with the contract's helpers.
abstract contract RegistryBase is NamesBase {
    bytes32 internal constant CLAIM_T = keccak256(
        "Claim(bytes32 label,address owner,bytes32 p00lAddrHash,bytes32 extHash,address evmOptIn,uint32 nonce,uint64 deadline)"
    );
    bytes32 internal constant UPDATE_T = keccak256(
        "Update(bytes32 label,bytes32 p00lAddrHash,bytes32 extHash,address evmOptIn,uint32 generation,uint32 nonce,uint64 deadline)"
    );
    bytes32 internal constant RENEW_T = keccak256("Renew(bytes32 label,uint32 generation,uint32 nonce,uint64 deadline)");
    bytes32 internal constant TRANSFER_T =
        keccak256("Transfer(bytes32 label,address newOwner,uint32 generation,uint32 nonce,uint64 deadline)");
    bytes32 internal constant RELEASE_T = keccak256("Release(bytes32 label,uint32 generation,uint32 nonce,uint64 deadline)");
    bytes32 internal constant VOUCHER_T =
        keccak256("Voucher(bytes32 label,address owner,bytes32 inviteTag,bool allowReserved,uint64 deadline)");
    bytes32 internal constant SUNRISE_T = keccak256("Sunrise(bytes32 label,address owner,uint32 nonce,uint64 deadline)");

    uint256 internal constant GATE_K = 0x6a7e;
    uint256 internal constant ALICE_K = 0xa11ce;
    uint256 internal constant BOB_K = 0xb0b;
    uint256 internal constant ENS_K = 0xe45;
    address internal gateAddr;
    address internal alice;
    address internal bob;
    address internal ensOwner;
    address internal curatorAddr = makeAddr("curator");
    address internal relay = makeAddr("house executor");

    P00rNameRegistry internal reg;
    MockEns internal ens;
    bytes32 internal aliceKey;
    uint64 internal dl;
    uint256 internal tagCtr;

    function _setUpRegistry(bool withGate, bool withEns) internal {
        vm.warp(1_800_000_000);
        vm.roll(1000);
        dl = uint64(block.timestamp + 1 hours);
        gateAddr = vm.addr(GATE_K);
        alice = vm.addr(ALICE_K);
        bob = vm.addr(BOB_K);
        ensOwner = vm.addr(ENS_K);
        keys = new P00lKeyRegistry();
        aliceKey = _publishKey(1);
        ens = new MockEns();
        string[] memory e = new string[](4);
        (e[0], e[1], e[2], e[3]) = ("p00r", "poor", "pobre", "pauvre");
        string[] memory r = new string[](2);
        (r[0], r[1]) = ("p00rtal", "house");
        reg = new P00rNameRegistry(
            IP00lKeyPublished(address(keys)),
            withGate ? gateAddr : address(0),
            curatorAddr,
            withEns ? IEnsOwnerSource(address(ens)) : IEnsOwnerSource(address(0)),
            90,
            e,
            r
        );
    }

    function _dom() internal view returns (bytes32) {
        return _domain("p00rtal-p00rnames", address(reg));
    }

    function _fields(bytes32 addrHash) internal pure returns (P00rNameRegistry.Fields memory f) {
        f.p00lAddrHash = addrHash;
        f.zcashShielded = bytes("u1orchardonlyexample");
        f.resolverRef = bytes("");
    }

    function _ext(P00rNameRegistry.Fields memory f) internal pure returns (bytes32) {
        if (f.zcashShielded.length == 0 && f.resolverRef.length == 0) return 0;
        return keccak256(abi.encode(keccak256(f.zcashShielded), keccak256(f.resolverRef)));
    }

    function _claimAuth(uint256 k, string memory label, P00rNameRegistry.Fields memory f, uint32 nonce)
        internal
        view
        returns (P00rNameRegistry.Auth memory a)
    {
        a.nonce = nonce;
        a.deadline = dl;
        a.sig = _sign(
            k,
            _dom(),
            keccak256(
                abi.encode(CLAIM_T, keccak256(bytes(label)), vm.addr(k), f.p00lAddrHash, _ext(f), f.evmOptIn, nonce, dl)
            )
        );
    }

    function _voucher(string memory label, address owner, bytes32 tag, bool allowReserved)
        internal
        view
        returns (P00rNameRegistry.Voucher memory v)
    {
        v.inviteTag = tag;
        v.allowReserved = allowReserved;
        // `dl` is set one hour ahead; a voucher holds `VOUCHER_TTL` (900 s) at most (audit N-05).
        v.deadline = dl - 2700;
        v.sig = _voucherSig(label, owner, tag, allowReserved, v.deadline);
    }

    function _voucherSig(string memory label, address owner, bytes32 tag, bool allowReserved, uint64 deadline)
        internal
        view
        returns (bytes memory)
    {
        return _sign(
            GATE_K, _dom(), keccak256(abi.encode(VOUCHER_T, keccak256(bytes(label)), owner, tag, allowReserved, deadline))
        );
    }

    function _newTag() internal returns (bytes32) {
        return keccak256(abi.encode("invite", ++tagCtr));
    }

    function _claim(uint256 k, string memory label) internal returns (bytes32) {
        P00rNameRegistry.Fields memory f = _fields(k == ALICE_K ? aliceKey : bytes32(0));
        uint32 n = reg.recordOf(keccak256(bytes(label))).nonce + 1;
        P00rNameRegistry.Auth memory a = _claimAuth(k, label, f, n);
        P00rNameRegistry.Voucher memory v = _voucher(label, vm.addr(k), _newTag(), false);
        vm.prank(relay);
        return reg.claim(label, vm.addr(k), f, a, v);
    }

    function _auth(uint256 k, bytes32 structHash, uint32 nonce) internal view returns (P00rNameRegistry.Auth memory a) {
        a.nonce = nonce;
        a.deadline = dl;
        a.sig = _sign(k, _dom(), structHash);
    }

    /// The record's current generation: what an owner intent names (audit N-04).
    function _gen(bytes32 lh) internal view returns (uint32) {
        return reg.recordOf(lh).generation;
    }

    function _renewAuth(uint256 k, bytes32 lh, uint32 n) internal view returns (P00rNameRegistry.Auth memory) {
        return _auth(k, keccak256(abi.encode(RENEW_T, lh, _gen(lh), n, dl)), n);
    }

    function _transferAuth(uint256 k, bytes32 lh, address to, uint32 n)
        internal
        view
        returns (P00rNameRegistry.Auth memory)
    {
        return _auth(k, keccak256(abi.encode(TRANSFER_T, lh, to, _gen(lh), n, dl)), n);
    }

    function _releaseAuth(uint256 k, bytes32 lh, uint32 n) internal view returns (P00rNameRegistry.Auth memory) {
        return _auth(k, keccak256(abi.encode(RELEASE_T, lh, _gen(lh), n, dl)), n);
    }

    function _updateAuth(uint256 k, bytes32 lh, P00rNameRegistry.Fields memory f, uint32 n)
        internal
        view
        returns (P00rNameRegistry.Auth memory)
    {
        return _auth(k, keccak256(abi.encode(UPDATE_T, lh, f.p00lAddrHash, _ext(f), f.evmOptIn, _gen(lh), n, dl)), n);
    }

    /// The ENS owner's `Sunrise` signature for the claim's nonce: the record's next one.
    function _sunriseSig(string memory label, address owner) internal view returns (bytes memory) {
        return _sunriseSigN(label, owner, reg.recordOf(keccak256(bytes(label))).nonce + 1);
    }

    function _sunriseSigN(string memory label, address owner, uint32 nonce) internal view returns (bytes memory) {
        return _sign(ENS_K, _dom(), keccak256(abi.encode(SUNRISE_T, keccak256(bytes(label)), owner, nonce, dl)));
    }
}

contract P00rNameRegistryTest is RegistryBase {
    event Claimed(bytes32 indexed labelhash, string label, address indexed owner, uint64 expires, bool sunrise);
    event RecordSet(
        bytes32 indexed labelhash,
        uint32 nonce,
        bytes32 p00lAddrHash,
        address evmOptIn,
        bytes zcashShielded,
        bytes resolverRef
    );

    function setUp() public {
        _setUpRegistry(true, true);
    }

    // ------------------------------------------------------------------ deployment

    function test_constructor_endingsAndReserved() public view {
        string[] memory e = reg.endings();
        assertEq(e.length, 4);
        assertEq(e[3], "pauvre");
        assertTrue(reg.isEndingHash(keccak256("pobre")));
        assertTrue(reg.reserved(keccak256("p00rtal")));
        assertEq(reg.sunriseEnd(), block.timestamp + 90 days);
        assertTrue(reg.inSunrise());
        assertEq(reg.DOMAIN_SEPARATOR(), _dom());
        assertEq(reg.CLAIM_TYPEHASH(), CLAIM_T);
    }

    function test_constructor_refusals() public {
        string[] memory none = new string[](0);
        vm.expectRevert(P00rNameRegistry.BadParams.selector);
        new P00rNameRegistry(IP00lKeyPublished(address(0x1234)), gateAddr, curatorAddr, ens, 90, none, none);
        vm.expectRevert(P00rNameRegistry.BadParams.selector);
        new P00rNameRegistry(
            IP00lKeyPublished(address(keys)), gateAddr, curatorAddr, IEnsOwnerSource(address(0x99)), 90, none, none
        );
        vm.expectRevert(P00rNameRegistry.BadParams.selector);
        new P00rNameRegistry(IP00lKeyPublished(address(keys)), gateAddr, curatorAddr, ens, 366, none, none);
        string[] memory dup = new string[](2);
        (dup[0], dup[1]) = ("p00r", "p00r");
        vm.expectRevert(P00rNameRegistry.BadParams.selector);
        new P00rNameRegistry(IP00lKeyPublished(address(keys)), gateAddr, curatorAddr, ens, 90, dup, none);
        P00rNameRegistry noEns = new P00rNameRegistry(
            IP00lKeyPublished(address(keys)), gateAddr, curatorAddr, IEnsOwnerSource(address(0)), 90, none, none
        );
        assertEq(noEns.sunriseEnd(), 0);
        assertFalse(noEns.inSunrise());
    }

    // ------------------------------------------------------------------ claim

    function test_claim_storesRecord() public {
        P00rNameRegistry.Fields memory f = _fields(aliceKey);
        f.evmOptIn = address(0xE0A);
        P00rNameRegistry.Auth memory a = _claimAuth(ALICE_K, "oucan", f, 1);
        P00rNameRegistry.Voucher memory v = _voucher("oucan", alice, keccak256("t1"), false);
        bytes32 lh = keccak256("oucan");
        vm.expectEmit(address(reg));
        emit Claimed(lh, "oucan", alice, uint64(block.timestamp + 365 days), false);
        vm.expectEmit(address(reg));
        emit RecordSet(lh, 1, aliceKey, address(0xE0A), f.zcashShielded, f.resolverRef);
        vm.prank(relay);
        assertEq(reg.claim("oucan", alice, f, a, v), lh);
        P00rNameRegistry.Record memory r = reg.recordOf(lh);
        assertEq(r.owner, alice);
        assertEq(r.nonce, 1);
        assertEq(r.p00lAddrHash, aliceKey);
        assertEq(r.evmOptIn, address(0xE0A));
        assertEq(r.extHash, _ext(f));
        assertEq(r.updatedBlock, block.number);
        assertEq(reg.ownerOf(lh), alice);
        assertTrue(reg.inviteUsed(keccak256("t1")));
        assertFalse(reg.available(lh));
    }

    function test_claim_unicodeLabel() public {
        // "pobre" in Greek, normalized: lower case, no ASCII upper case
        string memory label = unicode"φτωχός";
        _claim(BOB_K, label);
        assertEq(reg.ownerOf(keccak256(bytes(label))), bob);
    }

    function test_claim_oneNamePerInvite() public {
        P00rNameRegistry.Fields memory f = _fields(0);
        bytes32 tag = keccak256("only");
        vm.startPrank(relay);
        reg.claim("aa", bob, f, _claimAuth(BOB_K, "aa", f, 1), _voucher("aa", bob, tag, false));
        P00rNameRegistry.Auth memory a = _claimAuth(BOB_K, "bb", f, 1);
        P00rNameRegistry.Voucher memory v = _voucher("bb", bob, tag, false);
        vm.expectRevert(P00rNameRegistry.InviteUsed.selector);
        reg.claim("bb", bob, f, a, v);
    }

    function test_claim_voucherBindsLabelAndOwner() public {
        P00rNameRegistry.Fields memory f = _fields(0);
        P00rNameRegistry.Auth memory a = _claimAuth(BOB_K, "bb", f, 1);
        // voucher for another label
        P00rNameRegistry.Voucher memory v = _voucher("cc", bob, keccak256("x"), false);
        vm.expectRevert(P00rNameRegistry.BadVoucher.selector);
        reg.claim("bb", bob, f, a, v);
        // voucher for another owner
        v = _voucher("bb", alice, keccak256("x"), false);
        vm.expectRevert(P00rNameRegistry.BadVoucher.selector);
        reg.claim("bb", bob, f, a, v);
        // voucher signed by someone else
        v = _voucher("bb", bob, keccak256("x"), false);
        v.sig = _sign(BOB_K, _dom(), keccak256(abi.encode(VOUCHER_T, keccak256("bb"), bob, keccak256("x"), false, dl)));
        vm.expectRevert(P00rNameRegistry.BadVoucher.selector);
        reg.claim("bb", bob, f, a, v);
        // expired voucher
        v = _voucher("bb", bob, keccak256("x"), false);
        vm.warp(dl + 1);
        vm.expectRevert(P00rNameRegistry.Expired.selector);
        reg.claim("bb", bob, f, a, v);
    }

    function test_claim_ownerSignatureRequired() public {
        P00rNameRegistry.Fields memory f = _fields(0);
        // Alice signs a claim naming bob? No: the signer must be the owner named.
        P00rNameRegistry.Auth memory a = _claimAuth(ALICE_K, "bb", f, 1);
        P00rNameRegistry.Voucher memory v = _voucher("bb", bob, keccak256("x"), false);
        vm.expectRevert(P00rNameRegistry.BadSignature.selector);
        reg.claim("bb", bob, f, a, v);
        // fields changed after signing
        a = _claimAuth(BOB_K, "bb", f, 1);
        f.evmOptIn = address(0xbad);
        vm.expectRevert(P00rNameRegistry.BadSignature.selector);
        reg.claim("bb", bob, f, a, v);
    }

    function test_claim_taken() public {
        _claim(ALICE_K, "oucan");
        P00rNameRegistry.Fields memory f = _fields(0);
        P00rNameRegistry.Auth memory a = _claimAuth(BOB_K, "oucan", f, 2);
        P00rNameRegistry.Voucher memory v = _voucher("oucan", bob, keccak256("y"), false);
        vm.expectRevert(P00rNameRegistry.Taken.selector);
        reg.claim("oucan", bob, f, a, v);
    }

    function test_claim_reservedNeedsVoucherFlag() public {
        P00rNameRegistry.Fields memory f = _fields(0);
        P00rNameRegistry.Auth memory a = _claimAuth(BOB_K, "p00rtal", f, 1);
        P00rNameRegistry.Voucher memory v = _voucher("p00rtal", bob, keccak256("r1"), false);
        vm.expectRevert(P00rNameRegistry.IsReserved.selector);
        reg.claim("p00rtal", bob, f, a, v);
        v = _voucher("p00rtal", bob, keccak256("r1"), true);
        reg.claim("p00rtal", bob, f, a, v);
        assertEq(reg.ownerOf(keccak256("p00rtal")), bob);
    }

    function test_claim_unpublishedKeyRefused() public {
        P00rNameRegistry.Fields memory f = _fields(keccak256("not published"));
        P00rNameRegistry.Auth memory a = _claimAuth(BOB_K, "bb", f, 1);
        P00rNameRegistry.Voucher memory v = _voucher("bb", bob, keccak256("x"), false);
        vm.expectRevert(P00rNameRegistry.KeyNotPublished.selector);
        reg.claim("bb", bob, f, a, v);
    }

    function test_claim_tooLongFields() public {
        P00rNameRegistry.Fields memory f = _fields(0);
        f.zcashShielded = new bytes(513);
        P00rNameRegistry.Auth memory a = _claimAuth(BOB_K, "bb", f, 1);
        P00rNameRegistry.Voucher memory v = _voucher("bb", bob, keccak256("x"), false);
        vm.expectRevert(P00rNameRegistry.TooLong.selector);
        reg.claim("bb", bob, f, a, v);
    }

    function test_claim_badLabels() public {
        string[9] memory bad = ["", "Oucan", "ou can", "ou.can", "ab--cd", unicode"\u007f", "a\tb", "OUCAN", "xn--abc"];
        P00rNameRegistry.Fields memory f = _fields(0);
        for (uint256 i; i < bad.length; ++i) {
            P00rNameRegistry.Auth memory a = _claimAuth(BOB_K, "x", f, 1);
            P00rNameRegistry.Voucher memory v = _voucher("x", bob, keccak256("x"), false);
            vm.expectRevert(P00rNameRegistry.BadLabel.selector);
            reg.claim(bad[i], bob, f, a, v);
        }
        bytes memory long = new bytes(64);
        for (uint256 i; i < 64; ++i) {
            long[i] = "a";
        }
        vm.expectRevert(P00rNameRegistry.BadLabel.selector);
        reg.labelhashOf(string(long));
        assertEq(reg.labelhashOf("a-b-c"), keccak256("a-b-c"));
    }

    function test_claim_openWithoutGate() public {
        _setUpRegistry(false, false);
        P00rNameRegistry.Fields memory f = _fields(0);
        P00rNameRegistry.Voucher memory none;
        reg.claim("free", bob, f, _claimAuth(BOB_K, "free", f, 1), none);
        assertEq(reg.ownerOf(keccak256("free")), bob);
        // reserved stays reserved without a gate
        P00rNameRegistry.Auth memory a = _claimAuth(BOB_K, "house", f, 1);
        vm.expectRevert(P00rNameRegistry.IsReserved.selector);
        reg.claim("house", bob, f, a, none);
    }

    // ------------------------------------------------------------------ sunrise

    function test_sunrise_normalClaimRefusedForEnsLabel() public {
        ens.set(keccak256("vitalik"), ensOwner);
        P00rNameRegistry.Fields memory f = _fields(0);
        P00rNameRegistry.Auth memory a = _claimAuth(BOB_K, "vitalik", f, 1);
        P00rNameRegistry.Voucher memory v = _voucher("vitalik", bob, keccak256("s"), false);
        vm.expectRevert(P00rNameRegistry.ReservedForEns.selector);
        reg.claim("vitalik", bob, f, a, v);
        // after the window, anyone with an invite
        vm.warp(reg.sunriseEnd());
        dl = uint64(block.timestamp + 1 hours);
        a = _claimAuth(BOB_K, "vitalik", f, 1);
        v = _voucher("vitalik", bob, keccak256("s"), false);
        reg.claim("vitalik", bob, f, a, v);
        assertEq(reg.ownerOf(keccak256("vitalik")), bob);
    }

    function test_sunrise_ensOwnerNamesOwnerKey() public {
        ens.set(keccak256("oucan"), ensOwner);
        P00rNameRegistry.Fields memory f = _fields(aliceKey);
        P00rNameRegistry.Auth memory a = _claimAuth(ALICE_K, "oucan", f, 1);
        bytes memory es = _sunriseSig("oucan", alice);
        P00rNameRegistry.Voucher memory v = _voucher("oucan", alice, _newTag(), false);
        vm.prank(relay);
        reg.claimSunrise("oucan", alice, f, a, v, dl, es);
        assertTrue(reg.inviteUsed(v.inviteTag), "the sunrise spends an invite too (N-02)");
        // ownership sits on the words key, not on the ENS address
        assertEq(reg.ownerOf(keccak256("oucan")), alice);
        assertTrue(alice != ensOwner);
    }

    function test_sunrise_refusals() public {
        P00rNameRegistry.Fields memory f = _fields(0);
        P00rNameRegistry.Auth memory a = _claimAuth(BOB_K, "oucan", f, 1);
        bytes memory es = _sunriseSig("oucan", bob);
        P00rNameRegistry.Voucher memory v = _voucher("oucan", bob, _newTag(), false);
        // no ENS owner
        vm.expectRevert(P00rNameRegistry.NotEnsOwner.selector);
        reg.claimSunrise("oucan", bob, f, a, v, dl, es);
        // signed by someone else than the ENS owner
        ens.set(keccak256("oucan"), address(0x1234));
        vm.expectRevert(P00rNameRegistry.NotEnsOwner.selector);
        reg.claimSunrise("oucan", bob, f, a, v, dl, es);
        // the ENS signature names another owner key (front-run with a different owner)
        ens.set(keccak256("oucan"), ensOwner);
        P00rNameRegistry.Auth memory aa = _claimAuth(ALICE_K, "oucan", f, 1);
        P00rNameRegistry.Voucher memory va = _voucher("oucan", alice, _newTag(), false);
        vm.expectRevert(P00rNameRegistry.NotEnsOwner.selector);
        reg.claimSunrise("oucan", alice, f, aa, va, dl, es);
        // the ENS signature names another nonce than the claim's (N-04)
        bytes memory es9 = _sunriseSigN("oucan", bob, 9);
        vm.expectRevert(P00rNameRegistry.NotEnsOwner.selector);
        reg.claimSunrise("oucan", bob, f, a, v, dl, es9);
        // no voucher, or a voucher for another owner (N-02)
        P00rNameRegistry.Voucher memory none;
        vm.expectRevert(P00rNameRegistry.Expired.selector);
        reg.claimSunrise("oucan", bob, f, a, none, dl, es);
        vm.expectRevert(P00rNameRegistry.BadVoucher.selector);
        reg.claimSunrise("oucan", bob, f, a, va, dl, es);
        // reserved labels stay reserved
        ens.set(keccak256("house"), ensOwner);
        P00rNameRegistry.Auth memory ah = _claimAuth(BOB_K, "house", f, 1);
        bytes memory esh = _sunriseSig("house", bob);
        P00rNameRegistry.Voucher memory vh = _voucher("house", bob, _newTag(), true);
        vm.expectRevert(P00rNameRegistry.IsReserved.selector);
        reg.claimSunrise("house", bob, f, ah, vh, dl, esh);
        // after the window
        vm.warp(reg.sunriseEnd());
        vm.expectRevert(P00rNameRegistry.NotSunrise.selector);
        reg.claimSunrise("oucan", bob, f, a, v, dl, es);
    }

    function test_sunrise_noneWithoutSource() public {
        _setUpRegistry(true, false);
        P00rNameRegistry.Fields memory f = _fields(0);
        P00rNameRegistry.Auth memory a = _claimAuth(BOB_K, "oucan", f, 1);
        P00rNameRegistry.Voucher memory none;
        vm.expectRevert(P00rNameRegistry.NotSunrise.selector);
        reg.claimSunrise("oucan", bob, f, a, none, dl, "");
    }

    function test_standIn_fixedList() public {
        bytes32[] memory l = new bytes32[](1);
        address[] memory o = new address[](1);
        (l[0], o[0]) = (keccak256("oucan"), ensOwner);
        EnsOwnerStandIn s = new EnsOwnerStandIn(l, o);
        assertEq(s.ownerOfLabel(keccak256("oucan")), ensOwner);
        assertEq(s.ownerOfLabel(keccak256("other")), address(0));
        vm.expectRevert(EnsOwnerStandIn.BadParams.selector);
        new EnsOwnerStandIn(l, new address[](0));
    }

    // The ENSv2-first source (R1, R4) and ERC-1271 owners (R2): test/names/EnsSources.t.sol.

    // ------------------------------------------------------------------ owner intents

    function test_update() public {
        bytes32 lh = _claim(ALICE_K, "oucan");
        P00rNameRegistry.Fields memory f = _fields(0);
        f.resolverRef = bytes("http://resolver.onion");
        reg.update(lh, f, _updateAuth(ALICE_K, lh, f, 2));
        P00rNameRegistry.Record memory r = reg.recordOf(lh);
        assertEq(r.p00lAddrHash, 0);
        assertEq(r.extHash, _ext(f));
        assertEq(r.nonce, 2);
        // replay refused
        P00rNameRegistry.Auth memory a = _updateAuth(ALICE_K, lh, f, 2);
        vm.expectRevert(P00rNameRegistry.StaleNonce.selector);
        reg.update(lh, f, a);
        // not the owner
        a = _updateAuth(BOB_K, lh, f, 3);
        vm.expectRevert(P00rNameRegistry.BadSignature.selector);
        reg.update(lh, f, a);
        // a jump is refused too: exactly the next nonce (N-01)
        f.zcashShielded = "";
        f.resolverRef = "";
        a = _updateAuth(ALICE_K, lh, f, 7);
        vm.expectRevert(P00rNameRegistry.StaleNonce.selector);
        reg.update(lh, f, a);
        // empty both: extHash 0
        reg.update(lh, f, _updateAuth(ALICE_K, lh, f, 3));
        assertEq(reg.recordOf(lh).extHash, 0);
    }

    function test_renew_andGrace() public {
        bytes32 lh = _claim(ALICE_K, "oucan");
        uint64 e = reg.recordOf(lh).expires;
        // via-IR may reuse an earlier read of block.timestamp after vm.warp: keep the clock here
        uint256 t = uint256(e) + 1;
        vm.warp(t);
        assertEq(reg.ownerOf(lh), address(0));
        assertFalse(reg.available(lh));
        dl = uint64(t + 1 hours);
        // updates refused while expired
        P00rNameRegistry.Fields memory f = _fields(0);
        P00rNameRegistry.Auth memory ua = _updateAuth(ALICE_K, lh, f, 2);
        vm.expectRevert(P00rNameRegistry.NotActive.selector);
        reg.update(lh, f, ua);
        // renewal in grace
        reg.renew(lh, _renewAuth(ALICE_K, lh, 2));
        assertEq(reg.recordOf(lh).expires, t + 365 days);
        assertEq(reg.ownerOf(lh), alice);
        // past grace: renewal refused, label free
        t += 365 days + 30 days + 1;
        vm.warp(t);
        dl = uint64(t + 1 hours);
        P00rNameRegistry.Auth memory ra = _renewAuth(ALICE_K, lh, 3);
        vm.expectRevert(P00rNameRegistry.PastGrace.selector);
        reg.renew(lh, ra);
        assertTrue(reg.available(lh));
        _claim(BOB_K, "oucan");
        assertEq(reg.ownerOf(lh), bob);
        assertEq(reg.recordOf(lh).nonce, 3);
        assertEq(reg.recordOf(lh).generation, 2, "a second claim, a second generation");
        // the old owner's signatures cannot touch it
        P00rNameRegistry.Auth memory old = _renewAuth(ALICE_K, lh, 4);
        vm.expectRevert(P00rNameRegistry.BadSignature.selector);
        reg.renew(lh, old);
    }

    function test_renew_doesNotStack() public {
        bytes32 lh = _claim(ALICE_K, "oucan");
        reg.renew(lh, _renewAuth(ALICE_K, lh, 2));
        reg.renew(lh, _renewAuth(ALICE_K, lh, 3));
        assertEq(reg.recordOf(lh).expires, block.timestamp + 365 days);
    }

    function test_renew_unclaimed() public {
        bytes32 lh = keccak256("nobody");
        P00rNameRegistry.Auth memory a = _renewAuth(ALICE_K, lh, 1);
        vm.expectRevert(P00rNameRegistry.NotActive.selector);
        reg.renew(lh, a);
    }

    function test_transfer() public {
        bytes32 lh = _claim(ALICE_K, "oucan");
        // alice's record points at her p00l address and a Zcash address; a public 0x too
        P00rNameRegistry.Fields memory f = _fields(aliceKey);
        f.evmOptIn = alice;
        reg.update(lh, f, _updateAuth(ALICE_K, lh, f, 2));
        assertEq(reg.recordOf(lh).p00lAddrHash, aliceKey);
        vm.roll(block.number + 5);
        P00rNameRegistry.Auth memory t = _transferAuth(ALICE_K, lh, bob, 3);
        // 2026-12-09 (next deploy): the transfer clears the payment records, an empty RecordSet
        // at the transfer's nonce, after the Transferred event.
        vm.expectEmit(true, true, false, true, address(reg));
        emit P00rNameRegistry.Transferred(lh, bob, 3);
        vm.expectEmit(true, false, false, true, address(reg));
        emit P00rNameRegistry.RecordSet(lh, 3, 0, address(0), "", "");
        reg.transfer(lh, bob, t);
        assertEq(reg.ownerOf(lh), bob);
        P00rNameRegistry.Record memory r = reg.recordOf(lh);
        assertEq(r.p00lAddrHash, 0, "no p00l address of the previous owner");
        assertEq(r.evmOptIn, address(0), "no public 0x of the previous owner");
        assertEq(r.extHash, 0, "no Zcash address or resolver reference of the previous owner");
        assertEq(r.updatedBlock, block.number);
        assertEq(r.nonce, 3);
        assertEq(r.generation, 1, "a transfer keeps the generation");
        // the new owner sets theirs
        P00rNameRegistry.Fields memory g = _fields(0);
        reg.update(lh, g, _updateAuth(BOB_K, lh, g, 4));
        assertEq(reg.recordOf(lh).extHash, _ext(g));
        P00rNameRegistry.Auth memory a = _transferAuth(ALICE_K, lh, alice, 5);
        vm.expectRevert(P00rNameRegistry.BadSignature.selector);
        reg.transfer(lh, alice, a);
        a = _transferAuth(BOB_K, lh, address(0), 5);
        vm.expectRevert(P00rNameRegistry.BadParams.selector);
        reg.transfer(lh, address(0), a);
    }

    function test_release() public {
        bytes32 lh = _claim(ALICE_K, "oucan");
        reg.release(lh, _releaseAuth(ALICE_K, lh, 2));
        P00rNameRegistry.Record memory r = reg.recordOf(lh);
        assertEq(r.owner, address(0));
        assertEq(r.nonce, 2);
        assertEq(r.generation, 1, "a release keeps the generation");
        assertEq(r.p00lAddrHash, 0);
        assertTrue(reg.available(lh));
        // a new claim needs a higher nonce than the released one
        P00rNameRegistry.Fields memory f = _fields(0);
        P00rNameRegistry.Auth memory a = _claimAuth(BOB_K, "oucan", f, 2);
        P00rNameRegistry.Voucher memory v = _voucher("oucan", bob, keccak256("z"), false);
        vm.expectRevert(P00rNameRegistry.StaleNonce.selector);
        reg.claim("oucan", bob, f, a, v);
        // ... and exactly the next one, not a jump (N-01)
        a = _claimAuth(BOB_K, "oucan", f, 4);
        vm.expectRevert(P00rNameRegistry.StaleNonce.selector);
        reg.claim("oucan", bob, f, a, v);
        reg.claim("oucan", bob, f, _claimAuth(BOB_K, "oucan", f, 3), v);
        assertEq(reg.recordOf(lh).generation, 2);
    }

    /// N-05: a voucher may hold at most `VOUCHER_TTL` (900 s) past the block that includes it.
    function test_claim_voucherLifetimeBounded() public {
        P00rNameRegistry.Fields memory f = _fields(0);
        P00rNameRegistry.Auth memory a = _claimAuth(BOB_K, "bb", f, 1);
        P00rNameRegistry.Voucher memory v;
        v.inviteTag = keccak256("ttl");
        v.deadline = 1_800_000_000 + 901; // the clock of _setUpRegistry
        v.sig = _voucherSig("bb", bob, v.inviteTag, false, v.deadline);
        vm.expectRevert(P00rNameRegistry.BadVoucher.selector);
        reg.claim("bb", bob, f, a, v);
        v.deadline = 1_800_000_000 + 900;
        v.sig = _voucherSig("bb", bob, v.inviteTag, false, v.deadline);
        reg.claim("bb", bob, f, a, v);
        assertEq(reg.ownerOf(keccak256("bb")), bob);
    }

    function test_intentDeadline() public {
        bytes32 lh = _claim(ALICE_K, "oucan");
        P00rNameRegistry.Auth memory a = _renewAuth(ALICE_K, lh, 2);
        vm.warp(dl + 1);
        vm.expectRevert(P00rNameRegistry.Expired.selector);
        reg.renew(lh, a);
    }

    function test_highSSignatureRefused() public {
        bytes32 lh = _claim(ALICE_K, "oucan");
        P00rNameRegistry.Auth memory a = _renewAuth(ALICE_K, lh, 2);
        bytes memory sig = a.sig;
        bytes32 r;
        bytes32 s;
        assembly ("memory-safe") {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
        }
        uint8 v = uint8(sig[64]);
        uint256 n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        a.sig = abi.encodePacked(r, bytes32(n - uint256(s)), v == 27 ? uint8(28) : uint8(27));
        vm.expectRevert(P00rNameRegistry.BadSignature.selector);
        reg.renew(lh, a);
    }

    // ------------------------------------------------------------------ endings

    function test_endings_appendOnlyByCurator() public {
        vm.expectRevert(P00rNameRegistry.NotCurator.selector);
        reg.addEnding("arm");
        vm.prank(curatorAddr);
        reg.addEnding(unicode"бедный");
        assertEq(reg.endings().length, 5);
        vm.prank(curatorAddr);
        vm.expectRevert(P00rNameRegistry.BadParams.selector);
        reg.addEnding("poor");
        vm.prank(curatorAddr);
        vm.expectRevert(P00rNameRegistry.BadLabel.selector);
        reg.addEnding("Poor");
    }

    function test_endings_frozenWithoutCurator() public {
        string[] memory none = new string[](0);
        P00rNameRegistry r2 = new P00rNameRegistry(
            IP00lKeyPublished(address(keys)), gateAddr, address(0), IEnsOwnerSource(address(0)), 0, none, none
        );
        vm.prank(address(0));
        vm.expectRevert(P00rNameRegistry.NotCurator.selector);
        r2.addEnding("poor");
    }
}
