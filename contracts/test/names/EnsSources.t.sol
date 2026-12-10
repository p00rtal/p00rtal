// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {RegistryBase} from "./P00rNameRegistry.t.sol";
import {P00rNameRegistry, IP00lKeyPublished} from "../../src/names/P00rNameRegistry.sol";
import {
    IEnsOwnerSource,
    EnsV2OwnerSource,
    WeiOwnerSource,
    IEnsV2Registry,
    IOwnerOf
} from "../../src/names/EnsOwnerSource.sol";

/// ENSv2's ETH Registry as documented: a status per labelhash, `ownerOf` 0 once expired.
contract MockV2 is IEnsV2Registry {
    mapping(uint256 => uint8) public st;
    mapping(uint256 => address) public o;
    mapping(uint256 => uint64) public exp;
    bool public broken;

    function set(uint256 id, uint8 s, address a, uint64 e) external {
        (st[id], o[id], exp[id]) = (s, a, e);
    }

    function breakIt() external {
        broken = true;
    }

    function getStatus(uint256 id) external view returns (uint8) {
        require(!broken, "broken");
        // an expired name is AVAILABLE
        if (st[id] == 2 && block.timestamp >= exp[id]) return 0;
        return st[id];
    }

    function ownerOf(uint256 id) external view returns (address) {
        return block.timestamp >= exp[id] ? address(0) : o[id];
    }
}

/// The v1 Base Registrar: `ownerOf` reverts from the moment a name expires (grace included).
contract MockRegistrar is IOwnerOf {
    mapping(uint256 => address) public o;
    mapping(uint256 => uint64) public exp;

    function set(uint256 id, address a, uint64 e) external {
        (o[id], exp[id]) = (a, e);
    }

    function ownerOf(uint256 id) external view returns (address) {
        require(exp[id] > block.timestamp, "expired");
        return o[id];
    }
}

/// The v1 Name Wrapper: answers its stored owner (through the grace period).
contract MockWrapper1 is IOwnerOf {
    mapping(uint256 => address) public o;

    function set(uint256 id, address a) external {
        o[id] = a;
    }

    function ownerOf(uint256 id) external view returns (address) {
        return o[id];
    }
}

/// `.wei`'s NameNFT: `ownerOf` ignores expiry; `isExpired` and `inGracePeriod` say it.
contract MockWei {
    mapping(uint256 => address) public o;
    mapping(uint256 => bool) public expired;
    mapping(uint256 => bool) public grace;

    function set(uint256 id, address a, bool e, bool g) external {
        (o[id], expired[id], grace[id]) = (a, e, g);
    }

    function ownerOf(uint256 id) external view returns (address) {
        require(o[id] != address(0), "NOT_MINTED");
        return o[id];
    }

    function isExpired(uint256 id) external view returns (bool) {
        return expired[id];
    }

    function inGracePeriod(uint256 id) external view returns (bool) {
        return grace[id];
    }
}

/// A 1-of-1 Safe stand-in: ERC-1271 says yes when its current signer signed the hash.
contract MockSafe {
    address public signer;
    bool public reverts;

    constructor(address s) {
        signer = s;
    }

    function setSigner(address s) external {
        signer = s;
    }

    function setReverts(bool r) external {
        reverts = r;
    }

    function isValidSignature(bytes32 h, bytes calldata sig) external view returns (bytes4) {
        require(!reverts, "nope");
        if (sig.length != 65) return 0xffffffff;
        bytes32 r = bytes32(sig[0:32]);
        bytes32 s = bytes32(sig[32:64]);
        uint8 v = uint8(sig[64]);
        return ecrecover(h, v, r, s) == signer ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
    }
}

/// A contract that answers the magic value for anything: only its own name is at risk.
contract YesMan {
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        return 0x1626ba7e;
    }
}

/// R1, R4 (an internal record): the ENSv2-first owner source and the `.wei` one.
contract EnsSourcesTest is RegistryBase {
    bytes32 internal constant ETH_NODE = 0x93cdeb708b7545dc668eb9280176169d1c33cfd8ed6f04690a0bcc88a93fc4ae;
    MockV2 internal v2;
    MockRegistrar internal br;
    MockWrapper1 internal nw;
    EnsV2OwnerSource internal src;

    function setUp() public {
        _setUpRegistry(true, true);
        v2 = new MockV2();
        br = new MockRegistrar();
        nw = new MockWrapper1();
        src = new EnsV2OwnerSource(IEnsV2Registry(address(v2)), IOwnerOf(address(br)), address(nw));
    }

    function test_v2_registeredReadsV2Owner() public {
        uint256 id = uint256(keccak256("oucan"));
        v2.set(id, 2, ensOwner, uint64(block.timestamp + 30 days));
        // a stale v1 registrant is never read for a v2 name
        br.set(id, bob, uint64(block.timestamp + 30 days));
        assertEq(src.ownerOfLabel(keccak256("oucan")), ensOwner);
    }

    function test_v2_expiredIsNotOwned() public {
        uint256 id = uint256(keccak256("oucan"));
        v2.set(id, 2, ensOwner, uint64(block.timestamp + 1 days));
        vm.warp(block.timestamp + 1 days);
        assertEq(src.ownerOfLabel(keccak256("oucan")), address(0));
    }

    function test_v2_reservedFallsBackToV1Registrant() public {
        uint256 id = uint256(keccak256("oucan"));
        v2.set(id, 1, address(0), 0);
        br.set(id, ensOwner, uint64(block.timestamp + 30 days));
        assertEq(src.ownerOfLabel(keccak256("oucan")), ensOwner);
    }

    function test_v1_wrappedReadsWrapperOwner() public {
        uint256 id = uint256(keccak256("oucan"));
        v2.set(id, 1, address(0), 0);
        br.set(id, address(nw), uint64(block.timestamp + 30 days));
        bytes32 node = keccak256(abi.encodePacked(ETH_NODE, keccak256("oucan")));
        nw.set(uint256(node), bob);
        assertEq(src.ownerOfLabel(keccak256("oucan")), bob);
    }

    /// R4: in v1's grace period the registrar reverts; the wrapper still answers, and is not read.
    function test_v1_graceIsNotOwned() public {
        uint256 id = uint256(keccak256("oucan"));
        v2.set(id, 1, address(0), 0);
        br.set(id, address(nw), uint64(block.timestamp + 1 days));
        nw.set(uint256(keccak256(abi.encodePacked(ETH_NODE, keccak256("oucan")))), bob);
        vm.warp(block.timestamp + 1 days + 10 days);
        assertEq(src.ownerOfLabel(keccak256("oucan")), address(0));
    }

    /// Audit N-03: unknown reads as nobody; a broken registry is `EnsUnknown`, never "nobody".
    function test_unknownIsNobodyAndBrokenFailsClosed() public {
        assertEq(src.ownerOfLabel(keccak256("nobody")), address(0));
        v2.breakIt();
        vm.expectRevert(EnsV2OwnerSource.EnsUnknown.selector);
        src.ownerOfLabel(keccak256("oucan"));
    }

    function test_constructorRefusals() public {
        vm.expectRevert(EnsV2OwnerSource.BadParams.selector);
        new EnsV2OwnerSource(IEnsV2Registry(address(0x77)), IOwnerOf(address(br)), address(nw));
        vm.expectRevert(EnsV2OwnerSource.BadParams.selector);
        new EnsV2OwnerSource(IEnsV2Registry(address(v2)), IOwnerOf(address(0x78)), address(nw));
        vm.expectRevert(EnsV2OwnerSource.BadParams.selector);
        new EnsV2OwnerSource(IEnsV2Registry(address(v2)), IOwnerOf(address(br)), address(0x79));
        // v2 alone is allowed (no v1 names left to read)
        EnsV2OwnerSource only = new EnsV2OwnerSource(IEnsV2Registry(address(v2)), IOwnerOf(address(0)), address(0));
        v2.set(uint256(keccak256("oucan")), 1, address(0), 0);
        // a RESERVED (v1) name it cannot read: unknown, fail closed (audit N-03)
        vm.expectRevert(EnsV2OwnerSource.EnsUnknown.selector);
        only.ownerOfLabel(keccak256("oucan"));
    }

    /// Fuzz: the source against a model of the two worlds.
    function testFuzz_v2FirstModel(
        bytes32 lh,
        uint8 status,
        address v2Owner,
        address v1Owner,
        address wrapped,
        bool isWrapped,
        uint32 v2Left,
        uint32 v1Left,
        uint32 later
    ) public {
        status = uint8(bound(status, 0, 3));
        vm.assume(v1Owner != address(nw));
        uint256 id = uint256(lh);
        uint64 now0 = uint64(block.timestamp);
        v2.set(id, status, v2Owner, now0 + v2Left);
        br.set(id, isWrapped ? address(nw) : v1Owner, now0 + v1Left);
        nw.set(uint256(keccak256(abi.encodePacked(ETH_NODE, lh))), wrapped);
        vm.warp(uint256(now0) + later);
        address want;
        uint8 effective = status == 2 && block.timestamp >= now0 + uint256(v2Left) ? 0 : status;
        if (effective > 2) {
            // a status outside AVAILABLE/RESERVED/REGISTERED: unknown, fail closed (audit N-03)
            vm.expectRevert(EnsV2OwnerSource.EnsUnknown.selector);
            src.ownerOfLabel(lh);
            return;
        }
        if (effective == 2) {
            want = v2Owner;
        } else if (effective == 1 && now0 + uint256(v1Left) > block.timestamp) {
            want = isWrapped ? wrapped : v1Owner;
        }
        assertEq(src.ownerOfLabel(lh), want);
    }

    // ------------------------------------------------------------------ .wei (R4, R5)

    function test_wei_expiryAndGraceAreNotOwned() public {
        MockWei w = new MockWei();
        WeiOwnerSource s = new WeiOwnerSource(address(w));
        // namehash("wei")
        assertEq(s.WEI_NODE(), keccak256(abi.encodePacked(bytes32(0), keccak256("wei"))));
        uint256 id = uint256(keccak256(abi.encodePacked(s.WEI_NODE(), keccak256("oucan"))));
        assertEq(s.ownerOfLabel(keccak256("oucan")), address(0), "never minted");
        w.set(id, bob, false, false);
        assertEq(s.ownerOfLabel(keccak256("oucan")), bob);
        w.set(id, bob, false, true);
        assertEq(s.ownerOfLabel(keccak256("oucan")), address(0), "grace");
        w.set(id, bob, true, false);
        assertEq(s.ownerOfLabel(keccak256("oucan")), address(0), "expired, ownerOf still answers");
        vm.expectRevert(WeiOwnerSource.BadParams.selector);
        new WeiOwnerSource(address(0x99));
    }

    function testFuzz_wei(bytes32 lh, address o, bool e, bool g) public {
        MockWei w = new MockWei();
        WeiOwnerSource s = new WeiOwnerSource(address(w));
        w.set(uint256(keccak256(abi.encodePacked(s.WEI_NODE(), lh))), o, e, g);
        assertEq(s.ownerOfLabel(lh), (e || g) ? address(0) : o);
    }

    // ------------------------------------------------------------------ the registry with R1's source

    /// R4 end to end: during the sunrise, a label whose ENS name is in its grace period is not held
    /// back, and its lapsed holder cannot claim it by sunrise.
    function test_registry_graceLabelIsFree() public {
        string[] memory e = new string[](1);
        e[0] = "p00r";
        reg = new P00rNameRegistry(
            IP00lKeyPublished(address(keys)), gateAddr, curatorAddr, IEnsOwnerSource(address(src)), 90, e, new string[](0)
        );
        uint256 id = uint256(keccak256("lapsed"));
        v2.set(id, 1, address(0), 0);
        br.set(id, ensOwner, uint64(block.timestamp + 1 days));
        P00rNameRegistry.Fields memory f = _fields(0);
        // while owned: held back
        P00rNameRegistry.Auth memory a = _claimAuth(BOB_K, "lapsed", f, 1);
        P00rNameRegistry.Voucher memory v = _voucher("lapsed", bob, keccak256("t"), false);
        vm.expectRevert(P00rNameRegistry.ReservedForEns.selector);
        reg.claim("lapsed", bob, f, a, v);
        // in grace: free, and no sunrise claim
        vm.warp(block.timestamp + 2 days);
        dl = uint64(block.timestamp + 1 hours);
        a = _claimAuth(ALICE_K, "lapsed", f, 1);
        bytes memory es = _sunriseSig("lapsed", alice);
        P00rNameRegistry.Voucher memory va = _voucher("lapsed", alice, _newTag(), false);
        vm.expectRevert(P00rNameRegistry.NotEnsOwner.selector);
        reg.claimSunrise("lapsed", alice, f, a, va, dl, es);
        a = _claimAuth(BOB_K, "lapsed", f, 1);
        v = _voucher("lapsed", bob, keccak256("t"), false);
        reg.claim("lapsed", bob, f, a, v);
        assertEq(reg.ownerOf(keccak256("lapsed")), bob);
    }
}

/// R2: ERC-1271 owners (Safes) in the sunrise and the owner intents.
contract Erc1271Test is RegistryBase {
    uint256 internal constant SIGNER_K = 0x5afe;
    uint256 internal constant SIGNER2_K = 0x5afe2;
    MockSafe internal safe;

    function setUp() public {
        _setUpRegistry(true, true);
        safe = new MockSafe(vm.addr(SIGNER_K));
    }

    function _claimFor(address owner, uint256 k, string memory label, P00rNameRegistry.Fields memory f, uint32 n)
        internal
        view
        returns (P00rNameRegistry.Auth memory a)
    {
        a.nonce = n;
        a.deadline = dl;
        a.sig = _sign(
            k, _dom(), keccak256(abi.encode(CLAIM_T, keccak256(bytes(label)), owner, f.p00lAddrHash, _ext(f), f.evmOptIn, n, dl))
        );
    }

    function test_sunrise_safeOwnsTheEnsName() public {
        ens.set(keccak256("oucan"), address(safe));
        P00rNameRegistry.Fields memory f = _fields(aliceKey);
        P00rNameRegistry.Auth memory a = _claimAuth(ALICE_K, "oucan", f, 1);
        P00rNameRegistry.Voucher memory v = _voucher("oucan", alice, _newTag(), false);
        bytes memory wrong =
            _sign(SIGNER2_K, _dom(), keccak256(abi.encode(SUNRISE_T, keccak256("oucan"), alice, uint32(1), dl)));
        vm.expectRevert(P00rNameRegistry.NotEnsOwner.selector);
        reg.claimSunrise("oucan", alice, f, a, v, dl, wrong);
        safe.setReverts(true);
        bytes memory es =
            _sign(SIGNER_K, _dom(), keccak256(abi.encode(SUNRISE_T, keccak256("oucan"), alice, uint32(1), dl)));
        vm.expectRevert(P00rNameRegistry.NotEnsOwner.selector);
        reg.claimSunrise("oucan", alice, f, a, v, dl, es);
        safe.setReverts(false);
        reg.claimSunrise("oucan", alice, f, a, v, dl, es);
        assertEq(reg.ownerOf(keccak256("oucan")), alice);
    }

    function test_owner_safeClaimsTransfersAndRotates() public {
        P00rNameRegistry.Fields memory f = _fields(0);
        P00rNameRegistry.Auth memory a = _claimFor(address(safe), SIGNER_K, "treasury", f, 1);
        P00rNameRegistry.Voucher memory v = _voucher("treasury", address(safe), _newTag(), false);
        reg.claim("treasury", address(safe), f, a, v);
        bytes32 lh = keccak256("treasury");
        assertEq(reg.ownerOf(lh), address(safe));
        // a renewal signed by the Safe's signer
        reg.renew(lh, _renewAuth(SIGNER_K, lh, 2));
        // the Safe rotates its signer: the old one's signature no longer counts (read at call time)
        safe.setSigner(vm.addr(SIGNER2_K));
        P00rNameRegistry.Auth memory t = _transferAuth(SIGNER_K, lh, bob, 3);
        vm.expectRevert(P00rNameRegistry.BadSignature.selector);
        reg.transfer(lh, bob, t);
        reg.transfer(lh, bob, _transferAuth(SIGNER2_K, lh, bob, 3));
        assertEq(reg.ownerOf(lh), bob);
    }

    /// The gate's voucher stays ECDSA: a contract gate is not asked.
    function test_voucherStaysEcdsa() public {
        YesMan y = new YesMan();
        string[] memory e = new string[](1);
        e[0] = "p00r";
        reg = new P00rNameRegistry(
            IP00lKeyPublished(address(keys)), address(y), curatorAddr, IEnsOwnerSource(address(0)), 0, e, new string[](0)
        );
        P00rNameRegistry.Fields memory f = _fields(0);
        P00rNameRegistry.Auth memory a = _claimAuth(BOB_K, "oucan", f, 1);
        P00rNameRegistry.Voucher memory v = _voucher("oucan", bob, keccak256("x"), false);
        vm.expectRevert(P00rNameRegistry.BadVoucher.selector);
        reg.claim("oucan", bob, f, a, v);
    }

    /// Fuzz: random bytes never pass for an EOA owner, and a contract owner's answer decides alone.
    function testFuzz_signatureBytes(bytes memory sig, bool yes) public {
        bytes32 lh = _claim(ALICE_K, "oucan");
        P00rNameRegistry.Auth memory a = P00rNameRegistry.Auth({nonce: 2, deadline: dl, sig: sig});
        vm.expectRevert(P00rNameRegistry.BadSignature.selector);
        reg.renew(lh, a);
        // a contract owner that says yes (or no) to anything
        address c = yes ? address(new YesMan()) : address(new MockSafe(address(1)));
        P00rNameRegistry.Fields memory f = _fields(0);
        P00rNameRegistry.Auth memory ca = P00rNameRegistry.Auth({nonce: 1, deadline: dl, sig: sig});
        P00rNameRegistry.Voucher memory v = _voucher("contract", c, _newTag(), false);
        if (!yes) vm.expectRevert(P00rNameRegistry.BadSignature.selector);
        reg.claim("contract", c, f, ca, v);
    }
}
