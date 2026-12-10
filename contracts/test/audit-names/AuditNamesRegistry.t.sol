// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {RegistryBase} from "../names/P00rNameRegistry.t.sol";
import {P00rNameRegistry, IP00lKeyPublished} from "../../src/names/P00rNameRegistry.sol";
import {IEnsOwnerSource, EnsV2OwnerSource, IEnsV2Registry, IOwnerOf} from "../../src/names/EnsOwnerSource.sol";

/// An ETH Registry whose `getStatus` does not exist (the interface the source assumes is "TO VERIFY");
/// its `ownerOf` names the holder.
contract V2NoStatus {
    function ownerOf(uint256) external pure returns (address) {
        return address(0xbeef);
    }
}

/// An ETH Registry whose `getStatus` answers a word wider than `uint8` (another ABI than assumed).
contract V2WideStatus {
    function getStatus(uint256) external pure returns (uint256) {
        return 258;
    }

    function ownerOf(uint256) external pure returns (address) {
        return address(0xbeef);
    }
}

/// An owner source that answers a word wider than an address.
contract WideSource {
    function ownerOfLabel(bytes32) external pure returns (uint256) {
        return type(uint256).max;
    }
}

/// Regression tests from the PoCs for the p00rnames registry (audit 2026-12-08,
/// an internal record). Each PoC passed on the audited code and showed the finding; since the
/// fixes (an internal record) each asserts that the
/// attack fails. Test names are the PoCs'. `FOUNDRY_PROFILE=names FOUNDRY_TEST=test/audit-names forge test`.
contract AuditNamesRegistryTest is RegistryBase {
    function setUp() public {
        _setUpRegistry(true, true);
    }

    // ------------------------------------------------------------------ N-01

    /// N-01 (Medium), fixed: nonces are sequential, so a claim at nonce 2^32 - 1 is refused, the
    /// label stays claimable, and after a lapse the next claimant's next nonce succeeds.
    function test_N01_maxNonceLocksTheLabelForever() public {
        string memory label = "squat";
        bytes32 lh = keccak256(bytes(label));
        uint32 MAX = type(uint32).max;
        P00rNameRegistry.Fields memory f = _fields(aliceKey);
        P00rNameRegistry.Auth memory a = _claimAuth(ALICE_K, label, f, MAX);
        P00rNameRegistry.Voucher memory v = _voucher(label, alice, _newTag(), false);
        vm.prank(relay);
        vm.expectRevert(P00rNameRegistry.StaleNonce.selector);
        reg.claim(label, alice, f, a, v);
        assertEq(reg.recordOf(lh).nonce, 0, "nothing stored");
        assertFalse(reg.inviteUsed(v.inviteTag), "a refused claim spends no invite");

        // The ordinary claim (nonce 1) goes through.
        vm.prank(relay);
        reg.claim(label, alice, f, _claimAuth(ALICE_K, label, f, 1), v);
        assertEq(reg.ownerOf(lh), alice);

        // A year and the grace later, Bob's next nonce claims it; jumps never do.
        vm.warp(block.timestamp + 365 days + 30 days + 1);
        dl = uint64(block.timestamp + 1 hours);
        assertTrue(reg.available(lh), "past grace: available");
        uint32[3] memory jumps = [uint32(3), uint32(1) << 31, MAX];
        P00rNameRegistry.Fields memory fb = _fields(bytes32(0));
        P00rNameRegistry.Voucher memory vb = _voucher(label, bob, _newTag(), false);
        for (uint256 i; i < 3; ++i) {
            P00rNameRegistry.Auth memory ab = _claimAuth(BOB_K, label, fb, jumps[i]);
            vm.prank(relay);
            vm.expectRevert(P00rNameRegistry.StaleNonce.selector);
            reg.claim(label, bob, fb, ab, vb);
        }
        vm.prank(relay);
        reg.claim(label, bob, fb, _claimAuth(BOB_K, label, fb, 2), vb);
        assertEq(reg.ownerOf(lh), bob, "the label was never locked");
    }

    /// N-01, the second way in, fixed: an `Update` cannot raise the nonce to the ceiling, so a
    /// lapse leaves the label claimable.
    function test_N01_updateToMaxNonceThenLapse() public {
        bytes32 lh = _claim(ALICE_K, "lapse");
        P00rNameRegistry.Fields memory f = _fields(aliceKey);
        P00rNameRegistry.Auth memory up = _updateAuth(ALICE_K, lh, f, type(uint32).max);
        vm.prank(relay);
        vm.expectRevert(P00rNameRegistry.StaleNonce.selector);
        reg.update(lh, f, up);
        vm.warp(block.timestamp + 365 days + 30 days + 1);
        dl = uint64(block.timestamp + 1 hours);
        P00rNameRegistry.Fields memory fb = _fields(bytes32(0));
        P00rNameRegistry.Voucher memory vb = _voucher("lapse", bob, _newTag(), false);
        vm.prank(relay);
        reg.claim("lapse", bob, fb, _claimAuth(BOB_K, "lapse", fb, 2), vb);
        assertEq(reg.ownerOf(lh), bob);
    }

    // ------------------------------------------------------------------ N-02

    /// N-02 (Medium at the public-testnet stage), fixed by decision (DECISIONS 2026-12-08): a
    /// sunrise claim needs the gate's voucher too, so one name per invite holds; an ENS holder with
    /// no invite claims nothing, and one invite claims one label only.
    function test_N02_sunriseClaimsManyLabelsWithoutAnInvite() public {
        string[4] memory labels = ["coinbase", "uniswap", "satoshi", "vitalik"];
        P00rNameRegistry.Voucher memory none;
        for (uint256 i; i < labels.length; ++i) {
            bytes32 lh = keccak256(bytes(labels[i]));
            ens.set(lh, ensOwner); // the squatter's free Sepolia registration
            P00rNameRegistry.Fields memory f = _fields(bytes32(0));
            P00rNameRegistry.Auth memory a = _claimAuth(BOB_K, labels[i], f, 1);
            bytes memory es = _sunriseSig(labels[i], bob);
            vm.prank(relay);
            vm.expectRevert(P00rNameRegistry.Expired.selector); // an empty voucher: deadline 0
            reg.claimSunrise(labels[i], bob, f, a, none, dl, es);
            assertEq(reg.ownerOf(lh), address(0), "no voucher, no name");
        }
        // One invite: one sunrise name, then the tag is spent.
        bytes32 tag = _newTag();
        P00rNameRegistry.Fields memory f0 = _fields(bytes32(0));
        vm.prank(relay);
        reg.claimSunrise(
            labels[0], bob, f0, _claimAuth(BOB_K, labels[0], f0, 1), _voucher(labels[0], bob, tag, false), dl,
            _sunriseSig(labels[0], bob)
        );
        assertEq(reg.ownerOf(keccak256(bytes(labels[0]))), bob);
        P00rNameRegistry.Auth memory a1 = _claimAuth(BOB_K, labels[1], f0, 1);
        P00rNameRegistry.Voucher memory v1 = _voucher(labels[1], bob, tag, false);
        bytes memory es1 = _sunriseSig(labels[1], bob);
        vm.prank(relay);
        vm.expectRevert(P00rNameRegistry.InviteUsed.selector);
        reg.claimSunrise(labels[1], bob, f0, a1, v1, dl, es1);
    }

    // ------------------------------------------------------------------ N-03

    function _regWith(IEnsOwnerSource src) internal returns (P00rNameRegistry r) {
        string[] memory none = new string[](0);
        r = new P00rNameRegistry(IP00lKeyPublished(address(keys)), address(0), curatorAddr, src, 90, none, none);
    }

    function _openClaim(P00rNameRegistry r2, string memory label) internal view returns (P00rNameRegistry.Auth memory a) {
        bytes32 dom = _domain("p00rtal-p00rnames", address(r2));
        P00rNameRegistry.Fields memory f = _fields(bytes32(0));
        a.nonce = 1;
        a.deadline = dl;
        a.sig = _sign(
            BOB_K,
            dom,
            keccak256(abi.encode(CLAIM_T, keccak256(bytes(label)), bob, f.p00lAddrHash, _ext(f), f.evmOptIn, uint32(1), dl))
        );
    }

    /// N-03 (Low), fixed: a missing or reverting `getStatus` is unknown, not "nobody": the source
    /// reverts `EnsUnknown` and the registry refuses the claim during the sunrise; after it, the
    /// source is not read and the claim goes through.
    function test_N03_v2SourceFailsOpenOnAMissingGetStatus() public {
        EnsV2OwnerSource src =
            new EnsV2OwnerSource(IEnsV2Registry(address(new V2NoStatus())), IOwnerOf(address(0)), address(0));
        vm.expectRevert(EnsV2OwnerSource.EnsUnknown.selector);
        src.ownerOfLabel(keccak256("held"));
        P00rNameRegistry r2 = _regWith(src);
        assertTrue(r2.inSunrise());
        P00rNameRegistry.Fields memory f = _fields(bytes32(0));
        P00rNameRegistry.Auth memory a = _openClaim(r2, "held");
        P00rNameRegistry.Voucher memory none;
        vm.expectRevert(P00rNameRegistry.EnsUnknown.selector);
        r2.claim("held", bob, f, a, none);
        assertEq(r2.ownerOf(keccak256("held")), address(0), "the ENS holder's label is not taken");
        uint256 end = r2.sunriseEnd();
        vm.warp(end);
        dl = uint64(end + 1 hours);
        r2.claim("held", bob, f, _openClaim(r2, "held"), none);
        assertEq(r2.ownerOf(keccak256("held")), bob, "after the sunrise the source is not read");
    }

    /// N-03, the other way, fixed: a `getStatus` answer that does not decode as a status is a clean
    /// `EnsUnknown` (no decoding revert), and so is an owner source answering a word wider than an
    /// address; the label is held back, never handed out.
    function test_N03_v2SourceRevertsOnAWideStatus() public {
        EnsV2OwnerSource src =
            new EnsV2OwnerSource(IEnsV2Registry(address(new V2WideStatus())), IOwnerOf(address(0)), address(0));
        vm.expectRevert(EnsV2OwnerSource.EnsUnknown.selector);
        src.ownerOfLabel(keccak256("any"));
        P00rNameRegistry r2 = _regWith(src);
        P00rNameRegistry.Fields memory f = _fields(bytes32(0));
        P00rNameRegistry.Auth memory a = _openClaim(r2, "any");
        P00rNameRegistry.Voucher memory none;
        vm.expectRevert(P00rNameRegistry.EnsUnknown.selector);
        r2.claim("any", bob, f, a, none);
        P00rNameRegistry r3 = _regWith(IEnsOwnerSource(address(new WideSource())));
        P00rNameRegistry.Auth memory a3 = _openClaim(r3, "any");
        vm.expectRevert(P00rNameRegistry.EnsUnknown.selector);
        r3.claim("any", bob, f, a3, none);
    }

    // ------------------------------------------------------------------ N-04

    /// N-04 (Low), fixed: an intent signed under one claim names its generation; after a lapse and
    /// a new claim by the same key the old, unsent Release no longer verifies.
    function test_N04_unsentReleaseRevivesAfterReclaim() public {
        bytes32 lh = _claim(ALICE_K, "revive");
        assertEq(reg.recordOf(lh).generation, 1);
        // Signed under the first claim and never sent: Release at nonce 3 (the next nonce after the
        // re-claim below), a far deadline.
        uint64 far = uint64(block.timestamp + 3 * 365 days);
        P00rNameRegistry.Auth memory old;
        old.nonce = 3;
        old.deadline = far;
        old.sig = _sign(ALICE_K, _dom(), keccak256(abi.encode(RELEASE_T, lh, uint32(1), uint32(3), far)));

        // She forgets to renew; past grace she claims it again (nonce 2, generation 2).
        vm.warp(block.timestamp + 365 days + 30 days + 1);
        dl = uint64(block.timestamp + 1 hours);
        P00rNameRegistry.Fields memory f = _fields(aliceKey);
        P00rNameRegistry.Voucher memory v = _voucher("revive", alice, _newTag(), false);
        vm.prank(relay);
        reg.claim("revive", alice, f, _claimAuth(ALICE_K, "revive", f, 2), v);
        assertEq(reg.ownerOf(lh), alice);
        assertEq(reg.recordOf(lh).generation, 2);

        // The old signature is dead.
        vm.prank(makeAddr("anyone"));
        vm.expectRevert(P00rNameRegistry.BadSignature.selector);
        reg.release(lh, old);
        assertEq(reg.ownerOf(lh), alice, "the fresh name stays");
    }

    /// N-04, the sunrise signature, fixed: it names the claim's nonce, so after a release the same
    /// ENS signature cannot claim the label again.
    function test_N04_sunriseSignatureIsReusable() public {
        string memory label = "ensname";
        bytes32 lh = keccak256(bytes(label));
        ens.set(lh, ensOwner);
        bytes memory es = _sunriseSig(label, alice); // nonce 1
        P00rNameRegistry.Fields memory f = _fields(aliceKey);
        vm.prank(relay);
        reg.claimSunrise(label, alice, f, _claimAuth(ALICE_K, label, f, 1), _voucher(label, alice, _newTag(), false), dl, es);
        vm.prank(relay);
        reg.release(lh, _releaseAuth(ALICE_K, lh, 2));
        P00rNameRegistry.Auth memory a3 = _claimAuth(ALICE_K, label, f, 3);
        P00rNameRegistry.Voucher memory v3 = _voucher(label, alice, _newTag(), false);
        vm.prank(relay);
        vm.expectRevert(P00rNameRegistry.NotEnsOwner.selector);
        reg.claimSunrise(label, alice, f, a3, v3, dl, es);
        assertEq(reg.ownerOf(lh), address(0), "the ENS signature was used once");
    }

    // ------------------------------------------------------------------ N-05

    /// N-05 (Info), fixed: a voucher whose deadline is more than `VOUCHER_TTL` (900 s) past the
    /// including block is refused on chain, whatever the gate signed.
    function test_N05_voucherLifetimeIsNotBoundedOnChain() public {
        string memory label = "longvoucher";
        P00rNameRegistry.Voucher memory v;
        v.inviteTag = _newTag();
        v.deadline = uint64(block.timestamp + 365 days);
        v.sig = _sign(
            GATE_K, _dom(), keccak256(abi.encode(VOUCHER_T, keccak256(bytes(label)), alice, v.inviteTag, false, v.deadline))
        );
        vm.warp(block.timestamp + 200 days);
        dl = uint64(block.timestamp + 1 hours);
        P00rNameRegistry.Fields memory f = _fields(aliceKey);
        P00rNameRegistry.Auth memory a = _claimAuth(ALICE_K, label, f, 1);
        vm.prank(relay);
        vm.expectRevert(P00rNameRegistry.BadVoucher.selector);
        reg.claim(label, alice, f, a, v);
        assertEq(reg.ownerOf(keccak256(bytes(label))), address(0), "a 200-day-old voucher claims nothing");
        assertEq(reg.VOUCHER_TTL(), 900);
    }
}
