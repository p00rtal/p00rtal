// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {LaneZVerifier, ISP1Verifier} from "../src/LaneZVerifier.sol";
import {IZcashProofVerifier} from "../src/interfaces/IZcashProofVerifier.sol";
import {MockZcashProofVerifier} from "./mocks/MockZcashProofVerifier.sol";

/// SP1 stand-in: accepts exactly the (vkey, public values, proof) triples it was told about,
/// and reverts otherwise, as `SP1VerifierGroth16.verifyProof` does.
contract MockSP1 is ISP1Verifier {
    mapping(bytes32 => bool) public ok;

    error InvalidProof();

    function allow(bytes32 vkey, bytes calldata pv, bytes calldata proof) external {
        ok[keccak256(abi.encode(vkey, pv, proof))] = true;
    }

    function verifyProof(bytes32 vkey, bytes calldata pv, bytes calldata proof) external view {
        if (!ok[keccak256(abi.encode(vkey, pv, proof))]) revert InvalidProof();
    }
}

/// an internal record §3.3 C-1: the adapter's encoding is the guest's (`crates/p00r-lanez`,
/// `public_values_are_the_solidity_abi_encoding`), Lane Z goes to SP1, everything else to `inner`.
contract LaneZVerifierTest is Test {
    LaneZVerifier internal z;
    MockSP1 internal sp1;
    MockZcashProofVerifier internal inner;
    bytes32 internal constant VKEY = keccak256("lane z vkey");
    bytes internal constant PROOF = hex"a1b2c3";

    function setUp() public {
        sp1 = new MockSP1();
        inner = new MockZcashProofVerifier();
        z = new LaneZVerifier(sp1, VKEY, inner);
    }

    function _s() internal pure returns (IZcashProofVerifier.PaymentStatement memory s) {
        s.orderId = keccak256("burn domain");
        s.fillId = 7;
        s.recvRoot = bytes32(uint256(0x0222));
        s.leafIndex = 0;
        s.amount = 1e8;
        s.minHeight = 100;
        s.maxHeight = 200;
        s.claimant = address(0xA11CE);
        s.beneficiary = address(0xA11CE);
        s.fillBinding = keccak256("mint binding");
        s.paymentTag = bytes32(uint256(0x0444));
        s.anchorHeight = 203;
        s.anchorBlockHash = keccak256("block");
        s.ironwoodRoot = keccak256("root");
        s.lane = 2;
        s.dataHash = 0;
    }

    function test_domain_is_the_guests() public view {
        assertEq(z.LANEZ_DOMAIN(), keccak256("p00rtal-lanez-v1"));
        assertEq(z.LANE_Z(), 2);
    }

    /// The guest's pinned two-item vector, byte for byte.
    function test_encoding_matches_the_guest_vector() public view {
        LaneZVerifier.LaneZItem[] memory items = new LaneZVerifier.LaneZItem[](2);
        items[0] = LaneZVerifier.LaneZItem(
            bytes32(0x1111111111111111111111111111111111111111111111111111111111111111),
            bytes32(0x2222222222222222222222222222222222222222222222222222222222222222),
            7,
            50_000_000,
            bytes32(0x3333333333333333333333333333333333333333333333333333333333333333),
            bytes32(0x0444444444444444444444444444444444444444444444444444444444444444)
        );
        items[1] = LaneZVerifier.LaneZItem(
            bytes32(0x5555555555555555555555555555555555555555555555555555555555555555),
            bytes32(0x0666666666666666666666666666666666666666666666666666666666666666),
            0,
            1,
            bytes32(0x7777777777777777777777777777777777777777777777777777777777777777),
            bytes32(0x0888888888888888888888888888888888888888888888888888888888888888)
        );
        bytes memory expect = bytes.concat(
            hex"3556c6fabd896250a1cbc85e59b933df6a300573a601b1dbeb5cd82ece97b613",
            hex"0000000000000000000000000000000000000000000000000000000000000040",
            hex"0000000000000000000000000000000000000000000000000000000000000002",
            hex"1111111111111111111111111111111111111111111111111111111111111111",
            hex"2222222222222222222222222222222222222222222222222222222222222222",
            hex"0000000000000000000000000000000000000000000000000000000000000007",
            hex"0000000000000000000000000000000000000000000000000000000002faf080",
            hex"3333333333333333333333333333333333333333333333333333333333333333",
            hex"0444444444444444444444444444444444444444444444444444444444444444",
            hex"5555555555555555555555555555555555555555555555555555555555555555",
            hex"0666666666666666666666666666666666666666666666666666666666666666",
            hex"0000000000000000000000000000000000000000000000000000000000000000",
            hex"0000000000000000000000000000000000000000000000000000000000000001",
            hex"7777777777777777777777777777777777777777777777777777777777777777",
            hex"0888888888888888888888888888888888888888888888888888888888888888"
        );
        assertEq(z.encode(items), expect);
    }

    function test_one_statement_is_a_batch_of_one() public view {
        IZcashProofVerifier.PaymentStatement memory s = _s();
        bytes memory pv = z.publicValues(s);
        assertEq(pv.length, 96 + 192);
        LaneZVerifier.LaneZItem[] memory items = new LaneZVerifier.LaneZItem[](1);
        items[0] =
            LaneZVerifier.LaneZItem(s.ironwoodRoot, s.recvRoot, s.leafIndex, s.amount, s.fillBinding, s.paymentTag);
        assertEq(pv, z.encode(items));
    }

    function test_lane_z_verifies_with_sp1() public {
        IZcashProofVerifier.PaymentStatement memory s = _s();
        assertFalse(z.verifyPayment(s, PROOF), "no proof yet: the SP1 revert is false");
        sp1.allow(VKEY, z.publicValues(s), PROOF);
        assertTrue(z.verifyPayment(s, PROOF));
        assertFalse(z.verifyPayment(s, hex"a1b2c4"), "another proof");
        // Fields the guest commits to: any change fails.
        IZcashProofVerifier.PaymentStatement memory t = _s();
        t.amount += 1;
        assertFalse(z.verifyPayment(t, PROOF));
        t = _s();
        t.paymentTag = bytes32(uint256(0x0445));
        assertFalse(z.verifyPayment(t, PROOF));
        t = _s();
        t.fillBinding = keccak256("another recipient");
        assertFalse(z.verifyPayment(t, PROOF));
        t = _s();
        t.ironwoodRoot = keccak256("another anchor");
        assertFalse(z.verifyPayment(t, PROOF));
        t = _s();
        t.recvRoot = bytes32(uint256(0x0223));
        assertFalse(z.verifyPayment(t, PROOF));
        // Lane P data on a Lane Z statement is refused.
        t = _s();
        t.dataHash = keccak256("data");
        assertFalse(z.verifyPayment(t, PROOF));
        // Ignored fields (C-1): the claim id, the parties, the heights and the anchor's hash.
        t = _s();
        t.fillId = 8;
        t.orderId = 0;
        t.claimant = address(1);
        t.beneficiary = address(2);
        t.minHeight = 0;
        t.maxHeight = 0;
        t.anchorHeight = 1;
        t.anchorBlockHash = 0;
        assertTrue(z.verifyPayment(t, PROOF), "a proof made before the claim id exists still verifies");
    }

    function test_other_lanes_and_checkpoints_go_to_inner() public {
        IZcashProofVerifier.PaymentStatement memory s = _s();
        for (uint8 lane; lane < 2; ++lane) {
            s.lane = lane;
            assertFalse(z.verifyPayment(s, PROOF));
            inner.setTrue(inner.paymentKey(s), true);
            assertTrue(z.verifyPayment(s, PROOF));
        }
        IZcashProofVerifier.CheckpointStatement memory c;
        c.height = 10;
        assertFalse(z.verifyCheckpoint(c, PROOF));
        inner.setTrue(inner.checkpointKey(c), true);
        assertTrue(z.verifyCheckpoint(c, PROOF));
        // A Lane Z statement the inner verifier calls true is still decided by SP1 alone.
        s.lane = 2;
        inner.setTrue(inner.paymentKey(s), true);
        assertFalse(z.verifyPayment(s, PROOF));
    }

    function test_constructor_refuses_zeros() public {
        vm.expectRevert(LaneZVerifier.ZeroAddress.selector);
        new LaneZVerifier(ISP1Verifier(address(0)), VKEY, inner);
        vm.expectRevert(LaneZVerifier.ZeroAddress.selector);
        new LaneZVerifier(sp1, VKEY, IZcashProofVerifier(address(0)));
        vm.expectRevert(LaneZVerifier.ZeroVkey.selector);
        new LaneZVerifier(sp1, 0, inner);
        assertEq(z.PAYMENT_VKEY(), VKEY);
        assertEq(address(z.sp1()), address(sp1));
        assertEq(address(z.inner()), address(inner));
    }

    /// The vkey and both addresses are immutables: the runtime code (and so the codehash the
    /// mainnet deploy pins, MINT_VERIFIER_CODEHASH) changes with each of them (C-5).
    function test_codehash_pins_vkey_and_addresses() public {
        LaneZVerifier other = new LaneZVerifier(sp1, keccak256("another vkey"), inner);
        assertTrue(address(other).codehash != address(z).codehash);
        LaneZVerifier same = new LaneZVerifier(sp1, VKEY, inner);
        assertEq(address(same).codehash, address(z).codehash);
    }

    function testFuzz_only_the_committed_statement_verifies(uint256 amount, bytes32 tag, uint16 leaf) public {
        IZcashProofVerifier.PaymentStatement memory s = _s();
        sp1.allow(VKEY, z.publicValues(s), PROOF);
        IZcashProofVerifier.PaymentStatement memory t = _s();
        t.amount = amount;
        t.paymentTag = tag;
        t.leafIndex = leaf;
        bool same = amount == s.amount && tag == s.paymentTag && leaf == s.leafIndex;
        assertEq(z.verifyPayment(t, PROOF), same);
    }

    // ------------------------------------------------------------------ v0.11 C-2 + C-8: batches

    function _batch2() internal pure returns (IZcashProofVerifier.PaymentStatement[] memory s) {
        s = new IZcashProofVerifier.PaymentStatement[](2);
        s[0] = _s();
        s[1] = _s();
        s[1].amount = 2e8;
        s[1].fillBinding = keccak256("second binding");
        s[1].paymentTag = bytes32(uint256(0x0555));
    }

    function _v() internal pure returns (IZcashProofVerifier.C8Values memory) {
        return IZcashProofVerifier.C8Values(keccak256("old root"), 7, keccak256("new root"));
    }

    /// abi.encode(LANEZ_DOMAIN, LaneZItem[], oldRoot, oldSize, newRoot): the items' offset is
    /// 0xa0 (a single payment's is 0x40), and the step's three words follow it.
    function test_batch_public_values_layout() public view {
        IZcashProofVerifier.PaymentStatement[] memory s = _batch2();
        IZcashProofVerifier.C8Values memory v = _v();
        bytes memory pv = z.batchPublicValues(s, v);
        assertEq(pv.length, 32 * 5 + 32 + 2 * 192, "head, length, two items of six words");
        (bytes32 dom, LaneZVerifier.LaneZItem[] memory items, bytes32 oldRoot, uint64 oldSize, bytes32 newRoot) =
            abi.decode(pv, (bytes32, LaneZVerifier.LaneZItem[], bytes32, uint64, bytes32));
        assertEq(dom, z.LANEZ_DOMAIN());
        assertEq(items.length, 2);
        assertEq(items[1].paymentTag, s[1].paymentTag);
        assertEq(items[1].binding, s[1].fillBinding);
        assertEq(items[1].amount, 2e8);
        assertEq(oldRoot, v.oldRoot);
        assertEq(oldSize, 7);
        assertEq(newRoot, v.newRoot);
        bytes32 second;
        assembly ("memory-safe") {
            second := mload(add(pv, 0x40))
        }
        assertEq(uint256(second), 0xa0);
        bytes memory one = z.publicValues(s[0]);
        assembly ("memory-safe") {
            second := mload(add(one, 0x40))
        }
        assertEq(uint256(second), 0x40);
    }

    function test_batch_verifies_with_sp1() public {
        IZcashProofVerifier.PaymentStatement[] memory s = _batch2();
        IZcashProofVerifier.C8Values memory v = _v();
        assertFalse(z.verifyPayments(s, v, PROOF), "no proof yet: the SP1 revert is false");
        sp1.allow(VKEY, z.batchPublicValues(s, v), PROOF);
        assertTrue(z.verifyPayments(s, v, PROOF));
        assertFalse(z.verifyPayments(s, v, hex"a1b2c4"), "another proof");
        // The step is committed: any of its three values changed fails.
        IZcashProofVerifier.C8Values memory w = _v();
        w.oldRoot = keccak256("stale root");
        assertFalse(z.verifyPayments(s, w, PROOF));
        w = _v();
        w.oldSize = 8;
        assertFalse(z.verifyPayments(s, w, PROOF));
        w = _v();
        w.newRoot = keccak256("forged root");
        assertFalse(z.verifyPayments(s, w, PROOF));
        // The order of the items is committed (it is the insertion order).
        IZcashProofVerifier.PaymentStatement[] memory r = new IZcashProofVerifier.PaymentStatement[](2);
        (r[0], r[1]) = (s[1], s[0]);
        assertFalse(z.verifyPayments(r, v, PROOF));
        // A dropped item, or an item's field changed, fails.
        IZcashProofVerifier.PaymentStatement[] memory one = new IZcashProofVerifier.PaymentStatement[](1);
        one[0] = s[0];
        assertFalse(z.verifyPayments(one, v, PROOF));
        IZcashProofVerifier.PaymentStatement[] memory t = _batch2();
        t[1].amount += 1;
        assertFalse(z.verifyPayments(t, v, PROOF));
    }

    /// A single payment's proof is not a batch of one, and a batch proof is no single payment.
    function test_single_and_batch_forms_do_not_cross() public {
        IZcashProofVerifier.PaymentStatement memory s = _s();
        IZcashProofVerifier.PaymentStatement[] memory one = new IZcashProofVerifier.PaymentStatement[](1);
        one[0] = s;
        sp1.allow(VKEY, z.publicValues(s), PROOF);
        assertTrue(z.verifyPayment(s, PROOF));
        assertFalse(z.verifyPayments(one, _v(), PROOF));
        MockSP1 fresh = new MockSP1();
        LaneZVerifier y = new LaneZVerifier(fresh, VKEY, inner);
        fresh.allow(VKEY, y.batchPublicValues(one, _v()), PROOF);
        assertTrue(y.verifyPayments(one, _v(), PROOF));
        assertFalse(y.verifyPayment(s, PROOF));
    }

    /// 1..MAX_BATCH Lane Z statements with no Lane P data; anything else is false even with a
    /// proof SP1 would accept (the refusal comes before SP1).
    function test_batch_refusals() public {
        IZcashProofVerifier.C8Values memory v = _v();
        IZcashProofVerifier.PaymentStatement[] memory none = new IZcashProofVerifier.PaymentStatement[](0);
        sp1.allow(VKEY, z.batchPublicValues(none, v), PROOF);
        assertFalse(z.verifyPayments(none, v, PROOF), "empty");
        IZcashProofVerifier.PaymentStatement[] memory big =
            new IZcashProofVerifier.PaymentStatement[](z.MAX_BATCH() + 1);
        for (uint256 i; i < big.length; ++i) {
            big[i] = _s();
            big[i].paymentTag = bytes32(i + 1);
        }
        sp1.allow(VKEY, z.batchPublicValues(big, v), PROOF);
        assertFalse(z.verifyPayments(big, v, PROOF), "above MAX_BATCH");
        IZcashProofVerifier.PaymentStatement[] memory full = new IZcashProofVerifier.PaymentStatement[](z.MAX_BATCH());
        for (uint256 i; i < full.length; ++i) {
            full[i] = big[i];
        }
        sp1.allow(VKEY, z.batchPublicValues(full, v), PROOF);
        assertTrue(z.verifyPayments(full, v, PROOF), "MAX_BATCH itself");
        IZcashProofVerifier.PaymentStatement[] memory s = _batch2();
        s[1].lane = 1;
        sp1.allow(VKEY, z.batchPublicValues(s, v), PROOF);
        assertFalse(z.verifyPayments(s, v, PROOF), "a Lane P item");
        s = _batch2();
        s[0].dataHash = keccak256("data");
        sp1.allow(VKEY, z.batchPublicValues(s, v), PROOF);
        assertFalse(z.verifyPayments(s, v, PROOF), "Lane P data on an item");
    }
}
