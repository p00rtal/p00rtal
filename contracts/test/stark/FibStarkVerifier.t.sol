// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {FibStarkVerifier} from "../../src/stark/FibStarkVerifier.sol";
import {StarkVerifier} from "../../src/stark/StarkVerifier.sol";

/// PQ9 (gate PQ-G9, local testing): the verifier accepts a real proof from `crates/p00r-stark` and
/// refuses the three mutations the gate names, each with its named error.
///
/// Fixture: `test/fixtures/stark/fib-n10`, made by
///   cargo run --release --bin p00r-stark -- prove ../../contracts/test/fixtures/stark/fib-n10 --log-n 10
/// (one lane, 2^10 rows, blowup 16, 21 queries, 16 grinding bits).
contract FibStarkVerifierTest is Test {
    uint256 constant P = 2013265921;
    string constant DIR = "test/fixtures/stark/fib-n10/";

    FibStarkVerifier v;
    bytes proof;
    uint256[] pubs;
    string meta;

    // The fixture's shape: width 2, one quotient chunk, n = 10, D = n + 4 = 14.
    uint256 constant W = 2;
    uint256 constant N = 10;
    uint256 constant D = 14;

    function setUp() public {
        v = new FibStarkVerifier(1, 4, 21, 16, 20);
        proof = vm.readFileBinary(string.concat(DIR, "proof.bin"));
        meta = vm.readFile(string.concat(DIR, "meta.json"));
        pubs = vm.parseJsonUintArray(meta, ".public_values");
    }

    /// An offset of the proof's layout (format v2: it follows from the transcript's query
    /// indices; `p00r-stark prove` writes it, `calldata::Layout::json`).
    function _lay(string memory key) internal view returns (uint256) {
        return vm.parseJsonUint(meta, string.concat(".layout.", key));
    }

    /// Offset of the first row (the smallest query index's trace row).
    function _q0() internal view returns (uint256) {
        return _lay("rows");
    }

    /// Offset of FRI layer `i`'s first sibling value (a pair with one queried position).
    function _friSibling(uint256 i) internal view returns (uint256) {
        require(_lay(string.concat("fri_sibling_counts[", vm.toString(i), "]")) > 0, "no sibling value in that layer");
        return _lay(string.concat("fri_siblings[", vm.toString(i), "]"));
    }

    function _u32(bytes memory b, uint256 off) internal pure returns (uint256 x) {
        for (uint256 k = 0; k < 4; ++k) {
            x = (x << 8) | uint8(b[off + k]);
        }
    }

    function _setU32(bytes memory b, uint256 off, uint256 x) internal pure {
        for (uint256 k = 0; k < 4; ++k) {
            b[off + k] = bytes1(uint8(x >> (8 * (3 - k))));
        }
    }

    function test_shape() public view {
        assertEq(proof.length, 42_125, "fixture calldata bytes (80,333 before the multi-proofs)");
        assertEq(_lay("len"), proof.length, "the layout's length");
        assertEq(uint8(proof[0]), N);
        assertEq(pubs.length, 3);
        assertEq(v.TRANSCRIPT_DOMAIN(), keccak256("p00r-stark/v1"));
    }

    function test_acceptsRealProof() public {
        bytes memory p = proof; // out of storage first, so the gas below is the call's
        uint256[] memory pv = pubs;
        uint256 g = gasleft();
        assertTrue(v.verify(p, pv));
        uint256 used = g - gasleft();
        console2.log("verify gas (in-test call, n=10, 1 lane):", used);
        console2.log("calldata bytes:", proof.length);
    }

    function test_acceptsRealProof_andLogs() public {
        vm.expectEmit(true, false, false, true, address(v));
        emit StarkVerifier.ProofVerified(keccak256(proof), keccak256(abi.encodePacked(pubs)), N);
        v.verifyAndLog(proof, pubs);
    }

    /// Mutation 1, a query opening: one trace value opened at the smallest query index changes.
    function test_rejectsMutatedQueryOpening() public {
        bytes memory bad = proof;
        uint256 off = _q0(); // first distinct index, trace row, column 0
        _setU32(bad, off, (_u32(bad, off) + 1) % P);
        vm.expectRevert(abi.encodeWithSelector(StarkVerifier.QueryOpeningMismatch.selector, 0));
        v.verify(bad, pubs);
    }

    /// Mutation 1b: a node of the quotient round's multi-proof.
    function test_rejectsMutatedQuotientPath() public {
        bytes memory bad = proof;
        uint256 off = _lay("quotient_nodes") + 32 * 5; // the 6th node sent
        bad[off] = bytes1(uint8(bad[off]) ^ 0x01);
        vm.expectRevert(abi.encodeWithSelector(StarkVerifier.QueryOpeningMismatch.selector, 1));
        v.verify(bad, pubs);
    }

    /// Mutation 2, a FRI fold: the first sibling value of folding layer 3 changes.
    function test_rejectsMutatedFriFold() public {
        bytes memory bad = proof;
        uint256 off = _friSibling(3) + 12; // coefficient 3 of the sibling
        _setU32(bad, off, (_u32(bad, off) + 1) % P);
        vm.expectRevert(abi.encodeWithSelector(StarkVerifier.FriFoldMismatch.selector, 3));
        v.verify(bad, pubs);
    }

    /// A node of a FRI layer's multi-proof, and a node removed or added (the length the
    /// transcript fixes no longer matches).
    function test_rejectsMutatedFriNodeAndWrongNodeCount() public {
        bytes memory bad = proof;
        uint256 off = _lay("fri_nodes[2]");
        bad[off + 31] = bytes1(uint8(bad[off + 31]) ^ 0x80);
        vm.expectRevert(abi.encodeWithSelector(StarkVerifier.FriFoldMismatch.selector, 2));
        v.verify(bad, pubs);
        bytes memory longer = bytes.concat(proof, new bytes(32));
        vm.expectRevert(StarkVerifier.InvalidProofShape.selector);
        v.verify(longer, pubs);
        bytes memory shorter = new bytes(proof.length - 32);
        for (uint256 i = 0; i < shorter.length; ++i) {
            shorter[i] = proof[i];
        }
        vm.expectRevert(StarkVerifier.InvalidProofShape.selector);
        v.verify(shorter, pubs);
    }

    /// Mutation 3, a public input: x (lane 0's last value) changes by one.
    function test_rejectsMutatedPublicInput() public {
        uint256[] memory bad = pubs;
        bad[2] = (bad[2] + 1) % P;
        vm.expectRevert(StarkVerifier.OodEvaluationMismatch.selector);
        v.verify(proof, bad);
    }

    function test_rejectsEachPublicInput() public {
        for (uint256 i = 0; i < 3; ++i) {
            uint256[] memory bad = new uint256[](3);
            for (uint256 k = 0; k < 3; ++k) {
                bad[k] = pubs[k];
            }
            bad[i] = (bad[i] + 7) % P;
            vm.expectRevert(StarkVerifier.OodEvaluationMismatch.selector);
            v.verify(proof, bad);
        }
    }

    function test_rejectsWrongLength() public {
        bytes memory bad = bytes.concat(proof, hex"00");
        vm.expectRevert(StarkVerifier.InvalidProofShape.selector);
        v.verify(bad, pubs);
    }

    function test_rejectsWrongPublicCount() public {
        uint256[] memory bad = new uint256[](2);
        vm.expectRevert(StarkVerifier.PublicValuesLength.selector);
        v.verify(proof, bad);
    }

    function test_rejectsNonCanonicalPublicValue() public {
        uint256[] memory bad = pubs;
        bad[0] = pubs[0] + P;
        vm.expectRevert(StarkVerifier.NonCanonical.selector);
        v.verify(proof, bad);
    }

    function test_rejectsMutatedPowWitness() public {
        bytes memory bad = proof;
        uint256 off = _q0() - 4;
        _setU32(bad, off, (_u32(bad, off) + 1) % P);
        vm.expectRevert(StarkVerifier.InvalidPowWitness.selector);
        v.verify(bad, pubs);
    }

    function test_rejectsMutatedFinalValue() public {
        // The final value is observed: the grinding check fails (or, past it, the length and
        // the openings, which follow from the query indices).
        bytes memory bad = proof;
        uint256 off = _q0() - 20 + 12;
        _setU32(bad, off, (_u32(bad, off) + 1) % P);
        vm.expectRevert();
        v.verify(bad, pubs);
    }

    function test_rejectsMutatedOodValue() public {
        // A claimed evaluation at zeta changes: the constraint check fails first.
        bytes memory bad = proof;
        uint256 off = 65 + 12;
        _setU32(bad, off, (_u32(bad, off) + 1) % P);
        vm.expectRevert(StarkVerifier.OodEvaluationMismatch.selector);
        v.verify(bad, pubs);
    }

    function test_otherParametersRefuse() public {
        // Same proof, a verifier with 20 queries: the header the transcript observes differs, so
        // every challenge does; the out-of-domain check fails first.
        FibStarkVerifier other = new FibStarkVerifier(1, 4, 20, 16, 20);
        vm.expectRevert(StarkVerifier.OodEvaluationMismatch.selector);
        other.verify(proof, pubs);
    }
}
