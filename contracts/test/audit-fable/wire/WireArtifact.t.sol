// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, console2} from "forge-std/Test.sol";
import {AuditFableWireP2Code} from "./AuditFableWireP2Code.sol";

/// audit-fable, area WIRE (byte format, Merkle multi-proofs, the two-transaction split).
/// Runs the REAL `PoolStarkVerifierP2` on the EVM from its cached creation bytecode
/// (`AuditFableWireP2Code`), so nothing here imports the verifier's source and no 9 GB compile
/// happens. Run (from contracts/):
///
///   FOUNDRY_SRC=test/audit-fable/wire FOUNDRY_TEST=test/audit-fable/wire \
///   FOUNDRY_SCRIPT=test/audit-fable/wire FOUNDRY_OUT=out/audit-fable-wire \
///   FOUNDRY_CACHE_PATH=cache/audit-fable-wire forge test -vv
///
/// Every test states the property it expects; a failing test is a finding.
interface IWireVerifier {
    function verifyTransact(bytes calldata proof, uint256[] calldata publicValues) external view returns (bool);
    function verify(bytes calldata proof, uint256[] calldata publicValues) external view returns (bool);
    function verifyPart1(bytes calldata part1, uint256[] calldata publicValues) external view returns (bytes memory);
    function verifyPart2(bytes32 stateHash, bytes calldata state, bytes calldata part2, uint256[] calldata publicValues)
        external
        view;
    function WIDTH() external view returns (uint256);
    function NEXT_WIDTH() external view returns (uint256);
    function QUOTIENT_WIDTH() external view returns (uint256);
    function NUM_QUERIES() external view returns (uint256);
    function NUM_PUBLIC_VALUES() external view returns (uint256);
}

contract AuditFableWireArtifactTest is Test {
    string constant DIR = "test/fixtures/stark/differential-p2/";
    uint256 constant BASES = 14;
    uint256 constant P = 2013265921;
    /// Header: 1 + 32 + 32 + 20 * (393 + 115 + 85) + 32 * 8 + 20 + 4.
    uint256 constant HEADER = 12205;
    bytes4 constant SHAPE = bytes4(keccak256("InvalidProofShape()"));
    bytes4 constant SPLIT_STATE = bytes4(keccak256("SplitStateMismatch()"));
    bytes4 constant NONCANON = bytes4(keccak256("NonCanonical()"));
    bytes4 constant PVLEN = bytes4(keccak256("PublicValuesLength()"));

    IWireVerifier v;

    function setUp() public {
        bytes memory code = AuditFableWireP2Code.CREATION;
        address a;
        assembly ("memory-safe") {
            a := create(0, add(code, 0x20), mload(code))
        }
        require(a != address(0), "deploy from the cached artifact");
        v = IWireVerifier(a);
        assertEq(v.WIDTH(), 393);
        assertEq(v.NEXT_WIDTH(), 115);
        assertEq(v.QUOTIENT_WIDTH(), 85);
        assertEq(v.NUM_QUERIES(), 46);
        assertEq(v.NUM_PUBLIC_VALUES(), 58);
    }

    // ------------------------------------------------------------------ helpers

    function _pvRaw(uint256 i) internal view returns (bytes memory) {
        return vm.readFileBinary(string.concat(DIR, "base-", vm.toString(i), ".pv"));
    }

    function _pv(bytes memory raw) internal pure returns (uint256[] memory pv) {
        pv = new uint256[](raw.length / 32);
        for (uint256 i = 0; i < pv.length; ++i) {
            bytes32 w;
            assembly ("memory-safe") {
                w := mload(add(add(raw, 0x20), mul(i, 32)))
            }
            pv[i] = uint256(w);
        }
    }

    function _load(uint256 i) internal view returns (bytes memory cd, bytes memory p1, bytes memory p2, uint256[] memory pv) {
        string memory f = string.concat(DIR, "base-", vm.toString(i));
        cd = vm.readFileBinary(string.concat(f, ".bin"));
        p1 = vm.readFileBinary(string.concat(f, ".p1"));
        p2 = vm.readFileBinary(string.concat(f, ".p2"));
        pv = _pv(_pvRaw(i));
    }

    function _call(bytes memory data) internal view returns (bool ok, bytes memory ret, uint256 used) {
        address target = address(v);
        uint256 g = gasleft();
        (ok, ret) = target.staticcall(data);
        used = g - gasleft();
    }

    function _sel(bytes memory ret) internal pure returns (bytes4 s) {
        if (ret.length >= 4) {
            assembly ("memory-safe") {
                s := mload(add(ret, 0x20))
            }
        }
    }

    function _slice(bytes memory b, uint256 from, uint256 to) internal pure returns (bytes memory out) {
        out = new bytes(to - from);
        for (uint256 k = 0; k < out.length; ++k) out[k] = b[from + k];
    }

    function _pad(bytes memory b) internal pure returns (bytes memory) {
        uint256 r = b.length % 32;
        if (r == 0) return b;
        return bytes.concat(b, new bytes(32 - r));
    }

    // ------------------------------------------------------------------ 0. the artifact route works

    /// Sanity, and invariant 2 on the committed bases: one transaction accepts, and the two parts
    /// accept; state is 26 words.
    function test_wire_basesVerifyOneTxAndSplit() public view {
        for (uint256 i = 0; i < BASES; ++i) {
            (bytes memory cd, bytes memory p1, bytes memory p2, uint256[] memory pv) = _load(i);
            assertTrue(v.verifyTransact(cd, pv), "one transaction");
            bytes memory state = v.verifyPart1(p1, pv);
            assertEq(state.length, 32 * 26, "26 words");
            v.verifyPart2(keccak256(state), state, p2, pv);
        }
    }

    // ------------------------------------------------------------------ 1. ABI around the proof (invariant 11)

    /// Hand-built calldata for verifyTransact. `order`: 0 = proof then public values (solc's own
    /// layout), 1 = public values first, proof last and NOT padded (calldata ends at the proof's
    /// last byte).
    function _raw(bytes memory proof, bytes memory pvRaw, uint256 lenWord, uint256 pvLenWord, uint256 order)
        internal
        pure
        returns (bytes memory data, uint256 proofLenAt)
    {
        bytes4 sel = IWireVerifier.verifyTransact.selector;
        if (order == 0) {
            bytes memory pp = _pad(proof);
            uint256 offPv = 0x40 + 32 + pp.length;
            data = bytes.concat(sel, bytes32(uint256(0x40)), bytes32(offPv), bytes32(lenWord), pp, bytes32(pvLenWord), pvRaw);
            proofLenAt = 4 + 0x40;
        } else {
            uint256 offProof = 0x40 + 32 + pvRaw.length;
            data = bytes.concat(sel, bytes32(offProof), bytes32(uint256(0x40)), bytes32(pvLenWord), pvRaw, bytes32(lenWord), proof);
            proofLenAt = 4 + offProof;
        }
    }

    function test_wire_abiLayoutsAndBounds() public view {
        (bytes memory cd,,,) = _load(0);
        bytes memory pvRaw = _pvRaw(0);
        // Both layouts of the same arguments accept (the ABI encoding is not unique: nothing may
        // key on the transaction's calldata).
        (bytes memory d0,) = _raw(cd, pvRaw, cd.length, 58, 0);
        (bool ok,,) = _call(d0);
        assertTrue(ok, "standard layout");
        (bytes memory d1,) = _raw(cd, pvRaw, cd.length, 58, 1);
        (ok,,) = _call(d1);
        assertTrue(ok, "public values first, unpadded proof last");

        // The proof's tail outside calldata: one byte, 32 bytes, half the proof cut. Must revert
        // (zeros read past calldatasize must never stand in for proof bytes).
        bytes memory ret;
        uint256[3] memory cuts = [uint256(1), 32, cd.length / 2];
        for (uint256 k = 0; k < 3; ++k) {
            bytes memory t = _slice(d1, 0, d1.length - cuts[k]);
            (ok, ret,) = _call(t);
            assertFalse(ok, "proof tail beyond calldatasize");
        }
        // A proof whose LAST bytes are zero would be the dangerous case: make the length word one
        // longer than the bytes present (the missing byte reads as zero).
        (bytes memory d2,) = _raw(cd, pvRaw, cd.length + 1, 58, 1);
        (ok, ret,) = _call(d2);
        assertFalse(ok, "length word one past calldatasize");
        // Length one more WITH the byte present, and one less: InvalidProofShape.
        (bytes memory d3,) = _raw(bytes.concat(cd, hex"00"), pvRaw, cd.length + 1, 58, 1);
        (ok, ret,) = _call(d3);
        assertFalse(ok, "one byte more");
        assertEq(_sel(ret), SHAPE, "one byte more: InvalidProofShape");
        (bytes memory d4,) = _raw(cd, pvRaw, cd.length - 1, 58, 1);
        (ok, ret,) = _call(d4);
        assertFalse(ok, "length word one less, the byte still in calldata");
        assertEq(_sel(ret), SHAPE, "one less: InvalidProofShape");
        // In the standard layout the padding after the proof is in calldata: a length word that
        // takes padding bytes in must be refused too.
        (bytes memory d5,) = _raw(cd, pvRaw, cd.length + 1, 58, 0);
        (ok, ret,) = _call(d5);
        assertFalse(ok, "length word takes a padding byte in");
        assertEq(_sel(ret), SHAPE, "padding byte: InvalidProofShape");

        // Dirty high bits in the proof's length word and in the offsets.
        // (the last: a length word of 2^256 - 1, so offset + length wraps)
        uint256[4] memory dirty = [uint256(1) << 64, uint256(1) << 128, uint256(1) << 255, type(uint256).max - cd.length];
        for (uint256 k = 0; k < 4; ++k) {
            (bytes memory d6,) = _raw(cd, pvRaw, cd.length + dirty[k], 58, 0);
            (ok,,) = _call(d6);
            assertFalse(ok, "dirty proof length");
            (bytes memory d7,) = _raw(cd, pvRaw, cd.length, 58 + dirty[k], 0);
            (ok,,) = _call(d7);
            assertFalse(ok, "dirty public values length");
            bytes memory d8 = bytes.concat(d0);
            uint256 o = 0x40 + dirty[k];
            assembly ("memory-safe") {
                mstore(add(d8, 0x24), o)
            }
            (ok,,) = _call(d8);
            assertFalse(ok, "dirty proof offset");
        }
        // Offsets past calldatasize.
        bytes memory d9 = bytes.concat(d0);
        uint256 past = d0.length;
        assembly ("memory-safe") {
            mstore(add(d9, 0x24), past)
        }
        (ok,,) = _call(d9);
        assertFalse(ok, "proof offset at calldatasize");
        d9 = bytes.concat(d0);
        assembly ("memory-safe") {
            mstore(add(d9, 0x44), past)
        }
        (ok,,) = _call(d9);
        assertFalse(ok, "public values offset at calldatasize");
        // Public values: 57 and 59 (with the data present), a value at p, a value with a dirty
        // high bit.
        (bytes memory d10,) = _raw(cd, _slice(pvRaw, 0, 57 * 32), cd.length, 57, 0);
        (ok, ret,) = _call(d10);
        assertFalse(ok, "57 public values");
        assertEq(_sel(ret), PVLEN);
        (bytes memory d11,) = _raw(cd, bytes.concat(pvRaw, bytes32(0)), cd.length, 59, 0);
        (ok, ret,) = _call(d11);
        assertFalse(ok, "59 public values");
        assertEq(_sel(ret), PVLEN);
        for (uint256 idx = 0; idx < 58; idx += 19) {
            bytes memory pv2 = bytes.concat(pvRaw);
            pv2[32 * idx] = 0x01; // + 2^248
            (bytes memory d12,) = _raw(cd, pv2, cd.length, 58, 0);
            (ok, ret,) = _call(d12);
            assertFalse(ok, "public value with a dirty high byte");
            assertEq(_sel(ret), NONCANON);
            uint256[] memory pvv = _pv(pvRaw);
            pvv[idx] += P;
            (ok, ret,) = _call(abi.encodeCall(IWireVerifier.verifyTransact, (cd, pvv)));
            assertFalse(ok, "public value + p");
            assertEq(_sel(ret), NONCANON);
        }
        // Bytes after the arguments are ignored (harmless: not part of either argument).
        (ok,,) = _call(bytes.concat(d0, bytes32(uint256(7))));
        assertTrue(ok, "trailing calldata after the arguments");
    }

    /// The public values array pointed INSIDE the proof's bytes (overlap): the verifier must judge
    /// the values it reads there; with the base's own values elsewhere replaced, the proof fails.
    /// And the proof pointed at the public values: refused.
    function test_wire_abiOverlap() public view {
        (bytes memory cd,,,) = _load(0);
        bytes memory pvRaw = _pvRaw(0);
        (bytes memory d0,) = _raw(cd, pvRaw, cd.length, 58, 0);
        // publicValues offset -> the proof's own length word region: its "length" is then the
        // proof's length (not 58): refused.
        bytes memory d = bytes.concat(d0);
        assembly ("memory-safe") {
            mstore(add(d, 0x44), 0x40)
        }
        (bool ok,,) = _call(d);
        assertFalse(ok, "public values aliased to the proof");
        // proof offset -> the public values array (length 58 bytes of "proof"): refused.
        d = bytes.concat(d0);
        uint256 offPv;
        assembly ("memory-safe") {
            offPv := mload(add(d, 0x44))
            mstore(add(d, 0x24), offPv)
        }
        (ok,,) = _call(d);
        assertFalse(ok, "proof aliased to the public values");
    }

    // ------------------------------------------------------------------ 2. the split (invariants 2, 4)

    /// Each half is accepted only in its own place: part 1's query section is refused as part 2
    /// and part 2 (behind the header) is refused as part 1; the whole proof is refused as either;
    /// and a state of one proof is refused with another proof's part 2.
    function test_wire_halvesAreNotInterchangeable() public view {
        for (uint256 i = 0; i < 4; ++i) {
            (bytes memory cd, bytes memory p1, bytes memory p2, uint256[] memory pv) = _load(i);
            bytes memory state = v.verifyPart1(p1, pv);
            bytes32 sh = keccak256(state);
            // the header is the one-transaction header
            assertEq(keccak256(_slice(p1, 0, HEADER)), keccak256(_slice(cd, 0, HEADER)), "header");
            bytes memory q1 = _slice(p1, HEADER, p1.length);
            (bool ok,,) = _call(abi.encodeCall(IWireVerifier.verifyPart2, (sh, state, q1, pv)));
            assertFalse(ok, "lower half as part 2");
            bytes memory hp2 = bytes.concat(_slice(cd, 0, HEADER), p2);
            (ok,,) = _call(abi.encodeCall(IWireVerifier.verifyPart1, (hp2, pv)));
            assertFalse(ok, "upper half as part 1");
            (ok,,) = _call(abi.encodeCall(IWireVerifier.verifyPart1, (cd, pv)));
            assertFalse(ok, "whole proof as part 1");
            (ok,,) = _call(abi.encodeCall(IWireVerifier.verifyPart2, (sh, state, _slice(cd, HEADER, cd.length), pv)));
            assertFalse(ok, "whole query section as part 2");
            (ok,,) = _call(abi.encodeCall(IWireVerifier.verifyTransact, (p1, pv)));
            assertFalse(ok, "part 1 as the whole proof");
            // another proof's part 2 and public values against this state
            (,, bytes memory p2b, uint256[] memory pvb) = _load((i + 1) % BASES);
            (ok,,) = _call(abi.encodeCall(IWireVerifier.verifyPart2, (sh, state, p2b, pv)));
            assertFalse(ok, "another proof's part 2");
            bytes memory ret;
            (ok, ret,) = _call(abi.encodeCall(IWireVerifier.verifyPart2, (sh, state, p2, pvb)));
            assertFalse(ok, "another proof's public values");
            assertEq(_sel(ret), SPLIT_STATE);
        }
    }

    /// The state's words are what the comment says and nothing else: seed, n = 8, keccak of the
    /// public values (58 words), the two roots as in the header, the final value as in the header,
    /// the 8 FRI roots as in the header. (zeta, the batching challenge, c1, c2 and the betas are
    /// compared with a Rust derivation in `audit_fable_wire_state.rs`.)
    function test_wire_stateContents() public view {
        for (uint256 i = 0; i < BASES; ++i) {
            (bytes memory cd, bytes memory p1,, uint256[] memory pv) = _load(i);
            bytes memory s = v.verifyPart1(p1, pv);
            assertEq(uint256(_w(s, 1)), 8, "n");
            assertEq(_w(s, 2), keccak256(abi.encodePacked(pv)), "pv hash");
            assertEq(_w(s, 3), _cw(cd, 1), "trace root");
            assertEq(_w(s, 4), _cw(cd, 33), "quotient root");
            uint256 fri = 65 + 20 * (393 + 115 + 85);
            assertEq(uint256(_w(s, 9)), uint256(_cw(cd, fri + 256)) >> 96, "final value");
            for (uint256 k = 0; k < 8; ++k) {
                assertEq(_w(s, 10 + k), _cw(cd, fri + 32 * k), "FRI root");
            }
            for (uint256 k = 5; k < 9; ++k) assertLt(uint256(_w(s, k)), 1 << 160, "a packed element");
            for (uint256 k = 18; k < 26; ++k) assertLt(uint256(_w(s, k)), 1 << 160, "a packed beta");
            if (i == 0) {
                console2.log("base-0 state:");
                console2.logBytes(s);
            }
        }
    }

    /// Every word of the state counts in part 2 (a bare caller that recomputes the hash): one bit
    /// changed in any of the 26 words, low and high, is refused. Through the p00l the hash binding
    /// refuses them all before the verifier is asked.
    function test_wire_everyStateWordCounts() public view {
        for (uint256 i = 0; i < 2; ++i) {
            (, bytes memory p1, bytes memory p2, uint256[] memory pv) = _load(i * 9);
            bytes memory state = v.verifyPart1(p1, pv);
            for (uint256 w = 0; w < 26; ++w) {
                for (uint256 pos = 12; pos < 32; pos += 19) {
                    bytes memory s2 = bytes.concat(state);
                    s2[32 * w + pos] ^= 0x01;
                    (bool ok,,) = _call(abi.encodeCall(IWireVerifier.verifyPart2, (keccak256(s2), s2, p2, pv)));
                    assertFalse(ok, string.concat("state word ", vm.toString(w), " changed and accepted"));
                }
                // dirty bits above a packed element / above n (bytes 0..11)
                bytes memory s3 = bytes.concat(state);
                if (w == 1 || (w >= 5 && w <= 9) || w >= 18) {
                    s3[32 * w + 3] ^= 0x80;
                    (bool ok,,) = _call(abi.encodeCall(IWireVerifier.verifyPart2, (keccak256(s3), s3, p2, pv)));
                    assertFalse(ok, string.concat("state word ", vm.toString(w), ": dirty high bits accepted"));
                }
            }
        }
    }

    function _w(bytes memory s, uint256 k) internal pure returns (bytes32 w) {
        assembly ("memory-safe") {
            w := mload(add(add(s, 0x20), mul(k, 32)))
        }
    }

    function _cw(bytes memory s, uint256 off) internal pure returns (bytes32 w) {
        assembly ("memory-safe") {
            w := mload(add(add(s, 0x20), off))
        }
    }

    /// verifyPart2's own ABI: a state whose length word is dirty or that runs past calldata is
    /// refused; a state of 26 words followed by more bytes inside `state` is refused.
    function test_wire_part2Abi() public view {
        (, bytes memory p1, bytes memory p2, uint256[] memory pv) = _load(1);
        bytes memory state = v.verifyPart1(p1, pv);
        bytes memory good = abi.encodeCall(IWireVerifier.verifyPart2, (keccak256(state), state, p2, pv));
        (bool ok,,) = _call(good);
        assertTrue(ok);
        // state's length word is at 4 + offset(state)
        uint256 so;
        assembly ("memory-safe") {
            so := mload(add(good, 0x44)) // second head word
        }
        uint256[3] memory dirty = [uint256(1) << 64, uint256(1) << 200, uint256(1) << 255];
        for (uint256 k = 0; k < 3; ++k) {
            bytes memory d = bytes.concat(good);
            uint256 lw = state.length + dirty[k];
            assembly ("memory-safe") {
                mstore(add(add(d, 0x24), so), lw)
            }
            (ok,,) = _call(d);
            assertFalse(ok, "dirty state length");
        }
        // The stored hash is of a LONGER state whose first 26 words are the real one.
        bytes memory longer = bytes.concat(state, bytes32(uint256(1)));
        bytes memory ret;
        (ok, ret,) = _call(abi.encodeCall(IWireVerifier.verifyPart2, (keccak256(longer), longer, p2, pv)));
        assertFalse(ok, "27 words");
        assertEq(_sel(ret), SPLIT_STATE);
        // n word with dirty high bits (8 + 2^8, 8 + 2^255), hash recomputed.
        uint256[2] memory ns = [uint256(8) + 256, uint256(8) + (uint256(1) << 255)];
        for (uint256 k = 0; k < 2; ++k) {
            bytes memory s2 = bytes.concat(state);
            uint256 nv = ns[k];
            assembly ("memory-safe") {
                mstore(add(s2, 0x40), nv)
            }
            (ok,,) = _call(abi.encodeCall(IWireVerifier.verifyPart2, (keccak256(s2), s2, p2, pv)));
            assertFalse(ok, "dirty n");
        }
        // Empty and tiny states and parts.
        (ok,,) = _call(abi.encodeCall(IWireVerifier.verifyPart2, (keccak256(""), "", p2, pv)));
        assertFalse(ok, "empty state");
        (ok,,) = _call(abi.encodeCall(IWireVerifier.verifyPart2, (keccak256(state), state, "", pv)));
        assertFalse(ok, "empty part 2");
        (ok,,) = _call(abi.encodeCall(IWireVerifier.verifyPart1, ("", pv)));
        assertFalse(ok, "empty part 1");
        (ok,,) = _call(abi.encodeCall(IWireVerifier.verifyPart1, (hex"08", pv)));
        assertFalse(ok, "one-byte part 1");
        (ok,,) = _call(abi.encodeCall(IWireVerifier.verifyTransact, (hex"08", pv)));
        assertFalse(ok, "one-byte proof");
        (ok,,) = _call(abi.encodeCall(IWireVerifier.verifyTransact, ("", pv)));
        assertFalse(ok, "empty proof");
    }

    // ------------------------------------------------------------------ 3. every byte counts (invariants 1, 9, 11)

    /// One bit flipped at a stride over part 1 and part 2 of a base (a flip never turns a word v
    /// into v + p or v - p, which differ in more than one bit... p is not a power of two): every
    /// flip must be refused. Also the gas of the refusals against the accepts (invariant 15).
    function _sweep(uint256 base, uint256 stride, uint256 salt) internal view {
        (, bytes memory p1, bytes memory p2, uint256[] memory pv) = _load(base);
        bytes memory state = v.verifyPart1(p1, pv);
        bytes32 sh = keccak256(state);
        (,, uint256 a1) = _call(abi.encodeCall(IWireVerifier.verifyPart1, (p1, pv)));
        (,, uint256 a2) = _call(abi.encodeCall(IWireVerifier.verifyPart2, (sh, state, p2, pv)));
        uint256 worst1;
        uint256 worst2;
        uint256 n1;
        uint256 n2;
        for (uint256 at = salt % stride; at < p1.length; at += stride) {
            uint8 bit = uint8(uint256(keccak256(abi.encode(base, at, salt))) % 8);
            p1[at] ^= bytes1(uint8(1) << bit);
            (bool ok,, uint256 g) = _call(abi.encodeCall(IWireVerifier.verifyPart1, (p1, pv)));
            p1[at] ^= bytes1(uint8(1) << bit);
            assertFalse(ok, string.concat("part 1 accepted a flipped bit at byte ", vm.toString(at)));
            if (g > worst1) worst1 = g;
            ++n1;
        }
        for (uint256 at = salt % stride; at < p2.length; at += stride) {
            uint8 bit = uint8(uint256(keccak256(abi.encode(base, at, salt, uint256(2)))) % 8);
            p2[at] ^= bytes1(uint8(1) << bit);
            (bool ok,, uint256 g) = _call(abi.encodeCall(IWireVerifier.verifyPart2, (sh, state, p2, pv)));
            p2[at] ^= bytes1(uint8(1) << bit);
            assertFalse(ok, string.concat("part 2 accepted a flipped bit at byte ", vm.toString(at)));
            if (g > worst2) worst2 = g;
            ++n2;
        }
        console2.log("base, flips refused in part 1, in part 2", base, n1, n2);
        console2.log("part 1: accept gas, worst refuse gas", a1, worst1);
        console2.log("part 2: accept gas, worst refuse gas", a2, worst2);
        // A refusal never costs more than an accept plus a small constant (the revert path).
        assertLt(worst1, a1 + 50_000, "part 1: a refusal costs more than an accept");
        assertLt(worst2, a2 + 50_000, "part 2: a refusal costs more than an accept");
    }

    function test_wire_bitFlipSweepBase0() public view {
        _sweep(0, 211, 5);
    }

    function test_wire_bitFlipSweepBase7() public view {
        _sweep(7, 223, 11);
    }

    /// Every multi-proof node and FRI sibling region of part 2 is dense: the LAST 2,048 bytes of
    /// part 2 (the last FRI rounds: sibling values and nodes of the smallest trees, depth 4..6)
    /// flipped byte by byte, one bit each. All refused (no slack bytes at the end of the format).
    function test_wire_tailOfPart2IsDense() public view {
        (, bytes memory p1, bytes memory p2, uint256[] memory pv) = _load(2);
        bytes memory state = v.verifyPart1(p1, pv);
        bytes32 sh = keccak256(state);
        for (uint256 at = p2.length - 2048; at < p2.length; ++at) {
            p2[at] ^= 0x10;
            (bool ok,,) = _call(abi.encodeCall(IWireVerifier.verifyPart2, (sh, state, p2, pv)));
            p2[at] ^= 0x10;
            assertFalse(ok, string.concat("part 2 accepted a changed byte at ", vm.toString(at)));
        }
    }
}
