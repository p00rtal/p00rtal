// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, console2} from "forge-std/Test.sol";
import {PoolStarkVerifierP2} from "../../src/stark/PoolStarkVerifierP2.sol";
import {StarkVerifier5} from "../../src/stark/StarkVerifier5.sol";

/// The P2 two-transaction split (an internal record §7, option c; local testing): the
/// split verifier (`verifyPart1` then `verifyPart2`) against the one-transaction verifier
/// (`verifyTransact`) and the Rust verdict, case by case, over the P2 differential corpus
/// (`test/fixtures/stark/differential-p2`, `PoolVerifierDifferentialP2.t.sol`), plus mutations of
/// the parts themselves.
///
/// split-cases.bin is written by
///   cd crates/p00r-pool-stark && cargo run --offline -j2 --release --features params-p2 \
///       --bin verdiff -- split ../../contracts/test/fixtures/stark/differential-p2 20261207
/// For every corpus case it holds the two parts `p00r_stark::calldata::split_calldata_zk` cuts
/// from the case's exact calldata (as the relayer cuts what a wallet sends), or "refused" when the
/// encoder refuses it (wrong length, a non-canonical field word, non-canonical public values: a
/// relayer would send nothing); then the split-only classes 100-111 (`SPLIT_CLASSES` in
/// verdiff.rs), every one of which must be refused. A part is stored as a reference (a base's part
/// 1, part 2 or calldata) and the byte runs that differ.
///
/// Required, case by case: the split verdict = the one-transaction verdict = Rust's; a case the
/// encoder refuses is refused by the one-transaction verifier too; every split-only mutation is
/// refused. Writes one line an entry to out/verdiff-p2-split-sol.tsv.
contract P2SplitDifferentialTest is Test {
    string constant DIR = "test/fixtures/stark/differential-p2/";
    string constant OUT = "out/verdiff-p2-split-sol.tsv";
    uint256 constant CLASS_PROVER_BUILT = 42;

    PoolStarkVerifierP2 v;

    struct Cur {
        bytes b;
        uint256 at;
    }

    function setUp() public {
        v = new PoolStarkVerifierP2();
    }

    // ------------------------------------------------------------------ readers (as PoolVerifierDifferentialP2)

    function _u(Cur memory c, uint256 n) internal pure returns (uint256 x) {
        for (uint256 k = 0; k < n; ++k) {
            x = (x << 8) | uint8(c.b[c.at + k]);
        }
        c.at += n;
    }

    function _b32(Cur memory c) internal pure returns (bytes32 x) {
        bytes memory b = c.b;
        uint256 at = c.at;
        assembly ("memory-safe") {
            x := mload(add(add(b, 0x20), at))
        }
        c.at += 32;
    }

    function _slice(bytes memory src, uint256 from, uint256 n) internal pure returns (bytes memory out) {
        out = new bytes(n);
        assembly ("memory-safe") {
            mcopy(add(out, 0x20), add(add(src, 0x20), from), n)
        }
    }

    function _copy(bytes memory dst, uint256 to, bytes memory src, uint256 from, uint256 n) internal pure {
        require(to + n <= dst.length && from + n <= src.length, "copy range");
        assembly ("memory-safe") {
            mcopy(add(add(dst, 0x20), to), add(add(src, 0x20), from), n)
        }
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

    function _peek(bytes memory b) internal pure returns (bytes32 x) {
        assembly ("memory-safe") {
            x := mload(add(b, 0x20))
        }
    }

    /// cases.bin's ops 0..10 (`PoolVerifierDifferentialP2._build`).
    function _build(Cur memory c, bytes[] memory cds, uint256[][] memory pvs, uint256 base, uint256 nOps)
        internal
        pure
        returns (bytes memory cd, uint256[] memory pv)
    {
        cd = _slice(cds[base], 0, cds[base].length);
        pv = new uint256[](pvs[base].length);
        for (uint256 i = 0; i < pv.length; ++i) {
            pv[i] = pvs[base][i];
        }
        for (uint256 k = 0; k < nOps; ++k) {
            uint256 op = _u(c, 1);
            if (op == 0) {
                uint256 off = _u(c, 4);
                uint256 n = _u(c, 4);
                _copy(cd, off, c.b, c.at, n);
                c.at += n;
            } else if (op == 1) {
                uint256 n = _u(c, 4);
                require(n <= cd.length, "truncate");
                assembly ("memory-safe") {
                    mstore(cd, n)
                }
            } else if (op == 2) {
                uint256 n = _u(c, 4);
                cd = bytes.concat(cd, _slice(c.b, c.at, n));
                c.at += n;
            } else if (op == 3) {
                uint256 a = _u(c, 4);
                uint256 b = _u(c, 4);
                uint256 n = _u(c, 4);
                bytes memory x = _slice(cd, a, n);
                _copy(cd, a, cd, b, n);
                _copy(cd, b, x, 0, n);
            } else if (op == 4) {
                uint256 i = _u(c, 2);
                pv[i] = uint256(_b32(c));
            } else if (op == 5) {
                uint256 n = _u(c, 2);
                uint256[] memory p2 = new uint256[](n);
                for (uint256 i = 0; i < n && i < pv.length; ++i) {
                    p2[i] = pv[i];
                }
                pv = p2;
            } else if (op == 6) {
                uint256 j = _u(c, 2);
                uint256 from = _u(c, 4);
                uint256 to = _u(c, 4);
                uint256 n = _u(c, 4);
                _copy(cd, to, cds[j], from, n);
            } else if (op == 7) {
                uint256 j = _u(c, 2);
                uint256 from = _u(c, 4);
                uint256 n = _u(c, 4);
                cd = bytes.concat(cd, _slice(cds[j], from, n));
            } else if (op == 8) {
                uint256 off = _u(c, 4);
                uint256 n = _u(c, 4);
                bytes1 x = bytes1(uint8(_u(c, 1)));
                for (uint256 i = 0; i < n; ++i) {
                    cd[off + i] = x;
                }
            } else if (op == 9) {
                uint256 off = _u(c, 4);
                uint256 n = _u(c, 4);
                require(off + n <= cd.length, "delete range");
                cd = bytes.concat(_slice(cd, 0, off), _slice(cd, off + n, cd.length - off - n));
            } else if (op == 10) {
                uint256 off = _u(c, 4);
                uint256 n = _u(c, 4);
                require(off <= cd.length, "insert offset");
                cd = bytes.concat(_slice(cd, 0, off), _slice(c.b, c.at, n), _slice(cd, off, cd.length - off));
                c.at += n;
            } else {
                revert("unknown op");
            }
        }
    }

    /// Moves `c` past one cases.bin record; returns the other base its ops copy from (or `base`).
    function _skipCase(Cur memory c, uint256 base) internal pure returns (uint256 other) {
        other = base;
        c.at += 7;
        uint256 nOps = _u(c, 1);
        for (uint256 k = 0; k < nOps; ++k) {
            uint256 op = _u(c, 1);
            uint256 j = base;
            if (op == 0) {
                c.at += 4;
                c.at += _u(c, 4);
            } else if (op == 2) {
                c.at += _u(c, 4);
            } else if (op == 1) {
                c.at += 4;
            } else if (op == 3) {
                c.at += 12;
            } else if (op == 4) {
                c.at += 34;
            } else if (op == 5) {
                c.at += 2;
            } else if (op == 6) {
                j = _u(c, 2);
                c.at += 12;
            } else if (op == 7) {
                j = _u(c, 2);
                c.at += 8;
            } else if (op == 8) {
                c.at += 9;
            } else if (op == 9) {
                c.at += 8;
            } else if (op == 10) {
                c.at += 4;
                c.at += _u(c, 4);
            } else {
                revert("unknown op");
            }
            if (j != base) {
                require(other == base || other == j, "one other base a case");
                other = j;
            }
        }
        c.at += 64;
    }

    /// Moves `c` past one encoded part; returns its reference (base, which).
    function _skipPart(Cur memory c) internal pure returns (uint256 refBase, uint256 which) {
        refBase = _u(c, 2);
        which = _u(c, 1);
        c.at += 4;
        uint256 runs = _u(c, 2);
        for (uint256 r = 0; r < runs; ++r) {
            c.at += 4;
            c.at += _u(c, 4);
        }
    }

    /// One encoded part rebuilt over its reference.
    function _part(Cur memory c, bytes memory ref) internal pure returns (bytes memory p) {
        c.at += 3;
        uint256 len = _u(c, 4);
        p = new bytes(len);
        _copy(p, 0, ref, 0, len < ref.length ? len : ref.length);
        uint256 runs = _u(c, 2);
        for (uint256 r = 0; r < runs; ++r) {
            uint256 off = _u(c, 4);
            uint256 n = _u(c, 4);
            _copy(p, off, c.b, c.at, n);
            c.at += n;
        }
    }

    // ------------------------------------------------------------------ one entry

    struct Verdict {
        bool single;
        bool split;
        bool rust;
        bool cut;
        uint256 gas1;
        uint256 gas2;
        bytes4 sel;
    }

    /// The split verdict of two parts: part 1, then part 2 against part 1's state.
    function _split(bytes memory p1, bytes memory p2, uint256[] memory pv)
        internal
        view
        returns (bool ok, uint256 g1, uint256 g2, bytes4 sel)
    {
        address target = address(v);
        bytes memory data = abi.encodeCall(StarkVerifier5.verifyPart1, (p1, pv));
        uint256 g = gasleft();
        (bool ok1, bytes memory ret) = target.staticcall(data);
        g1 = g - gasleft();
        if (!ok1) return (false, g1, 0, ret.length >= 4 ? bytes4(_peek(ret)) : bytes4(0));
        bytes memory state = abi.decode(ret, (bytes));
        data = abi.encodeCall(StarkVerifier5.verifyPart2, (keccak256(state), state, p2, pv));
        g = gasleft();
        (bool ok2, bytes memory ret2) = target.staticcall(data);
        g2 = g - gasleft();
        return (ok2, g1, g2, ok2 || ret2.length < 4 ? bytes4(0) : bytes4(_peek(ret2)));
    }

    /// One split-cases.bin entry in its own call frame. `caseRec` is its cases.bin record (empty
    /// for a split-only entry); `cdBase`/`cdOther`/`otherIdx` the bases that record copies from;
    /// `pvBase` the base public values; `ref1`, `ref2` the parts' references.
    function runEntry(
        bytes calldata entry,
        bytes calldata caseRec,
        bytes calldata cdBase,
        bytes calldata cdOther,
        uint256 otherIdx,
        uint256[] calldata pvBase,
        bytes calldata ref1,
        bytes calldata ref2
    ) external view returns (Verdict memory r) {
        Cur memory e = Cur(entry, 0);
        uint256 kind = _u(e, 1);
        e.at += 4;
        e.at += 2;
        uint256 base = _u(e, 2);
        e.at += 2;
        r.rust = _u(e, 1) == 1;
        r.cut = _u(e, 1) == 0;
        uint256[] memory pv;
        if (kind == 0) {
            Cur memory c = Cur(caseRec, 0);
            c.at = 7;
            uint256 nOps = _u(c, 1);
            bytes[] memory cds = new bytes[](base > otherIdx ? base + 1 : otherIdx + 1);
            cds[base] = cdBase;
            cds[otherIdx] = otherIdx == base ? cdBase : cdOther;
            uint256[][] memory pvs = new uint256[][](cds.length);
            pvs[base] = pvBase;
            bytes memory cd;
            (cd, pv) = _build(c, cds, pvs, base, nOps);
            require(keccak256(cd) == _b32(c), "calldata differs from what Rust judged");
            require(keccak256(abi.encodePacked(pv)) == _b32(c), "public values differ from what Rust judged");
            (bool ok, bytes memory ret) = address(v).staticcall(abi.encodeCall(PoolStarkVerifierP2.verifyTransact, (cd, pv)));
            r.single = ok && ret.length == 32 && abi.decode(ret, (bool));
        } else {
            pv = pvBase;
        }
        if (r.cut) {
            bytes memory p1 = _part(e, ref1);
            bytes memory p2 = _part(e, ref2);
            (r.split, r.gas1, r.gas2, r.sel) = _split(p1, p2, pv);
        }
        require(e.at == entry.length, "entry length");
    }

    struct Tally {
        uint256 entries;
        uint256 cut;
        uint256 splitAccepts;
        uint256 singleAccepts;
        uint256 disagreements;
    }

    /// The campaign. By default every valid proof and every 8th other entry (about 600 of the
    /// 5,000-odd entries, across all classes); the full run is
    ///   SPLIT_STRIDE=1 FOUNDRY_PROFILE=p2split forge test --match-test test_splitDifferential \
    ///       --gas-limit 9223372036854775807
    function test_splitDifferential() public {
        uint256 stride = vm.envOr("SPLIT_STRIDE", uint256(8));
        bytes memory cfile = vm.readFileBinary(string.concat(DIR, "cases.bin"));
        bytes memory sfile = vm.readFileBinary(string.concat(DIR, "split-cases.bin"));
        Cur memory c = Cur(cfile, 12);
        Cur memory s = Cur(sfile, 0);
        require(bytes4(_peek(sfile)) == bytes4("VDS1"), "magic");
        s.at = 4;
        uint256 nBases = _u(s, 4);
        uint256 nEntries = _u(s, 4);
        bytes[][] memory refs = new bytes[][](nBases); // [calldata, part 1, part 2]
        uint256[][] memory pvs = new uint256[][](nBases);
        for (uint256 i = 0; i < nBases; ++i) {
            string memory f = string.concat(DIR, "base-", vm.toString(i));
            refs[i] = new bytes[](3);
            refs[i][0] = vm.readFileBinary(string.concat(f, ".bin"));
            refs[i][1] = vm.readFileBinary(string.concat(f, ".p1"));
            refs[i][2] = vm.readFileBinary(string.concat(f, ".p2"));
            pvs[i] = _pv(vm.readFileBinary(string.concat(f, ".pv")));
        }
        Tally[] memory t = new Tally[](112);
        uint256 bad;
        uint256 done;
        uint256 agreeCut;
        vm.writeFile(OUT, "entry\tcase\tclass\tsingle\tsplit\trust\tcut\tgas1\tgas2\tselector\n");
        for (uint256 i = 0; i < nEntries; ++i) {
            uint256 start = s.at;
            uint256 kind = _u(s, 1);
            uint256 caseIdx = _u(s, 4);
            uint256 cls = _u(s, 2);
            uint256 base = _u(s, 2);
            uint256 pvBase = _u(s, 2);
            bool rust = _u(s, 1) == 1;
            bool cut = _u(s, 1) == 0;
            uint256[2] memory rb;
            uint256[2] memory rw;
            if (cut) {
                (rb[0], rw[0]) = _skipPart(s);
                (rb[1], rw[1]) = _skipPart(s);
            }
            bytes memory caseRec;
            uint256 other = base;
            if (kind == 0) {
                uint256 cs = c.at;
                other = _skipCase(c, base);
                caseRec = _slice(cfile, cs, c.at - cs);
                caseIdx; // the entries follow cases.bin's order
            }
            bool valid = kind == 0 && (cls == 0 || cls == CLASS_PROVER_BUILT);
            if (!valid && i % stride != 0) continue;
            require(gasleft() > 60_000_000, "test gas limit: raise --gas-limit or SPLIT_STRIDE");
            done++;
            Verdict memory r = this.runEntry(
                _slice(sfile, start, s.at - start),
                caseRec,
                refs[base][0],
                refs[other][0],
                other,
                pvs[pvBase],
                cut && rb[0] != 0xffff ? refs[rb[0]][rw[0]] : new bytes(0),
                cut && rb[1] != 0xffff ? refs[rb[1]][rw[1]] : new bytes(0)
            );
            Tally memory x = t[cls];
            x.entries++;
            if (r.cut) x.cut++;
            if (r.split) x.splitAccepts++;
            if (r.single) x.singleAccepts++;
            bool ok;
            if (kind == 0) {
                // The split verdict, the one-transaction verdict and Rust's agree; a case the
                // encoder refused is one the one-transaction verifier refuses.
                ok = r.single == r.rust && (r.cut ? r.split == r.single : !r.single);
                if (r.cut) agreeCut++;
            } else {
                ok = r.cut && !r.split;
            }
            if (!ok) {
                x.disagreements++;
                bad++;
                console2.log("DISAGREEMENT entry", i, cls);
            }
            vm.writeLine(
                OUT,
                string.concat(
                    vm.toString(i), "\t", kind == 0 ? vm.toString(caseIdx) : "-", "\t", vm.toString(cls), "\t",
                    r.single ? "1" : "0", "\t", r.split ? "1" : "0", "\t", r.rust ? "1" : "0", "\t", r.cut ? "1" : "0", "\t",
                    vm.toString(r.gas1), "\t", vm.toString(r.gas2), "\t", vm.toString(abi.encodePacked(r.sel))
                )
            );
        }
        require(s.at == sfile.length, "trailing bytes in split-cases.bin");
        require(c.at == cfile.length, "cases.bin read to its end");
        console2.log("entries run", done, "of", nEntries);
        console2.log("corpus cases run with both verdicts (cut by the encoder)", agreeCut);
        for (uint256 k = 0; k < t.length; ++k) {
            Tally memory x = t[k];
            if (x.entries == 0) continue;
            console2.log(
                string.concat(
                    "class ", vm.toString(k), ": entries ", vm.toString(x.entries), ", cut ", vm.toString(x.cut),
                    ", split accepts ", vm.toString(x.splitAccepts), ", single accepts ", vm.toString(x.singleAccepts),
                    ", disagreements ", vm.toString(x.disagreements)
                )
            );
        }
        assertEq(bad, 0, "the split and the one-transaction verifier disagree, or a split mutation was accepted");
        assertEq(t[0].splitAccepts, t[0].entries, "every honest proof verifies split");
        assertEq(t[CLASS_PROVER_BUILT].splitAccepts, t[CLASS_PROVER_BUILT].entries, "every prover-built proof verifies split");
        assertGe(agreeCut, stride == 1 ? 500 : 1, "cases with both verdicts");
    }
}
