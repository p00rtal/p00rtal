// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {Test, console2} from "forge-std/Test.sol";
import {PoolStarkVerifierP2} from "../../src/stark/PoolStarkVerifierP2.sol";

/// Configuration P2 (ROADMAP-post-quantum-v0.3 §4, local testing): `PoolStarkVerifierP2`
/// (BabyBear^5, 46 queries, 20 grinding bits, 256 rows) and the Rust verifier built with
/// `params-p2` must agree, case by case, on a corpus of valid transact proofs and their structured
/// mutations. A copy of `PoolVerifierDifferential.t.sol` (same cases.bin format and classes) with
/// the P2 verifier and corpus, so this file does not compile the degree-4 verifier.
///
/// The corpus (`test/fixtures/stark/differential-p2`) is made and judged on the Rust side by
///   cd crates/p00r-pool-stark && cargo run --offline -j2 --release --features params-p2 \
///       --bin verdiff -- gen ../../contracts/test/fixtures/stark/differential-p2 3 20261206
/// (`src/bin/verdiff.rs` documents cases.bin). Each case names a base proof, the base whose
/// public values it uses, a list of edits, the Rust verdict and keccak256 of the exact calldata
/// and public-value words Rust judged. This test rebuilds each case, checks both hashes (so both
/// sides judged the same bytes), calls `verifyTransact` and requires the same verdict; every case
/// but the valid proofs (classes 0 and 42) must be refused. It writes one line a case to out/verdiff-p2-sol.tsv
/// (case, class, Solidity verdict, Rust verdict, gas, revert selector).
contract PoolVerifierDifferentialP2Test is Test {
    string constant DIR = "test/fixtures/stark/differential-p2/";
    string constant OUT = "out/verdiff-p2-sol.tsv";
    uint256 constant P = 2013265921;
    uint256 constant NUM_CLASSES = 44;
    /// Audit v0.12 R-C-L1: proofs whose prover committed row and salt words as v + p in its own
    /// trees. Valid on both sides (the contract hashes those words as sent and reduces them; the
    /// Rust reader now does the same); class 43 (one such word reduced by a third party) is not.
    uint256 constant CLASS_PROVER_BUILT = 42;

    PoolStarkVerifierP2 v;

    struct Cur {
        bytes b;
        uint256 at;
    }

    function setUp() public {
        v = new PoolStarkVerifierP2();
    }

    // ------------------------------------------------------------------ reading cases.bin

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

    /// A fresh copy of `n` bytes of `src` from `from`.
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

    /// Applies one case's edits (cases.bin's ops 0..10) to copies of its bases.
    function _build(Cur memory c, bytes[] memory cds, uint256[][] memory pvs, uint256 base, uint256 pvBase, uint256 nOps)
        internal
        pure
        returns (bytes memory cd, uint256[] memory pv)
    {
        cd = _slice(cds[base], 0, cds[base].length);
        pv = new uint256[](pvs[pvBase].length);
        for (uint256 i = 0; i < pv.length; ++i) {
            pv[i] = pvs[pvBase][i];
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

    // ------------------------------------------------------------------ the campaign

    struct Tally {
        uint256 cases;
        uint256 solRejects;
        uint256 rustRejects;
        uint256 disagreements;
        uint256 gasMin;
        uint256 gasMax;
        uint256 gasSum;
    }

    /// Moves `c` past the case record at `c.at`; returns the other base its ops copy from (or
    /// `base`).
    function _skip(Cur memory c, uint256 base) internal pure returns (uint256 other) {
        other = base;
        c.at += 7;
        uint256 nOps = _u(c, 1);
        for (uint256 k = 0; k < nOps; ++k) {
            uint256 op = _u(c, 1);
            uint256 j = base;
            if (op == 0) {
                c.at += 4;
                uint256 n = _u(c, 4);
                c.at += n;
            } else if (op == 2) {
                uint256 n = _u(c, 4);
                c.at += n;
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
                uint256 n = _u(c, 4);
                c.at += n;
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

    /// One case, in its own call frame (so its memory is freed): rebuild it, check the hashes Rust
    /// recorded, call the verifier, measure the call's gas.
    function runCase(bytes calldata rec, bytes calldata cdBase, bytes calldata cdOther, uint256 otherIdx, uint256[] calldata pvBase)
        external
        view
        returns (bool solAccept, bool rustAccept, uint256 used, bytes4 sel)
    {
        Cur memory c = Cur(rec, 0);
        c.at = 2;
        uint256 base = _u(c, 2);
        c.at += 2;
        rustAccept = _u(c, 1) == 1;
        uint256 nOps = _u(c, 1);
        // `base` and `otherIdx` are the only bases the ops name (_skip checked it).
        bytes[] memory cds = new bytes[](base > otherIdx ? base + 1 : otherIdx + 1);
        cds[base] = cdBase;
        cds[otherIdx] = otherIdx == base ? cdBase : cdOther;
        uint256[][] memory pvs = new uint256[][](cds.length);
        pvs[base] = pvBase;
        (bytes memory cd, uint256[] memory pv) = _build(c, cds, pvs, base, base, nOps);
        require(keccak256(cd) == _b32(c), "calldata differs from what Rust judged");
        require(keccak256(abi.encodePacked(pv)) == _b32(c), "public values differ from what Rust judged");
        require(c.at == rec.length, "record length");

        bytes memory data = abi.encodeCall(PoolStarkVerifierP2.verifyTransact, (cd, pv));
        address target = address(v);
        uint256 g = gasleft();
        (bool ok, bytes memory ret) = target.staticcall(data);
        used = g - gasleft();
        solAccept = ok && ret.length == 32 && abi.decode(ret, (bool));
        sel = ret.length >= 4 && !ok ? bytes4(_b32Peek(ret)) : bytes4(0);
    }

    /// The whole corpus is about 4,000 verifications, far over forge's default test gas limit (2^30).
    /// By default this runs every valid proof and every 40th case (a sample across all classes);
    /// the full campaign is
    ///   VERDIFF_STRIDE=1 forge test --match-test test_differentialCorpus --gas-limit 9223372036854775807
    /// Each case's gas is measured on its own inside `runCase`.
    function test_differentialCorpus() public {
        uint256 stride = vm.envOr("VERDIFF_STRIDE", uint256(40));
        bytes memory file = vm.readFileBinary(string.concat(DIR, "cases.bin"));
        Cur memory c = Cur(file, 0);
        require(bytes4(_b32Peek(file)) == bytes4("VDF1"), "magic");
        c.at = 4;
        uint256 nBases = _u(c, 4);
        uint256 nCases = _u(c, 4);
        bytes[] memory cds = new bytes[](nBases);
        uint256[][] memory pvs = new uint256[][](nBases);
        for (uint256 i = 0; i < nBases; ++i) {
            cds[i] = vm.readFileBinary(string.concat(DIR, "base-", vm.toString(i), ".bin"));
            pvs[i] = _pv(vm.readFileBinary(string.concat(DIR, "base-", vm.toString(i), ".pv")));
        }
        Tally[] memory t = new Tally[](NUM_CLASSES);
        uint256[4] memory g; // accept min, accept max, reject max, its case
        g[0] = type(uint256).max;
        // Format v2's gas follows each proof's query indices (how many distinct, how many nodes
        // shared), so a refusal is held to the acceptance of its own base proof.
        uint256[] memory acceptOf = new uint256[](nBases);
        uint256[] memory rejectOf = new uint256[](nBases);
        uint256 disagreements;
        uint256 wrongAccepts;
        uint256 done;
        vm.writeFile(OUT, "case\tclass\tsol\trust\tgas\tselector\n");
        for (uint256 i = 0; i < nCases; ++i) {
            uint256 start = c.at;
            uint256 cls = _u(c, 2);
            uint256 base = _u(c, 2);
            uint256 pvBase = _u(c, 2);
            c.at = start;
            uint256 other = _skip(c, base);
            bool valid = cls == 0 || cls == CLASS_PROVER_BUILT;
            if (!valid && i % stride != 0) continue;
            require(gasleft() > 40_000_000, "test gas limit: raise --gas-limit or VERDIFF_STRIDE");
            done++;
            // A replay case carries pvBase's public values: they go in as the case's own.
            (bool solAccept, bool rustAccept, uint256 used, bytes4 sel) =
                this.runCase(_slice(file, start, c.at - start), cds[base], cds[other], other, pvs[pvBase]);

            Tally memory s = t[cls];
            s.cases++;
            if (!solAccept) s.solRejects++;
            if (!rustAccept) s.rustRejects++;
            if (solAccept != rustAccept) {
                s.disagreements++;
                disagreements++;
                console2.log("DISAGREEMENT case", i, cls);
            }
            if (solAccept && !valid) {
                wrongAccepts++;
                console2.log("ACCEPTED MUTATION case", i, cls);
            }
            if (valid) {
                if (used < g[0]) g[0] = used;
                if (used > g[1]) g[1] = used;
                acceptOf[base] = used;
            } else {
                if (used > rejectOf[base]) rejectOf[base] = used;
                if (s.gasMin == 0 || used < s.gasMin) s.gasMin = used;
                if (used > s.gasMax) s.gasMax = used;
                s.gasSum += used;
                if (used > g[2]) {
                    g[2] = used;
                    g[3] = i;
                }
            }
            vm.writeLine(
                OUT,
                string.concat(
                    vm.toString(i), "\t", vm.toString(cls), "\t", solAccept ? "1" : "0", "\t", rustAccept ? "1" : "0", "\t",
                    vm.toString(used), "\t", vm.toString(bytes32(sel))
                )
            );
        }
        require(c.at == file.length, "trailing bytes in cases.bin");

        console2.log("cases run", done, "of", nCases);
        for (uint256 k = 0; k < NUM_CLASSES; ++k) {
            Tally memory s = t[k];
            if (s.cases == 0) continue;
            console2.log(
                string.concat(
                    "class ", vm.toString(k), ": cases ", vm.toString(s.cases), ", sol rejects ", vm.toString(s.solRejects),
                    ", rust rejects ", vm.toString(s.rustRejects), ", gas min ", vm.toString(s.gasMin), " max ",
                    vm.toString(s.gasMax), " mean ", vm.toString(s.gasSum == 0 ? 0 : s.gasSum / s.cases)
                )
            );
        }
        console2.log("accept gas min", g[0], "max", g[1]);
        console2.log("reject gas max", g[2], "case", g[3]);
        for (uint256 b = 0; b < nBases; ++b) {
            console2.log(string.concat("base ", vm.toString(b), ": accept gas ", vm.toString(acceptOf[b]), ", dearest refusal ", vm.toString(rejectOf[b])));
            assertGt(acceptOf[b], 0, "each base's valid proof was run");
            assertLe(rejectOf[b], acceptOf[b], "a refusal costs more than accepting the same proof");
        }
        assertEq(disagreements, 0, "Solidity and Rust disagree");
        assertEq(wrongAccepts, 0, "a mutation was accepted");
        assertGt(t[0].cases, 0, "valid proofs in the corpus");
        assertEq(t[0].solRejects, 0, "a valid proof was refused");
        assertGt(t[CLASS_PROVER_BUILT].cases, 0, "prover-built proofs in the corpus");
        assertEq(t[CLASS_PROVER_BUILT].solRejects, 0, "a prover-built (v + p) proof was refused");
    }

    function _b32Peek(bytes memory b) internal pure returns (bytes32 x) {
        assembly ("memory-safe") {
            x := mload(add(b, 0x20))
        }
    }

    // ------------------------------------------------------------------ the ABI around the proof

    /// Malformed ABI encodings of `verifyTransact(bytes, uint256[])`: overflowing or out-of-range
    /// length and offset fields, short calldata. Solidity's decoder must refuse each before the
    /// verifier runs (the Rust side has no ABI; its decoder is cases.bin's classes 20, 21 and 24).
    function test_malformedAbiIsRefused() public {
        bytes memory cd = vm.readFileBinary(string.concat(DIR, "base-0.bin"));
        uint256[] memory pv = _pv(vm.readFileBinary(string.concat(DIR, "base-0.pv")));
        bytes memory good = abi.encodeCall(PoolStarkVerifierP2.verifyTransact, (cd, pv));
        (bool ok,) = address(v).staticcall(good);
        assertTrue(ok, "the well-formed call");
        // Layout: selector | off(bytes)=0x40 | off(pv) | len(bytes) | bytes, padded | len(pv) | pv.
        uint256 pvHead = 4 + 0x40 + 32 + ((cd.length + 31) / 32) * 32;
        string[9] memory names = [
            "bytes length 2^256-1",
            "bytes length +1 beyond the data",
            "bytes length 2^64",
            "bytes offset 2^255",
            "bytes offset past the calldata",
            "pv length 2^256-1",
            "pv length 2^64",
            "pv offset past the calldata",
            "calldata short by one byte"
        ];
        uint256 maxGas;
        for (uint256 k = 0; k < names.length; ++k) {
            bytes memory m = _slice(good, 0, good.length);
            if (k == 0) _setWord(m, 4 + 0x40, type(uint256).max);
            if (k == 1) _setWord(m, 4 + 0x40, good.length);
            if (k == 2) _setWord(m, 4 + 0x40, 1 << 64);
            if (k == 3) _setWord(m, 4, 1 << 255);
            if (k == 4) _setWord(m, 4, good.length);
            if (k == 5) _setWord(m, pvHead, type(uint256).max);
            if (k == 6) _setWord(m, pvHead, 1 << 64);
            if (k == 7) _setWord(m, 4 + 0x20, good.length);
            if (k == 8) {
                assembly ("memory-safe") {
                    mstore(m, sub(mload(m), 1))
                }
            }
            uint256 g = gasleft();
            (bool r,) = address(v).staticcall(m);
            uint256 used = g - gasleft();
            if (used > maxGas) maxGas = used;
            console2.log(string.concat(names[k], ": ", r ? "ACCEPTED" : "refused", ", gas ", vm.toString(used)));
            assertFalse(r, names[k]);
        }
        console2.log("malformed ABI: max gas of a refusal", maxGas);
        // Not proof changes, and accepted by Solidity's ABI decoder by design: bytes after the
        // encoding, and nonzero padding after the proof's last byte. The verifier reads neither.
        bytes memory trailing = bytes.concat(good, hex"07");
        (ok,) = address(v).staticcall(trailing);
        console2.log("trailing calldata byte:", ok ? "accepted (ABI)" : "refused");
        bytes memory padded = _slice(good, 0, good.length);
        if (cd.length % 32 != 0) {
            padded[4 + 0x60 + cd.length] = 0x01;
            (ok,) = address(v).staticcall(padded);
            console2.log("dirty padding after the proof:", ok ? "accepted (ABI)" : "refused");
        }
    }

    function _setWord(bytes memory b, uint256 off, uint256 x) internal pure {
        assembly ("memory-safe") {
            mstore(add(add(b, 0x20), off), x)
        }
    }
}
