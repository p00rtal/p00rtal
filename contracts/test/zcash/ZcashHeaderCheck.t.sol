// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console2} from "forge-std/Test.sol";
import {ZcashHeaderCheck} from "../../src/zcash/ZcashHeaderCheck.sol";
import {ZcashHeaderCheckHarness} from "./ZcashHeaderCheckHarness.sol";

/// The one-header check (post-quantum roadmap v0.3, item A), local testing stage.
///
/// - test_realHeaders: every header of the committed p00rpriv fixture
///   (test/fixtures/pqv03/, exported read-only from our private chain's zebrad by
///   scripts/pqv03/fetch_headers.py) is accepted, chains to the next, and costs at most 1.5 M gas.
/// - test_differential: the corpus made by the Rust reference (scripts/pqv03/hdrref, zebrad's header
///   rules and the equihash 0.3.0 verifier) is judged again here; 0 disagreements on the verdict,
///   on the hash and work of every acceptance, and on Equihash alone; every refusal costs less
///   than the acceptance of the header it was made from. Skipped when the corpus is absent:
///     ../scripts/pqv03/hdrref/target/release/p00r-hdrref corpus \
///       test/fixtures/pqv03/p00rpriv-headers-2026-12-05.tsv out/pqv03/corpus.tsv --solve 6
///   Writes out/pqv03/sol.tsv (one line a case: id, class, source height, Rust verdict, verdict,
///   reason, gas, Equihash-alone code).
/// Record: an internal record.
contract ZcashHeaderCheckTest is Test {
    string internal constant FIXTURE = "test/fixtures/pqv03/p00rpriv-headers-2026-12-05.tsv";
    string internal constant CORPUS = "out/pqv03/corpus.tsv";
    string internal constant SOL_OUT = "out/pqv03/sol.tsv";
    /// infra/zcash-private/config/zebrad.toml.tmpl:30 (2^252 - 1).
    uint256 internal constant POW_LIMIT_P00RPRIV = (uint256(1) << 252) - 1;
    /// zebra-chain/src/work/difficulty.rs:728-730 (2^243 - 1).
    uint256 internal constant POW_LIMIT_MAINNET = (uint256(1) << 243) - 1;

    ZcashHeaderCheckHarness internal H;

    function setUp() public {
        H = new ZcashHeaderCheckHarness();
    }

    function _call(bytes memory h, bytes32 parent, uint32 bits, uint256 powLimit)
        internal
        view
        returns (bool ok, bytes4 err, ZcashHeaderCheck.Checked memory c, uint256 gasUsed)
    {
        bytes memory ret;
        (ok, ret, gasUsed) = H.measure(h, parent, bits, powLimit);
        if (ok) c = abi.decode(ret, (ZcashHeaderCheck.Checked));
        else err = ret.length >= 4 ? bytes4(ret) : bytes4(0);
    }

    function _le32(bytes memory h, uint256 at) internal pure returns (uint32) {
        return uint32(uint8(h[at])) | (uint32(uint8(h[at + 1])) << 8) | (uint32(uint8(h[at + 2])) << 16)
            | (uint32(uint8(h[at + 3])) << 24);
    }

    function _reason(bytes4 e) internal pure returns (string memory) {
        if (e == ZcashHeaderCheck.HeaderLength.selector) return "HeaderLength";
        if (e == ZcashHeaderCheck.SolutionLengthPrefix.selector) return "SolutionLengthPrefix";
        if (e == ZcashHeaderCheck.Version.selector) return "Version";
        if (e == ZcashHeaderCheck.ParentMismatch.selector) return "ParentMismatch";
        if (e == ZcashHeaderCheck.BitsNotExpected.selector) return "BitsNotExpected";
        if (e == ZcashHeaderCheck.BitsInvalid.selector) return "BitsInvalid";
        if (e == ZcashHeaderCheck.BitsAbovePowLimit.selector) return "BitsAbovePowLimit";
        if (e == ZcashHeaderCheck.EquihashCollision.selector) return "EquihashCollision";
        if (e == ZcashHeaderCheck.EquihashOrder.selector) return "EquihashOrder";
        if (e == ZcashHeaderCheck.EquihashDuplicate.selector) return "EquihashDuplicate";
        if (e == ZcashHeaderCheck.Blake2fFailed.selector) return "Blake2fFailed";
        if (e == ZcashHeaderCheck.TargetNotMet.selector) return "TargetNotMet";
        return "other";
    }

    // ------------------------------------------------------------------ real p00rpriv headers

    function test_realHeaders() public {
        uint256 n;
        uint256 gMin = type(uint256).max;
        uint256 gMax;
        uint256 gSum;
        bytes32 prevHash;
        string memory line = vm.readLine(FIXTURE);
        while (bytes(line).length > 0) {
            string[] memory f = vm.split(line, "\t");
            bytes memory h = vm.parseBytes(string.concat("0x", f[2]));
            bytes32 parent = vm.parseBytes32(string.concat("0x", f[1]));
            if (n > 0) assertEq(parent, prevHash, "fixture chains");
            (bool ok, bytes4 err, ZcashHeaderCheck.Checked memory c, uint256 g) =
                _call(h, parent, _le32(h, 104), POW_LIMIT_P00RPRIV);
            if (!ok) console2.log("refused height", f[0], _reason(err));
            assertTrue(ok, "real header accepted");
            assertEq(c.hash, sha256(abi.encodePacked(sha256(h))), "hash");
            prevHash = c.hash;
            if (g < gMin) gMin = g;
            if (g > gMax) gMax = g;
            gSum += g;
            n++;
            line = vm.readLine(FIXTURE);
        }
        vm.closeFile(FIXTURE);
        assertGt(n, 0);
        assertLe(gMax, 1_500_000, "one step <= 1.5 M gas (PQ-G16)");
        console2.log("real p00rpriv headers accepted:", n);
        console2.log("gas min / mean / max:", gMin, gSum / n, gMax);
    }

    // ------------------------------------------------------------------ Mainnet block 415,000

    /// The 1,487-byte header of Mainnet block 415,000 (librustzcash's equihash test vector; also
    /// test/bench/ZcashHeaderGas.t.sol), under Mainnet's PoWLimit.
    bytes internal constant HEADER_415000 =
        hex"040000005274b43b9e4ad8f43e93f78463d24dcfe531aeb4719819f4f97f7e0300000000663073bc4bfa95c9bec36aad7268a573049797bdfc5aa4c743fbe4820aa393ce0000000000000000000000000000000000000000000000000000000000000000a8becc5be1ab031cc2fd607c776a7a0000000000000000000000000000000000000000003eb21819fd400500949d55de0cc633e0cce41e4649ef4aa3349f0100290ffe281b947b3b53fbd2f35b1ce292649b96ac6e0883af3a6844b95592e74556da344b4701961cd4130c68219cfa1341d5afb5049eb0e8be4a2d92d678c40785e33705548b5f3a54f0a4c39a2f58ee784a24163cd86f54812327df55e1d55ca84b6e7b887a7cbfb9091a585bdb8ea4759307c56c1b3dafc669245a6f654b6f730052266a01ad4f9c0b59ed4e17712b3e72df0498aa8de4888f993531c60acded1d4b66e89de0b6482cccd4a712f5cf9d4ca83be0f922de2c1dbb3a1407480dbe8795993d8be640988abfe7a8a1b33a12131c451e1abc0d83fb851862c637ce724d5fe97aa9a806cf34bab509f4554b0cd10a7ddfd5821b091ad2c90c1aa1d81eb3d72db41993b648f41e2138ff9531a30ff73b22140e4ebd7baa33848e512d99300c5c131c6e75f5714a5c6dcb178b4a4978dac83ad412fbd692019250c553049aad457984bedfc96ae701c659bc7007a97d0a9002b945bdec45a945ef6285b2cd553b4c09d907c627863f0399e8725b4ff7fc5979e3cff22814508448ef8b9831c285959333396aa362a51cf205097afabec15e41fb6e30b622374bf58b37ef9d1b241ead5a682b98b65749a57568e238d50afd417e1e960e7b5a064fd9f694d783a2cbcd58552dedbb9e5e1123674ef73a524196cf05d3e524660549ffe7bd6568057135ffd5afd943f6da11cbb597e8ccecd77ecbe909de0631bfa29cd3e3d5544671ba80256153d6e9990b88ad8e0cf4989bef4be457f9c7b0f1aacd6e0ef320605c29ed0cd2eb6cfce216c52a317580201cad7a0943d24b7b06d5bf758761dd96e11970b5ded697222b2c77e7f256a605ac755549c1651f25adfc9d53d9117e3a0bb409eee4a600120472949c7dda1c2edb3c330c7f96179982916457d331e96309dd24df74eedd00e7db497ee130f77de666eb557fb316e87adaf1813ce426a458a6eee3a85b2ab88f6553aadae8de652e211a1d9f334d596b5eb6173407efcc2e8154bb9ca1212aa9a1a1121d2f5a7712cf25cc8148b8052e0d2e09f20e5ba2a98277e975b0eed9a89206966337163f215c9d04a6598b0958d333d846773c69e5abfd0a0427f3660614dd82b79adb851a0d58b62df5f0b3ac836e6e25f3a51f49a99ade57796fe9fcc26f0a1f94ff0819fe52b75087edbed3a81626eb5416c66557f11c0fcedff223d6aa8cd5c35386e5b4b95a0f0392ca301a38b3687d094493b9e9d264d07a190ce57d116804382a3fabe15af4df4fa043f0287aa1ed5568d9ef5d12510d010ccdab4eb616f6df13bb3126ef43d9d65735e4e4c04b576348d040b535055a3d5ae191b75f0612f3b24066a05245f27fe57bda66bd6dec7e4fc9cb236802062adde3cd0e313482c92a0c721102b1f38b015ab8d01559cbcb40f674e9efad5ee9c2fe133faa55ca1dd0ff26710f9da819cc1459cb7ed260dad3db0596258d47c74c32a8b852b671c5a0caa2001603d90c91a7df2e2d4ee9ae9bf1a6b1ec88151c62360d03024d2e2d0114084f6b88c5bba24aa7cecfac16e91e0baf3d8653e218093e81d2a63c32eff1d9030f9e1414ece420daa24e0dd5b845b3274bb839ca1c53bcc0194242d74b2631b9495a654fbbdcbfad779f7322b60736249880604821d96924e3fa397f354a5ecca34f614da5456f9b36338c37d8f6fbf626be983477766022872746da10a1771ceb02dd8aac01ba186bf1488630479e1284da0190fce8b59ac6b0fd416bee56b72f0a5845153557ff0f4950a0dc5be65ce942d22e18534c4e0efabb2d1525dc4858b9b0f77d474a125ebc250e08fedbfaa66f453d90932cab3ff45221909968e51e6bc254d509adeb75cba76d48fe024e3e66d8df5e";
    bytes32 internal constant HASH_415000 = 0x686185afba43db1a0a2591e83faa192508fa2f2b2671e73c7937ab0100000000;
    bytes32 internal constant HASH_414999 = 0x5274b43b9e4ad8f43e93f78463d24dcfe531aeb4719819f4f97f7e0300000000;

    function test_mainnet415000() public view {
        (bool ok,, ZcashHeaderCheck.Checked memory c, uint256 g) =
            _call(HEADER_415000, HASH_414999, 0x1c03abe1, POW_LIMIT_MAINNET);
        assertTrue(ok);
        assertEq(c.hash, HASH_415000);
        console2.log("Mainnet 415,000 gas:", g);
        // one flipped bit in the solution: refused (by the target first, as zebrad), cheaper, and
        // refused by Equihash alone too
        bytes memory m = HEADER_415000;
        m[700] ^= 0x10;
        (bool ok2, bytes4 e2,, uint256 g2) = _call(m, HASH_414999, 0x1c03abe1, POW_LIMIT_MAINNET);
        assertFalse(ok2);
        assertEq(e2, ZcashHeaderCheck.TargetNotMet.selector);
        assertLt(g2, g);
        assertEq(H.equihashOnly(m), 1);
    }

    /// Where the gas of one acceptance goes: Equihash alone against the whole check, on the
    /// fixture's first post-genesis header.
    function test_gasBreakdown() public {
        vm.readLine(FIXTURE);
        string[] memory f = vm.split(vm.readLine(FIXTURE), "\t");
        vm.closeFile(FIXTURE);
        bytes memory h = vm.parseBytes(string.concat("0x", f[2]));
        (bool ok,,, uint256 g) = _call(h, vm.parseBytes32(string.concat("0x", f[1])), _le32(h, 104), POW_LIMIT_P00RPRIV);
        assertTrue(ok);
        (uint256 code, uint256 ge) = H.measureEquihash(h);
        assertEq(code, 0);
        console2.log("height", f[0]);
        console2.log("whole check / Equihash alone (call frames):", g, ge);
    }

    // ------------------------------------------------------------------ ToTarget edge cases

    function test_toTarget() public {
        assertEq(H.toTarget(0x1d00ffff), uint256(0xffff) << 208);
        assertEq(H.toTarget(0x200fffff), uint256(0x0fffff) << 232);
        assertEq(H.toTarget(0x22000080), uint256(0x80) << 248); // e = 31, m <= 0xff
        assertEq(H.toTarget(0x2100ffff), uint256(0xffff) << 240); // e = 30, m <= 0xffff
        assertEq(H.toTarget(0x02123456), 0x1234); // underflow keeps the high bytes
        vm.expectRevert(ZcashHeaderCheck.BitsInvalid.selector);
        H.toTarget(0x01003456); // underflow to zero
        vm.expectRevert(ZcashHeaderCheck.BitsInvalid.selector);
        H.toTarget(0x22000100); // e = 31, m > 0xff
        vm.expectRevert(ZcashHeaderCheck.BitsInvalid.selector);
        H.toTarget(0x21010000); // e = 30, m > 0xffff
        vm.expectRevert(ZcashHeaderCheck.BitsInvalid.selector);
        H.toTarget(0x23000001); // e >= 32
        vm.expectRevert(ZcashHeaderCheck.BitsInvalid.selector);
        H.toTarget(0x1d800000); // sign bit
        vm.expectRevert(ZcashHeaderCheck.BitsInvalid.selector);
        H.toTarget(0x1d000000); // zero
    }

    // ------------------------------------------------------------------ the differential corpus

    struct Tally {
        uint256 n;
        uint256 accepted;
        uint256 disagree;
        uint256 hashOrWorkDiffer;
        uint256 ehCompared;
        uint256 ehDisagree;
        uint256 gasRuleBroken;
        uint256 worstRefusalRatioBp; // max over refusals of gas / acceptance gas, in basis points
    }

    mapping(uint256 => uint256) internal acceptGas; // source height => gas of its real header
    Tally internal t; // in storage: each case runs in its own call frame (memory would grow past the limit)

    function test_differential() public {
        if (!vm.exists(CORPUS)) {
            console2.log("no corpus at", CORPUS, "- skipped (see the contract's doc comment)");
            vm.skip(true);
            return;
        }
        if (vm.exists(SOL_OUT)) vm.removeFile(SOL_OUT);
        // ~17.7 k cases at ~0.35 M gas exceed one test's gas limit: reset the meter between cases
        // (each case's gas is measured inside the harness, so this does not change it).
        while (this.step()) {
            vm.resetGasMetering();
        }
        vm.closeFile(SOL_OUT);
        console2.log("cases:", t.n);
        console2.log("accepted:", t.accepted);
        console2.log("verdict disagreements:", t.disagree);
        console2.log("hash/work disagreements:", t.hashOrWorkDiffer);
        console2.log("Equihash-alone compared / disagreements:", t.ehCompared, t.ehDisagree);
        console2.log("refusals not cheaper than their acceptance:", t.gasRuleBroken);
        console2.log("worst refusal / acceptance (bp):", t.worstRefusalRatioBp);
        assertEq(t.disagree, 0, "verdicts");
        assertEq(t.hashOrWorkDiffer, 0, "hash and work");
        assertEq(t.ehDisagree, 0, "Equihash alone");
        assertEq(t.gasRuleBroken, 0, "refusal cheaper than acceptance");
    }

    /// Columns (p00r-hdrref corpus): id, class, source height, verdict, reason, header, parent,
    /// expected bits, PoWLimit, hash, work, sha256(header), Equihash alone.
    function step() external returns (bool more) {
        string memory line = vm.readLine(CORPUS);
        if (bytes(line).length == 0) return false;
        _one(vm.split(line, "\t"));
        return true;
    }

    function _one(string[] memory f) internal {
        bytes memory h = vm.parseBytes(f[5]);
        assertEq(sha256(h), vm.parseBytes32(string.concat("0x", f[11])), "same bytes on both sides");
        uint256 src = vm.parseUint(f[2]);
        bool rustOk = vm.parseUint(f[3]) == 1;
        (bool ok, bytes4 err, ZcashHeaderCheck.Checked memory c, uint256 g) =
            _call(h, vm.parseBytes32(f[6]), uint32(vm.parseUint(f[7])), vm.parseUint(f[8]));
        t.n++;
        if (ok) t.accepted++;
        if (ok != rustOk) {
            t.disagree++;
            console2.log("DISAGREE id", f[0], f[1]);
        }
        if (ok && rustOk && (c.hash != vm.parseBytes32(f[9]) || c.work != vm.parseUint(f[10]))) {
            t.hashOrWorkDiffer++;
        }
        if (keccak256(bytes(f[1])) == keccak256("real")) {
            acceptGas[src] = g;
        } else if (!ok) {
            uint256 a = acceptGas[src];
            if (a != 0) {
                if (g >= a) t.gasRuleBroken++;
                uint256 r = g * 10_000 / a;
                if (r > t.worstRefusalRatioBp) t.worstRefusalRatioBp = r;
            }
        }
        // Equihash alone, where the header has the 1,487-byte shape both sides can run it on
        string memory eh = "-";
        if (bytes(f[12])[0] != "-" && h.length == 1487 && h[140] == 0xfd && h[141] == 0x40 && h[142] == 0x05) {
            uint256 code = H.equihashOnly(h);
            bool rustEh = bytes(f[12])[0] == "1";
            t.ehCompared++;
            if ((code == 0) != rustEh) {
                t.ehDisagree++;
                console2.log("EQUIHASH DISAGREE id", f[0], f[1]);
            }
            eh = vm.toString(code);
        }
        vm.writeLine(
            SOL_OUT,
            string.concat(
                f[0], "\t", f[1], "\t", f[2], "\t", f[3], "\t", ok ? "1" : "0", "\t", ok ? "ok" : _reason(err), "\t",
                vm.toString(g), "\t", eh
            )
        );
    }
}
