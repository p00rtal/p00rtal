// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.33;

import {console2} from "forge-std/Test.sol";
import {PrivatePoolV2} from "../../src/private/v2/PrivatePoolV2.sol";
import {PrivatePoolV2Test} from "../private/PrivatePoolV2.t.sol";
import {PoolStarkVerifierProf} from "./PoolStarkVerifierProf.sol";
import {PoolEvalVariants} from "./PoolEvalVariants.sol";

/// GAS STUDY (2026-12-05, local testing): where one transfer's gas goes. Reuses the pool test's
/// setup (same creation order, so the committed fixtures match this pool's address), then:
///   1. `transact` as the relayer, execution gas;
///   2. `verifyTransact` alone on the production verifier, same proof and public values;
///   3. the same verification in a test-only instrumented copy (`StarkVerifierProf`), per phase.
/// Run: GAS_STUDY=1 FOUNDRY_DISABLE_CODE_SIZE_LIMIT=true forge test --match-path test/gasstudy/PoolGasStudy.t.sol --match-test test_gasStudy -vv
contract PoolGasStudyTest is PrivatePoolV2Test {
    function test_gasStudy_transferBreakdown() public {
        // The instrumented copies pass the initcode size limit: run only on request, with
        // GAS_STUDY=1 FOUNDRY_DISABLE_CODE_SIZE_LIMIT=true.
        if (!vm.envOr("GAS_STUDY", false)) vm.skip(true);
        _deposits();
        (PrivatePoolV2.TxArgs memory t, PrivatePoolV2.ExtData memory e) = _args("transfer");
        uint256 out0 = uint256(e.withdraw0) + (e.feeSlot == 0 ? e.fee : 0);
        uint256 out1 = uint256(e.withdraw1) + (e.feeSlot == 1 ? e.fee : 0);
        uint256[] memory pv = pool.publicValues(t, out0, out1, pool.extHash(e));

        // 2. the production verifier alone (an external call from the test: + call overhead)
        uint256 g = gasleft();
        verifier.verifyTransact(t.proof, pv);
        uint256 verifyGas = g - gasleft();
        console2.log("verifyTransact, external call from the test (gas)", verifyGas);

        // 3. instrumented copy
        PoolStarkVerifierProf prof = new PoolStarkVerifierProf();
        uint256[64] memory r = prof.profile(t.proof, pv);
        string[19] memory names = [
            "0 init: header transcript, generators",
            "1 commit phase: roots, alpha, zeta, OOD values canonical + transcript",
            "2 OOD selectors (Z_H, 2 inversions)",
            "3 _evalConstraints (generated program)",
            "4 quotient chunk recombination at zeta",
            "5 reducePrep (alpha powers, c1, c2)",
            "6 FRI challenges incl. 5 (betas, final, grinding, indices)",
            "7 queries: trace row dot product",
            "8 queries: trace leaf hash (row + salt)",
            "9 queries: trace Merkle path",
            "10 queries: quotient row dot product",
            "11 queries: quotient leaf hash",
            "12 queries: quotient Merkle path",
            "13 queries: x, DEEP quotient (2 ext inversions)",
            "14 FRI layer: sibling read, canonical, leaf hash",
            "15 FRI layer: Merkle path",
            "16 FRI layer: fold arithmetic",
            "17 (unused)",
            "18 queries total (7..16 + loop)"
        ];
        for (uint256 i = 0; i < 19; ++i) {
            console2.log(names[i]);
            console2.log("    gas, ticks", r[i], r[32 + i]);
        }
        console2.log("calibration: 1,000 empty ticks (gas)", r[30]);
        console2.log("profile() total (gas)", r[31]);

        // 4. the constraint program's variants (same openings and selectors stand-ins)
        PoolEvalVariants ev = new PoolEvalVariants();
        (uint256 acc0, uint256 e0) = ev.evalVariant(0, t.proof, pv);
        (uint256 acc1, uint256 e1) = ev.evalVariant(1, t.proof, pv);
        (, uint256 e2) = ev.evalVariant(2, t.proof, pv);
        assertEq(acc1, acc0, "16-byte slots compute the same fold");
        console2.log("eval v0 production (gas)", e0);
        console2.log("eval v1 16-byte slots (gas)", e1);
        console2.log("eval v2 dispatch only, no arithmetic (gas)", e2);

        (uint256 r0, uint256 d0) = ev.dotRowVariant(0, t.proof);
        (uint256 r1, uint256 d1) = ev.dotRowVariant(1, t.proof);
        assertEq(r1, r0, "packed powers compute the same row combination");
        console2.log("dotRow x21, production (gas)", d0);
        console2.log("dotRow x21, packed powers (gas)", d1);
        (uint256 c1a, uint256 c2a, uint256 awa, uint256 p0) = ev.reducePrepVariant(0, t.proof);
        (uint256 c1b, uint256 c2b, uint256 awb, uint256 p1) = ev.reducePrepVariant(1, t.proof);
        assertEq(c1b, c1a, "lazy c1");
        assertEq(c2b, c2a, "lazy c2");
        assertEq(awb, awa, "lazy alpha^W");
        console2.log("reducePrep isolated, production (gas)", p0);
        console2.log("reducePrep isolated, lazy + packed (gas)", p1);

        // 1. the pool's transact, as the relayer
        uint256 used = _transact(t, e);
        console2.log("transact, execution (in-test call)", used);
        bytes memory input = abi.encodeCall(PrivatePoolV2.transact, (t, e));
        (uint256 g164, uint256 nz) = _calldataGas(input);
        console2.log("input bytes, nonzero, calldata gas 16/4", input.length, nz, g164);
    }
}
