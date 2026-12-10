#!/usr/bin/env python3
"""Tests for scripts/check-no-bn254.py. Stdlib only:  python3 -I scripts/test_check_no_bn254.py"""

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "check-no-bn254.py"
sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location("check_no_bn254", SCRIPT)
c = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(c)

Q = "0x" + c.BN254_Q
R = "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001"


def whats(src):
    return [w for _, w in c.findings(src)]


class Findings(unittest.TestCase):
    def test_pairing_call_in_yul(self):
        src = "contract V { function f() view { assembly { let ok := staticcall(gas(), 0x08, 0, 384, 0, 32) } } }"
        self.assertEqual(whats(src), ["calls a BN254 precompile (0x06/0x07/0x08)"])

    def test_ecadd_ecmul_short_literals(self):
        src = "assembly { ok := staticcall(gas(), 6, m, 0x80, m, 0x40)\n ok := call(sub(gas(), 2000), 0x7, 0, m, 0x60, m, 0x40) }"
        self.assertEqual(len(whats(src)), 2)

    def test_precompile_through_a_constant(self):
        src = "uint256 constant PAIRING = 0x08; function f() { assembly { ok := staticcall(gas(), PAIRING, 0, 1, 0, 1) } }"
        self.assertIn("calls a BN254 precompile (0x06/0x07/0x08)", whats(src))

    def test_precompile_through_address(self):
        self.assertTrue(whats("(bool ok, ) = address(0x08).staticcall(input);"))
        self.assertTrue(whats("(bool ok, ) = address(uint160(7)).staticcall(input);"))

    def test_base_field_prime_flagged_scalar_field_not(self):
        self.assertEqual(whats(f"uint256 constant Q = {Q};"), ["holds the BN254 base-field prime q"])
        self.assertEqual(whats(f"uint256 constant P = {R}; // Poseidon2 over the BN254 scalar field"), [])

    def test_verifier_names(self):
        self.assertEqual(whats('import {PoolTransactVerifier} from "./PoolTransactVerifier.sol";'),
                         ["names a BN254 verifier (PoolTransactVerifier)"])
        self.assertEqual(whats("ISP1Verifier v; SP1VerifierGroth16 g;"),
                         ["names a BN254 verifier (ISP1Verifier)", "names a BN254 verifier (SP1VerifierGroth16)"])

    def test_comments_and_strings_ignored(self):
        src = (
            "// staticcall(gas(), 0x08, 0, 0, 0, 0) PoolTransactVerifier\n"
            "/* LaneZVerifier " + Q + " */\n"
            'string constant S = "address(0x06) SP1VerifierPlonk";\n'
            "/// the SP1 wrapper (Groth16 over BN254) is a mainnet input\n"
        )
        self.assertEqual(whats(src), [])

    def test_other_calls_not_flagged(self):
        src = (
            "assembly { ok := staticcall(gas(), hs, m, 96, m, 32) ok := staticcall(gas(), 0x05, m, 1, m, 1)"
            " ok := staticcall(gas(), 0x02, m, 1, m, 32) ok := staticcall(gas(), 0x18, m, 1, m, 1) }"
            " uint256 constant SIX = 0x16;"
        )
        self.assertEqual(whats(src), [])

    def test_line_numbers(self):
        src = "contract A {\n/* two\nlines */\nfunction f() { assembly { pop(staticcall(gas(), 8, 0, 0, 0, 0)) } }\n}"
        self.assertEqual(c.findings(src)[0][0], 4)


def write(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)


CLEAN_POOL = 'import {H} from "../lib/H.sol";\ncontract Pool { }'
GROTH = "contract PoolTransactVerifier { function v() view { assembly { pop(staticcall(gas(), 0x08, 0, 0, 0, 0)) } } }"
BASETEST = "forge_run infra/PreBetaSetup.s.sol:PreBetaSetup -q\nforge_run script/Deploy.s.sol:Deploy\n"


class Repo(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        write(self.root, "contracts/src/lib/H.sol", "library H { }")
        write(self.root, "contracts/src/private/Pool.sol", CLEAN_POOL)
        write(self.root, "contracts/script/Deploy.s.sol", 'import {Pool} from "../src/private/Pool.sol";\n')
        # basetest.sh's snapshot: infra/evm-private/contracts/*.sol sit in contracts/infra/.
        write(self.root, "infra/evm-private/contracts/PreBetaSetup.s.sol",
              'import {A} from "../src/A.sol";\nimport {O} from "./Op.sol";\nimport {M} from "../test/mocks/M.sol";\n')
        write(self.root, "infra/evm-private/contracts/Op.sol", "contract O { }")
        write(self.root, "contracts/src/A.sol", "contract A { }")
        write(self.root, "contracts/test/mocks/M.sol", "contract M { }")
        write(self.root, "infra/evm-private/basetest.sh", BASETEST)
        self.roots = ("infra/evm-private/contracts/PreBetaSetup.s.sol", "contracts/script/Deploy.s.sol")

    def tearDown(self):
        self._tmp.cleanup()

    def run_(self, **kw):
        return c.run(self.root, roots=self.roots, **kw)

    def test_clean_closure_passes_and_follows_the_snapshot_layout(self):
        problems, _ = self.run_()
        self.assertEqual(problems, [])
        files, missing = c.closure(self.root, self.roots)
        self.assertEqual(missing, [])
        self.assertEqual(sorted(files), sorted([
            "contracts/script/Deploy.s.sol", "contracts/src/A.sol", "contracts/src/lib/H.sol",
            "contracts/src/private/Pool.sol", "contracts/test/mocks/M.sol",
            "infra/evm-private/contracts/Op.sol", "infra/evm-private/contracts/PreBetaSetup.s.sol"]))

    def test_a_bn254_verifier_reached_from_a_deploy_script_fails(self):
        write(self.root, "contracts/src/private/PoolTransactVerifier.sol", GROTH)
        write(self.root, "contracts/src/private/Pool.sol",
              CLEAN_POOL + '\nimport {PoolTransactVerifier} from "./PoolTransactVerifier.sol";')
        problems, _ = self.run_()
        self.assertTrue(any("PoolTransactVerifier.sol:1: calls a BN254 precompile" in p
                            and "contracts/src/private/Pool.sol <- contracts/script/Deploy.s.sol" in p for p in problems), problems)
        self.assertTrue(any("Pool.sol" in p and "names a BN254 verifier" in p for p in problems))

    def test_allowlist_does_not_apply_in_the_closure(self):
        write(self.root, "contracts/src/private/PoolTransactVerifier.sol", GROTH)
        write(self.root, "contracts/script/Deploy.s.sol", 'import {V} from "../src/private/PoolTransactVerifier.sol";\n')
        self.assertIn("contracts/src/private/PoolTransactVerifier.sol", c.ALLOW)
        problems, _ = self.run_()
        self.assertTrue(problems)

    def test_all_mode_allows_listed_dev_files_and_refuses_new_ones(self):
        write(self.root, "contracts/src/private/PoolTransactVerifier.sol", GROTH)  # in ALLOW, not reached
        write(self.root, "contracts/test/G.t.sol", GROTH)  # test tree
        problems, notes = self.run_(scan_all=True)
        self.assertEqual(problems, [])
        self.assertTrue(any(n.startswith("allowed: contracts/src/private/PoolTransactVerifier.sol") for n in notes))
        write(self.root, "contracts/src/NewVerifier.sol", GROTH.replace("PoolTransactVerifier", "NewV"))
        problems, _ = self.run_(scan_all=True)
        self.assertEqual(problems, ["contracts/src/NewVerifier.sol:1: calls a BN254 precompile (0x06/0x07/0x08) (not in ALLOW)"])
        problems, _ = self.run_()  # not reached: the closure alone still passes
        self.assertEqual(problems, [])

    def test_an_artifact_deployed_by_name_is_followed(self):
        write(self.root, "contracts/src/private/v2/Hasher.sol", GROTH.replace("PoolTransactVerifier", "Hasher"))
        write(self.root, "contracts/script/Deploy.s.sol", 'bytes memory b = vm.getCode("Hasher.sol:Hasher");\n')
        problems, _ = self.run_()
        self.assertTrue(any(p.startswith("contracts/src/private/v2/Hasher.sol:1: calls") for p in problems), problems)

    def test_a_missing_import_is_a_problem(self):
        write(self.root, "contracts/script/Deploy.s.sol", 'import {X} from "../src/Gone.sol";\n')
        problems, _ = self.run_()
        self.assertTrue(any("contracts/src/Gone.sol: imported by contracts/script/Deploy.s.sol" in p for p in problems))

    def test_remapped_libraries_are_not_followed(self):
        write(self.root, "contracts/script/Deploy.s.sol", 'import {Script} from "forge-std/Script.sol";\n')
        self.assertEqual(self.run_()[0], [])

    def test_basetest_running_a_script_outside_roots_fails(self):
        write(self.root, "infra/evm-private/basetest.sh",
              BASETEST + "forge_run script/private/DeployDemoPool.s.sol:DeployDemoPool\n")
        problems, _ = self.run_()
        self.assertEqual(problems, ["infra/evm-private/basetest.sh runs contracts/script/private/DeployDemoPool.s.sol, "
                                    "which is not in ROOTS: add it (and review its closure)"])


class ThisRepo(unittest.TestCase):
    def test_roots_match_basetest(self):
        self.assertEqual(sorted(c.basetest_scripts(c.REPO)), sorted(c.ROOTS))

    def test_the_repo_passes_with_all(self):
        problems, notes = c.run(c.REPO, scan_all=True)
        self.assertEqual(problems, [])
        files, _ = c.closure(c.REPO, c.ROOTS)
        for f in ("contracts/src/private/v2/PrivatePoolV2.sol", "contracts/src/stark/PoolStarkVerifier.sol",
                  "contracts/src/private/v2/Poseidon2BB24Hasher.sol", "contracts/src/PreBetaAttestedVerifier.sol",
                  "contracts/src/ZcashLightClient.sol"):
            self.assertIn(f, files)
        for f in ("contracts/src/private/PoolTransactVerifier.sol", "contracts/src/LaneZVerifier.sol"):
            self.assertNotIn(f, files)

    def test_allowlist_entries_exist(self):
        for f in c.ALLOW:
            self.assertTrue((c.REPO / f).is_file(), f)


if __name__ == "__main__":
    unittest.main()
