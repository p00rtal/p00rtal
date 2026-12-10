#!/usr/bin/env python3
"""Tests for scripts/check-switch-reads.py (S4). Stdlib only:  python3 -I scripts/test_check_switch_reads.py"""

import importlib.util
import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "check-switch-reads.py"
sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location("check_switch_reads", SCRIPT)
g = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(g)

MINT = """
contract BurnMint {
    function _entryGate() internal view {
        if (!entrySwitch.isOpen(6)) revert EntriesPaused(); // a comment with isOpen( in it
    }
    function claimMint(uint256 a) external payable { _entryGate(); }
    function withdrawEth(address to) external { %s }
    function respondMint(uint256 id) external { string memory s = "x.isOpen(1)"; }
}
"""


def run(files, *flags):
    with tempfile.TemporaryDirectory() as d:
        for name, text in files.items():
            Path(d, name).write_text(text)
        out = io.StringIO()
        with redirect_stdout(out):
            code = g.main([*flags, d])
        return code, out.getvalue()


class S4(unittest.TestCase):
    def test_entries_may_read_the_switch(self):
        code, out = run({"BurnMint.sol": MINT % ""})
        self.assertEqual(code, 0, out)

    def test_an_exit_reaching_isopen_through_a_helper_fails(self):
        code, out = run({"BurnMint.sol": MINT % "_entryGate();"})
        self.assertEqual(code, 1)
        self.assertIn("withdrawEth reaches isOpen", out)

    def test_an_exit_reading_isopen_directly_fails(self):
        code, out = run({"BurnMint.sol": MINT % "require(entrySwitch.isOpen(2));"})
        self.assertEqual(code, 1)
        self.assertIn("withdrawEth", out)

    def test_an_unlisted_contract_may_not_read_it(self):
        src = "contract Pool { function pay() external { if (sw.isOpen(1)) {} } }"
        code, out = run({"Pool.sol": src})
        self.assertEqual(code, 1)
        self.assertIn("Pool.sol: pay", out)

    def test_comments_and_strings_do_not_count(self):
        src = 'contract Pool { function pay() external { /* sw.isOpen(1) */ emit E("isOpen("); } }'
        code, out = run({"Pool.sol": src})
        self.assertEqual(code, 0, out)

    def test_the_pool_files_are_one_graph(self):
        base = ("contract PrivatePool { function _beforeDeposit() internal virtual {}\n"
                "  function deposit(uint32 a) external { _beforeDeposit(); }\n"
                "  function transact(uint256 t) external payable { %s } }")
        lazy = ("contract PrivatePoolLazyRoot is PrivatePool {\n"
                "  function _beforeDeposit() internal view override { if (!sw.isOpen(1)) revert P(); } }")
        code, out = run({"PrivatePool.sol": base % "", "PrivatePoolLazyRoot.sol": lazy})
        self.assertEqual(code, 0, out)
        code, out = run({"PrivatePool.sol": base % "_beforeDeposit();", "PrivatePoolLazyRoot.sol": lazy})
        self.assertEqual(code, 1)
        self.assertIn("PrivatePool.sol: transact reaches isOpen", out)

    def test_signature_scan_is_on(self):
        src = 'import {SignatureChecker} from "x";\ncontract Q { function f() external {} }'
        code, out = run({"Q.sol": src})
        self.assertEqual(code, 1)
        self.assertIn("SignatureChecker", out)
        code, out = run({"Q.sol": 'contract Q { function f() external { x.isValidSignature(); } }'})
        self.assertEqual(code, 1)
        code, out = run({"Q.sol": src}, "--sigs")
        self.assertEqual(code, 1)
        self.assertIn("SignatureChecker", out)

    def test_the_tree_passes(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(g.main([]), 0, out.getvalue())


if __name__ == "__main__":
    unittest.main()
