#!/usr/bin/env python3
"""web/app/qr.js against two independent tools (roadmap X2: the viewing key's QR, drawn in the tab).

    python3 -I web/app/test_qr.py

1. Module for module: for texts that need each version 1..15, and each of the eight masks, the
   symbol qr.js draws equals the one python3-qrcode draws (byte mode, level M, same mask).
2. Decoded: the symbol qr.js picks by itself (its version and lowest-penalty mask), drawn to a
   PNG, is read back by zbarimg to the same text, for keys the size of our viewing keys.

Needs node, python3-qrcode, Pillow and zbarimg; a missing one skips its part (and says so).
"""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True

# bech32 characters, as in a unified key; lengths reach each version's edge at level M.
ALPHA = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
LENGTHS = [1, 14, 15, 26, 42, 62, 84, 106, 122, 152, 180, 213, 251, 287, 331, 362, 412]
UFVK_LIKE = "uviewtest1" + "".join(ALPHA[(i * 7 + 3) % 32] for i in range(189))
UIVK_LIKE = "uivktest1" + "".join(ALPHA[(i * 5 + 1) % 32] for i in range(138))


def text(n, salt=0):
    return "".join(ALPHA[(i * 13 + salt) % 32] for i in range(n))


def js_matrices(cases):
    """[(text, mask or None)] -> [{version, mask, rows}] from qr.js, run by node."""
    src = (
        f"import {{ qrMatrix }} from {json.dumps((HERE / 'qr.js').as_uri())};\n"
        "const cases = JSON.parse(process.argv[1]);\n"
        "const out = cases.map(([t, m]) => { const q = qrMatrix(t, m === null ? undefined : m);\n"
        "  const rows = []; for (let y = 0; y < q.size; y++) { let r = ''; for (let x = 0; x < q.size; x++) r += q.dark(x, y) ? '1' : '0'; rows.push(r); }\n"
        "  return { version: q.version, mask: q.mask, rows }; });\n"
        "process.stdout.write(JSON.stringify(out));\n"
    )
    r = subprocess.run(["node", "--input-type=module", "-e", src, json.dumps(cases)], capture_output=True, text=True, check=True)
    return json.loads(r.stdout)


def py_rows(t, version, mask):
    import qrcode
    from qrcode.util import MODE_8BIT_BYTE, QRData

    q = qrcode.QRCode(version=version, error_correction=qrcode.constants.ERROR_CORRECT_M, mask_pattern=mask, border=0)
    q.add_data(QRData(t.encode(), mode=MODE_8BIT_BYTE))
    q.make(fit=False)
    return ["".join("1" if d else "0" for d in row) for row in q.get_matrix()]


def have_py_qrcode():
    try:
        import qrcode  # noqa: F401
        return True
    except ImportError:
        return False


@unittest.skipUnless(shutil.which("node"), "node not found")
class Qr(unittest.TestCase):
    @unittest.skipUnless(have_py_qrcode(), "python3-qrcode not installed")
    def test_module_for_module_against_python_qrcode(self):
        cases = [(text(n, n), m) for n in LENGTHS for m in range(8)]
        got = js_matrices(cases)
        versions = set()
        for (t, m), g in zip(cases, got):
            self.assertEqual(g["mask"], m)
            versions.add(g["version"])
            self.assertEqual(g["rows"], py_rows(t, g["version"], m), f"{len(t)} bytes, version {g['version']}, mask {m}")
        self.assertEqual(versions, set(range(1, 16)), "every version 1..15 checked")

    def test_the_smallest_version_is_chosen(self):
        # Byte capacity at level M: v1 14, v9 180, v10 213, v15 412 (ISO/IEC 18004 table 7).
        got = js_matrices([(text(14), None), (text(15), None), (text(180), None), (text(181), None), (text(213), None), (text(412), None)])
        self.assertEqual([g["version"] for g in got], [1, 2, 9, 10, 10, 15])
        src = f"import {{ qrMatrix }} from {json.dumps((HERE / 'qr.js').as_uri())}; try {{ qrMatrix('x'.repeat(413)); }} catch (e) {{ process.stdout.write('refused'); }}"
        self.assertEqual(subprocess.run(["node", "--input-type=module", "-e", src], capture_output=True, text=True).stdout, "refused")

    @unittest.skipUnless(shutil.which("zbarimg"), "zbarimg not found")
    def test_a_decoder_reads_it_back(self):
        from PIL import Image

        texts = [UFVK_LIKE, UIVK_LIKE, text(42), text(300, 5)]
        got = js_matrices([(t, None) for t in texts])
        self.assertEqual(got[0]["version"], 10, "a UFVK-sized key fits version 10")
        with tempfile.TemporaryDirectory() as d:
            for t, g in zip(texts, got):
                n = len(g["rows"])
                scale, quiet = 6, 4
                img = Image.new("L", ((n + 2 * quiet) * scale,) * 2, 255)
                px = img.load()
                for y, row in enumerate(g["rows"]):
                    for x, c in enumerate(row):
                        if c == "1":
                            for dy in range(scale):
                                for dx in range(scale):
                                    px[(x + quiet) * scale + dx, (y + quiet) * scale + dy] = 0
                p = Path(d) / "q.png"
                img.save(p)
                r = subprocess.run(["zbarimg", "--raw", "-q", "-Sdisable", "-Sqrcode.enable", str(p)], capture_output=True, text=True)
                self.assertEqual(r.stdout.rstrip("\n"), t, f"version {g['version']}, mask {g['mask']}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
