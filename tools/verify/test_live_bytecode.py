#!/usr/bin/env python3
"""Unit tests of the private check's comparison logic, on synthetic bytecode (no build, no network).

  python3 -I tools/verify/test_live_bytecode.py
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import live_bytecode as lb  # noqa: E402

# A solc-shaped CBOR tail: {"ipfs": <34 bytes>, "solc": <3 bytes>} and its 2-byte length (0x0033 = 51).
def cbor_tail(ipfs_byte: int, solc=(0, 8, 33)) -> bytes:
    body = (bytes([0xA2, 0x64]) + b"ipfs" + bytes([0x58, 0x22]) + bytes([0x12, 0x20]) + bytes([ipfs_byte]) * 32
            + bytes([0x64]) + b"solc" + bytes([0x43]) + bytes(solc))
    return body + len(body).to_bytes(2, "big")


CODE = bytes.fromhex("6080604052348015600e575f5ffd5b50") + bytes(range(40))
IMM = [(4, 32), (50, 20)]  # an immutable word and an address-sized immutable


def with_immutables(code: bytes, fill: int) -> bytes:
    out = bytearray(code)
    for s, n in IMM:
        out[s:s + n] = bytes([fill]) * n
    return bytes(out)


class Keccak(unittest.TestCase):
    def test_vectors(self):
        self.assertEqual(lb.keccak256(b"").hex(),
                         "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        self.assertEqual(lb.keccak256(b"abc").hex(),
                         "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")
        # one full rate block (136 bytes) and one more: the padding goes in a block of its own
        self.assertEqual(lb.keccak256(b"\x00" * 136), lb.keccak256(bytes(136)))
        self.assertNotEqual(lb.keccak256(b"\x00" * 136), lb.keccak256(b"\x00" * 135))
        # transfer(address,uint256)'s selector
        self.assertEqual(lb.keccak256(b"transfer(address,uint256)")[:4].hex(), "a9059cbb")


class Metadata(unittest.TestCase):
    def test_length(self):
        t = cbor_tail(0xAA)
        self.assertEqual(lb.metadata_length(CODE + t), len(t))
        self.assertEqual(len(t), 53)

    def test_no_tail(self):
        self.assertEqual(lb.metadata_length(b"\x60\x80\x60\x40\x00\x05"), 0)  # length points at a non-map byte
        self.assertEqual(lb.metadata_length(b"\x00\xff"), 0)  # longer than the code
        self.assertEqual(lb.metadata_length(b""), 0)


class Compare(unittest.TestCase):
    def setUp(self):
        self.local = with_immutables(CODE, 0) + cbor_tail(0xAA)

    def test_exact_with_other_immutable_values(self):
        onchain = with_immutables(CODE, 0x7F) + cbor_tail(0xAA)
        self.assertNotEqual(self.local, onchain)
        self.assertEqual(lb.compare_code(self.local, IMM, onchain)["result"], lb.EXACT)

    def test_metadata_only(self):
        onchain = with_immutables(CODE, 0x7F) + cbor_tail(0xBB)
        r = lb.compare_code(self.local, IMM, onchain)
        self.assertEqual(r["result"], lb.NO_META)

    def test_metadata_of_another_length(self):
        # a tail without the solc entry (shorter): still the same code before it
        short = bytes([0xA1, 0x64]) + b"ipfs" + bytes([0x58, 0x22, 0x12, 0x20]) + b"\xcc" * 32
        onchain = with_immutables(CODE, 1) + short + len(short).to_bytes(2, "big")
        self.assertEqual(lb.metadata_length(onchain), len(short) + 2)
        self.assertEqual(lb.compare_code(self.local, IMM, onchain)["result"], lb.NO_META)

    def test_code_change_offset(self):
        changed = bytearray(with_immutables(CODE, 0x7F))
        changed[40] ^= 0xFF  # outside both immutable ranges
        r = lb.compare_code(self.local, IMM, bytes(changed) + cbor_tail(0xAA))
        self.assertEqual(r["result"], lb.MISMATCH)
        self.assertEqual(r["offset"], 40)

    def test_change_inside_an_immutable_is_masked(self):
        changed = bytearray(with_immutables(CODE, 0x7F))
        changed[10] ^= 0xFF  # inside (4, 32)
        self.assertEqual(lb.compare_code(self.local, IMM, bytes(changed) + cbor_tail(0xAA))["result"], lb.EXACT)

    def test_no_immutables_declared_means_they_count(self):
        onchain = with_immutables(CODE, 0x7F) + cbor_tail(0xAA)
        r = lb.compare_code(self.local, [], onchain)
        self.assertEqual(r["result"], lb.MISMATCH)
        self.assertEqual(r["offset"], 4)

    def test_truncated(self):
        r = lb.compare_code(self.local, IMM, self.local[:30])
        self.assertEqual(r["result"], lb.MISMATCH)
        self.assertEqual(r["offset"], 30)

    def test_extra_bytes(self):
        r = lb.compare_code(self.local, IMM, self.local + b"\x00")
        self.assertEqual(r["result"], lb.MISMATCH)

    def test_no_code(self):
        self.assertEqual(lb.compare_code(self.local, IMM, b"")["result"], lb.NO_CODE)

    def test_no_metadata_on_one_side(self):
        onchain = with_immutables(CODE, 0x7F)  # code with the tail cut off
        self.assertEqual(lb.compare_code(self.local, IMM, onchain)["result"], lb.MISMATCH)

    def test_immutable_values(self):
        onchain = with_immutables(CODE, 0x7F) + cbor_tail(0xAA)
        refs = {"12": [{"start": 4, "length": 32}], "7": [{"start": 50, "length": 20}]}
        v = lb.immutable_values(onchain, refs)
        self.assertEqual(list(v), ["7", "12"])
        self.assertEqual(v["7"], "0x" + "7f" * 20)


class Artifacts(unittest.TestCase):
    def artifact(self, code: bytes, refs: dict, links=None) -> dict:
        return {
            "deployedBytecode": {"object": "0x" + code.hex(), "immutableReferences": refs,
                                 "linkReferences": links or {}},
            "metadata": {"compiler": {"version": "0.8.33+commit.test"},
                         "settings": {"optimizer": {"enabled": True, "runs": 200}, "viaIR": True,
                                      "evmVersion": "cancun", "metadata": {"bytecodeHash": "ipfs"},
                                      "compilationTarget": {"src/X.sol": "X"}}},
        }

    def test_entry_and_hash_compare(self):
        local = with_immutables(CODE, 0) + cbor_tail(0xAA)
        refs = {"3": [{"start": 4, "length": 32}], "9": [{"start": 50, "length": 20}]}
        e = lb.runtime_entry(self.artifact(local, refs), "u", {"commit": "c" * 40, "profile": "default"},
                             "src/X.sol", "X")
        self.assertEqual(e["immutables"], [[4, 32], [50, 20]])
        self.assertIsNone(e["keccakRuntime"])
        self.assertEqual(e["metadataBytes"], 53)
        self.assertEqual(lb.compare_hashes(e, with_immutables(CODE, 9) + cbor_tail(0xAA))["result"], lb.EXACT)
        self.assertEqual(lb.compare_hashes(e, with_immutables(CODE, 9) + cbor_tail(0xBB))["result"], lb.NO_META)
        bad = bytearray(with_immutables(CODE, 9) + cbor_tail(0xAA))
        bad[0] = 0
        r = lb.compare_hashes(e, bytes(bad))
        self.assertEqual(r["result"], lb.MISMATCH)
        self.assertIsNone(r["offset"])
        self.assertEqual(lb.compare_hashes(e, b"")["result"], lb.NO_CODE)

    def test_no_immutables_gives_the_code_hash(self):
        local = CODE + cbor_tail(0xAA)
        e = lb.runtime_entry(self.artifact(local, {}), "u", {"commit": "c" * 40, "profile": "default"},
                             "src/X.sol", "X")
        self.assertEqual(e["keccakRuntime"], "0x" + lb.keccak256(local).hex())
        self.assertEqual(e["keccakRuntime"], e["keccakMasked"])

    def test_library_placeholder_masked(self):
        hexcode = CODE[:10].hex() + "73" + "__$" + "ab" * 17 + "$__" + CODE[10:].hex()
        art = self.artifact(b"", {})
        art["deployedBytecode"]["object"] = "0x" + hexcode
        art["deployedBytecode"]["linkReferences"] = {"src/L.sol": {"L": [{"start": 11, "length": 20}]}}
        e = lb.runtime_entry(art, "u", {"commit": "c" * 40, "profile": "default"}, "src/X.sol", "X")
        self.assertEqual(e["linkReferences"], [[11, 20]])
        linked = CODE[:10] + b"\x73" + bytes([0x55]) * 20 + CODE[10:]
        self.assertEqual(lb.compare_hashes(e, linked)["result"], lb.EXACT)

    def test_find_artifact_by_compilation_target(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            for src in ("src/X.sol", "script/X.sol"):
                p = out / src.replace("/", "_") / "X.json"
                p.parent.mkdir(parents=True)
                a = self.artifact(CODE, {})
                a["metadata"]["settings"]["compilationTarget"] = {src: "X"}
                p.write_text(json.dumps(a))
            found = lb.find_artifact(out, "script/X.sol", "X")
            self.assertIn("script_X.sol", str(found))


class Recorded(unittest.TestCase):
    def test_codehash_from_record_blocks(self):
        md = ("# r\n```json\n" + json.dumps({"chainId": 84532, "codehash": {"0xAbC": "0xDEAD"}}) + "\n```\n"
              "```json\n" + json.dumps({"chainId": 421614, "codehash": {"0xabc": "0xbeef"}}) + "\n```\n")
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "r.md"
            p.write_text(md)
            got = lb.recorded_codehashes(p)
        self.assertEqual(got, {(84532, "0xabc"): "0xdead", (421614, "0xabc"): "0xbeef"})

    def test_codehash_nested_state(self):
        state = {"chainId": 84532, "core": {"codehash": {"0x1": "0xAA"}}, "keyreg": {"codehash": {"0x2": "0xbb"}}}
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.json"
            p.write_text(json.dumps(state))
            got = lb.recorded_codehashes(p)
        self.assertEqual(got, {(84532, "0x1"): "0xaa", (84532, "0x2"): "0xbb"})


class Manifest(unittest.TestCase):
    def test_manifest_is_complete(self):
        man = lb.load_manifest()
        seen = set()
        for c in man["contracts"]:
            self.assertIn(c["unit"], man["units"])
            self.assertRegex(c["address"], r"^0x[0-9a-fA-F]{40}$")
            self.assertTrue(c["from"])
            key = (c["chain"], c["address"].lower())
            self.assertNotIn(key, seen)
            seen.add(key)
            if c["contract"] in lb.VERIFIERS:
                self.assertTrue(c.get("deferred"), c["contract"] + " must stay deferred")
        for u in man["units"].values():
            self.assertRegex(u["commit"], r"^[0-9a-f]{40}$")

    def test_hashes_hold_no_onchain_data(self):
        if not lb.HASHES.is_file():
            self.skipTest("local-hashes.json not built yet")
        data = json.loads(lb.HASHES.read_text())
        for e in data["contracts"].values():
            self.assertNotIn("immutableValues", e)
            self.assertNotIn("address", e)
            self.assertNotIn(e["contract"], lb.VERIFIERS)


if __name__ == "__main__":
    unittest.main()
