# SPDX-License-Identifier: MIT OR Apache-2.0
"""Gas per operation of the note-encryption end-to-end run (local testing), from forge's broadcast.

    python3 -I bench/notes_gas.py <run-latest.json> <out.json> [anvil version]

Each pool operation gets its receipt's gasUsed, its calldata size (bytes, zero bytes) and, for
deposits and transacts, the ciphertext lengths. Standard library only.
"""

import json
import sys
from pathlib import Path


def main():
    run = json.loads(Path(sys.argv[1]).read_text())
    out_path = Path(sys.argv[2])
    anvil = sys.argv[3] if len(sys.argv) > 3 else ""
    receipts = {r["transactionHash"]: r for r in run["receipts"]}
    ops, nd, nt = [], 0, 0
    for t in run["transactions"]:
        r = receipts[t["hash"]]
        data = t["transaction"].get("input") or t["transaction"].get("data") or "0x"
        b = bytes.fromhex(data[2:])
        fn = (t.get("function") or "").split("(")[0]
        args = t.get("arguments") or []
        cts = []
        if fn == "deposit":
            label = f"D{nd} deposit"
            nd += 1
            cts = [(len(args[3]) - 2) // 2]
        elif fn == "transact":
            label = f"T{nt} transact"
            nt += 1
            try:  # forge prints the ExtData tuple flat; its last two fields are the ciphertexts
                ext = args[1].strip("()").split(", ")
                cts = [(len(ext[-2]) - 2) // 2, (len(ext[-1]) - 2) // 2]
            except (IndexError, TypeError):
                cts = []
        elif fn == "foldRoot":
            label = "fold"
        elif t["transactionType"] == "CREATE":
            label = f"deploy {t.get('contractName')}"
        else:
            label = f"{t.get('contractName')}.{fn}"
        ops.append({"label": label, "gas": int(r["gasUsed"], 16), "calldata_bytes": len(b),
                    "calldata_zero_bytes": b.count(0), "ciphertext_bytes": cts,
                    "status": int(r["status"], 16)})
    assert all(o["status"] == 1 for o in ops), "a transaction reverted"
    out = {"format": "p00rtal-pool-notes-gas/1", "stage": "local testing", "chain_id": 31337,
           "anvil": anvil,
           "note": "receipt gasUsed (intrinsic + calldata + execution); INSECURE dev-setup verifier; a fresh "
                   "lazy-root pool (0-21 leaves); real note-encryption v2 ciphertexts (X25519 + ML-KEM-768)",
           "ops": ops}
    out_path.write_text(json.dumps(out, indent=1) + "\n")
    for o in ops:
        print(f"{o['label']:<32} {o['gas']:>9,} gas {o['calldata_bytes']:>6} B  ct {o['ciphertext_bytes']}")


if __name__ == "__main__":
    main()
