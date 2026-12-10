#!/usr/bin/env python3
"""Gas per private-pool operation from an anvil broadcast (local testing), and $ per chain.

    python3 -I gas_report.py <run-latest.json> <out.json> [anvil version]   # writes the measured JSON
    python3 -I gas_report.py --table <gas-anvil.json>                      # $ tables vs the design

Dollar figures use the same formulas and inputs as tools/econ/privatefi.py (imported read-only):
prices-2026-11-23.json (ZEC, ETH, L1 gas levels, Base and Arbitrum L1 data fees by byte). The
design's estimates are privatefi.actions("g16"). Standard library only.
"""

import contextlib
import importlib.util
import io
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
WARM = 300


def load_privatefi():
    spec = importlib.util.spec_from_file_location("p00r_privatefi_ro", ROOT / "tools/econ/privatefi.py")
    mod = importlib.util.module_from_spec(spec)
    saved = sys.argv
    sys.argv = [saved[0]]
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            spec.loader.exec_module(mod)
    finally:
        sys.argv = saved
    return mod


def measure(run_json, out_json, anvil):
    run = json.loads(Path(run_json).read_text())
    receipts = {r["transactionHash"]: r for r in run["receipts"]}
    ops = []
    dep = 0
    tx = 0
    labels = ["T1 transfer (named relayer, zZEC fee)", "T2 withdraw-with-gas (open relayer)",
              "T3 two-asset transfer (second-asset fee)", "T4 withdraw (no fee, self-submitted)"]
    for t in run["transactions"]:
        r = receipts[t["hash"]]
        data = t["transaction"].get("input") or t["transaction"].get("data") or "0x"
        b = bytes.fromhex(data[2:])
        fn = t.get("function") or ""
        name = t.get("contractName") or ""
        if t["transactionType"] == "CREATE":
            label = f"deploy {name}"
        elif fn.startswith("deposit("):
            label = f"deposit warm-up {dep}" if dep < WARM else f"D{dep - WARM + 1} deposit"
            dep += 1
        elif fn.startswith("transact("):
            label = labels[tx]
            tx += 1
        elif fn.startswith("foldRoot("):  # the lazy-root pool (BENCH-private-pool-v0.2): a keeper's fold
            prev = ops[-1]["label"] if ops else ""
            label = f"fold warm-up {dep}" if dep <= WARM else f"fold after {prev.split(' (')[0]}"
        else:
            label = f"{name}.{fn.split('(')[0]}"
        ops.append({"label": label, "gas": int(r["gasUsed"], 16), "calldata_bytes": len(b),
                    "calldata_zero_bytes": b.count(0), "status": int(r["status"], 16)})
    assert all(o["status"] == 1 for o in ops), "a transaction reverted"
    warm = [o["gas"] for o in ops if o["label"].startswith("deposit warm-up")]
    out = {"format": "p00rtal-pool-gas/1", "stage": "local testing", "chain_id": 31337, "anvil": anvil,
           "note": "receipt gasUsed (intrinsic + calldata + execution); INSECURE dev-setup verifier; tree "
                   f"size {WARM}-{WARM + 3 + 8} leaves during the scenario",
           "warmup_deposit_gas": {"first": warm[0], "last": warm[-1], "min": min(warm), "max": max(warm),
                                  "p50": sorted(warm)[len(warm) // 2]},
           "ops": [o for o in ops if not o["label"].startswith(("deposit warm-up", "fold warm-up"))]}
    Path(out_json).write_text(json.dumps(out, indent=1) + "\n")
    for o in out["ops"]:
        print(f"{o['label']:<45} {o['gas']:>9,} gas  {o['calldata_bytes']:>5} B")


def table(gas_json):
    pfi = load_privatefi()
    g = json.loads(Path(gas_json).read_text())
    by = {o["label"]: o for o in g["ops"]}
    design = pfi.actions("g16")
    dk = {k.split(" (")[0]: v for k, v in design.items()}
    rows = [
        ("deposit", "D1 deposit", "deposit"),
        ("transfer (relayed, fee)", "T1 transfer (named relayer, zZEC fee)", "transfer"),
        ("withdraw-with-gas (relayed)", "T2 withdraw-with-gas (open relayer)", "withdraw"),
        ("two-asset transfer, second-asset fee", "T3 two-asset transfer (second-asset fee)", "transfer"),
        ("withdraw (no fee)", "T4 withdraw (no fee, self-submitted)", "withdraw"),
    ]
    print("| Operation | Measured gas | Bytes | Design gas | Δ | L1 @1.188 | Base | Arbitrum | L1 @4.65 | Design L1 / Base / Arb |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---|")
    for name, label, dname in rows:
        o = by[label]
        dg, db, _ = dk[dname]
        if dname == "withdraw" and "gas" in name:
            dg += pfi.CALL_VALUE + pfi.NEW_ACCOUNT  # the design's withdraw-with-gas: +34k
        m = [pfi.tx_usd(c, o["gas"], o["calldata_bytes"]) for c in ("l1", "base", "arb")]
        busy = pfi.tx_usd("l1", o["gas"], o["calldata_bytes"], pfi.L1_GW["busy"])
        d = [pfi.tx_usd(c, dg, db) for c in ("l1", "base", "arb")]
        print(f"| {name} | {o['gas']:,} | {o['calldata_bytes']:,} | {dg:,} | {(o['gas'] - dg) / dg:+.0%} | "
              f"{pfi.usd(m[0])} | {pfi.usd(m[1])} | {pfi.usd(m[2])} | {pfi.usd(busy)} | "
              f"{pfi.usd(d[0])} / {pfi.usd(d[1])} / {pfi.usd(d[2])} |")
    print()
    print("Relayer fee needed (gas x 1.2, privatefi.relay_fee without the batch-insertion share, which v0.1 does not have):")
    for name, label, _ in rows[1:]:
        o = by[label]
        f = [pfi.tx_usd(c, o["gas"], o["calldata_bytes"]) * (1 + pfi.MARGIN) for c in ("l1", "base", "arb")]
        print(f"  {name}: L1 {pfi.usd(f[0])}, Base {pfi.usd(f[1])}, Arbitrum {pfi.usd(f[2])}")


if __name__ == "__main__":
    if sys.argv[1] == "--table":
        table(sys.argv[2])
    else:
        measure(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else "")
