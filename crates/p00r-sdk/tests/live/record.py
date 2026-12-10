#!/usr/bin/env python3
"""Writes tests/vectors/live-escrow-v1.json from a gate report and the forge artifacts.

    python3 -I record.py REPORT.json CONTRACTS_OUT_DIR OUT.json

Keeps the deployed contracts' own answers (domain separators, the order id, the front and register
digests, and the signed envelopes and signatures they accepted, with their transaction hashes) and
the function selectors of the compiled contracts (forge `methodIdentifiers`), so `cargo test` pins
the crate to them without a chain. Drops the run's gas list and check rows' free text: the
vectors keep inputs and answers only. Standard library only.
"""

import json
import os
import sys


def main():
    report, out_dir, dest = sys.argv[1:4]
    r = json.load(open(report))
    failed = [row for row in r["rows"] if not row["ok"]]
    if failed:
        raise SystemExit(f"the gate failed {len(failed)} checks: not recording")
    selectors = {}
    for art in ("P00rtalEscrow.sol/P00rtalEscrow.json", "P00rtalEscrowExt.sol/P00rtalEscrowExt.json",
                "P00rtalEscrowExt2.sol/P00rtalEscrowExt2.json", "TestZZEC.sol/TestZZECClosed.json",
                "TesterRegistry.sol/TesterRegistry.json", "ZcashLightClient.sol/ZcashLightClient.json"):
        ids = json.load(open(os.path.join(out_dir, art)))["methodIdentifiers"]
        for sig, sel in ids.items():
            selectors[sig] = "0x" + sel
    keep = ("chainId", "escrow", "token", "visitor", "domainSeparator", "tokenDomainSeparator", "open", "permit",
            "reserve", "front", "releaseUnserved", "claim", "withdraw", "register")
    v = {k: r[k] for k in keep}
    v["about"] = ("Answers of contracts deployed on a local anvil by crates/p00r-sdk/tests/live/gate.sh --record "
                  "(Deploy.s.sol, local-fast windows, the demo's profile). Each envelope and signature here was "
                  "accepted on chain by the transaction named. Local testing.")
    v["checks"] = len(r["rows"])
    v["selectors"] = dict(sorted(selectors.items()))
    with open(dest, "w", encoding="utf-8") as f:
        f.write(json.dumps(v, indent=1, sort_keys=True) + "\n")
    print(f"wrote {dest}: {len(r['rows'])} checks passed, {len(selectors)} selectors")


if __name__ == "__main__":
    main()
