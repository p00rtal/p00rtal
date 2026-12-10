#!/usr/bin/env python3
"""Source scans of SPEC-contracts-v0.11 (S4 and §2.6). Standard library only; run with `python3 -I`.

    python3 -I scripts/check-switch-reads.py [--sigs] [contracts/src]

S4: no function that moves or returns existing funds reads the entry switch's `isOpen`. The scan
finds every function that reaches a `.isOpen(` call, directly or through internal calls in its
own file, and fails unless it is one of the entries below (each pauses by design: an open, a
reservation, a front, a mint claim, a mint, a pool deposit, or a hashlock lock or fill).
`pauseClock` (the deadline extension) is not a read of the switch's state for this rule: it only ever
lengthens a deadline.

§2.3.11: no file imports `SignatureChecker` or calls `isValidSignature` (EOA signatures only).
On by default since build step 5 removed v0.10's ERC-1271 fallback; `--sigs` is kept as a no-op.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "contracts" / "src"

# Entry points allowed to reach `isOpen`, per file. Internal helpers on the path are allowed
# implicitly when every external function that reaches them is listed here.
ENTRIES = {
    "BurnMint.sol": {"claimMint", "claimMints", "finalizeMint", "finalizeBatch"},
    "P00rtalEscrow.sol": {"reserve", "reserveFor"},
    "P00rtalEscrowExt.sol": {"open", "openWithPremium", "openWithSig", "reserveWithSig"},
    "P00rtalEscrowExt2.sol": {"front"},
    "P00rtalEscrowBase.sol": set(),
    "PrivatePool.sol": {"deposit"},
    "PrivatePoolLazyRoot.sol": set(),
    "P00rHashlock.sol": {"lock", "lockWithSig", "fill"},
}
SKIP = {"EntrySwitch.sol", "IEntrySwitch.sol"}

FN = re.compile(r"\b(function|modifier)\s+([A-Za-z_]\w*)\s*\(([^)]*)\)([^{;]*)\{")


def strip(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", lambda m: " " * len(m.group(0)), src, flags=re.S)
    src = re.sub(r"//[^\n]*", "", src)
    return re.sub(r'"(?:\\.|[^"\\])*"', '""', src)


def functions(src: str):
    """(name, visibility tail, body) for every function or modifier with a body."""
    out = []
    for m in FN.finditer(src):
        i, depth = m.end(), 1
        while depth and i < len(src):
            depth += {"{": 1, "}": -1}.get(src[i], 0)
            i += 1
        out.append((m.group(2), m.group(4), src[m.end():i - 1]))
    return out


def main(argv):
    args = list(argv)
    sigs = True
    if "--sigs" in args:
        args.remove("--sigs")
    root = Path(args[0]) if args else ROOT
    files = sorted(p for p in root.rglob("*.sol"))
    bad = []
    # One graph over the escrow's four files (the base's internals run in both halves), and one over
    # the two pool files (the lazy root overrides the base's deposit hook).
    groups = {}
    for p in files:
        if p.name in SKIP:
            continue
        src = strip(p.read_text())
        if sigs and ("SignatureChecker" in src or "isValidSignature" in src):
            bad.append(f"{p.name}: SignatureChecker / isValidSignature (v0.11 §2.3.11: EOA signatures only)")
        key = "escrow" if p.name.startswith("P00rtalEscrow") else "pool" if p.name.startswith("PrivatePool") else p.name
        groups.setdefault(key, []).append((p.name, functions(src)))
    for key, members in groups.items():
        fns = {}
        for fname, fs in members:
            for name, tail, body in fs:
                fns.setdefault(name, []).append((fname, tail, body))
        names = set(fns)
        reads = {n for n, defs in fns.items() if any(".isOpen(" in b for _, _, b in defs)}
        calls = {n: {c for _, _, b in defs for c in re.findall(r"\b([A-Za-z_]\w*)\s*\(", b) if c in names}
                 for n, defs in fns.items()}
        changed = True
        while changed:
            changed = False
            for n, cs in calls.items():
                if n not in reads and cs & reads:
                    reads.add(n)
                    changed = True
        for n in sorted(reads):
            for fname, tail, _ in fns[n]:
                if re.search(r"\b(external|public)\b", tail) and n not in ENTRIES.get(fname, set()):
                    bad.append(f"{fname}: {n} reaches isOpen but is not a listed entry (S4)")
    for b in bad:
        print("FAIL", b)
    if not bad:
        extra = "; no contract-signature checks" if sigs else ""
        print(f"ok: {len(files)} files; isOpen only on entries{extra}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
