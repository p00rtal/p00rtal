#!/usr/bin/env python3
"""No BN254 in what the 84532 and mainnet deploys build (an internal record §3).
Standard library only; run with `python3 -I`.

    python3 -I scripts/check-no-bn254.py          # the deploy scripts' import closure
    python3 -I scripts/check-no-bn254.py --all    # also every .sol under contracts/{src,script,test}
                                                  # and infra/evm-private/contracts

Roots are the deploy scripts `infra/evm-private/basetest.sh` runs (core, stark-verifier, pool-v2);
`Deploy.s.sol` is also the mainnet script. The check follows every relative `import` from them, the
way `basetest.sh`'s snapshot lays them out (`infra/evm-private/contracts/*.sol` sit in `infra/`
beside `src/`), and fails if a file it reaches:

- calls the BN254 precompiles 0x06 (ecAdd), 0x07 (ecMul) or 0x08 (ecPairing), by literal or by a
  constant set to 6, 7 or 8, in Yul or through `address(...)`;
- holds the BN254 base-field prime q (only curve-point arithmetic needs it; the scalar field r is a
  hash field and is not flagged);
- names a BN254 verifier: `PoolTransactVerifier`, `LaneZVerifier`, `ISP1Verifier`, `SP1Verifier*`,
  `Groth16Verifier`, `PlonkVerifier`.

Comments and string literals are ignored. In the closure the allowlist does not apply: a
development-only file reached from a deploy script is itself the failure. `--all` also scans the
whole tree and fails on any finding in a file outside ALLOW, so a new BN254 file needs a reviewed
entry. It also fails if `basetest.sh` runs a deploy script that is not in ROOTS.

Not covered: contracts a deploy takes by address (VERIFIER, POOL_VERIFIER); their code hashes
are pinned by the deploy, not read here. Libraries under remapped paths (forge-std,
OpenZeppelin) are not followed.
"""

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

# Real path -> where basetest.sh's snapshot puts it (imports resolve from there).
ROOTS = (
    "infra/evm-private/contracts/PreBetaSetup.s.sol",
    "contracts/script/DeployWorkRoot.s.sol",
    "contracts/script/Deploy.s.sol",
    "contracts/script/DeployTestAssets.s.sol",
    "contracts/script/DeployStarkVerifier.s.sol",
    "contracts/script/private/DeployPoolV2.s.sol",
)
BASETEST = "infra/evm-private/basetest.sh"

# Development and test-only files allowed to use BN254 (only in `--all`; never in the closure).
ALLOW = {
    "contracts/src/private/PoolTransactVerifier.sol": "v0.1 Groth16 pool, insecure seeded dev setup, local testing only",
    "contracts/src/LaneZVerifier.sol": "Lane Z SP1 adapter, not deployed by any script (planned; see the SECURITY doc)",
    "contracts/script/private/DeployDemoPool.s.sol": "v0.1 Groth16 demo pool, superseded by DeployPoolV2 on 84532",
    "contracts/script/private/PoolGasBench.s.sol": "local gas benchmark",
    "contracts/script/private/PoolGasBenchLazy.s.sol": "local gas benchmark",
    "contracts/script/private/PoolNoteE2E.s.sol": "local end-to-end test",
}
ALLOW_PREFIXES = ("contracts/test/",)

BN254_Q = "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47"
VERIFIER_NAMES = re.compile(
    r"\b(PoolTransactVerifier|LaneZVerifier|ISP1Verifier|SP1Verifier\w*|Groth16Verifier\w*|PlonkVerifier\w*)\b"
)
PRECOMPILE_LIT = r"(?:0x0*[678]|[678])"
CONST_RE = re.compile(r"\bconstant\s+(\w+)\s*=\s*" + PRECOMPILE_LIT + r"\s*;")
IMPORT_RE = re.compile(r'\bimport\s+(?:[^;"]*?\bfrom\s+)?"([^"]+)"\s*;')
# Artifacts a script deploys by name, not by import (`vm.getCode("Poseidon2BB24Hasher.sol:...")`).
ARTIFACT_RE = re.compile(r'\b(?:getCode|deployCode|getDeployedCode)\s*\(\s*"([^":]+\.sol)(?::\w+)?"')


def strip(src):
    """Source with comments blanked and string contents emptied (string delimiters kept)."""
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            seg = src[i : n if j < 0 else j + 2]
            out.append("\n" * seg.count("\n"))
            i = n if j < 0 else j + 2
        elif c in "\"'":
            j = i + 1
            while j < n and src[j] != c:
                j += 2 if src[j] == "\\" else 1
            out.append(c + c)
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def findings(src):
    """BN254 findings in one Solidity source: a list of (line, what)."""
    code = strip(src)
    names = [m.group(1) for m in CONST_RE.finditer(code)]
    target = "(?:" + "|".join([PRECOMPILE_LIT] + [re.escape(x) for x in names]) + ")"
    # call(gas, target, ...): the gas argument may nest two levels of parentheses (`sub(gas(), 2000)`).
    gas = r"[^,()]*(?:\((?:[^()]|\([^()]*\))*\))?[^,()]*"
    call = re.compile(r"\b(?:staticcall|call|delegatecall|callcode)\s*\(\s*" + gas + r",\s*" + target + r"\s*,")
    addr = re.compile(r"\baddress\s*\(\s*(?:uint160\s*\(\s*)?" + target + r"\s*\)")
    out = []

    def line(pos):
        return code.count("\n", 0, pos) + 1

    for m in call.finditer(code):
        out.append((line(m.start()), "calls a BN254 precompile (0x06/0x07/0x08)"))
    for m in addr.finditer(code):
        out.append((line(m.start()), "addresses a BN254 precompile (0x06/0x07/0x08)"))
    for m in re.finditer(BN254_Q, code, re.I):
        out.append((line(m.start()), "holds the BN254 base-field prime q"))
    for m in VERIFIER_NAMES.finditer(code):
        out.append((line(m.start()), f"names a BN254 verifier ({m.group(1)})"))
    return sorted(set(out))


def to_virtual(real):
    """Where basetest.sh's snapshot puts a repo file (contracts/ is the snapshot's root)."""
    if real.startswith("infra/evm-private/contracts/"):
        return "contracts/infra/" + real[len("infra/evm-private/contracts/") :]
    return real


def to_real(virtual):
    if virtual.startswith("contracts/infra/"):
        return "infra/evm-private/contracts/" + virtual[len("contracts/infra/") :]
    return virtual


def norm(path):
    parts = []
    for p in path.split("/"):
        if p in ("", "."):
            continue
        if p == "..":
            if parts:
                parts.pop()
        else:
            parts.append(p)
    return "/".join(parts)


def closure(repo, roots):
    """Every repo file reached from `roots` by relative imports: {real path: importer or None}."""
    seen, todo, missing = {}, [(r, None) for r in roots], []
    while todo:
        real, via = todo.pop()
        if real in seen:
            continue
        f = repo / real
        if not f.is_file():
            missing.append((real, via))
            continue
        seen[real] = via
        base = to_virtual(real).rsplit("/", 1)[0]
        src = strip_keep_strings(f.read_text())
        for imp in IMPORT_RE.findall(src):
            if not imp.startswith("."):
                continue  # remapped library (forge-std, OpenZeppelin): not followed
            todo.append((to_real(norm(base + "/" + imp)), real))
        for art in ARTIFACT_RE.findall(src):
            todo.append((artifact(repo, art), real))
    return seen, missing


def artifact(repo, name):
    """A forge artifact's source: a path under contracts/, or a file name unique under contracts/src."""
    if "/" in name:
        return norm("contracts/" + name)
    hits = sorted((repo / "contracts/src").rglob(name)) if (repo / "contracts/src").is_dir() else []
    return hits[0].relative_to(repo).as_posix() if len(hits) == 1 else f"contracts/src/**/{name} (not unique or missing)"


def strip_keep_strings(src):
    """Comments blanked, strings kept (import paths are strings)."""
    src = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), src, flags=re.S)
    return re.sub(r"//[^\n]*", "", src)


def basetest_scripts(repo):
    """The deploy scripts basetest.sh runs, as repo paths."""
    text = (repo / BASETEST).read_text()
    out = []
    for s in re.findall(r"forge_run\s+([\w./-]+\.s\.sol)", text):
        out.append(to_real("contracts/" + s))
    return out


def allowed(path):
    return path in ALLOW or path.startswith(ALLOW_PREFIXES)


def run(repo, roots=ROOTS, scan_all=False, check_basetest=True):
    """Returns (problems, notes): lines to print."""
    problems, notes = [], []
    if check_basetest and (repo / BASETEST).is_file():
        for s in basetest_scripts(repo):
            if s not in roots:
                problems.append(f"{BASETEST} runs {s}, which is not in ROOTS: add it (and review its closure)")
    files, missing = closure(repo, roots)
    for real, via in missing:
        problems.append(f"{real}: imported by {via or 'ROOTS'} but not found")
    for real in sorted(files):
        for ln, what in findings((repo / real).read_text()):
            chain = []
            v = files[real]
            while v:
                chain.append(v)
                v = files[v]
            reach = " <- ".join(chain) if chain else "a root"
            problems.append(f"{real}:{ln}: {what} (reached from {reach})")
    notes.append(f"closure: {len(files)} files from {len(roots)} deploy scripts")
    if scan_all:
        n = 0
        for d in ("contracts/src", "contracts/script", "infra/evm-private/contracts", "contracts/test"):
            for f in sorted((repo / d).rglob("*.sol")) if (repo / d).is_dir() else []:
                real = f.relative_to(repo).as_posix()
                n += 1
                if real in files:
                    continue  # reported above
                fs = findings(f.read_text())
                if not fs:
                    continue
                if allowed(real):
                    why = ALLOW.get(real, "test tree")
                    notes.append(f"allowed: {real} ({len(fs)} findings; {why})")
                else:
                    for ln, what in fs:
                        problems.append(f"{real}:{ln}: {what} (not in ALLOW)")
        notes.append(f"--all: {n} files scanned")
    return problems, notes


def main(argv):
    scan_all = "--all" in argv[1:]
    extra = [a for a in argv[1:] if a != "--all"]
    if extra:
        print(__doc__.strip().splitlines()[0], file=sys.stderr)
        print("usage: check-no-bn254.py [--all]", file=sys.stderr)
        return 2
    problems, notes = run(REPO, scan_all=scan_all)
    for n in notes:
        print(n)
    for p in problems:
        print("FAIL " + p)
    print(("FAIL" if problems else "PASS") + f" | no BN254 in the deploy closure | {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
