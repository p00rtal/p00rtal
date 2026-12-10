#!/usr/bin/env python3
"""Supply-chain gate: every third-party dependency must be at least MIN_DAYS old (default 7).

    python3 -I scripts/check-dep-age.py                  # all Cargo.lock files + git submodules
    python3 -I scripts/check-dep-age.py crates/p00r-worker/Cargo.lock
    MIN_DAYS=14 python3 -I scripts/check-dep-age.py

- crates.io packages are checked by their published `created_at`, via the public crates.io API
  (generic User-Agent, 1 request/s, results cached in .dep-age-cache.json, which is gitignored).
- git submodules (Foundry libs) are checked by the commit date of the pinned commit.
- Path and git dependencies inside Cargo.lock are listed and must be reviewed by hand.
- Python under watchers/ (the second watcher client) must use the standard library only: any
  import that is neither stdlib nor the client's own modules, and any requirements or pyproject
  file, fails the check (a third-party Python package would need its own age check first).
Exits 1 if anything is younger than MIN_DAYS or can't be verified.
"""

import datetime as dt
import json
import os
import subprocess
import sys
import time
import tomllib
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MIN_DAYS = int(os.environ.get("MIN_DAYS", "7"))
CACHE = ROOT / ".dep-age-cache.json"
UA = "p00rtal-dep-age-check (supply-chain policy script)"
NOW = dt.datetime.now(dt.timezone.utc)


def load_cache() -> dict:
    try:
        return json.loads(CACHE.read_text())
    except (OSError, ValueError):
        return {}


def crate_date(name: str, version: str, cache: dict) -> str | None:
    key = f"{name}@{version}"
    if key in cache:
        return cache[key]
    req = urllib.request.Request(f"https://crates.io/api/v1/crates/{name}/{version}", headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            created = json.load(r)["version"]["created_at"]
    except Exception as e:  # network error, yanked, renamed
        print(f"  ? {key}: {e}", file=sys.stderr)
        return None
    finally:
        time.sleep(1.0)  # crates.io crawler policy: at most 1 request per second
    cache[key] = created
    CACHE.write_text(json.dumps(cache, indent=0, sort_keys=True))
    return created


def age_days(iso: str) -> float:
    t = dt.datetime.fromisoformat(iso.replace("Z", "+00:00"))
    return (NOW - t).total_seconds() / 86_400


def check_lock(lock: Path, cache: dict) -> list[str]:
    bad = []
    pkgs = tomllib.loads(lock.read_text()).get("package", [])
    registry = [p for p in pkgs if p.get("source", "").startswith("registry+")]
    other = [p for p in pkgs if "source" in p and not p["source"].startswith("registry+")]
    print(f"{lock.relative_to(ROOT)}: {len(registry)} registry crates, {len(other)} git/other sources")
    for p in other:
        print(f"  review by hand: {p['name']} {p['version']} from {p['source']}")
    for p in registry:
        created = crate_date(p["name"], p["version"], cache)
        if created is None:
            bad.append(f"{p['name']}@{p['version']}: publish date unknown")
        elif (d := age_days(created)) < MIN_DAYS:
            bad.append(f"{p['name']}@{p['version']}: published {d:.1f} days ago ({created})")
    return bad


def check_submodules() -> list[str]:
    bad = []
    out = subprocess.run(["git", "-C", str(ROOT), "submodule", "status"], capture_output=True, text=True).stdout
    for line in out.splitlines():
        path = line.split()[1]
        iso = subprocess.run(["git", "-C", str(ROOT / path), "log", "-1", "--format=%cI"],
                             capture_output=True, text=True).stdout.strip()
        if not iso:
            bad.append(f"{path}: commit date unknown")
            continue
        d = age_days(iso)
        print(f"submodule {path}: pinned commit is {d:.0f} days old")
        if d < MIN_DAYS:
            bad.append(f"{path}: pinned commit is {d:.1f} days old")
    return bad


def check_python_stdlib_only() -> list[str]:
    import ast

    bad, files = [], sorted((ROOT / "watchers").rglob("*.py"))
    for name in ("requirements.txt", "pyproject.toml", "setup.py", "Pipfile"):
        bad += [f"{f.relative_to(ROOT)}: Python dependency manifest (stdlib only)" for f in (ROOT / "watchers").rglob(name)]
    local = {f.stem for f in files} | {f.parent.name for f in files}
    for f in files:
        for node in ast.walk(ast.parse(f.read_text(), str(f))):
            if isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                mods = [node.module]
            else:
                continue
            for m in mods:
                top = m.split(".")[0]
                if top not in sys.stdlib_module_names and top not in local:
                    bad.append(f"{f.relative_to(ROOT)}: imports {m}, not in the standard library")
    print(f"python (watchers/): {len(files)} files, standard library only" if not bad else "python (watchers/): third-party imports")
    return bad


def main() -> int:
    cache = load_cache()
    locks = [Path(a).resolve() for a in sys.argv[1:]] or sorted(ROOT.glob("crates/*/Cargo.lock"))
    bad = []
    for lock in locks:
        bad += check_lock(lock, cache)
    if not sys.argv[1:]:
        bad += check_submodules()
        bad += check_python_stdlib_only()
    if bad:
        print(f"\nFAIL: {len(bad)} dependencies are younger than {MIN_DAYS} days or unverified:")
        for b in bad:
            print("  " + b)
        return 1
    print(f"\nOK: every dependency is at least {MIN_DAYS} days old.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
