"""Every third-party crate in this crate's lockfile must already be locked elsewhere in the repo,
at the same version and checksum (no new third-party crate). Usage: python3 -I check-lock.py"""
import pathlib
import sys
import tomllib

HERE = pathlib.Path(__file__).resolve().parent
OTHERS = ["p00r-sdk", "p00r-sdk-wasm", "p00r-faucet", "p00r-zweb", "p00r-pool-wasm", "p00r-pool-stark", "p00r-pool-notes", "p00r-payment-wasm", "p00r-worker"]


def packages(path):
    with open(path, "rb") as f:
        return {(p["name"], p["version"], p.get("checksum")) for p in tomllib.load(f)["package"] if "source" in p}


mine = packages(HERE / "Cargo.lock")
known = set().union(*(packages(HERE.parent / o / "Cargo.lock") for o in OTHERS if (HERE.parent / o / "Cargo.lock").exists()))
new = sorted(mine - known)
print(f"{len(mine)} third-party crates; not locked elsewhere: {new or 'none'}")
sys.exit(1 if new else 0)
