#!/usr/bin/env python3
"""Do the live contracts run the repo's source? The private check of an internal record.

Stage: private testnet. Python stdlib only; never touches the network (fetch_code.py reads the chains).

  plan                       the contracts (tools/verify/manifest.json): chain, address, commit, source, record
  build [--unit U] [--only C ...] [--allow-verifier]
                             snapshot each unit's commit as its deploy script did (git archive), build it with
                             forge through ops/forge-slot.sh, and write the runtime's masked hashes to
                             tools/verify/local-hashes.json (committed; no on-chain data in it)
  compare --onchain FILE [--json-out FILE]
                             compare the on-chain code ({chainId: {address: "0x..."}}, from fetch_code.py) with the
                             local build: exact match / match without metadata / mismatch (first differing byte)
  crosscheck FILE ...        offline: keccak of the local runtime against the code hashes the deploy scripts read
                             back (addresses JSON or a record's ```json blocks); only for contracts with no immutables

Every comparison masks the immutables (the artifact's deployedBytecode.immutableReferences, and any library link
references) on both sides. "match without metadata" strips the CBOR tail (its length is the code's last two bytes)
from both sides: the logic is the same, the metadata hash (source paths, remappings, comments) differs.

The STARK pool verifiers (PoolStarkVerifier, PoolStarkVerifierP2) are never built unless --allow-verifier is given:
their via-IR compile needs about 9.5 GB. With it, MemAvailable must be >= 12 GB and no other forge or solc may run.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
MANIFEST = HERE / "manifest.json"
HASHES = HERE / "local-hashes.json"
BUILD_DIR = HERE / "build"

MIN_MEM_GB = 6
MIN_MEM_GB_VERIFIER = 12
BUILD_TIMEOUT_S = 1800  # >= 900 s, as the deploy scripts give it
VERIFIERS = ("PoolStarkVerifier", "PoolStarkVerifierP2")

# ------------------------------------------------------------------------------------------------ keccak-256

_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_M64 = (1 << 64) - 1


def _rc_bit(t: int) -> int:
    if t % 255 == 0:
        return 1
    r = 1
    for _ in range(t % 255):
        r <<= 1
        if r & 0x100:
            r ^= 0x171
    return r & 1


_RC = tuple(sum(_rc_bit(j + 7 * i) << ((1 << j) - 1) for j in range(7)) for i in range(24))


def _rol(v: int, n: int) -> int:
    return ((v << n) | (v >> (64 - n))) & _M64 if n else v


def _keccak_f(a: list) -> list:
    for rc in _RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
        a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(data: bytes) -> bytes:
    """Ethereum's keccak-256 (the pre-standard padding 0x01, not SHA3-256's 0x06)."""
    rate = 136
    msg = bytearray(data)
    msg.append(0x01)
    msg.extend(b"\x00" * ((-len(msg)) % rate))
    msg[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), rate):
        block = msg[off:off + rate]
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        a = _keccak_f(a)
    out = b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))
    return out


def khex(data: bytes) -> str:
    return "0x" + keccak256(data).hex()

# ------------------------------------------------------------------------------------------------ comparison


def from_hex(s: str) -> bytes:
    s = s.strip()
    if s.startswith(("0x", "0X")):
        s = s[2:]
    return bytes.fromhex(s)


def metadata_length(code: bytes) -> int:
    """Bytes of the CBOR metadata tail, its 2-byte length included; 0 if the code has none."""
    if len(code) < 3:
        return 0
    n = int.from_bytes(code[-2:], "big")
    if n == 0 or n + 2 > len(code):
        return 0
    if code[-2 - n] & 0xE0 != 0xA0:  # a CBOR map (major type 5)
        return 0
    return n + 2


def mask(code: bytes, ranges) -> bytes:
    """Zero each (start, length) range that falls inside the code."""
    out = bytearray(code)
    for start, length in ranges:
        end = min(start + length, len(out))
        if start < end:
            out[start:end] = b"\x00" * (end - start)
    return bytes(out)


def first_difference(a: bytes, b: bytes):
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            return i
    return None if len(a) == len(b) else min(len(a), len(b))


EXACT = "exact match"
NO_META = "match without metadata"
MISMATCH = "mismatch"
NO_CODE = "no code at the address"
MISSING = "no on-chain code supplied"
DEFERRED = "deferred"


def compare_code(local: bytes, ranges, onchain: bytes) -> dict:
    """Compare a local runtime (immutables at `ranges`) with on-chain code; both are masked at the same ranges."""
    if not onchain:
        return {"result": NO_CODE}
    lm, om = mask(local, ranges), mask(onchain, ranges)
    if lm == om:
        return {"result": EXACT}
    ll, ol = metadata_length(local), metadata_length(onchain)
    if ll and ol and lm[:-ll] == om[:-ol]:
        return {"result": NO_META, "localMetadata": local[-ll:].hex(), "onchainMetadata": onchain[-ol:].hex()}
    off = first_difference(lm, om)
    return {"result": MISMATCH, "offset": off, "localBytes": len(local), "onchainBytes": len(onchain)}


def compare_hashes(entry: dict, onchain: bytes) -> dict:
    """The same verdicts from the committed hashes alone (no offset: the local bytes are not at hand)."""
    if not onchain:
        return {"result": NO_CODE}
    ranges = entry["immutables"] + entry.get("linkReferences", [])
    om = mask(onchain, ranges)
    if khex(om) == entry["keccakMasked"]:
        return {"result": EXACT}
    ol = metadata_length(onchain)
    if ol and khex(om[:-ol]) == entry["keccakMaskedNoMetadata"]:
        return {"result": NO_META}
    return {"result": MISMATCH, "offset": None, "localBytes": entry["runtimeBytes"], "onchainBytes": len(onchain)}


def immutable_values(code: bytes, refs: dict) -> dict:
    """The on-chain value of each immutable (first occurrence), by AST id."""
    out = {}
    for ast_id, occ in sorted(refs.items(), key=lambda kv: int(kv[0])):
        if occ:
            s, n = occ[0]["start"], occ[0]["length"]
            out[ast_id] = "0x" + code[s:s + n].hex() if s + n <= len(code) else None
    return out

# ------------------------------------------------------------------------------------------------ artifacts


def link_ranges(link_refs: dict):
    return [(r["start"], r["length"]) for libs in link_refs.values() for refs in libs.values() for r in refs]


def runtime_entry(artifact: dict, unit: str, unit_cfg: dict, source: str, name: str) -> dict:
    """The committed record of one compiled contract: no on-chain data, only what the build produced."""
    dep = artifact["deployedBytecode"]
    obj = dep["object"]
    if "__$" in obj:  # unlinked library placeholders: zero them as the link references are masked
        import re
        obj = re.sub(r"__\$[0-9a-fA-F]{34}\$__", "0" * 40, obj)
    code = from_hex(obj)
    refs = dep.get("immutableReferences") or {}
    imm = sorted((o["start"], o["length"]) for occ in refs.values() for o in occ)
    links = sorted(link_ranges(dep.get("linkReferences") or {}))
    masked = mask(code, imm + links)
    ml = metadata_length(code)
    meta = artifact.get("metadata") or json.loads(artifact.get("rawMetadata") or "{}")
    settings = meta.get("settings", {})
    return {
        "unit": unit,
        "commit": unit_cfg["commit"],
        "profile": unit_cfg["profile"],
        "source": source,
        "contract": name,
        "solc": meta.get("compiler", {}).get("version"),
        "settings": {
            "optimizer": settings.get("optimizer"),
            "viaIR": settings.get("viaIR", False),
            "evmVersion": settings.get("evmVersion"),
            "bytecodeHash": settings.get("metadata", {}).get("bytecodeHash"),
        },
        "runtimeBytes": len(code),
        "metadataBytes": ml,
        "immutables": [list(r) for r in imm],
        "immutableIds": {k: len(v) for k, v in sorted(refs.items(), key=lambda kv: int(kv[0]))},
        "linkReferences": [list(r) for r in links],
        "keccakRuntime": khex(code) if not imm and not links else None,
        "keccakMasked": khex(masked),
        "keccakMaskedNoMetadata": khex(masked[:-ml] if ml else masked),
        "metadataTail": code[-ml:].hex() if ml else "",
    }


def entry_key(unit: str, source: str, name: str) -> str:
    return f"{unit}:{source}:{name}"


def find_artifact(out_dir: Path, source: str, name: str) -> Path:
    """The artifact whose compilationTarget is exactly source:name (two files may define the same name)."""
    found = []
    for p in out_dir.rglob(f"{name}*.json"):
        if p.parent.name == "build-info":
            continue
        try:
            art = json.loads(p.read_text())
        except (OSError, ValueError):
            continue
        meta = art.get("metadata") or json.loads(art.get("rawMetadata") or "{}")
        if meta.get("settings", {}).get("compilationTarget") == {source: name}:
            found.append(p)
    if len(found) != 1:
        raise SystemExit(f"{source}:{name}: {len(found)} artifacts in {out_dir} (want exactly 1)")
    return found[0]

# ------------------------------------------------------------------------------------------------ build


def load_manifest(path: Path = MANIFEST) -> dict:
    return json.loads(path.read_text())


def repo_root() -> Path:
    return Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], cwd=HERE, text=True).strip())


def main_checkout() -> Path:
    """The checkout that holds the lib submodules (a worktree's are empty): the common git dir's parent."""
    common = subprocess.check_output(
        ["git", "rev-parse", "--path-format=absolute", "--git-common-dir"], cwd=HERE, text=True).strip()
    return Path(common).parent


def mem_available_gb() -> float:
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemAvailable:"):
            return int(line.split()[1]) / 1048576
    return 0.0


def other_builds() -> list:
    """forge or solc processes running now (ps by command name; never pgrep -f)."""
    out = subprocess.run(["ps", "-eo", "pid=,comm="], capture_output=True, text=True).stdout
    me = os.getpid()
    return [ln.strip() for ln in out.splitlines()
            if ln.split() and ln.split()[-1] in ("forge", "solc") and int(ln.split()[0]) != me]


def submodule_head(path: Path):
    """A submodule checkout's HEAD commit, read from files (no git run outside this repo)."""
    dotgit = path / ".git"
    if dotgit.is_file():
        gd = dotgit.read_text().strip()
        if not gd.startswith("gitdir:"):
            return None
        gitdir = (path / gd.split(":", 1)[1].strip()).resolve()
    elif dotgit.is_dir():
        gitdir = dotgit
    else:
        return None
    head = (gitdir / "HEAD").read_text().strip()
    if not head.startswith("ref:"):
        return head
    ref = head.split(":", 1)[1].strip()
    if (gitdir / ref).is_file():
        return (gitdir / ref).read_text().strip()
    packed = gitdir / "packed-refs"
    if packed.is_file():
        for ln in packed.read_text().splitlines():
            if ln.endswith(" " + ref):
                return ln.split()[0]
    return None


def check_libs(commit: str, lib: Path) -> dict:
    """The lib submodules must be at the commits the deployed commit pins (as basetest.sh's check_libs)."""
    out = subprocess.check_output(["git", "ls-tree", commit, "contracts/lib/"], cwd=repo_root(), text=True)
    pins = {}
    for ln in out.splitlines():
        meta, path = ln.split("\t", 1)
        mode, kind, sha = meta.split()
        if kind != "commit":
            continue
        name = path.rsplit("/", 1)[-1]
        head = submodule_head(lib / name)
        if head != sha:
            raise SystemExit(f"lib/{name} is at {head}, the commit {commit[:8]} pins {sha}: "
                             "git submodule update in the main checkout first")
        pins[name] = sha
    return pins


def archive(commit: str, paths: list, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    git = subprocess.Popen(["git", "archive", commit, *paths], cwd=repo_root(), stdout=subprocess.PIPE)
    tar = subprocess.run(["tar", "-x", "-C", str(dest)], stdin=git.stdout)
    git.stdout.close()
    if git.wait() != 0 or tar.returncode != 0:
        raise SystemExit(f"git archive of {commit} failed")


def snapshot(unit: str, cfg: dict, lib: Path) -> Path:
    """The project root of a unit's snapshot, laid out as its deploy script laid it out (same source paths, so
    the same metadata). Returns the directory forge runs in."""
    base = BUILD_DIR / unit
    stamp = base / "snapshot.ok"
    if cfg["layout"] == "basetest":
        root = base / "src"
    else:
        root = base / "src" / "contracts"
    if stamp.is_file() and stamp.read_text().strip() == cfg["commit"]:
        return root
    if base.exists():
        subprocess.run(["rm", "-rf", str(base / "src"), str(base / "pin")], check=True)
    commit = cfg["commit"]
    if cfg["layout"] == "basetest":
        # basetest.sh snapshot(): foundry.toml, src, script and test/mocks at the root; for core,
        # infra/evm-private/contracts/*.sol in infra/; scripts that import test files removed; lib symlinked.
        pin = base / "pin"
        archive(commit, ["contracts/foundry.toml", "contracts/src", "contracts/script", "contracts/test/mocks",
                         "infra/evm-private/contracts"], pin)
        (root / "test").mkdir(parents=True)
        (root / "infra").mkdir()
        for name in ("foundry.toml", "src", "script"):
            (pin / "contracts" / name).rename(root / name)
        (pin / "contracts" / "test" / "mocks").rename(root / "test" / "mocks")
        for sol in (pin / "infra" / "evm-private" / "contracts").glob("*.sol"):
            sol.rename(root / "infra" / sol.name)
        subprocess.run(["rm", "-rf", str(pin)], check=True)
        import re
        pat = re.compile(r"import .*test/(private|[A-Za-z]+\.(t\.)?sol)")
        for f in (root / "script").rglob("*.sol"):
            if pat.search(f.read_text(errors="replace")):
                f.unlink()
    else:
        # mc-pilot.sh / names-84532.sh build(): git archive of contracts/, lib replaced by a symlink.
        archive(commit, ["contracts"], base / "src")
        subprocess.run(["rm", "-rf", str(root / "lib")], check=True)
    (root / "lib").symlink_to(lib)
    stamp.write_text(commit + "\n")
    return root


def build(args) -> int:
    man = load_manifest()
    units = man["units"]
    want_units = [args.unit] if args.unit else list(units)
    for u in want_units:
        if u not in units:
            raise SystemExit(f"unknown unit {u}; units: {', '.join(units)}")
    lib = Path(args.lib).resolve() if args.lib else main_checkout() / "contracts" / "lib"
    if not (lib / "forge-std" / "src" / "Script.sol").is_file():
        raise SystemExit(f"{lib} has no forge-std: point --lib at a checkout with the submodules")
    forge_slot = Path(args.forge_slot or os.environ.get("VERIFY_FORGE_SLOT")
                      or main_checkout().parent / "ops" / "forge-slot.sh")
    if not forge_slot.is_file():
        raise SystemExit(f"{forge_slot} not found (--forge-slot)")
    hashes = json.loads(HASHES.read_text()) if HASHES.is_file() else {"contracts": {}}
    hashes.setdefault("contracts", {})
    for unit in want_units:
        cfg = units[unit]
        targets = {}
        for c in man["contracts"]:
            if c["unit"] != unit or (args.only and c["contract"] not in args.only):
                continue
            if c.get("deferred") and not args.allow_verifier:
                continue
            targets[(c["sourceFile"], c["contract"])] = c
        if not targets:
            continue
        verifier = any(name in VERIFIERS for _, name in targets)
        need = MIN_MEM_GB_VERIFIER if verifier else MIN_MEM_GB
        mem = mem_available_gb()
        if mem < need:
            raise SystemExit(f"MemAvailable {mem:.1f} GB < {need} GB: not building {unit}")
        if verifier:
            busy = other_builds()
            if busy:
                raise SystemExit(f"a STARK verifier build needs the PC alone; running now: {busy}")
        pins = check_libs(cfg["commit"], lib)
        root = snapshot(unit, cfg, lib)
        out = BUILD_DIR / unit / "out"
        env = dict(os.environ, FOUNDRY_PROFILE=cfg["profile"], FOUNDRY_OUT=str(out),
                   FOUNDRY_CACHE_PATH=str(BUILD_DIR / unit / "cache"))
        files = sorted({src for src, _ in targets})
        cmd = ["timeout", str(args.timeout), str(forge_slot), "forge", "build", "--offline", "-q", "-j", "2", *files]
        print(f"[{unit}] {cfg['commit'][:12]} profile {cfg['profile']}, MemAvailable {mem:.1f} GB: "
              f"forge build of {len(files)} file(s)", flush=True)
        rc = subprocess.run(cmd, cwd=root, env=env).returncode
        if rc != 0:
            raise SystemExit(f"[{unit}] forge build failed (rc {rc})")
        for (src, name) in sorted(targets):
            art = json.loads(find_artifact(out, src, name).read_text())
            e = runtime_entry(art, unit, cfg, src, name)
            e["libs"] = pins
            hashes["contracts"][entry_key(unit, src, name)] = e
            print(f"  {name:<26} {e['runtimeBytes']:>6} B, {len(e['immutables'])} immutable range(s), "
                  f"masked {e['keccakMasked'][:18]}…")
    hashes["about"] = ("Local side of the private check: runtime bytecode of each contract built from its deploy "
                       "commit, immutables and link references masked. Hashes are keccak-256. No on-chain data.")
    hashes["contracts"] = dict(sorted(hashes["contracts"].items()))
    HASHES.write_text(json.dumps(hashes, indent=2) + "\n")
    print(f"wrote {HASHES.relative_to(repo_root())} ({len(hashes['contracts'])} contracts)")
    return 0

# ------------------------------------------------------------------------------------------------ compare


def deferred_command(c: dict) -> str:
    return (f"python3 -I tools/verify/live_bytecode.py build --unit {c['unit']} --only {c['contract']} "
            f"--allow-verifier   # when MemAvailable >= {MIN_MEM_GB_VERIFIER} GB and no other build")


def local_bytes(e: dict):
    """The full local runtime, if this unit's build output is here (for the first differing offset)."""
    out = BUILD_DIR / e["unit"] / "out"
    if not out.is_dir():
        return None, None
    try:
        art = json.loads(find_artifact(out, e["source"], e["contract"]).read_text())
    except SystemExit:
        return None, None
    fresh = runtime_entry(art, e["unit"], {"commit": e["commit"], "profile": e["profile"]}, e["source"], e["contract"])
    if fresh["keccakMasked"] != e["keccakMasked"]:
        print(f"warning: {e['unit']} build output differs from local-hashes.json for {e['contract']}; "
              "using the committed hashes", file=sys.stderr)
        return None, None
    dep = art["deployedBytecode"]
    return from_hex(dep["object"]), dep.get("immutableReferences") or {}


def normalise_onchain(raw: dict) -> dict:
    out = {}
    for chain, codes in raw.items():
        if str(chain).startswith("_"):
            continue
        out[str(int(chain))] = {a.lower(): c for a, c in codes.items()}
    return out


def compare(args) -> int:
    man = load_manifest()
    hashes = json.loads(Path(args.hashes).read_text())["contracts"]
    onchain = normalise_onchain(json.loads(Path(args.onchain).read_text()))
    rows = []
    for c in man["contracts"]:
        key = entry_key(c["unit"], c["sourceFile"], c["contract"])
        row = {"chain": c["chain"], "contract": c["contract"], "label": c.get("label", ""),
               "address": c["address"], "unit": c["unit"], "commit": man["units"][c["unit"]]["commit"][:8],
               "from": c["from"]}
        e = hashes.get(key)
        if e is None:
            if c.get("deferred"):
                row.update(result=DEFERRED, detail=deferred_command(c))
            else:
                row.update(result="not built", detail=f"run: live_bytecode.py build --unit {c['unit']}")
            rows.append(row)
            continue
        code_hex = onchain.get(str(c["chain"]), {}).get(c["address"].lower())
        if code_hex is None:
            row.update(result=MISSING, detail="")
            rows.append(row)
            continue
        code = from_hex(code_hex)
        local, refs = local_bytes(e)
        if local is not None:
            r = compare_code(local, [tuple(x) for x in e["immutables"] + e["linkReferences"]], code)
            row["immutableValues"] = immutable_values(code, refs)
        else:
            r = compare_hashes(e, code)
        row.update(r)
        if r["result"] == MISMATCH:
            off = r.get("offset")
            row["detail"] = (f"first difference at byte {off} (0x{off:x}); " if off is not None else
                             "offset needs the local build (live_bytecode.py build); ") + \
                f"local {r['localBytes']} B, on chain {r['onchainBytes']} B"
        elif r["result"] == NO_META:
            row["detail"] = "same code; metadata hash differs"
        else:
            row["detail"] = ""
        rows.append(row)

    by_chain = {}
    for r in rows:
        by_chain.setdefault(r["chain"], []).append(r)
    for chain in sorted(by_chain):
        print(f"\n## chain {chain}\n")
        print("| contract | address | commit | result | detail |")
        print("|---|---|---|---|---|")
        for r in by_chain[chain]:
            name = r["contract"] + (f" ({r['label']})" if r["label"] else "")
            print(f"| {name} | `{r['address']}` | {r['commit']} | {r['result']} | {r['detail']} |")
    counts = {}
    for r in rows:
        counts[r["result"]] = counts.get(r["result"], 0) + 1
    print("\n## summary\n")
    for k in (EXACT, NO_META, MISMATCH, NO_CODE, MISSING, "not built", DEFERRED):
        if counts.get(k):
            print(f"- {k}: {counts[k]}")
    print(f"- total: {len(rows)}")
    if args.json_out:
        Path(args.json_out).write_text(json.dumps({"rows": rows, "counts": counts}, indent=2) + "\n")
    bad = sum(counts.get(k, 0) for k in (MISMATCH, NO_CODE, MISSING, "not built"))
    return 1 if bad else 0

# ------------------------------------------------------------------------------------------------ crosscheck


def recorded_codehashes(path: Path) -> dict:
    """{(chainId, address): codehash} from deploy-state JSON or a record's ```json blocks."""
    text = path.read_text()
    docs = []
    if path.suffix == ".md":
        parts = text.split("```json")
        for p in parts[1:]:
            docs.append(json.loads(p.split("```", 1)[0]))
    else:
        docs.append(json.loads(text))
    found = {}

    def walk(node, chain):
        if isinstance(node, dict):
            chain = node.get("chainId", chain)
            ch = node.get("codehash")
            if isinstance(ch, dict):
                for a, h in ch.items():
                    found[(int(chain), a.lower())] = h.lower()
            for v in node.values():
                walk(v, chain)
        elif isinstance(node, list):
            for v in node:
                walk(v, chain)

    for d in docs:
        walk(d, None)
    return found


def crosscheck(args) -> int:
    man = load_manifest()
    hashes = json.loads(Path(args.hashes).read_text())["contracts"]
    rec = {}
    for f in args.files:
        rec.update(recorded_codehashes(Path(f)))
    bad = 0
    print("| chain | contract | address | offline check |")
    print("|---|---|---|---|")
    for c in man["contracts"]:
        e = hashes.get(entry_key(c["unit"], c["sourceFile"], c["contract"]))
        h = rec.get((c["chain"], c["address"].lower()))
        if e is None:
            verdict = "not built" + (" (deferred)" if c.get("deferred") else "")
        elif h is None:
            verdict = "no recorded code hash"
        elif e["keccakRuntime"] is None:
            verdict = f"{len(e['immutables'])} immutable range(s): needs the on-chain code"
        elif e["keccakRuntime"] == h:
            verdict = "local runtime keccak = recorded code hash"
        else:
            verdict = "DIFFERS from the recorded code hash"
            bad += 1
        name = c["contract"] + (f" ({c['label']})" if c.get("label") else "")
        print(f"| {c['chain']} | {name} | `{c['address']}` | {verdict} |")
    return 1 if bad else 0

# ------------------------------------------------------------------------------------------------ plan


def plan(args) -> int:
    man = load_manifest()
    print("| chain | contract | address | unit (commit, profile) | from |")
    print("|---|---|---|---|---|")
    for c in man["contracts"]:
        u = man["units"][c["unit"]]
        name = c["contract"] + (f" ({c['label']})" if c.get("label") else "")
        note = " **deferred**" if c.get("deferred") else ""
        print(f"| {c['chain']} | {name}{note} | `{c['address']}` | {c['unit']} ({u['commit'][:8]}, {u['profile']}) "
              f"| {c['from']} |")
    print()
    for c in man["contracts"]:
        if c.get("deferred"):
            print(f"deferred {c['contract']}: {deferred_command(c)}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("plan")
    b = sub.add_parser("build")
    b.add_argument("--unit")
    b.add_argument("--only", nargs="+", help="contract names (default: every non-deferred contract of the unit)")
    b.add_argument("--allow-verifier", action="store_true",
                   help=f"also build the STARK pool verifiers (MemAvailable >= {MIN_MEM_GB_VERIFIER} GB, no other build)")
    b.add_argument("--lib", help="contracts/lib with the submodules (default: the main checkout's)")
    b.add_argument("--forge-slot", help="the two-build lock wrapper (default: $VERIFY_FORGE_SLOT, else "
                   "ops/forge-slot.sh beside the main checkout)")
    b.add_argument("--timeout", type=int, default=BUILD_TIMEOUT_S)
    c = sub.add_parser("compare")
    c.add_argument("--onchain", required=True, help='JSON {chainId: {address: "0x<code>"}} (fetch_code.py)')
    c.add_argument("--hashes", default=str(HASHES))
    c.add_argument("--json-out")
    x = sub.add_parser("crosscheck")
    x.add_argument("files", nargs="+")
    x.add_argument("--hashes", default=str(HASHES))
    args = ap.parse_args(argv)
    if getattr(args, "timeout", BUILD_TIMEOUT_S) < 900:
        ap.error("--timeout must be at least 900 s")
    return {"plan": plan, "build": build, "compare": compare, "crosscheck": crosscheck}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
