#!/usr/bin/env python3
"""Build the demo's web app (roadmap C5; an internal record) into a static tree (stdlib only).

    python3 -I web/app/build.py --out DIR --sdk PKG [--zweb PKG] [--pool PKG] [--dev] [--stage NAME]
    python3 -I web/app/build.py --check     # the wording and request rules on the sources; exit 1 on a breach
    python3 -I web/app/build.py --clearnet-mock --out DIR [--stage NAME]   # the clearnet mirror's tree

Writes DIR/app/ (the page, its script modules, the WASM packages, pins.js) beside DIR/brand/
(the icon and the three font files) and DIR/site/ (the landing page the header links to), the
layout of the web box, so the page's relative links and `font-src 'self'` hold. PKG is a
`wasm-bindgen --target web` output: --sdk from crates/p00r-sdk-wasm/build.sh (OUT/web), --zweb
from crates/p00r-zweb (optional; without it the practice payment says it is not in this build),
--pool from crates/p00r-pool-wasm/build.sh (OUT/web; optional: the p00ls view, its worker
and the pool module, loaded only when the visitor opens the pools).

- No framework, no bundler and no JS dependency: plain ES modules, served from our origin.
- The policy (CSP) is the design's §6.1 with `style-src 'self'` (one stylesheet file) and no
  inline script. The entry script and the stylesheet carry `integrity` (SHA-384). Each `.wasm`'s
  SHA-256 is written into pins.js here and checked with `crypto.subtle` before init.
- --dev adds the local test's house stand-in (dev-house.js) and the C4 test wallet
  (anvil-wallet.js); a demo build leaves both out. config.json (the chain and the house's
  addresses) is written by whoever deploys: web/app/run.sh for the local test.
- Deterministic: the same inputs give the same bytes. Sizes (bytes and gzip -9) are printed.

--clearnet-mock writes the tree for the clearnet mirror (eth.limo, wei.domains;
an internal record) instead: DIR/app/ is the mock walk-through (web/app/mock/: a
Tor banner and a gate first, then the guided and advanced views against a fake chain in the tab's
memory), with no SDK, no WASM and a CSP of connect-src 'none'; DIR/site/ is the landing page with
the same banner; the papers and the tutorial are copied as they are; DIR/SHA256SUMS lists every
file. The onion address comes from the CLI's DEFAULT_BASE (crates/p00r-cli/src/transport.rs) and
must match the tutorial's. The onion build is untouched by it. web/app/mock-check.py loads the tree
in headless Firefox and fails on any request outside its files.

The look is the brand kit's (web/brand/brandkit.py; an internal record): its tokens day and night,
Courier Prime for reading and JetBrains Mono for anything exact, served from ../brand/fonts/.
"""

import argparse
import base64
import gzip
import hashlib
import importlib.util
import re
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
WEB = HERE.parent
sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location("p00rtal_brandkit", WEB / "brand" / "brandkit.py")
bk = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bk)

STAGE = "private testnet"
CSP = ("default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; font-src 'self'; "
       "img-src 'self' data:; connect-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; "
       "require-trusted-types-for 'script'")
SOURCES = ["index.html", "app.css", "app.js", "transport.js", "resume.js", "qr.js", "zweb-worker.js", "zc-worker.js", "pools.js", "pool-worker.js", "names.js", "mc.js", "soon.js", "dev-house.js"]
DEV_ONLY = ["dev-house.js"]
STATUS = "proof-of-concept demo on test networks · no real funds · run by the project · unaudited"

# Wording rules (the brief, BRAND v0.1 §8): what the app must never say.
FORBIDDEN = [
    (re.compile(r"\bmix(er|ing)\b", re.I), "a bridge to shielded ZEC, never a mixer"),
    (re.compile(r"\bthe (best|only)\b", re.I), "no superlatives"),
    (re.compile(r"\$p00r|\bp00r token|\bP00R\b"), "no token names in the app"),
    (re.compile(r"\b(profits?|yields?|price will|to the moon|guaranteed?|investment)\b", re.I), "no value promises"),
    (re.compile(bk.WITHHELD, re.I), "a withheld term"),
]
# Requests: the only absolute URL the code may name is the gate's refused control request.
URL = re.compile(r"""(?:https?:)?//[A-Za-z0-9.-]+[:/]""")
ALLOWED_URL = {"http://127.0.0.1:9/"}


# ---- the clearnet mirror's mock (--clearnet-mock)
MOCK = HERE / "mock"
MOCK_SOURCES = ["index.html", "mock.js", "mock.css"]
MOCK_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; "
            "connect-src 'none'; worker-src 'none'; frame-src 'none'; object-src 'none'; media-src 'none'; "
            "manifest-src 'none'; base-uri 'none'; form-action 'none'; require-trusted-types-for 'script'")
TOR_URL = "https://www.torproject.org/download/"  # the Tor Project's own download page
MIRROR_PAGES = ["blackpaper", "abstract", "papers", "tutorial"]
ONION_SOURCE = WEB.parent / "crates" / "p00r-cli" / "src" / "transport.rs"
ONION_CHECK = WEB.parent / "docs" / "public" / "TUTORIAL-v0.1.md"
MOCK_FORBIDDEN = FORBIDDEN + [
    (re.compile(r"privacy pools?", re.I), "p00ls, never privacy pools"),
    (re.compile(r"quantum[- ](safe|proof|resistant)|proven secure|unbreakable", re.I), "no security superlatives"),
    (re.compile(r"\b(governance|tokens?)\b", re.I), "no token, no governance"),
]
# What the mock must never call: any way out of the tab, and any store.
MOCK_APIS = ("fetch(", "XMLHttpRequest", "WebSocket", "EventSource", "sendBeacon", "new Worker", "SharedWorker",
             "import(", "WebAssembly", "RTCPeerConnection", "localStorage", "sessionStorage", "indexedDB",
             "document.cookie", "serviceWorker", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write")


def onion_host():
    """The onion address, exactly as the repo's config has it (the CLI's DEFAULT_BASE), checked
    against the tutorial so two copies cannot drift."""
    m = re.search(r'DEFAULT_BASE: &str = "http://([a-z2-7]{56}\.onion)"', ONION_SOURCE.read_text())
    if not m:
        raise SystemExit(f"build.py: no v3 onion DEFAULT_BASE in {ONION_SOURCE}")
    if m.group(1) not in ONION_CHECK.read_text():
        raise SystemExit(f"build.py: the onion in {ONION_SOURCE.name} is not the tutorial's")
    return m.group(1)


def check_mock():
    errors = []
    for name in MOCK_SOURCES:
        text = (MOCK / name).read_text()
        for rx, why in MOCK_FORBIDDEN:
            for m in rx.finditer(text):
                errors.append(f"mock/{name}: '{m.group(0)}': {why}")
        for m in URL.finditer(text):
            line = text[text.rfind("\n", 0, m.start()) + 1:text.find("\n", m.end())]
            errors.append(f"mock/{name}: a URL to another origin: {line.strip()[:100]}")
        if name.endswith(".js"):
            for api in MOCK_APIS:
                if api in text:
                    errors.append(f"mock/{name}: uses {api}: the mock makes no request and stores nothing")
    page = (MOCK / "index.html").read_text()
    for must in ("MOCK: nothing is sent; no chain is touched", "Operations run only over Tor, at the onion address",
                 "Never type real words into a mirror", "{{ONION}}", "{{TOR_URL}}"):
        if must not in page:
            errors.append(f"mock/index.html: missing {must!r}")
    return errors


def sri(data):
    return "sha384-" + base64.b64encode(hashlib.sha384(data).digest()).decode()


def check_sources():
    errors = []
    for name in SOURCES:
        text = (HERE / name).read_text()
        for rx, why in FORBIDDEN:
            for m in rx.finditer(text):
                errors.append(f"{name}: '{m.group(0)}': {why}")
        for m in URL.finditer(text):
            line = text[text.rfind("\n", 0, m.start()) + 1:text.find("\n", m.end())]
            if not any(u in line for u in ALLOWED_URL) and "http://www.w3.org/" not in line:
                errors.append(f"{name}: a URL to another origin: {line.strip()[:100]}")
        for api in ("localStorage.setItem", "sessionStorage.setItem", "document.cookie =", "indexedDB.open", "serviceWorker.register", "innerHTML"):
            if api in text:
                errors.append(f"{name}: uses {api}: the app stores nothing and writes no HTML")
        # BD1a: the page reads no fingerprintable browser property, not even for its self-test.
        for api in ("userAgent", "hardwareConcurrency", "deviceMemory", "navigator.platform", "navigator.languages", "getBattery"):  # no-ip-ok: the list of names the check refuses, not a read
            if api in text:
                errors.append(f"{name}: reads {api}: the page reads no fingerprintable browser property")
    if STATUS not in (HERE / "index.html").read_text():
        errors.append("index.html: the status line is missing")
    return errors


# The walkthrough's small logo in letters (BRAND v0.3 §5): 12 frames at 2.5 a second, in CSS.
TOUR_ART, TOUR_CSS, _ = bk.ascii_logo("am-", cols=48, frames=12, seconds=4.8, width="20rem",
                                      label="p00rtal, drawn in letters")


# Guided mode's surfaces (DESIGN-web-app v0.3, the dapp card): the page behind the cards (--bg),
# the cards (--card) and the fields inside them (--field), mixed from brandkit's paper and rule
# so they stay in the brand's colours. By day the cards are the paper and the page a shade darker;
# at night the page is the paper and the cards a shade lighter. Every text token must keep its
# floor (brandkit.TEXT_FLOORS) on every surface, and the filled main button (paper on ink) the
# body text's: checked at every build, which refuses below a floor.
SURFACES = {  # token: (day, night)
    "--bg": (bk.mix(bk.RULE, bk.PAPER, .40), bk.NIGHT),
    "--card": (bk.PAPER, bk.mix(bk.NIGHT_RULE, bk.NIGHT, .60)),
    "--field": (bk.mix(bk.RULE, bk.PAPER, .30), bk.mix(bk.NIGHT_RULE, bk.NIGHT, .25)),
}


def surface_rows():
    """[(text token, surface, day ratio, night ratio, floor)], the filled button last."""
    tok = {t: (d, n) for t, d, n, _ in bk.PALETTE}
    rows = [(t, s, bk.contrast(tok[t][0], sd), bk.contrast(tok[t][1], sn), f)
            for s, (sd, sn) in SURFACES.items() for t, f in bk.TEXT_FLOORS]
    rows.append(("--paper", "--ink (the main button)", bk.contrast(bk.PAPER, bk.INK), bk.contrast(bk.NIGHT, bk.CHALK), 7.0))
    return rows


for _t, _s, _d, _n, _f in surface_rows():
    if min(_d, _n) < _f:
        raise SystemExit(f"build.py: {_t} on {_s} is {_d:.2f}:1 by day and {_n:.2f}:1 at night; the floor is {_f}:1")


def surfaces_css():
    day = ";".join(f"{t}:{d}" for t, (d, _) in SURFACES.items())
    night = ";".join(f"{t}:{n}" for t, (_, n) in SURFACES.items())
    return (f":root{{{day}}}\n@media (prefers-color-scheme:dark){{:root:not([data-theme=light]){{{night}}}}}\n"
            f":root[data-theme=dark]{{{night}}}")


def css():
    return (f"{bk.tokens_css()}\n{surfaces_css()}\n:root{{--mono:{bk.MONO};--type:{bk.TYPE}}}\n"
            f"{bk.font_face(embed=False, base='../brand/fonts/')}\n{(HERE / 'app.css').read_text()}\n{TOUR_CSS}")


def build(out, sdk, zweb, dev, stage, pool=None):
    app = out / "app"
    if out.exists():
        shutil.rmtree(out)
    (app / "pkg").mkdir(parents=True)
    (out / "brand" / "fonts").mkdir(parents=True)
    (out / "site").mkdir()
    for _, _, f in bk.FONT_FILES:
        shutil.copyfile(WEB / "brand" / "fonts" / f, out / "brand" / "fonts" / f)
    for svg in ("p00rtal-icon.svg", "coin-zec.svg", "coin-zzec.svg"):  # the logo; the coin marks in the dapp card
        shutil.copyfile(WEB / "brand" / svg, out / "brand" / svg)
    shutil.copyfile(WEB / "site" / "index.html", out / "site" / "index.html")

    pins = {}
    for name, pkg, stem in (("sdk", sdk, "p00r_sdk_wasm"), ("zweb", zweb, "p00r_zweb"), ("pool", pool, "p00r_pool_wasm")):
        if pkg is None:
            continue
        d = app / "pkg" / name
        d.mkdir()
        for f in (f"{stem}.js", f"{stem}_bg.wasm"):
            shutil.copyfile(pkg / f, d / f)
        pins[f"pkg/{name}/{stem}_bg.wasm"] = hashlib.sha256((d / f"{stem}_bg.wasm").read_bytes()).hexdigest()
    lines = ["// Written by web/app/build.py: the SHA-256 of each .wasm, checked before init. Do not edit.",
             "export const PINS = Object.freeze({"]
    lines += [f'  "{k}": "{v}",' for k, v in sorted(pins.items())]
    lines += ["});", ""]
    (app / "pins.js").write_text("\n".join(lines))

    shipped = (["app.js", "transport.js", "resume.js", "qr.js", "soon.js"] + (["zweb-worker.js", "zc-worker.js"] if zweb else [])
               + (["pools.js", "pool-worker.js", "names.js", "mc.js"] if pool else []) + (DEV_ONLY if dev else []))
    for f in shipped:
        shutil.copyfile(HERE / f, app / f)
    if dev:
        shutil.copyfile(WEB / "sdk-test" / "anvil-wallet.js", app / "anvil-wallet.js")
    (app / "app.css").write_text(css())
    page = (HERE / "index.html").read_text()
    page = (page.replace("{{CSP}}", CSP).replace("{{STAGE}}", stage).replace("{{TOUR_ART}}", f"<div class=\"art\">{TOUR_ART}</div>")
            .replace("{{CSS_SRI}}", sri((app / "app.css").read_bytes()))
            .replace("{{APP_SRI}}", sri((app / "app.js").read_bytes())))
    assert "{{" not in page
    (app / "index.html").write_text(page)

    rows, total, gz_total = [], 0, 0
    for p in sorted(app.rglob("*")):
        if p.is_file():
            b = p.read_bytes()
            g = len(gzip.compress(b, 9, mtime=0))
            rows.append((str(p.relative_to(out)), len(b), g))
            total += len(b)
            gz_total += g
    fonts = sum(len(gzip.compress(p.read_bytes(), 9, mtime=0)) for p in (out / "brand" / "fonts").glob("*.woff2"))
    print(f"{'file':44} {'bytes':>10} {'gzip -9':>10}")
    for r in rows:
        print(f"{r[0]:44} {r[1]:>10,} {r[2]:>10,}")
    print(f"{'app/ total':44} {total:>10,} {gz_total:>10,}")
    print(f"{'brand/fonts (shared with the site)':44} {'':>10} {fonts:>10,}")
    print("pins:", ", ".join(f"{k} {v[:16]}…" for k, v in pins.items()))


def tree_sums(out):
    """SHA256SUMS of the tree (sha256sum's format, sorted, itself left out) and its own SHA-256."""
    lines = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  ./{p.relative_to(out).as_posix()}"
             for p in sorted(out.rglob("*")) if p.is_file() and p.name != "SHA256SUMS"]
    text = "\n".join(sorted(lines, key=lambda l: l.split("  ", 1)[1])) + "\n"
    return text, hashlib.sha256(text.encode()).hexdigest()


def build_mock(out, stage):
    onion = onion_host()
    if out.exists():
        shutil.rmtree(out)
    app = out / "app"
    app.mkdir(parents=True)
    (out / "brand" / "fonts").mkdir(parents=True)
    for _, _, f in bk.FONT_FILES:
        shutil.copyfile(WEB / "brand" / "fonts" / f, out / "brand" / "fonts" / f)
    for svg in ("p00rtal-icon.svg", "coin-zec.svg", "coin-zzec.svg"):
        shutil.copyfile(WEB / "brand" / svg, out / "brand" / svg)
    # The landing page with the Tor banner, from its own builder.
    spec = importlib.util.spec_from_file_location("p00rtal_site_build", WEB / "site" / "build.py")
    site = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(site)
    (out / "site").mkdir()
    (out / "site" / "index.html").write_text(site.page(mirror=(onion, TOR_URL)), encoding="utf-8")
    for d in MIRROR_PAGES:
        (out / d).mkdir()
        shutil.copyfile(WEB / d / "index.html", out / d / "index.html")
    (out / "index.html").write_text(
        '<!doctype html><meta charset="utf-8"><meta name="referrer" content="no-referrer">'
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'\">"
        '<link rel="icon" href="data:,"><title>p00rtal</title><meta http-equiv="refresh" content="0; url=site/index.html">'
        '<a href="site/index.html">p00rtal</a>\n')
    (app / "app.css").write_text(css() + "\n" + (MOCK / "mock.css").read_text())
    shutil.copyfile(MOCK / "mock.js", app / "mock.js")
    page = (MOCK / "index.html").read_text()
    page = (page.replace("{{CSP}}", MOCK_CSP).replace("{{STAGE}}", stage).replace("{{ONION}}", onion)
            .replace("{{TOR_URL}}", TOR_URL)
            .replace("{{CSS_SRI}}", sri((app / "app.css").read_bytes()))
            .replace("{{JS_SRI}}", sri((app / "mock.js").read_bytes())))
    assert "{{" not in page
    (app / "index.html").write_text(page)
    for p in out.rglob("*.html"):  # nothing on the mirror may name the internal docs site
        if "../docs/" in p.read_text(encoding="utf-8"):
            raise SystemExit(f"build.py: {p.relative_to(out)} links the internal docs site")
    sums, tree = tree_sums(out)
    (out / "SHA256SUMS").write_text(sums)
    files = sums.count("\n")
    size = sum(p.stat().st_size for p in out.rglob("*") if p.is_file())
    print(sums, end="")
    print(f"onion: {onion}")
    print(f"clearnet mock: {files} files + SHA256SUMS, {size:,} bytes in {out}")
    print(f"tree: sha256(SHA256SUMS) = {tree}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path)
    ap.add_argument("--sdk", type=Path)
    ap.add_argument("--zweb", type=Path)
    ap.add_argument("--pool", type=Path)
    ap.add_argument("--dev", action="store_true")
    ap.add_argument("--stage", default=STAGE)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--clearnet-mock", action="store_true", help="the clearnet mirror's tree: a Tor gate and a mock, no SDK")
    a = ap.parse_args()
    errors = check_sources() + check_mock()
    for e in errors:
        print("FAIL", e, file=sys.stderr)
    if errors:
        sys.exit(1)
    if a.check:
        print(f"{len(SOURCES)} sources: wording, requests and storage rules hold")
        print(f"{len(MOCK_SOURCES)} clearnet mock sources: wording, no request, no storage; onion {onion_host()}")
        for t, s, d, n, f in surface_rows():
            print(f"  contrast {t} on {s}: {d:.2f} by day, {n:.2f} at night (floor {f})")
        return
    if a.clearnet_mock:
        if not a.out:
            ap.error("--out is needed to build")
        build_mock(a.out.resolve(), a.stage)
        return
    if not a.out or not a.sdk:
        ap.error("--out and --sdk are needed to build")
    build(a.out.resolve(), a.sdk.resolve(), a.zweb.resolve() if a.zweb else None, a.dev, a.stage,
          a.pool.resolve() if a.pool else None)


if __name__ == "__main__":
    main()
