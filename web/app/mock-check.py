"""The clearnet mock's request gate (web/app/build.py --clearnet-mock). Stage: local testing.

    python3 -I web/app/mock-check.py [--out DIR] [--shots DIR]

Builds the mirror's tree into DIR (a temporary folder by default), serves it on 127.0.0.1 from a
small recorder, and walks the whole mock in headless Firefox over Marionette (marionette.py):
the Tor gate, the refused restore, throwaway words and their check, the faucet, bridge out and
back, p00l deposit, send, withdraw and swap, the advanced views and the explorer, twice (the
second walk must give the same explorer, byte for byte), then the landing page and the papers.

Every request Firefox makes goes through the recorder: it is the browser's HTTP and HTTPS proxy
for every host, 127.0.0.1 included (network.proxy.allow_hijacking_localhost), so a request to
any other origin reaches it too, as an absolute URL or a CONNECT, and is refused. The gate fails
if any request is not a GET of a file in the built tree's SHA256SUMS, if a page step fails, or if
a fetch() from the mock page is not stopped by its CSP (connect-src 'none') before the network.
Nothing leaves this machine: the recorder answers every outside request itself, with 403. A
control navigation to an .invalid host at the end must reach the recorder (and is then set aside),
so a quiet log means the page asked for nothing, not that the recorder was deaf. --shots saves
screenshots of the gate, each view and the landing page.
"""
import hashlib
import http.server
import importlib.util
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location("p00rtal_marionette", HERE / "marionette.py")
mn = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mn)

TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml",
         ".woff2": "font/woff2"}
# Firefox's own background traffic off, and every request through the recorder.
PREFS = {
    "browser.shell.checkDefaultBrowser": False, "network.proxy.type": 1, "network.proxy.share_proxy_settings": True,
    "network.proxy.no_proxies_on": "", "network.proxy.allow_hijacking_localhost": True,
    "network.proxy.socks_remote_dns": True, "network.dns.disablePrefetch": True, "network.prefetch-next": False,
    "network.predictor.enabled": False, "network.http.speculative-parallel-limit": 0,
    "network.captive-portal-service.enabled": False, "network.connectivity-service.enabled": False,
    "network.trr.mode": 5, "browser.safebrowsing.malware.enabled": False, "browser.safebrowsing.phishing.enabled": False,
    "browser.safebrowsing.downloads.enabled": False, "browser.safebrowsing.blockedURIs.enabled": False,
    "app.update.auto": False, "app.update.enabled": False, "app.normandy.enabled": False,
    "datareporting.healthreport.uploadEnabled": False, "datareporting.policy.dataSubmissionEnabled": False,
    "toolkit.telemetry.enabled": False, "dom.push.enabled": False, "extensions.update.enabled": False,
    "extensions.getAddons.cache.enabled": False, "extensions.blocklist.enabled": False, "browser.search.update": False,
    "media.gmp-manager.updateEnabled": False, "browser.region.update.enabled": False, "browser.region.network.url": "",
    "geo.provider.network.url": "", "security.OCSP.enabled": 0, "security.remote_settings.crlite_filters.enabled": False,
    "security.remote_settings.intermediates.enabled": False, "browser.newtabpage.enabled": False,
    "browser.startup.homepage_override.mstone": "ignore", "browser.ping-centre.telemetry": False,
    "services.settings.server": "data:,#remote-settings-off",  # Firefox's remote settings (and their signatures)
}


CANARY = "http://outside-control.invalid/"


def shot(m, folder, name):
    if folder:
        r = m.cmd("WebDriver:TakeScreenshot", {"full": True, "hash": False})
        (folder / f"{name}.png").write_bytes(__import__("base64").b64decode(r["value"]))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Recorder(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port, root, allowed):
        self.root, self.allowed, self.origin = root, allowed, f"127.0.0.1:{port}"
        self.log, self.lock = [], threading.Lock()
        super().__init__(("127.0.0.1", port), Handler)


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def record(self, inside, what):
        with self.server.lock:
            self.server.log.append((inside, f"{self.command} {what}"))

    def outside(self, what):
        self.record(False, what)
        self.send_response(403)
        self.send_header("content-length", "0")
        self.send_header("connection", "close")
        self.end_headers()

    def do_CONNECT(self):
        self.outside(self.path)

    def do_GET(self):
        u = urlsplit(self.path)
        host = u.netloc or self.headers.get("host", "")
        if host != self.server.origin or self.command != "GET":
            return self.outside(self.path)
        path = u.path + ("index.html" if u.path.endswith("/") else "")  # a folder serves its index.html, as a gateway does
        if path not in self.server.allowed:
            return self.outside(self.path)
        self.record(True, path)
        body = (self.server.root / path.lstrip("/")).read_bytes()
        self.send_response(200)
        self.send_header("content-type", TYPES.get(Path(path).suffix, "application/octet-stream"))
        self.send_header("content-length", str(len(body)))
        self.send_header("cache-control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_PUT = do_HEAD = do_OPTIONS = do_DELETE = do_PATCH = do_GET


class Page:
    def __init__(self, m):
        self.m = m

    def js(self, script):
        r = self.m.cmd("WebDriver:ExecuteScript", {"script": script, "args": []})
        return r.get("value") if r else None

    def until(self, script, what, seconds=60):
        t0 = time.time()
        while time.time() - t0 < seconds:
            if self.js(script):
                return
            time.sleep(0.1)
        err = self.js("const w = document.getElementById('warn'); return w ? w.textContent : '';")
        raise SystemExit(f"FAIL page: {what} not seen in {seconds} s {('(the page says: ' + err + ')') if err else ''}")

    def click(self, id_):
        self.until(f"const b = document.getElementById({json.dumps(id_)}); return !!b && !b.disabled;", f"#{id_} enabled", 30)
        self.js(f"document.getElementById({json.dumps(id_)}).click();")

    def set(self, id_, value, event="input"):
        self.js(f"const e = document.getElementById({json.dumps(id_)}); e.value = {json.dumps(value)}; "
                f"e.dispatchEvent(new Event({json.dumps(event)}));")

    def text(self, id_):
        return self.js(f"const e = document.getElementById({json.dumps(id_)}); return e ? e.textContent : null;")

    def activity(self, what, seconds=60):
        self.until(f"return document.getElementById('g-acts').textContent.includes({json.dumps(what)});", f"activity '{what}'", seconds)


def check(cond, what, results):
    results.append(("PASS" if cond else "FAIL", what))
    print(f"{'PASS' if cond else 'FAIL'} | {what}")


def walk(p, base, onion, results, n, shots=None):
    p.m.cmd("WebDriver:Navigate", {"url": f"{base}/app/index.html?speed=max"})
    if n == 1:
        check(p.js("return !document.getElementById('v-gate').hidden && document.getElementById('v-guided').hidden"),
              "the gate shows first, before any of the app", results)
        check(p.text("gate-onion").strip() == onion and onion in p.text("tor-banner"),
              f"banner and gate carry the onion from the repo config, exactly ({onion[:12]}...)", results)
        check("Operations run only over Tor, at the onion address" in p.text("tor-banner"), "the banner says operations run only over Tor", results)
        check(p.js("return [...document.querySelectorAll('a[href^=\"http\"]')].every(a => a.href === 'https://www.torproject.org/download/')"),
              "the only outside link is the Tor Project's download page", results)
        # The CSP stops a fetch before the network: the recorder must not see /csp-probe.
        r = p.m.cmd("WebDriver:ExecuteAsyncScript", {"script": "const done = arguments[arguments.length - 1]; "
                    "fetch('/app/csp-probe').then(() => done('fetched'), (e) => done('refused: ' + e.name));", "args": []})
        check(str(r.get("value", "")).startswith("refused"), f"a fetch() from the mock page is refused by its CSP ({r.get('value')})", results)
    if n == 1:
        shot(p.m, shots, "1-gate")
    p.click("gate-go")
    p.until("return !document.getElementById('v-guided').hidden", "the guided view")
    mock_line = "MOCK: nothing is sent; no chain is touched"
    p.click("g-restore")
    if n == 1:
        check("Never type real words into a mirror" in (p.text("refused") or ""), "restore is refused: never type real words into a mirror", results)
        check(p.js("return document.querySelectorAll('textarea').length === 0"), "no field for words anywhere (0 textareas)", results)
    p.click("g-keys")
    p.until("return document.querySelectorAll('#words li').length === 24", "24 mock words")
    words = p.js("return [...document.querySelectorAll('#words li')].map(l => l.textContent)")
    asked = p.js("return [...document.querySelectorAll('#check .lead')].map(e => Number(e.textContent.match(/\\d+/)[0]))")
    for k in asked:
        p.js(f"document.querySelector('[data-pick=\"{k}:{words[k - 1]}\"]').click();")
    p.until("return !!document.getElementById('g-coins')", "the check of the words")
    p.click("g-coins")
    p.activity("test coins")
    if n == 1:
        p.set("g-amt", "teapot pancake puddle wobble")
        check("Never type real words into a mirror" in (p.text("warn") or "") and p.js("return document.getElementById('g-amt').value === ''"),
              "words typed into an amount are cleared and refused", results)
    p.set("g-amt", "0.01")
    p.click("g-out")
    p.activity("bridge out 0.01000000")
    p.click("g-dir-back")
    p.set("g-amt", "0.002")
    p.click("g-back")
    p.activity("bridge back 0.00200000", 120)
    p.set("g-p-amt", "0.05")
    p.click("g-pgo")
    p.activity("p00l deposit 0.05000000 tzZEC")
    p.set("g-p-asset", "pUSD", "change")
    p.set("g-p-amt", "10")
    p.click("g-pgo")
    p.activity("p00l deposit 10.000000 pUSD")
    p.click("g-pt-send")
    p.set("g-p-amt", "2")
    p.click("g-pgo")
    p.activity("p00l send 2.000000 pUSD")
    p.click("g-pt-withdraw")
    p.set("g-p-amt", "1")
    p.click("g-pgo")
    p.activity("p00l withdraw 1.000000 pUSD")
    p.click("g-pt-swap")
    p.set("g-p-asset", "tzZEC", "change")
    p.set("g-p-amt", "0.01")
    q = p.text("g-p-quote")
    if n == 1:
        check("7.385924 pUSD" in q, f"the desk's quote is the record's: 0.01 tzZEC -> 7.385924 pUSD ({q})", results)
    p.click("g-pgo")
    p.activity("swap 0.01000000 tzZEC for 7.385924 pUSD")
    seen = []
    for view in ("trip", "pools", "explorer", "guided"):
        p.js(f"location.hash = '{view}';")
        p.until(f"return !document.getElementById('v-{view}').hidden", f"the {view} view")
        line = p.js("const l = document.getElementById('mock-line'); const r = l.getBoundingClientRect(); "
                    "return r.height > 0 ? l.textContent : ''")
        seen.append(view if mock_line in line else f"{view} (no MOCK line)")
        if n == 1:
            shot(p.m, shots, f"2-{view}")
    if n == 1:
        check(all("(" not in v for v in seen), f"every screen carries '{mock_line}': gate, {', '.join(seen)}", results)
        steps = p.js("return document.querySelectorAll('#trip-steps .st[data-s=done]').length")
        check(steps == 5, f"advanced round trip: {steps} of 5 steps done", results)
    p.js("location.hash = 'explorer';")
    p.until("return !!document.getElementById('ex-table')", "the explorer's table")
    ex = p.text("ex-body")
    rows = p.js("return document.querySelectorAll('#ex-table tr').length - 1")
    return ex, rows


def main():
    args = sys.argv[1:]
    shots = Path(args[args.index("--shots") + 1]).resolve() if "--shots" in args else None
    if shots:
        shots.mkdir(parents=True, exist_ok=True)
    out = Path(args[args.index("--out") + 1]).resolve() if "--out" in args else Path(tempfile.mkdtemp(prefix="p00r-mock-")) / "mirror"
    if not shutil.which("firefox"):
        raise SystemExit("needs firefox (headless, Marionette)")
    b = subprocess.run([sys.executable, "-I", str(HERE / "build.py"), "--clearnet-mock", "--out", str(out)],
                       capture_output=True, text=True)
    if b.returncode:
        raise SystemExit(b.stdout + b.stderr)
    tree = [l for l in b.stdout.splitlines() if l.startswith(("tree:", "clearnet mock:", "onion:"))]
    print("\n".join(tree))
    onion = next(l.split()[-1] for l in tree if l.startswith("onion:"))
    sums = (out / "SHA256SUMS").read_text().splitlines()
    allowed = {"/" + l.split("  ./", 1)[1] for l in sums} | {"/SHA256SUMS"}

    port, mport = free_port(), free_port()
    rec = Recorder(port, out, allowed)
    threading.Thread(target=rec.serve_forever, daemon=True).start()
    work = Path(tempfile.mkdtemp(prefix="p00r-mock-ff-"))
    prefs = dict(PREFS, **{"marionette.port": mport, "network.proxy.http": "127.0.0.1", "network.proxy.http_port": port,
                           "network.proxy.ssl": "127.0.0.1", "network.proxy.ssl_port": port,
                           "network.proxy.socks": "127.0.0.1", "network.proxy.socks_port": port})
    (work / "user.js").write_text("".join(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n" for k, v in prefs.items()))
    ff = subprocess.Popen(["firefox", "--headless", "--marionette", "--no-remote", "--profile", str(work), "about:blank"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
                          env=dict(os.environ, MOZ_REMOTE_SETTINGS_DEVTOOLS="1"))  # lets services.settings.server hold
    results = []
    t0 = time.time()
    try:
        m = mn.Marionette(mport)
        m.cmd("WebDriver:NewSession", {"capabilities": {"alwaysMatch": {"acceptInsecureCerts": False}}})
        m.cmd("WebDriver:SetTimeouts", {"script": 30000})
        m.cmd("WebDriver:SetWindowRect", {"width": 1280, "height": 1000})
        p = Page(m)
        base = f"http://127.0.0.1:{port}"
        ex1, rows = walk(p, base, onion, results, 1, shots)
        ex2, _ = walk(p, base, onion, results, 2)
        check(ex1 == ex2 and rows > 20, f"deterministic: two walks give the same explorer ({rows} mock transactions, "
              f"sha256 {hashlib.sha256(ex1.encode()).hexdigest()[:16]})", results)
        m.cmd("WebDriver:Navigate", {"url": f"{base}/site/index.html"})
        txt = p.js("return document.body.textContent")
        check("Operations run only over Tor, at the onion address" in txt and onion in txt, "the landing page carries the Tor banner and the onion", results)
        shot(m, shots, "site")
        for page in ("/", "/blackpaper/index.html", "/abstract/index.html", "/papers/index.html", "/tutorial/index.html"):
            m.cmd("WebDriver:Navigate", {"url": base + page})
        time.sleep(3)  # anything late still reaches the recorder
        # The control: a request to another origin must reach the recorder (so the gate can see one).
        try:
            m.cmd("WebDriver:Navigate", {"url": CANARY})
        except RuntimeError:
            pass
        m.cmd("WebDriver:DeleteSession")
    finally:
        try:
            os.killpg(ff.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        ff.wait(timeout=30)
        rec.shutdown()
        shutil.rmtree(work, ignore_errors=True)

    check(any(CANARY in w for _, w in rec.log), f"control: a navigation to {CANARY} reached the recorder", results)
    rec.log = [(ok, w) for ok, w in rec.log if CANARY not in w]
    inside = [w for ok, w in rec.log if ok]
    outside = [w for ok, w in rec.log if not ok]
    files = sorted({w.split(" ", 1)[1] for w in inside})
    print(f"requests: {len(rec.log)} recorded, {len(inside)} to files of the tree ({len(files)} distinct of {len(allowed) - 1}), {len(outside)} anywhere else")
    for f in files:
        print(f"  inside  GET {f}")
    for w in outside:
        print(f"  OUTSIDE {w}")
    check(not outside, "zero requests outside the built tree's static files", results)
    check(not any("csp-probe" in w for _, w in rec.log), "the CSP probe never reached the network", results)
    fails = [w for r, w in results if r == "FAIL"]
    print(json.dumps({"checks": len(results), "failed": len(fails), "requests": len(rec.log), "outside": len(outside),
                      "seconds": round(time.time() - t0, 1), "tree": tree[-1].split()[-1]}))
    if "--out" not in args:
        shutil.rmtree(out.parent, ignore_errors=True)
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
