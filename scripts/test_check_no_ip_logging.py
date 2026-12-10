#!/usr/bin/env python3
"""Tests for scripts/check-no-ip-logging.py. Stdlib only:  python3 -I scripts/test_check_no_ip_logging.py"""

import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "check-no-ip-logging.py"
sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location("check_no_ip_logging", SCRIPT)
g = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(g)


def rules(rel, text):
    return [rid for _, rid, _ in g.check_text(rel, text)]


class SourceRules(unittest.TestCase):
    def test_peer_address_apis(self):
        for rel, src in [
            ("a.rs", "let ip = req.remote_addr();"),
            ("a.rs", "let a = stream.peer_addr()?;"),
            ("a.rs", "app.into_make_service_with_connect_info::<SocketAddr>()"),
            ("a.rs", "async fn h(ConnectInfo(addr): ConnectInfo<SocketAddr>) {}"),
            ("a.py", "ip = self.client_address[0]"),
            ("a.py", "who = self.address_string()"),
            ("a.py", "ip = request.remote_addr"),
            ("a.js", "const ip = req.socket.remoteAddress;"),
            ("a.js", "limiter.key(req.ip)"),
            ("a.go", "log.Println(r.RemoteAddr)"),
        ]:
            self.assertIn("peer-address", rules(rel, src), src)

    def test_forwarded_headers(self):
        for src in ['h.get("X-Forwarded-For")', "headers['x-real-ip']", "md.Get(\"cf-connecting-ip\")",
                    "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;", 'r.header("Forwarded")',
                    "True-Client-IP", "$http_x_forwarded_for"]:
            self.assertIn("forwarded-header", rules("a.rs", src), src)
        self.assertEqual(rules("a.rs", "// forwarded to the recipient"), [])

    def test_accept_binding(self):
        self.assertIn("accept-addr", rules("a.rs", "let (sock, addr) = listener.accept().await?;"))
        self.assertIn("accept-addr", rules("a.rs", "let Ok((sock, peer)) = l.accept() else { continue };"))
        self.assertIn("accept-addr", rules("a.py", "conn, addr = srv.accept()"))
        self.assertEqual(rules("a.rs", "let Ok((sock, _)) = l.accept().await else { continue };"), [])
        self.assertEqual(rules("a.py", "conn, _ = srv.accept()"), [])

    def test_log_fields(self):
        self.assertIn("log-field", rules("a.rs", 'tracing::info!(peer = %addr, "connected");'))
        self.assertIn("log-field", rules("a.rs", 'warn!(remote_addr = ?a, "refused");'))
        self.assertEqual(rules("a.rs", 'info!(height = h, "new tip");'), [])

    def test_python_handlers(self):
        bad = "import http.server\nclass H(http.server.BaseHTTPRequestHandler):\n    def do_GET(self): pass\n"
        self.assertIn("py-access-log", rules("srv.py", bad))
        good = bad + "    def log_message(self, *a):\n        pass\n"
        self.assertEqual(rules("srv.py", good), [])
        self.assertIn("py-access-log", rules("serve.sh", "python3 -m http.server 8000"))

    def test_our_code_is_clean(self):
        # The patterns our services use: no peer address, a discarded accept() address, redacted logs.
        for rel, src in [
            ("a.rs", "let Ok(mut req) = server.recv() else { return };\nlet url = req.url().to_string();"),
            ("a.rs", "let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, port));"),
            ("a.rs", 'println!("{t} [{name}] {}", net::redact(msg));'),
            ("a.py", "s = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)"),
        ]:
            self.assertEqual(rules(rel, src), [], src)


class ConfigRules(unittest.TestCase):
    ZEBRAD = '[network]\nnetwork = "Testnet"\nlisten_addr = "0.0.0.0:18233"\n{extra}\n[rpc]\nlisten_addr = "127.0.0.1:18232"\n'

    def test_zebrad_peer_cache(self):
        self.assertIn("zebrad-peer-cache", rules("zebrad.toml", self.ZEBRAD.format(extra="")))
        self.assertIn("zebrad-peer-cache", rules("zebrad.toml", self.ZEBRAD.format(extra='cache_dir = "/var/cache/peers"')))
        self.assertEqual(rules("zebrad.toml", self.ZEBRAD.format(extra="cache_dir = false")), [])
        self.assertEqual(rules("zebrad.toml.tmpl", self.ZEBRAD.format(extra="cache_dir = false  # no peers on disk")), [])
        # [state] cache_dir is the chain state, not the peer cache.
        self.assertIn("zebrad-peer-cache", rules("zebrad.toml", self.ZEBRAD.format(extra="") + '[state]\ncache_dir = false\n'))

    def test_zebrad_heredoc_in_a_script(self):
        sh = "cat >z.toml <<EOF\n" + self.ZEBRAD.format(extra="") + "EOF\n"
        self.assertIn("zebrad-peer-cache", rules("run.sh", sh))
        self.assertEqual(rules("run.sh", sh.replace("18233\"\n", "18233\"\ncache_dir = false\n", 1)), [])
        self.assertEqual(rules("other.toml", "[network]\nretries = 3\n"), [], "not a zebrad config")

    def test_light_server_and_tor(self):
        self.assertIn("grpc-logging", rules("compose.yaml", 'command: ["--grpc-logging-insecure", "--log-file", "/dev/stdout"]'))
        self.assertEqual(rules("compose.yaml", 'command: ["--no-tls-very-insecure", "--log-file", "/dev/stdout"]'), [])
        self.assertIn("tor-safelogging", rules("torrc", "SafeLogging 0"))
        self.assertIn("tor-safelogging", rules("torrc", "SafeLogging relay"))
        self.assertEqual(rules("torrc", "SafeLogging 1\nLog notice stderr"), [])

    def test_proxies(self):
        self.assertIn("access-log", rules("nginx.conf", "    access_log /var/log/nginx/access.log;"))
        self.assertIn("access-log", rules("site.conf", "log_format main '$remote_addr - $request';"))
        self.assertEqual(rules("site.conf", "    access_log off;\n    error_log /dev/null crit;"), [])
        self.assertIn("caddy-logs", rules("Caddyfile", "example.org {\n\treverse_proxy 127.0.0.1:8610\n}\n"))
        self.assertNotIn("caddy-logs", rules("Caddyfile", "{\n\tlog {\n\t\toutput discard\n\t}\n}\nexample.org {\n\treverse_proxy 127.0.0.1:8610\n}\n"))

    def test_markdown_scans_fences_only(self):
        prose = "Never trust X-Forwarded-For; zebrad's [network] cache_dir must be false.\n"
        self.assertEqual(rules("an internal record", prose), [])
        fence = prose + "```toml\n" + self.ZEBRAD.format(extra="") + "```\n"
        self.assertEqual(rules("an internal record", fence), ["zebrad-peer-cache"])
        self.assertEqual(rules("an internal record", "```sh\ncurl -H 'X-Forwarded-For: 1.2.3.4' http://x\n```\n"), [],
                         "header names in doc examples are prose")


class Allowlist(unittest.TestCase):
    def test_marker_with_reason(self):
        src = "// no-ip-ok: in-memory limiter, keyed per IP for 60 s, never logged\nlet k = req.remote_addr();"
        self.assertEqual(rules("a.rs", src), [])
        self.assertEqual(rules("a.rs", "let k = req.remote_addr(); // no-ip-ok: in memory, 60 s TTL only"), [])

    def test_marker_needs_a_reason(self):
        self.assertIn("peer-address", rules("a.rs", "let k = req.remote_addr(); // no-ip-ok: ok"))

    def test_marker_covers_one_line(self):
        src = "// no-ip-ok: in-memory limiter keyed per IP\nlet a = s.peer_addr();\nlet b = s.peer_addr();"
        self.assertEqual([l for l, _, _ in g.check_text("a.rs", src)], [3])


class Scope(unittest.TestCase):
    def test_in_scope(self):
        for rel in ["crates/p00r-faucet/src/server/mod.rs", "sim/compose.yaml", "infra/signup/torrc",
                    "infra/zcash-private/config/zebrad.toml.tmpl", "an internal record", "infra/proxy/Caddyfile"]:
            self.assertTrue(g.in_scope(rel), rel)
        for rel in ["web/docs/index.html", "crates/x/target/debug/build.rs",
                    "scripts/check-no-ip-logging.py", "web/brand/fonts/a.woff2", "sim/ledger/tests.jsonl"]:
            self.assertFalse(g.in_scope(rel), rel)

    def test_the_repository_is_clean(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = g.main([])
        self.assertEqual(rc, 0, out.getvalue())


class Staged(unittest.TestCase):
    """--staged checks the index, not the working tree (what the pre-commit hook needs)."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp(prefix="noip-"))
        (self.d / "scripts").mkdir()
        shutil.copy(SCRIPT, self.d / "scripts" / SCRIPT.name)
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
        self.git = lambda *a: subprocess.run(["git", *a], cwd=self.d, env=env, capture_output=True, check=True)
        self.git("init", "-q")

    def tearDown(self):
        shutil.rmtree(self.d)

    def run_staged(self):
        r = subprocess.run([sys.executable, "-I", str(self.d / "scripts" / SCRIPT.name), "--staged"],
                           cwd=self.d, capture_output=True, text=True)
        return r.returncode, r.stdout

    def test_staged_content_decides(self):
        f = self.d / "srv.rs"
        f.write_text("fn h(r: &Request) { log(r.remote_addr()); }\n")
        self.git("add", "srv.rs")
        rc, out = self.run_staged()
        self.assertEqual(rc, 1, out)
        self.assertIn("srv.rs:1: [peer-address]", out)
        f.write_text("fn h(r: &Request) { log(r.url()); }\n")
        rc, _ = self.run_staged()
        self.assertEqual(rc, 1, "the working tree is fixed, the index is not")
        self.git("add", "srv.rs")
        rc, out = self.run_staged()
        self.assertEqual(rc, 0, out)

    def test_nothing_staged(self):
        rc, out = self.run_staged()
        self.assertEqual(rc, 0, out)
        self.assertIn("checked 0 files", out)


class BrowserStorage(unittest.TestCase):
    """R-a: nothing is stored in the browser, no cookie is set."""

    def test_writes_and_cookies_are_refused(self):
        for rel, src in [
            ("web/app/a.js", 'document.cookie = "seen=1";'),
            ("web/app/a.js", "localStorage.setItem('k', v);"),
            ("web/app/a.js", "sessionStorage.last = route;"),
            ("web/app/a.js", "localStorage['k'] = v;"),
            ("web/app/a.js", "const db = indexedDB.open('notes', 1);"),
            ("web/app/a.js", "await caches.open('v1');"),
            ("web/app/a.js", "navigator.serviceWorker.register('/sw.js');"),
            ("web/app/a.js", "await cookieStore.set('k', 'v');"),
            ("web/app/index.html", "<script>localStorage.setItem('a', 1)</script>"),
            ("a.rs", '.with_header(h("Set-Cookie", "sid=1; HttpOnly"))'),
            ("a.py", 'self.send_header("Set-Cookie", "a=b")'),
            ("Caddyfile", '{\n\tlog {\n\t\toutput discard\n\t}\n}\n:80 {\n\theader Set-Cookie "a=b"\n}\n'),
        ]:
            self.assertIn("browser-storage", rules(rel, src), src)

    def test_reads_and_lists_of_names_pass(self):
        for rel, src in [
            ("web/app/a.js", "let stored = localStorage.length + sessionStorage.length + document.cookie.length;"),
            ("web/app/a.js", "if (document.cookie === '') ok();"),
            ("web/app/build.py", 'for api in ("localStorage.setItem", "document.cookie =", "indexedDB.open"):'),
        ]:
            self.assertEqual(rules(rel, src), [], src)


class PerRequest(unittest.TestCase):
    """R-b in code (the manifest half is in Manifests)."""

    def test_request_ids_and_tracing_refused(self):
        for src in ["let request_id = new_id();", "app.layer(TraceLayer::new_for_http())",
                    'h.insert("x-request-id", id);', "use opentelemetry_otlp::WithExportConfig;", "span_id = s.id"]:
            self.assertIn("per-request-record", rules("a.rs", src), src)
        self.assertEqual(rules("a.rs", 'let body = json!({"jsonrpc": "2.0", "id": 1});'), [])


class Analytics(unittest.TestCase):
    """R-c: no analytics or crash reporter, no CSP that lets one in."""

    def test_sdks_and_hosts(self):
        for rel, src in [
            ("web/app/a.js", 'import * as Sentry from "@sentry/browser";'),
            ("web/site/index.html", '<script defer data-domain="x" src="https://plausible.io/js/script.js"></script>'),
            ("web/site/index.html", '<script src="//cdn.example.org/lib.js"></script>'),
            ("web/site/index.html", '<link href="https://fonts.googleapis.com/css2?family=X" rel="stylesheet">'),
            ("crates/x/Cargo.toml", 'sentry = "0.34"'),
            ("web/app/a.js", "gtag('config', 'G-XXXX');"),
            ("web/app/a.js", "posthog.capture('open')"),
            ("web/app/package.json", '"dependencies": {"@datadog/browser-rum": "5.0.0"}'),
        ]:
            self.assertIn("analytics", rules(rel, src), src)
        for src in ["// seen as ReentrancySentryOOG on a 5 KB claim", "def implausible(runs):", "waves = amplitude * 2"]:
            self.assertEqual(rules("a.py", src), [], src)

    def test_csp(self):
        for src in ["<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; connect-src 'self' https://o1.ingest.sentry.io\">",
                    "<meta http-equiv=\"Content-Security-Policy\" content=\"script-src *\">",
                    "<meta http-equiv=\"Content-Security-Policy\" content=\"connect-src https:\">",
                    "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; report-uri /csp\">",
                    "<meta http-equiv=\"Content-Security-Policy\" content=\"img-src stats.example.com\">"]:
            self.assertIn("analytics", rules("web/x/index.html", src), src)
        for src in ["<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'sha256-VrXg+5uC='; "
                    "img-src data:; font-src data:; script-src 'none'; connect-src 'self'; worker-src blob:; base-uri 'none'\">",
                    "CSP = \"default-src 'none'; connect-src 'self' http://127.0.0.1:8545; frame-ancestors 'none'\"",
                    "- The policy (CSP) is the design's with `style-src 'self'` (one stylesheet file) and no",
                    'f"default-src \'none\'; style-src {csp_hash(CSS)}; script-src {scripts}; "']:
            self.assertEqual(rules("web/x/build.py", src), [], src)


class Fingerprints(unittest.TestCase):
    """R-d: no fingerprint header read on a server, no fingerprintable API read in a page."""

    def test_server_reads_refused(self):
        for rel, src in [
            ("a.rs", 'let ua = req.headers().get("user-agent");'),
            ("a.rs", "let l = headers.get(header::ACCEPT_LANGUAGE);"),
            ("a.py", "ua = self.headers.get('User-Agent')"),
            ("a.py", "ua = self.headers['User-Agent']"),
            ("a.py", "ua = environ['HTTP_USER_AGENT']"),
            ("a.go", 'hints := r.Header.Get("Sec-CH-UA-Platform")'),
            ("a.js", "const dnt = req.header('DNT');"),
            ("Caddyfile", "{\n\tlog {\n\t\toutput discard\n\t}\n}\n:80 {\n\trespond \"{http.request.header.User-Agent}\"\n}\n"),
        ]:
            self.assertIn("fingerprint-header", rules(rel, src), src)

    def test_setting_a_generic_user_agent_passes(self):
        for rel, src in [
            ("a.py", 'req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})'),
            ("a.rs", 'agent.get(url).header("User-Agent", "volume-feed/0.1").call()?'),
            ("a.py", 'hdr["User-Agent"] = USER_AGENT'),
        ]:
            self.assertEqual(rules(rel, src), [], src)

    def test_page_apis(self):
        for src in ["report({how: navigator.userAgent})", "const w = screen.width;",
                    "const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;", "c.toDataURL()",
                    "const n = navigator.hardwareConcurrency;", "new AudioContext()"]:
            self.assertIn("fingerprint-header", rules("web/app/app.js", src), src)
        self.assertEqual(rules("web/sdk-test/app.js", "how: navigator.userAgent"), [], "a test page is not served")
        self.assertEqual(rules("crates/p00r-zweb/bench/worker.js", "ua: navigator.userAgent"), [], "a bench is not served")
        self.assertEqual(rules("tools/a.py", "ts = time.time()"), [])


class ProxyHeaders(unittest.TestCase):
    """R-d at the proxy: every reverse_proxy deletes the R1a route's nine headers."""

    HEAD = "{\n\tlog {\n\t\toutput discard\n\t}\n}\n:8080 {\n"

    def caddy(self, body):
        return self.HEAD + body + "}\n"

    def test_every_header_deleted(self):
        full = "".join(f"\t\theader_up -{h}\n" for h in g.PROXY_STRIP)
        self.assertEqual(rules("Caddyfile", self.caddy("\treverse_proxy up:1 {\n" + full + "\t}\n")), [])
        some = "\t\theader_up -X-Forwarded-For\n\t\theader_up -X-Real-IP\n"
        self.assertIn("proxy-headers", rules("Caddyfile", self.caddy("\treverse_proxy fau:8610 {\n" + some + "\t}\n")))
        self.assertIn("proxy-headers", rules("Caddyfile", self.caddy("\treverse_proxy 127.0.0.1:8610\n")))
        self.assertIn("proxy-headers", rules("site.caddy", self.caddy("\treverse_proxy up:1 {\n" + full.replace("\t\theader_up -Via\n", "") + "\t}\n")))

    def test_the_set_is_the_rehearsal_routes(self):
        # Every proxied route deletes the nine address headers plus the browser's User-Agent and
        # Accept-Language (DESIGN-beta-data-v0.1.md §2.1; infra/rehearsal/test_gate.py checks the same).
        text = (g.ROOT / "infra/rehearsal/config/Caddyfile").read_text()
        want = {h.lower() for h in g.PROXY_STRIP} | {"user-agent", "accept-language"}
        routes = ("fau:8610", "unix//run/p00r-intent/intent.sock", "unix//run/p00r-poolrelay/poolrelay.sock",
                  "unix//run/p00r-swapdesk/swapdesk.sock", "unix//run/p00r-standin/exit.sock", "web-rpc:8545", "web-zc:28938")
        proxies = [l.split()[1] for l in text.splitlines() if l.strip().startswith("reverse_proxy ")]
        self.assertEqual(sorted(proxies), sorted(routes))
        for route in routes:
            block = text.split("reverse_proxy " + route + " {", 1)[1].split("}", 1)[0]
            deleted = {l.split("-", 1)[1].split()[0].lower() for l in block.splitlines() if "header_up -" in l}
            self.assertEqual(deleted, want, route)


def manifest(**over):
    m = {"manifest": "p00rtal-dataset/1", "name": "x", "status": "designed", "record": "p00rtal-x/1", "where": "EXP",
         "writers": [], "row": "one key's day", "row_kind": "key-day", "id_side": "worker",
         "grain": {"time": "1d", "amount": "none"}, "retention": {"rule": "beta plus 30 days", "days": 60},
         "readers": ["maintainers"], "publication": {"rule": "aggregates", "k": 10}, "sealed": False,
         "fields": [{"name": "day", "type": "day", "side": "worker", "role": "time", "grain": "1d"},
                    {"name": "worker_key", "type": "addr", "side": "worker", "role": "id"},
                    {"name": "restarts", "type": "u32", "side": "worker", "role": "measure"}],
         "join_exception": None}
    m.update(over)
    return m


def mrules(m, rel="data/manifest/x.json"):
    return [rid for _, rid, _ in g.check_manifest(rel, json.dumps(m, indent=1))[0]]


def plus(m, *fields):
    return {**m, "fields": m["fields"] + list(fields)}


class Manifests(unittest.TestCase):
    """The manifest format, R-b on schemas and R-e, the join guard."""

    def test_a_good_manifest_passes(self):
        self.assertEqual(mrules(manifest()), [])

    def test_format(self):
        self.assertIn("manifest", mrules(manifest(name="y")))
        self.assertIn("manifest", mrules(manifest(colour="blue")))
        self.assertIn("manifest", mrules({k: v for k, v in manifest().items() if k != "readers"}))
        self.assertIn("manifest", mrules(manifest(publication={"rule": "aggregates", "k": 5})), "k >= 10 (F28, Q3)")
        self.assertIn("manifest", mrules(manifest(status="built", writers=["no/such/file.rs"])))
        self.assertIn("manifest", mrules(manifest(id_side="neither")), "id_side must match the id fields")
        self.assertIn("manifest", mrules(plus(manifest(), {"name": "z", "type": "u64", "side": "mars", "role": "id"})))
        self.assertIn("manifest", mrules("[1]" and manifest(fields=[{"name": "a", "type": "u64", "side": "neutral", "role": "measure", "colour": 1}])))

    def test_per_request_rows_and_ids(self):
        self.assertIn("per-request-record", mrules(manifest(row_kind="request")))
        self.assertIn("per-request-record", mrules(manifest(row_kind="session")))
        self.assertIn("per-request-record", mrules(plus(manifest(), {"name": "request_id", "type": "h32", "side": "neutral", "role": "label"})))
        self.assertIn("per-request-record", mrules(plus(manifest(), {"name": "traceId", "type": "h32", "side": "neutral", "role": "label"})))

    def test_never_collected_fields(self):
        for n in ("ip", "client_ip", "user_agent", "Accept-Language", "cookie", "email", "device_model", "time_zone"):
            self.assertIn("never-collected", mrules(plus(manifest(), {"name": n, "type": "str", "side": "neutral", "role": "label"})), n)

    def test_join_guard_refuses_both_sides(self):
        zc_id = {"name": "txid", "type": "h32", "side": "zcash", "role": "id"}
        self.assertIn("join-guard", mrules(plus(manifest(id_side="both"), zc_id)), "worker key + Zcash txid")
        evm = manifest(id_side="both", fields=[{"name": "fill_id", "type": "u64", "side": "evm", "role": "id"}, zc_id])
        self.assertIn("join-guard", mrules(evm), "EVM fill + Zcash txid")

    def test_join_guard_zcash_time(self):
        fine = {"name": "mined", "type": "time", "side": "zcash", "role": "time", "grain": "exact"}
        self.assertIn("join-guard", mrules(plus(manifest(), fine)))
        self.assertIn("join-guard", mrules(plus(manifest(), {**fine, "role": "chain", "grain": "block"})))
        self.assertIn("join-guard", mrules(plus(manifest(), {**fine, "grain": "minute"})))
        self.assertEqual(mrules(plus(manifest(), {**fine, "grain": "1h"})), [], "1 h is coarse enough")
        self.assertEqual(mrules(plus(manifest(), {**fine, "grain": "1d"})), [])
        no_key = manifest(id_side="neither", fields=[fine, {"name": "n", "type": "u32", "side": "zcash", "role": "measure"}])
        self.assertEqual(mrules(no_key), [], "a Zcash time with no EVM identifier is the chain's own data")

    def test_join_exception_must_be_bounded_and_unpublished(self):
        zc_id = {"name": "txid", "type": "h32", "side": "zcash", "role": "id"}
        reason = {"reason": "the LP must answer a dispute with the payment's opening"}
        base = plus(manifest(id_side="both", publication={"rule": "never", "k": None}, readers=["operator"]), zc_id)
        self.assertIn("join-guard", mrules({**base, "join_exception": reason}), "unsealed: needs sealing or a gap")
        ok = {**base, "join_exception": reason, "sealed": True}
        self.assertEqual(mrules(ok), [])
        self.assertIn("join-guard", mrules({**ok, "retention": {"rule": "forever", "days": None}}))
        self.assertIn("join-guard", mrules({**ok, "publication": {"rule": "committed", "k": None}}))
        self.assertIn("join-guard", mrules({**ok, "readers": ["everyone"]}))
        self.assertIn("join-guard", mrules({**ok, "join_exception": {"reason": "needed"}}), "a reason of 12+ characters")
        gap = {**ok, "sealed": False, "retention": {"rule": "never pruned", "days": None},
               "gaps": [{"what": "unsealed and never pruned", "roadmap": "BD1 row"}]}
        findings, notes = g.check_manifest("data/manifest/x.json", json.dumps(gap))
        self.assertEqual(findings, [])
        self.assertTrue(any("[gap] unsealed" in n for n in notes) and any("[join exception]" in n for n in notes), notes)
        self.assertIn("manifest", mrules({**gap, "gaps": [{"what": "no roadmap"}]}))
        self.assertIn("manifest", mrules(manifest(join_exception=reason)), "an exception with nothing to excuse")

    def test_the_repository_manifests(self):
        found = {}
        for p in sorted((g.ROOT / "data/manifest").glob("*.json")):
            rel = p.relative_to(g.ROOT).as_posix()
            findings, notes = g.check_manifest(rel, p.read_text())
            self.assertEqual(findings, [], rel)
            found[p.stem] = notes
        for name in ("run-ledger", "test-ledger", "faucet-caps-ledger", "faucet-invite-store", "signup-queue",
                     "lp-journal", "lp-paid-book", "lp-payment-store", "price-poll-raw", "price-poll-summary",
                     "evm-event", "zc-block", "worker-day", "counter-hour", "bug-report", "points", "checkin",
                     "claim-kits", "dispute-responses", "fronter-openings", "front-offers"):
            self.assertIn(name, found)
        # BD1p and BD1q closed every recorded gap: the stores that hold both sides are sealed and pruned.
        # One gap since, by design: the rehearsal's test-only audit view (L-28b), plain at rest on
        # a local chain only (the worker refuses it on every other chain id).
        gaps = {k: [n for n in v if "[gap]" in n] for k, v in found.items() if any("[gap]" in n for n in v)}
        self.assertEqual(set(gaps), {"rehearsal-audit-view"})
        self.assertIn("local chain", gaps["rehearsal-audit-view"][0])
        for name in ("lp-paid-book", "lp-payment-store", "claim-kits", "front-offers"):
            self.assertTrue(any("[join exception]" in n for n in found[name]), name)
        self.assertEqual(found["run-ledger"], [], "the run ledger holds no identifier of anyone")


class JoinGuardCode(unittest.TestCase):
    """R-e in code: one record literal with keys from both sides."""

    EX = {"data/manifest/m.json": manifest(status="built", writers=["w.rs"], id_side="both",
                                           publication={"rule": "never", "k": None}, readers=["operator"], sealed=True,
                                           join_exception={"reason": "a dispute needs the opening"},
                                           fields=[{"name": "fillId", "type": "u64", "side": "evm", "role": "id"},
                                                   {"name": "txid", "type": "h32", "side": "zcash", "role": "id"}])}

    def jr(self, rel, src, ms=None):
        return [rid for _, rid, _ in g.check_text(rel, src, {} if ms is None else ms)]

    def test_mixed_records_refused(self):
        for rel, src in [
            ("a.rs", 'ctx.note("pay-alert", json!({"fill": id.to_string(), "txid": rec.txid}));'),
            ("a.rs", 'serde_json::json!({\n    "fillId": f.to_string(),\n    "lane": 1,\n    "opening": o,\n})'),
            ("a.rs", "let p = Paid {\n    fill_id: U256::from(7),\n    txid: t,\n};"),
            ("a.py", 'row = {\n    "order_id": o,\n    "zc_height": h,\n}'),
            ("a.js", "const r = { filler: a, nullifier: nf };"),
        ]:
            self.assertIn("join-guard", self.jr(rel, src), src)

    def test_one_side_and_signatures_pass(self):
        for rel, src in [
            ("a.rs", 'json!({"fill": id, "lane": 1, "checkpoint": c})'),
            ("a.rs", "fn pay(fill: &FillView, to: ZAddress, memo: [u8; 512]) -> Pczt {"),
            ("a.rs", 'json!({"v": 1, "workerKey": k, "commitment": c})'),
            ("a.py", 'row = {"height": h, "txid": t}'),
        ]:
            self.assertEqual(self.jr(rel, src), [], src)

    def test_a_declared_writer_is_covered(self):
        src = 'json!({"fillId": id, "txid": t})'
        self.assertEqual(self.jr("w.rs", src, self.EX), [])
        self.assertIn("join-guard", self.jr("other.rs", src, self.EX), "not a declared writer")
        self.assertIn("join-guard", self.jr("w.rs", 'json!({"fillId": id, "opening": o})', self.EX), "opening is not declared")
        self.assertEqual(self.jr("a.rs", '// no-ip-ok: a size model, nothing is written\nlet j = json!({"fill": 1, "txid": t});'), [])


class Reviewed(unittest.TestCase):
    """The reviewed list: a listed finding prints as REVIEWED; a stale entry is a finding."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp(prefix="noip-rev-"))
        (self.d / "scripts").mkdir()
        shutil.copy(SCRIPT, self.d / "scripts" / SCRIPT.name)
        (self.d / "scripts" / "check-no-ip-reviewed.json").write_text(json.dumps({"reviewed": [
            {"file": "Caddyfile", "rule": "proxy-headers", "line_has": "reverse_proxy fau:8610", "status": "open", "why": "test"}]}))

    def tearDown(self):
        shutil.rmtree(self.d)

    def run_on(self, caddy):
        (self.d / "Caddyfile").write_text("{\n\tlog {\n\t\toutput discard\n\t}\n}\n:80 {\n" + caddy + "}\n")
        r = subprocess.run([sys.executable, "-I", str(self.d / "scripts" / SCRIPT.name), "Caddyfile"],
                           cwd=self.d, capture_output=True, text=True)
        return r.returncode, r.stdout

    def test_listed_then_stale(self):
        rc, out = self.run_on("\treverse_proxy fau:8610\n")
        self.assertEqual(rc, 0, out)
        self.assertIn("REVIEWED (open) Caddyfile:7: [proxy-headers]", out)
        rc, out = self.run_on("\treverse_proxy other:1\n")
        self.assertEqual(rc, 1, "a different proxy is not covered")
        rc, out = self.run_on("\trespond 404\n")
        self.assertEqual(rc, 1, out)
        self.assertIn("[reviewed-stale]", out)


class Logs(unittest.TestCase):
    def scan(self, text, *args):
        p = Path(tempfile.mkdtemp(prefix="noip-logs-")) / "x.log"
        p.write_text(text)
        out = io.StringIO()
        with redirect_stdout(out):
            rc = g.scan_logs([str(p), *args])
        shutil.rmtree(p.parent)
        return rc, out.getvalue()

    def test_finds_and_masks(self):
        rc, out = self.scan("inbound from 203.0.113.7:51234\npeer [2001:db8::7]:8233 ok\nagain 203.0.113.7\n")
        self.assertEqual(rc, 1)
        self.assertIn("FOUND 203.x.x.x (", out)
        self.assertIn("x2", out)
        self.assertIn("FOUND 2001:…", out)
        self.assertNotIn("203.0.113.7", out, "the report itself must not print the address")

    def test_ignores_what_is_not_a_peer(self):
        text = ("listening on 0.0.0.0:18233 and 127.0.0.1:18232 [::1]:80 [::]:443\n"
                "tor 0.4.9.11 zebrad 7.1.0 lighthouse v8.0.1.2 at 12:34:56 std::io::Error\n"
                "candidate v4redacted:8233 dropped, <ip> and [scrubbed]\n")
        rc, out = self.scan(text)
        self.assertEqual(rc, 0, out)
        self.assertIn("3 redacted markers", out)

    def test_allow_cidr(self):
        rc, out = self.scan("validator at 10.89.0.2:28232\n", "--allow", "10.89.0.0/16")
        self.assertEqual(rc, 0, out)
        rc, _ = self.scan("validator at 10.90.0.2:28232\n", "--allow", "10.89.0.0/16")
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
