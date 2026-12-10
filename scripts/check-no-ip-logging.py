#!/usr/bin/env python3
"""Refuse code and configs that would record a peer's or a client's IP address. Stdlib only.
The rule and what each component keeps: an internal record.

    python3 -I scripts/check-no-ip-logging.py              # every tracked file in scope
    python3 -I scripts/check-no-ip-logging.py --staged     # staged versions of staged files (pre-commit)
    python3 -I scripts/check-no-ip-logging.py FILE ...     # these files
    podman logs X 2>&1 | python3 -I scripts/check-no-ip-logging.py --logs [--allow CIDR ...] [FILE ...]

Source and config rules (what each catches):
- peer-address: APIs that hand over a peer's address (peer_addr, remote_addr, getpeername,
  ConnectInfo, client_address, address_string, REMOTE_ADDR, remoteAddress, req.ip, ...).
- forwarded-header: headers that carry a client's IP (X-Forwarded-For, X-Real-IP, Forwarded,
  CF-Connecting-IP, True-Client-IP, ...), in any spelling.
- accept-addr: binding the peer address that accept() returns (`let (s, addr) = l.accept()`).
- log-field: a log or tracing macro with an addr/ip/peer/remote/client field.
- py-access-log: a Python http.server handler with no log_message override (the stdlib default
  prints every client's IP to stderr), or `python3 -m http.server`.
- zebrad-peer-cache: a zebrad config whose [network] has no `cache_dir = false` (zebrad then
  writes its peers' IPs to disk).
- grpc-logging: lightwalletd's --grpc-logging-insecure (logs every caller's IP).
- tor-safelogging: a torrc with SafeLogging 0 or relay.
- access-log: an nginx/Apache access log that is not off, or a log format with the client
  address.
- caddy-logs: a Caddyfile without `output discard` (Caddy's error log carries remote_ip).

Beta data rules (roadmap BD1a, an internal record §2.3):
- browser-storage (R-a): `Set-Cookie` anywhere in code or configs; writes to localStorage,
  sessionStorage, document.cookie, cookieStore, IndexedDB, the Cache API or a service worker.
- per-request-record (R-b): a dataset manifest whose row is a request, call, visit or session, or
  with a request, session, trace or span id field; in code, request/session/trace ids and
  tracing exporters (TraceLayer, OpenTelemetry).
- analytics (R-c): analytics and crash-reporting SDKs, hosts and third-party scripts or fonts; a
  Content-Security-Policy that allows any host, scheme or wildcard source, or names a report-uri
  or report-to endpoint.
- fingerprint-header (R-d): server code reading User-Agent, Accept-Language, Sec-CH-UA* or DNT;
  served page code reading fingerprintable APIs (navigator.userAgent, screen size, time zone,
  canvas, audio, battery, devices).
- proxy-headers (R-d): a Caddyfile `reverse_proxy` that does not delete every header of
  PROXY_STRIP (the set the rehearsal's /intent/ and /rpc routes delete).
- join-guard (R-e): a manifest whose identifiers mix the EVM side (evm or worker) with the
  Zcash side, or put an EVM identifier next to a Zcash time finer than 1 h, without a bounded,
  never-published exception; code whose one record literal (json!, dict, struct, object)
  holds an EVM key and a Zcash key, unless the file is a declared writer of a manifest with
  an exception that lists those fields.
- never-collected, manifest: a manifest field from the never-collected list (IP, user agent,
  cookie, contact, ...); a manifest that is malformed or inconsistent.
Manifests live in data/manifest/*.json (format: DESIGN-beta-data-v0.1.md §2.3). Their `gaps`
print as NOTE lines, never as findings. Findings that were reviewed and are either accepted or
waiting on a fix outside scripts/ are listed in scripts/check-no-ip-reviewed.json and print as
REVIEWED; an entry that no longer matches anything is itself a finding (stale).

A justified in-memory use is allowed by a marker on the same line or the line above:
`no-ip-ok: <reason of 12+ characters>` (e.g. a rate limiter keyed in memory with a TTL). Exit 1
on any finding.

--logs reads runtime logs (stdin or files) and reports every IPv4/IPv6 literal that is not
loopback, unspecified or in an --allow CIDR, masked, with counts. Redacted forms (zebrad's
`v4redacted:8233`, tor's `[scrubbed]`, our `<ip>`/`<redacted>`) are counted separately.
"""

import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SELF = {"scripts/check-no-ip-logging.py", "scripts/test_check_no_ip_logging.py"}
SKIP_DIRS = ("web/docs/", "node_modules/", "target/", ".git/")
CODE = {".rs", ".py", ".go", ".js", ".mjs", ".cjs", ".ts", ".sh", ".bash", ".kt", ".java", ".swift", ".c", ".h"}
CONF = {".toml", ".tmpl", ".yaml", ".yml", ".conf", ".service", ".socket", ".container", ".nginx", ".caddy",
        ".ini", ".env", ".example"}
NAMES = re.compile(r"^(Caddyfile.*|torrc.*|Containerfile.*|Dockerfile.*|nginx.*\.conf|.*\.caddyfile)$", re.I)
MARK = re.compile(r"no-ip-ok:\s*(\S.{11,})")
MANIFEST_DIR = "data/manifest/"
REVIEWED = "scripts/check-no-ip-reviewed.json"

LINE_RULES = [
    ("peer-address", re.compile(
        r"\b(peer_addr|remote_addr|getpeername|client_address|address_string|remote_ip|client_ip|peer_ip|real_ip"
        r"|REMOTE_ADDR|remoteAddress|RemoteAddr|ConnectInfo|connect_info|into_make_service_with_connect_info)\b"
        r"|\breq(uest)?\.(ip|ips|client\.host)\b"),
     "reads a peer's address"),
    ("forwarded-header", re.compile(
        r"x[-_]forwarded[-_]for|x[-_]real[-_]ip|cf[-_]connecting[-_]ip|true[-_]client[-_]ip|x[-_]client[-_]ip"
        r"|x[-_]cluster[-_]client[-_]ip|fastly[-_]client[-_]ip|[\"'`]forwarded[\"'`]|\$http_forwarded", re.I),
     "reads a header that carries a client's IP"),
    ("accept-addr", re.compile(
        r"let\s+(?:Ok\()?\(\s*\w+\s*,\s*[a-z][a-z0-9_]*\s*\)\)?\s*=.*\.accept\(\)"
        r"|^\s*\w+\s*,\s*[a-z][a-z0-9_]*\s*=\s*[\w.]+\.accept\(\)"),
     "keeps the address accept() returns (bind it to _)"),
    ("log-field", re.compile(
        r"\b(trace|debug|info|warn|error|event|span)!\s*\(.*\b\w*(addr|ip|peer|remote|client)\w*\s*=\s*[%?]?[\w.(&]", re.I),
     "logs an address-like field"),
    ("py-access-log", re.compile(r"-m\s+http\.server\b"), "python3 -m http.server logs every client's IP"),
    ("grpc-logging", re.compile(r"--grpc-logging-insecure\b"), "lightwalletd then logs every caller's IP"),
]
CONF_RULES = [
    ("tor-safelogging", re.compile(r"^\s*SafeLogging\s+(0|relay)\b", re.I), "tor then logs addresses"),
    ("access-log", re.compile(r"^\s*(access_log\s+(?!off\b)\S|CustomLog\s|TransferLog\s|log_format\s.*\$(remote_addr|binary_remote_addr|http_x_forwarded_for))", re.I),
     "an access log that records client addresses"),
]


def marked(lines, i):
    return any(MARK.search(lines[j]) for j in (i, i - 1) if 0 <= j < len(lines))


def is_manifest(rel):
    return rel.startswith(MANIFEST_DIR) and rel.endswith(".json") and not Path(rel).name.startswith("_")


def in_scope(rel):
    if rel in SELF or any(rel.startswith(d) or f"/{d}" in rel for d in SKIP_DIRS):
        return False
    p = Path(rel)
    return (p.suffix in CODE or p.suffix in CONF or p.suffix in (".md", ".html") or bool(NAMES.match(p.name))
            or p.name == "package.json" or is_manifest(rel))


def fenced(lines):
    """Markdown: only the lines inside ``` fences (tutorials paste them as configs), others blanked."""
    out, inside = [], False
    for l in lines:
        if l.lstrip().startswith("```"):
            inside = not inside
            out.append("")
        else:
            out.append(l if inside else "")
    return out


def zebrad_cache(rel, lines):
    """Every zebrad config (a file or a heredoc) needs [network] cache_dir = false."""
    out = []
    is_file = re.match(r"zebrad.*\.toml", Path(rel).name) is not None
    for i, l in enumerate(lines):
        if l.strip() != "[network]":
            continue
        body = []
        for j in range(i + 1, len(lines)):
            s = lines[j].strip()
            if s.startswith("[") or s in ("EOF", "'EOF'", '"""', "'''") or s.endswith(("EOF", '"""')) and "=" not in s:
                break
            body.append(s)
        if not is_file and not any(s.startswith(("listen_addr", "network =", "initial_")) for s in body):
            continue  # some other TOML's [network]
        vals = [re.sub(r"\s+#.*", "", s.split("=", 1)[1]).strip() for s in body if re.match(r"cache_dir\s*=", s)]
        if vals != ["false"] and not marked(lines, i):
            out.append((i + 1, "zebrad-peer-cache", "zebrad [network] without cache_dir = false writes peers' IPs to disk"))
    return out


def py_handler(lines):
    text = "\n".join(lines)
    if "log_message" in text:
        return []
    for i, l in enumerate(lines):
        if re.search(r"\b(BaseHTTPRequestHandler|SimpleHTTPRequestHandler|CGIHTTPRequestHandler)\b", l) and not marked(lines, i):
            return [(i + 1, "py-access-log", "http.server handler without a log_message override prints client IPs")]
    return []


def caddy(rel, lines):
    if not re.match(r"(Caddyfile.*|.*\.caddy(file)?)$", Path(rel).name, re.I):
        return []
    if any(re.search(r"\boutput\s+discard\b", l) for l in lines) or any(marked(lines, i) for i in range(2)):
        return []
    return [(1, "caddy-logs", "Caddyfile without `log { output discard }`: Caddy's error log records remote_ip")]


MD_RULES = {"py-access-log", "grpc-logging"}  # in Markdown fences: deploy configs, not prose about headers


# ---------------------------------------------------------------- beta data rules (BD1a)

# R-a: what a page or a server could leave in the visitor's browser.
SET_COOKIE = re.compile(r"set[-_]cookie", re.I)
STORAGE_WRITE = re.compile(
    r"\b(localStorage|sessionStorage)\s*(\.\s*setItem\s*\(|\[[^\]]*\]\s*=(?!=)|\.\s*(?!length\b|getItem\b|key\b)\w+\s*=(?!=))"
    r"|\bdocument\s*\.\s*cookie\s*=(?!=)|\bcookieStore\s*\.\s*set\s*\("
    r"|\bindexedDB\s*\.\s*open\s*\(|\bcaches\s*\.\s*open\s*\(|\bserviceWorker\s*\.\s*register\s*\(")


class NotQuoted:
    """A pattern that does not count a match that opens a string literal ("document.cookie =" in a
    list of names to refuse, as web/app/build.py has)."""

    def __init__(self, rx):
        self.rx = rx

    def search(self, line):
        return any(m.start() == 0 or line[m.start() - 1] not in "\"'`" for m in self.rx.finditer(line))
# R-b: per-request identifiers and tracing exporters in code.
REQUEST_IDS = re.compile(
    r"\b(x[-_])?(request|req|session|trace|span|correlation|visitor)[-_]id\b|\bTraceLayer\b|opentelemetry|\botlp\b", re.I)
# R-c: analytics and crash-reporting SDKs and hosts, third-party scripts and fonts.
ANALYTICS = re.compile(
    r"@sentry/|\bsentry[_-]sdk\b|\bsentry\.io\b|\bSentry\.init\b|^\s*sentry\s*=|\b(use|import|extern crate)\s+sentry\b"
    r"|posthog|google-analytics\.com|googletagmanager\.com|\bgtag\s*\(|plausible\.io|\bmatomo\b|\bpiwik\b|\bmixpanel\b"
    r"|cdn\.segment\.com|api\.segment\.io|@segment/|\bbugsnag\b|datadoghq\.(com|eu)|@datadog/|\bnewrelic\b|nr-data\.net"
    r"|\bhotjar\b|amplitude\.com|@amplitude/|\brollbar\b|logrocket|fullstory|clarity\.ms|umami\.is|cloudflareinsights"
    r"|\bheapanalytics\b|fonts\.(googleapis|gstatic)\.com|<script[^>]*\bsrc\s*=\s*[\"']?(https?:)?//", re.I)
CSP_DIRECTIVE = re.compile(
    r"\b((?:default|script|style|connect|img|font|media|object|frame|worker|manifest|child|prefetch)-src(?:-elem|-attr)?"
    r"|form-action|frame-ancestors|navigate-to|report-uri|report-to)\b([^;\"\n]*)")
CSP_HOST = re.compile(r"^(\*|(https?|wss?|ftp):|[a-z][a-z0-9+.-]*://\S+|(\*\.)?[a-z0-9-]+(\.[a-z0-9*-]+)+(:(\d+|\*))?(/\S*)?)$", re.I)
CSP_LOCAL = re.compile(r"^((https?|wss?)://)?(localhost|127\.0\.0\.1|\[::1\])(:\d+)?/?$", re.I)
# R-d: fingerprint headers read on a server, fingerprintable APIs read in a page.
FP_HEADER = r"(user[-_]agent|accept[-_]language|sec[-_]ch[-_]ua[\w-]*|dnt)"
FINGERPRINT_READ = re.compile(
    r"\b(get|get_all|getheader|get_header|getHeader|header_value|get_one)\s*\(\s*(header::)?[\"']?" + FP_HEADER + r"\b"
    r"|\bheader\s*\(\s*[\"']" + FP_HEADER + r"[\"']\s*\)"
    r"|\bheaders\s*\[\s*[\"']" + FP_HEADER + r"[\"']\s*\](?!\s*=[^=])"
    r"|\bHTTP_(USER_AGENT|ACCEPT_LANGUAGE|SEC_CH_UA\w*|DNT)\b|\$http_(user_agent|accept_language)\b"
    r"|\{http\.request\.header\.(User-Agent|Accept-Language|Sec-CH-UA[\w-]*|DNT)\}", re.I)
PAGE_FINGERPRINT = re.compile(
    r"\bnavigator\s*\.\s*(userAgent|userAgentData|language|languages|platform|hardwareConcurrency|deviceMemory|plugins"
    r"|mimeTypes|doNotTrack|connection|getBattery)\b|\bscreen\s*\.\s*(width|height|availWidth|availHeight|colorDepth|pixelDepth)\b"
    r"|resolvedOptions\s*\(\s*\)\s*\.\s*timeZone|\bgetTimezoneOffset\s*\(|\.toDataURL\s*\(|\bgetImageData\s*\("
    r"|\b(Offline)?AudioContext\b|\benumerateDevices\s*\(|UNMASKED_(RENDERER|VENDOR)|WEBGL_debug_renderer_info"
    r"|document\s*\.\s*fonts\s*\.\s*check\s*\(")
NOT_SERVED = re.compile(r"(^|/)(tests?|bench|sdk-test|fixtures)/|(^|/)test_[^/]*$|[._-]test\.[a-z]+$")
# The header set the rehearsal's /intent/ and /rpc routes delete (infra/rehearsal/config/Caddyfile, R1a).
DELETES_HEADER = re.compile(r"^\s*(header_up|header_down|request_header)\s+-[\w-]+\s*(#.*)?$")
PROXY_STRIP = ("X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Real-IP", "Forwarded", "Via",
               "True-Client-IP", "X-Client-IP", "CF-Connecting-IP")


def kind_of(rel):
    p = Path(rel)
    if rel.endswith(".md"):
        return "md"
    if p.suffix == ".html":
        return "html"
    if p.suffix in CONF or NAMES.match(p.name) or p.name == "package.json":
        return "conf"
    return "code"


def page_code(rel):
    """Code a browser runs: scripts and pages, and the web/ build scripts that write them inline."""
    p = Path(rel)
    if NOT_SERVED.search(rel):
        return False
    return p.suffix in (".js", ".mjs", ".cjs", ".ts", ".html") or (rel.startswith("web/") and p.suffix == ".py")


def csp_findings(lines):
    out = []
    for i, l in enumerate(lines):
        for m in CSP_DIRECTIVE.finditer(l):
            name, srcs = m.group(1), m.group(2)
            if name in ("report-uri", "report-to") and srcs.strip():
                out.append((i + 1, "analytics", f"CSP {name} sends violation reports to an endpoint"))
                continue
            bad = [t for t in srcs.split() if CSP_HOST.match(t.strip("`,")) and not CSP_LOCAL.match(t.strip("`,"))]
            if bad:
                out.append((i + 1, "analytics", f"CSP {name} allows {bad[0]!r}: only 'self', hashes, data: and blob: may load"))
    return [f for f in out if not marked(lines, f[0] - 1)]


def caddy_proxies(rel, lines):
    """Every reverse_proxy in a Caddyfile deletes PROXY_STRIP with header_up -Name."""
    if not re.match(r"(Caddyfile.*|.*\.caddy(file)?)$", Path(rel).name, re.I):
        return []
    out = []
    for i, l in enumerate(lines):
        s = l.split("#", 1)[0].strip()
        if not re.match(r"reverse_proxy\b", s) or marked(lines, i):
            continue
        deleted = set()
        if s.endswith("{"):
            depth = 0
            for j in range(i, len(lines)):
                t = lines[j].split("#", 1)[0]
                depth += t.count("{") - t.count("}")
                m = re.match(r"\s*header_up\s+-(\S+)\s*$", t)
                if m:
                    deleted.add(m.group(1).lower())
                if depth <= 0 and j > i:
                    break
        missing = [h for h in PROXY_STRIP if h.lower() not in deleted]
        if missing:
            out.append((i + 1, "proxy-headers", f"reverse_proxy passes {', '.join(missing)} upstream (header_up -Name each)"))
    return out


# R-e: record keys, normalized (lower case, no _ or -).
EVM_KEYS = {"fill", "fills", "fillid", "fillids", "order", "orderid", "filler", "holder", "claimant", "beneficiary",
            "actor", "signer", "sponsor", "evmaddress", "evmaddr", "intentid", "workerkey", "reporter"}
# "commitment" alone is left out: drill and claim commitments are EVM-side; a note commitment is cmx.
ZC_KEYS = {"txid", "zctxid", "ztxid", "nullifier", "nullifiers", "nf", "cmx", "notecommitment", "opening", "openings",
           "memo", "zaddr", "zaddress", "zcaddress", "ua", "unifiedaddress", "taddr", "esk", "pkd", "rawtx"}
ZC_TIME_KEYS = {"zcheight", "zctime", "zheight", "zcblock", "minedheight", "minedat", "mined", "paidheight"}
RECORD_KEY = re.compile(r"[\"']([A-Za-z_][\w-]*)[\"']\s*:(?!:)|(?:^\s*|[{,(]\s*)([A-Za-z_]\w*)\s*:(?!:)")
RECORD_OPEN = re.compile(r"(json!\s*\(|[=(:,\[]|\breturn|=\s*[A-Z]\w*|\(\s*[A-Z]\w*)\s*\{\s*$")
SIGNATURE = re.compile(r"\b(fn|def|function)\s+\w+|^\s*(pub\s+)?(struct|enum|type|interface|class)\s")


def norm(k):
    return re.sub(r"[_\-.]", "", k.split(".")[-1].lower())


def record_joins(rel, lines):
    """(line, evm keys, zcash keys) for each record literal holding both sides' identifiers."""
    if Path(rel).suffix not in (".rs", ".py", ".js", ".mjs", ".cjs", ".ts", ".go", ".kt", ".java", ".swift"):
        return []
    out, skip_to = [], -1
    for i, l in enumerate(lines):
        if i <= skip_to or SIGNATURE.search(l) or "{" not in l or not (RECORD_KEY.search(l) or RECORD_OPEN.search(l)):
            continue
        depth, j, window = 0, i, []
        while j < len(lines) and j < i + 40:
            window.append(lines[j])
            depth += lines[j].count("{") - lines[j].count("}")
            if depth <= 0:
                break
            j += 1
        keys = set()
        for w in window:
            if SIGNATURE.search(w):
                continue
            for a, b in RECORD_KEY.findall(w):
                keys.add(norm(a or b))
        e, z = keys & EVM_KEYS, keys & (ZC_KEYS | ZC_TIME_KEYS)
        if e and z and not marked(lines, i):
            out.append((i + 1, sorted(e), sorted(z)))
            skip_to = j
    return out


_MANIFESTS = None


def load_manifests():
    """The working tree's manifests: {rel: parsed or None}."""
    global _MANIFESTS
    if _MANIFESTS is None:
        _MANIFESTS = {}
        for p in sorted((ROOT / MANIFEST_DIR).glob("*.json")):
            rel = p.relative_to(ROOT).as_posix()
            if is_manifest(rel):
                try:
                    _MANIFESTS[rel] = json.loads(p.read_text())
                except ValueError:
                    _MANIFESTS[rel] = None
    return _MANIFESTS


def join_covered(rel, keys, manifests):
    """A writer of a manifest whose join exception lists every one of these keys."""
    for m in manifests.values():
        if not isinstance(m, dict) or not m.get("join_exception") or rel not in (m.get("writers") or []):
            continue
        names = {norm(f.get("name", "")) for f in m.get("fields", []) if isinstance(f, dict)}
        if set(keys) <= names:
            return True
    return False


def check_text(rel, text, manifests=None):
    if is_manifest(rel):
        return check_manifest(rel, text)[0]
    lines = text.splitlines()
    kind = kind_of(rel)
    md = kind == "md"
    if md:
        lines = fenced(lines)
    conf = md or kind == "conf"
    rules = [r for r in LINE_RULES if not md or r[0] in MD_RULES] + (CONF_RULES if conf else []) if kind != "html" else []
    if not md:
        rules += [("browser-storage", SET_COOKIE, "sets a cookie (Set-Cookie): the page must forget the visitor on close"),
                  ("browser-storage", NotQuoted(STORAGE_WRITE), "writes browser storage: nothing is stored in the browser"),
                  ("per-request-record", REQUEST_IDS, "a per-request id or a tracing exporter links one visitor's calls"),
                  ("analytics", ANALYTICS, "an analytics or crash-reporting SDK, host or third-party script")]
        if kind in ("code", "conf"):
            rules.append(("fingerprint-header", FINGERPRINT_READ, "reads a fingerprint header (User-Agent, Accept-Language, Sec-CH-UA, DNT)"))
        if page_code(rel):
            rules.append(("fingerprint-header", PAGE_FINGERPRINT, "the page reads a fingerprintable API"))
    found = []
    for i, l in enumerate(lines):
        for rid, rx, why in rules:
            if rid == "forwarded-header" and DELETES_HEADER.match(l):
                continue  # a proxy deleting the header is what proxy-headers asks for
            if rx.search(l) and not marked(lines, i):
                found.append((i + 1, rid, why))
    found += zebrad_cache(rel, lines)
    if rel.endswith(".py"):
        found += py_handler(lines)
    found += caddy(rel, lines)
    if not md:
        found += csp_findings(lines)
        found += caddy_proxies(rel, lines)
        ms = load_manifests() if manifests is None else manifests
        for n, e, z in record_joins(rel, lines):
            if not join_covered(rel, e + z, ms):
                found.append((n, "join-guard", f"one record holds EVM keys {e} and Zcash keys {z} (declare it in a "
                                               f"data/manifest exception that lists them, or split the record)"))
    return sorted(set(found))


# ---------------------------------------------------------------- dataset manifests (BD1a)

TYPES = {"u32", "u64", "u128", "i64", "f64", "bool", "str", "text", "enum", "addr", "h16", "h32", "hex", "hist", "day",
         "hour", "time", "obj", "list", "sig", "blob"}
SIDES = {"evm", "zcash", "worker", "house", "neutral"}
ROLES = {"id", "time", "amount", "chain", "measure", "label", "text", "sig", "blob"}
GRAINS = ["exact", "block", "minute", "1h", "1d", "run", "none"]   # finest first; "run" and "none" are not times
COARSE_ENOUGH = {"1h", "1d", "run", "none"}
ROW_KINDS = {"run", "test", "cost", "chain-event", "chain-block", "key-day", "counter-hour", "report", "epoch-key",
             "checkin", "journal-entry", "payment", "store-entry", "application", "sample", "summary", "dispute",
             "day-ledger"}
PER_REQUEST_ROWS = {"request", "call", "visit", "session", "page-view", "click", "hit", "trace", "span"}
READERS = {"everyone", "maintainers", "operator", "process", "tester", "verifier"}
PUBLICATION = {"never", "committed", "aggregates", "public-chain"}
REQUIRED = {"manifest": str, "name": str, "status": str, "record": (str, type(None)), "where": str, "writers": list,
            "row": str, "row_kind": str, "id_side": str, "grain": dict, "retention": dict, "readers": list,
            "publication": dict, "sealed": bool, "fields": list, "join_exception": (dict, type(None))}
OPTIONAL = {"title", "stage", "source", "gaps", "note"}
FIELD_KEYS = {"name", "type", "side", "role", "grain", "note"}
REQUEST_FIELD = re.compile(r"^(x)?(request|req|session|trace|span|correlation|visitor|client)id$")
NEVER_FIELD = re.compile(r"^(ip|ipaddr|ipaddress|remoteaddr|clientip|peeraddr|peerip|realip|forwardedfor|useragent|uastring"
                         r"|acceptlanguage|language|locale|cookie|cookies|fingerprint|devicemodel|model|serial|serialnumber"
                         r"|mac|macaddr|macaddress|email|phone|phonenumber|contact|timezone|tz|hoursonline|cpumodel)$")


def line_of(lines, needle):
    for i, l in enumerate(lines):
        if needle in l:
            return i + 1
    return 1


def check_manifest(rel, text):
    """(findings, notes) for one manifest."""
    lines = text.splitlines()
    out, notes = [], []
    bad = lambda why, at="": out.append((line_of(lines, at) if at else 1, "manifest", why))
    try:
        m = json.loads(text)
    except ValueError as e:
        return [(1, "manifest", f"not JSON: {e}")], []
    if not isinstance(m, dict):
        return [(1, "manifest", "not a JSON object")], []
    for k, t in REQUIRED.items():
        if not isinstance(m.get(k), t) or (k not in m):
            bad(f"`{k}` missing or of the wrong type")
    for k in set(m) - set(REQUIRED) - OPTIONAL:
        bad(f"unknown key `{k}`: the format is in DESIGN-beta-data-v0.1.md §2.3", f'"{k}"')
    for f in m.get("fields") if isinstance(m.get("fields"), list) else []:
        for k in (set(f) - FIELD_KEYS if isinstance(f, dict) else ()):
            bad(f"field {f.get('name')}: unknown key `{k}`", f'"{k}"')
    if out:
        return out, notes
    if m["manifest"] != "p00rtal-dataset/1":
        bad("`manifest` must be \"p00rtal-dataset/1\"", '"manifest"')
    if m["name"] != Path(rel).stem:
        bad(f"`name` {m['name']!r} must match the file name", '"name"')
    if m["status"] not in ("built", "designed"):
        bad("`status` must be built or designed", '"status"')
    if m["status"] == "built":
        if not m["writers"]:
            bad("a built dataset names its writers", '"writers"')
        for w in m["writers"]:
            if not (ROOT / w).is_file():
                bad(f"writer {w} does not exist", w)
    if m["grain"].get("time") not in GRAINS or m["grain"].get("amount") not in ("exact", "bucket", "total", "none"):
        bad("`grain` needs time (exact, block, minute, 1h, 1d, run, none) and amount (exact, bucket, total, none)", '"grain"')
    r = m["retention"]
    if not isinstance(r.get("rule"), str) or not (r.get("days") is None or isinstance(r.get("days"), int)):
        bad("`retention` needs rule (text) and days (an integer, or null for no bound)", '"retention"')
    if not m["readers"] or set(m["readers"]) - READERS:
        bad(f"`readers` must be some of {sorted(READERS)}", '"readers"')
    pub = m["publication"]
    if pub.get("rule") not in PUBLICATION:
        bad(f"`publication.rule` must be one of {sorted(PUBLICATION)}", '"publication"')
    if m["row_kind"] in PER_REQUEST_ROWS:
        out.append((line_of(lines, '"row_kind"'), "per-request-record", f"one row per {m['row_kind']}: keep counters per hour (S5)"))
    elif m["row_kind"] not in ROW_KINDS:
        bad(f"`row_kind` {m['row_kind']!r} is not one of {sorted(ROW_KINDS)}", '"row_kind"')
    evm_ids, zc_ids, zc_fine, names = [], [], [], set()
    for f in m["fields"]:
        if not isinstance(f, dict) or not isinstance(f.get("name"), str):
            bad("every field is an object with a name", '"fields"')
            continue
        n, at = f["name"], f'"name": "{f["name"]}"'
        if n in names:
            bad(f"field {n} declared twice", at)
        names.add(n)
        if f.get("type") not in TYPES or f.get("side") not in SIDES or f.get("role") not in ROLES:
            bad(f"field {n}: type, side and role must be from the format's lists", at)
            continue
        if f.get("grain") is not None and f["grain"] not in GRAINS:
            bad(f"field {n}: grain {f['grain']!r} unknown", at)
        nn = norm(n)
        if REQUEST_FIELD.match(nn):
            out.append((line_of(lines, at), "per-request-record", f"field {n} identifies a request or session"))
        if NEVER_FIELD.match(nn):
            out.append((line_of(lines, at), "never-collected", f"field {n} is on the never-collected list (§2.1)"))
        if f["role"] == "id" and f["side"] in ("evm", "worker", "house"):
            evm_ids.append(n)
        if f["role"] == "id" and f["side"] == "zcash":
            zc_ids.append(n)
        if f["side"] == "zcash" and f["role"] in ("time", "chain") and f.get("grain", m["grain"]["time"]) not in COARSE_ENOUGH:
            zc_fine.append(n)
    k = pub.get("k")
    if pub.get("rule") == "aggregates" and (evm_ids or zc_ids) and not (isinstance(k, int) and k >= 10):
        bad("published aggregates of keyed rows need k >= 10 distinct non-house keys per cell (F28, Q3)", '"publication"')
    sides = ({"evm"} if evm_ids else set()) | ({"zcash"} if zc_ids else set())
    expect = "both" if len(sides) == 2 else sides.pop() if sides else "neither"
    declared = {"worker": "evm", "house": "evm"}.get(m["id_side"], m["id_side"])
    if declared != expect:
        bad(f"`id_side` is {m['id_side']!r} but the id fields say {expect!r}", '"id_side"')
    joins = []
    if evm_ids and zc_ids:
        joins.append(f"EVM ids {evm_ids} with Zcash ids {zc_ids}")
    if evm_ids and zc_fine:
        joins.append(f"EVM ids {evm_ids} with Zcash times finer than 1 h {zc_fine}")
    gaps = [g for g in m.get("gaps") or [] if isinstance(g, dict) and g.get("what") and g.get("roadmap")]
    if len(gaps) != len(m.get("gaps") or []):
        bad("each gap needs `what` and `roadmap`", '"gaps"')
    for g in gaps:
        notes.append(f"[gap] {g['what']} (roadmap: {g['roadmap']})")
    if joins:
        ex = m["join_exception"]
        at = line_of(lines, '"join_exception"') if ex else 1
        if not ex:
            out += [(1, "join-guard", f"{j}: no dataset may hold this link (§0)") for j in joins]
        else:
            why = []
            if not isinstance(ex.get("reason"), str) or len(ex["reason"].strip()) < 12:
                why.append("a reason of 12+ characters")
            if pub.get("rule") != "never":
                why.append("publication never")
            if "everyone" in m["readers"]:
                why.append("readers other than everyone")
            if not gaps and not m["sealed"]:
                why.append("sealed at rest (or a recorded gap)")
            if not gaps and r.get("days") is None:
                why.append("a bounded retention (or a recorded gap)")
            if why:
                out.append((at, "join-guard", f"{'; '.join(joins)}: an exception needs {', '.join(why)}"))
            else:
                notes.append(f"[join exception] {'; '.join(joins)}: {ex['reason']}")
    elif m["join_exception"]:
        bad("`join_exception` set but the fields mix no sides: set it to null", '"join_exception"')
    return sorted(set(out)), notes


def load_reviewed():
    p = ROOT / REVIEWED
    if not p.is_file():
        return []
    return [e for e in json.loads(p.read_text()).get("reviewed", []) if isinstance(e, dict)]


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=False)


def sources(argv):
    if "--staged" in argv:
        names = git("diff", "--cached", "--name-only", "--diff-filter=ACMR").stdout.splitlines()
        for rel in names:
            if in_scope(rel):
                r = subprocess.run(["git", "show", f":{rel}"], cwd=ROOT, capture_output=True, check=False)
                if r.returncode == 0:
                    yield rel, r.stdout.decode("utf-8", "replace")
        return
    files = [a for a in argv if not a.startswith("--")]
    if not files:
        r = git("ls-files")
        files = r.stdout.splitlines() if r.returncode == 0 else [p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*") if p.is_file()]
        files = [f for f in files if in_scope(f)]
    for f in files:
        p = (ROOT / f) if not Path(f).is_absolute() else Path(f)
        try:
            rel = p.resolve().relative_to(ROOT).as_posix()
        except ValueError:
            rel = p.as_posix()
        if p.is_file():
            yield rel, p.read_bytes().decode("utf-8", "replace")


IPV4 = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w]|\.\d)")
IPV6 = re.compile(r"(?<![\w:.])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![\w:])")
REDACTED = re.compile(r"v[46]redacted|\[scrubbed\]|<ip>|<redacted>|<url>")


def mask(a):
    if a.version == 4:
        return f"{str(a).split('.')[0]}.x.x.x"
    return f"{a.exploded.split(':')[0]}:…"


def scan_logs(argv):
    allow = [ipaddress.ip_network(argv[i + 1], strict=False) for i, a in enumerate(argv) if a == "--allow"]
    files = [a for i, a in enumerate(argv) if not a.startswith("--") and (i == 0 or argv[i - 1] != "--allow") and a != "-"]
    texts = [(f, Path(f).read_text(errors="replace")) for f in files] if files else [("<stdin>", sys.stdin.read())]
    seen, red, lines_n = {}, 0, 0
    for name, text in texts:
        for n, line in enumerate(text.splitlines(), 1):
            lines_n += 1
            red += len(REDACTED.findall(line))
            for m in list(IPV4.finditer(line)) + [m for m in IPV6.finditer(line) if "::" in m.group(1) or m.group(1).count(":") == 7]:
                try:
                    a = ipaddress.ip_address(m.group(1))
                except ValueError:
                    continue
                if a.is_loopback or a.is_unspecified or (a.version == 4 and a in ipaddress.ip_network("0.0.0.0/8")):
                    continue
                if any(a in net for net in allow):
                    continue
                kind = "private" if a.is_private else "link-local" if a.is_link_local else "global"
                k = (mask(a), kind, a)
                e = seen.setdefault(k, [0, f"{name}:{n}"])
                e[0] += 1
    for (m, kind, _), (cnt, first) in sorted(seen.items(), key=lambda kv: -kv[1][0]):
        print(f"FOUND {m} ({kind}) x{cnt}, first at {first}")
    print(f"scanned {lines_n} log lines: {len(seen)} distinct IP addresses outside loopback and --allow, "
          f"{sum(v[0] for v in seen.values())} occurrences; {red} redacted markers")
    return 1 if seen else 0


def main(argv):
    if "--logs" in argv:
        return scan_logs([a for a in argv if a != "--logs"])
    n, findings, notes, reviewed_hits, checked = 0, [], [], [], set()
    reviewed = load_reviewed()
    used = set()
    for rel, text in sources(argv):
        n += 1
        checked.add(rel)
        lines = text.splitlines()
        if is_manifest(rel):
            fs, ns = check_manifest(rel, text)
            notes += [f"NOTE {rel}: {x}" for x in ns]
        else:
            fs = check_text(rel, text)
        for f in fs:
            hit = [i for i, e in enumerate(reviewed) if e.get("file") == rel and e.get("rule") == f[1]
                   and e.get("line_has", "\0") in (lines[f[0] - 1] if 0 < f[0] <= len(lines) else "")]
            if hit:
                used.update(hit)
                e = reviewed[hit[0]]
                reviewed_hits.append(f"REVIEWED ({e.get('status')}) {rel}:{f[0]}: [{f[1]}] {e.get('why')}")
            else:
                findings.append((rel, *f))
    for i, e in enumerate(reviewed):
        if e.get("file") in checked and i not in used:
            findings.append((REVIEWED, 1, "reviewed-stale", f"the entry for {e.get('file')} [{e.get('rule')}] "
                             f"matches nothing now: remove it"))
    for x in notes + reviewed_hits:
        print(x)
    for rel, line, rid, why in findings:
        print(f"FOUND {rel}:{line}: [{rid}] {why}")
    print(f"checked {n} files for IP recording and beta data rules; {len(findings)} findings, "
          f"{len(reviewed_hits)} reviewed, {len(notes)} manifest notes"
          + ("" if not findings else " (fix, or add `no-ip-ok: <reason>` for a justified in-memory use)"))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
