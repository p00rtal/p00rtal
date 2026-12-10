"""The web app's dev proxy (roadmap C5), as the C4 page's serve.py: serves the built tree on
127.0.0.1 and forwards /rpc to a local anvil and /intent/ to a local executor, so the page talks
to its own origin only (connect-src 'self'). Stage: local testing.

    python3 -I serve.py <site dir> <port> <anvil port> [--intent PORT] [--zc PORT] [--poolrelay PORT] [--swapdesk PORT] [--faucet PORT] [--receivers DIR]
                        [--mc CHAIN=PORT ...] [--isolate] [--dev] [--results FILE] [--capture FILE]

<site dir> holds app/ and brand/ (build.py --out). /rpc forwards only the JSON-RPC methods the
page reads with; --dev adds the ones the local test's house stand-in and test wallet use
(eth_sendTransaction from anvil's unlocked dev accounts, eth_signTypedData_v4, and anvil's clock).
--mc CHAIN=PORT (repeatable) serves /rpc/CHAIN from the anvil on 127.0.0.1:PORT, as box C's filter
serves its multichain routes with RPCFILTER_SENDS=1 (infra/rehearsal/rpcfilter): the read methods
and SENDS (the multichain card's own transactions, signed in the tab), and nothing else.
--intent forwards /intent/v1/intent[/<id>] to the worker's endpoint on 127.0.0.1:PORT. --zc
forwards /zc/v1/... (GET, and POST /zc/v1/send) to the light-server bridge on 127.0.0.1:PORT
(infra/zcash-private/zcbridge, roadmap W2), with the bridge's status, body and cache headers.
--poolrelay forwards POST /poolrelay/v1/pool/relay to the worker's pool relayer on 127.0.0.1:PORT
(`pool-relayer` with POOLRELAY_LISTEN; roadmaps C2, B11), with its status and body. --swapdesk
forwards POST /swapdesk/v1/swap and GET /swapdesk/v1/swap/recent and /swapdesk/v1/swap/desk to the
worker's swap desk on 127.0.0.1:PORT (`swap-desk` with SWAPDESK_LISTEN; roadmap B5c).
--faucet forwards GET /faucet/v1/info and POST /faucet/v1/{redeem,challenge,claim,status} to the
code-gated faucet (`p00r-faucet serve`, roadmap B3) on 127.0.0.1:PORT, with the prefix taken off as
Caddy's `handle_path /faucet/*` does on the boxes; its status and body pass through.
--receivers serves GET /receivers/<root>.json from DIR: the receivers an LP published for its
entry orders (the worker's RECEIVERS directory, roadmap W5). The tab opens nothing it can't check:
it refuses a file whose receivers don't hash to the order's recvRoot. --isolate adds COOP and
COEP headers, so the page is cross-origin isolated (W4: what a threaded prover would need). With
--results, every POST /result body is appended to FILE (the headless gate reads it). With
--capture FILE, every body forwarded to /intent/ is appended to FILE as it crossed the loopback
(a 4-byte big-endian length, then the bytes): the PQ4 gate checks no opening is in it. It serves
until stopped. Everything stays on 127.0.0.1."""
import argparse
import functools
import http.server
import json
import re
import urllib.error
import urllib.request

ap = argparse.ArgumentParser()
ap.add_argument("root")
ap.add_argument("port", type=int)
ap.add_argument("anvil_port", type=int)
ap.add_argument("--intent", type=int)
ap.add_argument("--zc", type=int)
ap.add_argument("--poolrelay", type=int)
ap.add_argument("--swapdesk", type=int)
ap.add_argument("--faucet", type=int)
ap.add_argument("--receivers")
ap.add_argument("--isolate", action="store_true")
ap.add_argument("--dev", action="store_true")
ap.add_argument("--results")
ap.add_argument("--capture")
ap.add_argument("--mc", action="append", default=[], metavar="CHAIN=PORT")
a = ap.parse_args()

ANVIL = f"http://127.0.0.1:{a.anvil_port}"
READ = {"eth_chainId", "eth_call", "eth_getBlockByNumber", "eth_getTransactionReceipt", "eth_getLogs", "eth_blockNumber", "eth_getBalance"}
DEV = {"eth_sendTransaction", "eth_signTypedData_v4", "evm_increaseTime", "evm_mine"}
METHODS = READ | DEV if a.dev else READ
# The multichain routes' extra methods (p00r-rpcfilter's SENDS, with RPCFILTER_SENDS=1, on /rpc/<id> only).
SENDS = {"eth_sendRawTransaction", "eth_getTransactionCount", "eth_estimateGas"}
MC = {}
for spec in a.mc:
    chain, _, port = spec.partition("=")
    if not (chain.isdigit() and port.isdigit()):
        ap.error("--mc CHAIN=PORT")
    MC[f"/rpc/{int(chain)}"] = f"http://127.0.0.1:{int(port)}"
ZC = re.compile(r"^/zc/v1/(info|mempool|blocks/\d{1,9}|tail/\d{1,9}|tree/\d{1,9}|tx/[0-9a-f]{64})$")
RECEIVERS = re.compile(r"^/receivers/(0x[0-9a-f]{64})\.json$")
FAUCET = re.compile(r"^/faucet(/v1/(?:info|redeem|challenge|claim|status))$")
INTENT = re.compile(r"^/intent(/v1/intent(?:/[A-Za-z0-9_-]{1,80})?)$")
# The page's policy as a header too: frame-ancestors only works here.
with open(f"{a.root}/app/index.html") as f:
    CSP = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', f.read()).group(1) + "; frame-ancestors 'none'"


class H(http.server.SimpleHTTPRequestHandler):
    extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map, ".wasm": "application/wasm", ".js": "text/javascript", ".svg": "image/svg+xml", ".woff2": "font/woff2"}

    def end_headers(self):
        if not self.path.startswith("/zc/"):
            self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if self.path.startswith("/app/"):
            self.send_header("Content-Security-Policy", CSP)
        if a.isolate:
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header("Cross-Origin-Embedder-Policy", "require-corp")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        super().end_headers()

    def reply(self, code, body=b"", ctype="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def forward(self, url, body=None, timeout=30):
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"} if body is not None else {})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return self.reply(r.status, r.read())
        except urllib.error.HTTPError as e:
            return self.reply(e.code, e.read())
        except OSError:
            return self.reply(502, b'{"error":"the executor is not reachable"}')

    def zc(self, body=None):
        """The light-server bridge: its status, body, Content-Type and Cache-Control as they are."""
        if not a.zc:
            return self.reply(503, b'{"error":"no light-server bridge configured"}')
        hdr = {"Content-Type": "application/octet-stream"} if body is not None else {}
        req = urllib.request.Request(f"http://127.0.0.1:{a.zc}{self.path}", data=body, headers=hdr)
        try:
            r = urllib.request.urlopen(req, timeout=120)
        except urllib.error.HTTPError as e:
            r = e
        except OSError:
            return self.reply(502, b'{"error":"the light-server bridge is not reachable"}')
        data = r.read()
        self.send_response(r.status)
        self.send_header("Content-Type", r.headers.get("Content-Type", "application/octet-stream"))
        self.send_header("Cache-Control", r.headers.get("Cache-Control", "no-store"))
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if ZC.match(self.path):
            return self.zc()
        if self.path in ("/swapdesk/v1/swap/recent", "/swapdesk/v1/swap/desk"):
            if not a.swapdesk:
                return self.reply(503, b'{"error":"no swap desk configured"}')
            return self.forward(f"http://127.0.0.1:{a.swapdesk}{self.path[len('/swapdesk'):]}")
        m = FAUCET.match(self.path)
        if m and m.group(1) == "/v1/info":
            if not a.faucet:
                return self.reply(503, b'{"error":"no faucet configured"}')
            return self.forward(f"http://127.0.0.1:{a.faucet}{m.group(1)}")
        m = RECEIVERS.match(self.path)
        if m:
            try:
                with open(f"{a.receivers}/{m.group(1)}.json", "rb") as f:
                    return self.reply(200, f.read())
            except (OSError, TypeError):
                return self.reply(404, b'{"error":"no receivers published for that root"}')
        m = INTENT.match(self.path)
        if m:
            if not a.intent:
                return self.reply(503, b'{"error":"no executor configured"}')
            return self.forward(f"http://127.0.0.1:{a.intent}{m.group(1)}")
        return super().do_GET()

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        if self.path == "/zc/v1/send":
            if not 0 < n <= 256 * 1024:
                return self.reply(413, b'{"error":"a raw transaction of 1 byte to 256 KiB"}')
            return self.zc(self.rfile.read(n))
        body = self.rfile.read(n)
        if self.path == "/rpc":
            try:
                method = json.loads(body).get("method")
            except (ValueError, AttributeError):
                return self.reply(400)
            if method not in METHODS:
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32601, "message": f"{method} is not forwarded"}}
                return self.reply(200, json.dumps(err).encode())
            return self.forward(ANVIL, body)
        if self.path in MC:
            try:
                method = json.loads(body).get("method")
            except (ValueError, AttributeError):
                return self.reply(400)
            if method not in READ | SENDS:
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32601, "message": f"{method} is not forwarded"}}
                return self.reply(200, json.dumps(err).encode())
            return self.forward(MC[self.path], body)
        m = INTENT.match(self.path)
        if m and m.group(1) == "/v1/intent":
            if not a.intent:
                return self.reply(503, b'{"error":"no executor configured"}')
            if a.capture:
                with open(a.capture, "ab") as f:
                    f.write(len(body).to_bytes(4, "big") + body)
            return self.forward(f"http://127.0.0.1:{a.intent}{m.group(1)}", body)
        m = FAUCET.match(self.path)
        if m and m.group(1) != "/v1/info":
            if not a.faucet:
                return self.reply(503, b'{"error":"no faucet configured"}')
            return self.forward(f"http://127.0.0.1:{a.faucet}{m.group(1)}", body)
        if self.path == "/poolrelay/v1/pool/relay":
            if not a.poolrelay:
                return self.reply(503, b'{"error":"no pool relayer configured"}')
            return self.forward(f"http://127.0.0.1:{a.poolrelay}/v1/pool/relay", body)
        if self.path == "/swapdesk/v1/swap":
            if not a.swapdesk:
                return self.reply(503, b'{"error":"no swap desk configured"}')
            # A settle waits for the house's proof and its transaction.
            return self.forward(f"http://127.0.0.1:{a.swapdesk}/v1/swap", body, timeout=300)
        if self.path == "/result" and a.results:
            text = body.decode()
            with open(a.results, "a") as f:
                f.write(text + "\n")
            return self.reply(204)
        self.reply(404)

    def log_message(self, *args):
        pass


s = http.server.ThreadingHTTPServer(("127.0.0.1", a.port), functools.partial(H, directory=a.root))
print(f"serving on http://127.0.0.1:{a.port}/app/ (anvil at 127.0.0.1:{a.anvil_port}{', dev' if a.dev else ''}); Ctrl-C stops", flush=True)
s.serve_forever()
