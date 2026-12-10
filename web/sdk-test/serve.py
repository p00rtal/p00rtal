"""Serves the SDK test page on 127.0.0.1 and forwards POST /rpc to a local anvil, so the page
talks to its own origin only (connect-src 'self'). Stage: local testing.

    python3 -I serve.py <site dir> <port> <anvil port> [<results file>]

With a results file, every POST /result body is appended to it and the server exits after
'{"done":...}' or '{"error":...}' (the headless gate). Without one it serves until stopped. Only
the JSON-RPC methods the page and its test wallet use are forwarded, to 127.0.0.1 only."""
import functools
import http.server
import json
import sys
import urllib.request

root, port, anvil_port = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
out = sys.argv[4] if len(sys.argv) > 4 else None
ANVIL = f"http://127.0.0.1:{anvil_port}"
METHODS = {
    "eth_chainId", "eth_call", "eth_getBlockByNumber", "eth_sendTransaction", "eth_getTransactionReceipt",
    "eth_signTypedData_v4",
}


class H(http.server.SimpleHTTPRequestHandler):
    extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map, ".wasm": "application/wasm", ".js": "text/javascript"}

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()

    def reply(self, code, body=b"", ctype="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if self.path == "/rpc":
            try:
                method = json.loads(body).get("method")
            except ValueError:
                return self.reply(400)
            if method not in METHODS:
                err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32601, "message": f"{method} is not forwarded"}}
                return self.reply(200, json.dumps(err).encode())
            req = urllib.request.Request(ANVIL, data=body, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=30) as r:
                return self.reply(200, r.read())
        if self.path == "/result" and out:
            text = body.decode()
            with open(out, "a") as f:
                f.write(text + "\n")
            self.reply(204)
            if '"done"' in text or '"error"' in text:
                self.server.done = True
            return
        self.reply(404)

    def log_message(self, *a):
        pass


s = http.server.HTTPServer(("127.0.0.1", port), functools.partial(H, directory=root))
s.done = False
if not out:
    print(f"serving on http://127.0.0.1:{port}/index.html (anvil at 127.0.0.1:{anvil_port}); Ctrl-C stops")
while not s.done:
    s.handle_request()
