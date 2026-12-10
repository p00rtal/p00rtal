#!/usr/bin/env python3
"""fetch_code.py against a local JSON-RPC stand-in, directly and through a local SOCKS5 stand-in (loopback only).

  python3 -I tools/verify/test_fetch_code.py
"""
import json
import socket
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fetch_code as fc  # noqa: E402

CHAIN = 84532
CODES = {"0x00000000000000000000000000000000000000aa": "0x6080", "0x00000000000000000000000000000000000000bb": "0x"}
SEEN = []


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        SEEN.append((req["method"], self.headers.get("Host")))
        if req["method"] == "eth_chainId":
            res = hex(CHAIN)
        elif req["method"] == "eth_blockNumber":
            res = "0x10"
        elif req["method"] == "eth_getCode":
            res = CODES[req["params"][0].lower()]
        else:
            body = json.dumps({"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32601}}).encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)
            return
        body = json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": res}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class Socks5(threading.Thread):
    """A minimal SOCKS5 server: no authentication, CONNECT by domain name only (as socks5h sends)."""

    def __init__(self):
        super().__init__(daemon=True)
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen()
        self.port = self.srv.getsockname()[1]
        self.names = []

    def run(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def serve(self, c):
        c.recv(3)
        c.sendall(b"\x05\x00")
        head = c.recv(4)
        assert head[3] == 3, "socks5h must send a domain name"
        n = c.recv(1)[0]
        name = c.recv(n).decode()
        port = int.from_bytes(c.recv(2), "big")
        self.names.append(name)
        up = socket.create_connection(("127.0.0.1", port))
        c.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)

        def pipe(a, b):
            try:
                while True:
                    d = a.recv(65536)
                    if not d:
                        break
                    b.sendall(d)
            except OSError:
                pass
            finally:
                try:
                    b.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t = threading.Thread(target=pipe, args=(up, c), daemon=True)
        t.start()
        pipe(c, up)
        t.join(5)
        c.close()
        up.close()


class Fetch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.http.serve_forever, daemon=True).start()
        cls.port = cls.http.server_address[1]
        cls.socks = Socks5()
        cls.socks.start()

    @classmethod
    def tearDownClass(cls):
        cls.http.shutdown()
        cls.socks.srv.close()

    def manifest(self, d):
        m = Path(d) / "m.json"
        m.write_text(json.dumps({"contracts": [{"chain": CHAIN, "address": a} for a in CODES]}))
        return str(m)

    def test_through_socks5h(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "o.json"
            rc = fc.main(["--proxy", f"socks5h://127.0.0.1:{self.socks.port}", "--rpc",
                          f"{CHAIN}=http://localhost:{self.port}/", "--manifest", self.manifest(d), "--out", str(out)])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out.read_text()), {str(CHAIN): CODES})
        self.assertIn("localhost", self.socks.names)  # the name went to the proxy, unresolved

    def test_direct_needs_allow(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(SystemExit):
                fc.main(["--proxy", "none", "--rpc", f"{CHAIN}=http://127.0.0.1:{self.port}/",
                         "--manifest", self.manifest(d), "--out", str(Path(d) / "o.json")])

    def test_wrong_chain_refused(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(SystemExit):
                fc.main(["--proxy", "none", "--allow-direct", "--rpc", f"1=http://127.0.0.1:{self.port}/",
                         "--manifest", self.manifest(d), "--out", str(Path(d) / "o.json")])

    def test_socks5_scheme_refused(self):
        with self.assertRaises(SystemExit):
            fc.parse_proxy("socks5://127.0.0.1:9050")

    def test_only_reads(self):
        self.assertTrue({m for m, _ in SEEN} <= {"eth_chainId", "eth_blockNumber", "eth_getCode"})


if __name__ == "__main__":
    unittest.main()
