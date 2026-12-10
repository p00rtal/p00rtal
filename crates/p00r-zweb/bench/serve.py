"""Serves bench/ on 127.0.0.1 for a headless browser and appends every POST /result body to a
file; exits after '{"done":true}' or an error. Usage: python3 -I serve.py <dir> <port> <out>"""
import functools
import http.server
import sys

root, port, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]


class H(http.server.SimpleHTTPRequestHandler):
    extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map, ".wasm": "application/wasm", ".js": "text/javascript"}

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        with open(out, "a") as f:
            f.write(body + "\n")
        self.send_response(204)
        self.end_headers()
        if '"done"' in body or '"error"' in body:
            self.server.done = True

    def log_message(self, *a):
        pass


s = http.server.HTTPServer(("127.0.0.1", port), functools.partial(H, directory=root))
s.done = False
while not s.done:
    s.handle_request()
