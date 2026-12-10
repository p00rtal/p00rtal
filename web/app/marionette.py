"""A small Marionette client (stdlib only) for the web app's headless gate (roadmap C5). Stage: local testing.

    python3 -I marionette.py PORT STEPS_JSON

Talks to a Firefox started with --marionette on 127.0.0.1:PORT and runs STEPS_JSON, a list of
steps, in one session:
    ["size", W, H]              the window's size
    ["go", URL]                 navigate (waits for the load event)
    ["wait", FILE, SECONDS]     until FILE has a line with "done" or "error" (the page's results)
    ["until", FILE, TEXT, SECONDS]  until FILE has a line holding TEXT (fails on an "error" line)
    ["js", SCRIPT]              run SCRIPT in the page (a function body; may return a value)
    ["sleep", SECONDS]          let the page render
    ["shot", FILE]              a PNG of the whole page
Marionette is Firefox's own remote protocol (length-prefixed JSON over TCP); nothing leaves the
machine. Exits 1 on a failed step or a page error."""
import base64
import json
import socket
import sys
import time


class Marionette:
    def __init__(self, port):
        for _ in range(150):
            try:
                self.s = socket.create_connection(("127.0.0.1", port), timeout=600)
                break
            except OSError:
                time.sleep(0.2)
        else:
            raise SystemExit(f"no Marionette on 127.0.0.1:{port}")
        self.n = 0
        self.read()  # the server's hello

    def read(self):
        size = b""
        while (c := self.s.recv(1)) != b":":
            if not c:
                raise SystemExit("Marionette closed the connection")
            size += c
        n, buf = int(size), b""
        while len(buf) < n:
            buf += self.s.recv(n - len(buf))
        return json.loads(buf)

    def cmd(self, name, params=None):
        self.n += 1
        msg = json.dumps([0, self.n, name, params or {}]).encode()
        self.s.sendall(str(len(msg)).encode() + b":" + msg)
        r = self.read()
        if r[2]:
            raise RuntimeError(f"{name}: {r[2].get('message', r[2])}")
        return r[3]


def wait_results(path, seconds):
    t0 = time.time()
    while time.time() - t0 < seconds:
        try:
            with open(path) as f:
                for line in f:
                    if '"done"' in line or '"error"' in line:
                        return '"error"' not in line
        except FileNotFoundError:
            pass
        time.sleep(0.5)
    raise SystemExit(f"the page did not finish in {seconds} s")


def wait_text(path, text, seconds):
    """Until FILE has a line holding TEXT; stops early on the page's "error" line."""
    t0 = time.time()
    while time.time() - t0 < seconds:
        try:
            with open(path) as f:
                for line in f:
                    if text in line:
                        return
                    if '"error"' in line:
                        raise SystemExit(f"the page stopped before {text}: {line.strip()[:300]}")
        except FileNotFoundError:
            pass
        time.sleep(0.5)
    raise SystemExit(f"no {text} in {seconds} s")


def main():
    m = Marionette(int(sys.argv[1]))
    m.cmd("WebDriver:NewSession", {"capabilities": {"alwaysMatch": {"acceptInsecureCerts": False}}})
    ok = True
    for step in json.loads(sys.argv[2]):
        kind = step[0]
        if kind == "size":
            m.cmd("WebDriver:SetWindowRect", {"width": step[1], "height": step[2]})
        elif kind == "go":
            m.cmd("WebDriver:Navigate", {"url": step[1]})
        elif kind == "wait":
            ok &= wait_results(step[1], step[2])
        elif kind == "until":
            wait_text(step[1], step[2], step[3])
        elif kind == "js":
            r = m.cmd("WebDriver:ExecuteScript", {"script": step[1], "args": []})
            if r and r.get("value") is not None:
                print("js:", r["value"])
        elif kind == "sleep":
            time.sleep(step[1])
        elif kind == "shot":
            r = m.cmd("WebDriver:TakeScreenshot", {"full": True, "hash": False})
            with open(step[1], "wb") as f:
                f.write(base64.b64decode(r["value"]))
            print("screenshot:", step[1])
    m.cmd("WebDriver:DeleteSession")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
