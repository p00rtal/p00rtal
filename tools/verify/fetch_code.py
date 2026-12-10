#!/usr/bin/env python3
"""Read the live contracts' code for the private check: eth_chainId and eth_getCode only (read only, no keys).

Stage: private testnet. Python stdlib only. Every request goes through the given proxy (socks5h: the proxy
resolves the host names, so nothing leaks to the local resolver); `--proxy none` is refused unless
`--allow-direct` is also given.

  python3 -I tools/verify/fetch_code.py --proxy socks5h://127.0.0.1:19050 \\
      --rpc 84532=https://sepolia.base.org --rpc 421614=https://sepolia-rollup.arbitrum.io/rpc \\
      --rpc 11155111=https://ethereum-sepolia-rpc.publicnode.com --out /tmp/onchain-code.json

The addresses are tools/verify/manifest.json's (every chain given an --rpc). Several --rpc for one chain are
tried in order. Writes {chainId: {address: "0x<code>"}}, the input of live_bytecode.py compare. Each chain's
eth_chainId must answer the expected id before any code is read.
"""
from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import socket
import ssl
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
UA = "rpc-client/1.0"


def socks5_connect(proxy_host: str, proxy_port: int, host: str, port: int, timeout: float) -> socket.socket:
    """A TCP stream to host:port through a SOCKS5 proxy, the proxy resolving the name (socks5h)."""
    s = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        s.sendall(b"\x05\x01\x00")  # version 5, one method: no authentication
        if _recv(s, 2) != b"\x05\x00":
            raise OSError("SOCKS5 proxy refused the no-authentication method")
        name = host.encode("idna")
        if len(name) > 255:
            raise OSError("host name too long")
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + port.to_bytes(2, "big"))
        ver, rep, _, atyp = _recv(s, 4)
        if ver != 5 or rep != 0:
            raise OSError(f"SOCKS5 connect to {host}:{port} failed (reply {rep})")
        skip = {1: 4, 4: 16}.get(atyp)
        if skip is None:
            skip = _recv(s, 1)[0]
        _recv(s, skip + 2)
        return s
    except BaseException:
        s.close()
        raise


def _recv(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise OSError("proxy closed the connection")
        buf += chunk
    return buf


class Rpc:
    def __init__(self, url: str, proxy, timeout: float):
        u = urlsplit(url)
        if u.scheme not in ("http", "https"):
            raise SystemExit(f"{url}: http or https only")
        self.url, self.u, self.proxy, self.timeout = url, u, proxy, timeout
        self.host = u.hostname
        self.port = u.port or (443 if u.scheme == "https" else 80)
        self.path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        self.next_id = 1

    def _connection(self) -> http.client.HTTPConnection:
        if self.proxy is None:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        else:
            sock = socks5_connect(self.proxy[0], self.proxy[1], self.host, self.port, self.timeout)
        if self.u.scheme == "https":
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=self.host)
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        conn.sock = sock
        return conn

    def call(self, method: str, params: list):
        body = json.dumps({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
        self.next_id += 1
        conn = self._connection()
        try:
            conn.request("POST", self.path, body=body,
                         headers={"Content-Type": "application/json", "User-Agent": UA, "Host": self.u.netloc})
            resp = conn.getresponse()
            data = resp.read()
        finally:
            conn.close()
        if resp.status != 200:
            raise OSError(f"HTTP {resp.status}")
        msg = json.loads(data)
        if "error" in msg:
            raise OSError(f"RPC error {msg['error']}")
        return msg["result"]


def parse_proxy(s: str):
    if s == "none":
        return None
    u = urlsplit(s)
    if u.scheme != "socks5h":
        raise SystemExit("--proxy must be socks5h://HOST:PORT (the proxy resolves names) or none")
    return (u.hostname, u.port or 1080)


def with_failover(rpcs: list, method: str, params: list, tries: int = 3):
    last = None
    for attempt in range(tries):
        for rpc in rpcs:
            try:
                return rpc.call(method, params)
            except (OSError, ValueError, http.client.HTTPException) as e:
                last = f"{rpc.host}: {e}"
                print(f"  retry ({last})", file=sys.stderr)
        time.sleep(2 * (attempt + 1))
    raise SystemExit(f"{method} failed on every RPC: {last}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rpc", action="append", required=True, metavar="CHAIN=URL")
    ap.add_argument("--proxy", required=True, help="socks5h://127.0.0.1:PORT (Tor), or none with --allow-direct")
    ap.add_argument("--allow-direct", action="store_true")
    ap.add_argument("--manifest", default=str(HERE / "manifest.json"))
    ap.add_argument("--block", default="latest", help="block tag or number for eth_getCode (default latest)")
    ap.add_argument("--timeout", type=float, default=60.0)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)

    proxy = parse_proxy(args.proxy)
    if proxy is None and not args.allow_direct:
        ap.error("--proxy none reads the chains without Tor: add --allow-direct to mean it")
    if proxy is not None:
        try:
            if not ipaddress.ip_address(proxy[0]).is_loopback:
                print(f"note: the proxy {proxy[0]} is not on this machine", file=sys.stderr)
        except ValueError:
            pass

    by_chain: dict = {}
    for spec in args.rpc:
        chain, _, url = spec.partition("=")
        if not url:
            ap.error(f"--rpc {spec}: want CHAIN=URL")
        by_chain.setdefault(int(chain), []).append(Rpc(url, proxy, args.timeout))

    man = json.loads(Path(args.manifest).read_text())
    want: dict = {}
    for c in man["contracts"]:
        want.setdefault(c["chain"], [])
        if c["address"] not in want[c["chain"]]:
            want[c["chain"]].append(c["address"])
    missing = sorted(set(want) - set(by_chain))
    if missing:
        print(f"note: no --rpc for chain(s) {missing}: their contracts are not read", file=sys.stderr)

    block = args.block if not args.block.isdigit() else hex(int(args.block))
    out: dict = {}
    for chain, rpcs in sorted(by_chain.items()):
        got = int(with_failover(rpcs, "eth_chainId", []), 16)
        if got != chain:
            raise SystemExit(f"--rpc for {chain} answers chain {got}: refusing to read it")
        head = int(with_failover(rpcs, "eth_blockNumber", []), 16)
        print(f"chain {chain}: head {head}, {len(want.get(chain, []))} addresses", file=sys.stderr)
        out[str(chain)] = {}
        for addr in want.get(chain, []):
            code = with_failover(rpcs, "eth_getCode", [addr, block])
            out[str(chain)][addr] = code
            print(f"  {addr} {max(0, (len(code) - 2) // 2)} B", file=sys.stderr)
    Path(args.out).write_text(json.dumps(out, indent=1) + "\n")
    print(f"wrote {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
