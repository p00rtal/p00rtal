# SPDX-License-Identifier: MIT OR Apache-2.0
"""Fetches a pool's logs over JSON-RPC (eth_getLogs) and writes poolscan's line format (local testing).

    python3 -I bench/fetch_logs.py RPC_URL POOL_ADDRESS [FROM_BLOCK] > logs.txt

One line per log, in chain order: `<block> <data hex> <topic0> [topic1 ...]`. Standard library
only. It reads logs and nothing else: no account, no key, no write. It fetches every log of the
pool, the same as any other wallet, so the node learns nothing about which notes are ours.
"""

import json
import sys
import urllib.request


RECEIVED = [0]


def rpc(url, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        raw = r.read()
    RECEIVED[0] += len(raw)
    out = json.loads(raw)
    if "error" in out:
        raise SystemExit(f"{method}: {out['error']}")
    return out["result"]


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    url, pool = sys.argv[1], sys.argv[2]
    start = int(sys.argv[3]) if len(sys.argv) > 3 else 0
    head = int(rpc(url, "eth_blockNumber", []), 16)
    step = 2000
    logs = []
    for lo in range(start, head + 1, step):
        hi = min(lo + step - 1, head)
        logs += rpc(url, "eth_getLogs", [{"address": pool, "fromBlock": hex(lo), "toBlock": hex(hi)}])
    logs.sort(key=lambda x: (int(x["blockNumber"], 16), int(x["logIndex"], 16)))
    for x in logs:
        print(int(x["blockNumber"], 16), x["data"], *x["topics"])
    print(f"{len(logs)} logs, blocks {start}..{head}, {RECEIVED[0]} JSON-RPC response bytes", file=sys.stderr)


if __name__ == "__main__":
    main()
