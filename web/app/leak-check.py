"""The p00l asset-leak check (DECISIONS 2026-12-05, "The p00l wallet stops naming a transfer's
asset"). Stage: local testing.

    python3 -I leak-check.py <rpc url> <pool> <deposit relay> <from block> <fee asset id> \
        <token of asset 1>,<token of asset 2>,... [--report]

Reads every transaction from <from block> to the head of a local chain and, for each one that
touches the pool (a deposit, directly or through the DepositRelay; a transact), lists the asset
ids an observer sees on chain: the calldata's `slotAssets` (a transact) or `assetId` (a deposit),
the pool's `Deposited` topic and the relay's `RelayedDeposit` field, and every ERC-20 `Transfer`
log of a pool asset in the receipt. Then it checks (unless --report, which only counts):

- a private transfer relayed for a fee names the fee asset and nothing else;
- a private transfer sent by its own wallet (no fee: the swap desk's payouts) names no asset;
- a withdrawal names at most its own asset (it leaves the pool) besides the fee asset.

Deposits are public by design (the asset and amount are arguments): counted, not checked.
Prints one line per action kind and a JSON summary on its last line. Only 127.0.0.1 is read.
"""
import json
import sys
import urllib.request

# Keccak of the signatures (as `cast sig` / `cast keccak` print them, 2026-12-05).
TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"  # Transfer(address,address,uint256)
DEPOSITED = "0x5e3c3eafd3caa96f7a574f5bf9a527e03765b7731d8dd1d4ef39c1c7343c46a6"  # Deposited(uint256,uint256,uint256,uint256,uint256,bytes)
relayed_topic = "0xc0a6ad677e397296fc9a26c8c152ebb21e9e0e19df67c91b06a1e86089eabe7e"  # RelayedDeposit(address,address,uint32,uint96,uint96,address,uint256,uint256)
sel_transact = "0x568cc331"  # PrivatePoolV2.transact(TxArgs, ExtData)
sel_part1 = "0x426411d2"  # PrivatePoolV2Split.transactPart1(TxArgs, ExtHead): ExtHead inline
sel_part2 = "0x67526fb2"  # PrivatePoolV2Split.transactPart2(TxArgs, ExtData, bytes)
sel_deposit = "0x495b1cba"  # PrivatePoolV2.deposit(uint32,uint96,uint256,bytes)
sel_deposit_for = "0x097f0b1c"  # DepositRelay.depositFor(SignedDeposit,bytes,bytes,Permit)

args = [a for a in sys.argv[1:] if not a.startswith("--")]
report_only = "--report" in sys.argv
rpc, pool, relay, frm, fee_asset, tokens = args[:6]
if not rpc.startswith("http://127.0.0.1:"):
    sys.exit("leak-check reads a local chain only (http://127.0.0.1:PORT)")
pool, relay = pool.lower(), relay.lower()
fee_asset = int(fee_asset)
asset_of = {t.lower(): i + 1 for i, t in enumerate(tokens.split(","))}


def call(method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(rpc, body, {"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        out = json.load(r)
    if "error" in out:
        raise SystemExit(f"{method}: {out['error']}")
    return out["result"]


def word(data, at):
    return int(data[at * 2:(at + 32) * 2] or "0", 16)


rows = []
head = int(call("eth_blockNumber", []), 16)
for b in range(int(frm), head + 1):
    blk = call("eth_getBlockByNumber", [hex(b), True])
    for tx in blk["transactions"]:
        to = (tx.get("to") or "").lower()
        data = tx["input"][2:]
        sel = "0x" + data[:8]
        body = data[8:]
        named = []  # (where, asset id): every place an asset id shows
        kind = None
        if to == pool and sel in (sel_transact, sel_part1, sel_part2):
            # The split pool (DECISIONS 2026-12-07): each part is checked as a transact.
            t = word(body, 0)
            e = 32 if sel == sel_part1 else word(body, 32)
            slots = [word(body, t + 7 * 32), word(body, t + 8 * 32)]
            w0, w1, fee, fee_slot = word(body, e + 2 * 32), word(body, e + 3 * 32), word(body, e + 4 * 32), word(body, e + 5 * 32)
            named += [("calldata slotAssets", s) for s in slots if s]
            kind = ("withdrawal" if w0 or w1 else "transfer") + (" (relayed, fee)" if fee else " (sent by its wallet, no fee)")
            kind += {sel_part1: ", part 1", sel_part2: ", part 2"}.get(sel, "")
        elif to == pool and sel == sel_deposit:
            named.append(("calldata assetId", word(body, 0)))
            kind = "deposit (direct)"
        elif to == relay and sel == sel_deposit_for:
            # SignedDeposit is static, so inline at the head: owner, pool, assetId, ...
            named.append(("calldata assetId", word(body, 2 * 32)))
            kind = "deposit (relayed)"
        else:
            continue
        rc = call("eth_getTransactionReceipt", [tx["hash"]])
        if rc["status"] != "0x1":
            continue
        for log in rc["logs"]:
            a, t0 = log["address"].lower(), log["topics"][0]
            if a in asset_of and t0 == TRANSFER:
                named.append(("token Transfer log", asset_of[a]))
            elif a == pool and t0 == DEPOSITED:
                named.append(("Deposited topic", int(log["topics"][1], 16)))
            elif a == relay and t0 == relayed_topic:
                named.append(("RelayedDeposit assetId", word(log["data"][2:], 0)))
        ids = sorted({i for _, i in named})
        ok = True
        if kind.startswith("transfer (relayed"):
            ok = ids == [fee_asset]
        elif kind.startswith("transfer (sent by"):
            ok = ids == []
        elif kind.startswith("withdrawal"):
            ok = len(set(ids) - {fee_asset}) <= 1
        rows.append({"block": b, "tx": tx["hash"], "kind": kind, "ids": ids, "mentions": len(named), "ok": ok,
                     "where": sorted({w for w, _ in named})})

kinds = {}
for r in rows:
    k = kinds.setdefault(r["kind"], {"n": 0, "ids": 0, "mentions": 0, "seen": set(), "bad": 0})
    k["n"] += 1
    k["ids"] += len(r["ids"])
    k["mentions"] += r["mentions"]
    k["seen"].update(r["ids"])
    k["bad"] += 0 if r["ok"] else 1
bad = sum(k["bad"] for k in kinds.values())
for name, k in sorted(kinds.items()):
    checked = not name.startswith("deposit")
    verdict = "count" if report_only or not checked else ("PASS" if k["bad"] == 0 else "FAIL")
    print(f"{verdict} | leak | {name} | {k['n']} actions | asset ids visible per action {k['ids'] / k['n']:.2f} "
          f"(in {k['mentions'] / k['n']:.2f} places) | ids seen: {sorted(k['seen'])}" + (f" | {k['bad']} name more than allowed" if k["bad"] else ""))
for r in rows:
    if not r["ok"]:
        print(f"  {r['kind']} in block {r['block']} names {r['ids']} ({', '.join(r['where'])})")
summary = {name: {"n": k["n"], "idsPerAction": round(k["ids"] / k["n"], 2), "placesPerAction": round(k["mentions"] / k["n"], 2), "idsSeen": sorted(k["seen"]), "bad": k["bad"]} for name, k in kinds.items()}
print(json.dumps({"feeAsset": fee_asset, "actions": len(rows), "kinds": summary}))
transacts = sum(1 for r in rows if not r["kind"].startswith("deposit"))
sys.exit(0 if report_only or (bad == 0 and transacts > 0) else 1)
