#!/usr/bin/env python3
"""Multichain p00ls pilot test vectors (the user's side of an inter-EVM transfer), made without any Rust or
JavaScript: a second implementation of what crates/p00r-sdk/src/mc.rs computes, so the SDK, its WASM binding and
the CLI are each checked against these bytes and not against themselves.

- the pilot's addresses, parsed from an internal record (never typed here);
- extHash / exitHash preimages and the 58 public values, written from contracts/src/multichain/PrivatePoolV2X.sol;
- the stand-in verifier's state and part 2 (contracts/script/mcpilot/PilotSplitVerifier.sol);
- every call of a journey (deposit, both parts of an exit and of a claim, push, forward, the OP portal's external
  finalize, Arbitrum's executeTransaction), with this file's own ABI encoder (nested tuples, bytes, arrays);
- the logs a client decodes (Exited, RootPushed, OP's MessagePassed and Arbitrum's L2ToL1Tx, real and the local
  mocks', ForeignRoot, Deposited, TransactBegun), msgHash and the OP withdrawal hash;
- the status rule (phase, who acts, earliest time) on a table of reads;
- one signed EIP-1559 transaction (the watcher client's RLP and RFC 6979), for the CLI's own sender.

    python3 -I crates/p00r-sdk/tests/vectors/gen_vectors_mc.py           # rewrite mc-v1.json
    python3 -I crates/p00r-sdk/tests/vectors/gen_vectors_mc.py --check   # exit 1 if it is stale

Read by: crates/p00r-sdk/tests/mc.rs, crates/p00r-sdk-wasm (src/mc.rs tests and test-node.cjs) and
crates/p00r-cli/src/mc.rs (its sender and its spends). TEST VECTORS ONLY: the secret is a public fixture; never fund
its address. Standard library only. No network. Stage: local testing.
"""

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "watchers", "p00r-watch-py"))

from p00r_watch.keccak import keccak256  # noqa: E402
from p00r_watch import ethtx  # noqa: E402

OUT = os.path.join(HERE, "mc-v1.json")
RECORD = os.path.join(ROOT, "docs", "records", "RECORD-multichain-pilot-deploy-2026-12-08.md")
P = 2013265921
CT_LEN = 1185
SECRET = 0x4D43 * (2**200) + 0x1234  # the sender fixture (public; never fund it)


def hx(b):
    return "0x" + bytes(b).hex()


def checksum(addr):
    low = addr[2:].lower()
    h = keccak256(low.encode()).hex()
    return "0x" + "".join(c.upper() if int(h[i], 16) >= 8 else c for i, c in enumerate(low))


def a(byte):
    return checksum("0x" + bytes([byte]).hex() * 20)


# ------------------------------------------------------------------ an ABI encoder of its own (nested)

def dynamic(t):
    if isinstance(t, list):
        return any(dynamic(x) for x in t)
    if t in ("bytes", "string") or t.endswith("[]"):
        return True
    m = re.fullmatch(r"(.+)\[(\d+)\]", t)
    return bool(m) and dynamic(m.group(1))


def head_size(t):
    if dynamic(t):
        return 32
    if isinstance(t, list):
        return sum(head_size(x) for x in t)
    m = re.fullmatch(r"(.+)\[(\d+)\]", t)
    if m:
        return int(m.group(2)) * head_size(m.group(1))
    return 32


def enc_one(t, v):
    if isinstance(t, list):
        return enc_seq(t, v)
    if t in ("bytes", "string"):
        b = v.encode() if isinstance(v, str) and t == "string" else (bytes.fromhex(v[2:]) if isinstance(v, str) else bytes(v))
        return len(b).to_bytes(32, "big") + b + bytes(-len(b) % 32)
    if t.endswith("[]"):
        base = t[:-2]
        return len(v).to_bytes(32, "big") + enc_seq([base] * len(v), v)
    m = re.fullmatch(r"(.+)\[(\d+)\]", t)
    if m:
        return enc_seq([m.group(1)] * int(m.group(2)), v)
    if t == "address":
        return bytes(12) + bytes.fromhex(v[2:])
    if t == "bytes32":
        b = bytes.fromhex(v[2:]) if isinstance(v, str) else bytes(v)
        assert len(b) == 32
        return b
    if t == "bool":
        return (1 if v else 0).to_bytes(32, "big")
    if t.startswith("uint"):
        bits = int(t[4:])
        v = int(v)
        assert 0 <= v < 2**bits, (t, v)
        return v.to_bytes(32, "big")
    raise ValueError(t)


def enc_seq(types, values):
    assert len(types) == len(values)
    hl = sum(head_size(t) for t in types)
    head, tail = b"", b""
    for t, v in zip(types, values):
        if dynamic(t):
            head += (hl + len(tail)).to_bytes(32, "big")
            tail += enc_one(t, v)
        else:
            head += enc_one(t, v)
    return head + tail


def sig_of(t):
    return "(" + ",".join(sig_of(x) for x in t) + ")" if isinstance(t, list) else t


def call(name, types, values):
    sel = keccak256((name + "(" + ",".join(sig_of(t) for t in types) + ")").encode())[:4]
    return sel + enc_seq(types, values)


def topic(sig):
    return keccak256(sig.encode())


def w(n):
    return int(n).to_bytes(32, "big")


def aw(addr):
    return bytes(12) + bytes.fromhex(addr[2:])


# ------------------------------------------------------------------ the p00l's hashes

def digest(h):
    d = 0
    for i in range(8):
        d |= (int.from_bytes(h[4 * i:4 * i + 4], "big") % P) << (32 * i)
    return d


def canonical(d):
    return all(((d >> (32 * i)) & 0xffffffff) < P for i in range(8))


def derive_bytes(seed, label, index):
    return keccak256(b"p00rtal-mc-pilot-v1" + seed + label.encode() + index.to_bytes(4, "big"))


def derive(seed, label, index):
    return digest(derive_bytes(seed, label, index))


HEAD = ["address", "address", "uint96", "uint96", "uint96", "uint8", "uint96", "uint64", "uint64", "bytes32", "bytes32"]
EXT = ["address", "address", "uint96", "uint96", "uint96", "uint8", "uint96", "uint64", "uint64", "bytes", "bytes"]
TXA = ["bytes", "uint256", "uint256", "uint256[2]", "uint256[2]", "uint32[2]"]
EXIT = ["uint256", "address", "uint256", "uint96"]
ROOTMSG = ["uint256", "address", "uint256", "address", "uint256", "uint64", "uint32[4]", "uint128[4]", "uint128[4]", "address", "address"]
WD = ["uint256", "address", "address", "uint256", "uint256", "bytes"]


def preimage(chain, pool, h):
    return enc_seq(["uint256", "address"] + HEAD, [chain, pool] + h)


def public_values(t, out0, out1, ext):
    v = [0] * 58

    def lanes(at, d):
        for i in range(8):
            v[at + i] = (d >> (32 * i)) & 0xffffffff

    def limbs(at, x):
        for q in range(4):
            v[at + q] = (x >> (24 * q)) & 0xffffff
    lanes(0, t["root"])
    lanes(8, t["nullifiers"][0])
    lanes(16, t["nullifiers"][1])
    lanes(24, t["commitments"][0])
    lanes(32, t["commitments"][1])
    v[40] = 0 if out0 == 0 else t["slotAssets"][0]
    limbs(41, out0)
    v[45] = 0 if out1 == 0 else t["slotAssets"][1]
    limbs(46, out1)
    lanes(50, ext)
    return v


def spend(s):
    """One spend's both parts, as mc.rs plan_spend: the stand-in proof, zero ciphertexts."""
    seed = bytes.fromhex(s["seed"][2:])
    what, k = s["what"], s["attempt"]
    nf = [derive(seed, f"{what}/nf0", k), derive(seed, f"{what}/nf1", k)]
    cm = [derive(seed, f"{what}/cm0", k), derive(seed, f"{what}/cm1", k)]
    part1 = derive_bytes(seed, f"{what}/part1", k)
    ct = bytes(CT_LEN)
    cth = keccak256(ct)
    out0 = s["withdraw0"] + s["fee"]
    slot0 = s["assetId"] if out0 else 0
    h = [s["recipient"], s["executor"], s["withdraw0"], 0, s["fee"], 0, 0, 0, s["deadline"], cth, cth]
    e = [s["recipient"], s["executor"], s["withdraw0"], 0, s["fee"], 0, 0, 0, s["deadline"], ct, ct]
    pre = preimage(s["chainId"], s["pool"], h)
    x = None
    if s.get("exit"):
        X = s["exit"]
        x = [X["destChainId"], X["destPool"], X["pB"], X["carryFee"]]
        pre += enc_seq(["bytes32"] + EXIT, [keccak256(b"p00rtal-p00l-exit-v1")] + x)
    ext = digest(keccak256(pre))
    t = {"root": s["root"], "nullifiers": nf, "commitments": cm, "slotAssets": [slot0, 0]}
    pv = public_values(t, out0, 0, ext)
    state = keccak256(part1) + keccak256(enc_seq(["uint256[]"], [pv]))
    part2 = keccak256(part1)
    targs = lambda proof: [proof, s["root"], s["rootIndex"], nf, cm, [slot0, 0]]  # noqa: E731
    if x:
        c1 = call("transactPart1Exit", [TXA, HEAD, EXIT], [targs(part1), h, x])
        c2 = call("transactPart2Exit", [TXA, EXT, EXIT, "bytes"], [targs(part2), e, x, state])
    else:
        c1 = call("transactPart1", [TXA, HEAD], [targs(part1), h])
        c2 = call("transactPart2", [TXA, EXT, "bytes"], [targs(part2), e, state])
    return {"nullifiers": [str(n) for n in nf], "commitments": [str(c) for c in cm], "part1Proof": hx(part1),
            "extHash": str(ext), "state": hx(state), "part1": hx(c1), "part2": hx(c2),
            "publicValues": [str(x) for x in pv]}


def msg_hash(m):
    return keccak256(enc_seq(ROOTMSG, m[:10] + ["0x" + "00" * 20]))


def wd_hash(wd):
    return keccak256(enc_seq(WD, wd))


# ------------------------------------------------------------------ the status rule (mc.rs assess, again)

OP_PROVE, OP_RESOLVE, ARB_CONFIRM, L1L2_BASE, L1L2_ARB, EXCL = 4711, 432444, 1921 + 1212, 365, 764, 3600


def assess(r):
    op = r["srcKind"] == 11
    g = r.get
    if g("claimed"):
        return ("claimed", "nobody", None, [])
    if g("delivered"):
        if g("foreignAt") is not None:
            ready = r["foreignAt"] + r["claimDelay"] + r["ringStep"]
            return ("claimable" if r["now"] >= ready else "delivered", "you", ready, [])
        return ("delivered", "you", None, [])
    if g("forwardedAt") is not None:
        d = L1L2_ARB if r["dstChainId"] in (421614, 3133731) else L1L2_BASE
        return ("forwarded", "rollup", r["forwardedAt"] + d, [])  # no-ip-ok: the hub's Forwarded message phase, not an HTTP header
    if g("hubArrivedAt") is not None:
        return ("at-hub", "house", None, ["forward"] if r["now"] >= r["hubArrivedAt"] + EXCL else [])
    if g("pushedAt") is None:
        return ("exited", "house", None, ["push"]) if g("exitedAt") is not None else ("started", "you", None, [])
    if not op:
        eta = r["pushedAt"] + ARB_CONFIRM
        return ("pushed", "house", eta, ["execute"] if r["now"] >= eta else [])
    if g("provenAt") is None:
        return ("pushed", "house", r["pushedAt"] + OP_PROVE, [])
    mature = r["provenAt"] + r["maturityDelay"]
    if g("gameStatus") == 1:
        return ("proven", "house", None, [])
    if g("gameStatus") == 2 and (g("gameResolvedAt") or 0) > 0:
        eta = max(r["gameResolvedAt"] + r["finalityDelay"], mature)
    elif g("gameCreatedAt") is not None:
        eta = max(r["gameCreatedAt"] + OP_RESOLVE + r["finalityDelay"], mature)
    else:
        eta = max(r["provenAt"] + OP_RESOLVE + r["finalityDelay"], mature)
    return ("proven", "house", eta, ["finalize"] if r["now"] >= eta else [])


# ------------------------------------------------------------------ build

def pilot():
    t = open(RECORD).read()
    out = {}
    for cid, b in re.findall(r"### (\d+)\n```json\n(.*?)```", t, re.S):
        d = json.loads(b)
        out[cid] = {k: d[k] for k in ("P00lHubL1", "operator", "PrivatePoolV2X", "P00lOutbox", "P00lInbox", "PilotSplitVerifier",
                                       "mUSD", "mBTC", "mETH", "assetIds") if k in d}
    assert set(out) == {"11155111", "84532", "421614"}
    return out


def build():
    pl = pilot()
    base, arb = pl["84532"], pl["421614"]
    pool, outbox = base["PrivatePoolV2X"], base["P00lOutbox"]
    me = checksum(ethtx.address_of(SECRET))
    seed = "0x" + "5e" * 32
    sb = bytes.fromhex(seed[2:])

    digests = [{"in": hx(x), "out": str(digest(x))} for x in (bytes(32), b"\xff" * 32, keccak256(b"p00rtal"))]
    derives = [{"seed": seed, "label": lab, "index": i, "out": str(derive(sb, lab, i))}
               for lab, i in (("deposit/p", 0), ("exit/pB", 0), ("exit/nf0", 2), ("claim/cm1", 1))]
    for d in derives:
        assert canonical(int(d["out"]))

    pb = derive(sb, "exit/pB", 0)
    root = derive(sb, "fixture/root", 0)
    froot = derive(sb, "fixture/foreign", 0)
    fidx = (1 << 255) | (1 << 128) | 7
    spends = []
    for s in (
        {"name": "exit base -> arb, 100 mUSD + 0.1 carry", "seed": seed, "what": "exit", "attempt": 0, "chainId": 84532, "pool": pool,
         "executor": me, "root": root, "rootIndex": 5, "assetId": base["assetIds"][0], "recipient": outbox,
         "withdraw0": 100_100_000, "fee": 0, "deadline": 1_900_000_000,
         "exit": {"destChainId": 421614, "destPool": arb["PrivatePoolV2X"], "pB": pb, "carryFee": 100_000}},
        {"name": "exit, second attempt, a relayer fee", "seed": seed, "what": "exit", "attempt": 1, "chainId": 84532, "pool": pool,
         "executor": me, "root": root, "rootIndex": 6, "assetId": base["assetIds"][0], "recipient": outbox,
         "withdraw0": 10_010_000, "fee": 5_000, "deadline": 1_900_000_000,
         "exit": {"destChainId": 421614, "destPool": arb["PrivatePoolV2X"], "pB": pb, "carryFee": 10_000}},
        {"name": "claim on arb, withdrawn to an address", "seed": seed, "what": "claim", "attempt": 0, "chainId": 421614,
         "pool": arb["PrivatePoolV2X"], "executor": me, "root": froot, "rootIndex": fidx, "assetId": arb["assetIds"][0],
         "recipient": a(0x77), "withdraw0": 100_000_000, "fee": 0, "deadline": 1_900_000_000},
        {"name": "claim, private (stays in the p00l)", "seed": seed, "what": "claim", "attempt": 0, "chainId": 421614,
         "pool": arb["PrivatePoolV2X"], "executor": me, "root": froot, "rootIndex": fidx, "assetId": 0,
         "recipient": "0x" + "00" * 20, "withdraw0": 0, "fee": 0, "deadline": 1_900_000_000},
    ):
        out = spend(s)
        p = dict(s)
        for k in ("root", "rootIndex"):
            p[k] = str(p[k])
        if "exit" in p:
            p["exit"] = dict(p["exit"], pB=str(p["exit"]["pB"]))
        spends.append({"params": p, **out})

    m = [84532, outbox, 421614, arb["PrivatePoolV2X"], root, 3, [base["assetIds"][0], 0, 0, 0],
         [300_000_000, 0, 0, 0], [300_000, 0, 0, 0], me, "0x" + "00" * 20]
    mh = msg_hash(m)
    recv = call("receiveFromL2", [ROOTMSG], [m])
    hub = pl["11155111"]["P00lHubL1"]
    wd = [7, outbox, hub, 0, 200_000, recv]
    wh = wd_hash(wd)
    arbm = {"position": 4242, "caller": arb["P00lOutbox"], "destination": hub, "arbBlock": 1000, "ethBlock": 900,
            "timestamp": 1_765_000_000, "callvalue": 0, "data": hx(recv)}
    proof = [hx(keccak256(bytes([i]))) for i in range(3)]

    cd = {
        "approve": {"args": {"spender": pool, "value": "1000000000"}, "out": hx(call("approve", ["address", "uint256"], [pool, 10**9]))},
        "deposit": {"args": {"assetId": base["assetIds"][0], "amount": "100100000", "p": str(derive(sb, "deposit/p", 0)), "ciphertext": "zero"},
                    "out": hx(call("deposit", ["uint32", "uint96", "uint256", "bytes"], [base["assetIds"][0], 100_100_000, derive(sb, "deposit/p", 0), bytes(CT_LEN)]))},
        "push": {"args": {"destChainId": 421614, "beneficiary": me, "gasLimit": 200000},
                 "out": hx(call("push", ["uint256", "address", "uint64", "uint256", "uint256"], [421614, me, 200_000, 0, 0]))},
        "forward": {"args": {"forwarder": me, "gasLimit": 500000, "maxSubmissionCost": "123456", "maxFeePerGas": "100000000"},
                    "out": hx(call("forward", [ROOTMSG, "address", "uint64", "uint256", "uint256"], [m, me, 500_000, 123456, 10**8]))},
        "opFinalizeExternal": {"args": {"submitter": pl["11155111"]["operator"]},
                               "out": hx(call("finalizeWithdrawalTransactionExternalProof", [WD, "address"], [wd, pl["11155111"]["operator"]]))},
        "arbExecute": {"args": {"proof": proof},
                       "out": hx(call("executeTransaction", ["bytes32[]", "uint256", "address", "address", "uint256", "uint256", "uint256", "uint256", "bytes"],
                                      [proof, 4242, arb["P00lOutbox"], hub, 1000, 900, 1_765_000_000, 0, recv]))},
    }

    def log(sig, indexed, data):
        return {"topics": [hx(topic(sig))] + [hx(x) for x in indexed], "data": hx(data)}
    logs = {
        "exited": {**log("Exited(uint256,uint64,uint256,uint32,uint256,uint256,bytes)", [w(421614)],
                         enc_seq(["uint64", "uint256", "uint32", "uint256", "uint256", "bytes"], [2, 12345, arb["assetIds"][0], 100_000_000, 100_000, bytes(CT_LEN)])),
                   "want": {"destChainId": 421614, "leafIndex": 2, "commitment": "12345", "dstAssetId": arb["assetIds"][0], "value": "100000000", "carryFee": "100000"}},
        "rootPushed": {**log("RootPushed(uint256,uint256,uint64,address)", [w(421614)], enc_seq(["uint256", "uint64", "address"], [root, 3, me])),
                       "want": {"destChainId": 421614, "root": str(root), "leafCount": 3, "pusher": me}},
        "opMessagePassed": {**log("MessagePassed(uint256,address,address,uint256,uint256,bytes,bytes32)", [w(7), aw(outbox), aw(hub)],
                                  enc_seq(["uint256", "uint256", "bytes", "bytes32"], [0, 200_000, recv, wh])),
                            "want": {"withdrawalHash": hx(wh), "nonce": "7", "gasLimit": "200000", "msgHash": hx(mh)}},
        "mockMessagePassed": {**log("MessagePassed(uint256,address,address,uint256,bytes)", [w(7), aw(outbox), aw(hub)],
                                    enc_seq(["uint256", "bytes"], [200_000, recv])),
                              "want": {"withdrawalHash": hx(wh), "nonce": "7", "gasLimit": "200000", "msgHash": hx(mh)}},
        "arbL2ToL1Tx": {**log("L2ToL1Tx(address,address,uint256,uint256,uint256,uint256,uint256,uint256,bytes)", [aw(hub), w(99), w(4242)],
                              enc_seq(["address", "uint256", "uint256", "uint256", "uint256", "bytes"], [arb["P00lOutbox"], 1000, 900, 1_765_000_000, 0, recv])),
                        "want": {"position": 4242, "caller": checksum(arb["P00lOutbox"]), "destination": checksum(hub), "msgHash": hx(mh)}},
        "mockL2ToL1Tx": {**log("L2ToL1Tx(uint256,address,address,bytes)", [w(4242), aw(arb["P00lOutbox"]), aw(hub)], enc_seq(["bytes"], [recv])),
                         "want": {"position": 4242, "caller": checksum(arb["P00lOutbox"]), "destination": checksum(hub), "msgHash": hx(mh)}},
        "foreignRoot": {**log("ForeignRoot(uint256,uint256,uint256,uint64)", [w(1)], enc_seq(["uint256", "uint256", "uint64"], [8, froot, 3])),
                        "want": {"route": 1, "seq": 8, "root": str(froot), "leafCount": 3}},
        "deposited": {**log("Deposited(uint256,uint256,uint256,uint256,uint256,bytes)", [w(base["assetIds"][0])],
                            enc_seq(["uint256", "uint256", "uint256", "uint256", "bytes"], [100_100_000, 777, 4, 9, bytes(CT_LEN)])),
                      "want": {"assetId": base["assetIds"][0], "amount": "100100000", "commitment": "777", "leafIndex": 4}},
        "transactBegun": {**log("TransactBegun(bytes32,uint256,uint256,uint256,bytes32)", [keccak256(b"key")],
                                enc_seq(["uint256", "uint256", "uint256", "bytes32"], [1, 2, 1_765_000_060, keccak256(b"state")])),
                          "want": {"key": hx(keccak256(b"key")), "until": 1_765_000_060}},
    }

    T0 = 1_765_000_000
    reads = [
        {"srcKind": 11, "dstChainId": 421614, "now": T0},
        {"srcKind": 11, "dstChainId": 421614, "now": T0, "exitedAt": T0 - 10},
        {"srcKind": 11, "dstChainId": 421614, "now": T0, "exitedAt": T0 - 99, "pushedAt": T0 - 60},
        {"srcKind": 11, "dstChainId": 421614, "now": T0, "exitedAt": T0 - 9000, "pushedAt": T0 - 8000, "provenAt": T0 - 3000,
         "gameCreatedAt": T0 - 3500, "gameStatus": 0, "gameResolvedAt": 0, "finalityDelay": 302400, "maturityDelay": 604800},
        {"srcKind": 11, "dstChainId": 421614, "now": T0, "pushedAt": T0 - 900000, "provenAt": T0 - 800000, "gameCreatedAt": T0 - 800500,
         "gameStatus": 2, "gameResolvedAt": T0 - 400000, "finalityDelay": 0, "maturityDelay": 0, "exitedAt": T0 - 900100},
        {"srcKind": 11, "dstChainId": 421614, "now": T0, "pushedAt": T0 - 900000, "provenAt": T0 - 800000, "gameStatus": 1,
         "finalityDelay": 0, "maturityDelay": 0, "exitedAt": T0 - 900100},
        {"srcKind": 12, "dstChainId": 84532, "now": T0, "exitedAt": T0 - 700, "pushedAt": T0 - 600},
        {"srcKind": 12, "dstChainId": 84532, "now": T0, "exitedAt": T0 - 4000, "pushedAt": T0 - 3500},
        {"srcKind": 12, "dstChainId": 84532, "now": T0, "exitedAt": T0 - 9000, "pushedAt": T0 - 8000, "hubArrivedAt": T0 - 100},
        {"srcKind": 12, "dstChainId": 84532, "now": T0, "exitedAt": T0 - 9000, "pushedAt": T0 - 8000, "hubArrivedAt": T0 - 4000},
        {"srcKind": 11, "dstChainId": 421614, "now": T0, "exitedAt": T0 - 9000, "pushedAt": T0 - 8000, "hubArrivedAt": T0 - 500, "forwardedAt": T0 - 200},
        {"srcKind": 12, "dstChainId": 84532, "now": T0, "exitedAt": T0 - 9000, "pushedAt": T0 - 8000, "hubArrivedAt": T0 - 500, "forwardedAt": T0 - 200},
        {"srcKind": 11, "dstChainId": 421614, "now": T0, "delivered": True, "foreignAt": T0 - 100, "claimDelay": 600, "ringStep": 10},
        {"srcKind": 11, "dstChainId": 421614, "now": T0, "delivered": True, "foreignAt": T0 - 700, "claimDelay": 600, "ringStep": 10},
        {"srcKind": 11, "dstChainId": 421614, "now": T0, "delivered": True, "claimed": True},
    ]
    status = []
    for r in reads:
        ph, actor, eta, mine = assess(r)
        status.append({"reads": r, "phase": ph, "actor": actor, "eta": eta, "doItMyself": mine})

    raw, txh = ethtx.eip1559(SECRET, 421614, 3, 10**8, 2 * 10**8 + 10**8, 210_000, arb["PrivatePoolV2X"], 0, call("currentRoot", [], []))
    tx = {"secret": hx(SECRET.to_bytes(32, "big")), "address": me, "chainId": 421614, "nonce": 3, "maxPriorityFeePerGas": "100000000",
          "maxFeePerGas": "300000000", "gas": 210000, "to": arb["PrivatePoolV2X"], "value": "0", "data": hx(call("currentRoot", [], [])),
          "raw": hx(raw), "hash": hx(txh)}

    return {
        "what": "multichain p00ls pilot vectors (gen_vectors_mc.py): the user's side of an inter-EVM transfer. TEST VECTORS ONLY: the secret is a public fixture; never fund it.",
        "stage": "local testing",
        "pilot": pl,
        "sender": me,
        "seed": seed,
        "digest": digests,
        "derive": derives,
        "spends": spends,
        "rootMsg": {"fields": {"srcChainId": 84532, "srcOutbox": outbox, "destChainId": 421614, "destPool": arb["PrivatePoolV2X"],
                               "root": str(root), "leafCount": 3, "dstAssetIds": [base["assetIds"][0], 0, 0, 0],
                               "burnedOut": ["300000000", "0", "0", "0"], "feesOut": ["300000", "0", "0", "0"], "pusher": me},
                    "msgHash": hx(mh), "receiveFromL2": hx(recv)},
        "withdrawal": {"nonce": "7", "sender": outbox, "target": hub, "value": "0", "gasLimit": "200000", "data": hx(recv), "hash": hx(wh)},
        "arbMessage": arbm,
        "calldata": cd,
        "logs": logs,
        "status": status,
        "tx": tx,
    }


def main():
    text = json.dumps(build(), indent=1, sort_keys=True) + "\n"
    if "--check" in sys.argv[1:]:
        if open(OUT).read() != text:
            print("mc-v1.json is stale: rerun gen_vectors_mc.py")
            return 1
        print("mc-v1.json is current")
        return 0
    with open(OUT, "w") as f:
        f.write(text)
    print(f"wrote {os.path.relpath(OUT, ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
