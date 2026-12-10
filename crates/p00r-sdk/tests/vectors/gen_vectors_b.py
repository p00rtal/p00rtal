#!/usr/bin/env python3
"""Set B test vectors for crates/p00r-sdk, made without any Rust code.

A second implementation of what set B computes, so the crate is not checked against itself:
- Lane T receivers, tags, claim data and the fill binding, by the watcher client's own rules
  (watchers/p00r-watch-py: `rules.py` and its ABI encoder), which judge real claims;
- the A15 fee cap and the R10 ladder, with the constants read out of P00rtalEscrowBase.sol;
- the escrow's event topics, from the `event` declarations in the Solidity source;
- the `eth_signTypedData_v4` documents of gen_vectors.py's fixed inputs, with the types parsed
  from the contracts' type strings (EIP-55 checksums computed here);
- the registration ticket line.

    python3 -I crates/p00r-sdk/tests/vectors/gen_vectors_b.py           # rewrite setb-v1.json
    python3 -I crates/p00r-sdk/tests/vectors/gen_vectors_b.py --check   # exit 1 if it is stale

Standard library only. No network. Stage: local testing.
"""

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "watchers", "p00r-watch-py"))
sys.path.insert(0, HERE)

from p00r_watch import abi, rules  # noqa: E402
from p00r_watch.keccak import keccak256  # noqa: E402
import gen_vectors as c1  # noqa: E402  (the first slice's script: its types, fixtures and EIP-712 code)

OUT = os.path.join(HERE, "setb-v1.json")


def hx(b):
    return "0x" + b.hex()


def checksum(addr):
    """EIP-55."""
    low = addr[2:].lower()
    h = keccak256(low.encode()).hex()
    return "0x" + "".join(c.upper() if c.isalpha() and int(h[i], 16) >= 8 else c for i, c in enumerate(low))


def u256(i):
    return i.to_bytes(32, "big")


# ---------------------------------------------------------------- Lane T


def tree_levels(leaves):
    levels = [leaves]
    while len(levels[-1]) > 1:
        lv = levels[-1]
        levels.append([keccak256(lv[i] + lv[i + 1]) for i in range(0, len(lv), 2)])
    return levels


def path_of(levels, index):
    return [levels[i][(index >> i) ^ 1] for i in range(8)]


def lane_t():
    receivers = [(f"tmLeaf{j}", keccak256(u256(j))) for j in range(256)]
    levels = tree_levels([rules.lane_t_leaf(t, s) for t, s in receivers])
    root = levels[8][0]
    out = {"fixedTree": {"leaves": "tmLeaf{j}, keccak256(uint256 j)", "root": hx(root), "paths": {}}}
    for k in (0, 9, 255):
        p = path_of(levels, k)
        t, s = receivers[k]
        assert rules.recv_root(rules.lane_t_leaf(t, s), k, p) == root
        out["fixedTree"]["paths"][str(k)] = [hx(x) for x in p]
    txid = "ab" * 32
    t, s = receivers[9]
    data = abi.encode(["string", "uint32", "string", "bytes32", "bytes32[8]"], [txid, 3, t, s, path_of(levels, 9)])
    assert rules.decode_lane_t(data)[0] == txid
    out["claimData"] = {"txid": txid, "vout": 3, "leaf": 9, "data": hx(data), "tag": hx(rules.lane_t_tag(txid, 3))}
    # one t-address, salts keccak256(abi.encode(orderSalt, j)): the worker's tree for a one-address wallet
    order_salt = bytes([1]) * 32
    salts = [keccak256(abi.encode(["bytes32", "uint256"], [order_salt, j])) for j in range(256)]
    one = tree_levels([rules.lane_t_leaf("tmAbc", s) for s in salts])
    out["oneAddress"] = {"taddr": "tmAbc", "orderSalt": hx(order_salt), "root": hx(one[8][0]), "salt7": hx(salts[7])}
    escrow, filler, beneficiary = c1.a(0xE5), c1.a(0xF1), c1.a(0xBE)
    binding = keccak256(abi.encode(["string", "uint256", "address", "uint256", "address", "address"],
                                   ["p00rtal-fill", 84532, escrow, 7, filler, beneficiary]))
    out["fillBinding"] = {"chainId": 84532, "escrow": escrow, "fillId": 7, "filler": filler, "beneficiary": beneficiary, "binding": hx(binding)}
    return out


# ---------------------------------------------------------------- fees (A15)


def fees():
    base = c1.src("src", "P00rtalEscrowBase.sol")
    r10 = int(re.search(r"_R10\s*=\s*(0x[0-9a-fA-F_]+)", base).group(1).replace("_", ""), 16)
    m0 = int(re.search(r"_FEE_CAP_M0_BPS\s*=\s*([0-9_]+)", base).group(1).replace("_", ""))
    mant = [(r10 >> (16 * i)) & 0xFFFF for i in range(10)]

    def rate100(r):
        return mant[r % 10] * 10 ** (r // 10)

    def rung_for(zat_per_eth):
        return next(r for r in range(256) if rate100(r) >= zat_per_eth * 100)

    def cap(gas, price, rung, share):
        num = gas * price * rate100(rung) * m0
        den = (10_000 - share) * 10**18 * 100
        return (num + den - 1) // den

    def want(gas, price, share, zat_per_eth=10**10, margin=2000, floor=0):
        cost = (gas * price * zat_per_eth + 10**18 - 1) // 10**18
        need = max((cost * (10_000 + margin) + 9_999) // 10_000, floor)
        # the least fee whose net of floor(fee x share / 10^4) covers `need`
        lo, hi = 0, need * 2 + 10
        while lo < hi:
            mid = (lo + hi) // 2
            if mid - mid * share // 10_000 >= need:
                hi = mid
            else:
                lo = mid + 1
        return lo

    def suggest(gas, price, share, cap_):
        w = want(gas, price, share)
        if w > cap_:
            return None
        return min((w * 12_500 + 9_999) // 10_000, cap_)

    cases = [(300_000, 1_000_000_000, 1_500), (120_000, 10_000_000, 1_500), (840_000, 3_000_000_000, 3_000), (1, 1, 0)]
    return {
        "mantissas": mant,
        "m0Bps": m0,
        "rungFor": [[z, rung_for(z)] for z in (1, 10**10, 10**10 + 1, 37 * 10**8, 2_500_000_000_000)],
        "feeCap": [[g, p, r, s, str(cap(g, p, r, s))] for (g, p, r, s) in [(100_000, 10**9, 100, 0), (300_000, 7 * 10**9, 101, 1_500), (1, 1, 0, 0), (25_000, 123_456_789, 255, 9_999)]],
        "want": [[g, p, s, str(want(g, p, s))] for (g, p, s) in cases],
        "suggest": [[g, p, s, str(c), None if suggest(g, p, s, c) is None else str(suggest(g, p, s, c))] for (g, p, s) in cases for c in (2**128 - 1, 5_000_000)],
    }


# ---------------------------------------------------------------- events


def events():
    base = c1.src("src", "P00rtalEscrowBase.sol")
    order = re.search(r"Order\(([^)]*)\)", c1.typehash_string(base, "_ORDER_TYPEHASH")).group(1)
    order_tuple = "(" + ",".join(m.split(" ")[0] for m in order.split(",")) + ")"
    out = {}
    for name, params in re.findall(r"event\s+(\w+)\s*\(([^)]*)\)\s*;", base, re.S):
        types = []
        for p in params.split(","):
            words = [w for w in p.split() if w != "indexed"]
            if not words:
                continue
            t = words[0]
            types.append(order_tuple if t == "Order" else t)
        out[name] = hx(keccak256(f"{name}({','.join(types)})".encode()))
    return out


# ---------------------------------------------------------------- typed data


def typed_data():
    """gen_vectors.py's fixed inputs as eth_signTypedData_v4 documents."""
    b = c1.build()
    types = b["types"]

    def fields(encode_type):
        return {n: [{"name": m.split(" ")[1], "type": m.split(" ")[0]} for m in members.split(",")]
                for n, members in re.findall(r"(\w+)\(([^)]*)\)", encode_type)}

    def value(t, v):
        if t == "address":
            return checksum(v)
        if t == "bytes32":
            return v.lower()
        m = re.fullmatch(r"uint(\d+)", t)
        if m:
            return v if int(m.group(1)) <= 32 else str(v)
        raise ValueError(t)

    def message(defs, name, val):
        return {f["name"]: (message(defs, f["type"], val[f["name"]]) if f["type"] in defs else value(f["type"], val[f["name"]])) for f in defs[name]}

    def doc(primary, dom, chain, contract, val):
        defs = fields(types[primary])
        tys = {"EIP712Domain": [{"name": "name", "type": "string"}, {"name": "version", "type": "string"},
                                {"name": "chainId", "type": "uint256"}, {"name": "verifyingContract", "type": "address"}]}
        tys.update(defs)
        return {"types": tys, "primaryType": primary, "domain": {"name": dom[0], "version": dom[1], "chainId": chain, "verifyingContract": checksum(contract)},
                "message": message(defs, primary, val)}

    a, h = c1.a, c1.h
    chain, escrow, token, registry = 84532, a(0xE5), a(0x70), a(0x7E)
    env = {"maxFee": 5000, "executor": a(0xEC), "nonce": 259, "deadline": 2_000_000_000, "openAfter": 1_899_999_000,
           "integrator": a(0x1B), "integratorBps": 25, "ethZatRung": 99}
    order = {"direction": 0, "locker": a(0x11), "taker": a(0x7A), "amount": 10_000_000, "minFill": 2_500_000,
             "recvRoot": h(0x04), "expiry": 1_900_000_000, "nonce": 9, "agent": a(0xA9)}
    premium = {"startBps": 150, "endBps": 90, "duration": 600}
    claim = {"fillId": 4, "checkpointId": 2, "lane": 1, "paymentTag": h(0x05), "dataHash": hx(keccak256(bytes([1, 2, 3])))}
    commitment = keccak256(c1.word("address", a(0xAA)) + c1.word("bytes32", h(0x11)))
    esc = b["domains"]["escrow"]
    docs = {
        "open": doc("OpenIntent", esc, chain, escrow, dict(env, order=order, premium=premium)),
        "reserve": doc("ReserveIntent", esc, chain, escrow, dict(env, orderId=h(0x0D), amount=1_000_000, beneficiary=a(0xBE), premiumBps=120)),
        "withdraw": doc("WithdrawIntent", esc, chain, escrow, dict(env, owner=a(0x11), to=a(0x99), amount=77)),
        "claim": doc("ClaimIntent", esc, chain, escrow, dict(env, **claim)),
        "front": doc("Front", esc, chain, escrow, {"fillId": 5, "holder": a(0xBE), "fronter": a(0xF0), "asset": token, "minOut": 99, "nonce": 3, "deadline": 2_000_000_000}),
        "releaseUnserved": doc("ReleaseUnserved", esc, chain, escrow, {"fillId": 6, "nonce": 7, "deadline": 2_000_000_000}),
        "permitTestToken": doc("Permit", b["domains"]["testToken"], chain, token, {"owner": a(0x11), "spender": escrow, "value": 10_000_000, "nonce": 0, "deadline": 2_000_000_000}),
        "register": doc("Register", b["domains"]["registry"], chain, registry, {"workerKey": a(0x22), "claimCommitment": hx(commitment), "nonce": 1, "deadline": 1_900_000_000}),
    }
    return docs


def ticket():
    claim, salt = "0x" + "00" * 19 + "aa", bytes([0x11]) * 32
    c = keccak256(c1.word("address", claim) + salt)
    return {"claim": checksum(claim), "salt": hx(salt), "line": f"p00r-ticket-v1:{checksum(claim)}:{salt.hex()}:{c[:4].hex()}"}


def build():
    return {
        "about": "Made by gen_vectors_b.py from contracts/src and the watcher's Lane T rules (no Rust). Local testing; inputs are fixed fixtures.",
        "laneT": lane_t(),
        "fees": fees(),
        "eventTopics": events(),
        "typedData": typed_data(),
        "ticket": ticket(),
    }


def main():
    text = json.dumps(build(), indent=1, sort_keys=True) + "\n"
    if "--check" in sys.argv[1:]:
        if open(OUT, encoding="utf-8").read() != text:
            print("setb-v1.json is stale: rerun gen_vectors_b.py")
            return 1
        print("setb-v1.json is current")
        return 0
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"wrote {os.path.relpath(OUT, ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
