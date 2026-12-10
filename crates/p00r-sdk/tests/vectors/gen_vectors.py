#!/usr/bin/env python3
"""EIP-712 test vectors for crates/p00r-sdk, made without any Rust code.

A second implementation, so the SDK's digests are not checked against themselves: this script
reads the type strings, the domain names and versions and the token names out of the Solidity
sources, hashes fixed inputs by the EIP-712 rules with the watcher client's pure-Python keccak
(watchers/p00r-watch-py), and writes eip712-v1.json. The crate's tests (tests/contract.rs) read the
same Solidity files and that JSON.

    python3 -I crates/p00r-sdk/tests/vectors/gen_vectors.py           # rewrite the file
    python3 -I crates/p00r-sdk/tests/vectors/gen_vectors.py --check   # exit 1 if it is stale

Standard library only. No network. Stage: local testing.
"""

import hashlib
import hmac
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "watchers", "p00r-watch-py"))

from p00r_watch.keccak import keccak256  # noqa: E402

OUT = os.path.join(HERE, "eip712-v1.json")


def src(*path):
    return open(os.path.join(ROOT, "contracts", *path), encoding="utf-8").read()


def typehash_string(text, constant):
    """The string inside `constant = keccak256("...")`."""
    m = re.search(re.escape(constant) + r"\s*=\s*keccak256\(\s*\"([^\"]+)\"\s*\)", text, re.S)
    if not m:
        raise SystemExit(f"{constant}: type string not found")
    return m.group(1)


def eip712_ctor(text):
    m = re.search(r"EIP712\(\"([^\"]+)\",\s*\"([^\"]+)\"\)", text)
    if not m:
        raise SystemExit("EIP712(name, version) not found")
    return m.group(1), m.group(2)


def permit_name(text):
    m = re.search(r"ERC20Permit\(\"([^\"]+)\"\)", text)
    if not m:
        raise SystemExit("ERC20Permit(name) not found")
    return m.group(1)


def word(t, v):
    """One 32-byte word of a static value."""
    if t == "address":
        b = bytes.fromhex(v[2:])
        assert len(b) == 20
        return bytes(12) + b
    if t == "bytes32":
        b = bytes.fromhex(v[2:])
        assert len(b) == 32
        return b
    m = re.fullmatch(r"uint(\d+)", t)
    assert m, t
    assert 0 <= v < 1 << int(m.group(1)), (t, v)
    return v.to_bytes(32, "big")


def hash_struct(encode_type, value):
    """hashStruct of EIP-712 for a type whose members are static values or nested structs."""
    parts = re.findall(r"(\w+)\(([^)]*)\)", encode_type)
    defs = {name: [m.split(" ") for m in members.split(",")] for name, members in parts}
    primary = parts[0][0]

    def type_string(name):
        deps = set()

        def walk(n):
            for t, _ in defs[n]:
                if t in defs and t not in deps:
                    deps.add(t)
                    walk(t)

        walk(name)
        one = lambda n: n + "(" + ",".join(f"{t} {m}" for t, m in defs[n]) + ")"  # noqa: E731
        return one(name) + "".join(one(d) for d in sorted(deps))

    def hs(name, val):
        out = keccak256(type_string(name).encode())
        for t, m in defs[name]:
            out += hs(t, val[m]) if t in defs else word(t, val[m])
        return keccak256(out)

    assert type_string(primary) == encode_type, "the type string is not in EIP-712's canonical order"
    return hs(primary, value)


def separator(name, version, chain_id, contract):
    t = keccak256(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
    return keccak256(t + keccak256(name.encode()) + keccak256(version.encode()) + word("uint256", chain_id) + word("address", contract))


def digest(sep, struct_hash):
    return keccak256(b"\x19\x01" + sep + struct_hash)


# ---- secp256k1 with RFC 6979 nonces, for one signature vector (not constant time: fixtures only)

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def ec_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    lam = (3 * x1 * x1 * pow(2 * y1, -1, P) if p1 == p2 else (y2 - y1) * pow(x2 - x1, -1, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P


def ec_mul(k, point):
    out = None
    while k:
        if k & 1:
            out = ec_add(out, point)
        point = ec_add(point, point)
        k >>= 1
    return out


def address_of_key(secret):
    x, y = ec_mul(int.from_bytes(secret, "big"), G)
    return "0x" + keccak256(x.to_bytes(32, "big") + y.to_bytes(32, "big"))[12:].hex()


def sign_rfc6979(secret, digest32):
    """65 bytes r, s, v (27 or 28) with a low s, the nonce from RFC 6979 with HMAC-SHA256."""
    mac = lambda key, msg: hmac.new(key, msg, hashlib.sha256).digest()  # noqa: E731
    d, z = int.from_bytes(secret, "big"), int.from_bytes(digest32, "big")
    h1 = (z % N).to_bytes(32, "big")
    v, k = b"\x01" * 32, b"\x00" * 32
    k = mac(k, v + b"\x00" + secret + h1)
    v = mac(k, v)
    k = mac(k, v + b"\x01" + secret + h1)
    v = mac(k, v)
    while True:
        v = mac(k, v)
        nonce = int.from_bytes(v, "big")
        if 1 <= nonce < N:
            x, y = ec_mul(nonce, G)
            r, s = x % N, pow(nonce, -1, N) * (z + (x % N) * d) % N
            if r and s and x < N:
                break
        k = mac(k, v + b"\x00")
        v = mac(k, v)
    odd = y & 1
    if s > N // 2:
        s, odd = N - s, odd ^ 1
    return r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([27 + odd])


def a(byte):
    return "0x" + ("%02x" % byte) * 20


def h(byte):
    return "0x" + ("%02x" % byte) * 32


def hx(b):
    return "0x" + b.hex()


def build():
    base, ext, ext2 = src("src", "P00rtalEscrowBase.sol"), src("src", "P00rtalEscrowExt.sol"), src("src", "P00rtalEscrowExt2.sol")
    reg = src("src", "TesterRegistry.sol")
    types = {
        "Front": typehash_string(base, "_FRONT_TYPEHASH"),
        "OpenIntent": typehash_string(ext, "OPEN_INTENT_TYPEHASH"),
        "ReserveIntent": typehash_string(ext, "RESERVE_INTENT_TYPEHASH"),
        "WithdrawIntent": typehash_string(ext, "WITHDRAW_INTENT_TYPEHASH"),
        "ClaimIntent": typehash_string(ext, "CLAIM_INTENT_TYPEHASH"),
        "ReleaseUnserved": typehash_string(ext2, "RELEASE_UNSERVED_TYPEHASH"),
        "Permit": typehash_string(src("test", "ZZECPermit.t.sol"), "PERMIT_TYPEHASH"),
        "Register": typehash_string(reg, "REGISTER_TYPEHASH"),
    }
    # The Order type is the first dependency inside OpenIntent's string.
    types["Order"] = re.search(r"Order\([^)]*\)", types["OpenIntent"].split(")", 1)[1]).group(0)
    escrow_name, escrow_version = eip712_ctor(base)
    reg_name, reg_version = eip712_ctor(reg)
    test_token, zzec = permit_name(src("src", "TestZZEC.sol")), permit_name(src("src", "ZZEC.sol"))

    chain = 84532
    escrow, token, registry = a(0xE5), a(0x70), a(0x7E)
    env = {"maxFee": 5000, "executor": a(0xEC), "nonce": 259, "deadline": 2_000_000_000, "openAfter": 1_899_999_000,
           "integrator": a(0x1B), "integratorBps": 25, "ethZatRung": 99}
    order = {"direction": 0, "locker": a(0x11), "taker": a(0x7A), "amount": 10_000_000, "minFill": 2_500_000,
             "recvRoot": h(0x04), "expiry": 1_900_000_000, "nonce": 9, "agent": a(0xA9)}
    premium = {"startBps": 150, "endBps": 90, "duration": 600}
    reserve = {"orderId": h(0x0D), "amount": 1_000_000, "beneficiary": a(0xBE), "premiumBps": 120}
    withdraw = {"owner": a(0x11), "to": a(0x99), "amount": 77}
    claim_data = bytes([1, 2, 3])
    claim = {"fillId": 4, "checkpointId": 2, "lane": 1, "paymentTag": h(0x05), "dataHash": hx(keccak256(claim_data))}
    front = {"fillId": 5, "holder": a(0xBE), "fronter": a(0xF0), "asset": token, "minOut": 99, "nonce": 3, "deadline": 2_000_000_000}
    release = {"fillId": 6, "nonce": 7, "deadline": 2_000_000_000}
    permit = {"owner": a(0x11), "spender": escrow, "value": 10_000_000, "nonce": 0, "deadline": 2_000_000_000}
    commitment = keccak256(word("address", a(0xAA)) + word("bytes32", h(0x11)))
    register = {"workerKey": a(0x22), "claimCommitment": hx(commitment), "nonce": 1, "deadline": 1_900_000_000}

    # Anchor: this script must reproduce what a deployed TesterRegistry returned (forge, solc
    # 0.8.33; the vector recorded in crates/p00r-worker/src/ticket.rs): chain 11155111, registry
    # 0x34A1...C316, commitmentOf(0xaa, 0x11..11), DOMAIN_SEPARATOR(), registerDigest(vm.addr(1), c, 7, 1900000000).
    c0 = keccak256(word("address", "0x" + "00" * 19 + "aa") + word("bytes32", h(0x11)))
    assert hx(c0) == "0xef5cb546cac640baee42539553d7824bef1d6007efbe5b23cda0b12012e22441", "commitmentOf"
    s0 = separator(reg_name, reg_version, 11155111, "0x34A1D3fff3958843C43aD80F30b94c510645C316")
    assert hx(s0) == "0xdaa6d85635b4dbe77d7f57c6f0aafb4e9d5a4ace1c53926f9e55e2682ae69fac", "DOMAIN_SEPARATOR"
    r0 = {"workerKey": "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf", "claimCommitment": hx(c0), "nonce": 7, "deadline": 1_900_000_000}
    d0 = digest(s0, hash_struct(types["Register"], r0))
    assert hx(d0) == "0x53f07ba38eb3069858567e914556f82c6892fe3ee8ff5c93454bf8d3bf536597", "registerDigest"

    esc = separator(escrow_name, escrow_version, chain, escrow)
    regsep = separator(reg_name, reg_version, chain, registry)
    code = "p00r-000102030405060708090a0b0c0d0e0f"
    # Anchor for the curve code: secret 1 is forge's vm.addr(1).
    assert address_of_key((1).to_bytes(32, "big")) == "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf".lower()
    secret = bytes([0x11]) * 32
    open_digest = digest(esc, hash_struct(types["OpenIntent"], dict(env, order=order, premium=premium)))
    return {
        "signature": {"keyByte": 0x11, "address": address_of_key(secret), "digest": "open", "sig": hx(sign_rfc6979(secret, open_digest))},
        "about": "Made by gen_vectors.py from contracts/src (no Rust). Local testing; inputs are fixed fixtures.",
        "types": types,
        "domains": {"escrow": [escrow_name, escrow_version], "registry": [reg_name, reg_version], "testToken": [test_token, "1"], "zzec": [zzec, "1"]},
        "chainId": chain,
        "separators": {
            "escrow": hx(esc),
            "registry": hx(regsep),
            "testToken": hx(separator(test_token, "1", chain, token)),
            "zzec": hx(separator(zzec, "1", chain, token)),
        },
        "digests": {
            "orderId": hx(digest(esc, hash_struct(types["Order"], order))),
            "open": hx(digest(esc, hash_struct(types["OpenIntent"], dict(env, order=order, premium=premium)))),
            "reserve": hx(digest(esc, hash_struct(types["ReserveIntent"], dict(env, **reserve)))),
            "withdraw": hx(digest(esc, hash_struct(types["WithdrawIntent"], dict(env, **withdraw)))),
            "claim": hx(digest(esc, hash_struct(types["ClaimIntent"], dict(env, **claim)))),
            "front": hx(digest(esc, hash_struct(types["Front"], front))),
            "releaseUnserved": hx(digest(esc, hash_struct(types["ReleaseUnserved"], release))),
            "permitTestToken": hx(digest(separator(test_token, "1", chain, token), hash_struct(types["Permit"], permit))),
            "permitZzec": hx(digest(separator(zzec, "1", chain, token), hash_struct(types["Permit"], permit))),
            "register": hx(digest(regsep, hash_struct(types["Register"], register))),
        },
        "commitment": hx(commitment),
        "referral": {"code": code, "hash": hx(hashlib.sha256(b"p00r-faucet/v1 code" + code.encode()).digest())},
    }


def main():
    text = json.dumps(build(), indent=2, sort_keys=True) + "\n"
    if "--check" in sys.argv[1:]:
        if open(OUT, encoding="utf-8").read() != text:
            print("eip712-v1.json is stale: rerun gen_vectors.py")
            return 1
        print("eip712-v1.json is current")
        return 0
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"wrote {os.path.relpath(OUT, ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
