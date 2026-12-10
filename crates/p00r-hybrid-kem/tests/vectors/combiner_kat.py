#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Known answers for p00r-hybrid-kem's combiner, from a model written apart from the Rust code.

Standard library only: BLAKE2b from hashlib, X25519 as RFC 7748 §5 writes it (a Montgomery
ladder over integers), and ML-KEM-768's (ct, K) taken from Wycheproof's vectors, not computed.
The Rust test (tests/combiner.rs) reads combiner-kat.json and checks `combine`, `encaps` and
`decaps` against it. Rewrite with:

    python3 -I crates/p00r-hybrid-kem/tests/vectors/combiner_kat.py > crates/p00r-hybrid-kem/tests/vectors/combiner-kat.json

The combiner (src/lib.rs):
    key = BLAKE2b-256(personal = 16-byte label, ss_m || ss_x || epk || kpk || ct_m || ek)
"""
import hashlib
import json
import os
import sys

P = 2**255 - 19
A24 = 121665


def x25519(k: bytes, u: bytes) -> bytes:
    """RFC 7748 §5: clamp the scalar, mask the top bit of u, Montgomery ladder."""
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    n = int.from_bytes(k, "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        kt = (n >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a, b = (x2 + z2) % P, (x2 - z2) % P
        aa, bb = a * a % P, b * b % P
        e = (aa - bb) % P
        c, d = (x3 + z3) % P, (x3 - z3) % P
        da, cb = d * a % P, c * b % P
        x3 = (da + cb) ** 2 % P
        z3 = x1 * (da - cb) ** 2 % P
        x2 = aa * bb % P
        z2 = e * (aa + A24 * e) % P
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


BASE = (9).to_bytes(32, "little")


def combine(personal: bytes, ss_m, ss_x, epk, kpk, ct_m, ek) -> bytes:
    assert len(personal) == 16
    h = hashlib.blake2b(digest_size=32, person=personal)
    for part in (ss_m, ss_x, epk, kpk, ct_m, ek):
        h.update(part)
    return h.digest()


def wp(name):
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "wycheproof", name)) as f:
        return json.load(f)


def test(d, tc):
    for g in d["testGroups"]:
        for t in g["tests"]:
            if t["tcId"] == tc:
                return t
    raise KeyError(tc)


def main():
    out = []
    labels = [b"p00rPool_KDF_v2_", b"p00rSeal_KDF_v1_"]

    # 1. Synthetic inputs: every byte distinct by position, so a swapped or dropped field shows.
    ss_m = bytes(range(0x00, 0x20))
    ss_x = bytes(range(0x20, 0x40))
    epk = bytes(range(0x40, 0x60))
    kpk = bytes(range(0x60, 0x80))
    ct_m = bytes((7 * i + 1) % 256 for i in range(1088))
    ek = bytes((13 * i + 5) % 256 for i in range(1184))
    for p in labels:
        out.append({"kind": "combine", "label": "synthetic", "personal": p.hex(), "ss_m": ss_m.hex(),
                    "ss_x": ss_x.hex(), "epk": epk.hex(), "kpk": kpk.hex(), "ct_m": ct_m.hex(),
                    "ek": ek.hex(), "key": combine(p, ss_m, ss_x, epk, kpk, ct_m, ek).hex()})
    z32 = bytes(32)
    out.append({"kind": "combine", "label": "all zero", "personal": labels[0].hex(), "ss_m": z32.hex(),
                "ss_x": z32.hex(), "epk": z32.hex(), "kpk": z32.hex(), "ct_m": bytes(1088).hex(),
                "ek": bytes(1184).hex(), "key": combine(labels[0], z32, z32, z32, z32, bytes(1088), bytes(1184)).hex()})

    # 2. The whole sender path, `encaps(personal, kpk, ek, esk, m)`: X25519 from Wycheproof
    # x25519 tcId 1 (esk = its private, kpk = its public; ss_x = its shared), ML-KEM from
    # mlkem_768_encaps tcId 14 (ek, m -> c, K; the first FIPS 203 vector; tcIds 2-13 are CCTV).
    x = test(wp("x25519_test.json"), 1)
    esk, kpk_v, ss_x_v = bytes.fromhex(x["private"]), bytes.fromhex(x["public"]), bytes.fromhex(x["shared"])
    assert x25519(esk, kpk_v) == ss_x_v, "the Python X25519 model reproduces Wycheproof tcId 1"
    e = test(wp("mlkem_768_encaps_test.json"), 14)
    assert e["result"] == "valid"
    ek_v, m, c, k = (bytes.fromhex(e[f]) for f in ("ek", "m", "c", "K"))
    epk_v = x25519(esk, BASE)
    for p in labels:
        out.append({"kind": "encaps", "label": "wycheproof x25519 tcId 1 + mlkem_768_encaps tcId 14",
                    "personal": p.hex(), "kpk": kpk_v.hex(), "ek": ek_v.hex(), "esk": esk.hex(), "m": m.hex(),
                    "epk": epk_v.hex(), "ct_m": c.hex(), "ss_m": k.hex(), "ss_x": ss_x_v.hex(),
                    "key": combine(p, k, ss_x_v, epk_v, kpk_v, c, ek_v).hex()})

    # 3. The whole receiver path, `decaps(personal, x_sk, kpk, dk, ek, epk, ct_m)`: the receiver's
    # X25519 secret is x25519 tcId 1's private and the sender's epk its public; ML-KEM from
    # mlkem_768_test tcId 2 (seed -> dk, ek; c -> K).
    d = test(wp("mlkem_768_test.json"), 2)
    assert d["result"] == "valid"
    seed, ek_d, c_d, k_d = (bytes.fromhex(d[f]) for f in ("seed", "ek", "c", "K"))
    x_sk, epk_d = esk, kpk_v
    kpk_d = x25519(x_sk, BASE)
    for p in labels:
        out.append({"kind": "decaps", "label": "wycheproof x25519 tcId 1 + mlkem_768 tcId 2",
                    "personal": p.hex(), "x_sk": x_sk.hex(), "kpk": kpk_d.hex(), "seed": seed.hex(),
                    "ek": ek_d.hex(), "epk": epk_d.hex(), "ct_m": c_d.hex(), "ss_m": k_d.hex(),
                    "ss_x": ss_x_v.hex(), "key": combine(p, k_d, ss_x_v, epk_d, kpk_d, c_d, ek_d).hex()})

    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
