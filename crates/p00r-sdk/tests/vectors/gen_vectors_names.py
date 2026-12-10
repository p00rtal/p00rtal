#!/usr/bin/env python3
"""p00rnames test vectors (an internal record §8), made without any Rust or JavaScript.

A second implementation of what the names screens sign, so the SDK, its WASM binding, the CLI and
the web app are each checked against these bytes and not against themselves: the type strings and
the domain are read out of contracts/src/names/P00rNameRegistry.sol, the digests are EIP-712 by
gen_vectors.py's code (the watcher client's pure-Python keccak), the signatures RFC 6979 by the
same script's curve code, and the executor's bodies (`POST /intent/v1/intent`, kind `name`) are
written in the form crates/p00r-worker/src/intentapi.rs `parse_name` reads.

    python3 -I crates/p00r-sdk/tests/vectors/gen_vectors_names.py           # rewrite names-v1.json
    python3 -I crates/p00r-sdk/tests/vectors/gen_vectors_names.py --check   # exit 1 if it is stale

Read by: crates/p00r-sdk/tests/names.rs (digests, typed data, signatures), crates/p00r-sdk-wasm
(src/api.rs tests and test-node.cjs: the binding's digests, typed data and TabKey signatures),
crates/p00r-cli/src/name.rs (the CLI's claim body) and web/app/test-names.mjs (the app's bodies).

TEST VECTORS ONLY: the two secrets are public fixtures; never fund their addresses. Standard
library only. No network. Stage: local testing.
"""

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "watchers", "p00r-watch-py"))
sys.path.insert(0, HERE)

from p00r_watch.keccak import keccak256  # noqa: E402
import gen_vectors as c1  # noqa: E402  (its EIP-712 and secp256k1 code)

OUT = os.path.join(HERE, "names-v1.json")
CHAIN = 84532
# The private testnet's P00rNameRegistry (an internal record).
REGISTRY = "0x1DBCE6262C5FAaf81b769D83E9e05b16775e466e"
OWNER_SECRET = bytes([0x42]) * 32  # the name owner's key (index 2 of the words, in the app)
ENS_SECRET = bytes([0x43]) * 32  # the holder of label.eth, for the sunrise
CODE = "p00r-000102030405060708090a0b0c0d0e0f"


def hx(b):
    return "0x" + b.hex()


def checksum(addr):
    low = addr[2:].lower()
    h = keccak256(low.encode()).hex()
    return "0x" + "".join(c.upper() if c.isalpha() and int(h[i], 16) >= 8 else c for i, c in enumerate(low))


def labelhash(label):
    """The registry's `_labelhash` filter, then keccak256; None when refused."""
    b = label.encode()
    if not b or len(b) > 63:
        return None
    if any(c <= 0x20 or c == 0x2E or 0x41 <= c <= 0x5A or c == 0x7F for c in b):
        return None
    if len(b) >= 4 and b[2:4] == b"--":
        return None
    return keccak256(b)


def ext_hash(z, r):
    if not z and not r:
        return bytes(32)
    return keccak256(keccak256(z) + keccak256(r))


def build():
    reg = c1.src("src", "names", "P00rNameRegistry.sol")
    types = {k.title(): c1.typehash_string(reg, f"{k}_TYPEHASH") for k in ("CLAIM", "UPDATE", "RENEW", "TRANSFER", "RELEASE", "SUNRISE")}
    name, version = c1.eip712_ctor(reg)
    sep = c1.separator(name, version, CHAIN, REGISTRY)
    owner = checksum(c1.address_of_key(OWNER_SECRET))
    ens = checksum(c1.address_of_key(ENS_SECRET))
    ZERO = "0x" + "00" * 20

    def fields(encode_type):
        return [{"name": m.split(" ")[1], "type": m.split(" ")[0]} for m in re.fullmatch(r"\w+\(([^)]*)\)", encode_type).group(1).split(",")]

    def value(t, v):
        if t == "address":
            return checksum(v)
        if t == "bytes32":
            return v.lower()
        return v if int(t[4:]) <= 32 else str(v)

    def doc(primary, val):
        fs = fields(types[primary])
        return {"types": {"EIP712Domain": [{"name": "name", "type": "string"}, {"name": "version", "type": "string"},
                                           {"name": "chainId", "type": "uint256"}, {"name": "verifyingContract", "type": "address"}],
                          primary: fs},
                "primaryType": primary, "domain": {"name": name, "version": version, "chainId": CHAIN, "verifyingContract": REGISTRY},
                "message": {f["name"]: value(f["type"], val[f["name"]]) for f in fs}}

    items = []

    def item(case, op, primary, msg, struct, secret=OWNER_SECRET, extra=None):
        """msg: the body's `message` (label as text, numbers as decimal strings); struct: the EIP-712 values."""
        d = c1.digest(sep, c1.hash_struct(types[primary], struct))
        sig = hx(c1.sign_rfc6979(secret, d))
        body = {"v": 1, "kind": "name", "op": op, "message": msg, "sig": sig}
        body.update(extra or {})
        items.append({"case": case, "primaryType": primary, "request": {"domain": {"chainId": CHAIN, "verifyingContract": REGISTRY}, "message": msg},
                      "typedData": doc(primary, struct), "digest": hx(d), "signer": checksum(c1.address_of_key(secret)), "sig": sig, "body": body})
        return d, sig

    def claim_msg(label, p, z, r, opt, nonce, deadline):
        return {"label": label, "owner": owner, "p00lAddrHash": p, "zcashShielded": hx(z), "resolverRef": hx(r), "evmOptIn": checksum(opt),
                "nonce": str(nonce), "deadline": str(deadline)}

    def claim_struct(label, p, z, r, opt, nonce, deadline):
        return {"label": hx(labelhash(label)), "owner": owner, "p00lAddrHash": p, "extHash": hx(ext_hash(z, r)), "evmOptIn": opt, "nonce": nonce, "deadline": deadline}

    p, p2 = c1.h(0x77), c1.h(0x78)
    # The CLI's claim (`name claim`: no zcash, no resolver, no opt-in) and one with a Zcash address.
    a = ("alice", p, b"", b"", ZERO, 1, 1_900_000_000)
    item("claim", "claim", "Claim", claim_msg(*a), claim_struct(*a), extra={"code": CODE})
    a = ("hello", p, b"utest1example", b"", ZERO, 3, 1_900_000_600)
    item("claim-zcash", "claim", "Claim", claim_msg(*a), claim_struct(*a), extra={"code": CODE})
    # The owner's intents, under the record's generation (N-04) and its next nonce (N-01).
    z, r, opt = b"utest1new", b"", c1.a(0xE0)
    item("update", "update", "Update",
         {"label": "alice", "p00lAddrHash": p2, "zcashShielded": hx(z), "resolverRef": hx(r), "evmOptIn": checksum(opt), "generation": "1", "nonce": "2", "deadline": "1900000000"},
         {"label": hx(labelhash("alice")), "p00lAddrHash": p2, "extHash": hx(ext_hash(z, r)), "evmOptIn": opt, "generation": 1, "nonce": 2, "deadline": 1_900_000_000})
    item("renew", "renew", "Renew", {"label": "alice", "generation": "1", "nonce": "3", "deadline": "1900000000"},
         {"label": hx(labelhash("alice")), "generation": 1, "nonce": 3, "deadline": 1_900_000_000})
    item("transfer", "transfer", "Transfer", {"label": "alice", "newOwner": checksum(c1.a(0x99)), "generation": "1", "nonce": "4", "deadline": "1900000000"},
         {"label": hx(labelhash("alice")), "newOwner": c1.a(0x99), "generation": 1, "nonce": 4, "deadline": 1_900_000_000})
    item("release", "release", "Release", {"label": "alice", "generation": "2", "nonce": "7", "deadline": "1900000000"},
         {"label": hx(labelhash("alice")), "generation": 2, "nonce": 7, "deadline": 1_900_000_000})
    # The sunrise: the holder of demo.eth signs Sunrise over the claim's nonce and its own deadline
    # (its wallet, not the words); the owner key signs the claim; both go with an invite code (N-02).
    ens_deadline = 1_900_003_600
    _, ens_sig = item("sunrise-ens", None, "Sunrise", {"label": "demo", "owner": owner, "nonce": "1", "deadline": str(ens_deadline)},
                      {"label": hx(labelhash("demo")), "owner": owner, "nonce": 1, "deadline": ens_deadline}, secret=ENS_SECRET)
    items[-1].pop("body")  # not an executor body: the holder's signature rides in the sunrise claim
    a = ("demo", p, b"", b"", ZERO, 1, 1_900_000_000)
    item("sunrise", "sunrise", "Claim", claim_msg(*a), claim_struct(*a), extra={"ensDeadline": str(ens_deadline), "ensSig": ens_sig, "code": CODE})

    labels = {"ok": {l: hx(labelhash(l)) for l in ["alice", "demo", "a--b", "ab-", "ñandú", "a" * 63]},
              "refused": ["", "Alice", "al ice", "al.ice", "ab--c", "a\u007fb", "a" * 64]}
    assert all(labelhash(l) is None for l in labels["refused"])
    exts = [{"zcashShielded": hx(z), "resolverRef": hx(r), "extHash": hx(ext_hash(z, r))} for z, r in [(b"", b""), (b"utest1example", b""), (b"", b"ref"), (b"u1", b"r1")]]
    return {
        "about": "Made by gen_vectors_names.py from contracts/src/names (no Rust, no JavaScript). TEST VECTORS ONLY: the secrets are public fixtures; never fund their addresses.",
        "chainId": CHAIN,
        "registry": REGISTRY,
        "domainSeparator": hx(sep),
        "ownerSecret": hx(OWNER_SECRET),
        "owner": owner,
        "ensSecret": hx(ENS_SECRET),
        "ensHolder": ens,
        "code": CODE,
        "labels": labels,
        "extHashes": exts,
        "items": items,
    }


def main():
    text = json.dumps(build(), indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    if "--check" in sys.argv[1:]:
        if open(OUT, encoding="utf-8").read() != text:
            print("names-v1.json is stale: rerun gen_vectors_names.py")
            return 1
        print("names-v1.json is current")
        return 0
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"wrote {os.path.relpath(OUT, ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
