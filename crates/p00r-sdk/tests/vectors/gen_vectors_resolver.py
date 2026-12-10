#!/usr/bin/env python3
"""p00rnames resolver vectors (an internal record §7), made without any Rust
or JavaScript: a second implementation of the resolver kit's rules, so crates/p00r-sdk (src/resolve.rs,
tests/resolver.rs), its WASM binding (test-node.cjs) and the copyable JS example
(web/app/names-resolve-example.mjs) are each checked against these bytes and not against themselves.

    python3 -I crates/p00r-sdk/tests/vectors/gen_vectors_resolver.py           # rewrite resolver-v1.json
    python3 -I crates/p00r-sdk/tests/vectors/gen_vectors_resolver.py --check   # exit 1 if it is stale

What it holds: name parsing (endings, case, refusals), the registry's raw answers (recordOf and
ownerOf return words, RecordSet logs) for alice, bob, charlie and the failure cases, and what a
resolver must return for each, with the payment choice under several priorities and wallet
capabilities. The selectors and the event topic are computed here from their signatures.
`voidRule`: the rule that voids a record's values after a transfer, with positive evidence
(audit-fable F-NAMES-02), as cases every reader runs: the SDK (tests/resolver.rs), the WASM
binding, the worker's names resolver, the CLI (crates/p00r-cli/src/name.rs) and the web app
(web/app/test-names.mjs).

The Zcash addresses are format-shaped fixtures (right prefix and length), not real addresses;
never pay them. Standard library only. No network. Stage: local testing.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "watchers", "p00r-watch-py"))

from p00r_watch.keccak import keccak256  # noqa: E402

OUT = os.path.join(HERE, "resolver-v1.json")
REGISTRY = "0x1DBCE6262C5FAaf81b769D83E9e05b16775e466e"
# The four deployed endings, then the 15 proposed in an internal record.
ENDINGS = ["p00r", "poor", "pobre", "pauvre", "qiong", "garib", "faqir", "gorib", "miskin", "gharib", "bedny", "arme",
           "mazushii", "ngheo", "peda", "maskini", "fakir", "talaka", "mahirap"]
PRIORITY = ["p00l", "zcashShielded", "zcashTransparent", "evm"]
PRIVATE = {"p00l", "zcashShielded"}

UA = "u1" + "q" * 104  # 106 bytes, the size of an Orchard-only unified address
ZS = "zs1" + "x" * 75  # 78 bytes, a Sapling address's length
T1 = "t1" + "N" * 33  # 35 bytes, a P2PKH transparent address's length
T1B = "t1" + "M" * 33


def hx(b):
    return "0x" + b.hex()


def checksum(addr):
    low = addr[2:].lower()
    h = keccak256(low.encode()).hex()
    return "0x" + "".join(c.upper() if c.isalpha() and int(h[i], 16) >= 8 else c for i, c in enumerate(low))


def sel(sig):
    return keccak256(sig.encode())[:4]


def word(n):
    return n.to_bytes(32, "big")


def aw(addr):
    return bytes(12) + bytes.fromhex(addr[2:])


def dyn(b):
    return word(len(b)) + b + bytes((-len(b)) % 32)


def labelhash(label):
    b = label.encode()
    if not b or len(b) > 63:
        return None
    if any(c <= 0x20 or c == 0x2E or 0x41 <= c <= 0x5A or c == 0x7F for c in b):
        return None
    if len(b) >= 4 and b[2:4] == b"--":
        return None
    return keccak256(b)


def parse(name):
    """(label, ending, labelhash) or an error code, by the kit's rules (design §5.1)."""
    n = name.strip()
    if not n:
        return "bad_name"
    if not n.isascii():
        return "needs_normalizer"
    n = n.lower()
    if "." in n:
        label, ending = n.split(".", 1)
        if ending not in ENDINGS:
            return "bad_name" if "." in ending else "unknown_ending"
    else:
        label, ending = n, None
    lh = labelhash(label)
    if lh is None:
        return "bad_name"
    return label, ending, lh


def ext_hash(z, r):
    if not z and not r:
        return bytes(32)
    return keccak256(keccak256(z) + keccak256(r))


def ref_v1(entries):
    out = b"\x01"
    for t, v in sorted(entries):
        out += bytes([t, len(v)]) + v
    return out


RECORD_SET_SIG = "RecordSet(bytes32,uint32,bytes32,address,bytes,bytes)"
TOPIC = keccak256(RECORD_SET_SIG.encode())


def record_set_log(lh, nonce, p00l, evm, z, r):
    data = word(nonce) + p00l + aw(evm) + word(5 * 32) + word(5 * 32 + len(dyn(z))) + dyn(z) + dyn(r)
    return {"topics": [hx(TOPIC), hx(lh)], "data": hx(data)}


def record_words(owner, expires, nonce, p00l, evm, block, gen, ext):
    return hx(aw(owner) + word(expires) + word(nonce) + p00l + aw(evm) + word(block) + word(gen) + ext)


def kind(a):
    a = a.lower()
    if a.startswith(("u1", "utest1", "uregtest1")):
        return "unified"
    if a.startswith(("zs1", "ztestsapling1", "zregtestsapling1")):
        return "sapling"
    if a.startswith(("tex1", "textest1")) or (a.startswith(("t1", "t3", "tm", "t2")) and len(a) == 35):
        return "transparent"
    return "unknown"


def expect(label, lh, owner, expires, gen, p00l, evm, z, r):
    """What the kit returns for a record whose events checked out (design §5.3)."""
    warnings = []
    zs = zk = None
    if z:
        k = kind(z.decode())
        if k in ("unified", "sapling"):
            zs, zk = z.decode(), k
        else:
            warnings.append("transparent_in_shielded_field" if k == "transparent" else "unknown_zcash_address")
    contenthash = onion = url = zt = None
    if r:
        if r[0] != 1:
            url = r.decode()
        else:
            i, last = 1, 0
            while i < len(r):
                t, n = r[i], r[i + 1]
                v = r[i + 2:i + 2 + n]
                assert t > last
                last = t
                if t == 1:
                    url = v.decode()
                elif t == 2:
                    contenthash = hx(v)
                elif t == 3:
                    onion = hx(v)
                elif t == 5:
                    zt = v.decode()
                i += 2 + n
    if zt is not None:
        if kind(zt) == "transparent":
            warnings.append("publishes_transparent")
        else:
            warnings.append("not_transparent")
            zt = None
    evm_out = None if evm == "0x" + "00" * 20 else checksum(evm)
    if evm_out:
        warnings.append("publishes_evm")
    return {"label": label, "labelhash": hx(lh), "owner": checksum(owner), "expires": expires, "generation": gen,
            "p00l": None if p00l == bytes(32) else hx(p00l), "zcashShielded": zs, "zcashShieldedKind": zk,
            "zcashTransparent": zt, "evm": evm_out, "contenthash": contenthash, "onion": onion, "resolverUrl": url,
            "warnings": warnings}


def pay_to(res, priority, supports):
    vals = {"p00l": res["p00l"], "zcashShielded": res["zcashShielded"], "zcashTransparent": res["zcashTransparent"], "evm": res["evm"]}
    for t in priority:
        if (not supports or t in supports) and vals[t] is not None:
            any_private = any(vals[p] is not None for p in PRIVATE)
            pub = t not in PRIVATE
            return {"target": t, "value": vals[t], "public": pub, "skippedPrivate": pub and any_private}
    return None


def addr(res, coin):
    if coin == 60 or coin & 0x80000000:
        return res["evm"]
    if coin == 133:
        return res["zcashShielded"] or res["zcashTransparent"]
    return None


ZERO = "0x" + "00" * 20
OWNER = "0x17c5185167401eD00cF5F5b2fc97D9BBfDb7D025"
OWNER2 = "0x5975c152fE58cDcB7E25586A3c9b994A16dbB615"
EVM = "0x00000000000000000000000000000000000b0b00"
P1 = bytes([0x77]) * 32
P2 = bytes([0x88]) * 32
CID = bytes.fromhex("e3010170122029f2d17be6139079dc48696d1f582a8530eb9805b561eda517e22a892c7e3f1f")


def case(name, label, owner, owner_now, expires, nonce, gen, p00l, evm, z, r, block, logs=None, want_err=None, pays=None):
    lh = labelhash(label)
    ext = ext_hash(z, r)
    # Every held record's RecordSet is read, extHash 0 included: its nonce says whether intents
    # followed the set (an unknown set voids the values, audit-fable F-NAMES-02).
    if logs is None:
        logs = [record_set_log(lh, nonce, p00l, evm, z, r)] if owner != ZERO else []
    c = {"case": name, "name": f"{label}.{ENDINGS[0]}" if "." not in name else name,
         "recordOf": record_words(owner, expires, nonce, p00l, evm, block, gen, ext),
         "ownerOf": hx(aw(owner_now)),
         "logFilter": None if owner == ZERO or owner_now == ZERO else {"topics": [hx(TOPIC), hx(lh)], "block": block},
         "logs": logs}
    if want_err:
        c["error"] = want_err
        return c
    res = expect(label, lh, owner, expires, gen, p00l, evm, z, r)
    c["resolution"] = res
    c["payTo"] = [{"priority": p, "supports": s, "choice": pay_to(res, p, s)} for p, s in (pays or [])]
    c["addr"] = {str(k): addr(res, k) for k in (60, 133, 0x80000000, 0x80000000 | 84532, 0)}
    return c


RENEWED = keccak256("Renewed(bytes32,uint64,uint32)".encode())
TRANSFERRED = keccak256("Transferred(bytes32,address,uint32)".encode())
VOID_BLOCK = 100  # the record's updatedBlock in every voidRule case
VOID_AT = 200  # the block the record is read at, and the renewals scanned to


def renewed_log(lh, nonce, expires=1900000000):
    return {"topics": [hx(RENEWED), hx(lh)], "data": hx(word(expires) + word(nonce))}


def transferred_log(lh, to, nonce):
    return {"topics": [hx(TRANSFERRED), hx(lh), hx(aw(to))], "data": hx(word(nonce))}


def void_case(name, nonce, set_nonce, logs, void):
    """One case of the void rule (audit-fable F-NAMES-02, positive evidence): alice's record at
    `nonce` (its p00l address P1, extHash 0, updated in VOID_BLOCK), its RecordSet at `set_nonce`
    (None: not answered), and what the Renewed range read (VOID_BLOCK to VOID_AT) answers: every
    reader takes only Renewed logs of the label, decoded strictly, as evidence."""
    lh = labelhash("alice")
    return {"case": name, "nonce": nonce, "setNonce": set_nonce,
            "recordOf": record_words(OWNER2, 1900000000, nonce, P1, ZERO, VOID_BLOCK, 1, bytes(32)),
            "ownerOf": hx(aw(OWNER2)),
            "recordSetLogs": [] if set_nonce is None else [record_set_log(lh, set_nonce, P1, ZERO, b"", b"")],
            "renewalLogs": logs, "void": void}


def void_rule():
    a, b = labelhash("alice"), labelhash("bob")
    r = lambda n: renewed_log(a, n)  # noqa: E731
    wide = {"topics": [hx(RENEWED), hx(a)], "data": hx(word(1900000000) + word((1 << 32) + 2))}
    short = {"topics": [hx(RENEWED), hx(a)], "data": hx(word(2))}
    extra_topic = {"topics": [hx(RENEWED), hx(a), hx(word(2))], "data": hx(word(1900000000) + word(2))}
    wrong_event = record_set_log(a, 2, P1, ZERO, b"", b"")
    cases = [
        void_case("set-at-the-latest-intent", 2, 2, [], False),
        void_case("renewed-once", 2, 1, [r(2)], False),
        void_case("renewed-twice-any-order", 3, 1, [r(3), r(2)], False),
        void_case("no-answer-for-the-intent-after-the-set", 2, 1, [], True),
        void_case("one-renewal-not-answered", 3, 1, [r(2)], True),
        void_case("transferred-on-the-live-build", 2, 1, [transferred_log(a, OWNER2, 2)], True),
        void_case("transferred-then-renewed", 3, 1, [transferred_log(a, OWNER2, 2), r(3)], True),
        void_case("set-not-answered", 2, None, [r(2)], True),
        void_case("set-not-answered-nothing-after", 1, None, [], True),
        void_case("another-labels-renewal", 2, 1, [renewed_log(b, 2)], True),
        void_case("renewals-outside-the-gap", 2, 1, [r(1), r(3)], True),
        void_case("a-nonce-wider-than-32-bits", 2, 1, [wide], True),
        void_case("renewed-data-short", 2, 1, [short], True),
        void_case("renewed-with-a-third-topic", 2, 1, [extra_topic], True),
        void_case("another-event-at-the-nonce", 2, 1, [wrong_event], True),
        void_case("set-above-the-records-nonce", 2, 3, [], True),
    ]
    return {"about": "The void rule every reader applies (SDK, WASM, worker resolver, CLI, web app): values set at setNonce stand only when setNonce is known and every nonce after it up to the record's is a Renewed of the label found in the range read; anything else voids.",
            "renewedTopic": hx(RENEWED), "transferredTopic": hx(TRANSFERRED), "label": "alice", "labelhash": hx(a),
            "updatedBlock": VOID_BLOCK, "block": VOID_AT, "cases": cases}


def build():
    t_ref = ref_v1([(5, T1.encode())])
    bob_ref = ref_v1([(2, CID), (5, T1.encode())])
    pays = [
        (PRIORITY, []),
        (PRIORITY, ["zcashShielded", "zcashTransparent"]),
        (PRIORITY, ["zcashTransparent", "evm"]),
        (["evm", "p00l", "zcashShielded", "zcashTransparent"], []),
        (PRIORITY, ["evm"]),
    ]
    lh_bob = labelhash("bob")
    stale = record_set_log(lh_bob, 1, P2, ZERO, ZS.encode(), b"")  # an older update in the same block
    tampered = record_set_log(lh_bob, 2, P2, ZERO, (UA[:-1] + "r").encode(), bob_ref)
    cases = [
        case("alice", "alice", OWNER, OWNER, 1900000000, 1, 1, P1, ZERO, b"", b"", 12, pays=pays),
        case("bob", "bob", OWNER, OWNER, 1900000000, 2, 1, P2, ZERO, UA.encode(), bob_ref, 34,
             logs=[stale, record_set_log(lh_bob, 2, P2, ZERO, UA.encode(), bob_ref)], pays=pays),
        case("charlie", "charlie", OWNER2, OWNER2, 1900000000, 3, 2, bytes(32), EVM, b"", t_ref, 56, pays=pays),
        case("charlie-sapling", "charlie", OWNER2, OWNER2, 1900000000, 4, 2, bytes(32), ZERO, ZS.encode(), b"https://resolver.example/p00r", 57, pays=pays),
        case("dave-t-in-shielded", "dave", OWNER, OWNER, 1900000000, 1, 1, P1, ZERO, T1B.encode(), b"", 58, pays=pays),
        case("bob-tampered", "bob", OWNER, OWNER, 1900000000, 2, 1, P2, ZERO, UA.encode(), bob_ref, 34, logs=[tampered], want_err="event_mismatch"),
        case("bob-no-log", "bob", OWNER, OWNER, 1900000000, 2, 1, P2, ZERO, UA.encode(), bob_ref, 34, logs=[], want_err="event_mismatch"),
        case("erin-expired", "erin", OWNER, ZERO, 1700000000, 1, 1, P1, ZERO, b"", b"", 9, want_err="expired"),
        case("frank-unclaimed", "frank", ZERO, ZERO, 0, 0, 0, bytes(32), ZERO, b"", b"", 0, want_err="not_claimed"),
        case("grace-moved", "grace", OWNER, OWNER2, 1900000000, 2, 1, P1, ZERO, b"", b"", 9, want_err="inconsistent"),
    ]
    names = {}
    for n in ["alice.p00r", " Alice.POOR ", "bob.pobre", "charlie.qiong", "alice.garib", "bob.faqir", "bob", "alice.eth",
              "a.b.p00r", "ålice.p00r", ".p00r", "ab--c.p00r", "", "alice.ARME", "charlie.mazushii"]:
        p = parse(n)
        names[n] = {"error": p} if isinstance(p, str) else {"label": p[0], "ending": p[1], "labelhash": hx(p[2])}
    return {
        "about": "Made by gen_vectors_resolver.py (no Rust, no JavaScript). Zcash addresses are format-shaped fixtures, not real; never pay them.",
        "registry": REGISTRY,
        "endings": ENDINGS,
        "selectors": {"recordOf": hx(sel("recordOf(bytes32)")), "ownerOf": hx(sel("ownerOf(bytes32)")), "endings": hx(sel("endings()")), "addEnding": hx(sel("addEnding(string)"))},
        "recordSetTopic": hx(TOPIC),
        "defaultPriority": PRIORITY,
        "names": names,
        "cases": cases,
        "voidRule": void_rule(),
    }


def main():
    text = json.dumps(build(), indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        with open(OUT, encoding="utf-8") as f:
            if f.read() != text:
                print("resolver-v1.json is stale: run gen_vectors_resolver.py", file=sys.stderr)
                sys.exit(1)
        print("resolver-v1.json is current")
        return
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
