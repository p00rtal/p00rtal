#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""A second, independent check of pair-v2.json's Noise and PSK steps (local testing).

    python3 -I tools/pairvec/check.py crates/p00r-worker/vectors/pair-v2.json

Re-derives, in Python from the vectors' inputs, H_K, the PSK, messages 1 and 2, h, the SAS and the
transport keys of `pairing`, and the `session-kk` and `session-kk-static` sessions, then compares
them with the file. ML-KEM is not re-run here (no ML-KEM in the standard library): ct and ss are
taken from the file and checked only through the PSK and the messages they feed. Needs the
`cryptography` package for X25519 and ChaCha20-Poly1305 (BLAKE2s and HMAC are hashlib's).
"""
import hashlib
import hmac as _hmac
import json
import sys

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

H = lambda *p: hashlib.blake2s(b"".join(p)).digest()  # noqa: E731
HMAC = lambda k, *p: _hmac.new(k, b"".join(p), hashlib.blake2s).digest()  # noqa: E731
PROLOGUE = b"p00rtal-pair-v2"


def pub(sk):
    return X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def dh(sk, pk):
    return X25519PrivateKey.from_private_bytes(sk).exchange(X25519PublicKey.from_public_bytes(pk))


def hkdf(ck, ikm, n):
    t = HMAC(ck, ikm)
    o1 = HMAC(t, b"\x01")
    o2 = HMAC(t, o1, b"\x02")
    return [o1, o2] + ([HMAC(t, o2, b"\x03")] if n == 3 else [])


def psk(salt, ss, ct, ek_hash):
    return HMAC(HMAC(salt, ss, ct, ek_hash), b"p00rtal-pair-psk-v2\x01")


class Sym:
    def __init__(self, name, pre):
        n = name.encode()
        self.h = n.ljust(32, b"\0") if len(n) <= 32 else H(n)
        self.ck, self.k, self.n = self.h, None, 0
        for p in [PROLOGUE, *pre]:
            self.mix_hash(p)

    def mix_hash(self, d):
        self.h = H(self.h, d)

    def mix_key(self, ikm):
        self.ck, self.k = hkdf(self.ck, ikm, 2)
        self.n = 0

    def mix_key_and_hash(self, ikm):
        self.ck, th, self.k = hkdf(self.ck, ikm, 3)
        self.mix_hash(th)
        self.n = 0

    def enc(self, pt):
        ct = pt if self.k is None else ChaCha20Poly1305(self.k).encrypt(b"\0" * 4 + self.n.to_bytes(8, "little"), pt, self.h)
        if self.k is not None:
            self.n += 1
        self.mix_hash(ct)
        return ct


def initiator(name, pre, s, e, rs, toks1, toks2_dh, pl1, psk_v, re_from_msg2):
    """The initiator's side; message 2's DH values are computed from the responder's e."""
    st = Sym(name, pre)
    out = b""
    for t in toks1:
        if t == "e":
            p = pub(e)
            out += p
            st.mix_hash(p)
            st.mix_key(p)
        elif t == "s":
            out += st.enc(pub(s))
        elif t == "es":
            st.mix_key(dh(e, rs))
        elif t == "ss":
            st.mix_key(dh(s, rs))
    out += st.enc(pl1)
    return st, out


def responder_msg2(st, e_r, re, rs_init, psk_v):
    p = pub(e_r)
    st.mix_hash(p)
    st.mix_key(p)
    st.mix_key(dh(e_r, re))   # ee
    st.mix_key(dh(e_r, rs_init))  # se
    st.mix_key_and_hash(psk_v)
    return p + st.enc(b"")


def main():
    d = json.load(open(sys.argv[1]))
    x = bytes.fromhex
    bad = []

    def eq(what, got, want):
        if got.hex() != want:
            bad.append(what)

    # pairing (IKpsk2, the phone initiates to S_W)
    i, o = d["pairing"]["inputs"], d["pairing"]["outputs"]
    sw, sp = pub(x(i["S_W"])), pub(x(i["S_P"]))
    eq("pairing S_W_pub", sw, o["S_W_pub"])
    hk = H(b"p00rtal-pair-kemhash-v2", x(o["K_W_ek"]))
    eq("pairing H_K", hk, o["H_K"])
    k = psk(x(i["k"]), x(o["ss_W"]), x(o["ct_W"]), hk)
    eq("pairing psk", k, o["psk"])
    st, m1 = initiator(d["pairing"]["pattern"], [sw], x(i["S_P"]), x(i["e_P"]), sw, ["e", "es", "s", "ss"], None,
                       x(o["ct_W"]) + x(i["pairingId"]), k, None)
    eq("pairing message1", m1, o["message1"])
    m2 = responder_msg2(st, x(i["e_W"]), pub(x(i["e_P"])), sp, k)
    eq("pairing message2", m2, o["message2"])
    eq("pairing h", st.h, o["h"])
    sas = "%06d" % (int.from_bytes(H(b"p00rtal-pair-sas-v1", st.h)[:8], "big") % 1_000_000)
    if sas != o["sas"]:
        bad.append("pairing sas")
    k1, k2 = hkdf(st.ck, b"", 2)
    eq("pairing key i->r", k1, o["transportKeys"]["initiatorToResponder"])
    eq("pairing key r->i", k2, o["transportKeys"]["responderToInitiator"])

    # sessions (KKpsk2, the worker initiates to the phone)
    for case in ("session-kk", "session-kk-static"):
        i, o = d[case]["inputs"], d[case]["outputs"]
        sw, sp = pub(x(i["S_W"])), pub(x(i["S_P"]))
        hk = H(b"p00rtal-pair-kemhash-v2", x(o["recipient_ek"]))
        k = psk(b"\0" * 32, x(o["ss"]), x(o["ct"]), hk)
        eq(case + " psk", k, o["psk"])
        st, m1 = initiator(d[case]["pattern"], [sw, sp], x(i["S_W"]), x(i["e_W"]), sp, ["e", "es", "ss"], None,
                           bytes([i["index"]]) + x(o["ct"]), k, None)
        eq(case + " message1", m1, o["message1"])
        m2 = responder_msg2(st, x(i["e_P"]), pub(x(i["e_W"])), sw, k)
        eq(case + " message2", m2, o["message2"])
        eq(case + " h", st.h, o["h"])
        k1, k2 = hkdf(st.ck, b"", 2)
        eq(case + " keys", k1 + k2, o["transportKeys"]["initiatorToResponder"] + o["transportKeys"]["responderToInitiator"])

    if bad:
        print("pair-v2 independent check: MISMATCH in " + ", ".join(bad))
        sys.exit(1)
    print("pair-v2 independent check: pairing, session-kk and session-kk-static match (H_K, psk, messages, h, SAS, keys)")


main()
