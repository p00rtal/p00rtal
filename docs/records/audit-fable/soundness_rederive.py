#!/usr/bin/env python3
"""audit-fable: an independent re-derivation of the P2 soundness figures (no import of scripts/pq9/params.py).
Run: python3 -I docs/records/audit-fable/soundness_rederive.py"""
from math import log2, sqrt
p = 2**31 - 2**27 + 1
F = 5 * log2(p)                 # log2 |F|, the degree-5 extension
rho, D, n, Q, pow_bits = 1/16, 2**12, 8, 46, 20
L = 393 + 115 + 85              # functions batched with powers of one challenge
# unique decoding (BCIKS20 Thm 1.2 regime): per query (1+rho)/2
uq = Q * -log2((1 + rho) / 2) + pow_bits
uc = -(log2(L - 1 + n) + log2(D) - F)
print(f"|F| = 2^{F:.2f}")
print(f"unique decoding: query phase {uq:.2f} bits ({-log2((1+rho)/2):.4f}/query x {Q} + {pow_bits}), commit phase {uc:.1f}; total {-log2(2**-uq + 2**-uc):.2f}")
print(f"  of which grinding {pow_bits}: without grinding {uq - pow_bits:.2f}")
for m in (3, 4, 5, 6, 8, 10):
    batch = log2(L - 1) + 7*log2(m + .5) + 2*log2(D) - log2(3) + 1.5*log2(1/rho) - F
    fold = log2(2*m + 1) + log2(D + 1) + log2(n) + .5*log2(1/rho) - F
    per = -log2(sqrt(rho) * (1 + 1/(2*m)))
    q = Q*per + pow_bits
    tot = -log2(2**batch + 2**fold + 2**-q)
    print(f"Johnson m={m:2d}: theta={1 - sqrt(rho)*(1+1/(2*m)):.4f} batching 2^{batch:.1f}, folding 2^{fold:.1f}, query 2^-{q:.1f} ({per:.3f}/query); total {tot:.2f}")
# DEEP / ALI terms left out by the script, with the Johnson list size (m + 1/2)/sqrt(rho)
for m in (3,):
    lst = (m + .5) / sqrt(rho)
    deg = 7                      # an upper guess for the constraint degree (Poseidon2 x^7); AIR area to confirm
    deep = log2(lst) + log2(deg * 256 + 256) - F
    ali = log2(lst) + log2(669) - F
    print(f"left out (m={m}): DEEP about 2^{deep:.1f}, ALI (669 constraints, one alpha) about 2^{ali:.1f}")
print(f"conjectured (ethSTARK reading, not claimed): min({Q}*4+{pow_bits}, {F:.1f}) = {min(Q*4+pow_bits, F):.1f}")
