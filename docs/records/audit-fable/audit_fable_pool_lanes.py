#!/usr/bin/env python3
"""audit_fable_pool: how much of keccak256 survives `extHash`'s cut into 8 lanes of 32 bits, each
reduced mod p (PrivatePoolV2.extHash / extHashHead, note::bytes_to_digest). Exact counts, no
sampling. Run: python3 -I docs/records/audit-fable/audit_fable_pool_lanes.py"""
from fractions import Fraction
from math import log2, sqrt, pi

P = 2**31 - 2**27 + 1
W = 2**32
LANES = 8

# A 32-bit word w maps to w mod p. Residue r has preimages r, r+p, r+2p (those below 2^32).
n3 = W - 2 * P            # residues with 3 preimages: r < 2^32 - 2p
n2 = P - n3               # residues with 2 preimages
assert n3 > 0 and n2 > 0 and 3 * n3 + 2 * n2 == W and W < 3 * P
assert n3 == 2**28 - 2

# The closed form, checked by brute force on a small analogue with the same shape (2p < 2^k < 3p).
def brute(k, p):
    c = {}
    for w in range(2**k):
        c[w % p] = c.get(w % p, 0) + 1
    return sum(1 for v in c.values() if v == 3), sum(1 for v in c.values() if v == 2), len(c)
for k, p in ((16, 2**15 - 2**11 + 1), (20, 2**19 - 2**15 + 1)):
    b3, b2, n = brute(k, p)
    assert (b3, b2, n) == (2**k - 2 * p, p - (2**k - 2 * p), p), (k, p)

p3, p2 = Fraction(3, W), Fraction(2, W)
shannon = -(n3 * float(p3) * log2(p3) + n2 * float(p2) * log2(p2))
coll = Fraction(9 * n3 + 4 * n2, W * W)          # sum of squared probabilities, one lane
renyi2 = -log2(coll)
minent = -log2(p3)

print(f"p = {P}, 2^32 = 2p + {W - 2*P}")
print(f"per lane: {n3} residues with 3 preimages (r < {n3}), {n2} with 2; every residue below p is hit")
print(f"per lane: Shannon {shannon:.4f} bits, collision (Renyi-2) {renyi2:.4f} bits, min-entropy {minent:.4f} bits")
print(f"8 lanes : Shannon {8*shannon:.2f}, collision {8*renyi2:.2f}, min-entropy {8*minent:.2f} bits of the 256")
print(f"keccak values behind one reduced digest: 2^8 = 256 (least) to 3^8 = {3**8} (most)")
print(f"second preimage on one given digest: success per trial 2^-{256-8:.0f} (worst digest for the attacker)"
      f" to 2^-{256 - 8*log2(3):.2f} (best); mean over honest digests 2^-{8*renyi2:.2f}")
for t in (0, 20, 40, 64):
    print(f"  with 2^{t} target digests (every pending proof ever seen): about 2^{8*renyi2 - t:.1f} hashes")
print(f"collision between two ExtData the attacker both chooses (birthday): about 2^{log2(sqrt(pi/2)) + 4*renyi2:.1f} hashes")
print("the scope's adversary: 2^60 to 2^80 hashes")
