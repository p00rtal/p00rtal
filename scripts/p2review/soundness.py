#!/usr/bin/env python3
"""P2 soundness review (an internal record, 2026-12-07, local testing).

Run: python3 -I scripts/p2review/soundness.py [--json] [--trials N]

Stdlib only, seeded, no network. Four parts:

1. field: the extension polynomials the code uses (W read from contracts/src/stark/BabyBear4.sol
   and BabyBear5.sol), checked irreducible over BabyBear by Rabin's test (polynomial arithmetic
   here, independent of Plonky3); the smallest binomials of degree 6 and 8 (for the P3 options);
   the challenge sampler's distance from uniform (`v mod p` of a 256-bit Keccak output).
2. derivation: every term of the three readings of P2 (and P1, S3), term by term, and a check
   that the sum reproduces scripts/pq9/params.py (154.5 / 101.5 / 62.0).
3. frontier: the fewest queries for P1, P2, a 128-bit Johnson target, and 100 / 128 bits under
   unique decoding, over blowup, grinding and extension degree; proof bytes (the encoder's exact
   length rule, scripts/pq13/p2_tx_size.py), the parts needed under 120,000 B, gas [model].
4. split: part 1's standalone soundness (the lock's only guarantee) for the built cut (the lower
   half of the sorted indices) and for a cut in draw order; per-chain lock windows and the cost of
   holding a note locked for an hour.

Formulas, sources and what each assumes are in the review, §1. Nothing here is a proof.
"""
import json
import math
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(HERE, "..", "pq9"))
sys.path.insert(0, os.path.join(HERE, "..", "pq13"))
import params as pq9  # noqa: E402
import p2_tx_size as tx  # noqa: E402
import gas_study as gs  # noqa: E402

P = 2**31 - 2**27 + 1
LOG_P = math.log2(P)

# ------------------------------------------------------------------ 1. the field


def pmod(a, f):
    """a mod f, coefficient lists low degree first, over F_P; f monic."""
    a = a[:]
    df = len(f) - 1
    while len(a) - 1 >= df:
        c = a[-1] % P
        if c:
            s = len(a) - 1 - df
            for i, fc in enumerate(f):
                a[s + i] = (a[s + i] - c * fc) % P
        a.pop()
    while a and a[-1] % P == 0:
        a.pop()
    return [x % P for x in a]


def pmul(a, b, f):
    if not a or not b:
        return []
    r = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            r[i + j] = (r[i + j] + x * y) % P
    return pmod(r, f)


def ppow(a, e, f):
    r, b = [1], pmod(a, f)
    while e:
        if e & 1:
            r = pmul(r, b, f)
        b = pmul(b, b, f)
        e >>= 1
    return r


def pgcd(a, b):
    a, b = a[:], b[:]
    while b:
        inv = pow(b[-1], P - 2, P)
        bm = [x * inv % P for x in b]
        a, b = b, pmod(a, bm)
    return a


def irreducible(f):
    """Rabin: f of degree d is irreducible over F_P iff x^(P^d) = x mod f and
    gcd(x^(P^(d/r)) - x, f) = 1 for every prime r dividing d."""
    d = len(f) - 1
    x = [0, 1]

    def frob(k):
        y = x
        for _ in range(k):
            y = ppow(y, P, f)
        return y

    def minus_x(y):
        y = y + [0] * (2 - len(y)) if len(y) < 2 else y[:]
        y[1] = (y[1] - 1) % P
        while y and y[-1] == 0:
            y.pop()
        return y

    if minus_x(frob(d)):
        return False
    for r in {r for r in range(2, d + 1) if d % r == 0 and all(r % q for q in range(2, r))}:
        g = pgcd(f, minus_x(frob(d // r)))
        if len(g) > 1:
            return False
    return True


def binomial(d, w):
    """x^d - w as a monic coefficient list."""
    return [(-w) % P] + [0] * (d - 1) + [1]


def code_w(path):
    src = open(os.path.join(ROOT, path)).read()
    return int(re.search(r"constant W = (\d+);", src).group(1))


def field_checks():
    w4 = code_w("contracts/src/stark/BabyBear4.sol")
    w5 = code_w("contracts/src/stark/BabyBear5.sol")
    out = {
        "p": P, "p_minus_1": "2^27 * 3 * 5", "log2_p": round(LOG_P, 4),
        "deg4": {"poly": f"x^4 - {w4}", "irreducible": irreducible(binomial(4, w4)), "log2_field": round(4 * LOG_P, 2)},
        "deg5": {"poly": f"x^5 - {w5}", "irreducible": irreducible(binomial(5, w5)), "log2_field": round(5 * LOG_P, 2),
                 # binomial criterion as a second check: w is not a 5th power iff w^((p-1)/5) != 1
                 "w_not_fifth_power": pow(w5, (P - 1) // 5, P) != 1},
    }
    # Control: a reducible binomial must be refused (1 is a 5th power).
    out["control_x5_minus_1_irreducible"] = irreducible(binomial(5, 1))
    for d in (6, 8):
        w = next(w for w in range(2, 200) if irreducible(binomial(d, w)))
        out[f"deg{d}"] = {"poly": f"x^{d} - {w}", "smallest_w": w, "log2_field": round(d * LOG_P, 2),
                          "in_pinned_plonky3": False}
    # The sampler: v uniform in [0, 2^256), challenge v mod p. Statistical distance from uniform on F_p:
    r = 2**256 % P
    sd = r * (P - r) / (P * 2**256)
    out["base_challenge_sd_log2"] = round(math.log2(sd), 1)
    out["ext5_challenge_sd_log2"] = round(math.log2(5 * sd), 1)
    out["query_index_sampler"] = "low 12 bits of a 256-bit Keccak output: exactly uniform on [0, 2^12)"
    out["grinding_no_witness_log2"] = round(P * math.log2(1 - 2**-20), 0)  # Pr[no 20-bit witness in F_p]
    return out


# ------------------------------------------------------------------ 2. the derivation


def shape(ext=5, n=8, w=393, wnext=115):
    """The pool's FRI batch: trace at zeta, the next-row columns at zeta*g, 16 masked quotient
    chunks + the randomizer (ext base columns each)."""
    return {"L": w + wnext + 17 * ext, "n": n, "ext": ext}


def terms(lb, q, g, ext=5, n=8, L=None, m=3, independent_batching=False):
    """Every term of the three readings, as log2 of an error probability (negative)."""
    L = L if L is not None else shape(ext, n)["L"]
    rho = 2.0**-lb
    logF = ext * LOG_P
    D = 2 ** (n + lb)
    t = {}
    # --- conjectured (ethSTARK v1.2 conjecture as params.py applies it): rho^q 2^-g, capped by |F|
    t["conj_query"] = -(q * lb + g)
    t["conj_field_cap"] = -logF
    # the commit-phase field terms a conjecture still needs (batching L-1, n folding rounds, each
    # at most |D| bad challenges): the unique-decoding commit terms below
    # --- unique decoding (BCIKS20 Thm 1.2 / 6.x for curves; FRI per round)
    t["ud_batching"] = math.log2(L - 1) + math.log2(D) - logF if not independent_batching else math.log2(D) - logF
    t["ud_folding"] = math.log2(n) + math.log2(D) - logF
    t["ud_query"] = q * math.log2((1 + rho) / 2) - g
    # --- Johnson regime (BCIKS20 Thm 1.5 lines / curves of degree L-1; Haboeck 2022/1216 for batched FRI)
    bat = 7 * math.log2(m + 0.5) + 2 * math.log2(D) - math.log2(3) + 1.5 * lb - logF
    t["j_batching"] = (math.log2(L - 1) if not independent_batching else 0.0) + bat
    t["j_folding"] = math.log2(2 * m + 1) + math.log2(D + 1) + math.log2(n) + 0.5 * lb - logF
    t["j_query"] = q * math.log2(math.sqrt(rho) * (1 + 1 / (2 * m))) - g
    # --- terms params.py leaves out, estimated here (conservative forms, see the review §1.3):
    # ALI (constraint combination by powers of one alpha), C constraints, list size l:
    ell = (m + 0.5) / math.sqrt(rho)
    C = 2 ** 10  # bound on the transact AIR's constraint count (the tape's outputs are below this)
    deg_c = 8
    N = 2**n
    t["list_size_johnson"] = ell
    t["j_ali"] = math.log2(ell) + math.log2(C) - logF
    t["j_deep"] = 2 * math.log2(ell) + math.log2(deg_c * N + 2 * N) - logF
    t["ud_ali"] = math.log2(C) - logF
    t["ud_deep"] = math.log2(deg_c * N + 2 * N) - logF
    return t


def combine(*logs):
    return -math.log2(sum(2.0**x for x in logs))


def readings(lb, q, g, ext=5, n=8, L=None, m=3, independent_batching=False, with_extra=False):
    t = terms(lb, q, g, ext, n, L, m, independent_batching)
    conj_simple = min(-t["conj_query"], -t["conj_field_cap"])
    conj_fieldterms = combine(t["conj_query"], t["ud_batching"], t["ud_folding"])
    j = [t["j_batching"], t["j_folding"], t["j_query"]] + ([t["j_ali"], t["j_deep"]] if with_extra else [])
    u = [t["ud_batching"], t["ud_folding"], t["ud_query"]] + ([t["ud_ali"], t["ud_deep"]] if with_extra else [])
    return {"conjectured": round(conj_simple, 1), "conjectured_with_field_terms": round(conj_fieldterms, 1),
            "johnson": round(combine(*j), 1), "johnson_commit_cap": round(combine(*j[:2]), 1),
            "unique": round(combine(*u), 1), "unique_commit_cap": round(combine(*u[:2]), 1),
            "terms": {k: round(v, 2) for k, v in t.items()}}


def derivation():
    rows = {}
    for name, lb, q, g, ext, n in (("S3 (deployed today)", 4, 21, 16, 4, 7), ("P2", 4, 46, 20, 5, 8),
                                   ("P1 (88 q, 2^9 rows)", 4, 88, 20, 5, 9)):
        L = shape(ext, n)["L"] if ext == 5 else 393 + 115 + 68
        r = readings(lb, q, g, ext, n, L)
        rx = readings(lb, q, g, ext, n, L, with_extra=True)
        r["johnson_with_ali_deep"] = rx["johnson"]
        r["unique_with_ali_deep"] = rx["unique"]
        r.update({"log_blowup": lb, "queries": q, "pow_bits": g, "ext": ext, "rows": 2**n, "batch": L,
                  "per_query_bits": {"conjectured": lb, "johnson": round(-math.log2(math.sqrt(2.0**-lb) * (1 + 1 / 6)), 3),
                                     "unique": round(-math.log2((1 + 2.0**-lb) / 2), 3)}})
        rows[name] = r
    # The check against params.py (the record's numbers).
    ref = pq9.p2_readings()[1]
    p2 = rows["P2"]
    rows["check_params_py"] = {"params_py": [ref["conjectured"], ref["johnson"], ref["unique_decoding"]],
                               "here": [p2["conjectured"], p2["johnson"], p2["unique"]],
                               "equal": [ref["conjectured"], ref["johnson"], ref["unique_decoding"]] == [p2["conjectured"], p2["johnson"], p2["unique"]]}
    # m sensitivity (the analysis parameter; BCIKS20 needs m >= 3)
    rows["P2_by_m"] = {m: readings(4, 46, 20, m=m)["johnson"] for m in (3, 4, 5, 6, 8)}
    # The same P2 with independent batching coefficients (not built): the (L-1) factor goes
    rows["P2_independent_batching"] = readings(4, 46, 20, independent_batching=True)
    return rows


# ------------------------------------------------------------------ 3. the frontier

SPLIT_EXTRA_GAS = 590_000  # measured: two parts 12.86 M against one 12.27 M (split record), per extra part [estimate]
ARGS = tx.SPLIT_ARGS + tx.ABI_PAD + tx.ENVELOPE


def zk_rows(q, ext):
    return 2 * (q + 2 * ext)


def rows_for(q, ext, scheduled=64):
    n = 7
    while (2**n - scheduled) < zk_rows(q, ext):
        n += 1
    return n


def parts_needed(lb, q, n, ext, trials):
    qc = 17 * ext
    for k in (1, 2, 3, 4, 5):
        if k == 1:
            s = tx.sizes(lb, q, trials, n=n, ext=ext, qc=qc)
            if tx.tx_bytes(s["p999"], memo=True) <= tx.TX_TARGET:
                return 1, [s["mean"]], [tx.tx_bytes(s["p999"], memo=True)], s["mean"]
            mean_one = s["mean"]
            continue
        sp = tx.split_sizes(lb, q, trials, k=k, n=n, ext=ext, qc=qc)
        txs = [p + ARGS for p in sp["p999"][:-1]] + [tx.tx_bytes(sp["p999"][-1], memo=True) + tx.SPLIT_STATE]
        if max(txs) <= tx.TX_TARGET:
            return k, sp["mean"], txs, mean_one
    return None, None, None, None


def profile(name, lb, q, g, ext, trials, note=""):
    n = rows_for(q, ext)
    L = 393 + 115 + 17 * ext
    b = readings(lb, q, g, ext, n, L)
    k, means, txs, one = parts_needed(lb, q, n, ext, trials)
    one_gas = tx.gas(one, lb=lb, q=q, n=n, ext=min(ext, 5)) if one else None
    total = one_gas + (k - 1) * SPLIT_EXTRA_GAS if k else None
    calldata = (sum(means) + tx.NON_PROOF + (k - 1) * tx.SPLIT_ARGS + (tx.SPLIT_STATE if k > 1 else 0)) if k else None
    return {"profile": name, "log_blowup": lb, "blowup": 2**lb, "queries": q, "pow_bits": g, "ext": ext,
            "rows": 2**n, "zk_rows_needed": zk_rows(q, ext), "bits": {kk: b[kk] for kk in ("conjectured", "conjectured_with_field_terms", "johnson", "johnson_commit_cap", "unique")},
            "proof_bytes_mean": one, "parts": k, "part_bytes_mean": means, "part_tx_bytes_p999": txs,
            "gas_total": total, "base_usd": round(tx.base_usd(total, calldata), 3) if total else None,
            "gas_note": "ext-5 gas model; degree-6 arithmetic not modelled (higher)" if ext > 5 else "",
            "note": note}


def min_q(target, reading, lb, g, ext, n_guess=None):
    for q in range(1, 400):
        n = rows_for(q, ext)
        L = 393 + 115 + 17 * ext
        if readings(lb, q, g, ext, n, L)[reading] >= target:
            return q
    return None


def frontier(trials):
    out = [profile("P2 (built)", 4, 46, 20, 5, trials, "measured anchors in the split record"),
           profile("P1 (model study: 88 q, 20 grinding)", 4, 88, 20, 5, trials),
           profile("P1' (86 q, 22 grinding, fits 256 rows)", 4, 86, 22, 5, trials, "benchmarked natively, §6")]
    # The best Johnson reading degree 5 can reach (the commit-phase cap) per blowup:
    caps = {}
    for lb in (1, 2, 3, 4, 5):
        caps[2**lb] = {"powers": readings(lb, 1, 0, 5, 8)["johnson_commit_cap"],
                       "independent_coefficients": readings(lb, 1, 0, 5, 8, independent_batching=True)["johnson_commit_cap"]}
    search = []
    for target, reading, label in ((128, "johnson", "P3: 128 Johnson"), (100, "unique", "U100: 100 unique decoding"),
                                   (128, "unique", "U128: 128 unique decoding")):
        best = None
        for ext in (5, 6):
            for lb in (3, 4, 5):
                for g in (20, 22, 24):
                    q = min_q(target, reading, lb, g, ext)
                    if q is None:
                        continue
                    n = rows_for(q, ext)
                    mean = tx.sizes(lb, q, max(200, trials // 4), n=n, ext=ext, qc=17 * ext)["mean"]
                    cand = (mean, ext, lb, g, q)
                    if best is None or cand < best:
                        best = cand
                    search.append({"target": label, "ext": ext, "blowup": 2**lb, "pow_bits": g, "queries": q, "rows": 2**n, "proof_mean": mean})
        if best:
            mean, ext, lb, g, q = best
            out.append(profile(label, lb, q, g, ext, trials, "smallest proof over ext 5-6, blowup 8-32, grinding 20-24"))
        else:
            out.append({"profile": label, "unreachable": True})
    return {"profiles": out, "degree5_johnson_caps": caps, "search": search}


# ------------------------------------------------------------------ 4. the split


def binom_tail(nn, p, k):
    return sum(math.comb(nn, i) * p**i * (1 - p) ** (nn - i) for i in range(k, nn + 1))


def part1_soundness():
    """Part 1 alone opens h of the u distinct indices. Two cuts:
    - draw order (not built): a uniform independent sample of h queries; the standard reading;
    - sorted order (built): the h smallest. A prover may place its agreement where the smallest
      indices fall: a region of relative size r (a coset of the domain in bit-reversed order, on
      which the restricted code has rate rho / r). Heuristic, not a theorem: success ~ P[the h
      smallest of q all fall in the region] x a(r)^h, a(r) the per-query pass rate in that region
      under each reading (capped at 1)."""
    q, g, lb, m = 46, 20, 4, 3
    rho = 2.0**-lb
    h = 23
    uni = {"conjectured": h * lb + g, "johnson": round(-(h * math.log2(math.sqrt(rho) * (1 + 1 / (2 * m)))) + g, 1),
           "unique": round(-(h * math.log2((1 + rho) / 2)) + g, 1)}
    sorted_cut = {}
    for reading in ("conjectured", "johnson", "unique"):
        best = None
        for j in range(0, 9):
            r = 2.0**-j
            rr = min(1.0, rho / r)
            a = {"conjectured": rr, "johnson": min(1.0, math.sqrt(rr) * (1 + 1 / (2 * m))), "unique": min(1.0, (1 + rr) / 2)}[reading]
            pr = binom_tail(q, r, h)
            if pr == 0:
                continue
            bits = -(math.log2(pr) + h * math.log2(a)) + g
            if best is None or bits < best[0]:
                best = (bits, r)
        sorted_cut[reading] = {"bits": round(best[0], 1), "region": best[1]}
    return {"half_queries": h, "draw_order_uniform": uni, "sorted_cut_heuristic": sorted_cut}


def cut_sizes(trials, seed=20261207):
    """Bytes of the two parts: sorted cut (built) against a draw-order cut (first half drawn)."""
    rng = random.Random(seed)
    d = 12
    hdr = tx.proof_len([], 4, 46)
    s1, s2, d1, d2 = [], [], [], []
    for _ in range(trials):
        idx = [rng.randrange(2**d) for _ in range(46)]
        uniq_sorted = sorted(set(idx))
        h = len(uniq_sorted) // 2
        lo, hi = uniq_sorted[:h], uniq_sorted[h:]
        seen, order = set(), []
        for i in idx:
            if i not in seen:
                seen.add(i)
                order.append(i)
        a, b = order[:h], order[h:]
        s1.append(tx.proof_len(lo, 4, 46))
        s2.append(tx.proof_len(hi, 4, 46) - hdr)
        d1.append(tx.proof_len(a, 4, 46))
        d2.append(tx.proof_len(b, 4, 46) - hdr)
    f = lambda v: {"mean": round(sum(v) / len(v)), "p999": sorted(v)[int(0.999 * (len(v) - 1))]}
    return {"sorted": [f(s1), f(s2)], "draw_order": [f(d1), f(d2)],
            "extra_bytes_draw_order_mean": round((sum(d1) + sum(d2) - sum(s1) - sum(s2)) / trials)}


# Part 1 measured (split record): 8.69 M gas mean, ~80,000 B signed. Prices: the gas study's
# 2026-12-03 snapshot (ETH $1,615.48; Base 0.00648 gwei + 0.642 gwei/B; Arbitrum One 0.0201 gwei
# + 2.82 gwei/B); Ethereum at the models' launch level 1.188 gwei (REFERENCE-gas-now).
PART1_GAS = 8_690_000
PART1_BYTES = 80_000
CHAINS = [
    # name, seconds per block.number step, L2 gwei, L1 gwei per byte (rollup data), lock blocks today
    ("Base / Base Sepolia", 2.0, gs.BASE_L2_GWEI, gs.BASE_L1_GWEI_PER_BYTE),
    ("Arbitrum One / Arbitrum Sepolia (block.number = L1's)", 12.0, gs.ARB_L2_GWEI, gs.ARB_L1_GWEI_PER_BYTE),
    ("Ethereum / Sepolia", 12.0, 1.188, 0.0),
]


def locks():
    out = []
    for name, sec, gwei, l1b in CHAINS:
        lock_s = 30 * sec
        usd = (PART1_GAS * gwei + PART1_BYTES * l1b) * 1e-9 * gs.ETH_USD
        out.append({"chain": name, "lock_blocks": 30, "lock_seconds": lock_s, "part1_usd": round(usd, 3),
                    "hold_one_note_one_hour_usd": round(usd * 3600 / lock_s, 2),
                    "proposed_lock_seconds": 60 if sec == 2.0 else (60 if "Arbitrum" in name else 120),
                    "proposed_hour_usd": round(usd * 3600 / (60 if sec == 2.0 or "Arbitrum" in name else 120), 2)})
    return out


def main():
    trials = 2000
    if "--trials" in sys.argv:
        trials = int(sys.argv[sys.argv.index("--trials") + 1])
    res = {"field": field_checks(), "derivation": derivation(), "frontier": frontier(trials),
           "part1": part1_soundness(), "cut_sizes": cut_sizes(min(trials, 2000)), "locks": locks()}
    if "--json" in sys.argv:
        print(json.dumps(res, indent=1, sort_keys=True))
        return
    print(json.dumps(res["field"], indent=1))
    for k, v in res["derivation"].items():
        print(k, json.dumps(v))
    for p in res["frontier"]["profiles"]:
        print(json.dumps(p))
    print("degree-5 Johnson caps", res["frontier"]["degree5_johnson_caps"])
    print("part1", res["part1"])
    print("cut sizes", res["cut_sizes"])
    for l in res["locks"]:
        print(l)


if __name__ == "__main__":
    main()
