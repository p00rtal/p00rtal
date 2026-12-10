"""Measures the p00rnames look-alike skeleton (an internal record).

    python3 -I tools/names/lookalikes.py [--json OUT]

Stage: local testing; reads local files only (no network). The skeleton is the one of
crates/p00r-sdk/tests/vectors/gen_vectors_skeleton.py (the vectors the SDK, the CLI, the gate and
the web app are held to). Word lists, as found on this machine (none is downloaded, none is
copied into the repo; only the counts below are written):

- English: the EFF large wordlist (keepassxc) and the BIP-39 English list (bip0039 crate);
- Spanish: the BIP-39 Spanish list and /usr/share/dict/spanish;
- French: the BIP-39 French list and PostgreSQL's French stop words;
- first names: the capitalized entries of /usr/share/dict/american-english (proper nouns: first
  names mostly, with places and surnames; no first-name list is installed).

Every word is made a label as a visitor would type it: lower case, accents taken off, then only
labels the gate vouches (3 to 63 of a-z, 0-9, hyphens). Numbers:

1. the shared label vectors (names-labels-v1.json, names-v1.json): pairs that share a skeleton;
2. plausible names made from the first names (name, name+2 digits, name+year, name-name,
   name+word): the share that collides with another, and the share refused when they are
   claimed one by one in random order with the guard on;
3. a 10,000-label sample of the four lists: the same, by rule (digits, rn, vv);
4. coverage: single-substitution look-alikes of the sample, by kind, caught or not;
5. the same with two other maps: without the pairs, and without i -> l (the map as first given).
"""

import glob
import importlib.util
import json
import os
import random
import re
import sys
import unicodedata
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
VEC = os.path.join(ROOT, "crates", "p00r-sdk", "tests", "vectors")

spec = importlib.util.spec_from_file_location("skel", os.path.join(VEC, "gen_vectors_skeleton.py"))
skel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(skel)
SKELETON = skel.skeleton

LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{1,61})[a-z0-9]$")


def claimable(l):
    return bool(LABEL.match(l)) and l[2:4] != "--"


def to_label(w):
    w = unicodedata.normalize("NFKD", w.strip().lower())
    w = "".join(c for c in w if not unicodedata.combining(c))
    w = w.replace("'", "").replace(" ", "-")
    return w if claimable(w) else None


def read(path):
    try:
        with open(path, encoding="utf-8") as f:
            return [l.strip() for l in f if l.strip() and not l.startswith("#")]
    except OSError:
        return []


def bip39(lang):
    for p in sorted(glob.glob(os.path.expanduser(f"~/.cargo/registry/src/*/bip0039-*/words/{lang}.txt"))):
        w = read(p)
        if w:
            return w, p
    return [], None


def labels(words):
    out = []
    seen = set()
    for w in words:
        l = to_label(w)
        if l and l not in seen:
            seen.add(l)
            out.append(l)
    return out


def sources():
    s = {}
    en, en_p = bip39("english")
    eff = read("/usr/share/keepassxc/wordlists/eff_large.wordlist")
    s["english"] = (labels(eff + en), ["/usr/share/keepassxc/wordlists/eff_large.wordlist" if eff else None, en_p])
    es, es_p = bip39("spanish")
    es_dict = read("/usr/share/dict/spanish")
    s["spanish"] = (labels(es), [es_p])
    s["spanish_dict"] = (labels(es_dict), ["/usr/share/dict/spanish" if es_dict else None])
    fr, fr_p = bip39("french")
    stop = read("/usr/share/postgresql/16/tsearch_data/french.stop")
    s["french"] = (labels(fr + stop), [fr_p, "/usr/share/postgresql/16/tsearch_data/french.stop" if stop else None])
    am = read("/usr/share/dict/american-english")
    s["first_names"] = (labels([w for w in am if re.fullmatch(r"[A-Z][a-z]+", w)]), ["/usr/share/dict/american-english (capitalized)" if am else None])
    return s


def collisions(ls, sk=SKELETON):
    """Groups of distinct labels with one skeleton: (labels involved, groups, refused in a random claim order)."""
    by = defaultdict(set)
    for l in ls:
        by[sk(l)].add(l)
    groups = [g for g in by.values() if len(g) > 1]
    involved = sum(len(g) for g in groups)
    refused = sum(len(g) - 1 for g in groups)  # the first claimer of a skeleton wins; any order gives the same count
    return involved, groups, refused


def cause(group):
    """Which rule folds a group together: digits, rn, vv (or several)."""
    ls = sorted(group)
    rules = set()
    for a in ls:
        if re.search(r"[01358]", a):
            rules.add("digits")
        if "rn" in a:
            rules.add("rn")
        if "vv" in a:
            rules.add("vv")
    # A group of words without digits folds by a pair; "m" or "w" in a word is the other side.
    return "+".join(sorted(rules)) or "other"


def rate(n, d):
    return round(100.0 * n / d, 3) if d else None


def measure(ls, rng, sk=SKELETON, examples=8):
    inv, groups, refused = collisions(ls, sk)
    causes = Counter(cause(g) for g in groups)
    ex = [sorted(g) for g in sorted(groups, key=lambda g: sorted(g))[:examples]]
    return {"labels": len(ls), "involved": inv, "involvedPct": rate(inv, len(ls)), "groups": len(groups), "refused": refused, "refusedPct": rate(refused, len(ls)), "byCause": dict(causes), "examples": ex}


def plausible(first, words, rng, n=20000):
    pats = [
        lambda: rng.choice(first),
        lambda: rng.choice(first) + str(rng.randint(0, 99)),
        lambda: rng.choice(first) + str(rng.randint(1950, 2012)),
        lambda: rng.choice(first) + "-" + rng.choice(first),
        lambda: rng.choice(first) + rng.choice(words),
        lambda: rng.choice(first) + "-" + rng.choice(words),
        lambda: rng.choice(words) + str(rng.randint(1, 999)),
    ]
    out = set()
    tries = 0
    while len(out) < n and tries < n * 20:
        tries += 1
        l = pats[rng.randrange(len(pats))]()
        if claimable(l):
            out.add(l)
    return sorted(out)


ATTACKS = {
    # caught by the map
    "o->0": ("o", "0"), "l->1": ("l", "1"), "e->3": ("e", "3"), "s->5": ("s", "5"), "b->8": ("b", "8"), "m->rn": ("m", "rn"), "w->vv": ("w", "vv"),
    # not in the map
    "i->1": ("i", "1"), "i->l": ("i", "l"), "l->i": ("l", "i"), "a->4": ("a", "4"), "t->7": ("t", "7"), "g->9": ("g", "9"), "z->2": ("z", "2"),
    "d->cl": ("d", "cl"), "nn->m": ("m", "nn"), "u->v": ("u", "v"), "g->q": ("g", "q"), "double letter": None,
}


def coverage(ls, rng, sk=SKELETON, per=2000):
    out = {}
    for k, ab in ATTACKS.items():
        cand = []
        for w in ls:
            if ab is None:
                idx = [i for i in range(len(w)) if w[i].isalpha()]
                if idx:
                    i = rng.choice(idx)
                    cand.append((w, w[: i + 1] + w[i] + w[i + 1 :]))
                continue
            a, b = ab
            pos = [m.start() for m in re.finditer(re.escape(a), w)]
            if pos:
                i = rng.choice(pos)
                v = w[:i] + b + w[i + len(a) :]
                if claimable(v):
                    cand.append((w, v))
        rng.shuffle(cand)
        cand = cand[:per]
        caught = sum(1 for w, v in cand if sk(v) == sk(w))
        out[k] = {"tried": len(cand), "caught": caught, "caughtPct": rate(caught, len(cand))}
    return out


def no_pairs(label):
    return "".join(skel.CHARS.get(c, c) for c in label.lower())


def as_given(label):
    """The founder's first map, without i -> l (the one measured first, 2026-12-09)."""
    s = "".join(c if c == "i" else skel.CHARS.get(c, c) for c in label.lower())
    for f, t in skel.PAIRS:
        s = s.replace(f, t)
    return s


def main():
    rng = random.Random(20261209)
    src = sources()
    res = {"sources": {k: {"labels": len(v[0]), "files": [f for f in v[1] if f]} for k, v in src.items()}}

    # 1. the shared vectors
    lv = json.load(open(os.path.join(VEC, "names-labels-v1.json"), encoding="utf-8"))
    nv = json.load(open(os.path.join(VEC, "names-v1.json"), encoding="utf-8"))
    vec = sorted({c["label"] for c in lv["cases"] if "label" in c and claimable(c["label"])} | {l for l in nv["labels"]["ok"] if claimable(l)})
    res["vectors"] = measure(vec, rng)

    # 2. plausible names
    first = src["first_names"][0]
    words = src["english"][0] + src["spanish"][0] + src["french"][0]
    pl = plausible(first, words, rng)
    res["plausible"] = measure(pl, rng)
    digit = [l for l in pl if re.search(r"[a-z][0-9]|[0-9][a-z]", l)]
    res["plausible"]["withDigitsNextToLetters"] = len(digit)
    res["plausible"]["withDigitsNextToLettersPct"] = rate(len(digit), len(pl))

    # 3. the 10k sample: 2,500 English, 2,500 Spanish, 2,000 French, 3,000 first names
    def take(ls, n):
        ls = list(ls)
        rng.shuffle(ls)
        return ls[:n]

    es = src["spanish"][0] + take([l for l in src["spanish_dict"][0] if l not in set(src["spanish"][0])], max(0, 2500 - len(src["spanish"][0])))
    parts = {"english": take(src["english"][0], 2500), "spanish": take(es, 2500), "french": take(src["french"][0], 2000), "first_names": take(first, 3000)}
    sample = sorted(set(sum(parts.values(), [])))
    res["sample"] = measure(sample, rng, examples=20)
    res["sample"]["parts"] = {k: len(v) for k, v in parts.items()}
    res["samplePerList"] = {k: measure(sorted(set(v)), rng, examples=5) for k, v in parts.items()}

    # 3b. a larger namespace: every label of every list (about 100k), and the plausible names
    # against it (how often a plausible name reads like some other label of the lists)
    everything = sorted(set(src["english"][0]) | set(src["spanish"][0]) | set(src["spanish_dict"][0]) | set(src["french"][0]) | set(first))
    res["allLists"] = measure(everything, rng, examples=20)
    sk_all = defaultdict(set)
    for l in everything + pl:
        sk_all[SKELETON(l)].add(l)
    hit = [l for l in pl if len(sk_all[SKELETON(l)]) > 1]
    res["plausibleVsAll"] = {"labels": len(pl), "readLikeAnother": len(hit), "pct": rate(len(hit), len(pl)), "examples": sorted(sorted(sk_all[SKELETON(l)]) for l in hit)[:12]}

    # 4. coverage of look-alikes made from the sample
    res["coverage"] = coverage(sample, rng)

    # 5. other maps
    res["alternatives"] = {
        "noPairs": {"sample": measure(sample, rng, no_pairs, 5), "plausible": measure(pl, rng, no_pairs, 5), "coverage": coverage(sample, random.Random(1), no_pairs)},
        "asGivenNoI": {"sample": measure(sample, rng, as_given, 5), "plausible": measure(pl, rng, as_given, 5), "allLists": measure(everything, rng, as_given, 5), "coverage": coverage(sample, random.Random(1), as_given)},
    }
    out = json.dumps(res, indent=1, ensure_ascii=False)
    if "--json" in sys.argv:
        with open(sys.argv[sys.argv.index("--json") + 1], "w", encoding="utf-8") as f:
            f.write(out + "\n")
    print(out)


if __name__ == "__main__":
    main()
