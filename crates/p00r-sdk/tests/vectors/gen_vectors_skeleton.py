"""Writes names-skeleton-v1.json: the look-alike skeleton of a p00rname label, the same in every reader.

    python3 -I crates/p00r-sdk/tests/vectors/gen_vectors_skeleton.py

The map (an internal record): 0->o, 1->l, i->l, 3->e, 5->s, 8->b, the Cyrillic and
Greek letters that read as Latin ones, then the pairs rn->m and vv->w, left to right. `digits`:
whether a digit stands next to a letter (the payer's warning). Checked by crates/p00r-sdk/tests/
names.rs (skeleton, digits_next_to_letters), crates/p00r-cli/src/name.rs and web/app/test-names.mjs
(skeletonOf, digitsNextToLetters). tools/names/lookalikes.py imports SKELETON from here.
Stage: local testing.
"""

import json
import os
import re

CHARS = {
    "0": "o", "1": "l", "3": "e", "5": "s", "8": "b", "i": "l",
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p", "с": "c",
    "т": "t", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ԛ": "q", "ԝ": "w",
    # Greek
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t",
    "υ": "u", "χ": "x", "γ": "y",
}
PAIRS = [("rn", "m"), ("vv", "w")]


def skeleton(label):
    s = "".join(CHARS.get(c, c) for c in "".join(c.lower() if c.isascii() else c for c in label))
    for f, t in PAIRS:
        s = s.replace(f, t)
    return s


def digits(label):
    return re.search(r"[a-z][0-9]|[0-9][a-z]", label, re.I) is not None


CASES = [
    ("alice", "a plain label is its own skeleton"),
    ("al1ce", "1 reads as l, and i reads as l: al1ce and alice are one skeleton"),
    ("a1ice", ""),
    ("b0b", "0 reads as o"),
    ("bob", ""),
    ("8ob", "8 reads as b"),
    ("charlie", ""),
    ("char1ie", ""),
    ("ch4rlie", "4 is not in the map: a different skeleton"),
    ("5am", "5 reads as s"),
    ("j3ss", "3 reads as e"),
    ("rnike", "rn reads as m"),
    ("mike", ""),
    ("vvalter", "vv reads as w"),
    ("walter", ""),
    ("rnrn", "pairs left to right"),
    ("rnn", "rnn: m then n"),
    ("vvv", "vvv: w then v"),
    ("alice2026", "digits after the name: 0 still maps"),
    ("bob-99", "a hyphen is kept"),
    ("1337", "digits alone"),
    ("ALICE", "ASCII upper case is lower-cased"),
    ("аlice", "Cyrillic a (refused by the label rules; mapped anyway)"),
    ("bοb", "Greek omicron"),
    ("p00r", ""),
    ("poor", ""),
    ("m0rn", "0 then rn"),
    ("corn", "a real word that folds into com"),
    ("com", ""),
]


def main():
    out = {
        "about": "Made by gen_vectors_skeleton.py. A label's look-alike skeleton and whether a digit stands next to a letter.",
        "chars": CHARS,
        "pairs": PAIRS,
        "cases": [{"in": i, "skeleton": skeleton(i), "digits": digits(i), "why": w} for i, w in CASES],
    }
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "names-skeleton-v1.json")
    with open(p, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
        f.write("\n")
    print(f"wrote {p}: {len(out['cases'])} cases")


if __name__ == "__main__":
    main()
