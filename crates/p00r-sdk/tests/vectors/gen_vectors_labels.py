"""Writes names-labels-v1.json: how a p00rname as typed reads, the same in every reader.

    python3 -I crates/p00r-sdk/tests/vectors/gen_vectors_labels.py

Hand-written cases (no hashing: the label is what every reader then hashes with keccak256).
Checked by crates/p00r-sdk/tests/names.rs (parse_name), crates/p00r-cli/src/name.rs (label_of,
claimable), crates/p00r-worker/src/names.rs (vouchable) and web/app/test-names.mjs (labelOf,
nameIn, claimable). Stage: local testing.
"""

import json
import os

E = ["p00r", "poor", "pobre", "pauvre"]
C = []


def ok(i, label, claim=True, why=""):
    t = i.strip().lower()
    ending = t.rsplit(".", 1)[1] if "." in t else None
    C.append({"in": i, "label": label, "ending": ending, "claimable": claim, "why": why})


def no(i, kind, why=""):
    C.append({"in": i, "refused": kind, "why": why})


ok("alice", "alice", why="a bare label")
ok("Alice", "alice", why="ASCII upper case is lower-cased")
ok("Alice.P00R", "alice", why="any case, any listed ending")
ok(" bob.poor ", "bob", why="spaces around are trimmed")
ok("CAROL.Pobre", "carol")
ok("dave.pauvre", "dave")
ok("alice.POOR", "alice", why=".poor with letters is a listed ending, one namespace with .p00r")
ok("b0b.p00r", "b0b", why="a zero is a digit: b0b and bob are two names (look-alikes)")
ok("bob.p00r", "bob")
ok("al1ce", "al1ce")
ok("\talice\n", "alice")
ok("\u00a0alice.p00r", "alice", why="NBSP is White_Space: Rust's trim and names.js trimName take it off")
ok("alice.p00r\u0085", "alice", why="NEL is White_Space for Rust; names.js trims it too")
ok("a" * 63, "a" * 63, why="63 bytes: the registry's longest")
ok("ab", "ab", claim=False, why="the registry takes it; the gate vouches 3 or more")
ok("a_b", "a_b", claim=False, why="the filter takes _, the gate does not")
ok("-alice", "-alice", claim=False, why="no hyphen first for the gate")
ok("alice-", "alice-", claim=False, why="no hyphen last for the gate")
ok("al!ce", "al!ce", claim=False, why="the filter refuses only what ENSIP-15 surely never outputs")
ok("al-ice", "al-ice")
ok("0x1234", "0x1234", why="a short hex-looking label is a label")
no("", "bad", why="empty")
no("   ", "bad", why="only spaces")
no("a" * 64, "bad", why="64 bytes")
no("ab--cd", "bad", why="-- at bytes 3-4")
no("xn--abc", "bad", why="punycode's xn-- falls under the same rule")
no("a.b.p00r", "bad", why="a dot inside the label")
no(".p00r", "bad", why="no label")
no("alice .p00r", "bad", why="a space inside")
no("ali ce", "bad", why="a space inside")
no("alice.eth", "unknown_ending")
no("alice.p0or", "unknown_ending", why="o and 0 mixed: not a listed ending")
no("alice.", "unknown_ending", why="an empty ending")
no("\u00f1and\u00fa.p00r", "needs_normalizer")
no("\u0430lice.p00r", "needs_normalizer", why="a Cyrillic a: a confusable of alice")
no("alice\u200b.p00r", "needs_normalizer", why="a zero-width space")
no("\ufeffalice.p00r", "needs_normalizer", why="a byte-order mark is not White_Space: Rust keeps it, so names.js refuses it too")
no("\uff41\uff4c\uff49\uff43\uff45.p00r", "needs_normalizer", why="full-width letters")

doc = {
    "about": "p00rnames: how a name as typed reads, the same in the SDK (p00r_sdk::resolve::parse_name), the CLI "
    "(crates/p00r-cli/src/name.rs label_of, claimable), the web app (web/app/names.js labelOf, nameIn, claimable) and "
    "the house's gate (crates/p00r-worker/src/names.rs vouchable). label: what every reader hashes; claimable: what "
    "the gate vouches in the proof of concept (3 to 63 of [a-z0-9-], no hyphen first or last); ending: the listed "
    "ending typed, or null for a bare label (a wallet pays only a name typed with one: nameIn, is_p00r_name); refused: bad (the "
    "registry's filter, empty, a dot inside), unknown_ending, needs_normalizer (not ASCII: this build has no ENSIP-15 "
    "normalizer). Stage: local testing; hand-written by gen_vectors_labels.py.",
    "endings": E,
    "cases": C,
}
here = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(here, "names-labels-v1.json"), "w", encoding="utf-8") as f:
    f.write(json.dumps(doc, ensure_ascii=True, indent=1) + "\n")
print(f"{len(C)} cases")
