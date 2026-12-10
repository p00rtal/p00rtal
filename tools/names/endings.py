#!/usr/bin/env python3
"""p00rnames endings: speaker coverage and per-ending risk checks (an internal record).

Speakers: the top 30 of Wikipedia's "List of languages by total number of speakers", which cites
Ethnologue 2026 (27th edition); read 2026-12-08. Totals are L1 + L2 in millions. A sum of totals
double-counts multilingual people (an upper bound on the people reached); the L1 sum is close to
disjoint (a person has one or two first languages) and is the conservative number.

Checks per ending: the registry's own rules (_labelhashMem: 1..MAX_ENDING bytes, no ASCII upper
case, controls, space, '.', DEL, no "--" at bytes 3-4), an IANA root-zone TLD of the same string
(argv[1]: https://data.iana.org/TLD/tlds-alpha-by-domain.txt), an English or Spanish dictionary
word (/usr/share/dict), and the edit distance to every other ending. The curator calldata is
addEnding(string), selector 0x4cb099b3 (checked against `cast calldata` in the research doc).

Run: python3 -I tools/names/endings.py TLDS.txt [--json]
"""
import json
import sys

MAX_ENDING = 32
ADD_ENDING = "4cb099b3"

# language: (total M, L1 M, word in native script, the ASCII a speaker types (first = proposed))
LANGS = {
    "English": (1493, 372, "poor", ["poor"]),
    "Mandarin Chinese": (1183, 988, "穷 / 贫穷", ["qiong", "pinqiong"]),
    "Hindi": (611, 347, "गरीब", ["garib", "gareeb", "gharib"]),
    "Spanish": (561, 487, "pobre", ["pobre"]),
    "Modern Standard Arabic": (335, 0, "فقير", ["faqir", "fakir", "faqeer"]),
    "French": (334, 75, "pauvre", ["pauvre"]),
    "Bengali": (274, 234, "গরিব", ["gorib", "garib"]),
    "Portuguese": (269, 252, "pobre", ["pobre"]),
    "Indonesian": (255, 78, "miskin", ["miskin"]),
    "Urdu": (246, 78, "غریب", ["gharib", "garib", "ghareeb"]),
    "Russian": (210, 133, "бедный", ["bedny", "bednyi", "bedniy", "bednyy", "bednyj"]),
    "Standard German": (133, 76, "arm (der Arme)", ["arme", "arm"]),
    "Japanese": (126, 124, "貧しい / 貧乏", ["mazushii", "binbou", "binbo", "bimbo"]),
    "Nigerian Pidgin": (121, 5, "poor", ["poor"]),
    "Egyptian Arabic": (118, 83, "فقير", ["faqir", "fa2ir", "fakir"]),
    "Marathi": (99, 83, "गरीब", ["garib", "gareeb"]),
    "Vietnamese": (97, 86, "nghèo", ["ngheo"]),
    "Telugu": (96, 83, "పేద", ["peda", "pedha"]),
    "Swahili": (95, 4, "maskini", ["maskini"]),
    "Hausa": (94, 58, "talaka", ["talaka"]),
    "Turkish": (94, 86, "fakir / yoksul", ["fakir", "yoksul"]),
    "Western Punjabi": (90, None, "غریب", ["gharib", "garib"]),
    "Tagalog": (87, 33, "mahirap", ["mahirap"]),
    "Tamil": (86, 79, "ஏழை", ["ezhai", "elai"]),
    "Yue Chinese": (86, 85, "窮", ["kung", "qiong"]),
    "Wu Chinese": (83, 83, "穷", ["qiong"]),
    "Iranian Persian": (82, 65, "فقیر", ["faqir", "faghir"]),
    "Korean": (82, 82, "가난한", ["gananhan", "ganan"]),
    "Amharic": (78, 39, "ድሀ", ["deha", "diha"]),
    "Thai": (71, 27, "จน", ["jon", "chon"]),
}

CURRENT = ["p00r", "poor", "pobre", "pauvre"]
CURRENT_SERVES = {"p00r": [], "poor": ["English", "Nigerian Pidgin"], "pobre": ["Spanish", "Portuguese"], "pauvre": ["French"]}
# Ordered by the speakers each adds; at most 15. (ending, the languages it is the main word of)
PROPOSED = [
    ("qiong", ["Mandarin Chinese", "Wu Chinese"]),
    ("garib", ["Hindi", "Marathi"]),
    ("faqir", ["Modern Standard Arabic", "Egyptian Arabic", "Iranian Persian"]),
    ("gorib", ["Bengali"]),
    ("miskin", ["Indonesian"]),
    ("gharib", ["Urdu", "Western Punjabi"]),
    ("bedny", ["Russian"]),
    ("arme", ["Standard German"]),
    ("mazushii", ["Japanese"]),
    ("ngheo", ["Vietnamese"]),
    ("peda", ["Telugu"]),
    ("maskini", ["Swahili"]),
    ("fakir", ["Turkish"]),
    ("talaka", ["Hausa"]),
    ("mahirap", ["Tagalog"]),
]
NATIVE = {"穷": "Mandarin", "गरीब": "Hindi/Marathi", "فقير": "Arabic", "গরিব": "Bengali", "бедный": "Russian", "貧しい": "Japanese", "غریب": "Urdu"}


def registry_ok(e):
    b = e.encode()
    if not 1 <= len(b) <= MAX_ENDING:
        return "length"
    if any(c <= 0x20 or c == 0x2E or 0x41 <= c <= 0x5A or c == 0x7F for c in b):
        return "byte"
    if len(b) >= 4 and b[2:4] == b"--":
        return "hyphens"
    return "ok"


def lev(a, b):
    p = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        c = [i]
        for j, y in enumerate(b, 1):
            c.append(min(p[j] + 1, c[j - 1] + 1, p[j - 1] + (x != y)))
        p = c
    return p[-1]


def words(path):
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            return {w.strip().lower() for w in f}
    except OSError:
        return set()


def calldata(e):
    b = e.encode()
    pad = 32 * ((len(b) + 31) // 32)
    return "0x" + ADD_ENDING + (32).to_bytes(32, "big").hex() + len(b).to_bytes(32, "big").hex() + b.ljust(pad, b"\0").hex()


def cov(served, langs):
    return sum(LANGS[l][0] for l in langs if l in served), sum(LANGS[l][1] or 0 for l in langs if l in served)


def main():
    with open(sys.argv[1]) as f:
        tlds = {l.strip().lower() for l in f if l.strip() and not l.startswith("#")}
    en, es = words("/usr/share/dict/american-english"), words("/usr/share/dict/spanish")
    top15 = list(LANGS)[:15]
    served_now = {l for v in CURRENT_SERVES.values() for l in v}
    served_new = served_now | {l for _, ls in PROPOSED for l in ls}
    all_tot, all_l1 = cov(set(LANGS), LANGS)
    t15_tot, t15_l1 = cov(set(LANGS), top15)
    out = {"source": "Wikipedia, List of languages by total number of speakers, citing Ethnologue 2026; read 2026-12-08",
           "top30": {"total_M": all_tot, "L1_M": all_l1}, "top15": {"total_M": t15_tot, "L1_M": t15_l1}, "coverage": {}}
    for tag, s in (("current", served_now), ("proposed", served_new)):
        a, al1 = cov(s, LANGS)
        b, bl1 = cov(s, top15)
        out["coverage"][tag] = {
            "languages_top15": sum(1 for l in top15 if l in s), "languages_top30": sum(1 for l in LANGS if l in s),
            "total_M_top15": b, "share_total_top15": round(b / t15_tot, 3), "L1_M_top15": bl1, "share_L1_top15": round(bl1 / t15_l1, 3),
            "total_M_top30": a, "share_total_top30": round(a / all_tot, 3), "L1_M_top30": al1, "share_L1_top30": round(al1 / all_l1, 3),
        }
    ends = CURRENT + [e for e, _ in PROPOSED]
    rows, running = [], set(served_now)
    for e, ls in PROPOSED:
        before = cov(running, LANGS)[0]
        running |= set(ls)
        rows.append({"ending": e, "serves": ls, "adds_total_M": cov(running, LANGS)[0] - before, "cumulative_total_M": cov(running, LANGS)[0],
                     "bytes": len(e.encode()), "registry": registry_ok(e), "tld": e in tlds, "english_word": e in en, "spanish_word": e in es,
                     "edit1": sorted(o for o in ends if o != e and lev(e, o) <= 1), "calldata": calldata(e)})
    out["proposed"] = rows
    out["current_checks"] = [{"ending": e, "tld": e in tlds, "english_word": e in en, "spanish_word": e in es} for e in CURRENT]
    variants = sorted({v for *_, vs in LANGS.values() for v in vs} - set(ends))
    out["variants"] = [{"ending": v, "tld": v in tlds, "english_word": v in en, "spanish_word": v in es,
                        "edit1_to": sorted(o for o in ends if lev(v, o) <= 1)} for v in variants]
    out["native"] = {k: {"lang": v, "utf8_bytes": len(k.encode()), "registry": registry_ok(k)} for k, v in NATIVE.items()}
    if "--json" in sys.argv:
        print(json.dumps(out, ensure_ascii=False, indent=1))
        return
    print(f"top 30: {all_tot} M total, {all_l1} M L1; top 15: {t15_tot} M total, {t15_l1} M L1")
    for tag, x in out["coverage"].items():
        print(f"{tag:9} top15 {x['languages_top15']}/15 langs, total {x['total_M_top15']} M ({x['share_total_top15']:.1%}), L1 {x['L1_M_top15']} M ({x['share_L1_top15']:.1%})"
              f" | top30 {x['languages_top30']}/30, total {x['total_M_top30']} M ({x['share_total_top30']:.1%}), L1 {x['L1_M_top30']} M ({x['share_L1_top30']:.1%})")
    print("ending    adds_M cum_M bytes reg tld en es edit<=1   serves")
    for r in rows:
        print(f"{r['ending']:9}{r['adds_total_M']:7}{r['cumulative_total_M']:6}{r['bytes']:6} {r['registry']:3} {int(r['tld']):3} {int(r['english_word']):2} {int(r['spanish_word']):2} {','.join(r['edit1']) or '-':9} {', '.join(r['serves'])}")
    print("current:", out["current_checks"])
    for v in out["variants"]:
        print("variant", v)
    print("native:", out["native"])


if __name__ == "__main__":
    main()
