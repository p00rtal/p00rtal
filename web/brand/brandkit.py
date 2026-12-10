"""p00rtal brand kit: palette, fonts and every logo drawing, as deterministic stdlib Python.

Loaded by web/brand/build.py, web/site/build.py, web/docs/build.py and web/blackpaper/build.py
(by file path, so `python3 -I` works). Everything here is pure: same input, same bytes out.

The drawings are generated, not hand-edited: the portals are closed Catmull-Rom curves through
points on a wobbled ellipse, rounded to 0.1 units, so the wiggle frames all share one command
structure and can be morphed with the CSS `d` property.
"""

import base64
import hashlib
import math
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
FONTS = HERE / "fonts"
# The public paper's name, as every public page shows it (the landing page, the paper's own bar,
# the public docs index). One edit here renames it everywhere: the founder may call it "p00rpaper"
# (undecided, 2026-12-06). The folder web/blackpaper/ and its URL keep their name either way.
PAPER_NAME = "black paper"

# A term that must never be published. Stored encoded so this file does not carry it either.
WITHHELD = bytes.fromhex("6576766d").decode()


def visible_text(page):
    """The page without base64 payloads (font data can contain any 4 letters by chance)."""
    return re.sub(r"base64,[A-Za-z0-9+/=]+", "base64,", page)

# ---------------------------------------------------------------------------------------------
# Palette (see an internal record §4; the history is in an internal record and v0.2). Amber is
# the one accent: coins, the portal glow, the caret.
#
# BRAND v0.3 (proposed): the paper, ink, muted and rule tokens are v0.2's passed through a fixed
# warm filter, the way an e-reader's warm light dims its blue LEDs: each channel is scaled in
# linear light by WARM's gains (day: green x0.95, blue x0.80; night: green x0.90, blue x0.66) and
# encoded back to sRGB. Amber and amber-ink are already warm and stay as they were. v0.2's own
# values are kept below, so the filter is the one thing that changed and can be undone in one line.

V02 = {  # token -> (day, night), BRAND v0.2 as accepted 2026-11-30
    "paper": ("#f6f1e7", "#1a1714"),
    "ink": ("#1c1a17", "#e6dac2"),
    "muted": ("#6c655a", "#a89c86"),
    "rule": ("#e0d7c6", "#36302a"),
}
WARM = {"day": (1.0, .95, .80), "night": (1.0, .90, .66)}  # linear-light gain on R, G, B


def _lin(c):
    c /= 255
    return c / 12.92 if c <= .04045 else ((c + .055) / 1.055) ** 2.4


def _enc(v):
    v = max(0.0, min(1.0, v))
    return round(255 * (v * 12.92 if v <= .0031308 else 1.055 * v ** (1 / 2.4) - .055))


def _rgb(h):
    return [int(h[i:i + 2], 16) for i in (1, 3, 5)]


def warm(h, mode):
    """A colour as it reads through the warm filter: `mode` is "day" or "night"."""
    return "#" + "".join(f"{_enc(_lin(c) * k):02x}" for c, k in zip(_rgb(h), WARM[mode]))


def luminance(h):
    r, g, b = (_lin(c) for c in _rgb(h))
    return .2126 * r + .7152 * g + .0722 * b


def contrast(a, b):
    """WCAG 2.x contrast ratio of two colours."""
    hi, lo = sorted((luminance(a), luminance(b)), reverse=True)
    return (hi + .05) / (lo + .05)


def mix(a, b, t):
    """a over b at opacity t, in sRGB as CSS color-mix(in srgb, a t, b) computes it."""
    return "#" + "".join(f"{round(x * t + y * (1 - t)):02x}" for x, y in zip(_rgb(a), _rgb(b)))


PAPER = warm(V02["paper"][0], "day")
INK = warm(V02["ink"][0], "day")
MUTED = warm(V02["muted"][0], "day")
RULE = warm(V02["rule"][0], "day")
AMBER = "#f0b43c"       # coin face, glow
AMBER_INK = "#8a5a00"   # amber as text on paper (AA contrast)
NIGHT = warm(V02["paper"][1], "night")      # dark background (paper at night)
CHALK = warm(V02["ink"][1], "night")        # dark-mode ink
NIGHT_MUTED = warm(V02["muted"][1], "night")
NIGHT_RULE = warm(V02["rule"][1], "night")
NIGHT_AMBER_INK = "#f4c25c"

# Text tokens and the least contrast each must keep on its paper (BRAND v0.3 §1): body text 7:1
# (WCAG AAA), labels and markers 4.5:1 (AA). Every build that loads this file checks them.
TEXT_FLOORS = (("--ink", 7.0), ("--muted", 4.5), ("--amber-ink", 4.5))

PALETTE = [  # (token, light, dark, use)
    ("--paper", PAPER, NIGHT, "background"),
    ("--ink", INK, CHALK, "text, logo strokes"),
    ("--muted", MUTED, NIGHT_MUTED, "secondary text"),
    ("--rule", RULE, NIGHT_RULE, "hairlines, borders"),
    ("--amber", AMBER, AMBER, "coins, portal glow (never body text)"),
    ("--amber-ink", AMBER_INK, NIGHT_AMBER_INK, "amber when it has to be text"),
]


def contrast_rows():
    """[(token, day ratio, night ratio, floor)] for every text token on its paper."""
    tok = {t: (d, n) for t, d, n, _ in PALETTE}
    return [(t, contrast(tok[t][0], PAPER), contrast(tok[t][1], NIGHT), f) for t, f in TEXT_FLOORS]


for _t, _d, _n, _f in contrast_rows():
    if min(_d, _n) < _f:
        raise SystemExit(f"brandkit: {_t} is {_d:.2f}:1 by day and {_n:.2f}:1 at night; the floor is {_f}:1")

# The latin subset's coverage (Google Fonts' "latin" range); anything else falls back.
LATIN = ("U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+0304,U+0308,"
         "U+0329,U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD")
FONT_FILES = (  # (family, weight, file)
    ("JetBrains Mono", 400, "jetbrains-mono-latin-400-normal.woff2"),
    ("JetBrains Mono", 700, "jetbrains-mono-latin-700-normal.woff2"),
    ("Courier Prime", 400, "courier-prime-latin-400-normal.woff2"),
)
MONO = '"JetBrains Mono",ui-monospace,"SF Mono",Menlo,Consolas,"Liberation Mono",monospace'
TYPE = '"Courier Prime","Courier New",Courier,ui-monospace,monospace'


def font_face(which=("JetBrains Mono 400", "JetBrains Mono 700", "Courier Prime 400"),
              *, embed=True, base="../brand/fonts/"):
    """@font-face rules. embed=True inlines the woff2 as data: URIs (CSP: font-src data:);
    otherwise they point at `base` (CSP: font-src 'self')."""
    out = []
    for fam, w, name in FONT_FILES:
        if f"{fam} {w}" not in which:
            continue
        if embed:
            b64 = base64.b64encode((FONTS / name).read_bytes()).decode()
            src = f'url(data:font/woff2;base64,{b64}) format("woff2")'
        else:
            src = f'url({base}{name}) format("woff2")'
        out.append(f'@font-face{{font-family:"{fam}";font-style:normal;font-weight:{w};'
                   f"font-display:swap;src:{src};unicode-range:{LATIN}}}")
    return "\n".join(out)


def font_manifest_errors():
    """Compare the fonts folder with MANIFEST.txt; return a list of problems."""
    errs = []
    want = {}
    for line in (FONTS / "MANIFEST.txt").read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 2 and len(parts[0]) == 64 and all(c in "0123456789abcdef" for c in parts[0]):
            want[parts[1]] = parts[0]
    for name, h in sorted(want.items()):
        f = FONTS / name
        if not f.exists():
            errs.append(f"fonts/{name}: missing")
        elif hashlib.sha256(f.read_bytes()).hexdigest() != h:
            errs.append(f"fonts/{name}: SHA-256 does not match MANIFEST.txt")
    for f in sorted(FONTS.iterdir()):
        if f.name != "MANIFEST.txt" and f.name not in want:
            errs.append(f"fonts/{f.name}: not listed in MANIFEST.txt")
    return errs


# ---------------------------------------------------------------------------------------------
# Geometry

def n(v):
    """Format a coordinate: one decimal, no trailing .0, no -0."""
    s = f"{v:.1f}"
    if s.endswith(".0"):
        s = s[:-2]
    return "0" if s in ("-0", "") else s


def blob(cx, cy, rx, ry, waves, phase=0.0, pts=16):
    """A closed, smooth, wobbly ellipse. waves = ((harmonic, amplitude, phase), ...)."""
    p = []
    for i in range(pts):
        t = 2 * math.pi * i / pts
        r = 1 + sum(a * math.sin(k * t + ph + phase * (1 if j % 2 else -1)) for j, (k, a, ph) in enumerate(waves))
        p.append((cx + rx * r * math.sin(t), cy - ry * r * math.cos(t)))
    d = [f"M{n(p[0][0])} {n(p[0][1])}"]
    for i in range(pts):
        p0, p1, p2, p3 = p[i - 1], p[i], p[(i + 1) % pts], p[(i + 2) % pts]
        c1 = (p1[0] + (p2[0] - p0[0]) / 6, p1[1] + (p2[1] - p0[1]) / 6)
        c2 = (p2[0] - (p3[0] - p1[0]) / 6, p2[1] - (p3[1] - p1[1]) / 6)
        d.append(f"C{n(c1[0])} {n(c1[1])} {n(c2[0])} {n(c2[1])} {n(p2[0])} {n(p2[1])}")
    return "".join(d) + "Z"


# The two portals ("00"). Outer ring: thick, hand-drawn wobble. Inner ring: thin, its own wobble.
P1 = (108.0, 121.0)
P2 = (196.0, 121.0)
RX, RY = 30.0, 61.0
OUTER_WAVES = (((5, .045, .3), (7, .03, 1.9), (3, .03, 4.0)),
               ((5, .045, 2.2), (7, .03, .4), (3, .03, 1.1)))
INNER_WAVES = (((6, .05, 1.0), (4, .035, 2.6)),
               ((6, .05, 3.1), (4, .035, .2)))
WIGGLE_PHASES = (0.0, .8, -.7)  # three frames of the wiggle loop


def portal_paths(i, phase=0.0, scale=1.0):
    cx, cy = (P1, P2)[i]
    outer = blob(cx, cy, RX * scale, RY * scale, OUTER_WAVES[i], phase)
    inner = blob(cx, cy, RX * .74 * scale, RY * .82 * scale, INNER_WAVES[i], phase * .5)
    return outer, inner


SPARK = "M0-1C.12-.25.25-.12 1 0C.25.12.12.25 0 1C-.12.25-.25.12-1 0C-.25-.12-.12-.25 0-1Z"


def sparkle(x, y, s, cls="", fill="currentColor"):
    inner = f'<path transform="scale({n(s)})" d="{SPARK}" fill="{fill}"/>'
    if cls:  # CSS animates the middle group, so the scale attribute on the path survives
        inner = f'<g class="{cls}">{inner}</g>'
    return f'<g transform="translate({n(x)} {n(y)})">{inner}</g>'


# Our coin mark: a double-ring coin with a struck Z (a Z with a horizontal bar, U+01B5 style).
# Deliberately NOT the Zcash logo (a Z with vertical bars), which the Zcash trademark policy
# reserves: we don't put their marks inside our branding.
Z_MARK = "M-3.6-4.3H3.6L-3.6 4.3H3.6M-2.6 0H2.6"


def coin(x, y, r=9.0, *, face=AMBER, edge=INK, mark=INK, cls="", mono=False, edge_w=2.0):
    c = f' class="{cls}"' if cls else ""
    if mono:
        face, edge, mark = "none", "currentColor", "currentColor"
    k = r / 9.0
    return (f'<g{c} transform="translate({n(x)} {n(y)})">'
            f'<circle r="{n(r)}" fill="{face}" stroke="{edge}" stroke-width="{n(edge_w * k)}"/>'
            f'<circle r="{n(r * .7)}" fill="none" stroke="{mark}" stroke-width="{n(.9 * k)}" opacity=".55"/>'
            f'<path d="{Z_MARK}" transform="scale({n(k)})" fill="none" stroke="{mark}" '
            f'stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></g>')


# Letters as monoline strokes on a monospace grid: x-height 92..150, ascender 70, descender 182.
LETTERS = {
    "p": "M18 182V92M18 121a22 29 0 1 0 44 0a22 29 0 1 0-44 0",
    "r": "M246 92V150M246 120C246 101 258 92 272 92C281 92 287 96 291 101",
    "t": "M322 72V132C322 144 329 150 339 150H350M306 94H348",
    "a": "M368 123a20 27 0 1 0 40 0a20 27 0 1 0-40 0M408 94V150",
    "l": "M436 72H458V150M436 150H482",
}
LETTER_PATH = "".join(LETTERS.values())
STROKE = 11

# Static scene: coins inside each portal and one crossing between them, sparkles above.
STATIC_SPARKS = ((152, 44, 11), (170, 27, 7), (136, 26, 5), (100, 84, 4.5), (204, 84, 4.5))


def _svg(view, body, *, title, extra=""):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{view}" role="img" '
            f'aria-labelledby="t"{extra}><title id="t">{title}</title>{body}</svg>\n')


def glow_defs(gid, strength=.55):
    return (f'<radialGradient id="{gid}"><stop offset="0" stop-color="{AMBER}" stop-opacity="{strength}"/>'
            f'<stop offset=".6" stop-color="{AMBER}" stop-opacity="{strength * .25:.3f}"/>'
            f'<stop offset="1" stop-color="{AMBER}" stop-opacity="0"/></radialGradient>')


def portals_markup(ink, *, glow=None, sw_outer=9.0, sw_inner=2.6, cls_prefix="", animated=False):
    out = []
    for i, (cx, cy) in enumerate((P1, P2)):
        outer, inner = portal_paths(i)
        if glow:
            g = f' class="{cls_prefix}g{i + 1}"' if animated else ""
            out.append(f'<ellipse{g} cx="{n(cx)}" cy="{n(cy)}" rx="{n(RX * .95)}" ry="{n(RY * .95)}" '
                       f'fill="url(#{glow})"/>')
        oc = f' class="{cls_prefix}o{i + 1}"' if animated else ""
        ic = f' class="{cls_prefix}i{i + 1}"' if animated else ""
        out.append(f'<path{oc} d="{outer}" fill="none" stroke="{ink}" stroke-width="{n(sw_outer)}" '
                   f'stroke-linejoin="round"/>')
        out.append(f'<path{ic} d="{inner}" fill="none" stroke="{ink}" stroke-width="{n(sw_inner)}" '
                   f'stroke-linejoin="round" opacity=".8"/>')
    return "".join(out)


def wordmark(variant="light"):
    """Static wordmark. variant: light (for light backgrounds), dark, mono, mono-white."""
    ink = {"light": INK, "dark": CHALK, "mono": "#000", "mono-white": "#fff"}[variant]
    mono = variant.startswith("mono")
    defs = "" if mono else f"<defs>{glow_defs('pg')}</defs>"
    body = [defs, portals_markup(ink, glow=None if mono else "pg"),
            f'<path d="{LETTER_PATH}" fill="none" stroke="{ink}" stroke-width="{STROKE}" '
            f'stroke-linecap="round" stroke-linejoin="round"/>']
    edge = INK
    for x, y in ((P1[0], 142), (P2[0], 142), (152, 92)):
        body.append(coin(x, y, 9, edge=edge, mono=mono) if not mono else
                    coin(x, y, 9, mono=True).replace("currentColor", ink))
    for x, y, s in STATIC_SPARKS:
        body.append(sparkle(x, y, s, fill=ink))
    return _svg("0 10 496 186", "".join(body), title="p00rtal")


def icon(variant="light"):
    """The "00" portal pair alone, square: favicon and app icon. light/dark have a backdrop."""
    ink = {"light": INK, "dark": CHALK, "mono": "#000", "mono-white": "#fff"}[variant]
    mono = variant.startswith("mono")
    bg = {"light": PAPER, "dark": NIGHT}.get(variant)
    body = []
    if not mono:
        body.append(f"<defs>{glow_defs('ig', .7)}</defs>")
    if bg:
        body.append(f'<rect x="52" y="21" width="200" height="200" rx="44" fill="{bg}"/>')
    body.append(portals_markup(ink, glow=None if mono else "ig", sw_outer=12, sw_inner=4))
    if mono:
        body.append(coin(152, 70, 13, mono=True).replace("currentColor", ink))
    else:
        body.append(coin(152, 70, 13))
    body.append(sparkle(152, 38, 13, fill=ink))
    return _svg("52 21 200 200", "".join(body), title="p00rtal")


ZZEC = {"face": INK, "edge": AMBER, "mark": AMBER, "edge_w": 1.1}  # the coin, inverted


def coin_svg(variant="zec"):
    """The coin on its own. zec: amber face. zzec: the same coin through the portal (inverted)."""
    if variant == "zzec":
        body = coin(0, 0, 9, **ZZEC)
        title = "zZEC coin (p00rtal coin mark, inverted)"
    else:
        body = coin(0, 0, 9)
        title = "ZEC coin (p00rtal coin mark)"
    return _svg("-10.5 -10.5 21 21", body, title=title)


# ---------------------------------------------------------------------------------------------
# The animated logo. One markup + CSS pair used three ways: the standalone SVG file (CSS in its
# own <style>), the landing page and the brand page (CSS merged into the page stylesheet).

LOOP = 7.0  # seconds for one coin trip


def animated_parts(p="pl-"):
    """Return (svg_markup_without_style, css). `p` prefixes every class and id."""
    glow = f"{p}glow"
    body = [f"<defs>{glow_defs(glow, .6)}</defs>",
            portals_markup("currentColor", glow=glow, cls_prefix=p, animated=True),
            f'<path d="{LETTER_PATH}" fill="none" stroke="currentColor" stroke-width="{STROKE}" '
            f'stroke-linecap="round" stroke-linejoin="round"/>']
    # Sparkles: three above, one burst in each portal (on exit and on entry).
    for k, (x, y, s) in enumerate(STATIC_SPARKS[:3]):
        body.append(sparkle(x, y, s, cls=f"{p}s {p}s{k + 1}"))
    body.append(sparkle(P1[0], 142, 9, cls=f"{p}b {p}b1", fill=AMBER))
    body.append(sparkle(P2[0], 142, 9, cls=f"{p}b {p}b2", fill=AMBER))
    # The traveller: x and y move in separate groups so the path is a smooth arc.
    body.append(f'<g transform="translate({n(P1[0])} 142)"><g class="{p}tx"><g class="{p}ty">'
                f'{coin(0, 0, 9.5, cls=p + "c")}</g></g></g>')

    fr = [portal_paths(i, ph) for ph in WIGGLE_PHASES for i in (0, 1)]
    # fr = [p1f0, p2f0, p1f1, p2f1, p1f2, p2f2]; each item is (outer, inner)
    dx = P2[0] - P1[0]
    css = f"""
.{p}o1,.{p}o2,.{p}i1,.{p}i2,.{p}s,.{p}b,.{p}c,.{p}g1,.{p}g2{{transform-box:fill-box;transform-origin:center}}
.{p}tx{{transform:translateX({n(dx / 2)}px)}}
.{p}ty{{transform:translateY(-50px)}}
.{p}b{{opacity:0}}
.{p}g1,.{p}g2{{opacity:.8}}
@media (prefers-reduced-motion:no-preference){{
.{p}o1{{animation:{p}w1 5.2s ease-in-out infinite}}
.{p}o2{{animation:{p}w2 6.1s ease-in-out infinite}}
.{p}i1{{animation:{p}r 7.4s ease-in-out infinite alternate}}
.{p}i2{{animation:{p}r 8.3s ease-in-out -2s infinite alternate-reverse}}
.{p}g1,.{p}g2{{animation:{p}breath 4.6s ease-in-out infinite}}
.{p}g2{{animation-delay:-2.3s}}
.{p}tx{{animation:{p}tx {LOOP}s cubic-bezier(.45,0,.55,1) infinite}}
.{p}ty{{animation:{p}ty {LOOP}s linear infinite}}
.{p}c{{animation:{p}c {LOOP}s ease-in-out infinite}}
.{p}b1{{animation:{p}b1 {LOOP}s ease-out infinite}}
.{p}b2{{animation:{p}b2 {LOOP}s ease-out infinite}}
.{p}s{{animation:{p}tw 3.1s ease-in-out infinite}}
.{p}s2{{animation-duration:3.9s;animation-delay:-1.2s}}
.{p}s3{{animation-duration:4.7s;animation-delay:-2.6s}}
}}
@keyframes {p}w1{{0%,100%{{d:path("{fr[0][0]}")}}33%{{d:path("{fr[2][0]}")}}66%{{d:path("{fr[4][0]}")}}}}
@keyframes {p}w2{{0%,100%{{d:path("{fr[1][0]}")}}33%{{d:path("{fr[3][0]}")}}66%{{d:path("{fr[5][0]}")}}}}
@keyframes {p}r{{from{{transform:rotate(-4deg) scale(.98)}}to{{transform:rotate(4deg) scale(1.02)}}}}
@keyframes {p}breath{{0%,100%{{opacity:.55;transform:scale(.94)}}50%{{opacity:1;transform:scale(1.03)}}}}
@keyframes {p}tx{{0%,16%{{transform:translateX(0)}}68%,100%{{transform:translateX({n(dx)}px)}}}}
@keyframes {p}ty{{0%,16%{{transform:translateY(0);animation-timing-function:cubic-bezier(.2,.6,.35,1)}}42%{{transform:translateY(-66px);animation-timing-function:cubic-bezier(.65,0,.8,.4)}}68%,100%{{transform:translateY(0)}}}}
@keyframes {p}c{{0%,6%{{opacity:0;transform:scale(.15) rotate(-90deg)}}18%{{opacity:1;transform:scale(1) rotate(0)}}64%{{opacity:1;transform:scale(1) rotate(0)}}76%,100%{{opacity:0;transform:scale(.15) rotate(90deg)}}}}
@keyframes {p}b1{{0%,8%{{opacity:0;transform:scale(.2)}}14%{{opacity:1;transform:scale(1.1)}}24%,100%{{opacity:0;transform:scale(.4)}}}}
@keyframes {p}b2{{0%,66%{{opacity:0;transform:scale(.2)}}73%{{opacity:1;transform:scale(1.1)}}84%,100%{{opacity:0;transform:scale(.4)}}}}
@keyframes {p}tw{{0%,100%{{opacity:.35;transform:scale(.6)}}50%{{opacity:1;transform:scale(1)}}}}
""".strip()
    return "".join(body), css


def animated_svg():
    """Standalone animated logo: colors follow prefers-color-scheme, motion follows
    prefers-reduced-motion (a static frame: the coin mid-flight between the portals)."""
    markup, css = animated_parts("a-")
    style = (f"svg{{color:{INK}}}@media (prefers-color-scheme:dark){{svg{{color:{CHALK}}}}}\n{css}")
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 10 496 186" role="img" '
            f'aria-labelledby="t"><title id="t">p00rtal</title><style>{style}</style>{markup}</svg>\n')


def favicon_data_uri():
    return "data:image/svg+xml;base64," + base64.b64encode(icon("light").encode()).decode()


# ---------------------------------------------------------------------------------------------
# Shared page CSS for the site and the brand page (docs and blackpaper keep their own, and the
# docs take the palette constants above).

def tokens_css():
    light = ";".join(f"{t}:{l}" for t, l, _, _ in PALETTE)
    dark = ";".join(f"{t}:{d}" for t, _, d, _ in PALETTE)
    return (f":root{{color-scheme:light;{light}}}\n"
            f"@media (prefers-color-scheme:dark){{:root:not([data-theme=light]){{color-scheme:dark;{dark}}}}}\n"
            f":root[data-theme=dark]{{color-scheme:dark;{dark}}}")


def base_css():
    return f"""{tokens_css()}
*{{box-sizing:border-box}}
html{{-webkit-text-size-adjust:100%;text-size-adjust:100%}}
body{{margin:0;background:var(--paper);color:var(--ink);font:15px/1.7 {MONO};
font-synthesis:none;overflow-wrap:break-word}}
a{{color:inherit;text-decoration:underline;text-decoration-color:var(--amber);
text-decoration-thickness:2px;text-underline-offset:.22em;transition:text-decoration-color .3s}}
a:hover{{text-decoration-color:currentColor}}
:focus-visible{{outline:2px dashed var(--amber-ink);outline-offset:3px}}
::selection{{background:var(--amber);color:{INK}}}
code{{font:inherit;font-size:.93em;background:color-mix(in srgb,var(--rule) 55%,transparent);
padding:.05em .3em;border-radius:3px}}
.skip{{position:absolute;left:-999px;top:0}}
.skip:focus{{left:8px;top:8px;z-index:9;background:var(--paper);padding:.4rem .6rem}}
.ty{{font-family:{TYPE}}}
.muted{{color:var(--muted)}}""".strip()


# ---------------------------------------------------------------------------------------------
# The logo in letters (an internal record §7). Our own small renderer: it samples the
# drawing above (the portals' wobbled rings, the monoline letters, the coins, the sparkles) on a
# character grid and picks each cell's character from the stroke's direction there, the way a
# pen drawing is copied on a typewriter: `-` and `_` along, `|`, `(` and `)` down, `/` and `\`
# across. The portals' glow is amber dots, the coin an amber `¤` (amber stays coin and glow).
# Every frame is a pure function of its time, so the pages that carry it stay deterministic.

INNER = False
ASCII_LH = 1.15  # line height in em; a cell is 0.6 em wide, so it is ASCII_LH / 0.6 widths tall
_PATH_TOKEN = re.compile(r"[MCVHLaZ]|-?(?:\d+\.?\d*|\.\d+)")


def _path_polylines(d, step=1.5):
    """Sample the subset of SVG path syntax the drawings use (M C V H L Z, and relative `a` for
    half ellipses) into polylines of points about `step` units apart."""
    toks = _PATH_TOKEN.findall(d)
    i, cmd, cur, start, lines, line = 0, None, (0.0, 0.0), (0.0, 0.0), [], []

    def num():
        nonlocal i
        i += 1
        return float(toks[i - 1])

    while i < len(toks):
        if toks[i].isalpha():
            cmd = toks[i]
            i += 1
            if cmd == "Z":
                line.append(start)
                continue
        if cmd == "M":
            if len(line) > 1:
                lines.append(line)
            cur = start = (num(), num())
            line = [cur]
            cmd = "L"  # a moveto's further pairs are linetos
        elif cmd in "LVH":
            x = num() if cmd in "LH" else cur[0]
            y = num() if cmd in "LV" else cur[1]
            k = max(1, int(math.hypot(x - cur[0], y - cur[1]) / step))
            line += [(cur[0] + (x - cur[0]) * j / k, cur[1] + (y - cur[1]) * j / k) for j in range(1, k + 1)]
            cur = (x, y)
        elif cmd == "C":
            c1, c2, p = (num(), num()), (num(), num()), (num(), num())
            k = max(2, int((math.dist(cur, c1) + math.dist(c1, c2) + math.dist(c2, p)) / step))
            for j in range(1, k + 1):
                t = j / k
                u = 1 - t
                line.append(tuple(u ** 3 * a + 3 * u * u * t * b + 3 * u * t * t * c + t ** 3 * e
                                  for a, b, c, e in zip(cur, c1, c2, p)))
            cur = p
        elif cmd == "a":  # rx ry rotation large sweep dx dy: in the letters, always half an ellipse
            rx, ry, _, _, sweep, dx, dy = (num() for _ in range(7))
            end = (cur[0] + dx, cur[1] + dy)
            cx, cy = (cur[0] + end[0]) / 2, (cur[1] + end[1]) / 2
            a0 = math.atan2((cur[1] - cy) / ry, (cur[0] - cx) / rx)
            k = max(4, int(math.pi * (rx + ry) / 2 / step))
            sg = 1 if sweep else -1
            line += [(cx + rx * math.cos(a0 + sg * math.pi * j / k), cy + ry * math.sin(a0 + sg * math.pi * j / k))
                     for j in range(1, k + 1)]
            cur = end
        else:
            raise ValueError(f"path command {cmd!r} is not in the subset")
    if len(line) > 1:
        lines.append(line)
    return lines


def _bayer(x, y):
    """A 4 x 4 ordered-dither threshold in (0, 1): the glow's dots stay put from frame to frame."""
    m = (0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5)
    return (m[(y % 4) * 4 + x % 4] + .5) / 16


def ascii_scene(t):
    """The animated logo's scene at loop time t in [0, 1): strokes [(polyline, width, kind)],
    coins [(x, y)], sparkles [(x, y, brightness)] and the glow's strength. The edges wiggle, the
    glow breathes, one coin travels from the left portal to the right one, the sparkles twinkle."""
    strokes = []
    for i in (0, 1):
        outer, inner = portal_paths(i, .8 * math.sin(2 * math.pi * (t + .37 * i)))
        strokes += [(pl, 6.0, f"rim{i}") for pl in _path_polylines(outer)]
        strokes += [(pl, 3.6, f"in{i}") for pl in _path_polylines(inner)] if INNER else []
    strokes += [(pl, 6.5, "letter") for pl in _path_polylines(LETTER_PATH)]
    u = min(1.0, max(0.0, (t - .16) / .52))
    e = u * u * (3 - 2 * u)
    coins = [(P1[0], 142.0), (P2[0], 142.0)]
    if .06 < t < .76:
        coins.append((P1[0] + (P2[0] - P1[0]) * e, 142 - 66 * math.sin(math.pi * e)))
    sparks = [(x, y, .5 + .5 * math.sin(2 * math.pi * (t * (1 + k % 2) + k * .31)))
              for k, (x, y, _) in enumerate(STATIC_SPARKS[:3])]
    return strokes, coins, sparks, .55 + .45 * math.sin(math.pi * t) ** 2


def ascii_frame(t, cols=64):
    """One frame: rows of (character, amber) cells over the wordmark's viewBox (0 10 496 186)."""
    cw = 496 / cols
    ch = cw * ASCII_LH / .6
    rows = math.ceil(186 / ch)
    nx, ny = 4, 6  # samples per cell
    sx, sy = cw / nx, ch / ny
    hit = {}  # sample -> (distance, kind, angle)
    strokes, coins, sparks, glow = ascii_scene(t)
    for pl, w, kind in strokes:
        r = w / 2
        for (x0, y0), (x1, y1) in zip(pl, pl[1:]):
            ang = math.degrees(math.atan2(y1 - y0, x1 - x0)) % 180
            dx, dy = x1 - x0, y1 - y0
            ll = dx * dx + dy * dy or 1e-9
            for gy in range(max(0, int((min(y0, y1) - r - 10) / sy)), min(rows * ny, int((max(y0, y1) + r - 10) / sy) + 2)):
                py = (gy + .5) * sy + 10
                for gx in range(max(0, int((min(x0, x1) - r) / sx)), min(cols * nx, int((max(x0, x1) + r) / sx) + 2)):
                    px = (gx + .5) * sx
                    s = max(0.0, min(1.0, ((px - x0) * dx + (py - y0) * dy) / ll))
                    dist = math.hypot(px - x0 - s * dx, py - y0 - s * dy)
                    if dist <= r and dist < hit.get((gx, gy), (1e9,))[0]:
                        hit[(gx, gy)] = (dist, kind, ang)
    grid = [[(" ", False)] * cols for _ in range(rows)]
    for cy in range(rows):
        for cx in range(cols):
            got = [(j, hit[(cx * nx + i, cy * ny + j)]) for j in range(ny) for i in range(nx)
                   if (cx * nx + i, cy * ny + j) in hit]
            if len(got) < 3:
                continue
            kinds = [g[1] for _, g in got]
            kind = max(sorted(set(kinds)), key=kinds.count)
            # The mean direction, on doubled angles so that 179 and 1 degrees agree.
            c2 = sum(math.cos(math.radians(2 * g[2])) for _, g in got)
            s2 = sum(math.sin(math.radians(2 * g[2])) for _, g in got)
            ang = math.degrees(math.atan2(s2, c2)) / 2 % 180
            low = sum(j for j, _ in got) / len(got) / (ny - 1)  # 0 at the cell's top, 1 at its foot
            if ang < 25 or ang > 155:
                c = "_" if low > .62 else "-" if low > .3 or kind == "letter" else "'"
            elif ang < 65:
                c = "\\"
            elif ang > 115:
                c = "/"
            elif kind == "letter":
                c = "|"
            else:
                c = "(" if (cx + .5) * cw < (P1, P2)[int(kind[-1])][0] else ")"
            grid[cy][cx] = (c, False)
    for i, (px, py) in enumerate((P1, P2)):
        g = glow if i == 0 else 1.55 - glow  # the two glows breathe in turn
        for cy in range(rows):
            for cx in range(cols):
                rr = (((cx + .5) * cw - px) / (RX * .62)) ** 2 + (((cy + .5) * ch + 10 - py) / (RY * .7)) ** 2
                if rr < 1 and grid[cy][cx][0] == " ":
                    v = g * (1 - rr)
                    if v > _bayer(cx, cy) * .9:
                        grid[cy][cx] = (":" if v > .62 else "." if v < .3 else "·", True)
    cell = lambda x, y: (min(rows - 1, int((y - 10) / ch)), min(cols - 1, int(x / cw)))  # noqa: E731
    for x, y, w in sparks:
        cy, cx = cell(x, y)
        grid[cy][cx] = ("*" if w > .66 else "+" if w > .33 else "·", False)
    for x, y in coins:
        cy, cx = cell(x, y)
        grid[cy][cx] = ("¤", True)
    return grid


def ascii_text(grid, amber_open="<b>", amber_close="</b>"):
    """Rows of cells as text; amber runs wrapped in amber_open and amber_close; <, > and & escaped."""
    out = []
    for row in grid:
        s, on = [], False
        for c, a in row:
            if a != on and c != " ":
                s.append(amber_open if a else amber_close)
                on = a
            s.append({"<": "&lt;", ">": "&gt;", "&": "&amp;"}.get(c, c))
        if on:
            s.append(amber_close)
        out.append("".join(s).rstrip())
    return "\n".join(out)


ASCII_STILL = .42  # the frame shown first and kept under reduced motion: the coin mid-flight


def ascii_logo(p="al-", *, cols=72, frames=24, seconds=6.0, width="36rem", label=None, type_in=True):
    """The logo in letters for a page: (html, css, stats). CSS, no script.

    The portals alone move, so the page carries one still layer (the letters, the coins at rest
    are redrawn in the frames) and a strip of `frames` frames of the portals' columns alone, which
    a `steps()` animation slides up one frame at a time (frames / seconds a second, 4 by default).
    The whole drawing types in once from the left, like the tagline. Under
    prefers-reduced-motion nothing moves and the first frame stays: the coin mid-flight.
    label=False makes the drawing a hidden layer (aria-hidden) of a parent that names it, and
    type_in=False leaves out the typing in (the landing page's hover layer, BRAND v0.3 §5)."""
    fr = [ascii_frame((ASCII_STILL + k / frames) % 1, cols) for k in range(frames)]
    rows = len(fr[0])
    moving = [c for c in range(cols) if any(f[r][c] != fr[0][r][c] for f in fr for r in range(rows))]
    c0, c1 = min(moving), max(moving)
    still = [[(" ", False) if c0 <= c <= c1 else cell for c, cell in enumerate(row)] for row in fr[0]]
    strip = [[row[c0:c1 + 1] for row in f] for f in fr]
    lh = ASCII_LH
    # A <pre> drops one newline right after its start tag, so each starts with one to spare.
    if label is None:
        label = "p00rtal, drawn in letters: a coin travels from one portal to the other"
    named = 'aria-hidden="true"' if label is False else f'role="img" aria-label="{label}"'
    html = (f'<div class="{p}a" {named}>'
            f'<pre class="{p}s" aria-hidden="true">\n{ascii_text(still)}</pre>'
            f'<div class="{p}w" aria-hidden="true"><pre class="{p}f">\n'
            + "\n".join(ascii_text(f) for f in strip) + "</pre></div></div>")
    em = cols * .6
    type_css = f".{p}a{{animation:{p}in 2.4s steps(24) .2s both}}\n" if type_in else ""
    type_kf = (f"@keyframes {p}in{{from{{clip-path:inset(0 100% 0 0)}}to{{clip-path:inset(0 0 0 0)}}}}\n"
               if type_in else "")
    css = f"""
.{p}a{{position:relative;display:inline-block;text-align:left;color:var(--ink);
font:400 min(calc({width} / {em:g}),calc((100vw - 32px) / {em:g}))/{lh} {MONO};font-variant-ligatures:none;
content-visibility:auto;contain-intrinsic-size:auto {em:g}em auto {rows * lh:g}em}}
.{p}a pre{{margin:0;font:inherit;white-space:pre}}
.{p}a b{{font-weight:400;color:var(--amber-ink)}}
.{p}w{{position:absolute;top:0;left:{c0}ch;width:{c1 - c0 + 1}ch;height:{rows * lh:g}em;overflow:hidden}}
@media (prefers-reduced-motion:no-preference){{
{type_css}.{p}f{{animation:{p}go {seconds:g}s steps({frames}) infinite}}
}}
{type_kf}@keyframes {p}go{{to{{transform:translateY(-{frames * rows * lh:g}em)}}}}""".strip()
    stats = {"cols": cols, "rows": rows, "frames": frames, "fps": frames / seconds,
             "moving_cols": c1 - c0 + 1, "html_bytes": len(html.encode()), "css_bytes": len(css.encode())}
    return html, css, stats
