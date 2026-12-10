#!/usr/bin/env python3
"""Build p00rtal's one-page landing site into web/site/index.html (stdlib only).

    python3 -I web/site/build.py           # write index.html
    python3 -I web/site/build.py --check   # exit 1 if index.html is stale

Landing page v3, minimal (2026-12-06): what p00rtal is in one line, post-quantum first, then
non-custodial, peer-to-peer and Zcash's privacy; three links (the web app, the paper, the
abstract); the stage said plainly; one figure. No feature list, no roadmap: the paper carries
those. Deterministic (no timestamps), self-contained (CSS, SVG and the three font files inline; no
script at all), and a Content-Security-Policy that pins the one inline style by hash and blocks
every fetch. No cookies, trackers, analytics or forms.

Links go to the sibling folders ../app/ (and its #explorer view), ../tutorial/, ../blackpaper/ and ../abstract/, so publish those folders
as one tree. The internal docs site (../docs/) is never linked from here.

The look follows an internal record: Courier Prime reads in one centred column, JetBrains Mono for
labels and anything exact, warm ink on dark paper at night. The palette, the drawings and the
paper's name (brandkit.PAPER_NAME) come from web/brand/brandkit.py; the figure from
tools/figures/build.py (data: docs/public/figures-data.json).
"""

import base64
import hashlib
import importlib.util
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "index.html"
sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location("p00rtal_brandkit", HERE.parent / "brand" / "brandkit.py")
bk = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bk)
_fspec = importlib.util.spec_from_file_location("p00rtal_figures", HERE.parents[1] / "tools" / "figures" / "build.py")
figures = importlib.util.module_from_spec(_fspec)
_fspec.loader.exec_module(figures)

TAGLINE = "have f00n staying p00r"
PAPER = bk.PAPER_NAME

# The stage today, always named (BRAND §8).
STAGE = "private testnet"
NEXT_STAGE = "an invite-only beta"

# The one figure on this page (at most one): the stage ladder, so the stage is seen, not only read.
FIGURE = "gates"

# ---------------------------------------------------------------------------------------------
# BRAND v0.3: the hero is v0.2's animated SVG logo; while the pointer is over it, or it has the
# keyboard's focus, or (on touch screens, which have no hover) it was tapped, it crossfades to the
# logo drawn in letters (brandkit.ascii_logo). Both are in the page once, CSS with no script, and
# the hidden one's animation is paused, so one animates at a time (the founder's choice, W6).
# HERO = "svg" or "ascii" shows one of the two alone, for comparison.
HERO = "swap"
HERO_LABEL = "p00rtal: a coin travels from one portal to the other"
if HERO in ("svg", "swap"):
    SVG_ANIM, SVG_CSS = bk.animated_parts("pl-")
if HERO in ("ascii", "swap"):
    ASC_ANIM, ASC_CSS, ASCII_STATS = bk.ascii_logo(
        "al-", **({"width": "30rem", "label": False, "type_in": False} if HERO == "swap" else {}))
if HERO == "svg":
    ANIM_CSS = SVG_CSS
    HERO_HTML = (f'<svg class="logo" viewBox="0 10 496 186" role="img" aria-labelledby="lt"><title id="lt">'
                 f'{HERO_LABEL}</title>{SVG_ANIM}</svg>')
elif HERO == "ascii":
    ANIM_CSS = ASC_CSS
    HERO_HTML = ASC_ANIM
else:
    HERO_HTML = (f'<div class="hl" tabindex="0" role="img" aria-label="{HERO_LABEL}; '
                 f'drawn in letters while you point at it or focus it">'
                 f'<svg class="logo" viewBox="0 10 496 186" aria-hidden="true">{SVG_ANIM}</svg>'
                 f'<div class="hla">{ASC_ANIM}</div></div>')
    # Hover where the screen has it, focus where it does not (a tap focuses), and the keyboard's
    # focus everywhere. The .6s crossfade is left out under reduced motion, where nothing moves.
    def _shown(sel):
        return (f"{sel} .hla{{opacity:1}}{sel} .logo{{opacity:0}}"
                f"{sel} .hla *{{animation-play-state:running}}{sel} .logo *{{animation-play-state:paused}}")
    ANIM_CSS = f"""{SVG_CSS}
{ASC_CSS}
.hl{{display:grid;place-items:center;max-width:30rem;margin:0 auto;cursor:default}}
.hl>*{{grid-area:1/1}}
.hl:focus{{outline:none}}
.hl:focus-visible{{outline:1px dashed var(--muted);outline-offset:.4rem}}
.hla{{opacity:0}}
.hla *{{animation-play-state:paused}}
@media (hover:hover){{{_shown(".hl:hover")}}}
@media (hover:none){{{_shown(".hl:focus")}}}
{_shown(".hl:focus-visible")}
@media (prefers-reduced-motion:no-preference){{.hla,.hl .logo{{transition:opacity .6s ease-in-out}}}}"""

CSS = f"""{bk.font_face()}
{bk.base_css()}
body{{font:1.125rem/1.6 {bk.TYPE};font-variant-ligatures:none;hanging-punctuation:first}}
.top,main,footer{{max-width:calc(66ch + 32px);margin:0 auto;padding-left:16px;padding-right:16px}}
.top{{display:flex;align-items:center;gap:1rem;padding-top:1rem;padding-bottom:.4rem;font:.8rem/1.4 {bk.MONO};color:var(--muted)}}
.top a{{color:var(--muted)}}
.top .home{{display:flex;align-items:center;gap:.45rem;margin-right:auto;text-decoration:none;color:var(--ink)}}
.top .home svg{{height:1.2rem;width:auto}}
main{{padding-bottom:2rem}}
.hero{{padding:2.4rem 0 .6rem;text-align:center}}
.hero .logo{{display:block;width:100%;max-width:30rem;height:auto;margin:0 auto;color:var(--ink)}}
.tag{{font-size:clamp(1.3rem,5vw,1.75rem);margin:1.5rem 0 .9rem;line-height:1.3}}
.tag .t{{display:inline-block;vertical-align:bottom;white-space:nowrap;overflow:hidden;width:{len(TAGLINE)}ch}}
.tag .c{{display:inline-block;width:.55ch;height:1.05em;vertical-align:-.15em;margin-left:.1ch;background:var(--amber)}}
.what{{font:700 1.1rem/1.4 {bk.MONO};margin:0 auto 1.6rem}}
.lines{{list-style:none;padding:0;margin:0 auto 2rem;max-width:48ch;text-align:left}}
.lines li{{position:relative;padding:.55rem 0 .55rem 1.6rem;border-top:1px dotted var(--rule)}}
.lines li:last-child{{border-bottom:1px dotted var(--rule)}}
.lines li::before{{content:"~";position:absolute;left:.2rem;color:var(--amber-ink)}}
.lines b{{font:700 .9em {bk.MONO}}}
.go{{display:flex;flex-wrap:wrap;justify-content:center;align-items:center;gap:.6rem 1.6rem;margin:0 0 1.4rem;font-family:{bk.MONO}}}
.go a{{display:inline-block;min-height:44px;line-height:44px;font-size:.95rem}}
.go a.primary{{line-height:42px;padding:0 1.1rem;border:1px solid var(--ink);border-radius:2px;color:var(--ink);text-decoration:none}}
.go a.primary::after{{content:" \\203a"}}
.go a.primary:hover{{box-shadow:inset 0 -2px 0 var(--amber)}}
.status{{font:.8rem/1.6 {bk.MONO};color:var(--muted);margin:0 auto;max-width:52ch}}
.status b{{color:var(--amber-ink);font-weight:400}}
section{{margin-top:2.6rem}}
section::before{{content:"*   *   *";display:block;text-align:center;white-space:pre;color:var(--muted);margin-bottom:2rem}}
footer{{padding-top:1.4rem;padding-bottom:3rem;margin-top:2.4rem;border-top:1px dotted var(--rule);font-size:.9rem;color:var(--muted)}}
footer p{{margin:0 0 .5rem}}
@media (prefers-reduced-motion:no-preference){{
.tag .t{{animation:type 2.4s steps({len(TAGLINE)}) .7s both}}
.tag .c{{animation:blink 1.1s steps(2,jump-none) infinite}}
}}
@keyframes type{{from{{width:0}}}}
@keyframes blink{{50%{{opacity:0}}}}
@media (max-width:40rem){{body{{font-size:1rem;line-height:1.55}}.what{{font-size:1rem}}}}
{figures.CSS}
{ANIM_CSS}""".strip()


def csp(css):
    h = base64.b64encode(hashlib.sha256(css.encode()).digest()).decode()
    return (f"default-src 'none'; style-src 'sha256-{h}'; img-src data:; font-src data:; "
            "script-src 'none'; connect-src 'none'; media-src 'none'; object-src 'none'; "
            "frame-src 'none'; worker-src 'none'; manifest-src 'none'; base-uri 'none'; form-action 'none'")


def mini_icon():
    s = bk.icon("mono").replace("#000", "currentColor")
    return s.replace(' role="img" aria-labelledby="t"', ' aria-hidden="true"').replace(
        '<title id="t">p00rtal</title>', "").strip()


BODY = f"""<a class="skip" href="#main">Skip to content</a>
<header class="top"><a class="home" href="#main">{mini_icon()}p00rtal</a>
<a href="../app/index.html#explorer">explorer</a><a href="../tutorial/index.html">tutorial</a><a href="../blackpaper/index.html">{PAPER}</a><a href="../abstract/index.html">abstract</a></header>
<main id="main">
<div class="hero">
{HERO_HTML}
<p class="tag"><span class="t">{TAGLINE}</span><span class="c" aria-hidden="true"></span></p>
<p class="what">p00rtal is a bridge to shielded ZEC.</p>
<ul class="lines">
<li><b>Post-quantum first.</b> Every layer p00rtal owns is post-quantum today or has a planned post-quantum replacement. A p00l note is spent with a hash-based STARK proof of a hash-based key, not a signature: 62 bits proven under unique decoding and an estimated 101.5 under the Johnson-bound analysis, conditional on a cryptographer's check (classical bits). Not post-quantum yet: our payment proof, the signatures our contracts check, the test-stage dispute attesters and the planned burn address, each with a planned replacement; and Ethereum's accounts and Zcash's payments, which p00rtal follows as they upgrade.</li>
<li><b>Non-custodial.</b> Nobody holds the bridged coins, and no contract reads a price feed.</li>
<li><b>Peer-to-peer.</b> One side locks zZEC (on the Base test network today; Ethereum and Arbitrum are planned); the other pays shielded ZEC and proves it.</li>
<li><b>Private p00ls.</b> Inside a shielded pool, test zZEC, pUSD, pBTC and pETH move and swap without showing who pays whom or how much; each spend is proven in the browser tab, a phone's included, in about 0.5 to 3 s.</li>
<li><b>p00r names.</b> Pay alice.p00r instead of a long p00l address; the tab checks the key the name points to before it pays.</li>
<li><b>Zcash's privacy.</b> The Zcash side is an ordinary shielded payment, with no change to Zcash.</li>
<li><b>Privacy: Tor.</b> The app and every service it calls run only as a Tor onion service, so we never see testers' IP addresses, and our servers keep no IP records. Our workers reach the test chains through Tor too. Open the app in Tor Browser on a PC or a phone; Tor built into the command line is coming. Tor hides your IP address from us and from the network in between; it does not make what you do on chain private: the p00ls and shielded ZEC do that part.</li>
</ul>
<p class="go"><a class="primary" href="../app/index.html">open the app</a><a href="../tutorial/index.html">the tutorial</a><a href="../app/index.html#explorer">the explorer</a><a href="../blackpaper/index.html">the {PAPER}</a><a href="../abstract/index.html">the abstract</a></p>
<p class="status">stage: <b>{STAGE}</b> since 2026-12-06 (contracts on Base Sepolia, our own Zcash test chain), then {NEXT_STAGE}. live on Base Sepolia over the onion, invite-only: the bridge to shielded ZEC both ways, the bridge back near-instant on our test chain, an entry order kept open, p00ls with test zZEC, pUSD, pBTC and pETH, swaps quoted first, p00r names (.p00r, .poor, .pobre, .pauvre), the faucet (0.1 test zZEC a claim, with its gift of p00l notes), and the app (guided and advanced, desktop and phone), the SDK and the command line. deployed, still being tested: p00ls between Base Sepolia and Arbitrum Sepolia, with Ethereum Sepolia as the hub; the first transfers are on their way and none has finished. the bridge to ZEC is on Base Sepolia only. test networks and test coins only: nothing here has value. unaudited: an AI pre-audit only.</p>
</div>
<section aria-label="where it stands">
{figures.figure(FIGURE)}
</section>
</main>
<footer>
<p>MIT OR Apache-2.0 · fonts: Courier Prime and JetBrains Mono, OFL-1.1 · research software, unaudited.</p>
<p>This page sets no cookies, counts nobody and loads nothing from anywhere.</p>
</footer>"""


# The clearnet mirror's copy (web/app/build.py --clearnet-mock): the same page with a banner first,
# saying that operations run only over Tor and where. The default page is unchanged.
MIRROR_CSS = f""".mirror{{max-width:calc(66ch + 32px);margin:.8rem auto 0;padding:.6rem 16px;border:1px solid var(--ink);border-radius:2px;font:.85rem/1.5 {bk.MONO}}}
.mirror p{{margin:.2rem 0}}
.mirror code{{overflow-wrap:anywhere;word-break:break-all;font-weight:700}}"""


def mirror_banner(onion, tor_url):
    return (f'<div class="mirror" role="note"><p><b>Operations run only over Tor, at the onion address</b> '
            f'<code>{onion}</code></p><p>You are on a clearnet mirror: it sees your IP, so the app here is a mock '
            f'walk-through where nothing is sent. Get <a href="{tor_url}">Tor Browser from the Tor Project</a>, then '
            f'open the onion address with /app/ after it. The site collects nothing; on clearnet your IP would reach '
            f'the RPC nodes.</p></div>')


def page(mirror=None):
    """The landing page; with mirror=(onion, tor_url), the clearnet mirror's copy with its banner."""
    css, body = CSS, BODY
    if mirror:
        css = f"{CSS}\n{MIRROR_CSS}"
        body = BODY.replace('<header class="top">', mirror_banner(*mirror) + '\n<header class="top">', 1)
    html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{csp(css)}">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="light dark">
<meta name="description" content="p00rtal: a bridge to shielded ZEC, designed for Ethereum, Base and Arbitrum. Post-quantum first, non-custodial, peer-to-peer. Stage: {STAGE}; test coins only, unaudited.">
<meta name="generator" content="web/site/build.py">
<link rel="icon" href="{bk.favicon_data_uri()}">
<title>p00rtal · a bridge to shielded ZEC</title>
<style>{css}</style>
</head>
<body>
{body}
</body>
</html>
"""
    text = bk.visible_text(html)
    if bk.WITHHELD in text.lower():
        raise SystemExit("withheld term in the page; not writing")
    if missing := glyphs_outside_subset(text):
        raise SystemExit(f"characters outside the fonts' latin subset: {missing}; not writing")
    if reqs := requests(html):
        raise SystemExit(f"the page would make requests: {reqs}; not writing")
    if "../docs/" in html:
        raise SystemExit("the landing page links the internal docs site; not writing")
    return html


def _latin_ranges():
    out = []
    for part in bk.LATIN.split(","):
        a, _, b = part.removeprefix("U+").partition("-")
        out.append((int(a, 16), int(b or a, 16)))
    return out


def glyphs_outside_subset(text):
    """Characters the inline fonts do not carry (they would fall back to a system font)."""
    ranges = _latin_ranges()
    return sorted({c for c in text if not any(a <= ord(c) <= b for a, b in ranges)})


def requests(html):
    """Every URL the page would fetch by itself: anything in src=, url() or <link href> that is
    not a data: URI or a reference inside the page (#id). Links a visitor clicks (<a href>) are
    not requests."""
    found = re.findall(r'\ssrc="([^"]+)"', html)
    found += re.findall(r"url\(([^)]+)\)", html)
    found += re.findall(r'<link[^>]*\shref="([^"]+)"', html)
    return [u for u in found if not u.strip("'\"").startswith(("data:", "#"))]


def main():
    text = page()
    if "--check" in sys.argv[1:]:
        cur = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
        if cur != text:
            print(f"{OUT} is stale: run python3 -I web/site/build.py")
            return 1
        print("index.html is up to date")
        return 0
    if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
        OUT.write_text(text, encoding="utf-8")
    size = len(text.encode())
    fonts = sum(len(base64.b64encode((bk.FONTS / f).read_bytes())) for _, _, f in bk.FONT_FILES)
    print(f"wrote {OUT} ({size:,} bytes; {fonts:,} of them inline fonts; {len(requests(text))} requests)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
