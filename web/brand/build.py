#!/usr/bin/env python3
"""Build p00rtal's brand kit into web/brand/ (stdlib only, deterministic).

    python3 -I web/brand/build.py           # write the SVGs and brand.html
    python3 -I web/brand/build.py --check   # exit 1 if anything is stale or a font hash is off

Every drawing comes from web/brand/brandkit.py; the rules are in an internal record
(the one brand file since 2026-12-06).
brand.html shows the real files next to it (<img src="...svg">, CSP img-src 'self') and carries
its fonts inline. No scripts, no external requests.
"""

import base64
import hashlib
import html
import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location("p00rtal_brandkit", HERE / "brandkit.py")
bk = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bk)

SVGS = {  # file -> (svg text, what it is for)
    "p00rtal-animated.svg": (bk.animated_svg(), "Animated logo. Follows light/dark and reduced motion on its own."),
    "p00rtal-wordmark.svg": (bk.wordmark("light"), "Wordmark for light backgrounds."),
    "p00rtal-wordmark-dark.svg": (bk.wordmark("dark"), "Wordmark for dark backgrounds."),
    "p00rtal-wordmark-mono.svg": (bk.wordmark("mono"), "One colour, black. Print, stamps, embroidery."),
    "p00rtal-wordmark-mono-white.svg": (bk.wordmark("mono-white"), "One colour, white, for dark photos."),
    "p00rtal-icon.svg": (bk.icon("light"), "The 00 portals alone: favicon and app icon."),
    "p00rtal-icon-dark.svg": (bk.icon("dark"), "App icon on night."),
    "p00rtal-icon-mono.svg": (bk.icon("mono"), "Icon, one colour, no backdrop."),
    "coin-zec.svg": (bk.coin_svg("zec"), "Our coin mark, standing for ZEC."),
    "coin-zzec.svg": (bk.coin_svg("zzec"), "The same coin through the portal: zZEC."),
}
DARK_BG = {"p00rtal-wordmark-dark.svg", "p00rtal-wordmark-mono-white.svg", "p00rtal-icon-dark.svg"}

ANIM_MARKUP, ANIM_CSS = bk.animated_parts("pl-")

CSS = f"""{bk.font_face()}
{bk.base_css()}
.top{{display:flex;align-items:center;gap:.6rem;padding:.9rem 16px;border-bottom:1px solid var(--rule)}}
.top svg{{height:1.4rem;width:auto}}
.top b{{font-weight:700;letter-spacing:.02em}}
.top span{{margin-left:auto;color:var(--muted);font-size:.85rem}}
main{{max-width:60rem;margin:0 auto;padding:1rem 16px 4rem}}
h1{{font-size:clamp(1.6rem,5vw,2.4rem);line-height:1.2;margin:2rem 0 .5rem;font-weight:700;letter-spacing:-.01em}}
h2{{font-size:1.25rem;margin:3.5rem 0 .4rem;font-weight:700}}
h2::before{{content:"## ";color:var(--amber-ink);font-weight:400}}
h3{{font-size:1rem;margin:1.6rem 0 .3rem}}
p,ul,ol{{margin:0 0 1rem;max-width:44rem}}
ul{{padding-left:1.2rem}}
li{{margin:.15rem 0}}
.hero{{color:var(--ink);margin:1.5rem 0 .5rem}}
.hero svg{{width:100%;max-width:40rem;height:auto;display:block}}
.lead{{font-size:1.05rem}}
.grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(14rem,1fr));gap:1rem;margin:1rem 0 1.5rem}}
.card{{border:1px solid var(--rule);border-radius:10px;overflow:hidden;background:var(--paper)}}
.card .art{{display:flex;align-items:center;justify-content:center;height:9rem;padding:1rem;background:{bk.PAPER}}}
.card .art.dk{{background:{bk.NIGHT}}}
.card .art.auto{{background:var(--paper)}}
.card img{{max-width:100%;max-height:100%}}
.card p{{margin:0;padding:.6rem .8rem;font-size:.8rem;line-height:1.5;border-top:1px solid var(--rule)}}
.card p b{{display:block;font-size:.82rem}}
.sw{{display:grid;grid-template-columns:repeat(auto-fill,minmax(10.5rem,1fr));gap:.8rem;margin:1rem 0}}
.sw div{{border:1px solid var(--rule);border-radius:10px;overflow:hidden;font-size:.76rem;line-height:1.45}}
.sw i{{display:flex;height:3.2rem}}
.sw span{{display:block;padding:.45rem .6rem}}
.scale p{{margin:.2rem 0 1rem;line-height:1.3}}
.scale .h{{font-size:2.4rem;font-weight:700;letter-spacing:-.01em}}
.scale .h small{{letter-spacing:0;font-weight:400}}
.scale .ty{{font-size:1.7rem}}
.card .art img[src^=coin]{{height:4.5rem}}
.scale small{{display:block;color:var(--muted);font-size:.72rem;margin-bottom:.15rem}}
.dd{{display:grid;grid-template-columns:repeat(auto-fit,minmax(16rem,1fr));gap:1rem}}
.dd>div{{border:1px solid var(--rule);border-radius:10px;padding:.4rem 1rem .2rem}}
.dd h3::before{{content:"+ ";color:var(--amber-ink)}}
.dd>div+div h3::before{{content:"- "}}
.big-coin{{display:flex;gap:1.5rem;align-items:center;margin:1rem 0}}
.big-coin img{{width:5rem;height:5rem}}
footer{{border-top:1px solid var(--rule);color:var(--muted);font-size:.78rem;padding:1.2rem 16px 3rem}}
footer p{{max-width:60rem;margin:0 auto .3rem}}
{ANIM_CSS}""".strip()



def csp(css):
    h = base64.b64encode(hashlib.sha256(css.encode()).digest()).decode()
    return (f"default-src 'none'; style-src 'sha256-{h}'; "
       "img-src 'self' data:; font-src data:; script-src 'none'; connect-src 'none'; media-src 'none'; "
       "object-src 'none'; frame-src 'none'; worker-src 'none'; manifest-src 'none'; "
       "base-uri 'none'; form-action 'none'")


def esc(s):
    return html.escape(s, quote=True)


def cards():
    out = []
    for name, (svg, use) in SVGS.items():
        dk = " dk" if name in DARK_BG else " auto" if name == "p00rtal-animated.svg" else ""
        kb = len(svg.encode()) / 1024
        out.append(f'<div class="card"><div class="art{dk}"><img src="{name}" alt="{esc(name)}"></div>'
                   f"<p><b>{esc(name)}</b>{esc(use)} {kb:.1f} KB</p></div>")
    return "".join(out)


def swatches():
    out = []
    for tok, light, dark, use in bk.PALETTE:
        out.append(f'<div><i></i><span><b>{tok}</b><br>{light} / {dark}<br>'
                   f'<span class="muted">{esc(use)}</span></span></div>')
    return "".join(out)


def swatch_css():
    rules = []
    for k, (_, light, dark, _) in enumerate(bk.PALETTE, 1):
        rules.append(f".sw div:nth-child({k}) i{{background:linear-gradient(90deg,{light} 50%,{dark} 50%)}}")
    return "\n".join(rules)


def page():
    css = CSS + "\n" + swatch_css()
    sw = swatches()
    mini = bk.icon("mono").replace('fill="#000"', 'fill="currentColor"').replace(
        'stroke="#000"', 'stroke="currentColor"').replace(' role="img" aria-labelledby="t"', ' aria-hidden="true"')
    mini = mini.replace('<title id="t">p00rtal</title>', "")
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{csp(css)}">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="light dark">
<meta name="description" content="p00rtal brand kit: logo, animated logo, coin mark, type, palette, motion and voice.">
<meta name="generator" content="web/brand/build.py">
<link rel="icon" href="{bk.favicon_data_uri()}">
<title>p00rtal brand kit</title>
<style>{css}</style>
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top">{mini}<b>p00rtal</b> brand kit<span>v0.2</span></header>
<main id="main">
<div class="hero"><svg viewBox="0 10 496 186" role="img" aria-label="p00rtal animated logo">{ANIM_MARKUP}</svg></div>
<h1>have f00n staying p00r</h1>
<p class="lead">Two portals where the double o should be. A coin goes in one and comes out the other.
Their edges wiggle, so you can see the portal is working. That is the whole logo.</p>
<p class="muted">The rules behind this page live in <code>an internal record</code>. Every file here is generated by
<code>web/brand/build.py</code> from <code>brandkit.py</code>; edit the code, not the SVGs.</p>

<h2>logo files</h2>
<div class="grid">{cards()}</div>
<ul>
<li>The name is <b>p00rtal</b>: lowercase, two zeros, one l. Never p00rtall, Poortal or P00RTAL.</li>
<li>Clear space: one coin width (the height of the letter x) on every side. Minimum size: 96 px wide for the wordmark, 16 px for the icon.</li>
<li>Use the animated logo once per page, at the top. Everywhere else, the static wordmark or the icon.</li>
</ul>

<h2>the coin</h2>
<div class="big-coin"><img src="coin-zec.svg" alt="ZEC coin mark"><img src="coin-zzec.svg" alt="zZEC coin mark">
<p>A double-ring coin with a struck Z. Amber face for ZEC; the same coin inverted for zZEC (ZEC seen through the portal).
It is our own drawing, <b>not the Zcash logo</b>: the Zcash Foundation's trademark policy does not let other projects use its marks in their own branding, so we never put it in ours.</p></div>

<h2>type</h2>
<div class="scale">
<p class="h"><small>JetBrains Mono 700 · 2.4rem · headlines</small>the portal is open</p>
<p><small>JetBrains Mono 400 · 1rem · anything exact: addresses, amounts, code, labels</small>1 ZEC in, 1 zZEC out. No oracle, no custodian, no presale.</p>
<p><small>JetBrains Mono 400 · .8rem · labels and fine print</small>local testing · nothing here holds real value</p>
<p class="ty"><small>Courier Prime 400 · the reading voice: body text, taglines and lore</small>have f00n staying p00r</p>
</div>
<p>Both fonts are SIL Open Font License 1.1 and are served from this site, never from a CDN: see
<a href="fonts/MANIFEST.txt">fonts/MANIFEST.txt</a> (sources and SHA-256), <a href="fonts/OFL-jetbrains-mono.txt">OFL (JetBrains Mono)</a>, <a href="fonts/OFL-courier-prime.txt">OFL (Courier Prime)</a>.</p>

<h2>palette</h2>
<p>Paper, ink and one accent. Each swatch shows light | dark; the night is warm ink on dark paper.</p>
<div class="sw">{sw}</div>

<h2>motion</h2>
<ul>
<li><b>Slow and smooth.</b> Loops of 3 to 8 s, ease-in-out, nothing faster than 0.3 s. Magic, not a slot machine.</li>
<li><b>Only three things move:</b> the portal edges wiggle, coins travel, sparkles twinkle. Text never bounces.</li>
<li><b>Pure CSS and SVG.</b> No JavaScript for any loop. Portal edges morph with the CSS <code>d</code> property; browsers without it show a still edge.</li>
<li><b>Reduced motion means still.</b> With <code>prefers-reduced-motion</code>, every loop stops on a frame that still tells the story: the coin mid-flight between the portals.</li>
</ul>

<h2>do and don't</h2>
<div class="dd"><div><h3>do</h3><ul>
<li>keep it lowercase and relaxed</li>
<li>use 00 wordplay now and then (p00r, p00rtal, f00n)</li>
<li>say the stage by name: "local testing", "public testnet"</li>
<li>joke about being p00r, never about getting rich</li>
<li>let amber mean "coin" or "glow" and nothing else</li>
</ul></div><div><h3>don't</h3><ul>
<li>stretch, rotate, outline or recolour the logo</li>
<li>put the Zcash logo (or any other project's) inside ours</li>
<li>promise prices, yields, APR, "gains" or "moon"</li>
<li>use countdowns, "last chance", fake scarcity</li>
<li>00 every word until nobody can read it</li>
</ul></div></div>
</main>
<footer><p>p00rtal brand kit v0.2 · MIT OR Apache-2.0 (code) · fonts OFL-1.1 · generated by <code>web/brand/build.py</code>, do not edit by hand.</p></footer>
</body>
</html>
"""


def outputs():
    files = {name: svg for name, (svg, _) in SVGS.items()}
    files["brand.html"] = page()
    for name, text in files.items():
        if bk.WITHHELD in bk.visible_text(text).lower():
            raise SystemExit(f"withheld term in {name}")
    return files


def main():
    files = outputs()
    errs = bk.font_manifest_errors()
    for e in errs:
        print("font:", e)
    if "--check" in sys.argv[1:]:
        stale = [n for n, t in files.items()
                 if not (HERE / n).exists() or (HERE / n).read_text(encoding="utf-8") != t]
        for n in stale:
            print("stale:", n)
        if stale or errs:
            print("run: python3 -I web/brand/build.py")
            return 1
        print(f"{len(files)} files up to date")
        return 0
    for name, text in files.items():
        p = HERE / name
        if not p.exists() or p.read_text(encoding="utf-8") != text:
            p.write_text(text, encoding="utf-8")
    for name, text in files.items():
        print(f"{len(text.encode()):>8,}  {name}")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
