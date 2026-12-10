#!/usr/bin/env python3
"""Build the public paper pages from docs/public/ (stdlib only).

    python3 -I web/blackpaper/build.py           # write both pages
    python3 -I web/blackpaper/build.py --check   # exit 1 if either page is stale

Three pages, one converter (PAGES below), and the public docs index that lists only them:
    docs/public/BLACKPAPER-public-v0.1.md -> web/blackpaper/index.html
    docs/public/ABSTRACT-public-v0.1.md   -> web/abstract/index.html
    docs/public/TUTORIAL-v0.1.md          -> web/tutorial/index.html
    (PAGES, all three)                    -> web/papers/index.html
The full internal paper, an internal record, stays the technical reference and is not built
into a public page; neither is the internal docs site (web/docs/), which no public page links.

The paper's visible name is brandkit.PAPER_NAME ("black paper"), one constant for every public
page. A Markdown line `<!-- figure: ID -->` (alone, between blank lines) places figure ID from
tools/figures/build.py: an inline SVG drawn from docs/public/figures-data.json, numbered after the
paper's own figures.

The Markdown is the canonical source; the HTML is generated and committed so the two never
drift. The converter handles exactly the subset the blackpaper uses: ATX headings, paragraphs,
block quotes, flat or nested lists, pipe tables, fenced code, horizontal rules, and inline
code, bold, italic, links (http(s), #fragment, or a sibling page such as ../app/index.html),
autolinks and status tags ([built], [partial], [designed], [open]).

The output is deterministic (no timestamps) and self-contained: inline CSS, a few lines of
inline JS for the print button, the brand fonts (Courier Prime for the body text, JetBrains Mono
for headings, labels and code; OFL) inlined as data: URIs from web/brand/fonts/, no external
fonts, scripts or images. The type follows an internal record §1 (accepted 2026-11-30). A
Content-Security-Policy pins the inline style and script by hash. The only PDF path is the
browser's own "Print -> Save as PDF"; no PDF file is ever produced or served.
"""

import base64
import hashlib
import html
import importlib.util
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
# name: (source Markdown, output page, the other page's name, meta description). The names are
# keys; what a page shows is NAMES[name].
PAGES = {
    "blackpaper": (ROOT / "docs" / "public" / "BLACKPAPER-public-v0.1.md", HERE / "index.html", "abstract",
                   "p00rtal blackpaper: a peer-to-peer bridge to shielded ZEC from Ethereum, Base and "
                   "Arbitrum, with hash-based (post-quantum) proofs in its p00ls. Research software, unaudited."),
    "abstract": (ROOT / "docs" / "public" / "ABSTRACT-public-v0.1.md", HERE.parent / "abstract" / "index.html",
                 "blackpaper",
                 "p00rtal in one page: a peer-to-peer bridge to shielded ZEC, with hash-based (post-quantum) "
                 "proofs in its p00ls. Research software, unaudited."),
    "tutorial": (ROOT / "docs" / "public" / "TUTORIAL-v0.1.md", HERE.parent / "tutorial" / "index.html",
                 "abstract",
                 "p00rtal step by step, in Tor Browser on a PC or a phone or from the p00r command line: keys, "
                 "test coins, bridge out and back, the p00ls, the swap and the explorer. Test coins only; "
                 "research software, unaudited."),
}
# The stage today, named in every page's footer and in the index (BRAND §8).
STAGE = "private testnet"

# Brand font and icon from web/brand (loaded by path, so `python3 -I` works). The fonts are
# inlined as data: URIs, so the page stays one self-contained, hashable file.
sys.dont_write_bytecode = True
_bspec = importlib.util.spec_from_file_location("p00rtal_brandkit", HERE.parent / "brand" / "brandkit.py")
brandkit = importlib.util.module_from_spec(_bspec)
_bspec.loader.exec_module(brandkit)
_fspec = importlib.util.spec_from_file_location("p00rtal_figures", ROOT / "tools" / "figures" / "build.py")
figures = importlib.util.module_from_spec(_fspec)
_fspec.loader.exec_module(figures)
NAMES = {"blackpaper": brandkit.PAPER_NAME, "abstract": "abstract", "tutorial": "tutorial"}
INDEX = HERE.parent / "papers" / "index.html"
LOGO = (brandkit.icon("mono").replace("#000", "currentColor").strip()
        .replace(' role="img" aria-labelledby="t"', ' aria-hidden="true"')
        .replace('<title id="t">p00rtal</title>', ""))
MONO = '"JetBrains Mono",ui-monospace,"SF Mono",Menlo,Consolas,"Liberation Mono",monospace'

TAGS = ("built", "partial", "designed", "open")

# ---------------------------------------------------------------------------------------------
# Inline formatting

INLINE = re.compile(
    r"`([^`]+)`"                                  # 1 code
    r"|<(https?://[^>\s]+)>"                      # 2 autolink
    r"|\[([^\]]+)\]\(([^)\s]+)\)"                 # 3, 4 link
    r"|\*\*(.+?)\*\*"                             # 5 bold
    r"|\*(?=\S)(.+?)(?<=\S)\*"                    # 6 italic
)
TAG_RE = re.compile(r"\[(" + "|".join(TAGS) + r")\]")


def plain(text):
    out = html.escape(text, quote=False)
    return TAG_RE.sub(lambda m: f'<span class="tag tag-{m.group(1)}">{m.group(1)}</span>', out)


def safe_href(url):
    if not re.match(r"^(https?://|#|\.\./[a-z]+/index\.html(#[a-z-]+)?$)", url):
        raise SystemExit(f"refusing a link that is not http(s), a fragment or a sibling page: {url!r}")
    return html.escape(url, quote=True)


def inline(text):
    out, pos = [], 0
    for m in INLINE.finditer(text):
        out.append(plain(text[pos:m.start()]))
        code, auto, ltext, lurl, bold, ital = m.groups()
        if code is not None:
            out.append(f"<code>{html.escape(code, quote=False)}</code>")
        elif auto is not None:
            out.append(f'<a class="bare" href="{safe_href(auto)}">{html.escape(auto, quote=False)}</a>')
        elif ltext is not None:
            out.append(f'<a href="{safe_href(lurl)}">{inline(ltext)}</a>')
        elif bold is not None:
            out.append(f"<strong>{inline(bold)}</strong>")
        else:
            out.append(f"<em>{inline(ital)}</em>")
        pos = m.end()
    out.append(plain(text[pos:]))
    return "".join(out)


def strip_tags(s):
    return html.unescape(re.sub(r"<[^>]+>", "", s))


# ---------------------------------------------------------------------------------------------
# Blocks

HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
HR = re.compile(r"^-{3,}\s*$")
FIGURE = re.compile(r"^<!-- figure: ([a-z0-9]+) -->\s*$")
ITEM = re.compile(r"^(\s*)([-*]|\d+\.)\s+(.*)$")
TSEP = re.compile(r"^\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)*\|?\s*$")


class Doc:
    def __init__(self, first_figure=1):
        self.ids = {}
        self.headings = []  # (level, id, html)
        self.figure = first_figure  # the next figure's number

    def slug(self, text):
        base = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "section"
        n = self.ids.get(base, 0)
        self.ids[base] = n + 1
        return base if n == 0 else f"{base}-{n + 1}"


def is_block_start(line):
    return bool(HEADING.match(line) or HR.match(line) or line.startswith("```") or FIGURE.match(line)
                or line.startswith(">") or line.startswith("|") or ITEM.match(line))


def split_cells(row):
    row = row.strip()
    if row.startswith("|"):
        row = row[1:]
    if row.endswith("|") and not row.endswith("\\|"):
        row = row[:-1]
    return [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", row)]


def render_table(rows):
    head, body = split_cells(rows[0]), [split_cells(r) for r in rows[2:]]
    out = ['<div class="table-wrap"><table>', "<thead><tr>"]
    out += [f"<th>{inline(c)}</th>" for c in head]
    out.append("</tr></thead><tbody>")
    for r in body:
        r = r + [""] * (len(head) - len(r))
        out.append("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in r[:len(head)]) + "</tr>")
    out.append("</tbody></table></div>")
    return "".join(out)


def render_list(lines):
    """lines: the raw lines of one list block (items and indented continuations)."""
    items = []  # (indent, ordered, number, text)
    for ln in lines:
        m = ITEM.match(ln)
        if m:
            ordered = m.group(2)[0].isdigit()
            num = int(m.group(2)[:-1]) if ordered else None
            items.append([len(m.group(1).expandtabs(4)), ordered, num, m.group(3).strip()])
        elif items:
            items[-1][3] += " " + ln.strip()

    def build(i, indent):
        ordered, start = items[i][1], items[i][2]
        attr = f' start="{start}"' if ordered and start not in (None, 1) else ""
        out = [f"<ol{attr}>" if ordered else "<ul>"]
        while i < len(items) and items[i][0] >= indent:
            if items[i][0] > indent:
                sub, i = build(i, items[i][0])
                out[-1] = out[-1][: -len("</li>")] + sub + "</li>"
                continue
            out.append(f"<li>{inline(items[i][3])}</li>")
            i += 1
        out.append("</ol>" if ordered else "</ul>")
        return "".join(out), i

    html_out, _ = build(0, items[0][0])
    return html_out


def render_blocks(lines, doc):
    out, i, n = [], 0, len(lines)
    while i < n:
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        if line.startswith("```"):
            j = i + 1
            while j < n and not lines[j].startswith("```"):
                j += 1
            code = "\n".join(lines[i + 1:j])
            out.append(f"<pre><code>{html.escape(code, quote=False)}</code></pre>")
            i = j + 1
            continue
        m = HEADING.match(line)
        if m:
            level, text = len(m.group(1)), m.group(2)
            body = inline(text)
            hid = doc.slug(strip_tags(body))
            doc.headings.append((level, hid, body))
            out.append(f'<h{level} id="{hid}">{body}</h{level}>')
            i += 1
            continue
        m = FIGURE.match(line)
        if m:
            out.append(figures.figure(m.group(1), doc.figure))
            doc.figure += 1
            i += 1
            continue
        if HR.match(line):
            out.append("<hr>")
            i += 1
            continue
        if line.startswith(">"):
            j = i
            inner = []
            while j < n and lines[j].startswith(">"):
                inner.append(lines[j][1:].lstrip(" ") if lines[j].strip() != ">" else "")
                j += 1
            out.append(f"<blockquote>{render_blocks(inner, doc)}</blockquote>")
            i = j
            continue
        if line.startswith("|") and i + 1 < n and TSEP.match(lines[i + 1]):
            j = i
            while j < n and lines[j].startswith("|"):
                j += 1
            out.append(render_table(lines[i:j]))
            i = j
            continue
        if ITEM.match(line):
            j = i + 1
            while j < n and lines[j].strip() and (ITEM.match(lines[j]) or lines[j].startswith(" ")):
                j += 1
            out.append(render_list(lines[i:j]))
            i = j
            continue
        j = i + 1
        while j < n and lines[j].strip() and not is_block_start(lines[j]):
            j += 1
        out.append(f"<p>{inline(' '.join(l.strip() for l in lines[i:j]))}</p>")
        i = j
    return "".join(out)


# ---------------------------------------------------------------------------------------------
# Page

# BRAND v0.2: Courier Prime reads (18 px, 16 px on phones, about 66 characters a line); a bold run
# is JetBrains Mono 700 at 0.9 em, since no Courier Prime bold is shipped (font-synthesis: none).
# Colours from the brand kit, mapped as the docs site maps them (BRAND v0.2, founder 2026-11-30).
B = brandkit
CSS = brandkit.font_face(("JetBrains Mono 400", "JetBrains Mono 700", "Courier Prime 400")) + (
    ":root{color-scheme:light dark;--bg:" + B.PAPER + ";--fg:" + B.INK + ";--muted:" + B.MUTED
    + ";--rule:" + B.RULE + ";\n--panel:#eee7d9;--link:#2a54a0;--code-bg:#e9e1d0;--quote:#8d8576;\n"
    "--built:#1f6b3a;--built-bg:#e2f2e7;--partial:#7a4f00;--partial-bg:#fbefd5;\n"
    "--designed:#25508f;--designed-bg:#e3ecf9;--open:#9b1c1c;--open-bg:#f9e1e1}\n"
    "@media (prefers-color-scheme:dark){:root{--bg:" + B.NIGHT + ";--fg:" + B.CHALK + ";--muted:" + B.NIGHT_MUTED
    + ";\n--rule:" + B.NIGHT_RULE + ";--panel:#221e1a;--link:#9dbcf0;--code-bg:#292520;--quote:#7d7567;\n"
    "--built:#8fdca8;--built-bg:#173322;--partial:#f3c77a;--partial-bg:#3a2c10;\n"
    "--designed:#a8c4ff;--designed-bg:#1a2944;--open:#ff9f9f;--open-bg:#421a1a}}\n") + """*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;text-size-adjust:100%;font-synthesis:none}
body{margin:0;background:var(--bg);color:var(--fg);
font:1.125rem/1.6 "Courier Prime","Courier New",Courier,ui-monospace,monospace;
font-variant-ligatures:none;overflow-wrap:break-word}
.bar{position:sticky;top:0;z-index:2;background:var(--bg);border-bottom:1px solid var(--rule)}
.bar-in{max-width:calc(44.55rem + 32px);margin:0 auto;padding:.55rem 16px;display:flex;gap:1rem;
align-items:center;justify-content:space-between;
font:600 .9rem/1.3 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
.bar-in a{color:var(--fg);text-decoration:none;display:inline-flex;align-items:center;gap:.45rem}
.bar-in a svg{height:1.15rem;width:auto}
.bar-in a.home{margin-right:auto}
.bar-in a.other{font-weight:400;text-decoration:underline}
.bar-in a.other[aria-current]{text-decoration:none}
button.pdf{font:600 .85rem/1 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
color:var(--bg);background:var(--fg);border:0;border-radius:6px;padding:.55rem .8rem;cursor:pointer}
button.pdf:focus-visible{outline:2px solid var(--link);outline-offset:2px}
main{max-width:calc(44.55rem + 32px);margin:0 auto;padding:1.5rem 16px 4rem}
.hint{font:.82rem/1.4 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:var(--muted);margin:.25rem 0 1.5rem}
h1,h2,h3,h4{font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;line-height:1.25;
letter-spacing:-.01em;scroll-margin-top:3.5rem}
h1{font-size:2.1rem;margin:.5rem 0 .75rem}
h2{font-size:1.5rem;margin:2.75rem 0 .75rem;padding-top:.5rem}
h3{font-size:1.15rem;margin:2rem 0 .5rem}
p,ul,ol{margin:0 0 1rem}
ul,ol{padding-left:1.4rem}
li{margin:.2rem 0}
a{color:var(--link)}
hr{border:0;border-top:1px solid var(--rule);margin:2.5rem 0}
code{font:.85em/1.4 ui-monospace,"SF Mono",Menlo,Consolas,"Liberation Mono",monospace;
background:var(--code-bg);padding:.08em .3em;border-radius:4px}
pre{background:var(--panel);border:1px solid var(--rule);border-radius:6px;padding:.8rem;
overflow-x:auto;margin:0 0 1.25rem}
pre code{background:none;padding:0;font-size:.74rem;line-height:1.35;white-space:pre}
blockquote{margin:0 0 1.25rem;padding:.75rem 1rem;background:var(--panel);
border-left:3px solid var(--quote);border-radius:0 6px 6px 0}
blockquote p:last-child{margin-bottom:0}
.table-wrap{overflow-x:auto;margin:0 0 1.25rem;border:1px solid var(--rule);border-radius:6px}
table{border-collapse:collapse;width:100%;font-size:.86rem;line-height:1.45}
th,td{text-align:left;vertical-align:top;padding:.45rem .6rem;border-bottom:1px solid var(--rule)}
th{background:var(--panel);font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;font-weight:600}
tbody tr:last-child td{border-bottom:0}
td code,th code{font-size:.8em}
.tag{display:inline-block;font:700 .68rem/1.2 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
text-transform:uppercase;letter-spacing:.04em;padding:.12rem .38rem;border-radius:4px;vertical-align:.08em}
.tag-built{color:var(--built);background:var(--built-bg)}
.tag-partial{color:var(--partial);background:var(--partial-bg)}
.tag-designed{color:var(--designed);background:var(--designed-bg)}
.tag-open{color:var(--open);background:var(--open-bg)}
nav.toc{border:1px solid var(--rule);border-radius:6px;padding:.75rem 1rem;margin:1.5rem 0 0;
font:.92rem/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
nav.toc h2{font-size:1rem;margin:0 0 .4rem;padding:0}
nav.toc ul{margin:0;padding:0;list-style:none}
nav.toc a{text-decoration:none}
footer{max-width:calc(44.55rem + 32px);margin:0 auto;padding:1.5rem 16px 3rem;border-top:1px solid var(--rule);
color:var(--muted);font:.8rem/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
@media (max-width:40rem){body{font-size:1rem;line-height:1.55}}
@media (max-width:520px){h1{font-size:1.7rem}h2{font-size:1.3rem}
pre code{font-size:.66rem}table{font-size:.82rem}}
@page{size:portrait;margin:18mm 16mm 20mm}
@media print{
:root{--bg:#fff;--fg:#000;--muted:#444;--rule:#bbb;--panel:#f4f4f4;--link:#000;--code-bg:#f1f1f1;
--quote:#666;--built:#000;--partial:#000;--designed:#000;--open:#000;
--built-bg:#fff;--partial-bg:#fff;--designed-bg:#fff;--open-bg:#fff}
body{font-size:10.5pt;line-height:1.45;background:#fff;color:#000}
.bar,.hint,button.pdf{display:none!important}
main{max-width:none;padding:0}
footer{max-width:none;padding:6mm 0 0}
h1{font-size:22pt;margin-top:0}
h2{font-size:15pt;margin-top:1.4em;padding-top:0}
h3{font-size:12pt}
h2,h3,h4{break-after:avoid;page-break-after:avoid}
p,li{orphans:3;widows:3}
hr{display:none}
a{color:#000;text-decoration:underline}
a[href^="http"]:not(.bare)::after{content:" <" attr(href) ">";font-size:.85em;word-break:break-all}
nav.toc{break-inside:avoid}
nav.toc h2{break-before:auto;page-break-before:auto}
pre,blockquote,tr,.tag{break-inside:avoid;page-break-inside:avoid}
pre{overflow:visible;border-color:#999}
pre code{font-size:7.2pt}
.table-wrap{overflow:visible;border-color:#999}
table{font-size:8.5pt}
thead{display:table-header-group}
.tag{border:1px solid #000;padding:0 .25rem}
}
""".strip() + """
h1,h2,h3,h4,.bar-in,button.pdf,nav.toc,footer{font-family:""" + MONO + """;letter-spacing:0}
code,pre code{font-family:""" + MONO + """}
strong{font-family:""" + MONO + """;font-weight:700;font-size:.9em}
:is(h1,h2,h3,h4,th) strong{font-size:inherit}
button.pdf{white-space:nowrap}
@media (max-width:520px){.bar-in{font-size:.8rem}button.pdf{font-size:.78rem;padding:.5rem .65rem}}
.bar-in{flex-wrap:wrap}
ul.papers{list-style:none;padding:0;margin:1.5rem 0}
ul.papers li{padding:.9rem 0;border-bottom:1px dotted var(--rule)}
ul.papers li:first-child{border-top:1px dotted var(--rule)}
ul.papers a{font:700 1rem/1.4 """ + MONO + """}
ul.papers p{margin:.25rem 0 0}
""" + figures.CSS

JS = """
(function(){var b=document.getElementById("pdf");if(!b||!window.print)return;
b.hidden=false;b.addEventListener("click",function(){window.print();});})();
""".strip()


def csp_hash(s):
    return "'sha256-" + base64.b64encode(hashlib.sha256(s.encode("utf-8")).digest()).decode() + "'"


def bar(here):
    """The top bar: home, then the public docs (the paper and the abstract), never web/docs."""
    cur = ' aria-current="page"'
    links = "".join(f'<a class="other" href="../{k}/index.html"{cur if k == here else ""}>{NAMES[k]}</a>'
                    for k in PAGES)
    return (f'<div class="bar"><div class="bar-in"><a class="home" href="../site/index.html">{LOGO}p00rtal</a>\n{links}\n'
            '<button class="pdf" id="pdf" type="button" hidden>Download PDF</button></div></div>')


def build(md, name, src, other, desc):
    lines = md.replace("\r\n", "\n").split("\n")
    first_h2 = next(i for i, l in enumerate(lines) if l.startswith("## "))
    title_line = next(l for l in lines[:first_h2] if l.startswith("# "))
    title = strip_tags(inline(title_line[2:].strip()))

    own = [int(x) for x in re.findall(r"^\*Figure (\d+)\.", md, re.M)]
    doc = Doc(max(own, default=0) + 1)
    front = render_blocks(lines[:first_h2], doc)
    body = render_blocks(lines[first_h2:], doc)

    toc = ['<nav class="toc" aria-label="Contents"><h2 id="contents">Contents</h2><ul>']
    toc += [f'<li><a href="#{hid}">{h}</a></li>' for lvl, hid, h in doc.headings if lvl == 2]
    toc.append("</ul></nav>")
    if sum(1 for lvl, _, _ in doc.headings if lvl == 2) < 3:
        toc = []
    srcrel = src.relative_to(ROOT).as_posix()

    m = re.search(r"Version\s+([0-9.]+)\s+·\s+(\d{4}-\d{2}-\d{2})", md)
    version, date = (m.group(1), m.group(2)) if m else ("", "")
    src_hash = hashlib.sha256(md.encode("utf-8")).hexdigest()
    csp = (f"default-src 'none'; style-src {csp_hash(CSS)}; script-src {csp_hash(JS)}; "
           "img-src 'none'; font-src data:; connect-src 'none'; base-uri 'none'; form-action 'none'")

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="light dark">
<meta name="description" content="{html.escape(desc)}">
<meta name="generator" content="web/blackpaper/build.py from {srcrel}">
<meta name="source-sha256" content="{src_hash}">
<title>{html.escape(title)} v{version}</title>
<style>{CSS}</style>
</head>
<body>
{bar(name)}
<main id="top">
{front}
<p class="hint">No PDF file is stored or served. To get one, use your browser's Print &rarr; Save as PDF. With JavaScript on, the Download PDF button opens the same dialog.</p>
{"".join(toc)}
{body}
</main>
<footer>
<p>p00rtal {NAMES[name]} v{version}, {date}. MIT OR Apache-2.0. Research software, unaudited. Stage: {STAGE}; nothing here holds real value.</p>
<p>Generated by <code>web/blackpaper/build.py</code> from <code>{srcrel}</code> (SHA-256 <code>{src_hash}</code>). Do not edit this file by hand.</p>
</footer>
<script>{JS}</script>
</body>
</html>
"""


def index_page():
    """The public docs index: the paper, the abstract and the tutorial, and nothing else."""
    items = []
    for name, (src, out, _, desc) in PAGES.items():
        md = src.read_text(encoding="utf-8")
        title = strip_tags(inline(next(l for l in md.split("\n") if l.startswith("# "))[2:].strip()))
        m = re.search(r"Version\s+([0-9.]+)\s+·\s+(\d{4}-\d{2}-\d{2})", md)
        items.append(f'<li><a href="../{name}/index.html">the {NAMES[name]}</a>'
                     f'<p>{html.escape(title)}. Version {m.group(1)}, {m.group(2)}.</p></li>')
    csp = (f"default-src 'none'; style-src {csp_hash(CSS)}; script-src 'none'; "
           "img-src 'none'; font-src data:; connect-src 'none'; base-uri 'none'; form-action 'none'")
    bar_html = bar(None).replace('\n<button class="pdf" id="pdf" type="button" hidden>Download PDF</button>', "")
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="light dark">
<meta name="description" content="p00rtal's public docs: the {NAMES['blackpaper']}, its one-page abstract and a step-by-step tutorial.">
<meta name="generator" content="web/blackpaper/build.py">
<title>p00rtal docs</title>
<style>{CSS}</style>
</head>
<body>
{bar_html}
<main id="top">
<h1>docs</h1>
<p>The paper and the abstract make the same claims at two lengths; the tutorial walks a round trip in the app. Research software at the {STAGE} stage: nothing here holds real value, and nothing is audited by professionals.</p>
<ul class="papers">
{"".join(items)}
</ul>
</main>
<footer>
<p>MIT OR Apache-2.0. Research software, unaudited.</p>
</footer>
</body>
</html>
"""


def main():
    check, stale = "--check" in sys.argv[1:], 0
    outputs = [(build(src.read_text(encoding="utf-8"), name, src, other, desc), out)
               for name, (src, out, other, desc) in PAGES.items()] + [(index_page(), INDEX)]
    for page, out in outputs:
        rel = out.relative_to(ROOT)
        if check:
            current = out.read_text(encoding="utf-8") if out.exists() else ""
            if current != page:
                print(f"{rel} is stale: run python3 -I {Path(__file__).relative_to(ROOT)}")
                stale = 1
            else:
                print(f"{rel} is up to date")
            continue
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(page, encoding="utf-8")
        print(f"wrote {rel} ({len(page.encode('utf-8')):,} bytes)")
    return stale


if __name__ == "__main__":
    sys.exit(main())
