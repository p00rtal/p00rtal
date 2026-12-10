# web/blackpaper

The online, static edition of the public p00rtal black paper (our whitepaper) and its one-page abstract. The full internal paper, `an internal record`, is the technical reference and is not built into a public page.

| File | What it is |
|---|---|
| `../../docs/public/BLACKPAPER-public-v0.1.md` | The canonical source of the black paper. Edit this, never the HTML. |
| `../../docs/public/ABSTRACT-public-v0.1.md` | The canonical source of the abstract, built into `../abstract/index.html`. |
| `../../docs/public/TUTORIAL-v0.1.md` | The canonical source of the visitors' tutorial, built into `../tutorial/index.html`. |
| `build.py` | Stdlib-only Python converter, Markdown to HTML. No third-party packages. |
| `index.html`, `../abstract/index.html` | The generated pages. Committed so the published copy is reviewable in diffs. |

## Rebuild

```
python3 -I web/blackpaper/build.py           # regenerate both pages
python3 -I web/blackpaper/build.py --check   # exit 1 if either page is stale (for CI or a hook)
```

The output is deterministic: no timestamps. The page carries the SHA-256 of the Markdown it was built from (`<meta name="source-sha256">` and the footer), so anyone can check that a published page matches a given source.

The converter supports only what the blackpaper uses: headings, paragraphs, block quotes, lists, pipe tables, fenced code, rules, and inline code, bold, italic, http(s) links and the status tags `[built]`, `[partial]`, `[designed]` and `[open]`. It refuses any link that isn't `http(s)://` or `#fragment`. If you add new Markdown syntax to the paper, check the rendered page.

## Why there is no PDF file

We don't store or serve a PDF. The only way to get one is the browser's own **Print → Save as PDF**; the "Download PDF" button just calls `window.print()`.

- **No binary to swap.** A PDF hosted next to the page is a separate artifact. It can be replaced, weaponized (PDF readers have a long history of exploitable bugs) or drift out of date, and readers have no easy way to tell it from the original. A PDF made locally from the page someone is reading has none of those problems: it is exactly what they see.
- **One verifiable object.** The page is self-contained (inline CSS, a few lines of inline JS, and the brand font JetBrains Mono inlined as data: URIs from `web/brand/fonts/`; no CDNs, images, analytics or other requests), so it will be content-addressed as a single file: an IPFS CID plus an onion mirror. Verifying the page verifies everything.
- **Works without JavaScript.** With JS off, the button stays hidden and the page tells the reader to use Print → Save as PDF.

The page sets a Content-Security-Policy that allows only its own inline style and script, pinned by SHA-256 (`build.py` computes the hashes), plus `data:` fonts, and blocks every network fetch. The top bar carries the p00rtal icon as inline SVG (see `web/brand/`).

## Print stylesheet

`@media print` hides the top bar and the button, prints black on white (sections run on, as the paper is short), keeps tables, code and quotes from splitting where possible, repeats table headers, and prints each external link's URL after its text. `@page` sets 18/16/20 mm margins and leaves the paper size to the print dialog, so A4 and US Letter both work. Pick the paper size there.

Light and dark themes follow `prefers-color-scheme`; the layout is readable down to phone width, with wide tables and the diagram scrolling inside their own boxes.
