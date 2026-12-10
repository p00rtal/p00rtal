# F-FRONT-03: the tab and the CLI take quotes without checking a signature; the served form cannot be checked

- **Severity:** Low (a malicious or compromised executor, or whoever answers for it, steers the offer and sets
  the visitor's discount anywhere up to Cap A, 500 bps: no worse than the offer without quotes, which pays 500).
- **Breaks:** Q1 ("a quote is only its fronter's word … parsed differently by worker, CLI and web").
- **Stage:** private testnet.
- **Confidence:** confirmed by a run (tab: node; worker: private copy). The CLI part is read from the code, not run.

## Affected

- `web/app/transport.js:99-111` `pickQuote`; `:75` `quotes()` ("already checked by the executor").
- `crates/p00r-cli/src/escrow.rs:404` `pick_quote` (same comment), `:565` `quotes`.
- `crates/p00r-worker/src/fronters.rs:193` `served`: cuts the early tiers of a quote and keeps the signature
  made over all tiers.

## What happens

1. **No client verifies `sig`.** Both tests of the pick use `sig: "0x"`. The visitor's `minOut` and the offer's
   `fronter` come from whatever JSON the executor's URL returns. The signature protects the executor from forged
   POSTs; it protects the visitor from nothing. An executor (or a proxy in front of it) can invent a quote at
   500 bps for its own address when an honest fronter quotes 39: the visitor signs `minOut` = 95 % and the
   address named buys at 95 %. Bounded by Cap A, and equal to what the visitor pays with no quote at all, so this
   is not a new loss; it is the invariant "only the fronter's word" not holding at the place where the word is used.
2. **A client could not verify if it wanted to.** For a fronter without early consent the endpoint serves the
   quote with tiers `"0"`, `"1"`, `"3"` removed; the digest covers `keccak256(tiers)`, so the served quote no longer
   matches its signature (run: `verify` → "the signature is not the fronter's").
3. **The tab parses more loosely than the worker** (which refuses each of these in `from_json`/`verify`); only a
   non-worker answer can carry them:
   - `tiers[tier]` of `null`, `""`, `[]` → 0 bps; `true` → 1; `"0x10"` → 16; `"1e2"` → 100; `tiers` as an array
     indexed by `"0"`; `chain` `" 84532.0 "` equal to 84532.
   - `maxZat` of `"1.5"`, `"abc"` or an object makes `BigInt()` throw inside `pickQuote`: one bad entry loses the
     whole list and throws out of `pickQuote`, which `entryAfterPay` calls without a `try` after the visitor has
     paid (what the page does next was not run in a browser), instead of skipping the entry.
   - The CLI (`pick_quote`) skips all of those, but does not check that `fronter` is an address: a quote with
     `"fronter": "0xnothex"` and the lowest bps is picked and passed to `front_auth`/`sign_typed` (read, not run;
     what `sign_typed` does with it was not traced).

## Reproducer (run)

`node web/app/audit_fable_front_pick.mjs` (new file), lines `[F-FRONT-03]`:

```
a quote with an empty signature, at Cap A, as the only one served
      observed: {"fronter":"0x…b2","bps":500,"minOut":"950000n"}
tier value null: the worker refuses it, the tab        observed: {"fronter":"0x…b2","bps":0,"minOut":"1000000n"}
tier value "": …                                       observed: {…"bps":0…}
tier value []: …                                       observed: {…"bps":0…}
tier value true: …                                     observed: {…"bps":1…}
tier value "0x10": …                                   observed: {…"bps":16…}
tier value "1e2": …                                    observed: {…"bps":100…}
tiers is an array, tier "0": …                         observed: {…"bps":7…}
chain " 84532.0 ": …                                   observed: {…"bps":5…}
maxZat "1.5" in one quote of the list (the good one is lost with it)
      observed: throws SyntaxError: Cannot convert 1.5 to a BigInt
```

Worker side, private copy: test `finding_03_a_served_quote_cannot_be_verified_by_its_reader`:

```
F-FRONT-03 served tiers {"final": 20}; verify: Err("the signature is not the fronter's")
```

## Proposed fix (not applied)

- Serve each quote whole and signed, with the executor's own statement beside it (`"early": false` when it does
  not consent), so a reader can check the fronter's signature; verify it in the CLI (k256 is already there) and
  in the tab (the SDK-WASM recovers addresses).
- In `pickQuote`: take `bps` only when `typeof === 'number'`, parse `maxZat` and `expires` inside a `try` per
  entry and skip the entry on failure; require `m.tiers` to be a plain object.
- In `pick_quote`: require `fronter` to be `0x` + 40 hex digits.
