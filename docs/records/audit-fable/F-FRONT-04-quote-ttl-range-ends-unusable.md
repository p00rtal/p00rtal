# F-FRONT-04: the ends of the `FRONT_QUOTE_TTL` range (60 and 900 s) are refused, and below 90 s the quote has gaps

- **Severity:** Low (configuration: a fronter set to an allowed value publishes quotes nobody can use; its
  visitors silently fall back to the offer at 90 %, which pays the Cap A floor, 500 bps, instead of the quoted
  discount).
- **Breaks:** Q5 ("time window 60–900 s versus chain clock"), Q2 (the discount the visitor pays).
- **Stage:** private testnet. The value the model recommends (300 s) is not affected.
- **Confidence:** confirmed by a run (endpoint window on a private copy; the tab's pick in node).

## Affected

- `crates/p00r-worker/src/fronter.rs:743-744`: accepts `FRONT_QUOTE_TTL` 60..=900 ("at least 60 s (the visitor
  needs a minute to use it)").
- `crates/p00r-worker/src/intentapi.rs:1716`: `if q.expires <= now + 60 || q.expires > now + QUOTE_MAX_TTL` → `outside_window`.
- `web/app/transport.js:107`, `crates/p00r-cli/src/escrow.rs` `QUOTE_LEAD_S` = 60, `fronters.rs:255`: a quote is
  picked only while `expires ≥ now + 60`.
- `crates/p00r-worker/src/fronter.rs:192`: `self.quoted_at = now` is set before the POST's answer is read, and
  line 204 logs "quote published" after a refusal too.

## What happens

The fronter signs `expires = now + TTL` on its own chain time and publishes every `TTL / 3`.

- **TTL = 60:** the endpoint refuses `expires <= now + 60`. The POST arrives after the signing, so the endpoint's
  `now` is normally at or past the fronter's and the POST is refused (`outside_window`); it passes only when the
  endpoint's chain view is behind the fronter's. Written to the folder instead (the house's box), the quote is
  served but a visitor can pick it only in the very second it was signed.
- **TTL 61–89:** stored, but usable only `TTL − 60` seconds of every `TTL / 3`: at 75 s, 16 s of every 25.
  Continuous cover needs `TTL − 60 ≥ TTL / 3`, that is TTL ≥ 90 (plus the fronter's round time).
- **TTL = 900:** the endpoint refuses `expires > now + 900`, so the POST passes only if the endpoint's chain
  view is not behind the fronter's. One block behind (2 s on Base; two RPC providers) → `outside_window`.
- **After a refusal** the fronter does not try again for `TTL / 3` (`quoted_at` already moved), and its log says
  "quote published" beside "the executor refused our quote (400)" (each printed once: `note_once`).

In each gap the visitor's tab finds no quote and signs the old offer: `minOut` = 90 % to the house fronter (early)
or to anyone (posted claim), and the buyer pays the escrow's floor: 500 bps instead of about 112 or 39.

## Reproducer (run)

Private copy, test `finding_04_the_ttl_range_ends_are_refused`:

```
F-FRONT-04 TTL 60: Err("outside_window") / 2 s later Err("outside_window"); TTL 900: endpoint 2 s behind Err("outside_window"), same block Ok(())
F-FRONT-04 TTL 60 in the folder: served, never picked 1 s after signing
```

Tab, `node web/app/audit_fable_front_pick.mjs`:

```
[F-FRONT-04] lead 60 s; seconds of each publish period (TTL/3) in which the freshest quote can be picked
      observed: {"60":"1 of every 20 s","75":"16 of every 25 s","89":"29 of every 29 s","90":"30 of every 30 s","300":"100 of every 100 s"}
[F-FRONT-04] TTL 60, one second after signing
      observed: no quote: the offer goes out at 90 % (the fronter then pays the Cap A floor, 500 bps)
```

Not run: the fronter's `publish_quote` itself (it needs a chain); the `quoted_at` order is read from the code.

## Proposed fix (not applied)

- Accept `FRONT_QUOTE_TTL` from 120 to 870 s (lead 60 s + a publish period; 30 s of clock slack under the
  endpoint's 900), or make the endpoint's window `now + 60 < expires ≤ now + 900 + slack` and the fronter's
  minimum 90 s plus its round time.
- Set `quoted_at` only after a 202 (or the folder write), and log "published" only then.
- Longer term, the offer without a quote should not default to 90 % (the model's C-3 lowers Cap A for the same reason).
