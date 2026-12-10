# F-FRONT-01: a free, uncommitted quote captures the visitor's posted-claim offer (fast payout denied)

- **Severity:** Medium (liveness of the fast payout; no funds lost). Free for anyone when the executor runs
  `INTENT_FRONTERS=any`; with a list only, it takes a listed fronter that quotes and does not buy.
- **Breaks:** Q2 (liveness: "a fronter that quotes low then never fronts … is the offer exclusive to that fronter
  until expiry — a griefing vector? compare with addressing 0 = anyone"). AUDIT-SCOPE §3 class: denial of service.
- **Stage:** private testnet. Off by default (no `INTENT_FRONTERS`, `FRONT_QUOTE_TTL=0`: no quotes, today's offers).
- **Confidence:** confirmed by a run (the pick, on the tab's code and on a private copy of the worker's); the
  on-chain exclusivity and the clients' single offer are read from the code.

## Affected

- `web/app/app.js:2257-2261` (the posted-claim offer: `fronter: quote ? quote.fronter : ZERO`), `:2073-2076` (early).
- `crates/p00r-cli/src/bridge.rs:1175` (posted claim), `:996` (early).
- `web/app/transport.js:99` `pickQuote`, `crates/p00r-cli/src/escrow.rs:404` `pick_quote`,
  `crates/p00r-worker/src/fronters.rs:252` `best`: lowest bps wins, nothing else is weighed.
- `crates/p00r-worker/src/intentapi.rs:1706` `submit_quote` (admits any signer under `any`),
  `fronters.rs:134` `digest` (no executor in the signed fields).
- `contracts/src/P00rtalEscrowExt2.sol:84`: `if (a.fronter != address(0) && a.fronter != msg.sender) revert NotFronter();`
- `crates/p00r-worker/src/fronter.rs:283`: the house fronter skips it ("reserved for another fronter").

## What happens

Before open fronting, the offer for a **posted claim** named fronter 0: any fronter could buy it, and the house
fronter did. Now the tab and the CLI address that offer to the fronter with the lowest `final` quote, and sign
**one** offer (deadline now + 900 s). The escrow then refuses every other buyer for that signature. The tab waits
`FRONT_WAIT_S` = 180 s and goes to `noFront` (the claim settles the slow way); neither client signs a second,
open offer.

A quote costs its signer nothing and binds it to nothing: no bond, no balance check by the endpoint (`maxZat` is
the fronter's word; `u64::MAX` is taken), no record of whether its past quotes were honoured. So:

1. **`INTENT_FRONTERS=any`.** Anyone makes a key, signs `{"final": 0}` with `maxZat = 2^64 − 1`, and POSTs it
   every ≤ 900 s. It is the lowest quote for every payout, so **every** visitor's posted-claim offer names that
   address, which never buys. The house fronter, live and willing at 39 bps, is locked out by the visitor's own
   signature. Cost to the attacker: one signature per 15 minutes (the endpoint's source limit is 120 POSTs an
   hour per `Origin` value).
2. **No attacker needed.** The model document (§6.2 point 6) says a fronter on another box cannot read the
   offers (they are sealed under the house's kit key in `FRONT_OFFERS`). An honest outside fronter that quotes
   1 bps under the house therefore wins offers it can never see: the same outcome.
3. **A quote is not bound to an executor.** The signed fields are chain, escrow, fronter, tiers, maxZat, expiry.
   Anyone can replay fronter F's quote, posted to executor A, to executor B of the same deployment (B with `any`);
   B's visitors then address offers to F, which does not read B's offers.
4. **No revocation.** A fronter that stops (no balance: `make_quote` returns `None`; a crash) stays the pick until
   its last quote expires (up to 900 s), and each offer signed in that time is its alone for 900 s more.

The early tiers are not exposed to case 1 (they are served only for listed fronters), but a listed fronter that
quotes low and does not buy has the same effect there; before, the early offer was already the house fronter's alone.

The visitor loses no money: with nobody buying, the claim settles as without fronting. What is lost is the
feature the quotes were built for (the near-instant payout), for every visitor, for as long as the attacker likes.

## Reproducer (run)

1. Tab: `node web/app/audit_fable_front_pick.mjs` (new file). Observed:

```
[F-FRONT-01] house quotes final=39, a never-fronting address quotes final=0: who gets the offer
      observed: {"fronter":"0x00000000000000000000000000000000000000b2","bps":0,"minOut":"1000000n"}
[F-FRONT-01] before open fronting the posted-claim offer was open to anyone (fronter 0)
      observed: {"fronter":"0x0000000000000000000000000000000000000000","minOut":"900000n"}
```

2. Worker (endpoint checks + store + `live` + `best`, private copy of `fronters.rs`; the worker is a binary crate):
   `docs/records/audit-fable/repro/FRONT/audit_fable_front.rs`, test
   `finding_01_a_free_quote_takes_every_final_offer`. Command and output: see `area-FRONT.md`, "Tests added".
   It posts the house quote and a fresh key's 0-bps quote through the endpoint's checks under
   `INTENT_FRONTERS=any,<house>`: both stored, `best(.., "final", ..)` returns the fresh key; tier `"0"` still
   returns the house; and the house's quote is accepted by a second executor's checks (case 3).

Not run: an end-to-end trip on a chain (no network in this review). The exclusivity is the escrow's line 84 above.

## Proposed fix (not applied)

- Keep the posted-claim offer **open** (fronter 0) and use the quote only for `minOut`: the first valid buy at
  `minOut` or better wins, whoever quoted. A quote then cannot lock anyone out. (An early offer must name its
  fronter, because the consent does; there, see the next points.)
- Or sign a second, open offer when the named fronter has not bought after a short wait (the escrow takes one
  nonce per offer; the first buy kills the holder's other signatures).
- Under `any`, do not serve a quote the executor has no reason to believe: require a zZEC balance ≥ `maxZat` at
  serve time (one `balanceOf`), cap `maxZat` to it, and drop a fronter whose quotes were picked and not honoured.
- Bind the quote to the executor it is posted to (add the executor's address to the signed fields) so it cannot
  be replayed elsewhere.
- Until the per-fronter offer feed exists (MODEL §6.2 point 6), serve only quotes of fronters that can read the
  offers (those on the box).
