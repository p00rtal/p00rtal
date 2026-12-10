# audit-fable, area FRONT: open fronting (commit 4f1ac6a7b, merged in d61d10ebe)

Stage: private testnet. Independent review, blind to earlier audit reports. Nothing in the repository was
edited; new files only. No network, no chain, no deploy.

## What was reviewed

| File | Read |
|---|---|
| `crates/p00r-worker/src/fronters.rs` | all (FronterSet, Quote digest/verify/from_json/served, store, live, best, quote_bps, tests) |
| `crates/p00r-worker/src/intentapi.rs` | `route`, `quotes`, `submit_quote`, `submit` (head), the `Front` item check, `submit_kit`, `claim_open`, `early_consents`, `Limits::admit`, `serve_one`, the commit's test |
| `crates/p00r-worker/src/executor.rs` | `early_consent`, the `early_fronters` setup |
| `crates/p00r-worker/src/front.rs` | `Pricing` tier fields, `tier_for`, `risk_bps`, `discount_bps`, `parse_tiers`, `front_base`, `floor_price`, `max_price`, `decide`, `Offer` digest, offers folder |
| `crates/p00r-worker/src/fronter.rs` | `make_quote`, `publish_quote`, `evaluate`, `buy`, `terms`, `secs_left`, the TTL checks in `run` |
| `crates/p00r-worker/src/early.rs` | policy, `admit`, `check_payment` up to the receivers' load (line 330); the rest not read |
| `crates/p00r-worker/src/evmkey.rs` | `recover`; `dispute.rs`, `relay.rs`, `poolrelay.rs`: the other EIP-191 messages' text |
| `web/app/transport.js` | `quotes`, `pickQuote`; `web/app/app.js`: both offers (lines 2067-2110, 2255-2300), `noFront`; `web/app/test-quotes.mjs` |
| `crates/p00r-cli/src/escrow.rs` | `pick_quote`, `quotes`, its test; `bridge.rs`: both uses |
| `contracts/src/P00rtalEscrowExt2.sol` | `frontDigest`, `front` |
| `an internal record` | §6–§8 (intent) |

## Findings

| Id | Severity | One line | Reproducer | Run |
|---|---|---|---|---|
| [F-FRONT-01](F-FRONT-01-cheapest-quote-captures-the-offer.md) | Medium | The lowest quote takes the visitor's posted-claim offer for itself alone; a quote is free and commits to nothing, so under `any` one key denies every fast payout (and an honest outside fronter wins offers it cannot read); a quote is not bound to an executor | `web/app/audit_fable_front_pick.mjs`; `repro/FRONT/audit_fable_front.rs::finding_01…` | yes (pick, store, replay); the on-chain exclusivity read |
| [F-FRONT-02](F-FRONT-02-quote-store-unbounded-under-any.md) | Medium (under `any`) | One stored file per fresh key, never pruned; every unauthenticated GET re-reads all and re-verifies and returns every live one: 3,000 quotes → 572 ms and 1.07 MB per GET | `repro/FRONT/audit_fable_front.rs::finding_02…` | yes (private copy; HTTP path read) |
| [F-FRONT-03](F-FRONT-03-clients-take-quotes-unverified.md) | Low | Tab and CLI check no signature; the served, tier-stripped quote cannot be checked; the tab parses `null`/`""`/`[]`/`"0x10"` as bps and throws on a bad `maxZat` | `web/app/audit_fable_front_pick.mjs`; `…::finding_03…` | yes (tab, worker); CLI part read |
| [F-FRONT-04](F-FRONT-04-quote-ttl-range-ends-unusable.md) | Low | `FRONT_QUOTE_TTL` 60 is refused by the endpoint and never pickable; 61–89 has gaps; 900 is refused when the endpoint is a block behind; no retry after a refusal; in the gaps visitors pay 500 bps | `…::finding_04…`; `web/app/audit_fable_front_pick.mjs` | yes (window, pick); `publish_quote` read |

## Invariants

| | Verdict | How |
|---|---|---|
| **Q1** a quote is only its fronter's word | **Holds at the worker; broken at the clients (F-FRONT-03); not bound to an executor (F-FRONT-01, point 3)** | Run (private copy, `holds_q1_signature_forms`, `holds_q1_json_forms`): any field or tier changed, added or removed → refused; high-s twin, v 29, 64- and 66-byte signatures → refused; v 0/1 = v 27/28 (same quote, same digest); refused shapes: float/hex/negative/overflowing numbers, tier as string/float/negative/10000/2³²+39, unknown field, tiers `2` (unsigned), `-1`, `final `, `01`, `1000`, an Arabic-Indic digit, `FINAL`, `v: 2`; a duplicate JSON key keeps the last and the signature refuses it. `"+84532"` parses as 84532 (two texts, one digest: harmless). Read: the digest is `eip191(keccak256(22-byte tag ‖ 6 words))`, fixed width, tiers text unambiguous (keys are digits or `final`); the other EIP-191 messages of the system (`p00rtal dispute response v1…`, `p00rtal challenge relay v1…`, `p00rtal demo: claim…`) are texts longer than 32 bytes, so their length prefix differs from the quote's `\n32`; offers and consents are EIP-712 (`0x1901`). No cross-kind reuse found |
| **Q2** the visitor never accepts less than it should | **Money: holds. Liveness: broken (F-FRONT-01)** | Read: both clients skip a quote above 500 bps, so a quote-derived `minOut` ≥ 95 % of `settlementAmounts[0]`, never below what the offer without a quote already allows (90 %, floor 95 %: known C-3); the escrow enforces `amountOut ≥ minOut`; arithmetic is BigInt (tab), u128 with `payout ≤ maxZat ≤ u64` (CLI), u128 (worker); rounding is down by < 1 zat. Run: `test-quotes.mjs` passes; tie → lower address. A wrong clock: clients and endpoint both use chain time. Liveness: the offer is the named fronter's alone for 900 s and no client re-offers |
| **Q3** early consent goes to listed fronters only | **Holds** | Run (`holds_q3_…`): `any`, ` ANY , any,,Any `, `any` + zero `INTENT_FRONTER`, empty entries → `listed` empty, `consents` false for every address; duplicates and case collapse to one; the zero address in the list, `INTENT_FRONTER=any`, `anyone` → start refused; a quote of an `any`-only fronter is served with `final` only, and not at all if it has no `final`. Read: `executor.rs early_consent` and `intentapi.rs early_consents` both call `consents`; the consent is a signature over the offer's EIP-712 `Front` digest (domain: chain, escrow; fill, holder, fronter, asset, minOut, nonce, deadline), which the escrow checks against the same struct (`front`, line 102), so it cannot be replayed for another fronter, fill or price; an early offer to a non-listed fronter gets no consent and the escrow refuses the buy (`BadSignature`) |
| **Q4** the fronter is not robbed | **Holds by reading; not run** | `decide`: pay = max(minOut, floor, ceiling) and refused above the fronter's own `max_price` (tier premium inside `discount_bps` through `Risk.confs`), `FRONT_MAX_ZAT`, balance; then the floor (K6), capital, day and root caps, and for an early front `Policy::admit` (per-front cap on the price, 200 a day). The quote's `maxZat` binds nobody: a larger offer meets these caps. Twice for one fill: after a buy the visitor is no longer `payoutHolder` (checked in `evaluate` and by the escrow's digest). `tier_for`: most confirmations ≤ c, `final` for none, unset 0; `parse_tiers` refuses the malformed lists in the commit's test (not re-run: the worker's test build was skipped for memory). 0-conf: `check_payment` binds the kit's txid to our node's transaction, the action to the opening, the memo to the fill binding, the tag and the amount, and the block window; read to line 330 only |
| **Q5** the endpoint | **Broken under `any` (F-FRONT-02); window ends (F-FRONT-04); the rest holds** | Run (`holds_q5_…`): an older, cheaper quote cannot replace a newer one (`stale`, by `expires`); another chain → `wrong_deployment` before the store; the file name is the checked address in lowercase. Read: body ≤ `MAX_BODY`; CORS headers only for listed origins, as for other paths; refusals are code words only; pinning a far expiry needs the fronter's own signature (its older quotes always expire earlier) |

## Checked, not confirmed as findings

- **Early tiers are served by the list alone.** `quotes()` uses `cfg.fronters` whether or not early fronting is
  on for the executor (`FRONT_EARLY=0`, or a chain where `early::Policy` is `None`): it would serve early tiers
  it will never consent to. Read only; the result is an early offer nobody buys, as before the commit.
- **The early offer outlives its tier.** It stays valid 900 s; if the claim were posted inside that time, the
  named fronter could buy the early-priced offer (deeper discount) at `final` risk. Not reachable at the PoC's
  windows (35–56 minutes to a claim); neither client cancels the early nonce.
- **A non-monotonic `FRONT_TIER_BPS`** (`0=5,3=20`) makes the fronter decline an offer it quoted when the payment
  is first seen deeper than its policy's confirmations. Liveness, the fronter's own setting.
- **`make_quote` ignores the day, root and early-day caps** (the quote stays up when they are reached): offers
  then go to a fronter that declines (same effect as F-FRONT-01, point 4).
- **`store` errors all read `stale`** (a full disk included).
- **Cap A's base.** The escrow measures on `_amounts().payout + spreadShare`, the clients on
  `settlementAmounts[0]`, the fronter on `front_base`. `_amounts` was not traced; if they differ, `minOut` and
  the floor differ by that much, both still enforced by the escrow.
- **A listed outside fronter** gets the same consent as the house: the C-1 risk for the listed ones is the
  list's stated trust, not a new finding.

## Not covered

- No run on a chain: `front` in the escrow, the executor's consent round, the fronter's `evaluate`/`buy` and
  `publish_quote` were read, not executed. The worker's own 435 tests and the CLI's tests were **not** re-run
  (memory budget, other reviewers compiling); `web/app/test-quotes.mjs` was (passes).
- The HTTP layer (`read_request`, the sealed-body path), `kit.rs`, `front_watch.rs`, `fronterkit.rs`,
  `early.rs` after line 330, the tab in a browser, `scripts/models/fronter_economics.py`.
- The escrow beyond `front`/`frontDigest` (`claimWithSig`, `_amounts`, bonds): context only.

## Tests added

| File | What | Command | Result |
|---|---|---|---|
| `web/app/audit_fable_front_pick.mjs` | the tab's pick under F-01, F-03, F-04 inputs (prints observations; exits 0) | `node web/app/audit_fable_front_pick.mjs` | run: 16 observations |
| `docs/records/audit-fable/repro/FRONT/audit_fable_front.rs` (+ `lib.rs`, `Cargo.toml.txt`, `rebuild.sh`) | 4 `finding_*` and 4 `holds_*` tests against a private copy of `fronters.rs` (verbatim lines 1–268) with `evmkey::recover` (verbatim) and `submit_quote`'s checks replicated | `repro/FRONT/rebuild.sh <repo> <dir>`, then in `<dir>`: `cargo test --offline -j2 --test audit_fable_front -- --nocapture --test-threads=1` | run in `JOBTMP/audit-front`: 8 passed, 0 failed (debug); `finding_02` also in release |

Output of the Rust run (debug build):

```
F-FRONT-01 final pick: fronter 0x8BDc30f674300b9753C4B12Cc231Cb2E40848bd9 at 0 bps, minOut 1000000 (house 0xC69F5eb8f9731d508B5334550A6115149CE679F4 quoted 39)
F-FRONT-01 replay: the house fronter's quote was stored by a second executor it never posted to
F-FRONT-02 3000 quotes from fresh keys: 3000 files; one GET while live: 11316 ms, 1071029 bytes of JSON; one GET after all expired: 72 ms, files still 3000
F-FRONT-03 served tiers {"final": 20}; verify: Err("the signature is not the fronter's")
F-FRONT-04 TTL 60: Err("outside_window") / 2 s later Err("outside_window"); TTL 900: endpoint 2 s behind Err("outside_window"), same block Ok(())
F-FRONT-04 TTL 60 in the folder: served, never picked 1 s after signing
test result: ok. 8 passed; 0 failed; 0 ignored
```

The `finding_*` tests pass on current code: each asserts the behaviour the finding describes. No test file was
placed under `crates/p00r-worker/tests/` (a binary crate's modules cannot be linked from there).
