# F-FRONT-02: under `any`, the quote store grows without bound and every GET pays for all of it

- **Severity:** Medium with `INTENT_FRONTERS=any` (denial of service of the intent endpoint, which also takes
  intents, kits and offers); not reachable with a list only (one file per listed fronter).
- **Breaks:** Q5 (store growth, CPU per GET). AUDIT-SCOPE §3 class: denial of service.
- **Stage:** private testnet. `any` is off by default.
- **Confidence:** confirmed by a run on a private copy of `fronters.rs` with the endpoint's checks replicated
  (`submit_quote`'s five checks, in order); the request path around it (`route`, `serve_one`) is read, not run.

## Affected

- `crates/p00r-worker/src/intentapi.rs:1706-1721` `submit_quote`: no per-signer limit (intents, names and kits call
  `self.signers.admit`), only the per-source one at `:1659`, whose key is the request's `Origin` header
  (`"-"` without one): 120 POSTs an hour **per Origin value the sender chooses**, up to `MAX_KEYS` = 10,000 values.
- `crates/p00r-worker/src/fronters.rs:214` `store`: one file per fronter address, never removed; nothing in the
  worker prunes `FRONT_QUOTES` (no other reader or writer of the folder: `grep quotes_dir`).
- `fronters.rs:233` `live`, called by `intentapi.rs:1694` `quotes` on **every** `GET /v1/intent/quotes`
  (unauthenticated, not rate-limited): reads and parses every file, runs one secp256k1 recovery per live quote,
  and returns all of them. The endpoint serves one connection at a time (`serve_one` in the accept loop).

## What happens

With `any`, a quote is admitted for any address whose key signs it. An attacker signs quotes from fresh keys
(`{"final": 1}`, `maxZat` 1, expiry now + 900 s) and POSTs them:

- **Disk:** one file per key, about 360 bytes of JSON (one block on disk), kept forever. At the unrotated limit
  that is 2,880 files a day; rotating `Origin` raises it to what the single-threaded endpoint can take.
- **Every visitor's GET** reads them all. Measured on this PC (release build, files in the page cache):
  3,000 live quotes → 572 ms per GET and a 1,071,029-byte answer; the same 3,000 after they expired → 14 ms per
  GET (still read and parsed, never deleted). Extrapolated linearly, not measured: 100,000 live quotes (reachable
  in 15 minutes only with Origin rotation) would be about 19 s and 36 MB per GET, during which the endpoint
  answers nobody.
- **The tab and the CLI** download and scan the whole list before each offer.

Path traversal was checked and does not apply: the file name is the address recovered from the signature and
compared with `message.fronter`, in lowercase hex (`file_of`).

## Reproducer (run)

`docs/records/audit-fable/repro/FRONT/audit_fable_front.rs`, test `finding_02_the_quote_store_grows_without_bound`
(private copy: `repro/FRONT/rebuild.sh <repo> <dir>`). Run in
`JOBTMP/audit-front`:

```
$ cargo test --release --offline -j2 --test audit_fable_front finding_02 -- --nocapture --test-threads=1
F-FRONT-02 3000 quotes from fresh keys: 3000 files; one GET while live: 572 ms, 1071029 bytes of JSON; one GET after all expired: 14 ms, files still 3000
test result: ok. 1 passed
```

(Debug build: 11,316 ms and 72 ms.) The test passes on current code: it asserts the growth (3,000 files after
3,000 accepted POSTs, 3,000 served, 0 removed an hour later).

Not run: the HTTP path (`serve_one`, the `Origin`-keyed limiter). That the limiter's key is the `Origin` header is
read at `intentapi.rs:1659` and `:982`.

## Proposed fix (not applied)

- Cap the store: at most N quotes from fronters admitted only through `any` (for example 32), evicting the
  highest-priced or the oldest; delete a file once its quote has expired (in `store`, or a sweep in `live`).
- Keep the verified live list in memory (verify once on POST, re-check only the expiry on GET) instead of
  re-reading and re-verifying per GET; cap the answer's size.
- Give `kind: quote` a per-signer limit like the other kinds, and require something scarce of an `any` fronter
  before storing (a zZEC balance ≥ `maxZat`, read once), which also answers F-FRONT-01.
