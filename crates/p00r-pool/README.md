# p00r-pool

The pre-beta mining pool for the private Zcash chain `p00rpriv` (`infra/zcash-private`). Phones
and small boxes can't run zebrad, and can't prove a shielded coinbase, so they mine for the pool
with the worker's `mine` role (`crates/p00r-worker/src/mine.rs`, feature `miner`). The pool:

- turns zebrad's `getblocktemplate` into jobs and submits full-target solutions (`submitblock`);
- verifies shares and keeps per-key accounting per epoch;
- pays invited workers shielded tZEC (Ironwood) from the pool's own coinbase notes.

zebrad's `[mining] miner_address` is the pool's UA (`p00r-pool ua`), so every block pays the pool.
No pool is needed for Lane P, LPs or the faucet. It exists so the chain has many small,
independent miners (ROLLOUT-PLAN §9, BLACKPAPER §7.4).

## Protocol (JSON over HTTP, `/v1`)

| Request | Body | Answer |
|---|---|---|
| `GET /v1/info` | none | `pool_id`, network, epoch length, share interval, payout curve, `seal_pub` |
| `POST /v1/job` | `key, ts, rid, have, payout_sealed, sig` | `job, clean, height, prefix (108 B hex), nonce1 (8 B), d, target` |
| `POST /v1/share` | `key, job, nonce (32 B), sol (1344 B), d, sig` | `{ok, block, d}`, or `{error, d, retry_after}` |

`payout_sealed` is the miner's unified address as a hybrid sealed box to the pool's `seal_pub`
(hex, context `p00rtal-seal-v1/pool/<pool_id>/payout`; "" keeps the last one), so the classical-TLS
hop carries no address (PQ-G14a, W10). The pool's key is derived from its `pepper`; a plain
`payout` field is refused (`unsealed`), and the worker refuses to start mining with
`MINE_PAYOUT_UA` against a pool that publishes no key.

`POST /v1/job` is a **long poll**. When `have` is the current job, it waits up to `longpoll_secs`
for a new one. `clean: true` means a new tip, so drop the old work.

The pool polls zebrad every `poll_ms`. It rebuilds the job on a new tip, and every
`refresh_secs` to pick up new mempool transactions.

**Signatures.** Each request is an EIP-191 `personal_sign` over a fixed text message from the
worker's EVM hot key, the same key and pattern as the faucet. The messages are built by
`proto::job_message` and `proto::share_message`:

```text
p00r-pool/v1 job          p00r-pool/v1 share
pool: <pool_id>           pool: <pool_id>
key: 0x…                  job: <job id>
ts: <unix>                key: 0x…
rid: <random hex>         nonce: <hex>
have: <job id>            sol: <sha256(solution) hex>
payout: <UA or "">        d: <difficulty>
```

What the signature binds:

- A job request is bound to the pool, the time (±120 s) and a request id. Replays are refused.
- A share is bound to the pool, the job, the nonce, the solution and the claimed difficulty.
- Rate limits are token buckets per key, for jobs and shares (`limits`), as in the faucet.

## Shares and anti-share-stealing

The header nonce is `NONCE_1 (8 B, the pool's) ‖ NONCE_2 (24 B, the miner's)`, as in ZIP 301.
For each key, `NONCE_1 = HMAC(pepper, "p00r-pool/v1 nonce1" ‖ key)[..8]`.

**Stealing doesn't work.** A share only counts for the key whose `NONCE_1` it carries:

- If another key re-signs the share, it is refused with `wrong_nonce_prefix`.
- If anyone else signs a share under your key, it is refused with `bad_signature`.
- Two keys can't search the same space.

The checks run cheapest first. Equihash verification (about 1 ms) runs last:

1. The job is known (`unknown_job`).
2. The job is not stale (`stale`).
3. The `NONCE_1` prefix matches the key (`wrong_nonce_prefix`).
4. The claimed `d` is at least what vardiff requires (`bad_difficulty`).
5. The solution length (`bad_solution`).
6. Not a duplicate (`duplicate`).
7. `sha256d(header) ≤ share_target(d)` (`low_difficulty`).
8. `equihash::is_valid_solution(200, 9)` (`bad_solution`).

Duplicates are tracked by header hash for the current tip and the previous one.

**Late shares.** A share for the previous tip that arrives within `grace_ms` (default 2 s) of
the tip change is still credited as `late`, so slow phones don't lose work to propagation.
It is never submitted as a block. After that window it is refused as `stale`.

**Difficulty.** `d` is in milli-units: `d = 1000` gives a target of 2^252, the chain's PoW
limit, so 1 in 16 solutions is a share. In general `share_target(d) = 2^252 · 1000 / d`.

**Vardiff.** Each key has its own difficulty, aiming for one share every `target_secs`:

- It retargets after `retarget_shares` shares, or after 3 × `target_secs`.
- Each step changes `d` by at most ×4 or ÷4, and changes under 20 % are ignored.
- An idle key's `d` halves.
- The previous `d` is accepted for 2 × `target_secs`, so shares in flight aren't lost.

**Work credit.** A share credits its `d` as work. A share that also meets the block target is
submitted to zebrad and recorded as a found block.

## Payouts: a concave, capped weight

An epoch lasts `epoch_secs`, one day by default. When it ends:

- **Budget:** `budget = min(epoch_budget_cap, payout_fraction × Σ coinbase)`. The sum is over
  the epoch's blocks that are still in the best chain with `min_conf` confirmations.
- **Identity:** keys are grouped by the **invite tree** they were registered under. One invite
  code or one sign-up approval is one identity, and its slots are that person's devices.
  `admin approve` makes a new identity, or with `--tree` adds the key to an existing one.
- **Weight:** each identity's weight is `min(weight_cap, (work / 1000) ^ exponent)`, with work
  in diff-1 shares summed over its keys.
- **Split:** the budget is shared in proportion to weight, at most `max_per_identity` per
  identity. Inside an identity it is split linearly by work, at most `max_per_key` per key.
  Lines under `min_payout` are dropped.

Why concave, with the defaults `exponent = 0.5` and `weight_cap = 150`: this is a test-coin
faucet that pays for honest participation, not a market. With linear (PPLNS-like) shares, one
rented 32-core box would take nearly everything, and phones would get dust. The square root
keeps a big box in front, but by less. The cap stops one identity from taking the epoch.

The table uses one-day epochs and the solver rates measured in `infra/zcash-private`
(contended host). Shares per day = 5400 · rate · hours / 24.

| Miner | Solver rate | Hours | Shares/day | Weight | Concave share | Linear share |
|---|---|---|---|---|---|---|
| Phone, 1 thread, 256 MB, charging overnight | 0.5 Sol/s | 8 | 900 | 30.0 | 11 % | 3 % |
| 2 GB box, 2 threads | 1.8 Sol/s | 24 | 9 720 | 98.6 | 37 % | 32 % |
| 4-core box | 3.7 Sol/s | 24 | 19 980 | 141.4 | 52 % | 65 % |
| (8-core box) | 7.4 Sol/s | 24 | 39 960 | 150 (cap) | n/a | n/a |

The cap starts to bind at 22 500 shares a day, about 4.2 Sol/s around the clock. Every value is
in `accounting` in the config.

**Why per identity, not per key (audit 2026-11-23, §1.5).** A concave weight per
key rewards splitting: one box with S shares split across k keys earns `k·√(S/k) = √k·√S`. That
is 8× at 64 keys, and the phones next to it lose most of their share.

Weighing the identity's *total* work removes the gain inside one invite. 64 keys under one
invite earn what one key earns, to rounding. The test
`splitting_one_invite_over_many_keys_earns_nothing` checks this, and shows the 8× per key.

What is left:

- More identities need more invites, and each invite is an admin action: a code or an
  approval, capped at `--keys` keys per tree (default 25).
- `max_per_identity` bounds any one invite.
- `admin forfeit` handles the obvious cases before an epoch is computed.
- `"identity": "key"` restores per-key weighing, for a pool whose invite list is strictly one
  key per person.

**What isn't paid:**

- Keys with no registered payout address, and forfeited keys, keep their weight in the
  denominator. Their share stays in the pool, so nobody gains from them.
- Only invited keys get work at all (`not_invited`).

**Sending.** An epoch is paid `delay_secs` after it ends (default 3 days, the dispute buffer),
and only once its blocks have `min_conf` confirmations. The payout is one shielded transaction
per epoch, built in-process with librustzcash:

- inputs: the pool's Ironwood coinbase notes;
- outputs: one Ironwood output per worker;
- change goes to the pool's internal address.

The pool tracks it until it is mined, re-builds it if it expires, and keeps one payment in
flight at a time. More than `consolidate_above` notes are merged while idle.

Coinbase notes are spent only once `coinbase_maturity` blocks deep (default 100). This is the
zcashd wallet rule. Consensus can't enforce it for shielded notes.

## Wallet

The faucet's payout code spends a transparent float. The pool has to spend shielded notes, so
`src/server/wallet.rs` adds the parts the faucet lacks:

- trial decryption of Ironwood actions with the external and internal IVKs;
- nullifier tracking and reorg rewind;
- witnesses: zebrad's tree state below the note, plus later `cmx`s, checked against zebrad's
  root;
- Ironwood spends (`prove`).

Everything else is the faucet's, shared through `p00r-faucet`: `Rpc`, the consensus
parameters, UA parsing, `NoSapling`, `OsRng`, ZIP 317 fees and the invite store.

The key is a BIP39 mnemonic (`pool.mnemonic`, mode 0600, never printed), with the same layout
as `p00r-zminer keygen`.

## Run and admin

```text
p00r-pool init  -c pool.json      # state dir, pepper, wallet mnemonic; prints the pool UA
p00r-pool serve -c pool.json
p00r-pool admin approve|revoke|key -c pool.json 0x…
p00r-pool admin stats  -c pool.json [--epoch N]
p00r-pool admin pause|resume -c pool.json mining|payouts|all
p00r-pool admin forfeit -c pool.json 0x… --epoch N
p00r-pool scan --rpc URL --mnemonic FILE     # list a wallet's notes (check a payout arrived)
```

`pool.example.json` documents every setting. The state directory holds:

- `state.json`: the ledger, the wallet summary and live stats, rewritten atomically;
- `pool.mnemonic` and `pepper`;
- `invites.json`;
- the pause flag files and `forfeits.json`.

The pool refuses to start on a mainnet chain. It listens on loopback by default; put it behind
TLS (or an onion service) before exposing it.

## Tests

- `cargo test --locked`: config, jobs, vardiff, accounting (including the README table) and
  the HTTP flow (`tests/flow.rs`). The flow tests use real tromp-solved shares and cover
  accept, duplicate, `wrong_nonce_prefix`, `bad_signature`, `not_invited`, late in grace vs
  stale, replay and long poll.
- `cargo test --release --locked -- --ignored`: an offline Ironwood spend (Halo2 proof
  verified, both outputs decrypt).
- `infra/zcash-private/bench/pool.sh`: the on-chain end-to-end test (see that README).

## Mining with the worker (`p00r-worker mine`)

```sh
POOL_URL=https://pool.example KEYSTORE=~/.p00r-worker/key.json KEYSTORE_PASSWORD_FILE=… \
MINE_PAYOUT_UA=utest1… p00r-worker mine
```

`src/mine.rs` in the worker documents every setting. In short:

- **Threads:** `MINE_THREADS`, default 1. The count is capped so that `64 MiB + 150 MiB ×
  threads` fits `MINE_MEM_MB` and the cgroup memory limit. A 256 MB device gets 1 thread even if
  it asks for 2.
- **Power:** `MINE_ONLY_CHARGING` pauses when not charging. `MINE_MIN_BATTERY` (default 30 %)
  pauses on battery below that level. These are checked every `MINE_CHECK_SECS`.
  - Power is read from `/sys/class/power_supply`, or on Android from Termux:API's
    `termux-battery-status` (run from `$PREFIX/bin`, with a 10 s timeout).
  - When power can't be read on Android, the worker pauses. With no battery off Android, it
    assumes mains power.
- **Network:** `MINE_WIFI_ONLY` needs the default route (`/proc/net/route`) to be on Wi-Fi or
  wired, or `termux-wifi-connectioninfo` to report a connection. When neither can be read, it
  pauses (fails closed).
- **Android defaults:** both rules are on; elsewhere they're off. This is best effort: Android
  may hide sysfs, and a VPN hides the real link.
- **Routing:** reads use the worker's read route and shares use its send route, so a public
  pool is reached over Tor or Nym, and a LAN or container pool directly.
- **`POOL_URL`:** must be `https`. Plain `http` is allowed only to loopback, or with
  `POOL_ALLOW_HTTP=1`.

## Binary size (`miner` feature of the worker)

`miner` adds `equihash =0.3.0`'s tromp solver (C, built with `cc`), already a dependency of
zcash_primitives, and the pool's client module.

| Build (x86-64 release, opt-level z, LTO, stripped) | Size |
|---|---|
| `--no-default-features --features privacy` | 7,976,216 B |
| default (`privacy`, `miner`) | 8,056,536 B |
| **cost of `miner`** | **+80,320 B (78 KiB, +1.0 %)** |

That is under the 1 MB budget, so `miner` is a default feature. The `mine` role is compiled into
every build, and only runs when started.

## Open issues

1. **Not run on a phone.** The power and Wi-Fi rules are unit-tested (sysfs, Termux JSON,
   `/proc/net/route`) but haven't run on a device. The 256 MB container is only a proxy.
2. **No TLS in the pool.** Run it behind a TLS proxy or an onion service. Shares are signed, so
   a man in the middle can drop work but can't take it.
3. **Payment build time.** One payment took 85–106 s on a contended host with 21–23 spends, and
   only one payment is in flight at a time. Consolidation (`consolidate_above`) keeps the input
   count down; daily epochs leave plenty of slack.
4. **Same-height block races** at D ≈ 1 (a young chain): 18 % of the pool's own accepted blocks
   were orphaned in the end-to-end test. Each accepted block forces a job refresh. Orphans are
   never paid, because the budget counts best-chain blocks only.
5. **Identity is the invite tree.** A person given several codes is several identities. This is
   bounded by how invites are issued, not by the pool.
6. **State is one JSON file**, rewritten every 10 s. That's fine at pre-beta scale (hundreds of
   keys), not at thousands.
