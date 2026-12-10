# p00r-worker

One binary for every p00rtal role. `p00r-worker help` lists the roles, one-shots and
environment variables; the module docs in `src/main.rs` describe each role in detail.

Status: local testing. The worker speaks contracts v0.11 (EIP-712 domain `("p00rtal-escrow", "0.0.11", chainId, escrow)`, EOA signatures only).

## Escrow features (v0.05 to v0.11)

| Feature | Where | How to use it |
|---|---|---|
| Premiums | `src/premium.rs`, `user` / `lp` roles, `open`, `premium` | Escrow v0.10 has two caps: Cap A (`rewardPremiumCapBps`, 5%) is the premium that is shared with the protocol and counted for fill points, Cap B (`maxPremiumBps`, 25% on test chains) the most an order may set. Users set `ORDER_PREMIUM_BPS` (or `open AMOUNT --premium-bps B`), or `market` for the market-aware default `min(B, max(D, market + 0.5%))`: D is `WALLET_DEFAULT_BPS` (5%) and the market premium comes from the live LP quotes in `LP_QUOTES` (fresh for `QUOTE_MAX_AGE`, 30 s). The worker warns at 1%, asks for a typed `yes` (or `PREMIUM_CONFIRM=1`) at 3%, needs a manual override (`--override` or `PREMIUM_OVERRIDE=1`) above the default, refuses above Cap B, and shows the protocol's share. LPs skip orders below `LP_MIN_PREMIUM_BPS`, skip orders above Cap A unless `LP_ABOVE_REWARD_CAP=1` (`AboveRewardCap`), cap live fills at `LP_MAX_EXPOSURE` (zat), and publish their quote to `LP_QUOTES` every round. |
| Fronting | `src/front.rs`, `src/fronter.rs` | The holder runs `front-offer FILL MIN_OUT [--kit PATH]`, which signs an EIP-712 `Front` with a bitmap nonce. The `fronter` role prices each offer at its route's rate plus the fill's risk terms (the per-route table `config/fronter-rates-v0.1.json`, `src/rates.rs`, DECISIONS 2026-12-08: the model's fee floor + 5 bps, a ceiling at the three-fronter price on mainnet, a day cap per route and a cap per checkpoint; `FRONT_RATE_BPS`, `FRONT_CEILING*`, `FRONT_*_CAP_ZAT`, `FRONT_MAX_ZAT`) and never goes below the escrow's floor (Cap A, `rewardPremiumCapBps`, under the payout; `maxPremiumBps` on pre-v0.10 escrows). It buys with `front`, stores the payer's opening sealed (`OPENINGS`), then claims, answers and settles. `front-quote FILL` shows the price; `front-cancel NONCE…` runs `invalidateNonces`. Since v0.08 an unclaimed sponsored fill needs its sponsor's consent, so the beneficiary claims with `claimWithSig` first. In the proof of concept, on test networks only, the house fronter also fronts a joined entry after 3 Zcash confirmations, before any claim, with the house executor's consent (`src/early.rs`, "Early fronting" below). |
| Proof of burn | `src/burnmint.rs` | One-shots against the STATE file's `burnMint` (contracts v0.09+), each printing one JSON object on its last stdout line: `burn-info` (the burn address and public FVK derived from `burnDomain()`, and whether the root matches), `burn AMOUNT_ZAT 0xRECIPIENT [NONCE]` (one Ironwood output to the burn address with the mint-binding memo, from the NAME LP wallet), `mint-claim TXID AMOUNT_ZAT 0xRECIPIENT NONCE` (finds the note with the public FVK, waits for a final checkpoint, proves Lane P, `claimMint`), `burn-scan [FROM]` (every burn note, its memo binding, tag and nullifier, spent or not: ZEC at the burn address) and `mint-check ID` (the watcher's proof, note and memo check). |
| Gasless intents | `src/intents.rs`, `src/executor.rs` | Users sign `openWithSig` (`open --gasless`, `USER_GASLESS=1`) and `withdrawZzecWithSig` (`intent withdraw`). LPs with `LP_SPONSOR` sign `reserveWithSig`. Each envelope holds `maxFee`, `executor`, `nonce` and `deadline`, plus v0.11's `openAfter`, `integrator`, `integratorBps` and `ethZatRung`, and goes to `INTENTS`. The worker signs with no rotation and no integrator (`openAfter` 0), and its rung is `ETH_ZAT_RUNG`, or its own `ZEC_PER_ETH` rounded up to the ladder. Where the escrow has the L1 fee cap on (A15), the executor also refuses a fee the cap won't pay. The `executor` role re-verifies each envelope, estimates its gas, prices it with `ZEC_PER_ETH` and `EXECUTOR_MARGIN_BPS` at the gas price the chain charges (base fee plus its tip, the tip at most `MAX_TIP_WEI`), refuses what doesn't pay, and submits the rest. A sponsor claims with the beneficiary's kit (`KITS`). |
| Fallback claim | `src/fallback.rs`, `lp` role | The beneficiary watches its sponsored fills. Once the head start passes with no claim, it sends `claimWithSig`, or posts it as an intent when it has no ETH for the bonds. |
| Fronter kit (slices 1–3, local testing) | `src/fronterkit.rs`, `src/front.rs`, `src/fronter.rs` | For a third-party bridge fronter ([design](../../docs/DESIGN-fronter-kit-v0.1.md); K1–K8 in DECISIONS 2026-12-08). **`fronter-check CONFIG [--env CHAIN]`** checks the kit's JSON config before a start, read-only, one JSON line a check and exit 1 on any failure: the keystore (encrypted, mode 600; only its address printed), each route's rate within [the table's `floor_bps` rounded up, the house's ceiling] (K6; left out, the default is the table's rate, floor + 5 bps), the caps within the table's and a front within 0.1 ZEC and $100, the capital within the public testnet's per-fronter limit ($593 Base, $451 Arbitrum) and the hot key's balance, each RPC's chain id with `min_agree` ≥ 2 agreeing (URLs never printed), the owner's own zebrad on the mainnet profile (K5), memory and disk, and the proof window (`eth_getProof` 53,500 blocks back) for root fronters only (K7). `--env CHAIN` prints the unit's variables once all pass. **Floor guard:** off the local chain ids a `FRONT_RATE_BPS` below the floor is refused at start and every priced offer is checked again. **Bounded approval:** the escrow's zZEC allowance is at most `FRONT_CAPITAL_ZAT` (else the balance), re-approved only when a front needs it; `front-revoke` sets it to 0. **`fronter-report [--json] [--since UNIX_SECS]`** reads the journal: fronts, fees in zat and bps, losses, gas (each send's, booked by the role), capital locked now and over time, yield (fees only) on the locked capital and on `FRONT_CAPITAL_ZAT`, rejections by reason, per route and in total. |
| LP-relayed challenges | `src/relay.rs`, `watcher` | A light worker (`CHALLENGE_RELAY=url`, `RELAY_ONLY=1`) signs the challenges it can't fund. The relay (`RELAY_LISTEN=host:port`) re-checks each one on its own nodes and posts the bond. The dispute inbox accepts the fill's current `claimant`, which is the fronter after a front (C-4). |
| Challenger commit-reveal (v0.11) | `src/challenge.rs`, `watcher` | A challenge earns a share of the liar's bond only if its challenger committed to it in an earlier block. The watcher sends `commitChallenge`, then reveals once the commitment is in a lower block than any the reveal can land in; on Arbitrum, where `block.number` is L1's, it waits for the L1 number to move. With less than `CHALLENGE_COMMIT_SECS` left (default 4 × `INTERVAL` + 30) it reveals at once, uncommitted: stopping the lie matters more than the reward. A copier of a seen challenge earns nothing, and a committed reveal takes its seat. The salt is derived from a subkey of the hot key, so a restarted worker finds its commitment again. |
| Responder commits | `src/respond.rs` | Before answering someone else's challenge, the worker sends `commitResponse`, then answers in a later block. A poster answering its own statement skips the commit. The W-1 auto-responder is unchanged. |
| FIFO queues | `src/queue.rs` | The worker reads `claimSlot`, `capacityAt` and `queueEnds`, and finalizes once the slot opens. A queued claim is shown as "queued … not stuck". |
| Journal and `status` | `src/journal.rs`, `src/status.rs` | The journal (`JOURNAL`) is encrypted and hash-chained, keyed from the keystore's hot key, and the key is never printed. `p00r-worker status` shows roles, pending fills, queue positions, bonds at risk, earnings and withdrawable credit. |

Intents, front offers, claim kits and LP quotes are files in shared directories for now
(`INTENTS`, `FRONT_OFFERS`, `KITS`, `LP_QUOTES`). A network transport comes with the apps.
The executor's intent endpoint also takes a claim kit from a visitor whose fill it sponsored
(`"kind":"kit"`, W5a): the signed claim intent plus the dispute record, checked against the
fill (ours, reserved, unclaimed, for that beneficiary) and sealed into `KITS`, so the sponsor
claims within its head start instead of the visitor's fallback claim forfeiting its bonds.

## Sealed stores and retention (BD1p)

- **Sealed at rest** like the journal (AES-256-CTR then HMAC-SHA256, `src/journal.rs`): the
  LP's paid book (`LP_DATA/paid.p00rs`, hot key), the fronter's openings (`OPENINGS`, hot
  key), the verifier's dispute responses (`DISPUTES/…-<fill>.p00rs`, its hot key) and the
  claim kits (`fill-<id>.p00rk` in `KITS` and `LP_REPLICA_DIR`). A kit passes between hot keys,
  so it is sealed under the kit key `KITS_KEY` (default `kits.key` next to STATE, 32 random
  bytes in hex, mode 0600, made by the first LP that needs it; on a VPS the installer makes it
  once per pair of boxes, `root:p00r 0640`, see `scripts/vps/README.md` H12): everyone a kit
  passes between needs the same file, and the owner keeps a copy off the box to recover
  replicated kits. Plain files from before (`paid.json`, `fill-<id>.json`, a response an LP
  dropped into a local inbox) are sealed and removed at the next start or round.
- **Also under the kit key** (BD1q; every such file ends in `.p00rk` and is written 0640, a
  hand-over between the key agent's payer and the worker on a hardened box): the LP's payment
  copies in `LP_REPLICA_DIR` (`paid-<fill>.p00rk`) and the front offers in `FRONT_OFFERS`
  (`front-<fill>-<12 hex>.p00rk`, which carry the kit and the opening; the file name is bound
  in). Plain `paid-<fill>.json` and `front-….json` from before are sealed and removed at the
  LP's or the fronter's start, or when read. **The owner's recovery:** `p00r-worker
  replica-open DIR FILL` with `KITS_KEY` set to the owner's copy prints the fill's kit (the form
  `front-offer --kit` takes) and payment record.
- **The payment store** (`LP_DATA/payments.p00rs`, src/payrec.rs) is sealed like the paid book
  (BD1q); a plain `payments.json` is merged in, sealed and removed when it opens. The key
  agent's payer (`KEYD_VERIFY=1`) holds no hot key: it seals its paid book, payment store and
  done book under a key derived from the kit key, and refuses to start without the kit key
  (off the regtest sim).
- **Retention** (F28 Q9, `src/prune.rs`): at most once per `PRUNE_EVERY` seconds (default
  3600) each LP, executor, fronter and prover marks the fills its stores name that are no longer
  reserved with the UTC day it saw them done, and once more than 4 whole days have passed: the
  paid book keeps only fill, lane and payment tag (replay challenges need them), the journal
  is compacted (the fill's records lose `txid` and keep only the day; a checkpoint record
  carries the replaced chain's head and the summary, so tampering is still detected), and the
  openings, claim kits, replicated payment copies, front offers (with their `.done` and
  `.status` files) and dispute responses are deleted.

## The payment store (`src/payrec.rs`)

An LP stores every fill payment before it broadcasts it, so a lost reply or a crash can never make it pay a fill twice (drill K34; unit-tested, not yet in `scripts/drills`).

- **Before the broadcast**, the signed bytes, the txid, the Lane P opening (or the Lane T output), the inputs, the paying address and `hPay` go to `LP_DATA/payments.p00rs` (default `lp-<NAME>/` next to STATE), sealed like the paid book: a temporary file of mode 0600, fsynced and renamed, then the directory fsynced. If that write fails, nothing is broadcast. A store that doesn't open (another key, or altered) stops the LP.
- **A stored payment is retried, not rebuilt.** Each round looks its txid up on the worker's own node, never a public source, and rebroadcasts the same bytes until `hPay` if the node definitely doesn't know it.
- **One exception.** If the node rejected the very first broadcast outright (JSON-RPC codes -22, -25 or -26, never a lost reply or a timeout), the payment is re-planned once, and only after a later round confirms that the node still doesn't know the txid and every input is unspent. The new payment spends at least one of the old one's inputs, so both can never be mined.
- **Dead only when it is definite.** Past `hPay` a payment is marked dead only after a confirmed "not found". Any RPC or transport error keeps it pending and raises an alert.
- **Restart.** The wallet restores the inputs of every live stored payment, so a restarted worker doesn't pick the coins of its own unmined payment.

The file holds openings, which are secret until a dispute: the same class of data as the paid book (`paid.p00rs`), and sealed the same way since BD1q.

Reserve and claim intent fees are capped by the fill's payout, as the escrow does
(`FeeTooHigh`): an LP with `LP_SPONSOR` signs `maxFee` no higher than its fill pays and skips
an offer while the sponsor's gas would cost more than that; the executor estimates with a fee
that fits and refuses a fee above the payout as unprofitable.

A sponsored LP pays a fill reserved for it only if it signed a reserve intent for that order
and amount (kept in `LP_DATA/reserve-intents.json` with the intent's executor and nonce; one
intent admits one fill) and the fill's reserving transaction executed that intent: the
escrow's `IntentExecuted` log in the same transaction names us as signer, the intent's nonce,
and the fill's filler as executor (the named `LP_SPONSOR`, or anyone with `any`). A direct
`reserveFor` of the same order and amount, by anyone, is refused and does not use the intent
up (A9a). The fill must also be within `LP_MIN_FILL`, `LP_MAX_FILL` and `LP_MAX_EXPOSURE`.
Anything else is refused, logged and alerted. It signs no intent while its ZEC float or budget
can't cover the fill. Signed intents that nobody has used and whose deadline has not passed
count toward `LP_MAX_EXPOSURE` like live fills, for reserving, for the published quote and for
paying a sponsored fill (A9a): any executor may still turn them into fills we must pay. A paid
fill is given up only after two definite "not found" answers past expiry, never on an RPC
error. With `SOCKS_PROXY` set, loopback URLs and unix sockets go direct and everything else
goes through the proxy; a dead proxy is an error, never a direct connection.

## Multi-source watching (an internal record)

The watcher can read **several Zcash and EVM sources** and treats a disagreement between them as
grounds to challenge. It follows the same spec as the second, independent watcher client
(`watchers/p00r-watch-py`), and the two clients are checked against the same vectors
(`watchers/vectors/cross_client.py`).

| env | meaning |
|---|---|
| `ZEBRA_RPCS` | Zcash JSON-RPC sources, comma-separated. The first is also the wallet's node. Default: `ZEBRA_RPC` alone |
| `ZCASH_MIN_AGREE` | how many must agree (default 2 with two or more sources) |
| `ZCASH_POW` | `auto` (default: verify Equihash and target when block 0 is the mainnet or testnet genesis), `verify`, `skip` |
| `ZCASH_POW_LIMIT` | hex target limit. Set it on the public testnet and on p00rpriv, which share the testnet genesis |
| `EVM_RPCS`, `EVM_MIN_AGREE`, `EVM_MAX_LAG` | EVM sources (the first is the primary), quorum (default 2), stale lag in blocks (default 64) |
| `DEADLINE_MARGIN` | F2: sources still unavailable this many seconds before a challenge deadline make the item false (default a quarter of the window) |
| `SOURCE_TIMEOUT_SECS` | E2e: with two or more sources, each is asked at the same time and may take this long to answer one read (default 8) |
| `RPC_BACKOFF_SECS` | a source that failed without the node answering (HTTP 403/429/5xx, a reply that is not JSON-RPC, a refused or timed-out Tor exit) rests this long (default 45): single-source reads and sends go to the next `EVM_RPCS` source meanwhile, the same signed bytes for a send. Its next request uses a fresh Tor circuit (embedded bridge). Agreement reads (heads, the successor follower, pinned views) still ask every source at once, and while fewer than `EVM_MIN_AGREE` answered they ask the failed sources (and those whose head is unknown) again, up to two more passes, each on a fresh circuit |

A round reads every live checkpoint and claimed fill at once (up to 8 reads in flight), and an
item that can't be read or judged waits for the next round without holding up the others (E2e;
before, one read that no source answered failed the whole round). An unread item is never
judged true; near its deadline, sources still unavailable make it false (F2) as before.

What changed for every watcher, even with one source:

- **Raw headers.** It reads them (`getblockheader` with verbose false) and checks each hash
  itself (H1), along with Equihash (200,9), the target and the links (C5). zebrad's verbose
  answers aren't trusted.
- **Two claim checks.** A2: the statement's fill binding is recomputed from the fill. T7: a
  Lane T payment's tx must be in the agreed block at its height.

With several sources:

- **Zcash values** are taken by quorum. Values that disagree make the checkpoint or claim FALSE
  (`Q4`). Too few answers mean `WAIT`, which becomes FALSE near the deadline (F2).
- **EVM reads** are made at one pinned block per round: the `min_agree`-th highest head among
  the sources. A split counts a dispute, and the item is challenged.
- **Logs** are the union of every source's, and a source that leaves logs out raises an
  `ALARM source hiding logs`.
- **Signed transactions** go to every source.

Changed 2026-11-30 (review fixes; unit-tested with mocked chains, not yet in a local-fast run):

- **A claim's data must be the claim's** (SPEC A3). A `ClaimPosted` log is judged only if
  `keccak256(data)` is the fill's `dataHash` on the fill's lane. Otherwise: `ALARM claim log
  does not match`, and the watcher waits for the matching log (FALSE near the deadline, F2).
- **Not found is an answer, an error isn't** (SPEC T4). A Lane T claim is FALSE for a missing
  transaction only when the sources themselves say so (JSON-RPC code -5). A timeout, another
  error or an unreadable block is `WAIT`.
- **Claim verdicts are cached per claim**: (fill id, `postedAt`, `paymentTag`, `dataHash`).
- **A failed round keeps the watcher's state** (verdicts, scan position, commitments). The
  round is logged as failed and the next one runs.
- **Successor light clients** (SPEC §7.2, proposed). The watcher, the poster and `Lp::claim`
  read `successorCount()` and `successor(k)` from the root's storage, each with `EVM_MIN_AGREE`
  equal answers, never from the `SuccessorSpawned` log. Sources that disagree raise `ALARM
  successor not followed` and nothing switches. The list only grows. Checkpoint ids in logs,
  verdicts and salts are global: `(generation << 56) | id`. The poster posts on the newest
  generation only. A claim is anchored on a checkpoint the escrow can read through the root
  (`isAnchorUsable`), and a claim the escrow dropped on retirement is posted again.
  Not converted yet: `prover`, `status`, `sweep`, the relay path and the reserve's `hPay`,
  which still read the root only.

## One process per data directory (`src/datalock.rs`)

The data directory (`LP_DATA`, default `lp-<NAME>` next to STATE) holds the payment store, the
intent book and the lock file `lock`. Every long-running role and `keyd` take an exclusive lock
on it (`flock`) and refuse to start if another process holds it ("refusing to start"; a restart
waits up to 5 s for its predecessor). Two workers with the same `NAME` or `LP_DATA` can't run
together. `open`, `intent` and `front-offer` take the lock if it is free; beside a running
worker they do their work and add no journal record (one log line says so). Every other
one-shot command reads only. On a read-only directory the worker warns and runs without the
lock.

The nonce book (`nonces.json`: the escrow nonces issued for offers and intents not yet used on
chain) is in the data directory too, and opens only under its lock (A9a): two processes with
their own copies would hand out the same nonce bit. So a command that signs with a nonce
(`intent`, `front-offer`, `open --gasless`) beside a running worker of the same name is
refused; let the running worker sign, or stop it first. `NONCES` still overrides the file's
path (the lock stays the data directory's). A book from before A9a (`nonces-<NAME>.json` next
to STATE) is read once and carried over.

The `equihash` crate (librustzcash, `=0.3.0`) is now a dependency of every build, without its
solver. The `miner` feature still adds the solver. Release binary on x86-64: default features 8,883,896 B (+75,520 B, +0.9%, vs `d1b66de`), `simwallet` 9,880,024 B (+68,448 B).
## Alerts (opt-in, `src/notify.rs`)

The worker can tell you on another device that it needs you: a claim or checkpoint of yours was
challenged, the respond window is running low, an answer failed or landed, a catch was made,
the worker is lagging or went silent, its data sources disagree, or a fill above the backup
threshold has no recovery-kit backup. Being offline when challenged is what loses honest claims
(`an internal record` §7). The channel comparison is
`an internal record`.

**Off unless you configure a backend.** Messages reveal nothing. Every alert reads only
"p00rtal: action needed on your worker, deadline in N h." (or "news from your worker, no
action needed"). It carries no worker address or id, amount, txid, chain, fill id or worker
name, and never keys or openings. `NOTIFY_<B>_DETAIL=full` adds what and where, and is accepted
only on the end-to-end encrypted channels (Signal, SimpleX). It is ignored, with a warning, on
Telegram, ntfy, email, webhook and Matrix.

**Which worker? Use a local alias, not the worker id.** `NOTIFY_ALIAS=phone-2` makes alerts read
"p00rtal (phone-2): action needed …". Pick a label that means something only to you. The
worker refuses aliases that look like an address or an id (`0x…`, long hex, 5+ digits, Zcash
prefixes).
- The on-chain worker address is never sent: in a Telegram, email or ntfy message it would tie
  that account to the worker's address for the provider and anyone it shares with.
- Check the details yourself, on your machine with `p00r-worker status`, or in the explorer.
- The cost is one extra step (open `status`) in exchange for an alert that links nothing.

**Timing leaks on any channel:** an alert seconds after an on-chain challenge links your chat
account to your worker's address for whoever reads that channel. Use SimpleX, Signal or a
self-hosted server where that matters.

**Secrets** (tokens, topic and webhook URLs) come from the environment or from `NAME_FILE`
(e.g. `NOTIFY_TELEGRAM_TOKEN_FILE=secrets/telegram-token`, mode 0600, under the gitignored
`secrets/`). They are never logged or printed. Prefer `_FILE`: the environment is visible to
other processes of your user. Remote backends send over the worker's Nym/Tor route; Signal and
SimpleX are reached only on loopback. After setup, run `p00r-worker notify-test`: it sends one
test alert per backend and prints `ok` or `FAILED (HTTP 401)`, never a secret.

**Prefer the loopback backends (SimpleX, Signal).** The worker's TLS client offers X25519 only
(post-quantum switch at the invite-only beta, option B), and an onion is Tor's classical ntor. So
the remote backends send a secret over a classical key exchange that a recording made today could
open later: ntfy's topic URL, token and e-mail address, the webhook URL and token, Telegram's bot
token (in the URL path), Matrix's access token, and the heartbeat URL and token. The worker names
those backends in one start-up `WARNING` line (names only, never values; PQ-G14a, W6). SimpleX and
Signal talk to a local client on loopback, so nothing secret leaves the box over classical TLS.
Every backend stays available; if you keep a remote one, rotate its secrets.

| Backend | Who reads your alerts | Set |
|---|---|---|
| ntfy (easiest; sends a secret over classical TLS) | the ntfy server; on ntfy.sh also Google for the Play app | `NOTIFY_NTFY_URL`, opt. `NOTIFY_NTFY_TOKEN`, `NOTIFY_NTFY_FIREBASE=no` |
| email (through ntfy) | the ntfy server, its mail relay and **your mail provider** (Proton recommended) | `NOTIFY_NTFY_EMAIL` (with `NOTIFY_NTFY_URL`) |
| SimpleX (recommended default) | only you (E2EE, no identifiers) | `NOTIFY_SIMPLEX_WS`, `NOTIFY_SIMPLEX_TO` |
| Signal | only you (E2EE); Signal knows both phone numbers | `NOTIFY_SIGNAL_URL`, `NOTIFY_SIGNAL_TO`, opt. `NOTIFY_SIGNAL_ACCOUNT` |
| Matrix | **your homeserver** (sent unencrypted) | `NOTIFY_MATRIX_URL`, `NOTIFY_MATRIX_ROOM`, `NOTIFY_MATRIX_TOKEN` |
| (all) | | opt. `NOTIFY_ALIAS` (a local label) |
| webhook | the receiving service | `NOTIFY_WEBHOOK_URL`, opt. `NOTIFY_WEBHOOK_TOKEN` (bearer) |
| Telegram | **Telegram reads every alert** and knows your phone number | `NOTIFY_TELEGRAM_TOKEN`, `NOTIFY_TELEGRAM_CHAT` |

Step by step:

1. **ntfy.**
   - Best: self-host (`ntfy serve` behind HTTPS on 443, so it passes a Nym exit) with access control; create a token (`ntfy token add`).
   - Or use ntfy.sh with a long random topic (`openssl rand -hex 16`). It then reads your alerts, and anyone who guesses the topic can too.
   - On Android, install the F-Droid build (no Google), subscribe to the topic, and turn on *instant delivery* (it survives Doze; allow it to ignore battery optimisation).
   - Set `NOTIFY_NTFY_URL=https://your.host/your-topic` (as `NOTIFY_NTFY_URL_FILE` if the topic is secret) and `NOTIFY_NTFY_TOKEN_FILE=secrets/ntfy-token`.
   - On ntfy.sh, add `NOTIFY_NTFY_FIREBASE=no` if no subscriber uses the Play build.
   - **Email:** add `NOTIFY_NTFY_EMAIL=<your address>` (as `_FILE` if you like): the ntfy server
     also mails each alert (its `Email:` header). A self-hosted server needs its `smtp-sender-*`
     settings; ntfy.sh rate-limits email.
     - The ntfy server, its SMTP relay and your mail provider can all read the alert.
     - Proton is recommended because it stores incoming mail encrypted, but it still reads it on
       arrival: this is not end-to-end encryption.
     - The worker has no SMTP client of its own: SMTP over Nym/Tor needs a raw-TCP SOCKS path that
       the worker doesn't have, and providers often refuse Tor exits.
2. **SimpleX.**
   - On the worker's machine, run the CLI as a local server: `simplex-chat -p 5225 -x` (`-x`: over Tor).
   - In it, create an address (`/ad`) and connect to it from the SimpleX app on your phone; accept the contact, and note its display name (e.g. `alice`).
   - Set `NOTIFY_SIMPLEX_WS=ws://127.0.0.1:5225` and `NOTIFY_SIMPLEX_TO=@alice` (or `#group`).
   - The CLI's WebSocket has no authentication and binds to localhost: don't run it on a shared machine.
   - On Android, set SimpleX notifications to *instant* and exempt it from battery optimisation.
3. **Signal.**
   - Install signal-cli (unofficial, GPLv3, Java 25+). Link it to an existing account (`signal-cli link`) or register a separate number for it.
   - Run `signal-cli daemon --http 127.0.0.1:8080`.
   - Set `NOTIFY_SIGNAL_URL=http://127.0.0.1:8080` and `NOTIFY_SIGNAL_TO=+<your number>` (or `u:username.01`). With a multi-account daemon, also set `NOTIFY_SIGNAL_ACCOUNT`.
   - Signal sees both numbers, not the content.
   - Signal and SimpleX are the only channels where `NOTIFY_SIGNAL_DETAIL=full` / `NOTIFY_SIMPLEX_DETAIL=full` are accepted (fill or checkpoint number, chain, NAME).
4. **Matrix.**
   - Use a homeserver you run (Synapse, continuwuity), a bot account and an **unencrypted** room with you in it.
   - Set `NOTIFY_MATRIX_URL=https://hs.example`, `NOTIFY_MATRIX_ROOM=!id:hs.example` and `NOTIFY_MATRIX_TOKEN_FILE=secrets/matrix-token`.
   - The alerts are not end-to-end encrypted (pantalaimon, the E2EE proxy, was archived in 2026-04), so the homeserver reads them.
5. **Webhook.**
   - `NOTIFY_WEBHOOK_URL_FILE=secrets/webhook-url` gets `POST {"source":"p00rtal","level":"urgent|attention|info","text":"…"}`, plus `Authorization: Bearer` from `NOTIFY_WEBHOOK_TOKEN`.
   - Slack and Mattermost read `text`; Discord needs a bridge (it wants `content`).
6. **Telegram** (convenient, not private).
   - Create a bot with @BotFather, open a chat with it and press Start.
   - Get your chat id from `https://api.telegram.org/bot<token>/getUpdates`, in a browser, not in a shared terminal.
   - Set `NOTIFY_TELEGRAM_TOKEN_FILE=secrets/telegram-token` and `NOTIFY_TELEGRAM_CHAT=<id>`.
   - Bot chats are not end-to-end encrypted: Telegram stores and can read every alert, and your account is tied to a phone number. The worker never sends detail there, and never the worker id (use `NOTIFY_ALIAS`).

**When the worker itself is down**, it can't alert. Set `NOTIFY_HEARTBEAT_URL` (+ `NOTIFY_HEARTBEAT_TOKEN`, `NOTIFY_HEARTBEAT_SECS`, default 300): the worker POSTs `{"token":…}` there while it still reads the chain. Point it at one of these:
- a self-hosted Healthchecks check, which alerts when pings stop;
- `p00r-worker notify-watch` on your **second device**. Set `HEARTBEAT_LISTEN=127.0.0.1:8650` behind an onion service, the same `HEARTBEAT_TOKEN`, `HEARTBEAT_MAX_SILENCE` (default 900 s) and that device's own `NOTIFY_*` backend. It alerts when heartbeats stop and again when they're back.

The worker also alerts on its own when it has had no chain read for `NOTIFY_STALL_SECS` (900), or reads a head older than `NOTIFY_LAG_SECS` (900).

Limits: one background thread, so a role never waits on an alert. Each event is sent once. Failed sends retry `NOTIFY_RETRIES` (5) times from `NOTIFY_RETRY_SECS` (10, doubling, at most 300 s) until the deadline. There are at most `NOTIFY_MAX_PER_HOUR` (20) alerts per backend; the rest are counted in the next one. `NOTIFY_LOW_SECS` sets the "running low" mark (default: a quarter of respond + late).

**Repeated SSH login failures (`src/sshwatch.rs`, drill K2).** `install.sh --harden` runs `p00r-sshwatch.service` as root every 5 minutes. It pipes the last hour of sshd's journal into `p00r-worker sshwatch FILE`, which counts the failed logins and writes only the count, the window and the time (`/run/p00r-sshwatch/failures.json`). No address, user name, port or key fingerprint is kept ([no IP records](../../docs/POLICY-no-ip-records-v0.1.md)). The alert thread reads that file (`SSHWATCH_FILE`) and, when the count reaches `SSH_FAIL_ALERT` (default 20 in the hour), sends one "repeated SSH login failures" alert per window; `sshwatch --check` sends it at once.

**Binary size** (release, `opt-level = "z"`, LTO, stripped; 50 MB limit):

| Build | Before | With alerts | Delta |
|---|---|---|---|
| default (phone: `privacy`, `miner`) | 8,808,376 B | 8,882,232 B | +73,856 B (+0.8%) |
| `simwallet` (the sim, LP wallet) | 9,811,640 B | 9,880,888 B | +69,248 B (+0.7%) |

Measured 2026-11-24 on x86_64 Linux (rustc 1.99.1), both builds from the same tree. No crate was added (`Cargo.lock` unchanged).

## Our private Zcash chain (`ZCASH_NETWORK=p00rpriv`, B2d)

p00rpriv (`infra/zcash-private/`) is a Zebra configured testnet with every upgrade through NU7
at height 2. With `ZCASH_NETWORK=testnet` the worker would use the public testnet's heights
(NU7 at 4,465,026), so at p00rpriv's heights it would build pre-Overwinter transactions that
the node refuses. `ZCASH_NETWORK=p00rpriv` (alias `private`) signs for our chain:

| Variable | Default | Meaning |
|---|---|---|
| `ZCASH_HEIGHTS_FILE` | none (required with `p00rpriv`) | The upgrade heights: the faucet's own config (`zec.activation_heights`) or any JSON with a top-level `activation_heights`. One parser for both (`p00r_faucet::heights`), so the faucet and the worker can't drift apart. |

Keys, addresses (`tm…`, `utest1…`), the `zseed-v1` derivation (coin type 1) and the node's
`getblockchaininfo.chain` ("test") are the testnet's. When the wallet opens, the node's
`consensus.nextblock` branch id must be the one these heights give at the next height;
otherwise the worker refuses to start and names `ZCASH_HEIGHTS_FILE`.

**Moving mined coins to an LP.** A miner's coinbase is an Ironwood note to its unified address
(`infra/zcash-private/README.md`, fund flow). With `--features zsync`, `zsweep --to <LP t-address>
--spendable` (ZCASH_NETWORK=p00rpriv, the mining key as `ZCASH_KEY_FILE`, two light servers in
`ZCASH_LIGHT_SERVERS`) deshields the notes that are spendable now into one transparent output, at
the exact ZIP 317 fee. `--spendable` exists because a key that keeps mining always holds
coinbase notes younger than 100 blocks (zcash_client_sqlite does not select them), so the retire
sweep, which moves every note or nothing, would never run. It can't be combined with
`--retire`. A sweep has one recipient: fund several LPs with one sweep each, from separate
mining keys, or sweep to one LP and pay the others from its t-address. Not yet run on the real
chain (zcash-private open point 5): the tests cover the parts (branch, proposal target,
arguments) against mocks.

## The end of the demo's run (`RUN_ENDS_AT`, `src/runend.rs`)

Roadmap A12e, DECISIONS 2026-12-01. Stage: local testing. On the Base test network the dispute verifier is the attested one (`PreBetaAttestedVerifier`). It answers disputes only until its `expiresAt`, and after that every open challenge wins, true statements included. So the house stops starting new work `VERIFIER_RUN` (30 days) after the deploy, by itself:

| Role | From `RUN_ENDS_AT` on |
|---|---|
| `user` (the activity bot, also as `house`'s `user`) | opens no new offers and funds no header pool; it still expires abandoned fills and reclaims its expired offers |
| `lp` | reserves no new fills and publishes no quote; fills already reserved are paid, claimed, answered and settled |
| `adversary` (the drill) | posts nothing false: no forged or stalling checkpoint, grief challenge, reserve, false claim or replay; it still finalizes and sweeps what it holds |
| `poster`, `watcher`, `prover` (the attesters), `pool-relayer`, every other role | unchanged: they run until every open fill and challenge has settled |

- **Required on the Base test network** (roadmap F22). On chain 84532 `user` and `lp` (also as `house` roles) refuse to start without the setting.
- **The setting.** `RUN_ENDS_AT`, unix seconds, from the environment, else the deployment file's `runEndsAt` (STATE). The faucet reads the same setting (`infra/faucet/README.md`). `infra/evm-private/basetest.sh` writes it as the escrow's block time + `VERIFIER_RUN`, and refuses one whose last dispute (+ `CHALLENGE_WINDOW` + max(`RESPOND_WINDOW` + `LATE_RESPOND_WINDOW`, `CONFLICT_WINDOW`)) would pass the verifier's `expiresAt`. Unset: no end (the sim, local chains).
- **The clock** is the chain's: the latest block's timestamp, the one `expiresAt` is compared with.
- **Log.** One line at the switch (`run over: the demo's run ended at RUN_ENDS_AT=…: the activity bot opens no new offers; what is in flight still settles`). One warning `RUN_END_WARN_HOURS` (default 24; 0: none) before it.

## Running it on a VPS

[an internal record](../../docs/TUTORIAL-vps-worker-v0.1.md) is the step-by-step guide from a fresh Ubuntu 24.04 VPS: hardening, the signed installer (`scripts/vps`), several data sources (above), the second client, alerts (above) with secrets under `/etc/p00r/secrets/`, `sudo p00r-run status`, backups, upgrades and uninstalling. Your own settings go in `/etc/p00r/worker.local.env`, which a re-install keeps. Tested in local testing only, in containers. Managing workers from the Android app is designed in [an internal record](../../docs/DESIGN-remote-management-v0.1.md) (design only).

## Owner's limits on an LP (`src/limits.rs`)

These follow [an internal record](../../docs/DESIGN-worker-key-isolation-v0.2.md). Status: local testing. The testnet defaults apply off the regtest sim, which keeps its old behaviour.

| Setting | Default (testnet) | What it does |
|---|---|---|
| `LP_FUND_CAP` (zat) | 100,000,000 (1 ZEC) | The most ZEC the worker keeps. Live fills never exceed it (it caps `LP_MAX_EXPOSURE`). The worker refuses to start above 1,000,000,000 (10 ZEC). |
| `OWNER_ZEC_ADDRESS` | unset | Where confirmed ZEC above the cap goes. It sends one sweep at a time, and only when the excess is at least `LP_FUND_SWEEP_MIN` (1,000,000 zat). Unset, the excess is only reported. **Give a unified address:** its Ironwood (shielded) receiver is used whenever it has one. A t-address links every sweep from this worker to the owner in public, and the worker warns at startup when it gets one. |
| `LP_MIN_FILL` (zat) | 10,000,000 (0.1 ZEC) | No fill below it. |
| `LP_MAX_FILL` (zat) | 50,000,000 (0.5 ZEC); 5,000,000 on the regtest sim | No fill above it. The escrow's `fillCap` caps it. |
| `LP_MAX_EXPOSURE` (zat) | the fund cap | The most ZEC in unpaid and unclaimed fills at once. |
| the order of the four | | `LP_MIN_FILL` ≤ `LP_MAX_FILL` ≤ `LP_MAX_EXPOSURE` ≤ `LP_FUND_CAP`, or `lp` (and `keyd` with `KEYD_VERIFY=1`) refuses to start and names the two out of order. A `fillCap` below `LP_MIN_FILL` is not such an error: the LP logs it once, fills nothing and keeps running. `LP_MAX_FILL` and `fillCap` are read at start: restart the LP after governance changes `fillCap`. |
| `LP_BENEFICIARY` with `LP_ZZEC_RESERVE` (tzat) | 2 × the zZEC fill bond of `LP_MAX_FILL` + 1,400,000 | The hot key reserves fills for itself until it holds the reserve in zZEC (balance plus credit), then for `LP_BENEFICIARY`. Its zZEC credits come back to the key while it is short. zZEC above the reserve is sent to `LP_BENEFICIARY` once it is at least `LP_ZZEC_SWEEP_MIN` (1,000,000). |
| `LP_REPLICA_DIR` | unset | Each payment record (`paid-<fill>.p00rk`) and each claim kit (`fill-<id>.p00rk`), both sealed under `KITS_KEY` (keep a copy of that key with the owner: `replica-open DIR FILL` opens them), is written here (mode 0640) when it is made; both go 4 days after the fill is done. Point it at storage off the box, so a dead box's fills can still be claimed and answered (`respondClaim` is open to anyone). |
| `DRAIN_FILE` | `drain` next to STATE | `p00r-worker drain` raises the flag and `drain --off` clears it. `drain --until-reboot` raises it for this boot only (it records the boot id), so the worker reserves again after the reboot. While the flag is up, the LP reserves nothing new and finishes what is in flight. |

**`p00r-worker inflight [--wait SECS]`** lists what the hot key must still do before a deadline (`due`: a payment or claim before hPay, a challenged claim's response, a challenged checkpoint's defence, pending transactions). It also lists the bonds that only wait for time (`held`). It exits 3 while anything is due and 0 once nothing is. With `--wait`, it rechecks until nothing is due or the time runs out. A deferred update reboot is `drain --until-reboot`, then `inflight --wait 21600`, then the reboot only if that exits 0; otherwise `drain --off` and an alert. The `scripts/vps` `--harden` gate runs this sequence.

**Split roles (`SPLIT_VERIFY`).** The Zcash key stays on the owner's PC, which pays, and the VPS reserves and claims without any Zcash key:

- **On the VPS:** `SPLIT_CLAIMANT=1`. It reserves only for `LP_BENEFICIARY`, and only while the payer's heartbeat (`LP_REPLICA_DIR/payer.json`, fresher than `SPLIT_PAYER_MAX_AGE`, 180 s) covers the fill. It claims with the payer's kit once that kit holds against its own view.
- **On the PC:** `SPLIT_VERIFY=0x<the VPS's address>`. It reserves nothing. It pays a fill only after reading it from every `EVM_RPCS` source (two at least) and finding all of the following:
  - the sources agree;
  - the filler is the VPS;
  - the beneficiary is `LP_BENEFICIARY`;
  - the fill is reserved and unclaimed;
  - the amount is between `LP_MIN_FILL` and `LP_MAX_FILL`;
  - hPay is still ahead.

  It waits on a split between the sources, or on a source that is down, and refuses anything else for good. A stolen VPS key can then reserve fills, but it cannot get them paid to itself.

`LP_REPLICA_DIR` carries the heartbeat and the kits between the two machines. Syncing it (over the owner's tunnel) is the owner's setup, not the worker's. In local tests both point at one directory.

## Worker keys: the key agent and the key formats (`src/keyd.rs`)

These follow [pairing v0.3](../../docs/DESIGN-android-app-and-pairing-v0.3.md). Status: local testing. The defaults are the founder's decision (DECISIONS 2026-11-26, "The worker key defaults"); each stays a one-line setting.

**The key formats:**
- **(a′) account keys.** `p00r-acct-v1` is one ZIP 32 account of the app's dedicated seed. It lives only in the key agent's memory. It is never read from a file, and the worker never sees the seed.
- **(b) the worker's own key.** `zkeygen PATH --sealed SECRET_OUT` makes an encrypted key file (`zsealed-v1`). Its random 256-bit unlock secret (`zsecret-v1`) goes to the client, and the box forgets it. `zseal PLAIN SEALED SECRET_OUT` encrypts an existing plaintext key file.
- **The viewing key.** `zaddr ufvk PATH|agent` prints the unified full viewing key, which the client watches the account with (the tripwire).
- **The sealed backup.** `zbackup SEALED` prints the `p00r-backup-v1` object for the phone. It holds no secret: it is the encrypted file as it is.

**The agent, `p00r-worker keyd`.** It listens on `KEYD_SOCKET`. It locks its memory when `RLIMIT_MEMLOCK` is unlimited, and with `KEYD_REQUIRE_MLOCK=1` it refuses to start otherwise. It is never dumpable.
- **Its lease.** The lease is 2 h to 30 days, 24 h when the client names none. In auto mode (the default) the client renews it while online and the owner re-approves every 30 days; in manual mode every renewal is the owner's. Order processing stays automatic: the owner acts only on an unannounced reboot and the 30-day re-approval.
- **Its other settings:** `KEYD_REBOOT_RULE` (default `announced`), `KEYD_TRIP_WIPES` (default `float`) and `KEYD_VERIFY` (default `1`). The settings table is in pairing v0.3 §3.3.
- **With `KEYD_VERIFY=1`** the agent runs the split payer itself (`SPLIT_VERIFY` set to the worker's address). A worker `lp` that has `ZCASH_KEY_AGENT` set and reads the same `KEYD_VERIFY=1` runs as the claimant (`SPLIT_CLAIMANT=1`) with no Zcash key. Both read one `keyd.env`, so the switch is one line.
- **With `KEYD_VERIFY=0`** the LP takes the key from `ZCASH_KEY_AGENT`.
- **`KEYD_PINS`** (with `KEYD_VERIFY=1`): the deployments the agent may pay for, as `<chain id>:<escrow>:<light client>:<zZEC token>`, comma-separated, one per chain. The agent's payer reads its deployment from `STATE`, which the worker's user can replace, so the agent refuses to start its payer when that file or the chain names anything else. The installer writes it to the root-owned `/etc/p00r/keyd.pins.env`. Unset, the agent refuses to start, except on the regtest sim.
- **Retiring a box** (`install.sh --retire`): `zsweep --to ADDRESS --retire` waits until its transactions have `ZCASH_MIN_CONF` confirmations and the key reads empty (`ZSWEEP_CONFIRM_SECS`, default 3 h). `sweep-gas --to 0xADDRESS [--retire]` first sends the hot key's zZEC to `LP_BENEFICIARY` (else to `--to`), refuses to move the ETH while any zZEC is left, and with `--retire` checks that both read zero afterwards. With `--retire` a dry run exits 4, not 0: a key is shredded only after exit 0.
- **Test and recovery commands.** `zacct SEED_FILE N OUT` derives account N's `p00r-acct-v1` keys from a dedicated seed, standing in for the app in local tests and drills. `zunseal SEALED PLAIN` (with `ZCASH_UNLOCK_FILE`) undoes `zseal`, for `install.sh --unharden`.

**In both cases:**
- the LP stops reserving `LEASE_DRAIN_LEAD` (1 h) before the lease ends;
- it drops the key when the agent holds none;
- it keeps claiming.

**The claim key, E2** (the client sends it): `KEYSTORE_PASSWORD_FROM=agent` reads the keystore password from the agent's `claim` slot.

**The simulated client.** `keyctl put|renew|revoke|trip|status` stands in for the phone in local tests. `reboot-notice` is the drained-reboot gate's last step.

## Split spend authority (feature `cosign`, `src/cosign.rs`)

A prototype of the VPS LP's signing setup, decided on 2026-11-29 ([the live-root model](../../docs/MODEL-live-root-drain-v0.2.md) v0.2; local testing). It is off in every default build and talks to no network. A phone mini-LP does not use it: it signs alone with its own small float. A single VPS with the phone as watcher stays available as the simple option.

- **The float is an Ironwood address** whose spend authorizing key exists only as 2-of-3 FROST shares (ZIP 312, re-randomized RedPallas) on the box, a **standby** (a second always-on worker: the owner's other LP box or a second VPS) and the owner's phone. One share can't sign. Box + standby is the normal path; the phone signs only when one of them is down, and for recovery.
- **The box builds each payment as a PCZT.** FROST's randomizer is the spend's `alpha`. The aggregate passes orchard's check against `rk`; then come the proof, the binding signature and a v6 transaction that `BatchValidator` accepts.
- **Each co-signer checks the PCZT itself** against its own view of the fill:
  - the receiver, amount and memo binding;
  - change only to the float, and every output readable with the float's OVK;
  - ZIP 317's fee;
  - the expiry against `hPay`;
  - reserved, our filler, `LP_BENEFICIARY`, the limits, once per fill;
  - the outstanding cap, and not tripped by a withheld claim.

  Nonces stay in memory and are used once. Sweeps pay only the owner's address set at pairing.
- **Failover** (`Failover`): the standby coordinates once the box's heartbeats stop for τ. Each signer records the sighash it signed per fill (durably with `Signer::with_log`: append-only, fsynced before a share leaves) and refuses any other transaction for that fill, so with two coordinators a fill is paid at most once; it re-signs the same transaction, so the standby can finish a payment the box started. A sweep can be pre-signed with expiry 0; a payment with expiry 0 is refused.
- **To run it:**
  - `cargo test --locked --features cosign cosign`: a 2-of-3 payment, a sweep without the box, one share, a forged share, each refusal, single-use nonces, the trip and the cap, the failover, the standby finishing a payment with no fill paid twice, a restarted signer's record, and a pre-signed sweep;
  - `p00r-worker cosign-demo`: one payment and one sweep in-process, with timings.
- **Not built yet:**
  - the wire format and the onion channel;
  - the co-signer's RPC reads;
  - the float's note scanning and witnesses;
  - the payer's switch-over;
  - the DKG;
  - more than one real spend per payment.
- **Unaudited:** re-randomized FROST and reddsa 0.5.2's RedPallas ciphersuite. Both need an audit before mainnet.

## The demo's pool relayer and fold keeper (`pool-relayer`, `fold-keeper`, `src/poolrelay.rs`)

Stage: local testing. Visitors of the demo use the shielded private pool on the Base test
network (spec v0.11.1 items 122 and 123: `PrivatePoolLazyRoot` with `DepositRelay`, deployed by
`contracts/script/private/DeployDemoPool.s.sol`) and hold no ETH for it, so the house relays
their pool transactions and folds the pool. Two roles, each on one thread and **its own key**
(DECISIONS 2026-11-30, F18 #5), so the keeper's gas never competes with relaying:
`p00r-worker pool-relayer` relays and sends the pUSD claim; `p00r-worker fold-keeper` folds.
Each needs `EVM_RPC` and its hot key (`KEYSTORE`, or a dev `ACCOUNT` on anvil), no deployment
file. Each holds its data directory's lock (`NAME`, default `pool-relayer` or `fold-keeper`;
`LP_DATA`) and refuses every known mainnet chain id. The relayer refuses `FOLD_EVERY_SECS`
(above 0) and the keeper refuses `POOLRELAY_LISTEN`, so one process never does both.

**The relay endpoint.** `POST /v1/pool/relay` with `{"v":1,"code":"…","to":"0x…","data":"0x…"}`,
where `data` is the exact calldata of `transact` (to a pool of `POOLRELAY_POOLS`) or of
`DepositRelay.depositFor` (to `POOLRELAY_DEPOSIT_RELAY`, for a visitor's first deposit, with the
owner's EIP-712 `Deposit` signature and the token's permit). It listens on loopback or a unix
socket only; the web box proxies it. Answers: 200 `{"ok":true,"tx":…,"tag":…}`, 400
`{"error":…,"tag":…}`, 429 when the code is over its limit.

Before it sends anything it checks, and refuses with a code:

| Check | Refusal |
|---|---|
| the code: 4 to 64 of `[A-Za-z0-9_-]`, its hash listed in `POOLRELAY_CODES_FILE` when set, under `POOLRELAY_CODE_MAX` requests per `POOLRELAY_CODE_WINDOW` | `bad_code`, `rate_limited` |
| a deposit's code is linked to the first deposit's owner key (in memory only, DECISIONS 2026-11-30 F12) | `code_key_mismatch` |
| the time window: `validAfter` reached, `deadline` at least `POOLRELAY_DEADLINE_LEAD` s after the latest block | `outside_window` |
| `executor` is this relayer (an open executor is refused: anyone could land it first) | `not_named_relayer` |
| `transact`: the root is still in the pool's ring of 256 recent roots; neither nullifier is spent | `stale_root`, `nullifier_spent` |
| `depositFor`: the owner's signature over the relay's digest; the owner's nonce unused | `bad_signature`, `nonce_used` |
| the wei we would attach (`gasDrop + foldTip`) is at most `POOLRELAY_MAX_VALUE` | `value_too_high` |
| a simulated `eth_call` of the exact transaction from our address | `simulation_failed` |
| the fee covers `eth_estimateGas` x the max fee per gas we would pay, plus the attached wei, at the token's `POOLRELAY_PRICES` rate and `POOLRELAY_MARGIN_BPS` | `underpaid_fee`, `no_price` |

The fee is in the pool's own asset (the slot `feeSlot` of `transact`, the deposited token of
`depositFor`), so each token needs a rate: its base units per 1 ETH. The demo's assets have no
value; the rates are the demo's labels (1 pETH = 1,680 pUSD, 1 pBTC = 100,000 pUSD, per
`DeployTestAssets.s.sol`), for example `pUSD=1680000000` (6 decimals), `pETH=1000000000000000000`,
`pBTC=1680000` (8 decimals). Test zZEC needs a rate the founder sets (an open question).

**The codes** (F18 #2) come from the faucet's code service: with `relay_codes` in its config
(`infra/faucet/README.md`), every code issued with a `user` slot is added to a file of code
hashes, `SHA-256("p00r-faucet/v1 code" || code)`, the hash the faucet's invite store keeps,
one lowercase hex hash a line. `POOLRELAY_CODES_FILE` points at that file. The relayer reads it
at start (a missing, unreadable or malformed list, such as one of plain codes, refuses the
start) and again whenever its time or size changes; a bad rewrite keeps the last good list. The
faucet replaces the file whole (locked, written to a temporary file, synced, renamed), so a read
never sees a part. The relayer never holds a code, only the hash it compares.

**The pUSD claim** (roadmap B4a; DECISIONS 2026-11-30, F12). After a visitor's round trip, the
tab sends `{"v":1,"code":"…","claim":"0xKEY","sig":"0x…"}` to the same endpoint: the demo
key's EIP-191 `personal_sign` over three lines,

```text
p00rtal demo: claim test pUSD (no value)
relayer: 0x<this relayer's address, lowercase>
code: <the code's hash, 64 lowercase hex>
```

and the relayer sends `TestAsset.mint(KEY, POOLRELAY_CLAIM_AMOUNT)` (1,000 pUSD) from the
**minter key**, once. A round trip is read from the escrow's events, at least
`POOLRELAY_CLAIM_CONFS` blocks deep:

| Leg | Events | In words |
|---|---|---|
| exit | `OrderOpened(orderId, order)` with `order.locker == KEY`, then `FillReserved(fillId, orderId, …)` and `FillSettled(fillId)` | an order the key opened was filled and settled: an LP paid it test ZEC and proved it |
| entry | `FillReserved(fillId, …, beneficiary == KEY, …)`, then `FillSettled(fillId)` | a fill paid out to the key settled: it paid test ZEC with our client (a sponsor's `reserveFor` and a front included) |

The two legs must be different fills; a fill released, voided or still pending counts for
nothing. The order of the legs does not matter. Then, in this order:

| Check | Refusal |
|---|---|
| claims are configured (`POOLRELAY_CLAIM_TOKEN`) | `claims_off` |
| `claim` is an address and `sig` is hex | `bad_claim` |
| `sig` recovers to `claim` over the message above | `bad_signature` |
| neither the code nor the key claimed in this process's life, and the key never received a mint of the token (its `Transfer` events from address 0, so a restart does not pay a key twice) | `already_claimed` |
| the code is not linked to another key (by a deposit or a claim; memory only) | `code_key_mismatch` |
| the key completed a round trip | `no_round_trip` |

The claim lives in the relayer because the code-to-key link already lives there, in memory
only (F12): the deposits link a code to its key, and a second process would need that link on
disk or on a socket. The relayer reads the escrow's history from `POOLRELAY_ESCROW_FROM` (set it
to the escrow's deploy block) once at start and then only the new blocks, in `LOG_CHUNK`
requests. At start it checks the token: its `minter` is the minter key, the minter key is not
the relay key, and the claim fits one `mint` call (`mintCap`; 1,000 pUSD is 10^9 of 10^12).
So **the pUSD minter is the relayer's minter key**: deploy the test assets with `MINTER` set to
it, and make the house's seed mints while the relayer is stopped (one sender per key).

**Logs** carry a random request tag, the kind (`transact`, `deposit` or `claim`) and the outcome code.
Never an address, a note, a nullifier, a code or an IP; the tag is returned to the caller, so a
visitor's report can be matched to a line. Codes, counts and code-to-key links live in the
process's memory only: a restart forgets them.

**Nonces.** Relays and claims are sent one at a time from one thread, each waiting for its
receipt, with the node's pending nonce; the data lock stops a second relayer on the same
directory. Give the relay key, the minter key and the keeper's key each to one process only:
another process sending from one would race its nonce.

**The fold keeper** (DECISIONS 2026-11-30, F13; its own key, F18 #5). `p00r-worker
fold-keeper` with its own `KEYSTORE` and `POOLRELAY_POOLS`. Fund its key for the folds alone
(the budget below; about 0.006 test ETH a month at the measured price). Every `FOLD_POLL_SECS`
(3; 15 before W7b) it reads each pool's `pendingLeaves()` and calls `foldRoot()` only where notes wait and a
fold is due (roadmap C2b): at once while the pool's fold credit lasts (one credit back every
`FOLD_EVERY_SECS`, at most `FOLD_BURST` kept), or when the oldest waiting note has waited
`FOLD_EVERY_SECS`. So a visitor alone waits one look per step, not a period (the 12 steps of
`web/app/run-pool.sh` in about 3 minutes, not 36), and a busy pool is still folded at most once a
period plus the burst: 480 + 11 folds a day at most (`tools/econ/foldpoll.py`). `FOLD_BURST=1` is
the plain rule "at once if the last fold is more than a period old". A failed or unaffordable
fold is tried again a period later, not at every look. A fold costs 27k to 68k gas;
the keeper prices it with `eth_estimateGas` x the max fee per gas and keeps a UTC-daily total
under `FOLD_BUDGET_ETH_DAY`. A fold that would cross it is not sent: `ALARM fold budget` and
the `FoldStalled` alert (Attention). Three failed folds in a row raise the same alert. Sizing:
at the most one fold every 180 s (480 a day) of 68k gas, a day is 32.6 M gas: 0.000196 ETH at
Base Sepolia's measured 0.006 gwei (`an internal record`), 0.00098 ETH at 5 times
that. The 0.001 ETH default covers the 5x day.

| Variable | Default | Meaning |
|---|---|---|
| `POOLRELAY_POOLS` | required | the pools it relays for and folds, comma-separated (the visitors' pool, then any comparison pools) |
| `POOLRELAY_DEPOSIT_RELAY` | unset (no deposits) | the `DepositRelay` |
| `POOLRELAY_LISTEN` | unset (keeper only) | `127.0.0.1:PORT`, `[::1]:PORT` or `unix:/path` (mode 0660); any other address is refused |
| `POOLRELAY_PRICES` | none | `TOKEN=UNITS_PER_ETH,…`; a fee in a token without a rate is refused |
| `POOLRELAY_MARGIN_BPS` | 2000 | margin over the gas cost |
| `POOLRELAY_MAX_VALUE` | 0 | the most ETH (decimal) a transaction may ask us to attach as `gasDrop + foldTip` |
| `POOLRELAY_DEADLINE_LEAD` | 30 | seconds a deadline must leave |
| `POOLRELAY_CODE_MAX`, `POOLRELAY_CODE_WINDOW` | 24, 86400 | requests per code per window (s) |
| `POOLRELAY_CODES_FILE` | unset (any well-formed code) | the faucet's list of code hashes (`relay_codes.file`), re-read when it changes |
| `POOLRELAY_CLAIM_TOKEN` | unset (claims off) | the token a claim mints (pUSD) |
| `POOLRELAY_ESCROW` | required with claims | the escrow whose events show a round trip |
| `POOLRELAY_ESCROW_FROM` | 0 | the first block read (the escrow's deploy block) |
| `POOLRELAY_CLAIM_AMOUNT` | 1000000000 | base units a claim mints (1,000 pUSD at 6 decimals); at most the token's `mintCap` |
| `POOLRELAY_CLAIM_CONFS` | 3 | events are read this many blocks below the latest |
| `POOLRELAY_MINTER_KEYSTORE` | required with claims | the minter key (the token's `minter`, not the relay key); its password in `POOLRELAY_MINTER_PASSWORD_FILE`, else `KEYSTORE_PASSWORD_FILE`. On anvil, `POOLRELAY_MINTER_ACCOUNT` (a dev account) instead |
| `FOLD_EVERY_SECS` | 180 (`fold-keeper`) | the keeper's period: one fold credit back per period; the relayer refuses a value above 0 |
| `FOLD_POLL_SECS` | 3 | how often the keeper reads `pendingLeaves()`; 1 to `FOLD_EVERY_SECS`. 3 since W7b (DECISIONS 2026-12-03): a fold wait of 2 to 3 s instead of 6 to 10, for 28,800 reads a day per pool instead of 5,760; no more folds and no more gas |
| `FOLD_BURST` | 12 | fold credits kept (one visitor's whole round); 1 or more |
| `FOLD_BUDGET_ETH_DAY` | 0.001 | the keeper's gas per UTC day |

`BUDGET_GAS_ETH` with `BUDGET_LEDGER` (src/budget.rs) also caps the relayer's whole gas, across
restarts, and `DRY_RUN=1` simulates every send. The role is not in the local-fast harness yet
(a follow-up). To try it by hand on anvil: deploy the pool (`DeployDemoPool`, with
`DEMO_POOL_VERIFIER` set to the test-only `MockPoolVerifier` for proofs you can't make), then
`POOLRELAY_POOLS=… POOLRELAY_DEPOSIT_RELAY=… POOLRELAY_LISTEN=127.0.0.1:8631
POOLRELAY_PRICES=… ACCOUNT=1 p00r-worker pool-relayer`, and beside it
`POOLRELAY_POOLS=… ACCOUNT=2 p00r-worker fold-keeper`. The anvil test below does the relaying
and folding from Rust; the claim is tested against a fake chain (`cargo test claim`).

## The demo's S0 swap desk (`swap-desk`, `src/swapdesk.rs`)

Roadmap B5b and B5c, stage gate L-22, [`DESIGN-house-quotes-v0.1.md`](../../docs/DESIGN-house-quotes-v0.1.md).
Stage: local testing. **A test-network desk only:** it prices from feeds or a configured test
price, refuses every mainnet chain id, and mainnet keeps the rule of no off-chain price oracle.
The assets it swaps (test zZEC, pUSD, pBTC, pETH) have no value.

The house quotes a pair; the visitor sends asset A to the house's pool address by an ordinary
private transfer (through `pool-relayer`); the desk finds its new note of A at that transfer's
leaves, by trial decryption in its own pool wallet, and sends B back by a private transfer it
proves itself and sends from its own key. Two transfers, not one atomic swap. A payment that
lands after the quote's expiry (120 s) is paid back in A. The house's pool wallet is
`pool-house` (`crates/p00r-pool-wasm`, `cargo build --release --bin pool-house`): the same Rust
wallet the visitor's tab runs, as a helper process over stdin and stdout, so the worker adds no
proving stack and no new crate.

**On the P2 split pool** (`PrivatePoolV2Split`, DECISIONS 2026-12-07; on 84532 the live p00l
`0x801df9e68aba0eae1c4d1ce432961aa209d73096`, deployed in block 68,520,384): a P2 spend is over
the 131,072-byte transaction limit and the pool refuses one-transaction `transact`, so the desk
pays in two parts from its own key, as the pool relayer does for visitors. The helper must prove
under configuration P2: build it with `cargo build --release --locked --bin pool-house --features
p00r-pool-stark/params-p2 --target-dir target/p2` (the feature `build.sh` takes with
`POOL_PARAMS=p2`); `open` answers its parameters and the desk refuses to start on the split pool
with a helper that is not P2. Each payout: the helper proves with `"split": true` and gives both
calls; the desk reads part 1's state (`part1State`), sends part 1, and on its receipt sends part
2 at once (tried twice within the lock). The pool locks the notes for `LOCK_BLOCKS` = 30 blocks,
about 6 s at 84532's 200 ms blocks; if part 2 missed it, the desk waits for the lock to pass,
calls the permissionless `clearExpired` and tries once more with a fresh proof. The visitor's
payment is read from part 2's receipt (the `Transacted` with the new leaves; the web app settles
with it); part 1's hash answers `not_a_transfer`. The demo swap's record names part 2 as
`payout` and part 1 as `payoutPart1`. A part 2 whose send gave no hash but whose nullifiers read
spent answers `payout_unconfirmed` and keeps the payment used (never paid twice): check the
pool's `Transacted` events for the house's payout before paying by hand.

`POST /v1/swap` with `{"v":1,"op":"quote","code","from","to","amountIn","payTo"}` or
`{"v":1,"op":"settle","code","quote","tx"}`; `GET /v1/swap/desk` and `GET /v1/swap/recent`
(the explorer's demo swaps: pair, amounts, spread, the house's payment; no code, no address).
Refusals: `stale_price`, `no_price`, `bad_price` (with the asset), `bad_pair`, `bad_amount`,
`bad_pay_to`, `too_small`, `too_large`, `day_limit`, `swaps_limit`, `quote_rate`,
`visitor_out_limit`, `desk_out_limit`, `house_short`, `unknown_quote`, `tx_not_found`,
`tx_failed`, `not_a_transfer`, `payment_not_found`, `payout_failed`; and since B5f
`sources_disagree` (with the asset), `payment_before_quote` and `store_failed`; on the split pool
`payout_unconfirmed`.

**Before 84532 (roadmap B5f).**
- **A second price source.** On chain 84532 the pETH and pBTC feeds are cross-checked against
  CoinGecko's keyless public API, read over the worker's read route (`PRIVACY=tor`: embedded
  Tor; or `SOCKS_PROXY`), one call a minute for both ids. The bound is the pair's spread (50
  bps, 100 with test zZEC; design §4): a wider disagreement refuses the quote. A read older
  than 120 s, or a price CoinGecko updated more than 300 s ago, does not count; the feed then
  prices alone and the quote marks the leg unchecked. CoinGecko's terms forbid storing,
  republishing or redistributing its data: the desk keeps only the latest parsed numbers in
  memory, never logs, stores or shows them, and a quote carries "Powered by CoinGecko". Off on
  every other chain.
- **The pool seed is encrypted.** `p00r-worker swap-seed PATH` writes a new seed in the hot
  key's keystore scheme (mode 0600); the desk opens it with the keystore password
  (`KEYSTORE_PASSWORD_FILE`, systemd's `keystore-password` credential, or the key agent with
  `KEYSTORE_PASSWORD_FROM=agent`). A plain `SWAPDESK_SEED_FILE` works on the local chains
  (31337, 31338) only.
- **Open quotes survive a restart.** `LP_DATA/swapdesk.p00rs` holds the open quotes, the
  payments already used, the day's counts and the explorer's demo swaps, sealed under the
  desk's hot key and bound to the chain and the pool, rewritten on every change. Each write
  drops quotes 4 days past their expiry and used payments a quote's life later. A store that
  does not open stops the desk: never delete it to get the desk running, because then a payment
  could be paid twice.

**Runbook: refund by hand.** For a visitor's payment that no quote will settle (its quote is
more than 4 days past expiry, or the store was lost), the house pays the note back in full, in
the asset it came in:
1. The visitor gives the transfer's hash and its pool address (`p00rpool1…`). Check that the
   transfer is to the house (the desk's `GET /v1/swap/desk` shows the house's address).
2. Stop the desk (one process holds the data directory), then run it once with the refund:
   `SWAPDESK_REFUND=0xTX:p00rpool1… p00r-worker swap-desk`, with the desk's usual environment.
   It finds the house's note among that transfer's two new leaves, pays it back by a private
   transfer, marks it used in the store, logs `refund by hand: … payout 0x…` and exits.
3. Start the desk again. A second refund of the same transfer is refused (`already_used`), and
   so is the refund of a payment a quote already settled.

**Runbook: a payment marked used but never paid.** The desk marks a payment used before it
sends the payout, so it can never pay twice. If the process dies in the few milliseconds
between the two, settle and refund both answer `already_used` and the visitor has no payout.
When a visitor reports `already_used` with nothing received, look up the transfer's settle in
the explorer's demo swaps and the house's pool history: if no payout follows the payment, pay
the visitor by hand from the house pool wallet in the asset the quote promised, and note it in
the operator log (accepted for the demo, DECISIONS 2026-12-02).

| Variable | Default | Meaning |
|---|---|---|
| `SWAPDESK_LISTEN` | (required) | `127.0.0.1:PORT` or `unix:/path`; never public |
| `SWAPDESK_POOL`, `SWAPDESK_POOL_FROM` | (required), 0 | the demo pool and its deploy block (the 84532 split p00l: `0x801df9e68aba0eae1c4d1ce432961aa209d73096`, 68520384) |
| `SWAPDESK_SPLIT` | unset: read from the pool | `1`: the pool is the P2 split pool (refused unless it answers `LOCK_BLOCKS()`); `0`: one `transact` (refused on a split pool); unset: split when the pool answers `LOCK_BLOCKS()` |
| `SWAPDESK_SEED_KEYSTORE` | (required off the local chains) | the house's pool wallet seed, encrypted (`swap-seed PATH`); the keystore password as for `KEYSTORE` |
| `SWAPDESK_SEED_FILE` | unset | a plain 64-byte seed as 0x hex: chains 31337 and 31338 only |
| `SWAPDESK_CHECK_URL` | CoinGecko's `simple/price` on 84532; unset elsewhere | the second source (https on 84532; on a local chain only a loopback fake server, for tests) |
| `SWAPDESK_CHECK_IDS` | `pETH=ethereum,pBTC=bitcoin` | the assets cross-checked and their CoinGecko ids (feed-priced assets only) |
| `SWAPDESK_REFUND` | unset | `0xTX:p00rpool1…`: the runbook's refund by hand, then exit |
| `SWAPDESK_HELPER` | `pool-house` | the helper's path (on the split pool a P2 build: `target/p2/release/pool-house`) |
| `SWAPDESK_ASSETS` | `tzZEC:1:8,pUSD:2:6,pBTC:3:8,pETH:4:18` | symbol, pool asset id, decimals |
| `SWAPDESK_PRICES` | (required) | per asset: `feed:0xADDR:MAXAGE` (Chainlink's read side; MAXAGE per feed, 1,500 s for the 84532 ETH/USD and BTC/USD feeds), `mainnet-feed:0xADDR:MAXAGE:BASE` (a Chainlink feed on Base mainnet, read-only: ZEC/USD, B5g), `usd:1`, or `test:PRICE` (a configured test price, labelled so; local chains only). The 84532 settings are `config/swapdesk/basetest.env` |
| `SWAPDESK_FEED_RPCS`, `SWAPDESK_FEED_MIN_AGREE` | unset, 2 | Base mainnet RPCs for a `mainnet-feed` (two at least, each once, https on 84532 over `PRIVACY=tor` or `SOCKS_PROXY`; loopback fakes on a local chain), and how many must answer alike at one block. At start each must answer `eth_chainId` 8453 and the feed's `description()` must be `BASE / USD`, or the desk does not start |
| `SWAPDESK_SPREAD_BPS`, `SWAPDESK_WIDE_SPREAD_BPS`, `SWAPDESK_WIDE` | 50, 100, `tzZEC` | the spread; the wider one for any pair with an asset in the list. ZEC's 100 bps is measured (`tools/econ/zecmoves-2026-12-02.json`, B5g) |
| `SWAPDESK_ASSET_SPREADS` | unset | per asset `SYM=BPS,…`, over the tiers above; a pair takes the larger of its two assets' spreads, which is also the bound of its legs' checks. On 84532 (`config/swapdesk/basetest.env`): `tzZEC=150,pETH=70,pBTC=80`, from the backfilled week (`tools/econ/zecmoves-week-2026-11-28.json`, DECISIONS 2026-12-05) |
| `REFPRICE_SOURCES` voters `chainlink-<chain>` | unset | on-chain voters (src/refprice.rs): `REFPRICE_CHAIN_<NAME>` (chain id), `REFPRICE_FEEDS_<NAME>` (`BASE=0xADDR:MAXAGE,…`, from Chainlink's directory), `REFPRICE_RPCS_<NAME>` (two keyless RPCs at least), `REFPRICE_RPC_AGREE_<NAME>` (2); they vote once `chainlink` is in `REFPRICE_TERMS_ACCEPTED`; one feed contract is one voter; correlated with the anchor (one operator network) |
| `SWAPDESK_QUOTE_SECS` | 120 | a quote's life |
| `SWAPDESK_SWAP_USD`, `SWAPDESK_DAY_USD`, `SWAPDESK_SWAPS_DAY` | `1:1000`, 2000, 10 | per visitor's code, a UTC day |
| `SWAPDESK_QUOTE_EVERY`, `SWAPDESK_QUOTES_DAY` | 5, 200 | quotes per code |
| `SWAPDESK_VISITOR_OUT_DAY`, `SWAPDESK_DESK_OUT_DAY` | `tzZEC=0.1`; `tzZEC=20,pBTC=2,pETH=120` | what one code, and the whole desk, is paid a day |
| `SWAPDESK_CODES_FILE` | unset | the faucet's code hash list, as `POOLRELAY_CODES_FILE` |

The gate is `web/app/run-swap.sh`; on the P2 split pool, `crates/p00r-worker/tests/live/swap-split.sh`
(no browser: a second `pool-house` pays the house through the pool relayer); the unit tests are
`cargo test swapdesk`.

## The intent endpoint (`executor` with `INTENT_LISTEN`, `src/intentapi.rs`)

Roadmap F23, DECISIONS 2026-12-01. Stage: local testing. **For the web app:** this is how a
visitor's signed intents reach the house executor, instead of the shared `INTENTS` and
`FRONT_OFFERS` directories. The web app builds and signs with the SDK-WASM and posts the
result here. Nothing in a request is trusted: the endpoint checks it, the executor (or the
fronter) checks it again against the chain before it sends anything.

**Running it.** `p00r-worker executor` with `INTENT_LISTEN=127.0.0.1:PORT` or `unix:/path`.
Never a public address: the web box proxies `/v1/intent` and `/v1/intent/*` to it, so the web app
calls it from our own origin. The endpoint runs on its own thread with a read-only view of the
chain (`EVM_RPC`), and writes what it accepts where the executor's file intents go.
`INTENT_REGISTRY` (an address, default none) is the `TesterRegistry` it takes `register` items for
and the executor sends them to; unset, registrations are refused. `INTENT_BADGE` (an address, default
none) is the `TesterBadge` it takes `badge` items for; unset, badges are refused. `INTENT_KEYREG` (an
address, default none) is the `P00lKeyRegistry` it takes `keyreg` items for; unset, they are refused.

### `POST /v1/intent`

Body: JSON, at most 84,480 bytes (the SDK's largest envelope, a claim with 32 KiB of data, plus
16 KiB for a front offer's claim kit). Three forms:

1. **The web app's form** (`web/app/transport.js`, `itemFromEnvelope`): the SDK envelope that
   `envelopeFromSignature` (or `Signer.signEnvelope`) returns, split into its signature and the
   rest:

   ```json
   {"v":1,"kind":"open","message":{"chain":84532,"escrow":"0x…","intent":{…},"kind":"open","order":{…},"premium":{…},"signer":"0x…","v":2},"sig":"0x…"}
   ```

   `kind` (`open`, `reserve`, `withdraw`, `claim`) must equal `message.kind`; `message` must not
   carry `sig`. The endpoint puts `sig` back and reads the envelope with the SDK's strict reader.
   A zZEC **permit** travels in this form too, as `{"v":1,"kind":"permit","message":{"owner","spender",
   "value","nonce","deadline"},"sig":"0x…"}` (the token's `Permit` message, decimal strings); see
   the table below.
2. **The envelope** as `envelopeFromSignature` returns it, posted as it is:
   `{"v":2,"kind":"open"|"reserve"|"withdraw"|"claim",…,"sig":"0x…"}`.
3. **The typed-data form**, for every kind:

   ```json
   {"v":1,"kind":"ReserveIntent","message":{…},"sig":"0x…"}
   ```

   `kind` is the `primaryType` (or the envelope's lowercase name: `open`, `reserve`, `withdraw`,
   `claim`, `front`, `release`, `permit`, `register`). `message` is the `message` member of the document that the
   SDK-WASM's `typedData(primaryType, request)` returns, unchanged. `uint8` to `uint32` are JSON
   numbers; `uint64` and `uint256` are decimal strings (no leading zeros); addresses are
   lowercase or EIP-55; `bytes32` is lowercase `0x` hex. Every key of the type, no extra key. `sig`
   is the wallet's 65 bytes (`v` 27/28 or 0/1; a high `s` is refused). An optional `domain`,
   if sent, must be the escrow's (`name`, `version`, `chainId`, `verifyingContract`). The signer
   is recovered from the SDK's digest, so it is not sent.

| `kind` | signed by | extra members | goes to |
|---|---|---|---|
| `OpenIntent` | the order's `locker` | | executor (`openWithSig`) |
| `ReserveIntent` | the `beneficiary` | | executor, as the sponsor (`reserveWithSig`) |
| `WithdrawIntent` | the `owner` | | executor (`withdrawZzecWithSig`) |
| `ClaimIntent` | the fill's beneficiary | `"data":"0x…"`, the claim data `dataHash` commits to (≤ 32 KiB) | executor (`claimWithSig`) |
| `Front` | the `holder` | `"claimantSig":"0x…"` (a sponsor's consent, optional), `"kit":{…}` (the claim kit, optional) | the fronters' offers (`FRONT_OFFERS`) |
| `ReleaseUnserved` | the fill's beneficiary | | executor, if it sponsors that fill (`releaseUnserved`) |
| `permit` (`Permit`) | the `owner` | | executor: zZEC's `permit(owner, spender, value, deadline, v, r, s)`, sent before the intents of its round, unpaid |
| `register` (`Register`) | the `workerKey` | | executor: `TesterRegistry.register(workerKey, claimCommitment, nonce, deadline, sig)` at `INTENT_REGISTRY`, unpaid |
| `badge` (`Badge`) | the key the signature recovers to (the trip key) | `"activity":{…}` (required), `"feedback":"…"` (optional) | executor: `TesterBadge.mint(recipient, feedbackHash, referrer, deadline, nonce, sig)` at `INTENT_BADGE`, unpaid |
| `keyreg` (`P00lKey`) | the `owner` | `"ek":"0x…"`, the ML-KEM-768 key (1,184 bytes, required) | executor: `P00lKeyRegistry.register(owner, pk, kpk, ekHash, ek, deadline, nonce, sig)` at `INTENT_KEYREG`, unpaid |

A permit's domain is zZEC's (its `name()`, version `1`, the chain id, its address); an optional
`domain` must name it. Its `spender` must be the escrow (`bad_spender`) and its `nonce` the
token's `nonces(owner)` now (`nonce_used` below it, `bad_nonce` above it).

A registration (DECISIONS 2026-11-30, the demo's sign-up: a visitor's optional hidden commitment for
the early participation incentive) is `{"v":1,"kind":"register","message":{"workerKey",
"claimCommitment","nonce","deadline"},"sig"}`, the `Register` message of `TesterRegistry`'s domain
(`p00rtal-tester-registry`, version `1`, the chain id, `INTENT_REGISTRY`); an optional `domain` must
name it. The endpoint sees the commitment only, never the address or the salt behind it. Refused
without `INTENT_REGISTRY` (`unsupported_kind`), for a zero key or commitment or nonce 0
(`bad_message`), for a house key (`excluded`), once the registry is frozen (`frozen`) and for a nonce
not above the key's stored one (`nonce_used`). Queued in `INTENTS/registers`; the executor sends it
in its next round after its permits, at its own gas, and drops it once a higher nonce is on chain or
its deadline passes.

A tester badge (the founder's decisions of 2026-12-07, which replace the registration in the web app)
is `{"v":1,"kind":"badge","message":{"recipient","feedbackHash","referrer","deadline","nonce"},"sig",
"activity","feedback"?}`, the `Badge` message of `TesterBadge`'s domain (`p00rtal-tester-badge`, version
`1`, the chain id, `INTENT_BADGE`); an optional `domain` must name it. The message names no signer: the
signer is the key the signature recovers to, which must have **used the bridge**. `activity` says where,
and the endpoint checks it with one or two getters (no log scan): `{"fillId":"<dec>"}`, a fill whose
`getFill(...).status` is Settled and whose beneficiary, or whose order's locker (`getOrder(orderId)`), is
the signer; or `{"orderId":"0x…"}`, an order with `cancelled` set and the signer as its locker
(`no_activity` otherwise). The tab finds one in the escrow's events. A plain `Withdrawn` is not taken: it
needs a log scan, and a withdrawal follows a settled fill or a cancelled order anyway. `referrer` is the
inviting badge's id, 0 for none (one level, a count only; `bad_referrer` unless `1 ≤ referrer ≤
totalSupply`). `feedback`, optional, at most 1,000 characters with no control character but tab and line
breaks (`bad_feedback`), must hash to `feedbackHash` (keccak256 of its UTF-8; `feedback_mismatch`; a zero
hash carries none), and travels sealed once the seal key is published (`unsealed`). It is kept as
`INTENTS/feedback/<feedbackHash>.txt`, the text only (no time, no address, no source); only the hash goes
on chain. Refused without `INTENT_BADGE` (`unsupported_kind`), for a zero recipient (`bad_message`), after
`closeAt` (`closed`), for a house key as signer or recipient (`excluded`), and when the signer or the
recipient holds a badge (`has_badge`, `recipient_has_badge`). One queued badge per signer at a time (a new
body replaces a queued one unless it is being sent); the rate limits are the others'. Queued in
`INTENTS/badges`; the executor sends it after its registrations, at its own gas, and drops it once the
signer or the recipient holds a badge or its deadline passes.

A p00l key registration (the founder's decisions of 2026-12-07: the short p00l address, version 5;
`an internal record`) is `{"v":1,"kind":"keyreg","message":{"owner","pk","kpk","ekHash",
"nonce","deadline"},"ek","sig"}`, the `P00lKey` message of `P00lKeyRegistry`'s domain
(`p00rtal-p00l-key-registry`, version `1`, the chain id, `INTENT_KEYREG`); an optional `domain` must name
it. `owner` is the 0x address that will receive at the p00l address `(pk, kpk, ekHash)`, and signs it (so it
needs no ETH); `ek` is the full ML-KEM-768 key the registry publishes as event data. Checked before
anything is written: the signature recovers to `owner` (`bad_signature`), `ek` is 1,184 bytes
(`bad_key_length`) and `keccak256("p00rPool_EKhash5" ‖ ek)` is `ekHash` (`wrong_hash`), the fields are
nonzero, `pk`'s eight 32-bit lanes are below BabyBear's modulus and the nonce is not 0 (`bad_message`),
and the nonce is above the owner's stored one (`keyOf(owner).nonce`; `nonce_used`). One queued per owner:
a body with a higher nonce replaces the queued one (whose status then reads `refused`, `replaced`), a
lower or equal one is refused (`nonce_pending`). Queued in `INTENTS/keyregs`; the executor sends it after
its badges, at its own gas, with `ek` left out when the address's key is already published
(`publishedAt(addrHash)` nonzero; the registry allows it, and it saves the key's calldata), and drops it
once the owner's stored nonce is as high or its deadline passes.

**Answer:** `202 {"id":"reserve-0123456789abcdef","state":"queued","tag":"…"}`. The `id` is
`<kind>-<16 hex of the digest>` (`open`, `reserve`, `withdraw`, `claim`, `release`, `permit`, `register`, `badge`, `keyreg`;
`front-<fillId>-<12 hex>` for a front offer). The same body
posted again gets the same id. A refusal is `{"error":"<code>","tag":"…"}`; nothing is written:

| HTTP | `error` | why |
|---|---|---|
| 400 | `bad_request`, `bad_json`, `bad_version`, `bad_kind`, `bad_message`, `unsupported_kind` | the form |
| 400 | `wrong_deployment` | not this escrow's chain id and address |
| 400 | `bad_signature` | the signature does not recover to the signer the action names (or is high-s) |
| 400 | `bad_intent` | the SDK's own rules: integrator fee over 50 bps, an order's rules, claim data against `dataHash` |
| 400 | `outside_window` | the deadline is less than `INTENT_DEADLINE_LEAD` (60 s) or more than `INTENT_MAX_TTL` (86,400 s) after the chain's time |
| 400 | `fee_too_high` | `maxFee` above `INTENT_MAX_FEE_ZAT` (100,000,000 zat, 1 ZEC) |
| 400 | `not_our_executor` | `executor` is neither 0 nor this executor (a front's `fronter`, or a quote's: neither 0 nor a fronter `INTENT_FRONTER` / `INTENT_FRONTERS` admits) |
| 400 | `nonce_used`, `nonce_pending`, `bad_nonce` | the nonce is used on chain, or another item of this signer on that nonce is being sent; a permit's nonce is not the token's next one. A queued item's nonce may be signed again (a higher `maxFee`, say): both are queued and the chain takes one |
| 400 | `bad_spender` | a permit for anyone but the escrow |
| 400 | `excluded`, `frozen` | a registration by a house key (`TesterRegistry.isExcluded`), or after the registry's `freezeAt` |
| 400 | `excluded`, `closed`, `has_badge`, `recipient_has_badge`, `no_activity`, `bad_referrer`, `bad_feedback`, `feedback_mismatch` | a badge: a house key as signer or recipient, after `closeAt`, a signer or recipient that holds a badge, a signer with no settled fill or cancelled order where `activity` says, a referrer that is no minted badge, feedback too long, with control characters or not matching its hash |
| 400 | `bad_key_length`, `wrong_hash` | a p00l key registration whose `ek` is not 1,184 bytes, or does not hash to `ekHash` |
| 400 | `unknown_fill`, `not_beneficiary`, `not_our_fill` | a claim, front or release for no fill, someone else's fill, or (a release) a fill this executor does not sponsor |
| 400 | `bad_seal`, `other_seal_key`, `seal_does_not_open` | a sealed body that is malformed, sealed to another key, or does not open (tampered, or another deployment's context) |
| 400 | `no_seal_key` | a sealed body, and this endpoint has no seal key |
| 400 | `unsealed` | a plain kit, a front offer with a kit, an open with receivers or a badge with feedback, once this endpoint has a seal key |
| 413 | `too_large` | the body (sealed: at most `sealed_len(84,480)` = 86,137 bytes; opened: the limit above) |
| 429 | `rate_limited`, `busy` | `INTENT_SIGNER_MAX` (10) per signer, `INTENT_SOURCE_MAX` (120) per source, in `INTENT_WINDOW` (3,600 s) |
| 503 | `chain_unavailable` | the chain could not be read |

A source is the request's `Origin` header. Rate limits key on keys, never on IPs
(`an internal record`), and behind the proxy every visitor is one peer anyway.
The counts are in memory only.

### Sealed bodies (roadmap PQ4, `src/pqseal.rs`)

A claim kit carries the payment's opening. So that a recording of today's traffic cannot open it
once X25519 falls, the web app seals the whole body end to end to the endpoint's hybrid key
(X25519 + ML-KEM-768, `crates/p00r-hybrid-kem`, sealed box v1) and posts the box as
`application/octet-stream`; the endpoint opens it and goes on as above.
- `p00r-worker seal-key intent` makes the key (`INTENT_SEAL_KEY`, default `intent-seal.key` next
  to `STATE`) if missing and prints `{"role","path","public","keyId"}`. The web box publishes
  `public` as `sealKey` in `config.json`.
- **Published means required:** once the key file exists, a plain kit is refused (`unsealed`).
  Items without a kit may still come plain: they carry only what goes on chain anyway.
- The box is bound to `p00rtal-seal-v1/intent/<chain id>/<escrow>`; overhead 1,145 B, padded to
  1,024-byte steps. Vectors: `crates/p00r-hybrid-kem/vectors/seal-v1.json`.
- **Dispute responses** (feature `zwallet`): an LP seals its response to `DISPUTE_SEAL_PUB` (hex or
  a file); the verifier's inbox, with `DISPUTE_SEAL_KEY` (`seal-key dispute`), takes sealed bodies
  only.

### `GET /v1/intent/<id>`

`200 {"id":"…","state":"…"}`, with:

| `state` | meaning |
|---|---|
| `queued` | waiting for the executor's next round. `note` says why it cannot be sent yet, if so (unprofitable at the current gas price, the fallback window not open, the locker's allowance short…); it is retried until its deadline |
| `sent` | the executor is sending it |
| `mined` | `tx` is the transaction hash (a front offer: bought, no `tx`) |
| `refused` | final, `reason` says why (expired, the nonce used, the order closed…) |

`404 {"error":"unknown_id"}` for an id this endpoint never queued. A client waits for `mined`
(then reads the receipt of `tx`) or `refused`; the states are exactly these four words.

### Open fronting: quotes (`kind: quote`, `GET /v1/intent/quotes`)

A fronter (`FRONT_QUOTE_TTL` > 0) signs, with its hot key, the discount it takes per confirmation
tier, in bps of the payout as the visitor allows it (`minOut = payout × (1 − bps / 10⁴)`): `"0"`,
`"1"`, `"3"` for an early front at that many Zcash confirmations, `"final"` for a front of a posted
claim. The signature is EIP-191 over the quote's fields with a domain tag (src/fronters.rs), so it
can never pass for a transaction or a typed-data message.

- `POST /v1/intent` with `{"v":1,"kind":"quote","message":{"chain","escrow","fronter","tiers":{"0":111,
  "final":39},"maxZat","expires"},"sig"}` → `202 {"id":"quote-…","state":"stored"}`. Refused:
  `wrong_deployment`, `bad_signature`, `bad_message` (tiers), `not_our_executor` (a fronter
  `INTENT_FRONTERS` does not admit), `outside_window` (expiry not between 60 s and 900 s ahead),
  `stale` (older than the stored one). The house fronter on the executor's own box writes into
  `FRONT_QUOTES` directly.
- `GET /v1/intent/quotes` → `200 {"quotes":[…],"now"}`: the live quotes, re-verified on every read,
  with **early tiers only from fronters the executor consents to** (listed in `INTENT_FRONTER` or
  `INTENT_FRONTERS`): an early front needs that consent. `[]` when none.

The tab (`transport.js pickQuote`) and the CLI (`escrow.rs pick_quote`) address their front offer to
the lowest quote for their tier that fronts the payout, lives 60 s more and is within Cap A (500 bps),
and set `minOut` from it; without one they offer as before (the house fronter, or fronter 0, at 90 %).
The first valid `front` on chain wins, as before.

### CORS

`INTENT_CORS_ORIGINS` (comma-separated, exact origins such as `https://app.example`; default
none). The web app is served from our own origin, so it needs none. A listed origin gets
`access-control-allow-origin` on every answer and a `204` to its preflight (`OPTIONS`, methods
`GET, POST, OPTIONS`, header `content-type`). Any other origin's preflight gets `403
origin_not_allowed`.

**Logs** hold a request tag, the kind and the outcome code: never an address, a signature or
an IP. The executor's own log names the signer as for any file intent.

## Early fronting (`fronter`, `src/early.rs`): proof of concept only

Roadmap W7b, DECISIONS 2026-12-03. Stage: local testing. **Test networks only; mainnet keeps
final-checkpoint fronting.** At the proof of concept's windows a joined entry waited 35 to 56
minutes for a final checkpoint before the house fronted it (W7). With early fronting the house
fronter buys the payout **after 3 Zcash confirmations of the visitor's payment on its own node,
before any claim exists**, and the house carries the risk.

How it runs, by role:

| Role | What it does |
|---|---|
| the visitor's tab | Pays the fill, then signs a front offer reserved for the house fronter (`fronter` = `INTENT_FRONTER`) with an **early kit**: no checkpoint and no proof (`checkpointId` 0, `data` `0x`), only the payment tag and the dispute record with the opening, which the fronter must take anyway (blackpaper §5.6). |
| `executor` (the fill's sponsor) | No claim exists yet, so the fronter needs the sponsor's consent (v0.08 M-1). The executor signs it (`claimantSig`) in its next round, only for an early offer on a fill it sponsors, unclaimed, reserved for `INTENT_FRONTER`, on a chain where early fronting runs, and re-posts the offer. The consent is a raw EIP-712 signature, so the executor needs a local hot key (`KEYSTORE`): a dev account of the node cannot give it (the speedrun gate makes a keystore for its test account). A consent it cannot give is logged once and never stops its round. |
| `fronter` | Checks the payment on its own node: mined between `reserveTip` and `hPay` with `FRONT_EARLY_CONFS` confirmations, the opening opens the action (memo bound to this fill, the tag, the amount), and the note pays receiver `leafIndex` of the order's published receivers, which open its `recvRoot`. Then the caps, then `front`. |
| who proves and claims after | The fronter is now the fill's only claimant. **If the tab is still open**, it proves Lane P once a final checkpoint covers the payment and hands a claim kit (a signed `ClaimIntent`, never executed) to the intent endpoint, which accepts a kit for a fill the house fronter holds; the fronter claims with it. **Otherwise**, `FRONT_EARLY_TAB_SECS` after it first sees a covering final checkpoint, the fronter proves Lane P itself from the opening it holds (feature `zwallet`: it opens the note, builds the witness from its own node, proves) and claims. It answers a challenge with the opening as for any front. |

| Setting | Default | Meaning |
|---|---|---|
| `FRONT_EARLY` | 1 | 0 turns early fronting off. On a chain where it is refused, it is off whatever this says |
| `FRONT_EARLY_CONFS` | 3 | confirmations of the payment on the fronter's node; fewer than 3 is refused at start |
| `FRONT_EARLY_MAX_ZAT` | 10000000 | the most one early front pays: 0.1 test zZEC, the per-transfer cap (1 before DECISIONS 2026-12-08); a larger value is refused at start |
| `FRONT_EARLY_DAY_CAP` | 50 | early fronts in any 24 hours, counted from the fronter's sealed opening store |
| `FRONT_EARLY_TAB_SECS` | 60 | how long the house waits for the tab's proof after a covering final checkpoint |
| `INTENT_FRONTER` (executor) | none | the house fronter the executor consents for; without it (and without a listed `INTENT_FRONTERS`), or with `FRONT_EARLY=0`, the executor gives no consent |
| `INTENT_FRONTERS` (executor) | none | open fronting (src/fronters.rs): comma addresses and/or `any`. Offers and quotes may name a listed fronter, or anyone with `any`; the executor **consents to early fronts for the listed ones only, never `any`** (its bonds back the fronter's claim, audit M-1) |
| `FRONT_TIER_BPS` (fronter) | none | the confirmation tier's premium, `confs=bps,…,final=bps` (e.g. `0=11,1=11,3=11,final=0`): an early front at c confirmations adds the entry with the most confirmations ≤ c, a front of a posted claim adds `final`. Unset: no premium (today's prices). an internal record §4 |
| `FRONT_QUOTE_TTL` (fronter) | 0 | 0: no quote (today). 60-900: the fronter signs its discount per tier (what the visitor allows, after the protocol's share, + 1 bps), its largest payout and an expiry this far ahead, re-signed every third of it, into `FRONT_QUOTES` (default `front-quotes` next to STATE) or POSTed to `FRONT_QUOTE_URL` (the executor's `…/v1/intent`) |

**Chains.** Allowed on the local chain ids (31337, 31338, 3133731, 1882206322) and the test
networks 84532 and 11155111 only. Every mainnet id of the house's list (1, 10, 56, 100, 137, 8453,
42161, 43114) and every other id is refused: at the first offer of its own deployment (the offer's chain checked against its node's)
the fronter logs "early fronting ON" or "off" for that chain, and where it is off it fronts against a
final checkpoint only. The executor checks each offer's chain the same way before it consents.

**Losses.** A reorg deeper than the confirmations can drop the payment. The fronter looks the
payment up every round; only the node's own "no such transaction" past `hPay`, on two rounds (the
LP's rule, `src/lpguard.rs`), ends it: nobody can claim the fill, so the price is booked in the
journal as `loss` (`why: early-front-reorg`) and logged with the fill id and the amount only,
never an address. Loss probability per front: 1.3e-5 at a payer hash share q = 0.01; on our
closed chain, mined by the house, q is about 0. Test coins have no value.

**Not covered yet.** The rehearsal's compose file runs no `fronter` service, so there the house
does not front at all; the speedrun gate (`web/app/run-speedrun.sh`) runs one.

## The front watcher (`front-watcher`, `src/front_watch.rs`): next multichain version, local testing

**Stage: local testing.** Not deployed, not audited; for the **next** multichain version only
(`contracts/src/multichain/next/`, [DESIGN-root-fronting §15](../../docs/DESIGN-root-fronting-v0.1.md#15-after-the-audit-fixes-local-testing-2026-12-08)).
The audit fix RF-01 lets a fronted root's claims open only 2 h after its front and gives the
house a **watcher key** that can write any open segment off at once; since review 2 it is the
inbox's `watcher()` (a key of its own, never a fronter; it cannot front), its write-off is a
**kill** (final: the segment fails, the fronted count and sums go back), and a front needs its proof
of the same content besides the fronter's (the dual proof). This role holds that key. It is not the fronter and should not share its nodes.

Each round (`FRONT_WATCH_INTERVAL`, 15 s) it:

| Step | What it does |
|---|---|
| Read the source | The outbox's L2 → L1 messages, from the OP `L2ToL1MessagePasser`'s `MessagePassed` events whose sender is the outbox (each withdrawal hash re-checked), up to the source's **safe** head, on every RPC of the chain. Each pushed `RootMsgF` is decoded and its content hash (`P00lLibF.contentHash`) kept with its count. |
| Judge each open segment | Same content at its count: left alone. Another root at its count, or **no push at its count** once the source's safe head is past the moment the provisional root was stored: `writeOff` at once (the kill: the root is revoked and the segment fails; a wrong kill costs the house fronter its Δ, never the p00l). An expired (anyone's write-off after 14 days) or suspended segment is killed when the source contradicts it, else left for its canonical root. Same root with other sums: an alarm only (the fronter's risk, as the inbox rules). Not read far enough yet: wait, and write it off anyway at `at + 2 h − FRONT_WATCH_MARGIN` (1,800 s) if still unverified (`FRONT_WATCH_FAIL_SAFE`, on). |
| Relay | Its **own proof** of every pushed count the source backs (`FRONT_WATCH_RELAY_OWN`, on: review 2's dual proof, required for every front), and, when a listed key's provisional root contradicts the source, the honest message's proof (`FRONT_WATCH_RELAY`), so that count is conflicted and cannot be fronted. A retryable destination gets the ticket's value (`calculateRetryableSubmissionFee`, twice its base fee or `FRONT_WATCH_ARB_MAX_FEE_WEI`). |
| Prove | Before its own relay, it proves the count on the source's **real OP portal** (`infra/multichain-pilot/mc_live.py`'s prove step, ported): the factory's `gameCount` every round, the newest game of the respected type (621 on Base Sepolia) whose L2 block is at or past the push's, that the registry calls `isGameProper` and `isGameRespected` and that has not lost (`CHALLENGER_WINS`; any unread answer is a no, the newest `FRONT_WATCH_GAME_SCAN` (32) games are walked); `eth_getProof` of the passer's slot `keccak256(withdrawalHash, 0)` at that block; the output root `keccak256(0, stateRoot, passerStorageRoot, blockHash)` must equal the game's `rootClaim` (else `ALARM front-watch root-mismatch`, nothing sent); `proveWithdrawalTransaction` simulated by `eth_call` from its key, then sent. Once the portal's `provenWithdrawals(hash, watcher)` names a game still proper, respected and not lost, `relayProven` with itself as the prover; a proof against a game that went bad is made again (`ALARM front-watch bad-game`). A sent prove is kept in the state file and not repeated for `FRONT_WATCH_PROVE_RETRY` (900 s). On the anvils `FRONT_WATCH_MOCK_GAME` proves on the mocked portal instead. |
| Sweep | RF-02: `sweep(route, k)` of a failed segment once the canonical sums pass part of its owed range. |
| Alarm | `ALARM front-watch <kind>: …` (src/rpc.rs, the form the notifier and the gates read): `forged-front`, `forged-provisional`, `conflict`, `stranger-proof` (`ProvisionalIgnored`), `suspended`, `segment-failed`, `sums-differ`, `no-proof`, `settle-stall` (`FRONT_WATCH_SETTLE_STALL`, 6 days), `relay-stall` (a pushed count with no provisional root after `FRONT_WATCH_RELAY_STALL`, 5,400 s), `head-stall` (a source's safe head still for `FRONT_WATCH_HEAD_STALL`, 600 s; never on the local chains), `source-down`, `budget`, `tx-cap`. A successful revocation logs `REVOKED route … segment …` with the seconds since the front and before its claims open. |

**Keys and spending.** `KEYSTORE` and `KEYSTORE_PASSWORD_FILE` only: no dev account. It refuses
to start unless its key is the `watcher()` of every inbox (`FRONT_WATCH_ALERT_ONLY=1` runs it as alarms
only), and warns if its key is a fronter's. Gas is metered (`BUDGET_GAS_ETH`, `BUDGET_LEDGER`;
required off the local chains), and at most `FRONT_WATCH_MAX_TX_HOUR` (12) sends an hour.

**Settings.** `FRONT_WATCH_L1_RPC`, `FRONT_WATCH_HUB` (the next `P00lHubL1F`; the spokes, inboxes,
outboxes and portals are read from it), `FRONT_WATCH_CHAINS=ID=URL[|URL…],ID=URL…` (several RPCs
a chain: a push counts once `FRONT_WATCH_MIN_AGREE` of them report it, and another content from
any one is a conflict), `FRONT_WATCH_FROM_<id>` (the deployment block; required off the local
chains), `FRONT_WATCH_PASSER_<id>` (the local mock's passer), `FRONT_WATCH_LOG_SPAN` (2,000),
`FRONT_WATCH_PROOF_RPC_<id>` (`|`-separated RPCs that serve `eth_getProof` at a game's L2 block;
default the chain's own, as `MCL_RPC_BASE_PROOF` in mc_live.py). The proof window decides the
round: sepolia.base.org serves `eth_getProof` 10,000 blocks back and each game's L2 block is
~9,960–10,275 blocks behind the head when it appears (RECORD-multichain-pilot-deploy-2026-12-08),
so the proof must be built within about a minute of a new game. While a withdrawal waits for a
proof, the watcher reads `gameCount` every `FRONT_WATCH_GAME_POLL_SECS` (5) between rounds and,
the moment it moves, reads only the new game's head (type, L2 block, root claim) and fetches
`eth_getBlockByNumber` + `eth_getProof` before any other work, from **every** proof RPC at once:
the first answer whose output root is the game's root claim wins (a wrong one is that RPC's
error, the others are still waited for); the registry's checks and the `eth_call` come after.
Each proof call has its own limit, `FRONT_WATCH_PROOF_TIMEOUT_SECS` (60; not the 8 s
`SOURCE_TIMEOUT_SECS` of cross-checked reads: a proof over Tor takes tens of seconds,
RECORD-front-watcher-dry-prove-2026-12-08; `rpc::call_within`). A game the RPCs no longer serve
("limited to a 10,000 range", "missing trie node") or that fails otherwise is **missed**: no retry,
the watcher waits for the next game (~every 1,200 s); a timeout may be tried again on the next
round. `FRONT_WATCH_MOCK_GAME` proves each pushed count on the **mocked** portal (local anvils
only).

**Prefetch at predicted game blocks** (`FRONT_WATCH_PREFETCH`, on by default). No public Base
Sepolia RPC serves `eth_getProof` as far back as a new game's L2 block over Tor (2026-12-08:
publicnode, drpc, sentio, blockreq < 100 blocks; onfinality ~451–458; sepolia.base.org 10,000 but it
Cloudflare-blocks our Tor exit, intermittently; at ~0.19 s a block a game's block is ~8,400
blocks, ~27 min, behind the head when it appears, and those windows are < 20 s, ~85 s and ~32 min). The
games keep a cadence (type 621: every 6,000 L2 blocks at offset 5,063), so the watcher learns it from
the last `FRONT_WATCH_PREFETCH_GAMES` (8) games at start and each time `gameCount` moves, and, for
every withdrawal waiting for a proof, reads the L2 head every `FRONT_WATCH_PREFETCH_POLL_SECS` (1) and fetches the proof at
each predicted block N from every `FRONT_WATCH_PROOF_RPC_<id>` once the head is
`FRONT_WATCH_PREFETCH_DEPTH` (5 blocks, ~1 s) past it (at most `FRONT_WATCH_PREFETCH_AHEAD` (6) blocks
ahead; a block no RPC served is retried on each poll until the head is `FRONT_WATCH_PREFETCH_MAX_AGE`
(600 blocks, ~2 min) past it; after a first good answer the other RPCs get `FRONT_WATCH_PREFETCH_GRACE_SECS` (10)).
It stores {N, output root, proof} in its state file (`prefetch`), and when a game at N claims a
stored output root it proves with that proof (the registry's checks and the `eth_call` as always). A
stored proof the game does not claim: `ALARM front-watch prefetch-mismatch`, never sent; RPCs that
disagree: `prefetch-split`; a game off the cadence: `cadence-broken` (prefetch stops, the fetch at
each game goes on) or `cadence-changed`. Suggested proof RPCs (all through `SOCKS_PROXY`):
`FRONT_WATCH_PROOF_RPC_84532=https://base-sepolia-rpc.publicnode.com|https://base-sepolia.drpc.org|https://base-sepolia.rpc.sentio.xyz|https://base-sepolia-rpc.blockreq.com/v1/rpc/public|https://base-sepolia.api.onfinality.io/public|https://sepolia.base.org`.

**Dry runs** (read only, no key, no budget, the state file untouched; alarms still print):
`p00r-worker front-watcher --dry` runs one round as `FRONT_WATCH_FROM` and prints each
transaction it would send (`DRY send on chain … to … value … wei: 0x…`).
`p00r-worker front-watcher --dry prove L2_PUSH_TX` runs the prove step alone for the OP
withdrawal(s) in that L2 transaction, with no next-version hub (so the deployed pilot's pushes
check it): `FRONT_WATCH_L1_RPC`, `FRONT_WATCH_SRC_RPC` (the L2), `FRONT_WATCH_PROOF_RPC`,
`FRONT_WATCH_PORTAL`, `FRONT_WATCH_DRY_WAIT` (seconds to keep polling `gameCount` every
`FRONT_WATCH_GAME_POLL_SECS` for a game whose proof the RPC still serves),
`FRONT_WATCH_PROOF_TIMEOUT_SECS`; it prints `FRONT_WATCH_DRY {json}` lines with the game,
its root claim, the output root, the `eth_call` verdict and the calldata.
`p00r-worker front-watcher --dry prove-watch L2_PUSH_TX --games N` (default 20) measures the hit
rate with the same settings: for each of the next N games of the respected type it runs the
watcher's fast path (head reads, the parallel proof checked against the root claim, the checks,
the portal's `eth_call`) the moment `gameCount` shows it, and prints one JSON line a game,
`{game, createdAt, seenAt, fetchedAt, secsAfterCreate, outcome: ok|timeout|range|error, ethCall,
why}`, then a summary `{games, ok, hitRate, p50SecsAfterCreate, p90SecsAfterCreate, timeout,
range, error}` (the percentiles over the games proven; nearest rank). It also prefetches (above):
a cadence line at start, one `{"prefetch": "stored"|"failed"|"missed", block, …}` line a predicted
block, and per game `prefetch: hit|mismatch|none|error` and `via: prefetch|game` (a hit is proven
from the stored proof, no fetch at the game); the summary adds `prefetchHit`, `prefetchMismatch`,
`prefetchNone`, `prefetchError`, `prefetchHitRate`. The first withdrawal of the
transaction is the one proven. Its state (scan cursors, the source's messages, what it did and said) is
`LP_DATA/front-watch.json`: a watcher that was down rescans from its cursors and re-reads every
segment still open. Every transaction it sends is built in one place (`front_watch::calls`), so
the contract changes review 2 brings (roles split, dual proof, a write-off that resets the
fronted high-water, revocation before a claim's part 1) are small edits there and in `decide`.

**Measured** (`cargo test --locked -- --ignored front_watch_e2e`, three anvils with a block a
second, the next version deployed by `McFrontLocal.s.sol`, 2026-12-08; `FW_IT_BIN` also runs the
built role as a process):

| | Result |
|---|---|
| Honest front (pushed, proven, relayed, fronted) | left open, its root still flagged fronted; the watcher's own proof of that count relayed 34 s after the push (92,645 L1 gas) |
| Forged front at a count A never pushed | written off **32 s** after the front on B's clock, 7,178 s before its claims would open; `claimableAt` then never. The 32 s are anvil's safe-head lag (safe = latest − 32 blocks at 1 s a block) plus under a second of round: the watcher reads the source only up to its safe head |
| Down 5 s, a second forged front, up from the saved state | written off 27 s after the restart |
| The role as a process (a third forged front) | written off 32 s after its start; peak RSS 49 MiB (VmHWM 49,920 KiB, 19 MiB resident after) |
| `writeOff` | 76,525 and 59,425 gas a transaction |
| State file | 2.5 KB after 72 rounds |

On Base Sepolia the detection time is the source's safe-head lag (the batcher's posting
interval: not measured here) plus a round; the 2 h claim age less the 30 min margin leaves 90
minutes for it.

**The prove step's tests** (local testing): `vectors/front-prove-b2a.json` holds the b2a run's
real Base Sepolia withdrawal (proven against game #32051 on 2026-12-08) and, since that run kept
no proof inputs, a self-consistent anvil state proof of its slot; the Rust withdrawal hash equals
the one the passer emitted, and the output root and the `proveWithdrawalTransaction` calldata
equal `cast keccak`'s and `cast calldata`'s. `cargo test --locked -- --ignored front_prove_anvil`
runs `fetch_proof` against an anvil (no forge), with and without the root claim check. Unit
tests: the proof-call settings (60 s and 5 s by default, 0 refused), the error classes (range,
timeout, error; several RPCs: a timeout wins over a range, a range over an error), three mock
proof RPCs at once (a hung one, a fast one with the wrong root, a right one after 300 ms: the right
one wins in under 5 s; only wrong roots: an error; all past their window: range; all slower than
the limit: one timeout of 1 s, not one per RPC), `rpc::call_within`'s own limit both ways, and the
prove-watch summary maths; the prefetch: the cadence learner on the 24 Base Sepolia games and its
broken patterns, the predicted blocks, stored roots matched to games, a restart, the settings, and
`cargo test --locked -- --ignored front_prefetch_anvil` (an anvil L2 behind a proof RPC that serves
5 blocks back: the stored proof proves a game that appears 40 blocks after the window closed, where
the fetch at the game fails). The live path (a real game, the real portal's `eth_call`) is checked
only by a dry run (RECORD-front-watcher-dry-prove-2026-12-08: 2 of 3 attempts over Tor before
this change).

**Not done yet.** The prove step against a live portal and game (only `--dry prove` reads it);
a local check of the storage proof's Merkle path (the portal checks it, and the `eth_call`
before each send fails closed on it); Arbitrum sources (no proven stage, never fronted). In the private testnet's render it is an optional box C
service, off by default (`render.py bundle C … --front-watcher`, memory limit the fronter's 128
MiB); box C's limits would then be 1,904 MiB of 1,798, so it needs another service dropped, more
memory or its own box (`render.py budget --front-watcher`).

## Fast local testing

`scripts/local-fast.sh` (`sim/README.md`, "Fast local testing") runs 41 scenarios on contracts
v0.11, on three anvils and a regtest zebrad. The features above run as worker roles, and the
watchers commit before they reveal. The v0.11 scenarios that no worker role covers yet (the
switch, the migration, the retirement, the hashlock, the rotation, the registries and the
relayed deposit) are driven by the harness. From the worker: a premium user and the LP's premium policy,
sponsored LPs signing reserve intents for an `executor`, the beneficiary's fallback claim after a
sponsor that never got the kit, a `front-offer` bought by a `fronter`, a gasless open and a
gasless `intent withdraw`, a light watcher relaying its challenges, committed answers, and the
"claim challenged" alerts of both LPs, which go to a loopback mock ntfy/webhook endpoint. The
actors that sign EIP-712 or EIP-191 messages use throwaway keystores (`keygen`) made per run in
the run directory, never under `secrets/`. Only the orders that need a taker are opened directly.

## Tests

`cargo test --locked` (add `--features simwallet` for the wallet and dispute paths). The alert
tests (`cargo test --locked notify`) use mock HTTP and WebSocket servers on loopback, never a
real channel. The
review's T-7–T-9 live in `src/dispute.rs` and `src/lanep.rs`; T-1–T-6 are in `p00r-memo`.
The anvil test (`cargo test --locked -- --ignored anvil`, needs `anvil` and `forge`) deploys the
sim stack on a private local anvil and checks the EIP-712 digests, a gasless open and
withdraw, premiums and nonce cancels against the real contracts. In a checkout without the
contract submodules, set `CONTRACTS_LIB` to another checkout's `contracts/lib`.
The pool relayer's anvil test (`cargo test --locked -- --ignored anvil_pool`, the same needs)
deploys the demo pool with the test-only mock verifier and relays a visitor's first deposit and
a withdrawal for their pUSD fee, folds, and checks the refusals against the real contracts.
The front watcher's anvil test (`cargo test --locked -- --ignored front_watch_e2e`, needs `anvil`
and `forge` through `ops/forge-slot.sh` with `FOUNDRY_PROFILE=multichain` built) is described in its
section above.
