# CLI quickstart: `p00r` for testers (v0.1)

**Status:** reference, 2026-12-09. **Stage: private testnet, invite-only** (Base Sepolia, chain 84532, and the project's own Zcash test chain, behind a Tor onion). Unaudited. Test coins have no value.

`p00r` is the command line for p00rtal, a bridge to shielded ZEC. It does what the web app does for a visitor: your 24 words, the faucet, the bridge out and back, the p00ls, the swap and names. This page is the short version; [TUTORIAL-v0.2](public/TUTORIAL-v0.2.md), Part 3, has every command, its messages and the project's timings.

## 1. Get the program

There is no published binary yet: build it from the project's source with Rust (<https://rustup.rs>).

```
cd crates/p00r-cli
cargo build --release --locked
./target/release/p00r help
```

Build from 2026-12-09 or later. Copy `target/release/p00r` anywhere on your `PATH`.

## 2. No Tor install needed

`p00r` reaches the site only through Tor and never connects directly. It picks the route in this order:

1. `--proxy socks5h://HOST:PORT`, or the `P00R_PROXY` environment variable;
2. a Tor already running on this machine: `127.0.0.1:9050` (the Tor service), then `127.0.0.1:9150` (Tor Browser, while it is open);
3. otherwise its own Tor, built in. It prints `Tor: starting (first circuit takes 2–10 s)`, then `Tor: ready in … s`. The first run on a machine takes longer while it fetches Tor's directory; it keeps that in `~/.local/share/p00r/tor/` (or `$XDG_DATA_HOME/p00r/tor/`), so later runs start faster.

If Tor cannot start, `p00r` stops and sends nothing.

## 3. Your words

```
p00r words new --show
```

Write the 24 words on paper, then put them in a file only you can read:

```
umask 077
nano ~/p00r-words.txt
chmod 600 ~/p00r-words.txt
```

**Keep the 24 words private.** Whoever has them has your keys on every chain p00rtal uses. Nobody from the project will ask for them. Never type them on the command line (it lands in your shell's history); `p00r` refuses that.

## 4. With your invite code

Keep the code out of your shell's history:

```
read -rs P00R_CODE && export P00R_CODE
alias p00r='p00r --words-file ~/p00r-words.txt'
```

| Step | Command |
|---|---|
| test coins from the faucet | `p00r faucet claim "$P00R_CODE"` |
| balance | `p00r balance` |
| bridge out: test zZEC to shielded test ZEC | `p00r bridge out .005` |
| bridge back: shielded test ZEC to test zZEC | `p00r bridge back` |
| the p00ls: deposit, send, withdraw | `p00r pool deposit tzZEC 0.02`, `p00r pool send 'p00rpool1…' tzZEC 0.01`, `p00r pool withdraw tzZEC 0.01` |
| the swap (test assets, the house's quote) | `p00r swap tzZEC pUSD 0.005` |
| names | `p00r pool register`, then `p00r name claim alice`; pay a name with `p00r pay bob.p00r pUSD 5` |

Every command that signs shows what it does and asks first; `--yes` skips the question. `--json` gives machine-readable output. A name such as `charlie.p00r` can be read without words: `p00r name show charlie.p00r`.

## 5. When something stops

- `p00r` says "not started", "not sent" or "Nothing was sent": nothing left your wallet, and the line says why.
- A Tor circuit can be slow or drop; the bridge commands try again for up to 30 minutes and say so once.
- Report what you tried, where, and the exact message, in the forum thread. Never send your 24 words, your words file or, in public, your invite code.

Test coins have no value, and nothing is promised. p00rtal is research software, unaudited.
