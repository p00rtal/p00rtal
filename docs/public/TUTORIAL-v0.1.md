# p00rtal step by step: PC, phone and command line

**0xoucan**

Version 0.2 · 2026-12-08 · MIT OR Apache-2.0

> **Stage: private testnet.** The Base test network (Base Sepolia, chain 84532) and the project's own Zcash test chain, served behind a Tor onion. Test coins have no value, and nothing is promised. p00rtal is research software and unaudited. The timings below come from the project's own runs on 2026-12-06 to 08; they are a guide, not a promise.

## Three ways in

| | PC | Phone | Command line |
|---|---|---|---|
| Program | Tor Browser | Tor Browser for Android | `p00r` (built from `crates/p00r-cli`) and Tor |
| What it does today | everything below | everything below | words, faucet, balance, p00ls, swaps, the Zcash wallet and the bridge (bridge out run live; bridge back not yet run to its payout) |
| Tested | yes | Android yes; iPhone not tested | yes, against the private testnet |
| Where your keys live | the tab's memory | the tab's memory | a words file only you can read |

All three reach the same site and the same chains. The same 24 words work in all three: words made in the command line can be restored in a tab, and the other way round.

## What you need

- **Your invite code.** It looks like `p00r-` and 32 characters 0-9 and a-f, or comes inside a link. The faucet pays each code once; the p00ls and the swap desk ask for the same code again and accept it each time.
- **Paper and a pen,** for the 24 words and the birthday height.
- **The onion address.** The site is a Tor onion service, and Tor is the only way to reach it:

```
http://45ljqkgcrffiv6pfmdnba56kzhjci4p5qwf2ipgmu3r7rb2srjb4s7id.onion/
```

The app is at the same address followed by `/app/`, and the landing page's "open the app" leads there.

## Getting Tor Browser

Get it only from the Tor Project, <https://www.torproject.org/>. On Android it is also on Google Play, published by the Tor Project. A copy from anywhere else may be altered.

| Device | Browser | Status for p00rtal |
|---|---|---|
| Windows, macOS, Linux | Tor Browser, from torproject.org | tested |
| Android | Tor Browser for Android, from Google Play or the APK on torproject.org | tested (2026-12-07 and 08) |
| iPhone, iPad | Onion Browser, from the App Store | not tested: no run on an iPhone is recorded |

The app needs script and WebAssembly. At Tor Browser's "Safest" security level script is off, and the app shows only the line "This app needs script". Use "Standard" for the app. The landing page and this tutorial read at any level.

## Part 1: on a PC

### 1. Open the app

1. Start Tor Browser and press "Connect".
2. Type the onion address into the address bar and open it. A first visit can take a while as Tor builds the circuit.
3. Press "open the app". The tab loads the SDK and checks its SHA-256 ("Loading the SDK into this tab and checking its SHA-256…").
4. The top line names the stage: "stage: private testnet". If it says anything else, stop and tell the project.

The app has two views, switched by the button in the header:

| View | Header button | What it shows |
|---|---|---|
| guided | "advanced" (switches to advanced) | one card, one main button, and a tracker of where your coins are |
| advanced | "guided" (switches back) | every step and control, numbered; the "round trip", "p00ls" and "explorer" tabs |

Nothing is lost when you switch. The steps below follow the guided card; the advanced step's name is given where it differs.

### 2. Your keys: 24 words and a birthday

1. Press "connect wallet". Under "make keys in this tab", press "make my 24 words".
2. Write the 24 words on paper, in order. Under them the tab shows "birthday height: N": write the number under the words.
3. Press "I wrote them down". The words are hidden; type back the two the tab asks for ("word 7", "word 19", …) and press "check".
4. The card says "Saved. The bridge is open." Your EVM key on the Base test network and your shielded address on our Zcash test chain both come from these words.

Everything lives in the tab's memory. Nothing is stored in the browser, and no key or word is sent anywhere, the project's servers included. **Closing or reloading the tab forgets your keys.** The words and the birthday on paper are the only backup; nobody, the project included, can give them back.

To come back later: "connect wallet", then "restore my words" (in advanced: "I have my words from this demo"). Type the 24 words and the birthday height, and press "restore". Without the height the wallet scans our chain from its start, which is slower. Type only words this demo made, never a seed from another wallet.

A browser wallet can sign the EVM side instead ("a browser wallet"); the shielded side still comes from the 24 words. Tor Browser carries no wallet extension, so in Tor Browser the key from your words is the usual choice.

### 3. Test coins from the faucet

1. Press "get test coins".
2. Paste your invite code, or the whole link it came in, into "your code". Capitals, spaces and invisible characters a chat app adds are read correctly.
3. The tab works a short proof of work, then the faucet pays. On a PC this takes about a minute.

| What arrives | Where |
|---|---|
| test zZEC, test ETH for gas, and the mock assets pUSD, pBTC and pETH | your EVM address on the Base test network |
| 0.1 shielded test ZEC | your shielded address on our Zcash test chain |

The shielded test ZEC is claimed after the EVM side and is found by the wallet in the tab when our chain mines it, usually a minute or two later. In the project's runs: about a minute from code to coins on a PC and from the command line (49 to 59 s); about two minutes on a phone (proof of work 103 s).

### 4. Bridge out: test zZEC to shielded test ZEC

1. The direction switch at the top of the card says "out". Enter an amount from 0.00025 to 0.01 test zZEC.
2. Read the line under the card: what you receive and the fee share. Above 10% of the amount the tab warns and names the smallest amount under it.
3. Press "bridge to shielded ZEC" (advanced: step 6, "sign the exit"). You sign twice, a permit and the exit order; the house sends both and pays the gas, so you need no ETH.
4. The tab makes one-time shielded receivers from your own wallet and hands them, sealed, to the house. A provider (an LP) pays one of them on our Zcash chain and takes your test zZEC.

The tracker moves through "locked", "paid", "received". In the project's runs the house LP paid within a minute: 20 s after the open order in the first round trip, 42 s from reserve to payment after the LP fixes of 2026-12-07. "received" comes later, when the escrow settles the LP's claim.

### 5. Bridge back: shielded test ZEC to test zZEC

1. Switch the direction to "back". The amount is 0.001 to 0.01 test zZEC; the default is 0.008, where the fees stay under 10%.
2. Read the payout line ("you receive about …, fees about …% of the amount, plus our chain's 0.0001 test ZEC network fee").
3. Press "bridge back" (advanced: step 7, "sign the reserve"). You sign a reserve against a provider's open order; finding one usually takes a few minutes.
4. The tab pays the provider shielded test ZEC from your notes and proves the payment (Lane P).

The tracker moves through "reserved", "paid", "proven", "received". The proof waits for a final checkpoint of our chain on Base: about 20 to 60 minutes, because the escrow needs 24 confirmations of your payment and the light client a 20-minute challenge window; a 20-minute claim window follows. Keep the tab open until the card says the claim is posted; after that the house finishes without the tab. In the first round trip (2026-12-07) both directions settled 1 h 17 min after the first signature.

When nobody buys the payout early, the test zZEC arrives as a credit in the escrow: withdraw it with "withdraw my credit" (below).

### 6. If an exit is not filled: cancel and withdraw

In advanced, under "if an exit is not filled: cancel and withdraw":

| Your EVM side | What to do |
|---|---|
| the key from your words | "cancel my exit" stays greyed: the exit expires after an hour, and its test zZEC is returned to you as a credit in the escrow |
| a browser wallet | "cancel my exit": the wallet sends the cancel and pays its gas |

Then press "withdraw my credit". You sign; no ETH is needed.

### 7. The p00ls

p00ls are shielded pools on the Base test network for test zZEC and three mock assets with no value: pUSD, pBTC and pETH. Inside a p00l, amounts and who pays whom are hidden; a deposit and a withdrawal are public. The proofs are hash-based STARKs made in the tab.

In guided view the p00ls card is under the bridge card; in advanced it is the "p00ls" tab.

1. Press "open my p00l wallet". It is made from your 24 words; the tab loads the p00l module, checks it against its pin, and reads the p00l for your notes.
2. Enter your invite code in the code field: the p00l relayer checks it on every action.
3. Pick a tab: "deposit", "send", "withdraw" or "swap".

| Action | Button | What the chain sees |
|---|---|---|
| deposit | "sign the deposit" | the asset and the amount, from your EVM address. You sign a permit and the deposit; the house sends them. |
| send | "prove and send" | two old notes spent and two new ones, not the amount or the recipient |
| withdraw | "prove and withdraw" | the amount and your EVM address |

A send goes to any of these, pasted into the "to" field:

| Recipient | Note |
|---|---|
| a full p00l address, `p00rpool1…` | always works |
| a short p00l address | works when its key is published in the key registry (the recipient registered a 0x, below); otherwise ask for a payment link |
| a payment link | carries the key; "copy a payment link (carries the key)" makes one |
| a registered 0x address | the key registry gives its p00l address; payments to it stay private |
| an unregistered 0x address | cannot receive inside a p00l: the tab offers "withdraw publicly to that 0x" instead |
| a name, `alice.p00r` | the tab reads the name's record on chain (active, and the hash of its short p00l address), then the key from the key registry, checked against that hash. No other service is asked |

To be paid at your own 0x: "register this 0x for p00ls". It registers a fresh 0x from your words, not your trip key; you sign and the house sends it. Registering publicly marks that 0x as a p00l user; payments to it stay private.

Keep a little test zZEC in the p00l: every relayer fee is paid from a test zZEC note, the same for everyone, so a transfer names no other asset on chain. "add 0.2 tzZEC for fees" and "merge my notes" appear when they help.

**Names.** In advanced, the "names" tab gives your short p00l address a name such as `alice.p00r`, so others can pay you by name inside a p00l (the table above). One name per invite code; a name lasts a year. It is signed by your name key, a third key of your words (not your trip key, not your 0x for p00ls), and the house executor sends it, so you need no ETH.

1. "read my names" lists the names your name key holds, with their expiry, nonce and generation, and a "renew" and a "release" button each. Release asks twice.
2. "look up" reads any name: free, taken (by whom, until when), reserved, or held for the holder of the same .eth name.
3. Type a name and your invite code, then press "sign and claim". A name points at a published short p00l address: if your p00l key is not in the key registry yet, the tab says so, sends nothing, and offers "publish my p00l key, then claim" (free; your 0x for p00ls signs it).
4. **Sunrise, for .eth holders.** For a while after launch a label whose .eth name is held is kept for its holder. Press "prepare the holder's signature": the tab shows typed data for the holder to sign in their own wallet within the hour. Paste their signature and press "send the sunrise claim"; the tab checks it is the holder's before sending. On the test network a stand-in plays the ENS registry and holds one label, `demo`.

When the house refuses, the tab says why in words, with the code: `invite_used` (this code already claimed a name), `key_not_published` (publish your p00l key first), `nonce_gap` (another intent for this name is ahead: read the name again), `wrong_generation` (the name was released or claimed again since you read it).

A send or withdrawal goes in two parts on this p00l. The card shows "step 1 of 2: proven here; the relayer checks the proof and sends part 1…", then "step 2 of 2: …". In the project's runs a proof took 0.6 to 1.65 s in the tab, on a PC and on a phone, and a whole transfer about 10 to 25 s from request to receipt over Tor.

### 8. The swap (demo)

The swap tab trades test assets with no value with the house's swap desk, at the desk's quote.

1. In the p00ls card, press "swap". Pick what you pay ("you pay") and what you get ("you get, from the house"); the arrow between them flips the pair.
2. Before you press, the card shows the desk's terms: its spread, its price sources, and its limit of 1 to 1,000 USD a swap.
3. Press "get a quote". Nothing is paid yet. **A fee note first:** when your payment would leave change, the tab first sends a small test zZEC note to yourself inside the p00l ("first a small fee note, sent to yourself inside the p00l"), so the fee is paid from a whole note and the quote's time is all yours.
4. The card shows the desk's quote ("the desk's quote: …"): what you pay and what you get, the spread, each price's source and how old it is, and the time the quote holds ("valid 0:29"), counted down by the chain's clock.
5. Press "swap at this price" while it holds. That quote, and no other, is paid: you pay the house by a private transfer proven in the tab. Once the countdown reaches 0 the swap waits and the button says "get a new quote"; changing the amount or the assets clears the quote too.
6. **The payout in two parts.** The house checks your payment and sends the other asset back by a private transfer, in two parts ("paid; the house checks your payment and sends your … in two parts…").

In the project's swaps every payout was exactly the quote, and it landed about 5 to 12 s after the payment's block. A payment that lands after the quote expired is paid back in the asset you sent. The second transfer is the house's: you trust the house for it. Swaps are listed in the explorer as demo swaps.

| The desk says | Meaning |
|---|---|
| `too_small` / `too_large` | under 1 USD or over 1,000 USD of value in one swap |
| `day_limit` / `swaps_limit` | over 2,000 USD or ten swaps today for your code (UTC) |
| `stale_price` / `no_price` / `sources_disagree` | no quote without a fresh, agreeing price; try again in a few minutes |
| `desk_down` | the desk does not answer; deposit, send and withdraw work without it |

A refusal at the quote means nothing was sent.

### 9. Move between chains

The card "between chains" moves a test asset (mUSD, mBTC or mETH, with no value) from the p00l on Base Sepolia to the p00l on Arbitrum Sepolia, or back. The route's root travels through a hub on Ethereum Sepolia. The card shows only on a build whose multichain p00ls take real proofs; elsewhere it says "moving between chains is in the CLI only on this build" (Part 3, section 13).

1. **ETH on both chains.** Gas is your own ETH: on the chain you leave for the deposit and the exit, on the chain you reach for the claim. The card shows both balances. Our faucet pays test ETH on Base Sepolia only today; for Arbitrum Sepolia use a public Arbitrum Sepolia faucet, or bridge test ETH from Ethereum Sepolia. Test mUSD, mBTC and mETH come from the house on request; no faucet pays them yet.
2. Press "read the chains". The tab loads the p00l module, reads the routes and looks for journeys your words made earlier.
3. Pick "from", the asset and the amount. Amounts are the route's fixed denominations; a small carry fee is added (0.1 % of the amount).
4. Press "send". The tab approves and deposits the amount to a one-time p00l key of this journey, proves the exit in the tab, then sends it in two parts. Every transaction is signed by your EVM side (the key from your words, or your browser wallet) and sent on that chain.
5. **Wait.** The status line says where the journey is, who acts next and the earliest time. From Base Sepolia the house proves the root about 1.3 h after the push, then Base's challenge window of about 5 days runs. From Arbitrum Sepolia it takes about 20 to 52 min. Delivery takes up to 13 min to Arbitrum and 6 min to Base, and the claim opens 10 min after that. These are guides from the project's measured runs, not promises.
6. Press "claim" when it shows. The claim is proven in the tab and pays the amount to your own 0x on the other chain.

**A closed tab can still claim.** Nothing is stored: each journey's key comes from your 24 words and the journey's number. Restore the same words in a new tab and press "read the chains" (or "find my journeys" under advanced, "chains"); it finds your journeys on both p00ls and offers the claim.

**What is public.** On this build your own 0x deposits on one chain and receives on the other, so the two ends share that address. Under advanced, "chains" lists your journeys with their raw status and lets you push, forward (toward Base Sepolia) or finalize (from Base Sepolia) yourself; executing an Arbitrum message is in the CLI (`p00r mc execute`).

### 10. The explorer and your viewing key

1. Press "see it in the explorer", or open the "explorer" tab. Rows marked "yours" are your trip; the house's own activity is labelled simulated and kept out of the visitors' totals.
2. Your viewing key: in advanced, step 4, "show my viewing key". Press "copy".
3. Paste it into "look up an address, a transaction, or a viewing key" and press "look up". The tab scans our chain with it; the key is never sent to any server.

The viewing key cannot spend, but whoever holds it sees that wallet's shielded history, forever. "show only what I received" switches to the incoming viewing key, which shows no spends and no balance.

### 11. The tester badge (optional)

After a trip (a settled fill or a cancelled order of this key), the card "get a tester badge (optional)" offers a badge on the Base test network that says this key tried the private testnet. It is free, **it can't be sold or moved and has no value**, and nothing is promised with it. Skipping it changes nothing.

1. Enter the address that will hold it. Best: a new account made for this, not your everyday address, because the badge links that address to this test activity for good.
2. Optionally, the badge number that invited you, and feedback of up to 1,000 characters. Leave anything that names you out of the feedback.
3. Press "sign and get my badge".

On chain, public: the badge, its holder, the key that signed your trip, who invited whom, and the hash of your feedback. With the house only: the feedback text, with no time, address or IP. "what is public, what stays with the house" in the card says it in full.

### 12. Copy a report of this tab

At the bottom of the page, "copy a report of this tab" copies a plain-text summary of the tab's steps, the build's pins, timings and the last errors. No words, keys, viewing keys, addresses or transaction ids are in it, and nothing is sent: it is copied only when you press, and shown below the button so you can read it before pasting it anywhere. Send it to the project if you choose, through the channel your invitation came from.

## Part 2: on a phone

The steps are those of Part 1. What differs:

- **Install** Tor Browser for Android from Google Play or torproject.org. On an iPhone, Onion Browser is the usual Tor browser; p00rtal has not been tested in it.
- **Paste the code.** Copying a code from a chat app is fine: the tab reads past the invisible characters such apps add.
- **Keep the tab in the foreground while it proves** (the faucet's proof of work, a p00l transfer, the bridge back's payment). Keep the screen on. A phone may pause a tab in the background, and may discard it; a discarded tab has forgotten your keys, and you restore them from paper.
- **"taking longer than usual" is normal over mobile Tor.** Each wait shows "about N s left", then "a little slower than usual", then "taking longer than usual". A slow circuit shows it for about 30 s; in the project's phone swap it appeared at 0:24 and the transfer finished at 23.5 s.

| Step, on the founder's phone (Tor Browser, Android) | Time |
|---|---|
| faucet, the proof of work for the EVM claim | 103 s |
| faucet, the shielded test ZEC claim | 0.8 s of proof of work; found by the wallet 104 s later |
| p00l transfer, proof in the tab | 0.60 to 0.93 s |
| swap, proof in the tab | 1.37 s (fee note 1.65 s) |
| swap, payment request to receipt | 10.2 s (fee note 23.5 s) |

## Part 3: on the command line

`p00r` does what the tab does, from the SDK alone and with no front end. Today it has the words, the faucet, the balance, the p00ls, the swap, the Zcash wallet and the bridge. Against the private testnet, a bridge out has run live (shielded test ZEC in 74 s); a bridge back has run live up to its reserve, not yet to its payout.

### Before you start

- **Tor.** `p00r` connects only through a SOCKS5h proxy and never directly. The default is `socks5h://127.0.0.1:9050`, the Tor service's port. With Tor Browser open instead, its port is 9150: add `--proxy socks5h://127.0.0.1:9150`. Without a proxy it stops before any request: "no SOCKS proxy at socks5h://127.0.0.1:9050 … p00r never connects directly".
- **The program.** Build it from the project's source: in `crates/p00r-cli`, `cargo build --release --locked`; the binary is `target/release/p00r`. `p00r help` lists the commands.
- **Never type the words on the command line.** It lands in your shell's history. `p00r` refuses `--words`, `--mnemonic`, `--seed`, `--key` and words after `words restore`. It reads the words from a file only you can read, or from stdin with the typing not shown.

### 1. Your words

Make new words, somewhere nobody can see the screen:

```
p00r words new --show
```

It shows the 24 words once, then what they derive: the EVM address, the shielded address, the viewing keys, the short and full p00l address and the payment link. Write the words on paper. `p00r` keeps no copy and writes no key or word to disk. It shows no birthday height; a tab restoring these words scans our chain from its start.

Put the words in a file only you can read, typed in by hand:

```
umask 077
nano ~/p00r-words.txt
chmod 600 ~/p00r-words.txt
```

One line or several, spaces between the words. A file that others can read, owned by another user, or a link is refused before it is read.

Check it, and see the public parts again:

```
p00r --words-file ~/p00r-words.txt words restore
```

### 2. Test coins

```
p00r --words-file ~/p00r-words.txt faucet claim 'p00r-…'
```

The code, or the whole link it came in, in quotes. To keep it out of the shell's history too, pass `-` and type it on stdin. The progress lines show the proof of work, then the coins arriving. In the project's runs it took 58.5 s and 49.1 s.

It pays the same as in the tab. `--no-zec` claims only the EVM side. `p00r` does not yet scan our Zcash test chain, so it says that the shielded test ZEC was sent and does not check its arrival; restore the words in a tab to see it.

| p00r says | Meaning |
|---|---|
| the faucet does not know this code, or it was used already: each code pays once | a spent or unknown code |
| that is not a faucet code: p00r- and 32 characters 0-9 and a-f | not a code; nothing was sent |
| no SOCKS proxy at … | Tor is not running on that port: start it, or use `--proxy` |

### 3. Balance

```
p00r --words-file ~/p00r-words.txt balance
p00r balance --address 0x…
```

ETH, tzZEC, pUSD, pBTC and pETH at the address, read through the site's own RPC. `--json` gives machine-readable output for every command.

### 4. Your invite code

The p00l relayer and the swap desk ask for your invite code on every action, as in the tab. `p00r` takes it from `--code`, or from the `P00R_CODE` environment variable, and never prints it. In a shared shell, or anywhere others can list your processes, use the variable: a code on the command line lands in your shell's history and in the process list. To set it without the typing shown:

```
read -rs P00R_CODE && export P00R_CODE
```

Paste the code (or the link it came in) and press Enter. Without a code, `p00r pool deposit`, `send`, `withdraw` and `swap` stop before any request: "the pool relayer and the swap desk need your invite code … with --code or P00R_CODE". `pool balance` needs no code.

### 5. Your p00l address

```
p00r --words-file ~/p00r-words.txt words restore
```

Among the public parts it shows three lines for the p00l:

| Line | Use |
|---|---|
| `p00l address (short)` | works for a send when its key is published in the key registry; otherwise give the full address or the payment link |
| `p00l address (full)` | always works. The swap desk pays to the full address, and `p00r` sends it for you |
| `p00l payment link` | carries the key, like the full address, as a link |

Give the full address or the payment link to whoever pays you inside a p00l.

To make the short address (and a name, section 12) work on its own, publish your p00l key once:

```
p00r --words-file ~/p00r-words.txt pool register --check
p00r --words-file ~/p00r-words.txt pool register
```

`--check` only reads the key registry and says "already published" or "not published". `pool register` signs a registration with a second key of your words (`m/44'/60'/0'/0/1`, not the key of your trips) and the house executor sends it: no ETH, no invite code. It reads the registry first; when your key is already there it says "already published" and sends nothing. The registration is public: anyone can see that this second 0x address receives at your short p00l address. Payments to it stay private.

### 6. The p00l

The p00l is the same one the tab uses; your notes are made from your 24 words, so the tab and `p00r` see the same balance. `ASSET` is tzZEC, pUSD, pBTC or pETH; `AMOUNT` is in whole units (`0.2`). Every command below takes `--json`.

**It is slow to start, currently.** Each p00l command first reads the p00l's logs from its first block, in ranges over Tor; in the project's run this took about 30 s of each command's time. A saved read point is being added, which will remove most of it.

**Balance**, your notes per asset:

```
p00r --words-file ~/p00r-words.txt pool balance
```

It also checks that the p00l's root computed on your machine equals the one on chain.

**Deposit**, from your EVM address into the p00l. You sign a permit and the deposit on your machine; the house's relayer sends them, for a fee in the same asset:

```
p00r --words-file ~/p00r-words.txt pool deposit tzZEC 0.2
```

A deposit is public: the asset, the amount and your EVM address. Keep a little test zZEC in the p00l: the relayer fee of every send and withdrawal is paid from a test zZEC note.

**Send**, a private transfer inside the p00l. The proof is made on your machine; the relayer's fee is in test zZEC:

```
p00r --words-file ~/p00r-words.txt pool send 'p00rpool1…' tzZEC 0.01
```

The recipient is a full p00l address, a short one whose key is in the key registry, a payment link, or a 0x address that registered a p00l address. To an unregistered 0x it stops: "not sent: … You may withdraw to it instead", with the `pool withdraw … --to` command that would do it. A send goes in two parts, like the tab's.

**Withdraw**, out of the p00l to your EVM address, or to another with `--to 0x…`:

```
p00r --words-file ~/p00r-words.txt pool withdraw tzZEC 0.01
```

On the way out the amount and the address are public.

### 7. The swap

The same desk and the same rules as the tab's swap (Part 1, section 8): test assets with no value, the desk's quote, 1 to 1,000 USD a swap, and you trust the house for the payout.

```
p00r --words-file ~/p00r-words.txt swap tzZEC pUSD 0.05
p00r --words-file ~/p00r-words.txt swap pUSD tzZEC 2
```

`p00r` asks the desk for a quote first and shows it in full: the price, the spread, each price's source and age, and the seconds it holds by the chain's clock. Then it asks:

```
swap at this price: pay … tzZEC to the house for … pUSD? [y/N]
```

Only `y` or `yes` pays, and only that quote; anything else, or just Enter, ends with "not confirmed. Nothing was sent." If the quote expires while the question is open, `p00r` refuses ("the quote expired before you answered … nothing was sent. Run it again for a new quote."). `--yes` (or `-y`) pays the quote as soon as it is shown. When your payment leaves change, a small test zZEC fee note to yourself is made first, before the quote, as in the tab.

To see a quote without paying anything:

```
p00r --words-file ~/p00r-words.txt swap quote tzZEC pUSD 0.05
``` The payout comes back by a private transfer in two parts.

### 8. When `p00r` refuses

| p00r says | Meaning |
|---|---|
| not started: a deposit of … takes … with the relayer's fee, and your EVM address … holds … | not enough of that asset at your EVM address; nothing was sent |
| not started: … | a send or withdrawal your notes cannot cover (the line says why, and whether merging your notes helps); nothing was sent |
| not sent: … You may withdraw to it instead … | the recipient has no p00l address; nothing was sent |
| the swap desk said no: … Nothing was sent. | the desk's reason and code, as in the table of Part 1, section 8 |
| not confirmed. Nothing was sent. | you did not answer `y` to the quote |
| that is not an invite code … | the code given is not the one from your invitation |
| on the test network the house LP pays an exit in one fill of 0.00025000 to 0.01000000 test zZEC … | a bridge out outside the house LP's range; nothing was signed |
| … has no single spendable note of … | the bridge back's amount and fee are more than one note of yours: `zec balance`; nothing was signed |
| no LP opened an entry order with room for … | no provider order for that amount in 20 minutes; nothing was signed |
| a bridge back of these words is not finished … | finish it first with `bridge status --wait` |
| the reserve … is still queued at the house executor … the house executor cannot post the fill bond right now; nothing was paid | the house's executor lacks the test ETH for the fill's bond; nothing was paid. The reserve may still be mined until its deadline (10 minutes after you signed): `bridge status --wait` picks it up |
| the reserve was not mined by its deadline … | it never will be; nothing was reserved or paid: `bridge back` starts again |
| fill … 's pay window has passed … | a fill reserved for you can no longer be paid; nothing was paid, and nothing of yours is held |
| not paid: nothing was sent | you did not answer `y` before paying an adopted fill |
| not signed: nothing was sent | you did not answer `y` before signing |

### 9. Times in the project's run

One run against the private testnet on 2026-12-08, the release build over Tor, from a PC. Fees are the relayer's, paid in test coins with no value; the gas of each two-part spend (about 13 million) was paid by the house.

| Command | Result | Whole command | Request to receipt | Proof |
|---|---|---:|---:|---:|
| `pool balance` | 48 notes in the p00l read; the root equal to the one on chain | 36 s | | |
| `pool deposit tzZEC 0.2` | fee 0.00003602 tzZEC | 43 s | | |
| `pool deposit pUSD 5` | fee 0.027009 pUSD | 45 s | | |
| `pool send <full address> tzZEC 0.01` | two parts; fee 0.00052142 tzZEC | 56 s | 15.8 s | 0.5 s |
| `pool withdraw tzZEC 0.01` | fee 0.00052313 tzZEC | 51 s | 12.0 s | 0.7 s |
| `--yes swap tzZEC pUSD 0.05` | 37.473939 pUSD paid by the desk in two parts | 64 s | 10.3 s | |
| `--yes swap pUSD tzZEC 2` | 0.00258906 tzZEC paid in two parts; the fee note made first | 76 s | 11.0 s | |

About 30 s of each whole command is the read of the p00l's logs described in section 6.

### 10. The Zcash wallet

The same shielded wallet as the tab's, from the same words. Its scan has run live inside the bridge out (section 11); `zec send` is tested against local stand-ins only, and this section will give its times when it has run.

```
p00r --words-file ~/p00r-words.txt zec address
p00r --words-file ~/p00r-words.txt --birthday 120000 zec balance
p00r --words-file ~/p00r-words.txt --birthday 120000 zec send utest1… .001
```

- **The birthday.** The height your wallet was made at, written under your words (the tab shows it with new words). `zec address` prints the chain's height now as a birthday for new words. Without `--birthday` (or `P00R_BIRTHDAY`) the scan starts at block 0, as a tab that restores words without one: slower, never wrong.
- **What is kept.** The final blocks `p00r` downloads (public, the same for everyone) stay in your data directory, so the next command reads only the newest ones. `--no-cache` reads everything again; `p00r cache clear` removes them.
- **`zec send`** sends shielded only, to a `utest1…` address, from one note; it asks first (or `--yes`). Our chain's fee is 0.0001 test ZEC.

### 11. Bridge out and back

The same bridge as Part 1, sections 4 to 6, with the same limits; no invite code is needed and no ETH. On 2026-12-08 a bridge out of 0.005 test zZEC ran live and paid shielded test ZEC in 74 s. A bridge back ran live up to its reserve (below); its payment, proof and payout have not yet run live.

```
p00r --words-file ~/p00r-words.txt --birthday 120000 bridge out .005
p00r --words-file ~/p00r-words.txt --birthday 120000 bridge back
p00r --words-file ~/p00r-words.txt --birthday 120000 bridge status --wait
p00r --words-file ~/p00r-words.txt --birthday 120000 bridge back --fill ID
p00r --words-file ~/p00r-words.txt orders
```

- **`bridge out AMOUNT`** (0.00025 to 0.01 test zZEC) shows what you receive and the most the fee can be, and asks before signing (or `--yes`). Then it reports each step with its seconds: order mined, fill reserved, shielded ZEC arrived. It follows the order for up to an hour (`--max-wait S` for less).
- **`bridge back [AMOUNT]`** (default 0.008) shows the payout line and asks; it then finds a provider's order, signs a reserve and hands it to the house executor, pays the provider from your wallet once the fill is reserved, and waits for the payment to be mined. The proof that you paid needs a final checkpoint of our chain on Base, 20 to 60 minutes later. With `--wait` it stays and finishes; without it, it stops there. `p00r bridge status --wait`, later or on another day, goes on with it: the proof made on your machine, the claim handed to the house, and the early payout when a fronter buys it (else the claim's settle time).
- **What is kept, from the reserve on.** The moment the reserve is signed, `p00r` keeps the bridge back sealed to your words, before the executor has sent it. If the executor holds the reserve queued (the first live bridge back found it waiting for test ETH for the fill's bond), `p00r` says the executor's note, waits up to 10 minutes (`--max-wait S`), and then tells you the reserve may still be mined until its deadline: `bridge status --wait` picks it up, pays and proves. A reserve not mined by its deadline never will be; `p00r` says so and nothing was paid.
- **`bridge back --fill ID`** adopts a fill already reserved for your address that `p00r` holds no record of (a tab closed after reserving, or a run older than this rule): it reads the fill, its order and the provider's published receivers from the chain and the site, and pays it while its pay window is open. It asks first, because it cannot see from the chain whether you already paid that fill from a tab: answer `y` only if you did not. `bridge status` with no record lists such fills and offers to pay one; a fill whose window has passed is only reported.
- **`bridge cancel`** shows your open exit and when it expires. `p00r` cannot send a transaction itself; at expiry the house returns the exit's test zZEC to you as credit (`--wait` waits for it). To cancel earlier, send the `cancel` it prints from any EVM wallet holding your words' key, with a little test ETH for gas.
- **`escrow withdraw`** sends your credit in the escrow back to your address; you sign, the house sends it.
- **`orders`** lists your exit orders, fills, withdrawals, credit and balance.
- **The escrow's logs.** The first bridge back (or `orders`) reads the escrow's logs from its deploy block: about 2 minutes over Tor on 2026-12-08 (670,255 blocks). The read is saved as it goes, so the next command reads only the newest blocks; a saved read that disagrees with the escrow is discarded and read again.

Measured: a bridge out's ZEC in 74 s. Expected, from the tab's runs (not yet measured for `p00r`): a bridge back's payout 20 to 60 minutes after the payment, plus a few minutes for the proof and the claim.

### 12. Names (p00rnames)

A name such as `alice.p00r` points to your short p00l address, so others can pay you by name inside a p00l. One name per invite code. The web app does the same in its "names" tab (Part 1, section 7), with the same name key and the same signed messages, so a name claimed here shows there and the other way round.

```
p00r name show alice.p00r
p00r --words-file ~/p00r-words.txt pool register
p00r --words-file ~/p00r-words.txt name claim alice
p00r --words-file ~/p00r-words.txt pay alice.p00r pUSD 5
```

- **`name show NAME`** reads a name's record on chain: owner, expiry, p00l address hash. No words needed.
- **`name claim LABEL`** claims `LABEL.p00r` for a third key of your words (`m/44'/60'/0'/0/2`, the name key) and your short p00l address; the house executor sends it. It needs your invite code (`P00R_CODE` as in section 4, or `--code`), as `pay` does.
- **Your p00l key must be published first.** The registry refuses a name for an address whose key is not in the key registry (the executor says `key_not_published`). `name claim` checks this before signing: when the key is missing it asks to publish it first (`y`), or does so without asking with `--register` (or `--yes`); answer no and it stops and tells you to run `p00r pool register`. When the words are piped in on stdin, nothing can answer the question: use `--words-file`, add `--register`, or run `pool register` first.
- **`pay NAME ASSET AMOUNT`** pays a name inside the p00l; the resolver's answer is checked against the chain's record first. The house's names resolver is not running yet on the test network: until it is, pay a name from the web app ("send to" `alice.p00r`), which reads the record and the key registry itself.

### 13. Between Base and Arbitrum (the multichain p00ls pilot)

The multichain pilot runs p00ls on Base Sepolia and Arbitrum Sepolia, with their routes through a hub on Ethereum Sepolia. Its assets (mUSD, mBTC, mETH) are test tokens with no value. `p00r mc` moves an amount from one p00l to the other: you deposit and exit on the source chain, the house relayer carries the route's root through the hub, and you claim on the destination chain.

```
p00r mc send --from base --to arb --asset mUSD --amount 100 --to-addr 0x…
p00r mc status
p00r mc status --wait
p00r mc claim
```

- **`mc send`** shows the deposit, the amount and the carry fee, and asks first (`--yes` skips the question). It writes a record of the journey before it sends anything (`~/.local/share/p00r/mc/`, readable by you only), then deposits and exits. The amount must be one of the route's listed denominations; `p00r` lists them when it is not. `--to-addr` is where the claim pays out. Without it, the amount stays private in the destination p00l.
- **`mc status`** says where the journey stands, who acts next (you, the house, or the rollup), and the earliest time with its source. From Base, the house proves about 1.3 hours after the push, and the hub receives the root about 5 days later, when Base's dispute game is final. From Arbitrum, it takes about 20 to 52 minutes. Delivery to the destination takes up to 6 minutes on Base and 13 on Arbitrum, and the claim opens 10 minutes after that. `--wait` stays until the claim can be made; run it again later to go on.
- **`mc claim`** makes the claim on the destination p00l and pays out to the address given to `send`.
- **Optional, do it yourself:** `mc push`, `mc forward`, `mc finalize` (from Base) and `mc execute` (from Arbitrum) are the house's steps, and anyone may do them. If you push, only you may forward for the hub's first hour, so `send` leaves the push to the house unless you add `--push`.
- **Today this is the operator's only.** The pilot's p00ls check spends with a stand-in verifier that accepts its operator's transactions only. `mc send` and `mc claim` say so and stop before spending gas when the key is another. A visitor's own transfer needs the real proof on the multichain p00ls, which is the next version. Until then, `mc status` works for anyone with a journey record.

## When something stops

| What you see | What to do |
|---|---|
| "stopped: the reason is below" | read the reason under the card; most say what to do next |
| the onion does not open | wait 30 s and reload; in Tor Browser, "New Tor circuit for this site" |
| a wait shows "taking longer than usual" | normal over Tor for about 30 s; keep the tab open and in front |
| the faucet refuses the code | each code pays once; check it is the code from your invitation |
| "this device's clock is more than two minutes off" | set the device's clock, then ask again |
| the bridge back waits for an order | it keeps looking; "stop waiting" ends the wait |
| an exit is not filled within the hour | it expires and its test zZEC becomes a credit: "withdraw my credit" |
| the swap desk refuses | see the table in the swap section; a refusal at the quote sends nothing |
| `p00r` stops with "not started", "not sent" or "Nothing was sent" | nothing left your wallet; the line says why (Part 3, section 8) |
| the tab was closed or reloaded | "restore my words", with the 24 words and the birthday height |
| anything else | press "copy a report of this tab", read it, and send it to the project if you choose |

## What the site collects

Nothing. The pages set no cookies, count nobody and send no keys. The faucet checks your invite code; the relayers see the transactions they send for you, as the chain does.

Test coins have no value, and nothing is promised. p00rtal is research software, unaudited. Stage: private testnet.
