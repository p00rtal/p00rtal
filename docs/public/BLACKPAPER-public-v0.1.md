# p00rtal: a peer-to-peer bridge to shielded ZEC, post-quantum first

**0xoucan**

Version 0.1 · 2026-12-09 · MIT OR Apache-2.0

> **Research software at the private testnet stage** (Base Sepolia and our own Zcash test chain; test coins only). Nothing described here holds real value, and nothing is audited by professionals: every review so far is an AI pre-audit. The first public version will be a proof of concept on test networks, with test coins, run entirely by the project. Every number below carries the stage it was measured in.

## Abstract

Moving value between Zcash and Ethereum today costs the user either custody or privacy, and the cryptography under most bridges rests on assumptions a large quantum computer would break. p00rtal is a peer-to-peer bridge to shielded ZEC, designed for Ethereum, Base and Arbitrum; today the bridge runs on the Base test network only. One party locks zZEC, an ERC-20 denominated 1:1 with ZEC, in an escrow; the other pays an ordinary shielded Zcash payment to a fresh address and proves it with a small zero-knowledge proof. Ethereum follows Zcash through bonded checkpoints that any watcher can challenge, so nothing is verified on chain unless someone disputes. No one holds the bridged ZEC, and no price feed enters a contract. On the EVM side, zZEC and other assets can sit in p00ls, shielded pools whose transfers and withdrawals are accepted only with hash-based STARK proofs made in the user's browser tab and checked on chain with hashes and field arithmetic alone; a note is spent by proving knowledge of a hash-based key, so who owns it does not rest on any signature or elliptic curve. p00rtal is designed post-quantum first: every layer it owns is post-quantum today or has a planned post-quantum replacement, and section 5 says which is which. It is not post-quantum end to end, and no bridge can be more post-quantum than the chains it settles on: Ethereum's accounts and Zcash's payments rest on elliptic curves, and p00rtal is built to follow both chains as they migrate.

## 1. Introduction

I started p00rtal with a simple question: why should moving value between Zcash and Ethereum mean giving up either privacy or control over our funds?

The paths that exist today each give something up:

| Path | What it costs the user |
|---|---|
| A centralized exchange | Custody, identity, and a record that links both sides |
| Wrapped ZEC under a custodian or a federation | Trust in the custodian or signer set; the way back can be frozen |
| A transparent swap (a hash-time-locked contract) | The Zcash side passes through a transparent address, so amounts and the link become public |

There is a second, slower problem. Elliptic-curve discrete log protects most of what a bridge does: account signatures, proof systems with pairings or curve commitments, and the key exchange that encrypts notes. A large enough quantum computer would let someone forge what rests on it, and read later what was encrypted under it today. Nobody knows when such a machine will exist. A bridge built now will still be running when the question matters, and encrypted data recorded now stays recorded.

So p00rtal has four goals, in this order:

1. **Post-quantum where it can be done today, and an honest list of the rest.** The proofs and the encryption that p00rtal owns move to hashes and lattice-based key exchange first.
2. **Non-custodial.** Nobody holds the bridged ZEC, and no key can move a user's funds.
3. **Decentralized.** Any worker can post, watch, challenge, prove, fill or relay; no single operator holds funds, and a dispute is decided by a proof, not a vote (in the test stages, by the project's attesters; section 7).
4. **Built on Zcash's privacy.** The Zcash side is an ordinary shielded payment in the Ironwood pool, with no change to Zcash consensus.

Three facts about Zcash since its NU7 upgrade shape the design. Payments to other people land in the Ironwood shielded pool. Blocks come every 25 seconds, about 3,456 a day, so verifying every header on Ethereum is out of the question. And the sender of a shielded payment keeps the note's randomness, so it can later prove exactly one output, its value, receiver and memo, without revealing any key.

## 2. Notes and proofs: the bridge out

A user who holds zZEC and wants shielded ZEC opens an **order**. It locks the zZEC in the escrow and commits to 256 fresh Zcash receivers, one per possible fill, as the root of a depth-8 Merkle tree. A receiver root can back one order ever.

A liquidity provider (LP) that holds ZEC fills the order in five steps:

1. **Reserve.** The LP reserves part of the order and posts two bonds, 0.02 ETH and 5% of the fill in zZEC. The escrow assigns the next unused receiver leaf and fixes a last payment height `hPay`.
2. **Pay.** The LP pays exactly the fill's amount to that receiver on Zcash, with the transaction's expiry height at most `hPay` and the fill's binding in the memo.
3. **Claim.** Once a final checkpoint covers the payment, the LP claims the fill with a payment tag and a payment proof.
4. **Watch.** Watchers check the claim off chain and challenge a false one.
5. **Settle.** After an unchallenged window, the escrow releases the zZEC, less the protocol fee, to the LP and returns its bonds.

Because the payment cannot be mined after `hPay`, a delayed payer loses at most its bonds, never its ZEC.

```
 EVM escrow    open ──── reserve ─────────────── claim ──── window ──── settle
                │         │ leaf k, hPay           ▲                      │
                │         ▼                        │                      ▼
 Zcash          │     pay leaf k ── mined ── checkpoint final       zZEC to the LP
                │     memo = fillBinding        (bonded, challengeable)
                └── 256 one-time receivers (Merkle root)
```

*Figure 1. One fill of an order, zZEC to ZEC.*

**The binding.** Each fill has a 32-byte binding that names its chain, escrow, fill, filler and beneficiary:

```
fillBinding = keccak256("p00rtal-fill", chainid, escrow, fillId, filler, beneficiary)
```

The LP writes it into the memo of the paying output, where it is fixed once mined.

**The payment proof.** The LP created the note, so it can prove in zero knowledge, with a Halo2 proof over the Pasta curves (as Zcash itself uses, with no trusted setup), that the note's commitment is in the Ironwood note tree at the checkpoint's root, that it pays the fill's receiver leaf, that its value equals the fill, and that the claim's tag is the note's tag. The proof has seven public inputs, all read from chain state, and is 4,960 bytes. It is checked by watchers, not by the escrow: the EVM has no practical verifier for proofs over these curves. In local testing a laptop proves it in 0.65 to 0.85 s, and a phone verifies it in about 21 ms.

**The payment tag.** A claim names its payment by a one-time tag:

```
paymentTag = Poseidon(DOMAIN, ψ, cmx)
```

Here `cmx` is the note's public commitment and `ψ` a secret derived from the note's randomness. Only the payer, the receiver and a dispute verifier given the opening can link a tag to its Zcash output. A tag settles at most one fill.

**The memo rule.** The receiver of a payment can decrypt it, and could try to present the same note for a second fill in a fresh order. The Halo2 proof cannot see that; the memo can. In a dispute, the statement also requires that the paying output's memo carries this fill's binding. The LP opens that one output to the dispute verifier with a 64-byte sender opening, which reveals that output's plaintext and no key. A replay names a different fill, so its statement is false. Watchers also challenge any two claims that cite the same tag, since at most one can be true.

## 3. The bridge back

The same primitive runs the other way. An LP on the EVM side keeps a **standing offer** of zZEC with its own receivers. A ZEC holder fills it by paying ZEC to one of them, proving the payment and claiming the zZEC.

A ZEC holder often has no ETH for gas or bonds. It can sign a reserve intent, and a worker acting as a **sponsor** reserves the fill on its behalf, posts both bonds, pays the gas and claims with the holder's claim kit. The holder pays the ZEC and is the fill's beneficiary. If the sponsor withholds the claim, the beneficiary can claim the fill itself after a head start of one challenge window, and the sponsor's bonds are forfeited.

On the way back the user would wait for the light client's lag, the confirmations and the challenge window: about 2 to 3 hours at the planned mainnet defaults. A **fronter** takes that wait off the user. The current payout holder signs an offer, and the fronter, in one transaction, pays it at least the signed price in its own zZEC and becomes the payout holder and the fill's only claimant. The fronter carries the fill's risk: if the fill is slashed, voided or expires, it is not refunded, so it checks the payment and takes the payer's dispute opening before it buys.

So two roles supply what a user needs. An LP supplies **inventory**, ZEC on one side and zZEC on the other. A fronter supplies **time**. An LP may front its own fills, and in the design anyone may do either.

**Issuance.** The marketplace moves existing zZEC; it does not create it. On mainnet, zZEC is planned to be minted only against ZEC burned to a published shielded address built from a hash, so that nobody knows a key to spend from it. A mint on Ethereum mainnet needs a validity proof up front, and each checkpoint has a mint cap. The invariant anyone can recompute from both chains:

```
total zZEC = total ZEC burned
```

A burn is irreversible. zZEC turns back into ZEC only through LPs, at the price they quote. There is no redemption guarantee. The proof of concept mints nothing: its test zZEC is a fixed, unbacked supply.

**Prices.** No p00rtal contract reads a price feed. A fill is denominated 1 ZEC : 1 zZEC, and the effective price is a premium in zZEC that the offer's maker signs, at most 25%, and the taker accepts by reserving. A front's price is one the payout holder signs. On the test network, the project's swap desk between the proof of concept's test assets quotes from public price feeds read off chain in its own process, and shows each price's source and age; no contract reads them.

## 4. p00ls

A shielded Zcash payment protects little if the zZEC it buys then sits at a public EVM address. A **p00l** is a shielded pool on the EVM side: value lives in notes, each a commitment in a Merkle tree of depth 24, spent by revealing its nullifier. A p00l holds up to four assets. In the proof of concept they are test zZEC and three mock assets with no value, pUSD, pBTC and pETH.

- **Deposits** are public anyway, since an address sends the coins, so a deposit carries no proof: the contract computes the new note's commitment itself with two Poseidon2 hashes.
- **Transfers** spend notes and create new ones for the receiver's p00l address, encrypted to it; the receiver finds them by trial decryption.
- **Withdrawals** spend notes and pay a public address.
- **Swaps** between a p00l's assets are, in the proof of concept, two private transfers with the project's desk, so the user trusts the desk between the two legs. Live on the private testnet since 2026-12-08 (section 10). An atomic swap between two parties is planned.
- **Relayers** let a user with no ETH act: the user proves, a relayer submits the transaction and pays the gas, and is repaid in the same call, in the asset moved, by an amount fixed inside the user's proof. A relayer can delay a transaction but cannot change it.
- **A first gift of notes.** On the test networks, one faucet claim can also place notes inside the p00l: the tab makes the notes, seals them to the faucet and binds their hash into the signed claim, and the faucet deposits them, so a fresh wallet can send or swap privately with no deposit of its own. The faucet never learns the receiving p00l address; it sees only what each deposit makes public. Live on the private testnet since 2026-12-08.

Every transfer and withdrawal carries a STARK proof made in the user's browser tab, so a note's secrets never leave it. The p00l contract accepts the transaction only if its verifier accepts the proof (section 5).

What is public: each asset's total in a p00l, and the boundary amounts of deposits and withdrawals. What is private: who owns which note, how much, and who pays whom inside the p00l.

**Names.** A p00l address is long, so a p00r name points to it: alice.p00r, for example. A name is claimed with a signed intent that a worker submits, so its owner needs no ETH, and one invite code gives one name in the test stages. To pay alice.p00r, the sender's tab reads the name's record, fetches the p00l key alice published, and checks that the key hashes to the value in the record before it encrypts a note to it; a mismatch stops the payment. A resolver kit, used today by the app's tab and the command line, turns a name into a p00l address, a shielded or transparent Zcash address, or an EVM address, and flags any choice that would pay in public. The endings .p00r, .poor, .pobre and .pauvre share one namespace; endings in the word for "poor" of 15 widely spoken languages are proposed, each waiting for a native speaker's check.

**Between chains.** One p00l address is meant to work on Base and Arbitrum. A note leaves one p00l with an exit proof that binds its destination chain and p00l; the source p00l's outbox sends the root of its exits through Ethereum over the rollups' own messengers, and the owner claims the note on the destination with a second proof against that root. On the test networks Sepolia runs only the hub that relays roots: deploying a p00l there would exceed Sepolia's gas cap for one transaction. Exits and claims use the same proofs and the same verifier code as the p00l of the app. The wait follows each rollup's own withdrawal finality: on the test networks about 5 days from Base Sepolia to Arbitrum Sepolia, and about 45 to 80 minutes back. These p00ls are deployed on the test networks and still being tested: no transfer between the chains has finished yet (section 10).

## 5. Post-quantum proofs

"Post-quantum" here means one exact thing: the security of the part named rests on hash functions, or on a lattice problem standardised for post-quantum key exchange, and not on elliptic-curve discrete log. It is a statement about assumptions, not a claim that a part cannot be broken.

p00rtal is designed post-quantum first: every layer it owns is post-quantum today or has a planned post-quantum replacement, both listed below. It is not post-quantum end to end, and no bridge can be more post-quantum than the chains it settles on: Ethereum's accounts sign with ECDSA and Zcash's payments rest on elliptic curves, so the whole round trip can become post-quantum only after both chains migrate, and p00rtal is built to follow them. The p00ls' STARK proofs are verified directly on chain, with no elliptic-curve SNARK wrapped around them: a wrapper would make the proofs smaller and cheaper, but their soundness would then rest on the wrapper's curve.

**What a post-quantum signature can protect.** A post-quantum signature or proof at the application level protects an operation only if the contract enforces it and no classical path reaches the same value. A p00l note is that case: spending it takes a STARK proof of a hash-based key and no signature at all, so someone who breaks the ECDSA key of the account that deposited it gets that account's remaining balance and approvals, not the note. Such a signature does not protect funds an ECDSA account controls, nor Ethereum's or Zcash's consensus; that is why intents and offers stay ECDSA for now (Figure 7).

**What is built today** (unaudited):

1. **The p00ls' proofs are hash-based.** Transfers and withdrawals are accepted only with STARK proofs, checked on chain by a verifier that uses hashes and field arithmetic and no elliptic curve: the BabyBear field with its degree-4 extension, Keccak-256 Merkle trees and transcript, and FRI with blowup 16, 21 queries and 16 grinding bits. Inside the statements, notes, nullifiers and the note tree use Poseidon2 (width 24 over BabyBear). A spend needs no signature: the proof shows knowledge of each note's spending key, a Poseidon2 preimage, and binds the recipient, the relayer and its fee, so the account that submits the transaction plays no part in who owns a note. The proofs are zero-knowledge by masking: random blinding rows in the trace, a masked split of the quotient, and salted Merkle leaves. A second p00l, deployed on Base Sepolia on 2026-12-07 beside the first, uses larger parameters: a degree-5 extension, 46 queries and 20 grinding bits. Its proof is too large for one Base transaction, so each spend is sent in two: the first checks the lower half of the queries and locks the spent notes for 30 blocks, and the second, from the same sender only, checks the upper half and moves the funds. The app uses this p00l since 2026-12-07; notes in the first stay withdrawable. The same verifier code was deployed on Arbitrum Sepolia on 2026-12-08 for the p00ls between chains, and every deploy now checks that a verifier's code is that build before anything uses it.
2. **Notes are encrypted with a hybrid key exchange, with one gap.** Each p00l note is encrypted under X25519 combined with ML-KEM-768 (FIPS 203) over both shared secrets, both ciphertexts and both public keys. In the p00l app as deployed, though, a p00l address derives its X25519 key and its ML-KEM key from one secret, so someone who breaks X25519 and knows a receiver's address could recover the ML-KEM key and read the notes sent to that address. The fix, a new address version whose two keys are derived separately as the sealed box below already does, is deployed on the private testnet since 2026-12-07 (address version 4); a note sent earlier to a version-3 address keeps privacy against a quantum attacker who knows that address that rests on X25519 alone, and senders now refuse version-3 addresses.
3. **The secrets that travel between parties are sealed the same way.** A claim kit (from the browser tab to the sponsor and fronter) and a dispute opening (from the LP to the dispute verifier) are sealed end to end to the receiver's published hybrid key, whose two keys are derived separately, so they stay private if either assumption holds and do not depend on the transport's key exchange. A browser reaching the project's web server negotiates the hybrid X25519MLKEM768 group.
4. **A quantum pause.** If a break of discrete log is announced, new entries on the escrow side (orders, reserves, fronts, mints) can be paused while every exit, claim, challenge and withdrawal keeps working, and watchers switch to a mode in which they challenge any payment claim its receiver has not confirmed. The p00ls deployed in the proof of concept do not read the switch: pausing p00l deposits was in the earlier p00l's design, and whether later p00ls read it is open. No pause of entries can stop a forged withdrawal if a p00l's proofs ever lost soundness. This makes nothing post-quantum; it limits the damage while the rest moves.

<!-- figure: notes -->

<!-- figure: kems -->

**How sound the hash-based proofs are.** Under the usual conjecture for FRI-based STARKs, the soundness in bits is

```
λ ≈ queries × log2(blowup) + grinding = 21 × 4 + 16 = 100 bits
```

The bounds that are proven today are lower for these parameters: about 53 bits under the Johnson bound and 35 under unique decoding. For the second p00l's parameters there are 62 bits proven under unique decoding and an estimated 101.5 under the Johnson-bound analysis, conditional on a cryptographer's check of that analysis for FRI as it is batched here. The 101.5 is limited by the query term (2^−101.8, at the batching parameter that gives the highest figure) and capped by the batching term (2^−104.3), so more queries alone would add at most about 3 bits. The proven 62 bits, 20 of them from grinding, sit below the top of the attacker the AI pre-audit of section 10 assumes (2^60 to 2^80 hashes). No known attack comes near that cost, but what is proven does not rule it out, so no value rests on this verifier until the cryptographer's check, whichever figure is quoted. If that check is slow or negative, the queries rise until the unique-decoding figure alone meets the target (88 queries for 100 bits). The Ethereum Foundation's soundcalc, an independent calculator, gives 61 under unique decoding for the same parameters, and its Johnson-bound figures depend on a proximity parameter that the cryptographer is asked to settle; we quote no figure of its as ours. The conjecture's 154.5 is only the size of the challenge field, and the conjecture itself is now known to fail near capacity for some codes. All of these are classical bits; the research we rely on shows that such proofs stay sound against quantum attackers in the quantum random-oracle model, and we state no quantum figure until a cryptographer sets one. Before any real value, the p00l verifier needs 100 provable bits confirmed by a cryptographer, and an outside audit.

<!-- figure: soundness -->

**Measured** (local testing): a differential test gives the same calldata to the on-chain verifier and to an independent implementation, 4,309 cases with 0 disagreements and 0 mutated proofs accepted on either side. In headless Firefox on a local chain, a proof took a median of 270 ms and at most 405 ms. A transfer proof averages about 69 kB, down from 103 kB before the gas savings; at gas and ETH prices of 2026-12-03 a private transfer costs about $0.153 on Base and $0.571 on Arbitrum. For the second p00l's two-transaction spend (local testing), the split verifier agrees with the one-transaction verifier on 2,053 cases with 0 disagreements, every signed transaction is at most 82,520 bytes, and a spend costs 12.86 million gas, about $0.290 on Base at the same prices. The note encryption's ML-KEM-768, X25519 and ChaCha20-Poly1305, called as the app calls them, pass all 1,409 of Wycheproof's public test vectors (local testing); that is evidence the libraries are wired correctly, not a certification.

<!-- figure: proofcost -->

<!-- figure: differential -->

**What is not post-quantum yet**, said plainly.

*Owned by p00rtal, each with a planned replacement:*

- **The p00l address's key derivation**, item 2 above: fixed and deployed on 2026-12-07 (address version 4); notes sent earlier to version-3 addresses keep the gap.
- **The payment proof.** The Halo2 proof of section 2 rests on discrete log. In the proof of concept the dispute verifier no longer trusts it: it checks the receiver, amount, tag and memo directly from the dispute opening. Watchers still use it on the honest path. Whatever proof p00rtal uses, a payment can be no more sound than Zcash's own notes.
- **Disputes.** In the test stages, disputes are decided by a set of attesters run by the project, a trust assumption signed with ECDSA, not a proof. The on-chain STARK verifier has been checked on real proofs only for the p00ls.
- **The signatures our contracts check.** Users' signed intents and offers, workers' statements and the switch's ballots are ECDSA. A post-quantum signature on them would protect nothing while the same value sits in an ECDSA account, so they move with Ethereum's accounts. A scheme byte in every signed message type is built and tested on a branch, not in the deployed contracts, so another scheme can be added later without new message types.
- **The burn address.** It is unspendable only under discrete log, so the supply invariant of section 3 depends on it. The proof of concept mints nothing.
- **Transport and releases.** The workers' own TLS clients and SSH to servers are classical; what they carry is either public or sealed as above. So are the signatures that let a browser trust the page it runs: the web certificate, the onion service's identity and the release signature. A hash-based release signature is planned; the onion's identity is Tor's.

*Inherited, moving when Ethereum and Zcash move:*

- **Ethereum accounts and settlement.** Every transaction, every stealth receiver and every account a withdrawal pays is an ECDSA account, and Ethereum's consensus and the rollups' settlement rest on elliptic curves too.
- **Zcash's own cryptography.** Ironwood payments, their note commitments, signatures and note encryption, and their Halo2 proofs rest on elliptic curves, like Orchard's. Notes recorded on Zcash could, in principle, be decrypted later by a quantum computer.
- **Tor's and Nym's handshakes.**

<!-- figure: signatures -->

**The plan**, each piece with its own tests before it counts:

1. **The note-key fix:** a new p00l address version whose two keys are derived separately. Deployed on the private testnet on 2026-12-07.
2. **Checkpoint disputes on hashes alone.** A bisection over the disputed span of Zcash headers, ending in an on-chain check of one header with the EVM's SHA-256 and BLAKE2b precompiles: no prover and no curve. The one-header check is built: on 17,703 test cases from our test chain's headers and their mutations it agreed with the Zcash node's verdicts in every case, at about 0.33 to 0.42 million gas per header (local testing).
3. **100 provable bits** for the p00l proofs: built as a second parameter set, with 62 bits proven under unique decoding and an estimated 101.5 under the Johnson-bound analysis, limited by its query term and conditional on a cryptographer's check (classical bits); deployed on Base Sepolia and used by the app since 2026-12-07. Next, the cryptographer's check.
4. **Payment disputes as a zero-knowledge STARK** of the payment statement, and signed receiver confirmations for the quantum mode.
5. **Signatures** move when Ethereum's account migration is final; no post-quantum verifier is deployed while value sits in ECDSA accounts.
6. **The burn address** is decided from a cryptographer's answer before the public testnet.
7. **A hash-based signature on releases**, beside today's.

When these pass, the claim this plan supports is: post-quantum for the layers p00rtal owns; recorded p00l notes private if either X25519 or ML-KEM-768 holds; checkpoint disputes on hashes alone; payments as sound as Zcash's own; Ethereum accounts following Ethereum's upgrades. Not stronger than that, and not end to end until both chains migrate.

## 6. Workers and incentives

Every role runs in one program, `p00r-worker`, on hardware people already have. In the design anyone runs any role:

| Role | Work | Paid by |
|---|---|---|
| Poster | Posts bonded checkpoints of Zcash and answers challenges on them | The header pool, below |
| Watcher | Checks every checkpoint and claim against its own view of Zcash; challenges lies | Half of the liar's bonds |
| Prover | Answers challenges on true statements | The failed challenger's bond |
| LP | Fills orders, pays or receives ZEC, proves payments | Par plus the premium it quotes |
| Fronter | Buys fills' payouts so users need not wait | Its spread |
| Sponsor, executor | Submits users' signed intents, posts bonds, pays gas | The fee the user signed |
| Relayer | Submits p00l transactions | A fee in the asset moved, fixed in the user's proof |

In the design, a phone can watch, post checkpoints, run a small LP and hold a wallet. The planned server tiers are a cheap VPS (1 vCPU, 1 GB, $4.50 a month) for posting and watching, and a medium VPS for LPs and a Zcash node. Heavy proofs are rare by design and can use rented GPUs.

Participants are paid by fees. The protocol fee is set per deployment and immutable after it (25 basis points of the fill by default, at most 1%). Half goes to the **header pool**, which pays checkpoint posters; half goes to a project treasury, capped at 25 ZEC per 30-day epoch, with the excess also going to the header pool. Each checkpoint takes a share of the pool proportional to the blocks it covers:

```
reward = pool × newBlocks / poolDrainBlocks      (at most 10% of the pool)
```

with `poolDrainBlocks` a week of blocks by default. A reward becomes payable only after its week plus a 4-day dispute buffer, so a later slash can forfeit it.

On a fill with premium `p`, a share `s` of the premium (15% by default) joins the protocol fee and the LP keeps the rest:

```
payout to the LP  = amount − fee + (1 − s) × p
to the protocol   = fee + s × p
```

The same 15% share applies to a fronter's spread and to intent fees, so a fee cannot be moved into a channel that skips it.

## 7. Disputes and safety

**Checkpoints.** A checkpoint records a Zcash height, its block hash, its cumulative chain work and the Ironwood note-tree root. A poster bonds it (0.01 ETH by default), and it becomes final only after its challenge window (1 hour on Ethereum by default, longer on Base and Arbitrum). Among competing checkpoints, the one with the most chain work leads.

**Challenges.** Any watcher may challenge a checkpoint or a claim with a bond of

```
bond = max(0.02 ETH, 800,000 gas × basefee)
```

so a challenge always covers an honest responder's gas. A challenge is committed first and revealed later, so copying one seen in the mempool earns nothing. A challenged statement must be answered within a 6-hour window, then a 66-hour late window. An unanswered challenge slashes the bond: half to a challenger that committed first, the rest burned or pooled. Value forfeited by a fault never goes to a party that could be the faulting one.

**What the security rests on.** p00rtal does not assume an honest majority of workers. Even 99% of workers cannot finalize a false checkpoint or claim while one honest party that can see the lie is online and gets its challenge included. It does assume that:

1. for every false statement, one honest party that can see it is online during its window and its challenge is included on chain;
2. for every challenged true statement, someone holding its evidence answers in time; for a payment, that is the payer or someone it gave its opening to;
3. the dispute verifier accepts no false statement and can prove every true one;
4. the light client follows the most-work Zcash chain at the checkpoint depth;
5. the bonds and caps hold at the prices modelled.

**Bounding a reorg.** Settlement against Zcash anchors is capped by the proof-of-work subsidy behind them. Each queue's cap is a share κ of the Zcash block subsidy of the blocks behind its anchor, and the shares of every queue on every chain sum to at most 0.6:

```
Σ κ ≤ 0.6        (at the NU7 subsidy: at most about 1,080 ZEC a day across all chains, a model)
```

so a fork deep enough to steal must cost more than it can collect. A settlement over a cap waits in a first-in-first-out queue.

**Open problems.** The proof that the light client follows the most-work chain is not built; this blocks mainnet. In the test stages, disputes are decided by the project's attesters, with an expiry of at most 90 days and a refusal to deploy on mainnet chain ids. A long backstop (45 days by default) turns a stalled light client into a delay rather than a loss.

**A bounded pause.** Each EVM chain has one switch that pauses new entries only, on the escrow side: new orders, reserves, fronts and mints. It never blocks a fill already reserved, a claim, a challenge, a refund or a withdrawal, and it cannot move funds. The p00ls of the proof of concept do not read it: pausing p00l deposits was in the earlier p00l's design, and whether later p00ls read it is open. On the private testnet a one-key stand-in for the project's multisig triggers it. A pause lasts at most 24 hours unless active workers ratify it, and a scope is paused at most 14 days in any 30. No contract has an owner or an upgrade key.

## 8. Privacy

| Where | Hidden | Public |
|---|---|---|
| Zcash | The transaction, sender, receiver, note and memo, as for any shielded payment | An ordinary Ironwood transaction |
| EVM escrow | The Zcash transaction id (never posted), and which Zcash output paid the fill | Order and fill amounts, EVM addresses, fill status, the payment tag, the checkpoint |
| A dispute | Everything but one output | That output's plaintext, to the verifier |
| p00ls | Who owns which note, how much, who pays whom | Each asset's total, deposit and withdrawal amounts |
| Stealth receivers | Which of a user's addresses received a transfer between EVM chains or a worker's reward: each payment goes to a fresh one-time address | The transfer itself, its amount and its timing |
| Worker network | Operators' IP addresses | Gas keys and their on-chain actions |
| The app and its services | Testers' IP addresses: an onion service only, with no IP records | What a tester does on chain, as in the rows above |

On mainnet the escrow accepts only shielded payments by default. Workers verify payments without spending keys or viewing keys: the Halo2 proof needs neither, and a dispute opening reveals one output, not a key. In the design, workers read chain data over Tor and send transactions over the Nym mixnet, falling back to Tor; on the private testnet they use Tor.

**Tor, and what it does not do.** On the private testnet the app and every service it calls run only as a Tor onion service, so we never see testers' IP addresses, and our servers keep no IP records: no access log on the web server, no peer cache on the Zcash node, and capped logs that are checked for addresses. Our workers reach the test chains through Tor too. A visitor uses Tor Browser on a PC or a phone; the command line, `p00r`, reaches the onion through Tor as well. Tor hides a visitor's IP address from us and from the network in between; it does not make what the visitor does on chain private: the p00ls and shielded ZEC do that part. Planned, not built: a clearnet page whose requests go through the Nym mixnet, for readers without Tor Browser.

On the EVM side two tools work at different strengths. **Stealth addresses** (ERC-5564) are the light one: the receiver publishes a meta-address once, and the sender's client derives a fresh one-time address for each payment that only the receiver can find and spend, announced on chain in the standard's format. Transfers between Ethereum, Base and Arbitrum and workers' rewards pay to stealth addresses by default, and the wallet never funds a stealth address from, or sweeps it into, a known address. A stealth address hides who received, not the payment: the two legs of a transfer share a hash, and amount and timing stay public. **p00ls** are the strong one: inside a p00l, owners, amounts and the links between payer and payee are hidden. Status: the hashlock contract for transfers between EVM chains announces each stealth payment; the wallet's stealth derivation is designed and not built yet.

Privacy has limits worth stating. The fill amount on the EVM side equals the shielded note's value, so amount and timing can correlate a fill with other activity; round amounts help. A p00l's deposits and withdrawals are public, and a small p00l gives a small anonymity set.

## 9. Upgrades and assets

Contracts are deployed without an owner or an upgrade key. A change ships as a new generation of contracts that users opt into. A note can move to a new generation privately: the user's tab picks the new note and derives a one-time address from it, withdraws to that address, and anyone can then deposit its balance into the new p00l for exactly that note; the asset, amount and time are public, as for any withdrawal, and who owns the note is not (designed, not built). A generation's migration path has to be ready before its proof system weakens: once a proof can be forged, the old p00l can no longer tell a real spend from a false one.

A governance protocol for upgrades and new p00l assets is being researched; nothing is decided or built.

## 10. What is built and what is next

Stages are always named: local testing, LAN testing, private testnet, private-chain invite-only beta, public testnet, mainnet. Each ends when its checks pass, not on a date. p00rtal is at the **private testnet** (since 2026-12-06: Base Sepolia and our own Zcash test chain, every worker run by the project on three rented servers); the invite-only beta is next.

On the test networks, private testnet unless named otherwise:

- the founder's tests of 2026-12-08 and 2026-12-09, in Tor Browser on a desktop: the bridge to shielded ZEC ran end to end several times; a bridge back settled, another was resumed after a reload (next item), and one waited because no LP had an entry order open (the house LP now keeps one open); in the p00l, a deposit, a private send to a p00r name (the name resolved, its p00l key checked against the record, the STARK proof made in the tab in 0.5 to 3 s, the spend mined in about 15 s, its 12.9 million gas paid by the project's relayer), a withdrawal, and swaps of all six pairs of the four test assets; a faucet gift of notes used for a first private send with no deposit; a name claimed; and the explorer showing the wallet's shielded history from its viewing key, scanned in the tab;
- a bridge back that was paid survives a reload: the tab finds its own payment again with its outgoing viewing key, then proves and claims as if it had never closed;
- a first round trip through both directions, by the founder in the visitor's place, on 2026-12-07: the house LP paid the bridge out on Zcash 20 s after the visitor's order opened, and both fills settled on chain 1 h 17 min after the first signature, most of it spent waiting for a final checkpoint and the claim window;
- the second p00l of section 5, deployed beside the first on 2026-12-07 and used by the app since: a phone in Tor Browser proved its spends in 0.6 to 1.65 s (a PC: 0.6 to 1.1 s), each spend landing in two transactions of about 12.9 million gas together, and paid 10 pUSD to a plain 0x address privately, the receiver's p00l key read from the p00l key registry;
- swaps inside the p00l, live over the onion since 2026-12-08: the first four between test zZEC and pUSD, from a PC and a phone, in the guided and the advanced view, in both directions; each payout was exactly the quote and landed about 5 to 12 s after the payment, and the relayer's fee is about 0.0005 test zZEC a spend. The desk is run by the project, the assets have no value, and its prices come from public feeds, labelled with their source and age; since 2026-12-09 the visitor sees the desk's quote before committing;
- a near-instant bridge back since 2026-12-09, on our test chain only: the house fronts as soon as the payment is in its node's mempool, which the house can risk because it mines that chain. Measured locally without Tor, five runs a route: the bridge back is received a median 6 s after the payment (36 s before), and a bridge out is seen in a median 15 s; the live time over Tor is still to be timed. Mainnet keeps fronting after a final checkpoint until a design for it is found;
- p00r names on Base Sepolia since 2026-12-08, with the endings .p00r, .poor, .pobre and .pauvre, claimed from the app and from the command line;
- the p00ls between chains of section 4, deployed on 2026-12-08 on Ethereum Sepolia (the hub only), Base Sepolia and Arbitrum Sepolia, and still being tested, in two sets: a measurement pilot whose stand-in checker takes only the operator's spends, and a visitor set whose p00ls check real P2 proofs from any key. Three transfers from Base Sepolia to Arbitrum Sepolia are on their way: two by the operator, whose roots are proven on Ethereum Sepolia and which finish no earlier than 2026-12-13, and the first with a fresh visitor key run by the project, 100 test mUSD, proven on Ethereum Sepolia, whose finalize and claim open about 2026-12-14, after Base's withdrawal window of about 5 days. None has finished. The way back, Arbitrum Sepolia to Base Sepolia, has not started, and a claim on Arbitrum at that size (about 80 KB of calldata) is untested. The bridge to shielded ZEC is on Base Sepolia only: Ethereum Sepolia holds the hub and Arbitrum Sepolia a p00l, with no escrow for ZEC on either;
- a command line for visitors, `p00r`, built on the same SDK as the app, that runs the bridge both ways, the p00ls, the swap and names over Tor, never connecting directly: a bridge out put shielded test ZEC in its wallet 74 s after the command, and a bridge back was paid out by a fronter 63 s after its final checkpoint, which itself took about 53 minutes;
- the house LP, after two fixes on 2026-12-07 (a spending cap and event reads too slow for Base's blocks), paid a fill on our Zcash chain 42 s after reserving it;
- a faucet that pays, once per invite code, test ZEC on our chain and test zZEC (0.1 a claim since 2026-12-09), pUSD, pBTC and pETH on Base Sepolia;
- a pilot of the zZEC registry that carries zZEC from Ethereum to Base and Arbitrum over each rollup's own messenger, run toward the public testnet on Sepolia, Base Sepolia and Arbitrum Sepolia: every step passed, with the Zcash side stood in by test contracts; a message took a median of 338.5 s to reach Base Sepolia and 711 s to reach Arbitrum Sepolia.

Built and tested on one PC, local testing, unaudited:

- the escrow contracts, the light client, the payment proof and the memo rule; on 2026-12-04 the contract suite ran 1,161 tests passed, 0 failed, 1 skipped;
- a simulation of Zcash and three EVM chains with phones and an adversary: 42 of 42 scenarios with every safety counter at 0;
- the p00ls with hash-based proofs made in the browser, hybrid note encryption, the relayer and the swap desk;
- the round trip in a browser tab, against local chains: the whole proof of concept, keys to swap, in under 3 minutes;
- a six-hour rehearsal of the whole bridge in containers, with every safety counter at 0;
- the one-header check of section 5;
- the faucet's gift of p00l notes of section 4: six deposits on a local chain, and a first private send 2.9 s after the coins arrived, with no deposit and no gas from the tab.

<!-- figure: rehearsal -->

<!-- figure: speedrun -->

Re-counted on 2026-12-08 against the current code, the proof of concept passes 13 of the 53 checks it needs, the private testnet 7 of its 21, and 7 of the 15 post-quantum checks pass. The rule is strict on purpose: a check that passed before its code changed counts again only once it is re-run, and many of the others passed earlier and wait for that re-run.

**Reviews: an AI pre-audit, not an audit.** No professional has audited p00rtal. On 2026-12-09 an AI pre-audit, six reviewers working blind, read the p00l's STARK verifier, the p00l contract, the soundness claim of section 5, and the name and fronting code that landed that day. It found 0 Critical, 1 High, 5 Medium and 6 Low issues, and no way to make the on-chain verifier accept a false statement, to double-spend, or to take someone's note. The High (the command line re-signing a transferred name's old records as the new owner's) and two Mediums (a name rule that failed open on an empty log answer, and an off-chain Rust verifier that accepted a proof with no queries; the on-chain verifier was not affected) are fixed and deployed on the private testnet the same day. Of the other three Mediums, two are in the fronting code and matter once outside fronters are admitted, and one is the soundness claim, now worded as section 5 has it, with the cryptographer's check before any value; those two fronting fixes and the 6 Lows are scheduled before the public testnet. Earlier AI pre-audits of the bridge core, the p00ls and the STARK verifiers found no Critical or High issue; their fixes are in, and one Medium on the p00ls stays open until a full exit is built into the p00l's statement, before anything of value. One of them, of the p00ls between chains with real P2 proofs and visitors as the attackers, refused all 132,000 altered proofs and altered fields it tried and found 2 Low and 4 Info issues, both Lows fixed. **An open challenge:** forge a withdrawal from a p00l on the test network without owning its notes; the reward will be announced.

48 contracts live on the three test networks were checked privately against their source, all exact, and on 2026-12-09 the 38 contracts of both sets of p00ls between chains, the visitor set included, were read on chain again: all 38 match the source; verified source is not yet published on Sourcify or the explorers.

<!-- figure: gates -->

The stages:

1. **Private testnet** (now). The proof of concept on the Base Sepolia test network with a Zcash test chain the project runs, on rented servers, with test coins only. Visitors with a code bridge both ways in the browser. The project runs every worker, enforced by a list of keys fixed at deployment that refuses mainnet chain ids, so in this stage one party stands behind every role.
2. **Private-chain invite-only beta.** Invited testers run workers the project does not run.
3. **Public testnet.** The Zcash testnet with Sepolia, Base Sepolia and Arbitrum Sepolia; proofs replace the project's attesters.
4. **Mainnet**, only after an independent paid audit, a legal review, the most-work proof, the capped burn mint, and a per-fill cap that starts at 0.01 ZEC.

Under study, not built: aggregating many p00l spends into one hash-based proof made by a worker (estimated about 6 times cheaper per spend at 8 spends and 16 times at 32, which would also end the two-transaction split), batching users' signed intents into one relayer transaction, the private migration of section 9, and intents signed with both ECDSA and ML-DSA, for chains that ship a post-quantum signature check.

## 11. Conclusion

p00rtal rests on a few ideas: the payer proves its own shielded payment; Ethereum checks Zcash only when someone disputes; each payment is bound to one fill; ordinary hardware is enough to verify; and the parts p00rtal owns move to hash-based and lattice-based cryptography first. p00rtal is designed post-quantum first: every layer it owns is post-quantum today or has a planned post-quantum replacement. Today a p00l note is spent only with a hash-based proof of a hash-based key, and its encryption is a hybrid with ML-KEM-768 whose key derivation was fixed and deployed on 2026-12-07 (section 5). The payment proof, the signatures our contracts check, disputes, the burn address and parts of the transport are not post-quantum yet, and section 5 gives the plan for each. End to end p00rtal cannot be post-quantum until Ethereum and Zcash migrate, and it is built to follow them.

I would rather publish those limits now than pretend that passing tests is the same as being secure. Until its mainnet checks pass, p00rtal is research software and should not hold real value. If the approach interests you, read the code when it is published, test it on the test networks, send questions and criticism, and try the open challenge of section 10: forge a withdrawal from a p00l.

have f00n staying p00r

## References

1. S. Nakamoto, "Bitcoin: A Peer-to-Peer Electronic Cash System", 2008.
2. D. Hopwood, S. Bowe, T. Hornby, N. Wilcox, "Zcash Protocol Specification", version 2026.9.1 [NU7]: <https://zips.z.cash/protocol/protocol.pdf>
3. Zcash Improvement Proposals: ZIP 203 (transaction expiry), ZIP 212 (note plaintext randomness), ZIP 218 (25-second blocks), ZIP 244 (transaction identifiers), ZIP 302 (memo format), ZIP 2005 (Ironwood), ZIP 2006 (Orchard restricted to self-transfers): <https://zips.z.cash/>
4. The Halo2 book: <https://zcash.github.io/halo2/>
5. E. Ben-Sasson, I. Bentov, Y. Horesh, M. Riabzev, "Fast Reed-Solomon Interactive Oracle Proofs of Proximity", ICALP 2018.
6. E. Ben-Sasson, D. Carmon, Y. Ishai, S. Kopparty, S. Saraf, "Proximity Gaps for Reed-Solomon Codes", FOCS 2020.
7. U. Haböck, "A summary on the FRI low degree test", IACR ePrint 2022/1216.
8. StarkWare, "ethSTARK Documentation", IACR ePrint 2021/582.
9. U. Haböck, Al Kindi, "A note on adding zero-knowledge to STARKs", IACR ePrint 2024/1037, §4.2.
10. E. Ben-Sasson, A. Chiesa, N. Spooner, "Interactive Oracle Proofs", TCC 2016-B, §6.
11. L. Grassi, D. Khovratovich, M. Schofnegger, "Poseidon2: A Faster Version of the Poseidon Hash Function", IACR ePrint 2023/323.
12. NIST, FIPS 203, "Module-Lattice-Based Key-Encapsulation Mechanism Standard" (ML-KEM).
13. EIP-712, typed structured data signing: <https://eips.ethereum.org/EIPS/eip-712>
14. Tor: <https://www.torproject.org/> and the Nym mixnet: <https://nym.com/>
