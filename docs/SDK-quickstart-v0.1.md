# SDK quickstart: building on the Rust SDK (v0.1)

**Status:** reference, 2026-12-09. **Stage: private testnet** (Base Sepolia, chain 84532, and the project's own Zcash test chain, behind a Tor onion). Unaudited. Test coins have no value.

This is the integrator's view: how a program outside the project calls the Rust SDK for every flow of the proof of concept. The flows are the bridge to shielded ZEC and back, the p00l, the swap desk, p00rnames and a send between EVM chains. The worked example is [`tools/sdk-demo`](../tools/sdk-demo), the program `p00r-sdk-demo`. It calls the SDK as library functions, one subcommand per step, and runs no `p00r` command. Every excerpt below comes from [`tools/sdk-demo/src/lib.rs`](../tools/sdk-demo/src/lib.rs).

## 1. The layers

| Layer | Crate | What it does | I/O |
|---|---|---|---|
| Core | `p00r_sdk` | EIP-712 digests and signing, the order and intent types, calldata and state decoding, the swap desk's quote, the p00rnames typed data and resolver kit, the multichain journey's verdict | none (no_std, wasm32, Android) |
| Transport | `p00r_sdk::net` (feature `net`) | `Transport`: HTTP through a SOCKS5h proxy only, or this machine's loopback for local testing; the site's `Config` and its JSON-RPC relay `Rpc`; `test_chain_ok` | std, network |
| Keys | `p00r_sdk_wasm::seed` | the 24 words' keys (BIP-39; EVM keys at m/44'/60'/0'/0/i) | none |
| Flows | `p00r_cli::{pool, desk, name, keyreg, zec, escrow, bridge, mc}` | the p00l wallet with its STARK proofs made locally, the Zcash light wallet, the bridge's exit and entry, the desk, p00rnames, the multichain journey | through a `Transport` |

`p00r_sdk::net` came out of the command line on 2026-12-09. The `p00r` binary now sends through that same code: `crates/p00r-cli/src/transport.rs` and `site.rs` re-export it. The flows stay in the `p00r_cli` library for now. They need the p00l prover (`p00r-pool-wasm`) and the Zcash wallet (`p00r-zweb`). Those crates depend on `p00r-sdk`, and `p00r-sdk-wasm` depends on it too, so moving the flows into `p00r-sdk` would make a dependency cycle. The next split is a separate client crate, `p00r-client`, which `p00r` and `p00r-sdk-demo` would both depend on.

`Cargo.toml` of a program on the SDK:

```toml
[dependencies]
p00r-sdk = { path = "../../crates/p00r-sdk", features = ["net"] }
p00r-sdk-wasm = { path = "../../crates/p00r-sdk-wasm" }
p00r-cli = { path = "../../crates/p00r-cli", default-features = false }   # the flows, as a library (no embedded Tor)
```

## 2. Reaching the site

The site is the private testnet's onion service. Requests go through a SOCKS5h proxy (Tor), and the proxy resolves the onion. `SocksHttp::new` refuses `socks5://` and HTTP proxies, and it refuses to start when nothing listens at the proxy. No request ever goes out directly.

```rust
pub fn transport(o: &Opts) -> Result<(Box<dyn Transport>, bool), String> {
    if let Some(l) = &o.local {
        return Ok((Box::new(LoopbackHttp::new(l).map_err(|e| format!("--local (local testing): {e}"))?), true));
    }
    let proxy = o.proxy.clone().unwrap_or_else(|| DEFAULT_PROXY.into());
    Ok((Box::new(SocksHttp::new(DEFAULT_BASE, &proxy)?), false))
}
```

**Which proxy, and Tor built in.** `transport::choose_proxy(flag, env, local_socks_answers)` gives the order `p00r` uses: a proxy the user passed, else a Tor already answering on 127.0.0.1:9050 or 9150, else `ProxyChoice::Embedded`. With the opt-in feature `tor` (`features = ["net", "tor"]`), `p00r_sdk::net::tor::EmbeddedTor::start(dir, note)` starts that embedded Tor: Arti 0.48 (the worker's pinned version) behind a local SOCKS5 bridge with a random user name and password, and `proxy_url()` is passed to `SocksHttp::new` like any proxy. Every connection goes through Tor, the onion included; there is no direct route. It is opt-in because it adds about 320 to 420 crates to the build and about 13 MB to a release binary (`p00r`: 12.6 MB to 25.5 MB); without it, a program passes a SOCKS5h proxy as above. `p00r` turns it on by default; `p00r-sdk-demo` builds without it.

Before any key signs, the program checks the chain. The site's config must name a test chain, and its relay must answer for that same chain:

```rust
pub fn check_site(t: &dyn Transport, local: bool) -> Result<Config, String> {
    let cfg = Config::fetch(t)?;
    if !site_chain_ok(cfg.chain_id, local) {
        return Err(format!("refused: the site names chain {}; this demo acts on 84532 (or 31337 with --local) only", cfg.chain_id));
    }
    let id = Rpc::new(t).chain_id()?;
    ...
}
```

`p00r_sdk::net::test_chain_ok(id, multichain)` accepts only 84532 and 31337. With `multichain` set, it also accepts 421614 and 11155111. Every mainnet is refused.

## 3. Words, keys and codes

The words come from a file that only the user can read (mode 600 or 400). They never come from the command line. An error never repeats them. Each key is derived when a step needs it, and every seed copy is wiped:

```rust
let raw = read_words_file(p)?;                       // refuses a file others can read
let words = words::check(&words::normalize(raw.expose()))?;
...
let signer = words::evm_signer(s.words()?)?;         // m/44'/60'/0'/0/0
let mut seed = words::seed_bytes(s.words()?)?;
let w = Wallet::open_cached(t, cfg, &seed, signer, Some(code), &say, dir.as_deref());
seed.fill(0);
```

Invite codes come from the environment: `P00R_CODE`, and `P00R_NAME_CODE` for a name claim. They are never printed. A step that signs asks first. Without `--yes`, it stops before signing.

## 4. The flows

**Bridge out (test zZEC to shielded test ZEC).** The flow makes 256 one-time receivers in the Zcash wallet and signs a permit and an exit order locally. The house executor sends them, sealed to its published hybrid key. The step then follows the fill until the shielded ZEC arrives:

```rust
let c = escrow::BridgeCfg::parse(cfg)?;
c.check_trip()?;
let x = escrow::Executor::new(t, &c)?;
let cx = bridge::Ctx::new(escrow::Escrow::new(t, c), x, signer, &say, s.cache_dir());
let zw = zec::ZWallet::open(t, &seed, birthday, chunks, &say)?;
let o = bridge::exit(&cx, &mut zw, v, &|l: &str| s.confirm(&format!("{l}. Sign?")), 3600)?;
```

**Bridge back (shielded test ZEC to test zZEC).** The flow reserves an LP's order and pays its receiver from the wallet. Where the site offers the early front, the house fronter buys the payout seconds after the payment, and the test zZEC is in the address. Otherwise the flow proves the payment with the Lane P proof, made locally at a final checkpoint, then follows the claim. With `wait`, the CLI also makes the Lane P proof for the house after an early front, which takes 20–40 minutes more. `cx.prove_after_front = false` ends the wait at the payout instead, and the house proves from the opening it holds. `cx.times` holds when this run paid and when it saw the payout. A sealed record (`bridge::Record`) lets an interrupted run continue:

```rust
cx.prove_after_front = false;
match bridge::back(&cx, &mut zw, rec.as_ref(), v, &confirm, s.o.wait)? {
    bridge::Back::Done(l) => Ok(received_line(&l, &cx.times.borrow())),  // "received 12.3 s after the payment ..."
    bridge::Back::Waiting(l) => Ok(format!("waiting ...: {l}")),
    bridge::Back::Failed(l) => Err(l),
}
```

**The p00l.** A deposit is a permit and a deposit, signed locally and sent by the pool relayer. A send and a withdrawal carry a STARK proof made on this machine:

```rust
let (tx, fee) = w.deposit(&x, v)?;                                         // pool-deposit
let d = w.transact(&x, v, &json!({"to": full}), Kind::Transfer)?;          // pool-send
let d = w.transact(&x, v, &json!({"recipient": to}), Kind::Withdrawal)?;   // pool-withdraw
```

**Swap, quote first.** The SDK builds the request (`p00r_sdk::swapdesk::quote_body`) and returns a typed `Quote` with its time left on the chain's clock. The program pays that quote and no other:

```rust
let h = desk::quote(&mut w, t, &invite("P00R_CODE")?, &x, &y, v, false)?;      // swap-quote
let left = Rpc::new(t).now().ok().map(|n| h.quote.secs_left(n));
let o = desk::swap(&mut w, t, &code, &x, &y, v, &confirm, &now, &say, &desk::SETTLE_WAITS)?;
```

**p00rnames.** `name-show` reads the record on chain. `name-claim` publishes the p00l key in the key registry first, if it is not already there; the index-1 key signs. The name key (index 2) then signs the SDK's `Claim` digest, and the house executor sends it. `name-pay` checks the resolver's answer against the chain's record, then pays inside the p00l:

```rust
let body = name::claim_body(&owner, &nc, &label, f.addr_hash, b"", rec.nonce + 1, rpc.now()? + 1800, Some(&code))?;
...
let h = name::check_pay(answer.as_ref(), &label, &rec, live)?;
let (full, short) = match w.recipient_by_hash(&h.to_string())? { ... };
```

**A send between EVM chains.** The step deposits on the source p00l and exits to the other one. After the send it only reads, and the SDK reports the phase:

```rust
mc_chains_ok(&[p.hub_chain, p.base.chain_id, p.arb.chain_id])?;   // 84532, 421614, 11155111 only
let plan = mc::plan_send(&cx, &sa)?;
let mut jr = mc::send(&cx, &sa, &plan)?;
let seen = mc::read(&cx, &mut jr)?;
```

## 5. Running it

```sh
cd tools/sdk-demo && cargo build -j2
P00R_CODE=... ./target/debug/p00r-sdk-demo --words-file ~/alice-words.txt \
    --proxy socks5h://127.0.0.1:9050 --yes pool-deposit tzZEC 0.02
```

Each step prints one line on stdout:

```
step pool-deposit  ok       41.3 s  deposited 0.02 tzZEC (relayer fee ...): 0x...; ... in the p00l now (2 notes)
```

`all` runs every step in order, with small amounts. A step that lacks its input is skipped, and the line says why: `--send-to` (for example bob's p00l address), `--name` (for example `charlie.p00r`), `--label` and `--mc-set`. `--skip zb-back` leaves out the slow step. The steps and their options are in `p00r-sdk-demo --help`.

## 6. Tests

`cargo test -j2` in `tools/sdk-demo` covers four things. Words, keys and codes are refused on the command line. Only the test chains are accepted (site and multichain set). The site is checked through the SDK's transport, against a stub. The words file is private and is never echoed. It also checks that the bodies the demo posts equal the shared vectors: the claim body equals `names-v1.json`, field for field and signature for signature, and the quote body is the SDK's, in the tab's key order. The moved transport's own tests (`proxies_and_bases`, `no_proxy_no_request`, `loopback_only`, the patient retries) now run in `p00r-sdk` with `--features net`.
