//! p00r-sdk-demo: an integrator's program on the Rust SDK. **Stage: private testnet** (Base
//! Sepolia, chain 84532, and the project's own Zcash test chain behind a Tor onion; a local anvil,
//! 31337, for local testing; Sepolia and Arbitrum Sepolia for a send between chains). Unaudited.
//! Test coins have no value.
//!
//! Every flow of the proof of concept as library calls, one subcommand per step, each step timed
//! on one line (`step NAME ok|FAIL SECONDS s  WHAT`). No `p00r` command runs: this file is what a
//! program outside the project writes against the SDK (docs/SDK-quickstart-v0.1.md).
//!
//! The layers it uses:
//! - `p00r_sdk` (the core: EIP-712 digests, signing, the swap desk's quote, the names' typed data
//!   and the multichain journey's verdict; pure) and `p00r_sdk::net` (feature `net`: the
//!   transport, SOCKS5h only or this machine's loopback; the site's config and chain relay).
//! - `p00r_sdk_wasm::seed`: the words' keys.
//! - the flows' client layer (`p00r_cli::{pool, desk, name, keyreg, zec, escrow, bridge, mc}`):
//!   the p00l wallet with its STARK proofs made here, the Zcash light wallet, the bridge, the desk,
//!   p00rnames and the multichain journey.
//!
//! What it never does: take the words, a key or an invite code from the command line; print the
//! words, a key or a code; act on a chain other than 84532 or 31337 (and 421614 or 11155111 for
//! `mc-send`); connect anywhere but the SOCKS5h proxy (or, with `--local`, this machine's loopback).

use p00r_cli::pool::{Kind, Recipient, Wallet};
use p00r_cli::secret::{Secret, read_words_file};
use p00r_cli::{bridge, cache, code, desk, escrow, keyreg, mc, name, words, zec};
use p00r_sdk::key::DigestSigner;
use p00r_sdk::net::site::{Config, Rpc, fmt_units};
use p00r_sdk::net::test_chain_ok;
use p00r_sdk::net::transport::{DEFAULT_BASE, DEFAULT_PROXY, LoopbackHttp, Patient, SocksHttp, Transport};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// The steps, in the order `all` runs them.
pub const STEPS: [&str; 11] = ["zb-out", "zb-back", "pool-deposit", "pool-send", "pool-withdraw", "swap-quote", "swap", "name-show", "name-claim", "name-pay", "mc-send"];

pub const HELP: &str = "\
p00r-sdk-demo: every flow of p00rtal as calls to the Rust SDK, one step per subcommand, each timed.
Stage: private testnet (Base Sepolia 84532 and our Zcash test chain, behind a Tor onion). Unaudited.
Test coins have no value.

usage: p00r-sdk-demo --words-file PATH [options] <step> [args]

steps:
  zb-out [AMOUNT]                  test zZEC to shielded test ZEC (default 0.001; 0.00025 to 0.01)
  zb-back [AMOUNT]                 shielded test ZEC to test zZEC (default 0.008); --wait for the payout
  pool-deposit ASSET AMOUNT        from your EVM address into the p00l
  pool-send TO ASSET AMOUNT        a private transfer inside the p00l (TO: a p00l address or link)
  pool-withdraw ASSET AMOUNT       out of the p00l to your EVM address (--to 0x... for another)
  swap-quote FROM TO AMOUNT        the house desk's quote only; nothing is paid
  swap FROM TO AMOUNT              quote first, then that very quote paid (--yes)
  name-show NAME                   a p00rname's record on chain (no words needed)
  name-claim LABEL                 claim LABEL.p00r for your name key (publishes your p00l key first)
  name-pay NAME ASSET AMOUNT       a private p00l transfer to a p00rname
  mc-send FROM TO ASSET AMOUNT     a send between EVM chains (base|arb, mUSD|mBTC|mETH); read only after
  all                              every step above in order, small amounts; a step without its input
                                   (--send-to, --name, --label, --mc-set) is skipped and said

options:
  --words-file PATH   your 24 words, a file only you can read (chmod 600); never the command line
  --proxy URL         SOCKS5h proxy (default socks5h://127.0.0.1:9050); the site is the onion service
  --local URL         LOCAL TESTING: a local stack at http://127.0.0.1:PORT, no proxy, chain 31337
  --yes               sign and send (without it, every step that signs stops before signing)
  --wait              zb-back: wait for the payout: the early front's (seconds) or the claim's (20-60 min)
  --max-wait S        zb-out: follow the fill at most S seconds (default 3600); zb-back: the reserve
  --birthday N        the Zcash wallet's scan start (env P00R_BIRTHDAY; default 0)
  --to 0x...          pool-withdraw: another recipient
  --no-cache          read the p00l and our Zcash chain from the start (no saved read point)
  --skip a,b          all: skip these steps
  --send-to TO        all: pool-send's recipient
  --name NAME         all: name-show's and name-pay's name
  --label LABEL       all: name-claim's label
  --mc-set DIR        mc-send: the deployed set's addresses-<chain>.json (the visitor p00ls)
  --rpc-hub/--rpc-base/--rpc-arb URL   mc-send: the chains' RPCs, through --proxy
  --key-env NAME      mc-send: sign with the hex key in environment variable NAME (never printed)
  --to-addr 0x...     mc-send: paid out to this address on the destination at the claim

environment: P00R_CODE (the invite code of the p00l relayer and the swap desk), P00R_NAME_CODE
(name-claim's invite code; default P00R_CODE), P00R_BIRTHDAY. Codes are never printed.
";

/// The options. The words, keys and codes are never among them.
#[derive(Default, Debug, Clone)]
pub struct Opts {
    pub cmd: Vec<String>,
    pub words_file: Option<PathBuf>,
    pub proxy: Option<String>,
    pub local: Option<String>,
    pub yes: bool,
    pub wait: bool,
    pub no_cache: bool,
    pub birthday: Option<u32>,
    pub max_wait: Option<u64>,
    pub to: Option<String>,
    pub skip: Vec<String>,
    pub send_to: Option<String>,
    pub name: Option<String>,
    pub label: Option<String>,
    pub mc_set: Option<PathBuf>,
    pub rpc: [Option<String>; 3],
    pub key_env: Option<String>,
    pub to_addr: Option<String>,
}

/// The command line. Refuses the words, a key or a code on it (it lands in the shell's history).
pub fn parse(argv: Vec<String>) -> Result<Opts, String> {
    let mut o = Opts::default();
    let mut it = argv.into_iter();
    while let Some(x) = it.next() {
        let mut val = |k: &str| it.next().ok_or_else(|| format!("{k} needs a value"));
        match x.as_str() {
            "--words-file" => o.words_file = Some(PathBuf::from(val("--words-file")?)),
            "--proxy" => o.proxy = Some(val("--proxy")?),
            "--local" => o.local = Some(val("--local")?),
            "--yes" | "-y" => o.yes = true,
            "--wait" => o.wait = true,
            "--no-cache" => o.no_cache = true,
            "--birthday" => o.birthday = Some(val("--birthday")?.trim().parse().map_err(|_| "--birthday: a block height, digits only")?),
            "--max-wait" => o.max_wait = Some(val("--max-wait")?.trim().parse().map_err(|_| "--max-wait: seconds")?),
            "--to" => o.to = Some(val("--to")?),
            "--skip" => o.skip = val("--skip")?.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
            "--send-to" => o.send_to = Some(val("--send-to")?),
            "--name" => o.name = Some(val("--name")?),
            "--label" => o.label = Some(val("--label")?),
            "--mc-set" => o.mc_set = Some(PathBuf::from(val("--mc-set")?)),
            "--rpc-hub" => o.rpc[0] = Some(val("--rpc-hub")?),
            "--rpc-base" => o.rpc[1] = Some(val("--rpc-base")?),
            "--rpc-arb" => o.rpc[2] = Some(val("--rpc-arb")?),
            "--key-env" => o.key_env = Some(val("--key-env")?),
            "--to-addr" => o.to_addr = Some(val("--to-addr")?),
            "-h" | "--help" => o.cmd = vec!["help".into()],
            "--words" | "--mnemonic" | "--seed" | "--key" | "--private-key" | "--code" => {
                return Err(format!("{x}: words, keys and codes are never taken from the command line; use --words-file, --key-env, P00R_CODE"));
            }
            s if s.starts_with('-') => return Err(format!("unknown option {s}; see --help")),
            _ => o.cmd.push(x),
        }
    }
    if let Some(s) = o.skip.iter().find(|s| !STEPS.contains(&s.as_str())) {
        return Err(format!("--skip {s}: not a step"));
    }
    Ok(o)
}

/// The chain the site may name: 84532 always; a local anvil's (31337) only on the loopback.
pub fn site_chain_ok(chain_id: u64, local: bool) -> bool {
    test_chain_ok(chain_id, false) && (chain_id != 31337 || local)
}

/// One step's line: its name, ok or FAIL, its seconds, what it did (never a word, key or code).
pub fn step_line(name: &str, r: &Result<String, String>, secs: f64) -> String {
    match r {
        Ok(d) => format!("step {name:<13} ok   {secs:>8.1} s  {d}"),
        Err(e) => format!("step {name:<13} FAIL {secs:>8.1} s  {e}"),
    }
}

/// Progress from the library, on stderr.
fn say(l: &str) {
    eprintln!("    {l}");
}

/// The site's transport: the onion through the SOCKS5h proxy, or with `--local` the loopback.
pub fn transport(o: &Opts) -> Result<(Box<dyn Transport>, bool), String> {
    if let Some(l) = &o.local {
        return Ok((Box::new(LoopbackHttp::new(l).map_err(|e| format!("--local (local testing): {e}"))?), true));
    }
    let proxy = o.proxy.clone().unwrap_or_else(|| DEFAULT_PROXY.into());
    Ok((Box::new(SocksHttp::new(DEFAULT_BASE, &proxy)?), false))
}

/// The site's config, its chain checked: a test chain, and the one its relay answers for.
pub fn check_site(t: &dyn Transport, local: bool) -> Result<Config, String> {
    let cfg = Config::fetch(t)?;
    if !site_chain_ok(cfg.chain_id, local) {
        return Err(format!("refused: the site names chain {}; this demo acts on 84532 (or 31337 with --local) only", cfg.chain_id));
    }
    let id = Rpc::new(t).chain_id()?;
    if id != cfg.chain_id {
        return Err(format!("refused: the site's relay answers for chain {id}, its config names {}", cfg.chain_id));
    }
    Ok(cfg)
}

/// One run: the options, the words (read once from the file), and the site, opened when a step
/// first needs it (`mc-send` needs none).
pub struct Session {
    pub o: Opts,
    words: Option<Secret>,
    site: Option<(Patient<Box<dyn Transport>>, Config)>,
}

impl Session {
    pub fn new(o: Opts) -> Result<Session, String> {
        let words = match &o.words_file {
            Some(p) => {
                let raw = read_words_file(p)?;
                Some(words::check(&words::normalize(raw.expose())).map_err(|e| format!("{e} (the words file)"))?)
            }
            None => None,
        };
        Ok(Session { o, words, site: None })
    }

    fn words(&self) -> Result<&Secret, String> {
        self.words.as_ref().ok_or_else(|| "this step needs --words-file".to_string())
    }

    /// Opens the site once: a request that fails on the way is tried again (the bridge waits).
    pub fn open_site(&mut self) -> Result<(), String> {
        if self.site.is_none() {
            let (t, local) = transport(&self.o)?;
            let cfg = check_site(&t, local)?;
            self.site = Some((Patient::new(t, Box::new(say)), cfg));
        }
        Ok(())
    }

    fn site(&self) -> Result<(&dyn Transport, &Config), String> {
        let (t, c) = self.site.as_ref().ok_or("internal: the site is not open")?;
        Ok((t as &dyn Transport, c))
    }

    fn cache_dir(&self) -> Option<PathBuf> {
        if self.o.no_cache { None } else { cache::default_dir() }
    }

    /// The signing question: with --yes signed; without, the step stops before signing.
    fn confirm(&self, line: &str) -> bool {
        say(line);
        if !self.o.yes {
            say("not signed: run with --yes to sign and send");
        }
        self.o.yes
    }
}

/// The invite code from the environment, read as the tab reads it; never printed.
fn invite(var: &str) -> Result<String, String> {
    let raw = std::env::var(var).ok().filter(|v| !v.trim().is_empty()).or_else(|| std::env::var("P00R_CODE").ok()).unwrap_or_default();
    if raw.trim().is_empty() {
        return Err(format!("this step needs an invite code in {var}"));
    }
    code::invite_code(&raw)
}

fn amount(text: &str, dec: u32) -> Result<u128, String> {
    let v = p00r_cli::pool::parse_amount(text, dec)?;
    if v == 0 { Err("an amount above 0".into()) } else { Ok(v) }
}

fn zec_amount(text: &str) -> Result<u128, String> {
    let v = escrow::parse_zz(text)?;
    if v == 0 { Err("an amount above 0".into()) } else { Ok(v) }
}

// ------------------------------------------------------------------ the steps

/// Runs one step with its arguments; returns what it did, in one line.
pub fn run_step(s: &mut Session, step: &str, args: &[String]) -> Result<String, String> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    if step != "mc-send" {
        s.open_site()?;
    }
    match (step, a.as_slice()) {
        ("zb-out", [] | [_]) => zb_out(s, a.first().copied().unwrap_or("0.001")),
        ("zb-back", [] | [_]) => zb_back(s, a.first().copied().unwrap_or(escrow::BACK_DEFAULT)),
        ("pool-deposit", [sym, v]) => pool_deposit(s, sym, v),
        ("pool-send", [to, sym, v]) => pool_send(s, to, sym, v),
        ("pool-withdraw", [sym, v]) => pool_withdraw(s, sym, v),
        ("swap-quote", [x, y, v]) => swap_quote(s, x, y, v),
        ("swap", [x, y, v]) => swap(s, x, y, v),
        ("name-show", [n]) => name_show(s, n),
        ("name-claim", [l]) => name_claim(s, l),
        ("name-pay", [n, sym, v]) => name_pay(s, n, sym, v),
        ("mc-send", [from, to, asset, v]) => mc_send(s, from, to, asset, v),
        _ => Err(format!("{step} {}: wrong arguments; see --help", args.join(" "))),
    }
}

/// The bridge's context and the Zcash wallet of the words (the seed wiped once it holds its key).
fn open_bridge(s: &Session) -> Result<(bridge::Ctx<'_>, zec::ZWallet<'_>), String> {
    let (t, cfg) = s.site()?;
    let c = escrow::BridgeCfg::parse(cfg)?;
    c.check_trip()?;
    let x = escrow::Executor::new(t, &c)?;
    let signer = words::evm_signer(s.words()?)?;
    let cx = bridge::Ctx::new(escrow::Escrow::new(t, c), x, signer, &say, s.cache_dir());
    let birthday = match s.o.birthday {
        Some(b) => b,
        None => std::env::var("P00R_BIRTHDAY").ok().map(|v| v.trim().parse().map_err(|_| "P00R_BIRTHDAY: digits only".to_string())).transpose()?.unwrap_or(0),
    };
    let lc = cfg.raw["lightClient"].as_str().unwrap_or("");
    let chunks = s.cache_dir().map(|d| zec::ChunkCache::new(&d, cfg.chain_id, lc));
    let mut seed = words::seed_bytes(s.words()?)?;
    let zw = zec::ZWallet::open(t, &seed, birthday, chunks, &say);
    seed.fill(0);
    Ok((cx, zw?))
}

fn zb_out(s: &Session, v: &str) -> Result<String, String> {
    let v = zec_amount(v)?;
    let (cx, mut zw) = open_bridge(s)?;
    let o = bridge::exit(&cx, &mut zw, v, &|l: &str| s.confirm(&format!("{l}. Sign?")), s.o.max_wait.unwrap_or(3600))?;
    let times = o.times.iter().map(|(k, t)| format!("{k} {t:.0} s")).collect::<Vec<_>>().join(", ");
    if o.arrived == 0 {
        return Err(format!("exit order {} open ({}), no shielded test ZEC arrived within the wait; {times}", o.order_id, o.open_tx));
    }
    Ok(format!("{} test zZEC out, {} shielded test ZEC arrived; order {} open tx {}; {times}", escrow::zz(v), escrow::zz(o.arrived), o.order_id, o.open_tx))
}

fn zb_back(s: &Session, v: &str) -> Result<String, String> {
    let v = zec_amount(v)?;
    let (mut cx, mut zw) = open_bridge(s)?;
    if let Some(m) = s.o.max_wait {
        cx.reserve_wait = Duration::from_secs(m);
    }
    // The wait ends when the payout arrives, by either path: the early front (seconds after the
    // payment) or the claim. The proof for the house after an early front (a final checkpoint,
    // 20-40 min) is left to the house, which holds the opening (2026-12-09, fill 339).
    cx.prove_after_front = false;
    // The bridge back's sealed record (to a key from the words), kept from the reserve on.
    let rec = match cache::default_dir() {
        Some(d) => {
            let mut seed = words::seed_bytes(s.words()?)?;
            let r = bridge::Record::new(&d, &seed, &cx.e.c);
            seed.fill(0);
            Some(r)
        }
        None => None,
    };
    match bridge::back(&cx, &mut zw, rec.as_ref(), v, &|l: &str| s.confirm(&format!("{l}. Sign?")), s.o.wait)? {
        bridge::Back::Done(l) => Ok(received_line(&l, &cx.times.borrow())),
        bridge::Back::Waiting(l) => Ok(format!("waiting (run again with --wait, or `p00r bridge status --wait`): {l}")),
        bridge::Back::Failed(l) => Err(l),
    }
}

/// A finished bridge back's line with its times: from the payment to the payout received, both
/// seen in this run; or when the payout was seen, the payment made by an earlier run.
pub fn received_line(done: &str, times: &[(String, f64)]) -> String {
    let at = |k: &str| times.iter().find(|(n, _)| n == k).map(|(_, t)| *t);
    match (bridge::paid_to_received(times), at("paid"), at("received")) {
        (Some(d), Some(p), _) => format!("received {d:.1} s after the payment (paid at {p:.1} s): {done}"),
        (None, _, Some(r)) => format!("received, seen at {r:.1} s (paid in an earlier run): {done}"),
        _ => done.to_string(),
    }
}

/// The p00l wallet of the words (the seed wiped once the wallet holds its keys).
fn open_wallet(s: &Session) -> Result<Wallet<'_>, String> {
    let (t, cfg) = s.site()?;
    let code = invite("P00R_CODE")?;
    let signer = words::evm_signer(s.words()?)?;
    let mut seed = words::seed_bytes(s.words()?)?;
    let dir = s.cache_dir();
    let w = Wallet::open_cached(t, cfg, &seed, signer, Some(code), &say, dir.as_deref());
    seed.fill(0);
    w
}

/// The asset's balance in the p00l now, in words.
fn in_pool(w: &Wallet, x: &p00r_cli::pool::PAsset) -> String {
    let (sum, n) = w.balances().into_iter().find(|b| b.0.id == x.id).map(|b| (b.1, b.2.len())).unwrap_or((0, 0));
    format!("{} {} in the p00l now ({n} notes)", fmt_units(sum, x.decimals), x.symbol)
}

fn pool_deposit(s: &Session, sym: &str, v: &str) -> Result<String, String> {
    let mut w = open_wallet(s)?;
    let x = w.p.asset(sym)?.clone();
    let v = amount(v, x.decimals)?;
    if !s.confirm(&format!("deposit {} {} from {} into the p00l", fmt_units(v, x.decimals), x.symbol, w.evm())) {
        return Err("not signed".into());
    }
    let (tx, fee) = w.deposit(&x, v)?;
    w.folded()?;
    Ok(format!("deposited {} {} (relayer fee {}): {tx}; {}", fmt_units(v, x.decimals), x.symbol, fmt_units(fee, x.decimals), in_pool(&w, &x)))
}

fn pool_send(s: &Session, to: &str, sym: &str, v: &str) -> Result<String, String> {
    let mut w = open_wallet(s)?;
    let x = w.p.asset(sym)?.clone();
    let v = amount(v, x.decimals)?;
    let (full, short) = match w.recipient(to)? {
        Recipient::P00l { to, short, .. } => (to, short),
        Recipient::Public { why, .. } => return Err(format!("not sent: {why}")),
    };
    w.can_spend(&x, v, Kind::Transfer)?;
    if !s.confirm(&format!("send {} {} inside the p00l to {}", fmt_units(v, x.decimals), x.symbol, escrow::short(&short))) {
        return Err("not signed".into());
    }
    let d = w.transact(&x, v, &json!({"to": full}), Kind::Transfer)?;
    w.folded()?;
    let fa = w.p.fee().clone();
    Ok(format!("sent {} {} to {} (fees {} {}, proof {:.1} s): {}; {}", fmt_units(v, x.decimals), x.symbol, escrow::short(&short), fmt_units(d.fees, fa.decimals), fa.symbol, d.prove_ms as f64 / 1000.0, d.tx, in_pool(&w, &x)))
}

fn pool_withdraw(s: &Session, sym: &str, v: &str) -> Result<String, String> {
    let mut w = open_wallet(s)?;
    let x = w.p.asset(sym)?.clone();
    let v = amount(v, x.decimals)?;
    let to = match &s.o.to {
        Some(t) if p00r_cli::pool::is_addr(t) => t.clone(),
        Some(t) => return Err(format!("--to {t}: not an EVM address")),
        None => w.evm(),
    };
    w.can_spend(&x, v, Kind::Withdrawal)?;
    if !s.confirm(&format!("withdraw {} {} to {to} (public on the way out)", fmt_units(v, x.decimals), x.symbol)) {
        return Err("not signed".into());
    }
    let d = w.transact(&x, v, &json!({"recipient": to}), Kind::Withdrawal)?;
    w.folded()?;
    let fa = w.p.fee().clone();
    Ok(format!("withdrew {} {} to {to} (fees {} {}, proof {:.1} s): {}; {}", fmt_units(v, x.decimals), x.symbol, fmt_units(d.fees, fa.decimals), fa.symbol, d.prove_ms as f64 / 1000.0, d.tx, in_pool(&w, &x)))
}

fn swap_quote(s: &Session, from: &str, to: &str, v: &str) -> Result<String, String> {
    let (t, _) = s.site()?;
    let mut w = open_wallet(s)?;
    let (x, y) = (w.p.asset(from)?.clone(), w.p.asset(to)?.clone());
    let v = amount(v, x.decimals)?;
    // The SDK's quote request (p00r_sdk::swapdesk::quote_body) and typed quote, through the desk.
    let h = desk::quote(&mut w, t, &invite("P00R_CODE")?, &x, &y, v, false)?;
    let left = Rpc::new(t).now().ok().map(|n| h.quote.secs_left(n));
    Ok(format!("{}; nothing paid", desk::describe(&h.quote, left).replace('\n', "; ")))
}

fn swap(s: &Session, from: &str, to: &str, v: &str) -> Result<String, String> {
    let (t, _) = s.site()?;
    let mut w = open_wallet(s)?;
    let (x, y) = (w.p.asset(from)?.clone(), w.p.asset(to)?.clone());
    let v = amount(v, x.decimals)?;
    let confirm = |q: &desk::Quote, left: Option<u64>| s.confirm(&format!("{}. Swap at this price?", desk::describe(q, left).replace('\n', "; ")));
    let now = || Rpc::new(t).now();
    let o = desk::swap(&mut w, t, &invite("P00R_CODE")?, &x, &y, v, &confirm, &now, &say, &desk::SETTLE_WAITS)?;
    let got = w.p.asset(o.settle["asset"].as_str().unwrap_or("")).cloned().unwrap_or(y);
    let amt: u128 = o.settle["amount"].as_str().and_then(|z| z.parse().ok()).unwrap_or(0);
    let late = if o.settle["late"] == json!(true) { " (late: paid back in the asset sent)" } else { "" };
    Ok(format!("swapped {} {} for {} {}{late}; paid {}, payout {}", fmt_units(v, x.decimals), x.symbol, fmt_units(amt, got.decimals), got.symbol, o.paid.tx, o.settle["tx"].as_str().unwrap_or("")))
}

fn name_show(s: &Session, n: &str) -> Result<String, String> {
    let (t, cfg) = s.site()?;
    let nc = name::NamesCfg::parse(cfg)?;
    let j = name::show(&Rpc::new(t), &nc, n)?;
    if j["claimed"] == json!(false) {
        return Ok(format!("{} is not claimed", j["label"].as_str().unwrap_or("")));
    }
    let f = |k: &str| j[k].as_str().map(String::from).unwrap_or_else(|| j[k].to_string());
    Ok(format!("{}: owner {}, expires {}, active {}, p00l address hash {}", f("label"), f("owner"), f("expires"), f("active"), f("p00lAddrHash")))
}

/// Posts a name intent to the house executor and follows it until mined (90 s).
fn name_intent(t: &dyn Transport, body: &str) -> Result<Value, String> {
    let r = t.post(name::INTENT_PATH, "application/json", body.as_bytes())?;
    let j: Value = serde_json::from_slice(&r.body).unwrap_or(json!({}));
    if r.status != 200 && r.status != 202 {
        return Err(format!("refused: {}", name::refusal(j["error"].as_str().or(j["reason"].as_str()).unwrap_or(&r.status.to_string()))));
    }
    let id = j["id"].as_str().unwrap_or("").to_string();
    say(&format!("queued at the house executor as {id}"));
    for _ in 0..45 {
        let v: Value = serde_json::from_slice(&t.get(&format!("{}/{id}", name::INTENT_PATH))?.body).unwrap_or(json!({}));
        match v["state"].as_str() {
            Some("mined") => return Ok(v),
            Some("refused") => return Err(format!("refused: {}", name::refusal(v["reason"].as_str().unwrap_or("refused")))),
            _ => std::thread::sleep(Duration::from_secs(2)),
        }
    }
    Err(format!("sent to the executor as {id}, not mined in 90 s"))
}

fn name_claim(s: &Session, label: &str) -> Result<String, String> {
    let (t, cfg) = s.site()?;
    let nc = name::NamesCfg::parse(cfg)?;
    let label = name::label_of(label, &nc.endings)?;
    name::claimable(&label)?;
    let code = invite("P00R_NAME_CODE")?;
    let words = s.words()?;
    // The name key (index 2) owns the name; the 0x for p00ls (index 1) publishes the p00l key.
    let owner = p00r_sdk_wasm::seed::evm_signer_at(words.expose(), name::OWNER_INDEX)?;
    let reg_owner = p00r_sdk_wasm::seed::evm_signer_at(words.expose(), keyreg::REG_INDEX)?;
    let mut seed = words::seed_bytes(words)?;
    let f = keyreg::Fields::from_seed(&seed);
    seed.fill(0);
    let f = f?;
    let rpc = Rpc::new(t);
    let lh = p00r_sdk::names::labelhash(&label).map_err(|e| format!("{e:?}"))?;
    let (rec, live) = name::record(&rpc, nc.registry, lh)?;
    if live {
        return Err(format!("{label} is taken (owner {})", rec.owner));
    }
    let kr = keyreg::names_key_registry(&rpc, nc.registry)?;
    let published = keyreg::published_at(&rpc, kr, f.addr_hash)? != 0;
    if !published {
        if !s.confirm(&format!("publish your p00l key in the key registry {kr} first (signed by {}, sent by the house executor)", reg_owner.address())) {
            return Err("not signed".into());
        }
        let mut sender = keyreg::Sender::new(t, cfg)?;
        keyreg::register(&rpc, &mut sender, cfg.chain_id, kr, &reg_owner, &f, &say)?;
    }
    if !s.confirm(&format!("claim {label} for your name key {}", owner.address())) {
        return Err("not signed".into());
    }
    // The SDK's Claim digest (p00r_sdk::names), signed by the name key; the code alongside.
    let body = name::claim_body(&owner, &nc, &label, f.addr_hash, b"", rec.nonce + 1, rpc.now()? + 1800, Some(&code))?;
    let v = name_intent(t, &body)?;
    Ok(format!("claimed {label} for {}: {}", owner.address(), v["tx"].as_str().unwrap_or("")))
}

fn name_pay(s: &Session, n: &str, sym: &str, v: &str) -> Result<String, String> {
    let (t, cfg) = s.site()?;
    let nc = name::NamesCfg::parse(cfg)?;
    let label = name::label_of(n, &nc.endings)?;
    let mut w = open_wallet(s)?;
    let x = w.p.asset(sym)?.clone();
    let v = amount(v, x.decimals)?;
    let lh = p00r_sdk::names::labelhash(&label).map_err(|e| format!("{e:?}"))?;
    let rpc = Rpc::new(t);
    let (rec, live) = name::record(&rpc, nc.registry, lh)?;
    // 2026-12-09: values set before the name's latest transfer are the previous owner's: not paid.
    let void = live && rec.owner != p00r_sdk::Address::ZERO && name::records_void(&rpc, &nc, lh, &rec)?.2;
    // The resolver's answer, when the site runs one, is checked against the chain's record
    // (p00r_sdk::resolve); without one the record alone pays.
    let answer = name::resolve(t, &name::pay_body(&label)).ok();
    let h = name::check_pay(answer.as_ref(), &label, &rec, live, void)?;
    let (full, short) = match w.recipient_by_hash(&h.to_string())? {
        Recipient::P00l { to, short, .. } => (to, short),
        Recipient::Public { why, .. } => return Err(why),
    };
    w.can_spend(&x, v, Kind::Transfer)?;
    if !s.confirm(&format!("pay {} {} to {label} ({}) inside the p00l", fmt_units(v, x.decimals), x.symbol, escrow::short(&short))) {
        return Err("not signed".into());
    }
    let d = w.transact(&x, v, &json!({"to": full}), Kind::Transfer)?;
    w.folded()?;
    Ok(format!("paid {} {} to {label} (proof {:.1} s): {}; {}", fmt_units(v, x.decimals), x.symbol, d.prove_ms as f64 / 1000.0, d.tx, in_pool(&w, &x)))
}

/// The signer of `mc-send`: the hex key in `--key-env`'s variable (wiped after), else the words'.
fn mc_key(s: &Session) -> Result<p00r_sdk::key::Signer, String> {
    let Some(var) = &s.o.key_env else { return words::evm_signer(s.words()?) };
    let mut v = std::env::var(var).map_err(|_| format!("--key-env {var}: no such environment variable"))?;
    let h = v.trim().trim_start_matches("0x");
    let r = if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) {
        let b: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap_or(0)).collect();
        p00r_sdk::key::Signer::from_slice(&b).map_err(|_| format!("--key-env {var}: not a key"))
    } else {
        Err(format!("--key-env {var}: not a 32-byte hex key"))
    };
    // The copy read from the environment, wiped.
    zeroize::Zeroize::zeroize(&mut v);
    r
}

/// The chains of a multichain set: every one a test chain (84532, 421614, 11155111).
pub fn mc_chains_ok(ids: &[u64]) -> Result<(), String> {
    match ids.iter().find(|c| !test_chain_ok(**c, true) || **c == 31337) {
        Some(c) => Err(format!("refused: the set names chain {c}; mc-send acts on 84532, 421614 and 11155111 only")),
        None => Ok(()),
    }
}

fn mc_send(s: &Session, from: &str, to: &str, asset: &str, v: &str) -> Result<String, String> {
    let net = mc::Net::new(None, s.o.mc_set.as_deref(), s.o.rpc.clone())?;
    let p = &net.pilot;
    mc_chains_ok(&[p.hub_chain, p.base.chain_id, p.arb.chain_id])?;
    let proxy = s.o.proxy.clone().unwrap_or_else(|| DEFAULT_PROXY.into());
    let links = mc::Links::open(&net, &proxy)?;
    let key = mc_key(s)?;
    let cx = mc::Ctx::new(&net, &links, Some(&key), &say)?;
    let to_addr = match &s.o.to_addr {
        Some(a) if p00r_cli::pool::is_addr(a) => Some(a.parse().map_err(|_| "--to-addr: not an address")?),
        Some(_) => return Err("--to-addr: a 0x address".into()),
        None => None,
    };
    let sa = mc::SendArgs { from: from.into(), to: to.into(), asset: asset.into(), amount: v.into(), to_addr, carry_fee: None, deposit: true, push: false };
    let plan = mc::plan_send(&cx, &sa)?;
    if !s.confirm(&format!("mc ({}): {}", net.name(), plan.line(&sa))) {
        return Err("not signed".into());
    }
    let mut jr = mc::send(&cx, &sa, &plan)?;
    // Read only from here on: where the journey stands (the SDK's verdict, p00r_sdk::mc).
    let seen = mc::read(&cx, &mut jr)?;
    let st = mc::status_json(&jr, &seen);
    Ok(format!("journey {}: phase {}, next {}", jr.id(), st["phase"].as_str().map(String::from).unwrap_or_else(|| st["phase"].to_string()), st["next"].as_str().unwrap_or("")))
}

// ------------------------------------------------------------------ all

/// `all`: every step in order with small amounts; a step without its input is skipped.
pub fn plan_all(o: &Opts) -> Vec<(&'static str, Result<Vec<String>, String>)> {
    let v = |xs: &[&str]| Ok(xs.iter().map(|x| x.to_string()).collect());
    let need = |x: &Option<String>, k: &str, f: &dyn Fn(&str) -> Vec<String>| x.as_deref().map(f).ok_or_else(|| format!("skipped: needs {k}"));
    let mut out: Vec<(&'static str, Result<Vec<String>, String>)> = vec![
        ("zb-out", v(&["0.001"])),
        ("zb-back", v(&[escrow::BACK_DEFAULT])),
        ("pool-deposit", v(&["tzZEC", "0.02"])),
        ("pool-send", need(&o.send_to, "--send-to", &|t| vec![t.into(), "tzZEC".into(), "0.005".into()])),
        ("pool-withdraw", v(&["tzZEC", "0.005"])),
        ("swap-quote", v(&["tzZEC", "pUSD", "0.005"])),
        ("swap", v(&["tzZEC", "pUSD", "0.005"])),
        ("name-show", need(&o.name, "--name", &|n| vec![n.into()])),
        ("name-claim", need(&o.label, "--label", &|l| vec![l.into()])),
        ("name-pay", need(&o.name, "--name", &|n| vec![n.into(), "tzZEC".into(), "0.001".into()])),
        ("mc-send", if o.mc_set.is_some() { v(&["base", "arb", "mUSD", "1"]) } else { Err("skipped: needs --mc-set".into()) }),
    ];
    for (k, r) in out.iter_mut() {
        if o.skip.iter().any(|s| s == k) {
            *r = Err("skipped: --skip".into());
        }
    }
    out
}

/// Runs a step, timed, and prints its line; true when it passed.
pub fn timed(s: &mut Session, step: &str, args: &[String]) -> bool {
    let t0 = Instant::now();
    eprintln!("{step} {}", args.iter().map(|a| if a.len() > 24 { escrow::short(a) } else { a.clone() }).collect::<Vec<_>>().join(" "));
    let r = run_step(s, step, args);
    println!("{}", step_line(step, &r, t0.elapsed().as_secs_f64()));
    r.is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use p00r_sdk::net::transport::Reply;

    fn argv(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn secrets_never_on_the_command_line() {
        for x in ["--words", "--mnemonic", "--seed", "--key", "--private-key", "--code"] {
            let e = parse(argv(&format!("{x} abc name-show alice"))).unwrap_err();
            assert!(e.contains("never taken from the command line") && !e.contains("abc"), "{e}");
        }
        let o = parse(argv("--words-file /tmp/w --proxy socks5h://127.0.0.1:19050 --yes pool-send p00rpool1x tzZEC 0.005")).unwrap();
        assert_eq!(o.cmd, ["pool-send", "p00rpool1x", "tzZEC", "0.005"]);
        assert!(o.yes && o.proxy.as_deref() == Some("socks5h://127.0.0.1:19050"));
        assert!(parse(argv("--skip zb-out,nope all")).is_err());
    }

    #[test]
    fn test_chains_only() {
        assert!(site_chain_ok(84532, false) && site_chain_ok(84532, true));
        assert!(!site_chain_ok(31337, false) && site_chain_ok(31337, true));
        for c in [1, 8453, 42161, 10, 421614, 11155111] {
            assert!(!site_chain_ok(c, true), "{c}");
        }
        assert!(mc_chains_ok(&[11155111, 84532, 421614]).is_ok());
        assert!(mc_chains_ok(&[1, 8453, 42161]).is_err());
        assert!(mc_chains_ok(&[11155111, 31337, 421614]).is_err());
    }

    /// A site with a config naming `chain` and a relay answering `rpc_chain`.
    struct Site {
        chain: u64,
        rpc_chain: u64,
    }

    impl Transport for Site {
        fn get(&self, path: &str) -> Result<Reply, String> {
            assert_eq!(path, "/app/config.json");
            let cfg = json!({"chainId": self.chain, "zzec": "0x00000000000000000000000000000000000000aa"});
            Ok(Reply { status: 200, body: cfg.to_string().into_bytes() })
        }
        fn post(&self, path: &str, _: &str, body: &[u8]) -> Result<Reply, String> {
            assert_eq!(path, "/rpc");
            let req: Value = serde_json::from_slice(body).unwrap();
            assert_eq!(req["method"], "eth_chainId");
            Ok(Reply { status: 200, body: json!({"jsonrpc": "2.0", "id": req["id"], "result": format!("0x{:x}", self.rpc_chain)}).to_string().into_bytes() })
        }
        fn describe(&self) -> String {
            "stub".into()
        }
    }

    #[test]
    fn the_site_is_checked_through_the_sdk_transport() {
        assert_eq!(check_site(&Site { chain: 84532, rpc_chain: 84532 }, false).unwrap().chain_id, 84532);
        assert!(check_site(&Site { chain: 8453, rpc_chain: 8453 }, false).unwrap_err().starts_with("refused"));
        assert!(check_site(&Site { chain: 31337, rpc_chain: 31337 }, false).is_err(), "a local chain only with --local");
        assert!(check_site(&Site { chain: 31337, rpc_chain: 31337 }, true).is_ok());
        assert!(check_site(&Site { chain: 84532, rpc_chain: 1 }, false).unwrap_err().contains("relay answers for chain 1"));
    }

    #[test]
    fn the_transport_is_socks5h_or_loopback() {
        let mut o = Opts { proxy: Some("socks5://127.0.0.1:9050".into()), ..Default::default() };
        assert!(transport(&o).err().unwrap().contains("socks5h"));
        o.local = Some("http://10.0.0.1:80".into());
        assert!(transport(&o).is_err());
    }

    #[test]
    fn a_step_line_carries_its_time() {
        assert_eq!(step_line("swap", &Ok("swapped".into()), 12.345), "step swap          ok       12.3 s  swapped");
        assert!(step_line("zb-out", &Err("no".into()), 1.0).contains("FAIL      1.0 s  no"));
    }

    /// 2026-12-09, fill 339: paid, fronted 11 s after the offer. The step's line says the time
    /// from the payment to the payout, inside the usual `step NAME ok SECONDS s WHAT`.
    #[test]
    fn a_bridge_back_says_the_time_from_payment_to_received() {
        let t = |v: &[(&str, f64)]| v.iter().map(|(k, s)| (k.to_string(), *s)).collect::<Vec<_>>();
        let done = "fill 339: a fronter (0x1234…abcd) bought your payout: test zZEC in your address";
        let l = received_line(done, &t(&[("paid", 52.04), ("received", 64.31)]));
        assert_eq!(l, format!("received 12.3 s after the payment (paid at 52.0 s): {done}"));
        assert_eq!(step_line("zb-back", &Ok(l), 66.0), format!("step zb-back       ok       66.0 s  received 12.3 s after the payment (paid at 52.0 s): {done}"));
        assert_eq!(received_line(done, &t(&[("received", 4.0)])), format!("received, seen at 4.0 s (paid in an earlier run): {done}"));
        assert_eq!(received_line("fill 339 settled to the fronter", &[]), "fill 339 settled to the fronter");
    }

    #[test]
    fn all_runs_every_step_in_order_and_says_what_it_skips() {
        let o = parse(argv("--send-to p00rpool1x --name alice --skip zb-back all")).unwrap();
        let p = plan_all(&o);
        assert_eq!(p.iter().map(|x| x.0).collect::<Vec<_>>(), STEPS);
        assert_eq!(p[1].1, Err("skipped: --skip".into()));
        assert_eq!(p[3].1.as_ref().unwrap(), &["p00rpool1x", "tzZEC", "0.005"]);
        assert_eq!(p[8].1, Err("skipped: needs --label".into()));
        assert_eq!(p[10].1, Err("skipped: needs --mc-set".into()));
    }

    /// The words file: mode 600 (or 400) only, and its content never in an error.
    #[test]
    fn the_words_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("sdk-demo-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("w.txt");
        std::fs::write(&p, "alice bob charlie\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let e = Session::new(Opts { words_file: Some(p.clone()), ..Default::default() }).err().unwrap();
        assert!(!e.contains("alice"), "{e}");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let e = Session::new(Opts { words_file: Some(p.clone()), ..Default::default() }).err().unwrap();
        assert!(!e.contains("alice") && !e.contains("charlie"), "not 24 words, and not repeated: {e}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    fn hex(h: &str) -> Vec<u8> {
        let h = h.trim_start_matches("0x");
        (0..h.len() / 2).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    /// name-claim's body is names-v1.json's (the shared vectors the web app and the CLI pass),
    /// field for field and signature for signature.
    #[test]
    fn the_claim_body_is_the_shared_vector() {
        let f: Value = serde_json::from_str(include_str!("../../../crates/p00r-sdk/tests/vectors/names-v1.json")).unwrap();
        let it = f["items"].as_array().unwrap().iter().find(|i| i["case"] == "claim").unwrap();
        let m = &it["body"]["message"];
        let k = p00r_sdk::key::Signer::from_slice(&hex(f["ownerSecret"].as_str().unwrap())).unwrap();
        let nc = name::NamesCfg { chain_id: f["chainId"].as_u64().unwrap(), registry: f["registry"].as_str().unwrap().parse().unwrap(), endings: vec!["p00r".into()], log_chunk: 1000 };
        let body = name::claim_body(&k, &nc, m["label"].as_str().unwrap(), m["p00lAddrHash"].as_str().unwrap().parse().unwrap(), b"", m["nonce"].as_str().unwrap().parse().unwrap(), m["deadline"].as_str().unwrap().parse().unwrap(), f["code"].as_str()).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), it["body"]);
    }

    /// swap-quote's request is the SDK's, keys in the tab's order.
    #[test]
    fn the_quote_body_is_the_sdks() {
        let b = p00r_sdk::swapdesk::quote_body("p00r-000102030405060708090a0b0c0d0e0f", "tzZEC", "pUSD", 500_000, "p00rpool1x");
        assert_eq!(b, r#"{"v":1,"code":"p00r-000102030405060708090a0b0c0d0e0f","op":"quote","from":"tzZEC","to":"pUSD","amountIn":"500000","payTo":"p00rpool1x"}"#);
    }

    /// The multichain set's chains as the SDK's shared vectors name them: test chains only.
    #[test]
    fn the_mc_vectors_name_test_chains() {
        let p = p00r_sdk::mc::Pilot::deployed();
        mc_chains_ok(&[p.hub_chain, p.base.chain_id, p.arb.chain_id]).unwrap();
    }
}
