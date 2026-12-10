//! `p00r`: the visitor's command line (private testnet). See `p00r help` and lib.rs.

use p00r_cli::secret::{Secret, read_words_file, read_words_stdin};
use p00r_cli::site::{Config, PRIVATE_TESTNET_CHAIN, Rpc, balances, fmt_units};
use serde_json::json;
#[cfg(not(feature = "tor"))]
use p00r_cli::transport::DEFAULT_PROXY;
use p00r_cli::transport::{DEFAULT_BASE, LoopbackHttp, ProxyChoice, SocksHttp, Transport, choose_proxy, local_socks_answers};
use p00r_cli::pool::{Kind, Recipient, Wallet, is_addr, parse_amount};
use p00r_cli::escrow::{BACK_DEFAULT, zz};
use p00r_cli::zec::ZWallet;
use p00r_cli::{bridge, cache, code, desk, escrow, faucet, keyreg, mc, name, pool, words, zec};
use p00r_sdk::key::DigestSigner;
use std::path::PathBuf;
use std::process::ExitCode;

const HELP: &str = "\
p00r: the visitor's command line for p00rtal, a bridge to shielded ZEC.
Stage: private testnet (the Base test network, chain 84532, and our own Zcash test chain, behind
a Tor onion). Unaudited. Test coins have no value.

usage: p00r [options] <command>

commands:
  words new --show            make 24 new words and show them once, with what they derive
  words restore               read your 24 words and show what they derive (public parts only)
  faucet claim <code|link|->  redeem an invitation code at the faucet: test zZEC and gas to your
                              EVM address, then shielded test ZEC to your shielded address
  balance                     ETH, tzZEC, pUSD, pBTC and pETH at your EVM address
  pool balance                your notes in the p00l, per asset (read from the p00l's logs)
  pool deposit ASSET AMOUNT   from your EVM address into the p00l: a permit and a deposit signed
                              here, sent by the house's pool relayer for its fee in ASSET
  pool send TO ASSET AMOUNT   a private transfer inside the p00l; TO is a p00l address (full or
                              short), a payment link, or a 0x address that registered one. The
                              STARK proof is made on this machine; the relayer's fee is in tzZEC
  pool withdraw ASSET AMOUNT  out of the p00l to your EVM address (--to 0x... for another);
                              the amount and the address are public on the way out
  pool register               publish your p00l key in the key registry, so your short p00l
                              address, your 0x for p00ls (m/44'/60'/0'/0/1, not the trip key)
                              and your p00rnames can be paid without a payment link. Signed
                              here by that 0x, sent by the house executor (free; no code).
                              Reads the registry first: says already published and sends
                              nothing when it is. Public: the registry links that 0x to your
                              short p00l address
  pool register --check       only read the registry: published or not (no words signed)
  swap FROM TO AMOUNT         the house's swap desk, quote first: the quote shown (the price,
                              the spread, the sources' ages, the seconds it holds by the chain's
                              clock), then \"swap at this price? [y/N]\" (or --yes). Only that
                              quote is paid, never a second one; a quote that expires while the
                              question is open is refused (run it again). Then your FROM to the
                              house by a p00l transfer, its TO back the same way. Test assets
                              with no value; you trust the house for the second transfer
  swap quote FROM TO AMOUNT   only the desk's quote, shown; nothing is paid or proven (a real
                              swap makes its fee note, when one is needed, before its quote)
  zec address                 your shielded address on our Zcash test chain (utest1...)
  zec balance                 scan our chain (from --birthday) for your shielded test ZEC: total,
                              spendable now, and each note
  zec send TO AMOUNT          shielded test ZEC to a unified address (utest1...), from one note;
                              proven here, asked first (or --yes)
  bridge out AMOUNT           test zZEC to shielded test ZEC: 256 one-time receivers made in your
                              wallet, a permit and an exit order signed here and sent by the
                              house executor (sealed); then the fill and the ZEC followed
                              (0.00025 to 0.01 tzZEC per exit on this stage)
  bridge back [AMOUNT]        shielded test ZEC to test zZEC (default 0.008): a reserve on an LP's
                              order, your payment to its receiver from your wallet, the Lane P
                              proof made here at a final checkpoint (20-60 min: --wait, or
                              `bridge status --wait` later), the claim kit, the fast payout.
                              The record is kept from the moment the reserve is signed
  bridge back --fill ID       adopt a fill already reserved for your address and not paid (the
                              tab closed, or a run stopped before the fill was seen): rebuilt
                              from the chain, paid and proven here while its pay window is open
  bridge status               where your bridge back stands (with --wait: go on with it, a
                              reserve still queued too); without a record, fills reserved for
                              you and not paid (offered to pay, or --fill ID), and your orders
  bridge cancel               your open exit: when it expires and what to do (--wait: wait for
                              its zZEC to come back as credit; --order ID for one of several)
  escrow withdraw             your credit in the escrow back to your address
  orders                      your exit orders, fills, withdrawals, credit and balance
  name resolve NAME           where a wallet pays NAME (any ending): p00l address hash, shielded
                              and opt-in public addresses, each checked against the record;
                              the private one first (p00l > shielded > transparent > EVM)
  name show NAME              a p00rname's record on chain: owner, expiry, p00l address hash,
                              Zcash address (no words needed)
  name claim LABEL            claim LABEL.p00r for the words' name key (m/44'/60'/0'/0/2) and
                              your short p00l address; signed here, sent by the house executor
                              (needs your invite code: one name per code). Your p00l key must be
                              published first (pool register): when it is not, p00r asks to
                              publish it first (--register: without asking). LABEL: 3 to 63
                              of a-z, 0-9 and hyphens (what the house's gate vouches)
  name renew NAME             another year for a name your name key holds (open 30 days past
                              its expiry); signed here, sent by the house executor
  name release NAME           give a name up (asked first, or --yes): anyone with an invite code
                              may claim it then
  name transfer NAME 0x...    give a name your name key holds to another name key (asked first,
                              or --yes); its payment records are cleared in the same step, so
                              paying it by name fails until its new owner sets theirs (name set)
  name set NAME FIELD VALUE   change one field of a name's record (asked first, or --yes):
                              p00l (mine | none | 0x hash), zcash (mine | a shielded address |
                              none), zcash-transparent and evm (PUBLIC: every payment to them is
                              linked to the name; none clears), resolver (https:// or .onion URL)
  name key                    your name key's address (index 2 of your words): what a name is
                              transferred to
  name delegate NAME          let the house's resolver hand out one-time 0x addresses for NAME:
                              it gets your full p00l address, a receive seed for this name and
                              the public key of your recovery branch (m/44'/60'/0'/1); it can
                              make addresses that pay you, never spend
  name receive-address NAME   a fresh one-time 0x address for NAME (anyone pays it like any 0x;
                              swept into your p00l for a fee of at most 1 %)
  pay NAME ASSET AMOUNT       a private transfer inside the p00l to a p00rname: to the p00l
                              address of the chain's record (active), its key from the key
                              registry; the house's resolver, when the site runs one, is checked
                              against the record first. A name that changed owner after its
                              record was set pays nothing until its new owner sets theirs
  mc send --from base --to arb --asset mUSD --amount 100 [--to-addr 0x...]
                              an inter-EVM transfer through the multichain p00ls pilot (Base
                              Sepolia and Arbitrum Sepolia p00ls, the Sepolia hub): a deposit on
                              the source p00l and an exit to the other one (AMOUNT: a listed
                              denomination of the route). Signed and sent here; asked first (or
                              --yes). The house relayer then pushes, proves and finalizes (from
                              Base: ~1.3 h + ~5 days) or executes (from Arbitrum: ~20-52 min),
                              and forwards. --no-deposit: exit from what is already in the p00l;
                              --push: push the route root yourself; --carry-fee AMOUNT.
                              mc send --journey ID: a send that stopped goes on from its record
  mc status                   where your latest journey stands (--journey ID for another): pushed,
                              proven, at the hub, forwarded, delivered, claimable; who acts next,
                              the earliest time and its source (--wait: until it is claimable)
  mc claim                    the claim on the destination p00l, paid out to --to-addr as given
                              to mc send (or kept in the p00l); --wait: wait for it first
  mc push | forward | finalize | execute
                              optional: the house relayer's steps, done yourself (push: anyone;
                              forward: the pusher, anyone an hour after the root reached the hub;
                              finalize: Base, once the house's proof has matured; execute:
                              Arbitrum, once the assertion is confirmed)
  cache clear                 forget the saved read points of the p00ls' and the escrow's logs
                              and the saved chunks of our Zcash chain (below)
  help                        this text

ASSET is tzZEC, pUSD, pBTC or pETH; AMOUNT in whole units (0.25; for zec and bridge also .25,
as the tab's bridge fields read it). The pool relayer and the swap desk need your invite code:
--code CODE, or P00R_CODE in the environment (never printed). The bridge needs none: the house
executor takes signed intents.

where the words come from (never from the command line):
  --words-file PATH           a file only you can read (chmod 600)
  (default)                   stdin: one line; on a terminal the typing is not shown

options:
  --base URL                  the site (env P00R_BASE; default its onion service). LOCAL TESTING:
                              with P00R_LOCAL=1, http://127.0.0.1:PORT only, no proxy, and a
                              local anvil (chain 31337) for its chain (web/app/run-waits.sh)
  --proxy URL                 SOCKS5h proxy, socks5h://host:port (env P00R_PROXY). Without one:
                              a Tor already running here (127.0.0.1:9050, then 9150), else
                              p00r's own Tor, started for the run (no install needed; its state
                              in the data directory's tor/, below; the first circuit takes a
                              few seconds). No proxy, no request: p00r never connects directly.
  --json                      machine-readable output
  --show-words                words restore: print the words back (they are your keys)
  --address 0x...             balance: of this address instead of your words'
  --no-zec                    faucet claim: the EVM side only
  --key-env NAME              mc: sign with the hex key in environment variable NAME instead of
                              the words' EVM key (the pilot's stand-in verifier takes spends from
                              its operator only; the key is never on the command line)
  --mc-local DIR              mc: a local run's addresses-<chain>.json (mc-pilot.sh local), with
                              --rpc-hub/--rpc-base/--rpc-arb http://127.0.0.1:PORT (loopback only)
  --mc-set DIR                mc: another deployed set on the public test chains (the visitor
                              p00ls, real proofs): its deploy's addresses-<chain>.json for
                              11155111, 84532 and 421614 (421614's with fromBlockL2); a journey
                              is refused on any other set than its own
  --rpc-hub/--rpc-base/--rpc-arb URL
                              mc: the chains' RPCs (env P00R_MC_RPC_HUB/_BASE/_ARB; default the
                              pilot's publicnode endpoints, through --proxy)
  --journey ID                mc: which journey (default the latest)
  --code CODE                 pool and swap: your invite code (env P00R_CODE)
  --to 0x...                  pool withdraw: to this address instead of your words' EVM address
  --yes                       swap, zec send, bridge out and back, name claim, release,
                              transfer and set: no question before signing (swap: pays the
                              quote as soon as it is shown)
  --check                     pool register: read only
  --register                  name claim: publish your p00l key first if it is not (pool
                              register), without asking
  -q                          faucet claim: no progress lines
  --no-cache                  pool, swap, zec, bridge, orders: read from the deploy block (the
                              Zcash chain from the birthday's chunk), and neither read nor write
                              a saved read point or chunk
  --birthday N                zec and bridge: the height your Zcash wallet's scan starts at (the
                              tab's birthday height, written under your words; env
                              P00R_BIRTHDAY; default 0, the whole chain)
  --wait                      bridge back and status: wait for the final checkpoint (20-60 min)
                              and go on to the payout; bridge cancel: wait for the expiry
  --max-wait S                bridge out: follow the fill and the ZEC for at most S seconds
                              (default 3600, the order's hour); bridge back and status: wait for
                              a reserve the house executor holds queued at most S seconds
                              (default 600, the reserve's deadline)
  --fill ID                   bridge back and status: the existing fill to adopt and pay
  --order 0x...               bridge cancel: which open exit (default the latest)

The saved read point: after a pool or swap command, the p00l's logs it read (public data, the
same for every visitor: no words, keys or notes) and the block it read to are kept in
$XDG_DATA_HOME/p00r (else ~/.local/share/p00r; mode 0700, files 0600), so the next command
reads only the blocks after it, less 64 again for reorgs. Its notes are found again from those
logs with your keys on each run, and the root is checked against the p00l's as always; a file
that is damaged or disagrees is discarded, said, and the p00l read from its deploy block. The
escrow's logs are kept the same way. Of our Zcash chain, the chunks of compact blocks that are
final (more than 100 blocks under the tip) and the tree states at chunk starts are kept in
zc-<chain>-<light client>/ there: the same public bytes every visitor downloads, trial-decrypted
again with your keys on each run; a damaged file or a scan they disagree with discards them.
A bridge back in progress is kept sealed to a key from your words (bridge-<chain>-<key id>.sealed:
the reserve from the moment it is signed, then the fill, the LP's receivers, your payment's note
and opening), removed when it ends or its reserve can no longer be mined.

The EVM key is m/44'/60'/0'/0/0 of the words (any standard EVM wallet derives it from them);
p00r never prints it and never writes a key or the words to disk.
";

#[derive(Default)]
struct Args {
    cmd: Vec<String>,
    base: Option<String>,
    proxy: Option<String>,
    words_file: Option<PathBuf>,
    address: Option<String>,
    json: bool,
    show: bool,
    show_words: bool,
    no_zec: bool,
    quiet: bool,
    code: Option<String>,
    to: Option<String>,
    yes: bool,
    no_cache: bool,
    birthday: Option<u32>,
    wait: bool,
    max_wait: Option<u64>,
    order: Option<String>,
    fill: Option<String>,
    check: bool,
    register: bool,
    from: Option<String>,
    asset: Option<String>,
    amount: Option<String>,
    to_addr: Option<String>,
    carry_fee: Option<String>,
    journey: Option<String>,
    key_env: Option<String>,
    mc_local: Option<PathBuf>,
    mc_set: Option<PathBuf>,
    rpc: [Option<String>; 3],
    no_deposit: bool,
    push: bool,
}

fn parse(argv: Vec<String>) -> Result<Args, String> {
    let mut a = Args::default();
    let mut it = argv.into_iter();
    while let Some(x) = it.next() {
        let mut val = |name: &str| it.next().ok_or_else(|| format!("{name} needs a value"));
        match x.as_str() {
            "--base" => a.base = Some(val("--base")?),
            "--proxy" => a.proxy = Some(val("--proxy")?),
            "--words-file" => a.words_file = Some(PathBuf::from(val("--words-file")?)),
            "--address" => a.address = Some(val("--address")?),
            "--code" => a.code = Some(val("--code")?),
            "--to" => a.to = Some(val("--to")?),
            "--yes" | "-y" => a.yes = true,
            "--json" => a.json = true,
            "--show" => a.show = true,
            "--show-words" => a.show_words = true,
            "--no-zec" => a.no_zec = true,
            "--no-cache" => a.no_cache = true,
            "--wait" => a.wait = true,
            "--check" => a.check = true,
            "--register" => a.register = true,
            "--from" => a.from = Some(val("--from")?),
            "--asset" => a.asset = Some(val("--asset")?),
            "--amount" => a.amount = Some(val("--amount")?),
            "--to-addr" => a.to_addr = Some(val("--to-addr")?),
            "--carry-fee" => a.carry_fee = Some(val("--carry-fee")?),
            "--journey" => a.journey = Some(val("--journey")?),
            "--key-env" => a.key_env = Some(val("--key-env")?),
            "--mc-local" => a.mc_local = Some(PathBuf::from(val("--mc-local")?)),
            "--mc-set" => a.mc_set = Some(PathBuf::from(val("--mc-set")?)),
            "--rpc-hub" => a.rpc[0] = Some(val("--rpc-hub")?),
            "--rpc-base" => a.rpc[1] = Some(val("--rpc-base")?),
            "--rpc-arb" => a.rpc[2] = Some(val("--rpc-arb")?),
            "--no-deposit" => a.no_deposit = true,
            "--push" => a.push = true,
            "--birthday" => a.birthday = Some(val("--birthday")?.trim().parse().map_err(|_| "--birthday: a block height, digits only")?),
            "--max-wait" => a.max_wait = Some(val("--max-wait")?.trim().parse().map_err(|_| "--max-wait: seconds")?),
            "--order" => a.order = Some(val("--order")?),
            "--fill" => a.fill = Some(val("--fill")?.trim().to_string()),
            "-q" | "--quiet" => a.quiet = true,
            "-h" | "--help" => a.cmd = vec!["help".into()],
            "--words" | "--mnemonic" | "--seed" | "--key" | "--private-key" => return Err(format!("{x}: the words and keys are never taken from the command line (it lands in your shell's history); use --words-file or stdin")),
            s if s.starts_with('-') && s != "-" => return Err(format!("unknown option {s}; see p00r help")),
            _ => a.cmd.push(x),
        }
    }
    Ok(a)
}

/// LOCAL TESTING only (`P00R_LOCAL=1`): the site is a local stack on this machine's loopback
/// (`--base http://127.0.0.1:PORT`, web/app/run-waits.sh), reached without a proxy, and its chain
/// is a local anvil (31337) instead of the private testnet's. Set once by `transport`.
static LOCAL: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
/// The local anvil's chain id a `P00R_LOCAL=1` site may name.
const LOCAL_CHAIN: u64 = 31337;

fn transport(a: &Args) -> Result<Box<dyn Transport>, String> {
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let base = a.base.clone().or_else(|| env("P00R_BASE")).unwrap_or_else(|| DEFAULT_BASE.into());
    if env("P00R_LOCAL").as_deref() == Some("1") {
        // LoopbackHttp refuses anything but http://127.0.0.1:PORT or localhost: never a remote site.
        let t = LoopbackHttp::new(&base).map_err(|e| format!("P00R_LOCAL=1 (local testing): {e}"))?;
        let _ = LOCAL.set(true);
        return Ok(Box::new(t));
    }
    let _ = LOCAL.set(false);
    Ok(Box::new(SocksHttp::new(&base, &proxy(a)?)?))
}

/// The SOCKS5h proxy every remote request goes through, chosen once per run
/// (`transport::choose_proxy`): `--proxy`, else P00R_PROXY, else a Tor already answering on
/// 127.0.0.1:9050 or 9150, else this program's own embedded Tor (feature `tor`). Never none:
/// without a proxy there is no request.
fn proxy(a: &Args) -> Result<String, String> {
    static CHOSEN: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    if let Some(p) = CHOSEN.get() {
        return Ok(p.clone());
    }
    let env = std::env::var("P00R_PROXY").ok();
    let p = match proxy_choice(a, env.as_deref(), local_socks_answers) {
        ProxyChoice::Embedded => embedded_tor()?,
        c => c.url().ok_or("internal: no proxy URL")?,
    };
    Ok(CHOSEN.get_or_init(|| p).clone())
}

/// The order, apart from the environment and the local ports (so it is tested without either).
fn proxy_choice(a: &Args, env: Option<&str>, local_tor: impl Fn(u16) -> bool) -> ProxyChoice {
    choose_proxy(a.proxy.as_deref(), env, local_tor)
}

/// This program's own Tor, its state and cache in the data directory's `tor/`.
#[cfg(feature = "tor")]
fn embedded_tor() -> Result<String, String> {
    let dir = cache::default_dir().ok_or("no data directory for Tor's state: neither XDG_DATA_HOME nor HOME is an absolute path (or pass --proxy)")?.join("tor");
    eprintln!("Tor: starting (first circuit takes 2\u{2013}10 s)");
    let t = p00r_sdk::net::tor::EmbeddedTor::start(&dir, |l| eprintln!("{l}"))?;
    Ok(t.proxy_url())
}

#[cfg(not(feature = "tor"))]
fn embedded_tor() -> Result<String, String> {
    Err(format!("no Tor: nothing answers on 127.0.0.1:9050 or 9150, and this p00r is built without its own Tor (feature `tor`): start Tor, or pass --proxy {DEFAULT_PROXY}; p00r never connects directly"))
}

/// The transport of a command that waits (bridge out, back, status): a request that fails on the
/// way is tried again with a backoff, one short note said per outage (transport.rs `Patient`).
fn patient(a: &Args, t: Box<dyn Transport>) -> Box<dyn Transport> {
    let say = sayer(a);
    Box::new(p00r_cli::transport::Patient::new(t, Box::new(move |l: &str| say(l))))
}

/// The chain a site may name: the private testnet's, or with `P00R_LOCAL=1` (a loopback site) a
/// local anvil's.
fn site_chain_ok(chain: u64, local: bool) -> bool {
    chain == PRIVATE_TESTNET_CHAIN || (local && chain == LOCAL_CHAIN)
}

/// The words, checked, from the file or stdin.
fn read_words(a: &Args) -> Result<Secret, String> {
    let raw = match &a.words_file {
        Some(p) => read_words_file(p)?,
        None => read_words_stdin("your 24 words (not shown): ")?,
    };
    words::check(&words::normalize(raw.expose())).map_err(|e| format!("{e}. Check the spelling and the order against your paper."))
}

fn print_derived(d: &words::Derived) {
    println!("EVM address            {}", d.evm);
    println!("shielded address       {}", d.zec);
    println!("full viewing key       {}", d.ufvk);
    println!("                       (shows this wallet's whole history to whoever holds it; cannot spend)");
    println!("incoming viewing key   {}", d.uivk);
    println!("p00l address (short)   {}", d.p00l_short);
    println!("p00l address (full)    {}", d.p00l);
    println!("p00l payment link      {}", d.p00l_link);
}

fn stage_line() {
    eprintln!("p00rtal private testnet: test coins have no value.");
}

fn run(a: Args) -> Result<(), String> {
    let cmd: Vec<&str> = a.cmd.iter().map(String::as_str).collect();
    match cmd.as_slice() {
        [] | ["help"] => {
            print!("{HELP}");
            Ok(())
        }
        ["words", "new"] => {
            if !a.show {
                return Err("words new shows your 24 words once, and they are your keys: run it again with --show, somewhere nobody can see the screen, and write them on paper. p00r keeps no copy.".into());
            }
            let w = words::generate()?;
            let d = words::derive(&w)?;
            if a.json {
                let mut j = d.to_json();
                j["words"] = w.expose().into();
                println!("{j}");
            } else {
                stage_line();
                eprintln!("Your 24 words. Write them on paper, in order; they are the only backup and p00r keeps no copy:");
                for (i, x) in w.expose().split(' ').enumerate() {
                    println!("{:>2}. {x}", i + 1);
                }
                println!();
                print_derived(&d);
            }
            Ok(())
        }
        ["words", "restore"] => {
            let w = read_words(&a)?;
            let d = words::derive(&w)?;
            if a.json {
                let mut j = d.to_json();
                if a.show_words {
                    j["words"] = w.expose().into();
                }
                println!("{j}");
            } else {
                stage_line();
                if a.show_words {
                    println!("words                  {}", w.expose());
                }
                print_derived(&d);
            }
            Ok(())
        }
        ["words", "restore" | "new", ..] => Err("the words are never taken from the command line (it lands in your shell's history); use --words-file or stdin".into()),
        ["faucet", "claim", c] => {
            let typed = if *c == "-" {
                if a.words_file.is_none() {
                    return Err("the code from stdin needs the words from --words-file".into());
                }
                let mut s = String::new();
                std::io::stdin().read_line(&mut s).map_err(|e| format!("stdin: {e}"))?;
                s
            } else {
                c.to_string()
            };
            let code = code::code_in(&typed).ok_or_else(|| faucet::says("bad_code").unwrap().to_string())?;
            let w = read_words(&a)?;
            let d = words::derive(&w)?;
            drop(w);
            let t = transport(&a)?;
            let cfg = check_site(&t)?;
            stage_line();
            let quiet = a.quiet || a.json;
            let say = |l: &str| {
                if !quiet {
                    eprintln!("  {l}");
                }
            };
            let opts = faucet::Options { zec: !a.no_zec, ..Default::default() };
            let o = faucet::claim(&t, &cfg, &code, &d.evm, &d.zec, &opts, &say).map_err(|e| format!("Not paid: {e}."))?;
            if a.json {
                println!(
                    "{}",
                    serde_json::json!({"role": o.role, "paidAtRedeem": o.paid_at_redeem, "evmTxids": o.evm_txids, "tzZEC": o.tzzec.to_string(), "eth": o.eth.to_string(), "zecTxids": o.zec_txids, "zecZat": o.zec_zat.to_string(), "zecSkipped": o.zec_skipped})
                );
            } else {
                println!("arrived at {}: {} test zZEC and {} test ETH for gas", d.evm, fmt_units(o.tzzec, 8), fmt_units(o.eth, 18));
                for x in &o.evm_txids {
                    println!("  {x}");
                }
                match &o.zec_skipped {
                    Some(why) => println!("shielded test ZEC: none ({why})"),
                    None => println!("shielded test ZEC: {} sent to {} (txid {}); not checked here", fmt_units(o.zec_zat, 8), d.zec, o.zec_txids.join(", ")),
                }
            }
            Ok(())
        }
        ["balance"] => {
            let who = match &a.address {
                Some(x) => {
                    let ok = x.len() == 42 && x.starts_with("0x") && x[2..].bytes().all(|b| b.is_ascii_hexdigit());
                    if !ok {
                        return Err(format!("--address {x}: not an EVM address"));
                    }
                    x.clone()
                }
                None => {
                    let w = read_words(&a)?;
                    words::evm_signer(&w).map(|s| {
                        s.address().to_string()
                    })?
                }
            };
            let t = transport(&a)?;
            let cfg = check_site(&t)?;
            let bs = balances(&Rpc::new(&t), &cfg, &who)?;
            if a.json {
                let m: serde_json::Map<_, _> = bs.iter().map(|b| (b.symbol.clone(), serde_json::Value::from(fmt_units(b.value, b.decimals)))).collect();
                println!("{}", serde_json::json!({"address": who, "chainId": cfg.chain_id, "balances": m}));
            } else {
                stage_line();
                println!("{who} on chain {}", cfg.chain_id);
                for b in bs {
                    println!("  {:<6} {}", b.symbol, fmt_units(b.value, b.decimals));
                }
            }
            Ok(())
        }
        ["pool", "register"] => {
            let words = read_words(&a)?;
            let t = transport(&a)?;
            let cfg = check_site(&t)?;
            let (owner, f) = keyreg_keys(&words)?;
            drop(words);
            let rpc = Rpc::new(&t);
            let kr = keyreg::registry(&rpc, &cfg)?;
            if a.check {
                let st = keyreg::Status::read(&rpc, kr, owner.address(), &f)?;
                if a.json {
                    println!("{}", st.to_json());
                } else {
                    stage_line();
                    println!("{}", st.line());
                    if !st.registered() {
                        println!("publish it with: p00r pool register (free; the house executor sends it)");
                    }
                }
                return Ok(());
            }
            if !a.json {
                stage_line();
            }
            let say = sayer(&a);
            let mut s = keyreg::Sender::new(&t, &cfg)?;
            print_keyreg(&a, &keyreg::register(&rpc, &mut s, cfg.chain_id, kr, &owner, &f, &say)?);
            Ok(())
        }
        ["pool", "balance"] => {
            let words = read_words(&a)?;
            let t = transport(&a)?;
            let cfg = check_site(&t)?;
            let say = sayer(&a);
            let mut w = open_wallet(&a, &t, &cfg, &words, None, &say)?;
            drop(words);
            w.folded()?;
            let st = w.state.clone();
            if a.json {
                let m: serde_json::Map<_, _> = w
                    .balances()
                    .into_iter()
                    .map(|(x, sum, notes)| (x.symbol.clone(), json!({"balance": fmt_units(sum, x.decimals), "notes": notes.iter().map(|v| fmt_units(*v, x.decimals)).collect::<Vec<_>>()})))
                    .collect();
                println!("{}", json!({"pool": w.p.address, "chainId": cfg.chain_id, "lastBlock": st["lastBlock"], "root": st["root"], "assets": m}));
            } else {
                stage_line();
                let r = &st["root"];
                let root = if r.is_object() { format!(" ({} notes in the p00l; the root computed here equals the p00l's in slot {})", r["size"], r["rootIndex"]) } else { String::new() };
                println!("p00l {} on chain {}, read to block {}{root}", w.p.address, cfg.chain_id, st["lastBlock"]);
                for (x, sum, notes) in w.balances() {
                    let list = notes.iter().map(|v| fmt_units(*v, x.decimals)).collect::<Vec<_>>().join(", ");
                    let what = if notes.is_empty() { "no note".to_string() } else { format!("{} note{}: {list}", notes.len(), if notes.len() == 1 { "" } else { "s" }) };
                    println!("  {:<6} {:>22}  {what}", x.symbol, fmt_units(sum, x.decimals));
                }
            }
            Ok(())
        }
        ["pool", "deposit", sym, amount] => {
            let code = invite(&a)?;
            let words = read_words(&a)?;
            let t = transport(&a)?;
            let cfg = check_site(&t)?;
            let say = sayer(&a);
            let mut w = open_wallet(&a, &t, &cfg, &words, Some(code), &say)?;
            drop(words);
            let x = w.p.asset(sym)?.clone();
            let v = amount_of(amount, x.decimals)?;
            let fee = w.relay_fee(&x, Kind::Deposit)?;
            let held = Rpc::new(&t).token_balance(&x.token, &w.evm())?;
            if held < v + fee {
                return Err(format!(
                    "not started: a deposit of {} {} takes {} with the relayer's fee, and your EVM address {} holds {}",
                    fmt_units(v, x.decimals),
                    x.symbol,
                    fmt_units(v + fee, x.decimals),
                    w.evm(),
                    fmt_units(held, x.decimals)
                ));
            }
            stage_line();
            let (tx, fee) = w.deposit(&x, v)?;
            w.folded()?;
            let line = format!("deposited {} {} into the p00l (relayer fee {} {}): {tx}", fmt_units(v, x.decimals), x.symbol, fmt_units(fee, x.decimals), x.symbol);
            report(&a, &w, &x, json!({"deposit": {"asset": x.symbol, "amount": fmt_units(v, x.decimals), "fee": fmt_units(fee, x.decimals), "tx": tx}}), &line);
            Ok(())
        }
        ["pool", "send", to, sym, amount] => {
            let code = invite(&a)?;
            let words = read_words(&a)?;
            let t = transport(&a)?;
            let cfg = check_site(&t)?;
            let say = sayer(&a);
            let mut w = open_wallet(&a, &t, &cfg, &words, Some(code), &say)?;
            drop(words);
            if w.p.withdraw_only {
                return Err("previous p00l (withdraw only): deposits, sends and swaps go to the current p00l".into());
            }
            let x = w.p.asset(sym)?.clone();
            let v = amount_of(amount, x.decimals)?;
            let (full, short, source) = match w.recipient(to)? {
                Recipient::Public { to, why } => {
                    return Err(format!("not sent: {why}. You may withdraw to it instead (on the way out the amount and that address are public): p00r pool withdraw {} {amount} --to {to}", x.symbol));
                }
                Recipient::P00l { to, short, source } => (to, short, source),
            };
            w.can_spend(&x, v, Kind::Transfer)?;
            stage_line();
            say(&format!("to {short}: key from {source}; encrypted to it with hybrid post-quantum note encryption (ML-KEM-768 + X25519)"));
            let d = w.transact(&x, v, &json!({"to": full}), Kind::Transfer)?;
            w.folded()?;
            let fa = w.p.fee().clone();
            let line = format!("sent {} {} inside the p00l to {short} (relayer fees {} {}; proof in {:.1} s): {}", fmt_units(v, x.decimals), x.symbol, fmt_units(d.fees, fa.decimals), fa.symbol, d.prove_ms as f64 / 1000.0, d.tx);
            report(&a, &w, &x, json!({"send": {"asset": x.symbol, "amount": fmt_units(v, x.decimals), "to": short, "tx": d.tx, "tx1": d.tx1, "fees": fmt_units(d.fees, fa.decimals), "feeAsset": fa.symbol, "relays": d.relays, "proveMs": d.prove_ms}}), &line);
            Ok(())
        }
        ["pool", "withdraw", sym, amount] => {
            let code = invite(&a)?;
            if let Some(x) = &a.to
                && !is_addr(x)
            {
                return Err(format!("--to {x}: not an EVM address"));
            }
            let words = read_words(&a)?;
            let t = transport(&a)?;
            let cfg = check_site(&t)?;
            let say = sayer(&a);
            let mut w = open_wallet(&a, &t, &cfg, &words, Some(code), &say)?;
            drop(words);
            let x = w.p.asset(sym)?.clone();
            let v = amount_of(amount, x.decimals)?;
            let to = a.to.clone().unwrap_or_else(|| w.evm());
            w.can_spend(&x, v, Kind::Withdrawal)?;
            stage_line();
            let d = w.transact(&x, v, &json!({"recipient": to}), Kind::Withdrawal)?;
            w.folded()?;
            let fa = w.p.fee().clone();
            let line = format!("withdrew {} {} to {to}, in public (relayer fee {} {}; proof in {:.1} s): {}", fmt_units(v, x.decimals), x.symbol, fmt_units(d.fees, fa.decimals), fa.symbol, d.prove_ms as f64 / 1000.0, d.tx);
            report(&a, &w, &x, json!({"withdraw": {"asset": x.symbol, "amount": fmt_units(v, x.decimals), "to": to, "tx": d.tx, "tx1": d.tx1, "fees": fmt_units(d.fees, fa.decimals), "feeAsset": fa.symbol, "proveMs": d.prove_ms}}), &line);
            Ok(())
        }
        ["swap", "quote", from, to, amount] => {
            let code = invite(&a)?;
            let words = read_words(&a)?;
            let t = transport(&a)?;
            let cfg = check_site(&t)?;
            let say = sayer(&a);
            let mut w = open_wallet(&a, &t, &cfg, &words, Some(code.clone()), &say)?;
            drop(words);
            let (x, y) = (w.p.asset(from)?.clone(), w.p.asset(to)?.clone());
            let v = amount_of(amount, x.decimals)?;
            stage_line();
            eprintln!("{} · test assets with no value · the desk's quote, not a market price promise", if w.p.stage.is_empty() { "private testnet" } else { w.p.stage.as_str() });
            let h = desk::quote(&mut w, &t, &code, &x, &y, v, false)?;
            let left = Rpc::new(&t).now().ok().map(|n| h.quote.secs_left(n));
            if a.json {
                println!("{}", json!({"quote": h.raw, "secsLeft": left}));
            } else {
                println!("{}", desk::describe(&h.quote, left));
                println!("nothing was paid: `p00r swap {} {} {amount}` asks the desk for a new quote and pays it only after \"swap at this price? [y/N]\"", x.symbol, y.symbol);
            }
            Ok(())
        }
        ["swap", from, to, amount] => {
            let code = invite(&a)?;
            let words = read_words(&a)?;
            let t = transport(&a)?;
            let cfg = check_site(&t)?;
            let say = sayer(&a);
            let mut w = open_wallet(&a, &t, &cfg, &words, Some(code.clone()), &say)?;
            drop(words);
            let (x, y) = (w.p.asset(from)?.clone(), w.p.asset(to)?.clone());
            let v = amount_of(amount, x.decimals)?;
            stage_line();
            eprintln!("{} · test assets with no value · the desk's quote, not a market price promise", if w.p.stage.is_empty() { "private testnet" } else { w.p.stage.as_str() });
            // Quote first: the quote said in full, then the question; only that quote is paid.
            let confirm = |q: &desk::Quote, left: Option<u64>| -> bool {
                eprintln!("{}", desk::describe(q, left));
                if a.yes {
                    return true;
                }
                eprint!("swap at this price: pay {} {} to the house for {} {}? [y/N] ", q.in_text, x.symbol, q.out_text, y.symbol);
                let mut l = String::new();
                std::io::stdin().read_line(&mut l).is_ok() && matches!(l.trim(), "y" | "Y" | "yes")
            };
            let now = || Rpc::new(&t).now();
            let s = desk::swap(&mut w, &t, &code, &x, &y, v, &confirm, &now, &say, &desk::SETTLE_WAITS)?;
            let fa = w.p.fee().clone();
            let got = w.p.asset(s.settle["asset"].as_str().unwrap_or("")).cloned().unwrap_or(y.clone());
            let amt: u128 = s.settle["amount"].as_str().and_then(|z| z.parse().ok()).unwrap_or(0);
            let late = s.settle["late"] == json!(true);
            let line = format!(
                "swapped {} {} for {} {}{} (relayer fees {} {}); the house's payout: {}",
                fmt_units(v, x.decimals),
                x.symbol,
                fmt_units(amt, got.decimals),
                got.symbol,
                if late { " (late: paid back in the asset you sent)" } else { "" },
                fmt_units(s.fees, fa.decimals),
                fa.symbol,
                s.settle["tx"].as_str().unwrap_or("")
            );
            let j = json!({"swap": {"quote": s.quote, "paid": s.paid.tx, "payout": s.settle["tx"], "payout1": s.settle["tx1"], "late": late, "asset": got.symbol, "amount": fmt_units(amt, got.decimals), "fees": fmt_units(s.fees, fa.decimals), "feeAsset": fa.symbol}});
            report(&a, &w, &got, j, &line);
            Ok(())
        }
        ["name", "show", n] => {
            let t = transport(&a)?;
            let cfg = check_site(&t)?;
            let nc = name::NamesCfg::parse(&cfg)?;
            let j = name::show(&Rpc::new(&t), &nc, n)?;
            if a.json {
                println!("{j}");
            } else if j["claimed"] == json!(false) {
                println!("{} is not claimed", j["label"].as_str().unwrap_or(""));
            } else {
                for k in ["label", "owner", "expires", "active", "nonce", "generation", "p00lAddrHash", "zcashShielded", "evmOptIn", "updatedBlock", "eventChecked", "payable"] {
                    // A void record's values are not shown: they are the previous owner's.
                    let v = if j[k].is_null() { "-".to_string() } else { j[k].as_str().map(String::from).unwrap_or_else(|| j[k].to_string()) };
                    println!("{k:<15} {v}");
                }
                if j["recordsVoid"] == json!(true) {
                    println!("{:<15} void: set before the name's latest transfer; this name {}", "records", name::OWNER_CHANGED.replace("; nothing sent", ""));
                }
                if let Some(next) = j["next"].as_str() {
                    println!("{:<15} {next}", "next");
                }
            }
            Ok(())
        }
        ["name", "resolve", n] => {
            let t = transport(&a)?;
            let cfg = check_site(&t)?;
            let nc = name::NamesCfg::parse(&cfg)?;
            let j = name::resolve_name(&Rpc::new(&t), &nc, n)?;
            if a.json {
                println!("{j}");
            } else {
                for k in ["label", "owner", "expires", "p00l", "zcashShielded", "zcashTransparent", "evm", "contenthash", "resolverUrl"] {
                    if !j[k].is_null() {
                        println!("{k:<17} {}", j[k].as_str().map(String::from).unwrap_or_else(|| j[k].to_string()));
                    }
                }
                match &j["pay"] {
                    serde_json::Value::Null => println!("pay               nothing this name can be paid at"),
                    p => println!(
                        "pay               {} {}{}",
                        p["target"].as_str().unwrap_or(""),
                        p["value"].as_str().unwrap_or(""),
                        if p["public"] == json!(true) { " (PUBLIC: this payment is linked to the name)" } else { " (private)" }
                    ),
                }
                for w in j["warnings"].as_array().into_iter().flatten() {
                    println!("warning           {}", w.as_str().unwrap_or(""));
                }
            }
            Ok(())
        }
        ["name", "claim", label] => {
            let code = invite(&a)?;
            let words = read_words(&a)?;
            let t = transport(&a)?;
            let cfg = check_site(&t)?;
            let nc = name::NamesCfg::parse(&cfg)?;
            let label = name::label_of(label, &nc.endings)?;
            // What the gate would refuse (label_not_vouched), said before anything is read or signed.
            name::claimable(&label)?;
            let owner = p00r_sdk_wasm::seed::evm_signer_at(words.expose(), name::OWNER_INDEX)?;
            let (reg_owner, f) = keyreg_keys(&words)?;
            drop(words);
            let addr_hash = f.addr_hash;
            let rpc = Rpc::new(&t);
            let lh = p00r_sdk::names::labelhash(&label).map_err(|e| format!("{e:?}"))?;
            let (rec, live) = name::record(&rpc, nc.registry, lh)?;
            let main_end = nc.endings.first().cloned().unwrap_or_else(|| "p00r".into());
            if live {
                return Err(format!("{label}.{main_end} is taken (owner {})", rec.owner));
            }
            // The registry refuses a name for an address whose key is not published, and the house
            // executor before it (key_not_published): publish it first, asked or --register.
            let kr = keyreg::names_key_registry(&rpc, nc.registry)?;
            let published = keyreg::published_at(&rpc, kr, addr_hash)? != 0;
            let publish = !published && (a.register || confirm(&a, &format!("your p00l key is not published in the key registry {kr} yet, and {label} cannot be claimed for your short p00l address until it is. Publish it first (free: signed by your 0x for p00ls {}, sent by the house executor)?", reg_owner.address())));
            if keyreg::name_gate(published, publish)? {
                if let Some(site_kr) = cfg.raw["keyRegistry"].as_str().and_then(|s| s.parse::<p00r_sdk::Address>().ok()).filter(|k| *k != kr) {
                    return Err(format!("not claimed: the site's key registry {site_kr} is not the one the names registry checks ({kr}); the house executor publishes to the site's"));
                }
                if !a.json {
                    stage_line();
                }
                let say = sayer(&a);
                let mut s = keyreg::Sender::new(&t, &cfg)?;
                let o = keyreg::register(&rpc, &mut s, cfg.chain_id, kr, &reg_owner, &f, &say)?;
                if !a.json {
                    print_keyreg(&a, &o);
                }
            }
            let deadline = rpc.now()? + 1800;
            let body = name::claim_body(&owner, &nc, &label, addr_hash, b"", rec.nonce + 1, deadline, Some(&code))?;
            stage_line();
            let r = t.post(name::INTENT_PATH, "application/json", body.as_bytes())?;
            let j: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or(json!({}));
            if r.status != 200 && r.status != 202 {
                // The executor's code in the web app's words (name::REFUSED).
                return Err(format!("not claimed: {}", name::refusal(j["error"].as_str().or(j["reason"].as_str()).unwrap_or(&r.status.to_string()))));
            }
            let id = j["id"].as_str().unwrap_or("").to_string();
            let say = sayer(&a);
            say(&format!("signed by {} (your name key, index {}); queued at the house executor as {id}", owner.address(), name::OWNER_INDEX));
            for _ in 0..45 {
                let s = t.get(&format!("{}/{id}", name::INTENT_PATH))?;
                let v: serde_json::Value = serde_json::from_slice(&s.body).unwrap_or(json!({}));
                match v["state"].as_str() {
                    Some("mined") => {
                        let line = format!("claimed {label}.{main_end} for {}: {}", owner.address(), v["tx"].as_str().unwrap_or(""));
                        if a.json {
                            println!("{}", json!({"claim": {"label": label, "owner": owner.address().to_string(), "tx": v["tx"]}}));
                        } else {
                            println!("{line}");
                        }
                        return Ok(());
                    }
                    Some("refused") => return Err(format!("not claimed: {}", name::refusal(v["reason"].as_str().unwrap_or("refused")))),
                    _ => std::thread::sleep(std::time::Duration::from_secs(2)),
                }
            }
            Err(format!("sent to the executor as {id}, not mined yet: read it later with p00r name show {label}"))
        }
        ["name", op @ ("renew" | "release"), n] => {
            // The web app's renew and release (names.js ownerOp): signed by the name key under the
            // record's generation and next nonce, sent by the house executor.
            let words = read_words(&a)?;
            let t = transport(&a)?;
            let cfg = check_site(&t)?;
            let nc = name::NamesCfg::parse(&cfg)?;
            let label = name::label_of(n, &nc.endings)?;
            let main_end = nc.endings.first().cloned().unwrap_or_else(|| "p00r".into());
            let owner = p00r_sdk_wasm::seed::evm_signer_at(words.expose(), name::OWNER_INDEX)?;
            drop(words);
            let rpc = Rpc::new(&t);
            let lh = p00r_sdk::names::labelhash(&label).map_err(|e| format!("{e:?}"))?;
            let (rec, _) = name::record(&rpc, nc.registry, lh)?;
            if rec.owner != owner.address() {
                return Err(format!("{label}.{main_end} is not held by your name key {}", owner.address()));
            }
            if *op == "release" && !confirm(&a, &format!("release {label}.{main_end}? It stops pointing at your p00l address and anyone with an invite code may claim it.")) {
                return Err("not released".into());
            }
            let body = name::owner_body(&owner, &nc, op, &label, rec.generation, rec.nonce + 1, rpc.now()? + 1800)?;
            stage_line();
            let r = t.post(name::INTENT_PATH, "application/json", body.as_bytes())?;
            let j: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or(json!({}));
            if r.status != 200 && r.status != 202 {
                return Err(format!("not done: {}", name::refusal(j["error"].as_str().or(j["reason"].as_str()).unwrap_or(&r.status.to_string()))));
            }
            let id = j["id"].as_str().unwrap_or("").to_string();
            sayer(&a)(&format!("signed by {} (your name key): {op} {label}, generation {}, nonce {}; queued as {id}", owner.address(), rec.generation, rec.nonce + 1));
            for _ in 0..45 {
                let s = t.get(&format!("{}/{id}", name::INTENT_PATH))?;
                let v: serde_json::Value = serde_json::from_slice(&s.body).unwrap_or(json!({}));
                match v["state"].as_str() {
                    Some("mined") => {
                        let (after, _) = name::record(&rpc, nc.registry, lh)?;
                        if a.json {
                            println!("{}", json!({*op: {"label": label, "expires": after.expires, "tx": v["tx"]}}));
                        } else if *op == "renew" {
                            println!("renewed {label}.{main_end} until {} (unix): {}", after.expires, v["tx"].as_str().unwrap_or(""));
                        } else {
                            println!("released {label}.{main_end}: {}", v["tx"].as_str().unwrap_or(""));
                        }
                        return Ok(());
                    }
                    Some("refused") => return Err(format!("not done: {}", name::refusal(v["reason"].as_str().unwrap_or("refused")))),
                    _ => std::thread::sleep(std::time::Duration::from_secs(2)),
                }
            }
            Err(format!("sent to the executor as {id}, not mined yet: read it later with p00r name show {label}"))
        }
        ["name", "key"] => {
            // The address a name is transferred to: index 2 of the words (never the trip key or
            // the 0x for p00ls).
            let words = read_words(&a)?;
            let owner = p00r_sdk_wasm::seed::evm_signer_at(words.expose(), name::OWNER_INDEX)?;
            drop(words);
            if a.json {
                println!("{}", json!({"nameKey": owner.address().to_string(), "index": name::OWNER_INDEX}));
            } else {
                println!("{}", owner.address());
                eprintln!("your name key (index {} of your words): give it to someone who transfers a name to you", name::OWNER_INDEX);
            }
            Ok(())
        }
        ["name", "transfer", n, to] => {
            // The web app's "transfer" (names.js transferItem): signed by the name key under the
            // record's generation, asked first (or --yes), sent by the house executor. Its payment
            // records are cleared in the same intent (2026-12-09): an empty update at the record's
            // next nonce, then the transfer at the one after.
            let words = read_words(&a)?;
            let to: p00r_sdk::Address = to.trim().parse().map_err(|_| format!("{}: the new owner is a 0x address (their name key: p00r name key)", p00r_cli::site::clean(to)))?;
            let owner = p00r_sdk_wasm::seed::evm_signer_at(words.expose(), name::OWNER_INDEX)?;
            let own = [0u32, 1].iter().map(|i| p00r_sdk_wasm::seed::evm_signer_at(words.expose(), *i).map(|k| (*i, k.address()))).collect::<Result<Vec<_>, _>>()?;
            drop(words);
            name::check_new_owner(to, owner.address(), &own)?;
            let t = transport(&a)?;
            let cfg = check_site(&t)?;
            let nc = name::NamesCfg::parse(&cfg)?;
            let label = name::label_of(n, &nc.endings)?;
            let main_end = nc.endings.first().cloned().unwrap_or_else(|| "p00r".into());
            let rpc = Rpc::new(&t);
            let lh = p00r_sdk::names::labelhash(&label).map_err(|e| format!("{e:?}"))?;
            let (rec, live) = name::record(&rpc, nc.registry, lh)?;
            if !live || rec.owner != owner.address() {
                return Err(format!("{label}.{main_end} is not an active name of your name key {}", owner.address()));
            }
            if !confirm(&a, &format!("transfer {label}.{main_end} to {to}? That key then holds it: your words can no longer update, renew or release it. Its payment records are cleared in the same step: payments to {label}.{main_end} stop until its new owner sets theirs.")) {
                return Err("not transferred".into());
            }
            let body = name::transfer_clear_body(&owner, &nc, &label, to, rec.generation, rec.nonce + 2, rpc.now()? + 1800)?;
            stage_line();
            let v = name_send(&a, &t, &body, &format!("signed by {} (your name key): clear the payment records of {label} (nonce {}), then transfer it to {to} (nonce {}), generation {}", owner.address(), rec.nonce + 1, rec.nonce + 2, rec.generation))?;
            if a.json {
                println!("{}", json!({"transfer": {"label": label, "to": to.to_string(), "tx": v["tx"], "recordsCleared": true}}));
            } else {
                println!("transferred {label}.{main_end} to {to}, its payment records cleared: {}", v["tx"].as_str().unwrap_or(""));
                eprintln!("its new owner's next step: {}", name::set_records_hint(&format!("{label}.{main_end}")));
            }
            Ok(())
        }
        ["name", "set", n, field, value] => {
            // The web app's "update" (names.js ownerOp): one field of the record changed, the
            // others as the chain has them (the event's bytes checked against extHash), asked
            // first (or --yes), signed by the name key, sent by the house executor.
            let words = read_words(&a)?;
            let owner = p00r_sdk_wasm::seed::evm_signer_at(words.expose(), name::OWNER_INDEX)?;
            let (_, f) = keyreg_keys(&words)?;
            let t = transport(&a)?;
            let value = if *field == "zcash" && value.eq_ignore_ascii_case("mine") {
                let mut seed = words::seed_bytes(&words)?;
                let say = sayer(&a);
                let zw = ZWallet::open(&t, &seed, 0, None, &say);
                seed.fill(0);
                zw?.address().to_string()
            } else {
                value.to_string()
            };
            drop(words);
            let cfg = check_site(&t)?;
            let nc = name::NamesCfg::parse(&cfg)?;
            let label = name::label_of(n, &nc.endings)?;
            let main_end = nc.endings.first().cloned().unwrap_or_else(|| "p00r".into());
            let rpc = Rpc::new(&t);
            let lh = p00r_sdk::names::labelhash(&label).map_err(|e| format!("{e:?}"))?;
            let (rec, live, at) = name::record_pinned(&rpc, nc.registry, lh)?;
            if !live || rec.owner != owner.address() {
                return Err(format!("{label}.{main_end} is not an active name of your name key {}", owner.address()));
            }
            // Void values (set before the name came to this key) are dropped, never signed again.
            let (cur, void) = name::fields_of(&rpc, &nc, lh, &rec, at)?;
            let (new, warn) = name::set_field(&cur, field, &value, Some(f.addr_hash))?;
            // The registry refuses a p00l address whose key is not published (key_not_published).
            if new.p00l_addr_hash != p00r_sdk::B256::ZERO && new.p00l_addr_hash != cur.p00l_addr_hash {
                let kr = keyreg::names_key_registry(&rpc, nc.registry)?;
                if keyreg::published_at(&rpc, kr, new.p00l_addr_hash)? == 0 {
                    return Err(format!("the key of that p00l address is not published in the key registry {kr}: publish yours first (p00r pool register), then set it"));
                }
            }
            let shown = if value.trim().is_empty() || value.eq_ignore_ascii_case("none") { "nothing (cleared)".to_string() } else { p00r_cli::site::clean(value.trim()) };
            let dropped = if void { format!(" Note: {}.", name::VOID_DROPPED) } else { String::new() };
            if !confirm(&a, &format!("set {label}.{main_end}'s {field} to {shown}?{}{dropped}", warn.map(|w| format!(" {w}.")).unwrap_or_default())) {
                return Err("not changed".into());
            }
            let body = name::update_body(&owner, &nc, &label, &new, rec.generation, rec.nonce + 1, rpc.now()? + 1800)?;
            stage_line();
            let v = name_send(&a, &t, &body, &format!("signed by {} (your name key): update {label} ({field}), generation {}, nonce {}", owner.address(), rec.generation, rec.nonce + 1))?;
            if a.json {
                println!("{}", json!({"update": {"label": label, "field": field, "tx": v["tx"]}}));
            } else {
                println!("set {label}.{main_end}'s {field}: {}", v["tx"].as_str().unwrap_or(""));
            }
            Ok(())
        }
        ["name", "delegate", n] => {
            let words = read_words(&a)?;
            let t = transport(&a)?;
            let cfg = check_site(&t)?;
            let nc = name::NamesCfg::parse(&cfg)?;
            let label = name::label_of(n, &nc.endings)?;
            let lh = p00r_sdk::names::labelhash(&label).map_err(|e| format!("{e:?}"))?;
            let owner = p00r_sdk_wasm::seed::evm_signer_at(words.expose(), name::OWNER_INDEX)?;
            let d = words::derive(&words)?;
            let mut seed = words::seed_bytes(&words)?;
            drop(words);
            let rs = name::receive_seed(&seed, lh);
            let xpub = p00r_sdk_wasm::seed::xpub(&seed, &p00r_sdk_wasm::seed::RECOVERY_PATH);
            seed.fill(0);
            let xpub = xpub?;
            let rpc = Rpc::new(&t);
            let (rec, live) = name::record(&rpc, nc.registry, lh)?;
            if !live || rec.owner != owner.address() {
                return Err(format!("{label} is not an active name of your name key {}", owner.address()));
            }
            let body = name::delegate_body(&owner, &nc, &label, &d.p00l, &rs, &xpub, name::DEFAULT_FEE_BPS, rpc.now()? + 600)?;
            stage_line();
            let j = name::resolve(&t, &body)?;
            println!("{label}: the resolver may now hand out one-time 0x addresses that pay your p00l address (sweep fee {} bps); it can never spend", j["feeBps"]);
            Ok(())
        }
        ["name", "receive-address", n] => {
            let t = transport(&a)?;
            let cfg = check_site(&t)?;
            let nc = name::NamesCfg::parse(&cfg)?;
            let label = name::label_of(n, &nc.endings)?;
            let j = name::resolve(&t, &name::receive_body(&label))?;
            let one = &j["oneTime"];
            let factory = one["factory"].as_str().ok_or("the resolver's answer has no factory")?;
            let code_hash: p00r_sdk::B256 = Rpc::new(&t).eth_call(factory, "0xf30f33fe")?.parse().map_err(|_| "the factory's RECEIVER_CODE_HASH")?;
            let addr = name::check_one_time(one, code_hash)?;
            if a.json {
                println!("{}", json!({"name": label, "address": addr.to_string(), "feeBps": one["feeBps"]}));
            } else {
                stage_line();
                println!("{addr}");
                eprintln!("a one-time address for {label}: pay it once, from any wallet or exchange (test assets of the p00l only); anyone may sweep it into {label}'s p00l for {} bps", one["feeBps"]);
            }
            Ok(())
        }
        ["pay", n, sym, amount] => {
            let code = invite(&a)?;
            let words = read_words(&a)?;
            let t = transport(&a)?;
            let cfg = check_site(&t)?;
            let nc = name::NamesCfg::parse(&cfg)?;
            let label = name::label_of(n, &nc.endings)?;
            let say = sayer(&a);
            let main_end = nc.endings.first().cloned().unwrap_or_else(|| "p00r".into());
            let lh = p00r_sdk::names::labelhash(&label).map_err(|e| format!("{e:?}"))?;
            // The name first, before the wallet is read: a name that pays nobody costs no sync.
            let rpc = Rpc::new(&t);
            let (rec, live, at) = name::record_pinned(&rpc, nc.registry, lh)?;
            // 2026-12-09: values set before the name's latest transfer are the previous owner's
            // (and, since F-NAMES-02, values no renewal accounts for).
            let void = live && rec.owner != p00r_sdk::Address::ZERO && name::records_void(&rpc, &nc, lh, &rec, at)?.2;
            // The chain's record pays; the house's resolver, when this site runs one, is checked
            // against it. Without one (box C has none yet) the payment goes on from the record,
            // as the web app's does.
            let answer = match name::resolve(&t, &name::pay_body(&label)) {
                Ok(j) => Some(j),
                Err(e) => {
                    say(&format!("{e}: paying from the chain's record alone, as the web app does"));
                    None
                }
            };
            let h = name::check_pay(answer.as_ref(), &label, &rec, live, void)?;
            let mut w = open_wallet(&a, &t, &cfg, &words, Some(code), &say)?;
            drop(words);
            let x = w.p.asset(sym)?.clone();
            let v = amount_of(amount, x.decimals)?;
            if let Some(n) = name::lookalike_note(&label, &format!("{label}.{main_end}")) {
                eprintln!("note: {n}");
            }
            let (full, short) = match w.recipient_by_hash(&h.to_string())? {
                Recipient::P00l { to, short, .. } => (to, short),
                Recipient::Public { why, .. } => return Err(why),
            };
            w.can_spend(&x, v, Kind::Transfer)?;
            stage_line();
            say(&format!("{label}.{main_end}: {} (owner {}); key from the key registry", if answer.is_some() { "the resolver's answer matches the chain's record" } else { "the chain's record, active" }, rec.owner));
            let d = w.transact(&x, v, &json!({"to": full}), Kind::Transfer)?;
            w.folded()?;
            let fa = w.p.fee().clone();
            let line = format!("paid {} {} to {label}.{main_end} ({short}) inside the p00l (relayer fees {} {}; proof in {:.1} s): {}", fmt_units(v, x.decimals), x.symbol, fmt_units(d.fees, fa.decimals), fa.symbol, d.prove_ms as f64 / 1000.0, d.tx);
            report(&a, &w, &x, json!({"pay": {"name": label, "asset": x.symbol, "amount": fmt_units(v, x.decimals), "to": short, "tx": d.tx, "fees": fmt_units(d.fees, fa.decimals), "feeAsset": fa.symbol}}), &line);
            Ok(())
        }
        ["name", ..] => Err("name show NAME | name resolve NAME | name claim LABEL | name renew NAME | name release NAME | name transfer NAME 0x... | name set NAME FIELD VALUE | name key | name delegate NAME | name receive-address NAME; see p00r help".into()),
        ["pay", ..] => Err("pay NAME ASSET AMOUNT (for example: pay alice.p00r pUSD 5); see p00r help".into()),
        ["cache", "clear"] => {
            let dir = cache::default_dir().ok_or("no data directory: neither XDG_DATA_HOME nor HOME is an absolute path")?;
            let n = cache::clear(&dir)?;
            println!("{n} saved read point{} removed from {}", if n == 1 { "" } else { "s" }, dir.display());
            Ok(())
        }
        ["zec", "address"] => {
            let words = read_words(&a)?;
            let mut seed = words::seed_bytes(&words)?;
            drop(words);
            let t = transport(&a)?;
            let say = sayer(&a);
            let zw = ZWallet::open(&t, &seed, 0, None, &say);
            seed.fill(0);
            let zw = zw?;
            let tip = zec::info(&t).ok().map(|i| i.tip);
            if a.json {
                println!("{}", json!({"address": zw.address(), "tip": tip}));
            } else {
                println!("{}", zw.address());
                if let Some(h) = tip {
                    eprintln!("our Zcash test chain is at height {h}: a wallet made now can use --birthday {h} (write it under your words)");
                }
            }
            Ok(())
        }
        ["zec", "balance"] => {
            let t = transport(&a)?;
            let cfg = check_site(&t)?;
            let say = sayer(&a);
            let mut zw = open_zwallet(&a, &t, &cfg, &say)?;
            let s = zw.sync()?;
            let st = zw.state();
            if a.json {
                println!("{}", json!({"address": zw.address(), "birthday": zw.birthday, "sync": {"from": s.from, "to": s.to, "blocks": s.blocks, "chunks": s.chunks, "saved": s.saved, "bytes": s.bytes, "roots": s.roots, "ms": s.ms, "rescans": s.rescans}, "state": st}));
            } else {
                stage_line();
                println!("{} on our Zcash test chain, scanned from block {} to {} ({} blocks, {} chunks, {} from saved chunks, {} B, {} roots checked, {:.1} s)", zw.address(), s.from, s.to, s.blocks, s.chunks, s.saved, s.bytes, s.roots, s.ms as f64 / 1e3);
                let z = |k: &str| zz(st[k].as_u64().unwrap_or(0) as u128);
                println!("  shielded test ZEC  {} ({} spendable now)", z("total"), z("spendable"));
                for n in st["notes"].as_array().into_iter().flatten().filter(|n| n["spent"] != json!(true)) {
                    let tags = [(n["change"] == json!(true)).then_some("change"), (n["pending"] == json!(true)).then_some("pending")].into_iter().flatten().collect::<Vec<_>>().join(", ");
                    println!("  note {:>16} at block {}{}", zz(n["value"].as_u64().unwrap_or(0) as u128), n["height"], if tags.is_empty() { String::new() } else { format!(" ({tags})") });
                }
            }
            Ok(())
        }
        ["zec", "send", to, amount] => {
            let v = zec_amount(amount)?;
            if !to.starts_with("utest1") {
                return Err(format!("{to}: not a unified address of our test chain (utest1...); p00r sends shielded only"));
            }
            let t = transport(&a)?;
            let cfg = check_site(&t)?;
            let say = sayer(&a);
            let mut zw = open_zwallet(&a, &t, &cfg, &say)?;
            zw.sync()?;
            stage_line();
            if !confirm(&a, &format!("send {} shielded test ZEC to {to} (and our chain's fee)?", zz(v))) {
                return Err("not sent".into());
            }
            let p = zw.send(to, v as u64, zec::no_memo())?;
            if !p.accepted() {
                return Err(format!("our chain refused it: {}", p.sent["message"].as_str().unwrap_or("")));
            }
            if a.json {
                println!("{}", json!({"txid": p.txid, "fee": p.fee, "bytes": p.raw.len(), "expiry": p.expiry, "keyMs": p.key_ms, "proveMs": p.prove_ms}));
            } else {
                println!("sent {} shielded test ZEC to {to} (fee {}; proving key {:.1} s, proof {:.1} s): txid {}", zz(v), zz(p.fee as u128), p.key_ms as f64 / 1e3, p.prove_ms as f64 / 1e3, p.txid);
            }
            Ok(())
        }
        ["bridge", "out", amount] => {
            let v = zec_amount(amount)?;
            let t = patient(&a, transport(&a)?);
            let cfg = check_site(&t)?;
            let say = sayer(&a);
            let (cx, mut zw) = open_bridge(&a, &t, &cfg, &say, true)?;
            stage_line();
            let o = bridge::exit(&cx, &mut zw, v, &|l| confirm(&a, &format!("{l}. Sign?")), a.max_wait.unwrap_or(3600))?;
            if a.json {
                println!("{}", json!({"orderId": o.order_id, "openTx": o.open_tx, "fills": o.fills, "arrived": o.arrived.to_string(), "times": o.times.iter().map(|(k, s)| json!({"step": k, "s": s})).collect::<Vec<_>>()}));
            } else if o.arrived > 0 {
                println!("bridged out: {} shielded test ZEC arrived in your wallet ({}); {}", zz(o.arrived), zw.address(), o.times.iter().map(|(k, s)| format!("{k} {s:.0} s")).collect::<Vec<_>>().join(", "));
            } else {
                println!("exit order {} open; not arrived yet", o.order_id);
            }
            Ok(())
        }
        ["bridge", "back"] | ["bridge", "back", _] => {
            let v = zec_amount(cmd.get(2).copied().unwrap_or(BACK_DEFAULT))?;
            let t = patient(&a, transport(&a)?);
            let cfg = check_site(&t)?;
            let say = sayer(&a);
            if a.fill.is_some() && cmd.len() > 2 {
                return Err("--fill pays the fill's own amount: give no AMOUNT".into());
            }
            let (mut cx, mut zw) = open_bridge(&a, &t, &cfg, &say, true)?;
            reserve_wait(&a, &mut cx);
            let rec = record(&a, &cx)?;
            stage_line();
            let b = match &a.fill {
                Some(id) => bridge::back_fill(&cx, &mut zw, rec.as_ref(), id, &|l| confirm(&a, &format!("{l}. Pay?")), a.wait)?,
                None => bridge::back(&cx, &mut zw, rec.as_ref(), v, &|l| confirm(&a, &format!("{l}. Sign?")), a.wait)?,
            };
            back_report(&a, &b)
        }
        ["bridge", "status"] => {
            let t = patient(&a, transport(&a)?);
            let cfg = check_site(&t)?;
            let say = sayer(&a);
            let (mut cx, mut zw) = open_bridge(&a, &t, &cfg, &say, false)?;
            reserve_wait(&a, &mut cx);
            let rec = record(&a, &cx)?.ok_or("no data directory: neither XDG_DATA_HOME nor HOME is an absolute path")?;
            match rec.load()? {
                Some(mut st) if st["done"] != json!(true) => {
                    if let Some(b) = st["birthday"].as_u64()
                        && a.birthday.is_none()
                        && b as u32 != zw.birthday
                    {
                        zw = open_zwallet_at(&a, &t, &cfg, &say, b as u32)?;
                    }
                    stage_line();
                    say(&format!("bridge back: {} of {} test zZEC (record {})", bridge::record_words(&st), zz(escrow::dec(&st["amount"]).unwrap_or(0)), rec.path().display()));
                    let b = bridge::advance(&cx, &mut zw, Some(&rec), &mut st, a.wait)?;
                    back_report(&a, &b)
                }
                _ => {
                    // No record: a fill reserved for this address and not paid can be adopted.
                    let (open, passed) = bridge::adoptable(&cx, &mut zw)?;
                    for l in &passed {
                        say(l);
                    }
                    let pick = match (&a.fill, open.as_slice()) {
                        (Some(id), _) => Some(id.clone()),
                        (None, [(id, l)]) => {
                            say(l);
                            Some(id.clone())
                        }
                        (None, many) => {
                            for (_, l) in many {
                                say(l);
                            }
                            if !many.is_empty() {
                                say("`p00r bridge status --fill ID` pays one of them");
                            }
                            None
                        }
                    };
                    if let Some(id) = pick {
                        stage_line();
                        match bridge::back_fill(&cx, &mut zw, Some(&rec), &id, &|l| confirm(&a, &format!("{l}. Pay?")), a.wait) {
                            Ok(b) => return back_report(&a, &b),
                            // Only looking: not paying is no error; the orders follow.
                            Err(e) if a.fill.is_none() && e == "not paid: nothing was sent" => say(&e),
                            Err(e) => return Err(e),
                        }
                    }
                    let o = bridge::orders(&cx)?;
                    print_orders(&a, &o, "no bridge back in progress for these words");
                    Ok(())
                }
            }
        }
        ["bridge", "cancel"] => {
            let t = transport(&a)?;
            let cfg = check_site(&t)?;
            let say = sayer(&a);
            let cx = open_ctx(&a, &t, &cfg, &say, false)?;
            stage_line();
            let r = bridge::cancel(&cx, a.order.as_deref(), a.wait)?;
            if a.json {
                println!("{r}");
            }
            Ok(())
        }
        ["escrow", "withdraw"] => {
            let t = transport(&a)?;
            let cfg = check_site(&t)?;
            let say = sayer(&a);
            let cx = open_ctx(&a, &t, &cfg, &say, false)?;
            stage_line();
            let r = bridge::withdraw(&cx)?;
            if a.json {
                println!("{r}");
            } else {
                println!("withdrew {} test zZEC to {}: {}", zz(escrow::dec(&r["withdrawn"]).unwrap_or(0)), cx.me, r["tx"].as_str().unwrap_or(""));
            }
            Ok(())
        }
        ["orders"] => {
            let t = transport(&a)?;
            let cfg = check_site(&t)?;
            let say = sayer(&a);
            let cx = open_ctx(&a, &t, &cfg, &say, false)?;
            let o = bridge::orders(&cx)?;
            print_orders(&a, &o, "");
            Ok(())
        }
        ["zec", ..] => Err("zec address | zec balance | zec send TO AMOUNT; see p00r help".into()),
        ["mc", "send"] => run_mc(&a, McCmd::Send),
        ["mc", "status"] => run_mc(&a, McCmd::Status),
        ["mc", "claim"] => run_mc(&a, McCmd::Claim),
        ["mc", "push"] => run_mc(&a, McCmd::Push),
        ["mc", "forward"] => run_mc(&a, McCmd::Forward),
        ["mc", "finalize"] => run_mc(&a, McCmd::Finalize),
        ["mc", "execute"] => run_mc(&a, McCmd::Execute),
        ["mc", ..] => Err("mc send | status | claim | push | forward | finalize | execute; see p00r help".into()),
        ["bridge", ..] => Err("bridge out AMOUNT | bridge back [AMOUNT] | bridge status | bridge cancel; see p00r help".into()),
        ["escrow", ..] => Err("escrow withdraw; see p00r help".into()),
        ["cache", ..] => Err("cache clear; see p00r help".into()),
        ["pool", ..] => Err("pool balance | pool deposit ASSET AMOUNT | pool send TO ASSET AMOUNT | pool withdraw ASSET AMOUNT | pool register [--check]; see p00r help".into()),
        ["swap", ..] => Err("swap FROM TO AMOUNT, or swap quote FROM TO AMOUNT for the quote only (for example: swap tzZEC pUSD 0.1); see p00r help".into()),
        _ => Err(format!("unknown command {:?}; see p00r help", cmd.join(" "))),
    }
}

/// Progress lines on stderr, unless -q or --json.
#[derive(Clone, Copy, PartialEq, Eq)]
enum McCmd {
    Send,
    Status,
    Claim,
    Push,
    Forward,
    Finalize,
    Execute,
}

/// The signer of `p00r mc`: the hex key in --key-env's variable, else the words' EVM key.
fn mc_key(a: &Args) -> Result<p00r_sdk::key::Signer, String> {
    if let Some(name) = &a.key_env {
        let mut v = std::env::var(name).map_err(|_| format!("--key-env {name}: no such environment variable"))?;
        let r = (|| {
            let h = v.trim().trim_start_matches("0x");
            if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("--key-env {name}: not a 32-byte hex key"));
            }
            let b: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()).collect();
            p00r_sdk::key::Signer::from_slice(&b).map_err(|e| format!("--key-env {name}: {e}"))
        })();
        zeroize::Zeroize::zeroize(&mut v);
        return r;
    }
    words::evm_signer(&read_words(a)?)
}

fn run_mc(a: &Args, cmd: McCmd) -> Result<(), String> {
    let net = mc::Net::new(a.mc_local.as_deref(), a.mc_set.as_deref(), a.rpc.clone())?;
    // A journey's record (every command but a new send) is read, and checked against this
    // deployment, before any network or key.
    let mut rec = if cmd != McCmd::Send || a.journey.is_some() {
        let jr = mc::Journey::load(&mc::dir()?, a.journey.as_deref())?;
        net.check(&jr)?;
        Some(jr)
    } else {
        None
    };
    let links = mc::Links::open(&net, &proxy(a)?)?;
    let signs = cmd != McCmd::Status;
    let key = if signs { Some(mc_key(a)?) } else { None };
    let say = sayer(a);
    let cx = mc::Ctx::new(&net, &links, key.as_ref(), &say)?;
    if !a.json {
        stage_line();
    }
    let max = a.max_wait.unwrap_or(mc::WAIT_MAX);
    let show = |jr: &mc::Journey, seen: &mc::Seen| {
        if a.json {
            println!("{}", mc::status_json(jr, seen));
        } else {
            mc::print_status(jr, seen);
        }
    };
    if cmd == McCmd::Send {
        if let Some(mut jr) = rec.take() {
            // A stopped send goes on from its record (its deposit and exit), nothing asked again.
            mc::resume_send(&cx, &mut jr)?;
            let seen = mc::read(&cx, &mut jr)?;
            show(&jr, &seen);
            return Ok(());
        }
        let need = |x: &Option<String>, k: &str| x.clone().ok_or_else(|| format!("mc send needs {k}"));
        let to_addr = match &a.to_addr {
            Some(t) if is_addr(t) => Some(t.parse().map_err(|_| "--to-addr: not an address")?),
            Some(_) => return Err("--to-addr: a 0x address".into()),
            None => None,
        };
        let sa = mc::SendArgs { from: need(&a.from, "--from base|arb")?, to: need(&a.to, "--to base|arb")?, asset: need(&a.asset, "--asset mUSD|mBTC|mETH")?, amount: need(&a.amount, "--amount")?, to_addr, carry_fee: a.carry_fee.clone(), deposit: !a.no_deposit, push: a.push };
        let plan = mc::plan_send(&cx, &sa)?;
        if !confirm(a, &format!("p00r mc ({}): {}. Send?", net.name(), plan.line(&sa))) {
            return Err("not sent".into());
        }
        let mut jr = mc::send(&cx, &sa, &plan)?;
        let seen = mc::read(&cx, &mut jr)?;
        show(&jr, &seen);
        return Ok(());
    }
    let mut jr = rec.ok_or("no journey record")?;
    let seen = match cmd {
        McCmd::Status => {
            if a.wait {
                mc::wait_until_claimable(&cx, &mut jr, max)?
            } else {
                mc::read(&cx, &mut jr)?
            }
        }
        McCmd::Claim => {
            let seen = if a.wait { mc::wait_until_claimable(&cx, &mut jr, max)? } else { mc::read(&cx, &mut jr)? };
            mc::claim(&cx, &mut jr, &seen)?;
            mc::read(&cx, &mut jr)?
        }
        _ => {
            match cmd {
                McCmd::Push => mc::push(&cx, &mut jr)?,
                McCmd::Forward => mc::forward(&cx, &mut jr)?,
                McCmd::Finalize => mc::finalize(&cx, &mut jr)?,
                _ => mc::execute(&cx, &mut jr)?,
            }
            mc::read(&cx, &mut jr)?
        }
    };
    show(&jr, &seen);
    Ok(())
}

fn sayer(a: &Args) -> impl Fn(&str) + use<> {
    let quiet = a.quiet || a.json;
    move |l: &str| {
        if !quiet {
            eprintln!("  {l}");
        }
    }
}

/// The invite code from --code or P00R_CODE, read as the tab reads the pools' field.
fn invite(a: &Args) -> Result<String, String> {
    let raw = a.code.clone().or_else(|| std::env::var("P00R_CODE").ok()).unwrap_or_default();
    code::invite_code(&raw)
}

fn amount_of(text: &str, dec: u32) -> Result<u128, String> {
    let v = parse_amount(text, dec)?;
    if v == 0 {
        return Err("an amount above 0".into());
    }
    Ok(v)
}

/// The owner of the p00l key registration (index 1 of the words) and what it registers (the
/// words' p00l address); the seed wiped once the fields are made.
fn keyreg_keys(words: &Secret) -> Result<(p00r_sdk::key::Signer, keyreg::Fields), String> {
    let owner = p00r_sdk_wasm::seed::evm_signer_at(words.expose(), keyreg::REG_INDEX)?;
    let mut seed = words::seed_bytes(words)?;
    let f = keyreg::Fields::from_seed(&seed);
    seed.fill(0);
    Ok((owner, f?))
}

fn print_keyreg(a: &Args, o: &keyreg::Outcome) {
    let (already, tx, st) = match o {
        keyreg::Outcome::Already(st) => (true, None, st),
        keyreg::Outcome::Registered { tx, status } => (false, Some(tx.as_str()), status),
    };
    if a.json {
        let mut j = st.to_json();
        j["already"] = json!(already);
        j["tx"] = json!(tx);
        println!("{}", json!({"register": j}));
    } else if already {
        println!("{}", st.line());
    } else {
        println!("registered: {} now receives at your short p00l address (key published in block {}); payments to it stay private: {}", st.owner, st.key_of.block, tx.unwrap_or(""));
    }
}

/// The p00l wallet of the words (the seed wiped once the wallet holds its keys).
/// The saved read point's directory, unless --no-cache.
fn open_wallet<'a>(a: &Args, t: &'a dyn Transport, cfg: &Config, words: &Secret, code: Option<String>, say: &'a dyn Fn(&str)) -> Result<Wallet<'a>, String> {
    let dir = if a.no_cache { None } else { cache::default_dir() };
    let signer = words::evm_signer(words)?;
    let mut seed = words::seed_bytes(words)?;
    let w = Wallet::open_cached(t, cfg, &seed, signer, code, say, dir.as_deref());
    seed.fill(0);
    w
}

/// A bridge or zec amount, as the tab's `parseZz` (".5" too), above 0.
fn zec_amount(text: &str) -> Result<u128, String> {
    let v = escrow::parse_zz(text)?;
    if v == 0 {
        return Err("an amount above 0".into());
    }
    Ok(v)
}

/// Posts a signed name intent to the house executor and waits for it to be mined (90 s); a
/// refusal in the web app's words. Returns the mined status.
fn name_send(a: &Args, t: &dyn Transport, body: &str, signed: &str) -> Result<serde_json::Value, String> {
    let r = t.post(name::INTENT_PATH, "application/json", body.as_bytes())?;
    let j: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or(json!({}));
    if r.status != 200 && r.status != 202 {
        return Err(format!("not done: {}", name::refusal(j["error"].as_str().or(j["reason"].as_str()).unwrap_or(&r.status.to_string()))));
    }
    let id = j["id"].as_str().unwrap_or("").to_string();
    sayer(a)(&format!("{signed}; queued as {id}"));
    for _ in 0..45 {
        let s = t.get(&format!("{}/{id}", name::INTENT_PATH))?;
        let v: serde_json::Value = serde_json::from_slice(&s.body).unwrap_or(json!({}));
        match v["state"].as_str() {
            Some("mined") => return Ok(v),
            Some("refused") => return Err(format!("not done: {}", name::refusal(v["reason"].as_str().unwrap_or("refused")))),
            _ => std::thread::sleep(std::time::Duration::from_secs(2)),
        }
    }
    Err(format!("sent to the executor as {id}, not mined yet: read it later with p00r name show"))
}

/// The question before signing (--yes: none; --json or -q: the line on stderr first).
fn confirm(a: &Args, line: &str) -> bool {
    eprintln!("{line}");
    if a.yes {
        return true;
    }
    eprint!("[y/N] ");
    let mut l = String::new();
    std::io::stdin().read_line(&mut l).is_ok() && matches!(l.trim(), "y" | "Y" | "yes")
}

/// The birthday from --birthday, else P00R_BIRTHDAY, else 0 (the tab's restore without one).
fn birthday(a: &Args) -> Result<u32, String> {
    match a.birthday {
        Some(b) => Ok(b),
        None => match std::env::var("P00R_BIRTHDAY").ok().filter(|v| !v.trim().is_empty()) {
            Some(v) => v.trim().parse().map_err(|_| "P00R_BIRTHDAY: a block height, digits only".into()),
            None => Ok(0),
        },
    }
}

fn open_zwallet<'a>(a: &Args, t: &'a dyn Transport, cfg: &Config, say: &'a dyn Fn(&str)) -> Result<ZWallet<'a>, String> {
    open_zwallet_at(a, t, cfg, say, birthday(a)?)
}

/// The Zcash wallet of the words from `birthday` (the seed wiped once it holds its key), with
/// the saved chunks unless --no-cache.
fn open_zwallet_at<'a>(a: &Args, t: &'a dyn Transport, cfg: &Config, say: &'a dyn Fn(&str), birthday: u32) -> Result<ZWallet<'a>, String> {
    let words = read_words_once(a)?;
    let mut seed = words::seed_bytes(&words)?;
    drop(words);
    let lc = cfg.raw["lightClient"].as_str().unwrap_or("");
    let cache = if a.no_cache { None } else { cache::default_dir().map(|d| zec::ChunkCache::new(&d, cfg.chain_id, lc)) };
    let w = ZWallet::open(t, &seed, birthday, cache, say);
    seed.fill(0);
    w
}

thread_local! {
    static WORDS: std::cell::RefCell<Option<Secret>> = const { std::cell::RefCell::new(None) };
}

/// The words, read once per run (stdin can be read once): kept in memory for this run only.
fn read_words_once(a: &Args) -> Result<Secret, String> {
    if let Some(w) = WORDS.with(|c| c.borrow().as_ref().map(|w| Secret::new(w.expose().to_string()))) {
        return Ok(w);
    }
    let w = read_words(a)?;
    WORDS.with(|c| *c.borrow_mut() = Some(Secret::new(w.expose().to_string())));
    Ok(w)
}

fn open_ctx<'a>(a: &Args, t: &'a dyn Transport, cfg: &Config, say: &'a dyn Fn(&str), trip: bool) -> Result<bridge::Ctx<'a>, String> {
    let c = escrow::BridgeCfg::parse(cfg)?;
    if trip {
        c.check_trip()?;
    }
    let x = escrow::Executor::new(t, &c)?;
    let words = read_words_once(a)?;
    let signer = words::evm_signer(&words)?;
    drop(words);
    let dir = if a.no_cache { None } else { cache::default_dir() };
    Ok(bridge::Ctx::new(escrow::Escrow::new(t, c), x, signer, say, dir))
}

fn open_bridge<'a>(a: &Args, t: &'a dyn Transport, cfg: &Config, say: &'a dyn Fn(&str), trip: bool) -> Result<(bridge::Ctx<'a>, ZWallet<'a>), String> {
    let cx = open_ctx(a, t, cfg, say, trip)?;
    if !trip {
        cx.e.c.check_trip()?;
    }
    let zw = open_zwallet(a, t, cfg, say)?;
    Ok((cx, zw))
}

/// The bridge back's sealed record (in the data directory, --no-cache or not: it is not a cache).
fn record(a: &Args, cx: &bridge::Ctx) -> Result<Option<bridge::Record>, String> {
    let Some(dir) = cache::default_dir() else { return Ok(None) };
    let words = read_words_once(a)?;
    let mut seed = words::seed_bytes(&words)?;
    drop(words);
    let r = bridge::Record::new(&dir, &seed, &cx.e.c);
    seed.fill(0);
    Ok(Some(r))
}

/// `--max-wait S` for a reserve the executor holds queued (default [`escrow::RESERVE_WAIT_S`]).
fn reserve_wait(a: &Args, cx: &mut bridge::Ctx) {
    if let Some(s) = a.max_wait {
        cx.reserve_wait = std::time::Duration::from_secs(s);
    }
}

fn back_report(a: &Args, b: &bridge::Back) -> Result<(), String> {
    let (state, line) = match b {
        bridge::Back::Done(l) => ("done", l),
        bridge::Back::Waiting(l) => ("waiting", l),
        bridge::Back::Failed(l) => ("failed", l),
    };
    if a.json {
        println!("{}", json!({"state": state, "line": line}));
    } else {
        println!("{line}");
    }
    if state == "failed" { Err("the bridge back did not pay out".into()) } else { Ok(()) }
}

fn print_orders(a: &Args, o: &serde_json::Value, head: &str) {
    if a.json {
        println!("{o}");
        return;
    }
    if !head.is_empty() {
        println!("{head}");
    }
    println!("{}: {} test zZEC in your address, {} credit in the escrow", o["address"].as_str().unwrap_or(""), o["balance"].as_str().unwrap_or(""), o["credit"].as_str().unwrap_or(""));
    let rows = o["rows"].as_array().cloned().unwrap_or_default();
    if rows.is_empty() {
        println!("  no orders or fills of yours");
    }
    for r in rows {
        println!("  {:<11} {:>12}  {}  {}  (block {})", r["what"].as_str().unwrap_or(""), r["amount"].as_str().unwrap_or(""), escrow::short(r["id"].as_str().unwrap_or("")), r["state"].as_str().unwrap_or(""), r["block"]);
    }
}

/// The result line (or JSON), and the asset's balance in the p00l now.
fn report(a: &Args, w: &Wallet, x: &pool::PAsset, mut j: serde_json::Value, line: &str) {
    let (sum, n) = w.balances().into_iter().find(|b| b.0.id == x.id).map(|b| (b.1, b.2.len())).unwrap_or((0, 0));
    if a.json {
        j["balance"] = json!({"asset": x.symbol, "inPool": fmt_units(sum, x.decimals), "notes": n});
        println!("{j}");
    } else {
        println!("{line}");
        println!("{} in your p00l wallet now: {} ({n} note{})", x.symbol, fmt_units(sum, x.decimals), if n == 1 { "" } else { "s" });
    }
}

/// The site's config, and its chain checked against it: the private testnet's chain only.
fn check_site(t: &dyn Transport) -> Result<Config, String> {
    let cfg = Config::fetch(t)?;
    if !site_chain_ok(cfg.chain_id, LOCAL.get().copied().unwrap_or(false)) {
        return Err(format!("the site's config names chain {}, not the private testnet's {PRIVATE_TESTNET_CHAIN}", cfg.chain_id));
    }
    let id = Rpc::new(t).chain_id()?;
    if id != cfg.chain_id {
        return Err(format!("the site's /rpc answers for chain {id}, its config names {}", cfg.chain_id));
    }
    Ok(cfg)
}

fn main() -> ExitCode {
    let a = match parse(std::env::args().skip(1).collect()) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("p00r: {e}");
            return ExitCode::from(2);
        }
    };
    match run(a) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("p00r: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Which Tor carries the requests: --proxy, then P00R_PROXY, then a Tor answering on
    /// 127.0.0.1:9050, then 9150, then p00r's own. No network: the local ports are a stand-in.
    #[test]
    fn proxy_order_flag_env_local_embedded() {
        let args = |v: &[&str]| parse(v.iter().map(|s| s.to_string()).collect()).unwrap();
        let (with_flag, without) = (args(&["--proxy", "socks5h://127.0.0.1:19050", "balance"]), args(&["balance"]));
        let (all, none) = (|_: u16| true, |_: u16| false);
        assert_eq!(proxy_choice(&with_flag, Some("socks5h://127.0.0.1:29050"), all), ProxyChoice::Flag("socks5h://127.0.0.1:19050".into()));
        assert_eq!(proxy_choice(&without, Some("socks5h://127.0.0.1:29050"), all), ProxyChoice::Env("socks5h://127.0.0.1:29050".into()));
        assert_eq!(proxy_choice(&without, Some(""), all), ProxyChoice::LocalTor(9050));
        assert_eq!(proxy_choice(&without, None, |p| p == 9150), ProxyChoice::LocalTor(9150));
        assert_eq!(proxy_choice(&without, None, none), ProxyChoice::Embedded);
        // Built without the embedded Tor, that last case is a refusal that names the way out.
        #[cfg(not(feature = "tor"))]
        assert!(embedded_tor().unwrap_err().contains("--proxy"));
    }

    /// The site's chain: the private testnet's always; a local anvil's only with P00R_LOCAL=1
    /// (whose transport is the loopback only: LoopbackHttp refuses every other host).
    #[test]
    fn a_local_chain_only_on_the_loopback() {
        assert!(site_chain_ok(84532, false) && site_chain_ok(84532, true));
        assert!(!site_chain_ok(31337, false), "a local chain through the proxy is refused");
        assert!(site_chain_ok(31337, true));
        for c in [1u64, 8453, 11_155_111, 421_614, 31338] {
            assert!(!site_chain_ok(c, true) && !site_chain_ok(c, false), "{c}");
        }
        assert!(LoopbackHttp::new("http://10.0.0.1:80").is_err() && LoopbackHttp::new("https://127.0.0.1:1").is_err());
    }
}
