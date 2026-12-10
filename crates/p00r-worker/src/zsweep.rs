//! `zsweep --to <address> [--dry-run]`: retire a worker's Zcash key by sending its whole ZEC
//! balance, minus the exact ZIP 317 fee, to another wallet. The ZEC twin of `sweep-gas`
//! (src/sweep.rs), with the same retire flow:
//!
//! - Signs with `ZCASH_KEY_FILE` (zseed-v1 or legacy; src/zwallet.rs). `--to` is a unified
//!   address (its Ironwood receiver, else its transparent one), a t-address or a TEX address
//!   (ZIP 320), on this worker's network (`ZCASH_NETWORK`) only; a Sapling address is refused
//!   (no Sapling parameters in the binary), and so is the key's own address.
//! - Refuses while anything of the key is still in flight, since retiring then would strand it:
//!   coins not yet spendable (immature or unconfirmed), transactions in the node's mempool that
//!   spend the key's coins or pay its next one-time (ZIP 320) addresses, Ironwood/Orchard notes
//!   not yet spendable (`zsync`), and, when STATE names a deployment, fills the worker's hot key
//!   has reserved (an LP that sweeps its ZEC could not pay them).
//! - **Transparent coins** (every build with `zwallet`): every spendable coin → one output,
//!   in batches of at most `SWEEP_MAX_INPUTS` coins, each paying exactly its ZIP 317 fee
//!   (5,000 zat × max(2, logical actions)) with no change, so nothing is left behind. To a unified
//!   address the output is an Ironwood note, to a t-address or a TEX address a transparent output.
//! - **Ironwood and Orchard notes** (feature `zsync`, a zseed-v1 key): synced from the two
//!   light servers of `ZCASH_LIGHT_SERVERS`, which must agree (src/zsync.rs), then one send-max
//!   proposal from zcash_client_backend with its exact ZIP 317 fee. Without `zsync` the notes
//!   stay; the 24 words (`zwords`) restore them in Zingo or Zashi.
//! - **`--spendable`** (B2d, not with `--retire`): send the notes spendable now and leave the
//!   rest, instead of refusing while any is pending. For a mining key on p00rpriv, which
//!   always holds coinbase notes under 100 blocks old: this moves mined coins to an LP.
//! - **TEX addresses** (ZIP 320, DECISIONS 2026-11-25): a TEX address takes only transparent
//!   funds. The key's t-coins go straight to its P2PKH, which ZIP 320 allows from transparent
//!   inputs. Its notes take the standard two steps: (1) zcash_client_backend's send-max of every
//!   note to a fresh one-time t-address (`Key::ephemeral`, BIP 44 scope 2, the next index that
//!   neither the chain nor the mempool has seen), then (2) that address's one coin → the TEX
//!   P2PKH, signed here and broadcast right after step 1. Each pays its exact ZIP 317 fee, and
//!   the recipient gets the notes minus both. A one-time address is never used twice.
//!   **Crash safety:** every run scans the key's one-time addresses on the node, so if the
//!   worker stopped between the steps, the next run finds the coin there and sends it on.
//!   zcash_client_backend 0.25 can build the same pair itself (its `transparent-inputs`
//!   feature), but that feature makes every sync send the account's transparent addresses to
//!   the light servers; here they learn no address.
//! - `--dry-run` (or `DRY_RUN=1`) builds and signs the transparent sweep and plans the shielded
//!   one (both TEX steps, with their fees), prints what would move, and broadcasts nothing.
//! - Broadcast through `ZCASH_WALLET_RPC` (default ZEBRA_RPC) on the send route (src/net.rs).
//! - `--retire` is for the caller that destroys the key next (`install.sh --retire`). A
//!   broadcast is not a payment: the transaction can expire unmined or be evicted, and the ZEC
//!   is then still on the key. With `--retire` the command waits until every sweep transaction
//!   has `ZCASH_MIN_CONF` confirmations, then reads the key's balance again, and succeeds only
//!   when nothing is left but coins below their own fee. It gives up, with an error, when a
//!   transaction passes its expiry height unmined or after `ZSWEEP_CONFIRM_SECS` (default
//!   10,800). A dry run exits 4 (src/sweep.rs `EXIT_DRY_RUN`), not 0, since nothing moved. A
//!   key that is already empty is a success. A build without `zsync` can't see shielded notes.

use crate::rpc::Zcash;
use crate::sweep::Outcome;
use crate::zwallet::{self, Destination, Key, Net, SWEEP_MAX_INPUTS, SweepTo, TKey, Utxo, Wallet};
use crate::{FILL_RESERVED, budget};
use alloy_primitives::{Address, U256};
use anyhow::{Context, Result, anyhow, bail, ensure};
use std::collections::HashSet;
use zcash_transparent::address::TransparentAddress;

fn log(msg: &str) {
    crate::log_line("zsweep", msg);
}

/// How many unused one-time (ZIP 320 ephemeral) addresses past the last used one zsweep looks
/// at: zcash_keys' default ephemeral gap limit, so a wallet restored from the 24 words finds
/// every one this worker used.
pub const EPHEMERAL_GAP: u32 = 10;

/// Printed with every sweep to a TEX address, dry runs included.
pub const TEX_PRIVACY: &str = "PRIVACY: a TEX address (ZIP 320) takes only transparent funds, so the last hop is public: the chain shows the amount and the exchange's address. Shielded funds go first to a one-time t-address, which hides which wallet they came from; this key's t-coins go straight from its t-address, which the chain then links to the exchange. This is inherent to TEX, and you chose it by giving a TEX address.";

/// The regtest-only test hook that stops a TEX sweep between its two steps (sim/zsweep-e2e.sh).
const STOP_HOOK: &str = "ZSWEEP_TEST_STOP";
const STOP_BETWEEN: &str = "between-tex-steps";

pub struct Args {
    pub to: String,
    pub dry_run: bool,
    /// The key is destroyed next: succeed only once the chain shows it empty.
    pub retire: bool,
    /// Move the shielded notes spendable now and leave the rest (a mining key: its newest
    /// coinbase notes are always too young to spend). Not with `--retire`. Without `zsync`
    /// notes are never swept, so it changes nothing.
    #[cfg_attr(not(feature = "zsync"), allow(dead_code))]
    pub spendable: bool,
}

impl Args {
    #[cfg(feature = "zsync")]
    fn notes(&self) -> crate::zsync::Notes {
        if self.spendable { crate::zsync::Notes::Spendable } else { crate::zsync::Notes::All }
    }
}

pub fn parse_args(args: &[String]) -> Result<Args> {
    let usage = "usage: zsweep --to ADDRESS [--dry-run] [--retire | --spendable]   (ADDRESS: unified, t- or TEX address; signs with ZCASH_KEY_FILE; --retire waits for confirmations and checks that the key is empty; --spendable moves the shielded notes spendable now and leaves younger ones, e.g. a mining key's coinbase)";
    let (mut to, mut dry_run, mut retire, mut spendable) = (None, false, false, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--to" => to = Some(it.next().context(usage)?.clone()),
            "--dry-run" => dry_run = true,
            "--retire" => retire = true,
            "--spendable" => spendable = true,
            _ => bail!("{usage}"),
        }
    }
    ensure!(!(retire && spendable), "--spendable leaves notes on the key, and --retire is for a key that is destroyed next: give one of them");
    Ok(Args { to: to.context(usage)?, dry_run, retire, spendable })
}

/// Where a retire sweep stands (`--retire`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Confirm {
    /// Every sweep transaction is mined with enough confirmations.
    Done,
    Wait,
    /// A transaction passed its expiry height unmined: its ZEC never left the key.
    Expired,
}

/// `heights`: the block each broadcast sweep transaction is mined in (None while it is not).
/// Done once each has `min_conf` confirmations at `tip`; Expired when one is still unmined
/// after `expiry`, the last height it could be mined at.
pub fn confirmed(heights: &[Option<u32>], tip: u32, min_conf: u32, expiry: u32) -> Confirm {
    if heights.iter().any(Option::is_none) {
        return if tip > expiry { Confirm::Expired } else { Confirm::Wait };
    }
    if heights.iter().flatten().all(|h| h + min_conf <= tip + 1) { Confirm::Done } else { Confirm::Wait }
}

/// [`confirmed`] for the sweep transactions `txids` as the node sees them at `tip`. Not mined
/// means the node's own "no such transaction" (-5) or a transaction it holds unmined; any other
/// error is an error (A9a, as B17), never "unmined", so it can't read as Expired.
pub fn sweep_state(z: &Zcash, txids: &[String], tip: u32, min_conf: u32, expiry: u32) -> Result<Confirm> {
    let mut heights = vec![];
    for t in txids {
        heights.push(z.find_tx(t)?.and_then(|v| v["height"].as_u64()).and_then(|h| u32::try_from(h).ok()));
    }
    Ok(confirmed(&heights, tip, min_conf, expiry))
}

/// After the confirmations: what the key still holds. `dust` is the value of the coins the
/// sweep left on purpose, each below its own fee; anything above it never left, or arrived
/// during the sweep.
pub fn swept_clean(remaining: u64, shielded: u64, dust: u64) -> Result<()> {
    ensure!(remaining <= dust, "the key still holds {remaining} zat in transparent coins ({dust} zat of them below their fee): not swept. Run zsweep again");
    ensure!(shielded == 0, "the key still holds {shielded} zat in shielded notes: not swept. Run zsweep again once they are spendable");
    Ok(())
}

/// The key's transparent zat as the node sees it now: its t-address and its one-time addresses.
fn transparent_zat(key: &Key, net: Net, z: &Zcash) -> Result<u64> {
    let own: u64 = z.address_utxos(&key.taddr)?.iter().filter_map(|u| u["satoshis"].as_u64()).sum();
    Ok(own + scan_ephemeral(key, net, z, z.tip()?)?.zat())
}

/// The key's shielded zat (spendable or pending) as the light servers see it; 0 in a build
/// without `zsync`, which can't scan, and for a legacy key.
fn shielded_zat(key: &Key, path: &std::path::Path, net: Net, tip: u32) -> Result<u64> {
    #[cfg(feature = "zsync")]
    if key.bip39_seed().is_some() {
        let s = crate::zsync::scan(key, path, net, tip)?;
        return Ok(s.pools.sweepable() + s.pools.pending);
    }
    let _ = (key, path, net, tip);
    Ok(0)
}

/// `--retire`: wait until every sweep transaction in `txids` has `min_conf` confirmations and
/// the key holds nothing but `dust`. Errors when one expires unmined, when value is left once
/// the last expiry has passed, or after `ZSWEEP_CONFIRM_SECS`.
#[allow(clippy::too_many_arguments)]
fn wait_swept(key: &Key, path: &std::path::Path, net: Net, z: &Zcash, txids: &[String], sent_any: bool, min_conf: u32, expiry: u32, dust: u64) -> Result<()> {
    let secs: u64 = crate::env("ZSWEEP_CONFIRM_SECS", "10800").parse().context("ZSWEEP_CONFIRM_SECS")?;
    let poll = std::time::Duration::from_secs(crate::env("ZSWEEP_CONFIRM_POLL", "15").parse().context("ZSWEEP_CONFIRM_POLL")?);
    let until = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    if sent_any {
        log(&format!("--retire: waiting for the sweep to reach ZCASH_MIN_CONF={min_conf} confirmations (its transactions expire after height {expiry})"));
    }
    let mut said = false;
    loop {
        let tip = z.tip()?;
        // A9a: no answer about a sweep transaction is not "unmined": wait for one.
        let state = match sweep_state(z, txids, tip, min_conf, expiry) {
            Ok(c) => c,
            Err(e) => {
                log(&format!("--retire: no answer about the sweep transactions yet ({}); waiting", crate::net::redact(&format!("{e:#}"))));
                Confirm::Wait
            }
        };
        match state {
            Confirm::Expired => bail!("a sweep transaction was not mined by its expiry height {expiry} (tip {tip}): its ZEC is still on the key. Not swept: run zsweep again"),
            Confirm::Done => match swept_clean(transparent_zat(key, net, z)?, shielded_zat(key, path, net, tip)?, dust) {
                Ok(()) => return Ok(()),
                // A shielded sweep (or a TEX sweep's second step) may still be in the mempool.
                Err(e) if sent_any && tip <= expiry && std::time::Instant::now() < until => {
                    if !said {
                        log(&format!("--retire: not empty yet ({e:#}); checking until height {expiry}"));
                        said = true;
                    }
                }
                Err(e) => return Err(e),
            },
            Confirm::Wait => ensure!(std::time::Instant::now() < until, "the sweep was not confirmed within ZSWEEP_CONFIRM_SECS={secs} s: not swept. Check the node, then run zsweep again"),
        }
        std::thread::sleep(poll);
    }
}

/// "the key's own address": its t-address (also as a TEX address), or any of its Ironwood
/// receivers.
fn is_own(key: &Key, to: &SweepTo) -> bool {
    match to {
        SweepTo::Transparent(a) => *a == key.addr,
        SweepTo::Ironwood(raw) => Option::<orchard::Address>::from(orchard::Address::from_raw_address_bytes(raw))
            .is_some_and(|a| orchard::keys::FullViewingKey::from(&key.orchard_sk()).scope_for_address(&a).is_some()),
    }
}

/// Fills the worker's hot key has reserved, when STATE names a deployment (empty otherwise).
fn reserved_fills() -> Result<Vec<String>> {
    if std::env::var("STATE").is_err() {
        log("STATE is not set: not checking for fills this worker has reserved (set STATE and KEYSTORE to check)");
        return Ok(vec![]);
    }
    ensure!(
        std::env::var("KEYSTORE").is_ok() || std::env::var("ACCOUNT").is_ok(),
        "with STATE set, zsweep checks the fills this worker reserved: set KEYSTORE (or ACCOUNT in the sim), or unset STATE"
    );
    let ctx = crate::Ctx::load("zsweep")?;
    let me = ctx.evm.from;
    let book = crate::sweep::book(&ctx)?;
    let fills = book.fills.keys().map(|&id| Ok((id, ctx.fill(id)?))).collect::<Result<Vec<_>>>()?;
    // SPLIT_VERIFY: this key pays the fills its claimant reserves.
    let partner = match std::env::var("SPLIT_VERIFY") {
        Ok(a) => Some(a.parse::<Address>().context("SPLIT_VERIFY must be a 0x address")?),
        Err(_) => None,
    };
    Ok(float_owed(me, partner, &fills))
}

/// The reserved fills this key's float still has to pay, one line each: the ones it reserved,
/// the ones reserved *for* it (a sponsored LP pays as beneficiary, as `sweep::due` counts), and
/// its split claimant's (`partner`). Sweeping the float with one of them open leaves the fill
/// unpaid and costs whoever reserved it the bond.
fn float_owed(me: Address, partner: Option<Address>, fills: &[(U256, crate::Fill)]) -> Vec<String> {
    fills
        .iter()
        .filter(|(_, f)| f.status == FILL_RESERVED)
        .filter_map(|(id, f)| {
            if f.filler == me {
                Some(format!("fill #{id}: reserved by {me}, still to pay or claim"))
            } else if f.beneficiary == me {
                Some(format!("fill #{id}: reserved for {me} by a sponsor, still to pay"))
            } else if partner == Some(f.filler) {
                Some(format!("fill #{id}: reserved by our split claimant, still to pay"))
            } else {
                None
            }
        })
        .collect()
}

fn funding_rpc() -> Zcash {
    Zcash::new(std::env::var("ZCASH_WALLET_RPC").or_else(|_| std::env::var("ZEBRA_RPC")).unwrap_or_else(|_| "http://127.0.0.1:18232".into()))
}

/// One one-time (ZIP 320 ephemeral) address of the key that holds coins.
struct Funded {
    index: u32,
    key: TKey,
    utxos: Vec<Utxo>,
}

/// The key's one-time addresses as the node sees them.
struct Ephemerals {
    /// One past the last index the chain has seen (0 if none): the first candidate for the
    /// next TEX hop.
    next: u32,
    /// Those holding coins: a TEX sweep stopped between its steps, or funds sent back to one.
    funded: Vec<Funded>,
}

impl Ephemerals {
    fn zat(&self) -> u64 {
        self.funded.iter().flat_map(|f| &f.utxos).map(|u| u.value).sum()
    }
}

/// Scans the key's one-time addresses from index 0 until [`EPHEMERAL_GAP`] in a row have no
/// history. Empty for a legacy key (no BIP 44 tree).
fn scan_ephemeral(key: &Key, net: Net, z: &Zcash, tip: u32) -> Result<Ephemerals> {
    let mut out = Ephemerals { next: 0, funded: vec![] };
    if !key.has_seed() {
        return Ok(out);
    }
    let mut i = 0;
    while i < out.next + EPHEMERAL_GAP {
        let k = key.ephemeral(i)?;
        let taddr = zwallet::encode_taddr(&k.addr, net);
        if z.address_has_history(&taddr, tip)? {
            out.next = i + 1;
            let utxos = z.address_utxos(&taddr)?.iter().map(Utxo::from_json).collect::<Result<Vec<_>>>()?;
            if !utxos.is_empty() {
                out.funded.push(Funded { index: i, key: k, utxos });
            }
        }
        i += 1;
    }
    Ok(out)
}

/// The next TEX hop: the first index from `eph.next` whose address no mempool transaction pays
/// (one that does is a step 1 still waiting to be mined). Never an address the chain has seen.
fn next_hop(key: &Key, net: Net, z: &Zcash, next: u32) -> Result<(u32, TKey, String)> {
    let window: Vec<(u32, TKey, String)> = (next..next + EPHEMERAL_GAP)
        .map(|i| {
            let k = key.ephemeral(i)?;
            Ok((i, k, zwallet::encode_taddr(&k.addr, net)))
        })
        .collect::<Result<_>>()?;
    let paid = z.mempool_pays(&window.iter().map(|(_, _, t)| t.clone()).collect())?;
    window.into_iter().find(|(_, _, t)| !paid.contains(t)).context("every one-time address in the gap window is paid by a mempool transaction: wait for them to be mined")
}

/// `zbalance`: the ZCASH_KEY_FILE key's ZEC as one JSON line. Transparent coins from zebrad
/// (and, for a zseed-v1 key, those on its one-time ZIP 320 addresses); with `zsync`, the
/// Ironwood, Orchard and Sapling notes as the light servers (which must agree) see them.
pub fn balance() -> Result<()> {
    let net = Net::from_env()?;
    let path = std::env::var("ZCASH_KEY_FILE").context("zbalance reads the local Zcash key: set ZCASH_KEY_FILE")?;
    let key = Key::from_file(path.as_ref(), net)?;
    let z = funding_rpc();
    let min_conf: u32 = crate::env("ZCASH_MIN_CONF", "1").parse().context("ZCASH_MIN_CONF")?;
    let tip = z.tip()?;
    let total: u64 = z.address_utxos(&key.taddr)?.iter().filter_map(|u| u["satoshis"].as_u64()).sum();
    let mut w = Wallet::open(key, min_conf, net, &z)?;
    let spendable = w.balance(&z)?;
    let mut out = serde_json::json!({"taddr": w.key.taddr, "tip": tip, "transparent_zat": total, "transparent_spendable_zat": spendable});
    if w.key.has_seed() {
        let eph = scan_ephemeral(&w.key, net, &z, tip)?;
        out["ephemeral_zat"] = eph.zat().into();
        out["ephemeral_used"] = eph.next.into();
    }
    #[cfg(feature = "zsync")]
    if w.key.bip39_seed().is_some() {
        let s = crate::zsync::scan(&w.key, path.as_ref(), net, tip)?;
        out["ironwood_zat"] = s.pools.ironwood.into();
        out["orchard_zat"] = s.pools.orchard.into();
        out["sapling_zat"] = s.pools.sapling.into();
        out["shielded_pending_zat"] = s.pools.pending.into();
        out["light_servers_agree_at"] = s.tip.into();
    }
    println!("{out}");
    Ok(())
}

/// What a sweep transaction batch moved.
#[derive(Default)]
struct Moved {
    sent: u64,
    left: u64,
    any: bool,
}

/// Sweeps `coins` held by `from` to `dest`: batches of at most [`SWEEP_MAX_INPUTS`], each one
/// output with its exact ZIP 317 fee. `what` names the source in the log.
#[allow(clippy::too_many_arguments)]
fn sweep_coins(w: &Wallet, z: &Zcash, from: &TKey, what: &str, coins: &[Utxo], dest: &Destination, tip: u32, anchor: Option<orchard::Anchor>, expiry: u32, dry_run: bool, rng: &mut rand::rngs::StdRng, txids: &mut Vec<String>) -> Result<Moved> {
    let kind = match dest.to {
        SweepTo::Ironwood(_) => "Ironwood",
        SweepTo::Transparent(_) => "transparent",
    };
    let mut m = Moved::default();
    for batch in coins.chunks(SWEEP_MAX_INPUTS) {
        let total: u64 = batch.iter().map(|c| c.value).sum();
        let fee = w.sweep_fee(batch.len(), &dest.to)?;
        if total <= fee {
            log(&format!("{what}: {total} zat in {} coin(s) does not cover the ZIP 317 fee ({fee} zat): nothing to sweep from them", batch.len()));
            m.left += total;
            continue;
        }
        let s = w.build_sweep(from, batch, tip + 1, &dest.to, anchor, expiry, rng)?;
        log(&format!("zsweep {} zat to {}: {what} holds {total} − ZIP 317 fee {fee} zat ({} coin(s) → 1 {kind} output)", total - fee, dest.text, batch.len()));
        m.any = true;
        if dry_run {
            log(&format!("dry  zsweep: signed tx {} ({} bytes), not broadcast", s.txid, s.raw.len()));
            continue;
        }
        let txid = z.send_raw(&alloy_primitives::hex::encode(&s.raw))?;
        ensure!(txid == s.txid, "node returned txid {txid}, expected {}", s.txid);
        m.sent += total - fee;
        log(&format!("zswept: tx {txid} ; {} coin(s) leave {what} when it is mined", batch.len()));
        txids.push(txid);
    }
    Ok(m)
}

/// `ZSWEEP_TEST_STOP=between-tex-steps` (regtest only): stop after a TEX sweep's step 1, as a
/// crash would, so sim/zsweep-e2e.sh can check that the next run completes it.
fn stop_between_steps(net: Net) -> Result<bool> {
    match std::env::var(STOP_HOOK).ok().as_deref() {
        None | Some("") => Ok(false),
        Some(STOP_BETWEEN) if net == Net::Regtest => Ok(true),
        Some(v) => bail!("{STOP_HOOK}={v}: the only hook is `{STOP_BETWEEN}`, and only on regtest"),
    }
}

/// The P2PKH a TEX address is paid at, as a t-address (for the log).
fn tex_taddr(dest: &Destination, net: Net) -> String {
    match dest.to {
        SweepTo::Transparent(a) => zwallet::encode_taddr(&a, net),
        SweepTo::Ironwood(_) => unreachable!("a TEX address is a P2PKH"),
    }
}

/// The two ZIP 320 steps for the key's notes: notes → one-time address `#hop` (zcash_client_
/// backend's send-max, exact fee), then that coin → the TEX P2PKH (signed here, exact fee).
/// Step 2 is signed before step 1 is broadcast, and broadcast right after it. Returns the zat
/// that reach the recipient (0 in a dry run), or None with no notes.
#[cfg(feature = "zsync")]
#[allow(clippy::too_many_arguments)]
fn tex_two_steps(w: &Wallet, z: &Zcash, s: &mut crate::zsync::Scan, dest: &Destination, eph_next: u32, expiry: u32, dry_run: bool, notes: crate::zsync::Notes, rng: &mut rand::rngs::StdRng) -> Result<Option<u64>> {
    use zcash_address::{ToAddress, ZcashAddress};
    if crate::zsync::sweep_target(&s.pools, notes)? == 0 {
        return Ok(None);
    }
    let net = w.net;
    let (i, hop, hop_t) = next_hop(&w.key, net, z, eph_next)?;
    let TransparentAddress::PublicKeyHash(h) = hop.addr else { unreachable!("a P2PKH key") };
    let sw = s.sweep(&ZcashAddress::from_transparent_p2pkh(net.network_type(), h), dry_run, notes)?.context("no notes to sweep")?;
    let fee2 = w.sweep_fee(1, &dest.to)?;
    ensure!(sw.amount > fee2, "the notes hold {} zat; after step 1's fee ({} zat) the {} zat left do not cover step 2's ZIP 317 fee ({fee2} zat): nothing to sweep", sw.amount + sw.fee, sw.fee, sw.amount);
    let arrive = sw.amount - fee2;
    log(&format!(
        "zsweep TEX step 1: {} note(s) {} − ZIP 317 fee {} zat → {} zat to one-time address #{i} {hop_t} (ZIP 320 ephemeral: used once, never again)",
        sw.notes,
        sw.amount + sw.fee,
        sw.fee,
        sw.amount
    ));
    log(&format!("zsweep TEX step 2: one-time address #{i} {} − ZIP 317 fee {fee2} zat → {arrive} zat to {} (its P2PKH {}), from that one transparent input only", sw.amount, dest.text, tex_taddr(dest, net)));
    log(&format!("zsweep {arrive} zat to {}: notes {} − ZIP 317 fees {} + {fee2} zat (2 transactions)", dest.text, sw.amount + sw.fee, sw.fee));
    if dry_run {
        log("dry  zsweep: TEX step 1 planned, not signed; step 2 spends its output: nothing broadcast");
        return Ok(Some(0));
    }
    let [(txid1, raw1)] = &sw.txs[..] else { bail!("the shielded sweep made {} transactions, expected one", sw.txs.len()) };
    let tip = z.tip()?;
    let (n, value) = zwallet::output_paying(raw1, net.branch(tip + 1), &hop.addr)?;
    ensure!(value == sw.amount, "step 1 pays the one-time address {value} zat, the proposal said {}", sw.amount);
    let step2 = w.build_sweep(&hop, &[Utxo { txid: txid1.clone(), n, value, height: tip + 1 }], tip + 1, &dest.to, None, expiry, rng)?;
    ensure!(step2.fee == fee2, "step 2 pays fee {}, expected {fee2}", step2.fee);

    let got = z.send_raw(&alloy_primitives::hex::encode(raw1))?;
    ensure!(&got == txid1, "node returned txid {got}, expected {txid1}");
    log(&format!("zswept: TEX step 1 tx {txid1} ; {} note(s) → one-time address #{i}", sw.notes));
    if stop_between_steps(net)? {
        bail!("stopped between the TEX steps ({STOP_HOOK}={STOP_BETWEEN}, regtest test hook): {value} zat wait on one-time address #{i}; run zsweep --to {} again once step 1 is mined", dest.text);
    }
    match z.send_raw(&alloy_primitives::hex::encode(&step2.raw)) {
        Ok(txid2) => {
            ensure!(txid2 == step2.txid, "node returned txid {txid2}, expected {}", step2.txid);
            log(&format!("zswept: TEX step 2 tx {txid2} ; one-time address #{i} → {}", dest.text));
            Ok(Some(arrive))
        }
        Err(e) => bail!(
            "TEX step 2 was not accepted ({}): {value} zat wait on one-time address #{i}; run zsweep --to {} again once step 1 is mined, and it sends them on",
            crate::net::redact(&format!("{e:#}")),
            dest.text
        ),
    }
}

/// The key's own t-coins a sweep moves: all of them, or none with `--spendable`, which moves
/// shielded notes only. A mining key's t-address holds transparent coinbase (block 1 pays the
/// UA's transparent receiver), and consensus lets only a transaction with shielded outputs alone
/// spend it, so a sweep to an LP's t-address would be refused (seen on our chain, roadmap B2a).
/// The second value says what stays, when anything does.
fn t_coins(coins: &[Utxo], spendable: bool) -> (Vec<Utxo>, Option<String>) {
    if !spendable || coins.is_empty() {
        return (coins.to_vec(), None);
    }
    let v: u64 = coins.iter().map(|c| c.value).sum();
    (vec![], Some(format!("--spendable moves shielded notes only: {} coin(s), {v} zat, stay on the t-address (a mining key's transparent coinbase can be spent only to shielded outputs)", coins.len())))
}

/// Returns what was done and whether `--retire` was given (src/sweep.rs `finish` turns the
/// pair into the exit code).
pub fn run(args: &[String]) -> Result<(Outcome, bool)> {
    let a = parse_args(args)?;
    let dry_run = a.dry_run || budget::dry_run_from_env();
    let net = Net::from_env()?;
    stop_between_steps(net)?;
    let path = std::env::var("ZCASH_KEY_FILE").context("zsweep signs with the local Zcash key: set ZCASH_KEY_FILE")?;
    let key = Key::from_file(path.as_ref(), net)?;
    if key.is_legacy() {
        log("this key file is the pre-zseed-v1 format: its t-coins are swept; it has no 24 words and zsync can't scan it (an internal record §2.1)");
    }
    let dest = zwallet::parse_destination(&a.to, net)?;
    ensure!(!is_own(&key, &dest.to), "--to must be another wallet's address, not this key's own");
    let z = funding_rpc();
    let min_conf: u32 = crate::env("ZCASH_MIN_CONF", "1").parse().context("ZCASH_MIN_CONF")?;
    let mut w = Wallet::open(key, min_conf, net, &z)?;

    // What is still in flight.
    let mut held = reserved_fills()?;
    let tip = z.tip()?;
    let all = z.address_utxos(&w.key.taddr)?;
    let coins = w.spendable(&z)?;
    if all.len() > coins.len() {
        let v: u64 = all.iter().filter_map(|u| u["satoshis"].as_u64()).sum::<u64>() - coins.iter().map(|c| c.value).sum::<u64>();
        held.push(format!("{} coin(s), {v} zat, with fewer than ZCASH_MIN_CONF={min_conf} confirmations", all.len() - coins.len()));
    }
    let mut outpoints: HashSet<(String, u32)> = all.iter().filter_map(|u| Some((u["txid"].as_str()?.to_string(), u["outputIndex"].as_u64()? as u32))).collect();
    // One-time (ZIP 320) addresses: coins a TEX sweep left between its steps.
    let mut eph = scan_ephemeral(&w.key, net, &z, tip)?;
    for f in &mut eph.funded {
        outpoints.extend(f.utxos.iter().map(|u| (u.txid.clone(), u.n)));
        let young: Vec<Utxo> = f.utxos.iter().filter(|u| u.height + min_conf > tip + 1).cloned().collect();
        if !young.is_empty() {
            held.push(format!("{} coin(s), {} zat, on one-time address #{} with fewer than ZCASH_MIN_CONF={min_conf} confirmations", young.len(), young.iter().map(|u| u.value).sum::<u64>(), f.index));
        }
        f.utxos.retain(|u| u.height + min_conf <= tip + 1);
    }
    let pending = z.mempool_spends(&outpoints)?;
    if pending > 0 {
        held.push(format!("{pending} pending transaction(s) in the mempool spend this key's coins"));
    }
    if w.key.has_seed() && next_hop(&w.key, net, &z, eph.next)?.0 != eph.next {
        held.push(format!("a mempool transaction pays one-time address #{} (a TEX sweep's step 1, not mined yet): run zsweep again once it is", eph.next));
    }
    #[cfg(feature = "zsync")]
    let mut scan = match w.key.bip39_seed() {
        Some(_) => match crate::zsync::scan(&w.key, path.as_ref(), net, tip) {
            Ok(s) => {
                if s.pools.pending > 0 && a.spendable {
                    log(&format!("--spendable: {} zat of Ironwood/Orchard notes not yet spendable stay on the key (moving the {} zat spendable now)", s.pools.pending, s.pools.spendable));
                } else if s.pools.pending > 0 {
                    held.push(format!("{} zat of Ironwood/Orchard notes not yet spendable (ZSYNC_MIN_CONF, immature coinbase, or a pending spend; --spendable moves the rest)", s.pools.pending));
                }
                if s.pools.sapling > 0 {
                    log(&format!("WARNING {} zat of Sapling notes stay: this worker can't spend Sapling (no parameters); restore the 24 words (zwords) in Zingo or Zashi", s.pools.sapling));
                }
                Some(s)
            }
            // A pending spend can make the light servers disagree (one sees it in its mempool):
            // name the value in flight, not only the disagreement.
            Err(e) if !held.is_empty() => {
                held.push(format!("{e:#}"));
                None
            }
            Err(e) => return Err(e),
        },
        None => None,
    };
    if !held.is_empty() {
        bail!("refusing to sweep ZEC while the Zcash key still has value in flight:\n  {}", held.join("\n  "));
    }
    if dest.tex {
        log(&format!("--to {} is a TEX address (ZIP 320): paid at its P2PKH {}, from transparent inputs only", dest.text, tex_taddr(&dest, net)));
        log(TEX_PRIVACY);
    }

    let expiry = tip + crate::env("ZSWEEP_EXPIRY_BLOCKS", "40").parse::<u32>().context("ZSWEEP_EXPIRY_BLOCKS")?;
    let anchor = match dest.to {
        SweepTo::Ironwood(_) if !coins.is_empty() || eph.zat() > 0 => {
            let root = z.ironwood_root(tip)?;
            Some(Option::<orchard::Anchor>::from(orchard::Anchor::from_bytes(root.0)).context("tip Ironwood root is not a canonical anchor")?)
        }
        _ => None,
    };
    let mut rng = <rand::rngs::StdRng as rand::SeedableRng>::try_from_rng(&mut rand::rngs::SysRng).map_err(|e| anyhow!("os rng: {e}"))?;
    let mut total = Moved::default();
    let mut txids: Vec<String> = vec![];
    let mut add = |m: Moved| {
        total.sent += m.sent;
        total.left += m.left;
        total.any |= m.any;
    };

    // One-time addresses first, each in transactions of its own: they link to nothing else of
    // the key (ZIP 320 step 2 of a sweep that stopped between its steps).
    for f in &eph.funded {
        add(sweep_coins(&w, &z, &f.key, &format!("one-time address #{}", f.index), &f.utxos, &dest, tip, anchor, expiry, dry_run, &mut rng, &mut txids)?);
    }
    // The key's own transparent coins (none with --spendable: shielded notes only).
    let (t_moved, t_note) = t_coins(&coins, a.spendable);
    if let Some(n) = t_note {
        log(&n);
    }
    add(sweep_coins(&w, &z, &w.key.signer(), &format!("t-address {}", w.key.taddr), &t_moved, &dest, tip, anchor, expiry, dry_run, &mut rng, &mut txids)?);
    if coins.is_empty() {
        log(&format!("no spendable transparent coins on {}", w.key.taddr));
    }

    // Ironwood and Orchard notes (zsync).
    #[cfg(feature = "zsync")]
    match scan.as_mut() {
        Some(s) if dest.tex => match tex_two_steps(&w, &z, s, &dest, eph.next, expiry, dry_run, a.notes(), &mut rng)? {
            None => log(&format!("no Ironwood or Orchard notes (light servers agree at {})", s.tip)),
            Some(arrived) => add(Moved { sent: arrived, left: 0, any: true }),
        },
        Some(s) => match s.sweep(&dest.addr, dry_run, a.notes())? {
            None => log(&format!("no Ironwood or Orchard notes (light servers agree at {})", s.tip)),
            Some(sw) => {
                log(&format!("zsweep {} zat to {}: notes {} − ZIP 317 fee {} zat ({} note(s), light servers agree at {})", sw.amount, dest.text, sw.amount + sw.fee, sw.fee, sw.notes, s.tip));
                if dry_run {
                    log("dry  zsweep: the shielded sweep is planned, not signed or broadcast");
                }
                for (id, raw) in &sw.txs {
                    let txid = z.send_raw(&alloy_primitives::hex::encode(raw))?;
                    ensure!(&txid == id, "node returned txid {txid}, expected {id}");
                    log(&format!("zswept: tx {txid} ; {} note(s) spent when it is mined", sw.notes));
                }
                add(Moved { sent: if sw.txs.is_empty() { 0 } else { sw.amount }, left: 0, any: true });
            }
        },
        None => log("legacy key: its Ironwood notes (if any) can't be scanned; only p00rtal's keccak key holds them"),
    }
    #[cfg(not(feature = "zsync"))]
    log("this build has no `zsync`: Ironwood notes on this key (a locker's Lane P receipts) are not swept; use a build with --features zsync, or restore the 24 words (zwords) in Zingo or Zashi");

    // Without --retire an empty key is an error (nothing was done). For a retire it is the
    // goal, as long as the check below finds the key empty.
    if !total.any && !a.retire {
        bail!("nothing to sweep: no spendable ZEC on this key");
    }
    if dry_run {
        return Ok((Outcome::DryRun, a.retire));
    }
    if !total.any {
        log("nothing to sweep: no spendable ZEC on this key");
    } else {
        log(&format!("done: {} zat sent to {} ; {} zat left on {} once mined (coins below their fee)", total.sent, dest.text, total.left, w.key.taddr));
    }
    if a.retire {
        // The key is destroyed next: a broadcast is not enough.
        #[cfg(not(feature = "zsync"))]
        log("WARNING --retire: this build can't see shielded notes. If this key ever received any, restore its 24 words (zwords) in Zingo or Zashi before the key file is destroyed");
        wait_swept(&w.key, path.as_ref(), net, &z, &txids, total.sent > 0, min_conf, expiry, total.left)?;
        log(&format!("--retire: confirmed. {} holds {} zat (coins below their fee) and nothing else", w.key.taddr, total.left));
    }
    Ok((Outcome::Swept, a.retire))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// B26: the float is owed to fills reserved *for* this key (a sponsored LP) and to its
    /// split claimant's fills, not only to the ones it reserved itself.
    #[test]
    fn a_sweep_is_refused_while_a_sponsored_or_split_fill_is_unpaid() {
        let (me, sponsor, claimant, stranger) = (Address::repeat_byte(1), Address::repeat_byte(2), Address::repeat_byte(3), Address::repeat_byte(4));
        let fill = |status: u8, filler: Address, beneficiary: Address| crate::Fill { status, filler, beneficiary, ..Default::default() };
        let id = U256::from;
        // Reserved for us by a sponsor: ours to pay.
        let owed = float_owed(me, None, &[(id(1), fill(FILL_RESERVED, sponsor, me))]);
        assert_eq!(owed.len(), 1, "{owed:?}");
        assert!(owed[0].contains("fill #1") && owed[0].contains("sponsor"));
        // Our split claimant's fill: ours to pay; without SPLIT_VERIFY it is nobody's.
        let split = [(id(2), fill(FILL_RESERVED, claimant, claimant))];
        assert_eq!(float_owed(me, Some(claimant), &split).len(), 1);
        assert!(float_owed(me, None, &split).is_empty());
        // Our own, as before; settled fills and strangers' fills never block.
        let rest = [(id(3), fill(FILL_RESERVED, me, me)), (id(4), fill(FILL_RESERVED + 1, sponsor, me)), (id(5), fill(FILL_RESERVED, stranger, stranger))];
        let owed = float_owed(me, Some(claimant), &rest);
        assert_eq!(owed.len(), 1, "{owed:?}");
        assert!(owed[0].contains("fill #3"));
    }

    #[test]
    fn args() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let a = parse_args(&s(&["--to", "tmX", "--dry-run"])).unwrap();
        assert_eq!((a.to.as_str(), a.dry_run, a.retire), ("tmX", true, false));
        assert!(!parse_args(&s(&["--to", "tmX"])).unwrap().dry_run);
        assert!(parse_args(&s(&["--to", "tmX", "--retire"])).unwrap().retire);
        assert!(parse_args(&s(&["--to", "tmX", "--spendable"])).unwrap().spendable, "B2d: a mining key moves its mature notes");
        assert!(parse_args(&s(&["--to", "tmX", "--spendable", "--retire"])).is_err(), "a retire sweep moves everything");
        assert!(parse_args(&s(&[])).is_err());
        assert!(parse_args(&s(&["--to"])).is_err());
        assert!(parse_args(&s(&["tmX"])).is_err());
    }

    /// B2a (the 1-PC rehearsal, L-28): a mining key's t-address holds its transparent coinbase
    /// (block 1 pays the UA's transparent receiver), which consensus lets only shielded outputs
    /// spend; zebrad refused the sweep to an LP's t-address. `--spendable` moves shielded notes
    /// only and leaves the key's t-coins; a plain sweep still takes them.
    #[test]
    fn spendable_leaves_the_keys_transparent_coins() {
        let c = |v| Utxo { txid: "aa".into(), n: 0, value: v, height: 1 };
        let coins = vec![c(625_000_000), c(5)];
        let (moved, note) = t_coins(&coins, true);
        assert!(moved.is_empty());
        assert!(note.unwrap().contains("625000005 zat"), "the coins left are named");
        let (moved, note) = t_coins(&coins, false);
        assert_eq!(moved.len(), 2);
        assert!(note.is_none());
        assert!(t_coins(&[], true).1.is_none(), "nothing left: nothing to say");
    }

    #[test]
    fn a_broadcast_is_not_a_confirmed_sweep() {
        // Right after the broadcast (the old success): not mined, so not done.
        assert_eq!(confirmed(&[None], 100, 1, 140), Confirm::Wait);
        assert_eq!(confirmed(&[Some(101), None], 101, 1, 140), Confirm::Wait, "every transaction of the sweep");
        // Mined, with ZCASH_MIN_CONF confirmations counted from its own block.
        assert_eq!(confirmed(&[Some(101)], 101, 1, 140), Confirm::Done);
        assert_eq!(confirmed(&[Some(101)], 102, 3, 140), Confirm::Wait);
        assert_eq!(confirmed(&[Some(101)], 103, 3, 140), Confirm::Done);
        assert_eq!(confirmed(&[Some(101), Some(103)], 103, 3, 140), Confirm::Wait);
        // Evicted or never mined: once the expiry height has passed, the ZEC is still on the key.
        assert_eq!(confirmed(&[None], 140, 1, 140), Confirm::Wait, "it can still be mined at its expiry height");
        assert_eq!(confirmed(&[None], 141, 1, 140), Confirm::Expired);
        assert_eq!(confirmed(&[Some(120), None], 141, 1, 140), Confirm::Expired);
        // Nothing was broadcast (an empty key): nothing to wait for.
        assert_eq!(confirmed(&[], 100, 1, 140), Confirm::Done);
    }

    #[test]
    fn a_retire_sweep_succeeds_only_on_an_empty_key() {
        assert!(swept_clean(0, 0, 0).is_ok());
        assert!(swept_clean(9_000, 0, 9_000).is_ok(), "only the coins left on purpose, below their fee");
        let e = swept_clean(50_000_000, 0, 0).unwrap_err().to_string();
        assert!(e.contains("still holds 50000000 zat") && e.contains("not swept"), "{e}");
        assert!(swept_clean(9_001, 0, 9_000).is_err(), "a coin arrived during the sweep");
        assert!(swept_clean(0, 1, 0).is_err(), "a shielded note is left");
    }

    #[test]
    fn own_addresses_are_refused() {
        let k = Key::derive(b"p00rtal test zsweep self");
        assert!(is_own(&k, &SweepTo::Transparent(k.addr)));
        assert!(is_own(&k, &SweepTo::Ironwood(k.ironwood_receiver(0).to_raw_address_bytes())));
        assert!(is_own(&k, &SweepTo::Ironwood(k.ironwood_receiver(77).to_raw_address_bytes())), "any diversified receiver");
        let other = Key::derive(b"p00rtal test zsweep other");
        assert!(!is_own(&k, &SweepTo::Transparent(other.addr)));
        assert!(!is_own(&k, &SweepTo::Ironwood(other.ironwood_receiver(0).to_raw_address_bytes())));
        // The key's own t-address written as a TEX address is its own address too.
        use zcash_address::ToAddress;
        let TransparentAddress::PublicKeyHash(h) = k.addr else { unreachable!() };
        let tex = zcash_address::ZcashAddress::from_tex(zcash_protocol::consensus::NetworkType::Regtest, h).encode();
        let d = zwallet::parse_destination(&tex, Net::Regtest).unwrap();
        assert!(d.tex && is_own(&k, &d.to));
    }

    /// A9a (4), as B17: past the expiry, a busy or silent node is not "the sweep was never
    /// mined" (which would tell the operator the ZEC is still on the key); only the node's own
    /// not-found is.
    #[test]
    fn a_retire_sweep_is_not_expired_on_an_rpc_error() {
        let node = |mode: &'static str| {
            Zcash::new(crate::succ::mock::serve_fn(move |req| {
                let id = req["id"].clone();
                match mode {
                    "mined" => Some(serde_json::json!({"jsonrpc": "2.0", "id": id, "result": {"height": 150, "vout": []}})),
                    "missing" => Some(serde_json::json!({"jsonrpc": "2.0", "id": id, "error": {"code": -5, "message": "No such mempool or main chain transaction"}})),
                    "busy" => Some(serde_json::json!({"jsonrpc": "2.0", "id": id, "error": {"code": -28, "message": "Loading block index"}})),
                    _ => None,
                }
            }))
        };
        let tx = vec!["cd".repeat(32)];
        assert_eq!(sweep_state(&node("mined"), &tx, 300, 1, 200).unwrap(), Confirm::Done);
        assert_eq!(sweep_state(&node("missing"), &tx, 300, 1, 200).unwrap(), Confirm::Expired);
        assert_eq!(sweep_state(&node("missing"), &tx, 190, 1, 200).unwrap(), Confirm::Wait);
        for mode in ["busy", "down"] {
            assert!(sweep_state(&node(mode), &tx, 300, 1, 200).is_err(), "{mode}: not Expired");
        }
    }

    #[test]
    fn the_stop_hook_is_regtest_only() {
        // SAFETY: tests that read ZSWEEP_TEST_STOP run only here.
        unsafe { std::env::remove_var(STOP_HOOK) };
        assert!(!stop_between_steps(Net::Regtest).unwrap());
        assert!(!stop_between_steps(Net::Testnet).unwrap());
        unsafe { std::env::set_var(STOP_HOOK, STOP_BETWEEN) };
        assert!(stop_between_steps(Net::Regtest).unwrap());
        assert!(stop_between_steps(Net::Testnet).is_err(), "never on testnet");
        unsafe { std::env::set_var(STOP_HOOK, "after-step-2") };
        assert!(stop_between_steps(Net::Regtest).is_err());
        unsafe { std::env::remove_var(STOP_HOOK) };
    }

    #[test]
    fn the_privacy_note_says_what_the_chain_shows() {
        for w in ["TEX", "ZIP 320", "transparent", "amount", "exchange's address", "one-time", "you chose it"] {
            assert!(TEX_PRIVACY.contains(w), "{w}");
        }
    }
}
