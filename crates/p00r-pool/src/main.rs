//! p00r-pool: the pre-beta mining pool for the private Zcash chain.
//!
//! ```text
//! p00r-pool init  -c pool.json                     state dir, pepper, pool wallet mnemonic; prints the pool UA
//! p00r-pool ua    -c pool.json                     print the pool UA (zebrad's [mining] miner_address)
//! p00r-pool serve -c pool.json
//! p00r-pool admin approve -c pool.json 0x… [--role light] [--tree HEX | --keys 25]
//!                                                  invite a worker key: a new identity (invite tree,
//!                                                  up to --keys keys), or one more key of --tree
//! p00r-pool admin revoke  -c pool.json 0x…
//! p00r-pool admin key     -c pool.json 0x…          print the key's tag (how state.json names it)
//! p00r-pool admin stats   -c pool.json [--epoch N]  epochs, work per key tag, blocks, payouts, wallet
//! p00r-pool admin pause   -c pool.json mining|payouts|all
//! p00r-pool admin resume  -c pool.json mining|payouts|all
//! p00r-pool admin forfeit -c pool.json 0x… --epoch N        before the epoch is computed
//! p00r-pool scan --rpc URL --mnemonic FILE [--from H] [--to H] [--network test|regtest]
//!                                                  notes to a wallet (verify a payout arrived)
//! ```
//!
//! Key material is never printed.

use anyhow::{Context, Result, bail};
use p00r_pool::server::{self, accounting, config::Config, wallet};
use p00r_faucet::server::state::StateDir;
use p00r_faucet::sig::parse_address;
use serde_json::Value;
use std::path::PathBuf;

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn config(args: &[String]) -> Result<Config> {
    let p = flag(args, "-c").or_else(|| flag(args, "--config")).or_else(|| std::env::var("POOL_CONFIG").ok()).context("pass -c <pool.json> (or POOL_CONFIG)")?;
    Config::load(&PathBuf::from(p))
}

fn key_arg(args: &[String]) -> Result<p00r_faucet::sig::Address> {
    let k = args.iter().skip(3).find(|a| a.starts_with("0x")).context("pass the worker key address (0x…)")?;
    parse_address(k).map_err(|e| anyhow::anyhow!("{e}"))
}

fn tag_of(cfg: &Config, key: &p00r_faucet::sig::Address) -> Result<accounting::Tag> {
    use hmac::{Hmac, Mac};
    let pepper = StateDir::open(&cfg.state_dir)?.pepper()?;
    let mut m = Hmac::<sha2::Sha256>::new_from_slice(&pepper).expect("any key length");
    m.update(b"p00r-pool/v1 key");
    m.update(key);
    Ok(m.finalize().into_bytes()[..16].try_into().unwrap())
}

fn zat(v: u64) -> String {
    format!("{}.{:08}", v / 100_000_000, v % 100_000_000)
}

fn stats(cfg: &Config, epoch: Option<u64>) -> Result<()> {
    let st = StateDir::open(&cfg.state_dir)?;
    let text = std::fs::read_to_string(st.path("state.json")).context("no state.json yet (is the pool running?)")?;
    let v: Value = serde_json::from_str(&text)?;
    let l = accounting::Ledger::parse(&v["ledger"])?;
    println!("saved_at {}  counters {:?}", v["saved_at"], l.counters);
    println!("live {}", v["live"]);
    let w = &v["wallet"];
    println!("wallet scanned {} balance {} ZEC in {} spendable notes ({} notes known)", w["scanned"], zat(w["balance"].as_u64().unwrap_or(0)), w["spendable_notes"], w["notes"].as_array().map_or(0, |a| a.len()));
    for e in l.epochs.values().filter(|e| epoch.is_none_or(|x| x == e.id)) {
        let (sh, st_, late, dup, inv): (u64, u64, u64, u64, u64) = e.keys.values().fold((0, 0, 0, 0, 0), |a, s| (a.0 + s.shares, a.1 + s.stale, a.2 + s.late, a.3 + s.dup, a.4 + s.invalid));
        println!(
            "epoch {} [{}{}]: {} blocks, shares {sh} (late {late}), stale {st_} ({:.1}%), dup {dup}, invalid {inv}; budget {} ZEC, paid {} ZEC{}",
            e.id,
            format!("{:?}", e.status).to_lowercase(),
            if e.reason.is_empty() { String::new() } else { format!(": {}", e.reason) },
            e.blocks.len(),
            100.0 * st_ as f64 / (sh + st_).max(1) as f64,
            zat(e.budget),
            zat(e.paid()),
            e.txid.as_ref().map(|t| format!(", tx {t} mined at {}", e.mined_at)).unwrap_or_default()
        );
        for (t, s) in &e.keys {
            let line = e.lines.iter().find(|li| li.tag == *t);
            println!(
                "  key {}: work {:.1} (diff-1 shares), shares {} late {} stale {} dup {} invalid {} blocks {}{}",
                accounting::tag_hex(t),
                s.work as f64 / 1000.0,
                s.shares,
                s.late,
                s.stale,
                s.dup,
                s.invalid,
                s.blocks,
                line.map(|li| format!(" -> weight {:.2}, {} ZEC{}", li.weight, zat(li.zat), if li.note.is_empty() { String::new() } else { format!(" ({})", li.note) })).unwrap_or_default()
            );
        }
    }
    Ok(())
}

fn admin(args: &[String]) -> Result<()> {
    let cfg = config(args)?;
    let st = StateDir::open(&cfg.state_dir)?;
    let paths = server::Paths::new(&st);
    let which = || -> Result<Vec<PathBuf>> {
        Ok(match args.iter().skip(3).find(|a| !a.starts_with('-') && !a.ends_with(".json")).map(String::as_str) {
            Some("mining") => vec![paths.pause_mining.clone()],
            Some("payouts") => vec![paths.pause_payouts.clone()],
            Some("all") | None => vec![paths.pause_mining.clone(), paths.pause_payouts.clone()],
            Some(o) => bail!("pause what? mining, payouts or all (not {o:?})"),
        })
    };
    match args.get(2).map(String::as_str) {
        Some("approve") => {
            use p00r_faucet::server::invite::{Store, invite_tag};
            let pepper = server::invite_pepper(&cfg, &st)?;
            let role = flag(args, "--role").unwrap_or_else(|| "light".into());
            let tag = invite_tag(&pepper, &key_arg(args)?);
            // One approval = one identity (a new invite tree), unless --tree adds this key to an
            // operator's existing one: payouts are concave per tree, so its keys share one weight.
            let tree = flag(args, "--tree").map(|h| p00r_faucet::hex::decode_fixed::<16>(&h).context("--tree: 32 hex chars")).transpose()?;
            let cap: u32 = flag(args, "--keys").map(|n| n.parse()).transpose().context("--keys")?.unwrap_or(25);
            let t = Store::open(cfg.invites.clone())?.update(|d| d.approve(tag, &role, tree, cap))?;
            println!("approved as {role} (identity / invite tree {})", p00r_pool::hex(&t));
        }
        Some("revoke") => {
            use p00r_faucet::server::invite::{Store, invite_tag};
            let pepper = server::invite_pepper(&cfg, &st)?;
            let tag = invite_tag(&pepper, &key_arg(args)?);
            println!("{}", if Store::open(cfg.invites.clone())?.update(|d| Ok(d.revoke(&tag)))? { "revoked" } else { "not registered" });
        }
        Some("key") => println!("{}", accounting::tag_hex(&tag_of(&cfg, &key_arg(args)?)?)),
        Some("stats") => stats(&cfg, flag(args, "--epoch").map(|e| e.parse()).transpose().context("--epoch")?)?,
        Some("pause") => {
            for p in which()? {
                std::fs::write(&p, b"paused\n")?;
            }
            println!("paused (the running pool picks it up within a second)");
        }
        Some("resume") => {
            for p in which()? {
                let _ = std::fs::remove_file(&p);
            }
            println!("resumed");
        }
        Some("forfeit") => {
            let epoch: u64 = flag(args, "--epoch").context("--epoch N")?.parse().context("--epoch")?;
            let tag = accounting::tag_hex(&tag_of(&cfg, &key_arg(args)?)?);
            let mut v: Value = std::fs::read_to_string(&paths.forfeits).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_else(|| serde_json::json!({}));
            let list = v[epoch.to_string()].as_array().cloned().unwrap_or_default();
            if !list.iter().any(|t| t.as_str() == Some(&tag)) {
                let mut list = list;
                list.push(Value::String(tag.clone()));
                v[epoch.to_string()] = Value::Array(list);
            }
            server::write_private(&paths.forfeits, serde_json::to_string_pretty(&v)?.as_bytes())?;
            println!("key {tag} forfeits epoch {epoch} (applies if the epoch is not computed yet)");
        }
        _ => bail!("usage: p00r-pool admin approve|revoke|key|stats|pause|resume|forfeit -c pool.json …"),
    }
    Ok(())
}

fn scan(args: &[String]) -> Result<()> {
    let rpc_url = flag(args, "--rpc").context("--rpc http://127.0.0.1:28232")?;
    let mnemonic = flag(args, "--mnemonic").context("--mnemonic FILE")?;
    let net = wallet::network_type(&flag(args, "--network").unwrap_or_else(|| "test".into()));
    let params = wallet::params(&Config::parse(&serde_json::json!({"pool_id": "scan", "state_dir": "/nonexistent", "zebra_rpc": rpc_url}))?.heights);
    let keys = wallet::Keys::from_file(mnemonic.as_ref(), net, &params)?;
    let mut w = wallet::Wallet::new(keys, p00r_faucet::server::payout::Rpc::new(&rpc_url), params, net, 1);
    let tip = w.tip()?;
    let from: u32 = flag(args, "--from").map(|s| s.parse()).transpose()?.unwrap_or(1).max(1);
    let to: u32 = flag(args, "--to").map(|s| s.parse()).transpose()?.unwrap_or(tip).min(tip);
    let found = w.find(from, to)?;
    let total: u64 = found.iter().map(|n| n.value).sum();
    for n in &found {
        println!("height {} tx {} action {} value {} ZEC{}", n.height, n.txid, n.action, zat(n.value), if n.coinbase { " (coinbase)" } else { "" });
    }
    println!("{} note(s), {} ZEC, blocks {from}..={to}", found.len(), zat(total));
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("init") => {
            let cfg = config(&args)?;
            let st = StateDir::open(&cfg.state_dir)?;
            st.pepper()?;
            let p = server::Paths::new(&st);
            let net = wallet::network_type(&cfg.network);
            let params = wallet::params(&cfg.heights);
            let k = if p.mnemonic.exists() { wallet::Keys::from_file(&p.mnemonic, net, &params)? } else { wallet::Keys::generate_file(&p.mnemonic, net, &params)? };
            println!("{}", k.ua);
            Ok(())
        }
        Some("ua") => {
            let cfg = config(&args)?;
            let st = StateDir::open(&cfg.state_dir)?;
            println!("{}", wallet::Keys::from_file(&server::Paths::new(&st).mnemonic, wallet::network_type(&cfg.network), &wallet::params(&cfg.heights))?.ua);
            Ok(())
        }
        Some("serve") => {
            let cfg = config(&args)?;
            let (listen, threads) = (cfg.listen.clone(), cfg.limits.http_threads);
            let (core, w, paths) = server::build(cfg)?;
            server::log(&format!("pool {} on {} (wallet from height {})", core.cfg.pool_id, if listen.starts_with("127.") { "loopback" } else { "the configured address" }, w.scanned + 1));
            let http = tiny_http::Server::http(&listen).map_err(|e| anyhow::anyhow!("listen: {e}"))?;
            {
                let (c, p) = (core.clone(), server::Paths::new(&StateDir::open(&core.cfg.state_dir)?));
                std::thread::spawn(move || server::poller(c, &p));
            }
            {
                let c = core.clone();
                std::thread::spawn(move || server::payout_loop(c, w, paths));
            }
            server::serve(core, http, threads);
            Ok(())
        }
        Some("admin") => admin(&args),
        Some("scan") => scan(&args),
        _ => bail!("usage: p00r-pool init|ua|serve|admin|scan … (see the crate README)"),
    }
}
