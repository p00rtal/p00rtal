//! p00r-faucet: the pre-beta faucet service, plus a client CLI for tests and manual claims.
//!
//! ```text
//! p00r-faucet init      -c faucet.json          create the state dir, pepper and hot keys; print the float addresses
//! p00r-faucet addresses -c faucet.json          print the float addresses (to top them up)
//! p00r-faucet admin approve -c faucet.json 0x… --role light [--tree ID]   register a key (sign-up form approvals)
//! p00r-faucet admin issue   -c faucet.json --slots lp=1,light=3 [--tree ID] [--tree-cap N]   print a new invite code (once)
//! p00r-faucet admin revoke  -c faucet.json 0x…
//! p00r-faucet admin stats   -c faucet.json                                  counts only
//! p00r-faucet serve     -c faucet.json
//! p00r-faucet keygen FILE                      new secp256k1 key file (0600); prints its address
//! p00r-faucet claim --url URL --kind zec|evm --to ADDR --key-file FILE [--code CODE --role ROLE]
//! ```
//!
//! Key material is never printed: `init` and `addresses` show addresses only.

use anyhow::{Context, Result, bail};
use p00r_faucet::proto::Kind;
use p00r_faucet::server::{self, config::Config, state::StateDir};
use p00r_faucet::sig::{LocalKey, checksum_address, parse_address};
use std::path::PathBuf;

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn config(args: &[String]) -> Result<Config> {
    let p = flag(args, "-c").or_else(|| flag(args, "--config")).or_else(|| std::env::var("FAUCET_CONFIG").ok()).context("pass -c <config.json> (or FAUCET_CONFIG)")?;
    Config::load(&PathBuf::from(p))
}

fn print_addresses(cfg: &Config, st: &StateDir) -> Result<()> {
    if cfg.evm.is_some() {
        let k = LocalKey::from_file(&st.path("evm.key"))?;
        println!("evm float (send private-chain ETH and test tokens here): {}", checksum_address(&k.address));
    }
    #[cfg(feature = "zec")]
    if let Some(z) = &cfg.zec {
        let k = p00r_faucet::server::payout::zec::FloatKey::from_file(&st.path("zec.key"))?;
        println!("zec float (send private-chain ZEC here, transparent): {}", k.taddr(p00r_faucet::server::payout::zec::network_type(&z.network)));
    }
    Ok(())
}

/// Admin commands on the invite store. They take the store's file lock, so they are safe while
/// the server runs (it picks changes up within seconds).
fn admin(args: &[String]) -> Result<()> {
    use p00r_faucet::server::invite::{Store, invite_tag, parse_slots};
    let cfg = config(args)?;
    let pepper = StateDir::open(&cfg.state_dir)?.pepper()?;
    let mut store = Store::open(cfg.invites.clone())?;
    let tree = flag(args, "--tree").map(|t| p00r_faucet::hex::decode_fixed::<16>(&t).context("--tree: 32 hex characters")).transpose()?;
    let cap = flag(args, "--tree-cap").map(|c| c.parse::<u32>()).transpose().context("--tree-cap")?.unwrap_or(cfg.tree_cap);
    let key = || -> Result<[u8; 32]> {
        let k = args.iter().skip(3).find(|a| a.starts_with("0x")).context("pass the worker key address (0x…)")?;
        Ok(invite_tag(&pepper, &parse_address(k).map_err(|e| anyhow::anyhow!("{e}"))?))
    };
    let role_ok = |r: &str| -> Result<()> {
        anyhow::ensure!(cfg.roles.contains_key(r), "role {r:?} is not configured (roles: {})", cfg.roles.keys().cloned().collect::<Vec<_>>().join(", "));
        Ok(())
    };
    // Roadmap A12e: no new codes or keys after the run's end (RUN_ENDS_AT, as the server reads it).
    if matches!(args.get(2).map(String::as_str), Some("approve" | "issue"))
        && let Some(r) = cfg.run_end
    {
        r.refuse(p00r_faucet::proto::now_unix(), "the faucet issues no new codes and approves no new keys")?;
    }
    match args.get(2).map(String::as_str) {
        Some("approve") => {
            let role = flag(args, "--role").context("--role")?;
            role_ok(&role)?;
            let tag = key()?;
            let t = store.update(|d| d.approve(tag, &role, tree, cap))?;
            println!("approved as {role} (tree {})", p00r_faucet::hex::encode(&t));
        }
        Some("issue") => {
            let slots = parse_slots(&flag(args, "--slots").context("--slots lp=1,light=3")?)?;
            for r in slots.keys() {
                role_ok(r)?;
            }
            // A code with a relay role's slot is also listed, as its hash, for the pool relayer.
            let (code, t) = store.issue(slots, tree, cap, cfg.relay_codes.as_ref())?;
            // The code is a bearer token: shown once, stored only as a hash.
            println!("{code}");
            eprintln!("tree {}", p00r_faucet::hex::encode(&t));
        }
        Some("revoke") => {
            let tag = key()?;
            println!("{}", if store.update(|d| Ok(d.revoke(&tag)))? { "revoked" } else { "not registered" });
        }
        Some("stats") => {
            let d = store.data();
            let mut by_role = std::collections::BTreeMap::<&str, usize>::new();
            for e in d.keys.values() {
                *by_role.entry(&e.role).or_default() += 1;
            }
            println!("keys: {by_role:?}");
            println!("open codes: {}", d.codes.len());
            for (t, tr) in &d.trees {
                println!("tree {}: {}/{}", p00r_faucet::hex::encode(t), tr.used, tr.cap);
            }
        }
        _ => bail!("usage: p00r-faucet admin approve|issue|revoke|stats -c faucet.json …"),
    }
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("init") => {
            let cfg = config(&args)?;
            let st = StateDir::open(&cfg.state_dir)?;
            st.pepper()?;
            if cfg.evm.is_some() && !st.path("evm.key").exists() {
                LocalKey::generate_file(&st.path("evm.key"))?;
            }
            #[cfg(feature = "zec")]
            if cfg.zec.is_some() && !st.path("zec.key").exists() {
                p00r_faucet::server::payout::zec::FloatKey::generate_file(&st.path("zec.key"))?;
            }
            print_addresses(&cfg, &st)
        }
        Some("addresses") => {
            let cfg = config(&args)?;
            print_addresses(&cfg, &StateDir::open(&cfg.state_dir)?)
        }
        Some("admin") => admin(&args),
        Some("keygen") => {
            // A worker-style key file for manual claims and tests (prints the address only).
            let path = args.get(2).context("usage: p00r-faucet keygen <new key file>")?;
            let k = LocalKey::generate_file(&PathBuf::from(path))?;
            println!("{}", checksum_address(&k.address));
            Ok(())
        }
        Some("serve") => {
            let cfg = config(&args)?;
            let app = server::build(&cfg)?;
            server::serve(app, &cfg.listen, cfg.limits.http_threads)
        }
        Some("claim") => {
            let url = flag(&args, "--url").context("--url")?;
            let kind = flag(&args, "--kind").and_then(|k| Kind::parse(&k)).context("--kind zec|evm")?;
            let to = flag(&args, "--to").context("--to")?;
            let key = LocalKey::from_file(&PathBuf::from(flag(&args, "--key-file").context("--key-file")?))?;
            let agent: ureq::Agent = ureq::Agent::config_builder().timeout_global(Some(std::time::Duration::from_secs(60))).build().into();
            let c = p00r_faucet::client::Claim { url: &url, kind, key: key.address, to: &to };
            let sign = |h: &[u8; 32]| Ok(key.sign_prehash(h));
            if let Some(code) = flag(&args, "--code") {
                let role = flag(&args, "--role").unwrap_or_else(|| "light".into());
                p00r_faucet::client::redeem(&agent, &url, &code, &role, key.address, &sign, false).map_err(|e| anyhow::anyhow!("{e}"))?;
                println!("code redeemed as {role}");
            }
            let t = std::time::Instant::now();
            match p00r_faucet::client::claim(&agent, &c, &sign, &Default::default()) {
                Ok(r) => {
                    println!("paid in {:.1} s: {}", t.elapsed().as_secs_f64(), r.txids.join(" "));
                    Ok(())
                }
                Err(e) => bail!("{e}"),
            }
        }
        _ => {
            eprintln!("usage: p00r-faucet init|addresses|serve -c faucet.json  |  p00r-faucet admin approve|issue|revoke|stats -c faucet.json …  |  p00r-faucet keygen FILE  |  p00r-faucet claim --url URL --kind zec|evm --to ADDR --key-file FILE");
            std::process::exit(2);
        }
    }
}
