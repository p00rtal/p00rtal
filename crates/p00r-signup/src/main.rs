//! p00r-signup: anonymous pre-beta sign-up (`infra/signup/README.md`).
//!
//! ```text
//! Operator
//!   p00r-signup keygen --admin-dir DIR --state-dir DIR [--network test]   seal key, intake key (IVK copied to the state dir), reply float; prints public values only
//!   p00r-signup run    -c signup.json        onion form backend + intake scanner (the container)
//!   p00r-signup serve  -c signup.json        form backend only
//!   p00r-signup scan   -c signup.json [--once]
//!   p00r-signup review -c signup.json        pending applications, contacts opened (admin only)
//!   p00r-signup approve -c signup.json ID --role lp|light [--code-slots lp=N,light=M] [--send]
//!   p00r-signup reject  -c signup.json ID [--notify [--send]]
//!   p00r-signup prune   -c signup.json        delete applications older than retention_days
//!   p00r-signup reply-address -c signup.json  the reply float's t-address (top it up with TAZ)
//! Applicant
//!   p00r-signup apply -c applicant.json --key-file WORKER.key --role light --reply UA [--contact TEXT] [--code p00r-…]
//!        prints the application text: p00r2… (v2, hybrid box) with the intake's seal_pk_v2
//!        (config or --seal-pk-v2), for the onion form; with --classical, or without that key,
//!        p00r1… (v1, classical), which also fits a Zingo memo. Or:
//!        --post http://<onion>/v1/apply [--socks 127.0.0.1:9050]   (v2 when the key is known)
//!        --send (--zcash-key-file F | --seed-file F | --mnemonic-file F) [--amount ZAT]   (the memo channel: always v1, classical)
//!   p00r-signup zcash-keygen FILE [-c applicant.json]   a transparent key file to fund from a faucet
//! ```
//!
//! Secrets are never printed: key commands print addresses and public keys only. Approval
//! prints the reply address and text only when it is not sent automatically.

use anyhow::{Context, Result, anyhow, bail, ensure};
use p00r_signup::chain::{self, Ivk, Net, TKey};
use p00r_signup::config::Config;
use p00r_signup::format::{Application, Private, Role};
use p00r_signup::queue::Queue;
use p00r_signup::{admin, http, scan};
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}
fn has(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}
fn config(args: &[String]) -> Result<Config> {
    let p = flag(args, "-c").or_else(|| flag(args, "--config")).or_else(|| std::env::var("SIGNUP_CONFIG").ok()).context("pass -c <signup.json> (or SIGNUP_CONFIG)")?;
    Config::load(&PathBuf::from(p))
}
fn positional(args: &[String]) -> Option<String> {
    // The first argument after the subcommand that is neither a flag nor a flag's value.
    let mut i = 2;
    while i < args.len() {
        if args[i].starts_with('-') {
            i += if ["--send", "--notify", "--once"].contains(&args[i].as_str()) { 1 } else { 2 };
            continue;
        }
        return Some(args[i].clone());
    }
    None
}

fn private_dir(dir: &Path) -> Result<()> {
    p00r_faucet::server::state::StateDir::open(dir).map(|_| ())
}

fn write_secret(path: &Path, hex: &str) -> Result<()> {
    if path.exists() {
        return Ok(());
    }
    p00r_faucet::sig::write_new_private(path, format!("{hex}\n").as_bytes())
}

fn seal_sk(cfg: &Config) -> Result<[u8; 32]> {
    let sk = p00r_faucet::sig::read_secret_hex(&cfg.admin_dir.join("seal.key")).context("the seal key (admin_dir/seal.key) is needed to open applications")?;
    ensure!(p00r_signup::seal::public_of(&sk)? == cfg.seal_pk, "admin_dir/seal.key does not match seal_pk in the config");
    if let Some(k) = &cfg.seal_pk_v2 {
        ensure!(p00r_signup::seal::hybrid_public_of(&sk) == k.to_bytes(), "admin_dir/seal.key does not match seal_pk_v2 in the config");
    }
    Ok(sk)
}

fn text_memo(t: &str) -> [u8; 512] {
    let mut m = [0u8; 512];
    let b = t.as_bytes();
    let n = b.len().min(512);
    m[..n].copy_from_slice(&b[..n]);
    m
}

fn deliver(cfg: &Config, d: &admin::Decision, send: bool) -> Result<()> {
    if send {
        let key = TKey::from_file(&cfg.admin_dir.join("reply.key"))?;
        let to = orchard::Address::from_raw_address_bytes(&d.reply_receiver).into_option().context("bad reply receiver")?;
        match chain::send_memo(&cfg.net, &cfg.servers, &key, to, cfg.reply_zat, &text_memo(&d.text), cfg.min_conf) {
            Ok(txid) => {
                println!("notice sent (txid {txid})");
                return Ok(());
            }
            Err(e) => eprintln!("sending the notice failed ({e}); send it by hand:"),
        }
    }
    println!("--- send this memo to the applicant (any testnet wallet, e.g. Zingo) ---");
    println!("to: {}", d.reply_ua);
    println!("memo:\n{}", d.text);
    Ok(())
}

fn scanner_loop(cfg: Config, once: bool) -> Result<()> {
    let ivk = Ivk::from_file(&cfg.state_dir.join("intake.ivk"))?;
    ensure!(ivk.address() == cfg.intake_receiver, "intake.ivk does not belong to intake_ua");
    for ep in &cfg.servers {
        let i = p00r_signup::lwd::info(ep)?;
        ensure!(i.chain == cfg.net.lightd_chain(), "a light server serves chain {:?}, not {:?}", i.chain, cfg.net.lightd_chain());
    }
    if cfg.servers.len() < 2 {
        http::log("warning: one light server only; blocks are not cross-checked");
    }
    let q = Queue::open(cfg.queue.clone());
    let s = scan::Scanner {
        net: cfg.net,
        signup_id: cfg.signup_id.clone(),
        ivk: &ivk,
        queue: &q,
        cursor: cfg.state_dir.join("scan.json"),
        start_height: cfg.start_height,
        confirmations: cfg.confirmations,
        decoys: cfg.decoys,
        max_age: cfg.max_age_secs(),
        pow_difficulty: cfg.pow_difficulty,
        chunk: 500,
    };
    let sources: Vec<&dyn scan::Source> = cfg.servers.iter().map(|e| e as &dyn scan::Source).collect();
    loop {
        match s.pass(&sources, p00r_faucet::proto::now_unix(), p00r_signup::queue::today()) {
            Ok(st) => http::log(&format!("scan: tip {} blocks {} hits {} queued {} duplicates {} refused {} other {}", st.tip, st.blocks, st.hits, st.queued, st.duplicates, st.refused, st.not_signups)),
            Err(e) if once => return Err(e),
            Err(e) => http::log(&format!("scan failed, retrying: {}", p00r_faucet::server::payout::redact(&format!("{e:#}")))),
        }
        if let Ok(n) = q.prune(p00r_signup::queue::today(), cfg.retention_days)
            && n > 0
        {
            http::log(&format!("retention: deleted {n} applications"));
        }
        if once {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_secs(cfg.scan_every_secs));
    }
}

fn serve(cfg: &Config) -> Result<()> {
    let app = Arc::new(http::App::new(cfg));
    let server = tiny_http::Server::http(&cfg.listen).map_err(|e| anyhow!("listen on {}: {e}", cfg.listen))?;
    http::serve(app, server, cfg.http_threads);
    Ok(())
}

/// Applicant settings: from `-c` if given, else flags.
struct Applicant {
    signup_id: String,
    seal_pk: [u8; 33],
    /// PQ11: the intake's hybrid key, for v2 (onion and CLI) applications.
    seal_pk_v2: Option<p00r_signup::seal::HybridPublicKey>,
    net: Net,
    intake: Option<orchard::Address>,
    servers: Vec<p00r_signup::h2::Endpoint>,
    min_conf: u64,
}

fn applicant(args: &[String]) -> Result<Applicant> {
    if flag(args, "-c").is_some() || flag(args, "--config").is_some() {
        let c = config(args)?;
        return Ok(Applicant { signup_id: c.signup_id, seal_pk: c.seal_pk, seal_pk_v2: c.seal_pk_v2, net: c.net, intake: Some(c.intake_receiver), servers: c.servers, min_conf: c.min_conf });
    }
    let net = Net::parse(&flag(args, "--network").unwrap_or_else(|| "test".into()))?;
    let seal_pk = p00r_faucet::hex::decode_fixed(&flag(args, "--seal-pk").context("--seal-pk (or -c applicant.json)")?).context("--seal-pk: 66 hex")?;
    let seal_pk_v2 = flag(args, "--seal-pk-v2").map(|h| p00r_signup::seal::parse_hybrid_pk(&p00r_faucet::hex::decode(&h).context("--seal-pk-v2: hex")?)).transpose()?;
    let intake = flag(args, "--intake-ua").map(|u| chain::parse_ua(&u, &net)).transpose()?;
    let socks = flag(args, "--socks");
    let servers = args.iter().enumerate().filter(|(_, a)| *a == "--light-server").filter_map(|(i, _)| args.get(i + 1)).map(|u| p00r_signup::h2::Endpoint::parse(u, socks.as_deref())).collect::<Result<Vec<_>>>()?;
    Ok(Applicant { signup_id: flag(args, "--signup-id").context("--signup-id")?, seal_pk, seal_pk_v2, net, intake, servers, min_conf: 1 })
}

fn apply(args: &[String]) -> Result<()> {
    let a = applicant(args)?;
    let key = p00r_faucet::sig::LocalKey::from_file(&PathBuf::from(flag(args, "--key-file").context("--key-file: the worker's EVM key (64 hex, 0600)")?))?;
    let role = Role::parse(&flag(args, "--role").context("--role lp|light")?).context("--role lp|light")?;
    let reply = chain::parse_ua(&flag(args, "--reply").context("--reply: your testnet UA, where the result memo goes")?, &a.net)?;
    let code = flag(args, "--code").map(|c| p00r_signup::format::parse_code(&c)).transpose()?;
    let p = Private { reply: reply.to_raw_address_bytes(), code, contact: flag(args, "--contact").unwrap_or_default() };
    // PQ11: the onion and CLI channels seal with the hybrid box (v2); the memo channel (--send)
    // stays v1, classical: a v2 payload doesn't fit a memo.
    let hybrid = a.seal_pk_v2.as_ref().filter(|_| !has(args, "--send") && !has(args, "--classical"));
    eprintln!("solving the proof of work (about 30 s)…");
    let (ts, d, sign) = (p00r_faucet::proto::now_unix() as u32, p00r_signup::format::POW.difficulty, &|h: &[u8; 32]| Ok(key.sign_prehash(h)));
    let app = match hybrid {
        Some(k) => Application::build_hybrid(&a.signup_id, k, key.address, role, &p, ts, d, sign)?,
        None => Application::build(&a.signup_id, &a.seal_pk, key.address, role, &p, ts, d, sign)?,
    };
    eprintln!("sealed box: {}", app.box_kind().label());
    if let Some(url) = flag(args, "--post") {
        let mut b = ureq::Agent::config_builder().timeout_global(Some(std::time::Duration::from_secs(120)));
        if let Some(s) = flag(args, "--socks") {
            b = b.proxy(Some(ureq::Proxy::new(&format!("socks5h://{s}"))?));
        } else {
            ensure!(!url.contains(".onion"), "an .onion URL needs --socks <tor SocksPort>");
        }
        let agent: ureq::Agent = b.build().into();
        let mut r = agent.post(&url).config().http_status_as_error(false).build().header("content-type", "application/json").send(serde_json::json!({"application": app.to_text()}).to_string())?;
        let body = r.body_mut().with_config().limit(4096).read_to_string().unwrap_or_default();
        let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
        let code = p00r_faucet::proto::clean_code(v["ok"].as_str().or(v["error"].as_str()).unwrap_or(""));
        ensure!(r.status().as_u16() == 200, "refused: {code}");
        println!("submitted: {code}");
        return Ok(());
    }
    if has(args, "--send") {
        let net = a.net;
        let tkey = if let Some(f) = flag(args, "--zcash-key-file") {
            TKey::from_file(Path::new(&f))?
        } else if let Some(f) = flag(args, "--seed-file") {
            let raw = chain::read_private(Path::new(&f))?;
            let seed = p00r_faucet::hex::decode(raw.trim()).context("--seed-file: hex seed")?;
            TKey::from_seed(&net, &seed)?
        } else if let Some(f) = flag(args, "--mnemonic-file") {
            let words = chain::read_private(Path::new(&f))?;
            TKey::from_seed(&net, &chain::bip39_seed(&words, ""))?
        } else {
            bail!("--send needs --zcash-key-file, --seed-file or --mnemonic-file");
        };
        let to = a.intake.context("--send needs the intake UA (-c applicant.json or --intake-ua)")?;
        let amount = flag(args, "--amount").map(|s| s.parse::<u64>()).transpose()?.unwrap_or(10_000);
        let txid = chain::send_memo(&net, &a.servers, &tkey, to, amount, &app.to_memo()?, a.min_conf)?;
        println!("sign-up sent (txid {txid})");
        return Ok(());
    }
    println!("{}", app.to_text());
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("keygen") => {
            let admin_dir = PathBuf::from(flag(&args, "--admin-dir").context("--admin-dir")?);
            let state_dir = PathBuf::from(flag(&args, "--state-dir").context("--state-dir")?);
            let net = Net::parse(&flag(&args, "--network").unwrap_or_else(|| "test".into()))?;
            private_dir(&admin_dir)?;
            private_dir(&state_dir)?;
            if !admin_dir.join("seal.key").exists() {
                let (sk, _) = p00r_signup::seal::generate();
                write_secret(&admin_dir.join("seal.key"), &p00r_faucet::hex::encode(&sk))?;
            }
            if !admin_dir.join("intake.sk").exists() {
                let (sk, ivk, _) = chain::new_intake_key();
                write_secret(&admin_dir.join("intake.sk"), &p00r_faucet::hex::encode(&sk))?;
                write_secret(&admin_dir.join("intake.ivk"), &p00r_faucet::hex::encode(&ivk))?;
            }
            if !state_dir.join("intake.ivk").exists() {
                let ivk = chain::read_private(&admin_dir.join("intake.ivk"))?;
                write_secret(&state_dir.join("intake.ivk"), ivk.trim())?;
            }
            if !admin_dir.join("reply.key").exists() {
                TKey::generate_file(&admin_dir.join("reply.key"))?;
            }
            let seal_secret = p00r_faucet::sig::read_secret_hex(&admin_dir.join("seal.key"))?;
            let seal = p00r_signup::seal::public_of(&seal_secret)?;
            let ivk = Ivk::from_file(&state_dir.join("intake.ivk"))?;
            println!("seal_pk:   {}", p00r_faucet::hex::encode(&seal));
            println!("seal_pk_v2: {}", p00r_faucet::hex::encode(&p00r_signup::seal::hybrid_public_of(&seal_secret)));
            println!("intake_ua: {}", chain::encode_ua(&ivk.address().to_raw_address_bytes(), &net));
            println!("reply float (fund with TAZ, transparent): {}", TKey::from_file(&admin_dir.join("reply.key"))?.taddr(&net));
            Ok(())
        }
        Some("run") => {
            let cfg = config(&args)?;
            let c2 = cfg.clone();
            std::thread::spawn(move || {
                if let Err(e) = scanner_loop(c2, false) {
                    http::log(&format!("scanner stopped: {}", p00r_faucet::server::payout::redact(&format!("{e:#}"))));
                    std::process::exit(1);
                }
            });
            serve(&cfg)
        }
        Some("serve") => serve(&config(&args)?),
        Some("scan") => scanner_loop(config(&args)?, has(&args, "--once")),
        Some("review") => {
            let cfg = config(&args)?;
            let q = Queue::open(cfg.queue.clone());
            q.prune(p00r_signup::queue::today(), cfg.retention_days)?;
            let sk = seal_sk(&cfg)?;
            let mut faucet = cfg.faucet_config.as_deref().map(admin::Faucet::from_config).transpose()?;
            let all = admin::open_all(&q, &sk)?;
            if all.is_empty() {
                println!("no pending applications");
            }
            for o in all {
                let reg = faucet.as_mut().and_then(|f| f.registered(&o.app.key)).map(|r| format!(" ALREADY REGISTERED as {r}")).unwrap_or_default();
                println!("{}  {}  {}  via {}  {} days ago{reg}", o.id, o.app.role.as_str(), p00r_faucet::sig::checksum_address(&o.app.key), o.record.via, p00r_signup::queue::today().saturating_sub(o.record.day));
                println!("    sealed:  {}", o.kind.label());
                match &o.private {
                    Some(p) => {
                        println!("    reply:   {}", chain::encode_ua(&p.reply, &cfg.net));
                        println!("    contact: {}", if p.contact.is_empty() { "-".into() } else { admin::printable(&p.contact) });
                        println!("    code:    {}", if p.code.is_some() { "yes (a referral; redeemed on approval)" } else { "no" });
                    }
                    None => println!("    (sealed to another key)"),
                }
            }
            Ok(())
        }
        Some("approve") => {
            let cfg = config(&args)?;
            let id = positional(&args).context("approve <id>")?;
            let role = flag(&args, "--role").context("--role lp|light")?;
            let slots = p00r_faucet::server::invite::parse_slots(&flag(&args, "--code-slots").unwrap_or_else(|| cfg.code_slots.clone()))?;
            let mut faucet = admin::Faucet::from_config(cfg.faucet_config.as_deref().context("faucet_config is not set")?)?;
            let q = Queue::open(cfg.queue.clone());
            let d = admin::approve(&q, &seal_sk(&cfg)?, &mut faucet, &cfg.net, &id, &role, &slots, &cfg.faucet_url)?;
            eprintln!("approved as {role}{}; record deleted", if d.redeemed_referral { " (referral code redeemed)" } else { "" });
            deliver(&cfg, &d, has(&args, "--send"))
        }
        Some("reject") => {
            let cfg = config(&args)?;
            let id = positional(&args).context("reject <id>")?;
            let q = Queue::open(cfg.queue.clone());
            let sk = if has(&args, "--notify") { seal_sk(&cfg)? } else { [1u8; 32] };
            match admin::reject(&q, &sk, &cfg.net, &id, has(&args, "--notify"))? {
                Some(d) => deliver(&cfg, &d, has(&args, "--send")),
                None => {
                    println!("rejected; record deleted");
                    Ok(())
                }
            }
        }
        Some("prune") => {
            let cfg = config(&args)?;
            let n = Queue::open(cfg.queue.clone()).prune(p00r_signup::queue::today(), cfg.retention_days)?;
            println!("deleted {n}");
            Ok(())
        }
        Some("reply-address") => {
            let cfg = config(&args)?;
            println!("{}", TKey::from_file(&cfg.admin_dir.join("reply.key"))?.taddr(&cfg.net));
            Ok(())
        }
        Some("apply") => apply(&args),
        Some("zcash-keygen") => {
            let path = positional(&args).context("zcash-keygen <new key file>")?;
            let net = if flag(&args, "-c").is_some() { config(&args)?.net } else { Net::parse(&flag(&args, "--network").unwrap_or_else(|| "test".into()))? };
            println!("{}", TKey::generate_file(Path::new(&path))?.taddr(&net));
            Ok(())
        }
        _ => {
            eprintln!("usage: see `p00r-signup` docs (infra/signup/README.md): keygen|run|serve|scan|review|approve|reject|prune|reply-address|apply|zcash-keygen");
            std::process::exit(2);
        }
    }
}
