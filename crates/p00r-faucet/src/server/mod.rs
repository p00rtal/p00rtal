//! The faucet service (feature `server`).
//!
//! Privacy rules, enforced here rather than by convention:
//! - No IP is ever read: the HTTP layer never asks for the peer address, and log lines carry
//!   only event names, kinds and counts (never a key, an address, a ticket or a txid).
//! - URLs with a query string are refused, so addresses can only travel in POST bodies.
//! - The ledger stores daily HMAC tags and amounts; payout addresses live in memory only until
//!   their payout is sent.

pub mod app;
pub mod config;
pub mod invite;
pub mod ledger;
pub mod p00l;
pub mod payout;
pub mod state;

use anyhow::{Context, Result};
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

/// The only log sink. Lines must never contain keys, addresses, IPs or tickets. As a last line
/// of defence, [`line`] drops anything shaped like a URL or an IP address
/// (an internal record).
pub fn log(msg: &str) {
    eprintln!("{}", line("p00r-faucet", msg));
}

/// One log line: the time, the service and `msg` with URLs and IP-like tokens redacted. The
/// sign-up and pool services log through it too.
pub fn line(service: &str, msg: &str) -> String {
    format!("{} {service}: {}", crate::proto::now_unix(), payout::redact(msg))
}

/// Wires a config into a running [`app::App`] (backends connect and check their chains here).
pub fn build(cfg: &config::Config) -> Result<Arc<app::App>> {
    use config::Backend;
    use app::BackendSpec;
    use payout::MockPayout;
    let st = state::StateDir::open(&cfg.state_dir)?;
    let pepper = st.pepper()?;
    let invites = invite::Store::open(cfg.invites.clone())?;
    log(&format!("invite store: {} keys, {} open codes", invites.data().keys.len(), invites.data().codes.len()));
    let mut backends = vec![];
    if let Some(e) = &cfg.evm {
        // The p00l gift's currencies (`p00l:<symbol>`, their caps added by the app) are the EVM
        // backend's: its hot key pays them.
        let caps = payout::evm::EvmPayout::caps(e);
        let backend: Box<dyn payout::Payout> = match e.backend {
            Backend::Rpc => {
                let key = crate::sig::LocalKey::from_file(&st.path("evm.key")).context("EVM hot key (run `p00r-faucet init`)")?;
                Box::new(payout::evm::EvmPayout::new(e, key)?.with_p00l(cfg.p00l.clone()))
            }
            Backend::Mock => {
                let m = MockPayout::new(crate::proto::Kind::Evm, payout::evm::EvmPayout::amounts_for(e), u128::MAX / 4, Arc::new(|s: &str| crate::sig::parse_address(s).is_ok()));
                Box::new(match &cfg.p00l {
                    Some(g) => m.with_p00l(g, u128::MAX / 4),
                    None => m,
                })
            }
        };
        backends.push(BackendSpec { backend, per_key_per_day: e.per_key_per_day, caps });
    }
    if let Some(z) = &cfg.zec {
        let caps = vec![("ZEC".to_string(), z.daily_cap_zat as u128)];
        let amounts = vec![ledger::Amount { currency: "ZEC".into(), value: z.amount_zat as u128, fee_reserve: z.fee_reserve_zat as u128 }];
        let backend: Box<dyn payout::Payout> = match z.backend {
            #[cfg(feature = "zec")]
            Backend::Rpc => {
                let key = payout::zec::FloatKey::from_file(&st.path("zec.key")).context("Zcash float key (run `p00r-faucet init`)")?;
                Box::new(payout::zec::ZecPayout::new(z, key)?)
            }
            #[cfg(not(feature = "zec"))]
            Backend::Rpc => anyhow::bail!("this build has no Zcash backend (feature `zec`)"),
            Backend::Mock => {
                #[cfg(feature = "zec")]
                let check = payout::zec::ua_check(payout::zec::network_type(&z.network));
                #[cfg(not(feature = "zec"))]
                let check: payout::AddrCheck = Arc::new(|s: &str| !s.is_empty() && s.len() <= 1024);
                Box::new(MockPayout::new(crate::proto::Kind::Zec, amounts, 1_000_000 * 100_000_000, check))
            }
        };
        backends.push(BackendSpec { backend, per_key_per_day: z.per_key_per_day, caps });
    }
    let acfg = app::AppConfig {
        faucet_id: cfg.faucet_id.clone(),
        pow: cfg.pow,
        challenge_ttl: Duration::from_secs(cfg.challenge_ttl_secs),
        verify_threads: cfg.limits.verify_threads,
        verify_queue: cfg.limits.verify_queue,
        max_pending: cfg.limits.max_pending,
        burst: cfg.limits.burst,
        per_hour: cfg.limits.per_hour,
        ledger_path: Some(st.path("ledger.json")),
        balance_refresh: Duration::from_secs(20),
        roles: cfg.roles.clone(),
        run_end: cfg.run_end,
    };
    if let Some(g) = &cfg.p00l {
        let n = g.plan().len();
        log(&format!("p00l gift: {n} notes a claim, roles {}", g.roles.join(", ")));
    }
    let chain_id = cfg.evm.as_ref().map_or(0, |e| e.chain_id);
    Ok(app::App::start_with_p00l(acfg, pepper, invites, backends, cfg.p00l.clone().map(|g| (g, chain_id))))
}

/// Serves `app` on `listen` with `threads` request threads. Blocks.
pub fn serve(app: Arc<app::App>, listen: &str, threads: usize) -> Result<()> {
    let server = tiny_http::Server::http(listen).map_err(|e| anyhow::anyhow!("listen on {listen}: {e}"))?;
    serve_bound(app, server, threads)
}

/// Serves on an already bound server (tests bind port 0).
pub fn serve_bound(app: Arc<app::App>, server: tiny_http::Server, threads: usize) -> Result<()> {
    let server = Arc::new(server);
    log(&format!("listening ({threads} request threads)"));
    let hs: Vec<_> = (0..threads)
        .map(|_| {
            let (server, app) = (server.clone(), app.clone());
            std::thread::spawn(move || {
                loop {
                    let Ok(mut req) = server.recv() else { return };
                    let (status, body) = respond_to(&app, &mut req);
                    let resp = tiny_http::Response::from_string(body.to_string())
                        .with_status_code(status)
                        .with_header(tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap())
                        .with_header(tiny_http::Header::from_bytes(&b"Cache-Control"[..], &b"no-store"[..]).unwrap());
                    let _ = req.respond(resp);
                }
            })
        })
        .collect();
    for h in hs {
        let _ = h.join();
    }
    Ok(())
}

fn respond_to(app: &app::App, req: &mut tiny_http::Request) -> (u16, serde_json::Value) {
    let url = req.url().to_string();
    if url.contains('?') {
        return (400, serde_json::json!({"error": "query_string_refused"}));
    }
    let method = req.method().as_str().to_string();
    // A claim may carry the p00l gift's sealed notes; every other body keeps the small cap.
    let max = if url == "/v1/claim" { crate::proto::MAX_CLAIM_BODY } else { crate::proto::MAX_BODY };
    if req.body_length().is_some_and(|n| n > max) {
        return (413, serde_json::json!({"error": "body_too_large"}));
    }
    let mut body = Vec::new();
    if req.as_reader().take(max as u64 + 1).read_to_end(&mut body).is_err() {
        return (400, serde_json::json!({"error": "bad_body"}));
    }
    app.handle(&method, &url, &body)
}

#[cfg(test)]
mod tests {
    #[test]
    fn log_lines_carry_no_ip_or_url() {
        let l = super::line("p00r-faucet", "evm float balance unavailable: eth_getBalance: transport: connect http://10.0.0.5:8545 refused, peer 192.168.1.20 [fe80::1]:80");
        for ip in ["10.0.0.5", "192.168.1.20", "fe80", "http://"] {
            assert!(!l.contains(ip), "{l}");
        }
        assert!(l.ends_with(" p00r-faucet: evm float balance unavailable: eth_getBalance: transport: connect <redacted> refused, peer <redacted> <redacted>"), "{l}");
        let keep = super::line("p00r-faucet", "payout sent: kind=zec txs=2 partial=float_low");
        assert!(keep.ends_with(" p00r-faucet: payout sent: kind=zec txs=2 partial=float_low"), "{keep}");
    }
}
