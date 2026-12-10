//! The command line against a stand-in of the site, with no network: a SOCKS5 stand-in (which
//! sees the onion's name, so the name is resolved by the proxy, never here) in front of a local
//! HTTP server that serves /app/config.json, a mock /rpc, and the faucet's own service
//! (p00r-faucet's `App`, mock payout backends) at /faucet/. Every request of the binary goes
//! through the stand-in; a run with no proxy makes none.

use p00r_faucet::pow::Params;
use p00r_faucet::proto::Kind;
use p00r_faucet::server::app::{App, AppConfig, BackendSpec};
use p00r_faucet::server::config::Role;
use p00r_faucet::server::invite::{Data, Store, parse_slots};
use p00r_faucet::server::ledger::Amount;
use p00r_faucet::server::payout::MockPayout;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const ONION: &str = "p00rclitestp00rclitestp00rclitestp00rclitestp00rclitest56.onion";
const ZZEC: &str = "0x6965e34ec9dcb5773213c99c280f7a7c36879315";
const PUSD: &str = "0xd30b58dfe983e65bedabd45ccd4471990200e1a5";
/// What one EVM claim pays in the stand-in: 1 tzZEC and 0.1 test ETH.
const TZZEC: u128 = 100_000_000;
const ETH: u128 = 100_000_000_000_000_000;
const ZAT: u128 = 50_000;
/// The BIP-39 test words of 32 zero bytes ("abandon" x23 "art"), and their EVM address
/// (tests/vectors/derive.json).
fn words() -> String {
    format!("{}art", "abandon ".repeat(23))
}
const EVM: &str = "0xF278cF59F82eDcf871d630F28EcC8056f25C1cdb";

struct Site {
    proxy: String,
    /// Requests that reached the site, and the hosts the proxy was asked for.
    hits: Arc<AtomicUsize>,
    hosts: Arc<Mutex<Vec<String>>>,
    evm_paid: Arc<Mutex<Vec<String>>>,
    zec_paid: Arc<Mutex<Vec<String>>>,
    codes: Vec<String>,
}

fn config() -> Value {
    json!({
        "chainId": 84532, "zzec": ZZEC, "escrow": "0x33fde0e5cca61171d6c84a02f7b9990a51900604",
        "pool": {"assets": [
            {"id": 1, "symbol": "tzZEC", "decimals": 8, "token": ZZEC},
            {"id": 2, "symbol": "pUSD", "decimals": 6, "token": PUSD},
            {"id": 3, "symbol": "pBTC", "decimals": 8, "token": "0xa73babd56aeb014326eb77cdf667d1c7a0ed4c95"},
            {"id": 4, "symbol": "pETH", "decimals": 18, "token": "0x56a5fb172403de08c986bd719e366462585aa24a"}
        ]}
    })
}

fn rpc(req: &Value, evm_paid: &Mutex<Vec<String>>) -> Value {
    let paid = |who: &str| evm_paid.lock().unwrap().iter().filter(|a| a.eq_ignore_ascii_case(who)).count() as u128;
    let result = match req["method"].as_str().unwrap_or("") {
        "eth_chainId" => json!("0x14a34"),
        "eth_getBalance" => json!(format!("0x{:x}", paid(req["params"][0].as_str().unwrap()) * ETH)),
        "eth_call" => {
            let to = req["params"][0]["to"].as_str().unwrap().to_lowercase();
            let data = req["params"][0]["data"].as_str().unwrap();
            assert!(data.starts_with("0x70a08231") && data.len() == 74, "balanceOf only: {data}");
            let who = format!("0x{}", &data[34..]);
            let v = match to.as_str() {
                ZZEC => paid(&who) * TZZEC,
                PUSD => 1_500_000,
                _ => 0,
            };
            json!(format!("0x{v:064x}"))
        }
        m => return json!({"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32601, "message": format!("{m} is not allowed")}}),
    };
    json!({"jsonrpc": "2.0", "id": req["id"], "result": result})
}

fn start(slots: &str, codes: usize) -> Site {
    // The faucet's own service, as crates/p00r-sdk-wasm's faucet tests set it up.
    let mut d = Data::default();
    let codes: Vec<String> = (0..codes).map(|_| d.issue(parse_slots(slots).unwrap(), None, 100).unwrap().0).collect();
    let cfg = AppConfig {
        faucet_id: "test-faucet".into(),
        pow: Params { m_kib: 64, t: 1, p: 1, difficulty: 4 },
        challenge_ttl: Duration::from_secs(600),
        verify_threads: 1,
        verify_queue: 8,
        max_pending: 8,
        burst: 5,
        per_hour: 60,
        ledger_path: None,
        balance_refresh: Duration::from_secs(1),
        roles: [
            ("light".to_string(), Role { zec: 1, evm: 1, ..Default::default() }),
            ("lp".to_string(), Role { zec: 10, evm: 2, ..Default::default() }),
            ("user".to_string(), Role { at_redeem: true, evm_fixed: Some([("ETH".to_string(), ETH), ("tzZEC".to_string(), TZZEC)].into()), ..Default::default() }),
        ]
        .into(),
        run_end: None,
    };
    let evm = MockPayout::new(
        Kind::Evm,
        vec![Amount { currency: "ETH".into(), value: ETH, fee_reserve: 10u128.pow(15) }, Amount { currency: "tzZEC".into(), value: TZZEC, fee_reserve: 0 }],
        1u128 << 100,
        Arc::new(|s: &str| p00r_faucet::sig::parse_address(s).is_ok()),
    );
    let zec = MockPayout::new(Kind::Zec, vec![Amount { currency: "ZEC".into(), value: ZAT, fee_reserve: 10_000 }], 1u128 << 60, Arc::new(|s: &str| s.starts_with("utest1")));
    let (evm_paid, zec_paid) = (evm.paid.clone(), zec.paid.clone());
    let backends = vec![
        BackendSpec { backend: Box::new(evm), per_key_per_day: 1, caps: vec![("ETH".into(), 10u128.pow(20)), ("tzZEC".into(), 10u128.pow(12))] },
        BackendSpec { backend: Box::new(zec), per_key_per_day: 1, caps: vec![("ZEC".into(), 10u128.pow(12))] },
    ];
    let app = App::start(cfg, [42; 32], Store::memory(d), backends);
    let t = Instant::now();
    while app.ledger().lock().unwrap().balance("ETH").is_none() || app.ledger().lock().unwrap().balance("ZEC").is_none() {
        assert!(t.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(10));
    }

    // The site: one origin, the web app's paths.
    let http = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let site_addr = http.server_addr().to_ip().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    {
        let (hits, evm_paid) = (hits.clone(), evm_paid.clone());
        std::thread::spawn(move || {
            for mut req in http.incoming_requests() {
                hits.fetch_add(1, Ordering::SeqCst);
                let mut body = vec![];
                req.as_reader().read_to_end(&mut body).unwrap();
                let method = req.method().as_str().to_string();
                let url = req.url().to_string();
                let (status, reply) = if method == "GET" && url == "/app/config.json" {
                    (200, config())
                } else if method == "POST" && url == "/rpc" {
                    (200, rpc(&serde_json::from_slice(&body).unwrap(), &evm_paid))
                } else if let Some(p) = url.strip_prefix("/faucet") {
                    app.handle(&method, p, &body)
                } else {
                    (404, json!({"error": "not_found"}))
                };
                let h = tiny_http::Header::from_bytes(&b"content-type"[..], &b"application/json"[..]).unwrap();
                let _ = req.respond(tiny_http::Response::from_string(reply.to_string()).with_status_code(status).with_header(h));
            }
        });
    }

    // The SOCKS5 stand-in: no authentication, CONNECT by name only (socks5h), to the site.
    let socks = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = format!("socks5h://{}", socks.local_addr().unwrap());
    let hosts = Arc::new(Mutex::new(vec![]));
    {
        let hosts = hosts.clone();
        std::thread::spawn(move || {
            for c in socks.incoming() {
                let Ok(c) = c else { continue };
                let hosts = hosts.clone();
                std::thread::spawn(move || socks_session(c, site_addr, &hosts));
            }
        });
    }
    Site { proxy, hits, hosts, evm_paid, zec_paid, codes }
}

fn socks_session(mut c: TcpStream, site: std::net::SocketAddr, hosts: &Mutex<Vec<String>>) {
    let mut b = [0u8; 2];
    c.read_exact(&mut b).unwrap();
    assert_eq!(b[0], 5, "SOCKS version 5");
    let mut methods = vec![0u8; b[1] as usize];
    c.read_exact(&mut methods).unwrap();
    assert!(methods.contains(&0));
    c.write_all(&[5, 0]).unwrap();
    let mut h = [0u8; 4];
    c.read_exact(&mut h).unwrap();
    assert_eq!((h[0], h[1]), (5, 1), "CONNECT");
    if h[3] != 3 {
        // An address resolved by the client: what socks5h must never send.
        hosts.lock().unwrap().push(format!("RESOLVED-LOCALLY (address type {})", h[3]));
        let _ = c.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]);
        return;
    }
    let mut n = [0u8; 1];
    c.read_exact(&mut n).unwrap();
    let mut name = vec![0u8; n[0] as usize + 2];
    c.read_exact(&mut name).unwrap();
    let host = String::from_utf8_lossy(&name[..n[0] as usize]).to_string();
    hosts.lock().unwrap().push(host.clone());
    if host != ONION {
        let _ = c.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]);
        return;
    }
    let up = TcpStream::connect(site).unwrap();
    c.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
    let (mut a, mut b2) = (c.try_clone().unwrap(), up.try_clone().unwrap());
    let t = std::thread::spawn(move || {
        let _ = std::io::copy(&mut b2, &mut a);
        let _ = a.shutdown(std::net::Shutdown::Write);
    });
    let (mut c2, mut up2) = (c, up);
    let _ = std::io::copy(&mut c2, &mut up2);
    let _ = up2.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
}

fn words_file(tag: &str, mode: u32) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("p00r-cli-site-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("words");
    std::fs::write(&f, format!("{}\n", words())).unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
    f
}

fn p00r(site: &Site, args: &[&str]) -> (bool, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_p00r"))
        .args(["--base", &format!("http://{ONION}"), "--proxy", &site.proxy])
        .args(args)
        .env_remove("P00R_BASE")
        .env_remove("P00R_PROXY")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (o.status.success(), String::from_utf8_lossy(&o.stdout).into(), String::from_utf8_lossy(&o.stderr).into())
}

fn only_the_onion(site: &Site) {
    let h = site.hosts.lock().unwrap();
    assert!(!h.is_empty());
    assert!(h.iter().all(|x| x == ONION), "the proxy was asked for {h:?}");
}

#[test]
fn faucet_claim_with_a_worker_code_through_the_proxy() {
    let site = start("light=1", 1);
    let f = words_file("claim", 0o600);
    // Pasted from a chat on a phone: capitals, a zero-width space, the link around it.
    let code = site.codes[0].to_uppercase().replacen("-", "-\u{200B}", 1);
    let pasted = format!("here: http://{ONION}/app/#r={code} thanks");
    let (ok, out, err) = p00r(&site, &["faucet", "claim", &pasted, "--words-file", f.to_str().unwrap(), "--json"]);
    assert!(ok, "stdout {out}\nstderr {err}");
    let v: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["role"], "light");
    assert_eq!(v["paidAtRedeem"], false);
    assert_eq!(v["tzZEC"], TZZEC.to_string());
    assert_eq!(v["eth"], ETH.to_string());
    assert_eq!(v["zecZat"], ZAT.to_string());
    assert_eq!(*site.evm_paid.lock().unwrap(), vec![EVM.to_string()]);
    let zec = site.zec_paid.lock().unwrap().clone();
    assert_eq!(zec.len(), 1);
    assert!(zec[0].starts_with("utest1sncndplmjvr6mfwtle"), "the words' shielded address: {zec:?}");
    only_the_onion(&site);

    // The code is spent: a second run is refused in the tab's words.
    let (ok, _, err) = p00r(&site, &["faucet", "claim", &site.codes[0], "--words-file", f.to_str().unwrap()]);
    assert!(!ok);
    assert!(err.contains("each code pays once"), "{err}");

    // The balance after it, from the words.
    let (ok, out, err) = p00r(&site, &["balance", "--words-file", f.to_str().unwrap(), "--json"]);
    assert!(ok, "{err}");
    let v: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["address"], EVM);
    assert_eq!(v["balances"], json!({"ETH": "0.1", "tzZEC": "1", "pUSD": "1.5", "pBTC": "0", "pETH": "0"}));
}

#[test]
fn faucet_claim_paid_at_redemption_and_no_zec() {
    let site = start("user=1", 1);
    let f = words_file("user", 0o600);
    let (ok, out, err) = p00r(&site, &["faucet", "claim", &site.codes[0], "--words-file", f.to_str().unwrap(), "--json"]);
    assert!(ok, "stdout {out}\nstderr {err}");
    let v: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!((v["role"].as_str(), v["paidAtRedeem"].as_bool()), (Some("user"), Some(true)));
    assert!(site.zec_paid.lock().unwrap().is_empty());
    // A worker code with --no-zec: the EVM side only.
    let site = start("light=1", 1);
    let (ok, out, err) = p00r(&site, &["faucet", "claim", &site.codes[0], "--words-file", f.to_str().unwrap(), "--no-zec", "--json"]);
    assert!(ok, "{err}");
    assert_eq!(serde_json::from_str::<Value>(out.trim()).unwrap()["zecSkipped"], "not asked (--no-zec)");
    assert!(site.zec_paid.lock().unwrap().is_empty());
}

#[test]
fn no_proxy_no_request() {
    let site = start("light=1", 1);
    let f = words_file("noproxy", 0o600);
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    for proxy in [format!("socks5h://127.0.0.1:{port}"), format!("socks5://{}", site.proxy.trim_start_matches("socks5h://")), "http://127.0.0.1:8118".into()] {
        let o = Command::new(env!("CARGO_BIN_EXE_p00r"))
            .args(["--base", &format!("http://{ONION}"), "--proxy", &proxy, "balance", "--address", EVM])
            .output()
            .unwrap();
        assert!(!o.status.success(), "{proxy}");
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains("socks5h") || err.contains("no SOCKS proxy"), "{proxy}: {err}");
    }
    assert_eq!(site.hits.load(Ordering::SeqCst), 0, "no request reached the site");
    assert!(site.hosts.lock().unwrap().is_empty());
    // A words file others can read is refused before anything is sent.
    let loose = words_file("loose", 0o644);
    let (ok, _, err) = p00r(&site, &["balance", "--words-file", loose.to_str().unwrap()]);
    assert!(!ok && err.contains("chmod 600"), "{err}");
    let _ = f;
    assert_eq!(site.hits.load(Ordering::SeqCst), 0);
}

#[test]
fn words_restore_and_new() {
    let site = start("light=1", 0);
    let f = words_file("restore", 0o600);
    let (ok, out, err) = p00r(&site, &["words", "restore", "--words-file", f.to_str().unwrap(), "--json"]);
    assert!(ok, "{err}");
    let v: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["evm"], EVM);
    assert!(v.get("words").is_none(), "the words only with --show-words");
    assert!(!out.contains("abandon"));
    // Words on the command line are refused.
    let (ok, _, err) = p00r(&site, &["words", "restore", "abandon", "art"]);
    assert!(!ok && err.contains("never taken from the command line"), "{err}");
    let (ok, _, err) = p00r(&site, &["--words", "abandon"]);
    assert!(!ok && err.contains("never taken from the command line"), "{err}");
    // New words only with --show.
    let (ok, _, err) = p00r(&site, &["words", "new"]);
    assert!(!ok && err.contains("--show"), "{err}");
    let (ok, out, _) = p00r(&site, &["words", "new", "--show", "--json"]);
    assert!(ok);
    let v: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["words"].as_str().unwrap().split(' ').count(), 24);
    // None of it touched the network.
    assert_eq!(site.hits.load(Ordering::SeqCst), 0);
}
