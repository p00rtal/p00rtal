//! `p00r name show` and `p00r name claim` against the fixed p00rnames contracts on a local anvil
//! (LOCAL TESTING; ignored by default: it needs `anvil`, `cast` and the names artifacts from
//! `FOUNDRY_PROFILE=names forge build`, or NAMES_ARTIFACTS pointing at them). The binary talks to a
//! stand-in of the site through a SOCKS5 stand-in, as tests/site.rs: /app/config.json names the
//! registry, /rpc is the anvil (chain id 84532, a plain local chain, no fork), and the intent
//! endpoint is a stand-in of the house executor that signs the gate's voucher with the test
//! words' index-0 key (the registry's gate here) and sends `claim` with `cast`. The registry
//! itself checks the owner key's `Claim` signature, the nonce (audit N-01: exactly the record's
//! next) and the voucher (N-05: at most 900 s). Then `name show` reads the record back, with the
//! generation (N-04), and a second claim is refused before anything is signed.
//!
//! `p00r pay NAME` is not run here: past the resolver it proves a p00l transfer, which needs the
//! P2 verifier compiled and deployed (via-IR, about 8.5 GB). Its name step (the resolver's answer
//! against the chain's record) is unit-tested in src/name.rs.
//!
//! `cargo test --locked --test names -- --ignored`

use p00r_sdk::key::DigestSigner;
use p00r_sdk::{Address, B256};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const ONION: &str = "p00rclitestp00rclitestp00rclitestp00rclitestp00rclitest56.onion";
const CHAIN: u64 = 84532;
const DEV0: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
const CODE: &str = "p00r-0123456789abcdef0123456789abcdef";

fn words() -> String {
    format!("{}art", "abandon ".repeat(23))
}

struct Anvil(Child);
impl Drop for Anvil {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn cast(args: &[&str]) -> String {
    let o = Command::new("cast").args(args).env("NO_PROXY", "127.0.0.1,localhost").output().expect("cast on PATH");
    assert!(o.status.success(), "cast {args:?}: {}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

fn artifact(dir: &str, file: &str, name: &str) -> String {
    let p = format!("{dir}/{file}/{name}.json");
    let v: Value = serde_json::from_slice(&std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e} (FOUNDRY_PROFILE=names forge build)"))).unwrap();
    v["bytecode"]["object"].as_str().unwrap().to_string()
}

/// Deploys `code` with the ABI-encoded constructor arguments `args` (0x… or empty) from dev 0.
fn deploy(url: &str, code: &str, args: &str) -> String {
    let init = format!("{code}{}", args.trim_start_matches("0x"));
    let r: Value = serde_json::from_str(&cast(&["send", "--rpc-url", url, "--unlocked", "--from", DEV0, "--json", "--create", &init])).unwrap();
    assert_eq!(r["status"], "0x1", "{r}");
    r["contractAddress"].as_str().unwrap().to_string()
}

/// One HTTP/1.1 POST to the anvil, with no proxy: the stand-in's /rpc.
fn post(addr: std::net::SocketAddr, body: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).unwrap();
    write!(s, "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
    s.write_all(body).unwrap();
    let mut out = vec![];
    s.read_to_end(&mut out).unwrap();
    let i = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    out[i..].to_vec()
}

struct Exec {
    url: String,
    registry: String,
    /// Intent id -> (state, tx or reason).
    done: Mutex<Vec<(String, String, String)>>,
    bodies: Mutex<Vec<Value>>,
}

impl Exec {
    /// The house executor's part, as crates/p00r-worker/src/names.rs does it: the gate's voucher
    /// (900 s from the chain's time) and the registry call; the chain decides.
    fn claim(&self, body: &Value) -> (String, String) {
        let m = &body["message"];
        let s = |k: &str| m[k].as_str().unwrap().to_string();
        let label = s("label");
        let lh = p00r_sdk::names::labelhash(&label).unwrap();
        let owner: Address = s("owner").parse().unwrap();
        // The endpoint's tag is an HMAC of the code's hash (names::invite_tag); any 32 bytes do here.
        let tag = B256::from(<[u8; 32]>::from(<sha2::Sha256 as sha2::Digest>::digest(body["code"].as_str().unwrap().as_bytes())));
        let ts = cast(&["block", "latest", "--field", "timestamp", "--rpc-url", &self.url]);
        let now = ts.strip_prefix("0x").map(|h| u64::from_str_radix(h, 16).unwrap()).unwrap_or_else(|| ts.parse().unwrap());
        let vd = now + 900;
        let reg: Address = self.registry.parse().unwrap();
        let gate = p00r_sdk_wasm::seed::evm_signer_at(&words(), 0).unwrap();
        let vsig = gate.sign_digest(p00r_sdk::names::Names::new(CHAIN, reg).voucher_digest(lh, owner, tag, false, vd)).unwrap();
        let data = cast(&[
            "calldata",
            "claim(string,address,(bytes32,bytes,bytes,address),(uint32,uint64,bytes),(bytes32,bool,uint64,bytes))",
            &label,
            &s("owner"),
            &format!("({},{},{},{})", s("p00lAddrHash"), s("zcashShielded"), s("resolverRef"), s("evmOptIn")),
            &format!("({},{},{})", s("nonce"), s("deadline"), body["sig"].as_str().unwrap()),
            &format!("({tag},false,{vd},{})", vsig.to_hex()),
        ]);
        let o = Command::new("cast").args(["send", "--rpc-url", &self.url, "--unlocked", "--from", DEV0, "--json", &self.registry, &data]).output().unwrap();
        if !o.status.success() {
            return ("refused".into(), String::from_utf8_lossy(&o.stderr).chars().take(200).collect());
        }
        let r: Value = serde_json::from_slice(&o.stdout).unwrap();
        if r["status"] == "0x1" { ("mined".into(), r["transactionHash"].as_str().unwrap().into()) } else { ("refused".into(), "reverted".into()) }
    }
}

fn start_site(anvil: std::net::SocketAddr, cfg: Value, exec: Arc<Exec>) -> String {
    let http = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let site_addr = http.server_addr().to_ip().unwrap();
    std::thread::spawn(move || {
        for mut req in http.incoming_requests() {
            let mut body = vec![];
            req.as_reader().read_to_end(&mut body).unwrap();
            let (method, url) = (req.method().as_str().to_string(), req.url().to_string());
            let (status, reply): (u16, Vec<u8>) = if method == "GET" && url == "/app/config.json" {
                (200, cfg.to_string().into_bytes())
            } else if method == "POST" && url == "/rpc" {
                (200, post(anvil, &body))
            } else if method == "POST" && url == "/intent/v1/intent" {
                let v: Value = serde_json::from_slice(&body).unwrap();
                exec.bodies.lock().unwrap().push(v.clone());
                assert_eq!((v["kind"].as_str(), v["op"].as_str()), (Some("name"), Some("claim")));
                let (state, x) = exec.claim(&v);
                let mut d = exec.done.lock().unwrap();
                let id = format!("n{}", d.len());
                d.push((id.clone(), state, x));
                (202, json!({"id": id}).to_string().into_bytes())
            } else if let Some(id) = url.strip_prefix("/intent/v1/intent/") {
                let d = exec.done.lock().unwrap();
                match d.iter().find(|e| e.0 == id) {
                    Some((_, st, x)) if st == "mined" => (200, json!({"state": "mined", "tx": x}).to_string().into_bytes()),
                    Some((_, _, x)) => (200, json!({"state": "refused", "reason": x}).to_string().into_bytes()),
                    None => (404, b"{}".to_vec()),
                }
            } else {
                (404, json!({"error": "not_found"}).to_string().into_bytes())
            };
            let h = tiny_http::Header::from_bytes(&b"content-type"[..], &b"application/json"[..]).unwrap();
            let _ = req.respond(tiny_http::Response::from_data(reply).with_status_code(status).with_header(h));
        }
    });
    let socks = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = format!("socks5h://{}", socks.local_addr().unwrap());
    std::thread::spawn(move || {
        for c in socks.incoming() {
            let Ok(c) = c else { continue };
            std::thread::spawn(move || socks_session(c, site_addr));
        }
    });
    proxy
}

fn socks_session(mut c: TcpStream, site: std::net::SocketAddr) {
    let mut b = [0u8; 2];
    // A connection closed before its greeting (the client's idle pool): nothing to serve.
    if c.read_exact(&mut b).is_err() {
        return;
    }
    let mut methods = vec![0u8; b[1] as usize];
    c.read_exact(&mut methods).unwrap();
    c.write_all(&[5, 0]).unwrap();
    let mut h = [0u8; 4];
    c.read_exact(&mut h).unwrap();
    assert_eq!((h[0], h[1], h[3]), (5, 1, 3), "CONNECT by name (socks5h)");
    let mut n = [0u8; 1];
    c.read_exact(&mut n).unwrap();
    let mut name = vec![0u8; n[0] as usize + 2];
    c.read_exact(&mut name).unwrap();
    assert_eq!(String::from_utf8_lossy(&name[..n[0] as usize]), ONION, "only the onion");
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

fn words_file() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("p00r-cli-names-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("words");
    std::fs::write(&f, format!("{}\n", words())).unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    f
}

fn p00r(proxy: &str, args: &[&str]) -> (bool, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_p00r"))
        .args(["--base", &format!("http://{ONION}"), "--proxy", proxy])
        .args(args)
        .env_remove("P00R_BASE")
        .env_remove("P00R_PROXY")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (o.status.success(), String::from_utf8_lossy(&o.stdout).into(), String::from_utf8_lossy(&o.stderr).into())
}

#[test]
#[ignore = "needs anvil + cast and the names artifacts; cargo test --test names -- --ignored"]
fn name_show_and_claim_against_the_fixed_registry_on_anvil() {
    let root = format!("{}/../..", env!("CARGO_MANIFEST_DIR"));
    let arts = std::env::var("NAMES_ARTIFACTS").unwrap_or_else(|_| format!("{root}/contracts/out/names-build"));
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let url = format!("http://127.0.0.1:{port}");
    let _anvil = Anvil(
        Command::new("anvil")
            .args(["--port", &port.to_string(), "--silent", "--chain-id", &CHAIN.to_string(), "--prune-history", "200"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("anvil on PATH"),
    );
    let t0 = Instant::now();
    while Command::new("cast").args(["chain-id", "--rpc-url", &url]).output().map(|o| !o.status.success()).unwrap_or(true) {
        assert!(t0.elapsed() < Duration::from_secs(30), "anvil didn't start");
        std::thread::sleep(Duration::from_millis(200));
    }

    // The 84532 deploy's shape (infra/names-84532): gate = the words' index-0 key (the executor
    // stand-in's), an ENS stand-in, 90 days of sunrise, the four endings, a reserved label.
    let gate = p00r_sdk_wasm::seed::evm_signer_at(&words(), 0).unwrap().address();
    let keys = deploy(&url, &artifact(&arts, "P00lKeyRegistry.sol", "P00lKeyRegistry"), "");
    let ens = deploy(&url, &artifact(&arts, "EnsOwnerSource.sol", "EnsOwnerStandIn"), &cast(&["abi-encode", "f(bytes32[],address[])", "[]", "[]"]));
    let reg = deploy(
        &url,
        &artifact(&arts, "P00rNameRegistry.sol", "P00rNameRegistry"),
        &cast(&["abi-encode", "f(address,address,address,address,uint64,string[],string[])", &keys, &gate.to_string(), "0x0000000000000000000000000000000000000000", &ens, "90", "[p00r,poor,pobre,pauvre]", "[p00rtal]"]),
    );

    // The owner's short p00l address published, as the app's `keyreg` intent does.
    let secret = p00r_cli::secret::Secret::new(words());
    let d = p00r_cli::words::derive(&secret).unwrap();
    let f = p00r_pool_wasm::registry_fields(&p00r_pool_wasm::pool_address(&d.p00l).unwrap());
    let fs = |k: &str| f[k].as_str().unwrap().to_string();
    cast(&["send", "--rpc-url", &url, "--unlocked", "--from", DEV0, &keys, "publish(bytes32,bytes32,bytes32,bytes)", &fs("pk"), &fs("kpk"), &fs("ekHash"), &fs("ek")]);

    let cfg = json!({
        "chainId": CHAIN, "zzec": "0x6965e34ec9dcb5773213c99c280f7a7c36879315",
        "names": {"registry": reg, "endings": ["p00r", "poor", "pobre", "pauvre"]},
        "pool": {"assets": []}
    });
    let exec = Arc::new(Exec { url: url.clone(), registry: reg.clone(), done: Mutex::new(vec![]), bodies: Mutex::new(vec![]) });
    let anvil_addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let proxy = start_site(anvil_addr, cfg, exec.clone());

    let (ok, out, err) = p00r(&proxy, &["name", "show", "alice.pobre", "--json"]);
    assert!(ok, "{err}");
    let v: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["claimed"], json!(false), "{v}");

    let wf = words_file();
    let (ok, out, err) = p00r(&proxy, &["name", "claim", "alice", "--code", CODE, "--words-file", wf.to_str().unwrap(), "--json"]);
    assert!(ok, "claim: {out} {err}");
    let owner = p00r_sdk_wasm::seed::evm_signer_at(&words(), 2).unwrap().address();
    let c: Value = serde_json::from_str(out.lines().last().unwrap()).unwrap();
    assert_eq!(c["claim"]["owner"].as_str().unwrap().to_lowercase(), owner.to_string().to_lowercase());
    // The body the endpoint received: the next nonce, the code beside the signed message.
    let b = exec.bodies.lock().unwrap()[0].clone();
    assert_eq!((b["message"]["nonce"].as_str(), b["code"].as_str()), (Some("1"), Some(CODE)));

    // Any ending reads the same record; the generation is the first claim's.
    for n in ["alice.p00r", "alice.pauvre"] {
        let (ok, out, err) = p00r(&proxy, &["name", "show", n, "--json"]);
        assert!(ok, "{err}");
        let v: Value = serde_json::from_str(out.trim()).unwrap();
        assert_eq!((v["claimed"].as_bool(), v["active"].as_bool(), v["nonce"].as_u64(), v["generation"].as_u64()), (Some(true), Some(true), Some(1), Some(1)), "{v}");
        assert_eq!(v["owner"].as_str().unwrap().to_lowercase(), owner.to_string().to_lowercase());
        assert_eq!(v["p00lAddrHash"].as_str().unwrap().to_lowercase(), fs("addrHash").to_lowercase());
    }

    let (ok, out, err) = p00r(&proxy, &["name", "show", "alice.poor"]);
    assert!(ok && out.lines().any(|l| l.split_whitespace().collect::<Vec<_>>() == ["generation", "1"]), "{out} {err}");

    // Taken: refused before anything is signed or sent.
    let (ok, _, err) = p00r(&proxy, &["name", "claim", "alice", "--code", CODE, "--words-file", wf.to_str().unwrap()]);
    assert!(!ok && err.contains("taken"), "{err}");
    assert_eq!(exec.bodies.lock().unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(wf.parent().unwrap());
}
