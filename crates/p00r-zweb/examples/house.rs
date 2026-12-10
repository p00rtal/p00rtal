//! The local test's house wallet and command-line check (roadmap W2, W3; web/app/run-zc.sh).
//! Local testing, unaudited. Native only. It uses the same code as the tab: `p00r_zweb::scan`
//! over the `/zc/` bridge, and `build_unproven` / `prove_and_sign` for payments.
//!
//! ```text
//! house ua      <mnemonic file>                                   the account's UA (utest1…)
//! house scan    <mnemonic file> <bridge> [first chunk]            balance and notes, timed (JSON)
//! house pay     <mnemonic file> <bridge> <to UA> <zat> [binding]  pays from one note; prints the txid
//! house lpcheck <mnemonic file> <zebrad RPC> <txid> <binding> <opening>
//!                                     the LP's checks on a mined payment: trial decryption with
//!                                     this key, the fill memo, and the memo rule with the opening
//! ```
//!
//! `<bridge>` is `http://127.0.0.1:PORT` (the bridge or the web app's server, which forwards
//! `/zc/`). The mnemonic is read from the file and never printed. Plain HTTP over loopback.

use orchard::keys::{FullViewingKey, PreparedIncomingViewingKey, Scope};
use p00r_zweb::scan::{Scanner, hex, unhex};
use p00r_zweb::*;
use rand::{SeedableRng, rngs::{StdRng, SysRng}};
use std::io::{Read, Write};
use std::time::Instant;

fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("house: {msg}");
    std::process::exit(1)
}

/// One HTTP/1.1 request over loopback; (status, body).
fn http(method: &str, url: &str, ctype: &str, body: &[u8]) -> (u16, Vec<u8>) {
    let rest = url.strip_prefix("http://").unwrap_or_else(|| die("only http:// on loopback"));
    let (host, path) = rest.split_once('/').map(|(h, p)| (h, format!("/{p}"))).unwrap_or((rest, "/".into()));
    let mut s = std::net::TcpStream::connect(host).unwrap_or_else(|e| die(format!("{host}: {e}")));
    let head = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n\r\n", body.len());
    s.write_all(head.as_bytes()).and_then(|_| s.write_all(body)).unwrap_or_else(|e| die(e));
    let mut raw = vec![];
    s.read_to_end(&mut raw).unwrap_or_else(|e| die(e));
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or_else(|| die("no HTTP header end"));
    let head = String::from_utf8_lossy(&raw[..split]).to_lowercase();
    let status = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    let mut b = raw[split + 4..].to_vec();
    if head.contains("transfer-encoding: chunked") {
        let (mut out, mut r) = (vec![], &b[..]);
        loop {
            let line_end = r.windows(2).position(|w| w == b"\r\n").unwrap_or_else(|| die("bad chunked body"));
            let n = usize::from_str_radix(String::from_utf8_lossy(&r[..line_end]).trim(), 16).unwrap_or_else(|_| die("bad chunk size"));
            r = &r[line_end + 2..];
            if n == 0 {
                break;
            }
            out.extend_from_slice(&r[..n]);
            r = &r[n + 2..];
        }
        b = out;
    }
    (status, b)
}

fn get(url: &str) -> Vec<u8> {
    let (st, b) = http("GET", url, "text/plain", &[]);
    if st != 200 {
        die(format!("GET {url}: {st} {}", String::from_utf8_lossy(&b)));
    }
    b
}

/// A number or string field of a flat JSON object (our own bridge's and zebrad's answers).
fn field(json: &str, key: &str) -> Option<String> {
    let i = json.find(&format!("\"{key}\":"))? + key.len() + 3;
    let r = json[i..].trim_start();
    if let Some(s) = r.strip_prefix('"') {
        return Some(s[..s.find('"')?].to_string());
    }
    Some(r[..r.find([',', '}']).unwrap_or(r.len())].trim().to_string())
}

fn seed(path: &str) -> [u8; 64] {
    let phrase = std::fs::read_to_string(path).unwrap_or_else(|e| die(format!("{path}: {e}")));
    let m = bip0039::Mnemonic::<bip0039::English>::from_phrase(phrase.split_whitespace().collect::<Vec<_>>().join(" ")).unwrap_or_else(|e| die(format!("mnemonic: {e:?}")));
    m.to_seed("")
}

/// Scans from chunk `first` (or 0) to the tip. Returns the tip.
fn sync(sc: &mut Scanner, bridge: &str, first: u64, out: &mut Vec<String>) -> u64 {
    let info = String::from_utf8(get(&format!("{bridge}/zc/v1/info"))).unwrap();
    let tip: u64 = field(&info, "tip").and_then(|v| v.parse().ok()).unwrap_or_else(|| die("info: tip"));
    let c: u64 = field(&info, "chunk").and_then(|v| v.parse().ok()).unwrap_or_else(|| die("info: chunk"));
    if sc.next_height().is_none() {
        let t = String::from_utf8(get(&format!("{bridge}/zc/v1/tree/{first}"))).unwrap();
        let h: i64 = field(&t, "height").and_then(|v| v.parse().ok()).unwrap_or(-1);
        sc.start(h, &field(&t, "ironwoodTree").unwrap_or_default()).unwrap_or_else(|e| die(e));
    }
    let t0 = Instant::now();
    let (mut blocks, mut bytes, mut actions, mut roots) = (0u64, 0usize, 0u64, 0u32);
    let mut k = sc.next_height().unwrap() as u64 / c;
    while k * c <= tip {
        let data = get(&format!("{bridge}/zc/v1/blocks/{k}"));
        bytes += data.len();
        let st = sc.scan_chunk(&data).unwrap_or_else(|e| die(e));
        blocks += st.blocks as u64;
        actions += st.ironwood_actions as u64;
        // At a chunk's end, the light server's own tree state there must give our root.
        if (st.last as u64 + 1) % c == 0 && (k + 1) * c - 1 <= tip {
            let t = String::from_utf8(get(&format!("{bridge}/zc/v1/tree/{}", k + 1))).unwrap();
            if !sc.check_root(st.last as i64, &field(&t, "ironwoodTree").unwrap_or_default()).unwrap_or_else(|e| die(e)) {
                die(format!("our Ironwood root after {} is not the light server's", st.last));
            }
            roots += 1;
        }
        k += 1;
    }
    let s = t0.elapsed().as_secs_f64();
    out.push(format!(
        "\"scan\":{{\"blocks\":{blocks},\"ironwood_actions\":{actions},\"bytes\":{bytes},\"seconds\":{s:.3},\"ms_per_1000_blocks\":{:.1},\"roots_checked\":{roots}}}",
        if blocks > 0 { s * 1e6 / blocks as f64 } else { 0.0 }
    ));
    tip
}

fn state(sc: &Scanner) -> String {
    let b = sc.balance(1);
    let notes: Vec<String> = sc.notes.iter().map(|n| format!("{{\"height\":{},\"value\":{},\"change\":{},\"spent\":{}}}", n.height, n.value, n.internal, n.spent.map_or("null".into(), |h| h.to_string()))).collect();
    format!("\"scanned\":{},\"total\":{},\"spendable\":{},\"unspent\":{},\"notes\":[{}]", sc.scanned().map_or(-1, |h| h as i64), b.total, b.spendable, b.notes, notes.join(","))
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| a.get(i).cloned().unwrap_or_else(|| die("see the usage at the top of examples/house.rs"));
    let cmd = arg(0);
    let seed = seed(&arg(1));
    let sk = spending_key(&seed, 0).unwrap_or_else(|e| die(e));
    let fvk = FullViewingKey::from(&sk);
    match cmd.as_str() {
        "ua" => println!("{}", scan::unified_address(&fvk)),
        "scan" => {
            let mut sc = Scanner::new(fvk);
            let mut out = vec![];
            sync(&mut sc, &arg(2), a.get(3).and_then(|v| v.parse().ok()).unwrap_or(0), &mut out);
            out.push(state(&sc));
            println!("{{{}}}", out.join(","));
        }
        "pay" => {
            let mut sc = Scanner::new(fvk);
            let bridge = arg(2);
            let to = scan::ironwood_receiver(&arg(3)).unwrap_or_else(|e| die(e));
            let amount: u64 = arg(4).parse().unwrap_or_else(|_| die("amount in zat"));
            let binding: [u8; 32] = a.get(5).map(|h| unhex(h).ok().and_then(|v| v.try_into().ok()).unwrap_or_else(|| die("binding: 32 bytes hex"))).unwrap_or([0; 32]);
            let mut out = vec![];
            let tip = sync(&mut sc, &bridge, 0, &mut out) as u32;
            let fee = fee(ACTIONS).unwrap();
            // Coinbase notes: 1 deep is enough for consensus (shielded coinbase has no maturity).
            let (_, sp, anchor) = sc.pick(amount + fee, 1).unwrap_or_else(|| die(format!("no single note of {} zat; {}", amount + fee, state(&sc))));
            let mut rng = StdRng::try_from_rng(&mut SysRng).unwrap();
            let t = Instant::now();
            let pk = proving_key();
            let key_s = t.elapsed().as_secs_f64();
            let req = Request { to, amount, memo: p00r_memo::fill_memo(&binding), target_height: tip + 1, expiry: tip + 41 };
            let u = build_unproven(&sk, sp, anchor, &req, &mut rng).unwrap_or_else(|e| die(e));
            let p = prove_and_sign(&pk, u, &mut rng).unwrap_or_else(|e| die(e));
            let (st, body) = http("POST", &format!("{bridge}/zc/v1/send"), "application/octet-stream", &p.raw);
            let body = String::from_utf8_lossy(&body).to_string();
            if st != 200 || field(&body, "code").as_deref() != Some("0") {
                die(format!("send: {st} {body}"));
            }
            out.push(format!("\"txid\":\"{}\",\"fee\":{},\"tx_bytes\":{},\"key_s\":{key_s:.1},\"prove_s\":{:.1},\"send\":{body}", p.txid, p.fee, p.raw.len(), t.elapsed().as_secs_f64() - key_s));
            println!("{{{}}}", out.join(","));
        }
        "lpcheck" => {
            let rpc = arg(2);
            let txid = arg(3);
            let binding: [u8; 32] = unhex(&arg(4)).ok().and_then(|v| v.try_into().ok()).unwrap_or_else(|| die("binding: 32 bytes hex"));
            let opening = p00r_memo::Opening(unhex(&arg(5)).ok().and_then(|v| v.try_into().ok()).unwrap_or_else(|| die("opening: pk_d ‖ esk hex")));
            let req = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getrawtransaction\",\"params\":[\"{txid}\",1]}}");
            let (_, body) = http("POST", &rpc, "application/json", req.as_bytes());
            let body = String::from_utf8_lossy(&body).to_string();
            let raw = unhex(&field(&body, "hex").unwrap_or_else(|| die(format!("getrawtransaction: {body}")))).unwrap_or_else(|e| die(e));
            let height = field(&body, "height").unwrap_or_else(|| "mempool".into());
            let tx = zcash_primitives::transaction::Transaction::read(&raw[..], branch(1000)).unwrap_or_else(|e| die(format!("parse: {e}")));
            let b = tx.ironwood_bundle().unwrap_or_else(|| die("no Ironwood bundle"));
            let ivk = PreparedIncomingViewingKey::new(&fvk.to_ivk(Scope::External));
            let mut found = vec![];
            for (i, act) in b.actions().iter().enumerate() {
                let d = orchard::note_encryption::IronwoodDomain::for_action(act);
                if let Some((n, _, memo)) = zcash_note_encryption::try_note_decryption(&d, &ivk, act) {
                    let memo_ok = p00r_memo::parse_fill_memo(&memo).ok() == Some(binding);
                    let rule = p00r_memo::check_memo_binding(&p00r_memo::ActionFields::from(act), &opening, &binding).is_ok();
                    found.push(format!("{{\"action\":{i},\"value\":{},\"fill_memo\":{memo_ok},\"memo_rule\":{rule}}}", n.value().inner()));
                }
            }
            println!("{{\"txid\":\"{txid}\",\"height\":\"{height}\",\"bytes\":{},\"actions\":{},\"value_balance\":{},\"received\":[{}]}}", raw.len(), b.actions().len(), i64::from(*b.value_balance()), found.join(","));
            let _ = hex(&[]);
        }
        _ => die("ua | scan | pay | lpcheck"),
    }
}
