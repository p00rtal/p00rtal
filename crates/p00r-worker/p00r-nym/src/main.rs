//! `p00r-nym socks5`: an ephemeral Nym mixnet client with a local SOCKS5 listener, for
//! p00r-worker's sends (src/privacy.rs in the worker starts it on demand and stops it after).
//!
//! - Keys are ephemeral and in memory (`MixnetClientBuilder::new_ephemeral`): nothing is
//!   written to disk, and each start is a new mixnet identity.
//! - The exit (network requester) is discovered from the Nym directory, weighted by
//!   performance, unless `NYM_REQUESTER` names one.
//! - It listens on 127.0.0.1 on a free port, prints `ready 127.0.0.1:<port>` on stdout once
//!   connected (or `error <reason>`), and exits when stdin closes (its parent is gone or done)
//!   or on SIGTERM/SIGINT.
//! - It prints nothing else: no hosts, IPs or gateway names (nym-sdk logs go nowhere; there's
//!   no tracing subscriber).
//!
//! The mixnet is free and needs no credentials today (Nym docs, 2026-11-19). An idle client
//! sends ~100 KB/s of cover traffic, which is why the worker runs this only while sending.

use nym_sdk::mixnet::{NetworkRequesterSelector, Socks5MixnetClient};
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use tokio::io::AsyncReadExt;

fn say(line: &str) {
    let mut o = std::io::stdout().lock();
    let _ = writeln!(o, "{line}");
    let _ = o.flush();
}

/// Error text without anything that looks like an address (hosts, IPs, Nym addresses).
fn clean(e: &str) -> String {
    e.split_whitespace()
        .map(|w| if w.contains("://") || w.chars().filter(|c| *c == '.' || *c == ':').count() >= 2 || w.len() > 40 { "<redacted>" } else { w })
        .collect::<Vec<_>>()
        .join(" ")
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) != Some("socks5") {
        eprintln!("usage: p00r-nym socks5   (started by p00r-worker; see its privacy docs)");
        std::process::exit(2);
    }
    // A free loopback port (a tiny race with other processes; nym-sdk binds it right after).
    let port = match TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).and_then(|l| l.local_addr()) {
        Ok(a) => a.port(),
        Err(e) => {
            say(&format!("error no free port: {e}"));
            std::process::exit(1);
        }
    };
    let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let sel = match std::env::var("NYM_REQUESTER").ok().filter(|s| !s.is_empty()) {
        Some(a) => match NetworkRequesterSelector::exact(&a) {
            Ok(s) => s,
            Err(_) => {
                say("error NYM_REQUESTER is not a Nym address");
                std::process::exit(1);
            }
        },
        None => NetworkRequesterSelector::any(),
    };
    let client = match Socks5MixnetClient::connect_with(sel, Some(bind)).await {
        Ok(c) => c,
        Err(e) => {
            say(&format!("error {}", clean(&e.to_string())));
            std::process::exit(1);
        }
    };
    // connect_with can return before the SOCKS5 listener accepts: wait until it does.
    let mut up = false;
    for _ in 0..300 {
        if tokio::net::TcpStream::connect(bind).await.is_ok() {
            up = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    if !up {
        say("error the SOCKS5 listener did not come up");
        client.disconnect().await;
        std::process::exit(1);
    }
    say(&format!("ready {bind}"));
    let mut stdin = tokio::io::stdin();
    let mut buf = [0u8; 64];
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    loop {
        tokio::select! {
            r = stdin.read(&mut buf) => if matches!(r, Ok(0) | Err(_)) { break },
            _ = tokio::signal::ctrl_c() => break,
            _ = async { match term.as_mut() { Some(t) => { t.recv().await; } None => std::future::pending::<()>().await } } => break,
        }
    }
    client.disconnect().await;
}
