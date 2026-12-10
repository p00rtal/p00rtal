//! Embedded Tor (feature `tor`, opt-in; the `p00r` command line turns it on by default): a client
//! that finds no Tor on this machine starts its own, so a tester needs no Tor install.
//! **Stage: private testnet. Unaudited.**
//!
//! The same approach and pinned versions as the worker's `privacy` feature
//! (crates/p00r-worker/src/privacy.rs: Arti `=0.48.0`, tokio `=1.54.1`), reduced to what a client
//! needs: one **local SOCKS5 bridge** (127.0.0.1, a random port, a random username and password
//! per process, so another local user can't borrow it) on one small tokio runtime, in front of an
//! Arti client with onion-service support. The blocking [`super::transport::SocksHttp`] does not
//! change: it is given the bridge's `socks5h://user:pass@127.0.0.1:port` URL like any proxy.
//!
//! - **Every connection goes through Tor**, the site's onion included. There is no direct route
//!   in this module (unlike the worker, not even for loopback or LAN targets): if Tor is not up,
//!   the connection is refused.
//! - Arti bootstraps in the background as soon as the bridge starts; the first connection waits
//!   for it (2-10 s with a warm cache in its directory, longer the first time).
//! - After a failed bootstrap, connections are refused for 30 s, then it is tried again.

use arti_client::config::{BoolOrAuto, TorClientConfigBuilder};
use arti_client::{StreamPrefs, TorAddr, TorClient};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type Tor = TorClient<tor_rtcompat::PreferredRuntime>;

/// How long connections are refused after a failed bootstrap.
const RETRY_AFTER: Duration = Duration::from_secs(30);

/// A running embedded Tor: the local SOCKS5 bridge's address and credentials. The runtime and
/// the bridge live as long as the process.
pub struct EmbeddedTor {
    addr: SocketAddr,
    user: String,
    pass: String,
}

impl EmbeddedTor {
    /// The proxy URL for [`super::transport::SocksHttp::new`]: `socks5h://user:pass@127.0.0.1:port`.
    pub fn proxy_url(&self) -> String {
        format!("socks5h://{}:{}@{}", self.user, self.pass, self.addr)
    }

    /// Starts the runtime and the bridge, and Arti's bootstrap in the background. `dir` holds
    /// Arti's state and cache (`dir/state`, `dir/cache`; created 0700 if missing); `note` is told
    /// when Tor is ready or failed (a line for the user; never a target's name).
    pub fn start(dir: &Path, note: fn(&str)) -> Result<EmbeddedTor, String> {
        mkdir_private(dir)?;
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).thread_name("p00r-tor").enable_all().build().map_err(|e| format!("Tor: start the runtime: {e}"))?;
        let l = rt.block_on(TcpListener::bind("127.0.0.1:0")).map_err(|e| format!("Tor: bind the local bridge: {e}"))?;
        let addr = l.local_addr().map_err(|e| format!("Tor: the local bridge: {e}"))?;
        let st = Arc::new(State { user: random_token()?, pass: random_token()?, dir: dir.to_path_buf(), note, tor: tokio::sync::Mutex::new(None), failed: Mutex::new(None) });
        let me = EmbeddedTor { addr, user: st.user.clone(), pass: st.pass.clone() };
        {
            let st = st.clone();
            rt.spawn(async move {
                loop {
                    let Ok((sock, _)) = l.accept().await else { continue };
                    let st = st.clone();
                    tokio::spawn(async move {
                        let _ = serve(st, sock).await;
                    });
                }
            });
        }
        {
            let st = st.clone();
            rt.spawn(async move {
                let _ = tor_client(&st).await;
            });
        }
        // The runtime lives as long as the process (the bridge serves every request).
        Box::leak(Box::new(rt));
        Ok(me)
    }
}

fn mkdir_private(dir: &Path) -> Result<(), String> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(dir).map_err(|e| format!("Tor: create its directory {}: {e}", dir.display()))
}

fn random_token() -> Result<String, String> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).map_err(|e| format!("Tor: no OS randomness: {e}"))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

struct State {
    user: String,
    pass: String,
    dir: PathBuf,
    note: fn(&str),
    tor: tokio::sync::Mutex<Option<Arc<Tor>>>,
    failed: Mutex<Option<Instant>>,
}

async fn tor_client(st: &State) -> Result<Arc<Tor>, String> {
    let mut g = st.tor.lock().await;
    if let Some(t) = g.as_ref() {
        return Ok(t.clone());
    }
    if st.failed.lock().unwrap().is_some_and(|t| t.elapsed() < RETRY_AFTER) {
        return Err("Tor bootstrap failed recently".into());
    }
    let cfg = TorClientConfigBuilder::from_directories(st.dir.join("state"), st.dir.join("cache")).build().map_err(|e| format!("Arti config: {e}"))?;
    let t0 = Instant::now();
    match TorClient::create_bootstrapped(cfg).await {
        Ok(t) => {
            (st.note)(&format!("Tor: ready in {:.1} s", t0.elapsed().as_secs_f32()));
            *g = Some(t.clone());
            Ok(t)
        }
        Err(e) => {
            *st.failed.lock().unwrap() = Some(Instant::now());
            (st.note)(&format!("Tor: could not start ({e}); nothing is sent without it"));
            Err("Tor bootstrap failed".into())
        }
    }
}

/// RFC 1928 reply codes used here.
const REP_OK: u8 = 0x00;
const REP_FAILURE: u8 = 0x01;
const REP_HOST_UNREACHABLE: u8 = 0x04;
const REP_CMD: u8 = 0x07;
const REP_ATYP: u8 = 0x08;

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Server side of SOCKS5 with username/password (RFC 1928, 1929), CONNECT only. Returns the
/// target (host, port).
async fn socks_accept<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, user: &str, pass: &str) -> std::io::Result<(String, u16)> {
    let bad = |m: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, m.to_string());
    let mut h = [0u8; 2];
    s.read_exact(&mut h).await?;
    if h[0] != 5 {
        return Err(bad("not socks5"));
    }
    let mut methods = vec![0u8; h[1] as usize];
    s.read_exact(&mut methods).await?;
    if !methods.contains(&2) {
        s.write_all(&[5, 0xff]).await?;
        return Err(bad("no acceptable auth method"));
    }
    s.write_all(&[5, 2]).await?;
    let mut v = [0u8; 2];
    s.read_exact(&mut v).await?;
    let mut u = vec![0u8; v[1] as usize];
    s.read_exact(&mut u).await?;
    let mut l = [0u8; 1];
    s.read_exact(&mut l).await?;
    let mut p = vec![0u8; l[0] as usize];
    s.read_exact(&mut p).await?;
    if v[0] != 1 || !(ct_eq(&u, user.as_bytes()) & ct_eq(&p, pass.as_bytes())) {
        s.write_all(&[1, 1]).await?;
        return Err(bad("bad credentials"));
    }
    s.write_all(&[1, 0]).await?;
    let mut r = [0u8; 4];
    s.read_exact(&mut r).await?;
    if r[0] != 5 || r[1] != 1 {
        reply(s, REP_CMD).await?;
        return Err(bad("only CONNECT"));
    }
    let host = match r[3] {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a).await?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        3 => {
            let mut n = [0u8; 1];
            s.read_exact(&mut n).await?;
            let mut d = vec![0u8; n[0] as usize];
            s.read_exact(&mut d).await?;
            String::from_utf8(d).map_err(|_| bad("bad host name"))?
        }
        4 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a).await?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        _ => {
            reply(s, REP_ATYP).await?;
            return Err(bad("bad address type"));
        }
    };
    let mut port = [0u8; 2];
    s.read_exact(&mut port).await?;
    Ok((host, u16::from_be_bytes(port)))
}

async fn reply<S: AsyncWrite + Unpin>(s: &mut S, code: u8) -> std::io::Result<()> {
    s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

async fn serve(st: Arc<State>, mut sock: TcpStream) -> std::io::Result<()> {
    let (host, port) = socks_accept(&mut sock, &st.user, &st.pass).await?;
    let t = match tor_client(&st).await {
        Ok(t) => t,
        Err(_) => return reply(&mut sock, REP_FAILURE).await,
    };
    let mut prefs = StreamPrefs::new();
    prefs.connect_to_onion_services(BoolOrAuto::Explicit(true));
    let h = host.trim_start_matches('[').trim_end_matches(']');
    let addr = match h.parse::<IpAddr>() {
        Ok(ip) => TorAddr::dangerously_from((ip, port)),
        Err(_) => TorAddr::from((h, port)),
    };
    let Ok(addr) = addr else { return reply(&mut sock, REP_HOST_UNREACHABLE).await };
    match t.connect_with_prefs(addr, &prefs).await {
        Ok(up) => {
            reply(&mut sock, REP_OK).await?;
            let mut up = Box::pin(up);
            let _ = tokio::io::copy_bidirectional(&mut sock, &mut up).await;
            Ok(())
        }
        Err(_) => reply(&mut sock, REP_HOST_UNREACHABLE).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bridge's SOCKS5 server against ureq's SOCKS5 client, with no network: wrong
    /// credentials are refused, and with the right ones a loopback target is **not** reached
    /// directly (it would only be reached through Tor, which this test never starts: its
    /// directory is a file, so the bootstrap fails at once).
    #[test]
    fn bridge_requires_credentials_and_never_connects_directly() {
        let dir = std::env::temp_dir().join(format!("p00r-sdk-tor-test-{}", std::process::id()));
        std::fs::write(&dir, b"not a directory").unwrap();
        assert!(EmbeddedTor::start(&dir, |_| {}).is_err(), "an unusable directory is refused");
        let _ = std::fs::remove_file(&dir);
        // A directory Arti can't use for its state (a file where `state` should be).
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("state"), b"x").unwrap();
        std::fs::write(dir.join("cache"), b"x").unwrap();
        let t = EmbeddedTor::start(&dir, |_| {}).unwrap();
        let url = t.proxy_url();
        assert!(url.starts_with("socks5h://") && url.contains("@127.0.0.1:"), "{url}");

        let srv = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        srv.set_nonblocking(true).unwrap();
        let port = srv.local_addr().unwrap().port();
        let get = |proxy: &str| {
            let a: ureq::Agent = ureq::Agent::config_builder().proxy(Some(ureq::Proxy::new(proxy).unwrap())).timeout_global(Some(Duration::from_secs(60))).build().into();
            a.get(format!("http://127.0.0.1:{port}/")).call()
        };
        assert!(get(&url).is_err(), "no Tor, no connection");
        assert!(get(&format!("socks5h://{}:nope@{}", t.user, t.addr)).is_err());
        assert!(srv.accept().is_err(), "nothing connected to the target directly");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
