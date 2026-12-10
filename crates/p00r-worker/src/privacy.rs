//! Embedded network privacy (feature `privacy`, on in release builds): every HTTP/JSON-RPC
//! request leaves the box through Tor or the Nym mixnet, never from the operator's own IP.
//!
//! The blocking ureq clients don't change. They talk to two **local SOCKS5 bridges**
//! (127.0.0.1, random ports, a random username/password per process so other local users
//! can't borrow them), run on one small tokio runtime:
//!
//! | Bridge | Used for | Route |
//! |---|---|---|
//! | read | sync and RPC reads (`net::agent()`) | embedded Tor (Arti `=0.48.0`), its own circuit isolation group |
//! | send | Zcash broadcast, EVM transaction posting, faucet and sign-up calls, check-ins (`net::send_agent()`) | Nym mixnet, started **on demand**; Tor (a separate isolation group) when the mixnet is unreachable |
//!
//! - **Fails closed.** If neither route works the connection is refused. A direct connection
//!   to a public host is made only with `ALLOW_CLEARNET=1`.
//! - **Local targets go direct**: loopback, RFC 1918 / CGNAT / link-local / ULA addresses,
//!   `localhost`, single-label host names (`zebra`, `anvil-eth`) and `.local`, `.lan`,
//!   `.internal`, `.home.arpa`. Neither Tor nor a Nym exit could reach them, and the traffic
//!   never leaves the machine or its LAN/WireGuard mesh. This is why the sim needs no setting.
//! - **`.onion` targets** always use Tor (with onion-service client support); the mixnet can't
//!   reach them.
//! - **Nym** can't be linked into this binary: nym-sdk 1.21.6's sqlx pins `libsqlite3-sys`
//!   0.30 and Arti's rusqlite needs >= 0.35, both `links = "sqlite3"`. So the mixnet client is
//!   the `p00r-nym` sidecar (`crates/p00r-worker/p00r-nym`, nym-sdk `=1.21.6`, the version
//!   zingolib v8 ships), which this module starts as a child process for sends and stops after
//!   `NYM_IDLE_SECS` (default 30) without a mixnet connection. An idle mixnet client sends
//!   ~100 KB/s of cover traffic, so it never runs all the time unless `NYM_ALWAYS_ON=1`.
//!   After a failed start the mixnet is skipped (sends use Tor) for 5 minutes.
//!
//! Config (env): `PRIVACY` = `on` (default) | `tor` (no mixnet) | `off` (direct; needs
//! `ALLOW_CLEARNET=1`); `ALLOW_CLEARNET=1`; `NYM_ALWAYS_ON=1`; `NYM_BIN` (default: `p00r-nym`
//! next to this executable; never looked up in PATH); `NYM_IDLE_SECS`; `NYM_START_SECS`
//! (default 120); `NYM_REQUESTER` (a fixed network requester address; default: discovered);
//! `TOR_DIR` (Arti's state and cache, default `$HOME/.p00r-worker/arti`).
//! `SOCKS_PROXY` (src/net.rs) bypasses all of this: the operator's own proxy carries everything.
//!
//! Log lines never name a host, an address or a port of a target.

use anyhow::{Context, Result, anyhow, bail};
use arti_client::config::{BoolOrAuto, TorClientConfigBuilder};
use arti_client::{IsolationToken, StreamPrefs, TorAddr, TorClient};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type Tor = TorClient<tor_rtcompat::PreferredRuntime>;

fn log(msg: &str) {
    crate::log_line("net", msg);
}

// ------------------------------------------------------------------ config

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Nym for sends, Tor for everything else (and sends when the mixnet is unreachable).
    On,
    /// Tor only.
    Tor,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub mode: Mode,
    pub allow_clearnet: bool,
    pub nym_always_on: bool,
    pub nym_bin: Option<PathBuf>,
    pub nym_idle: Duration,
    pub nym_start: Duration,
    pub nym_requester: Option<String>,
    pub tor_dir: PathBuf,
}

pub fn flag(k: &str) -> bool {
    std::env::var(k).is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

impl Config {
    /// None for `PRIVACY=off`.
    pub fn from_env() -> Result<Option<Self>> {
        let mode = match std::env::var("PRIVACY").unwrap_or_default().to_ascii_lowercase().as_str() {
            "" | "on" | "nym" => Mode::On,
            "tor" => Mode::Tor,
            "off" => return Ok(None),
            _ => bail!("PRIVACY must be on, tor or off"),
        };
        let secs = |k: &str, d: u64| -> Result<Duration> {
            Ok(Duration::from_secs(match std::env::var(k) {
                Ok(v) => v.parse().with_context(|| format!("{k} must be a number of seconds"))?,
                Err(_) => d,
            }))
        };
        let nym_bin = match std::env::var("NYM_BIN") {
            Ok(p) if !p.is_empty() => Some(PathBuf::from(p)),
            _ => std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join("p00r-nym"))).filter(|p| p.is_file()),
        };
        let tor_dir = match std::env::var("TOR_DIR") {
            Ok(d) if !d.is_empty() => PathBuf::from(d),
            // Only used once Tor bootstraps (never for local-only endpoints, e.g. the sim).
            _ => PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into())).join(".p00r-worker/arti"),
        };
        Ok(Some(Self {
            mode,
            allow_clearnet: flag("ALLOW_CLEARNET"),
            nym_always_on: flag("NYM_ALWAYS_ON"),
            nym_bin,
            nym_idle: secs("NYM_IDLE_SECS", 30)?,
            nym_start: secs("NYM_START_SECS", 120)?,
            nym_requester: std::env::var("NYM_REQUESTER").ok().filter(|s| !s.is_empty()),
            tor_dir,
        }))
    }
}

// ------------------------------------------------------------------ local targets

/// Targets that never need (and can't use) Tor or a Nym exit: this machine, its LAN, its
/// WireGuard mesh, and names only a local resolver knows.
pub fn is_local(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_ascii_lowercase();
    if let Ok(ip) = h.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v) => {
                let o = v.octets();
                v.is_loopback() || v.is_private() || v.is_link_local() || v.is_unspecified() || (o[0] == 100 && (o[1] & 0xc0) == 64)
            }
            IpAddr::V6(v) => {
                let s = v.segments();
                v.is_loopback() || v.is_unspecified() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80 || v.to_ipv4_mapped().is_some_and(|m| is_local(&m.to_string()))
            }
        };
    }
    if h.is_empty() {
        return false;
    }
    h == "localhost" || !h.contains('.') || [".localhost", ".local", ".lan", ".internal", ".home.arpa"].iter().any(|s| h.ends_with(s))
}

fn is_onion(host: &str) -> bool {
    host.to_ascii_lowercase().trim_end_matches('.').ends_with(".onion")
}

// ------------------------------------------------------------------ the bridge

pub struct Bridge {
    pub read: SocketAddr,
    pub send: SocketAddr,
    pub user: String,
    pub pass: String,
}

impl Bridge {
    pub fn proxy_url(&self, addr: SocketAddr) -> String {
        format!("socks5h://{}:{}@{addr}", self.user, self.pass)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Route {
    Read,
    Send,
}

struct State {
    cfg: Config,
    user: String,
    pass: String,
    tor: tokio::sync::Mutex<Option<Arc<Tor>>>,
    tor_failed: Mutex<Option<Instant>>,
    /// Circuits for sends never share a circuit with reads.
    iso_read: IsolationToken,
    iso_send: IsolationToken,
    /// Fresh circuits on request: a SOCKS user name `<user>~<tag>` gets the tag's own
    /// isolation group (per route), so a client that hit a blocked or failing exit for one
    /// destination asks for a new circuit by changing the tag (src/net.rs `new_circuit`).
    iso_tags: Mutex<std::collections::HashMap<(Route, String), IsolationToken>>,
    nym: Nym,
}

/// The longest circuit tag the bridge accepts after `<user>~`.
const MAX_TAG: usize = 32;

/// The isolation group of `tag` on `route` (created on first use; the table is bounded).
fn iso_token(st: &State, route: Route, tag: Option<&str>) -> IsolationToken {
    let Some(tag) = tag else {
        return if route == Route::Send { st.iso_send } else { st.iso_read };
    };
    let mut m = st.iso_tags.lock().unwrap();
    if m.len() >= 4096 {
        m.clear();
    }
    *m.entry((route, tag.to_string())).or_insert_with(IsolationToken::new)
}

fn random_token() -> String {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).expect("os rng");
    alloy_primitives::hex::encode(b)
}

/// Starts the runtime and both bridges. Neither Tor nor the mixnet starts here: Tor
/// bootstraps on the first non-local connection, the mixnet on the first send (or now, with
/// `NYM_ALWAYS_ON=1`).
pub fn start(cfg: Config) -> Result<Bridge> {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).thread_name("p00r-net").enable_all().build().context("start the network runtime")?;
    let (read_l, send_l) = rt.block_on(async { Ok::<_, std::io::Error>((TcpListener::bind("127.0.0.1:0").await?, TcpListener::bind("127.0.0.1:0").await?)) })?;
    let (read, send) = (read_l.local_addr()?, send_l.local_addr()?);
    let st = Arc::new(State {
        user: random_token(),
        pass: random_token(),
        tor: tokio::sync::Mutex::new(None),
        tor_failed: Mutex::new(None),
        iso_read: IsolationToken::new(),
        iso_send: IsolationToken::new(),
        iso_tags: Mutex::new(Default::default()),
        nym: Nym::new(&cfg),
        cfg,
    });
    let bridge = Bridge { read, send, user: st.user.clone(), pass: st.pass.clone() };
    for (l, route) in [(read_l, Route::Read), (send_l, Route::Send)] {
        let st = st.clone();
        rt.spawn(async move {
            loop {
                let Ok((sock, _)) = l.accept().await else { continue };
                let st = st.clone();
                tokio::spawn(async move {
                    let _ = serve(st, sock, route).await;
                });
            }
        });
    }
    {
        let st = st.clone();
        rt.spawn(async move { st.nym.reaper().await });
    }
    if st.cfg.mode == Mode::On && st.cfg.nym_always_on {
        let st = st.clone();
        rt.spawn(async move {
            let _ = st.nym.ensure().await;
        });
    }
    // The runtime lives as long as the process (the bridges serve every request).
    Box::leak(Box::new(rt));
    Ok(bridge)
}

/// RFC 1928 reply codes we use.
const REP_OK: u8 = 0x00;
const REP_NOT_ALLOWED: u8 = 0x02;
const REP_UNREACHABLE: u8 = 0x04;
const REP_CMD: u8 = 0x07;
const REP_ATYP: u8 = 0x08;

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The circuit tag in a SOCKS user name: `Ok(None)` for exactly `user`, `Ok(Some(tag))` for
/// `<user>~<tag>` (1 to MAX_TAG of `[0-9a-z-]`), `Err` otherwise. `user` is compared in constant time.
fn user_tag(got: &[u8], user: &[u8]) -> Result<Option<String>, ()> {
    let n = user.len();
    if got.len() < n || !ct_eq(&got[..n], user) {
        return Err(());
    }
    let rest = &got[n..];
    if rest.is_empty() {
        return Ok(None);
    }
    let tag = rest.strip_prefix(b"~").ok_or(())?;
    if tag.is_empty() || tag.len() > MAX_TAG || !tag.iter().all(|c| c.is_ascii_digit() || c.is_ascii_lowercase() || *c == b'-') {
        return Err(());
    }
    Ok(Some(String::from_utf8_lossy(tag).into_owned()))
}

/// Server side of SOCKS5 with username/password (RFC 1928, 1929). Returns (host, port, the
/// circuit tag of the user name, if any).
async fn socks_accept<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, user: &str, pass: &str) -> std::io::Result<(String, u16, Option<String>)> {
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
    let tag = user_tag(&u, user.as_bytes());
    if v[0] != 1 || !(tag.is_ok() & ct_eq(&p, pass.as_bytes())) {
        s.write_all(&[1, 1]).await?;
        return Err(bad("bad credentials"));
    }
    let tag = tag.unwrap_or_default();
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
    Ok((host, u16::from_be_bytes(port), tag))
}

async fn reply<S: AsyncWrite + Unpin>(s: &mut S, code: u8) -> std::io::Result<()> {
    s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

/// Client side of SOCKS5 without auth (the Nym sidecar's local listener), domain target.
async fn socks_connect(proxy: SocketAddr, host: &str, port: u16) -> std::io::Result<TcpStream> {
    let bad = |m: &str| std::io::Error::other(m.to_string());
    let mut s = {
        let mut tries = 0;
        loop {
            match TcpStream::connect(proxy).await {
                Ok(s) => break s,
                Err(e) if tries < 20 && e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    tries += 1;
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                Err(e) => return Err(e),
            }
        }
    };
    s.write_all(&[5, 1, 0]).await?;
    let mut h = [0u8; 2];
    s.read_exact(&mut h).await?;
    if h != [5, 0] {
        return Err(bad("mixnet proxy refused the handshake"));
    }
    let hb = host.as_bytes();
    if hb.len() > 255 {
        return Err(bad("host name too long"));
    }
    let mut req = vec![5, 1, 0, 3, hb.len() as u8];
    req.extend_from_slice(hb);
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;
    let mut r = [0u8; 4];
    s.read_exact(&mut r).await?;
    if r[1] != 0 {
        return Err(bad("mixnet exit refused the connection"));
    }
    let skip = match r[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut n = [0u8; 1];
            s.read_exact(&mut n).await?;
            n[0] as usize
        }
        _ => return Err(bad("bad reply from the mixnet proxy")),
    };
    let mut rest = vec![0u8; skip + 2];
    s.read_exact(&mut rest).await?;
    Ok(s)
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

enum Dialed {
    Direct(TcpStream),
    Tor(Box<arti_client::DataStream>),
    Nym(TcpStream, NymUse),
}

async fn serve(st: Arc<State>, mut sock: TcpStream, route: Route) -> std::io::Result<()> {
    let (host, port, tag) = socks_accept(&mut sock, &st.user, &st.pass).await?;
    match dial(&st, route, &host, port, tag.as_deref()).await {
        Ok(d) => {
            reply(&mut sock, REP_OK).await?;
            let replied = Arc::new(AtomicBool::new(false));
            let mut up: Box<dyn Stream> = match d {
                Dialed::Direct(s) => Box::new(s),
                Dialed::Tor(s) => Box::new(Box::into_pin(s)),
                Dialed::Nym(s, guard) => {
                    // A dead mixnet exit accepts the connection and then never answers: if
                    // nothing comes back within NYM_REPLY, stop that client (which ends this
                    // connection), so the next send starts a new client with another exit.
                    let (st, seen, socks) = (st.clone(), replied.clone(), guard.socks);
                    tokio::spawn(async move {
                        tokio::time::sleep(NYM_REPLY).await;
                        if !seen.load(Ordering::SeqCst) && st.nym.stop_if(socks).await {
                            log(&format!("mixnet: no reply through the exit in {} s; stopped the client (the next send picks another exit)", NYM_REPLY.as_secs()));
                        }
                    });
                    Box::new(Guarded(s, guard, replied))
                }
            };
            let _ = tokio::io::copy_bidirectional(&mut sock, &mut up).await;
            Ok(())
        }
        Err(code) => reply(&mut sock, code).await,
    }
}

/// Picks the route for one connection. Err is the SOCKS reply code.
async fn dial(st: &State, route: Route, host: &str, port: u16, tag: Option<&str>) -> std::result::Result<Dialed, u8> {
    if is_local(host) {
        return TcpStream::connect((host, port)).await.map(Dialed::Direct).map_err(|_| REP_UNREACHABLE);
    }
    if route == Route::Send && st.cfg.mode == Mode::On && !is_onion(host) {
        match st.nym.connect(host, port).await {
            Ok(d) => return Ok(d),
            Err(e) => log(&format!("mixnet unavailable for a send ({e}); falling back to Tor")),
        }
    }
    match tor_connect(st, route, host, port, tag).await {
        Ok(s) => return Ok(Dialed::Tor(Box::new(s))),
        Err(e) => log(&format!("Tor connection failed: {e}")),
    }
    if st.cfg.allow_clearnet && !is_onion(host) {
        log("WARNING no private route: connecting directly (ALLOW_CLEARNET=1)");
        return TcpStream::connect((host, port)).await.map(Dialed::Direct).map_err(|_| REP_UNREACHABLE);
    }
    log("refused a connection: no private route (fails closed; ALLOW_CLEARNET=1 permits a direct one)");
    Err(REP_NOT_ALLOWED)
}

async fn tor_client(st: &State) -> Result<Arc<Tor>> {
    let mut g = st.tor.lock().await;
    if let Some(t) = g.as_ref() {
        return Ok(t.clone());
    }
    if st.tor_failed.lock().unwrap().is_some_and(|t| t.elapsed() < Duration::from_secs(30)) {
        bail!("Tor bootstrap failed recently");
    }
    log("Tor: bootstrapping (first circuit takes 2-10 s)");
    let dir = &st.cfg.tor_dir;
    let cfg = TorClientConfigBuilder::from_directories(dir.join("state"), dir.join("cache")).build().map_err(|e| anyhow!("Arti config: {e}"))?;
    let t0 = Instant::now();
    match TorClient::create_bootstrapped(cfg).await {
        Ok(t) => {
            log(&format!("Tor: ready in {:.1} s", t0.elapsed().as_secs_f32()));
            *g = Some(t.clone());
            Ok(t)
        }
        Err(e) => {
            *st.tor_failed.lock().unwrap() = Some(Instant::now());
            bail!("Tor bootstrap failed: {}", crate::net::redact(&e.to_string()))
        }
    }
}

async fn tor_connect(st: &State, route: Route, host: &str, port: u16, tag: Option<&str>) -> Result<arti_client::DataStream> {
    let t = tor_client(st).await?;
    let mut prefs = StreamPrefs::new();
    prefs.set_isolation(iso_token(st, route, tag));
    prefs.connect_to_onion_services(BoolOrAuto::Explicit(true));
    let h = host.trim_start_matches('[').trim_end_matches(']');
    let addr = match h.parse::<IpAddr>() {
        Ok(ip) => TorAddr::dangerously_from((ip, port)),
        Err(_) => TorAddr::from((h, port)),
    }
    .map_err(|e| anyhow!("bad target: {e}"))?;
    t.connect_with_prefs(addr, &prefs).await.map_err(|e| anyhow!("{}", crate::net::redact(&e.to_string())))
}

// ------------------------------------------------------------------ the mixnet sidecar

struct Running {
    child: tokio::process::Child,
    socks: SocketAddr,
}

struct Nym {
    bin: Option<PathBuf>,
    always_on: bool,
    idle: Duration,
    start_timeout: Duration,
    requester: Option<String>,
    run: tokio::sync::Mutex<Option<Running>>,
    failed_at: Mutex<Option<Instant>>,
    active: Arc<AtomicUsize>,
    last_use: Arc<Mutex<Instant>>,
}

/// Counts a live mixnet connection; the sidecar stops only when none is open.
struct NymUse {
    socks: SocketAddr,
    active: Arc<AtomicUsize>,
    last_use: Arc<Mutex<Instant>>,
}

impl Drop for NymUse {
    fn drop(&mut self) {
        *self.last_use.lock().unwrap() = Instant::now();
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A mixnet connection: keeps the client alive while open, and notes the first reply byte.
struct Guarded(TcpStream, #[allow(dead_code)] NymUse, Arc<AtomicBool>);

impl AsyncRead for Guarded {
    fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = std::pin::Pin::new(&mut self.0).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.2.store(true, Ordering::SeqCst);
        }
        r
    }
}
impl AsyncWrite for Guarded {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// How long a mixnet connection may wait for its first byte back before the client (and so
/// its exit) is replaced.
const NYM_REPLY: Duration = Duration::from_secs(45);

/// After a failed start, sends skip the mixnet for this long.
const NYM_BACKOFF: Duration = Duration::from_secs(300);

impl Nym {
    fn new(cfg: &Config) -> Self {
        Self {
            bin: if cfg.mode == Mode::On { cfg.nym_bin.clone() } else { None },
            always_on: cfg.nym_always_on,
            idle: cfg.nym_idle,
            start_timeout: cfg.nym_start,
            requester: cfg.nym_requester.clone(),
            run: tokio::sync::Mutex::new(None),
            failed_at: Mutex::new(None),
            active: Arc::new(AtomicUsize::new(0)),
            last_use: Arc::new(Mutex::new(Instant::now())),
        }
    }

    /// The sidecar's SOCKS5 address, starting it if needed.
    async fn ensure(&self) -> Result<SocketAddr> {
        let Some(bin) = self.bin.as_ref() else {
            static ONCE: std::sync::Once = std::sync::Once::new();
            ONCE.call_once(|| log("WARNING mixnet sidecar p00r-nym not found next to this binary (set NYM_BIN): sends use Tor"));
            bail!("no p00r-nym sidecar");
        };
        let mut g = self.run.lock().await;
        if let Some(r) = g.as_mut() {
            if r.child.try_wait().ok().flatten().is_none() {
                return Ok(r.socks);
            }
            log("mixnet: the sidecar exited; restarting");
            *g = None;
        }
        if !self.always_on && self.failed_at.lock().unwrap().is_some_and(|t| t.elapsed() < NYM_BACKOFF) {
            bail!("the last mixnet start failed less than {} min ago", NYM_BACKOFF.as_secs() / 60);
        }
        log("mixnet: starting the Nym client (on demand)");
        let t0 = Instant::now();
        let r = match tokio::time::timeout(self.start_timeout, spawn_sidecar(bin, self.requester.as_deref())).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                *self.failed_at.lock().unwrap() = Some(Instant::now());
                return Err(e);
            }
            Err(_) => {
                *self.failed_at.lock().unwrap() = Some(Instant::now());
                bail!("the Nym client did not connect within {} s", self.start_timeout.as_secs());
            }
        };
        log(&format!("mixnet: connected in {:.1} s", t0.elapsed().as_secs_f32()));
        let socks = r.socks;
        *self.last_use.lock().unwrap() = Instant::now();
        *g = Some(r);
        Ok(socks)
    }

    async fn connect(&self, host: &str, port: u16) -> Result<Dialed> {
        if !crate::net::NYM_EXIT_PORTS.contains(&port) {
            bail!("port {port} is outside the Nym exit policy");
        }
        let socks = self.ensure().await?;
        self.active.fetch_add(1, Ordering::SeqCst);
        let guard = NymUse { socks, active: self.active.clone(), last_use: self.last_use.clone() };
        match tokio::time::timeout(Duration::from_secs(90), socks_connect(socks, host, port)).await {
            Ok(Ok(s)) => Ok(Dialed::Nym(s, guard)),
            Ok(Err(e)) => bail!("{e}"),
            Err(_) => bail!("no reply through the mixnet within 90 s"),
        }
    }

    /// Stops the running client if it is still the one listening on `socks` (a dead exit);
    /// the next send starts a new one. True if it stopped one.
    async fn stop_if(&self, socks: SocketAddr) -> bool {
        let mut g = self.run.lock().await;
        if g.as_ref().is_some_and(|r| r.socks == socks) {
            let mut r = g.take().unwrap();
            let _ = r.child.kill().await;
            return true;
        }
        false
    }

    /// Stops the sidecar after `idle` with no open mixnet connection (unless always-on).
    async fn reaper(&self) {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            if self.always_on {
                continue;
            }
            let idle = || self.active.load(Ordering::SeqCst) == 0 && self.last_use.lock().unwrap().elapsed() >= self.idle;
            if !idle() {
                continue;
            }
            // ensure() holds this lock while a start is in progress and refreshes last_use when
            // it is done: check again under the lock so a client that just started survives.
            let mut g = self.run.lock().await;
            if !idle() {
                continue;
            }
            if let Some(mut r) = g.take() {
                let _ = r.child.kill().await;
                log("mixnet: Nym client stopped (idle)");
            }
        }
    }
}

/// Starts `p00r-nym socks5` and waits for its `ready <addr>` line. Its stdin stays open: the
/// sidecar exits when it closes, so it never outlives the worker.
async fn spawn_sidecar(bin: &PathBuf, requester: Option<&str>) -> Result<Running> {
    use tokio::io::AsyncBufReadExt;
    let mut cmd = tokio::process::Command::new(bin);
    cmd.arg("socks5").stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::inherit()).kill_on_drop(true);
    if let Some(r) = requester {
        cmd.env("NYM_REQUESTER", r);
    }
    let mut child = cmd.spawn().context("start the p00r-nym sidecar")?;
    let out = child.stdout.take().context("sidecar stdout")?;
    let mut lines = tokio::io::BufReader::new(out).lines();
    while let Some(l) = lines.next_line().await? {
        if let Some(a) = l.strip_prefix("ready ") {
            let socks: SocketAddr = a.trim().parse().context("sidecar printed a bad address")?;
            anyhow::ensure!(socks.ip().is_loopback(), "sidecar must listen on loopback");
            // keep reading its stdout so a later line never meets a closed pipe
            tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
            return Ok(Running { child, socks });
        }
        if let Some(e) = l.strip_prefix("error ") {
            bail!("Nym client: {}", crate::net::redact(e));
        }
    }
    bail!("the p00r-nym sidecar exited before it was ready")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_targets() {
        for h in ["127.0.0.1", "localhost", "10.1.2.3", "192.168.0.5", "172.20.0.2", "100.100.1.1", "169.254.1.1", "[::1]", "fd00::5", "fe80::1", "zebra", "anvil-eth", "box.lan", "node.internal", "x.home.arpa", "::ffff:10.0.0.1"] {
            assert!(is_local(h), "{h}");
        }
        for h in ["8.8.8.8", "172.32.0.1", "100.128.0.1", "rpc.example.org", "testnet.zec.rocks", "2001:db8::1", "abc.onion", ""] {
            assert!(!is_local(h), "{h}");
        }
        assert!(is_onion("abcdef.onion") && is_onion("ABC.ONION.") && !is_onion("onion.example"));
    }

    /// The bridge's SOCKS5 server against ureq's SOCKS5 client: credentials are required and a
    /// local target is reached directly.
    #[test]
    fn bridge_serves_local_targets_and_requires_credentials() {
        let cfg = Config { mode: Mode::Tor, allow_clearnet: false, nym_always_on: false, nym_bin: None, nym_idle: Duration::from_secs(30), nym_start: Duration::from_secs(5), nym_requester: None, tor_dir: std::env::temp_dir().join("p00r-test-arti-unused") };
        let b = start(cfg).unwrap();
        // a tiny HTTP server on loopback
        let srv = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = srv.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            for s in srv.incoming().take(1) {
                let mut s = s.unwrap();
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
            }
        });
        let agent: ureq::Agent = ureq::Agent::config_builder().proxy(Some(ureq::Proxy::new(&b.proxy_url(b.read)).unwrap())).build().into();
        let body = agent.get(format!("http://127.0.0.1:{port}/")).call().unwrap().body_mut().read_to_string().unwrap();
        assert_eq!(body, "ok");
        // wrong password: refused
        let bad: ureq::Agent = ureq::Agent::config_builder().proxy(Some(ureq::Proxy::new(&format!("socks5h://{}:nope@{}", b.user, b.read)).unwrap())).build().into();
        assert!(bad.get(format!("http://127.0.0.1:{port}/")).call().is_err());
    }

    /// A circuit tag rides on the user name: `<user>~<tag>` passes with the right password, and
    /// nothing else that merely starts with the user name does.
    #[test]
    fn circuit_tags_in_the_user_name() {
        let u = b"0123abcd";
        assert_eq!(user_tag(b"0123abcd", u), Ok(None));
        assert_eq!(user_tag(b"0123abcd~7", u), Ok(Some("7".into())));
        assert_eq!(user_tag(b"0123abcd~c-12", u), Ok(Some("c-12".into())));
        for bad in [&b"0123abc"[..], b"0123abce", b"0123abcdx", b"0123abcd~", b"0123abcd~A", b"0123abcd~a b", b"0123abcd~012345678901234567890123456789012", b""] {
            assert_eq!(user_tag(bad, u), Err(()), "{}", String::from_utf8_lossy(bad));
        }
        // Distinct tags are distinct isolation groups; the same tag is the same one.
        let cfg = Config { mode: Mode::Tor, allow_clearnet: false, nym_always_on: false, nym_bin: None, nym_idle: Duration::from_secs(30), nym_start: Duration::from_secs(5), nym_requester: None, tor_dir: std::env::temp_dir().join("p00r-test-arti-unused") };
        let st = State { user: "u".into(), pass: "p".into(), tor: tokio::sync::Mutex::new(None), tor_failed: Mutex::new(None), iso_read: IsolationToken::new(), iso_send: IsolationToken::new(), iso_tags: Mutex::new(Default::default()), nym: Nym::new(&cfg), cfg };
        let (a, a2, b, s) = (iso_token(&st, Route::Read, Some("1")), iso_token(&st, Route::Read, Some("1")), iso_token(&st, Route::Read, Some("2")), iso_token(&st, Route::Send, Some("1")));
        assert!(a == a2 && a != b && a != s && a != st.iso_read);
        assert!(iso_token(&st, Route::Read, None) == st.iso_read);
    }

    /// Against the real networks (not run by default): `NYM_BIN=…/p00r-nym cargo test --
    /// --ignored real_networks --nocapture`. A send starts the sidecar and goes through the
    /// mixnet, the sidecar stops when idle, and a read bootstraps Arti and goes through Tor.
    #[test]
    #[ignore]
    fn real_networks() {
        let bin = PathBuf::from(std::env::var("NYM_BIN").expect("set NYM_BIN"));
        let dir = std::env::temp_dir().join(format!("p00r-arti-real-{}", std::process::id()));
        let cfg = Config { mode: Mode::On, allow_clearnet: false, nym_always_on: false, nym_bin: Some(bin), nym_idle: Duration::from_secs(5), nym_start: Duration::from_secs(120), nym_requester: None, tor_dir: dir.clone() };
        let b = start(cfg).unwrap();
        let get = |addr, what: &str| {
            let a: ureq::Agent = ureq::Agent::config_builder().proxy(Some(ureq::Proxy::new(&b.proxy_url(addr)).unwrap())).timeout_global(Some(Duration::from_secs(240))).max_idle_age(Duration::from_secs(1)).build().into();
            let t = Instant::now();
            let st = a.get("https://www.example.com/").call().unwrap().status().as_u16();
            eprintln!("{what}: HTTP {st} in {:.1} s", t.elapsed().as_secs_f32());
            assert_eq!(st, 200);
        };
        get(b.send, "send #1 (starts the mixnet client)");
        get(b.send, "send #2 (client running)");
        assert!(std::process::Command::new("pgrep").args(["-f", "p00r-nym socks5"]).output().unwrap().status.success(), "sidecar runs while sending");
        std::thread::sleep(Duration::from_secs(16));
        assert!(!std::process::Command::new("pgrep").args(["-f", "p00r-nym socks5"]).output().unwrap().status.success(), "sidecar stopped when idle");
        get(b.read, "read #1 (bootstraps Tor)");
        get(b.read, "read #2");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A public target with Tor unreachable and no clearnet permission fails closed: Arti's
    /// state dir is unusable here, so bootstrap fails, and nothing falls back to a direct
    /// connection.
    #[test]
    fn fails_closed_without_a_private_route() {
        let dir = std::env::temp_dir().join(format!("p00r-test-arti-{}", std::process::id()));
        std::fs::write(&dir, b"not a directory").unwrap();
        let cfg = Config { mode: Mode::On, allow_clearnet: false, nym_always_on: false, nym_bin: None, nym_idle: Duration::from_secs(30), nym_start: Duration::from_secs(5), nym_requester: None, tor_dir: dir.clone() };
        let b = start(cfg).unwrap();
        let agent: ureq::Agent = ureq::Agent::config_builder().proxy(Some(ureq::Proxy::new(&b.proxy_url(b.send)).unwrap())).timeout_global(Some(Duration::from_secs(60))).build().into();
        let e = agent.get("https://rpc.example.org/").call().unwrap_err().to_string();
        assert!(e.to_lowercase().contains("socks") || e.contains("refused") || e.contains("not allowed"), "{e}");
        let _ = std::fs::remove_file(dir);
    }
}
