//! How a request reaches the site (moved from the p00r command line into the SDK, feature `net`,
//! 2026-12-09, so an integrator's program and `p00r` share it): one trait, so the commands do not
//! care which network carries them. Slice 1 has one: HTTP through a SOCKS5h proxy (Tor's, by default) to the site's onion.
//! It fails closed: no proxy, no request; there is no direct connection in this program. Nym is a
//! later slice (an internal record): another `Transport`.
//!
//! Paths are the web app's own, on the site's one origin (infra/rehearsal/config/Caddyfile):
//! `/app/config.json`, `POST /rpc` (the chain, through the site's filtered relay), and
//! `/faucet/v1/...` (the faucet; Caddy strips `/faucet`).

use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// The private testnet's site: its onion service (the web app at /app/).
pub const DEFAULT_BASE: &str = "http://45ljqkgcrffiv6pfmdnba56kzhjci4p5qwf2ipgmu3r7rb2srjb4s7id.onion";
/// Tor's SOCKS port on this machine.
pub const DEFAULT_PROXY: &str = "socks5h://127.0.0.1:9050";
/// The ports a Tor already running on this machine listens on: tor's own (9050) and Tor
/// Browser's (9150).
pub const LOCAL_TOR_PORTS: [u16; 2] = [9050, 9150];

/// Which SOCKS5h proxy carries the requests, in the order [`choose_proxy`] tries them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyChoice {
    /// Given on the command line (`--proxy`).
    Flag(String),
    /// Given in the environment (`P00R_PROXY`).
    Env(String),
    /// A Tor already running here, on this port of 127.0.0.1.
    LocalTor(u16),
    /// None of those: the program's own Tor (feature `tor`, `net::tor::EmbeddedTor`), or,
    /// built without it, no proxy and so no request.
    Embedded,
}

impl ProxyChoice {
    /// The proxy URL, for every choice but [`ProxyChoice::Embedded`].
    pub fn url(&self) -> Option<String> {
        match self {
            ProxyChoice::Flag(u) | ProxyChoice::Env(u) => Some(u.trim().to_string()),
            ProxyChoice::LocalTor(p) => Some(format!("socks5h://127.0.0.1:{p}")),
            ProxyChoice::Embedded => None,
        }
    }
}

/// The proxy to use: the flag, else the environment (an empty value counts as unset), else a
/// local Tor on [`LOCAL_TOR_PORTS`] (`answers(port)`, in order; [`local_socks_answers`] in a
/// program), else the embedded one. Pure, so the order is tested without a network.
pub fn choose_proxy(flag: Option<&str>, env: Option<&str>, answers: impl Fn(u16) -> bool) -> ProxyChoice {
    let given = |v: Option<&str>| v.map(str::trim).filter(|v| !v.is_empty()).map(str::to_string);
    if let Some(f) = given(flag) {
        return ProxyChoice::Flag(f);
    }
    if let Some(e) = given(env) {
        return ProxyChoice::Env(e);
    }
    match LOCAL_TOR_PORTS.into_iter().find(|p| answers(*p)) {
        Some(p) => ProxyChoice::LocalTor(p),
        None => ProxyChoice::Embedded,
    }
}

/// Whether a SOCKS5 server answers on 127.0.0.1:`port`: a no-auth greeting answered with
/// `05 00`, within half a second. Nothing is asked of it beyond the greeting.
pub fn local_socks_answers(port: u16) -> bool {
    use std::io::{Read, Write};
    let t = Duration::from_millis(500);
    let Ok(mut s) = TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), t) else { return false };
    let _ = s.set_read_timeout(Some(t));
    let _ = s.set_write_timeout(Some(t));
    let mut r = [0u8; 2];
    s.write_all(&[5, 1, 0]).is_ok() && s.read_exact(&mut r).is_ok() && r == [5, 0]
}

/// A proxy URL with its user name and password (the embedded Tor's) left out, for messages.
pub fn redact_proxy(proxy: &str) -> String {
    let p = proxy.trim();
    match (p.split_once("://"), p.rsplit_once('@')) {
        (Some((scheme, _)), Some((_, host))) => format!("{scheme}://{host}"),
        _ => p.to_string(),
    }
}

/// No reply the visitor's commands read is near this size (config.json is about 6 KB; one range
/// of the p00l's logs, `logChunk` blocks, carries about 5 KB of hex per action).
const MAX_REPLY: u64 = 32 << 20;

/// A reply: the HTTP status and the body.
#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn json(&self) -> Option<serde_json::Value> {
        serde_json::from_slice(&self.body).ok()
    }
}

/// One request to the site: `path` starts with `/`.
pub trait Transport {
    fn get(&self, path: &str) -> Result<Reply, String>;
    fn post(&self, path: &str, content_type: &str, body: &[u8]) -> Result<Reply, String>;
    /// What carries the requests, in words (for `--verbose` and errors).
    fn describe(&self) -> String;
}

/// The one chosen at start (`main::transport`: the proxy, or loopback with P00R_LOCAL=1).
impl Transport for Box<dyn Transport> {
    fn get(&self, path: &str) -> Result<Reply, String> {
        (**self).get(path)
    }
    fn post(&self, path: &str, content_type: &str, body: &[u8]) -> Result<Reply, String> {
        (**self).post(path, content_type, body)
    }
    fn describe(&self) -> String {
        (**self).describe()
    }
}

/// HTTP through a SOCKS5h proxy: the proxy resolves the name (an onion has no DNS), and the
/// program never opens a connection to anything but the proxy.
pub struct SocksHttp {
    base: String,
    proxy: String,
    agent: ureq::Agent,
}

/// The base URL, checked: `http://` or `https://`, a host, no query or fragment; no trailing `/`.
pub fn check_base(base: &str) -> Result<String, String> {
    let b = base.trim().trim_end_matches('/');
    let rest = b.strip_prefix("http://").or_else(|| b.strip_prefix("https://")).ok_or_else(|| format!("base URL {b}: http:// or https:// only"))?;
    if rest.is_empty() || rest.contains(['?', '#', '@']) || rest.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("base URL {b}: a host (and a path), no query, fragment or user"));
    }
    Ok(b.to_string())
}

/// The proxy URL, checked: `socks5h://host:port` only. `socks5://` (the name resolved here,
/// outside Tor) and HTTP proxies are refused.
pub fn check_proxy(proxy: &str) -> Result<(ureq::Proxy, String, u16), String> {
    let p = proxy.trim();
    let shown = redact_proxy(p);
    if !p.starts_with("socks5h://") {
        return Err(format!("proxy {shown}: socks5h://host:port only (the proxy resolves names; socks5:// would ask this machine's DNS)"));
    }
    let px = ureq::Proxy::new(p).map_err(|e| format!("proxy {shown}: {e}"))?;
    if px.protocol() != ureq::ProxyProtocol::Socks5h || px.resolve_target() {
        return Err(format!("proxy {shown}: not a SOCKS5h proxy"));
    }
    let (host, port) = (px.host().to_string(), px.port());
    Ok((px, host, port))
}

impl SocksHttp {
    /// Checks the URLs and that something listens at the proxy's address; refuses otherwise.
    pub fn new(base: &str, proxy: &str) -> Result<SocksHttp, String> {
        let base = check_base(base)?;
        let (px, host, port) = check_proxy(proxy)?;
        // Fail closed with a clear reason when no proxy runs (ureq would fail too, later and
        // with a vaguer error). The proxy's own address is the one name resolved here.
        let shown = redact_proxy(proxy);
        let addr = (host.as_str(), port).to_socket_addrs().map_err(|e| format!("proxy {shown}: {e}"))?.next().ok_or_else(|| format!("proxy {shown}: no address"))?;
        TcpStream::connect_timeout(&addr, Duration::from_secs(5)).map_err(|e| format!("no SOCKS proxy at {shown} ({e}): start Tor, or pass --proxy; p00r never connects directly"))?;
        let config = ureq::Agent::config_builder()
            .proxy(Some(px))
            .http_status_as_error(false)
            .max_redirects(0)
            .https_only(false)
            // One fixed agent string for every copy of this program.
            .user_agent("p00r")
            .timeout_global(Some(Duration::from_secs(180)))
            .build();
        let agent: ureq::Agent = config.into();
        if agent.config().proxy().is_none() {
            return Err("internal: the agent has no proxy".into());
        }
        Ok(SocksHttp { base, proxy: shown, agent })
    }

    fn url(&self, path: &str) -> Result<String, String> {
        if !path.starts_with('/') || path.contains(['?', '#']) {
            return Err(format!("internal: bad path {path}"));
        }
        Ok(format!("{}{path}", self.base))
    }

    fn read(r: Result<ureq::http::Response<ureq::Body>, ureq::Error>, what: &str) -> Result<Reply, String> {
        let mut r = r.map_err(|e| format!("{what}: {e}"))?;
        let status = r.status().as_u16();
        let body = r.body_mut().with_config().limit(MAX_REPLY).read_to_vec().map_err(|e| format!("{what}: {e}"))?;
        Ok(Reply { status, body })
    }
}

impl Transport for SocksHttp {
    fn get(&self, path: &str) -> Result<Reply, String> {
        let url = self.url(path)?;
        Self::read(self.agent.get(&url).call(), path)
    }

    fn post(&self, path: &str, content_type: &str, body: &[u8]) -> Result<Reply, String> {
        let url = self.url(path)?;
        Self::read(self.agent.post(&url).header("content-type", content_type).send(body), path)
    }

    fn describe(&self) -> String {
        format!("{} through the SOCKS5h proxy {}", self.base, self.proxy)
    }
}

/// HTTP to this machine's loopback only (`http://127.0.0.1:PORT` or `http://localhost:PORT`): the
/// local anvils of `p00r mc --mc-local` (LOCAL TESTING). Anything else is refused at
/// construction, so the rule above still holds for every remote request: through the proxy only.
pub struct LoopbackHttp {
    base: String,
    agent: ureq::Agent,
}

/// `base` names this machine's loopback, plain HTTP, with a port.
pub fn check_loopback(base: &str) -> Result<String, String> {
    let b = check_base(base)?;
    let rest = b.strip_prefix("http://").ok_or_else(|| format!("{b}: a local RPC is http://127.0.0.1:PORT"))?;
    let host = rest.split('/').next().unwrap_or("");
    let (h, port) = host.rsplit_once(':').ok_or_else(|| format!("{b}: a local RPC names its port"))?;
    if !(h == "127.0.0.1" || h == "localhost") || port.parse::<u16>().is_err() {
        return Err(format!("{b}: not this machine's loopback (http://127.0.0.1:PORT); remote RPCs go through --proxy"));
    }
    Ok(b)
}

impl LoopbackHttp {
    pub fn new(base: &str) -> Result<LoopbackHttp, String> {
        let base = check_loopback(base)?;
        let config = ureq::Agent::config_builder().proxy(None).http_status_as_error(false).max_redirects(0).https_only(false).user_agent("p00r").timeout_global(Some(Duration::from_secs(60))).build();
        Ok(LoopbackHttp { base, agent: config.into() })
    }
}

impl Transport for LoopbackHttp {
    fn get(&self, path: &str) -> Result<Reply, String> {
        let url = format!("{}{path}", self.base);
        SocksHttp::read(self.agent.get(&url).call(), path)
    }

    fn post(&self, path: &str, content_type: &str, body: &[u8]) -> Result<Reply, String> {
        let url = format!("{}{path}", self.base);
        SocksHttp::read(self.agent.post(&url).header("content-type", content_type).send(body), path)
    }

    fn describe(&self) -> String {
        format!("{} (this machine's loopback)", self.base)
    }
}

/// The waits between tries of a request that failed on the way (in [`Patient::unit`]s), the last
/// repeated: 1, 2, 4, 8, then every 15.
pub const PATIENT_WAITS: [u64; 5] = [1, 2, 4, 8, 15];
/// How long one request is tried again before its error ends the command (30 min).
pub const PATIENCE_S: u64 = 30 * 60;

/// A transport for the commands that wait (bridge out, back and status): a request that failed
/// on the way (no answer: io, a timeout, the peer disconnected; or a gateway's 502, 503, 504 or a
/// 429) is sent again with a backoff for up to [`PATIENCE_S`], one short note said per outage.
/// 2026-12-09: a resumed bridge back had its zZEC and was waiting for the final checkpoint when
/// one dropped connection ("/rpc: io: Peer disconnected") ended it at 865 s. Answers are never
/// retried here: a JSON-RPC error, a 4xx, a refusal pass through. The executor's intent endpoint
/// is left to `Executor::send_told`, which tells its passing 503 from a refusal; its status reads
/// are retried here.
pub struct Patient<T: Transport> {
    pub inner: T,
    pub unit: Duration,
    pub patience: Duration,
    out: Box<dyn Fn(&str)>,
    said: std::cell::Cell<bool>,
    /// Requests sent again, over the run.
    pub retried: std::cell::Cell<u64>,
}

impl<T: Transport> Patient<T> {
    pub fn new(inner: T, out: Box<dyn Fn(&str)>) -> Patient<T> {
        Patient { inner, unit: Duration::from_secs(1), patience: Duration::from_secs(PATIENCE_S), out, said: std::cell::Cell::new(false), retried: std::cell::Cell::new(0) }
    }

    fn patient(&self, what: &str, ask: &dyn Fn() -> Result<Reply, String>) -> Result<Reply, String> {
        let t0 = std::time::Instant::now();
        let mut i = 0;
        loop {
            let why = match ask() {
                Ok(r) if [429, 502, 503, 504].contains(&r.status) => format!("HTTP {}", r.status),
                Ok(r) => {
                    self.said.set(false);
                    return Ok(r);
                }
                Err(e) => e,
            };
            let wait = self.unit * PATIENT_WAITS[i.min(PATIENT_WAITS.len() - 1)] as u32;
            if t0.elapsed() + wait > self.patience {
                return Err(format!("{what}: {why}; tried again for {} s", t0.elapsed().as_secs()));
            }
            if !self.said.replace(true) {
                (self.out)(&format!("the site did not answer ({what}: {why}): trying again, with a backoff, for up to {} min", self.patience.as_secs() / 60));
            }
            self.retried.set(self.retried.get() + 1);
            std::thread::sleep(wait);
            i += 1;
        }
    }
}

impl<T: Transport> Transport for Patient<T> {
    fn get(&self, path: &str) -> Result<Reply, String> {
        self.patient(path, &|| self.inner.get(path))
    }
    fn post(&self, path: &str, content_type: &str, body: &[u8]) -> Result<Reply, String> {
        if path.starts_with("/intent/") {
            return self.inner.post(path, content_type, body);
        }
        self.patient(path, &|| self.inner.post(path, content_type, body))
    }
    fn describe(&self) -> String {
        self.inner.describe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A site that fails the next `fails` requests (no answer, then a 502), then answers.
    struct Dropping {
        fails: std::cell::Cell<u32>,
        asked: std::cell::Cell<u32>,
    }

    impl Transport for Dropping {
        fn get(&self, _: &str) -> Result<Reply, String> {
            self.asked.set(self.asked.get() + 1);
            match self.fails.get() {
                0 => Ok(Reply { status: 200, body: b"ok".to_vec() }),
                n => {
                    self.fails.set(n - 1);
                    if n % 2 == 0 { Err("io: Peer disconnected".into()) } else { Ok(Reply { status: 502, body: vec![] }) }
                }
            }
        }
        fn post(&self, p: &str, _: &str, _: &[u8]) -> Result<Reply, String> {
            if p.starts_with("/intent/") {
                self.asked.set(self.asked.get() + 1);
                return Ok(Reply { status: 503, body: br#"{"error":"chain_unavailable"}"#.to_vec() });
            }
            self.get(p)
        }
        fn describe(&self) -> String {
            "dropping".into()
        }
    }

    #[test]
    fn a_dropped_connection_is_tried_again_and_said_once() {
        let notes = std::rc::Rc::new(std::cell::RefCell::new(vec![]));
        let n2 = notes.clone();
        let mut p = Patient::new(Dropping { fails: std::cell::Cell::new(4), asked: std::cell::Cell::new(0) }, Box::new(move |l: &str| n2.borrow_mut().push(l.to_string())));
        p.unit = Duration::from_millis(1);
        // The live case: a dropped /rpc connection (and a gateway's 502s) mid-wait, then answers.
        let r = p.post("/rpc", "application/json", b"{}").unwrap();
        assert_eq!((r.status, p.inner.asked.get(), p.retried.get()), (200, 5, 4));
        assert_eq!(notes.borrow().len(), 1, "one note per outage: {:?}", notes.borrow());
        assert!(notes.borrow()[0].contains("/rpc: HTTP 502") || notes.borrow()[0].contains("Peer disconnected"), "{:?}", notes.borrow());
        // A second outage: one more note.
        p.inner.fails.set(1);
        p.get("/zc/v1/tip").unwrap();
        assert_eq!(notes.borrow().len(), 2);
        // The intent endpoint's POST is left to send_told: asked once.
        let before = p.inner.asked.get();
        assert_eq!(p.post("/intent/v1/intent", "application/octet-stream", b"x").unwrap().status, 503);
        assert_eq!(p.inner.asked.get(), before + 1);
        // Past its patience, the error ends the command.
        p.patience = Duration::from_millis(5);
        p.inner.fails.set(1000);
        let e = p.get("/rpc").unwrap_err();
        assert!(e.contains("tried again for"), "{e}");
    }

    #[test]
    fn loopback_only() {
        assert!(check_loopback("http://127.0.0.1:28772").is_ok());
        assert!(check_loopback("http://localhost:8545/").is_ok());
        assert!(check_loopback("https://127.0.0.1:1").is_err());
        assert!(check_loopback("http://10.0.0.1:8545").is_err());
        assert!(check_loopback("http://127.0.0.1.example.com:80").is_err());
        assert!(check_loopback("http://127.0.0.1").is_err());
        assert!(LoopbackHttp::new("https://ethereum-sepolia-rpc.publicnode.com").is_err());
    }

    #[test]
    fn proxies_and_bases() {
        assert!(check_proxy(DEFAULT_PROXY).is_ok());
        assert!(check_proxy("socks5://127.0.0.1:9050").unwrap_err().contains("socks5h"));
        assert!(check_proxy("http://127.0.0.1:8118").is_err());
        assert!(check_proxy("").is_err());
        assert_eq!(check_base(&format!("{DEFAULT_BASE}/")).unwrap(), DEFAULT_BASE);
        assert!(check_base("ftp://x").is_err());
        assert!(check_base("http://x/?a").is_err());
        assert!(check_base("http://").is_err());
    }

    #[test]
    fn proxy_choice_order() {
        let none = |_: u16| false;
        let all = |_: u16| true;
        // The flag first, over everything.
        assert_eq!(choose_proxy(Some("socks5h://a:1"), Some("socks5h://b:2"), all), ProxyChoice::Flag("socks5h://a:1".into()));
        // Then the environment.
        assert_eq!(choose_proxy(None, Some("socks5h://b:2"), all), ProxyChoice::Env("socks5h://b:2".into()));
        // Empty values count as unset.
        assert_eq!(choose_proxy(Some(" "), Some(""), none), ProxyChoice::Embedded);
        // Then a local Tor: 9050 before 9150.
        assert_eq!(choose_proxy(None, None, all), ProxyChoice::LocalTor(9050));
        assert_eq!(choose_proxy(None, None, |p| p == 9150), ProxyChoice::LocalTor(9150));
        assert_eq!(ProxyChoice::LocalTor(9150).url().unwrap(), "socks5h://127.0.0.1:9150");
        // Then the embedded one, which has no URL until it runs.
        assert_eq!(choose_proxy(None, None, none), ProxyChoice::Embedded);
        assert_eq!(ProxyChoice::Embedded.url(), None);
        // The local ports are only probed when neither is given.
        let asked = std::cell::Cell::new(0);
        let probe = |_: u16| {
            asked.set(asked.get() + 1);
            true
        };
        choose_proxy(Some("socks5h://a:1"), None, probe);
        choose_proxy(None, Some("socks5h://b:2"), probe);
        assert_eq!(asked.get(), 0);
    }

    #[test]
    fn local_probe_wants_a_socks_greeting() {
        // Nothing listening: no.
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        assert!(!local_socks_answers(free));
        // A listener that answers the greeting as Tor does (05 00): yes; one that answers
        // something else (an HTTP server): no.
        for (answer, want) in [(&b"\x05\x00"[..], true), (&b"HTTP/1.1 400 Bad Request\r\n\r\n"[..], false)] {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            let srv = std::thread::spawn(move || {
                use std::io::{Read, Write};
                let (mut s, _) = l.accept().unwrap();
                let mut g = [0u8; 3];
                let _ = s.read_exact(&mut g);
                let _ = s.write_all(answer);
            });
            assert_eq!(local_socks_answers(port), want);
            srv.join().unwrap();
        }
    }

    #[test]
    fn credentials_are_not_shown() {
        assert_eq!(redact_proxy("socks5h://u1:p4ss@127.0.0.1:4000"), "socks5h://127.0.0.1:4000");
        assert_eq!(redact_proxy("socks5h://127.0.0.1:9050"), "socks5h://127.0.0.1:9050");
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let e = SocksHttp::new(DEFAULT_BASE, &format!("socks5h://u1:p4ss@127.0.0.1:{port}")).err().unwrap();
        assert!(e.contains("no SOCKS proxy") && !e.contains("p4ss"), "{e}");
    }

    #[test]
    fn no_proxy_no_request() {
        // A port nothing listens on (bound, then closed): refused before any request is made.
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let e = SocksHttp::new(DEFAULT_BASE, &format!("socks5h://127.0.0.1:{port}")).err().unwrap();
        assert!(e.contains("no SOCKS proxy"), "{e}");
    }
}
