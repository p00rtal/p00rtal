//! Outbound HTTP for every JSON-RPC client, with private routing, plus log hygiene.
//!
//! Two agents: [`agent`] for reads (sync, RPC) and [`send_agent`] for sends (Zcash broadcast,
//! EVM transaction posting, faucet and sign-up calls, check-ins). Where they go:
//!
//! 1. `SOCKS_PROXY=socks5h://127.0.0.1:1080` (the operator's own Tor, Nym or VPN proxy): both
//!    agents use it, and it also resolves host names, so no DNS query leaves the box.
//!    `socks5://` is accepted and upgraded to proxy-side resolution. If the proxy is down,
//!    requests fail; nothing falls back to a direct connection.
//!    **Loopback goes direct** ([`is_loopback`]: `localhost`, 127.0.0.0/8, `::1`): the box's own
//!    zebrad or EVM node is not behind the proxy, and system Tor refuses loopback targets. The
//!    route is chosen from the destination alone, before any connection is tried, so a dead
//!    proxy never turns a proxied destination into a direct one. Unix sockets (the key agent)
//!    are not HTTP and are always local.
//! 2. Else, in builds with the `privacy` feature (release builds): the embedded bridges of
//!    src/privacy.rs. Reads go over Tor; sends over the Nym mixnet, started on demand, or Tor
//!    when it's unreachable. Fails closed unless `ALLOW_CLEARNET=1`. `PRIVACY=off` (with
//!    `ALLOW_CLEARNET=1`) connects directly.
//! 3. Else (a build without `privacy`, like the sim's view of the world before it): direct.
//!
//! - Nym exit gateways allow only ports 443 and 8232-8233, so `check_endpoints` warns about any
//!   other port while a mixnet route is possible.
//! - Workers never log IPs: `redact` scrubs IP literals and URLs from every log line.
//! - **Fresh circuits** ([`new_circuit`]): after a failed call (a 403 from an exit the provider
//!   blocks, an exit-policy refusal, an exit timeout), the caller asks for a new circuit for that
//!   URL; its next requests carry a new circuit tag in the bridge's SOCKS user name
//!   (`<user>~<tag>`, its own Tor isolation group, and a new pooled connection). Embedded bridge
//!   only: an operator's SOCKS_PROXY may check its user name, so it is left as configured.

use anyhow::{Context, Result, bail};
use std::sync::OnceLock;
use std::time::Duration;
use ureq::Agent;
use ureq::http::Uri;

static AGENT: OnceLock<Agent> = OnceLock::new();
static SEND_AGENT: OnceLock<Agent> = OnceLock::new();
static READ_ROUTE: OnceLock<SocksRoute> = OnceLock::new();
/// With the operator's SOCKS_PROXY only: the agent for loopback destinations.
static DIRECT: OnceLock<Agent> = OnceLock::new();
/// The embedded bridge's (read, send) proxies, the base for [`new_circuit`]'s tagged ones.
static TAGGABLE: OnceLock<(ureq::Proxy, ureq::Proxy)> = OnceLock::new();
/// The circuit tag each URL asked for last ([`new_circuit`]); a URL not here uses the route's
/// shared circuits.
static TAGS: std::sync::Mutex<Option<std::collections::HashMap<String, u64>>> = std::sync::Mutex::new(None);
static NEXT_TAG: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// The SOCKS5 proxy that reads go through (the operator's SOCKS_PROXY, or the embedded Tor
/// bridge), for clients that are not ureq: the light-server gRPC channel (src/zsync.rs).
#[derive(Clone)]
#[cfg_attr(not(feature = "zsync"), allow(dead_code))]
pub struct SocksRoute {
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub pass: Option<String>,
}

/// Where a non-ureq read to `host` must go: `None` (a direct connection) in `Mode::Direct`,
/// and for a loopback host under the operator's SOCKS_PROXY.
#[cfg_attr(not(feature = "zsync"), allow(dead_code))]
pub fn read_route_for(host: &str) -> Option<&'static SocksRoute> {
    if DIRECT.get().is_some() && is_loopback(host) {
        return None;
    }
    READ_ROUTE.get()
}

/// The box itself: `localhost`, an IPv4 address in 127.0.0.0/8, or `::1` (bracketed or not, also
/// as an IPv4-mapped address). Nothing else: a LAN address, a host name that merely starts with
/// 127, and a name that would resolve to loopback all stay on the proxy.
pub fn is_loopback(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    if h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match h.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v)) => v.is_loopback(),
        Ok(std::net::IpAddr::V6(v)) => v.is_loopback() || v.to_ipv4_mapped().is_some_and(|m| m.is_loopback()),
        Err(_) => false,
    }
}

/// Whether `url`'s host is the box itself. A URL that doesn't parse is not.
fn url_is_loopback(url: &str) -> bool {
    url.parse::<Uri>().ok().and_then(|u| u.host().map(is_loopback)).unwrap_or(false)
}

/// The agent for `url`: `direct` for a loopback destination when there is one, else `routed`.
/// Decided by the destination alone: no connection is tried here, and nothing is retried on
/// another route.
fn pick<'a>(direct: Option<&'a Agent>, routed: &'a Agent, url: &str) -> &'a Agent {
    match direct {
        Some(d) if url_is_loopback(url) => d,
        _ => routed,
    }
}

fn direct_agent() -> Agent {
    // `proxy(None)`: ureq's default would read a proxy from the environment.
    Agent::config_builder().proxy(None).timeout_global(Some(Duration::from_secs(60))).build().into()
}

fn set_read_route(p: &ureq::Proxy) {
    let _ = READ_ROUTE.set(SocksRoute { host: p.host().to_string(), port: p.port(), user: p.username().map(str::to_string), pass: p.password().map(str::to_string) });
}

/// Ports Nym exit gateways let through (their exit policy, 2026-11).
pub const NYM_EXIT_PORTS: [u16; 3] = [443, 8232, 8233];

/// How traffic leaves the box (see the module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Direct,
    /// The operator's SOCKS_PROXY.
    Proxy,
    /// Embedded Tor for reads; the mixnet (on demand) or Tor for sends.
    Embedded { mixnet: bool },
}

fn socks_proxy(spec: &str) -> Result<ureq::Proxy> {
    let p = ureq::Proxy::new(spec).map_err(|_| anyhow::anyhow!("SOCKS_PROXY is not a valid proxy URL"))?;
    if !matches!(p.protocol(), ureq::ProxyProtocol::Socks5 | ureq::ProxyProtocol::Socks5h) {
        bail!("SOCKS_PROXY must be socks5h:// (or socks5://, upgraded to proxy-side DNS)");
    }
    let mut b = ureq::Proxy::builder(ureq::ProxyProtocol::Socks5h).host(p.host()).port(p.port()).resolve_target(false);
    if let Some(u) = p.username() {
        b = b.username(u);
    }
    if let Some(pw) = p.password() {
        b = b.password(pw);
    }
    b.build().map_err(|_| anyhow::anyhow!("SOCKS_PROXY could not be configured"))
}

fn proxied_agent(p: ureq::Proxy, timeout: Duration, idle: Duration) -> Agent {
    Agent::config_builder().proxy(Some(p)).timeout_global(Some(timeout)).max_idle_age(idle).build().into()
}

/// Builds the shared agents. Call once at startup, before any request.
pub fn init() -> Result<Mode> {
    let spec = std::env::var("SOCKS_PROXY").ok().filter(|s| !s.trim().is_empty());
    if let Some(s) = spec {
        // The mixnet adds seconds per round trip; a stuck connection must still not hang a role.
        let p = socks_proxy(&s)?;
        set_read_route(&p);
        let _ = AGENT.set(proxied_agent(p.clone(), Duration::from_secs(120), Duration::from_secs(15)));
        let _ = SEND_AGENT.set(proxied_agent(p, Duration::from_secs(120), Duration::from_secs(15)));
        let _ = DIRECT.set(direct_agent());
        return Ok(Mode::Proxy);
    }
    #[cfg(feature = "privacy")]
    {
        use crate::privacy;
        match privacy::Config::from_env()? {
            Some(cfg) => {
                let mixnet = cfg.mode == privacy::Mode::On;
                let b = privacy::start(cfg)?;
                let px = |a| socks_proxy(&b.proxy_url(a));
                let read = px(b.read)?;
                set_read_route(&read);
                let _ = TAGGABLE.set((read.clone(), px(b.send)?));
                let _ = AGENT.set(proxied_agent(read, Duration::from_secs(120), Duration::from_secs(15)));
                // Sends: a short pool age, so a mixnet connection doesn't keep the on-demand
                // client alive after the send; the mixnet start itself takes up to a minute.
                let _ = SEND_AGENT.set(proxied_agent(px(b.send)?, Duration::from_secs(240), Duration::from_secs(5)));
                return Ok(Mode::Embedded { mixnet });
            }
            None => anyhow::ensure!(
                crate::privacy::flag("ALLOW_CLEARNET"),
                "PRIVACY=off connects to every endpoint from this machine's own IP: also set ALLOW_CLEARNET=1 to confirm"
            ),
        }
    }
    // Unset: ureq's defaults, unchanged from earlier builds (including any *_PROXY env).
    let _ = AGENT.set(Agent::config_builder().timeout_global(Some(Duration::from_secs(60))).build().into());
    Ok(Mode::Direct)
}

/// Whether reads leave the box over a private route (SOCKS_PROXY or the embedded Tor bridge).
pub fn private_reads() -> bool {
    READ_ROUTE.get().is_some()
}

/// Reads: sync and RPC.
pub fn agent() -> &'static Agent {
    AGENT.get_or_init(|| Agent::config_builder().timeout_global(Some(Duration::from_secs(60))).build().into())
}

/// Sends: transaction broadcast and posting, faucet, sign-up and check-in calls. The same as
/// [`agent`] unless the embedded privacy layer is on.
pub fn send_agent() -> &'static Agent {
    SEND_AGENT.get().unwrap_or_else(agent)
}

/// [`agent`] for a request to `url`: under the operator's SOCKS_PROXY a loopback URL gets the
/// direct agent (see the module docs); everything else, and every other mode, is unchanged.
pub fn agent_for(url: &str) -> &'static Agent {
    pick(DIRECT.get(), agent(), url)
}

/// [`send_agent`] for a request to `url`, with the same loopback rule as [`agent_for`].
pub fn send_agent_for(url: &str) -> &'static Agent {
    pick(DIRECT.get(), send_agent(), url)
}

/// Asks for a new circuit for `url`: its next requests (reads and sends) go out under a new
/// circuit tag, so through a new Tor circuit and a new connection (see the module docs). A no-op
/// without the embedded bridge and for a loopback URL. Never logs the URL.
pub fn new_circuit(url: &str) {
    if TAGGABLE.get().is_none() || url_is_loopback(url) {
        return;
    }
    let tag = NEXT_TAG.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut g = TAGS.lock().unwrap_or_else(|e| e.into_inner());
    let m = g.get_or_insert_with(Default::default);
    if m.len() >= 256 {
        m.clear();
    }
    m.insert(url.to_string(), tag);
}

/// The proxy a request to `url` must use instead of its agent's, when [`new_circuit`] gave the
/// URL a circuit tag: the bridge's own, with the tag in the user name.
pub fn proxy_override(url: &str, send: bool) -> Option<ureq::Proxy> {
    let (read, snd) = TAGGABLE.get()?;
    let tag = *TAGS.lock().unwrap_or_else(|e| e.into_inner()).as_ref()?.get(url)?;
    tagged(if send { snd } else { read }, tag)
}

/// `base` with `~<tag>` after its user name.
fn tagged(base: &ureq::Proxy, tag: u64) -> Option<ureq::Proxy> {
    let mut b = ureq::Proxy::builder(ureq::ProxyProtocol::Socks5h).host(base.host()).port(base.port()).resolve_target(false).username(&format!("{}~{tag}", base.username()?));
    if let Some(pw) = base.password() {
        b = b.password(pw);
    }
    b.build().ok()
}

/// Warnings for endpoints that won't pass a Nym exit, or would cross it in plaintext. Names the
/// env var and the port, never the host.
pub fn check_endpoints(endpoints: &[(&str, &str)]) -> Vec<String> {
    let mut w = vec![];
    for (name, url) in endpoints {
        let Ok(u) = url.parse::<Uri>() else {
            w.push(format!("{name} is not a valid URL"));
            continue;
        };
        let scheme = u.scheme_str().unwrap_or("");
        let port = u.port_u16().unwrap_or(if scheme == "https" { 443 } else { 80 });
        if !NYM_EXIT_PORTS.contains(&port) {
            w.push(format!("{name} uses port {port}: Nym exit gateways only allow 443 and 8232-8233, so it will not be reachable through the proxy"));
        }
        if scheme == "http" {
            w.push(format!("{name} is plain http: the exit gateway can read and alter it; prefer https"));
        }
    }
    w
}

/// Methods `rpc-pipe` forwards: reads only, nothing that signs or sends.
pub const PIPE_METHODS: [&str; 6] = ["eth_chainId", "eth_blockNumber", "eth_getBlockByNumber", "eth_getProof", "eth_getLogs", "eth_call"];

/// `rpc-pipe`: read-only JSON-RPC over this worker's own read route, for measuring public RPCs
/// the way the worker reaches them (`tools/rpc/probe.py tor`). Refuses a direct route.
///
/// stdin, one JSON object per line: `{"url": "https://...", "method": "...", "params": [...]}`.
/// stdout, one line per request: `{"status": 200, "ms": 812.4, "bytes": 1234, "body": "..."}`
/// or `{"status": null, "ms": ..., "err": "..."}` (errors redacted), with log lines in between. Bodies over 4 MiB are cut
/// (`"cut": true`). One process is one Tor client, so a new process gets new circuits.
pub fn rpc_pipe(mode: Mode) -> Result<()> {
    use std::io::BufRead;
    anyhow::ensure!(mode != Mode::Direct, "rpc-pipe measures the private route only: run it with the embedded Tor (PRIVACY=tor) or SOCKS_PROXY");
    // The network thread's log lines (Tor bootstrap) go to stdout too: never hold the stdout lock
    // across a request (it would block the bootstrap), and print whole lines. Readers skip lines
    // that don't start with `{`.
    for line in std::io::stdin().lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let q: serde_json::Value = serde_json::from_str(&line).context("rpc-pipe: each line is a JSON object")?;
        let (url, method) = (q["url"].as_str().unwrap_or_default(), q["method"].as_str().unwrap_or_default());
        anyhow::ensure!(url.starts_with("https://"), "rpc-pipe: https URLs only");
        anyhow::ensure!(PIPE_METHODS.contains(&method), "rpc-pipe: {method} is not a read method it forwards");
        let body = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": q["params"].clone()});
        let t0 = std::time::Instant::now();
        let r = agent_for(url).post(url).config().http_status_as_error(false).timeout_global(Some(Duration::from_secs(45))).build().send_json(&body);
        let row = match r {
            Ok(mut resp) => {
                let status = resp.status().as_u16();
                let read = resp.body_mut().with_config().limit(4 << 20).read_to_vec();
                let ms = t0.elapsed().as_secs_f64() * 1000.0;
                match read {
                    Ok(b) => serde_json::json!({"status": status, "ms": ms, "bytes": b.len(), "body": String::from_utf8_lossy(&b)}),
                    Err(e) => serde_json::json!({"status": status, "ms": ms, "cut": true, "err": redact(&e.to_string())}),
                }
            }
            Err(e) => serde_json::json!({"status": null, "ms": t0.elapsed().as_secs_f64() * 1000.0, "err": redact(&e.to_string())}),
        };
        println!("{row}");
    }
    Ok(())
}

/// Replaces URLs and IPv4/IPv6 literals with placeholders.
pub fn redact(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for (i, tok) in s.split(' ').enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(&redact_token(tok));
    }
    out
}

fn redact_token(t: &str) -> String {
    if let Some(p) = t.find("://") {
        // keep any leading punctuation, drop the URL (it can carry hosts and API keys)
        let start = t[..p].rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.')).map_or(0, |i| i + 1);
        return format!("{}<url>", &t[..start]);
    }
    // Split on characters that cannot be part of an address and look at each piece.
    let mut out = String::new();
    let mut cur = String::new();
    let flush = |cur: &mut String, out: &mut String| {
        if is_ipv4(cur) || is_ipv6(cur) || is_ip_port(cur) {
            out.push_str("<ip>");
        } else {
            out.push_str(cur);
        }
        cur.clear();
    };
    for c in t.chars() {
        if c.is_ascii_hexdigit() || c == '.' || c == ':' {
            cur.push(c);
        } else {
            flush(&mut cur, &mut out);
            out.push(c);
        }
    }
    flush(&mut cur, &mut out);
    out
}

fn is_ipv4(s: &str) -> bool {
    let s = s.trim_end_matches(['.', ':']);
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.chars().all(|c| c.is_ascii_digit()))
}

fn is_ip_port(s: &str) -> bool {
    s.rsplit_once(':').is_some_and(|(h, p)| is_ipv4(h) && !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

fn is_ipv6(s: &str) -> bool {
    let s = s.trim_end_matches(':');
    let colons = s.matches(':').count();
    (colons >= 2 || s.contains("::"))
        && s.split(':').all(|g| g.len() <= 4 || is_ipv4(g))
        && s.chars().any(|c| c.is_ascii_digit())
        && !s.contains(":::")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nym_port_warnings() {
        let w = check_endpoints(&[("EVM_RPC", "https://rpc.example.org/v2/key"), ("ZEBRA_RPC", "https://z.example.org:8232")]);
        assert!(w.is_empty(), "{w:?}");
        let w = check_endpoints(&[("EVM_RPC", "http://10.0.0.5:8545")]);
        assert_eq!(w.len(), 2);
        assert!(w[0].contains("EVM_RPC uses port 8545"));
        assert!(!w.iter().any(|m| m.contains("10.0.0.5")), "warnings must not name the host");
        let w = check_endpoints(&[("ZCASH_WALLET_RPC", "https://lightwalletd.example:9067")]);
        assert!(w[0].contains("9067"));
    }

    #[test]
    fn redacts_ips_and_urls() {
        assert_eq!(redact("eth_call: Connection refused @ http://127.0.0.1:8545"), "eth_call: Connection refused @ <url>");
        assert_eq!(redact("peer 192.168.1.20:8233 reset"), "peer <ip> reset");
        assert_eq!(redact("addr [2001:db8::1]:443 down"), "addr [<ip>]:443 down");
        assert_eq!(redact("via fe80::1%eth0"), "via <ip>%eth0");
        assert_eq!(redact("(10.0.0.1)"), "(<ip>)");
        // things that must survive
        let keep = "1732300000 [lp] ok   reserve 2500000 tzat of offer 0x1a2b3c4d5e: fill #3 h=1203 zebrad 7.0.0";
        assert_eq!(redact(keep), keep);
        assert_eq!(redact("tx 0xdeadbeef: reverted"), "tx 0xdeadbeef: reverted");
        assert_eq!(redact("anyhow::bail"), "anyhow::bail");
    }

    #[test]
    fn loopback_hosts_only() {
        for h in ["127.0.0.1", "127.8.9.10", "localhost", "LOCALHOST", "::1", "[::1]", "::ffff:127.0.0.1"] {
            assert!(is_loopback(h), "{h}");
        }
        // A LAN address, a public one, a name that only looks local, and forms a resolver might
        // read as loopback: all stay on the proxy.
        for h in ["10.0.0.5", "192.168.1.20", "0.0.0.0", "128.0.0.1", "127.0.0.1.example.org", "localhost.example.org", "2130706433", "example.org", "fe80::1", "::", ""] {
            assert!(!is_loopback(h), "{h}");
        }
        assert!(url_is_loopback("http://127.0.0.1:18232"));
        assert!(url_is_loopback("http://[::1]:8545/path"));
        assert!(url_is_loopback("http://localhost:8545"));
        assert!(!url_is_loopback("https://rpc.example.org/v2/127.0.0.1"));
        assert!(!url_is_loopback("http://10.0.0.5:8545"));
        assert!(!url_is_loopback("not a url"));
    }

    /// D3: with SOCKS_PROXY set, a node on the box's own loopback is reached directly, and a
    /// dead proxy never makes any other destination direct.
    #[test]
    fn socks_proxy_bypasses_loopback_only_and_never_falls_back() {
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicUsize, Ordering};
        // A loopback HTTP server that counts the connections it gets.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}/");
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let h2 = hits.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { continue };
                h2.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
            }
        });
        // A SOCKS proxy that is down: a port nothing listens on.
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let proxied = proxied_agent(socks_proxy(&format!("socks5h://127.0.0.1:{dead}")).unwrap(), Duration::from_secs(5), Duration::from_secs(1));
        let direct = direct_agent();
        // Loopback: direct, so it works although the proxy is down.
        let mut r = pick(Some(&direct), &proxied, &url).get(url.as_str()).call().expect("loopback goes direct");
        assert_eq!(r.body_mut().read_to_string().unwrap(), "ok");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        // Anything else keeps the proxy and fails with it. `0.0.0.0` reaches our own server when
        // dialled directly, so a direct fallback would be counted.
        for other in [format!("http://0.0.0.0:{port}/"), format!("http://localhost.example.org:{port}/")] {
            let a = pick(Some(&direct), &proxied, &other);
            assert!(std::ptr::eq(a, &proxied), "{other} must stay on the proxy");
            assert!(a.get(other.as_str()).call().is_err(), "{other}: the proxy is down, so the request fails");
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1, "no request left the proxy route");
        // Without an operator proxy (the embedded privacy layer, or direct mode) nothing changes.
        assert!(std::ptr::eq(pick(None, &proxied, &url), &proxied));
    }

    /// R3: the RPC probe never measures (or reaches a provider) from this machine's own IP, and
    /// forwards read methods only.
    #[test]
    fn rpc_pipe_refuses_direct_and_sends() {
        assert!(rpc_pipe(Mode::Direct).is_err());
        assert!(!PIPE_METHODS.iter().any(|m| crate::rpc::SEND_METHODS.contains(m) || m.contains("send") || m.contains("sign")));
    }

    /// A tagged proxy keeps the host, port and password, and only appends the tag to the user.
    #[test]
    fn tagged_proxy_appends_the_tag() {
        let base = socks_proxy("socks5h://abc:pw@127.0.0.1:1080").unwrap();
        let t = tagged(&base, 42).unwrap();
        assert_eq!((t.host(), t.port(), t.username(), t.password()), ("127.0.0.1", 1080, Some("abc~42"), Some("pw")));
        assert!(!t.resolve_target() && t.protocol() == ureq::ProxyProtocol::Socks5h);
        assert!(tagged(&socks_proxy("socks5h://127.0.0.1:1080").unwrap(), 1).is_none(), "no user name: nothing to tag");
        // Without the embedded bridge (tests, SOCKS_PROXY, direct): never an override.
        new_circuit("https://rpc.example.org/");
        assert!(proxy_override("https://rpc.example.org/", false).is_none());
    }

    #[test]
    fn socks_spec() {
        assert_eq!(socks_proxy("socks5://127.0.0.1:1080").unwrap().protocol(), ureq::ProxyProtocol::Socks5h);
        assert!(!socks_proxy("socks5h://127.0.0.1:1080").unwrap().resolve_target());
        assert!(!socks_proxy("socks5://127.0.0.1:1080").unwrap().resolve_target());
        assert!(socks_proxy("http://127.0.0.1:3128").is_err());
        assert!(socks_proxy("socks4://127.0.0.1:1080").is_err());
    }
}
