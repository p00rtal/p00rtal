//! A minimal gRPC client: HTTP/2 over TLS (rustls, ALPN `h2`), optionally through a SOCKS5
//! proxy (C tor's `SocksPort`, so `.onion` and clearnet light servers both work over Tor).
//!
//! Why hand-rolled: lightwalletd speaks gRPC only (no gRPC-web on `testnet.zec.rocks`, checked
//! 2026-11-23), and tonic would bring tokio, hyper, h2, tower and prost, about 60 crates new to
//! our lockfiles. A unary or server-streaming call over one fresh connection needs very little
//! of HTTP/2:
//! - one stream (id 1); our request headers use HPACK literals without indexing and without
//!   Huffman coding (always valid);
//! - flow control is opened wide up front (`SETTINGS_INITIAL_WINDOW_SIZE` and a connection
//!   `WINDOW_UPDATE` of 2^31 - 1), so the server never waits for us;
//! - SETTINGS are acknowledged, PINGs answered, everything else ignored;
//! - response headers are not decoded (HPACK with Huffman is not implemented): a call succeeds
//!   iff the stream ends cleanly, and callers check what they received (a unary call needs
//!   exactly one message, a block range the right heights). That turns any gRPC error into
//!   "no or short reply", which is all a scanner that cross-checks two servers needs.
//!
//! No IP or URL is ever logged; errors name the RPC method only.

use anyhow::{Context, Result, anyhow, bail, ensure};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub tls: bool,
    /// `host:port` of a SOCKS5 proxy (C tor), resolving names remotely.
    pub socks: Option<String>,
}

impl Endpoint {
    /// `https://host:port`, or `http://host:port` (plaintext h2c, only for loopback test servers
    /// and `.onion` services, whose transport is already encrypted).
    pub fn parse(url: &str, socks: Option<&str>) -> Result<Self> {
        let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (false, r)
        } else {
            bail!("light server URL must start with https:// (or http:// for loopback/.onion)");
        };
        let rest = rest.trim_end_matches('/');
        let (host, port) = rest.rsplit_once(':').map(|(h, p)| (h, p.parse::<u16>().ok())).unwrap_or((rest, Some(if tls { 443 } else { 80 })));
        let port = port.context("bad port in light server URL")?;
        ensure!(!host.is_empty() && !host.contains('/'), "bad host in light server URL");
        let host = host.trim_start_matches('[').trim_end_matches(']').to_string();
        if !tls {
            let local = host == "127.0.0.1" || host == "localhost" || host == "::1";
            ensure!(local || host.ends_with(".onion"), "plaintext light servers are allowed on loopback and .onion only");
        }
        Ok(Self { host, port, tls, socks: socks.map(str::to_string) })
    }
}

trait Io: Read + Write + Send {}
impl<T: Read + Write + Send> Io for T {}

fn tls_config() -> Arc<rustls::ClientConfig> {
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        let mut c = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("ring supports the default versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        c.alpn_protocols = vec![b"h2".to_vec()];
        Arc::new(c)
    })
    .clone()
}

fn socks5(proxy: &str, host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    let addr: std::net::SocketAddr = proxy.parse().context("socks proxy must be ip:port")?;
    let mut s = TcpStream::connect_timeout(&addr, timeout).context("connect to the SOCKS proxy")?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    s.write_all(&[5, 1, 0])?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r)?;
    ensure!(r == [5, 0], "SOCKS proxy refused the no-auth method");
    ensure!(host.len() <= 255, "host name too long");
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req)?;
    let mut h = [0u8; 4];
    s.read_exact(&mut h)?;
    ensure!(h[0] == 5 && h[1] == 0, "SOCKS connect failed (code {})", h[1]);
    let skip = match h[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l)?;
            l[0] as usize
        }
        _ => bail!("SOCKS reply has a bad address type"),
    };
    let mut rest = vec![0u8; skip + 2];
    s.read_exact(&mut rest)?;
    Ok(s)
}

fn connect(ep: &Endpoint, timeout: Duration) -> Result<Box<dyn Io>> {
    let tcp = match &ep.socks {
        Some(p) => socks5(p, &ep.host, ep.port, timeout)?,
        None => {
            use std::net::ToSocketAddrs;
            let addr = (ep.host.as_str(), ep.port).to_socket_addrs().context("resolve light server")?.next().context("resolve light server")?;
            TcpStream::connect_timeout(&addr, timeout).context("connect to light server")?
        }
    };
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    tcp.set_nodelay(true)?;
    if !ep.tls {
        return Ok(Box::new(tcp));
    }
    let name = rustls::pki_types::ServerName::try_from(ep.host.clone()).map_err(|_| anyhow!("bad TLS server name"))?;
    let mut conn = rustls::ClientConnection::new(tls_config(), name).map_err(|e| anyhow!("tls: {e}"))?;
    let mut tcp = tcp;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp).map_err(|e| anyhow!("tls handshake: {e}"))?;
    }
    ensure!(conn.alpn_protocol() == Some(b"h2"), "light server did not negotiate HTTP/2");
    Ok(Box::new(rustls::StreamOwned::new(conn, tcp)))
}

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const PING: u8 = 6;
const GOAWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;
const END_STREAM: u8 = 0x1;
const ACK: u8 = 0x1;
const END_HEADERS: u8 = 0x4;
const PADDED: u8 = 0x8;

fn frame(out: &mut Vec<u8>, ty: u8, flags: u8, stream: u32, payload: &[u8]) {
    let n = payload.len() as u32;
    out.extend_from_slice(&n.to_be_bytes()[1..]);
    out.push(ty);
    out.push(flags);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
}

/// HPACK integer with an `n`-bit prefix; `first` carries the pattern bits.
fn hpack_int(out: &mut Vec<u8>, first: u8, n: u8, mut v: usize) {
    let max = (1usize << n) - 1;
    if v < max {
        out.push(first | v as u8);
        return;
    }
    out.push(first | max as u8);
    v -= max;
    while v >= 128 {
        out.push((v % 128) as u8 | 0x80);
        v /= 128;
    }
    out.push(v as u8);
}

fn hpack_str(out: &mut Vec<u8>, s: &str) {
    hpack_int(out, 0x00, 7, s.len());
    out.extend_from_slice(s.as_bytes());
}

/// Literal header field without indexing, name from the static table.
fn hpack_indexed_name(out: &mut Vec<u8>, index: usize, value: &str) {
    hpack_int(out, 0x00, 4, index);
    hpack_str(out, value);
}

fn hpack_new_name(out: &mut Vec<u8>, name: &str, value: &str) {
    out.push(0x00);
    hpack_str(out, name);
    hpack_str(out, value);
}

pub const SERVICE: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/";

/// One gRPC call (unary or server-streaming). Returns the response messages.
pub fn call(ep: &Endpoint, method: &str, request: &[u8], timeout: Duration, max_bytes: usize) -> Result<Vec<Vec<u8>>> {
    call_inner(ep, method, request, timeout, max_bytes).with_context(|| format!("light server {method}"))
}

fn call_inner(ep: &Endpoint, method: &str, request: &[u8], timeout: Duration, max_bytes: usize) -> Result<Vec<Vec<u8>>> {
    let mut io = connect(ep, timeout)?;
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    // SETTINGS: ENABLE_PUSH = 0, INITIAL_WINDOW_SIZE = 2^31 - 1.
    let mut s = vec![];
    s.extend_from_slice(&2u16.to_be_bytes());
    s.extend_from_slice(&0u32.to_be_bytes());
    s.extend_from_slice(&4u16.to_be_bytes());
    s.extend_from_slice(&0x7fff_ffffu32.to_be_bytes());
    frame(&mut out, SETTINGS, 0, 0, &s);
    frame(&mut out, WINDOW_UPDATE, 0, 0, &(0x7fff_ffffu32 - 65_535).to_be_bytes());
    let mut h = vec![0x83, if ep.tls { 0x87 } else { 0x86 }]; // :method POST, :scheme
    hpack_indexed_name(&mut h, 4, &format!("{SERVICE}{method}")); // :path
    let authority = if (ep.tls && ep.port == 443) || (!ep.tls && ep.port == 80) { ep.host.clone() } else { format!("{}:{}", ep.host, ep.port) };
    hpack_indexed_name(&mut h, 1, &authority); // :authority
    hpack_indexed_name(&mut h, 31, "application/grpc"); // content-type
    hpack_new_name(&mut h, "te", "trailers");
    frame(&mut out, HEADERS, END_HEADERS, 1, &h);
    let mut body = vec![0u8];
    body.extend_from_slice(&(request.len() as u32).to_be_bytes());
    body.extend_from_slice(request);
    ensure!(body.len() <= 16_384, "request too large");
    frame(&mut out, DATA, END_STREAM, 1, &body);
    io.write_all(&out)?;
    io.flush()?;

    let mut data = Vec::new();
    loop {
        let mut hdr = [0u8; 9];
        io.read_exact(&mut hdr).context("connection closed before the reply ended")?;
        let len = u32::from_be_bytes([0, hdr[0], hdr[1], hdr[2]]) as usize;
        let (ty, flags) = (hdr[3], hdr[4]);
        let stream = u32::from_be_bytes(hdr[5..9].try_into().unwrap()) & 0x7fff_ffff;
        ensure!(len <= 1 << 20, "oversized HTTP/2 frame");
        let mut p = vec![0u8; len];
        io.read_exact(&mut p)?;
        match ty {
            DATA if stream == 1 => {
                let mut b = &p[..];
                if flags & PADDED != 0 {
                    let pad = *b.first().context("bad padding")? as usize;
                    ensure!(pad < b.len(), "bad padding");
                    b = &b[1..b.len() - pad];
                }
                data.extend_from_slice(b);
                ensure!(data.len() <= max_bytes, "reply larger than {max_bytes} bytes");
                if flags & END_STREAM != 0 {
                    break;
                }
            }
            HEADERS if stream == 1 => {
                // Response headers or trailers: not decoded (see the module docs).
                if flags & END_STREAM != 0 {
                    break;
                }
            }
            RST_STREAM if stream == 1 => bail!("stream reset by the server"),
            SETTINGS if flags & ACK == 0 => {
                let mut a = vec![];
                frame(&mut a, SETTINGS, ACK, 0, &[]);
                io.write_all(&a)?;
                io.flush()?;
            }
            PING if flags & ACK == 0 => {
                let mut a = vec![];
                frame(&mut a, PING, ACK, 0, &p);
                io.write_all(&a)?;
                io.flush()?;
            }
            GOAWAY => bail!("server closed the connection (GOAWAY)"),
            _ => {}
        }
    }
    // gRPC length-prefixed messages.
    let mut msgs = vec![];
    let mut i = 0;
    while i < data.len() {
        ensure!(data.len() - i >= 5, "truncated gRPC message");
        ensure!(data[i] == 0, "compressed gRPC messages are not supported");
        let n = u32::from_be_bytes(data[i + 1..i + 5].try_into().unwrap()) as usize;
        ensure!(data.len() - i - 5 >= n, "truncated gRPC message");
        msgs.push(data[i + 5..i + 5 + n].to_vec());
        i += 5 + n;
    }
    Ok(msgs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hpack_integers() {
        // RFC 7541 C.1: 10 with a 5-bit prefix, 1337 with a 5-bit prefix.
        let mut v = vec![];
        hpack_int(&mut v, 0, 5, 10);
        assert_eq!(v, [10]);
        v.clear();
        hpack_int(&mut v, 0, 5, 1337);
        assert_eq!(v, [31, 154, 10]);
        v.clear();
        hpack_indexed_name(&mut v, 31, "x");
        assert_eq!(v, [0x0f, 0x10, 1, b'x']);
    }

    #[test]
    fn endpoints() {
        let e = Endpoint::parse("https://testnet.zec.rocks:443", Some("127.0.0.1:9050")).unwrap();
        assert_eq!((e.host.as_str(), e.port, e.tls), ("testnet.zec.rocks", 443, true));
        assert_eq!(Endpoint::parse("https://a.example", None).unwrap().port, 443);
        assert!(Endpoint::parse("http://a.example:9067", None).is_err(), "no plaintext on the internet");
        assert!(Endpoint::parse("http://127.0.0.1:9067", None).is_ok());
        assert!(Endpoint::parse("http://abc.onion:9067", None).is_ok());
        assert!(Endpoint::parse("grpc://x", None).is_err());
    }
}
